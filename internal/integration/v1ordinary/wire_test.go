package v1ordinary_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"reflect"
	"strconv"
	"strings"
	"time"

	"github.com/buildbetter-app/plugs/internal/api/wire"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/server/transport/httpjson"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// key derives a deterministic 256-bit idempotency key from a fixture label.
func key(label string) string {
	sum := sha256.Sum256([]byte("v1-ordinary/" + label))
	return hex.EncodeToString(sum[:])
}

// reply is one public JSON-RPC response with its exact bytes.
type reply struct {
	step     string
	request  []byte
	raw      []byte
	status   int
	envelope map[string]json.RawMessage
	code     string
	err      *wire.Error
	replayed bool
	started  time.Time
	finished time.Time
}

func (r reply) result() json.RawMessage { return r.envelope["result"] }

func (r reply) isNull() bool { return bytes.Equal(bytes.TrimSpace(r.result()), []byte("null")) }

// commit decodes a successful commit result.
func (r reply) commit() (model.Commit, error) {
	var c model.Commit
	err := json.Unmarshal(r.result(), &c)
	return c, err
}

// call is one request description. Key "" omits the idempotency key.
type call struct {
	step    string
	by      model.PrincipalRef
	method  string
	params  object
	key     string
	project string
}

// send performs one real HTTP POST to the loopback host with a fresh API key
// for the authenticated principal, and records the exact request and
// response bytes (redacted where needed) plus the SHA-256 of the bearer
// token, never the token.
func (f *fixture) send(c call) reply {
	f.t.Helper()
	f.renew()
	body, token := f.encode(c)
	r := f.exchange(c, body, token)
	f.log(c, r, token, 0)
	f.checkEnvelope(&r)
	return r
}

func (f *fixture) encode(c call) ([]byte, string) {
	f.t.Helper()
	issued, err := f.keys.Issue(c.by, time.Now().Add(time.Hour))
	if err != nil {
		f.t.Fatalf("issue API key for %s: %v", c.by.ID, err)
	}
	params := object{}
	for k, v := range c.params {
		params[k] = v
	}
	p := c.project
	if p == "" {
		p = project
	}
	meta := object{"project": p}
	if c.key != "" {
		meta["idempotencyKey"], meta["return"] = c.key, "full"
	}
	params["_meta"] = meta
	f.seq++
	raw, err := json.Marshal(object{"jsonrpc": "2.0", "id": f.seq, "method": c.method, "params": params})
	if err != nil {
		f.t.Fatal(err)
	}
	return raw, issued.Token
}

// exchange is safe for concurrent use; it never touches testing.T.
func (f *fixture) exchange(c call, body []byte, token string) reply {
	r := reply{step: c.step, request: body, started: time.Now().UTC()}
	req, err := http.NewRequestWithContext(f.ctx, http.MethodPost, f.api.URL+httpjson.Path, bytes.NewReader(body))
	if err != nil {
		r.code = "client_error: " + err.Error()
		return r
	}
	req.Header.Set("Plug-RPC", "1")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	res, err := f.api.Client().Do(req)
	if err != nil {
		r.code = "client_error: " + err.Error()
		r.finished = time.Now().UTC()
		return r
	}
	defer res.Body.Close()
	r.raw, err = io.ReadAll(res.Body)
	r.status, r.finished = res.StatusCode, time.Now().UTC()
	if err != nil {
		r.code = "client_error: " + err.Error()
	}
	return r
}

func (f *fixture) log(c call, r reply, token string, attempt int) {
	f.t.Helper()
	tokenSum := sha256.Sum256([]byte(token))
	code, trace := responseError(r.raw)
	line := object{"cell": f.cell, "engine": f.engine.name, "host": f.hostName, "step": c.step, "method": c.method,
		"principal": c.by, "idempotency_key": c.key, "http_status": r.status, "attempt": attempt,
		"credential":    object{"scheme": "Bearer", "token_sha256": hex.EncodeToString(tokenSum[:])},
		"request_bytes": f.redact(c.step, "request_bytes", r.request), "request_sha256": sha256Hex(r.request),
		"response_bytes": f.redact(c.step, "response_bytes", r.raw), "response_sha256": sha256Hex(r.raw),
		"started": r.started, "finished": r.finished, "elapsed_ms": r.elapsed().Milliseconds(),
		"error_code": code, "trace_id": trace}
	f.record("wire.jsonl", line)
}

// elapsed is the measured wall time of one exchange.
func (r reply) elapsed() time.Duration {
	if r.finished.IsZero() || r.started.IsZero() {
		return 0
	}
	return r.finished.Sub(r.started)
}

// responseError extracts the typed error code and transport trace ID of a
// response, if any, as per-request evidence. It never validates; the
// closed-schema check is checkEnvelope.
func responseError(raw []byte) (string, string) {
	var envelope struct {
		Error *struct {
			Data struct {
				Code    string `json:"code"`
				TraceID string `json:"traceId"`
			} `json:"data"`
		} `json:"error"`
	}
	if json.Unmarshal(raw, &envelope) != nil || envelope.Error == nil {
		return "", ""
	}
	return envelope.Error.Data.Code, envelope.Error.Data.TraceID
}

// checkEnvelope parses the response and validates every error against the
// closed public catalog (b04 rules): closed error schema, canonical code,
// message and retryability, and a transport trace ID.
func (f *fixture) checkEnvelope(r *reply) {
	f.t.Helper()
	if strings.HasPrefix(r.code, "client_error") {
		f.t.Fatalf("%s: %s", r.step, r.code)
	}
	if err := json.Unmarshal(r.raw, &r.envelope); err != nil {
		f.t.Fatalf("%s: HTTP %d response is not JSON: %v", r.step, r.status, err)
	}
	if meta := r.envelope["_meta"]; len(meta) != 0 {
		var m struct {
			Replayed bool `json:"replayed"`
		}
		if err := json.Unmarshal(meta, &m); err != nil {
			f.t.Fatalf("%s: invalid response _meta: %v", r.step, err)
		}
		r.replayed = m.Replayed
	}
	raw := r.envelope["error"]
	if len(raw) == 0 {
		if r.status != http.StatusOK {
			f.t.Fatalf("%s: HTTP %d without a typed error", r.step, r.status)
		}
		if _, ok := r.envelope["result"]; !ok {
			f.t.Fatalf("%s: response has neither result nor error", r.step)
		}
		return
	}
	var e wire.Error
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&e); err != nil {
		f.t.Fatalf("%s: public error is not the closed wire schema: %v", r.step, err)
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		f.t.Fatalf("%s: public error has trailing JSON", r.step)
	}
	if err := f.catalog.ValidateError(&e); err != nil {
		f.t.Fatalf("%s: public error violates the catalog: %v", r.step, err)
	}
	canonical := f.catalog.NewError(e.Data.Code, "", nil)
	if e.Code != canonical.Code || e.Message != canonical.Message || e.Data.Retryable != canonical.Data.Retryable {
		f.t.Fatalf("%s: public error is not canonical for %q", r.step, e.Data.Code)
	}
	if strings.TrimSpace(e.Data.TraceID) == "" {
		f.t.Fatalf("%s: public error omitted the transport trace ID", r.step)
	}
	if r.status != http.StatusOK {
		f.t.Fatalf("%s: RPC error %s arrived with HTTP %d", r.step, e.Data.Code, r.status)
	}
	r.code, r.err = e.Data.Code, &e
}

// outcome names the expected effect of one public step.
type outcome string

const (
	writes  outcome = "write"   // fresh commit: head+1, one changeset, final receipt
	refuses outcome = "refusal" // typed error, zero writes, no receipt
	replays outcome = "replay"  // replayed original result bytes, zero writes
	reads   outcome = "read"    // result, zero writes
	nulls   outcome = "null"    // claimNext terminal: JSON null, head+1 with an empty changeset
)

// want is the fixture-authored expectation of one step.
type want struct {
	outcome outcome
	// codes holds the one designed refusal code. A step never admits an
	// alternative code, so its details and guard checks always run; a check
	// this host cannot reach on the public wire is recorded NOT_RUN instead
	// (see fixture.notRun).
	codes []string
	// details are required members of error.data.details.
	details object
	// original is the reply a replay must reproduce byte for byte.
	original *reply
	// events are the expected durable event types of a write, in order.
	events []model.DurableEventType
	// anyEvents admits a write whose event list is checked by the caller.
	anyEvents bool
	// guard is a required details.violations[].guard.
	guard string
	// hint is a required error.data.hint, matched exactly.
	hint string
}

func refusal(code string) want { return want{outcome: refuses, codes: []string{code}} }

func (w want) with(details object) want { w.details = details; return w }

func (w want) violating(guard string) want { w.guard = guard; return w }

func (w want) hinting(hint string) want { w.hint = hint; return w }

// step sends one request and asserts its fixture-authored effect against the
// complete durable state before and after. Its verdict is its own: RED when
// one of its assertions stopped it (every assertion here is fatal) or failed
// the test while it ran, whatever earlier steps recorded.
func (f *fixture) step(c call, w want) reply {
	f.t.Helper()
	f.steps++
	failedBefore, done := f.t.Failed(), false
	var r reply
	var before, after durableState
	defer func() {
		verdict := "PASS"
		if !done || !failedBefore && f.t.Failed() {
			verdict = "RED"
			f.redSteps = append(f.redSteps, c.step)
		}
		line := object{"cell": f.cell, "engine": f.engine.name, "host": f.hostName, "step": c.step, "method": c.method,
			"principal": c.by, "kind": w.outcome, "expected_codes": w.codes, "expected_details": w.details, "expected_guard": w.guard, "expected_events": w.events,
			"observed_code": r.code, "observed_details": errorDetails(r), "replayed": r.replayed,
			"head_before": before.Meta.Head, "head_after": after.Meta.Head, "changesets": newChangesets(before, after), "verdict": verdict}
		if w.hint != "" {
			line["expected_hint"], line["observed_hint"] = w.hint, errorHint(r)
		}
		f.record("steps.jsonl", line)
	}()
	if c.key != "" {
		f.track(c.by, c.method, c.key)
	}
	before = f.state()
	r = f.send(c)
	after = f.state()
	f.lastBefore, f.lastAfter = before, after
	f.recordDigests(c.step, string(w.outcome), before, after)
	switch w.outcome {
	case refuses:
		f.checkRefusal(c, r, w, before, after)
	case replays:
		if r.code != "" || !r.replayed || !bytes.Equal(r.result(), w.original.result()) {
			f.t.Fatalf("%s: want replay of %s with identical result bytes; code=%q replayed=%v", c.step, w.original.step, r.code, r.replayed)
		}
		f.sameState(c.step, before, after)
	case reads:
		if r.code != "" || r.replayed || len(r.result()) == 0 {
			f.t.Fatalf("%s: want a read result; code=%q", c.step, r.code)
		}
		f.sameState(c.step, before, after)
	case writes:
		f.checkWrite(c, r, w, before, after)
	case nulls:
		f.checkNull(c, r, before, after)
	default:
		f.t.Fatalf("%s: unknown outcome %q", c.step, w.outcome)
	}
	done = true
	return r
}

func (f *fixture) track(by model.PrincipalRef, method, k string) receiptScope {
	f.t.Helper()
	principal, err := driver.PrincipalKey(by)
	if err != nil {
		f.t.Fatal(err)
	}
	scope := receiptScope{Principal: principal, Method: method, Key: k}
	f.queries[scope] = true
	return scope
}

// newChangesets returns the changesets a step appended (empty for a step
// that wrote nothing).
func newChangesets(before, after durableState) []model.Changeset {
	if len(after.Changesets) < len(before.Changesets) {
		return nil
	}
	return after.Changesets[len(before.Changesets):]
}

// violates reports whether details.violations names guard.
func violates(details map[string]any, guard string) bool {
	list, _ := details["violations"].([]any)
	for _, item := range list {
		if v, ok := item.(map[string]any); ok && v["guard"] == guard {
			return true
		}
	}
	return false
}

func errorDetails(r reply) map[string]any {
	if r.err == nil {
		return nil
	}
	return r.err.Data.Details
}

func errorHint(r reply) string {
	if r.err == nil {
		return ""
	}
	return r.err.Data.Hint
}

func (f *fixture) checkRefusal(c call, r reply, w want, before, after durableState) {
	f.t.Helper()
	if r.code == "" || len(r.result()) != 0 || r.replayed {
		f.t.Fatalf("%s: want refusal %v without result; code=%q replayed=%v", c.step, w.codes, r.code, r.replayed)
	}
	if len(w.codes) != 1 {
		f.t.Fatalf("%s: a refusal step names exactly one designed code, got %v", c.step, w.codes)
	}
	if r.code != w.codes[0] {
		f.t.Fatalf("%s: refusal code %q, want %q (details %v)", c.step, r.code, w.codes[0], errorDetails(r))
	}
	details := errorDetails(r)
	for name, value := range w.details {
		if got, ok := details[name]; !ok || !reflect.DeepEqual(got, value) {
			f.t.Fatalf("%s: error.data.details.%s = %v, want %v (details %v)", c.step, name, got, value, details)
		}
	}
	if w.guard != "" && !violates(details, w.guard) {
		f.t.Fatalf("%s: details carry no violation of guard %q (details %v)", c.step, w.guard, details)
	}
	if w.hint != "" && errorHint(r) != w.hint {
		f.t.Fatalf("%s: error.data.hint = %q, want %q", c.step, errorHint(r), w.hint)
	}
	f.sameState(c.step, before, after)
	if c.key != "" {
		scope := f.track(c.by, c.method, c.key)
		if after.Receipts[scope.String()] != nil && before.Receipts[scope.String()] == nil {
			f.t.Fatalf("%s: refusal persisted a receipt", c.step)
		}
	}
}

// chainMatches reports whether a committed changeset or event records the
// authorization chain of the composed host: exactly the fixed CP7 component
// on the V1 hosts (Profiles I and L), and no component on Profile N, whose
// stock no-authorizer binding installs no authorizer.
func (f *fixture) chainMatches(chain []string) bool {
	if f.composed.NoAuthorizer {
		return len(chain) == 0
	}
	return reflect.DeepEqual(chain, []string{"authz/fixed"})
}

// checkWrite requires exactly one new changeset at head+1 by the
// authenticated principal with the step's key, canonical provenance on every
// event, no rewritten history and a final receipt equal to the response.
func (f *fixture) checkWrite(c call, r reply, w want, before, after durableState) {
	f.t.Helper()
	if r.code != "" || r.replayed || len(r.result()) == 0 || r.isNull() {
		f.t.Fatalf("%s: want a fresh commit; code=%q replayed=%v details=%v", c.step, r.code, r.replayed, errorDetails(r))
	}
	commit, err := r.commit()
	if err != nil {
		f.t.Fatalf("%s: decode commit: %v", c.step, err)
	}
	head, err := before.Meta.Head.Uint64()
	if err != nil {
		f.t.Fatal(err)
	}
	if commit.Revision != model.Natural64(head+1) || after.Meta.Head != commit.Revision {
		f.t.Fatalf("%s: commit revision %s, head %s -> %s", c.step, commit.Revision, before.Meta.Head, after.Meta.Head)
	}
	if len(after.Changesets) != len(before.Changesets)+1 || !reflect.DeepEqual(after.Changesets[:len(before.Changesets)], before.Changesets) {
		f.t.Fatalf("%s: write did not append exactly one changeset", c.step)
	}
	change := after.Changesets[len(after.Changesets)-1]
	if change.Revision != commit.Revision || !reflect.DeepEqual(change.Principal, c.by) || change.IdempotencyKey != c.key ||
		!f.chainMatches(change.Chain) {
		f.t.Fatalf("%s: changeset principal/key/chain differ: principal=%+v key=%q chain=%v", c.step, change.Principal, change.IdempotencyKey, change.Chain)
	}
	types := []model.DurableEventType{}
	for i, event := range change.Events {
		types = append(types, event.Type)
		if event.Provenance.Method != c.method || event.Provenance.Cause.Root != c.key || event.Index.String() != strconv.Itoa(i) ||
			!f.chainMatches(event.Provenance.Chain) {
			f.t.Fatalf("%s: event %d provenance method=%q root=%q chain=%v", c.step, i, event.Provenance.Method, event.Provenance.Cause.Root, event.Provenance.Chain)
		}
	}
	if !w.anyEvents && !reflect.DeepEqual(types, w.events) {
		f.t.Fatalf("%s: event types %v, want %v", c.step, types, w.events)
	}
	changed := map[string]bool{}
	for _, ch := range change.Changes {
		changed[ch.Ref.ID] = true
	}
	for _, old := range before.Records {
		if old.Kind == "bead" && !changed[old.Ref.ID] {
			now, ok := after.record(old.Ref.ID)
			if !ok || !reflect.DeepEqual(old, now) || !reflect.DeepEqual(before.Versions["bead/"+old.Ref.ID], after.Versions["bead/"+old.Ref.ID]) {
				f.t.Fatalf("%s: write changed unrelated record %s", c.step, old.Ref.ID)
			}
		}
		if old.Kind != "bead" {
			for _, now := range after.Records {
				if now.Kind == old.Kind && now.Ref.ID == old.Ref.ID && !reflect.DeepEqual(old, now) {
					f.t.Fatalf("%s: write changed protected %s record %s", c.step, old.Kind, old.Ref.ID)
				}
			}
		}
	}
	scope := f.track(c.by, c.method, c.key)
	f.requireReceipt(c.step, scope, commit, change)
}

// requireReceipt reads the final durable receipt for one scope (readback).
func (f *fixture) requireReceipt(step string, scope receiptScope, commit model.Commit, change model.Changeset) {
	f.t.Helper()
	r := f.reader()
	defer r.Close()
	entry, err := r.IdempotencyByKey(f.ctx, scope.Principal, "", scope.Method, scope.Key)
	if err != nil {
		f.t.Fatal(err)
	}
	if entry == nil || entry.ResponsePending || !reflect.DeepEqual(entry.Commit, commit) || !reflect.DeepEqual(entry.Changeset, change) {
		f.t.Fatalf("%s: public response differs from the final durable receipt", step)
	}
}

// checkNull requires the claimNext terminal outcome: JSON null, head+1 and
// one empty changeset by the caller, with a final empty receipt.
func (f *fixture) checkNull(c call, r reply, before, after durableState) {
	f.t.Helper()
	if r.code != "" || r.replayed || !r.isNull() {
		f.t.Fatalf("%s: want a fresh null result; code=%q replayed=%v", c.step, r.code, r.replayed)
	}
	head, err := before.Meta.Head.Uint64()
	if err != nil {
		f.t.Fatal(err)
	}
	if after.Meta.Head != model.Natural64(head+1) {
		f.t.Fatalf("%s: null did not publish exactly H+1: %s -> %s", c.step, before.Meta.Head, after.Meta.Head)
	}
	if !reflect.DeepEqual(before.Records, after.Records) || !reflect.DeepEqual(before.Versions, after.Versions) {
		f.t.Fatalf("%s: null changed records", c.step)
	}
	scope := f.track(c.by, c.method, c.key)
	rd := f.reader()
	defer rd.Close()
	entry, err := rd.IdempotencyByKey(f.ctx, scope.Principal, "", scope.Method, scope.Key)
	if err != nil {
		f.t.Fatal(err)
	}
	if entry == nil || entry.ResponsePending || entry.Commit.Revision != after.Meta.Head || entry.Changeset.Kind != model.ChangesetWrite ||
		len(entry.Changeset.Changes) != 0 || len(entry.Changeset.Events) != 0 {
		f.t.Fatalf("%s: null receipt is not a durable H+1 zero-change receipt", c.step)
	}
}

// Convenience wrappers keep cells readable.
func (f *fixture) write(step string, by model.PrincipalRef, method string, params object, k string, events ...model.DurableEventType) reply {
	f.t.Helper()
	return f.step(call{step: step, by: by, method: method, params: params, key: k}, want{outcome: writes, events: events})
}

func (f *fixture) refuse(step string, by model.PrincipalRef, method string, params object, k string, w want) reply {
	f.t.Helper()
	return f.step(call{step: step, by: by, method: method, params: params, key: k}, w)
}

func (f *fixture) replay(step string, by model.PrincipalRef, method string, params object, k string, original reply) reply {
	f.t.Helper()
	return f.step(call{step: step, by: by, method: method, params: params, key: k}, want{outcome: replays, original: &original})
}

func (f *fixture) read(step string, by model.PrincipalRef, method string, params object) reply {
	f.t.Helper()
	return f.step(call{step: step, by: by, method: method, params: params}, want{outcome: reads})
}

// commitOf decodes a commit reply and requires one result per caller op.
func (f *fixture) commitOf(r reply, results int) model.Commit {
	f.t.Helper()
	c, err := r.commit()
	if err != nil {
		f.t.Fatalf("%s: decode commit: %v", r.step, err)
	}
	if results >= 0 && len(c.Results) != results {
		f.t.Fatalf("%s: commit has %d results, want %d", r.step, len(c.Results), results)
	}
	return c
}

// getBead reads one bead through the public bead.get route.
func (f *fixture) getBead(step string, by model.PrincipalRef, id string) map[string]any {
	f.t.Helper()
	r := f.read(step, by, "bead.get", object{"id": idRef(id)})
	var out struct {
		Bead map[string]any `json:"bead"`
	}
	decoder := json.NewDecoder(bytes.NewReader(r.result()))
	decoder.UseNumber()
	if err := decoder.Decode(&out); err != nil || out.Bead == nil {
		f.t.Fatalf("%s: decode bead.get result: %v", step, err)
	}
	return out.Bead
}
