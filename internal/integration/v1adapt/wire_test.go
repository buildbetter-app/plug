package v1adapt_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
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
	sum := sha256.Sum256([]byte("v1-adapt/" + label))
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
	// nonce is the request identity the full host's owner bound to this
	// request (the Stream of its one dispatch event); "" on the stock host.
	nonce string
}

func (r reply) result() json.RawMessage { return r.envelope["result"] }

func (r reply) isNull() bool { return bytes.Equal(bytes.TrimSpace(r.result()), []byte("null")) }

// commit decodes a successful commit result.
func (r reply) commit() (model.Commit, error) {
	var c model.Commit
	err := json.Unmarshal(r.result(), &c)
	return c, err
}

// diagnostics is the per-request evidence of a failed public step: the
// transport trace ID when the response carries one, and the measured
// elapsed time. A cause is never claimed from it alone.
func (r reply) diagnostics() string {
	trace := ""
	if r.err != nil {
		trace = r.err.Data.TraceID
	}
	return fmt.Sprintf("traceId %q, elapsed %s, no retry by evidence rule", trace, r.elapsed())
}

// call is one request description. Key "" omits the idempotency key.
type call struct {
	step    string
	by      model.PrincipalRef
	method  string
	params  object
	key     string
	project string
	// meta, when not nil, is the exact _meta member to send instead of the
	// default {project, idempotencyKey, return}. noMeta sends no _meta.
	meta   object
	noMeta bool
}

// send performs one real HTTP POST to the loopback host with the bearer of
// the authenticated principal (a fresh API key on the stock host, the
// identity's provisioned credential on the full host), and records the
// exact request and response bytes (redacted where needed) plus the SHA-256
// of the bearer token, never the token. On the full host it also records
// the request identity the owner bound (exactly one dispatch event must
// name it). It never retries.
func (f *fixture) send(c call) reply {
	f.t.Helper()
	f.renew()
	body, token := f.encode(c)
	var mark uint64
	if f.full != nil {
		mark = f.full.record.Mark()
	}
	r := f.exchange(c, body, token)
	dispatches := 0
	if f.full != nil {
		r.nonce, dispatches = f.full.dispatchSince(mark)
	}
	f.log(c, r, token)
	f.checkEnvelope(&r)
	if f.full != nil && dispatches != 1 {
		f.t.Fatalf("%s: %d owner dispatch events for one request, want exactly one (%s)", c.step, dispatches, r.diagnostics())
	}
	return r
}

// bearer returns the credential the request authenticates with.
func (f *fixture) bearer(by model.PrincipalRef) string {
	f.t.Helper()
	if f.full != nil {
		id, ok := f.full.ids[by.ID]
		if !ok || id.token == "" {
			f.t.Fatalf("no provisioned credential for %s", by.ID)
		}
		return id.token
	}
	issued, err := f.keys.Issue(by, time.Now().Add(time.Hour))
	if err != nil {
		f.t.Fatalf("issue API key for %s: %v", by.ID, err)
	}
	return issued.Token
}

func (f *fixture) encode(c call) ([]byte, string) {
	f.t.Helper()
	token := f.bearer(c.by)
	params := object{}
	for k, v := range c.params {
		params[k] = v
	}
	switch {
	case c.noMeta:
	case c.meta != nil:
		params["_meta"] = c.meta
	default:
		p := c.project
		if p == "" {
			p = project
		}
		meta := object{"project": p}
		if c.key != "" {
			meta["idempotencyKey"], meta["return"] = c.key, "full"
		}
		params["_meta"] = meta
	}
	f.seq++
	raw, err := json.Marshal(object{"jsonrpc": "2.0", "id": f.seq, "method": c.method, "params": params})
	if err != nil {
		f.t.Fatal(err)
	}
	return raw, token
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

func (f *fixture) log(c call, r reply, token string) {
	f.t.Helper()
	tokenSum := sha256.Sum256([]byte(token))
	code, trace := responseError(r.raw)
	line := object{"cell": f.cell, "engine": f.engine.name, "host": f.hostName, "step": c.step, "route": routeWire, "method": c.method,
		"principal": c.by, "idempotency_key": c.key, "http_status": r.status, "attempt": 0, "retries": "none (evidence rule)",
		"credential":    object{"scheme": "Bearer", "token_sha256": hex.EncodeToString(tokenSum[:])},
		"request_bytes": f.redact(c.step, "request_bytes", r.request), "request_sha256": sha256Hex(r.request),
		"response_bytes": f.redact(c.step, "response_bytes", r.raw), "response_sha256": sha256Hex(r.raw),
		"started": r.started, "finished": r.finished, "elapsed_ms": r.elapsed().Milliseconds(),
		"error_code": code, "trace_id": trace}
	if f.full != nil {
		line["owner_request"] = r.nonce
	}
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
		f.t.Fatalf("%s: %s (%s)", r.step, r.code, r.diagnostics())
	}
	if err := json.Unmarshal(r.raw, &r.envelope); err != nil {
		f.t.Fatalf("%s: HTTP %d response is not JSON: %v (%s)", r.step, r.status, err, r.diagnostics())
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
			f.t.Fatalf("%s: HTTP %d without a typed error (%s)", r.step, r.status, r.diagnostics())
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
		f.t.Fatalf("%s: public error is not the closed wire schema: %v (%s)", r.step, err, r.diagnostics())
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
	r.code, r.err = e.Data.Code, &e
	if r.status != http.StatusOK {
		f.t.Fatalf("%s: RPC error %s arrived with HTTP %d (%s)", r.step, e.Data.Code, r.status, r.diagnostics())
	}
}

// outcome names the expected effect of one public step.
type outcome string

const (
	writes  outcome = "write"   // fresh commit: head+1, one changeset, final receipt
	refuses outcome = "refusal" // typed error, zero writes, no receipt
	replays outcome = "replay"  // replayed original result bytes, zero writes
	reads   outcome = "read"    // result, zero writes
	// verified is a fresh result whose effect the step's verify function
	// checks in full: a checkpoint-plane write (step-up, a pending
	// attestation) or a gate.attest decision commit.
	verified outcome = "verified"
)

// want is the fixture-authored expectation of one step.
type want struct {
	outcome outcome
	// codes holds the one designed refusal code. A step never admits an
	// alternative code, so its details and guard checks always run.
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
	// bare requires a refusal with neither a hint nor details.
	bare bool
	// verify checks a verified step's result and its effect on the complete
	// durable state; on a read or a write it runs after the outcome checks.
	verify func(r reply, before, after durableState)
}

// refusal expects exactly one designed refusal code.
func refusal(code string) want { return want{outcome: refuses, codes: []string{code}} }

func (w want) with(details object) want { w.details = details; return w }

func (w want) violating(guard string) want { w.guard = guard; return w }

func (w want) hinting(hint string) want { w.hint = hint; return w }

func (w want) withoutHintOrDetails() want { w.bare = true; return w }

// step sends one request and asserts its fixture-authored effect against the
// complete durable state before and after. Its verdict is its own: RED when
// one of its assertions stopped it (every assertion here is fatal) or failed
// the test while it ran, whatever earlier steps recorded.
func (f *fixture) step(c call, w want) reply {
	f.t.Helper()
	f.steps++
	f.routes[routeWire] = true
	f.labelStep(c.step)
	failedBefore, done := f.t.Failed(), false
	var r reply
	var before, after durableState
	defer func() {
		verdict := "PASS"
		if !done || !failedBefore && f.t.Failed() {
			verdict = "RED"
			f.redSteps = append(f.redSteps, c.step)
		}
		line := object{"cell": f.cell, "engine": f.engine.name, "host": f.hostName, "step": c.step, "route": routeWire, "method": c.method,
			"principal": c.by, "kind": w.outcome, "expected_codes": w.codes, "expected_details": w.details, "expected_guard": w.guard, "expected_events": w.events,
			"observed_code": r.code, "observed_details": errorDetails(r), "replayed": r.replayed,
			"elapsed_ms": r.elapsed().Milliseconds(), "trace_id": traceID(r),
			"head_before": before.Meta.Head, "head_after": after.Meta.Head, "changesets": newChangesets(before, after), "verdict": verdict}
		if w.hint != "" {
			line["expected_hint"], line["observed_hint"] = w.hint, errorHint(r)
		}
		if f.full != nil {
			line["owner_request"] = r.nonce
			line["new_checkpoints"] = newCheckpoints(before, after)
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
			f.t.Fatalf("%s: want replay of %s with identical result bytes; code=%q replayed=%v (%s)", c.step, w.original.step, r.code, r.replayed, r.diagnostics())
		}
		f.sameState(c.step, before, after)
	case reads:
		if r.code != "" || r.replayed || len(r.result()) == 0 {
			f.t.Fatalf("%s: want a read result; code=%q (%s)", c.step, r.code, r.diagnostics())
		}
		f.sameState(c.step, before, after)
		if w.verify != nil {
			w.verify(r, before, after)
		}
	case writes:
		f.checkWrite(c, r, w, before, after)
		if w.verify != nil {
			w.verify(r, before, after)
		}
	case verified:
		if r.code != "" || r.replayed || len(r.result()) == 0 || r.isNull() || w.verify == nil {
			f.t.Fatalf("%s: want a fresh result; code=%q replayed=%v details=%v (%s)", c.step, r.code, r.replayed, errorDetails(r), r.diagnostics())
		}
		w.verify(r, before, after)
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

func traceID(r reply) string {
	if r.err == nil {
		return ""
	}
	return r.err.Data.TraceID
}

// checkRefusal requires exactly the one designed code, its details, guard
// and hint, zero writes and no persisted receipt.
func (f *fixture) checkRefusal(c call, r reply, w want, before, after durableState) {
	f.t.Helper()
	if r.code == "" || len(r.result()) != 0 || r.replayed {
		f.t.Fatalf("%s: want refusal %v without result; code=%q replayed=%v (%s)", c.step, w.codes, r.code, r.replayed, r.diagnostics())
	}
	if len(w.codes) != 1 {
		f.t.Fatalf("%s: a refusal step names exactly one designed code, got %v", c.step, w.codes)
	}
	if r.code != w.codes[0] {
		f.t.Fatalf("%s: refusal code %q, want %q (details %v; %s)", c.step, r.code, w.codes[0], errorDetails(r), r.diagnostics())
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
	if w.bare && (errorHint(r) != "" || len(details) != 0) {
		f.t.Fatalf("%s: refusal carries hint %q and details %v, want neither", c.step, errorHint(r), details)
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
// authorization chain of the stock host: exactly the fixed CP7 component.
func chainMatches(chain []string) bool {
	return reflect.DeepEqual(chain, []string{"authz/fixed"})
}

// checkWrite requires exactly one new changeset at head+1 by the
// authenticated principal with the step's key, canonical provenance on every
// event, no rewritten history and a final receipt equal to the response.
func (f *fixture) checkWrite(c call, r reply, w want, before, after durableState) {
	f.t.Helper()
	if r.code != "" || r.replayed || len(r.result()) == 0 || r.isNull() {
		f.t.Fatalf("%s: want a fresh commit; code=%q replayed=%v details=%v (%s)", c.step, r.code, r.replayed, errorDetails(r), r.diagnostics())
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
		!chainMatches(change.Chain) {
		f.t.Fatalf("%s: changeset principal/key/chain differ: principal=%+v key=%q chain=%v", c.step, change.Principal, change.IdempotencyKey, change.Chain)
	}
	types := []model.DurableEventType{}
	for i, event := range change.Events {
		types = append(types, event.Type)
		if event.Provenance.Method != c.method || event.Provenance.Cause.Root != c.key || event.Index.String() != strconv.Itoa(i) ||
			!chainMatches(event.Provenance.Chain) {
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

// refuse sends one request that must be refused with exactly the one
// designed code of w and write nothing.
func (f *fixture) refuse(step string, by model.PrincipalRef, method string, params object, k string, w want) reply {
	f.t.Helper()
	return f.step(call{step: step, by: by, method: method, params: params, key: k}, w)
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
