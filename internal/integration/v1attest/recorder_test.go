package v1attest_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/server/transport/httpjson"
)

type object = map[string]any

// cellCatalog lists every engine-level cell of this package in report order.
// Each starts NOT_RUN in every run; only an executed subtest turns one PASS
// or RED. The pure AT1-evaluator vectors report from internal/core/gateattest
// (v1-attest/pure); the AT1-evaluator cell here is their engine projection
// through the public route (see evaluator_test.go).
func cellCatalog() []string {
	return []string{"AT0-harness", "AT0-adapters", "AT1-evaluator", "AT2-commit", "AT3-refusals", "AT4-replay-cold", "AT4-replay-race", "AT5-veto", "AT6-deploy-consume",
		"AT7-continuity-gap"}
}

// subcellCatalog lists the predeclared sub-cells of a cell in report order.
// Like the cells themselves, every sub-cell starts NOT_RUN and turns PASS or
// RED only by executing; a cell with sub-cells passes only when every one
// of them ran and passed.
func subcellCatalog(cell string) []string {
	switch cell {
	case "AT1-evaluator":
		return at1Subcells()
	case "AT3-refusals":
		return at3Subcells()
	case "AT4-replay-cold":
		return at4Subcells()
	case "AT4-replay-race":
		return at4RaceSubcells()
	case "AT5-veto":
		return []string{"pass-then-veto", "approve-then-veto"}
	case "AT6-deploy-consume":
		return at6Subcells()
	case "AT7-continuity-gap":
		return at7Subcells()
	}
	return nil
}

// evidenceFiles are the per-engine JSON Lines evidence files. Every file is
// created when the engine's recorder starts, so each run leaves the same set.
func evidenceFiles() []string {
	return []string{"wire.jsonl", "digests.jsonl", "readback.jsonl", "events.jsonl", "fixtures.jsonl", "redactions.jsonl"}
}

// cellProof labels what an engine-level cell proves, so no reader mistakes
// it for the owner's integrated public-wire matrix.
const cellProof = "engine-level diagnostic: public loopback HTTP JSON-RPC on the fixed host, labelled readback and labelled fixture seeding"

// Evidence keeps exact bytes unless a credential-bearing field, connection
// URL, API key or bearer value must be redacted. Each redaction records the
// SHA-256 of the original; assertions always use the original bytes.
var (
	credentialFields = regexp.MustCompile(`(?i)("(?:token|accessToken|refreshToken|apiKey|authorization|bearer|dsn|databaseUrl|password|secret|privateKey|cookie)"[[:space:]]*:[[:space:]]*)"([^"\\]|\\.)*"`)
	connectionURLs   = regexp.MustCompile(`(?i)(?:postgres(?:ql)?|sqlite|mysql)://[^"[:space:]]+`)
	apiKeyTokens     = regexp.MustCompile(`plg_k_[0-9A-Za-z_.\-]+`)
	bearerValues     = regexp.MustCompile(`(?i)bearer[[:space:]]+[0-9A-Za-z._~+/=\-]{16,}`)
)

// redactText removes credential material from free text, such as an error
// message, before it reaches a test log.
func redactText(text string) string {
	return string(redactAll([]byte(text)))
}

func redactAll(original []byte) []byte {
	redacted := credentialFields.ReplaceAll(original, []byte(`${1}"<redacted>"`))
	redacted = connectionURLs.ReplaceAll(redacted, []byte("<redacted-url>"))
	redacted = apiKeyTokens.ReplaceAll(redacted, []byte("<redacted-api-key>"))
	return bearerValues.ReplaceAll(redacted, []byte("<redacted-bearer>"))
}

func check(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(redactText(err.Error()))
	}
}

func marshal(t testing.TB, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	check(t, err)
	return b
}

func utcNow() string { return time.Now().UTC().Format(time.RFC3339Nano) }

// recorder owns one engine's evidence directory under
// $TEST_UNDECLARED_OUTPUTS_DIR/v1-attest/<engine>/ and its literal cell
// statuses. Cell results persist as cells.d/<cell>.json; cells.json is the
// catalog merged with those results, so every test function of the run
// contributes to one report without shared process state.
type recorder struct {
	root   string // <outputs>/v1-attest
	dir    string // <outputs>/v1-attest/<engine>
	engine string
	mu     sync.Mutex
	// subcells holds the executed sub-cell statuses of each cell of this
	// recorder, in execution order.
	subcells map[string][]object
	// prerequisites holds, by "<cell>/<sub-cell>", why a dependent sub-cell
	// was not run: the earlier step it relies on did not complete.
	prerequisites map[string]string
}

func newRecorder(t *testing.T, engineName string) *recorder {
	t.Helper()
	outputs := os.Getenv("TEST_UNDECLARED_OUTPUTS_DIR")
	if !filepath.IsAbs(outputs) {
		t.Fatal("TEST_UNDECLARED_OUTPUTS_DIR must name an absolute evidence directory")
	}
	r := &recorder{root: filepath.Join(outputs, "v1-attest"), engine: engineName, subcells: map[string][]object{}, prerequisites: map[string]string{}}
	r.dir = filepath.Join(r.root, engineName)
	check(t, os.MkdirAll(filepath.Join(r.dir, "cells.d"), 0o700))
	for _, name := range evidenceFiles() {
		h, err := os.OpenFile(filepath.Join(r.dir, name), os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
		check(t, err)
		check(t, h.Close())
	}
	r.writeCells(t)
	return r
}

// append writes one JSON line. The marshalled line passes the credential
// redaction too, so no evidence file can carry credential material even if a
// caller forgot to redact a field.
func (r *recorder) append(t testing.TB, name string, entry object) {
	t.Helper()
	line := marshal(t, entry)
	if name != "redactions.jsonl" {
		if redacted := redactAll(line); !bytes.Equal(redacted, line) {
			r.appendRaw(t, "redactions.jsonl", marshal(t, object{
				"utc": utcNow(), "engine": r.engine, "file": name, "cell": entry["cell"], "step": entry["step"],
				"field": "<line>", "original_sha256": sha256Hex(line),
			}))
			line = redacted
		}
	}
	r.appendRaw(t, name, line)
}

func (r *recorder) appendRaw(t testing.TB, name string, line []byte) {
	t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	h, err := os.OpenFile(filepath.Join(r.dir, name), os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	check(t, err)
	_, err = h.Write(append(line, '\n'))
	closeErr := h.Close()
	check(t, err)
	check(t, closeErr)
}

// redact returns original with credential material replaced, recording the
// SHA-256 of the original when anything changed.
func (r *recorder) redact(t testing.TB, cell, step, field string, original []byte) string {
	t.Helper()
	redacted := redactAll(original)
	if !bytes.Equal(redacted, original) {
		r.appendRaw(t, "redactions.jsonl", marshal(t, object{
			"utc": utcNow(), "engine": r.engine, "file": "wire.jsonl", "cell": cell, "step": step,
			"field": field, "original_sha256": sha256Hex(original),
		}))
	}
	return string(redacted)
}

// readback records a labelled direct store read or harness observation. It
// is never a substitute for the public route.
func (r *recorder) readback(t testing.TB, cell, step, label string, data any) {
	t.Helper()
	r.append(t, "readback.jsonl", object{"utc": utcNow(), "engine": r.engine, "cell": cell, "step": step, "label": "labelled readback: " + label, "data": data})
}

// fixture records a labelled fixture seeding action.
func (r *recorder) fixture(t testing.TB, cell, step, label string, data any) {
	t.Helper()
	r.append(t, "fixtures.jsonl", object{"utc": utcNow(), "engine": r.engine, "cell": cell, "step": step, "label": "labelled fixture seeding: " + label, "data": data})
}

// event records a labelled diagnostic read of the engine events reader.
func (r *recorder) event(t testing.TB, cell, step string, data object) {
	t.Helper()
	entry := object{"utc": utcNow(), "engine": r.engine, "cell": cell, "step": step, "label": "labelled diagnostic: engine events reader (core events Reader over the store log, AllowAll), not a public route"}
	for k, v := range data {
		entry[k] = v
	}
	r.append(t, "events.jsonl", entry)
}

// cell runs one catalogued cell as a subtest and records its literal status.
// A subtest that never started or skipped stays NOT_RUN.
func (r *recorder) cell(t *testing.T, id, route string, run func(t *testing.T)) bool {
	t.Helper()
	known := false
	for _, name := range cellCatalog() {
		known = known || name == id
	}
	if !known {
		t.Fatalf("cell %s is not catalogued", id)
	}
	start := utcNow()
	r.mu.Lock()
	delete(r.subcells, id)
	for key := range r.prerequisites {
		if strings.HasPrefix(key, id+"/") {
			delete(r.prerequisites, key)
		}
	}
	r.mu.Unlock()
	executed, skipped := false, false
	ok := t.Run(id, func(t *testing.T) {
		executed = true
		defer func() { skipped = t.Skipped() }()
		run(t)
		// A cell with predeclared sub-cells passes only if every one ran.
		for _, name := range subcellCatalog(id) {
			if !r.subcellRan(id, name) {
				t.Errorf("sub-cell %s/%s did not run", id, name)
			}
		}
	})
	status := object{
		"cell": id, "engine": r.engine, "test": t.Name() + "/" + id, "route": route, "proof": cellProof,
		"utc_start": start, "utc_end": utcNow(),
	}
	switch {
	case !executed || skipped:
		status["status"] = "NOT_RUN"
		status["reason"] = "the cell subtest did not run to completion (not started or skipped)"
	case ok:
		status["status"] = "PASS"
	default:
		status["status"] = "RED"
		status["reason"] = "executed subtest failed; the failure messages are in go-test.log under " + t.Name() + "/" + id
	}
	if names := subcellCatalog(id); len(names) != 0 {
		status["subcells"] = r.subcellStatuses(id, names)
	}
	check(t, os.WriteFile(filepath.Join(r.dir, "cells.d", id+".json"), append(marshal(t, status), '\n'), 0o600))
	r.writeCells(t)
	return ok
}

// subcell runs one predeclared sub-cell of cell as a nested subtest and
// records its literal status. A sub-cell that fails stops only itself: the
// cell goes on with its next sub-cell and reports RED.
func (r *recorder) subcell(t *testing.T, cell, name string, run func(t *testing.T)) bool {
	t.Helper()
	known := false
	for _, catalogued := range subcellCatalog(cell) {
		known = known || catalogued == name
	}
	if !known {
		t.Fatalf("sub-cell %s/%s is not catalogued", cell, name)
	}
	start := utcNow()
	executed, skipped := false, false
	ok := t.Run(name, func(t *testing.T) {
		executed = true
		defer func() { skipped = t.Skipped() }()
		run(t)
	})
	status := object{"subcell": name, "test": t.Name() + "/" + name, "evidence_steps": name + "/*", "utc_start": start, "utc_end": utcNow()}
	switch {
	case !executed || skipped:
		status["status"] = "NOT_RUN"
		status["reason"] = "the sub-cell subtest did not run to completion (not started or skipped)"
		r.mu.Lock()
		if missing, ok := r.prerequisites[cell+"/"+name]; ok {
			status["reason"] = "prerequisite missing: " + missing
		}
		r.mu.Unlock()
	case ok:
		status["status"] = "PASS"
	default:
		status["status"] = "RED"
		status["reason"] = "executed subtest failed; the failure messages are in go-test.log under " + t.Name() + "/" + name
	}
	r.mu.Lock()
	r.subcells[cell] = append(r.subcells[cell], status)
	r.mu.Unlock()
	return ok
}

// requirePrior stops a running sub-cell of cell as NOT_RUN, recording the
// missing prerequisite, unless ok: the earlier step it relies on did not
// complete (that step reports its own RED). The cell then fails because a
// catalogued sub-cell did not run.
func (r *recorder) requirePrior(t *testing.T, cell, name string, ok bool, missing string) {
	t.Helper()
	if ok {
		return
	}
	r.mu.Lock()
	r.prerequisites[cell+"/"+name] = missing
	r.mu.Unlock()
	t.Skip("prerequisite missing: " + missing)
}

// subcellRan reports whether a sub-cell of cell executed to completion.
func (r *recorder) subcellRan(cell, name string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, status := range r.subcells[cell] {
		if status["subcell"] == name && status["status"] != "NOT_RUN" {
			return true
		}
	}
	return false
}

// subcellStatuses lists every catalogued sub-cell of cell in catalog order:
// its recorded status, or NOT_RUN when it never executed.
func (r *recorder) subcellStatuses(cell string, names []string) []object {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]object, 0, len(names))
	for _, name := range names {
		var found object
		for _, status := range r.subcells[cell] {
			if status["subcell"] == name {
				found = status
			}
		}
		if found == nil {
			found = object{"subcell": name, "status": "NOT_RUN", "reason": "not executed in this run"}
		}
		out = append(out, found)
	}
	return out
}

// writeCells rewrites <engine>/cells.json (the catalog merged with this
// engine's executed results and the SHA-256 of each evidence file at this
// point) and the combined <outputs>/v1-attest/cells.json for both engines.
func (r *recorder) writeCells(t testing.TB) {
	t.Helper()
	cells := object{}
	for _, id := range cellCatalog() {
		raw, err := os.ReadFile(filepath.Join(r.dir, "cells.d", id+".json"))
		if errors.Is(err, os.ErrNotExist) {
			cells[id] = object{"status": "NOT_RUN", "reason": "not executed in this run"}
			continue
		}
		check(t, err)
		var status object
		check(t, json.Unmarshal(raw, &status))
		cells[id] = status
	}
	files := object{}
	for _, name := range evidenceFiles() {
		raw, err := os.ReadFile(filepath.Join(r.dir, name))
		check(t, err)
		files[name] = object{"sha256": sha256Hex(raw), "bytes": len(raw)}
	}
	report := object{"engine": r.engine, "utc": utcNow(), "cells": cells, "evidence": files}
	check(t, os.WriteFile(filepath.Join(r.dir, "cells.json"), append(marshal(t, report), '\n'), 0o600))
	combined := object{}
	for _, name := range []string{"sqlite", "postgres"} {
		raw, err := os.ReadFile(filepath.Join(r.root, name, "cells.json"))
		if errors.Is(err, os.ErrNotExist) {
			combined[name] = object{"status": "NOT_RUN", "reason": "engine recorder never started in this run"}
			continue
		}
		check(t, err)
		var engineReport object
		check(t, json.Unmarshal(raw, &engineReport))
		combined[name] = engineReport
	}
	check(t, os.WriteFile(filepath.Join(r.root, "cells.json"), append(marshal(t, object{"utc": utcNow(), "engines": combined}), '\n'), 0o600))
}

// rpcError is the JSON-RPC error envelope.
type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    struct {
		Code      string          `json:"code"`
		Retryable bool            `json:"retryable"`
		Hint      string          `json:"hint"`
		Details   json.RawMessage `json:"details"`
	} `json:"data"`
}

// rpcResult is one exchange on the public route. Request and Response hold
// the exact bytes; Result is the exact result member.
type rpcResult struct {
	Status   int
	Request  []byte
	Response []byte
	ID       json.RawMessage
	Result   json.RawMessage
	Error    *rpcError
	Code     string         // error.data.code
	Details  map[string]any // error.data.details
	Replayed bool           // envelope _meta.replayed
	Started  time.Time
	Elapsed  time.Duration
	ParseErr string
}

// transient classifies the retryable transient refusals the host returns
// when a bounded admission step runs out of time under load: HTTP 503
// authn_unavailable (authentication's budget; no handler ran) and HTTP 200
// authz_unavailable (the authorization chain's budget), each flagged
// retryable. Every other exchange is not transient.
func (r rpcResult) transient() string {
	switch {
	case r.Error == nil || !r.Error.Data.Retryable || len(r.Result) != 0:
		return ""
	case r.Status == http.StatusServiceUnavailable && r.Code == "authn_unavailable":
		return "authn_unavailable"
	case r.Status == http.StatusOK && r.Code == "authz_unavailable":
		return "authz_unavailable"
	}
	return ""
}

// rpcClient sends exact JSON-RPC bytes to the public HTTP route and records
// both byte strings. The bearer travels only in the Authorization header and
// is never recorded.
type rpcClient struct {
	rec  *recorder
	base string
	http *http.Client
}

func (c *rpcClient) call(t testing.TB, ctx context.Context, cell, step, as, token, method string, params object) rpcResult {
	t.Helper()
	request := marshal(t, object{"jsonrpc": "2.0", "id": step, "method": method, "params": params})
	return c.send(t, ctx, cell, step, as, token, method, request)
}

// send posts request exactly as given and records the exchange. as is the
// caller's non-secret label.
func (c *rpcClient) send(t testing.TB, ctx context.Context, cell, step, as, token, method string, request []byte) rpcResult {
	t.Helper()
	out, err := c.post(ctx, token, request)
	check(t, err)
	c.record(t, cell, step, as, token, method, out)
	return out
}

// post sends request exactly as given and parses the response envelope. It
// never touches the test, so a helper goroutine may run it (a race sub-cell
// sends the overlapping request from one); the test goroutine then records
// the exchange with record.
func (c *rpcClient) post(ctx context.Context, token string, request []byte) (rpcResult, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+httpjson.Path, bytes.NewReader(request))
	if err != nil {
		return rpcResult{}, err
	}
	req.Header.Set("Plug-RPC", "1")
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	started := time.Now()
	res, err := c.http.Do(req)
	if err != nil {
		return rpcResult{}, err
	}
	response, err := io.ReadAll(res.Body)
	if closeErr := res.Body.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return rpcResult{}, err
	}
	out := rpcResult{Status: res.StatusCode, Request: request, Response: response, Started: started, Elapsed: time.Since(started)}
	var envelope struct {
		ID     json.RawMessage `json:"id"`
		Result json.RawMessage `json:"result"`
		Error  *rpcError       `json:"error"`
		Meta   *struct {
			Replayed bool `json:"replayed"`
		} `json:"_meta"`
	}
	if err := json.Unmarshal(response, &envelope); err != nil {
		out.ParseErr = err.Error()
	}
	out.ID, out.Result, out.Error = envelope.ID, envelope.Result, envelope.Error
	if envelope.Meta != nil {
		out.Replayed = envelope.Meta.Replayed
	}
	if out.Error != nil {
		out.Code = out.Error.Data.Code
		if len(out.Error.Data.Details) != 0 && string(out.Error.Data.Details) != "null" {
			dec := json.NewDecoder(bytes.NewReader(out.Error.Data.Details))
			dec.UseNumber()
			if err := dec.Decode(&out.Details); err != nil && out.ParseErr == "" {
				out.ParseErr = "details: " + err.Error()
			}
		}
	}
	return out, nil
}

// record appends one exchange to wire.jsonl, both byte strings redacted of
// credential material. The bearer travels only in the Authorization header
// and is never recorded; auth says whether one was sent.
func (c *rpcClient) record(t testing.TB, cell, step, as, token, method string, out rpcResult) {
	t.Helper()
	auth := "none"
	if token != "" {
		auth = "bearer-header"
	}
	c.rec.append(t, "wire.jsonl", object{
		"utc": out.Started.UTC().Format(time.RFC3339Nano), "engine": c.rec.engine, "cell": cell, "step": step,
		"method": method, "as": as, "auth": auth, "http_status": out.Status,
		"elapsed_ns":     out.Elapsed.Nanoseconds(),
		"request":        c.rec.redact(t, cell, step, "request", out.Request),
		"response":       c.rec.redact(t, cell, step, "response", out.Response),
		"request_sha256": sha256Hex(out.Request), "response_sha256": sha256Hex(out.Response),
		"error_code": out.Code, "replayed": out.Replayed, "parse_error": out.ParseErr,
	})
}

// requireResult fails unless the exchange returned a JSON-RPC result.
func requireResult(t testing.TB, step string, r rpcResult) {
	t.Helper()
	if r.Status != http.StatusOK || r.Error != nil || len(r.Result) == 0 || r.ParseErr != "" {
		t.Fatalf("%s: want a result, got HTTP %d error=%s parse=%q response=%s", step, r.Status, errorText(r), r.ParseErr, redactText(string(r.Response)))
	}
}

func errorText(r rpcResult) string {
	if r.Error == nil {
		return "<none>"
	}
	return r.Error.Data.Code + " " + string(r.Error.Data.Details)
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
