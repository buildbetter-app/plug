package v1compose_test

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/publication"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// digest is a labelled physical readback of the durable store through a
// separate read-only handle. Graph covers every table of the engine schema
// (enumerated, not listed by hand) except lease heartbeats, PostgreSQL lock
// placeholder rows and checkpoints. Checkpoints are split into Protected
// (principal/ and presence/), Journal (the owner journal key) and Other.
type digest struct {
	Graph     string `json:"graph"`
	Protected string `json:"protected"`
	Journal   string `json:"journal"`
	Other     string `json:"other"`
	Head      string `json:"head"`
}

var excludedTables = map[string]bool{"active_lease": true, "checkpoints": true, "lease": true, "locks": true, "sqlite_sequence": true}

func (h *host) sqlHandle() *sql.DB {
	h.t.Helper()
	dsn := h.e.dsn
	if h.e.name == "sqlite" {
		u := url.URL{Scheme: "file", Path: h.e.dsn, RawQuery: "mode=ro"}
		dsn = u.String()
	}
	db, err := sql.Open(h.e.sqlDriver, dsn)
	if err != nil {
		h.t.Fatal(err)
	}
	return db
}

// graphTables enumerates every table of the engine's schema, so a new or
// derived table can never fall outside the zero-write proof.
func (h *host) graphTables(db *sql.DB) []string {
	h.t.Helper()
	query := `SELECT name FROM sqlite_master WHERE type = 'table'`
	prefix := ""
	if h.e.name == "postgres" {
		query = `SELECT table_name FROM information_schema.tables WHERE table_schema = 'plug_postgres' AND table_type = 'BASE TABLE'`
		prefix = "plug_postgres."
	}
	rows, err := db.QueryContext(h.ctx, query)
	if err != nil {
		h.t.Fatal(err)
	}
	defer rows.Close()
	var tables []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			h.t.Fatal(err)
		}
		if !excludedTables[name] {
			tables = append(tables, prefix+name)
		}
	}
	sort.Strings(tables)
	if len(tables) < 8 {
		h.t.Fatalf("schema enumeration found only %d tables", len(tables))
	}
	return tables
}

// digest is labelled diagnostics/readback, never an assertion input that
// substitutes for the public route.
func (h *host) digest() digest {
	h.t.Helper()
	db := h.sqlHandle()
	defer db.Close()
	tables := h.graphTables(db)
	graph := sha256.New()
	for _, table := range tables {
		rows, err := db.QueryContext(h.ctx, "SELECT * FROM "+table)
		if err != nil {
			h.t.Fatalf("digest %s: %v", table, err)
		}
		lines, err := rowLines(rows)
		if err != nil {
			h.t.Fatalf("digest %s: %v", table, err)
		}
		fmt.Fprintf(graph, "%s\n%s\n", table, strings.Join(lines, "\n"))
	}
	buckets := map[string][]string{}
	for key, line := range h.checkpointLines(db) {
		bucket := "other"
		switch {
		case strings.HasPrefix(key, "principal/") || strings.HasPrefix(key, "presence/"):
			bucket = "protected"
		case key == journalKey:
			bucket = "journal"
		}
		buckets[bucket] = append(buckets[bucket], line)
	}
	sum := func(bucket string) string {
		lines := buckets[bucket]
		sort.Strings(lines)
		s := sha256.Sum256([]byte(strings.Join(lines, "\n")))
		return hex.EncodeToString(s[:])
	}
	// The head comes from the raw store handle, outside the instrumented
	// wrapper, so readback never counts as a host store call.
	return digest{Graph: hex.EncodeToString(graph.Sum(nil)), Protected: sum("protected"), Journal: sum("journal"), Other: sum("other"), Head: h.meta().Head.String()}
}

// checkpointLines returns key -> "key|generation|sha256(payload)".
func (h *host) checkpointLines(db *sql.DB) map[string]string {
	h.t.Helper()
	query := `SELECT key, generation, payload FROM checkpoints`
	if h.e.name == "postgres" {
		query = `SELECT convert_from(key, 'UTF8'), generation::text, payload FROM plug_postgres.checkpoints`
	}
	rows, err := db.QueryContext(h.ctx, query)
	if err != nil {
		h.t.Fatal(err)
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var key, generation string
		var payload []byte
		if err := rows.Scan(&key, &generation, &payload); err != nil {
			h.t.Fatal(err)
		}
		out[key] = fmt.Sprintf("%s|%s|%x", key, generation, sha256.Sum256(payload))
	}
	if err := rows.Err(); err != nil {
		h.t.Fatal(err)
	}
	return out
}

// protectedKeys lists the protected checkpoint keys and their generations
// (labelled readback, no payload bytes).
func (h *host) protectedKeys() map[string]string {
	h.t.Helper()
	db := h.sqlHandle()
	defer db.Close()
	out := map[string]string{}
	for key, line := range h.checkpointLines(db) {
		if strings.HasPrefix(key, "principal/") || strings.HasPrefix(key, "presence/") {
			parts := strings.SplitN(line, "|", 3)
			out[key] = parts[1]
		}
	}
	return out
}

func rowLines(rows *sql.Rows) ([]string, error) {
	defer rows.Close()
	columns, err := rows.Columns()
	if err != nil {
		return nil, err
	}
	var lines []string
	for rows.Next() {
		values := make([]any, len(columns))
		pointers := make([]any, len(columns))
		for i := range values {
			pointers[i] = &values[i]
		}
		if err := rows.Scan(pointers...); err != nil {
			return nil, err
		}
		parts := make([]string, len(values))
		for i, v := range values {
			switch x := v.(type) {
			case []byte:
				parts[i] = "b:" + hex.EncodeToString(x)
			case time.Time:
				parts[i] = "t:" + x.UTC().Format(time.RFC3339Nano)
			case nil:
				parts[i] = "null"
			default:
				parts[i] = fmt.Sprintf("%T:%v", x, x)
			}
		}
		lines = append(lines, strings.Join(parts, "|"))
	}
	sort.Strings(lines)
	return lines, rows.Err()
}

// conserve requires that a public step changed no durable state at all.
func (h *host) conserve(step string, before digest) {
	h.t.Helper()
	if after := h.digest(); after != before {
		h.t.Fatalf("%s: durable state changed: before=%+v after=%+v", step, before, after)
	}
}

// nothingPublished requires an unchanged graph plane and unchanged protected
// records; the owner journal may change (a stop or a term transition).
func (h *host) nothingPublished(step string, before digest) digest {
	h.t.Helper()
	after := h.digest()
	if after.Graph != before.Graph || after.Head != before.Head || after.Protected != before.Protected || after.Other != before.Other {
		h.t.Fatalf("%s: a protected or graph publication happened: before=%+v after=%+v", step, before, after)
	}
	return after
}

// graphUnchanged requires an unchanged graph plane while protected
// checkpoints may change.
func (h *host) graphUnchanged(step string, before digest) digest {
	h.t.Helper()
	after := h.digest()
	if after.Graph != before.Graph || after.Head != before.Head || after.Other != before.Other {
		h.t.Fatalf("%s: graph plane changed: before=%+v after=%+v", step, before, after)
	}
	return after
}

// evidence writes one cell's public-wire exchanges, labelled readback, the
// fence trace and the instrumented store log under
// TEST_UNDECLARED_OUTPUTS_DIR/v1-compose/<cell>/<engine>/.
type evidence struct {
	t      *testing.T
	dir    string
	cell   string
	eng    string
	mu     sync.Mutex
	steps  int
	start  time.Time
	proof  string
	trace  *publication.Recorder
	stores []*instrStore
	// transients lists every transient refusal the harness retried, re-drove
	// or handed back (callToken, C4's own call and re-drive), in order;
	// summary.json reports them with a count per kind.
	transients []map[string]any
}

// transient records one transient refusal of kind at step; finish writes the
// list and a count per kind to summary.json.
func (ev *evidence) transient(kind, step string, detail map[string]any) {
	ev.mu.Lock()
	defer ev.mu.Unlock()
	ev.transients = append(ev.transients, map[string]any{"kind": kind, "step": step, "detail": detail})
}

// transientCounts counts the recorded transients per kind.
func (ev *evidence) transientCounts() map[string]int {
	ev.mu.Lock()
	defer ev.mu.Unlock()
	counts := map[string]int{}
	for _, record := range ev.transients {
		counts[record["kind"].(string)]++
	}
	return counts
}

var credentialFields = regexp.MustCompile(`(?i)("(?:token|accessToken|access_token|refreshToken|apiKey|authorization|dsn|databaseUrl|secret|statusSecret)"[[:space:]]*:[[:space:]]*)"([^"\\]|\\.)*"`)
var connectionURLs = regexp.MustCompile(`(?i)(?:postgres(?:ql)?|sqlite|mysql)://[^"[:space:]]+`)

func newEvidence(t *testing.T, cell, engineName string) *evidence {
	t.Helper()
	root := os.Getenv("TEST_UNDECLARED_OUTPUTS_DIR")
	if root == "" || !filepath.IsAbs(root) {
		root = t.TempDir()
		t.Logf("TEST_UNDECLARED_OUTPUTS_DIR unset; evidence for %s/%s goes to a temporary directory", cell, engineName)
	}
	dir := filepath.Join(root, "v1-compose", cell, engineName)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	ev := &evidence{t: t, dir: dir, cell: cell, eng: engineName, start: time.Now().UTC(),
		proof: "public-wire (every asserted step is a loopback HTTP JSON-RPC exchange with the composed owner host; store readback, fence trace and store-call log are labelled)"}
	t.Cleanup(ev.finish)
	return ev
}

func (ev *evidence) attachTrace(record *publication.Recorder) { ev.trace = record }

// wrappers returns every instrumented store the cell created.
func (ev *evidence) wrappers() []*instrStore {
	ev.mu.Lock()
	defer ev.mu.Unlock()
	return append([]*instrStore(nil), ev.stores...)
}

// requireNoViolations requires that no wrapper the cell created recorded an
// unacknowledged store-level call inside a write transaction.
func (h *host) requireNoViolations() {
	h.t.Helper()
	for i, store := range h.ev.wrappers() {
		if extra := store.unacknowledged(); len(extra) != 0 {
			h.t.Fatalf("store wrapper %d recorded store-level calls inside write transactions: %+v", i+1, extra)
		}
	}
}

func (ev *evidence) attachStore(store *instrStore) {
	ev.mu.Lock()
	defer ev.mu.Unlock()
	ev.stores = append(ev.stores, store)
}

func (ev *evidence) append(file string, value any) {
	ev.mu.Lock()
	defer ev.mu.Unlock()
	data, err := json.Marshal(value)
	if err != nil {
		ev.t.Error(err)
		return
	}
	data = redact(data)
	f, err := os.OpenFile(filepath.Join(ev.dir, file), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		ev.t.Error(err)
		return
	}
	defer f.Close()
	if _, err := f.Write(append(data, '\n')); err != nil {
		ev.t.Error(err)
	}
}

func (ev *evidence) write(file string, value any) {
	data, err := json.MarshalIndent(value, "", " ")
	if err != nil {
		ev.t.Error(err)
		return
	}
	if err := os.WriteFile(filepath.Join(ev.dir, file), redact(data), 0o600); err != nil {
		ev.t.Error(err)
	}
}

// redact removes credential-shaped values and connection strings.
func redact(data []byte) []byte {
	out := credentialFields.ReplaceAll(data, []byte(`$1"<redacted>"`))
	return connectionURLs.ReplaceAll(out, []byte("<redacted-url>"))
}

func (ev *evidence) host(address string, meta driver.Meta) {
	ev.append("hosts.jsonl", map[string]any{"cell": ev.cell, "engine": ev.eng, "listen": address, "store": meta.StoreID,
		"incarnation": meta.Incarnation, "head": meta.Head.String(), "route": "loopback-http-jsonrpc (owner public handler)",
		"postgresContainer": containerFor(ev.eng)})
}

func containerFor(engineName string) string {
	if engineName == "postgres" {
		return postgresContainer
	}
	return ""
}

func (ev *evidence) wire(step, who, method string, r reply, before, after digest) {
	ev.mu.Lock()
	ev.steps++
	n := ev.steps
	ev.mu.Unlock()
	original := sha256.Sum256(r.Response)
	ev.append("wire.jsonl", map[string]any{
		"n": n, "cell": ev.cell, "engine": ev.eng, "step": step, "caller": who, "method": method,
		"route": "POST /rpc/v1 (loopback, owner public handler)", "httpStatus": r.Status,
		"request": json.RawMessage(redact(r.Request)), "response": json.RawMessage(redact(r.Response)),
		"responseSha256": hex.EncodeToString(original[:]), "before": before, "after": after,
	})
}

// readback records labelled store readback (never a substitute for a
// public-route assertion).
func (ev *evidence) readback(step, label string, value any) {
	ev.append("readback.jsonl", map[string]any{"cell": ev.cell, "engine": ev.eng, "step": step, "label": "store readback: " + label, "value": value})
}

func (ev *evidence) finish() {
	if ev.trace != nil {
		ev.write("trace.json", ev.trace.Events())
	}
	var logs []storeLog
	for i, store := range ev.stores {
		logs = append(logs, store.log())
		// Every wrapper the cell created, not only the last one, must end
		// with no store-level call inside a write transaction beyond the
		// violations a control deliberately provoked and acknowledged.
		if extra := store.unacknowledged(); len(extra) != 0 {
			ev.t.Errorf("store wrapper %d recorded store-level calls inside write transactions: %+v", i+1, extra)
		}
	}
	if len(logs) != 0 {
		ev.write("store.json", logs)
	}
	status := "PASS"
	if ev.t.Failed() {
		status = "RED"
	}
	if ev.t.Skipped() {
		status = "NOT_RUN"
	}
	counts := ev.transientCounts()
	ev.mu.Lock()
	transients := append([]map[string]any{}, ev.transients...)
	ev.mu.Unlock()
	ev.append("summary.json", map[string]any{"cell": ev.cell, "engine": ev.eng, "status": status, "steps": ev.steps,
		"start": ev.start.Format(time.RFC3339Nano), "end": time.Now().UTC().Format(time.RFC3339Nano), "proof": ev.proof,
		"transientCounts": counts, "transients": transients})
}
