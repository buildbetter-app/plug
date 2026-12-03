package v1presence_test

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

	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// digest is a labelled physical readback of the durable store. Graph covers
// every table of the engine schema (enumerated, not listed by hand) except
// lease heartbeats, PostgreSQL lock placeholder rows and checkpoints;
// Protected covers the host-owned checkpoint keys under principal/ and
// presence/; Other covers every other checkpoint.
type digest struct {
	Graph     string `json:"graph"`
	Protected string `json:"protected"`
	Other     string `json:"other"`
	Head      string `json:"head"`
}

// Tables excluded from the graph digest: lease heartbeats, PostgreSQL lock
// placeholder rows (hashed lock keys inserted outside transactions) and the
// checkpoint plane, which is digested separately by key prefix.
var excludedTables = map[string]bool{"active_lease": true, "checkpoints": true, "lease": true, "locks": true, "sqlite_sequence": true}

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

func (h *host) sqlHandle() *sql.DB {
	h.t.Helper()
	var dsn string
	if h.e.name == "sqlite" {
		u := url.URL{Scheme: "file", Path: h.e.path, RawQuery: "mode=ro"}
		dsn = u.String()
	} else {
		dsn = h.e.dsn
	}
	db, err := sql.Open(h.e.sqlDriver, dsn)
	if err != nil {
		h.t.Fatal(err)
	}
	return db
}

// digest is labelled diagnostics/readback, never an assertion input that
// substitutes for the public route.
func (h *host) digest() digest {
	h.t.Helper()
	db := h.sqlHandle()
	defer db.Close()
	tables := h.graphTables(db)
	checkpoints := `SELECT key, generation, payload FROM checkpoints`
	if h.e.name == "postgres" {
		checkpoints = `SELECT convert_from(key, 'UTF8'), generation::text, payload FROM plug_postgres.checkpoints`
	}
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
	rows, err := db.QueryContext(h.ctx, checkpoints)
	if err != nil {
		h.t.Fatal(err)
	}
	var protected, other []string
	for rows.Next() {
		var key, generation string
		var payload []byte
		if err := rows.Scan(&key, &generation, &payload); err != nil {
			h.t.Fatal(err)
		}
		line := fmt.Sprintf("%s|%s|%x", key, generation, sha256.Sum256(payload))
		if strings.HasPrefix(key, "principal/") || strings.HasPrefix(key, "presence/") {
			protected = append(protected, line)
		} else {
			other = append(other, line)
		}
	}
	if err := rows.Err(); err != nil {
		h.t.Fatal(err)
	}
	_ = rows.Close()
	sort.Strings(protected)
	sort.Strings(other)
	p := sha256.Sum256([]byte(strings.Join(protected, "\n")))
	o := sha256.Sum256([]byte(strings.Join(other, "\n")))
	return digest{
		Graph: hex.EncodeToString(graph.Sum(nil)), Protected: hex.EncodeToString(p[:]), Other: hex.EncodeToString(o[:]),
		Head: h.meta().Head.String(),
	}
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

// graphUnchanged requires an unchanged graph plane (no head, changeset,
// version, receipt or record change) while protected checkpoints may change.
func (h *host) graphUnchanged(step string, before digest) digest {
	h.t.Helper()
	after := h.digest()
	if after.Graph != before.Graph || after.Head != before.Head || after.Other != before.Other {
		h.t.Fatalf("%s: graph plane changed: before=%+v after=%+v", step, before, after)
	}
	return after
}

// protectedChecksums lists the protected checkpoint keys and their
// generations (labelled readback, no payload bytes).
func (h *host) protectedKeys() map[string]string {
	h.t.Helper()
	db := h.sqlHandle()
	defer db.Close()
	query := `SELECT key, generation FROM checkpoints`
	if h.e.name == "postgres" {
		query = `SELECT convert_from(key, 'UTF8'), generation::text FROM plug_postgres.checkpoints`
	}
	rows, err := db.QueryContext(h.ctx, query)
	if err != nil {
		h.t.Fatal(err)
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var key, generation string
		if err := rows.Scan(&key, &generation); err != nil {
			h.t.Fatal(err)
		}
		if strings.HasPrefix(key, "principal/") || strings.HasPrefix(key, "presence/") {
			out[key] = generation
		}
	}
	return out
}

// evidence writes one cell's public-wire exchanges and labelled readback
// under TEST_UNDECLARED_OUTPUTS_DIR/v1-presence/<cell>/<engine>/.
type evidence struct {
	t     *testing.T
	dir   string
	cell  string
	eng   string
	mu    sync.Mutex
	steps int
	start time.Time
	// proof describes exactly which route each kind of step used.
	proof string
}

var credentialFields = regexp.MustCompile(`(?i)("(?:token|accessToken|access_token|refreshToken|apiKey|authorization|dsn|databaseUrl|secret)"[[:space:]]*:[[:space:]]*)"([^"\\]|\\.)*"`)
var connectionURLs = regexp.MustCompile(`(?i)(?:postgres(?:ql)?|sqlite|mysql)://[^"[:space:]]+`)

func newEvidence(t *testing.T, cell, engineName string) *evidence {
	t.Helper()
	root := os.Getenv("TEST_UNDECLARED_OUTPUTS_DIR")
	if root == "" || !filepath.IsAbs(root) {
		root = t.TempDir()
		t.Logf("TEST_UNDECLARED_OUTPUTS_DIR unset; evidence for %s/%s goes to a temporary directory", cell, engineName)
	}
	dir := filepath.Join(root, "v1-presence", cell, engineName)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	ev := &evidence{t: t, dir: dir, cell: cell, eng: engineName, start: time.Now().UTC(), proof: "public-wire (every asserted step is a loopback HTTP JSON-RPC exchange; store readback is labelled)"}
	t.Cleanup(ev.finish)
	return ev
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

// redact removes credential-shaped values and connection strings; the SHA-256
// of the original bytes is kept so a redaction is detectable.
func redact(data []byte) []byte {
	out := credentialFields.ReplaceAll(data, []byte(`$1"<redacted>"`))
	out = connectionURLs.ReplaceAll(out, []byte("<redacted-url>"))
	return out
}

func (ev *evidence) host(address string, meta driver.Meta) {
	ev.append("hosts.jsonl", map[string]any{"cell": ev.cell, "engine": ev.eng, "listen": address, "store": meta.StoreID,
		"incarnation": meta.Incarnation, "head": meta.Head.String(), "route": "loopback-http-jsonrpc",
		"postgresContainer": containerFor(ev.eng), "postgresRunLabel": labelFor(ev.eng)})
}

func containerFor(engineName string) string {
	if engineName == "postgres" {
		return fixture.container
	}
	return ""
}

func labelFor(engineName string) string {
	if engineName == "postgres" {
		return fixture.runLabel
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
		"route": "POST /rpc/v1 (loopback)", "httpStatus": r.Status,
		"request": json.RawMessage(redact(r.Request)), "response": json.RawMessage(redact(r.Response)),
		"responseSha256": hex.EncodeToString(original[:]), "replayed": r.Replayed,
		"before": before, "after": after,
	})
}

// readback records labelled store readback (never a substitute for a
// public-route assertion).
func (ev *evidence) readback(step, label string, value any) {
	ev.append("readback.jsonl", map[string]any{"cell": ev.cell, "engine": ev.eng, "step": step, "label": "store readback: " + label, "value": value})
}

func (ev *evidence) finish() {
	status := "PASS"
	if ev.t.Failed() {
		status = "RED"
	}
	if ev.t.Skipped() {
		status = "NOT_RUN"
	}
	ev.append("summary.json", map[string]any{"cell": ev.cell, "engine": ev.eng, "status": status, "steps": ev.steps,
		"start": ev.start.Format(time.RFC3339Nano), "end": time.Now().UTC().Format(time.RFC3339Nano), "proof": ev.proof})
}
