package v1vertical_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/server/transport/httpjson"
)

type object = map[string]any

func check(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func marshal(t testing.TB, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	check(t, err)
	return b
}

func digestBytes(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// Evidence keeps exact bytes unless a credential-bearing field or connection
// URL must be redacted. Redactions record the SHA-256 of the original value;
// assertions always use the original bytes held in memory.
var credentialFields = regexp.MustCompile(`(?i)("(?:token|accessToken|refreshToken|apiKey|authorization|dsn|databaseUrl|password|secret|privateKey|seed)"[[:space:]]*:[[:space:]]*)"([^"\\]|\\.)*"`)
var connectionURLs = regexp.MustCompile(`(?i)(?:postgres(?:ql)?|sqlite|mysql)://[^"[:space:]]+`)

// recorder owns one cell's evidence directory and literal statuses. Every
// cell starts NOT_RUN; only an executed subtest can turn it PASS or RED.
type recorder struct {
	t        *testing.T
	dir      string
	engine   string
	mu       sync.Mutex
	statuses map[string]object
}

func newRecorder(t *testing.T, engine string, cells ...string) *recorder {
	t.Helper()
	for _, name := range []string{"PLUG_SERVER", "PLUG_TOKEN", "PLUG_LEDGER_SCOPE"} {
		t.Setenv(name, "")
		check(t, os.Unsetenv(name))
	}
	root := os.Getenv("TEST_UNDECLARED_OUTPUTS_DIR")
	if !filepath.IsAbs(root) {
		t.Fatal("TEST_UNDECLARED_OUTPUTS_DIR must name an absolute evidence directory")
	}
	r := &recorder{t: t, engine: engine, dir: filepath.Join(root, "v1-vertical", engine), statuses: map[string]object{}}
	check(t, os.MkdirAll(r.dir, 0o700))
	for _, cell := range cells {
		r.statuses[cell] = object{"status": "NOT_RUN", "reason": "scenario did not reach this cell"}
	}
	t.Cleanup(func() { r.save("cells.json", r.statuses) })
	return r
}

func (r *recorder) save(name string, data any) {
	r.t.Helper()
	check(r.t, os.WriteFile(filepath.Join(r.dir, name), append(marshal(r.t, data), '\n'), 0o600))
}

func (r *recorder) append(name string, data any) {
	r.mu.Lock()
	defer r.mu.Unlock()
	h, err := os.OpenFile(filepath.Join(r.dir, name), os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	check(r.t, err)
	_, err = h.Write(append(marshal(r.t, data), '\n'))
	closeErr := h.Close()
	check(r.t, err)
	check(r.t, closeErr)
}

func (r *recorder) redact(cell, step, field string, original []byte) []byte {
	redacted := credentialFields.ReplaceAll(original, []byte(`${1}"<redacted>"`))
	redacted = connectionURLs.ReplaceAll(redacted, []byte("<redacted>"))
	if !bytes.Equal(redacted, original) {
		r.append("redactions.jsonl", object{"cell": cell, "step": step, "field": field, "original_sha256": digestBytes(original)})
	}
	return redacted
}

// cell runs one predeclared cell as a subtest and records its literal status.
func (r *recorder) cell(id, route string, run func(t *testing.T)) bool {
	r.mu.Lock()
	if _, ok := r.statuses[id]; !ok {
		r.mu.Unlock()
		r.t.Fatalf("cell %s was not predeclared", id)
	}
	r.mu.Unlock()
	start := time.Now().UTC()
	ok := r.t.Run(id, run)
	status := "PASS"
	if !ok {
		status = "RED"
	}
	r.mu.Lock()
	r.statuses[id] = object{"status": status, "proof": "public-wire", "route": route, "utc_start": start.Format(time.RFC3339Nano), "utc_end": time.Now().UTC().Format(time.RFC3339Nano)}
	r.mu.Unlock()
	return ok
}

func (r *recorder) notRun(id, reason string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.statuses[id] = object{"status": "NOT_RUN", "reason": reason}
}

// rpcClient sends exact JSON-RPC bytes to the public HTTP route and records
// request and response bytes. Authorization headers are never recorded.
type rpcClient struct {
	rec  *recorder
	base string
	http *http.Client
}

type rpcResult struct {
	Status   int
	Request  []byte
	Response []byte
	Result   json.RawMessage
	Error    *struct {
		Code    int             `json:"code"`
		Message string          `json:"message"`
		Data    json.RawMessage `json:"data"`
	}
	Meta struct {
		Replayed bool `json:"replayed"`
	} `json:"_meta"`
	ErrorCode string
}

func (c *rpcClient) call(t testing.TB, ctx context.Context, cell, step, token, method string, params object) rpcResult {
	t.Helper()
	request := marshal(t, object{"jsonrpc": "2.0", "id": step, "method": method, "params": params})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+httpjson.Path, bytes.NewReader(request))
	check(t, err)
	req.Header.Set("Plug-RPC", "1")
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	started := time.Now().UTC()
	res, err := c.http.Do(req)
	check(t, err)
	response, err := io.ReadAll(res.Body)
	check(t, err)
	check(t, res.Body.Close())
	out := rpcResult{Status: res.StatusCode, Request: request, Response: response}
	var packet struct {
		Result json.RawMessage `json:"result"`
		Error  *struct {
			Code    int             `json:"code"`
			Message string          `json:"message"`
			Data    json.RawMessage `json:"data"`
		} `json:"error"`
	}
	_ = json.Unmarshal(response, &packet)
	out.Result, out.Error = packet.Result, packet.Error
	if out.Error != nil {
		var data struct {
			Code string `json:"code"`
		}
		_ = json.Unmarshal(out.Error.Data, &data)
		out.ErrorCode = data.Code
	}
	var meta struct {
		Meta struct {
			Replayed bool `json:"replayed"`
		} `json:"_meta"`
	}
	if len(out.Result) != 0 {
		_ = json.Unmarshal(out.Result, &meta)
		out.Meta.Replayed = meta.Meta.Replayed
	}
	c.rec.append("wire.jsonl", object{
		"cell": cell, "step": step, "method": method, "http_status": res.StatusCode,
		"utc": started.Format(time.RFC3339Nano), "elapsed_ns": time.Since(started).Nanoseconds(),
		"request_bytes": c.rec.redact(cell, step, "request", request),
		"response_bytes": c.rec.redact(cell, step, "response", response),
		"request_sha256": digestBytes(request), "response_sha256": digestBytes(response),
		"error_code": out.ErrorCode,
	})
	return out
}

// storeDigest hashes every durable table of the engine through a separate
// read-only connection. It is labelled readback, never a substitute for wire.
type storeDigest struct {
	Head     string            `json:"head"`
	Digest   string            `json:"digest"`
	Tables   map[string]string `json:"tables"`
	Receipts int               `json:"receipts"`
	Records  int               `json:"records"`
}

var sqliteTables = []string{
	"SELECT * FROM meta",
	"SELECT * FROM records ORDER BY key",
	"SELECT * FROM versions ORDER BY key, rev",
	"SELECT * FROM changesets ORDER BY rev",
	"SELECT * FROM key_history ORDER BY key, rev",
	"SELECT * FROM checkpoints ORDER BY key",
	"SELECT * FROM allocator_states ORDER BY prefix",
	"SELECT * FROM replays ORDER BY scope",
}

var postgresTables = []string{
	"SELECT * FROM plug_postgres.meta ORDER BY singleton",
	"SELECT * FROM plug_postgres.records ORDER BY key",
	"SELECT * FROM plug_postgres.versions ORDER BY key, revision",
	"SELECT * FROM plug_postgres.changesets ORDER BY revision",
	"SELECT * FROM plug_postgres.states ORDER BY key, revision",
	"SELECT * FROM plug_postgres.checkpoints ORDER BY key",
	"SELECT * FROM plug_postgres.allocator_states ORDER BY prefix",
	"SELECT * FROM plug_postgres.receipts ORDER BY scope",
}

func readStoreDigest(t testing.TB, ctx context.Context, db *sql.DB, engineName string) storeDigest {
	t.Helper()
	queries := sqliteTables
	if engineName == "postgres" {
		queries = postgresTables
	}
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	check(t, err)
	defer tx.Rollback()
	total := sha256.New()
	out := storeDigest{Tables: map[string]string{}}
	for _, query := range queries {
		rows, err := tx.QueryContext(ctx, query)
		check(t, err)
		cols, err := rows.Columns()
		check(t, err)
		table := sha256.New()
		count := 0
		for rows.Next() {
			v := make([]any, len(cols))
			dest := make([]any, len(cols))
			for i := range v {
				dest[i] = &v[i]
			}
			check(t, rows.Scan(dest...))
			line := append(marshal(t, v), '\n')
			_, _ = table.Write(line)
			_, _ = total.Write(line)
			count++
		}
		check(t, rows.Err())
		check(t, rows.Close())
		_, _ = total.Write([]byte(query + "\n"))
		out.Tables[query] = hex.EncodeToString(table.Sum(nil))
		switch query {
		case sqliteTables[1], postgresTables[1]:
			out.Records = count
		case sqliteTables[7], postgresTables[7]:
			out.Receipts = count
		}
	}
	check(t, tx.Commit())
	out.Digest = hex.EncodeToString(total.Sum(nil))
	return out
}

func sortedKeys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
