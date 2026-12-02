package semantic_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/api/wire"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/pipeline"
	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/internal/integration/ontologyv0pg/b14pg/pgfixture"
	"github.com/buildbetter-app/plugs/internal/plugins/authnapikey"
	"github.com/buildbetter-app/plugs/internal/server/authn"
	"github.com/buildbetter-app/plugs/internal/server/rpc"
	"github.com/buildbetter-app/plugs/internal/server/transport/httpjson"
	"github.com/buildbetter-app/plugs/internal/storage/conformance"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/buildbetter-app/plugs/internal/storage/postgres"
)

func TestMain(m *testing.M) {
	os.Exit(pgfixture.Run(m, "plug-swarm-v0-semantic-"))
}

type object = map[string]any

var anonymous = model.PrincipalRef{Kind: "anonymous", ID: "anonymous"}

func ref(id string) model.Ref { return model.RefByID(id, model.Natural64(0)) }
func key(label string) string { sum := sha256.Sum256([]byte(label)); return hex.EncodeToString(sum[:]) }

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func equal(t *testing.T, what string, got, want any) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Errorf("%s = %#v, want %#v", what, got, want)
	}
}

func marshal(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	check(t, err)
	return raw
}

func decode(t *testing.T, raw []byte, v any) {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	check(t, dec.Decode(v))
}

type receipt struct {
	Scope                 string
	Expires               time.Time
	Value                 []byte
	Revision, RequestHash string
	Response, Changeset   []byte
	Finalized, Pending    bool
	Post                  []byte
}

type snapshot struct {
	head     uint64
	digest   string
	history  []model.Changeset
	receipts map[string]receipt
}

type recorder struct {
	t        *testing.T
	ctx      context.Context
	dir      string
	cell     string
	subcell  string
	statuses map[string]object
	digests  []object
}

func recordCell(t *testing.T, cell, letters string) *recorder {
	t.Helper()
	for _, name := range []string{"PLUG_SERVER", "PLUG_TOKEN", "PLUG_LEDGER_SCOPE"} {
		check(t, os.Unsetenv(name))
	}
	root := os.Getenv("TEST_UNDECLARED_OUTPUTS_DIR")
	if !filepath.IsAbs(root) {
		t.Fatal("TEST_UNDECLARED_OUTPUTS_DIR must name an absolute evidence directory")
	}
	t.Setenv("HOME", t.TempDir())
	t.Chdir(t.TempDir())
	r := &recorder{t: t, ctx: context.Background(), cell: cell, dir: filepath.Join(root, "v0-pg-semantic", cell), statuses: map[string]object{}, digests: []object{}}
	check(t, os.MkdirAll(r.dir, 0700))
	for _, f := range []string{"raw-steps.jsonl", "normalized-steps.jsonl"} {
		check(t, os.WriteFile(filepath.Join(r.dir, f), nil, 0600))
	}
	for _, c := range letters {
		r.statuses[cell+"."+string(c)] = object{"status": "NOT_RUN", "reason": "scenario did not reach this assertion"}
	}
	t.Cleanup(func() {
		r.save("state-digests.json", r.digests)
		r.save("cell-summary.json", r.statuses)
	})
	return r
}

func (r *recorder) save(name string, data any) {
	r.t.Helper()
	check(r.t, os.WriteFile(filepath.Join(r.dir, name), append(marshal(r.t, data), '\n'), 0600))
}

func (r *recorder) append(name string, data any) {
	r.t.Helper()
	h, err := os.OpenFile(filepath.Join(r.dir, name), os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0600)
	check(r.t, err)
	_, err = h.Write(append(marshal(r.t, data), '\n'))
	closeErr := h.Close()
	check(r.t, err)
	check(r.t, closeErr)
}

func (r *recorder) notRun(letters, reason string) {
	for _, letter := range letters {
		r.statuses[r.cell+"."+string(letter)] = object{"status": "NOT_RUN", "reason": reason}
	}
}

func (r *recorder) sub(letter, route string, run func()) {
	parent := r.t
	id := r.cell + "." + letter
	ok := parent.Run(letter, func(t *testing.T) {
		r.t, r.subcell = t, id
		defer func() { r.t, r.subcell = parent, "" }()
		run()
	})
	status := "PASS"
	if !ok {
		status = "RED"
	}
	r.statuses[id] = object{"status": status, "proof": "public-wire", "route": route}
}

type host struct {
	*recorder
	dsn, database, project string
	fixture                pgfixture.Identity
	source                 model.Ref
	store                  driver.Store
	lease                  driver.ActiveLease
	sql                    *sql.DB
	api                    *httptest.Server
	keys                   *authnapikey.Provider
	authzInstalled         bool
	route                  string
	bind                   func()
	logical                map[string]string
	clock                  time.Time
	nextID                 int
}

func newHost(r *recorder, project, source string, src service.OntologySource) *host {
	r.t.Helper()
	dsn, database := pgfixture.Database(r.t, "v0_semantic_")
	h := &host{recorder: r, dsn: dsn, database: database, project: project, source: ref(source), logical: map[string]string{}, clock: time.Date(2026, 11, 10, 9, 0, 0, 0, time.UTC)}
	h.open()
	r.t.Cleanup(h.close)
	body, err := service.MarshalOntologySource(src)
	check(r.t, err)
	h.seed(h.source, "ontology", body)
	return h
}

func (h *host) open() {
	h.t.Helper()
	var err error
	h.store, err = (postgres.Driver{}).Open(h.ctx, driver.Config{DSN: h.dsn})
	check(h.t, err)
	h.lease, err = h.store.Lease(h.ctx, "v0-pg-semantic", driver.LeaseTTL)
	check(h.t, err)
	h.sql, err = sql.Open("pgx", h.dsn)
	check(h.t, err)
	id := pgfixture.Attest(h.t, h.dsn, h.database)
	if h.fixture.ContainerID != "" && id != h.fixture {
		h.t.Fatal("physical reopen changed the PostgreSQL fixture identity")
	}
	h.fixture = id
	h.append("fixtures.jsonl", object{"cell": h.subcell, "identity": id})
	h.save("versions.json", object{"go": runtime.Version(), "postgres": id.Version, "driver": "github.com/jackc/pgx/v5", "driver_version": "v5.12.0"})
}

func (h *host) seed(id model.Ref, kind string, body []byte) {
	h.t.Helper()
	_, err := conformance.Seed(h.ctx, h.store, h.lease, driver.ChangesetHeader{Principal: model.PrincipalRef{Kind: "system", ID: "v0-configuration-fixture"}},
		[]conformance.FixtureChange{{Ref: id, Kind: kind, Op: model.OpCreate, Body: body}})
	check(h.t, err)
}

func (h *host) stopRoute() {
	if h.api != nil {
		h.api.Close()
		h.api = nil
	}
	h.keys = nil
}

func (h *host) close() {
	h.stopRoute()
	if h.sql != nil {
		check(h.t, h.sql.Close())
		h.sql = nil
	}
	if h.lease != nil {
		check(h.t, h.lease.Release(h.ctx))
		h.lease = nil
	}
	if h.store != nil {
		check(h.t, h.store.Close())
		h.store = nil
	}
}

func (h *host) meta() driver.Meta {
	h.t.Helper()
	m, err := h.store.Meta(h.ctx)
	check(h.t, err)
	return m
}

func (h *host) reader() driver.Reader {
	h.t.Helper()
	r, err := h.store.Read(h.ctx, driver.View{Incarnation: h.meta().Incarnation})
	check(h.t, err)
	return r
}

func (h *host) reopen(step string) {
	h.t.Helper()
	before := h.state()
	h.close()
	h.open()
	h.bind()
	after := h.state()
	h.conserve(step, "cold-reopen", before, after)
}

func (h *host) listen(handler http.Handler, route string) {
	h.t.Helper()
	h.api = httptest.NewServer(handler)
	addr, ok := h.api.Listener.Addr().(*net.TCPAddr)
	if !ok || !addr.IP.IsLoopback() || h.meta().StoreID == "" {
		h.t.Fatal("expected an attested PostgreSQL store and an owned loopback listener")
	}
	h.route = route
	h.append("hosts.jsonl", object{"route": route, "store_id": h.meta().StoreID, "incarnation": h.meta().Incarnation, "listen": addr.String()})
}

func (h *host) bindRPC(domain rpc.Service, authenticated bool, route string) {
	h.t.Helper()
	reg, err := rpc.NewRegistry()
	check(h.t, err)
	check(h.t, rpc.BindService(reg, domain))
	h.startRPC(reg, authenticated, route)
}

func (h *host) startRPC(reg *rpc.Registry, authenticated bool, route string) {
	h.t.Helper()
	mode := "anonymous"
	cfg := authn.Config{}
	if authenticated {
		mode = "authenticated"
		cfg.Provider = h.keys
		cfg.AuthorizationInstalled = func() bool { return h.authzInstalled }
	}
	m := h.meta()
	server, err := rpc.New(reg, rpc.Config{DefaultProject: h.project, Incarnation: m.Incarnation, OntologyRevision: model.Natural64(1), AuthMode: mode})
	check(h.t, err)
	a, err := authn.New(cfg)
	check(h.t, err)
	handler, err := httpjson.New(server, a, httpjson.Config{})
	check(h.t, err)
	h.listen(handler, route)
}

func (h *host) sourceOntology(options ...service.OntologyOption) *service.Ontology {
	h.t.Helper()
	r := h.reader()
	defer r.Close()
	rows, err := r.Get(h.ctx, []driver.Ref{h.source})
	check(h.t, err)
	if len(rows) != 1 {
		h.t.Fatal("protected catalog missing")
	}
	src, err := service.DecodeOntologySource(rows[0].Body)
	check(h.t, err)
	snapshot, problems := ontology.Compile(src.Base, src.Overlays, src.Plugins)
	if len(problems) != 0 {
		h.t.Fatal(problems)
	}
	return service.NewOntology(snapshot.Effective, options...)
}

func (h *host) writerOptions(o *service.Ontology) []pipeline.Option {
	return []pipeline.Option{
		pipeline.WithOntology(o),
		pipeline.WithOntologyAudit(service.NewTrackedOntologyAudit(service.StaticOntologySource(h.source))),
		pipeline.WithClock(func() time.Time { return h.clock }),
		pipeline.WithIDGenerator(func() (string, error) {
			h.nextID++
			return fmt.Sprintf("semantic-%06d", h.nextID), nil
		}),
	}
}

func (h *host) stock(o *service.Ontology, options ...service.Option) *service.Service {
	w := pipeline.New(h.store, h.lease, h.writerOptions(o)...)
	return service.New(h.store, h.lease, w, append([]service.Option{service.WithOntology(o), service.WithClock(func() time.Time { return h.clock })}, options...)...)
}

// The SQL snapshot is diagnostic. It hashes complete persisted rows for
// records, versions, history, receipts and checkpoints without changing them.
func (h *host) state() snapshot {
	h.t.Helper()
	queries := []string{
		"SELECT * FROM plug_postgres.meta ORDER BY singleton",
		"SELECT * FROM plug_postgres.records ORDER BY key",
		"SELECT * FROM plug_postgres.versions ORDER BY key, revision",
		"SELECT * FROM plug_postgres.changesets ORDER BY revision",
		"SELECT * FROM plug_postgres.states ORDER BY key, revision",
		"SELECT * FROM plug_postgres.checkpoints ORDER BY key",
		"SELECT * FROM plug_postgres.allocator_states ORDER BY prefix",
		"SELECT * FROM plug_postgres.receipts ORDER BY scope",
	}
	hash := sha256.New()
	tx, err := h.sql.BeginTx(h.ctx, &sql.TxOptions{ReadOnly: true})
	check(h.t, err)
	defer tx.Rollback()
	for _, query := range queries {
		rows, err := tx.QueryContext(h.ctx, query)
		check(h.t, err)
		cols, err := rows.Columns()
		check(h.t, err)
		for rows.Next() {
			v := make([]any, len(cols))
			dest := make([]any, len(cols))
			for i := range v {
				dest[i] = &v[i]
			}
			check(h.t, rows.Scan(dest...))
			_, _ = hash.Write(append(marshal(h.t, v), '\n'))
		}
		check(h.t, rows.Err())
		check(h.t, rows.Close())
		_, _ = hash.Write([]byte(query + "\n"))
	}
	s := snapshot{digest: hex.EncodeToString(hash.Sum(nil)), receipts: map[string]receipt{}}
	rows, err := tx.QueryContext(h.ctx, "SELECT scope, expires, revision::text, value, finalized, post FROM plug_postgres.receipts ORDER BY scope")
	check(h.t, err)
	for rows.Next() {
		var v receipt
		var scope []byte
		check(h.t, rows.Scan(&scope, &v.Expires, &v.Revision, &v.Value, &v.Finalized, &v.Post))
		v.Scope = string(scope)
		// Retain the encoded PostgreSQL receipt as the exact C2 bytes. Decode
		// its public result and changeset fields for the shared assertions.
		var value struct {
			RequestHash     string
			Commit          json.RawMessage
			Changeset       json.RawMessage
			ResponsePending bool
		}
		check(h.t, json.Unmarshal(v.Value, &value))
		v.RequestHash, v.Response, v.Changeset, v.Pending = value.RequestHash, value.Commit, value.Changeset, value.ResponsePending
		s.receipts[v.Scope] = v
	}
	check(h.t, rows.Err())
	check(h.t, rows.Close())
	check(h.t, tx.Commit())
	s.head, err = h.meta().Head.Uint64()
	check(h.t, err)
	r := h.reader()
	defer r.Close()
	s.history, err = r.Changesets(h.ctx, nil, 1000)
	check(h.t, err)
	if len(s.history) >= 1000 {
		h.t.Fatal("diagnostic history was truncated")
	}
	return s
}

func (h *host) conserve(step, phase string, before, after snapshot) {
	h.t.Helper()
	h.digests = append(h.digests, object{"cell": h.subcell, "step": step, "phase": phase, "before": before.digest, "after": after.digest})
	equal(h.t, step+" complete state digest", after.digest, before.digest)
}

// Preserve exact bytes unless an evidence exclusion requires redaction.
// The assertions still compare original values in memory.
var credentialFields = regexp.MustCompile(`(?i)("(?:token|accessToken|refreshToken|apiKey|authorization|dsn|databaseUrl)"[[:space:]]*:[[:space:]]*)"([^"\\]|\\.)*"`)
var connectionURLs = regexp.MustCompile(`(?i)(?:postgres(?:ql)?|sqlite|mysql)://[^"[:space:]]+`)

func (h *host) evidenceBytes(step, field string, original []byte) []byte {
	redacted := credentialFields.ReplaceAll(original, []byte(`${1}"<redacted>"`))
	redacted = connectionURLs.ReplaceAll(redacted, []byte("<redacted>"))
	if !bytes.Equal(redacted, original) {
		sum := sha256.Sum256(original)
		h.append("redactions.jsonl", object{"cell": h.subcell, "step": step, "field": field, "original_sha256": hex.EncodeToString(sum[:])})
	}
	return redacted
}

type expectation struct {
	code, guard string
	events      []model.DurableEventType
	original    *observation
}

type observation struct {
	Result  json.RawMessage
	Error   *wire.Error
	Meta    struct{ Replayed bool } `json:"_meta"`
	Receipt *receipt
	Entries []model.Changeset
	IDs     []string
}

// A call's label identifies a step. Replays and corrected requests pass the
// original key explicitly. Only request bodies are retained, never headers.
func (h *host) call(step string, by model.PrincipalRef, method string, params object, k, credential, created string, want expectation) observation {
	h.t.Helper()
	before := h.state()
	meta := object{"project": h.project}
	if k != "" {
		meta["idempotencyKey"], meta["return"] = k, "full"
	}
	envelope := object{"_meta": meta}
	for name, value := range params {
		envelope[name] = value
	}
	request := marshal(h.t, object{"jsonrpc": "2.0", "id": step, "method": method, "params": envelope})
	token := ""
	if credential == "invalid" {
		token = "invalid-v0-fixture-credential"
	} else if credential != "missing" && by.Kind != "anonymous" {
		issued, err := h.keys.Issue(by, time.Now().Add(time.Hour))
		check(h.t, err)
		token = issued.Token
	}
	req, err := http.NewRequestWithContext(h.ctx, http.MethodPost, h.api.URL+httpjson.Path, bytes.NewReader(request))
	check(h.t, err)
	req.Header.Set("Plug-RPC", "1")
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	res, err := h.api.Client().Do(req)
	check(h.t, err)
	httpStatus := res.StatusCode
	response, err := io.ReadAll(res.Body)
	check(h.t, err)
	check(h.t, res.Body.Close())
	after := h.state()
	var out observation
	parseErr := json.Unmarshal(response, &out)
	if after.head >= before.head && len(after.history) >= len(before.history) {
		out.Entries = after.history[len(before.history):]
	}
	byKey, err := driver.PrincipalKey(by)
	check(h.t, err)
	scope := string(driver.ReceiptScopeKey(byKey, "", method, k))
	if got, ok := after.receipts[scope]; ok {
		out.Receipt = &got
	}

	if method == "bead.ready" || method == "gate.list" || method == "bead.list" {
		out.IDs = h.ids(out.Result)
	}
	safeRequest := h.evidenceBytes(step, "request_bytes", request)
	safeResponse := h.evidenceBytes(step, "response_bytes", response)
	var safeReceipt *receipt
	if out.Receipt != nil {
		detached := *out.Receipt
		detached.Value = h.evidenceBytes(step, "receipt.value", detached.Value)
		detached.Response = h.evidenceBytes(step, "receipt.response", detached.Response)
		detached.Changeset = h.evidenceBytes(step, "receipt.changeset", detached.Changeset)
		detached.Post = h.evidenceBytes(step, "receipt.post", detached.Post)
		safeReceipt = &detached
	}
	var packet map[string]json.RawMessage
	_ = json.Unmarshal(safeResponse, &packet)
	audit := []object{}
	for _, c := range out.Entries {
		for _, event := range c.Events {
			audit = append(audit, object{"principal": c.Principal, "method": event.Provenance.Method, "key": c.IdempotencyKey})
		}
	}
	h.append("raw-steps.jsonl", object{
		"cell": h.subcell, "step": step, "method": method, "principal": by, "idempotency_key": k,
		"route": h.route, "credential_case": credential, "http_status": httpStatus,
		"request_bytes": safeRequest, "response_bytes": safeResponse, "error": packet["error"],
		"before_head": before.head, "after_head": after.head, "changesets": out.Entries, "audit": audit,
		"receipt": safeReceipt, "ready_or_list_ids_sorted": sortedIDs(out.IDs),
	})
	check(h.t, parseErr)
	if created != "" && out.Error == nil {
		c := h.commit(out)
		if len(c.Results) != 1 || c.Results[0].Ref.ID == "" {
			h.t.Fatal("create did not return one generated ID")
		}
		h.logical[c.Results[0].Ref.ID] = created
	}
	code := ""
	if out.Error != nil {
		code = string(out.Error.Data.Code)
	}
	h.normalize(step, method, by, k, envelope, int64(after.head)-int64(before.head), out)
	equal(h.t, step+" code", code, want.code)
	equal(h.t, step+" replay", out.Meta.Replayed, want.original != nil)
	if want.guard != "" {
		_, guards, _ := h.errorFacts(out)
		if !slices.Contains(guards, want.guard) {
			h.t.Errorf("%s missing guard %s: %s", step, want.guard, packet["error"])
		}
	}
	switch {
	case want.code != "" || code != "":
		equal(h.t, step+" result absent", len(out.Result), 0)
		h.conserve(step, "refusal", before, after)
	case want.original != nil:
		equal(h.t, step+" original result bytes", bytes.Equal(out.Result, want.original.Result), true)
		equal(h.t, step+" original receipt bytes", reflect.DeepEqual(out.Receipt, want.original.Receipt), true)
		h.conserve(step, "replay", before, after)
	case len(want.events) > 0:
		h.checkWrite(step, method, by, k, before, after, out, want.events)
	default:
		h.conserve(step, "read", before, after)
	}
	if code == "" && len(out.Result) == 0 {
		h.t.Errorf("%s response has neither result nor typed error: %s", step, safeResponse)
	}
	wantStatus := http.StatusOK
	if want.code == "unauthenticated" {
		wantStatus = http.StatusUnauthorized
	}
	equal(h.t, step+" HTTP status", httpStatus, wantStatus)
	return out
}

func (h *host) checkWrite(step, method string, by model.PrincipalRef, k string, before, after snapshot, out observation, want []model.DurableEventType) {
	h.t.Helper()
	equal(h.t, step+" head movement", after.head-before.head, uint64(1))
	equal(h.t, step+" changesets", len(out.Entries), 1)
	equal(h.t, step+" receipts added", len(after.receipts)-len(before.receipts), 1)
	if out.Receipt == nil || out.Receipt.Pending || len(out.Receipt.Response) == 0 {
		h.t.Errorf("%s missing final persisted receipt", step)
	}
	if len(out.Entries) != 1 {
		return
	}
	c := out.Entries[0]
	equal(h.t, step+" audit actor", c.Principal, by)
	equal(h.t, step+" audit key", c.IdempotencyKey, k)
	events := []model.DurableEventType{}
	for i, event := range c.Events {
		events = append(events, event.Type)
		equal(h.t, step+" event method", event.Provenance.Method, method)
		equal(h.t, step+" event index", event.Index.String(), strconv.Itoa(i))
		equal(h.t, step+" event cause", event.Provenance.Cause.Root, k)
	}
	equal(h.t, step+" event plan", events, want)
}

func (h *host) commit(o observation) model.Commit {
	h.t.Helper()
	var c model.Commit
	if len(o.Result) == 0 {
		h.t.Fatal("missing public commit")
	}
	var result map[string]json.RawMessage
	decode(h.t, o.Result, &result)
	raw := o.Result
	if nested := result["commit"]; nested != nil {
		raw = nested
	}
	check(h.t, json.Unmarshal(raw, &c))
	return c
}

func sortedIDs(ids []string) []string {
	result := append([]string{}, ids...)
	slices.Sort(result)
	return result
}

func (h *host) ids(result json.RawMessage) []string {
	h.t.Helper()
	ids := []string{}
	if len(result) == 0 {
		return ids
	}
	var page struct {
		Items      []struct{ ID string }
		NextCursor json.RawMessage
	}
	decode(h.t, result, &page)
	if len(page.NextCursor) != 0 && string(page.NextCursor) != "null" {
		h.t.Error("unexpected truncated public list")
	}
	for _, item := range page.Items {
		ids = append(ids, item.ID)
	}
	return ids
}

func (h *host) logicalID(id string) string {
	if logical, ok := h.logical[id]; ok {
		return logical
	}
	return id
}

func (h *host) normalizeValue(v any) any {
	switch v := v.(type) {
	case string:
		return h.logicalID(v)
	case object:
		for k, x := range v {
			switch k {
			case "revision", "createdAt", "updatedAt", "closedAt", "token":
				v[k] = "<present>"
			default:
				v[k] = h.normalizeValue(x)
			}
		}
	case []any:
		for i := range v {
			v[i] = h.normalizeValue(v[i])
		}
	}
	return v
}

func (h *host) errorFacts(out observation) (codes, guards, keys []string) {
	h.t.Helper()
	codes, guards, keys = []string{}, []string{}, []string{}
	if out.Error != nil {
		for k := range out.Error.Data.Details {
			keys = append(keys, k)
		}
		if raw, ok := out.Error.Data.Details["violations"]; ok {
			var vs []ontology.Violation
			decode(h.t, marshal(h.t, raw), &vs)
			for _, v := range vs {
				codes = append(codes, string(v.Code))
				guards = append(guards, string(v.Guard))
			}
		}
	}
	slices.Sort(codes)
	slices.Sort(guards)
	slices.Sort(keys)
	return codes, guards, keys
}

func (h *host) readback(method string, out observation) object {
	h.t.Helper()
	subset := object{}
	if len(out.Result) == 0 {
		return subset
	}
	var result object
	decode(h.t, out.Result, &result)
	switch method {
	case "bead.get":
		if b, ok := result["bead"].(object); ok {
			subset = object{"id": b["id"], "type": b["type"], "status": b["status"], "fields": b["fields"]}
			if comments, ok := result["comments"].([]any); ok {
				reasons := []any{}
				for _, value := range comments {
					if c, ok := value.(object); ok {
						reasons = append(reasons, object{"body": c["body"], "principal": c["principal"]})
					}
				}
				subset["comments"] = reasons
			}
		}
	case "gate.approve", "gate.report":
		subset = object{"state": result["state"], "approvals": result["approvals"]}
	case "bead.create", "bead.update", "bead.close", "tx.apply":
		if results, ok := result["results"].([]any); ok {
			images := []any{}
			for _, value := range results {
				item, _ := value.(object)
				record, ok := item["record"].(object)
				if !ok {
					continue
				}
				fields, _ := record["fields"].(object)
				image := object{"ref": item["ref"], "status": fields["status"]}
				if flag, ok := fields["template"]; ok {
					image["template"] = flag
				}
				if method == "bead.close" || record["closedAt"] != nil {
					image["closed_at_set"] = record["closedAt"] != nil
					if comments, ok := record["comments"].([]any); ok {
						reasons := []any{}
						for _, value := range comments {
							c, _ := value.(object)
							reasons = append(reasons, object{"body": c["body"], "principal": c["principal"]})
						}
						image["reasons"] = reasons
					}
				}
				images = append(images, image)
			}
			subset["images"] = images
		}
	case "gate.list":
		ordered := []string{}
		for _, id := range out.IDs {
			ordered = append(ordered, h.logicalID(id))
		}
		subset["ordered_ids"] = ordered
	}
	return h.normalizeValue(subset).(object)
}

func (h *host) normalize(step, method string, by model.PrincipalRef, k string, params object, delta int64, out observation) {
	h.t.Helper()
	changes, events := []object{}, []object{}
	for _, c := range out.Entries {
		for _, change := range c.Changes {
			kind := ""
			for _, event := range c.Events {
				if event.Resource.Ref == change.Ref {
					kind = event.Resource.Kind
					break
				}
			}
			if kind == "" {
				r := h.reader()
				rows, err := r.Get(h.ctx, []driver.Ref{change.Ref})
				check(h.t, r.Close())
				check(h.t, err)
				if len(rows) == 1 {
					kind = rows[0].Kind
				}
			}
			changes = append(changes, object{"logical_ref": h.logicalID(change.Ref.ID), "op": change.Op, "kind": kind})
		}
		for _, e := range c.Events {
			index, err := e.Index.Uint64()
			check(h.t, err)
			events = append(events, object{"type": e.Type, "index": index, "logical_ref": h.logicalID(e.Resource.Ref.ID), "method": e.Provenance.Method})
		}
	}
	var request object
	decode(h.t, marshal(h.t, params), &request)
	ids := []string{}
	for _, id := range out.IDs {
		ids = append(ids, h.logicalID(id))
	}
	slices.Sort(ids)
	actor := object{"kind": by.Kind, "id": by.ID}
	proof := object{"present": out.Receipt != nil, "principal": nil, "method": "", "key": ""}
	if out.Receipt != nil {
		proof["principal"], proof["method"], proof["key"] = actor, method, k
	}
	outcome, code := "accepted", ""
	if out.Error != nil {
		outcome, code = "refused", string(out.Error.Data.Code)
	}
	violations, _, detailKeys := h.errorFacts(out)
	h.append("normalized-steps.jsonl", object{
		"cell": h.subcell, "step": step, "method": method, "actor": actor, "idempotency_key": k,
		"request": h.normalizeValue(request), "outcome": outcome,
		"error":      object{"code": code, "violation_codes_sorted": violations, "detail_keys_sorted": detailKeys},
		"head_delta": delta, "changes": changes, "events": events, "receipt": proof, "replayed": out.Meta.Replayed,
		"ready_or_list_logical_ids_sorted": ids, "readback_fields": h.readback(method, out),
	})
}

func (h *host) write(step string, by model.PrincipalRef, method string, params object, created string, events ...model.DurableEventType) observation {
	h.t.Helper()
	return h.call(step, by, method, params, key(step), "", created, expectation{events: events})
}

func (h *host) refuse(step string, by model.PrincipalRef, method string, params object, code, guard string) observation {
	h.t.Helper()
	return h.call(step, by, method, params, key(step), "", "", expectation{code: code, guard: guard})
}

func (h *host) read(step string, by model.PrincipalRef, method string, params object) observation {
	h.t.Helper()
	return h.call(step, by, method, params, "", "", "", expectation{})
}

func (h *host) list(step string, by model.PrincipalRef, method string, params object, want ...string) {
	h.t.Helper()
	out := h.read(step, by, method, params)
	equal(h.t, step+" ordered public IDs", out.IDs, append([]string{}, want...))
}

func (h *host) get(step string, by model.PrincipalRef, id model.Ref, want object) {
	h.t.Helper()
	out := h.read(step, by, "bead.get", object{"id": id})
	if len(out.Result) == 0 {
		return
	}
	var result struct {
		Bead struct {
			ID, Status string
			Fields     object
		}
	}
	decode(h.t, out.Result, &result)
	equal(h.t, step+" public ID", result.Bead.ID, id.ID)
	for name, v := range want {
		equal(h.t, step+" public field "+name, result.Bead.Fields[name], v)
	}
	if status, ok := want["status"]; ok {
		equal(h.t, step+" projected status", result.Bead.Status, status)
	}
}

func (h *host) create(step string, by model.PrincipalRef, kind string, fields object, extra object) model.Ref {
	h.t.Helper()
	params := object{"type": kind, "fields": fields}
	for k, v := range extra {
		params[k] = v
	}
	out := h.write(step, by, "bead.create", params, step, model.EventBeadCreated)
	return h.commit(out).Results[0].Ref
}
