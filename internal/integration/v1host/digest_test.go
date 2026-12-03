package v1host

import (
	"bytes"
	"context"
	"fmt"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/storage/conformance"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// These are unit tests of the digest helpers on SQLite (and on synthetic
// bytes). They are not acceptance cells and claim nothing about
// PostgreSQL; the PostgreSQL inventory is exercised by
// internal/integration/v1vertical TestEngines.

// recordingTB records Fatalf and Logf from the Require helpers without
// failing the enclosing test. Fatalf ends the helper's goroutine, like
// testing.T.FailNow. Other methods reach the embedded test on purpose.
type recordingTB struct {
	testing.TB
	mu     sync.Mutex
	fatals []string
	logs   []string
}

func (r *recordingTB) Helper() {}

func (r *recordingTB) Fatalf(format string, args ...any) {
	r.mu.Lock()
	r.fatals = append(r.fatals, fmt.Sprintf(format, args...))
	r.mu.Unlock()
	runtime.Goexit()
}

func (r *recordingTB) Logf(format string, args ...any) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.logs = append(r.logs, fmt.Sprintf(format, args...))
}

func capture(t *testing.T, run func(testing.TB)) *recordingTB {
	t.Helper()
	r := &recordingTB{TB: t}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		run(r)
	}()
	wg.Wait()
	return r
}

func requireNoFatal(t *testing.T, what string, r *recordingTB) {
	t.Helper()
	if len(r.fatals) != 0 {
		t.Fatalf("%s: unexpected failure: %v", what, r.fatals)
	}
}

func requireOneFatal(t *testing.T, what string, r *recordingTB, contains ...string) {
	t.Helper()
	if len(r.fatals) != 1 {
		t.Fatalf("%s: want exactly one failure, got %v", what, r.fatals)
	}
	for _, c := range contains {
		if !strings.Contains(r.fatals[0], c) {
			t.Fatalf("%s: failure %q does not mention %q", what, r.fatals[0], c)
		}
	}
}

func mustDigest(t *testing.T, ctx context.Context, e Engine) StoreDigest {
	t.Helper()
	d, err := e.ReadDigest(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func fixtureChange(id string) []conformance.FixtureChange {
	return []conformance.FixtureChange{{
		Ref: model.RefByID(id, model.Natural64(0)), Kind: "v1host-fixture", Op: model.OpCreate,
		Body: []byte(`{"v1host":"` + id + `"}`),
	}}
}

func fixtureHeader(key string) driver.ChangesetHeader {
	return driver.ChangesetHeader{
		Principal: model.PrincipalRef{Kind: "system", ID: "v1host-digest-test"},
		Method:    "v1host.digestTest", IdempotencyKey: key, RequestHash: "request-" + key,
	}
}

func TestDigestSQLite(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	e := newSQLiteEngine(t)
	if _, err := e.OpenReadback(ctx); err == nil {
		t.Fatal("readback opened a store file that does not exist yet")
	}
	store, err := e.Open(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	lease, err := store.Lease(ctx, "v1host-digest-test", driver.LeaseTTL)
	if err != nil {
		t.Fatal(err)
	}
	rb, err := e.OpenReadback(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rb.Close() })
	if _, err := rb.ExecContext(ctx, `CREATE TABLE v1host_readonly_probe (x INTEGER)`); err == nil {
		t.Fatal("the readback connection accepted a write")
	}

	read := func() StoreDigest {
		t.Helper()
		d, err := ReadDigest(ctx, rb, EngineSQLite)
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	d0 := read()
	meta, err := store.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if d0.Engine != EngineSQLite || d0.StoreID != string(meta.StoreID) || d0.Incarnation != meta.Incarnation {
		t.Fatalf("digest identity %+v does not match store meta", d0)
	}
	if d0.Head != 0 || d0.HistoryFloor != 0 || d0.Records != 0 || d0.Receipts != 0 || d0.Changesets != 0 {
		t.Fatalf("fresh store counters: %+v", d0)
	}
	for _, name := range []string{"meta", "records", "versions", "changesets", "replays", "active_lease"} {
		if _, ok := d0.Table(name); !ok {
			t.Fatalf("inventory lacks %s: %v", name, tableNames(d0))
		}
	}
	if _, ok := d0.Table("v1host_readonly_probe"); ok {
		t.Fatal("the refused readback write created a table")
	}
	volatile := 0
	for _, table := range d0.Tables {
		if table.Volatile == "" {
			continue
		}
		volatile++
		if reason, listed := VolatileTables(EngineSQLite)[table.Name]; !listed || reason != table.Volatile {
			t.Fatalf("table %s is volatile without being listed", table.Name)
		}
	}
	for name, reason := range VolatileTables(EngineSQLite) {
		if table, ok := d0.Table(name); !ok || table.Volatile != reason {
			t.Fatalf("listed volatile table %s is missing from the inventory or not flagged: %+v", name, table)
		}
	}
	if volatile != 1 {
		t.Fatalf("want exactly active_lease volatile on SQLite, got %d volatile tables", volatile)
	}
	t.Logf("SQLite inventory (%d tables): %v", len(d0.Tables), tableNames(d0))

	d0b := read()
	if d0b.Digest != d0.Digest || len(d0.Changed(d0b)) != 0 || len(ZeroWriteProblems(d0, d0b)) != 0 {
		t.Fatalf("an unchanged store read differently: %v", d0.Changed(d0b))
	}

	// Renewal rewrites only the volatile lease row: hashed, reported, but
	// kept out of the durable digest.
	time.Sleep(5 * time.Millisecond)
	if err := lease.Renew(ctx); err != nil {
		t.Fatal(err)
	}
	d1 := read()
	if d1.Digest != d0.Digest || !slices.Equal(d0.Changed(d1), []string{"active_lease"}) {
		t.Fatalf("renewal: digest %s -> %s, changed %v", d0.Digest, d1.Digest, d0.Changed(d1))
	}
	renewed := capture(t, func(tb testing.TB) { RequireZeroWrite(tb, "renew", d0, d1) })
	requireNoFatal(t, "zero write across a lease renewal", renewed)
	if len(renewed.logs) != 1 || !strings.Contains(renewed.logs[0], "active_lease") {
		t.Fatalf("the volatile change was not logged: %v", renewed.logs)
	}

	// One keyed protected seed: head +1, one changeset, one receipt and one
	// live record, and the durable digest moves.
	if _, err := conformance.Seed(ctx, store, lease, fixtureHeader("seed-1"), fixtureChange("fixture/v1host-digest-one")); err != nil {
		t.Fatal(err)
	}
	d2 := read()
	if d2.Head != d1.Head+1 || d2.Changesets != 1 || d2.Receipts != 1 || d2.Records != 1 || d2.Digest == d1.Digest {
		t.Fatalf("seed: %+v -> %+v", d1, d2)
	}
	durable, _ := splitChanged(d1, d2)
	for _, name := range []string{"meta", "records", "versions", "changesets", "replays"} {
		if !slices.Contains(durable, name) {
			t.Fatalf("seed did not change %s: %v", name, durable)
		}
	}
	requireNoFatal(t, "matching write", capture(t, func(tb testing.TB) {
		RequireWrite(tb, "seed", d1, d2, WriteDelta{Head: 1, Receipts: 1, Records: 1})
	}))
	for _, c := range []struct {
		name string
		run  func(testing.TB)
		want []string
	}{
		{"zero write across a seed", func(tb testing.TB) { RequireZeroWrite(tb, "seed-step", d1, d2) }, []string{"seed-step", "head moved 0 -> 1", "durable digest changed"}},
		{"receipt delta", func(tb testing.TB) { RequireWrite(tb, "seed-step", d1, d2, WriteDelta{Head: 1, Records: 1}) }, []string{"seed-step", "receipts +1, want +0"}},
		{"record delta", func(tb testing.TB) {
			RequireWrite(tb, "seed-step", d1, d2, WriteDelta{Head: 1, Receipts: 1, Records: 2})
		}, []string{"live records +1, want +2"}},
		{"head delta", func(tb testing.TB) {
			RequireWrite(tb, "seed-step", d1, d2, WriteDelta{Head: 2, Receipts: 1, Records: 1})
		}, []string{"head 0 -> 1, want +2", "changesets +1, want +2"}},
		{"write without a change", func(tb testing.TB) {
			RequireWrite(tb, "noop-step", d0, d1, WriteDelta{Head: 1, Receipts: 1, Records: 1})
		}, []string{"noop-step", "durable digest did not change"}},
		{"zero delta across a seed", func(tb testing.TB) { RequireWrite(tb, "seed-step", d1, d2, WriteDelta{}) }, []string{"for an expected zero write"}},
		{"negative head", func(tb testing.TB) { RequireWrite(tb, "seed-step", d1, d2, WriteDelta{Head: -1}) }, []string{"invalid expectation"}},
	} {
		requireOneFatal(t, c.name, capture(t, c.run), c.want...)
	}

	// A rolled-back write publishes nothing durable.
	if err := conformance.SeedRollback(ctx, store, lease, fixtureHeader("seed-2"), fixtureChange("fixture/v1host-digest-two")); err != nil {
		t.Fatal(err)
	}
	d3 := read()
	requireNoFatal(t, "rolled-back write", capture(t, func(tb testing.TB) { RequireZeroWrite(tb, "rollback", d2, d3) }))

	// The readback still reads a closed WAL store, and a cold reopen leaves
	// the durable digest unchanged.
	if err := lease.Release(ctx); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	d4 := read()
	if p := ZeroWriteProblems(d3, d4); len(p) != 0 {
		t.Fatalf("close changed the durable store: %v", p)
	}
	reopened, err := e.Open(ctx)
	if err != nil {
		t.Fatal(err)
	}
	d5 := mustDigest(t, ctx, e)
	if err := reopened.Close(); err != nil {
		t.Fatal(err)
	}
	if p := ZeroWriteProblems(d4, d5); len(p) != 0 || d5.Head != 1 {
		t.Fatalf("cold reopen changed the durable store: %v", p)
	}
}

func TestSQLiteEngineIdentityAndFresh(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	e := newSQLiteEngine(t)
	store, err := e.Open(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	id, err := e.Identity(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if id.Engine != EngineSQLite || id.Version == "" || id.JournalMode != "wal" || id.Location != e.Location || id.Fixture != nil {
		t.Fatalf("SQLite identity: %+v", id)
	}
	fresh := e.Fresh(t)
	if fresh.Name != EngineSQLite || fresh.Location == e.Location || fresh.dsn == e.dsn {
		t.Fatalf("Fresh reused the location: %s %s", e, fresh)
	}
	secrets := e.Secrets()
	if len(secrets) != 2 || !bytes.Equal(secrets[0], []byte(e.dsn)) || !bytes.Contains(secrets[1], []byte("query_only(1)")) {
		t.Fatalf("SQLite secrets do not list the store and readback DSNs (%d entries)", len(secrets))
	}
}

func TestReplayProblems(t *testing.T) {
	base := StoreDigest{
		Engine: EngineSQLite, StoreID: "store", Incarnation: "incarnation",
		Head: 3, Records: 2, Receipts: 1, Changesets: 3, Digest: "durable-0",
		Tables: []TableDigest{{Name: "active_lease", Rows: 1, SHA256: "lease-0", Volatile: "lease"}, {Name: "meta", Rows: 1, SHA256: "meta-0"}},
	}
	leaseOnly := base
	leaseOnly.Tables = []TableDigest{{Name: "active_lease", Rows: 1, SHA256: "lease-1", Volatile: "lease"}, {Name: "meta", Rows: 1, SHA256: "meta-0"}}
	moved := base
	moved.Head, moved.Changesets, moved.Digest = 4, 4, "durable-1"
	moved.Tables = []TableDigest{{Name: "active_lease", Rows: 1, SHA256: "lease-0", Volatile: "lease"}, {Name: "meta", Rows: 1, SHA256: "meta-1"}}

	exchange := func(status int, response string) Exchange {
		return Exchange{HTTPStatus: status, Response: []byte(response)}
	}
	original := exchange(200, `{"jsonrpc":"2.0","id":"h3/e1","result":{"revision":"3","results":[]}}`)
	exact := exchange(200, `{"jsonrpc":"2.0","id":"h3/e1","result":{"revision":"3","results":[]},"_meta":{"replayed":true}}`)
	// A transient time-limit refusal in place of the replay (the H3 failure
	// the review saw read as "result bytes differ"): the problems name the
	// code, its retryable flag and trace ID, and why the client stopped, and
	// no byte comparison is reported against it.
	refusedReplay := exchange(200, `{"jsonrpc":"2.0","id":"h3/e1","error":{"code":-32005,"message":"authorization unavailable","data":{"code":"authz_unavailable","retryable":true,"traceId":"869fddeae7c338e26ce21164098e7901"}}}`)
	refusedReplay.Attempt, refusedReplay.Retry = 5, "exhausted: 5 of 5 attempts refused"
	for _, c := range []struct {
		name             string
		original, replay Exchange
		after            StoreDigest
		want, absent     []string
	}{
		{name: "exact replay", original: original, replay: exact, after: base},
		{name: "exact replay with a renewed lease", original: original, replay: exact, after: leaseOnly},
		{name: "trailing newline kept", original: exchange(200, `{"jsonrpc":"2.0","id":1,"result":true}`+"\n"), replay: exchange(200, `{"jsonrpc":"2.0","id":1,"result":true,"_meta":{"replayed":true}}`+"\n"), after: base},
		{name: "different id, same result", original: original, replay: exchange(200, `{"jsonrpc":"2.0","id":"h3/e1-again","result":{"revision":"3","results":[]},"_meta":{"replayed":true}}`), after: base},
		{name: "null result", original: exchange(200, `{"jsonrpc":"2.0","id":"h2/q5","result":null}`), replay: exchange(200, `{"jsonrpc":"2.0","id":"h2/q5","result":null,"_meta":{"replayed":true}}`), after: base},
		{name: "no marker", original: original, replay: original, after: base, want: []string{"lacks the top-level", "not the original bytes plus the replay marker"}},
		{name: "marker inside result", original: original, replay: exchange(200, `{"jsonrpc":"2.0","id":"h3/e1","result":{"revision":"3","results":[],"_meta":{"replayed":true}}}`), after: base, want: []string{"lacks the top-level", "result bytes differ"}},
		{name: "result differs", original: original, replay: exchange(200, `{"jsonrpc":"2.0","id":"h3/e1","result":{"revision":"4","results":[]},"_meta":{"replayed":true}}`), after: base, want: []string{"result bytes differ"}},
		{name: "reordered envelope", original: original, replay: exchange(200, `{"id":"h3/e1","jsonrpc":"2.0","result":{"revision":"3","results":[]},"_meta":{"replayed":true}}`), after: base, want: []string{"not the original bytes plus the replay marker"}},
		{name: "store moved", original: original, replay: exact, after: moved, want: []string{"zero-write: head moved 3 -> 4", "durable digest changed in [meta]"}},
		{name: "status differs", original: original, replay: Exchange{HTTPStatus: 409, Response: exact.Response}, after: base, want: []string{"HTTP status 409, original 200"}},
		{name: "error response", original: original, replay: exchange(200, `{"jsonrpc":"2.0","id":"h3/e1","error":{"code":-32602,"message":"x","data":{"code":"idempotency_key_reused","retryable":false}},"_meta":{"replayed":true}}`), after: base,
			want: []string{"the replay is an error response, not a result: error idempotency_key_reused (retryable false, HTTP 200"}, absent: []string{"result bytes differ", "replay marker"}},
		{name: "transient refusal for the replay", original: original, replay: refusedReplay, after: base,
			want:   []string{"the replay is an error response, not a result: error authz_unavailable (retryable true, traceId 869fddeae7c338e26ce21164098e7901, HTTP 200", "attempt 5)", "transient retry exhausted: 5 of 5 attempts refused"},
			absent: []string{"result bytes differ", "replay marker", "the original is"}},
		{name: "error original", original: refusedReplay, replay: exact, after: base, want: []string{"the original is an error response, not a result: error authz_unavailable"}, absent: []string{"the replay is"}},
		{name: "original already replayed", original: exact, replay: exact, after: base, want: []string{"the original response is itself marked replayed"}},
		{name: "undecodable", original: original, replay: exchange(200, `not json`), after: base, want: []string{"undecodable response"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			problems := ReplayProblems(c.original, c.replay, base, c.after)
			if len(c.want) == 0 && len(problems) != 0 {
				t.Fatalf("unexpected problems: %v", problems)
			}
			joined := strings.Join(problems, "; ")
			for _, w := range c.want {
				if !strings.Contains(joined, w) {
					t.Fatalf("problems %q lack %q", joined, w)
				}
			}
			for _, a := range c.absent {
				if strings.Contains(joined, a) {
					t.Fatalf("problems %q mention %q", joined, a)
				}
			}
		})
	}
	requireNoFatal(t, "RequireReplay exact", capture(t, func(tb testing.TB) { RequireReplay(tb, "h3-replay", original, exact, base, leaseOnly) }))
	requireOneFatal(t, "RequireReplay unmarked", capture(t, func(tb testing.TB) { RequireReplay(tb, "h3-replay", original, original, base, base) }), "h3-replay", "replay violated")
}

func TestEncodeValueIsExact(t *testing.T) {
	enc := func(values ...any) string {
		var b bytes.Buffer
		for _, v := range values {
			encodeValue(&b, v)
		}
		return b.String()
	}
	distinct := [][]any{
		{nil}, {""}, {[]byte{}}, {"\xff"}, {"\xfe"}, {int64(1)}, {"1"}, {float64(1)}, {true}, {"true"},
		{"a", "bc"}, {"ab", "c"}, {time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)},
	}
	seen := map[string]int{}
	for i, values := range distinct {
		got := enc(values...)
		if j, ok := seen[got]; ok {
			t.Fatalf("values %d and %d encode identically: %q", j, i, got)
		}
		seen[got] = i
	}
	local := time.Date(2026, 12, 2, 1, 0, 0, 0, time.FixedZone("plus-one", 3600))
	if enc(local) != enc(time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)) {
		t.Fatal("equal instants in different zones encode differently")
	}
}

func TestVolatileTablesAndChanged(t *testing.T) {
	m := VolatileTables(EngineSQLite)
	delete(m, "active_lease")
	if _, ok := VolatileTables(EngineSQLite)["active_lease"]; !ok {
		t.Fatal("VolatileTables shares its map between calls")
	}
	pg := VolatileTables(EnginePostgres)
	if len(pg) != 2 || pg["plug_postgres.lease"] == "" || pg["plug_postgres.locks"] == "" {
		t.Fatalf("PostgreSQL volatile tables: %v", pg)
	}
	if len(VolatileTables("memory")) != 0 {
		t.Fatal("unknown engine has volatile tables")
	}
	a := StoreDigest{Tables: []TableDigest{{Name: "kept", SHA256: "1"}, {Name: "gone", SHA256: "2"}, {Name: "edited", Rows: 1, SHA256: "3"}}}
	b := StoreDigest{Tables: []TableDigest{{Name: "kept", SHA256: "1"}, {Name: "edited", Rows: 2, SHA256: "3"}, {Name: "new", SHA256: "4"}}}
	if got := a.Changed(b); !slices.Equal(got, []string{"+new", "-gone", "edited"}) {
		t.Fatalf("Changed: %v", got)
	}
	if _, err := queriesFor("memory"); err == nil {
		t.Fatal("unknown engine has readback queries")
	}
	if quoteIdent(`plug_postgres.odd"name`) != `"plug_postgres"."odd""name"` {
		t.Fatalf("quoteIdent: %s", quoteIdent(`plug_postgres.odd"name`))
	}
}
