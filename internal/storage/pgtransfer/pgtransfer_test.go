package pgtransfer

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/storage/conformance"
	"github.com/buildbetter-app/plugs/internal/storage/conformance/sourceactivation"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/buildbetter-app/plugs/internal/storage/postgres"
	sqlitestore "github.com/buildbetter-app/plugs/internal/storage/sqlite"
	"github.com/buildbetter-app/plugs/internal/testclock"
)

// testDSNEnv optionally names an administrative PostgreSQL URL. With it, the
// real-engine tests create one disposable database per test on that server and
// drop it after. Without it, each such test starts its own owned loopback
// PostgreSQL through testclock.PostgresDSN, so no real-engine test is ever
// skipped. The URL is never logged.
const testDSNEnv = "PLUG_PGTRANSFER_TEST_DSN"

func testContext(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	t.Cleanup(cancel)
	return ctx
}

// freshTarget returns the connection string of an empty, disposable PostgreSQL
// database. With PLUG_PGTRANSFER_TEST_DSN set it creates a database on that
// server; otherwise it starts an owned, loopback-only PostgreSQL container whose
// only database is new and is removed with the container when the test ends.
func freshTarget(t *testing.T) string {
	t.Helper()
	admin := os.Getenv(testDSNEnv)
	if admin == "" {
		return testclock.PostgresDSN(t)
	}
	u, err := url.Parse(admin)
	if err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") {
		// A configured value that is unusable is a failure, never a skip, and it is
		// not echoed: it may carry a credential.
		t.Fatalf("%s must be a postgres:// URL", testDSNEnv)
	}
	// Administrative failures are reduced like production ones: the raw error can
	// carry the administrative user, host or password.
	db, err := sql.Open("pgx", admin)
	if err != nil {
		t.Fatalf("%v", safeErr("open the administrative connection", err))
	}
	name := fmt.Sprintf("plug_pgtransfer_%d_%d", os.Getpid(), time.Now().UnixNano())
	createCtx, cancelCreate := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancelCreate()
	if _, err = db.ExecContext(createCtx, `CREATE DATABASE "`+name+`"`); err != nil {
		_ = db.Close()
		t.Fatalf("%v", safeErr("create the test database", err))
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if _, err := db.ExecContext(ctx, `DROP DATABASE "`+name+`" WITH (FORCE)`); err != nil {
			t.Errorf("%v", safeErr("drop the test database", err))
		}
		_ = db.Close()
	})
	u.Path = "/" + name
	return u.String()
}

func ref(id string) driver.Ref { return model.RefByID(id, model.Natural64(0)) }

func sortedLocks(keys ...driver.LockKey) []driver.LockRequest {
	sort.Slice(keys, func(i, j int) bool {
		a, _ := driver.EncodeLockKey(keys[i])
		b, _ := driver.EncodeLockKey(keys[j])
		return a < b
	})
	out := make([]driver.LockRequest, len(keys))
	for i, key := range keys {
		out[i] = driver.LockRequest{Key: key, Mode: driver.LockUpdate}
	}
	return out
}

// commitAuxiliary publishes one record together with a blob, a derived row and
// a read-fact bump in a single revision, the way a real write does.
func commitAuxiliary(t *testing.T, ctx context.Context, store driver.Store, lease driver.ActiveLease, r driver.Ref, body string) driver.Hash {
	t.Helper()
	fact := driver.LockKey{Kind: driver.LockReadFact, Fact: "fixture/predicate"}
	derived := driver.LockKey{Kind: driver.LockDerived, Derived: &driver.DerivedRowKey{Table: driver.DerivedSortKey, Key: "rank"}}
	record := driver.LockKey{Kind: driver.LockRecord, Ref: &r}
	requests := sortedLocks(record, fact, derived)
	tx, err := store.Write(ctx, lease)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Close()
	states, err := tx.Lock(ctx, requests)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Head(ctx); err != nil {
		t.Fatal(err)
	}
	if err = tx.Put(ctx, driver.Record{Ref: r, Kind: "test", Body: []byte(body)}); err != nil {
		t.Fatal(err)
	}
	blob, err := tx.PutBlob(ctx, []byte("blob published at an early revision"))
	if err != nil {
		t.Fatal(err)
	}
	if err = tx.PutDerived(ctx, driver.DerivedSortKey, nil, []driver.DerivedRow{{Key: "rank", Value: []byte("derived rank")}}); err != nil {
		t.Fatal(err)
	}
	if err = tx.BumpReadFacts(ctx, []driver.ReadFact{fact.Fact}); err != nil {
		t.Fatal(err)
	}
	meta, err := store.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	keys := make([]driver.LockKey, len(requests))
	var from model.Revision
	for i, request := range requests {
		keys[i] = request.Key
		if states[i].Key.Kind == driver.LockRecord {
			from = states[i].Revision
		}
	}
	h := driver.ChangesetHeader{Incarnation: meta.Incarnation, Kind: model.ChangesetWrite, Principal: model.PrincipalRef{Kind: "system", ID: "fixture"}, LockKeys: keys,
		Changes: []model.ChangeRecord{{Ref: r, Op: model.OpCreate, FromRevision: from}}}
	if _, err = tx.Commit(ctx, h); err != nil {
		t.Fatal(err)
	}
	return blob
}

// commitAllocation publishes one record together with an allocator change in a
// single revision through the ordinary write path. The allocator journal, the
// sealed head snapshot and the live allocator rows are then written by the stock
// driver and agree exactly, as they do after a real allocation; raw SQL after the
// fact would leave the sealed head snapshot and the live census disagreeing. The
// change is staged before the record is put, as a real allocation does, because
// a child allocation reserves the record it names.
func commitAllocation(t *testing.T, ctx context.Context, store driver.Store, lease driver.ActiveLease, r driver.Ref, body, prefix string, stage func(driver.AllocatorContinuation) error) {
	t.Helper()
	allocatorKey, err := driver.AllocatorLock(prefix)
	if err != nil {
		t.Fatal(err)
	}
	record := driver.LockKey{Kind: driver.LockRecord, Ref: &r}
	requests := sortedLocks(record, allocatorKey)
	tx, err := store.Write(ctx, lease)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Close()
	states, err := tx.Lock(ctx, requests)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Head(ctx); err != nil {
		t.Fatal(err)
	}
	continuation, ok := tx.(driver.AllocatorContinuation)
	if !ok {
		t.Fatal("the SQLite writer does not expose allocator continuation")
	}
	if err = stage(continuation); err != nil {
		t.Fatal(err)
	}
	if err = tx.Put(ctx, driver.Record{Ref: r, Kind: "test", Body: []byte(body)}); err != nil {
		t.Fatal(err)
	}
	meta, err := store.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	keys := make([]driver.LockKey, len(requests))
	var from model.Revision
	for i, request := range requests {
		keys[i] = request.Key
		if states[i].Key.Kind == driver.LockRecord {
			from = states[i].Revision
		}
	}
	h := driver.ChangesetHeader{Incarnation: meta.Incarnation, Kind: model.ChangesetWrite, Principal: model.PrincipalRef{Kind: "system", ID: "fixture"}, LockKeys: keys,
		Changes: []model.ChangeRecord{{Ref: r, Op: model.OpCreate, FromRevision: from}}}
	if _, err = tx.Commit(ctx, h); err != nil {
		t.Fatal(err)
	}
}

func seedOne(t *testing.T, ctx context.Context, store driver.Store, lease driver.ActiveLease, h driver.ChangesetHeader, id string, op model.OpKind, body string) model.Changeset {
	t.Helper()
	entry, err := conformance.Seed(ctx, store, lease, h, []conformance.FixtureChange{{Ref: ref(id), Kind: "test", Op: op, Body: []byte(body)}})
	if err != nil {
		t.Fatal(err)
	}
	return entry
}

type fixture struct {
	path string
	blob driver.Hash
}

// openFixtureStore creates an empty SQLite store with the stock driver.
func openFixtureStore(t *testing.T, ctx context.Context) (string, driver.Store, driver.ActiveLease) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "plug.db")
	store, err := sqlitestore.Driver{}.Open(ctx, driver.Config{DSN: path})
	if err != nil {
		t.Fatal(err)
	}
	// The SQLite driver accepts a lease lifetime in (0, driver.LeaseTTL] only, and
	// its local timer ends the lease at that deadline unless something renews it.
	lease, err := store.Lease(ctx, "fixture", driver.LeaseTTL)
	if err != nil {
		_ = store.Close()
		t.Fatal(err)
	}
	stop := keepLeaseAlive(lease)
	fixtureRenewals.Store(lease, stop)
	t.Cleanup(stop)
	return path, store, lease
}

// fixtureRenewals maps a fixture lease to the function that stops its heartbeat.
var fixtureRenewals sync.Map

// keepLeaseAlive renews lease in the background until the returned function is
// called, so a slow fixture cannot outlive the driver's ten-second lease. The
// function is idempotent and waits for the heartbeat to end. A failed renewal is
// not reported here: the fixture's own next write fails and says why.
func keepLeaseAlive(lease driver.ActiveLease) func() {
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(driver.LeaseTTL / 5)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				ctx, cancel := context.WithTimeout(context.Background(), driver.LeaseTTL)
				_ = lease.Renew(ctx)
				cancel()
			}
		}
	}()
	var once sync.Once
	return func() {
		once.Do(func() { close(stop) })
		<-done
	}
}

func closeFixtureStore(t *testing.T, ctx context.Context, store driver.Store, lease driver.ActiveLease) {
	t.Helper()
	// End the heartbeat first, so no renewal is in flight when the lease is released.
	if stop, ok := fixtureRenewals.LoadAndDelete(lease); ok {
		stop.(func())()
	}
	if err := lease.Release(ctx); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
}

// rawSQLite runs statements against a closed fixture file, to add rows no
// public write path produces (allocator rows, sessions) or to damage a copy.
func rawSQLite(t *testing.T, path string, statements ...string) {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(path))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, statement := range statements {
		if _, err = db.Exec(statement); err != nil {
			t.Fatalf("%s: %v", statement, err)
		}
	}
}

// sameJSON compares two values by their JSON encodings, which are canonical for
// maps and treat an empty and an absent map alike under omitempty.
func sameJSON(t *testing.T, a, b any) bool {
	t.Helper()
	left, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	right, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	return bytes.Equal(left, right)
}

// sameInventory compares two allocator inventories element by element, so a nil
// and an empty list are the same.
func sameInventory(t *testing.T, a, b driver.AllocatorInventory) bool {
	t.Helper()
	if len(a.Projects) != len(b.Projects) || len(a.Parents) != len(b.Parents) {
		return false
	}
	for i := range a.Projects {
		if !sameJSON(t, a.Projects[i], b.Projects[i]) {
			return false
		}
	}
	for i := range a.Parents {
		if !sameJSON(t, a.Parents[i], b.Parents[i]) {
			return false
		}
	}
	return true
}

// stockAllocatorView reads one project profile and the whole allocator inventory
// at head through a stock driver's public reader.
func stockAllocatorView(t *testing.T, ctx context.Context, store driver.Store, prefix string) (driver.OfflineAllocator, driver.AllocatorInventory) {
	t.Helper()
	meta, err := store.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	r, err := store.Read(ctx, driver.View{Incarnation: meta.Incarnation})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	profile, err := r.(driver.AllocatorReader).LoadAllocator(ctx, prefix)
	if err != nil {
		t.Fatalf("allocator %q: %v", prefix, err)
	}
	inventory, err := r.(driver.AllocatorInventoryReader).AllocatorInventory(ctx)
	if err != nil {
		t.Fatalf("allocator inventory: %v", err)
	}
	return profile, inventory
}

// sqliteCount runs one scalar COUNT query against a closed fixture file.
func sqliteCount(t *testing.T, path, query string) int64 {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(path)+"?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var n int64
	if err = db.QueryRow(query).Scan(&n); err != nil {
		t.Fatalf("%s: %v", query, err)
	}
	return n
}

// buildMultiRevisionStore writes an unmarked store with creates, an update, a
// delete, a blob published at an early revision, checkpoints, an idempotency
// receipt, derived and read-fact states, an allocator profile with a top-level
// and a child advance (published through ordinary writes, so its journal agrees
// with the live rows) and a core session.
func buildMultiRevisionStore(t *testing.T, ctx context.Context) fixture {
	t.Helper()
	path, store, lease := openFixtureStore(t, ctx)
	seedOne(t, ctx, store, lease, driver.ChangesetHeader{}, "pl-alpha", model.OpCreate, `{"type":"task","status":"open","v":1}`)
	blob := commitAuxiliary(t, ctx, store, lease, ref("pl-beta"), `{"type":"task","status":"open"}`)
	seedOne(t, ctx, store, lease, driver.ChangesetHeader{
		Principal: model.PrincipalRef{Kind: "anonymous"}, AgentLabel: "agent-a", Method: "test.update", IdempotencyKey: "update-alpha", RequestHash: "hash-1",
	}, "pl-alpha", model.OpPatch, `{"type":"task","status":"closed","v":2}`)
	seedOne(t, ctx, store, lease, driver.ChangesetHeader{}, "pl-beta", model.OpDelete, ``)
	// The allocator profile is published by an ordinary write, so the journal the
	// stock driver seals at head and the live rows agree. The profile is restored,
	// advanced at top level, then advanced for a parent's first child.
	commitAllocation(t, ctx, store, lease, ref("pl-gamma"), `{"type":"epic","project":"p\u0000q"}`, "fixture", func(c driver.AllocatorContinuation) error {
		return c.RestoreAllocators(ctx, []driver.OfflineAllocator{{Prefix: "fixture", Mode: driver.AllocatorSequential, LastID: 3}})
	})
	checkpoints := store.(driver.CheckpointStore)
	if _, err := checkpoints.SaveCheckpoint(ctx, lease, "delivery", 0, []byte("cursor1")); err != nil {
		t.Fatal(err)
	}
	if _, err := checkpoints.SaveCheckpoint(ctx, lease, "delivery", 1, []byte("cursor2")); err != nil {
		t.Fatal(err)
	}
	if _, err := checkpoints.SaveCheckpoint(ctx, lease, "provider/x", 0, []byte{}); err != nil {
		t.Fatal(err)
	}
	commitAllocation(t, ctx, store, lease, ref("pl-delta"), `{"type":"task"}`, "fixture", func(c driver.AllocatorContinuation) error {
		return c.AllocateTopLevel(ctx, "fixture", "fixture-4")
	})
	commitAllocation(t, ctx, store, lease, ref("fixture-4.1"), `{"type":"task"}`, "fixture", func(c driver.AllocatorContinuation) error {
		return c.AllocateChild(ctx, "fixture-4", "fixture-4.1")
	})
	closeFixtureStore(t, ctx, store, lease)
	// No public write path creates a core session; add one to the closed copy.
	rawSQLite(t, path, `INSERT INTO core_sessions(id, token_digest, principal_kind, principal_id, expires_at, revoked)
		 VALUES ('0123456789abcdef0123456789abcdef', zeroblob(32), 'user', 'u1', 4102444800123456789, 0)`)
	return fixture{path: path, blob: blob}
}

func planeByName(t *testing.T, receipt *Receipt, name string) PlaneReceipt {
	t.Helper()
	for _, p := range receipt.Planes {
		if p.Plane == name {
			return p
		}
	}
	t.Fatalf("receipt has no plane %q", name)
	return PlaneReceipt{}
}

func requireNoCredentials(t *testing.T, receipt *Receipt, dsn string) {
	t.Helper()
	raw, err := json.Marshal(receipt)
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte(dsn)) || bytes.Contains(raw, []byte("@")) {
		t.Fatal("the receipt carries a connection string or credential")
	}
	if password, ok := u.User.Password(); ok && password != "" && bytes.Contains(raw, []byte(password)) {
		t.Fatal("the receipt carries the database password")
	}
}

// ---- Pure unit tests: no PostgreSQL needed -------------------------------

func TestCanonicalCellsAgreeAcrossEngines(t *testing.T) {
	num := colSpec{name: "revision", kind: kNum}
	padded, err := convertCell(num, "00000000000000000042")
	if err != nil {
		t.Fatal(err)
	}
	plain, err := convertCell(num, "42")
	if err != nil {
		t.Fatal(err)
	}
	integer, err := convertCell(num, int64(42))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(padded.b, plain.b) || !bytes.Equal(plain.b, integer.b) || string(plain.b) != "42" {
		t.Fatalf("revision forms differ: %q %q %q", padded.b, plain.b, integer.b)
	}
	if _, err = convertCell(num, "18446744073709551616"); err == nil {
		t.Fatal("a counter beyond uint64 was accepted")
	}
	if _, err = convertCell(colSpec{name: "n", kind: kNum}, nil); err == nil {
		t.Fatal("NULL was accepted for a mandatory column")
	}
	text := colSpec{name: "t", kind: kText}
	if _, err = convertCell(text, "bad\x00text"); err == nil {
		t.Fatal("NUL was accepted in a PostgreSQL text column")
	}
	if _, err = convertCell(text, []byte{0xff, 0xfe}); err == nil {
		t.Fatal("invalid UTF-8 was accepted in a PostgreSQL text column")
	}
	nullable := colSpec{name: "b", kind: kBytes, nullable: true}
	null, err := convertCell(nullable, nil)
	if err != nil || !null.null {
		t.Fatalf("NULL cell=%+v err=%v", null, err)
	}
	empty, err := convertCell(nullable, []byte{})
	if err != nil || empty.null {
		t.Fatalf("empty cell=%+v err=%v", empty, err)
	}
	if rowDigest("p", row{null}) == rowDigest("p", row{empty}) {
		t.Fatal("NULL and empty bytes share a digest")
	}
	micros, err := convertCell(colSpec{name: "t", kind: kTime}, time.UnixMicro(1700000000123456).UTC())
	if err != nil || string(micros.b) != "1700000000123456" {
		t.Fatalf("time cell=%q err=%v", micros.b, err)
	}
	jsonLeft, err := convertCell(colSpec{name: "j", kind: kJSON}, `{"b": 1, "a": [true]}`)
	if err != nil {
		t.Fatal(err)
	}
	jsonRight, err := convertCell(colSpec{name: "j", kind: kJSON}, []byte(`{"a":[true],"b":1}`))
	if err != nil || !bytes.Equal(jsonLeft.b, jsonRight.b) {
		t.Fatalf("normalized JSON differs: %q %q (%v)", jsonLeft.b, jsonRight.b, err)
	}
}

func TestAccumulatorIsOrderIndependentAndCountSensitive(t *testing.T) {
	rows := []row{
		{bytesCell([]byte("a")), numCell(1)},
		{bytesCell([]byte("b")), numCell(2)},
		{bytesCell([]byte("a")), numCell(1)},
	}
	forward, reverse := newAccumulator("plane"), newAccumulator("plane")
	for _, r := range rows {
		forward.add(r)
	}
	for i := len(rows) - 1; i >= 0; i-- {
		reverse.add(rows[i])
	}
	if forward.digest() != reverse.digest() {
		t.Fatal("the digest depends on row order")
	}
	short := newAccumulator("plane")
	short.add(rows[0])
	short.add(rows[1])
	if short.digest() == forward.digest() {
		t.Fatal("dropping a duplicate row left the digest unchanged")
	}
	other := newAccumulator("other")
	for _, r := range rows {
		other.add(r)
	}
	if other.digest() == forward.digest() {
		t.Fatal("two planes with the same rows share a digest")
	}
	moved := newAccumulator("plane")
	moved.add(row{bytesCell([]byte("a")), numCell(2)})
	moved.add(row{bytesCell([]byte("b")), numCell(1)})
	moved.add(row{bytesCell([]byte("a")), numCell(1)})
	if moved.digest() == forward.digest() {
		t.Fatal("swapping values between rows left the digest unchanged")
	}
}

func TestRedactDSNDropsEveryCredential(t *testing.T) {
	password := strings.Repeat("k", 10) + "-synthetic"
	for _, dsn := range []string{
		"postgres://plug:" + password + "@db.example:5433/plugdb?sslmode=disable&application_name=x",
		"host=db.example port=5433 dbname=plugdb user=plug password=" + password + " sslmode=disable",
	} {
		got := RedactDSN(dsn)
		if got != "postgres://db.example:5433/plugdb" {
			t.Fatalf("redacted endpoint=%q", got)
		}
		if strings.Contains(got, password) || strings.Contains(got, "plug:") {
			t.Fatalf("redaction leaked a credential: %q", got)
		}
	}
	if got := RedactDSN("not a dsn \x00"); strings.Contains(got, "not a dsn") {
		t.Fatalf("an invalid string was echoed: %q", got)
	}
	receipt := &Receipt{Format: ReceiptFormat, Target: TargetReceipt{Endpoint: RedactDSN("postgres://u:" + password + "@h:5432/d")}}
	raw, err := json.Marshal(receipt)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte(password)) {
		t.Fatal("the receipt carries a password")
	}
}

func TestQueryFieldsEncodeLikeTheStockDriver(t *testing.T) {
	enc := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	// A version carries the principal that wrote it, and the stock encoding refuses
	// an empty kind; give every projection fixture a valid one.
	author := model.PrincipalRef{Kind: "system", ID: "fixture"}
	base := driver.Version{Ref: ref("pl-q"), Revision: model.Natural64(3), Principal: author, Base: true, Body: []byte(`{"type":"task","project":null,"status":"open"}`)}
	raw, err := json.Marshal(base)
	if err != nil {
		t.Fatal(err)
	}
	fields, err := queryFields(raw)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err = json.Unmarshal(fields, &got); err != nil {
		t.Fatal(err)
	}
	want := map[string]any{"deleted": false, "id": enc("pl-q"), "key": enc(""), "type": enc("task"), "project": enc(""), "status": enc("open")}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("base projection %v, want %v", got, want)
	}
	patch := driver.Version{Ref: ref("pl-q"), Revision: model.Natural64(4), Principal: author, Patch: []byte(`[{"op":"replace","path":"","value":{"type":"epic"}}]`)}
	raw, err = json.Marshal(patch)
	if err != nil {
		t.Fatal(err)
	}
	if fields, err = queryFields(raw); err != nil || !bytes.Contains(fields, []byte(enc("epic"))) {
		t.Fatalf("patch projection %s (%v)", fields, err)
	}
	broken := driver.Version{Ref: ref("pl-q"), Revision: model.Natural64(5), Principal: author, Base: true, Body: []byte(`not json`)}
	raw, err = json.Marshal(broken)
	if err != nil {
		t.Fatal(err)
	}
	if fields, err = queryFields(raw); err != nil || !bytes.Contains(fields, []byte(`"body_error":true`)) {
		t.Fatalf("undecodable body projection %s (%v)", fields, err)
	}
	gone := driver.Version{Ref: ref("pl-q"), Revision: model.Natural64(6), Principal: author, Deleted: true}
	raw, err = json.Marshal(gone)
	if err != nil {
		t.Fatal(err)
	}
	if fields, err = queryFields(raw); err != nil || bytes.Contains(fields, []byte("status")) || !bytes.Contains(fields, []byte(`"deleted":true`)) {
		t.Fatalf("tombstone projection %s (%v)", fields, err)
	}
}

func TestEveryMappedTableHasAPlaneOrAnExclusion(t *testing.T) {
	read := map[string]bool{}
	for _, p := range planes() {
		for _, table := range p.srcTables {
			read[table] = true
		}
		if len(p.cols) == 0 || p.dst == "" || p.srcSQL == "" || p.convert == nil {
			t.Fatalf("plane %q is incomplete", p.name)
		}
	}
	excluded := map[string]bool{"active_lease": true, "objects": true}
	for table := range sqliteTables {
		if !read[table] && !excluded[table] {
			t.Fatalf("SQLite table %q is mapped for validation but no plane reads it", table)
		}
	}
	// A schema 4 store maps the same tables plus blob_chunks, and a plane reads every
	// one of them too: no chunked-blob row can be validated yet never copied.
	for table := range streamedColumns {
		if !read[table] && !excluded[table] {
			t.Fatalf("SQLite schema 4 table %q is mapped for validation but no plane reads it", table)
		}
	}
	names := map[string]bool{}
	for _, p := range planes() {
		if names[p.name] {
			t.Fatalf("duplicate plane %q", p.name)
		}
		names[p.name] = true
	}
}

// emptyFixture is a freshly created store: every core table exists, none holds
// data beyond the identity row.
func emptyFixture(t *testing.T) string {
	t.Helper()
	ctx := testContext(t)
	path, store, lease := openFixtureStore(t, ctx)
	closeFixtureStore(t, ctx, store, lease)
	return path
}

func TestSourceRefusesUnmappedNonEmptyTable(t *testing.T) {
	path := emptyFixture(t)
	rawSQLite(t, path, `CREATE TABLE surprise (x TEXT)`, `INSERT INTO surprise(x) VALUES ('data')`)
	_, err := openSource(testContext(t), path, false, time.Now())
	if !errors.Is(err, ErrUnmappedTable) {
		t.Fatalf("non-empty unknown table: %v", err)
	}
}

func TestSourceIgnoresUnmappedEmptyTable(t *testing.T) {
	path := emptyFixture(t)
	rawSQLite(t, path, `CREATE TABLE harmless (x TEXT)`)
	src, err := openSource(testContext(t), path, false, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	defer src.close()
	if len(src.receipt.IgnoredEmptyTables) != 1 || src.receipt.IgnoredEmptyTables[0] != "harmless" {
		t.Fatalf("ignored tables=%v", src.receipt.IgnoredEmptyTables)
	}
}

func TestSourceRefusesChangedColumnsAndOtherSchemas(t *testing.T) {
	// A schema 3 store has exactly the three blob columns; a fourth is a column this
	// tool would drop, so it is refused (a schema 4 store has it by right).
	path := emptyFixture(t)
	rawSQLite(t, path, `ALTER TABLE blobs ADD COLUMN stream_size INTEGER`)
	if _, err := openSource(testContext(t), path, false, time.Now()); !errors.Is(err, ErrUnsupportedSource) {
		t.Fatalf("extra column: %v", err)
	}
	// A schema 4 label alone is not a schema 4 store: it needs the structure a
	// native restore writes.
	other := emptyFixture(t)
	rawSQLite(t, other, `UPDATE meta SET schema_version=4 WHERE singleton=1`)
	if _, err := openSource(testContext(t), other, false, time.Now()); !errors.Is(err, ErrUnsupportedSource) {
		t.Fatalf("schema version 4 without its tables: %v", err)
	}
	future := emptyFixture(t)
	rawSQLite(t, future, `UPDATE meta SET schema_version=5 WHERE singleton=1`)
	if _, err := openSource(testContext(t), future, false, time.Now()); !errors.Is(err, ErrUnsupportedSource) {
		t.Fatalf("schema version 5: %v", err)
	}
	view := emptyFixture(t)
	rawSQLite(t, view, `CREATE VIEW sneaky AS SELECT key FROM records`)
	if _, err := openSource(testContext(t), view, false, time.Now()); !errors.Is(err, ErrUnsupportedSource) {
		t.Fatalf("view: %v", err)
	}
}

func TestSourceRefusesInconsistentStore(t *testing.T) {
	path := emptyFixture(t)
	rawSQLite(t, path, `INSERT INTO records(key, data) VALUES ('orphan', X'7b7d')`)
	if _, err := openSource(testContext(t), path, false, time.Now()); !errors.Is(err, ErrSourceInconsistent) {
		t.Fatalf("record without an object: %v", err)
	}
}

func TestSourceRefusesALiveLeaseUnlessAllowed(t *testing.T) {
	path := emptyFixture(t)
	future := time.Now().Add(time.Hour).UnixNano()
	rawSQLite(t, path, fmt.Sprintf(`UPDATE active_lease SET token='held', holder='server', expires=%d WHERE singleton=1`, future))
	if _, err := openSource(testContext(t), path, false, time.Now()); !errors.Is(err, ErrSourceLive) {
		t.Fatalf("live lease: %v", err)
	}
	src, err := openSource(testContext(t), path, true, time.Now())
	if err != nil {
		t.Fatalf("explicitly allowed live lease: %v", err)
	}
	src.close()
}

func TestSourceIsReadOnlyAndUnchanged(t *testing.T) {
	ctx := testContext(t)
	fx := buildMultiRevisionStore(t, ctx)
	before, err := captureFile(ctx, fx.path, true)
	if err != nil {
		t.Fatal(err)
	}
	src, err := openSource(ctx, fx.path, false, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err = src.tx.ExecContext(ctx, `CREATE TABLE should_fail (x INTEGER)`); err == nil {
		t.Fatal("the source connection accepted a write")
	}
	if _, err = src.tx.ExecContext(ctx, `DELETE FROM records`); err == nil {
		t.Fatal("the source connection accepted a delete")
	}
	for _, p := range planes() {
		if err = src.stream(ctx, p, func(row) error { return nil }); err != nil {
			t.Fatalf("plane %s: %v", p.name, err)
		}
	}
	if err = src.verifyStable(ctx); err != nil {
		t.Fatal(err)
	}
	src.close()
	after, err := captureFile(ctx, fx.path, true)
	if err != nil {
		t.Fatal(err)
	}
	if !sameFile(before, after) {
		t.Fatal("reading the source changed the database file")
	}
}

// ---- Real-PostgreSQL tests ------------------------------------------------

// (a) An unmarked multi-revision store transfers, verifies plane by plane, and
// reopens cold through the stock driver with historical readbacks intact.
func TestTransferUnmarkedMultiRevisionStore(t *testing.T) {
	ctx := testContext(t)
	dsn := freshTarget(t)
	fx := buildMultiRevisionStore(t, ctx)
	receipt, err := TransferAndVerify(ctx, Options{SQLitePath: fx.path, PostgresDSN: dsn, BatchRows: 2})
	if err != nil {
		t.Fatalf("transfer and verify: %v", err)
	}
	if !receipt.Verified || receipt.API == nil || receipt.Status != StatusVerified || !receipt.Committed || receipt.Transfer == nil {
		t.Fatalf("receipt is not a verified, committed transfer: %+v", receipt)
	}
	if receipt.Transfer.Source.SHA256 != receipt.Source.SHA256 || !receipt.Source.StableAfterRead || receipt.Source.WALBytes != 0 || receipt.Source.FileID == "" {
		t.Fatalf("source evidence=%+v transfer-phase=%+v", receipt.Source, receipt.Transfer.Source)
	}
	if api := receipt.API; !api.LeaseReleased || api.LeaseEpoch != api.LeaseEpochBefore+1 || api.CoreSessions != 1 || !api.AllocatorSnapshot || api.PANMarkerRevision != 0 || api.PANAuthenticated {
		t.Fatalf("cold verification lease or session evidence=%+v", api)
	}
	requireNoCredentials(t, receipt, dsn)
	for _, plane := range []struct {
		name string
		rows uint64
	}{{"records", 5}, {"blobs", 1}, {"checkpoints", 2}, {"receipts", 1}, {"core_sessions", 1}} {
		got := planeByName(t, receipt, plane.name)
		if got.SourceRows != plane.rows || got.TargetRows == nil || *got.TargetRows != plane.rows || got.SourceDigest != got.TargetDigest {
			t.Fatalf("plane %s=%+v, want %d rows with equal digests", plane.name, got, plane.rows)
		}
	}
	if planeByName(t, receipt, "versions").SourceRows < 5 || planeByName(t, receipt, "changesets").SourceRows != 7 {
		t.Fatalf("history planes=%+v", receipt.Planes)
	}
	// The allocator plane holds the sealed journal and the live rows the stock
	// driver wrote for the profile and its parent counter, one for one.
	journal := sqliteCount(t, fx.path, `SELECT COUNT(*) FROM allocator_states WHERE prefix LIKE 'allocator-snapshot/%'`)
	all := sqliteCount(t, fx.path, `SELECT COUNT(*) FROM allocator_states`)
	if journal == 0 || all-journal == 0 {
		t.Fatalf("the fixture has %d journal rows and %d live rows; both must exist", journal, all-journal)
	}
	allocators := planeByName(t, receipt, "allocator_states")
	if allocators.SourceRows != uint64(all) || allocators.TargetRows == nil || *allocators.TargetRows != uint64(all) || allocators.SourceDigest != allocators.TargetDigest ||
		receipt.API.AllocatorStateRows != uint64(all) {
		t.Fatalf("allocator plane=%+v (api rows %d), want %d rows with equal digests", allocators, receipt.API.AllocatorStateRows, all)
	}
	if receipt.API.Blobs != 1 || receipt.API.BlobRevisionGates != 1 || receipt.API.Checkpoints != 2 || receipt.API.Receipts != 1 || receipt.API.AbsentRecords != 1 {
		t.Fatalf("stock driver readbacks=%+v", receipt.API)
	}

	// Independent cold reopen, exactly as a stock server would start.
	store, err := postgres.Open(ctx, driver.Config{DSN: dsn})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	meta, err := store.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if string(meta.StoreID) != receipt.Source.StoreID || meta.Incarnation != receipt.Source.Incarnation || meta.Head.String() != "7" || !meta.HistoryFloor.IsZero() {
		t.Fatalf("target meta=%+v source=%+v", meta, receipt.Source)
	}
	at := func(n uint64) driver.Reader {
		rev := model.Natural64(n)
		r, err := store.Read(ctx, driver.View{Incarnation: meta.Incarnation, At: &rev})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = r.Close() })
		return r
	}
	records, err := at(1).Get(ctx, []driver.Ref{ref("pl-alpha")})
	if err != nil || len(records) != 1 || !strings.Contains(string(records[0].Body), `"v":1`) {
		t.Fatalf("alpha at revision 1=%v %v", records, err)
	}
	records, err = at(5).Get(ctx, []driver.Ref{ref("pl-alpha"), ref("pl-beta"), ref("pl-gamma")})
	if err != nil || len(records) != 2 {
		t.Fatalf("head records=%v %v (beta is deleted)", records, err)
	}
	if records, err = at(2).Get(ctx, []driver.Ref{ref("pl-beta")}); err != nil || len(records) != 1 {
		t.Fatalf("beta before its deletion=%v %v", records, err)
	}
	if _, err = at(1).Blob(ctx, fx.blob); !errors.Is(err, driver.ErrNotFound) {
		t.Fatalf("blob before its publication revision: %v", err)
	}
	if data, err := at(2).Blob(ctx, fx.blob); err != nil || string(data) != "blob published at an early revision" {
		t.Fatalf("blob at its publication revision=%q %v", data, err)
	}
	// The allocator continuation and the parent counter read the same through the
	// stock API of both engines: the PostgreSQL target, and a stock SQLite open of
	// a scratch copy of the source (the source itself is never opened for write).
	scratch := filepath.Join(t.TempDir(), "plug.db")
	copyFile(t, fx.path, scratch)
	if _, err := os.Stat(fx.path + "-wal"); err == nil {
		copyFile(t, fx.path+"-wal", scratch+"-wal")
	}
	sqliteStore, err := sqlitestore.Driver{}.Open(ctx, driver.Config{DSN: scratch})
	if err != nil {
		t.Fatal(err)
	}
	defer sqliteStore.Close()
	wantProfile, wantInventory := stockAllocatorView(t, ctx, sqliteStore, "fixture")
	gotProfile, gotInventory := stockAllocatorView(t, ctx, store, "fixture")
	if wantProfile.LastID != 4 || len(wantInventory.Projects) != 1 || (wantProfile.Children["fixture-4"] != 1 && len(wantInventory.Parents) != 1) {
		t.Fatalf("the fixture's allocator is not the profile, top-level advance and parent counter it should hold: %+v %+v", wantProfile, wantInventory)
	}
	if !sameJSON(t, wantProfile, gotProfile) || !sameInventory(t, wantInventory, gotInventory) {
		t.Fatalf("allocator state differs through the stock API:\nsource %+v %+v\ntarget %+v %+v", wantProfile, wantInventory, gotProfile, gotInventory)
	}
	if snapshot, err := at(7).(driver.AllocatorSnapshotReader).AllocatorSnapshot(ctx); err != nil {
		t.Fatalf("the stock allocator snapshot of the transferred store: %v (%+v)", err, snapshot)
	}
	if cp, err := store.LoadCheckpoint(ctx, "delivery"); err != nil || cp.Generation != 2 || string(cp.Payload) != "cursor2" {
		t.Fatalf("checkpoint=%+v %v", cp, err)
	}
	if cp, err := store.LoadCheckpoint(ctx, "provider/x"); err != nil || cp.Generation != 1 || len(cp.Payload) != 0 {
		t.Fatalf("empty-payload checkpoint=%+v %v", cp, err)
	}
	if found, err := at(5).IdempotencyByKey(ctx, "anonymous:", "agent-a", "test.update", "update-alpha"); err != nil || found == nil || found.RequestHash != "hash-1" || found.Commit.Revision.String() != "3" {
		t.Fatalf("receipt=%+v %v", found, err)
	}
	lease, err := store.Lease(ctx, "cold-start", driver.LeaseTTL)
	if err != nil {
		t.Fatalf("a cold server cannot take the lease: %v", err)
	}
	if err = lease.Release(ctx); err != nil {
		t.Fatal(err)
	}
}

// (b) The typed source indexes and edge-property planes transfer and read back
// through the stock driver's own conformance checks.
func TestTransferTypedSourceAndEdgePropertyPlanes(t *testing.T) {
	ctx := testContext(t)
	dsn := freshTarget(t)
	path, store, lease := openFixtureStore(t, ctx)
	check := sourceactivation.EdgeProperties(t, store, lease)
	closeFixtureStore(t, ctx, store, lease)
	receipt, err := TransferAndVerify(ctx, Options{SQLitePath: path, PostgresDSN: dsn})
	if err != nil {
		t.Fatalf("transfer and verify: %v", err)
	}
	for _, name := range []string{"edge_property_epochs", "edge_property_facts"} {
		plane := planeByName(t, receipt, name)
		if plane.SourceRows == 0 || plane.TargetRows == nil || *plane.TargetRows != plane.SourceRows || plane.SourceDigest != plane.TargetDigest {
			t.Fatalf("plane %s=%+v", name, plane)
		}
	}
	for _, p := range receipt.Planes {
		t.Logf("plane %s rows=%d", p.Plane, p.SourceRows)
	}
	reopened, err := postgres.Open(ctx, driver.Config{DSN: dsn})
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	check(reopened)
}

// versions.query_fields is derived by this package. Compare it with the rows the
// stock driver writes for the same versions.
func TestQueryFieldsMatchRowsTheStockDriverWrote(t *testing.T) {
	ctx := testContext(t)
	dsn := freshTarget(t)
	store, err := postgres.Open(ctx, driver.Config{DSN: dsn})
	if err != nil {
		t.Fatal(err)
	}
	lease, err := store.Lease(ctx, "native", driver.LeaseTTL)
	if err != nil {
		t.Fatal(err)
	}
	seedOne(t, ctx, store, lease, driver.ChangesetHeader{}, "pl-native", model.OpCreate, `{"type":"task","project":"p","status":"open"}`)
	seedOne(t, ctx, store, lease, driver.ChangesetHeader{}, "pl-native", model.OpPatch, `{"type":"epic","status":null}`)
	seedOne(t, ctx, store, lease, driver.ChangesetHeader{}, "pl-bad", model.OpCreate, `"scalar body"`)
	seedOne(t, ctx, store, lease, driver.ChangesetHeader{}, "pl-native", model.OpDelete, ``)
	if err = lease.Release(ctx); err != nil {
		t.Fatal(err)
	}
	if err = store.Close(); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	rows, err := db.QueryContext(ctx, `SELECT value, query_fields::text FROM plug_postgres.versions`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	checked := 0
	for rows.Next() {
		var value []byte
		var stored string
		if err = rows.Scan(&value, &stored); err != nil {
			t.Fatal(err)
		}
		mine, err := queryFields(value)
		if err != nil {
			t.Fatal(err)
		}
		mineNorm, err := normalizeJSON(mine)
		if err != nil {
			t.Fatal(err)
		}
		storedNorm, err := normalizeJSON([]byte(stored))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(mineNorm, storedNorm) {
			t.Fatalf("query_fields differ for %s:\nthis package: %s\nstock driver: %s", value, mineNorm, storedNorm)
		}
		checked++
	}
	if err = rows.Err(); err != nil || checked != 4 {
		t.Fatalf("checked %d versions (%v)", checked, err)
	}
}

// (c) A non-empty target is refused before anything is written, including one
// that holds only a checkpoint row or a nonzero head.
func TestTransferRefusesNonEmptyTargets(t *testing.T) {
	ctx := testContext(t)
	fx := buildMultiRevisionStore(t, ctx)
	for _, scenario := range []struct {
		name  string
		setup func(*testing.T, context.Context, *postgres.Store, driver.ActiveLease)
	}{
		{"checkpoint_only", func(t *testing.T, ctx context.Context, store *postgres.Store, lease driver.ActiveLease) {
			if _, err := store.SaveCheckpoint(ctx, lease, "lone", 0, []byte("x")); err != nil {
				t.Fatal(err)
			}
		}},
		{"nonzero_head", func(t *testing.T, ctx context.Context, store *postgres.Store, lease driver.ActiveLease) {
			seedOne(t, ctx, store, lease, driver.ChangesetHeader{}, "pl-existing", model.OpCreate, `{}`)
		}},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			dsn := freshTarget(t)
			store, err := postgres.Open(ctx, driver.Config{DSN: dsn})
			if err != nil {
				t.Fatal(err)
			}
			lease, err := store.Lease(ctx, "occupant", driver.LeaseTTL)
			if err != nil {
				t.Fatal(err)
			}
			scenario.setup(t, ctx, store, lease)
			before, err := store.Meta(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if err = lease.Release(ctx); err != nil {
				t.Fatal(err)
			}
			if err = store.Close(); err != nil {
				t.Fatal(err)
			}
			receipt, err := Transfer(ctx, Options{SQLitePath: fx.path, PostgresDSN: dsn})
			if !errors.Is(err, ErrTargetNotEmpty) || receipt != nil {
				t.Fatalf("transfer into a populated target: receipt=%v err=%v", receipt, err)
			}
			if err = AssertTargetEmpty(ctx, dsn); !errors.Is(err, ErrTargetNotEmpty) {
				t.Fatalf("assert empty: %v", err)
			}
			reopened, err := postgres.Open(ctx, driver.Config{DSN: dsn})
			if err != nil {
				t.Fatal(err)
			}
			defer reopened.Close()
			after, err := reopened.Meta(ctx)
			if err != nil || after.StoreID != before.StoreID || after.Head != before.Head {
				t.Fatalf("a refused transfer changed the target: before=%+v after=%+v %v", before, after, err)
			}
		})
	}
}

// (d) A cancellation midway rolls back the whole transfer and leaves the target
// exactly as empty as it was.
func TestTransferCancellationLeavesTargetEmpty(t *testing.T) {
	ctx := testContext(t)
	dsn := freshTarget(t)
	fx := buildMultiRevisionStore(t, ctx)
	if err := AssertTargetEmpty(ctx, dsn); err != nil {
		t.Fatal(err)
	}
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	batches := 0
	_, err := Transfer(runCtx, Options{SQLitePath: fx.path, PostgresDSN: dsn, BatchRows: 1, OnBatch: func(plane string, rows uint64) {
		batches++
		if plane == "records" && rows >= 1 {
			cancel()
		}
	}})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled transfer: %v", err)
	}
	if batches == 0 {
		t.Fatal("the transfer was cancelled before it published anything")
	}
	if err = AssertTargetEmpty(ctx, dsn); err != nil {
		t.Fatalf("the cancelled transfer left data behind: %v", err)
	}
	// The same target then accepts a complete transfer.
	if _, err = TransferAndVerify(ctx, Options{SQLitePath: fx.path, PostgresDSN: dsn}); err != nil {
		t.Fatalf("transfer after a cancelled attempt: %v", err)
	}
}

// Verify must fail loudly when a single byte of the target drifts.
func TestVerifyDetectsTargetDrift(t *testing.T) {
	ctx := testContext(t)
	dsn := freshTarget(t)
	fx := buildMultiRevisionStore(t, ctx)
	if _, err := TransferAndVerify(ctx, Options{SQLitePath: fx.path, PostgresDSN: dsn}); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err = db.ExecContext(ctx, `UPDATE plug_postgres.checkpoints SET payload='\x00'::bytea WHERE key='delivery'::bytea`); err != nil {
		t.Fatal(err)
	}
	receipt, err := Verify(ctx, Options{SQLitePath: fx.path, PostgresDSN: dsn})
	if !errors.Is(err, ErrParityMismatch) || receipt == nil || receipt.Verified {
		t.Fatalf("drifted target: receipt=%+v err=%v", receipt, err)
	}
	if plane := planeByName(t, receipt, "checkpoints"); plane.SourceDigest == plane.TargetDigest {
		t.Fatalf("the drifted plane kept its digest: %+v", plane)
	}
}
