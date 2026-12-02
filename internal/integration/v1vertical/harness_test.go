package v1vertical_test

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/integration/v1host"
	"github.com/buildbetter-app/plugs/internal/storage/conformance"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// harnessSuite is the evidence suite of the harness self-test cells:
// $TEST_UNDECLARED_OUTPUTS_DIR/v1-vertical/<engine>/.
const harnessSuite = "v1-vertical"

// harnessCell is one brief cell and the v1-integ step that lands its body.
type harnessCell struct{ id, lands string }

// harnessCells are the brief's harness self-test cells, run through the
// public wire on both engines against the stock fixed CP7 host.
func harnessCells() []harnessCell {
	return []harnessCell{
		{"H1-engines", "S4"},
		{"H2-fixed-reads", "S6"},
		{"H3-cold-reopen-replay", "S4"},
		{"H4-redaction", "S4"},
	}
}

// TestHarness predeclares the harness cells on both engines. Cells whose
// bodies have not landed yet stay NOT_RUN with that reason; none of them
// can pass without executing through the public HTTP route.
func TestHarness(t *testing.T) {
	v1host.Engines(t, func(t *testing.T, e v1host.Engine) {
		var ids []string
		for _, c := range harnessCells() {
			ids = append(ids, c.id)
		}
		rec := v1host.NewRecorder(t, harnessSuite, e, ids...)
		for _, c := range harnessCells() {
			rec.NotRun(c.id, "not executed: the cell body lands in v1-integ step "+c.lands)
		}
		checkPredeclared(t, rec, ids)
	})
}

// checkPredeclared reads the recorder's cells.json back and checks that
// every harness cell is predeclared NOT_RUN with a reason.
func checkPredeclared(t *testing.T, rec *v1host.Recorder, ids []string) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(rec.Dir(), v1host.CellsFile))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Suite  string   `json:"suite"`
		Engine string   `json:"engine"`
		Order  []string `json:"order"`
		Cells  map[string]struct {
			Status string `json:"status"`
			Reason string `json:"reason"`
			Proof  string `json:"proof"`
		} `json:"cells"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Suite != harnessSuite || doc.Engine != rec.Engine() || !slices.Equal(doc.Order, ids) || len(doc.Cells) != len(ids) {
		t.Fatalf("cells.json: suite %q engine %q order %v (%d cells)", doc.Suite, doc.Engine, doc.Order, len(doc.Cells))
	}
	for _, id := range ids {
		c := doc.Cells[id]
		if c.Status != v1host.StatusNotRun || c.Reason == "" || c.Proof != "" {
			t.Fatalf("cell %s: %+v, want NOT_RUN with a reason", id, c)
		}
	}
	t.Logf("%s: %d harness cells predeclared NOT_RUN in %s", rec.Engine(), len(ids), filepath.Join(rec.Dir(), v1host.CellsFile))
}

// requiredTables are durable tables every inventory must contain.
var requiredTables = map[string][]string{
	v1host.EngineSQLite:   {"meta", "records", "versions", "changesets", "replays"},
	v1host.EnginePostgres: {"plug_postgres.meta", "plug_postgres.records", "plug_postgres.versions", "plug_postgres.changesets", "plug_postgres.receipts"},
}

// leaseTables are the volatile lease tables, which a renewal rewrites.
var leaseTables = map[string]string{
	v1host.EngineSQLite:   "active_lease",
	v1host.EnginePostgres: "plug_postgres.lease",
}

// TestEngines is a harness smoke test, not an acceptance cell: it makes no
// public-wire claim. On each engine it opens a fresh store, reads digests
// through a separate read-only connection, checks the dynamic inventory and
// the volatile-table policy, and checks that a seeded protected record, a
// rolled-back write, a lease renewal, close and cold reopen move exactly
// what they should. The PostgreSQL arm is mandatory.
func TestEngines(t *testing.T) {
	v1host.Engines(t, func(t *testing.T, e v1host.Engine) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		store, err := e.Open(ctx)
		if err != nil {
			t.Fatal(err)
		}
		closed := false
		t.Cleanup(func() {
			if !closed {
				_ = store.Close()
			}
		})
		lease, err := store.Lease(ctx, "v1vertical-engines", driver.LeaseTTL)
		if err != nil {
			t.Fatal(err)
		}
		checkIdentity(t, ctx, e)

		rb, err := e.OpenReadback(ctx)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = rb.Close() })
		if _, err := rb.ExecContext(ctx, `CREATE TABLE v1host_readonly_probe (x integer)`); err == nil {
			t.Fatal("the readback connection accepted a write")
		}
		read := func(step string) v1host.StoreDigest {
			t.Helper()
			d, err := v1host.ReadDigest(ctx, rb, e.Name)
			if err != nil {
				t.Fatalf("%s: %v", step, err)
			}
			t.Logf("readback %s: head=%d floor=%d records=%d receipts=%d changesets=%d digest=%s", step, d.Head, d.HistoryFloor, d.Records, d.Receipts, d.Changesets, d.Digest)
			return d
		}

		d0 := read("open")
		meta, err := store.Meta(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if d0.StoreID != string(meta.StoreID) || d0.Incarnation != meta.Incarnation {
			t.Fatal("the readback reached a different store than the driver handle")
		}
		if d0.Head != 0 || d0.HistoryFloor != 0 || d0.Records != 0 || d0.Receipts != 0 || d0.Changesets != 0 {
			t.Fatalf("fresh store counters: %+v", d0)
		}
		checkInventory(t, e.Name, d0)

		// One keyed protected record: head +1, one changeset, one receipt,
		// one live record.
		if _, err := conformance.Seed(ctx, store, lease, seedHeader("engines-seed"), seedChange("fixture/v1vertical-engines-one")); err != nil {
			t.Fatal(err)
		}
		d1 := read("seed")
		v1host.RequireWrite(t, "seed", d0, d1, v1host.WriteDelta{Head: 1, Receipts: 1, Records: 1})

		// A rolled-back write publishes nothing durable. On PostgreSQL its
		// lock rows are committed outside the write transaction, which is
		// why plug_postgres.locks is volatile.
		if err := conformance.SeedRollback(ctx, store, lease, seedHeader("engines-rollback"), seedChange("fixture/v1vertical-engines-two")); err != nil {
			t.Fatal(err)
		}
		d2 := read("rollback")
		v1host.RequireZeroWrite(t, "rollback", d1, d2)
		if e.Name == v1host.EnginePostgres && !slices.Contains(d1.Changed(d2), "plug_postgres.locks") {
			t.Fatalf("the rolled-back write did not touch plug_postgres.locks: %v", d1.Changed(d2))
		}

		// A renewal rewrites only the volatile lease row.
		time.Sleep(5 * time.Millisecond)
		if err := lease.Renew(ctx); err != nil {
			t.Fatal(err)
		}
		d3 := read("renew")
		v1host.RequireZeroWrite(t, "renew", d2, d3)
		if !slices.Contains(d2.Changed(d3), leaseTables[e.Name]) {
			t.Fatalf("the renewal did not touch %s: %v", leaseTables[e.Name], d2.Changed(d3))
		}

		// Close, then read the closed store through the same readback.
		if err := lease.Release(ctx); err != nil {
			t.Fatal(err)
		}
		closed = true
		if err := store.Close(); err != nil {
			t.Fatal(err)
		}
		d4 := read("closed")
		v1host.RequireZeroWrite(t, "close", d3, d4)

		// Cold reopen with a new lease changes nothing durable.
		reopened, err := e.Open(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer reopened.Close()
		second, err := reopened.Lease(ctx, "v1vertical-engines-reopen", driver.LeaseTTL)
		if err != nil {
			t.Fatal(err)
		}
		d5 := read("reopen")
		v1host.RequireZeroWrite(t, "reopen", d4, d5)
		if d5.Head != 1 || d5.Records != 1 || d5.Receipts != 1 {
			t.Fatalf("reopened store lost the seed: %+v", d5)
		}
		if err := second.Release(ctx); err != nil {
			t.Fatal(err)
		}

		// Fresh gives an unrelated location of the same engine.
		fresh := e.Fresh(t)
		if fresh.Name != e.Name || fresh.Location == e.Location {
			t.Fatalf("Fresh reused the location: %s %s", e, fresh)
		}
		other, err := fresh.Open(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer other.Close()
		f0, err := fresh.ReadDigest(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if f0.StoreID == d0.StoreID || f0.Head != 0 || f0.Records != 0 {
			t.Fatalf("the fresh location is not a new store: %+v", f0)
		}
	})
}

func seedHeader(key string) driver.ChangesetHeader {
	return driver.ChangesetHeader{
		Principal: model.PrincipalRef{Kind: "system", ID: "v1-configuration"},
		Method:    "v1vertical.enginesSmoke", IdempotencyKey: key, RequestHash: "request-" + key,
	}
}

func seedChange(id string) []conformance.FixtureChange {
	return []conformance.FixtureChange{{
		Ref: model.RefByID(id, model.Natural64(0)), Kind: "v1vertical-fixture", Op: model.OpCreate,
		Body: []byte(`{"v1vertical":"` + id + `"}`),
	}}
}

func checkIdentity(t *testing.T, ctx context.Context, e v1host.Engine) {
	t.Helper()
	id, err := e.Identity(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if id.Engine != e.Name || id.Location != e.Location || id.Version == "" {
		t.Fatalf("engine identity: %+v", id)
	}
	switch e.Name {
	case v1host.EngineSQLite:
		if id.JournalMode != "wal" || id.Fixture != nil {
			t.Fatalf("SQLite identity: %+v", id)
		}
	case v1host.EnginePostgres:
		f := id.Fixture
		if f == nil || id.SystemIdentifier == "" || id.Database != e.Location || f.SystemIdentifier != id.SystemIdentifier {
			t.Fatalf("PostgreSQL identity: %+v", id)
		}
		if !strings.HasPrefix(f.ContainerName, "plug-swarm-v1-vertical-") || f.RunLabel != os.Getenv(v1host.RunLabelEnv) || f.Image != v1host.PostgresImage {
			t.Fatalf("fixture is not this run's container: %+v", f)
		}
		host, port, err := net.SplitHostPort(f.Address)
		if err != nil || host != "127.0.0.1" || port == "55433" || !slices.Contains(f.ContainerIPs, f.ServerAddress) {
			t.Fatalf("fixture address: %+v", f)
		}
	}
	data, err := json.Marshal(id)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range e.Secrets() {
		if strings.Contains(string(data), string(secret)) {
			t.Fatal("the engine identity contains a DSN")
		}
	}
	t.Logf("engine identity: %s", data)
}

func checkInventory(t *testing.T, engine string, d v1host.StoreDigest) {
	t.Helper()
	names := make([]string, 0, len(d.Tables))
	for _, table := range d.Tables {
		names = append(names, table.Name)
	}
	for _, name := range requiredTables[engine] {
		if _, ok := d.Table(name); !ok {
			t.Fatalf("%s inventory lacks %s: %v", engine, name, names)
		}
	}
	if _, ok := d.Table("v1host_readonly_probe"); ok {
		t.Fatal("the refused readback write created a table")
	}
	volatile := v1host.VolatileTables(engine)
	for name, reason := range volatile {
		if table, ok := d.Table(name); !ok || table.Volatile != reason {
			t.Fatalf("%s: volatile table %s is missing or not flagged", engine, name)
		}
	}
	flagged := 0
	for _, table := range d.Tables {
		if table.Volatile != "" {
			flagged++
		}
	}
	if flagged != len(volatile) {
		t.Fatalf("%s: %d tables flagged volatile, want %d", engine, flagged, len(volatile))
	}
	t.Logf("%s inventory (%d tables, volatile %d): %v", engine, len(names), flagged, names)
}
