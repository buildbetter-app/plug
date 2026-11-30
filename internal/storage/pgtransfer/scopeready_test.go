package pgtransfer

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/storage/conformance/sourceactivation"
)

var readyTables = []string{"scope_ready_epochs", "scope_ready_scopes", "scope_ready_live_order"}

// readyTablesChildFirst is the order the tables can be dropped in, children before
// their parents, to rebuild the shape of a store from before the projection.
var readyTablesChildFirst = []string{"scope_ready_live_order", "scope_ready_scopes", "scope_ready_epochs"}

// readyPlaneRows returns each ready plane's source row count, or the error that
// reading it raised.
func readyPlaneRows(t *testing.T, ctx context.Context, src *source) (map[string]uint64, error) {
	t.Helper()
	counts := map[string]uint64{}
	for _, name := range readyTables {
		n, err := planeRows(t, ctx, src, name)
		if err != nil {
			return nil, err
		}
		counts[name] = n
	}
	return counts, nil
}

// sqliteRow reads one row of a closed SQLite store into dest.
func sqliteRow(t *testing.T, path, query string, dest ...any) {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(path))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err = db.QueryRow(query).Scan(dest...); err != nil {
		t.Fatalf("%s: %v", query, err)
	}
}

// seedEdgeProperties builds a closed fixture whose edge-property epoch was
// published by the stock driver, and returns its path with the epoch's identity.
func seedEdgeProperties(t *testing.T, ctx context.Context) (path, incarnation, generation string) {
	t.Helper()
	path, store, lease := openFixtureStore(t, ctx)
	sourceactivation.EdgeProperties(t, store, lease)
	closeFixtureStore(t, ctx, store, lease)
	sqliteRow(t, path, `SELECT incarnation, generation FROM edge_property_epochs ORDER BY generation DESC LIMIT 1`, &incarnation, &generation)
	return path, incarnation, generation
}

// seedScopeReady adds the rows the stock writer keeps for one certified scope of
// the epoch: the epoch header, the scope header and three ordered members, one of
// them dynamic with a lease deadline and one that has no rank.
func seedScopeReady(t *testing.T, path, incarnation, generation string) {
	t.Helper()
	scope := []byte(`{"Overlay":"","Relation":"membership","Target":"team","Nested":true}`)
	execSQLite(t, path, `INSERT INTO scope_ready_epochs(incarnation,generation,source_id,closure_through,rank_through) VALUES(?,?,?,?,?)`,
		incarnation, generation, "ontology/ready-fixture", generation, generation)
	execSQLite(t, path, `INSERT INTO scope_ready_scopes(incarnation,generation,scope_key,member_count,max_depth) VALUES(?,?,?,3,2)`, incarnation, generation, scope)
	const row = `INSERT INTO scope_ready_live_order(incarnation,generation,scope_key,order_key,member_id,member_type,default_excluded,dynamic,lease_until) VALUES(?,?,?,?,?,?,?,?,?)`
	execSQLite(t, path, row, incarnation, generation, scope, []byte{0x01, 0x02}, []byte("member-a"), []byte("task"), 0, 0, nil)
	execSQLite(t, path, row, incarnation, generation, scope, []byte{0x01, 0x03}, []byte("member-b"), []byte("epic"), 1, 1, "2026-11-30T12:00:00.000000000Z")
	execSQLite(t, path, row, incarnation, generation, scope, nil, []byte("member-c"), []byte("task"), 0, 0, nil)
}

// A table the stock SQLite schema creates must be mapped, or the transfer would
// refuse a store the moment it holds a row in it, or worse accept it by ignoring
// it while it is empty and lose it when it is not. A fresh store is the oracle.
func TestEveryStockSQLiteTableIsMapped(t *testing.T) {
	path := emptyFixture(t)
	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(path))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	rows, err := db.Query(`SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite\_%' ESCAPE '\' ORDER BY name`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var tables []string
	for rows.Next() {
		var name string
		if err = rows.Scan(&name); err != nil {
			t.Fatal(err)
		}
		tables = append(tables, name)
	}
	if err = rows.Err(); err != nil {
		t.Fatal(err)
	}
	for _, name := range readyTables {
		if !slices.Contains(tables, name) {
			t.Fatalf("the stock SQLite schema no longer creates %s: %v", name, tables)
		}
	}
	for _, name := range tables {
		if _, mapped := sqliteTables[name]; !mapped {
			t.Fatalf("the stock SQLite schema creates %q, which this tool does not map", name)
		}
	}
}

// The three ready tables are PostgreSQL data tables the target must hold no row
// in, they are planes, and every plane follows the plane it references.
func TestReadyTablesAreOwnedAndFollowTheirParents(t *testing.T) {
	order := map[string]int{}
	for i, p := range planes() {
		order[p.name] = i
	}
	for _, name := range readyTables {
		if !slices.Contains(targetDataTables, name) || !ownedRelations[name] {
			t.Fatalf("%s is not an owned target data table", name)
		}
		if _, ok := order[name]; !ok {
			t.Fatalf("no plane copies %s", name)
		}
	}
	for _, edge := range [][2]string{
		{"edge_property_epochs", "scope_ready_epochs"}, {"edge_property_epochs", "scope_ready_scopes"}, {"scope_ready_scopes", "scope_ready_live_order"},
	} {
		if order[edge[0]] >= order[edge[1]] {
			t.Fatalf("plane %s must precede %s: its rows reference it", edge[0], edge[1])
		}
	}
}

func TestSourceReadsTheReadyProjectionExactly(t *testing.T) {
	ctx := testContext(t)
	path, incarnation, generation := seedEdgeProperties(t, ctx)
	seedScopeReady(t, path, incarnation, generation)
	src, err := openSource(ctx, path, false, time.Now())
	if err != nil {
		t.Fatalf("a store with a ready projection was refused: %v", err)
	}
	defer src.close()
	counts, err := readyPlaneRows(t, ctx, src)
	if err != nil {
		t.Fatal(err)
	}
	if counts["scope_ready_epochs"] != 1 || counts["scope_ready_scopes"] != 1 || counts["scope_ready_live_order"] != 3 {
		t.Fatalf("ready rows read: %v", counts)
	}
	for _, name := range src.receipt.IgnoredEmptyTables {
		if slices.Contains(readyTables, name) {
			t.Fatalf("a populated ready table was ignored as empty: %v", src.receipt.IgnoredEmptyTables)
		}
	}
}

// An unmarked store, or one never opened by a build with the projection, has no
// ready tables, and one opened by it has them empty. Both transfer as empty planes.
func TestSourceWithoutOrWithEmptyReadyTablesHasEmptyPlanes(t *testing.T) {
	ctx := testContext(t)
	empty := emptyFixture(t)
	absent := emptyFixture(t)
	for _, name := range readyTablesChildFirst {
		execSQLite(t, absent, `DROP TABLE `+name)
	}
	for name, path := range map[string]string{"empty tables": empty, "absent tables": absent} {
		src, err := openSource(ctx, path, false, time.Now())
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		counts, err := readyPlaneRows(t, ctx, src)
		src.close()
		if err != nil || counts["scope_ready_epochs"]+counts["scope_ready_scopes"]+counts["scope_ready_live_order"] != 0 {
			t.Fatalf("%s: rows=%v err=%v", name, counts, err)
		}
	}
	// A streamed (schema 4) store is judged the same way, with the tables empty or
	// absent. The live unmarked ledger is one of the latter.
	for name, drop := range map[string]bool{"schema 4 with empty ready tables": false, "schema 4 without the ready tables": true} {
		chunked := emptyFixture(t)
		upgradeToStreamed(t, chunked, nil, []testBlob{newTestBlob(0, chunkBytes+1, 4)})
		if drop {
			for _, table := range readyTablesChildFirst {
				execSQLite(t, chunked, `DROP TABLE `+table)
			}
		}
		src, err := openSource(ctx, chunked, false, time.Now())
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		counts, err := readyPlaneRows(t, ctx, src)
		src.close()
		if err != nil || counts["scope_ready_epochs"]+counts["scope_ready_scopes"]+counts["scope_ready_live_order"] != 0 {
			t.Fatalf("%s: rows=%v err=%v", name, counts, err)
		}
	}
}

func TestSourceRefusesAnOrphanedOrMisshapenReadyProjection(t *testing.T) {
	ctx := testContext(t)
	const missing = "00000000000000009999"
	scope := []byte(`{"Overlay":"","Relation":"membership","Target":"team","Nested":true}`)
	const order = `INSERT INTO scope_ready_live_order(incarnation,generation,scope_key,order_key,member_id,member_type,default_excluded,dynamic,lease_until) VALUES(?,?,?,?,?,?,0,0,NULL)`
	for _, tc := range []struct {
		name   string
		want   error
		mutate func(t *testing.T, path, incarnation, generation string)
	}{
		{"a ready epoch with no edge-property epoch", ErrSourceInconsistent, func(t *testing.T, path, incarnation, generation string) {
			execSQLite(t, path, `INSERT INTO scope_ready_epochs(incarnation,generation,source_id,closure_through,rank_through) VALUES(?,?,?,?,?)`,
				incarnation, missing, "ontology/x", missing, missing)
		}},
		{"a ready scope with no edge-property epoch", ErrSourceInconsistent, func(t *testing.T, path, incarnation, generation string) {
			execSQLite(t, path, `INSERT INTO scope_ready_scopes(incarnation,generation,scope_key,member_count,max_depth) VALUES(?,?,?,1,1)`, incarnation, missing, scope)
		}},
		{"an order row with no scope", ErrSourceInconsistent, func(t *testing.T, path, incarnation, generation string) {
			execSQLite(t, path, order, incarnation, generation, scope, []byte{1}, []byte("m"), []byte("task"))
		}},
		{"an order row under a scope key that has no header", ErrSourceInconsistent, func(t *testing.T, path, incarnation, generation string) {
			seedScopeReady(t, path, incarnation, generation)
			execSQLite(t, path, order, incarnation, generation, []byte("another-scope"), []byte{1}, []byte("m"), []byte("task"))
		}},
		{"a ready scope table with an extra column", ErrUnsupportedSource, func(t *testing.T, path, incarnation, generation string) {
			execSQLite(t, path, `ALTER TABLE scope_ready_scopes ADD COLUMN extra TEXT`)
		}},
		{"a ready order table that lost a column", ErrUnsupportedSource, func(t *testing.T, path, incarnation, generation string) {
			execSQLite(t, path, `DROP INDEX scope_ready_live_lease`)
			execSQLite(t, path, `ALTER TABLE scope_ready_live_order DROP COLUMN lease_until`)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path, incarnation, generation := seedEdgeProperties(t, ctx)
			tc.mutate(t, path, incarnation, generation)
			src, err := openSource(ctx, path, false, time.Now())
			if err == nil {
				src.close()
			}
			if !errors.Is(err, tc.want) {
				t.Fatalf("want %v, got %v", tc.want, err)
			}
		})
	}
}

// The projection is all present or all absent. A store with only some of its
// tables is refused whether they are empty or populated, because the planes of the
// missing tables read as empty and the transfer would drop what they held. The
// historical stores with none of the tables, and the complete family, are admitted
// by the tests above.
func TestSourceRefusesAPartialReadyFamily(t *testing.T) {
	ctx := testContext(t)
	for _, populated := range []bool{false, true} {
		// Every non-empty, proper subset of the three tables is kept in turn.
		for kept := 1; kept < 1<<len(readyTables)-1; kept++ {
			var keep, drop []string
			for i, name := range readyTables {
				if kept&(1<<i) != 0 {
					keep = append(keep, name)
				} else {
					drop = append(drop, name)
				}
			}
			name := strings.Join(keep, "+")
			if populated {
				name += " populated"
			} else {
				name += " empty"
			}
			t.Run(name, func(t *testing.T) {
				path, incarnation, generation := seedEdgeProperties(t, ctx)
				if populated {
					seedScopeReady(t, path, incarnation, generation)
				}
				for _, table := range drop {
					execSQLite(t, path, `DROP TABLE `+table)
				}
				src, err := openSource(ctx, path, false, time.Now())
				if err == nil {
					src.close()
				}
				if !errors.Is(err, ErrUnsupportedSource) {
					t.Fatalf("a family of %v without %v: want %v, got %v", keep, drop, ErrUnsupportedSource, err)
				}
				for _, table := range drop {
					if !strings.Contains(err.Error(), table) {
						t.Fatalf("the refusal does not name the missing table %s: %v", table, err)
					}
				}
			})
		}
	}
}

// ---- Real PostgreSQL --------------------------------------------------------

// The guard against the next table: everything the stock PostgreSQL schema
// provisions must be an owned relation, and every owned data table a plane of the
// transfer, so a table added to the schema can never be refused as unexpected,
// ignored, or left behind.
func TestEveryProvisionedTableIsOwnedAndTransferred(t *testing.T) {
	ctx := testContext(t)
	dsn := freshTarget(t)
	db := provisioned(t, ctx, dsn)
	rows, err := db.QueryContext(ctx, `SELECT table_name FROM information_schema.tables WHERE table_schema='plug_postgres' AND table_type='BASE TABLE' ORDER BY table_name`)
	if err != nil {
		t.Fatal(safeErr("list the provisioned tables", err))
	}
	defer rows.Close()
	planeTables := map[string]bool{}
	for _, p := range planes() {
		planeTables[p.dst] = true
	}
	var provisionedTables []string
	for rows.Next() {
		var name string
		if err = rows.Scan(&name); err != nil {
			t.Fatal(err)
		}
		provisionedTables = append(provisionedTables, name)
		if !ownedRelations[name] {
			t.Fatalf("the stock schema creates %q, which an inspection would refuse as unexpected", name)
		}
		if name != "lease" && name != "locks" && !planeTables[name] {
			t.Fatalf("the stock schema creates %q, which no plane transfers", name)
		}
	}
	if err = rows.Err(); err != nil {
		t.Fatal(err)
	}
	for _, name := range append([]string{"stream_blobs", "blob_chunks"}, readyTables...) {
		if !slices.Contains(provisionedTables, name) {
			t.Fatalf("the stock schema no longer creates %s: %v", name, provisionedTables)
		}
	}
	for name := range ownedRelations {
		if !slices.Contains(provisionedTables, name) {
			t.Fatalf("an owned relation %q is not created by the stock schema: %v", name, provisionedTables)
		}
	}
	if err := AssertTargetEmpty(ctx, dsn); err != nil {
		t.Fatalf("a freshly provisioned schema with the ready tables was refused: %v", err)
	}
}

// The ready projection transfers byte for byte and verifies by digest, with the
// foreign keys that tie it to its epoch holding in the target.
func TestTransferCarriesTheReadyProjectionLosslessly(t *testing.T) {
	ctx := testContext(t)
	dsn := freshTarget(t)
	path, incarnation, generation := seedEdgeProperties(t, ctx)
	seedScopeReady(t, path, incarnation, generation)
	receipt, err := TransferAndVerify(ctx, Options{SQLitePath: path, PostgresDSN: dsn, BatchRows: 2})
	if err != nil {
		t.Fatalf("transfer and verify: %v", err)
	}
	for name, rows := range map[string]uint64{"scope_ready_epochs": 1, "scope_ready_scopes": 1, "scope_ready_live_order": 3} {
		got := planeByName(t, receipt, name)
		if got.SourceRows != rows || got.TargetRows == nil || *got.TargetRows != rows || got.SourceDigest != got.TargetDigest {
			t.Fatalf("plane %s=%+v, want %d rows with equal digests", name, got, rows)
		}
	}
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(safeErr("open the target", err))
	}
	defer db.Close()
	var epochs, dynamic, ranked, withLease int
	if err = db.QueryRowContext(ctx, `SELECT
		(SELECT count(*) FROM plug_postgres.scope_ready_epochs WHERE source_id='ontology/ready-fixture' AND closure_through=generation AND rank_through=generation),
		(SELECT count(*) FROM plug_postgres.scope_ready_live_order WHERE dynamic=1 AND default_excluded=1 AND member_id='\x6d656d6265722d62'::bytea),
		(SELECT count(*) FROM plug_postgres.scope_ready_live_order WHERE order_key IS NOT NULL),
		(SELECT count(*) FROM plug_postgres.scope_ready_live_order WHERE lease_until='2026-11-30T12:00:00.000000000Z')`).Scan(&epochs, &dynamic, &ranked, &withLease); err != nil {
		t.Fatal(safeErr("read the transferred ready rows", err))
	}
	if epochs != 1 || dynamic != 1 || ranked != 2 || withLease != 1 {
		t.Fatalf("the target does not hold the exact ready rows: epochs=%d dynamic=%d ranked=%d lease=%d", epochs, dynamic, ranked, withLease)
	}
	// A populated ready table makes the target occupied, like any other data table.
	if _, err = Transfer(ctx, Options{SQLitePath: path, PostgresDSN: dsn}); !errors.Is(err, ErrTargetNotEmpty) {
		t.Fatalf("a second transfer into a target holding the ready projection: %v", err)
	}
}

// Drift in any ready plane of the target is a parity mismatch on that plane.
func TestVerifyDetectsReadyProjectionDrift(t *testing.T) {
	ctx := testContext(t)
	dsn := freshTarget(t)
	path, incarnation, generation := seedEdgeProperties(t, ctx)
	seedScopeReady(t, path, incarnation, generation)
	options := Options{SQLitePath: path, PostgresDSN: dsn}
	if _, err := TransferAndVerify(ctx, options); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(safeErr("open the target", err))
	}
	defer db.Close()
	const memberB = `member_id='\x6d656d6265722d62'::bytea`
	for _, tc := range []struct{ plane, change, repair string }{
		{"scope_ready_epochs", `UPDATE plug_postgres.scope_ready_epochs SET source_id='ontology/other'`, `UPDATE plug_postgres.scope_ready_epochs SET source_id='ontology/ready-fixture'`},
		{"scope_ready_scopes", `UPDATE plug_postgres.scope_ready_scopes SET member_count=member_count+1`, `UPDATE plug_postgres.scope_ready_scopes SET member_count=member_count-1`},
		{"scope_ready_live_order", `UPDATE plug_postgres.scope_ready_live_order SET dynamic=0, lease_until=NULL WHERE ` + memberB, `UPDATE plug_postgres.scope_ready_live_order SET dynamic=1, lease_until='2026-11-30T12:00:00.000000000Z' WHERE ` + memberB},
		{"scope_ready_live_order", `DELETE FROM plug_postgres.scope_ready_live_order WHERE order_key IS NULL`, `INSERT INTO plug_postgres.scope_ready_live_order(incarnation,generation,scope_key,order_key,member_id,member_type,default_excluded,dynamic,lease_until)
			SELECT incarnation,generation,scope_key,NULL,'\x6d656d6265722d63'::bytea,'\x7461736b'::bytea,0,0,NULL FROM plug_postgres.scope_ready_scopes`},
	} {
		t.Run(tc.plane+" "+tc.change[:24], func(t *testing.T) {
			if _, err := db.ExecContext(ctx, tc.change); err != nil {
				t.Fatal(safeErr("change the target", err))
			}
			receipt, err := Verify(ctx, options)
			if !errors.Is(err, ErrParityMismatch) || receipt == nil || receipt.Verified {
				t.Fatalf("drifted target: receipt=%+v err=%v", receipt, err)
			}
			if plane := planeByName(t, receipt, tc.plane); plane.SourceDigest == plane.TargetDigest {
				t.Fatalf("the drifted plane %s kept its digest", tc.plane)
			}
			if _, err := db.ExecContext(ctx, tc.repair); err != nil {
				t.Fatal(safeErr("repair the target", err))
			}
			if _, err := Verify(ctx, options); err != nil {
				t.Fatalf("the repaired target does not verify: %v", err)
			}
		})
	}
}

// A store from before the projection existed has no ready tables. It transfers
// exactly as it always did, to a target that holds none of their rows.
func TestTransferFromAStoreWithoutTheReadyTables(t *testing.T) {
	ctx := testContext(t)
	for name, prepare := range map[string]func(t *testing.T) string{
		"schema 3 without the tables": func(t *testing.T) string {
			path, _, _ := seedEdgeProperties(t, ctx)
			for _, table := range readyTablesChildFirst {
				execSQLite(t, path, `DROP TABLE `+table)
			}
			return path
		},
		// The shape of the live unmarked ledger: a chunked store that has never had
		// the projection. It must transfer and verify with three empty planes.
		"schema 4 without the tables": func(t *testing.T) string {
			path, _, _ := seedEdgeProperties(t, ctx)
			upgradeToStreamed(t, path, nil, []testBlob{newTestBlob(0, chunkBytes+7, 3)})
			for _, table := range readyTablesChildFirst {
				execSQLite(t, path, `DROP TABLE `+table)
			}
			return path
		},
		"schema 3 with empty tables": func(t *testing.T) string {
			path, _, _ := seedEdgeProperties(t, ctx)
			return path
		},
		"schema 4 with empty tables": func(t *testing.T) string {
			path, _, _ := seedEdgeProperties(t, ctx)
			upgradeToStreamed(t, path, nil, []testBlob{newTestBlob(0, chunkBytes+7, 3)})
			return path
		},
	} {
		t.Run(name, func(t *testing.T) {
			dsn := freshTarget(t)
			receipt, err := TransferAndVerify(ctx, Options{SQLitePath: prepare(t), PostgresDSN: dsn})
			if err != nil || !receipt.Verified {
				t.Fatalf("transfer and verify: %v", err)
			}
			for _, table := range readyTables {
				if got := planeByName(t, receipt, table); got.SourceRows != 0 || got.TargetRows == nil || *got.TargetRows != 0 {
					t.Fatalf("plane %s=%+v, want an empty plane", table, got)
				}
			}
		})
	}
}
