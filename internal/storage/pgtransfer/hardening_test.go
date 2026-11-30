package pgtransfer

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/buildbetter-app/plugs/internal/storage/postgres"
)

func readFile(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func copyFile(t *testing.T, from, to string) {
	t.Helper()
	if err := os.WriteFile(to, readFile(t, from), 0o600); err != nil {
		t.Fatal(err)
	}
}

// ---- Receipt destination safety (no PostgreSQL needed) --------------------

func TestReceiptPathNeverReplacesTheSourceOrAReceipt(t *testing.T) {
	db := emptyFixture(t)
	wal, shm := db+"-wal", db+"-shm"
	if err := os.WriteFile(wal, []byte("write-ahead log bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Dir(db)
	existing := filepath.Join(dir, "earlier-receipt.json")
	if err := os.WriteFile(existing, []byte(`{"earlier":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.json")
	if err := os.Symlink(db, link); err != nil {
		t.Skipf("symbolic links are unavailable: %v", err)
	}
	alias := filepath.Join(t.TempDir(), "alias")
	if err := os.Symlink(dir, alias); err != nil {
		t.Skipf("symbolic links are unavailable: %v", err)
	}
	subdir := filepath.Join(dir, "a-directory")
	if err := os.Mkdir(subdir, 0o700); err != nil {
		t.Fatal(err)
	}
	before := map[string][]byte{db: readFile(t, db), wal: readFile(t, wal), existing: readFile(t, existing)}
	receipt := &Receipt{Format: ReceiptFormat, Operation: "verify"}
	for name, destination := range map[string]string{
		"the database":                  db,
		"the log":                       wal,
		"the shared-memory index":       shm,
		"the journal":                   db + "-journal",
		"a link to the database":        link,
		"the database through a link":   filepath.Join(alias, filepath.Base(db)),
		"an earlier receipt":            existing,
		"a directory":                   subdir,
		"a missing directory":           filepath.Join(dir, "nowhere", "receipt.json"),
		"a relative path to the source": filepath.Join(dir, ".", filepath.Base(db)),
	} {
		if err := CheckReceiptPath(destination, db); !errors.Is(err, ErrReceiptPath) {
			t.Fatalf("%s: check=%v", name, err)
		}
		// The writer itself creates exclusively. Try it on every destination that
		// already exists, which is where a replacement would do damage.
		if _, err := os.Lstat(destination); err == nil {
			if err := WriteReceipt(destination, receipt); err == nil {
				t.Fatalf("%s: the receipt writer replaced an existing file", name)
			}
		}
	}
	for path, want := range before {
		if got := readFile(t, path); !bytes.Equal(got, want) {
			t.Fatalf("%s changed after refused receipt destinations", path)
		}
	}
	if _, err := os.Stat(shm); err == nil {
		t.Fatal("a refused receipt created the shared-memory file")
	}
	fresh := filepath.Join(dir, "fresh-receipt.json")
	if err := CheckReceiptPath(fresh, db); err != nil {
		t.Fatal(err)
	}
	if err := WriteReceipt(fresh, receipt); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(fresh); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("receipt permissions=%v err=%v", info, err)
	}
	first := readFile(t, fresh)
	if err := WriteReceipt(fresh, &Receipt{Format: "other"}); !errors.Is(err, ErrReceiptPath) {
		t.Fatalf("second write over a receipt: %v", err)
	}
	if !bytes.Equal(readFile(t, fresh), first) {
		t.Fatal("a second receipt write replaced the first")
	}
	if err := CheckReceiptPath("", db); err != nil {
		t.Fatalf("standard output is always safe: %v", err)
	}
}

// ---- Source byte stability and pass binding (no PostgreSQL needed) --------

func TestSourceStabilityDetectsASameSizeSameTimeEdit(t *testing.T) {
	ctx := testContext(t)
	path := emptyFixture(t)
	src, err := openSource(ctx, path, false, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	defer src.close()
	if err = src.verifyStable(ctx); err != nil {
		t.Fatalf("an untouched source: %v", err)
	}
	original := src.main
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.WriteAt([]byte{0xA5}, original.size-1); err != nil {
		t.Fatal(err)
	}
	if err = f.Close(); err != nil {
		t.Fatal(err)
	}
	// The edit keeps the size and, restored here, the modification time.
	if err = os.Chtimes(path, original.mod, original.mod); err != nil {
		t.Fatal(err)
	}
	if err = src.verifyStable(ctx); !errors.Is(err, ErrSourceChanged) {
		t.Fatalf("a same-size, same-time edit passed: %v", err)
	}
}

func TestSourceHashingHonorsCancellation(t *testing.T) {
	path := emptyFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := captureFile(ctx, path, true); !errors.Is(err, context.Canceled) {
		t.Fatalf("hashing under a cancelled context: %v", err)
	}
	if _, err := openSource(ctx, path, false, time.Now()); !errors.Is(err, context.Canceled) {
		t.Fatalf("opening under a cancelled context: %v", err)
	}
}

func TestSourceWithoutALogRecordsItAbsent(t *testing.T) {
	ctx := testContext(t)
	path := emptyFixture(t)
	if _, err := os.Stat(path + "-wal"); err == nil {
		t.Fatal("a cleanly closed fixture left a write-ahead log")
	}
	src, err := openSource(ctx, path, false, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	defer src.close()
	if src.receipt.WALPresent || src.receipt.WALSHA256 != "" || src.receipt.FileID == "" || src.receipt.SHA256 == "" {
		t.Fatalf("absent-log evidence=%+v", src.receipt)
	}
	if err = src.verifyStable(ctx); err != nil {
		t.Fatal(err)
	}
	if !src.receipt.StableAfterRead {
		t.Fatal("a stable source was not recorded as stable")
	}
}

// A frozen copy whose newest row exists only in the write-ahead log must be read
// through that log, hashed with it, and refused if either file moves.
func TestSourceReadsRowsThatExistOnlyInTheWriteAheadLog(t *testing.T) {
	ctx := testContext(t)
	origin := emptyFixture(t)
	writer, err := sql.Open("sqlite", "file:"+filepath.ToSlash(origin)+"?_pragma=wal_autocheckpoint(0)")
	if err != nil {
		t.Fatal(err)
	}
	writer.SetMaxOpenConns(1)
	if _, err = writer.ExecContext(ctx, `INSERT INTO allocator_states(prefix, data) VALUES ('wal/only', X'aa')`); err != nil {
		_ = writer.Close()
		t.Fatal(err)
	}
	frozen, control := t.TempDir(), t.TempDir()
	// Copy while the writer still holds the log: the row is in the log only.
	copyFile(t, origin, filepath.Join(frozen, "plug.db"))
	copyFile(t, origin+"-wal", filepath.Join(frozen, "plug.db-wal"))
	copyFile(t, origin, filepath.Join(control, "plug.db"))
	if err = writer.Close(); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(filepath.Join(frozen, "plug.db-wal")); err != nil || info.Size() == 0 {
		t.Fatalf("the frozen log is empty: %v %v", info, err)
	}
	count := func(dir string) (uint64, SourceReceipt) {
		src, err := openSource(ctx, filepath.Join(dir, "plug.db"), false, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		defer src.close()
		acc := newAccumulator("allocator_states")
		for _, p := range planes() {
			if p.name == "allocator_states" {
				if err = src.stream(ctx, p, func(r row) error { acc.add(r); return nil }); err != nil {
					t.Fatal(err)
				}
			}
		}
		if err = src.verifyStable(ctx); err != nil {
			t.Fatalf("a frozen copy changed while it was read: %v", err)
		}
		return acc.count, src.receipt
	}
	withLog, evidence := count(frozen)
	withoutLog, bare := count(control)
	if withLog != 1 || withoutLog != 0 {
		t.Fatalf("rows read through the log=%d without it=%d, want 1 and 0", withLog, withoutLog)
	}
	if !evidence.WALPresent || evidence.WALBytes == 0 || evidence.WALSHA256 == "" || evidence.WALFileID == "" || !evidence.StableAfterRead {
		t.Fatalf("log evidence=%+v", evidence)
	}
	if evidence.SHA256 != bare.SHA256 {
		t.Fatal("the two copies of the database file should be identical")
	}
	// Moving one byte of the frozen log is refused.
	src, err := openSource(ctx, filepath.Join(frozen, "plug.db"), false, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	defer src.close()
	logPath := filepath.Join(frozen, "plug.db-wal")
	f, err := os.OpenFile(logPath, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.WriteAt([]byte{0xEE}, src.wal.size-1); err != nil {
		t.Fatal(err)
	}
	if err = f.Close(); err != nil {
		t.Fatal(err)
	}
	if err = os.Chtimes(logPath, src.wal.mod, src.wal.mod); err != nil {
		t.Fatal(err)
	}
	if err = src.verifyStable(ctx); !errors.Is(err, ErrSourceChanged) {
		t.Fatalf("a same-size edit of the log passed: %v", err)
	}
}

func TestPassesMustReadTheSameSource(t *testing.T) {
	plane := func(rows uint64, digest string) PlaneReceipt {
		return PlaneReceipt{Plane: "records", SourceRows: rows, SourceDigest: digest}
	}
	base := func() *Receipt {
		return &Receipt{Source: SourceReceipt{SHA256: "aa", Bytes: 10, FileID: "1:2", StoreID: "s", Incarnation: "i", Head: "5", HistoryFloor: "0"}, Planes: []PlaneReceipt{plane(3, "d1")}}
	}
	if err := bindPasses(base(), base()); err != nil {
		t.Fatal(err)
	}
	other := base()
	other.Source.SHA256 = "bb"
	if err := bindPasses(base(), other); !errors.Is(err, ErrSourceChanged) {
		t.Fatalf("different database digest: %v", err)
	}
	other = base()
	other.Planes[0].SourceDigest = "d2"
	if err := bindPasses(base(), other); !errors.Is(err, ErrSourceChanged) {
		t.Fatalf("different plane digest: %v", err)
	}
	other = base()
	other.Planes[0].SourceRows = 4
	if err := bindPasses(base(), other); !errors.Is(err, ErrSourceChanged) {
		t.Fatalf("different plane count: %v", err)
	}
	other = base()
	other.Source.WALPresent, other.Source.WALBytes, other.Source.WALSHA256 = true, 24, "cc"
	if err := bindPasses(base(), other); !errors.Is(err, ErrSourceChanged) {
		t.Fatalf("a log with content appeared between passes: %v", err)
	}
	// An empty log SQLite created after the first pass is not a different source.
	other = base()
	other.Source.WALPresent = true
	if err := bindPasses(base(), other); err != nil {
		t.Fatalf("an empty log created by the first pass: %v", err)
	}
	if err := errors.Join(&committedError{cause: ErrParityMismatch}); !errors.Is(err, ErrCommittedUnverified) || !errors.Is(err, ErrParityMismatch) {
		t.Fatalf("a post-commit failure must satisfy both sentinels: %v", err)
	}
}

// ---- COMMIT classification and credential-safe diagnostics ----------------

func TestCommitClassificationMatchesTheStockDriver(t *testing.T) {
	server := func(code string) error { return &pgconn.PgError{Code: code} }
	for _, tc := range []struct {
		name     string
		err      error
		entered  bool
		definite bool
	}{
		{"statement completion unknown", server("40003"), true, false},
		{"transaction resolution unknown", server("08007"), true, false},
		{"serialization failure", server("40001"), true, true},
		{"constraint violation", server("23505"), true, true},
		{"cancelled before COMMIT reached the driver", context.Canceled, false, true},
		{"cancelled after COMMIT was sent", context.Canceled, true, false},
		{"connection lost after COMMIT", errors.New("connection reset by peer"), true, false},
		{"pgx rolled the commit back", pgx.ErrTxCommitRollback, true, true},
		{"transaction already finished", sql.ErrTxDone, true, true},
	} {
		if got := classifyCommit(tc.err, tc.entered); got != tc.definite {
			t.Fatalf("%s: definite=%t, want %t", tc.name, got, tc.definite)
		}
	}
}

func TestFailedConnectionDiagnosticsCarryNoCredentials(t *testing.T) {
	ctx := testContext(t)
	path := emptyFixture(t)
	password := strings.Repeat("c", 12) + "-synthetic"
	user := "plug_user_synthetic"
	dsn := "postgres://" + user + ":" + password + "@127.0.0.1:1/plugdb?sslmode=disable&connect_timeout=2"
	for name, run := range map[string]func() error{
		"transfer": func() error { _, err := Transfer(ctx, Options{SQLitePath: path, PostgresDSN: dsn}); return err },
		"verify":   func() error { _, err := Verify(ctx, Options{SQLitePath: path, PostgresDSN: dsn}); return err },
		"assert":   func() error { return AssertTargetEmpty(ctx, dsn) },
	} {
		err := run()
		if err == nil {
			t.Fatalf("%s: a refused connection succeeded", name)
		}
		for _, text := range []string{err.Error(), fmt.Sprintf("%+v", err), fmt.Sprintf("%#v", err)} {
			for _, secret := range []string{password, user, dsn, "127.0.0.1"} {
				if strings.Contains(text, secret) {
					t.Fatalf("%s: diagnostic leaks %q: %s", name, secret, text)
				}
			}
		}
		var connect *pgconn.ConnectError
		if errors.As(err, &connect) {
			t.Fatalf("%s: the error still unwraps to a connection configuration", name)
		}
		var safe *SafeError
		if !errors.As(err, &safe) || safe.Phase == "" {
			t.Fatalf("%s: the error is not a safe diagnostic: %v", name, err)
		}
	}
	if err := safeErr("phase", context.DeadlineExceeded); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("a context error must stay recognizable: %v", err)
	}
}

// ---- Real-PostgreSQL fence, provisioning and verification tests -----------

func provisioned(t *testing.T, ctx context.Context, dsn string) *sql.DB {
	t.Helper()
	store, err := postgres.Open(ctx, driver.Config{DSN: dsn})
	if err != nil {
		t.Fatal(err)
	}
	if err = store.Close(); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func TestTransferRefusesAnOccupiedTargetWithoutRunningStockMigrations(t *testing.T) {
	ctx := testContext(t)
	dsn := freshTarget(t)
	db := provisioned(t, ctx, dsn)
	fx := buildMultiRevisionStore(t, ctx)
	// A version row whose projection is NULL is exactly what the stock Open
	// backfills. A refused run must leave it NULL.
	if _, err := db.ExecContext(ctx, `INSERT INTO plug_postgres.versions(key, revision, is_base, value, query_fields) VALUES ('\x01'::bytea, 1, true, '\x7b7d'::bytea, NULL)`); err != nil {
		t.Fatal(err)
	}
	if _, err := Transfer(ctx, Options{SQLitePath: fx.path, PostgresDSN: dsn}); !errors.Is(err, ErrTargetNotEmpty) {
		t.Fatalf("occupied target: %v", err)
	}
	var unfilled int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM plug_postgres.versions WHERE query_fields IS NULL`).Scan(&unfilled); err != nil || unfilled != 1 {
		t.Fatalf("a refused run ran the stock backfill: unfilled=%d err=%v", unfilled, err)
	}
}

func TestTransferRefusesUnexpectedObjects(t *testing.T) {
	ctx := testContext(t)
	fx := buildMultiRevisionStore(t, ctx)
	t.Run("unrelated_table_in_a_blank_database", func(t *testing.T) {
		dsn := freshTarget(t)
		db, err := sql.Open("pgx", dsn)
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		if _, err = db.ExecContext(ctx, `CREATE TABLE public.application_data (x integer)`); err != nil {
			t.Fatal(err)
		}
		if _, err = Transfer(ctx, Options{SQLitePath: fx.path, PostgresDSN: dsn}); !errors.Is(err, ErrTargetUnexpected) {
			t.Fatalf("unrelated table: %v", err)
		}
		var created bool
		if err = db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM pg_namespace WHERE nspname='plug_postgres')`).Scan(&created); err != nil || created {
			t.Fatalf("the refusal still created the Plug schema: %v %v", created, err)
		}
	})
	for name, statement := range map[string]string{
		"extra_relation": `CREATE TABLE plug_postgres.surprise (x integer)`,
		"trigger": `CREATE FUNCTION plug_postgres.noop() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN RETURN NEW; END$$;
CREATE TRIGGER noop BEFORE INSERT ON plug_postgres.records FOR EACH ROW EXECUTE FUNCTION plug_postgres.noop()`,
		"view": `CREATE VIEW plug_postgres.live_records AS SELECT key FROM plug_postgres.records`,
	} {
		t.Run(name, func(t *testing.T) {
			dsn := freshTarget(t)
			db := provisioned(t, ctx, dsn)
			if _, err := db.ExecContext(ctx, statement); err != nil {
				t.Fatal(err)
			}
			if _, err := Transfer(ctx, Options{SQLitePath: fx.path, PostgresDSN: dsn}); !errors.Is(err, ErrTargetUnexpected) {
				t.Fatalf("%s: %v", name, err)
			}
			if err := AssertTargetEmpty(ctx, dsn); !errors.Is(err, ErrTargetUnexpected) {
				t.Fatalf("%s assert: %v", name, err)
			}
		})
	}
}

// A first checkpoint insert still in flight, and a publisher pinning the lease
// row, must each make the fence fail cleanly and quickly instead of waiting
// behind a lock or deadlocking.
func TestFenceFailsCleanlyWhileAnotherSessionHoldsTheTarget(t *testing.T) {
	ctx := testContext(t)
	fx := buildMultiRevisionStore(t, ctx)
	for name, hold := range map[string]string{
		"checkpoint_insert_in_flight": `INSERT INTO plug_postgres.checkpoints(key, generation, payload) VALUES ('\x01'::bytea, 1, '\x00'::bytea)`,
		"lease_pinned_by_a_publisher": `SELECT 1 FROM plug_postgres.lease WHERE singleton FOR KEY SHARE`,
	} {
		t.Run(name, func(t *testing.T) {
			dsn := freshTarget(t)
			db := provisioned(t, ctx, dsn)
			var epoch string
			if err := db.QueryRowContext(ctx, `SELECT epoch::text FROM plug_postgres.lease WHERE singleton`).Scan(&epoch); err != nil {
				t.Fatal(err)
			}
			holder, err := db.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer holder.Rollback()
			if _, err = holder.ExecContext(ctx, hold); err != nil {
				t.Fatal(err)
			}
			started := time.Now()
			_, err = Transfer(ctx, Options{SQLitePath: fx.path, PostgresDSN: dsn, FenceTimeout: 300 * time.Millisecond})
			if !errors.Is(err, ErrTargetBusy) {
				t.Fatalf("busy target: %v", err)
			}
			if elapsed := time.Since(started); elapsed > 20*time.Second {
				t.Fatalf("the fence waited %s instead of failing at once", elapsed)
			}
			if err = holder.Rollback(); err != nil {
				t.Fatal(err)
			}
			var after string
			if err = db.QueryRowContext(ctx, `SELECT epoch::text FROM plug_postgres.lease WHERE singleton`).Scan(&after); err != nil || after != epoch {
				t.Fatalf("a refused fence changed the lease epoch %s to %s (%v)", epoch, after, err)
			}
			if _, err = TransferAndVerify(ctx, Options{SQLitePath: fx.path, PostgresDSN: dsn}); err != nil {
				t.Fatalf("transfer after the holder released: %v", err)
			}
		})
	}
}

// The target lease epoch is read from the locked row, so it can only grow: a
// larger target epoch survives, and cold verification advances it by exactly one.
func TestTransferNeverRegressesTheTargetLeaseEpoch(t *testing.T) {
	ctx := testContext(t)
	dsn := freshTarget(t)
	db := provisioned(t, ctx, dsn)
	fx := buildMultiRevisionStore(t, ctx)
	if _, err := db.ExecContext(ctx, `UPDATE plug_postgres.lease SET epoch=41 WHERE singleton`); err != nil {
		t.Fatal(err)
	}
	receipt, err := TransferAndVerify(ctx, Options{SQLitePath: fx.path, PostgresDSN: dsn})
	if err != nil {
		t.Fatal(err)
	}
	if receipt.API.LeaseEpochBefore != 41 || receipt.API.LeaseEpoch != 42 || !receipt.API.LeaseReleased || receipt.Target.LeaseEpoch != "41" {
		t.Fatalf("lease evidence before=%d acquired=%d released=%t target=%s", receipt.API.LeaseEpochBefore, receipt.API.LeaseEpoch, receipt.API.LeaseReleased, receipt.Target.LeaseEpoch)
	}
	var epoch, owner string
	if err = db.QueryRowContext(ctx, `SELECT epoch::text, owner FROM plug_postgres.lease WHERE singleton`).Scan(&epoch, &owner); err != nil || epoch != "42" || owner != "" {
		t.Fatalf("lease row epoch=%s owner=%q err=%v", epoch, owner, err)
	}
}

func TestCompetingImportsPublishExactlyOnce(t *testing.T) {
	ctx := testContext(t)
	dsn := freshTarget(t)
	fx := buildMultiRevisionStore(t, ctx)
	if err := AssertTargetEmpty(ctx, dsn); err != nil {
		t.Fatal(err)
	}
	results := make([]error, 2)
	var wg sync.WaitGroup
	for i := range results {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, results[i] = Transfer(ctx, Options{SQLitePath: fx.path, PostgresDSN: dsn})
		}()
	}
	wg.Wait()
	won := 0
	for _, err := range results {
		switch {
		case err == nil:
			won++
		case errors.Is(err, ErrTargetNotEmpty), errors.Is(err, ErrTargetBusy):
		default:
			t.Fatalf("a losing import failed for the wrong reason: %v", err)
		}
	}
	if won != 1 {
		t.Fatalf("%d imports published, want exactly 1: %v", won, results)
	}
	if _, err := Verify(ctx, Options{SQLitePath: fx.path, PostgresDSN: dsn}); err != nil {
		t.Fatalf("the winning import does not verify: %v", err)
	}
}

// Receipts in every state, and a core session, read back through the stock
// driver: initially final, pending, finalized later, no-op and expired.
func TestTransferCarriesEveryReceiptState(t *testing.T) {
	ctx := testContext(t)
	dsn := freshTarget(t)
	path, store, lease := openFixtureStore(t, ctx)
	seedOne(t, ctx, store, lease, driver.ChangesetHeader{}, "pl-alpha", model.OpCreate, `{"v":0}`)
	for i, key := range []string{"final-one", "pending-one", "finalized-one", "expired-one"} {
		seedOne(t, ctx, store, lease, driver.ChangesetHeader{
			Principal: model.PrincipalRef{Kind: "anonymous"}, AgentLabel: "agent-a", Method: "test.update", IdempotencyKey: key, RequestHash: "hash-" + key,
		}, "pl-alpha", model.OpPatch, fmt.Sprintf(`{"v":%d}`, i+1))
	}
	tx, err := store.Write(ctx, lease)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Lock(ctx, []driver.LockRequest{}); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Head(ctx); err != nil {
		t.Fatal(err)
	}
	meta, err := store.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = tx.(driver.NoopCommitter).CommitNoop(ctx, driver.ChangesetHeader{
		Incarnation: meta.Incarnation, Kind: model.ChangesetWrite, Principal: model.PrincipalRef{Kind: "system", ID: "fixture"},
		Method: "test.noop", IdempotencyKey: "noop-one", RequestHash: "hash-noop",
	}); err != nil {
		t.Fatal(err)
	}
	_ = tx.Close()
	closeFixtureStore(t, ctx, store, lease)
	rawSQLite(t, path,
		`UPDATE replays SET pending=1 WHERE scope LIKE '%pending-one%'`,
		`UPDATE replays SET finalized=1, post=CAST('[]' AS BLOB) WHERE scope LIKE '%finalized-one%'`,
		`UPDATE replays SET created=created-172800000000000 WHERE scope LIKE '%expired-one%'`,
		`INSERT INTO core_sessions(id, token_digest, principal_kind, principal_id, expires_at, revoked)
		 VALUES ('0123456789abcdef0123456789abcdef', zeroblob(32), 'user', 'u1', 4102444800123456789, 1)`)
	receipt, err := TransferAndVerify(ctx, Options{SQLitePath: path, PostgresDSN: dsn})
	if err != nil {
		t.Fatalf("transfer and verify: %v", err)
	}
	api := receipt.API
	if api.Receipts != 4 || api.ReceiptsPending != 1 || api.ReceiptsFinalized != 1 || api.ReceiptsNoop != 1 || api.ReceiptsExpired != 1 || api.CoreSessions != 1 {
		t.Fatalf("receipt states=%+v", api)
	}
}

// A committed transfer reports itself as transferred, not verified, and a later
// verification that finds drift reports a failed verification.
func TestReceiptStatusesSayWhatIsKnownAboutTheTarget(t *testing.T) {
	ctx := testContext(t)
	dsn := freshTarget(t)
	fx := buildMultiRevisionStore(t, ctx)
	transferred, err := Transfer(ctx, Options{SQLitePath: fx.path, PostgresDSN: dsn})
	if err != nil || transferred.Status != StatusTransferred || !transferred.Committed || transferred.Verified {
		t.Fatalf("transfer receipt=%+v err=%v", transferred, err)
	}
	// Changing a target byte now makes the independent pass fail.
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err = db.ExecContext(ctx, `UPDATE plug_postgres.checkpoints SET payload='\x00'::bytea WHERE key='delivery'::bytea`); err != nil {
		t.Fatal(err)
	}
	receipt, err := Verify(ctx, Options{SQLitePath: fx.path, PostgresDSN: dsn})
	if !errors.Is(err, ErrParityMismatch) || receipt == nil || receipt.Status != StatusVerifyFailed || receipt.Verified {
		t.Fatalf("verify of a drifted target: receipt=%+v err=%v", receipt, err)
	}
}
