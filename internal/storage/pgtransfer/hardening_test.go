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
	"github.com/buildbetter-app/plugs/internal/core/scopemigration"
	"github.com/buildbetter-app/plugs/internal/storage/conformance/sourceactivation"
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

// walOnlyCopy returns a frozen database whose only allocator row exists in its
// write-ahead log: the database file alone has no such row.
func walOnlyCopy(t *testing.T, ctx context.Context) string {
	t.Helper()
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
	realDB := filepath.Join(t.TempDir(), "physical.db")
	copyFile(t, origin, realDB)
	copyFile(t, origin+"-wal", realDB+"-wal")
	if err = writer.Close(); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(realDB + "-wal"); err != nil || info.Size() == 0 {
		t.Fatalf("the frozen log is empty: %v %v", info, err)
	}
	return realDB
}

// A source given as a symbolic link is read by SQLite under its resolved name, and
// SQLite takes the log from beside that name. The hash, the open, the stability
// proof and the receipt guard must all bind that same physical pair of files.
func TestSymlinkedSourceBindsTheRealLogAndProtectsItsSidecars(t *testing.T) {
	ctx := testContext(t)
	realDB := walOnlyCopy(t, ctx)
	link := filepath.Join(t.TempDir(), "alias.db")
	if err := os.Symlink(realDB, link); err != nil {
		t.Skipf("symbolic links are unavailable: %v", err)
	}
	if _, err := os.Stat(link + "-wal"); err == nil {
		t.Fatal("the fixture must have no log beside the link")
	}
	src, err := openSource(ctx, link, false, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	defer src.close()
	canonical, err := filepath.EvalSymlinks(realDB)
	if err != nil {
		t.Fatal(err)
	}
	acc := newAccumulator("allocator_states")
	for _, p := range planes() {
		if p.name == "allocator_states" {
			if err = src.stream(ctx, p, func(r row) error { acc.add(r); return nil }); err != nil {
				t.Fatal(err)
			}
		}
	}
	if acc.count != 1 {
		t.Fatalf("the row committed only in the real log was not read through the link: %d rows", acc.count)
	}
	if err = src.verifyStable(ctx); err != nil {
		t.Fatal(err)
	}
	evidence := src.receipt
	if evidence.Path != canonical {
		t.Fatalf("the receipt names %q, want the resolved database %q", evidence.Path, canonical)
	}
	if !evidence.WALPresent || evidence.WALBytes == 0 || evidence.WALSHA256 == "" || evidence.WALFileID == "" || !evidence.StableAfterRead {
		t.Fatalf("the log beside the real database was not bound: %+v", evidence)
	}
	realLog := readFile(t, realDB+"-wal")
	if int64(len(realLog)) != evidence.WALBytes {
		t.Fatalf("hashed log is %d bytes, the real log is %d", evidence.WALBytes, len(realLog))
	}
	// The log beside the link must have stayed absent, and the real log untouched.
	if _, err := os.Stat(link + "-wal"); err == nil {
		t.Fatal("opening through a link created a log beside the link")
	}
	if !bytes.Equal(readFile(t, realDB+"-wal"), realLog) {
		t.Fatal("the real log changed")
	}
	// A receipt may not take any name SQLite uses for the real database, whichever
	// way the source was spelled, and the spelled names stay protected too.
	dir := filepath.Dir(realDB)
	for _, name := range []string{"physical.db", "physical.db-wal", "physical.db-shm", "physical.db-journal"} {
		if err := CheckReceiptPath(filepath.Join(dir, name), link); !errors.Is(err, ErrReceiptPath) {
			t.Fatalf("receipt %s beside the real database through the link: %v", name, err)
		}
		if err := CheckReceiptPath(filepath.Join(dir, name), realDB); !errors.Is(err, ErrReceiptPath) {
			t.Fatalf("receipt %s beside the real database: %v", name, err)
		}
	}
	for _, name := range []string{"alias.db", "alias.db-wal", "alias.db-shm", "alias.db-journal"} {
		if err := CheckReceiptPath(filepath.Join(filepath.Dir(link), name), link); !errors.Is(err, ErrReceiptPath) {
			t.Fatalf("receipt %s beside the link: %v", name, err)
		}
	}
	fresh := filepath.Join(dir, "receipt.json")
	if err := CheckReceiptPath(fresh, link); err != nil {
		t.Fatalf("an unrelated receipt name was refused: %v", err)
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
		{"connection exception", server("08006"), true, false},
		{"connection failure class member", server("08P01"), true, false},
		{"administrator shutdown", server("57P01"), true, false},
		{"crash shutdown", server("57P02"), true, false},
		{"cannot connect now", server("57P03"), true, false},
		{"system error", server("58030"), true, false},
		{"internal error", server("XX000"), true, false},
		{"a FATAL severity under an unlisted code", &pgconn.PgError{Severity: "FATAL", Code: "25P03"}, true, false},
		{"a PANIC severity", &pgconn.PgError{SeverityUnlocalized: "PANIC", Code: "53200"}, true, false},
		{"a code that is not a SQLSTATE", server("free text from a peer"), true, false},
		{"a deadlock rolled the transaction back", server("40P01"), true, true},
		{"a refusal by the server", &pgconn.PgError{Severity: "ERROR", Code: "23514"}, true, true},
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

// A malformed SQLSTATE is free text the peer chose, and is never preserved.
func TestSafeErrorKeepsOnlyWellFormedSQLStates(t *testing.T) {
	for name, code := range map[string]string{
		"free text":   "password authentication failed for user plug_user",
		"too short":   "08",
		"too long":    "0800600",
		"lower case":  "55p03",
		"punctuation": "5503!",
	} {
		err := safeErr("phase", &pgconn.PgError{Code: code, Message: "secret-" + name})
		var safe *SafeError
		if !errors.As(err, &safe) || safe.SQLState != "" || strings.Contains(err.Error(), "SQLSTATE") || strings.Contains(err.Error(), "secret") {
			t.Fatalf("%s: SQLSTATE %q survived: %v", name, code, err)
		}
	}
	err := safeErr("phase", &pgconn.PgError{Code: "08006", Message: "secret"})
	var safe *SafeError
	if !errors.As(err, &safe) || safe.SQLState != "08006" || !strings.Contains(err.Error(), "connection failure") || strings.Contains(err.Error(), "secret") {
		t.Fatalf("a well-formed SQLSTATE was not kept: %v", err)
	}
	if !validSQLState("55P03") || validSQLState("") || validSQLState("5 P03") {
		t.Fatal("validSQLState disagrees with the SQLSTATE alphabet")
	}
}

// The stock migration verifier returns raw reader and store errors. They must
// never reach a diagnostic as text.
func TestStockVerifierErrorsAreSanitized(t *testing.T) {
	ctx := testContext(t)
	src, err := openSource(ctx, emptyFixture(t), false, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	defer src.close()
	password := strings.Repeat("v", 12) + "-synthetic"
	user := "plug_user_synthetic"
	dsn := "postgres://" + user + ":" + password + "@127.0.0.1:1/plugdb?sslmode=disable&connect_timeout=2"
	_, connectErr := pgx.Connect(ctx, dsn)
	if connectErr == nil {
		t.Fatal("a refused connection succeeded")
	}
	if !strings.Contains(connectErr.Error(), user) {
		t.Logf("the raw connection error no longer names the user; the leak check below only covers the password and the string")
	}
	for name, raw := range map[string]error{
		"a connection failure":             fmt.Errorf("open the archived revision: %w", connectErr),
		"text that embeds the string":      errors.New("read the migration receipt from " + dsn),
		"a server error with free text":    &pgconn.PgError{Code: "28P01", Message: "password authentication failed for user " + user + " with " + password},
		"a malformed code with free text":  &pgconn.PgError{Code: "user=" + user, Message: password},
		"a server error that wraps a host": fmt.Errorf("meta: %w", &pgconn.PgError{Code: "08006", Message: "could not connect to 127.0.0.1"}),
	} {
		c := &apiCheck{src: src, epoch: func(context.Context) (*scopemigration.Commitment, error) { return nil, raw }}
		err := c.identity(ctx)
		if !errors.Is(err, ErrParityMismatch) {
			t.Fatalf("%s: %v", name, err)
		}
		for _, text := range []string{err.Error(), fmt.Sprintf("%+v", err), fmt.Sprintf("%#v", err)} {
			for _, secret := range []string{password, user, dsn, "127.0.0.1"} {
				if strings.Contains(text, secret) {
					t.Fatalf("%s: the diagnostic leaks %q: %s", name, secret, text)
				}
			}
		}
		var connect *pgconn.ConnectError
		if errors.As(err, &connect) {
			t.Fatalf("%s: the error still unwraps to a connection configuration", name)
		}
	}
}

// ---- Verification lease: renewal and release -------------------------------

type fakeLease struct {
	mu       sync.Mutex
	renewals int
	failFrom int
	failWith error
	released error
	lost     chan struct{}
}

func newFakeLease() *fakeLease { return &fakeLease{lost: make(chan struct{})} }

func (f *fakeLease) Epoch() uint64 { return 7 }
func (f *fakeLease) Renew(context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.renewals++
	if f.failFrom > 0 && f.renewals >= f.failFrom {
		return f.failWith
	}
	return nil
}
func (f *fakeLease) Lost() <-chan struct{}         { return f.lost }
func (f *fakeLease) Release(context.Context) error { return f.released }
func (f *fakeLease) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.renewals
}

func TestLeaseKeeperRenewsUntilStoppedThenStopsCleanly(t *testing.T) {
	lease := newFakeLease()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	keeper := startLeaseKeeper(ctx, lease, 5*time.Millisecond, nil)
	deadline := time.Now().Add(10 * time.Second)
	for lease.count() < 3 {
		if time.Now().After(deadline) {
			t.Fatalf("only %d renewals in 10 seconds", lease.count())
		}
		time.Sleep(2 * time.Millisecond)
	}
	renewals, err := keeper.stop()
	if err != nil || renewals == 0 {
		t.Fatalf("renewals=%d err=%v", renewals, err)
	}
	after := lease.count()
	time.Sleep(40 * time.Millisecond)
	if lease.count() != after {
		t.Fatal("the heartbeat continued after stop")
	}
	if again, err := keeper.stop(); err != nil || again != renewals {
		t.Fatalf("a second stop changed the result: renewals=%d err=%v", again, err)
	}
}

func TestLeaseKeeperSurfacesALostLeaseAndCancelsThePass(t *testing.T) {
	password := strings.Repeat("k", 12) + "-synthetic"
	for name, setup := range map[string]func(*fakeLease){
		"a failed renewal that carries a credential": func(f *fakeLease) {
			f.failFrom, f.failWith = 2, errors.New("dial postgres://plug:"+password+"@db.invalid/plugdb: refused")
		},
		"a fenced lease": func(f *fakeLease) {
			f.failFrom, f.failWith = 2, driver.ErrFenced{ExpectedEpoch: 7, ObservedEpoch: 8}
		},
		"a lease the driver reports lost": func(f *fakeLease) { close(f.lost) },
	} {
		t.Run(name, func(t *testing.T) {
			lease := newFakeLease()
			setup(lease)
			steps, cancel := context.WithCancelCause(context.Background())
			defer cancel(nil)
			keeper := startLeaseKeeper(steps, lease, 5*time.Millisecond, cancel)
			select {
			case <-steps.Done():
			case <-time.After(10 * time.Second):
				t.Fatal("a lost lease did not cancel the pass")
			}
			cause := context.Cause(steps)
			if !errors.Is(cause, ErrLeaseLost) {
				t.Fatalf("cancellation cause=%v", cause)
			}
			if _, err := keeper.stop(); !errors.Is(err, ErrLeaseLost) {
				t.Fatalf("stop did not report the loss: %v", err)
			}
			for _, text := range []string{cause.Error(), fmt.Sprintf("%+v", cause)} {
				if strings.Contains(text, password) || strings.Contains(text, "db.invalid") {
					t.Fatalf("the loss leaks the failed renewal's text: %s", text)
				}
			}
		})
	}
}

// A failed release is not swallowed: the receipt names it and it is joined with
// whatever failed first.
func TestFailedLeaseReleaseIsReportedAndJoined(t *testing.T) {
	password := strings.Repeat("r", 12) + "-synthetic"
	c := &apiCheck{lease: &fakeLease{released: errors.New("release failed for postgres://plug:" + password + "@db.invalid/plugdb"), lost: make(chan struct{})}}
	released := false
	err := c.releaseLease("", targetPin{}, &released)
	if err == nil || c.out.LeaseReleased || c.out.LeaseReleaseError == "" {
		t.Fatalf("release error=%v receipt=%+v", err, c.out)
	}
	if strings.Contains(err.Error(), password) || strings.Contains(c.out.LeaseReleaseError, password) {
		t.Fatalf("the release failure leaks its text: %v / %s", err, c.out.LeaseReleaseError)
	}
	if again := c.releaseLease("", targetPin{}, &released); again != nil {
		t.Fatalf("a lease is released once: %v", again)
	}
	first := mismatch("a plane differs")
	joined := joinErrors(first, err)
	var safe *SafeError
	if !errors.Is(joined, ErrParityMismatch) || !errors.As(joined, &safe) || safe.Phase != "release the verification lease" {
		t.Fatalf("the joined error lost one side: %v", joined)
	}
	if joinErrors(nil, err) != err || joinErrors(first, nil) != first || joinErrors(nil, nil) != nil {
		t.Fatal("joinErrors must pass a single error through unchanged")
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

// ---- Provisioning, the migration lock and bounded waits --------------------

// A target whose lease row is held and unexpired is refused before the stock
// driver opens it, so no schema statement ever runs against it.
func TestLeasedEmptyTargetIsRefusedBeforeTheStockOpen(t *testing.T) {
	ctx := testContext(t)
	dsn := freshTarget(t)
	fx := buildMultiRevisionStore(t, ctx)
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	// Only the lease table exists, held by a live server. The stock Open would
	// create every other table; a refusal before it leaves them absent.
	for _, statement := range []string{
		`CREATE SCHEMA plug_postgres`,
		`CREATE TABLE plug_postgres.lease (singleton boolean PRIMARY KEY, epoch numeric(20,0) NOT NULL, owner text NOT NULL, holder text NOT NULL, expires timestamptz NOT NULL)`,
		`INSERT INTO plug_postgres.lease VALUES (true, 3, 'server', 'server', clock_timestamp() + interval '1 hour')`,
	} {
		if _, err = db.ExecContext(ctx, statement); err != nil {
			t.Fatalf("%s: %v", statement, err)
		}
	}
	if _, err = Transfer(ctx, Options{SQLitePath: fx.path, PostgresDSN: dsn}); !errors.Is(err, ErrTargetNotEmpty) {
		t.Fatalf("a leased target: %v", err)
	}
	var records sql.NullString
	if err = db.QueryRowContext(ctx, `SELECT to_regclass('plug_postgres.records')::text`).Scan(&records); err != nil || records.Valid {
		t.Fatalf("the refusal still ran the stock schema statements: records=%v err=%v", records, err)
	}
}

// The import holds the stock migration lock from its first statement to COMMIT,
// so a stock Open waits at that lock before touching any table: the two can never
// form the DDL cycle between versions and edge_property_epochs.
func TestImportHoldsTheStockMigrationLockUntilItEnds(t *testing.T) {
	ctx := testContext(t)
	dsn := freshTarget(t)
	if err := AssertTargetEmpty(ctx, dsn); err != nil {
		t.Fatal(err)
	}
	db, err := openTargetDB(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var entered bool
	tx, _, err := beginFenced(ctx, db, time.Second, &entered)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	blocked, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()
	started := time.Now()
	store, err := postgres.Open(blocked, driver.Config{DSN: dsn})
	if err == nil {
		_ = store.Close()
		t.Fatal("a stock Open ran its schema statements while the import held the fence")
	}
	if time.Since(started) < time.Second {
		t.Fatalf("the stock Open failed at once instead of waiting on the migration lock: %v", err)
	}
	if err = tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	store, err = postgres.Open(ctx, driver.Config{DSN: dsn})
	if err != nil {
		t.Fatalf("a stock Open after the import ended: %v", err)
	}
	_ = store.Close()
}

// Provisioning backs off, and reports the target busy, while another session
// holds the migration lock; it neither waits without end nor runs DDL.
func TestTransferBacksOffWhileAnotherSessionHoldsTheMigrationLock(t *testing.T) {
	ctx := testContext(t)
	dsn := freshTarget(t)
	db := provisioned(t, ctx, dsn)
	fx := buildMultiRevisionStore(t, ctx)
	conn, err := db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err = conn.ExecContext(ctx, `SELECT pg_advisory_lock(`+migrationLock+`)`); err != nil {
		t.Fatal(err)
	}
	started := time.Now()
	_, err = Transfer(ctx, Options{SQLitePath: fx.path, PostgresDSN: dsn, FenceTimeout: 300 * time.Millisecond})
	if !errors.Is(err, ErrTargetBusy) {
		t.Fatalf("a target another session is migrating: %v", err)
	}
	if elapsed := time.Since(started); elapsed > 20*time.Second {
		t.Fatalf("the transfer waited %s instead of reporting the target busy", elapsed)
	}
	if _, err = conn.ExecContext(ctx, `SELECT pg_advisory_unlock(`+migrationLock+`)`); err != nil {
		t.Fatal(err)
	}
	if _, err = TransferAndVerify(ctx, Options{SQLitePath: fx.path, PostgresDSN: dsn}); err != nil {
		t.Fatalf("transfer after the migration lock was released: %v", err)
	}
}

// Deterministic exclusion: while one import holds the fence, a second reports the
// target busy within its budget, instead of blocking or failing as a deadlock.
func TestSecondImportBacksOffWhileTheFirstHoldsTheFence(t *testing.T) {
	ctx := testContext(t)
	dsn := freshTarget(t)
	fx := buildMultiRevisionStore(t, ctx)
	if err := AssertTargetEmpty(ctx, dsn); err != nil {
		t.Fatal(err)
	}
	db, err := openTargetDB(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var entered bool
	tx, _, err := beginFenced(ctx, db, time.Second, &entered)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	started := time.Now()
	_, err = Transfer(ctx, Options{SQLitePath: fx.path, PostgresDSN: dsn, FenceTimeout: 300 * time.Millisecond})
	if !errors.Is(err, ErrTargetBusy) {
		t.Fatalf("a second import against a fenced target: %v", err)
	}
	if elapsed := time.Since(started); elapsed > 20*time.Second {
		t.Fatalf("the second import waited %s", elapsed)
	}
	if err = tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	if _, err = TransferAndVerify(ctx, Options{SQLitePath: fx.path, PostgresDSN: dsn}); err != nil {
		t.Fatalf("transfer after the first fence ended: %v", err)
	}
}

// Table locks the fence does not take with NOWAIT are bounded by lock_timeout, so
// a foreign DDL lock on a data table makes the attempt fail busy instead of wait.
func TestFenceReportsBusyWhenAForeignLockBlocksATable(t *testing.T) {
	ctx := testContext(t)
	dsn := freshTarget(t)
	db := provisioned(t, ctx, dsn)
	fx := buildMultiRevisionStore(t, ctx)
	holder, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Rollback()
	if _, err = holder.ExecContext(ctx, `LOCK TABLE plug_postgres.versions IN ACCESS EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}
	started := time.Now()
	_, err = Transfer(ctx, Options{SQLitePath: fx.path, PostgresDSN: dsn, FenceTimeout: 400 * time.Millisecond})
	if !errors.Is(err, ErrTargetBusy) {
		t.Fatalf("a target table another session holds exclusively: %v", err)
	}
	if elapsed := time.Since(started); elapsed > 30*time.Second {
		t.Fatalf("the fence waited %s on a foreign table lock", elapsed)
	}
	if err = holder.Rollback(); err != nil {
		t.Fatal(err)
	}
	if _, err = TransferAndVerify(ctx, Options{SQLitePath: fx.path, PostgresDSN: dsn}); err != nil {
		t.Fatalf("transfer after the foreign lock ended: %v", err)
	}
}

// The verification lease outlives its lifetime only because it is renewed.
func TestLeaseKeeperKeepsAStockLeaseAliveBeyondItsLifetime(t *testing.T) {
	ctx := testContext(t)
	dsn := freshTarget(t)
	store, err := postgres.Open(ctx, driver.Config{DSN: dsn})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	lease, err := store.Lease(ctx, "keeper-test", 1500*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	steps, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	keeper := startLeaseKeeper(steps, lease, 300*time.Millisecond, cancel)
	time.Sleep(4 * time.Second)
	select {
	case <-lease.Lost():
		t.Fatal("the lease was lost despite renewal")
	default:
	}
	renewals, err := keeper.stop()
	if err != nil || renewals < 5 {
		t.Fatalf("renewals=%d err=%v", renewals, err)
	}
	if err = lease.Release(ctx); err != nil {
		t.Fatalf("release of a lease kept alive for more than two lifetimes: %v", err)
	}
}

// A valid stock SQLite state keeps through_revision at head while relation_through
// lags; the epoch certifies definitions but not relation membership. The transfer
// must verify it by comparing both stock reads on both stores, not refuse it.
func TestTransferKeepsDefinitionOnlyEdgePropertyCoverage(t *testing.T) {
	ctx := testContext(t)
	dsn := freshTarget(t)
	path, store, lease := openFixtureStore(t, ctx)
	sourceactivation.EdgeProperties(t, store, lease)
	closeFixtureStore(t, ctx, store, lease)
	rawSQLite(t, path, `UPDATE edge_property_epochs SET through_revision=(SELECT head FROM meta WHERE singleton=1), relation_through='00000000000000000000'`)
	receipt, err := TransferAndVerify(ctx, Options{SQLitePath: path, PostgresDSN: dsn})
	if err != nil {
		t.Fatalf("a definition-only epoch must transfer and verify: %v", err)
	}
	api := receipt.API
	if api.PropertyCoverage != 0 {
		t.Fatalf("relation coverage was accepted although the epoch's relation interval ends at revision 0: %+v", api)
	}
	if api.PropertyDefinitions+api.PropertyCoverage+api.PropertyRefused != 2 {
		t.Fatalf("both stock reads must be compared and counted: %+v", api)
	}
	if api.PropertyDefinitions == 0 {
		t.Logf("the definition read was refused on both stores (the fixture's provider inventory moved after its epoch): %+v", api)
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
