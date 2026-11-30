package sqlite

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

func TestSQLiteWALPragmas(t *testing.T) {
	ctx := testContext(t)
	s := openStore(t, ctx, filepath.Join(t.TempDir(), "pragmas.db"))

	var autocheckpoint int
	if err := s.db.QueryRowContext(ctx, `PRAGMA wal_autocheckpoint`).Scan(&autocheckpoint); err != nil {
		t.Fatal(err)
	}
	if autocheckpoint != sqliteWalAutocheckpoint {
		t.Fatalf("wal_autocheckpoint=%d, want %d", autocheckpoint, sqliteWalAutocheckpoint)
	}

	var journalLimit int64
	if err := s.db.QueryRowContext(ctx, `PRAGMA journal_size_limit`).Scan(&journalLimit); err != nil {
		t.Fatal(err)
	}
	if journalLimit != sqliteJournalSizeLimit {
		t.Fatalf("journal_size_limit=%d, want %d", journalLimit, sqliteJournalSizeLimit)
	}
}

func TestSQLiteWALCheckpointBoundsAndClose(t *testing.T) {
	ctx := testContext(t)
	path := filepath.Join(t.TempDir(), "checkpoint.db")
	s := openStore(t, ctx, path)
	conn, err := s.db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.ExecContext(ctx, `PRAGMA wal_autocheckpoint=0`); err != nil {
		_ = conn.Close()
		t.Fatal(err)
	}
	if _, err := conn.ExecContext(ctx, `CREATE TABLE wal_lifecycle_test (data BLOB NOT NULL)`); err != nil {
		_ = conn.Close()
		t.Fatal(err)
	}
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		_ = conn.Close()
		t.Fatal(err)
	}
	payload := bytes.Repeat([]byte("wal-lifecycle"), 4096)
	for i := 0; i < 256; i++ {
		if _, err := tx.ExecContext(ctx, `INSERT INTO wal_lifecycle_test(data) VALUES(?)`, payload); err != nil {
			_ = tx.Rollback()
			_ = conn.Close()
			t.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		_ = conn.Close()
		t.Fatal(err)
	}
	walPath := path + "-wal"
	before, err := os.Stat(walPath)
	if err != nil {
		_ = conn.Close()
		t.Fatalf("WAL after write burst: %v", err)
	}
	if before.Size() == 0 {
		_ = conn.Close()
		t.Fatal("write burst did not create a WAL")
	}
	if _, err := conn.ExecContext(ctx, `PRAGMA journal_size_limit=67108864`); err != nil {
		_ = conn.Close()
		t.Fatal(err)
	}
	var busy, logPages, checkpointed int
	if err := conn.QueryRowContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`).Scan(&busy, &logPages, &checkpointed); err != nil {
		_ = conn.Close()
		t.Fatal(err)
	}
	if busy != 0 {
		_ = conn.Close()
		t.Fatalf("checkpoint busy=%d log_pages=%d checkpointed_pages=%d", busy, logPages, checkpointed)
	}
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	afterCheckpoint, err := os.Stat(walPath)
	if err == nil && afterCheckpoint.Size() > sqliteJournalSizeLimit {
		t.Fatalf("WAL after checkpoint=%d, want <=%d", afterCheckpoint.Size(), sqliteJournalSizeLimit)
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	conn, err = s.db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.ExecContext(ctx, `PRAGMA wal_autocheckpoint=0`); err != nil {
		_ = conn.Close()
		t.Fatal(err)
	}
	tx, err = conn.BeginTx(ctx, nil)
	if err != nil {
		_ = conn.Close()
		t.Fatal(err)
	}
	for i := 0; i < 64; i++ {
		if _, err := tx.ExecContext(ctx, `INSERT INTO wal_lifecycle_test(data) VALUES(?)`, payload); err != nil {
			_ = tx.Rollback()
			_ = conn.Close()
			t.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		_ = conn.Close()
		t.Fatal(err)
	}
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	beforeClose, err := os.Stat(walPath)
	if err != nil {
		t.Fatalf("WAL before graceful close: %v", err)
	}
	if beforeClose.Size() == 0 {
		t.Fatal("second write burst did not leave a WAL for graceful close")
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	afterClose, err := os.Stat(walPath)
	if err == nil && afterClose.Size() > sqliteJournalSizeLimit {
		t.Fatalf("WAL after close=%d, want <=%d", afterClose.Size(), sqliteJournalSizeLimit)
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
}

func TestSQLiteChildReaderAgeTracking(t *testing.T) {
	ctx := testContext(t)
	s := openStore(t, ctx, filepath.Join(t.TempDir(), "child-age.db"))
	meta := getMeta(t, ctx, s)
	r, err := s.Read(ctx, driver.View{Incarnation: meta.Incarnation})
	if err != nil {
		t.Fatal(err)
	}
	reader := r.(*reader)
	openedAt, ok := s.childOpenedAt[reader]
	if !ok {
		t.Fatal("reader was not tracked with an open timestamp")
	}
	age, ok := s.oldestChildAge(openedAt.Add(5 * time.Second))
	if !ok || age != 5*time.Second {
		t.Fatalf("oldest child age=%s tracked=%t, want 5s and true", age, ok)
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	if len(s.childOpenedAt) != 0 || len(s.childAgeTimers) != 0 {
		t.Fatalf("reader tracking after close: opened=%d timers=%d", len(s.childOpenedAt), len(s.childAgeTimers))
	}

	lease := getLease(t, ctx, s, driver.LeaseTTL)
	w, err := s.Write(ctx, lease)
	if err != nil {
		t.Fatal(err)
	}
	tx := w.(*transaction)
	if len(s.childOpenedAt) != 1 {
		t.Fatalf("transaction tracking count=%d, want 1", len(s.childOpenedAt))
	}
	if err := tx.Close(); err != nil {
		t.Fatal(err)
	}
	if len(s.childOpenedAt) != 0 || len(s.childAgeTimers) != 0 {
		t.Fatalf("transaction tracking after close: opened=%d timers=%d", len(s.childOpenedAt), len(s.childAgeTimers))
	}
}
