package restore

import (
	"context"
	"errors"
	"io"
	"os"
	"runtime"
	"strconv"
	"testing"
	"testing/synctest"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/dumpformat"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/buildbetter-app/plugs/internal/storage/memory"
)

func spoolTestManager(t *testing.T) (*Manager, Presence) {
	t.Helper()
	store := memory.New()
	t.Cleanup(func() { _ = store.Close() })
	lease, err := store.Lease(context.Background(), "archive-spool-test", driver.LeaseTTL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = lease.Release(context.Background()) })
	manager := NewManager(store, lease, PresenceVerifierFunc(func(context.Context, string, string, Presence) error { return nil }))
	t.Cleanup(manager.Close)
	return manager, Presence{"mode": "presence_check", "challenge": "spool-test", "proof": "spool-test"}
}

func testArchiveSpool(t *testing.T, data string) *os.File {
	t.Helper()
	file, err := createArchiveSpool(t.TempDir(), "spool-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = file.Close() })
	if _, err := file.WriteString(data); err != nil {
		t.Fatal(err)
	}
	return file
}

func TestCloseArchiveFilePreservesRecreatedName(t *testing.T) {
	file := testArchiveSpool(t, "original")
	name := file.Name()
	if runtime.GOOS == "windows" {
		// Windows deletes the name when the descriptor closes. A later
		// cleanup of the same descriptor must leave a reused name alone.
		if err := file.Close(); err != nil {
			t.Fatal(err)
		}
	}
	replacement, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		t.Fatal(err)
	}
	if err := replacement.Close(); err != nil {
		t.Fatal(err)
	}
	closeArchiveFile(file)
	if _, err := os.Stat(name); err != nil {
		t.Fatalf("cleanup removed a replacement file: %v", err)
	}
}

func requireSpoolReleased(t *testing.T, file *os.File) {
	t.Helper()
	if _, err := file.Stat(); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("spool descriptor %q still open or unexpected error: %v", file.Name(), err)
	}
	if _, err := os.Stat(file.Name()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("spool file %q still present or unexpected error: %v", file.Name(), err)
	}
}

func TestDumpSpoolTerminalPage(t *testing.T) {
	for _, truncated := range []bool{false, true} {
		name := "complete"
		if truncated {
			name = "truncated"
		}
		t.Run(name, func(t *testing.T) {
			manager, presence := spoolTestManager(t)
			file := testArchiveSpool(t, "abcd")
			manager.dumps["dump"] = dumpSnapshot{
				file: file, size: 4, history: "head", pageSize: 2,
				digest: memberDigest([]byte("abcd")), expires: time.Now().Add(archiveSessionTTL),
			}
			if truncated {
				if err := file.Truncate(3); err != nil {
					t.Fatal(err)
				}
			}
			page, err := manager.DumpPage(context.Background(), "head", "dump:1", 2, presence)
			if truncated {
				if !errors.Is(err, io.ErrUnexpectedEOF) || len(page.Data) != 0 {
					t.Fatalf("truncated terminal page: data=%q err=%v", page.Data, err)
				}
			} else if err != nil || !page.Done || page.NextPage != nil || string(page.Data) != "cd" || page.SHA256 != memberDigest([]byte("cd")) {
				t.Fatalf("terminal page=%+v err=%v", page, err)
			}
			if len(manager.dumps) != 0 {
				t.Fatal("terminal cursor retained")
			}
			requireSpoolReleased(t, file)
		})
	}
}

func TestArchiveSpoolExpiryAndShutdown(t *testing.T) {
	manager, _ := spoolTestManager(t)
	expiredDump, expiredUpload := testArchiveSpool(t, ""), testArchiveSpool(t, "")
	liveDump, liveUpload := testArchiveSpool(t, ""), testArchiveSpool(t, "")
	past, future := time.Unix(1, 0), time.Now().Add(archiveSessionTTL)
	manager.dumps["expired"] = dumpSnapshot{file: expiredDump, expires: past}
	manager.dumps["live"] = dumpSnapshot{file: liveDump, expires: future}
	manager.restores["expired"] = &restoreSession{spool: expiredUpload, state: "receiving", expires: past}
	manager.restores["live"] = &restoreSession{spool: liveUpload, state: "receiving", expires: future}

	manager.sweepArchives()
	if len(manager.dumps) != 1 || len(manager.restores) != 1 || manager.dumps["live"].file != liveDump || manager.restores["live"] == nil || manager.restores["live"].spool != liveUpload {
		t.Fatal("sweep did not preserve exactly the live dump and upload")
	}
	requireSpoolReleased(t, expiredDump)
	requireSpoolReleased(t, expiredUpload)
	for _, file := range []*os.File{liveDump, liveUpload} {
		if _, err := file.Stat(); err != nil {
			t.Fatalf("active descriptor closed by sweep: %v", err)
		}
	}

	manager.Close()
	if len(manager.dumps) != 0 || len(manager.restores) != 0 {
		t.Fatal("closed manager retained sessions")
	}
	requireSpoolReleased(t, liveDump)
	requireSpoolReleased(t, liveUpload)
}

func TestNativeHeadUploadRefusesPageOverArchiveCeiling(t *testing.T) {
	manager, presence := spoolTestManager(t)
	const limit = dumpformat.MaxNativeHeadArchiveBytes
	session := &restoreSession{
		id: "upload", hash: memberDigest([]byte("manifest")), state: "receiving", nativeHead: true,
		bytesReceived: limit - 1, receivedPages: 1, expires: time.Now().Add(archiveSessionTTL),
	}
	manager.restores[session.id] = session
	page := []byte("next")
	_, err := manager.ChunkAs(t.Context(), model.PrincipalRef{}, session.id, 1, page, memberDigest(page), presence)
	var refusal *model.Error
	if !errors.As(err, &refusal) || refusal.Data.Code != "restore_violation" || refusal.Data.Hint != "restore archive is too large" {
		t.Fatalf("oversized native upload page: %v", err)
	}
	if session.bytesReceived != limit-1 || session.receivedPages != 1 || session.spool != nil {
		t.Fatal("oversized page changed the accepted native upload")
	}
}

func TestUploadSpoolRetryAndIndeterminateFinish(t *testing.T) {
	manager, presence := spoolTestManager(t)
	// The first write accepted "abc". A failed attempt to write the next
	// page left "x" on disk and advanced the file's sequential offset.
	file := testArchiveSpool(t, "abcx")
	session := &restoreSession{
		id: "upload", hash: memberDigest([]byte("manifest")), state: "receiving", nativeHead: true,
		spool: file, bytesReceived: 3, receivedPages: 1, expires: time.Now().Add(archiveSessionTTL),
	}
	manager.restores[session.id] = session
	retry := []byte("def")
	status, err := manager.Chunk(context.Background(), session.id, 1, retry, memberDigest(retry), presence)
	if err != nil || status.ReceivedPages != 2 || session.bytesReceived != 6 {
		t.Fatalf("retried upload: status=%+v bytes=%d err=%v", status, session.bytesReceived, err)
	}
	stored, err := io.ReadAll(io.NewSectionReader(file, 0, session.bytesReceived))
	if err != nil || string(stored) != "abcdef" {
		t.Fatalf("retried upload bytes=%q err=%v", stored, err)
	}

	outcome := driver.ErrIndeterminate{IdempotencyKey: "uncertain-upload", RestoreInterrupted: true}
	status, err = manager.fail(session.id, outcome)
	if err != outcome || status.State != "failed" || session.spool != nil {
		t.Fatalf("record indeterminate outcome: status=%+v err=%v", status, err)
	}
	requireSpoolReleased(t, file)
	status, err = manager.Finish(context.Background(), session.id, session.hash, model.PrincipalRef{}, model.WriteMeta{}, presence)
	if err != outcome || status.State != "failed" || status.ReceivedPages != 2 {
		t.Fatalf("repeat finish: status=%+v err=%v", status, err)
	}
}

func TestRestoreBeginEvictsSettledReceiptsUnderPressure(t *testing.T) {
	manager, presence := spoolTestManager(t)
	future := time.Now().Add(archiveSessionTTL)
	manager.restores["uncertain"] = &restoreSession{
		id: "uncertain", state: "failed", expires: future,
		interruptedCommit: driver.ErrIndeterminate{RestoreInterrupted: true},
	}
	manager.restores["active"] = &restoreSession{id: "active", state: "applying", expires: future}
	for i := 0; i < archiveSessionLimit-2; i++ {
		id := "complete-" + strconv.Itoa(i)
		manager.restores[id] = &restoreSession{id: id, state: "complete", expires: future.Add(time.Duration(i+1) * time.Second)}
	}
	manifest := map[string]any{"format": "plug-dump/1", "schema": 1, "scope": "plug-native-store", "history": "head"}
	for i := 0; i < archiveSessionLimit-2; i++ {
		status, err := manager.Begin(context.Background(), manifest, "head", presence)
		if err != nil || status.State != "receiving" || manager.restores[status.RestoreID] == nil {
			t.Fatalf("admit restore %d: status=%+v err=%v", i, status, err)
		}
		if manager.restores["complete-"+strconv.Itoa(i)] != nil || len(manager.restores) != archiveSessionLimit {
			t.Fatalf("restore %d did not replace the oldest settled receipt", i)
		}
	}
	_, err := manager.Begin(context.Background(), manifest, "head", presence)
	var domain *model.Error
	if !errors.As(err, &domain) || domain.Data.Code != "busy" || !domain.Data.Retryable {
		t.Fatalf("full map of active and indeterminate restores: %v", err)
	}
	if manager.restores["active"] == nil || manager.restores["uncertain"] == nil {
		t.Fatal("discarded an active session or indeterminate outcome")
	}
}

func TestManagerCloseWaitsForAdmittedRequests(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		manager := NewManager(nil, nil)
		ctx, release, err := manager.requestContext(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		closed := make(chan struct{})
		go func() {
			manager.Close()
			close(closed)
		}()
		synctest.Wait()
		if ctx.Err() != context.Canceled {
			t.Errorf("admitted request was not canceled: %v", ctx.Err())
		}
		select {
		case <-closed:
			t.Error("Close returned while a request still held its resources")
		default:
		}
		_, releaseLate, err := manager.requestContext(context.Background())
		if releaseLate != nil {
			releaseLate()
		}
		if !errors.Is(err, driver.ErrTxClosed) {
			t.Errorf("request admitted during shutdown: %v", err)
		}
		release()
		<-closed
	})
}
