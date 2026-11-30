package sourceactivation

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"testing"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/pipeline"
	"github.com/buildbetter-app/plugs/internal/storage/conformance"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// NativeOntologyFirst restores a real ontology-only current image, then adds
// its first bead. Startup must leave a fresh restore target unoccupied, and
// empty graph certification must respect the restored incarnation's floor.
func NativeOntologyFirst(t *testing.T, store driver.Store, lease driver.ActiveLease) {
	t.Helper()
	ctx := context.Background()
	if err := pipeline.BuildSourceIndexes(ctx, store, lease); err != nil {
		t.Fatal(err)
	}
	record := driver.Record{Ref: model.RefByID("ontology/global", model.Natural64(0)), Kind: "ontology", Body: []byte(`{"version":1}`)}
	tx, header := stageNativeRecords(t, store, lease, false, record)
	if _, err := tx.Commit(ctx, header); err != nil {
		t.Fatal(err)
	}
	bead := model.RefByID("pl-native-first", model.Natural64(0))
	if _, err := conformance.Seed(ctx, store, lease, driver.ChangesetHeader{}, []conformance.FixtureChange{{Ref: bead, Kind: "bead", Op: model.OpCreate, Body: []byte(`{"id":"pl-native-first","type":"issue","fields":{"status":"todo"}}`), Graph: &conformance.FixtureGraphSource{}}}); err != nil {
		t.Fatal(err)
	}
	r, err := store.Read(ctx, driver.View{Incarnation: header.Incarnation})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if rows, more, err := r.(driver.HierarchyChildrenReader).HierarchyChildren(ctx, nil, 0); err != nil || more || len(rows) != 0 {
		t.Fatalf("native ontology-first Parent coverage unavailable: %v", err)
	}
	if rows, more, err := r.(driver.InverseSourceLinksReader).InverseSourceLinks(ctx, nil, nil, nil, 0); err != nil || more || len(rows) != 0 {
		t.Fatalf("native ontology-first Links coverage unavailable: %v", err)
	}
	zero := model.Natural64(0)
	if r, err := store.Read(ctx, driver.View{Incarnation: header.Incarnation, At: &zero}); err == nil {
		_ = r.Close()
		t.Fatal("native ontology-only activation invented revision-zero history")
	} else {
		var truncated driver.ErrTruncated
		if !errors.As(err, &truncated) {
			t.Fatal(err)
		}
	}
}

func stageNativeRecords(t *testing.T, store driver.Store, lease driver.ActiveLease, spooled bool, records ...driver.Record) (driver.WriteTx, driver.ChangesetHeader) {
	t.Helper()
	ctx := t.Context()
	profile := driver.NativeRestoreProfile{StoreID: "ontology-only-native", Principal: model.PrincipalRef{Kind: "user", ID: "operator"}, Method: "admin.restore.finish", IdempotencyKey: "native-ontology-first", RequestHash: strings.Repeat("a", 64)}
	snapshot, err := driver.NewAllocatorSnapshot(driver.Meta{StoreID: profile.StoreID, Incarnation: "source-ontology-only"}, model.Natural64(1), model.Natural64(0), driver.AllocatorInventory{})
	if err != nil {
		t.Fatal(err)
	}
	profile.AllocatorBinding, err = snapshot.Binding()
	if err != nil {
		t.Fatal(err)
	}
	fence, err := driver.NativeAllocatorRestoreLock()
	if err != nil {
		t.Fatal(err)
	}
	keys := []driver.LockKey{fence, driver.GraphBlockingSentinelLock}
	sentinels := []driver.Sentinel{driver.SentinelGraphBlocking}
	var changes []model.ChangeRecord
	for _, rec := range records {
		keys = append(keys, driver.LockKey{Kind: driver.LockRecord, Ref: &rec.Ref})
		changes = append(changes, model.ChangeRecord{Ref: rec.Ref, Op: model.OpCreate})
		if rec.Kind == "bead" {
			sentinel, err := driver.NewBeadSentinel(rec.Ref.ID)
			if err != nil {
				t.Fatal(err)
			}
			sentinels = append(sentinels, sentinel)
			keys = append(keys, driver.LockKey{Kind: driver.LockSentinel, Sentinel: sentinel})
		}
	}
	sort.Slice(keys, func(i, j int) bool {
		a, _ := driver.EncodeLockKey(keys[i])
		b, _ := driver.EncodeLockKey(keys[j])
		return a < b
	})
	locks := make(driver.LockSet, len(keys))
	for i, key := range keys {
		locks[i] = driver.LockRequest{Key: key, Mode: driver.LockUpdate}
	}
	tx, err := store.Write(ctx, lease)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tx.Close() })
	if _, err = tx.Lock(ctx, locks); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Head(ctx); err != nil {
		t.Fatal(err)
	}
	meta, err := tx.(driver.NativeRestoreTx).PrepareNativeRestore(ctx, profile)
	if err != nil {
		t.Fatal(err)
	}
	if err = tx.(driver.NativeAllocatorRestoreTx).RestoreNativeAllocators(ctx, snapshot); err != nil {
		t.Fatal(err)
	}
	if spooled {
		file, err := os.CreateTemp(t.TempDir(), "native-records")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = file.Close() })
		if err := tx.(driver.NativeRestoreRecordTx).UseNativeRestoreRecordSpool(ctx, file); err != nil {
			t.Fatal(err)
		}
	}
	for _, rec := range records {
		if err := pipeline.PutSourceRecord(ctx, tx, rec); err != nil {
			t.Fatal(err)
		}
	}
	if err = tx.BumpSentinels(ctx, sentinels); err != nil {
		t.Fatal(err)
	}
	return tx, driver.ChangesetHeader{Incarnation: meta.Incarnation, Kind: model.ChangesetRestore, Principal: profile.Principal, Method: profile.Method, IdempotencyKey: profile.IdempotencyKey, RequestHash: profile.RequestHash, LockKeys: keys, Changes: changes}
}

// NativeEvidenceBlobs exercises the deferred source in the real publication
// transaction. The first attempt fails after the driver consumes a whole
// multi-chunk blob. The second restores the same hash under the same receipt.
func NativeEvidenceBlobs(t *testing.T, store driver.Store, lease driver.ActiveLease) {
	t.Helper()
	ctx := t.Context()
	before, err := store.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	data := bytes.Repeat([]byte("native-evidence"), 160000)
	hash := driver.Hash(fmt.Sprintf("%x", sha256.Sum256(data)))
	source := driver.Record{
		Kind: "bead", Ref: model.RefByID("pl-source", model.Natural64(0)),
		Body: []byte(`{ "id":"pl-source", "type":"issue", "fields":{}, "links":[{"kind":"blocks","to":{"id":"pl-target"},"properties":{"payload":"` +
			strings.Repeat("x", model.LinkPropertyValueMaxBytes-2) + `"}}] }`),
	}
	target := driver.Record{Kind: "bead", Ref: model.RefByID("pl-target", model.Natural64(0)), Body: []byte(`{"id":"pl-target","type":"issue","fields":{}}`)}
	interrupted := errors.New("injected error after evidence member")
	publish := func(finalErr error) (driver.ChangesetHeader, error) {
		tx, header := stageNativeRecords(t, store, lease, true, source, target)
		defer tx.Close()
		src := func(put func(driver.Hash, int64, io.Reader) error) error {
			if err := put(hash, int64(len(data)), bytes.NewReader(data)); err != nil {
				return err
			}
			return finalErr
		}
		if err := tx.(driver.NativeRestoreBlobTx).StageNativeRestoreBlobs(ctx, src); err != nil {
			t.Fatal(err)
		}
		_, err := tx.Commit(ctx, header)
		return header, err
	}
	if _, err := publish(interrupted); !errors.Is(err, interrupted) {
		t.Fatalf("late publication failure = %v", err)
	}
	if after, err := store.Meta(ctx); err != nil || after != before {
		t.Fatalf("failed restore changed metadata: %+v -> %+v, %v", before, after, err)
	}
	snapshot, err := store.Read(ctx, driver.View{Incarnation: before.Incarnation})
	if err != nil {
		t.Fatal(err)
	}
	if stream, _, err := snapshot.(driver.BlobStreamReader).OpenBlob(ctx, hash); !errors.Is(err, driver.ErrNotFound) {
		if stream != nil {
			_ = stream.Close()
		}
		_ = snapshot.Close()
		t.Fatalf("failed restore published evidence: %v", err)
	}
	if err := snapshot.Close(); err != nil {
		t.Fatal(err)
	}
	header, err := publish(nil)
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err = store.Read(ctx, driver.View{Incarnation: header.Incarnation})
	if err != nil {
		t.Fatal(err)
	}
	defer snapshot.Close()
	records, err := snapshot.Get(ctx, []model.Ref{source.Ref})
	if err != nil || len(records) != 1 || !bytes.Equal(records[0].Body, source.Body) {
		t.Fatalf("restored record lost its link property: %v", err)
	}
	inverse := snapshot.(driver.InverseSourceLinksReader)
	records, more, err := inverse.InverseSourceLinks(ctx, []model.Ref{target.Ref}, []driver.IncomingLinkKind{driver.IncomingLinkBlocks}, nil, 1)
	if err != nil || more || len(records) != 1 || !bytes.Equal(records[0].Body, source.Body) {
		t.Fatalf("restored inverse source lost its link property: %v", err)
	}
	stream, size, err := snapshot.(driver.BlobStreamReader).OpenBlob(ctx, hash)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.New()
	n, err := io.Copy(digest, stream)
	if err := errors.Join(err, stream.Close()); err != nil || size != int64(len(data)) || n != size || fmt.Sprintf("%x", digest.Sum(nil)) != string(hash) {
		t.Fatalf("streamed restored evidence size %d, read %d, err %v", size, n, err)
	}
	got, err := snapshot.Blob(ctx, hash)
	if err != nil || !bytes.Equal(data, got) {
		t.Fatalf("ordinary blob read after streamed restore: %v", err)
	}
}
