package sqlite

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/gedition"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

func sha256File(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func TestFormatGOpenSchemaVersionAndOldBinaryFence(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "format-g.db")

	// Reject unknown options and invalid format_edition values.
	for _, cfg := range []driver.Config{
		{DSN: dbPath, Options: map[string]any{"unknown": "val"}},
		{DSN: dbPath, Options: map[string]any{gedition.OptionFormatEdition: "I"}},
		{DSN: dbPath, Options: map[string]any{gedition.OptionFormatEdition: 5}},
	} {
		if s, err := (Driver{}).Open(ctx, cfg); err == nil {
			_ = s.Close()
			t.Fatalf("expected ErrUnsupported for options %+v", cfg.Options)
		} else if !errors.Is(err, driver.ErrUnsupported) {
			t.Fatalf("expected ErrUnsupported, got %v", err)
		}
	}

	// Open brand-new DB with format_edition=G -> schema_version == 5.
	s, err := (Driver{}).Open(ctx, driver.Config{
		DSN:     dbPath,
		Options: map[string]any{gedition.OptionFormatEdition: gedition.EditionG},
	})
	if err != nil {
		t.Fatalf("open format G sqlite: %v", err)
	}
	meta, err := s.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if meta.SchemaVersion != gedition.SQLiteSchemaVersionG {
		t.Fatalf("schema version = %d, want %d", meta.SchemaVersion, gedition.SQLiteSchemaVersionG)
	}
	lease, err := s.Lease(ctx, "g-writer", driver.LeaseTTL)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := s.Write(ctx, lease)
	if err != nil {
		t.Fatal(err)
	}
	ref := model.RefByID("cfg/hello", model.Natural64(0))
	if _, err := tx.Lock(ctx, []driver.LockRequest{{Key: driver.LockKey{Kind: driver.LockRecord, Ref: &ref}, Mode: driver.LockUpdate}}); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Head(ctx); err != nil {
		t.Fatal(err)
	}
	if err := tx.Put(ctx, driver.Record{Ref: ref, Kind: "config", Body: []byte(`{"ok":true}`)}); err != nil {
		t.Fatal(err)
	}
	blobHash, err := tx.PutBlob(ctx, []byte("format-g-blob"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Commit(ctx, driver.ChangesetHeader{
		Branch:      model.Natural64(0),
		Incarnation: meta.Incarnation,
		Kind:        model.ChangesetWrite,
		Time:        time.Now().UTC(),
		Principal:   model.PrincipalRef{Kind: "system", ID: "system:test"},
		Changes:     []model.ChangeRecord{{Ref: ref, Op: model.OpCreate, FromRevision: model.Natural64(0)}},
		LockKeys:    []driver.LockKey{{Kind: driver.LockRecord, Ref: &ref}},
	}); err != nil {
		t.Fatal(err)
	}
	if err := lease.Release(ctx); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	// Capture exact bytes of DB file after clean close.
	digestBefore := sha256File(t, dbPath)

	// Old-binary fence: OpenStrictPreG MUST fail closed with driver.ErrUnsupported and ZERO mutations!
	if old, err := OpenStrictPreG(ctx, driver.Config{DSN: dbPath}); err == nil {
		_ = old.Close()
		t.Fatalf("expected pre-G open to reject schema_version=%d", gedition.SQLiteSchemaVersionG)
	} else if !errors.Is(err, driver.ErrUnsupported) {
		t.Fatalf("expected ErrUnsupported from pre-G open, got %v", err)
	}
	if digestAfter := sha256File(t, dbPath); digestAfter != digestBefore {
		t.Fatalf("pre-G rejected open mutated database file: before=%s after=%s", digestBefore, digestAfter)
	}

	// G-aware driver reopens existing schema_version=5 cleanly BOTH with empty Options AND with format_edition=G.
	for _, opts := range []map[string]any{nil, {gedition.OptionFormatEdition: gedition.EditionG}} {
		reopened, err := (Driver{}).Open(ctx, driver.Config{DSN: dbPath, Options: opts})
		if err != nil {
			t.Fatalf("reopen format G sqlite with opts %+v: %v", opts, err)
		}
		rmeta, err := reopened.Meta(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if rmeta.SchemaVersion != gedition.SQLiteSchemaVersionG || rmeta.Head.String() != "1" {
			t.Fatalf("unexpected reopened meta: %+v", rmeta)
		}
		r, err := reopened.Read(ctx, driver.View{Incarnation: rmeta.Incarnation})
		if err != nil {
			t.Fatal(err)
		}
		rows, err := r.Get(ctx, []model.Ref{ref})
		if err != nil || len(rows) != 1 || !bytes.Equal(rows[0].Body, []byte(`{"ok":true}`)) {
			t.Fatalf("unexpected readback rows=%+v err=%v", rows, err)
		}
		gotBlob, err := r.Blob(ctx, blobHash)
		if err != nil || string(gotBlob) != "format-g-blob" {
			t.Fatalf("unexpected blob readback=%q err=%v", gotBlob, err)
		}
		_ = r.Close()
		_ = reopened.Close()
	}
}

func TestPreGStorePreservesVersion3AndRefusesDirectFormatGOpen(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "pre-g.db")

	s, err := (Driver{}).Open(ctx, driver.Config{DSN: dbPath})
	if err != nil {
		t.Fatal(err)
	}
	meta, err := s.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if meta.SchemaVersion != schemaVersion {
		t.Fatalf("default open schema version = %d, want %d", meta.SchemaVersion, schemaVersion)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	// Opening an existing pre-G v3 store directly with format_edition=G must refuse.
	if bad, err := (Driver{}).Open(ctx, driver.Config{
		DSN:     dbPath,
		Options: map[string]any{gedition.OptionFormatEdition: gedition.EditionG},
	}); err == nil {
		_ = bad.Close()
		t.Fatalf("expected opening existing pre-G store with format_edition=G to fail closed")
	} else if !errors.Is(err, driver.ErrUnsupported) {
		t.Fatalf("expected ErrUnsupported, got %v", err)
	}
}

func TestSQLiteSelectionFenceBlocksLeaseUntilSelected(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "selected.db")
	s, err := (Driver{}).Open(ctx, driver.Config{
		DSN:     dbPath,
		Options: map[string]any{gedition.OptionFormatEdition: gedition.EditionG},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	meta, err := s.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	selPath := SelectionFilePath(s.(*Store).Path())
	hex64 := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	baseRec := gedition.SelectionRecord{
		SwitchID:       "sw-1",
		State:          gedition.SelectionStatePrepared,
		OldTargetID:    "old.db",
		NewTargetID:    dbPath,
		OriginStoreID:  string(meta.StoreID),
		Head:           model.Natural64(1),
		PolicyDigest:   hex64,
		ManifestDigest: hex64,
		UpdatedAt:      time.Now().UTC(),
	}

	// State prepared -> Lease refused!
	if err := gedition.WriteSelectionFile(selPath, baseRec); err != nil {
		t.Fatal(err)
	}
	if l, err := s.Lease(ctx, "holder", driver.LeaseTTL); err == nil {
		_ = l.Release(ctx)
		t.Fatalf("expected lease refusal in prepared state")
	} else if !errors.As(err, &driver.ErrFenced{}) {
		t.Fatalf("expected ErrFenced in prepared state, got %v", err)
	}

	// State old_fenced -> Lease still refused!
	baseRec.State = gedition.SelectionStateOldFenced
	if err := gedition.WriteSelectionFile(selPath, baseRec); err != nil {
		t.Fatal(err)
	}
	if l, err := s.Lease(ctx, "holder", driver.LeaseTTL); err == nil {
		_ = l.Release(ctx)
		t.Fatalf("expected lease refusal in old_fenced state")
	} else if !errors.As(err, &driver.ErrFenced{}) {
		t.Fatalf("expected ErrFenced in old_fenced state, got %v", err)
	}

	// State selected -> Lease granted!
	baseRec.State = gedition.SelectionStateSelected
	if err := gedition.WriteSelectionFile(selPath, baseRec); err != nil {
		t.Fatal(err)
	}
	lease, err := s.Lease(ctx, "holder", driver.LeaseTTL)
	if err != nil {
		t.Fatalf("expected lease grant in selected state, got %v", err)
	}
	_ = lease.Release(ctx)
}

func TestCopyPhysicalToFormatGPreservesHistoryAndIsolatesLockDir(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	srcPath := filepath.Join(dir, "src.db")
	dstPath := filepath.Join(dir, "dst.db")

	src, err := (Driver{}).Open(ctx, driver.Config{DSN: srcPath})
	if err != nil {
		t.Fatal(err)
	}
	srcMeta, err := src.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	lease, err := src.Lease(ctx, "src", driver.LeaseTTL)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := src.Write(ctx, lease)
	if err != nil {
		t.Fatal(err)
	}
	ref := model.RefByID("cfg/item", model.Natural64(0))
	if _, err := tx.Lock(ctx, []driver.LockRequest{{Key: driver.LockKey{Kind: driver.LockRecord, Ref: &ref}, Mode: driver.LockUpdate}}); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Head(ctx); err != nil {
		t.Fatal(err)
	}
	if err := tx.Put(ctx, driver.Record{Ref: ref, Kind: "config", Body: []byte(`{"v":1}`)}); err != nil {
		t.Fatal(err)
	}
	reqHash := "1111111111111111111111111111111111111111111111111111111111111111"
	if _, err := tx.Commit(ctx, driver.ChangesetHeader{
		Branch:         model.Natural64(0),
		Incarnation:    srcMeta.Incarnation,
		Kind:           model.ChangesetWrite,
		Time:           time.Now().UTC(),
		Principal:      model.PrincipalRef{Kind: "user", ID: "user:alice"},
		IdempotencyKey: "k-1",
		Method:         "bead.create",
		RequestHash:    reqHash,
		Response:       model.Commit{Results: []model.OpResult{{Ref: ref, Revision: model.Natural64(1)}}, Warnings: []model.Warning{}},
		Changes:        []model.ChangeRecord{{Ref: ref, Op: model.OpCreate, FromRevision: model.Natural64(0)}},
		LockKeys:       []driver.LockKey{{Kind: driver.LockRecord, Ref: &ref}},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := src.(driver.CheckpointStore).SaveCheckpoint(ctx, lease, "ns/test", 0, []byte(`{"cp":1}`)); err != nil {
		t.Fatal(err)
	}
	_ = lease.Release(ctx)
	_ = src.Close()

	report, err := CopyPhysicalToFormatG(ctx, srcPath, dstPath)
	if err != nil {
		t.Fatalf("CopyPhysicalToFormatG: %v", err)
	}
	if report.SourceSchemaVersion != schemaVersion || report.TargetSchemaVersion != formatGSchemaVersion {
		t.Fatalf("unexpected schema versions: src=%d dst=%d", report.SourceSchemaVersion, report.TargetSchemaVersion)
	}
	if report.TargetLockDir == report.SourcePath+".plug-locks" {
		t.Fatalf("lock directories were not isolated: %s", report.TargetLockDir)
	}
	if len(report.Replays) != 1 || report.Replays[0].RequestHash != reqHash {
		t.Fatalf("expected 1 retained replay, got %+v", report.Replays)
	}

	dst, err := (Driver{}).Open(ctx, driver.Config{DSN: dstPath})
	if err != nil {
		t.Fatal(err)
	}
	defer dst.Close()
	dstMeta, err := dst.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if dstMeta.StoreID != srcMeta.StoreID || dstMeta.Incarnation != srcMeta.Incarnation || dstMeta.Head.String() != "1" || dstMeta.SchemaVersion != formatGSchemaVersion {
		t.Fatalf("unexpected target meta: %+v", dstMeta)
	}
	cp, err := dst.(driver.CheckpointStore).LoadCheckpoint(ctx, "ns/test")
	if err != nil || cp.Generation != 1 || string(cp.Payload) != `{"cp":1}` {
		t.Fatalf("unexpected copied checkpoint: %+v err=%v", cp, err)
	}
}

func TestMaterializeFormatGSwitchUpdatesExistingObjectKind(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	srcPath := filepath.Join(dir, "src.db")
	dstPath := filepath.Join(dir, "dst.db")

	src, err := (Driver{}).Open(ctx, driver.Config{DSN: srcPath})
	if err != nil {
		t.Fatal(err)
	}
	meta, err := src.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	lease, err := src.Lease(ctx, "seed", driver.LeaseTTL)
	if err != nil {
		t.Fatal(err)
	}
	ref := model.RefByID("kind-change", model.Natural64(0))
	tx, err := src.Write(ctx, lease)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Lock(ctx, []driver.LockRequest{{Key: driver.LockKey{Kind: driver.LockRecord, Ref: &ref}, Mode: driver.LockUpdate}}); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Head(ctx); err != nil {
		t.Fatal(err)
	}
	if err := tx.Put(ctx, driver.Record{Ref: ref, Kind: "legacy-kind", Body: []byte(`{"value":1}`)}); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Commit(ctx, driver.ChangesetHeader{
		Branch: model.Natural64(0), Incarnation: meta.Incarnation, Kind: model.ChangesetWrite,
		Time: time.Now().UTC(), Principal: model.PrincipalRef{Kind: "system", ID: "seed"},
		Changes:  []model.ChangeRecord{{Ref: ref, Op: model.OpCreate, FromRevision: model.Natural64(0)}},
		LockKeys: []driver.LockKey{{Kind: driver.LockRecord, Ref: &ref}},
	}); err != nil {
		t.Fatal(err)
	}
	if err := lease.Release(ctx); err != nil {
		t.Fatal(err)
	}
	if err := src.Close(); err != nil {
		t.Fatal(err)
	}

	if _, err := CopyPhysicalToFormatG(ctx, srcPath, dstPath); err != nil {
		t.Fatal(err)
	}
	raw, err := (Driver{}).Open(ctx, driver.Config{DSN: dstPath, Options: map[string]any{gedition.OptionFormatEdition: gedition.EditionG}})
	if err != nil {
		t.Fatal(err)
	}
	dst := raw.(*Store)
	defer dst.Close()
	cs, err := dst.MaterializeFormatGSwitch(ctx, model.Natural64(1), []FormatGSwitchRecord{{
		Record: driver.Record{Ref: ref, Kind: "generalized-kind", Body: []byte(`{"value":2}`)},
	}}, model.Changeset{Kind: model.ChangesetMigration, Principal: model.PrincipalRef{Kind: "system", ID: "switch"}})
	if err != nil {
		t.Fatal(err)
	}
	if cs.Revision.String() != "2" {
		t.Fatalf("materialized revision = %s, want 2", cs.Revision)
	}

	m, err := dst.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	r, err := dst.Read(ctx, driver.View{Incarnation: m.Incarnation, At: &m.Head})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	got, err := r.Get(ctx, []model.Ref{ref})
	if err != nil || len(got) != 1 || got[0].Kind != "generalized-kind" {
		t.Fatalf("Get after kind rewrite = %+v, err=%v", got, err)
	}
	newKind, err := r.Query(ctx, driver.Query{Filter: map[string]any{"kind": "generalized-kind"}, Limit: 10})
	if err != nil || len(newKind.Items) != 1 || newKind.Items[0].Kind != "generalized-kind" {
		t.Fatalf("new kind query = %+v, err=%v", newKind, err)
	}
	oldKind, err := r.Query(ctx, driver.Query{Filter: map[string]any{"kind": "legacy-kind"}, Limit: 10})
	if err != nil || len(oldKind.Items) != 0 {
		t.Fatalf("old kind query retained rewritten row = %+v, err=%v", oldKind, err)
	}
}
