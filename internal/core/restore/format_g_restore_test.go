package restore_test

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/dumpformat"
	"github.com/buildbetter-app/plugs/internal/core/gedition"
	"github.com/buildbetter-app/plugs/internal/core/gswitch"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/restore"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/buildbetter-app/plugs/internal/storage/memory"
	"github.com/buildbetter-app/plugs/internal/storage/sqlite"
)

func dumpStoreDirect(t *testing.T, ctx context.Context, store driver.Store) ([]byte, *dumpformat.Archive) {
	t.Helper()
	lease, err := store.Lease(ctx, "format-g-dump", driver.LeaseTTL)
	if err != nil {
		t.Fatalf("lease for dump: %v", err)
	}
	defer lease.Release(ctx)
	mgr := restore.NewManager(store, lease, trustedPresenceVerifier())
	pres := restore.Presence{"mode": "presence_check", "challenge": "restore-test", "proof": "restore-test"}
	var buf bytes.Buffer
	cursor := ""
	for {
		page, err := mgr.DumpPage(ctx, "head", cursor, 512, pres)
		if err != nil {
			t.Fatalf("DumpPage: %v", err)
		}
		buf.Write(page.Data)
		if page.Done {
			break
		}
		cursor = fmt.Sprintf("%s:%d", page.DumpID, *page.NextPage)
	}
	raw := buf.Bytes()
	archive, err := dumpformat.Read(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("dumpformat.Read: %v", err)
	}
	return raw, archive
}

func restoreStoreDirect(t *testing.T, ctx context.Context, store driver.Store, archiveBytes []byte, archive *dumpformat.Archive) error {
	t.Helper()
	lease, err := store.Lease(ctx, "format-g-restore", driver.LeaseTTL)
	if err != nil {
		t.Fatalf("lease for restore: %v", err)
	}
	defer lease.Release(ctx)
	mgr := restore.NewManager(store, lease, trustedPresenceVerifier())
	pres := restore.Presence{"mode": "presence_check", "challenge": "restore-test", "proof": "restore-test"}
	manifestBytes, ok := archive.Member("manifest.json")
	if !ok {
		t.Fatal("archive missing manifest.json")
	}
	var manifest map[string]any
	if err := json.Unmarshal(manifestBytes, &manifest); err != nil {
		t.Fatal(err)
	}
	canonical, err := json.Marshal(archive.Manifest())
	if err != nil {
		t.Fatal(err)
	}
	status, err := mgr.Begin(ctx, manifest, "head", pres)
	if err != nil {
		return err
	}
	for offset, page := 0, uint64(0); offset < len(archiveBytes); offset, page = offset+512, page+1 {
		end := offset + 512
		if end > len(archiveBytes) {
			end = len(archiveBytes)
		}
		chunk := archiveBytes[offset:end]
		status, err = mgr.Chunk(ctx, status.RestoreID, page, chunk, sha(chunk), pres)
		if err != nil {
			return err
		}
	}
	_, err = mgr.Finish(ctx, status.RestoreID, sha(canonical), model.PrincipalRef{Kind: "anonymous", ID: "anonymous"}, model.WriteMeta{Method: "admin.restore.finish", IdempotencyKey: "cccccccccccccccccccccccccccccccc"}, pres)
	return err
}

func tamperArchiveSectionBytes(t *testing.T, archiveBytes []byte, mutateLine func(line []byte) []byte) []byte {
	t.Helper()
	tr := tar.NewReader(bytes.NewReader(archiveBytes))
	var outBuf bytes.Buffer
	tw := tar.NewWriter(&outBuf)

	type tarEntry struct {
		hdr  tar.Header
		data []byte
	}
	var entries []tarEntry
	var recordsHash string
	var recordsSize int64
	var recordsCount int
	foundRecords := false

	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("read tar: %v", err)
		}
		data, err := io.ReadAll(tr)
		if err != nil {
			t.Fatalf("read tar entry %s: %v", hdr.Name, err)
		}
		if hdr.Name == "records/native.ndjson" {
			foundRecords = true
			lines := bytes.Split(data, []byte("\n"))
			mutated := false
			for i, line := range lines {
				if len(bytes.TrimSpace(line)) == 0 {
					continue
				}
				if bytes.Contains(line, []byte(gedition.SectionIDPrefix)) {
					lines[i] = mutateLine(line)
					mutated = true
					break
				}
			}
			if !mutated {
				t.Fatal("failed to locate Format-G section line in records/native.ndjson")
			}
			recordsCount = 0
			for _, line := range lines {
				if len(bytes.TrimSpace(line)) != 0 {
					recordsCount++
				}
			}
			data = bytes.Join(lines, []byte("\n"))
			sum := sha256.Sum256(data)
			recordsHash = hex.EncodeToString(sum[:])
			recordsSize = int64(len(data))
		}
		entries = append(entries, tarEntry{hdr: *hdr, data: data})
	}
	if !foundRecords {
		t.Fatal("failed to locate records/native.ndjson in dump archive")
	}

	// Update manifest.json checksum for records/native.ndjson so tar-level checksum passes
	// and we specifically prove the Format-G section cryptographic verification rejects it!
	for i := range entries {
		if entries[i].hdr.Name == "manifest.json" {
			var mf dumpformat.Manifest
			if err := json.Unmarshal(entries[i].data, &mf); err != nil {
				t.Fatalf("decode manifest.json: %v", err)
			}
			mf.Files["records/native.ndjson"] = dumpformat.File{SHA256: recordsHash, Size: recordsSize}
			mf.RecordCount = recordsCount
			updated, err := json.Marshal(mf)
			if err != nil {
				t.Fatal(err)
			}
			entries[i].data = append(updated, '\n')
		}
	}

	for _, e := range entries {
		h := e.hdr
		h.Size = int64(len(e.data))
		if err := tw.WriteHeader(&h); err != nil {
			t.Fatalf("write tar header %s: %v", h.Name, err)
		}
		if _, err := tw.Write(e.data); err != nil {
			t.Fatalf("write tar data %s: %v", h.Name, err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return outBuf.Bytes()
}

func TestFormatGGenesisDumpAndRestoreRoundTrip(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	srcPath := filepath.Join(dir, "genesis-src.db")
	dstPath := filepath.Join(dir, "genesis-restored.db")

	srcStore, err := (sqlite.Driver{}).Open(ctx, driver.Config{
		DSN:     srcPath,
		Options: map[string]any{gedition.OptionFormatEdition: gedition.EditionG},
	})
	if err != nil {
		t.Fatalf("open genesis source sqlite: %v", err)
	}
	lease, err := srcStore.Lease(ctx, "gen-src", driver.LeaseTTL)
	if err != nil {
		t.Fatal(err)
	}
	genReceipt, genMarker, err := gswitch.Genesis(ctx, srcStore, lease, gswitch.GenesisRequest{
		Preset:     gswitch.PresetBeads,
		RequestKey: "restore-gen-1",
		Time:       time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC),
	})
	_ = lease.Release(ctx)
	if err != nil {
		_ = srcStore.Close()
		t.Fatalf("Genesis: %v", err)
	}

	archiveBytes, archive := dumpStoreDirect(t, ctx, srcStore)
	_ = srcStore.Close()

	// Restore onto a brand-new Format-G SQLite target!
	dstStore, err := (sqlite.Driver{}).Open(ctx, driver.Config{
		DSN:     dstPath,
		Options: map[string]any{gedition.OptionFormatEdition: gedition.EditionG},
	})
	if err != nil {
		t.Fatalf("open genesis restore target: %v", err)
	}
	if err := restoreStoreDirect(t, ctx, dstStore, archiveBytes, archive); err != nil {
		_ = dstStore.Close()
		t.Fatalf("restore genesis target: %v", err)
	}
	_ = dstStore.Close()

	// Cold reopen restored Format-G genesis DB and verify marker + genesis receipt!
	reopened, err := (sqlite.Driver{}).Open(ctx, driver.Config{DSN: dstPath})
	if err != nil {
		t.Fatalf("cold reopen restored genesis DB: %v", err)
	}
	defer reopened.Close()
	metaR, err := reopened.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	rep, err := gswitch.VerifySwitchTarget(ctx, reopened)
	if err != nil {
		t.Fatalf("VerifySwitchTarget restored genesis DB: %v", err)
	}
	if !rep.Marker.Genesis || rep.Marker.EnvelopeDigest != genMarker.EnvelopeDigest || rep.Marker.Incarnation != metaR.Incarnation || rep.Genesis.Incarnation != metaR.Incarnation || rep.Genesis.OntologyDigest != genReceipt.OntologyDigest {
		t.Fatalf("restored genesis verification mismatch: got %+v meta=%+v", rep, metaR)
	}
}

func TestFormatGSwitchedStoreDumpRestoreAndTamperRejection(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	preGPath := filepath.Join(dir, "pre-g.db")
	switchedPath := filepath.Join(dir, "switched-g.db")
	restoredPath := filepath.Join(dir, "restored-g.db")

	// 1. Create a pre-G SQLite store with records + 1 finalized receipt, then switch R->G.
	preStore, err := (sqlite.Driver{}).Open(ctx, driver.Config{DSN: preGPath})
	if err != nil {
		t.Fatal(err)
	}
	preMeta, err := preStore.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	preLease, err := preStore.Lease(ctx, "seed-pre", driver.LeaseTTL)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := preStore.Write(ctx, preLease)
	if err != nil {
		t.Fatal(err)
	}
	ref1 := model.RefByID("doc-001", model.Natural64(0))
	ref2 := model.RefByID("doc-002", model.Natural64(0))
	lk1 := driver.LockKey{Kind: driver.LockRecord, Ref: &ref1}
	lk2 := driver.LockKey{Kind: driver.LockRecord, Ref: &ref2}
	if _, err := tx.Lock(ctx, []driver.LockRequest{{Key: lk1, Mode: driver.LockUpdate}, {Key: lk2, Mode: driver.LockUpdate}}); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Head(ctx); err != nil {
		t.Fatal(err)
	}
	if err := tx.Put(ctx, driver.Record{Ref: ref1, Kind: "config", Body: []byte(`{"id":"doc-001","v":1}`)}); err != nil {
		t.Fatal(err)
	}
	if err := tx.Put(ctx, driver.Record{Ref: ref2, Kind: "config", Body: []byte(`{"id":"doc-002","v":1}`)}); err != nil {
		t.Fatal(err)
	}
	reqHashSum := sha256.Sum256([]byte("pre-g-receipt-req"))
	reqHash := hex.EncodeToString(reqHashSum[:])
	if _, err := tx.Commit(ctx, driver.ChangesetHeader{
		Branch:         model.Natural64(0),
		Incarnation:    preMeta.Incarnation,
		Kind:           model.ChangesetWrite,
		Time:           time.Now().UTC(),
		Principal:      model.PrincipalRef{Kind: "user", ID: "alice"},
		Method:         "bead.create",
		IdempotencyKey: "restore-idem-1",
		RequestHash:    reqHash,
		Changes: []model.ChangeRecord{
			{Ref: ref1, Op: model.OpCreate, FromRevision: model.Natural64(0)},
			{Ref: ref2, Op: model.OpCreate, FromRevision: model.Natural64(0)},
		},
		LockKeys: []driver.LockKey{lk1, lk2},
	}); err != nil {
		t.Fatal(err)
	}
	_ = tx.Close()
	_ = preLease.Release(ctx)
	if err := preStore.Close(); err != nil {
		t.Fatal(err)
	}

	swRes, err := gswitch.SwitchSQLiteRToG(ctx, gswitch.SQLiteSwitchRequest{
		SourcePath: preGPath,
		TargetPath: switchedPath,
		SwitchRequest: gswitch.SwitchRequest{
			SwitchID:        "sw-restore-test",
			AllowPreRSource: true,
			MethodAliases:   map[string]string{"bead.create": "node.create"},
			RowRewrites: []gswitch.RowRewrite{
				{
					Ref:        ref1,
					Kind:       "config",
					AfterBody:  []byte(`{"id":"doc-001","v":2,"migrated":true}`),
					EffectType: "rewrite",
				},
			},
			Time: time.Now().UTC(),
		},
	})
	if err != nil {
		t.Fatalf("SwitchSQLiteRToG: %v", err)
	}

	// 2. Dump switched Format-G store via admin.dump!
	swStore, err := (sqlite.Driver{}).Open(ctx, driver.Config{
		DSN:     switchedPath,
		Options: map[string]any{gedition.OptionFormatEdition: gedition.EditionG},
	})
	if err != nil {
		t.Fatal(err)
	}
	archiveBytes, archive := dumpStoreDirect(t, ctx, swStore)
	_ = swStore.Close()

	// 3. Restore onto brand-new Format-G SQLite target via admin.restore!
	dstStore, err := (sqlite.Driver{}).Open(ctx, driver.Config{
		DSN:     restoredPath,
		Options: map[string]any{gedition.OptionFormatEdition: gedition.EditionG},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := restoreStoreDirect(t, ctx, dstStore, archiveBytes, archive); err != nil {
		_ = dstStore.Close()
		t.Fatalf("restore switched target: %v", err)
	}
	_ = dstStore.Close()

	// Cold reopen restored switched Format-G DB -> verify Marker, Manifest, Sections, and DualKeyReplayAlias survived intact!
	reopened, err := (sqlite.Driver{}).Open(ctx, driver.Config{DSN: restoredPath})
	if err != nil {
		t.Fatalf("cold reopen restored switched DB: %v", err)
	}
	defer reopened.Close()
	metaR, err := reopened.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	r, err := reopened.Read(ctx, driver.View{Incarnation: metaR.Incarnation, At: &metaR.Head})
	if err != nil {
		t.Fatal(err)
	}
	markerR, hasMarker, err := gedition.ReadMarkerGOnly(ctx, r)
	if err != nil || !hasMarker || markerR.EnvelopeDigest != swRes.Marker.EnvelopeDigest || markerR.Incarnation != metaR.Incarnation {
		_ = r.Close()
		t.Fatalf("restored marker mismatch: found=%v err=%v marker=%+v meta=%+v", hasMarker, err, markerR, metaR)
	}
	manifestR, _, _, err := gswitch.ReadMaterializedSections(ctx, r)
	if err != nil || manifestR.SwitchID != swRes.SwitchID {
		_ = r.Close()
		t.Fatalf("restored sections failed verification: manifest=%+v err=%v", manifestR, err)
	}
	hit, err := gswitch.ResolveReplayAlias(ctx, r, gswitch.ReplayLookupRequest{
		StoreID:      string(swRes.Marker.StoreID),
		Principal:    model.PrincipalRef{Kind: "user", ID: "alice"},
		Method:       "node.create",
		LegacyMethod: "bead.create",
		Key:          "restore-idem-1",
		RequestHash:  reqHash,
		Now:          time.Now().UTC(),
	})
	_ = r.Close()
	if err != nil || hit == nil || hit.Source != "dual_key_alias" {
		t.Fatalf("restored dual-key replay alias failed: hit=%+v err=%v", hit, err)
	}

	// 4. TAMPER TEST: corrupt a Format-G section chunk inside the dump archive (updating tar manifest sha256)
	// and verify admin.restore REJECTS it cleanly with ZERO mutations to the target store!
	tamperedBytes := tamperArchiveSectionBytes(t, archiveBytes, func(line []byte) []byte {
		var rec map[string]json.RawMessage
		if err := json.Unmarshal(line, &rec); err != nil {
			t.Fatalf("unmarshal section line: %v", err)
		}
		rec["body"] = json.RawMessage(`{"corrupt":true}`)
		out, err := json.Marshal(rec)
		if err != nil {
			t.Fatal(err)
		}
		return out
	})
	_, err = dumpformat.Validate(bytes.NewReader(tamperedBytes))
	if err == nil {
		// Even if tar-level Validate were somehow bypassed, admin.restore MUST reject!
		badArchive, rErr := dumpformat.Read(bytes.NewReader(tamperedBytes))
		if rErr != nil {
			t.Fatalf("expected clean rejection at Validate or Read: %v", rErr)
		}
		badStore := memory.New()
		defer badStore.Close()
		if fErr := restoreStoreDirect(t, ctx, badStore, tamperedBytes, badArchive); fErr == nil {
			t.Fatal("expected admin.restore.finish to reject tampered Format-G section archive")
		}
		m, _ := badStore.Meta(ctx)
		if !m.Head.IsZero() {
			t.Fatalf("tampered restore mutated empty store head to %s", m.Head)
		}
	} else if !strings.Contains(err.Error(), "section") && !strings.Contains(err.Error(), "Format-G") && !strings.Contains(err.Error(), "chunk") && !strings.Contains(err.Error(), "gedition") {
		t.Fatalf("tampered Format-G archive failed with unexpected error: %v", err)
	} else {
		fmt.Printf("tampered Format-G section rejected immediately at Validate: %v\n", err)
	}
}
