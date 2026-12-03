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

	"github.com/buildbetter-app/plugs/internal/cli"
	"github.com/buildbetter-app/plugs/internal/core/dumpformat"
	"github.com/buildbetter-app/plugs/internal/core/gedition"
	"github.com/buildbetter-app/plugs/internal/core/gswitch"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/buildbetter-app/plugs/internal/storage/memory"
	"github.com/buildbetter-app/plugs/internal/storage/sqlite"
)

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
		if hdr.Name == "records.ndjson" {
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
				t.Fatal("failed to locate Format-G section line in records.ndjson")
			}
			data = bytes.Join(lines, []byte("\n"))
			sum := sha256.Sum256(data)
			recordsHash = hex.EncodeToString(sum[:])
			recordsSize = int64(len(data))
		}
		entries = append(entries, tarEntry{hdr: *hdr, data: data})
	}

	// Update manifest.json checksum for records.ndjson so tar-level checksum passes
	// and we specifically prove the Format-G section cryptographic verification rejects it!
	for i := range entries {
		if entries[i].hdr.Name == "manifest.json" {
			var mf map[string]any
			if err := json.Unmarshal(entries[i].data, &mf); err != nil {
				t.Fatalf("decode manifest.json: %v", err)
			}
			if files, ok := mf["files"].([]any); ok {
				for _, f := range files {
					if fm, ok := f.(map[string]any); ok && fm["path"] == "records.ndjson" {
						fm["sha256"] = recordsHash
						fm["bytes"] = recordsSize
					}
				}
			}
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

	sourceLocal, err := cli.OpenLocal(ctx, cli.LocalConfig{
		Project: "fixture", Agent: "dumper", Storage: cli.StorageConfig{Driver: "provided"},
		PresenceVerifier: trustedPresenceVerifier(),
		Factory: func(context.Context, cli.StorageConfig) (driver.Store, func() error, error) {
			return srcStore, srcStore.Close, nil
		},
	})
	if err != nil {
		_ = srcStore.Close()
		t.Fatalf("OpenLocal genesis source: %v", err)
	}
	archiveBytes, archive := captureDump(t, ctx, sourceLocal.Client)
	_ = sourceLocal.Close()

	// Restore onto a brand-new Format-G SQLite target!
	dstStore, err := (sqlite.Driver{}).Open(ctx, driver.Config{
		DSN:     dstPath,
		Options: map[string]any{gedition.OptionFormatEdition: gedition.EditionG},
	})
	if err != nil {
		t.Fatalf("open genesis restore target: %v", err)
	}
	targetLocal, err := cli.OpenLocal(ctx, cli.LocalConfig{
		Project: "fixture", Agent: "restorer", Storage: cli.StorageConfig{Driver: "provided"},
		PresenceVerifier: trustedPresenceVerifier(),
		Factory: func(context.Context, cli.StorageConfig) (driver.Store, func() error, error) {
			return dstStore, dstStore.Close, nil
		},
	})
	if err != nil {
		_ = dstStore.Close()
		t.Fatalf("OpenLocal genesis target: %v", err)
	}
	restoreArchive(t, ctx, targetLocal.Client, archiveBytes, archive)
	_ = targetLocal.Close()

	// Cold reopen restored Format-G genesis DB and verify marker + genesis receipt!
	reopened, err := (sqlite.Driver{}).Open(ctx, driver.Config{DSN: dstPath})
	if err != nil {
		t.Fatalf("cold reopen restored genesis DB: %v", err)
	}
	defer reopened.Close()
	rep, err := gswitch.VerifySwitchTarget(ctx, reopened)
	if err != nil {
		t.Fatalf("VerifySwitchTarget restored genesis DB: %v", err)
	}
	if !rep.Marker.Genesis || rep.Marker.EnvelopeDigest != genMarker.EnvelopeDigest || rep.Genesis.GenesisDigest != genReceipt.GenesisDigest {
		t.Fatalf("restored genesis verification mismatch: got %+v", rep)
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
	swLocal, err := cli.OpenLocal(ctx, cli.LocalConfig{
		Project: "fixture", Agent: "dumper", Storage: cli.StorageConfig{Driver: "provided"},
		PresenceVerifier: trustedPresenceVerifier(),
		Factory: func(context.Context, cli.StorageConfig) (driver.Store, func() error, error) {
			return swStore, swStore.Close, nil
		},
	})
	if err != nil {
		_ = swStore.Close()
		t.Fatal(err)
	}
	archiveBytes, archive := captureDump(t, ctx, swLocal.Client)
	_ = swLocal.Close()

	// 3. Restore onto brand-new Format-G SQLite target via admin.restore!
	dstStore, err := (sqlite.Driver{}).Open(ctx, driver.Config{
		DSN:     restoredPath,
		Options: map[string]any{gedition.OptionFormatEdition: gedition.EditionG},
	})
	if err != nil {
		t.Fatal(err)
	}
	dstLocal, err := cli.OpenLocal(ctx, cli.LocalConfig{
		Project: "fixture", Agent: "restorer", Storage: cli.StorageConfig{Driver: "provided"},
		PresenceVerifier: trustedPresenceVerifier(),
		Factory: func(context.Context, cli.StorageConfig) (driver.Store, func() error, error) {
			return dstStore, dstStore.Close, nil
		},
	})
	if err != nil {
		_ = dstStore.Close()
		t.Fatal(err)
	}
	restoreArchive(t, ctx, dstLocal.Client, archiveBytes, archive)
	_ = dstLocal.Close()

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
	if err != nil || !hasMarker || markerR.EnvelopeDigest != swRes.Marker.EnvelopeDigest {
		_ = r.Close()
		t.Fatalf("restored marker mismatch: found=%v err=%v", hasMarker, err)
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
	tamperedArchive, err := dumpformat.Validate(bytes.NewReader(tamperedBytes))
	if err == nil {
		// Even if tar-level Validate were somehow bypassed, admin.restore MUST reject!
		badStore := memory.New()
		badLocal, err := cli.OpenLocal(ctx, cli.LocalConfig{
			Project: "fixture", Agent: "restorer", Storage: cli.StorageConfig{Driver: "provided"},
			PresenceVerifier: trustedPresenceVerifier(),
			Factory: func(context.Context, cli.StorageConfig) (driver.Store, func() error, error) {
				return badStore, badStore.Close, nil
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer badLocal.Close()
		// Drive begin/upload/finish and expect error on finish!
		sum := sha256.Sum256(tamperedBytes)
		beginResp, bErr := badLocal.Client.Call(ctx, "admin.restore.begin", map[string]any{
			"manifest":      tamperedArchive,
			"humanPresence": presence,
		}, "dddddddddddddddddddddddddddddddd")
		if bErr == nil {
			var started struct {
				RestoreID string `json:"restoreId"`
			}
			_ = json.Unmarshal(beginResp.JSON, &started)
			_, _ = badLocal.Client.Call(ctx, "admin.restore.chunk", map[string]any{
				"restoreId": started.RestoreID,
				"offset":    0,
				"data":      tamperedBytes,
			}, "")
			if _, fErr := badLocal.Client.Call(ctx, "admin.restore.finish", map[string]any{
				"restoreId":     started.RestoreID,
				"sha256":        hex.EncodeToString(sum[:]),
				"humanPresence": presence,
			}, "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"); fErr == nil {
				t.Fatal("expected admin.restore.finish to reject tampered Format-G section archive")
			}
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
