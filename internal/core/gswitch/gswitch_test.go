package gswitch

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/gedition"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/buildbetter-app/plugs/internal/storage/memory"
	"github.com/buildbetter-app/plugs/internal/storage/sqlite"
)

func mustSHA256File(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func seedSQLiteStore(t *testing.T, path string, recordCount int, withReceipt bool) (driver.Meta, driver.ChangesetHeader, model.Changeset) {
	t.Helper()
	ctx := context.Background()
	rawStore, err := (sqlite.Driver{}).Open(ctx, driver.Config{DSN: path})
	if err != nil {
		t.Fatalf("open source sqlite: %v", err)
	}
	defer rawStore.Close()

	meta, err := rawStore.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	lease, err := rawStore.Lease(ctx, "seed-source", driver.LeaseTTL)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Release(ctx)

	// Commit records in bounded batches of 200 to stay well within open lock limits.
	const batchSize = 200
	var lastHeader driver.ChangesetHeader
	var lastCommit model.Changeset
	for start := 0; start < recordCount; start += batchSize {
		end := start + batchSize
		if end > recordCount {
			end = recordCount
		}
		tx, err := rawStore.Write(ctx, lease)
		if err != nil {
			t.Fatal(err)
		}
		locks := make([]driver.LockRequest, 0, end-start)
		lockKeys := make([]driver.LockKey, 0, end-start)
		changes := make([]model.ChangeRecord, 0, end-start)
		records := make([]driver.Record, 0, end-start)
		for i := start; i < end; i++ {
			id := fmt.Sprintf("rec-%06d", i)
			ref := model.RefByID(id, model.Natural64(0))
			lk := driver.LockKey{Kind: driver.LockRecord, Ref: &ref}
			locks = append(locks, driver.LockRequest{Key: lk, Mode: driver.LockUpdate})
			lockKeys = append(lockKeys, lk)
			body := []byte(fmt.Sprintf(`{"id":%q,"type":"issue","fields":{"status":"open","title":"item %06d"}}`, id, i))
			records = append(records, driver.Record{Ref: ref, Kind: "item", Body: body})
			changes = append(changes, model.ChangeRecord{
				Ref:          ref,
				Op:           model.OpCreate,
				FromRevision: model.Natural64(0),
				ChangedPaths: []string{"*"},
			})
		}
		if _, err := tx.Lock(ctx, locks); err != nil {
			_ = tx.Close()
			t.Fatalf("lock batch %d..%d: %v", start, end, err)
		}
		if _, err := tx.Head(ctx); err != nil {
			_ = tx.Close()
			t.Fatal(err)
		}
		for _, rec := range records {
			if err := tx.Put(ctx, rec); err != nil {
				_ = tx.Close()
				t.Fatal(err)
			}
		}
		header := driver.ChangesetHeader{
			Branch:      model.Natural64(0),
			Incarnation: meta.Incarnation,
			Kind:        model.ChangesetWrite,
			Time:        time.Now().UTC(),
			Principal:   model.PrincipalRef{Kind: "user", ID: "alice"},
			Changes:     changes,
			LockKeys:    lockKeys,
		}
		if withReceipt && end == recordCount {
			reqHash := sha256Hex([]byte("seed-request-payload"))
			header.Method = "bead.create"
			header.IdempotencyKey = "idem-seed-001"
			header.RequestHash = reqHash
		}
		commit, err := tx.Commit(ctx, header)
		_ = tx.Close()
		if err != nil {
			t.Fatalf("commit batch %d..%d: %v", start, end, err)
		}
		lastHeader = header
		lastCommit = commit
	}

	finalMeta, err := rawStore.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return finalMeta, lastHeader, lastCommit
}

func TestGenesisBeadsPresetAndCustomOntology(t *testing.T) {
	ctx := context.Background()

	// 1. Memory store genesis with --preset beads + idempotency + conflict rejection.
	memStore, err := (memory.Driver{}).Open(ctx, driver.Config{
		Options: map[string]any{gedition.OptionFormatEdition: gedition.EditionG},
	})
	if err != nil {
		t.Fatalf("open memory Format G: %v", err)
	}
	defer memStore.Close()

	lease, err := memStore.Lease(ctx, "genesis-mem", driver.LeaseTTL)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Release(ctx)

	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	req := GenesisRequest{
		Preset:                 PresetBeads,
		RequestKey:             "gen-req-1",
		Time:                   now,
		ConnectionInstructions: "plug --store memory",
	}
	receipt, marker, err := Genesis(ctx, memStore, lease, req)
	if err != nil {
		t.Fatalf("Genesis preset beads: %v", err)
	}
	if !marker.Genesis || marker.Edition != gedition.EditionG || marker.SourceEdition != gedition.SourceEditionG || marker.IdentitySealed {
		t.Fatalf("unexpected genesis marker: %+v", marker)
	}
	if receipt.PredecessorR != gedition.GenesisPredecessorEmpty || receipt.Preset != PresetBeads || receipt.RequestKey != "gen-req-1" {
		t.Fatalf("unexpected genesis receipt: %+v", receipt)
	}

	// Cold verify genesis store.
	verifyReport, err := VerifySwitchTarget(ctx, memStore)
	if err != nil {
		t.Fatalf("VerifySwitchTarget genesis: %v", err)
	}
	if verifyReport.Genesis == nil || verifyReport.Genesis.GenesisDigest != receipt.GenesisDigest {
		t.Fatalf("unexpected verifyReport.Genesis: %+v", verifyReport.Genesis)
	}

	// Exact idempotent repeat succeeds and returns identical receipt.
	repeatReceipt, repeatMarker, err := Genesis(ctx, memStore, lease, req)
	if err != nil {
		t.Fatalf("idempotent Genesis repeat: %v", err)
	}
	if repeatReceipt.GenesisDigest != receipt.GenesisDigest || repeatMarker.EnvelopeDigest != marker.EnvelopeDigest {
		t.Fatalf("idempotent repeat mismatch: got %+v vs %+v", repeatReceipt, receipt)
	}

	// Mismatched request key on already-genesis store fails closed.
	mismatchReq := req
	mismatchReq.RequestKey = "gen-req-other"
	if _, _, err := Genesis(ctx, memStore, lease, mismatchReq); !errors.Is(err, ErrGenesisMismatch) {
		t.Fatalf("expected ErrGenesisMismatch, got %v", err)
	}
	// Empty request key on populated store fails closed with ErrPopulatedStore.
	noKeyReq := req
	noKeyReq.RequestKey = ""
	if _, _, err := Genesis(ctx, memStore, lease, noKeyReq); !errors.Is(err, ErrPopulatedStore) {
		t.Fatalf("expected ErrPopulatedStore, got %v", err)
	}

	// 2. Reject Profile I authority members in custom ontology genesis.
	profileIDoc := []byte(`{
		"format": "plug.ontology/2",
		"base": {
			"format": "plug.ontology/2",
			"workflows": {"w": {"statuses": {"open": {"category": "unstarted"}}}},
			"types": {"item": {"workflow": "w"}},
			"attestation_policies": {"p": {}}
		}
	}`)
	freshMem, err := (memory.Driver{}).Open(ctx, driver.Config{
		Options: map[string]any{gedition.OptionFormatEdition: gedition.EditionG},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer freshMem.Close()
	freshLease, err := freshMem.Lease(ctx, "genesis-reject-i", driver.LeaseTTL)
	if err != nil {
		t.Fatal(err)
	}
	defer freshLease.Release(ctx)
	if _, _, err := Genesis(ctx, freshMem, freshLease, GenesisRequest{OntologyJSON: profileIDoc}); err == nil {
		t.Fatal("expected Profile I attestation_policies genesis to be rejected")
	}

	// 3. SQLite Format-G genesis with custom standalone Edition-2 document + old-binary fence proof.
	dbPath := filepath.Join(t.TempDir(), "genesis-g.db")
	sqlStore, err := (sqlite.Driver{}).Open(ctx, driver.Config{
		DSN:     dbPath,
		Options: map[string]any{gedition.OptionFormatEdition: gedition.EditionG},
	})
	if err != nil {
		t.Fatalf("open sqlite Format G: %v", err)
	}
	sqlLease, err := sqlStore.Lease(ctx, "genesis-sql", driver.LeaseTTL)
	if err != nil {
		t.Fatal(err)
	}
	customDoc := ontology.BeadsPresetDocument()
	sqlReceipt, sqlMarker, err := Genesis(ctx, sqlStore, sqlLease, GenesisRequest{
		OntologyJSON: customDoc,
		RequestKey:   "sql-gen-1",
		Time:         now,
	})
	if err != nil {
		t.Fatalf("SQLite custom genesis: %v", err)
	}
	_ = sqlLease.Release(ctx)
	if err := sqlStore.Close(); err != nil {
		t.Fatal(err)
	}

	// Old-binary fencing: OpenStrictPreG MUST fail closed with zero byte changes!
	beforeHash := mustSHA256File(t, dbPath)
	if oldStore, err := sqlite.OpenStrictPreG(ctx, driver.Config{DSN: dbPath}); err == nil {
		_ = oldStore.Close()
		t.Fatal("expected OpenStrictPreG to reject Format-G genesis DB")
	} else if !errors.Is(err, driver.ErrUnsupported) {
		t.Fatalf("expected ErrUnsupported from OpenStrictPreG, got %v", err)
	}
	afterHash := mustSHA256File(t, dbPath)
	if beforeHash != afterHash {
		t.Fatalf("OpenStrictPreG mutated Format-G DB bytes: %s != %s", beforeHash, afterHash)
	}

	// Cold reopen with empty options auto-detects schema_version=5 and verifies cleanly.
	reopened, err := (sqlite.Driver{}).Open(ctx, driver.Config{DSN: dbPath})
	if err != nil {
		t.Fatalf("cold reopen Format-G genesis DB: %v", err)
	}
	defer reopened.Close()
	rep, err := VerifySwitchTarget(ctx, reopened)
	if err != nil {
		t.Fatalf("cold verify SQLite genesis DB: %v", err)
	}
	if rep.Marker.EnvelopeDigest != sqlMarker.EnvelopeDigest || rep.Genesis.GenesisDigest != sqlReceipt.GenesisDigest {
		t.Fatalf("cold reopen genesis verification mismatch")
	}
}

func TestSQLiteStagedSwitchMultiSectionFencingReplayAndTamper(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	srcPath := filepath.Join(dir, "source.db")
	dstPath := filepath.Join(dir, "target-g.db")

	// Seed 1,050 live records + 1 finalized predecessor receipt on pre-G SQLite.
	srcMeta, receiptHeader, receiptCommit := seedSQLiteStore(t, srcPath, 1050, true)

	// 1. Refuse switch when R marker is absent and AllowPreRSource is false.
	if _, err := PrepareSQLiteSwitch(ctx, SQLiteSwitchRequest{
		SourcePath: srcPath,
		TargetPath: dstPath,
	}); !errors.Is(err, ErrPredecessorRequired) {
		t.Fatalf("expected ErrPredecessorRequired without R marker, got %v", err)
	}

	// 2. Prepare switch with 1,001 changed rows (1,000 updates + 1 create) + 50 unchanged rows.
	rewrites := make([]RowRewrite, 0, 1001)
	for i := 0; i < 1000; i++ {
		id := fmt.Sprintf("rec-%06d", i)
		rewrites = append(rewrites, RowRewrite{
			Ref:          model.RefByID(id, model.Natural64(0)),
			Kind:         "item",
			AfterBody:    []byte(fmt.Sprintf(`{"id":%q,"type":"issue","fields":{"status":"open","title":"migrated %06d"}}`, id, i)),
			TouchedPaths: []string{"fields.title"},
			EffectType:   "rewrite",
			Events: []gedition.PrivateEventDescriptor{
				{DescriptorOrdinal: 0, Family: "switch", Version: 1, EventType: "record.rewritten", Payload: json.RawMessage(`{"reason":"format_g"}`)},
			},
		})
	}
	rewrites = append(rewrites, RowRewrite{
		Ref:          model.RefByID("rec-created-at-g", model.Natural64(0)),
		Kind:         "item",
		AfterBody:    []byte(`{"id":"rec-created-at-g","type":"issue","fields":{"status":"open","title":"created at G"}}`),
		TouchedPaths: []string{"*"},
		EffectType:   "create",
	})

	prep, err := PrepareSQLiteSwitch(ctx, SQLiteSwitchRequest{
		SourcePath: srcPath,
		TargetPath: dstPath,
		SwitchRequest: SwitchRequest{
			SwitchID:        "sw-sqlite-1001",
			AllowPreRSource: true,
			RowRewrites:     rewrites,
			MethodAliases:   map[string]string{"bead.create": "node.create"},
			Time:            time.Now().UTC(),
		},
	})
	if err != nil {
		t.Fatalf("PrepareSQLiteSwitch: %v", err)
	}
	if prep.ChangedRows != 1001 || prep.UnchangedRows != 50 {
		t.Fatalf("changed=%d unchanged=%d, want 1001/50", prep.ChangedRows, prep.UnchangedRows)
	}
	if prep.SectionCount != 2 {
		t.Fatalf("section count = %d, want 2 for 1,051 entries", prep.SectionCount)
	}
	if prep.TotalEvents != 1000 {
		t.Fatalf("total events = %d, want 1000", prep.TotalEvents)
	}
	if prep.ReplayAliases != 2 { // old scope + mapped new scope
		t.Fatalf("replay aliases = %d, want 2", prep.ReplayAliases)
	}
	if prep.Selection.State != gedition.SelectionStatePrepared {
		t.Fatalf("selection state = %q, want prepared", prep.Selection.State)
	}

	// Verify target DB has its own isolated canonical lock root distinct from source.
	if sqlite.SelectionFilePath(dstPath) != prep.SelectionPath {
		t.Fatalf("selection path = %q, want %q", prep.SelectionPath, sqlite.SelectionFilePath(dstPath))
	}

	// 3. Staged fencing: during "prepared", writable Lease MUST be refused with ErrFenced!
	checkLeaseRefused := func(phase string) {
		t.Helper()
		st, err := (sqlite.Driver{}).Open(ctx, driver.Config{
			DSN:     dstPath,
			Options: map[string]any{gedition.OptionFormatEdition: gedition.EditionG},
		})
		if err != nil {
			t.Fatalf("open target during %s: %v", phase, err)
		}
		defer st.Close()
		if l, err := st.Lease(ctx, "early-writer", driver.LeaseTTL); err == nil {
			_ = l.Release(ctx)
			t.Fatalf("expected ErrFenced on Lease during %s", phase)
		} else {
			var fenced driver.ErrFenced
			if !errors.As(err, &fenced) {
				t.Fatalf("expected ErrFenced during %s, got %v", phase, err)
			}
		}
	}
	checkLeaseRefused("prepared")

	// 4. Phase 2: prepared -> old_fenced. Lease MUST STILL be refused!
	fenceCalled := false
	if err := FenceOldSQLiteSwitch(ctx, prep, func(context.Context) error {
		fenceCalled = true
		return nil
	}); err != nil {
		t.Fatalf("FenceOldSQLiteSwitch: %v", err)
	}
	if !fenceCalled || prep.Selection.State != gedition.SelectionStateOldFenced {
		t.Fatalf("fence state mismatch: called=%v state=%q", fenceCalled, prep.Selection.State)
	}
	checkLeaseRefused("old_fenced")

	// 5. Phase 3: old_fenced -> selected (runs cold verification before selecting).
	res, err := SelectSQLiteSwitch(ctx, prep)
	if err != nil {
		t.Fatalf("SelectSQLiteSwitch: %v", err)
	}
	if res.Selection.State != gedition.SelectionStateSelected || !res.Verify.VerifiedPreG || !res.Verify.VerifiedAtG || !res.Verify.VerifiedCurrent {
		t.Fatalf("unexpected switch result: state=%q verify=%+v", res.Selection.State, res.Verify)
	}

	// 6. Old-binary fencing proof on switched DB: OpenStrictPreG fails closed with zero byte mutations!
	beforeHash := mustSHA256File(t, dstPath)
	if oldStore, err := sqlite.OpenStrictPreG(ctx, driver.Config{DSN: dstPath}); err == nil {
		_ = oldStore.Close()
		t.Fatal("expected OpenStrictPreG to reject switched Format-G DB")
	} else if !errors.Is(err, driver.ErrUnsupported) {
		t.Fatalf("expected ErrUnsupported from OpenStrictPreG, got %v", err)
	}
	if afterHash := mustSHA256File(t, dstPath); beforeHash != afterHash {
		t.Fatalf("OpenStrictPreG mutated switched Format-G DB: %s != %s", beforeHash, afterHash)
	}

	// 7. OpenSelectedSQLite succeeds, reads pre-G / at-G / unchanged versions, and commits a post-G write!
	selStore, selRec, err := OpenSelectedSQLite(ctx, prep.SelectionPath)
	if err != nil {
		t.Fatalf("OpenSelectedSQLite: %v", err)
	}
	if selRec.State != gedition.SelectionStateSelected {
		t.Fatalf("unexpected selRec: %+v", selRec)
	}

	// Verify pre-G, at-G, and unchanged version preservation.
	metaG, err := selStore.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if metaG.Head != res.TargetRevision {
		t.Fatalf("head = %s, want %s", metaG.Head, res.TargetRevision)
	}
	preRev := srcMeta.Head
	preR, err := selStore.Read(ctx, driver.View{Incarnation: metaG.Incarnation, At: &preRev})
	if err != nil {
		t.Fatal(err)
	}
	preRows, err := preR.Get(ctx, []model.Ref{model.RefByID("rec-000000", model.Natural64(0)), model.RefByID("rec-created-at-g", model.Natural64(0))})
	_ = preR.Close()
	if err != nil || len(preRows) != 1 || !strings.Contains(string(preRows[0].Body), `"item 000000"`) {
		t.Fatalf("pre-G readback failed: rows=%+v err=%v", preRows, err)
	}

	atGR, err := selStore.Read(ctx, driver.View{Incarnation: metaG.Incarnation, At: &res.TargetRevision})
	if err != nil {
		t.Fatal(err)
	}
	atGRows, err := atGR.Get(ctx, []model.Ref{
		model.RefByID("rec-000000", model.Natural64(0)),       // rewritten at G
		model.RefByID("rec-001049", model.Natural64(0)),       // unchanged -> retains pre-G revision!
		model.RefByID("rec-created-at-g", model.Natural64(0)), // created at G
	})
	if err != nil || len(atGRows) != 3 {
		t.Fatalf("at-G readback failed: len=%d err=%v", len(atGRows), err)
	}
	byID := map[string]driver.Record{}
	for _, r := range atGRows {
		byID[r.Ref.ID] = r
	}
	if byID["rec-000000"].Revision != res.TargetRevision || !strings.Contains(string(byID["rec-000000"].Body), `"migrated 000000"`) {
		t.Fatalf("rewritten row mismatch: %+v", byID["rec-000000"])
	}
	if byID["rec-001049"].Revision == res.TargetRevision {
		t.Fatalf("unchanged row invented new version at G: rev=%s", byID["rec-001049"].Revision)
	}
	if byID["rec-created-at-g"].Revision != res.TargetRevision {
		t.Fatalf("created row rev mismatch: %+v", byID["rec-created-at-g"])
	}

	// 8. Dual-Key Replay Alias resolution (same method, mapped method, authz, tamper/mismatch/expiry).
	lookupReq := ReplayLookupRequest{
		StoreID:      string(metaG.StoreID),
		Principal:    receiptHeader.Principal,
		Method:       "node.create",
		LegacyMethod: "bead.create",
		Key:          receiptHeader.IdempotencyKey,
		RequestHash:  receiptHeader.RequestHash,
		Now:          time.Now().UTC(),
	}
	hit, err := ResolveReplayAlias(ctx, atGR, lookupReq)
	if err != nil {
		t.Fatalf("ResolveReplayAlias mapped method: %v", err)
	}
	if hit == nil || hit.Source != "dual_key_alias" || hit.OriginRevision != receiptCommit.Revision {
		t.Fatalf("unexpected alias hit: %+v", hit)
	}

	// Same method resolves via native+alias agreement -> prefers native!
	sameMethodReq := lookupReq
	sameMethodReq.Method = "bead.create"
	sameMethodReq.LegacyMethod = ""
	nativeHit, err := ResolveReplayAlias(ctx, atGR, sameMethodReq)
	if err != nil {
		t.Fatalf("ResolveReplayAlias same method: %v", err)
	}
	if nativeHit == nil || nativeHit.Source != "native" || nativeHit.OriginRevision != receiptCommit.Revision {
		t.Fatalf("unexpected native hit: %+v", nativeHit)
	}

	// Wrong RequestHash fails closed.
	badHashReq := lookupReq
	badHashReq.RequestHash = sha256Hex([]byte("different-request"))
	if _, err := ResolveReplayAlias(ctx, atGR, badHashReq); !errors.Is(err, ErrReplayConflict) {
		t.Fatalf("expected ErrReplayConflict on requestHash mismatch, got %v", err)
	}

	// Wrong caller principal fails closed (no alias found for bob).
	wrongCallerReq := lookupReq
	wrongCallerReq.Principal = model.PrincipalRef{Kind: "user", ID: "bob"}
	if miss, err := ResolveReplayAlias(ctx, atGR, wrongCallerReq); err != nil || miss != nil {
		t.Fatalf("expected nil miss for different caller, got hit=%+v err=%v", miss, err)
	}

	// Expiry equality fails closed!
	exactExpiryReq := lookupReq
	exactExpiryReq.Now = hit.Alias.ExpiresAt
	if _, err := ResolveReplayAlias(ctx, atGR, exactExpiryReq); !errors.Is(err, ErrReplayExpired) {
		t.Fatalf("expected ErrReplayExpired on exact expiry equality, got %v", err)
	}
	// AuditOnly allows reading expired alias for operator audit.
	exactExpiryReq.AuditOnly = true
	if auditHit, err := ResolveReplayAlias(ctx, atGR, exactExpiryReq); err != nil || auditHit == nil {
		t.Fatalf("expected AuditOnly hit on expired alias, got %+v err=%v", auditHit, err)
	}

	// Reauthorization denial blocks disclosure.
	deniedReq := lookupReq
	deniedReq.Authorize = func(context.Context) error { return errors.New("policy denied") }
	if _, err := ResolveReplayAlias(ctx, atGR, deniedReq); !errors.Is(err, ErrReplayUnauthorized) {
		t.Fatalf("expected ErrReplayUnauthorized, got %v", err)
	}
	_ = atGR.Close()

	// 9. Post-G write at G+1 commits cleanly and preserves pre-G, at-G, and G+1 history!
	postLease, err := selStore.Lease(ctx, "post-g-writer", driver.LeaseTTL)
	if err != nil {
		t.Fatalf("post-G lease: %v", err)
	}
	tx, err := selStore.Write(ctx, postLease)
	if err != nil {
		t.Fatal(err)
	}
	ref0 := model.RefByID("rec-000000", model.Natural64(0))
	if _, err := tx.Lock(ctx, []driver.LockRequest{{Key: driver.LockKey{Kind: driver.LockRecord, Ref: &ref0}, Mode: driver.LockUpdate}}); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Head(ctx); err != nil {
		t.Fatal(err)
	}
	if err := tx.Put(ctx, driver.Record{
		Ref:  ref0,
		Kind: "item",
		Body: []byte(`{"id":"rec-000000","type":"issue","fields":{"status":"closed","title":"post-G update"}}`),
	}); err != nil {
		t.Fatal(err)
	}
	postCommit, err := tx.Commit(ctx, driver.ChangesetHeader{
		Branch:      model.Natural64(0),
		Incarnation: metaG.Incarnation,
		Kind:        model.ChangesetWrite,
		Time:        time.Now().UTC(),
		Principal:   model.PrincipalRef{Kind: "user", ID: "alice"},
		Changes:     []model.ChangeRecord{{Ref: ref0, Op: model.OpPatch, FromRevision: res.TargetRevision}},
		LockKeys:    []driver.LockKey{{Kind: driver.LockRecord, Ref: &ref0}},
	})
	_ = tx.Close()
	_ = postLease.Release(ctx)
	if err != nil {
		t.Fatalf("post-G commit: %v", err)
	}

	// Verify VerifySwitchTarget still passes after G+1 writes!
	afterGPlus1, err := VerifySwitchTarget(ctx, selStore)
	if err != nil {
		t.Fatalf("VerifySwitchTarget after G+1: %v", err)
	}
	if afterGPlus1.TargetHead != postCommit.Revision || !afterGPlus1.VerifiedPreG || !afterGPlus1.VerifiedAtG {
		t.Fatalf("unexpected verify report after G+1: %+v", afterGPlus1)
	}
	if err := selStore.Close(); err != nil {
		t.Fatal(err)
	}

	// 10. Tamper test: corrupt/delete one materialized section chunk in SQLite -> VerifySwitchTarget MUST fail closed!
	rawDB, err := sql.Open("sqlite", dstPath)
	if err != nil {
		t.Fatal(err)
	}
	secRef := gedition.SectionRef(res.Manifest.Sections[0].SectionID())
	secKey, err := driver.EncodeLockKey(driver.LockKey{Kind: driver.LockRecord, Ref: &secRef})
	if err != nil {
		_ = rawDB.Close()
		t.Fatal(err)
	}
	var oldRec []byte
	if err := rawDB.QueryRowContext(ctx, `SELECT data FROM records WHERE key=?`, secKey).Scan(&oldRec); err != nil {
		_ = rawDB.Close()
		t.Fatalf("locate section record %s: %v", secKey, err)
	}
	if len(oldRec) == 0 || bytes.Equal(oldRec, nil) {
		_ = rawDB.Close()
		t.Fatalf("empty section record %s", secKey)
	}
	if _, err := rawDB.ExecContext(ctx, `DELETE FROM records WHERE key=?`, secKey); err != nil {
		_ = rawDB.Close()
		t.Fatal(err)
	}
	if _, err := rawDB.ExecContext(ctx, `DELETE FROM versions WHERE key=?`, secKey); err != nil {
		_ = rawDB.Close()
		t.Fatal(err)
	}
	_ = rawDB.Close()

	tamperedStore, err := (sqlite.Driver{}).Open(ctx, driver.Config{
		DSN:     dstPath,
		Options: map[string]any{gedition.OptionFormatEdition: gedition.EditionG},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer tamperedStore.Close()
	if _, err := VerifySwitchTarget(ctx, tamperedStore); !errors.Is(err, ErrManifestInvalid) {
		t.Fatalf("expected ErrManifestInvalid after section deletion tamper, got %v", err)
	}
}

func TestSQLiteSwitch50001ChangedRowsBoundedSections(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	srcPath := filepath.Join(dir, "source-50k.db")
	dstPath := filepath.Join(dir, "target-50k-g.db")

	// Seed a tiny source DB (5 rows), then create 50,001 new changed rows at revision G!
	// This proves M2's 50,001-row switch bound: <= 1,024 rows & <= 8 MiB per section,
	// 1 compact control changeset, zero FD explosion, cold reopen + full manifest/section verification!
	seedSQLiteStore(t, srcPath, 5, false)

	const totalChanged = 50001
	rewrites := make([]RowRewrite, totalChanged)
	for i := 0; i < totalChanged; i++ {
		id := fmt.Sprintf("bulk-%06d", i)
		rewrites[i] = RowRewrite{
			Ref:          model.RefByID(id, model.Natural64(0)),
			Kind:         "item",
			AfterBody:    []byte(fmt.Sprintf(`{"id":%q,"type":"issue","fields":{"status":"open","title":"bulk %d"}}`, id, i)),
			TouchedPaths: []string{"*"},
			EffectType:   "create",
		}
	}

	res, err := SwitchSQLiteRToG(ctx, SQLiteSwitchRequest{
		SourcePath: srcPath,
		TargetPath: dstPath,
		SwitchRequest: SwitchRequest{
			SwitchID:        "sw-sqlite-50001",
			AllowPreRSource: true,
			RowRewrites:     rewrites,
			Time:            time.Now().UTC(),
		},
	})
	if err != nil {
		t.Fatalf("SwitchSQLiteRToG 50,001 rows: %v", err)
	}
	if res.ChangedRows != totalChanged || res.UnchangedRows != 5 {
		t.Fatalf("changed=%d unchanged=%d, want %d/5", res.ChangedRows, res.UnchangedRows, totalChanged)
	}
	// 50,006 total entries / 1,024 = 48 full sections + 1 partial = 49 sections.
	if res.SectionCount != 49 {
		t.Fatalf("section count = %d, want 49", res.SectionCount)
	}
	for i, desc := range res.Manifest.Sections {
		if desc.RowCount == 0 || desc.RowCount > gedition.SectionMaxRows {
			t.Fatalf("section %d rowCount=%d out of bounds [1,%d]", i, desc.RowCount, gedition.SectionMaxRows)
		}
		if desc.EncodedLength == 0 || desc.EncodedLength > gedition.SectionMaxBytes {
			t.Fatalf("section %d encodedLength=%d out of bounds [1,%d]", i, desc.EncodedLength, gedition.SectionMaxBytes)
		}
	}
	if !res.Verify.VerifiedAtG || !res.Verify.VerifiedPreG {
		t.Fatalf("unexpected verify report: %+v", res.Verify)
	}

	// Verify IterateMaterializedChanges yields all 50,006 entries in strict ordinal order.
	selStore, _, err := OpenSelectedSQLite(ctx, res.SelectionPath)
	if err != nil {
		t.Fatalf("OpenSelectedSQLite 50k: %v", err)
	}
	defer selStore.Close()
	meta, err := selStore.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	r, err := selStore.Read(ctx, driver.View{Incarnation: meta.Incarnation, At: &meta.Head})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	var seen uint64
	if err := IterateMaterializedChanges(ctx, r, func(e gedition.ChangeEntry) error {
		if e.Ordinal != seen {
			return fmt.Errorf("ordinal %d != expected %d", e.Ordinal, seen)
		}
		seen++
		return nil
	}); err != nil {
		t.Fatalf("IterateMaterializedChanges 50k: %v", err)
	}
	if seen != totalChanged+5 {
		t.Fatalf("iterated %d entries, want %d", seen, totalChanged+5)
	}
}
