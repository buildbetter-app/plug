package gswitch

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"path/filepath"
	"sort"

	"github.com/buildbetter-app/plugs/internal/core/gedition"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/ontology/edition2"
	"github.com/buildbetter-app/plugs/internal/core/scopemigration"
	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/buildbetter-app/plugs/internal/storage/postgres"
	"github.com/buildbetter-app/plugs/internal/storage/sqlite"
)

type sourceInspection struct {
	meta                    driver.Meta
	sourceEdition           string
	predecessorMarkerDigest string
	sourceSnapshotDigest    string
	envelopeJSON            []byte
	envelopeDigest          string
	compilationDigest       string
	allocatorRootDigest     string
	checkpointRootDigest    string
	liveRecords             map[string]driver.Record // keyed by refArm + ":" + key
}

type switchMaterialization struct {
	switchID      string
	gRevision     model.Revision
	marker        gedition.Marker
	manifest      gedition.SwitchManifest
	chunks        [][]byte
	aliases       map[string]gedition.DualKeyReplayAlias
	sqliteRows    []sqlite.FormatGSwitchRecord
	pgRows        []postgres.FormatGSwitchRecord
	controlCS     model.Changeset
	changedRows   int
	unchangedRows int
}

func randomSwitchID() string {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	return "gswitch-" + hex.EncodeToString(b[:])
}

func inspectSourceStore(ctx context.Context, store driver.Store, req SwitchRequest) (*sourceInspection, error) {
	meta, err := store.Meta(ctx)
	if err != nil {
		return nil, fmt.Errorf("gswitch inspect source meta: %w", err)
	}
	r, err := store.Read(ctx, driver.View{Incarnation: meta.Incarnation, At: &meta.Head})
	if err != nil {
		return nil, fmt.Errorf("gswitch inspect source read: %w", err)
	}
	defer r.Close()

	// Refuse switching a store that already carries a Format-G marker.
	if _, alreadyG, err := gedition.ReadMarker(ctx, r); err != nil {
		return nil, fmt.Errorf("gswitch inspect existing G marker: %w", err)
	} else if alreadyG {
		return nil, fmt.Errorf("gswitch: source store is already Format G")
	}

	// Read source ontology snapshot (protected ontology record or default Beads).
	snap, hasOntologyRecord, err := loadSourceOntologySnapshot(ctx, r)
	if err != nil {
		return nil, fmt.Errorf("gswitch inspect source ontology: %w", err)
	}
	sourceSnapshotDigest := snap.Digest()

	// Verify predecessor R marker OR explicitly admitted pre-R predecessor proof.
	epoch, err := scopemigration.IdentityEpoch(ctx, store, r)
	if err != nil {
		return nil, fmt.Errorf("gswitch inspect R predecessor: %w", err)
	}
	sourceEdition := req.SourceEdition
	var predDigest string
	if epoch != nil {
		rows, err := r.Get(ctx, []model.Ref{model.RefByID(scopemigration.MarkerID, model.Natural64(0))})
		if err != nil || len(rows) != 1 {
			return nil, fmt.Errorf("gswitch inspect R marker bytes: %v", err)
		}
		predDigest = sha256Hex(rows[0].Body)
		if sourceEdition == "" {
			if hasOntologyRecord {
				sourceEdition = gedition.SourceEditionP
			} else {
				sourceEdition = gedition.SourceEditionN
			}
		}
	} else {
		if !req.AllowPreRSource {
			return nil, fmt.Errorf("%w: source store has no R migration marker (set AllowPreRSource with explicit predecessor proof for anonymous pre-R switch)", ErrPredecessorRequired)
		}
		if req.ExplicitPredecessorProof != "" {
			if !isLowerHex64(req.ExplicitPredecessorProof) {
				return nil, fmt.Errorf("%w: explicit predecessor proof must be 64-char lowercase hex", ErrPredecessorRequired)
			}
			predDigest = req.ExplicitPredecessorProof
		} else {
			proofRaw, err := json.Marshal(struct {
				PreR           bool           `json:"preR"`
				StoreID        driver.StoreID `json:"storeId"`
				Incarnation    string         `json:"incarnation"`
				Head           model.Revision `json:"head"`
				HistoryFloor   model.Revision `json:"historyFloor"`
				SnapshotDigest string         `json:"snapshotDigest"`
			}{
				PreR:           true,
				StoreID:        meta.StoreID,
				Incarnation:    meta.Incarnation,
				Head:           meta.Head,
				HistoryFloor:   meta.HistoryFloor,
				SnapshotDigest: sourceSnapshotDigest,
			})
			if err != nil {
				return nil, err
			}
			predDigest = sha256Hex(proofRaw)
		}
		if sourceEdition == "" {
			if hasOntologyRecord {
				sourceEdition = gedition.SourceEditionU1
			} else {
				sourceEdition = gedition.SourceEditionU0
			}
		}
	}

	// Lower edition-1 snapshot to Edition-2 Format-G envelope.
	env, err := ontology.LowerSnapshotToEdition2(snap, ontology.Edition1Provenance{
		SourceEdition:        sourceEdition,
		SourceSnapshotDigest: sourceSnapshotDigest,
		LegacyGateIndicators: req.LegacyGateIndicatorsEnabled,
	})
	if err != nil {
		return nil, fmt.Errorf("gswitch lower ontology to edition 2: %w", err)
	}
	if _, problems := ontology.CompileEdition2G(env); len(problems) != 0 {
		return nil, fmt.Errorf("gswitch validate lowered Format-G envelope: %s: %s", problems[0].Path, problems[0].Message)
	}
	envRaw, err := edition2.MarshalSealedEnvelope(env)
	if err != nil {
		return nil, fmt.Errorf("gswitch marshal lowered envelope: %w", err)
	}
	var compactEnv bytes.Buffer
	if err := json.Compact(&compactEnv, envRaw); err != nil {
		return nil, err
	}

	// Capture allocator root digest if supported.
	var allocDigest string
	if ar, ok := r.(driver.AllocatorSnapshotReader); ok {
		if allocSnap, err := ar.AllocatorSnapshot(ctx); err == nil {
			if rawAlloc, err := driver.EncodeAllocatorSnapshot(allocSnap); err == nil {
				allocDigest = sha256Hex(rawAlloc)
			}
		}
	}

	// Capture checkpoint root digest if supported.
	var cpDigest string
	if cpStore, ok := store.(driver.CheckpointInventoryStore); ok {
		if inv, err := cpStore.ReadCheckpointInventory(ctx, driver.View{Incarnation: meta.Incarnation, At: &meta.Head}); err == nil {
			if keys, err := inv.CheckpointKeys(); err == nil && len(keys) > 0 {
				sort.Strings(keys)
				type cpEntry struct {
					Key        string `json:"key"`
					Generation uint64 `json:"generation"`
					SHA256     string `json:"sha256"`
				}
				entries := make([]cpEntry, 0, len(keys))
				for _, k := range keys {
					cp, err := inv.SourcePlaneCheckpoint(k)
					if err != nil {
						continue
					}
					entries = append(entries, cpEntry{Key: k, Generation: cp.Generation, SHA256: sha256Hex(cp.Payload)})
				}
				if rawCP, err := json.Marshal(entries); err == nil {
					cpDigest = sha256Hex(rawCP)
				}
			}
			_ = inv.Close()
		}
	}

	// Enumerate all live records in source store.
	liveRecords := map[string]driver.Record{}
	var cursor *driver.Cursor
	for {
		page, err := r.Query(ctx, driver.Query{Limit: 1000, Cursor: cursor})
		if err != nil {
			return nil, fmt.Errorf("gswitch enumerate source records: %w", err)
		}
		for _, rec := range page.Items {
			arm, k := refArmAndKey(rec.Ref)
			liveRecords[arm+":"+k] = rec
		}
		if page.NextCursor == nil {
			break
		}
		cursor = page.NextCursor
	}

	return &sourceInspection{
		meta:                    meta,
		sourceEdition:           sourceEdition,
		predecessorMarkerDigest: predDigest,
		sourceSnapshotDigest:    sourceSnapshotDigest,
		envelopeJSON:            compactEnv.Bytes(),
		envelopeDigest:          env.DeclarationDigest,
		compilationDigest:       env.CompilationDigest,
		allocatorRootDigest:     allocDigest,
		checkpointRootDigest:    cpDigest,
		liveRecords:             liveRecords,
	}, nil
}

func loadSourceOntologySnapshot(ctx context.Context, r driver.Reader) (ontology.Snapshot, bool, error) {
	ref := model.RefByID("ontology", model.Natural64(0))
	rows, err := r.Get(ctx, []model.Ref{ref})
	if err != nil {
		return ontology.Snapshot{}, false, err
	}
	if len(rows) == 0 {
		page, qErr := r.Query(ctx, driver.Query{Filter: map[string]any{"kind": "ontology"}, Limit: 2})
		if qErr != nil {
			return ontology.Snapshot{}, false, qErr
		}
		var candidates []driver.Record
		for _, item := range page.Items {
			if item.Ref.IsID() && item.Ref.Branch.IsZero() {
				candidates = append(candidates, item)
			}
		}
		if len(candidates) > 1 {
			return ontology.Snapshot{}, false, fmt.Errorf("multiple protected ontology sources without a selected source identity")
		}
		if len(candidates) == 1 {
			rows = candidates
		}
	}
	if len(rows) == 0 {
		snap, problems := ontology.Compile(ontology.DefaultDocument(), nil, nil)
		if len(problems) != 0 {
			return ontology.Snapshot{}, false, fmt.Errorf("default ontology compile: %s", problems[0].Message)
		}
		return snap, false, nil
	}
	doc, err := service.DecodeOntologySource(rows[0].Body)
	if err != nil {
		return ontology.Snapshot{}, true, err
	}
	snap, problems := doc.Candidate(rows[0].Revision)
	if len(problems) != 0 {
		snap, problems = doc.Compile(rows[0].Revision)
		if len(problems) != 0 {
			return ontology.Snapshot{}, true, fmt.Errorf("source ontology compile: %s: %s", problems[0].Path, problems[0].Message)
		}
	}
	return snap, true, nil
}

func refArmAndKey(ref model.Ref) (string, string) {
	if ref.IsID() {
		return "id", ref.ID
	}
	return "key", ref.Key
}

func buildSwitchMaterialization(
	src *sourceInspection,
	req SwitchRequest,
	retainedReplays []RetainedReplayInput,
) (*switchMaterialization, error) {
	headNum, err := src.meta.Head.Uint64()
	if err != nil || headNum == math.MaxUint64 {
		return nil, fmt.Errorf("gswitch: invalid source head %s", src.meta.Head)
	}
	gRev := model.Natural64(headNum + 1)
	switchID := req.SwitchID
	if switchID == "" {
		switchID = randomSwitchID()
	}
	srcGen := req.SourcePhysicalGen
	tgtGen := srcGen + 1

	// Build dual-key replay aliases from all retained predecessor receipts.
	aliases, err := BuildDualKeyReplayAliases(string(src.meta.StoreID), src.meta.Incarnation, retainedReplays, req.MethodAliases)
	if err != nil {
		return nil, err
	}

	// Track explicit row rewrites vs unchanged live rows.
	rewritesByKey := make(map[string]RowRewrite, len(req.RowRewrites))
	for _, rw := range req.RowRewrites {
		if err := rw.Ref.Validate(); err != nil {
			return nil, fmt.Errorf("gswitch rewrite invalid ref: %w", err)
		}
		if rw.Kind == "" {
			return nil, fmt.Errorf("gswitch rewrite requires kind for %+v", rw.Ref)
		}
		if !rw.Deleted && !json.Valid(rw.AfterBody) {
			return nil, fmt.Errorf("gswitch rewrite requires valid JSON afterBody for %+v", rw.Ref)
		}
		arm, k := refArmAndKey(rw.Ref)
		if _, dup := rewritesByKey[arm+":"+k]; dup {
			return nil, fmt.Errorf("gswitch duplicate rewrite for %s:%s", arm, k)
		}
		rewritesByKey[arm+":"+k] = rw
	}

	entries := make([]gedition.ChangeEntry, 0, len(src.liveRecords)+len(rewritesByKey))
	var sqliteRows []sqlite.FormatGSwitchRecord
	var pgRows []postgres.FormatGSwitchRecord
	var changedCount, unchangedCount int

	// 1. Emit entries for all existing live records (changed or unchanged).
	for lookup, rec := range src.liveRecords {
		arm, k := refArmAndKey(rec.Ref)
		branch := rec.Ref.Branch
		if branch == "" {
			branch = model.Natural64(0)
		}
		if rw, changed := rewritesByKey[lookup]; changed {
			delete(rewritesByKey, lookup)
			effect := rw.EffectType
			if effect == "" {
				if rw.Deleted {
					effect = "delete"
				} else {
					effect = "rewrite"
				}
			}
			entry := gedition.ChangeEntry{
				OriginStore:       string(src.meta.StoreID),
				OriginIncarnation: src.meta.Incarnation,
				OriginRevision:    gRev,
				RefArm:            arm,
				Kind:              rw.Kind,
				Key:               k,
				Branch:            branch,
				PrevVersionRev:    rec.Revision,
				FinalVersionRev:   gRev,
				Tombstone:         rw.Deleted,
				BeforeSHA256:      sha256Hex(rec.Body),
				TouchedPaths:      rw.TouchedPaths,
				EffectType:        effect,
				Events:            rw.Events,
			}
			if !rw.Deleted {
				entry.AfterSHA256 = sha256Hex(rw.AfterBody)
			}
			entries = append(entries, entry)
			dRec := driver.Record{Ref: rw.Ref, Kind: rw.Kind, Body: rw.AfterBody}
			sqliteRows = append(sqliteRows, sqlite.FormatGSwitchRecord{Record: dRec, Deleted: rw.Deleted})
			pgRows = append(pgRows, postgres.FormatGSwitchRecord{Record: dRec, Deleted: rw.Deleted})
			changedCount++
		} else {
			// Unchanged record: carry existing version address without inventing a version or emitting an event (M2).
			digest := sha256Hex(rec.Body)
			entries = append(entries, gedition.ChangeEntry{
				OriginStore:       string(src.meta.StoreID),
				OriginIncarnation: src.meta.Incarnation,
				OriginRevision:    gRev,
				RefArm:            arm,
				Kind:              rec.Kind,
				Key:               k,
				Branch:            branch,
				PrevVersionRev:    rec.Revision,
				FinalVersionRev:   rec.Revision,
				BeforeSHA256:      digest,
				AfterSHA256:       digest,
				Unchanged:         true,
				EffectType:        "unchanged",
			})
			unchangedCount++
		}
	}

	// 2. Emit entries for newly created rows in RowRewrites (absent prior to G).
	for _, rw := range rewritesByKey {
		if rw.Deleted {
			return nil, fmt.Errorf("gswitch rewrite cannot tombstone absent record %+v", rw.Ref)
		}
		arm, k := refArmAndKey(rw.Ref)
		branch := rw.Ref.Branch
		if branch == "" {
			branch = model.Natural64(0)
		}
		effect := rw.EffectType
		if effect == "" {
			effect = "create"
		}
		entries = append(entries, gedition.ChangeEntry{
			OriginStore:       string(src.meta.StoreID),
			OriginIncarnation: src.meta.Incarnation,
			OriginRevision:    gRev,
			RefArm:            arm,
			Kind:              rw.Kind,
			Key:               k,
			Branch:            branch,
			FinalVersionRev:   gRev,
			AfterSHA256:       sha256Hex(rw.AfterBody),
			TouchedPaths:      rw.TouchedPaths,
			EffectType:        effect,
			Events:            rw.Events,
		})
		dRec := driver.Record{Ref: rw.Ref, Kind: rw.Kind, Body: rw.AfterBody}
		sqliteRows = append(sqliteRows, sqlite.FormatGSwitchRecord{Record: dRec})
		pgRows = append(pgRows, postgres.FormatGSwitchRecord{Record: dRec})
		changedCount++
	}

	manifest, chunks, err := BuildMaterializedSections(entries, SwitchManifestHeader{
		SwitchID:                switchID,
		OriginStoreID:           string(src.meta.StoreID),
		OriginIncarnation:       src.meta.Incarnation,
		OriginRevision:          gRev,
		SourcePhysicalGen:       srcGen,
		TargetPhysicalGen:       tgtGen,
		PredecessorMarkerDigest: src.predecessorMarkerDigest,
		EnvelopeDigest:          src.envelopeDigest,
		CompilationDigest:       src.compilationDigest,
		AllocatorRootDigest:     src.allocatorRootDigest,
		CheckpointRootDigest:    src.checkpointRootDigest,
	})
	if err != nil {
		return nil, err
	}

	marker := gedition.Marker{
		StoreID:                     string(src.meta.StoreID),
		Incarnation:                 src.meta.Incarnation,
		Edition:                     gedition.EditionG,
		SourceEdition:               src.sourceEdition,
		Genesis:                     false,
		PredecessorRMarkerDigest:    src.predecessorMarkerDigest,
		PredecessorHead:             src.meta.Head,
		EnvelopeDigest:              src.envelopeDigest,
		CompilationDigest:           src.compilationDigest,
		SourceSnapshotDigest:        src.sourceSnapshotDigest,
		EnvelopeJSON:                src.envelopeJSON,
		SourcePhysicalGen:           srcGen,
		TargetPhysicalGen:           tgtGen,
		LegacyGateIndicatorsEnabled: req.LegacyGateIndicatorsEnabled,
		IdentitySealed:              false,
	}
	if err := marker.ValidateGOnly(); err != nil {
		return nil, err
	}
	markerBytes, err := gedition.EncodeMarker(marker)
	if err != nil {
		return nil, err
	}
	manifestBytes, err := gedition.EncodeSwitchManifest(manifest)
	if err != nil {
		return nil, err
	}

	addControlRecord := func(ref model.Ref, body []byte) {
		r := driver.Record{Ref: ref, Kind: gedition.MarkerRecordKind, Body: body}
		sqliteRows = append(sqliteRows, sqlite.FormatGSwitchRecord{Record: r})
		pgRows = append(pgRows, postgres.FormatGSwitchRecord{Record: r})
	}
	addControlRecord(gedition.MarkerRef(), markerBytes)
	addControlRecord(gedition.ManifestRef(), manifestBytes)
	for i, desc := range manifest.Sections {
		addControlRecord(gedition.SectionRef(desc.SectionID()), chunks[i])
	}
	aliasIDs := make([]string, 0, len(aliases))
	for id := range aliases {
		aliasIDs = append(aliasIDs, id)
	}
	sort.Strings(aliasIDs)
	for _, id := range aliasIDs {
		raw, err := gedition.EncodeDualKeyReplayAlias(aliases[id])
		if err != nil {
			return nil, err
		}
		addControlRecord(gedition.ReplayAliasRef(id), raw)
	}

	// One compact control changeset at revision G (no oversized row/event arrays per M2).
	controlChanges := []model.ChangeRecord{
		{Ref: gedition.MarkerRef(), Op: model.OpCreate, FromRevision: model.Natural64(0), ChangedPaths: []string{"*"}},
		{Ref: gedition.ManifestRef(), Op: model.OpCreate, FromRevision: model.Natural64(0), ChangedPaths: []string{"*"}},
	}
	for _, desc := range manifest.Sections {
		controlChanges = append(controlChanges, model.ChangeRecord{
			Ref: gedition.SectionRef(desc.SectionID()), Op: model.OpCreate, FromRevision: model.Natural64(0), ChangedPaths: []string{"*"},
		})
	}
	for _, id := range aliasIDs {
		controlChanges = append(controlChanges, model.ChangeRecord{
			Ref: gedition.ReplayAliasRef(id), Op: model.OpCreate, FromRevision: model.Natural64(0), ChangedPaths: []string{"*"},
		})
	}
	controlCS := model.Changeset{
		Branch:      model.Natural64(0),
		Revision:    gRev,
		Incarnation: src.meta.Incarnation,
		Kind:        model.ChangesetMigration,
		Time:        defaultTime(req.Time),
		Principal:   defaultPrincipal(req.Principal),
		Chain:       []string{},
		Changes:     controlChanges,
	}

	return &switchMaterialization{
		switchID:      switchID,
		gRevision:     gRev,
		marker:        marker,
		manifest:      manifest,
		chunks:        chunks,
		aliases:       aliases,
		sqliteRows:    sqliteRows,
		pgRows:        pgRows,
		controlCS:     controlCS,
		changedRows:   changedCount,
		unchangedRows: unchangedCount,
	}, nil
}

// PrepareSQLiteSwitch executes phase 1 of a quiesced SQLite physical switch:
// inspects the source, copies all retained state into a brand-new private
// Format-G (schema_version=5) target DB with its own isolated lock root,
// materializes the Format-G marker, manifest, bounded sections, and dual-key
// replay aliases at revision G, and atomically writes SelectionStatePrepared.
// Writable leases on the target are REFUSED until selection reaches "selected".
func PrepareSQLiteSwitch(ctx context.Context, req SQLiteSwitchRequest) (*PreparedSwitch, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if req.SourcePath == "" || req.TargetPath == "" {
		return nil, fmt.Errorf("gswitch sqlite: sourcePath and targetPath are required")
	}

	srcStore, err := (sqlite.Driver{}).Open(ctx, driver.Config{DSN: req.SourcePath})
	if err != nil {
		return nil, fmt.Errorf("gswitch sqlite open source: %w", err)
	}
	inspection, err := inspectSourceStore(ctx, srcStore, req.SwitchRequest)
	closeErr := srcStore.Close()
	if err != nil {
		return nil, err
	}
	if closeErr != nil {
		return nil, closeErr
	}

	copyReport, err := sqlite.CopyPhysicalToFormatG(ctx, req.SourcePath, req.TargetPath)
	if err != nil {
		return nil, fmt.Errorf("gswitch sqlite physical copy: %w", err)
	}
	replays := make([]RetainedReplayInput, len(copyReport.Replays))
	for i, r := range copyReport.Replays {
		replays[i] = RetainedReplayInput{
			Scope:       r.Scope,
			Revision:    r.Revision,
			ExpiresAt:   r.ExpiresAt,
			RequestHash: r.RequestHash,
			Response:    r.Response,
			Pending:     r.Pending,
		}
	}
	mat, err := buildSwitchMaterialization(inspection, req.SwitchRequest, replays)
	if err != nil {
		return nil, err
	}

	dstRaw, err := (sqlite.Driver{}).Open(ctx, driver.Config{
		DSN:     copyReport.TargetPath,
		Options: map[string]any{gedition.OptionFormatEdition: gedition.EditionG},
	})
	if err != nil {
		return nil, fmt.Errorf("gswitch sqlite open target: %w", err)
	}
	dstStore := dstRaw.(*sqlite.Store)
	_, matErr := dstStore.MaterializeFormatGSwitch(ctx, inspection.meta.Head, mat.sqliteRows, mat.controlCS)
	dstCloseErr := dstStore.Close()
	if matErr != nil {
		return nil, fmt.Errorf("gswitch sqlite materialize G: %w", matErr)
	}
	if dstCloseErr != nil {
		return nil, dstCloseErr
	}

	manifestDigest, err := mat.manifest.Digest()
	if err != nil {
		return nil, err
	}
	selPath := req.SelectionPath
	if selPath == "" {
		selPath = sqlite.SelectionFilePath(copyReport.TargetPath)
	}
	selRec := gedition.SelectionRecord{
		SwitchID:       mat.switchID,
		State:          gedition.SelectionStatePrepared,
		OldTargetID:    copyReport.SourcePath,
		NewTargetID:    copyReport.TargetPath,
		OriginStoreID:  string(inspection.meta.StoreID),
		Head:           mat.gRevision,
		PolicyDigest:   mat.marker.CompilationDigest,
		ManifestDigest: manifestDigest,
		UpdatedAt:      defaultTime(req.Time),
	}
	if err := gedition.WriteSelectionFile(selPath, selRec); err != nil {
		return nil, fmt.Errorf("gswitch sqlite write prepared selection: %w", err)
	}

	return &PreparedSwitch{
		SwitchID:        mat.switchID,
		SelectionPath:   selPath,
		Marker:          mat.marker,
		Manifest:        mat.manifest,
		Selection:       selRec,
		ReplayAliases:   len(mat.aliases),
		ChangedRows:     mat.changedRows,
		UnchangedRows:   mat.unchangedRows,
		TotalEvents:     mat.manifest.TotalEvents,
		SectionCount:    len(mat.manifest.Sections),
		TargetRevision:  mat.gRevision,
		PredecessorHead: inspection.meta.Head,
	}, nil
}

// FenceOldSQLiteSwitch executes phase 2 (prepared -> old_fenced), invoking
// optional fenceOld callback and atomically fsyncing SelectionStateOldFenced.
func FenceOldSQLiteSwitch(ctx context.Context, prep *PreparedSwitch, fenceOld func(context.Context) error) error {
	if prep == nil {
		return fmt.Errorf("gswitch sqlite fence: prepared switch is nil")
	}
	cur, err := gedition.ReadSelectionFile(prep.SelectionPath)
	if err != nil {
		return err
	}
	if cur.SwitchID != prep.SwitchID || cur.State != gedition.SelectionStatePrepared {
		return fmt.Errorf("%w: expected selection state %q, got %q", driver.ErrConflict, gedition.SelectionStatePrepared, cur.State)
	}
	if fenceOld != nil {
		if err := fenceOld(ctx); err != nil {
			return fmt.Errorf("gswitch sqlite fence old target: %w", err)
		}
	}
	next := *cur
	next.State = gedition.SelectionStateOldFenced
	next.UpdatedAt = defaultTime(next.UpdatedAt)
	if err := gedition.WriteSelectionFile(prep.SelectionPath, next); err != nil {
		return err
	}
	prep.Selection = next
	return nil
}

// SelectSQLiteSwitch executes phase 3 (old_fenced -> selected): cold-opens and
// verifies the Format-G target (marker, manifest, every section chunk, pre/at-G
// history), then atomically fsyncs SelectionStateSelected so writable leases
// are admitted.
func SelectSQLiteSwitch(ctx context.Context, prep *PreparedSwitch) (*SwitchResult, error) {
	if prep == nil {
		return nil, fmt.Errorf("gswitch sqlite select: prepared switch is nil")
	}
	cur, err := gedition.ReadSelectionFile(prep.SelectionPath)
	if err != nil {
		return nil, err
	}
	if cur.SwitchID != prep.SwitchID || cur.State != gedition.SelectionStateOldFenced {
		return nil, fmt.Errorf("%w: expected selection state %q, got %q", driver.ErrConflict, gedition.SelectionStateOldFenced, cur.State)
	}

	targetStore, err := (sqlite.Driver{}).Open(ctx, driver.Config{
		DSN:     cur.NewTargetID,
		Options: map[string]any{gedition.OptionFormatEdition: gedition.EditionG},
	})
	if err != nil {
		return nil, fmt.Errorf("gswitch sqlite cold reopen: %w", err)
	}
	verifyReport, verifyErr := VerifySwitchTarget(ctx, targetStore)
	closeErr := targetStore.Close()
	if verifyErr != nil {
		return nil, verifyErr
	}
	if closeErr != nil {
		return nil, closeErr
	}
	manifestDigest, err := verifyReport.Manifest.Digest()
	if err != nil || manifestDigest != cur.ManifestDigest {
		return nil, fmt.Errorf("%w: verified manifest digest differs from selection pin", ErrManifestInvalid)
	}

	next := *cur
	next.State = gedition.SelectionStateSelected
	next.UpdatedAt = defaultTime(next.UpdatedAt)
	if err := gedition.WriteSelectionFile(prep.SelectionPath, next); err != nil {
		return nil, err
	}
	prep.Selection = next
	return &SwitchResult{
		SwitchID:        prep.SwitchID,
		SelectionPath:   prep.SelectionPath,
		Marker:          prep.Marker,
		Manifest:        prep.Manifest,
		Selection:       next,
		ReplayAliases:   prep.ReplayAliases,
		ChangedRows:     prep.ChangedRows,
		UnchangedRows:   prep.UnchangedRows,
		TotalEvents:     prep.TotalEvents,
		SectionCount:    prep.SectionCount,
		TargetRevision:  prep.TargetRevision,
		PredecessorHead: prep.PredecessorHead,
		Verify:          verifyReport,
	}, nil
}

// SwitchSQLiteRToG performs the full quiesced physical SQLite switch into
// Format G: prepared -> old_fenced -> cold verification -> selected.
func SwitchSQLiteRToG(ctx context.Context, req SQLiteSwitchRequest) (*SwitchResult, error) {
	prep, err := PrepareSQLiteSwitch(ctx, req)
	if err != nil {
		return nil, err
	}
	if err := FenceOldSQLiteSwitch(ctx, prep, req.FenceOld); err != nil {
		return nil, err
	}
	return SelectSQLiteSwitch(ctx, prep)
}

// OpenSelectedSQLite verifies an atomic Format-G selection file is in
// SelectionStateSelected, opens the selected Format-G target store, verifies
// its manifest and sections cold, and returns the ready store.
func OpenSelectedSQLite(ctx context.Context, selectionPath string) (driver.Store, *gedition.SelectionRecord, error) {
	rec, err := gedition.ReadSelectionFile(selectionPath)
	if err != nil {
		return nil, nil, err
	}
	if !rec.AllowsWritableLease() {
		return nil, rec, fmt.Errorf("%w: selection state is %q", ErrSelectionNotReady, rec.State)
	}
	absTarget, err := filepath.Abs(rec.NewTargetID)
	if err != nil {
		return nil, rec, err
	}
	store, err := (sqlite.Driver{}).Open(ctx, driver.Config{
		DSN:     absTarget,
		Options: map[string]any{gedition.OptionFormatEdition: gedition.EditionG},
	})
	if err != nil {
		return nil, rec, err
	}
	report, err := VerifySwitchTarget(ctx, store)
	if err != nil {
		_ = store.Close()
		return nil, rec, err
	}
	if report.Manifest != nil {
		d, err := report.Manifest.Digest()
		if err != nil || d != rec.ManifestDigest {
			_ = store.Close()
			return nil, rec, fmt.Errorf("%w: manifest digest differs from selection record", ErrManifestInvalid)
		}
	}
	return store, rec, nil
}

// PreparePostgresSwitch executes phase 1 of a quiesced PostgreSQL physical
// switch: prepares plug_postgres_g2 with restricted DML-only RuntimeRole,
// copies all retained state from SourceDSN, materializes Format-G marker,
// manifest, bounded sections, and dual-key replay aliases at revision G, and
// inserts SelectionStatePrepared into plug_postgres_g2.installation_selection.
func PreparePostgresSwitch(ctx context.Context, req PostgresSwitchRequest) (*PreparedSwitch, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if req.SourceDSN == "" || req.TargetAdminDSN == "" {
		return nil, fmt.Errorf("gswitch postgres: sourceDSN and targetAdminDSN are required")
	}

	srcStore, err := postgres.Open(ctx, driver.Config{DSN: req.SourceDSN})
	if err != nil {
		return nil, fmt.Errorf("gswitch postgres open source: %w", err)
	}
	inspection, err := inspectSourceStore(ctx, srcStore, req.SwitchRequest)
	closeErr := srcStore.Close()
	if err != nil {
		return nil, err
	}
	if closeErr != nil {
		return nil, closeErr
	}

	if err := postgres.PrepareFormatGSchema(ctx, req.TargetAdminDSN, req.RuntimeRole); err != nil {
		return nil, fmt.Errorf("gswitch postgres prepare schema: %w", err)
	}
	copyReport, err := postgres.CopyPhysicalToFormatG(ctx, req.SourceDSN, req.TargetAdminDSN)
	if err != nil {
		return nil, fmt.Errorf("gswitch postgres physical copy: %w", err)
	}
	replays := make([]RetainedReplayInput, len(copyReport.Replays))
	for i, r := range copyReport.Replays {
		replays[i] = RetainedReplayInput{
			Scope:       r.Scope,
			Revision:    r.Revision,
			ExpiresAt:   r.ExpiresAt,
			RequestHash: r.RequestHash,
			Response:    r.Response,
			Pending:     r.Pending,
		}
	}
	mat, err := buildSwitchMaterialization(inspection, req.SwitchRequest, replays)
	if err != nil {
		return nil, err
	}

	targetAdmin, err := postgres.Open(ctx, driver.Config{
		DSN:     req.TargetAdminDSN,
		Options: map[string]any{gedition.OptionFormatEdition: gedition.EditionG},
	})
	if err != nil {
		return nil, fmt.Errorf("gswitch postgres open target admin: %w", err)
	}
	defer targetAdmin.Close()

	if _, err := targetAdmin.MaterializeFormatGSwitch(ctx, inspection.meta.Head, mat.pgRows, mat.controlCS); err != nil {
		return nil, fmt.Errorf("gswitch postgres materialize G: %w", err)
	}

	manifestDigest, err := mat.manifest.Digest()
	if err != nil {
		return nil, err
	}
	selRec := gedition.SelectionRecord{
		SwitchID:       mat.switchID,
		State:          gedition.SelectionStatePrepared,
		OldTargetID:    "plug_postgres:" + string(inspection.meta.StoreID),
		NewTargetID:    gedition.PostgresSchemaG + ":" + string(inspection.meta.StoreID),
		OriginStoreID:  string(inspection.meta.StoreID),
		Head:           mat.gRevision,
		PolicyDigest:   mat.marker.CompilationDigest,
		ManifestDigest: manifestDigest,
		UpdatedAt:      defaultTime(req.Time),
	}
	if err := targetAdmin.PutSelectionPrepared(ctx, selRec); err != nil {
		return nil, fmt.Errorf("gswitch postgres write prepared selection: %w", err)
	}

	return &PreparedSwitch{
		SwitchID:        mat.switchID,
		TargetAdminDSN:  req.TargetAdminDSN,
		TargetRuntime:   req.TargetRuntimeDSN,
		OldRole:         req.OldRole,
		Marker:          mat.marker,
		Manifest:        mat.manifest,
		Selection:       selRec,
		ReplayAliases:   len(mat.aliases),
		ChangedRows:     mat.changedRows,
		UnchangedRows:   mat.unchangedRows,
		TotalEvents:     mat.manifest.TotalEvents,
		SectionCount:    len(mat.manifest.Sections),
		TargetRevision:  mat.gRevision,
		PredecessorHead: inspection.meta.Head,
	}, nil
}

// FenceOldPostgresSwitch executes phase 2 (prepared -> old_fenced): denies
// CONNECT to OldRole (if specified) and terminates its sessions, runs optional
// fenceOld callback, and CAS-advances installation_selection to old_fenced.
func FenceOldPostgresSwitch(ctx context.Context, prep *PreparedSwitch, fenceOld func(context.Context) error) error {
	if prep == nil {
		return fmt.Errorf("gswitch postgres fence: prepared switch is nil")
	}
	if prep.OldRole != "" {
		if err := postgres.DenyRoleConnect(ctx, prep.TargetAdminDSN, prep.OldRole); err != nil {
			return fmt.Errorf("gswitch postgres deny old role connect: %w", err)
		}
	}
	if fenceOld != nil {
		if err := fenceOld(ctx); err != nil {
			return fmt.Errorf("gswitch postgres fence old target: %w", err)
		}
	}
	targetAdmin, err := postgres.Open(ctx, driver.Config{
		DSN:     prep.TargetAdminDSN,
		Options: map[string]any{gedition.OptionFormatEdition: gedition.EditionG},
	})
	if err != nil {
		return err
	}
	defer targetAdmin.Close()

	next := prep.Selection
	next.State = gedition.SelectionStateOldFenced
	next.UpdatedAt = defaultTime(next.UpdatedAt)
	if err := targetAdmin.AdvanceSelection(ctx, gedition.SelectionStatePrepared, next); err != nil {
		return err
	}
	prep.Selection = next
	return nil
}

// SelectPostgresSwitch executes phase 3 (old_fenced -> selected): cold-opens
// and verifies the Format-G target (via TargetRuntimeDSN with restricted role
// when provided), then CAS-advances installation_selection to selected.
func SelectPostgresSwitch(ctx context.Context, prep *PreparedSwitch) (*SwitchResult, error) {
	if prep == nil {
		return nil, fmt.Errorf("gswitch postgres select: prepared switch is nil")
	}
	verifyDSN := prep.TargetRuntime
	if verifyDSN == "" {
		verifyDSN = prep.TargetAdminDSN
	}
	verifyStore, err := postgres.Open(ctx, driver.Config{
		DSN:     verifyDSN,
		Options: map[string]any{gedition.OptionFormatEdition: gedition.EditionG},
	})
	if err != nil {
		return nil, fmt.Errorf("gswitch postgres cold reopen: %w", err)
	}
	verifyReport, verifyErr := VerifySwitchTarget(ctx, verifyStore)
	closeErr := verifyStore.Close()
	if verifyErr != nil {
		return nil, verifyErr
	}
	if closeErr != nil {
		return nil, closeErr
	}
	manifestDigest, err := verifyReport.Manifest.Digest()
	if err != nil || manifestDigest != prep.Selection.ManifestDigest {
		return nil, fmt.Errorf("%w: verified manifest digest differs from selection pin", ErrManifestInvalid)
	}

	targetAdmin, err := postgres.Open(ctx, driver.Config{
		DSN:     prep.TargetAdminDSN,
		Options: map[string]any{gedition.OptionFormatEdition: gedition.EditionG},
	})
	if err != nil {
		return nil, err
	}
	defer targetAdmin.Close()

	next := prep.Selection
	next.State = gedition.SelectionStateSelected
	next.UpdatedAt = defaultTime(next.UpdatedAt)
	if err := targetAdmin.AdvanceSelection(ctx, gedition.SelectionStateOldFenced, next); err != nil {
		return nil, err
	}
	prep.Selection = next
	return &SwitchResult{
		SwitchID:        prep.SwitchID,
		Marker:          prep.Marker,
		Manifest:        prep.Manifest,
		Selection:       next,
		ReplayAliases:   prep.ReplayAliases,
		ChangedRows:     prep.ChangedRows,
		UnchangedRows:   prep.UnchangedRows,
		TotalEvents:     prep.TotalEvents,
		SectionCount:    prep.SectionCount,
		TargetRevision:  prep.TargetRevision,
		PredecessorHead: prep.PredecessorHead,
		Verify:          verifyReport,
	}, nil
}

// SwitchPostgresRToG performs the full quiesced physical PostgreSQL switch
// into Format G: prepare schema + restricted role -> physical copy ->
// materialize G -> prepared -> old_fenced -> cold verify -> selected.
func SwitchPostgresRToG(ctx context.Context, req PostgresSwitchRequest) (*SwitchResult, error) {
	prep, err := PreparePostgresSwitch(ctx, req)
	if err != nil {
		return nil, err
	}
	if err := FenceOldPostgresSwitch(ctx, prep, req.FenceOld); err != nil {
		return nil, err
	}
	return SelectPostgresSwitch(ctx, prep)
}

var _ = errors.Is
