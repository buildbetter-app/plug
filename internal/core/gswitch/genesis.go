package gswitch

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"sort"

	"github.com/buildbetter-app/plugs/internal/core/gedition"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/ontology/edition2"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// Genesis initializes a brand-new empty store directly at Format G (Edition 2
// without Profile I), sealing branch-zero protected ontology source, Format-G
// edition Marker (Genesis=true, IdentitySealed=false), and explicit empty-R
// GenesisReceipt (PredecessorR="none").
//
// Populated stores are refused except on exact idempotent repeat with matching
// RequestKey, Preset, and OntologyDigest.
func Genesis(ctx context.Context, store driver.Store, lease driver.ActiveLease, req GenesisRequest) (*gedition.GenesisReceipt, *gedition.Marker, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	if store == nil || lease == nil {
		return nil, nil, fmt.Errorf("gswitch genesis: store and active lease are required")
	}
	canonicalEnvelope, env, err := compileGenesisEnvelope(req)
	if err != nil {
		return nil, nil, err
	}
	envelopeDigest := env.DeclarationDigest
	compilationDigest := env.CompilationDigest
	ontologyDigest := env.DeclarationDigest

	meta, err := store.Meta(ctx)
	if err != nil {
		return nil, nil, err
	}

	// Check empty vs idempotent repeat readback before opening a write tx.
	if !meta.Head.IsZero() || !meta.HistoryFloor.IsZero() {
		return checkIdempotentGenesis(ctx, store, meta, req, envelopeDigest, compilationDigest, ontologyDigest)
	}
	r, err := store.Read(ctx, driver.View{Incarnation: meta.Incarnation, At: &meta.Head})
	if err != nil {
		return nil, nil, err
	}
	page, err := r.Query(ctx, driver.Query{Limit: 1})
	if err != nil {
		_ = r.Close()
		return nil, nil, err
	}
	changesets, err := r.Changesets(ctx, nil, 1)
	_ = r.Close()
	if err != nil {
		return nil, nil, err
	}
	if len(page.Items) != 0 || len(changesets) != 0 {
		return nil, nil, fmt.Errorf("%w: store contains existing records or history", ErrPopulatedStore)
	}

	marker := gedition.Marker{
		StoreID:                     string(meta.StoreID),
		Incarnation:                 meta.Incarnation,
		Edition:                     gedition.EditionG,
		SourceEdition:               gedition.SourceEditionG,
		Genesis:                     true,
		EnvelopeDigest:              envelopeDigest,
		CompilationDigest:           compilationDigest,
		EnvelopeJSON:                canonicalEnvelope,
		SourcePhysicalGen:           0,
		TargetPhysicalGen:           1,
		LegacyGateIndicatorsEnabled: req.LegacyGateIndicatorsEnabled,
		IdentitySealed:              false,
	}
	if err := marker.ValidateGOnly(); err != nil {
		return nil, nil, err
	}
	markerBytes, err := gedition.EncodeMarker(marker)
	if err != nil {
		return nil, nil, err
	}
	markerDigest, err := marker.Digest()
	if err != nil {
		return nil, nil, err
	}

	profile := req.PublishedProfile
	if profile == "" {
		profile = gedition.EditionG
	}
	receipt := gedition.GenesisReceipt{
		StoreID:                string(meta.StoreID),
		Incarnation:            meta.Incarnation,
		PublishedProfile:       profile,
		Preset:                 req.Preset,
		OntologyDigest:         ontologyDigest,
		PredecessorR:           gedition.GenesisPredecessorEmpty,
		FormatGMarkerDigest:    markerDigest,
		RequestKey:             req.RequestKey,
		ConnectionInstructions: req.ConnectionInstructions,
	}
	receipt.GenesisDigest, err = receipt.ComputeGenesisDigest()
	if err != nil {
		return nil, nil, err
	}
	receiptBytes, err := gedition.EncodeGenesisReceipt(receipt)
	if err != nil {
		return nil, nil, err
	}

	ontRef := model.RefByID("ontology", model.Natural64(0))
	markerRef := gedition.MarkerRef()
	receiptRef := gedition.GenesisReceiptRef()

	records := []driver.Record{
		{Ref: ontRef, Kind: "ontology", Body: canonicalEnvelope},
		{Ref: markerRef, Kind: gedition.MarkerRecordKind, Body: markerBytes},
		{Ref: receiptRef, Kind: gedition.MarkerRecordKind, Body: receiptBytes},
	}

	tx, err := store.Write(ctx, lease)
	if err != nil {
		return nil, nil, err
	}
	defer tx.Close()

	lockReqs, lockKeys, err := sortedRecordLocks(records)
	if err != nil {
		return nil, nil, err
	}
	states, err := tx.Lock(ctx, lockReqs)
	if err != nil {
		return nil, nil, err
	}
	for _, st := range states {
		if st.Present {
			return nil, nil, fmt.Errorf("%w: genesis target record already exists", ErrPopulatedStore)
		}
	}
	head, err := tx.Head(ctx)
	if err != nil {
		return nil, nil, err
	}
	if !head.IsZero() {
		_ = tx.Close()
		curMeta, mErr := store.Meta(ctx)
		if mErr != nil {
			return nil, nil, fmt.Errorf("%w: store advanced concurrently", ErrPopulatedStore)
		}
		return checkIdempotentGenesis(ctx, store, curMeta, req, envelopeDigest, compilationDigest, ontologyDigest)
	}

	changes := make([]model.ChangeRecord, 0, len(records))
	for _, rec := range records {
		if err := tx.Put(ctx, rec); err != nil {
			return nil, nil, err
		}
		changes = append(changes, model.ChangeRecord{
			Ref:          rec.Ref,
			Op:           model.OpCreate,
			FromRevision: model.Natural64(0),
			ChangedPaths: []string{"*"},
		})
	}
	header := driver.ChangesetHeader{
		Branch:      model.Natural64(0),
		Incarnation: meta.Incarnation,
		Kind:        model.ChangesetMigration,
		Time:        defaultTime(req.Time),
		Principal:   defaultPrincipal(req.Principal),
		Changes:     changes,
		LockKeys:    lockKeys,
	}
	if _, err := tx.Commit(ctx, header); err != nil {
		return nil, nil, err
	}
	return &receipt, &marker, nil
}

func checkIdempotentGenesis(
	ctx context.Context,
	store driver.Store,
	meta driver.Meta,
	req GenesisRequest,
	envelopeDigest, compilationDigest, ontologyDigest string,
) (*gedition.GenesisReceipt, *gedition.Marker, error) {
	if req.RequestKey == "" {
		return nil, nil, fmt.Errorf("%w: store head is %s", ErrPopulatedStore, meta.Head)
	}
	r, err := store.Read(ctx, driver.View{Incarnation: meta.Incarnation, At: &meta.Head})
	if err != nil {
		return nil, nil, err
	}
	defer r.Close()
	existingReceipt, hasReceipt, err := gedition.ReadGenesisReceipt(ctx, r)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %v", ErrGenesisMismatch, err)
	}
	existingMarker, hasMarker, err := gedition.ReadMarkerGOnly(ctx, r)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %v", ErrGenesisMismatch, err)
	}
	if !hasReceipt || !hasMarker || !existingMarker.Genesis {
		return nil, nil, fmt.Errorf("%w: populated store has no Format-G genesis seal", ErrPopulatedStore)
	}
	if existingReceipt.RequestKey != req.RequestKey ||
		existingReceipt.Preset != req.Preset ||
		existingReceipt.OntologyDigest != ontologyDigest ||
		existingMarker.EnvelopeDigest != envelopeDigest ||
		existingMarker.CompilationDigest != compilationDigest {
		return nil, nil, fmt.Errorf("%w: requestKey or ontology digest differs from committed genesis", ErrGenesisMismatch)
	}
	wantDigest, err := existingReceipt.ComputeGenesisDigest()
	if err != nil || wantDigest != existingReceipt.GenesisDigest {
		return nil, nil, fmt.Errorf("%w: stored genesis receipt digest is invalid", ErrGenesisMismatch)
	}
	return existingReceipt, existingMarker, nil
}

func compileGenesisEnvelope(req GenesisRequest) ([]byte, *edition2.Envelope, error) {
	hasPreset := req.Preset != ""
	hasOntology := len(bytes.TrimSpace(req.OntologyJSON)) != 0
	if hasPreset == hasOntology {
		return nil, nil, fmt.Errorf("gswitch genesis: supply exactly one of Preset or OntologyJSON")
	}
	var rawDoc []byte
	if hasPreset {
		if req.Preset != PresetBeads {
			return nil, nil, fmt.Errorf("gswitch genesis: unsupported preset %q", req.Preset)
		}
		rawDoc = ontology.BeadsPresetDocument()
	} else {
		rawDoc = bytes.TrimSpace(req.OntologyJSON)
	}

	// Detect whether input is a full plug.ontology/2 envelope (carrying "base")
	// or a standalone plug.ontology/2 base document.
	var top map[string]json.RawMessage
	if err := json.Unmarshal(rawDoc, &top); err != nil || top == nil {
		return nil, nil, fmt.Errorf("gswitch genesis: ontology input must be a valid JSON object")
	}
	var envelopeBytes []byte
	if _, isEnvelope := top["base"]; isEnvelope {
		envelopeBytes = rawDoc
	} else {
		// Validate standalone Format-G document first (refuses Profile I authority members!).
		if _, err := edition2.CompileG(rawDoc); err != nil {
			return nil, nil, fmt.Errorf("gswitch genesis: compile ontology document: %w", err)
		}
		wrapped, err := json.Marshal(struct {
			Format string          `json:"format"`
			Base   json.RawMessage `json:"base"`
		}{
			Format: edition2.Format,
			Base:   json.RawMessage(rawDoc),
		})
		if err != nil {
			return nil, nil, err
		}
		envelopeBytes = wrapped
	}

	env, err := edition2.CompileEnvelopeG(envelopeBytes)
	if err != nil {
		return nil, nil, fmt.Errorf("gswitch genesis: compile envelope: %w", err)
	}
	if _, problems := ontology.CompileEdition2G(env); len(problems) != 0 {
		return nil, nil, fmt.Errorf("gswitch genesis: %s: %s", problems[0].Path, problems[0].Message)
	}
	var compact bytes.Buffer
	if err := json.Compact(&compact, envelopeBytes); err != nil {
		return nil, nil, err
	}
	return compact.Bytes(), env, nil
}

func sortedRecordLocks(records []driver.Record) ([]driver.LockRequest, []driver.LockKey, error) {
	type item struct {
		sortKey string
		key     driver.LockKey
	}
	byKey := make(map[string]driver.LockKey, len(records))
	for _, rec := range records {
		ref := rec.Ref
		lk := driver.LockKey{Kind: driver.LockRecord, Ref: &ref}
		enc, err := driver.EncodeLockKey(lk)
		if err != nil {
			return nil, nil, err
		}
		byKey[enc] = lk
	}
	encoded := make([]string, 0, len(byKey))
	for k := range byKey {
		encoded = append(encoded, k)
	}
	sort.Strings(encoded)
	reqs := make([]driver.LockRequest, 0, len(encoded))
	keys := make([]driver.LockKey, 0, len(encoded))
	for _, k := range encoded {
		lk := byKey[k]
		reqs = append(reqs, driver.LockRequest{Key: lk, Mode: driver.LockUpdate})
		keys = append(keys, lk)
	}
	if err := driver.ValidateLockSet(reqs); err != nil {
		return nil, nil, err
	}
	return reqs, keys, nil
}
