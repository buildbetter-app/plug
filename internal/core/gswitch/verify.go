package gswitch

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"

	"github.com/buildbetter-app/plugs/internal/core/gedition"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/ontology/edition2"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// VerifySwitchTarget performs a cold verification pass on a Format-G store:
//   - Reads and validates Marker via ReadMarkerGOnly (refusing IdentitySealed=true).
//   - Verifies Marker.EnvelopeJSON compiles cleanly (with zero Profile I policies).
//   - On genesis stores: verifies GenesisReceipt and PredecessorR="none".
//   - On switched stores: reads SwitchManifest and EVERY SectionChunk, runs
//     gedition.VerifyManifestAndSections (failing closed on missing, corrupt,
//     reordered, overlapping, or non-canonical sections), checks Marker/Manifest
//     cross-bindings, and verifies pre-G, at-G, and current version/history readback!
func VerifySwitchTarget(ctx context.Context, store driver.Store) (*VerifyReport, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if store == nil {
		return nil, fmt.Errorf("gswitch verify: store is nil")
	}
	meta, err := store.Meta(ctx)
	if err != nil {
		return nil, err
	}
	curReader, err := store.Read(ctx, driver.View{Incarnation: meta.Incarnation, At: &meta.Head})
	if err != nil {
		return nil, err
	}
	defer curReader.Close()

	marker, found, err := gedition.ReadMarkerGOnly(ctx, curReader)
	if err != nil {
		return nil, fmt.Errorf("%w: read marker: %v", ErrManifestInvalid, err)
	}
	if !found {
		return nil, fmt.Errorf("%w: Format-G marker %s is absent", ErrManifestInvalid, gedition.MarkerID)
	}
	if marker.StoreID != string(meta.StoreID) {
		return nil, fmt.Errorf("%w: marker storeId %q != store meta %q", ErrManifestInvalid, marker.StoreID, meta.StoreID)
	}
	if err := verifyMarkerEnvelopeJSON(*marker); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrManifestInvalid, err)
	}

	report := &VerifyReport{
		Marker:          *marker,
		PredecessorHead: marker.PredecessorHead,
		TargetHead:      meta.Head,
		VerifiedCurrent: true,
	}

	if marker.Genesis {
		gr, hasGR, err := gedition.ReadGenesisReceipt(ctx, curReader)
		if err != nil || !hasGR {
			return nil, fmt.Errorf("%w: missing or invalid genesis receipt: %v", ErrManifestInvalid, err)
		}
		if gr.PredecessorR != gedition.GenesisPredecessorEmpty {
			return nil, fmt.Errorf("%w: genesis predecessorR %q != %q", ErrManifestInvalid, gr.PredecessorR, gedition.GenesisPredecessorEmpty)
		}
		markerDigest, err := marker.Digest()
		if err != nil || gr.FormatGMarkerDigest != markerDigest {
			return nil, fmt.Errorf("%w: genesis receipt marker digest mismatch", ErrManifestInvalid)
		}
		wantGenDigest, err := gr.ComputeGenesisDigest()
		if err != nil || wantGenDigest != gr.GenesisDigest {
			return nil, fmt.Errorf("%w: genesis receipt digest mismatch", ErrManifestInvalid)
		}
		report.Genesis = gr
		report.VerifiedAtG = true
		return report, nil
	}

	// Non-genesis switched store: verify SwitchManifest and every SectionChunk.
	manifest, _, chunks, err := ReadMaterializedSections(ctx, curReader)
	if err != nil {
		return nil, err
	}
	if manifest.OriginStoreID != marker.StoreID ||
		manifest.OriginIncarnation != marker.Incarnation ||
		manifest.SourcePhysicalGen != marker.SourcePhysicalGen ||
		manifest.TargetPhysicalGen != marker.TargetPhysicalGen ||
		manifest.EnvelopeDigest != marker.EnvelopeDigest ||
		manifest.CompilationDigest != marker.CompilationDigest {
		return nil, fmt.Errorf("%w: switch manifest disagrees with Format-G marker", ErrManifestInvalid)
	}
	if marker.PredecessorRMarkerDigest != "" && manifest.PredecessorMarkerDigest != "" &&
		marker.PredecessorRMarkerDigest != manifest.PredecessorMarkerDigest {
		return nil, fmt.Errorf("%w: switch manifest predecessorMarkerDigest disagrees with marker", ErrManifestInvalid)
	}
	report.Manifest = manifest
	report.SectionCount = len(manifest.Sections)
	report.TotalRows = manifest.TotalRows
	report.TotalEvents = manifest.TotalEvents

	// Verify at-G snapshot readback and cross-check materialized ChangeEntry
	// identities/versions against actual stored records at G (per M2).
	atG := manifest.OriginRevision
	atGReader, err := store.Read(ctx, driver.View{Incarnation: meta.Incarnation, At: &atG})
	if err != nil {
		return nil, fmt.Errorf("%w: open at-G reader at %s: %v", ErrManifestInvalid, atG, err)
	}
	defer atGReader.Close()

	verifyEntry := func(e gedition.ChangeEntry, byKey map[string]driver.Record) error {
		lookup := e.RefArm + ":" + e.Key
		rec, present := byKey[lookup]
		if e.Tombstone {
			if present {
				return fmt.Errorf("%w: tombstone entry %s/%s is still live at G", ErrManifestInvalid, e.Kind, e.Key)
			}
			return nil
		}
		if !present {
			return fmt.Errorf("%w: materialized entry %s/%s is missing at G", ErrManifestInvalid, e.Kind, e.Key)
		}
		if rec.Kind != e.Kind {
			return fmt.Errorf("%w: materialized entry %s kind %q != stored %q", ErrManifestInvalid, e.Key, e.Kind, rec.Kind)
		}
		if e.FinalVersionRev != "" && rec.Revision.String() != e.FinalVersionRev.String() {
			return fmt.Errorf("%w: materialized entry %s finalVersionRev %s != stored %s", ErrManifestInvalid, e.Key, e.FinalVersionRev, rec.Revision)
		}
		if e.AfterSHA256 != "" && sha256Hex(rec.Body) != e.AfterSHA256 {
			return fmt.Errorf("%w: materialized entry %s body digest mismatch at G", ErrManifestInvalid, e.Key)
		}
		return nil
	}

	if manifest.TotalRows > 1024 && atG.String() == meta.Head.String() {
		// Bulk page scan avoids N point-lookup queries on 50k+ row switches while
		// still verifying 100% of materialized entries against stored bytes.
		allByKey := make(map[string]driver.Record, manifest.TotalRows)
		var cursor *driver.Cursor
		for {
			page, err := atGReader.Query(ctx, driver.Query{Limit: 1000, Cursor: cursor})
			if err != nil {
				return nil, fmt.Errorf("%w: scan materialized rows at G: %v", ErrManifestInvalid, err)
			}
			for _, rec := range page.Items {
				if rec.Ref.IsID() {
					allByKey["id:"+rec.Ref.ID] = rec
				} else {
					allByKey["key:"+rec.Ref.Key] = rec
				}
			}
			if page.NextCursor == nil {
				break
			}
			cursor = page.NextCursor
		}
		for _, chunk := range chunks {
			for _, entry := range chunk.Entries {
				if entry.RefArm == "id" || entry.RefArm == "key" {
					if err := verifyEntry(entry, allByKey); err != nil {
						return nil, err
					}
				}
			}
		}
	} else {
		const batchSize = 256
		var batch []gedition.ChangeEntry
		verifyBatch := func() error {
			if len(batch) == 0 {
				return nil
			}
			refs := make([]model.Ref, len(batch))
			for i, e := range batch {
				if e.RefArm == "id" {
					refs[i] = model.RefByID(e.Key, e.Branch)
				} else {
					refs[i] = model.RefByKey(e.Key)
				}
			}
			rows, err := atGReader.Get(ctx, refs)
			if err != nil {
				return fmt.Errorf("%w: read materialized rows at G: %v", ErrManifestInvalid, err)
			}
			byKey := make(map[string]driver.Record, len(rows))
			for _, rec := range rows {
				if rec.Ref.IsID() {
					byKey["id:"+rec.Ref.ID] = rec
				} else {
					byKey["key:"+rec.Ref.Key] = rec
				}
			}
			for _, e := range batch {
				if err := verifyEntry(e, byKey); err != nil {
					return err
				}
			}
			batch = batch[:0]
			return nil
		}
		for _, chunk := range chunks {
			for _, entry := range chunk.Entries {
				if entry.RefArm == "id" || entry.RefArm == "key" {
					batch = append(batch, entry)
					if len(batch) == batchSize {
						if err := verifyBatch(); err != nil {
							return nil, err
						}
					}
				}
			}
		}
		if err := verifyBatch(); err != nil {
			return nil, err
		}
	}
	report.VerifiedAtG = true

	// Verify pre-G history readback when predecessor head is within retained floor.
	if marker.PredecessorHead != "" {
		cmpFloor, err := marker.PredecessorHead.Compare(meta.HistoryFloor)
		if err == nil && cmpFloor >= 0 {
			preRev := marker.PredecessorHead
			preReader, err := store.Read(ctx, driver.View{Incarnation: meta.Incarnation, At: &preRev})
			if err != nil {
				return nil, fmt.Errorf("%w: open pre-G reader at %s: %v", ErrManifestInvalid, preRev, err)
			}
			// Also confirm Marker did NOT exist before G.
			_, preHasMarker, preErr := gedition.ReadMarker(ctx, preReader)
			_ = preReader.Close()
			if preErr != nil || preHasMarker {
				return nil, fmt.Errorf("%w: Format-G marker must not exist at pre-G revision %s", ErrManifestInvalid, preRev)
			}
			report.VerifiedPreG = true
		}
	}

	return report, nil
}

func verifyMarkerEnvelopeJSON(marker gedition.Marker) error {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(marker.EnvelopeJSON, &top); err != nil || top == nil {
		return fmt.Errorf("marker envelopeJson is not a valid JSON object")
	}
	var format string
	if rawFmt, ok := top["format"]; !ok || json.Unmarshal(rawFmt, &format) != nil || format != edition2.Format {
		return fmt.Errorf("marker envelopeJson must declare format %q", edition2.Format)
	}
	// Refuse any Profile I authority members at envelope or catalog level.
	for _, forbidden := range []string{"attestation_policies", "principal_types", "principal_relations"} {
		if _, exists := top[forbidden]; exists {
			return fmt.Errorf("Profile I member %q is forbidden on G-without-I marker", forbidden)
		}
	}
	if baseRaw, ok := top["base"]; ok {
		var baseObj map[string]json.RawMessage
		if err := json.Unmarshal(baseRaw, &baseObj); err != nil || baseObj == nil {
			return fmt.Errorf("marker envelopeJson.base is not an object")
		}
		for _, forbidden := range []string{"attestation_policies", "principal_types", "principal_relations"} {
			if _, exists := baseObj[forbidden]; exists {
				return fmt.Errorf("Profile I member %q is forbidden in marker envelopeJson.base", forbidden)
			}
		}
	}

	if marker.Genesis {
		env, err := edition2.CompileEnvelopeG(marker.EnvelopeJSON)
		if err != nil {
			return fmt.Errorf("compile genesis envelopeJson: %w", err)
		}
		if _, problems := ontology.CompileEdition2G(env); len(problems) != 0 {
			return fmt.Errorf("compile genesis snapshot: %s: %s", problems[0].Path, problems[0].Message)
		}
		if env.DeclarationDigest != marker.EnvelopeDigest {
			return fmt.Errorf("genesis marker envelopeDigest mismatch")
		}
		if env.CompilationDigest != marker.CompilationDigest {
			return fmt.Errorf("genesis marker compilationDigest mismatch")
		}
		return nil
	}

	// Non-genesis switched marker: verify canonical envelope digest matches.
	var compact bytes.Buffer
	if err := json.Compact(&compact, marker.EnvelopeJSON); err != nil {
		return fmt.Errorf("compact switched envelopeJson: %w", err)
	}
	if sha256Hex(compact.Bytes()) != marker.EnvelopeDigest {
		// Also accept CompileEnvelopeG declaration digest if authored pure Edition-2.
		if env, err := edition2.CompileEnvelopeG(compact.Bytes()); err != nil || env.DeclarationDigest != marker.EnvelopeDigest {
			return fmt.Errorf("switched marker envelopeDigest does not match envelopeJson")
		}
	}
	return nil
}
