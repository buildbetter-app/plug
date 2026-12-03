package gswitch

import (
	"context"
	"fmt"
	"sort"

	"github.com/buildbetter-app/plugs/internal/core/gedition"
	"github.com/buildbetter-app/plugs/internal/core/model"
)

// SwitchManifestHeader supplies the immutable origin/generation/policy pins
// bound into a Format-G SwitchManifest.
type SwitchManifestHeader struct {
	SwitchID                string
	OriginStoreID           string
	OriginIncarnation       string
	OriginRevision          model.Revision
	SourcePhysicalGen       uint64
	TargetPhysicalGen       uint64
	PredecessorMarkerDigest string
	EnvelopeDigest          string
	CompilationDigest       string
	AllocatorRootDigest     string
	CheckpointRootDigest    string
}

// BuildMaterializedSections sorts entries strictly by CanonicalKey, assigns
// contiguous zero-based ordinals, packs them into bounded SectionChunks
// obeying BOTH gedition.SectionMaxRows (1,024) and gedition.SectionMaxBytes
// (8 MiB), builds the sorted SwitchManifest, and verifies the complete pair
// via gedition.VerifyManifestAndSections before returning.
func BuildMaterializedSections(entries []gedition.ChangeEntry, header SwitchManifestHeader) (gedition.SwitchManifest, [][]byte, error) {
	sorted := make([]gedition.ChangeEntry, len(entries))
	copy(sorted, entries)

	// Sort strictly by canonical key (reject duplicates!).
	sort.Slice(sorted, func(i, j int) bool {
		return sorted[i].CanonicalKey() < sorted[j].CanonicalKey()
	})
	var totalEvents uint64
	for i := range sorted {
		sorted[i].Ordinal = uint64(i)
		if err := sorted[i].Validate(); err != nil {
			return gedition.SwitchManifest{}, nil, fmt.Errorf("gswitch sections: entry %d: %w", i, err)
		}
		if i > 0 && sorted[i].CanonicalKey() == sorted[i-1].CanonicalKey() {
			return gedition.SwitchManifest{}, nil, fmt.Errorf("gswitch sections: duplicate canonical key at ordinal %d", i)
		}
		totalEvents += uint64(len(sorted[i].Events))
	}

	descriptors := []gedition.SectionDescriptor{}
	chunks := [][]byte{}
	var totalBytes uint64

	start := 0
	for start < len(sorted) {
		limit := min(start+gedition.SectionMaxRows, len(sorted))
		// Try the maximum row window first (fast path for normal rows); if
		// encoded bytes exceed SectionMaxBytes, binary-search the largest
		// legal prefix that fits within SectionMaxBytes.
		desc, raw, err := gedition.BuildSectionChunk(SectionKindRowRun, SectionCodecVersionV1, sorted[start:limit])
		if err != nil {
			lo, hi := 1, limit-start
			best := 0
			var bestDesc gedition.SectionDescriptor
			var bestRaw []byte
			for lo <= hi {
				mid := lo + (hi-lo)/2
				d, b, buildErr := gedition.BuildSectionChunk(SectionKindRowRun, SectionCodecVersionV1, sorted[start:start+mid])
				if buildErr == nil {
					best, bestDesc, bestRaw = mid, d, b
					lo = mid + 1
				} else {
					hi = mid - 1
				}
			}
			if best == 0 {
				return gedition.SwitchManifest{}, nil, fmt.Errorf("gswitch sections: single entry at ordinal %d exceeds section byte cap: %w", start, err)
			}
			desc, raw = bestDesc, bestRaw
			limit = start + best
		}
		descriptors = append(descriptors, desc)
		chunks = append(chunks, raw)
		totalBytes += uint64(len(raw))
		start = limit
	}

	manifest := gedition.SwitchManifest{
		SwitchID:                header.SwitchID,
		OriginStoreID:           header.OriginStoreID,
		OriginIncarnation:       header.OriginIncarnation,
		OriginRevision:          header.OriginRevision,
		SourcePhysicalGen:       header.SourcePhysicalGen,
		TargetPhysicalGen:       header.TargetPhysicalGen,
		PredecessorMarkerDigest: header.PredecessorMarkerDigest,
		EnvelopeDigest:          header.EnvelopeDigest,
		CompilationDigest:       header.CompilationDigest,
		TotalRows:               uint64(len(sorted)),
		TotalEvents:             totalEvents,
		TotalEncodedBytes:       totalBytes,
		Sections:                descriptors,
		AllocatorRootDigest:     header.AllocatorRootDigest,
		CheckpointRootDigest:    header.CheckpointRootDigest,
	}
	if err := gedition.VerifyManifestAndSections(manifest, chunks); err != nil {
		return gedition.SwitchManifest{}, nil, fmt.Errorf("%w: %v", ErrManifestInvalid, err)
	}
	return manifest, chunks, nil
}

// ReadMaterializedSections reads the Format-G SwitchManifest and every
// referenced SectionChunk from r, performs complete cryptographic and ordering
// verification via gedition.VerifyManifestAndSections (failing closed on any
// missing, corrupt, reordered, overlapping, or non-canonical section), and
// returns the verified manifest, raw chunk bytes, and decoded chunks.
func ReadMaterializedSections(ctx context.Context, r gedition.PointReader) (*gedition.SwitchManifest, [][]byte, []*gedition.SectionChunk, error) {
	manifest, found, err := gedition.ReadManifest(ctx, r)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("%w: read manifest: %v", ErrManifestInvalid, err)
	}
	if !found {
		return nil, nil, nil, fmt.Errorf("%w: switch manifest record %s is absent", ErrManifestInvalid, gedition.ManifestID)
	}
	rawChunks := make([][]byte, len(manifest.Sections))
	for i, desc := range manifest.Sections {
		ref := gedition.SectionRef(desc.SectionID())
		rows, err := r.Get(ctx, []model.Ref{ref})
		if err != nil {
			return nil, nil, nil, fmt.Errorf("%w: read section %d (%s): %v", ErrManifestInvalid, i, desc.SectionID(), err)
		}
		if len(rows) != 1 || rows[0].Kind != gedition.MarkerRecordKind || rows[0].Ref.ID != ref.ID || !rows[0].Ref.Branch.IsZero() {
			return nil, nil, nil, fmt.Errorf("%w: section %d (%s) is missing or has invalid identity", ErrManifestInvalid, i, desc.SectionID())
		}
		rawChunks[i] = rows[0].Body
	}
	if err := gedition.VerifyManifestAndSections(*manifest, rawChunks); err != nil {
		return nil, nil, nil, fmt.Errorf("%w: %v", ErrManifestInvalid, err)
	}
	decoded := make([]*gedition.SectionChunk, len(rawChunks))
	for i, raw := range rawChunks {
		chunk, err := gedition.DecodeSectionChunk(raw)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("%w: decode section %d: %v", ErrManifestInvalid, i, err)
		}
		decoded[i] = chunk
	}
	return manifest, rawChunks, decoded, nil
}

// IterateMaterializedChanges verifies the Format-G SwitchManifest and every
// bounded SectionChunk, then yields every ChangeEntry in canonical ordinal order.
func IterateMaterializedChanges(ctx context.Context, r gedition.PointReader, fn func(gedition.ChangeEntry) error) error {
	_, _, chunks, err := ReadMaterializedSections(ctx, r)
	if err != nil {
		return err
	}
	for _, chunk := range chunks {
		for _, entry := range chunk.Entries {
			if err := ctx.Err(); err != nil {
				return err
			}
			if err := fn(entry); err != nil {
				return err
			}
		}
	}
	return nil
}
