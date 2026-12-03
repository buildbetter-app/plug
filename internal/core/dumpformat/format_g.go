package dumpformat

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/buildbetter-app/plugs/internal/core/gedition"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// IsFormatGRecordID reports whether id is a canonical Format-G control,
// manifest, section, replay-alias, or genesis-receipt record ID.
func IsFormatGRecordID(id string) bool {
	switch {
	case id == gedition.MarkerID:
		return true
	case id == gedition.ManifestID:
		return true
	case id == gedition.GenesisReceiptID:
		return true
	case strings.HasPrefix(id, gedition.SectionIDPrefix) && len(id) > len(gedition.SectionIDPrefix):
		return true
	case strings.HasPrefix(id, gedition.ReplayAliasIDPrefix) && len(id) > len(gedition.ReplayAliasIDPrefix):
		return true
	default:
		return false
	}
}

type formatGNativeRecords struct {
	head         uint64
	seenAny      bool
	marker       *gedition.Marker
	markerDigest string
	manifest     *gedition.SwitchManifest
	genesis      *gedition.GenesisReceipt
	sections     map[string][]byte
	aliases      map[string]*gedition.DualKeyReplayAlias
}

func newFormatGNativeRecords(head uint64) *formatGNativeRecords {
	return &formatGNativeRecords{
		head:     head,
		sections: map[string][]byte{},
		aliases:  map[string]*gedition.DualKeyReplayAlias{},
	}
}

func (g *formatGNativeRecords) record(line []byte) error {
	var row struct {
		Ref      model.Ref       `json:"ref"`
		Revision uint64          `json:"revision"`
		Body     json.RawMessage `json:"body"`
	}
	var kind string
	fields := map[string]any{"kind": &kind, "ref": &row.Ref, "revision": &row.Revision, "body": &row.Body}
	if err := model.DecodeLinkMembers(line, fields); err != nil || len(fields) != 0 ||
		kind != gedition.MarkerRecordKind || !row.Ref.IsID() || !row.Ref.Branch.IsZero() ||
		row.Revision == 0 || (g.head != 0 && row.Revision > g.head) || len(row.Body) == 0 || row.Body[0] != '{' {
		return fmt.Errorf("invalid Format-G migration record")
	}
	return g.addRecord(row.Ref.ID, row.Body)
}

func (g *formatGNativeRecords) addRecord(id string, body []byte) error {
	g.seenAny = true
	switch {
	case id == gedition.MarkerID:
		if g.marker != nil {
			return fmt.Errorf("repeated Format-G edition marker")
		}
		m, err := gedition.DecodeMarkerGOnly(body)
		if err != nil {
			return fmt.Errorf("invalid Format-G edition marker: %w", err)
		}
		d, err := m.Digest()
		if err != nil {
			return fmt.Errorf("digest Format-G edition marker: %w", err)
		}
		g.marker = m
		g.markerDigest = d
	case id == gedition.ManifestID:
		if g.manifest != nil {
			return fmt.Errorf("repeated Format-G switch manifest")
		}
		mf, err := gedition.DecodeSwitchManifest(body)
		if err != nil {
			return fmt.Errorf("invalid Format-G switch manifest: %w", err)
		}
		g.manifest = mf
	case id == gedition.GenesisReceiptID:
		if g.genesis != nil {
			return fmt.Errorf("repeated Format-G genesis receipt")
		}
		gr, err := gedition.DecodeGenesisReceipt(body)
		if err != nil {
			return fmt.Errorf("invalid Format-G genesis receipt: %w", err)
		}
		wantDigest, err := gr.ComputeGenesisDigest()
		if err != nil || wantDigest != gr.GenesisDigest {
			return fmt.Errorf("Format-G genesis receipt digest mismatch")
		}
		g.genesis = gr
	case strings.HasPrefix(id, gedition.SectionIDPrefix):
		secID := strings.TrimPrefix(id, gedition.SectionIDPrefix)
		if secID == "" {
			return fmt.Errorf("empty Format-G section ID")
		}
		if _, dup := g.sections[secID]; dup {
			return fmt.Errorf("repeated Format-G section %q", secID)
		}
		if _, err := gedition.DecodeSectionChunk(body); err != nil {
			return fmt.Errorf("invalid Format-G section %q: %w", secID, err)
		}
		g.sections[secID] = append([]byte(nil), body...)
	case strings.HasPrefix(id, gedition.ReplayAliasIDPrefix):
		aliasID := strings.TrimPrefix(id, gedition.ReplayAliasIDPrefix)
		if aliasID == "" {
			return fmt.Errorf("empty Format-G replay alias ID")
		}
		if _, dup := g.aliases[aliasID]; dup {
			return fmt.Errorf("repeated Format-G replay alias %q", aliasID)
		}
		alias, err := gedition.DecodeDualKeyReplayAlias(body)
		if err != nil {
			return fmt.Errorf("invalid Format-G replay alias %q: %w", aliasID, err)
		}
		g.aliases[aliasID] = alias
	default:
		return fmt.Errorf("unknown Format-G migration record %q", id)
	}
	return nil
}

func (g *formatGNativeRecords) finalize() error {
	if !g.seenAny {
		return nil
	}
	if g.marker == nil {
		return fmt.Errorf("Format-G archive records require the edition marker %s", gedition.MarkerID)
	}
	if g.marker.Genesis {
		if g.genesis == nil {
			return fmt.Errorf("Format-G genesis archive requires genesis receipt %s", gedition.GenesisReceiptID)
		}
		if g.genesis.StoreID != g.marker.StoreID || g.genesis.FormatGMarkerDigest != g.markerDigest {
			return fmt.Errorf("Format-G genesis receipt does not match edition marker")
		}
		if g.manifest != nil || len(g.sections) != 0 {
			return fmt.Errorf("Format-G genesis archive must not carry switch manifest or sections")
		}
		return nil
	}
	if g.genesis != nil {
		return fmt.Errorf("non-genesis Format-G archive must not carry genesis receipt")
	}
	if g.manifest == nil && len(g.sections) != 0 {
		return fmt.Errorf("Format-G archive carries section chunks without switch manifest")
	}
	if g.manifest != nil {
		if g.manifest.OriginStoreID != g.marker.StoreID ||
			g.manifest.EnvelopeDigest != g.marker.EnvelopeDigest ||
			g.manifest.CompilationDigest != g.marker.CompilationDigest ||
			g.manifest.SourcePhysicalGen != g.marker.SourcePhysicalGen ||
			g.manifest.TargetPhysicalGen != g.marker.TargetPhysicalGen {
			return fmt.Errorf("Format-G switch manifest disagrees with edition marker")
		}
		if len(g.sections) != len(g.manifest.Sections) {
			return fmt.Errorf("Format-G archive section count %d differs from manifest count %d", len(g.sections), len(g.manifest.Sections))
		}
		chunks := make([][]byte, len(g.manifest.Sections))
		for i, desc := range g.manifest.Sections {
			raw, ok := g.sections[desc.SectionID()]
			if !ok {
				return fmt.Errorf("Format-G archive missing section %q", desc.SectionID())
			}
			chunks[i] = raw
		}
		if err := gedition.VerifyManifestAndSections(*g.manifest, chunks); err != nil {
			return fmt.Errorf("Format-G section verification failed: %w", err)
		}
	}
	return nil
}

// ValidateFormatGRecords verifies all Format-G control, manifest, section,
// replay-alias, and genesis records present in a native record slice,
// rejecting missing, extra, corrupt, reordered, or mismatched sections.
func ValidateFormatGRecords(records []driver.Record) error {
	g := newFormatGNativeRecords(0)
	for _, rec := range records {
		if rec.Kind != gedition.MarkerRecordKind || !rec.Ref.IsID() || !IsFormatGRecordID(rec.Ref.ID) {
			continue
		}
		if !rec.Ref.Branch.IsZero() {
			return fmt.Errorf("Format-G record %q must live on branch zero", rec.Ref.ID)
		}
		if err := g.addRecord(rec.Ref.ID, rec.Body); err != nil {
			return err
		}
	}
	return g.finalize()
}
