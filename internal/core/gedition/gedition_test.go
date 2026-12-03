package gedition

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

func testHex(ch byte) string {
	return strings.Repeat(string(ch), 64)
}

func validMigratedMarker() Marker {
	return Marker{
		StoreID:                     "store-alpha",
		Incarnation:                 "inc-001",
		Edition:                     EditionG,
		SourceEdition:               SourceEditionD,
		Genesis:                     false,
		PredecessorRMarkerDigest:    testHex('a'),
		PredecessorHead:             model.Natural64(42),
		EnvelopeDigest:              testHex('b'),
		CompilationDigest:           testHex('c'),
		SourceSnapshotDigest:        testHex('d'),
		EnvelopeJSON:                json.RawMessage(`{"format":"plug.ontology/2","base":{"format":"plug.ontology/2"}}`),
		SourcePhysicalGen:           1,
		TargetPhysicalGen:           2,
		LegacyGateIndicatorsEnabled: true,
		IdentitySealed:              false,
	}
}

func validGenesisMarker() Marker {
	return Marker{
		StoreID:           "store-genesis",
		Incarnation:       "inc-gen-1",
		Edition:           EditionG,
		SourceEdition:     SourceEditionG,
		Genesis:           true,
		EnvelopeDigest:    testHex('1'),
		CompilationDigest: testHex('2'),
		EnvelopeJSON:      json.RawMessage(`{"format":"plug.ontology/2","base":{"format":"plug.ontology/2"}}`),
		SourcePhysicalGen: 0,
		TargetPhysicalGen: 1,
		IdentitySealed:    false,
	}
}

func TestMarkerRoundTripAndValidateGOnly(t *testing.T) {
	for _, tc := range []struct {
		name   string
		marker Marker
	}{
		{"migrated", validMigratedMarker()},
		{"genesis", validGenesisMarker()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := EncodeMarker(tc.marker)
			if err != nil {
				t.Fatalf("EncodeMarker: %v", err)
			}
			got, err := DecodeMarkerGOnly(raw)
			if err != nil {
				t.Fatalf("DecodeMarkerGOnly: %v", err)
			}
			d1, err := tc.marker.Digest()
			if err != nil {
				t.Fatalf("Digest: %v", err)
			}
			d2, err := got.Digest()
			if err != nil {
				t.Fatalf("got Digest: %v", err)
			}
			if d1 != d2 {
				t.Fatalf("digest mismatch: %s vs %s", d1, d2)
			}
		})
	}

	// IdentitySealed == true MUST be rejected by ValidateGOnly and DecodeMarkerGOnly.
	sealed := validMigratedMarker()
	sealed.IdentitySealed = true
	if err := sealed.Validate(); err != nil {
		t.Fatalf("Validate should allow structurally valid sealed marker: %v", err)
	}
	if err := sealed.ValidateGOnly(); err == nil {
		t.Fatal("ValidateGOnly accepted IdentitySealed=true")
	}
	raw, err := EncodeMarker(sealed)
	if err != nil {
		t.Fatalf("EncodeMarker(sealed): %v", err)
	}
	if _, err := DecodeMarkerGOnly(raw); err == nil {
		t.Fatal("DecodeMarkerGOnly accepted IdentitySealed=true")
	}

	// Invalid variants must fail.
	badCases := []struct {
		name   string
		mutate func(*Marker)
	}{
		{"wrong edition", func(m *Marker) { m.Edition = EditionR }},
		{"bad source edition", func(m *Marker) { m.SourceEdition = "Z9" }},
		{"genesis with predecessor digest", func(m *Marker) {
			*m = validGenesisMarker()
			m.PredecessorRMarkerDigest = testHex('a')
		}},
		{"genesis with non-G source edition", func(m *Marker) {
			*m = validGenesisMarker()
			m.SourceEdition = SourceEditionD
		}},
		{"migrated missing predecessor digest", func(m *Marker) { m.PredecessorRMarkerDigest = "" }},
		{"migrated missing predecessor head", func(m *Marker) { m.PredecessorHead = "" }},
		{"target gen <= source gen", func(m *Marker) { m.TargetPhysicalGen = m.SourcePhysicalGen }},
		{"bad envelope digest", func(m *Marker) { m.EnvelopeDigest = "short" }},
		{"bad envelope json", func(m *Marker) { m.EnvelopeJSON = json.RawMessage(`[]`) }},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			m := validMigratedMarker()
			tc.mutate(&m)
			if err := m.Validate(); err == nil {
				t.Fatalf("expected validation error for %s", tc.name)
			}
		})
	}
}

func TestSelectionRecordAtomicFileAndStates(t *testing.T) {
	now := time.Date(2026, 12, 3, 21, 0, 0, 123456000, time.UTC)
	rec := SelectionRecord{
		SwitchID:       "sw-001",
		State:          SelectionStatePrepared,
		OldTargetID:    "sqlite:/old.db",
		NewTargetID:    "sqlite:/new.db",
		OriginStoreID:  "store-alpha",
		Head:           model.Natural64(100),
		PolicyDigest:   testHex('1'),
		ManifestDigest: testHex('2'),
		UpdatedAt:      now,
	}
	if rec.AllowsWritableLease() {
		t.Fatal("prepared state must not allow writable lease")
	}
	rec.State = SelectionStateOldFenced
	if rec.AllowsWritableLease() {
		t.Fatal("old_fenced state must not allow writable lease")
	}
	rec.State = SelectionStateSelected
	if !rec.AllowsWritableLease() {
		t.Fatal("selected state must allow writable lease")
	}

	path := filepath.Join(t.TempDir(), "nested", "selection.json")
	if err := WriteSelectionFile(path, rec); err != nil {
		t.Fatalf("WriteSelectionFile: %v", err)
	}
	got, err := ReadSelectionFile(path)
	if err != nil {
		t.Fatalf("ReadSelectionFile: %v", err)
	}
	if got.SwitchID != rec.SwitchID || got.State != rec.State || !got.UpdatedAt.Equal(rec.UpdatedAt) {
		t.Fatalf("round-trip mismatch: got %+v, want %+v", got, rec)
	}

	// Reject same old/new target or unknown state.
	bad := rec
	bad.NewTargetID = bad.OldTargetID
	if err := bad.Validate(); err == nil {
		t.Fatal("accepted identical old/new targets")
	}
	bad = rec
	bad.State = "active"
	if err := bad.Validate(); err == nil {
		t.Fatal("accepted invalid state")
	}
}

func makeChangeEntry(ord uint64, key string, events int) ChangeEntry {
	var evs []PrivateEventDescriptor
	for i := 0; i < events; i++ {
		evs = append(evs, PrivateEventDescriptor{
			DescriptorOrdinal: uint32(i),
			Family:            "format_g_row",
			Version:           1,
			EventType:         "row.migrated",
			Payload:           json.RawMessage(`{"ok":true}`),
		})
	}
	return ChangeEntry{
		Ordinal:           ord,
		OriginStore:       "store-alpha",
		OriginIncarnation: "inc-001",
		OriginRevision:    model.Natural64(10),
		RefArm:            "id",
		Kind:              "bead",
		Key:               key,
		Branch:            model.Natural64(0),
		PrevVersionRev:    model.Natural64(9),
		FinalVersionRev:   model.Natural64(10),
		BeforeSHA256:      testHex('a'),
		AfterSHA256:       testHex('b'),
		TouchedPaths:      []string{"status"},
		EffectType:        "materialize",
		Events:            evs,
	}
}

func TestManifestAndSectionsVerification(t *testing.T) {
	e0 := makeChangeEntry(0, "0000000001", 1)
	e1 := makeChangeEntry(1, "0000000002", 2)
	e2 := makeChangeEntry(2, "0000000003", 0)
	e3 := makeChangeEntry(3, "0000000004", 1)

	d0, b0, err := BuildSectionChunk("row_run", 1, []ChangeEntry{e0, e1})
	if err != nil {
		t.Fatalf("BuildSectionChunk 0: %v", err)
	}
	d1, b1, err := BuildSectionChunk("row_run", 1, []ChangeEntry{e2, e3})
	if err != nil {
		t.Fatalf("BuildSectionChunk 1: %v", err)
	}

	manifest := SwitchManifest{
		SwitchID:                "sw-001",
		OriginStoreID:           "store-alpha",
		OriginIncarnation:       "inc-001",
		OriginRevision:          model.Natural64(10),
		SourcePhysicalGen:       1,
		TargetPhysicalGen:       2,
		PredecessorMarkerDigest: testHex('a'),
		EnvelopeDigest:          testHex('b'),
		CompilationDigest:       testHex('c'),
		TotalRows:               4,
		TotalEvents:             4,
		TotalEncodedBytes:       uint64(len(b0) + len(b1)),
		Sections:                []SectionDescriptor{d0, d1},
	}

	rawManifest, err := EncodeSwitchManifest(manifest)
	if err != nil {
		t.Fatalf("EncodeSwitchManifest: %v", err)
	}
	decoded, err := DecodeSwitchManifest(rawManifest)
	if err != nil {
		t.Fatalf("DecodeSwitchManifest: %v", err)
	}
	if err := VerifyManifestAndSections(*decoded, [][]byte{b0, b1}); err != nil {
		t.Fatalf("VerifyManifestAndSections valid: %v", err)
	}

	// Missing section.
	if err := VerifyManifestAndSections(*decoded, [][]byte{b0}); err == nil {
		t.Fatal("accepted missing section")
	}
	// Corrupt section bytes.
	corrupt := bytes.Clone(b1)
	corrupt[len(corrupt)-1] ^= 0x01
	if err := VerifyManifestAndSections(*decoded, [][]byte{b0, corrupt}); err == nil {
		t.Fatal("accepted corrupt section")
	}
	// Reordered chunks against manifest.
	if err := VerifyManifestAndSections(*decoded, [][]byte{b1, b0}); err == nil {
		t.Fatal("accepted reordered section chunks")
	}
	// Reordered descriptors in manifest.
	reorderedManifest := manifest
	reorderedManifest.Sections = []SectionDescriptor{d1, d0}
	if err := VerifyManifestAndSections(reorderedManifest, [][]byte{b1, b0}); err == nil {
		t.Fatal("accepted reordered descriptors")
	}
	// Overlapping key ranges across sections.
	dupKeyEntry := makeChangeEntry(2, "0000000002", 0)
	dOverlap, bOverlap, err := BuildSectionChunk("row_run", 1, []ChangeEntry{dupKeyEntry})
	if err != nil {
		t.Fatalf("BuildSectionChunk overlap: %v", err)
	}
	overlapManifest := manifest
	overlapManifest.Sections = []SectionDescriptor{d0, dOverlap}
	overlapManifest.TotalRows = 3
	overlapManifest.TotalEvents = 3
	overlapManifest.TotalEncodedBytes = uint64(len(b0) + len(bOverlap))
	if err := VerifyManifestAndSections(overlapManifest, [][]byte{b0, bOverlap}); err == nil {
		t.Fatal("accepted overlapping sections")
	}
	// Duplicate ordinal across sections.
	dupOrdEntry := makeChangeEntry(1, "0000000005", 0)
	dDupOrd, bDupOrd, err := BuildSectionChunk("row_run", 1, []ChangeEntry{dupOrdEntry})
	if err != nil {
		t.Fatalf("BuildSectionChunk dupOrd: %v", err)
	}
	dupOrdManifest := manifest
	dupOrdManifest.Sections = []SectionDescriptor{d0, dDupOrd}
	dupOrdManifest.TotalRows = 3
	dupOrdManifest.TotalEvents = 3
	dupOrdManifest.TotalEncodedBytes = uint64(len(b0) + len(bDupOrd))
	if err := VerifyManifestAndSections(dupOrdManifest, [][]byte{b0, bDupOrd}); err == nil {
		t.Fatal("accepted duplicate ordinal across sections")
	}
	// Over-cap row count (> SectionMaxRows).
	tooMany := make([]ChangeEntry, SectionMaxRows+1)
	for i := range tooMany {
		tooMany[i] = makeChangeEntry(uint64(i), fmt.Sprintf("%010d", i), 0)
	}
	if _, _, err := BuildSectionChunk("row_run", 1, tooMany); err == nil {
		t.Fatal("accepted over-cap row count")
	}
}

func TestDualKeyReplayAlias(t *testing.T) {
	now := time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC)
	alias := DualKeyReplayAlias{
		OldScopeKey:    "legacy-proj",
		NewScopeKey:    "project/0000000001",
		PrincipalKind:  "anonymous",
		PrincipalID:    "anonymous",
		AnonymousAgent: "agent-a",
		Method:         "bead.close",
		CallerKey:      "key-123",
		RequestHash:    testHex('e'),
		Incarnation:    "inc-001",
		ExpiresAt:      now,
		ResponseBytes:  json.RawMessage(`{"revision":"7"}`),
		OriginRevision: model.Natural64(7),
		LineageDigest:  testHex('f'),
	}
	raw, err := EncodeDualKeyReplayAlias(alias)
	if err != nil {
		t.Fatalf("EncodeDualKeyReplayAlias: %v", err)
	}
	got, err := DecodeDualKeyReplayAlias(raw)
	if err != nil {
		t.Fatalf("DecodeDualKeyReplayAlias: %v", err)
	}
	if got.AnonymousAgent != "agent-a" || got.NewScopeKey != alias.NewScopeKey {
		t.Fatalf("unexpected decoded alias: %+v", got)
	}

	// Non-anonymous principal MUST NOT carry anonymousAgent.
	bad := alias
	bad.PrincipalKind = "user"
	bad.PrincipalID = "u-1"
	if err := bad.Validate(); err == nil {
		t.Fatal("accepted anonymousAgent on non-anonymous principal")
	}
	bad.AnonymousAgent = ""
	if err := bad.Validate(); err != nil {
		t.Fatalf("expected valid user alias without anonymousAgent: %v", err)
	}
}

func TestGenesisReceipt(t *testing.T) {
	g := GenesisReceipt{
		StoreID:                "store-gen",
		Incarnation:            "inc-1",
		PublishedProfile:       "generalized-g-only/v1",
		Preset:                 "beads",
		OntologyDigest:         testHex('1'),
		PredecessorR:           GenesisPredecessorEmpty,
		FormatGMarkerDigest:    testHex('2'),
		RequestKey:             "init-01",
		ConnectionInstructions: "plug --store /tmp/db",
	}
	d, err := g.ComputeGenesisDigest()
	if err != nil {
		t.Fatalf("ComputeGenesisDigest: %v", err)
	}
	g.GenesisDigest = d
	raw, err := EncodeGenesisReceipt(g)
	if err != nil {
		t.Fatalf("EncodeGenesisReceipt: %v", err)
	}
	got, err := DecodeGenesisReceipt(raw)
	if err != nil {
		t.Fatalf("DecodeGenesisReceipt: %v", err)
	}
	if got.GenesisDigest != d || got.Preset != "beads" {
		t.Fatalf("round-trip mismatch: %+v", got)
	}

	// Non-empty non-"none" PredecessorR must be rejected.
	bad := g
	bad.PredecessorR = testHex('a')
	if err := bad.Validate(); err == nil {
		t.Fatal("accepted non-empty predecessorR on genesis receipt")
	}
}

func TestManagementTargetStrictJSON(t *testing.T) {
	base, err := DecodeManagementTarget([]byte(`{"kind":"base"}`))
	if err != nil {
		t.Fatalf("base decode: %v", err)
	}
	if base.Kind != TargetKindBase || base.Scope != nil || base.CanonicalKey() != "" {
		t.Fatalf("unexpected base target: %+v", base)
	}
	scoped, err := DecodeManagementTarget([]byte(`{"kind":"scope","scope":{"type":"project","id":"0000000001"}}`))
	if err != nil {
		t.Fatalf("scope decode: %v", err)
	}
	if scoped.Kind != TargetKindScope || scoped.Scope == nil || scoped.CanonicalKey() != "project/0000000001" {
		t.Fatalf("unexpected scoped target: %+v", scoped)
	}
	roundTrip, err := json.Marshal(scoped)
	if err != nil {
		t.Fatalf("Marshal scoped: %v", err)
	}
	if _, err := DecodeManagementTarget(roundTrip); err != nil {
		t.Fatalf("round-trip decode: %v", err)
	}

	refused := []struct {
		name string
		raw  string
	}{
		{"missing kind", `{}`},
		{"unknown kind", `{"kind":"global"}`},
		{"mixed base with scope", `{"kind":"base","scope":{"type":"project","id":"0000000001"}}`},
		{"mixed base with null scope", `{"kind":"base","scope":null}`},
		{"scope missing scope field", `{"kind":"scope"}`},
		{"scope null", `{"kind":"scope","scope":null}`},
		{"scope missing type", `{"kind":"scope","scope":{"id":"0000000001"}}`},
		{"scope missing id", `{"kind":"scope","scope":{"type":"project"}}`},
		{"scope empty id", `{"kind":"scope","scope":{"type":"project","id":""}}`},
		{"scope with slug", `{"kind":"scope","scope":{"type":"project","id":"0000000001","slug":"my-proj"}}`},
		{"scope slug only", `{"kind":"scope","scope":{"type":"project","slug":"my-proj"}}`},
		{"unknown top field", `{"kind":"base","extra":1}`},
		{"unknown scope field", `{"kind":"scope","scope":{"type":"project","id":"0000000001","extra":true}}`},
		{"duplicate key", `{"kind":"base","kind":"base"}`},
		{"wrong case key", `{"Kind":"base"}`},
		{"trailing json", `{"kind":"base"}{}`},
	}
	for _, tc := range refused {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := DecodeManagementTarget([]byte(tc.raw)); err == nil {
				t.Fatalf("expected refusal for %s (%s)", tc.name, tc.raw)
			}
		})
	}
}

type fakePointReader struct {
	records map[string]driver.Record
}

func (f fakePointReader) Get(_ context.Context, refs []model.Ref) ([]driver.Record, error) {
	var out []driver.Record
	for _, ref := range refs {
		if rec, ok := f.records[ref.ID]; ok {
			out = append(out, rec)
		}
	}
	return out, nil
}

func TestReaderHelpers(t *testing.T) {
	ctx := context.Background()
	empty := fakePointReader{records: map[string]driver.Record{}}
	if m, ok, err := ReadMarker(ctx, empty); err != nil || ok || m != nil {
		t.Fatalf("empty ReadMarker = (%v, %v, %v)", m, ok, err)
	}
	if m, ok, err := ReadManifest(ctx, empty); err != nil || ok || m != nil {
		t.Fatalf("empty ReadManifest = (%v, %v, %v)", m, ok, err)
	}
	if g, ok, err := ReadGenesisReceipt(ctx, empty); err != nil || ok || g != nil {
		t.Fatalf("empty ReadGenesisReceipt = (%v, %v, %v)", g, ok, err)
	}

	marker := validGenesisMarker()
	markerBody, _ := EncodeMarker(marker)
	g := GenesisReceipt{
		StoreID:             marker.StoreID,
		Incarnation:         marker.Incarnation,
		PublishedProfile:    "generalized-g-only/v1",
		OntologyDigest:      marker.EnvelopeDigest,
		PredecessorR:        GenesisPredecessorEmpty,
		FormatGMarkerDigest: testHex('9'),
	}
	g.GenesisDigest, _ = g.ComputeGenesisDigest()
	gBody, _ := EncodeGenesisReceipt(g)

	d0, b0, _ := BuildSectionChunk("row_run", 1, []ChangeEntry{makeChangeEntry(0, "0000000001", 1)})
	manifest := SwitchManifest{
		SwitchID:          "sw-1",
		OriginStoreID:     marker.StoreID,
		OriginIncarnation: marker.Incarnation,
		OriginRevision:    model.Natural64(1),
		SourcePhysicalGen: 0,
		TargetPhysicalGen: 1,
		EnvelopeDigest:    marker.EnvelopeDigest,
		CompilationDigest: marker.CompilationDigest,
		TotalRows:         1,
		TotalEvents:       1,
		TotalEncodedBytes: uint64(len(b0)),
		Sections:          []SectionDescriptor{d0},
	}
	manifestBody, _ := EncodeSwitchManifest(manifest)

	reader := fakePointReader{records: map[string]driver.Record{
		MarkerID:         {Ref: MarkerRef(), Kind: MarkerRecordKind, Body: markerBody},
		ManifestID:       {Ref: ManifestRef(), Kind: MarkerRecordKind, Body: manifestBody},
		GenesisReceiptID: {Ref: GenesisReceiptRef(), Kind: MarkerRecordKind, Body: gBody},
	}}

	if m, ok, err := ReadMarkerGOnly(ctx, reader); err != nil || !ok || m.StoreID != marker.StoreID {
		t.Fatalf("ReadMarkerGOnly = (%+v, %v, %v)", m, ok, err)
	}
	if mf, ok, err := ReadManifest(ctx, reader); err != nil || !ok || mf.SwitchID != "sw-1" {
		t.Fatalf("ReadManifest = (%+v, %v, %v)", mf, ok, err)
	}
	if gr, ok, err := ReadGenesisReceipt(ctx, reader); err != nil || !ok || gr.GenesisDigest != g.GenesisDigest {
		t.Fatalf("ReadGenesisReceipt = (%+v, %v, %v)", gr, ok, err)
	}

	// Sealed marker rejected by ReadMarkerGOnly.
	sealed := marker
	sealed.IdentitySealed = true
	sealedBody, _ := EncodeMarker(sealed)
	reader.records[MarkerID] = driver.Record{Ref: MarkerRef(), Kind: MarkerRecordKind, Body: sealedBody}
	if _, _, err := ReadMarkerGOnly(ctx, reader); err == nil {
		t.Fatal("ReadMarkerGOnly accepted identitySealed=true")
	}
	if m, ok, err := ReadMarker(ctx, reader); err != nil || !ok || !m.IdentitySealed {
		t.Fatalf("ReadMarker should still decode sealed marker: (%+v, %v, %v)", m, ok, err)
	}

	// Wrong record kind rejected.
	reader.records[MarkerID] = driver.Record{Ref: MarkerRef(), Kind: "bead", Body: markerBody}
	if _, _, err := ReadMarker(ctx, reader); err == nil {
		t.Fatal("ReadMarker accepted wrong record kind")
	}
}
