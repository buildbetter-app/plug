package dumpformat

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/gedition"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

func sha256HexTest(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func makeFormatGSwitchRecords(t *testing.T) []driver.Record {
	t.Helper()
	preset := ontology.BeadsPresetDocument()
	envBytes, err := json.Marshal(struct {
		Format string          `json:"format"`
		Base   json.RawMessage `json:"base"`
	}{Format: "plug.ontology/2", Base: json.RawMessage(preset)})
	if err != nil {
		t.Fatal(err)
	}
	envDigest := sha256HexTest(envBytes)
	compDigest := sha256HexTest([]byte("compiled:" + envDigest))
	predDigest := sha256HexTest([]byte("predecessor-r-marker"))

	entry := gedition.ChangeEntry{
		Ordinal:           0,
		OriginStore:       "store-g-1",
		OriginIncarnation: "inc-1",
		OriginRevision:    model.Natural64(5),
		RefArm:            "id",
		Kind:              "item",
		Key:               "item-001",
		Branch:            model.Natural64(0),
		PrevVersionRev:    model.Natural64(4),
		FinalVersionRev:   model.Natural64(5),
		BeforeSHA256:      sha256HexTest([]byte(`{"before":1}`)),
		AfterSHA256:       sha256HexTest([]byte(`{"after":2}`)),
		EffectType:        "rewrite",
	}
	secDesc, secBytes, err := gedition.BuildSectionChunk("row_run", 1, []gedition.ChangeEntry{entry})
	if err != nil {
		t.Fatal(err)
	}
	manifest := gedition.SwitchManifest{
		SwitchID:                "sw-dump-1",
		OriginStoreID:           "store-g-1",
		OriginIncarnation:       "inc-1",
		OriginRevision:          model.Natural64(5),
		SourcePhysicalGen:       0,
		TargetPhysicalGen:       1,
		PredecessorMarkerDigest: predDigest,
		EnvelopeDigest:          envDigest,
		CompilationDigest:       compDigest,
		TotalRows:               1,
		TotalEvents:             0,
		TotalEncodedBytes:       uint64(len(secBytes)),
		Sections:                []gedition.SectionDescriptor{secDesc},
	}
	manifestBytes, err := gedition.EncodeSwitchManifest(manifest)
	if err != nil {
		t.Fatal(err)
	}
	marker := gedition.Marker{
		StoreID:                  "store-g-1",
		Incarnation:              "inc-1",
		Edition:                  gedition.EditionG,
		SourceEdition:            gedition.SourceEditionN,
		Genesis:                  false,
		PredecessorRMarkerDigest: predDigest,
		PredecessorHead:          model.Natural64(4),
		EnvelopeDigest:           envDigest,
		CompilationDigest:        compDigest,
		SourceSnapshotDigest:     envDigest,
		EnvelopeJSON:             envBytes,
		SourcePhysicalGen:        0,
		TargetPhysicalGen:        1,
		IdentitySealed:           false,
	}
	markerBytes, err := gedition.EncodeMarker(marker)
	if err != nil {
		t.Fatal(err)
	}
	alias := gedition.DualKeyReplayAlias{
		OldScopeKey:    `["user:alice","","bead.create","k1"]`,
		NewScopeKey:    `["user:alice","","node.create","k1"]`,
		PrincipalKind:  "user",
		PrincipalID:    "user:alice",
		Method:         "bead.create",
		CallerKey:      "k1",
		RequestHash:    sha256HexTest([]byte("req-1")),
		Incarnation:    "inc-1",
		ExpiresAt:      time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC),
		ResponseBytes:  json.RawMessage(`{"revision":"4"}`),
		OriginRevision: model.Natural64(4),
		LineageDigest:  sha256HexTest([]byte("lineage-1")),
	}
	aliasBytes, err := gedition.EncodeDualKeyReplayAlias(alias)
	if err != nil {
		t.Fatal(err)
	}

	return []driver.Record{
		{Ref: gedition.MarkerRef(), Kind: gedition.MarkerRecordKind, Revision: model.Natural64(5), Body: markerBytes},
		{Ref: gedition.ManifestRef(), Kind: gedition.MarkerRecordKind, Revision: model.Natural64(5), Body: manifestBytes},
		{Ref: gedition.SectionRef(secDesc.SectionID()), Kind: gedition.MarkerRecordKind, Revision: model.Natural64(5), Body: secBytes},
		{Ref: gedition.ReplayAliasRef(sha256HexTest([]byte(alias.OldScopeKey))), Kind: gedition.MarkerRecordKind, Revision: model.Natural64(5), Body: aliasBytes},
	}
}

func TestValidateFormatGRecordsValidAndTamperRejection(t *testing.T) {
	valid := makeFormatGSwitchRecords(t)

	// 1. Valid switched Format-G record set passes cleanly.
	if err := ValidateFormatGRecords(valid); err != nil {
		t.Fatalf("ValidateFormatGRecords valid: %v", err)
	}

	// 2. Missing referenced section MUST fail closed!
	missingSection := []driver.Record{valid[0], valid[1], valid[3]}
	if err := ValidateFormatGRecords(missingSection); err == nil {
		t.Fatal("expected error when referenced Format-G section is missing")
	}

	// 3. Tampered section bytes MUST fail closed!
	tampered := append([]driver.Record(nil), valid...)
	tampered[2].Body = []byte(`{"corrupt":true}`)
	if err := ValidateFormatGRecords(tampered); err == nil {
		t.Fatal("expected error when Format-G section bytes are tampered")
	}

	// 4. Extra unreferenced section MUST fail closed!
	extra := append(append([]driver.Record(nil), valid...), driver.Record{
		Ref:      gedition.SectionRef("row_run/v1/" + sha256HexTest([]byte("extra")) + "/12"),
		Kind:     gedition.MarkerRecordKind,
		Revision: model.Natural64(5),
		Body:     valid[2].Body,
	})
	if err := ValidateFormatGRecords(extra); err == nil {
		t.Fatal("expected error when extra unreferenced Format-G section is present")
	}

	// 5. IdentitySealed=true marker MUST fail closed on G-without-I validator!
	sealedRecs := append([]driver.Record(nil), valid...)
	var m gedition.Marker
	if err := json.Unmarshal(sealedRecs[0].Body, &m); err != nil {
		t.Fatal(err)
	}
	m.IdentitySealed = true
	rawSealed, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	sealedRecs[0].Body = rawSealed
	if err := ValidateFormatGRecords(sealedRecs); err == nil {
		t.Fatal("expected error when IdentitySealed=true on Format-G dump")
	}
}
