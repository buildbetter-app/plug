package restore

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

func TestRebindNativeSourcePlaneRecordMutatesPublishedBody(t *testing.T) {
	binding := driver.SourcePlaneCommitBindingV1{
		Version:         driver.SourcePlaneCommitVersionV1,
		JointPlanDigest: strings.Repeat("a", 64),
		RequestHash:     strings.Repeat("b", 64),
		StoreID:         "store-1",
		Incarnation:     "source-incarnation",
		Revision:        7,
		Providers: []driver.SourcePlaneProviderCommitV1{{Origin: driver.SourcePlaneOriginBindingV1{
			Incarnation: "source-incarnation",
		}}},
	}
	body, err := json.Marshal(binding)
	if err != nil {
		t.Fatal(err)
	}
	records := []driver.Record{{Ref: model.RefByID(driver.SourcePlaneCommitRecordID, 0), Kind: "instance_config", Body: body}}
	if err := rebindNativeReverseEvidence(records, "target-incarnation"); err != nil {
		t.Fatal(err)
	}
	var got driver.SourcePlaneCommitBindingV1
	if err := json.Unmarshal(records[0].Body, &got); err != nil {
		t.Fatal(err)
	}
	if got.Incarnation != "target-incarnation" || got.Revision != 1 || len(got.Providers) != 1 || got.Providers[0].Origin.Incarnation != "target-incarnation" {
		t.Fatalf("source-plane record was not rebound: %+v", got)
	}
}

func TestNativeIdentityArchivePreservesRetirementsAndRefusesHeadRestore(t *testing.T) {
	rows := []driver.DerivedRow{{Key: "identity/v1/counter/", Value: []byte{0, 0, 0, 0, 0, 0, 0, 8}}}
	names := map[string]driver.NameReservation{
		"item-1":  {Kind: driver.NameID, ID: "item-1", From: "1", CurrentSlug: "active"},
		"retired": {Kind: driver.NameSlug, ID: "item-1", From: "2", Retired: "4"},
		"active":  {Kind: driver.NameSlug, ID: "item-1", From: "4"},
	}
	for name, claim := range names {
		raw, err := json.Marshal(claim)
		if err != nil {
			t.Fatal(err)
		}
		rows = append(rows, driver.DerivedRow{Key: driver.NameRegistryKey(name).Key, Value: raw})
	}
	slices.SortFunc(rows, func(a, b driver.DerivedRow) int { return strings.Compare(a.Key, b.Key) })
	raw, err := encodeIdentityArchive(rows, "5")
	if err != nil {
		t.Fatal(err)
	}
	var decoded []driver.DerivedRow
	if err := json.Unmarshal(raw, &decoded); err != nil || len(decoded) != len(rows) {
		t.Fatalf("decoded %s: %v", raw, err)
	}
	for i, row := range rows {
		if decoded[i].Key != row.Key || !bytes.Equal(decoded[i].Value, row.Value) {
			t.Fatalf("lost identity bytes for %q", row.Key)
		}
	}
	if _, err := encodeIdentityArchive(rows, "3"); err == nil {
		t.Fatal("dump accepted a future retirement")
	}
	if err := checkIdentityRestore([]driver.Record{{Ref: model.Ref{ID: "item-1"}, Kind: "bead", Body: json.RawMessage(`{"id":"item-1","name":"Item","slug":"new"}`)}}); err == nil {
		t.Fatal("head restore admitted identity without exact migration history")
	}
	if err := checkIdentityRestore([]driver.Record{{Ref: model.Ref{ID: "item-1"}, Kind: "bead", Body: json.RawMessage(`{"id":"item-1","fields":{"title":"Item"}}`)}}); err != nil {
		t.Fatal(err)
	}
}
