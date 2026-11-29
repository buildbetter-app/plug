package wire

import (
	"encoding/json"
	"testing"
)

func TestBeadLinkPropertiesAreOptionalAndReachableOnTheWire(t *testing.T) {
	catalog, err := DefaultCatalog()
	if err != nil {
		t.Fatal(err)
	}
	desc, ok := catalog.Descriptor("bead.link")
	if !ok {
		t.Fatal("bead.link descriptor missing")
	}
	valid := []byte(`{"from":{"id":"a"},"to":{"id":"b"},"kind":"scope","properties":{"home":true,"role":"owner","nested":{"n":1}}}`)
	if err := catalog.ValidateParams(desc, valid); err != nil {
		t.Fatalf("typed link properties rejected by catalog: %v", err)
	}
	omitted := []byte(`{"from":{"id":"a"},"to":{"id":"b"},"kind":"scope"}`)
	if err := catalog.ValidateParams(desc, omitted); err != nil {
		t.Fatalf("omitted properties changed legacy admission: %v", err)
	}
	unknown := []byte(`{"from":{"id":"a"},"to":{"id":"b"},"kind":"scope","propertyz":{}}`)
	if err := catalog.ValidateParams(desc, unknown); err == nil {
		t.Fatal("unknown link parameter accepted")
	}
	var value map[string]any
	if err := json.Unmarshal(valid, &value); err != nil || value["properties"] == nil {
		t.Fatal("test wire payload is not JSON object with properties")
	}
}
