package sourceindex

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

func TestPropertyIndexKeyUsesCanonicalPredicateBytes(t *testing.T) {
	index := ontology.EdgePropertyIndex{Name: "scope_home", Property: "home"}
	link := driver.SourceLink{Kind: "scope", To: model.RefByID("project", model.Natural64(1)), Properties: model.LinkProperties{"home": json.RawMessage("true")}}
	key, found, err := PropertyIndexKey("scope", index, link)
	if err != nil || !found {
		t.Fatalf("property index key: found=%v err=%v", found, err)
	}
	want := []byte("scope\x00scope_home\x00properties.home\x00true")
	if !bytes.Equal(key, want) {
		t.Fatalf("key=%q want %q", key, want)
	}
	link.Properties = nil
	if key, found, err := PropertyIndexKey("scope", index, link); err != nil || found || key != nil {
		t.Fatalf("missing predicate: key=%q found=%v err=%v", key, found, err)
	}
}

func TestPropertyIndexKeyEvaluatesTypedPredicates(t *testing.T) {
	index := ontology.EdgePropertyIndex{Name: "scope_home", Key: []string{"source_ref"}, Predicate: map[string]any{"properties.home": true}, Include: []string{"target_ref"}}
	link := driver.SourceLink{Kind: "scope", To: model.RefByID("project", model.Natural64(1)), Properties: model.LinkProperties{"home": json.RawMessage("true")}}
	if _, found, err := PropertyIndexKey("scope", index, link); err != nil || !found {
		t.Fatalf("matching predicate: found=%v err=%v", found, err)
	}
	link.Properties["home"] = json.RawMessage("false")
	if _, found, err := PropertyIndexKey("scope", index, link); err != nil || found {
		t.Fatalf("nonmatching predicate: found=%v err=%v", found, err)
	}
}

func TestOverlayRemovesReplacedPropertyIndexRows(t *testing.T) {
	index := ontology.EdgePropertyIndex{Name: "scope_home", Property: "home"}
	link := driver.SourceLink{Kind: "scope", To: model.RefByID("project", model.Natural64(1)), Properties: model.LinkProperties{"home": json.RawMessage("true")}}
	key, found, err := PropertyIndexKey("scope", index, link)
	if err != nil || !found {
		t.Fatal(err)
	}
	overlay := Overlay{}
	overlay.SetPropertyIndexes(map[string][]ontology.EdgePropertyIndex{"scope": {index}})
	overlay.Replace("source", &Declaration{Links: []driver.SourceLink{link}})
	if got := overlay.PropertySources("scope", index.Name, string(key)); len(got) != 1 || got[0] != "source" {
		t.Fatalf("property rows=%v", got)
	}
	overlay.Replace("source", nil)
	if got := overlay.PropertySources("scope", index.Name, string(key)); len(got) != 0 {
		t.Fatalf("stale property rows=%v", got)
	}
}

func TestPropertyIndexKeyRejectsNonCanonicalPredicate(t *testing.T) {
	index := ontology.EdgePropertyIndex{Name: "scope_home", Property: "home"}
	link := driver.SourceLink{Kind: "scope", To: model.RefByID("project", model.Natural64(1)), Properties: model.LinkProperties{"home": json.RawMessage(`{"b":2,"a":1}`)}}
	if _, _, err := PropertyIndexKey("scope", index, link); err == nil {
		t.Fatal("accepted noncanonical predicate")
	}
}

func TestOverlayPropertyIndexUpdatesAndRemovesSources(t *testing.T) {
	index := ontology.EdgePropertyIndex{Name: "scope_home", Property: "home"}
	target := model.RefByID("project", model.Natural64(1))
	link := driver.SourceLink{Kind: "scope", To: target, Properties: model.LinkProperties{"home": json.RawMessage("true")}}
	key, found, err := PropertyIndexKey(link.Kind, index, link)
	if err != nil || !found {
		t.Fatalf("property index key: found=%v err=%v", found, err)
	}
	overlay := Overlay{}
	overlay.SetPropertyIndexes(map[string][]ontology.EdgePropertyIndex{"scope": {index}})
	overlay.Replace("source", &Declaration{Graph: true, Links: []driver.SourceLink{link}})
	if got := overlay.PropertySources("scope", index.Name, string(key)); len(got) != 1 || got[0] != "source" {
		t.Fatalf("property sources after insert: %v", got)
	}
	overlay.Replace("source", nil)
	if got := overlay.PropertySources("scope", index.Name, string(key)); len(got) != 0 {
		t.Fatalf("property sources retained after removal: %v", got)
	}
}
