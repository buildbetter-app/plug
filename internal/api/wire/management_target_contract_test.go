package wire

import (
	"fmt"
	"testing"
)

func TestOntologyManagementTargetWireSchema(t *testing.T) {
	defaultCat, err := DefaultCatalog()
	if err != nil {
		t.Fatal(err)
	}
	nodeCat, err := NodeCatalog()
	if err != nil {
		t.Fatal(err)
	}
	catalogs := []struct {
		name string
		cat  *Catalog
	}{
		{"default", defaultCat},
		{"node", nodeCat},
	}

	methods := []struct {
		name  string
		extra string
	}{
		{"ontology.get", ""},
		{"ontology.describe", ""},
		{"ontology.schema", `,"type":"issue"`},
		{"ontology.check", ""},
		{"ontology.plan", `,"document":{"types":{}}`},
		{"ontology.history", ""},
		{"ontology.diff", `,"fromRevision":1,"toRevision":2`},
	}

	validTargets := []struct {
		name   string
		target string
	}{
		{"base", `{"kind":"base"}`},
		{"scope", `{"kind":"scope","scope":{"type":"project","id":"0000000001"}}`},
	}

	invalidTargets := []struct {
		name   string
		target string
	}{
		{"null", `null`},
		{"empty_object", `{}`},
		{"unknown_kind", `{"kind":"global"}`},
		{"base_with_scope", `{"kind":"base","scope":{"type":"project","id":"0000000001"}}`},
		{"base_with_null_scope", `{"kind":"base","scope":null}`},
		{"base_with_unknown_field", `{"kind":"base","extra":true}`},
		{"scope_missing_scope", `{"kind":"scope"}`},
		{"scope_null", `{"kind":"scope","scope":null}`},
		{"scope_missing_type", `{"kind":"scope","scope":{"id":"0000000001"}}`},
		{"scope_missing_id", `{"kind":"scope","scope":{"type":"project"}}`},
		{"scope_empty_type", `{"kind":"scope","scope":{"type":"","id":"0000000001"}}`},
		{"scope_empty_id", `{"kind":"scope","scope":{"type":"project","id":""}}`},
		{"scope_with_slug", `{"kind":"scope","scope":{"type":"project","id":"0000000001","slug":"my-proj"}}`},
		{"scope_slug_only", `{"kind":"scope","scope":{"type":"project","slug":"my-proj"}}`},
		{"scope_unknown_member", `{"kind":"scope","scope":{"type":"project","id":"0000000001","extra":1}}`},
		{"scope_top_unknown_member", `{"kind":"scope","scope":{"type":"project","id":"0000000001"},"extra":1}`},
	}

	for _, cat := range catalogs {
		for _, m := range methods {
			desc, ok := cat.cat.Descriptor(m.name)
			if !ok {
				t.Fatalf("%s catalog missing %s", cat.name, m.name)
			}
			for _, tc := range validTargets {
				t.Run(fmt.Sprintf("%s/%s/valid/%s", cat.name, m.name, tc.name), func(t *testing.T) {
					raw := fmt.Sprintf(`{"target":%s%s}`, tc.target, m.extra)
					if err := cat.cat.ValidateParams(desc, []byte(raw)); err != nil {
						t.Fatalf("expected valid params %s, got error: %v", raw, err)
					}
				})
			}
			for _, tc := range invalidTargets {
				t.Run(fmt.Sprintf("%s/%s/invalid/%s", cat.name, m.name, tc.name), func(t *testing.T) {
					raw := fmt.Sprintf(`{"target":%s%s}`, tc.target, m.extra)
					if err := cat.cat.ValidateParams(desc, []byte(raw)); err == nil {
						t.Fatalf("expected refusal for invalid params %s", raw)
					}
				})
			}
		}
	}
}
