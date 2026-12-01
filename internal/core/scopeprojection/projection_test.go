package scopeprojection

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/buildbetter-app/plugs/plugins/workflow"
)

func graphSchema(t *testing.T) ontology.Snapshot {
	t.Helper()
	d := ontology.DefaultDocument()
	d.Types["unit"] = ontology.Type{Name: "Unit", Workflow: "issue"}
	d.EdgeKinds = map[string]ontology.EdgeKind{"affiliation": {Properties: map[string]ontology.Field{"weight": {Type: "integer"}}}}
	d.ScopeTypes = map[string]ontology.ScopeType{"team": {NodeType: "unit", Active: ontology.ScopeActivity{StatusCategories: []ontology.Category{ontology.Unstarted}}}}
	r := ontology.ScopeRelation{Directed: true, SourceTypes: []string{"issue", "unit"}, TargetScopeTypes: []string{"team"}, EdgeKind: "affiliation", Membership: ontology.ScopeMembership{AllowNestedScopes: true, Overlay: ontology.ScopeOverlay{Mode: ontology.ScopeOverlayAllAgree}}}
	overlays := map[string]ontology.Document{"west": {ScopeRelations: map[string]ontology.ScopeRelation{"assigned": r}}, "east": {}}
	s, problems := ontology.Compile(d, overlays, nil)
	if len(problems) != 0 {
		t.Fatal(problems)
	}
	return s
}

func record(id, kind, body string) driver.Record {
	return driver.Record{Ref: model.Ref{ID: id}, Kind: kind, Revision: "8", Body: []byte(body)}
}

const (
	task     = `{"id":"task","type":"issue","project":"west","fields":{"status":"todo"},"parent":{"id":"north"},"links":[{"kind":"affiliation","to":{"id":"south"},"properties":{"weight":9007199254740993}},{"kind":"notes","targetKind":"external","to":{"id":"unseen"}}]}`
	post     = `{"id":"post","type":"issue","revision":8,"fields":{},"status":"todo","parent":{"id":"south"},"links":[{"kind":"parent-child","to":{"id":"south"},"properties":{"trace":"kept"}}]}`
	north    = `{"id":"north","type":"unit","status":"todo","fields":{"status":"todo"}}`
	south    = `{"id":"south","type":"unit","status":"todo","fields":{}}`
	assigned = `{"revision":8,"kind":"affiliation","relation":"assigned","source":{"id":"task","type":"issue"},"target":{"id":"south","type":"unit"},"properties":{"weight":9007199254740993}}`
	itemID   = "workflow:item/sample"
)

func records() []driver.Record {
	return []driver.Record{record("task", "bead", task), record("north", "bead", north), record("scope/edge/opaque", "edge", assigned), record("south", "bead", south), record("post", "bead", post)}
}

func inventory() workflow.ScopeCheckpointInventory {
	return workflow.ScopeCheckpointInventory{
		Head:      driver.CoreSnapshotExpectation{StoreID: "s", Incarnation: "i", Head: "7"},
		Namespace: driver.CheckpointExpectation{StoreID: "s", Incarnation: "i", Key: driver.SourcePlaneWorkflowNamespaceV1, Expected: 23},
		Items:     []workflow.ScopeProviderItem{{ID: itemID, Type: "issue", Project: "old-partition", Status: "claimed", Generation: 14}},
		Relations: []workflow.RelationView{{From: "task", To: model.Ref{ID: itemID}, Kind: "blocks"}, {From: itemID, To: model.Ref{ID: "north"}, Kind: "notes", Properties: model.LinkProperties{"trace": json.RawMessage(`"provider"`)}}},
	}
}

func TestProjectionCompleteAnchorsParentsAndMixedWorkflowEdges(t *testing.T) {
	s := graphSchema(t)
	rows, provider := records(), inventory()
	contexts := map[string]string{"task": "west", "south": "east", itemID: "west"}
	targets := map[string]string{"south": "west"}
	g, err := CollectWithBindings(s, rows, provider, contexts, targets)
	if err != nil {
		t.Fatal(err)
	}
	if len(g.Nodes) != 5 || len(g.Sources) != 7 || len(g.Edges) != 6 {
		t.Fatalf("unexpected graph %+v", g)
	}
	for _, n := range g.Nodes {
		switch n.ID {
		case itemID:
			if n.SourceOverlay != "west" || n.Status != "in_progress" || n.Revision != "7" {
				t.Fatalf("unbound provider node %+v", n)
			}
		case "south":
			if n.SourceOverlay != "east" || n.Overlay != "west" {
				t.Fatalf("governing and governed contexts %+v", n)
			}
		}
	}
	for _, src := range g.Sources {
		switch {
		case src.Namespace != "":
			if src.Source.ID == itemID {
				var n driver.ScopeProviderNode
				if err := json.Unmarshal(src.ProviderNode, &n); err != nil || n.ID != itemID || n.Partition != "old-partition" {
					t.Fatalf("lost physical provider binding: %+v / %v", n, err)
				}
			}
			if src.Namespace != provider.Namespace.Key || src.Anchor.ID != src.Source.ID || src.Project != "west" || len(src.Links) != 1 || src.Relation != "" {
				t.Fatalf("workflow source %+v", src)
			}
			if src.Source.ID == itemID && (src.Links[0].To.ID != "north" || string(src.Links[0].Properties["trace"]) != `"provider"`) || src.Source.ID == "task" && src.Links[0].To.ID != itemID {
				t.Fatalf("workflow relation %+v", src)
			}
		case src.Anchor.ID == "scope/edge/opaque":
			if src.BodyDigest != driver.EdgePropertyBodyDigest([]byte(assigned)) || src.Source.ID != "task" || src.Project != "west" || src.Endpoint != nil || src.Relation != "assigned" || len(src.Links) != 1 || !src.Links[0].Active || src.Links[0].Relation != "assigned" || string(src.Links[0].Properties["weight"]) != "9007199254740993" {
				t.Fatalf("physical vs logical edge %+v", src)
			}
		default:
			if src.Endpoint == nil || src.Endpoint.Status != "todo" || src.Endpoint.Archived || src.BodyDigest == "" {
				t.Fatalf("missing endpoint state %+v", src)
			}
			switch src.Source.ID {
			case "task":
				if len(src.Links) != 2 || src.Links[0].Kind != "affiliation" || src.Links[0].Relation != "" || src.Links[0].To.ID != "south" || src.Links[1].Kind != "parent-child" || src.Links[1].To.ID != "north" {
					t.Fatalf("local ordinary links %+v", src)
				}
			case "post":
				if len(src.Links) != 1 || src.Links[0].To.ID != "south" || string(src.Links[0].Properties["trace"]) != `"kept"` {
					t.Fatalf("embedded parent lost or counted twice %+v", src)
				}
			default:
				if len(src.Links) != 0 {
					t.Fatalf("spurious link %+v", src)
				}
			}
		}
	}
	slices.Reverse(rows)
	slices.Reverse(provider.Relations)
	other, err := CollectWithBindings(s, rows, provider, contexts, targets)
	if err != nil || !reflect.DeepEqual(g, other) {
		t.Fatalf("input order changed projection: %v", err)
	}
}

func TestProjectionRejectsInvalidIdentityContextRevisionAndEndpoints(t *testing.T) {
	s := graphSchema(t)
	for _, tc := range []struct {
		name             string
		row              int
		old, replacement string
	}{
		{"node identity", 0, `"id":"task"`, `"id":"other"`},
		{"node type", 0, `"type":"issue"`, `"type":"absent"`},
		{"duplicate type", 0, `"type":"issue"`, `"type":"unknown","type":"issue"`},
		{"node revision", 4, `"revision":8`, `"revision":7`},
		{"node archive null", 3, `"fields":{}`, `"archived":null,"fields":{}`},
		{"status disagreement", 1, `"fields":{"status":"todo"}`, `"fields":{"status":"done"}`},
		{"case folded field status", 0, `"status":"todo"`, `"Status":"done","status":"todo"`},
		{"case folded endpoint", 0, `"id":"south"`, `"id":"unseen","ID":"south"`},
		{"pinned project differs", 0, `"project":"west"`, `"project":"east"`},
		{"edge revision", 2, `"revision":8`, `"revision":7`},
		{"duplicate revision", 2, `"revision":8`, `"revision":3,"revision":8`},
		{"wrong typed source", 2, `"type":"issue"`, `"type":"unit"`},
		{"wrong typed target", 2, `"type":"unit"`, `"type":"issue"`},
		{"undeclared relation", 2, `"relation":"assigned"`, `"relation":"missing"`},
		{"wrong kind", 2, `"kind":"affiliation"`, `"kind":"same-looking"`},
		{"wrong property type", 2, `9007199254740993`, `"number"`},
		{"inactive target", 3, `"status":"todo"`, `"status":"done"`},
		{"archived target", 3, `"fields":{}`, `"archived":true,"fields":{}`},
		{"dangling ordinary", 0, `"id":"north"`, `"id":"missing"`},
		{"parent conflict", 4, `"parent":{"id":"south"}`, `"parent":{"id":"north"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rows := records()
			original := string(rows[tc.row].Body)
			body := strings.Replace(original, tc.old, tc.replacement, 1)
			if body == original {
				t.Fatal("fixture substitution missing")
			}
			rows[tc.row].Body = []byte(body)
			g, err := Collect(s, rows, inventory(), map[string]string{"task": "west"})
			if err == nil || !reflect.DeepEqual(g, Graph{}) {
				t.Fatalf("published contradictory graph, err %v", err)
			}
		})
	}
	for _, tc := range []struct {
		name string
		edit func(*workflow.ScopeCheckpointInventory)
	}{
		{"dangling mixed target", func(v *workflow.ScopeCheckpointInventory) { v.Relations[0].To = model.Ref{ID: "missing"} }},
		{"colliding node", func(v *workflow.ScopeCheckpointInventory) { v.Items[0].ID = "north" }},
		{"unfenced provider", func(v *workflow.ScopeCheckpointInventory) { v.Namespace.Expected = 0 }},
		{"unknown provider state", func(v *workflow.ScopeCheckpointInventory) { v.Items[0].Status = "todo" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := inventory()
			tc.edit(&v)
			g, err := Collect(s, records(), v, nil)
			if err == nil || !reflect.DeepEqual(g, Graph{}) {
				t.Fatalf("published contradictory provider, err %v", err)
			}
		})
	}
}

func TestProjectionArchivedEdgeRetainsPhysicalEvidence(t *testing.T) {
	s := graphSchema(t)
	body := strings.Replace(assigned, `"revision":8`, `"revision":8,"archived":true`, 1)
	r := record("edge/retired", "edge", body)
	g, err := Collect(s, []driver.Record{r}, workflow.ScopeCheckpointInventory{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(g.Sources) != 1 || g.Sources[0].BodyDigest != driver.EdgePropertyBodyDigest(r.Body) || g.Sources[0].Anchor.ID != r.Ref.ID || g.Sources[0].Source.ID != "task" || len(g.Sources[0].Links) != 0 || len(g.Edges) != 1 || !g.Edges[0].Archived {
		t.Fatalf("missing retired edge evidence %+v", g)
	}
}

func TestProjectionRetainsImportedSourceEdgeIdentityOutsideGraph(t *testing.T) {
	cutover := model.Natural64(9)
	source := ontology.Source{Base: ontology.DeclaredDefaultDocument(), MigrationRevision: &cutover}
	snap, problems := source.Candidate(cutover)
	if len(problems) != 0 {
		t.Fatal(problems)
	}
	mirror := record("source/edge/legacy", "edge", `{"from":"task","to":"north","type":"blocks"}`)
	graph, err := CollectWithBindings(snap, []driver.Record{mirror}, workflow.ScopeCheckpointInventory{}, nil, nil)
	if err != nil || !reflect.DeepEqual(graph, Graph{}) {
		t.Fatalf("imported provenance entered the graph: %+v, %v", graph, err)
	}
	for _, at := range []model.Revision{"9", "10"} {
		late := mirror
		late.Revision = at
		if _, err := Collect(snap, []driver.Record{late}, workflow.ScopeCheckpointInventory{}, nil); err == nil || !strings.Contains(err.Error(), "revised at or after cutover") {
			t.Fatalf("imported edge at %s: %v", at, err)
		}
	}
	invalid := mirror
	invalid.Ref = model.RefByID("source/edge/", "0")
	if _, err := Collect(snap, []driver.Record{invalid}, workflow.ScopeCheckpointInventory{}, nil); err == nil || !strings.Contains(err.Error(), "unknown or repeated link member") {
		t.Fatalf("bare prefix bypassed standalone decoding: %v", err)
	}
	provider := inventory()
	provider.Items[0].ID = mirror.Ref.ID
	provider.Relations = nil
	if _, err := Collect(snap, []driver.Record{mirror}, provider, nil); err == nil || !strings.Contains(err.Error(), "collides with a physical record") {
		t.Fatalf("provider claimed retained physical ID: %v", err)
	}
}
