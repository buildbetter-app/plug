package scopecoverage

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/recordimage"
	"github.com/buildbetter-app/plugs/internal/core/scopeclosure"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

func TestScopeReadyRequiresCurrentPublicationContract(t *testing.T) {
	hash := strings.Repeat("a", 64)
	for _, cert := range []Certificate{
		{ReadyProjectionDigest: hash},
		{ReadyProjectionContract: CurrentReadyProjection},
		{ReadyProjectionContract: CurrentReadyProjection, ReadyProjectionDigest: strings.Repeat("x", 64)},
	} {
		if cert.CoversReady() {
			t.Fatalf("uncertified projection accepted: %+v", cert)
		}
	}
	if !(Certificate{ReadyProjectionContract: CurrentReadyProjection, ReadyProjectionDigest: hash}).CoversReady() {
		t.Fatal("current scope Ready projection refused")
	}
}

func TestDirectReadyMembershipsUseCompiledPropertyBucketAcrossOverlays(t *testing.T) {
	doc := ontology.DefaultDocument()
	doc.Types["container"] = ontology.Type{Name: "Container", Workflow: "issue"}
	doc.ScopeTypes = map[string]ontology.ScopeType{"collection": {NodeType: "container", Active: ontology.ScopeActivity{StatusCategories: []ontology.Category{ontology.Unstarted}}}}
	doc.EdgeKinds = map[string]ontology.EdgeKind{"placement": {Properties: map[string]ontology.Field{"primary": {Type: "boolean"}}}}
	relation := func(primary bool) ontology.ScopeRelation {
		return ontology.ScopeRelation{
			Directed: true, EdgeKind: "placement", SourceTypes: []string{"issue"}, TargetScopeTypes: []string{"collection"},
			Indexes:    []ontology.EdgePropertyIndex{{Name: "lookup", Key: []string{"target_ref"}, Include: []string{"source_ref"}, Predicate: map[string]any{"active": true, "properties.primary": primary}}},
			Membership: ontology.ScopeMembership{Predicates: []ontology.ScopePredicate{{Property: "primary", Min: 1, Equals: primary}}, Overlay: ontology.ScopeOverlay{Mode: ontology.ScopeOverlaySelected}},
		}
	}
	doc.ScopeRelations = map[string]ontology.ScopeRelation{"assigned": relation(true)}
	withRelation := func(r ontology.ScopeRelation) ontology.Document {
		return ontology.Document{ScopeRelations: map[string]ontology.ScopeRelation{"assigned": r}}
	}
	// The source need only publish the query's bucket. Its own preferred
	// lookup declaration may be different.
	two := relation(true)
	other := two.Indexes[0]
	other.Name = "alternative"
	two.Indexes = append([]ontology.EdgePropertyIndex{other}, two.Indexes...)
	swapped := relation(true)
	swapped.Indexes[0].Key, swapped.Indexes[0].Include = swapped.Indexes[0].Include, swapped.Indexes[0].Key
	overlays := map[string]ontology.Document{"east": {}, "west": {}, "both": withRelation(two), "replaced": withRelation(relation(false)), "swapped": withRelation(swapped)}
	snapshot, issues := ontology.Compile(doc, overlays, nil)
	if len(issues) != 0 {
		t.Fatal(issues)
	}
	catalog := driver.EdgePropertyCatalog{RelationOverlays: map[string]map[string]map[string][]ontology.EdgePropertyIndex{}}
	catalog.Base, catalog.Relations = indexes(snapshot.Effective("").Document())
	for name := range overlays {
		_, catalog.RelationOverlays[name] = indexes(snapshot.Effective(name).Document())
	}
	source := func(id, overlay string, primary bool) driver.EdgePropertySource {
		raw, err := json.Marshal(primary)
		if err != nil {
			t.Fatal(err)
		}
		return driver.EdgePropertySource{Source: model.Ref{ID: id}, Project: overlay, Relation: "assigned", Links: []driver.SourceLink{{
			Active: true, Kind: "placement", To: model.Ref{ID: "group"}, Properties: model.LinkProperties{"primary": raw},
		}}}
	}
	provider := source("provider", "west", true)
	provider.Namespace = driver.SourcePlaneWorkflowNamespaceV1
	provider.Relation, provider.Links[0].Relation = "", "assigned"
	inactive := source("inactive", "west", true)
	inactive.Links[0].Active = false
	wrongRelation := source("wrong-relation", "east", true)
	wrongRelation.Links[0].Relation = "elsewhere"
	wrongKind := source("wrong-kind", "east", true)
	wrongKind.Links[0].Kind = "blocks"
	sources := []driver.EdgePropertySource{
		source("base", "no-overlay", true), source("ordinary", "east", true), source("both", "both", true),
		provider, provider, source("wrong-value", "east", false), source("opposite", "replaced", false),
		source("opposite-definition", "replaced", true), source("swapped", "swapped", true), inactive, wrongRelation, wrongKind,
	}
	for _, tc := range []struct {
		project, index string
		want           []string
	}{
		{"west", "lookup", []string{"base", "both", "ordinary", "provider"}},
		{"east", "lookup", []string{"base", "both", "ordinary", "provider"}},
		{"both", "alternative", []string{"both"}},
		{"replaced", "lookup", []string{"opposite"}},
		{"swapped", "", nil},
	} {
		t.Run(tc.project, func(t *testing.T) {
			actual, err := directReadyMemberships(catalog, snapshot, tc.project, sources)
			if err != nil {
				t.Fatal(err)
			}
			want := map[driver.ScopeReadyKey][]string{}
			if tc.index != "" {
				want[driver.ScopeReadyKey{Overlay: tc.project, Relation: "assigned", Target: "group", Index: tc.index}] = tc.want
			}
			if !reflect.DeepEqual(actual, want) {
				t.Fatalf("direct members = %v, want %v", actual, want)
			}
		})
	}
}

func TestReadyProjectionUsesSelectedPolicyAndRejectsPartialScopes(t *testing.T) {
	doc := ontology.DeclaredDefaultDocument()
	doc.Types["container"] = doc.Types["issue"]
	doc.ScopeTypes = map[string]ontology.ScopeType{"collection": {NodeType: "container", Active: ontology.ScopeActivity{StatusCategories: []ontology.Category{ontology.Unstarted}}}}
	doc.EdgeKinds = map[string]ontology.EdgeKind{"placement": {}}
	doc.ScopeRelations = map[string]ontology.ScopeRelation{"assigned": {
		Directed: true, EdgeKind: "placement", SourceTypes: []string{"issue"}, TargetScopeTypes: []string{"collection"},
		Indexes:    []ontology.EdgePropertyIndex{{Name: "lookup", Key: []string{"target_ref"}, Include: []string{"source_ref"}, Predicate: map[string]any{"active": true}}},
		Membership: ontology.ScopeMembership{Overlay: ontology.ScopeOverlay{Mode: ontology.ScopeOverlaySelected}},
	}}
	override := func(direction string, eligible bool) ontology.Document {
		issue := doc.Types["issue"]
		issue.ReadyOrder = []ontology.SortField{{Field: "id", Direction: direction}}
		issue.ReadyEligible = &eligible
		return ontology.Document{Types: map[string]ontology.Type{"issue": issue}}
	}
	marker := model.Revision("1")
	src := ontology.Source{MigrationRevision: &marker, Base: doc, Overlays: map[string]ontology.Document{
		"east": override("asc", true), "west": override("desc", true), "retired": override("asc", false),
	}}
	snap, issues := src.Candidate("2")
	if len(issues) != 0 {
		t.Fatal(issues)
	}
	created := time.Unix(1, 0)
	raw, err := json.Marshal(src)
	if err != nil {
		t.Fatal(err)
	}
	in := Input{
		Base:              driver.CoreSnapshotExpectation{StoreID: "store", Incarnation: "incarnation", Head: "1"},
		Source:            driver.Record{Ref: model.RefByID("ontology", "0"), Kind: "ontology", Revision: "2", Body: raw},
		Snapshot:          snap,
		Nodes:             []scopeclosure.Node{{ID: "target", Type: "container", Status: "todo", Revision: "1"}},
		WorkflowNamespace: driver.SourcePlaneWorkflowNamespaceV1, ProviderGenerations: map[string]uint64{driver.SourcePlaneWorkflowNamespaceV1: 0},
		ProviderDigest: strings.Repeat("a", 64),
	}
	for _, member := range []struct{ id, project string }{{"a", "west"}, {"b", "east"}} {
		row := recordimage.Document{ID: member.id, Project: member.project, Type: "issue", Fields: map[string]any{"status": "todo"}, CreatedAt: &created}
		in.ReadyNodes = append(in.ReadyNodes, row.ReadyInputs("1"))
		in.Nodes = append(in.Nodes, scopeclosure.Node{ID: member.id, Type: row.Type, SourceOverlay: member.project, Status: "todo", Revision: "1"})
		in.Edges = append(in.Edges, scopeclosure.Edge{Source: member.id, Target: "target", Kind: "placement", Relation: "assigned", Revision: "1"})
		in.Sources = append(in.Sources, driver.EdgePropertySource{
			Anchor: model.RefByID("edge/"+member.id, "0"), Source: model.RefByID(member.id, "0"), Project: member.project, Relation: "assigned",
			Links: []driver.SourceLink{{Kind: "placement", To: model.RefByID("target", "0"), Active: true}},
		})
	}
	publication, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		project string
		ordered []string
	}{{"east", []string{"a", "b"}}, {"west", []string{"b", "a"}}, {"retired", nil}} {
		t.Run(tc.project, func(t *testing.T) {
			key := driver.ScopeReadyKey{Overlay: tc.project, Relation: "assigned", Target: "target", Index: "lookup"}
			members := map[driver.ScopeReadyKey][]string{key: {"a", "b"}}
			image := scopeclosure.Image{Binding: scopeclosure.Binding{Overlay: tc.project}}
			var projection []driver.ScopeReadyProjection
			for _, p := range publication.properties.ScopeReady {
				if p.ScopeReadyKey == key {
					projection = append(projection, p)
				}
			}
			if len(projection) != 1 || projection[0].Members != 2 || len(projection[0].Entries) != 2 {
				t.Fatalf("projection lost a member: %+v", projection)
			}
			var eligible []string
			for _, entry := range projection[0].Entries {
				if entry.OrderKey != nil {
					eligible = append(eligible, entry.ID)
				}
			}
			if !reflect.DeepEqual(eligible, tc.ordered) {
				t.Fatalf("eligible order under %q = %v, want %v", tc.project, eligible, tc.ordered)
			}
			members[key] = append(members[key], "workflow:pending")
			if p := projectReadyScopes(snap.Effective(tc.project), image, members, ordinaryReadyNodes(in.ReadyNodes, nil)); len(p) != 0 {
				t.Fatalf("partial order omitted provider member: %+v", p)
			}
			members[key] = []string{"a", "b"}
			mixed := []driver.EdgePropertySource{{Namespace: driver.SourcePlaneWorkflowNamespaceV1, Source: model.Ref{ID: "workflow:pending"}, Links: []driver.SourceLink{{Kind: "blocks", To: model.Ref{ID: "a"}}}}}
			if p := projectReadyScopes(snap.Effective(tc.project), image, members, ordinaryReadyNodes(in.ReadyNodes, mixed)); len(p) != 0 {
				t.Fatalf("order with provider-owned blocker was published: %+v", p)
			}
			mixed[0].Links[0].To = model.Ref{ID: "outside-the-scope"}
			if p := projectReadyScopes(snap.Effective(tc.project), image, members, ordinaryReadyNodes(in.ReadyNodes, mixed)); !reflect.DeepEqual(p, projection) {
				t.Fatalf("unrelated workflow item changed the certified scope: %+v", p)
			}
		})
	}
}

func TestReadyProjectionRefusesUnpageableTuple(t *testing.T) {
	doc := ontology.DeclaredDefaultDocument()
	issue := doc.Types["issue"]
	issue.ReadyOrder = []ontology.SortField{{Field: "fields.description", Direction: "asc"}}
	doc.Types["issue"] = issue
	revision := model.Revision("1")
	source := ontology.Source{Base: doc, MigrationRevision: &revision}
	snapshot, issues := source.Candidate(revision)
	if len(issues) != 0 {
		t.Fatal(issues)
	}
	created := time.Unix(1, 0)
	row := recordimage.Document{ID: "item", Type: "issue", CreatedAt: &created, Fields: map[string]any{
		"status": "todo", "description": strings.Repeat("x", driver.MaxScopeReadyPositionBytes),
	}}
	if entry, ok := row.ReadyInputs(revision).ScopeReadyEntry(snapshot.Effective("")); entry.OrderKey != nil || ok {
		t.Fatal("published a key that cannot be encoded in a continuation")
	}
}

func TestReadyProjectionSuppressesEligibleClaimsUntilDurableExpiry(t *testing.T) {
	doc := ontology.DeclaredDefaultDocument()
	marker := model.Revision("1")
	source := ontology.Source{Base: doc, MigrationRevision: &marker}
	snapshot, issues := source.Candidate(marker)
	if len(issues) != 0 {
		t.Fatal(issues)
	}
	effective := snapshot.Effective("")
	created := time.Unix(1, 0)
	row := recordimage.Document{ID: "item", Type: "issue", CreatedAt: &created, Fields: map[string]any{"status": "todo"}}
	unclaimed, ok := row.ReadyInputs(marker).ScopeReadyEntry(effective)
	if !ok || len(unclaimed.OrderKey) == 0 || unclaimed.LeaseUntil != nil {
		t.Fatalf("unclaimed entry = %+v, certifiable = %t", unclaimed, ok)
	}

	// A claim can retain an eligible status in the selected overlay. Until
	// the durable deadline, no heartbeat can make that member eligible.
	expires := time.Date(2026, 11, 30, 2, 3, 4, 101, time.FixedZone("offset", 2*60*60))
	row.Lease = &recordimage.ClaimLease{ExpiresAt: expires}
	claimed, ok := row.ReadyInputs(marker).ScopeReadyEntry(effective)
	if !ok || claimed.OrderKey != nil || claimed.LeaseUntil == nil || *claimed.LeaseUntil != "2026-11-30T00:03:04.000000101Z" {
		t.Fatalf("claimed entry = %+v, certifiable = %t", claimed, ok)
	}
	for _, skew := range []time.Duration{-time.Nanosecond, 0, time.Nanosecond} {
		requiresLeaseRead := *claimed.LeaseUntil <= driver.ScopeReadyTimeKey(expires.Add(skew))
		if requiresLeaseRead != (skew >= 0) {
			t.Fatalf("effective lease check at deadline%+d: %t", skew, requiresLeaseRead)
		}
	}
	row.Fields["status"] = "done"
	closed, ok := row.ReadyInputs(marker).ScopeReadyEntry(effective)
	if !ok || closed.OrderKey != nil || closed.LeaseUntil != nil {
		t.Fatalf("closed entry = %+v, certifiable = %t", closed, ok)
	}
	row.Fields["status"] = "todo"
	row.Lease.ExpiresAt = time.Time{}
	if _, ok := row.ReadyInputs(marker).ScopeReadyEntry(effective); ok {
		t.Fatal("certified eligible member with malformed lease expiry")
	}
	row.Lease = nil
	released, ok := row.ReadyInputs(marker).ScopeReadyEntry(effective)
	if !ok || !reflect.DeepEqual(released, unclaimed) {
		t.Fatalf("released entry = %+v, want %+v", released, unclaimed)
	}
}

func TestClosureCoverageInterval(t *testing.T) {
	for _, tc := range []struct {
		name        string
		at, through model.Revision
		want        bool
	}{
		{"legacy installation", "3", "", true},
		{"legacy later", "4", "0", false},
		{"interval start", "3", "10", true},
		{"interior", "4", "10", true},
		{"inclusive end", "10", "10", true},
		{"before installation", "2", "10", false},
		{"after topology change", "11", "10", false},
		{"reversed interval", "3", "2", false},
		{"invalid evidence", "3", "invalid", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cert := Certificate{Revision: "3", ClosureThrough: tc.through}
			if got := cert.coversClosure(driver.View{At: &tc.at}); got != tc.want {
				t.Fatalf("closure installed at 3 through %q, view %q: got %t", tc.through, tc.at, got)
			}
		})
	}
}

func TestCoversWorkflowRequiresMatchingPhysicalGeneration(t *testing.T) {
	const ns = "plugin/workflow/default/durable"
	cert := Certificate{StoreID: "selected-store", Incarnation: "first", WorkflowNamespace: ns, ProviderGenerations: map[string]uint64{ns: 7}}
	image := driver.CheckpointExpectation{StoreID: cert.StoreID, Incarnation: cert.Incarnation, Key: ns, Expected: 7}
	if !cert.CoversWorkflow(image) {
		t.Fatal("matching generation refused")
	}
	for _, change := range []func(*driver.CheckpointExpectation){
		func(cp *driver.CheckpointExpectation) { cp.StoreID = "other-store" },
		func(cp *driver.CheckpointExpectation) { cp.Incarnation = "restored" },
		func(cp *driver.CheckpointExpectation) { cp.Key = "other-namespace" },
		func(cp *driver.CheckpointExpectation) { cp.Expected++ },
	} {
		foreign := image
		change(&foreign)
		if cert.CoversWorkflow(foreign) {
			t.Fatalf("accepted unbound checkpoint %#v", foreign)
		}
	}
	image.Expected = 0
	cert.ProviderGenerations = nil
	if cert.CoversWorkflow(image) {
		t.Fatal("missing inventory admitted as an empty checkpoint")
	}
	cert.ProviderGenerations = map[string]uint64{ns: 0}
	if !cert.CoversWorkflow(image) {
		t.Fatal("certified empty checkpoint refused")
	}
}
