package scopemigration

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/dumpformat"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/nativeprojection"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/recordimage"
	"github.com/buildbetter-app/plugs/internal/core/scopeclosure"
	"github.com/buildbetter-app/plugs/internal/core/scopeprojection"
	"github.com/buildbetter-app/plugs/internal/storage/conformance"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/buildbetter-app/plugs/internal/storage/memory"
	"github.com/buildbetter-app/plugs/plugins/workflow"
)

func raw(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func fixture(t *testing.T) (Input, Config, ontology.Snapshot) {
	t.Helper()
	old := ontology.DefaultDocument()
	base := ontology.DefaultDocument()
	w := base.Workflows["issue"]
	w.Transitions = nil
	base.Workflows["issue"] = w
	base.Types["team"] = ontology.Type{Name: "Team", Workflow: "issue"}
	base.EdgeKinds = map[string]ontology.EdgeKind{"assignment": {Name: "assignment", Properties: map[string]ontology.Field{"primary": {Type: "boolean", Required: true}}}}
	base.ScopeTypes = map[string]ontology.ScopeType{"group": {NodeType: "team", Active: ontology.ScopeActivity{StatusCategories: []ontology.Category{ontology.Unstarted}}}}
	one := 1
	base.ScopeRelations = map[string]ontology.ScopeRelation{"owner": {SourceTypes: []string{"issue"}, TargetScopeTypes: []string{"group"}, Directed: true, EdgeKind: "assignment", Membership: ontology.ScopeMembership{
		Active: ontology.ScopeCardinality{Min: 1, Max: &one}, Predicates: []ontology.ScopePredicate{{Property: "primary", Equals: true, Min: 1, Max: &one}}, Overlay: ontology.ScopeOverlay{Mode: "from_predicate", Property: "primary", Equals: true},
	}}}
	rev := model.Natural64(8)
	src := ontology.Source{Base: base, MigrationRevision: &rev}
	snap, problems := src.Candidate(rev)
	if len(problems) != 0 {
		t.Fatal(problems)
	}
	oldBody := raw(t, ontology.Source{Base: old})
	in := Input{Pins: Pins{StoreID: "sample-store", Incarnation: "unit", ArchiveDigest: bytesHash([]byte("archive")), SourceOntologyID: "ontology/sample", SourceOntologyDigest: bytesHash(oldBody), OntologyDigest: snap.Digest(), Head: 7, HistoryFloor: 3, OntologyRevision: 1, IndexRoots: map[string]string{"membership": bytesHash([]byte("index"))}}, SourceOntologyBody: oldBody, BaselineComplete: true,
		Versions: []Version{
			{ID: "issue-1", Revision: 1, Baseline: true, Body: []byte(`{ "id":"issue-1", "type":"issue", "project":"Old", "fields":{"status":"todo","title":"Ticket"} }`)},
			{ID: "issue-1", Revision: 6, Body: []byte(`{ "id":"issue-1", "type":"issue", "project":"New", "fields":{"status":"todo","title":"Changed"}, "untouched":{"n":9007199254740993} }`)},
		}, ReservedKeys: []string{"retired-slug"}}
	cfg := Config{Time: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), Principal: model.PrincipalRef{Kind: "system", ID: "migration"}, TargetOntologyBody: raw(t, src), TargetType: "team", Relation: "owner", EdgeKind: "assignment", SourceTypes: []string{"issue"}, Properties: model.LinkProperties{"primary": json.RawMessage("true")}, Targets: map[string]Target{"New": {ID: "team-1"}, "Old": {ID: "team-2"}}}
	return in, cfg, snap
}

func TestIdentityCertificationValidatesTitleDeclarations(t *testing.T) {
	for _, tc := range []struct {
		name, project string
		field         ontology.Field
		wantError     string
	}{
		{"incompatible base", "", ontology.Field{Type: "integer"}, "base.types.spare.fields.title"},
		{"incompatible overlay", "Unused", ontology.Field{Type: "integer"}, "projects.Unused.types.spare.fields.title"},
		{"owned string", "Unused", ontology.Field{Type: "string", Owner: "editor"}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in, cfg, _ := fixture(t)
			src, err := ontology.DecodeSource(cfg.TargetOntologyBody)
			if err != nil {
				t.Fatal(err)
			}
			spare := ontology.Type{Name: "Spare", Workflow: "issue", Fields: map[string]ontology.Field{"title": tc.field}}
			if tc.project == "" {
				src.Base.Types["spare"] = spare
			} else {
				src.Overlays = map[string]ontology.Document{tc.project: {Types: map[string]ontology.Type{"spare": spare}}}
			}
			src.Plugins = ontology.PluginCatalog{"editor": true}
			snap, problems := src.Candidate(*src.MigrationRevision)
			if len(problems) != 0 {
				t.Fatalf("field-contract compilation: %v", problems)
			}
			cfg.TargetOntologyBody = raw(t, src)
			in.Pins.OntologyDigest = snap.Digest()
			_, err = Build(in, cfg, snap)
			if tc.wantError == "" {
				if err != nil {
					t.Fatal(err)
				}
			} else if err == nil || !strings.Contains(err.Error(), tc.wantError) {
				t.Fatalf("identity certification accepted an incompatible alias or refused another field: %v", err)
			}
		})
	}
	legacy := ontology.DefaultDocument()
	legacy.Types["spare"] = ontology.Type{Name: "Spare", Workflow: "issue", Fields: map[string]ontology.Field{"title": {Type: "integer"}}}
	if _, problems := (ontology.Source{Base: legacy}).Compile(model.Natural64(1)); len(problems) != 0 {
		t.Fatalf("historical title declaration: %v", problems)
	}
}

func TestMigratedScopeStoresOneNameWithDeclaredTitle(t *testing.T) {
	for _, field := range []ontology.Field{{Type: "string", Required: true}, {Type: "string", Default: "Different"}} {
		in, cfg, _ := fixture(t)
		src, err := ontology.DecodeSource(cfg.TargetOntologyBody)
		if err != nil {
			t.Fatal(err)
		}
		team := src.Base.Types["team"]
		team.Fields = map[string]ontology.Field{"title": field}
		src.Base.Types["team"] = team
		snap, problems := src.Candidate(*src.MigrationRevision)
		if len(problems) != 0 {
			t.Fatal(problems)
		}
		cfg.TargetOntologyBody = raw(t, src)
		in.Pins.OntologyDigest = snap.Digest()
		plan, err := Build(in, cfg, snap)
		if err != nil {
			t.Fatal(err)
		}
		var found bool
		for _, change := range plan.Changes {
			if change.ID != "team-1" {
				continue
			}
			found = true
			var body struct {
				Name   string
				Fields map[string]json.RawMessage
			}
			if err := json.Unmarshal(change.After, &body); err != nil {
				t.Fatal(err)
			}
			if body.Name != "New" || body.Fields["title"] != nil {
				t.Fatalf("migrated target: %s", change.After)
			}
		}
		if !found {
			t.Fatal("missing migrated target")
		}
	}
}

func TestPinnedFloorAndMigrationBoundary(t *testing.T) {
	in, cfg, snap := fixture(t)
	p, err := Build(in, cfg, snap)
	if err != nil {
		t.Fatal(err)
	}
	a, err := Stage(p, in, cfg, snap, "")
	if err != nil {
		t.Fatal(err)
	}
	var marker, mapping []byte
	var edges [][]byte
	for _, change := range a.Changes {
		switch {
		case change.ID == MappingID:
			mapping = change.After
		case change.ID == MarkerID:
			marker = change.After
		case change.Kind == "edge":
			edges = append(edges, change.After)
		case change.ID == "issue-1":
			after, err := object(change.After)
			if err != nil || !bytes.Equal(change.Before, in.Versions[1].Body) || after["project"] != nil || string(after["name"]) != "\"Changed\"" || string(after["untouched"]) != `{"n":9007199254740993}` {
				t.Fatalf("wrong migration mutation: %+v", change)
			}
		}
	}
	replay, err := Open(p.Commitment, marker, mapping, edges)
	if err != nil {
		t.Fatal(err)
	}
	ref := NodeRef{Type: "issue", ID: "issue-1"}
	for _, tc := range []struct {
		at     uint64
		body   []byte
		target string
	}{{3, in.Versions[0].Body, "team-2"}, {7, in.Versions[1].Body, "team-1"}, {8, in.Versions[0].Body, "team-1"}} {
		got, err := replay.ScopesAt(tc.at, ref, tc.body, nil)
		if err != nil || !slices.Equal(got, []NodeRef{{Type: "team", ID: tc.target}}) {
			t.Fatalf("revision %d -> %v, %v", tc.at, got, err)
		}
	}
	if _, err := replay.ScopesAt(3, ref, in.Versions[1].Body, nil); err == nil {
		t.Fatal("accepted substitute historical bytes")
	}
	if _, err := replay.ScopesAt(2, ref, in.Versions[0].Body, nil); err == nil {
		t.Fatal("accepted pre-floor lookup")
	}
	if _, err := replay.ScopesAt(9, ref, in.Versions[0].Body, nil); err == nil {
		t.Fatal("later lookup used archived scope")
	}
	edge := p.Edges[0]
	edge.Target = NodeRef{Type: "team", ID: "team-2"}
	edge.Revision = 9
	got, err := replay.ScopesAt(9, ref, nil, &EdgeSnapshot{StoreID: p.Pins.StoreID, Incarnation: p.Pins.Incarnation, PlanDigest: p.PlanDigest, Revision: 9, Source: ref, Edges: []Edge{edge}})
	if err != nil || len(got) != 1 || got[0] != edge.Target {
		t.Fatalf("later pinned edge missing: %v, %v", got, err)
	}
	if _, err := Open(p.Commitment, marker, mapping, nil); err == nil {
		t.Fatal("accepted incomplete persisted edges")
	}
	if _, err := Stage(p, in, cfg, snap, p.PlanDigest); err == nil {
		t.Fatal("applied migration twice")
	}
	slices.Reverse(in.Versions)
	other, err := Build(in, cfg, snap)
	if err != nil || other.PlanDigest != p.PlanDigest {
		t.Fatal("enumeration order affected migration", err)
	}
}

func TestMigrationRefusesCollisionsMissingFactsAndStalePins(t *testing.T) {
	for _, tc := range []string{"floor", "missing name", "reserved", "same ID", "slug collides", "no display name", "different display name", "duplicate project", "duplicate revision", "provider owner", "wrong properties", "source bytes"} {
		t.Run(tc, func(t *testing.T) {
			in, cfg, snap := fixture(t)
			switch tc {
			case "floor":
				in.BaselineComplete = false
			case "missing name":
				delete(cfg.Targets, "Old")
			case "reserved":
				cfg.Targets["Old"] = Target{ID: "retired-slug"}
			case "same ID":
				cfg.Targets["Old"] = cfg.Targets["New"]
			case "slug collides":
				cfg.Targets["Old"] = Target{ID: "team-2", Slug: "issue-1"}
			case "no display name":
				in.Versions[1].Body = bytes.ReplaceAll(in.Versions[1].Body, []byte(`"Changed"`), []byte(`""`))
			case "different display name":
				in.Versions[1].Body = bytes.ReplaceAll(in.Versions[1].Body, []byte(`"type":`), []byte(`"name":"Different","type":`))
			case "duplicate project":
				in.Versions[1].Body = bytes.ReplaceAll(in.Versions[1].Body, []byte(`"project":`), []byte(`"project":"Other","project":`))
			case "duplicate revision":
				in.Versions = append(in.Versions, in.Versions[0])
			case "provider owner":
				in.ProviderItems = []ProviderItem{{Provider: "absent", SourceID: "native-id", ID: "issue-1", Type: "issue", Live: true}}
			case "wrong properties":
				cfg.Properties["primary"] = json.RawMessage("false")
			case "source bytes":
				in.SourceOntologyBody = append(in.SourceOntologyBody, ' ')
			}
			if _, err := Build(in, cfg, snap); err == nil {
				t.Fatal("accepted invalid migration")
			}
		})
	}
	in, cfg, snap := fixture(t)
	p, err := Build(in, cfg, snap)
	if err != nil {
		t.Fatal(err)
	}
	in.Pins.IndexRoots["membership"] = bytesHash([]byte("later"))
	if _, err := Stage(p, in, cfg, snap, ""); err == nil {
		t.Fatal("accepted stale index root")
	}
}

func TestProviderTargetsAndArchivedRoutes(t *testing.T) {
	in, cfg, snap := fixture(t)
	h := bytesHash([]byte("checkpoint"))
	in.Pins.Providers = []ProviderPin{{Namespace: "workflow", Binding: "binding", Generation: 3, CheckpointDigest: h, LogicalDigest: h, InventoryDigest: h}}
	in.ProviderNodes = []ProviderNode{{Provider: "workflow", ID: "ephemeral", Type: "issue", ScopeName: "New", Status: "todo"}}
	in.SourcePartitions = []SourcePartition{{Provider: "workflow", Name: "Empty partition"}}
	cfg.Targets["Empty partition"] = Target{ID: "team-4"}
	in.ProviderItems = []ProviderItem{
		{Provider: "workflow", Plane: "active", SourceName: "Old", ScopeName: "New", SourceID: "s", ID: "provider-only", Type: "issue", Status: "todo", Live: true},
		{Provider: "workflow", Plane: "durable", SourceName: "Old", SourceID: "s", ID: "issue-1", Type: "issue", Live: true, Durable: true},
		{Provider: "workflow", Plane: "terminal", SourceName: "Archived", SourceID: "old"},
	}
	cfg.Targets["Archived"] = Target{ID: "team-3"}
	p, err := Build(in, cfg, snap)
	if err != nil {
		t.Fatal(err)
	}
	for _, edge := range p.Edges {
		if edge.Target.ID != "team-1" {
			t.Fatalf("source route alias overrode current owner: %+v", edge)
		}
	}
	if len(p.Edges) != 3 || len(p.Mapping) != 4 {
		t.Fatalf("edges %d mappings %d", len(p.Edges), len(p.Mapping))
	}
	for _, c := range p.Changes {
		if c.Kind == "bead" && (c.ID == "provider-only" || c.ID == "ephemeral") {
			t.Fatal("duplicated provider-owned body")
		}
	}
	in.Pins.Providers[0].Generation++
	if _, err := Stage(p, in, cfg, snap, ""); err == nil {
		t.Fatal("accepted changed provider generation")
	}
}

func TestStandaloneEdgeStrictDecoder(t *testing.T) {
	base := `{"kind":"assigned","relation":"owner","source":{"type":"issue","id":"a"},"target":{"type":"team","id":"b"},"revision":9,"properties":{"primary":true}}`
	if _, err := recordimage.DecodeEdge([]byte(base)); err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeStoredEdge(driver.Record{Ref: model.RefByID("source/edge/provenance", "0"), Kind: "edge", Revision: "9", Body: []byte(base)}); err == nil {
		t.Fatal("accepted a source mirror ID with standalone edge JSON")
	}
	for _, pair := range [][2]string{{`"id":"a"`, `"id":"x","id":"a"`}, {`"revision":9`, `"revision":9,"revision":9`}, {`"primary":true`, `"bad key":true`}, {`"kind":"assigned"`, `"kind":"assigned","surprise":false`}, {`"revision":9`, `"revision":9,"archived":null`}} {
		if _, err := recordimage.DecodeEdge(bytes.ReplaceAll([]byte(base), []byte(pair[0]), []byte(pair[1]))); err == nil {
			t.Fatalf("accepted %s", pair[1])
		}
	}
}

const importedMirrorID = "source/edge/migration-fixture"

type importedMirrorRevisionReader struct {
	driver.Reader
	revision model.Revision
}

func (r importedMirrorRevisionReader) Query(ctx context.Context, q driver.Query) (driver.Page[driver.Record], error) {
	page, err := r.Reader.Query(ctx, q)
	for i := range page.Items {
		if page.Items[i].Ref.ID == importedMirrorID {
			page.Items[i].Revision = r.revision
		}
	}
	return page, err
}

func TestPreIdentityReceiptReplaysUnusedIntegerTitle(t *testing.T) {
	ctx := t.Context()
	store := memory.New()
	defer store.Close()
	lease, err := store.Lease(ctx, "historical-scope-receipt", driver.LeaseTTL)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Release(ctx)
	meta, err := store.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	in, cfg, _ := fixture(t)
	in.Versions, in.ReservedKeys, cfg.Targets = nil, nil, nil
	in.Pins.StoreID, in.Pins.Incarnation = string(meta.StoreID), meta.Incarnation
	in.Pins.Head, in.Pins.HistoryFloor = 1, 0
	src, err := ontology.DecodeSource(cfg.TargetOntologyBody)
	if err != nil {
		t.Fatal(err)
	}
	cut := model.Natural64(2)
	src.MigrationRevision = &cut
	src.Base.Types["unused"] = ontology.Type{Name: "Unused", Workflow: "issue", Fields: map[string]ontology.Field{"title": {Type: "integer"}}}
	snapshot, problems := src.Candidate(cut)
	if len(problems) != 0 {
		t.Fatal(problems)
	}
	in.Pins.OntologyDigest = snapshot.Digest()
	cfg.TargetOntologyBody = raw(t, src)

	// Encode the old scope-only receipt directly: the current publisher must
	// refuse this catalog, while the retained scope history must still open.
	mapping := raw(t, MappingImage{Relation: cfg.Relation, EdgeKind: cfg.EdgeKind})
	inventory, err := scanInput(in)
	if err != nil {
		t.Fatal(err)
	}
	plan := Plan{Commitment: Commitment{Class: Class, Revision: 2, Pins: in.Pins,
		MappingDigest: bytesHash(mapping), EdgesDigest: bytesHash(raw(t, []Edge(nil))),
		ConfigDigest: bytesHash(raw(t, cfg)), SourceDigest: inventory.digest, TargetOntologyDigest: bytesHash(cfg.TargetOntologyBody)},
		Changes: []Change{
			{Kind: "migration", ID: MappingID, After: mapping},
			{Kind: "ontology", ID: in.Pins.SourceOntologyID, FromRevision: 1, Before: in.SourceOntologyBody, After: cfg.TargetOntologyBody},
		},
	}
	plan.PlanDigest, err = planHash(plan)
	if err != nil {
		t.Fatal(err)
	}
	seal := raw(t, plan.Commitment)
	sourceRef := model.Ref{ID: in.Pins.SourceOntologyID}
	header := driver.ChangesetHeader{Time: cfg.Time, Principal: cfg.Principal}
	if _, err := conformance.Seed(ctx, store, lease, header, []conformance.FixtureChange{
		{Ref: sourceRef, Kind: "ontology", Op: model.OpCreate, Body: in.SourceOntologyBody},
	}); err != nil {
		t.Fatal(err)
	}
	header.Kind, header.Chain = model.ChangesetMigration, receiptChain(seal)
	if _, err := conformance.Seed(ctx, store, lease, header, []conformance.FixtureChange{
		{Ref: sourceRef, Kind: "ontology", Op: model.OpPatch, Body: cfg.TargetOntologyBody},
		{Ref: model.Ref{ID: MappingID}, Kind: "migration", Op: model.OpCreate, Body: mapping},
		{Ref: model.Ref{ID: MarkerID}, Kind: "migration", Op: model.OpCreate, Body: seal},
	}); err != nil {
		t.Fatal(err)
	}
	reader, err := store.Read(ctx, driver.View{Incarnation: meta.Incarnation, At: &cut})
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	if _, _, err := ReadOverlayBindings(ctx, store, reader, snapshot); err != nil {
		t.Fatalf("scope-only receipt: %v", err)
	}
	inv, err := store.ReadCheckpointInventory(ctx, reader.Snapshot())
	if err != nil {
		t.Fatal(err)
	}
	defer inv.Close()
	provider, err := workflow.ScanScopeCheckpoint(ctx, inv, driver.CoreSnapshotExpectation{StoreID: meta.StoreID, Incarnation: meta.Incarnation, Head: cut}, nil)
	if err != nil {
		t.Fatal(err)
	}
	catalog, err := ReadPinnedOverlayCatalog(ctx, store, inv, snapshot, provider)
	if err != nil || catalog.Identity {
		t.Fatalf("scope-only overlay catalog: %+v, %v", catalog, err)
	}
	if epoch, err := IdentityEpoch(ctx, store, reader); epoch != nil || !errors.Is(err, driver.ErrUnsupported) {
		t.Fatalf("scope-only receipt admitted identity writes: %+v, %v", epoch, err)
	}
	if _, err := Build(in, cfg, snapshot); err == nil || !strings.Contains(err.Error(), "base.types.unused.fields.title") {
		t.Fatalf("new publication accepted unused integer title or failed for a different reason: %v", err)
	}
}

func TestReopenedReaderUsesPublishedMembershipAfterMove(t *testing.T) {
	ctx := context.Background()
	store := memory.New()
	t.Cleanup(func() { _ = store.Close() })
	lease, err := store.Lease(ctx, "scope-migration", driver.LeaseTTL)
	if err != nil {
		t.Fatal(err)
	}
	in, cfg, snap := fixture(t)
	meta, err := store.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	in.Pins.StoreID, in.Pins.Incarnation = string(meta.StoreID), meta.Incarnation
	in.Pins.HistoryFloor = 0
	in.Versions[0].Baseline = false
	header := driver.ChangesetHeader{Time: cfg.Time, Principal: cfg.Principal}
	seed := func(changes ...conformance.FixtureChange) {
		t.Helper()
		if _, err := conformance.Seed(ctx, store, lease, header, changes); err != nil {
			t.Fatal(err)
		}
	}
	seed(conformance.FixtureChange{Ref: model.Ref{ID: in.Pins.SourceOntologyID}, Kind: "ontology", Op: model.OpCreate, Body: in.SourceOntologyBody},
		conformance.FixtureChange{Ref: model.RefByID(importedMirrorID, "0"), Kind: "edge", Op: model.OpCreate, Body: []byte(`{"from":"issue-1","to":"other","type":"blocks"}`)},
		conformance.FixtureChange{Ref: model.Ref{ID: "issue-1"}, Kind: "bead", Op: model.OpCreate, Body: in.Versions[0].Body})
	for rev := 2; rev <= 7; rev++ {
		if rev == 6 {
			seed(conformance.FixtureChange{Ref: model.Ref{ID: "issue-1"}, Kind: "bead", Op: model.OpPatch, Body: in.Versions[1].Body})
			continue
		}
		seed(conformance.FixtureChange{Ref: model.Ref{ID: "ordinary-unrelated"}, Kind: "fixture", Op: model.OpPatch, Body: []byte(`{"fixture":true}`)})
	}
	const providerTeam = workflow.ItemPrefix + "provider-team"
	checkpointPayload := func(generation uint64, status string) []byte {
		runs, items := map[string]any{}, map[string]any{}
		if status != "" {
			const runID = "workflow:run/provider-run"
			principal, err := driver.PrincipalKey(cfg.Principal)
			if err != nil {
				t.Fatal(err)
			}
			owner := map[string]string{"principal": principal, "project": "New"}
			runs[runID] = map[string]any{"id": runID, "template": "fixture", "project": "New", "owner": owner, "itemIds": []string{providerTeam}, "state": "active", "createdAt": cfg.Time}
			item := map[string]any{"id": providerTeam, "runId": runID, "project": "New", "owner": owner, "label": "group", "title": "Provider team", "type": "team", "status": status, "generation": generation}
			if status == "claimed" {
				item["claim"] = map[string]any{"principal": cfg.Principal, "expiresAt": cfg.Time.Add(time.Hour), "generation": generation}
			}
			items[providerTeam] = item
		}
		logical := map[string]any{"runs": runs, "items": items, "receipts": map[string]any{}}
		return raw(t, map[string]any{"values": map[string]any{"workflow/state": map[string]any{"revision": generation, "value": logical}}})
	}
	if _, err := store.SaveCheckpoint(ctx, lease, driver.SourcePlaneWorkflowNamespaceV1, 0, checkpointPayload(1, "")); err != nil {
		t.Fatal(err)
	}
	r7 := model.Natural64(7)
	inv7, err := store.ReadCheckpointInventory(ctx, driver.View{Incarnation: meta.Incarnation, At: &r7})
	if err != nil {
		t.Fatal(err)
	}
	prior, err := workflow.ScanScopeCheckpoint(ctx, inv7, driver.CoreSnapshotExpectation{StoreID: meta.StoreID, Incarnation: meta.Incarnation, Head: r7}, nil)
	_ = inv7.Close()
	if err != nil {
		t.Fatal(err)
	}
	in.Pins.Providers = []ProviderPin{{Namespace: prior.Namespace.Key, Binding: prior.Namespace.Key, Generation: prior.Namespace.Expected, CheckpointDigest: prior.CheckpointSHA256, LogicalDigest: prior.LogicalSHA256, InventoryDigest: prior.InventorySHA256}}
	plan, err := Build(in, cfg, snap)
	if err != nil {
		t.Fatal(err)
	}
	staged, err := Stage(plan, in, cfg, snap, "")
	if err != nil {
		t.Fatal(err)
	}
	changes := make([]conformance.FixtureChange, 0, len(staged.Changes))
	for _, change := range staged.Changes {
		op := model.OpCreate
		if change.Before != nil {
			op = model.OpPatch
		}
		changes = append(changes, conformance.FixtureChange{Ref: model.Ref{ID: change.ID}, Kind: change.Kind, Op: op, Body: change.After})
	}
	header.Kind = model.ChangesetMigration
	header.Chain = staged.ReceiptChain
	seed(changes...)
	header.Kind = model.ChangesetWrite
	header.Chain = nil
	contextAt := func(rev uint64) (map[string]string, error) {
		r := model.Natural64(rev)
		reader, err := store.Read(ctx, driver.View{Incarnation: meta.Incarnation, At: &r})
		if err != nil {
			return nil, err
		}
		defer reader.Close()
		if rev == staged.Revision {
			return ReadOverlayContexts(ctx, store, reader, snap)
		}
		inv, err := store.ReadCheckpointInventory(ctx, reader.Snapshot())
		if err != nil {
			return nil, err
		}
		defer inv.Close()
		provider, err := workflow.ScanScopeCheckpoint(ctx, inv, driver.CoreSnapshotExpectation{StoreID: meta.StoreID, Incarnation: meta.Incarnation, Head: r}, nil)
		if err != nil {
			return nil, err
		}
		sources, _, err := ReadPinnedOverlayBindings(ctx, store, inv, snap, provider)
		return sources, err
	}
	for _, move := range []bool{false, true} {
		at := uint64(8)
		want := "New"
		if move {
			previous := plan.Edges[0]
			next := previous
			next.Target = NodeRef{Type: "team", ID: "team-2"}
			next.Revision = 9
			seed(conformance.FixtureChange{Ref: model.Ref{ID: edgeID(previous)}, Kind: "edge", Op: model.OpDelete}, conformance.FixtureChange{Ref: model.Ref{ID: edgeID(next)}, Kind: "edge", Op: model.OpCreate, Body: raw(t, next)})
			at, want = 9, "Old"
		}
		overlays, err := contextAt(at)
		if err != nil || overlays["issue-1"] != want {
			t.Fatalf("at %d resolved %#v, %v", at, overlays, err)
		}
	}
	// An unversioned provider can change with the core head still at 9.
	// A fresh scan succeeds at each generation; both stale and invented
	// projections fail against the second pinned reader.
	r9 := model.Natural64(9)
	head := driver.CoreSnapshotExpectation{StoreID: meta.StoreID, Incarnation: meta.Incarnation, Head: r9}
	var old workflow.ScopeCheckpointInventory
	for generation := uint64(2); generation <= 3; generation++ {
		payload := checkpointPayload(generation, "open")
		if _, err := store.SaveCheckpoint(ctx, lease, driver.SourcePlaneWorkflowNamespaceV1, generation-1, payload); err != nil {
			t.Fatal(err)
		}
		inv, err := store.ReadCheckpointInventory(ctx, driver.View{Incarnation: meta.Incarnation, At: &r9})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = inv.Close() })
		provider, err := workflow.ScanScopeCheckpoint(ctx, inv, head, nil)
		if err != nil {
			t.Fatal(err)
		}
		sources, targets, sealed, err := ReadPinnedOverlayInputs(ctx, store, inv, snap, provider)
		if err != nil || sources["issue-1"] != "Old" || targets["team-2"] != "Old" || targets[providerTeam] != providerTeam || sealed["team-2"] != "Old" || sealed[providerTeam] != "" {
			t.Fatalf("provider-only generation %d: sources=%v targets=%v err=%v", generation, sources, targets, err)
		}
		if generation == 3 {
			if _, _, err := ReadPinnedOverlayBindings(ctx, store, inv, snap, old); err == nil {
				t.Fatal("accepted stale provider generation at equal core revision")
			}
			changed := provider
			changed.Items = []workflow.ScopeProviderItem{{ID: "invented", Type: "team", Status: "todo"}}
			if _, _, err := ReadPinnedOverlayBindings(ctx, store, inv, snap, changed); err == nil {
				t.Fatal("accepted a modified provider projection")
			}
			if _, _, err := ReadOverlayBindings(ctx, store, inv, snap); err == nil {
				t.Fatal("accepted unverified provider state after cutover")
			}
		}
		old = provider
	}
	if got, err := contextAt(8); err != nil || got["issue-1"] != "New" {
		t.Fatalf("historical cutover consulted a later provider state: %v, %v", got, err)
	}
	r8 := model.Natural64(8)
	atR, err := store.Read(ctx, driver.View{Incarnation: meta.Incarnation, At: &r8})
	if err != nil {
		t.Fatal(err)
	}
	defer atR.Close()
	t.Run("ImportedSourceEdgeCannotBeRevisedAtCutover", func(t *testing.T) {
		replay, err := OpenPublication(ctx, store, atR)
		if err != nil || replay == nil {
			t.Fatalf("authenticate cutover with legacy mirror: %v", err)
		}
		for _, revision := range []model.Revision{"8", "9"} {
			forged := importedMirrorRevisionReader{Reader: atR, revision: revision}
			if _, err := OpenPublication(ctx, store, forged); err == nil || !strings.Contains(err.Error(), "revised at or after cutover") {
				t.Fatalf("cutover scan accepted imported edge revision %s: %v", revision, err)
			}
			if _, _, err := readBindings(ctx, forged, snap, replay, nil, nil); err == nil || !strings.Contains(err.Error(), "revised at or after cutover") {
				t.Fatalf("overlay scan accepted imported edge revision %s: %v", revision, err)
			}
		}
	})
	t.Run("IdentityEpochUsesIndependentReceipt", func(t *testing.T) {
		for _, marked := range []bool{false, true} {
			// Reopen the historical view; the provider inventory at seven is closed.
			v := atR.Snapshot()
			if !marked {
				n := model.Natural64(7)
				v.At = &n
			}
			rd, err := store.Read(ctx, v)
			if err != nil {
				t.Fatal(err)
			}
			e, err := IdentityEpoch(ctx, store, rd)
			rd.Close()
			if e != nil || marked && !errors.Is(err, driver.ErrUnsupported) || !marked && err != nil {
				t.Fatalf("identity epoch at %s: %#v %v", v.At, e, err)
			}
		}
		forged := plan.Commitment
		forged.ConfigDigest = bytesHash([]byte("different allocator input"))
		if _, err := IdentityEpoch(ctx, store, markerReader{Reader: atR, body: raw(t, forged)}); err == nil {
			t.Fatal("accepted a marker without the matching changeset")
		}
	})
	t.Run("sealed scope routing", func(t *testing.T) {
		routes, err := ReadScopeProjects(ctx, atR, &plan.Commitment)
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range plan.Mapping {
			if project, ok := routes.Project(entry.Target.ID); !ok || project != entry.SourceName {
				t.Fatalf("scope %q routes to %q, want %q", entry.Target.ID, project, entry.SourceName)
			}
			if _, ok := routes.Project(entry.SourceName); ok {
				t.Fatalf("legacy name %q accepted as a new target's routing key", entry.SourceName)
			}
		}
		if project, ok := routes.Project("new-scope-id"); !ok || project != "new-scope-id" {
			t.Fatalf("new scope route = %q, %t", project, ok)
		}
		tampered := plan.Commitment
		tampered.MappingDigest = bytesHash([]byte("different mapping"))
		if _, err := ReadScopeProjects(ctx, atR, &tampered); err == nil {
			t.Fatal("unbound migration mapping supplied routing context")
		}
	})
	for _, floor := range []model.Revision{r8, r9} {
		short := raisedFloor{Store: store, floor: floor}
		_, _, err := ReadOverlayBindings(ctx, short, atR, snap)
		var truncated driver.ErrTruncated
		if !errors.As(err, &truncated) || truncated.Floor != floor {
			t.Fatalf("floor %s accepted incomplete R receipt or lost typed refusal: %v", floor, err)
		}
	}
	for _, field := range []string{"planDigest", "archiveDigest"} {
		changed := plan.Commitment
		if field == "planDigest" {
			changed.PlanDigest = bytesHash([]byte("different plan"))
		} else {
			changed.Pins.ArchiveDigest = bytesHash([]byte("different archive"))
		}
		corrupt := markerReader{Reader: atR, body: raw(t, changed)}
		if _, _, err := ReadOverlayBindings(ctx, store, corrupt, snap); err == nil {
			t.Fatalf("accepted %s from a marker inconsistent with the migration log", field)
		}
	}
	// The provider's physical project is New, but it offers its own ID as
	// a target workflow. Its internal open state resolves to the type's
	// initial status. The archived issue has no membership obligation.
	priorEdge := plan.Edges[0]
	priorEdge.Target = NodeRef{Type: "team", ID: "team-2"}
	newEdge := priorEdge
	newEdge.Target = NodeRef{Type: "team", ID: providerTeam}
	newEdge.Revision = 10
	seed(conformance.FixtureChange{Ref: model.Ref{ID: edgeID(priorEdge)}, Kind: "edge", Op: model.OpDelete},
		conformance.FixtureChange{Ref: model.Ref{ID: edgeID(newEdge)}, Kind: "edge", Op: model.OpCreate, Body: raw(t, newEdge)},
		conformance.FixtureChange{Ref: model.Ref{ID: "archived-issue"}, Kind: "bead", Op: model.OpCreate, Body: []byte(`{"id":"archived-issue","type":"issue","name":"Retired","status":"todo","fields":{},"revision":10,"archived":true}`)})
	got, err := contextAt(10)
	if err != nil || got["issue-1"] != providerTeam {
		t.Fatalf("provider scope or archived member: %v, %v", got, err)
	}
	if _, ok := got["archived-issue"]; !ok {
		t.Fatal("archived node missing from member map")
	}
	for i, state := range []string{"claimed", "closed", "open"} {
		generation := uint64(4 + i)
		if _, err := store.SaveCheckpoint(ctx, lease, driver.SourcePlaneWorkflowNamespaceV1, generation-1, checkpointPayload(generation, state)); err != nil {
			t.Fatal(err)
		}
		got, err := contextAt(10)
		if state == "open" {
			if err != nil || got["issue-1"] != providerTeam {
				t.Fatalf("reopened scope: %v, %v", got, err)
			}
		} else if !errors.Is(err, scopeclosure.ErrInvalid) {
			t.Fatalf("inactive provider scope at %s: %v", state, err)
		}
	}
	t.Run("WorkflowRetirementIgnoresImportedSourceEdges", func(t *testing.T) {
		at := model.Natural64(10)
		base := driver.CoreSnapshotExpectation{StoreID: meta.StoreID, Incarnation: meta.Incarnation, Head: at}
		inv, err := store.ReadCheckpointInventory(ctx, driver.View{Incarnation: meta.Incarnation, At: &at})
		if err != nil {
			t.Fatal(err)
		}
		defer inv.Close()
		retirement := workflowRetirement{ids: []string{providerTeam}}
		if err := retirement.prepare(ctx, inv, base, r8, nil); err != nil || len(retirement.edges) != 1 || retirement.edges[0].row.Ref.ID != edgeID(newEdge) {
			t.Fatalf("prepare retirement with legacy mirror: %+v, %v", retirement.edges, err)
		}
	})
	seed(conformance.FixtureChange{Ref: model.Ref{ID: MappingID}, Kind: "migration", Op: model.OpPatch, Body: []byte(`{"bindings":[]}`)})
	if _, err := contextAt(11); err == nil {
		t.Fatal("accepted replacement mapping")
	}
}

// A restore may retain rows while pruning the independent changeset receipt.
type raisedFloor struct {
	driver.Store
	floor model.Revision
}

func (s raisedFloor) Meta(ctx context.Context) (driver.Meta, error) {
	m, err := s.Store.Meta(ctx)
	m.HistoryFloor = s.floor
	return m, err
}

type markerReader struct {
	driver.Reader
	body []byte
}

func (r markerReader) Get(ctx context.Context, refs []model.Ref) ([]driver.Record, error) {
	rows, err := r.Reader.Get(ctx, refs)
	for i := range rows {
		if rows[i].Ref.ID == MarkerID {
			rows[i].Body = r.body
		}
	}
	return rows, err
}

func TestMigrationPreservesConfiguredEmptyScopeAndOverlayOnlyRelation(t *testing.T) {
	in, cfg, _ := fixture(t)
	old, err := ontology.DecodeSource(in.SourceOntologyBody)
	if err != nil {
		t.Fatal(err)
	}
	old.Overlays = map[string]ontology.Document{"Empty": {}}
	in.SourceOntologyBody = raw(t, old)
	in.Pins.SourceOntologyDigest = bytesHash(in.SourceOntologyBody)
	names, err := Names(in)
	if err != nil || !slices.Equal(names, []string{"Empty", "New", "Old"}) {
		t.Fatalf("legacy scope names %v, %v", names, err)
	}
	cfg.Targets["Empty"] = Target{ID: "team-3"}
	next, err := ontology.DecodeSource(cfg.TargetOntologyBody)
	if err != nil {
		t.Fatal(err)
	}
	declarations := next.Base.ScopeRelations
	next.Base.ScopeRelations = nil
	next.Overlays = map[string]ontology.Document{}
	for _, name := range names {
		next.Overlays[name] = ontology.Document{ScopeRelations: declarations}
	}
	cfg.TargetOntologyBody = raw(t, next)
	snap, problems := next.Candidate(model.Natural64(8))
	if len(problems) != 0 {
		t.Fatal(problems)
	}
	in.Pins.OntologyDigest = snap.Digest()
	plan, err := Build(in, cfg, snap)
	if err != nil || len(plan.Mapping) != 3 || plan.Mapping[0].Target.ID != "team-3" || len(plan.Edges) != 1 {
		t.Fatalf("configured empty scope or overlay-only relation missing: %v, %v", plan.Mapping, err)
	}
}

func TestMigrationMaterializesDeclaredDefaultsWithoutReplacingFalseOrZero(t *testing.T) {
	for _, explicit := range []bool{false, true} {
		in, cfg, _ := fixture(t)
		target, err := ontology.DecodeSource(cfg.TargetOntologyBody)
		if err != nil {
			t.Fatal(err)
		}
		typ := target.Base.Types["issue"]
		f := typ.Fields["template"]
		f.Default = true
		typ.Fields["template"] = f
		snap, problems := target.Candidate(model.Natural64(8))
		if len(problems) != 0 {
			t.Fatal(problems)
		}
		cfg.TargetOntologyBody = raw(t, target)
		in.Pins.OntologyDigest = snap.Digest()
		fields := map[string]any{"title": "Sparse", "status": "todo"}
		wantPriority, wantTemplate := "2", "true"
		if explicit {
			fields["priority"], fields["template"] = 0, false
			wantPriority, wantTemplate = "0", "false"
		}
		in.Versions[1].Body = raw(t, map[string]any{"id": "issue-1", "type": "issue", "project": "New", "fields": fields})
		plan, err := Build(in, cfg, snap)
		if err != nil {
			t.Fatal(err)
		}
		i := slices.IndexFunc(plan.Changes, func(c Change) bool { return c.ID == "issue-1" })
		if i < 0 {
			t.Fatal("missing migrated issue")
		}
		node, err := object(plan.Changes[i].After)
		if err != nil {
			t.Fatal(err)
		}
		after, err := object(node["fields"])
		if err != nil || string(node["name"]) != `"Sparse"` || after["title"] != nil || after["status"] != nil || string(after["priority"]) != wantPriority || string(after["template"]) != wantTemplate {
			t.Fatalf("explicit %t: migrated core name %s fields %s: %v", explicit, node["name"], node["fields"], err)
		}
	}
}

func TestNativeProjectionLabelMirrorMigratesOnce(t *testing.T) {
	f, err := os.Open(filepath.Join(os.Getenv("TEST_SRCDIR"), os.Getenv("TEST_WORKSPACE"), "internal/integration/converterroundtrip/testdata/public-complete-root-990eb800.tar"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	archive, err := dumpformat.Read(f)
	if err != nil {
		t.Fatal(err)
	}
	defer archive.ReleaseNativeDecoded()
	projection, err := nativeprojection.BuildForInspection(archive)
	if err != nil {
		t.Fatal(err)
	}
	defer projection.Close()
	image, err := projection.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(image.Records, func(r driver.Record) bool { return r.Kind == "bead" && r.Ref.ID == "demo-42v" })
	if i < 0 {
		t.Fatal("native producer omitted labeled record")
	}
	row := image.Records[i]
	before, err := object(row.Body)
	if err != nil {
		t.Fatal(err)
	}
	beforeFields, err := object(before["fields"])
	if err != nil || string(before["labels"]) != `["public-source-label"]` || !bytes.Equal(before["labels"], beforeFields["labels"]) {
		t.Fatalf("missing producer label mirror: %s, %v", row.Body, err)
	}
	in, cfg, snap := fixture(t)
	in.Versions = []Version{{ID: row.Ref.ID, Revision: 6, Body: row.Body}}
	cfg.Targets = map[string]Target{"demo": {ID: "native-scope"}}
	plan, err := Build(in, cfg, snap)
	if err != nil {
		t.Fatal(err)
	}
	i = slices.IndexFunc(plan.Changes, func(c Change) bool { return c.ID == row.Ref.ID })
	if i < 0 || !bytes.Equal(plan.Changes[i].Before, row.Body) {
		t.Fatal("original native bytes missing")
	}
	after, err := object(plan.Changes[i].After)
	if err != nil {
		t.Fatal(err)
	}
	fields, err := object(after["fields"])
	if err != nil || after["labels"] != nil || !bytes.Equal(fields["labels"], beforeFields["labels"]) || !bytes.Equal(after["metadata"], before["metadata"]) {
		t.Fatalf("label mirror migration changed source metadata or labels: %v", err)
	}
}

func TestMigrationLabelFieldPresenceAndConflicts(t *testing.T) {
	for _, tc := range []struct {
		name, top, field, want string
		declared, refuse       bool
	}{
		{"top only", `["alpha"]`, "", `["alpha"]`, true, false}, {"field only", "", `["alpha"]`, `["alpha"]`, true, false},
		{"absent selects default", "", "", `["default"]`, true, false}, {"empty suppresses default", "[]", "", "[]", true, false}, {"explicit field empty", "", "[]", "[]", true, false},
		{"legacy null mirror", "null", "", "[]", true, false}, {"undeclared empty", "[]", "", "", false, false}, {"undeclared nonempty", `["alpha"]`, "", "", false, true},
		{"conflicting values", `["a"]`, `["b"]`, "", true, true}, {"conflicting empty", "[]", `["b"]`, "", true, true},
		{"untyped legacy value", `[1]`, "", "", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in, cfg, _ := fixture(t)
			candidate, err := ontology.DecodeSource(cfg.TargetOntologyBody)
			if err != nil {
				t.Fatal(err)
			}
			fields := candidate.Base.Types["issue"].Fields
			if tc.declared {
				fields["labels"] = ontology.Field{Type: "strings", Default: []string{"default"}}
			} else {
				delete(fields, "labels")
			}
			snap, problems := candidate.Candidate(model.Natural64(8))
			if len(problems) != 0 {
				t.Fatal(problems)
			}
			cfg.TargetOntologyBody = raw(t, candidate)
			in.Pins.OntologyDigest = snap.Digest()
			body, err := object(in.Versions[1].Body)
			if err != nil {
				t.Fatal(err)
			}
			authored, err := object(body["fields"])
			if err != nil {
				t.Fatal(err)
			}
			if tc.top != "" {
				body["labels"] = json.RawMessage(tc.top)
			}
			if tc.field != "" {
				authored["labels"] = json.RawMessage(tc.field)
			}
			body["fields"] = raw(t, authored)
			in.Versions[1].Body = raw(t, body)
			plan, err := Build(in, cfg, snap)
			if tc.refuse {
				if err == nil {
					t.Fatal("accepted ambiguous or unrepresentable data")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			i := slices.IndexFunc(plan.Changes, func(c Change) bool { return c.ID == "issue-1" })
			if i < 0 || !bytes.Equal(plan.Changes[i].Before, in.Versions[1].Body) {
				t.Fatal("wrong migrated version")
			}
			row := plan.Changes[i]
			after, err := object(row.After)
			if err != nil {
				t.Fatal(err)
			}
			f, err := object(after["fields"])
			if err != nil || after["labels"] != nil || string(f["labels"]) != tc.want {
				t.Fatalf("got %s, %v", row.After, err)
			}
			after["labels"] = json.RawMessage("[]")
			if _, _, _, err := scopeprojection.MigratedDocument(driver.Record{Ref: model.Ref{ID: row.ID}, Kind: "bead", Revision: model.Natural64(8), Body: raw(t, after)}); err == nil {
				t.Fatal("accepted obsolete mirror in migrated candidate input")
			}
		})
	}
}

func TestSupportsReadyRefs(t *testing.T) {
	_, config, _ := fixture(t)
	for _, tc := range []struct {
		name     string
		relation string
		change   func(*ontology.Source)
		want     bool
	}{
		{name: "default", want: true},
		{name: "matching relation", relation: "owner", want: true},
		{name: "wrong relation", relation: "other"},
		{name: "selected governor", change: func(src *ontology.Source) {
			r := src.Base.ScopeRelations["owner"]
			r.Membership.Overlay = ontology.ScopeOverlay{Mode: ontology.ScopeOverlaySelected}
			src.Base.ScopeRelations["owner"] = r
		}},
		{name: "two relations", change: func(src *ontology.Source) {
			src.Base.Types["spare"] = ontology.Type{Name: "Spare", Workflow: "issue"}
			r := src.Base.ScopeRelations["owner"]
			r.SourceTypes = []string{"spare"}
			src.Base.ScopeRelations["also-owner"] = r
		}},
		{name: "divergent overlay", change: func(src *ontology.Source) {
			r := src.Base.ScopeRelations["owner"]
			r.Membership.Active.Min = 0
			src.Overlays = map[string]ontology.Document{
				"Different": {ScopeRelations: map[string]ontology.ScopeRelation{"owner": r}},
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src, err := ontology.DecodeSource(config.TargetOntologyBody)
			if err != nil {
				t.Fatal(err)
			}
			if tc.change != nil {
				tc.change(&src)
			}
			snapshot, problems := src.Candidate(*src.MigrationRevision)
			if len(problems) != 0 {
				t.Fatal(problems)
			}
			policy := PolicyView{Ontology: snapshot}
			if got := policy.SupportsReadyRefs("group", tc.relation); got != tc.want {
				t.Fatalf("SupportsReadyRefs = %t, want %t", got, tc.want)
			}
		})
	}
}

func TestCoverageRefreshLookupRejectsStaleEpoch(t *testing.T) {
	ctx := t.Context()
	store := memory.New()
	defer store.Close()
	other := memory.New()
	defer other.Close()
	meta, err := store.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	base := driver.CoreSnapshotExpectation{StoreID: meta.StoreID, Incarnation: meta.Incarnation, Head: meta.Head}
	view := driver.View{Incarnation: base.Incarnation, At: &base.Head}
	inventory, err := store.ReadCheckpointInventoryMetadata(ctx, view)
	if err != nil {
		t.Fatal(err)
	}
	defer inventory.Close()
	sources, ok, err := metadataCheckpointSources(inventory, base, nil)
	if err != nil || !ok {
		t.Fatalf("checkpoint metadata: ok=%v err=%v", ok, err)
	}
	key := coverageRefreshKey{namespace: driver.CheckpointExpectation{
		StoreID: base.StoreID, Incarnation: base.Incarnation, Key: driver.SourcePlaneWorkflowNamespaceV1,
	}}
	cache := NewCoverageRefreshCache()
	_, _, previous := cache.verifiers(store, base)
	for _, reset := range []struct {
		name  string
		store driver.Store
		clear bool
	}{
		{name: "rebind", store: other},
		{name: "clear", store: other, clear: true},
	} {
		t.Run(reset.name, func(t *testing.T) {
			if reset.clear {
				cache.Clear()
			}
			_, _, current := cache.verifiers(reset.store, base)
			// Keep the exact same key and observations so only the epoch
			// distinguishes this entry from the in-flight refresh.
			cache.entries = []coverageRefreshEntry{{key: key, metadata: sources.Metadata.Observed}}
			if _, hit := cache.lookup(previous, key, sources); hit {
				t.Fatal("a stale refresh reused an entry from a newer epoch")
			}
			if _, hit := cache.lookup(current, key, sources); !hit {
				t.Fatal("a current refresh missed the matching entry")
			}
			previous = current
		})
	}
}
