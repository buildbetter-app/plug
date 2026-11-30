package converterroundtrip_test

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/ontologyops"
	"github.com/buildbetter-app/plugs/internal/core/pipeline"
	"github.com/buildbetter-app/plugs/internal/core/scopemigration"
	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/internal/integration/converterroundtrip"
	"github.com/buildbetter-app/plugs/internal/integration/scoperehearsal"
	"github.com/buildbetter-app/plugs/internal/storage/conformance"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/buildbetter-app/plugs/plugins/workflow"
)

// Migrate the two archived projects, then publish a secondary membership for
// the restored workflow item while its primary membership still selects demo.
func migratedImportScope(t *testing.T, store driver.Store, lease driver.ActiveLease, profile driver.RestoreImportProfile, report converterroundtrip.Report) (ontology.Snapshot, model.Ref, service.ScopeSelector) {
	t.Helper()
	ctx := t.Context()
	encode := func(value any) []byte {
		t.Helper()
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	source := model.RefByID("ontology/imported-scopes", "0")
	legacy := ontology.Source{Base: ontology.DefaultDocument()}
	if _, err := conformance.Seed(ctx, store, lease, driver.ChangesetHeader{}, []conformance.FixtureChange{
		{Ref: source, Kind: "ontology", Op: model.OpCreate, Body: encode(legacy)},
	}); err != nil {
		t.Fatal(err)
	}

	const relation, edgeKind = "membership", "in-collection"
	doc := ontology.DeclaredDefaultDocument()
	doc.Types["issue"].Fields["closed_at"] = ontology.Field{Type: "string"}
	doc.Types["task"] = doc.Types["issue"] // the imported workflow retains the source task type
	collection := doc.Types["issue"]
	listReady := false
	collection.ReadyEligible = &listReady
	doc.Types["collection"] = collection
	doc.ScopeTypes = map[string]ontology.ScopeType{"collection": {NodeType: "collection", Active: ontology.ScopeActivity{StatusCategories: []ontology.Category{ontology.Unstarted}}}}
	doc.EdgeKinds = map[string]ontology.EdgeKind{edgeKind: {Properties: map[string]ontology.Field{"primary": {Type: "boolean", Required: true}}}}
	one := 1
	sourceTypes := []string{"issue", "task"}
	doc.ScopeRelations = map[string]ontology.ScopeRelation{relation: {
		Directed: true, EdgeKind: edgeKind, SourceTypes: sourceTypes, TargetScopeTypes: []string{"collection"},
		Membership: ontology.ScopeMembership{
			AllowNestedScopes: true,
			Predicates:        []ontology.ScopePredicate{{Property: "primary", Equals: true, Min: 1, Max: &one}},
			Overlay:           ontology.ScopeOverlay{Mode: ontology.ScopeOverlayFromPredicate, Property: "primary", Equals: true},
		},
	}}
	selected := service.ScopeSelector{Type: "collection", ID: "scope-empty"}
	seal, err := scoperehearsal.MigrateFixture(ctx, store, lease, source.ID, encode(ontology.Source{Base: doc}), scopemigration.Config{
		Time: time.Now().UTC(), Principal: profile.Admission.Actor, Relation: relation, EdgeKind: edgeKind, TargetType: "collection",
		SourceTypes: sourceTypes, Properties: model.LinkProperties{"primary": json.RawMessage("true")},
		Targets: map[string]scopemigration.Target{"demo": {ID: "scope-demo"}, "empty": {ID: selected.ID}},
	})
	if err != nil {
		t.Fatalf("migrate restored source: %v", err)
	}
	edge := scopemigration.Edge{
		Relation: relation, Kind: edgeKind, Revision: seal.Revision + 1,
		Source: scopemigration.NodeRef{Type: "task", ID: "workflow:item/restored"}, Target: scopemigration.NodeRef{Type: selected.Type, ID: selected.ID},
		Properties: model.LinkProperties{"primary": json.RawMessage("false")},
	}
	changed := insertImportedMembership(t, store, lease, seal, profile.Admission.Actor, edge, encode(edge))

	r, err := store.Read(ctx, driver.View{Incarnation: seal.Pins.Incarnation, At: &changed.Revision})
	if err != nil {
		t.Fatal(err)
	}
	rows, err := r.Get(ctx, []model.Ref{source})
	if closeErr := r.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	if err != nil || len(rows) != 1 {
		t.Fatalf("read migrated ontology: rows=%d err=%v", len(rows), err)
	}
	before := rows[0]
	catalog, err := ontology.DecodeSource(before.Body)
	if err != nil {
		t.Fatal(err)
	}
	revision := model.Natural64(edge.Revision + 1)
	catalog.CoverageRevision = &revision
	after := encode(catalog)
	req := pipeline.ProtectedApplyRequest{
		BaseRevision: changed.Revision, PlanDigest: model.CanonicalDigest(after),
		Source: pipeline.ProtectedRecordChange{Ref: source, Kind: "ontology", FromRevision: before.Revision, Before: before.Body, After: after, ChangedPaths: []string{"/coverageRevision"}, Operation: model.OpPatch},
	}
	build := ontologyops.NewCoverageBuilder(store, func(context.Context) (*workflow.ScopeSourceAdmission, error) {
		return &workflow.ScopeSourceAdmission{Binding: report.SourcePlanes.Providers[0], Plan: *profile.SourcePlanes, OriginSHA256: report.SourceOriginSHA256()}, nil
	})
	publication, err := build(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	req.CoverageDigest, err = publication.Digest()
	if err != nil {
		t.Fatal(err)
	}
	writer := pipeline.New(store, lease, pipeline.WithProtectedCoverage(build))
	out, err := writer.ApplyProtected(ctx, profile.Admission.Actor, req, model.WriteMeta{Method: "ontology.apply", IdempotencyKey: "ffca0000000000000000000000000001"})
	if err != nil || out.Commit.Revision != revision {
		t.Fatalf("certify current imported membership: revision=%s err=%v", out.Commit.Revision, err)
	}
	snap, issues := catalog.Candidate(revision)
	if len(issues) > 0 {
		t.Fatal(issues)
	}
	return snap, source, selected
}

// A marked ledger requires the property source and ID reservation in the
// same write as the new edge. The next protected publication certifies the
// full graph, including this edge and the restored checkpoint generation.
func insertImportedMembership(t *testing.T, store driver.Store, lease driver.ActiveLease, seal scopemigration.Commitment, by model.PrincipalRef, edge scopemigration.Edge, body []byte) model.Changeset {
	t.Helper()
	ctx := t.Context()
	ref := model.RefByID("secondary-import-membership", "0")
	tx, err := store.Write(ctx, lease)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Close()
	keys := []driver.LockKey{{Kind: driver.LockRecord, Ref: &ref}, driver.GraphBlockingSentinelLock, driver.NameRegistryLock(ref.ID)}
	var locks driver.LockSet
	for _, key := range keys {
		locks = append(locks, driver.LockRequest{Key: key, Mode: driver.LockUpdate})
	}
	if _, err := tx.Lock(ctx, locks); err != nil {
		t.Fatal(err)
	}
	head, err := tx.Head(ctx)
	if err != nil || head != model.Natural64(seal.Revision) {
		t.Fatalf("unexpected head after migration: %s err=%v", head, err)
	}
	if err := tx.Put(ctx, driver.Record{Ref: ref, Kind: "edge", Body: body}); err != nil {
		t.Fatal(err)
	}
	projection := driver.EdgePropertySource{
		Anchor: ref, Source: model.RefByID(edge.Source.ID, "0"), Project: "demo", Relation: edge.Relation, BodyDigest: driver.EdgePropertyBodyDigest(body),
		Links: []driver.SourceLink{{Kind: edge.Kind, Relation: edge.Relation, To: model.RefByID(edge.Target.ID, "0"), Properties: edge.Properties, Active: true}},
	}
	if err := tx.(driver.EdgePropertyIndexWriter).StageEdgePropertySource(ctx, projection); err != nil {
		t.Fatal(err)
	}
	name := driver.NameFact{Spelling: ref.ID, Claim: driver.NameReservation{Kind: driver.NameID, ID: ref.ID, From: model.Natural64(edge.Revision)}}
	if err := driver.StageNameFacts(ctx, tx, []driver.NameFact{name}); err != nil {
		t.Fatal(err)
	}
	if err := tx.BumpSentinels(ctx, []driver.Sentinel{driver.SentinelGraphBlocking}); err != nil {
		t.Fatal(err)
	}
	changed, err := tx.Commit(ctx, driver.ChangesetHeader{
		Incarnation: seal.Pins.Incarnation, Kind: model.ChangesetWrite, Time: time.Now().UTC(), Principal: by, LockKeys: keys,
		Changes: []model.ChangeRecord{{Ref: ref, Op: model.OpCreate, FromRevision: "0", ChangedPaths: []string{"*"}}},
	})
	if err != nil || changed.Revision != model.Natural64(edge.Revision) {
		t.Fatalf("persist secondary membership: revision=%s err=%v", changed.Revision, err)
	}
	return changed
}
