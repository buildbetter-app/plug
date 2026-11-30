package sourceactivation

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/buildbetter-app/plugs/internal/core/checkpointmeta"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/scopeclosure"
	"github.com/buildbetter-app/plugs/internal/core/scopecoverage"
	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/internal/storage/conformance"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// ReceiptCoverage exercises the checkpoint writer, joined graph writer and
// point-reader contract against the same disposable store.
func ReceiptCoverage(t *testing.T, store driver.Store, lease driver.ActiveLease) func(driver.Store) {
	t.Helper()
	ctx := t.Context()
	const ns = driver.SourcePlaneWorkflowNamespaceV1
	cp := store.(driver.CheckpointStore)
	meta, err := store.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	admin := model.PrincipalRef{Kind: "user", ID: "fixture"}
	digest := strings.Repeat("a", 64)
	owners := checkpointmeta.CoreOwners()
	contributors := map[string]uint64{ns: 0}
	var installs uint64
	var ordinarySources []driver.EdgePropertySource
	install := func(generation uint64) (model.Revision, string) {
		t.Helper()
		m, err := store.Meta(ctx)
		if err != nil {
			t.Fatal(err)
		}
		installs++
		publication := fmt.Sprintf("%064x", installs)
		contributors[ns] = generation
		build := driver.EdgePropertyBuild{Base: driver.CoreSnapshotExpectation{StoreID: m.StoreID, Incarnation: m.Incarnation, Head: m.Head}, Sources: ordinarySources, ProviderGenerations: contributors, Metadata: &owners, OntologyDigest: digest, PublicationDigest: publication}
		writer := propertyFixtureStore{Store: store, stage: func(w driver.EdgePropertyIndexWriter) error { return w.StageEdgePropertyIndex(ctx, build) }}
		ref := model.RefByID(fmt.Sprintf("ontology/v%d", installs), "0")
		result, err := conformance.Seed(ctx, writer, lease, driver.ChangesetHeader{}, []conformance.FixtureChange{{Kind: "ontology", Ref: ref, Op: model.OpCreate, Body: []byte(`{}`)}})
		if err != nil {
			t.Fatal(err)
		}
		return result.Revision, publication
	}
	epoch, publication := install(0)
	certificate := func(s driver.Store, at *model.Revision) (driver.EdgePropertyCertificate, error) {
		r, err := s.Read(ctx, driver.View{Incarnation: meta.Incarnation, At: at})
		if err != nil {
			return driver.EdgePropertyCertificate{}, err
		}
		defer r.Close()
		return r.(driver.EdgePropertyDefinitionReader).EdgePropertyDefinitions(ctx, digest)
	}
	verify := func(s driver.Store, installed, observed uint64) map[string]uint64 {
		t.Helper()
		c, err := certificate(s, nil)
		actual, ok := c.ObservedInventory[ns]
		base, hasBase := c.ProviderGenerations[ns]
		if err != nil || !ok || !hasBase || c.Generation != epoch || c.PublicationDigest != publication || actual != observed || base != installed {
			t.Fatalf("scope proof at %s, want installed %d observed %d: %+v, %v", epoch, installed, observed, c, err)
		}
		return c.ObservedInventory
	}
	image := func(g uint64, items string) []byte {
		return []byte(fmt.Sprintf(`{"values":{"workflow/state":{"revision":%d,"value":{"runs":{},"items":%s,"receipts":{"request":{"key":"request"}},"audit":[{"event":"receipt-%d"}]}}}}`, g, items, g))
	}
	save := func(ctx context.Context, key string, expected uint64, raw []byte) error {
		_, err := cp.SaveCheckpoint(ctx, lease, key, expected, raw)
		return err
	}
	checked := driver.WithWorkflowReceiptCheck(ctx)
	noop := func(inventory map[string]uint64, mutation *driver.CheckpointMutation) error {
		tx, err := store.Write(ctx, lease)
		if err != nil {
			return err
		}
		defer tx.Close()
		defer tx.Rollback(ctx)
		if _, err = tx.Lock(ctx, nil); err != nil {
			return err
		}
		if _, err = tx.Head(ctx); err != nil {
			return err
		}
		if inventory != nil {
			if err = tx.(driver.CheckpointInventoryGuardTx).ExpectCheckpointInventory(ctx, inventory); err != nil {
				return err
			}
		}
		if mutation != nil {
			if err = mutation.Stage(ctx, tx.(driver.CheckpointWriteTx)); err != nil {
				return err
			}
		}
		_, err = tx.(driver.NoopCommitter).CommitNoop(ctx, driver.ChangesetHeader{Incarnation: meta.Incarnation, Kind: model.ChangesetWrite, Principal: admin})
		return err
	}
	old := verify(store, 0, 0)
	if err := save(checked, ns, 0, image(1, "{}")); err != nil {
		t.Fatal(err)
	}
	fresh := verify(store, 0, 1)
	if err := noop(old, nil); !errors.Is(err, driver.ErrCheckpointConflict) {
		t.Fatalf("stale authorization across first receipt: %v", err)
	}
	if err := noop(fresh, &driver.CheckpointMutation{Key: ns, Expected: 1, Payload: image(2, "{}"), CheckWorkflowReceipts: true}); err != nil {
		t.Fatal(err)
	}
	verify(store, 0, 2)
	// Carry the receipt-only proof through a subsequent ordinary graph writer
	// publication before reopening the store. This is the cold-start boundary
	// that used to require a manual coverage refresh.
	memberRef := model.RefByID("member", model.Natural64(0))
	memberBody := []byte(`{"id":"member","type":"ticket","status":"todo","fields":{"status":"todo","title":"Before"}}`)
	ordinary := propertyFixtureStore{Store: store}
	memberRecord := conformance.FixtureChange{Kind: "bead", Ref: memberRef, Op: model.OpCreate, Body: memberBody, Graph: &conformance.FixtureGraphSource{}}
	created, err := conformance.Seed(ctx, ordinary, lease, driver.ChangesetHeader{Principal: admin}, []conformance.FixtureChange{memberRecord})
	if err != nil {
		t.Fatal(err)
	}
	ordinarySources = []driver.EdgePropertySource{receiptMemberSource(memberRecord)}
	verify(store, 0, 2)
	// A genuine provider change wins the CAS after a receipt was prepared.
	// Even a subsequent valid receipt cannot bridge that missing proof.
	member := `{"node":{"fields":{"flag":true},"links":[{"to":"team"}]}}`
	stale := driver.CheckpointMutation{Key: ns, Expected: 2, Payload: image(3, "{}"), CheckWorkflowReceipts: true}
	if err := save(checked, ns, 2, image(3, member)); err != nil {
		t.Fatal(err)
	}
	if err := noop(nil, &stale); !errors.Is(err, driver.ErrCheckpointConflict) {
		t.Fatalf("stale receipt overwrote provider change: %v", err)
	}
	if err := save(checked, ns, 3, image(4, member)); err != nil {
		t.Fatal(err)
	}
	if _, err := certificate(store, nil); !errors.Is(err, driver.ErrCheckpointConflict) {
		t.Fatalf("provider change retained scope coverage: %v", err)
	}
	previous := epoch
	epoch, publication = install(4)
	verify(store, 4, 4)
	if err := save(checked, ns, 4, image(5, member)); err != nil {
		t.Fatal(err)
	}
	verify(store, 4, 5)
	if _, err := certificate(store, &previous); !errors.Is(err, driver.ErrCheckpointConflict) {
		t.Fatalf("new installation extended previous proof: %v", err)
	}
	// Saving identical projected sections through an uncertified writer leaves
	// a gap.
	if err := save(ctx, ns, 5, image(6, member)); err != nil {
		t.Fatal(err)
	}
	if err := save(checked, ns, 6, image(7, member)); err != nil {
		t.Fatal(err)
	}
	if _, err := certificate(store, nil); !errors.Is(err, driver.ErrCheckpointConflict) {
		t.Fatalf("unchecked write bridged: %v", err)
	}
	epoch, publication = install(7)
	if err := save(checked, ns, 7, image(8, member)); err != nil {
		t.Fatal(err)
	}
	verify(store, 7, 8)
	const other = "plugin/workflow/replacement/durable"
	if err := save(checked, other, 0, image(1, member)); err != nil {
		t.Fatal(err)
	}
	if _, err := certificate(store, nil); !errors.Is(err, driver.ErrCheckpointConflict) {
		t.Fatalf("unadmitted namespace retained coverage: %v", err)
	}
	contributors[other] = 1
	epoch, publication = install(8)
	if err := save(checked, ns, 8, image(9, member)); err != nil {
		t.Fatal(err)
	}
	inventory := verify(store, 8, 9)
	return maintainReceiptClosure(t, store, lease, inventory, memberRecord, created.Revision, func(generation uint64) error {
		return save(checked, ns, generation, image(generation+1, member))
	})
}

func maintainReceiptClosure(t *testing.T, store driver.Store, lease driver.ActiveLease, inventory map[string]uint64, member conformance.FixtureChange, memberRevision model.Revision, advance func(uint64) error) func(driver.Store) {
	t.Helper()
	ctx := t.Context()
	meta, err := store.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	const namespace = driver.SourcePlaneWorkflowNamespaceV1
	doc := ontology.DefaultDocument()
	doc.Types["ticket"] = ontology.Type{Name: "Ticket", Workflow: "issue"}
	doc.Types["team"] = ontology.Type{Name: "Team", Workflow: "issue"}
	doc.ScopeTypes = map[string]ontology.ScopeType{"group": {NodeType: "team", Active: ontology.ScopeActivity{StatusCategories: []ontology.Category{ontology.Unstarted}}}}
	doc.EdgeKinds = map[string]ontology.EdgeKind{"association": {}}
	doc.ScopeRelations = map[string]ontology.ScopeRelation{"membership": {
		SourceTypes: []string{"ticket"}, TargetScopeTypes: []string{"group"}, EdgeKind: "association", Directed: true,
		Membership: ontology.ScopeMembership{Overlay: ontology.ScopeOverlay{Mode: ontology.ScopeOverlayAllAgree}},
	}}
	head, err := meta.Head.Uint64()
	if err != nil {
		t.Fatal(err)
	}
	installed := model.Natural64(head + 1)
	authored := ontology.Source{Base: doc, CoverageRevision: &installed}
	body, err := json.Marshal(authored)
	if err != nil {
		t.Fatal(err)
	}
	snapshot, problems := authored.Candidate(installed)
	if len(problems) != 0 {
		t.Fatal(problems)
	}
	source := driver.Record{Kind: "ontology", Ref: model.RefByID("ontology/maintained", "0"), Revision: installed, Body: body}
	team := driver.Record{Kind: "bead", Ref: model.RefByID("team", "0"), Revision: installed, Body: []byte(`{"id":"team","type":"team","status":"todo","fields":{"status":"todo"}}`)}
	edge := driver.Record{Kind: "edge", Ref: model.RefByID("edge/membership", "0"), Revision: installed, Body: []byte(fmt.Sprintf(`{"kind":"association","relation":"membership","source":{"id":"member","type":"ticket"},"target":{"id":"team","type":"team"},"revision":%d}`, head+1))}
	metadata := checkpointmeta.CoreOwners()
	input := scopecoverage.Input{
		Base:   driver.CoreSnapshotExpectation{StoreID: meta.StoreID, Incarnation: meta.Incarnation, Head: meta.Head},
		Source: source, Snapshot: snapshot, Metadata: &metadata, ProviderGenerations: inventory,
		WorkflowNamespace: namespace, ProviderDigest: strings.Repeat("c", 64),
		Nodes: []scopeclosure.Node{
			{ID: team.Ref.ID, Type: "team", Status: "todo", Revision: installed},
			{ID: member.Ref.ID, Type: "ticket", Status: "todo", Revision: memberRevision},
		},
		Edges: []scopeclosure.Edge{{Source: member.Ref.ID, Target: team.Ref.ID, Kind: "association", Relation: "membership", Revision: installed}},
		Sources: []driver.EdgePropertySource{
			receiptMemberSource(member),
			{Anchor: team.Ref, Source: team.Ref, Project: "demo", BodyDigest: driver.EdgePropertyBodyDigest(team.Body), Endpoint: &driver.EdgePropertyEndpoint{Type: "team", Status: "todo"}},
			{Anchor: edge.Ref, Source: member.Ref, Project: "demo", BodyDigest: driver.EdgePropertyBodyDigest(edge.Body), Relation: "membership", Links: []driver.SourceLink{{Kind: "association", To: team.Ref, Relation: "membership", Active: true}}},
		},
	}
	publication, err := scopecoverage.BuildContext(ctx, input)
	if err != nil {
		t.Fatal(err)
	}
	publishReceiptClosure(t, store, lease, publication, []driver.Record{source, team, edge})
	check := func(store driver.Store, at, published model.Revision, generation uint64) {
		t.Helper()
		r, err := store.Read(ctx, driver.View{Incarnation: meta.Incarnation})
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		if *r.Snapshot().At != at {
			t.Fatalf("wrong closure read head: %s, want %s", *r.Snapshot().At, at)
		}
		if err := scopecoverage.VerifyDefinitions(ctx, r, source, snapshot); err != nil {
			t.Fatalf("definitions at %s: %v", published, err)
		}
		compiled, problems := service.CompileStoredOntology(ctx, r, source, authored)
		if len(problems) != 0 {
			t.Fatalf("compile at %s: %v", at, problems)
		}
		image, err := scopecoverage.ReadClosure(ctx, r, source, compiled, "")
		if err != nil || image.Binding.Revision != published || image.Binding.OntologyRevision != installed ||
			image.Binding.WorkflowGeneration != generation || len(image.Rows) != 1 ||
			image.Rows[0].Ancestor != team.Ref.ID || image.Rows[0].Member != member.Ref.ID {
			t.Fatalf("closure at %s from publication %s: %+v, %v", at, published, image, err)
		}
	}
	editAfterReceipt := func(generation uint64, title string) model.Revision {
		t.Helper()
		if err := advance(generation); err != nil {
			t.Fatal(err)
		}
		member.Op = model.OpPatch
		member.Body = []byte(fmt.Sprintf(`{"id":"member","type":"ticket","status":"todo","fields":{"status":"todo","title":%q}}`, title))
		ordinary := propertyFixtureStore{Store: store}
		commit, err := conformance.Seed(ctx, ordinary, lease, driver.ChangesetHeader{}, []conformance.FixtureChange{member})
		if err != nil {
			t.Fatal(err)
		}
		return commit.Revision
	}
	originalGeneration := inventory[namespace]
	check(store, installed, installed, originalGeneration)
	edited := editAfterReceipt(originalGeneration, "Edited after installation")
	check(store, edited, installed, originalGeneration)

	inventory[namespace]++
	input.Base.Head = edited
	input.Nodes[1].Revision = edited
	input.Sources[0] = receiptMemberSource(member)
	refresh, err := scopecoverage.BuildRefresh(ctx, input, inventory)
	if err != nil {
		t.Fatal(err)
	}
	refreshed := publishReceiptClosure(t, store, lease, refresh, nil)
	generation := inventory[namespace]
	check(store, refreshed, refreshed, generation)
	edited = editAfterReceipt(generation, "Edited after refresh")
	check(store, edited, refreshed, generation)
	return func(s driver.Store) { check(s, edited, refreshed, generation) }
}

func receiptMemberSource(member conformance.FixtureChange) driver.EdgePropertySource {
	return driver.EdgePropertySource{
		Anchor: member.Ref, Source: member.Ref, Project: "demo", BodyDigest: driver.EdgePropertyBodyDigest(member.Body),
		Endpoint: &driver.EdgePropertyEndpoint{Type: "ticket", Status: "todo"},
	}
}

func publishReceiptClosure(t *testing.T, store driver.Store, lease driver.ActiveLease, publication *scopecoverage.Publication, records []driver.Record) model.Revision {
	t.Helper()
	ctx := t.Context()
	keys := publication.Locks()
	sentinels := []driver.Sentinel{driver.SentinelGraphBlocking, driver.SentinelOntology}
	var changes []model.ChangeRecord
	for _, record := range records {
		ref := record.Ref
		keys = append(keys, driver.LockKey{Kind: driver.LockRecord, Ref: &ref})
		changes = append(changes, model.ChangeRecord{Ref: ref, Op: model.OpCreate, FromRevision: model.Natural64(0)})
		if record.Kind == "bead" {
			sentinel, err := driver.NewBeadSentinel(ref.ID)
			if err != nil {
				t.Fatal(err)
			}
			sentinels = append(sentinels, sentinel)
			keys = append(keys, driver.LockKey{Kind: driver.LockSentinel, Sentinel: sentinel})
		}
	}
	keys = driver.ProviderIdentityLocks(nil, keys...)
	locks := make(driver.LockSet, len(keys))
	for i, key := range keys {
		locks[i] = driver.LockRequest{Key: key, Mode: driver.LockUpdate}
	}
	tx, err := store.Write(ctx, lease)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Close()
	if _, err := tx.Lock(ctx, locks); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Head(ctx); err != nil {
		t.Fatal(err)
	}
	for _, record := range records {
		if record.Kind == "bead" {
			err = tx.(driver.ProjectGraphSourceWriter).PutProjectGraphRecord(ctx, record, nil, nil, "demo", driver.EdgePropertyEndpoint{Type: "team", Status: "todo"})
		} else {
			err = tx.Put(ctx, record)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := publication.Stage(ctx, tx); err != nil {
		t.Fatal(err)
	}
	if err := tx.BumpSentinels(ctx, sentinels); err != nil {
		t.Fatal(err)
	}
	entry, err := tx.Commit(ctx, driver.ChangesetHeader{
		Incarnation: tx.Snapshot().Incarnation, Kind: model.ChangesetWrite, Principal: model.PrincipalRef{Kind: "system", ID: "coverage-fixture"},
		LockKeys: keys, Changes: changes,
	})
	if err != nil {
		t.Fatal(err)
	}
	return entry.Revision
}
