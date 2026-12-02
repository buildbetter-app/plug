package service

import (
	"bytes"
	"context"
	"errors"
	"net/url"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/pipeline"
	"github.com/buildbetter-app/plugs/internal/core/port"
	"github.com/buildbetter-app/plugs/internal/server/pluginhost"
	"github.com/buildbetter-app/plugs/internal/storage/conformance"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/buildbetter-app/plugs/internal/storage/memory"
	"github.com/buildbetter-app/plugs/internal/storage/sqlite"
	workflowplugin "github.com/buildbetter-app/plugs/plugins/workflow"
)

// Demotion exercises restart persistence while forwarding graph and checkpoint
// operations to the real store.
type lifecyclePersistentCheckpoints struct {
	driver.Store
	driver.WorkflowCheckpointStore
}

func (lifecyclePersistentCheckpoints) Persistent() bool { return true }

type workflowLifecycleRuntime struct {
	store    driver.Store
	lease    driver.ActiveLease
	service  *Service
	ontology *Ontology
}

func newWorkflowLifecycleRuntime(t *testing.T, engine string) *workflowLifecycleRuntime {
	t.Helper()
	ctx := context.Background()
	var store driver.Store
	var err error
	switch engine {
	case "memory":
		store = memory.New()
	case "sqlite":
		store, err = (sqlite.Driver{}).Open(ctx, driver.Config{DSN: filepath.Join(t.TempDir(), "workflow-lifecycle.db")})
		if err != nil {
			t.Fatal(err)
		}
	default:
		t.Fatalf("unknown workflow-lifecycle engine %q", engine)
	}
	t.Cleanup(func() { _ = store.Close() })
	lease, err := store.Lease(ctx, "workflow-lifecycle-test", driver.LeaseTTL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = lease.Release(context.Background()) })
	ot := NewOntology(nil)
	runtime := &workflowLifecycleRuntime{store: store, lease: lease, ontology: ot}
	runtime.installWorkflow(t)
	return runtime
}

func (r *workflowLifecycleRuntime) installWorkflow(t *testing.T) {
	t.Helper()
	checkpoints, err := driver.RequireWorkflowCheckpointStore(r.store, r.lease)
	if err != nil {
		t.Fatal(err)
	}
	if checkpoints.WorkflowCheckpointLifetime() == driver.CheckpointLifetimeProcess {
		checkpoints = lifecyclePersistentCheckpoints{r.store, checkpoints}
	}
	state, err := pluginhost.NewWorkflowRuntimeState(checkpoints, r.lease)
	if err != nil {
		t.Fatal(err)
	}
	provider, err := workflowplugin.New(state)
	if err != nil {
		t.Fatal(err)
	}
	meta, err := r.store.Meta(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	r.service = New(r.store, r.lease, pipeline.New(r.store, r.lease, pipeline.WithOntology(r.ontology)),
		WithOntology(r.ontology),
		WithWorkflow(provider.WithIdentity(workflowplugin.Alias, "default", meta.Incarnation)),
	)
}

func lifecycleWorkflowRequest() workflowplugin.InvokeRequest {
	return workflowplugin.InvokeRequest{
		Template: "workflow-lifecycle",
		Project:  "local",
		Mode:     "ephemeral",
		Checklist: []workflowplugin.ChecklistItem{
			{Label: "first", Title: "first native item"},
			{Label: "second", Title: "second native item"},
		},
	}
}

func lifecycleWorkflowCheckpoint(t *testing.T, store driver.Store) driver.Checkpoint {
	t.Helper()
	checkpoint, ok := store.(driver.CheckpointStore)
	if !ok {
		t.Fatal("store lacks checkpoint capability")
	}
	value, err := checkpoint.LoadCheckpoint(context.Background(), "plugin/workflow/default/durable")
	if err != nil {
		t.Fatal(err)
	}
	return value
}

// The hook advances the actual core Head after the provider has consulted the
// source and before it attempts the SQLite checkpoint CAS.
type changedWorkflowHead struct {
	*workflowCoreResolver
	advance func()
}

// Interleave a checkpoint-only write between capturing the service's
// detached provider image and acquiring the actual SQLite Writer transaction.
type interleavedTerminalWriter struct {
	*pipeline.Writer
	between func()
}

func (w interleavedTerminalWriter) ApplyClaimNextEmpty(ctx context.Context, by model.PrincipalRef, cs model.ChangeSet, meta model.WriteMeta, probe port.ClaimNextReadyProbe) (port.WriteOutcome, error) {
	w.between()
	return w.Writer.ApplyClaimNextEmpty(ctx, by, cs, meta, probe)
}

func TestScopedTerminalClaimNextFencesLateWorkflowCandidate(t *testing.T) {
	ctx := t.Context()
	rt := newWorkflowLifecycleRuntime(t, "sqlite")
	s := rt.service
	before, err := rt.store.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	writer := s.writer.(*pipeline.Writer)
	key := meta(t)
	key.Method = "bead.claimNext"
	key.ScopeCommitment = "selected-members"
	req := ClaimNextRequest{Project: "selected", Scope: &ScopeSelector{Type: "project", ID: "selected", Relation: "member"}}
	// This test isolates the Writer's checkpoint fence. The migrated queue
	// regression exercises membership and the certificate on its own ledger.
	members := map[string]bool{}
	var late string
	s.writer = interleavedTerminalWriter{writer, func() {
		run, err := s.workflowProvider().Invoke(ctx, anonymous, lifecycleWorkflowRequest(), meta(t))
		if err != nil || len(run.Items) != 2 {
			t.Fatalf("late workflow invocation: %v, %v", run, err)
		}
		late = run.Items[0].ID
		members[late] = true
	}}
	for pass := 0; pass < 2; pass++ {
		called := false
		_, err := s.CommitClaimNextEmpty(ctx, anonymous, req, key, func(ctx context.Context, reader driver.Reader) (bool, error) {
			called = true
			terminal, ok := ctx.Value(scopedTerminalKey{}).(scopedTerminal)
			if !ok || terminal.image == nil || terminal.agent != key.Agent {
				t.Fatal("missing pinned provider or caller agent in terminal probe")
			}
			image, err := terminal.image.ReadySnapshotWithResolverAndCoreForScope(ctx, anonymous, nil,
				workflowMeta(anonymous, "bead.ready", req.Project, terminal.agent), true, nil, nil, members)
			if err != nil {
				return false, err
			}
			if len(image.Items) != pass || pass == 1 && image.Items[0].ID != late {
				t.Fatalf("terminal pass %d candidates=%v, selected member=%q", pass, image.Items, late)
			}
			return len(image.Items) != 0, nil
		})
		if !called || !errors.Is(err, port.ErrClaimNextReady) {
			t.Fatalf("terminal pass %d called=%t err=%v", pass, called, err)
		}
		// First the checkpoint fence rejects the empty pinned image. With
		// a fresh image, the transactional probe now sees the eligible item.
		s.writer = writer
	}
	after, err := rt.store.Meta(ctx)
	if err != nil || after.Head != before.Head {
		t.Fatalf("terminal null published over a ready member: head=%v err=%v", after.Head, err)
	}
}

func (r changedWorkflowHead) CheckWorkflowLifecycle(ctx context.Context, project, method string, item *workflowplugin.ItemView) error {
	if err := r.workflowCoreResolver.CheckWorkflowLifecycle(ctx, project, method, item); err != nil {
		return err
	}
	r.advance()
	return nil
}

func TestMarkedProviderLifecycleFencesSelectionReplayAndEmptyFallback(t *testing.T) {
	ctx := context.Background()
	rt := newWorkflowLifecycleRuntime(t, "sqlite")
	// Composition's workflow runtime adapter supports joint tx.apply staging.
	checkpoints, err := driver.RequireWorkflowCheckpointStore(rt.store, rt.lease)
	if err != nil {
		t.Fatal(err)
	}
	state, err := pluginhost.NewWorkflowRuntimeState(checkpoints, rt.lease)
	if err != nil {
		t.Fatal(err)
	}
	provider, err := workflowplugin.New(state)
	if err != nil {
		t.Fatal(err)
	}
	storeMeta, err := rt.store.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	s := New(rt.store, rt.lease, rt.service.writer, WithOntology(rt.ontology), WithWorkflow(provider.WithIdentity(workflowplugin.Alias, "default", storeMeta.Incarnation)))
	sourceRef := model.RefByID("ontology/workflow-test", model.Natural64(0))
	s.workflowOntologySource = StaticOntologySource(sourceRef)
	marker := model.Natural64(1)
	writeSource := func(allowed string, kind model.OpKind) {
		t.Helper()
		doc := ontology.DeclaredDefaultDocument()
		wf := doc.Workflows["issue"]
		for i, rule := range wf.Transitions {
			if rule.To == wf.Slots[ontology.Claim] || rule.To == wf.Slots[ontology.Close] {
				wf.Transitions[i].Guards = []ontology.Guard{{Kind: ontology.FieldEquals, Field: "fields.title", Value: allowed}, {Kind: ontology.Permission}}
			}
		}
		doc.Workflows["issue"] = wf
		source := OntologySource{Base: doc, MigrationRevision: &marker}
		body, err := MarshalOntologySource(source)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = conformance.Seed(ctx, rt.store, rt.lease, driver.ChangesetHeader{Time: time.Now().UTC()}, []conformance.FixtureChange{{Kind: "ontology", Ref: sourceRef, Op: kind, Body: body}}); err != nil {
			t.Fatal(err)
		}
		snap, problems := source.Compile(marker)
		if len(problems) != 0 {
			t.Fatal(problems)
		}
		rt.ontology.Refresh(snap)
	}
	// An empty import target already has its locator but has no ontology row.
	// Retain the old null receipt across the first marked source publication.
	emptyMeta := meta(t)
	emptyQueue := ClaimNextRequest{Project: "local"}
	identity, err := ClaimNextRequestIdentity(emptyQueue)
	if err != nil {
		t.Fatal(err)
	}
	emptyMeta.ClaimNextIdentity = identity
	_, found, replayedEmpty, err := s.workflowProvider().ClaimNextWithResourcesWithResolver(ctx, anonymous, "local", nil, nil, emptyMeta, s.workflowBlockerResolver(ctx, anonymous, emptyMeta))
	if err != nil || found || replayedEmpty {
		t.Fatalf("pre-import queue receipt: found=%v replay=%v error=%v", found, replayedEmpty, err)
	}
	writeSource("allowed", model.OpCreate)
	req := lifecycleWorkflowRequest()
	req.Checklist = []workflowplugin.ChecklistItem{{Label: "only", Title: "guarded", Type: "issue"}}
	invoked, err := s.WorkflowInvoke(ctx, anonymous, req, meta(t))
	if err != nil {
		t.Fatal(err)
	}
	ref := model.RefByID(invoked.Items[0].ID, model.Natural64(0))
	ready := func(want int) {
		t.Helper()
		page, err := s.Ready(ctx, anonymous, ReadyRequest{Project: "local", Agent: "test-agent"})
		if err != nil || len(page.Items) != want || want == 1 && page.Items[0].ID != ref.ID {
			t.Fatalf("ready items=%+v error=%v want %d", page.Items, err, want)
		}
	}
	rename := func(name string) {
		t.Helper()
		m := meta(t)
		m.Method = "bead.update"
		if _, err := s.UpdateWithOutcome(ctx, anonymous, UpdateRequest{ID: ref, Fields: map[string]any{"title": name}}, m); err != nil {
			t.Fatal(err)
		}
	}
	claimMeta := meta(t)
	claimMeta.Method = "bead.claim"
	closeMeta := meta(t)
	closeMeta.Method = "bead.close"
	queue := ClaimNextRequest{Project: "local"}
	queueMeta := meta(t)
	ready(0)
	replayedNull, receiptFound, err := s.ReplayWorkflowClaimNext(ctx, anonymous, emptyQueue, emptyMeta)
	if err != nil || !receiptFound || replayedNull == nil || !replayedNull.Replayed || !replayedNull.NullResult {
		t.Fatalf("historical empty receipt: %+v found=%v error=%v", replayedNull, receiptFound, err)
	}
	before := lifecycleWorkflowCheckpoint(t, rt.store)
	_, err = s.ClaimWithOutcome(ctx, anonymous, ClaimRequest{ID: ref}, claimMeta)
	wantCode(t, err, "ontology_guard_failed")
	_, err = s.CloseWithOutcome(ctx, anonymous, CloseRequest{ID: ref}, closeMeta)
	wantCode(t, err, "ontology_guard_failed")
	_, err = s.ApplyWithOutcome(ctx, anonymous, model.ChangeSet{Ops: []model.Op{{Kind: model.OpClose, Close: &model.CloseOp{Target: ref}}}}, meta(t))
	wantCode(t, err, "ontology_guard_failed")
	_, err = s.ClaimNextWithOutcome(ctx, anonymous, queue, queueMeta)
	wantCode(t, err, "unsupported")
	if !reflect.DeepEqual(before, lifecycleWorkflowCheckpoint(t, rt.store)) {
		t.Fatal("refusal persisted a workflow mutation or receipt")
	}
	rename("allowed")
	before = lifecycleWorkflowCheckpoint(t, rt.store)
	WithWorkflowOntologySource(StaticOntologySource(sourceRef), true)(s)
	ready(0)
	_, err = s.ClaimWithOutcome(ctx, anonymous, ClaimRequest{ID: ref}, claimMeta)
	wantCode(t, err, "ontology_guard_failed")
	_, err = s.CloseWithOutcome(ctx, anonymous, CloseRequest{ID: ref}, closeMeta)
	wantCode(t, err, "ontology_guard_failed")
	WithWorkflowOntologySource(StaticOntologySource(sourceRef), false)(s)
	s.authorizationInstalled = func() bool { return false }
	ready(0)
	_, err = s.ClaimWithOutcome(ctx, anonymous, ClaimRequest{ID: ref}, claimMeta)
	wantCode(t, err, "ontology_guard_failed")
	s.authorizationInstalled = nil
	if !reflect.DeepEqual(before, lifecycleWorkflowCheckpoint(t, rt.store)) {
		t.Fatal("missing tracked permission observation published a mutation")
	}
	ready(1)
	// A captured candidate can be edited between the queue read and the write.
	rename("guarded")
	selectedMeta := meta(t)
	selectedMeta.Method = "bead.claimNext"
	selectedMeta.ClaimNextIdentity = "selected"
	_, err = s.ClaimWithOutcome(ctx, anonymous, ClaimRequest{ID: ref}, selectedMeta)
	wantCode(t, err, "ontology_guard_failed")
	rename("allowed")
	before = lifecycleWorkflowCheckpoint(t, rt.store)
	resolver := changedWorkflowHead{workflowCoreResolver: &workflowCoreResolver{service: s, principal: anonymous}, advance: func() { writeSource("updated guard", model.OpPatch) }}
	_, err = s.workflowProvider().ClaimWithResolver(ctx, anonymous, ref, claimMeta, resolver)
	wantCode(t, err, "write_conflict")
	if !reflect.DeepEqual(before, lifecycleWorkflowCheckpoint(t, rt.store)) {
		t.Fatal("stale ontology head published a checkpoint")
	}
	ready(0)
	rename("updated guard")
	ready(1)
	claimed, err := s.ClaimNextWithOutcome(ctx, anonymous, queue, queueMeta)
	if err != nil || claimed == nil || len(claimed.Commit.Results) != 1 || claimed.Commit.Results[0].Ref.ID != ref.ID || claimed.Replayed || claimed.Commit.LeaseExpiresAt == nil || claimed.Commit.LeaseTtlMs == nil {
		t.Fatalf("new allowed claim: %+v %v", claimed, err)
	}
	checkReplay := func(want model.Commit) {
		t.Helper()
		replayed, err := s.ClaimNextWithOutcome(ctx, anonymous, queue, queueMeta)
		if err != nil || replayed == nil || !replayed.Replayed || replayed.NullResult {
			t.Fatalf("claim receipt: %+v error=%v", replayed, err)
		}
		wantWire, gotWire := mustJSON(t, want), mustJSON(t, replayed.Commit)
		if !bytes.Equal(gotWire, wantWire) {
			t.Fatalf("replayed claim commit=%s want %s", gotWire, wantWire)
		}
	}
	writeSource("different while active", model.OpPatch)
	before = lifecycleWorkflowCheckpoint(t, rt.store)
	_, err = s.CloseWithOutcome(ctx, anonymous, CloseRequest{ID: ref}, closeMeta)
	wantCode(t, err, "ontology_guard_failed")
	checkReplay(claimed.Commit)
	if !reflect.DeepEqual(before, lifecycleWorkflowCheckpoint(t, rt.store)) {
		t.Fatal("active replay or refused close published a mutation")
	}
	writeSource("updated guard", model.OpPatch)
	closed, err := s.CloseWithOutcome(ctx, anonymous, CloseRequest{ID: ref}, closeMeta)
	if err != nil {
		t.Fatal(err)
	}
	writeSource("different after completion", model.OpPatch)
	before = lifecycleWorkflowCheckpoint(t, rt.store)
	// Run completion erases operational claim data. The terminal receipt
	// preserves all other public commit fields, including the original item
	// revision. A subsequent claimNext must return that exact response.
	terminal := claimed.Commit
	terminal.LeaseExpiresAt, terminal.LeaseTtlMs = nil, nil
	checkReplay(terminal)
	closedAgain, err := s.CloseWithOutcome(ctx, anonymous, CloseRequest{ID: ref}, closeMeta)
	if err != nil || !bytes.Equal(mustJSON(t, closedAgain.Commit), mustJSON(t, closed.Commit)) {
		t.Fatalf("replayed close commit=%+v want %+v error=%v", closedAgain.Commit, closed.Commit, err)
	}
	if !reflect.DeepEqual(before, lifecycleWorkflowCheckpoint(t, rt.store)) {
		t.Fatal("terminal replay published a second mutation")
	}
}

func TestProviderBlockerUsesPinnedOntologyWhileRuntimeRefreshIsPending(t *testing.T) {
	ctx := context.Background()
	rt := newWorkflowLifecycleRuntime(t, "sqlite")
	sourceRef := model.RefByID("ontology/workflow-test", model.Natural64(0))
	rt.service.workflowOntologySource = StaticOntologySource(sourceRef)
	blocker := model.RefByID("ordinary-blocker", model.Natural64(0))
	marker := model.Natural64(1)
	doc := ontology.DeclaredDefaultDocument()
	wf := doc.Workflows["issue"]
	wf.Statuses = append(wf.Statuses, "reviewed")
	doc.Workflows["issue"] = wf
	publish := func(status ontology.Status, kind model.OpKind) OntologySource {
		t.Helper()
		doc.Statuses["reviewed"] = status
		source := OntologySource{Base: doc, MigrationRevision: &marker}
		body, err := MarshalOntologySource(source)
		if err != nil {
			t.Fatal(err)
		}
		changes := []conformance.FixtureChange{{Ref: sourceRef, Kind: "ontology", Op: kind, Body: body}}
		if kind == model.OpCreate {
			changes = append(changes, conformance.FixtureChange{Ref: blocker, Kind: "bead", Op: kind, Body: []byte(`{"id":"ordinary-blocker","type":"issue","project":"local","fields":{"status":"reviewed"}}`)})
		}
		if _, err := conformance.Seed(ctx, rt.store, rt.lease, driver.ChangesetHeader{Time: time.Now().UTC()}, changes); err != nil {
			t.Fatal(err)
		}
		return source
	}
	initial := publish(ontology.Status{Name: "Reviewed", Category: ontology.Completed, Outcome: ontology.Success}, model.OpCreate)
	snap, problems := initial.Compile(marker)
	if len(problems) != 0 {
		t.Fatal(problems)
	}
	rt.ontology.Refresh(snap)
	resolver := func() *workflowCoreResolver { return &workflowCoreResolver{service: rt.service, principal: anonymous} }
	check := func(r *workflowCoreResolver, want bool) {
		t.Helper()
		blocked, err := r.IsBlocked(ctx, anonymous, model.WriteMeta{}, blocker, "blocks", nil)
		if err != nil || blocked != want {
			t.Fatalf("blocker=%v error=%v want %v", blocked, err, want)
		}
	}
	historical := resolver()
	check(historical, false)
	publish(ontology.Status{Name: "Reviewed", Category: ontology.Started}, model.OpPatch)
	// The service still carries the old compiled resolver. A new provider
	// decision must use the new record, while the former observation keeps its
	// old Head and can only publish if that Head still matches.
	check(resolver(), true)
	check(historical, false)
}

func TestReadyAndClaimUsePublishedRulesBeforeRefresh(t *testing.T) {
	ctx := context.Background()
	rt := newWorkflowLifecycleRuntime(t, "sqlite")
	sourceRef := model.RefByID("ontology/workflow-test", model.Natural64(0))
	locate := StaticOntologySource(sourceRef)
	WithWorkflowOntologySource(locate, false)(rt.service)
	marker := model.Natural64(1)
	publish := func(op model.OpKind, direction string, allowed bool) (ontology.Snapshot, model.Revision) {
		t.Helper()
		doc := ontology.DeclaredDefaultDocument()
		fields := doc.Types["issue"].Fields
		fields["rank"] = ontology.Field{Type: "integer"}
		fields["allowed"] = ontology.Field{Type: "boolean"}
		w := doc.Workflows["issue"]
		w.ReadyOrder = []ontology.SortField{{Field: "fields.rank", Direction: direction}}
		for i, rule := range w.Transitions {
			if rule.To == w.Slots[ontology.Claim] {
				w.Transitions[i].Guards = []ontology.Guard{{Kind: ontology.FieldEquals, Field: "fields.allowed", Value: allowed}, {Kind: ontology.Permission}}
			}
		}
		doc.Workflows["issue"] = w
		source := OntologySource{Base: doc, MigrationRevision: &marker}
		body, err := MarshalOntologySource(source)
		if err != nil {
			t.Fatal(err)
		}
		change, err := conformance.Seed(ctx, rt.store, rt.lease, driver.ChangesetHeader{Time: time.Now().UTC()}, []conformance.FixtureChange{{Ref: sourceRef, Kind: "ontology", Op: op, Body: body}})
		if err != nil {
			t.Fatal(err)
		}
		snapshot, problems := source.Compile(change.Revision)
		if len(problems) != 0 {
			t.Fatal(problems)
		}
		return snapshot, change.Revision
	}
	initial, _ := publish(model.OpCreate, "asc", false)
	rt.ontology.Refresh(initial)
	fields := func(rank int, allowed bool) map[string]any { return map[string]any{"rank": rank, "allowed": allowed} }
	create := func(rank int, allowed bool) model.Ref {
		t.Helper()
		c, err := rt.service.Create(ctx, anonymous, CreateRequest{Type: "issue", Fields: fields(rank, allowed)}, meta(t))
		if err != nil {
			t.Fatal(err)
		}
		return c.Results[0].Ref
	}
	old := create(1, false)
	low, high := create(3, true), create(9, true)
	invoke := lifecycleWorkflowRequest()
	invoke.Checklist = []workflowplugin.ChecklistItem{
		{Label: "old", Title: "Old workflow member", Type: "issue", Fields: fields(2, false)},
		{Label: "new", Title: "New workflow member", Type: "issue", Fields: fields(6, true)},
	}
	workflow, err := rt.service.WorkflowInvoke(ctx, anonymous, invoke, meta(t))
	if err != nil {
		t.Fatal(err)
	}
	req := ReadyRequest{Project: "local", Agent: "test-agent"}
	checkItems := func(t *testing.T, items []Bead, want ...string) {
		t.Helper()
		var ids []string
		for _, item := range items {
			ids = append(ids, item.ID)
		}
		if !reflect.DeepEqual(ids, want) {
			t.Fatalf("ready IDs %v, want %v", ids, want)
		}
	}
	before, err := rt.service.Ready(ctx, anonymous, req)
	if err != nil {
		t.Fatal(err)
	}
	checkItems(t, before.Items, old.ID, workflow.Items[0].ID)

	// Publish both changes to the protected store while the service and its
	// writer still have the previous resolver, as between Apply and Refresh.
	current, revision := publish(model.OpPatch, "desc", true)
	t.Run("combined membership and order", func(t *testing.T) {
		page, err := rt.service.Ready(ctx, anonymous, req)
		if err != nil || page.AsOf.Revision.String() != revision.String() {
			t.Fatalf("ready revision %v, want %v, error %v", page.AsOf, revision, err)
		}
		checkItems(t, page.Items, high.ID, workflow.Items[1].ID, low.ID)
	})
	core := New(rt.store, rt.lease, rt.service.writer, WithOntology(rt.ontology), WithHistoricalOntology(locate))
	t.Run("durable ready", func(t *testing.T) {
		page, err := core.Ready(ctx, anonymous, req)
		if err != nil {
			t.Fatal(err)
		}
		checkItems(t, page.Items, high.ID, low.ID)
	})
	t.Run("refused durable claim", func(t *testing.T) {
		_, err := rt.service.ClaimWithOutcome(ctx, anonymous, ClaimRequest{ID: old}, meta(t))
		wantCode(t, err, "ontology_guard_failed")
		current, err := rt.store.Meta(ctx)
		if err != nil || current.Head.String() != revision.String() {
			t.Fatalf("refused claim changed head: %+v, error %v", current, err)
		}
	})
	t.Run("claim next commits first durable member", func(t *testing.T) {
		out, err := rt.service.ClaimNextWithOutcome(ctx, anonymous, ClaimNextRequest{Project: req.Project}, meta(t))
		if err != nil || out == nil || len(out.Commit.Results) != 1 || out.Commit.Results[0].Ref.ID != high.ID {
			t.Fatalf("claimNext %+v, want %s, error %v", out, high.ID, err)
		}
	})

	// A probe supplied an older reader must retain that reader's rules even
	// after Refresh catches up and a successful claim changes the live head.
	rt.ontology.Refresh(current)
	t.Run("probe on earlier revision", func(t *testing.T) {
		r, err := rt.store.Read(ctx, driver.View{Incarnation: before.AsOf.Incarnation, At: &before.AsOf.Revision})
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		items, err := core.ReadyCandidates(ctx, anonymous, req, r)
		if err != nil {
			t.Fatal(err)
		}
		checkItems(t, items, old.ID)
	})
}

func TestIndexedScopeReadyUsesTheInstalledCheckpointNamespace(t *testing.T) {
	ctx := t.Context()
	runtime := newWorkflowLifecycleRuntime(t, "sqlite")
	checkpoints, err := driver.RequireWorkflowCheckpointStore(runtime.store, runtime.lease)
	if err != nil {
		t.Fatal(err)
	}
	state, err := pluginhost.NewWorkflowRuntimeState(checkpoints, runtime.lease)
	if err != nil {
		t.Fatal(err)
	}
	provider, err := workflowplugin.New(state)
	if err != nil {
		t.Fatal(err)
	}
	meta, err := runtime.store.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	provider.WithIdentity(workflowplugin.Alias, "default", meta.Incarnation)
	ns := driver.SourcePlaneWorkflowNamespaceV1
	leaseLost := runtime.lease.Lost()
	if err := provider.CheckScopeNamespace(ctx, leaseLost, meta.StoreID, meta.Incarnation, ns); err != nil {
		t.Fatalf("stock workflow namespace refused: %v", err)
	}
	for _, tc := range []struct {
		storeID     driver.StoreID
		incarnation string
		namespace   string
		leaseLost   <-chan struct{}
	}{
		{"other-store", meta.Incarnation, ns, leaseLost},
		{meta.StoreID, "other-incarnation", ns, leaseLost},
		{meta.StoreID, meta.Incarnation, "plugin/workflow/other/durable", leaseLost},
		{meta.StoreID, meta.Incarnation, ns, make(chan struct{})},
	} {
		if err := provider.CheckScopeNamespace(ctx, tc.leaseLost, tc.storeID, tc.incarnation, tc.namespace); !errors.Is(err, driver.ErrUnsupported) {
			t.Fatalf("unbound workflow projection accepted for %+v: %v", tc, err)
		}
	}
}

// The registry entry survives run completion. Resolution must independently
// establish active membership, checkpoint lineage and both owner checks.
func TestRegisteredProviderNodeRequiresCurrentOwnedCheckpoint(t *testing.T) {
	for _, owner := range []model.PrincipalRef{anonymous, {Kind: "user", ID: "owner"}} {
		t.Run(owner.Kind, func(t *testing.T) {
			ctx := t.Context()
			rt := newWorkflowLifecycleRuntime(t, "memory")
			cp, err := driver.RequireWorkflowCheckpointStore(rt.store, rt.lease)
			if err != nil {
				t.Fatal(err)
			}
			state, err := pluginhost.NewWorkflowRuntimeState(cp, rt.lease)
			if err != nil {
				t.Fatal(err)
			}
			provider, err := workflowplugin.New(state)
			if err != nil {
				t.Fatal(err)
			}
			m, err := rt.store.Meta(ctx)
			if err != nil {
				t.Fatal(err)
			}
			provider.WithIdentity(workflowplugin.Alias, "default", m.Incarnation)
			allowed := true
			s := New(rt.store, rt.lease, rt.service.writer, WithOntology(rt.ontology), WithWorkflow(provider), WithNodeReferenceAccess("plug.example.com", func(context.Context, model.PrincipalRef, driver.Reader, model.Ref) error {
				if !allowed {
					return failure("forbidden", "test policy")
				}
				return nil
			}))
			req := lifecycleWorkflowRequest()
			req.Checklist = req.Checklist[:1]
			invoked, err := s.WorkflowInvoke(ctx, owner, req, meta(t))
			if err != nil {
				t.Fatal(err)
			}
			id := invoked.Items[0].ID
			// This store has no migration. The provider must keep the original
			// checkpoint-only publication, including its graph head and registry.
			observed, err := rt.store.Meta(ctx)
			if err != nil || observed.Head != m.Head {
				t.Fatalf("legacy workflow advanced graph head: %v, %v", observed.Head, err)
			}
			pre, err := ReadAsOf(ctx, rt.store, nil)
			if err != nil {
				t.Fatal(err)
			}
			spelling, err := pre.(driver.NameRegistryReader).NameReservation(ctx, id)
			pre.Close()
			if err != nil || spelling.Kind != driver.NameFree {
				t.Fatalf("legacy workflow installed spelling: %+v, %v", spelling, err)
			}
			ref := model.RefByID(id, model.Natural64(0))
			key := driver.NameRegistryLock(id)
			tx, err := rt.store.Write(ctx, rt.lease)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Close()
			if _, err := tx.Lock(ctx, []driver.LockRequest{{Key: key, Mode: driver.LockUpdate}}); err != nil {
				t.Fatal(err)
			}
			if _, err := tx.Head(ctx); err != nil {
				t.Fatal(err)
			}
			if err := driver.StageNameFacts(ctx, tx, []driver.NameFact{{Spelling: id, Claim: driver.NameReservation{Kind: driver.NameID, ID: id, From: model.Natural64(1)}}}); err != nil {
				t.Fatal(err)
			}
			if _, err := tx.Commit(ctx, driver.ChangesetHeader{Kind: model.ChangesetMigration, Time: time.Now().UTC(), Principal: model.PrincipalRef{Kind: "system", ID: "fixture"}, Incarnation: m.Incarnation, LockKeys: []driver.LockKey{key}}); err != nil {
				t.Fatal(err)
			}
			reader, err := ReadAsOf(ctx, rt.store, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer reader.Close()
			lookup := func(by model.PrincipalRef, project, agent string, historical bool) (model.Ref, error) {
				readCtx := WithNodeReferenceCaller(ctx, project, agent)
				return s.lookupNode(readCtx, by, reader, reader, id, driver.NameFree, historical)
			}
			if got, err := lookup(owner, req.Project, "test-agent", false); err != nil || !sameResolvedRef(got, ref) {
				t.Fatalf("owned active item: %+v %v", got, err)
			}
			_, err = lookup(owner, "foreign", "test-agent", false)
			wantCode(t, err, "not_found")
			_, err = lookup(model.PrincipalRef{Kind: "user", ID: "visitor"}, req.Project, "test-agent", true)
			wantCode(t, err, "not_found")
			if owner.Kind == "anonymous" {
				_, err = lookup(owner, req.Project, "other-agent", false)
				wantCode(t, err, "not_found")
			} else if _, err = lookup(owner, req.Project, "other-agent", false); err != nil {
				t.Fatal("authenticated identity depends on anonymous label", err)
			}
			_, err = lookup(owner, req.Project, "test-agent", true)
			wantCode(t, err, model.CodeUnsupported)
			allowed = false
			_, err = lookup(owner, req.Project, "test-agent", false)
			wantCode(t, err, "not_found")
			allowed = true
			for _, head := range []driver.CoreSnapshotExpectation{
				{StoreID: "different", Incarnation: m.Incarnation, Head: *reader.Snapshot().At},
				{StoreID: m.StoreID, Incarnation: "different", Head: *reader.Snapshot().At},
				{StoreID: m.StoreID, Incarnation: m.Incarnation, Head: m.Head},
			} {
				if _, err := provider.ReadActiveItemLookupAt(ctx, head); !errors.Is(err, driver.ErrCheckpointConflict) {
					t.Fatalf("foreign registry observation accepted: %+v %v", head, err)
				}
			}
			// A batch pins the provider checkpoint independently of the graph
			// head, which a workflow-only completion need not advance.
			batchCtx := WithNodeReferenceCaller(ctx, req.Project, "test-agent")
			if _, err := s.lookupNode(batchCtx, owner, reader, reader, id, driver.NameID, false); err != nil {
				t.Fatal(err)
			}
			endMeta := meta(t)
			endMeta.Method = "bead.close"
			if _, err := provider.Close(ctx, owner, ref, "done", endMeta); err != nil {
				t.Fatal(err)
			}
			if got, err := s.lookupNode(batchCtx, owner, reader, reader, id, driver.NameID, false); err != nil || got.ID != id {
				t.Fatalf("batch mixed provider generations: %v %v", got, err)
			}
			_, err = lookup(owner, req.Project, "test-agent", false)
			wantCode(t, err, "not_found")
			claim, err := reader.(driver.NameRegistryReader).NameReservation(ctx, id)
			if err != nil || claim.ID != id {
				t.Fatal("standalone reservation must survive provider retirement", claim, err)
			}
			if _, err := model.ParseNodeURI("plug://plug.example.com/" + url.PathEscape(id)); err == nil {
				t.Fatal("slash-bearing checkpoint ID acquired an encoded URI route")
			}
		})
	}
}
