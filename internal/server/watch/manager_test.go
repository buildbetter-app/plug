package watch

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	coreevents "github.com/buildbetter-app/plugs/internal/core/events"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/pipeline"
	"github.com/buildbetter-app/plugs/internal/core/service"
	serverevents "github.com/buildbetter-app/plugs/internal/server/events"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/buildbetter-app/plugs/internal/storage/memory"
)

type watchFixture struct {
	ctx         context.Context
	store       *memory.Store
	lease       driver.ActiveLease
	incarnation string
	auth        *toggleAuthorization
	manager     *Manager
	svc         *service.Service
	writer      *pipeline.Writer
	nextID      string
	key         int
}

type viewBindingFunc func(context.Context, model.PrincipalRef, string) (ViewBinding, error)

func (fn viewBindingFunc) WatchBinding(ctx context.Context, principal model.PrincipalRef, id string) (ViewBinding, error) {
	return fn(ctx, principal, id)
}

func newWatchFixture(t *testing.T, queue int, coalesce, maxLag time.Duration) *watchFixture {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	store, err := memory.NewWithOptions(memory.Options{Incarnation: "watch-incarnation-0001"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	lease, err := store.Lease(ctx, "watch-test", driver.LeaseTTL)
	if err != nil {
		t.Fatal(err)
	}
	meta, err := store.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	auth := &toggleAuthorization{allowed: true}
	reader := &coreevents.Reader{Log: serverevents.Log{Store: store}, Materializer: serverevents.HistoryMaterializer{Store: store}, Authorization: coreevents.AllowAll{}}
	codec, err := serverevents.NewCursorCodec([]byte(strings.Repeat("watch-test-key-", 3)))
	if err != nil {
		t.Fatal(err)
	}
	eventService := &serverevents.Service{Reader: reader, Cursors: codec}
	manager, err := New(ctx, Config{Events: eventService, QueueSize: queue, Coalesce: coalesce, MaxLag: maxLag})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = manager.Close() })
	f := &watchFixture{ctx: ctx, store: store, lease: lease, incarnation: meta.Incarnation, auth: auth, manager: manager}
	ontology := service.NewOntology(nil)
	f.writer = pipeline.New(store, lease, pipeline.WithOntology(ontology), pipeline.WithIDGenerator(func() (string, error) { return f.nextID, nil }))
	f.svc = service.New(store, lease, f.writer, service.WithOntology(ontology))
	t.Cleanup(func() { _ = lease.Release(context.Background()) })
	return f
}

func (f *watchFixture) request(id string) Request {
	return Request{SessionID: "session-1", SubscriptionID: id, Method: MethodEventSubscribe, Principal: model.PrincipalRef{Kind: "user", ID: "reader"}, Ontology: "1", PolicyVersion: "policy-1"}
}

func (f *watchFixture) open(t *testing.T, request Request) *Subscription {
	t.Helper()
	subscription, err := f.manager.Open(f.ctx, request)
	if err != nil {
		t.Fatal(err)
	}
	return subscription
}

type scopedPresenceProbe struct {
	allowed atomic.Bool
	scope   model.ScopeSelector
}

func (p *scopedPresenceProbe) CheckPresenceWatch(ctx context.Context, _ model.PrincipalRef, _, sessionID string) error {
	if scope := model.ScopeFromContext(ctx); scope == nil || *scope != p.scope || sessionID != "session-1" {
		return ErrInvalidRequest
	}
	if !p.allowed.Load() {
		return &model.Error{Data: model.ErrorData{Code: "not_found"}}
	}
	return nil
}

func (*scopedPresenceProbe) PresenceDeliveryRecheck(context.Context) (bool, error) {
	return true, nil
}

func (p *scopedPresenceProbe) Snapshot(ctx context.Context, _ model.PrincipalRef, _, sessionID, _ string) ([]byte, error) {
	if scope := model.ScopeFromContext(ctx); scope == nil || *scope != p.scope || sessionID != "session-1" {
		return nil, ErrInvalidRequest
	}
	return []byte("[]"), nil
}

func TestTypedPresenceWatchReauthorizesQueuedFramesAndOldIncarnationCursors(t *testing.T) {
	f := newWatchFixture(t, 4, CoalesceWindow, time.Minute)
	probe := &scopedPresenceProbe{scope: model.ScopeSelector{Type: "group", ID: "scope-1"}}
	f.manager.config.Presence = probe
	request := f.request("presence-1")
	request.Method, request.Scope = MethodPresenceWatch, probe.scope
	probe.allowed.Store(true)
	subscription := f.open(t, request)
	if len(subscription.watch.queue) != 1 || subscription.Cursor() == "" {
		t.Fatal("opening snapshot was not queued")
	}

	// Keep polling on a constant snapshot so only the delivery boundary can
	// observe this revocation of a still-live session.
	probe.allowed.Store(false)
	frame, err := subscription.Next(f.ctx)
	if !isNotFound(err) || frame.Cursor != "" || f.ctx.Err() != nil {
		t.Fatalf("revoked session delivered a frame: %+v, %v", frame, err)
	}

	request.SubscriptionID = "presence-2"
	binding, err := f.manager.binding(f.ctx, request)
	if err != nil {
		t.Fatal(err)
	}
	outer, err := (&watch{request: request}).cursorBinding(binding)
	if err != nil {
		t.Fatal(err)
	}
	request.From, err = f.manager.config.Events.Cursors.Encode(coreevents.Position{Incarnation: "older-incarnation", Revision: "1"}, outer)
	if err != nil {
		t.Fatal(err)
	}
	if opened, err := f.manager.Open(f.ctx, request); opened != nil || !isNotFound(err) {
		t.Fatalf("revoked session opened an incarnation gap: %v, %v", opened, err)
	}
}

// All graph events in these tests come through the actual domain service and
// write pipeline. AllowAll is the explicitly selected no-plugin installation.
func (f *watchFixture) commit(t *testing.T, id, title string, op model.OpKind) model.Commit {
	t.Helper()
	f.key++
	meta := model.WriteMeta{Project: "local", IdempotencyKey: fmt.Sprintf("%032x", f.key)}
	principal := model.PrincipalRef{Kind: "user", ID: "writer"}
	var commit model.Commit
	var err error
	if op == model.OpCreate {
		f.nextID = id
		commit, err = f.svc.Create(f.ctx, principal, service.CreateRequest{Type: "issue", Fields: map[string]any{"title": title}}, meta)
	} else {
		commit, err = f.svc.Update(f.ctx, principal, service.UpdateRequest{ID: model.RefByID(id, "0"), Fields: map[string]any{"title": title}}, meta)
	}
	if err != nil {
		t.Fatal(err)
	}
	return commit
}

// A bounded test-only wait observes a real queued page, without assuming a
// scheduling delay proves that a poll ran.
func waitQueued(t *testing.T, sub *Subscription) {
	t.Helper()
	deadline := time.NewTimer(time.Second)
	defer deadline.Stop()
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	for {
		if len(sub.watch.queue) > 0 {
			return
		}
		select {
		case <-tick.C:
		case <-deadline.C:
			t.Fatal("watch did not queue actual service event")
		}
	}
}

func nextFrame(t *testing.T, subscription *Subscription, timeout time.Duration) Frame {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	frame, err := subscription.Next(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return frame
}

func TestSnapshotThenDeltaUsesActualMemoryLogAndExactCursor(t *testing.T) {
	f := newWatchFixture(t, 8, 5*time.Millisecond, time.Second)
	subscription := f.open(t, f.request("snapshot-delta"))
	snapshot := nextFrame(t, subscription, time.Second)
	if snapshot.Kind != FrameSnapshot || snapshot.Cursor == "" || len(snapshot.Events) != 0 {
		t.Fatalf("initial snapshot=%+v", snapshot)
	}
	set := f.commit(t, "bead-race", "created", model.OpCreate)
	delta := nextFrame(t, subscription, time.Second)
	if delta.Kind != FrameDelta || delta.FromCursor != snapshot.Cursor || delta.Cursor == snapshot.Cursor || len(delta.Events) != 1 {
		t.Fatalf("delta=%+v snapshot=%+v", delta, snapshot)
	}
	if delta.Events[0].Durable == nil || delta.Events[0].Durable.Resource != "bead/bead-race" || delta.Events[0].Durable.Revision.String() != set.Revision.String() {
		t.Fatalf("actual committed event=%+v", delta.Events[0])
	}

	if err := subscription.Close(); err != nil {
		t.Fatal(err)
	}
	replay := f.request("replay")
	replay.From = snapshot.Cursor
	replayed := f.open(t, replay)
	replaySnapshot := nextFrame(t, replayed, time.Second)
	if replaySnapshot.Kind != FrameSnapshot || replaySnapshot.Cursor != delta.Cursor || len(replaySnapshot.Events) != 1 || replaySnapshot.Events[0].Durable.Resource != "bead/bead-race" {
		t.Fatalf("exact cursor replay=%+v want cursor %q", replaySnapshot, delta.Cursor)
	}
}

func TestSnapshotWriteRaceIsCoveredByReturnedCursor(t *testing.T) {
	f := newWatchFixture(t, 8, 5*time.Millisecond, time.Second)
	gate := &scanGate{inner: f.manager.config.Events.Reader.Log, started: make(chan struct{}), release: make(chan struct{})}
	f.manager.config.Events.Reader.Log = gate
	opened := make(chan struct {
		sub *Subscription
		err error
	}, 1)
	go func() {
		sub, err := f.manager.Open(f.ctx, f.request("scan-race"))
		opened <- struct {
			sub *Subscription
			err error
		}{sub: sub, err: err}
	}()
	select {
	case <-gate.started:
	case <-time.After(time.Second):
		t.Fatal("snapshot scan did not reach the gate")
	}
	set := f.commit(t, "bead-scan-race", "raced", model.OpCreate)
	close(gate.release)
	result := <-opened
	if result.err != nil {
		t.Fatal(result.err)
	}
	defer result.sub.Close()
	frame := nextFrame(t, result.sub, time.Second)
	if frame.Kind != FrameSnapshot || len(frame.Events) != 1 || frame.Events[0].Durable == nil || frame.Events[0].Durable.Revision.String() != set.Revision.String() {
		t.Fatalf("snapshot race frame=%+v", frame)
	}
}

func TestAuthorizationPortRevokeRevalidatesPreviouslyDeliveredResource(t *testing.T) {
	f := newWatchFixture(t, 8, 5*time.Millisecond, time.Second)
	f.manager.config.Events.Reader.Authorization = f.auth
	f.commit(t, "bead-secret", "initial", model.OpCreate)
	subscription := f.open(t, f.request("revoke"))
	_ = nextFrame(t, subscription, time.Second)
	f.commit(t, "bead-secret", "secret", model.OpPatch)
	// Let the actual reader enqueue the delta, then revoke before delivery.
	waitQueued(t, subscription)
	f.auth.SetAllowed(false)
	frame := nextFrame(t, subscription, time.Second)
	if frame.Kind != FrameDelta || frame.Reason != "visibility_changed" || len(frame.Events) != 1 || frame.Events[0].Control == nil || frame.Events[0].Control.Type != model.EventVisibilityLost {
		t.Fatalf("revoked queued frame=%+v", frame)
	}
	if frame.Events[0].Durable != nil || frame.Events[0].Control.Resource != "bead/bead-secret" {
		t.Fatalf("revocation leaked image=%+v", frame.Events[0])
	}
}

func TestOverflowEmitsResetAtNewestCursor(t *testing.T) {
	f := newWatchFixture(t, 1, 5*time.Millisecond, time.Second)
	subscription := f.open(t, f.request("overflow"))
	_ = nextFrame(t, subscription, time.Second)
	for i := 0; i < 4; i++ {
		f.commit(t, fmt.Sprintf("bead-overflow-%d", i), fmt.Sprintf("v-%d", i), model.OpCreate)
		time.Sleep(20 * time.Millisecond)
	}
	frame := nextFrame(t, subscription, time.Second)
	if frame.Kind != FrameReset || frame.Reason != "overflow" || frame.Cursor == "" || frame.position.Validate() != nil {
		t.Fatalf("overflow frame=%+v", frame)
	}
	if frame.Cursor == subscription.Cursor() {
		t.Fatal("overflow reset did not advance beyond the opening cursor")
	}
}

func TestLagEmitsBoundedResetAndCancellationReleasesSession(t *testing.T) {
	f := newWatchFixture(t, 4, 5*time.Millisecond, 10*time.Millisecond)
	subscription := f.open(t, f.request("lag"))
	time.Sleep(30 * time.Millisecond)
	frame := nextFrame(t, subscription, time.Second)
	if frame.Kind != FrameReset || frame.Reason != "lag" {
		t.Fatalf("lag frame=%+v", frame)
	}
	// A reset ends this stream; CloseSession remains idempotent for watch state.
	if err := f.manager.CloseSession(context.Background(), "session-1"); err != nil {
		t.Fatal(err)
	}
	if got := f.manager.WatchCount("session-1"); got != 0 {
		t.Fatalf("watch count after close=%d", got)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if _, err := subscription.Next(ctx); !errors.Is(err, ErrResetRequired) {
		t.Fatalf("reset subscription err=%v", err)
	}
	if err := f.manager.CloseSession(nil, "session-1"); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("nil close context err=%v", err)
	}
}

func TestSessionBoundAndViewCheckpointRefusal(t *testing.T) {
	f := newWatchFixture(t, 64, 5*time.Millisecond, time.Second)
	opened := make([]*Subscription, 0, MaxWatchesPerSession)
	for i := 0; i < MaxWatchesPerSession; i++ {
		request := f.request(fmt.Sprintf("bound-%d", i))
		request.Resource = fmt.Sprintf("bead/bound-%d", i)
		request.Method = MethodBeadWatch
		opened = append(opened, f.open(t, request))
	}
	tooMany := f.request("bound-too-many")
	tooMany.Resource = "bead/bound-too-many"
	tooMany.Method = MethodBeadWatch
	if _, err := f.manager.Open(f.ctx, tooMany); !errors.Is(err, ErrTooManyWatches) {
		t.Fatalf("33rd watch err=%v", err)
	}
	for _, subscription := range opened {
		_ = subscription.Close()
	}
	view := f.request("view-refused")
	view.Method = MethodViewWatch
	view.ViewID = "view-1"
	if _, err := f.manager.Open(f.ctx, view); !errors.Is(err, ErrViewCheckpointRequired) {
		t.Fatalf("view without checkpoint err=%v", err)
	}
	if got := f.manager.WatchCount("session-1"); got != 0 {
		t.Fatalf("view refusal leaked watch=%d", got)
	}
}

func TestViewWatchUsesResolverAndResetsOnDefinitionChange(t *testing.T) {
	f := newWatchFixture(t, 8, 5*time.Millisecond, time.Second)
	var resource atomic.Value
	resource.Store("bead-view")
	f.manager.config.Views = viewBindingFunc(func(_ context.Context, principal model.PrincipalRef, _ string) (ViewBinding, error) {
		return ViewBinding{Filter: coreevents.Filter{Resources: []string{"bead/" + resource.Load().(string)}}, Ontology: "1", PolicyVersion: "policy-1"}, nil
	})
	f.commit(t, "bead-view", "before", model.OpCreate)
	request := f.request("view")
	request.Method = MethodViewWatch
	request.ViewID = "saved"
	sub := f.open(t, request)
	snapshot := nextFrame(t, sub, time.Second)
	if snapshot.Kind != FrameSnapshot || len(snapshot.Events) != 1 || snapshot.Events[0].Durable == nil || snapshot.Events[0].Durable.Resource != "bead/bead-view" {
		t.Fatalf("view snapshot=%+v", snapshot)
	}
	resource.Store("bead-other")
	reset := nextFrame(t, sub, time.Second)
	if reset.Kind != FrameReset || reset.Reason != "view_changed" || len(reset.Events) != 0 {
		t.Fatalf("view definition reset=%+v", reset)
	}
	if _, err := sub.Next(f.ctx); !errors.Is(err, ErrResetRequired) {
		t.Fatalf("view reset stream resumed: %v", err)
	}
}

func TestViewWatchAuthorizationChangeProducesVisibilityLost(t *testing.T) {
	f := newWatchFixture(t, 8, 5*time.Millisecond, time.Second)
	f.manager.config.Events.Reader.Authorization = f.auth
	f.manager.config.Views = viewBindingFunc(func(_ context.Context, _ model.PrincipalRef, _ string) (ViewBinding, error) {
		return ViewBinding{Filter: coreevents.Filter{Resources: []string{"bead/bead-view-auth"}}, Ontology: "1", PolicyVersion: "policy-1"}, nil
	})
	f.commit(t, "bead-view-auth", "before", model.OpCreate)
	request := f.request("view-auth")
	request.Method = MethodViewWatch
	request.ViewID = "saved"
	sub := f.open(t, request)
	_ = nextFrame(t, sub, time.Second)
	f.commit(t, "bead-view-auth", "after", model.OpPatch)
	waitQueued(t, sub)
	f.auth.SetAllowed(false)
	frame := nextFrame(t, sub, time.Second)
	if frame.Kind != FrameDelta || frame.Reason != "visibility_changed" || len(frame.Events) != 1 || frame.Events[0].Control == nil || frame.Events[0].Control.Type != model.EventVisibilityLost || frame.Events[0].Control.Resource != "bead/bead-view-auth" {
		t.Fatalf("view authorization invalidation=%+v", frame)
	}
}

func TestViewWatchCarriesProjectionStatusWithoutResettingCursor(t *testing.T) {
	f := newWatchFixture(t, 8, 5*time.Millisecond, time.Second)
	checkpoint := coreevents.Position{Incarnation: f.incarnation, Revision: "2"}
	status := &coreevents.ProjectionStatus{
		Binding:  "core",
		Position: checkpoint,
		Failure: &coreevents.Failure{
			Key:      coreevents.DeliveryKey{Position: checkpoint, Binding: "core"},
			Attempts: 2,
			Reason:   "projection_failed",
		},
		Stalled: true,
		Resume: &coreevents.ProjectionResume{
			Position:           coreevents.Position{Incarnation: f.incarnation, Revision: "1"},
			LagAcceptedThrough: "1",
		},
	}
	// Keep the resolver snapshot immutable while the manager polls it.
	published := cloneProjectionStatus(status)
	var statuses atomic.Value
	statuses.Store(published)
	f.manager.config.Views = viewBindingFunc(func(_ context.Context, _ model.PrincipalRef, _ string) (ViewBinding, error) {
		return ViewBinding{Filter: coreevents.Filter{Resources: []string{"bead/bead-view-projection"}}, Ontology: "1", PolicyVersion: "policy-1", Projection: statuses.Load().(*coreevents.ProjectionStatus)}, nil
	})
	f.commit(t, "bead-view-projection", "before", model.OpCreate)
	request := f.request("view-projection")
	request.Method = MethodViewWatch
	request.ViewID = "saved"
	sub := f.open(t, request)
	snapshot := nextFrame(t, sub, time.Second)
	if snapshot.Projection == nil || !snapshot.Projection.Stalled || snapshot.Projection.Failure == nil || snapshot.Projection.Resume == nil {
		t.Fatalf("projection status missing from snapshot=%+v", snapshot.Projection)
	}
	if snapshot.Projection == published || snapshot.Projection.Failure == published.Failure || snapshot.Projection.Resume == published.Resume {
		t.Fatalf("snapshot projection metadata aliases resolver status: %+v", snapshot.Projection)
	}
	// The private source remains mutable; neither publication nor frame aliases it.
	status.Failure.Reason = "mutated-after-open"
	if snapshot.Projection.Failure.Reason != "projection_failed" {
		t.Fatalf("snapshot projection metadata was not copied: %+v", snapshot.Projection)
	}
	wire, err := json.Marshal(snapshot)
	if err != nil || !strings.Contains(string(wire), `"projection"`) || !strings.Contains(string(wire), `"stalled":true`) {
		t.Fatalf("projection metadata missing from stream envelope: %s err=%v", wire, err)
	}

	statuses.Store(&coreevents.ProjectionStatus{Binding: "core", Position: coreevents.Position{Incarnation: f.incarnation, Revision: "3"}})
	// A status-only poll must not enqueue a reset or change the signed cursor.
	time.Sleep(2 * f.manager.config.Coalesce)
	f.commit(t, "bead-view-projection", "after", model.OpPatch)
	waitQueued(t, sub)
	delta := nextFrame(t, sub, time.Second)
	if delta.Kind != FrameDelta || delta.Reason != "" || delta.FromCursor != snapshot.Cursor || delta.Projection == nil || delta.Projection.Stalled || delta.Projection.Position.Revision.String() != "3" {
		t.Fatalf("projection status update frame=%+v", delta)
	}
}

func TestBindingChangeIgnoresProjectionStatus(t *testing.T) {
	a := Binding{Principal: model.PrincipalRef{Kind: "user", ID: "reader"}, Ontology: "1", PolicyVersion: "p1", Incarnation: "inc", Projection: &coreevents.ProjectionStatus{Binding: "core", Stalled: true}}
	b := cloneBinding(a)
	b.Projection = &coreevents.ProjectionStatus{Binding: "core", Position: coreevents.Position{Incarnation: "inc", Revision: "9"}}
	if got := bindingChange(a, b); got != "" {
		t.Fatalf("projection status changed watch binding: %q", got)
	}
}

type toggleAuthorization struct {
	mu      sync.Mutex
	allowed bool
}

func (a *toggleAuthorization) SetAllowed(allowed bool) {
	a.mu.Lock()
	a.allowed = allowed
	a.mu.Unlock()
}

func (a *toggleAuthorization) Read(_ context.Context, _ model.PrincipalRef, event model.DurableEvent) (coreevents.Visibility, error) {
	a.mu.Lock()
	allowed := a.allowed
	a.mu.Unlock()
	if !allowed {
		return coreevents.Visibility{}, nil
	}
	return coreevents.Visibility{Readable: true, Before: event.Before, After: event.After}, nil
}

func (a *toggleAuthorization) ReadResource(context.Context, model.PrincipalRef, model.AuditResource) (coreevents.ResourceVisibility, error) {
	a.mu.Lock()
	allowed := a.allowed
	a.mu.Unlock()
	return coreevents.ResourceVisibility{Readable: allowed}, nil
}

var _ coreevents.Authorization = (*toggleAuthorization)(nil)
var _ coreevents.ResourceAuthorization = (*toggleAuthorization)(nil)

type scanGate struct {
	inner   coreevents.Log
	started chan struct{}
	release chan struct{}
	once    sync.Once
}

func (g *scanGate) Head(ctx context.Context) (coreevents.Head, error) {
	return g.inner.Head(ctx)
}

func (g *scanGate) Scan(ctx context.Context, after coreevents.Position, limit int) ([]model.Changeset, error) {
	g.once.Do(func() { close(g.started) })
	select {
	case <-g.release:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	return g.inner.Scan(ctx, after, limit)
}

var _ coreevents.Log = (*scanGate)(nil)

func watchScopeCommitment() coreevents.ScopeCommitment {
	return coreevents.ScopeCommitment{RelationDigest: "relation", ClosureDigest: "closure", MembershipDigest: "members", AuthorizationDigest: "authority"}
}

func TestScopeDependencyWatchDeliversChangeBeforeReset(t *testing.T) {
	f := newWatchFixture(t, 1, 5*time.Millisecond, time.Second)
	scope := coreevents.ScopeSelector{Type: "workspace", ID: "workspace-1"}
	f.manager.config.Events.Reader.Scopes = func(_ context.Context, _ model.PrincipalRef, selected coreevents.ScopeSelector, head coreevents.Head) (coreevents.ScopeRead, error) {
		if selected != scope || head.Incarnation != f.incarnation {
			return coreevents.ScopeRead{}, fmt.Errorf("unexpected watch scope binding: %+v", selected)
		}
		return coreevents.ScopeRead{Commitment: watchScopeCommitment(), Match: func(_ context.Context, event model.DurableEvent) (coreevents.ScopeMatch, error) {
			changed := event.Resource == "bead/bead-scope-member"
			return coreevents.ScopeMatch{Member: changed, Reset: changed}, nil
		}}, nil
	}
	request := f.request("scope-dependency")
	selected := scope
	request.Filter.Scope = &selected
	subscription := f.open(t, request)
	selected.ID = "different-scope"
	snapshot := nextFrame(t, subscription, time.Second)
	commit := f.commit(t, "bead-scope-member", "Scoped member", model.OpCreate)
	frame := nextFrame(t, subscription, time.Second)
	wire := frame.WireEvents()
	if frame.Kind != FrameDelta || frame.FromCursor != snapshot.Cursor || !frame.Terminal() || len(wire) != 2 ||
		wire[0].Control == nil || wire[0].Control.Type != model.EventWatchDelta ||
		wire[1].Control == nil || wire[1].Control.Type != model.EventWatchReset {
		t.Fatalf("scope dependency delivery = %+v", frame)
	}
	delta := wire[0].Control.Details.(model.WatchDeltaDetails)
	if len(delta.Events) != 1 || delta.Events[0].Durable == nil || delta.Events[0].Durable.Revision != commit.Revision ||
		wire[1].Control.Cursor != delta.ToCursor || wire[1].Control.Details.(model.WatchResetDetails).Reason != "view_changed" {
		t.Fatalf("scope delta and reset = %+v", wire)
	}
}

func TestQueuedScopeWatchRechecksScopeAuthority(t *testing.T) {
	f := newWatchFixture(t, 8, 5*time.Millisecond, time.Second)
	var revoked atomic.Bool
	f.manager.config.Events.Reader.Scopes = func(context.Context, model.PrincipalRef, coreevents.ScopeSelector, coreevents.Head) (coreevents.ScopeRead, error) {
		if revoked.Load() {
			return coreevents.ScopeRead{}, &model.Error{Data: model.ErrorData{Code: "forbidden"}}
		}
		return coreevents.ScopeRead{Commitment: watchScopeCommitment(), Match: func(context.Context, model.DurableEvent) (coreevents.ScopeMatch, error) {
			return coreevents.ScopeMatch{Member: true}, nil
		}}, nil
	}
	req := f.request("scope-revoked")
	req.Filter.Scope = &coreevents.ScopeSelector{Type: "workspace", ID: "scope-target"}
	sub := f.open(t, req)
	nextFrame(t, sub, time.Second)
	f.commit(t, "bead-scope-member", "Still readable", model.OpCreate)
	waitQueued(t, sub)
	revoked.Store(true)
	ctx, cancel := context.WithTimeout(f.ctx, time.Second)
	defer cancel()
	frame, err := sub.Next(ctx)
	var denial *model.Error
	if len(frame.Events) != 0 || !errors.As(err, &denial) || denial.Data.Code != "forbidden" {
		t.Fatalf("scope revocation delivered a frame: %+v, %v", frame, err)
	}
}

type scopeEndpointRevocation struct {
	coreevents.AllowAll
	revoked atomic.Bool
}

func (p *scopeEndpointRevocation) ReadResource(_ context.Context, _ model.PrincipalRef, resource model.AuditResource) (coreevents.ResourceVisibility, error) {
	return coreevents.ResourceVisibility{Readable: resource.Ref.ID != "scope-target" || !p.revoked.Load()}, nil
}

func TestQueuedScopeWatchSuppressesRevokedEndpointReset(t *testing.T) {
	for _, filtered := range []bool{false, true} {
		t.Run(fmt.Sprint("filtered=", filtered), func(t *testing.T) {
			f := newWatchFixture(t, 8, CoalesceWindow, time.Second)
			policy := &scopeEndpointRevocation{}
			f.manager.config.Events.Reader.Authorization = policy
			f.manager.config.Events.Reader.Scopes = func(context.Context, model.PrincipalRef, coreevents.ScopeSelector, coreevents.Head) (coreevents.ScopeRead, error) {
				return coreevents.ScopeRead{Commitment: watchScopeCommitment(), Match: func(_ context.Context, event model.DurableEvent) (coreevents.ScopeMatch, error) {
					edge := coreevents.IsScopeEdgeEvent(event)
					return coreevents.ScopeMatch{Member: edge, Reset: edge}, nil
				}}, nil
			}
			req := f.request("endpoint-revoked")
			req.Filter.Scope = &coreevents.ScopeSelector{Type: "workspace", ID: "scope-target"}
			sub := f.open(t, req)
			opening := nextFrame(t, sub, time.Second)
			commit := f.commit(t, "bead-scope-member", "Still readable", model.OpCreate)
			current := sub.watch
			current.mu.Lock()
			binding := current.binding
			current.mu.Unlock()
			pos := coreevents.Position{Incarnation: f.incarnation, Revision: commit.Revision}
			bound, err := current.cursorBinding(binding)
			if err != nil {
				t.Fatal(err)
			}
			cursor, err := f.manager.config.Events.Cursors.Encode(pos, bound)
			if err != nil {
				t.Fatal(err)
			}
			trigger := model.DurableEvent{
				EventPosition: model.EventPosition{Incarnation: pos.Incarnation, Revision: pos.Revision, Cursor: cursor},
				Type:          model.EventEdgeCreated, Resource: "bead/bead-scope-member", Changed: []string{"/links/assignment/scope-target"},
				After:     map[string]any{"source": map[string]any{"id": "bead-scope-member"}, "target": map[string]any{"id": "scope-target"}},
				Principal: req.Principal, Chain: []string{}, SetBy: map[string]string{}, Cause: model.EventCause{Chain: []string{}},
			}
			frame := Frame{SubscriptionID: sub.ID(), Kind: FrameDelta, FromCursor: opening.Cursor, Cursor: cursor,
				Reason: "view_changed", position: pos, binding: binding, scopeTrigger: &trigger, created: time.Now()}
			if !filtered {
				frame.Events = []model.Event{{Category: model.EventDurable, Durable: &trigger}}
			}
			if err := current.enqueue(frame); err != nil {
				t.Fatal(err)
			}
			policy.revoked.Store(true)
			ctx, cancel := context.WithTimeout(f.ctx, 30*time.Millisecond)
			defer cancel()
			got, err := sub.Next(ctx)
			if !errors.Is(err, context.DeadlineExceeded) || len(got.Events) != 0 || got.Reason != "" {
				t.Fatalf("endpoint revocation disclosed a change: %+v, %v", got, err)
			}
			current.mu.Lock()
			halted, emitted := current.halted, current.emittedCursor
			current.mu.Unlock()
			if halted || emitted != opening.Cursor {
				t.Fatalf("suppressed reset changed delivered state: halted=%v cursor=%q", halted, emitted)
			}
		})
	}
}

func requireScopeCommitmentReset(t *testing.T, f *watchFixture, sub *Subscription, last Frame, reason string, changed coreevents.ScopeCommitment, frame Frame) {
	t.Helper()
	wire := frame.WireEvents()
	if frame.Kind != FrameReset || !frame.Terminal() || frame.Reason != reason || len(frame.Events) != 0 ||
		len(wire) != 1 || wire[0].Control == nil || wire[0].Control.Type != model.EventWatchReset ||
		wire[0].Control.Cursor != frame.Cursor || frame.position != last.position || frame.Cursor == last.Cursor {
		t.Fatalf("changed commitment produced %+v after %+v, want terminal %s at the delivered position", frame, last, reason)
	}
	digest, err := changed.Digest()
	if err != nil {
		t.Fatal(err)
	}
	binding, err := sub.watch.cursorBinding(frame.binding)
	if err != nil || binding.ScopeDigest != digest {
		t.Fatalf("reset scope binding = %+v, %v", binding, err)
	}
	position, err := f.manager.config.Events.Cursors.Decode(frame.Cursor, binding)
	if err != nil || !samePositionForTest(position, last.position) {
		t.Fatalf("reset cursor = %+v, %v, want %+v", position, err, last.position)
	}
}

func samePositionForTest(a, b coreevents.Position) bool {
	return a.Incarnation == b.Incarnation && a.Revision.String() == b.Revision.String() && a.Index.String() == b.Index.String()
}

func TestLiveScopeCommitmentChangeResetsBeforeOrdinaryEvents(t *testing.T) {
	for _, tc := range []struct {
		name, reason string
		change       func(*coreevents.ScopeCommitment)
	}{
		{"relation", "view_changed", func(c *coreevents.ScopeCommitment) { c.RelationDigest = "new-relation" }},
		{"closure", "view_changed", func(c *coreevents.ScopeCommitment) { c.ClosureDigest = "new-closure" }},
		{"membership", "view_changed", func(c *coreevents.ScopeCommitment) { c.MembershipDigest = "new-members" }},
		{"authority", "policy_changed", func(c *coreevents.ScopeCommitment) { c.AuthorizationDigest = "new-authority" }},
		{"membership and authority", "view_changed", func(c *coreevents.ScopeCommitment) {
			c.MembershipDigest, c.AuthorizationDigest = "new-members", "new-authority"
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newWatchFixture(t, 8, 5*time.Millisecond, time.Second)
			changed := watchScopeCommitment()
			tc.change(&changed)
			f.manager.config.Events.Reader.Scopes = func(_ context.Context, _ model.PrincipalRef, _ coreevents.ScopeSelector, head coreevents.Head) (coreevents.ScopeRead, error) {
				commitment := watchScopeCommitment()
				if !head.Revision.IsZero() {
					commitment = changed
				}
				return coreevents.ScopeRead{Commitment: commitment, Match: ordinaryScopeMember}, nil
			}
			req := f.request("scope-commitment")
			req.Filter.Scope = &coreevents.ScopeSelector{Type: "workspace", ID: "scope"}
			sub := f.open(t, req)
			last := nextFrame(t, sub, time.Second)
			f.commit(t, "bead-after-scope-change", "Ordinary authorized event", model.OpCreate)
			requireScopeCommitmentReset(t, f, sub, last, tc.reason, changed, nextFrame(t, sub, time.Second))
		})
	}
}

func ordinaryScopeMember(context.Context, model.DurableEvent) (coreevents.ScopeMatch, error) {
	return coreevents.ScopeMatch{Member: true}, nil
}

func TestQueuedScopeWatchResetsOnAuthorizedCommitmentChange(t *testing.T) {
	type deliveryKey struct{}
	for _, tc := range []struct {
		name, reason string
		changeAfter  int
		revoked      bool
	}{
		{"membership during first check", "view_changed", 1, false},
		{"authority during final check", "policy_changed", 2, false},
		{"revoked during final check", "", 2, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newWatchFixture(t, 8, 5*time.Millisecond, time.Second)
			changed := watchScopeCommitment()
			if tc.reason == "view_changed" {
				changed.MembershipDigest = "new-members"
			} else {
				changed.AuthorizationDigest = "new-authority"
			}
			var checks int
			f.manager.config.Events.Reader.Scopes = func(ctx context.Context, _ model.PrincipalRef, _ coreevents.ScopeSelector, _ coreevents.Head) (coreevents.ScopeRead, error) {
				commitment := watchScopeCommitment()
				if ctx.Value(deliveryKey{}) != nil {
					checks++
					if checks >= tc.changeAfter {
						if tc.revoked {
							return coreevents.ScopeRead{}, &model.Error{Data: model.ErrorData{Code: "forbidden"}}
						}
						commitment = changed
					}
				}
				return coreevents.ScopeRead{Commitment: commitment, Match: ordinaryScopeMember}, nil
			}
			req := f.request("scope-delivery")
			req.Filter.Scope = &coreevents.ScopeSelector{Type: "workspace", ID: "scope"}
			sub := f.open(t, req)
			last := nextFrame(t, sub, time.Second)
			f.commit(t, "bead-queued-scope-change", "Ordinary authorized event", model.OpCreate)
			waitQueued(t, sub)
			ctx, cancel := context.WithTimeout(context.WithValue(f.ctx, deliveryKey{}, true), time.Second)
			defer cancel()
			frame, err := sub.Next(ctx)
			if tc.revoked {
				var denial *model.Error
				if frame.Kind != "" || !errors.As(err, &denial) || denial.Data.Code != "forbidden" {
					t.Fatalf("revoked scope yielded %+v, %v", frame, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			requireScopeCommitmentReset(t, f, sub, last, tc.reason, changed, frame)
		})
	}
}
