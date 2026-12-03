package watch

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"reflect"
	"sort"
	"strings"
	"sync"
	"time"

	coreevents "github.com/buildbetter-app/plugs/internal/core/events"
	"github.com/buildbetter-app/plugs/internal/core/model"
	serverevents "github.com/buildbetter-app/plugs/internal/server/events"
)

// Manager owns only ephemeral watch state. It never stores records, cursors or
// authorization decisions beyond the live queue and visibility tracker.
type Manager struct {
	mu           sync.Mutex
	config       Config
	ctx          context.Context
	stopLifetime context.CancelFunc
	done         chan struct{}
	closed       bool
	watches      map[string]*watch
	session      map[string]map[string]*watch
}

// PresenceEnabled reports whether this manager has the real collaboration
// source needed to bind presence.watch. It is intentionally read-only so the
// registry cannot advertise a handler that would later lack its source.
func (m *Manager) PresenceEnabled() bool {
	return m != nil && !isNilInterface(m.config.Presence)
}

type watch struct {
	manager *Manager
	id      string
	session string
	request Request

	mu            sync.Mutex
	cursor        string
	openingCursor string
	emittedCursor string
	position      coreevents.Position
	delivered     coreevents.Position
	binding       Binding
	closed        bool
	closeErr      error
	halted        bool
	replacement   *Frame
	consumer      *Subscription
	nextMu        sync.Mutex

	// lifetime is the authoritative session context. AfterFunc cancellation of
	// ctx is asynchronous, so admission and delivery must also check it directly.
	lifetime context.Context
	ctx      context.Context
	cancel   context.CancelFunc
	done     chan struct{}
	queue    chan Frame
	// queueMu serializes the only producer (the polling loop, plus the
	// initial snapshot before it starts) with close/drain. A cancellation may
	// arrive while a poll is returning, so closing a channel without this
	// boundary would race a send and panic.
	queueMu sync.Mutex

	// auth is a per-watch copy of the actual Reader authorization. It tracks
	// currently visible resources so a queued frame can become visibility.lost
	// without exposing a stale before/after image.
	auth *visibilityAuthorization
}

type pollResult struct {
	page     serverevents.Page
	position coreevents.Position
	changed  bool
}

// New validates the actual event reader and starts the manager lifetime. The
// caller owns the storage/lease; Manager only observes its context.
func New(lifetime context.Context, config Config) (*Manager, error) {
	if lifetime == nil || isNilInterface(config.Events) || config.Events.Reader == nil || config.Events.Cursors == nil {
		return nil, fmt.Errorf("watch requires a real event service")
	}
	if isNilInterface(config.Events.Reader.Log) || isNilInterface(config.Events.Reader.Materializer) || isNilInterface(config.Events.Reader.Authorization) {
		return nil, fmt.Errorf("watch requires the actual event log, materializer and authorization")
	}
	if config.QueueSize == 0 {
		config.QueueSize = DefaultQueueSize
	}
	if config.QueueSize < 1 || config.QueueSize > 1024 {
		return nil, fmt.Errorf("watch queue size must be between 1 and 1024")
	}
	if config.MaxLag == 0 {
		config.MaxLag = DefaultMaxLag
	}
	if config.MaxLag < 0 || config.MaxLag > 5*time.Minute {
		return nil, fmt.Errorf("watch max lag must be between zero and five minutes")
	}
	if config.Coalesce == 0 {
		config.Coalesce = CoalesceWindow
	}
	if config.Coalesce < time.Millisecond || config.Coalesce > CoalesceWindow {
		return nil, fmt.Errorf("watch coalesce window must be between one millisecond and 250 milliseconds")
	}
	if config.PageLimit == 0 {
		config.PageLimit = DefaultPageLimit
	}
	if config.PageLimit < 1 || config.PageLimit > DefaultPageLimit {
		return nil, fmt.Errorf("watch page limit must be between 1 and 1000")
	}
	if config.Clock == nil {
		config.Clock = time.Now
	}
	ctx, cancel := context.WithCancel(lifetime)
	m := &Manager{config: config, ctx: ctx, stopLifetime: cancel, done: make(chan struct{}), watches: map[string]*watch{}, session: map[string]map[string]*watch{}}
	go func() {
		<-ctx.Done()
		m.mu.Lock()
		m.closed = true
		watches := make([]*watch, 0, len(m.watches))
		for _, current := range m.watches {
			watches = append(watches, current)
			current.cancel()
		}
		m.mu.Unlock()
		for _, current := range watches {
			<-current.done
		}
		close(m.done)
	}()
	return m, nil
}

// Open takes the trusted connection/session LIFETIME, not an HTTP RPC request
// context. The initial frame is queued before
// the worker starts, so a write racing the snapshot is observed after the
// exact returned cursor rather than being lost.
func (m *Manager) Open(ctx context.Context, request Request) (*Subscription, error) {
	if ctx == nil || request.SessionID == "" {
		return nil, ErrInvalidRequest
	}
	if !request.Method.valid() {
		return nil, ErrUnsupportedMethod
	}
	if request.Method == MethodPresenceWatch {
		var selected *model.ScopeSelector
		if request.Scope != (model.ScopeSelector{}) {
			selected = &request.Scope
		}
		scope, err := model.EffectiveScope(ctx, selected)
		if err != nil {
			return nil, err
		}
		if scope != nil {
			request.Scope = *scope
		}
		if isNilInterface(m.config.Presence) {
			return nil, ErrInvalidRequest
		}
		if request.Scope == (model.ScopeSelector{}) {
			if request.Project == "" {
				return nil, ErrInvalidRequest
			}
		} else {
			if request.Project != "" || request.Scope.Validate() != nil {
				return nil, ErrInvalidRequest
			}
			if _, ok := m.config.Presence.(ScopedPresenceSource); !ok {
				return nil, &model.Error{Data: model.ErrorData{Code: "authz_unavailable"}}
			}
		}
	} else {
		scope, err := model.EffectiveScope(ctx, request.Filter.Scope)
		if err != nil {
			return nil, err
		}
		request.Filter.Scope = scope
	}
	if request.Principal.Kind == "" || request.Principal.ID == "" {
		return nil, ErrInvalidRequest
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if request.Method == MethodViewWatch {
		if request.ViewID == "" {
			return nil, ErrInvalidRequest
		}
	} else if request.ViewID != "" {
		return nil, ErrViewCheckpointRequired
	}
	// Own all request maps/slices before the caller can reuse its arguments.
	frozen := cloneBinding(Binding{Principal: request.Principal, Filter: request.Filter})
	request.Principal, request.Filter = frozen.Principal, frozen.Filter
	if request.Method == MethodBeadWatch {
		if request.Resource == "" {
			return nil, ErrInvalidRequest
		}
		if !strings.HasPrefix(request.Resource, "bead/") || len(request.Resource) <= len("bead/") {
			return nil, ErrInvalidRequest
		}
	}

	m.mu.Lock()
	if m.closed || m.ctx.Err() != nil {
		m.mu.Unlock()
		return nil, ErrClosed
	}
	if request.SubscriptionID == "" {
		var err error
		request.SubscriptionID, err = m.newID()
		if err != nil {
			m.mu.Unlock()
			return nil, err
		}
	}
	// Recheck at registration: the session may have ended while Open waited
	// for the manager lock or generated its subscription ID.
	if err := ctx.Err(); err != nil {
		m.mu.Unlock()
		return nil, err
	}
	if _, exists := m.watches[request.SubscriptionID]; exists {
		m.mu.Unlock()
		return nil, ErrDuplicateSubscription
	}
	sessions := m.session[request.SessionID]
	if len(sessions) >= MaxWatchesPerSession {
		m.mu.Unlock()
		return nil, ErrTooManyWatches
	}
	if sessions == nil {
		sessions = map[string]*watch{}
		m.session[request.SessionID] = sessions
	}
	watchCtx, cancel := context.WithCancel(m.ctx)
	watchCtx, stopCaller := context.WithCancel(watchCtx)
	// stopCaller is linked to the caller's context without retaining a
	// goroutine per watch after cancellation.
	stop := context.AfterFunc(ctx, stopCaller)
	current := &watch{manager: m, id: request.SubscriptionID, session: request.SessionID, request: request, lifetime: ctx, ctx: watchCtx, cancel: func() { stop(); cancel(); stopCaller() }, done: make(chan struct{}), queue: make(chan Frame, m.config.QueueSize), auth: &visibilityAuthorization{base: m.config.Events.Reader.Authorization, visible: map[string]bool{}}}
	m.watches[current.id] = current
	sessions[current.id] = current
	m.mu.Unlock()

	err := current.open()
	if current.lifetimeEnded() {
		err = ErrSubscriptionClosed
	}
	if err != nil {
		m.mu.Lock()
		delete(m.watches, current.id)
		if sessions := m.session[current.session]; sessions != nil {
			delete(sessions, current.id)
			if len(sessions) == 0 {
				delete(m.session, current.session)
			}
		}
		m.mu.Unlock()
		current.mu.Lock()
		current.closeErr = err
		current.mu.Unlock()
		current.cancel()
		current.closeQueue()
		close(current.done)
		return nil, err
	}
	go current.run()
	return &Subscription{watch: current}, nil
}

func (m *Manager) newID() (string, error) {
	if m.config.IDGenerator != nil {
		id, err := m.config.IDGenerator()
		if err != nil || id == "" {
			return "", fmt.Errorf("watch subscription ID generation failed: %w", err)
		}
		return id, nil
	}
	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		return "", fmt.Errorf("watch subscription ID generation failed: %w", err)
	}
	return "sub-" + hex.EncodeToString(random[:]), nil
}

// SetViewResolver installs the real saved-view checkpoint compiler before a
// host begins opening subscriptions. The manager refuses replacement while a
// watch is live so an existing cursor cannot silently change meaning.
func (m *Manager) SetViewResolver(resolver ViewResolver) error {
	if m == nil || resolver == nil {
		return ErrInvalidRequest
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed || m.ctx.Err() != nil {
		return ErrClosed
	}
	if len(m.watches) != 0 {
		return ErrInvalidRequest
	}
	m.config.Views = resolver
	return nil
}

// Cancel releases a watch by its subscription ID. It is safe to call more
// than once and does not wait while holding the manager lock.
func (m *Manager) Cancel(ctx context.Context, id string) error {
	if ctx == nil {
		return ErrInvalidRequest
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return m.cancel(id, ErrSubscriptionClosed)
}

func (m *Manager) cancel(id string, reason error) error {
	m.mu.Lock()
	current := m.watches[id]
	m.mu.Unlock()
	return m.cancelWatch(current, reason)
}

func (m *Manager) cancelWatch(current *watch, reason error) error {
	if current == nil {
		return nil
	}
	current.mu.Lock()
	if current.closeErr == nil {
		current.closeErr = reason
	}
	current.mu.Unlock()
	current.cancel()
	<-current.done
	return nil
}

// CancelOwnedSession checks both the authenticated principal and the trusted
// collaboration session before releasing a subscription.
func (m *Manager) CancelOwnedSession(ctx context.Context, id, sessionID string, principal model.PrincipalRef) error {
	if ctx == nil || sessionID == "" {
		return ErrInvalidRequest
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	m.mu.Lock()
	current := m.watches[id]
	if current == nil || current.session != sessionID || !samePrincipal(current.request.Principal, principal) {
		m.mu.Unlock()
		return ErrSubscriptionClosed
	}
	m.mu.Unlock()
	return m.cancelWatch(current, ErrSubscriptionClosed)
}

// CancelOwned checks the authenticated owner without claiming stream delivery.
func (m *Manager) CancelOwned(ctx context.Context, id string, principal model.PrincipalRef) error {
	if ctx == nil {
		return ErrInvalidRequest
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	m.mu.Lock()
	current := m.watches[id]
	if current == nil || !samePrincipal(current.request.Principal, principal) {
		m.mu.Unlock()
		return ErrSubscriptionClosed
	}
	m.mu.Unlock()
	return m.cancelWatch(current, ErrSubscriptionClosed)
}

// Close cancels every watch and waits for every delivery loop to release its
// queue and reader copy. It never closes the caller's event service or store.
func (m *Manager) Close() error {
	m.mu.Lock()
	m.closed = true
	m.mu.Unlock()
	m.stopLifetime()
	<-m.done
	return nil
}

// CloseSession releases all watches owned by a collab session. The manager
// does not close the collab session itself. Passing its real SessionContext
// to Open also releases all watches when that session ends.
func (m *Manager) CloseSession(ctx context.Context, sessionID string) error {
	if ctx == nil || sessionID == "" {
		return ErrInvalidRequest
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	m.mu.Lock()
	sessions := m.session[sessionID]
	watches := make([]*watch, 0, len(sessions))
	for _, current := range sessions {
		watches = append(watches, current)
	}
	m.mu.Unlock()
	for _, current := range watches {
		_ = m.cancelWatch(current, ErrSubscriptionClosed)
	}
	return nil
}

func (m *Manager) WatchCount(sessionID string) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.session[sessionID])
}

// AttachSession is the transport handoff with both session and principal
// ownership. A session cannot claim a subscription opened by another session,
// even when both sessions authenticate as the same principal.
func (m *Manager) AttachSession(ctx context.Context, id, sessionID string, principal model.PrincipalRef) (*Subscription, error) {
	if sessionID == "" {
		return nil, ErrInvalidRequest
	}
	if ctx == nil {
		return nil, ErrInvalidRequest
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m.mu.Lock()
	current := m.watches[id]
	if current == nil || current.session != sessionID || !samePrincipal(current.request.Principal, principal) {
		m.mu.Unlock()
		return nil, ErrSubscriptionClosed
	}
	current.mu.Lock()
	defer current.mu.Unlock()
	defer m.mu.Unlock()
	if current.lifetimeEnded() || current.closed {
		return nil, ErrSubscriptionClosed
	}
	if current.consumer != nil {
		return nil, ErrAlreadyAttached
	}
	subscription := &Subscription{watch: current}
	current.consumer = subscription
	return subscription, nil
}

// Attach returns a live subscription for a transport stream after checking the
// original authenticated principal. It is the handoff used by watchhttp after
// event.subscribe has returned its RPC result; a different principal cannot
// siphon another caller's queued bytes.
func (m *Manager) Attach(ctx context.Context, id string, principal model.PrincipalRef) (*Subscription, error) {
	if ctx == nil {
		return nil, ErrInvalidRequest
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m.mu.Lock()
	current := m.watches[id]
	if current == nil {
		m.mu.Unlock()
		return nil, ErrSubscriptionClosed
	}
	if !samePrincipal(current.request.Principal, principal) {
		m.mu.Unlock()
		return nil, ErrSubscriptionClosed
	}
	current.mu.Lock()
	defer current.mu.Unlock()
	defer m.mu.Unlock()
	if current.lifetimeEnded() || current.closed {
		return nil, ErrSubscriptionClosed
	}
	if current.consumer != nil {
		return nil, ErrAlreadyAttached
	}
	subscription := &Subscription{watch: current}
	current.consumer = subscription
	return subscription, nil
}

// lifetimeEnded keeps revocation synchronous with session close, even before
// the callback that cancels the watch's own context has been scheduled.
func (current *watch) lifetimeEnded() bool {
	return current.ctx.Err() != nil || current.lifetime.Err() != nil
}

func (current *watch) bindDeliveryAuthority(ctx context.Context) (func() error, error) {
	if current.request.Method == MethodPresenceWatch && current.request.Scope != (model.ScopeSelector{}) {
		// Typed presence checks current collaboration authority separately
		// for the snapshot, gaps, and every queued frame.
		return nil, nil
	}
	return serverevents.BindDeliveryAuthority(ctx, current.auth.base)
}

func (current *watch) open() error {
	if current.lifetimeEnded() {
		return ErrSubscriptionClosed
	}
	// The opening cursor itself can encode a viewer-filtered snapshot.
	validate, err := current.bindDeliveryAuthority(current.ctx)
	if err != nil {
		return err
	}
	binding, err := current.manager.binding(current.ctx, current.request)
	if err != nil {
		return err
	}
	polled, err := current.poll(current.ctx, current.request.From, binding)
	if err != nil {
		return err
	}
	if validate != nil {
		if err := validate(); err != nil {
			return err
		}
	}
	delivered := coreevents.Position{Incarnation: binding.Incarnation}
	if binding.scope != nil && current.request.From != "" && polled.position.Incarnation == binding.Incarnation {
		cursorBinding, err := current.cursorBinding(binding)
		if err != nil {
			return err
		}
		from, err := current.manager.config.Events.Cursors.Decode(current.request.From, cursorBinding)
		if err != nil {
			return err
		}
		if from.Incarnation == binding.Incarnation {
			delivered = from
		}
	}
	current.mu.Lock()
	current.binding, current.cursor, current.position = binding, polled.page.Cursor, polled.position
	current.openingCursor, current.delivered = polled.page.Cursor, delivered
	current.mu.Unlock()
	kind := FrameSnapshot
	if polled.page.Reset && polled.page.ScopeTrigger == nil {
		kind = FrameReset
	}
	frame := current.frame(kind, "", polled.page, polled.position, binding)
	return current.enqueue(frame)
}

func (current *watch) run() {
	defer func() {
		current.closeQueue()
		current.manager.detach(current)
		close(current.done)
	}()
	ticker := time.NewTicker(current.manager.config.Coalesce)
	defer ticker.Stop()
	for {
		select {
		case <-current.ctx.Done():
			return
		case <-current.lifetime.Done():
			current.cancel()
			return
		case <-ticker.C:
			if err := current.step(); err != nil {
				current.mu.Lock()
				if current.closeErr == nil {
					// Presence watches are owned by their collaboration session. A
					// close or expiry can remove that session while this poll is
					// still in flight, so the source may report not_found before
					// the session lifetime cancellation reaches this worker. Keep
					// the transport-level closure sentinel stable in that race.
					if current.lifetimeEnded() || (current.request.Method == MethodPresenceWatch && isNotFound(err)) {
						current.closeErr = ErrSubscriptionClosed
					} else {
						current.closeErr = err
					}
				}
				current.mu.Unlock()
				current.cancel()
			}
		}
	}
}

func (current *watch) step() error {
	if current.lifetimeEnded() {
		return ErrSubscriptionClosed
	}
	current.mu.Lock()
	if current.halted {
		current.mu.Unlock()
		// A halted watch polls nothing more, but it keeps its terminal frame
		// for the session: recheck the binding source's current authority
		// every window, so a refused authority (for example a stopped
		// credential or an owner that stopped serving) closes it as it closes
		// a polling watch.
		return current.manager.haltedAuthority(current.ctx, current.request)
	}
	oldCursor, oldBinding := current.cursor, cloneBinding(current.binding)
	current.mu.Unlock()
	binding, err := current.manager.binding(current.ctx, current.request)
	if err != nil {
		if oldBinding.scope == nil && current.request.Method == MethodViewWatch && isViewDeleted(err) {
			if polled, pollErr := current.poll(current.ctx, oldCursor, oldBinding); pollErr == nil {
				if polled.page.Reset || len(polled.page.Events) != 0 {
					return current.enqueue(current.frame(FrameReset, current.emittedCursor, polled.page, polled.position, oldBinding))
				}
			}
			return current.replaceWithReset("view_deleted", oldBinding)
		}
		return err
	}
	if reason := watchBindingChange(current.request.Method, bindingChange(oldBinding, binding)); reason != "" {
		if reason == "incarnation_changed" {
			// Let server/events turn the stale old-incarnation cursor into its
			// mandatory event.gap. Do not manufacture a reset at the old tuple.
			polled, err := current.incarnationPoll(current.ctx, oldCursor, oldBinding)
			if err != nil {
				return err
			}
			return current.enqueue(current.frame(FrameReset, current.emittedCursor, polled.page, polled.position, oldBinding))
		}
		return current.replaceWithReset(reason, binding)
	}
	polled, err := current.poll(current.ctx, oldCursor, binding)
	if err != nil {
		return err
	}
	if !polled.changed {
		current.mu.Lock()
		if !current.halted {
			current.cursor, current.position, current.binding = polled.page.Cursor, polled.position, cloneBinding(binding)
		}
		current.mu.Unlock()
		return nil
	}
	current.mu.Lock()
	from := current.emittedCursor
	current.mu.Unlock()
	kind := FrameDelta
	if polled.page.Reset && polled.page.ScopeTrigger == nil {
		kind = FrameReset
	}
	return current.enqueue(current.frame(kind, from, polled.page, polled.position, binding))
}

func bindingChange(a, b Binding) string {
	switch {
	case !samePrincipal(a.Principal, b.Principal) || !sameFilter(a.Filter, b.Filter):
		return "visibility_changed"
	case a.Incarnation != b.Incarnation:
		return "incarnation_changed"
	case a.Ontology.String() != b.Ontology.String():
		return "ontology_changed"
	case a.PolicyVersion != b.PolicyVersion:
		return "policy_changed"
	default:
		return scopeCommitmentChange(a.scope, b.scope)
	}
}

func scopeCommitmentChange(a, b *coreevents.PreparedScope) string {
	if a.Digest() == b.Digest() {
		return ""
	}
	before, after := a.Commitment(), b.Commitment()
	if before.RelationDigest != after.RelationDigest || before.ClosureDigest != after.ClosureDigest ||
		before.MembershipDigest != after.MembershipDigest {
		return "view_changed"
	}
	return "policy_changed"
}

func watchBindingChange(method Method, reason string) string {
	if method == MethodViewWatch && reason == "visibility_changed" {
		return "view_changed"
	}
	return reason
}

func isNotFound(err error) bool {
	var typed *model.Error
	return errors.As(err, &typed) && typed.Data.Code == "not_found"
}

func isViewDeleted(err error) bool {
	return isNotFound(err)
}

// The event service owns actual log/materializer/authorization semantics. It
// uses event.subscribe internally; translate signed tokens at this boundary so
// a bead.watch token cannot be replayed as event.subscribe (or vice versa).
func (current *watch) poll(ctx context.Context, after string, binding Binding) (pollResult, error) {
	if current.request.Method == MethodPresenceWatch {
		return current.presencePoll(ctx, after, binding)
	}
	service := *current.manager.config.Events
	reader := *service.Reader
	reader.Authorization = current.auth
	service.Reader = &reader
	filter := cloneFilter(binding.Filter)
	if len(filter.Types) > 0 {
		filter.Types = append(filter.Types, "watch.reset", "visibility.lost")
	}
	inner, err := serverevents.BindingFor("event.subscribe", filter, binding.Principal, binding.Ontology, binding.PolicyVersion, binding.scope.Digest())
	if err != nil {
		return pollResult{}, err
	}
	outer, err := current.cursorBinding(binding)
	if err != nil {
		return pollResult{}, err
	}
	if after != "" {
		position, err := service.Cursors.Decode(after, outer)
		if err != nil {
			return pollResult{}, err
		}
		after, err = service.Cursors.Encode(position, inner)
		if err != nil {
			return pollResult{}, err
		}
	}
	page, err := service.Poll(ctx, serverevents.Request{Principal: binding.Principal, Filter: filter, After: after, Limit: current.manager.config.PageLimit, Ontology: binding.Ontology, PolicyVersion: binding.PolicyVersion, SubscriptionID: current.id, Scope: binding.scope})
	if err != nil {
		return pollResult{}, err
	}
	position, err := service.Cursors.Decode(page.Cursor, inner)
	if err != nil {
		return pollResult{}, err
	}
	page.Cursor, err = service.Cursors.Encode(position, outer)
	if err != nil {
		return pollResult{}, err
	}
	for i := range page.Events {
		event := &page.Events[i]
		token, err := service.Cursors.Encode(coreevents.PositionOf(*event), outer)
		if err != nil {
			return pollResult{}, err
		}
		if event.Durable != nil {
			event.Durable.Cursor = token
		} else {
			event.Control.Cursor = token
			if details, ok := event.Control.Details.(model.WatchResetDetails); ok {
				details.SnapshotCursor = token
				event.Control.Details = details
			}
		}
	}
	return pollResult{page: page, position: position, changed: len(page.Events) > 0 || page.Reset}, nil
}

// presencePoll turns the current, viewer-filtered collaboration snapshot into
// a signed opaque cursor. Presence is intentionally not written to the event
// log; a changed snapshot produces an empty watch.delta signal and the client
// reads the current rows through presence.list. The hash is deterministic, so
// a reconnect from an older cursor advances when the live snapshot changed.
func (current *watch) presencePoll(ctx context.Context, after string, binding Binding) (pollResult, error) {
	if isNilInterface(current.manager.config.Presence) {
		return pollResult{}, ErrInvalidRequest
	}
	outer, err := current.cursorBinding(binding)
	if err != nil {
		return pollResult{}, err
	}
	var previous coreevents.Position
	if after != "" {
		previous, err = current.manager.config.Events.Cursors.Decode(after, outer)
		if err != nil {
			return pollResult{}, err
		}
		if previous.Incarnation != binding.Incarnation {
			return current.presenceGapPoll(ctx, after, binding)
		}
	}
	if scope := current.request.Scope; scope != (model.ScopeSelector{}) {
		ctx = model.WithScope(ctx, scope)
	}
	data, err := current.manager.config.Presence.Snapshot(ctx, binding.Principal, current.request.Agent, current.request.SessionID, current.request.Project)
	if err != nil {
		return pollResult{}, err
	}
	sum := sha256.Sum256(data)
	position := coreevents.Position{Incarnation: binding.Incarnation, Revision: model.Natural64(binary.BigEndian.Uint64(sum[:8]))}
	cursor, err := current.manager.config.Events.Cursors.Encode(position, outer)
	if err != nil {
		return pollResult{}, err
	}
	return pollResult{page: serverevents.Page{Events: []model.Event{}, Cursor: cursor}, position: position, changed: after != "" && (previous.Incarnation != position.Incarnation || previous.Revision.String() != position.Revision.String())}, nil
}

// incarnationPoll keeps the mandatory event.gap boundary for presence cursors
// even though presence revisions are snapshot hashes rather than log heads.
func (current *watch) incarnationPoll(ctx context.Context, after string, binding Binding) (pollResult, error) {
	if current.request.Method != MethodPresenceWatch {
		return current.poll(ctx, after, binding)
	}
	return current.presenceGapPoll(ctx, after, binding)
}

func (current *watch) presenceGapPoll(ctx context.Context, after string, binding Binding) (pollResult, error) {
	service := *current.manager.config.Events
	filter := cloneFilter(binding.Filter)
	inner, err := serverevents.BindingFor("event.subscribe", filter, binding.Principal, binding.Ontology, binding.PolicyVersion, binding.scope.Digest())
	if err != nil {
		return pollResult{}, err
	}
	outer, err := current.cursorBinding(binding)
	if err != nil {
		return pollResult{}, err
	}
	position, err := service.Cursors.Decode(after, outer)
	if err != nil {
		return pollResult{}, err
	}
	if err := current.checkPresenceWatch(ctx, binding.Principal); err != nil {
		return pollResult{}, err
	}
	encoded, err := service.Cursors.Encode(position, inner)
	if err != nil {
		return pollResult{}, err
	}
	page, err := service.Poll(model.WithoutScope(ctx), serverevents.Request{
		Principal: binding.Principal, Filter: filter, After: encoded,
		Limit: current.manager.config.PageLimit, Ontology: binding.Ontology,
		PolicyVersion: binding.PolicyVersion, SubscriptionID: current.id,
	})
	if err != nil {
		return pollResult{}, err
	}
	position, err = service.Cursors.Decode(page.Cursor, inner)
	if err != nil {
		return pollResult{}, err
	}
	page.Cursor, err = service.Cursors.Encode(position, outer)
	if err != nil {
		return pollResult{}, err
	}
	for i := range page.Events {
		event := &page.Events[i]
		token, err := service.Cursors.Encode(coreevents.PositionOf(*event), outer)
		if err != nil {
			return pollResult{}, err
		}
		if event.Durable != nil {
			event.Durable.Cursor = token
		} else {
			event.Control.Cursor = token
		}
	}
	return pollResult{page: page, position: position, changed: true}, nil
}

func (current *watch) checkPresenceWatch(ctx context.Context, principal model.PrincipalRef) error {
	if current.request.Method != MethodPresenceWatch || current.request.Scope == (model.ScopeSelector{}) {
		return nil
	}
	source := current.manager.config.Presence.(ScopedPresenceSource)
	ctx = model.WithScope(ctx, current.request.Scope)
	return source.CheckPresenceWatch(ctx, principal, current.request.Agent, current.request.SessionID)
}

func (current *watch) cursorBinding(binding Binding) (serverevents.CursorBinding, error) {
	cursor, err := serverevents.BindingFor(string(current.request.Method), binding.Filter, binding.Principal, binding.Ontology, binding.PolicyVersion, binding.scope.Digest())
	if err != nil {
		return cursor, err
	}
	if scope := current.request.Scope; current.request.Method == MethodPresenceWatch && scope != (model.ScopeSelector{}) {
		// Bind both selector parts without sharing the legacy project namespace.
		sum := sha256.Sum256([]byte(cursor.FilterDigest + "\x00" + scope.Type + "\x00" + scope.ID))
		cursor.FilterDigest = hex.EncodeToString(sum[:])
	}
	return cursor, nil
}

func (current *watch) frame(kind FrameKind, from string, page serverevents.Page, position coreevents.Position, binding Binding) Frame {
	frame := Frame{SubscriptionID: current.id, Kind: kind, FromCursor: from, Cursor: page.Cursor, position: position, binding: cloneBinding(binding), Projection: cloneProjectionStatus(binding.Projection), created: current.manager.config.Clock(), scopeTrigger: page.ScopeTrigger}
	if page.Reset {
		frame.Reason = pageBoundaryReason(page)
	}
	for _, event := range page.Events {
		// One terminal reset belongs to the frame, not inside watch.delta.
		if event.Control != nil && event.Control.Type == model.EventWatchReset {
			continue
		}
		// A terminal boundary never carries queued before/after images. The
		// next delivery may occur after authorization changes, and a reset
		// already provides the safe reopen point. Mandatory control markers,
		// including event.gap, remain in the frame.
		if kind == FrameReset && event.Durable != nil {
			continue
		}
		frame.Events = append(frame.Events, event)
	}
	return frame
}

func (current *watch) enqueue(frame Frame) error {
	if err := frame.validate(); err != nil {
		return err
	}
	current.queueMu.Lock()
	defer current.queueMu.Unlock()
	current.mu.Lock()
	defer current.mu.Unlock()
	if current.lifetimeEnded() {
		return ErrSubscriptionClosed
	}
	if current.halted {
		return nil
	}
	current.cursor, current.position, current.binding = frame.Cursor, frame.position, cloneBinding(frame.binding)
	select {
	case current.queue <- frame:
		current.emittedCursor = frame.Cursor
		current.halted = frame.Terminal()
		return nil
	default:
		return current.replaceLocked("overflow", current.binding)
	}
}

// queueMu and mu are held. Replacements discard every undelivered payload,
// halt polling and retain just one reset until explicit reopen/cancellation.
func (current *watch) replaceLocked(reason string, binding Binding) error {
	position := current.position
	scopeReset := binding.scope != nil && (reason == "policy_changed" || reason == "view_changed")
	if scopeReset {
		position = current.delivered
	}
	reset, err := current.bindingReset(reason, position, binding)
	if err != nil {
		return err
	}
	reset.scopeBindingReset = scopeReset
	if err := reset.validate(); err != nil {
		return err
	}
	current.halted, current.replacement, current.cursor = true, &reset, reset.Cursor
	for len(current.queue) > 0 {
		<-current.queue
	}
	current.queue <- reset
	return nil
}

func (current *watch) bindingReset(reason string, position coreevents.Position, binding Binding) (Frame, error) {
	codecBinding, err := current.cursorBinding(binding)
	if err != nil {
		return Frame{}, err
	}
	cursor, err := current.manager.config.Events.Cursors.Encode(position, codecBinding)
	if err != nil {
		return Frame{}, err
	}
	return Frame{SubscriptionID: current.id, Kind: FrameReset, Cursor: cursor, Reason: reason, position: position,
		binding: cloneBinding(binding), Projection: cloneProjectionStatus(binding.Projection), created: current.manager.config.Clock()}, nil
}

func (current *watch) replaceWithReset(reason string, binding Binding) error {
	current.queueMu.Lock()
	defer current.queueMu.Unlock()
	current.mu.Lock()
	defer current.mu.Unlock()
	if current.lifetimeEnded() {
		return ErrSubscriptionClosed
	}
	if current.replacement != nil {
		return nil
	}
	return current.replaceLocked(reason, binding)
}

func (current *watch) next(ctx context.Context, consumer *Subscription) (Frame, error) {
	if ctx == nil {
		return Frame{}, ErrInvalidRequest
	}
	current.nextMu.Lock()
	defer current.nextMu.Unlock()
	current.mu.Lock()
	if current.consumer == nil {
		current.consumer = consumer
	}
	owned := current.consumer == consumer
	current.mu.Unlock()
	if !owned {
		return Frame{}, ErrAlreadyAttached
	}
	for {
		frame, err := current.nextQueued(ctx)
		if !errors.Is(err, errHiddenScopeChange) {
			return frame, err
		}
	}
}

var errHiddenScopeChange = errors.New("scope dependency hidden at delivery")

func (current *watch) nextQueued(ctx context.Context) (Frame, error) {
	if err := ctx.Err(); err != nil {
		return Frame{}, err
	}
	if current.lifetimeEnded() {
		return Frame{}, current.closedError()
	}
	var frame Frame
	select {
	case <-ctx.Done():
		return Frame{}, ctx.Err()
	case <-current.ctx.Done():
		return Frame{}, current.closedError()
	case <-current.lifetime.Done():
		return Frame{}, current.closedError()
	case value, ok := <-current.queue:
		if !ok {
			return Frame{}, current.closedError()
		}
		frame = value
	}
	// Never drain payloads after cancellation, even if select chose a ready
	// queue at the same time as the lifetime ended.
	if err := ctx.Err(); err != nil {
		return Frame{}, err
	}
	if current.lifetimeEnded() {
		return Frame{}, current.closedError()
	}
	checkCtx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(current.ctx, cancel)
	defer func() { stop(); cancel() }()
	// A frame can contain several point decisions, plus the saved view or
	// presence snapshot that selects them. Bind the actual event authority
	// around this delivery, after dequeue and before the first decision.
	validate, err := current.bindDeliveryAuthority(checkCtx)
	if err != nil {
		return Frame{}, current.fail(err)
	}
	if frame.Kind != FrameReset {
		binding, err := current.manager.binding(checkCtx, current.request)
		if err != nil {
			if frame.binding.scope == nil && current.request.Method == MethodViewWatch && isViewDeleted(err) {
				if resetErr := current.replaceWithReset("view_deleted", frame.binding); resetErr != nil {
					return Frame{}, current.fail(resetErr)
				}
			} else {
				return Frame{}, current.fail(err)
			}
		}
		if err == nil {
			reason := watchBindingChange(current.request.Method, bindingChange(frame.binding, binding))
			if reason == "" && current.manager.config.Clock().Sub(frame.created) > current.manager.config.MaxLag {
				reason = "lag"
			}
			if reason != "" {
				if err := current.replaceWithReset(reason, binding); err != nil {
					return Frame{}, current.fail(err)
				}
			} else {
				frame, err = current.revalidate(checkCtx, frame, binding.scope)
				if err != nil {
					return Frame{}, current.fail(err)
				}
				latest, latestErr := current.manager.binding(checkCtx, current.request)
				if latestErr != nil {
					if frame.binding.scope == nil && current.request.Method == MethodViewWatch && isViewDeleted(latestErr) {
						if err := current.replaceWithReset("view_deleted", frame.binding); err != nil {
							return Frame{}, current.fail(err)
						}
					} else {
						return Frame{}, current.fail(latestErr)
					}
				} else if reason := watchBindingChange(current.request.Method, bindingChange(binding, latest)); reason != "" {
					if err := current.replaceWithReset(reason, latest); err != nil {
						return Frame{}, current.fail(err)
					}
				} else {
					// Projection status is intentionally not part of
					// bindingChange. Refresh the envelope metadata at the
					// delivery boundary while retaining the exact cursor and
					// payload binding that was polled.
					frame.binding = cloneBinding(latest)
					frame.Projection = cloneProjectionStatus(latest.Projection)
				}
			}
		}
	}
	current.mu.Lock()
	if current.replacement != nil {
		frame = *current.replacement
	}
	if frame.scopeTrigger != nil && frame.Reason == "" {
		current.halted = false
		if frame.Kind == FrameDelta && len(frame.Events) == 0 {
			current.emittedCursor = frame.FromCursor
			current.mu.Unlock()
			return Frame{}, errHiddenScopeChange
		}
		if len(frame.Events) != 0 {
			last := frame.Events[len(frame.Events)-1]
			frame.position = coreevents.PositionOf(last)
			if last.Durable != nil {
				frame.Cursor = last.Durable.Cursor
			} else {
				frame.Cursor = last.Control.Cursor
			}
		}
		current.emittedCursor = frame.Cursor
	}
	current.mu.Unlock()
	if frame.scopeBindingReset {
		// A queued binding reset still depends on current scope authority.
		latest, err := current.manager.binding(checkCtx, current.request)
		if err != nil {
			return Frame{}, current.fail(err)
		}
		if latest.Incarnation != frame.position.Incarnation {
			return Frame{}, current.fail(ErrBindingChanged)
		}
		if reason := watchBindingChange(current.request.Method, bindingChange(frame.binding, latest)); reason != "" {
			frame, err = current.bindingReset(reason, frame.position, latest)
			if err != nil {
				return Frame{}, current.fail(err)
			}
		}
	}
	if frame.Kind == FrameReset {
		// Keep the terminal-frame invariant at the delivery boundary too. This
		// protects the authorization boundary if another internal producer ever
		// queues a reset with a durable payload.
		frame.Events = terminalResetEvents(frame.Events)
	}
	if err := ctx.Err(); err != nil {
		return Frame{}, err
	}
	if current.lifetimeEnded() {
		return Frame{}, current.closedError()
	}
	if current.request.Method == MethodPresenceWatch {
		var err error
		frame, err = current.revalidatePresence(checkCtx, frame)
		if err != nil {
			return Frame{}, current.fail(err)
		}
	}
	if err := frame.validate(); err != nil {
		return Frame{}, current.fail(err)
	}
	if validate != nil {
		if err := validate(); err != nil {
			return Frame{}, current.fail(err)
		}
	}
	// Only this handoff updates visibility. Polling and revalidation never do.
	if !current.recordVisible(frame) {
		if err := current.replaceWithReset("overflow", frame.binding); err != nil {
			return Frame{}, current.fail(err)
		}
		current.mu.Lock()
		frame = *current.replacement
		current.mu.Unlock()
	}
	if err := current.checkPresenceWatch(checkCtx, frame.binding.Principal); err != nil {
		return Frame{}, current.fail(err)
	}
	// Validation and visibility bookkeeping can overlap session close too.
	// The original lifetime, not its asynchronous callback, gates the handoff.
	if current.lifetimeEnded() {
		return Frame{}, current.closedError()
	}
	if frame.Kind != FrameReset {
		current.mu.Lock()
		current.delivered = frame.position
		current.mu.Unlock()
	}
	if frame.Terminal() {
		current.fail(ErrResetRequired)
	}
	return frame, nil
}

func (current *watch) fail(err error) error {
	// A lifetime ending during delivery wins over the in-flight operation's
	// context error. Keep the transport closure sentinel consistent with run,
	// while preserving the original error for a still-live watch.
	if current.lifetimeEnded() {
		err = ErrSubscriptionClosed
	}
	current.mu.Lock()
	if current.closeErr == nil {
		current.closeErr = err
	}
	current.mu.Unlock()
	current.cancel()
	return err
}

func (current *watch) closedError() error {
	current.mu.Lock()
	defer current.mu.Unlock()
	if current.closeErr != nil {
		return current.closeErr
	}
	return ErrSubscriptionClosed
}

// The presence cursor contains a fingerprint of visible focus and claim rows.
// A queued snapshot, delta or overflow reset can outlive a node grant without
// changing the watch's policy version. Re-read the current rows at handoff.
func (current *watch) revalidatePresence(ctx context.Context, frame Frame) (Frame, error) {
	check, err := current.manager.config.Presence.PresenceDeliveryRecheck(ctx)
	if err != nil || !check {
		return frame, err
	}
	binding, err := current.manager.binding(ctx, current.request)
	if err != nil {
		return Frame{}, err
	}
	fresh, err := current.presencePoll(ctx, "", binding)
	if err != nil {
		return Frame{}, err
	}
	// Gap cursors are durable log positions. Preserve their mandatory control
	// after validating that the viewer still has a live, readable session.
	for _, event := range frame.Events {
		if event.Control != nil && event.Control.Type == model.EventGap {
			return frame, nil
		}
	}
	if frame.position.Incarnation != binding.Incarnation {
		gap, err := current.presenceGapPoll(ctx, frame.Cursor, frame.binding)
		if err != nil {
			return Frame{}, err
		}
		return current.frame(FrameReset, "", gap.page, gap.position, frame.binding), nil
	}
	if frame.Cursor != fresh.page.Cursor {
		reason := frame.Reason
		if reason == "" {
			reason = "visibility_changed"
		}
		frame = current.frame(FrameReset, "", fresh.page, fresh.position, binding)
		frame.Reason = reason
	}
	return frame, nil
}

func (current *watch) revalidate(ctx context.Context, frame Frame, scope *coreevents.PreparedScope) (Frame, error) {
	checked := make([]model.Event, 0, len(frame.Events))
	var triggerPayload, checkedTrigger *model.DurableEvent
	if frame.scopeTrigger != nil {
		for _, event := range frame.Events {
			if event.Durable != nil && coreevents.PositionOf(event) == coreevents.PositionOf(model.Event{Durable: frame.scopeTrigger}) {
				triggerPayload = event.Durable
				break
			}
		}
	}
	for _, event := range frame.Events {
		if event.Durable == nil {
			if event.Control.Type == model.EventVisibilityLost {
				current.auth.mu.Lock()
				seen := current.auth.visible[event.Control.Resource]
				current.auth.mu.Unlock()
				if !seen {
					continue
				}
				checked = append(checked, event)
				frame.Reason = "visibility_changed"
				break
			}
			checked = append(checked, event)
			continue
		}
		value := *event.Durable
		notice := value.Type == model.EventDependencyConditionUnmet
		if notice {
			allowed, err := current.noticeReadable(ctx, frame.binding.Principal, value)
			if err != nil {
				return Frame{}, err
			}
			if !allowed {
				continue
			}
		}
		// Give callbacks owned maps and principal values, as the Reader does.
		protected, err := copyEvents([]model.Event{event})
		if err != nil {
			return Frame{}, err
		}
		principal := cloneBinding(frame.binding).Principal
		visibility, err := current.auth.Read(ctx, principal, *protected[0].Durable)
		if err != nil {
			return Frame{}, err
		}
		edge := coreevents.IsScopeEdgeEvent(value)
		joint := notice || coreevents.IsStandaloneEdge(value) || edge
		if joint && (visibility.Redacted || !reflect.DeepEqual(visibility.Before, value.Before) || !reflect.DeepEqual(visibility.After, value.After)) {
			continue
		}
		if edge && visibility.Readable {
			visibility.Readable, err = coreevents.ScopeEdgeReadable(ctx, current.auth, frame.binding.Principal, value)
			if err != nil {
				return Frame{}, err
			}
		}
		if visibility.Readable {
			value, err = coreevents.ProjectEvent(value, visibility)
			if err != nil {
				return Frame{}, err
			}
			checked = append(checked, model.Event{Category: model.EventDurable, Durable: &value})
			if event.Durable == triggerPayload {
				checkedTrigger = &value
			}
			continue
		}
		// A joint event can reveal a denied endpoint even through a reset.
		if joint {
			continue
		}
		if visibility.PreviouslyVisible {
			checked = append(checked, model.Event{Category: model.EventControl, Control: &model.ControlEvent{EventPosition: value.EventPosition, Type: model.EventVisibilityLost, Resource: value.Resource, Details: model.VisibilityLostDetails{Reason: "authorization_changed"}}})
		}
		frame.Reason = "visibility_changed"
		break
	}
	var err error
	frame.Events, err = copyEvents(checked)
	if err != nil {
		return Frame{}, err
	}
	if frame.scopeTrigger != nil && frame.Reason == "view_changed" {
		var readable bool
		if triggerPayload == nil {
			readable, err = current.scopeTriggerReadable(ctx, frame, scope)
		} else if checkedTrigger != nil {
			match, matchErr := scope.Match(ctx, *checkedTrigger)
			readable, err = match.Reset, matchErr
		}
		if err != nil {
			return Frame{}, err
		}
		if !readable {
			frame.Reason = ""
		}
	}
	if frame.Terminal() {
		// Do not leave an in-flight poll able to enqueue later payloads.
		current.queueMu.Lock()
		current.mu.Lock()
		current.halted = true
		for len(current.queue) > 0 {
			<-current.queue
		}
		current.mu.Unlock()
		current.queueMu.Unlock()
	}
	return frame, nil
}

func (current *watch) scopeTriggerReadable(ctx context.Context, frame Frame, scope *coreevents.PreparedScope) (bool, error) {
	if scope == nil {
		return false, coreevents.ErrResourceAuthorization
	}
	trigger := *frame.scopeTrigger
	owned, err := copyEvents([]model.Event{{Category: model.EventDurable, Durable: &trigger}})
	if err != nil {
		return false, err
	}
	by := cloneBinding(frame.binding).Principal
	visible, err := current.auth.Read(ctx, by, *owned[0].Durable)
	if err != nil || !visible.Readable {
		return false, err
	}
	if coreevents.IsScopeEdgeEvent(trigger) {
		if visible.Redacted || !reflect.DeepEqual(visible.Before, trigger.Before) || !reflect.DeepEqual(visible.After, trigger.After) {
			return false, nil
		}
		ok, err := coreevents.ScopeEdgeReadable(ctx, current.auth, by, trigger)
		if err != nil || !ok {
			return false, err
		}
	}
	trigger.Before, trigger.After = visible.Before, visible.After
	match, err := scope.Match(ctx, trigger)
	return match.Reset, err
}

// Notices protect the dependent, blocker, pinned ontology and optional
// project. They receive the same complete current checks at delivery as read.
func (current *watch) noticeReadable(ctx context.Context, principal model.PrincipalRef, event model.DurableEvent) (bool, error) {
	if event.Details == nil {
		return false, ErrInvalidRequest
	}
	if err := event.Details.Validate(); err != nil {
		return false, err
	}
	d := event.Details
	resources := []model.AuditResource{{Kind: "bead", Ref: d.Dependent.Ref}, {Kind: "bead", Ref: d.BlockerAfter.Ref}, {Kind: "ontology", Ref: d.Ontology.Ref}}
	if d.Ontology.Project != nil {
		resources = append(resources, model.AuditResource{Kind: "project", Ref: *d.Ontology.Project})
	}
	for _, resource := range resources {
		visibility, err := current.auth.ReadResource(ctx, cloneBinding(Binding{Principal: principal}).Principal, resource)
		if err != nil {
			return false, err
		}
		if !visibility.Readable || visibility.Redacted {
			return false, nil
		}
	}
	return true, nil
}

const maxVisibleResources = 4096

func (current *watch) recordVisible(frame Frame) bool {
	current.auth.mu.Lock()
	defer current.auth.mu.Unlock()
	visible := make(map[string]bool, len(current.auth.visible))
	for key := range current.auth.visible {
		visible[key] = true
	}
	for _, event := range frame.Events {
		if event.Durable != nil {
			visible[event.Durable.Resource] = true
		}
		if event.Control != nil && event.Control.Type == model.EventVisibilityLost {
			delete(visible, event.Control.Resource)
		}
	}
	if len(visible) > maxVisibleResources {
		return false
	}
	current.auth.visible = visible
	return true
}

func terminalResetEvents(events []model.Event) []model.Event {
	controls := make([]model.Event, 0, len(events))
	for _, event := range events {
		if event.Durable != nil {
			continue
		}
		if event.Control != nil && event.Control.Type == model.EventWatchReset {
			continue
		}
		controls = append(controls, event)
	}
	return controls
}

func (current *watch) closeQueue() {
	current.queueMu.Lock()
	defer current.queueMu.Unlock()
	current.mu.Lock()
	if current.closed {
		current.mu.Unlock()
		return
	}
	current.closed = true
	for len(current.queue) > 0 {
		<-current.queue
	}
	close(current.queue)
	current.mu.Unlock()
}

func (m *Manager) detach(current *watch) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if existing := m.watches[current.id]; existing != current {
		return
	}
	delete(m.watches, current.id)
	if sessions := m.session[current.session]; sessions != nil {
		delete(sessions, current.id)
		if len(sessions) == 0 {
			delete(m.session, current.session)
		}
	}
}

// haltedAuthority rechecks a halted watch's authority through the binding
// source, as binding asks it on every step of a polling watch, without
// reading the event log. A manager without a binding source, and a view
// watch (whose binding comes from the view resolver), have nothing to
// recheck.
func (m *Manager) haltedAuthority(ctx context.Context, request Request) error {
	if m.config.Bindings == nil || request.Method == MethodViewWatch || request.ViewID != "" {
		return nil
	}
	if request.Filter.Scope != nil {
		scope, err := model.EffectiveScope(ctx, request.Filter.Scope)
		if err != nil {
			return err
		}
		ctx = model.WithScope(ctx, *scope)
	}
	_, err := m.config.Bindings.Current(ctx, request)
	return err
}

func (m *Manager) binding(ctx context.Context, request Request) (Binding, error) {
	if request.Filter.Scope != nil {
		scope, err := model.EffectiveScope(ctx, request.Filter.Scope)
		if err != nil {
			return Binding{}, err
		}
		ctx = model.WithScope(ctx, *scope)
	}
	var binding Binding
	var err error
	if request.Method == MethodViewWatch || request.ViewID != "" {
		if request.Method != MethodViewWatch || request.ViewID == "" || m.config.Views == nil {
			return Binding{}, ErrViewCheckpointRequired
		}
		var view ViewBinding
		var resolveErr error
		if request.Filter.Scope != nil {
			resolver, ok := m.config.Views.(coreevents.ScopedViewResolver)
			if !ok {
				return Binding{}, ErrViewCheckpointRequired
			}
			view, resolveErr = resolver.WatchBindingForScope(ctx, request.Principal, request.ViewID, request.Filter.Scope)
		} else {
			view, resolveErr = m.config.Views.WatchBinding(ctx, request.Principal, request.ViewID)
		}
		if resolveErr != nil {
			return Binding{}, resolveErr
		}
		binding = Binding{Principal: request.Principal, Filter: cloneFilter(view.Filter), Ontology: view.Ontology, PolicyVersion: view.PolicyVersion, Incarnation: view.Incarnation, Projection: cloneProjectionStatus(view.Projection)}
	} else if m.config.Bindings != nil {
		binding, err = m.config.Bindings.Current(ctx, request)
		if err != nil {
			return Binding{}, err
		}
	} else {
		binding = Binding{Principal: request.Principal, Filter: cloneFilter(request.Filter), Ontology: request.Ontology, PolicyVersion: request.PolicyVersion}
	}
	if binding.Principal.Kind == "" || binding.Principal.ID == "" {
		binding.Principal = request.Principal
	}
	if request.Method == MethodBeadWatch {
		binding.Filter = coreevents.Filter{Resources: []string{request.Resource}, Scope: request.Filter.Scope}
	} else if request.Method == MethodPresenceWatch {
		binding.Filter = coreevents.Filter{}
		if request.Scope == (model.ScopeSelector{}) {
			binding.Filter.Resources = []string{"presence/" + request.Project}
		}
	}
	if !samePrincipal(binding.Principal, request.Principal) {
		return Binding{}, ErrBindingChanged
	}
	if request.Method != MethodViewWatch && request.Method != MethodBeadWatch && request.Method != MethodPresenceWatch && !sameFilter(binding.Filter, request.Filter) {
		return Binding{}, ErrBindingChanged
	}
	if binding.Ontology.IsZero() {
		binding.Ontology = request.Ontology
	}
	if binding.PolicyVersion == "" {
		binding.PolicyVersion = request.PolicyVersion
	}
	if binding.Ontology.Validate() != nil {
		return Binding{}, ErrInvalidRequest
	}
	head, headErr := m.config.Events.Reader.Log.Head(ctx)
	if headErr != nil {
		return Binding{}, headErr
	}
	binding.Incarnation = head.Incarnation
	if binding.Incarnation == "" {
		return Binding{}, ErrInvalidRequest
	}
	binding.Filter = normalizeFilter(binding.Filter)
	if binding.Filter.Scope != nil {
		ctx = model.WithScope(ctx, *binding.Filter.Scope)
		binding.scope, err = m.config.Events.Reader.PrepareScope(ctx, binding.Principal, *binding.Filter.Scope, head)
		if err != nil {
			return Binding{}, err
		}
	}
	return cloneBinding(binding), nil
}

func samePrincipal(a, b model.PrincipalRef) bool {
	return reflect.DeepEqual(a, b)
}

func sameFilter(a, b coreevents.Filter) bool {
	return reflect.DeepEqual(normalizeFilter(a), normalizeFilter(b))
}

func cloneFilter(filter coreevents.Filter) coreevents.Filter {
	filter.Types = append([]string(nil), filter.Types...)
	filter.Resources = append([]string(nil), filter.Resources...)
	filter.BeadTypes = append([]string(nil), filter.BeadTypes...)
	if filter.Scope != nil {
		scope := *filter.Scope
		filter.Scope = &scope
	}
	return filter
}

func normalizeFilter(filter coreevents.Filter) coreevents.Filter {
	filter = cloneFilter(filter)
	sort.Strings(filter.Types)
	sort.Strings(filter.Resources)
	sort.Strings(filter.BeadTypes)
	filter.Types = compactStrings(filter.Types)
	filter.Resources = compactStrings(filter.Resources)
	filter.BeadTypes = compactStrings(filter.BeadTypes)
	return filter
}

func compactStrings(values []string) []string {
	if len(values) < 2 {
		return values
	}
	out := values[:1]
	for _, value := range values[1:] {
		if value != out[len(out)-1] {
			out = append(out, value)
		}
	}
	return out
}

func pageBoundaryReason(page serverevents.Page) string {
	for _, event := range page.Events {
		if event.Control != nil && event.Control.Type == model.EventGap {
			// event.gap has its own closed reason enum (failover,
			// history_floor, checkpoint). It is the safe terminal boundary;
			// never copy that value into watch.reset.
			return ""
		}
		if event.Control != nil && event.Control.Type == model.EventWatchReset {
			if details, ok := event.Control.Details.(model.WatchResetDetails); ok {
				return details.Reason
			}
		}
	}
	for _, event := range page.Events {
		if event.Durable == nil {
			continue
		}
		switch event.Durable.Type {
		case model.EventOntologyApplied:
			return "ontology_changed"
		case model.EventPluginApplied:
			return "policy_changed"
		case model.EventViewSaved:
			return "view_changed"
		case model.EventViewDeleted:
			return "view_deleted"
		}
	}
	return "policy_changed"
}
