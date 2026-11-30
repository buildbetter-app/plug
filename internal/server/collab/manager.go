package collab

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"reflect"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/model"
)

type entry struct {
	session     Session
	caller      Caller
	owner       string
	project     string
	scope       *model.ScopeSelector
	group       string
	displayName string
	focus       string
	working     []string
	expires     time.Time
	ctx         context.Context
	cancel      context.CancelFunc
	sequence    uint64
}

func (e *entry) belongsTo(project string, scope *model.ScopeSelector) bool {
	if scope == nil {
		return e.scope == nil && e.project == project
	}
	return e.scope != nil && *scope == *e.scope
}

type Manager struct {
	mu       sync.Mutex
	config   Config
	ctx      context.Context
	cancel   context.CancelFunc
	done     chan struct{}
	sessions map[string]*entry
	sequence uint64
	closed   bool
}

func nilValue(v any) bool {
	if v == nil {
		return true
	}
	r := reflect.ValueOf(v)
	switch r.Kind() {
	case reflect.Pointer, reflect.Interface, reflect.Func, reflect.Map, reflect.Slice, reflect.Chan:
		return r.IsNil()
	}
	return false
}

func New(lifetime context.Context, config Config) (*Manager, error) {
	if lifetime == nil || nilValue(config.Service) || nilValue(config.Lease) || config.Lease.Lost() == nil || config.AuthorizationInstalled == nil || (config.Policy != nil && nilValue(config.Policy)) {
		return nil, fmt.Errorf("collab requires a real service, active lease, lifetime and authorization installation boundary")
	}
	if config.Clock == nil {
		config.Clock = time.Now
	}
	if config.IdleTTL == 0 {
		config.IdleTTL = SessionTTL
	}
	if config.IdleTTL < time.Millisecond || config.IdleTTL > SessionTTL {
		return nil, fmt.Errorf("collab idle TTL must be between one millisecond and five minutes")
	}
	limits := []*int{&config.Limits.Sessions, &config.Limits.PerPrincipal, &config.Limits.PerSponsor}
	for i, maximum := range []int{MaxSessions, MaxSessionsPerPrincipal, MaxSessionsPerSponsor} {
		if *limits[i] == 0 {
			*limits[i] = maximum
		}
		if *limits[i] < 1 || *limits[i] > maximum {
			return nil, fmt.Errorf("collab session limit outside bounded ceiling")
		}
	}
	ctx, cancel := context.WithCancel(lifetime)
	m := &Manager{config: config, ctx: ctx, cancel: cancel, done: make(chan struct{}), sessions: map[string]*entry{}}
	go m.reap()
	return m, nil
}

func (m *Manager) reap() {
	defer close(m.done)
	ticker := time.NewTicker(min(time.Second, m.config.IdleTTL))
	defer ticker.Stop()
	for {
		select {
		case <-m.ctx.Done():
		case <-m.config.Lease.Lost():
		case <-ticker.C:
			m.mu.Lock()
			m.pruneLocked()
			m.mu.Unlock()
			continue
		}
		m.mu.Lock()
		m.shutdownLocked()
		m.mu.Unlock()
		return
	}
}

func (m *Manager) shutdownLocked() {
	m.closed = true
	m.cancel()
	for id, e := range m.sessions {
		e.cancel()
		delete(m.sessions, id)
	}
}

func (m *Manager) pruneLocked() {
	now := m.config.Clock()
	for id, e := range m.sessions {
		if !now.Before(e.expires) {
			e.cancel()
			delete(m.sessions, id)
		}
	}
}

func (m *Manager) checkLocked(ctx context.Context) error {
	select {
	case <-m.config.Lease.Lost():
		m.shutdownLocked()
	default:
	}
	if m.ctx.Err() != nil || m.closed {
		m.shutdownLocked()
		return failure("busy", "collaboration server lifetime ended")
	}
	m.pruneLocked()
	if ctx.Err() != nil {
		return failure("busy", "request was canceled")
	}
	return nil
}

func (m *Manager) prepare(ctx context.Context, caller Caller, project string) (context.Context, context.CancelFunc, Caller, error) {
	by, err := clonePrincipal(caller.Principal)
	if err != nil {
		return nil, nil, Caller{}, err
	}
	caller.Principal = by
	scope := model.ScopeFromContext(ctx)
	if len(caller.Agent) > MaxResourceBytes || len(project) > MaxResourceBytes ||
		scope != nil && len(scope.Type)+len(scope.ID)+1 > MaxResourceBytes {
		return nil, nil, Caller{}, failure("invalid_params", "presence scope exceeds its bound")
	}
	ctx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(m.ctx, cancel)
	cleanup := func() { stop(); cancel() }
	m.mu.Lock()
	err = m.checkLocked(ctx)
	m.mu.Unlock()
	// With typed scopes, session close and refresh may need to read the
	// stored scope before checking its installed capability.
	if err == nil && (scope != nil || m.config.CheckScope == nil) {
		err = m.capability(ctx, caller.Principal)
	}
	if err != nil {
		cleanup()
		return nil, nil, Caller{}, err
	}
	return ctx, cleanup, caller, nil
}

func (m *Manager) admit(ctx context.Context, by model.PrincipalRef, project string) error {
	if err := m.admitPolicy(ctx, by, project); err != nil {
		return err
	}
	if scope := model.ScopeFromContext(ctx); scope != nil {
		_, _, err := m.checkScope(ctx, by, *scope, nil)
		return err
	}
	return nil
}

func (m *Manager) admitPolicy(ctx context.Context, by model.PrincipalRef, project string) error {
	installed := m.config.AuthorizationInstalled()
	if err := m.checkCapability(ctx, by, installed); err != nil {
		return err
	}
	if installed && m.config.Policy != nil {
		by, _ = clonePrincipal(by)
		if scope := model.ScopeFromContext(ctx); scope != nil {
			// The policy can read the complete selector from the context.
			// Supply the immutable ID to its string-based admission port.
			project = scope.ID
		}
		allowed, err := m.config.Policy.AdmitPresence(ctx, by, project)
		if ctx.Err() != nil {
			return failure("busy", "request was canceled")
		}
		if err != nil {
			return failure("authz_unavailable", "current presence authorization failed")
		}
		if !allowed {
			return failure("forbidden", "presence access is denied")
		}
	}
	if project != "" && model.ScopeFromContext(ctx) == nil {
		marked, err := m.PresenceDeliveryRecheck(ctx)
		if err != nil {
			return err
		}
		if marked {
			_, err = m.config.Service.CheckPresenceProject(ctx, by, project, model.Ref{})
			return err
		}
	}
	return nil
}

func (m *Manager) Open(ctx context.Context, caller Caller, project string, onBehalfOf *string) (Session, error) {
	return m.open(ctx, caller, project, onBehalfOf, "")
}

func (m *Manager) open(ctx context.Context, caller Caller, project string, onBehalfOf *string, displayName string) (Session, error) {
	ctx, cancel, caller, err := m.prepare(ctx, caller, project)
	if err != nil {
		return Session{}, err
	}
	defer cancel()
	if err := m.admit(ctx, caller.Principal, project); err != nil {
		return Session{}, err
	}
	name, group, err := delegation(caller.Principal, onBehalfOf)
	if err != nil {
		return Session{}, err
	}
	var random [32]byte
	if _, err := rand.Read(random[:]); err != nil {
		return Session{}, failure("internal_error", "session ID generation failed")
	}
	id := hex.EncodeToString(random[:])
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.checkLocked(ctx); err != nil {
		return Session{}, err
	}
	if err := m.capability(ctx, caller.Principal); err != nil {
		return Session{}, err
	}
	principal, sponsor := 0, 0
	for _, e := range m.sessions {
		if e.caller.Principal.Kind == caller.Principal.Kind && e.caller.Principal.ID == caller.Principal.ID {
			principal++
		}
		if sponsorIdentity(e.caller) == sponsorIdentity(caller) {
			sponsor++
		}
	}
	if len(m.sessions) >= m.config.Limits.Sessions || principal >= m.config.Limits.PerPrincipal || sponsor >= m.config.Limits.PerSponsor {
		return Session{}, failure("too_many_sessions", "live collaboration session quota reached")
	}
	if _, exists := m.sessions[id]; exists {
		return Session{}, failure("internal_error", "session ID collision")
	}
	now := m.config.Clock().UTC()
	s := Session{SessionID: id, Principal: displayPrincipal(caller.Principal), OpenedAt: now, OnBehalfOf: name}
	sessionCtx, sessionCancel := context.WithCancel(m.ctx)
	m.sequence++
	m.sessions[id] = &entry{session: s, caller: caller, owner: ownership(caller), project: project, scope: model.ScopeFromContext(ctx), group: group, displayName: displayName, expires: now.Add(m.config.IdleTTL), ctx: sessionCtx, cancel: sessionCancel, sequence: m.sequence}
	return s, nil
}

func sponsorIdentity(c Caller) string {
	p := c.Principal
	if p.Sponsor != nil {
		p = *p.Sponsor
	}
	return principalKey(model.PrincipalRef{Kind: p.Kind, ID: p.ID})
}

func (m *Manager) ownedLocked(caller Caller, id string) (*entry, error) {
	e := m.sessions[id]
	if e == nil || e.owner != ownership(caller) {
		return nil, failure("not_found", "live session was not found")
	}
	return e, nil
}

func (m *Manager) CloseSession(ctx context.Context, caller Caller, id string) error {
	ctx, cancel, caller, err := m.prepare(ctx, caller, "")
	if err != nil {
		return err
	}
	defer cancel()
	m.mu.Lock()
	if err := m.checkLocked(ctx); err != nil {
		m.mu.Unlock()
		return err
	}
	e, err := m.ownedLocked(caller, id)
	m.mu.Unlock()
	if err != nil {
		return err
	}
	if err := m.admit(sessionScopeContext(ctx, e.scope), caller.Principal, e.project); err != nil {
		if isAbsent(err) {
			return failure("not_found", "live session was not found")
		}
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.checkLocked(ctx); err != nil {
		return err
	}
	current, err := m.ownedLocked(caller, id)
	if err != nil {
		return err
	}
	// Set replaces an entry while preserving the session's lifetime. Retry
	// admission against its current project before closing an updated entry.
	if current != e {
		return failure("busy", "session changed during close admission")
	}
	e.cancel()
	delete(m.sessions, id)
	return nil
}

// SessionContext is for a future watch owner. It proves ownership, renews
// nothing, and cancels on close, expiry, manager shutdown or active lease loss.
func (m *Manager) SessionContext(ctx context.Context, caller Caller, id string) (context.Context, error) {
	return m.sessionContext(ctx, caller, id, nil)
}

// CheckPresenceWatch revalidates the watch's exact scope against its live
// session, including current scope authorization, without collecting rows.
func (m *Manager) CheckPresenceWatch(ctx context.Context, principal model.PrincipalRef, agent, id string) error {
	scope := model.ScopeFromContext(ctx)
	if scope == nil {
		return failure(model.CodeScopeSelectorRequired, "supply a scope for presence")
	}
	_, err := m.sessionContext(ctx, Caller{Principal: principal, Agent: agent}, id, scope)
	return err
}

func (m *Manager) sessionContext(ctx context.Context, caller Caller, id string, scope *model.ScopeSelector) (context.Context, error) {
	ctx, cancel, caller, err := m.prepare(ctx, caller, "")
	if err != nil {
		return nil, err
	}
	defer cancel()
	m.mu.Lock()
	if err := m.checkLocked(ctx); err != nil {
		m.mu.Unlock()
		return nil, err
	}
	e, err := m.ownedLocked(caller, id)
	m.mu.Unlock()
	if err != nil {
		return nil, err
	}
	if scope != nil && !e.belongsTo("", scope) {
		return nil, failure("not_found", "live session was not found")
	}
	if err := m.admit(sessionScopeContext(ctx, e.scope), caller.Principal, e.project); err != nil {
		if isAbsent(err) {
			return nil, failure("not_found", "live session was not found")
		}
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.checkLocked(ctx); err != nil {
		return nil, err
	}
	current, err := m.ownedLocked(caller, id)
	if err != nil {
		return nil, err
	}
	if current != e {
		return nil, failure("busy", "session changed during context admission")
	}
	return e.ctx, nil
}

func (m *Manager) Set(ctx context.Context, caller Caller, req SetRequest) (Presence, error) {
	admitted := model.ScopeFromContext(ctx)
	if req.Scope != nil {
		if admitted != nil && *req.Scope != *admitted {
			return Presence{}, failure("invalid_params", "scope selector differs from the admitted scope")
		}
		if err := req.Scope.Validate(); err != nil {
			return Presence{}, failure("invalid_params", err.Error())
		}
		ctx = model.WithScope(ctx, *req.Scope)
		admitted = model.ScopeFromContext(ctx)
	}
	req.Scope = admitted
	ctx, cancel, caller, err := m.prepare(ctx, caller, req.Project)
	if err != nil {
		return Presence{}, err
	}
	defer cancel()
	m.mu.Lock()
	if err = m.checkLocked(ctx); err == nil {
		var current *entry
		current, err = m.ownedLocked(caller, req.SessionID)
		if err == nil {
			copy := *current
			m.mu.Unlock()
			return m.set(ctx, caller, req, copy)
		}
	}
	m.mu.Unlock()
	return Presence{}, err
}

func (m *Manager) set(ctx context.Context, caller Caller, req SetRequest, before entry) (Presence, error) {
	// Owning an ID does not permit moving a session out of a project whose
	// current access has been revoked. Unreadable sessions share not_found.
	if err := m.admit(sessionScopeContext(ctx, before.scope), caller.Principal, before.project); err != nil {
		if isAbsent(err) {
			return Presence{}, failure("not_found", "live session was not found")
		}
		return Presence{}, err
	}
	if len(req.WorkingOn) > MaxWorkingOn {
		return Presence{}, failure("invalid_params", "workingOn exceeds 64 resources")
	}
	name, group := before.session.OnBehalfOf, before.group
	if req.OnBehalfOf != nil {
		var err error
		name, group, err = delegation(caller.Principal, req.OnBehalfOf)
		if err != nil {
			return Presence{}, err
		}
	}
	scope := req.Scope
	if scope == nil {
		scope = before.scope
	}
	ctx = sessionScopeContext(ctx, scope)
	project := before.project
	if req.Project != "" {
		project = req.Project
	}
	focus := before.focus
	if req.Focus != nil {
		focus = *req.Focus
	}
	working := before.working
	if req.WorkingOn != nil {
		working = slices.Clone(req.WorkingOn)
	}
	working = slices.Clone(working)
	sort.Strings(working)
	working = slices.Compact(working)
	var visibleMembers map[string]bool
	var checkSnapshot func(context.Context) error
	if scope != nil {
		if err := m.admitPolicy(ctx, caller.Principal, project); err != nil {
			if isAbsent(err) {
				return Presence{}, failure("not_found", "live session was not found")
			}
			return Presence{}, err
		}
		refs, err := presenceRefs(nil, focus, working)
		if err != nil {
			return Presence{}, err
		}
		visibleMembers, checkSnapshot, err = m.checkScope(ctx, caller.Principal, *scope, refs)
		if err != nil {
			return Presence{}, err
		}
	}
	if focus != "" {
		v, visible, err := m.read(ctx, caller, project, focus, visibleMembers)
		if err != nil {
			return Presence{}, err
		}
		if !visible || (scope == nil && project != "" && v.Bead.Project != project) {
			return Presence{}, failure("not_found", "focus resource was not found")
		}
		if scope == nil {
			project = v.Bead.Project
		}
	}
	for _, resource := range working {
		v, visible, err := m.read(ctx, caller, project, resource, visibleMembers)
		if err != nil {
			return Presence{}, err
		}
		if !visible || (scope == nil && project != "" && v.Bead.Project != project) || !holdsClaim(caller, v, m.config.Clock()) {
			return Presence{}, failure("forbidden", "workingOn requires a current caller-owned claim in the presence project")
		}
		if scope == nil {
			project = v.Bead.Project
		}
	}
	var admissionErr error
	if scope == nil {
		admissionErr = m.admit(ctx, caller.Principal, project)
	} else {
		admissionErr = m.admitPolicy(ctx, caller.Principal, project)
		if admissionErr == nil {
			admissionErr = m.checkScopedPublication(ctx, caller, visibleMembers, checkSnapshot)
		}
	}
	if admissionErr != nil {
		if isAbsent(admissionErr) {
			return Presence{}, failure("not_found", "live session was not found")
		}
		return Presence{}, admissionErr
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.checkLocked(ctx); err != nil {
		return Presence{}, err
	}
	if err := m.capability(ctx, caller.Principal); err != nil {
		return Presence{}, err
	}
	current, err := m.ownedLocked(caller, req.SessionID)
	if err != nil {
		return Presence{}, err
	}
	// Another completed update wins; do not overwrite values whose validation
	// this operation did not observe. The caller can retry the full update.
	if current.sequence != before.sequence {
		return Presence{}, failure("busy", "session changed during presence validation")
	}
	updated := before
	updated.project, updated.scope, updated.focus, updated.working, updated.group = project, scope, focus, working, group
	updated.session.OnBehalfOf = name
	updated.expires = m.config.Clock().Add(m.config.IdleTTL)
	m.sequence++
	updated.sequence = m.sequence
	m.sessions[req.SessionID] = &updated
	return Presence{SessionID: req.SessionID, Principal: displayPrincipal(caller.Principal), Focus: focus, WorkingOn: slices.Clone(working), OnBehalfOf: name, DisplayName: before.displayName}, nil
}

// Close ends this manager's lifetime. A new manager starts empty even when it
// uses the same store; no session or presence state reaches storage or dumps.
func (m *Manager) Close() error {
	m.mu.Lock()
	m.shutdownLocked()
	m.mu.Unlock()
	<-m.done
	return nil
}

// Session checks always use the scope stored with that entry, even when a
// caller supplies a different scope for a presence update.
func sessionScopeContext(ctx context.Context, scope *model.ScopeSelector) context.Context {
	if scope == nil {
		return model.WithoutScope(ctx)
	}
	return model.WithScope(ctx, *scope)
}
