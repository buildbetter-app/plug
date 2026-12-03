package owner

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/buildbetter-app/plugs/internal/api/wire"
	"github.com/buildbetter-app/plugs/internal/core/authz"
	coreevents "github.com/buildbetter-app/plugs/internal/core/events"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/publication"
	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/internal/server/authn"
	"github.com/buildbetter-app/plugs/internal/server/authzrpc"
	serverevents "github.com/buildbetter-app/plugs/internal/server/events"
	"github.com/buildbetter-app/plugs/internal/server/rpc"
	"github.com/buildbetter-app/plugs/internal/server/watch"
	"github.com/buildbetter-app/plugs/internal/server/watchhttp"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// Watch route and trace names.
const (
	// WatchPath is the owner's NDJSON watch stream route. A client opens a
	// watch with event.subscribe or bead.watch on /rpc/v1 and streams it with
	// POST WatchPath {"subscriptionId":...} using the same bearer credential.
	WatchPath = watchhttp.DefaultPath
	// EventWatchAttach and EventWatchEnd are owner trace kinds for one watch
	// stream request; EventWatchEnd carries the publication.Reason of a
	// refusal or authority loss, or "" for a clean end.
	EventWatchAttach = "watch_attach"
	EventWatchEnd    = "watch_end"
	// EventListMethod is the read-only pull pager bound on the watch's event
	// service and read authority.
	EventListMethod = "event.list"

	// watchSessionPrefix namespaces the credential-bound watch session.
	watchSessionPrefix = "owner-watch:"
	// watchCursorDomain separates the watch cursor key from the RPC cursor key.
	watchCursorDomain = "plug.v1.owner.watch-cursor"
	// minWatchCursorKey is serverevents.NewCursorCodec's minimum key length.
	minWatchCursorKey = 32
	// maxEventListLimit is event.list's catalog limit.
	maxEventListLimit = 1000
)

// WatchConfig bounds the owner's watch transport. Zero values select the
// watch package defaults (queue 64, max lag 1 s, coalesce 250 ms, page 1000).
type WatchConfig struct {
	// CursorKey signs watch and event.list cursors and must hold at least 32
	// bytes. Nil selects fresh random bytes, so cursors do not survive a
	// restart; HostWatchConfig derives a stable key from the host cursor key.
	CursorKey []byte
	// ReadPolicyGeneration samples off-ledger read authority for the
	// delivery generation fence. Nil uses the composition domain's
	// generation; a watch with neither refuses construction.
	ReadPolicyGeneration coreevents.ReadPolicyGeneration
	QueueSize            int
	MaxLag               time.Duration
	Coalesce             time.Duration
	PageLimit            int
	// SessionTTL bounds the watch session of every credential: the session,
	// and every watch opened under it, ends after SessionTTL without an
	// admission of the credential. Zero selects DefaultSessionTTL; it may
	// shorten, never widen, that ceiling. A credential's reported expiry
	// ends its session earlier when it comes first.
	SessionTTL time.Duration
}

// Watch is the owner's watch transport, an authzrpc.HostExtension. BindHost
// builds a watch manager over the composition's store whose event reader
// enforces the composition's own bead.get read authority, and registers
// event.subscribe, event.unsubscribe, bead.watch, view.watch (refused: no
// view resolver is installed) and event.list on the composition registry.
// The owner mounts its stream route on the public handler, where every NDJSON
// frame is staged, admitted and written through the publication fence.
//
// A watch session is bound to the authenticated bearer credential: its
// identity is derived from the credential's stop key and its lifetime is the
// credential's (session.go). It ends at the earlier of the credential's
// reported expiry and SessionTTL without an admission, at the first
// definitive refusal of an admission of the credential (a re-admission, the
// transport's authentication admission or a stream attach), when a stop of
// the credential's key installs its deny, or when the transport closes, and
// every watch opened under it then closes, attached or not. Every open, poll
// and queued-frame delivery, and every coalescing window of a halted watch,
// rechecks that the owner serves and that the credential's key is not
// stopped, so a stopped credential's watches close within one coalescing
// window, and the fence refuses any frame of a stopped key at admission.
// Every frame re-admits the stream's bearer before it is staged and is bound
// to the credential's reported expiry.
//
// The watch path only reads: Store.Meta (a plain SELECT on SQLite) and
// Store.Read and Store.Health (read-only transactions), for the event scan
// and every authorization decision. It performs no database write, takes no
// SQLite publication lock or BEGIN IMMEDIATE and makes no floor call.
type Watch struct {
	config WatchConfig

	// lifetime is the trusted session lifetime of every open; Close ends it.
	lifetime context.Context
	stop     context.CancelFunc

	// owner is set once, by the owner that mounts the stream route.
	owner atomic.Pointer[Owner]

	mu        sync.Mutex
	bound     bool
	closed    bool
	store     driver.Store
	hostFence *publication.Fence
	events    *serverevents.Service
	manager   *watch.Manager
	adapter   *watchhttp.Adapter
	admission *authn.Authenticator

	// sessions are the live credential sessions by credential key.
	sessionMu sync.Mutex
	sessions  map[publication.Key]*credentialSession
}

var _ authzrpc.HostExtension = (*Watch)(nil)

// NewWatch returns an unbound watch transport. Append it to the owner's
// Config.Host.Extensions; the owner mounts the first *Watch among its host
// extensions (withOwnerWatch supplies a default one).
func NewWatch(config WatchConfig) (*Watch, error) {
	if config.CursorKey != nil && len(config.CursorKey) < minWatchCursorKey {
		return nil, errors.New("owner: a watch cursor key needs at least 32 bytes")
	}
	if config.SessionTTL < 0 || config.SessionTTL > DefaultSessionTTL {
		return nil, errors.New("owner: a watch session TTL must be between zero and five minutes")
	}
	return newWatch(config), nil
}

// newWatch assumes a valid configuration.
func newWatch(config WatchConfig) *Watch {
	if config.CursorKey == nil {
		config.CursorKey = make([]byte, minWatchCursorKey)
		_, _ = rand.Read(config.CursorKey) // crypto/rand.Read never fails
	} else {
		config.CursorKey = append([]byte(nil), config.CursorKey...)
	}
	if config.SessionTTL == 0 {
		config.SessionTTL = DefaultSessionTTL
	}
	lifetime, stop := context.WithCancel(context.Background())
	return &Watch{config: config, lifetime: lifetime, stop: stop, sessions: map[publication.Key]*credentialSession{}}
}

// HostWatchConfig completes config for a watch on host. An unset cursor key
// is derived from host.CursorKey with a domain-separated HMAC (or left for
// NewWatch to draw at random). An unset generation is host's
// ReadPolicyGeneration or, when host has owner-held facts (StaticFacts,
// *StaticFacts or *MutableFacts) and no custom caller source, the static
// generation: those facts change only through an ACL revision on the same
// ledger, which the delivery fence's head comparison already detects. This
// mirrors authzrpc.New's fallback without its marked-ledger condition,
// because the watch's delivery fence needs a generation on every ledger.
func HostWatchConfig(host authzrpc.Config, config WatchConfig) WatchConfig {
	if config.CursorKey == nil && len(host.CursorKey) != 0 {
		mac := hmac.New(sha256.New, host.CursorKey)
		_, _ = mac.Write([]byte(watchCursorDomain))
		config.CursorKey = mac.Sum(nil)
	}
	if config.ReadPolicyGeneration == nil {
		config.ReadPolicyGeneration = hostReadPolicyGeneration(host)
	}
	return config
}

func hostReadPolicyGeneration(host authzrpc.Config) coreevents.ReadPolicyGeneration {
	if host.ReadPolicyGeneration != nil {
		return host.ReadPolicyGeneration
	}
	if host.Caller != nil {
		return nil
	}
	switch host.Facts.(type) {
	case authzrpc.StaticFacts, *authzrpc.StaticFacts, *authzrpc.MutableFacts:
		return coreevents.StaticReadPolicyGeneration
	}
	return nil
}

// withOwnerWatch returns host.Extensions with a default watch transport
// appended unless one is present. owner.New is meant to call it before it
// captures its configuration (config.Host.Extensions = withOwnerWatch(
// config.Host), ahead of building the Owner), so every owner mounts a watch.
func withOwnerWatch(host authzrpc.Config) []authzrpc.HostExtension {
	for _, extension := range host.Extensions {
		if _, ok := extension.(*Watch); ok {
			return host.Extensions
		}
	}
	// HostWatchConfig yields a nil or 32-byte key, which newWatch accepts.
	return append(append([]authzrpc.HostExtension(nil), host.Extensions...), newWatch(HostWatchConfig(host, WatchConfig{})))
}

// BindHost implements authzrpc.HostExtension.
func (w *Watch) BindHost(_ context.Context, binding *authzrpc.HostBinding) error {
	if w == nil || binding == nil || binding.Registry == nil || nilValue(binding.Store) || nilValue(binding.Lease) ||
		binding.Checker == nil || binding.Domain == nil {
		return errors.New("owner: the watch transport needs the host store, lease, checker, domain and registry")
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.bound || w.closed {
		return errors.New("owner: the watch transport is already bound or closed")
	}
	generation := w.config.ReadPolicyGeneration
	if generation == nil {
		generation = binding.Domain.ReadPolicyGenerationSource()
	}
	if generation == nil {
		return errors.New("owner: the watch transport needs a read policy generation")
	}
	codec, err := serverevents.NewCursorCodec(w.config.CursorKey)
	if err != nil {
		return err
	}
	policy := &readPolicy{store: binding.Store, lease: binding.Lease, checker: binding.Checker}
	events := &serverevents.Service{Cursors: codec, Reader: &coreevents.Reader{
		Log:          serverevents.Log{Store: binding.Store},
		Materializer: serverevents.HistoryMaterializer{Store: binding.Store, ValidateBead: binding.Domain.ValidateHistoricalBead},
		// The bare NodeAuthorization value is required: the manager's
		// delivery generation fence recognizes only this type.
		Authorization: serverevents.NodeAuthorization{
			Policy: policy, ReadNode: policy.readNode, Store: binding.Store,
			Restricted: binding.Domain.ReadPolicyInstalled, ReadPolicyGeneration: generation,
		},
	}}
	manager, err := watch.New(w.lifetime, watch.Config{
		Events: events, Bindings: watchAuthority{w}, Clock: binding.Now,
		QueueSize: w.config.QueueSize, MaxLag: w.config.MaxLag, Coalesce: w.config.Coalesce, PageLimit: w.config.PageLimit,
	})
	if err != nil {
		return err
	}
	adapter, err := watchhttp.New(manager, watchhttp.Config{Ontology: model.Natural64(1), Path: WatchPath})
	if err == nil {
		err = adapter.Register(binding.Registry)
	}
	if err == nil {
		err = binding.Registry.Register(EventListMethod, w.list)
	}
	if err != nil {
		_ = manager.Close()
		return err
	}
	w.bound, w.store, w.hostFence = true, binding.Store, binding.Fence
	w.events, w.manager, w.adapter = events, manager, adapter
	return nil
}

// Close ends the transport lifetime: every credential session and open watch
// closes and every stream ends. Opens and attaches are refused afterwards.
func (w *Watch) Close() error {
	if w == nil {
		return nil
	}
	w.mu.Lock()
	w.closed = true
	manager := w.manager
	w.mu.Unlock()
	w.closeSessions()
	w.stop()
	if manager != nil {
		return manager.Close()
	}
	return nil
}

// WatchCount reports the open watches of one credential's session.
func (w *Watch) WatchCount(key publication.Key) int {
	w.mu.Lock()
	manager := w.manager
	w.mu.Unlock()
	if manager == nil {
		return 0
	}
	return manager.WatchCount(watchSession(key))
}

// mount binds the owner whose fence releases the stream frames and whose
// composition the transport was bound to, and builds the stream route's
// authenticator over the same provider chain as the composition: the
// configured provider wrapped by the owner's stop check, exactly as owner.New
// passes it to authzrpc.New.
func (w *Watch) mount(o *Owner) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	switch {
	case !w.bound || w.closed:
		return errors.New("owner: the watch transport is not bound")
	case !sameStore(w.store, o.store):
		return errors.New("owner: the watch transport is bound to another composition")
	case w.hostFence != nil && w.hostFence != o.fence:
		return errors.New("owner: the watch transport was bound with another fence")
	}
	if current := w.owner.Load(); current != nil {
		if current != o {
			return errors.New("owner: the watch transport is mounted by another owner")
		}
		return nil
	}
	provider, err := NewStopProvider(o.cfg.Host.Provider, o.fence, o.tracer)
	if err != nil {
		return err
	}
	admission, err := authn.New(authn.Config{Provider: provider, AuthorizationInstalled: func() bool { return true }})
	if err != nil {
		return err
	}
	w.admission = admission
	w.owner.Store(o)
	return nil
}

func sameStore(a, b driver.Store) bool {
	if nilValue(a) || nilValue(b) || !reflect.ValueOf(a).Comparable() || !reflect.ValueOf(b).Comparable() {
		return false
	}
	return a == b
}

func watchSession(key publication.Key) string { return watchSessionPrefix + string(key) }

func sessionKey(session string) (publication.Key, bool) {
	key, ok := strings.CutPrefix(session, watchSessionPrefix)
	return publication.Key(key), ok && key != ""
}

// authority is the current stream authority of a watch session: the owner
// serves and the session's credential key is not stopped.
func (w *Watch) authority(session string) error {
	o := w.owner.Load()
	if o == nil {
		return watchError(publication.ErrNotServing)
	}
	key, ok := sessionKey(session)
	if !ok {
		return watchError(publication.ErrStopped)
	}
	return watchError(o.streamAuthority(key))
}

// watchError maps a fence refusal to the typed error of a watch open or
// delivery; serveRPC's refuse uses the same codes on the wire.
func watchError(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, publication.ErrStopped):
		return &model.Error{Message: "authentication required", Data: model.ErrorData{Code: "unauthenticated"}}
	case errors.Is(err, publication.ErrLatched):
		return &model.Error{Message: "owner admission is latched", Data: model.ErrorData{Code: "lease_not_held", Hint: "owner admission is latched pending reconciliation", Retryable: true}}
	default:
		return &model.Error{Message: "owner term is not open", Data: model.ErrorData{Code: "lease_not_held", Hint: "owner term is not open", Retryable: true}}
	}
}

// streamAuthority returns nil while the owner serves and key is not stopped.
func (o *Owner) streamAuthority(key publication.Key) error {
	if err := o.admissionRefusal(); err != nil {
		return err
	}
	if record, stopped := o.fence.Denied(key); stopped {
		return &publication.StoppedError{Record: record}
	}
	return nil
}

// watchAuthority is the manager's binding source: every open, poll, halted
// watch's coalescing window and snapshot or delta delivery fails with the
// typed refusal once the owner stops serving or the session's credential is
// stopped, closing the watch.
// The manager delivers a queued terminal reset (no durable payload) without
// consulting it; the fence's admission check still refuses that frame.
type watchAuthority struct{ w *Watch }

func (a watchAuthority) Current(_ context.Context, request watch.Request) (watch.Binding, error) {
	if err := a.w.authority(request.SessionID); err != nil {
		return watch.Binding{}, err
	}
	filter := request.Filter
	filter.Types = append([]string(nil), filter.Types...)
	filter.Resources = append([]string(nil), filter.Resources...)
	filter.BeadTypes = append([]string(nil), filter.BeadTypes...)
	if filter.Scope != nil {
		scope := *filter.Scope
		filter.Scope = &scope
	}
	return watch.Binding{Principal: request.Principal, Filter: filter, Ontology: request.Ontology, PolicyVersion: request.PolicyVersion}, nil
}

// readPolicy is the read authority of the owner's watch and event pager. It
// is the fixed composition's own bead.get decision,
// Checker.BindAuthorization(authz.Read, authz.Bead, "bead.get").Check, on a
// fresh current snapshot that refuses after lease loss, exactly as
// GuardedService.Get decides through checkRead. It is the event-level Policy
// of a serverevents.NodeAuthorization whose ReadNode (readNode) adds the
// point decision and read authority binding of the domain's node reads.
type readPolicy struct {
	store   driver.Store
	lease   driver.ActiveLease
	checker *authzrpc.Checker
}

// Read admits a bead event only when bead.get permits its bead, and a
// standalone edge only when bead.get permits every endpoint of both images.
// The fixed chain authorizes reads on beads only, so every other event is
// hidden (NodeAuthorization also hides them while a read policy is installed).
func (p *readPolicy) Read(ctx context.Context, by model.PrincipalRef, event model.DurableEvent) (coreevents.Visibility, error) {
	ids, ok := eventNodeIDs(event)
	if !ok {
		return coreevents.Visibility{}, nil
	}
	allowed, err := p.readable(ctx, by, ids)
	if err != nil || !allowed {
		return coreevents.Visibility{}, err
	}
	return coreevents.Visibility{Readable: true, Before: event.Before, After: event.After}, nil
}

// ReadResource applies the same bead.get decision to a notice or scope-edge
// resource, as the domain's node point policy does for every node reference.
func (p *readPolicy) ReadResource(ctx context.Context, by model.PrincipalRef, resource model.AuditResource) (coreevents.ResourceVisibility, error) {
	if resource.Ref.ID == "" {
		return coreevents.ResourceVisibility{}, nil
	}
	allowed, err := p.readable(ctx, by, []string{resource.Ref.ID})
	return coreevents.ResourceVisibility{Readable: allowed}, err
}

func eventNodeIDs(event model.DurableEvent) ([]string, bool) {
	var ids []string
	if id, ok := strings.CutPrefix(event.Resource, "bead/"); ok {
		if id == "" {
			return nil, false
		}
		ids = append(ids, id)
	}
	if coreevents.IsStandaloneEdge(event) {
		if event.Before == nil && event.After == nil {
			return nil, false
		}
		for _, image := range []map[string]any{event.Before, event.After} {
			if image == nil {
				continue
			}
			for _, end := range []string{"source", "target"} {
				ref, _ := image[end].(map[string]any)
				id, _ := ref["id"].(string)
				if id == "" {
					return nil, false
				}
				ids = append(ids, id)
			}
		}
	}
	return ids, len(ids) != 0
}

func (p *readPolicy) readable(ctx context.Context, by model.PrincipalRef, ids []string) (bool, error) {
	select {
	case <-p.lease.Lost():
		return false, &model.Error{Data: model.ErrorData{Code: "busy", Retryable: true, Hint: "active storage lease was lost"}}
	default:
	}
	current, err := service.ReadAsOf(ctx, p.store, nil)
	if err != nil {
		return false, err
	}
	defer func() { _ = current.Close() }()
	bound, err := p.checker.BindAuthorization(ctx, current, by, authz.Read, authz.Bead, "bead.get")
	if err != nil {
		return false, err
	}
	seen := make(map[string]bool, len(ids))
	refs := make([]model.Ref, 0, len(ids))
	for _, id := range ids {
		if !seen[id] {
			seen[id] = true
			refs = append(refs, model.RefByID(id, model.Natural64(0)))
		}
	}
	allowed, err := bound.Check(ctx, refs)
	if err != nil {
		return false, err
	}
	if len(allowed) != len(refs) {
		return false, &model.Error{Data: model.ErrorData{Code: "authz_unavailable", Retryable: true}}
	}
	for _, ok := range allowed {
		if !ok {
			return false, nil
		}
	}
	return true, nil
}

// readNode is the domain's node point decision rebuilt from the Checker's
// exported API: the read authority binding of a current snapshot, the
// bead.get decision on that snapshot, and the final binding validation, as
// the Checker's own node read access does for an unscoped reference. Its
// typed-scope overlay and scoped workflow points use unexported Checker
// paths; the watch has no scope resolver, so it refuses them (fail closed).
func (p *readPolicy) readNode(ctx context.Context, by model.PrincipalRef, current driver.Reader, ref model.Ref) error {
	if model.ScopeFromContext(ctx) != nil {
		return &model.Error{Message: "typed scopes are not served by the owner watch", Data: model.ErrorData{Code: "authz_unavailable", Retryable: true}}
	}
	if _, _, scoped := service.ScopedWorkflowPoint(ctx, ref); scoped {
		return &model.Error{Message: "workflow points are not served by the owner watch", Data: model.ErrorData{Code: "authz_unavailable", Retryable: true}}
	}
	binding, err := p.checker.ReadAuthorityBinding(ctx, by, current)
	if err != nil {
		return err
	}
	bound, err := p.checker.BindAuthorization(ctx, current, by, authz.Read, authz.Bead, "bead.get")
	if err != nil {
		return err
	}
	allowed, err := bound.Check(ctx, []model.Ref{ref})
	if err != nil {
		return err
	}
	if len(allowed) != 1 || !allowed[0] {
		return &model.Error{Message: "bead was not found", Data: model.ErrorData{Code: "not_found"}}
	}
	return p.checker.ValidateReadAuthorityBinding(ctx, by, binding)
}

type eventListParams struct {
	Meta   wire.Meta                  `json:"_meta"`
	Filter map[string]json.RawMessage `json:"filter"`
	After  string                     `json:"after,omitempty"`
	Limit  int                        `json:"limit"`
}

// list serves event.list over the watch's event service and read authority.
// It only reads; serveRPC releases its page through the fence like every
// RPC result.
func (w *Watch) list(ctx context.Context, call rpc.Call) (any, error) {
	var params eventListParams
	if err := wire.DecodeInto(call.Params, &params); err != nil {
		return nil, invalidEventList(err.Error())
	}
	if params.Filter == nil {
		return nil, invalidEventList("event.list requires a filter")
	}
	filter := coreevents.Filter{Scope: model.ScopeFromContext(ctx)}
	for name, raw := range params.Filter {
		var target *[]string
		switch name {
		case "events":
			target = &filter.Types
		case "resources":
			target = &filter.Resources
		default:
			return nil, invalidEventList("event.list supports only filter.events and filter.resources")
		}
		if err := json.Unmarshal(raw, target); err != nil {
			return nil, invalidEventList(err.Error())
		}
	}
	if params.Limit < 1 || params.Limit > maxEventListLimit {
		return nil, invalidEventList("limit must be between 1 and 1000")
	}
	w.mu.Lock()
	events := w.events
	w.mu.Unlock()
	if events == nil {
		return nil, &model.Error{Data: model.ErrorData{Code: "internal_error", Hint: "event reader is not configured"}}
	}
	page, err := events.List(ctx, serverevents.Request{Principal: call.Principal, Filter: filter, After: params.After, Limit: params.Limit})
	if err != nil {
		return nil, eventListError(err)
	}
	if page.Events == nil {
		page.Events = []model.Event{}
	}
	return map[string]any{"events": page.Events, "cursor": page.Cursor}, nil
}

func invalidEventList(hint string) error {
	return &model.Error{Message: hint, Data: model.ErrorData{Code: "invalid_params", Hint: hint}}
}

// eventListError maps reader failures as the domain's event.list does.
func eventListError(err error) error {
	var boundary *coreevents.BoundaryError
	switch {
	case errors.Is(err, coreevents.ErrCursorInvalid):
		return &model.Error{Message: "event cursor is invalid; restart from a fresh snapshot", Data: model.ErrorData{Code: "cursor_invalid"}}
	case errors.Is(err, coreevents.ErrResourceAuthorization):
		return &model.Error{Message: "event resource authorization is unavailable", Data: model.ErrorData{Code: "authz_postfilter_cap"}}
	case errors.As(err, &boundary) && boundary != nil:
		details := map[string]any{}
		if boundary.From != "" {
			details["fromIncarnation"] = boundary.From
		}
		if boundary.Head.Incarnation != "" {
			details["toIncarnation"] = boundary.Head.Incarnation
		}
		if boundary.Head.Floor.Validate() == nil {
			details["floor"] = boundary.Head.Floor
		}
		code := model.ErrorCode(boundary.Code)
		if code != "cursor_expired" && code != "incarnation_changed" && code != "cursor_invalid" {
			code = "internal_error"
		}
		return &model.Error{Data: model.ErrorData{Code: code, Details: details}}
	}
	if code, details, ok := driver.ErrorMapping(err); ok {
		return &model.Error{Data: model.ErrorData{Code: code, Details: details}}
	}
	return err
}

// Watch returns the owner's watch transport, or nil when the composition has
// none.
func (o *Owner) Watch() *Watch { return o.watchTransport() }

// watchTransport is the first *Watch among the composition's host extensions.
func (o *Owner) watchTransport() *Watch {
	for _, extension := range o.cfg.Host.Extensions {
		if w, ok := extension.(*Watch); ok && w != nil {
			return w
		}
	}
	return nil
}

// watchContext binds the trusted watch session of the request's bearer
// credential, so event.subscribe and bead.watch open on the credential's
// session lifetime (not the transport's) and event.unsubscribe and the stream
// attach find the same session. serveRPC calls it after binding the bearer
// (bearerCredential); the session is used only by a dispatch that the
// composition's authenticator admitted with the same bearer, and that
// admission reports the credential's expiry to the session before any watch
// opens.
func (o *Owner) watchContext(ctx context.Context) context.Context {
	credential := bearerCredentialFrom(ctx)
	keys := publication.KeysFrom(ctx)
	if credential == nil || credential.session == nil || len(keys) != 1 || keys[0] != credential.key {
		return ctx
	}
	return watchhttp.WithSession(ctx, watchSession(credential.key), credential.session.ctx)
}

// mountWatch mounts the owner's watch stream on the public mux. Every frame
// is released through the publication fence (serveWatch).
func (o *Owner) mountWatch(mux *http.ServeMux) {
	w := o.watchTransport()
	if w == nil {
		return
	}
	if err := w.mount(o); err != nil {
		// Unreachable for a composition that owner.New built; fail closed.
		mux.HandleFunc(WatchPath, func(rw http.ResponseWriter, _ *http.Request) { o.refuse(rw, err) })
		return
	}
	mux.HandleFunc(WatchPath, func(rw http.ResponseWriter, r *http.Request) { o.serveWatch(w, rw, r) })
}

// serveWatch admits a stream only while the owner serves (a latched owner
// refuses with the typed latched result), for an unstopped, unexpired bearer
// credential that the composition's provider chain authenticates, and for a
// subscription of that credential's session. It then streams through a
// frameWriter, so every NDJSON frame re-admits the bearer and is staged,
// admitted, written and flushed through the fence, bound to the credential's
// reported expiry. A frame refused at re-admission or admission writes zero
// bytes and ends the stream: a typed refusal when no frame reached the
// socket, otherwise an aborted response. A stream whose authority ends (stop,
// latch, owner close, or the end of the credential's session at its expiry,
// idle TTL or a refused re-admission) is aborted the same way. A client that
// goes away ends the stream with the reason "cancelled" and receives nothing
// more. A refused attach of an expired, revoked or stopped credential ends
// its session, so its unattached watches close too.
func (o *Owner) serveWatch(w *Watch, rw http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if err := o.admissionRefusal(); err != nil {
		o.trace(publication.Event{Kind: EventRefusedNew, Route: RouteWatch, Connection: publication.ConnectionFrom(ctx), Error: publication.Reason(err)})
		o.refuse(rw, err)
		return
	}
	if r.Method != http.MethodPost {
		rw.Header().Set("Allow", http.MethodPost)
		http.Error(rw, "use POST", http.StatusMethodNotAllowed)
		return
	}
	connection := publication.ConnectionFrom(ctx)
	if connection == "" {
		connection = publication.NewNonce()
		ctx = publication.WithConnection(ctx, connection)
	}
	token, presented := bearer(r)
	var key publication.Key
	if presented {
		key = publication.CredentialKey(token)
		if record, stopped := o.fence.Denied(key); stopped {
			o.trace(publication.Event{Kind: EventWatchEnd, Route: RouteWatch, Connection: connection, Keys: []publication.Key{key}, Term: record.Term, Sequence: record.Sequence, Error: publication.Reason(publication.ErrStopped)})
			// The stopped credential's session ends with every watch it
			// opened, for example a halted one this attach named.
			w.endSession(key, &publication.StoppedError{Record: record})
			o.refuse(rw, &publication.StoppedError{Record: record})
			return
		}
	}
	identity, err := w.admission.AdmitHTTP(r)
	if err == nil && !presented {
		err = authn.ErrUnauthenticated
	}
	if err != nil {
		if presented && definitive(err) {
			w.endSession(key, err)
		}
		o.refuseAdmission(rw, err)
		return
	}
	credential := &bearerCredential{o: o, key: key, token: token, admission: w.admission, session: w.session(key)}
	defer credential.release()
	var reported *authn.Credential
	if value, ok := identity.Credential(); ok {
		reported = &value
	}
	credential.admitted(identity.Principal(), reported)
	notAfter := credentialExpiry(reported)
	if !notAfter.IsZero() && !o.clock().Before(notAfter) {
		credential.session.end(authn.ErrTokenExpired)
		o.refuseAdmission(rw, authn.ErrTokenExpired)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, watchhttp.DefaultMaxRequestBytes+1))
	_ = r.Body.Close()
	subscription, valid := streamSubscription(body)
	if err != nil || !valid {
		http.Error(rw, "invalid subscription request", http.StatusBadRequest)
		return
	}
	keys := []publication.Key{key}
	ctx = publication.WithKeys(ctx, key)
	ctx = watchhttp.WithPrincipal(ctx, identity.Principal())
	ctx = watchhttp.WithSession(ctx, watchSession(key), credential.session.ctx)
	request := r.Clone(ctx)
	request.Body = io.NopCloser(bytes.NewReader(body))
	request.ContentLength = int64(len(body))
	frames := &frameWriter{
		owner: o, ctx: ctx, fence: o.fence, under: rw, header: http.Header{}, credential: credential,
		frame: publication.Frame{Route: RouteWatch, Connection: connection, Stream: subscription, Keys: keys, NotAfter: notAfter},
	}
	o.trace(publication.Event{Kind: EventWatchAttach, Route: RouteWatch, Connection: connection, Stream: subscription, Keys: keys})
	w.adapter.ServeHTTP(frames, request)
	if frames.passthrough {
		// The adapter's own control answer (unknown subscription, bad body).
		o.trace(publication.Event{Kind: EventWatchEnd, Route: RouteWatch, Connection: connection, Stream: subscription, Keys: keys, Error: "status " + strconv.Itoa(frames.status)})
		return
	}
	reason := frames.refused
	if reason == nil {
		reason = o.streamAuthority(key)
	}
	if reason == nil {
		// The credential's session ended (its expiry, idle TTL or a refused
		// re-admission), which closed the stream's watch.
		reason = credential.session.err()
	}
	if reason == nil && errors.Is(ctx.Err(), context.Canceled) {
		// The client went away while the stream waited for its next frame.
		reason = publication.ErrCancelled
	}
	o.trace(publication.Event{Kind: EventWatchEnd, Route: RouteWatch, Connection: connection, Stream: subscription, Sequence: frames.sequence, Keys: keys, Error: endReason(reason)})
	switch {
	case !frames.committed && reason != nil:
		// No byte reached the socket: answer only with the typed refusal,
		// and with nothing at all when the client is gone (cancelled).
		o.refuse(rw, reason)
	case !frames.committed:
		// The watch failed before its first frame (for example a retryable
		// authority change during delivery).
		o.refuseWatchEnded(rw)
	case reason != nil:
		// Admitted frames already reached the socket. Abort the response so
		// the client observes a broken stream, never a clean end after a
		// refused or failed frame, a lost authority or a cancellation.
		panic(http.ErrAbortHandler)
	}
}

func streamSubscription(body []byte) (string, bool) {
	if int64(len(body)) > watchhttp.DefaultMaxRequestBytes {
		return "", false
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	var request struct {
		SubscriptionID string `json:"subscriptionId"`
	}
	if err := decoder.Decode(&request); err != nil || request.SubscriptionID == "" {
		return "", false
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return "", false
	}
	return request.SubscriptionID, true
}

// refuseAdmission maps an authentication failure as the JSON transport does.
func (o *Owner) refuseAdmission(w http.ResponseWriter, err error) {
	status := http.StatusForbidden
	switch {
	case errors.Is(err, authn.ErrUnauthenticated), errors.Is(err, authn.ErrTokenExpired):
		status = http.StatusUnauthorized
		w.Header().Set("WWW-Authenticate", "Bearer")
	case errors.Is(err, authn.ErrUnavailable):
		status = http.StatusServiceUnavailable
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(o.comp.RPC.TransportError(err))
}

func (o *Owner) refuseWatchEnded(w http.ResponseWriter) {
	typed := &model.Error{Message: "watch stream ended", Data: model.ErrorData{Code: "busy", Hint: "watch stream ended before its first frame; reopen the watch", Retryable: true}}
	o.writeControl(w, http.StatusServiceUnavailable, typed)
}

// frameWriter is the http.ResponseWriter handed to the watch adapter, which
// writes each NDJSON frame with exactly one Write. Each such Write re-admits
// the stream's bearer through the provider chain and stop guards, then is
// staged, admitted and written through the publication fence, bound to the
// credential's reported expiry (Frame.NotAfter) and the stream request's
// context, then flushed. The 200 status and stream headers are held until the
// first frame is admitted, so a refused first frame leaves room for a typed
// refusal only. A refusal or a failed write ends the stream: its error is
// kept as the stream's end reason (for example "cancelled" when the client
// went away, "token_expired" for a credential that expired, "expired" for a
// write past the frame's lifetime) and fails every later Write. A stop, term
// or latch refusal takes precedence over a size or capacity refusal at
// staging. Non-200 answers (the adapter's own 400, 401, 404 and 503 control
// responses) pass through as is. It offers no Flush, Hijack or Unwrap path
// around the fence.
type frameWriter struct {
	owner *Owner
	ctx   context.Context
	fence *publication.Fence
	under http.ResponseWriter
	// credential is the stream's bearer, re-admitted before each frame.
	credential *bearerCredential
	// frame is the binding template: route, connection, stream, keys and the
	// credential's expiry reported at attach.
	frame       publication.Frame
	header      http.Header
	status      int
	passthrough bool
	committed   bool
	sequence    uint64
	refused     error
}

func (f *frameWriter) Header() http.Header { return f.header }

func (f *frameWriter) WriteHeader(status int) {
	if f.status != 0 {
		return
	}
	f.status = status
	if status != http.StatusOK {
		f.passthrough = true
		copyHeader(f.under.Header(), f.header)
		f.under.WriteHeader(status)
	}
}

func (f *frameWriter) Write(p []byte) (int, error) {
	if f.status == 0 {
		f.WriteHeader(http.StatusOK)
	}
	if f.passthrough {
		return f.under.Write(p)
	}
	if f.refused != nil {
		return 0, f.refused
	}
	if len(p) < 2 || bytes.IndexByte(p, '\n') != len(p)-1 {
		// Not exactly one NDJSON line: refuse rather than split a frame.
		f.refused = publication.ErrInvalid
		return 0, f.refused
	}
	f.sequence++
	frame := f.frame
	frame.Keys = append([]publication.Key(nil), f.frame.Keys...)
	frame.Sequence, frame.Bytes = f.sequence, p
	if f.credential != nil {
		// The credential must still be admitted (unexpired, not revoked, not
		// stopped) when its frame is staged; its latest reported expiry
		// bounds the frame.
		notAfter, err := f.credential.readmit(f.ctx)
		if err != nil {
			f.owner.trace(publication.Event{Kind: EventCredentialRefused, Route: frame.Route, Connection: frame.Connection, Stream: frame.Stream, Sequence: frame.Sequence, Keys: frame.Keys, Error: endReason(err)})
			f.refused = err
			return 0, err
		}
		if !notAfter.IsZero() {
			frame.NotAfter = notAfter
		}
	}
	staged, err := f.fence.Stage(f.ctx, frame)
	if err != nil {
		f.refused = f.owner.stageRefusal(frame, err)
		return 0, f.refused
	}
	admitted, err := staged.Admit(f.ctx)
	if err != nil {
		f.refused = f.owner.credentialExpired(frame.NotAfter, err)
		return 0, f.refused
	}
	deadline := admitted.Info().Deadline
	err = admitted.WriteContext(f.ctx, func(payload []byte) error {
		// The frame's admitted lifetime bounds its socket write and flush
		// (K2 finite write deadline), so a slow sink cannot hold the frame's
		// reservation or the owner's close drain.
		controller := http.NewResponseController(f.under)
		_ = controller.SetWriteDeadline(deadline)
		defer func() { _ = controller.SetWriteDeadline(time.Time{}) }()
		if !f.committed {
			copyHeader(f.under.Header(), f.header)
			f.under.WriteHeader(http.StatusOK)
			f.committed = true
		}
		if _, err := f.under.Write(payload); err != nil {
			return err
		}
		return controller.Flush()
	})
	if err != nil {
		// A refusal at write start (cancelled, expired, closed) wrote zero
		// bytes; a failed write is classified (cancelled, expired, or the
		// transport's own error). Either way the stream ends with this error
		// as its reason.
		f.refused = f.owner.credentialExpired(frame.NotAfter, err)
		return 0, f.refused
	}
	return len(p), nil
}
