package rpc

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/buildbetter-app/plugs/internal/api/wire"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/port"
	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

const MaxBatchCalls = 100

// Config describes the actual server/store. Transport authentication stamps a
// Principal through WithPrincipal. Visible is an optional discovery policy;
// handlers/service remain responsible for authorizing actual resource access.
type Config struct {
	ServerVersion    string
	ProtocolVersion  string
	OntologyRevision model.Revision
	DefaultProject   string
	DefaultScope     *model.ScopeSelector
	// ScopeVisible authorizes disclosure of a configured default or selected scope.
	ScopeVisible func(context.Context, model.PrincipalRef, model.ScopeSelector) error
	AuthMode     string
	Incarnation  string
	// CurrentIncarnation reads committed store metadata for each paging/hello
	// call. An installed provider must succeed; only an absent provider uses
	// the startup Incarnation. It must be safe for concurrent requests.
	CurrentIncarnation  func(context.Context) (string, error)
	Visible             func(context.Context, model.PrincipalRef, wire.MethodDesc) (bool, error)
	DroppedNotification func(context.Context, string)
	// GraphWriteCapacity bounds the active ordinary graph RPC and its waiters.
	// Zero disables queuing.
	GraphWriteCapacity int
	// CursorKey is an optional >=32-byte signing secret. Supplying a stable key
	// preserves cursors across server restarts; nil generates a per-server key.
	CursorKey []byte
	// ScopeProject resolves the authenticated migration's routing context for
	// an admitted typed scope. Only the marked lease may invoke it.
	ScopeProject func(context.Context, string) (string, error)
}

type Server struct {
	marked        *Server
	nodeAddresses bool
	registry      *Registry
	config        Config
	paging        *pageCodec
	graphWrite    chan struct{}
	graphSlots    chan struct{}
}
type principalKey struct{}

func WithPrincipal(ctx context.Context, by model.PrincipalRef) context.Context {
	return context.WithValue(ctx, principalKey{}, by)
}
func principal(ctx context.Context) (model.PrincipalRef, bool) {
	p, ok := ctx.Value(principalKey{}).(model.PrincipalRef)
	return p, ok
}

func New(registry *Registry, config Config) (*Server, error) {
	return newServer(context.Background(), registry, config, false)
}

// NewForLease selects the catalog from the authenticated migration marker
// before admission. The stock APIs cannot publish or remove that marker.
// An offline migration or lease replacement binds a fresh server.
func NewForLease(ctx context.Context, registry *Registry, config Config) (*Server, error) {
	return newServer(ctx, registry, config, true)
}

func newServer(ctx context.Context, registry *Registry, config Config, bindForLease bool) (*Server, error) {
	if registry == nil {
		return nil, fmt.Errorf("nil RPC registry")
	}
	if config.Incarnation == "" {
		return nil, fmt.Errorf("RPC requires store incarnation")
	}
	if config.DefaultScope != nil {
		scope := *config.DefaultScope
		if err := scope.Validate(); err != nil {
			return nil, fmt.Errorf("invalid defaultScope: %w", err)
		}
		config.DefaultScope = &scope
	}
	if config.ServerVersion == "" {
		config.ServerVersion = "0.1.0"
	}
	if config.ProtocolVersion == "" {
		config.ProtocolVersion = "1"
	}
	if config.AuthMode == "" {
		config.AuthMode = "anonymous"
	}
	if config.AuthMode != "anonymous" && config.AuthMode != "authenticated" {
		return nil, fmt.Errorf("unknown auth mode %q", config.AuthMode)
	}
	if config.GraphWriteCapacity < 0 {
		return nil, errors.New("RPC graph write capacity must not be negative")
	}
	if err := config.OntologyRevision.Validate(); err != nil {
		return nil, err
	}
	paging, err := newPageCodec(config)
	if err != nil {
		return nil, err
	}
	s := &Server{registry: registry.snapshot(), config: config, paging: paging}
	if config.GraphWriteCapacity > 0 {
		s.graphWrite = make(chan struct{}, 1)
		s.graphSlots = make(chan struct{}, config.GraphWriteCapacity)
	}
	if nodes := s.registry.nodeReferences; nodes != nil && nodes.NodeReferenceAccessConfigured() {
		var catalog *wire.Catalog
		var err error
		if s.registry.formatG {
			catalog, err = wire.FormatGNodeCatalog()
		} else {
			catalog, err = wire.NodeCatalog()
		}
		if err != nil {
			return nil, err
		}
		marked := *s
		marked.nodeAddresses = true
		marked.registry = s.registry.snapshot()
		marked.registry.catalog = catalog
		for name, b := range marked.registry.bindings {
			b.desc, _ = catalog.Descriptor(name)
			b.commit = commitResultShape(b.desc.Result)
			if name == "admin.dump" {
				b.handler = markedDumpHandler(b.handler, marked.registry.nodeReferences)
			}
			marked.registry.bindings[name] = b
		}
		if err := marked.registry.Register("node.resolve", marked.resolveScalar); err != nil {
			return nil, err
		}
		if err := marked.registry.Register("node.capabilities", marked.nodeCapabilities); err != nil {
			return nil, err
		}
		if err := marked.registerDiscovery(); err != nil {
			return nil, err
		}
		s.marked = &marked
	}
	if err := s.registerDiscovery(); err != nil {
		return nil, err
	}
	// A standalone transaction or archive binding may use its own store.
	// Authenticate each such source once alongside the domain lease.
	if !bindForLease && len(s.registry.independent) == 0 && s.marked != nil {
		return s, nil
	}
	selected, err := s.selectCatalog(ctx)
	if err != nil {
		return nil, fmt.Errorf("bind RPC catalog: %w", err)
	}
	owner, _ := s.registry.nodeEpoch.(service.NodeReferenceLedger)
	for _, host := range s.registry.independent {
		if archive, ok := host.(interface {
			SharesNodeReferenceLedger(service.NodeReferenceLedger) bool
		}); ok && archive.SharesNodeReferenceLedger(owner) {
			continue
		}
		marked, err := host.NodeReferencesEnabled(ctx)
		if err != nil {
			return nil, fmt.Errorf("bind independent RPC catalog: %w", err)
		}
		if marked || selected.nodeAddresses {
			return nil, fmt.Errorf("bind independent RPC catalog: %w", missingNodeAccess())
		}
	}
	selected.marked = nil
	return selected, nil
}

// BootstrapOpenRPC generates the client artifact for the supplied contract
// using the four handlers bound by a bare server. Runtime discovery selects
// the contract authenticated for its own ledger.
func BootstrapOpenRPC(catalog *wire.Catalog) ([]byte, error) {
	if catalog == nil {
		return nil, fmt.Errorf("nil bootstrap catalog")
	}
	registry := &Registry{catalog: catalog, bindings: map[string]binding{}}
	s, err := New(registry, Config{Incarnation: "openrpc-generator"})
	if err != nil {
		return nil, err
	}
	return s.OpenRPC(context.Background(), model.PrincipalRef{Kind: "anonymous", ID: "anonymous"})
}

func (s *Server) registerDiscovery() error {
	for name, handler := range map[string]Handler{"server.hello": s.hello, "rpc.methods": s.methods, "rpc.describe": s.describe, "rpc.discover": s.discover} {
		if err := s.registry.Register(name, handler); err != nil {
			return err
		}
	}
	return nil
}

func (s *Server) requestServer(ctx context.Context) (*Server, error) {
	if s.marked == nil {
		return s, nil
	}
	return s.selectCatalog(ctx)
}

func (s *Server) selectCatalog(ctx context.Context) (*Server, error) {
	if s.registry.nodeEpoch == nil {
		return s, nil
	}
	marked, err := s.registry.nodeEpoch.NodeReferencesEnabled(ctx)
	if err != nil {
		return nil, err
	}
	if !marked {
		return s, nil
	}
	if s.marked == nil || s.registry.nodeReferences == nil || !s.registry.nodeReferences.NodeReferenceAccessConfigured() {
		return nil, missingNodeAccess()
	}
	return s.marked, nil
}

func missingNodeAccess() error {
	return &model.Error{Data: model.ErrorData{Code: "authz_unavailable", Hint: "a marked RPC ledger requires matching node resolution and read policy"}}
}

// ScopeSelectorsEnabled reports the serving contract without running discovery.
func (s *Server) ScopeSelectorsEnabled(ctx context.Context) (bool, error) {
	selected, err := s.requestServer(ctx)
	return err == nil && selected.nodeAddresses, err
}

// Dispatch processes a complete message. nil means that the message contained
// only notifications. Batches execute sequentially and responses retain order.
// IDs remain raw JSON bytes, including large/exponent numbers and escapes.
func (s *Server) Dispatch(ctx context.Context, data []byte) []byte {
	data = bytes.TrimSpace(data)
	if !json.Valid(data) {
		return s.failure(nil, "parse_error", "", nil)
	}
	if len(data) > 0 && data[0] == '[' {
		var batch []json.RawMessage
		_ = json.Unmarshal(data, &batch)
		if len(batch) == 0 || len(batch) > MaxBatchCalls {
			return s.failure(nil, "invalid_request", "batch must contain 1 to 100 calls", nil)
		}
		responses := make([][]byte, 0, len(batch))
		for _, item := range batch {
			if response := s.dispatchOne(ctx, item); len(response) > 0 {
				responses = append(responses, response)
			}
		}
		if len(responses) == 0 {
			return nil
		}
		out := []byte{'['}
		out = append(out, bytes.Join(responses, []byte{','})...)
		return append(out, ']')
	}
	return s.dispatchOne(ctx, data)
}

func withRequestDeadline(ctx context.Context, meta wire.Meta) (context.Context, context.CancelFunc) {
	if !meta.DeadlineMS.IsZero() {
		ms, err := meta.DeadlineMS.Uint64()
		if err == nil && ms <= uint64((time.Duration(1<<63-1))/time.Millisecond) {
			return context.WithTimeout(ctx, time.Duration(ms)*time.Millisecond)
		}
	}
	return ctx, func() {}
}

// These scope-index readers need a sealed ontology overlay key as well as
// the admitted public address. Provider writes resolve their own partition.
func routedScopeMethod(method string) bool {
	switch method {
	case "bead.ready", "bead.blocked", "bead.cycles", "history.query", "gate.list", "agent.brief", "admin.compact":
		return true
	}
	return false
}

func (s *Server) dispatchOne(ctx context.Context, data []byte) []byte {
	value, err := wire.DecodeJSON(data)
	if err != nil {
		return s.failure(nil, "invalid_request", "", nil)
	}
	object, ok := value.(map[string]any)
	if !ok {
		return s.failure(nil, "invalid_request", "request must be an object", nil)
	}
	var raw map[string]json.RawMessage
	_ = json.Unmarshal(data, &raw)
	id, idPresent := raw["id"]
	if idPresent {
		switch object["id"].(type) {
		case string, json.Number, nil:
		default:
			return s.failure(nil, "invalid_request", "id must be a string, number or null", nil)
		}
	}
	method, methodOK := object["method"].(string)
	if object["jsonrpc"] != "2.0" || !methodOK {
		return s.failure(nil, "invalid_request", "expected jsonrpc 2.0 and a method name", nil)
	}
	for name := range object {
		if name != "jsonrpc" && name != "method" && name != "params" && name != "id" {
			return s.failure(id, "invalid_request", "unknown request member", nil)
		}
	}
	respond := func(code, hint string, details map[string]any) []byte {
		if !idPresent {
			return nil
		}
		return s.failure(id, code, hint, details)
	}
	params, exists := raw["params"]
	if !exists {
		params = json.RawMessage(`{}`)
	}
	var envelope struct {
		Meta wire.Meta `json:"_meta"`
	}
	_ = json.Unmarshal(params, &envelope)
	meta := envelope.Meta
	dynamic := s.marked != nil
	marked := s.nodeAddresses
	removed := ""
	if s.nodeAddresses || dynamic {
		args, _ := object["params"].(map[string]any)
		removed = wire.RemovedScopeSelector(method, args)
	}
	if dynamic {
		baseBinding, base := s.registry.bindings[method]
		nodeBinding, node := s.marked.registry.bindings[method]
		if !base && !node {
			return respond("method_not_found", "method has no bound handler", nil)
		}
		if method == "rpc.describe" && base && node && removed == "" {
			baseErr := s.registry.catalog.ValidateParams(baseBinding.desc, params)
			if baseErr != nil && s.marked.registry.catalog.ValidateParams(nodeBinding.desc, params) != nil {
				return respond("invalid_params", baseErr.Error(), nil)
			}
		}
		// Embedded registries may select their catalog per request. Bound even
		// this selection by the request deadline before consulting storage.
		var cancel context.CancelFunc
		ctx, cancel = withRequestDeadline(ctx, meta)
		defer cancel()
		selected, err := s.requestServer(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return respond("busy", "request deadline or cancellation reached", nil)
			}
			if !idPresent {
				return nil
			}
			return s.errorResponse(id, s.registry.catalog.MapError(err))
		}
		marked = selected.nodeAddresses
		s = selected
	}
	bound, exists := s.registry.bindings[method]
	if !exists {
		return respond("method_not_found", "method has no bound handler", nil)
	}
	if !idPresent && bound.desc.Idempotency == "required" {
		if s.config.DroppedNotification != nil {
			s.config.DroppedNotification(ctx, method)
		} else {
			slog.WarnContext(ctx, "dropped write notification", "method", method)
		}
		return nil
	}
	if s.nodeAddresses && removed != "" {
		return respond("scope_selector_removed", "use _meta.scope with type and id", map[string]any{"input": removed, "replacement": "_meta.scope"})
	}
	if err = s.registry.catalog.ValidateParams(bound.desc, params); err != nil {
		return respond("invalid_params", err.Error(), nil)
	}
	if bound.desc.Idempotency == "required" {
		if err = wire.ValidateIdempotencyKey(meta.IdempotencyKey); err != nil {
			return respond("invalid_params", err.Error(), nil)
		}
	}
	if s.nodeAddresses {
		scope := meta.Scope
		if scope == nil && !wire.RequiresExplicitScope(method) {
			scope = s.config.DefaultScope
		}
		scope, err = model.EffectiveScope(ctx, scope)
		if err != nil {
			return respond("invalid_params", s.registry.catalog.MapError(err).Data.Hint, nil)
		}
		if scope != nil {
			if meta.Scope == nil {
				params, err = wire.WithDefaultScope(params, *scope)
				if err != nil {
					return respond("internal_error", "", nil)
				}
			}
			effective := *scope
			meta.Scope = &effective
			ctx = model.WithScope(ctx, effective)
		}
	} else if meta.Project == "" && meta.Scope == nil {
		meta.Project = s.config.DefaultProject
	}
	by, authenticated := principal(ctx)
	if !authenticated {
		if s.config.AuthMode == "authenticated" && method != "server.hello" && method != "rpc.discover" {
			return respond("unauthenticated", "", nil)
		}
		by = model.PrincipalRef{Kind: "anonymous", ID: "anonymous"}
	}
	if s.nodeAddresses && meta.Scope == nil && wire.RequiresScope(method) {
		return respond("scope_selector_required", "supply _meta.scope with type and id", nil)
	}
	if _, err = json.Marshal(by); err != nil {
		return respond("unauthenticated", "invalid authenticated principal", nil)
	}
	if !dynamic {
		var cancel context.CancelFunc
		ctx, cancel = withRequestDeadline(ctx, meta)
		defer cancel()
	}
	if marked && meta.Scope != nil && routedScopeMethod(method) {
		if ctx.Err() != nil {
			return respond("busy", "request deadline or cancellation reached", nil)
		}
		if s.config.ScopeProject != nil {
			meta.Project, err = s.config.ScopeProject(ctx, meta.Scope.ID)
		} else if resolver, ok := s.registry.nodeReferences.(WorkflowScopeResolver); ok {
			meta.Project, err = resolver.ScopeWorkflowProject(ctx, by, *meta.Scope)
		} else {
			return respond("unsupported", "the migrated scope routing context is unavailable", nil)
		}
		if err != nil {
			if !idPresent {
				return nil
			}
			return s.errorResponse(id, s.registry.catalog.MapError(err))
		}
	}
	var privateAddress bool
	if marked {
		ctx, params, err = s.lowerNodeReferences(ctx, by, bound.desc, meta, params, &privateAddress)
		if err != nil {
			if !idPresent {
				return nil
			}
			return s.errorResponse(id, s.nodeError(err, privateAddress))
		}
	}
	if err = ctx.Err(); err != nil {
		return respond("busy", "request deadline or cancellation reached", nil)
	}
	paging := s.paging
	if s.config.CurrentIncarnation != nil && (method == "bead.blocked" || method == "bead.ready" || method == "bead.get" && selectsCommentPage(params) || method == "history.query" || method == "server.hello" || method == "memory.list") {
		incarnation, lookupErr := s.config.CurrentIncarnation(ctx)
		if lookupErr == nil && incarnation == "" {
			lookupErr = fmt.Errorf("current store incarnation is empty")
		}
		if lookupErr != nil {
			if !idPresent {
				return nil
			}
			return s.errorResponse(id, s.registry.catalog.MapError(lookupErr))
		}
		// Keep the signing key and ontology, but never mutate shared codec
		// state. Binding, decoding, service validation and encoding all use
		// this one request's committed incarnation snapshot.
		copy := *s.paging
		copy.incarnation = incarnation
		paging = &copy
	}
	write := bound.desc.Effect == "write"
	var queueWait time.Duration
	if s.graphWrite != nil && write && method != "bead.heartbeat" && (strings.HasPrefix(method, "bead.") || method == "tx.apply") {
		select {
		case s.graphSlots <- struct{}{}:
			defer func() { <-s.graphSlots }()
		default:
			return respond("busy", "graph write queue is full", nil)
		}
		queuedAt := time.Now()
		select {
		case s.graphWrite <- struct{}{}:
			defer func() { <-s.graphWrite }()
			queueWait = time.Since(queuedAt)
		case <-ctx.Done():
			return respond("busy", "graph write admission deadline or cancellation reached", nil)
		}
		if ctx.Err() != nil {
			return respond("busy", "graph write admission deadline or cancellation reached", nil)
		}
	}
	if write {
		ctx = driver.WithPublicationTiming(ctx, queueWait)
	}
	call := Call{Method: method, Params: params, Meta: meta, Principal: by, paging: paging, typedScopes: s.nodeAddresses}
	result, callErr := invoke(driver.WithPublicationMethod(ctx, method), bound.handler, call)
	if !idPresent {
		return nil
	}
	if callErr != nil {
		if uncertain, ok := driver.Indeterminate(callErr); ok {
			if bound.commit != 0 && method == "admin.compact" && s.pointLimitedCommitRead(by) {
				// An unknown publication outcome can also reveal that a row was selected.
				mapped := s.projectCompactionError(ctx, call, callErr, s.registry.catalog.NewError("busy", "", nil))
				if mapped.Data.Code == "compaction_unavailable" {
					return s.errorResponse(id, mapped)
				}
			}
			details := map[string]any{"outcome": "unknown"}
			if uncertain.IdempotencyKey != "" {
				details["idempotencyKey"] = uncertain.IdempotencyKey
			}
			return respond("busy", "Commit outcome is unknown. Retry the same request and idempotency key.", details)
		}
		if (write || strings.HasPrefix(method, "admin.restore.")) && (errors.Is(callErr, context.Canceled) || errors.Is(callErr, context.DeadlineExceeded)) {
			// A deadline joined during cleanup does not replace a typed refusal
			// from the operation. Only unclassified interruption becomes busy.
			var domainErr *model.Error
			var wireErr *wire.Error
			if !errors.As(callErr, &domainErr) && !errors.As(callErr, &wireErr) {
				return respond("busy", "request deadline or cancellation reached", nil)
			}
		}
		mapped := s.nodeError(callErr, privateAddress)
		if bound.commit != 0 && s.pointLimitedCommitRead(by) {
			// Handler diagnostics can name inaccessible rows independently of
			// whether the request used a privately lowered spelling.
			if method == "admin.compact" {
				mapped = s.projectCompactionError(ctx, call, callErr, mapped)
			} else {
				withholdCommitDiagnostics(mapped, privateAddress)
			}
		}
		if strings.HasPrefix(method, "admin.restore.") && mapped.Data.Code == "internal_error" {
			if mapped.Data.TraceID == "" {
				mapped.Data.TraceID = newTraceID()
			}
			slog.ErrorContext(ctx, "admin restore internal error", "method", method, "traceId", mapped.Data.TraceID, "error", callErr)
		}
		return s.errorResponse(id, mapped)
	}
	replayed := false
	if outcome, ok := result.(Outcome); ok {
		result, replayed = outcome.Result, outcome.Replayed
	}
	// A constrained provider call can return successfully only after verifying
	// its retained receipt under the live operation's authorization.
	if _, retired := port.WorkflowNodeReplay(ctx); retired != nil {
		replayed = true
	}
	if s.nodeAddresses && isWorkflowReadback(method) {
		return response(id, "result", s.workflowReadback(ctx, by, bound.desc, meta, params, result), replayed)
	}
	encoded, err := json.Marshal(result)
	if err != nil {
		return s.failure(id, "internal_error", "", nil)
	}
	if bound.commit != 0 && s.pointLimitedCommitRead(by) {
		encoded = s.projectCommitResponse(ctx, call, bound.commit, encoded, replayed)
		if encoded == nil {
			return respond("compaction_unavailable", "", nil)
		}
	}
	if err = s.registry.catalog.ValidateResult(bound.desc, encoded); err != nil {
		return s.failure(id, "internal_error", "handler returned an invalid result", nil)
	}
	return response(id, "result", encoded, replayed)
}

func invoke(ctx context.Context, handler Handler, call Call) (result any, err error) {
	defer func() {
		if recover() != nil {
			result = nil
			err = fmt.Errorf("handler panic")
		}
	}()
	return handler(ctx, call)
}

func response(id []byte, member string, payload []byte, replayed bool) []byte {
	if len(id) == 0 {
		id = []byte("null")
	}
	out := []byte(`{"jsonrpc":"2.0","id":`)
	out = append(out, id...)
	out = append(out, []byte(`,"`+member+`":`)...)
	out = append(out, payload...)
	if replayed {
		out = append(out, `,"_meta":{"replayed":true}`...)
	}
	return append(out, '}')
}
func (s *Server) failure(id []byte, code, hint string, details map[string]any) []byte {
	return s.errorResponse(id, s.registry.catalog.NewError(code, hint, details))
}

// TransportError encodes an admission or framing failure before a request ID
// has been admitted. It uses the dispatcher catalog and trace handling, with
// an id:null envelope. Arbitrary errors are sanitized as internal_error.
func (s *Server) TransportError(err error) []byte {
	return s.errorResponse(nil, s.registry.catalog.MapError(err))
}

func (s *Server) errorResponse(id []byte, e *wire.Error) []byte {
	if s.registry.catalog.ValidateError(e) != nil {
		e = s.registry.catalog.NewError("internal_error", "", nil)
	}
	if e.Data.TraceID == "" {
		e.Data.TraceID = newTraceID()
	}
	encoded, err := json.Marshal(e)
	if err != nil {
		encoded = []byte(`{"code":-32603,"message":"internal error","data":{"code":"internal_error","retryable":false}}`)
	}
	return response(id, "error", encoded, false)
}

func newTraceID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return ""
	}
	return hex.EncodeToString(b[:])
}

func (s *Server) visible(ctx context.Context, by model.PrincipalRef) ([]wire.MethodDesc, []string, string, error) {
	descriptors := []wire.MethodDesc{}
	names := []string{}
	for _, d := range s.registry.Descriptors() {
		resourceFree := d.Name == "server.hello" || d.Name == "rpc.methods" || d.Name == "rpc.describe" || d.Name == "rpc.discover" || d.Permission == "none"
		if !resourceFree && s.config.Visible != nil {
			allowed, err := s.config.Visible(ctx, by, d)
			if err != nil {
				return nil, nil, "", err
			}
			if !allowed {
				continue
			}
		}
		descriptors = append(descriptors, d)
		names = append(names, d.Name)
	}
	encoded, _ := json.Marshal(names)
	if _, enabled := s.registry.bindings["node.resolve"]; enabled {
		// A principal may see the same method names across the epoch even as
		// their parameter schemas change. Bind discovery caches to that change.
		encoded = append([]byte("typed-scope-v1\x00"), encoded...)
	}
	sum := sha256.Sum256(encoded)
	return descriptors, names, hex.EncodeToString(sum[:]), nil
}

func (s *Server) hello(ctx context.Context, c Call) (any, error) {
	_, _, hash, err := s.visible(ctx, c.Principal)
	if err != nil {
		return nil, err
	}
	result := map[string]any{"serverVersion": s.config.ServerVersion, "protocolVersion": s.config.ProtocolVersion, "methodsHash": hash, "ontologyRevision": s.config.OntologyRevision, "authMode": s.config.AuthMode, "incarnation": c.paging.incarnation}
	if s.nodeAddresses {
		return s.publishDefaultScope(ctx, c.Principal, result)
	}
	if c.Meta.Project != "" {
		result["defaultProject"] = c.Meta.Project
	} else if s.config.DefaultProject != "" {
		result["defaultProject"] = s.config.DefaultProject
	}
	return result, nil
}
func (s *Server) nodeCapabilities(ctx context.Context, c Call) (any, error) {
	result := map[string]any{"scalarWriteReferences": true, "typedScopeSelectors": true}
	return s.publishDefaultScope(ctx, c.Principal, result)
}

func (s *Server) publishDefaultScope(ctx context.Context, by model.PrincipalRef, result map[string]any) (any, error) {
	scope := s.config.DefaultScope
	if scope == nil || s.config.ScopeVisible == nil {
		return result, nil
	}
	err := s.config.ScopeVisible(model.WithScope(ctx, *scope), by, *scope)
	if err == nil {
		result["defaultScope"] = *scope
	} else {
		var denied *model.Error
		if !errors.As(err, &denied) || denied.Data.Code != "forbidden" && denied.Data.Code != "not_found" {
			return nil, err
		}
	}
	return result, nil
}

func (s *Server) methods(ctx context.Context, c Call) (any, error) {
	_, names, hash, err := s.visible(ctx, c.Principal)
	return map[string]any{"methods": names, "methodsHash": hash}, err
}
func (s *Server) describe(ctx context.Context, c Call) (any, error) {
	var params struct {
		Method *string `json:"method"`
	}
	_ = json.Unmarshal(c.Params, &params)
	descriptors, _, hash, err := s.visible(ctx, c.Principal)
	if err != nil {
		return nil, err
	}
	if params.Method != nil {
		for _, d := range descriptors {
			if d.Name == *params.Method {
				return map[string]any{"method": d, "errors": s.registry.catalog.ErrorCatalog(), "components": s.registry.catalog.ComponentsJSON()}, nil
			}
		}
		return nil, s.registry.catalog.NewError("method_not_found", "", nil)
	}
	return map[string]any{"methods": descriptors, "methodsHash": hash, "errors": s.registry.catalog.ErrorCatalog(), "components": s.registry.catalog.ComponentsJSON()}, nil
}
func (s *Server) discover(ctx context.Context, c Call) (any, error) {
	descriptors, _, hash, err := s.visible(ctx, c.Principal)
	if err != nil {
		return nil, err
	}
	doc, err := s.registry.catalog.GenerateOpenRPC(descriptors)
	if err != nil {
		return nil, err
	}
	var result map[string]any
	_ = json.Unmarshal(doc, &result)
	result["methodsHash"] = hash
	// Discovery's bounded result contains the version, methods and hash. Full
	// component definitions are available from OpenRPC for generated clients.
	return map[string]any{"openrpc": result["openrpc"], "methods": result["methods"], "methodsHash": hash}, nil
}

// OpenRPC returns a complete generated schema document for this principal.
func (s *Server) OpenRPC(ctx context.Context, by model.PrincipalRef) ([]byte, error) {
	selected, err := s.requestServer(ctx)
	if err != nil {
		return nil, err
	}
	s = selected
	descriptors, _, _, err := s.visible(ctx, by)
	if err != nil {
		return nil, err
	}
	return s.registry.catalog.GenerateOpenRPC(descriptors)
}
