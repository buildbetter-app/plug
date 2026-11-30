// Package events delivers committed changesets through engine-neutral ports.
// It neither writes graph state nor accepts plugin-defined event records.
package events

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/buildbetter-app/plugs/internal/core/model"
)

var (
	ErrCursorInvalid         = errors.New("invalid event cursor")
	ErrHalted                = errors.New("event binding halted")
	ErrStalled               = errors.New("event binding stalled")
	ErrSkipForbidden         = errors.New("event skip requires an audited listener or post failure")
	ErrResourceAuthorization = errors.New("event resource authorization unavailable")
	// ErrNoticeUnavailable suppresses a notice whose pinned source is absent.
	// History/fencing errors must remain errors, never this suppression signal.
	ErrNoticeUnavailable = errors.New("event notice source unavailable")
	// ErrInternalChange advances the existing scan index without publishing a
	// durable event for protected cutover bookkeeping.
	ErrInternalChange = errors.New("internal committed change")
)

type Position struct {
	Incarnation string         `json:"incarnation"`
	Revision    model.Revision `json:"revision"`
	Index       model.Natural  `json:"index"`
}

func (p Position) Validate() error {
	if p.Incarnation == "" || p.Revision.Validate() != nil || p.Index.Validate() != nil || (p.Revision.IsZero() && !p.Index.IsZero()) {
		return ErrCursorInvalid
	}
	return nil
}

type Head struct {
	Incarnation string
	Revision    model.Revision
	Floor       model.Revision
}

// BoundaryError carries no historical record values. A transport can map it to
// a pull error or an obligatory event.gap on a subscription.
type BoundaryError struct {
	Code   string
	From   string
	Head   Head
	Reason string
}

func (e *BoundaryError) Error() string { return e.Code }

// Log.Scan returns complete committed changesets in ascending revision order,
// INCLUDING after.Revision. Implementations reread R via a driver cursor R-1;
// the delivery reader alone discards acknowledged indexes in R. Revision zero
// means the beginning. No log implementation accepts arbitrary event payloads.
type Log interface {
	Head(context.Context) (Head, error)
	Scan(context.Context, Position, int) ([]model.Changeset, error)
}

// Materializer reconstructs images from version history and resolves the
// canonical operation/slot type and provenance. The index is a logical Events
// position for a nonnil plan, and a ChangeRecord position only for legacy nil.
// The reader validates the complete plan before calling this port.
type Materializer interface {
	Materialize(context.Context, model.Changeset, int) (model.DurableEvent, error)
}

// HeadMaterializer binds historical decoding to the same current head used by
// the read. Implementations can keep request-local publication proofs.
type HeadMaterializer interface {
	AtHead(Head) Materializer
}

// ImageValidation checks the original bytes of each side that authorization
// permits the reader to publish. A hidden event cannot disclose image errors.
type ImageValidation func(before, after bool) error

type ReadMaterializer interface {
	MaterializeForRead(context.Context, model.Changeset, int) (model.DurableEvent, ImageValidation, error)
}

// ReadPolicyGeneration samples the host's off-ledger read authority. The host
// must publish every change to grants, policy installation, saved-view access,
// and effective expirations atomically with a fresh, never-reused generation.
// A provider unable to establish a coherent generation returns an error.
type ReadPolicyGeneration func(context.Context) (uint64, error)

// Current withholds host diagnostics that could identify a protected resource.
func (source ReadPolicyGeneration) Current(ctx context.Context) (uint64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if source != nil {
		if generation, err := source(ctx); err == nil {
			return generation, nil
		}
	}
	return 0, &model.Error{Data: model.ErrorData{Code: "authz_unavailable", Hint: "read policy generation is unavailable", Retryable: true}}
}

// StaticReadPolicyGeneration is for hosts with immutable off-ledger authority.
// The caller separately fences all ledger-backed changes with the graph head.
func StaticReadPolicyGeneration(context.Context) (uint64, error) { return 0, nil }

type Visibility struct {
	// A non-nil ActorRefs permits only these IDs in the committed actor's
	// node-valued caveats. Policies can narrow this set at delivery.
	ActorRefs         map[string]bool
	Readable          bool
	PreviouslyVisible bool
	Redacted          bool
	Before            map[string]any
	After             map[string]any
}

// Authorization evaluates CURRENT read permissions, including for old events,
// and returns only images permitted by the active policy. Errors fail closed.
// PreviouslyVisible is supplied by the caller's watch visibility tracker.
type Authorization interface {
	Read(context.Context, model.PrincipalRef, model.DurableEvent) (Visibility, error)
}

// ResourceAuthorization is required for condition notices. Each required
// resource must exist and be currently readable without redacting audit facts.
// Denial/redaction hides the entire notice, including any visibility marker.
// This capability is optional for legacy/ordinary events; absence refuses a
// notice explicitly instead of treating primary-resource access as sufficient.
type ResourceAuthorization interface {
	ReadResource(context.Context, model.PrincipalRef, model.AuditResource) (ResourceVisibility, error)
}

type ResourceVisibility struct {
	Readable bool
	Redacted bool
}

// AllowAll is selected explicitly when no authorization chain is installed.
type AllowAll struct{}

func (AllowAll) Read(_ context.Context, _ model.PrincipalRef, e model.DurableEvent) (Visibility, error) {
	return Visibility{Readable: true, Before: e.Before, After: e.After}, nil
}

func (AllowAll) ReadResource(context.Context, model.PrincipalRef, model.AuditResource) (ResourceVisibility, error) {
	return ResourceVisibility{Readable: true}, nil
}

// ScopeSelector names a declared scope type and an immutable node ID.
type ScopeSelector struct {
	Type string `json:"type"`
	ID   string `json:"id"`
}

func (s ScopeSelector) Validate() error {
	valid := func(v string) bool {
		return v != "" && strings.TrimSpace(v) == v && utf8.ValidString(v) && !strings.ContainsFunc(v, unicode.IsControl)
	}
	if !valid(s.Type) || strings.ContainsAny(s.Type, ". /\\*") || !valid(s.ID) {
		return &model.Error{Data: model.ErrorData{Code: "invalid_params", Hint: "scope requires a type and immutable node ID"}}
	}
	return nil
}

// ScopeMatch reports whether an authorized event belongs to the scope and
// whether its dependency change requires a fresh view snapshot.
type ScopeMatch struct {
	Member bool
	Reset  bool
}

type ScopeMatcher func(context.Context, model.DurableEvent) (ScopeMatch, error)

type admittedScopeKey struct{}

// WithAdmittedScope carries the effective selector installed by the RPC mapper.
func WithAdmittedScope(ctx context.Context, scope ScopeSelector) context.Context {
	return context.WithValue(ctx, admittedScopeKey{}, scope)
}

// EffectiveScope uses the admitted selector when the original request omitted
// it, and verifies that a supplied selector agrees with RPC admission.
func EffectiveScope(ctx context.Context, explicit *ScopeSelector) (*ScopeSelector, error) {
	if scope, ok := ctx.Value(admittedScopeKey{}).(ScopeSelector); ok {
		if explicit != nil && *explicit != (ScopeSelector{}) && *explicit != scope {
			return nil, &model.Error{Data: model.ErrorData{Code: "invalid_params", Hint: "explicit scope conflicts with the admitted scope"}}
		}
		return &scope, nil
	}
	if explicit == nil {
		return nil, nil
	}
	scope := *explicit
	return &scope, nil
}

// ScopeCommitment identifies the relation, closure, visible membership and
// principal-specific authority observations used together by a scope read.
type ScopeCommitment struct {
	RelationDigest      string
	ClosureDigest       string
	MembershipDigest    string
	AuthorizationDigest string
}

func (c ScopeCommitment) Digest() (string, error) {
	for _, value := range []string{c.RelationDigest, c.ClosureDigest, c.MembershipDigest, c.AuthorizationDigest} {
		if strings.TrimSpace(value) == "" {
			return "", fmt.Errorf("incomplete scope commitment: %w", ErrResourceAuthorization)
		}
	}
	raw, _ := json.Marshal(c)
	return model.CanonicalDigest(raw), nil
}

type ScopeRead struct {
	Match      ScopeMatcher
	Commitment ScopeCommitment
}

// ScopeResolver binds a matcher and commitment to the selected ledger head and
// the caller's current scope authorization. The matcher receives projected images.
type ScopeResolver func(context.Context, model.PrincipalRef, ScopeSelector, Head) (ScopeRead, error)

type Filter struct {
	Types     []string `json:"types,omitempty"`
	Resources []string `json:"resources,omitempty"`
	// BeadTypes is an internal view-membership predicate. Types remains the
	// event-type filter used by event.subscribe; keeping the vocabularies
	// separate prevents a view's "issue" type from being mistaken for an
	// event named "issue".
	BeadTypes []string       `json:"beadTypes,omitempty"`
	Scope     *ScopeSelector `json:"scope,omitempty"`
}

// ViewBinding is the checkpoint compiled by the real view service for a
// view.watch subscription. The event/watch layer consumes only this bounded
// membership filter and its cursor generations; it never reconstructs a view
// definition or invents an authorization decision.
type ViewBinding struct {
	Filter        Filter
	Ontology      model.Revision
	PolicyVersion string
	Incarnation   string
	Projection    *ProjectionStatus
}

// ViewResolver is the narrow seam between the view service and the watch
// manager. A resolver must authorize the saved view and return an exact
// event-reader membership filter or an explicit refusal.
// ScopedViewResolver preserves the original interface for unscoped callers.
type ScopedViewResolver interface {
	WatchBindingForScope(context.Context, model.PrincipalRef, string, *ScopeSelector) (ViewBinding, error)
}

type ViewResolver interface {
	WatchBinding(context.Context, model.PrincipalRef, string) (ViewBinding, error)
}

func contains(values []string, value string) bool {
	for _, candidate := range values {
		if candidate == value {
			return true
		}
	}
	return false
}
func (f Filter) accepts(e model.Event) bool {
	if e.Control != nil {
		return e.Control.Type == model.EventGap || len(f.Types) == 0 || contains(f.Types, string(e.Control.Type))
	}
	if len(f.Types) != 0 && !contains(f.Types, string(e.Durable.Type)) {
		return false
	}
	if len(f.Resources) != 0 && !contains(f.Resources, e.Durable.Resource) {
		return false
	}
	if len(f.BeadTypes) != 0 {
		image := e.Durable.After
		if image == nil {
			image = e.Durable.Before
		}
		typ, _ := image["type"].(string)
		if IsScopeEdgeEvent(*e.Durable) {
			source, _ := image["source"].(map[string]any)
			typ, _ = source["type"].(string)
		}
		if !contains(f.BeadTypes, typ) {
			return false
		}
	}
	return true
}

type Class string

const (
	Post       Class = "post"
	Listener   Class = "listener"
	Projection Class = "projection"
)

type DeliveryKey struct {
	Position
	Binding string `json:"binding"`
}

// String uses length-prefixed JSON strings, so binding/resource delimiters
// cannot collide. Revision/index spellings are canonical across retries.
func (k DeliveryKey) String() string {
	return fmt.Sprintf("%q/%s/%s/%q", k.Incarnation, k.Revision.String(), k.Index.String(), k.Binding)
}

type Failure struct {
	Key        DeliveryKey `json:"key"`
	Attempts   uint64      `json:"attempts"`
	FirstAt    time.Time   `json:"firstAt"`
	DeadLetter bool        `json:"deadLetter"`
	Reason     string      `json:"reason"`
}

type SkipAudit struct {
	Key       DeliveryKey        `json:"key"`
	Principal model.PrincipalRef `json:"principal"`
	Reason    string             `json:"reason"`
	At        time.Time          `json:"at"`
}

// State retains delivery metadata only, never before/after images. Failure and
// skip audit records live in the same lease-fenced CAS as the checkpoint.
type State struct {
	Position           Position       `json:"position"`
	Class              Class          `json:"class"`
	Failure            *Failure       `json:"failure,omitempty"`
	Halted             bool           `json:"halted,omitempty"`
	Stalled            bool           `json:"stalled,omitempty"`
	Skips              []SkipAudit    `json:"skips,omitempty"`
	LagAcceptedThrough model.Revision `json:"lagAcceptedThrough,omitempty"`
}

// DecodeCheckpoint decodes a stored event subscription position and retry
// disposition. Event subscriptions own this payload; it cannot carry graph
// nodes or relation facts.
func DecodeCheckpoint(binding string, payload []byte) (State, error) {
	var state State
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&state); err != nil {
		return state, fmt.Errorf("invalid persisted event checkpoint: %w", err)
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return state, fmt.Errorf("invalid trailing checkpoint data")
	}
	if err := state.Position.Validate(); err != nil {
		return state, err
	}
	if state.Failure != nil && (state.Failure.Key.Binding != binding || state.Failure.Key.Validate() != nil || state.Failure.Attempts == 0) {
		return state, fmt.Errorf("invalid persisted event failure")
	}
	return state, nil
}

// ProjectionResume is the operator-facing continuation point for a failed
// or stalled projection. It is deliberately a tuple rather than a signed
// event cursor: projection repair/replay is owned by the dispatcher, while
// views and watches only report the durable checkpoint they observed.
type ProjectionResume struct {
	Position           Position       `json:"position"`
	LagAcceptedThrough model.Revision `json:"lagAcceptedThrough,omitempty"`
}

// ProjectionStatus is the read-only projection metadata consumed by views and
// watches. BUILD-15's durable checkpoint adapter implements the reader below;
// this package does not own registration, replay, stall transitions, or
// resume writes.
type ProjectionStatus struct {
	Binding            string            `json:"binding"`
	Position           Position          `json:"checkpoint"`
	Failure            *Failure          `json:"failure,omitempty"`
	Halted             bool              `json:"halted,omitempty"`
	Stalled            bool              `json:"stalled,omitempty"`
	LagAcceptedThrough model.Revision    `json:"lagAcceptedThrough,omitempty"`
	Resume             *ProjectionResume `json:"resume,omitempty"`
}

// ProjectionStatusReader is a narrow, durable status port. Implementations
// must read persisted checkpoint state, never a process-local dispatcher map.
type ProjectionStatusReader interface {
	Status(context.Context, string) (ProjectionStatus, error)
}

// ProjectionStatusSource is an expressive alias for composition roots that
// expose the same checkpoint-backed port under a source-oriented name.
type ProjectionStatusSource = ProjectionStatusReader

// NormalizeProjectionStatus copies a status and makes the repair checkpoint
// explicit whenever a projection is halted, stalled, or has a recorded
// failure. An empty checkpoint is valid for a projection that has not run.
func NormalizeProjectionStatus(status ProjectionStatus, binding string) ProjectionStatus {
	if status.Binding == "" {
		status.Binding = binding
	}
	if status.Binding == "" {
		status.Binding = "core"
	}
	status.Failure = cloneFailure(status.Failure)
	if status.Resume == nil && (status.Halted || status.Stalled || status.Failure != nil) {
		status.Resume = &ProjectionResume{Position: status.Position, LagAcceptedThrough: status.LagAcceptedThrough}
	} else if status.Resume != nil {
		resume := *status.Resume
		status.Resume = &resume
	}
	return status
}

func cloneFailure(failure *Failure) *Failure {
	if failure == nil {
		return nil
	}
	copy := *failure
	return &copy
}

// Checkpoints must be backed by driver metadata. Missing capability is an
// error, never a request to substitute a map in the dispatcher.
type Checkpoints interface {
	Load(context.Context, string) (State, uint64, error)
	Save(context.Context, string, uint64, State) (uint64, error)
}

// Active closes when the active storage lease is lost. Save must additionally
// check that epoch atomically in storage: this signal alone is not fencing.
type Active interface{ Lost() <-chan struct{} }

type Delivery struct {
	Key       DeliveryKey
	Event     model.Event
	Partition string
	Late      bool
}
type ChangeDelivery struct {
	Incarnation string
	Revision    model.Revision
	Events      []Delivery
	Late        bool
}
type Handler interface {
	Deliver(context.Context, Delivery) error
}
type Projector interface {
	Apply(context.Context, ChangeDelivery) error
}

type Notice struct {
	Binding string
	Class   Class
	Reason  string
	Failure *Failure
}

// Observer connects alerts and per-binding breaker accounting to the host.
type Observer interface{ Notify(context.Context, Notice) }
