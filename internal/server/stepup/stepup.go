// Package stepup binds the provisional V1 step-up presence routes,
// auth.stepUp.begin and auth.stepUp.complete, onto the fixed-policy host
// through authzrpc.Config.Extensions.
//
// The executing actor is always the host-bound actor: the transport-admitted
// principal plus the issuer-verified credential that admitted it, re-resolved
// through the protected principal registry. No request field names an actor.
// The WebAuthn relying party and trusted origins are host configuration.
package stepup

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/buildbetter-app/plugs/internal/api/wire"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/presence"
	"github.com/buildbetter-app/plugs/internal/core/principal"
	"github.com/buildbetter-app/plugs/internal/core/publication"
	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/internal/server/authn"
	"github.com/buildbetter-app/plugs/internal/server/authzrpc"
	"github.com/buildbetter-app/plugs/internal/server/rpc"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// Method names bound by this extension.
const (
	MethodBegin    = "auth.stepUp.begin"
	MethodComplete = "auth.stepUp.complete"
)

// Config is trusted composition-root state.
type Config struct {
	Service  *presence.Service
	Registry *principal.Registry
}

// Extension is an authzrpc.HostExtension. It holds no per-request state and
// may be bound to exactly one host.
type Extension struct {
	service  *presence.Service
	registry *principal.Registry
}

var _ authzrpc.HostExtension = (*Extension)(nil)

// New validates the composition.
func New(config Config) (*Extension, error) {
	if config.Service == nil || config.Registry == nil {
		return nil, fmt.Errorf("stepup: presence service and principal registry are required")
	}
	if config.Service.Installation() != config.Registry.Installation() {
		return nil, fmt.Errorf("stepup: presence service and registry serve different installations")
	}
	return &Extension{service: config.Service, registry: config.Registry}, nil
}

// Seam returns the single-use consumption seam for protected writers bound
// on the same host.
func (e *Extension) Seam() presence.Seam { return e.service }

// Lookup returns the protected caller lookup for protected writers bound on
// the same host.
func (e *Extension) Lookup() principal.Lookup { return e.registry }

// BindHost implements authzrpc.HostExtension.
func (e *Extension) BindHost(ctx context.Context, host *authzrpc.HostBinding) error {
	if host == nil || host.Registry == nil || host.Store == nil {
		return fmt.Errorf("stepup: incomplete host binding")
	}
	// Protected presence writes must land on the host's own store and lease;
	// a different or wrapped store would silently bypass it.
	if !e.service.Uses(host.Store, host.Lease) {
		return fmt.Errorf("stepup: the presence service is bound to another store or lease than the host")
	}
	if err := RefuseCoveredStore(ctx, host.Store); err != nil {
		return err
	}
	if err := host.Registry.Register(MethodBegin, e.begin); err != nil {
		return err
	}
	return host.Registry.Register(MethodComplete, e.complete)
}

// ErrCoveredStore refuses composing presence on a store whose protected
// ontology installed, or requires, edge-property storage coverage. The
// principal/ and presence/ checkpoint keys have no registered checkpoint
// owner, so on such a store the first protected write would permanently break
// coverage reads and coverage rebuilds. Registering owners (or moving these
// records out of the checkpoint inventory) is an owner/B0 decision.
var ErrCoveredStore = errors.New("stepup: the store has or requires edge-property coverage; presence checkpoints have no registered checkpoint owner")

// RefuseCoveredStore returns ErrCoveredStore when any protected ontology
// source on the store records installed coverage (coverageRevision) or
// compiles to a snapshot that requires storage coverage. Compositions that
// write principal or presence records before binding the host should call it
// first.
func RefuseCoveredStore(ctx context.Context, store driver.Store) error {
	meta, err := store.Meta(ctx)
	if err != nil {
		return err
	}
	reader, err := store.Read(ctx, driver.View{Incarnation: meta.Incarnation})
	if err != nil {
		return err
	}
	defer reader.Close()
	var cursor *driver.Cursor
	for {
		page, err := reader.Query(ctx, driver.Query{Filter: map[string]any{"kind": "ontology"}, Cursor: cursor, Limit: 1000})
		if err != nil {
			return err
		}
		for _, record := range page.Items {
			source, err := service.DecodeOntologySource(record.Body)
			if err != nil {
				return fmt.Errorf("stepup: cannot classify protected ontology source coverage: %w", err)
			}
			if source.CoverageRevision != nil {
				return ErrCoveredStore
			}
			if snapshot, problems := source.Candidate(record.Revision); len(problems) == 0 && snapshot.RequiresStorageCoverage() {
				return ErrCoveredStore
			}
		}
		if page.NextCursor == nil {
			return nil
		}
		cursor = page.NextCursor
	}
}

// mapError keeps typed refusals and uncertain publications unchanged and
// maps infrastructure failures to their retryable wire classes, so a driver
// sentinel or a context error never crosses the JSON-RPC boundary as
// internal_error.
func (e *Extension) mapError(ctx context.Context, err error) error {
	return MapError(ctx, err, e.service.LeaseLost)
}

// MapError is the step-up error classification. ctx is the request context
// and leaseLost reports whether the serving lease was lost. An untyped error
// raised after the request context ended is busy, because some drivers
// report a cancelled statement without wrapping the context error. Owner
// fence refusals take the class the owner gives the same refusal at
// admission (FenceError).
func MapError(ctx context.Context, err error, leaseLost func() bool) error {
	if err == nil {
		return nil
	}
	if _, unknown := driver.Indeterminate(err); unknown {
		return err
	}
	var failure *model.Error
	if errors.As(err, &failure) {
		return err
	}
	if mapped, ok := FenceError(err); ok {
		return mapped
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return &model.Error{Message: "busy", Data: model.ErrorData{Code: "busy", Hint: "request deadline or cancellation reached; retry"}}
	}
	if code, details, ok := driver.ErrorMapping(err); ok {
		return &model.Error{Message: string(code), Data: model.ErrorData{Code: code, Details: details}}
	}
	if leaseLost != nil && leaseLost() {
		return &model.Error{Message: "lease_not_held", Data: model.ErrorData{Code: "lease_not_held", Hint: "the store lease was lost; retry"}}
	}
	if requestEnded(ctx) {
		return &model.Error{Message: "busy", Data: model.ErrorData{Code: "busy", Hint: "request deadline or cancellation reached; retry"}}
	}
	if errors.Is(err, driver.ErrCheckpointConflict) || errors.Is(err, driver.ErrConflict) {
		return &model.Error{Message: "write_conflict", Data: model.ErrorData{Code: "write_conflict", Hint: "a concurrent protected write changed this state; retry"}}
	}
	return err
}

// requestEnded reports whether the request context was cancelled or its
// deadline has passed. The deadline is checked directly because a driver can
// observe it (and fail a statement) before the context's timer fires.
func requestEnded(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	if ctx.Err() != nil {
		return true
	}
	deadline, ok := ctx.Deadline()
	return ok && !time.Now().Before(deadline)
}

// FenceError maps an owner publication fence refusal that a protected
// step-up commit can meet on a fenced owner host to the typed class the owner
// gives the same refusal at admission (internal/server/owner, Owner.refuse):
//
//   - a stopped key is unauthenticated, and retrying cannot help;
//   - a term that is not open, or admission latched after an uncertain
//     publication, is retryable lease_not_held;
//   - a bounded fence wait that ran out (and the release-side capacity and
//     lifetime refusals) is retryable busy.
//
// publication.ErrTooLarge and publication.ErrInvalid are not mapped: a
// step-up commit cannot meet the release lane's frame size, and ErrInvalid
// reports composition misuse that must not be retried. ok is false for any
// other error.
func FenceError(err error) (error, bool) {
	switch {
	case err == nil:
		return nil, false
	case errors.Is(err, publication.ErrStopped):
		return &model.Error{Message: "credential is stopped", Data: model.ErrorData{Code: "unauthenticated", Hint: "the admitted credential was stopped before the protected commit"}}, true
	case errors.Is(err, publication.ErrNotServing):
		return &model.Error{Message: "owner term is not open", Data: model.ErrorData{Code: "lease_not_held", Hint: "owner term is not open", Retryable: true}}, true
	case errors.Is(err, publication.ErrLatched):
		return &model.Error{Message: "owner admission is latched", Data: model.ErrorData{Code: "lease_not_held", Hint: "owner admission is latched pending reconciliation", Retryable: true}}, true
	case errors.Is(err, publication.ErrTooLarge):
		return nil, false
	case errors.Is(err, publication.ErrDeadline), errors.Is(err, publication.ErrCapacity), errors.Is(err, publication.ErrExpired):
		return &model.Error{Message: "protected commit refused", Data: model.ErrorData{Code: "busy", Hint: "publication fence " + publication.Reason(err) + "; retry", Retryable: true}}, true
	default:
		return nil, false
	}
}

// CallerFor resolves the host-bound caller of an admitted request: the
// transport identity's issuer-verified credential, re-resolved through the
// protected registry, must name exactly the admitted principal.
func CallerFor(ctx context.Context, registry principal.Lookup, now time.Time, by model.PrincipalRef) (principal.Caller, error) {
	credential, ok := authn.CredentialFor(ctx, by)
	if !ok {
		return principal.Caller{}, presence.Refusal(presence.ClassWrong, "actor_unbound")
	}
	verified := principal.Verified{
		Issuer: credential.Issuer, CredentialID: credential.ID, Subject: credential.Subject,
		Kind: principal.Kind(credential.Kind), ExpiresAt: credential.ExpiresAt, Session: credential.Session,
	}
	caller, err := registry.Resolve(ctx, verified, now)
	if err != nil {
		return principal.Caller{}, err
	}
	if !caller.Active {
		return principal.Caller{}, presence.Refusal(presence.ClassWrong, "actor_"+string(caller.Reason))
	}
	if !samePrincipal(caller.Actor, by) {
		return principal.Caller{}, presence.Refusal(presence.ClassWrong, "actor_mismatch")
	}
	return caller, nil
}

func samePrincipal(a, b model.PrincipalRef) bool {
	left, err := json.Marshal(a)
	if err != nil {
		return false
	}
	right, err := json.Marshal(b)
	return err == nil && string(left) == string(right)
}

type beginParams struct {
	Operation struct {
		Method         string          `json:"method"`
		Params         json.RawMessage `json:"params"`
		IdempotencyKey string          `json:"idempotencyKey"`
	} `json:"operation"`
	Scope string     `json:"scope,omitempty"`
	Gate  *gateParam `json:"gate,omitempty"`
	Meta  wire.Meta  `json:"_meta"`
}

type gateParam struct {
	Ref            model.Ref `json:"ref"`
	Epoch          uint64    `json:"epoch"`
	Statement      string    `json:"statement"`
	PolicyDigest   string    `json:"policyDigest"`
	WorkloadDigest string    `json:"workloadDigest"`
}

type beginResult struct {
	ChallengeID   string                  `json:"challengeId"`
	IssuedAt      string                  `json:"issuedAt"`
	ExpiresAt     string                  `json:"expiresAt"`
	PublicKey     presence.RequestOptions `json:"publicKey"`
	Binding       boundRequest            `json:"binding"`
	BindingDigest string                  `json:"bindingDigest"`
}

type boundRequest struct {
	Method         string     `json:"method"`
	ParamsDigest   string     `json:"paramsDigest"`
	ExpectDigest   string     `json:"expectDigest"`
	IdempotencyKey string     `json:"idempotencyKey"`
	Scope          string     `json:"scope,omitempty"`
	Gate           *gateParam `json:"gate,omitempty"`
}

func (e *Extension) begin(ctx context.Context, call rpc.Call) (any, error) {
	var p beginParams
	if err := wire.DecodeInto(call.Params, &p); err != nil {
		return nil, invalidParams("auth.stepUp.begin params are malformed")
	}
	if p.Meta.DryRun {
		return nil, invalidParams("auth.stepUp.begin has no dry run")
	}
	if err := wire.ValidateIdempotencyKey(p.Operation.IdempotencyKey); err != nil {
		return nil, invalidParams("operation.idempotencyKey is not a valid idempotency key")
	}
	caller, err := CallerFor(ctx, e.registry, e.registry.Now(), call.Principal)
	if err != nil {
		return nil, e.mapError(ctx, err)
	}
	request := presence.BeginRequest{
		Method: p.Operation.Method, Params: p.Operation.Params, IdempotencyKey: p.Operation.IdempotencyKey, Scope: p.Scope,
	}
	if p.Gate != nil {
		request.Gate = &presence.GateBinding{Ref: p.Gate.Ref, Epoch: p.Gate.Epoch, Statement: p.Gate.Statement,
			PolicyDigest: p.Gate.PolicyDigest, WorkloadDigest: p.Gate.WorkloadDigest}
	}
	begun, err := e.service.Begin(ctx, caller, request)
	if err != nil {
		return nil, e.mapError(ctx, err)
	}
	bound := boundRequest{
		Method: begun.Binding.Method, ParamsDigest: begun.Binding.ParamsDigest, ExpectDigest: begun.Binding.ExpectDigest,
		IdempotencyKey: begun.Binding.IdempotencyKey, Scope: begun.Binding.Scope,
	}
	if g := begun.Binding.Gate; g != nil {
		bound.Gate = &gateParam{Ref: g.Ref, Epoch: g.Epoch, Statement: g.Statement, PolicyDigest: g.PolicyDigest, WorkloadDigest: g.WorkloadDigest}
	}
	return beginResult{
		ChallengeID: begun.ChallengeID, IssuedAt: stamp(begun.IssuedAt), ExpiresAt: stamp(begun.ExpiresAt),
		PublicKey: begun.Options, Binding: bound, BindingDigest: begun.BindingDigest,
	}, nil
}

type completeParams struct {
	ChallengeID string                      `json:"challengeId"`
	Credential  *presence.AssertionResponse `json:"credential,omitempty"`
	Meta        wire.Meta                   `json:"_meta"`
}

type completeResult struct {
	ChallengeID string         `json:"challengeId"`
	State       string         `json:"state"`
	ConfirmedAt string         `json:"confirmedAt"`
	Assurance   assuranceShape `json:"assurance"`
}

type assuranceShape struct {
	Verifier     string `json:"verifier"`
	CredentialID string `json:"credentialId"`
	SignCount    uint32 `json:"signCount"`
	UserPresent  bool   `json:"userPresent"`
	UserVerified bool   `json:"userVerified"`
	RPID         string `json:"rpId"`
	Origin       string `json:"origin"`
}

func (e *Extension) complete(ctx context.Context, call rpc.Call) (any, error) {
	var p completeParams
	if err := wire.DecodeInto(call.Params, &p); err != nil {
		return nil, invalidParams("auth.stepUp.complete params are malformed")
	}
	if p.Meta.DryRun {
		return nil, invalidParams("auth.stepUp.complete has no dry run")
	}
	if p.ChallengeID == "" {
		return nil, presence.Refusal(presence.ClassMissing, "challenge_absent")
	}
	if p.Credential == nil {
		return nil, presence.Refusal(presence.ClassMissing, "assertion_absent")
	}
	caller, err := CallerFor(ctx, e.registry, e.registry.Now(), call.Principal)
	if err != nil {
		return nil, e.mapError(ctx, err)
	}
	assurance, err := e.service.Complete(ctx, caller, p.ChallengeID, *p.Credential)
	if err != nil {
		return nil, e.mapError(ctx, err)
	}
	return completeResult{
		ChallengeID: p.ChallengeID, State: string(presence.StateConfirmed), ConfirmedAt: stamp(assurance.ConfirmedAt),
		Assurance: assuranceShape{
			Verifier: assurance.Verifier, CredentialID: assurance.CredentialID, SignCount: assurance.SignCount,
			UserPresent: assurance.UserPresent, UserVerified: assurance.UserVerified, RPID: assurance.RPID, Origin: assurance.Origin,
		},
	}, nil
}

func stamp(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }

func invalidParams(hint string) *model.Error {
	return &model.Error{Message: "invalid params", Data: model.ErrorData{Code: "invalid_params", Hint: hint}, NotRetryable: true}
}
