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
	"fmt"
	"time"

	"github.com/buildbetter-app/plugs/internal/api/wire"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/presence"
	"github.com/buildbetter-app/plugs/internal/core/principal"
	"github.com/buildbetter-app/plugs/internal/server/authn"
	"github.com/buildbetter-app/plugs/internal/server/authzrpc"
	"github.com/buildbetter-app/plugs/internal/server/rpc"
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
	if err := host.Registry.Register(MethodBegin, e.begin); err != nil {
		return err
	}
	return host.Registry.Register(MethodComplete, e.complete)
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
		return nil, err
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
		return nil, err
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
		return nil, err
	}
	assurance, err := e.service.Complete(ctx, caller, p.ChallengeID, *p.Credential)
	if err != nil {
		return nil, err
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
