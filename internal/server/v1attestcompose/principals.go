package v1attestcompose

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/gateattest"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/principal"
	"github.com/buildbetter-app/plugs/internal/server/authn"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// ErrNoCredential refuses a resolution when the request context holds no
// issuer-verified credential for the authenticated principal. On a correctly
// composed host this cannot happen: the host's authentication provider
// reports the credential that admitted the request. So it is an internal
// error, not a refusal.
var ErrNoCredential = errors.New("v1attestcompose: no issuer-verified credential for the authenticated principal")

// identityChanged is the inactivity reason of an earlier contributor whose
// credential still resolves to an active caller, but no longer to the
// identity the contribution recorded.
const identityChanged = "identity_changed"

// Principals serves the attest Principals port from the presence leaf's
// protected principal registry (principal.Lookup).
//
// Resolve, Contributor, LockRequests and IdentityLockRequests run before the
// write transaction; Resolve and Contributor read the registry through the
// store. Recheck and Live run inside the transaction and read nothing: they
// only stage commit-time guards (ExpectCheckpoint) at the generations the
// planning read observed, so a registry change in between fails the commit
// with driver.ErrCheckpointConflict.
type Principals struct {
	lookup principal.Lookup
}

var _ gateattest.Principals = (*Principals)(nil)

// NewPrincipals serves the attest principals port from lookup, the host's
// protected principal registry (for example stepup.Extension.Lookup()).
func NewPrincipals(lookup principal.Lookup) (*Principals, error) {
	if nilDependency(lookup) {
		return nil, errors.New("v1attestcompose: the principals adapter needs the principal registry lookup")
	}
	return &Principals{lookup: lookup}, nil
}

func (p *Principals) ready() error {
	if p == nil || nilDependency(p.lookup) {
		return errors.New("v1attestcompose: the principals adapter is not constructed")
	}
	return nil
}

// Resolve resolves the authenticated principal before the write
// transaction. The credential that admitted the request comes from ctx
// (authn.CredentialFor, which answers only for exactly by), never from
// request params. The registry resolves it at now and records the
// generation of every fact that decided it.
//
// A zero-authority caller is Active=false with the registry's reason and a
// nil error. Its Actor is by, the principal the transport admitted, because
// the registry leaves the actor empty when it denies. Storage failures are
// errors.
func (p *Principals) Resolve(ctx context.Context, by model.PrincipalRef, now time.Time) (gateattest.Caller, error) {
	if err := p.ready(); err != nil {
		return gateattest.Caller{}, err
	}
	credential, ok := authn.CredentialFor(ctx, by)
	if !ok {
		return gateattest.Caller{}, ErrNoCredential
	}
	resolved, err := p.lookup.Resolve(ctx, principal.Verified{
		Issuer: credential.Issuer, CredentialID: credential.ID, Subject: credential.Subject,
		Kind: principal.Kind(credential.Kind), ExpiresAt: credential.ExpiresAt, Session: credential.Session,
	}, now)
	if err != nil {
		return gateattest.Caller{}, err
	}
	return toCaller(resolved, by, credential.Session)
}

// LockRequests returns the registry's share read-fact locks on the facts
// that decide caller: its issuer, credential, binding, principal node and,
// for an agent, its sponsor's node.
func (p *Principals) LockRequests(caller gateattest.Caller) ([]driver.LockRequest, error) {
	if err := p.ready(); err != nil {
		return nil, err
	}
	return p.lookup.LockRequests(factCaller(caller.Installation, caller.Issuer, caller.Subject, caller.Kind,
		caller.Principal, caller.Sponsor, caller.CredentialID))
}

// Recheck runs inside tx after Lock and Head and reads nothing. It hands
// the caller to the registry's Recheck, which stages a commit-time guard on
// every observed fact at its observed generation. A caller the registry
// finds inactive, or expired at now, comes back with Active=false and the
// registry's reason and a nil error; nothing is staged then. Otherwise the
// caller comes back unchanged.
func (p *Principals) Recheck(ctx context.Context, tx driver.WriteTx, caller gateattest.Caller, now time.Time) (gateattest.Caller, error) {
	if err := p.ready(); err != nil {
		return gateattest.Caller{}, err
	}
	if _, err := p.lookup.Recheck(ctx, tx, registryCaller(caller), now); err != nil {
		var inactive *principal.InactiveError
		if !errors.As(err, &inactive) {
			return gateattest.Caller{}, err
		}
		if inactive.Reason == "" {
			return gateattest.Caller{}, errors.New("v1attestcompose: the principal registry found the caller inactive without a reason")
		}
		caller.Active = false
		caller.Reason = string(inactive.Reason)
		return caller, nil
	}
	return caller, nil
}

// Contributor resolves an earlier contributor from its persisted identity,
// before the write transaction, through the same registry resolution. The
// identity comes back exactly as given. The contributor is active only when
// its credential still resolves to an active caller with the same core
// identity: installation, issuer, subject, kind, principal node and type,
// actor, sponsor and credential. Record generations are not compared: a
// node or binding rewrite bumps them without removing authority, and a
// removal shows as an inactive resolution.
func (p *Principals) Contributor(ctx context.Context, identity gateattest.Identity, now time.Time) (gateattest.Contributor, error) {
	if err := p.ready(); err != nil {
		return gateattest.Contributor{}, err
	}
	resolved, err := p.lookup.Resolve(ctx, principal.Verified{
		Issuer: identity.Issuer, CredentialID: identity.CredentialID, Subject: identity.Subject,
		Kind: principal.Kind(identity.Kind), ExpiresAt: identity.ExpiresAt,
	}, now)
	if err != nil {
		return gateattest.Contributor{}, err
	}
	contributor := gateattest.Contributor{Identity: identity, Observed: cloneObserved(resolved.Observed)}
	switch {
	case !resolved.Active:
		if resolved.Reason == "" {
			return gateattest.Contributor{}, errors.New("v1attestcompose: the principal registry resolved an inactive contributor without a reason")
		}
		contributor.Reason = string(resolved.Reason)
	case !sameCoreIdentity(identity, resolved):
		contributor.Reason = identityChanged
	default:
		contributor.Active = true
		contributor.ExpiresAt = resolved.ExpiresAt
	}
	return contributor, nil
}

// IdentityLockRequests returns the registry's share read-fact locks on the
// facts that decide an earlier contributor's persisted identity.
func (p *Principals) IdentityLockRequests(identity gateattest.Identity) ([]driver.LockRequest, error) {
	if err := p.ready(); err != nil {
		return nil, err
	}
	return p.lookup.LockRequests(factCaller(identity.Installation, identity.Issuer, identity.Subject, identity.Kind,
		identity.Principal, identity.Sponsor, identity.CredentialID))
}

// Live runs inside tx after Lock and Head and reads nothing. It stages a
// commit-time guard on exactly the facts the contributor's planning
// resolution observed, at their observed generations, and reports whether
// the contribution is still live at now: active and unexpired.
func (p *Principals) Live(ctx context.Context, tx driver.WriteTx, contributor gateattest.Contributor, now time.Time) (bool, error) {
	if err := p.ready(); err != nil {
		return false, err
	}
	guard, ok := tx.(driver.CheckpointGuardTx)
	if !ok || nilDependency(tx) {
		return false, fmt.Errorf("v1attestcompose: the transaction cannot guard checkpoints: %w", driver.ErrUnsupported)
	}
	for _, key := range slices.Sorted(maps.Keys(contributor.Observed)) {
		if err := guard.ExpectCheckpoint(ctx, key, contributor.Observed[key]); err != nil {
			return false, err
		}
	}
	return contributor.Active && now.Before(contributor.ExpiresAt), nil
}

// toCaller maps the registry's resolution of the authenticated principal to
// the attest caller, field by field. session is the issuer session of the
// admitting credential ("" for an API key); the registry's caller has no
// session field. An inactive caller gets by as its actor.
func toCaller(resolved principal.Caller, by model.PrincipalRef, session string) (gateattest.Caller, error) {
	caller := gateattest.Caller{
		Installation:         resolved.Installation,
		Issuer:               resolved.Issuer,
		Subject:              resolved.Subject,
		Kind:                 string(resolved.Kind),
		Principal:            resolved.Principal,
		PrincipalType:        resolved.PrincipalType,
		Actor:                clonePrincipalRef(resolved.Actor),
		SponsorPresent:       resolved.SponsorPresent,
		CredentialID:         resolved.CredentialID,
		CredentialGeneration: resolved.CredentialGeneration,
		BindingGeneration:    resolved.BindingGeneration,
		IssuerGeneration:     resolved.IssuerGeneration,
		NodeGeneration:       resolved.NodeGeneration,
		SponsorGeneration:    resolved.SponsorGeneration,
		SessionGeneration:    resolved.SessionGeneration,
		Session:              session,
		ExpiresAt:            resolved.ExpiresAt,
		MemberOf:             slices.Clone(resolved.MemberOf),
		Active:               resolved.Active,
		Reason:               string(resolved.Reason),
		Observed:             cloneObserved(resolved.Observed),
	}
	if resolved.Sponsor != nil {
		sponsor := clonePrincipalRef(*resolved.Sponsor)
		caller.Sponsor = &sponsor
	}
	if resolved.Fields != nil {
		caller.Fields = make(map[string]gateattest.Scalar, len(resolved.Fields))
		for name, value := range resolved.Fields {
			caller.Fields[name] = gateattest.StringScalar(value)
		}
	}
	if !resolved.Active {
		if resolved.Reason == "" {
			return gateattest.Caller{}, errors.New("v1attestcompose: the principal registry resolved an inactive caller without a reason")
		}
		caller.Actor = clonePrincipalRef(by)
	}
	return caller, nil
}

// registryCaller maps an attest caller back to the registry's caller for
// Recheck. The registry's recheck decides from the identity facts, the
// liveness fields and Observed. The registry's audience and ceiling have no
// attest counterpart and stay empty; fields map back from string scalars,
// the only kind toCaller makes.
func registryCaller(caller gateattest.Caller) principal.Caller {
	out := principal.Caller{
		Installation:         caller.Installation,
		Issuer:               caller.Issuer,
		Subject:              caller.Subject,
		Kind:                 principal.Kind(caller.Kind),
		Principal:            caller.Principal,
		PrincipalType:        caller.PrincipalType,
		Actor:                clonePrincipalRef(caller.Actor),
		SponsorPresent:       caller.SponsorPresent,
		CredentialID:         caller.CredentialID,
		CredentialGeneration: caller.CredentialGeneration,
		BindingGeneration:    caller.BindingGeneration,
		IssuerGeneration:     caller.IssuerGeneration,
		NodeGeneration:       caller.NodeGeneration,
		SponsorGeneration:    caller.SponsorGeneration,
		SessionGeneration:    caller.SessionGeneration,
		ExpiresAt:            caller.ExpiresAt,
		MemberOf:             slices.Clone(caller.MemberOf),
		Active:               caller.Active,
		Reason:               principal.Reason(caller.Reason),
		Observed:             principal.Generations(cloneObserved(caller.Observed)),
	}
	if caller.Sponsor != nil {
		sponsor := clonePrincipalRef(*caller.Sponsor)
		out.Sponsor = &sponsor
	}
	for name, value := range caller.Fields {
		if value.Kind != gateattest.ScalarString {
			continue
		}
		if out.Fields == nil {
			out.Fields = map[string]string{}
		}
		out.Fields[name] = value.Value
	}
	return out
}

// factCaller is the registry caller that names the protected facts of one
// identity: its issuer, credential, binding and principal node and, for an
// agent, its sponsor's node. The registry plans its locks from these.
func factCaller(installation, issuer, subject, kind string, node model.Ref, sponsor *model.PrincipalRef, credentialID string) principal.Caller {
	out := principal.Caller{
		Installation: installation, Issuer: issuer, Subject: subject, Kind: principal.Kind(kind),
		Principal: node, CredentialID: credentialID,
	}
	if sponsor != nil {
		copied := clonePrincipalRef(*sponsor)
		out.Sponsor = &copied
	}
	return out
}

// sameCoreIdentity reports whether an active resolution is still the
// identity a contribution recorded.
func sameCoreIdentity(identity gateattest.Identity, resolved principal.Caller) bool {
	if identity.Installation != resolved.Installation || identity.Issuer != resolved.Issuer ||
		identity.Subject != resolved.Subject || identity.Kind != string(resolved.Kind) ||
		identity.PrincipalType != resolved.PrincipalType || identity.CredentialID != resolved.CredentialID ||
		identity.SponsorPresent != resolved.SponsorPresent {
		return false
	}
	if !sameNode(identity.Principal, resolved.Principal) || !sameBare(identity.Actor, resolved.Actor) {
		return false
	}
	if identity.Sponsor == nil || resolved.Sponsor == nil {
		return identity.Sponsor == nil && resolved.Sponsor == nil
	}
	return sameBare(*identity.Sponsor, *resolved.Sponsor)
}

// sameNode compares two principal node refs, which are branch-zero node IDs
// (a missing branch and an explicit branch 0 are the same node).
func sameNode(a, b model.Ref) bool {
	return a.IsID() && b.IsID() && a.ID == b.ID && a.Branch.IsZero() && b.Branch.IsZero()
}

// sameBare compares the kind and ID of two principals, ignoring sponsor and
// caveats.
func sameBare(a, b model.PrincipalRef) bool {
	return a.Kind == b.Kind && a.ID == b.ID
}

// clonePrincipalRef copies p and its sponsor chain, so a mapped caller
// shares no pointer with its source. Caveats are copied one level deep;
// nil stays nil and empty stays empty.
func clonePrincipalRef(p model.PrincipalRef) model.PrincipalRef {
	out := p
	if p.Sponsor != nil {
		sponsor := clonePrincipalRef(*p.Sponsor)
		out.Sponsor = &sponsor
	}
	out.Caveats = maps.Clone(p.Caveats)
	return out
}

// cloneObserved copies a key-to-generation map; nil stays nil.
func cloneObserved(observed map[string]uint64) map[string]uint64 {
	return maps.Clone(observed)
}
