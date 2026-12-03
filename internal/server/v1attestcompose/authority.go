package v1attestcompose

import (
	"context"
	"errors"
	"fmt"

	"github.com/buildbetter-app/plugs/internal/core/authz"
	"github.com/buildbetter-app/plugs/internal/core/gateattest"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/internal/server/authzrpc"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// chainMarker is the authorization chain marker the authzrpc checker
// records on the writes it authorizes (Checker.EventContext).
const chainMarker = "authz/fixed"

// ErrMarkedAuthority refuses a store that carries a scope migration marker.
// On a marked store the checker may load a scope policy per decision, which
// this adapter does not reproduce, so it serves only an unmarked authority.
var ErrMarkedAuthority = errors.New("v1attestcompose: the attest authority adapter serves only an unmarked authority, and this store carries a scope migration marker")

// AuthorityConfig is the trusted host state the attest authority decides
// with. Facts and Caller must be the very values given to
// authzrpc.Config.Facts and authzrpc.Config.Caller, so the adapter loads the
// same authority facts and binds the same caller as the checker.
type AuthorityConfig struct {
	// Checker is the host checker (HostBinding.Checker or
	// Composition.Checker). Its typed chain, Checker.Chain(), is read at
	// every decision, so rule sets installed later are included.
	Checker *authzrpc.Checker
	// Facts is the host's authority facts source.
	Facts authzrpc.FactsSource
	// Caller is the host's caller source. Nil selects
	// authzrpc.DefaultCallerSource(1), exactly as the checker does.
	Caller authzrpc.CallerSource
	// Namespace is the host's authorization namespace (HostBinding.Namespace).
	Namespace authz.Namespace
	// Store is the host store. It is read once, at construction, to bind the
	// node identity and refuse a marked authority.
	Store driver.Store
	// Lease is the host lease. A lost lease refuses every decision.
	Lease driver.ActiveLease
}

// Authority serves the attest Authority port through the real authorization
// chain. Permit is one authz.Attest decision on the checker's typed chain
// (the fixed CP7 component followed by the installed rule sets, so the
// explicit authzpermits attest tuples decide and CP7 alone refuses). Visible
// is the checker's own bead.get read decision on the gate. Both run on the
// writer's pinned planning snapshot, never inside a write transaction, and
// every key they read becomes the decision's fence.
//
// The checker exports no typed decision on its own slice, so the adapter
// evaluates the chain with a slice built from the host's facts and caller
// sources that behaves like the checker's slice on an unmarked authority
// (request R1 replaces it with a checker method).
type Authority struct {
	checker   *authzrpc.Checker
	facts     authzrpc.FactsSource
	caller    authzrpc.CallerSource
	namespace authz.Namespace
	lease     driver.ActiveLease
}

var _ gateattest.Authority = (*Authority)(nil)

// NewAuthority binds the store's node identity once and returns the
// authority adapter. It refuses a missing checker, facts source, store or
// lease, an invalid namespace or one that is not the checker's, and a
// marked store (ErrMarkedAuthority).
func NewAuthority(ctx context.Context, config AuthorityConfig) (*Authority, error) {
	if config.Checker == nil || nilDependency(config.Facts) || nilDependency(config.Lease) {
		return nil, errors.New("v1attestcompose: the authority adapter needs the host checker, facts source and lease")
	}
	unmarked, err := unmarkedAuthority(ctx, config.Store)
	if err != nil {
		return nil, err
	}
	return newAuthority(config.Checker, config.Facts, config.Caller, config.Namespace, config.Lease, unmarked)
}

// unmarkedAuthority reports whether store carries no scope migration
// marker, the same node identity binding the checker makes at
// construction. It reads the store and must run before any transaction.
func unmarkedAuthority(ctx context.Context, store driver.Store) (bool, error) {
	if nilDependency(store) {
		return false, errors.New("v1attestcompose: the authority adapter needs the host store")
	}
	meta, err := store.Meta(ctx)
	if err != nil {
		return false, fmt.Errorf("v1attestcompose: read the store meta: %w", err)
	}
	identity, err := service.BindNodeIdentity(ctx, store, meta.Incarnation)
	if err != nil {
		return false, fmt.Errorf("v1attestcompose: bind the store's node identity: %w", err)
	}
	return identity.Unmarked(), nil
}

// newAuthority builds the adapter from host values without reading the
// store; unmarked is the result of unmarkedAuthority for the host store.
func newAuthority(checker *authzrpc.Checker, facts authzrpc.FactsSource, caller authzrpc.CallerSource, namespace authz.Namespace, lease driver.ActiveLease, unmarked bool) (*Authority, error) {
	if checker == nil || nilDependency(facts) || nilDependency(lease) {
		return nil, errors.New("v1attestcompose: the authority adapter needs the host checker, facts source and lease")
	}
	if err := namespace.Validate(); err != nil {
		return nil, fmt.Errorf("v1attestcompose: invalid authorization namespace: %w", err)
	}
	if checker.Chain().Namespace != namespace {
		return nil, errors.New("v1attestcompose: the authorization namespace is not the checker's namespace")
	}
	if !unmarked {
		return nil, ErrMarkedAuthority
	}
	if caller == nil {
		caller = authzrpc.DefaultCallerSource(model.Natural64(1))
	}
	return &Authority{checker: checker, facts: facts, caller: caller, namespace: namespace, lease: lease}, nil
}

// Decide answers one attest decision on the writer's planning snapshot:
//  1. a lost lease refuses with authz_unavailable;
//  2. the host caller source binds the caller, which must keep the
//     authenticated principal;
//  3. the host facts source loads the authority facts, which must validate
//     and keep the namespace, and the ACL read fact is observed;
//  4. the gate's stored project name resolves through the registry; an
//     unknown or inactive project permits nothing;
//  5. one authz.Attest request for the gate, its type, project, statement
//     and issuer runs on Checker.Chain();
//  6. the checker's bead.get decision on the gate gives Visible;
//  7. every key read on the way is the fence, sorted and duplicate-free.
//
// Source failures are authz_unavailable (retryable); chain errors keep the
// checker's typed mapping.
func (a *Authority) Decide(ctx context.Context, snapshot driver.Reader, by model.PrincipalRef, target gateattest.AttestTarget) (gateattest.AuthorityDecision, error) {
	if a == nil || a.checker == nil || a.caller == nil || nilDependency(a.facts) || nilDependency(a.lease) {
		return gateattest.AuthorityDecision{}, errors.New("v1attestcompose: the authority adapter is not constructed")
	}
	if nilDependency(snapshot) {
		return gateattest.AuthorityDecision{}, unavailableAuthority("authorization snapshot unavailable")
	}
	select {
	case <-a.lease.Lost():
		return gateattest.AuthorityDecision{}, unavailableAuthority("authorization lease was lost")
	default:
	}
	rec := newRecordingSnapshot(snapshot)
	caller, err := a.caller(ctx, by)
	if err != nil {
		return gateattest.AuthorityDecision{}, unavailableAuthority("authorization caller unavailable")
	}
	if !samePrincipal(caller.Principal, by) {
		return gateattest.AuthorityDecision{}, errors.New("v1attestcompose: the authorization caller source changed the authenticated principal")
	}
	facts, err := a.facts.Load(ctx, rec)
	if err != nil {
		return gateattest.AuthorityDecision{}, unavailableAuthority("authorization facts unavailable")
	}
	if facts.Validate() != nil || facts.Namespace != a.namespace {
		return gateattest.AuthorityDecision{}, unavailableAuthority("authorization facts unavailable")
	}
	if err := observeAuthorityACL(ctx, rec, a.namespace); err != nil {
		return gateattest.AuthorityDecision{}, unavailableAuthority("authorization facts unavailable")
	}
	slice := &attestSlice{snapshot: rec, facts: facts, expected: caller}
	permit := false
	if project, usable := slice.registryProject(target.Project); usable {
		decisions, err := a.checker.Chain().Check(ctx, slice, []authz.CheckRequest{{
			Caller: caller, Action: authz.Attest, Resource: authz.Resource{Kind: authz.Bead, Ref: target.Gate}, Method: gateattest.Method,
			Typed: authz.TypedContext{Type: target.GateType, Project: project, Statement: target.Statement, Issuer: target.Issuer},
		}})
		if err != nil {
			return gateattest.AuthorityDecision{}, chainFailure(err)
		}
		if len(decisions) != 1 {
			return gateattest.AuthorityDecision{}, unavailableAuthority("authorization returned an invalid decision set")
		}
		permit = decisions[0].Effect == authz.Allow
	}
	bound, err := a.checker.BindAuthorization(ctx, rec, by, authz.Read, authz.Bead, "bead.get")
	if err != nil {
		return gateattest.AuthorityDecision{}, err
	}
	visible, err := bound.Check(ctx, []model.Ref{target.Gate})
	if err != nil {
		return gateattest.AuthorityDecision{}, err
	}
	if len(visible) != 1 {
		return gateattest.AuthorityDecision{}, unavailableAuthority("authorization returned an invalid decision set")
	}
	fence, err := rec.Keys()
	if err != nil {
		return gateattest.AuthorityDecision{}, err
	}
	return gateattest.AuthorityDecision{Permit: permit, Visible: visible[0], Fence: fence, Chain: []string{chainMarker}}, nil
}

// observeAuthorityACL joins the namespace's ACL read fact to the fence, as
// the checker does after loading facts.
func observeAuthorityACL(ctx context.Context, snapshot *recordingSnapshot, namespace authz.Namespace) error {
	fact, err := driver.NewReadFact(authz.ACLDependency(namespace).Key)
	if err != nil {
		return err
	}
	states, err := snapshot.Observe(ctx, []driver.LockKey{{Kind: driver.LockReadFact, Fact: fact}})
	if err != nil {
		return err
	}
	if len(states) != 1 {
		return errors.New("v1attestcompose: the ACL observation was incomplete")
	}
	return nil
}

// unavailableAuthority is the retryable authz_unavailable refusal the
// checker returns when its authority sources fail.
func unavailableAuthority(message string) error {
	return &model.Error{Message: message, Data: model.ErrorData{Code: "authz_unavailable", Retryable: true}}
}

// chainFailure maps a chain error exactly as the checker maps it:
// authz_unavailable stays retryable, authz_not_installed keeps its code,
// and any other error passes through.
func chainFailure(err error) error {
	var failure *authz.Error
	if errors.As(err, &failure) {
		switch failure.Code {
		case "authz_unavailable":
			return &model.Error{Message: failure.Error(), Data: model.ErrorData{Code: "authz_unavailable", Retryable: true}}
		case "authz_not_installed":
			return &model.Error{Message: failure.Error(), Data: model.ErrorData{Code: "authz_not_installed"}}
		}
	}
	return err
}
