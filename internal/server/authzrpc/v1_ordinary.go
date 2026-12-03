package authzrpc

import (
	"context"
	"fmt"

	"github.com/buildbetter-app/plugs/internal/core/authz"
	"github.com/buildbetter-app/plugs/internal/core/gatestate"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology/edition2"
	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/internal/plugins/authzpermits"
	"github.com/buildbetter-app/plugs/internal/server/rpc"
)

// V1OrdinaryExtension is the provisional generalized-ontology V1 host
// extension for the ordinary path. It installs the explicit permit rule set
// next to the fixed CP7 component in the checker's typed decision chain
// (ordinary routes keep the exact base chain) and binds node.transition to
// the guarded service, so every typed action write goes through the
// composition's Writer, checker and receipts. Every member is trusted host
// configuration; nothing here is selectable by a caller.
type V1OrdinaryExtension struct {
	// Permits are the exact permit tuples. Nil installs an empty finite rule
	// set that grants nothing.
	Permits []authzpermits.Tuple
	// Obligations is the obligation hook bound to every node.transition call.
	// Nil binds gatestate.RefuseObligations, so an obligated action refuses
	// with the typed precondition refusal and writes nothing.
	Obligations gatestate.ObligationHook
}

var _ HostExtension = (*V1OrdinaryExtension)(nil)

// BindHost validates the whole configuration and the registry before it
// changes the live chain, then installs the permits and registers
// node.transition. Any error fails the composition.
func (e *V1OrdinaryExtension) BindHost(_ context.Context, b *HostBinding) error {
	if e == nil {
		return fmt.Errorf("authzrpc: nil V1 ordinary extension")
	}
	if b == nil || b.Checker == nil || b.Service == nil || b.Registry == nil {
		return fmt.Errorf("authzrpc: V1 ordinary extension requires a checker, guarded service and registry")
	}
	hook := e.Obligations
	if hook == nil {
		hook = gatestate.RefuseObligations{}
	} else if nilValue(hook) {
		return fmt.Errorf("authzrpc: V1 ordinary obligation hook is nil")
	}
	permits, err := authzpermits.New(b.Namespace, e.Permits)
	if err != nil {
		return fmt.Errorf("authzrpc: V1 ordinary permits: %w", err)
	}
	if _, ok := b.Registry.Catalog().Descriptor(service.NodeTransitionMethod); !ok {
		return fmt.Errorf("authzrpc: %s is not cataloged", service.NodeTransitionMethod)
	}
	for _, bound := range b.Registry.Descriptors() {
		if bound.Name == service.NodeTransitionMethod {
			return fmt.Errorf("authzrpc: %s is already bound", service.NodeTransitionMethod)
		}
	}
	if err := b.Checker.InstallRuleSet(permits); err != nil {
		return err
	}
	return rpc.BindNodeTransition(b.Registry, b.Service, hook)
}

// V1OrdinaryPrincipals names the exact principals and the project scope of
// the provisional V1 permit tuples.
type V1OrdinaryPrincipals struct {
	// Project is the registry Ref of the V1 project in the host's authority
	// facts (authzfixed.Project.Ref).
	Project model.Ref
	// Author creates brief, release and review nodes (the review create is
	// the generated gate of a guarded release create) and dispatches
	// brief/publish and release/deploy.
	Author authzpermits.Principal
	// Approver may attest approve as people_idp on a review gate.
	Approver authzpermits.Principal
	// CI may attest ci_pass and ci_fail as build_issuer on a review gate.
	CI authzpermits.Principal
}

// V1OrdinaryPermits returns the eight explicit V1 permit tuples for the
// types, actions, statements and issuers of the V1 extension document:
// create brief, release and review, transition brief/publish and
// release/deploy for the author; attest review approve/people_idp for the
// approver; attest review ci_pass/build_issuer and ci_fail/build_issuer for
// CI. Each tuple owns its principal copy. An attest permit confers no
// presence, eligibility or decision.
func V1OrdinaryPermits(p V1OrdinaryPrincipals) []authzpermits.Tuple {
	tuple := func(principal authzpermits.Principal, action authz.Action, typ string) authzpermits.Tuple {
		return authzpermits.Tuple{Principal: clonePermitPrincipal(principal), Action: action, Type: typ, Project: p.Project}
	}
	transition := func(typ, action string) authzpermits.Tuple {
		t := tuple(p.Author, authz.Transition, typ)
		t.TransitionAction = action
		return t
	}
	attest := func(principal authzpermits.Principal, statement, issuer string) authzpermits.Tuple {
		t := tuple(principal, authz.Attest, edition2.V1ReviewType)
		t.Statement, t.Issuer = statement, issuer
		return t
	}
	return []authzpermits.Tuple{
		tuple(p.Author, authz.Create, edition2.V1BriefType),
		tuple(p.Author, authz.Create, edition2.V1ReleaseType),
		tuple(p.Author, authz.Create, edition2.V1ReviewType),
		transition(edition2.V1BriefType, edition2.V1PublishAction),
		transition(edition2.V1ReleaseType, edition2.V1DeployAction),
		attest(p.Approver, edition2.V1ApproveStatement, edition2.V1HumanIssuer),
		attest(p.CI, edition2.V1PassStatement, edition2.V1BuildIssuer),
		attest(p.CI, edition2.V1FailStatement, edition2.V1BuildIssuer),
	}
}

func clonePermitPrincipal(p authzpermits.Principal) authzpermits.Principal {
	if p.Sponsor != nil {
		sponsor := clonePermitPrincipal(*p.Sponsor)
		p.Sponsor = &sponsor
	}
	return p
}
