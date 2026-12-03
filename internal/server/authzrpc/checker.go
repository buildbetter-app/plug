package authzrpc

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/buildbetter-app/plugs/internal/api/wire"
	"github.com/buildbetter-app/plugs/internal/core/authz"
	coreevents "github.com/buildbetter-app/plugs/internal/core/events"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/pipeline"
	"github.com/buildbetter-app/plugs/internal/core/port"
	"github.com/buildbetter-app/plugs/internal/core/scopemigration"
	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// Checker is the one host adapter used by both reads and Writer callbacks.
// It never accepts authorization facts from a request; the chain and source
// are fixed at composition time and all source reads use the supplied snapshot.
type Checker struct {
	chain                authz.Chain
	source               FactsSource
	caller               CallerSource
	store                driver.Store
	lease                driver.ActiveLease
	hierarchy            bool
	boundIdentity        service.NodeIdentityBinding
	readPolicyGeneration coreevents.ReadPolicyGeneration
	now                  func() time.Time
	lifecycle            bool
	ontology             *service.Ontology
	// sealed is set when the checker first loads authority facts. After that
	// no rule set can be installed (see InstallRuleSet). Value copies of the
	// checker share it.
	sealed *atomic.Bool
	// typedRules are the separately installed rule sets (InstallRuleSet).
	// Only typed decisions evaluate them, on typedChain; chain stays the
	// exact base chain for every other route.
	typedRules []authz.RuleSet
}

var _ port.Authorizer = (*Checker)(nil)
var _ port.EventContextSource = (*Checker)(nil)

func (c *Checker) callerFor(ctx context.Context, p model.PrincipalRef) (authz.Caller, error) {
	value, err := c.sourceCaller(ctx, p)
	if err != nil {
		return authz.Caller{}, err
	}
	if !samePrincipal(value.Principal, p) {
		return authz.Caller{}, fmt.Errorf("authorization caller source changed the authenticated principal")
	}
	return value, nil
}

func (c *Checker) sourceCaller(ctx context.Context, p model.PrincipalRef) (authz.Caller, error) {
	if c == nil || c.caller == nil {
		return authz.Caller{}, fmt.Errorf("authorization caller source is unavailable")
	}
	return c.caller(ctx, p)
}

func (c *Checker) load(ctx context.Context, snapshot Snapshot, expected authz.Caller) (*slice, error) {
	s, err := c.loadFacts(ctx, snapshot, expected)
	if err != nil {
		return nil, err
	}
	if c.boundIdentity.Unmarked() {
		select {
		case <-c.lease.Lost():
			return nil, fmt.Errorf("authorization lease was lost")
		default:
		}
	} else if c.store != nil {
		r, ok := snapshot.(scopemigration.PolicySnapshot)
		if !ok {
			return nil, driver.ErrUnsupported
		}
		policy, err := scopemigration.PolicyAt(ctx, c.store, r)
		if err != nil {
			return nil, err
		}
		if policy != nil {
			s.scopes = scopeFacts(policy, s.facts)
			s.selected = model.ScopeFromContext(ctx)
		}
	}
	return s, nil
}

func (c *Checker) loadFacts(ctx context.Context, snapshot Snapshot, expected authz.Caller) (*slice, error) {
	if c == nil || c.source == nil || snapshot == nil {
		return nil, fmt.Errorf("authorization snapshot source is unavailable")
	}
	if c.sealed != nil {
		c.sealed.Store(true)
	}
	facts, err := c.source.Load(ctx, snapshot)
	if err != nil {
		return nil, err
	}
	if err := facts.Validate(); err != nil {
		return nil, err
	}
	if facts.Namespace != c.chain.Namespace {
		return nil, fmt.Errorf("authorization facts namespace changed")
	}
	state, err := observeACL(ctx, snapshot, facts.Namespace)
	if err != nil {
		return nil, err
	}
	return &slice{
		snapshot: snapshot, facts: facts, expected: expected,
		authorizationRevision: state.Revision, authorizationBound: true,
	}, nil
}

// BoundAuthorization is one authenticated action/kind/method bound to one
// immutable authority snapshot. Callers explicitly Rebind on a fresh snapshot,
// Writer stage or retry, even when revision values or snapshot pointers agree.
// Its finite filter covers the chain only; host-specific read restrictions and
// a final fresh authority fence remain the trusted caller's responsibility.
type BoundAuthorization struct {
	checker    *Checker
	slice      *slice
	request    *authz.PreparedRequest
	kind       authz.ResourceKind
	method     string
	filterOnce sync.Once
	filter     *authz.PreparedFilter
	filterErr  error
}

// BindAuthorization prepares the real host boundary once for a resource loop.
// Every call reacquires the authenticated caller, owned facts, tracked ACL and
// a new snapshot-local Preparation. It never accepts a request-supplied Caller.
func (c *Checker) BindAuthorization(ctx context.Context, snapshot Snapshot, principal model.PrincipalRef, action authz.Action, kind authz.ResourceKind, method string) (*BoundAuthorization, error) {
	admission, err := authz.PrepareRequest(authz.ListRequest{Caller: authz.Caller{Principal: principal}, Action: action, ResourceKind: kind, Method: method})
	if err != nil {
		return nil, authzError(err)
	}
	// The caller source receives its own copy. Compare its output with the
	// separately owned admission, so mutating a shared sponsor/caveat map cannot
	// replace the authenticated principal while appearing equal to itself.
	caller, err := c.callerFor(ctx, admission.Request().Caller.Principal)
	if err != nil {
		return nil, authzError(err)
	}
	if !samePrincipal(caller.Principal, admission.Request().Caller.Principal) {
		return nil, authzError(fmt.Errorf("authorization caller source changed the authenticated principal"))
	}
	prepared := admission.WithVerification(caller.VerificationID, caller.CapturedEpoch)
	caller = prepared.Request().Caller
	s, err := c.load(ctx, snapshot, caller)
	if err != nil {
		return nil, &model.Error{Message: "authorization facts unavailable", Data: model.ErrorData{Code: "authz_unavailable", Retryable: true}}
	}
	// The expected caller is an owned normalized value too. Equal prepared
	// inputs need no second JSON codec pass during context checks. Other input
	// representations retain the existing exact samePrincipal comparison.
	s.expectedNormalized = true
	return &BoundAuthorization{checker: c, slice: s, request: prepared, kind: kind, method: method}, nil
}

// Rebind always reloads authority, including a new caller-source verification.
// Immutable parsing from the prior binding never carries observations forward.
func (b *BoundAuthorization) Rebind(ctx context.Context, snapshot Snapshot) (*BoundAuthorization, error) {
	if b == nil || b.request == nil || b.checker == nil {
		return nil, &model.Error{Data: model.ErrorData{Code: "authz_unavailable", Retryable: true}}
	}
	r := b.request.Request()
	return b.checker.BindAuthorization(ctx, snapshot, r.Caller.Principal, r.Action, r.ResourceKind, r.Method)
}

// Check evaluates these resource targets without renormalizing their common
// principal/caveats. Per-resource grants, restrictions and source facts remain
// live reads, and custom components retain fresh observation/error behavior.
func (b *BoundAuthorization) Check(ctx context.Context, refs []model.Ref) ([]bool, error) {
	if b == nil || b.request == nil || b.checker == nil || b.slice == nil {
		return nil, &model.Error{Data: model.ErrorData{Code: "authz_unavailable", Retryable: true}}
	}
	resources := make([]authz.Resource, len(refs))
	for i, ref := range refs {
		resources[i] = authz.Resource{Kind: b.kind, Ref: ref}
	}
	checks := b.request.Checks(resources)
	if b.checker.lifecycle && b.kind == authz.Bead && b.method == "bead.close" {
		// The immutable caller binding is shared, but each close target has
		// its own current transition on this exact authority snapshot.
		request := b.request.Request()
		requests := make([]authz.CheckRequest, len(resources))
		for i, resource := range resources {
			requests[i] = authz.CheckRequest{Caller: request.Caller, Action: request.Action, Resource: resource, Method: request.Method}
			if b.slice.scopes != nil && workflowItemRef(resource.Ref) {
				// Provider closes retain their own owner and lifecycle checks.
				// The installed chain still checks this exact resource and method.
				continue
			}
			transition, err := b.checker.closeContext(ctx, b.slice, resource.Ref)
			if err != nil {
				return nil, authzError(err)
			}
			requests[i].Transition = transition
		}
		checks = authz.PrepareChecks(requests)
	}
	decisions, err := b.checker.chain.CheckPrepared(ctx, b.slice, checks)
	if err != nil {
		return nil, authzError(err)
	}
	if len(decisions) != len(refs) {
		return nil, &model.Error{Message: "authorization returned an invalid decision set", Data: model.ErrorData{Code: "authz_unavailable", Retryable: true}}
	}
	allowed := make([]bool, len(refs))
	for i, decision := range decisions {
		allowed[i] = decision.Effect == authz.Allow
	}
	return allowed, nil
}

// Filter seals the same immutable finite chain description once per binding.
// ErrCheckOnly and other compile errors keep their existing typed host mapping.
func (b *BoundAuthorization) Filter() (*authz.PreparedFilter, error) {
	if b == nil || b.request == nil || b.checker == nil {
		return nil, &model.Error{Data: model.ErrorData{Code: "authz_unavailable", Retryable: true}}
	}
	b.filterOnce.Do(func() {
		template, err := b.checker.chain.CompilePrepared(b.request)
		if err == nil {
			b.filter, err = template.Prepare()
		}
		b.filterErr = authzError(err)
	})
	return b.filter, b.filterErr
}

func (c *Checker) decision(ctx context.Context, snapshot Snapshot, principal model.PrincipalRef, action authz.Action, kind authz.ResourceKind, ref model.Ref, method string) (bool, error) {
	allowed, err := c.decisions(ctx, snapshot, principal, action, kind, method, []model.Ref{ref})
	if err != nil {
		return false, err
	}
	return allowed[0], nil
}

// decisions binds one immutable authority snapshot for a resource batch. The
// caller still owns the snapshot lifetime and must rebind on a new request,
// Writer stage or retry. Each resource is evaluated independently by the
// chain, while FactsSource.Load and the ACL observation happen once.
func (c *Checker) decisions(ctx context.Context, snapshot Snapshot, principal model.PrincipalRef, action authz.Action, kind authz.ResourceKind, method string, refs []model.Ref) ([]bool, error) {
	binding, err := c.BindAuthorization(ctx, snapshot, principal, action, kind, method)
	if err != nil {
		return nil, err
	}
	return binding.Check(ctx, refs)
}

// Authorize implements the Writer boundary. Before and after both check the
// stored target through the fixed chain. After additionally applies the
// adopted existing-bead write adapter, so project/parent/ownership changes
// cannot be smuggled through a permitted update. Replay rechecks the current
// chain only and never trusts a receipt as a grant.
func (c *Checker) Authorize(ctx context.Context, stage port.AuthorizationStage, proposal port.ProposedChange, reader port.SnapshotReader) error {
	return c.authorize(ctx, stage, proposal, reader, false)
}

func (c *Checker) authorize(ctx context.Context, stage port.AuthorizationStage, proposal port.ProposedChange, reader port.SnapshotReader, nativeClaim bool) error {
	if proposal.Meta.Scope != nil {
		ctx = model.WithScope(ctx, *proposal.Meta.Scope)
	}
	// Owned-type creates and node.transition are authorized only by explicit
	// typed decisions on the live chain. They never reach the scoped-create,
	// hierarchy, CP7 or lifecycle routes below; every other proposal does.
	if handled, err := c.authorizeTyped(ctx, stage, proposal, reader); handled {
		return err
	}
	for _, ch := range proposal.Changes {
		if _, ok := scopedCreateTarget(ch, proposal.Meta); ok {
			if reader == nil {
				return hierarchyUnavailable()
			}
			return c.authorizeScopeCreates(ctx, stage, proposal, reader)
		}
	}
	heartbeat := proposal.Meta.Method == "bead.heartbeat"
	claimMaintenance := heartbeat || proposal.Meta.Method == "bead.release"
	if claimMaintenance {
		// These protected service seams maintain the caller's existing claim.
		// Only the finite fixed component maps to its existing modify predicate;
		// every other policy and the Writer retain the actual method.
		if proposal.Principal.Kind != "agent" {
			return forbidden("public claim maintenance requires an Agent")
		}
	}
	if c != nil && c.hierarchy && !claimMaintenance {
		switch hierarchyRouteFor(proposal) {
		case hierarchyDirect:
			return c.AuthorizeHierarchy(ctx, stage, proposal, reader)
		case hierarchyLifecycle:
			return c.AuthorizeHierarchyLifecycle(ctx, stage, proposal, reader)
		case hierarchyUnsupported:
			return forbidden("unsupported hierarchy operation composition")
		}
	}
	if reader == nil {
		return &model.Error{Message: "authorization snapshot unavailable", Data: model.ErrorData{Code: "authz_unavailable", Retryable: true}}
	}
	caller, err := c.callerFor(ctx, proposal.Principal)
	if err != nil {
		return authzError(err)
	}
	s, err := c.load(ctx, reader, caller)
	if err != nil {
		return &model.Error{Message: "authorization facts unavailable", Data: model.ErrorData{Code: "authz_unavailable", Retryable: true}}
	}
	sourceSlice, err := sourceAuthorizationSlice(ctx, s, stage, proposal, nativeClaim)
	if err != nil {
		return err
	}
	requests := make([]authz.CheckRequest, 0, len(proposal.Changes)+len(proposal.Expect)+1)
	for _, change := range proposal.Changes {
		requests = append(requests, authz.CheckRequest{Caller: caller, Action: authz.Modify, Resource: authz.Resource{Kind: authz.Bead, Ref: change.Resource.Ref}, Method: proposal.Meta.Method})
	}
	changeCount := len(proposal.Changes)
	for _, expect := range proposal.Expect {
		if err := authz.CanonicalRef(expect.Ref); err != nil {
			return forbidden("invalid expectation target")
		}
		// Expectations disclose the pre-image only as part of an already
		// admitted write. Use the write permit, not a user read permit: CP7
		// agents may write their sponsor's project while user reads are a
		// separate surface.
		requests = append(requests, authz.CheckRequest{Caller: caller, Action: authz.Modify, Resource: authz.Resource{Kind: authz.Bead, Ref: expect.Ref}, Method: proposal.Meta.Method})
	}
	// A permit for the enclosing transaction is not a close permit. Keep
	// both requests so either an outer tx.apply forbid or a per-op close
	// refusal remains authoritative, including receipt replay.
	for _, change := range proposal.Changes {
		if change.Op.Kind == model.OpClose {
			if proposal.Meta.Method != "tx.apply" && proposal.Meta.Method != "bead.close" {
				return forbidden("close operation requires tx.apply")
			}
			requests = append(requests, authz.CheckRequest{Caller: caller, Action: authz.Modify, Resource: authz.Resource{Kind: authz.Bead, Ref: change.Resource.Ref}, Method: "bead.close"})
		}
	}
	if changeCount == 0 {
		if proposal.Meta.Method != "bead.claimNext" {
			return forbidden("authorization requires a concrete resource")
		}
		project, ok := s.workflowProjectRef(proposal.Meta.Project)
		if !ok {
			return forbidden("claimNext project is not authorized")
		}
		// An empty claimNext is a durable null receipt, not a graph write. It
		// still needs Modify on the selected immutable scope, or the legacy
		// registry project for an unmarked request.
		requests = append(requests, authz.CheckRequest{Caller: caller, Action: authz.Modify, Resource: authz.Resource{Kind: authz.Project, Ref: project}, Method: ""})
	}
	chain := c.chain
	if c.lifecycle && !claimMaintenance {
		closeRefs := make(map[model.Ref]bool)
		for _, change := range proposal.Changes {
			if proposal.Meta.Method == "bead.close" || change.Op.Kind == model.OpClose {
				// The existing installed policy binds CloseSlots. An explicit
				// selector has no compatible policy context in this installation;
				// refuse it rather than authorize against a different target.
				if proposal.Meta.TargetStatus != nil || change.Op.Close != nil && change.Op.Close.TargetStatus != nil {
					return forbidden("exact close target is not supported by the installed lifecycle policy")
				}
				switch change.Resource.Kind {
				case "bead":
					closeRefs[change.Resource.Ref] = true
				case "workflow_item":
					// The provider admitted this source operation and the source
					// slice binds its current project/method policy above. Its
					// lifecycle is not an ordinary stored bead's ontology slot.
				default:
					return forbidden("unsupported close resource")
				}
			}
		}
		for i := range requests {
			if closeRefs[requests[i].Resource.Ref] {
				requests[i].Transition, err = c.closeContext(ctx, s, requests[i].Resource.Ref)
				if err != nil {
					return authzError(err)
				}
			}
		}
		// Receipt replay must obtain current transition authority too. The
		// original publication's decision is never a reusable grant.
		if stage == port.AuthorizeReplay {
			for ref := range closeRefs {
				transition, err := c.closeContext(ctx, s, ref)
				if err != nil {
					return authzError(err)
				}
				requests = append(requests, authz.CheckRequest{Caller: caller, Action: authz.Transition, Resource: authz.Resource{Kind: authz.Bead, Ref: ref}, Method: "bead.close", Transition: transition})
			}
		}
	}
	var checkSlice authz.Slice = sourceSlice
	selectedProject := ""
	if (proposal.Meta.Method == "bead.claim" || proposal.Meta.Method == "bead.claimNext") && changeCount == 1 &&
		proposal.Changes[0].Resource.Kind == "bead" && (proposal.Meta.ScopeCommitment != "" || proposal.Meta.Scope != nil) {
		target := proposal.Changes[0].Resource.Ref
		verified, err := pipeline.VerifyClaimMember(ctx, reader, target, proposal.Meta)
		if err != nil {
			return err
		}
		if !verified {
			return forbidden("scoped claim requires a verified member")
		}
		// The proof binds the Writer to the selected cohort. On marked stores
		// the graph-backed slice still supplies all admission and policy facts.
		if s.scopes == nil {
			selectedProject = proposal.Meta.Project
			checkSlice = claimMemberFacts(checkSlice, s, target, selectedProject)
		}
	}
	if claimMaintenance {
		chain = c.claimMaintenanceChain()
		checkSlice = &claimMaintenanceSlice{slice: s, recorded: make(map[authz.Dependency]struct{})}
	}
	decisions, err := chain.Check(ctx, checkSlice, requests)
	if err != nil {
		return authzError(err)
	}
	if len(decisions) != len(requests) {
		return &model.Error{Message: "authorization returned an invalid decision set", Data: model.ErrorData{Code: "authz_unavailable", Retryable: true}}
	}
	for i, decision := range decisions {
		if decision.Effect != authz.Allow {
			return forbidden(strings.Join(decision.Reasons, ","))
		}
		if stage == port.AuthorizeAfter && i < changeCount && !heartbeat && proposal.Changes[i].Resource.Kind == "bead" {
			if err := c.validateExistingWriteInScope(ctx, s, proposal, proposal.Changes[i], caller, selectedProject); err != nil {
				return err
			}
		}
		if heartbeat && i < changeCount {
			// A heartbeat has no proposed graph image. Validate the actual
			// unchanged stored image after membership admission, including on
			// replay. Check the current held lease before the Writer can return
			// a previously published receipt for a now-invalid claim.
			change := proposal.Changes[i]
			rows, err := reader.Get(ctx, []model.Ref{change.Resource.Ref})
			if err != nil {
				return &model.Error{Data: model.ErrorData{Code: "authz_unavailable", Retryable: true}}
			}
			if len(rows) != 1 {
				return forbidden("heartbeat requires an existing authorized bead")
			}
			change.Before, change.After = rows[0].Body, rows[0].Body
			if err := c.validateExistingWriteInScope(ctx, s, proposal, change, caller, ""); err != nil {
				return err
			}
			if err := c.validateHeartbeatClaim(ctx, proposal.Principal, change.Resource.Ref, rows[0]); err != nil {
				return err
			}
		}
	}
	if proof, ok := ctx.Value(claimNextProbeKey{}).(*claimNextProbeAuthority); ok &&
		stage == port.AuthorizeBefore && proposal.Meta.Method == "bead.claimNext" && changeCount == 0 {
		request, err := authz.PrepareRequest(authz.ListRequest{
			Caller: caller, Action: authz.Modify, ResourceKind: authz.Bead, Method: "bead.claimNext",
		})
		if err != nil {
			return authzError(err)
		}
		proof.binding = &BoundAuthorization{checker: c, slice: s, request: request, kind: authz.Bead, method: "bead.claimNext"}
		proof.view = reader.Snapshot()
	}
	return nil
}

func (c *Checker) validateExistingWriteInScope(ctx context.Context, s *slice, proposal port.ProposedChange, change port.Change, caller authz.Caller, selectedProject string) error {
	if change.Before == nil || change.After == nil {
		return forbidden("fixed authorization supports existing bead writes only")
	}
	rows, err := s.snapshot.Get(ctx, []model.Ref{change.Resource.Ref})
	if err != nil {
		return &model.Error{Message: "authorization source unavailable", Data: model.ErrorData{Code: "authz_unavailable", Retryable: true}}
	}
	if len(rows) != 1 {
		return forbidden("bead disappeared during authorization")
	}
	actual, err := recordImage(rows[0], rows[0].Body)
	if err != nil {
		return forbidden("invalid stored bead image")
	}
	before, err := recordImage(rows[0], change.Before)
	if err != nil {
		return forbidden("invalid stored bead image")
	}
	if !reflect.DeepEqual(actual.Body, before.Body) {
		return forbidden("stored bead image changed during authorization")
	}
	after, err := recordImage(rows[0], change.After)
	if err != nil {
		return forbidden("invalid proposed bead image")
	}
	if c.lifecycle && (proposal.Meta.Method == "bead.close" || change.Op.Kind == model.OpClose) {
		if s.scopes != nil {
			current, err := c.closeContext(ctx, s, change.Resource.Ref)
			if err != nil {
				return err
			}
			return validateScopedLifecycleImage(before, after, current, proposal.Principal, caller, change.SetBy)
		}
		return validateLifecycleImage(before, after, proposal.Principal, caller, change.SetBy)
	}
	method := proposal.Meta.Method
	if method == "bead.heartbeat" || method == "bead.release" {
		// The chain already evaluated the actual protected method. This
		// existing-image guard checks only immutable permission assignment;
		// holder, expiry and quiet publication remain Writer responsibilities.
		method = "bead.update"
	}
	if method == "tx.apply" && change.Op.Kind == model.OpClose {
		// Policy already checked both tx.apply and bead.close. This existing
		// image adapter only checks immutable permission-bearing assignment.
		method = "bead.update"
	}
	validate := authz.ValidateBeadWrite
	if s.scopes != nil {
		validate = authz.ValidateScopedBeadWrite
	} else if selectedProject != "" && before.Body != nil && after.Body != nil {
		// Only the legacy validator needs a project assignment. Adapt local
		// decoded copies after proof, without masking a changed assignment.
		_, hadProject := before.Body["project"]
		_, hasProject := after.Body["project"]
		if !hadProject && !hasProject {
			before.Body["project"], after.Body["project"] = selectedProject, selectedProject
		}
	}
	if err := validate(method, before, after, proposal.Principal, caller, []authz.Action{authz.Modify}); err != nil {
		return forbidden(err.Error())
	}
	return nil
}

func recordImage(row driver.Record, raw []byte) (model.Record, error) {
	var body map[string]any
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.UseNumber()
	if err := dec.Decode(&body); err != nil {
		return model.Record{}, err
	}
	return model.Record{Ref: row.Ref, Kind: row.Kind, Revision: row.Revision, Body: body}, nil
}

// EventContext checks the same after-image authorization before publishing
// provenance. It therefore supplies a real chain marker to authorized notices
// rather than accepting a caller or fixture-provided grant annotation.
func (c *Checker) EventContext(ctx context.Context, proposal port.ProposedChange, reader port.SnapshotReader) (port.EventContext, error) {
	if err := c.Authorize(ctx, port.AuthorizeAfter, proposal, reader); err != nil {
		return port.EventContext{}, err
	}
	return port.EventContext{Cause: model.EventCause{Root: proposal.RequestID, Depth: model.Natural64(0), Chain: []string{}}, Chain: []string{"authz/fixed"}}, nil
}

func (c *Checker) readDecision(ctx context.Context, snapshot Snapshot, p model.PrincipalRef, method string, ref model.Ref) (bool, error) {
	action, kind := methodAction(method)
	if method == "history.query" {
		// History is visible only under the current bead read permit. The
		// resource is still the historical bead, never a caller-selected
		// authority or project scope.
		kind = authz.Bead
		method = "bead.get"
	}
	if action != authz.Read {
		return false, fmt.Errorf("method %s is not a read", method)
	}
	return c.decision(ctx, snapshot, p, action, kind, ref, method)
}

func (c *Checker) modifyDecision(ctx context.Context, snapshot Snapshot, p model.PrincipalRef, method string, ref model.Ref) (bool, error) {
	if method == "bead.heartbeat" || method == "bead.release" {
		if p.Kind != "agent" || p.Sponsor == nil || p.Sponsor.Kind != "user" {
			return false, nil
		}
		// The protected claim Writer adapts only its fixed membership rule.
		// Keep other installed policies bound to the actual maintenance verb.
		maintenance := *c
		maintenance.chain = c.claimMaintenanceChain()
		c = &maintenance
	}
	return c.decision(ctx, snapshot, p, authz.Modify, authz.Bead, ref, method)
}

// Visible keeps discovery from advertising methods that the fixed component
// can never permit. Resource-level authorization still happens in the service
// and Writer boundaries, so this is only a non-leaking method inventory.
func (c *Checker) Visible(_ context.Context, p model.PrincipalRef, d wire.MethodDesc) (bool, error) {
	if d.Permission == "none" || d.Name == "server.hello" || strings.HasPrefix(d.Name, "rpc.") {
		return true, nil
	}
	if d.Name == typedTransitionMethod {
		// An explicit typed permit can name a User or a User-sponsored Agent.
		return p.Kind == "user" || p.Kind == "agent" && p.Sponsor != nil && p.Sponsor.Kind == "user", nil
	}
	if d.Name == "gate.attest" {
		// Bound only by the attest host extension. The explicit attest permits
		// name people_idp users (approve) and build_issuer services (ci_pass,
		// ci_fail); the writer still authorizes every call through the chain.
		return p.Kind == "user" || p.Kind == "service", nil
	}
	if d.Permission == "read" {
		return p.Kind == "user", nil
	}
	if d.Permission == "write" {
		switch d.Name {
		case "bead.close", "tx.apply":
			return c.lifecycle && p.Kind == "user", nil
		case "bead.claim", "bead.claimNext", "bead.update", "bead.heartbeat", "bead.release":
			return p.Kind == "agent" && p.Sponsor != nil && p.Sponsor.Kind == "user", nil
		case "x.workflow.invoke":
			return p.Kind == "user" || p.Kind == "agent" && p.Sponsor != nil && p.Sponsor.Kind == "user", nil
		default:
			return false, nil
		}
	}
	return false, nil
}
