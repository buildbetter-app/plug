package authzrpc

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"maps"
	"reflect"
	"strings"

	"github.com/buildbetter-app/plugs/internal/core/authz"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/scopemigration"
	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/internal/plugins/authzfixed"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// readyProjectFilter binds a finite compiled policy to the current project
// facts before the core Ready traversal starts. The returned template remains
// request-bound; each traversal page reloads facts from its own reader and
// retains the existing final authority fence.
func (s *GuardedService) readyProjectFilter(ctx context.Context, by model.PrincipalRef, snapshot Snapshot, project, method string, action authz.Action) (authz.Caller, *slice, authz.FilterTemplate, error) {
	caller, err := s.checker.callerFor(ctx, by)
	if err != nil {
		return authz.Caller{}, nil, authz.FilterTemplate{}, authzError(err)
	}
	authority, err := s.checker.load(ctx, snapshot, caller)
	if err != nil {
		return caller, nil, authz.FilterTemplate{}, &model.Error{Message: "authorization facts unavailable", Data: model.ErrorData{Code: "authz_unavailable", Retryable: true}}
	}
	if _, found := authority.workflowProjectRef(project); !found {
		return caller, authority, authz.FilterTemplate{}, driver.ErrUnsupported
	}
	template, err := s.checker.chain.Compile(authz.ListRequest{Caller: caller, Action: action, ResourceKind: authz.Bead, Method: method})
	if err != nil {
		return caller, authority, authz.FilterTemplate{}, err
	}
	return caller, authority, template, nil
}

// compiledReady is the main-stage guarded finite-policy entry point. The core
// service owns the complete Ready domain traversal and applies this trusted
// predicate before slicing; the fallback below remains available for
// check-only policies and storage adapters without that capability.
func (s *GuardedService) compiledReady(ctx context.Context, by model.PrincipalRef, req service.ReadyRequest) (service.BeadPage, error) {
	readyFilter, compiled, err := s.compiledReadyFilter(ctx, by, req.Project)
	if err != nil {
		return service.BeadPage{}, err
	}
	if !compiled {
		return service.BeadPage{}, driver.ErrUnsupported
	}
	return s.collectReady(ctx, by, req, readyFilter, true)
}

// readyMembershipImage is the semantic source image used by the v2 cursor
// commitment. Parent disclosure and links are intentionally excluded: they
// are projections after membership selection, while source revision, fields,
// workflow plane and identity are the membership inputs.
type readyMembershipImage struct {
	ID            string         `json:"id"`
	Type          string         `json:"type"`
	Project       string         `json:"project"`
	Status        string         `json:"status"`
	Revision      model.Revision `json:"revision"`
	Fields        map[string]any `json:"fields,omitempty"`
	Plane         string         `json:"plane,omitempty"`
	Kind          string         `json:"kind,omitempty"`
	Plugin        string         `json:"plugin,omitempty"`
	WorkflowRunID string         `json:"workflowRunId,omitempty"`
}

func readyMembershipImageOf(item service.Bead) readyMembershipImage {
	return readyMembershipImage{ID: item.ID, Type: item.Type, Project: item.Project, Status: item.Status,
		Revision: item.Revision, Fields: item.Fields, Plane: item.Plane, Kind: item.Kind,
		Plugin: item.Plugin, WorkflowRunID: item.WorkflowRunID}
}

func writeReadyFrame(h interface{ Write([]byte) (int, error) }, value []byte) {
	var size [8]byte
	binary.BigEndian.PutUint64(size[:], uint64(len(value)))
	_, _ = h.Write(size[:])
	_, _ = h.Write(value)
}

func writeReadyCount(h interface{ Write([]byte) (int, error) }, count uint64) {
	var encoded [8]byte
	binary.BigEndian.PutUint64(encoded[:], count)
	_, _ = h.Write(encoded[:])
}

// readyMembershipV2 commits the complete authorized sequence, including the
// compiled rank, identity and workflow tail. The v2 domain marker
// is separate from the legacy length-prefixed digest; old signed cursors keep
// using the latter until their normal expiry.
func readyMembershipV2(items []service.Bead) (string, error) {
	core := sha256.New()
	workflow := make([][]byte, 0)
	var coreCount uint64
	for _, item := range items {
		image, err := json.Marshal(readyMembershipImageOf(item))
		if err != nil {
			return "", err
		}
		if item.Kind == "workflow.item" {
			workflow = append(workflow, image)
			continue
		}
		// Legacy pages signed the integer rank in this position. A declared
		// ordering is bound by the sequence and its complete field images.
		leaf, err := json.Marshal(struct {
			ID    string          `json:"id"`
			Rank  *int            `json:"priority,omitempty"`
			Image json.RawMessage `json:"image"`
		}{ID: item.ID, Rank: item.LegacyReadyRank, Image: image})
		if err != nil {
			return "", err
		}
		writeReadyFrame(core, leaf)
		coreCount++
	}
	coreCommit := sha256.New()
	_, _ = coreCommit.Write([]byte("plug.ready.radix.v2\x00"))
	writeReadyCount(coreCommit, coreCount)
	_, _ = coreCommit.Write([]byte(hex.EncodeToString(core.Sum(nil))))

	membership := sha256.New()
	_, _ = membership.Write([]byte("plug.ready.membership.v2\x00"))
	writeReadyCount(membership, coreCount)
	_, _ = membership.Write([]byte(hex.EncodeToString(coreCommit.Sum(nil))))
	writeReadyCount(membership, uint64(len(workflow)))
	for _, image := range workflow {
		writeReadyFrame(membership, image)
	}
	return "v2:" + hex.EncodeToString(membership.Sum(nil)), nil
}

// indexedScopedReady applies the fixed, project-wide read policy before the
// SQL page or aggregate. Finite reference caveats become SQL predicates.
// Other policies use the per-resource guard. No authorization decision survives a call.
func (s *GuardedService) indexedScopedReady(ctx context.Context, by model.PrincipalRef, req service.ReadyRequest, grouped bool) (service.BeadPage, map[string]int, error) {
	indexed, ok := s.delegate.(interface {
		SelectIndexedScopeReady(context.Context, model.PrincipalRef, service.ReadyRequest, bool, service.ScopeReadyAuthority) (service.BeadPage, map[string]int, error)
	})
	if s.checker == nil {
		return service.BeadPage{}, nil, hierarchyUnavailable()
	}
	chain := s.checker.chain
	_, hasLiveInventory := s.checker.store.(driver.CheckpointGenerationObserver)
	if !ok || !hasLiveInventory || len(chain.Rules) != 1 || len(chain.Links) != 0 || by.Sponsor != nil {
		return service.BeadPage{}, nil, driver.ErrUnsupported
	}
	if _, ok := chain.Rules[0].(*authzfixed.RuleSet); !ok {
		return service.BeadPage{}, nil, driver.ErrUnsupported
	}
	// Own the credential before calling the custom caller source. The source may
	// attach verification data, but it cannot replace the admitted principal.
	request, err := authz.FreezeList(authz.ListRequest{Caller: authz.Caller{Principal: by}, Action: authz.Read, ResourceKind: authz.Bead, Method: "bead.ready"})
	if err != nil {
		return service.BeadPage{}, nil, authzError(err)
	}
	admitted := request.Caller.Principal
	refs, err := indexedReadyRefs(admitted)
	if err != nil {
		return service.BeadPage{}, nil, err
	}
	admittedBytes, err := json.Marshal(admitted)
	if err != nil {
		return service.BeadPage{}, nil, authzError(err)
	}
	caller, err := indexedReadyCaller(ctx, s.checker, admitted, admittedBytes)
	if err != nil {
		return service.BeadPage{}, nil, err
	}

	// Only CP7 Read on Bead is in this chain. The selected scope authorizes
	// the uniform part of the rule. The certified ordinary membership index
	// intersects the exact refs caveat, including a present-empty caveat.
	request.Caller = caller
	request.Caller.Principal.Caveats = nil
	template, err := chain.Compile(request)
	if err != nil {
		return service.BeadPage{}, nil, authzError(err)
	}
	var proof indexedReadyProof
	var revision model.Revision
	page, groups, err := indexed.SelectIndexedScopeReady(ctx, admitted, req, grouped, func(ctx context.Context, r driver.Reader, policy *scopemigration.PolicyView) (bool, []string, error) {
		if policy == nil {
			return false, nil, hierarchyUnavailable()
		}
		cert := policy.ReadyCoverage()
		if string(cert.StoreID) != chain.Namespace.StoreID || cert.Incarnation != chain.Namespace.Incarnation {
			return false, nil, hierarchyUnavailable()
		}
		if refs != nil && !policy.SupportsReadyRefs(req.Scope.Type, req.Scope.Relation) {
			return false, nil, driver.ErrUnsupported
		}
		generation, err := s.indexedReadyGeneration(ctx)
		if err != nil {
			return false, nil, err
		}
		authority, err := s.checker.loadFacts(ctx, r, request.Caller)
		if err != nil {
			return false, nil, hierarchyUnavailable()
		}
		authority.scopes = scopeFacts(policy, authority.facts)
		authority.selected = model.ScopeFromContext(ctx)
		authority.directTarget = true
		authority.certifiedReadyTarget = true
		revision = authority.authorizationRevision
		if pos := req.Position; pos != nil && (!pos.AuthorizationBound || pos.AuthorizationRevision != revision) {
			return false, nil, &model.Error{Data: model.ErrorData{Code: "cursor_invalid", Hint: "authorization facts changed since cursor issuance"}}
		}
		permit, err := template.Match(ctx, authority, authz.Resource{Kind: authz.Bead, Ref: model.RefByID(req.Scope.ID, "0")})
		if err != nil {
			return false, nil, authzError(err)
		}
		proof.generation = generation
		proof.view = r.Snapshot()
		proof.ontology = policy.Ontology.Digest()
		proof.publication = cert.PublicationDigest
		proof.migration = policy.MigrationRevision()
		proof.binding, err = s.checker.readAuthorityBinding(ctx, caller, authority, r)
		return permit && (refs == nil || len(refs) != 0), refs, err
	})
	if err != nil {
		return service.BeadPage{}, nil, err
	}
	if err := s.validateIndexedReady(ctx, admitted, admittedBytes, proof); err != nil {
		return service.BeadPage{}, nil, err
	}
	if page.Next != nil {
		page.Next.AuthorizationRevision = revision
		page.Next.AuthorizationBound = true
	}
	return page, groups, nil
}

// Only the finite refs caveat is eligible for SQL. The frozen principal already
// holds normalized JSON values. Validate the ID arm before dropping workflow
// IDs, which cannot match live ordinary projection rows.
func indexedReadyRefs(by model.PrincipalRef) ([]string, error) {
	if len(by.Caveats) == 0 {
		return nil, nil
	}
	allowed, ok := by.Caveats["refs"].([]any)
	if len(by.Caveats) != 1 || !ok || allowed == nil {
		return nil, driver.ErrUnsupported
	}
	refs := make([]string, 0, len(allowed))
	for _, value := range allowed {
		fields, ok := value.(map[string]any)
		if !ok {
			return nil, driver.ErrUnsupported
		}
		id, ok := fields["id"].(string)
		if !ok {
			return nil, driver.ErrUnsupported
		}
		var branch model.Natural
		if value, present := fields["branch"]; present {
			number, ok := value.(json.Number)
			if !ok || len(fields) != 2 {
				return nil, driver.ErrUnsupported
			}
			branch = model.Natural(number)
		} else if len(fields) != 1 {
			return nil, driver.ErrUnsupported
		}
		if authz.CanonicalRef(model.RefByID(id, branch)) != nil {
			return nil, driver.ErrUnsupported
		}
		if !strings.Contains(id, "/") {
			refs = append(refs, id)
		}
	}
	return refs, nil
}

func indexedReadyCaller(ctx context.Context, c *Checker, admitted model.PrincipalRef, admittedBytes []byte) (authz.Caller, error) {
	// The source can mutate its input. Verify its response against the
	// separately owned admission, and retain only its verification data.
	var owned model.PrincipalRef
	if err := json.Unmarshal(admittedBytes, &owned); err != nil {
		return authz.Caller{}, authzError(err)
	}
	caller, err := c.sourceCaller(ctx, owned)
	if err != nil {
		return authz.Caller{}, authzError(err)
	}
	encoded, err := json.Marshal(caller.Principal)
	if err != nil {
		return authz.Caller{}, hierarchyUnavailable()
	}
	if !bytes.Equal(encoded, admittedBytes) {
		var normalized model.PrincipalRef
		if json.Unmarshal(encoded, &normalized) != nil || !reflect.DeepEqual(normalized, admitted) {
			return authz.Caller{}, hierarchyUnavailable()
		}
	}
	caller.Principal = admitted
	return caller, nil
}

type indexedReadyProof struct {
	view                  driver.View
	ontology, publication string
	migration             model.Revision
	binding               string
	generation            uint64
}

func (s *GuardedService) indexedReadyGeneration(ctx context.Context) (uint64, error) {
	source := s.checker.readPolicyGeneration
	if source == nil {
		if domain, ok := s.delegate.(*service.Service); ok {
			source = domain.ReadPolicyGenerationSource()
		}
	}
	if source == nil {
		return 0, nil
	}
	return source.Current(ctx)
}

// Reload mutable authority and live storage evidence on a fresh reader. The
// same head and incarnation already bind the immutable marker, mapping and
// declaration. Checkpoint-only publications still change the observed inventory.
func (s *GuardedService) validateIndexedReady(ctx context.Context, admitted model.PrincipalRef, admittedBytes []byte, proof indexedReadyProof) error {
	c := s.checker
	if proof.view.At == nil || !proof.view.Branch.IsZero() || proof.binding == "" {
		return hierarchyUnavailable()
	}
	current, _, closeReader, err := s.current(ctx, nil)
	if err != nil {
		return err
	}
	closed := false
	defer func() {
		if !closed {
			closeReader()
		}
	}()
	view := current.Snapshot()
	if view.At == nil || *view.At != *proof.view.At || view.Incarnation != proof.view.Incarnation || view.Branch != proof.view.Branch {
		return hierarchyUnavailable()
	}
	caller, err := indexedReadyCaller(ctx, c, admitted, admittedBytes)
	if err != nil {
		return err
	}
	authority, err := c.loadFacts(ctx, current, caller)
	if err != nil {
		return hierarchyUnavailable()
	}
	reader, ok := current.(driver.EdgePropertyDefinitionReader)
	if !ok {
		return hierarchyUnavailable()
	}
	evidence, err := reader.EdgePropertyDefinitions(ctx, proof.ontology)
	if err != nil || evidence.ObservedInventory == nil || evidence.PublicationDigest != proof.publication ||
		string(evidence.StoreID) != c.chain.Namespace.StoreID || evidence.Incarnation != view.Incarnation ||
		evidence.Revision != *view.At || evidence.OntologyDigest != proof.ontology {
		return hierarchyUnavailable()
	}
	binding, err := c.readAuthorityBindingWithScope(ctx, caller, authority, current, &scopeReadBinding{
		Selected: model.ScopeFromContext(ctx), Inventory: evidence.ObservedInventory,
	})
	if err != nil || binding != proof.binding {
		return hierarchyUnavailable()
	}
	closed = true
	if err := current.Close(); err != nil {
		return hierarchyUnavailable()
	}
	// Linearize the final storage check after releasing the authority reader.
	// A same-head checkpoint commit can be invisible on the pinned reader.
	inventory, ok := c.store.(driver.CheckpointGenerationObserver)
	if !ok {
		return hierarchyUnavailable()
	}
	meta, live, err := inventory.CurrentCheckpointGenerations(ctx)
	if err != nil {
		return hierarchyUnavailable()
	}
	// Property evidence includes synthetic generation-zero entries for absent
	// contributors. The live inventory contains only physical checkpoints.
	expected := maps.Clone(evidence.ObservedInventory)
	maps.DeleteFunc(expected, func(_ string, gen uint64) bool { return gen == 0 })
	if !maps.Equal(live, expected) {
		return hierarchyUnavailable()
	}
	retained, err := meta.HistoryFloor.Compare(proof.migration)
	if err != nil || retained >= 0 || meta.Head != *view.At || meta.Incarnation != view.Incarnation || string(meta.StoreID) != c.chain.Namespace.StoreID {
		return hierarchyUnavailable()
	}
	select {
	case <-c.lease.Lost():
		return &model.Error{Data: model.ErrorData{Code: "busy", Retryable: true, Hint: "active storage lease was lost"}}
	default:
	}
	generation, err := s.indexedReadyGeneration(ctx)
	select {
	case <-c.lease.Lost():
		return &model.Error{Data: model.ErrorData{Code: "busy", Retryable: true, Hint: "active storage lease was lost"}}
	default:
	}
	if err != nil || generation != proof.generation {
		return hierarchyUnavailable()
	}
	return ctx.Err()
}
