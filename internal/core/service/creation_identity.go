package service

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"maps"
	"strings"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/pipeline"
	"github.com/buildbetter-app/plugs/internal/core/port"
	"github.com/buildbetter-app/plugs/internal/core/scopeclosure"
	"github.com/buildbetter-app/plugs/internal/core/scopecoverage"
	"github.com/buildbetter-app/plugs/internal/core/scopemigration"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// NodeIdentityOptions wires the same authenticated format boundary into
// allocation and ordinary edits. The marker and current ontology source
// participate in the Writer's tracked read set.
func NodeIdentityOptions(store driver.Store, hook pipeline.PrefixResolver) []pipeline.Option {
	return nodeIdentityOptions(store, scopemigration.NewIdentityVerifier(store), hook)
}

// NodeIdentityBinding shares the authenticated catalog observation between
// the checker, Writer and service that use the same exclusive lease.
type NodeIdentityBinding struct {
	store            driver.Store
	verifier         *scopemigration.IdentityVerifier
	scopeProjects    *scopemigration.ScopeProjects
	unmarked         bool
	workflowOntology OntologySourceLocator
}

// BindNodeIdentity authenticates the catalog at the head owned by a newly
// acquired lease. Only the offline migration can publish the marker.
// A replacement runtime must bind again, even if it reuses the open store.
func BindNodeIdentity(ctx context.Context, store driver.Store, incarnation string) (NodeIdentityBinding, error) {
	reader, err := store.Read(ctx, driver.View{Incarnation: incarnation})
	if err != nil {
		return NodeIdentityBinding{}, err
	}
	defer reader.Close()
	verifier := scopemigration.NewIdentityVerifier(store)
	epoch, err := verifier.Epoch(ctx, reader)
	if err != nil {
		return NodeIdentityBinding{}, err
	}
	binding := NodeIdentityBinding{store: store, verifier: verifier, unmarked: epoch == nil}
	if epoch != nil {
		binding.workflowOntology = StaticOntologySource(model.RefByID(epoch.Pins.SourceOntologyID, model.Natural64(0)))
		binding.scopeProjects, err = scopemigration.ReadScopeProjects(ctx, reader, epoch)
		if err != nil {
			return NodeIdentityBinding{}, err
		}
	}
	return binding, nil
}

// Unmarked reports whether the lease was bound to a verified absent marker.
func (b NodeIdentityBinding) Unmarked() bool { return b.unmarked }

// WorkflowOntologySource locates the durable declaration authenticated at migration.
func (b NodeIdentityBinding) WorkflowOntologySource() OntologySourceLocator {
	return b.workflowOntology
}

// Options wires the Writer and service to the verifier and routing bound at startup.
func (b NodeIdentityBinding) Options(hook pipeline.PrefixResolver) ([]pipeline.Option, Option) {
	options := nodeIdentityOptions(b.store, b.verifier, hook)
	if b.unmarked {
		options = append(options, pipeline.WithUnmarkedCreationReplay())
	}
	return options, func(s *Service) {
		s.identityVerifier = b.verifier
		s.scopeProjects = b.scopeProjects
		s.unmarkedNodeLease = b.unmarked
	}
}

// ScopeProject bridges a marked public node selector to the adapters' internal
// routing key. The target and its declaration are checked by the pinned query.
func (s *Service) ScopeProject(ctx context.Context, id string) (string, error) {
	enabled, err := s.nodeIdentityEnabled(ctx)
	if err != nil {
		return "", err
	}
	if !enabled {
		return "", failure(model.CodeUnsupported, "typed scopes require a verified migration")
	}
	project, ok := s.scopeProjects.Project(id)
	if !ok {
		return "", failure(model.CodeUnsupported, "scope has no unambiguous routing context")
	}
	return project, nil
}

func nodeIdentityOptions(store driver.Store, verifier *scopemigration.IdentityVerifier, hook pipeline.PrefixResolver) []pipeline.Option {
	return []pipeline.Option{
		pipeline.WithCreationRevision(func(ctx context.Context, r port.SnapshotReader) (model.Revision, error) {
			epoch, err := verifier.Epoch(ctx, r)
			if err != nil || epoch == nil {
				return model.Natural64(0), err
			}
			return model.Natural64(epoch.Revision), nil
		}),
		pipeline.WithIdentityEpoch(func(ctx context.Context, r port.SnapshotReader) (bool, error) {
			epoch, err := verifier.Epoch(ctx, r)
			return epoch != nil, err
		}),
		pipeline.WithMemberPolicy(func(ctx context.Context, r port.SnapshotReader) (pipeline.MemberPolicy, error) {
			view, err := scopemigration.PolicyAt(ctx, store, r)
			if err != nil {
				return nil, scopedPolicyError(err)
			}
			if view == nil {
				return nil, failure(model.CodeUnsupported, "marked node lacks a verified scope policy")
			}
			return writeMemberPolicy{view}, nil
		}),
		pipeline.WithNameEditPolicy(func(ctx context.Context, r port.SnapshotReader, edits []pipeline.NameEdit) error {
			epoch, err := verifier.Epoch(ctx, r)
			if err != nil {
				return err
			}
			if epoch == nil {
				return failure(model.CodeUnsupported, "node name edits require a verified migration")
			}
			snapshot, err := certifiedIdentityCatalog(ctx, r, epoch)
			if err != nil {
				return err
			}
			for _, edit := range edits {
				owner := snapshot.Effective(edit.Overlay).FieldOwner(edit.Type, "title")
				if edit.Changed && owner != "" && owner != edit.Setter {
					return violationsError([]ontology.Violation{{Code: "field_owned", Field: "fields.title", Message: "field may only be written by its owner"}})
				}
			}
			return nil
		}),
		pipeline.WithCreationIdentity(func(ctx context.Context, r port.SnapshotReader, by model.PrincipalRef, op model.CreateOp) (*pipeline.CreateContext, error) {
			epoch, err := verifier.Epoch(ctx, r)
			if err != nil || epoch == nil {
				return nil, err
			}
			return creationIdentity(ctx, store, r, epoch, by, op)
		}, hook),
	}
}

func certifiedIdentityCatalog(ctx context.Context, r port.SnapshotReader, epoch *scopemigration.Commitment) (ontology.Snapshot, error) {
	return identityCatalog(ctx, r, epoch, scopecoverage.VerifyDefinitions)
}

func identityCatalog(ctx context.Context, r port.SnapshotReader, epoch *scopemigration.Commitment, verify func(context.Context, scopecoverage.Reader, driver.Record, ontology.Snapshot) error) (ontology.Snapshot, error) {
	ref := model.RefByID(epoch.Pins.SourceOntologyID, model.Natural64(0))
	rows, err := r.Get(ctx, []model.Ref{ref})
	if err != nil {
		return ontology.Snapshot{}, err
	}
	if len(rows) != 1 || !sameResolvedRef(rows[0].Ref, ref) || rows[0].Kind != "ontology" {
		return ontology.Snapshot{}, failure(model.CodeUnsupported, "cutover ontology is unavailable")
	}
	source, err := DecodeOntologySource(rows[0].Body)
	if err != nil {
		return ontology.Snapshot{}, err
	}
	// Only a protected publication may supply identity policy, even if a
	// replacement source has stripped every declaration that needs an index.
	if source.CoverageRevision == nil || *source.CoverageRevision != rows[0].Revision {
		return ontology.Snapshot{}, failure(model.CodeUnsupported, "identity policy lacks a coverage marker for this ontology revision")
	}
	snapshot, issues := source.Candidate(rows[0].Revision)
	if len(issues) != 0 || snapshot.MigrationRevision() != model.Natural64(epoch.Revision) {
		return ontology.Snapshot{}, failure(model.CodeUnsupported, "identity policy does not match the verified migration revision")
	}
	if err := verify(ctx, r, rows[0], snapshot); err != nil {
		if ctx.Err() != nil {
			return ontology.Snapshot{}, ctx.Err()
		}
		return ontology.Snapshot{}, failure(model.CodeUnsupported, "identity policy lacks a valid installation certificate at ontology revision "+rows[0].Revision.String()+": "+err.Error())
	}
	return snapshot, nil
}

func creationIdentity(ctx context.Context, store driver.Store, r port.SnapshotReader, epoch *scopemigration.Commitment, by model.PrincipalRef, op model.CreateOp) (*pipeline.CreateContext, error) {
	snapshot, err := certifiedIdentityCatalog(ctx, r, epoch)
	if err != nil {
		return nil, err
	}
	effective := snapshot.Effective("")
	var membership *pipeline.CreationMembership
	var scopes []pipeline.CreationScope
	if m := op.Membership; m != nil {
		view, err := scopemigration.PolicyAt(ctx, store, r)
		if err != nil {
			return nil, scopedPolicyError(err)
		}
		if view == nil || view.Ontology.Digest() != snapshot.Digest() || m.Target == nil {
			return nil, failure(model.CodeUnsupported, "scope membership policy is unavailable")
		}
		verified, err := view.ForCreate(ctx, op.Type, *m.Target, m.Relation, m.Properties)
		if err != nil {
			return nil, scopedPolicyError(err)
		}
		name, fields, err := view.TargetFields(ctx, verified.Target.ID)
		if err != nil {
			return nil, err
		}
		properties := make(map[string]any, len(m.Properties))
		for key, raw := range m.Properties {
			decoder := json.NewDecoder(bytes.NewReader(raw))
			decoder.UseNumber()
			var value any
			if err := decoder.Decode(&value); err != nil {
				return nil, err
			}
			properties[key] = value
		}
		membership = &pipeline.CreationMembership{Overlay: verified.Overlay, TargetType: verified.Target.Type, TargetID: verified.Target.ID, Relation: verified.Relation, Kind: verified.Kind, Indexes: verified.Indexes, PolicyNodes: verified.PolicyNodes}
		scopes = []pipeline.CreationScope{{Type: verified.Target.Type, ID: verified.Target.ID, Name: name, Fields: fields, Relation: verified.Relation, Properties: properties}}
		effective = snapshot.Effective(verified.Overlay)
	} else if err := effective.CheckUnscopedCreation(op.Type); err != nil {
		return nil, err
	}
	document := effective.Document()
	name := op.Name
	fields := maps.Clone(op.Fields)
	if value, ok := fields["title"]; ok {
		alias, ok := value.(string)
		if !ok || name != "" && name != alias {
			return nil, failure("invalid_params", "title must match the node name")
		}
		name = alias
		delete(fields, "title")
	}
	if strings.TrimSpace(name) == "" {
		return nil, failure("invalid_params", "a node requires a nonempty name")
	}
	if effective.DeclaresField(op.Type, "title") {
		if fields == nil {
			fields = map[string]any{}
		}
		fields["title"] = name
	}
	fields, problems := effective.CreationFields(op.Type, fields, op.TargetStatus)
	if err := violationsError(problems); err != nil {
		return nil, err
	}
	delete(fields, "title")
	if op.Slug != nil {
		var slug *string
		if err := json.Unmarshal(op.Slug, &slug); err != nil || slug != nil && model.ValidateSlug(*slug) != nil {
			return nil, failure("invalid_params", "invalid node slug")
		}
	}
	proposal := &pipeline.CreateContext{Type: op.Type, Name: name, Principal: by, Fields: fields, OntologyDigest: snapshot.Digest(), Workflow: document.Types[op.Type].Workflow, Scopes: scopes, Membership: membership}
	if policy := document.Allocator; policy != nil {
		proposal.ExpectedResolverID = policy.PrefixResolver
		if policy.DefaultPrefix != nil {
			proposal.GlobalPrefix = *policy.DefaultPrefix
		}
	}
	return proposal, nil
}

func scopedPolicyError(err error) error {
	switch {
	case errors.Is(err, scopeclosure.ErrNotMember), errors.Is(err, driver.ErrNotFound):
		return failure("not_found", "scope or member is unavailable")
	case errors.Is(err, scopeclosure.ErrInvalid), errors.Is(err, scopeclosure.ErrCycle):
		return failure("invalid_params", "scope membership violates the declared relation or target policy")
	case errors.Is(err, scopeclosure.ErrBudget), errors.Is(err, scopeclosure.ErrCoverage):
		return failure(model.CodeUnsupported, "complete scope policy unavailable for this revision")
	default:
		return err
	}
}

type writeMemberPolicy struct{ view *scopemigration.PolicyView }

func (p writeMemberPolicy) ResolveOverlay(ctx context.Context, id string, selector *model.ScopeSelector) (string, []string, error) {
	member, err := p.view.Member(ctx, id, selector)
	return member.Overlay, member.PolicyNodes, scopedPolicyError(err)
}

func (p writeMemberPolicy) CheckRetirement(ctx context.Context, id, typ, overlay, oldStatus, newStatus string, deleted bool) error {
	targetRules := p.view.Ontology.Effective(overlay)
	if !deleted {
		// Only a change of a scope's activity category can affect live edges.
		old, ok := targetRules.Status(oldStatus)
		next, found := targetRules.Status(newStatus)
		if !ok || !found {
			return failure(model.CodeUnsupported, "unknown status in endpoint retirement policy")
		}
		if old.Category == next.Category {
			return nil
		}
		eligible := false
		for _, scope := range targetRules.Document().ScopeTypes {
			if targetRules.AdmitsScopeNode(scope, typ, oldStatus) {
				eligible = true
				break
			}
		}
		if !eligible {
			return nil
		}
	}
	incident, err := p.view.IncidentEdges(ctx, id, model.MaxChangeSetOps)
	if err != nil {
		return scopedPolicyError(err)
	}
	for _, edge := range incident {
		if edge.Archived {
			continue
		}
		if deleted {
			return failure("ontology_guard_failed", "retire or reassign active memberships before deleting this endpoint")
		}
		if edge.Target.ID != id {
			continue
		}
		member, err := p.view.Member(ctx, edge.Source.ID, nil)
		if err != nil {
			return scopedPolicyError(err)
		}
		sourceRules := p.view.Ontology.Effective(member.Overlay)
		rel, ok := sourceRules.ScopeRelation(edge.Relation)
		if !ok || rel.EdgeKind != edge.Kind {
			return failure(model.CodeUnsupported, "membership declaration is unavailable")
		}
		active := false
		for _, key := range rel.TargetScopeTypes {
			scope, ok := sourceRules.ScopeType(key)
			if ok && targetRules.ActiveScope(key, typ, newStatus) && targetRules.AdmitsScopeNode(scope, typ, newStatus) {
				active = true
				break
			}
		}
		if !active {
			return failure("ontology_guard_failed", "retire or reassign active memberships before deactivating this endpoint")
		}
	}
	return nil
}
