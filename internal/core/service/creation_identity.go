package service

import (
	"context"
	"encoding/json"
	"maps"
	"strings"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/pipeline"
	"github.com/buildbetter-app/plugs/internal/core/port"
	"github.com/buildbetter-app/plugs/internal/core/scopecoverage"
	"github.com/buildbetter-app/plugs/internal/core/scopemigration"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// NodeIdentityOptions wires the same authenticated format boundary into
// allocation and ordinary edits. The marker and current ontology source
// participate in the Writer's tracked read set.
func NodeIdentityOptions(store driver.Store, hook pipeline.PrefixResolver) []pipeline.Option {
	return nodeIdentityOptions(scopemigration.NewIdentityVerifier(store), hook)
}

// BindNodeIdentity authenticates the catalog at the head owned by a newly
// acquired stock lease. Only the offline migration can publish the marker.
// A replacement runtime must bind again, even if it reuses the open store.
func BindNodeIdentity(ctx context.Context, store driver.Store, incarnation string, hook pipeline.PrefixResolver) ([]pipeline.Option, Option, error) {
	reader, err := store.Read(ctx, driver.View{Incarnation: incarnation})
	if err != nil {
		return nil, nil, err
	}
	defer reader.Close()
	verifier := scopemigration.NewIdentityVerifier(store)
	epoch, err := verifier.Epoch(ctx, reader)
	if err != nil {
		return nil, nil, err
	}
	unmarked := epoch == nil
	var routes *scopemigration.ScopeProjects
	options := nodeIdentityOptions(verifier, hook)
	if unmarked {
		options = append(options, pipeline.WithUnmarkedCreationReplay())
	} else {
		routes, err = scopemigration.ReadScopeProjects(ctx, reader, epoch)
		if err != nil {
			return nil, nil, err
		}
	}
	return options, func(s *Service) {
		s.identityVerifier = verifier
		s.scopeProjects = routes
		s.unmarkedNodeLease = unmarked
	}, nil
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

func nodeIdentityOptions(verifier *scopemigration.IdentityVerifier, hook pipeline.PrefixResolver) []pipeline.Option {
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
				owner, uniform := snapshot.UniformFieldOwner(edit.Type, "title")
				if !uniform {
					return failure(model.CodeUnsupported, "editing this node name requires its verified scope to select the title owner")
				}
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
			return creationIdentity(ctx, r, epoch, by, op)
		}, hook),
	}
}

func certifiedIdentityCatalog(ctx context.Context, r port.SnapshotReader, epoch *scopemigration.Commitment) (ontology.Snapshot, error) {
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
	if err := scopecoverage.VerifyDefinitions(ctx, r, rows[0], snapshot); err != nil {
		if ctx.Err() != nil {
			return ontology.Snapshot{}, ctx.Err()
		}
		return ontology.Snapshot{}, failure(model.CodeUnsupported, "identity policy lacks a valid installation certificate at ontology revision "+rows[0].Revision.String()+": "+err.Error())
	}
	return snapshot, nil
}

func creationIdentity(ctx context.Context, r port.SnapshotReader, epoch *scopemigration.Commitment, by model.PrincipalRef, op model.CreateOp) (*pipeline.CreateContext, error) {
	snapshot, err := certifiedIdentityCatalog(ctx, r, epoch)
	if err != nil {
		return nil, err
	}
	effective := snapshot.Effective("")
	document := effective.Document()
	// Until create and membership publish together, the verified scope set
	// for a new node is empty. A required membership must never be invented
	// from an inherited project flag or an unrelated parent.
	if err := effective.CheckUnscopedCreation(op.Type); err != nil {
		return nil, err
	}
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
	proposal := &pipeline.CreateContext{Type: op.Type, Name: name, Principal: by, Fields: fields, OntologyDigest: snapshot.Digest(), Workflow: document.Types[op.Type].Workflow, Scopes: []pipeline.CreationScope{}}
	if policy := document.Allocator; policy != nil {
		proposal.ExpectedResolverID = policy.PrefixResolver
		if policy.DefaultPrefix != nil {
			proposal.GlobalPrefix = *policy.DefaultPrefix
		}
	}
	return proposal, nil
}
