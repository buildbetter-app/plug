package ontologyops

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"

	"github.com/buildbetter-app/plugs/internal/core/checkpointmeta"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/pipeline"
	"github.com/buildbetter-app/plugs/internal/core/scopeclosure"
	"github.com/buildbetter-app/plugs/internal/core/scopecoverage"
	"github.com/buildbetter-app/plugs/internal/core/scopemigration"
	"github.com/buildbetter-app/plugs/internal/core/scopeprojection"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/buildbetter-app/plugs/plugins/workflow"
)

// SourceAdmission obtains the verified binding of the currently installed
// workflow. A nil result is permitted only for the ordinary workflow; the
// scanner proves that the same pinned store has no source import marker.
type SourceAdmission func(context.Context) (*workflow.ScopeSourceAdmission, error)

// NewCoverageBuilder binds the online planner and Writer to one host-owned
// complete checkpoint inventory. An unknown namespace has no relation decoder
// and cannot silently disappear from either the build or its commit fence.
func NewCoverageBuilder(store driver.Store, admission SourceAdmission) pipeline.ProtectedCoverageBuilder {
	return func(ctx context.Context, req pipeline.ProtectedApplyRequest) (*scopecoverage.Publication, error) {
		capability, ok := store.(driver.CheckpointInventoryStore)
		if !ok || admission == nil {
			return nil, driver.ErrUnsupported
		}
		meta, err := store.Meta(ctx)
		if err != nil {
			return nil, err
		}
		if meta.Head != req.BaseRevision {
			return nil, failure("ontology_plan_stale", "graph head changed during inventory")
		}
		head := driver.CoreSnapshotExpectation{StoreID: meta.StoreID, Incarnation: meta.Incarnation, Head: meta.Head}
		inv, err := capability.ReadCheckpointInventory(ctx, driver.View{Incarnation: meta.Incarnation, At: &meta.Head})
		if err != nil {
			return nil, err
		}
		defer inv.Close()
		if _, ok := inv.(driver.EdgePropertyIndexReader); !ok {
			return nil, driver.ErrUnsupported
		}
		bound, err := admission(ctx)
		if err != nil {
			return nil, err
		}
		provider, err := workflow.ScanScopeCheckpoint(ctx, inv, head, bound)
		if err != nil {
			return nil, err
		}
		sourcesByOwner, err := CheckpointSources(ctx, inv, provider.Namespace)
		if err != nil {
			return nil, err
		}
		stored, err := inv.Get(ctx, []model.Ref{req.Source.Ref})
		if err != nil {
			return nil, err
		}
		if len(stored) != 1 || stored[0].Kind != "ontology" || !sameRef(stored[0].Ref, req.Source.Ref) || stored[0].Revision != req.Source.FromRevision || !bytes.Equal(stored[0].Body, req.Source.Before) {
			return nil, failure("ontology_plan_stale", "protected inventory source changed")
		}
		source, err := ontology.DecodeSource(req.Source.After)
		if err != nil {
			return nil, err
		}
		n, err := head.Head.Uint64()
		if err != nil || n == ^uint64(0) {
			return nil, driver.ErrUnsupported
		}
		revision := model.Natural64(n + 1)
		snap, problems := source.Candidate(revision)
		if len(problems) != 0 {
			return nil, failure("invalid_params", "invalid protected source for inventory")
		}
		records, err := projectedRecords(ctx, inv, req.Rows, revision)
		if err != nil {
			return nil, err
		}
		marker, err := inv.Get(ctx, []model.Ref{{ID: scopemigration.MarkerID}})
		if err != nil {
			return nil, err
		}
		var sources, targets, sealed map[string]string
		if len(marker) != 0 {
			old, err := ontology.DecodeSource(req.Source.Before)
			if err != nil {
				return nil, err
			}
			current, problems := old.Candidate(req.Source.FromRevision)
			if len(problems) != 0 {
				return nil, driver.ErrUnsupported
			}
			catalog, err := scopemigration.ReadPinnedOverlayCatalog(ctx, store, inv, current, provider)
			if err != nil {
				return nil, err
			}
			if catalog.Identity {
				if err := snap.ValidateTitleAliases(); err != nil {
					return nil, failure("invalid_params", err.Error())
				}
			}
			sources, targets, sealed = catalog.Members, catalog.Targets, catalog.OriginalTargets
		}
		graph, err := scopeprojection.CollectWithBindings(snap, records, provider, sources, targets)
		if err != nil {
			return nil, err
		}
		if len(marker) != 0 {
			// The row migration planned defaults, guard observations and access
			// under the installed member contexts. Verify those contexts against
			// the final candidate graph before publishing any of its indexes.
			// ResolveOverlays computes its own partitions from candidate rules.
			for i, n := range graph.Nodes {
				graph.Nodes[i].Overlay = sealed[n.ID]
			}
			binding := scopeclosure.Binding{StoreID: string(head.StoreID), Incarnation: head.Incarnation, Revision: revision, OntologyRevision: revision, WorkflowGeneration: provider.Namespace.Expected}
			states := make(map[string]string, len(provider.Items))
			for _, item := range provider.Items {
				states[item.ID] = item.Status
			}
			status := func(node scopeclosure.Node, effective ontology.Effective) (string, error) {
				raw, ok := states[node.ID]
				if !ok {
					return node.Status, nil
				}
				s, ok := scopeprojection.ProviderStatus(effective, node.Type, raw)
				if !ok {
					return "", failure(model.CodeUnsupported, "workflow status is unavailable in the candidate member overlay")
				}
				return s, nil
			}
			selected, governed, err := scopeclosure.ResolveOverlaysWithStatus(ctx, snap, binding, graph.Nodes, graph.Edges, scopeclosure.PublicationLimits(), status)
			if errors.Is(err, scopeclosure.ErrCoverage) {
				return nil, failure(model.CodeUnsupported, "candidate rules do not prove a unique member overlay for protected publication")
			}
			if err != nil {
				return nil, err
			}
			if !maps.Equal(sources, selected) {
				return nil, failure(model.CodeUnsupported, "candidate membership would change a member's planned overlay; an explicit overlay migration is required")
			}
			for i, n := range graph.Nodes {
				graph.Nodes[i].Overlay = governed[n.ID]
			}
		}
		return scopecoverage.BuildContext(ctx, scopecoverage.Input{
			Base: head, Source: driver.Record{Kind: "ontology", Ref: req.Source.Ref, Revision: revision, Body: req.Source.After}, Snapshot: snap,
			Nodes: graph.Nodes, Edges: graph.Edges, Sources: graph.Sources, ReadyNodes: graph.ReadyNodes, ProviderGenerations: sourcesByOwner.Contributors, Metadata: sourcesByOwner.Metadata,
			WorkflowNamespace: provider.Namespace.Key, ProviderDigest: provider.InventorySHA256,
		})
	}
}

func projectedRecords(ctx context.Context, r driver.Reader, changes []pipeline.ProtectedRecordChange, revision model.Revision) ([]driver.Record, error) {
	pending := make(map[string]pipeline.ProtectedRecordChange, len(changes))
	for _, change := range changes {
		if _, ok := pending[change.Ref.ID]; ok {
			return nil, driver.ErrConflict
		}
		pending[change.Ref.ID] = change
	}
	var records []driver.Record
	for _, kind := range []string{"bead", "edge"} {
		var cursor *driver.Cursor
		for {
			page, err := r.Query(ctx, driver.Query{Filter: map[string]any{"kind": kind}, Cursor: cursor, Limit: 1000})
			if err != nil {
				return nil, err
			}
			if r.Snapshot().At == nil || page.AsOf != *r.Snapshot().At {
				return nil, driver.ErrConflict
			}
			for _, record := range page.Items {
				if record.Kind != kind || record.Ref.Validate() != nil || !record.Ref.IsID() || !record.Ref.Branch.IsZero() {
					return nil, driver.ErrUnsupported
				}
				if change, ok := pending[record.Ref.ID]; ok {
					if record.Kind != change.Kind || !sameRef(record.Ref, change.Ref) || record.Revision != change.FromRevision || !bytes.Equal(record.Body, change.Before) {
						return nil, driver.ErrConflict
					}
					if !bytes.Equal(change.Before, change.After) {
						record.Body, record.Revision = change.After, revision
					}
					delete(pending, record.Ref.ID)
				}
				records = append(records, record)
			}
			if page.NextCursor == nil {
				break
			}
			if cursor != nil && page.NextCursor.Index == cursor.Index {
				return nil, driver.ErrConflict
			}
			cursor = page.NextCursor
		}
	}
	if len(pending) != 0 {
		return nil, driver.ErrConflict
	}
	return records, nil
}

// CheckpointSources exhaustively classifies the pinned inventory. The exact
// generations of every key fence the graph commit. Only graph contributors
// pin subsequent reads; metadata advances require a recognized owner codec.
func CheckpointSources(ctx context.Context, inventory driver.CheckpointInventory, provider driver.CheckpointExpectation) (driver.CheckpointSources, error) {
	var zero driver.CheckpointSources
	if inventory == nil || provider.Key != driver.SourcePlaneWorkflowNamespaceV1 || provider.StoreID == "" || provider.Incarnation != inventory.Snapshot().Incarnation {
		return zero, driver.ErrUnsupported
	}
	keys, err := inventory.CheckpointKeys()
	if err != nil {
		return zero, err
	}
	metadata := checkpointmeta.CoreOwners()
	s := driver.CheckpointSources{Contributors: map[string]uint64{provider.Key: 0}, Metadata: &metadata}
	for _, key := range keys {
		if err := ctx.Err(); err != nil {
			return zero, err
		}
		cp, err := inventory.SourcePlaneCheckpoint(key)
		if err != nil {
			return zero, err
		}
		if cp.Generation == 0 {
			return zero, driver.ErrCheckpointConflict
		}
		if key == provider.Key {
			s.Contributors[key] = cp.Generation
			continue
		}
		owner, ok := metadata.Owner(key)
		if !ok || owner.Validate(key, cp.Payload) != nil {
			return zero, fmt.Errorf("%w: unauthenticated checkpoint namespace or payload", driver.ErrUnsupported)
		}
		metadata.Observed[key] = cp.Generation
	}
	if s.Contributors[provider.Key] != provider.Expected {
		return zero, driver.ErrCheckpointConflict
	}
	return s, nil
}
func CheckpointGenerations(ctx context.Context, inventory driver.CheckpointInventory, provider driver.CheckpointExpectation) (map[string]uint64, error) {
	s, err := CheckpointSources(ctx, inventory, provider)
	if err != nil {
		return nil, err
	}
	return s.Complete(), nil
}
