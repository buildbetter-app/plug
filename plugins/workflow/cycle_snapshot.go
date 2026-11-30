package workflow

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"slices"
	"sort"
	"strings"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/buildbetter-app/plugs/pluginapi"
)

// CycleNode describes membership separately from disclosure. Hidden items and
// their edges stay in the graph; they can never anchor a visible report.
type CycleNode struct {
	ID, Project string
	Readable    bool
}

// CycleSnapshot is a complete, unfiltered graph from one checked host image.
// Head and Namespace are retained even when no workflow items are present.
type CycleSnapshot struct {
	Nodes     []CycleNode
	Edges     []driver.CycleTopologyEdge
	Head      driver.CoreSnapshotExpectation
	Namespace driver.CheckpointExpectation
	Revision  pluginapi.Revision
}

// ReadCycleSnapshot uses the existing joint core/checkpoint read. Unlike Ready,
// this includes blocked, closed and foreign-owner membership, and never samples
// a clock, collects receipts, or publishes a checkpoint.
func (p *Provider) ReadCycleSnapshot(ctx context.Context, by model.PrincipalRef, meta model.WriteMeta) (CycleSnapshot, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	image, err := p.readPinnedImage(ctx)
	if err != nil {
		return CycleSnapshot{}, err
	}
	result, err := p.cycleGraph(ctx, image.state, by, meta)
	if err != nil {
		return CycleSnapshot{}, err
	}
	result.Head, result.Namespace, result.Revision = image.head, image.namespace, image.revision
	return result, nil
}

type pinnedWorkflowImage struct {
	state     persisted
	head      driver.CoreSnapshotExpectation
	namespace driver.CheckpointExpectation
	revision  pluginapi.Revision
}

// ReadScopedCycleSnapshot observes only certified provider members and retains
// edges within that same membership, including mixed edges on their target.
func (p *Provider) ReadScopedCycleSnapshot(ctx context.Context, by model.PrincipalRef, meta model.WriteMeta, members map[string]bool) (CycleSnapshot, error) {
	image, err := p.PinScopeReady(ctx)
	if err != nil {
		return CycleSnapshot{}, err
	}
	subset := persisted{Items: map[string]itemState{}}
	for id := range members {
		if err := ctx.Err(); err != nil {
			return CycleSnapshot{}, err
		}
		if item, exists := image.state.Items[id]; exists {
			subset.Items[id] = item
		}
	}
	meta.Project = ""
	graph, err := p.cycleGraph(ctx, subset, by, meta)
	if err != nil {
		return CycleSnapshot{}, err
	}
	graph.Edges = slices.DeleteFunc(graph.Edges, func(e driver.CycleTopologyEdge) bool {
		return !members[e.From.ID] || !members[e.To.ID]
	})
	graph.Head, graph.Namespace, graph.Revision = image.Head, image.Namespace, image.revision
	return graph, nil
}

// readPinnedImage reads the host's joint core/checkpoint snapshot under p.mu.
// The source adapter verifies the installed import binding and origin.
func (p *Provider) readPinnedImage(ctx context.Context) (pinnedWorkflowImage, error) {
	var logical json.RawMessage
	var revision pluginapi.Revision
	var head driver.CoreSnapshotExpectation
	var namespace driver.CheckpointExpectation
	var err error
	if snapshot, ok := p.state.(interface {
		ReadWorkflowRuntimeCheckpoint(context.Context) (json.RawMessage, pluginapi.Revision, driver.CoreSnapshotExpectation, driver.CheckpointExpectation, error)
	}); ok {
		logical, revision, head, namespace, err = snapshot.ReadWorkflowRuntimeCheckpoint(ctx)
	} else if snapshot, ok := p.state.(interface {
		ReadSourceRuntimeCheckpoint(context.Context) (json.RawMessage, pluginapi.Revision, driver.CoreSnapshotExpectation, driver.CheckpointExpectation, error)
	}); ok && p.source != nil {
		logical, revision, head, namespace, err = snapshot.ReadSourceRuntimeCheckpoint(ctx)
	} else {
		return pinnedWorkflowImage{}, driver.ErrUnsupported
	}
	if err != nil {
		return pinnedWorkflowImage{}, err
	}
	if head.StoreID == "" || head.Incarnation == "" || namespace.StoreID != head.StoreID || namespace.Incarnation != head.Incarnation || driver.ValidateCheckpointKey(namespace.Key) != nil {
		return pinnedWorkflowImage{}, driver.ErrCheckpointConflict
	}
	if p.source == nil && namespace.Key != "plugin/"+p.plugin+"/"+p.instance+"/durable" {
		return pinnedWorkflowImage{}, driver.ErrCheckpointConflict
	}
	value, err := decodePinnedWorkflowState(logical)
	if err != nil {
		return pinnedWorkflowImage{}, err
	}
	if p.source != nil && (value.Source == nil || value.Source.Schema != SourceStateSchema || namespace.Key != p.source.Provider.Namespace) {
		return pinnedWorkflowImage{}, driver.ErrCheckpointConflict
	}
	if err := validateCheckpointEdges(ctx, value.Items, p.edgeValidator()); err != nil {
		return pinnedWorkflowImage{}, err
	}
	return pinnedWorkflowImage{state: value, head: head, namespace: namespace, revision: revision}, nil
}

// decodePinnedWorkflowState admits the provider image used by pinned runtime
// reads and by native restore before publishing an ordinary checkpoint.
func decodePinnedWorkflowState(logical json.RawMessage) (persisted, error) {
	var value persisted
	if len(logical) != 0 {
		decoder := json.NewDecoder(bytes.NewReader(logical))
		decoder.UseNumber()
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(value.decodeTarget()); err != nil {
			return persisted{}, err
		}
		if err := decoder.Decode(new(any)); err != io.EOF {
			return persisted{}, fail("internal_error", "workflow image has trailing data")
		}
		if value.Items == nil || value.Runs == nil || value.Receipts == nil {
			return persisted{}, fail("internal_error", "workflow image is incomplete")
		}
	}
	return value, nil
}

// ActiveItemLookup performs read-only membership and owner checks on the same
// provider generation for every reference in a request.
type ActiveItemLookup func(context.Context, model.PrincipalRef, model.Ref, model.WriteMeta) error

func (p *Provider) ReadActiveItemLookupAt(ctx context.Context, expected driver.CoreSnapshotExpectation) (ActiveItemLookup, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	image, err := p.readPinnedImage(ctx)
	if err != nil {
		return nil, err
	}
	if image.head != expected || p.incarnation != expected.Incarnation {
		return nil, driver.ErrCheckpointConflict
	}
	// The request only retains the member maps. It does not need the potentially
	// large import provenance, operation receipts or cycle topology.
	return p.activeItemLookup(image.state.Items, image.state.Runs), nil
}

// ActiveItemLookup checks point reads against the same detached image as scoped Ready.
func (p *PinnedScopeReady) ActiveItemLookup() ActiveItemLookup {
	return p.provider.activeItemLookup(p.state.Items, p.state.Runs)
}

func (p *Provider) activeItemLookup(items map[string]itemState, runs map[string]runState) ActiveItemLookup {
	return func(ctx context.Context, by model.PrincipalRef, ref model.Ref, meta model.WriteMeta) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		item, ok := items[ref.ID]
		if !ok || !ref.IsID() || !ref.Branch.IsZero() || p.authorized(item, by, meta) != nil {
			return fail("not_found", "node was not found")
		}
		run, ok := runs[item.RunID]
		if !ok || item.ID != ref.ID || !workflowTarget(ref) || item.Project == "" || item.Owner.Project != item.Project ||
			run.ID != item.RunID || !strings.HasPrefix(run.ID, "workflow:run/") || run.State != "active" ||
			run.Project != item.Project || run.Owner != item.Owner || item.Owner.Principal == "" || !slices.Contains(run.ItemIDs, ref.ID) {
			return fail("internal_error", "inconsistent workflow item membership")
		}
		return nil
	}
}

// StagedCycleGraph reads only the caller's detached ordered-operation image.
// It is for graph validation inside the existing preparation participant.
func (p *Provider) StagedCycleGraph(ctx context.Context, by model.PrincipalRef, meta model.WriteMeta) (CycleSnapshot, error) {
	state, ok := p.state.(*stagedState)
	if !ok {
		return CycleSnapshot{}, driver.ErrUnsupported
	}
	value, revision, err := p.readState(ctx)
	if err != nil {
		return CycleSnapshot{}, err
	}
	result, err := p.cycleGraph(ctx, value, by, meta)
	if err == nil && state.head != nil && state.namespace != nil {
		result.Head, result.Namespace, result.Revision = *state.head, *state.namespace, revision
	}
	return result, err
}

func (p *Provider) cycleGraph(ctx context.Context, value persisted, by model.PrincipalRef, meta model.WriteMeta) (CycleSnapshot, error) {
	result := CycleSnapshot{Nodes: []CycleNode{}, Edges: []driver.CycleTopologyEdge{}}
	ids := make([]string, 0, len(value.Items))
	for id := range value.Items {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		if err := ctx.Err(); err != nil {
			return CycleSnapshot{}, err
		}
		item := value.Items[id]
		if id != item.ID || validateRef(model.RefByID(id, model.Natural64(0))) != nil || !workflowTarget(model.RefByID(id, model.Natural64(0))) || item.Project == "" {
			return CycleSnapshot{}, fail("internal_error", "invalid workflow cycle membership")
		}
		result.Nodes = append(result.Nodes, CycleNode{ID: id, Project: item.Project, Readable: p.authorized(item, by, meta) == nil})
		appendEdge := func(link relationState, inbound bool) error {
			from := model.RefByID(link.From, model.Natural64(0))
			if validateRef(from) != nil || validateRef(link.To) != nil || link.Kind == "" || (!inbound && link.From != id) || (inbound && link.To.ID != id) {
				return fail("internal_error", "invalid workflow cycle topology")
			}
			result.Edges = append(result.Edges, driver.CycleTopologyEdge{From: from, To: link.To, Kind: link.Kind})
			return nil
		}
		for _, link := range item.Links {
			if err := appendEdge(link, false); err != nil {
				return CycleSnapshot{}, err
			}
		}
		for _, link := range item.Inbound {
			if err := appendEdge(link, true); err != nil {
				return CycleSnapshot{}, err
			}
		}
		if item.Parent != nil {
			if validateRef(*item.Parent) != nil {
				return CycleSnapshot{}, fail("internal_error", "invalid workflow cycle parent")
			}
			result.Edges = append(result.Edges, driver.CycleTopologyEdge{From: model.RefByID(id, model.Natural64(0)), To: *item.Parent, Kind: "parent-child"})
		}
	}
	return result, ctx.Err()
}
