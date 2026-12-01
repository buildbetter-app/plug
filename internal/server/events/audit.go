package events

import (
	"context"
	"fmt"
	"github.com/buildbetter-app/plugs/internal/core/pipeline"
	"github.com/buildbetter-app/plugs/internal/core/recordimage"
	"slices"

	core "github.com/buildbetter-app/plugs/internal/core/events"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

func (m HistoryMaterializer) materializeDescriptor(ctx context.Context, set model.Changeset, index int, images *eventImages) (model.DurableEvent, error) {
	var event model.DurableEvent
	if index < 0 || index >= len(set.Events) {
		return event, core.ErrCursorInvalid
	}
	// Reader checks the whole plan once. Check this entry/anchor as well for
	// direct materializer callers, without revalidating N entries N times.
	d := model.CloneEventDescriptors(set.Events[index : index+1])[0]
	if err := d.Validate(); err != nil {
		return event, err
	}
	i, _ := d.Index.Uint64()
	anchor, _ := d.ChangeIndex.Uint64()
	if i != uint64(index) || anchor >= uint64(len(set.Changes)) {
		return event, core.ErrCursorInvalid
	}
	change := set.Changes[anchor]
	for _, path := range change.ChangedPaths {
		if !validJSONPointer(path) {
			return event, fmt.Errorf("committed changed path is not a JSON Pointer: %w", driver.ErrUnsupported)
		}
	}
	event = model.DurableEvent{Type: d.Type, Resource: d.Resource.Kind + "/" + d.Resource.Ref.ID, Changed: []string{}, Principal: set.Principal, Chain: d.Provenance.Chain, SetBy: d.Provenance.SetBy, Cause: d.Provenance.Cause, Derived: set.Kind == model.ChangesetDerived, Details: d.Details}
	if d.Type == model.EventDependencyConditionUnmet {
		// The unchanged dependent is only a source pin in Details. Notices
		// forbid before/after envelopes and never imply a graph mutation.
		if _, err := m.pinnedImage(ctx, set.Incarnation, d.Details.Dependent, "bead"); err != nil {
			return event, err
		}
		for _, pin := range []model.EventImage{d.Details.BlockerBefore, d.Details.BlockerAfter} {
			if _, err := m.pinnedImage(ctx, set.Incarnation, pin, "bead"); err != nil {
				return event, err
			}
		}
		if _, err := m.pinnedImage(ctx, set.Incarnation, model.EventImage{Ref: d.Details.Ontology.Ref, Revision: d.Details.Ontology.Revision}, "ontology"); err != nil {
			return event, err
		}
		return event, nil
	}
	if _, allocated := set.Allocations[d.Resource.Ref.ID]; d.Type == model.EventEdgeCreated && allocated {
		if change.Op != model.OpCreate || !change.FromRevision.IsZero() {
			return event, fmt.Errorf("invalid membership creation anchor")
		}
		record, err := m.pinnedImage(ctx, set.Incarnation, model.EventImage{Ref: change.Ref, Revision: set.Revision}, "edge")
		if err != nil {
			return event, err
		}
		edge, err := recordimage.DecodeEdge(record.Body)
		if err != nil || edge.Archived || edge.StorageID() != change.Ref.ID || edge.Source.ID != d.Resource.Ref.ID || model.Natural64(edge.Revision) != set.Revision || !slices.Equal(edge.ChangedPaths(), change.ChangedPaths) {
			return event, fmt.Errorf("invalid membership event image")
		}
		member, err := m.pinnedImage(ctx, set.Incarnation, model.EventImage{Ref: d.Resource.Ref, Revision: set.Revision}, "bead")
		if err != nil {
			return event, err
		}
		source, err := pipeline.DecodeDocument(member.Body)
		if err != nil || source.ID != edge.Source.ID || source.Type != edge.Source.Type || source.Name == "" || source.Revision != set.Revision {
			return event, fmt.Errorf("invalid membership event source")
		}
		images.after = record
		event.After, err = body(record)
		event.Changed = append([]string{}, change.ChangedPaths...)
		return event, err
	}
	if core.IsScopeEdgeEvent(event) {
		if err := m.requireScopeEpoch(ctx, set); err != nil {
			return event, err
		}
		before, err := m.image(ctx, set.Incarnation, change.Ref, change.FromRevision)
		if err != nil {
			return event, err
		}
		after, err := m.image(ctx, set.Incarnation, change.Ref, set.Revision)
		if err != nil {
			return event, err
		}
		projected, err := projectScopeEdge(event, set.Revision, change, before, after)
		if err != nil {
			return event, err
		}
		if projected.Type != event.Type || projected.Resource != event.Resource {
			return event, fmt.Errorf("scope edge differs from committed event descriptor")
		}
		images.before, images.after = before, after
		return projected, nil
	}
	if change.Ref.ID != d.Resource.Ref.ID || !change.Ref.IsID() || !change.Ref.Branch.IsZero() {
		return event, fmt.Errorf("descriptor changed-resource mismatch")
	}
	var before, after *driver.Record
	var err error
	if !change.FromRevision.IsZero() {
		before, err = m.pinnedImage(ctx, set.Incarnation, model.EventImage{Ref: change.Ref, Revision: change.FromRevision}, d.Resource.Kind)
		if err != nil {
			return event, err
		}
	}
	if change.Op != model.OpDelete {
		after, err = m.pinnedImage(ctx, set.Incarnation, model.EventImage{Ref: change.Ref, Revision: set.Revision}, d.Resource.Kind)
		if err != nil {
			return event, err
		}
	}
	images.before, images.after = before, after
	event.Before, err = body(before)
	if err != nil {
		return event, err
	}
	event.After, err = body(after)
	event.Changed = append([]string{}, change.ChangedPaths...)
	return event, err
}

func (m HistoryMaterializer) pinnedImage(ctx context.Context, incarnation string, pin model.EventImage, kind string) (*driver.Record, error) {
	record, err := m.image(ctx, incarnation, pin.Ref, pin.Revision)
	if err != nil {
		return nil, err
	}
	if record == nil {
		return nil, core.ErrNoticeUnavailable
	}
	cmp, err := core.CompareNatural(record.Revision, pin.Revision)
	if err != nil || cmp != 0 || record.Kind != kind || record.Ref.ID != pin.Ref.ID || !record.Ref.IsID() || !record.Ref.Branch.IsZero() {
		return nil, fmt.Errorf("committed event source pin mismatch")
	}
	return record, nil
}
