package events

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strings"

	core "github.com/buildbetter-app/plugs/internal/core/events"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/scopemigration"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// The published migration used wildcard paths and included internal records
// in its change indexes. Keep the indexes and translate only its public images.
func isCutover(set model.Changeset) bool {
	return set.Kind == model.ChangesetMigration && len(set.Chain) > 0 && set.Chain[0] == model.ScopeMigrationClass
}

func (m HistoryMaterializer) cutoverChange(ctx context.Context, set model.Changeset, change model.ChangeRecord, before, after *driver.Record) (model.DurableEvent, error) {
	replay, err := m.scopePublication(ctx)
	if err != nil {
		return model.DurableEvent{}, err
	}
	if replay == nil {
		return model.DurableEvent{}, fmt.Errorf("cutover publication is missing at the pinned head")
	}
	if err := replay.VerifyPublication(set); err != nil {
		return model.DurableEvent{}, err
	}
	if !slices.Equal(change.ChangedPaths, []string{"*"}) || after == nil || after.Revision != set.Revision {
		return model.DurableEvent{}, fmt.Errorf("invalid cutover change image")
	}
	switch after.Kind {
	case "migration":
		if change.Op == model.OpCreate && before == nil &&
			(change.Ref.ID == model.ScopeMigrationMarkerID || change.Ref.ID == model.ScopeMigrationMappingID) {
			return model.DurableEvent{}, core.ErrInternalChange
		}
	case "bead", "ontology", "edge":
		event := model.DurableEvent{
			Resource: after.Kind + "/" + after.Ref.ID, Changed: []string{""},
			Principal: set.Principal, Chain: append([]string{}, set.Chain...),
			SetBy: map[string]string{}, Cause: model.EventCause{Root: set.Incarnation + ":" + set.Revision.String(), Chain: []string{}},
		}
		if after.Kind == "edge" {
			return projectScopeEdge(event, set.Revision, change, before, after)
		}
		switch {
		case after.Kind == "ontology" && change.Op == model.OpPatch && before != nil && before.Kind == "ontology":
			event.Type = model.EventOntologyApplied
		case after.Kind == "bead" && change.Op == model.OpCreate && before == nil:
			event.Type = model.EventBeadCreated
		case after.Kind == "bead" && change.Op == model.OpPatch && before != nil && before.Kind == "bead":
			event.Type = model.EventBeadUpdated
		default:
			return model.DurableEvent{}, fmt.Errorf("invalid cutover operation")
		}
		event.Before, err = body(before)
		if err != nil {
			return model.DurableEvent{}, err
		}
		event.After, err = body(after)
		return event, err
	}
	return model.DurableEvent{}, fmt.Errorf("invalid cutover record kind")
}

func decodeScopeEdge(record *driver.Record, id string, at model.Revision) (*scopemigration.Edge, error) {
	if record == nil {
		return nil, nil
	}
	var edge scopemigration.Edge
	if err := json.Unmarshal(record.Body, &edge); err != nil || record.Kind != "edge" || !record.Ref.IsID() || record.Ref.ID != id ||
		!record.Ref.Branch.IsZero() || record.Revision != at || model.Natural64(edge.Revision) != at ||
		scopemigration.EdgeID(edge) != id {
		return nil, fmt.Errorf("invalid committed scope edge image")
	}
	return &edge, nil
}

func projectScopeEdge(event model.DurableEvent, revision model.Revision, change model.ChangeRecord, before, after *driver.Record) (model.DurableEvent, error) {
	previous, err := decodeScopeEdge(before, change.Ref.ID, change.FromRevision)
	if err != nil {
		return model.DurableEvent{}, err
	}
	next, err := decodeScopeEdge(after, change.Ref.ID, revision)
	if err != nil {
		return model.DurableEvent{}, err
	}
	var edge *scopemigration.Edge
	switch {
	case previous == nil && change.FromRevision.IsZero() && next != nil && !next.Archived &&
		(change.Op == model.OpCreate || change.Op == model.OpLink):
		event.Type, edge = model.EventEdgeCreated, next
	case previous != nil && next == nil && (change.Op == model.OpDelete || change.Op == model.OpUnlink):
		event.Type, edge = model.EventEdgeDeleted, previous
	case previous != nil && next != nil && (change.Op == model.OpPatch || change.Op == model.OpUnlink || change.Op == model.OpLink):
		event.Type, edge = model.EventEdgeUpdated, next
		if !previous.Archived && next.Archived {
			event.Type = model.EventEdgeArchived
		}
	default:
		return model.DurableEvent{}, fmt.Errorf("invalid scope edge transition")
	}
	if previous != nil && next != nil && previous.Kind != next.Kind {
		return model.DurableEvent{}, fmt.Errorf("scope edge changed its kind")
	}
	event.Resource = "bead/" + edge.Source.ID
	escape := strings.NewReplacer("~", "~0", "/", "~1")
	path := "/links/" + escape.Replace(edge.Relation) + "/" + escape.Replace(edge.Target.ID)
	event.Changed = []string{path, path + "/relation"}
	if previous != nil && next != nil && previous.Archived != next.Archived {
		event.Changed = append(event.Changed, path+"/archived")
	}
	properties := func(e *scopemigration.Edge) model.LinkProperties {
		if e == nil {
			return nil
		}
		return e.Properties
	}
	oldProperties, newProperties := properties(previous), properties(next)
	for name, value := range oldProperties {
		if !bytes.Equal(value, newProperties[name]) {
			event.Changed = append(event.Changed, path+"/properties/"+escape.Replace(name))
		}
	}
	for name := range newProperties {
		if _, present := oldProperties[name]; !present {
			event.Changed = append(event.Changed, path+"/properties/"+escape.Replace(name))
		}
	}
	sort.Strings(event.Changed)
	event.Before, err = body(before)
	if err != nil {
		return model.DurableEvent{}, err
	}
	event.After, err = body(after)
	return event, err
}

// A materializer bound to one event read lazily authenticates the publication
// once. Legacy events need no migration lookup.
type publicationRead struct {
	head   core.Head
	loaded bool
	replay *scopemigration.Replay
	err    error
}

func (m HistoryMaterializer) AtHead(head core.Head) core.Materializer {
	m.publication = &publicationRead{head: head}
	return m
}

func (m HistoryMaterializer) scopePublication(ctx context.Context) (*scopemigration.Replay, error) {
	pin := m.publication
	if pin == nil {
		head, err := (Log{Store: m.Store}).Head(ctx)
		if err != nil {
			return nil, err
		}
		pin = &publicationRead{head: head}
	}
	if !pin.loaded {
		pin.replay, pin.err = openScopePublication(ctx, m.Store, pin.head)
		pin.loaded = true
	}
	return pin.replay, pin.err
}

func openScopePublication(ctx context.Context, store ReadStore, head core.Head) (*scopemigration.Replay, error) {
	reader, err := store.Read(ctx, driver.View{Incarnation: head.Incarnation, At: &head.Revision})
	if err != nil {
		return nil, boundaryError(ctx, store, head.Incarnation, err)
	}
	defer reader.Close()
	view := reader.Snapshot()
	if view.At == nil || view.At.String() != head.Revision.String() || view.Incarnation != head.Incarnation || !view.Branch.IsZero() {
		return nil, fmt.Errorf("invalid scope publication snapshot")
	}
	replay, err := scopemigration.OpenPublication(ctx, store, reader)
	return replay, boundaryError(ctx, store, head.Incarnation, err)
}

func (m HistoryMaterializer) requireScopeEpoch(ctx context.Context, set model.Changeset) error {
	replay, err := m.scopePublication(ctx)
	if err != nil {
		return err
	}
	revision, err := set.Revision.Uint64()
	if err != nil || replay == nil || revision < replay.Revision() {
		return fmt.Errorf("standalone edge precedes scope publication: %w", driver.ErrUnsupported)
	}
	return nil
}
