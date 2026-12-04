// Package events adapts durable event delivery to storage and opaque cursors.
// Transports can use these adapters without owning the dispatcher or its lease.
package events

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	core "github.com/buildbetter-app/plugs/internal/core/events"
	"github.com/buildbetter-app/plugs/internal/core/gedition"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/pipeline"
	"github.com/buildbetter-app/plugs/internal/core/recordimage"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// ReadStore exposes metadata and read snapshots. Checkpoint writes use the
// optional driver capability, never graph transactions or a delivery-owned map.
type ReadStore interface {
	Meta(context.Context) (driver.Meta, error)
	Read(context.Context, driver.View) (driver.Reader, error)
}

type Log struct{ Store ReadStore }

func (l Log) Head(ctx context.Context) (core.Head, error) {
	meta, err := l.Store.Meta(ctx)
	return core.Head{Incarnation: meta.Incarnation, Revision: meta.Head, Floor: meta.HistoryFloor}, err
}
func (l Log) Scan(ctx context.Context, after core.Position, limit int) ([]model.Changeset, error) {
	if err := after.Validate(); err != nil {
		return nil, err
	}
	reader, err := l.Store.Read(ctx, driver.View{Incarnation: after.Incarnation})
	if err != nil {
		return nil, boundaryError(ctx, l.Store, after.Incarnation, err)
	}
	defer reader.Close()
	var cursor *driver.Cursor
	if !after.Revision.IsZero() {
		// Engines explicitly check their supported revision domain. This
		// conversion refuses overflow rather than silently narrowing cursors.
		revision, err := after.Revision.Uint64()
		if err != nil {
			return nil, core.ErrCursorInvalid
		}
		previous := model.Natural64(revision - 1)
		meta, err := l.Store.Meta(ctx)
		if err != nil {
			return nil, err
		}
		if meta.Incarnation != after.Incarnation {
			return nil, &core.BoundaryError{Code: "incarnation_changed", From: after.Incarnation, Head: core.Head{Incarnation: meta.Incarnation, Revision: meta.Head, Floor: meta.HistoryFloor}, Reason: "failover"}
		}
		cmp, err := core.CompareNatural(previous, meta.HistoryFloor)
		if err != nil {
			return nil, err
		}
		if cmp >= 0 {
			cursor = &driver.Cursor{Incarnation: after.Incarnation, Revision: previous, Index: model.Natural64(0)}
		}
	}
	sets, err := reader.Changesets(ctx, cursor, limit)
	if err != nil {
		// A failing source must never expose an apparently usable prefix.
		return nil, boundaryError(ctx, l.Store, after.Incarnation, err)
	}
	// A driver's ordered scan alone does not prove continuity. Validate the
	// complete page before delivery can stop at its visible-event limit or
	// hide a missing revision behind an authorization/resource filter.
	snapshot := reader.Snapshot()
	if snapshot.At == nil || snapshot.Incarnation != after.Incarnation {
		return nil, fmt.Errorf("invalid committed changeset snapshot")
	}
	head, err := snapshot.At.Uint64()
	if err != nil {
		return nil, fmt.Errorf("invalid committed changeset snapshot: %w", err)
	}
	var previous uint64
	if cursor != nil {
		previous, err = cursor.Revision.Uint64()
		if err != nil {
			return nil, err
		}
	}
	for _, set := range sets {
		revision, err := set.Revision.Uint64()
		if err != nil || set.Incarnation != snapshot.Incarnation || revision == 0 || revision > head || revision-1 != previous {
			return nil, fmt.Errorf("invalid committed changeset continuity")
		}
		previous = revision
	}
	// A full limited page may end before the snapshot head. A short page
	// must reach that pinned head, even if a concurrent append moved Meta.
	if len(sets) < limit && previous < head {
		return nil, fmt.Errorf("incomplete committed changeset page")
	}
	return sets, nil
}

func boundaryError(ctx context.Context, store ReadStore, from string, err error) error {
	if err == nil {
		return nil
	}
	code, _, mapped := driver.ErrorMapping(err)
	if !mapped || (code != "incarnation_changed" && code != "cursor_expired") {
		return err
	}
	meta, metaErr := store.Meta(ctx)
	if metaErr != nil {
		return err
	}
	reason := "failover"
	if code == "cursor_expired" {
		reason = "history_floor"
	}
	return &core.BoundaryError{Code: string(code), From: from, Head: core.Head{Incarnation: meta.Incarnation, Revision: meta.Head, Floor: meta.HistoryFloor}, Reason: reason}
}

type Checkpoints struct {
	store driver.CheckpointStore
	lease driver.ActiveLease
}

func NewCheckpoints(store any, lease driver.ActiveLease) (*Checkpoints, error) {
	persistence, ok := store.(driver.CheckpointStore)
	if !ok {
		return nil, driver.ErrUnsupported
	}
	if lease == nil {
		return nil, fmt.Errorf("checkpoint adapter requires active lease")
	}
	return &Checkpoints{store: persistence, lease: lease}, nil
}
func checkpointKey(binding string) string { return "events:" + binding }
func (c *Checkpoints) Load(ctx context.Context, binding string) (core.State, uint64, error) {
	var state core.State
	if err := driver.ValidateCheckpointKey(binding); err != nil {
		return state, 0, err
	}
	record, err := c.store.LoadCheckpoint(ctx, checkpointKey(binding))
	if err != nil {
		return state, 0, err
	}
	if record.Generation == 0 {
		if len(record.Payload) != 0 {
			return state, 0, fmt.Errorf("invalid absent checkpoint payload")
		}
		return state, 0, nil
	}
	state, err = core.DecodeCheckpoint(binding, record.Payload)
	return state, record.Generation, err
}
func (c *Checkpoints) Save(ctx context.Context, binding string, generation uint64, state core.State) (uint64, error) {
	if err := driver.ValidateCheckpointKey(binding); err != nil {
		return generation, err
	}
	if err := state.Position.Validate(); err != nil {
		return generation, err
	}
	data, err := json.Marshal(state)
	if err != nil {
		return generation, err
	}
	record, err := c.store.SaveCheckpoint(ctx, c.lease, checkpointKey(binding), generation, data)
	return record.Generation, err
}

// Description is supplied by a host resolver when the committed operation has
// richer slot/mutator/causal metadata. It is never a public plugin event input.
type Description struct {
	Type  model.DurableEventType
	SetBy map[string]string
	Cause model.EventCause
}
type Describer interface {
	Describe(context.Context, model.Changeset, int, string) (Description, error)
}

type HistoryMaterializer struct {
	publication *publicationRead
	Store       ReadStore
	Describer   Describer
	// ValidateBead binds an installed ontology to its exact content version.
	ValidateBead func(context.Context, string, driver.Record) error
}

type eventImages struct {
	before, after *driver.Record
}

// VerifyInternalChanges checks the host's retirement seal against the
// committed change records and both retained edge images. A plugin
// principal or an unlink operation alone cannot suppress delivery.
func (m HistoryMaterializer) VerifyInternalChanges(ctx context.Context, set model.Changeset) (bool, error) {
	if !model.HasWorkflowMembershipRetirementSeal(set.Chain) {
		return false, nil
	}
	invalid := fmt.Errorf("invalid committed workflow membership retirement: %w", driver.ErrUnsupported)
	if set.Kind != model.ChangesetWrite || !set.Branch.IsZero() || set.Principal.Kind != "plugin" || set.Principal.ID != "workflow" ||
		set.Principal.Sponsor != nil || len(set.Principal.Caveats) != 0 || len(set.Chain) != 1 || set.Events != nil ||
		set.IdempotencyKey != "" || len(set.Mutators) != 0 || set.ProviderAllocation != nil || len(set.Allocations) != 0 || len(set.Changes) == 0 {
		return false, invalid
	}
	revision, err := set.Revision.Uint64()
	if err != nil || revision == 0 {
		return false, invalid
	}
	refs := make([]model.Ref, 0, len(set.Changes))
	var lastID string
	for _, change := range set.Changes {
		from, err := change.FromRevision.Uint64()
		if err != nil || from == 0 || from >= revision || change.Op != model.OpUnlink ||
			!change.Ref.IsID() || !change.Ref.Branch.IsZero() || change.Ref.ID <= lastID {
			return false, invalid
		}
		lastID = change.Ref.ID
		refs = append(refs, change.Ref)
	}
	load := func(at model.Revision) ([]driver.Record, error) {
		reader, err := m.Store.Read(ctx, driver.View{Incarnation: set.Incarnation, At: &at})
		if err != nil {
			return nil, boundaryError(ctx, m.Store, set.Incarnation, err)
		}
		defer reader.Close()
		rows, err := reader.Get(ctx, refs)
		if err != nil {
			return nil, boundaryError(ctx, m.Store, set.Incarnation, err)
		}
		if len(rows) != len(refs) {
			return nil, invalid
		}
		for i, row := range rows {
			if row.Kind != "edge" || !row.Ref.IsID() || !row.Ref.Branch.IsZero() || row.Ref.ID != refs[i].ID {
				return nil, invalid
			}
		}
		return rows, nil
	}
	// The preceding graph image can still retain edges written before the
	// replay floor. Require each exact stored revision from the change plan.
	before, err := load(model.Natural64(revision - 1))
	if err != nil {
		return false, err
	}
	after, err := load(set.Revision)
	if err != nil {
		return false, err
	}
	archives := make([]string, len(set.Changes))
	for i, change := range set.Changes {
		if before[i].Revision != change.FromRevision || after[i].Revision != set.Revision {
			return false, invalid
		}
		edge, err := recordimage.DecodeEdge(before[i].Body)
		if err != nil || edge.Archived || model.Natural64(edge.Revision) != change.FromRevision ||
			(!strings.HasPrefix(edge.Source.ID, "workflow:item/") && !strings.HasPrefix(edge.Target.ID, "workflow:item/")) ||
			!slices.Equal(change.ChangedPaths, edge.ChangedPaths()) {
			return false, invalid
		}
		edge.Archived, edge.Revision = true, revision
		archived, err := json.Marshal(edge)
		if err != nil || !bytes.Equal(after[i].Body, archived) {
			return false, invalid
		}
		archives[i] = model.CanonicalDigest(archived)
	}
	seal, err := model.WorkflowMembershipRetirementSeal(set.Changes, archives)
	if err != nil || seal != set.Chain[0] {
		return false, invalid
	}
	return true, nil
}

func (m HistoryMaterializer) Materialize(ctx context.Context, set model.Changeset, index int) (model.DurableEvent, error) {
	event, validate, err := m.MaterializeForRead(ctx, set, index)
	if err == nil && validate != nil {
		err = validate(true, true)
	}
	if err != nil {
		return model.DurableEvent{}, err
	}
	return event, nil
}

// MaterializeForRead preserves the unmasked bytes independently of the maps
// inspected by current authorization. A denied side never runs its validator.
func (m HistoryMaterializer) MaterializeForRead(ctx context.Context, set model.Changeset, index int) (model.DurableEvent, core.ImageValidation, error) {
	var images eventImages
	var event model.DurableEvent
	var err error
	if set.Events != nil {
		event, err = m.materializeDescriptor(ctx, set, index, &images)
	} else {
		event, err = m.materializeChange(ctx, set, index, &images)
	}
	if err != nil {
		return model.DurableEvent{}, nil, err
	}
	validate := func(record *driver.Record) error {
		if record == nil || record.Kind != "bead" {
			return nil
		}
		if m.ValidateBead != nil {
			return m.ValidateBead(ctx, set.Incarnation, *record)
		}
		// Standalone unconfigured stores can contain legacy flat event
		// payloads. Enforce the wire identities even without a typed catalog.
		var edges struct {
			Links          []pipeline.Link `json:"links"`
			Parent         json.RawMessage `json:"parent"`
			ParentMetadata json.RawMessage `json:"parentMetadata"`
		}
		if err := json.Unmarshal(record.Body, &edges); err != nil || model.ValidateBeadRelationMembers(record.Body) != nil {
			return fmt.Errorf("invalid stored bead edge")
		}
		// A flat legacy field can be scalar. Structured hierarchy images use
		// the same exact reference and metadata codecs as configured readers.
		if parent := bytes.TrimSpace(edges.Parent); bytes.HasPrefix(parent, []byte("{")) {
			var ref model.Ref
			if err := json.Unmarshal(parent, &ref); err != nil || !ref.IsID() || ref.ID == "" || !ref.Branch.IsZero() {
				return fmt.Errorf("invalid stored bead edge")
			}
		}
		if metadata := bytes.TrimSpace(edges.ParentMetadata); bytes.HasPrefix(metadata, []byte("{")) {
			var value model.LinkMetadata
			if err := json.Unmarshal(metadata, &value); err != nil {
				return fmt.Errorf("invalid stored bead edge")
			}
		}
		doc := pipeline.Document{Links: edges.Links}
		if err := doc.ValidateLinkIdentities(); err != nil {
			return fmt.Errorf("invalid stored bead edge")
		}
		return nil
	}
	return event, func(before, after bool) error {
		if before {
			if err := validate(images.before); err != nil {
				return err
			}
		}
		if after {
			return validate(images.after)
		}
		return nil
	}, nil
}

func (m HistoryMaterializer) materializeChange(ctx context.Context, set model.Changeset, index int, images *eventImages) (model.DurableEvent, error) {
	var event model.DurableEvent
	if index < 0 || index >= len(set.Changes) {
		return event, core.ErrCursorInvalid
	}
	change := set.Changes[index]
	formatGMigration := isFormatGMigration(set)
	for _, path := range change.ChangedPaths {
		if !validJSONPointer(path) && !((isCutover(set) || formatGMigration) && path == "*") {
			return event, fmt.Errorf("committed changed path is not a JSON Pointer: %w", driver.ErrUnsupported)
		}
	}
	if !change.Ref.Branch.IsZero() {
		return event, driver.ErrUnsupported
	}
	before, err := m.image(ctx, set.Incarnation, change.Ref, change.FromRevision)
	if err != nil {
		return event, err
	}
	var after *driver.Record
	if change.Op != model.OpDelete {
		after, err = m.image(ctx, set.Incarnation, change.Ref, set.Revision)
		if err != nil {
			return event, err
		}
	}
	if before == nil && after == nil {
		return event, fmt.Errorf("committed change has no retained image")
	}
	kind := ""
	if before != nil {
		kind = before.Kind
	}
	if after != nil {
		kind = after.Kind
	}
	images.before, images.after = before, after
	if isCutover(set) {
		return m.cutoverChange(ctx, set, change, before, after)
	}
	if formatGMigration {
		return formatGMigrationChange(set, change, before, after)
	}
	if set.Kind == model.ChangesetRestore && set.Events == nil && change.Op == model.OpCreate && before == nil &&
		after != nil && after.Kind == gedition.MarkerRecordKind && change.Ref.IsID() && change.Ref.Branch.IsZero() && isFormatGControlRecordID(change.Ref.ID) {
		return model.DurableEvent{}, core.ErrInternalChange
	}
	if kind == "edge" {
		if err := m.requireScopeEpoch(ctx, set); err != nil {
			return event, err
		}
		event = model.DurableEvent{
			Principal: set.Principal, Chain: append([]string{}, set.Chain...),
			SetBy: map[string]string{}, Cause: model.EventCause{Root: set.Incarnation + ":" + set.Revision.String(), Chain: []string{}},
			Derived: set.Kind == model.ChangesetDerived,
		}
		if m.Describer != nil {
			described, err := m.Describer.Describe(ctx, set, index, kind)
			if err != nil {
				return model.DurableEvent{}, err
			}
			event.SetBy, event.Cause = described.SetBy, described.Cause
		} else if len(set.Mutators) != 0 || set.Principal.Kind == "plugin" {
			return model.DurableEvent{}, fmt.Errorf("committed edge provenance unavailable: %w", driver.ErrUnsupported)
		}
		return projectScopeEdge(event, set.Revision, change, before, after)
	}
	var description Description
	if m.Describer != nil {
		description, err = m.Describer.Describe(ctx, set, index, kind)
	} else {
		description, err = describeBasic(set, index, kind)
	}
	if err != nil {
		return event, err
	}
	beforeBody, err := body(before)
	if err != nil {
		return event, err
	}
	afterBody, err := body(after)
	if err != nil {
		return event, err
	}
	ref := change.Ref.ID
	if !change.Ref.IsID() {
		ref = change.Ref.Key
	}
	changed := append([]string{}, change.ChangedPaths...)
	return model.DurableEvent{Type: description.Type, Resource: kind + "/" + ref, Changed: changed, Before: beforeBody, After: afterBody, Principal: set.Principal, Chain: append([]string{}, set.Chain...), SetBy: description.SetBy, Cause: description.Cause, Derived: set.Kind == model.ChangesetDerived}, nil
}

func validJSONPointer(path string) bool {
	if path != "" && path[0] != '/' {
		return false
	}
	for i := 0; i < len(path); i++ {
		if path[i] == '~' {
			i++
			if i == len(path) || (path[i] != '0' && path[i] != '1') {
				return false
			}
		}
	}
	return true
}

func isFormatGControlRecordID(id string) bool {
	switch {
	case id == gedition.MarkerID, id == gedition.ManifestID, id == gedition.GenesisReceiptID:
		return true
	case strings.HasPrefix(id, gedition.SectionIDPrefix) && len(id) > len(gedition.SectionIDPrefix):
		return true
	case strings.HasPrefix(id, gedition.ReplayAliasIDPrefix) && len(id) > len(gedition.ReplayAliasIDPrefix):
		return true
	default:
		return false
	}
}

func isFormatGMigration(set model.Changeset) bool {
	if set.Kind != model.ChangesetMigration || set.Events != nil || len(set.Changes) == 0 {
		return false
	}
	hasMarker := false
	for _, ch := range set.Changes {
		if !ch.Ref.IsID() || !ch.Ref.Branch.IsZero() {
			return false
		}
		if ch.Ref.ID == gedition.MarkerID {
			hasMarker = true
			continue
		}
		if isFormatGControlRecordID(ch.Ref.ID) {
			continue
		}
		if ch.Ref.ID == "ontology" || strings.HasPrefix(ch.Ref.ID, "ontology/") {
			continue
		}
		return false
	}
	return hasMarker
}

func formatGMigrationChange(set model.Changeset, change model.ChangeRecord, before, after *driver.Record) (model.DurableEvent, error) {
	if after == nil || after.Revision != set.Revision || change.Op != model.OpCreate || before != nil {
		return model.DurableEvent{}, fmt.Errorf("invalid Format-G migration change image")
	}
	if after.Kind == gedition.MarkerRecordKind && isFormatGControlRecordID(change.Ref.ID) {
		return model.DurableEvent{}, core.ErrInternalChange
	}
	if after.Kind == "ontology" && (change.Ref.ID == "ontology" || strings.HasPrefix(change.Ref.ID, "ontology/")) {
		afterBody, err := body(after)
		if err != nil {
			return model.DurableEvent{}, err
		}
		return model.DurableEvent{
			Type:      model.EventOntologyApplied,
			Resource:  "ontology/" + after.Ref.ID,
			Changed:   []string{""},
			After:     afterBody,
			Principal: set.Principal,
			Chain:     append([]string{}, set.Chain...),
			SetBy:     map[string]string{},
			Cause:     model.EventCause{Root: set.Incarnation + ":" + set.Revision.String(), Chain: []string{}},
		}, nil
	}
	return model.DurableEvent{}, fmt.Errorf("invalid Format-G migration record kind %q", after.Kind)
}

func (m HistoryMaterializer) image(ctx context.Context, incarnation string, ref model.Ref, revision model.Revision) (*driver.Record, error) {
	if revision.IsZero() {
		return nil, nil
	}
	reader, err := m.Store.Read(ctx, driver.View{Incarnation: incarnation, At: &revision})
	if err != nil {
		return nil, boundaryError(ctx, m.Store, incarnation, err)
	}
	defer reader.Close()
	records, err := reader.Get(ctx, []driver.Ref{ref})
	if errors.Is(err, driver.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if len(records) == 0 {
		return nil, nil
	}
	if len(records) != 1 {
		return nil, fmt.Errorf("point read returned invalid record count")
	}
	return &records[0], nil
}
func body(record *driver.Record) (map[string]any, error) {
	if record == nil {
		return nil, nil
	}
	decoder := json.NewDecoder(bytes.NewReader(record.Body))
	decoder.UseNumber()
	var value map[string]any
	if err := decoder.Decode(&value); err != nil {
		return nil, err
	}
	if value == nil {
		return nil, fmt.Errorf("event image must be a JSON object")
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return nil, fmt.Errorf("trailing event image data")
	}
	return value, nil
}
func describeBasic(set model.Changeset, index int, kind string) (Description, error) {
	change := set.Changes[index]
	switch change.Op {
	case model.OpCreate, model.OpPatch, model.OpSetMeta, model.OpReparent, model.OpLink, model.OpUnlink, model.OpComment, model.OpAttach, model.OpDelete:
	default:
		return Description{}, fmt.Errorf("unknown committed operation: %w", driver.ErrUnsupported)
	}
	// The current log sketch does not carry per-field mutator ownership or
	// nested causal provenance. Refuse to fabricate that audit information.
	if len(set.Mutators) > 0 || set.Principal.Kind == "plugin" {
		return Description{}, fmt.Errorf("committed mutator/causal provenance unavailable: %w", driver.ErrUnsupported)
	}
	d := Description{SetBy: map[string]string{}, Cause: model.EventCause{Root: set.Incarnation + ":" + set.Revision.String(), Chain: []string{}}}
	for _, path := range change.ChangedPaths {
		d.SetBy[strings.TrimPrefix(path, "/")] = "request"
	}
	if set.Kind == model.ChangesetDerived {
		d.Type = model.EventDerivedUpdated
		return d, nil
	}
	switch kind {
	case "bead":
		switch change.Op {
		case model.OpCreate:
			d.Type = model.EventBeadCreated
		case model.OpPatch, model.OpSetMeta:
			for _, path := range change.ChangedPaths {
				if path == "" || path == "/" || path == "/status" || strings.HasPrefix(path, "/status/") || path == "/fields" || path == "/fields/status" || strings.HasPrefix(path, "/fields/status/") || path == "/lease" || strings.HasPrefix(path, "/lease/") {
					return Description{}, fmt.Errorf("committed slot provenance unavailable: %w", driver.ErrUnsupported)
				}
			}
			d.Type = model.EventBeadUpdated
		case model.OpReparent:
			d.Type = model.EventBeadReparented
		case model.OpLink:
			d.Type = model.EventBeadLinked
		case model.OpUnlink:
			d.Type = model.EventBeadUnlinked
		case model.OpComment:
			d.Type = model.EventBeadCommented
		case model.OpAttach:
			d.Type = model.EventBeadAttached
		case model.OpDelete:
			d.Type = model.EventBeadDeleted
		}
	case "memory":
		if change.Op == model.OpDelete {
			d.Type = model.EventMemoryDeleted
		} else if change.Op == model.OpCreate || change.Op == model.OpPatch || change.Op == model.OpSetMeta {
			d.Type = model.EventMemorySaved
		}
	case "view":
		if change.Op == model.OpDelete {
			d.Type = model.EventViewDeleted
		} else if change.Op == model.OpCreate || change.Op == model.OpPatch || change.Op == model.OpSetMeta {
			d.Type = model.EventViewSaved
		}
	case "ontology":
		if change.Op == model.OpCreate || change.Op == model.OpPatch {
			d.Type = model.EventOntologyApplied
		}
	case "plugins", "plugin_set":
		if change.Op == model.OpCreate || change.Op == model.OpPatch {
			d.Type = model.EventPluginApplied
		}
	}
	if d.Type == "" {
		return Description{}, fmt.Errorf("no canonical event for committed operation: %w", driver.ErrUnsupported)
	}
	return d, nil
}
