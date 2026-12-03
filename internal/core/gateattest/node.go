package gateattest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/pipeline"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// nodeKind is the record kind of a gate node: an ordinary bead.
const nodeKind = "bead"

// statusPath is the changed path of a gate transition, the same JSON Pointer
// the pipeline records for a status patch.
const statusPath = "/status"

// ErrUnsupportedNode refuses a gate node shape RecordGateNode cannot settle.
// Errors wrapping it also wrap driver.ErrUnsupported.
var ErrUnsupportedNode = errors.New("gateattest: unsupported gate node shape")

// RecordGateNode is the production GateNode port. The gate node is an
// ordinary bead record; a terminal decision moves its status in the same
// protected transaction that seals the decision, as one bead patch with one
// canonical bead.updated event.
//
// It reproduces the slice of pipeline publication a status patch of such a
// node needs: the record is reloaded under its update lock and decoded with
// pipeline.DecodeDocument, its status is moved exactly from the expected
// source status, the image is re-encoded with Document.Body and put through
// pipeline.PutSourceRecord (the typed source writer the engines require),
// the graph/blocking and bead/<id> sentinels are bumped, and the ready sort
// row is refreshed like the pipeline does when SortKey is configured.
//
// It settles only the node shape V1 gates have: a legacy (unnamed) bead
// document without links, parent, lease or archive mark whose status lives
// in its fields. A named document keeps its project in a membership overlay
// that no exported pipeline seam carries, and edges need the ontology's edge
// schemas, so Read marks every other shape Unsupported and Stage refuses it
// with ErrUnsupportedNode instead of publishing an image the pipeline would
// index differently. It does not stamp lifecycle times (the gate workflow
// actions declare no effects), does not bump the graph validity certificate
// (bumping graph/blocking makes the certificate stale, so later writers
// revalidate) and emits no dependency notices.
type RecordGateNode struct {
	// SortKey is the ontology's ready-sort classifier, for example
	// HostBinding.Ontology.ReadySortKey. Nil means the ontology keeps no
	// ready sort rows, so none is locked or written. When set, a transition
	// locks the node's ready/<id> sort row and rewrites it at the commit
	// revision, or removes it when the classifier reports no known position,
	// exactly as the pipeline does for a changed bead.
	SortKey func(doc pipeline.Document, at time.Time) (bucket, rank int, known bool, err error)
}

var _ GateNode = RecordGateNode{}

// LockRequests returns the update locks of a transition of gate: its record,
// the graph/blocking and bead/<id> sentinels, and its ready sort row when a
// SortKey is configured.
func (n RecordGateNode) LockRequests(gate model.Ref) ([]driver.LockRequest, error) {
	if err := branchZeroNode(gate); err != nil {
		return nil, fmt.Errorf("%w: gate %v", ErrInvalidKey, err)
	}
	ref := normalizeRef(gate)
	bead, err := driver.NewBeadSentinel(ref.ID)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidKey, err)
	}
	locks := []driver.LockRequest{
		{Key: driver.LockKey{Kind: driver.LockRecord, Ref: &ref}, Mode: driver.LockUpdate},
		{Key: driver.GraphBlockingSentinelLock, Mode: driver.LockUpdate},
		{Key: driver.LockKey{Kind: driver.LockSentinel, Sentinel: bead}, Mode: driver.LockUpdate},
	}
	if n.SortKey != nil {
		row, err := sortRow(ref.ID)
		if err != nil {
			return nil, err
		}
		locks = append(locks, driver.LockRequest{Key: driver.LockKey{Kind: driver.LockDerived, Derived: &row}, Mode: driver.LockUpdate})
	}
	return MergeLocks(locks)
}

// Read reads gate at r's snapshot. A missing record is (zero, false, nil).
// A record of another kind returns its Ref, Kind and Revision only. A bead
// returns its type, project and status and marks a shape this port cannot
// settle in Unsupported; Read itself never refuses a decodable bead, so the
// writer can answer a hidden or non-gate node exactly like an unknown one.
func (n RecordGateNode) Read(ctx context.Context, r driver.Reader, gate model.Ref) (NodeState, bool, error) {
	if isNil(r) {
		return NodeState{}, false, errors.New("gateattest: gate node read needs a reader")
	}
	if err := branchZeroNode(gate); err != nil {
		return NodeState{}, false, fmt.Errorf("%w: gate %v", ErrInvalidKey, err)
	}
	ref := normalizeRef(gate)
	record, found, err := readRecord(ctx, r, ref)
	if err != nil || !found {
		return NodeState{}, false, err
	}
	state := NodeState{Ref: ref, Kind: record.Kind, Revision: record.Revision}
	if record.Kind != nodeKind {
		return state, true, nil
	}
	doc, err := decodeGateDocument(record, ref)
	if err != nil {
		return NodeState{}, false, err
	}
	state.Type, state.Project, state.Status = doc.Type, doc.Project, nodeStatus(doc)
	state.Unsupported = unsupportedShape(doc)
	return state, true, nil
}

// Stage moves the gate node from t.From to t.To inside tx, which must hold
// the locks LockRequests returned and the graph head. It reloads the record,
// requires its current status to be exactly t.From, sets the status, puts
// the re-encoded image through the typed source writer, bumps the
// graph/blocking and bead/<id> sentinels and refreshes the ready sort row.
// It returns the patch change record (changed path /status, from the
// reloaded record revision) and its single bead.updated descriptor, whose
// provenance names t.Method as the status owner, t.Cause and t.Chain.
func (n RecordGateNode) Stage(ctx context.Context, tx driver.WriteTx, t NodeTransition) (NodeChange, error) {
	if isNil(tx) {
		return NodeChange{}, errors.New("gateattest: gate node transition needs a write transaction")
	}
	if err := t.validate(); err != nil {
		return NodeChange{}, err
	}
	ref := normalizeRef(t.Gate)
	record, found, err := readRecord(ctx, tx, ref)
	if err != nil {
		return NodeChange{}, err
	}
	if !found || record.Kind != nodeKind {
		return NodeChange{}, fmt.Errorf("gateattest: gate node %q is not a live bead under the transition lock", ref.ID)
	}
	doc, err := decodeGateDocument(record, ref)
	if err != nil {
		return NodeChange{}, err
	}
	if reason := unsupportedShape(doc); reason != "" {
		return NodeChange{}, unsupportedNode(ref.ID, reason)
	}
	if status := nodeStatus(doc); status != t.From {
		return NodeChange{}, fmt.Errorf("gateattest: gate node %q is in status %q, not the transition source %q", ref.ID, status, t.From)
	}
	fields := make(map[string]any, len(doc.Fields))
	for name, value := range doc.Fields {
		fields[name] = value
	}
	fields["status"] = t.To
	doc.Fields = fields
	body, err := doc.Body()
	if err != nil {
		return NodeChange{}, fmt.Errorf("gateattest: encode gate node %q: %w", ref.ID, err)
	}
	// The staged image must read back as the same node in the target status.
	staged, err := decodeGateDocument(driver.Record{Ref: ref, Kind: nodeKind, Body: body}, ref)
	if err != nil {
		return NodeChange{}, err
	}
	if nodeStatus(staged) != t.To || staged.Type != doc.Type || staged.Project != doc.Project || unsupportedShape(staged) != "" {
		return NodeChange{}, fmt.Errorf("gateattest: gate node %q image does not round trip", ref.ID)
	}
	if err := pipeline.PutSourceRecord(ctx, tx, driver.Record{Ref: ref, Kind: nodeKind, Body: body}); err != nil {
		return NodeChange{}, err
	}
	bead, err := driver.NewBeadSentinel(ref.ID)
	if err != nil {
		return NodeChange{}, fmt.Errorf("%w: %v", ErrInvalidKey, err)
	}
	sentinels := []driver.Sentinel{driver.SentinelGraphBlocking, bead}
	slices.Sort(sentinels)
	if err := tx.BumpSentinels(ctx, sentinels); err != nil {
		return NodeChange{}, err
	}
	if err := n.refreshSortRow(ctx, tx, ref.ID, staged, t); err != nil {
		return NodeChange{}, err
	}
	change := model.ChangeRecord{Ref: ref, Op: model.OpPatch, FromRevision: record.Revision, ChangedPaths: []string{statusPath}}
	event := model.EventDescriptor{
		Index:       model.Natural64(0),
		ChangeIndex: model.Natural64(0),
		Type:        model.EventBeadUpdated,
		Resource:    model.AuditResource{Kind: nodeKind, Ref: ref},
		Provenance: model.EventProvenance{
			Method: t.Method,
			Slot:   "",
			SetBy:  map[string]string{"status": t.Method},
			Cause:  model.EventCause{Root: t.Cause.Root, Depth: t.Cause.Depth, Chain: append([]string{}, t.Cause.Chain...)},
			Chain:  append([]string{}, t.Chain...),
		},
	}
	if err := event.Validate(); err != nil {
		return NodeChange{}, fmt.Errorf("gateattest: gate node event: %w", err)
	}
	return NodeChange{Change: change, Events: []model.EventDescriptor{event}}, nil
}

// refreshSortRow rewrites the node's ready sort row at the transition
// revision, or removes it when the classifier reports no known position,
// the way the pipeline publishes a changed bead's row.
func (n RecordGateNode) refreshSortRow(ctx context.Context, tx driver.WriteTx, id string, staged pipeline.Document, t NodeTransition) error {
	if n.SortKey == nil {
		return nil
	}
	key, err := sortRow(id)
	if err != nil {
		return err
	}
	at := t.Now.UTC()
	bucket, rank, known, err := n.SortKey(staged, at)
	if err != nil {
		return err
	}
	row := driver.DerivedRow{Key: key.Key}
	remove, add := []driver.DerivedRow{}, []driver.DerivedRow{}
	if !known {
		remove = append(remove, row)
		return tx.PutDerived(ctx, driver.DerivedSortKey, remove, add)
	}
	createdAt, exists := staged.CreationTime()
	if !exists || bucket < 0 || rank < 0 {
		return fmt.Errorf("gateattest: ready sort position of %q needs a creation instant and a valid rank", id)
	}
	row.Value, err = json.Marshal(pipeline.ReadySortKey{Bucket: bucket, Rank: rank, CreatedAt: createdAt, RankedAt: at, Revision: t.Revision})
	if err != nil {
		return err
	}
	add = append(add, row)
	return tx.PutDerived(ctx, driver.DerivedSortKey, remove, add)
}

func (t NodeTransition) validate() error {
	if err := branchZeroNode(t.Gate); err != nil {
		return fmt.Errorf("gateattest: transition gate %v", err)
	}
	if !validKey(t.Action) {
		return fmt.Errorf("gateattest: transition action %q is not a valid key", t.Action)
	}
	if !validKey(t.From) || !validKey(t.To) || t.From == t.To {
		return fmt.Errorf("gateattest: transition %q -> %q needs two distinct valid statuses", t.From, t.To)
	}
	if !validText(t.Method) {
		return fmt.Errorf("gateattest: transition method %q is not valid", t.Method)
	}
	if t.Revision.Validate() != nil || t.Revision.IsZero() {
		return errors.New("gateattest: transition revision must be the positive commit revision")
	}
	if t.Now.IsZero() {
		return errors.New("gateattest: transition instant is required")
	}
	if err := t.Cause.Validate(); err != nil || !validOpaque(t.Cause.Root, maxOpaqueBytes) {
		return errors.New("gateattest: transition cause needs a root, a depth of at most 8 and a chain")
	}
	if len(t.Chain) > maxChainLinks {
		return fmt.Errorf("gateattest: transition chain has more than %d links", maxChainLinks)
	}
	for _, link := range t.Chain {
		if !validOpaque(link, maxOpaqueBytes) {
			return errors.New("gateattest: transition chain links are plain text")
		}
	}
	return nil
}

// maxChainLinks is the audit bound of one provenance chain.
const maxChainLinks = 200

func sortRow(id string) (driver.DerivedRowKey, error) {
	key, err := pipeline.ReadySortKeyRowKey(id)
	if err != nil {
		return driver.DerivedRowKey{}, fmt.Errorf("%w: %v", ErrInvalidKey, err)
	}
	return driver.DerivedRowKey{Table: driver.DerivedSortKey, Key: key}, nil
}

// readRecord point-reads ref; a missing record is (zero, false, nil).
func readRecord(ctx context.Context, r driver.Reader, ref model.Ref) (driver.Record, bool, error) {
	records, err := r.Get(ctx, []driver.Ref{ref})
	if errors.Is(err, driver.ErrNotFound) {
		return driver.Record{}, false, nil
	}
	if err != nil {
		return driver.Record{}, false, err
	}
	switch len(records) {
	case 0:
		return driver.Record{}, false, nil
	case 1:
	default:
		return driver.Record{}, false, fmt.Errorf("gateattest: point read of %q returned %d records", ref.ID, len(records))
	}
	record := records[0]
	if !record.Ref.IsID() || record.Ref.ID != ref.ID || !record.Ref.Branch.IsZero() {
		return driver.Record{}, false, fmt.Errorf("gateattest: point read of %q returned another record", ref.ID)
	}
	return record, true, nil
}

func decodeGateDocument(record driver.Record, ref model.Ref) (pipeline.Document, error) {
	doc, err := pipeline.DecodeDocument(record.Body)
	if err != nil {
		return pipeline.Document{}, fmt.Errorf("gateattest: gate node %q does not decode: %w", ref.ID, err)
	}
	if doc.ID != ref.ID {
		return pipeline.Document{}, fmt.Errorf("gateattest: gate node %q stores id %q", ref.ID, doc.ID)
	}
	return doc, nil
}

func nodeStatus(doc pipeline.Document) string {
	status, _ := doc.Fields["status"].(string)
	return status
}

// unsupportedShape names a node shape RecordGateNode cannot settle, or "".
func unsupportedShape(doc pipeline.Document) string {
	switch {
	case doc.Name != "" || doc.Slug != nil:
		return "named node"
	case len(doc.Links) != 0 || doc.Parent != nil || doc.ParentMetadata != nil:
		return "node with edges"
	case doc.Lease != nil:
		return "claimed node"
	case doc.Archived:
		return "archived node"
	case doc.Status != "":
		return "legacy node with a top-level status"
	case !validKey(nodeStatus(doc)):
		return "node without a valid status"
	}
	return ""
}

func unsupportedNode(id, reason string) error {
	return fmt.Errorf("%w (%s %q): %w", ErrUnsupportedNode, reason, id, driver.ErrUnsupported)
}
