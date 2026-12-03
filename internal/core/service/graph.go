package service

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/pipeline"
	"github.com/buildbetter-app/plugs/internal/core/port"
	"github.com/buildbetter-app/plugs/internal/core/scopemigration"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	workflowplugin "github.com/buildbetter-app/plugs/plugins/workflow"
)

type queryReader interface {
	Query(context.Context, driver.Query) (driver.Page[driver.Record], error)
}

type storedBead struct {
	record driver.Record
	doc    pipeline.Document
}

// Strict envelope decoding preserves canonical direct parents; a malformed
// relation cannot become an observed absence in a guard or count query.
func decodeDocument(raw []byte) (pipeline.Document, error) {
	var doc pipeline.Document
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		if doc.Name == "" || !strings.HasPrefix(err.Error(), "json: unknown field ") {
			return doc, failure("invalid_params", "unsupported bead document shape")
		}
		// The migration retains opaque outer extensions. Decode known fields
		// again so an earlier extension cannot mask a later type mismatch.
		doc = pipeline.Document{}
		dec = json.NewDecoder(bytes.NewReader(raw))
		dec.UseNumber()
		if err := dec.Decode(&doc); err != nil {
			return doc, failure("invalid_params", "invalid migrated node")
		}
	}
	if err := dec.Decode(new(any)); err != io.EOF || doc.ID == "" || doc.Type == "" || doc.Fields == nil {
		return doc, failure("invalid_params", "invalid bead document")
	}
	if err := doc.ReadNodeCore(raw); err != nil {
		return doc, failure("invalid_params", err.Error())
	}
	for _, at := range []*time.Time{doc.CreatedAt, doc.StartedAt, doc.ClosedAt} {
		if at != nil && at.IsZero() {
			return doc, failure("invalid_params", "invalid stored lifecycle time")
		}
	}
	if doc.Parent != nil {
		if err := doc.Parent.Validate(); err != nil || !doc.Parent.IsID() || doc.Parent.ID == "" || !doc.Parent.Branch.IsZero() {
			return doc, failure("invalid_params", "invalid stored parent")
		}
		if _, err := driver.NewClosureSentinel(doc.Parent.ID); err != nil {
			return doc, failure("invalid_params", "invalid stored parent")
		}
	}
	for i, link := range doc.Links {
		kind, err := link.TargetKind.Normalized()
		if err != nil || model.ValidateLinkTarget(kind, link.To) != nil {
			return doc, failure("invalid_params", "invalid stored link target")
		}
		doc.Links[i].TargetKind = kind
	}
	parent, err := pipeline.HierarchyParent(doc)
	if err != nil {
		return doc, err
	}
	if err := doc.ValidateLinkIdentities(); err != nil {
		return doc, failure("invalid_params", "invalid stored link target")
	}
	doc.Parent = parent
	// Preserve member presence before Go zero values erase null/empty provenance.
	var envelope struct {
		Comments  json.RawMessage `json:"comments"`
		CreatedAt json.RawMessage `json:"createdAt"`
		StartedAt json.RawMessage `json:"startedAt"`
		ClosedAt  json.RawMessage `json:"closedAt"`
	}
	if json.Unmarshal(raw, &envelope) != nil {
		return doc, failure("invalid_params", "invalid bead document")
	}
	for _, at := range []json.RawMessage{envelope.CreatedAt, envelope.StartedAt, envelope.ClosedAt} {
		if bytes.Equal(bytes.TrimSpace(at), []byte("null")) {
			return doc, failure("invalid_params", "stored lifecycle time must be an instant or absent")
		}
	}
	if len(envelope.Comments) != 0 {
		var comments []map[string]json.RawMessage
		if bytes.Equal(bytes.TrimSpace(envelope.Comments), []byte("null")) || json.Unmarshal(envelope.Comments, &comments) != nil {
			return doc, failure("invalid_params", "invalid stored comments")
		}
		for _, comment := range comments {
			for key := range comment {
				switch key {
				case "body", "principal", "time", "origin", "sourceAuthor", "sourceTime":
				default:
					return doc, failure("invalid_params", "unsupported stored comment member")
				}
			}
			for _, key := range []string{"body", "principal", "time"} {
				value, exists := comment[key]
				if !exists || bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
					return doc, failure("invalid_params", "invalid stored comment member")
				}
			}
			origin, imported := comment["origin"]
			if !imported {
				if _, exists := comment["sourceAuthor"]; exists {
					return doc, failure("invalid_params", "legacy comment has source provenance")
				}
				if _, exists := comment["sourceTime"]; exists {
					return doc, failure("invalid_params", "legacy comment has source provenance")
				}
			} else {
				var value string
				if json.Unmarshal(origin, &value) != nil || value != "import" {
					return doc, failure("invalid_params", "invalid comment origin")
				}
				if at, exists := comment["sourceTime"]; !exists || bytes.Equal(bytes.TrimSpace(at), []byte("null")) {
					return doc, failure("invalid_params", "missing comment source time")
				}
				if author, exists := comment["sourceAuthor"]; exists {
					var value string
					if bytes.Equal(bytes.TrimSpace(author), []byte("null")) || json.Unmarshal(author, &value) != nil || value == "" {
						return doc, failure("invalid_params", "invalid comment source author")
					}
				}
			}
		}
	}
	for _, comment := range doc.Comments {
		if err := comment.Validate(); err != nil {
			return doc, failure("invalid_params", "invalid stored comment provenance")
		}
	}
	if v, exists := doc.Fields["status"]; exists {
		if _, ok := v.(string); !ok {
			return doc, failure("invalid_params", "status must be a string")
		}
	}

	return doc, nil
}

func (o *Ontology) decodeRecord(record driver.Record) (pipeline.Document, error) {
	doc, err := decodeDocument(record.Body)
	if err != nil {
		return doc, err
	}
	return doc, ValidateStoredBead(o.effective(doc.Project), doc, record.Revision)
}

// EnvelopeCheck validates a decoded core name against its stored record revision.
type EnvelopeCheck func(name string, revision model.Revision) error

// NewEnvelopeCheck binds the identity format to the reader which supplied the
// rows. All pages use one observation, including proof of marker absence.
// Pre-cutover history keeps its original envelope after publication.
func NewEnvelopeCheck(ctx context.Context, reader port.SnapshotReader, verifier *scopemigration.IdentityVerifier) EnvelopeCheck {
	epoch := sync.OnceValues(func() (model.Revision, error) {
		// Writer guards can use the creation epoch authenticated on this tracked
		// snapshot. A reader without that capability must observe the marker.
		if verifier == nil {
			if revision, supplied, err := pipeline.TrackedCreationRevision(reader); supplied || err != nil {
				return revision, err
			}
		}
		seal, err := verifier.Epoch(ctx, reader)
		if err != nil || seal == nil {
			return "", err
		}
		return model.Natural64(seal.Revision), nil
	})
	return func(name string, revision model.Revision) error {
		since, err := epoch()
		if err != nil {
			return mapped(err)
		}
		return checkEnvelopeAtEpoch(name, revision, since)
	}
}

func checkEnvelopeAtEpoch(name string, revision, since model.Revision) error {
	modern := false
	if since != "" && since != "0" {
		order, err := revision.Compare(since)
		if err != nil {
			return failure("internal_error", "invalid node revision at the migration boundary")
		}
		modern = order >= 0
	}
	if (name != "") != modern {
		return failure("internal_error", "stored bead envelope disagrees with the authenticated migration revision")
	}
	return nil
}

// Get and historical pages decode with the contract visible to their reader.
func (s *Service) beadReadDecoder(ctx context.Context, reader driver.Reader, historical bool) func(driver.Record) (pipeline.Document, error) {
	resolve := func(project string) (ontology.Effective, error) { return s.ontology.effective(project), nil }
	if historical && s.historicalOntology != nil {
		resolve = historicalOntologyResolver(ctx, reader, s.historicalOntology)
	}
	check := NewEnvelopeCheck(ctx, reader, s.identityVerifier)
	return func(record driver.Record) (pipeline.Document, error) {
		doc, err := decodeBeadWithContract(record, resolve)
		if err != nil {
			return doc, err
		}
		return doc, check(doc.Name, record.Revision)
	}
}

func decodeBeadWithContract(record driver.Record, resolve func(string) (ontology.Effective, error)) (pipeline.Document, error) {
	doc, err := decodeDocument(record.Body)
	if err != nil || !record.Ref.IsID() || doc.ID != record.Ref.ID || !record.Ref.Branch.IsZero() {
		return doc, failure("internal_error", "invalid persisted bead")
	}
	contract, err := resolve(doc.Project)
	if err != nil {
		return doc, err
	}
	if err := ValidateStoredBead(contract, doc, record.Revision); err != nil {
		return doc, failure("internal_error", "invalid persisted bead")
	}
	return doc, nil
}

// ValidateStoredBead checks a structurally decoded image against the field
// epoch and edge declarations visible in its content snapshot.
func ValidateStoredBead(contract ontology.Effective, doc pipeline.Document, revision model.Revision) error {
	if err := doc.CheckNodeRevision(revision); err != nil {
		return err
	}
	if err := violationsError(contract.CheckStoredFields(doc.Type, doc.Fields, revision)); err != nil {
		return err
	}
	return pipeline.ValidateDocumentEdges(doc, contract)
}

func priority(doc pipeline.Document) (int, error) {
	p, violations := ontology.Priority(state(doc))
	return p, violationsError(violations)
}

// scanBeads reads one pinned snapshot, including every page, and never reports
// a partial graph as complete. ClaimNext relies on this uncapped lazy walk so
// large ready sets remain traversable without a hidden terminal null.
func (o *Ontology) scanBeads(ctx context.Context, r port.SnapshotReader, verifier *scopemigration.IdentityVerifier) (map[string]storedBead, error) {
	check := NewEnvelopeCheck(ctx, r, verifier)
	return scanBeadRecords(ctx, r, func(record driver.Record) (pipeline.Document, error) {
		doc, err := o.decodeRecord(record)
		if err != nil {
			return doc, failure("internal_error", "invalid persisted bead")
		}
		return doc, check(doc.Name, record.Revision)
	})
}

func collectBeadPages(ctx context.Context, r queryReader, collect func([]driver.Record, map[string]storedBead) error) (map[string]storedBead, error) {
	graph := map[string]storedBead{}
	var cursor *driver.Cursor
	for {
		page, err := r.Query(ctx, driver.Query{Filter: map[string]any{"kind": "bead"}, Limit: 1000, Cursor: cursor})
		if err != nil {
			return nil, mapped(err)
		}
		if err := collect(page.Items, graph); err != nil {
			return nil, err
		}
		if page.NextCursor == nil {
			return graph, nil
		}
		if len(page.Items) == 0 {
			return nil, failure("internal_error", "driver returned a non-advancing page")
		}
		cursor = page.NextCursor
	}
}

func addGraphBead(graph map[string]storedBead, record driver.Record, doc pipeline.Document) error {
	if doc.ID != record.Ref.ID || !record.Ref.Branch.IsZero() {
		return failure("internal_error", "invalid persisted bead")
	}
	if _, exists := graph[doc.ID]; exists {
		return failure("internal_error", "duplicate bead in snapshot")
	}
	graph[doc.ID] = storedBead{record, doc}
	return nil
}

func scanBeadRecords(ctx context.Context, r queryReader, decode func(driver.Record) (pipeline.Document, error)) (map[string]storedBead, error) {
	return collectBeadPages(ctx, r, func(records []driver.Record, graph map[string]storedBead) error {
		for _, record := range records {
			doc, err := decode(record)
			if err != nil {
				return err
			}
			if err := addGraphBead(graph, record, doc); err != nil {
				return err
			}
		}
		return nil
	})
}

// Bound additional decoding workers across concurrent requests. Only independent
// JSON decoding runs in parallel. The pinned reader, ontology resolution,
// validation and selection of the first error stay in original storage order.
var readyDecodeSlots = make(chan struct{}, 3)

func (o *Ontology) scanGuardedBeads(ctx context.Context, r port.SnapshotReader, verifier *scopemigration.IdentityVerifier) (map[string]storedBead, error) {
	check := NewEnvelopeCheck(ctx, r, verifier)
	return collectBeadPages(ctx, r, func(records []driver.Record, graph map[string]storedBead) error {
		type result struct {
			doc pipeline.Document
			err error
		}
		decoded := make([]result, len(records))
		workers := 1
		limit := min(1+cap(readyDecodeSlots), runtime.GOMAXPROCS(0), (len(records)+63)/64)
	reserve:
		for workers < limit {
			select {
			case readyDecodeSlots <- struct{}{}:
				workers++
			default:
				break reserve
			}
		}
		decode := func(start int) {
			for i := start; i < len(records); i += workers {
				if ctx.Err() != nil {
					return
				}
				decoded[i].doc, decoded[i].err = decodeDocument(records[i].Body)
			}
		}
		var wg sync.WaitGroup
		for start := 1; start < workers; start++ {
			wg.Go(func() { defer func() { <-readyDecodeSlots }(); decode(start) })
		}
		decode(0)
		wg.Wait()
		if err := ctx.Err(); err != nil {
			return err
		}
		for i, record := range records {
			doc := decoded[i].doc
			if decoded[i].err != nil || ValidateStoredBead(o.effective(doc.Project), doc, record.Revision) != nil {
				return failure("internal_error", "invalid persisted bead")
			}
			if err := check(doc.Name, record.Revision); err != nil {
				return err
			}
			if err := addGraphBead(graph, record, doc); err != nil {
				return err
			}
		}
		return nil
	})
}

func state(doc pipeline.Document) ontology.BeadState {
	fields := make(map[string]any, len(doc.Fields))
	for k, v := range doc.Fields {
		if k != "status" {
			fields[k] = v
		}
	}
	status, _ := doc.Fields["status"].(string)
	return ontology.BeadState{ID: doc.ID, Project: doc.Project, Type: doc.Type, Status: status, Fields: fields}
}

// nodeState presents the core name to a type that declares the historical
// title alias. The detached fields do not become a second stored authority.
func nodeState(e ontology.Effective, doc pipeline.Document) ontology.BeadState {
	row := state(doc)
	if doc.Name != "" && e.DeclaresField(doc.Type, "title") {
		row.Fields["title"] = doc.Name
	}
	return row
}

func (o *Ontology) noOpenBlockers(doc pipeline.Document, graph map[string]storedBead) (bool, error) {
	if blocked, _ := doc.Fields["blocked"].(bool); blocked {
		return false, nil
	}
	terminal := func(target storedBead) bool {
		effective := o.effective(target.doc.Project)
		return effective.SatisfiesBlocks(state(target.doc).Status)
	}
	for _, link := range doc.Links {
		switch link.Kind {
		case "relates-to", "related", "discovered-from", "replies-to", "duplicates", "supersedes", "authored-by", "assigned-to", "approved-by", "attests", "tracks", "until", "caused-by", "validates", "delegated-from":
			continue
		case "blocks", "conditional-blocks", "waits-for":
			if link.TargetKind == model.LinkTargetExternal {
				// External blockers remain unknown, even if their exact ID
				// happens to name a terminal bead in the local graph.
				return false, nil
			}
			blocker, exists := graph[link.To.ID]
			if !exists || !link.To.IsID() || !link.To.Branch.IsZero() {
				// Keep the unresolved edge in the source image, but do not
				// infer that an external blocker is terminal. Readiness is
				// deliberately fail-closed until the target can be read.
				return false, nil
			}
			s := state(blocker.doc)
			effective := o.effective(s.Project)
			satisfied := terminal(blocker)
			if link.Kind == "conditional-blocks" {
				satisfied = effective.SatisfiesConditionalBlocks(s.Status)
			}
			if link.Kind == "waits-for" {
				satisfied = o.waitsForSatisfied(link, blocker, graph)
			}
			if !satisfied {
				return false, nil
			}
		default:
			// Valid custom dependency kinds are retained but have no core
			// scheduling or blocker effect.
			continue
		}
	}
	return true, nil
}

// waitsForSatisfied evaluates the complete tracked graph already acquired by
// the ontology guard. Explicit metadata follows the pinned waits-for formula:
// an open child blocks unless any-children has a terminal child; also_blocks
// additionally requires the spawner itself to be terminal.
func (o *Ontology) waitsForSatisfied(link pipeline.Link, spawner storedBead, graph map[string]storedBead) bool {
	terminal := func(row storedBead) bool {
		return o.effective(row.doc.Project).SatisfiesBlocks(state(row.doc).Status)
	}
	if !link.Metadata.HasPredicate() {
		// Preserve the legacy terminal-spawner/all-children fallback.
		return terminal(spawner) || o.noOpenChildren(spawner.doc, graph)
	}
	if link.Metadata.AlsoBlocks && !terminal(spawner) {
		return false
	}
	openChild, terminalChild := false, false
	for _, child := range graph {
		member := child.doc.Parent != nil && child.doc.Parent.ID == spawner.doc.ID
		if !member {
			for _, edge := range child.doc.Links {
				if edge.TargetKind != model.LinkTargetExternal && edge.Kind == "parent-child" && edge.To.ID == spawner.doc.ID {
					member = true
					break
				}
			}
		}
		if member {
			if terminal(child) {
				terminalChild = true
			} else {
				openChild = true
			}
		}
	}
	return !openChild || link.Metadata.Gate == "any-children" && terminalChild
}

// readyDependencies extends the close-guard blocker predicate with the
// scheduling-only hierarchy edges. Parent-child and an explicit parent affect
// ready membership, but they are not blockers for closing the child itself.
func (o *Ontology) readyDependencies(doc pipeline.Document, graph map[string]storedBead) (bool, error) {
	ready, err := o.noOpenBlockers(doc, graph)
	if err != nil || !ready {
		return ready, err
	}
	for _, link := range doc.Links {
		if link.Kind == "parent-child" && link.TargetKind == model.LinkTargetExternal {
			return false, nil
		}
	}
	return o.readyAncestors(doc, graph)
}

// readyAncestors applies canonical parent scheduling to ready and fresh claims.
// It deliberately leaves close and settlement's direct blocker guard unchanged.
func (o *Ontology) readyAncestors(doc pipeline.Document, graph map[string]storedBead) (bool, error) {
	subjectID := doc.ID
	seen := map[string]bool{doc.ID: true}
	for {
		parent, err := pipeline.HierarchyParent(doc)
		if err != nil {
			return false, err
		}
		if parent == nil {
			return true, nil
		}
		row, exists := graph[parent.ID]
		if !exists || !parent.IsID() || !parent.Branch.IsZero() || seen[parent.ID] {
			return false, nil
		}
		status := state(row.doc).Status
		ancEff := o.effective(row.doc.Project)
		var isKnown, isBacklog, isTerminal bool
		if ancEff.Edition2Mode() {
			_, isKnown = ancEff.Status(status)
			if ancEff.GCompatibility() != nil {
				c, ok := ancEff.Category(status)
				isKnown, isBacklog, isTerminal = ok, c.Backlog(), c.Terminal()
			} else {
				isBacklog = ancEff.GStatusInSet(row.doc.Type, "backlog", status)
				isTerminal = ancEff.GIsTerminalStatus(row.doc.Type, status)
			}
		} else {
			category, known := ancEff.Category(status)
			isKnown, isBacklog, isTerminal = known, category.Backlog(), category.Terminal()
		}
		if !isKnown || row.doc.Fields["blocked"] == true {
			return false, nil
		}
		if isBacklog && !o.importedDeferredParentAllows(row.doc, status, doc.ID == subjectID) {
			return false, nil
		}
		// Terminal ancestors' dependency links have no scheduling effect.
		if !isTerminal {
			unblocked, err := o.noOpenBlockers(row.doc, graph)
			if err != nil || !unblocked {
				return unblocked, err
			}
		}
		seen[parent.ID] = true
		doc = row.doc
	}
}

// Beads' defer date excludes direct children only. Live blockers still
// propagate through imported deferred ancestors, as for other live parents.
func (o *Ontology) importedDeferredParentAllows(parent pipeline.Document, status string, direct bool) bool {
	var sourceStatus string
	if status != "deferred" || json.Unmarshal(parent.Metadata["beads.source.status"], &sourceStatus) != nil || sourceStatus != "deferred" {
		return false
	}
	if raw := parent.Metadata["beads.source.defer_until"]; direct && len(raw) != 0 {
		var until *time.Time
		return json.Unmarshal(raw, &until) == nil && (until == nil || !until.After(o.now()))
	}
	return true
}

// A guarded callback or a returned page may edit its fields. The decoded
// graph reused by another reader must remain immutable, including nested JSON.
func cloneReadyJSON(value any) any {
	switch v := value.(type) {
	case map[string]any:
		out := make(map[string]any, len(v))
		for key, item := range v {
			out[key] = cloneReadyJSON(item)
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, item := range v {
			out[i] = cloneReadyJSON(item)
		}
		return out
	}
	return value
}

func readyBeadValue(row storedBead, guarded bool) (Bead, error) {
	bead, err := beadValue(row)
	if err != nil || !guarded {
		return bead, err
	}
	bead.Fields = cloneReadyJSON(bead.Fields).(map[string]any)
	for i := range bead.Links {
		if m := bead.Links[i].Metadata; m != nil {
			v := m.Clone()
			bead.Links[i].Metadata = &v
		}
	}
	return bead, nil
}

func beadValue(row storedBead) (Bead, error) {
	doc := row.doc
	metadata := map[string]any{}
	for k, raw := range doc.Metadata {
		var v any
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.UseNumber()
		if err := dec.Decode(&v); err != nil {
			return Bead{}, failure("internal_error", "invalid persisted metadata")
		}
		metadata[k] = v
	}
	parent := ""
	if doc.Parent != nil {
		parent = doc.Parent.ID
	}
	createdAt, _ := doc.CreationTime()
	status, _ := doc.Fields["status"].(string)
	bead := Bead{ID: doc.ID, Name: doc.Name, Slug: doc.Slug, Type: doc.Type, Project: doc.Project, Revision: row.record.Revision, Status: status, Fields: doc.Fields, Metadata: metadata, Labels: append([]string(nil), doc.Labels...), Parent: parent, Blocked: doc.Fields["blocked"] == true, CreatedAt: createdAt}
	for _, link := range doc.Links {
		bead.Links = append(bead.Links, workflowplugin.RelationView{From: doc.ID, To: link.To, External: link.TargetKind == model.LinkTargetExternal, Kind: link.Kind, Properties: link.Properties.Clone(), Metadata: link.Metadata})
	}
	return bead, nil
}

func beadPriority(bead Bead) (int, error) {
	fields := make(map[string]any, len(bead.Fields))
	for key, value := range bead.Fields {
		fields[key] = value
	}
	return priority(pipeline.Document{ID: bead.ID, Type: bead.Type, Project: bead.Project, Fields: fields})
}

func sortedIDs(graph map[string]storedBead) []string {
	ids := make([]string, 0, len(graph))
	for id := range graph {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}
