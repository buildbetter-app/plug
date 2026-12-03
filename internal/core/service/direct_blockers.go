package service

import (
	"context"
	"encoding/json"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/pipeline"
	"github.com/buildbetter-app/plugs/internal/core/scopemigration"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// DirectBlockerState is the authoritative state of one stored direct edge in
// the supplied reader snapshot. Unknown is deliberately distinct from an
// unsatisfied status: a missing blocker or unavailable ontology cannot be
// presented as a readable reason.
type DirectBlockerState string

const (
	DirectBlockerSatisfied   DirectBlockerState = "satisfied"
	DirectBlockerUnsatisfied DirectBlockerState = "unsatisfied"
	DirectBlockerUnknown     DirectBlockerState = "unknown"
)

// DirectBlockerEdge is a read-only verdict for one direct blocking edge. The
// blocker reference is retained for the consumer to apply its own current-read
// authorization; this service never authorizes or redacts a resource.
type DirectBlockerEdge struct {
	TargetKind model.LinkTargetKind
	Blocker    model.Ref
	Kind       string
	Project    string
	Status     string
	State      DirectBlockerState
	Reason     string
}

// DirectBlockerVerdict is bounded to the dependent's stored direct edges.
// Waits-for evaluates their direct child fanout, never transitive blockers,
// and all source reads remain on the supplied pinned reader.
type DirectBlockerVerdict struct {
	Dependent   model.Ref
	Edges       []DirectBlockerEdge
	HiddenCount int
}

// DirectBlockerRequest identifies one dependent and the durable ontology
// source used for each blocker project in the same reader snapshot.
type DirectBlockerRequest struct {
	Verifier  *scopemigration.IdentityVerifier
	Dependent model.Ref
	Ontology  OntologySourceLocator
	Limit     int
}

const (
	directBlockerDefaultLimit = 100
	directBlockerMaxLimit     = 1000
)

// ReadDirectBlockers evaluates the dependent's direct blocks,
// conditional-blocks and waits-for links against the caller's pinned reader.
// Waits-for uses the same child predicate as readiness and close guards.
// Ontology, blocker and child records use that same snapshot. A published
// identity migration additionally requires its independently retained receipt.
func ReadDirectBlockers(ctx context.Context, reader driver.Reader, req DirectBlockerRequest) (DirectBlockerVerdict, error) {
	return readDirectBlockers(ctx, reader, req, nil)
}

// DirectBlockerVisibility checks current read access to a stored direct target.
// The view supplies this capability; missing and external targets never call it.
type DirectBlockerVisibility func(driver.Record) (bool, error)

// ReadVisibleDirectBlockers evaluates only readable direct targets. A denied
// target contributes one hidden edge without consulting its ontology or state.
// A visible waits-for may independently need that row's child status.
func ReadVisibleDirectBlockers(ctx context.Context, reader driver.Reader, req DirectBlockerRequest, visible DirectBlockerVisibility) (DirectBlockerVerdict, error) {
	if visible == nil {
		return DirectBlockerVerdict{}, failure("invalid_params", "view blocker evaluation requires current read authorization")
	}
	return readDirectBlockers(ctx, reader, req, visible)
}

func readDirectBlockers(ctx context.Context, reader driver.Reader, req DirectBlockerRequest, visible DirectBlockerVisibility) (DirectBlockerVerdict, error) {
	if err := ctx.Err(); err != nil {
		return DirectBlockerVerdict{}, err
	}
	if reader == nil {
		return DirectBlockerVerdict{}, failure("invalid_params", "direct blocker verdict requires a pinned reader")
	}
	if err := namedRef(req.Dependent); err != nil {
		return DirectBlockerVerdict{}, err
	}
	if req.Ontology == nil {
		return DirectBlockerVerdict{}, failure("invalid_params", "direct blocker verdict requires an ontology source locator")
	}
	limit := req.Limit
	if limit == 0 {
		limit = directBlockerDefaultLimit
	}
	if limit < 1 || limit > directBlockerMaxLimit {
		return DirectBlockerVerdict{}, failure("invalid_params", "direct blocker limit must be between 1 and 1000")
	}
	rows, err := reader.Get(ctx, []model.Ref{req.Dependent})
	if err != nil {
		return DirectBlockerVerdict{}, mapped(err)
	}
	if len(rows) != 1 || rows[0].Kind != "bead" {
		return DirectBlockerVerdict{}, failure("not_found", "dependent bead was not found")
	}
	evaluation := directBlockerEvaluation{reader: reader, locate: req.Ontology, checkEnvelope: NewEnvelopeCheck(ctx, reader, req.Verifier), sources: NewPinnedOntologies(ctx, reader),
		compiled: map[string]ontology.Effective{}, known: map[string]bool{}, available: map[string]bool{}}
	dependent, err := evaluation.decodeRecord(ctx, rows[0])
	if err != nil {
		return DirectBlockerVerdict{}, err
	}
	if dependent.ID != req.Dependent.ID {
		return DirectBlockerVerdict{}, failure("internal_error", "invalid persisted dependent bead")
	}
	links := make([]pipeline.Link, 0, len(dependent.Links))
	for _, link := range dependent.Links {
		if link.Kind != "blocks" && link.Kind != "conditional-blocks" && link.Kind != "waits-for" {
			continue
		}
		if len(links) == limit {
			return DirectBlockerVerdict{}, failure("closure_too_large", "direct blocker candidate bound exceeded")
		}
		links = append(links, link)
	}
	verdict := DirectBlockerVerdict{Dependent: req.Dependent, Edges: make([]DirectBlockerEdge, 0, len(links))}
	if len(links) == 0 {
		return verdict, nil
	}
	refs := make([]model.Ref, 0, len(links))
	seenRefs := make(map[string]bool, len(links))
	for _, link := range links {
		if link.TargetKind == model.LinkTargetExternal || !link.To.IsID() || !link.To.Branch.IsZero() {
			continue
		}
		if seenRefs[link.To.ID] {
			continue
		}
		seenRefs[link.To.ID] = true
		refs = append(refs, link.To)
	}
	blockerRows := []driver.Record{}
	if len(refs) != 0 {
		blockerRows, err = reader.Get(ctx, refs)
		if err != nil {
			return DirectBlockerVerdict{}, mapped(err)
		}
	}
	byID := make(map[string]driver.Record, len(blockerRows))
	for _, row := range blockerRows {
		if row.Kind == "bead" && row.Ref.IsID() && row.Ref.Branch.IsZero() {
			byID[row.Ref.ID] = row
		}
	}

	if visible != nil {
		evaluation.hidden = make(map[string]bool)
		for _, ref := range refs {
			row, found := byID[ref.ID]
			if !found {
				continue
			}
			allowed, err := visible(row)
			if err != nil {
				return DirectBlockerVerdict{}, err
			}
			evaluation.hidden[ref.ID] = !allowed
		}
	}

	for _, link := range links {
		edge := DirectBlockerEdge{Blocker: link.To, Kind: link.Kind, TargetKind: link.TargetKind}
		if link.TargetKind == model.LinkTargetExternal || !link.To.IsID() || !link.To.Branch.IsZero() {
			edge.State, edge.Reason = DirectBlockerUnknown, "blocker reference is unresolved"
			verdict.Edges = append(verdict.Edges, edge)
			continue
		}
		row, ok := byID[link.To.ID]
		if !ok {
			edge.State, edge.Reason = DirectBlockerUnknown, "blocker is missing from the snapshot"
			verdict.Edges = append(verdict.Edges, edge)
			continue
		}
		if evaluation.hidden[link.To.ID] {
			verdict.HiddenCount++
			continue
		}
		blocker, decodeErr := evaluation.decodeRecord(ctx, row)
		if decodeErr != nil {
			return DirectBlockerVerdict{}, decodeErr
		}
		if blocker.ID != row.Ref.ID {
			return DirectBlockerVerdict{}, failure("internal_error", "invalid persisted blocker bead")
		}
		edge.Project = blocker.Project
		edge.Status, _ = blocker.Fields["status"].(string)
		effective, available, err := evaluation.effective(ctx, blocker.Project)
		if err != nil {
			return DirectBlockerVerdict{}, err
		}
		if !available {
			edge.State, edge.Reason = DirectBlockerUnknown, "blocker ontology is unavailable in the snapshot"
			verdict.Edges = append(verdict.Edges, edge)
			continue
		}
		if _, statusKnown := effective.Status(edge.Status); !statusKnown {
			edge.State, edge.Reason = DirectBlockerUnknown, "blocker status is unknown to its project ontology"
			verdict.Edges = append(verdict.Edges, edge)
			continue
		}
		satisfied := effective.SatisfiesBlocks(edge.Status)
		if link.Kind == "conditional-blocks" {
			satisfied = effective.SatisfiesConditionalBlocks(edge.Status)
		}
		if link.Kind == "waits-for" {
			state, err := evaluation.waitsFor(ctx, link, storedBead{row, blocker})
			if err != nil {
				return DirectBlockerVerdict{}, err
			}
			if state == DirectBlockerUnknown {
				edge.State, edge.Reason = state, "waits-for child state is unknown"
				verdict.Edges = append(verdict.Edges, edge)
				continue
			}
			satisfied = state == DirectBlockerSatisfied
		}
		if satisfied {
			edge.State = DirectBlockerSatisfied
		} else {
			edge.State = DirectBlockerUnsatisfied
			if link.Kind == "conditional-blocks" {
				edge.Reason = "blocker status does not satisfy conditional-blocks"
			} else if link.Kind == "waits-for" {
				edge.Reason = "waits-for predicate is unsatisfied"
			} else {
				edge.Reason = "blocker status does not satisfy blocks"
			}
		}
		verdict.Edges = append(verdict.Edges, edge)
	}
	return verdict, nil
}

type directBlockerEvaluation struct {
	checkEnvelope     EnvelopeCheck
	sources           *PinnedOntologies
	reader            driver.Reader
	locate            OntologySourceLocator
	compiled          map[string]ontology.Effective
	known             map[string]bool
	available         map[string]bool
	graph             map[string]storedBead
	hidden            map[string]bool
	unknownMembership bool
}

func (e *directBlockerEvaluation) decodeRecord(ctx context.Context, record driver.Record) (pipeline.Document, error) {
	doc, err := decodeDocument(record.Body)
	if err != nil {
		return doc, failure("internal_error", "invalid persisted bead")
	}
	contract, _, err := e.effective(ctx, doc.Project)
	if err != nil {
		return doc, err
	}
	if err := ValidateStoredBead(contract, doc, record.Revision); err != nil {
		return doc, failure("internal_error", "invalid persisted bead")
	}
	return doc, e.checkEnvelope(doc.Name, record.Revision)
}

func (e *directBlockerEvaluation) effective(ctx context.Context, project string) (ontology.Effective, bool, error) {
	if !e.known[project] {
		effective, ok, err := e.sources.Lookup(e.locate, project)
		if err != nil {
			return ontology.Effective{}, false, err
		}
		e.compiled[project], e.available[project], e.known[project] = effective, ok, true
	}
	return e.compiled[project], e.available[project], nil
}

func (e *directBlockerEvaluation) waitsFor(ctx context.Context, link pipeline.Link, spawner storedBead) (DirectBlockerState, error) {
	terminal := e.compiled[spawner.doc.Project].SatisfiesBlocks(state(spawner.doc).Status)
	if !link.Metadata.HasPredicate() && terminal {
		return DirectBlockerSatisfied, nil
	}
	if link.Metadata != nil && link.Metadata.AlsoBlocks && !terminal {
		return DirectBlockerUnsatisfied, nil
	}
	if e.graph == nil {
		// A complete paginated scan on this reader is necessary for both Parent
		// and legacy parent-child edges. A failed page cannot mean no children.
		graph, err := scanBeadRecords(ctx, e.reader, func(record driver.Record) (pipeline.Document, error) {
			if e.hidden != nil {
				// A view needs only membership to select the spawner's children.
				// Unrelated rows cannot affect its verdict through field or edge errors.
				parent, err := waitsForParent(record.Body)
				if err != nil {
					if !e.hidden[record.Ref.ID] {
						return pipeline.Document{}, failure("internal_error", "invalid persisted hierarchy")
					}
					e.unknownMembership = true
				}
				return pipeline.Document{ID: record.Ref.ID, Parent: parent}, nil
			}
			return e.decodeRecord(ctx, record)
		})
		if err != nil {
			return "", err
		}
		e.graph = graph
	}
	if e.unknownMembership {
		return DirectBlockerUnknown, nil
	}
	for _, child := range e.graph {
		member := child.doc.Parent != nil && child.doc.Parent.ID == spawner.doc.ID
		for _, edge := range child.doc.Links {
			member = member || edge.TargetKind != model.LinkTargetExternal && edge.Kind == "parent-child" && edge.To.ID == spawner.doc.ID
		}
		if !member {
			continue
		}
		if e.hidden != nil && child.doc.Type == "" {
			if e.hidden[child.doc.ID] {
				// This row is concealed as a direct target. The visible
				// aggregate still consumes its own child's status and project.
				var fact struct {
					Project string
					Fields  struct{ Status string }
				}
				if json.Unmarshal(child.record.Body, &fact) != nil || fact.Fields.Status == "" {
					return DirectBlockerUnknown, nil
				}
				child.doc.Project = fact.Project
				child.doc.Fields = map[string]any{"status": fact.Fields.Status}
			} else {
				doc, err := e.decodeRecord(ctx, child.record)
				if err != nil {
					return "", err
				}
				child.doc = doc
			}
			e.graph[child.doc.ID] = child
		}
		effective, available, err := e.effective(ctx, child.doc.Project)
		if err != nil {
			return "", err
		}
		if !available {
			return DirectBlockerUnknown, nil
		}
		if _, known := effective.Status(state(child.doc).Status); !known {
			return DirectBlockerUnknown, nil
		}
	}
	// Compile every relevant child's own project before reusing the canonical
	// graph predicate. Unknown ontology/status cannot satisfy a child predicate.
	o := NewOntology(func(project string) ontology.Effective { return e.compiled[project] })
	if o.waitsForSatisfied(link, spawner, e.graph) {
		return DirectBlockerSatisfied, nil
	}
	return DirectBlockerUnsatisfied, nil
}

// waitsForParent projects only the membership needed by the aggregate.
// Validate the two supported parent representations with the same hierarchy
// rules as the full decoder, without decoding unrelated edges or properties.
func waitsForParent(body []byte) (*model.Ref, error) {
	var routing struct {
		Parent singleRoutingMember
		Links  singleRoutingMember
	}
	if err := json.Unmarshal(body, &routing); err != nil {
		return nil, err
	}
	doc := pipeline.Document{}
	if routing.Parent != nil && string(routing.Parent) != "null" {
		parent, err := waitsForParentRef(routing.Parent)
		if err != nil {
			return nil, err
		}
		doc.Parent = &parent
	}
	var links []json.RawMessage
	if routing.Links != nil {
		if err := json.Unmarshal(routing.Links, &links); err != nil {
			return nil, err
		}
	}
	for _, raw := range links {
		var kind string
		var targetKind model.LinkTargetKind
		var target, properties, metadata json.RawMessage
		members := map[string]any{"kind": &kind, "to": &target, "targetKind": &targetKind, "properties": &properties, "metadata": &metadata}
		if err := model.DecodeLinkMembers(raw, members); err != nil {
			return nil, err
		}
		if !model.ValidLinkKind(kind) || target == nil {
			return nil, failure("invalid_params", "stored link requires a kind and target reference")
		}
		if kind != "parent-child" || targetKind == model.LinkTargetExternal {
			continue
		}
		parent, err := waitsForParentRef(target)
		if err != nil {
			return nil, err
		}
		doc.Links = append(doc.Links, pipeline.Link{Kind: kind, To: parent, TargetKind: targetKind})
	}
	return pipeline.HierarchyParent(doc)
}

// A partial decode must not silently select the last of two routing values.
type singleRoutingMember json.RawMessage

func (r *singleRoutingMember) UnmarshalJSON(raw []byte) error {
	if *r != nil {
		return failure("invalid_params", "duplicate stored routing member")
	}
	*r = append(singleRoutingMember(nil), raw...)
	return nil
}

func waitsForParentRef(raw []byte) (model.Ref, error) {
	var ref model.Ref
	members := map[string]any{"id": &ref.ID, "branch": &ref.Branch}
	if err := model.DecodeLinkMembers(raw, members); err != nil {
		return model.Ref{}, err
	}
	if err := driver.ValidateHierarchyRef(ref); err != nil {
		return model.Ref{}, err
	}
	return ref, nil
}

// readOntologySource obtains the protected row at the caller's pinned view.
func readOntologySource(ctx context.Context, reader ontologyRecordReader, locate OntologySourceLocator, project string) (*driver.Record, error) {
	ref, err := locate(project)
	if err != nil {
		return nil, err
	}
	if ref.Validate() != nil || !protectedOntologyRef(ref) {
		return nil, failure("invalid_params", "ontology source locator returned an unprotected branch-zero ID")
	}
	return readOntologyRecord(ctx, reader, ref)
}

func compileOntologyRecord(ctx context.Context, reader ontologyRecordReader, row *driver.Record) (ontology.Snapshot, error) {
	if snapshot, isG, err := compileFormatGEnvelopeRecord(row.Body); isG {
		return snapshot, err
	}
	source, err := DecodeOntologySource(row.Body)
	if err != nil {
		return ontology.Snapshot{}, failure("invalid_params", "unsupported protected ontology source")
	}
	snapshot, problems := CompileStoredOntology(ctx, reader, *row, source)
	if len(problems) != 0 {
		return ontology.Snapshot{}, failure("invalid_params", "protected ontology source does not compile")
	}
	return snapshot, nil
}
