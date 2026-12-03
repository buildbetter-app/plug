package service

import (
	"encoding/json"
	"reflect"
	"sort"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/pipeline"
	"github.com/buildbetter-app/plugs/internal/core/port"
)

// The provisional generalized-ontology V1 runtime of edition-2 owned types
// (types declared by the extension layer attached to the effective catalog).
// Every other type keeps the edition-1 runtime unchanged.

// normalizeEdition2Transition lowers node.transition: the typed action is
// dispatched on the stored Before image of the single target node (never the
// proposal), and the only patch is fields.status set to the action's default
// target. Dispatch refusals are raised here with their typed codes and
// details. Trusted action context on any other method refuses.
func (o *Ontology) normalizeEdition2Transition(proposal port.ProposedChange) ([]port.Patch, error) {
	if proposal.Meta.Method != ontology.TransitionMethod {
		return nil, violationsError([]ontology.Violation{{Code: "invalid_params", Field: "action", Message: "a typed action requires node.transition", Reason: ontology.ReasonActionContext}})
	}
	if proposal.Meta.TargetStatus != nil {
		return nil, failure("invalid_params", "targetStatus on node.transition requires Format-G Edition-2 mode")
	}
	scope := func(message string) error {
		return violationsError([]ontology.Violation{{Code: "invalid_params", Field: "status", Message: message, Reason: ontology.ReasonTransitionScope}})
	}
	if len(proposal.Changes) != 1 {
		return nil, scope("node.transition applies one empty patch to one existing node")
	}
	change := proposal.Changes[0]
	patch := change.Op.Patch
	if change.Resource.Kind != "bead" || change.Op.Kind != model.OpPatch || patch == nil || len(patch.Fields) != 0 || patch.Name != "" || len(patch.Slug) != 0 || !hasDocument(change.Before) || !hasDocument(change.After) {
		return nil, scope("node.transition applies one empty patch to one existing node")
	}
	stored, err := decodeChangeDocument(change.Before, change)
	if err != nil {
		return nil, failure("internal_error", "invalid prior bead")
	}
	e := o.effective(stored.Project)
	target, violations := e.Edition2Transition(nodeState(e, stored), proposal.Meta.Action)
	if err := violationsError(violations); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(target)
	if err != nil {
		return nil, err
	}
	return []port.Patch{{Resource: change.Resource, Paths: map[string]json.RawMessage{"fields.status": raw}}}, nil
}

// edition2ProposedDocument decodes a change's proposed image, if any.
// Normalize uses it both to recognize owned types and for the edition-1
// lowering.
func (o *Ontology) edition2ProposedDocument(change port.Change) (pipeline.Document, error) {
	if !hasDocument(change.After) {
		return pipeline.Document{}, nil
	}
	return decodeChangeDocument(change.After, change)
}

// normalizeEdition2Create supplies the initial status and the layer's typed
// defaults of a node created by this proposal. An existing owned node is
// never lowered: its status changes only through node.transition.
func (o *Ontology) normalizeEdition2Create(change port.Change, doc pipeline.Document) (*port.Patch, error) {
	if hasDocument(change.Before) {
		return nil, nil
	}
	e := o.effective(doc.Project)
	before := nodeState(e, doc)
	after, violations := ontology.Defaults(e, before)
	if err := violationsError(violations); err != nil {
		return nil, err
	}
	paths := map[string]json.RawMessage{}
	if after.Status != before.Status {
		raw, err := json.Marshal(after.Status)
		if err != nil {
			return nil, err
		}
		paths["fields.status"] = raw
	}
	for name, value := range after.Fields {
		if old, exists := before.Fields[name]; exists && reflect.DeepEqual(old, value) {
			continue
		}
		raw, err := json.Marshal(value)
		if err != nil {
			return nil, err
		}
		paths["fields."+name] = raw
	}
	if len(paths) == 0 {
		return nil, nil
	}
	return &port.Patch{Resource: change.Resource, Paths: paths}, nil
}

// edition2Governs reports whether a change follows the edition-2 layer: a
// node.transition, trusted typed-action context, or a pre- or post-image of
// an owned type (including a retype into or out of one).
func (o *Ontology) edition2Governs(proposal port.ProposedChange, before *ontology.BeadState, after ontology.BeadState) bool {
	if proposal.Meta.Method == ontology.TransitionMethod || proposal.Meta.Action != "" {
		return true
	}
	if o.effective(after.Project).Edition2Owns(after.Type) {
		return true
	}
	return before != nil && o.effective(before.Project).Edition2Owns(before.Type)
}

// edition2RequestTouched lists the paths the caller's request wrote on this change:
// every path the Writer attributed to setter "request", plus the operation's
// own patch paths (a later operation of the same request may have restored
// the value, or a mutator rewritten it). Trusted host expansion and mutator
// writes carry other setters and are excluded. fields.status attributed to
// "request" is excluded because the ontology's own initial-status and
// dispatched-target lowering carries that setter; a caller status selection
// is taken from the operation itself (patch status, create status or
// targetStatus).
func edition2RequestTouched(change port.Change) model.FieldSet {
	seen := map[string]bool{}
	for path, setter := range change.SetBy {
		if setter == "request" && path != "fields.status" && path != "status" {
			seen[path] = true
		}
	}
	if change.Op.Patch != nil {
		for name := range change.Op.Patch.Fields {
			seen["fields."+name] = true
		}
	}
	if create := change.Op.Create; create != nil {
		if _, present := create.Fields["status"]; present || create.TargetStatus != nil {
			seen["fields.status"] = true
		}
	}
	paths := make(model.FieldSet, 0, len(seen))
	for path := range seen {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	return paths
}
