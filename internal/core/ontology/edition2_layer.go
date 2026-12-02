package ontology

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"sort"

	"github.com/buildbetter-app/plugs/internal/core/ontology/edition2"
)

// Edition2 returns the provisional generalized-ontology V1 extension layer
// attached to this effective catalog, or nil when none is installed. Types
// the layer declares ("owned" types) get edition-2 typed actions, guards,
// write classes and obligations; every other type keeps the edition-1 runtime
// unchanged.
func (e Effective) Edition2() *edition2.Catalog { return e.edition2 }

// Edition2Owns reports whether typ is governed by the attached layer.
func (e Effective) Edition2Owns(typ string) bool {
	_, ok := e.edition2.Type(typ)
	return ok
}

// WithEdition2 attaches a compiled extension layer to the base and every
// project overlay. The edition-1 declarations of every owned type must be
// the structural projection of the layer (Edition2Projection): the same
// workflow statuses in the same order, the same initial status, no edition-1
// transition rules that could admit a status change outside a declared
// action, and the layer's fields with the same kinds. A workflow used by an
// owned type must not be used by any unowned type. The edition-1 digest is
// unchanged; the layer digest is layer.Digest.
func (s Snapshot) WithEdition2(layer *edition2.Catalog) (Snapshot, []Problem) {
	if layer == nil {
		return s, []Problem{{Code: "invalid_params", Path: "edition2", Message: "extension layer is required"}}
	}
	var problems []Problem
	problems = append(problems, checkEdition2Layer("base", s.base, layer)...)
	projects := make([]string, 0, len(s.projects))
	for project := range s.projects {
		projects = append(projects, project)
	}
	sort.Strings(projects)
	for _, project := range projects {
		problems = append(problems, checkEdition2Layer("projects/"+project, s.projects[project], layer)...)
	}
	if len(problems) != 0 {
		return s, problems
	}
	out := s
	out.base.edition2 = layer
	out.projects = make(map[string]Effective, len(s.projects))
	for project, effective := range s.projects {
		effective.edition2 = layer
		out.projects[project] = effective
	}
	return out, nil
}

func checkEdition2Layer(path string, e Effective, layer *edition2.Catalog) []Problem {
	var problems []Problem
	problem := func(at, message string) {
		problems = append(problems, Problem{Code: "invalid_params", Path: path + "/" + at, Message: message})
	}
	owned := map[string]bool{}
	keys := make([]string, 0, len(layer.Types))
	for key := range layer.Types {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		typ := layer.Types[key]
		owned[typ.Workflow] = true
		declared, ok := e.document.Types[key]
		if !ok {
			problem("types/"+key, "owned type is not declared in edition 1")
			continue
		}
		if declared.Workflow != typ.Workflow {
			problem("types/"+key+"/workflow", "owned type uses another edition-1 workflow")
			continue
		}
		flow, ok := e.document.Workflows[declared.Workflow]
		layerFlow, layerOK := layer.Workflows[typ.Workflow]
		if !ok || !layerOK {
			problem("workflows/"+typ.Workflow, "owned workflow is missing")
			continue
		}
		if !slices.Equal(flow.Statuses, layerFlow.Statuses) || flow.Initial != layerFlow.Initial {
			problem("workflows/"+typ.Workflow, "edition-1 statuses or initial differ from the layer")
		}
		if len(flow.Transitions) != 0 {
			problem("workflows/"+typ.Workflow+"/transitions", "owned workflows carry no edition-1 transition rules")
		}
		for name, field := range typ.Fields {
			declaredField, ok := declared.Fields[name]
			if !ok || declaredField.Type != string(field.Kind) || !slices.Equal(declaredField.Values, field.Values) || declaredField.Owner != "" {
				problem("types/"+key+"/fields/"+name, "edition-1 field differs from the layer")
			}
		}
		for name, field := range declared.Fields {
			if _, ok := typ.Fields[name]; ok {
				continue
			}
			if name == Edition2CoreNameField && field.Type == "string" && field.Owner == "" && !field.Required {
				continue
			}
			problem("types/"+key+"/fields/"+name, "edition-1 field is not declared by the layer")
		}
	}
	for key, typ := range e.document.Types {
		if _, mine := layer.Types[key]; !mine && owned[typ.Workflow] {
			problem("types/"+key+"/workflow", "an unowned type uses an owned workflow")
		}
	}
	return problems
}

// Edition2CoreNameField is the edition-1 field that carries an owned node's
// edition-2 core name on legacy (unmarked) bodies. The projection declares it
// on every owned type unless the layer declares a field of the same key.
const Edition2CoreNameField = "title"

// Edition2Projection returns the edition-1 structural declarations of the
// layer's statuses, workflows and types, to be merged into a base document.
// The projection exists only so that every read, graph and listing consumer
// keeps working unchanged; the layer remains the sole authority for status
// changes of owned types. Provisional derivation rules:
//   - a workflow's initial status has category unstarted; every other status
//     is completed with outcome success, except the default target of a
//     policy's on_failure action, which is completed with outcome failure;
//   - slots: close is the first completed/success status, reopen is the
//     initial status and fail is the first completed/failure status;
//   - no edition-1 transition rules; types are not ready-eligible;
//   - fields keep their kind, enum values, required flag and default, and
//     every type also declares the optional string core name field "title".
func Edition2Projection(layer *edition2.Catalog) (Document, error) {
	if layer == nil {
		return Document{}, fmt.Errorf("extension layer is required")
	}
	failures := map[string]bool{}
	for _, policy := range layer.Policies {
		if policy.OnFailure == "" {
			continue
		}
		for _, typ := range layer.Types {
			if typ.AttestationPolicy != policy.Key {
				continue
			}
			if action, ok := layer.Action(typ.Key, policy.OnFailure); ok {
				failures[typ.Workflow+"\x00"+action.Default] = true
			}
		}
	}
	doc := Document{Statuses: map[string]Status{}, Workflows: map[string]Workflow{}, Types: map[string]Type{}}
	for key, flow := range layer.Workflows {
		projected := Workflow{Statuses: append([]string(nil), flow.Statuses...), Initial: flow.Initial, Slots: map[Slot]string{Reopen: flow.Initial}}
		for _, status := range flow.Statuses {
			declared, ok := layer.Statuses[status]
			if !ok {
				return Document{}, fmt.Errorf("workflow %s uses undeclared status %s", key, status)
			}
			next := Status{Name: declared.Name, Category: Completed, Outcome: Success}
			switch {
			case status == flow.Initial:
				next = Status{Name: declared.Name, Category: Unstarted}
			case failures[key+"\x00"+status]:
				next.Outcome = Failure
			}
			if previous, seen := doc.Statuses[status]; seen && previous != next {
				return Document{}, fmt.Errorf("status %s projects to conflicting categories", status)
			}
			doc.Statuses[status] = next
			if next.Category == Completed && next.Outcome == Success && projected.Slots[Close] == "" {
				projected.Slots[Close] = status
			}
			if next.Category == Completed && next.Outcome == Failure && projected.Slots[Fail] == "" {
				projected.Slots[Fail] = status
			}
		}
		if projected.Slots[Close] == "" {
			return Document{}, fmt.Errorf("workflow %s has no completed status for the edition-1 close slot", key)
		}
		doc.Workflows[key] = projected
	}
	eligible := false
	for key, typ := range layer.Types {
		projected := Type{Name: typ.Name, Workflow: typ.Workflow, ReadyEligible: &eligible, Fields: map[string]Field{Edition2CoreNameField: {Type: "string"}}}
		for name, field := range typ.Fields {
			next := Field{Type: string(field.Kind), Values: append([]string(nil), field.Values...), Required: field.Required}
			if len(field.Default) != 0 {
				var value any
				decoder := json.NewDecoder(bytes.NewReader(field.Default))
				decoder.UseNumber()
				if err := decoder.Decode(&value); err != nil {
					return Document{}, fmt.Errorf("field %s.%s default: %w", key, name, err)
				}
				next.Default = value
			}
			projected.Fields[name] = next
		}
		doc.Types[key] = projected
	}
	return doc, nil
}

// MergeEdition2Projection merges the layer's projection into base. Any key
// collision with a base status, workflow or type refuses; status keys are
// one namespace per effective document.
func MergeEdition2Projection(base Document, layer *edition2.Catalog) (Document, error) {
	projection, err := Edition2Projection(layer)
	if err != nil {
		return Document{}, err
	}
	out := base
	out.Statuses = mapsClone(base.Statuses)
	out.Workflows = mapsClone(base.Workflows)
	out.Types = mapsClone(base.Types)
	for key, value := range projection.Statuses {
		if _, exists := out.Statuses[key]; exists {
			return Document{}, fmt.Errorf("status %s collides with the base document", key)
		}
		out.Statuses[key] = value
	}
	for key, value := range projection.Workflows {
		if _, exists := out.Workflows[key]; exists {
			return Document{}, fmt.Errorf("workflow %s collides with the base document", key)
		}
		out.Workflows[key] = value
	}
	for key, value := range projection.Types {
		if _, exists := out.Types[key]; exists {
			return Document{}, fmt.Errorf("type %s collides with the base document", key)
		}
		out.Types[key] = value
	}
	return out, nil
}

func mapsClone[K comparable, V any](in map[K]V) map[K]V {
	out := make(map[K]V, len(in)+8)
	for key, value := range in {
		out[key] = value
	}
	return out
}
