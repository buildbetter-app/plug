package ontology

import (
	"sort"

	"github.com/buildbetter-app/plugs/internal/core/model"
)

// Schema describes the ontology view of a bead and its typed fields. Metadata,
// links and other core record data belong to their own schemas. A target status
// adds fields_required guards for that target to the field requirements.
func (e Effective) Schema(typ, status string) (map[string]any, []Violation) {
	if e.Edition2Mode() {
		return e.gSchema(typ, status)
	}
	t, ok := e.document.Types[typ]
	if !ok || t.Archived {
		return nil, invalid("type", "unknown or archived type")
	}
	w := e.document.Workflows[t.Workflow]
	statuses := []string{}
	for _, key := range w.Statuses {
		if s, ok := e.Status(key); ok && !s.Archived {
			statuses = append(statuses, key)
		}
	}
	if status != "" {
		if !contains(statuses, status) {
			return nil, invalid("status", "status is outside the active workflow")
		}
		statuses = []string{status}
	}
	sort.Strings(statuses)
	properties := map[string]any{}
	for name, property := range awaitMemberSchemas() {
		properties[name] = property
	}
	requiredSet := map[string]bool{}
	for _, name := range keys(t.Fields) {
		field := t.Fields[name]
		property := map[string]any{}
		switch field.Type {
		case "enum":
			property["type"] = "string"
			property["enum"] = append([]string{}, field.Values...)
		case "strings":
			property["type"] = "array"
			property["items"] = map[string]any{"type": "string"}
		default:
			property["type"] = field.Type
		}
		if field.Default != nil && field.Owner == "" {
			property["default"] = field.Default
		}
		if field.Minimum != nil {
			property["minimum"] = *field.Minimum
		}
		if field.Maximum != nil {
			property["maximum"] = *field.Maximum
		}
		if field.Owner != "" {
			property["readOnly"] = true
			property["x-plug-owner"] = field.Owner
		}
		properties[name] = property
		if field.Required {
			requiredSet[name] = true
		}
	}
	if status != "" {
		for _, rule := range w.Transitions {
			if rule.To == status {
				for _, guard := range rule.Guards {
					if guard.Kind == FieldsRequired {
						for _, name := range guard.Fields {
							requiredSet[name] = true
						}
					}
				}
			}
		}
	}
	required := keys(requiredSet)
	fields := map[string]any{"type": "object", "additionalProperties": false, "properties": properties}
	if len(required) != 0 {
		fields["required"] = required
	}
	statusSchema := map[string]any{"type": "string", "enum": statuses}
	if status == "" {
		statusSchema["default"] = w.Initial
	}
	members := map[string]any{
		"id": map[string]any{"type": "string"}, "project": map[string]any{"type": "string"},
		"type": map[string]any{"type": "string", "const": typ}, "status": statusSchema, "fields": fields,
	}
	if e.LegacyContract() {
		members[legacyFlagField] = map[string]any{"type": "boolean"}
	}
	result := map[string]any{
		"$schema": "https://json-schema.org/draft/2020-12/schema", "type": "object", "additionalProperties": false,
		"required": []string{"type", "status"}, "properties": members,
	}

	if len(required) != 0 {
		result["required"] = []string{"type", "status", "fields"}
	}
	// Reuse the JSON-copy boundary so slice/default values cannot alias the snapshot.
	copy, err := copyState(BeadState{Fields: result})
	if err != nil {
		return nil, invalid("schema", "schema cannot be encoded")
	}
	return copy.Fields, nil
}

// Guards returns all applicable guards in document order. Multiple matching
// transition rules are conjunctive: a broad rule cannot bypass a narrow guard.
func (e Effective) Guards(typ, from, to string) ([]Guard, bool) {
	t, ok := e.document.Types[typ]
	if !ok || t.Archived {
		return nil, false
	}
	w := e.document.Workflows[t.Workflow]
	if !contains(w.Statuses, from) || !contains(w.Statuses, to) || from == to {
		return nil, false
	}
	result := []Guard{}
	matched := false
	for _, rule := range w.Transitions {
		if rule.To != to || (len(rule.From) != 0 && !contains(rule.From, from)) {
			continue
		}
		matched = true
		for _, guard := range rule.Guards {
			guard.Fields = append([]string{}, guard.Fields...)
			guard.Kinds = append([]string{}, guard.Kinds...)
			if guard.Value != nil {
				copy, _ := copyState(BeadState{Fields: map[string]any{"value": guard.Value}})
				guard.Value = copy.Fields["value"]
			}
			result = append(result, guard)
		}
	}
	return result, matched
}

// Persisted bead images predate general field schemas. Those images check the
// fields defined by the historical format even if read after a later cutover.
// Newer images use the type schema, independent of the field's spelling.
var historicalReadFields = legacyBeadFields()

// The decoder's error order and public messages are part of the v1 wire contract.
var historicalFieldChecks = [...]struct{ name, message string }{
	{legacyFlagField, "template must be a boolean consistent with the record view"},
	{legacyRankField, "priority must be an integer from P0 through P4"},
}

func checkHistoricalFields(fields map[string]any) []Violation {
	for _, rule := range historicalFieldChecks {
		if value, present := fields[rule.name]; present && !validValue(historicalReadFields[rule.name], value) {
			return invalid("fields."+rule.name, rule.message)
		}
	}
	return nil
}

// CheckInputEncoding preserves errors raised by the old decoder before
// normalization. Marked proposals are validated against their own type.
func (e Effective) CheckInputEncoding(fields map[string]any) []Violation {
	if e.LegacyContract() {
		return checkHistoricalFields(fields)
	}
	return nil
}

func (e Effective) CheckStoredFields(typ string, fields map[string]any, revision model.Revision) []Violation {
	if e.Edition2Mode() {
		return e.gCheckStoredFields(typ, fields, revision)
	}
	if e.BeforeFieldMigration(revision) {
		return checkHistoricalFields(fields)
	}
	for name, schema := range e.document.Types[typ].Fields {
		if value, exists := fields[name]; exists && !validValue(schema, value) {
			return invalid("fields."+name, "stored value does not match the declared type")
		}
	}
	return nil
}

// CreationFields checks the proposal available before ID allocation. Required
// plugin-owned fields are populated later by their mutators. The ordinary
// Writer still validates the complete post-mutation image and transition guards.
func (e Effective) CreationFields(typ string, fields map[string]any, target *string) (map[string]any, []Violation) {
	if e.Edition2Mode() {
		return e.gCreationFields(typ, fields, target)
	}
	if _, ok := e.CreateStatus(typ, target); !ok {
		return nil, invalid("targetStatus", "create target must name a declared nonterminal workflow status")
	}
	state, problems := Defaults(e, BeadState{Type: typ, Fields: fields})
	if len(problems) != 0 {
		return nil, problems
	}
	decl := e.document.Types[typ]
	for _, key := range keys(state.Fields) {
		field, exists := decl.Fields[key]
		if !exists {
			return nil, invalid("fields."+key, "unknown typed field")
		}
		if field.Owner != "" {
			return nil, []Violation{{Code: "field_owned", Field: "fields." + key, Message: "field may only be written by its owner"}}
		}
		if !validValue(field, state.Fields[key]) {
			return nil, invalid("fields."+key, "value does not match field schema")
		}
	}
	for _, key := range keys(decl.Fields) {
		f := decl.Fields[key]
		if f.Required && f.Owner == "" && state.Fields[key] == nil {
			return nil, invalid("fields."+key, "required field missing")
		}
	}
	return state.Fields, nil
}

// DeclaresField tests a field against the compiled type without cloning the document.
func (e Effective) DeclaresField(typ, name string) bool {
	if e.Edition2Mode() {
		return e.gDeclaresField(typ, name)
	}
	_, ok := e.document.Types[typ].Fields[name]
	return ok
}
