package ontologymigration

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sort"

	"github.com/buildbetter-app/plugs/internal/core/gedition"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/ontology/edition2"
)

// targetProjectKey validates t.ManagementTarget when present and resolves the
// effective overlay key ("" for explicit base target, canonical scope key for
// explicit scope target, or legacy t.Project).
func targetProjectKey(t Target) (string, error) {
	if t.ManagementTarget == nil {
		if t.Project == "" {
			return "", fmt.Errorf("directive ID, project and original type are required")
		}
		return t.Project, nil
	}
	if err := t.ManagementTarget.Validate(); err != nil {
		return "", err
	}
	if t.ManagementTarget.Kind == gedition.TargetKindBase {
		if t.Project != "" {
			return "", fmt.Errorf("base management target cannot also specify project %q", t.Project)
		}
		return "", nil
	}
	canon := t.ManagementTarget.CanonicalKey()
	if t.Project != "" && t.Project != canon {
		return "", fmt.Errorf("scope management target %q disagrees with project %q", canon, t.Project)
	}
	return canon, nil
}

func matchesManagementTarget(t Target, row Row) bool {
	if t.ManagementTarget == nil {
		return t.Project == row.State.Project
	}
	switch t.ManagementTarget.Kind {
	case gedition.TargetKindBase:
		return row.BaseOverlay || row.State.Project == ""
	case gedition.TargetKindScope:
		return row.State.Project == t.ManagementTarget.CanonicalKey()
	default:
		return false
	}
}

func collectActiveTypes(snap ontology.Snapshot, projects map[string]bool) map[string]bool {
	activeTypes := map[string]bool{}
	for project := range projects {
		eff := snap.Effective(project)
		if eff.Edition2Mode() {
			for key, typ := range eff.Edition2G().Types {
				if !typ.Archived {
					activeTypes[key] = true
				}
			}
			continue
		}
		for key, typ := range eff.Document().Types {
			if !typ.Archived {
				activeTypes[key] = true
			}
		}
	}
	return activeTypes
}

func isTypeActiveInProject(snap ontology.Snapshot, project, typ string) bool {
	eff := snap.Effective(project)
	if eff.Edition2Mode() {
		t, exists := eff.Edition2G().Types[typ]
		return exists && !t.Archived
	}
	t, exists := eff.Document().Types[typ]
	return exists && !t.Archived
}

func statusInfo(eff ontology.Effective, key string) ontology.Status {
	if eff.Edition2Mode() {
		if st, ok := eff.Edition2G().Statuses[key]; ok {
			return ontology.Status{Name: st.Name, Archived: st.Archived}
		}
		return ontology.Status{}
	}
	st, _ := eff.Status(key)
	return st
}

func applyDirectivesEdition2(
	req Request,
	row *RowPlan,
	directives []Directive,
	used map[string]bool,
	refuse func(Refusal),
) {
	curCat := req.Current.Snapshot.Effective(row.Before.State.Project).Edition2G()
	candCat := req.Candidate.Snapshot.Effective(row.Before.State.Project).Edition2G()
	if curCat == nil || candCat == nil {
		refuse(Refusal{Code: "invalid_params", Row: rowKey(row.Before), Message: "mixed edition-1 and edition-2 catalogs cannot be migrated via row directives"})
		return
	}

	for _, phase := range []Kind{MapType, MapStatus, SetField, ConvertField, DropField} {
		for _, d := range directives {
			if d.Kind != phase {
				continue
			}
			fail := func(code, message string) {
				refuse(Refusal{Code: model.ErrorCode(code), Row: rowKey(row.Before), Directive: d.ID, Message: message})
			}
			oldType := curCat.Types[row.Before.State.Type]
			newType, newTypeExists := candCat.Types[row.After.State.Type]
			oldField := oldType.Fields[d.Field]
			newField, newFieldExists := newType.Fields[d.Field]
			switch d.Kind {
			case MapType:
				_, oldExists := curCat.Types[d.From]
				nt, newExists := candCat.Types[d.To]
				if !oldExists || !newExists || nt.Archived {
					fail("invalid_params", "type mapping requires a known source and active candidate target")
					continue
				}
				row.After.State.Type = d.To
			case MapStatus:
				if _, exists := curCat.Statuses[d.From]; !exists || !newTypeExists {
					fail("invalid_params", "status mapping requires known source status and resulting type")
					continue
				}
				target, exists := candCat.Statuses[d.To]
				workflow := candCat.Workflows[newType.Workflow]
				if !exists || target.Archived || workflow.Archived || !slices.Contains(workflow.Statuses, d.To) {
					fail("invalid_params", "status mapping target is outside the active resulting workflow")
					continue
				}
				row.After.State.Status = d.To
			default:
				if oldField.Owner != "" || newField.Owner != "" {
					fail("field_owned", "migration cannot set, convert or drop a plugin-owned field")
					continue
				}
				value, present := row.After.State.Fields[d.Field]
				switch d.Kind {
				case SetField:
					if !newFieldExists || (present && equal(value, d.Value)) {
						fail("invalid_params", "set_field requires a candidate field and an actual value change")
						continue
					}
					row.After.State.Fields[d.Field] = d.Value
				case DropField:
					if !present || (newFieldExists && (newField.Required || len(newField.Default) != 0)) {
						fail("invalid_params", "drop_field requires a present field without a candidate requirement/default")
						continue
					}
					delete(row.After.State.Fields, d.Field)
				case ConvertField:
					oldF := ontology.Field{Type: string(oldField.Kind)}
					newF := ontology.Field{Type: string(newField.Kind)}
					converted, err := convert(d.Conversion, oldF, newF, value)
					if !present || !newFieldExists || err != nil {
						fail("invalid_params", "unsupported conversion, incompatible schemas or invalid source value")
						continue
					}
					row.After.State.Fields[d.Field] = converted
				}
			}
			used[d.ID] = true
			row.Directives = append(row.Directives, d.ID)
		}
	}
}

// validateEdition2Row applies Edition-2 field defaults for absent non-owned
// fields and validates type, workflow status, and typed fields against cat.
func validateEdition2Row(cat *edition2.Catalog, state ontology.BeadState) (ontology.BeadState, []string, []ontology.Violation) {
	if cat == nil {
		return state, nil, []ontology.Violation{{Code: "invalid_params", Field: "type", Message: "Edition-2 catalog is absent"}}
	}
	typ, exists := cat.Types[state.Type]
	if !exists || typ.Archived {
		return state, nil, []ontology.Violation{{Code: "ontology_violation", Field: "type", Message: fmt.Sprintf("type %q is unknown or archived", state.Type)}}
	}
	wf, wfOK := cat.Workflows[typ.Workflow]
	if !wfOK || wf.Archived {
		return state, nil, []ontology.Violation{{Code: "ontology_violation", Field: "status", Message: fmt.Sprintf("workflow %q is unknown or archived", typ.Workflow)}}
	}
	st, stOK := cat.Statuses[state.Status]
	if !stOK || st.Archived || !slices.Contains(wf.Statuses, state.Status) {
		return state, nil, []ontology.Violation{{Code: "ontology_violation", Field: "status", Message: fmt.Sprintf("status %q is outside active workflow %q", state.Status, typ.Workflow)}}
	}

	fields := maps.Clone(state.Fields)
	if fields == nil {
		fields = map[string]any{}
	}
	var addedDefaults []string
	for key, spec := range typ.Fields {
		if spec.Owner != "" || len(spec.Default) == 0 {
			continue
		}
		if _, present := fields[key]; present {
			continue
		}
		var val any
		dec := json.NewDecoder(bytes.NewReader(spec.Default))
		dec.UseNumber()
		if err := dec.Decode(&val); err == nil {
			fields[key] = val
			addedDefaults = append(addedDefaults, key)
		}
	}
	sort.Strings(addedDefaults)

	outState := state
	outState.Fields = fields

	var violations []ontology.Violation
	_, err := cat.ValidateCreateG(
		state.Type,
		fields,
		edition2.WithTrustedServer(),
		edition2.WithTrustedProtectedWriter(),
	)
	if err != nil {
		var fe *edition2.FieldError
		if errors.As(err, &fe) {
			fieldPath := "fields"
			if fe.Field != "" {
				fieldPath = "fields." + fe.Field
			}
			violations = append(violations, ontology.Violation{
				Code:    "ontology_violation",
				Field:   fieldPath,
				Message: fe.Message,
			})
		} else {
			violations = append(violations, ontology.Violation{
				Code:    "ontology_violation",
				Field:   "fields",
				Message: err.Error(),
			})
		}
	}
	return outState, addedDefaults, violations
}

func rowRulesEdition2(cat *edition2.Catalog, row Row) any {
	t := cat.Types[row.State.Type]
	w := cat.Workflows[t.Workflow]
	statuses := map[string]edition2.Status{}
	for _, key := range w.Statuses {
		statuses[key] = cat.Statuses[key]
	}
	return struct {
		Type     edition2.Type              `json:"type"`
		Workflow edition2.Workflow          `json:"workflow"`
		Statuses map[string]edition2.Status `json:"statuses"`
	}{t, w, statuses}
}
