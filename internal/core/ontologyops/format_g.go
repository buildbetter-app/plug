package ontologyops

import (
	"bytes"
	"context"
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
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// resolveManagementTarget validates an optional explicit ManagementTarget
// ({kind: "base"} or {kind: "scope", scope: {type, id}}) and resolves the
// effective overlay key. Explicit {kind: "base"} bypasses any ambient default
// scope in ctx (per M1).
func resolveManagementTarget(target *gedition.ManagementTarget, project string) (overlayKey string, explicit bool, err error) {
	if target == nil {
		return project, false, nil
	}
	if err := target.Validate(); err != nil {
		return "", false, failure("invalid_params", "invalid management target: "+err.Error())
	}
	switch target.Kind {
	case gedition.TargetKindBase:
		if project != "" {
			return "", false, failure("invalid_params", "base management target cannot be combined with project "+project)
		}
		return "", true, nil
	case gedition.TargetKindScope:
		canon := target.CanonicalKey()
		if project != "" && project != canon {
			return "", false, failure("invalid_params", "scope management target "+canon+" disagrees with project "+project)
		}
		return canon, true, nil
	default:
		return "", false, failure("invalid_params", "unsupported management target kind "+target.Kind)
	}
}

func isEdition2EnvelopeBody(raw []byte) bool {
	var probe struct {
		Format       string `json:"format"`
		SealedFormat string `json:"sealedFormat"`
	}
	return json.Unmarshal(raw, &probe) == nil && (probe.Format == edition2.Format || probe.SealedFormat == "plug.ontology/2+compat")
}

func decodeAndCompileEdition2Source(ctx context.Context, r driver.Reader, rec driver.Record) (*edition2.Envelope, ontology.Snapshot, []Problem, error) {
	// Refuse Edition-2 ontology envelopes on stores that do not carry a valid
	// Format-G-only marker (IdentitySealed=false).
	if _, found, err := gedition.ReadMarkerGOnly(ctx, r); err != nil {
		return nil, ontology.Snapshot{}, nil, failure("invalid_params", "Format-G marker validation failed: "+err.Error())
	} else if !found {
		return nil, ontology.Snapshot{}, nil, failure("invalid_params", "plug.ontology/2 source requires a Format-G store marker")
	}
	env, err := edition2.CompileSealedEnvelopeG(rec.Body)
	if err != nil {
		var pe *edition2.PlanError
		if errors.As(err, &pe) {
			code := string(pe.Code)
			if code == "" {
				code = "invalid_params"
			}
			return nil, ontology.Snapshot{}, []Problem{{Path: pe.Path, Code: code, Message: pe.Message}}, nil
		}
		return nil, ontology.Snapshot{}, []Problem{{Path: "", Code: "invalid_params", Message: err.Error()}}, nil
	}
	compiled, problems := ontology.CompileEdition2G(env)
	outProblems := make([]Problem, 0, len(problems))
	for _, p := range problems {
		outProblems = append(outProblems, Problem{Path: p.Path, Code: string(p.Code), Message: p.Message})
	}
	return env, compiled, outProblems, nil
}

func edition2EffectiveJSON(cat *edition2.Catalog, typ string) (json.RawMessage, error) {
	if cat == nil {
		return nil, failure("invalid_params", "Edition-2 catalog is absent")
	}
	if typ == "" {
		raw, err := cat.CanonicalJSON()
		if err != nil {
			return nil, err
		}
		return json.RawMessage(raw), nil
	}
	t, exists := cat.Types[typ]
	if !exists || t.Archived {
		return nil, failure("not_found", "ontology type is unknown or archived")
	}
	w := cat.Workflows[t.Workflow]
	statuses := map[string]edition2.Status{}
	for _, key := range w.Statuses {
		statuses[key] = cat.Statuses[key]
	}
	raw, err := json.Marshal(struct {
		Format    string                     `json:"format"`
		Types     map[string]edition2.Type   `json:"types"`
		Workflows map[string]edition2.Workflow `json:"workflows"`
		Statuses  map[string]edition2.Status `json:"statuses"`
	}{
		Format:    edition2.Format,
		Types:     map[string]edition2.Type{typ: t},
		Workflows: map[string]edition2.Workflow{t.Workflow: w},
		Statuses:  statuses,
	})
	if err != nil {
		return nil, err
	}
	return json.RawMessage(raw), nil
}

func edition2Schema(cat *edition2.Catalog, typ, status string) (map[string]any, error) {
	if cat == nil {
		return nil, failure("invalid_params", "Edition-2 catalog is absent")
	}
	t, exists := cat.Types[typ]
	if !exists || t.Archived {
		return nil, failure("not_found", "ontology type or status is unknown or archived")
	}
	w, wfExists := cat.Workflows[t.Workflow]
	if !wfExists || w.Archived {
		return nil, failure("not_found", "ontology type or status is unknown or archived")
	}
	if status != "" {
		st, stExists := cat.Statuses[status]
		if !stExists || st.Archived || !slices.Contains(w.Statuses, status) {
			return nil, failure("not_found", "ontology type or status is unknown or archived")
		}
	}
	props := map[string]any{}
	required := []string{}
	fieldKeys := make([]string, 0, len(t.Fields))
	for k := range t.Fields {
		fieldKeys = append(fieldKeys, k)
	}
	sort.Strings(fieldKeys)
	for _, k := range fieldKeys {
		f := t.Fields[k]
		entry := map[string]any{"type": string(f.Kind)}
		if len(f.Values) != 0 {
			entry["enum"] = append([]string(nil), f.Values...)
		}
		if f.Minimum != nil {
			entry["minimum"] = *f.Minimum
		}
		if f.Maximum != nil {
			entry["maximum"] = *f.Maximum
		}
		if len(f.Default) != 0 {
			var def any
			if json.Unmarshal(f.Default, &def) == nil {
				entry["default"] = def
			}
		}
		props[k] = entry
		if f.Required {
			required = append(required, k)
		}
	}
	return map[string]any{
		"format":     edition2.Format,
		"type":       typ,
		"workflow":   t.Workflow,
		"statuses":   append([]string(nil), w.Statuses...),
		"properties": props,
		"required":   required,
	}, nil
}

func checkEdition2Row(cat *edition2.Catalog, state ontology.BeadState) []Problem {
	if cat == nil {
		return []Problem{{Path: "beads." + state.ID + ".type", Code: "invalid_params", Message: "Edition-2 catalog is absent"}}
	}
	t, exists := cat.Types[state.Type]
	if !exists || t.Archived {
		return []Problem{{Path: fmt.Sprintf("beads.%s.type", state.ID), Code: "ontology_violation", Message: fmt.Sprintf("type %q is unknown or archived", state.Type)}}
	}
	w, wfExists := cat.Workflows[t.Workflow]
	if !wfExists || w.Archived {
		return []Problem{{Path: fmt.Sprintf("beads.%s.status", state.ID), Code: "ontology_violation", Message: fmt.Sprintf("workflow %q is unknown or archived", t.Workflow)}}
	}
	st, stExists := cat.Statuses[state.Status]
	if !stExists || st.Archived || !slices.Contains(w.Statuses, state.Status) {
		return []Problem{{Path: fmt.Sprintf("beads.%s.status", state.ID), Code: "ontology_violation", Message: fmt.Sprintf("status %q is outside active workflow %q", state.Status, t.Workflow)}}
	}
	fields := maps.Clone(state.Fields)
	if fields == nil {
		fields = map[string]any{}
	}
	if _, err := cat.ValidateCreateG(
		state.Type,
		fields,
		edition2.WithTrustedServer(),
		edition2.WithTrustedProtectedWriter(),
	); err != nil {
		var fe *edition2.FieldError
		if errors.As(err, &fe) {
			fieldPath := "fields"
			if fe.Field != "" {
				fieldPath = "fields." + fe.Field
			}
			return []Problem{{Path: fmt.Sprintf("beads.%s.%s", state.ID, fieldPath), Code: "ontology_violation", Message: fe.Message}}
		}
		return []Problem{{Path: fmt.Sprintf("beads.%s.fields", state.ID), Code: "ontology_violation", Message: err.Error()}}
	}
	return nil
}

// buildCandidateEdition2Envelope constructs and strictly compiles a candidate
// plug.ontology/2 Format-G envelope for base or named-scope overlay edits.
// Enforces Profile I rejection (via edition2.CompileEnvelopeG), key continuity,
// and M1's rule refusing an overlay edit against a named scope that has no
// declared overlay in the current envelope.
func buildCandidateEdition2Envelope(
	currentRaw []byte,
	currentEnv *edition2.Envelope,
	target *gedition.ManagementTarget,
	overlayKey string,
	docRaw json.RawMessage,
) ([]byte, *edition2.Envelope, ontology.Snapshot, error) {
	trimmed := bytes.TrimSpace(docRaw)
	if len(trimmed) == 0 || !json.Valid(trimmed) {
		return nil, nil, ontology.Snapshot{}, failure("invalid_params", "candidate Edition-2 document must be valid JSON")
	}

	var curTop map[string]json.RawMessage
	if err := json.Unmarshal(currentRaw, &curTop); err != nil || curTop == nil {
		return nil, nil, ontology.Snapshot{}, failure("invalid_params", "current Edition-2 source envelope is unreadable")
	}
	var candTop map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &candTop); err != nil || candTop == nil {
		return nil, nil, ontology.Snapshot{}, failure("invalid_params", "candidate Edition-2 document must be a JSON object")
	}

	// Build candidate raw envelope bytes according to the resolved management target.
	var candidateRaw []byte
	if target != nil && target.Kind == gedition.TargetKindScope {
		scopeKey := target.CanonicalKey()
		// M1 invariant: a named scope target with no named effective overlay
		// in the current envelope MUST refuse an overlay edit!
		if currentEnv == nil || currentEnv.Overlays == nil || currentEnv.Overlays[scopeKey] == nil {
			return nil, nil, ontology.Snapshot{}, failure("not_found", fmt.Sprintf("named scope target %q has no declared overlay; overlay edit refused", scopeKey))
		}
		overlaysMap := map[string]json.RawMessage{}
		if rawOv, ok := curTop["overlays"]; ok && len(bytes.TrimSpace(rawOv)) > 0 {
			if err := json.Unmarshal(rawOv, &overlaysMap); err != nil {
				return nil, nil, ontology.Snapshot{}, failure("invalid_params", "current envelope overlays are invalid")
			}
		}
		overlaysMap[scopeKey] = trimmed
		encOv, err := json.Marshal(overlaysMap)
		if err != nil {
			return nil, nil, ontology.Snapshot{}, err
		}
		curTop["overlays"] = encOv
		candidateRaw, err = json.Marshal(curTop)
		if err != nil {
			return nil, nil, ontology.Snapshot{}, err
		}
	} else if overlayKey != "" {
		// Legacy project overlay edit on an Edition-2 envelope.
		if currentEnv == nil || currentEnv.Overlays == nil || currentEnv.Overlays[overlayKey] == nil {
			return nil, nil, ontology.Snapshot{}, failure("not_found", fmt.Sprintf("named scope target %q has no declared overlay; overlay edit refused", overlayKey))
		}
		overlaysMap := map[string]json.RawMessage{}
		if rawOv, ok := curTop["overlays"]; ok && len(bytes.TrimSpace(rawOv)) > 0 {
			if err := json.Unmarshal(rawOv, &overlaysMap); err != nil {
				return nil, nil, ontology.Snapshot{}, failure("invalid_params", "current envelope overlays are invalid")
			}
		}
		overlaysMap[overlayKey] = trimmed
		encOv, err := json.Marshal(overlaysMap)
		if err != nil {
			return nil, nil, ontology.Snapshot{}, err
		}
		curTop["overlays"] = encOv
		candidateRaw, err = json.Marshal(curTop)
		if err != nil {
			return nil, nil, ontology.Snapshot{}, err
		}
	} else {
		// Base target: accept either a complete plug.ontology/2 envelope (with "base")
		// or a standalone base document (preserving existing overlays).
		if _, hasBase := candTop["base"]; hasBase {
			candidateRaw = trimmed
		} else {
			curTop["format"] = json.RawMessage(`"` + edition2.Format + `"`)
			curTop["base"] = trimmed
			var err error
			candidateRaw, err = json.Marshal(curTop)
			if err != nil {
				return nil, nil, ontology.Snapshot{}, err
			}
		}
	}

	var compact bytes.Buffer
	if err := json.Compact(&compact, candidateRaw); err != nil {
		return nil, nil, ontology.Snapshot{}, failure("invalid_params", "candidate Edition-2 envelope is invalid JSON")
	}
	candidateRaw = compact.Bytes()

	candEnv, err := edition2.CompileEnvelopeG(candidateRaw)
	if err != nil {
		var pe *edition2.PlanError
		if errors.As(err, &pe) {
			if pe.Code == edition2.CodeUnsupported {
				return nil, nil, ontology.Snapshot{}, failure(model.CodeUnsupported, pe.Path+": "+pe.Message)
			}
			return nil, nil, ontology.Snapshot{}, failure("invalid_params", pe.Path+": "+pe.Message)
		}
		return nil, nil, ontology.Snapshot{}, failure("invalid_params", err.Error())
	}
	compiled, problems := ontology.CompileEdition2G(candEnv)
	if len(problems) != 0 {
		if problems[0].Code == model.CodeUnsupported {
			return nil, nil, ontology.Snapshot{}, failure(model.CodeUnsupported, problems[0].Path+": "+problems[0].Message)
		}
		return nil, nil, ontology.Snapshot{}, failure("invalid_params", problems[0].Path+": "+problems[0].Message)
	}
	if currentEnv != nil {
		if err := validateKeyContinuityEdition2(currentEnv, candEnv); err != nil {
			return nil, nil, ontology.Snapshot{}, err
		}
	}
	return candidateRaw, candEnv, compiled, nil
}

func validateKeyContinuityEdition2(before, after *edition2.Envelope) error {
	scopes := map[string]bool{"": true}
	for k := range before.Overlays {
		scopes[k] = true
	}
	for k := range after.Overlays {
		scopes[k] = true
	}
	ordered := make([]string, 0, len(scopes))
	for k := range scopes {
		ordered = append(ordered, k)
	}
	sort.Strings(ordered)
	for _, scope := range ordered {
		oldCat := before.EffectiveForScope(scope)
		newCat := after.EffectiveForScope(scope)
		path := "base"
		if scope != "" {
			path = "overlays." + scope
		}
		for _, err := range []error{
			definitionContinuity(oldCat.Statuses, newCat.Statuses, func(v edition2.Status) bool { return v.Archived }, path+".statuses"),
			definitionContinuity(oldCat.Workflows, newCat.Workflows, func(v edition2.Workflow) bool { return v.Archived }, path+".workflows"),
			definitionContinuity(oldCat.Types, newCat.Types, func(v edition2.Type) bool { return v.Archived }, path+".types"),
			definitionContinuity(oldCat.EdgeKinds, newCat.EdgeKinds, func(v edition2.EdgeKind) bool { return v.Archived }, path+".edge_kinds"),
			definitionContinuity(oldCat.ScopeTypes, newCat.ScopeTypes, func(v edition2.ScopeType) bool { return v.Archived }, path+".scope_types"),
			definitionContinuity(oldCat.ScopeRelations, newCat.ScopeRelations, func(v edition2.ScopeRelation) bool { return v.Archived }, path+".scope_relations"),
		} {
			if err != nil {
				return err
			}
		}
	}
	return nil
}

// GetTarget reads the effective ontology for an explicit Format-G
// ManagementTarget ({kind:"base"} bypasses ambient scope context).
func (s *Service) GetTarget(ctx context.Context, by model.PrincipalRef, target *gedition.ManagementTarget) (Result, error) {
	return s.DescribeTarget(ctx, by, target, "")
}

// DescribeTarget reads the effective ontology (or single active type) for an
// explicit Format-G ManagementTarget. Explicit {kind:"base"} bypasses ambient
// scope context.
func (s *Service) DescribeTarget(ctx context.Context, by model.PrincipalRef, target *gedition.ManagementTarget, typ string) (Result, error) {
	overlayKey, explicit, err := resolveManagementTarget(target, "")
	if err != nil {
		return Result{}, err
	}
	if !explicit {
		return s.Describe(ctx, by, "", typ)
	}
	_, r, err := s.reader(ctx, by, nil)
	if err != nil {
		return Result{}, err
	}
	defer r.Close()

	// Explicit ManagementTarget bypasses ambient scope context when targeting base.
	src, err := s.source(ctx, by, r, overlayKey)
	if err != nil {
		return Result{}, err
	}
	targetCopy := *target
	problems := src.problems
	if problems == nil {
		problems = []Problem{}
	}
	result := Result{Revision: src.guard.Revision, Target: &targetCopy, Problems: problems, Drifted: len(src.problems) != 0}
	if len(src.problems) != 0 {
		return result, nil
	}
	if src.edition2Env != nil {
		cat := src.edition2Env.EffectiveForScope(overlayKey)
		raw, err := edition2EffectiveJSON(cat, typ)
		if err != nil {
			return Result{}, err
		}
		result.EnvelopeJSON = raw
	} else {
		doc := src.compiled.Effective(overlayKey).Document()
		if typ != "" {
			t, exists := doc.Types[typ]
			if !exists || t.Archived {
				return Result{}, failure("not_found", "ontology type is unknown or archived")
			}
			w := doc.Workflows[t.Workflow]
			statuses := map[string]ontology.Status{}
			for _, key := range w.Statuses {
				statuses[key] = doc.Statuses[key]
			}
			doc = ontology.Document{Types: map[string]ontology.Type{typ: t}, Workflows: map[string]ontology.Workflow{t.Workflow: w}, Statuses: statuses}
		}
		result.Document = &doc
	}
	checked, err := s.integrity(ctx, by, r, src, overlayKey)
	if err != nil {
		return Result{}, err
	}
	result.Problems, result.Drifted = checked.Problems, checked.Drifted
	return result, nil
}

// SchemaTarget returns the effective runtime field schema for an explicit
// Format-G ManagementTarget (including {kind:"base"} without requiring project).
func (s *Service) SchemaTarget(ctx context.Context, by model.PrincipalRef, target *gedition.ManagementTarget, typ, status string) (map[string]any, error) {
	overlayKey, explicit, err := resolveManagementTarget(target, "")
	if err != nil {
		return nil, err
	}
	if !explicit {
		return s.Schema(ctx, by, "", typ, status)
	}
	_, r, err := s.reader(ctx, by, nil)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	src, err := s.source(ctx, by, r, overlayKey)
	if err != nil {
		return nil, err
	}
	if err := src.valid(); err != nil {
		return nil, err
	}
	if src.edition2Env != nil {
		return edition2Schema(src.edition2Env.EffectiveForScope(overlayKey), typ, status)
	}
	schema, violations := src.compiled.Effective(overlayKey).ForRuntime().Schema(typ, status)
	if len(violations) != 0 {
		return nil, failure("not_found", "ontology type or status is unknown or archived")
	}
	return schema, nil
}

// CheckTarget checks bead integrity against an explicit Format-G ManagementTarget.
func (s *Service) CheckTarget(ctx context.Context, by model.PrincipalRef, target *gedition.ManagementTarget) (CheckResult, error) {
	overlayKey, explicit, err := resolveManagementTarget(target, "")
	if err != nil {
		return CheckResult{}, err
	}
	if !explicit {
		return s.Check(ctx, by, "")
	}
	_, r, err := s.reader(ctx, by, nil)
	if err != nil {
		return CheckResult{}, err
	}
	defer r.Close()
	src, err := s.source(ctx, by, r, overlayKey)
	if err != nil {
		return CheckResult{}, err
	}
	return s.integrity(ctx, by, r, src, overlayKey)
}

// DiffTarget diffs the effective ontology for an explicit Format-G
// ManagementTarget between historical revisions from and to.
func (s *Service) DiffTarget(ctx context.Context, by model.PrincipalRef, target *gedition.ManagementTarget, from, to model.Revision) (DiffResult, error) {
	overlayKey, explicit, err := resolveManagementTarget(target, "")
	if err != nil {
		return DiffResult{}, err
	}
	if !explicit {
		return s.Diff(ctx, by, "", from, to)
	}
	meta, a, err := s.reader(ctx, by, &from)
	if err != nil {
		return DiffResult{}, err
	}
	defer a.Close()
	_, b, err := s.reader(ctx, by, &to)
	if err != nil {
		return DiffResult{}, err
	}
	defer b.Close()
	if meta.Incarnation != b.Snapshot().Incarnation {
		return DiffResult{}, failure("not_found", "ontology revisions belong to different incarnations")
	}
	left, err := s.source(ctx, by, a, overlayKey)
	if err != nil {
		return DiffResult{}, err
	}
	right, err := s.source(ctx, by, b, overlayKey)
	if err != nil {
		return DiffResult{}, err
	}
	if left.valid() != nil || right.valid() != nil || !sameRef(left.guard.Ref, right.guard.Ref) {
		return DiffResult{}, failure("invalid_params", "historical sources are incompatible or do not compile")
	}
	result := DiffResult{FromRevision: from, ToRevision: to, Patch: []Patch{}}
	if left.edition2Env != nil && right.edition2Env != nil {
		xraw, err := left.edition2Env.EffectiveForScope(overlayKey).CanonicalJSON()
		if err != nil {
			return DiffResult{}, err
		}
		yraw, err := right.edition2Env.EffectiveForScope(overlayKey).CanonicalJSON()
		if err != nil {
			return DiffResult{}, err
		}
		if !bytes.Equal(xraw, yraw) {
			result.Patch = append(result.Patch, Patch{Op: "replace", Path: "", EnvelopeJSON: json.RawMessage(yraw)})
		}
		return result, nil
	}
	x, y := left.compiled.Effective(overlayKey).Document(), right.compiled.Effective(overlayKey).Document()
	xraw, _ := json.Marshal(x)
	yraw, _ := json.Marshal(y)
	if string(xraw) != string(yraw) {
		result.Patch = append(result.Patch, Patch{Op: "replace", Path: "", Value: &y})
	}
	return result, nil
}

// HistoryTarget returns ontology changeset history for an explicit Format-G
// ManagementTarget.
func (s *Service) HistoryTarget(ctx context.Context, by model.PrincipalRef, target *gedition.ManagementTarget, after model.Revision, limit int) (HistoryResult, error) {
	overlayKey, explicit, err := resolveManagementTarget(target, "")
	if err != nil {
		return HistoryResult{}, err
	}
	if !explicit {
		return s.History(ctx, by, "", after, limit)
	}
	return s.History(ctx, by, overlayKey, after, limit)
}
