package service

import (
	"bytes"
	"context"
	"encoding/json"
	"maps"
	"reflect"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/ontology/edition2"
	"github.com/buildbetter-app/plugs/internal/core/pipeline"
	"github.com/buildbetter-app/plugs/internal/core/port"
	workflowplugin "github.com/buildbetter-app/plugs/plugins/workflow"
)

// Unified Format-G (Edition 2 without Profile I) runtime dispatch for service.
// Every function in this file routes exclusively through Effective.Edition2G()
// and NEVER calls legacy edition-1 transition/guard evaluation helpers
// (Effective.Validate, Effective.ValidateCloseSettlement, Effective.CreateStatus,
// Effective.LifecycleStatus, Effective.SlotStatus, ontology.Transition).

func (o *Ontology) closeStatusesG(e ontology.Effective, beadType string, requested *string) (string, string, bool) {
	initial, hasInitial := e.InitialStatus(beadType)
	if !hasInitial {
		return "", "", false
	}
	res, err := e.GResolveMethod(beadType, "bead.close", requested)
	if err != nil {
		return "", "", false
	}
	return initial, res.Target, true
}

func (o *Ontology) createStatusG(e ontology.Effective, beadType string, requested *string) (string, bool) {
	return e.GResolveCreate(beadType, requested)
}

func (o *Ontology) normalizeEdition2GTransition(ctx context.Context, proposal port.ProposedChange, reader port.SnapshotReader) ([]port.Patch, error) {
	if proposal.Meta.Method != ontology.TransitionMethod {
		return nil, violationsError([]ontology.Violation{{Code: "invalid_params", Field: "action", Message: "a typed action requires node.transition", Reason: ontology.ReasonActionContext}})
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
	var graph map[string]storedBead
	if reader != nil && graphNeededForGTransition(e, stored.Type, proposal.Meta.Action) {
		graph, err = o.scanBeads(ctx, reader, nil)
		if err != nil {
			return nil, err
		}
		graph[stored.ID] = storedBead{doc: stored}
	}
	fromStatus := state(stored).Status
	toStatus := ""
	if cat := e.Edition2G(); cat != nil {
		if act, ok := cat.Action(stored.Type, proposal.Meta.Action); ok {
			toStatus = act.Default
			if proposal.Meta.TargetStatus != nil {
				toStatus = *proposal.Meta.TargetStatus
			}
		}
	}
	factSource := &serviceFactSource{
		ctx:    ctx,
		o:      o,
		doc:    stored,
		graph:  graph,
		reader: reader,
		perm: &servicePermContext{
			proposal:   proposal,
			change:     change,
			method:     ontology.TransitionMethod,
			fromStatus: fromStatus,
			toStatus:   toStatus,
		},
	}
	res, violations := e.GDispatchAction(nodeState(e, stored), proposal.Meta.Action, proposal.Meta.TargetStatus, factSource)
	if err := violationsError(violations); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(res.Target)
	if err != nil {
		return nil, err
	}
	return []port.Patch{{Resource: change.Resource, Paths: map[string]json.RawMessage{"fields.status": raw}}}, nil
}

func (o *Ontology) normalizeFormatGChange(ctx context.Context, proposal port.ProposedChange, change port.Change, doc pipeline.Document, isLastClose bool) ([]port.Patch, error) {
	e := o.effective(doc.Project)
	var patches []port.Patch
	compat := e.GCompatibility()
	if compat != nil {
		var memberInput map[string]any
		if change.Op.Create != nil {
			memberInput = change.Op.Create.Fields
		} else if change.Op.Patch != nil {
			memberInput = change.Op.Patch.Fields
		}
		if err := violationsError(ontology.ValidateAwaitMemberInput(memberInput, change.Op.Patch != nil)); err != nil {
			return nil, err
		}
	}
	if change.Op.Kind == model.OpClose && !isLastClose {
		return nil, nil
	}
	if err := violationsError(e.CheckInputEncoding(doc.Fields)); err != nil {
		return nil, err
	}
	if compat != nil {
		if patch, selected := normalizeAwaitWaiters(change, doc.Fields); selected {
			doc.Fields["waiters"] = []any{}
			patches = append(patches, patch)
		}
	}
	if proposal.Meta.GateAction != "" {
		if !e.LegacyGateIndicatorsEnabled() {
			return nil, failure(model.CodeUnsupported, "legacy gate indicators are disabled on this edition-2 store")
		}
		if len(proposal.Changes) != 1 || !isGateAction(proposal.Meta.GateAction) || proposal.Meta.Method != "gate."+proposal.Meta.GateAction {
			return nil, failure("invalid_params", "invalid gate lowering context")
		}
		if !hasDocument(change.Before) {
			return nil, failure("invalid_params", "gate operation requires an existing bead")
		}
		before, err := decodeChangeDocument(change.Before, change)
		if err != nil {
			return nil, failure("internal_error", "invalid prior gate bead")
		}
		for _, fields := range []map[string]any{before.Fields, doc.Fields} {
			for name := range fields {
				if isGateField(name) && (!reflect.DeepEqual(before.Fields[name], doc.Fields[name]) || change.SetBy["fields."+name] != "") {
					return nil, failure("field_owned", "gate fields are owned by core")
				}
			}
		}
		patch, err := o.normalizeGateG(proposal, change.Resource, doc, e)
		if err != nil {
			return nil, err
		}
		patches = append(patches, patch)
		return patches, nil
	}

	before := nodeState(e, doc)
	after := before
	after.Fields = maps.Clone(before.Fields)
	if after.Fields == nil {
		after.Fields = map[string]any{}
	}
	paths := map[string]json.RawMessage{}
	if !hasDocument(change.Before) {
		var violations []ontology.Violation
		after, violations = e.GDefaults(before, change.SetBy)
		if err := violationsError(violations); err != nil {
			return nil, err
		}
	} else {
		// Apply null_normalization: "empty_list" only to fields explicitly
		// present in the update patch. An unrelated update must preserve a
		// persisted explicit null in another nullable field.
		var requestedFields map[string]any
		if change.Op.Patch != nil {
			requestedFields = change.Op.Patch.Fields
		}
		for name, val := range e.GNormalizeUpdateFields(doc.Type, requestedFields) {
			after.Fields[name] = val
		}
		opMethod := operationMethod(proposal, change)
		_, isSlotMethod := ontology.SlotForMethod(opMethod)
		isLifecycle := compat != nil && (isSlotMethod || opMethod == "bead.release")
		if isLifecycle && !proposal.SameClaim && (change.Op.Kind == model.OpPatch || change.Op.Kind == model.OpClose) {
			res, err := e.GResolveMethod(doc.Type, opMethod, requestedStatus(proposal, change))
			if err != nil {
				return nil, failure("invalid_params", "lifecycle slot is unavailable for this type")
			}
			after.Status = res.Target
		}
	}
	if after.Status != before.Status {
		raw, err := json.Marshal(after.Status)
		if err != nil {
			return nil, err
		}
		paths["fields.status"] = raw
	}
	for name, value := range after.Fields {
		old, exists := before.Fields[name]
		if !exists || !reflect.DeepEqual(old, value) {
			raw, err := json.Marshal(value)
			if err != nil {
				return nil, err
			}
			paths["fields."+name] = raw
		}
	}
	if len(paths) != 0 {
		patches = append(patches, port.Patch{Resource: change.Resource, Paths: paths})
	}
	return patches, nil
}

func (o *Ontology) normalizeGateG(proposal port.ProposedChange, resource model.ResourceRef, doc pipeline.Document, effective ontology.Effective) (port.Patch, error) {
	stateVal, err := decodeGateState(doc)
	if err != nil {
		return port.Patch{}, err
	}
	var decision ontology.GateDecision
	switch proposal.Meta.GateAction {
	case "approve":
		decision, err = effective.GApproveGate(stateVal, proposal.Principal, proposal.Principal.Kind != "anonymous")
		if err == nil && decision.Added && decision.Approval != nil {
			decision.Approval.Token = proposal.RequestID
		}
	case "report":
		decision, err = effective.GReportGate(stateVal, ontology.Outcome(proposal.Meta.GateState))
	default:
		return port.Patch{}, failure("invalid_params", "unknown gate action")
	}
	if err != nil {
		return port.Patch{}, err
	}
	approvals := append([]ontology.GateApproval{}, stateVal.Approvals...)
	if decision.Added {
		if decision.Approval == nil {
			return port.Patch{}, failure("internal_error", "gate approval decision omitted its approval")
		}
		approvals = append(approvals, *decision.Approval)
	}
	paths := map[string]json.RawMessage{}
	for name, value := range map[string]any{gateStateField: decision.State, gateApprovalsField: approvals, gateApprovalCountField: decision.Approvals} {
		data, marshalErr := json.Marshal(value)
		if marshalErr != nil {
			return port.Patch{}, marshalErr
		}
		paths["fields."+name] = data
	}
	if proposal.Meta.GateAction == "report" && proposal.Meta.GateDetails != nil {
		data, marshalErr := json.Marshal(proposal.Meta.GateDetails)
		if marshalErr != nil {
			return port.Patch{}, failure("invalid_params", "gate details must be JSON")
		}
		paths["fields."+gateDetailsField] = data
	}
	if decision.Transition != nil {
		data, marshalErr := json.Marshal(decision.Transition.Status)
		if marshalErr != nil {
			return port.Patch{}, marshalErr
		}
		paths["fields.status"] = data
	}
	return port.Patch{Resource: resource, Paths: paths}, nil
}

func (o *Ontology) validateFormatGChange(
	ctx context.Context,
	proposal port.ProposedChange,
	change port.Change,
	before *ontology.BeadState,
	after ontology.BeadState,
	doc pipeline.Document,
	effectiveMethod string,
	settlement bool,
	graph map[string]storedBead,
	reader port.SnapshotReader,
	createTargets map[[3]string]*string,
) error {
	e := o.effective(doc.Project)
	facts := ontology.GuardFacts{SetBy: change.SetBy, TargetStatus: requestedStatus(proposal, change)}
	if proposal.Meta.Method == ontology.TransitionMethod {
		facts.Action = proposal.Meta.Action
		facts.TargetStatus = proposal.Meta.TargetStatus
		facts.RequestTouched = edition2RequestTouched(change)
	} else {
		facts.Action = proposal.Meta.Action
		facts.RequestTouched = edition2RequestTouched(change)
	}
	if setter, ok := change.SetBy["name"]; ok && doc.Name != "" && e.DeclaresField(doc.Type, "title") {
		facts.SetBy = maps.Clone(change.SetBy)
		facts.SetBy["fields.title"] = setter
	}
	if before == nil && change.Op.Create == nil && change.Op.Close == nil {
		facts.TargetStatus = createTargets[statusResource(change.Resource)]
	}
	for path := range change.SetBy {
		facts.Touched = append(facts.Touched, path)
	}
	if change.Op.Patch != nil {
		for name := range change.Op.Patch.Fields {
			if before == nil && name == "status" && proposal.Meta.Method != ontology.TransitionMethod {
				return failure("ontology_use_slot_verb", "status must be changed through a lifecycle verb")
			}
			facts.Touched = append(facts.Touched, "fields."+name)
		}
	}

	guardMethod := effectiveMethod
	if isGateMethod(guardMethod) {
		if m := gateLifecycleMethod(doc); m != "" {
			guardMethod = m
		}
	}
	fromStatus := ""
	if before == nil {
		initial, _ := e.InitialStatus(after.Type)
		fromStatus = initial
	} else {
		fromStatus = before.Status
	}

	checkReadyAnc := guardMethod == "bead.claim" || guardMethod == "bead.claimNext"
	checkProvChildren := guardMethod == "bead.close"
	if compat := e.GCompatibility(); compat != nil {
		if t, ok := e.Edition2G().Types[after.Type]; ok {
			if lw, ok := compat.Workflows[t.Workflow]; ok {
				if mb, ok := lw.Methods[guardMethod]; ok {
					checkReadyAnc = mb.Blockers == edition2.BlockersDirectAndReadyAncestors
					checkProvChildren = mb.Children == edition2.ChildrenDurableAndProvider
				}
			}
		}
	}

	factSource := &serviceFactSource{
		ctx:                   ctx,
		o:                     o,
		doc:                   doc,
		graph:                 graph,
		reader:                reader,
		checkReadyAncestors:   checkReadyAnc,
		checkProviderChildren: checkProvChildren,
		perm: &servicePermContext{
			proposal:   proposal,
			change:     change,
			method:     guardMethod,
			fromStatus: fromStatus,
			toStatus:   after.Status,
		},
	}

	// For node.transition, DispatchG evaluates guards on the stored Before image.
	if proposal.Meta.Method == ontology.TransitionMethod && hasDocument(change.Before) {
		if storedDoc, err := decodeChangeDocument(change.Before, change); err == nil {
			factSource.doc = storedDoc
		}
	}

	violations := e.GValidate(before, &after, effectiveMethod, facts, factSource, settlement)
	return violationsError(violations)
}

func (o *Ontology) closeSettlementG(e ontology.Effective, p port.ProposedChange, c port.Change, before pipeline.Document) bool {
	res, err := e.GResolveMethod(before.Type, "bead.close", requestedStatus(p, c))
	return err == nil && state(before).Status == res.Target
}

func (o *Ontology) validateHierarchyParentsG(e ontology.Effective, doc pipeline.Document, graph map[string]storedBead) error {
	factSource := &serviceFactSource{
		ctx:                   context.Background(),
		o:                     o,
		doc:                   doc,
		graph:                 graph,
		checkReadyAncestors:   false,
		checkProviderChildren: false,
	}
	return violationsError(e.GValidateUnchangedParent(nodeState(e, doc), factSource))
}

func (o *Ontology) validateWorkflowCloseChildrenG(e ontology.Effective, doc pipeline.Document, requested *string) error {
	res, err := e.GResolveMethod(doc.Type, "bead.close", requested)
	if err != nil {
		return nil
	}
	before := state(doc)
	after := before
	after.Status = res.Target
	after.Fields = copyFields(before.Fields)
	after.Fields["status"] = res.Target
	clear := false
	facts := ontology.GuardFacts{TargetStatus: requested}
	factSource := &edition2.Facts{NoOpenChildren: &clear}
	violations := e.GValidate(&before, &after, "bead.close", facts, factSource, before.Status == res.Target)
	for _, v := range violations {
		if v.Guard == ontology.NoOpenChildren {
			return violationsError([]ontology.Violation{v})
		}
	}
	return nil
}

func workflowTransitionG(e ontology.Effective, item workflowplugin.ItemView, slot ontology.Slot, authz bool) error {
	var status string
	var ok bool
	switch item.Status {
	case "open":
		status, ok = e.InitialStatus(item.Type)
	case "claimed":
		res, err := e.GResolveMethod(item.Type, "bead.claim", nil)
		status, ok = res.Target, err == nil
	case "closed":
		res, err := e.GResolveMethod(item.Type, "bead.close", nil)
		status, ok = res.Target, err == nil
	}
	if !ok {
		return failure("unsupported", "provider status has no corresponding ontology slot")
	}
	if slot == ontology.Claim && !e.ReadyEligible(item.Type, status) {
		return failure("ontology_guard_failed", "workflow item is not eligible for claim")
	}
	method := "bead." + string(slot)
	res, err := e.GResolveMethod(item.Type, method, nil)
	if err != nil {
		return failure("invalid_params", "lifecycle slot is unavailable")
	}
	before := ontology.BeadState{ID: item.ID, Type: item.Type, Project: item.Project, Status: status, Fields: workflowBead(item).Fields}
	after := before
	after.Status = res.Target
	noBlockers := item.Status != "closed"
	factSource := &edition2.Facts{
		NoOpenBlockers: &noBlockers,
		Authz:          authz,
	}
	return violationsError(e.GValidate(&before, &after, method, ontology.GuardFacts{}, factSource, false))
}

func restoreValidateG(e ontology.Effective, doc pipeline.Document) error {
	normalized, violations := e.GDefaults(nodeState(e, doc), nil)
	if len(violations) != 0 {
		return violationsError(violations)
	}
	violations = e.GValidate(&normalized, &normalized, "bead.update", ontology.GuardFacts{}, nil, false)
	return violationsError(violations)
}

func isFormatGEnvelopeJSON(raw []byte) bool {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return false
	}
	var head struct {
		Format string          `json:"format"`
		Base   json.RawMessage `json:"base"`
	}
	if err := json.Unmarshal(trimmed, &head); err != nil {
		return false
	}
	return head.Format == edition2.Format && len(bytes.TrimSpace(head.Base)) > 0
}

func compileFormatGEnvelopeRecord(raw []byte) (ontology.Snapshot, bool, error) {
	if !isFormatGEnvelopeJSON(raw) {
		return ontology.Snapshot{}, false, nil
	}
	env, err := edition2.CompileEnvelopeG(raw)
	if err != nil {
		return ontology.Snapshot{}, true, failure("invalid_params", "unsupported protected Format-G ontology source")
	}
	snapshot, problems := ontology.CompileEdition2G(env)
	if len(problems) != 0 {
		return ontology.Snapshot{}, true, failure("invalid_params", "protected Format-G ontology source does not compile")
	}
	return snapshot, true, nil
}
