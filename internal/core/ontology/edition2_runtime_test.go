package ontology

import (
	"bytes"
	"encoding/json"
	"reflect"
	"testing"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology/edition2"
)

// e2CompiledV1Layer compiles the committed V1 extension document, optionally
// edited first (to build a test layer with extra actions or defaults).
func e2CompiledV1Layer(t *testing.T, edit func(document map[string]any)) *edition2.Catalog {
	t.Helper()
	raw := edition2.V1ExtensionDocument()
	if edit != nil {
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.UseNumber()
		var document map[string]any
		if err := decoder.Decode(&document); err != nil {
			t.Fatal(err)
		}
		edit(document)
		var err error
		if raw, err = json.Marshal(document); err != nil {
			t.Fatal(err)
		}
	}
	layer, err := edition2.Compile(raw)
	if err != nil {
		t.Fatal(err)
	}
	return layer
}

// e2LayeredSnapshot installs a layer the way the V1 host does: the stock
// edition-1 document merged with the layer's projection, compiled unmarked,
// with the layer attached.
func e2LayeredSnapshot(t *testing.T, layer *edition2.Catalog) (Snapshot, Snapshot) {
	t.Helper()
	document, err := MergeEdition2Projection(DefaultDocument(), layer)
	if err != nil {
		t.Fatal(err)
	}
	plain, problems := Compile(document, nil, nil)
	if len(problems) != 0 {
		t.Fatalf("edition-1 compile problems: %#v", problems)
	}
	layered, problems := plain.WithEdition2(layer)
	if len(problems) != 0 {
		t.Fatalf("attach problems: %#v", problems)
	}
	return plain, layered
}

func e2LayeredRuntime(t *testing.T, layer *edition2.Catalog) Effective {
	t.Helper()
	_, layered := e2LayeredSnapshot(t, layer)
	return layered.Effective("v1-project").ForRuntime()
}

// e2WantTyped asserts one typed refusal and returns its public details.
func e2WantTyped(t *testing.T, violations []Violation, code model.ErrorCode, reason string) map[string]any {
	t.Helper()
	if len(violations) != 1 || violations[0].Code != code || violations[0].Reason != reason {
		t.Fatalf("violations %#v, want code %s reason %s", violations, code, reason)
	}
	if err := code.Validate(); err != nil {
		t.Fatal(err)
	}
	return Edition2Details(violations[0])
}

func e2WantDetails(t *testing.T, got, want map[string]any) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("details %#v, want %#v", got, want)
	}
}

func e2Brief(status string, fields map[string]any) BeadState {
	return BeadState{ID: "pl-brief", Project: "v1-project", Type: edition2.V1BriefType, Status: status, Fields: fields}
}

func e2Release(status string, fields map[string]any) BeadState {
	return BeadState{ID: "pl-release", Project: "v1-project", Type: edition2.V1ReleaseType, Status: status, Fields: fields}
}

func TestEdition2TransitionDispatchesOnTheStoredRecord(t *testing.T) {
	e := e2LayeredRuntime(t, e2CompiledV1Layer(t, nil))

	// The publish guard is refused while approved_text is false or absent
	// (Unknown: the field has no default) and admitted when it is true.
	for _, fields := range []map[string]any{{"approved_text": false}, {}, {"approved_text": "true"}} {
		_, violations := e.Edition2Transition(e2Brief("draft", fields), edition2.V1PublishAction)
		details := e2WantTyped(t, violations, "ontology_guard_failed", ReasonGuardFailed)
		e2WantDetails(t, details, map[string]any{"reason": "guard_failed", "guard": "brief_text_approved"})
	}
	target, violations := e.Edition2Transition(e2Brief("draft", map[string]any{"approved_text": true}), edition2.V1PublishAction)
	if len(violations) != 0 || target != "published" {
		t.Fatalf("publish of an approved brief: %q %#v", target, violations)
	}

	_, violations = e.Edition2Transition(e2Brief("published", map[string]any{"approved_text": true}), edition2.V1PublishAction)
	e2WantDetails(t, e2WantTyped(t, violations, "precondition_failed", ReasonEqualTransition), map[string]any{"reason": "equal_transition"})

	for _, action := range []string{"retract", "", edition2.V1DeployAction} {
		_, violations = e.Edition2Transition(e2Brief("draft", map[string]any{"approved_text": true}), action)
		e2WantDetails(t, e2WantTyped(t, violations, "invalid_params", ReasonUnknownAction), map[string]any{"reason": "unknown_action", "action": action})
	}
	// An unowned type has no typed actions.
	_, violations = e.Edition2Transition(BeadState{ID: "pl-issue", Type: "issue", Status: "todo"}, "close")
	e2WantDetails(t, e2WantTyped(t, violations, "invalid_params", ReasonUnknownAction), map[string]any{"reason": "unknown_action", "action": "close"})

	// The gate type's policy settlement actions are never caller actions.
	review := BeadState{ID: "pl-review", Project: "v1-project", Type: edition2.V1ReviewType, Status: "pending", Fields: map[string]any{}}
	for _, action := range []string{edition2.V1AuthorizeAction, edition2.V1RejectAction} {
		if !e.Edition2SettlementAction(edition2.V1ReviewType, action) {
			t.Fatalf("%s is not a settlement action", action)
		}
		_, violations = e.Edition2Transition(review, action)
		e2WantDetails(t, e2WantTyped(t, violations, "protected_record", ReasonSettlementAction), map[string]any{"reason": "settlement_action"})
	}
	if e.Edition2SettlementAction(edition2.V1ReleaseType, edition2.V1DeployAction) || e.Edition2SettlementAction(edition2.V1BriefType, edition2.V1PublishAction) {
		t.Fatal("an ordinary action is classified as settlement")
	}

	target, violations = e.Edition2Transition(e2Release("staged", map[string]any{"artifact_digest": "sha256:a"}), edition2.V1DeployAction)
	if len(violations) != 0 || target != "shipped" {
		t.Fatalf("deploy dispatch: %q %#v", target, violations)
	}
}

func TestEdition2TransitionRefusesWrongSourceAfterEqual(t *testing.T) {
	// A test layer with an extra action whose sources exclude draft.
	layer := e2CompiledV1Layer(t, func(document map[string]any) {
		document["statuses"].(map[string]any)["archived"] = map[string]any{"name": "Archived"}
		flow := document["workflows"].(map[string]any)["editorial"].(map[string]any)
		flow["statuses"] = []any{"draft", "published", "archived"}
		flow["actions"].(map[string]any)["archive"] = map[string]any{"from": []any{"published"}, "targets": []any{"archived"}, "default": "archived"}
	})
	e := e2LayeredRuntime(t, layer)
	_, violations := e.Edition2Transition(e2Brief("draft", map[string]any{"approved_text": true}), "archive")
	e2WantDetails(t, e2WantTyped(t, violations, "precondition_failed", ReasonWrongSourceState), map[string]any{"reason": "wrong_source_state"})
	// The equal transition is checked before the source set.
	_, violations = e.Edition2Transition(e2Brief("archived", map[string]any{}), "archive")
	e2WantTyped(t, violations, "precondition_failed", ReasonEqualTransition)
	target, violations := e.Edition2Transition(e2Brief("published", map[string]any{}), "archive")
	if len(violations) != 0 || target != "archived" {
		t.Fatalf("archive from published: %q %#v", target, violations)
	}
}

func TestEdition2ValidateAdmitsOnlyTheDispatchedTransition(t *testing.T) {
	e := e2LayeredRuntime(t, e2CompiledV1Layer(t, nil))
	stored := e2Brief("draft", map[string]any{"approved_text": true})
	published := e2Brief("published", map[string]any{"approved_text": true})
	facts := GuardFacts{Action: edition2.V1PublishAction, RequestTouched: model.FieldSet{}}
	if violations := Validate(e, &stored, &published, TransitionMethod, facts); len(violations) != 0 {
		t.Fatalf("dispatched transition refused: %#v", violations)
	}

	// The stored record decides the guard, never the proposal.
	unapproved := e2Brief("draft", map[string]any{"approved_text": false})
	approvedAfter := e2Brief("published", map[string]any{"approved_text": true})
	e2WantTyped(t, Validate(e, &unapproved, &approvedAfter, TransitionMethod, facts), "ontology_guard_failed", ReasonGuardFailed)

	// Nothing but the dispatched status may change.
	unchanged := stored
	e2WantTyped(t, Validate(e, &stored, &unchanged, TransitionMethod, facts), "invalid_params", ReasonTransitionScope)
	changed := e2Brief("published", map[string]any{"approved_text": true, "title": "Renamed"})
	e2WantTyped(t, Validate(e, &stored, &changed, TransitionMethod, facts), "invalid_params", ReasonTransitionScope)
	moved := published
	moved.Project = "elsewhere"
	e2WantTyped(t, Validate(e, &stored, &moved, TransitionMethod, facts), "invalid_params", ReasonTransitionScope)
	touched := facts
	touched.RequestTouched = model.FieldSet{"fields.approved_text"}
	e2WantTyped(t, Validate(e, &stored, &published, TransitionMethod, touched), "invalid_params", ReasonTransitionScope)
	e2WantTyped(t, Validate(e, nil, &published, TransitionMethod, facts), "invalid_params", ReasonTransitionScope)

	// Dispatch refusals surface from Validate too.
	unknown := facts
	unknown.Action = "retract"
	e2WantDetails(t, e2WantTyped(t, Validate(e, &stored, &published, TransitionMethod, unknown), "invalid_params", ReasonUnknownAction), map[string]any{"reason": "unknown_action", "action": "retract"})
	e2WantTyped(t, Validate(e, &published, &published, TransitionMethod, facts), "precondition_failed", ReasonEqualTransition)

	// node.transition of an unowned type and typed context elsewhere refuse.
	issue := BeadState{ID: "pl-issue", Project: "v1-project", Type: "issue", Status: "todo", Fields: map[string]any{}}
	issueDone := issue
	issueDone.Status = "done"
	e2WantTyped(t, Validate(e, &issue, &issueDone, TransitionMethod, facts), "invalid_params", ReasonUnknownAction)
	e2WantTyped(t, Validate(e, &stored, &stored, "bead.update", facts), "invalid_params", ReasonActionContext)
	e2WantTyped(t, Validate(e, &issue, &issue, "bead.update", facts), "invalid_params", ReasonActionContext)
}

func TestEdition2OwnedStatusChangesRequireTheTypedAction(t *testing.T) {
	e := e2LayeredRuntime(t, e2CompiledV1Layer(t, nil))
	stored := e2Brief("draft", map[string]any{"approved_text": true})
	published := e2Brief("published", map[string]any{"approved_text": true})
	for _, method := range []string{"bead.close", "bead.claim", "bead.claimNext", "bead.reopen", "bead.fail", "bead.cancel", "bead.defer", "gate.approve", "gate.report"} {
		for _, after := range []*BeadState{&published, &stored} {
			details := e2WantTyped(t, Validate(e, &stored, after, method, GuardFacts{}), "ontology_use_slot_verb", ReasonTypedActionRequired)
			e2WantDetails(t, details, map[string]any{"reason": "typed_action_required"})
		}
	}
	for _, method := range []string{"bead.update", "tx.apply"} {
		e2WantTyped(t, Validate(e, &stored, &published, method, GuardFacts{}), "ontology_use_slot_verb", ReasonTypedActionRequired)
		e2WantTyped(t, Validate(e, &stored, &stored, method, GuardFacts{RequestTouched: model.FieldSet{"fields.status"}}), "ontology_use_slot_verb", ReasonTypedActionRequired)
		e2WantTyped(t, Validate(e, &stored, &stored, method, GuardFacts{Touched: model.FieldSet{"status"}}), "ontology_use_slot_verb", ReasonTypedActionRequired)
	}
	e2WantTyped(t, ValidateCloseSettlement(e, &published, &published, GuardFacts{}), "ontology_use_slot_verb", ReasonTypedActionRequired)
	if _, violations := Transition(e, stored, Close, GuardFacts{}); len(violations) != 1 || violations[0].Reason != ReasonTypedActionRequired {
		t.Fatalf("slot transition of an owned type: %#v", violations)
	}
	// An ordinary update that leaves status alone is admitted.
	approved := e2Brief("draft", map[string]any{"approved_text": false})
	if violations := Validate(e, &approved, &stored, "bead.update", GuardFacts{RequestTouched: model.FieldSet{"fields.approved_text"}}); len(violations) != 0 {
		t.Fatalf("ordinary update refused: %#v", violations)
	}
}

func TestEdition2CreateRules(t *testing.T) {
	e := e2LayeredRuntime(t, e2CompiledV1Layer(t, nil))
	created := e2Brief("draft", map[string]any{"approved_text": false, "title": "Launch brief"})
	if violations := Validate(e, nil, &created, "bead.create", GuardFacts{RequestTouched: model.FieldSet{"fields.approved_text", "fields.title"}}); len(violations) != 0 {
		t.Fatalf("ordinary create refused: %#v", violations)
	}

	initial := "draft"
	e2WantDetails(t, e2WantTyped(t, Validate(e, nil, &created, "bead.create", GuardFacts{TargetStatus: &initial}), "invalid_params", ReasonInitialStatusRequired), map[string]any{"reason": "initial_status_required"})
	e2WantTyped(t, Validate(e, nil, &created, "bead.create", GuardFacts{RequestTouched: model.FieldSet{"fields.status"}}), "invalid_params", ReasonInitialStatusRequired)
	nonInitial := e2Brief("published", map[string]any{"approved_text": true})
	e2WantTyped(t, Validate(e, nil, &nonInitial, "bead.create", GuardFacts{}), "invalid_params", ReasonInitialStatusRequired)

	// Host-reserved paths refuse on every owned type, even when the request
	// restored them before the final image.
	for _, path := range []string{"fields.decision", "fields.duty", "fields.epoch", "fields.gate", "fields.workload"} {
		if !Edition2ReservedPath(path) {
			t.Fatalf("%s is not reserved", path)
		}
		withField := e2Release("staged", map[string]any{"artifact_digest": "sha256:a", path[len("fields."):]: "x"})
		facts := GuardFacts{RequestTouched: model.FieldSet{"fields.artifact_digest", path}}
		e2WantDetails(t, e2WantTyped(t, Validate(e, nil, &withField, "bead.create", facts), "protected_record", ReasonProtectedField), map[string]any{"reason": "protected_field", "path": path})
		restored := e2Release("staged", map[string]any{"artifact_digest": "sha256:a"})
		e2WantDetails(t, e2WantTyped(t, Validate(e, nil, &restored, "tx.apply", facts), "protected_record", ReasonProtectedField), map[string]any{"reason": "protected_field", "path": path})
	}
	if Edition2ReservedPath("fields.title") || Edition2ReservedPath("decision") || Edition2ReservedPath("fields.artifact_digest") {
		t.Fatal("ordinary path reported reserved")
	}

	// Create-only fields may be supplied by the creating request; typed field
	// errors keep their layer codes.
	shipped := e2Release("staged", map[string]any{"artifact_digest": "sha256:a"})
	if violations := Validate(e, nil, &shipped, "bead.create", GuardFacts{RequestTouched: model.FieldSet{"fields.artifact_digest"}}); len(violations) != 0 {
		t.Fatalf("create-only field refused at create: %#v", violations)
	}
	missing := e2Release("staged", map[string]any{})
	e2WantDetails(t, e2WantTyped(t, Validate(e, nil, &missing, "bead.create", GuardFacts{}), "invalid_params", "missing_required_field"), map[string]any{"reason": "missing_required_field", "field": "artifact_digest"})
	unknown := e2Brief("draft", map[string]any{"priority": json.Number("3")})
	e2WantDetails(t, e2WantTyped(t, Validate(e, nil, &unknown, "bead.create", GuardFacts{RequestTouched: model.FieldSet{"fields.priority"}}), "ontology_unknown_field", "unknown_field"), map[string]any{"reason": "unknown_field", "field": "priority"})
	wrong := e2Brief("draft", map[string]any{"approved_text": "yes"})
	e2WantDetails(t, e2WantTyped(t, Validate(e, nil, &wrong, "bead.create", GuardFacts{}), "invalid_params", "invalid_field_value"), map[string]any{"reason": "invalid_field_value", "field": "approved_text"})
	badName := e2Brief("draft", map[string]any{"title": json.Number("5")})
	e2WantDetails(t, e2WantTyped(t, Validate(e, nil, &badName, "bead.create", GuardFacts{}), "invalid_params", "invalid_field_value"), map[string]any{"reason": "invalid_field_value", "field": "title"})

	// A trusted host write (any setter other than "request") is not a caller
	// touch: the generated gate is created with its canonical core name.
	gate := BeadState{ID: "pl-review", Project: "v1-project", Type: edition2.V1ReviewType, Status: "pending", Fields: map[string]any{"title": "review_gate deploy gate for pl-release"}}
	if violations := Validate(e, nil, &gate, "bead.create", GuardFacts{SetBy: map[string]string{"fields.title": "host.gate"}}); len(violations) != 0 {
		t.Fatalf("generated gate image refused: %#v", violations)
	}
	// Retyping into or out of an owned type refuses.
	issue := BeadState{ID: "pl-release", Project: "v1-project", Type: "issue", Status: "todo", Fields: map[string]any{}}
	e2WantDetails(t, e2WantTyped(t, Validate(e, &issue, &shipped, "bead.update", GuardFacts{}), "protected_record", ReasonOwnedType), map[string]any{"reason": "owned_type"})
	e2WantTyped(t, Validate(e, &shipped, &issue, "bead.update", GuardFacts{}), "protected_record", ReasonOwnedType)
}

func TestEdition2UpdateRules(t *testing.T) {
	e := e2LayeredRuntime(t, e2CompiledV1Layer(t, nil))
	stored := e2Release("staged", map[string]any{"artifact_digest": "sha256:a", "title": "Release one"})
	changed := e2Release("staged", map[string]any{"artifact_digest": "sha256:b", "title": "Release one"})
	same := stored
	touched := GuardFacts{RequestTouched: model.FieldSet{"fields.artifact_digest"}}
	e2WantDetails(t, e2WantTyped(t, Validate(e, &stored, &changed, "bead.update", touched), "protected_record", ReasonCreateOnlyField), map[string]any{"reason": "create_only_field", "path": "fields.artifact_digest"})
	// A touch refuses even when the value is the stored one.
	e2WantDetails(t, e2WantTyped(t, Validate(e, &stored, &same, "tx.apply", touched), "protected_record", ReasonCreateOnlyField), map[string]any{"reason": "create_only_field", "path": "fields.artifact_digest"})
	// A change no caller touched (a mutator or host write) is still refused by
	// the layer's field rules.
	e2WantDetails(t, e2WantTyped(t, Validate(e, &stored, &changed, "bead.update", GuardFacts{SetBy: map[string]string{"fields.artifact_digest": "x.mutator"}}), "invalid_params", ReasonCreateOnlyField), map[string]any{"reason": "create_only_field", "field": "artifact_digest"})
	// An untouched, unchanged create-only field never refuses.
	renamed := e2Release("staged", map[string]any{"artifact_digest": "sha256:a", "title": "Release two"})
	if violations := Validate(e, &stored, &renamed, "bead.update", GuardFacts{RequestTouched: model.FieldSet{"fields.title"}, SetBy: map[string]string{"fields.title": "request", "fields.artifact_digest": "host.gate"}}); len(violations) != 0 {
		t.Fatalf("core name update refused: %#v", violations)
	}
	// Protected touches take precedence over create-only touches.
	e2WantDetails(t, e2WantTyped(t, Validate(e, &stored, &same, "tx.apply", GuardFacts{RequestTouched: model.FieldSet{"fields.artifact_digest", "fields.workload"}}), "protected_record", ReasonProtectedField), map[string]any{"reason": "protected_field", "path": "fields.workload"})
	approved := e2Brief("draft", map[string]any{"approved_text": true, "gate": "x"})
	e2WantDetails(t, e2WantTyped(t, Validate(e, &approved, &approved, "bead.update", GuardFacts{RequestTouched: model.FieldSet{"fields.gate"}}), "protected_record", ReasonProtectedField), map[string]any{"reason": "protected_field", "path": "fields.gate"})
	draft := e2Brief("draft", map[string]any{"approved_text": false})
	extra := e2Brief("draft", map[string]any{"approved_text": false, "audience": "public"})
	e2WantTyped(t, Validate(e, &draft, &extra, "bead.update", GuardFacts{RequestTouched: model.FieldSet{"fields.audience"}}), "ontology_unknown_field", "unknown_field")
}

func TestEdition2DefaultsUseTheLayerFieldTable(t *testing.T) {
	layer := e2CompiledV1Layer(t, func(document map[string]any) {
		fields := document["types"].(map[string]any)["brief"].(map[string]any)["fields"].(map[string]any)
		fields["approved_text"].(map[string]any)["default"] = false
	})
	e := e2LayeredRuntime(t, layer)
	state, violations := Defaults(e, BeadState{ID: "pl-brief", Type: edition2.V1BriefType})
	if len(violations) != 0 || state.Status != "draft" || !reflect.DeepEqual(state.Fields, map[string]any{"approved_text": false}) {
		t.Fatalf("owned defaults: %#v %#v", state, violations)
	}
	state, violations = Defaults(e, BeadState{ID: "pl-release", Type: edition2.V1ReleaseType, Fields: map[string]any{"artifact_digest": "sha256:a"}})
	if len(violations) != 0 || state.Status != "staged" || !reflect.DeepEqual(state.Fields, map[string]any{"artifact_digest": "sha256:a"}) {
		t.Fatalf("owned defaults: %#v %#v", state, violations)
	}
	// The default is an absent field's typed value for guards as well.
	if target, violations := e.Edition2Transition(e2Brief("draft", map[string]any{}), edition2.V1PublishAction); len(violations) != 1 || target != "" {
		t.Fatalf("absent defaulted field: %q %#v", target, violations)
	}
	// issue keeps the legacy rank and flag defaults.
	state, violations = Defaults(e, BeadState{ID: "pl-issue", Type: "issue"})
	if len(violations) != 0 || state.Status != "todo" || state.Fields["priority"] != json.Number("2") || state.Fields["template"] != false {
		t.Fatalf("issue defaults changed: %#v %#v", state, violations)
	}
}

// The stock issue runtime is unchanged by an attached layer: every edition-1
// decision equals the same catalog compiled without the layer, and none of
// its violations carries an edition-2 classification.
func TestEdition2LeavesUnownedTypesUnchanged(t *testing.T) {
	plain, layered := e2LayeredSnapshot(t, e2CompiledV1Layer(t, nil))
	without := plain.Effective("v1-project").ForRuntime()
	with := layered.Effective("v1-project").ForRuntime()
	stock := Default()
	todo := BeadState{ID: "pl-issue", Project: "v1-project", Type: "issue", Status: "todo", Fields: map[string]any{"title": "A", "priority": json.Number("2"), "template": false}}
	done := todo
	done.Status = "done"
	progress := todo
	progress.Status = "in_progress"
	unknown := todo
	unknown.Fields = map[string]any{"title": "A", "approved_text": true}
	initial := "todo"
	observed := true
	facts := GuardFacts{NoOpenChildren: &observed, NoOpenBlockers: &observed}
	cases := []struct {
		before, after *BeadState
		method        string
		facts         GuardFacts
	}{
		{&todo, &done, "bead.update", GuardFacts{}},
		{&todo, &todo, "bead.update", GuardFacts{Touched: model.FieldSet{"fields.status"}}},
		{&todo, &done, "bead.close", facts},
		{&todo, &progress, "bead.claim", facts},
		{&done, &done, "bead.close", facts},
		{nil, &todo, "bead.create", GuardFacts{}},
		{nil, &todo, "bead.create", GuardFacts{TargetStatus: &initial}},
		{nil, &unknown, "bead.create", GuardFacts{}},
		{&todo, &unknown, "bead.update", GuardFacts{}},
	}
	for i, tc := range cases {
		got := Validate(with, tc.before, tc.after, tc.method, tc.facts)
		if want := Validate(without, tc.before, tc.after, tc.method, tc.facts); !reflect.DeepEqual(got, want) {
			t.Fatalf("case %d: layered %#v, plain %#v", i, got, want)
		}
		if want := Validate(stock, tc.before, tc.after, tc.method, tc.facts); !reflect.DeepEqual(got, want) {
			t.Fatalf("case %d: layered %#v, stock %#v", i, got, want)
		}
		for _, violation := range got {
			if violation.Reason != "" || violation.Path != "" || violation.Action != "" || Edition2Details(violation) != nil {
				t.Fatalf("case %d: edition-1 violation classified: %#v", i, violation)
			}
		}
	}
	if got, want := ValidateCloseSettlement(with, &done, &done, facts), ValidateCloseSettlement(without, &done, &done, facts); !reflect.DeepEqual(got, want) {
		t.Fatalf("settlement: layered %#v, plain %#v", got, want)
	}
	for _, state := range []BeadState{{Type: "issue"}, {Type: "issue", Fields: map[string]any{"priority": json.Number("0")}}} {
		gotState, gotViolations := Defaults(with, state)
		wantState, wantViolations := Defaults(without, state)
		if !reflect.DeepEqual(gotState, wantState) || !reflect.DeepEqual(gotViolations, wantViolations) {
			t.Fatalf("issue defaults: layered %#v %#v, plain %#v %#v", gotState, gotViolations, wantState, wantViolations)
		}
	}
	// Every edition-1 violation keeps its exact encoding.
	encoded, err := json.Marshal(Violation{Code: "ontology_use_slot_verb", Field: "status", Message: "m"})
	if err != nil || string(encoded) != `{"code":"ontology_use_slot_verb","field":"status","message":"m"}` {
		t.Fatalf("edition-1 violation encoding changed: %s %v", encoded, err)
	}
}
