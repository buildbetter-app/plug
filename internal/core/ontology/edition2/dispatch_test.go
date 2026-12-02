package edition2

import (
	"encoding/json"
	"errors"
	"testing"
)

func TestDispatchRefusalsInOrder(t *testing.T) {
	v1, err := V1ExtensionCatalog()
	if err != nil {
		t.Fatal(err)
	}
	task := compileOK(t, []byte(taskDocument))
	approved := fields(V1BriefGuardField, true)
	cases := []struct {
		name    string
		catalog *Catalog
		typeKey string
		action  string
		row     Row
		code    string
		guard   string
	}{
		{"unknown type", v1, "issue", V1PublishAction, Row{Status: "draft"}, DispatchUnknownType, ""},
		{"unknown type precedes unknown action", v1, "issue", "nope", Row{Status: "draft"}, DispatchUnknownType, ""},
		{"unknown action", v1, V1BriefType, "nope", Row{Status: "draft"}, DispatchUnknownAction, ""},
		{"action of another workflow", v1, V1BriefType, V1DeployAction, Row{Status: "draft"}, DispatchUnknownAction, ""},
		{"equal transition", v1, V1BriefType, V1PublishAction, Row{Status: "published", Fields: approved}, DispatchEqualTransition, ""},
		{"wrong source state", v1, V1BriefType, V1PublishAction, Row{Status: "staged", Fields: approved}, DispatchWrongSourceState, ""},
		{"settled gate", v1, V1ReviewType, V1AuthorizeAction, Row{Status: "declined"}, DispatchWrongSourceState, ""},
		{"false guard", v1, V1BriefType, V1PublishAction, Row{Status: "draft", Fields: fields(V1BriefGuardField, false)}, DispatchGuardFailed, "brief_text_approved"},
		{"unknown guard", v1, V1BriefType, V1PublishAction, Row{Status: "draft"}, DispatchGuardFailed, "brief_text_approved"},
		{"equal transition precedes wrong source", task, "task", "start", Row{Status: "doing"}, DispatchEqualTransition, ""},
		{"wrong source precedes guards", task, "task", "start", Row{Status: "done"}, DispatchWrongSourceState, ""},
		{"equal transition precedes guards", task, "task", "finish", Row{Status: "done"}, DispatchEqualTransition, ""},
		{"first guard in declaration order", task, "task", "finish", Row{Status: "doing"}, DispatchGuardFailed, "has_flag"},
		{"later guard", task, "task", "finish", Row{Status: "doing", Fields: fields("flag", true)}, DispatchGuardFailed, "level_high"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			action, target, err := c.catalog.Dispatch(c.typeKey, c.action, c.row)
			var refusal *DispatchError
			if !errors.As(err, &refusal) {
				t.Fatalf("Dispatch error = %v (%T), want a *DispatchError", err, err)
			}
			if refusal.Code != c.code || refusal.Guard != c.guard || refusal.Message == "" {
				t.Fatalf("refusal = %+v, want %s guard %q", refusal, c.code, c.guard)
			}
			if action.Key != "" || target != "" {
				t.Errorf("a refused dispatch returned %q to %q", action.Key, target)
			}
		})
	}
}

func TestDispatchAdmitted(t *testing.T) {
	v1, err := V1ExtensionCatalog()
	if err != nil {
		t.Fatal(err)
	}
	task := compileOK(t, []byte(taskDocument))
	cases := []struct {
		name     string
		catalog  *Catalog
		typeKey  string
		action   string
		row      Row
		target   string
		obligate bool
	}{
		{"guarded publish", v1, V1BriefType, V1PublishAction, Row{Status: "draft", Fields: fields(V1BriefGuardField, true)}, "published", false},
		{"obligated deploy is not checked here", v1, V1ReleaseType, V1DeployAction, Row{Status: "staged", Fields: fields(V1WorkloadField, "sha256:aa")}, "shipped", true},
		{"gate outcome", v1, V1ReviewType, V1AuthorizeAction, Row{Status: "pending"}, "accepted", false},
		{"all guards true", task, "task", "finish", Row{Status: "todo", Fields: fields("flag", true, "level", "high")}, "done", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			action, target, err := c.catalog.Dispatch(c.typeKey, c.action, c.row)
			if err != nil {
				t.Fatal(err)
			}
			if action.Key != c.action || target != c.target || target != action.Default || (action.Obligation != nil) != c.obligate {
				t.Errorf("Dispatch = %+v to %q, want %s to %q", action, target, c.action, c.target)
			}
		})
	}
	if got := (&DispatchError{Code: DispatchGuardFailed, Message: "guard g is false", Guard: "g"}).Error(); got != "guard_failed: guard g is false" {
		t.Errorf("Error() = %q", got)
	}
}

// A negated guard refuses a stored value outside the field's typed domain
// instead of admitting it: the comparison is Unknown, not False.
func TestDispatchRefusesNegatedGuardOverInvalidStoredValues(t *testing.T) {
	var doc map[string]any
	if err := json.Unmarshal([]byte(taskDocument), &doc); err != nil {
		t.Fatal(err)
	}
	at(doc, "guards")["not_zero"] = map[string]any{"op": "not", "arg": map[string]any{"op": "field_equals", "path": "fields.count", "value": 0}}
	at(doc, "workflows", "work", "actions", "start")["guards"] = []any{"not_zero"}
	catalog := compileOK(t, encode(t, doc))
	for _, value := range []any{float64(0), "0", nil, json.Number(""), true, json.Number("0")} {
		_, _, err := catalog.Dispatch("task", "start", Row{Status: "todo", Fields: fields("count", value)})
		var refusal *DispatchError
		if !errors.As(err, &refusal) || refusal.Code != DispatchGuardFailed || refusal.Guard != "not_zero" {
			t.Errorf("count %#v: Dispatch error = %v, want guard_failed on not_zero", value, err)
		}
	}
	if _, target, err := catalog.Dispatch("task", "start", Row{Status: "todo", Fields: fields("count", json.Number("1"))}); err != nil || target != "doing" {
		t.Errorf("count 1: Dispatch = %q, %v", target, err)
	}
}

// Dispatch returns a deep copy: editing the returned action cannot change
// the compiled catalog, its digest or a later dispatch.
func TestDispatchReturnsADetachedAction(t *testing.T) {
	v1, err := V1ExtensionCatalog()
	if err != nil {
		t.Fatal(err)
	}
	staged := Row{Status: "staged", Fields: fields(V1WorkloadField, "sha256:aa")}
	deploy, _, err := v1.Dispatch(V1ReleaseType, V1DeployAction, staged)
	if err != nil {
		t.Fatal(err)
	}
	publish, _, err := v1.Dispatch(V1BriefType, V1PublishAction, Row{Status: "draft", Fields: fields(V1BriefGuardField, true)})
	if err != nil {
		t.Fatal(err)
	}
	deploy.From[0], deploy.Targets[0], deploy.Default = "shipped", "staged", "staged"
	deploy.Obligation.GateType, deploy.Obligation.Policy, deploy.Obligation.Gate.Relation = V1BriefType, "other", "other"
	deploy.Obligation.WorkloadFields[0] = "other"
	publish.Guards[0] = "other"

	canonical, err := v1.CanonicalJSON()
	if err != nil {
		t.Fatal(err)
	}
	if v1.Digest != v1CatalogDigest || sha256Hex(canonical) != v1CatalogDigest {
		t.Errorf("editing a dispatched action changed the catalog: digest %s", sha256Hex(canonical))
	}
	if again, target, err := v1.Dispatch(V1ReleaseType, V1DeployAction, staged); err != nil || target != "shipped" ||
		again.Obligation.GateType != V1ReviewType || again.Obligation.WorkloadFields[0] != V1WorkloadField {
		t.Errorf("second deploy dispatch = %+v to %q, %v", again, target, err)
	}
	if again, _, err := v1.Dispatch(V1BriefType, V1PublishAction, Row{Status: "draft", Fields: fields(V1BriefGuardField, true)}); err != nil || again.Guards[0] != "brief_text_approved" {
		t.Errorf("second publish dispatch = %+v, %v", again, err)
	}
}
