package edition2

import (
	"encoding/json"
	"testing"
)

// taskDocument exercises every V1 field kind and write class, a state set and
// an action with several guards.
const taskDocument = `{
  "format": "plug.ontology/2",
  "statuses": {"todo": {"name": "To do"}, "doing": {"name": "Doing"}, "done": {"name": "Done"}},
  "workflows": {
    "work": {
      "statuses": ["todo", "doing", "done"],
      "initial": "todo",
      "state_sets": {"active": ["todo", "doing"]},
      "actions": {
        "start": {"from": ["todo"], "targets": ["doing"], "default": "doing"},
        "finish": {"targets": ["done"], "default": "done", "guards": ["is_active", "has_flag", "level_high"]}
      }
    }
  },
  "types": {
    "task": {"name": "Task", "workflow": "work", "fields": {
      "flag": {"type": "boolean"},
      "title": {"type": "string", "required": true},
      "level": {"type": "enum", "values": ["low", "high"], "required": true, "default": "low"},
      "count": {"type": "integer", "default": 0},
      "origin": {"type": "string", "write": "create_only"},
      "batch": {"type": "integer", "write": "create_only"},
      "seal": {"type": "string", "write": "protected"}
    }}
  },
  "guards": {
    "is_active": {"op": "status_in", "set": "active"},
    "has_flag": {"op": "field_equals", "path": "fields.flag", "value": true},
    "level_high": {"op": "field_equals", "path": "fields.level", "value": "high"}
  }
}`

func present(key string) Predicate { return Predicate{Op: OpFieldPresent, Path: "fields." + key} }

func equals(key, operand string) Predicate {
	return Predicate{Op: OpFieldEquals, Path: "fields." + key, Value: json.RawMessage(operand)}
}

func allOf(args ...Predicate) Predicate { return Predicate{Op: OpAllOf, Args: args} }
func anyOf(args ...Predicate) Predicate { return Predicate{Op: OpAnyOf, Args: args} }
func not(arg Predicate) Predicate       { return Predicate{Op: OpNot, Arg: &arg} }

func fields(values ...any) map[string]any {
	out := map[string]any{}
	for i := 0; i < len(values); i += 2 {
		out[values[i].(string)] = values[i+1]
	}
	return out
}

func TestEvalPredicateLeaves(t *testing.T) {
	catalog := compileOK(t, []byte(taskDocument))
	cases := []struct {
		name string
		p    Predicate
		row  Row
		want Truth
	}{
		{"present", present("title"), Row{Fields: fields("title", "x")}, True},
		{"absent", present("title"), Row{}, False},
		{"explicit null is present", present("flag"), Row{Fields: fields("flag", nil)}, True},
		{"a default does not make a field present", present("level"), Row{}, False},
		{"equal boolean", equals("flag", "true"), Row{Fields: fields("flag", true)}, True},
		{"unequal boolean", equals("flag", "true"), Row{Fields: fields("flag", false)}, False},
		{"absent without a default", equals("flag", "true"), Row{}, Unknown},
		{"explicit null is not a typed value", equals("flag", "true"), Row{Fields: fields("flag", nil)}, Unknown},
		{"value of another type", equals("flag", "true"), Row{Fields: fields("flag", "true")}, Unknown},
		{"enum value outside the values", equals("level", `"high"`), Row{Fields: fields("level", "mid")}, Unknown},
		{"absent compares its default", equals("level", `"low"`), Row{}, True},
		{"absent default differs", equals("level", `"high"`), Row{}, False},
		{"enum", equals("level", `"high"`), Row{Fields: fields("level", "high")}, True},
		{"string", equals("title", `"x"`), Row{Fields: fields("title", "x")}, True},
		{"integer", equals("count", "2"), Row{Fields: fields("count", json.Number("2"))}, True},
		{"integer spelled with a fraction", equals("count", "2"), Row{Fields: fields("count", json.Number("2.0"))}, True},
		{"integer spelled with an exponent", equals("count", "2"), Row{Fields: fields("count", json.Number("20e-1"))}, True},
		{"Go integer", equals("count", "2"), Row{Fields: fields("count", 2)}, True},
		{"unequal integer", equals("count", "2"), Row{Fields: fields("count", json.Number("3"))}, False},
		{"fraction is not an integer", equals("count", "2"), Row{Fields: fields("count", json.Number("2.5"))}, Unknown},
		{"float is not exact", equals("count", "2"), Row{Fields: fields("count", 2.0)}, Unknown},
		{"malformed number", equals("count", "2"), Row{Fields: fields("count", json.Number(""))}, Unknown},
		{"numeric string", equals("count", "2"), Row{Fields: fields("count", "2")}, Unknown},
		{"integers beyond float64 precision", equals("count", "9007199254740993"), Row{Fields: fields("count", json.Number("9007199254740993"))}, True},
		{"neighbors beyond float64 precision", equals("count", "9007199254740993"), Row{Fields: fields("count", json.Number("9007199254740992"))}, False},
		{"absent integer default", equals("count", "0"), Row{}, True},
		{"status in set", catalog.Guards["is_active"], Row{Status: "doing"}, True},
		{"status outside set", catalog.Guards["is_active"], Row{Status: "done"}, False},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := catalog.EvalPredicate("task", c.p, c.row)
			if err != nil || got != c.want {
				t.Fatalf("EvalPredicate = %s, %v; want %s", got, err, c.want)
			}
		})
	}
}

func TestEvalPredicateTruthTables(t *testing.T) {
	catalog := compileOK(t, []byte(taskDocument))
	row := Row{Status: "todo", Fields: fields("title", "x")}
	T, F, U := present("title"), present("origin"), equals("flag", "true")
	cases := []struct {
		name string
		p    Predicate
		want Truth
	}{
		{"T", T, True}, {"F", F, False}, {"U", U, Unknown},
		{"all_of(T,T)", allOf(T, T), True},
		{"all_of(T,F)", allOf(T, F), False},
		{"all_of(T,U)", allOf(T, U), Unknown},
		{"all_of(F,U)", allOf(F, U), False},
		{"all_of(U,U)", allOf(U, U), Unknown},
		{"any_of(F,F)", anyOf(F, F), False},
		{"any_of(F,T)", anyOf(F, T), True},
		{"any_of(F,U)", anyOf(F, U), Unknown},
		{"any_of(T,U)", anyOf(T, U), True},
		{"any_of(U,U)", anyOf(U, U), Unknown},
		{"not(T)", not(T), False},
		{"not(F)", not(F), True},
		{"not(U)", not(U), Unknown},
		{"not(all_of(T,U))", not(allOf(T, U)), Unknown},
		{"not(any_of(F,F))", not(anyOf(F, F)), True},
		{"all_of(not(F),any_of(U,T))", allOf(not(F), anyOf(U, T)), True},
	}
	for _, c := range cases {
		got, err := catalog.EvalPredicate("task", c.p, row)
		if err != nil || got != c.want {
			t.Errorf("%s = %s, %v; want %s", c.name, got, err, c.want)
		}
	}
	if Truth(0) != Unknown || True.String() != "true" || False.String() != "false" || Unknown.String() != "unknown" {
		t.Error("Truth zero value or names changed")
	}
}

// A stored value outside the field's typed domain is Unknown, so negation
// cannot turn invalid data into a pass, while valid values still decide.
func TestEvalPredicateNegatesOnlyTypedValues(t *testing.T) {
	catalog := compileOK(t, []byte(taskDocument))
	notZero, notFlag := not(equals("count", "0")), not(equals("flag", "true"))
	cases := []struct {
		name string
		p    Predicate
		row  Row
		want Truth
	}{
		{"float64 zero", notZero, Row{Fields: fields("count", float64(0))}, Unknown},
		{"string zero", notZero, Row{Fields: fields("count", "0")}, Unknown},
		{"null", notZero, Row{Fields: fields("count", nil)}, Unknown},
		{"empty number", notZero, Row{Fields: fields("count", json.Number(""))}, Unknown},
		{"string flag", notFlag, Row{Fields: fields("flag", "true")}, Unknown},
		{"null flag", notFlag, Row{Fields: fields("flag", nil)}, Unknown},
		{"zero", notZero, Row{Fields: fields("count", json.Number("0"))}, False},
		{"one", notZero, Row{Fields: fields("count", json.Number("1"))}, True},
		{"absent compares the default", notZero, Row{}, False},
		{"false flag", notFlag, Row{Fields: fields("flag", false)}, True},
	}
	for _, c := range cases {
		if got, err := catalog.EvalPredicate("task", c.p, c.row); err != nil || got != c.want {
			t.Errorf("%s: EvalPredicate = %s, %v; want %s", c.name, got, err, c.want)
		}
	}
}

// A predicate that is not linked to the evaluated type is an error, never a
// truth value that could admit or refuse an action.
func TestEvalPredicateRefusesUnlinkedPredicates(t *testing.T) {
	catalog := compileOK(t, []byte(taskDocument))
	deep := present("title")
	for range MaxPredicateDepth {
		deep = not(deep)
	}
	cases := map[string]struct {
		typeKey string
		p       Predicate
	}{
		"unknown type":             {"issue", present("title")},
		"undeclared field":         {"task", present("nope")},
		"core path":                {"task", Predicate{Op: OpFieldPresent, Path: "status"}},
		"operand of another type":  {"task", equals("flag", `"yes"`)},
		"missing operand":          {"task", Predicate{Op: OpFieldEquals, Path: "fields.flag"}},
		"unresolved state set":     {"task", Predicate{Op: OpStatusIn, Set: "active"}},
		"undeclared state set":     {"task", Predicate{Op: OpStatusIn, Set: "closed", Statuses: []string{"done"}}},
		"state set of other names": {"task", Predicate{Op: OpStatusIn, Set: "active", Statuses: []string{"done"}}},
		"repeated status":          {"task", Predicate{Op: OpStatusIn, Set: "active", Statuses: []string{"todo", "todo"}}},
		"unsupported op":           {"task", Predicate{Op: "field_in", Path: "fields.flag"}},
		"empty all_of":             {"task", allOf()},
		"not without an argument":  {"task", Predicate{Op: OpNot}},
		"depth beyond the budget":  {"task", deep},
	}
	for name, c := range cases {
		if got, err := catalog.EvalPredicate(c.typeKey, c.p, Row{Status: "todo", Fields: fields("title", "x")}); err == nil || got != Unknown {
			t.Errorf("%s: EvalPredicate = %s, %v; want an error", name, got, err)
		}
	}
}
