package edition2

import (
	"encoding/json"
	"errors"
	"reflect"
	"testing"
)

func fieldErrorOf(t *testing.T, err error) *FieldError {
	t.Helper()
	var refusal *FieldError
	if !errors.As(err, &refusal) {
		t.Fatalf("error %v (%T) is not a *FieldError", err, err)
	}
	return refusal
}

func TestValidateCreateAppliesTypedDefaults(t *testing.T) {
	catalog := compileOK(t, []byte(taskDocument))
	input := fields("title", "x", "origin", "import", "batch", json.Number("7"))
	got, err := catalog.ValidateCreate("task", input)
	if err != nil {
		t.Fatal(err)
	}
	want := fields("title", "x", "origin", "import", "batch", json.Number("7"), "level", "low", "count", json.Number("0"))
	if !reflect.DeepEqual(got, want) {
		t.Errorf("ValidateCreate = %#v, want %#v", got, want)
	}
	if len(input) != 3 {
		t.Errorf("ValidateCreate modified its input: %#v", input)
	}
	got["title"] = "changed"
	if input["title"] != "x" {
		t.Error("ValidateCreate returned its input map")
	}

	v1, err := V1ExtensionCatalog()
	if err != nil {
		t.Fatal(err)
	}
	if got, err := v1.ValidateCreate(V1ReleaseType, fields(V1WorkloadField, "sha256:aa")); err != nil || !reflect.DeepEqual(got, fields(V1WorkloadField, "sha256:aa")) {
		t.Errorf("release create = %#v, %v", got, err)
	}
	if got, err := v1.ValidateCreate(V1ReviewType, nil); err != nil || got == nil || len(got) != 0 {
		t.Errorf("generated gate create = %#v, %v", got, err)
	}
	for _, value := range []any{json.Number("2.0"), json.Number("20e-1"), 3, uint8(3), json.Number("-12")} {
		if _, err := catalog.ValidateCreate("task", fields("title", "x", "count", value)); err != nil {
			t.Errorf("integer %#v refused: %v", value, err)
		}
	}
}

func TestValidateCreateRefusals(t *testing.T) {
	catalog := compileOK(t, []byte(taskDocument))
	v1, err := V1ExtensionCatalog()
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name    string
		catalog *Catalog
		typeKey string
		fields  map[string]any
		code    string
		field   string
	}{
		{"unknown type", catalog, "issue", fields("title", "x"), FieldUnknownType, ""},
		{"unknown field", catalog, "task", fields("title", "x", "bogus", 1), FieldUnknown, "bogus"},
		{"protected field", catalog, "task", fields("title", "x", "seal", "s"), FieldProtected, "seal"},
		{"string of another type", catalog, "task", fields("title", 5), FieldInvalidValue, "title"},
		{"enum value outside the values", catalog, "task", fields("title", "x", "level", "mid"), FieldInvalidValue, "level"},
		{"fractional integer", catalog, "task", fields("title", "x", "count", json.Number("1.5")), FieldInvalidValue, "count"},
		{"float integer", catalog, "task", fields("title", "x", "count", 3.0), FieldInvalidValue, "count"},
		{"malformed number", catalog, "task", fields("title", "x", "count", json.Number(" 3")), FieldInvalidValue, "count"},
		{"boolean of another type", catalog, "task", fields("title", "x", "flag", "true"), FieldInvalidValue, "flag"},
		{"explicit null", catalog, "task", fields("title", nil), FieldInvalidValue, "title"},
		{"missing required field", catalog, "task", fields("flag", true), FieldMissingRequired, "title"},
		{"missing workload field", v1, V1ReleaseType, nil, FieldMissingRequired, V1WorkloadField},
		{"unknown field precedes protected", catalog, "task", fields("bogus", 1, "seal", "s", "title", 5), FieldUnknown, "bogus"},
		{"protected precedes invalid", catalog, "task", fields("seal", "s", "title", 5), FieldProtected, "seal"},
		{"invalid precedes missing", catalog, "task", fields("level", "mid"), FieldInvalidValue, "level"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := c.catalog.ValidateCreate(c.typeKey, c.fields)
			refusal := fieldErrorOf(t, err)
			if refusal.Code != c.code || refusal.Field != c.field || refusal.Message == "" || got != nil {
				t.Fatalf("refusal = %+v (result %v), want %s on %q", refusal, got, c.code, c.field)
			}
		})
	}
}

func TestValidateUpdate(t *testing.T) {
	catalog := compileOK(t, []byte(taskDocument))
	before := fields("title", "x", "level", "high", "count", json.Number("3"), "origin", "import", "batch", json.Number("1"), "seal", "s")
	// with copies before and applies key/value edits; a removed sentinel
	// deletes the key.
	type removed struct{}
	with := func(edits ...any) map[string]any {
		out := map[string]any{}
		for key, value := range before {
			out[key] = value
		}
		for i := 0; i < len(edits); i += 2 {
			if _, ok := edits[i+1].(removed); ok {
				delete(out, edits[i].(string))
				continue
			}
			out[edits[i].(string)] = edits[i+1]
		}
		return out
	}
	admitted := map[string]map[string]any{
		"unchanged":                          with(),
		"ordinary change":                    with("title", "y", "flag", true, "count", 4),
		"create-only integer respelled":      with("batch", json.Number("1.0")),
		"create-only integer as Go integer":  with("batch", 1),
		"optional ordinary field removed":    with("count", removed{}),
		"protected field rewritten verbatim": with("seal", "s"),
	}
	for name, after := range admitted {
		if err := catalog.ValidateUpdate("task", before, after); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A required field already absent from the stored row is not removed.
	if err := catalog.ValidateUpdate("task", fields("title", "x"), fields("title", "y")); err != nil {
		t.Errorf("required field absent before and after: %v", err)
	}
	cases := []struct {
		name   string
		before map[string]any
		after  map[string]any
		code   string
		field  string
	}{
		{"unknown type", before, before, FieldUnknownType, ""},
		{"unknown field", before, with("bogus", 1), FieldUnknown, "bogus"},
		{"create-only field changed", before, with("origin", "other"), FieldCreateOnly, "origin"},
		{"create-only field removed", before, with("origin", removed{}), FieldCreateOnly, "origin"},
		{"create-only field added", fields("title", "x"), fields("title", "x", "batch", json.Number("2")), FieldCreateOnly, "batch"},
		{"create-only integer changed", before, with("batch", json.Number("2")), FieldCreateOnly, "batch"},
		{"protected field changed", before, with("seal", "t"), FieldProtected, "seal"},
		{"protected field removed", before, with("seal", removed{}), FieldProtected, "seal"},
		{"protected field added", fields("title", "x"), fields("title", "x", "seal", "s"), FieldProtected, "seal"},
		{"invalid value", before, with("count", json.Number("1.5")), FieldInvalidValue, "count"},
		{"explicit null", before, with("title", nil), FieldInvalidValue, "title"},
		{"required field removed", before, with("title", removed{}), FieldMissingRequired, "title"},
		{"defaulted required field removed", before, with("level", removed{}), FieldMissingRequired, "level"},
		{"unknown field precedes create-only", before, with("bogus", 1, "origin", "other"), FieldUnknown, "bogus"},
		{"create-only precedes protected", before, with("origin", "other", "seal", "t"), FieldCreateOnly, "origin"},
		{"protected precedes invalid", before, with("seal", "t", "count", "many"), FieldProtected, "seal"},
		{"invalid precedes removal", before, with("count", "many", "title", removed{}), FieldInvalidValue, "count"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			typeKey := "task"
			if c.code == FieldUnknownType {
				typeKey = "issue"
			}
			refusal := fieldErrorOf(t, catalog.ValidateUpdate(typeKey, c.before, c.after))
			if refusal.Code != c.code || refusal.Field != c.field || refusal.Message == "" {
				t.Fatalf("refusal = %+v, want %s on %q", refusal, c.code, c.field)
			}
		})
	}
	if got := (&FieldError{Code: FieldProtected, Field: "seal", Message: "m"}).Error(); got != "protected_field (seal): m" {
		t.Errorf("Error() = %q", got)
	}
}
