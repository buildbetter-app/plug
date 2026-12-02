package edition2

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strconv"
	"unicode/utf8"
)

// Ordinary field write refusal codes of ValidateCreate and ValidateUpdate.
const (
	FieldUnknownType     = "unknown_type"
	FieldUnknown         = "unknown_field"
	FieldInvalidValue    = "invalid_field_value"
	FieldMissingRequired = "missing_required_field"
	FieldCreateOnly      = "create_only_field"
	FieldProtected       = "protected_field"
)

// FieldError is a typed refusal of an ordinary field write. Field names the
// offending field key; it is empty only for FieldUnknownType.
type FieldError struct {
	Code    string `json:"code"`
	Field   string `json:"field,omitempty"`
	Message string `json:"message"`
}

func (e *FieldError) Error() string {
	if e.Field == "" {
		return e.Code + ": " + e.Message
	}
	return e.Code + " (" + e.Field + "): " + e.Message
}

func fieldError(code, field, format string, args ...any) *FieldError {
	return &FieldError{Code: code, Field: field, Message: fmt.Sprintf(format, args...)}
}

// ValidateCreate checks the fields an ordinary create supplies for a new row
// of typeKey and returns a new map holding them plus the typed default of
// every absent defaulted field. It refuses, in this order: an undeclared
// field (unknown_field), any supplied protected field (protected_field), a
// value that is not valid for its field's type (invalid_field_value) and a
// required field still absent after defaults (missing_required_field).
// Authority refusals precede value checks, as in ValidateUpdate. Each check
// visits fields in sorted key order. Create-only fields may be supplied. The
// function is pure: it neither reads storage nor retains its arguments.
func (c *Catalog) ValidateCreate(typeKey string, fields map[string]any) (map[string]any, error) {
	t, ok := c.Type(typeKey)
	if !ok {
		return nil, fieldError(FieldUnknownType, "", "type %q is not declared by the catalog", typeKey)
	}
	keys := slices.Sorted(maps.Keys(fields))
	if err := undeclaredField(t, keys); err != nil {
		return nil, err
	}
	for _, key := range keys {
		if t.Fields[key].Write == WriteProtected {
			return nil, fieldError(FieldProtected, key, "field %q of type %q is protected; an ordinary create cannot write it", key, t.Key)
		}
	}
	if err := invalidValue(t, fields, keys); err != nil {
		return nil, err
	}
	out := maps.Clone(fields)
	if out == nil {
		out = map[string]any{}
	}
	for _, key := range slices.Sorted(maps.Keys(t.Fields)) {
		field := t.Fields[key]
		if _, present := out[key]; present {
			continue
		}
		if field.Default != nil {
			value := decodeRaw(field.Default)
			if _, ok := fieldScalar(field, value); !ok {
				return nil, fmt.Errorf("edition2: default of field %q of type %q is invalid", key, t.Key)
			}
			out[key] = value
			continue
		}
		if field.Required {
			return nil, fieldError(FieldMissingRequired, key, "required field %q of type %q is absent and has no default", key, t.Key)
		}
	}
	return out, nil
}

// ValidateUpdate checks an ordinary update of a row of typeKey from the
// stored field map before to the proposed map after. It refuses, in this
// order: an undeclared field in after (unknown_field); a create-only field
// that after adds, removes or changes (create_only_field); a protected field
// that after adds, removes or changes (protected_field); a value in after
// that is not valid for its field's type (invalid_field_value); and the
// removal of a required field (missing_required_field), including one with a
// typed default: ValidateCreate always stores required fields, and an update
// must not leave a row that field_present would see differently. A required
// field already absent from before is not a removal. Values compare by typed
// equality, so json.Number("1") and json.Number("1.0") are the same integer.
// The function is pure.
func (c *Catalog) ValidateUpdate(typeKey string, before, after map[string]any) error {
	t, ok := c.Type(typeKey)
	if !ok {
		return fieldError(FieldUnknownType, "", "type %q is not declared by the catalog", typeKey)
	}
	keys := slices.Sorted(maps.Keys(after))
	if err := undeclaredField(t, keys); err != nil {
		return err
	}
	declared := slices.Sorted(maps.Keys(t.Fields))
	for _, class := range []struct {
		write WriteClass
		code  string
	}{{WriteCreateOnly, FieldCreateOnly}, {WriteProtected, FieldProtected}} {
		for _, key := range declared {
			if field := t.Fields[key]; field.Write == class.write && changed(field, before, after, key) {
				return fieldError(class.code, key, "field %q of type %q is %s; an ordinary update cannot add, remove or change it", key, t.Key, class.write)
			}
		}
	}
	if err := invalidValue(t, after, keys); err != nil {
		return err
	}
	for _, key := range declared {
		field := t.Fields[key]
		_, had := before[key]
		_, has := after[key]
		if field.Required && had && !has {
			return fieldError(FieldMissingRequired, key, "required field %q of type %q cannot be removed", key, t.Key)
		}
	}
	return nil
}

func undeclaredField(t Type, keys []string) error {
	for _, key := range keys {
		if _, ok := t.Fields[key]; !ok {
			return fieldError(FieldUnknown, key, "field %q is not declared by type %q", key, t.Key)
		}
	}
	return nil
}

func invalidValue(t Type, values map[string]any, keys []string) error {
	for _, key := range keys {
		field := t.Fields[key]
		if _, ok := fieldScalar(field, values[key]); !ok {
			if field.Kind == KindEnum {
				return fieldError(FieldInvalidValue, key, "value of field %q of type %q is not one of the enum values %q", key, t.Key, field.Values)
			}
			return fieldError(FieldInvalidValue, key, "value of field %q of type %q is not a valid %s", key, t.Key, field.Kind)
		}
	}
	return nil
}

// changed reports whether after adds, removes or alters key relative to
// before. Valid values compare by typed equality, others structurally.
func changed(field Field, before, after map[string]any, key string) bool {
	old, had := before[key]
	value, has := after[key]
	if had != has {
		return true
	}
	if !had {
		return false
	}
	x, validOld := fieldScalar(field, old)
	y, validNew := fieldScalar(field, value)
	if validOld && validNew {
		return x != y
	}
	return validOld != validNew || !reflect.DeepEqual(old, value)
}

// fieldScalar converts a runtime value to the canonical scalar of a field's
// kind; ok is false when the value is not valid for the field. V1 fields are
// not nullable, so nil is never valid. Integers accept json.Number and Go
// integer types and compare as mathematical integers; floating-point values
// are refused because they cannot carry an exact JSON number.
func fieldScalar(field Field, value any) (scalar, bool) {
	switch field.Kind {
	case KindBoolean:
		b, ok := value.(bool)
		return scalar{kind: jsonBool, boolean: b}, ok
	case KindString, KindEnum:
		s, ok := value.(string)
		if !ok || !utf8.ValidString(s) || field.Kind == KindEnum && !contains(field.Values, s) {
			return scalar{}, false
		}
		return scalar{kind: jsonString, text: s}, true
	case KindInteger:
		var text string
		if number, ok := value.(json.Number); ok {
			text = string(number)
		} else {
			switch v := reflect.ValueOf(value); v.Kind() {
			case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
				text = strconv.FormatInt(v.Int(), 10)
			case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
				text = strconv.FormatUint(v.Uint(), 10)
			}
		}
		canonical, ok := canonicalInteger(text)
		return scalar{kind: jsonNumber, text: canonical}, ok
	}
	return scalar{}, false
}

// invalidRaw marks canonical JSON that failed to decode.
type invalidRaw struct{}

// decodeRaw decodes one canonical JSON operand or default with json.Number
// numbers. Malformed input yields a value no field admits.
func decodeRaw(raw json.RawMessage) any {
	if !json.Valid(raw) {
		return invalidRaw{}
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		return invalidRaw{}
	}
	return value
}
