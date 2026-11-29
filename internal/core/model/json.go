package model

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"reflect"
	"strings"
	"unicode/utf8"
)

// decodeStrict is the one JSON boundary used by every custom wire codec in
// this sketch. OpenRPC closes these objects, so ordinary json.Unmarshal is not
// sufficient: it silently drops unknown members and accepts a missing object
// as its zero value. The required list is checked separately because Go's
// zero-value fields cannot distinguish an omitted member from an explicit
// zero. Nested values invoke their own strict codecs through json.Decoder.
func decodeStrict(data []byte, dst any, required ...string) error {
	var fields map[string]json.RawMessage
	if err := decodeJSON(data, &fields); err != nil {
		return err
	}
	if fields == nil {
		return fmt.Errorf("expected JSON object")
	}
	for _, name := range required {
		if _, ok := fields[name]; !ok {
			return fmt.Errorf("missing required JSON member %q", name)
		}
	}
	if err := checkWireFields(fields, reflect.TypeOf(dst).Elem()); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	dec.UseNumber()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return fmt.Errorf("trailing JSON value")
		}
		return err
	}
	return nil
}

// encoding/json matches field names without regard to case and treats null
// as a no-op for scalar fields. Neither behavior matches JSON Schema. Check
// the exact member names and typed collection elements before decoding. Fields
// tagged nullable preserve explicit nulls (sponsor and legacy history slices);
// RawMessage and any deliberately retain arbitrary JSON.
func checkWireFields(fields map[string]json.RawMessage, typ reflect.Type) error {
	allowed := map[string]reflect.StructField{}
	var collect func(reflect.Type)
	collect = func(t reflect.Type) {
		for i := 0; i < t.NumField(); i++ {
			field := t.Field(i)
			if field.Anonymous {
				collect(field.Type)
				continue
			}
			name := strings.Split(field.Tag.Get("json"), ",")[0]
			if name != "-" && name != "" {
				allowed[name] = field
			}
		}
	}
	collect(typ)
	for name, raw := range fields {
		field, ok := allowed[name]
		if !ok {
			return fmt.Errorf("unknown JSON member %q", name)
		}
		if err := checkWireValue(raw, field.Type, field.Tag.Get("wire") == "nullable"); err != nil {
			return fmt.Errorf("JSON member %q: %w", name, err)
		}
	}
	return nil
}

func checkWireValue(raw json.RawMessage, typ reflect.Type, nullable bool) error {
	if typ == reflect.TypeFor[json.RawMessage]() || typ.Kind() == reflect.Interface {
		return nil
	}
	if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		if nullable {
			return nil
		}
		return fmt.Errorf("null is not allowed")
	}
	if typ.Kind() == reflect.Pointer {
		return checkWireValue(raw, typ.Elem(), false)
	}
	if reflect.PointerTo(typ).Implements(reflect.TypeFor[json.Unmarshaler]()) {
		// The nested custom codec checks its own tagged schema.
		return nil
	}
	switch typ.Kind() {
	case reflect.Slice:
		var values []json.RawMessage
		if err := decodeJSON(raw, &values); err != nil {
			return err
		}
		for _, value := range values {
			if err := checkWireValue(value, typ.Elem(), false); err != nil {
				return err
			}
		}
	case reflect.Map:
		var values map[string]json.RawMessage
		if err := decodeJSON(raw, &values); err != nil {
			return err
		}
		for _, value := range values {
			if err := checkWireValue(value, typ.Elem(), false); err != nil {
				return err
			}
		}
	case reflect.Struct:
		var fields map[string]json.RawMessage
		if err := decodeJSON(raw, &fields); err != nil {
			return err
		}
		return checkWireFields(fields, typ)
	}
	return nil
}

func decodeJSON(data []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return fmt.Errorf("trailing JSON value")
		}
		return err
	}
	return nil
}

// VisitJSONObject visits the immediate members of a syntactically validated
// JSON object in wire order, including repeated names. Values borrow the input
// buffer. The caller's normal JSON decoder still validates nested value syntax.
func VisitJSONObject(raw []byte, visit func(name string, value []byte) error) error {
	const space = " \t\n\r"
	raw = bytes.Trim(raw, space)
	if len(raw) < 2 || raw[0] != '{' || raw[len(raw)-1] != '}' {
		return fmt.Errorf("expected JSON object")
	}
	raw = bytes.Trim(raw[1:len(raw)-1], space)
	for len(raw) != 0 {
		if raw[0] != '"' {
			return fmt.Errorf("expected JSON member name")
		}
		end := quotedJSONEnd(raw)
		if end < 0 {
			return fmt.Errorf("unterminated JSON member name")
		}
		key := raw[1 : end-1]
		var name string
		if bytes.IndexByte(key, '\\') < 0 && utf8.Valid(key) {
			name = string(key)
		} else if err := json.Unmarshal(raw[:end], &name); err != nil {
			return err
		}
		raw = bytes.TrimLeft(raw[end:], space)
		if len(raw) == 0 || raw[0] != ':' {
			return fmt.Errorf("missing JSON member value")
		}
		raw = bytes.TrimLeft(raw[1:], space)
		i, depth := 0, 0
		for i < len(raw) {
			switch raw[i] {
			case '"':
				n := quotedJSONEnd(raw[i:])
				if n < 0 {
					return fmt.Errorf("unterminated JSON string")
				}
				i += n
				continue
			case '{', '[':
				depth++
			case '}', ']':
				depth--
				if depth < 0 {
					return fmt.Errorf("unexpected JSON closing delimiter")
				}
			}
			if raw[i] == ',' && depth == 0 {
				break
			}
			i++
		}
		value := bytes.TrimRight(raw[:i], space)
		if len(value) == 0 || depth != 0 {
			return fmt.Errorf("incomplete JSON member value")
		}
		if err := visit(name, value); err != nil {
			return err
		}
		if i == len(raw) {
			break
		}
		raw = bytes.TrimLeft(raw[i+1:], space)
		if len(raw) == 0 {
			return fmt.Errorf("trailing JSON member separator")
		}
	}
	return nil
}

// Find the closing quote without walking long ordinary strings byte by byte.
func quotedJSONEnd(raw []byte) int {
	for start := 1; start < len(raw); {
		n := bytes.IndexByte(raw[start:], '"')
		if n < 0 {
			break
		}
		quote := start + n
		j := quote
		for j > 0 && raw[j-1] == '\\' {
			j--
		}
		if (quote-j)%2 == 0 {
			return quote + 1
		}
		start = quote + 1
	}
	return -1
}
