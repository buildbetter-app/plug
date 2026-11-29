package scopemigration

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash"
	"io"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/nativeprojection"
)

var slugPattern = regexp.MustCompile("^[a-z0-9]([a-z0-9-]{0,62}[a-z0-9])?$")

func named(value string) bool {
	return value != "" && strings.TrimSpace(value) == value && utf8.ValidString(value) && !strings.ContainsFunc(value, unicode.IsControl)
}

func validDigest(value string) bool {
	raw, err := hex.DecodeString(value)
	return err == nil && len(raw) == sha256.Size && hex.EncodeToString(raw) == value
}

func bytesHash(raw []byte) string {
	digest := sha256.Sum256(raw)
	return hex.EncodeToString(digest[:])
}

// Each independently encoded record ends in LF. JSON escapes embedded LFs.
// Streaming bounds transient memory to one record when scanning history.
func hashRecord(h hash.Hash, value any) error { return json.NewEncoder(h).Encode(value) }

func valueHash(value any) (string, error) {
	raw, err := json.Marshal(value)
	if err != nil {
		return "", err
	}
	return bytesHash(raw), nil
}

func object(raw []byte) (map[string]json.RawMessage, error) {
	if !utf8.Valid(raw) || !json.Valid(raw) {
		return nil, fmt.Errorf("invalid UTF-8 JSON body")
	}
	fields := map[string]json.RawMessage{}
	err := model.VisitJSONObject(raw, func(key string, value []byte) error {
		if _, duplicate := fields[key]; duplicate {
			return fmt.Errorf("duplicate member %q", key)
		}
		fields[key] = value
		return nil
	})
	return fields, err
}

func textField(fields map[string]json.RawMessage, key string) (string, error) {
	raw, ok := fields[key]
	if !ok {
		return "", nil
	}
	if len(raw) == 0 || raw[0] != '"' {
		return "", fmt.Errorf("expected string %s", key)
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return "", err
	}
	return s, nil
}

type legacy struct {
	ref          NodeRef
	name, slug   string
	body, fields map[string]json.RawMessage
}

func readLegacy(id string, raw []byte) (legacy, error) {
	var row legacy
	body, err := object(raw)
	if err != nil {
		return row, err
	}
	key, err := textField(body, "id")
	if err != nil || key != id || !named(key) {
		return row, fmt.Errorf("stored record %q has mismatched identity", id)
	}
	typ, err := textField(body, "type")
	if err != nil || !named(typ) {
		return row, fmt.Errorf("missing type for %q", id)
	}
	name, err := textField(body, "project")
	if err != nil || (name != "" && !named(name)) {
		return row, fmt.Errorf("invalid legacy project for %q", id)
	}
	fields, err := object(body["fields"])
	if err != nil {
		return row, fmt.Errorf("%q fields: %w", id, err)
	}
	var slug string
	if raw := body["slug"]; raw != nil && !bytes.Equal(raw, []byte("null")) {
		slug, err = textField(body, "slug")
		if err != nil || !slugPattern.MatchString(slug) {
			return row, fmt.Errorf("invalid stored slug for %q", id)
		}
	}
	return legacy{NodeRef{typ, id}, name, slug, body, fields}, nil
}

// absorbFieldMirror consumes a legacy envelope member only when the target
// type declares its corresponding field. Preserve field presence, including
// an explicit empty value. An empty legacy projection can also disappear on a
// type without the field; an authored field remains subject to normal validation.
func (row legacy) absorbFieldMirror(key string, declared bool, decode func(json.RawMessage) (json.RawMessage, bool, error)) error {
	for name := range row.body {
		if name != key && strings.EqualFold(name, key) {
			return fmt.Errorf("ambiguous legacy envelope member %q on %q", name, row.ref.ID)
		}
	}
	mirror, ok := row.body[key]
	if !ok {
		return nil
	}
	value, empty, err := decode(mirror)
	if err != nil {
		return fmt.Errorf("legacy %s on %q: %w", key, row.ref.ID, err)
	}
	if field, exists := row.fields[key]; exists {
		actual, _, err := decode(field)
		if err != nil || !bytes.Equal(actual, value) {
			return fmt.Errorf("legacy %s disagrees with fields.%s on %q", key, key, row.ref.ID)
		}
	}
	if declared {
		row.fields[key] = value
	}
	if !declared && !empty {
		return fmt.Errorf("legacy %s on %q requires a declared target field", key, row.ref.ID)
	}
	delete(row.body, key)
	return nil
}

// The pre-cutover labels projection is a sorted set of exact strings. Its
// nullable slice represented no members; the typed field uses an empty array.
func legacyLabelSet(raw json.RawMessage) (json.RawMessage, bool, error) {
	if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return json.RawMessage("[]"), true, nil
	}
	var decoded any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		return nil, false, err
	}
	labels, ok := nativeprojection.ExactLabelSet(decoded)
	if !ok {
		return nil, false, fmt.Errorf("invalid label set")
	}
	canonical, err := json.Marshal(labels)
	return canonical, len(labels) == 0, err
}

func (row legacy) migrateCore(revision uint64, at time.Time) error {
	// Only the current record is re-encoded. Retained versions remain exact bytes.
	for _, pair := range [][2]string{{"name", "title"}, {"status", "status"}} {
		core, alias := pair[0], pair[1]
		value, err := textField(row.body, core)
		if err != nil {
			return err
		}
		for _, member := range []struct {
			fields map[string]json.RawMessage
			key    string
		}{{row.fields, alias}, {row.body, alias}} {
			if member.key == core && member.fields[core] == nil {
				continue
			}
			v, err := textField(member.fields, member.key)
			if err != nil {
				return err
			}
			if v != "" && value != "" && v != value {
				return fmt.Errorf("conflicting %s on %q", core, row.ref.ID)
			}
			if v != "" {
				value = v
			}
		}
		if strings.TrimSpace(value) == "" {
			return fmt.Errorf("missing %s on %q", core, row.ref.ID)
		}
		delete(row.fields, alias)
		delete(row.body, alias)
		row.body[core], _ = json.Marshal(value)
	}
	delete(row.body, "project")
	row.body["revision"], _ = json.Marshal(revision)
	row.body["updatedAt"], _ = json.Marshal(at)
	return nil
}

func strict(raw []byte, out any) error {
	if _, err := object(raw); err != nil {
		return err
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	d.UseNumber()
	if err := d.Decode(out); err != nil {
		return err
	}
	if d.Decode(new(any)) != io.EOF {
		return fmt.Errorf("trailing JSON")
	}
	return nil
}
