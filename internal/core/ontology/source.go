package ontology

import (
	"bytes"
	"encoding/json"
	"fmt"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"io"
)

// Source is the internal body of one protected ontology record. It is
// deliberately composed of the existing pure ontology types; it is not a
// plugin or transport resource schema. The digest is always computed from the
// decoded documents and is never accepted from the stored body.
type Source struct {
	CoverageRevision  *model.Revision     `json:"coverageRevision,omitempty"`
	Base              Document            `json:"base"`
	Overlays          map[string]Document `json:"overlays,omitempty"`
	Plugins           PluginCatalog       `json:"plugins,omitempty"`
	MigrationRevision *model.Revision     `json:"migrationRevision,omitempty"`
}

// Compile binds the protected source's migration boundary to runtime field
// interpretation. The snapshot digest still identifies its authored definitions.
func (s Source) Compile(sourceRevision model.Revision) (Snapshot, []Problem) {
	snapshot, problems := Compile(s.Base, s.Overlays, s.Plugins)
	if len(problems) != 0 {
		return snapshot, problems
	}
	snapshot, problems = snapshot.AtSourceRevision(sourceRevision, s.MigrationRevision)
	if len(problems) == 0 && s.CoverageRevision != nil {
		return Snapshot{}, []Problem{{Code: model.CodeUnsupported, Path: "coverageRevision", Message: "durable ontology coverage is unavailable"}}
	}
	return snapshot, problems
}

// DecodeSource accepts either the internal {base, overlays, plugins}
// envelope or a plain Document for the base-only case. Both forms
// use the pure decoder; unknown members, duplicate JSON keys and arbitrary
// digest/project assertions are refused. Callers must separately validate the
// protected source record and compile the decoded documents before use.
func DecodeSource(raw []byte) (Source, error) {
	value, err := uniqueJSON(raw)
	if err != nil {
		return Source{}, err
	}
	object, ok := value.(map[string]any)
	if !ok {
		return Source{}, fmt.Errorf("source must be a JSON object")
	}
	if _, hasBase := object["base"]; !hasBase {
		data, err := json.Marshal(object)
		if err != nil {
			return Source{}, err
		}
		base, err := Decode(data)
		if err != nil {
			return Source{}, err
		}
		return Source{Base: base}, nil
	}
	for key := range object {
		if key != "base" && key != "overlays" && key != "plugins" && key != "migrationRevision" && key != "coverageRevision" {
			return Source{}, fmt.Errorf("unknown source member %q", key)
		}
	}
	baseValue, ok := object["base"].(map[string]any)
	if !ok {
		return Source{}, fmt.Errorf("base must be an ontology document")
	}
	baseData, err := json.Marshal(baseValue)
	if err != nil {
		return Source{}, err
	}
	base, err := Decode(baseData)
	if err != nil {
		return Source{}, err
	}
	source := Source{Base: base}
	for _, name := range []string{"migrationRevision", "coverageRevision"} {
		value, present := object[name]
		if !present {
			continue
		}
		var revision model.Revision
		raw, err := json.Marshal(value)
		if err != nil {
			return Source{}, err
		}
		if err := json.Unmarshal(raw, &revision); err != nil || revision.IsZero() {
			return Source{}, fmt.Errorf("%s must be a positive integer", name)
		}
		if name == "migrationRevision" {
			source.MigrationRevision = &revision
		} else {
			source.CoverageRevision = &revision
		}
	}
	if overlaysValue, present := object["overlays"]; present {
		overlays, ok := overlaysValue.(map[string]any)
		if !ok {
			return Source{}, fmt.Errorf("overlays must be an object")
		}
		source.Overlays = map[string]Document{}
		for project, value := range overlays {
			document, ok := value.(map[string]any)
			if !ok || project == "" {
				return Source{}, fmt.Errorf("overlay %q must be a nonempty project ontology document", project)
			}
			data, err := json.Marshal(document)
			if err != nil {
				return Source{}, err
			}
			decoded, err := Decode(data)
			if err != nil {
				return Source{}, fmt.Errorf("overlay %q: %w", project, err)
			}
			source.Overlays[project] = decoded
		}
	}
	if pluginsValue, present := object["plugins"]; present {
		plugins, ok := pluginsValue.(map[string]any)
		if !ok {
			return Source{}, fmt.Errorf("plugins must be an object")
		}
		source.Plugins = PluginCatalog{}
		for name, value := range plugins {
			available, ok := value.(bool)
			if !ok || name == "" {
				return Source{}, fmt.Errorf("plugin catalog entry %q must be a boolean", name)
			}
			source.Plugins[name] = available
		}
	}
	return source, nil
}

func uniqueJSON(raw []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	value, err := uniqueJSONValue(dec)
	if err != nil {
		return nil, err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return nil, fmt.Errorf("source has trailing JSON")
		}
		return nil, err
	}
	return value, nil
}

func uniqueJSONValue(dec *json.Decoder) (any, error) {
	token, err := dec.Token()
	if err != nil {
		return nil, err
	}
	switch token {
	case json.Delim('{'):
		object := map[string]any{}
		for dec.More() {
			member, err := dec.Token()
			if err != nil {
				return nil, err
			}
			key, ok := member.(string)
			if !ok {
				return nil, fmt.Errorf("source object key is not a string")
			}
			if _, exists := object[key]; exists {
				return nil, fmt.Errorf("duplicate source member %q", key)
			}
			value, err := uniqueJSONValue(dec)
			if err != nil {
				return nil, err
			}
			object[key] = value
		}
		if _, err := dec.Token(); err != nil {
			return nil, err
		}
		return object, nil
	case json.Delim('['):
		values := []any{}
		for dec.More() {
			value, err := uniqueJSONValue(dec)
			if err != nil {
				return nil, err
			}
			values = append(values, value)
		}
		if _, err := dec.Token(); err != nil {
			return nil, err
		}
		return values, nil
	default:
		return token, nil
	}
}

// Candidate validates the authored field and migration contracts for a detached
// plan. Only a protected publication with durable inventory can install it.
func (s Source) Candidate(revision model.Revision) (Snapshot, []Problem) {
	snapshot, issues := Compile(s.Base, s.Overlays, s.Plugins)
	if len(issues) != 0 {
		return snapshot, issues
	}
	if s.CoverageRevision != nil {
		order, err := s.CoverageRevision.Compare(revision)
		if err != nil || s.CoverageRevision.IsZero() || order > 0 {
			return Snapshot{}, []Problem{{Code: "invalid_params", Path: "coverageRevision", Message: "coverage revision exceeds the protected source revision"}}
		}
		snapshot.coverageRevision = *s.CoverageRevision
	}
	return snapshot.atRevision(revision, s.MigrationRevision, false)
}

// RequiresInventory covers active projections and changes to any effective
// relation schema, including adding a schema for previously schemaless links.
func RequiresInventory(before, after Source, old, next Snapshot) bool {
	if before.CoverageRevision != nil || after.CoverageRevision != nil {
		return true
	}
	projects := map[string]bool{"": true}
	for name := range before.Overlays {
		projects[name] = true
	}
	for name := range after.Overlays {
		projects[name] = true
	}
	for name := range projects {
		a, b := old.Effective(name), next.Effective(name)
		if a.RequiresScopeCoverage() || b.RequiresScopeCoverage() {
			return true
		}
		x, y := a.document, b.document
		if !sameValue(x.EdgeKinds, y.EdgeKinds) || !sameValue(x.ScopeTypes, y.ScopeTypes) || !sameValue(x.ScopeRelations, y.ScopeRelations) {
			return true
		}
		for _, kind := range y.EdgeKinds {
			if !kind.Archived && len(kind.Indexes) > 0 {
				return true
			}
		}
	}
	return false
}
