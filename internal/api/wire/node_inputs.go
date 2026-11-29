package wire

import (
	"encoding/json"
	"fmt"
	"sort"

	"github.com/buildbetter-app/plugs/internal/core/model"
)

// nodeInputPath projects a request schema onto just its declared node address
// positions. Open application objects, credentials and stored Ref values have
// no projection. All operations in a ChangeSet have closed schemas, validated
// before this projection is applied.
type nodeInputPath struct {
	form    string
	members map[string]*nodeInputPath
	element *nodeInputPath
}

func (p *nodeInputPath) member(name string) *nodeInputPath {
	if p.members == nil {
		p.members = map[string]*nodeInputPath{}
	}
	if p.members[name] == nil {
		p.members[name] = new(nodeInputPath)
	}
	return p.members[name]
}

func (c *Catalog) collectNodeInputs(path *nodeInputPath, schema any, depth int) error {
	if depth > 128 {
		return fmt.Errorf("recursive node input schema")
	}
	s, ok := schema.(schemaObject)
	if !ok {
		return nil
	}
	if ref, ok := s["$ref"].(string); ok {
		switch ref {
		case schemaPrefix + "NodeRef", schemaPrefix + "TransactionNodeRef", schemaPrefix + "NodeIDInput", schemaPrefix + "NodeResourceInput":
			path.form = ref
			return nil
		}
		resolved, err := c.resolve(ref)
		if err != nil {
			return err
		}
		return c.collectNodeInputs(path, resolved, depth+1)
	}
	if variants, ok := s["oneOf"].([]any); ok {
		for _, variant := range variants {
			if err := c.collectNodeInputs(path, variant, depth+1); err != nil {
				return err
			}
		}
	}
	if item, ok := s["items"]; ok {
		if path.element == nil {
			path.element = new(nodeInputPath)
		}
		if err := c.collectNodeInputs(path.element, item, depth+1); err != nil {
			return err
		}
		if path.element.empty() {
			path.element = nil
		}
	}
	props, _ := s["properties"].(schemaObject)
	for name, child := range props {
		member := path.member(name)
		if err := c.collectNodeInputs(member, child, depth+1); err != nil {
			return err
		}
		if member.empty() {
			delete(path.members, name)
		}
	}
	return nil
}

func (p *nodeInputPath) empty() bool { return p.form == "" && len(p.members) == 0 && p.element == nil }

// LowerNodeInputs is called after public schema validation and authentication,
// before handler decoding, hashing, cursor checks or publication. A name lookup
// supplies only an ID. The original handler authorizes the requested operation.
func (c *Catalog) LowerNodeInputs(d MethodDesc, raw json.RawMessage, resolve func(model.NodeRef) (model.Ref, error)) (json.RawMessage, error) {
	path := c.nodeInputs[d.Name]
	if path == nil {
		return raw, nil
	}
	params, err := DecodeJSON(raw)
	if err != nil {
		return nil, err
	}
	resolved := map[string]string{}
	lookup := func(slug string) (string, error) {
		if id, ok := resolved[slug]; ok {
			return id, nil
		}
		ref, err := resolve(model.NodeRefBySlug(slug))
		if err != nil {
			return "", err
		}
		if !ref.IsID() || ref.ID == "" || !ref.Branch.IsZero() {
			return "", fmt.Errorf("node resolver returned a noncanonical ID")
		}
		resolved[slug] = ref.ID
		return ref.ID, nil
	}
	_, changed, err := path.lower(params, lookup)
	if err != nil {
		return nil, err
	}
	if !changed {
		return raw, nil
	}
	return json.Marshal(params)
}

func (p *nodeInputPath) lower(value any, resolve func(string) (string, error)) (any, bool, error) {
	if p.form != "" {
		ref, ok := value.(map[string]any)
		if !ok {
			return value, false, nil
		} // existing scalar spelling
		id, _ := ref["id"].(string)
		if slug, ok := ref["slug"].(string); ok {
			var err error
			id, err = resolve(slug)
			if err != nil {
				return nil, false, err
			}
			if p.form == schemaPrefix+"NodeRef" || p.form == schemaPrefix+"TransactionNodeRef" {
				return map[string]any{"id": id}, true, nil
			}
		}
		switch p.form {
		case schemaPrefix + "NodeIDInput":
			return id, true, nil
		case schemaPrefix + "NodeResourceInput":
			return "bead/" + id, true, nil
		}
		return value, false, nil
	}
	changed := false
	switch v := value.(type) {
	case []any:
		if p.element == nil {
			break
		}
		for i, item := range v {
			next, update, err := p.element.lower(item, resolve)
			if err != nil {
				return nil, false, err
			}
			if update {
				v[i], changed = next, true
			}
		}
	case map[string]any:
		// External endpoints inhabit a separate identity domain. Explicit ID
		// forms pass straight to model.ValidateLinkTarget without node lookup.
		if v["targetKind"] == "external" && p.members["to"] != nil {
			if to, ok := v["to"].(map[string]any); ok && to["slug"] != nil {
				return nil, false, &model.Error{Data: model.ErrorData{Code: "invalid_params", Hint: "an external endpoint requires an external ID"}}
			}
		}
		names := make([]string, 0, len(p.members))
		for name := range p.members {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			item, exists := v[name]
			if !exists {
				continue
			}
			next, update, err := p.members[name].lower(item, resolve)
			if err != nil {
				return nil, false, err
			}
			if update {
				v[name], changed = next, true
			}
		}
	}
	return value, changed, nil
}
