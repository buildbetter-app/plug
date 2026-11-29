package wire

import (
	"bytes"
	"encoding/json"
	"fmt"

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
		case schemaPrefix + "NodeWriteAddress", schemaPrefix + "NodeRef", schemaPrefix + "TransactionNodeRef", schemaPrefix + "NodeIDInput", schemaPrefix + "NodeResourceInput":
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
func (c *Catalog) LowerNodeInputs(d MethodDesc, raw json.RawMessage, resolve func(value string, scalar bool) (model.Ref, error)) (json.RawMessage, error) {
	path := c.nodeInputs[d.Name]
	if path == nil {
		return raw, nil
	}
	type address struct {
		value  string
		scalar bool
	}
	resolved := map[address]string{}
	lookup := func(value string, scalar bool) (string, error) {
		key := address{value, scalar}
		if id, ok := resolved[key]; ok {
			return id, nil
		}
		ref, err := resolve(value, scalar)
		if err != nil {
			return "", err
		}
		if !ref.IsID() || ref.ID == "" || !ref.Branch.IsZero() {
			return "", fmt.Errorf("node resolver returned a noncanonical ID")
		}
		resolved[key] = ref.ID
		return ref.ID, nil
	}
	return path.lower(raw, lookup)
}

// Rewrite only a declared reference token. Keep every byte between edits,
// including order, whitespace, escapes and number spelling in opaque values.
func (p *nodeInputPath) lower(raw json.RawMessage, resolve func(string, bool) (string, error)) (json.RawMessage, error) {
	value := bytes.TrimSpace(raw)
	if p.form != "" {
		if len(value) > 0 && value[0] == '"' && (p.form == schemaPrefix+"NodeWriteAddress" || p.form == schemaPrefix+"TransactionNodeRef") {
			var address string
			if err := json.Unmarshal(value, &address); err != nil {
				return nil, err
			}
			id, err := resolve(address, true)
			if err != nil {
				return nil, err
			}
			return json.Marshal(map[string]string{"id": id})
		}
		if len(value) == 0 || value[0] != '{' {
			return raw, nil
		}
		var ref struct {
			ID   string
			Slug *string
		}
		if err := json.Unmarshal(value, &ref); err != nil {
			return nil, err
		}
		id := ref.ID
		if ref.Slug != nil {
			var err error
			if id, err = resolve(*ref.Slug, false); err != nil {
				return nil, err
			}
			if p.form == schemaPrefix+"NodeRef" || p.form == schemaPrefix+"NodeWriteAddress" || p.form == schemaPrefix+"TransactionNodeRef" {
				return json.Marshal(map[string]string{"id": id})
			}
		}
		switch p.form {
		case schemaPrefix + "NodeIDInput":
			return json.Marshal(id)
		case schemaPrefix + "NodeResourceInput":
			return json.Marshal("bead/" + id)
		}
		return raw, nil
	}
	if _, hasTarget := p.members["to"]; hasTarget {
		var link struct {
			TargetKind string
			To         json.RawMessage
		}
		if err := json.Unmarshal(value, &link); err != nil {
			return nil, err
		}
		var external model.Ref
		if link.TargetKind == "external" && (json.Unmarshal(link.To, &external) != nil || !external.IsID()) {
			return nil, &model.Error{Data: model.ErrorData{Code: "invalid_params", Hint: "an external endpoint requires an external ID"}}
		}
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	start, err := decoder.Token()
	if err != nil {
		return nil, err
	}
	var out []byte
	last := 0
	for decoder.More() {
		child := p.element
		if start == json.Delim('{') {
			key, err := decoder.Token()
			if err != nil {
				return nil, err
			}
			child = p.members[key.(string)]
		}
		var original json.RawMessage
		if err := decoder.Decode(&original); err != nil {
			return nil, err
		}
		if child == nil {
			continue
		}
		replacement, err := child.lower(original, resolve)
		if err != nil {
			return nil, err
		}
		if bytes.Equal(original, replacement) {
			continue
		}
		end := int(decoder.InputOffset())
		out = append(out, raw[last:end-len(original)]...)
		out = append(out, replacement...)
		last = end
	}
	if last == 0 {
		return raw, nil
	}
	return append(out, raw[last:]...), nil
}
