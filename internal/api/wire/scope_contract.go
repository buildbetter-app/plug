package wire

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"

	"github.com/buildbetter-app/plugs/internal/core/model"
)

func addScopeSchemas(schemas, text schemaObject) {
	for _, name := range []string{"OrdinaryDurableEvent", "OrdinaryEventDescriptor"} {
		kind := properties(schemas[name])["type"].(schemaObject)
		kind["enum"] = append(kind["enum"].([]any), "edge.created")
	}
	schemas["ScopeSelector"] = requiredObject(schemaObject{"type": text, "id": text}, "type", "id")
	meta := copySchema(schemas["Meta"])
	delete(properties(meta), "project")
	properties(meta)["scope"] = component("ScopeSelector")
	schemas["ScopedMeta"] = meta
	membership := requiredObject(schemaObject{"relation": text, "properties": copySchema(properties(schemas["LinkOp"])["properties"])}, "relation")
	schemas["CreateMembership"] = membership
	opMembership := copySchema(membership)
	properties(opMembership)["target"] = component("ScopeSelector")
	schemas["TransactionCreateMembership"] = opMembership
	create := properties(schemas["InputCreateOp"])
	delete(create, "project")
	create["membership"] = component("TransactionCreateMembership")
}

const (
	scopeRemovedRef  = "#/components/errors/ScopeSelectorRemoved"
	scopeRequiredRef = "#/components/errors/ScopeSelectorRequired"
)

// ScopeCutoverJSON publishes the staged contract alongside the legacy
// bootstrap artifact. Serving discovery publishes the selected descriptors.
func (c *Catalog) ScopeCutoverJSON() json.RawMessage {
	if staged, present := c.root["x-scope-cutover"]; present {
		return schemaBytes(staged)
	}
	return nil
}

func (c *Catalog) installScopeContract(components schemaObject) {
	cutover := c.root["x-scope-cutover"].(schemaObject)["components"].(schemaObject)
	schemas := components["schemas"].(schemaObject)
	for name, schema := range cutover["schemas"].(schemaObject) {
		schemas[name] = copyServedScopeSchema(schema)
	}
	// Landed readback may omit a run or redact an individual item.
	result := schemas["ScopedWorkflowInvokeResult"].(schemaObject)
	delete(result["oneOf"].([]any)[1].(schemaObject), "required")
	item := schemas["ScopedWorkflowItem"].(schemaObject)
	item["oneOf"].([]any)[0].(schemaObject)["required"] = []any{"plugin"}
	// A demotion can commit even when neither its run nor its item is readable.
	schemas["ScopedWorkflowDemoteResult"] = schemaObject{
		"type": "object",
		"properties": schemaObject{
			"run": component("ScopedWorkflowRun"), "item": component("ScopedWorkflowItem"),
		},
		"additionalProperties": false,
	}
	meta := copySchema(schemas["ScopedMeta"])
	properties(meta)["scope"] = component("ScopeSelector")
	schemas["ScopedMeta"] = meta
	codes := schemas["ErrorCode"].(schemaObject)
	errors := components["errors"].(schemaObject)
	staged := cutover["errors"].(schemaObject)
	for _, name := range []string{"ScopeSelectorRemoved", "ScopeSelectorRequired"} {
		entry := staged[name].(schemaObject)
		code := properties(entry["data"])["code"].(schemaObject)["const"].(string)
		number, _ := entry["code"].(json.Number).Int64()
		errors[name] = entry
		c.errors[code] = ErrorDesc{Code: code, JSONRPC: int(number), Audience: "client"}
		c.messages[code] = entry["message"].(string)
		c.errorRefs[code] = "#/components/errors/" + name + "/data"
		c.errorOrder = append(c.errorOrder, code)
		codes["enum"] = append(codes["enum"].([]any), code)
	}
}

func copyServedScopeSchema(schema any) schemaObject {
	raw := bytes.ReplaceAll(schemaBytes(schema), []byte("#/x-scope-cutover/components/schemas/"), []byte("#/components/schemas/"))
	value, err := DecodeJSON(raw)
	if err != nil {
		panic(err)
	}
	return value.(schemaObject)
}

func applyScopeContract(d MethodDesc) MethodDesc {
	if d.Effect == "event" {
		return d
	}
	d.Params = slices.DeleteFunc(d.Params, func(p Param) bool { return p.Name == "project" })
	i := slices.IndexFunc(d.Params, func(p Param) bool { return p.Name == "_meta" })
	if i >= 0 {
		d.Params[i].Schema = schemaBytes(component("ScopedMeta"))
	} else if d.Name == "server.hello" || d.Name == "ontology.schema" {
		d.Params = append(d.Params, Param{Name: "_meta", Schema: schemaBytes(component("ScopedMeta"))})
	}
	d.Errors = append(d.Errors, scopeRemovedRef)
	if RequiresScope(d.Name) {
		d.Errors = slices.DeleteFunc(d.Errors, func(ref string) bool { return ref == "#/components/errors/ProjectRequired" })
		d.Errors = append(d.Errors, scopeRequiredRef)
	}
	switch d.Name {
	case "bead.link", "bead.unlink":
		// Only provider-owned relations require a scope. Ordinary point
		// relations can still be addressed and authorized by immutable ID.
		d.Errors = append(d.Errors, scopeRequiredRef)
	case "bead.create":
		d.Params = append(d.Params, Param{Name: "membership", Schema: schemaBytes(component("CreateMembership"))})
	case "x.workflow.invoke":
		d.Result = schemaBytes(component("ScopedWorkflowInvokeResult"))
	case "x.workflow.run.demote":
		d.Result = schemaBytes(component("ScopedWorkflowDemoteResult"))
	case "server.hello":
		result := copySchema(d.Result)
		delete(properties(result), "defaultProject")
		properties(result)["defaultScope"] = component("ScopeSelector")
		d.Result = schemaBytes(result)
	case "presence.list":
		result := copySchema(d.Result)
		properties(result)["scope"] = component("ScopeSelector")
		result["required"] = append(result["required"].([]any), "scope")
		d.Result = schemaBytes(result)
		d.Errors = append(d.Errors, "#/components/errors/NotFound", "#/components/errors/AuthzUnavailable")
	}
	return d
}

// RequiresExplicitScope identifies methods whose legacy contract required a
// caller-supplied method-level selector.
func RequiresExplicitScope(method string) bool {
	return method == "x.workflow.invoke" || method == "ontology.schema"
}

func RequiresScope(method string) bool {
	switch method {
	case "ontology.get", "ontology.describe", "ontology.schema", "ontology.check", "ontology.history", "ontology.diff", "bead.ready", "bead.blocked", "bead.claimNext", "history.query", "presence.list", "presence.watch":
		return true
	}
	return RequiresExplicitScope(method)
}

// RemovedScopeSelector inspects request selector positions, leaving application
// fields, extension payloads and edge properties alone.
func RemovedScopeSelector(method string, params map[string]any) string {
	if meta, ok := params["_meta"].(map[string]any); ok {
		if _, present := meta["project"]; present {
			return "_meta.project"
		}
	}
	if _, present := params["project"]; present {
		return "project"
	}
	if method == "tx.apply" {
		changeSet, _ := params["changeSet"].(map[string]any)
		ops, _ := changeSet["ops"].([]any)
		for i, raw := range ops {
			op, _ := raw.(map[string]any)
			if kind, _ := op["kind"].(string); kind == "create" {
				if _, present := op["project"]; present {
					return fmt.Sprintf("changeSet.ops[%d].project", i)
				}
			}
		}
	}
	return ""
}

// LegacyNodeMetadata lets a client send legacy metadata with node-address
// arguments while discovering whether the selected peer has cut over.
func LegacyNodeMetadata(d MethodDesc) MethodDesc {
	for i := range d.Params {
		if d.Params[i].Name == "_meta" {
			d.Params[i].Schema = schemaBytes(component("Meta"))
			break
		}
	}
	return d
}

// AppendScopeCutover stages the next contract in a checked-in bootstrap
// document. Runtime OpenRPC remains a projection of the serving catalog.
func (c *Catalog) AppendScopeCutover(document []byte) ([]byte, error) {
	cutover := c.ScopeCutoverJSON()
	if cutover == nil {
		return document, nil
	}
	staged, err := json.MarshalIndent(map[string]json.RawMessage{
		"x-scope-cutover": cutover,
	}, "", "  ")
	if err != nil {
		return nil, err
	}
	document = bytes.TrimSpace(document)
	if len(document) < 2 || document[0] != '{' || document[len(document)-1] != '}' {
		return nil, fmt.Errorf("expected an OpenRPC document object")
	}
	out := append([]byte(nil), bytes.TrimSpace(document[:len(document)-1])...)
	out = append(out, ',', '\n')
	out = append(out, staged[2:]...)
	return append(out, '\n'), nil
}

// WithDefaultScope inserts the admitted selector into already validated
// parameters without reserializing caller-owned values.
func WithDefaultScope(params json.RawMessage, scope model.ScopeSelector) (json.RawMessage, error) {
	rawScope, err := json.Marshal(scope)
	if err != nil {
		return nil, err
	}
	member := append([]byte(`"scope":`), rawScope...)
	decoder := json.NewDecoder(bytes.NewReader(params))
	if _, err := decoder.Token(); err != nil {
		return nil, err
	}
	for decoder.More() {
		key, err := decoder.Token()
		if err != nil {
			return nil, err
		}
		var raw json.RawMessage
		if err := decoder.Decode(&raw); err != nil {
			return nil, err
		}
		if key == "_meta" {
			end := int(decoder.InputOffset())
			start := end - len(raw)
			out := append([]byte(nil), params[:start]...)
			out = appendObjectMember(out, raw, member)
			return append(out, params[end:]...), nil
		}
	}
	meta := append([]byte(`"_meta":{`), member...)
	meta = append(meta, '}')
	return appendObjectMember(nil, bytes.TrimSpace(params), meta), nil
}

func appendObjectMember(out, object, member []byte) []byte {
	prefix := bytes.TrimSpace(object[:len(object)-1])
	out = append(out, prefix...)
	if len(prefix) > 1 {
		out = append(out, ',')
	}
	out = append(out, member...)
	return append(out, '}')
}
