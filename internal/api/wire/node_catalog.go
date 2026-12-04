package wire

import (
	"encoding/json"
	"fmt"
	"slices"
	"sync"

	"github.com/buildbetter-app/plugs/internal/core/model"
)

// UnmarkedCatalog is the public contract of a ledger before the authenticated
// migration. Keep its discovery bytes stable for established clients.
func UnmarkedCatalog() (*Catalog, error) { return cachedUnmarkedCatalog() }

// FormatGCatalog returns the Format-G catalog, extending DefaultCatalog with
// Format-G-only request parameters such as node.transition.targetStatus while
// keeping DefaultCatalog and UnmarkedCatalog unchanged for pre-G ledgers.
func FormatGCatalog() (*Catalog, error) { return cachedFormatGCatalog() }

var cachedFormatGCatalog = sync.OnceValues(func() (*Catalog, error) {
	c, err := DefaultCatalog()
	if err != nil {
		return nil, err
	}
	return addFormatGExtensions(c), nil
})

// FormatGNodeCatalog returns the R-marked node catalog with Format-G
// parameters (such as node.transition.targetStatus) and Format-G ontology
// result fields enabled.
func FormatGNodeCatalog() (*Catalog, error) { return cachedFormatGNodeCatalog() }

var cachedFormatGNodeCatalog = sync.OnceValues(func() (*Catalog, error) {
	c, err := newNodeCatalog(catalogJSON)
	if err != nil {
		return nil, err
	}
	return addFormatGExtensions(c), nil
})

func addFormatGExtensions(c *Catalog) *Catalog {
	if m, ok := c.methods["node.transition"]; ok {
		hasTarget := false
		for _, p := range m.Params {
			if p.Name == "targetStatus" {
				hasTarget = true
				break
			}
		}
		if !hasTarget {
			target := Param{
				Name:   "targetStatus",
				Schema: schemaBytes(schemaObject{"type": "string", "minLength": json.Number("1")}),
			}
			params := make([]Param, 0, len(m.Params)+1)
			inserted := false
			for _, p := range m.Params {
				params = append(params, p)
				if p.Name == "action" {
					params = append(params, target)
					inserted = true
				}
			}
			if !inserted {
				params = append(params, target)
			}
			m.Params = params
			c.methods["node.transition"] = m
		}
	}
	if components, ok := c.root["components"].(schemaObject); ok {
		if schemas, ok := components["schemas"].(schemaObject); ok {
			if ontRes, ok := schemas["OntologyResult"].(schemaObject); ok {
				if props, ok := ontRes["properties"].(schemaObject); ok {
					text := schemaObject{"type": "string", "minLength": json.Number("1")}
					props["target"] = schemaObject{
						"oneOf": []any{
							requiredObject(schemaObject{"kind": schemaObject{"const": "base"}}, "kind"),
							requiredObject(schemaObject{
								"kind":  schemaObject{"const": "scope"},
								"scope": requiredObject(schemaObject{"type": text, "id": text}, "type", "id"),
							}, "kind", "scope"),
						},
					}
					props["envelopeJson"] = schemaObject{"type": "object", "additionalProperties": true}
					c.components = schemaBytes(components)
				}
			}
		}
	}
	return c
}

var cachedUnmarkedCatalog = sync.OnceValues(func() (*Catalog, error) {
	c, err := DefaultCatalog()
	if err != nil {
		return nil, err
	}
	for _, path := range [][]string{{"schemas", "Meta", "properties", "scope"}, {"schemas", "ScopeSelector"}} {
		c.components, err = omitCatalogMember(c.components, path...)
		if err != nil {
			return nil, err
		}
	}
	c.root["components"], err = DecodeJSON(c.components)
	if err != nil {
		return nil, err
	}
	ready := c.methods["bead.ready"]
	ready.Params = slices.DeleteFunc(ready.Params, func(p Param) bool { return p.Name == "groupByType" })
	var result struct {
		OneOf []json.RawMessage `json:"oneOf"`
	}
	if err := json.Unmarshal(ready.Result, &result); err != nil || len(result.OneOf) != 2 {
		return nil, fmt.Errorf("unexpected bead.ready result contract")
	}
	result.OneOf[1], err = omitCatalogMember(result.OneOf[1], "properties", "groups")
	if err != nil {
		return nil, err
	}
	ready.Result, err = json.Marshal(result)
	if err != nil {
		return nil, err
	}
	c.methods[ready.Name] = ready
	for _, name := range []string{
		"ontology.get", "ontology.describe", "ontology.schema",
		"ontology.check", "ontology.plan", "ontology.history", "ontology.diff",
	} {
		m, ok := c.methods[name]
		if !ok {
			continue
		}
		m.Params = slices.DeleteFunc(slices.Clone(m.Params), func(p Param) bool { return p.Name == "target" })
		if name == "ontology.schema" {
			for i := range m.Params {
				if m.Params[i].Name == "project" {
					m.Params[i].Required = true
				}
			}
		}
		c.methods[name] = m
	}
	return c, nil
})

// Discovery exposes the component and result objects as RawMessages. Visit
// authored members in their original order to preserve pre-cutover encodings.
func omitCatalogMember(raw json.RawMessage, path ...string) (json.RawMessage, error) {
	out := make([]byte, 1, len(raw))
	out[0] = '{'
	found := false
	err := model.VisitJSONObject(raw, func(key string, value []byte) error {
		if key == path[0] {
			found = true
			if len(path) == 1 {
				return nil
			}
			child, err := omitCatalogMember(value, path[1:]...)
			if err != nil {
				return err
			}
			value = child
		}
		if len(out) > 1 {
			out = append(out, ',')
		}
		name, err := json.Marshal(key)
		if err != nil {
			return err
		}
		out = append(out, name...)
		out = append(out, ':')
		out = append(out, value...)
		return nil
	})
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, fmt.Errorf("missing catalog member %q", path[0])
	}
	return append(out, '}'), nil
}

// NodeCatalog overlays only the public request and result shapes enabled by a
// verified migration epoch. In particular, Ref in stored changesets, cursor
// bindings and result schemas continues to describe immutable references.
func NodeCatalog() (*Catalog, error) { return cachedNodeCatalog() }

var cachedNodeCatalog = sync.OnceValues(func() (*Catalog, error) { return newNodeCatalog(catalogJSON) })

type schemaObject = map[string]any

const schemaPrefix = "#/components/schemas/"

func component(name string) schemaObject { return schemaObject{"$ref": schemaPrefix + name} }

func schemaBytes(s any) json.RawMessage {
	raw, err := json.Marshal(s)
	if err != nil {
		panic(err) // all schema values originate in JSON or built-in literals
	}
	return raw
}

func copySchema(s any) schemaObject {
	value, err := DecodeJSON(schemaBytes(s))
	if err != nil {
		panic(err)
	}
	return value.(schemaObject)
}

func properties(schema any) schemaObject {
	return schema.(schemaObject)["properties"].(schemaObject)
}

func requiredObject(props schemaObject, required ...string) schemaObject {
	names := make([]any, len(required))
	for i, name := range required {
		names[i] = name
	}
	return schemaObject{"type": "object", "properties": props, "required": names, "additionalProperties": false}
}

func newNodeCatalog(data []byte) (*Catalog, error) {
	c, err := ParseCatalog(data)
	if err != nil {
		return nil, err
	}
	components := c.root["components"].(schemaObject)
	schemas := components["schemas"].(schemaObject)
	text := schemaObject{"type": "string", "minLength": json.Number("1")}
	slug := schemaObject{"type": "string", "pattern": model.SlugPattern}
	nullableSlug := schemaObject{"oneOf": []any{slug, schemaObject{"type": "null"}}}
	idArm := requiredObject(schemaObject{"id": text}, "id")
	slugArm := requiredObject(schemaObject{"slug": slug}, "slug")
	schemas["NodeRef"] = schemaObject{"oneOf": []any{idArm, slugArm}}
	schemas["NodeWriteAddress"] = schemaObject{"oneOf": []any{component("NodeRef"), text}}
	// Existing transaction-local keys and explicit branch-qualified immutable
	// addresses retain their meaning. Scalars use the durable ID/slug registry.
	schemas["TransactionNodeRef"] = schemaObject{"oneOf": []any{component("Ref"), slugArm, text}}
	for _, name := range []string{"NodeIDInput", "NodeResourceInput"} {
		schemas[name] = schemaObject{"oneOf": []any{schemaObject{"type": "string"}, component("NodeRef")}}
	}
	// These input-specific copies prevent accepted slug arms from appearing
	// in saved view results, history records or operation result references.
	for _, name := range []string{"ExpectRevision", "ExpectFieldHash", "Expect", "ChangeSet", "CreateOp", "PatchOp", "ReparentOp", "CloseOp", "LinkOp", "AttachOp", "CommentOp", "DeleteOp", "SetMetaOp", "WorkflowChecklistItem", "WorkflowRelationSpec", "Filter", "ViewDefinition"} {
		schemas["Input"+name] = copySchema(schemas[name])
	}
	for name, members := range map[string][]string{
		"CreateOp": {"parent"}, "PatchOp": {"target"}, "CloseOp": {"target"}, "ReparentOp": {"target", "parent"},
		"LinkOp": {"from", "to"}, "AttachOp": {"target"}, "CommentOp": {"target"}, "DeleteOp": {"target"}, "SetMetaOp": {"target"},
		"ExpectRevision": {"ref"}, "ExpectFieldHash": {"ref"},
	} {
		for _, member := range members {
			properties(schemas["Input"+name])[member] = component("TransactionNodeRef")
		}
	}
	for _, name := range []string{"CreateOp", "PatchOp"} {
		op := schemas["Input"+name].(schemaObject)
		props := properties(op)
		props["name"], props["slug"] = text, nullableSlug
		if name == "CreateOp" {
			delete(props, "project")
			op["required"] = slices.DeleteFunc(op["required"].([]any), func(v any) bool { return v == "project" })
		}
		op["required"] = slices.DeleteFunc(op["required"].([]any), func(v any) bool { return v == "fields" })
	}
	ops := properties(schemas["InputChangeSet"])["ops"].(schemaObject)["items"].(schemaObject)["oneOf"].([]any)
	for i, op := range ops {
		name := op.(schemaObject)["$ref"].(string)[len(schemaPrefix):]
		ops[i] = component("Input" + name)
	}
	for _, name := range []string{"InputCloseOp", "InputChangeSet"} {
		properties(schemas[name])["expect"].(schemaObject)["items"] = component("InputExpect")
	}
	schemas["InputExpect"].(schemaObject)["oneOf"] = []any{component("InputExpectRevision"), component("InputExpectFieldHash")}
	properties(schemas["InputWorkflowChecklistItem"])["parent"] = component("NodeRef")
	properties(schemas["InputWorkflowChecklistItem"])["links"].(schemaObject)["items"] = component("InputWorkflowRelationSpec")
	properties(schemas["InputWorkflowRelationSpec"])["to"] = component("NodeRef")
	properties(schemas["InputFilter"])["parent"] = component("NodeIDInput")
	properties(schemas["InputFilter"])["resources"].(schemaObject)["items"] = component("NodeIDInput")
	schemas["InputEventFilter"] = copySchema(schemas["InputFilter"])
	properties(schemas["InputEventFilter"])["resources"].(schemaObject)["items"] = component("NodeResourceInput")
	properties(schemas["InputViewDefinition"])["filter"] = component("InputFilter")
	properties(schemas["Bead"])["name"], properties(schemas["Bead"])["slug"] = text, nullableSlug
	addAllocationSchemas(schemas)
	c.installScopeContract(components)
	addScopeSchemas(schemas, text)
	claim := schemas["ClaimResult"].(schemaObject)
	// A successful claim can have no readable target or lease. This arm is
	// disjoint from both a lease-bearing claim and a workflow item receipt.
	claim["oneOf"] = append(claim["oneOf"].([]any), requiredObject(schemaObject{
		"revision": properties(claim)["revision"],
		"results":  schemaObject{"type": "array", "maxItems": json.Number("0")},
		"warnings": schemaObject{"type": "array", "maxItems": json.Number("0")},
	}, "revision", "results", "warnings"))
	workflowResults := addWorkflowReadbackSchemas(schemas)

	const errRef = "#/components/errors/SlugRetired"
	c.addRetiredSlugError(components, schemas, text)
	c.nodeInputs = map[string]*nodeInputPath{}
	for name, method := range c.methods {
		path := new(nodeInputPath)
		for i, param := range method.Params {
			schema, err := DecodeJSON(param.Schema)
			if err != nil {
				return nil, err
			}
			ref := schema.(schemaObject)["$ref"]
			var replacement any
			switch {
			case ref == schemaPrefix+"Ref":
				replacement = component("NodeRef")
				if HasNodeWriteAddress(name) {
					replacement = component("NodeWriteAddress")
				}
			case ref == schemaPrefix+"ChangeSet":
				replacement = component("InputChangeSet")
			case ref == schemaPrefix+"Filter":
				if name == "event.list" || name == "event.subscribe" {
					replacement = component("InputEventFilter")
				} else {
					replacement = component("InputFilter")
				}
			case ref == schemaPrefix+"ViewDefinition":
				replacement = component("InputViewDefinition")
			case name == "x.workflow.invoke" && param.Name == "checklist":
				schema.(schemaObject)["items"] = component("InputWorkflowChecklistItem")
				replacement = schema
			case param.Name == "expect" && HasNodeWriteAddress(name):
				schema.(schemaObject)["items"] = component("InputExpect")
				replacement = schema
			case name == "view.explain" && param.Name == "itemId":
				replacement = component("NodeIDInput")
			case name == "presence.set" && param.Name == "focus":
				replacement = component("NodeResourceInput")
			case name == "presence.set" && param.Name == "workingOn":
				schema.(schemaObject)["items"] = component("NodeResourceInput")
				replacement = schema
			}
			if replacement != nil {
				method.Params[i].Schema = schemaBytes(replacement)
				if err := c.collectNodeInputs(path.member(param.Name), replacement, 0); err != nil {
					return nil, err
				}
			}
		}
		if name == "bead.create" || name == "bead.update" {
			for i, p := range method.Params {
				if p.Name == "fields" {
					method.Params[i].Required = false
				}
			}
			method.Params = append(method.Params, Param{Name: "name", Schema: schemaBytes(text)}, Param{Name: "slug", Schema: schemaBytes(nullableSlug)})
		}
		if len(path.members) > 0 {
			c.nodeInputs[name] = path
			method.Errors = append(method.Errors, errRef)
		}
		if result := workflowResults[name]; result != "" {
			method.Result = schemaBytes(component(result))
		}
		c.methods[name] = applyScopeContract(method)
	}
	resolve := MethodDesc{Name: "node.resolve", Effect: "read", Idempotency: "none", Permission: "read", Stability: "v1", Params: []Param{
		{Name: "value", Required: true, Schema: schemaBytes(text)}, {Name: "asOf", Schema: schemaBytes(component("AsOfSelector"))},
		{Name: "_meta", Schema: schemaBytes(component("Meta"))},
	}, Result: schemaBytes(idArm), Errors: []string{"#/components/errors/NotFound", "#/components/errors/Unauthenticated", "#/components/errors/Forbidden", "#/components/errors/InvalidParams", "#/components/errors/HistoryGone", "#/components/errors/IncarnationChanged", errRef}}
	capabilities := MethodDesc{Name: "node.capabilities", Effect: "read", Idempotency: "none", Permission: "none", Stability: "v1",
		Params: []Param{{Name: "_meta", Schema: schemaBytes(component("Meta"))}},
		Result: schemaBytes(requiredObject(schemaObject{"scalarWriteReferences": schemaObject{"const": true}}, "scalarWriteReferences")),
		Errors: []string{"#/components/errors/Unauthenticated", "#/components/errors/InvalidParams"},
	}
	capabilityResult := copySchema(capabilities.Result)
	properties(capabilityResult)["typedScopeSelectors"] = schemaObject{"const": true}
	properties(capabilityResult)["defaultScope"] = component("ScopeSelector")
	capabilityResult["required"] = append(capabilityResult["required"].([]any), "typedScopeSelectors")
	capabilities.Result = schemaBytes(capabilityResult)
	c.methods[capabilities.Name] = applyScopeContract(capabilities)
	c.methods[resolve.Name] = applyScopeContract(resolve)
	owners := make(map[int]string, len(c.errors))
	for _, desc := range c.ErrorCatalog() {
		if previous, exists := owners[desc.JSONRPC]; exists {
			return nil, fmt.Errorf("JSON-RPC error %d allocated to both %q and %q", desc.JSONRPC, previous, desc.Code)
		}
		owners[desc.JSONRPC] = desc.Code
	}
	c.components = schemaBytes(components)
	if err := c.checkReferences(c.root); err != nil {
		return nil, err
	}
	for _, d := range c.methods {
		if err := d.Validate(); err != nil {
			return nil, err
		}
		for _, ref := range d.Errors {
			if _, err := c.resolve(ref); err != nil {
				return nil, err
			}
		}
	}
	return c, nil
}

func addWorkflowReadbackSchemas(schemas schemaObject) map[string]string {
	item := copySchema(schemas["WorkflowItem"])
	ephemeral := item["oneOf"].([]any)[0].(schemaObject)
	ephemeral["required"] = []any{"plugin"}
	schemas["NodeWorkflowItem"] = item

	invocation := copySchema(schemas["WorkflowInvokeResult"])
	properties(invocation)["items"].(schemaObject)["items"] = component("NodeWorkflowItem")
	delete(invocation["oneOf"].([]any)[1].(schemaObject), "required")
	invocation["description"] = "A successful invocation. The run and individual items may be omitted under current read policy."
	schemas["NodeWorkflowInvokeResult"] = invocation

	promote := requiredObject(schemaObject{"target": component("Ref")})
	promote["description"] = "A successful promotion. The surviving target is included when currently readable."
	schemas["NodeWorkflowPromoteResult"] = promote

	demote := requiredObject(schemaObject{"run": component("WorkflowRun"), "item": component("NodeWorkflowItem")})
	demote["description"] = "A successful demotion. The run and item may be omitted under current read policy."
	schemas["NodeWorkflowDemoteResult"] = demote
	return map[string]string{
		"x.workflow.invoke":      "NodeWorkflowInvokeResult",
		"x.workflow.run.promote": "NodeWorkflowPromoteResult",
		"x.workflow.run.demote":  "NodeWorkflowDemoteResult",
	}
}

// HasNodeWriteAddress identifies methods that authorize a mutation of the
// named node. References in saved filters, presence and workflow templates
// retain their read-disclosure policy.
func HasNodeWriteAddress(method string) bool {
	switch method {
	case "tx.apply", "bead.create", "bead.update", "bead.claim", "bead.heartbeat", "bead.release", "bead.close", "bead.cancel", "bead.comment", "bead.attach", "bead.fail", "bead.defer", "bead.reopen", "bead.link", "bead.unlink", "gate.approve", "gate.report", "history.redact", "history.revert":
		return true
	}
	return false
}

func (c *Catalog) addRetiredSlugError(components, schemas, text schemaObject) {
	const code = string(model.CodeSlugRetired)
	const message = "node slug is retired"
	d := ErrorDesc{Code: code, JSONRPC: -32058, Audience: "client"}
	c.errors[code], c.messages[code], c.errorRefs[code] = d, message, "#/components/errors/SlugRetired/data"
	c.errorOrder = append(c.errorOrder, code)
	errors := components["errors"].(schemaObject)
	entry := copySchema(errors["NotFound"])
	entry["code"], entry["message"] = d.JSONRPC, message
	data := entry["data"].(schemaObject)
	properties(data)["code"] = schemaObject{"const": code}
	properties(data)["details"] = requiredObject(schemaObject{"id": text, "canonicalURI": text}, "id")
	data["required"] = append(data["required"].([]any), "details")
	errors["SlugRetired"] = entry
	codes := schemas["ErrorCode"].(schemaObject)
	codes["enum"] = append(codes["enum"].([]any), code)
}
