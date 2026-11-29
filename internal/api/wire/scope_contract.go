package wire

import (
	"slices"

	"github.com/buildbetter-app/plugs/internal/core/model"
)

// ScopedMethod reports which handlers consume a typed selector on a migrated store.
func ScopedMethod(name string) bool {
	switch name {
	case "server.hello", "ontology.get", "ontology.describe", "ontology.schema", "bead.create", "tx.apply":
		return true
	}
	return false
}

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

func applyScopeContract(d MethodDesc) MethodDesc {
	d.Params = slices.DeleteFunc(d.Params, func(p Param) bool { return p.Name == "project" })
	meta := Param{Name: "_meta", Schema: schemaBytes(component("ScopedMeta"))}
	i := slices.IndexFunc(d.Params, func(p Param) bool { return p.Name == "_meta" })
	if i < 0 {
		d.Params = append(d.Params, meta)
	} else {
		d.Params[i] = meta
	}
	if d.Name == "bead.create" {
		d.Params = append(d.Params, Param{Name: "membership", Schema: schemaBytes(component("CreateMembership"))})
	}
	if d.Name == "server.hello" {
		result, err := DecodeJSON(d.Result)
		if err != nil {
			panic(err)
		}
		delete(properties(result), "defaultProject")
		properties(result)["defaultScope"] = component("ScopeSelector")
		d.Result = schemaBytes(result)
	}
	d.Errors = slices.DeleteFunc(d.Errors, func(s string) bool { return s == "#/components/errors/ProjectRequired" })
	d.Errors = append(d.Errors, "#/components/errors/ScopeSelectorRemoved", "#/components/errors/ScopeSelectorRequired")
	return d
}

func (c *Catalog) addScopeErrors(components, schemas, text schemaObject) {
	errors := components["errors"].(schemaObject)
	codes := schemas["ErrorCode"].(schemaObject)
	for _, e := range []struct {
		name, code, message string
		number              int
	}{
		{"ScopeSelectorRemoved", string(model.CodeScopeSelectorRemoved), "project selector has been removed", -32059},
		{"ScopeSelectorRequired", string(model.CodeScopeSelectorRequired), "a typed scope selector is required", -32060},
	} {
		entry := copySchema(errors["ProjectRequired"])
		entry["code"], entry["message"] = e.number, e.message
		data := entry["data"].(schemaObject)
		properties(data)["code"] = schemaObject{"const": e.code}
		if e.code == string(model.CodeScopeSelectorRemoved) {
			properties(data)["details"] = requiredObject(schemaObject{"input": text, "replacement": text}, "input", "replacement")
			data["required"] = append(data["required"].([]any), "details")
		}
		errors[e.name] = entry
		c.errors[e.code] = ErrorDesc{Code: e.code, JSONRPC: e.number, Audience: "client"}
		c.messages[e.code] = e.message
		c.errorRefs[e.code] = "#/components/errors/" + e.name + "/data"
		c.errorOrder = append(c.errorOrder, e.code)
		codes["enum"] = append(codes["enum"].([]any), e.code)
	}
}
