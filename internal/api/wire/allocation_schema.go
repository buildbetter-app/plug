package wire

// addAllocationSchemas installs the post-migration result and history fields
// on a private, detached component tree. The legacy catalog stays byte stable.
func addAllocationSchemas(schemas map[string]any) {
	ref := map[string]any{"$ref": "#/components/schemas/PrefixDecision"}
	schemas["PrefixDecision"] = map[string]any{"type": "object", "required": []any{"prefix", "resolverID", "policyDigest", "source", "counter"}, "additionalProperties": false, "properties": map[string]any{
		"prefix":       map[string]any{"type": "string", "pattern": "^([A-Za-z][A-Za-z0-9-]{0,31}-)?$"},
		"resolverID":   map[string]any{"type": "string", "minLength": 1, "maxLength": 255},
		"source":       map[string]any{"type": "string", "minLength": 1, "maxLength": 255},
		"policyDigest": map[string]any{"type": "string", "pattern": "^[a-f0-9]{64}$"},
		"counter":      map[string]any{"type": "string", "pattern": "^[1-9][0-9]{0,19}$"},
		"parent":       map[string]any{"type": "string", "minLength": 1},
	}}
	schemas["OpResult"].(map[string]any)["properties"].(map[string]any)["prefixDecision"] = ref
	schemas["Changeset"].(map[string]any)["properties"].(map[string]any)["allocations"] = map[string]any{"type": "object", "additionalProperties": ref}
	digest := map[string]any{"type": "string", "pattern": "^[a-f0-9]{64}$"}
	schemas["Changeset"].(map[string]any)["properties"].(map[string]any)["allocationReceiptDigest"] = digest
	schemas["Changeset"].(map[string]any)["properties"].(map[string]any)["providerAllocation"] = map[string]any{"type": "object", "required": []any{"namespace", "generation", "checkpointDigest", "idsDigest", "count"}, "additionalProperties": false, "properties": map[string]any{
		"namespace": map[string]any{"type": "string", "minLength": 1, "maxLength": 512}, "generation": map[string]any{"type": "integer", "minimum": 1}, "checkpointDigest": digest, "idsDigest": digest, "count": map[string]any{"type": "integer", "minimum": 1, "maximum": 1000},
	}}

}
