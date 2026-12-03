package edition2

import (
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/buildbetter-app/plugs/internal/core/model"
)

func compileGOK(t *testing.T, raw string) *Catalog {
	t.Helper()
	cat, err := CompileG([]byte(raw))
	if err != nil {
		t.Fatalf("CompileG failed: %v", err)
	}
	return cat
}

func TestCompileGBareOneStateWorkflow(t *testing.T) {
	raw := `{
		"format": "plug.ontology/2",
		"statuses": {"published": {"name": "Published"}},
		"types": {"document": {"name": "Document", "workflow": "publication"}},
		"workflows": {"publication": {"statuses": ["published"], "initial": "published"}}
	}`
	cat := compileGOK(t, raw)
	if !cat.FormatGMode || cat.Compatibility != nil {
		t.Fatalf("unexpected catalog mode/compat: %+v", cat)
	}
	if cat.DeclarationDigest == "" || cat.CompilationDigest == "" || cat.SourceSnapshotDigest != cat.DeclarationDigest {
		t.Fatalf("missing digests: decl=%q comp=%q snap=%q", cat.DeclarationDigest, cat.CompilationDigest, cat.SourceSnapshotDigest)
	}
	res, err := cat.ResolveMethod("document", "node.create", nil)
	if err != nil || res.Target != "published" {
		t.Fatalf("node.create resolve = (%+v, %v)", res, err)
	}
	if _, err := cat.ResolveMethod("document", "bead.create", nil); err == nil {
		t.Fatal("native G catalog must not resolve legacy bead.create without compatibility")
	}
}

func TestCompileGFullMembersAndLinking(t *testing.T) {
	doc := `{
		"format": "plug.ontology/2",
		"allocator": {
			"default_prefix": null,
			"id_shape": "hex-counter",
			"id_min_length": 10,
			"prefix_resolver": "global-default"
		},
		"statuses": {
			"open": {"name": "Open"},
			"active": {"name": "Active"},
			"done": {"name": "Done"},
			"legacy": {"name": "Legacy", "archived": true}
		},
		"guards": {
			"is_open": {"op": "status_in", "set": "ready"},
			"has_summary": {"op": "field_present", "path": "fields.summary"},
			"high_score": {"op": "field_compare", "path": "fields.score", "cmp": "ge", "value": 10},
			"score_vs_floor": {"op": "field_compare", "path": "fields.score", "cmp": "ge", "other_path": "fields.floor"},
			"kind_allowed": {"op": "field_in", "path": "fields.tier", "values": ["gold", "silver"]},
			"children_done": {
				"op": "edge_quantified",
				"relation": "parent-child",
				"direction": "in",
				"target_types": ["item"],
				"quantifier": "all",
				"max_depth": 2,
				"predicate": {"op": "status_in", "set": "terminal"}
			},
			"blocker_done": {"op": "status_in", "set": "terminal"},
			"blockers_satisfied": {"op": "satisfied", "relation": "blocks"},
			"has_ci": {"op": "evidence", "kinds": ["ci_pass"]},
			"perm_ok": {"op": "permission"}
		},
		"workflows": {
			"project_wf": {
				"statuses": ["open", "done"],
				"initial": "open",
				"state_sets": {"active": ["open"], "empty": []}
			},
			"item_wf": {
				"statuses": ["open", "active", "done", "legacy"],
				"initial": "open",
				"state_sets": {"ready": ["open"], "terminal": ["done"]},
				"target_guards": [
					{"from": ["open", "legacy"], "to": "active", "guards": ["has_summary", "perm_ok"]},
					{"to": "done", "guards": ["children_done", "blockers_satisfied"]}
				],
				"actions": {
					"start": {
						"targets": ["active"],
						"default": "active",
						"guards": ["is_open", "high_score", "score_vs_floor", "kind_allowed"],
						"effects": [
							{"op": "stamp_start", "when": "changed"},
							{"op": "acquire_lease", "when": "changed"},
							{"op": "emit_event", "when": "admitted", "event": "item.started"}
						]
					},
					"finish": {
						"from": ["open", "active", "legacy"],
						"targets": ["done"],
						"default": "done",
						"guards": ["has_ci"],
						"effects": [
							{"op": "stamp_close", "when": "changed"},
							{"op": "release_lease", "when": "admitted"}
						]
					}
				},
				"creation": {
					"targets": ["open", "active"],
					"guards": ["perm_ok"]
				},
				"ready_order": {
					"age_case": {
						"instant": "createdAt",
						"window_ns": 172800000000000,
						"recent": [{"field": "fields.score", "direction": "desc"}, {"field": "createdAt", "direction": "asc"}],
						"older": [{"field": "createdAt", "direction": "asc"}, {"field": "id", "direction": "asc"}]
					}
				}
			}
		},
		"types": {
			"project": {
				"name": "Project",
				"workflow": "project_wf",
				"fields": {
					"code": {"type": "string", "pattern": "^[A-Z]{2,6}$", "max_scalars": 6}
				}
			},
			"folder": {
				"name": "Folder",
				"workflow": "project_wf"
			},
			"item": {
				"name": "Item",
				"workflow": "item_wf",
				"ready_order": [{"field": "fields.score", "direction": "desc"}, {"field": "id", "direction": "asc"}],
				"fields": {
					"summary": {"type": "string", "max_scalars": 120, "required": true},
					"tier": {"type": "enum", "values": ["gold", "silver", "bronze"], "default": "silver"},
					"flag": {"type": "boolean", "default": false},
					"score": {"type": "integer", "minimum": 0, "maximum": 100, "default": 10},
					"floor": {"type": "integer", "minimum": 0, "maximum": 100, "default": 5},
					"weight": {"type": "number", "minimum": 0, "maximum": 100},
					"tags": {"type": "strings", "max_items": 5, "unique": true, "nullable": true, "null_normalization": "empty_list"},
					"scores": {"type": "list", "items": {"type": "integer", "minimum": 0}, "max_items": 4, "unique": true, "nullable": true, "null_normalization": "preserve"},
					"due": {"type": "date"},
					"reviewed_at": {"type": "timestamp"},
					"owner_ref": {"type": "node_ref", "target_types": ["project"]},
					"watchers": {"type": "node_ref", "target_types": ["project"], "many": true, "max_items": 3, "unique": true},
					"ttl": {"type": "duration", "minimum": 0, "maximum": 86400000000000},
					"meta": {"type": "object", "properties": {"note": {"type": "string", "required": true}, "rev": {"type": "integer", "default": 1}}},
					"payload": {"type": "json", "max_bytes": 256},
					"origin": {"type": "string", "write": "create_only"},
					"fingerprint": {"type": "string", "write": "immutable"},
					"server_seq": {"type": "integer", "write": "server"},
					"seal": {"type": "string", "write": "protected"},
					"mutator_tag": {"type": "string", "owner": "plugin:tagger"}
				}
			}
		},
		"edge_kinds": {
			"parent-child": {
				"name": "Parent Child",
				"source_types": ["item"],
				"target_types": ["item"],
				"target_arms": ["local"],
				"hierarchy": "single_parent",
				"acyclic": true,
				"pair_unique": "kind",
				"on_delete": "restrict"
			},
			"blocks": {
				"name": "Blocks",
				"source_types": ["item"],
				"target_types": ["item"],
				"target_arms": ["local", "external"],
				"acyclic": "dep_group",
				"pair_unique": "dep_group",
				"on_delete": "detach",
				"satisfaction": "blocker_done",
				"propagation": [{"hierarchy": "parent-child", "guard": "blocker_done", "max_depth": 8}]
			},
			"belongs_to": {
				"name": "Belongs To",
				"properties": {
					"primary": {"type": "boolean"}
				},
				"indexes": [
					{"name": "by_primary", "key": ["source_ref"], "predicate": {"properties.primary": true}, "include": ["target_ref"]}
				],
				"source_types": ["item"],
				"target_types": ["project"],
				"target_arms": ["local"],
				"on_delete": "restrict"
			}
		},
		"scope_types": {
			"project_scope": {"node_type": "project", "active": {"status_in": ["open"]}},
			"closed_scope": {"node_type": "folder", "active": {"status_in": []}}
		},
		"scope_relations": {
			"in_project": {
				"edge_kind": "belongs_to",
				"directed": true,
				"source_types": ["item"],
				"target_scope_types": ["project_scope"],
				"indexes": [
					{"name": "active_members", "key": ["target_ref"], "predicate": {"active": true, "properties.primary": true}, "include": ["source_ref"]}
				],
				"membership": {
					"active": {"min": 1, "max": 1},
					"predicates": [{"property": "primary", "equals": true, "min": 1, "max": 1}],
					"overlay": {"mode": "from_predicate", "property": "primary", "equals": true}
				}
			}
		},
		"queues": {
			"ready_items": {
				"candidate_types": ["item"],
				"scope": {"relation": "in_project", "target_scope_types": ["project_scope"]},
				"predicate": {"op": "status_in", "set": "ready"},
				"order": [{"field": "fields.score", "direction": "desc"}],
				"consumers": {
					"list": {"selection_defaults": {"excluded_types": ["project"]}},
					"count": {},
					"claim": {"action": "start"}
				}
			}
		},
		"validating_pre": {
			"check_item": {
				"plugin": "plug-validator",
				"instance": "main",
				"version": "1.2.3",
				"validator": "validate_item",
				"types": ["item"],
				"operations": ["create", "update"],
				"scope": {"relation": "in_project", "target_scope_types": ["project_scope"]},
				"required": true
			},
			"advisory_item": {
				"plugin": "plug-validator",
				"instance": "advisory",
				"version": "1.0.0",
				"validator": "warn_item",
				"types": ["item"],
				"operations": ["transition"],
				"required": false
			}
		}
	}`
	cat := compileGOK(t, doc)
	if !cat.ActiveScope("project_scope", "project", "open") {
		t.Fatal("expected project_scope to admit open project")
	}
	if cat.ActiveScope("project_scope", "project", "done") {
		t.Fatal("expected project_scope to reject done project")
	}
	if cat.ActiveScope("closed_scope", "folder", "open") {
		t.Fatal("expected empty status_in scope to admit no status")
	}

	// Verify ValidateCreateG & ValidateUpdateG across all 13 field kinds & write classes.
	created, err := cat.ValidateCreateG("item", map[string]any{
		"summary":     "Ship Format G",
		"weight":      json.Number("12.50"),
		"tags":        nil, // nullable + empty_list -> []string{}
		"scores":      nil, // nullable + preserve -> nil
		"due":         "2026-12-31",
		"reviewed_at": "2026-12-03T21:00:00Z",
		"owner_ref":   map[string]any{"id": "0000000001"},
		"watchers":    []model.Ref{model.RefByID("0000000001", model.Natural64(0)), model.RefByID("0000000002", model.Natural64(0))},
		"ttl":         json.Number("5000000000"),
		"meta":        map[string]any{"note": "hello"},
		"payload":     map[string]any{"k": "v"},
		"origin":      "cli",
	})
	if err != nil {
		t.Fatalf("ValidateCreateG failed: %v", err)
	}
	if tags, ok := created["tags"].([]string); !ok || len(tags) != 0 {
		t.Fatalf("expected empty_list normalization for tags, got %#v", created["tags"])
	}
	if v, present := created["scores"]; !present || v != nil {
		t.Fatalf("expected preserve nil for scores, got present=%v val=%#v", present, v)
	}
	if created["tier"] != "silver" || created["score"] != json.Number("10") {
		t.Fatalf("defaults not applied: tier=%#v score=%#v", created["tier"], created["score"])
	}
	metaObj := created["meta"].(map[string]any)
	if metaObj["rev"] != json.Number("1") {
		t.Fatalf("nested object default not applied: %#v", metaObj)
	}

	// Write classes: server, protected, owner refused on ordinary create.
	for _, tc := range []struct {
		field string
		val   any
		code  string
	}{
		{"server_seq", 1, FieldServer},
		{"seal", "s", FieldProtected},
		{"mutator_tag", "x", FieldOwned},
	} {
		if _, err := cat.ValidateCreateG("item", map[string]any{"summary": "ok", tc.field: tc.val}); fieldErrorOf(t, err).Code != tc.code {
			t.Fatalf("create %s: got %v, want %s", tc.field, err, tc.code)
		}
	}
	// Trusted options admit them.
	if _, err := cat.ValidateCreateG("item", map[string]any{
		"summary": "ok", "server_seq": 1, "seal": "s", "mutator_tag": "x",
	}, WithTrustedServer(), WithTrustedProtectedWriter(), WithOwner("plugin:tagger")); err != nil {
		t.Fatalf("trusted ValidateCreateG failed: %v", err)
	}

	// Immutable field may be set once if absent in before, then cannot change.
	afterOnce := map[string]any{"summary": "Ship Format G", "origin": "cli", "fingerprint": "abc"}
	if _, err := cat.ValidateUpdateG("item", created, afterOnce); err != nil {
		t.Fatalf("first set of immutable field failed: %v", err)
	}
	afterTwice := map[string]any{"summary": "Ship Format G", "origin": "cli", "fingerprint": "xyz"}
	if _, err := cat.ValidateUpdateG("item", afterOnce, afterTwice); fieldErrorOf(t, err).Code != FieldImmutable {
		t.Fatalf("changing immutable field: got %v, want %s", err, FieldImmutable)
	}
	// Create-only cannot change.
	afterChangeOrigin := map[string]any{"summary": "Ship Format G", "origin": "api"}
	if _, err := cat.ValidateUpdateG("item", created, afterChangeOrigin); fieldErrorOf(t, err).Code != FieldCreateOnly {
		t.Fatalf("changing create_only field: got %v, want %s", err, FieldCreateOnly)
	}

	// Invalid values for date, timestamp, pattern, unique, max_bytes, duration bounds.
	badVals := []struct {
		field string
		val   any
	}{
		{"due", "2026-02-30"},
		{"reviewed_at", "2026-12-03T21:00:00+00:00"},
		{"tags", []string{"a", "a"}},
		{"watchers", []model.Ref{model.RefByID("0000000001", model.Natural64(0)), model.RefByID("0000000001", model.Natural64(0))}},
		{"ttl", json.Number("-1")},
		{"payload", strings.Repeat("x", 300)},
		{"summary", strings.Repeat("a", 121)},
	}
	for _, bv := range badVals {
		m := map[string]any{"summary": "ok"}
		m[bv.field] = bv.val
		if _, err := cat.ValidateCreateG("item", m); fieldErrorOf(t, err).Code != FieldInvalidValue {
			t.Fatalf("bad %s=%#v: got %v, want %s", bv.field, bv.val, err, FieldInvalidValue)
		}
	}

	// DispatchG with explicit facts.
	row := Row{
		Status: "open",
		Fields: map[string]any{
			"summary": "Ship Format G",
			"score":   json.Number("20"),
			"floor":   json.Number("10"),
			"tier":    "gold",
		},
	}
	res, err := cat.DispatchG("item", "start", nil, row, &Facts{Authz: false})
	if err != nil {
		t.Fatalf("DispatchG start failed: %v", err)
	}
	if res.Target != "active" || len(res.Effects) != 3 || res.Effects[2].Event != "item.started" {
		t.Fatalf("unexpected dispatch result: %+v", res)
	}
	// Missing permission observation when Authz=true fails closed with MissingObservationError.
	if _, err := cat.DispatchG("item", "start", nil, row, &Facts{Authz: true}); err == nil {
		t.Fatal("expected error on missing permission observation")
	} else {
		var missing *MissingObservationError
		if !errors.As(err, &missing) {
			t.Fatalf("expected MissingObservationError, got %T: %v", err, err)
		}
	}
}

func TestEvalPredicateWithFacts3ValuedAndStrictCoverage(t *testing.T) {
	cat := compileGOK(t, `{
		"format": "plug.ontology/2",
		"statuses": {"open": {"name": "Open"}, "done": {"name": "Done"}},
		"workflows": {"w": {"statuses": ["open", "done"], "initial": "open", "state_sets": {"closed": ["done"]}}},
		"types": {"t": {"name": "T", "workflow": "w", "fields": {
			"x": {"type": "integer"},
			"y": {"type": "integer", "default": 5}
		}}},
		"edge_kinds": {
			"dep": {"name": "Dep", "source_types": ["t"], "target_types": ["t"], "satisfaction": "is_done"}
		},
		"guards": {
			"is_done": {"op": "status_in", "set": "closed"}
		}
	}`)

	// Missing edge coverage -> error, NEVER Unknown/False.
	allPred := Predicate{
		Op: OpEdgeQuantified, Relation: "dep", Direction: DirectionOut,
		TargetTypes: []string{"t"}, Quantifier: QuantifierAll, MaxDepth: 1,
		Predicate: &Predicate{Op: OpStatusIn, Set: "closed", Statuses: []string{"done"}},
	}
	if _, err := cat.EvalPredicateWithFacts("t", allPred, Row{Status: "open"}, &Facts{}); err == nil {
		t.Fatal("expected missing coverage error for edge_quantified")
	}
	// Covered empty group: all/none = True, any/at_least(1) = False, at_least(0) = True.
	emptyFacts := &Facts{Edges: map[EdgeQueryKey][]EdgeObservation{
		{Relation: "dep", Direction: DirectionOut, MaxDepth: 1}: {},
	}}
	for _, tc := range []struct {
		q    string
		min  *int
		want Truth
	}{
		{QuantifierAll, nil, True},
		{QuantifierNone, nil, True},
		{QuantifierAny, nil, False},
		{QuantifierAtLeast, intPtr(1), False},
		{QuantifierAtLeast, intPtr(0), True},
	} {
		p := allPred
		p.Quantifier, p.Min = tc.q, tc.min
		got, err := cat.EvalPredicateWithFacts("t", p, Row{Status: "open"}, emptyFacts)
		if err != nil || got != tc.want {
			t.Fatalf("empty %s (min=%v): got (%s, %v), want %s", tc.q, tc.min, got, err, tc.want)
		}
	}

	// Non-empty 3-valued edge_quantified with Unknown target field.
	eqX := Predicate{Op: OpFieldEquals, Path: "fields.x", Value: json.RawMessage("1")}
	pAny := allPred
	pAny.Quantifier = QuantifierAny
	pAny.Predicate = &eqX
	mixedFacts := &Facts{Edges: map[EdgeQueryKey][]EdgeObservation{
		{Relation: "dep", Direction: DirectionOut, MaxDepth: 1}: {
			{Relation: "dep", Direction: DirectionOut, TargetType: "t", TargetRow: Row{Status: "open", Fields: map[string]any{}}},       // Unknown
			{Relation: "dep", Direction: DirectionOut, TargetType: "t", TargetRow: Row{Status: "open", Fields: map[string]any{"x": 2}}}, // False
		},
	}}
	if got, err := cat.EvalPredicateWithFacts("t", pAny, Row{Status: "open"}, mixedFacts); err != nil || got != Unknown {
		t.Fatalf("any(U, F) = (%s, %v), want unknown", got, err)
	}
	pAll := pAny
	pAll.Quantifier = QuantifierAll
	if got, err := cat.EvalPredicateWithFacts("t", pAll, Row{Status: "open"}, mixedFacts); err != nil || got != False {
		t.Fatalf("all(U, F) = (%s, %v), want false", got, err)
	}

	// Missing satisfied / evidence observations -> errors.
	if _, err := cat.EvalPredicateWithFacts("t", Predicate{Op: OpSatisfied, Relation: "dep"}, Row{Status: "open"}, &Facts{}); err == nil {
		t.Fatal("expected error for missing satisfied observation")
	}
	if _, err := cat.EvalPredicateWithFacts("t", Predicate{Op: OpEvidence, Kinds: []string{"ci"}}, Row{Status: "open"}, &Facts{}); err == nil {
		t.Fatal("expected error for missing evidence observation")
	}
	// Short-circuit must NOT hide missing observation in all_of / any_of!
	shortCircuit := Predicate{
		Op: OpAllOf,
		Args: []Predicate{
			{Op: OpFieldEquals, Path: "fields.y", Value: json.RawMessage("999")}, // False via default 5
			{Op: OpEvidence, Kinds: []string{"ci"}},                              // Missing!
		},
	}
	if _, err := cat.EvalPredicateWithFacts("t", shortCircuit, Row{Status: "open"}, &Facts{}); err == nil {
		t.Fatal("all_of masked missing observation in second branch")
	}
}

func TestCompileGRefusalsAndStrictGOnlyBoundary(t *testing.T) {
	base := `{"format":"plug.ontology/2","statuses":{"s":{"name":"S"}},"workflows":{"w":{"statuses":["s"],"initial":"s"}},"types":{"t":{"name":"T","workflow":"w"}}}`
	cases := []struct {
		name string
		raw  string
		code string
	}{
		{"author compatibility", strings.Replace(base, `"format":`, `"compatibility":{},"format":`, 1), CodeUnsupported},
		{"principal_types", strings.Replace(base, `"format":`, `"principal_types":{},"format":`, 1), CodeUnsupported},
		{"principal_relations", strings.Replace(base, `"format":`, `"principal_relations":{},"format":`, 1), CodeUnsupported},
		{"attestation_policies", strings.Replace(base, `"format":`, `"attestation_policies":{},"format":`, 1), CodeUnsupported},
		{"type attestation_policy", strings.Replace(base, `"workflow":"w"`, `"workflow":"w","attestation_policy":"p"`, 1), CodeUnsupported},
		{"action obligation", `{"format":"plug.ontology/2","statuses":{"a":{"name":"A"},"b":{"name":"B"}},"workflows":{"w":{"statuses":["a","b"],"initial":"a","actions":{"go":{"targets":["b"],"default":"b","obligation":{"policy":"p","gate":{"self":true}}}}}},"types":{"t":{"name":"T","workflow":"w"}}}`, CodeUnsupported},
		{"quorum_met op", strings.Replace(base, `"format":`, `"guards":{"g":{"op":"quorum_met"}},"format":`, 1), CodeUnsupported},
		{"raw not_template", strings.Replace(base, `"format":`, `"guards":{"g":{"op":"not_template"}},"format":`, 1), CodeUnsupported},
		{"raw no_open_children", strings.Replace(base, `"format":`, `"guards":{"g":{"op":"no_open_children"}},"format":`, 1), CodeUnsupported},
		{"raw no_open_blockers", strings.Replace(base, `"format":`, `"guards":{"g":{"op":"no_open_blockers"}},"format":`, 1), CodeUnsupported},
		{"scope status_categories", strings.Replace(base, `"format":`, `"scope_types":{"sc":{"node_type":"t","active":{"status_categories":["unstarted"]}}},"format":`, 1), CodeUnsupported},
		{"scope missing status_in", strings.Replace(base, `"format":`, `"scope_types":{"sc":{"node_type":"t","active":{}}},"format":`, 1), CodeMissingMember},
		{"erased archived false", strings.Replace(base, `"name":"S"`, `"name":"S","archived":false`, 1), CodeUnsupported},
		{"erased write ordinary", strings.Replace(base, `"workflow":"w"`, `"workflow":"w","fields":{"f":{"type":"string","write":"ordinary"}}`, 1), CodeUnsupported},
		{"satisfaction cycle", `{"format":"plug.ontology/2","statuses":{"s":{"name":"S"}},"workflows":{"w":{"statuses":["s"],"initial":"s"}},"types":{"t":{"name":"T","workflow":"w"}},"guards":{"ga":{"op":"satisfied","relation":"eb"},"gb":{"op":"satisfied","relation":"ea"}},"edge_kinds":{"ea":{"name":"EA","satisfaction":"ga"},"eb":{"name":"EB","satisfaction":"gb"}}}`, CodeInvalidValue},
		{"list consumer action", `{"format":"plug.ontology/2","statuses":{"a":{"name":"A"},"b":{"name":"B"}},"workflows":{"w":{"statuses":["a","b"],"initial":"a","actions":{"go":{"targets":["b"],"default":"b"}}}},"types":{"t":{"name":"T","workflow":"w"}},"queues":{"q":{"candidate_types":["t"],"predicate":{"op":"permission"},"consumers":{"list":{"action":"go"}}}}}`, CodeInvalidValue},
		{"duplicate member after unescape", strings.Replace(base, `"format":`, `"f\u006frmat":"plug.ontology/2","format":`, 1), CodeDuplicateMember},
		{"wrong key case", strings.Replace(base, `"format":`, `"Format":`, 1), CodeMissingMember},
		{"unknown top member", strings.Replace(base, `"format":`, `"flags":{},"format":`, 1), CodeUnknownMember},
		{"null scope_types map", strings.Replace(base, `"format":`, `"scope_types":null,"format":`, 1), CodeInvalidValue},
		{"wrong json type for status name", strings.Replace(base, `"name":"S"`, `"name":true`, 1), CodeInvalidValue},
		{"dangling target guard", `{"format":"plug.ontology/2","statuses":{"s":{"name":"S"}},"workflows":{"w":{"statuses":["s"],"initial":"s","target_guards":[{"to":"s","guards":["missing"]}]}},"types":{"t":{"name":"T","workflow":"w"}}}`, CodeUnknownReference},
		{"invalid action default", `{"format":"plug.ontology/2","statuses":{"a":{"name":"A"},"b":{"name":"B"}},"workflows":{"w":{"statuses":["a","b"],"initial":"a","actions":{"go":{"targets":["b"],"default":"a"}}}},"types":{"t":{"name":"T","workflow":"w"}}}`, CodeInvalidValue},
		{"too deep document", strings.Replace(base, `"format":`, `"bad":`+strings.Repeat("[", MaxDocumentDepth+1)+"0"+strings.Repeat("]", MaxDocumentDepth+1)+`,"format":`, 1), CodeBudget},
		{"predicate depth budget", strings.Replace(base, `"format":`, `"guards":{"g":`+strings.Repeat(`{"op":"not","arg":`, MaxPredicateDepth)+`{"op":"permission"}`+strings.Repeat("}", MaxPredicateDepth)+`},"format":`, 1), CodeBudget},
		{"predicate node budget", strings.Replace(base, `"format":`, `"guards":{"g":{"op":"all_of","args":[`+strings.Repeat(`{"op":"permission"},`, MaxPredicateNodes)+`{"op":"permission"}]}},"format":`, 1), CodeBudget},
		{"unpaired surrogate", strings.Replace(base, `"S"`, `"\ud800"`, 1), CodeSyntax},
		{"trailing token", base + "{}", CodeSyntax},
		{"oversize", base + strings.Repeat(" ", MaxDocumentBytes), CodeBudget},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := CompileG([]byte(tc.raw))
			pe := planErrorOf(t, err)
			if pe.Code != tc.code {
				t.Fatalf("got code %s (%v), want %s", pe.Code, pe, tc.code)
			}
		})
	}

	// Verify renamed bare 1-state workflow (folio/cataloging/available) also compiles cleanly.
	renamed := `{"format":"plug.ontology/2","statuses":{"available":{"name":"Available"}},"types":{"folio":{"name":"Folio","workflow":"cataloging"}},"workflows":{"cataloging":{"statuses":["available"],"initial":"available"}}}`
	cat := compileGOK(t, renamed)
	if res, err := cat.ResolveMethod("folio", "node.create", nil); err != nil || res.Target != "available" {
		t.Fatalf("renamed minimal node.create = (%+v, %v)", res, err)
	}
	// Verify CompileGWithCompatibility rejects nil or invalid compatibility.
	if _, err := CompileGWithCompatibility([]byte(base), nil); err == nil {
		t.Fatal("CompileGWithCompatibility accepted nil compat")
	}
	if _, err := CompileGWithCompatibility([]byte(base), &Compatibility{SourceEdition: "Z9", FieldEpoch: "marked"}); err == nil {
		t.Fatal("CompileGWithCompatibility accepted bad source_edition")
	}
}

func TestCompileEnvelopeGAndOverlayMerging(t *testing.T) {
	envJSON := `{
		"format": "plug.ontology/2",
		"base": {
			"format": "plug.ontology/2",
			"allocator": {"default_prefix": "pl-", "id_shape": "hex-counter", "id_min_length": 10, "prefix_resolver": "global-default"},
			"statuses": {"open": {"name": "Open"}, "done": {"name": "Done"}},
			"workflows": {"w": {"statuses": ["open", "done"], "initial": "open"}},
			"types": {"item": {"name": "Item", "workflow": "w"}}
		},
		"overlays": {
			"project/0000000001": {
				"statuses": {"review": {"name": "Review"}},
				"workflows": {"w": {"statuses": ["open", "review", "done"], "initial": "open"}}
			}
		}
	}`
	env, err := CompileEnvelopeG([]byte(envJSON))
	if err != nil {
		t.Fatalf("CompileEnvelopeG failed: %v", err)
	}
	if env.DeclarationDigest == "" || env.CompilationDigest == "" || env.DeclarationDigest == env.CompilationDigest {
		t.Fatalf("expected distinct digests: decl=%s comp=%s", env.DeclarationDigest, env.CompilationDigest)
	}
	if got := env.EffectiveForScope("project/0000000001"); got == env.Base || len(got.Workflows["w"].Statuses) != 3 {
		t.Fatalf("overlay not applied: %+v", got.Workflows["w"].Statuses)
	}
	if got := env.EffectiveForScope("project/unknown"); got != env.Base {
		t.Fatal("unknown scope did not fall back to base")
	}
	if !reflect.DeepEqual(env.EffectiveDigests[""], env.Base.CompilationDigest) ||
		!reflect.DeepEqual(env.EffectiveDigests["project/0000000001"], env.Overlays["project/0000000001"].CompilationDigest) {
		t.Fatalf("EffectiveDigests mismatch: %+v", env.EffectiveDigests)
	}

	// Overlay with allocator must refuse!
	badAlloc := strings.Replace(envJSON, `"statuses": {"review"`, `"allocator": {"default_prefix": null, "id_shape": "hex-counter", "id_min_length": 10, "prefix_resolver": "global-default"}, "statuses": {"review"`, 1)
	if _, err := CompileEnvelopeG([]byte(badAlloc)); err == nil {
		t.Fatal("accepted allocator inside overlay")
	}
	// Overlay archiving unknown base status must refuse!
	badArchive := strings.Replace(envJSON, `"statuses": {"review": {"name": "Review"}}`, `"statuses": {"nonexistent": {"name": "X", "archived": true}}`, 1)
	if _, err := CompileEnvelopeG([]byte(badArchive)); err == nil {
		t.Fatal("accepted overlay archiving non-base key")
	}
}

func intPtr(v int) *int { return &v }
