package edition2

import (
	"encoding/json"
	"fmt"
	"runtime"
	"strings"
	"testing"
)

type document func(t *testing.T) []byte

// edited mutates the decoded V1 document; the re-encoding sorts members.
func edited(edit func(doc map[string]any)) document {
	return func(t *testing.T) []byte {
		doc := v1Map(t)
		edit(doc)
		return encode(t, doc)
	}
}

// replaced edits the V1 document text once, keeping its exact spelling.
func replaced(old, replacement string) document {
	return func(t *testing.T) []byte {
		source := string(V1ExtensionDocument())
		if !strings.Contains(source, old) {
			t.Fatalf("the V1 document has no %q", old)
		}
		return []byte(strings.Replace(source, old, replacement, 1))
	}
}

func raw(text string) document { return func(*testing.T) []byte { return []byte(text) } }

// jsonEscaped spells every character of the ASCII string s as a JSON \uXXXX
// escape, so a test document carries escapes the decoder must resolve.
func jsonEscaped(s string) string {
	var out strings.Builder
	for _, r := range s {
		fmt.Fprintf(&out, "\\u%04x", r)
	}
	return out.String()
}

func nestedNot(levels int) map[string]any {
	p := map[string]any{"op": "field_present", "path": "fields.approved_text"}
	for range levels {
		p = map[string]any{"op": "not", "arg": p}
	}
	return p
}

func anyOfPresent(args int) map[string]any {
	items := make([]any, args)
	for i := range items {
		items[i] = map[string]any{"op": "field_present", "path": "fields.approved_text"}
	}
	return map[string]any{"op": "any_of", "args": items}
}

func approvalLeaves(count int) []any {
	leaves := make([]any, count)
	for i := range leaves {
		leaves[i] = map[string]any{"id": fmt.Sprintf("approval_%d", i), "min": 1, "statement": "approve",
			"eligible": map[string]any{"principal_types": []any{"human"}}, "collapse_via": "self", "require_presence": true}
	}
	return leaves
}

const (
	deployObligation = "/workflows/shipment/actions/deploy/obligation"
	publishAction    = "/workflows/editorial/actions/publish"
	briefGuard       = "/guards/brief_text_approved"
	approvedField    = "/types/brief/fields/approved_text"
	deployPolicy     = "/attestation_policies/deploy_review"
	humanLeaf        = deployPolicy + "/success/all_of/0"
	verificationLeaf = deployPolicy + "/success/all_of/1"
)

func TestCompileRefusals(t *testing.T) {
	type refusal struct {
		name     string
		document document
		code     string
		path     string
	}
	cases := []refusal{
		// Strict decoding.
		{"empty document", raw(""), CodeSyntax, ""},
		{"whitespace only", raw(" \n\t"), CodeSyntax, ""},
		{"trailing document", func(*testing.T) []byte { return append(V1ExtensionDocument(), "\n{}"...) }, CodeSyntax, ""},
		{"trailing bytes", func(*testing.T) []byte { return append(V1ExtensionDocument(), 'x') }, CodeSyntax, ""},
		{"document is not an object", raw("[]"), CodeInvalidValue, ""},
		{"duplicate member", replaced(`"draft": {"name": "Draft"}`, `"draft": {"name": "Draft", "name": "Draft"}`), CodeDuplicateMember, "/statuses/draft/name"},
		{"duplicate definition key", replaced(`"published": {"name": "Published"},`, `"published": {"name": "Published"}, "published": {"name": "Again"},`), CodeDuplicateMember, "/statuses/published"},
		{"duplicate nested member", replaced(`"on_delete": "restrict"}`, `"on_delete": "restrict", "on_delete": "detach"}`), CodeDuplicateMember, "/edge_kinds/review_gate/on_delete"},
		{"invalid UTF-8", replaced(`"Draft"`, "\"Dr\xffaft\""), CodeSyntax, "/statuses/draft/name"},
		{"unpaired high surrogate", replaced(`"Draft"`, `"Dr\ud800aft"`), CodeSyntax, "/statuses/draft/name"},
		{"unpaired low surrogate", replaced(`"Draft"`, `"Dr\udc00aft"`), CodeSyntax, "/statuses/draft/name"},
		{"control character", replaced(`"Draft"`, "\"Dr\x01aft\""), CodeSyntax, "/statuses/draft/name"},
		{"invalid number", replaced(`"min": 1, "statement": "approve"`, `"min": 01, "statement": "approve"`), CodeSyntax, humanLeaf},
		{"byte budget", func(*testing.T) []byte {
			return append(V1ExtensionDocument(), strings.Repeat(" ", MaxDocumentBytes)...)
		}, CodeBudget, ""},
		{"depth budget", replaced(`"name": "Draft"`, `"name": `+strings.Repeat("[", 22)+strings.Repeat("]", 22)), CodeBudget, "/statuses/draft/name" + strings.Repeat("/0", 21)},
		{"deepest admitted nesting", replaced(`"name": "Draft"`, `"name": `+strings.Repeat("[", 21)+strings.Repeat("]", 21)), CodeInvalidValue, "/statuses/draft/name"},
		{"null", replaced(`"name": "Draft"`, `"name": null`), CodeInvalidValue, "/statuses/draft/name"},

		// Document members.
		{"missing format", edited(func(d map[string]any) { delete(d, "format") }), CodeMissingMember, "/format"},
		{"other edition", replaced(`"plug.ontology/2"`, `"plug.ontology/1"`), CodeInvalidFormat, "/format"},
		{"other edition precedes unknown members", edited(func(d map[string]any) { d["format"], d["colour"] = "plug.ontology/1", "red" }), CodeInvalidFormat, "/format"},
		{"format not a string", edited(func(d map[string]any) { d["format"] = 2 }), CodeInvalidValue, "/format"},
		{"null format", replaced(`"format": "plug.ontology/2"`, `"format": null`), CodeInvalidValue, "/format"},
		{"other top-level member", edited(func(d map[string]any) { d["colour"] = "red" }), CodeUnsupported, "/colour"},
		{"missing statuses", edited(func(d map[string]any) { delete(d, "statuses") }), CodeMissingMember, "/statuses"},
		{"missing types", edited(func(d map[string]any) { delete(d, "types") }), CodeMissingMember, "/types"},

		// Statuses.
		{"status without name", edited(func(d map[string]any) { at(d, "statuses")["draft"] = map[string]any{} }), CodeMissingMember, "/statuses/draft/name"},
		{"empty status name", edited(func(d map[string]any) { at(d, "statuses", "draft")["name"] = "" }), CodeInvalidValue, "/statuses/draft/name"},
		{"archived status", edited(func(d map[string]any) { at(d, "statuses", "draft")["archived"] = true }), CodeUnsupported, "/statuses/draft/archived"},
		{"archived not a boolean", edited(func(d map[string]any) { at(d, "statuses", "draft")["archived"] = "no" }), CodeInvalidValue, "/statuses/draft/archived"},
		{"noncanonical key", edited(func(d map[string]any) { at(d, "statuses")["Draft"] = map[string]any{"name": "Draft"} }), CodeInvalidValue, "/statuses/Draft"},

		// Workflows and actions.
		{"empty workflow statuses", edited(func(d map[string]any) { at(d, "workflows", "editorial")["statuses"] = []any{} }), CodeInvalidValue, "/workflows/editorial/statuses"},
		{"duplicate workflow status", edited(func(d map[string]any) {
			at(d, "workflows", "editorial")["statuses"] = []any{"draft", "published", "draft"}
		}), CodeInvalidValue, "/workflows/editorial/statuses/2"},
		{"undeclared workflow status", edited(func(d map[string]any) {
			at(d, "workflows", "editorial")["statuses"] = []any{"draft", "published", "limbo"}
		}), CodeUnknownReference, "/workflows/editorial/statuses/2"},
		{"initial outside workflow", edited(func(d map[string]any) { at(d, "workflows", "editorial")["initial"] = "staged" }), CodeUnknownReference, "/workflows/editorial/initial"},
		{"state set outside workflow", edited(func(d map[string]any) {
			at(d, "workflows", "editorial")["state_sets"] = map[string]any{"open": []any{"staged"}}
		}), CodeUnknownReference, "/workflows/editorial/state_sets/open/0"},
		{"action without targets", edited(func(d map[string]any) { delete(at(d, "workflows", "editorial", "actions", "publish"), "targets") }), CodeMissingMember, publishAction + "/targets"},
		{"target outside workflow", edited(func(d map[string]any) {
			publish := at(d, "workflows", "editorial", "actions", "publish")
			publish["targets"], publish["default"] = []any{"staged"}, "staged"
		}), CodeUnknownReference, publishAction + "/targets/0"},
		{"default outside targets", edited(func(d map[string]any) { at(d, "workflows", "editorial", "actions", "publish")["default"] = "draft" }), CodeInvalidValue, publishAction + "/default"},
		{"empty from", edited(func(d map[string]any) { at(d, "workflows", "editorial", "actions", "publish")["from"] = []any{} }), CodeInvalidValue, publishAction + "/from"},
		{"undeclared guard", edited(func(d map[string]any) {
			at(d, "workflows", "editorial", "actions", "publish")["guards"] = []any{"nope"}
		}), CodeUnknownReference, publishAction + "/guards/0"},
		{"action effects", edited(func(d map[string]any) { at(d, "workflows", "editorial", "actions", "publish")["effects"] = []any{} }), CodeUnsupported, publishAction + "/effects"},

		// Guards.
		{"unsupported op", edited(func(d map[string]any) { at(d, "guards", "brief_text_approved")["op"] = "field_in" }), CodeUnsupported, briefGuard + "/op"},
		{"legacy fact op", edited(func(d map[string]any) {
			at(d, "guards")["brief_text_approved"] = map[string]any{"op": "no_open_children"}
		}), CodeUnsupported, briefGuard + "/op"},
		{"unknown predicate member", edited(func(d map[string]any) { at(d, "guards", "brief_text_approved")["values"] = []any{true} }), CodeUnknownMember, briefGuard + "/values"},
		{"predicate without op", edited(func(d map[string]any) { delete(at(d, "guards", "brief_text_approved"), "op") }), CodeMissingMember, briefGuard + "/op"},
		{"core path", edited(func(d map[string]any) { at(d, "guards", "brief_text_approved")["path"] = "status" }), CodeUnsupported, briefGuard + "/path"},
		{"undeclared field path", edited(func(d map[string]any) { at(d, "guards", "brief_text_approved")["path"] = "fields.missing" }), CodeUnknownReference, briefGuard + "/path"},
		{"field missing on a second subject type", edited(func(d map[string]any) {
			at(d, "types")["memo"] = map[string]any{"name": "Memo", "workflow": "editorial"}
		}), CodeUnknownReference, briefGuard + "/path"},
		{"state set resolving to different statuses", edited(func(d map[string]any) {
			at(d, "workflows", "editorial")["state_sets"] = map[string]any{"open": []any{"draft"}}
			at(d, "workflows", "shipment")["state_sets"] = map[string]any{"open": []any{"staged"}}
			at(d, "guards")["is_open"] = map[string]any{"op": "status_in", "set": "open"}
			at(d, "workflows", "editorial", "actions", "publish")["guards"] = []any{"is_open"}
			at(d, "workflows", "shipment", "actions", "deploy")["guards"] = []any{"is_open"}
		}), CodeInvalidValue, "/guards/is_open/set"},
		{"nested state set link", edited(func(d map[string]any) {
			at(d, "guards")["brief_text_approved"] = map[string]any{"op": "all_of", "args": []any{
				map[string]any{"op": "field_present", "path": "fields.approved_text"},
				map[string]any{"op": "not", "arg": map[string]any{"op": "status_in", "set": "closed"}},
			}}
		}), CodeUnknownReference, briefGuard + "/args/1/arg/set"},
		{"operand of another type", edited(func(d map[string]any) { at(d, "guards", "brief_text_approved")["value"] = "yes" }), CodeInvalidValue, briefGuard + "/value"},
		{"compound operand", edited(func(d map[string]any) { at(d, "guards", "brief_text_approved")["value"] = []any{true} }), CodeUnsupported, briefGuard + "/value"},
		{"null operand", edited(func(d map[string]any) { at(d, "guards", "brief_text_approved")["value"] = nil }), CodeInvalidValue, briefGuard + "/value"},
		{"unknown state set", edited(func(d map[string]any) {
			at(d, "guards")["brief_text_approved"] = map[string]any{"op": "status_in", "set": "open"}
		}), CodeUnknownReference, briefGuard + "/set"},
		{"empty all_of", edited(func(d map[string]any) {
			at(d, "guards")["brief_text_approved"] = map[string]any{"op": "all_of", "args": []any{}}
		}), CodeInvalidValue, briefGuard + "/args"},
		{"predicate depth budget", edited(func(d map[string]any) { at(d, "guards")["brief_text_approved"] = nestedNot(MaxPredicateDepth) }), CodeBudget, briefGuard + strings.Repeat("/arg", MaxPredicateDepth)},
		{"predicate node budget", edited(func(d map[string]any) { at(d, "guards")["brief_text_approved"] = anyOfPresent(MaxPredicateNodes) }), CodeBudget, briefGuard + "/args/63"},

		// Types and fields.
		{"unknown type member", edited(func(d map[string]any) { at(d, "types", "release")["colour"] = "red" }), CodeUnknownMember, "/types/release/colour"},
		{"type without name", edited(func(d map[string]any) { delete(at(d, "types", "brief"), "name") }), CodeMissingMember, "/types/brief/name"},
		{"type ready_order", edited(func(d map[string]any) { at(d, "types", "brief")["ready_order"] = []any{} }), CodeUnsupported, "/types/brief/ready_order"},
		{"undeclared workflow", edited(func(d map[string]any) { at(d, "types", "brief")["workflow"] = "nope" }), CodeUnknownReference, "/types/brief/workflow"},
		{"undeclared attestation policy", edited(func(d map[string]any) { at(d, "types", "review")["attestation_policy"] = "nope" }), CodeUnknownReference, "/types/review/attestation_policy"},
		{"unsupported field kind", edited(func(d map[string]any) { at(d, "types", "brief", "fields", "approved_text")["type"] = "number" }), CodeUnsupported, approvedField + "/type"},
		{"unsupported write class", edited(func(d map[string]any) { at(d, "types", "brief", "fields", "approved_text")["write"] = "immutable" }), CodeUnsupported, approvedField + "/write"},
		{"unknown write class", edited(func(d map[string]any) { at(d, "types", "brief", "fields", "approved_text")["write"] = "anyone" }), CodeInvalidValue, approvedField + "/write"},
		{"enum without values", edited(func(d map[string]any) { at(d, "types", "brief", "fields", "approved_text")["type"] = "enum" }), CodeMissingMember, approvedField + "/values"},
		{"values on a boolean", edited(func(d map[string]any) { at(d, "types", "brief", "fields", "approved_text")["values"] = []any{"yes"} }), CodeInvalidValue, approvedField + "/values"},
		{"invalid default", edited(func(d map[string]any) { at(d, "types", "brief", "fields", "approved_text")["default"] = "yes" }), CodeInvalidValue, approvedField + "/default"},
		{"array default", edited(func(d map[string]any) { at(d, "types", "brief", "fields", "approved_text")["default"] = []any{true} }), CodeInvalidValue, approvedField + "/default"},
		{"object default", edited(func(d map[string]any) {
			at(d, "types", "brief", "fields", "approved_text")["default"] = map[string]any{"value": true}
		}), CodeInvalidValue, approvedField + "/default"},
		{"null default", edited(func(d map[string]any) { at(d, "types", "brief", "fields", "approved_text")["default"] = nil }), CodeInvalidValue, approvedField + "/default"},
		{"unsupported field member", edited(func(d map[string]any) { at(d, "types", "brief", "fields", "approved_text")["minimum"] = 0 }), CodeUnsupported, approvedField + "/minimum"},
		{"required protected field without default", edited(func(d map[string]any) {
			at(d, "types", "brief", "fields")["approved_text"] = map[string]any{"type": "boolean", "write": "protected", "required": true}
		}), CodeInvalidValue, approvedField + "/required"},

		// Edge kinds.
		{"undeclared edge endpoint", edited(func(d map[string]any) { at(d, "edge_kinds", "review_gate")["target_types"] = []any{"review", "audit"} }), CodeUnknownReference, "/edge_kinds/review_gate/target_types/1"},
		{"edge hierarchy", edited(func(d map[string]any) { at(d, "edge_kinds", "review_gate")["hierarchy"] = "dag" }), CodeUnsupported, "/edge_kinds/review_gate/hierarchy"},
		{"unknown target arm", edited(func(d map[string]any) { at(d, "edge_kinds", "review_gate")["target_arms"] = []any{"remote"} }), CodeInvalidValue, "/edge_kinds/review_gate/target_arms/0"},
		{"unknown on_delete", edited(func(d map[string]any) { at(d, "edge_kinds", "review_gate")["on_delete"] = "cascade" }), CodeInvalidValue, "/edge_kinds/review_gate/on_delete"},
		{"edge without on_delete", edited(func(d map[string]any) { delete(at(d, "edge_kinds", "review_gate"), "on_delete") }), CodeMissingMember, "/edge_kinds/review_gate/on_delete"},

		// Obligations.
		{"undeclared obligation policy", edited(func(d map[string]any) {
			at(d, "workflows", "shipment", "actions", "deploy", "obligation")["policy"] = "nope"
		}), CodeUnknownReference, deployObligation + "/policy"},
		{"undeclared relation", edited(func(d map[string]any) {
			at(d, "workflows", "shipment", "actions", "deploy", "obligation", "gate")["relation"] = "nope"
		}), CodeUnknownReference, deployObligation + "/gate/relation"},
		{"relation with two target types", edited(func(d map[string]any) {
			at(d, "types")["audit"] = map[string]any{"name": "Audit", "workflow": "assessment", "attestation_policy": "deploy_review"}
			at(d, "edge_kinds", "review_gate")["target_types"] = []any{"review", "audit"}
		}), CodeInvalidValue, deployObligation + "/gate/relation"},
		{"relation that detaches", edited(func(d map[string]any) { at(d, "edge_kinds", "review_gate")["on_delete"] = "detach" }), CodeInvalidValue, deployObligation + "/gate/relation"},
		{"relation with external arm", edited(func(d map[string]any) {
			at(d, "edge_kinds", "review_gate")["target_arms"] = []any{"local", "external"}
		}), CodeInvalidValue, deployObligation + "/gate/relation"},
		{"relation without the subject source", edited(func(d map[string]any) { at(d, "edge_kinds", "review_gate")["source_types"] = []any{"brief"} }), CodeInvalidValue, deployObligation + "/gate/relation"},
		{"gate type without the policy", edited(func(d map[string]any) { delete(at(d, "types", "review"), "attestation_policy") }), CodeInvalidValue, deployObligation + "/policy"},
		{"gate type with a required field and no default", edited(func(d map[string]any) {
			at(d, "types", "review")["fields"] = map[string]any{"note": map[string]any{"type": "string", "required": true}}
		}), CodeInvalidValue, deployObligation + "/gate/relation"},
		{"recursive gate construction", edited(func(d map[string]any) {
			at(d, "edge_kinds", "review_gate")["source_types"] = []any{"release", "review"}
			at(d, "workflows", "assessment", "actions")["escalate"] = map[string]any{"from": []any{"pending"}, "targets": []any{"declined"}, "default": "declined",
				"obligation": map[string]any{"policy": "deploy_review", "gate": map[string]any{"relation": "review_gate"}}}
		}), CodeInvalidValue, "/workflows/assessment/actions/escalate/obligation/gate/relation"},
		{"relation gating two actions", edited(func(d map[string]any) {
			at(d, "workflows", "shipment", "actions")["redeploy"] = map[string]any{"from": []any{"shipped"}, "targets": []any{"staged"}, "default": "staged",
				"obligation": map[string]any{"policy": "deploy_review", "gate": map[string]any{"relation": "review_gate"}}}
		}), CodeInvalidValue, "/workflows/shipment/actions/redeploy/obligation/gate/relation"},
		{"gate self false", edited(func(d map[string]any) {
			at(d, "workflows", "shipment", "actions", "deploy", "obligation")["gate"] = map[string]any{"self": false}
		}), CodeInvalidValue, deployObligation + "/gate/self"},
		{"gate with self and relation", edited(func(d map[string]any) {
			at(d, "workflows", "shipment", "actions", "deploy", "obligation", "gate")["self"] = true
		}), CodeInvalidValue, deployObligation + "/gate"},
		{"empty gate", edited(func(d map[string]any) {
			at(d, "workflows", "shipment", "actions", "deploy", "obligation")["gate"] = map[string]any{}
		}), CodeInvalidValue, deployObligation + "/gate"},
		{"unknown gate member", edited(func(d map[string]any) {
			at(d, "workflows", "shipment", "actions", "deploy", "obligation")["gate"] = map[string]any{"edge": "review_gate"}
		}), CodeUnknownMember, deployObligation + "/gate/edge"},
		// The self arm decodes but is outside the V1 subset (V1 seals relation
		// gates only): a self gate naming a declared policy refuses
		// unsupported at its self member, before its subject count and policy
		// binding are checked.
		{"self gate on a subject without the policy", edited(func(d map[string]any) {
			at(d, "workflows", "shipment", "actions", "deploy", "obligation")["gate"] = map[string]any{"self": true}
		}), CodeUnsupported, deployObligation + "/gate/self"},
		{"self gate with two subject types", edited(func(d map[string]any) {
			at(d, "workflows", "shipment", "actions", "deploy", "obligation")["gate"] = map[string]any{"self": true}
			at(d, "types")["hotfix"] = map[string]any{"name": "Hotfix", "workflow": "shipment"}
		}), CodeUnsupported, deployObligation + "/gate/self"},
		{"workload field not create_only", edited(func(d map[string]any) {
			delete(at(d, "types", "release", "fields", "artifact_digest"), "write")
		}), CodeInvalidValue, deployObligation + "/workload_fields/0"},
		{"workload field not required", edited(func(d map[string]any) {
			delete(at(d, "types", "release", "fields", "artifact_digest"), "required")
		}), CodeInvalidValue, deployObligation + "/workload_fields/0"},
		{"undeclared workload field", edited(func(d map[string]any) {
			at(d, "workflows", "shipment", "actions", "deploy", "obligation")["workload_fields"] = []any{"nope"}
		}), CodeUnknownReference, deployObligation + "/workload_fields/0"},

		// Attestation policies.
		{"distinct duties", edited(func(d map[string]any) { at(d, "attestation_policies", "deploy_review")["distinct_duties"] = []any{} }), CodeUnsupported, deployPolicy + "/distinct_duties"},
		{"timeout", edited(func(d map[string]any) { at(d, "attestation_policies", "deploy_review")["timeout"] = map[string]any{} }), CodeUnsupported, deployPolicy + "/timeout"},
		{"outcome outside the gate workflow", edited(func(d map[string]any) { at(d, "attestation_policies", "deploy_review")["on_success"] = "deploy" }), CodeInvalidValue, "/types/review/attestation_policy"},
		{"outcome with an obligation", edited(func(d map[string]any) {
			at(d, "workflows", "assessment", "actions", "authorize_release")["obligation"] = map[string]any{"policy": "deploy_review", "gate": map[string]any{"self": true}}
		}), CodeInvalidValue, "/types/review/attestation_policy"},
		{"failure without on_failure", edited(func(d map[string]any) { delete(at(d, "attestation_policies", "deploy_review"), "on_failure") }), CodeUnsupported, deployPolicy + "/failure"},
		{"unknown disclosure", edited(func(d map[string]any) { at(d, "attestation_policies", "deploy_review")["disclosure"] = "public" }), CodeInvalidValue, deployPolicy + "/disclosure"},
		{"unknown visibility", edited(func(d map[string]any) {
			at(d, "attestation_policies", "deploy_review", "statements", "approve")["visibility"] = "public"
		}), CodeInvalidValue, deployPolicy + "/statements/approve/visibility"},
		{"no issuers", edited(func(d map[string]any) {
			at(d, "attestation_policies", "deploy_review", "statements", "approve")["issuers"] = []any{}
		}), CodeInvalidValue, deployPolicy + "/statements/approve/issuers"},
		{"statement without evidence kinds", edited(func(d map[string]any) {
			delete(at(d, "attestation_policies", "deploy_review", "statements", "approve"), "evidence_kinds")
		}), CodeMissingMember, deployPolicy + "/statements/approve/evidence_kinds"},
		{"empty all_of rule", edited(func(d map[string]any) { at(d, "attestation_policies", "deploy_review", "success")["all_of"] = []any{} }), CodeInvalidValue, deployPolicy + "/success/all_of"},
		{"rule that is not a leaf", edited(func(d map[string]any) {
			at(d, "attestation_policies", "deploy_review")["failure"] = map[string]any{"min": 1}
		}), CodeInvalidValue, deployPolicy + "/failure"},
		{"nested rule tree", edited(func(d map[string]any) {
			at(d, "attestation_policies", "deploy_review", "success")["all_of"].([]any)[0] = map[string]any{"any_of": approvalLeaves(1)}
		}), CodeUnsupported, humanLeaf},
		{"leaf budget", edited(func(d map[string]any) {
			at(d, "attestation_policies", "deploy_review", "success")["all_of"] = approvalLeaves(MaxPolicyLeaves + 1)
		}), CodeBudget, deployPolicy + "/success/all_of/32"},
		{"undeclared statement", edited(func(d map[string]any) { v1Leaf(d, 0)["statement"] = "nope" }), CodeUnknownReference, humanLeaf + "/statement"},
		{"duplicate leaf id", edited(func(d map[string]any) {
			at(d, "attestation_policies", "deploy_review", "failure")["id"] = "human_approval"
		}), CodeInvalidValue, deployPolicy + "/failure/id"},
		{"min zero", edited(func(d map[string]any) { v1Leaf(d, 0)["min"] = 0 }), CodeInvalidValue, humanLeaf + "/min"},
		{"min over the budget", edited(func(d map[string]any) { v1Leaf(d, 0)["min"] = MaxLeafMin + 1 }), CodeInvalidValue, humanLeaf + "/min"},
		{"fractional min", edited(func(d map[string]any) { v1Leaf(d, 0)["min"] = json.Number("1.5") }), CodeInvalidValue, humanLeaf + "/min"},
		{"string min", edited(func(d map[string]any) { v1Leaf(d, 0)["min"] = "1" }), CodeInvalidValue, humanLeaf + "/min"},
		{"relation collapse", edited(func(d map[string]any) {
			v1Leaf(d, 0)["collapse_via"] = map[string]any{"relation": "sponsored_by", "terminal_type": "human", "max_depth": 1}
		}), CodeUnsupported, humanLeaf + "/collapse_via"},
		{"named collapse", edited(func(d map[string]any) { v1Leaf(d, 0)["collapse_via"] = "sponsor" }), CodeUnsupported, humanLeaf + "/collapse_via"},
		{"actor exclusion key", edited(func(d map[string]any) {
			v1Leaf(d, 0)["exclude"] = []any{map[string]any{"duty": "guarded_subject_author", "key": "actor"}}
		}), CodeUnsupported, humanLeaf + "/exclude/0/key"},
		{"other duty", edited(func(d map[string]any) {
			v1Leaf(d, 0)["exclude"] = []any{map[string]any{"duty": "release_manager", "key": "person_or_issuing_user_sponsor"}}
		}), CodeUnsupported, humanLeaf + "/exclude/0/duty"},
		{"leaf time to live", edited(func(d map[string]any) { v1Leaf(d, 0)["ttl"] = 60 }), CodeUnknownMember, humanLeaf + "/ttl"},
		{"leaf without require_presence", edited(func(d map[string]any) { delete(v1Leaf(d, 1), "require_presence") }), CodeMissingMember, verificationLeaf + "/require_presence"},
		{"mixed presence over one statement", edited(func(d map[string]any) {
			leaf := v1Leaf(d, 1)
			leaf["statement"], leaf["eligible"] = "approve", map[string]any{"principal_types": []any{"ci_verifier", "human"}}
		}), CodeInvalidValue, verificationLeaf},
		{"no principal types", edited(func(d map[string]any) { at(v1Leaf(d, 0), "eligible")["principal_types"] = []any{} }), CodeInvalidValue, humanLeaf + "/eligible/principal_types"},
		{"empty protected_field", edited(func(d map[string]any) { at(v1Leaf(d, 0), "eligible")["protected_field"] = map[string]any{} }), CodeInvalidValue, humanLeaf + "/eligible/protected_field"},
		{"boolean protected_field literal", edited(func(d map[string]any) {
			at(v1Leaf(d, 0), "eligible")["protected_field"] = map[string]any{"employment": true}
		}), CodeUnsupported, humanLeaf + "/eligible/protected_field/employment"},
		{"member_of key ref", edited(func(d map[string]any) {
			at(v1Leaf(d, 1), "eligible")["member_of"] = map[string]any{"key": "release_team"}
		}), CodeInvalidValue, verificationLeaf + "/eligible/member_of/key"},
		{"member_of other branch", edited(func(d map[string]any) {
			at(v1Leaf(d, 1), "eligible")["member_of"] = map[string]any{"id": "0000000001", "branch": 1}
		}), CodeInvalidValue, verificationLeaf + "/eligible/member_of"},
		{"member_of empty id", edited(func(d map[string]any) { at(v1Leaf(d, 1), "eligible")["member_of"] = map[string]any{"id": ""} }), CodeInvalidValue, verificationLeaf + "/eligible/member_of/id"},
		{"member_of unknown member", edited(func(d map[string]any) {
			at(v1Leaf(d, 1), "eligible")["member_of"] = map[string]any{"id": "0000000001", "kind": "team"}
		}), CodeUnknownMember, verificationLeaf + "/eligible/member_of/kind"},

		// Explicit presence the compiled form would erase: each of these
		// compiles exactly like the omitted member, so it is unsupported.
		{"explicit archived false", edited(func(d map[string]any) { at(d, "statuses", "draft")["archived"] = false }), CodeUnsupported, "/statuses/draft/archived"},
		{"explicit empty state_sets", edited(func(d map[string]any) { at(d, "workflows", "editorial")["state_sets"] = map[string]any{} }), CodeUnsupported, "/workflows/editorial/state_sets"},
		{"explicit empty actions", edited(func(d map[string]any) { at(d, "workflows", "editorial")["actions"] = map[string]any{} }), CodeUnsupported, "/workflows/editorial/actions"},
		{"explicit empty action guards", edited(func(d map[string]any) { at(d, "workflows", "editorial", "actions", "publish")["guards"] = []any{} }), CodeUnsupported, publishAction + "/guards"},
		{"explicit empty workload_fields", edited(func(d map[string]any) {
			at(d, "workflows", "shipment", "actions", "deploy", "obligation")["workload_fields"] = []any{}
		}), CodeUnsupported, deployObligation + "/workload_fields"},
		{"explicit empty fields", edited(func(d map[string]any) { at(d, "types", "review")["fields"] = map[string]any{} }), CodeUnsupported, "/types/review/fields"},
		{"explicit empty guards map", edited(func(d map[string]any) { d["guards"] = map[string]any{} }), CodeUnsupported, "/guards"},
		{"explicit empty edge_kinds map", edited(func(d map[string]any) { d["edge_kinds"] = map[string]any{} }), CodeUnsupported, "/edge_kinds"},
		{"explicit empty attestation_policies map", edited(func(d map[string]any) { d["attestation_policies"] = map[string]any{} }), CodeUnsupported, "/attestation_policies"},
		{"explicit empty exclude", edited(func(d map[string]any) { v1Leaf(d, 1)["exclude"] = []any{} }), CodeUnsupported, verificationLeaf + "/exclude"},
		{"explicit require_live_session false", edited(func(d map[string]any) { v1Leaf(d, 1)["require_live_session"] = false }), CodeUnsupported, verificationLeaf + "/require_live_session"},
		{"explicit required false", edited(func(d map[string]any) { at(d, "types", "brief", "fields", "approved_text")["required"] = false }), CodeUnsupported, approvedField + "/required"},
		{"explicit ordinary write class", edited(func(d map[string]any) { at(d, "types", "brief", "fields", "approved_text")["write"] = "ordinary" }), CodeUnsupported, approvedField + "/write"},
		{"state_sets of another kind", edited(func(d map[string]any) { at(d, "workflows", "editorial")["state_sets"] = []any{} }), CodeInvalidValue, "/workflows/editorial/state_sets"},
		{"exclude of another kind", edited(func(d map[string]any) { v1Leaf(d, 1)["exclude"] = map[string]any{} }), CodeInvalidValue, verificationLeaf + "/exclude"},
	}
	for _, unsupported := range documentShape.unsupported {
		cases = append(cases, refusal{"top-level " + unsupported, edited(func(d map[string]any) { d[unsupported] = map[string]any{} }), CodeUnsupported, "/" + unsupported})
	}
	for _, unsupported := range workflowShape.unsupported {
		cases = append(cases, refusal{"workflow " + unsupported, edited(func(d map[string]any) { at(d, "workflows", "editorial")[unsupported] = false }), CodeUnsupported, "/workflows/editorial/" + unsupported})
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			catalog, err := Compile(c.document(t))
			if catalog != nil {
				t.Errorf("a refused document returned a catalog")
			}
			plan := planErrorOf(t, err)
			if plan.Code != c.code || plan.Path != c.path || plan.Message == "" {
				t.Fatalf("refusal = %q at %q (%s), want %q at %q", plan.Code, plan.Path, plan.Message, c.code, c.path)
			}
		})
	}
}

// Member names and definition keys are compared after JSON unescaping, so an
// escaped spelling of a name already present is a duplicate. The refusal
// path is the JSON pointer of the unescaped name.
func TestCompileDetectsDuplicatesAfterUnescaping(t *testing.T) {
	cases := []struct{ name, old, replacement, path string }{
		{"closed member", `"draft": {"name": "Draft"}`, `"draft": {"name": "Draft", "` + jsonEscaped("n") + `ame": "Draft"}`, "/statuses/draft/name"},
		{"fully escaped member first", `"draft": {"name": "Draft"}`, `"draft": {"` + jsonEscaped("name") + `": "Draft", "name": "Draft"}`, "/statuses/draft/name"},
		{"definition key", `"published": {"name": "Published"},`, `"published": {"name": "Published"}, "p` + jsonEscaped("u") + `blished": {"name": "Again"},`, "/statuses/published"},
		{"nested member", `"on_delete": "restrict"}`, `"on_delete": "restrict", "` + jsonEscaped("on_delete") + `": "detach"}`, "/edge_kinds/review_gate/on_delete"},
		{"escaped solidus and pointer escapes", `"published": {"name": "Published"},`, `"x~/y": {"name": "X"}, "x~\/y": {"name": "Y"}, "published": {"name": "Published"},`, "/statuses/x~0~1y"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if !strings.Contains(c.replacement, `\`) {
				t.Fatal("the replacement carries no JSON escape")
			}
			_, err := Compile(replaced(c.old, c.replacement)(t))
			if plan := planErrorOf(t, err); plan.Code != CodeDuplicateMember || plan.Path != c.path {
				t.Fatalf("refusal = %q at %q (%s), want %q at %q", plan.Code, plan.Path, plan.Message, CodeDuplicateMember, c.path)
			}
		})
	}
}

// allocated reports the bytes the heap allocated while f ran.
func allocated(f func()) uint64 {
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	f()
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc
}

// guardFanOut builds a document whose one guard of MaxPredicateNodes nodes is
// referenced by the given number of actions of one workflow and linked for
// the given number of subject types bound to it.
func guardFanOut(actions, types int) []byte {
	var b strings.Builder
	b.WriteString(`{"format":"plug.ontology/2","statuses":{"s":{"name":"S"},"t":{"name":"T"}},"workflows":{"w":{"statuses":["s","t"],"initial":"s","actions":{`)
	for i := range actions {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `"a%d":{"targets":["t"],"default":"t","guards":["g"]}`, i)
	}
	b.WriteString(`}}},"types":{`)
	for i := range types {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `"t%d":{"name":"T","workflow":"w","fields":{"f":{"type":"boolean"}}}`, i)
	}
	b.WriteString(`},"guards":{"g":{"op":"any_of","args":[`)
	for i := range MaxPredicateNodes - 1 {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(`{"op":"field_equals","path":"fields.f","value":true}`)
	}
	b.WriteString(`]}}}`)
	return []byte(b.String())
}

// Memory and work stay bounded for documents that nearly fill the byte
// budget: a long member name above many values is not copied into each
// value's path, and a guard shared by many actions is linked once per
// workflow and subject type. Before these bounds the first document made
// Compile allocate about 1 GB and the second compiled for more than a
// minute; each now needs a few MiB.
func TestCompileMemoryAndWorkStayBounded(t *testing.T) {
	longName := `{"` + strings.Repeat("/", 32000) + `":[` + strings.TrimSuffix(strings.Repeat("0,", 16763), ",") + `]}`
	cases := []struct {
		name     string
		document []byte
		code     string
	}{
		{"long member name above many values", []byte(longName), CodeMissingMember},
		{"guard shared by many actions and subject types", guardFanOut(500, 450), ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if len(c.document) > MaxDocumentBytes || len(c.document) < MaxDocumentBytes*7/8 {
				t.Fatalf("document is %d bytes; it must nearly fill the byte budget", len(c.document))
			}
			var catalog *Catalog
			var err error
			used := allocated(func() { catalog, err = Compile(c.document) })
			switch {
			case c.code != "":
				if plan := planErrorOf(t, err); plan.Code != c.code {
					t.Fatalf("refusal = %v, want %s", plan, c.code)
				}
			case err != nil:
				t.Fatal(err)
			case len(catalog.Types) != 450 || len(catalog.Workflows["w"].Actions) != 500:
				t.Fatalf("compiled %d types and %d actions", len(catalog.Types), len(catalog.Workflows["w"].Actions))
			}
			if used > 64<<20 {
				t.Errorf("Compile allocated %d MiB for a %d byte document", used>>20, len(c.document))
			}
		})
	}
}

// The budgets are inclusive: the largest admitted predicate and policy
// compile.
func TestCompileBudgetBoundaries(t *testing.T) {
	for name, edit := range map[string]func(map[string]any){
		"predicate depth": func(d map[string]any) { at(d, "guards")["brief_text_approved"] = nestedNot(MaxPredicateDepth - 1) },
		"predicate nodes": func(d map[string]any) { at(d, "guards")["brief_text_approved"] = anyOfPresent(MaxPredicateNodes - 1) },
		"policy leaves": func(d map[string]any) {
			at(d, "attestation_policies", "deploy_review", "success")["all_of"] = approvalLeaves(MaxPolicyLeaves - 1)
		},
		"leaf min": func(d map[string]any) { v1Leaf(d, 0)["min"] = MaxLeafMin },
	} {
		t.Run(name, func(t *testing.T) { compileOK(t, edited(edit)(t)) })
	}
	padded := append(V1ExtensionDocument(), strings.Repeat(" ", MaxDocumentBytes-len(V1ExtensionDocument()))...)
	compileOK(t, padded)
}

func TestPlanErrorText(t *testing.T) {
	err := &PlanError{Code: CodeUnknownMember, Path: "/types/release/colour", Message: "type has no member \"colour\""}
	if got := err.Error(); got != `ontology_unknown_member at /types/release/colour: type has no member "colour"` {
		t.Errorf("Error() = %q", got)
	}
	if got := (&PlanError{Code: CodeSyntax, Message: "the document is empty"}).Error(); got != "ontology_syntax: the document is empty" {
		t.Errorf("Error() = %q", got)
	}
}
