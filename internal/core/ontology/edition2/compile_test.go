package edition2

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"reflect"
	"testing"

	"github.com/buildbetter-app/plugs/internal/core/model"
)

// v1Map decodes the V1 extension document for mutation, keeping numbers
// lossless.
func v1Map(t *testing.T) map[string]any {
	t.Helper()
	decoder := json.NewDecoder(bytes.NewReader(V1ExtensionDocument()))
	decoder.UseNumber()
	var doc map[string]any
	if err := decoder.Decode(&doc); err != nil {
		t.Fatal(err)
	}
	return doc
}

// at walks nested objects of a decoded document.
func at(doc map[string]any, path ...string) map[string]any {
	current := doc
	for _, key := range path {
		current = current[key].(map[string]any)
	}
	return current
}

// v1Leaf returns success leaf i of the deploy_review policy.
func v1Leaf(doc map[string]any, i int) map[string]any {
	return at(doc, "attestation_policies", "deploy_review", "success")["all_of"].([]any)[i].(map[string]any)
}

func encode(t *testing.T, value any) []byte {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func compileOK(t *testing.T, document []byte) *Catalog {
	t.Helper()
	catalog, err := Compile(document)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	return catalog
}

func planErrorOf(t *testing.T, err error) *PlanError {
	t.Helper()
	var plan *PlanError
	if !errors.As(err, &plan) {
		t.Fatalf("error %v (%T) is not a *PlanError", err, err)
	}
	return plan
}

func expectedV1Catalog() *Catalog {
	return &Catalog{
		Format: Format,
		Statuses: map[string]Status{
			"draft": {Key: "draft", Name: "Draft"}, "published": {Key: "published", Name: "Published"},
			"staged": {Key: "staged", Name: "Staged"}, "shipped": {Key: "shipped", Name: "Shipped"},
			"pending": {Key: "pending", Name: "Pending"}, "accepted": {Key: "accepted", Name: "Accepted"},
			"declined": {Key: "declined", Name: "Declined"},
		},
		Workflows: map[string]Workflow{
			"editorial": {Key: "editorial", Statuses: []string{"draft", "published"}, Initial: "draft", Actions: map[string]Action{
				V1PublishAction: {Key: V1PublishAction, Workflow: "editorial", From: []string{"draft"}, Targets: []string{"published"},
					Default: "published", Guards: []string{"brief_text_approved"}},
			}},
			"shipment": {Key: "shipment", Statuses: []string{"staged", "shipped"}, Initial: "staged", Actions: map[string]Action{
				V1DeployAction: {Key: V1DeployAction, Workflow: "shipment", From: []string{"staged"}, Targets: []string{"shipped"},
					Default: "shipped", Obligation: &Obligation{Policy: V1DeployPolicy, Gate: GateBinding{Relation: V1ReviewRelation},
						WorkloadFields: []string{V1WorkloadField}, GateType: V1ReviewType}},
			}},
			"assessment": {Key: "assessment", Statuses: []string{"pending", "accepted", "declined"}, Initial: "pending", Actions: map[string]Action{
				V1AuthorizeAction: {Key: V1AuthorizeAction, Workflow: "assessment", From: []string{"pending"}, Targets: []string{"accepted"}, Default: "accepted"},
				V1RejectAction:    {Key: V1RejectAction, Workflow: "assessment", From: []string{"pending"}, Targets: []string{"declined"}, Default: "declined"},
			}},
		},
		Types: map[string]Type{
			V1BriefType: {Key: V1BriefType, Name: "Brief", Workflow: "editorial", Fields: map[string]Field{
				V1BriefGuardField: {Key: V1BriefGuardField, Kind: KindBoolean, Write: WriteOrdinary},
			}},
			V1ReleaseType: {Key: V1ReleaseType, Name: "Release", Workflow: "shipment", Fields: map[string]Field{
				V1WorkloadField: {Key: V1WorkloadField, Kind: KindString, Required: true, Write: WriteCreateOnly},
			}},
			V1ReviewType: {Key: V1ReviewType, Name: "Review", Workflow: "assessment", AttestationPolicy: V1DeployPolicy},
		},
		Guards: map[string]Predicate{
			"brief_text_approved": {Op: OpFieldEquals, Path: "fields." + V1BriefGuardField, Value: json.RawMessage("true")},
		},
		EdgeKinds: map[string]EdgeKind{
			V1ReviewRelation: {Key: V1ReviewRelation, Name: "Review gate", SourceTypes: []string{V1ReleaseType}, TargetTypes: []string{V1ReviewType},
				TargetArms: []string{ArmLocal}, OnDelete: OnDeleteRestrict, Protected: true},
		},
		Policies: map[string]Policy{
			V1DeployPolicy: {
				Key: V1DeployPolicy,
				Statements: map[string]Statement{
					V1ApproveStatement: {Key: V1ApproveStatement, Issuers: []string{V1HumanIssuer}, Installations: []string{"production"},
						EvidenceKinds: []string{}, Visibility: DisclosurePrivateAudit},
					V1PassStatement: {Key: V1PassStatement, Issuers: []string{V1BuildIssuer}, Installations: []string{"production"},
						EvidenceKinds: []string{}, Visibility: DisclosurePrivateAudit, ExclusiveGroup: "ci_result"},
					V1FailStatement: {Key: V1FailStatement, Issuers: []string{V1BuildIssuer}, Installations: []string{"production"},
						EvidenceKinds: []string{}, Visibility: DisclosurePrivateAudit, ExclusiveGroup: "ci_result"},
				},
				Success: Rule{AllOf: []Leaf{
					{ID: "human_approval", Min: 1, Statement: V1ApproveStatement, Eligible: Eligibility{PrincipalTypes: []string{"human"}},
						CollapseVia: CollapseSelf, Exclude: []Exclusion{{Duty: V1AuthorDuty, Key: ExclusionKeySponsor}}, RequirePresence: true},
					{ID: "verification", Min: 1, Statement: V1PassStatement, Eligible: Eligibility{PrincipalTypes: []string{"ci_verifier"}},
						CollapseVia: CollapseSelf},
				}},
				Failure: &Rule{Leaf: &Leaf{ID: "veto", Min: 1, Statement: V1FailStatement,
					Eligible: Eligibility{PrincipalTypes: []string{"ci_verifier"}}, CollapseVia: CollapseSelf}},
				OnSuccess:  V1AuthorizeAction,
				OnFailure:  V1RejectAction,
				Disclosure: DisclosureVisibleSummary,
			},
		},
	}
}

// Golden digests of the V1 extension document. A change here is a change to
// the compiled contract that gate instances and receipts bind.
const (
	v1CatalogDigest = "4bd53219b91b93869e076a66e9dd23dd0f466c7004130c282c2a62397d365b81"
	v1PolicyDigest  = "b9a6bd743228fa512367b18411112dc4ee2ea00575ddb1705a0d707624dbdf33"
)

func TestCompileV1ExtensionDocument(t *testing.T) {
	catalog, err := V1ExtensionCatalog()
	if err != nil {
		t.Fatal(err)
	}
	policy := catalog.Policies[V1DeployPolicy]
	if catalog.Digest != v1CatalogDigest || policy.Digest != v1PolicyDigest {
		t.Errorf("digests = %s, %s; want %s, %s", catalog.Digest, policy.Digest, v1CatalogDigest, v1PolicyDigest)
	}
	canonical, err := json.Marshal(policy)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(policy.Canonical)
	if !bytes.Equal(policy.Canonical, canonical) || policy.Digest != hex.EncodeToString(sum[:]) {
		t.Errorf("policy Canonical/Digest do not bind the compiled policy: %s", policy.Canonical)
	}
	got := *catalog
	got.Digest = ""
	got.Policies = map[string]Policy{}
	for key, p := range catalog.Policies {
		p.Canonical, p.Digest = nil, ""
		got.Policies[key] = p
	}
	if want := expectedV1Catalog(); !reflect.DeepEqual(&got, want) {
		gotJSON, _ := json.MarshalIndent(&got, "", "  ")
		wantJSON, _ := json.MarshalIndent(want, "", "  ")
		t.Fatalf("compiled catalog mismatch\n got: %s\nwant: %s", gotJSON, wantJSON)
	}

	if workflow, ok := catalog.Workflow(V1BriefType); !ok || workflow.Initial != "draft" {
		t.Errorf("brief workflow = %+v", workflow)
	}
	for typeKey, initial := range map[string]string{V1ReleaseType: "staged", V1ReviewType: "pending"} {
		if workflow, _ := catalog.Workflow(typeKey); workflow.Initial != initial {
			t.Errorf("%s initial = %q, want %q", typeKey, workflow.Initial, initial)
		}
	}
	obligated := catalog.ObligatedActions(V1ReleaseType)
	if len(obligated) != 1 || obligated[0].Key != V1DeployAction || obligated[0].Obligation.GateType != V1ReviewType {
		t.Errorf("obligated release actions = %+v", obligated)
	}
	if !catalog.ProtectedRelation(V1ReviewRelation) {
		t.Error("review_gate is not a protected relation")
	}
	if p, ok := catalog.Policy(V1DeployPolicy); !ok || p.OnSuccess != V1AuthorizeAction || len(p.Success.Leaves()) != 2 || len(p.Failure.Leaves()) != 1 {
		t.Errorf("policy = %+v", p)
	}

	again := compileOK(t, V1ExtensionDocument())
	if again.Digest != catalog.Digest || again.Policies[V1DeployPolicy].Digest != policy.Digest {
		t.Error("compiling the same document twice produced different digests")
	}
}

// An omitted from compiles to every other workflow status in workflow order,
// and an empty state set inside a nonempty state_sets map is kept: unlike an
// empty optional member, its compiled form encodes it as [].
func TestCompileOmittedSourcesAndPermittedForms(t *testing.T) {
	doc := v1Map(t)
	at(doc, "statuses")["review_ready"] = map[string]any{"name": "Ready"}
	editorial := at(doc, "workflows", "editorial")
	editorial["statuses"] = []any{"draft", "review_ready", "published"}
	editorial["state_sets"] = map[string]any{"open": []any{"draft", "review_ready"}, "none": []any{}}
	publish := at(editorial, "actions", "publish")
	delete(publish, "from")
	delete(publish, "guards")
	catalog := compileOK(t, encode(t, doc))

	action, _ := catalog.Action(V1BriefType, V1PublishAction)
	if want := []string{"draft", "review_ready"}; !reflect.DeepEqual(action.From, want) || action.Guards != nil {
		t.Errorf("omitted from = %q guards = %q, want %q and none", action.From, action.Guards, want)
	}
	workflow, _ := catalog.Workflow(V1BriefType)
	if sets := workflow.StateSets; !reflect.DeepEqual(sets["open"], []string{"draft", "review_ready"}) || sets["none"] == nil || len(sets["none"]) != 0 {
		t.Errorf("state sets = %#v", sets)
	}
	if canonical, _ := catalog.CanonicalJSON(); !bytes.Contains(canonical, []byte(`"none":[]`)) {
		t.Errorf("the empty state set is not encoded: %s", canonical)
	}
}

// on_failure and failure are optional on their own, except that a failure
// rule needs on_failure (refused elsewhere). An on_failure without a failure
// rule is linked as an action of the gate workflow and bound by the digest.
func TestCompileOnFailureWithoutFailureRule(t *testing.T) {
	doc := v1Map(t)
	delete(at(doc, "attestation_policies", "deploy_review"), "failure")
	catalog := compileOK(t, encode(t, doc))
	policy := catalog.Policies[V1DeployPolicy]
	if policy.Failure != nil || policy.OnFailure != V1RejectAction || !bytes.Contains(policy.Canonical, []byte(`"on_failure":"reject_release"`)) {
		t.Errorf("policy = %+v, canonical %s", policy, policy.Canonical)
	}
	at(doc, "attestation_policies", "deploy_review")["on_failure"] = "deploy"
	_, err := Compile(encode(t, doc))
	if plan := planErrorOf(t, err); plan.Code != CodeInvalidValue || plan.Path != "/types/review/attestation_policy" {
		t.Errorf("on_failure outside the gate workflow = %v", plan)
	}
}

// One status_in guard may serve several workflows when its state set holds
// the same statuses in each, in any order: status_in is a membership test.
// The guard then evaluates and dispatches in every consuming workflow.
func TestCompileSharedStatusGuard(t *testing.T) {
	for _, active := range [][]any{{"todo", "doing"}, {"doing", "todo"}} {
		var doc map[string]any
		if err := json.Unmarshal([]byte(taskDocument), &doc); err != nil {
			t.Fatal(err)
		}
		at(doc, "workflows")["rework"] = map[string]any{
			"statuses": []any{"done", "todo", "doing"}, "initial": "done",
			"state_sets": map[string]any{"active": active},
			"actions":    map[string]any{"close": map[string]any{"targets": []any{"done"}, "default": "done", "guards": []any{"is_active"}}},
		}
		at(doc, "types")["bug"] = map[string]any{"name": "Bug", "workflow": "rework"}
		catalog := compileOK(t, encode(t, doc))
		guard := catalog.Guards["is_active"]
		if !sameMembers(guard.Statuses, []string{"todo", "doing"}) {
			t.Errorf("active %v: shared status guard resolves to %q", active, guard.Statuses)
		}
		if action, _ := catalog.Action("bug", "close"); !reflect.DeepEqual(action.From, []string{"todo", "doing"}) {
			t.Errorf("active %v: omitted from = %q", active, action.From)
		}
		for _, typeKey := range []string{"task", "bug"} {
			for status, want := range map[string]Truth{"todo": True, "doing": True, "done": False} {
				if got, err := catalog.EvalPredicate(typeKey, guard, Row{Status: status}); err != nil || got != want {
					t.Errorf("active %v: %s in %s = %s, %v; want %s", active, typeKey, status, got, err, want)
				}
			}
		}
		if _, target, err := catalog.Dispatch("bug", "close", Row{Status: "doing"}); err != nil || target != "done" {
			t.Errorf("active %v: bug close = %q, %v", active, target, err)
		}
	}
}

// The design's complete deploy-policy-example adds a protected employment
// field and branch-zero team membership to the V1 leaves.
func TestCompileDesignPolicyExample(t *testing.T) {
	doc := v1Map(t)
	human := v1Leaf(doc, 0)
	human["min"] = json.Number("2")
	at(human, "eligible")["protected_field"] = map[string]any{"employment": "current"}
	at(v1Leaf(doc, 1), "eligible")["member_of"] = map[string]any{"id": "0000000001", "branch": json.Number("0")}
	at(doc, "attestation_policies", "deploy_review", "failure", "eligible")["member_of"] = map[string]any{"id": "0000000001"}
	catalog := compileOK(t, encode(t, doc))

	policy := catalog.Policies[V1DeployPolicy]
	leaves := policy.Success.Leaves()
	if leaves[0].Min != 2 || !reflect.DeepEqual(leaves[0].Eligible.ProtectedField, map[string]string{"employment": "current"}) {
		t.Errorf("human leaf = %+v", leaves[0])
	}
	team := model.RefByID("0000000001", model.Natural64(0))
	if got := leaves[1].Eligible.MemberOf; got == nil || !reflect.DeepEqual(*got, team) {
		t.Errorf("verification member_of = %+v", got)
	}
	if got := policy.Failure.Leaf.Eligible.MemberOf; got == nil || !reflect.DeepEqual(*got, team) {
		t.Errorf("veto member_of without a branch = %+v, want the branch-zero ref", got)
	}
	if !bytes.Contains(policy.Canonical, []byte(`"member_of":{"id":"0000000001","branch":0}`)) {
		t.Errorf("canonical policy does not carry the explicit branch: %s", policy.Canonical)
	}
}

// A self gate would make the subject its own gate: the subject type binds the
// policy and the outcomes are actions of the subject's own workflow. The arm
// is outside the V1 subset: V1 seals relation gates only (the generated-gate
// writer seals no instance for a self gate, so its action could never be
// satisfied), so even this otherwise complete self-gated document refuses
// unsupported at the gate's self member and compiles to no catalog.
func TestCompileSelfGate(t *testing.T) {
	doc := v1Map(t)
	statuses := at(doc, "statuses")
	statuses["approved"] = map[string]any{"name": "Approved"}
	at(doc, "workflows", "shipment")["statuses"] = []any{"staged", "approved", "declined", "shipped"}
	actions := at(doc, "workflows", "shipment", "actions")
	actions["deploy"].(map[string]any)["from"] = []any{"approved"}
	actions["deploy"].(map[string]any)["obligation"] = map[string]any{"policy": "deploy_review", "gate": map[string]any{"self": true}, "workload_fields": []any{"artifact_digest"}}
	actions["authorize_release"] = map[string]any{"from": []any{"staged"}, "targets": []any{"approved"}, "default": "approved"}
	actions["reject_release"] = map[string]any{"from": []any{"staged"}, "targets": []any{"declined"}, "default": "declined"}
	at(doc, "types", "release")["attestation_policy"] = "deploy_review"
	delete(doc, "edge_kinds")
	delete(at(doc, "types"), "review")
	delete(at(doc, "workflows"), "assessment")
	catalog, err := Compile(encode(t, doc))
	if catalog != nil {
		t.Errorf("the self-gated document returned a catalog")
	}
	plan := planErrorOf(t, err)
	const (
		path    = "/workflows/shipment/actions/deploy/obligation/gate/self"
		message = "the self gate arm is outside the V1 subset; V1 seals relation gates only"
	)
	if plan.Code != CodeUnsupported || plan.Path != path || plan.Message != message {
		t.Fatalf("self gate refusal = %q at %q (%s), want %q at %q (%s)", plan.Code, plan.Path, plan.Message, CodeUnsupported, path, message)
	}
}

// A generated gate type may declare defaulted fields of every write class,
// including required protected ones: the host creates the gate from its
// checked defaults and leaves protected and host-reserved fields to their
// writer (an absent field reads as its typed default).
func TestCompileGateTypeWithDefaultedFields(t *testing.T) {
	doc := v1Map(t)
	at(doc, "types", "review")["fields"] = map[string]any{
		"rubric": map[string]any{"type": "string", "required": true, "default": "standard", "write": "protected"},
		"notes":  map[string]any{"type": "string", "default": "none", "write": "protected"},
		"level":  map[string]any{"type": "string", "required": true, "default": "basic"},
		"track":  map[string]any{"type": "string", "required": true, "default": "main", "write": "create_only"},
	}
	catalog := compileOK(t, encode(t, doc))
	review, ok := catalog.Type(V1ReviewType)
	if !ok {
		t.Fatal("review type missing")
	}
	for key, want := range map[string]struct {
		write    WriteClass
		required bool
		value    string
	}{
		"rubric": {WriteProtected, true, `"standard"`},
		"notes":  {WriteProtected, false, `"none"`},
		"level":  {WriteOrdinary, true, `"basic"`},
		"track":  {WriteCreateOnly, true, `"main"`},
	} {
		field := review.Fields[key]
		if field.Write != want.write || field.Required != want.required || string(field.Default) != want.value {
			t.Errorf("gate field %s = %+v, want %+v", key, field, want)
		}
	}
	// ValidateCreate of an empty gate create supplies every default, so the
	// required protected field never reads as missing.
	created, err := catalog.ValidateCreate(V1ReviewType, map[string]any{})
	if err != nil || created["rubric"] != "standard" || created["level"] != "basic" {
		t.Fatalf("empty gate create = %v, %v", created, err)
	}
	if _, err := catalog.ValidateCreate(V1ReviewType, map[string]any{"rubric": "standard"}); err == nil {
		t.Fatal("an ordinary create wrote a protected gate field")
	}
}
