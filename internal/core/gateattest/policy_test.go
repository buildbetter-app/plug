package gateattest

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/buildbetter-app/plugs/internal/core/gatestate"
	"github.com/buildbetter-app/plugs/internal/core/model"
)

// The two JSON blocks of engdocs/design/plug/generalized-ontology-and-principals.md
// section "Attributed attestations and resolution", byte for byte. The
// design document is not exported to Bazel runfiles, so the blocks are
// pinned here by SHA-256, and TestDesignBlocksMatchDocument compares them
// with the document whenever the source tree is reachable.
const (
	designDocument       = "engdocs/design/plug/generalized-ontology-and-principals.md"
	designObligationName = "deploy-obligation-example"
	designPolicyName     = "deploy-policy-example"
	designObligationSHA  = "aa8e55c926e8ab11e837e435638c0193502673ba64e0f81c38a0537bb1617535"
	designPolicySHA      = "30891229b248e9bad83b39dd0a50b910672eaa91e1909f938a22fd55eef11bcf"
)

const designObligationBlock = `{
  "types": {
    "release":{"name":"Release","workflow":"shipment","fields":{"artifact_digest":{"type":"string","required":true,"write":"create_only"}}},
    "review":{"name":"Review","workflow":"assessment","attestation_policy":"deploy_review"}
  },
  "edge_kinds": {
    "review_gate":{"name":"Review gate","source_types":["release"],"target_types":["review"],"target_arms":["local"],"on_delete":"restrict"}
  },
  "workflows": {
    "shipment":{"statuses":["staged","shipped"],"initial":"staged","actions":{
      "deploy":{"from":["staged"],"targets":["shipped"],"default":"shipped","obligation":{"policy":"deploy_review","gate":{"relation":"review_gate"},"workload_fields":["artifact_digest"]}}
    }},
    "assessment":{"statuses":["pending","accepted","declined"],"initial":"pending","actions":{
      "authorize_release":{"from":["pending"],"targets":["accepted"],"default":"accepted"},
      "reject_release":{"from":["pending"],"targets":["declined"],"default":"declined"}
    }}
  }
}`

const designPolicyBlock = `{
  "attestation_policies": {
    "deploy_review": {
      "statements": {
        "approve": {"issuers":["people_idp"],"installations":["production"],"evidence_kinds":[],"visibility":"private_audit"},
        "ci_pass": {"issuers":["build_issuer"],"installations":["production"],"evidence_kinds":[],"visibility":"private_audit","exclusive_group":"ci_result"},
        "ci_fail": {"issuers":["build_issuer"],"installations":["production"],"evidence_kinds":[],"visibility":"private_audit","exclusive_group":"ci_result"}
      },
      "success": {"all_of":[
        {"id":"human_approval","min":2,"statement":"approve","eligible":{"principal_types":["human"],"protected_field":{"employment":"current"}},"collapse_via":"self","exclude":[{"duty":"guarded_subject_author","key":"person_or_issuing_user_sponsor"}],"require_presence":true},
        {"id":"verification","min":1,"statement":"ci_pass","eligible":{"principal_types":["ci_verifier"],"member_of":{"id":"0000000001","branch":0}},"collapse_via":"self","require_presence":false}
      ]},
      "failure": {"id":"veto","min":1,"statement":"ci_fail","eligible":{"principal_types":["ci_verifier"],"member_of":{"id":"0000000001","branch":0}},"collapse_via":"self","require_presence":false},
      "on_success":"authorize_release",
      "on_failure":"reject_release",
      "disclosure":"visible_summary"
    }
  }
}`

// deployReviewDigest pins the canonical digest of DeployReviewJSON. A change
// means the V1 policy or its canonical form changed, which invalidates every
// sealed gate instance that bound the old digest.
const deployReviewDigest = "b2618aa05ee7338b952803abcb9c55eea383ca61a63bcbc5c838c5be8597bbe7"

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func TestDesignBlockPins(t *testing.T) {
	if got := sha256Hex([]byte(designObligationBlock)); got != designObligationSHA {
		t.Errorf("pinned %s block sha256 = %s, want %s", designObligationName, got, designObligationSHA)
	}
	if got := sha256Hex([]byte(designPolicyBlock)); got != designPolicySHA {
		t.Errorf("pinned %s block sha256 = %s, want %s", designPolicyName, got, designPolicySHA)
	}
}

// TestDesignBlocksMatchDocument extracts both blocks from the design
// document exactly as the authority parity script does and compares them
// with the pinned copies.
func TestDesignBlocksMatchDocument(t *testing.T) {
	path, ok := findDesignDocument()
	if !ok {
		t.Skipf("%s is not reachable from the test working directory (a Bazel sandbox); TestDesignBlockPins still checks the pinned copies", designDocument)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for name, pinned := range map[string]string{designObligationName: designObligationBlock, designPolicyName: designPolicyBlock} {
		_, after, found := strings.Cut(string(raw), "<!-- "+name+" -->\n```json\n")
		if !found {
			t.Fatalf("%s: marker not found in %s", name, designDocument)
		}
		block, _, found := strings.Cut(after, "\n```")
		if !found {
			t.Fatalf("%s: block is not terminated", name)
		}
		if block != pinned {
			t.Errorf("%s drifted from the design document (document sha256 %s, pinned %s)", name, sha256Hex([]byte(block)), sha256Hex([]byte(pinned)))
		}
	}
}

func findDesignDocument() (string, bool) {
	dir, err := os.Getwd()
	if err != nil {
		return "", false
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			path := filepath.Join(dir, designDocument)
			_, err := os.Stat(path)
			return path, err == nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", false
		}
		dir = parent
	}
}

func TestDecodeDeployReview(t *testing.T) {
	p, err := DecodePolicy([]byte(DeployReviewJSON))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(p, DeployReview()) {
		t.Fatal("DeployReview differs from decoding DeployReviewJSON")
	}
	statement := func(issuer, group string) Statement {
		return Statement{Issuers: []string{issuer}, Installations: []string{"production"}, EvidenceKinds: []string{}, Visibility: DisclosurePrivateAudit, ExclusiveGroup: group}
	}
	wantStatements := map[string]Statement{
		StatementApprove: statement(IssuerPeople, ""),
		StatementCIPass:  statement(IssuerBuild, GroupCIResult),
		StatementCIFail:  statement(IssuerBuild, GroupCIResult),
	}
	if !reflect.DeepEqual(p.Statements, wantStatements) {
		t.Errorf("statements = %+v", p.Statements)
	}
	team := model.RefByID(ReleaseTeamID, model.Natural("0"))
	wantLeaves := []PolicyLeaf{
		{Path: "/success/all_of/0", Leaf: Leaf{ID: LeafHumanApproval, Min: 1, Statement: StatementApprove,
			Eligible:        Eligible{PrincipalTypes: []string{PrincipalTypeHuman}, ProtectedField: map[string]Scalar{FieldEmployment: StringScalar(EmploymentCurrent)}},
			Exclude:         []Exclusion{{Duty: DutySubjectAuthor, Key: ExcludePerson}},
			RequirePresence: true}},
		{Path: "/success/all_of/1", Leaf: Leaf{ID: LeafVerification, Min: 1, Statement: StatementCIPass,
			Eligible: Eligible{PrincipalTypes: []string{PrincipalTypeCIVerifier}, MemberOf: &team}}},
		{Path: "/failure", Failure: true, Leaf: Leaf{ID: LeafVeto, Min: 1, Statement: StatementCIFail,
			Eligible: Eligible{PrincipalTypes: []string{PrincipalTypeCIVerifier}, MemberOf: &team}}},
	}
	if got := p.Leaves(); !reflect.DeepEqual(got, wantLeaves) {
		t.Errorf("leaves = %+v\nwant %+v", got, wantLeaves)
	}
	if p.OnSuccess != ActionAuthorizeRelease || p.OnFailure != ActionRejectRelease || p.Disclosure != DisclosureVisibleSummary ||
		p.Timeout != nil || p.DistinctDuties != nil || p.Success.AllOf == nil || p.Failure == nil || p.Failure.Leaf == nil {
		t.Errorf("policy members = %+v", p)
	}
	if leaf, ok := p.Leaf(LeafVeto); !ok || !leaf.Failure {
		t.Errorf("Leaf(veto) = %+v, %v", leaf, ok)
	}
	if _, ok := p.Leaf("missing"); ok {
		t.Error("Leaf(missing) found a leaf")
	}
}

func TestDeployReviewDigestStable(t *testing.T) {
	p := DeployReview()
	canonical, err := p.CanonicalJSON()
	if err != nil {
		t.Fatal(err)
	}
	digest, err := p.Digest()
	if err != nil {
		t.Fatal(err)
	}
	if digest != deployReviewDigest {
		t.Errorf("DeployReview digest = %s, want pinned %s\ncanonical: %s", digest, deployReviewDigest, canonical)
	}
	if digest != gatestate.PolicyDigest(canonical) || digest != sha256Hex(canonical) {
		t.Error("Digest is not the SHA-256 of CanonicalJSON")
	}
	marshaled, err := json.Marshal(p)
	if err != nil || string(marshaled) != string(canonical) {
		t.Errorf("json.Marshal(policy) = %s, %v; want the canonical bytes", marshaled, err)
	}
	var round Policy
	if err := json.Unmarshal(canonical, &round); err != nil {
		t.Fatalf("canonical form does not decode: %v", err)
	}
	if again, _ := round.Digest(); again != digest {
		t.Errorf("decoded canonical form digest = %s, want %s", again, digest)
	}
	if again, _ := DeployReview().Digest(); again != digest {
		t.Error("digest is not deterministic")
	}

	// Spelling never changes the digest: member order, whitespace, string
	// escapes and the order of string sets.
	doc := deployDoc(t)
	at(doc, "statements", "approve")["issuers"] = []any{"people_idp", "corp_idp"}
	withTwo := mustDigest(t, encode(t, doc))
	at(doc, "statements", "approve")["issuers"] = []any{"corp_idp", "people_idp"}
	if got := mustDigest(t, encode(t, doc)); got != withTwo {
		t.Error("issuer set order changed the digest")
	}
	compact := encode(t, deployDoc(t))
	if mustDigest(t, compact) != digest {
		t.Error("compact re-encoding changed the digest")
	}
	escaped := strings.Replace(DeployReviewJSON, `"statement": "approve"`, `"statement": "appr\u006fve"`, 1)
	if escaped == DeployReviewJSON || mustDigest(t, []byte(escaped)) != digest {
		t.Error("a string escape changed the digest")
	}

	// Semantics always change it: leaf order, min, explicit branch presence.
	for name, mutate := range map[string]func(map[string]any){
		"leaf order": func(d map[string]any) {
			all := at(d, "success")["all_of"].([]any)
			all[0], all[1] = all[1], all[0]
		},
		"min":            func(d map[string]any) { leaf(d, 0)["min"] = json.Number("2") },
		"branch omitted": func(d map[string]any) { delete(at(leaf(d, 1), "eligible", "member_of"), "branch") },
		"presence":       func(d map[string]any) { leaf(d, 1)["require_presence"] = true },
		"live session":   func(d map[string]any) { leaf(d, 0)["require_live_session"] = true },
	} {
		d := deployDoc(t)
		mutate(d)
		if mustDigest(t, encode(t, d)) == digest {
			t.Errorf("%s did not change the digest", name)
		}
	}
}

func mustDigest(t *testing.T, data []byte) string {
	t.Helper()
	p, err := DecodePolicy(data)
	if err != nil {
		t.Fatalf("decode: %v\n%s", err, data)
	}
	digest, err := p.Digest()
	if err != nil {
		t.Fatal(err)
	}
	return digest
}

func TestDecodeDesignBlocks(t *testing.T) {
	policies, err := DecodeFragment([]byte(designPolicyBlock))
	if err != nil {
		t.Fatalf("%s: %v", designPolicyName, err)
	}
	obligation, err := DecodeFragment([]byte(designObligationBlock))
	if err != nil {
		t.Fatalf("%s: %v", designObligationName, err)
	}
	if len(policies.Policies) != 1 || policies.Types != nil || policies.Workflows != nil || policies.EdgeKinds != nil {
		t.Fatalf("policy block fragment = %+v", policies)
	}
	design := policies.Policies[DeployReviewPolicy]

	// The V1 policy is the design example with human_approval.min 1.
	v1 := DeployReview()
	if design.Success.AllOf[0].Leaf.Min != 2 {
		t.Fatalf("design human_approval.min = %d", design.Success.AllOf[0].Leaf.Min)
	}
	v1.Success.AllOf[0].Leaf.Min = 2
	if !reflect.DeepEqual(design, v1) {
		t.Errorf("design policy differs from DeployReview beyond min:\n%+v\n%+v", design, v1)
	}
	designDigest, _ := design.Digest()
	if raised, _ := v1.Digest(); raised != designDigest {
		t.Error("design digest differs from DeployReview with min 2")
	}

	if got := obligation.Workflows[AssessmentWorkflowName]; !reflect.DeepEqual(got, AssessmentWorkflow()) {
		t.Errorf("design assessment workflow = %+v, want AssessmentWorkflow %+v", got, AssessmentWorkflow())
	}
	wantRelease := TypeDef{Name: "Release", Workflow: "shipment", Fields: map[string]FieldDef{"artifact_digest": {Type: "string", Required: true, Write: "create_only"}}}
	if !reflect.DeepEqual(obligation.Types["release"], wantRelease) {
		t.Errorf("release type = %+v", obligation.Types["release"])
	}
	deploy := obligation.Workflows["shipment"].Actions["deploy"]
	wantDeploy := Action{From: []string{"staged"}, Targets: []string{"shipped"}, Default: "shipped",
		Obligation: &Obligation{Policy: DeployReviewPolicy, Gate: GateSelector{Relation: "review_gate"}, WorkloadFields: []string{"artifact_digest"}}}
	if !reflect.DeepEqual(deploy, wantDeploy) {
		t.Errorf("deploy action = %+v", deploy)
	}

	// The obligation block alone names a policy it does not declare.
	if _, err := obligation.Link(); !isDefinitionError(err, CodeReference, "/types/review/attestation_policy") {
		t.Errorf("obligation block alone links: %v", err)
	}
	merged, err := obligation.Merge(policies)
	if err != nil {
		t.Fatal(err)
	}
	bindings, err := merged.Link()
	if err != nil {
		t.Fatal(err)
	}
	want := []ObligationBinding{{SubjectType: "release", Action: "deploy", Policy: DeployReviewPolicy, GateType: ReviewGateType, Relation: "review_gate", WorkloadFields: []string{"artifact_digest"}}}
	if !reflect.DeepEqual(bindings, want) {
		t.Errorf("bindings = %+v", bindings)
	}
	if _, err := merged.Merge(policies); !isDefinitionError(err, CodeConflict, "/attestation_policies/deploy_review") {
		t.Errorf("merging a policy twice: %v", err)
	}

	gates, err := merged.GateTypes()
	if err != nil {
		t.Fatal(err)
	}
	registry, err := NewStaticPolicies(merged.Policies, gates)
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := registry.Policy(DeployReviewPolicy, designDigest); !ok || !reflect.DeepEqual(got, design) {
		t.Error("registry built from the design blocks does not serve the design policy")
	}
	from, to, ok := registry.Transition(ReviewGateType, ActionRejectRelease)
	if !ok || !slices.Equal(from, []string{StatusPending}) || to != StatusDeclined {
		t.Errorf("design reject_release = %v -> %q, %v", from, to, ok)
	}
}

func TestStaticPolicies(t *testing.T) {
	s := DeployReviewPolicies()
	digest, ok := s.Digest(DeployReviewPolicy)
	if !ok || digest != deployReviewDigest {
		t.Errorf("registry digest = %q, %v", digest, ok)
	}
	p, ok := s.Policy(DeployReviewPolicy, digest)
	if !ok || !reflect.DeepEqual(p, DeployReview()) {
		t.Fatal("registry does not serve deploy_review by its digest")
	}
	p.Statements[StatementApprove].Issuers[0] = "mutated"
	p.Success.AllOf[0].Leaf.Min = 99
	again, _ := s.Policy(DeployReviewPolicy, digest)
	if !reflect.DeepEqual(again, DeployReview()) {
		t.Error("a returned policy shares state with the registry")
	}
	for _, miss := range [][2]string{{DeployReviewPolicy, ""}, {DeployReviewPolicy, strings.Repeat("0", 64)}, {"other", digest}} {
		if _, ok := s.Policy(miss[0], miss[1]); ok {
			t.Errorf("Policy(%q, %q) hit", miss[0], miss[1])
		}
	}
	if gp, ok := s.GatePolicy(ReviewGateType); !ok || gp != DeployReviewPolicy {
		t.Errorf("GatePolicy = %q, %v", gp, ok)
	}
	for action, status := range map[string]string{ActionAuthorizeRelease: StatusAccepted, ActionRejectRelease: StatusDeclined} {
		from, to, ok := s.Transition(ReviewGateType, action)
		if !ok || !slices.Equal(from, []string{StatusPending}) || to != status {
			t.Errorf("Transition(%s) = %v -> %q, %v", action, from, to, ok)
		}
		from[0] = "mutated"
	}
	if from, _, _ := s.Transition(ReviewGateType, ActionAuthorizeRelease); from[0] != StatusPending {
		t.Error("a returned source list shares state with the registry")
	}
	for _, miss := range [][2]string{{ReviewGateType, "deploy"}, {"release", ActionAuthorizeRelease}} {
		if _, _, ok := s.Transition(miss[0], miss[1]); ok {
			t.Errorf("Transition(%q, %q) hit", miss[0], miss[1])
		}
	}
	var none *StaticPolicies
	if _, ok := none.Policy(DeployReviewPolicy, digest); ok {
		t.Error("nil registry served a policy")
	}
	if _, _, ok := none.Transition(ReviewGateType, ActionAuthorizeRelease); ok {
		t.Error("nil registry served a transition")
	}

	// An omitted from admits every other status.
	w := AssessmentWorkflow()
	open := w.Actions[ActionRejectRelease]
	open.From = nil
	w.Actions[ActionRejectRelease] = open
	s2, err := NewStaticPolicies(map[string]Policy{DeployReviewPolicy: DeployReview()}, map[string]GateType{ReviewGateType: {Policy: DeployReviewPolicy, Workflow: w}})
	if err != nil {
		t.Fatal(err)
	}
	if from, to, _ := s2.Transition(ReviewGateType, ActionRejectRelease); !slices.Equal(from, []string{StatusPending, StatusAccepted}) || to != StatusDeclined {
		t.Errorf("implicit from = %v -> %q", from, to)
	}

	missingAction := AssessmentWorkflow()
	delete(missingAction.Actions, ActionRejectRelease)
	invalid := AssessmentWorkflow()
	invalid.Initial = "draft"
	for name, tc := range map[string]struct {
		policies map[string]Policy
		gates    map[string]GateType
		code     DefinitionCode
		path     string
	}{
		"empty": {code: "", path: ""},
		"unknown policy": {
			policies: map[string]Policy{DeployReviewPolicy: DeployReview()},
			gates:    map[string]GateType{ReviewGateType: {Policy: "other", Workflow: AssessmentWorkflow()}},
			code:     CodeReference, path: "/gate_types/review/policy"},
		"missing outcome action": {
			policies: map[string]Policy{DeployReviewPolicy: DeployReview()},
			gates:    map[string]GateType{ReviewGateType: {Policy: DeployReviewPolicy, Workflow: missingAction}},
			code:     CodeReference, path: "/gate_types/review/workflow/actions/reject_release"},
		"invalid workflow": {
			policies: map[string]Policy{DeployReviewPolicy: DeployReview()},
			gates:    map[string]GateType{ReviewGateType: {Policy: DeployReviewPolicy, Workflow: invalid}},
			code:     CodeReference, path: "/gate_types/review/workflow/initial"},
		"invalid policy": {
			policies: map[string]Policy{DeployReviewPolicy: {}},
			gates:    map[string]GateType{ReviewGateType: {Policy: DeployReviewPolicy, Workflow: AssessmentWorkflow()}},
			code:     CodeValue, path: "/attestation_policies/deploy_review/statements"},
	} {
		_, err := NewStaticPolicies(tc.policies, tc.gates)
		if tc.code == "" {
			if err == nil {
				t.Errorf("%s: registry accepted", name)
			}
			continue
		}
		if !isDefinitionError(err, tc.code, tc.path) {
			t.Errorf("%s: err = %v, want %s at %s", name, err, tc.code, tc.path)
		}
	}
}

func TestDecodeAcceptsVariants(t *testing.T) {
	cases := map[string]func(map[string]any){
		"mixed presence on disjoint principal types": func(d map[string]any) {
			addLeaf(d, map[string]any{"id": "contractor_approval", "min": json.Number("1"), "statement": "approve",
				"eligible": map[string]any{"principal_types": []any{"contractor"}}, "collapse_via": "self", "require_presence": false})
		},
		"failure timeout with action": func(d map[string]any) {
			d["timeout"] = map[string]any{"after_ns": json.Number("86400000000000"), "disposition": "failure", "action": "reject_release"}
		},
		"escalate timeout without action": func(d map[string]any) {
			d["timeout"] = map[string]any{"after_ns": json.Number("1"), "disposition": "escalate"}
		},
		"stale timeout at the largest exact duration": func(d map[string]any) {
			d["timeout"] = map[string]any{"after_ns": json.Number("9223372036854774784"), "disposition": "stale"}
		},
		"distinct duties": func(d map[string]any) {
			d["distinct_duties"] = []any{[]any{"human_approval", "verification"}, []any{"verification", "veto"}}
		},
		"relation collapse": func(d map[string]any) {
			leaf(d, 0)["collapse_via"] = map[string]any{"relation": "sponsored_by", "terminal_type": "human", "max_depth": json.Number("8")}
		},
		"any_of root": func(d map[string]any) {
			d["success"] = map[string]any{"any_of": at(d, "success")["all_of"]}
		},
		"single leaf root": func(d map[string]any) { d["success"] = leaf(d, 0) },
		"typed protected literals": func(d map[string]any) {
			at(leaf(d, 0), "eligible")["protected_field"] = map[string]any{"employment": "current", "badge": true, "level": json.Number("-3")}
		},
		"member_of without branch":  func(d map[string]any) { delete(at(leaf(d, 1), "eligible", "member_of"), "branch") },
		"require_live_session true": func(d map[string]any) { leaf(d, 0)["require_live_session"] = true },
		"evidence kinds":            func(d map[string]any) { at(d, "statements", "approve")["evidence_kinds"] = []any{"sbom", "scan"} },
		"actor exclusion": func(d map[string]any) {
			leaf(d, 0)["exclude"] = []any{map[string]any{"duty": "guarded_subject_author", "key": "actor"}}
		},
		"no failure and no on_failure": func(d map[string]any) { delete(d, "failure"); delete(d, "on_failure") },
		"unreferenced statement": func(d map[string]any) {
			at(d, "statements")["comment"] = map[string]any{"issuers": []any{"people_idp"}, "installations": []any{"production"}, "evidence_kinds": []any{}, "visibility": "participants"}
		},
		"tree depth 8": func(d map[string]any) {
			var n any = leaf(d, 0)
			for range MaxTreeDepth - 1 {
				n = map[string]any{"all_of": []any{n}}
			}
			d["success"] = n
		},
		"32 leaves": func(d map[string]any) {
			d["success"] = map[string]any{"any_of": approveLeaves(MaxLeaves - 1)}
		},
	}
	for name, mutate := range cases {
		d := deployDoc(t)
		mutate(d)
		if _, err := DecodePolicy(encode(t, d)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}

	// The size and JSON depth limits are inclusive.
	exact := []byte(DeployReviewJSON + strings.Repeat(" ", MaxDefinitionBytes-len(DeployReviewJSON)))
	if _, err := DecodePolicy(exact); err != nil {
		t.Errorf("a %d-byte definition: %v", len(exact), err)
	}
	deep := withMember(t, `"x": `+strings.Repeat("[", MaxJSONDepth-1)+strings.Repeat("]", MaxJSONDepth-1))
	if _, err := DecodePolicy(deep); !isDefinitionError(err, CodeUnknownMember, "/x") {
		t.Errorf("JSON depth %d reached the shape check with %v, want unknown_member at /x", MaxJSONDepth, err)
	}
}

func TestDecodeRefusals(t *testing.T) {
	type refusal struct {
		doc  []byte
		code DefinitionCode
		path string
	}
	doc := func(mutate func(map[string]any)) []byte {
		d := deployDoc(t)
		mutate(d)
		return encode(t, d)
	}
	replace := func(old, new string) []byte {
		if !strings.Contains(DeployReviewJSON, old) {
			t.Fatalf("DeployReviewJSON lacks %q", old)
		}
		return []byte(strings.Replace(DeployReviewJSON, old, new, 1))
	}
	cases := map[string]refusal{
		// One document to EOF, bounded, valid UTF-8 and unique members.
		"empty input":            {[]byte(""), CodeSyntax, ""},
		"byte order mark":        {[]byte("\ufeff" + DeployReviewJSON), CodeSyntax, ""},
		"truncated":              {[]byte(DeployReviewJSON[:200]), CodeSyntax, "*"},
		"trailing document":      {[]byte(DeployReviewJSON + "{}"), CodeTrailing, ""},
		"trailing garbage":       {[]byte(DeployReviewJSON + "]"), CodeTrailing, ""},
		"trailing comma":         {replace(`"disclosure": "visible_summary"`, `"disclosure": "visible_summary",`), CodeSyntax, ""},
		"oversize":               {[]byte(DeployReviewJSON + strings.Repeat(" ", MaxDefinitionBytes-len(DeployReviewJSON)+1)), CodeSize, ""},
		"invalid utf-8":          {replace(`"people_idp"`, "\"people\xffidp\""), CodeSyntax, ""},
		"unpaired surrogate":     {replace(`"people_idp"`, `"people\ud800idp"`), CodeSyntax, ""},
		"lone low surrogate":     {replace(`"people_idp"`, `"people\udc00idp"`), CodeSyntax, ""},
		"json depth over 24":     {withMember(t, `"x": `+strings.Repeat("[", MaxJSONDepth)+strings.Repeat("]", MaxJSONDepth)), CodeDepth, "/x" + strings.Repeat("/0", MaxJSONDepth-1)},
		"duplicate member":       {replace(`"visibility": "private_audit"}`, `"visibility": "private_audit", "visibility": "participants"}`), CodeDuplicate, "/statements/approve/visibility"},
		"duplicate after escape": {replace(`"issuers": ["people_idp"],`, `"issuers": ["people_idp"], "i\u0073suers": ["people_idp"],`), CodeDuplicate, "/statements/approve/issuers"},
		"duplicate root member":  {[]byte(strings.Replace(DeployReviewJSON, `"disclosure": "visible_summary"`, `"disclosure": "visible_summary", "disclosure": "participants"`, 1)), CodeDuplicate, "/disclosure"},
		"missing colon":          {replace(`"on_success": "authorize_release"`, `"on_success" "authorize_release"`), CodeSyntax, "*"},
		"missing comma":          {replace(`"on_success": "authorize_release",`, `"on_success": "authorize_release"`), CodeSyntax, "*"},
		"colon as separator":     {replace(`"on_success": "authorize_release",`, `"on_success": "authorize_release":`), CodeSyntax, "*"},
		"trailing array comma":   {replace(`["people_idp"]`, `["people_idp",]`), CodeSyntax, "*"},
		"single quotes":          {replace(`"people_idp"`, `'people_idp'`), CodeSyntax, "*"},
		"unquoted member name":   {replace(`"on_success":`, `on_success:`), CodeSyntax, "*"},
		"comment":                {[]byte("// policy\n" + DeployReviewJSON), CodeSyntax, "*"},
		"leading zero":           {replace(`"min": 1,`, `"min": 01,`), CodeSyntax, "*"},
		"plus sign":              {replace(`"min": 1,`, `"min": +1,`), CodeSyntax, "*"},
		"not a number":           {replace(`"min": 1,`, `"min": NaN,`), CodeSyntax, "*"},
		"raw control character":  {replace(`"people_idp"`, "\"people\tidp\""), CodeSyntax, "*"},
		"invalid escape":         {replace(`"people_idp"`, `"people\xidp"`), CodeSyntax, "*"},

		// Closed objects, required members, JSON kinds and no null.
		"not an object":            {[]byte(`[]`), CodeType, ""},
		"null document":            {[]byte(`null`), CodeType, ""},
		"unknown root member":      {doc(func(d map[string]any) { d["extra"] = json.Number("1") }), CodeUnknownMember, "/extra"},
		"unknown statement member": {doc(func(d map[string]any) { at(d, "statements", "approve")["weight"] = json.Number("1") }), CodeUnknownMember, "/statements/approve/weight"},
		"unknown leaf member":      {doc(func(d map[string]any) { leaf(d, 0)["weight"] = json.Number("1") }), CodeUnknownMember, "/success/all_of/0/weight"},
		"unknown eligible member":  {doc(func(d map[string]any) { at(leaf(d, 0), "eligible")["team"] = "x" }), CodeUnknownMember, "/success/all_of/0/eligible/team"},
		"unknown exclusion member": {doc(func(d map[string]any) { exclusion(d)["scope"] = "x" }), CodeUnknownMember, "/success/all_of/0/exclude/0/scope"},
		"unknown member_of member": {doc(func(d map[string]any) { at(leaf(d, 1), "eligible", "member_of")["key"] = "team" }), CodeUnknownMember, "/success/all_of/1/eligible/member_of/key"},
		"key ref member_of":        {doc(func(d map[string]any) { at(leaf(d, 1), "eligible")["member_of"] = map[string]any{"key": "team"} }), CodeUnknownMember, "/success/all_of/1/eligible/member_of/key"},
		"combinator with id":       {doc(func(d map[string]any) { at(d, "success")["id"] = "x" }), CodeUnknownMember, "/success/id"},
		"all_of and any_of":        {doc(func(d map[string]any) { at(d, "success")["any_of"] = at(d, "success")["all_of"] }), CodeConflict, "/success/any_of"},
		"missing statements":       {doc(func(d map[string]any) { delete(d, "statements") }), CodeMissingMember, "/statements"},
		"missing success":          {doc(func(d map[string]any) { delete(d, "success") }), CodeMissingMember, "/success"},
		"missing on_success":       {doc(func(d map[string]any) { delete(d, "on_success") }), CodeMissingMember, "/on_success"},
		"missing disclosure":       {doc(func(d map[string]any) { delete(d, "disclosure") }), CodeMissingMember, "/disclosure"},
		"missing leaf id":          {doc(func(d map[string]any) { delete(leaf(d, 0), "id") }), CodeMissingMember, "/success/all_of/0/id"},
		"missing require_presence": {doc(func(d map[string]any) { delete(leaf(d, 1), "require_presence") }), CodeMissingMember, "/success/all_of/1/require_presence"},
		"missing collapse_via":     {doc(func(d map[string]any) { delete(d["failure"].(map[string]any), "collapse_via") }), CodeMissingMember, "/failure/collapse_via"},
		"null failure":             {doc(func(d map[string]any) { d["failure"] = nil }), CodeType, "/failure"},
		"null exclusive_group":     {doc(func(d map[string]any) { at(d, "statements", "ci_pass")["exclusive_group"] = nil }), CodeType, "/statements/ci_pass/exclusive_group"},
		"string min":               {doc(func(d map[string]any) { leaf(d, 0)["min"] = "1" }), CodeType, "/success/all_of/0/min"},
		"boolean presence string":  {doc(func(d map[string]any) { leaf(d, 0)["require_presence"] = "yes" }), CodeType, "/success/all_of/0/require_presence"},
		"statements array":         {doc(func(d map[string]any) { d["statements"] = []any{} }), CodeType, "/statements"},
		"issuer number":            {doc(func(d map[string]any) { at(d, "statements", "approve")["issuers"] = []any{json.Number("1")} }), CodeType, "/statements/approve/issuers/0"},
		"null protected literal":   {doc(func(d map[string]any) { at(leaf(d, 0), "eligible", "protected_field")["employment"] = nil }), CodeType, "/success/all_of/0/eligible/protected_field/employment"},
		"object protected literal": {doc(func(d map[string]any) { at(leaf(d, 0), "eligible", "protected_field")["employment"] = map[string]any{} }), CodeType, "/success/all_of/0/eligible/protected_field/employment"},

		// Numbers are canonical integer literals in the exact double domain.
		"fractional min": {doc(func(d map[string]any) { leaf(d, 0)["min"] = json.Number("1.5") }), CodeValue, "/success/all_of/0/min"},
		"min 1.0":        {doc(func(d map[string]any) { leaf(d, 0)["min"] = json.Number("1.0") }), CodeValue, "/success/all_of/0/min"},
		"min 1e0":        {doc(func(d map[string]any) { leaf(d, 0)["min"] = json.Number("1e0") }), CodeValue, "/success/all_of/0/min"},
		"min -0":         {doc(func(d map[string]any) { leaf(d, 0)["min"] = json.Number("-0") }), CodeValue, "/success/all_of/0/min"},
		"min 0":          {doc(func(d map[string]any) { leaf(d, 0)["min"] = json.Number("0") }), CodeValue, "/success/all_of/0/min"},
		"min negative":   {doc(func(d map[string]any) { leaf(d, 0)["min"] = json.Number("-1") }), CodeValue, "/success/all_of/0/min"},
		"min over bound": {doc(func(d map[string]any) { leaf(d, 0)["min"] = json.Number("5001") }), CodeValue, "/success/all_of/0/min"},
		"min overflow":   {doc(func(d map[string]any) { leaf(d, 0)["min"] = json.Number("99999999999999999999") }), CodeValue, "/success/all_of/0/min"},
		"inexact protected integer": {doc(func(d map[string]any) {
			at(leaf(d, 0), "eligible", "protected_field")["level"] = json.Number("9007199254740993")
		}), CodeValue, "/success/all_of/0/eligible/protected_field/level"},
		"fractional protected literal": {doc(func(d map[string]any) { at(leaf(d, 0), "eligible", "protected_field")["level"] = json.Number("1.5") }), CodeValue, "/success/all_of/0/eligible/protected_field/level"},

		// Explicit defaults the typed model would erase.
		"explicit live session false": {doc(func(d map[string]any) { leaf(d, 0)["require_live_session"] = false }), CodeValue, "/success/all_of/0/require_live_session"},
		"empty exclude":               {doc(func(d map[string]any) { leaf(d, 0)["exclude"] = []any{} }), CodeValue, "/success/all_of/0/exclude"},
		"empty distinct_duties":       {doc(func(d map[string]any) { d["distinct_duties"] = []any{} }), CodeValue, "/distinct_duties"},
		"empty exclusive_group":       {doc(func(d map[string]any) { at(d, "statements", "ci_pass")["exclusive_group"] = "" }), CodeValue, "/statements/ci_pass/exclusive_group"},
		"empty on_failure":            {doc(func(d map[string]any) { d["on_failure"] = "" }), CodeValue, "/on_failure"},
		"empty on_success":            {doc(func(d map[string]any) { d["on_success"] = "" }), CodeValue, "/on_success"},

		// Statement rules.
		"no statements":           {doc(func(d map[string]any) { d["statements"] = map[string]any{} }), CodeValue, "/statements"},
		"empty issuers":           {doc(func(d map[string]any) { at(d, "statements", "approve")["issuers"] = []any{} }), CodeValue, "/statements/approve/issuers"},
		"empty installations":     {doc(func(d map[string]any) { at(d, "statements", "approve")["installations"] = []any{} }), CodeValue, "/statements/approve/installations"},
		"duplicate issuer":        {doc(func(d map[string]any) { at(d, "statements", "approve")["issuers"] = []any{"people_idp", "people_idp"} }), CodeValue, "/statements/approve/issuers/1"},
		"duplicate evidence kind": {doc(func(d map[string]any) { at(d, "statements", "approve")["evidence_kinds"] = []any{"sbom", "sbom"} }), CodeValue, "/statements/approve/evidence_kinds/1"},
		"invalid installation":    {doc(func(d map[string]any) { at(d, "statements", "approve")["installations"] = []any{"prod uction"} }), CodeValue, "/statements/approve/installations/0"},
		"bad visibility":          {doc(func(d map[string]any) { at(d, "statements", "approve")["visibility"] = "public" }), CodeValue, "/statements/approve/visibility"},
		"invalid statement key":   {doc(func(d map[string]any) { at(d, "statements")["app.rove"] = at(d, "statements", "approve") }), CodeValue, "/statements/app.rove"},

		// Leaf and tree rules.
		"unknown statement": {doc(func(d map[string]any) { leaf(d, 0)["statement"] = "deploy" }), CodeReference, "/success/all_of/0/statement"},
		"duplicate leaf id": {doc(func(d map[string]any) { d["failure"].(map[string]any)["id"] = "verification" }), CodeValue, "/failure/id"},
		"invalid leaf id":   {doc(func(d map[string]any) { leaf(d, 0)["id"] = "human approval" }), CodeValue, "/success/all_of/0/id"},
		"empty all_of":      {doc(func(d map[string]any) { at(d, "success")["all_of"] = []any{} }), CodeValue, "/success/all_of"},
		"empty any_of":      {doc(func(d map[string]any) { d["failure"] = map[string]any{"any_of": []any{}} }), CodeValue, "/failure/any_of"},
		"33 leaves":         {doc(func(d map[string]any) { d["success"] = map[string]any{"any_of": approveLeaves(MaxLeaves)} }), CodeLimit, "/failure"},
		"tree depth 9": {doc(func(d map[string]any) {
			var n any = leaf(d, 0)
			for range MaxTreeDepth {
				n = map[string]any{"all_of": []any{n}}
			}
			d["success"] = n
		}), CodeLimit, "/success" + strings.Repeat("/all_of/0", MaxTreeDepth)},
		"empty principal types": {doc(func(d map[string]any) { at(leaf(d, 0), "eligible")["principal_types"] = []any{} }), CodeValue, "/success/all_of/0/eligible/principal_types"},
		"empty protected_field": {doc(func(d map[string]any) { at(leaf(d, 0), "eligible")["protected_field"] = map[string]any{} }), CodeValue, "/success/all_of/0/eligible/protected_field"},
		"member_of branch 1":    {doc(func(d map[string]any) { at(leaf(d, 1), "eligible", "member_of")["branch"] = json.Number("1") }), CodeValue, "/success/all_of/1/eligible/member_of"},
		"member_of empty id":    {doc(func(d map[string]any) { at(leaf(d, 1), "eligible", "member_of")["id"] = "" }), CodeValue, "/success/all_of/1/eligible/member_of"},
		"collapse_via sponsor":  {doc(func(d map[string]any) { leaf(d, 0)["collapse_via"] = "sponsor" }), CodeValue, "/success/all_of/0/collapse_via"},
		"collapse without depth": {doc(func(d map[string]any) {
			leaf(d, 0)["collapse_via"] = map[string]any{"relation": "sponsored_by", "terminal_type": "human"}
		}), CodeMissingMember, "/success/all_of/0/collapse_via/max_depth"},
		"collapse depth 9": {doc(func(d map[string]any) {
			leaf(d, 0)["collapse_via"] = map[string]any{"relation": "sponsored_by", "terminal_type": "human", "max_depth": json.Number("9")}
		}), CodeValue, "/success/all_of/0/collapse_via/max_depth"},
		"bad exclusion key":      {doc(func(d map[string]any) { exclusion(d)["key"] = "sponsor" }), CodeValue, "/success/all_of/0/exclude/0/key"},
		"invalid exclusion duty": {doc(func(d map[string]any) { exclusion(d)["duty"] = "author/duty" }), CodeValue, "/success/all_of/0/exclude/0/duty"},
		"duplicate exclusion": {doc(func(d map[string]any) {
			leaf(d, 0)["exclude"] = []any{exclusion(d), map[string]any{"duty": "guarded_subject_author", "key": "person_or_issuing_user_sponsor"}}
		}), CodeValue, "/success/all_of/0/exclude/1"},
		"mixed presence": {doc(func(d map[string]any) {
			addLeaf(d, map[string]any{"id": "second_human", "min": json.Number("1"), "statement": "approve",
				"eligible": map[string]any{"principal_types": []any{"contractor", "human"}}, "collapse_via": "self", "require_presence": false})
		}), CodeConflict, "/success/all_of/2/require_presence"},

		// Outcome pairing, timeout, distinct duties and disclosure.
		"on_failure without failure": {doc(func(d map[string]any) { delete(d, "failure") }), CodeMissingMember, "/failure"},
		"failure without on_failure": {doc(func(d map[string]any) { delete(d, "on_failure") }), CodeMissingMember, "/on_failure"},
		"invalid on_success":         {doc(func(d map[string]any) { d["on_success"] = "authorize release" }), CodeValue, "/on_success"},
		"failure timeout without action": {doc(func(d map[string]any) {
			d["timeout"] = map[string]any{"after_ns": json.Number("3600000000000"), "disposition": "failure"}
		}), CodeMissingMember, "/timeout/action"},
		"escalate timeout with action": {doc(func(d map[string]any) {
			d["timeout"] = map[string]any{"after_ns": json.Number("3600000000000"), "disposition": "escalate", "action": "reject_release"}
		}), CodeConflict, "/timeout/action"},
		"stale timeout with action": {doc(func(d map[string]any) {
			d["timeout"] = map[string]any{"after_ns": json.Number("3600000000000"), "disposition": "stale", "action": "reject_release"}
		}), CodeConflict, "/timeout/action"},
		"bad timeout disposition": {doc(func(d map[string]any) {
			d["timeout"] = map[string]any{"after_ns": json.Number("3600000000000"), "disposition": "expire"}
		}), CodeValue, "/timeout/disposition"},
		"zero timeout": {doc(func(d map[string]any) {
			d["timeout"] = map[string]any{"after_ns": json.Number("0"), "disposition": "stale"}
		}), CodeValue, "/timeout/after_ns"},
		"inexact timeout": {doc(func(d map[string]any) {
			d["timeout"] = map[string]any{"after_ns": json.Number("9007199254740993"), "disposition": "stale"}
		}), CodeValue, "/timeout/after_ns"},
		"timeout beyond int64": {doc(func(d map[string]any) {
			d["timeout"] = map[string]any{"after_ns": json.Number("9223372036854775808"), "disposition": "stale"}
		}), CodeValue, "/timeout/after_ns"},
		"fractional timeout": {doc(func(d map[string]any) {
			d["timeout"] = map[string]any{"after_ns": json.Number("1.5"), "disposition": "stale"}
		}), CodeValue, "/timeout/after_ns"},
		"unknown timeout member": {doc(func(d map[string]any) {
			d["timeout"] = map[string]any{"after_ns": json.Number("1"), "disposition": "stale", "ttl": json.Number("1")}
		}), CodeUnknownMember, "/timeout/ttl"},
		"distinct duty unknown leaf": {doc(func(d map[string]any) { d["distinct_duties"] = []any{[]any{"human_approval", "release_manager"}} }), CodeReference, "/distinct_duties/0/1"},
		"distinct duty single leaf":  {doc(func(d map[string]any) { d["distinct_duties"] = []any{[]any{"human_approval"}} }), CodeValue, "/distinct_duties/0"},
		"distinct duty repeated":     {doc(func(d map[string]any) { d["distinct_duties"] = []any{[]any{"veto", "veto"}} }), CodeValue, "/distinct_duties/0/1"},
		"bad disclosure":             {doc(func(d map[string]any) { d["disclosure"] = "public" }), CodeValue, "/disclosure"},
	}
	for name, tc := range cases {
		_, err := DecodePolicy(tc.doc)
		if !isDefinitionError(err, tc.code, tc.path) {
			t.Errorf("%s: err = %v; want %s at %q", name, err, tc.code, tc.path)
		}
	}
}

func TestValidateGoConstructedPolicies(t *testing.T) {
	valid := DeployReview()
	if err := valid.Validate(); err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		mutate func(*Policy)
		code   DefinitionCode
		path   string
	}{
		"empty node":       {func(p *Policy) { p.Success = Node{} }, CodeValue, "/success"},
		"two arms":         {func(p *Policy) { p.Success.AnyOf = p.Success.AllOf }, CodeValue, "/success"},
		"empty any_of":     {func(p *Policy) { p.Failure = &Node{AnyOf: []Node{}} }, CodeValue, "/failure/any_of"},
		"partial collapse": {func(p *Policy) { p.Success.AllOf[0].Leaf.CollapseVia = Collapse{MaxDepth: 2} }, CodeValue, "/success/all_of/0/collapse_via"},
		"bad scalar": {func(p *Policy) {
			p.Success.AllOf[0].Leaf.Eligible.ProtectedField["employment"] = Scalar{Kind: ScalarInteger, Value: "01"}
		}, CodeValue, "/success/all_of/0/eligible/protected_field/employment"},
		"key member_of": {func(p *Policy) {
			ref := model.RefByKey("team")
			p.Success.AllOf[1].Leaf.Eligible.MemberOf = &ref
		}, CodeValue, "/success/all_of/1/eligible/member_of"},
		"missing on_success": {func(p *Policy) { p.OnSuccess = "" }, CodeMissingMember, "/on_success"},
		"bad disclosure":     {func(p *Policy) { p.Disclosure = "" }, CodeValue, "/disclosure"},
	} {
		p := DeployReview()
		tc.mutate(&p)
		if err := p.Validate(); !isDefinitionError(err, tc.code, tc.path) {
			t.Errorf("%s: err = %v; want %s at %q", name, err, tc.code, tc.path)
		}
		if _, err := p.Digest(); err == nil {
			t.Errorf("%s: an invalid policy has a digest", name)
		}
	}
	// Empty optional collections are absent in Go values.
	p := DeployReview()
	p.Success.AllOf[1].Leaf.Exclude = []Exclusion{}
	p.DistinctDuties = [][]string{}
	if got, _ := p.Digest(); got != deployReviewDigest {
		t.Error("empty Go collections changed the digest")
	}
	// Clone shares nothing.
	c := valid.Clone()
	c.Success.AllOf[0].Leaf.Eligible.ProtectedField["employment"] = StringScalar("former")
	c.Success.AllOf[1].Leaf.Eligible.MemberOf.ID = "other"
	c.Statements[StatementApprove].Issuers[0] = "x"
	if !reflect.DeepEqual(valid, DeployReview()) {
		t.Error("Clone shares state with the original")
	}
}

func TestDecodeFragmentRefusals(t *testing.T) {
	obligation := func(mutate func(map[string]any)) []byte {
		var d map[string]any
		dec := json.NewDecoder(strings.NewReader(designObligationBlock))
		dec.UseNumber()
		if err := dec.Decode(&d); err != nil {
			t.Fatal(err)
		}
		mutate(d)
		return encode(t, d)
	}
	deployAction := func(d map[string]any) map[string]any { return at(d, "workflows", "shipment", "actions", "deploy") }
	for name, tc := range map[string]struct {
		doc  []byte
		code DefinitionCode
		path string
	}{
		"unknown top-level member": {obligation(func(d map[string]any) { d["statuses"] = map[string]any{} }), CodeUnknownMember, "/statuses"},
		"unknown type member":      {obligation(func(d map[string]any) { at(d, "types", "review")["ready_order"] = "x" }), CodeUnknownMember, "/types/review/ready_order"},
		"field outside subset":     {obligation(func(d map[string]any) { at(d, "types", "release", "fields", "artifact_digest")["type"] = "timestamp" }), CodeValue, "/types/release/fields/artifact_digest/type"},
		"enum without values":      {obligation(func(d map[string]any) { at(d, "types", "release", "fields", "artifact_digest")["type"] = "enum" }), CodeValue, "/types/release/fields/artifact_digest/values"},
		"bad write class":          {obligation(func(d map[string]any) { at(d, "types", "release", "fields", "artifact_digest")["write"] = "anyone" }), CodeValue, "/types/release/fields/artifact_digest/write"},
		"self and relation":        {obligation(func(d map[string]any) { at(deployAction(d), "obligation", "gate")["self"] = true }), CodeConflict, "/workflows/shipment/actions/deploy/obligation/gate"},
		"self false":               {obligation(func(d map[string]any) { at(deployAction(d), "obligation")["gate"] = map[string]any{"self": false} }), CodeValue, "/workflows/shipment/actions/deploy/obligation/gate/self"},
		"empty gate":               {obligation(func(d map[string]any) { at(deployAction(d), "obligation")["gate"] = map[string]any{} }), CodeMissingMember, "/workflows/shipment/actions/deploy/obligation/gate"},
		"default not a target":     {obligation(func(d map[string]any) { deployAction(d)["default"] = "staged" }), CodeReference, "/workflows/shipment/actions/deploy/default"},
		"unknown from status":      {obligation(func(d map[string]any) { deployAction(d)["from"] = []any{"draft"} }), CodeReference, "/workflows/shipment/actions/deploy/from/0"},
		"empty from":               {obligation(func(d map[string]any) { deployAction(d)["from"] = []any{} }), CodeValue, "/workflows/shipment/actions/deploy/from"},
		"initial not a status":     {obligation(func(d map[string]any) { at(d, "workflows", "assessment")["initial"] = "draft" }), CodeReference, "/workflows/assessment/initial"},
		"bad target arm":           {obligation(func(d map[string]any) { at(d, "edge_kinds", "review_gate")["target_arms"] = []any{"remote"} }), CodeValue, "/edge_kinds/review_gate/target_arms/0"},
		"bad on_delete":            {obligation(func(d map[string]any) { at(d, "edge_kinds", "review_gate")["on_delete"] = "cascade" }), CodeValue, "/edge_kinds/review_gate/on_delete"},
		"duplicate type key":       {[]byte(strings.Replace(designObligationBlock, `"types": {`, `"types": {"review":{"name":"R","workflow":"assessment"},`, 1)), CodeDuplicate, "/types/review"},
	} {
		_, err := DecodeFragment(tc.doc)
		if !isDefinitionError(err, tc.code, tc.path) {
			t.Errorf("%s: err = %v; want %s at %q", name, err, tc.code, tc.path)
		}
	}

	policies, err := DecodeFragment([]byte(designPolicyBlock))
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		mutate func(map[string]any)
		code   DefinitionCode
		path   string
	}{
		"local arm required":   {func(d map[string]any) { at(d, "edge_kinds", "review_gate")["target_arms"] = []any{"local", "external"} }, CodeConflict, "/edge_kinds/review_gate/target_arms"},
		"restrict required":    {func(d map[string]any) { at(d, "edge_kinds", "review_gate")["on_delete"] = "detach" }, CodeConflict, "/edge_kinds/review_gate/on_delete"},
		"subject not a source": {func(d map[string]any) { at(d, "edge_kinds", "review_gate")["source_types"] = []any{"review"} }, CodeConflict, "/edge_kinds/review_gate/source_types"},
		"two gate types": {func(d map[string]any) {
			at(d, "edge_kinds", "review_gate")["target_types"] = []any{"review", "release"}
		}, CodeConflict, "/edge_kinds/review_gate/target_types"},
		"gate binds no policy":   {func(d map[string]any) { delete(at(d, "types", "review"), "attestation_policy") }, CodeConflict, "/types/review/attestation_policy"},
		"unknown relation":       {func(d map[string]any) { at(deployActionOf(d), "obligation", "gate")["relation"] = "approval_gate" }, CodeReference, "/workflows/shipment/actions/deploy/obligation/gate/relation"},
		"unknown workload field": {func(d map[string]any) { at(deployActionOf(d), "obligation")["workload_fields"] = []any{"version"} }, CodeReference, "/workflows/shipment/actions/deploy/obligation/workload_fields/0"},
		"gate lacks outcome":     {func(d map[string]any) { delete(at(d, "workflows", "assessment", "actions"), "reject_release") }, CodeReference, "/workflows/assessment/actions/reject_release"},
		"unknown workflow":       {func(d map[string]any) { at(d, "types", "release")["workflow"] = "delivery" }, CodeReference, "/types/release/workflow"},
		"self gate needs policy": {func(d map[string]any) { at(deployActionOf(d), "obligation")["gate"] = map[string]any{"self": true} }, CodeConflict, "/workflows/shipment/actions/deploy/obligation/gate"},
	} {
		var d map[string]any
		dec := json.NewDecoder(strings.NewReader(designObligationBlock))
		dec.UseNumber()
		if err := dec.Decode(&d); err != nil {
			t.Fatal(err)
		}
		tc.mutate(d)
		f, err := DecodeFragment(encode(t, d))
		if err != nil {
			t.Fatalf("%s: decode: %v", name, err)
		}
		merged, err := f.Merge(policies)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := merged.Link(); !isDefinitionError(err, tc.code, tc.path) {
			t.Errorf("%s: link err = %v; want %s at %q", name, err, tc.code, tc.path)
		}
	}
}

func deployActionOf(d map[string]any) map[string]any {
	return at(d, "workflows", "shipment", "actions", "deploy")
}

// isDefinitionError matches a typed refusal by code and JSON pointer; the
// path "*" matches any pointer.
func isDefinitionError(err error, code DefinitionCode, path string) bool {
	var de *DefinitionError
	return errors.As(err, &de) && de.Code == code && (path == "*" || de.Path == path)
}

// deployDoc decodes DeployReviewJSON into generic JSON with literal numbers.
func deployDoc(t *testing.T) map[string]any {
	t.Helper()
	var d map[string]any
	dec := json.NewDecoder(strings.NewReader(DeployReviewJSON))
	dec.UseNumber()
	if err := dec.Decode(&d); err != nil {
		t.Fatal(err)
	}
	return d
}

func encode(t *testing.T, v any) []byte {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// withMember inserts one raw member at the start of DeployReviewJSON.
func withMember(t *testing.T, member string) []byte {
	t.Helper()
	return []byte("{" + member + "," + strings.TrimPrefix(strings.TrimSpace(DeployReviewJSON), "{"))
}

func at(d map[string]any, path ...string) map[string]any {
	for _, name := range path {
		d = d[name].(map[string]any)
	}
	return d
}

// leaf returns success.all_of[i] of the deploy document.
func leaf(d map[string]any, i int) map[string]any {
	return at(d, "success")["all_of"].([]any)[i].(map[string]any)
}

func exclusion(d map[string]any) map[string]any {
	return leaf(d, 0)["exclude"].([]any)[0].(map[string]any)
}

func addLeaf(d map[string]any, l map[string]any) {
	success := at(d, "success")
	success["all_of"] = append(success["all_of"].([]any), l)
}

// approveLeaves returns n distinct approve leaves for leaf-count tests.
func approveLeaves(n int) []any {
	out := make([]any, n)
	for i := range out {
		out[i] = map[string]any{"id": fmt.Sprintf("approval_%02d", i), "min": json.Number("1"), "statement": "approve",
			"eligible": map[string]any{"principal_types": []any{"human"}}, "collapse_via": "self", "require_presence": true}
	}
	return out
}
