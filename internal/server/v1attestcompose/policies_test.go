package v1attestcompose

import (
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/buildbetter-app/plugs/internal/core/gateattest"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology/edition2"
)

// Reviewed digests of the V1 extension document. The catalog digest is also
// pinned in the edition-2 compiler tests and the v1ordinary cells; the
// derived attest digest is the RFC 8785 digest of the attest model of the
// same deploy_review policy (an independent probe found the same value).
const (
	v1CatalogDigest       = "4bd53219b91b93869e076a66e9dd23dd0f466c7004130c282c2a62397d365b81"
	v1DerivedAttestDigest = "d9f41efc8b8d9ea207521eed2cf325e727eb60a1ca0c98bbce0afd8ab55172ff"
)

// freshV1Layer compiles a new V1 layer. Catalog accessors share maps with
// the catalog, so a test tampers only with a layer it compiled itself.
func freshV1Layer(t *testing.T) *edition2.Catalog {
	t.Helper()
	return compileLayer(t, edition2.V1ExtensionDocument())
}

func compileLayer(t *testing.T, document []byte) *edition2.Catalog {
	t.Helper()
	layer, err := edition2.Compile(document)
	if err != nil {
		t.Fatalf("compile the policy document: %v", err)
	}
	return layer
}

// documentMember reads one attestation_policies member of a document with
// a plain decoder, independent of the adapter's own reading.
func documentMember(t *testing.T, document []byte, name string) []byte {
	t.Helper()
	var value map[string]json.RawMessage
	if err := json.Unmarshal(document, &value); err != nil {
		t.Fatal(err)
	}
	var policies map[string]json.RawMessage
	if err := json.Unmarshal(value["attestation_policies"], &policies); err != nil {
		t.Fatal(err)
	}
	member, ok := policies[name]
	if !ok {
		t.Fatalf("the document has no policy %q", name)
	}
	return member
}

// strictDecode is gateattest's own strict decode of a document member.
func strictDecode(t *testing.T, document []byte, name string) gateattest.Policy {
	t.Helper()
	policy, err := gateattest.DecodePolicy(documentMember(t, document, name))
	if err != nil {
		t.Fatalf("strict attest decode of %s: %v", name, err)
	}
	return policy
}

// variant replaces exactly one occurrence of old in the V1 document.
func variant(t *testing.T, old, replacement string) []byte {
	t.Helper()
	document := string(edition2.V1ExtensionDocument())
	if strings.Count(document, old) != 1 {
		t.Fatalf("the V1 document does not contain exactly one %q", old)
	}
	return []byte(strings.Replace(document, old, replacement, 1))
}

func newV1Policies(t *testing.T) *Policies {
	t.Helper()
	policies, err := NewPolicies(PolicySource{Layer: freshV1Layer(t), Document: edition2.V1ExtensionDocument(), Pins: V1PolicyPins()})
	if err != nil {
		t.Fatalf("construct the V1 policies: %v", err)
	}
	return policies
}

func TestPoliciesServeTheV1PolicyOnlyUnderItsEditionTwoDigest(t *testing.T) {
	layer := freshV1Layer(t)
	if layer.Digest != v1CatalogDigest {
		t.Fatalf("V1 catalog digest %s, want the reviewed %s", layer.Digest, v1CatalogDigest)
	}
	if got := layer.Policies[edition2.V1DeployPolicy].Digest; got != V1DeployReviewDigest {
		t.Fatalf("compiled deploy_review digest %s, want the reviewed %s", got, V1DeployReviewDigest)
	}
	policies, err := NewPolicies(PolicySource{Layer: layer, Document: edition2.V1ExtensionDocument(), Pins: V1PolicyPins()})
	if err != nil {
		t.Fatalf("construct the V1 policies: %v", err)
	}
	if digest, ok := policies.Digest(edition2.V1DeployPolicy); !ok || digest != V1DeployReviewDigest {
		t.Fatalf("served digest %q %t, want %s", digest, ok, V1DeployReviewDigest)
	}
	if digest, ok := policies.AttestDigest(edition2.V1DeployPolicy); !ok || digest != v1DerivedAttestDigest {
		t.Fatalf("attest digest %q %t, want %s", digest, ok, v1DerivedAttestDigest)
	}
	if policies.LayerDigest() != v1CatalogDigest {
		t.Fatalf("layer digest %s, want %s", policies.LayerDigest(), v1CatalogDigest)
	}

	// The served policy is exactly gateattest's strict decode of the
	// document's own member, under the edition-2 digest only.
	decoded := strictDecode(t, edition2.V1ExtensionDocument(), edition2.V1DeployPolicy)
	got, ok := policies.Policy(edition2.V1DeployPolicy, V1DeployReviewDigest)
	if !ok {
		t.Fatal("deploy_review missed under its edition-2 digest")
	}
	if !reflect.DeepEqual(got, decoded) {
		t.Fatalf("served policy differs from the strict decode:\n got %#v\nwant %#v", got, decoded)
	}
	if digest, err := got.Digest(); err != nil || digest != v1DerivedAttestDigest {
		t.Fatalf("served policy attest digest %q %v, want %s", digest, err, v1DerivedAttestDigest)
	}
	ownDigest, ok := gateattest.DeployReviewPolicies().Digest(gateattest.DeployReviewPolicy)
	if !ok || ownDigest == v1DerivedAttestDigest || ownDigest == V1DeployReviewDigest {
		t.Fatalf("attest's own deploy_review digest %q must differ from both served digests", ownDigest)
	}
	for _, miss := range []struct{ name, digest string }{
		{edition2.V1DeployPolicy, v1DerivedAttestDigest}, // the derived policy's own attest digest
		{edition2.V1DeployPolicy, ownDigest},             // attest's stricter DeployReview policy
		{edition2.V1DeployPolicy, ""},
		{edition2.V1DeployPolicy, strings.ToUpper(V1DeployReviewDigest)},
		{"unknown_policy", V1DeployReviewDigest},
	} {
		if policy, ok := policies.Policy(miss.name, miss.digest); ok || !reflect.DeepEqual(policy, gateattest.Policy{}) {
			t.Errorf("Policy(%q, %q) hit; only the edition-2 digest may", miss.name, miss.digest)
		}
	}

	// The gate workflow transitions are the review gate's assessment
	// workflow, as attest's own V1 registry resolves them.
	reference := gateattest.DeployReviewPolicies()
	for _, action := range []string{edition2.V1AuthorizeAction, edition2.V1RejectAction} {
		from, to, ok := policies.Transition(edition2.V1ReviewType, action)
		wantFrom, wantTo, wantOK := reference.Transition(gateattest.ReviewGateType, action)
		if !ok || !wantOK || !slices.Equal(from, wantFrom) || to != wantTo {
			t.Fatalf("Transition(review, %s) = %v %q %t, want %v %q", action, from, to, ok, wantFrom, wantTo)
		}
	}
	if from, to, ok := policies.Transition(edition2.V1ReviewType, edition2.V1AuthorizeAction); !slices.Equal(from, []string{"pending"}) || to != "accepted" || !ok {
		t.Fatalf("authorize_release = %v %q %t, want [pending] accepted", from, to, ok)
	}
	if from, to, ok := policies.Transition(edition2.V1ReviewType, edition2.V1RejectAction); !slices.Equal(from, []string{"pending"}) || to != "declined" || !ok {
		t.Fatalf("reject_release = %v %q %t, want [pending] declined", from, to, ok)
	}
	for _, miss := range [][2]string{{edition2.V1ReviewType, edition2.V1DeployAction}, {edition2.V1ReleaseType, edition2.V1DeployAction}, {"unknown", edition2.V1AuthorizeAction}} {
		if _, _, ok := policies.Transition(miss[0], miss[1]); ok {
			t.Errorf("Transition(%s, %s) resolved; only gate types with an attestation policy are served", miss[0], miss[1])
		}
	}
}

// Every policy the port returns is a copy: changing one cannot change the
// next answer.
func TestPoliciesReturnCopies(t *testing.T) {
	policies := newV1Policies(t)
	decoded := strictDecode(t, edition2.V1ExtensionDocument(), edition2.V1DeployPolicy)
	first, ok := policies.Policy(edition2.V1DeployPolicy, V1DeployReviewDigest)
	if !ok {
		t.Fatal("deploy_review missed")
	}
	approve := first.Statements[edition2.V1ApproveStatement]
	approve.Issuers[0] = "mutated_issuer"
	first.Statements[edition2.V1ApproveStatement] = approve
	first.Success.AllOf[0].Leaf.Min = 99
	first.Success.AllOf[0].Leaf.Exclude[0].Duty = "mutated_duty"
	first.Failure.Leaf.Eligible.PrincipalTypes[0] = "mutated_type"
	second, ok := policies.Policy(edition2.V1DeployPolicy, V1DeployReviewDigest)
	if !ok || !reflect.DeepEqual(second, decoded) {
		t.Fatalf("a mutated answer changed the next one:\n got %#v\nwant %#v", second, decoded)
	}
	from, _, _ := policies.Transition(edition2.V1ReviewType, edition2.V1AuthorizeAction)
	from[0] = "mutated_status"
	if again, _, _ := policies.Transition(edition2.V1ReviewType, edition2.V1AuthorizeAction); !slices.Equal(again, []string{"pending"}) {
		t.Fatalf("a mutated transition changed the next one: %v", again)
	}
}

// Construction fails loudly on a tampered policy, a wrong pin, a missing
// pin and every other disagreement between the layer, its document and the
// pins.
func TestPoliciesRefuseTamperedOrMispinnedSources(t *testing.T) {
	tamperedDocument := variant(t, `"id": "human_approval", "min": 1,`, `"id": "human_approval", "min": 2,`)
	tamperedLayer := compileLayer(t, tamperedDocument)
	tamperedDigest := tamperedLayer.Policies[edition2.V1DeployPolicy].Digest
	if !strings.HasPrefix(tamperedDigest, "e9f798ef") || !strings.HasSuffix(tamperedDigest, "42b1") {
		t.Fatalf("the min-2 document compiles deploy_review to %s; the design probe found e9f798ef...42b1", tamperedDigest)
	}
	cases := []struct {
		name string
		src  func(t *testing.T) PolicySource
		// mention lists text the error must name, such as both digests.
		mention []string
	}{
		{
			name: "document with human_approval.min 2 and its own fresh layer, V1 pins",
			src: func(t *testing.T) PolicySource {
				return PolicySource{Layer: compileLayer(t, tamperedDocument), Document: tamperedDocument, Pins: V1PolicyPins()}
			},
			mention: []string{tamperedDigest, V1DeployReviewDigest},
		},
		{
			name: "fresh layer whose compiled leaf min was edited, digest left stale",
			src: func(t *testing.T) PolicySource {
				layer := freshV1Layer(t)
				policy := layer.Policies[edition2.V1DeployPolicy]
				policy.Success.AllOf[0].Min = 2
				layer.Policies[edition2.V1DeployPolicy] = policy
				return PolicySource{Layer: layer, Document: edition2.V1ExtensionDocument(), Pins: V1PolicyPins()}
			},
			mention: []string{tamperedDigest, V1DeployReviewDigest},
		},
		{
			name: "fresh layer whose recorded policy digest was replaced",
			src: func(t *testing.T) PolicySource {
				layer := freshV1Layer(t)
				policy := layer.Policies[edition2.V1DeployPolicy]
				policy.Digest = tamperedDigest
				layer.Policies[edition2.V1DeployPolicy] = policy
				return PolicySource{Layer: layer, Document: edition2.V1ExtensionDocument(), Pins: map[string]string{edition2.V1DeployPolicy: tamperedDigest}}
			},
			mention: []string{V1DeployReviewDigest, tamperedDigest},
		},
		{
			name: "fresh layer whose canonical bytes were replaced",
			src: func(t *testing.T) PolicySource {
				layer := freshV1Layer(t)
				policy := layer.Policies[edition2.V1DeployPolicy]
				policy.Canonical = tamperedLayer.Policies[edition2.V1DeployPolicy].Canonical
				layer.Policies[edition2.V1DeployPolicy] = policy
				return PolicySource{Layer: layer, Document: edition2.V1ExtensionDocument(), Pins: V1PolicyPins()}
			},
			mention: []string{V1DeployReviewDigest, tamperedDigest},
		},
		{
			name: "fresh layer whose gate workflow target was edited, catalog digest left stale",
			src: func(t *testing.T) PolicySource {
				layer := freshV1Layer(t)
				action := layer.Workflows["assessment"].Actions[edition2.V1AuthorizeAction]
				action.Default = "declined"
				action.Targets = []string{"declined"}
				layer.Workflows["assessment"].Actions[edition2.V1AuthorizeAction] = action
				return PolicySource{Layer: layer, Document: edition2.V1ExtensionDocument(), Pins: V1PolicyPins()}
			},
			mention: []string{v1CatalogDigest},
		},
		{
			name: "good layer with the tampered document",
			src: func(t *testing.T) PolicySource {
				return PolicySource{Layer: freshV1Layer(t), Document: tamperedDocument, Pins: V1PolicyPins()}
			},
			mention: []string{v1CatalogDigest, tamperedLayer.Digest},
		},
		{
			name: "pin set to attest's own DeployReview digest",
			src: func(t *testing.T) PolicySource {
				own, _ := gateattest.DeployReviewPolicies().Digest(gateattest.DeployReviewPolicy)
				return PolicySource{Layer: freshV1Layer(t), Document: edition2.V1ExtensionDocument(), Pins: map[string]string{edition2.V1DeployPolicy: own}}
			},
			mention: []string{V1DeployReviewDigest},
		},
		{
			name: "pin set to the derived policy's attest digest",
			src: func(t *testing.T) PolicySource {
				return PolicySource{Layer: freshV1Layer(t), Document: edition2.V1ExtensionDocument(), Pins: map[string]string{edition2.V1DeployPolicy: v1DerivedAttestDigest}}
			},
			mention: []string{V1DeployReviewDigest, v1DerivedAttestDigest},
		},
		{
			name: "pins naming a policy the layer does not compile",
			src: func(t *testing.T) PolicySource {
				pins := V1PolicyPins()
				pins["missing_policy"] = V1DeployReviewDigest
				return PolicySource{Layer: freshV1Layer(t), Document: edition2.V1ExtensionDocument(), Pins: pins}
			},
			mention: []string{"missing_policy"},
		},
		{
			name: "compiled policy without a pin",
			src: func(t *testing.T) PolicySource {
				return PolicySource{Layer: freshV1Layer(t), Document: edition2.V1ExtensionDocument(), Pins: map[string]string{"other_policy": V1DeployReviewDigest}}
			},
			mention: []string{edition2.V1DeployPolicy, V1DeployReviewDigest},
		},
		{
			name: "no layer",
			src: func(*testing.T) PolicySource {
				return PolicySource{Document: edition2.V1ExtensionDocument(), Pins: V1PolicyPins()}
			},
		},
		{
			name: "no document",
			src: func(t *testing.T) PolicySource {
				return PolicySource{Layer: freshV1Layer(t), Pins: V1PolicyPins()}
			},
		},
		{
			name: "no pins",
			src: func(t *testing.T) PolicySource {
				return PolicySource{Layer: freshV1Layer(t), Document: edition2.V1ExtensionDocument()}
			},
		},
		{
			name: "document that does not compile",
			src: func(t *testing.T) PolicySource {
				return PolicySource{Layer: freshV1Layer(t), Document: []byte(`{"format":"plug.ontology/2"`), Pins: V1PolicyPins()}
			},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			policies, err := NewPolicies(c.src(t))
			if err == nil || policies != nil {
				t.Fatalf("constructed %v from a source that must be refused", policies)
			}
			if !errors.Is(err, ErrPolicyMismatch) {
				t.Fatalf("error %v does not wrap ErrPolicyMismatch", err)
			}
			t.Logf("refused: %v", err)
			for _, text := range c.mention {
				if !strings.Contains(err.Error(), text) {
					t.Errorf("error %q does not name %s", err, text)
				}
			}
		})
	}
}

// Two independent decoders of the same document must agree. The edition-2
// compiler normalizes a member_of ref without a branch to an explicit
// branch 0, while gateattest keeps whether the branch was written, so a
// document whose member_of omits the branch derives a policy that differs
// from gateattest.DecodePolicy of its own member, and construction refuses
// it even when the source is pinned to its own digest. Writing the branch
// makes both decoders agree.
func TestPoliciesRefuseADerivationThatDiffersFromTheStrictDecode(t *testing.T) {
	const verification = `"statement": "ci_pass", "eligible": {"principal_types": ["ci_verifier"]}`
	for _, c := range []struct {
		name   string
		member string
		agree  bool
	}{
		{name: "member_of without a branch", member: `{"id": "0000000001"}`, agree: false},
		{name: "member_of with branch 0", member: `{"id": "0000000001", "branch": 0}`, agree: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			document := variant(t, verification, `"statement": "ci_pass", "eligible": {"principal_types": ["ci_verifier"], "member_of": `+c.member+`}`)
			layer := compileLayer(t, document)
			digest := layer.Policies[edition2.V1DeployPolicy].Digest
			if digest == V1DeployReviewDigest {
				t.Fatal("the member_of variant compiled to the V1 digest")
			}
			decoded := strictDecode(t, document, edition2.V1DeployPolicy)
			policies, err := NewPolicies(PolicySource{Layer: layer, Document: document, Pins: map[string]string{edition2.V1DeployPolicy: digest}})
			if !c.agree {
				if err == nil || policies != nil || !errors.Is(err, ErrPolicyMismatch) || !strings.Contains(err.Error(), "strict decode") || !strings.Contains(err.Error(), digest) {
					t.Fatalf("a derivation that differs from the strict decode was not refused: %v", err)
				}
				derived, derr := derivePolicy(layer.Policies[edition2.V1DeployPolicy])
				if derr != nil || reflect.DeepEqual(derived, decoded) {
					t.Fatalf("the two decoders were expected to differ: %v", derr)
				}
				if got := derived.Success.AllOf[1].Leaf.Eligible.MemberOf; got == nil || got.Branch != model.Natural64(0) {
					t.Fatalf("derived member_of %v, want an explicit branch 0", got)
				}
				if got := decoded.Success.AllOf[1].Leaf.Eligible.MemberOf; got == nil || got.Branch != "" {
					t.Fatalf("decoded member_of %v, want no branch", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("agreeing decoders refused: %v", err)
			}
			got, ok := policies.Policy(edition2.V1DeployPolicy, digest)
			if !ok || !reflect.DeepEqual(got, decoded) {
				t.Fatalf("served %#v %t, want the strict decode %#v", got, ok, decoded)
			}
		})
	}
}

// The derivation helpers refuse shapes the attest model cannot carry.
func TestDerivationRefusesShapesOutsideTheAttestModel(t *testing.T) {
	leaf := edition2.Leaf{ID: "l", Min: 1, Statement: "s", Eligible: edition2.Eligibility{PrincipalTypes: []string{"human"}}, CollapseVia: edition2.CollapseSelf}
	if _, err := deriveLeaf(leaf); err != nil {
		t.Fatalf("a self leaf was refused: %v", err)
	}
	relation := leaf
	relation.CollapseVia = "member_of_team"
	if _, err := deriveLeaf(relation); err == nil {
		t.Error("a relation collapse was derived")
	}
	for name, rule := range map[string]edition2.Rule{
		"empty":             {},
		"leaf and all_of":   {Leaf: &leaf, AllOf: []edition2.Leaf{leaf}},
		"all_of and any_of": {AllOf: []edition2.Leaf{leaf}, AnyOf: []edition2.Leaf{leaf}},
		"empty all_of":      {AllOf: []edition2.Leaf{}},
	} {
		if _, err := deriveRule(rule); err == nil {
			t.Errorf("rule %q was derived", name)
		}
	}
	anyOf, err := deriveRule(edition2.Rule{AnyOf: []edition2.Leaf{leaf, leaf}})
	if err != nil || len(anyOf.AnyOf) != 2 || anyOf.AllOf != nil || anyOf.Leaf != nil || anyOf.AnyOf[0].Leaf == anyOf.AnyOf[1].Leaf {
		t.Fatalf("any_of derived to %#v %v", anyOf, err)
	}
	workflow := func(edit func(*edition2.Action)) edition2.Workflow {
		action := edition2.Action{Key: "settle", Workflow: "gate", From: []string{"open"}, Targets: []string{"done"}, Default: "done"}
		edit(&action)
		return edition2.Workflow{Key: "gate", Statuses: []string{"open", "done"}, Initial: "open", Actions: map[string]edition2.Action{"settle": action}}
	}
	if got, err := deriveWorkflow(workflow(func(*edition2.Action) {})); err != nil || got.Actions["settle"].Default != "done" {
		t.Fatalf("a plain gate workflow was refused: %v", err)
	}
	for name, edit := range map[string]func(*edition2.Action){
		"guards": func(a *edition2.Action) { a.Guards = []string{"g"} },
		"obligation": func(a *edition2.Action) {
			a.Obligation = &edition2.Obligation{Policy: "p", Gate: edition2.GateBinding{Self: true}}
		},
		"key": func(a *edition2.Action) { a.Key = "other" },
	} {
		if _, err := deriveWorkflow(workflow(edit)); err == nil {
			t.Errorf("a gate workflow action with %s was derived", name)
		}
	}
	statements := edition2.Policy{Key: "p", Statements: map[string]edition2.Statement{"s": {Key: "other"}}, Success: edition2.Rule{Leaf: &leaf}}
	if _, err := derivePolicy(statements); err == nil {
		t.Error("a statement compiled under another key was derived")
	}
}
