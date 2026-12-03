package v1adapt_test

import (
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/buildbetter-app/plugs/internal/core/gateattest"
	"github.com/buildbetter-app/plugs/internal/core/gatestate"
	"github.com/buildbetter-app/plugs/internal/core/ontology/edition2"
	"github.com/buildbetter-app/plugs/internal/server/v1attestcompose"
)

// TestAD1PolicyDigest: on the stock Profile I host, the attest Policies
// adapter built from the host's installed edition-2 layer serves
// deploy_review under exactly the digest the ordinary release create path
// seals into the gate instance, and serves nothing under any other digest. A
// tampered policy is refused at construction: a document with a changed
// leaf, a compiled layer edited after sealing, and a wrong pin.
//
// Routes: the release is created on the public wire; the sealed instance is
// a labelled readback of the checkpoint plane; every adapter construction is
// labelled construction (there is no public policy method).
func TestAD1PolicyDigest(t *testing.T) { runCell(t, cellAD1, testAD1PolicyDigest) }

var _ = registerCell(cellAD1, "public-wire release create on the stock Profile I host; labelled readback of the sealed instance; "+
	"construction of the Policies adapter from the host's installed layer and from tampered inputs")

// Digests the Policies adapter must never serve deploy_review under,
// written here and never read back from the code under test: the RFC 8785
// digest of the attest model of the same policy (v1attestcompose
// policies_test.go), attest's own stricter DeployReview policy (gateattest
// policy_test.go), and the deploy_review policy of the V1 document with
// human_approval.min 2 (e9f798ef...42b1 in the design probe; the full value
// was re-derived by this stage's probe run).
const (
	v1DerivedAttestDigest = "d9f41efc8b8d9ea207521eed2cf325e727eb60a1ca0c98bbce0afd8ab55172ff"
	attestOwnDeployDigest = "b2618aa05ee7338b952803abcb9c55eea383ca61a63bcbc5c838c5be8597bbe7"
	tamperedMinTwoDigest  = "e9f798ef96f964a79c73f50fd5230cd6c788be02490543f7e6716a824cf242b1"
)

func testAD1PolicyDigest(f *fixture) {
	// The layer the running host serves (service.Ontology.Edition2), the
	// value the composer's Ports compares its policies against.
	layer := f.ontology.Edition2("")
	if layer == nil {
		f.t.Fatal("the stock Profile I host has no edition-2 layer installed")
	}

	var policies *v1attestcompose.Policies
	f.local("ad1-construct", routeConstruction, func(c *check) {
		c.note("host_layer_digest", layer.Digest)
		c.note("host_layer_is_installed_layer", layer == f.spec.Layer)
		c.expect(layer.Digest == v1ExtensionLayerDigest, "host layer digest %s, want the reviewed %s", layer.Digest, v1ExtensionLayerDigest)
		compiled, ok := layer.Policy(edition2.V1DeployPolicy)
		c.expect(ok && compiled.Digest == v1DeployReviewPolicyDigest, "host layer deploy_review digest %q (%t), want the reviewed %s", compiled.Digest, ok, v1DeployReviewPolicyDigest)
		// The package's own pins must be the reviewed values.
		c.expect(v1attestcompose.V1DeployReviewDigest == v1DeployReviewPolicyDigest, "V1DeployReviewDigest %s, want the reviewed %s", v1attestcompose.V1DeployReviewDigest, v1DeployReviewPolicyDigest)
		pins := v1attestcompose.V1PolicyPins()
		c.expect(reflect.DeepEqual(pins, map[string]string{"deploy_review": v1DeployReviewPolicyDigest}), "V1PolicyPins %v, want exactly deploy_review -> %s", pins, v1DeployReviewPolicyDigest)
		built, err := f.construct("ad1-construct", "host layer, V1 document, V1 pins",
			v1attestcompose.PolicySource{Layer: layer, Document: edition2.V1ExtensionDocument(), Pins: pins})
		if err != nil {
			c.expect(false, "construction from the host's own layer refused: %v", err)
			return
		}
		policies = built
		served, ok := policies.Digest("deploy_review")
		c.expect(ok && served == v1DeployReviewPolicyDigest, "served digest %q (%t), want %s", served, ok, v1DeployReviewPolicyDigest)
		attest, ok := policies.AttestDigest("deploy_review")
		c.expect(ok && attest == v1DerivedAttestDigest, "attest digest %q (%t), want %s", attest, ok, v1DerivedAttestDigest)
		c.expect(policies.LayerDigest() == v1ExtensionLayerDigest, "served layer digest %s, want %s", policies.LayerDigest(), v1ExtensionLayerDigest)
		c.note("served_digest", served)
		c.note("attest_digest", attest)
		c.note("served_layer_digest", policies.LayerDigest())
	})
	if policies == nil {
		f.t.FailNow()
	}

	// The ordinary release create path seals the gate instance.
	g := f.createRelease("ad1-create-release", artifactDigest("ad1-release"), key(f.cell+"/release"))
	f.requireNewGateKeys("ad1-create-release", g, f.lastBefore, f.lastAfter)

	var instance gatestate.Instance
	f.local("ad1-sealed-instance", routeReadback, func(c *check) {
		instance = f.sealedInstance("ad1-sealed-instance", g)
		compiled, _ := layer.Policy(edition2.V1DeployPolicy)
		served, _ := policies.Digest(instance.Policy)
		c.note("gate", g.Gate)
		c.note("subject", g.Subject)
		c.note("sealed_policy", instance.Policy)
		c.note("sealed_policy_digest", instance.PolicyDigest)
		c.note("host_layer_policy_digest", compiled.Digest)
		c.note("adapter_served_digest", served)
		c.note("workload_commitment", instance.WorkloadCommitment)
		c.expect(instance.Policy == "deploy_review", "sealed policy %q, want deploy_review", instance.Policy)
		c.expect(instance.PolicyDigest == v1DeployReviewPolicyDigest, "sealed digest %s, want the reviewed %s", instance.PolicyDigest, v1DeployReviewPolicyDigest)
		c.expect(instance.PolicyDigest == compiled.Digest, "sealed digest %s differs from the host layer's %s", instance.PolicyDigest, compiled.Digest)
		c.expect(instance.PolicyDigest == served, "sealed digest %s differs from the digest the adapter serves, %s", instance.PolicyDigest, served)
	})

	f.local("ad1-served-policy", routeConstruction, func(c *check) {
		decoded, err := gateattest.DecodePolicy(documentMember(edition2.V1ExtensionDocument(), "deploy_review"))
		if err != nil {
			c.expect(false, "gateattest's strict decode of the document member: %v", err)
			return
		}
		served, ok := policies.Policy(instance.Policy, instance.PolicyDigest)
		c.expect(ok, "Policy(%q, sealed digest %s) missed", instance.Policy, instance.PolicyDigest)
		c.expect(reflect.DeepEqual(served, decoded), "the served policy differs from gateattest's strict decode of the document member")
		digest, err := served.Digest()
		c.expect(err == nil && digest == v1DerivedAttestDigest, "served policy attest digest %q (%v), want %s", digest, err, v1DerivedAttestDigest)
		own, ok := gateattest.DeployReviewPolicies().Digest(gateattest.DeployReviewPolicy)
		c.expect(ok && own == attestOwnDeployDigest, "attest's own DeployReview digest %q (%t), want the reviewed %s", own, ok, attestOwnDeployDigest)
		misses := object{}
		for _, miss := range []struct{ name, digest string }{
			{"deploy_review", v1DerivedAttestDigest},
			{"deploy_review", attestOwnDeployDigest},
			{"deploy_review", tamperedMinTwoDigest},
			{"deploy_review", ""},
			{"unknown_policy", v1DeployReviewPolicyDigest},
		} {
			policy, hit := policies.Policy(miss.name, miss.digest)
			misses[miss.name+"@"+miss.digest] = !hit
			c.expect(!hit && reflect.DeepEqual(policy, gateattest.Policy{}), "Policy(%q, %q) hit; only the sealed edition-2 digest may", miss.name, miss.digest)
		}
		c.note("misses", misses)
		for _, transition := range []struct{ action, to string }{
			{edition2.V1AuthorizeAction, "accepted"},
			{edition2.V1RejectAction, "declined"},
		} {
			from, to, ok := policies.Transition(typeReview, transition.action)
			c.expect(ok && slices.Equal(from, []string{"pending"}) && to == transition.to,
				"Transition(review, %s) = %v %q %t, want [pending] %s", transition.action, from, to, ok, transition.to)
			c.note("transition_"+transition.action, object{"from": from, "to": to, "found": ok})
		}
	})

	// Tampered sources are refused at construction. Each variant tampers
	// only with a layer it compiled itself, never with the host's layer.
	tamperedDocument := minTwoDocument(f)
	f.local("ad1-tamper-document", routeConstruction, func(c *check) {
		tampered, err := edition2.Compile(tamperedDocument)
		if err != nil {
			c.expect(false, "compile the min-2 document: %v", err)
			return
		}
		got, _ := tampered.Policy(edition2.V1DeployPolicy)
		c.expect(got.Digest == tamperedMinTwoDigest, "the min-2 document compiles deploy_review to %s, want the pinned %s", got.Digest, tamperedMinTwoDigest)
		_, err = f.construct("ad1-tamper-document", "document with human_approval.min 2, its own fresh layer, V1 pins",
			v1attestcompose.PolicySource{Layer: tampered, Document: tamperedDocument, Pins: v1attestcompose.V1PolicyPins()})
		refused(c, err, tamperedMinTwoDigest, v1DeployReviewPolicyDigest)
	})
	f.local("ad1-tamper-layer", routeConstruction, func(c *check) {
		fresh, err := edition2.Compile(edition2.V1ExtensionDocument())
		if err != nil {
			c.expect(false, "compile the V1 document: %v", err)
			return
		}
		policy := fresh.Policies[edition2.V1DeployPolicy]
		policy.Success.AllOf[0].Min = 2
		fresh.Policies[edition2.V1DeployPolicy] = policy
		c.expect(fresh.Policies[edition2.V1DeployPolicy].Digest == v1DeployReviewPolicyDigest, "the edited layer must keep its stale recorded digest")
		_, err = f.construct("ad1-tamper-layer", "fresh layer of the V1 document with success.all_of[0].min edited to 2, recorded digest left stale",
			v1attestcompose.PolicySource{Layer: fresh, Document: edition2.V1ExtensionDocument(), Pins: v1attestcompose.V1PolicyPins()})
		refused(c, err, tamperedMinTwoDigest, v1DeployReviewPolicyDigest)
		c.expect(err != nil && strings.Contains(err.Error(), "re-hashes to"), "the refusal is not the re-hash check: %v", err)
	})
	f.local("ad1-wrong-pin", routeConstruction, func(c *check) {
		fresh, err := edition2.Compile(edition2.V1ExtensionDocument())
		if err != nil {
			c.expect(false, "compile the V1 document: %v", err)
			return
		}
		_, err = f.construct("ad1-wrong-pin", "fresh V1 layer and document, deploy_review pinned to attest's own DeployReview digest",
			v1attestcompose.PolicySource{Layer: fresh, Document: edition2.V1ExtensionDocument(), Pins: map[string]string{"deploy_review": attestOwnDeployDigest}})
		refused(c, err, v1DeployReviewPolicyDigest, attestOwnDeployDigest)
	})

	// The host's layer is untouched by the tamper variants and still
	// verifies to the same served digest.
	f.local("ad1-host-layer-unchanged", routeConstruction, func(c *check) {
		again := f.ontology.Edition2("")
		c.expect(again == layer, "the host serves another layer value after the tamper variants")
		canonical, err := layer.CanonicalJSON()
		c.expect(err == nil && gatestate.PolicyDigest(canonical) == v1ExtensionLayerDigest, "the host layer re-hashes to %s (%v), want %s", gatestate.PolicyDigest(canonical), err, v1ExtensionLayerDigest)
		rebuilt, err := f.construct("ad1-host-layer-unchanged", "host layer again, V1 document, V1 pins",
			v1attestcompose.PolicySource{Layer: layer, Document: edition2.V1ExtensionDocument(), Pins: v1attestcompose.V1PolicyPins()})
		if err != nil {
			c.expect(false, "the host layer no longer verifies: %v", err)
			return
		}
		served, ok := rebuilt.Digest("deploy_review")
		c.expect(ok && served == instance.PolicyDigest, "rebuilt adapter serves %q (%t), want the sealed %s", served, ok, instance.PolicyDigest)
	})
}

// construct builds the Policies adapter from src and records the variant in
// construction.jsonl: the document and layer it used, whether it was
// refused, and the first line of the error.
func (f *fixture) construct(step, variant string, src v1attestcompose.PolicySource) (*v1attestcompose.Policies, error) {
	f.t.Helper()
	policies, err := v1attestcompose.NewPolicies(src)
	line := object{"cell": f.cell, "engine": f.engine.name, "step": step, "route": routeConstruction, "variant": variant,
		"document_sha256": sha256Hex(src.Document), "pins": src.Pins, "refused": err != nil}
	if src.Layer != nil {
		line["layer_digest"] = src.Layer.Digest
		if policy, ok := src.Layer.Policy(edition2.V1DeployPolicy); ok {
			line["recorded_policy_digest"] = policy.Digest
		}
	}
	if err != nil {
		line["error_first_line"], _, _ = strings.Cut(err.Error(), "\n")
		line["wraps_err_policy_mismatch"] = errors.Is(err, v1attestcompose.ErrPolicyMismatch)
	} else {
		served, _ := policies.Digest("deploy_review")
		attest, _ := policies.AttestDigest("deploy_review")
		line["served_digest"], line["attest_digest"], line["served_layer_digest"] = served, attest, policies.LayerDigest()
	}
	f.record("construction.jsonl", line)
	return policies, err
}

// refused requires a construction refusal that wraps ErrPolicyMismatch and
// names every given digest in full.
func refused(c *check, err error, digests ...string) {
	if err == nil {
		c.expect(false, "a tampered source was constructed")
		return
	}
	c.note("error", err.Error())
	c.expect(errors.Is(err, v1attestcompose.ErrPolicyMismatch), "the refusal does not wrap ErrPolicyMismatch: %v", err)
	for _, digest := range digests {
		c.expect(strings.Contains(err.Error(), digest), "the refusal does not name %s: %v", digest, err)
	}
}

// minTwoDocument is the V1 document with exactly one change: the
// human_approval leaf of deploy_review needs two approvals.
func minTwoDocument(f *fixture) []byte {
	f.t.Helper()
	const old, replacement = `"id": "human_approval", "min": 1,`, `"id": "human_approval", "min": 2,`
	document := string(edition2.V1ExtensionDocument())
	if strings.Count(document, old) != 1 {
		f.t.Fatalf("the V1 document does not contain exactly one %q", old)
	}
	return []byte(strings.Replace(document, old, replacement, 1))
}

// documentMember reads one attestation_policies member of a document with a
// plain decoder, independent of the adapter's own reading. A missing member
// returns nil, which the strict decode refuses.
func documentMember(document []byte, name string) []byte {
	var value struct {
		Policies map[string]json.RawMessage `json:"attestation_policies"`
	}
	if json.Unmarshal(document, &value) != nil {
		return nil
	}
	return value.Policies[name]
}
