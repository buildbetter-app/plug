package v1attestcompose

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"sort"

	"github.com/buildbetter-app/plugs/internal/core/gateattest"
	"github.com/buildbetter-app/plugs/internal/core/gatestate"
	"github.com/buildbetter-app/plugs/internal/core/ontology/edition2"
)

// V1DeployReviewDigest is the reviewed edition-2 digest of the V1
// deploy_review policy: the SHA-256 of the compiled policy's canonical
// encoding, which the ordinary leaf seals into every release's
// gatestate.Instance.PolicyDigest. It is also pinned in the edition-2
// compiler tests and in the v1ordinary cells.
const V1DeployReviewDigest = "b9a6bd743228fa512367b18411112dc4ee2ea00575ddb1705a0d707624dbdf33"

// V1PolicyPins returns a fresh pin map for edition2.V1ExtensionDocument():
// every policy the V1 document compiles, with its reviewed edition-2 digest.
func V1PolicyPins() map[string]string {
	return map[string]string{edition2.V1DeployPolicy: V1DeployReviewDigest}
}

// ErrPolicyMismatch refuses a policy source whose compiled layer, document,
// pins and derived attestation policies do not all agree.
var ErrPolicyMismatch = errors.New("v1attestcompose: attestation policy does not match its reviewed source")

// PolicySource is the edition-2 layer a host attaches
// (ontology.Snapshot.WithEdition2), the document it was compiled from, and
// the reviewed edition-2 digest of every policy the layer compiles.
type PolicySource struct {
	// Layer is the compiled extension layer the host installs. It is read,
	// never modified.
	Layer *edition2.Catalog
	// Document is the source document of Layer.
	Document []byte
	// Pins maps each policy name to its reviewed edition-2 digest. Every
	// compiled policy must be pinned, and every pin must name a compiled
	// policy.
	Pins map[string]string
}

// Policies serves the attest Policies port from the host's compiled
// edition-2 layer. Each attestation policy is derived field by field from
// the compiled edition-2 policy and is served only under that policy's
// edition-2 digest, the digest the ordinary leaf seals into each gate
// instance. A gateattest digest (the RFC 8785 form of the attest model)
// never matches. Policies is immutable after construction and safe for
// concurrent use.
type Policies struct {
	static *gateattest.StaticPolicies
	// served is the edition-2 digest each policy is served under.
	served map[string]string
	// attest is the gateattest digest the static registry seals each
	// derived policy under.
	attest map[string]string
	layer  string
}

var _ gateattest.Policies = (*Policies)(nil)

// NewPolicies derives the attestation policies of src.Layer and verifies
// them before serving anything. It fails, with an error wrapping
// ErrPolicyMismatch that names the policy and the digests involved, when:
//   - a compiled policy does not re-hash to its recorded digest or does not
//     re-encode to its canonical bytes;
//   - the layer does not re-hash to its own catalog digest;
//   - the document does not compile to exactly that catalog digest;
//   - a compiled policy is not pinned, or its digest is not its pin;
//   - a pin names a policy the layer does not compile;
//   - a derived policy does not validate, or is not deeply equal to
//     gateattest.DecodePolicy of the document's own policy member (two
//     independent decoders of the same source must agree);
//   - a gate type's workflow cannot be expressed in the attest model (an
//     action with guards or an obligation), or the attest registry refuses
//     the policies and gate workflows.
func NewPolicies(src PolicySource) (*Policies, error) {
	if src.Layer == nil || len(src.Document) == 0 || len(src.Pins) == 0 {
		return nil, fmt.Errorf("%w: a policy source needs the compiled layer, its document and at least one pin", ErrPolicyMismatch)
	}
	layer := src.Layer
	// Each compiled policy first, so a tampered policy is named with its own
	// digests; then the whole catalog, which also covers the gate workflows.
	for _, name := range sortedNames(layer.Policies) {
		if err := checkCompiledPolicy(name, layer.Policies[name]); err != nil {
			return nil, err
		}
	}
	canonical, err := layer.CanonicalJSON()
	if err != nil {
		return nil, fmt.Errorf("%w: the installed layer does not encode: %v", ErrPolicyMismatch, err)
	}
	if digest := gatestate.PolicyDigest(canonical); digest != layer.Digest {
		return nil, fmt.Errorf("%w: the installed layer re-hashes to catalog digest %s, not its recorded digest %s", ErrPolicyMismatch, digest, layer.Digest)
	}
	fresh, err := edition2.Compile(src.Document)
	if err != nil {
		return nil, fmt.Errorf("%w: the policy document does not compile: %v", ErrPolicyMismatch, err)
	}
	if fresh.Digest != layer.Digest {
		return nil, fmt.Errorf("%w: the policy document compiles to catalog digest %s, but the installed layer is %s", ErrPolicyMismatch, fresh.Digest, layer.Digest)
	}
	members, err := documentPolicies(src.Document)
	if err != nil {
		return nil, err
	}
	derived := make(map[string]gateattest.Policy, len(layer.Policies))
	served := make(map[string]string, len(layer.Policies))
	for _, name := range sortedNames(layer.Policies) {
		policy, err := verifiedPolicy(name, layer.Policies[name], fresh, src.Pins, members[name])
		if err != nil {
			return nil, err
		}
		derived[name] = policy
		served[name] = layer.Policies[name].Digest
	}
	for _, name := range sortedNames(src.Pins) {
		if _, ok := layer.Policies[name]; !ok {
			return nil, fmt.Errorf("%w: the pin for policy %q (digest %s) names no policy of the installed layer %s", ErrPolicyMismatch, name, src.Pins[name], layer.Digest)
		}
	}
	gates := map[string]gateattest.GateType{}
	for _, key := range sortedNames(layer.Types) {
		t := layer.Types[key]
		if t.AttestationPolicy == "" {
			continue
		}
		w, ok := layer.Workflows[t.Workflow]
		if !ok {
			return nil, fmt.Errorf("%w: gate type %q binds workflow %q, which the installed layer does not compile", ErrPolicyMismatch, key, t.Workflow)
		}
		workflow, err := deriveWorkflow(w)
		if err != nil {
			return nil, fmt.Errorf("%w: gate type %q: %v", ErrPolicyMismatch, key, err)
		}
		gates[key] = gateattest.GateType{Policy: t.AttestationPolicy, Workflow: workflow}
	}
	static, err := gateattest.NewStaticPolicies(derived, gates)
	if err != nil {
		return nil, fmt.Errorf("%w: the attest registry refuses the derived policies: %v", ErrPolicyMismatch, err)
	}
	attest := make(map[string]string, len(derived))
	for name := range derived {
		digest, ok := static.Digest(name)
		if !ok {
			return nil, fmt.Errorf("%w: the attest registry did not seal policy %q", ErrPolicyMismatch, name)
		}
		attest[name] = digest
	}
	return &Policies{static: static, served: served, attest: attest, layer: layer.Digest}, nil
}

// checkCompiledPolicy requires one compiled policy to carry its own key and
// to re-encode to its canonical bytes and recorded digest, so a compiled
// value edited after sealing is refused.
func checkCompiledPolicy(name string, compiled edition2.Policy) error {
	if compiled.Key != name {
		return fmt.Errorf("%w: policy %q (digest %s) is compiled under the key %q", ErrPolicyMismatch, name, compiled.Digest, compiled.Key)
	}
	encoded, err := json.Marshal(compiled)
	if err != nil {
		return fmt.Errorf("%w: policy %q (digest %s) does not encode: %v", ErrPolicyMismatch, name, compiled.Digest, err)
	}
	if digest := gatestate.PolicyDigest(encoded); digest != compiled.Digest {
		return fmt.Errorf("%w: policy %q re-hashes to %s, not its recorded digest %s", ErrPolicyMismatch, name, digest, compiled.Digest)
	}
	if !bytes.Equal(encoded, compiled.Canonical) {
		return fmt.Errorf("%w: policy %q (digest %s) does not re-encode to its canonical bytes (which hash to %s)", ErrPolicyMismatch, name, compiled.Digest, gatestate.PolicyDigest(compiled.Canonical))
	}
	return nil
}

// verifiedPolicy checks one compiled policy against the fresh compile, its
// pin and the strict attest decode of its document member, and returns the
// derived attestation policy.
func verifiedPolicy(name string, compiled edition2.Policy, fresh *edition2.Catalog, pins map[string]string, member json.RawMessage) (gateattest.Policy, error) {
	if again, ok := fresh.Policies[name]; !ok || again.Digest != compiled.Digest {
		return gateattest.Policy{}, fmt.Errorf("%w: policy %q of the installed layer has digest %s, but the document compiles it to %q", ErrPolicyMismatch, name, compiled.Digest, again.Digest)
	}
	pin, ok := pins[name]
	if !ok {
		return gateattest.Policy{}, fmt.Errorf("%w: policy %q (digest %s) has no reviewed pin", ErrPolicyMismatch, name, compiled.Digest)
	}
	if pin != compiled.Digest {
		return gateattest.Policy{}, fmt.Errorf("%w: policy %q compiles to digest %s, not the pinned digest %s", ErrPolicyMismatch, name, compiled.Digest, pin)
	}
	derived, err := derivePolicy(compiled)
	if err != nil {
		return gateattest.Policy{}, fmt.Errorf("%w: policy %q (digest %s): %v", ErrPolicyMismatch, name, compiled.Digest, err)
	}
	if err := derived.Validate(); err != nil {
		return gateattest.Policy{}, fmt.Errorf("%w: policy %q (digest %s) does not validate in the attest model: %v", ErrPolicyMismatch, name, compiled.Digest, err)
	}
	if len(member) == 0 {
		return gateattest.Policy{}, fmt.Errorf("%w: policy %q (digest %s) has no member in the document's attestation_policies", ErrPolicyMismatch, name, compiled.Digest)
	}
	decoded, err := gateattest.DecodePolicy(member)
	if err != nil {
		return gateattest.Policy{}, fmt.Errorf("%w: the document member of policy %q (digest %s) does not decode in the attest model: %v", ErrPolicyMismatch, name, compiled.Digest, err)
	}
	if !reflect.DeepEqual(decoded, derived) {
		derivedDigest, _ := derived.Digest()
		decodedDigest, _ := decoded.Digest()
		return gateattest.Policy{}, fmt.Errorf("%w: policy %q (digest %s): the policy derived from the compiled layer (attest digest %s) differs from the strict decode of the document member (attest digest %s)",
			ErrPolicyMismatch, name, compiled.Digest, derivedDigest, decodedDigest)
	}
	return derived, nil
}

// documentPolicies returns the raw attestation_policies members of a
// document that already compiled, so its JSON is strict and duplicate-free.
func documentPolicies(document []byte) (map[string]json.RawMessage, error) {
	var value struct {
		Policies map[string]json.RawMessage `json:"attestation_policies"`
	}
	if err := json.Unmarshal(document, &value); err != nil {
		return nil, fmt.Errorf("%w: the policy document does not decode: %v", ErrPolicyMismatch, err)
	}
	return value.Policies, nil
}

// derivePolicy maps one compiled edition-2 policy to the attest model, field
// by field. Slices are copied with their nil or empty form kept, so the
// result can be compared exactly with an attest decode of the same source.
func derivePolicy(p edition2.Policy) (gateattest.Policy, error) {
	out := gateattest.Policy{OnSuccess: p.OnSuccess, OnFailure: p.OnFailure, Disclosure: gateattest.Disclosure(p.Disclosure)}
	if p.Statements != nil {
		out.Statements = make(map[string]gateattest.Statement, len(p.Statements))
		for name, s := range p.Statements {
			if s.Key != name {
				return gateattest.Policy{}, fmt.Errorf("statement %q is compiled under the key %q", name, s.Key)
			}
			out.Statements[name] = gateattest.Statement{
				Issuers:        slices.Clone(s.Issuers),
				Installations:  slices.Clone(s.Installations),
				EvidenceKinds:  slices.Clone(s.EvidenceKinds),
				Visibility:     gateattest.Disclosure(s.Visibility),
				ExclusiveGroup: s.ExclusiveGroup,
			}
		}
	}
	success, err := deriveRule(p.Success)
	if err != nil {
		return gateattest.Policy{}, fmt.Errorf("success rule: %v", err)
	}
	out.Success = success
	if p.Failure != nil {
		failure, err := deriveRule(*p.Failure)
		if err != nil {
			return gateattest.Policy{}, fmt.Errorf("failure rule: %v", err)
		}
		out.Failure = &failure
	}
	return out, nil
}

// deriveRule maps a one-level edition-2 rule to an attest tree node.
func deriveRule(r edition2.Rule) (gateattest.Node, error) {
	switch {
	case r.Leaf != nil && r.AllOf == nil && r.AnyOf == nil:
		leaf, err := deriveLeaf(*r.Leaf)
		if err != nil {
			return gateattest.Node{}, err
		}
		return gateattest.Node{Leaf: &leaf}, nil
	case r.Leaf == nil && len(r.AllOf) != 0 && r.AnyOf == nil:
		nodes, err := deriveLeaves(r.AllOf)
		return gateattest.Node{AllOf: nodes}, err
	case r.Leaf == nil && r.AllOf == nil && len(r.AnyOf) != 0:
		nodes, err := deriveLeaves(r.AnyOf)
		return gateattest.Node{AnyOf: nodes}, err
	}
	return gateattest.Node{}, errors.New("a rule is exactly one of all_of, any_of or a leaf")
}

func deriveLeaves(leaves []edition2.Leaf) ([]gateattest.Node, error) {
	nodes := make([]gateattest.Node, 0, len(leaves))
	for _, l := range leaves {
		leaf, err := deriveLeaf(l)
		if err != nil {
			return nil, err
		}
		nodes = append(nodes, gateattest.Node{Leaf: &leaf})
	}
	return nodes, nil
}

// deriveLeaf maps one edition-2 leaf. V1 counts the attesting principal
// itself; any other collapse is refused.
func deriveLeaf(l edition2.Leaf) (gateattest.Leaf, error) {
	if l.CollapseVia != edition2.CollapseSelf {
		return gateattest.Leaf{}, fmt.Errorf("leaf %q collapses via %q; only %q is supported", l.ID, l.CollapseVia, edition2.CollapseSelf)
	}
	out := gateattest.Leaf{
		ID: l.ID, Min: l.Min, Statement: l.Statement,
		RequirePresence: l.RequirePresence, RequireLiveSession: l.RequireLiveSession,
	}
	out.Eligible.PrincipalTypes = slices.Clone(l.Eligible.PrincipalTypes)
	if l.Eligible.ProtectedField != nil {
		out.Eligible.ProtectedField = make(map[string]gateattest.Scalar, len(l.Eligible.ProtectedField))
		for name, value := range l.Eligible.ProtectedField {
			out.Eligible.ProtectedField[name] = gateattest.StringScalar(value)
		}
	}
	if l.Eligible.MemberOf != nil {
		ref := *l.Eligible.MemberOf
		out.Eligible.MemberOf = &ref
	}
	if l.Exclude != nil {
		out.Exclude = make([]gateattest.Exclusion, len(l.Exclude))
		for i, e := range l.Exclude {
			out.Exclude[i] = gateattest.Exclusion{Duty: e.Duty, Key: gateattest.ExclusionKey(e.Key)}
		}
	}
	return out, nil
}

// deriveWorkflow maps a compiled gate workflow to the attest model. A gate
// settles only through its outcome actions, which the attest model cannot
// guard or obligate, so an action with guards or an obligation is refused.
// State sets serve only guards and are not carried.
func deriveWorkflow(w edition2.Workflow) (gateattest.Workflow, error) {
	out := gateattest.Workflow{Statuses: slices.Clone(w.Statuses), Initial: w.Initial}
	if w.Actions != nil {
		out.Actions = make(map[string]gateattest.Action, len(w.Actions))
		for key, a := range w.Actions {
			if a.Key != key {
				return gateattest.Workflow{}, fmt.Errorf("workflow %q action %q is compiled under the key %q", w.Key, key, a.Key)
			}
			if len(a.Guards) != 0 || a.Obligation != nil {
				return gateattest.Workflow{}, fmt.Errorf("workflow %q action %q carries guards or an obligation, which a gate workflow cannot", w.Key, key)
			}
			out.Actions[key] = gateattest.Action{From: slices.Clone(a.From), Targets: slices.Clone(a.Targets), Default: a.Default}
		}
	}
	return out, nil
}

// Policy returns a copy of the named attestation policy only when digest is
// the edition-2 digest it is served under. Any other digest misses,
// including the policy's own gateattest digest.
func (p *Policies) Policy(name, digest string) (gateattest.Policy, bool) {
	if p == nil || digest == "" {
		return gateattest.Policy{}, false
	}
	served, ok := p.served[name]
	if !ok || served != digest {
		return gateattest.Policy{}, false
	}
	return p.static.Policy(name, p.attest[name])
}

// Transition returns the source statuses and default target of a gate
// type's workflow action.
func (p *Policies) Transition(gateType, action string) ([]string, string, bool) {
	if p == nil {
		return nil, "", false
	}
	return p.static.Transition(gateType, action)
}

// Digest returns the edition-2 digest the named policy is served under.
func (p *Policies) Digest(name string) (string, bool) {
	if p == nil {
		return "", false
	}
	digest, ok := p.served[name]
	return digest, ok
}

// AttestDigest returns the gateattest digest of the derived policy. It is
// for diagnostics only: Policy never matches it.
func (p *Policies) AttestDigest(name string) (string, bool) {
	if p == nil {
		return "", false
	}
	digest, ok := p.attest[name]
	return digest, ok
}

// LayerDigest returns the catalog digest of the layer the policies were
// derived from.
func (p *Policies) LayerDigest() string {
	if p == nil {
		return ""
	}
	return p.layer
}

func sortedNames[V any](m map[string]V) []string {
	names := make([]string, 0, len(m))
	for name := range m {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}
