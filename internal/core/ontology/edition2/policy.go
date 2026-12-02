package edition2

import (
	"bytes"
	"encoding/json"
	"slices"
	"strconv"

	"github.com/buildbetter-app/plugs/internal/core/model"
)

// Disclosure profiles of statements and of a policy's decision summary.
const (
	DisclosurePrivateAudit   = "private_audit"
	DisclosureParticipants   = "participants"
	DisclosureVisibleSummary = "visible_summary"
)

// Leaf operands admitted by V1: a leaf counts the attesting principal itself
// and may exclude the sponsor key of the guarded subject's author duty.
const (
	CollapseSelf        = "self"
	ExclusionKeySponsor = "person_or_issuing_user_sponsor"
)

var disclosures = []string{DisclosurePrivateAudit, DisclosureParticipants, DisclosureVisibleSummary}

var (
	policyShape = objectShape{
		allowed:     []string{"statements", "success", "failure", "on_success", "on_failure", "disclosure"},
		required:    []string{"statements", "success", "on_success", "disclosure"},
		unsupported: []string{"distinct_duties", "timeout"},
	}
	statementShape = objectShape{
		allowed:  []string{"issuers", "installations", "evidence_kinds", "visibility", "exclusive_group"},
		required: []string{"issuers", "installations", "evidence_kinds", "visibility"},
	}
	leafShape = objectShape{
		allowed:  []string{"id", "min", "statement", "eligible", "collapse_via", "exclude", "require_presence", "require_live_session"},
		required: []string{"id", "min", "statement", "eligible", "collapse_via", "require_presence"},
	}
	eligibleShape  = objectShape{allowed: []string{"principal_types", "protected_field", "member_of"}, required: []string{"principal_types"}}
	exclusionShape = objectShape{allowed: []string{"duty", "key"}, required: []string{"duty", "key"}}
	memberOfShape  = objectShape{allowed: []string{"id", "branch"}, required: []string{"id"}}
)

// policyDecoder decodes one attestation policy and keeps every decoded leaf
// with its path for the policy-wide checks.
type policyDecoder struct {
	policy *Policy
	ids    map[string]bool
	leaves []policyLeaf
}

type policyLeaf struct {
	leaf Leaf
	node *jsonNode
}

// decodePolicy decodes {statements, success, failure?, on_success,
// on_failure?, disclosure}. failure and on_failure are optional on their
// own, with one V1 restriction: a failure rule needs on_failure. The V1 gate
// has no lifecycle state besides its workflow status, and a terminal
// decision moves the gate only through its outcome action, so a failure
// rule without on_failure could resolve an epoch while the gate still reads
// as pending; that form is unsupported. An on_failure without a failure rule
// is admitted and linked like on_success, but nothing in V1 (which has no
// timeout) dispatches it.
func decodePolicy(key string, n *jsonNode) (Policy, error) {
	m, err := policyShape.read(n, "attestation policy")
	if err != nil {
		return Policy{}, err
	}
	p := Policy{Key: key}
	if p.Statements, err = decodeMap(m["statements"], "statement", decodeStatement); err != nil {
		return Policy{}, err
	}
	d := &policyDecoder{policy: &p, ids: map[string]bool{}}
	if p.Success, err = d.rule(m["success"]); err != nil {
		return Policy{}, err
	}
	if node := m["failure"]; node != nil {
		failure, err := d.rule(node)
		if err != nil {
			return Policy{}, err
		}
		p.Failure = &failure
	}
	if p.OnSuccess, err = identifier(m["on_success"]); err != nil {
		return Policy{}, err
	}
	if node := m["on_failure"]; node != nil {
		if p.OnFailure, err = identifier(node); err != nil {
			return Policy{}, err
		}
	}
	if p.Failure != nil && p.OnFailure == "" {
		return Policy{}, planError(CodeUnsupported, m["failure"].path(), "a failure rule without on_failure is outside the V1 subset: a terminal failure must transition the gate through on_failure")
	}
	if p.Disclosure, err = oneOf(m["disclosure"], disclosures...); err != nil {
		return Policy{}, err
	}
	return p, d.checkAssurance()
}

func decodeStatement(key string, n *jsonNode) (Statement, error) {
	m, err := statementShape.read(n, "statement")
	if err != nil {
		return Statement{}, err
	}
	s := Statement{Key: key}
	if s.Issuers, err = identifierList(m["issuers"], true); err != nil {
		return Statement{}, err
	}
	if s.Installations, err = identifierList(m["installations"], true); err != nil {
		return Statement{}, err
	}
	if s.EvidenceKinds, err = identifierList(m["evidence_kinds"], false); err != nil {
		return Statement{}, err
	}
	if s.Visibility, err = oneOf(m["visibility"], disclosures...); err != nil {
		return Statement{}, err
	}
	if node := m["exclusive_group"]; node != nil {
		if s.ExclusiveGroup, err = identifier(node); err != nil {
			return Statement{}, err
		}
	}
	return s, nil
}

// rule decodes {"all_of":[leaf...]}, {"any_of":[leaf...]} or one bare leaf
// (an object with member id). The compiled Rule has one level, so nested
// trees are outside V1.
func (d *policyDecoder) rule(n *jsonNode) (Rule, error) {
	if err := expectKind(n, jsonObject, "a rule object"); err != nil {
		return Rule{}, err
	}
	for _, combinator := range []string{"all_of", "any_of"} {
		if n.member(combinator) == nil {
			continue
		}
		shape := objectShape{allowed: []string{combinator}, required: []string{combinator}}
		m, err := shape.read(n, combinator+" rule")
		if err != nil {
			return Rule{}, err
		}
		leaves, err := d.leafList(m[combinator])
		if err != nil {
			return Rule{}, err
		}
		if combinator == "all_of" {
			return Rule{AllOf: leaves}, nil
		}
		return Rule{AnyOf: leaves}, nil
	}
	if n.member("id") == nil {
		return Rule{}, planError(CodeInvalidValue, n.path(), `a rule is {"all_of":[...]}, {"any_of":[...]} or a leaf with member "id"`)
	}
	leaf, err := d.leaf(n)
	if err != nil {
		return Rule{}, err
	}
	return Rule{Leaf: &leaf}, nil
}

func (d *policyDecoder) leafList(n *jsonNode) ([]Leaf, error) {
	if err := expectKind(n, jsonArray, "an array of leaves"); err != nil {
		return nil, err
	}
	if len(n.items) == 0 {
		return nil, planError(CodeInvalidValue, n.path(), "a rule requires at least one leaf")
	}
	out := make([]Leaf, 0, len(n.items))
	for _, item := range n.items {
		if item.kind == jsonObject && (item.member("all_of") != nil || item.member("any_of") != nil) {
			return nil, planError(CodeUnsupported, item.path(), "nested rule trees are outside the V1 subset")
		}
		leaf, err := d.leaf(item)
		if err != nil {
			return nil, err
		}
		out = append(out, leaf)
	}
	return out, nil
}

func (d *policyDecoder) leaf(n *jsonNode) (Leaf, error) {
	if len(d.leaves) >= MaxPolicyLeaves {
		return Leaf{}, planError(CodeBudget, n.path(), "policy exceeds the budget of %d leaves", MaxPolicyLeaves)
	}
	m, err := leafShape.read(n, "leaf")
	if err != nil {
		return Leaf{}, err
	}
	var leaf Leaf
	if leaf.ID, err = identifier(m["id"]); err != nil {
		return Leaf{}, err
	}
	if d.ids[leaf.ID] {
		return Leaf{}, planError(CodeInvalidValue, m["id"].path(), "leaf id %q is not unique in the policy", leaf.ID)
	}
	d.ids[leaf.ID] = true
	if leaf.Min, err = leafMin(m["min"]); err != nil {
		return Leaf{}, err
	}
	if leaf.Statement, err = identifier(m["statement"]); err != nil {
		return Leaf{}, err
	}
	if _, ok := d.policy.Statements[leaf.Statement]; !ok {
		return Leaf{}, planError(CodeUnknownReference, m["statement"].path(), "statement %q is not declared by the policy", leaf.Statement)
	}
	if leaf.Eligible, err = eligibility(m["eligible"]); err != nil {
		return Leaf{}, err
	}
	if leaf.CollapseVia, err = collapseVia(m["collapse_via"]); err != nil {
		return Leaf{}, err
	}
	if node := m["exclude"]; node != nil {
		if err := explicitEmpty(node, jsonArray, "exclude list"); err != nil {
			return Leaf{}, err
		}
		if leaf.Exclude, err = exclusions(node); err != nil {
			return Leaf{}, err
		}
	}
	if leaf.RequirePresence, err = boolean(m["require_presence"]); err != nil {
		return Leaf{}, err
	}
	if node := m["require_live_session"]; node != nil {
		if leaf.RequireLiveSession, err = boolean(node); err != nil {
			return Leaf{}, err
		}
		if !leaf.RequireLiveSession {
			return Leaf{}, erased(node, "an explicit require_live_session:false")
		}
	}
	d.leaves = append(d.leaves, policyLeaf{leaf: leaf, node: n})
	return leaf, nil
}

func leafMin(n *jsonNode) (int, error) {
	if err := expectKind(n, jsonNumber, "an integer"); err != nil {
		return 0, err
	}
	canonical, ok := canonicalInteger(n.text)
	value, err := strconv.Atoi(canonical)
	if !ok || err != nil || value < 1 || value > MaxLeafMin {
		return 0, planError(CodeInvalidValue, n.path(), "min %s is not an integer from 1 to %d", n.text, MaxLeafMin)
	}
	return value, nil
}

// eligibility decodes {principal_types, protected_field?, member_of?}.
// Principal types and protected fields are checked syntactically: V1
// documents declare no principal types to resolve them against.
func eligibility(n *jsonNode) (Eligibility, error) {
	m, err := eligibleShape.read(n, "eligibility")
	if err != nil {
		return Eligibility{}, err
	}
	var e Eligibility
	if e.PrincipalTypes, err = identifierList(m["principal_types"], true); err != nil {
		return Eligibility{}, err
	}
	if node := m["protected_field"]; node != nil {
		defs, err := definitions(node, "protected field")
		if err != nil {
			return Eligibility{}, err
		}
		if len(defs) == 0 {
			return Eligibility{}, planError(CodeInvalidValue, node.path(), "protected_field must not be empty")
		}
		e.ProtectedField = make(map[string]string, len(defs))
		for _, def := range defs {
			if def.value.kind == jsonBool || def.value.kind == jsonNumber {
				return Eligibility{}, planError(CodeUnsupported, def.value.path(), "V1 protected_field literals are identifier strings")
			}
			if e.ProtectedField[def.name], err = identifier(def.value); err != nil {
				return Eligibility{}, err
			}
		}
	}
	if node := m["member_of"]; node != nil {
		ref, err := memberOf(node)
		if err != nil {
			return Eligibility{}, err
		}
		e.MemberOf = &ref
	}
	return e, nil
}

// memberOf decodes the member_of ref with the model.Ref codec and admits only
// a nonempty id on branch zero. The compiled ref always carries its branch,
// so {"id":X} and {"id":X,"branch":0} compile identically.
func memberOf(n *jsonNode) (model.Ref, error) {
	if err := expectKind(n, jsonObject, "a ref object"); err != nil {
		return model.Ref{}, err
	}
	if key := n.member("key"); key != nil {
		return model.Ref{}, planError(CodeInvalidValue, key.path(), "member_of must be a canonical id ref, not a key ref")
	}
	m, err := memberOfShape.read(n, "member_of ref")
	if err != nil {
		return model.Ref{}, err
	}
	if _, err := nonEmptyString(m["id"]); err != nil {
		return model.Ref{}, err
	}
	if node := m["branch"]; node != nil {
		if err := expectKind(node, jsonNumber, "an integer"); err != nil {
			return model.Ref{}, err
		}
	}
	var encoded bytes.Buffer
	encodeNode(n, &encoded)
	var ref model.Ref
	if err := json.Unmarshal(encoded.Bytes(), &ref); err != nil {
		return model.Ref{}, planError(CodeInvalidValue, n.path(), "member_of is not a canonical ref: %v", err)
	}
	if !ref.IsID() || ref.ID == "" || !ref.Branch.IsZero() {
		return model.Ref{}, planError(CodeInvalidValue, n.path(), "member_of requires a nonempty id on branch zero")
	}
	return model.RefByID(ref.ID, model.Natural64(0)), nil
}

func collapseVia(n *jsonNode) (string, error) {
	switch n.kind {
	case jsonString:
		if n.text == CollapseSelf {
			return CollapseSelf, nil
		}
		return "", planError(CodeUnsupported, n.path(), "collapse_via %q is outside the V1 subset; V1 counts self only", n.text)
	case jsonObject:
		return "", planError(CodeUnsupported, n.path(), "relation collapse is outside the V1 subset; V1 counts self only")
	}
	return "", expectKind(n, jsonString, `"self"`)
}

// exclusions decodes [{duty, key}...]. V1 registers one protected duty,
// guarded_subject_author, and the sponsor key; the actor key is outside V1.
func exclusions(n *jsonNode) ([]Exclusion, error) {
	if err := expectKind(n, jsonArray, "an array of exclusions"); err != nil {
		return nil, err
	}
	var out []Exclusion
	for _, item := range n.items {
		m, err := exclusionShape.read(item, "exclusion")
		if err != nil {
			return nil, err
		}
		duty, err := identifier(m["duty"])
		if err != nil {
			return nil, err
		}
		if duty != V1AuthorDuty {
			return nil, planError(CodeUnsupported, m["duty"].path(), "duty %q is outside the V1 subset; V1 declares only %s", duty, V1AuthorDuty)
		}
		key, err := str(m["key"])
		if err != nil {
			return nil, err
		}
		switch key {
		case ExclusionKeySponsor:
		case "actor":
			return nil, planError(CodeUnsupported, m["key"].path(), "exclusion key %q is outside the V1 subset", key)
		default:
			return nil, planError(CodeInvalidValue, m["key"].path(), "exclusion key %q is not one of actor, %s", key, ExclusionKeySponsor)
		}
		exclusion := Exclusion{Duty: duty, Key: key}
		if slices.Contains(out, exclusion) {
			return nil, planError(CodeInvalidValue, item.path(), "exclusion %s/%s appears more than once", duty, key)
		}
		out = append(out, exclusion)
	}
	return out, nil
}

// checkAssurance refuses a statement class counted by leaves with different
// presence or live-session requirements over overlapping principal types, so
// the assurance a first submission must carry is determinate.
func (d *policyDecoder) checkAssurance() error {
	for i, a := range d.leaves {
		for _, b := range d.leaves[:i] {
			if a.leaf.Statement != b.leaf.Statement ||
				a.leaf.RequirePresence == b.leaf.RequirePresence && a.leaf.RequireLiveSession == b.leaf.RequireLiveSession {
				continue
			}
			for _, principal := range a.leaf.Eligible.PrincipalTypes {
				if contains(b.leaf.Eligible.PrincipalTypes, principal) {
					return planError(CodeInvalidValue, a.node.path(), "statement %q is counted by leaves %q and %q with different presence requirements for principal type %q", a.leaf.Statement, b.leaf.ID, a.leaf.ID, principal)
				}
			}
		}
	}
	return nil
}
