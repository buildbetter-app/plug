package gateattest

import (
	"errors"
	"fmt"
	"maps"
	"slices"
)

// V1 names of the deploy_review policy, its gate type and gate workflow.
const (
	DeployReviewPolicy      = "deploy_review"
	ReviewGateType          = "review"
	AssessmentWorkflowName  = "assessment"
	ActionAuthorizeRelease  = "authorize_release"
	ActionRejectRelease     = "reject_release"
	StatusPending           = "pending"
	StatusAccepted          = "accepted"
	StatusDeclined          = "declined"
	StatementApprove        = "approve"
	StatementCIPass         = "ci_pass"
	StatementCIFail         = "ci_fail"
	GroupCIResult           = "ci_result"
	LeafHumanApproval       = "human_approval"
	LeafVerification        = "verification"
	LeafVeto                = "veto"
	DutySubjectAuthor       = "guarded_subject_author"
	IssuerPeople            = "people_idp"
	IssuerBuild             = "build_issuer"
	InstallationProduction  = "production"
	PrincipalTypeHuman      = "human"
	PrincipalTypeCIVerifier = "ci_verifier"
	FieldEmployment         = "employment"
	EmploymentCurrent       = "current"
	ReleaseTeamID           = "0000000001"
)

// DeployReviewJSON is the V1 deploy_review policy: the design's
// deploy-policy-example with human_approval.min lowered from 2 to 1. One
// current, present, non-author human approves (the author is excluded by
// the guarded_subject_author duty and its person key); one release-team
// ci_verifier from build_issuer passes; an eligible ci_fail vetoes. ci_pass
// and ci_fail share the exclusive group ci_result.
const DeployReviewJSON = `{
  "statements": {
    "approve": {"issuers": ["people_idp"], "installations": ["production"], "evidence_kinds": [], "visibility": "private_audit"},
    "ci_pass": {"issuers": ["build_issuer"], "installations": ["production"], "evidence_kinds": [], "visibility": "private_audit", "exclusive_group": "ci_result"},
    "ci_fail": {"issuers": ["build_issuer"], "installations": ["production"], "evidence_kinds": [], "visibility": "private_audit", "exclusive_group": "ci_result"}
  },
  "success": {"all_of": [
    {"id": "human_approval", "min": 1, "statement": "approve",
     "eligible": {"principal_types": ["human"], "protected_field": {"employment": "current"}},
     "collapse_via": "self",
     "exclude": [{"duty": "guarded_subject_author", "key": "person_or_issuing_user_sponsor"}],
     "require_presence": true},
    {"id": "verification", "min": 1, "statement": "ci_pass",
     "eligible": {"principal_types": ["ci_verifier"], "member_of": {"id": "0000000001", "branch": 0}},
     "collapse_via": "self", "require_presence": false}
  ]},
  "failure": {"id": "veto", "min": 1, "statement": "ci_fail",
    "eligible": {"principal_types": ["ci_verifier"], "member_of": {"id": "0000000001", "branch": 0}},
    "collapse_via": "self", "require_presence": false},
  "on_success": "authorize_release",
  "on_failure": "reject_release",
  "disclosure": "visible_summary"
}
`

// DeployReview returns a fresh decoded copy of DeployReviewJSON. The
// constant is covered by the package tests, so decoding cannot fail.
func DeployReview() Policy {
	p, err := DecodePolicy([]byte(DeployReviewJSON))
	if err != nil {
		panic("gateattest: DeployReviewJSON does not decode: " + err.Error())
	}
	return p
}

// AssessmentWorkflow returns the review gate's workflow: pending, settled by
// authorize_release to accepted or by reject_release to declined.
func AssessmentWorkflow() Workflow {
	return Workflow{
		Statuses: []string{StatusPending, StatusAccepted, StatusDeclined},
		Initial:  StatusPending,
		Actions: map[string]Action{
			ActionAuthorizeRelease: {From: []string{StatusPending}, Targets: []string{StatusAccepted}, Default: StatusAccepted},
			ActionRejectRelease:    {From: []string{StatusPending}, Targets: []string{StatusDeclined}, Default: StatusDeclined},
		},
	}
}

// GateType binds a gate node type to its attestation policy and workflow.
type GateType struct {
	Policy   string
	Workflow Workflow
}

// StaticPolicies is an immutable in-process policy registry and the
// production value of the writer's policy port: policies by name, matched
// only together with their canonical digest, and the gate workflow table by
// gate type. Every accessor returns copies.
type StaticPolicies struct {
	policies map[string]sealedPolicy
	gates    map[string]GateType
}

type sealedPolicy struct {
	policy Policy
	digest string
}

// NewStaticPolicies validates and seals a registry. Every policy must
// validate; every gate type's workflow must validate, name a registered
// policy and declare that policy's on_success, on_failure and timeout
// actions.
func NewStaticPolicies(policies map[string]Policy, gates map[string]GateType) (*StaticPolicies, error) {
	if len(policies) == 0 || len(gates) == 0 {
		return nil, errors.New("gateattest: a policy registry needs at least one policy and one gate type")
	}
	s := &StaticPolicies{policies: make(map[string]sealedPolicy, len(policies)), gates: make(map[string]GateType, len(gates))}
	for _, name := range sortedKeys(policies) {
		path := "/attestation_policies/" + escapePointer(name)
		if !validKey(name) {
			return nil, defErr(CodeValue, path, "policy name %q is not a valid key", name)
		}
		p := policies[name].Clone()
		if err := p.validateAt(path); err != nil {
			return nil, err
		}
		digest, err := p.Digest()
		if err != nil {
			return nil, err
		}
		s.policies[name] = sealedPolicy{policy: p, digest: digest}
	}
	for _, name := range sortedKeys(gates) {
		path := "/gate_types/" + escapePointer(name)
		if !validKey(name) {
			return nil, defErr(CodeValue, path, "gate type %q is not a valid key", name)
		}
		g := gates[name]
		if err := g.Workflow.validateAt(path + "/workflow"); err != nil {
			return nil, err
		}
		sealed, ok := s.policies[g.Policy]
		if !ok {
			return nil, defErr(CodeReference, path+"/policy", "gate type binds unknown policy %q", g.Policy)
		}
		if err := checkOutcomeActions(sealed.policy, g.Workflow, path+"/workflow/actions"); err != nil {
			return nil, err
		}
		s.gates[name] = GateType{Policy: g.Policy, Workflow: g.Workflow.clone()}
	}
	return s, nil
}

// DeployReviewPolicies returns the V1 registry: deploy_review bound to the
// review gate type with the assessment workflow.
func DeployReviewPolicies() *StaticPolicies {
	s, err := NewStaticPolicies(
		map[string]Policy{DeployReviewPolicy: DeployReview()},
		map[string]GateType{ReviewGateType: {Policy: DeployReviewPolicy, Workflow: AssessmentWorkflow()}},
	)
	if err != nil {
		panic("gateattest: V1 policy registry does not validate: " + err.Error())
	}
	return s
}

// Policy returns a copy of the named policy when digest equals its sealed
// canonical digest. A missing name or any other digest misses.
func (s *StaticPolicies) Policy(name, digest string) (Policy, bool) {
	if s == nil {
		return Policy{}, false
	}
	sealed, ok := s.policies[name]
	if !ok || digest == "" || sealed.digest != digest {
		return Policy{}, false
	}
	return sealed.policy.Clone(), true
}

// Digest returns the sealed canonical digest of the named policy.
func (s *StaticPolicies) Digest(name string) (string, bool) {
	if s == nil {
		return "", false
	}
	sealed, ok := s.policies[name]
	return sealed.digest, ok
}

// GatePolicy returns the policy a gate type binds.
func (s *StaticPolicies) GatePolicy(gateType string) (string, bool) {
	if s == nil {
		return "", false
	}
	g, ok := s.gates[gateType]
	return g.Policy, ok
}

// Transition resolves an action of a gate type's workflow to its admitted
// source statuses and default target. An action without an explicit from
// admits every workflow status other than its target.
func (s *StaticPolicies) Transition(gateType, action string) ([]string, string, bool) {
	if s == nil {
		return nil, "", false
	}
	g, ok := s.gates[gateType]
	if !ok {
		return nil, "", false
	}
	a, ok := g.Workflow.Actions[action]
	if !ok {
		return nil, "", false
	}
	from := a.From
	if from == nil {
		from = slices.DeleteFunc(slices.Clone(g.Workflow.Statuses), func(status string) bool { return status == a.Default })
	}
	return slices.Clone(from), a.Default, true
}

// checkOutcomeActions requires the gate workflow to declare every action a
// policy can dispatch at settlement.
func checkOutcomeActions(p Policy, w Workflow, path string) error {
	actions := []string{p.OnSuccess}
	if p.OnFailure != "" {
		actions = append(actions, p.OnFailure)
	}
	if p.Timeout != nil && p.Timeout.Action != "" {
		actions = append(actions, p.Timeout.Action)
	}
	for _, action := range actions {
		if _, ok := w.Actions[action]; !ok {
			return defErr(CodeReference, path+"/"+escapePointer(action), "gate workflow does not declare policy action %q", action)
		}
	}
	return nil
}

// Workflow is the edition-2 workflow subset a gate settles through:
// {statuses, initial, actions?}.
type Workflow struct {
	Statuses []string
	Initial  string
	Actions  map[string]Action
}

// Action is {from?, targets, default, obligation?}. A nil From admits every
// status other than the chosen target.
type Action struct {
	From       []string
	Targets    []string
	Default    string
	Obligation *Obligation
}

// Obligation is the protected {policy, gate, workload_fields?} binding of a
// guarded subject action.
type Obligation struct {
	Policy         string
	Gate           GateSelector
	WorkloadFields []string
}

// GateSelector is exactly {"self":true} or {"relation":edge_kind}.
type GateSelector struct {
	Self     bool
	Relation string
}

// Validate checks statuses, initial and every action.
func (w Workflow) Validate() error { return w.validateAt("") }

func (w Workflow) validateAt(path string) error {
	if err := keySet(w.Statuses, path+"/statuses", true); err != nil {
		return err
	}
	if !slices.Contains(w.Statuses, w.Initial) {
		return defErr(CodeReference, path+"/initial", "initial %q is not a workflow status", w.Initial)
	}
	for _, name := range sortedKeys(w.Actions) {
		ap := path + "/actions/" + escapePointer(name)
		if !validKey(name) {
			return defErr(CodeValue, ap, "action name %q is not a valid key", name)
		}
		a := w.Actions[name]
		if a.From != nil {
			if err := statusSet(a.From, w.Statuses, ap+"/from"); err != nil {
				return err
			}
		}
		if err := statusSet(a.Targets, w.Statuses, ap+"/targets"); err != nil {
			return err
		}
		if !slices.Contains(a.Targets, a.Default) {
			return defErr(CodeReference, ap+"/default", "default %q is not one of the action targets", a.Default)
		}
		if o := a.Obligation; o != nil {
			op := ap + "/obligation"
			if !validKey(o.Policy) {
				return defErr(CodeValue, op+"/policy", "policy %q is not a valid key", o.Policy)
			}
			switch {
			case o.Gate.Self && o.Gate.Relation != "":
				return defErr(CodeConflict, op+"/gate", `gate is exactly {"self":true} or {"relation":edge_kind}`)
			case !o.Gate.Self && !validKey(o.Gate.Relation):
				return defErr(CodeValue, op+"/gate", `gate is exactly {"self":true} or {"relation":edge_kind}`)
			}
			if err := keySet(o.WorkloadFields, op+"/workload_fields", false); err != nil {
				return err
			}
		}
	}
	return nil
}

func statusSet(values, statuses []string, path string) error {
	if err := keySet(values, path, true); err != nil {
		return err
	}
	for i, status := range values {
		if !slices.Contains(statuses, status) {
			return defErr(CodeReference, fmt.Sprintf("%s/%d", path, i), "%q is not a workflow status", status)
		}
	}
	return nil
}

func (w Workflow) clone() Workflow {
	out := Workflow{Statuses: slices.Clone(w.Statuses), Initial: w.Initial}
	if w.Actions != nil {
		out.Actions = make(map[string]Action, len(w.Actions))
		for name, a := range w.Actions {
			a.From = slices.Clone(a.From)
			a.Targets = slices.Clone(a.Targets)
			if a.Obligation != nil {
				o := *a.Obligation
				o.WorkloadFields = slices.Clone(o.WorkloadFields)
				a.Obligation = &o
			}
			out.Actions[name] = a
		}
	}
	return out
}

// TypeDef is the type subset {name, workflow, fields?, attestation_policy?}.
type TypeDef struct {
	Name              string
	Workflow          string
	Fields            map[string]FieldDef
	AttestationPolicy string
}

// FieldDef is the field subset {type, values?, required?, write?} with type
// string, enum, boolean or integer.
type FieldDef struct {
	Type     string
	Values   []string
	Required bool
	Write    string
}

// EdgeKind is the edge-kind subset {name, source_types?, target_types?,
// target_arms?, on_delete?}.
type EdgeKind struct {
	Name        string
	SourceTypes []string
	TargetTypes []string
	TargetArms  []string
	OnDelete    string
}

// Fragment is the attestation-relevant subset of an edition-2 ontology
// document: types, local edge kinds, workflows and attestation policies.
// It is a narrower typed subset: every object is closed to the members
// modeled here, so a document using other edition-2 members is refused
// rather than partially read.
type Fragment struct {
	Types     map[string]TypeDef
	EdgeKinds map[string]EdgeKind
	Workflows map[string]Workflow
	Policies  map[string]Policy
}

// ObligationBinding is one linked action obligation: the subject type's
// action, the policy it requires and the gate type that settles it.
type ObligationBinding struct {
	SubjectType    string
	Action         string
	Policy         string
	GateType       string
	Relation       string
	WorkloadFields []string
}

// DecodeFragment strictly decodes an ontology fragment with the same JSON
// rules as DecodePolicy and validates each member on its own. Cross-member
// references are checked by Link.
func DecodeFragment(data []byte) (Fragment, error) {
	root, err := parseDocument(data)
	if err != nil {
		return Fragment{}, err
	}
	m, err := root.object("ontology fragment", nil, "types", "edge_kinds", "workflows", "attestation_policies")
	if err != nil {
		return Fragment{}, err
	}
	var f Fragment
	if n := m["types"]; n != nil {
		if f.Types, err = decodeDefinitions(n, "type", decodeTypeDef); err != nil {
			return Fragment{}, err
		}
	}
	if n := m["edge_kinds"]; n != nil {
		if f.EdgeKinds, err = decodeDefinitions(n, "edge kind", decodeEdgeKind); err != nil {
			return Fragment{}, err
		}
	}
	if n := m["workflows"]; n != nil {
		if f.Workflows, err = decodeDefinitions(n, "workflow", decodeWorkflow); err != nil {
			return Fragment{}, err
		}
	}
	if n := m["attestation_policies"]; n != nil {
		decode := func(n *node) (Policy, error) {
			p, err := decodePolicy(n)
			if err == nil {
				err = p.validateAt(n.path)
			}
			return p, err
		}
		if f.Policies, err = decodeDefinitions(n, "attestation policy", decode); err != nil {
			return Fragment{}, err
		}
	}
	if err := f.validate(); err != nil {
		return Fragment{}, err
	}
	return f, nil
}

func (f Fragment) validate() error {
	for _, name := range sortedKeys(f.Types) {
		path := "/types/" + escapePointer(name)
		t := f.Types[name]
		if !validText(t.Name) {
			return defErr(CodeValue, path+"/name", "type name must be nonempty text")
		}
		if !validKey(t.Workflow) {
			return defErr(CodeValue, path+"/workflow", "workflow %q is not a valid key", t.Workflow)
		}
		if t.AttestationPolicy != "" && !validKey(t.AttestationPolicy) {
			return defErr(CodeValue, path+"/attestation_policy", "attestation_policy %q is not a valid key", t.AttestationPolicy)
		}
		for _, field := range sortedKeys(t.Fields) {
			fp := path + "/fields/" + escapePointer(field)
			def := t.Fields[field]
			if !oneOf(def.Type, "string", "enum", "boolean", "integer") {
				return defErr(CodeValue, fp+"/type", "field type %q is not string, enum, boolean or integer", def.Type)
			}
			if def.Type == "enum" {
				if len(def.Values) == 0 {
					return defErr(CodeValue, fp+"/values", "an enum field declares at least one value")
				}
				for i, value := range def.Values {
					if !validText(value) || slices.Contains(def.Values[:i], value) {
						return defErr(CodeValue, fmt.Sprintf("%s/values/%d", fp, i), "enum value %q is empty or repeats", value)
					}
				}
			} else if def.Values != nil {
				return defErr(CodeConflict, fp+"/values", "only an enum field declares values")
			}
			if def.Write != "" && !oneOf(def.Write, "ordinary", "create_only", "immutable", "server", "protected") {
				return defErr(CodeValue, fp+"/write", "write class %q is not ordinary, create_only, immutable, server or protected", def.Write)
			}
		}
	}
	for _, name := range sortedKeys(f.EdgeKinds) {
		path := "/edge_kinds/" + escapePointer(name)
		e := f.EdgeKinds[name]
		if !validText(e.Name) {
			return defErr(CodeValue, path+"/name", "edge kind name must be nonempty text")
		}
		if e.SourceTypes != nil {
			if err := keySet(e.SourceTypes, path+"/source_types", true); err != nil {
				return err
			}
		}
		if e.TargetTypes != nil {
			if err := keySet(e.TargetTypes, path+"/target_types", true); err != nil {
				return err
			}
		}
		if e.TargetArms != nil {
			if err := keySet(e.TargetArms, path+"/target_arms", true); err != nil {
				return err
			}
			for i, arm := range e.TargetArms {
				if !oneOf(arm, "local", "external", "provider") {
					return defErr(CodeValue, fmt.Sprintf("%s/target_arms/%d", path, i), "target arm %q is not local, external or provider", arm)
				}
			}
		}
		if e.OnDelete != "" && !oneOf(e.OnDelete, "restrict", "detach") {
			return defErr(CodeValue, path+"/on_delete", "on_delete %q is not restrict or detach", e.OnDelete)
		}
	}
	for _, name := range sortedKeys(f.Workflows) {
		if err := f.Workflows[name].validateAt("/workflows/" + escapePointer(name)); err != nil {
			return err
		}
	}
	return nil
}

// Merge returns the union of two fragments and refuses a key declared by
// both. The result shares definitions with its inputs.
func (f Fragment) Merge(o Fragment) (Fragment, error) {
	var out Fragment
	var err error
	if out.Types, err = mergeDefinitions("/types", f.Types, o.Types); err != nil {
		return Fragment{}, err
	}
	if out.EdgeKinds, err = mergeDefinitions("/edge_kinds", f.EdgeKinds, o.EdgeKinds); err != nil {
		return Fragment{}, err
	}
	if out.Workflows, err = mergeDefinitions("/workflows", f.Workflows, o.Workflows); err != nil {
		return Fragment{}, err
	}
	if out.Policies, err = mergeDefinitions("/attestation_policies", f.Policies, o.Policies); err != nil {
		return Fragment{}, err
	}
	return out, nil
}

// Link checks every cross-member reference and returns the obligation
// bindings in type then action order:
//   - each type's workflow and attestation policy are declared;
//   - an obligation's policy is declared and its workload fields are fields
//     of the subject type;
//   - a self gate requires the subject type to bind the same policy;
//   - a relation gate names a declared local edge kind from the subject type
//     to exactly one gate type, with restrict-on-delete, and that gate type
//     binds the same policy;
//   - the gate type's workflow declares the policy's on_success, on_failure
//     and timeout actions.
func (f Fragment) Link() ([]ObligationBinding, error) {
	for _, name := range sortedKeys(f.Types) {
		path := "/types/" + escapePointer(name)
		t := f.Types[name]
		if _, ok := f.Workflows[t.Workflow]; !ok {
			return nil, defErr(CodeReference, path+"/workflow", "workflow %q is not declared", t.Workflow)
		}
		if t.AttestationPolicy != "" {
			if _, ok := f.Policies[t.AttestationPolicy]; !ok {
				return nil, defErr(CodeReference, path+"/attestation_policy", "attestation policy %q is not declared", t.AttestationPolicy)
			}
		}
	}
	var out []ObligationBinding
	for _, typeName := range sortedKeys(f.Types) {
		t := f.Types[typeName]
		w := f.Workflows[t.Workflow]
		for _, actionName := range sortedKeys(w.Actions) {
			o := w.Actions[actionName].Obligation
			if o == nil {
				continue
			}
			op := "/workflows/" + escapePointer(t.Workflow) + "/actions/" + escapePointer(actionName) + "/obligation"
			policy, ok := f.Policies[o.Policy]
			if !ok {
				return nil, defErr(CodeReference, op+"/policy", "obligation policy %q is not declared", o.Policy)
			}
			for i, field := range o.WorkloadFields {
				if _, ok := t.Fields[field]; !ok {
					return nil, defErr(CodeReference, fmt.Sprintf("%s/workload_fields/%d", op, i), "workload field %q is not a field of type %q", field, typeName)
				}
			}
			gateType := typeName
			if o.Gate.Self {
				if t.AttestationPolicy != o.Policy {
					return nil, defErr(CodeConflict, op+"/gate", "a self gate requires type %q to bind policy %q", typeName, o.Policy)
				}
			} else {
				edge, ok := f.EdgeKinds[o.Gate.Relation]
				if !ok {
					return nil, defErr(CodeReference, op+"/gate/relation", "relation %q is not a declared edge kind", o.Gate.Relation)
				}
				ep := "/edge_kinds/" + escapePointer(o.Gate.Relation)
				if edge.SourceTypes != nil && !slices.Contains(edge.SourceTypes, typeName) {
					return nil, defErr(CodeConflict, ep+"/source_types", "relation does not admit subject type %q", typeName)
				}
				if len(edge.TargetTypes) != 1 {
					return nil, defErr(CodeConflict, ep+"/target_types", "an obligation relation must resolve to exactly one gate type")
				}
				if !slices.Equal(edge.TargetArms, []string{"local"}) {
					return nil, defErr(CodeConflict, ep+"/target_arms", "an obligation relation must target only the local arm")
				}
				if edge.OnDelete != "" && edge.OnDelete != "restrict" {
					return nil, defErr(CodeConflict, ep+"/on_delete", "an obligation relation must restrict on delete")
				}
				gateType = edge.TargetTypes[0]
				gate, ok := f.Types[gateType]
				if !ok {
					return nil, defErr(CodeReference, ep+"/target_types/0", "gate type %q is not declared", gateType)
				}
				if gate.AttestationPolicy != o.Policy {
					return nil, defErr(CodeConflict, "/types/"+escapePointer(gateType)+"/attestation_policy", "gate type %q must bind policy %q", gateType, o.Policy)
				}
			}
			gateWorkflow := f.Types[gateType].Workflow
			if err := checkOutcomeActions(policy, f.Workflows[gateWorkflow], "/workflows/"+escapePointer(gateWorkflow)+"/actions"); err != nil {
				return nil, err
			}
			out = append(out, ObligationBinding{
				SubjectType:    typeName,
				Action:         actionName,
				Policy:         o.Policy,
				GateType:       gateType,
				Relation:       o.Gate.Relation,
				WorkloadFields: slices.Clone(o.WorkloadFields),
			})
		}
	}
	return out, nil
}

// GateTypes returns every type that binds an attestation policy, with its
// workflow, for NewStaticPolicies.
func (f Fragment) GateTypes() (map[string]GateType, error) {
	out := map[string]GateType{}
	for _, name := range sortedKeys(f.Types) {
		t := f.Types[name]
		if t.AttestationPolicy == "" {
			continue
		}
		w, ok := f.Workflows[t.Workflow]
		if !ok {
			return nil, defErr(CodeReference, "/types/"+escapePointer(name)+"/workflow", "workflow %q is not declared", t.Workflow)
		}
		out[name] = GateType{Policy: t.AttestationPolicy, Workflow: w.clone()}
	}
	return out, nil
}

func mergeDefinitions[V any](path string, a, b map[string]V) (map[string]V, error) {
	if a == nil && b == nil {
		return nil, nil
	}
	out := maps.Clone(a)
	if out == nil {
		out = make(map[string]V, len(b))
	}
	for _, key := range sortedKeys(b) {
		if _, dup := out[key]; dup {
			return nil, defErr(CodeConflict, path+"/"+escapePointer(key), "%q is declared by both fragments", key)
		}
		out[key] = b[key]
	}
	return out, nil
}

func decodeDefinitions[V any](n *node, what string, decode func(*node) (V, error)) (map[string]V, error) {
	if n.kind != kindObject {
		return nil, typeErr(n, "an object of "+what+" definitions")
	}
	out := make(map[string]V, len(n.members))
	for _, m := range n.members {
		if !validKey(m.name) {
			return nil, defErr(CodeValue, m.value.path, "%s key %q is not a valid key", what, m.name)
		}
		value, err := decode(m.value)
		if err != nil {
			return nil, err
		}
		out[m.name] = value
	}
	return out, nil
}

func decodeTypeDef(n *node) (TypeDef, error) {
	m, err := n.object("type", []string{"name", "workflow"}, "fields", "attestation_policy")
	if err != nil {
		return TypeDef{}, err
	}
	var t TypeDef
	if t.Name, err = stringValue(m["name"]); err != nil {
		return TypeDef{}, err
	}
	if t.Workflow, err = stringValue(m["workflow"]); err != nil {
		return TypeDef{}, err
	}
	if node := m["fields"]; node != nil {
		if t.Fields, err = decodeDefinitions(node, "field", decodeFieldDef); err != nil {
			return TypeDef{}, err
		}
	}
	if node := m["attestation_policy"]; node != nil {
		if t.AttestationPolicy, err = presentString(node); err != nil {
			return TypeDef{}, err
		}
	}
	return t, nil
}

func decodeFieldDef(n *node) (FieldDef, error) {
	m, err := n.object("field", []string{"type"}, "values", "required", "write")
	if err != nil {
		return FieldDef{}, err
	}
	var f FieldDef
	if f.Type, err = stringValue(m["type"]); err != nil {
		return FieldDef{}, err
	}
	if node := m["values"]; node != nil {
		if f.Values, err = stringList(node); err != nil {
			return FieldDef{}, err
		}
	}
	if node := m["required"]; node != nil {
		if f.Required, err = boolValue(node); err != nil {
			return FieldDef{}, err
		}
	}
	if node := m["write"]; node != nil {
		if f.Write, err = presentString(node); err != nil {
			return FieldDef{}, err
		}
	}
	return f, nil
}

func decodeEdgeKind(n *node) (EdgeKind, error) {
	m, err := n.object("edge kind", []string{"name"}, "source_types", "target_types", "target_arms", "on_delete")
	if err != nil {
		return EdgeKind{}, err
	}
	var e EdgeKind
	if e.Name, err = stringValue(m["name"]); err != nil {
		return EdgeKind{}, err
	}
	for _, list := range []struct {
		name string
		dst  *[]string
	}{{"source_types", &e.SourceTypes}, {"target_types", &e.TargetTypes}, {"target_arms", &e.TargetArms}} {
		if node := m[list.name]; node != nil {
			if *list.dst, err = stringList(node); err != nil {
				return EdgeKind{}, err
			}
		}
	}
	if node := m["on_delete"]; node != nil {
		if e.OnDelete, err = presentString(node); err != nil {
			return EdgeKind{}, err
		}
	}
	return e, nil
}

func decodeWorkflow(n *node) (Workflow, error) {
	m, err := n.object("workflow", []string{"statuses", "initial"}, "actions")
	if err != nil {
		return Workflow{}, err
	}
	var w Workflow
	if w.Statuses, err = stringList(m["statuses"]); err != nil {
		return Workflow{}, err
	}
	if w.Initial, err = stringValue(m["initial"]); err != nil {
		return Workflow{}, err
	}
	if node := m["actions"]; node != nil {
		if w.Actions, err = decodeDefinitions(node, "action", decodeAction); err != nil {
			return Workflow{}, err
		}
	}
	return w, nil
}

func decodeAction(n *node) (Action, error) {
	m, err := n.object("action", []string{"targets", "default"}, "from", "obligation")
	if err != nil {
		return Action{}, err
	}
	var a Action
	if node := m["from"]; node != nil {
		if a.From, err = stringList(node); err != nil {
			return Action{}, err
		}
	}
	if a.Targets, err = stringList(m["targets"]); err != nil {
		return Action{}, err
	}
	if a.Default, err = stringValue(m["default"]); err != nil {
		return Action{}, err
	}
	if node := m["obligation"]; node != nil {
		if a.Obligation, err = decodeObligation(node); err != nil {
			return Action{}, err
		}
	}
	return a, nil
}

func decodeObligation(n *node) (*Obligation, error) {
	m, err := n.object("obligation", []string{"policy", "gate"}, "workload_fields")
	if err != nil {
		return nil, err
	}
	o := &Obligation{}
	if o.Policy, err = stringValue(m["policy"]); err != nil {
		return nil, err
	}
	gate := m["gate"]
	if gate.kind != kindObject {
		return nil, typeErr(gate, `{"self":true} or {"relation":edge_kind}`)
	}
	self, relation := gate.member("self"), gate.member("relation")
	switch {
	case self != nil && relation != nil:
		return nil, defErr(CodeConflict, gate.path, `gate is exactly {"self":true} or {"relation":edge_kind}`)
	case self != nil:
		if _, err := gate.object("self gate", []string{"self"}); err != nil {
			return nil, err
		}
		value, err := boolValue(self)
		if err != nil {
			return nil, err
		}
		if !value {
			return nil, defErr(CodeValue, self.path, `a self gate is exactly {"self":true}`)
		}
		o.Gate.Self = true
	case relation != nil:
		if _, err := gate.object("relation gate", []string{"relation"}); err != nil {
			return nil, err
		}
		if o.Gate.Relation, err = presentString(relation); err != nil {
			return nil, err
		}
	default:
		return nil, defErr(CodeMissingMember, gate.path, `gate is exactly {"self":true} or {"relation":edge_kind}`)
	}
	if node := m["workload_fields"]; node != nil {
		if o.WorkloadFields, err = stringList(node); err != nil {
			return nil, err
		}
	}
	return o, nil
}

func oneOf(value string, allowed ...string) bool { return slices.Contains(allowed, value) }
