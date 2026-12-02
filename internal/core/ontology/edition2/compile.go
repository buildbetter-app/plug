package edition2

import (
	"maps"
	"slices"
	"strconv"
)

// Edge kind target arms and deletion policies.
const (
	ArmLocal         = "local"
	ArmExternal      = "external"
	ArmProvider      = "provider"
	OnDeleteRestrict = "restrict"
	OnDeleteDetach   = "detach"
)

// Closed member sets of the V1 subset. The unsupported lists name members
// that are legal in plug.ontology/2 but outside V1; they refuse with
// CodeUnsupported instead of being ignored. Any other top-level member is
// unsupported too; any other nested member is unknown.
var (
	documentShape = objectShape{
		allowed:          []string{"format", "statuses", "workflows", "types", "guards", "edge_kinds", "attestation_policies"},
		required:         []string{"format", "statuses", "workflows", "types"},
		unsupported:      []string{"allocator", "queues", "scope_types", "scope_relations", "principal_types", "principal_relations", "validating_pre", "compatibility"},
		otherUnsupported: true,
	}
	statusShape   = objectShape{allowed: []string{"name", "archived"}, required: []string{"name"}}
	workflowShape = objectShape{
		allowed:     []string{"statuses", "initial", "state_sets", "actions"},
		required:    []string{"statuses", "initial"},
		unsupported: []string{"target_guards", "creation", "ready_order", "archived"},
	}
	actionShape = objectShape{
		allowed:     []string{"from", "targets", "default", "guards", "obligation"},
		required:    []string{"targets", "default"},
		unsupported: []string{"effects"},
	}
	obligationShape = objectShape{allowed: []string{"policy", "gate", "workload_fields"}, required: []string{"policy", "gate"}}
	gateShape       = objectShape{allowed: []string{"self", "relation"}}
	typeShape       = objectShape{
		allowed:     []string{"name", "workflow", "fields", "attestation_policy"},
		required:    []string{"name", "workflow"},
		unsupported: []string{"ready_order", "archived"},
	}
	fieldShape = objectShape{
		allowed:  []string{"type", "values", "required", "default", "write"},
		required: []string{"type"},
		unsupported: []string{"minimum", "maximum", "owner", "nullable", "null_normalization", "max_scalars", "max_items",
			"max_bytes", "unique", "pattern", "items", "target_types", "many", "properties"},
	}
	edgeKindShape = objectShape{
		allowed:     []string{"name", "source_types", "target_types", "target_arms", "on_delete"},
		required:    []string{"name", "source_types", "target_types", "target_arms", "on_delete"},
		unsupported: []string{"properties", "indexes", "hierarchy", "acyclic", "pair_unique", "satisfaction", "propagation", "archived"},
	}
)

// Compile strictly decodes one plug.ontology/2 document in the V1 subset and
// compiles it into a detached, linked Catalog with canonical digests. Every
// refusal is a *PlanError whose Path is the JSON pointer of the offending
// member. Compile neither retains nor modifies document.
//
// Decoding is strict: exactly one JSON document, closed objects, duplicate
// members detected after unescaping, valid UTF-8 scalar strings, lossless
// numbers, no null, and the MaxDocumentBytes and MaxDocumentDepth budgets.
// Explicit presence that the compiled form would erase (an empty optional
// list or map, archived:false, require_live_session:false, a field's
// required:false or write:"ordinary") is refused as unsupported, so the
// digest binds everything the source states. An action's explicit from list
// equal to its default expansion is a normalized definition instead: V1
// refuses archived statuses, so both denote the same finite set of active
// sources and compile and digest identically. Each
// definition is then validated locally, and finally the compiler links
// statuses, workflows, actions, guards, types, fields, edge kinds, policies
// and obligations across the document. Memory stays linear in the document
// size, and each guard is linked once per workflow and subject type rather
// than once per referencing action, so any document inside the budgets
// compiles in bounded time.
//
// The returned Catalog is read-only and safe for concurrent readers. Its
// accessors return values that share slices, maps and pointers with it, so
// callers must not modify them; Dispatch returns a detached copy of the
// action it selects.
func Compile(document []byte) (*Catalog, error) {
	root, err := parseDocument(document)
	if err != nil {
		return nil, err
	}
	c := &compiler{}
	if err := c.decode(root); err != nil {
		return nil, err
	}
	if err := c.link(); err != nil {
		return nil, err
	}
	if err := c.seal(); err != nil {
		return nil, err
	}
	return c.cat, nil
}

// V1ExtensionCatalog compiles the provisional V1 extension document.
func V1ExtensionCatalog() (*Catalog, error) { return Compile(v1Extension) }

type compiler struct {
	cat *Catalog
	// guards is the working guard set; linking resolves status_in nodes in
	// place before the guards are copied into the catalog.
	guards map[string]*Predicate
	// subjects lists, per workflow key, the sorted keys of the types bound
	// to it: the subject contexts its actions, guards and obligations are
	// linked in.
	subjects map[string][]string
}

func (c *compiler) decode(root *jsonNode) error {
	if root.kind != jsonObject {
		return planError(CodeInvalidValue, "", "the document must be a JSON object")
	}
	// The format is checked before the member set: another edition's document
	// is reported as such rather than by its first unknown member. Like every
	// member, a null or another JSON kind is an invalid value; only a string
	// naming another format is an invalid format.
	format := root.member("format")
	if format == nil {
		return planError(CodeMissingMember, "/format", "document requires member \"format\"")
	}
	if err := expectKind(format, jsonString, "the string "+strconv.Quote(Format)); err != nil {
		return err
	}
	if format.text != Format {
		return planError(CodeInvalidFormat, format.path(), "format %q is not %q, the only format this compiler admits", format.text, Format)
	}
	m, err := documentShape.read(root, "document")
	if err != nil {
		return err
	}
	for _, member := range []string{"guards", "edge_kinds", "attestation_policies"} {
		if node := m[member]; node != nil {
			if err := explicitEmpty(node, jsonObject, member+" map"); err != nil {
				return err
			}
		}
	}
	c.cat = &Catalog{Format: Format}
	if c.cat.Statuses, err = decodeMap(m["statuses"], "status", decodeStatus); err != nil {
		return err
	}
	if c.cat.Workflows, err = decodeMap(m["workflows"], "workflow", decodeWorkflow); err != nil {
		return err
	}
	if c.cat.Types, err = decodeMap(m["types"], "type", decodeType); err != nil {
		return err
	}
	c.guards = map[string]*Predicate{}
	if node := m["guards"]; node != nil {
		guards, err := decodeMap(node, "guard", func(_ string, n *jsonNode) (Predicate, error) {
			return (&predicateDecoder{}).decode(n, 1)
		})
		if err != nil {
			return err
		}
		for key, guard := range guards {
			c.guards[key] = &guard
		}
	}
	if node := m["edge_kinds"]; node != nil {
		if c.cat.EdgeKinds, err = decodeMap(node, "edge kind", decodeEdgeKind); err != nil {
			return err
		}
	}
	if node := m["attestation_policies"]; node != nil {
		if c.cat.Policies, err = decodeMap(node, "attestation policy", decodePolicy); err != nil {
			return err
		}
	}
	return nil
}

// decodeMap decodes a definition map in key order; Key members come from the
// map keys.
func decodeMap[T any](n *jsonNode, what string, decode func(string, *jsonNode) (T, error)) (map[string]T, error) {
	defs, err := definitions(n, what)
	if err != nil {
		return nil, err
	}
	out := make(map[string]T, len(defs))
	for _, def := range defs {
		value, err := decode(def.name, def.value)
		if err != nil {
			return nil, err
		}
		out[def.name] = value
	}
	return out, nil
}

// decodeStatus decodes {name, archived?}. Archived statuses are outside V1,
// and the compiled Status has no archived member, so an explicit
// archived:false is erased presence and unsupported too.
func decodeStatus(key string, n *jsonNode) (Status, error) {
	m, err := statusShape.read(n, "status")
	if err != nil {
		return Status{}, err
	}
	name, err := nonEmptyString(m["name"])
	if err != nil {
		return Status{}, err
	}
	if node := m["archived"]; node != nil {
		archived, err := boolean(node)
		if err != nil {
			return Status{}, err
		}
		if archived {
			return Status{}, planError(CodeUnsupported, node.path(), "archived statuses are outside the V1 subset")
		}
		return Status{}, erased(node, "an explicit archived:false")
	}
	return Status{Key: key, Name: name}, nil
}

// decodeWorkflow decodes {statuses, initial, state_sets?, actions?} and
// checks every status reference against the workflow's own statuses.
func decodeWorkflow(key string, n *jsonNode) (Workflow, error) {
	m, err := workflowShape.read(n, "workflow")
	if err != nil {
		return Workflow{}, err
	}
	w := Workflow{Key: key}
	if w.Statuses, err = identifierList(m["statuses"], true); err != nil {
		return Workflow{}, err
	}
	if w.Initial, err = memberStatus(w, m["initial"]); err != nil {
		return Workflow{}, err
	}
	if node := m["state_sets"]; node != nil {
		if err := explicitEmpty(node, jsonObject, "state_sets map"); err != nil {
			return Workflow{}, err
		}
		if w.StateSets, err = decodeMap(node, "state set", func(_ string, n *jsonNode) ([]string, error) {
			return list(n, false, func(n *jsonNode) (string, error) { return memberStatus(w, n) })
		}); err != nil {
			return Workflow{}, err
		}
	}
	if node := m["actions"]; node != nil {
		if err := explicitEmpty(node, jsonObject, "actions map"); err != nil {
			return Workflow{}, err
		}
		if w.Actions, err = decodeMap(node, "action", func(key string, n *jsonNode) (Action, error) {
			return decodeAction(w, key, n)
		}); err != nil {
			return Workflow{}, err
		}
	}
	return w, nil
}

// memberStatus reads a status key that must be one of w's statuses.
func memberStatus(w Workflow, n *jsonNode) (string, error) {
	status, err := identifier(n)
	if err == nil && !contains(w.Statuses, status) {
		err = planError(CodeUnknownReference, n.path(), "status %q is not a status of workflow %q", status, w.Key)
	}
	return status, err
}

// decodeAction decodes {from?, targets, default, guards?, obligation?}. An
// omitted from compiles to every workflow status other than the default
// target, in workflow status order.
func decodeAction(w Workflow, key string, n *jsonNode) (Action, error) {
	m, err := actionShape.read(n, "action")
	if err != nil {
		return Action{}, err
	}
	statuses := func(n *jsonNode) ([]string, error) {
		return list(n, true, func(n *jsonNode) (string, error) { return memberStatus(w, n) })
	}
	a := Action{Key: key, Workflow: w.Key}
	if a.Targets, err = statuses(m["targets"]); err != nil {
		return Action{}, err
	}
	if a.Default, err = identifier(m["default"]); err != nil {
		return Action{}, err
	}
	if !contains(a.Targets, a.Default) {
		return Action{}, planError(CodeInvalidValue, m["default"].path(), "default %q is not one of the targets of action %q", a.Default, key)
	}
	// An omitted from expands to every other workflow status. V1 has no
	// archived status, so that is every active source, and an explicit list
	// equal to the expansion is the same normalized definition (same compiled
	// form and digest), not erased presence.
	if node := m["from"]; node != nil {
		if a.From, err = statuses(node); err != nil {
			return Action{}, err
		}
	} else {
		a.From = make([]string, 0, len(w.Statuses))
		for _, status := range w.Statuses {
			if status != a.Default {
				a.From = append(a.From, status)
			}
		}
	}
	if node := m["guards"]; node != nil {
		if err := explicitEmpty(node, jsonArray, "guards list"); err != nil {
			return Action{}, err
		}
		if a.Guards, err = identifierList(node, true); err != nil {
			return Action{}, err
		}
	}
	if node := m["obligation"]; node != nil {
		obligation, err := decodeObligation(node)
		if err != nil {
			return Action{}, err
		}
		a.Obligation = &obligation
	}
	return a, nil
}

// decodeObligation decodes {policy, gate, workload_fields?} where gate is
// exactly {"self":true} or {"relation":edge_kind}.
func decodeObligation(n *jsonNode) (Obligation, error) {
	m, err := obligationShape.read(n, "obligation")
	if err != nil {
		return Obligation{}, err
	}
	var o Obligation
	if o.Policy, err = identifier(m["policy"]); err != nil {
		return Obligation{}, err
	}
	gate, err := gateShape.read(m["gate"], "gate")
	if err != nil {
		return Obligation{}, err
	}
	switch {
	case len(gate) != 1:
		return Obligation{}, planError(CodeInvalidValue, m["gate"].path(), `gate must be exactly {"self":true} or {"relation":edge_kind}`)
	case gate["self"] != nil:
		self, err := boolean(gate["self"])
		if err != nil {
			return Obligation{}, err
		}
		if !self {
			return Obligation{}, planError(CodeInvalidValue, gate["self"].path(), `gate must be exactly {"self":true} or {"relation":edge_kind}`)
		}
		o.Gate.Self = true
	default:
		if o.Gate.Relation, err = identifier(gate["relation"]); err != nil {
			return Obligation{}, err
		}
	}
	if node := m["workload_fields"]; node != nil {
		if err := explicitEmpty(node, jsonArray, "workload_fields list"); err != nil {
			return Obligation{}, err
		}
		if o.WorkloadFields, err = identifierList(node, true); err != nil {
			return Obligation{}, err
		}
	}
	return o, nil
}

// decodeType decodes {name, workflow, fields?, attestation_policy?}.
func decodeType(key string, n *jsonNode) (Type, error) {
	m, err := typeShape.read(n, "type")
	if err != nil {
		return Type{}, err
	}
	t := Type{Key: key}
	if t.Name, err = nonEmptyString(m["name"]); err != nil {
		return Type{}, err
	}
	if t.Workflow, err = identifier(m["workflow"]); err != nil {
		return Type{}, err
	}
	if node := m["fields"]; node != nil {
		if err := explicitEmpty(node, jsonObject, "fields map"); err != nil {
			return Type{}, err
		}
		if t.Fields, err = decodeMap(node, "field", decodeField); err != nil {
			return Type{}, err
		}
	}
	if node := m["attestation_policy"]; node != nil {
		if t.AttestationPolicy, err = identifier(node); err != nil {
			return Type{}, err
		}
	}
	return t, nil
}

// decodeField decodes {type, values?, required?, default?, write?}. The
// default must be a valid value of the field and compiles to canonical JSON;
// every V1 field kind is a scalar, so an array or object default is an
// invalid value. A required protected field must carry a default: V1
// registers no protected writer that could initialize it.
func decodeField(key string, n *jsonNode) (Field, error) {
	m, err := fieldShape.read(n, "field")
	if err != nil {
		return Field{}, err
	}
	kind, err := str(m["type"])
	if err != nil {
		return Field{}, err
	}
	f := Field{Key: key, Kind: FieldKind(kind), Write: WriteOrdinary}
	switch f.Kind {
	case KindString, KindBoolean, KindInteger:
		if node := m["values"]; node != nil {
			return Field{}, planError(CodeInvalidValue, node.path(), "values are only valid for enum fields")
		}
	case KindEnum:
		node := m["values"]
		if node == nil {
			return Field{}, planError(CodeMissingMember, pointer(n.path(), "values"), "an enum field requires member \"values\"")
		}
		if f.Values, err = list(node, true, str); err != nil {
			return Field{}, err
		}
	default:
		return Field{}, planError(CodeUnsupported, m["type"].path(), "field type %q is outside the V1 subset (string, boolean, integer, enum)", kind)
	}
	if node := m["required"]; node != nil {
		if f.Required, err = boolean(node); err != nil {
			return Field{}, err
		}
		if !f.Required {
			return Field{}, erased(node, "an explicit required:false")
		}
	}
	if node := m["write"]; node != nil {
		write, err := str(node)
		if err != nil {
			return Field{}, err
		}
		switch WriteClass(write) {
		case WriteOrdinary:
			return Field{}, erased(node, `an explicit write:"ordinary"`)
		case WriteCreateOnly, WriteProtected:
			f.Write = WriteClass(write)
		case "immutable", "server":
			return Field{}, planError(CodeUnsupported, node.path(), "write class %q is outside the V1 subset", write)
		default:
			return Field{}, planError(CodeInvalidValue, node.path(), "write class %q is not one of ordinary, create_only, protected", write)
		}
	}
	if node := m["default"]; node != nil {
		if node.kind == jsonArray || node.kind == jsonObject {
			return Field{}, planError(CodeInvalidValue, node.path(), "default is not a valid %s value of field %q: V1 field kinds are scalars", f.Kind, key)
		}
		value, err := literal(node)
		if err != nil {
			return Field{}, err
		}
		if _, ok := fieldScalar(f, decodeRaw(value.raw())); !ok {
			return Field{}, planError(CodeInvalidValue, node.path(), "default is not a valid %s value of field %q", f.Kind, key)
		}
		f.Default = value.raw()
	}
	if f.Write == WriteProtected && f.Required && f.Default == nil {
		return Field{}, planError(CodeInvalidValue, m["required"].path(), "required protected field %q needs a default: V1 registers no protected writer to initialize it", key)
	}
	return f, nil
}

// decodeEdgeKind decodes {name, source_types, target_types, target_arms,
// on_delete}; V1 requires explicit endpoint domains.
func decodeEdgeKind(key string, n *jsonNode) (EdgeKind, error) {
	m, err := edgeKindShape.read(n, "edge kind")
	if err != nil {
		return EdgeKind{}, err
	}
	e := EdgeKind{Key: key}
	if e.Name, err = nonEmptyString(m["name"]); err != nil {
		return EdgeKind{}, err
	}
	if e.SourceTypes, err = identifierList(m["source_types"], true); err != nil {
		return EdgeKind{}, err
	}
	if e.TargetTypes, err = identifierList(m["target_types"], true); err != nil {
		return EdgeKind{}, err
	}
	arm := func(n *jsonNode) (string, error) { return oneOf(n, ArmLocal, ArmExternal, ArmProvider) }
	if e.TargetArms, err = list(m["target_arms"], true, arm); err != nil {
		return EdgeKind{}, err
	}
	if e.OnDelete, err = oneOf(m["on_delete"], OnDeleteRestrict, OnDeleteDetach); err != nil {
		return EdgeKind{}, err
	}
	return e, nil
}

// link resolves every cross-definition reference in a fixed order: workflow
// statuses, type bindings, edge kind endpoints, action guards, policy
// outcomes and obligations. Definitions are visited in key order.
func (c *compiler) link() error {
	for _, wk := range slices.Sorted(maps.Keys(c.cat.Workflows)) {
		for i, status := range c.cat.Workflows[wk].Statuses {
			if _, ok := c.cat.Statuses[status]; !ok {
				return planError(CodeUnknownReference, pointer("", "workflows", wk, "statuses", strconv.Itoa(i)), "status %q is not declared", status)
			}
		}
	}
	c.subjects = map[string][]string{}
	for _, tk := range slices.Sorted(maps.Keys(c.cat.Types)) {
		t := c.cat.Types[tk]
		if _, ok := c.cat.Workflows[t.Workflow]; !ok {
			return planError(CodeUnknownReference, pointer("", "types", tk, "workflow"), "workflow %q is not declared", t.Workflow)
		}
		if _, ok := c.cat.Policies[t.AttestationPolicy]; t.AttestationPolicy != "" && !ok {
			return planError(CodeUnknownReference, pointer("", "types", tk, "attestation_policy"), "attestation policy %q is not declared", t.AttestationPolicy)
		}
		c.subjects[t.Workflow] = append(c.subjects[t.Workflow], tk)
	}
	for _, ek := range slices.Sorted(maps.Keys(c.cat.EdgeKinds)) {
		e := c.cat.EdgeKinds[ek]
		for _, end := range []struct {
			member string
			types  []string
		}{{"source_types", e.SourceTypes}, {"target_types", e.TargetTypes}} {
			for i, tk := range end.types {
				if _, ok := c.cat.Types[tk]; !ok {
					return planError(CodeUnknownReference, pointer("", "edge_kinds", ek, end.member, strconv.Itoa(i)), "type %q is not declared", tk)
				}
			}
		}
	}
	if err := c.linkGuards(); err != nil {
		return err
	}
	if err := c.linkPolicyBindings(); err != nil {
		return err
	}
	return c.linkObligations()
}

// linkGuards links each guard an action references in that action's workflow
// and in every subject type bound to it: field paths must name a declared
// field of each such type, field_equals operands must be valid for the
// field, and status_in sets must be state sets of the workflow. Guards no
// action references are checked syntactically only.
//
// The outcome depends only on the workflow and its subject types, never on
// the referencing action, so each guard is linked once per workflow (by the
// first referencing action in key order, which refusals name). The work is
// therefore bounded by the guard nodes times the subject types, not by the
// number of actions that share a guard.
func (c *compiler) linkGuards() error {
	linker := &predicateLinker{resolvedBy: map[*Predicate]string{}, operands: map[*Predicate]any{}}
	for _, wk := range slices.Sorted(maps.Keys(c.cat.Workflows)) {
		w := c.cat.Workflows[wk]
		linked := map[string]bool{}
		for _, ak := range slices.Sorted(maps.Keys(w.Actions)) {
			for i, id := range w.Actions[ak].Guards {
				guard, ok := c.guards[id]
				if !ok {
					return planError(CodeUnknownReference, pointer("", "workflows", wk, "actions", ak, "guards", strconv.Itoa(i)), "guard %q is not declared", id)
				}
				if linked[id] {
					continue
				}
				linked[id] = true
				path := pointer("", "guards", id)
				if err := linker.link(guard, path, w, ak, nil); err != nil {
					return err
				}
				for _, tk := range c.subjects[wk] {
					t := c.cat.Types[tk]
					if err := linker.link(guard, path, w, ak, &t); err != nil {
						return err
					}
				}
			}
		}
	}
	if len(c.guards) > 0 {
		c.cat.Guards = make(map[string]Predicate, len(c.guards))
		for id, guard := range c.guards {
			c.cat.Guards[id] = *guard
		}
	}
	return nil
}

// linkPolicyBindings treats every type that binds an attestation policy as
// a gate type: the policy's on_success and on_failure must be actions of
// that type's workflow, and an outcome action cannot itself carry an
// obligation (settlement never invokes a guarded action).
func (c *compiler) linkPolicyBindings() error {
	for _, tk := range slices.Sorted(maps.Keys(c.cat.Types)) {
		t := c.cat.Types[tk]
		if t.AttestationPolicy == "" {
			continue
		}
		p, w := c.cat.Policies[t.AttestationPolicy], c.cat.Workflows[t.Workflow]
		path := pointer("", "types", tk, "attestation_policy")
		for _, outcome := range []struct{ member, action string }{{"on_success", p.OnSuccess}, {"on_failure", p.OnFailure}} {
			if outcome.action == "" {
				continue
			}
			a, ok := w.Actions[outcome.action]
			if !ok {
				return planError(CodeInvalidValue, path, "%s action %q of policy %q is not an action of workflow %q of gate type %q", outcome.member, outcome.action, p.Key, w.Key, tk)
			}
			if a.Obligation != nil {
				return planError(CodeInvalidValue, path, "%s action %q of policy %q carries an obligation; a settlement outcome cannot invoke a guarded action", outcome.member, outcome.action, p.Key)
			}
		}
	}
	return nil
}

// linkObligations resolves each action obligation in the contexts of the
// subject types bound to its workflow and sets GateType. A relation gate
// must be a declared local edge kind that admits every subject type as a
// source, targets exactly one concrete gate type with target_arms
// ["local"], restricts deletion, and is used by no other obligation of the
// workflow; it becomes a protected relation. The gate type must bind the
// obligation's policy, give every required field a default (the host
// creates it from defaults), and not construct further relation gates. A
// self gate requires exactly one subject type that binds the policy, and at
// most one self gate per workflow. Workload fields must be declared by every
// subject type as required create_only fields (a V1 simplification of
// "supplied under its declared authority").
func (c *compiler) linkObligations() error {
	for _, wk := range slices.Sorted(maps.Keys(c.cat.Workflows)) {
		w := c.cat.Workflows[wk]
		subjects := c.subjects[wk]
		selfAction, relationActions := "", map[string]string{}
		for _, ak := range slices.Sorted(maps.Keys(w.Actions)) {
			o := w.Actions[ak].Obligation
			if o == nil {
				continue
			}
			base := pointer("", "workflows", wk, "actions", ak, "obligation")
			if _, ok := c.cat.Policies[o.Policy]; !ok {
				return planError(CodeUnknownReference, pointer(base, "policy"), "attestation policy %q is not declared", o.Policy)
			}
			var gateType string
			if o.Gate.Self {
				path := pointer(base, "gate", "self")
				if selfAction != "" {
					return planError(CodeInvalidValue, path, "workflow %q already binds a self gate through action %q", wk, selfAction)
				}
				if len(subjects) != 1 {
					return planError(CodeInvalidValue, path, "a self gate must resolve to exactly one concrete subject type; workflow %q is bound to %d types", wk, len(subjects))
				}
				selfAction, gateType = ak, subjects[0]
			} else {
				var err error
				if gateType, err = c.linkGateRelation(wk, ak, o.Gate.Relation, subjects, relationActions, pointer(base, "gate", "relation")); err != nil {
					return err
				}
			}
			if bound := c.cat.Types[gateType].AttestationPolicy; bound != o.Policy {
				return planError(CodeInvalidValue, pointer(base, "policy"), "gate type %q must bind attestation policy %q as its attestation_policy", gateType, o.Policy)
			}
			for i, key := range o.WorkloadFields {
				path := pointer(base, "workload_fields", strconv.Itoa(i))
				for _, tk := range subjects {
					field, ok := c.cat.Types[tk].Fields[key]
					if !ok {
						return planError(CodeUnknownReference, path, "workload field %q is not declared by subject type %q", key, tk)
					}
					if field.Write != WriteCreateOnly || !field.Required {
						return planError(CodeInvalidValue, path, "workload field %q of subject type %q must be required and create_only in V1", key, tk)
					}
				}
			}
			o.GateType = gateType
		}
	}
	return nil
}

// linkGateRelation checks one relation gate of action ak in workflow wk and
// returns its single concrete gate type, marking the edge kind protected.
func (c *compiler) linkGateRelation(wk, ak, relation string, subjects []string, used map[string]string, path string) (string, error) {
	e, ok := c.cat.EdgeKinds[relation]
	if !ok {
		return "", planError(CodeUnknownReference, path, "edge kind %q is not declared", relation)
	}
	for _, tk := range subjects {
		if !contains(e.SourceTypes, tk) {
			return "", planError(CodeInvalidValue, path, "gate relation %q does not admit subject type %q in its source_types", relation, tk)
		}
	}
	if len(e.TargetArms) != 1 || e.TargetArms[0] != ArmLocal {
		return "", planError(CodeInvalidValue, path, `gate relation %q must have target_arms exactly ["local"]`, relation)
	}
	if e.OnDelete != OnDeleteRestrict {
		return "", planError(CodeInvalidValue, path, "gate relation %q must restrict on delete", relation)
	}
	if len(e.TargetTypes) != 1 {
		return "", planError(CodeInvalidValue, path, "relation must resolve to exactly one concrete gate type; %q targets %d types", relation, len(e.TargetTypes))
	}
	if prior, ok := used[relation]; ok {
		return "", planError(CodeInvalidValue, path, "gate relation %q already gates action %q of workflow %q; each relation-bound action needs its own generated gate", relation, prior, wk)
	}
	used[relation] = ak
	gateType := e.TargetTypes[0]
	gate := c.cat.Types[gateType]
	for _, key := range slices.Sorted(maps.Keys(gate.Fields)) {
		if field := gate.Fields[key]; field.Required && field.Default == nil {
			return "", planError(CodeInvalidValue, path, "generated gate type %q has required field %q without a default", gateType, key)
		}
	}
	gateWorkflow := c.cat.Workflows[gate.Workflow]
	for _, key := range slices.Sorted(maps.Keys(gateWorkflow.Actions)) {
		if o := gateWorkflow.Actions[key].Obligation; o != nil && o.Gate.Relation != "" {
			return "", planError(CodeInvalidValue, path, "generated gate type %q would recursively construct a gate through action %q", gateType, key)
		}
	}
	e.Protected = true
	c.cat.EdgeKinds[relation] = e
	return gateType, nil
}
