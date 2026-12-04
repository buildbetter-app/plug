package edition2

import (
	"bytes"
	"encoding/json"
	"maps"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/buildbetter-app/plugs/internal/core/model"
)

// Closed member sets for Format-G (plug.ontology/2 without Profile I).
var (
	documentShapeG = objectShape{
		allowed: []string{
			"format", "statuses", "workflows", "types", "guards",
			"allocator", "edge_kinds", "scope_types", "scope_relations",
			"queues", "validating_pre",
		},
		required:    []string{"format", "statuses", "workflows", "types"},
		unsupported: []string{"compatibility", "principal_types", "principal_relations", "attestation_policies"},
	}
	statusShapeG = objectShape{
		allowed:  []string{"name", "archived"},
		required: []string{"name"},
	}
	workflowShapeG = objectShape{
		allowed:  []string{"statuses", "initial", "state_sets", "target_guards", "actions", "creation", "ready_order", "archived"},
		required: []string{"statuses", "initial"},
	}
	targetGuardShapeG = objectShape{
		allowed:  []string{"from", "to", "guards"},
		required: []string{"to"},
	}
	actionShapeG = objectShape{
		allowed:     []string{"from", "targets", "default", "guards", "effects"},
		required:    []string{"targets", "default"},
		unsupported: []string{"obligation"},
	}
	effectShapeG = objectShape{
		allowed:  []string{"op", "when", "event"},
		required: []string{"op", "when"},
	}
	creationShapeG = objectShape{
		allowed:  []string{"targets", "guards"},
		required: []string{"targets"},
	}
	typeShapeG = objectShape{
		allowed:     []string{"name", "workflow", "fields", "ready_order", "archived"},
		required:    []string{"name", "workflow"},
		unsupported: []string{"attestation_policy"},
	}
	fieldShapeG = objectShape{
		allowed: []string{
			"type", "values", "required", "default", "minimum", "maximum",
			"owner", "nullable", "null_normalization", "max_scalars", "max_items",
			"max_bytes", "unique", "pattern", "write", "items", "target_types",
			"many", "properties",
		},
		required: []string{"type"},
	}
	allocatorShapeG = objectShape{
		allowed:  []string{"default_prefix", "id_shape", "id_min_length", "prefix_resolver"},
		required: []string{"default_prefix", "id_shape", "id_min_length", "prefix_resolver"},
	}
	edgeKindShapeG = objectShape{
		allowed: []string{
			"name", "properties", "indexes", "source_types", "target_types",
			"target_arms", "hierarchy", "acyclic", "pair_unique", "on_delete",
			"satisfaction", "propagation", "archived",
		},
		required: []string{"name"},
	}
	edgeIndexShapeG = objectShape{
		allowed:  []string{"name", "key", "predicate", "include", "property"},
		required: []string{"name"},
	}
	edgePropShapeG = objectShape{
		allowed:  []string{"hierarchy", "guard", "max_depth"},
		required: []string{"hierarchy", "guard", "max_depth"},
	}
	scopeTypeShapeG = objectShape{
		allowed:  []string{"node_type", "active", "archived"},
		required: []string{"node_type", "active"},
	}
	scopeActiveShapeG = objectShape{
		allowed:     []string{"status_in"},
		required:    []string{"status_in"},
		unsupported: []string{"status_categories"},
	}
	scopeRelationShapeG = objectShape{
		allowed:  []string{"edge_kind", "directed", "source_types", "target_scope_types", "indexes", "membership", "archived"},
		required: []string{"edge_kind", "directed", "source_types", "target_scope_types", "membership"},
	}
	scopeMembershipShapeG = objectShape{
		allowed:  []string{"active", "predicates", "overlay", "allow_nested_scopes"},
		required: []string{"active", "overlay"},
	}
	scopeCardinalityShapeG = objectShape{
		allowed:  []string{"min", "max"},
		required: []string{"min"},
	}
	scopePredicateShapeG = objectShape{
		allowed:  []string{"property", "equals", "min", "max"},
		required: []string{"property", "equals", "min"},
	}
	scopeOverlayShapeG = objectShape{
		allowed:  []string{"mode", "property", "equals"},
		required: []string{"mode"},
	}
	queueShapeG = objectShape{
		allowed:  []string{"candidate_types", "scope", "predicate", "consumers", "order"},
		required: []string{"candidate_types", "predicate", "consumers"},
	}
	queueScopeShapeG = objectShape{
		allowed:  []string{"relation", "target_scope_types"},
		required: []string{"relation", "target_scope_types"},
	}
	queueConsumersShapeG = objectShape{
		allowed: []string{"list", "count", "claim"},
	}
	queueConsumerShapeG = objectShape{
		allowed: []string{"predicate", "order", "selection_defaults", "action"},
	}
	queueDefaultsShapeG = objectShape{
		allowed:  []string{"excluded_types"},
		required: []string{"excluded_types"},
	}
	validatingPreShapeG = objectShape{
		allowed:  []string{"plugin", "instance", "version", "validator", "types", "operations", "scope", "required"},
		required: []string{"plugin", "instance", "version", "validator", "types", "operations", "required"},
	}
	sortFieldShapeG = objectShape{
		allowed:  []string{"field", "direction"},
		required: []string{"field", "direction"},
	}
	ageCaseWrapperShapeG = objectShape{
		allowed:  []string{"age_case"},
		required: []string{"age_case"},
	}
	ageCaseShapeG = objectShape{
		allowed:  []string{"instant", "window_ns", "recent", "older"},
		required: []string{"instant", "window_ns", "recent", "older"},
	}
)

var validEffectOps = []string{
	EffectStampStart, EffectClearClose, EffectStampClose,
	EffectRecordFirstReason, EffectClearReason, EffectAppendCloseComment,
	EffectAcquireLease, EffectReleaseLease, EffectEmitEvent,
}

var validEffectWhens = []string{
	WhenAdmitted, WhenChanged, WhenFirstSuccess, WhenNewReason,
}

var validValidatingOps = []string{
	"create", "update", "delete", "retype", "move", "transition", "link", "unlink",
}

// CompileG strictly decodes and compiles a Format-G (plug.ontology/2 without
// Profile I) document. Public authors cannot supply "compatibility", legacy
// translator-only guard ops (not_template, no_open_children, no_open_blockers),
// or Profile I authority members (principal_types, principal_relations,
// attestation_policies, type.attestation_policy, action.obligation, quorum_met).
func CompileG(document []byte) (*Catalog, error) {
	return compileGBytes(document, nil, false)
}

// CompileGWithCompatibility compiles a Format-G document with trusted
// compiler-injected Compatibility bindings (for lowered edition-1 sources).
// Author-supplied "compatibility" inside document JSON is still refused.
func CompileGWithCompatibility(document []byte, compat *Compatibility) (*Catalog, error) {
	if compat == nil {
		return nil, planError(CodeInvalidValue, "/compatibility", "compatibility metadata is required")
	}
	if err := compat.Validate(); err != nil {
		return nil, planError(CodeInvalidValue, "/compatibility", "%v", err)
	}
	return compileGBytes(document, cloneCompatibility(compat), false)
}

func compileGBytes(document []byte, compat *Compatibility, isOverlay bool) (*Catalog, error) {
	root, err := parseDocument(document)
	if err != nil {
		return nil, err
	}
	return compileGNode(root, compat, isOverlay)
}

func compileGNode(root *jsonNode, compat *Compatibility, isOverlay bool) (*Catalog, error) {
	c := &compilerG{
		compat:    compat,
		isOverlay: isOverlay,
	}
	if err := c.decode(root); err != nil {
		return nil, err
	}
	if err := c.link(); err != nil {
		return nil, err
	}
	if err := c.seal(root); err != nil {
		return nil, err
	}
	return c.cat, nil
}

type compilerG struct {
	cat       *Catalog
	compat    *Compatibility
	isOverlay bool
	guards    map[string]*Predicate
	subjects  map[string][]string
}

func identifierG(n *jsonNode) (string, error) {
	text, err := str(n)
	if err == nil && !ValidIdentifierG(text) {
		err = planError(CodeInvalidValue, n.path(), "%q is not a canonical identifier (lowercase letter, then lowercase letters, digits, underscore or hyphen; at most %d bytes)", text, MaxIdentifierBytesG)
	}
	return text, err
}

func identifierListG(n *jsonNode, nonEmpty bool) ([]string, error) {
	return list(n, nonEmpty, identifierG)
}

func definitionsG(n *jsonNode, what string) ([]jsonMember, error) {
	if err := expectKind(n, jsonObject, "an object"); err != nil {
		return nil, err
	}
	out := append([]jsonMember(nil), n.members...)
	sort.Slice(out, func(i, j int) bool { return out[i].name < out[j].name })
	for _, m := range out {
		if !ValidIdentifierG(m.name) {
			return nil, planError(CodeInvalidValue, m.value.path(), "%s key %q is not a canonical identifier", what, m.name)
		}
	}
	return out, nil
}

func decodeMapG[T any](n *jsonNode, what string, decode func(string, *jsonNode) (T, error)) (map[string]T, error) {
	defs, err := definitionsG(n, what)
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

func readGShape(s objectShape, n *jsonNode, what string) (map[string]*jsonNode, error) {
	if err := expectKind(n, jsonObject, "an object"); err != nil {
		return nil, err
	}
	out := make(map[string]*jsonNode, len(n.members))
	for _, m := range n.members {
		switch {
		case contains(s.allowed, m.name):
			out[m.name] = m.value
		case contains(s.unsupported, m.name):
			return nil, planError(CodeUnsupported, m.value.path(), "%s member %q is not supported in Format-G without Profile I", what, m.name)
		default:
			return nil, planError(CodeUnknownMember, m.value.path(), "%s has no member %q", what, m.name)
		}
	}
	for _, name := range s.required {
		if out[name] == nil {
			return nil, planError(CodeMissingMember, pointer(n.path(), name), "%s requires member %q", what, name)
		}
	}
	return out, nil
}

func (c *compilerG) decode(root *jsonNode) error {
	if root.kind != jsonObject {
		return planError(CodeInvalidValue, "", "the document must be a JSON object")
	}
	format := root.member("format")
	if format == nil {
		return planError(CodeMissingMember, "/format", "document requires member \"format\"")
	}
	if err := expectKind(format, jsonString, "the string "+strconv.Quote(Format)); err != nil {
		return err
	}
	if format.text != Format {
		return planError(CodeInvalidFormat, format.path(), "format %q is not %q", format.text, Format)
	}
	m, err := readGShape(documentShapeG, root, "document")
	if err != nil {
		return err
	}
	for _, member := range []string{"guards", "edge_kinds", "scope_types", "scope_relations", "queues", "validating_pre"} {
		if node := m[member]; node != nil {
			if err := explicitEmpty(node, jsonObject, member+" map"); err != nil {
				return err
			}
		}
	}
	c.cat = &Catalog{Format: Format, FormatGMode: true, Compatibility: c.compat}
	if c.cat.Statuses, err = decodeMapG(m["statuses"], "status", decodeStatusG); err != nil {
		return err
	}
	if len(c.cat.Statuses) == 0 {
		return planError(CodeInvalidValue, m["statuses"].path(), "statuses must declare at least one status")
	}
	if c.cat.Workflows, err = decodeMapG(m["workflows"], "workflow", c.decodeWorkflowG); err != nil {
		return err
	}
	if len(c.cat.Workflows) == 0 {
		return planError(CodeInvalidValue, m["workflows"].path(), "workflows must declare at least one workflow")
	}
	if c.cat.Types, err = decodeMapG(m["types"], "type", decodeTypeG); err != nil {
		return err
	}
	if len(c.cat.Types) == 0 {
		return planError(CodeInvalidValue, m["types"].path(), "types must declare at least one type")
	}
	c.guards = map[string]*Predicate{}
	if node := m["guards"]; node != nil {
		allowLegacy := c.compat != nil
		guards, err := decodeMapG(node, "guard", func(_ string, n *jsonNode) (Predicate, error) {
			return (&predicateDecoderG{allowLegacy: allowLegacy}).decode(n, 1)
		})
		if err != nil {
			return err
		}
		for key, guard := range guards {
			g := guard
			c.guards[key] = &g
		}
	}
	if node := m["allocator"]; node != nil {
		if c.isOverlay {
			return planError(CodeInvalidValue, node.path(), "allocator belongs to the global base only")
		}
		alloc, err := decodeAllocatorG(node)
		if err != nil {
			return err
		}
		c.cat.Allocator = &alloc
	}
	if node := m["edge_kinds"]; node != nil {
		if c.cat.EdgeKinds, err = decodeMapG(node, "edge kind", decodeEdgeKindG); err != nil {
			return err
		}
	}
	if node := m["scope_types"]; node != nil {
		if c.cat.ScopeTypes, err = decodeMapG(node, "scope type", decodeScopeTypeG); err != nil {
			return err
		}
	}
	if node := m["scope_relations"]; node != nil {
		if c.cat.ScopeRelations, err = decodeMapG(node, "scope relation", decodeScopeRelationG); err != nil {
			return err
		}
	}
	if node := m["queues"]; node != nil {
		if c.cat.Queues, err = decodeMapG(node, "queue", c.decodeQueueG); err != nil {
			return err
		}
	}
	if node := m["validating_pre"]; node != nil {
		if c.cat.ValidatingPre, err = decodeMapG(node, "validating_pre", decodeValidatingPreG); err != nil {
			return err
		}
	}
	return nil
}

func decodeOptionalTrue(n *jsonNode, what string) (bool, error) {
	b, err := boolean(n)
	if err != nil {
		return false, err
	}
	if !b {
		return false, erased(n, "an explicit "+what+":false")
	}
	return true, nil
}

func decodeStatusG(key string, n *jsonNode) (Status, error) {
	m, err := readGShape(statusShapeG, n, "status")
	if err != nil {
		return Status{}, err
	}
	name, err := nonEmptyString(m["name"])
	if err != nil {
		return Status{}, err
	}
	s := Status{Key: key, Name: name}
	if node := m["archived"]; node != nil {
		if s.Archived, err = decodeOptionalTrue(node, "archived"); err != nil {
			return Status{}, err
		}
	}
	return s, nil
}

func (c *compilerG) decodeWorkflowG(key string, n *jsonNode) (Workflow, error) {
	m, err := readGShape(workflowShapeG, n, "workflow")
	if err != nil {
		return Workflow{}, err
	}
	w := Workflow{Key: key}
	if w.Statuses, err = identifierListG(m["statuses"], true); err != nil {
		return Workflow{}, err
	}
	if w.Initial, err = memberStatusG(w, m["initial"]); err != nil {
		return Workflow{}, err
	}
	if node := m["archived"]; node != nil {
		if w.Archived, err = decodeOptionalTrue(node, "archived"); err != nil {
			return Workflow{}, err
		}
	}
	if node := m["state_sets"]; node != nil {
		if err := explicitEmpty(node, jsonObject, "state_sets map"); err != nil {
			return Workflow{}, err
		}
		if w.StateSets, err = decodeMapG(node, "state set", func(_ string, n *jsonNode) ([]string, error) {
			return list(n, false, func(n *jsonNode) (string, error) { return memberStatusG(w, n) })
		}); err != nil {
			return Workflow{}, err
		}
	}
	if node := m["target_guards"]; node != nil {
		if err := explicitEmpty(node, jsonArray, "target_guards list"); err != nil {
			return Workflow{}, err
		}
		if err := expectKind(node, jsonArray, "an array of target guards"); err != nil {
			return Workflow{}, err
		}
		w.TargetGuards = make([]TargetGuard, 0, len(node.items))
		for _, item := range node.items {
			tg, err := decodeTargetGuardG(w, item)
			if err != nil {
				return Workflow{}, err
			}
			w.TargetGuards = append(w.TargetGuards, tg)
		}
	}
	if node := m["actions"]; node != nil {
		if err := explicitEmpty(node, jsonObject, "actions map"); err != nil {
			return Workflow{}, err
		}
		if w.Actions, err = decodeMapG(node, "action", func(ak string, n *jsonNode) (Action, error) {
			return decodeActionG(w, ak, n)
		}); err != nil {
			return Workflow{}, err
		}
	}
	if node := m["creation"]; node != nil {
		cb, err := decodeCreationG(w, node)
		if err != nil {
			return Workflow{}, err
		}
		w.Creation = &cb
	}
	if node := m["ready_order"]; node != nil {
		ro, err := decodeReadyOrderG(node)
		if err != nil {
			return Workflow{}, err
		}
		w.ReadyOrder = &ro
	}
	return w, nil
}

func memberStatusG(w Workflow, n *jsonNode) (string, error) {
	status, err := identifierG(n)
	if err == nil && !contains(w.Statuses, status) {
		err = planError(CodeUnknownReference, n.path(), "status %q is not a status of workflow %q", status, w.Key)
	}
	return status, err
}

func decodeTargetGuardG(w Workflow, n *jsonNode) (TargetGuard, error) {
	m, err := readGShape(targetGuardShapeG, n, "target_guard")
	if err != nil {
		return TargetGuard{}, err
	}
	var tg TargetGuard
	if tg.To, err = memberStatusG(w, m["to"]); err != nil {
		return TargetGuard{}, err
	}
	if node := m["from"]; node != nil {
		if err := explicitEmpty(node, jsonArray, "from list"); err != nil {
			return TargetGuard{}, err
		}
		if tg.From, err = list(node, true, func(n *jsonNode) (string, error) { return memberStatusG(w, n) }); err != nil {
			return TargetGuard{}, err
		}
	}
	if node := m["guards"]; node != nil {
		if err := explicitEmpty(node, jsonArray, "guards list"); err != nil {
			return TargetGuard{}, err
		}
		if err := expectKind(node, jsonArray, "an array of guard IDs"); err != nil {
			return TargetGuard{}, err
		}
		tg.Guards = make([]string, 0, len(node.items))
		for _, item := range node.items {
			id, err := identifierG(item)
			if err != nil {
				return TargetGuard{}, err
			}
			tg.Guards = append(tg.Guards, id)
		}
	}
	return tg, nil
}

func decodeActionG(w Workflow, key string, n *jsonNode) (Action, error) {
	m, err := readGShape(actionShapeG, n, "action")
	if err != nil {
		return Action{}, err
	}
	statuses := func(n *jsonNode) ([]string, error) {
		return list(n, true, func(n *jsonNode) (string, error) { return memberStatusG(w, n) })
	}
	a := Action{Key: key, Workflow: w.Key}
	if a.Targets, err = statuses(m["targets"]); err != nil {
		return Action{}, err
	}
	if a.Default, err = identifierG(m["default"]); err != nil {
		return Action{}, err
	}
	if !contains(a.Targets, a.Default) {
		return Action{}, planError(CodeInvalidValue, m["default"].path(), "default %q is not one of the targets of action %q", a.Default, key)
	}
	if node := m["from"]; node != nil {
		if a.From, err = statuses(node); err != nil {
			return Action{}, err
		}
	} else {
		a.FromOmitted = true
	}
	if node := m["guards"]; node != nil {
		if err := explicitEmpty(node, jsonArray, "guards list"); err != nil {
			return Action{}, err
		}
		if a.Guards, err = identifierListG(node, true); err != nil {
			return Action{}, err
		}
	}
	if node := m["effects"]; node != nil {
		if err := explicitEmpty(node, jsonArray, "effects list"); err != nil {
			return Action{}, err
		}
		if err := expectKind(node, jsonArray, "an array of effects"); err != nil {
			return Action{}, err
		}
		a.Effects = make([]Effect, 0, len(node.items))
		for _, item := range node.items {
			ef, err := decodeEffectG(item)
			if err != nil {
				return Action{}, err
			}
			a.Effects = append(a.Effects, ef)
		}
	}
	return a, nil
}

func decodeEffectG(n *jsonNode) (Effect, error) {
	m, err := readGShape(effectShapeG, n, "effect")
	if err != nil {
		return Effect{}, err
	}
	op, err := oneOf(m["op"], validEffectOps...)
	if err != nil {
		return Effect{}, err
	}
	when, err := oneOf(m["when"], validEffectWhens...)
	if err != nil {
		return Effect{}, err
	}
	ef := Effect{Op: op, When: when}
	if op == EffectEmitEvent {
		if m["event"] == nil {
			return Effect{}, planError(CodeMissingMember, pointer(n.path(), "event"), "emit_event requires member \"event\"")
		}
		if ef.Event, err = nonEmptyString(m["event"]); err != nil {
			return Effect{}, err
		}
	} else if m["event"] != nil {
		return Effect{}, planError(CodeInvalidValue, m["event"].path(), "event is only valid when op is emit_event")
	}
	return ef, nil
}

func decodeCreationG(w Workflow, n *jsonNode) (CreationBinding, error) {
	m, err := readGShape(creationShapeG, n, "creation")
	if err != nil {
		return CreationBinding{}, err
	}
	var cb CreationBinding
	if cb.Targets, err = list(m["targets"], true, func(n *jsonNode) (string, error) { return memberStatusG(w, n) }); err != nil {
		return CreationBinding{}, err
	}
	if node := m["guards"]; node != nil {
		if err := explicitEmpty(node, jsonArray, "guards list"); err != nil {
			return CreationBinding{}, err
		}
		if cb.Guards, err = identifierListG(node, true); err != nil {
			return CreationBinding{}, err
		}
	}
	return cb, nil
}

func decodeReadyOrderG(n *jsonNode) (ReadyOrder, error) {
	switch n.kind {
	case jsonArray:
		fields, err := decodeSortFieldsG(n)
		if err != nil {
			return ReadyOrder{}, err
		}
		return ReadyOrder{Fields: fields}, nil
	case jsonObject:
		// Accept either {"age_case": {...}} or direct {"instant":..., "window_ns":..., "recent":..., "older":...}.
		var body *jsonNode
		if n.member("age_case") != nil {
			m, err := readGShape(ageCaseWrapperShapeG, n, "ready_order")
			if err != nil {
				return ReadyOrder{}, err
			}
			body = m["age_case"]
		} else {
			body = n
		}
		ac, err := decodeAgeCaseG(body)
		if err != nil {
			return ReadyOrder{}, err
		}
		return ReadyOrder{AgeCase: &ac}, nil
	default:
		return ReadyOrder{}, planError(CodeInvalidValue, n.path(), "ready_order must be an array of sort fields or an age_case object")
	}
}

func decodeSortFieldsG(n *jsonNode) ([]SortField, error) {
	if err := expectKind(n, jsonArray, "an array of sort fields"); err != nil {
		return nil, err
	}
	if len(n.items) == 0 {
		return nil, planError(CodeInvalidValue, n.path(), "ready_order requires at least one sort field")
	}
	seen := map[string]bool{}
	out := make([]SortField, 0, len(n.items))
	for _, item := range n.items {
		m, err := readGShape(sortFieldShapeG, item, "sort field")
		if err != nil {
			return nil, err
		}
		field, err := nonEmptyString(m["field"])
		if err != nil {
			return nil, err
		}
		if field != "createdAt" && field != "id" {
			if rest, ok := strings.CutPrefix(field, fieldPathPrefix); !ok || !ValidIdentifierG(rest) {
				return nil, planError(CodeInvalidValue, m["field"].path(), "sort path %q must be createdAt, id, or fields.<key>", field)
			}
		}
		if seen[field] {
			return nil, planError(CodeInvalidValue, m["field"].path(), "duplicate sort path %q", field)
		}
		seen[field] = true
		dir, err := oneOf(m["direction"], "asc", "desc")
		if err != nil {
			return nil, err
		}
		out = append(out, SortField{Field: field, Direction: dir})
	}
	return out, nil
}

func decodeAgeCaseG(n *jsonNode) (AgeCaseOrder, error) {
	m, err := readGShape(ageCaseShapeG, n, "age_case")
	if err != nil {
		return AgeCaseOrder{}, err
	}
	instant, err := nonEmptyString(m["instant"])
	if err != nil {
		return AgeCaseOrder{}, err
	}
	if instant != "createdAt" {
		if rest, ok := strings.CutPrefix(instant, fieldPathPrefix); !ok || !ValidIdentifierG(rest) {
			return AgeCaseOrder{}, planError(CodeInvalidValue, m["instant"].path(), "age_case instant %q must be createdAt or fields.<key>", instant)
		}
	}
	if err := expectKind(m["window_ns"], jsonNumber, "a positive integer"); err != nil {
		return AgeCaseOrder{}, err
	}
	win, ok := isInt64Field(m["window_ns"].text)
	if !ok || win <= 0 {
		return AgeCaseOrder{}, planError(CodeInvalidValue, m["window_ns"].path(), "window_ns must be a positive signed int64")
	}
	recent, err := decodeSortFieldsG(m["recent"])
	if err != nil {
		return AgeCaseOrder{}, err
	}
	older, err := decodeSortFieldsG(m["older"])
	if err != nil {
		return AgeCaseOrder{}, err
	}
	return AgeCaseOrder{Instant: instant, WindowNS: win, Recent: recent, Older: older}, nil
}

func decodeTypeG(key string, n *jsonNode) (Type, error) {
	m, err := readGShape(typeShapeG, n, "type")
	if err != nil {
		return Type{}, err
	}
	t := Type{Key: key}
	if t.Name, err = nonEmptyString(m["name"]); err != nil {
		return Type{}, err
	}
	if t.Workflow, err = identifierG(m["workflow"]); err != nil {
		return Type{}, err
	}
	if node := m["archived"]; node != nil {
		if t.Archived, err = decodeOptionalTrue(node, "archived"); err != nil {
			return Type{}, err
		}
	}
	if node := m["fields"]; node != nil {
		if err := explicitEmpty(node, jsonObject, "fields map"); err != nil {
			return Type{}, err
		}
		if t.Fields, err = decodeMapG(node, "field", func(fk string, fn *jsonNode) (Field, error) {
			if fk == "status" || fk == "type" || fk == "id" || fk == "project" || fk == "metadata" {
				return Field{}, planError(CodeInvalidValue, fn.path(), "core field %q cannot be declared in fields", fk)
			}
			return decodeFieldG(fk, fn, 1)
		}); err != nil {
			return Type{}, err
		}
	}
	if node := m["ready_order"]; node != nil {
		ro, err := decodeReadyOrderG(node)
		if err != nil {
			return Type{}, err
		}
		t.ReadyOrder = &ro
	}
	return t, nil
}

func decodeFieldG(key string, n *jsonNode, depth int) (Field, error) {
	if depth > MaxFieldDepth {
		return Field{}, planError(CodeBudget, n.path(), "field nesting exceeds budget of %d", MaxFieldDepth)
	}
	m, err := readGShape(fieldShapeG, n, "field")
	if err != nil {
		return Field{}, err
	}
	kind, err := str(m["type"])
	if err != nil {
		return Field{}, err
	}
	f := Field{Key: key, Kind: FieldKind(kind), Write: WriteOrdinary}
	switch f.Kind {
	case KindString, KindEnum, KindBoolean, KindInteger, KindNumber,
		KindStrings, KindList, KindDate, KindTimestamp, KindNodeRef,
		KindDuration, KindObject, KindJSON:
	default:
		return Field{}, planError(CodeInvalidValue, m["type"].path(), "unknown field type %q", kind)
	}

	if node := m["required"]; node != nil {
		if f.Required, err = decodeOptionalTrue(node, "required"); err != nil {
			return Field{}, err
		}
	}
	if node := m["nullable"]; node != nil {
		if f.Nullable, err = decodeOptionalTrue(node, "nullable"); err != nil {
			return Field{}, err
		}
	}
	if node := m["write"]; node != nil {
		wStr, err := str(node)
		if err != nil {
			return Field{}, err
		}
		switch WriteClass(wStr) {
		case WriteOrdinary:
			return Field{}, erased(node, `an explicit write:"ordinary"`)
		case WriteCreateOnly, WriteImmutable, WriteServer, WriteProtected:
			f.Write = WriteClass(wStr)
		default:
			return Field{}, planError(CodeInvalidValue, node.path(), "unknown write class %q", wStr)
		}
	}
	if node := m["owner"]; node != nil {
		owner, err := nonEmptyString(node)
		if err != nil {
			return Field{}, err
		}
		if strings.ContainsFunc(owner, func(r rune) bool { return unicode.IsControl(r) || unicode.IsSpace(r) }) {
			return Field{}, planError(CodeInvalidValue, node.path(), "owner %q contains invalid characters", owner)
		}
		f.Owner = owner
	}

	// Kind-specific operands.
	if node := m["values"]; node != nil {
		if f.Kind != KindEnum {
			return Field{}, planError(CodeInvalidValue, node.path(), "values are only valid for enum fields")
		}
		if f.Values, err = list(node, true, str); err != nil {
			return Field{}, err
		}
	} else if f.Kind == KindEnum {
		return Field{}, planError(CodeMissingMember, pointer(n.path(), "values"), "enum field requires member \"values\"")
	}

	if node := m["max_scalars"]; node != nil {
		if f.Kind != KindString {
			return Field{}, planError(CodeInvalidValue, node.path(), "max_scalars is only valid for string fields")
		}
		v, err := boundedInt(node, 1, 1<<20)
		if err != nil {
			return Field{}, err
		}
		f.MaxScalars = &v
	}
	if node := m["pattern"]; node != nil {
		if f.Kind != KindString {
			return Field{}, planError(CodeInvalidValue, node.path(), "pattern is only valid for string fields")
		}
		pat, err := nonEmptyString(node)
		if err != nil {
			return Field{}, err
		}
		if _, err := compileAnchoredPattern(pat); err != nil {
			return Field{}, planError(CodeInvalidValue, node.path(), "invalid string pattern: %v", err)
		}
		f.Pattern = pat
	}

	if node := m["minimum"]; node != nil {
		if f.Kind != KindInteger && f.Kind != KindNumber && f.Kind != KindDuration {
			return Field{}, planError(CodeInvalidValue, node.path(), "minimum is only valid for integer, number, or duration fields")
		}
		if err := expectKind(node, jsonNumber, "an integer"); err != nil {
			return Field{}, err
		}
		v, ok := isInt64Field(node.text)
		if !ok {
			return Field{}, planError(CodeInvalidValue, node.path(), "minimum %s must be a signed int64", node.text)
		}
		f.Minimum = &v
	}
	if node := m["maximum"]; node != nil {
		if f.Kind != KindInteger && f.Kind != KindNumber && f.Kind != KindDuration {
			return Field{}, planError(CodeInvalidValue, node.path(), "maximum is only valid for integer, number, or duration fields")
		}
		if err := expectKind(node, jsonNumber, "an integer"); err != nil {
			return Field{}, err
		}
		v, ok := isInt64Field(node.text)
		if !ok {
			return Field{}, planError(CodeInvalidValue, node.path(), "maximum %s must be a signed int64", node.text)
		}
		f.Maximum = &v
	}
	if f.Minimum != nil && f.Maximum != nil && *f.Minimum > *f.Maximum {
		return Field{}, planError(CodeInvalidValue, n.path(), "minimum %d exceeds maximum %d", *f.Minimum, *f.Maximum)
	}

	if node := m["many"]; node != nil {
		if f.Kind != KindNodeRef {
			return Field{}, planError(CodeInvalidValue, node.path(), "many is only valid for node_ref fields")
		}
		if f.Many, err = decodeOptionalTrue(node, "many"); err != nil {
			return Field{}, err
		}
	}
	if node := m["target_types"]; node != nil {
		if f.Kind != KindNodeRef {
			return Field{}, planError(CodeInvalidValue, node.path(), "target_types is only valid for node_ref fields")
		}
		if f.TargetTypes, err = identifierListG(node, true); err != nil {
			return Field{}, err
		}
	} else if f.Kind == KindNodeRef {
		return Field{}, planError(CodeMissingMember, pointer(n.path(), "target_types"), "node_ref field requires member \"target_types\"")
	}

	isListLike := f.Kind == KindStrings || f.Kind == KindList || (f.Kind == KindNodeRef && f.Many)
	if node := m["max_items"]; node != nil {
		if !isListLike {
			return Field{}, planError(CodeInvalidValue, node.path(), "max_items is only valid for list-like fields")
		}
		v, err := boundedInt(node, 0, 1<<16)
		if err != nil {
			return Field{}, err
		}
		f.MaxItems = &v
	}
	if node := m["unique"]; node != nil {
		if !isListLike {
			return Field{}, planError(CodeInvalidValue, node.path(), "unique is only valid for list-like fields")
		}
		if f.Unique, err = decodeOptionalTrue(node, "unique"); err != nil {
			return Field{}, err
		}
	}
	if node := m["null_normalization"]; node != nil {
		if !fieldAllowsNullNormalization(f) {
			return Field{}, planError(CodeInvalidValue, node.path(), "null_normalization requires a nullable list-like field")
		}
		mode, err := oneOf(node, NullNormalizationPreserve, NullNormalizationEmptyList)
		if err != nil {
			return Field{}, err
		}
		f.NullNormalization = mode
	}

	if node := m["items"]; node != nil {
		if f.Kind != KindList {
			return Field{}, planError(CodeInvalidValue, node.path(), "items is only valid for list fields")
		}
		itemField, err := decodeFieldG("item", node, depth+1)
		if err != nil {
			return Field{}, err
		}
		f.Items = &itemField
	} else if f.Kind == KindList {
		return Field{}, planError(CodeMissingMember, pointer(n.path(), "items"), "list field requires member \"items\"")
	}

	if node := m["properties"]; node != nil {
		if f.Kind != KindObject {
			return Field{}, planError(CodeInvalidValue, node.path(), "properties is only valid for object fields")
		}
		if err := explicitEmpty(node, jsonObject, "properties map"); err != nil {
			return Field{}, err
		}
		props, err := decodeMapG(node, "property", func(pk string, pn *jsonNode) (Field, error) {
			return decodeFieldG(pk, pn, depth+1)
		})
		if err != nil {
			return Field{}, err
		}
		f.Properties = props
	} else if f.Kind == KindObject {
		return Field{}, planError(CodeMissingMember, pointer(n.path(), "properties"), "object field requires member \"properties\"")
	}

	if node := m["max_bytes"]; node != nil {
		if f.Kind != KindJSON {
			return Field{}, planError(CodeInvalidValue, node.path(), "max_bytes is only valid for json fields")
		}
		v, err := boundedInt(node, 1, MaxDocumentBytes)
		if err != nil {
			return Field{}, err
		}
		f.MaxBytes = &v
	}

	if node := m["default"]; node != nil {
		raw := rawNodeCanonical(node)
		dv := decodeRaw(raw)
		canon, _, ok := canonicalFieldValue(f, dv, false, 1)
		if !ok {
			return Field{}, planError(CodeInvalidValue, node.path(), "default is not a valid %s value of field %q", f.Kind, key)
		}
		f.Default = canon
	}
	return f, nil
}

func decodeAllocatorG(n *jsonNode) (Allocator, error) {
	m, err := readGShape(allocatorShapeG, n, "allocator")
	if err != nil {
		return Allocator{}, err
	}
	var a Allocator
	if dp := m["default_prefix"]; dp.kind != jsonNull {
		prefix, err := str(dp)
		if err != nil {
			return Allocator{}, err
		}
		if !model.ValidNodePrefix(prefix) {
			return Allocator{}, planError(CodeInvalidValue, dp.path(), "default_prefix %q must be a valid prefix ending with '-' or null", prefix)
		}
		a.DefaultPrefix = &prefix
	}
	shape, err := str(m["id_shape"])
	if err != nil {
		return Allocator{}, err
	}
	if shape != "hex-counter" {
		return Allocator{}, planError(CodeInvalidValue, m["id_shape"].path(), "id_shape %q must be \"hex-counter\"", shape)
	}
	a.IDShape = shape
	minLen, err := boundedInt(m["id_min_length"], 10, 10)
	if err != nil {
		return Allocator{}, planError(CodeInvalidValue, m["id_min_length"].path(), "id_min_length must be 10 for hex-counter")
	}
	a.IDMinLength = minLen
	if a.PrefixResolver, err = identifierG(m["prefix_resolver"]); err != nil {
		return Allocator{}, err
	}
	return a, nil
}

func decodeEdgeKindG(key string, n *jsonNode) (EdgeKind, error) {
	if len(key) > 32 {
		return EdgeKind{}, planError(CodeInvalidValue, n.path(), "edge kind key %q exceeds 32 bytes", key)
	}
	m, err := readGShape(edgeKindShapeG, n, "edge kind")
	if err != nil {
		return EdgeKind{}, err
	}
	e := EdgeKind{Key: key}
	if e.Name, err = nonEmptyString(m["name"]); err != nil {
		return EdgeKind{}, err
	}
	if node := m["archived"]; node != nil {
		if e.Archived, err = decodeOptionalTrue(node, "archived"); err != nil {
			return EdgeKind{}, err
		}
	}
	if node := m["properties"]; node != nil {
		if err := explicitEmpty(node, jsonObject, "properties map"); err != nil {
			return EdgeKind{}, err
		}
		if e.Properties, err = decodeMapG(node, "edge property", func(pk string, pn *jsonNode) (Field, error) {
			if !model.ValidLinkPropertyKey(pk) {
				return Field{}, planError(CodeInvalidValue, pn.path(), "edge property key %q is invalid", pk)
			}
			f, err := decodeFieldG(pk, pn, 1)
			if err != nil {
				return Field{}, err
			}
			if f.Default != nil || f.Owner != "" {
				return Field{}, planError(CodeInvalidValue, pn.path(), "edge property defaults and owners are not supported")
			}
			return f, nil
		}); err != nil {
			return EdgeKind{}, err
		}
	}
	if node := m["indexes"]; node != nil {
		if err := explicitEmpty(node, jsonArray, "indexes list"); err != nil {
			return EdgeKind{}, err
		}
		if e.Indexes, err = decodeEdgeIndexesG(node, e.Properties, false); err != nil {
			return EdgeKind{}, err
		}
	}
	if node := m["source_types"]; node != nil {
		if e.SourceTypes, err = identifierListG(node, true); err != nil {
			return EdgeKind{}, err
		}
	}
	if node := m["target_types"]; node != nil {
		if e.TargetTypes, err = identifierListG(node, true); err != nil {
			return EdgeKind{}, err
		}
	}
	if node := m["target_arms"]; node != nil {
		arm := func(n *jsonNode) (string, error) { return oneOf(n, ArmLocal, ArmExternal, ArmProvider) }
		if e.TargetArms, err = list(node, true, arm); err != nil {
			return EdgeKind{}, err
		}
	}
	if node := m["hierarchy"]; node != nil {
		if e.Hierarchy, err = oneOf(node, HierarchySingleParent, HierarchyDAG); err != nil {
			return EdgeKind{}, err
		}
	}
	if node := m["acyclic"]; node != nil {
		switch node.kind {
		case jsonBool:
			if !node.boolean {
				return EdgeKind{}, erased(node, "an explicit acyclic:false")
			}
			e.Acyclic = &AcyclicConstraint{Enabled: true}
		case jsonString:
			grp, err := identifierG(node)
			if err != nil {
				return EdgeKind{}, err
			}
			e.Acyclic = &AcyclicConstraint{Enabled: true, Group: grp}
		default:
			return EdgeKind{}, planError(CodeInvalidValue, node.path(), "acyclic must be true or a group identifier")
		}
	}
	if node := m["pair_unique"]; node != nil {
		pu, err := identifierG(node)
		if err != nil {
			return EdgeKind{}, err
		}
		e.PairUnique = pu
	}
	if node := m["on_delete"]; node != nil {
		if e.OnDelete, err = oneOf(node, OnDeleteRestrict, OnDeleteDetach); err != nil {
			return EdgeKind{}, err
		}
	}
	if node := m["satisfaction"]; node != nil {
		if e.Satisfaction, err = identifierG(node); err != nil {
			return EdgeKind{}, err
		}
	}
	if node := m["propagation"]; node != nil {
		if err := explicitEmpty(node, jsonArray, "propagation list"); err != nil {
			return EdgeKind{}, err
		}
		if err := expectKind(node, jsonArray, "an array of propagation rules"); err != nil {
			return EdgeKind{}, err
		}
		e.Propagation = make([]EdgePropagation, 0, len(node.items))
		for _, item := range node.items {
			pm, err := readGShape(edgePropShapeG, item, "propagation")
			if err != nil {
				return EdgeKind{}, err
			}
			hier, err := identifierG(pm["hierarchy"])
			if err != nil {
				return EdgeKind{}, err
			}
			guard, err := identifierG(pm["guard"])
			if err != nil {
				return EdgeKind{}, err
			}
			md, err := boundedInt(pm["max_depth"], 1, MaxPropagationDepth)
			if err != nil {
				return EdgeKind{}, err
			}
			e.Propagation = append(e.Propagation, EdgePropagation{Hierarchy: hier, Guard: guard, MaxDepth: md})
		}
	}
	return e, nil
}

func decodeEdgeIndexesG(n *jsonNode, properties map[string]Field, relationIndex bool) ([]EdgePropertyIndex, error) {
	if err := expectKind(n, jsonArray, "an array of indexes"); err != nil {
		return nil, err
	}
	seenNames := map[string]bool{}
	out := make([]EdgePropertyIndex, 0, len(n.items))
	for _, item := range n.items {
		m, err := readGShape(edgeIndexShapeG, item, "edge index")
		if err != nil {
			return nil, err
		}
		name, err := identifierG(m["name"])
		if err != nil {
			return nil, err
		}
		if seenNames[name] {
			return nil, planError(CodeInvalidValue, m["name"].path(), "duplicate index name %q", name)
		}
		seenNames[name] = true
		idx := EdgePropertyIndex{Name: name}
		endpoint := "source_ref"
		if node := m["key"]; node != nil {
			if idx.Key, err = list(node, true, func(n *jsonNode) (string, error) { return oneOf(n, "source_ref", "target_ref") }); err != nil {
				return nil, err
			}
			if len(idx.Key) != 1 {
				return nil, planError(CodeInvalidValue, node.path(), "index key must name exactly one endpoint")
			}
			endpoint = idx.Key[0]
		} else if relationIndex {
			return nil, planError(CodeMissingMember, pointer(item.path(), "key"), "relation index requires key")
		}
		if node := m["include"]; node != nil {
			if idx.Include, err = list(node, true, func(n *jsonNode) (string, error) { return oneOf(n, "source_ref", "target_ref") }); err != nil {
				return nil, err
			}
			if len(idx.Include) != 1 || idx.Include[0] == endpoint {
				return nil, planError(CodeInvalidValue, node.path(), "include must name only the opposite endpoint")
			}
		}
		if node := m["property"]; node != nil {
			if relationIndex {
				return nil, planError(CodeInvalidValue, node.path(), "relation index requires explicit predicate, not property shorthand")
			}
			prop, err := identifierG(node)
			if err != nil {
				return nil, err
			}
			if properties != nil {
				if _, ok := properties[prop]; !ok {
					return nil, planError(CodeUnknownReference, node.path(), "edge property %q is not declared", prop)
				}
			}
			idx.Property = prop
		}
		if node := m["predicate"]; node != nil {
			if idx.Property != "" {
				return nil, planError(CodeInvalidValue, node.path(), "property shorthand cannot be combined with predicate")
			}
			if err := expectKind(node, jsonObject, "an object"); err != nil {
				return nil, err
			}
			if len(node.members) == 0 {
				return nil, planError(CodeInvalidValue, node.path(), "index predicate must not be empty")
			}
			idx.Predicate = make(map[string]json.RawMessage, len(node.members))
			for _, pm := range node.members {
				if relationIndex && pm.name == "active" {
					b, err := boolean(pm.value)
					if err != nil || !b {
						return nil, planError(CodeInvalidValue, pm.value.path(), "only active:true membership can be indexed")
					}
					idx.Predicate["active"] = json.RawMessage("true")
					continue
				}
				propName, ok := strings.CutPrefix(pm.name, "properties.")
				if !ok || !ValidIdentifierG(propName) {
					return nil, planError(CodeInvalidValue, pm.value.path(), "index predicate key %q must be properties.<name>", pm.name)
				}
				raw := rawNodeCanonical(pm.value)
				if properties != nil {
					f, declared := properties[propName]
					if !declared {
						return nil, planError(CodeUnknownReference, pm.value.path(), "edge property %q is not declared", propName)
					}
					canon, _, valid := canonicalFieldValue(f, decodeRaw(raw), false, 1)
					if !valid {
						return nil, planError(CodeInvalidValue, pm.value.path(), "index predicate value does not match property %q", propName)
					}
					raw = canon
				}
				idx.Predicate[pm.name] = raw
			}
		}
		if idx.Property == "" && len(idx.Predicate) == 0 {
			return nil, planError(CodeInvalidValue, item.path(), "index requires a predicate or property")
		}
		out = append(out, idx)
	}
	return out, nil
}

func decodeScopeTypeG(key string, n *jsonNode) (ScopeType, error) {
	m, err := readGShape(scopeTypeShapeG, n, "scope_type")
	if err != nil {
		return ScopeType{}, err
	}
	st := ScopeType{Key: key}
	if st.NodeType, err = identifierG(m["node_type"]); err != nil {
		return ScopeType{}, err
	}
	if node := m["archived"]; node != nil {
		if st.Archived, err = decodeOptionalTrue(node, "archived"); err != nil {
			return ScopeType{}, err
		}
	}
	am, err := readGShape(scopeActiveShapeG, m["active"], "scope_type active")
	if err != nil {
		return ScopeType{}, err
	}
	// Empty status_in [] is explicitly valid (admits no active status); missing
	// or null fails!
	if st.Active.StatusIn, err = identifierListG(am["status_in"], false); err != nil {
		return ScopeType{}, err
	}
	return st, nil
}

func decodeScopeRelationG(key string, n *jsonNode) (ScopeRelation, error) {
	m, err := readGShape(scopeRelationShapeG, n, "scope_relation")
	if err != nil {
		return ScopeRelation{}, err
	}
	sr := ScopeRelation{Key: key}
	if sr.EdgeKind, err = identifierG(m["edge_kind"]); err != nil {
		return ScopeRelation{}, err
	}
	if sr.Directed, err = boolean(m["directed"]); err != nil {
		return ScopeRelation{}, err
	}
	if node := m["archived"]; node != nil {
		if sr.Archived, err = decodeOptionalTrue(node, "archived"); err != nil {
			return ScopeRelation{}, err
		}
	}
	if !sr.Archived && !sr.Directed {
		return ScopeRelation{}, planError(CodeInvalidValue, m["directed"].path(), "scope relations require directed:true")
	}
	if sr.SourceTypes, err = identifierListG(m["source_types"], true); err != nil {
		return ScopeRelation{}, err
	}
	if sr.TargetScopeTypes, err = identifierListG(m["target_scope_types"], true); err != nil {
		return ScopeRelation{}, err
	}
	if node := m["indexes"]; node != nil {
		if err := explicitEmpty(node, jsonArray, "indexes list"); err != nil {
			return ScopeRelation{}, err
		}
		if sr.Indexes, err = decodeEdgeIndexesG(node, nil, true); err != nil {
			return ScopeRelation{}, err
		}
	}
	if sr.Membership, err = decodeScopeMembershipG(m["membership"]); err != nil {
		return ScopeRelation{}, err
	}
	return sr, nil
}

func decodeScopeMembershipG(n *jsonNode) (ScopeMembership, error) {
	m, err := readGShape(scopeMembershipShapeG, n, "membership")
	if err != nil {
		return ScopeMembership{}, err
	}
	var mem ScopeMembership
	actMap, err := readGShape(scopeCardinalityShapeG, m["active"], "membership.active")
	if err != nil {
		return ScopeMembership{}, err
	}
	if mem.Active.Min, err = boundedInt(actMap["min"], 0, MaxLeafMin); err != nil {
		return ScopeMembership{}, err
	}
	if maxNode := actMap["max"]; maxNode != nil {
		mv, err := boundedInt(maxNode, mem.Active.Min, MaxLeafMin)
		if err != nil {
			return ScopeMembership{}, err
		}
		mem.Active.Max = &mv
	}
	if node := m["allow_nested_scopes"]; node != nil {
		if mem.AllowNestedScopes, err = decodeOptionalTrue(node, "allow_nested_scopes"); err != nil {
			return ScopeMembership{}, err
		}
	}
	if node := m["predicates"]; node != nil {
		if err := explicitEmpty(node, jsonArray, "predicates list"); err != nil {
			return ScopeMembership{}, err
		}
		if err := expectKind(node, jsonArray, "an array of membership predicates"); err != nil {
			return ScopeMembership{}, err
		}
		mem.Predicates = make([]ScopePredicate, 0, len(node.items))
		seen := map[[2]string]bool{}
		for _, item := range node.items {
			pm, err := readGShape(scopePredicateShapeG, item, "membership predicate")
			if err != nil {
				return ScopeMembership{}, err
			}
			prop, err := identifierG(pm["property"])
			if err != nil {
				return ScopeMembership{}, err
			}
			eqRaw := rawNodeCanonical(pm["equals"])
			minVal, err := boundedInt(pm["min"], 0, MaxLeafMin)
			if err != nil {
				return ScopeMembership{}, err
			}
			var maxPtr *int
			if mx := pm["max"]; mx != nil {
				mv, err := boundedInt(mx, minVal, MaxLeafMin)
				if err != nil {
					return ScopeMembership{}, err
				}
				maxPtr = &mv
			}
			if mem.Active.Max != nil && minVal > *mem.Active.Max {
				return ScopeMembership{}, planError(CodeInvalidValue, pm["min"].path(), "predicate min %d exceeds active max %d", minVal, *mem.Active.Max)
			}
			dupKey := [2]string{prop, string(eqRaw)}
			if seen[dupKey] {
				return ScopeMembership{}, planError(CodeInvalidValue, item.path(), "duplicate membership predicate on %q", prop)
			}
			seen[dupKey] = true
			mem.Predicates = append(mem.Predicates, ScopePredicate{Property: prop, Equals: eqRaw, Min: minVal, Max: maxPtr})
		}
	}
	ovMap, err := readGShape(scopeOverlayShapeG, m["overlay"], "membership.overlay")
	if err != nil {
		return ScopeMembership{}, err
	}
	mode, err := oneOf(ovMap["mode"], ScopeOverlayFromPredicate, ScopeOverlaySelected, ScopeOverlayAllAgree)
	if err != nil {
		return ScopeMembership{}, err
	}
	mem.Overlay = ScopeOverlay{Mode: mode}
	switch mode {
	case ScopeOverlayFromPredicate:
		if ovMap["property"] == nil || ovMap["equals"] == nil {
			return ScopeMembership{}, planError(CodeMissingMember, m["overlay"].path(), "from_predicate overlay requires property and equals")
		}
		if mem.Overlay.Property, err = identifierG(ovMap["property"]); err != nil {
			return ScopeMembership{}, err
		}
		mem.Overlay.Equals = rawNodeCanonical(ovMap["equals"])
		exactOne := false
		for _, pred := range mem.Predicates {
			if pred.Property == mem.Overlay.Property && bytes.Equal(pred.Equals, mem.Overlay.Equals) && pred.Min == 1 && pred.Max != nil && *pred.Max == 1 {
				exactOne = true
				break
			}
		}
		if !exactOne {
			return ScopeMembership{}, planError(CodeInvalidValue, m["overlay"].path(), "from_predicate requires an exactly-one matching cardinality predicate")
		}
	case ScopeOverlaySelected, ScopeOverlayAllAgree:
		if ovMap["property"] != nil || ovMap["equals"] != nil {
			return ScopeMembership{}, planError(CodeInvalidValue, m["overlay"].path(), "overlay mode %q does not accept property or equals", mode)
		}
	}
	return mem, nil
}

func (c *compilerG) decodeQueueG(key string, n *jsonNode) (Queue, error) {
	m, err := readGShape(queueShapeG, n, "queue")
	if err != nil {
		return Queue{}, err
	}
	q := Queue{Key: key}
	if q.CandidateTypes, err = identifierListG(m["candidate_types"], true); err != nil {
		return Queue{}, err
	}
	if node := m["scope"]; node != nil {
		qs, err := decodeQueueScopeG(node)
		if err != nil {
			return Queue{}, err
		}
		q.Scope = &qs
	}
	if q.Predicate, err = (&predicateDecoderG{allowLegacy: c.compat != nil}).decode(m["predicate"], 1); err != nil {
		return Queue{}, err
	}
	cm, err := readGShape(queueConsumersShapeG, m["consumers"], "queue consumers")
	if err != nil {
		return Queue{}, err
	}
	if len(cm) == 0 {
		return Queue{}, planError(CodeInvalidValue, m["consumers"].path(), "queue consumers must declare at least one of list, count, or claim")
	}
	if node := cm["list"]; node != nil {
		cons, err := c.decodeQueueConsumerG(node, false)
		if err != nil {
			return Queue{}, err
		}
		q.Consumers.List = &cons
	}
	if node := cm["count"]; node != nil {
		cons, err := c.decodeQueueConsumerG(node, false)
		if err != nil {
			return Queue{}, err
		}
		q.Consumers.Count = &cons
	}
	if node := cm["claim"]; node != nil {
		cons, err := c.decodeQueueConsumerG(node, true)
		if err != nil {
			return Queue{}, err
		}
		q.Consumers.Claim = &cons
	}
	if node := m["order"]; node != nil {
		ord, err := decodeReadyOrderG(node)
		if err != nil {
			return Queue{}, err
		}
		q.Order = &ord
	}
	return q, nil
}

func decodeQueueScopeG(n *jsonNode) (QueueScope, error) {
	m, err := readGShape(queueScopeShapeG, n, "scope")
	if err != nil {
		return QueueScope{}, err
	}
	rel, err := identifierG(m["relation"])
	if err != nil {
		return QueueScope{}, err
	}
	targets, err := identifierListG(m["target_scope_types"], true)
	if err != nil {
		return QueueScope{}, err
	}
	return QueueScope{Relation: rel, TargetScopeTypes: targets}, nil
}

func (c *compilerG) decodeQueueConsumerG(n *jsonNode, allowAction bool) (QueueConsumer, error) {
	m, err := readGShape(queueConsumerShapeG, n, "queue consumer")
	if err != nil {
		return QueueConsumer{}, err
	}
	var qc QueueConsumer
	if node := m["predicate"]; node != nil {
		p, err := (&predicateDecoderG{allowLegacy: c.compat != nil}).decode(node, 1)
		if err != nil {
			return QueueConsumer{}, err
		}
		qc.Predicate = &p
	}
	if node := m["order"]; node != nil {
		ord, err := decodeReadyOrderG(node)
		if err != nil {
			return QueueConsumer{}, err
		}
		qc.Order = &ord
	}
	if node := m["selection_defaults"]; node != nil {
		dm, err := readGShape(queueDefaultsShapeG, node, "selection_defaults")
		if err != nil {
			return QueueConsumer{}, err
		}
		excluded, err := list(dm["excluded_types"], true, nonEmptyString)
		if err != nil {
			return QueueConsumer{}, err
		}
		qc.SelectionDefaults = &QueueSelectionDefaults{ExcludedTypes: excluded}
	}
	if node := m["action"]; node != nil {
		if !allowAction {
			return QueueConsumer{}, planError(CodeInvalidValue, node.path(), "only the claim consumer may bind an action")
		}
		if qc.Action, err = identifierG(node); err != nil {
			return QueueConsumer{}, err
		}
	}
	return qc, nil
}

func decodeValidatingPreG(key string, n *jsonNode) (ValidatingPre, error) {
	m, err := readGShape(validatingPreShapeG, n, "validating_pre")
	if err != nil {
		return ValidatingPre{}, err
	}
	vp := ValidatingPre{Key: key}
	for _, pair := range []struct {
		name string
		dst  *string
	}{
		{"plugin", &vp.Plugin},
		{"instance", &vp.Instance},
		{"version", &vp.Version},
		{"validator", &vp.Validator},
	} {
		val, err := nonEmptyString(m[pair.name])
		if err != nil {
			return ValidatingPre{}, err
		}
		if strings.ContainsFunc(val, unicode.IsControl) || !utf8.ValidString(val) {
			return ValidatingPre{}, planError(CodeInvalidValue, m[pair.name].path(), "%s contains invalid characters", pair.name)
		}
		*pair.dst = val
	}
	if vp.Types, err = identifierListG(m["types"], true); err != nil {
		return ValidatingPre{}, err
	}
	if vp.Operations, err = list(m["operations"], true, func(n *jsonNode) (string, error) {
		return oneOf(n, validValidatingOps...)
	}); err != nil {
		return ValidatingPre{}, err
	}
	if node := m["scope"]; node != nil {
		qs, err := decodeQueueScopeG(node)
		if err != nil {
			return ValidatingPre{}, err
		}
		vp.Scope = &qs
	}
	if vp.Required, err = boolean(m["required"]); err != nil {
		return ValidatingPre{}, err
	}
	return vp, nil
}

func (c *compilerG) link() error {
	// 1. Workflow statuses, initial, action targets/defaults/omitted-from, creation.
	for _, wk := range slices.Sorted(maps.Keys(c.cat.Workflows)) {
		w := c.cat.Workflows[wk]
		for i, status := range w.Statuses {
			if _, ok := c.cat.Statuses[status]; !ok {
				return planError(CodeUnknownReference, pointer("", "workflows", wk, "statuses", strconv.Itoa(i)), "status %q is not declared", status)
			}
		}
		if !w.Archived && c.cat.Statuses[w.Initial].Archived {
			return planError(CodeInvalidValue, pointer("", "workflows", wk, "initial"), "active workflow %q initial status %q is archived", wk, w.Initial)
		}
		activeStatuses := make([]string, 0, len(w.Statuses))
		for _, s := range w.Statuses {
			if !c.cat.Statuses[s].Archived {
				activeStatuses = append(activeStatuses, s)
			}
		}
		for ak, a := range w.Actions {
			if !w.Archived {
				for i, tgt := range a.Targets {
					if c.cat.Statuses[tgt].Archived {
						return planError(CodeInvalidValue, pointer("", "workflows", wk, "actions", ak, "targets", strconv.Itoa(i)), "action target %q is archived", tgt)
					}
				}
				if c.cat.Statuses[a.Default].Archived {
					return planError(CodeInvalidValue, pointer("", "workflows", wk, "actions", ak, "default"), "action default %q is archived", a.Default)
				}
			}
			if a.FromOmitted {
				// Expand omitted from to all active statuses other than default
				// (single-target or general fallback; DispatchG also checks
				// FromOmitted for multi-target chosen target exclusion).
				a.From = make([]string, 0, len(activeStatuses))
				for _, s := range activeStatuses {
					if len(a.Targets) == 1 && s == a.Default {
						continue
					}
					a.From = append(a.From, s)
				}
				w.Actions[ak] = a
			}
		}
		if w.Creation != nil && !w.Archived {
			for i, tgt := range w.Creation.Targets {
				if c.cat.Statuses[tgt].Archived {
					return planError(CodeInvalidValue, pointer("", "workflows", wk, "creation", "targets", strconv.Itoa(i)), "creation target %q is archived", tgt)
				}
			}
		}
		c.cat.Workflows[wk] = w
	}

	// 2. Types -> workflows, field node_ref target_types, ready_order.
	c.subjects = map[string][]string{}
	for _, tk := range slices.Sorted(maps.Keys(c.cat.Types)) {
		t := c.cat.Types[tk]
		w, ok := c.cat.Workflows[t.Workflow]
		if !ok {
			return planError(CodeUnknownReference, pointer("", "types", tk, "workflow"), "workflow %q is not declared", t.Workflow)
		}
		if w.Archived && !t.Archived {
			return planError(CodeInvalidValue, pointer("", "types", tk, "workflow"), "active type %q cannot bind archived workflow %q", tk, t.Workflow)
		}
		for _, fk := range slices.Sorted(maps.Keys(t.Fields)) {
			if err := c.linkFieldRefs(t.Fields[fk], pointer("", "types", tk, "fields", fk)); err != nil {
				return err
			}
		}
		if t.ReadyOrder != nil {
			if err := linkReadyOrderG(*t.ReadyOrder, t, pointer("", "types", tk, "ready_order")); err != nil {
				return err
			}
		}
		c.subjects[t.Workflow] = append(c.subjects[t.Workflow], tk)
	}
	for _, wk := range slices.Sorted(maps.Keys(c.cat.Workflows)) {
		w := c.cat.Workflows[wk]
		if w.ReadyOrder != nil {
			for _, tk := range c.subjects[wk] {
				if err := linkReadyOrderG(*w.ReadyOrder, c.cat.Types[tk], pointer("", "workflows", wk, "ready_order")); err != nil {
					return err
				}
			}
		}
	}

	// 3. Edge kinds endpoints, satisfaction, propagation, satisfaction cycle check.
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
		for _, pk := range slices.Sorted(maps.Keys(e.Properties)) {
			if err := c.linkFieldRefs(e.Properties[pk], pointer("", "edge_kinds", ek, "properties", pk)); err != nil {
				return err
			}
		}
		if e.Satisfaction != "" {
			if _, ok := c.guards[e.Satisfaction]; !ok {
				return planError(CodeUnknownReference, pointer("", "edge_kinds", ek, "satisfaction"), "satisfaction guard %q is not declared", e.Satisfaction)
			}
		}
		for i, prop := range e.Propagation {
			he, ok := c.cat.EdgeKinds[prop.Hierarchy]
			if !ok || he.Hierarchy == "" {
				return planError(CodeUnknownReference, pointer("", "edge_kinds", ek, "propagation", strconv.Itoa(i), "hierarchy"), "propagation hierarchy %q must name a declared hierarchy edge kind", prop.Hierarchy)
			}
			if _, ok := c.guards[prop.Guard]; !ok {
				return planError(CodeUnknownReference, pointer("", "edge_kinds", ek, "propagation", strconv.Itoa(i), "guard"), "propagation guard %q is not declared", prop.Guard)
			}
		}
	}
	if err := c.checkSatisfactionCycles(); err != nil {
		return err
	}

	// 4. Guards linked across workflow actions, target_guards, creation, edge satisfaction & propagation.
	if err := c.linkGuardsG(); err != nil {
		return err
	}

	// 5. Scope types and scope relations.
	if err := c.linkScopesG(); err != nil {
		return err
	}

	// 6. Queues.
	if err := c.linkQueuesG(); err != nil {
		return err
	}

	// 7. ValidatingPre.
	if err := c.linkValidatingPreG(); err != nil {
		return err
	}

	// 8. Compatibility cross-checks if present.
	if c.compat != nil {
		if err := c.linkCompatibilityG(); err != nil {
			return err
		}
	}
	return nil
}

func (c *compilerG) linkFieldRefs(f Field, path string) error {
	if f.Kind == KindNodeRef {
		for i, tk := range f.TargetTypes {
			if _, ok := c.cat.Types[tk]; !ok {
				return planError(CodeUnknownReference, pointer(path, "target_types", strconv.Itoa(i)), "node_ref target type %q is not declared", tk)
			}
		}
	}
	if f.Items != nil {
		if err := c.linkFieldRefs(*f.Items, pointer(path, "items")); err != nil {
			return err
		}
	}
	for _, pk := range slices.Sorted(maps.Keys(f.Properties)) {
		if err := c.linkFieldRefs(f.Properties[pk], pointer(path, "properties", pk)); err != nil {
			return err
		}
	}
	return nil
}

func linkReadyOrderG(ro ReadyOrder, t Type, path string) error {
	checkTuple := func(fields []SortField, p string) error {
		for i, sf := range fields {
			if sf.Field == "createdAt" || sf.Field == "id" {
				continue
			}
			name := strings.TrimPrefix(sf.Field, fieldPathPrefix)
			f, ok := t.Fields[name]
			if !ok {
				return planError(CodeUnknownReference, pointer(p, strconv.Itoa(i), "field"), "sort field %q is not declared by type %q", name, t.Key)
			}
			if !isOrderedKindG(f.Kind) {
				return planError(CodeInvalidValue, pointer(p, strconv.Itoa(i), "field"), "sort field %q (%s) of type %q is not an ordered scalar", name, f.Kind, t.Key)
			}
		}
		return nil
	}
	if ro.AgeCase != nil {
		if ro.AgeCase.Instant != "createdAt" {
			name := strings.TrimPrefix(ro.AgeCase.Instant, fieldPathPrefix)
			f, ok := t.Fields[name]
			if !ok || f.Kind != KindTimestamp {
				return planError(CodeInvalidValue, pointer(path, "age_case", "instant"), "age_case instant %q must name createdAt or a timestamp field on type %q", ro.AgeCase.Instant, t.Key)
			}
		}
		if err := checkTuple(ro.AgeCase.Recent, pointer(path, "age_case", "recent")); err != nil {
			return err
		}
		return checkTuple(ro.AgeCase.Older, pointer(path, "age_case", "older"))
	}
	return checkTuple(ro.Fields, path)
}

func (c *compilerG) checkSatisfactionCycles() error {
	const (
		unvisited = 0
		visiting  = 1
		done      = 2
	)
	state := map[string]int{}
	var collectSatisfied func(p Predicate, out *[]string)
	collectSatisfied = func(p Predicate, out *[]string) {
		switch p.Op {
		case OpAllOf, OpAnyOf:
			for _, a := range p.Args {
				collectSatisfied(a, out)
			}
		case OpNot:
			if p.Arg != nil {
				collectSatisfied(*p.Arg, out)
			}
		case OpEdgeQuantified:
			if p.Predicate != nil {
				collectSatisfied(*p.Predicate, out)
			}
		case OpSatisfied:
			*out = append(*out, p.Relation)
		}
	}
	var visit func(ek string) error
	visit = func(ek string) error {
		if state[ek] == done {
			return nil
		}
		if state[ek] == visiting {
			return planError(CodeInvalidValue, pointer("", "edge_kinds", ek, "satisfaction"), "satisfaction predicate dependency cycle involving edge kind %q", ek)
		}
		state[ek] = visiting
		e := c.cat.EdgeKinds[ek]
		if e.Satisfaction != "" {
			if g := c.guards[e.Satisfaction]; g != nil {
				var deps []string
				collectSatisfied(*g, &deps)
				for _, dep := range deps {
					if _, ok := c.cat.EdgeKinds[dep]; !ok {
						return planError(CodeUnknownReference, pointer("", "guards", e.Satisfaction), "satisfied relation %q is not declared", dep)
					}
					if err := visit(dep); err != nil {
						return err
					}
				}
			}
		}
		state[ek] = done
		return nil
	}
	for _, ek := range slices.Sorted(maps.Keys(c.cat.EdgeKinds)) {
		if err := visit(ek); err != nil {
			return err
		}
	}
	return nil
}

func (c *compilerG) linkGuardsG() error {
	resolvedBy := map[*Predicate]string{}
	linkInContext := func(p *Predicate, path string, w *Workflow, t *Type) error {
		return c.linkPredicateG(p, path, w, t, resolvedBy)
	}
	for _, wk := range slices.Sorted(maps.Keys(c.cat.Workflows)) {
		w := c.cat.Workflows[wk]
		linked := map[string]bool{}
		linkGuardID := func(id, refPath string) error {
			guard, ok := c.guards[id]
			if !ok {
				return planError(CodeUnknownReference, refPath, "guard %q is not declared", id)
			}
			if linked[id] {
				return nil
			}
			linked[id] = true
			gPath := pointer("", "guards", id)
			if err := linkInContext(guard, gPath, &w, nil); err != nil {
				return err
			}
			for _, tk := range c.subjects[wk] {
				t := c.cat.Types[tk]
				if err := linkInContext(guard, gPath, &w, &t); err != nil {
					return err
				}
			}
			return nil
		}
		for _, ak := range slices.Sorted(maps.Keys(w.Actions)) {
			for i, id := range w.Actions[ak].Guards {
				if err := linkGuardID(id, pointer("", "workflows", wk, "actions", ak, "guards", strconv.Itoa(i))); err != nil {
					return err
				}
			}
		}
		for i, tg := range w.TargetGuards {
			for j, id := range tg.Guards {
				if err := linkGuardID(id, pointer("", "workflows", wk, "target_guards", strconv.Itoa(i), "guards", strconv.Itoa(j))); err != nil {
					return err
				}
			}
		}
		if w.Creation != nil {
			for i, id := range w.Creation.Guards {
				if err := linkGuardID(id, pointer("", "workflows", wk, "creation", "guards", strconv.Itoa(i))); err != nil {
					return err
				}
			}
		}
	}
	for _, ek := range slices.Sorted(maps.Keys(c.cat.EdgeKinds)) {
		e := c.cat.EdgeKinds[ek]
		if e.Satisfaction != "" {
			g := c.guards[e.Satisfaction]
			targets := e.TargetTypes
			if len(targets) == 0 {
				targets = slices.Sorted(maps.Keys(c.cat.Types))
			}
			for _, tk := range targets {
				t := c.cat.Types[tk]
				w := c.cat.Workflows[t.Workflow]
				if err := linkInContext(g, pointer("", "guards", e.Satisfaction), &w, &t); err != nil {
					return err
				}
			}
		}
		for _, prop := range e.Propagation {
			g := c.guards[prop.Guard]
			if err := linkInContext(g, pointer("", "guards", prop.Guard), nil, nil); err != nil {
				return err
			}
		}
	}
	// Validate edge/satisfied references even on any unreferenced guard.
	for _, id := range slices.Sorted(maps.Keys(c.guards)) {
		if err := linkInContext(c.guards[id], pointer("", "guards", id), nil, nil); err != nil {
			return err
		}
	}
	if len(c.guards) > 0 {
		c.cat.Guards = make(map[string]Predicate, len(c.guards))
		for id, g := range c.guards {
			c.cat.Guards[id] = *g
		}
	}
	return nil
}

func (c *compilerG) linkPredicateG(p *Predicate, path string, w *Workflow, t *Type, resolvedBy map[*Predicate]string) error {
	switch p.Op {
	case OpAllOf, OpAnyOf:
		for i := range p.Args {
			if err := c.linkPredicateG(&p.Args[i], pointer(path, "args", strconv.Itoa(i)), w, t, resolvedBy); err != nil {
				return err
			}
		}
	case OpNot:
		if p.Arg != nil {
			return c.linkPredicateG(p.Arg, pointer(path, "arg"), w, t, resolvedBy)
		}
	case OpFieldPresent:
		if t != nil {
			if _, ok := resolvePathFieldG(*t, p.Path); !ok {
				return planError(CodeUnknownReference, pointer(path, "path"), "path %q is not declared by type %q", p.Path, t.Key)
			}
		}
	case OpFieldEquals:
		if t != nil {
			f, ok := resolvePathFieldG(*t, p.Path)
			if !ok {
				return planError(CodeUnknownReference, pointer(path, "path"), "path %q is not declared by type %q", p.Path, t.Key)
			}
			canon, _, valid := canonicalFieldValue(f, decodeRaw(p.Value), false, 1)
			if !valid {
				return planError(CodeInvalidValue, pointer(path, "value"), "value %s is not a valid %s value of %q on type %q", p.Value, f.Kind, p.Path, t.Key)
			}
			p.Value = canon
		}
	case OpFieldIn:
		if t != nil {
			f, ok := resolvePathFieldG(*t, p.Path)
			if !ok {
				return planError(CodeUnknownReference, pointer(path, "path"), "path %q is not declared by type %q", p.Path, t.Key)
			}
			for i, raw := range p.Values {
				canon, _, valid := canonicalFieldValue(f, decodeRaw(raw), false, 1)
				if !valid {
					return planError(CodeInvalidValue, pointer(path, "values", strconv.Itoa(i)), "value %s is not a valid %s value of %q on type %q", raw, f.Kind, p.Path, t.Key)
				}
				p.Values[i] = canon
			}
		}
	case OpFieldCompare:
		if t != nil {
			f, ok := resolvePathFieldG(*t, p.Path)
			if !ok {
				return planError(CodeUnknownReference, pointer(path, "path"), "path %q is not declared by type %q", p.Path, t.Key)
			}
			ordered := p.Cmp != CmpEq && p.Cmp != CmpNe
			if ordered && !isOrderedKindG(f.Kind) {
				return planError(CodeInvalidValue, pointer(path, "cmp"), "field %q (%s) does not support ordered comparison %q", p.Path, f.Kind, p.Cmp)
			}
			if p.OtherPath != "" {
				of, ok := resolvePathFieldG(*t, p.OtherPath)
				if !ok {
					return planError(CodeUnknownReference, pointer(path, "other_path"), "other_path %q is not declared by type %q", p.OtherPath, t.Key)
				}
				if of.Kind != f.Kind {
					return planError(CodeInvalidValue, pointer(path, "other_path"), "field_compare kinds %s and %s do not match", f.Kind, of.Kind)
				}
			} else {
				canon, _, valid := canonicalFieldValue(f, decodeRaw(p.Value), false, 1)
				if !valid {
					return planError(CodeInvalidValue, pointer(path, "value"), "value %s is not a valid %s value of %q", p.Value, f.Kind, p.Path)
				}
				p.Value = canon
			}
		}
	case OpStatusIn:
		if w != nil && t == nil {
			set, ok := w.StateSets[p.Set]
			if !ok {
				return planError(CodeUnknownReference, pointer(path, "set"), "state set %q is not declared by workflow %q", p.Set, w.Key)
			}
			if prior, done := resolvedBy[p]; done {
				if !sameMembers(p.Statuses, set) {
					return planError(CodeInvalidValue, pointer(path, "set"), "state set %q holds different statuses in workflows %q and %q", p.Set, prior, w.Key)
				}
				return nil
			}
			p.Statuses = append([]string{}, set...)
			resolvedBy[p] = w.Key
		}
	case OpEdgeQuantified:
		edge, ok := c.cat.EdgeKinds[p.Relation]
		if !ok {
			return planError(CodeUnknownReference, pointer(path, "relation"), "edge kind %q is not declared", p.Relation)
		}
		for i, tk := range p.TargetTypes {
			tt, ok := c.cat.Types[tk]
			if !ok {
				return planError(CodeUnknownReference, pointer(path, "target_types", strconv.Itoa(i)), "target type %q is not declared", tk)
			}
			tw := c.cat.Workflows[tt.Workflow]
			if p.Predicate != nil {
				if err := c.linkPredicateG(p.Predicate, pointer(path, "predicate"), &tw, nil, resolvedBy); err != nil {
					return err
				}
				if err := c.linkPredicateG(p.Predicate, pointer(path, "predicate"), &tw, &tt, resolvedBy); err != nil {
					return err
				}
			}
		}
		for _, propName := range slices.Sorted(maps.Keys(p.Properties)) {
			pf, ok := edge.Properties[propName]
			if !ok {
				return planError(CodeUnknownReference, pointer(path, "properties", propName), "edge kind %q has no property %q", p.Relation, propName)
			}
			canon, _, valid := canonicalFieldValue(pf, decodeRaw(p.Properties[propName]), false, 1)
			if !valid {
				return planError(CodeInvalidValue, pointer(path, "properties", propName), "edge property %q value does not match %s", propName, pf.Kind)
			}
			p.Properties[propName] = canon
		}
	case OpSatisfied:
		edge, ok := c.cat.EdgeKinds[p.Relation]
		if !ok {
			return planError(CodeUnknownReference, pointer(path, "relation"), "edge kind %q is not declared", p.Relation)
		}
		if edge.Satisfaction == "" {
			return planError(CodeInvalidValue, pointer(path, "relation"), "edge kind %q declares no satisfaction guard", p.Relation)
		}
	}
	return nil
}

func (c *compilerG) linkScopesG() error {
	nodeToScope := map[string]string{}
	for _, sk := range slices.Sorted(maps.Keys(c.cat.ScopeTypes)) {
		st := c.cat.ScopeTypes[sk]
		if st.Archived {
			continue
		}
		t, ok := c.cat.Types[st.NodeType]
		if !ok || t.Archived {
			return planError(CodeUnknownReference, pointer("", "scope_types", sk, "node_type"), "scope type %q must bind an active declared node type", sk)
		}
		if prior, dup := nodeToScope[st.NodeType]; dup {
			return planError(CodeInvalidValue, pointer("", "scope_types", sk, "node_type"), "node type %q is already bound by scope type %q", st.NodeType, prior)
		}
		nodeToScope[st.NodeType] = sk
		w := c.cat.Workflows[t.Workflow]
		for i, status := range st.Active.StatusIn {
			s, declared := c.cat.Statuses[status]
			if !declared || s.Archived || !contains(w.Statuses, status) {
				return planError(CodeInvalidValue, pointer("", "scope_types", sk, "active", "status_in", strconv.Itoa(i)), "status %q is not an active status of workflow %q", status, t.Workflow)
			}
		}
	}

	owners := map[[2]string]string{}
	for _, rk := range slices.Sorted(maps.Keys(c.cat.ScopeRelations)) {
		sr := c.cat.ScopeRelations[rk]
		if sr.Archived {
			continue
		}
		edge, ok := c.cat.EdgeKinds[sr.EdgeKind]
		if !ok || edge.Archived {
			return planError(CodeUnknownReference, pointer("", "scope_relations", rk, "edge_kind"), "scope relation %q must bind an active declared edge kind", rk)
		}
		for i, src := range sr.SourceTypes {
			t, ok := c.cat.Types[src]
			if !ok || t.Archived {
				return planError(CodeUnknownReference, pointer("", "scope_relations", rk, "source_types", strconv.Itoa(i)), "source type %q is unknown or archived", src)
			}
			if len(edge.SourceTypes) > 0 && !contains(edge.SourceTypes, src) {
				return planError(CodeInvalidValue, pointer("", "scope_relations", rk, "source_types", strconv.Itoa(i)), "source type %q is not admitted by edge kind %q", src, sr.EdgeKind)
			}
			if _, isScope := nodeToScope[src]; isScope && !sr.Membership.AllowNestedScopes {
				return planError(CodeInvalidValue, pointer("", "scope_relations", rk, "membership", "allow_nested_scopes"), "scope source type %q requires allow_nested_scopes:true", src)
			}
		}
		for i, tgtScope := range sr.TargetScopeTypes {
			st, ok := c.cat.ScopeTypes[tgtScope]
			if !ok || st.Archived {
				return planError(CodeUnknownReference, pointer("", "scope_relations", rk, "target_scope_types", strconv.Itoa(i)), "target scope type %q is unknown or archived", tgtScope)
			}
			if len(edge.TargetTypes) > 0 && !contains(edge.TargetTypes, st.NodeType) {
				return planError(CodeInvalidValue, pointer("", "scope_relations", rk, "target_scope_types", strconv.Itoa(i)), "target node type %q is not admitted by edge kind %q", st.NodeType, sr.EdgeKind)
			}
			for _, src := range sr.SourceTypes {
				pair := [2]string{src, st.NodeType}
				if prior, dup := owners[pair]; dup && prior != rk {
					return planError(CodeInvalidValue, pointer("", "scope_relations", rk), "ambiguous source/target pair (%q,%q) already bound by %q", src, st.NodeType, prior)
				}
				owners[pair] = rk
			}
		}
		for i, pred := range sr.Membership.Predicates {
			pf, ok := edge.Properties[pred.Property]
			if !ok {
				return planError(CodeUnknownReference, pointer("", "scope_relations", rk, "membership", "predicates", strconv.Itoa(i), "property"), "edge kind %q has no property %q", sr.EdgeKind, pred.Property)
			}
			if _, _, valid := canonicalFieldValue(pf, decodeRaw(pred.Equals), false, 1); !valid {
				return planError(CodeInvalidValue, pointer("", "scope_relations", rk, "membership", "predicates", strconv.Itoa(i), "equals"), "predicate value does not match edge property %q", pred.Property)
			}
		}
		for i, idx := range sr.Indexes {
			for predKey, raw := range idx.Predicate {
				if predKey == "active" {
					continue
				}
				propName := strings.TrimPrefix(predKey, "properties.")
				pf, ok := edge.Properties[propName]
				if !ok {
					return planError(CodeUnknownReference, pointer("", "scope_relations", rk, "indexes", strconv.Itoa(i), "predicate", predKey), "edge kind %q has no property %q", sr.EdgeKind, propName)
				}
				if _, _, valid := canonicalFieldValue(pf, decodeRaw(raw), false, 1); !valid {
					return planError(CodeInvalidValue, pointer("", "scope_relations", rk, "indexes", strconv.Itoa(i), "predicate", predKey), "index predicate value does not match property %q", propName)
				}
			}
		}
	}
	return nil
}

func (c *compilerG) linkQueueScopeG(qs QueueScope, path string) error {
	sr, ok := c.cat.ScopeRelations[qs.Relation]
	if !ok || sr.Archived {
		return planError(CodeUnknownReference, pointer(path, "relation"), "scope relation %q is unknown or archived", qs.Relation)
	}
	for i, st := range qs.TargetScopeTypes {
		if _, ok := c.cat.ScopeTypes[st]; !ok || c.cat.ScopeTypes[st].Archived {
			return planError(CodeUnknownReference, pointer(path, "target_scope_types", strconv.Itoa(i)), "scope type %q is unknown or archived", st)
		}
		if !contains(sr.TargetScopeTypes, st) {
			return planError(CodeInvalidValue, pointer(path, "target_scope_types", strconv.Itoa(i)), "scope type %q is not a target of scope relation %q", st, qs.Relation)
		}
	}
	return nil
}

func (c *compilerG) linkQueuesG() error {
	resolvedBy := map[*Predicate]string{}
	for _, qk := range slices.Sorted(maps.Keys(c.cat.Queues)) {
		q := c.cat.Queues[qk]
		base := pointer("", "queues", qk)
		for i, tk := range q.CandidateTypes {
			t, ok := c.cat.Types[tk]
			if !ok || t.Archived {
				return planError(CodeUnknownReference, pointer(base, "candidate_types", strconv.Itoa(i)), "candidate type %q is unknown or archived", tk)
			}
		}
		if q.Scope != nil {
			if err := c.linkQueueScopeG(*q.Scope, pointer(base, "scope")); err != nil {
				return err
			}
		}
		linkPredAll := func(p *Predicate, pPath string) error {
			for _, tk := range q.CandidateTypes {
				t := c.cat.Types[tk]
				w := c.cat.Workflows[t.Workflow]
				if err := c.linkPredicateG(p, pPath, &w, nil, resolvedBy); err != nil {
					return err
				}
				if err := c.linkPredicateG(p, pPath, &w, &t, resolvedBy); err != nil {
					return err
				}
			}
			return nil
		}
		if err := linkPredAll(&q.Predicate, pointer(base, "predicate")); err != nil {
			return err
		}
		if q.Order != nil {
			for _, tk := range q.CandidateTypes {
				if err := linkReadyOrderG(*q.Order, c.cat.Types[tk], pointer(base, "order")); err != nil {
					return err
				}
			}
		}
		for _, cons := range []struct {
			name string
			c    *QueueConsumer
		}{{"list", q.Consumers.List}, {"count", q.Consumers.Count}, {"claim", q.Consumers.Claim}} {
			if cons.c == nil {
				continue
			}
			cp := pointer(base, "consumers", cons.name)
			if cons.c.Predicate != nil {
				if err := linkPredAll(cons.c.Predicate, pointer(cp, "predicate")); err != nil {
					return err
				}
			}
			if cons.c.Order != nil {
				for _, tk := range q.CandidateTypes {
					if err := linkReadyOrderG(*cons.c.Order, c.cat.Types[tk], pointer(cp, "order")); err != nil {
						return err
					}
				}
			}
			if cons.c.Action != "" {
				for _, tk := range q.CandidateTypes {
					if _, ok := c.cat.Action(tk, cons.c.Action); !ok {
						return planError(CodeUnknownReference, pointer(cp, "action"), "claim action %q is not declared by candidate type %q", cons.c.Action, tk)
					}
				}
			}
		}
		c.cat.Queues[qk] = q
	}
	return nil
}

func (c *compilerG) linkValidatingPreG() error {
	for _, vk := range slices.Sorted(maps.Keys(c.cat.ValidatingPre)) {
		vp := c.cat.ValidatingPre[vk]
		base := pointer("", "validating_pre", vk)
		for i, tk := range vp.Types {
			if _, ok := c.cat.Types[tk]; !ok {
				return planError(CodeUnknownReference, pointer(base, "types", strconv.Itoa(i)), "validating_pre type %q is not declared", tk)
			}
		}
		if vp.Scope != nil {
			if err := c.linkQueueScopeG(*vp.Scope, pointer(base, "scope")); err != nil {
				return err
			}
		}
	}
	return nil
}

func (c *compilerG) linkCompatibilityG() error {
	compat := c.compat
	if len(compat.Statuses) > 0 {
		for sk := range c.cat.Statuses {
			if _, ok := compat.Statuses[sk]; !ok {
				return planError(CodeInvalidValue, "/compatibility/statuses/"+sk, "missing status provenance for %q", sk)
			}
		}
	}
	for wk, w := range c.cat.Workflows {
		lw, ok := compat.Workflows[wk]
		if !ok {
			return planError(CodeInvalidValue, "/compatibility/workflows/"+wk, "missing compatibility workflow binding for %q", wk)
		}
		for method, mb := range lw.Methods {
			if mb.Action != "" {
				if _, ok := w.Actions[mb.Action]; !ok {
					return planError(CodeUnknownReference, pointer("", "compatibility", "workflows", wk, "methods", method), "method %q references undeclared action %q", method, mb.Action)
				}
			}
		}
	}
	for tk := range c.cat.Types {
		if _, ok := compat.Types[tk]; !ok {
			return planError(CodeInvalidValue, "/compatibility/types/"+tk, "missing compatibility type binding for %q", tk)
		}
	}
	return nil
}

func (c *compilerG) seal(root *jsonNode) error {
	var declBuf bytes.Buffer
	encodeNode(root, &declBuf)
	c.cat.DeclarationDigest = sha256Hex(declBuf.Bytes())
	if c.compat != nil && c.compat.SourceSnapshotDigest != "" {
		c.cat.SourceSnapshotDigest = c.compat.SourceSnapshotDigest
	} else {
		c.cat.SourceSnapshotDigest = c.cat.DeclarationDigest
	}
	canonical, err := c.cat.CanonicalJSON()
	if err != nil {
		return planError(CodeInvalidValue, "", "canonical catalog encoding failed: %v", err)
	}
	c.cat.Digest = sha256Hex(canonical)
	c.cat.CompilationDigest = c.cat.Digest
	return nil
}

func cloneCompatibility(src *Compatibility) *Compatibility {
	if src == nil {
		return nil
	}
	raw, err := json.Marshal(src)
	if err != nil {
		return nil
	}
	var dst Compatibility
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	_ = dec.Decode(&dst)
	return &dst
}
