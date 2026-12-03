package edition2

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
)

// MissingObservationError reports that a predicate required a graph,
// satisfaction, evidence, or authorization fact that was not covered/observed.
// Missing observations are ALWAYS errors, never Unknown or False.
type MissingObservationError struct {
	Family string
	Detail string
}

func (e *MissingObservationError) Error() string {
	return fmt.Sprintf("edition2: missing required %s observation (%s)", e.Family, e.Detail)
}

// EdgeQuery identifies one edge-traversal observation requested by an
// edge_quantified predicate.
type EdgeQuery struct {
	Relation    string
	Direction   string
	TargetTypes []string
	MaxDepth    int
}

// EdgeQueryKey is a comparable map key for Facts.Edges.
type EdgeQueryKey struct {
	Relation  string
	Direction string
	MaxDepth  int
}

// EdgeObservation is one observed edge and its target node row.
type EdgeObservation struct {
	Relation   string
	Direction  string
	TargetType string
	TargetRow  Row
	Properties map[string]any
}

// FactSource supplies versioned graph, satisfaction, evidence, and permission
// observations to EvalPredicateWithFacts. Every observation method returns
// (value, covered, err): covered == false causes EvalPredicateWithFacts to
// fail with *MissingObservationError.
type FactSource interface {
	ObserveEdges(q EdgeQuery) ([]EdgeObservation, bool, error)
	ObserveSatisfied(relation string) (Truth, bool, error)
	ObserveEvidence(kind string) (Truth, bool, error)
	AuthzInstalled() bool
	ObservePermission() (*bool, error)
	ObserveNoOpenChildren() (*bool, error)
	ObserveNoOpenBlockers() (*bool, error)
}

// Facts is a concrete in-memory FactSource. Presence in the maps distinguishes
// covered-empty from missing coverage.
type Facts struct {
	Edges          map[EdgeQueryKey][]EdgeObservation
	Satisfied      map[string]Truth
	Evidence       map[string]Truth
	Authz          bool
	Permission     *bool
	NoOpenChildren *bool
	NoOpenBlockers *bool
}

func (f *Facts) ObserveEdges(q EdgeQuery) ([]EdgeObservation, bool, error) {
	if f == nil || f.Edges == nil {
		return nil, false, nil
	}
	obs, ok := f.Edges[EdgeQueryKey{Relation: q.Relation, Direction: q.Direction, MaxDepth: q.MaxDepth}]
	return obs, ok, nil
}

func (f *Facts) ObserveSatisfied(relation string) (Truth, bool, error) {
	if f == nil || f.Satisfied == nil {
		return Unknown, false, nil
	}
	v, ok := f.Satisfied[relation]
	return v, ok, nil
}

func (f *Facts) ObserveEvidence(kind string) (Truth, bool, error) {
	if f == nil || f.Evidence == nil {
		return Unknown, false, nil
	}
	v, ok := f.Evidence[kind]
	return v, ok, nil
}

func (f *Facts) AuthzInstalled() bool {
	return f != nil && f.Authz
}

func (f *Facts) ObservePermission() (*bool, error) {
	if f == nil {
		return nil, nil
	}
	return f.Permission, nil
}

func (f *Facts) ObserveNoOpenChildren() (*bool, error) {
	if f == nil {
		return nil, nil
	}
	return f.NoOpenChildren, nil
}

func (f *Facts) ObserveNoOpenBlockers() (*bool, error) {
	if f == nil {
		return nil, nil
	}
	return f.NoOpenBlockers, nil
}

var predicateShapesG = map[PredicateOp]objectShape{
	OpAllOf:        {allowed: []string{"op", "args"}, required: []string{"op", "args"}},
	OpAnyOf:        {allowed: []string{"op", "args"}, required: []string{"op", "args"}},
	OpNot:          {allowed: []string{"op", "arg"}, required: []string{"op", "arg"}},
	OpFieldPresent: {allowed: []string{"op", "path"}, required: []string{"op", "path"}},
	OpFieldEquals:  {allowed: []string{"op", "path", "value"}, required: []string{"op", "path", "value"}},
	OpFieldIn:      {allowed: []string{"op", "path", "values"}, required: []string{"op", "path", "values"}},
	OpFieldCompare: {allowed: []string{"op", "path", "cmp", "value", "other_path"}, required: []string{"op", "path", "cmp"}},
	OpStatusIn:     {allowed: []string{"op", "set"}, required: []string{"op", "set"}},
	OpEdgeQuantified: {
		allowed:  []string{"op", "relation", "direction", "target_types", "quantifier", "predicate", "max_depth", "properties", "min"},
		required: []string{"op", "relation", "direction", "target_types", "quantifier", "predicate", "max_depth"},
	},
	OpSatisfied:      {allowed: []string{"op", "relation"}, required: []string{"op", "relation"}},
	OpEvidence:       {allowed: []string{"op", "kinds"}, required: []string{"op", "kinds"}},
	OpPermission:     {allowed: []string{"op"}, required: []string{"op"}},
	OpNotTemplate:    {allowed: []string{"op"}, required: []string{"op"}},
	OpNoOpenChildren: {allowed: []string{"op"}, required: []string{"op"}},
	OpNoOpenBlockers: {allowed: []string{"op"}, required: []string{"op"}},
}

type predicateDecoderG struct {
	nodes       int
	allowLegacy bool
}

func (d *predicateDecoderG) decode(n *jsonNode, depth int) (Predicate, error) {
	if depth > MaxPredicateDepth {
		return Predicate{}, planError(CodeBudget, n.path(), "predicate depth exceeds the budget of %d", MaxPredicateDepth)
	}
	if d.nodes++; d.nodes > MaxPredicateNodes {
		return Predicate{}, planError(CodeBudget, n.path(), "predicate exceeds the budget of %d nodes", MaxPredicateNodes)
	}
	if err := expectKind(n, jsonObject, "a predicate object"); err != nil {
		return Predicate{}, err
	}
	opNode := n.member("op")
	if opNode == nil {
		return Predicate{}, planError(CodeMissingMember, pointer(n.path(), "op"), "predicate requires member \"op\"")
	}
	opText, err := str(opNode)
	if err != nil {
		return Predicate{}, err
	}
	op := PredicateOp(opText)
	if op == "quorum_met" {
		return Predicate{}, planError(CodeUnsupported, opNode.path(), "predicate op %q requires Profile I and is unsupported in G-without-I", opText)
	}
	if op == OpNotTemplate || op == OpNoOpenChildren || op == OpNoOpenBlockers {
		if !d.allowLegacy {
			return Predicate{}, planError(CodeUnsupported, opNode.path(), "legacy predicate op %q is reserved to trusted lowering and cannot be authored in public JSON", opText)
		}
	}
	shape, ok := predicateShapesG[op]
	if !ok {
		return Predicate{}, planError(CodeInvalidValue, opNode.path(), "unknown predicate op %q", opText)
	}
	m, err := shape.read(n, "predicate "+opText)
	if err != nil {
		return Predicate{}, err
	}
	p := Predicate{Op: op}
	switch op {
	case OpAllOf, OpAnyOf:
		args := m["args"]
		if err := expectKind(args, jsonArray, "an array of predicates"); err != nil {
			return Predicate{}, err
		}
		if len(args.items) == 0 {
			return Predicate{}, planError(CodeInvalidValue, args.path(), "%s requires at least one argument", opText)
		}
		p.Args = make([]Predicate, 0, len(args.items))
		for _, item := range args.items {
			arg, err := d.decode(item, depth+1)
			if err != nil {
				return Predicate{}, err
			}
			p.Args = append(p.Args, arg)
		}
	case OpNot:
		arg, err := d.decode(m["arg"], depth+1)
		if err != nil {
			return Predicate{}, err
		}
		p.Arg = &arg
	case OpFieldPresent:
		if p.Path, err = predicatePathG(m["path"]); err != nil {
			return Predicate{}, err
		}
	case OpFieldEquals:
		if p.Path, err = predicatePathG(m["path"]); err != nil {
			return Predicate{}, err
		}
		p.Value = rawNodeCanonical(m["value"])
	case OpFieldIn:
		if p.Path, err = predicatePathG(m["path"]); err != nil {
			return Predicate{}, err
		}
		arr := m["values"]
		if err := expectKind(arr, jsonArray, "a nonempty array of values"); err != nil {
			return Predicate{}, err
		}
		if len(arr.items) == 0 {
			return Predicate{}, planError(CodeInvalidValue, arr.path(), "field_in requires at least one value")
		}
		p.Values = make([]json.RawMessage, len(arr.items))
		for i, item := range arr.items {
			p.Values[i] = rawNodeCanonical(item)
		}
	case OpFieldCompare:
		if p.Path, err = predicatePathG(m["path"]); err != nil {
			return Predicate{}, err
		}
		if p.Cmp, err = oneOf(m["cmp"], CmpEq, CmpNe, CmpLt, CmpLe, CmpGt, CmpGe); err != nil {
			return Predicate{}, err
		}
		hasValue := m["value"] != nil
		hasOther := m["other_path"] != nil
		if hasValue == hasOther {
			return Predicate{}, planError(CodeInvalidValue, n.path(), "field_compare requires exactly one of value or other_path")
		}
		if hasValue {
			if m["value"].kind == jsonNull {
				return Predicate{}, planError(CodeInvalidValue, m["value"].path(), "field_compare value cannot be null")
			}
			p.Value = rawNodeCanonical(m["value"])
		} else {
			if p.OtherPath, err = predicatePathG(m["other_path"]); err != nil {
				return Predicate{}, err
			}
		}
	case OpStatusIn:
		if p.Set, err = identifierG(m["set"]); err != nil {
			return Predicate{}, err
		}
	case OpEdgeQuantified:
		if p.Relation, err = identifierG(m["relation"]); err != nil {
			return Predicate{}, err
		}
		if p.Direction, err = oneOf(m["direction"], DirectionOut, DirectionIn); err != nil {
			return Predicate{}, err
		}
		if p.TargetTypes, err = identifierListG(m["target_types"], true); err != nil {
			return Predicate{}, err
		}
		if p.Quantifier, err = oneOf(m["quantifier"], QuantifierAll, QuantifierAny, QuantifierNone, QuantifierAtLeast); err != nil {
			return Predicate{}, err
		}
		sub, err := d.decode(m["predicate"], depth+1)
		if err != nil {
			return Predicate{}, err
		}
		p.Predicate = &sub
		md, err := boundedInt(m["max_depth"], 1, MaxEdgeQuantDepth)
		if err != nil {
			return Predicate{}, err
		}
		p.MaxDepth = md
		if p.Quantifier == QuantifierAtLeast {
			if m["min"] == nil {
				return Predicate{}, planError(CodeMissingMember, pointer(n.path(), "min"), "at_least quantifier requires member \"min\"")
			}
			minVal, err := boundedInt(m["min"], 0, MaxLeafMin)
			if err != nil {
				return Predicate{}, err
			}
			p.Min = &minVal
		} else if m["min"] != nil {
			return Predicate{}, planError(CodeInvalidValue, m["min"].path(), "min is only valid when quantifier is at_least")
		}
		if propsNode := m["properties"]; propsNode != nil {
			if err := explicitEmpty(propsNode, jsonObject, "properties map"); err != nil {
				return Predicate{}, err
			}
			defs, err := definitionsG(propsNode, "edge property")
			if err != nil {
				return Predicate{}, err
			}
			p.Properties = make(map[string]json.RawMessage, len(defs))
			for _, def := range defs {
				p.Properties[def.name] = rawNodeCanonical(def.value)
			}
		}
	case OpSatisfied:
		if p.Relation, err = identifierG(m["relation"]); err != nil {
			return Predicate{}, err
		}
	case OpEvidence:
		if p.Kinds, err = identifierListG(m["kinds"], true); err != nil {
			return Predicate{}, err
		}
	case OpPermission, OpNotTemplate, OpNoOpenChildren, OpNoOpenBlockers:
	}
	return p, nil
}

// predicatePathG accepts core paths ("id", "type", "status", "name") or
// "fields.<key>" (optionally with nested object segments "fields.<key>.<prop>").
func predicatePathG(n *jsonNode) (string, error) {
	text, err := str(n)
	if err != nil {
		return "", err
	}
	switch text {
	case "id", "type", "status", "name":
		return text, nil
	}
	rest, ok := strings.CutPrefix(text, fieldPathPrefix)
	if !ok || rest == "" {
		return "", planError(CodeInvalidValue, n.path(), "invalid predicate path %q", text)
	}
	parts := strings.Split(rest, ".")
	for _, seg := range parts {
		if !ValidIdentifierG(seg) {
			return "", planError(CodeInvalidValue, n.path(), "invalid field path segment %q in %q", seg, text)
		}
	}
	return text, nil
}

// resolvePathFieldG resolves a predicate path against type t, returning the
// synthetic or declared Field schema.
func resolvePathFieldG(t Type, path string) (Field, bool) {
	switch path {
	case "id", "type", "status", "name":
		return Field{Key: path, Kind: KindString}, true
	}
	rest, ok := strings.CutPrefix(path, fieldPathPrefix)
	if !ok || rest == "" {
		return Field{}, false
	}
	parts := strings.Split(rest, ".")
	f, ok := t.Fields[parts[0]]
	if !ok {
		return Field{}, false
	}
	for _, seg := range parts[1:] {
		if f.Kind != KindObject {
			return Field{}, false
		}
		f, ok = f.Properties[seg]
		if !ok {
			return Field{}, false
		}
	}
	return f, true
}

// readRowPathG reads the value of path on row of type t.
func readRowPathG(t Type, row Row, path string) (any, bool, Field, bool) {
	switch path {
	case "id":
		return row.ID, row.ID != "", Field{Key: "id", Kind: KindString}, true
	case "type":
		typ := row.Type
		if typ == "" {
			typ = t.Key
		}
		return typ, typ != "", Field{Key: "type", Kind: KindString}, true
	case "status":
		return row.Status, row.Status != "", Field{Key: "status", Kind: KindString}, true
	case "name":
		if row.Name != "" {
			return row.Name, true, Field{Key: "name", Kind: KindString}, true
		}
		if title, ok := row.Fields["title"]; ok {
			return title, true, Field{Key: "name", Kind: KindString}, true
		}
		return nil, false, Field{Key: "name", Kind: KindString}, true
	}
	rest, ok := strings.CutPrefix(path, fieldPathPrefix)
	if !ok || rest == "" {
		return nil, false, Field{}, false
	}
	parts := strings.Split(rest, ".")
	f, ok := t.Fields[parts[0]]
	if !ok {
		return nil, false, Field{}, false
	}
	val, present := row.Fields[parts[0]]
	for _, seg := range parts[1:] {
		if f.Kind != KindObject {
			return nil, false, Field{}, false
		}
		f, ok = f.Properties[seg]
		if !ok {
			return nil, false, Field{}, false
		}
		if !present || val == nil {
			present = false
			val = nil
			continue
		}
		obj, ok := val.(map[string]any)
		if !ok {
			return nil, false, f, true
		}
		val, present = obj[seg]
	}
	return val, present, f, true
}

// EvalPredicateWithFacts evaluates any compiled Format-G predicate IR under
// 3-valued Kleene logic with strict coverage. Missing required fact
// observations ALWAYS return *MissingObservationError, never Unknown or False.
func (c *Catalog) EvalPredicateWithFacts(typeKey string, p Predicate, row Row, facts FactSource) (Truth, error) {
	t, ok := c.Type(typeKey)
	if !ok {
		return Unknown, fmt.Errorf("edition2: type %q is not declared", typeKey)
	}
	w, ok := c.Workflows[t.Workflow]
	if !ok {
		return Unknown, fmt.Errorf("edition2: workflow %q of type %q is not declared", t.Workflow, typeKey)
	}
	return c.evalG(t, w, p, row, facts, 1)
}

func (c *Catalog) evalG(t Type, w Workflow, p Predicate, row Row, facts FactSource, depth int) (Truth, error) {
	if depth > MaxPredicateDepth {
		return Unknown, fmt.Errorf("edition2: predicate depth exceeds %d", MaxPredicateDepth)
	}
	switch p.Op {
	case OpAllOf, OpAnyOf:
		if len(p.Args) == 0 {
			return Unknown, fmt.Errorf("edition2: %s has no arguments", p.Op)
		}
		trues, falses := 0, 0
		for _, arg := range p.Args {
			value, err := c.evalG(t, w, arg, row, facts, depth+1)
			if err != nil {
				return Unknown, err
			}
			switch value {
			case True:
				trues++
			case False:
				falses++
			}
		}
		switch {
		case p.Op == OpAllOf && falses > 0, p.Op == OpAnyOf && falses == len(p.Args):
			return False, nil
		case p.Op == OpAnyOf && trues > 0, p.Op == OpAllOf && trues == len(p.Args):
			return True, nil
		}
		return Unknown, nil

	case OpNot:
		if p.Arg == nil {
			return Unknown, fmt.Errorf("edition2: not has no argument")
		}
		value, err := c.evalG(t, w, *p.Arg, row, facts, depth+1)
		if err != nil {
			return Unknown, err
		}
		switch value {
		case True:
			return False, nil
		case False:
			return True, nil
		}
		return Unknown, nil

	case OpFieldPresent:
		_, present, _, ok := readRowPathG(t, row, p.Path)
		if !ok {
			return Unknown, fmt.Errorf("edition2: path %q is not declared on type %q", p.Path, t.Key)
		}
		return truth(present), nil

	case OpFieldEquals:
		val, present, field, ok := readRowPathG(t, row, p.Path)
		if !ok {
			return Unknown, fmt.Errorf("edition2: path %q is not declared on type %q", p.Path, t.Key)
		}
		operand := decodeRaw(p.Value)
		if _, _, validOp := canonicalFieldValue(field, operand, false, 1); !validOp {
			return Unknown, fmt.Errorf("edition2: operand %s is not a valid value of %q on type %q", p.Value, p.Path, t.Key)
		}
		if !present {
			if len(field.Default) == 0 {
				return Unknown, nil
			}
			val = decodeRaw(field.Default)
		}
		cmpRes, comparable := compareFieldValuesG(field, val, operand, false)
		if !comparable {
			return Unknown, nil
		}
		return truth(cmpRes == 0), nil

	case OpFieldIn:
		val, present, field, ok := readRowPathG(t, row, p.Path)
		if !ok {
			return Unknown, fmt.Errorf("edition2: path %q is not declared on type %q", p.Path, t.Key)
		}
		if len(p.Values) == 0 {
			return Unknown, fmt.Errorf("edition2: field_in has no values")
		}
		operands := make([]any, len(p.Values))
		for i, raw := range p.Values {
			opVal := decodeRaw(raw)
			if _, _, validOp := canonicalFieldValue(field, opVal, false, 1); !validOp {
				return Unknown, fmt.Errorf("edition2: field_in value[%d] %s invalid for %q on type %q", i, raw, p.Path, t.Key)
			}
			operands[i] = opVal
		}
		if !present {
			if len(field.Default) == 0 {
				return Unknown, nil
			}
			val = decodeRaw(field.Default)
		}
		if _, _, validStored := canonicalFieldValue(field, val, false, 1); !validStored {
			return Unknown, nil
		}
		for _, opVal := range operands {
			cmpRes, comparable := compareFieldValuesG(field, val, opVal, false)
			if comparable && cmpRes == 0 {
				return True, nil
			}
		}
		return False, nil

	case OpFieldCompare:
		leftVal, leftPresent, leftField, ok := readRowPathG(t, row, p.Path)
		if !ok {
			return Unknown, fmt.Errorf("edition2: path %q is not declared on type %q", p.Path, t.Key)
		}
		ordered := p.Cmp != CmpEq && p.Cmp != CmpNe
		if ordered && !isOrderedKindG(leftField.Kind) {
			return Unknown, fmt.Errorf("edition2: field %q (%s) does not support ordered comparison %q", p.Path, leftField.Kind, p.Cmp)
		}
		if !leftPresent {
			if len(leftField.Default) == 0 {
				return Unknown, nil
			}
			leftVal = decodeRaw(leftField.Default)
		}
		var rightVal any
		if p.OtherPath != "" {
			rv, rightPresent, rightField, ok := readRowPathG(t, row, p.OtherPath)
			if !ok {
				return Unknown, fmt.Errorf("edition2: other_path %q is not declared on type %q", p.OtherPath, t.Key)
			}
			if rightField.Kind != leftField.Kind {
				return Unknown, fmt.Errorf("edition2: incompatible field_compare kinds %s and %s", leftField.Kind, rightField.Kind)
			}
			if !rightPresent {
				if len(rightField.Default) == 0 {
					return Unknown, nil
				}
				rv = decodeRaw(rightField.Default)
			}
			rightVal = rv
		} else {
			rightVal = decodeRaw(p.Value)
			if _, _, validOp := canonicalFieldValue(leftField, rightVal, false, 1); !validOp {
				return Unknown, fmt.Errorf("edition2: field_compare operand %s invalid for %q", p.Value, p.Path)
			}
		}
		cRes, comparable := compareFieldValuesG(leftField, leftVal, rightVal, ordered)
		if !comparable {
			return Unknown, nil
		}
		switch p.Cmp {
		case CmpEq:
			return truth(cRes == 0), nil
		case CmpNe:
			return truth(cRes != 0), nil
		case CmpLt:
			return truth(cRes < 0), nil
		case CmpLe:
			return truth(cRes <= 0), nil
		case CmpGt:
			return truth(cRes > 0), nil
		case CmpGe:
			return truth(cRes >= 0), nil
		default:
			return Unknown, fmt.Errorf("edition2: unknown cmp %q", p.Cmp)
		}

	case OpStatusIn:
		set, ok := w.StateSets[p.Set]
		if !ok {
			return Unknown, fmt.Errorf("edition2: status_in set %q is not declared by workflow %q", p.Set, w.Key)
		}
		statuses := p.Statuses
		if len(statuses) == 0 && len(set) > 0 {
			statuses = set
		} else if len(p.Statuses) > 0 && !sameMembers(set, p.Statuses) {
			return Unknown, fmt.Errorf("edition2: status_in set %q is not linked to workflow %q", p.Set, w.Key)
		}
		return truth(contains(statuses, row.Status)), nil

	case OpEdgeQuantified:
		if facts == nil {
			return Unknown, &MissingObservationError{Family: "edge", Detail: p.Relation}
		}
		edgeDef, ok := c.EdgeKinds[p.Relation]
		if !ok {
			return Unknown, fmt.Errorf("edition2: edge kind %q is not declared", p.Relation)
		}
		obs, covered, err := facts.ObserveEdges(EdgeQuery{
			Relation:    p.Relation,
			Direction:   p.Direction,
			TargetTypes: slices.Clone(p.TargetTypes),
			MaxDepth:    p.MaxDepth,
		})
		if err != nil {
			return Unknown, err
		}
		if !covered {
			return Unknown, &MissingObservationError{Family: "edge", Detail: fmt.Sprintf("%s/%s/depth=%d", p.Relation, p.Direction, p.MaxDepth)}
		}
		var matched []EdgeObservation
		for _, item := range obs {
			if !contains(p.TargetTypes, item.TargetType) {
				continue
			}
			if !edgePropertiesMatch(edgeDef, p.Properties, item.Properties) {
				continue
			}
			matched = append(matched, item)
		}
		if len(matched) == 0 {
			switch p.Quantifier {
			case QuantifierAll, QuantifierNone:
				return True, nil
			case QuantifierAny:
				return False, nil
			case QuantifierAtLeast:
				minVal := 1
				if p.Min != nil {
					minVal = *p.Min
				}
				return truth(minVal == 0), nil
			}
		}
		trues, falses, unknowns := 0, 0, 0
		for _, item := range matched {
			targetType, ok := c.Type(item.TargetType)
			if !ok {
				return Unknown, fmt.Errorf("edition2: edge target type %q is not declared", item.TargetType)
			}
			targetWf, ok := c.Workflows[targetType.Workflow]
			if !ok {
				return Unknown, fmt.Errorf("edition2: workflow %q of target type %q is not declared", targetType.Workflow, item.TargetType)
			}
			res, err := c.evalG(targetType, targetWf, *p.Predicate, item.TargetRow, facts, depth+1)
			if err != nil {
				return Unknown, err
			}
			switch res {
			case True:
				trues++
			case False:
				falses++
			default:
				unknowns++
			}
		}
		switch p.Quantifier {
		case QuantifierAll:
			if falses > 0 {
				return False, nil
			}
			if unknowns > 0 {
				return Unknown, nil
			}
			return True, nil
		case QuantifierAny:
			if trues > 0 {
				return True, nil
			}
			if unknowns > 0 {
				return Unknown, nil
			}
			return False, nil
		case QuantifierNone:
			if trues > 0 {
				return False, nil
			}
			if unknowns > 0 {
				return Unknown, nil
			}
			return True, nil
		case QuantifierAtLeast:
			minVal := 0
			if p.Min != nil {
				minVal = *p.Min
			}
			if trues >= minVal {
				return True, nil
			}
			if trues+unknowns < minVal {
				return False, nil
			}
			return Unknown, nil
		default:
			return Unknown, fmt.Errorf("edition2: unknown quantifier %q", p.Quantifier)
		}

	case OpSatisfied:
		if facts == nil {
			return Unknown, &MissingObservationError{Family: "satisfied", Detail: p.Relation}
		}
		if edge, ok := c.EdgeKinds[p.Relation]; !ok || edge.Satisfaction == "" {
			return Unknown, fmt.Errorf("edition2: edge kind %q has no declared satisfaction guard", p.Relation)
		}
		val, covered, err := facts.ObserveSatisfied(p.Relation)
		if err != nil {
			return Unknown, err
		}
		if !covered {
			return Unknown, &MissingObservationError{Family: "satisfied", Detail: p.Relation}
		}
		return val, nil

	case OpEvidence:
		if facts == nil {
			return Unknown, &MissingObservationError{Family: "evidence", Detail: strings.Join(p.Kinds, ",")}
		}
		trues, falses := 0, 0
		for _, kind := range p.Kinds {
			val, covered, err := facts.ObserveEvidence(kind)
			if err != nil {
				return Unknown, err
			}
			if !covered {
				return Unknown, &MissingObservationError{Family: "evidence", Detail: kind}
			}
			switch val {
			case True:
				trues++
			case False:
				falses++
			}
		}
		if falses > 0 {
			return False, nil
		}
		if trues == len(p.Kinds) {
			return True, nil
		}
		return Unknown, nil

	case OpPermission:
		if facts == nil || !facts.AuthzInstalled() {
			return True, nil
		}
		perm, err := facts.ObservePermission()
		if err != nil {
			return Unknown, err
		}
		if perm == nil {
			return Unknown, &MissingObservationError{Family: "permission", Detail: "transition"}
		}
		return truth(*perm), nil

	case OpNotTemplate:
		if row.ProjectedTemplate {
			return False, nil
		}
		v, present := row.Fields["template"]
		if !present {
			return True, nil
		}
		b, ok := v.(bool)
		if !ok {
			return False, nil
		}
		return truth(!b), nil

	case OpNoOpenChildren:
		if facts == nil {
			return Unknown, &MissingObservationError{Family: "no_open_children", Detail: "children"}
		}
		obs, err := facts.ObserveNoOpenChildren()
		if err != nil {
			return Unknown, err
		}
		if obs == nil {
			return Unknown, &MissingObservationError{Family: "no_open_children", Detail: "children"}
		}
		return truth(*obs), nil

	case OpNoOpenBlockers:
		if facts == nil {
			return Unknown, &MissingObservationError{Family: "no_open_blockers", Detail: "blockers"}
		}
		obs, err := facts.ObserveNoOpenBlockers()
		if err != nil {
			return Unknown, err
		}
		if obs == nil {
			return Unknown, &MissingObservationError{Family: "no_open_blockers", Detail: "blockers"}
		}
		return truth(*obs), nil

	default:
		return Unknown, fmt.Errorf("edition2: predicate op %q is not supported", p.Op)
	}
}

func edgePropertiesMatch(edge EdgeKind, expected map[string]json.RawMessage, actual map[string]any) bool {
	if len(expected) == 0 {
		return true
	}
	for _, propName := range slices.Sorted(maps.Keys(expected)) {
		field, ok := edge.Properties[propName]
		if !ok {
			return false
		}
		actVal, present := actual[propName]
		if !present {
			return false
		}
		expVal := decodeRaw(expected[propName])
		cRes, comparable := compareFieldValuesG(field, actVal, expVal, false)
		if !comparable || cRes != 0 {
			return false
		}
	}
	return true
}

func boundedInt(n *jsonNode, minVal, maxVal int) (int, error) {
	if err := expectKind(n, jsonNumber, "an integer"); err != nil {
		return 0, err
	}
	canon, ok := canonicalInteger(n.text)
	if !ok {
		return 0, planError(CodeInvalidValue, n.path(), "expected integer, found %s", n.text)
	}
	v, err := strconv.Atoi(canon)
	if err != nil || v < minVal || v > maxVal {
		return 0, planError(CodeInvalidValue, n.path(), "integer %s outside valid range [%d, %d]", n.text, minVal, maxVal)
	}
	return v, nil
}

func rawNodeCanonical(n *jsonNode) json.RawMessage {
	if n.kind == jsonNumber {
		if canon, ok := canonicalInteger(n.text); ok {
			return json.RawMessage(canon)
		}
		if dec, ok := parseDecimalG(n.text); ok {
			return json.RawMessage(dec.canonical())
		}
	}
	var buf bytes.Buffer
	encodeNode(n, &buf)
	return json.RawMessage(buf.Bytes())
}
