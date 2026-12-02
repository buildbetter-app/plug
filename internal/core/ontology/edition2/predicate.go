package edition2

import (
	"fmt"
	"strconv"
	"strings"
)

// fieldPathPrefix is the only V1 predicate path form: fields.<key>.
const fieldPathPrefix = "fields."

// predicateShapes are the closed operand sets of the V1 predicate subset.
// Every other op, including the legal edition-2 ops field_in, field_compare,
// edge_quantified, satisfied, evidence, quorum_met and permission, refuses as
// unsupported.
var predicateShapes = map[PredicateOp]objectShape{
	OpAllOf:        {allowed: []string{"op", "args"}, required: []string{"op", "args"}},
	OpAnyOf:        {allowed: []string{"op", "args"}, required: []string{"op", "args"}},
	OpNot:          {allowed: []string{"op", "arg"}, required: []string{"op", "arg"}},
	OpFieldPresent: {allowed: []string{"op", "path"}, required: []string{"op", "path"}},
	OpFieldEquals:  {allowed: []string{"op", "path", "value"}, required: []string{"op", "path", "value"}},
	OpStatusIn:     {allowed: []string{"op", "set"}, required: []string{"op", "set"}},
}

// predicateDecoder decodes one guard and counts its nodes.
type predicateDecoder struct{ nodes int }

func (d *predicateDecoder) decode(n *jsonNode, depth int) (Predicate, error) {
	if depth > MaxPredicateDepth {
		return Predicate{}, planError(CodeBudget, n.path, "predicate depth exceeds the budget of %d", MaxPredicateDepth)
	}
	if d.nodes++; d.nodes > MaxPredicateNodes {
		return Predicate{}, planError(CodeBudget, n.path, "predicate exceeds the budget of %d nodes", MaxPredicateNodes)
	}
	if err := expectKind(n, jsonObject, "a predicate object"); err != nil {
		return Predicate{}, err
	}
	opNode := n.member("op")
	if opNode == nil {
		return Predicate{}, planError(CodeMissingMember, pointer(n.path, "op"), "predicate requires member \"op\"")
	}
	opText, err := str(opNode)
	if err != nil {
		return Predicate{}, err
	}
	op := PredicateOp(opText)
	shape, ok := predicateShapes[op]
	if !ok {
		return Predicate{}, planError(CodeUnsupported, opNode.path, "predicate op %q is outside the V1 subset", opText)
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
			return Predicate{}, planError(CodeInvalidValue, args.path, "%s requires at least one argument", opText)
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
	case OpFieldPresent, OpFieldEquals:
		if p.Path, err = fieldPath(m["path"]); err != nil {
			return Predicate{}, err
		}
		if op == OpFieldEquals {
			value, err := literal(m["value"])
			if err != nil {
				return Predicate{}, err
			}
			p.Value = value.raw()
		}
	case OpStatusIn:
		if p.Set, err = identifier(m["set"]); err != nil {
			return Predicate{}, err
		}
	}
	return p, nil
}

func fieldPath(n *jsonNode) (string, error) {
	path, err := str(n)
	if err != nil {
		return "", err
	}
	key, ok := strings.CutPrefix(path, fieldPathPrefix)
	if !ok {
		return "", planError(CodeUnsupported, n.path, "predicate path %q is outside the V1 subset; use fields.<key>", path)
	}
	if !ValidIdentifier(key) {
		return "", planError(CodeInvalidValue, n.path, "field key %q in predicate path is not a canonical identifier", key)
	}
	return path, nil
}

// predicateLinker links guard predicates in the contexts of their consumers.
// A status_in node resolves its set once; every other consuming workflow must
// resolve it to the same statuses.
type predicateLinker struct {
	resolvedBy map[*Predicate]string
}

// link checks p, authored at path, for action in workflow w. When t is
// non-nil it also checks field operands against that bound subject type.
func (l *predicateLinker) link(p *Predicate, path string, w Workflow, action string, t *Type) error {
	switch p.Op {
	case OpAllOf, OpAnyOf:
		for i := range p.Args {
			if err := l.link(&p.Args[i], pointer(path, "args", strconv.Itoa(i)), w, action, t); err != nil {
				return err
			}
		}
	case OpNot:
		return l.link(p.Arg, pointer(path, "arg"), w, action, t)
	case OpFieldPresent, OpFieldEquals:
		if t == nil {
			return nil
		}
		key := strings.TrimPrefix(p.Path, fieldPathPrefix)
		field, ok := t.Fields[key]
		if !ok {
			return planError(CodeUnknownReference, pointer(path, "path"), "field %q is not declared by type %q, which binds workflow %q of action %q", key, t.Key, w.Key, action)
		}
		if p.Op == OpFieldEquals {
			if _, ok := fieldScalar(field, decodeRaw(p.Value)); !ok {
				return planError(CodeInvalidValue, pointer(path, "value"), "value %s is not a valid %s value of field %q of type %q", p.Value, field.Kind, key, t.Key)
			}
		}
	case OpStatusIn:
		set, ok := w.StateSets[p.Set]
		if !ok {
			return planError(CodeUnknownReference, pointer(path, "set"), "state set %q is not declared by workflow %q of action %q", p.Set, w.Key, action)
		}
		if prior, done := l.resolvedBy[p]; done {
			if !equalStrings(p.Statuses, set) {
				return planError(CodeInvalidValue, pointer(path, "set"), "state set %q resolves to different statuses in workflows %q and %q", p.Set, prior, w.Key)
			}
			return nil
		}
		p.Statuses = append([]string{}, set...)
		l.resolvedBy[p] = w.Key
	}
	return nil
}

// Truth is a three-valued predicate result. The zero value is Unknown, so an
// unevaluated result never admits a guarded action.
type Truth uint8

const (
	Unknown Truth = iota
	False
	True
)

func (t Truth) String() string {
	switch t {
	case True:
		return "true"
	case False:
		return "false"
	default:
		return "unknown"
	}
}

// Row is the stored record a row-local predicate observes: its workflow
// status and its typed field values. Numbers are json.Number values; an
// explicit nil is a present null.
type Row struct {
	Status string
	Fields map[string]any
}

// EvalPredicate evaluates a linked row-local predicate for a row of type
// typeKey. field_present is True iff the key exists in row.Fields, including
// an explicit null. field_equals compares typed values exactly (integers as
// mathematical integers); an absent field compares its typed default and is
// Unknown without one; a present value of another type or null is False.
// status_in is True iff row.Status is in the compiled Statuses. all_of is
// True if every argument is True and False if any is False; any_of is True if
// any argument is True and False if every one is False; both are otherwise
// Unknown. not swaps True and False and keeps Unknown. A predicate that is
// not linked to the type (an undeclared field, an invalid operand or a state
// set the type's workflow does not resolve to Statuses) is an error, not a
// truth value.
func (c *Catalog) EvalPredicate(typeKey string, p Predicate, row Row) (Truth, error) {
	t, ok := c.Type(typeKey)
	if !ok {
		return Unknown, fmt.Errorf("edition2: type %q is not declared", typeKey)
	}
	w, ok := c.Workflows[t.Workflow]
	if !ok {
		return Unknown, fmt.Errorf("edition2: workflow %q of type %q is not declared", t.Workflow, typeKey)
	}
	return evaluate(t, w, p, row, 1)
}

func evaluate(t Type, w Workflow, p Predicate, row Row, depth int) (Truth, error) {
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
			value, err := evaluate(t, w, arg, row, depth+1)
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
		value, err := evaluate(t, w, *p.Arg, row, depth+1)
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
	case OpFieldPresent, OpFieldEquals:
		key, _ := strings.CutPrefix(p.Path, fieldPathPrefix)
		field, ok := t.Fields[key]
		if !ok || !strings.HasPrefix(p.Path, fieldPathPrefix) {
			return Unknown, fmt.Errorf("edition2: path %q is not a declared field of type %q", p.Path, t.Key)
		}
		value, present := row.Fields[key]
		if p.Op == OpFieldPresent {
			return truth(present), nil
		}
		operand, ok := fieldScalar(field, decodeRaw(p.Value))
		if !ok {
			return Unknown, fmt.Errorf("edition2: operand %s is not a valid value of field %q of type %q", p.Value, key, t.Key)
		}
		if !present {
			if field.Default == nil {
				return Unknown, nil
			}
			value = decodeRaw(field.Default)
		}
		stored, ok := fieldScalar(field, value)
		return truth(ok && stored == operand), nil
	case OpStatusIn:
		set, ok := w.StateSets[p.Set]
		if !ok || !equalStrings(set, p.Statuses) {
			return Unknown, fmt.Errorf("edition2: status_in set %q is not linked to workflow %q", p.Set, w.Key)
		}
		return truth(contains(p.Statuses, row.Status)), nil
	default:
		return Unknown, fmt.Errorf("edition2: predicate op %q is not supported", p.Op)
	}
}

func truth(value bool) Truth {
	if value {
		return True
	}
	return False
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
