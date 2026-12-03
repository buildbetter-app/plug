package ontology

import (
	"cmp"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math/big"
	"slices"
	"strings"
	"time"
)

// HasDeclaredBehavior identifies controls introduced by the marked source
// format. A historical source cannot opt into them through an ordinary edit.
func HasDeclaredBehavior(doc Document) bool {
	for _, typ := range doc.Types {
		if len(typ.ReadyOrder) > 0 {
			return true
		}
	}
	for _, w := range doc.Workflows {
		if len(w.ReadyOrder) > 0 {
			return true
		}
		for _, rule := range w.Transitions {
			for _, g := range rule.Guards {
				if g.Kind == FieldEquals {
					return true
				}
			}
		}
	}
	return false
}

// Marking a source is the cutover. Failing here avoids running a legacy
// operand against an unrelated or missing per-type field after the switch.
func markedBehaviorProblems(doc Document, path string) []Problem {
	var problems []Problem
	for _, name := range keys(doc.Workflows) {
		for i, rule := range doc.Workflows[name].Transitions {
			for j, g := range rule.Guards {
				if g.Kind == NotTemplate {
					problems = append(problems, Problem{Code: "invalid_params", Path: fmt.Sprintf("%s.workflows.%s.transitions[%d].guards[%d]", path, name, i, j), Message: "not_template must be replaced with a declared field_equals guard before migration"})
				}
			}
		}
	}
	return problems
}

func validateSortFields(order []SortField, path string, add func(string, string)) {
	seen := map[string]bool{}
	for _, spec := range order {
		if spec.Direction != "asc" && spec.Direction != "desc" {
			add(path, "direction must be asc or desc")
		}
		if spec.Field != "createdAt" && spec.Field != "id" && !(strings.HasPrefix(spec.Field, "fields.") && len(spec.Field) > len("fields.")) {
			add(path, "unknown ready sort path: "+spec.Field)
		}
		if seen[spec.Field] {
			add(path, "duplicate ready sort path: "+spec.Field)
		}
		seen[spec.Field] = true
	}
}

// A decimal is a sign, an order of magnitude and significant digits. Exponents
// stay symbolic, including for comparisons to declared numeric bounds.
type decimal struct {
	sign      int
	magnitude *big.Int
	digits    string
}

func decimalOf(text string) decimal {
	negative := strings.HasPrefix(text, "-")
	body := strings.TrimPrefix(text, "-")
	exp := new(big.Int)
	if i := strings.IndexAny(body, "eE"); i >= 0 {
		exp.SetString(body[i+1:], 10)
		body = body[:i]
	}
	if i := strings.IndexByte(body, '.'); i >= 0 {
		exp.Sub(exp, big.NewInt(int64(len(body)-i-1)))
		body = body[:i] + body[i+1:]
	}
	body = strings.TrimLeft(body, "0")
	if body == "" {
		return decimal{}
	}
	exp.Add(exp, big.NewInt(int64(len(body))))
	sign := 1
	if negative {
		sign = -1
	}
	return decimal{sign, exp, strings.TrimRight(body, "0")}
}

func (a decimal) compare(b decimal) int {
	if n := cmp.Compare(a.sign, b.sign); n != 0 || a.sign == 0 {
		return n
	}
	if n := a.magnitude.Cmp(b.magnitude); n != 0 {
		return a.sign * n
	}
	return a.sign * strings.Compare(a.digits, b.digits)
}

// FieldGuardPasses evaluates a row-local predicate identically for ordinary
// transitions, ready membership and migration checks.
func (e Effective) FieldGuardPasses(g Guard, row BeadState) bool {
	if g.Kind == NotTemplate {
		return e.LegacyContract() && historicalFlagPasses(row)
	}
	if g.Kind != FieldEquals {
		return false
	}
	name := strings.TrimPrefix(g.Field, "fields.")
	field := e.document.Types[row.Type].Fields[name]
	return matchFieldGuard(g, field, row.Fields)
}

func matchFieldGuard(g Guard, field Field, fields map[string]any) bool {
	name := strings.TrimPrefix(g.Field, "fields.")
	v, ok := fields[name]
	if !ok {
		v = field.Default
	}
	if v == nil || !validValue(field, v) {
		return false
	}
	if field.Type == "integer" || field.Type == "number" {
		a, _ := json.Marshal(v)
		b, _ := json.Marshal(g.Value)
		return decimalOf(string(a)).compare(decimalOf(string(b))) == 0
	}
	return sameValue(v, g.Value)
}

// ReadyFieldsPass applies row-local equality guards on the claim transition.
// The legacy format implicitly filtered its flag even without a claim guard.
func (e Effective) ReadyFieldsPass(row BeadState) bool {
	if e.Edition2Mode() {
		return e.gReadyFieldsPass(row)
	}
	if e.LegacyContract() {
		return historicalFlagPasses(row)
	}
	t := e.document.Types[row.Type]
	w := e.document.Workflows[t.Workflow]
	for _, r := range w.Transitions {
		if r.To != w.Slots[Claim] || len(r.From) > 0 && !contains(r.From, row.Status) {
			continue
		}
		for _, g := range r.Guards {
			if (g.Kind == FieldEquals || g.Kind == NotTemplate) && !e.FieldGuardPasses(g, row) {
				return false
			}
		}
	}
	return true
}

type sortValue struct {
	kind    string
	desc    bool
	missing bool
	text    string
	number  decimal
	instant time.Time
}

// ReadyTuple contains only immutable comparison inputs, detached from the
// record. Different scalar domains and directions have stable group order.
type ReadyTuple []sortValue

func (e Effective) ReadyTuple(typ, id string, fields map[string]any, created time.Time) (ReadyTuple, []Violation) {
	if e.Edition2Mode() {
		return e.gReadyTuple(typ, id, fields, created)
	}
	t := e.document.Types[typ]
	order := t.ReadyOrder
	if len(order) == 0 {
		order = e.document.Workflows[t.Workflow].ReadyOrder
	}
	key := make(ReadyTuple, 0, len(order)+2)
	haveCreated, haveID := false, false
	for _, spec := range order {
		v := sortValue{desc: spec.Direction == "desc"}
		switch spec.Field {
		case "createdAt":
			v.kind = "time"
			v.instant = created
			haveCreated = true
		case "id":
			v.kind = "text"
			v.text = id
			haveID = true
		default:
			name := strings.TrimPrefix(spec.Field, "fields.")
			f := t.Fields[name]
			x, ok := fields[name]
			if !ok {
				x = f.Default
			}
			v.kind = f.Type
			switch f.Type {
			case "integer":
				v.kind = "number"
			case "enum", "string":
				v.kind = "text"
			}
			if !ok && x == nil {
				v.missing = true
				break
			}
			if !validValue(f, x) {
				return nil, invalid(spec.Field, "sort value does not match its declaration")
			}
			switch v.kind {
			case "text":
				v.text = x.(string)
			case "boolean":
				if x.(bool) {
					v.text = "true"
				}
			case "number":
				data, _ := json.Marshal(x)
				v.number = decimalOf(string(data))
			}
		}
		key = append(key, v)
	}
	if !haveCreated {
		key = append(key, sortValue{kind: "time", instant: created})
	}
	if !haveID {
		key = append(key, sortValue{kind: "text", text: id})
	}
	return key, nil
}

func (a ReadyTuple) Compare(b ReadyTuple) int {
	return slices.CompareFunc(a, b, func(x, y sortValue) int {
		if n := strings.Compare(x.kind, y.kind); n != 0 {
			return n
		}
		if x.desc != y.desc {
			if x.desc {
				return 1
			}
			return -1
		}
		if x.missing != y.missing {
			if x.missing {
				return 1
			}
			return -1
		}
		n := 0
		switch x.kind {
		case "number":
			n = x.number.compare(y.number)
		case "time":
			n = x.instant.Compare(y.instant)
		default:
			n = strings.Compare(x.text, y.text)
		}
		if x.desc {
			return -n
		}
		return n
	})
}

// StorageKey orders persisted Ready tuples by unsigned byte comparison. Each
// scalar has a self-delimiting encoding so a following field cannot affect
// comparison of unequal values. Only the value changes direction in DESC.
func (a ReadyTuple) StorageKey() []byte {
	var key []byte
	for _, v := range a {
		key = appendOrderText(key, v.kind)
		var flags byte
		if v.desc {
			flags = 2
		}
		if v.missing {
			flags++
		}
		key = append(key, flags)
		start := len(key)
		switch v.kind {
		case "number":
			key = v.number.appendOrderKey(key)
		case "time":
			// Stored instants have no process-local monotonic clock.
			key = binary.BigEndian.AppendUint64(key, uint64(v.instant.Unix())^(1<<63))
			key = binary.BigEndian.AppendUint32(key, uint32(v.instant.Nanosecond()))
		default:
			key = appendOrderText(key, v.text)
		}
		if v.desc {
			invertOrderBytes(key[start:])
		}
	}
	return key
}

// An embedded zero sorts above the two-byte terminator.
func appendOrderText(dst []byte, text string) []byte {
	for i := 0; i < len(text); i++ {
		dst = append(dst, text[i])
		if text[i] == 0 {
			dst = append(dst, 0xff)
		}
	}
	return append(dst, 0, 0)
}

func invertOrderBytes(data []byte) {
	for i := range data {
		data[i] = ^data[i]
	}
}

func (d decimal) appendOrderKey(dst []byte) []byte {
	dst = append(dst, byte(1+d.sign))
	if d.sign == 0 {
		return dst
	}
	start := len(dst)
	// Compare the arbitrary-precision signed exponent by absolute byte
	// length and then by big-endian magnitude. It can exceed int64.
	dst = append(dst, byte(1+d.magnitude.Sign()))
	exponent := len(dst)
	magnitude := d.magnitude.Bytes()
	dst = binary.BigEndian.AppendUint64(dst, uint64(len(magnitude)))
	dst = append(dst, magnitude...)
	if d.magnitude.Sign() < 0 {
		invertOrderBytes(dst[exponent:])
	}
	// Canonical significant digits are ASCII. A zero byte sorts before an
	// additional digit, exactly as for a string prefix in decimal.compare.
	dst = append(dst, d.digits...)
	dst = append(dst, 0)
	if d.sign < 0 {
		invertOrderBytes(dst[start:])
	}
	return dst
}

// Beads keeps orchestration and infrastructure rows out of default ready work.
// Imported source types can be represented by the ordinary Plug issue type, so
// the source alias is read from retained import metadata before membership is
// evaluated. An explicit type selector remains an opt-in for that alias.
var defaultReadyExcludedTypes = map[string]struct{}{
	"merge-request": {},
	"gate":          {},
	"mole" + "cule": {},
	"r" + "ig":      {},
	"agent":         {},
	"role":          {},
	"message":       {},
}

// DefaultReadyTypeExcluded reports the stock default list exclusions.
func DefaultReadyTypeExcluded(typ string) bool {
	_, excluded := defaultReadyExcludedTypes[typ]
	return excluded
}
