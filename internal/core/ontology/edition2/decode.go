package edition2

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/buildbetter-app/plugs/internal/core/model"
)

// Compiler budgets of the provisional V1 compiler. A refusal names the
// exceeded budget and the path where it was exceeded.
const (
	// MaxDocumentBytes bounds the encoded document, inclusive.
	MaxDocumentBytes = 65536
	// MaxDocumentDepth bounds nested JSON containers; the document object is
	// depth 1.
	MaxDocumentDepth = 24
	// MaxPredicateDepth bounds nested predicates; a guard's root is depth 1.
	MaxPredicateDepth = 8
	// MaxPredicateNodes bounds the predicate nodes of one guard.
	MaxPredicateNodes = 64
	// MaxPolicyLeaves bounds the success and failure leaves of one policy.
	MaxPolicyLeaves = 32
	// MaxLeafMin bounds a leaf's distinct counted keys.
	MaxLeafMin = 5000
	// MaxIdentifierBytes bounds a canonical identifier.
	MaxIdentifierBytes = 64
)

// ValidIdentifier reports whether key is a canonical V1 identifier: lowercase
// ASCII letters, digits and underscore, starting with a letter, at most
// MaxIdentifierBytes bytes. Every definition key and every reference to one
// uses this grammar.
func ValidIdentifier(key string) bool {
	if key == "" || len(key) > MaxIdentifierBytes || key[0] < 'a' || key[0] > 'z' {
		return false
	}
	for i := 1; i < len(key); i++ {
		c := key[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_') {
			return false
		}
	}
	return true
}

func planError(code, path, format string, args ...any) *PlanError {
	return &PlanError{Code: code, Path: path, Message: fmt.Sprintf(format, args...)}
}

type jsonKind uint8

const (
	jsonNull jsonKind = iota
	jsonBool
	jsonNumber
	jsonString
	jsonArray
	jsonObject
)

// jsonNode is one strictly parsed JSON value. Object members keep document
// order with unescaped, unique names; numbers keep their exact literal so no
// value passes through float64. A node records only its parent and its own
// member name or item index, never its full path: paths are built on demand
// by path, so parsing stays linear in the document size however long the
// member names above a value are.
type jsonNode struct {
	kind    jsonKind
	parent  *jsonNode // the enclosing container; nil for the document
	name    string    // the member name, when parent is an object
	index   int       // the item index, when parent is an array
	boolean bool
	text    string
	members []jsonMember
	items   []*jsonNode
}

type jsonMember struct {
	name  string
	value *jsonNode
}

// path returns the JSON pointer of n, for example "/types/release/colour".
// Only refusals and the few bounded definitions that report one call it.
func (n *jsonNode) path() string {
	if n.parent == nil {
		return ""
	}
	if n.parent.kind == jsonArray {
		return pointer(n.parent.path(), strconv.Itoa(n.index))
	}
	return pointer(n.parent.path(), n.name)
}

func (n *jsonNode) member(name string) *jsonNode {
	for _, m := range n.members {
		if m.name == name {
			return m.value
		}
	}
	return nil
}

var pointerEscaper = strings.NewReplacer("~", "~0", "/", "~1")

// pointer appends JSON-pointer reference tokens to a path.
func pointer(path string, tokens ...string) string {
	for _, token := range tokens {
		path += "/" + pointerEscaper.Replace(token)
	}
	return path
}

// parseDocument decodes exactly one JSON value followed only by whitespace.
// It refuses invalid UTF-8, lone surrogate escapes, control characters in
// strings, duplicate member names after unescaping, and documents beyond the
// byte and depth budgets.
func parseDocument(data []byte) (*jsonNode, error) {
	if len(data) > MaxDocumentBytes {
		return nil, planError(CodeBudget, "", "document is %d bytes; the byte budget is %d", len(data), MaxDocumentBytes)
	}
	p := &jsonParser{data: data}
	p.space()
	if p.pos == len(p.data) {
		return nil, planError(CodeSyntax, "", "the document is empty")
	}
	root := &jsonNode{}
	if err := p.value(root, 0); err != nil {
		return nil, err
	}
	p.space()
	if p.pos != len(p.data) {
		return nil, planError(CodeSyntax, "", "trailing data at byte %d after the document", p.pos)
	}
	return root, nil
}

type jsonParser struct {
	data []byte
	pos  int
}

func (p *jsonParser) peek() byte {
	if p.pos < len(p.data) {
		return p.data[p.pos]
	}
	return 0
}

func (p *jsonParser) space() {
	for p.pos < len(p.data) {
		switch p.data[p.pos] {
		case ' ', '\t', '\n', '\r':
			p.pos++
		default:
			return
		}
	}
}

func (p *jsonParser) syntax(n *jsonNode, format string, args ...any) error {
	return planError(CodeSyntax, n.path(), "byte %d: %s", p.pos, fmt.Sprintf(format, args...))
}

// value parses the value of n, whose parent link is already set; depth
// counts its enclosing containers.
func (p *jsonParser) value(n *jsonNode, depth int) error {
	switch c := p.peek(); {
	case c == '{' || c == '[':
		if depth+1 > MaxDocumentDepth {
			return planError(CodeBudget, n.path(), "nesting depth exceeds the budget of %d", MaxDocumentDepth)
		}
		if c == '{' {
			return p.object(n, depth+1)
		}
		return p.array(n, depth+1)
	case c == '"':
		text, err := p.str(n)
		if err != nil {
			return err
		}
		n.kind, n.text = jsonString, text
		return nil
	case c == '-' || c >= '0' && c <= '9':
		text, ok := p.number()
		if !ok {
			return p.syntax(n, "invalid number")
		}
		n.kind, n.text = jsonNumber, text
		return nil
	case c == 't' || c == 'f' || c == 'n':
		for _, word := range []string{"true", "false", "null"} {
			if bytes.HasPrefix(p.data[p.pos:], []byte(word)) {
				p.pos += len(word)
				if word == "null" {
					n.kind = jsonNull
				} else {
					n.kind, n.boolean = jsonBool, word == "true"
				}
				return nil
			}
		}
		return p.syntax(n, "invalid literal")
	case p.pos >= len(p.data):
		return p.syntax(n, "unexpected end of document")
	default:
		return p.syntax(n, "unexpected byte %q", c)
	}
}

func (p *jsonParser) object(n *jsonNode, depth int) error {
	n.kind = jsonObject
	p.pos++
	p.space()
	if p.peek() == '}' {
		p.pos++
		return nil
	}
	seen := map[string]bool{}
	for {
		p.space()
		if p.peek() != '"' {
			return p.syntax(n, "expected a member name")
		}
		name, err := p.str(n)
		if err != nil {
			return err
		}
		member := &jsonNode{parent: n, name: name}
		if seen[name] {
			return planError(CodeDuplicateMember, member.path(), "member %q appears more than once", name)
		}
		seen[name] = true
		p.space()
		if p.peek() != ':' {
			return p.syntax(member, "expected ':'")
		}
		p.pos++
		p.space()
		if err := p.value(member, depth); err != nil {
			return err
		}
		n.members = append(n.members, jsonMember{name: name, value: member})
		p.space()
		switch p.peek() {
		case ',':
			p.pos++
		case '}':
			p.pos++
			return nil
		default:
			return p.syntax(n, "expected ',' or '}'")
		}
	}
}

func (p *jsonParser) array(n *jsonNode, depth int) error {
	n.kind = jsonArray
	p.pos++
	p.space()
	if p.peek() == ']' {
		p.pos++
		return nil
	}
	for {
		p.space()
		item := &jsonNode{parent: n, index: len(n.items)}
		if err := p.value(item, depth); err != nil {
			return err
		}
		n.items = append(n.items, item)
		p.space()
		switch p.peek() {
		case ',':
			p.pos++
		case ']':
			p.pos++
			return nil
		default:
			return p.syntax(n, "expected ',' or ']'")
		}
	}
}

// str decodes one string token inside n: the string value itself or a
// member name of the object n. Only Unicode scalar values are admitted:
// invalid UTF-8 and unpaired surrogate escapes refuse.
func (p *jsonParser) str(n *jsonNode) (string, error) {
	p.pos++
	var out strings.Builder
	for {
		if p.pos >= len(p.data) {
			return "", p.syntax(n, "unterminated string")
		}
		c := p.data[p.pos]
		switch {
		case c == '"':
			p.pos++
			return out.String(), nil
		case c == '\\':
			r, err := p.escape(n)
			if err != nil {
				return "", err
			}
			out.WriteRune(r)
		case c < 0x20:
			return "", p.syntax(n, "control character in string")
		case c < utf8.RuneSelf:
			out.WriteByte(c)
			p.pos++
		default:
			r, size := utf8.DecodeRune(p.data[p.pos:])
			if r == utf8.RuneError && size == 1 {
				return "", p.syntax(n, "invalid UTF-8 in string")
			}
			out.Write(p.data[p.pos : p.pos+size])
			p.pos += size
		}
	}
}

func (p *jsonParser) escape(n *jsonNode) (rune, error) {
	p.pos++
	c := p.peek()
	p.pos++
	switch c {
	case '"', '\\', '/':
		return rune(c), nil
	case 'b':
		return '\b', nil
	case 'f':
		return '\f', nil
	case 'n':
		return '\n', nil
	case 'r':
		return '\r', nil
	case 't':
		return '\t', nil
	case 'u':
		r, ok := p.hex4()
		if !ok {
			return 0, p.syntax(n, "invalid \\u escape")
		}
		if !utf16.IsSurrogate(r) {
			return r, nil
		}
		if r < 0xdc00 && bytes.HasPrefix(p.data[p.pos:], []byte(`\u`)) {
			p.pos += 2
			if low, ok := p.hex4(); ok && low >= 0xdc00 && low <= 0xdfff {
				return utf16.DecodeRune(r, low), nil
			}
		}
		return 0, p.syntax(n, "unpaired surrogate escape")
	default:
		return 0, p.syntax(n, "invalid escape")
	}
}

func (p *jsonParser) hex4() (rune, bool) {
	if p.pos+4 > len(p.data) {
		return 0, false
	}
	value, err := strconv.ParseUint(string(p.data[p.pos:p.pos+4]), 16, 32)
	if err != nil {
		return 0, false
	}
	p.pos += 4
	return rune(value), true
}

// number scans one RFC 8259 number and returns its exact literal.
func (p *jsonParser) number() (string, bool) {
	start := p.pos
	digits := func() bool {
		begin := p.pos
		for c := p.peek(); c >= '0' && c <= '9'; c = p.peek() {
			p.pos++
		}
		return p.pos > begin
	}
	if p.peek() == '-' {
		p.pos++
	}
	if p.peek() == '0' {
		p.pos++
	} else if !digits() {
		return "", false
	}
	if p.peek() == '.' {
		p.pos++
		if !digits() {
			return "", false
		}
	}
	if c := p.peek(); c == 'e' || c == 'E' {
		p.pos++
		if c := p.peek(); c == '+' || c == '-' {
			p.pos++
		}
		if !digits() {
			return "", false
		}
	}
	return string(p.data[start:p.pos]), true
}

// validNumberLiteral reports whether text is exactly one RFC 8259 number.
func validNumberLiteral(text string) bool {
	p := &jsonParser{data: []byte(text)}
	_, ok := p.number()
	return ok && p.pos == len(p.data)
}

// canonicalInteger returns the canonical spelling of a JSON number that
// denotes a mathematical integer, such as 1, 1.0, 1e0 or 10e-1, without
// float64 rounding or exponent expansion. It reuses the lossless natural
// codec of the model package for the magnitude.
func canonicalInteger(number string) (string, bool) {
	if !validNumberLiteral(number) {
		return "", false
	}
	magnitude, negative := strings.CutPrefix(number, "-")
	canonical, err := model.Natural(magnitude).Canonical()
	if err != nil {
		return "", false
	}
	if negative && canonical != "0" {
		canonical = "-" + canonical
	}
	return canonical, true
}

// objectShape is the closed member set of one authored object. Members that
// are legal in plug.ontology/2 but outside the V1 subset are unsupported,
// never silently ignored. When otherUnsupported is set, every member outside
// allowed is unsupported rather than unknown: the top level of the document,
// where an unrecognized member is a section V1 does not admit.
type objectShape struct {
	allowed          []string
	required         []string
	unsupported      []string
	otherUnsupported bool
}

// read checks n against the shape and returns its members by name. Unknown
// and unsupported members refuse first, in document order, then missing
// required members in shape order.
func (s objectShape) read(n *jsonNode, what string) (map[string]*jsonNode, error) {
	if err := expectKind(n, jsonObject, "an object"); err != nil {
		return nil, err
	}
	out := make(map[string]*jsonNode, len(n.members))
	for _, m := range n.members {
		switch {
		case contains(s.allowed, m.name):
			out[m.name] = m.value
		case contains(s.unsupported, m.name):
			return nil, planError(CodeUnsupported, m.value.path(), "%s member %q is outside the V1 subset", what, m.name)
		case s.otherUnsupported:
			return nil, planError(CodeUnsupported, m.value.path(), "%s member %q is not admitted by the V1 subset", what, m.name)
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

var kindNames = map[jsonKind]string{
	jsonBool: "a boolean", jsonNumber: "a number", jsonString: "a string", jsonArray: "an array", jsonObject: "an object",
}

// expectKind refuses null everywhere: V1 has no nullable member.
func expectKind(n *jsonNode, kind jsonKind, want string) error {
	if n.kind == jsonNull {
		return planError(CodeInvalidValue, n.path(), "null is not permitted here; expected %s", want)
	}
	if n.kind != kind {
		return planError(CodeInvalidValue, n.path(), "expected %s, found %s", want, kindNames[n.kind])
	}
	return nil
}

// explicitEmpty refuses an optional member authored as an empty array (kind
// jsonArray) or an empty object (kind jsonObject) whose compiled form encodes
// exactly like the omitted member. A value of another kind is left to the
// member's own decoder.
func explicitEmpty(n *jsonNode, kind jsonKind, member string) error {
	if n.kind == kind && len(n.items) == 0 && len(n.members) == 0 {
		return erased(n, "an explicit empty "+member)
	}
	return nil
}

// erased refuses explicit presence that the compiled V1 form would erase:
// empty optional lists and maps, false optional booleans (archived,
// require_live_session, a field's required) and a field's default write
// class ordinary. Their compiled encodings equal the omitted member's, so the
// digest could not bind the presence the source states. They are legal
// plug.ontology/2 encodings that the narrower V1 codec cannot represent,
// hence unsupported rather than silently normalized. (An action's explicit
// from equal to its default expansion is a normalized definition, not erased
// presence; see decodeAction.)
func erased(n *jsonNode, what string) error {
	return planError(CodeUnsupported, n.path(), "%s is outside the V1 subset: it compiles exactly like the omitted member, so the digest cannot bind its presence; omit it", what)
}

func str(n *jsonNode) (string, error) {
	if err := expectKind(n, jsonString, "a string"); err != nil {
		return "", err
	}
	return n.text, nil
}

func nonEmptyString(n *jsonNode) (string, error) {
	text, err := str(n)
	if err == nil && text == "" {
		err = planError(CodeInvalidValue, n.path(), "expected a nonempty string")
	}
	return text, err
}

func boolean(n *jsonNode) (bool, error) {
	if err := expectKind(n, jsonBool, "a boolean"); err != nil {
		return false, err
	}
	return n.boolean, nil
}

func identifier(n *jsonNode) (string, error) {
	text, err := str(n)
	if err == nil && !ValidIdentifier(text) {
		err = planError(CodeInvalidValue, n.path(), "%q is not a canonical identifier (lowercase letter, then lowercase letters, digits or underscore; at most %d bytes)", text, MaxIdentifierBytes)
	}
	return text, err
}

// oneOf reads a string drawn from a finite set.
func oneOf(n *jsonNode, values ...string) (string, error) {
	text, err := str(n)
	if err == nil && !contains(values, text) {
		err = planError(CodeInvalidValue, n.path(), "%q is not one of %s", text, strings.Join(values, ", "))
	}
	return text, err
}

// list reads an array whose items are decoded by item and must be unique.
// The result is never nil, so an explicit empty list encodes as [].
func list(n *jsonNode, nonEmpty bool, item func(*jsonNode) (string, error)) ([]string, error) {
	if err := expectKind(n, jsonArray, "an array"); err != nil {
		return nil, err
	}
	if nonEmpty && len(n.items) == 0 {
		return nil, planError(CodeInvalidValue, n.path(), "expected a nonempty array")
	}
	out := make([]string, 0, len(n.items))
	seen := make(map[string]bool, len(n.items))
	for _, element := range n.items {
		value, err := item(element)
		if err != nil {
			return nil, err
		}
		if seen[value] {
			return nil, planError(CodeInvalidValue, element.path(), "%q appears more than once", value)
		}
		seen[value] = true
		out = append(out, value)
	}
	return out, nil
}

func identifierList(n *jsonNode, nonEmpty bool) ([]string, error) {
	return list(n, nonEmpty, identifier)
}

// definitions reads a named definition map. Keys must be canonical
// identifiers; entries are returned sorted by key so refusals do not depend
// on member order.
func definitions(n *jsonNode, what string) ([]jsonMember, error) {
	if err := expectKind(n, jsonObject, "an object"); err != nil {
		return nil, err
	}
	out := append([]jsonMember(nil), n.members...)
	sort.Slice(out, func(i, j int) bool { return out[i].name < out[j].name })
	for _, m := range out {
		if !ValidIdentifier(m.name) {
			return nil, planError(CodeInvalidValue, m.value.path(), "%s key %q is not a canonical identifier", what, m.name)
		}
	}
	return out, nil
}

// scalar is a canonical V1 literal: a boolean, a string or an integer.
type scalar struct {
	kind    jsonKind
	text    string
	boolean bool
}

func (s scalar) raw() json.RawMessage {
	switch s.kind {
	case jsonBool:
		return json.RawMessage(strconv.FormatBool(s.boolean))
	case jsonString:
		encoded, _ := json.Marshal(s.text)
		return encoded
	default:
		return json.RawMessage(s.text)
	}
}

// literal reads an authored scalar operand. Numbers must denote integers,
// the only numeric V1 field kind; compound operands are outside V1.
func literal(n *jsonNode) (scalar, error) {
	switch n.kind {
	case jsonBool:
		return scalar{kind: jsonBool, boolean: n.boolean}, nil
	case jsonString:
		return scalar{kind: jsonString, text: n.text}, nil
	case jsonNumber:
		canonical, ok := canonicalInteger(n.text)
		if !ok {
			return scalar{}, planError(CodeInvalidValue, n.path(), "numeric literal %s is not an integer", n.text)
		}
		return scalar{kind: jsonNumber, text: canonical}, nil
	case jsonNull:
		return scalar{}, planError(CodeInvalidValue, n.path(), "null is not permitted here; V1 fields are not nullable")
	default:
		return scalar{}, planError(CodeUnsupported, n.path(), "compound literals are outside the V1 subset")
	}
}

// encodeNode re-encodes a parsed subtree as compact JSON with sorted members.
func encodeNode(n *jsonNode, out *bytes.Buffer) {
	switch n.kind {
	case jsonNull:
		out.WriteString("null")
	case jsonBool:
		out.WriteString(strconv.FormatBool(n.boolean))
	case jsonNumber:
		out.WriteString(n.text)
	case jsonString:
		encoded, _ := json.Marshal(n.text)
		out.Write(encoded)
	case jsonArray:
		out.WriteByte('[')
		for i, item := range n.items {
			if i > 0 {
				out.WriteByte(',')
			}
			encodeNode(item, out)
		}
		out.WriteByte(']')
	case jsonObject:
		members := append([]jsonMember(nil), n.members...)
		sort.Slice(members, func(i, j int) bool { return members[i].name < members[j].name })
		out.WriteByte('{')
		for i, m := range members {
			if i > 0 {
				out.WriteByte(',')
			}
			encoded, _ := json.Marshal(m.name)
			out.Write(encoded)
			out.WriteByte(':')
			encodeNode(m.value, out)
		}
		out.WriteByte('}')
	}
}
