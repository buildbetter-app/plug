package v1host

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"
)

// Redacted replaces every redacted value in evidence.
const Redacted = "<redacted>"

// DefaultCredentialFields returns the JSON member names whose string values
// are always redacted, matched case-insensitively. The slice is fresh on
// every call. statusSecret is the stop-status capability of identity.stop
// (the fence owner returns a stop's status to whoever holds it).
func DefaultCredentialFields() []string {
	return []string{
		"token", "accessToken", "refreshToken", "apiKey", "authorization", "bearer",
		"dsn", "databaseUrl", "password", "secret", "clientSecret", "statusSecret", "privateKey", "seed",
	}
}

// CredentialFieldSuffixes returns the name endings that make any JSON member
// a credential member, matched case-insensitively after a prefix of letters,
// digits, "_" and "-": a member named statusSecret, status_secret, stopSecret,
// sessionToken or adminPassword is redacted without being listed. The slice
// is fresh on every call.
func CredentialFieldSuffixes() []string {
	return []string{"secret", "token", "password"}
}

// Rule patterns. Compiled regular expressions are immutable.
var (
	// urlRule matches a connection URL to the end of its text token or JSON
	// string. The scheme separator may be JSON-escaped (:\/\/). It continues
	// across \uXXXX and \/ escapes, so a JSON-escaped DSN is covered whole,
	// and stops at an escaped quote or backslash, so redacting inside a JSON
	// string keeps the document valid.
	urlRule = regexp.MustCompile(`(?i)(?:postgres(?:ql)?|sqlite|mysql|file):(?://|\\/\\/)(?:[^"\s\\]|\\u[0-9a-fA-F]{4}|\\/)+`)
	// apiKeyRule matches a Plug API key (plg_k_<key id>_<secret>), issued or
	// not, including a truncated secret part.
	apiKeyRule = regexp.MustCompile(`plg_k_[0-9a-f]{32}_[A-Za-z0-9_-]*`)
	// bearerRule matches a bearer credential after its scheme word.
	bearerRule = regexp.MustCompile(`(?i)(bearer[ \t]+)([A-Za-z0-9._~+/=-]+)`)

	fieldNamePattern   = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]*$`)
	secretLabelPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9:._/-]*$`)
)

// compileFieldRule matches "<field>": "<string>" for any listed field and
// for any member name ending in a CredentialFieldSuffixes entry. The groups
// are the field name as written, the separator and the quoted value. Only
// string values are matched: a credential in Plug's protocol is a string,
// and an object or number cannot be cut out of a document by a regular
// expression without parsing it.
func compileFieldRule(fields []string) *regexp.Regexp {
	names := make([]string, 0, len(fields)+1)
	for _, f := range fields {
		names = append(names, regexp.QuoteMeta(f))
	}
	suffixes := CredentialFieldSuffixes()
	for i, s := range suffixes {
		suffixes[i] = regexp.QuoteMeta(s)
	}
	names = append(names, `[A-Za-z0-9_-]*(?:`+strings.Join(suffixes, "|")+`)`)
	return regexp.MustCompile(`(?i)"(` + strings.Join(names, "|") + `)"(\s*:\s*)("(?:[^"\\]|\\.)*")`)
}

// RedactionMatch is one replaced value: the rule that replaced it and the
// SHA-256 of the exact bytes it replaced. The value itself is never kept.
type RedactionMatch struct {
	Rule           string `json:"rule"`
	OriginalSHA256 string `json:"original_sha256"`
}

// Redaction is the outcome of redacting one byte string. Rules lists the
// distinct rules that fired, in first-fired order: field:<name>,
// literal:<label>, api-key, bearer or url. Matches lists every replaced
// value. OriginalSHA256 and RedactedSHA256 hash the whole input and output.
type Redaction struct {
	Redacted       []byte           `json:"-"`
	Rules          []string         `json:"rules"`
	Matches        []RedactionMatch `json:"matches"`
	OriginalSHA256 string           `json:"original_sha256"`
	RedactedSHA256 string           `json:"redacted_sha256"`
}

// Changed reports whether anything was replaced.
func (x Redaction) Changed() bool { return len(x.Matches) != 0 }

// Redactor removes credential material from evidence bytes. It applies, in
// order:
//
//  1. field rule: the string value of every credential-named JSON member
//     (DefaultCredentialFields, extended with AddField, and any name ending
//     in a CredentialFieldSuffixes entry);
//  2. literal rule: every registered secret (AddSecret), wherever it
//     occurs, raw or in its JSON-escaped forms;
//  3. api-key rule: any Plug API key, registered or not;
//  4. bearer rule: the credential after a "Bearer" scheme word;
//  5. url rule: any postgres, postgresql, sqlite, mysql or file URL.
//
// Every replaced value becomes Redacted. Assertions always use the
// in-memory originals; only evidence holds redacted bytes. A Redactor is
// safe for concurrent use.
type Redactor struct {
	mu      sync.RWMutex
	fields  []string
	fieldRE *regexp.Regexp
	secrets []literalSecret
}

type literalSecret struct {
	label    string
	value    []byte
	variants [][]byte // raw and JSON-escaped spellings, distinct
}

// NewRedactor returns a redactor with the default credential fields and no
// literal secrets.
func NewRedactor() *Redactor {
	fields := DefaultCredentialFields()
	return &Redactor{fields: fields, fieldRE: compileFieldRule(fields)}
}

// AddField adds a credential member name (letters, digits, "_" and "-",
// starting with a letter). Names are case-insensitive; a known name is a
// no-op.
func (r *Redactor) AddField(name string) error {
	if !fieldNamePattern.MatchString(name) {
		return fmt.Errorf("v1host: invalid credential field name %q", name)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if slices.ContainsFunc(r.fields, func(f string) bool { return strings.EqualFold(f, name) }) {
		return nil
	}
	r.fields = append(r.fields, name)
	r.fieldRE = compileFieldRule(r.fields)
	return nil
}

// Fields returns the credential member names, defaults first.
func (r *Redactor) Fields() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return slices.Clone(r.fields)
}

// AddSecret registers a literal secret under a non-secret label (letters,
// digits and ":._/-"). The value is replaced wherever it occurs, raw or
// JSON-escaped, and ScanSecrets reports any copy that reaches evidence. A
// value registered before keeps its first label.
func (r *Redactor) AddSecret(label string, value []byte) error {
	if !secretLabelPattern.MatchString(label) {
		return errors.New("v1host: a secret label must be non-empty letters, digits and \":._/-\"")
	}
	if len(value) == 0 {
		return errors.New("v1host: an empty secret cannot be registered")
	}
	if bytes.Contains([]byte(label), value) {
		return errors.New("v1host: a secret label must not contain the secret")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, s := range r.secrets {
		if bytes.Equal(s.value, value) {
			return nil
		}
	}
	r.secrets = append(r.secrets, literalSecret{label: label, value: bytes.Clone(value), variants: literalVariants(value)})
	return nil
}

// secretCount reports how many literal secrets are registered.
func (r *Redactor) secretCount() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.secrets)
}

// snapshot returns the current field rule and a copy of the literals.
func (r *Redactor) snapshot() (*regexp.Regexp, []literalSecret) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.fieldRE, slices.Clone(r.secrets)
}

// literalVariants returns the raw value and its JSON string spellings
// (without quotes), with and without HTML escaping, distinct.
func literalVariants(value []byte) [][]byte {
	out := [][]byte{bytes.Clone(value)}
	for _, escapeHTML := range []bool{true, false} {
		var b bytes.Buffer
		enc := json.NewEncoder(&b)
		enc.SetEscapeHTML(escapeHTML)
		if err := enc.Encode(string(value)); err != nil {
			continue
		}
		quoted := bytes.TrimSuffix(b.Bytes(), []byte("\n"))
		if len(quoted) < 2 {
			continue
		}
		variant := bytes.Clone(quoted[1 : len(quoted)-1])
		if !slices.ContainsFunc(out, func(v []byte) bool { return bytes.Equal(v, variant) }) {
			out = append(out, variant)
		}
	}
	return out
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// Redact returns original with every rule applied. original is not
// modified.
func (r *Redactor) Redact(original []byte) Redaction {
	fieldRE, secrets := r.snapshot()
	var matches []RedactionMatch
	out := bytes.Clone(original)
	out = redactFields(fieldRE, out, &matches)
	out = redactLiterals(secrets, out, &matches)
	out = redactPattern(apiKeyRule, "api-key", 0, out, &matches)
	out = redactPattern(bearerRule, "bearer", 2, out, &matches)
	out = redactPattern(urlRule, "url", 0, out, &matches)
	x := Redaction{Redacted: out, Matches: matches, OriginalSHA256: sha256Hex(original), RedactedSHA256: sha256Hex(out)}
	for _, m := range matches {
		if !slices.Contains(x.Rules, m.Rule) {
			x.Rules = append(x.Rules, m.Rule)
		}
	}
	return x
}

// redactFields replaces the quoted value of every credential member that is
// not already the placeholder.
func redactFields(re *regexp.Regexp, in []byte, matches *[]RedactionMatch) []byte {
	idx := re.FindAllSubmatchIndex(in, -1)
	if len(idx) == 0 {
		return in
	}
	var out bytes.Buffer
	last := 0
	for _, m := range idx {
		value := in[m[6]:m[7]]
		if string(value) == `"`+Redacted+`"` {
			continue
		}
		out.Write(in[last:m[6]])
		out.WriteString(`"` + Redacted + `"`)
		last = m[7]
		*matches = append(*matches, RedactionMatch{Rule: "field:" + string(in[m[2]:m[3]]), OriginalSHA256: sha256Hex(value[1 : len(value)-1])})
	}
	out.Write(in[last:])
	return out.Bytes()
}

// redactLiterals replaces every spelling of every registered secret,
// longest spelling first, so a secret that contains another is removed
// whole.
func redactLiterals(secrets []literalSecret, in []byte, matches *[]RedactionMatch) []byte {
	type spelling struct {
		label string
		value []byte
	}
	var all []spelling
	for _, s := range secrets {
		for _, v := range s.variants {
			all = append(all, spelling{s.label, v})
		}
	}
	slices.SortStableFunc(all, func(a, b spelling) int { return cmp.Compare(len(b.value), len(a.value)) })
	for _, s := range all {
		n := bytes.Count(in, s.value)
		if n == 0 {
			continue
		}
		for range n {
			*matches = append(*matches, RedactionMatch{Rule: "literal:" + s.label, OriginalSHA256: sha256Hex(s.value)})
		}
		in = bytes.ReplaceAll(in, s.value, []byte(Redacted))
	}
	return in
}

// redactPattern replaces group (0 for the whole match) of every match of re.
func redactPattern(re *regexp.Regexp, rule string, group int, in []byte, matches *[]RedactionMatch) []byte {
	idx := re.FindAllSubmatchIndex(in, -1)
	if len(idx) == 0 {
		return in
	}
	var out bytes.Buffer
	last := 0
	for _, m := range idx {
		start, end := m[2*group], m[2*group+1]
		out.Write(in[last:start])
		out.WriteString(Redacted)
		last = end
		*matches = append(*matches, RedactionMatch{Rule: rule, OriginalSHA256: sha256Hex(in[start:end])})
	}
	out.Write(in[last:])
	return out.Bytes()
}
