package edition2

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"maps"
	"math/big"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/buildbetter-app/plugs/internal/core/model"
)

// Additional Format-G field write refusal codes beyond V1 FieldError codes.
const (
	FieldImmutable = "immutable_field"
	FieldServer    = "server_field"
	FieldOwned     = "owned_field"
)

// FieldOption configures trusted write authority for ValidateCreateG and
// ValidateUpdateG.
type FieldOption func(*fieldAuth)

type fieldAuth struct {
	trustedServer    bool
	trustedProtected bool
	owner            string
	setBy            map[string]string
}

// WithTrustedServer permits writing WriteServer fields.
func WithTrustedServer() FieldOption {
	return func(a *fieldAuth) { a.trustedServer = true }
}

// WithTrustedProtectedWriter permits writing WriteProtected fields.
func WithTrustedProtectedWriter() FieldOption {
	return func(a *fieldAuth) { a.trustedProtected = true }
}

// WithOwner identifies the calling mutator for Owner-controlled fields.
func WithOwner(owner string) FieldOption {
	return func(a *fieldAuth) { a.owner = owner }
}

// WithSetBy maps "fields.<key>" to the mutator identity that set that field.
func WithSetBy(setBy map[string]string) FieldOption {
	return func(a *fieldAuth) { a.setBy = setBy }
}

func (a fieldAuth) permitsOwner(key, owner string) bool {
	if owner == "" {
		return true
	}
	if a.owner == owner {
		return true
	}
	if a.setBy != nil && a.setBy["fields."+key] == owner {
		return true
	}
	return false
}

// decimalG represents an exact JSON number without expanding exponents,
// matching ontology/behavior.go's symbolic decimal ordering.
type decimalG struct {
	sign      int
	magnitude *big.Int
	digits    string
}

func parseDecimalG(text string) (decimalG, bool) {
	if !validNumberLiteral(text) {
		return decimalG{}, false
	}
	negative := strings.HasPrefix(text, "-")
	body := strings.TrimPrefix(text, "-")
	exp := new(big.Int)
	if i := strings.IndexAny(body, "eE"); i >= 0 {
		if _, ok := exp.SetString(body[i+1:], 10); !ok {
			return decimalG{}, false
		}
		body = body[:i]
	}
	if i := strings.IndexByte(body, '.'); i >= 0 {
		exp.Sub(exp, big.NewInt(int64(len(body)-i-1)))
		body = body[:i] + body[i+1:]
	}
	body = strings.TrimLeft(body, "0")
	if body == "" {
		return decimalG{}, true
	}
	exp.Add(exp, big.NewInt(int64(len(body))))
	sign := 1
	if negative {
		sign = -1
	}
	return decimalG{sign: sign, magnitude: exp, digits: strings.TrimRight(body, "0")}, true
}

func (a decimalG) compare(b decimalG) int {
	if n := cmp.Compare(a.sign, b.sign); n != 0 || a.sign == 0 {
		return n
	}
	if n := a.magnitude.Cmp(b.magnitude); n != 0 {
		return a.sign * n
	}
	return a.sign * strings.Compare(a.digits, b.digits)
}

// canonicalDecimalG formats a decimalG losslessly without expanding huge
// exponents: integers inside normal range use plain digits; other values use
// normalized scientific notation so equal numbers (1.0, 1e0, 10e-1) produce
// identical bytes.
func (a decimalG) canonical() string {
	if a.sign == 0 {
		return "0"
	}
	prefix := ""
	if a.sign < 0 {
		prefix = "-"
	}
	// If exponent fits cleanly in [-6, 18] and magnitude is small, render plain.
	if a.magnitude.IsInt64() {
		mag := a.magnitude.Int64()
		dlen := int64(len(a.digits))
		if mag >= dlen && mag <= 18 {
			return prefix + a.digits + strings.Repeat("0", int(mag-dlen))
		}
		if mag > 0 && mag < dlen {
			return prefix + a.digits[:mag] + "." + a.digits[mag:]
		}
		if mag <= 0 && mag >= -6 {
			return prefix + "0." + strings.Repeat("0", int(-mag)) + a.digits
		}
	}
	exp := new(big.Int).Sub(a.magnitude, big.NewInt(1))
	mantissa := a.digits
	if len(mantissa) > 1 {
		mantissa = mantissa[:1] + "." + mantissa[1:]
	}
	return prefix + mantissa + "e" + exp.String()
}

var patternCache sync.Map // string -> *regexp.Regexp

func compileAnchoredPattern(pattern string) (*regexp.Regexp, error) {
	if len(pattern) == 0 || len(pattern) > MaxPatternBytes {
		return nil, fmt.Errorf("pattern must be 1..%d bytes", MaxPatternBytes)
	}
	if !utf8.ValidString(pattern) {
		return nil, fmt.Errorf("pattern must be valid UTF-8")
	}
	if !strings.HasPrefix(pattern, "^") || !strings.HasSuffix(pattern, "$") {
		return nil, fmt.Errorf("pattern must be anchored with ^ and $")
	}
	if cached, ok := patternCache.Load(pattern); ok {
		return cached.(*regexp.Regexp), nil
	}
	re, err := regexp.Compile(pattern)
	if err != nil {
		return nil, err
	}
	patternCache.Store(pattern, re)
	return re, nil
}

func isStrictDate(s string) bool {
	if len(s) != 10 {
		return false
	}
	for i := 0; i < 10; i++ {
		if i == 4 || i == 7 {
			if s[i] != '-' {
				return false
			}
		} else if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	t, err := time.Parse("2006-01-02", s)
	return err == nil && t.Format("2006-01-02") == s
}

func parseStrictTimestampUTC(s string) (time.Time, bool) {
	if len(s) < 20 || !strings.HasSuffix(s, "Z") || !strings.Contains(s, "T") {
		return time.Time{}, false
	}
	// Require exact RFC3339 date/time separators (no lowercase t/z or space).
	if s[4] != '-' || s[7] != '-' || s[10] != 'T' || s[13] != ':' || s[16] != ':' {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}, false
	}
	return t.UTC(), true
}

func extractNumberText(value any) (string, bool) {
	if value == nil {
		return "", false
	}
	if number, ok := value.(json.Number); ok {
		return string(number), validNumberLiteral(string(number))
	}
	switch v := reflect.ValueOf(value); v.Kind() {
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return strconv.FormatInt(v.Int(), 10), true
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return strconv.FormatUint(v.Uint(), 10), true
	}
	return "", false
}

func checkNumericBoundsG(field Field, d decimalG) bool {
	if field.Minimum != nil {
		minDec, _ := parseDecimalG(strconv.FormatInt(*field.Minimum, 10))
		if d.compare(minDec) < 0 {
			return false
		}
	}
	if field.Maximum != nil {
		maxDec, _ := parseDecimalG(strconv.FormatInt(*field.Maximum, 10))
		if d.compare(maxDec) > 0 {
			return false
		}
	}
	return true
}

func parseNodeRefValue(value any) (model.Ref, bool) {
	switch v := value.(type) {
	case model.Ref:
		if err := v.Validate(); err != nil || !v.IsID() || v.ID == "" || !v.Branch.IsZero() {
			return model.Ref{}, false
		}
		return model.RefByID(v.ID, model.Natural64(0)), true
	case *model.Ref:
		if v == nil {
			return model.Ref{}, false
		}
		return parseNodeRefValue(*v)
	case map[string]any:
		if len(v) == 0 || len(v) > 2 {
			return model.Ref{}, false
		}
		for k := range v {
			if k != "id" && k != "branch" {
				return model.Ref{}, false
			}
		}
		idRaw, hasID := v["id"]
		idStr, ok := idRaw.(string)
		if !hasID || !ok || idStr == "" || !utf8.ValidString(idStr) {
			return model.Ref{}, false
		}
		if bRaw, hasBranch := v["branch"]; hasBranch {
			text, ok := extractNumberText(bRaw)
			if !ok {
				return model.Ref{}, false
			}
			canon, ok := canonicalInteger(text)
			if !ok || canon != "0" {
				return model.Ref{}, false
			}
		}
		return model.RefByID(idStr, model.Natural64(0)), true
	default:
		return model.Ref{}, false
	}
}

func fieldAllowsNullNormalization(f Field) bool {
	return f.Nullable && (f.Kind == KindStrings || f.Kind == KindList || (f.Kind == KindNodeRef && f.Many))
}

// canonicalFieldValue validates value against field (recursively up to
// MaxFieldDepth) and returns its canonical JSON encoding and normalized Go
// value. When applyDefaults is true, absent defaulted properties on nested
// object values are populated.
func canonicalFieldValue(field Field, value any, applyDefaults bool, depth int) (json.RawMessage, any, bool) {
	if depth > MaxFieldDepth {
		return nil, nil, false
	}
	if value == nil {
		if !field.Nullable {
			return nil, nil, false
		}
		if field.NullNormalization == NullNormalizationEmptyList {
			if field.Kind == KindStrings {
				return json.RawMessage("[]"), []string{}, true
			}
			return json.RawMessage("[]"), []any{}, true
		}
		return json.RawMessage("null"), nil, true
	}
	switch field.Kind {
	case KindString:
		s, ok := value.(string)
		if !ok || !utf8.ValidString(s) {
			return nil, nil, false
		}
		if field.MaxScalars != nil && utf8.RuneCountInString(s) > *field.MaxScalars {
			return nil, nil, false
		}
		if field.Pattern != "" {
			re, err := compileAnchoredPattern(field.Pattern)
			if err != nil || !re.MatchString(s) {
				return nil, nil, false
			}
		}
		raw, _ := json.Marshal(s)
		return raw, s, true

	case KindEnum:
		s, ok := value.(string)
		if !ok || !utf8.ValidString(s) || !contains(field.Values, s) {
			return nil, nil, false
		}
		raw, _ := json.Marshal(s)
		return raw, s, true

	case KindBoolean:
		b, ok := value.(bool)
		if !ok {
			return nil, nil, false
		}
		return json.RawMessage(strconv.FormatBool(b)), b, true

	case KindInteger:
		text, ok := extractNumberText(value)
		if !ok {
			return nil, nil, false
		}
		canon, ok := canonicalInteger(text)
		if !ok {
			return nil, nil, false
		}
		dec, ok := parseDecimalG(canon)
		if !ok || !checkNumericBoundsG(field, dec) {
			return nil, nil, false
		}
		return json.RawMessage(canon), json.Number(canon), true

	case KindNumber:
		text, ok := extractNumberText(value)
		if !ok {
			return nil, nil, false
		}
		dec, ok := parseDecimalG(text)
		if !ok || !checkNumericBoundsG(field, dec) {
			return nil, nil, false
		}
		canon := dec.canonical()
		return json.RawMessage(canon), json.Number(canon), true

	case KindDuration:
		text, ok := extractNumberText(value)
		if !ok {
			return nil, nil, false
		}
		canon, ok := canonicalInteger(text)
		if !ok {
			return nil, nil, false
		}
		ns, err := strconv.ParseInt(canon, 10, 64)
		if err != nil {
			return nil, nil, false
		}
		if field.Minimum != nil && ns < *field.Minimum {
			return nil, nil, false
		}
		if field.Maximum != nil && ns > *field.Maximum {
			return nil, nil, false
		}
		return json.RawMessage(canon), json.Number(canon), true

	case KindDate:
		s, ok := value.(string)
		if !ok || !isStrictDate(s) {
			return nil, nil, false
		}
		raw, _ := json.Marshal(s)
		return raw, s, true

	case KindTimestamp:
		var ts time.Time
		switch v := value.(type) {
		case string:
			var ok bool
			ts, ok = parseStrictTimestampUTC(v)
			if !ok {
				return nil, nil, false
			}
		case time.Time:
			if v.IsZero() {
				return nil, nil, false
			}
			ts = v.UTC()
		default:
			return nil, nil, false
		}
		formatted := ts.UTC().Format(time.RFC3339Nano)
		raw, _ := json.Marshal(formatted)
		return raw, formatted, true

	case KindStrings:
		var items []string
		switch v := value.(type) {
		case []string:
			if v == nil {
				return nil, nil, false
			}
			items = append([]string{}, v...)
		case []any:
			if v == nil {
				return nil, nil, false
			}
			items = make([]string, len(v))
			for i, elem := range v {
				s, ok := elem.(string)
				if !ok {
					return nil, nil, false
				}
				items[i] = s
			}
		default:
			return nil, nil, false
		}
		if field.MaxItems != nil && len(items) > *field.MaxItems {
			return nil, nil, false
		}
		seen := map[string]bool{}
		for _, s := range items {
			if !utf8.ValidString(s) {
				return nil, nil, false
			}
			if field.Unique {
				if seen[s] {
					return nil, nil, false
				}
				seen[s] = true
			}
		}
		raw, _ := json.Marshal(items)
		return raw, items, true

	case KindList:
		if field.Items == nil {
			return nil, nil, false
		}
		rv := reflect.ValueOf(value)
		if rv.Kind() != reflect.Slice || rv.IsNil() {
			return nil, nil, false
		}
		n := rv.Len()
		if field.MaxItems != nil && n > *field.MaxItems {
			return nil, nil, false
		}
		norm := make([]any, n)
		rawItems := make([]json.RawMessage, n)
		seen := map[string]bool{}
		for i := 0; i < n; i++ {
			itemRaw, itemVal, ok := canonicalFieldValue(*field.Items, rv.Index(i).Interface(), applyDefaults, depth+1)
			if !ok {
				return nil, nil, false
			}
			if field.Unique {
				key := string(itemRaw)
				if seen[key] {
					return nil, nil, false
				}
				seen[key] = true
			}
			rawItems[i] = itemRaw
			norm[i] = itemVal
		}
		raw, _ := json.Marshal(rawItems)
		return raw, norm, true

	case KindNodeRef:
		if !field.Many {
			ref, ok := parseNodeRefValue(value)
			if !ok {
				return nil, nil, false
			}
			raw, err := json.Marshal(ref)
			if err != nil {
				return nil, nil, false
			}
			return raw, map[string]any{"id": ref.ID}, true
		}
		rv := reflect.ValueOf(value)
		if rv.Kind() != reflect.Slice || rv.IsNil() {
			return nil, nil, false
		}
		n := rv.Len()
		if field.MaxItems != nil && n > *field.MaxItems {
			return nil, nil, false
		}
		norm := make([]any, n)
		rawRefs := make([]json.RawMessage, n)
		seen := map[string]bool{}
		for i := 0; i < n; i++ {
			ref, ok := parseNodeRefValue(rv.Index(i).Interface())
			if !ok {
				return nil, nil, false
			}
			raw, err := json.Marshal(ref)
			if err != nil {
				return nil, nil, false
			}
			if field.Unique {
				key := string(raw)
				if seen[key] {
					return nil, nil, false
				}
				seen[key] = true
			}
			rawRefs[i] = raw
			norm[i] = map[string]any{"id": ref.ID}
		}
		raw, _ := json.Marshal(rawRefs)
		return raw, norm, true

	case KindObject:
		obj, ok := value.(map[string]any)
		if !ok || obj == nil {
			return nil, nil, false
		}
		for k := range obj {
			if _, declared := field.Properties[k]; !declared {
				return nil, nil, false
			}
		}
		norm := make(map[string]any, len(field.Properties))
		rawMap := make(map[string]json.RawMessage, len(field.Properties))
		for _, k := range slices.Sorted(maps.Keys(field.Properties)) {
			prop := field.Properties[k]
			v, present := obj[k]
			if !present {
				if applyDefaults && len(prop.Default) != 0 {
					dv := decodeRaw(prop.Default)
					itemRaw, itemVal, ok := canonicalFieldValue(prop, dv, applyDefaults, depth+1)
					if !ok {
						return nil, nil, false
					}
					rawMap[k] = itemRaw
					norm[k] = itemVal
					continue
				}
				if prop.Required {
					return nil, nil, false
				}
				continue
			}
			itemRaw, itemVal, ok := canonicalFieldValue(prop, v, applyDefaults, depth+1)
			if !ok {
				return nil, nil, false
			}
			rawMap[k] = itemRaw
			norm[k] = itemVal
		}
		raw, _ := json.Marshal(rawMap)
		return raw, norm, true

	case KindJSON:
		raw, err := canonicalOpaqueJSON(value)
		if err != nil {
			return nil, nil, false
		}
		if field.MaxBytes != nil && len(raw) > *field.MaxBytes {
			return nil, nil, false
		}
		return raw, decodeRaw(raw), true
	}
	return nil, nil, false
}

func canonicalOpaqueJSON(value any) (json.RawMessage, error) {
	if raw, ok := value.(json.RawMessage); ok {
		node, err := parseDocument(raw)
		if err != nil {
			return nil, err
		}
		var buf bytes.Buffer
		encodeNode(node, &buf)
		return buf.Bytes(), nil
	}
	encoded, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	node, err := parseDocument(encoded)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	encodeNode(node, &buf)
	return buf.Bytes(), nil
}

func fieldChangedG(field Field, before, after map[string]any, key string) bool {
	old, had := before[key]
	val, has := after[key]
	if had != has {
		return true
	}
	if !had {
		return false
	}
	rawOld, _, okOld := canonicalFieldValue(field, old, false, 1)
	rawNew, _, okNew := canonicalFieldValue(field, val, false, 1)
	if okOld && okNew {
		return !bytes.Equal(rawOld, rawNew)
	}
	return okOld != okNew || !reflect.DeepEqual(old, val)
}

// ValidateCreateG validates and normalizes fields for creating a node of
// typeKey under full Edition-2 field kinds, constraints, nullability,
// null_normalization, owners, and write classes.
func (c *Catalog) ValidateCreateG(typeKey string, fields map[string]any, opts ...FieldOption) (map[string]any, error) {
	t, ok := c.Type(typeKey)
	if !ok || t.Archived {
		return nil, fieldError(FieldUnknownType, "", "type %q is not an active declared type", typeKey)
	}
	var auth fieldAuth
	for _, opt := range opts {
		if opt != nil {
			opt(&auth)
		}
	}
	supplied := slices.Sorted(maps.Keys(fields))
	if err := undeclaredField(t, supplied); err != nil {
		return nil, err
	}
	for _, key := range supplied {
		f := t.Fields[key]
		switch f.Write {
		case WriteProtected:
			if !auth.trustedProtected {
				return nil, fieldError(FieldProtected, key, "field %q of type %q is protected; an ordinary create cannot write it", key, t.Key)
			}
		case WriteServer:
			if !auth.trustedServer {
				return nil, fieldError(FieldServer, key, "field %q of type %q is server-owned; an ordinary create cannot write it", key, t.Key)
			}
		}
		if f.Owner != "" && !auth.permitsOwner(key, f.Owner) {
			return nil, fieldError(FieldOwned, key, "field %q of type %q may only be written by owner %q", key, t.Key, f.Owner)
		}
	}
	out := make(map[string]any, len(t.Fields))
	for _, key := range supplied {
		f := t.Fields[key]
		_, norm, valid := canonicalFieldValue(f, fields[key], true, 1)
		if !valid {
			return nil, fieldError(FieldInvalidValue, key, "value of field %q of type %q is not a valid %s", key, t.Key, f.Kind)
		}
		out[key] = norm
	}
	for _, key := range slices.Sorted(maps.Keys(t.Fields)) {
		f := t.Fields[key]
		if _, present := out[key]; present {
			continue
		}
		if len(f.Default) != 0 && f.Owner == "" {
			dv := decodeRaw(f.Default)
			_, norm, valid := canonicalFieldValue(f, dv, true, 1)
			if !valid {
				return nil, fmt.Errorf("edition2: default of field %q of type %q is invalid", key, t.Key)
			}
			out[key] = norm
			continue
		}
		if f.Required {
			return nil, fieldError(FieldMissingRequired, key, "required field %q of type %q is absent and has no default", key, t.Key)
		}
	}
	return out, nil
}

// ValidateUpdateG validates and normalizes an update of typeKey from before to
// after under full Edition-2 field kinds, nullability, null_normalization,
// owners, and write classes.
func (c *Catalog) ValidateUpdateG(typeKey string, before, after map[string]any, opts ...FieldOption) (map[string]any, error) {
	t, ok := c.Type(typeKey)
	if !ok || t.Archived {
		return nil, fieldError(FieldUnknownType, "", "type %q is not an active declared type", typeKey)
	}
	var auth fieldAuth
	for _, opt := range opts {
		if opt != nil {
			opt(&auth)
		}
	}
	afterKeys := slices.Sorted(maps.Keys(after))
	if err := undeclaredField(t, afterKeys); err != nil {
		return nil, err
	}
	declared := slices.Sorted(maps.Keys(t.Fields))
	// Authority and write-class checks precede value checks.
	for _, key := range declared {
		f := t.Fields[key]
		if !fieldChangedG(f, before, after, key) {
			continue
		}
		switch f.Write {
		case WriteCreateOnly:
			return nil, fieldError(FieldCreateOnly, key, "field %q of type %q is create_only; an update cannot add, remove or change it", key, t.Key)
		case WriteImmutable:
			if _, had := before[key]; had {
				return nil, fieldError(FieldImmutable, key, "field %q of type %q is immutable; once set it cannot be changed or removed", key, t.Key)
			}
		case WriteServer:
			if !auth.trustedServer {
				return nil, fieldError(FieldServer, key, "field %q of type %q is server-owned; an ordinary update cannot touch it", key, t.Key)
			}
		case WriteProtected:
			if !auth.trustedProtected {
				return nil, fieldError(FieldProtected, key, "field %q of type %q is protected; an ordinary update cannot touch it", key, t.Key)
			}
		}
		if f.Owner != "" && !auth.permitsOwner(key, f.Owner) {
			return nil, fieldError(FieldOwned, key, "field %q of type %q may only be written by owner %q", key, t.Key, f.Owner)
		}
	}
	out := make(map[string]any, len(after))
	for _, key := range afterKeys {
		f := t.Fields[key]
		_, norm, valid := canonicalFieldValue(f, after[key], false, 1)
		if !valid {
			return nil, fieldError(FieldInvalidValue, key, "value of field %q of type %q is not a valid %s", key, t.Key, f.Kind)
		}
		out[key] = norm
	}
	for _, key := range declared {
		f := t.Fields[key]
		_, had := before[key]
		_, has := after[key]
		if f.Required && had && !has {
			return nil, fieldError(FieldMissingRequired, key, "required field %q of type %q cannot be removed", key, t.Key)
		}
	}
	return out, nil
}

// compareFieldValuesG compares two valid values of field, returning -1, 0, +1.
// ok is false when either value is invalid, null (for ordered comparisons), or
// the kind does not support ordering.
func compareFieldValuesG(field Field, left, right any, ordered bool) (int, bool) {
	if left == nil || right == nil {
		if ordered {
			return 0, false
		}
		if !field.Nullable {
			return 0, false
		}
		if left == nil && right == nil {
			return 0, true
		}
		// One is nil and the other must still be a valid non-nil value of field.
		other := left
		if other == nil {
			other = right
		}
		if _, _, ok := canonicalFieldValue(field, other, false, 1); !ok {
			return 0, false
		}
		return 1, true
	}
	rawL, normL, okL := canonicalFieldValue(field, left, false, 1)
	rawR, normR, okR := canonicalFieldValue(field, right, false, 1)
	if !okL || !okR {
		return 0, false
	}
	if !ordered {
		if bytes.Equal(rawL, rawR) {
			return 0, true
		}
		return 1, true
	}
	switch field.Kind {
	case KindInteger, KindNumber:
		dl, ok1 := parseDecimalG(string(rawL))
		dr, ok2 := parseDecimalG(string(rawR))
		if !ok1 || !ok2 {
			return 0, false
		}
		return dl.compare(dr), true
	case KindDuration:
		nl, err1 := strconv.ParseInt(string(rawL), 10, 64)
		nr, err2 := strconv.ParseInt(string(rawR), 10, 64)
		if err1 != nil || err2 != nil {
			return 0, false
		}
		return cmp.Compare(nl, nr), true
	case KindString, KindEnum, KindDate:
		return strings.Compare(normL.(string), normR.(string)), true
	case KindTimestamp:
		tl, ok1 := parseStrictTimestampUTC(normL.(string))
		tr, ok2 := parseStrictTimestampUTC(normR.(string))
		if !ok1 || !ok2 {
			return 0, false
		}
		return tl.Compare(tr), true
	case KindBoolean:
		bl, br := normL.(bool), normR.(bool)
		if bl == br {
			return 0, true
		}
		if !bl && br {
			return -1, true
		}
		return 1, true
	default:
		return 0, false
	}
}

// isOrderedKindG reports whether a field kind supports <, <=, >, >= comparisons
// and typed sort keys.
func isOrderedKindG(kind FieldKind) bool {
	switch kind {
	case KindString, KindEnum, KindBoolean, KindInteger, KindNumber, KindDate, KindTimestamp, KindDuration:
		return true
	default:
		return false
	}
}

func isInt64Field(value string) (int64, bool) {
	canon, ok := canonicalInteger(value)
	if !ok {
		return 0, false
	}
	v, err := strconv.ParseInt(canon, 10, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}
