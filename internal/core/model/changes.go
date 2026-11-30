package model

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"regexp"
	"strings"
	"unicode/utf8"
)

type Precondition struct {
	Ref          Ref       `json:"ref"`
	Revision     *Revision `json:"revision,omitempty"`
	Field        string    `json:"field,omitempty"`
	Hash         string    `json:"hash,omitempty"`
	hashSelected bool
}

type ChangeSet struct {
	Ops    []Op           `json:"ops"` // one atomic revision; up to 1,000 ops
	Expect []Precondition `json:"expect,omitempty"`
}

type Op struct {
	Kind     OpKind      `json:"-"`
	Create   *CreateOp   `json:"-"`
	Patch    *PatchOp    `json:"-"`
	Close    *CloseOp    `json:"-"`
	Reparent *ReparentOp `json:"-"`
	Link     *LinkOp     `json:"-"` // carries both link and unlink
	Comment  *CommentOp  `json:"-"`
	Attach   *AttachOp   `json:"-"`
	Delete   *DeleteOp   `json:"-"`
	SetMeta  *SetMetaOp  `json:"-"`
}

type OpKind string

const (
	OpCreate   OpKind = "create"
	OpPatch    OpKind = "patch"
	OpClose    OpKind = "close"
	OpReparent OpKind = "reparent"
	OpLink     OpKind = "link"
	OpUnlink   OpKind = "unlink"
	OpComment  OpKind = "comment"
	OpAttach   OpKind = "attach"
	OpDelete   OpKind = "delete"
	OpSetMeta  OpKind = "setMeta"
)

// CreateMembership binds a new node to a typed scope in the creation changeset.
// A named request may supply the target through its write metadata instead.
type CreateMembership struct {
	Target     *ScopeSelector `json:"target,omitempty"`
	Relation   string         `json:"relation"`
	Properties LinkProperties `json:"properties,omitempty"`
}

func (m *CreateMembership) UnmarshalJSON(data []byte) error {
	var value CreateMembership
	members := map[string]any{"target": &value.Target, "relation": &value.Relation, "properties": &value.Properties}
	if err := DecodeLinkMembers(data, members); err != nil {
		return err
	}
	if !ValidOntologyKey(value.Relation) {
		return fmt.Errorf("membership requires an ontology relation key")
	}
	if _, missing := members["target"]; !missing && value.Target == nil {
		return fmt.Errorf("membership target must be a typed scope")
	}
	*m = value
	return nil
}

type CreateOp struct {
	Membership     *CreateMembership `json:"membership,omitempty"`
	Name           string            `json:"name,omitempty"`
	Slug           json.RawMessage   `json:"slug,omitempty"`
	Kind           OpKind            `json:"kind"`
	Key            string            `json:"key,omitempty"`
	Type           string            `json:"type"`
	Fields         map[string]any    `json:"fields"`
	Parent         *Ref              `json:"parent,omitempty"`
	Project        string            `json:"project,omitempty"`
	TargetStatus   *string           `json:"targetStatus,omitempty"`
	PrefixDecision *PrefixDecision   `json:"-"` // attached only to the trusted, detached create proposal
}
type PatchOp struct {
	Name   string          `json:"name,omitempty"`
	Slug   json.RawMessage `json:"slug,omitempty"`
	Kind   OpKind          `json:"kind"`
	Target Ref             `json:"target"`
	Fields map[string]any  `json:"fields"`
}

// CloseOp enters the close slot or an explicit declared successful terminal
// status at this position in tx.apply.
// Expect observes the ordered in-request image, unlike ChangeSet.Expect,
// which observes the pinned committed snapshot.
type CloseOp struct {
	Kind         OpKind         `json:"kind"`
	Target       Ref            `json:"target"`
	Reason       string         `json:"reason,omitempty"`
	Expect       []Precondition `json:"expect,omitempty"`
	TargetStatus *string        `json:"targetStatus,omitempty"`
}
type ReparentOp struct {
	Kind    OpKind `json:"kind"`
	Target  Ref    `json:"target"`
	Parent  *Ref   `json:"parent,omitempty"`
	Project string `json:"project,omitempty"`
}

// LinkMetadata carries the optional waits-for predicate and uninterpreted
// native edge fields. NativeExtensions stores JSON token TEXT, not RawMessage:
// outer JSON encoders must not compact or rewrite a captured native token.
// Absence is an absent key; explicit null is the string "null".
type LinkMetadata struct {
	Gate             string            `json:"gate,omitempty"`
	AlsoBlocks       bool              `json:"also_blocks,omitempty"`
	NativeExtensions map[string]string `json:"nativeExtensions,omitempty"`
}

// HasPredicate separates opaque-only metadata from an explicit waits predicate.
// In particular, adding a native thread must not change legacy waits semantics.
func (m *LinkMetadata) HasPredicate() bool {
	return m != nil && (m.Gate != "" || m.AlsoBlocks)
}

func (m LinkMetadata) Clone() LinkMetadata {
	m.NativeExtensions = maps.Clone(m.NativeExtensions)
	return m
}

// ValidateNativeExtensions validates without decoding or normalizing payloads.
func ValidateNativeExtensions(values map[string]string) error {
	for key, token := range values {
		if !strings.HasPrefix(key, "beads.") || len(key) == len("beads.") || !utf8.ValidString(key) {
			return fmt.Errorf("nativeExtensions[%q] requires a nonempty beads.<field> key", key)
		}
		switch strings.TrimPrefix(key, "beads.") {
		case "id", "issue_id", "depends_on_id", "depends_on_issue_id", "depends_on_wisp_id", "depends_on_external", "type", "created_at", "created_by":
			return fmt.Errorf("nativeExtensions[%q] cannot override a represented edge field", key)
		}
		if !utf8.ValidString(token) || !json.Valid([]byte(token)) {
			return fmt.Errorf("nativeExtensions[%q] requires one valid UTF-8 JSON token", key)
		}
	}
	return nil
}

// Normalized preserves the historical explicit {} waits default while an
// opaque-only value remains predicate-free. Returned maps are detached.
func (m LinkMetadata) Normalized() (LinkMetadata, error) {
	if err := ValidateNativeExtensions(m.NativeExtensions); err != nil {
		return LinkMetadata{}, err
	}
	m = m.Clone()
	if m.Gate == "" && (m.AlsoBlocks || len(m.NativeExtensions) == 0) {
		m.Gate = "all-children"
	}
	if m.Gate != "" && m.Gate != "all-children" && m.Gate != "any-children" {
		return LinkMetadata{}, fmt.Errorf("unsupported waits-for gate %q", m.Gate)
	}
	return m, nil
}

// ForKind accepts opaque extensions on every edge without giving those values
// any meaning. Typed scheduling members remain exclusive to waits-for.
func (m LinkMetadata) ForKind(kind string) (LinkMetadata, error) {
	if kind == "waits-for" {
		return m.Normalized()
	}
	if m.HasPredicate() || len(m.NativeExtensions) == 0 {
		return LinkMetadata{}, fmt.Errorf("predicate metadata is only valid on a waits-for link")
	}
	if err := ValidateNativeExtensions(m.NativeExtensions); err != nil {
		return LinkMetadata{}, err
	}
	return m.Clone(), nil
}

// Retaining merges only explicitly supplied opaque keys. Omitted fields and
// an omitted typed predicate conserve the original edge representation.
func (m LinkMetadata) Retaining(previous *LinkMetadata) LinkMetadata {
	next := m.Clone()
	if previous == nil {
		return next
	}
	if !next.HasPredicate() {
		next.Gate, next.AlsoBlocks = previous.Gate, previous.AlsoBlocks
	}
	if len(previous.NativeExtensions) != 0 {
		next.NativeExtensions = maps.Clone(previous.NativeExtensions)
		maps.Copy(next.NativeExtensions, m.NativeExtensions)
		if incoming, present := m.NativeExtensions["beads.metadata"]; present {
			if stored, exists := previous.NativeExtensions["beads.metadata"]; exists && dependencyMetadataTokenEqual(stored, incoming) {
				next.NativeExtensions["beads.metadata"] = stored
			}
		}
	}
	return next
}

func (m *LinkMetadata) UnmarshalJSON(data []byte) error {
	var value struct {
		Gate             *string           `json:"gate,omitempty"`
		AlsoBlocks       *bool             `json:"also_blocks,omitempty"`
		NativeExtensions map[string]string `json:"nativeExtensions,omitempty"`
	}
	if err := decodeStrict(data, &value); err != nil {
		return err
	}
	next := LinkMetadata{NativeExtensions: value.NativeExtensions}
	if value.AlsoBlocks != nil {
		next.AlsoBlocks = *value.AlsoBlocks
		next.Gate = "all-children"
	}
	if value.Gate != nil {
		next.Gate = *value.Gate
		if next.Gate == "" {
			return fmt.Errorf("waits-for gate must not be empty")
		}
	}
	normalized, err := next.Normalized()
	if err != nil {
		return err
	}
	*m = normalized
	return nil
}

// LinkTargetKind selects the target identity domain. The zero value is local.
// External identities are opaque and are never resolved against local beads.
type LinkTargetKind string

const (
	LinkTargetLocal    LinkTargetKind = "local"
	LinkTargetExternal LinkTargetKind = "external"
)

// Normalized canonicalizes the local default to omission without changing IDs.
func (k LinkTargetKind) Normalized() (LinkTargetKind, error) {
	switch k {
	case "", LinkTargetLocal:
		return "", nil
	case LinkTargetExternal:
		return k, nil
	default:
		return "", fmt.Errorf("unsupported link target kind %q", k)
	}
}

func (k *LinkTargetKind) UnmarshalJSON(data []byte) error {
	var value string
	if err := decodeJSON(data, &value); err != nil {
		return err
	}
	if value != string(LinkTargetLocal) && value != string(LinkTargetExternal) {
		return fmt.Errorf("link target kind must be local or external")
	}
	*k = LinkTargetKind(value)
	return nil
}

// ValidLinkKind accepts historical opaque dependency kinds as well as named ones.
func ValidLinkKind(kind string) bool {
	return kind != "" && len(kind) <= 32 && utf8.ValidString(kind)
}

// ValidateStoredLinkIdentity checks the resolved edge written into a record or
// workflow checkpoint. A request can still reference an earlier create by key.
func ValidateStoredLinkIdentity(kind string, target Ref) error {
	if !ValidLinkKind(kind) {
		return fmt.Errorf("link kind must contain 1 to 32 UTF-8 bytes")
	}
	if err := target.Validate(); err != nil || !target.IsID() || target.ID == "" || !utf8.ValidString(target.ID) || !target.Branch.IsZero() {
		return fmt.Errorf("stored link target requires a nonempty ID on branch zero")
	}
	return nil
}

// ValidateLinkTarget validates the explicit external arm without interpreting
// its ID. Local references retain the producer's ordinary resolution rules.
func ValidateLinkTarget(kind LinkTargetKind, target Ref) error {
	normalized, err := kind.Normalized()
	if err != nil {
		return err
	}
	if normalized == LinkTargetExternal {
		if err := target.Validate(); err != nil || !target.IsID() || target.ID == "" || !utf8.ValidString(target.ID) || !target.Branch.IsZero() {
			return fmt.Errorf("external link target requires a nonempty ID on branch zero")
		}
	}
	return nil
}

// LinkProperties carries ontology-declared edge values. Raw JSON preserves
// the exact value for history and lets the pinned ontology validate its type
// without making storage aware of individual property names.
type LinkProperties map[string]json.RawMessage

const (
	// LinkPropertyKeyMaxBytes bounds names before they enter ontology or index
	// keys. A lowercase letter may be followed by lowercase letters, digits, '-' or '_'.
	LinkPropertyKeyMaxBytes = 64
	// LinkPropertyValueMaxBytes bounds each canonical JSON value stored on an
	// edge. The bound applies to the canonical UTF-8 representation.
	LinkPropertyValueMaxBytes = 64 << 10
	// LinkPropertyMaxDepth bounds nested arrays and objects in one value.
	LinkPropertyMaxDepth = 8
)

var linkPropertyKeyPattern = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,63}$`)

// ValidLinkPropertyKey is shared by wire values and ontology declarations.
func ValidLinkPropertyKey(key string) bool {
	return len(key) <= LinkPropertyKeyMaxBytes && linkPropertyKeyPattern.MatchString(key)
}

// UnmarshalJSON checks each property before insertion, including at restore
// boundaries that bypass the public wire parser.
func (p *LinkProperties) UnmarshalJSON(data []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return fmt.Errorf("link properties must be a JSON object")
	}
	properties := LinkProperties{}
	for decoder.More() {
		keyToken, err := decoder.Token()
		if err != nil {
			return err
		}
		key, ok := keyToken.(string)
		if !ok || !ValidLinkPropertyKey(key) {
			return fmt.Errorf("invalid link property key %q", key)
		}
		if _, duplicate := properties[key]; duplicate {
			return fmt.Errorf("duplicate link property %q", key)
		}
		var raw json.RawMessage
		if err := decoder.Decode(&raw); err != nil {
			return err
		}
		if err := validateLinkProperty(key, raw); err != nil {
			return err
		}
		properties[key] = raw
	}
	if _, err := decoder.Token(); err != nil {
		return err
	}
	if _, err := decoder.Token(); err != io.EOF {
		return fmt.Errorf("expected a single link properties object")
	}
	*p = properties
	return nil
}

func (p LinkProperties) Clone() LinkProperties {
	if p == nil {
		return nil
	}
	clone := make(LinkProperties, len(p))
	for key, value := range p {
		clone[key] = append(json.RawMessage(nil), value...)
	}
	return clone
}

func ValidateLinkProperties(properties LinkProperties) error {
	for key, value := range properties {
		if err := validateLinkProperty(key, value); err != nil {
			return err
		}
	}
	return nil
}

func validateLinkProperty(key string, raw json.RawMessage) error {
	if !ValidLinkPropertyKey(key) {
		return fmt.Errorf("link properties[%q] key must match [a-z][a-z0-9_-]{0,63}", key)
	}
	if len(raw) == 0 || len(raw) > LinkPropertyValueMaxBytes {
		return fmt.Errorf("link properties[%q] must be valid JSON no larger than %d bytes", key, LinkPropertyValueMaxBytes)
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	value, err := linkPropertyValue(decoder, 0)
	if err != nil {
		return fmt.Errorf("link properties[%q]: %w", key, err)
	}
	canonical, err := json.Marshal(value)
	if err != nil || !bytes.Equal(raw, canonical) {
		return fmt.Errorf("link properties[%q] must use canonical JSON", key)
	}
	return nil
}

// Read bounded containers before a map decoder can discard duplicate keys.
// Numbers use plain decimal notation with no redundant fractional zeros or
// negative zero. This represents integers and fractions exactly and never
// expands a caller-supplied exponent. The byte limit applies to this form.
func linkPropertyValue(decoder *json.Decoder, depth int) (any, error) {
	token, err := decoder.Token()
	if err != nil {
		return nil, err
	}
	if number, ok := token.(json.Number); ok {
		digits := number.String()
		if digits == "-0" || strings.ContainsAny(digits, "eE") || (strings.Contains(digits, ".") && strings.HasSuffix(digits, "0")) {
			return nil, fmt.Errorf("number must use canonical decimal notation")
		}
	}
	delim, container := token.(json.Delim)
	if !container {
		return token, nil
	}
	if depth >= LinkPropertyMaxDepth {
		return nil, fmt.Errorf("exceeds maximum nesting depth %d", LinkPropertyMaxDepth)
	}
	var value any
	switch delim {
	case '{':
		object := map[string]any{}
		for decoder.More() {
			name, err := decoder.Token()
			if err != nil {
				return nil, err
			}
			key, ok := name.(string)
			if !ok {
				return nil, fmt.Errorf("expected JSON object key")
			}
			if _, exists := object[key]; exists {
				return nil, fmt.Errorf("duplicate JSON object key %q", key)
			}
			object[key], err = linkPropertyValue(decoder, depth+1)
			if err != nil {
				return nil, err
			}
		}
		value = object
	case '[':
		array := []any{}
		for decoder.More() {
			element, err := linkPropertyValue(decoder, depth+1)
			if err != nil {
				return nil, err
			}
			array = append(array, element)
		}
		value = array
	default:
		return nil, fmt.Errorf("unexpected JSON delimiter")
	}
	_, err = decoder.Token()
	return value, err
}

type LinkOp struct {
	TargetKind LinkTargetKind `json:"targetKind,omitempty"`
	Kind       OpKind         `json:"kind"`
	From       Ref            `json:"from"`
	To         Ref            `json:"to"`
	LinkKind   string         `json:"linkKind"`
	Properties LinkProperties `json:"properties,omitempty"`
	Metadata   *LinkMetadata  `json:"metadata,omitempty"`
}

// ValidateStoredRelationMember rejects repeated names in the structured parts
// of one edge. The ordinary typed decoder handles missing members, nulls and
// reference semantics. Native extension values remain opaque token strings.
func ValidateStoredRelationMember(name string, raw []byte) error {
	switch name {
	case "from", "to", "parent", "metadata", "parentMetadata", "nativeExtensions":
	default:
		return nil
	}
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || raw[0] != '{' {
		return nil
	}
	seen := make(map[string]bool)
	return VisitJSONObject(raw, func(member string, value []byte) error {
		if seen[member] {
			return fmt.Errorf("duplicate link %s member %q", name, member)
		}
		seen[member] = true
		if (name == "metadata" || name == "parentMetadata") && member == "nativeExtensions" {
			return ValidateStoredRelationMember(member, value)
		}
		return nil
	})
}

// ValidateBeadRelationMembers inspects only the graph-owned members of a
// stored bead. Other members can contain arbitrary user fields and metadata.
func ValidateBeadRelationMembers(raw []byte) error {
	return VisitBeadMembers(raw, nil)
}

// VisitBeadMembers checks graph-owned members and exposes the same exact outer
// tokens to the stored node decoder, including null and repeated members.
func VisitBeadMembers(raw []byte, visit func(string, []byte) error) error {
	names := [...]string{"links", "parent", "parentMetadata"}
	var seen [len(names)]bool
	return VisitJSONObject(raw, func(key string, value []byte) error {
		for i, name := range names {
			if !strings.EqualFold(key, name) {
				continue
			}
			if key != name || seen[i] {
				return fmt.Errorf("repeated or noncanonical bead member %q", name)
			}
			seen[i] = true
			if name != "links" {
				return ValidateStoredRelationMember(name, value)
			}
			break
		}
		if visit != nil {
			return visit(key, value)
		}
		return nil
	})
}

// DecodeLinkMembers reads an edge object in one pass, preserving member
// presence before encoding/json can overwrite a duplicate or fold its case.
// The caller supplies a fresh table of exact JSON names and destinations.
func DecodeLinkMembers(data []byte, members map[string]any) error {
	if !utf8.Valid(data) {
		return fmt.Errorf("link must be valid UTF-8")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if first, err := dec.Token(); err != nil || first != json.Delim('{') {
		return fmt.Errorf("expected a link object")
	}
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			return err
		}
		name, ok := key.(string)
		dst, known := members[name]
		if !ok || !known {
			return fmt.Errorf("unknown or repeated link member %q", key)
		}
		delete(members, name)
		afterKey := dec.InputOffset()
		if err := dec.Decode(dst); err != nil {
			return err
		}
		switch dst.(type) {
		case *Ref, **LinkMetadata:
			// The bytes consumed since the key contain its colon and value.
			// Inspect that original span before the caller publishes the
			// decoded link. A RawMessage projection validates what it uses.
			raw := bytes.TrimLeft(data[afterKey:dec.InputOffset()], " \t\r\n:")
			if err := ValidateStoredRelationMember(name, raw); err != nil {
				return err
			}
		}
	}
	if _, err := dec.Token(); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return fmt.Errorf("expected a single link object")
	}
	return nil
}

func (op *LinkOp) UnmarshalJSON(data []byte) error {
	var v LinkOp
	// OpenRPC permits an explicit empty string here. The write pipeline
	// validates its value, but both wire decoders require a string member.
	var linkKind *string
	members := map[string]any{
		"targetKind": &v.TargetKind, "kind": &v.Kind, "from": &v.From, "to": &v.To,
		"linkKind": &linkKind, "properties": &v.Properties, "metadata": &v.Metadata,
	}
	if err := DecodeLinkMembers(data, members); err != nil {
		return err
	}
	if linkKind == nil {
		return fmt.Errorf("link operation requires a string linkKind")
	}
	v.LinkKind = *linkKind
	if _, omitted := members["metadata"]; !omitted && v.Metadata == nil {
		return fmt.Errorf("link metadata must be an object")
	}
	if err := v.From.Validate(); err != nil {
		return fmt.Errorf("link from: %w", err)
	}
	if err := v.To.Validate(); err != nil {
		return fmt.Errorf("link to: %w", err)
	}
	if err := validateLink(v); err != nil {
		return err
	}
	*op = v
	return nil
}

type CommentOp struct {
	Kind   OpKind `json:"kind"`
	Target Ref    `json:"target"`
	Body   string `json:"body"`
}
type AttachOp struct {
	Kind       OpKind     `json:"kind"`
	Target     Ref        `json:"target"`
	Attachment Attachment `json:"attachment"`
}
type DeleteOp struct {
	Kind   OpKind `json:"kind"`
	Target Ref    `json:"target"`
}
type SetMetaOp struct {
	Kind   OpKind          `json:"kind"`
	Target Ref             `json:"target"`
	Key    string          `json:"key"`
	Value  json.RawMessage `json:"value"`
}
type Attachment struct {
	Kind       string `json:"kind"`
	URI        string `json:"uri,omitempty"`
	ContentRef string `json:"contentRef,omitempty"`
	MediaType  string `json:"mediaType"`
	Summary    string `json:"summary"`
}

func (a Attachment) MarshalJSON() ([]byte, error) {
	switch a.Kind {
	case "link", "commit", "blob", "log":
	default:
		return nil, fmt.Errorf("unknown attachment kind %q", a.Kind)
	}
	type wireAttachment Attachment
	return json.Marshal(wireAttachment(a))
}

func (a *Attachment) UnmarshalJSON(data []byte) error {
	type wireAttachment Attachment
	var value wireAttachment
	if err := decodeStrict(data, &value, "kind", "mediaType", "summary"); err != nil {
		return err
	}
	switch value.Kind {
	case "link", "commit", "blob", "log":
	default:
		return fmt.Errorf("unknown attachment kind %q", value.Kind)
	}
	*a = Attachment(value)
	return nil
}

func requireNonNilMap(name string, value map[string]any) error {
	if value == nil {
		return fmt.Errorf("%s must be a JSON object", name)
	}
	return nil
}

func validateCreate(value CreateOp) error {
	if value.Kind != OpCreate {
		return fmt.Errorf("create operation has kind %q", value.Kind)
	}
	if value.TargetStatus != nil {
		if *value.TargetStatus == "" {
			return fmt.Errorf("targetStatus must not be empty")
		}
		if _, present := value.Fields["status"]; present {
			return fmt.Errorf("targetStatus cannot be combined with fields.status")
		}
	}
	return requireNonNilMap("fields", value.Fields)
}

func validatePatch(value PatchOp) error {
	if value.Kind != OpPatch {
		return fmt.Errorf("patch operation has kind %q", value.Kind)
	}
	return requireNonNilMap("fields", value.Fields)
}

func validateClose(value CloseOp) error {
	if value.Kind != OpClose {
		return fmt.Errorf("close operation has kind %q", value.Kind)
	}
	if value.TargetStatus != nil && *value.TargetStatus == "" {
		return fmt.Errorf("targetStatus must not be empty")
	}
	return nil
}

func validateReparent(value ReparentOp) error {
	if value.Kind != OpReparent {
		return fmt.Errorf("reparent operation has kind %q", value.Kind)
	}
	return nil
}

func validateLink(value LinkOp) error {
	if err := ValidateLinkTarget(value.TargetKind, value.To); err != nil {
		return err
	}
	if value.Kind != OpLink && value.Kind != OpUnlink {
		return fmt.Errorf("link operation has kind %q", value.Kind)
	}
	if value.Kind != OpLink && value.Properties != nil {
		return fmt.Errorf("properties are only valid on a link")
	}
	if err := ValidateLinkProperties(value.Properties); err != nil {
		return err
	}
	if value.Metadata != nil {
		if value.Kind != OpLink {
			return fmt.Errorf("metadata is only valid on a link")
		}
		_, err := value.Metadata.ForKind(value.LinkKind)
		return err
	}
	return nil
}

func validateComment(value CommentOp) error {
	if value.Kind != OpComment {
		return fmt.Errorf("comment operation has kind %q", value.Kind)
	}
	return nil
}

func validateAttach(value AttachOp) error {
	if value.Kind != OpAttach {
		return fmt.Errorf("attach operation has kind %q", value.Kind)
	}
	return nil
}

func validateDelete(value DeleteOp) error {
	if value.Kind != OpDelete {
		return fmt.Errorf("delete operation has kind %q", value.Kind)
	}
	return nil
}

func validateSetMeta(value SetMetaOp) error {
	if value.Kind != OpSetMeta {
		return fmt.Errorf("setMeta operation has kind %q", value.Kind)
	}
	if len(value.Value) == 0 {
		return fmt.Errorf("setMeta operation requires a JSON value")
	}
	var raw any
	return decodeJSON(value.Value, &raw)
}

// MarshalJSON flattens the selected member. The result is exactly one of the
// OpenRPC ChangeSet.ops oneOf schemas; it is never a {kind, create: {...}}
// wrapper. UnmarshalJSON performs the inverse discriminator selection.
func (o Op) MarshalJSON() ([]byte, error) {
	selected := 0
	for _, present := range []bool{o.Create != nil, o.Patch != nil, o.Close != nil, o.Reparent != nil, o.Link != nil, o.Comment != nil, o.Attach != nil, o.Delete != nil, o.SetMeta != nil} {
		if present {
			selected++
		}
	}
	if selected != 1 {
		return nil, fmt.Errorf("operation must select exactly one payload")
	}
	var payloadKind OpKind
	switch {
	case o.Create != nil:
		payloadKind = o.Create.Kind
	case o.Patch != nil:
		payloadKind = o.Patch.Kind
	case o.Close != nil:
		payloadKind = o.Close.Kind
	case o.Reparent != nil:
		payloadKind = o.Reparent.Kind
	case o.Link != nil:
		payloadKind = o.Link.Kind
	case o.Comment != nil:
		payloadKind = o.Comment.Kind
	case o.Attach != nil:
		payloadKind = o.Attach.Kind
	case o.Delete != nil:
		payloadKind = o.Delete.Kind
	case o.SetMeta != nil:
		payloadKind = o.SetMeta.Kind
	}
	if payloadKind != "" && payloadKind != o.Kind {
		return nil, fmt.Errorf("operation kind %q does not match payload kind %q", o.Kind, payloadKind)
	}
	switch o.Kind {
	case OpCreate:
		if o.Create == nil {
			return nil, fmt.Errorf("operation %q has no payload", o.Kind)
		}
		value := *o.Create
		value.Kind = OpCreate
		if err := validateCreate(value); err != nil {
			return nil, err
		}
		return json.Marshal(value)
	case OpPatch:
		if o.Patch == nil {
			return nil, fmt.Errorf("operation %q has no payload", o.Kind)
		}
		value := *o.Patch
		value.Kind = OpPatch
		if err := validatePatch(value); err != nil {
			return nil, err
		}
		return json.Marshal(value)
	case OpClose:
		if o.Close == nil {
			return nil, fmt.Errorf("operation %q has no payload", o.Kind)
		}
		value := *o.Close
		value.Kind = OpClose
		if err := validateClose(value); err != nil {
			return nil, err
		}
		return json.Marshal(value)
	case OpReparent:
		if o.Reparent == nil {
			return nil, fmt.Errorf("operation %q has no payload", o.Kind)
		}
		value := *o.Reparent
		value.Kind = OpReparent
		if err := validateReparent(value); err != nil {
			return nil, err
		}
		return json.Marshal(value)
	case OpLink, OpUnlink:
		if o.Link == nil {
			return nil, fmt.Errorf("operation %q has no payload", o.Kind)
		}
		value := *o.Link
		value.Kind = o.Kind
		var err error
		value.TargetKind, err = value.TargetKind.Normalized()
		if err != nil {
			return nil, err
		}
		if err := validateLink(value); err != nil {
			return nil, err
		}
		return json.Marshal(value)
	case OpComment:
		if o.Comment == nil {
			return nil, fmt.Errorf("operation %q has no payload", o.Kind)
		}
		value := *o.Comment
		value.Kind = OpComment
		if err := validateComment(value); err != nil {
			return nil, err
		}
		return json.Marshal(value)
	case OpAttach:
		if o.Attach == nil {
			return nil, fmt.Errorf("operation %q has no payload", o.Kind)
		}
		value := *o.Attach
		value.Kind = OpAttach
		if err := validateAttach(value); err != nil {
			return nil, err
		}
		return json.Marshal(value)
	case OpDelete:
		if o.Delete == nil {
			return nil, fmt.Errorf("operation %q has no payload", o.Kind)
		}
		value := *o.Delete
		value.Kind = OpDelete
		if err := validateDelete(value); err != nil {
			return nil, err
		}
		return json.Marshal(value)
	case OpSetMeta:
		if o.SetMeta == nil {
			return nil, fmt.Errorf("operation %q has no payload", o.Kind)
		}
		value := *o.SetMeta
		value.Kind = OpSetMeta
		if err := validateSetMeta(value); err != nil {
			return nil, err
		}
		return json.Marshal(value)
	default:
		return nil, fmt.Errorf("unknown operation kind %q", o.Kind)
	}
}

func (o *Op) UnmarshalJSON(data []byte) error {
	var fields map[string]json.RawMessage
	if err := decodeJSON(data, &fields); err != nil {
		return err
	}
	if fields == nil {
		return fmt.Errorf("operation must be a JSON object")
	}
	kindRaw, ok := fields["kind"]
	if !ok {
		return fmt.Errorf("operation requires kind")
	}
	var kind OpKind
	if err := decodeJSON(kindRaw, &kind); err != nil {
		return fmt.Errorf("operation kind: %w", err)
	}
	decoded := Op{Kind: kind}
	switch kind {
	case OpCreate:
		if raw, present := fields["membership"]; present && bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
			return fmt.Errorf("create membership must be an object")
		}
		var value CreateOp
		if err := decodeStrict(data, &value, "kind", "type"); err != nil {
			return err
		}
		if _, present := fields["fields"]; !present && (value.Name != "" || value.Slug != nil) {
			value.Fields = map[string]any{}
		}
		if err := validateCreate(value); err != nil {
			return err
		}
		decoded.Create = &value
	case OpPatch:
		var value PatchOp
		if err := decodeStrict(data, &value, "kind", "target"); err != nil {
			return err
		}
		if _, present := fields["fields"]; !present && (value.Name != "" || value.Slug != nil) {
			value.Fields = map[string]any{}
		}
		if err := validatePatch(value); err != nil {
			return err
		}
		decoded.Patch = &value
	case OpClose:
		var value CloseOp
		if err := decodeStrict(data, &value, "kind", "target"); err != nil {
			return err
		}
		if err := validateClose(value); err != nil {
			return err
		}
		decoded.Close = &value
	case OpReparent:
		var value ReparentOp
		if err := decodeStrict(data, &value, "kind", "target"); err != nil {
			return err
		}
		if err := validateReparent(value); err != nil {
			return err
		}
		decoded.Reparent = &value
	case OpLink, OpUnlink:
		var value LinkOp
		if err := value.UnmarshalJSON(data); err != nil {
			return err
		}
		decoded.Link = &value
	case OpComment:
		var value CommentOp
		if err := decodeStrict(data, &value, "kind", "target", "body"); err != nil {
			return err
		}
		if err := validateComment(value); err != nil {
			return err
		}
		decoded.Comment = &value
	case OpAttach:
		var value AttachOp
		if err := decodeStrict(data, &value, "kind", "target", "attachment"); err != nil {
			return err
		}
		if err := validateAttach(value); err != nil {
			return err
		}
		decoded.Attach = &value
	case OpDelete:
		var value DeleteOp
		if err := decodeStrict(data, &value, "kind", "target"); err != nil {
			return err
		}
		if err := validateDelete(value); err != nil {
			return err
		}
		decoded.Delete = &value
	case OpSetMeta:
		var value SetMetaOp
		if err := decodeStrict(data, &value, "kind", "target", "key", "value"); err != nil {
			return err
		}
		if err := validateSetMeta(value); err != nil {
			return err
		}
		decoded.SetMeta = &value
	default:
		return fmt.Errorf("unknown operation kind %q", kind)
	}
	*o = decoded
	return nil
}
