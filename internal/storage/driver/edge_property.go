package driver

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/buildbetter-app/plugs/internal/core/checkpointmeta"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
)

// ValidateEdgePropertyRef is the shared validation for property-index keyset
// cursors. Every storage engine must reject malformed continuations before
// using the ID in a SQL predicate or an in-memory search.
func ValidateEdgePropertyRef(ref model.Ref) error {
	if err := ref.Validate(); err != nil || !ref.IsID() || !ref.Branch.IsZero() || ref.ID == "" || strings.TrimSpace(ref.ID) != ref.ID || strings.ContainsRune(ref.ID, '\x00') || !utf8.ValidString(ref.ID) {
		return fmt.Errorf("%w: invalid canonical edge index reference", ErrUnsupported)
	}
	_, err := EncodeLockKey(LockKey{Kind: LockRecord, Ref: &ref})
	return err
}

// Each overlay is a complete effective relation catalog. An explicit empty
// overlay disables inherited indexes. The empty project selects the base.
type EdgePropertyCatalog struct {
	// ScopePoints certifies complete physical relation anchors and provider node
	// endpoints. Older catalogs retain their exact digest and cannot answer these queries.
	ScopePoints      bool `json:"scopePoints,omitempty"`
	Relations        map[string]map[string][]ontology.EdgePropertyIndex
	RelationOverlays map[string]map[string]map[string][]ontology.EdgePropertyIndex
	Base             map[string][]ontology.EdgePropertyIndex
	Overlays         map[string]map[string][]ontology.EdgePropertyIndex
	EndpointStatus   *ScopeEndpointStatusPolicy `json:",omitempty"`
}

// ScopeEndpointStatusPolicy groups statuses by their admission to every
// effective scope declaration. Types outside the map cannot be scope targets.
// A nil policy (an older epoch) only permits exact status equality.
type ScopeEndpointStatusPolicy struct {
	Classes map[string]map[string]string
}

func (p *ScopeEndpointStatusPolicy) Equivalent(typ, before, after string) bool {
	if before == after || p == nil || p.Classes == nil || before == "" || after == "" {
		return before == after
	}
	classes, scoped := p.Classes[typ]
	if !scoped {
		return true
	}
	a, knownBefore := classes[before]
	b, knownAfter := classes[after]
	return knownBefore && knownAfter && a == b
}

func (p *ScopeEndpointStatusPolicy) Clone() *ScopeEndpointStatusPolicy {
	if p == nil {
		return nil
	}
	out := &ScopeEndpointStatusPolicy{Classes: maps.Clone(p.Classes)}
	for typ, classes := range p.Classes {
		out.Classes[typ] = maps.Clone(classes)
	}
	return out
}

func (c EdgePropertyCatalog) Effective(project string) map[string][]ontology.EdgePropertyIndex {
	if declarations, ok := c.Overlays[project]; ok {
		return declarations
	}
	return c.Base
}

func (c EdgePropertyCatalog) EffectiveRelation(project, relation string) map[string][]ontology.EdgePropertyIndex {
	if relation == "" {
		return c.Effective(project)
	}
	if relations, ok := c.RelationOverlays[project]; ok {
		return relations[relation]
	}
	return c.Relations[relation]
}

func (c EdgePropertyCatalog) Digest() (string, error) {
	raw, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// BodyDigest binds the trusted projection to the stored JSON image. SQLite
// embeds record bodies as RawMessage; normalize whitespace and HTML escaping
// exactly as that envelope does, preserving number and object-member order.
func EdgePropertyBodyDigest(body []byte) string {
	raw, err := json.Marshal(json.RawMessage(body))
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// Endpoint is the source node admission state used by a compiled scope rule.
// Project on EdgePropertySource binds its effective overlay. Missing metadata
// always invalidates relation coverage on an ordinary node mutation.
type EdgePropertyEndpoint struct {
	Type, Status string
	Archived     bool
}

// ScopeProviderNode is certified at its provider generation. Fields preserve
// the original JSON numbers; these bytes never enter an SQL index key.
type ScopeProviderNode struct {
	// Partition is the provider-owned physical partition, independent of graph membership.
	ID, Type, Status, Name, Partition string
	Fields                            json.RawMessage
}

type EdgePropertySource struct {
	ProviderNode json.RawMessage `json:"providerNode,omitempty"`
	Endpoint     *EdgePropertyEndpoint
	Relation     string
	Anchor       model.Ref
	BodyDigest   string
	Source       model.Ref
	Project      string
	Links        []SourceLink
	Namespace    string
}

type EdgePropertyBuild struct {
	ReadySource model.Ref // protected ontology record used to maintain ordered rows
	// MaintainClosure allows later commits to carry the closure forward when
	// they preserve its typed endpoints and membership edges.
	MaintainClosure     bool
	PublicationDigest   string
	Base                CoreSnapshotExpectation
	OntologyDigest      string
	Catalog             EdgePropertyCatalog
	Sources             []EdgePropertySource
	ProviderGenerations map[string]uint64
	Metadata            *checkpointmeta.Contract `json:"metadata,omitempty"`
	ScopeReady          []ScopeReadyProjection
}

// ScopeReadyProjection is an exact-publication order for a scope whose
// ordinary readiness depends only on compiled row-local facts.
type ScopeReadyProjection struct {
	ScopeReadyKey
	Members, Depth int
	Entries        []ScopeReadyEntry
}

type ScopeReadyKey struct {
	Overlay, Relation, Target, Index string
	Nested                           bool
}

type ScopeReadyEntry struct {
	ID, Type        string
	OrderKey        []byte // nil for a certified member currently ineligible for Ready
	DefaultExcluded bool
	LeaseUntil      *string `json:",omitempty"` // lower bound on effective lease expiry for an otherwise eligible member
}

// ScopeReadyTimeKey encodes legal Ready clocks for chronological comparison
// in both engines. A fixed-width fraction preserves sub-second ordering.
func ScopeReadyTimeKey(at time.Time) string {
	at = at.UTC()
	if at.IsZero() || at.Year() < 0 || at.Year() > 9999 {
		return ""
	}
	return at.Format("2006-01-02T15:04:05.000000000Z")
}

type ScopeReadyQuery struct {
	Key                               ScopeReadyKey
	Now                               time.Time
	OntologyDigest, PublicationDigest string
	MaxCandidates, MaxWork, MaxDepth  int
	Types, Resources, Allowed         []string
	After                             *ScopeReadyPosition
	Limit                             int
	Grouped                           bool
}

type ScopeReadyPage struct {
	IDs    []string
	Last   *ScopeReadyPosition
	More   bool
	Groups map[string]int
}

// ScopeReadyPosition retains the exact tuple observed on the preceding page.
// The next page can seek past it even when that item moves or leaves Ready.
type ScopeReadyPosition struct {
	OrderKey []byte
	MemberID string
}

const MaxScopeReadyPositionBytes = 1024

func (p *ScopeReadyPosition) Valid() bool {
	return p != nil && len(p.OrderKey) != 0 && len(p.OrderKey) <= MaxScopeReadyPositionBytes-len(p.MemberID) &&
		ValidateEdgePropertyRef(model.RefByID(p.MemberID, "0")) == nil
}

func (p *ScopeReadyPosition) Token() (string, error) {
	if !p.Valid() {
		return "", ErrUnsupported
	}
	raw := binary.BigEndian.AppendUint16(nil, uint16(len(p.OrderKey)))
	raw = append(raw, p.OrderKey...)
	raw = append(raw, p.MemberID...)
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

func ParseScopeReadyPosition(token string) (*ScopeReadyPosition, error) {
	if len(token) > base64.RawURLEncoding.EncodedLen(2+MaxScopeReadyPositionBytes) {
		return nil, ErrUnsupported
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(token)
	if err != nil || len(raw) < 4 || base64.RawURLEncoding.EncodeToString(raw) != token {
		return nil, ErrUnsupported
	}
	end := 2 + int(binary.BigEndian.Uint16(raw))
	if end >= len(raw) {
		return nil, ErrUnsupported
	}
	p := &ScopeReadyPosition{OrderKey: raw[2:end], MemberID: string(raw[end:])}
	if !p.Valid() {
		return nil, ErrUnsupported
	}
	return p, nil
}

// ScopeReadyReader returns only a single indexed page or complete grouped
// counts. It refuses when the exact certified publication is unavailable.
type ScopeReadyReader interface {
	SelectScopeReady(context.Context, ScopeReadyQuery) (ScopeReadyPage, error)
}

// EdgePropertyReceiptProgress authenticates a workflow checkpoint advance
// whose item and relation sections were proven unchanged by the receipt-only
// envelope check. It is live reader evidence and never part of the immutable
// edge-property installation digest.
type EdgePropertyReceiptProgress struct {
	StoreID           StoreID
	Incarnation       string
	PublicationDigest string
	Installation      model.Revision
	Namespace         string
	Base, Through     uint64
}

type EdgePropertyCertificate struct {
	// ObservedInventory is the complete current snapshot to fence a dependent
	// write. It is separate from the immutable installation and its digest.
	ObservedInventory map[string]uint64 `json:"-"`
	PublicationDigest string
	StoreID           StoreID
	Incarnation       string
	Revision          model.Revision // pinned reader revision
	Generation        model.Revision // ontology publication that built this index
	// ClosureThrough is the inclusive certified topology interval; zero means the
	// installation revision only. A current view extends it while the membership
	// inputs remain covered.
	ClosureThrough      model.Revision             `json:"-"`
	EndpointStatus      *ScopeEndpointStatusPolicy `json:"-"`
	OntologyDigest      string
	DefinitionsDigest   string
	ProviderGenerations map[string]uint64
	Metadata            *checkpointmeta.Contract     `json:"metadata,omitempty"`
	ReceiptProgress     *EdgePropertyReceiptProgress `json:"-"`
}

// Lookup chooses the declaration in Project's effective catalog and matches
// equivalent declarations across source overlays. Properties supplies actual
// values for a shorthand index; fixed predicates are implicit.
type ScopePointKind string

const (
	ScopeEdgeAnchors      ScopePointKind = "edge_anchors"
	ScopeIncomingAnchors  ScopePointKind = "incoming_edge_anchors"
	ScopeProviderEndpoint ScopePointKind = "provider_endpoint"
)

type EdgePropertyQuery struct {
	ScopePoint                                     ScopePointKind
	OntologyDigest, Project, Relation, Kind, Index string
	Properties                                     model.LinkProperties
	Source, Target                                 *model.Ref
	// SourceAfter is an exclusive source-ID keyset continuation. It lets
	// broad target lookups page without materializing the full source set.
	SourceAfter *model.Ref
	Limit       int
}
type EdgePropertyMatch struct{ Source, Target model.Ref }

// EdgePropertyInstallReader authenticates the original publication only.
// It does not certify current provider generations, graph lifetime or query
// coverage. The exact epoch must be visible in the pinned view.
type EdgePropertyInstallReader interface {
	EdgePropertyInstallation(context.Context, string, model.Revision) (EdgePropertyCertificate, error)
}

// EdgePropertyDefinitionReader verifies the installed definitions and current
// provider inventory. It gives no evidence about current relation membership.
type EdgePropertyDefinitionReader interface {
	EdgePropertyDefinitions(context.Context, string) (EdgePropertyCertificate, error)
}

type EdgePropertyIndexReader interface {
	EdgePropertyCoverage(context.Context, string) (EdgePropertyCertificate, error)
	LookupEdgeProperty(context.Context, EdgePropertyQuery) ([]EdgePropertyMatch, bool, error)
}

// Stage is an explicit complete replacement, including an empty catalog for
// retirement. Ordinary records and provider generations are checked at commit.
// StageEdgePropertySource binds an ordinary final-image projection to a staged
// record. Its last image digest must match when an active index is maintained.
type EdgePropertyIndexWriter interface {
	StageEdgePropertyIndex(context.Context, EdgePropertyBuild) error
	StageEdgePropertySource(context.Context, EdgePropertySource) error
}

// Clone preserves declaration numeric precision and owns every source fact.
func (b EdgePropertyBuild) Clone() (EdgePropertyBuild, error) {
	raw, err := json.Marshal(b.Catalog)
	if err != nil {
		return EdgePropertyBuild{}, err
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var catalog EdgePropertyCatalog
	if err := d.Decode(&catalog); err != nil {
		return EdgePropertyBuild{}, err
	}
	b.Catalog = catalog
	b.ProviderGenerations = maps.Clone(b.ProviderGenerations)
	b.Metadata = b.Metadata.Clone()
	b.ScopeReady = slices.Clone(b.ScopeReady)
	for i := range b.ScopeReady {
		b.ScopeReady[i].Entries = slices.Clone(b.ScopeReady[i].Entries)
		for j := range b.ScopeReady[i].Entries {
			entry := &b.ScopeReady[i].Entries[j]
			entry.OrderKey = bytes.Clone(entry.OrderKey)
			if entry.LeaseUntil != nil {
				until := *entry.LeaseUntil
				entry.LeaseUntil = &until
			}
		}
	}
	b.Sources = slices.Clone(b.Sources)
	for i, s := range b.Sources {
		b.Sources[i].ProviderNode = bytes.Clone(s.ProviderNode)
		if s.Endpoint != nil {
			e := *s.Endpoint
			b.Sources[i].Endpoint = &e
		}
		b.Sources[i].Links = make([]SourceLink, len(s.Links))
		for j, link := range s.Links {
			b.Sources[i].Links[j] = link.Clone()
		}
	}
	return b, nil
}

// ProjectGraphSourceWriter binds an ordinary source's effective overlay to
// its typed graph metadata without a second document decode.
type ProjectGraphSourceWriter interface {
	PutProjectGraphRecord(context.Context, Record, *model.Ref, []SourceLink, string, ...EdgePropertyEndpoint) error
}

// CheckpointSources separates relation-contributing namespaces from authenticated
// relation-free writers. Complete binds both to one atomic graph publication.
type CheckpointSources struct {
	Contributors map[string]uint64
	Metadata     *checkpointmeta.Contract
}

func (s CheckpointSources) Complete() map[string]uint64 {
	out := maps.Clone(s.Contributors)
	if s.Metadata != nil {
		if out == nil {
			out = map[string]uint64{}
		}
		maps.Copy(out, s.Metadata.Observed)
	}
	return out
}
