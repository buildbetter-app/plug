package driver

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"maps"
	"slices"

	"github.com/buildbetter-app/plugs/internal/core/checkpointmeta"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
)

// Each overlay is a complete effective relation catalog. An explicit empty
// overlay disables inherited indexes. The empty project selects the base.
type EdgePropertyCatalog struct {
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

type EdgePropertySource struct {
	Endpoint   *EdgePropertyEndpoint
	Relation   string
	Anchor     model.Ref
	BodyDigest string
	Source     model.Ref
	Project    string
	Links      []SourceLink
	Namespace  string
}

type EdgePropertyBuild struct {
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
	ObservedInventory   map[string]uint64 `json:"-"`
	PublicationDigest   string
	StoreID             StoreID
	Incarnation         string
	Revision            model.Revision             // pinned reader revision
	Generation          model.Revision             // ontology publication that built this index
	ClosureThrough      model.Revision             `json:"-"` // current view when membership inputs remain covered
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
type EdgePropertyQuery struct {
	OntologyDigest, Project, Relation, Kind, Index string
	Properties                                     model.LinkProperties
	Source, Target                                 *model.Ref
	Limit                                          int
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
	b.Sources = slices.Clone(b.Sources)
	for i, s := range b.Sources {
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
