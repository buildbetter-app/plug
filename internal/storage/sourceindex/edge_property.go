package sourceindex

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"strings"
	"unicode/utf8"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/recordimage"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

type PropertyStage struct {
	Build   *driver.EdgePropertyBuild
	Sources map[string]driver.EdgePropertySource
}

func (s *PropertyStage) StageBuild(b driver.EdgePropertyBuild) error {
	if s.Build != nil {
		return fmt.Errorf("%w: duplicate edge index publication", driver.ErrUnsupported)
	}
	clone, err := b.Clone()
	if err != nil {
		return err
	}
	if clone.Metadata != nil {
		for key, gen := range clone.Metadata.Observed {
			if _, collision := clone.ProviderGenerations[key]; collision || gen == 0 {
				return driver.ErrUnsupported
			}
			if _, ok := clone.Metadata.Owner(key); !ok {
				return driver.ErrUnsupported
			}
		}
	}
	if !digestOK(clone.OntologyDigest) || clone.PublicationDigest != "" && !digestOK(clone.PublicationDigest) {
		return fmt.Errorf("%w: invalid edge index ontology digest", driver.ErrUnsupported)
	}
	for ns := range clone.ProviderGenerations {
		if err := driver.ValidateCheckpointKey(ns); err != nil {
			return err
		}
	}
	seen := map[[2]string]bool{}
	for _, source := range clone.Sources {
		if err := validateSource(source); err != nil {
			return err
		}
		k := [2]string{source.Namespace, source.Anchor.ID}
		if seen[k] {
			return fmt.Errorf("%w: duplicate edge index anchor", driver.ErrUnsupported)
		}
		seen[k] = true
		if source.Namespace != "" && clone.ProviderGenerations[source.Namespace] == 0 {
			return fmt.Errorf("%w: unbound provider source", driver.ErrUnsupported)
		}
	}
	s.Build = &clone
	return nil
}

func digestOK(s string) bool {
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == sha256.Size && strings.ToLower(s) == s
}

// Physical anchors and provider node references can contain slashes. The
// hierarchy sentinel component grammar applies only to its own index.
func propertyRef(r model.Ref) error {
	return driver.ValidateEdgePropertyRef(r)
}
func validateSource(s driver.EdgePropertySource) error {
	if err := propertyRef(s.Anchor); err != nil {
		return err
	}
	if err := propertyRef(s.Source); err != nil {
		return err
	}
	if s.Namespace == "" && !digestOK(s.BodyDigest) {
		return fmt.Errorf("%w: missing edge index source image digest", driver.ErrUnsupported)
	}
	for _, l := range s.Links {
		if l.Kind == "" || len(l.Kind) > driver.SourceLinkMaxKindBytes || !utf8.ValidString(l.Kind) {
			return fmt.Errorf("%w: invalid edge index kind", driver.ErrUnsupported)
		}
		if err := propertyRef(l.To); err != nil {
			return err
		}
		if err := model.ValidateLinkProperties(l.Properties); err != nil {
			return err
		}
	}
	return nil
}

func (s *PropertyStage) StageSource(source driver.EdgePropertySource) error {
	if err := validateSource(source); err != nil {
		return err
	}
	if source.Namespace != "" {
		return fmt.Errorf("%w: provider projections require a generation build", driver.ErrUnsupported)
	}
	links := make([]driver.SourceLink, len(source.Links))
	for i, link := range source.Links {
		links[i] = link.Clone()
	}
	source.Links = links
	if source.Endpoint != nil {
		e := *source.Endpoint
		source.Endpoint = &e
	}
	if s.Sources == nil {
		s.Sources = make(map[string]driver.EdgePropertySource)
	}
	s.Sources[key(source.Anchor)] = source
	return nil
}

// ChangeSource supplies only the final stage for an ordinary anchor. Raw
// writes cannot extend certified coverage even if a previous stage existed.
func (s *PropertyStage) ChangeSource(record driver.Record, d Declaration) (driver.EdgePropertySource, error) {
	if IsImportedSourceEdge(record) {
		return driver.EdgePropertySource{}, fmt.Errorf("%w: cannot index an imported source edge mutation", driver.ErrUnsupported)
	}
	id := key(record.Ref)
	if source, ok := s.Sources[id]; ok {
		if source.BodyDigest != driver.EdgePropertyBodyDigest(record.Body) {
			return source, fmt.Errorf("%w: stale edge index projection", driver.ErrUnsupported)
		}
		return source, nil
	}
	if record.Kind == "bead" && d.Graph && d.Project != nil {
		return driver.EdgePropertySource{Source: record.Ref, Anchor: record.Ref, Project: *d.Project, Links: d.Links, Endpoint: d.Endpoint}, nil
	}
	return driver.EdgePropertySource{}, fmt.Errorf("%w: missing complete edge index projection for %s", driver.ErrUnsupported, record.Ref.ID)
}

// OrdinaryBuild is consumed by VerifyImage once for every final ordinary
// source. Pending entries or an unlisted record invalidate the entire build.
func OrdinaryBuild(b *driver.EdgePropertyBuild) map[string]string {
	out := map[string]string{}
	for _, s := range b.Sources {
		if s.Namespace == "" {
			out[key(s.Anchor)] = s.BodyDigest
		}
	}
	return out
}

// IsImportedSourceEdge identifies dependency provenance outside the property index.
func IsImportedSourceEdge(row driver.Record) bool {
	return row.Kind == "edge" && recordimage.IsImportedSourceEdgeID(row.Ref.ID)
}

// CheckImportedSourceEdgeMutation protects both the final image and its prior
// identity. A nil after image represents a staged deletion.
func CheckImportedSourceEdgeMutation(before driver.Record, after *driver.Record) error {
	if after != nil && IsImportedSourceEdge(*after) {
		before = *after
	}
	if IsImportedSourceEdge(before) {
		return fmt.Errorf("%w: cannot change imported source edge %q after cutover", driver.ErrUnsupported, before.Ref.ID)
	}
	return nil
}

// PropertyCutover reads the boundary from the final durable marker row.
// A tombstone keeps the write fence in force but cannot authorize a rebuild.
func PropertyCutover(marker driver.Record, tombstoned, rebuilding bool) (model.Revision, error) {
	if tombstoned {
		if rebuilding {
			return "", fmt.Errorf("%w: edge index cutover marker was deleted", driver.ErrUnsupported)
		}
		return "", nil
	}
	if marker.Kind == "" && marker.Revision == "" {
		return "", nil
	}
	if marker.Kind != "migration" || marker.Revision.Validate() != nil || marker.Revision.IsZero() ||
		marker.Revision.String() != string(marker.Revision) {
		return "", fmt.Errorf("%w: invalid edge index cutover marker", driver.ErrUnsupported)
	}
	return marker.Revision, nil
}

func VerifyImage(pending map[string]string, id string, row driver.Record, cutover model.Revision) error {
	want, ok := pending[id]
	if IsImportedSourceEdge(row) {
		if ok || row.Ref.Validate() != nil || !row.Ref.IsID() || !row.Ref.Branch.IsZero() || key(row.Ref) != id ||
			row.Revision.Validate() != nil || row.Revision.IsZero() || row.Revision.String() != string(row.Revision) {
			return fmt.Errorf("%w: invalid imported source edge %q in edge index publication", driver.ErrUnsupported, row.Ref.ID)
		}
		if !cutover.IsZero() {
			if order, err := row.Revision.Compare(cutover); err != nil || order >= 0 {
				return fmt.Errorf("%w: imported source edge %q revised at or after cutover", driver.ErrUnsupported, row.Ref.ID)
			}
		}
		return nil
	}
	if !ok || want != driver.EdgePropertyBodyDigest(row.Body) {
		return fmt.Errorf("%w: edge index build omits or changes a live anchor", driver.ErrUnsupported)
	}
	delete(pending, id)
	return nil
}

type PropertyFact struct{ Bucket, Source, Target string }

func bucket(relation, kind string, index ontology.EdgePropertyIndex, link driver.SourceLink) (string, bool, error) {
	// The authenticated relation is distinct from the general edge-kind index.
	// The definition is part of the key so overlay replacements never mix.
	def, err := json.Marshal(index)
	if err != nil {
		return "", false, err
	}
	if v, ok := index.Predicate["active"]; ok {
		flag, isBool := v.(bool)
		if !isBool || !flag || relation == "" {
			return "", false, fmt.Errorf("%w: invalid active relation predicate", driver.ErrUnsupported)
		}
		if !link.Active {
			return "", false, nil
		}
		index.Predicate = maps.Clone(index.Predicate)
		delete(index.Predicate, "active")
	}
	var predicate []byte
	if len(index.Predicate) > 0 || index.Property != "" {
		raw, found, err := PropertyIndexKey(kind, index, link)
		if !found || err != nil {
			return "", false, err
		}
		predicate = raw
	}
	value, err := json.Marshal([]any{relation, kind, json.RawMessage(def), predicate})
	return string(value), err == nil, err
}

func SourceFacts(c driver.EdgePropertyCatalog, s driver.EdgePropertySource) (map[PropertyFact]bool, error) {
	facts := map[PropertyFact]bool{}
	if c.ScopePoints {
		// Include retired anchors too; the core decoder determines membership
		// from the authoritative version at the requested revision.
		if s.Namespace == "" && s.Relation != "" {
			facts[PropertyFact{string(driver.ScopeEdgeAnchors), s.Source.ID, s.Anchor.ID}] = true
			for _, link := range s.Links {
				facts[PropertyFact{string(driver.ScopeIncomingAnchors), link.To.ID, s.Anchor.ID}] = true
			}
		}
		if s.Namespace != "" && len(s.ProviderNode) > 0 {
			hash := sha256.Sum256(s.ProviderNode)
			facts[PropertyFact{string(driver.ScopeProviderEndpoint), s.Source.ID, hex.EncodeToString(hash[:])}] = true
		}
	}
	for _, link := range s.Links {
		relation := link.Relation
		if relation == "" {
			relation = s.Relation
		}
		partitions := []string{""}
		if relation != "" {
			partitions = append(partitions, relation)
		}
		for _, part := range partitions {
			for _, index := range c.EffectiveRelation(s.Project, part)[link.Kind] {
				k, match, err := bucket(part, link.Kind, index, link)
				if err != nil {
					return nil, err
				}
				if match {
					facts[PropertyFact{k, s.Source.ID, link.To.ID}] = true
				}
			}
		}
	}
	return facts, nil
}

func QueryBucket(c driver.EdgePropertyCatalog, q driver.EdgePropertyQuery) (string, error) {
	if q.Limit < 0 || q.Limit > driver.SourceLinkMaxLimit {
		return "", fmt.Errorf("%w: invalid edge index page limit", driver.ErrUnsupported)
	}
	for _, r := range []*model.Ref{q.Source, q.Target} {
		if r != nil {
			if err := propertyRef(*r); err != nil {
				return "", err
			}
		}
	}
	if q.ScopePoint != "" {
		if !c.ScopePoints || q.Source == nil || q.Target != nil || q.Project != "" || q.Relation != "" || q.Kind != "" || q.Index != "" || len(q.Properties) != 0 ||
			(q.ScopePoint != driver.ScopeEdgeAnchors && q.ScopePoint != driver.ScopeIncomingAnchors && q.ScopePoint != driver.ScopeProviderEndpoint) {
			return "", driver.ErrUnsupported
		}
		return string(q.ScopePoint), nil
	}
	if err := model.ValidateLinkProperties(q.Properties); err != nil {
		return "", err
	}
	for _, index := range c.EffectiveRelation(q.Project, q.Relation)[q.Kind] {
		if index.Name != q.Index {
			continue
		}
		props := maps.Clone(q.Properties)
		if props == nil {
			props = model.LinkProperties{}
		}
		for path, v := range index.Predicate {
			if path == "active" {
				continue
			}
			p := strings.TrimPrefix(path, "properties.")
			raw, err := json.Marshal(v)
			if err != nil {
				return "", err
			}
			if given, ok := props[p]; ok && !bytes.Equal(raw, given) {
				return "", fmt.Errorf("%w: predicate differs from declared value", driver.ErrUnsupported)
			}
			props[p] = raw
		}
		for k := range props {
			if _, ok := index.Predicate["properties."+k]; !ok && index.Property != k {
				return "", fmt.Errorf("%w: property outside declared index", driver.ErrUnsupported)
			}
		}
		k, match, err := bucket(q.Relation, q.Kind, index, driver.SourceLink{Properties: props, Active: true})
		if err != nil {
			return "", err
		}
		if !match {
			return "", fmt.Errorf("%w: missing index value", driver.ErrUnsupported)
		}
		return k, nil
	}
	return "", fmt.Errorf("%w: undeclared edge index", driver.ErrUnsupported)
}

func CheckGenerations(want, got map[string]uint64) error {
	for ns, v := range got {
		if want[ns] != v {
			return driver.ErrCheckpointConflict
		}
	}
	for ns, v := range want {
		if got[ns] != v {
			return driver.ErrCheckpointConflict
		}
	}
	return nil
}

type endpointAdmission struct {
	Project string
	State   driver.EdgePropertyEndpoint
	// Removing the last embedded membership still changes the closure, even
	// when the replacement has no links and could otherwise look neutral.
	Relations bool `json:",omitempty"`
}

// HasScopeRelations reports whether this source can change scope topology.
func HasScopeRelations(s driver.EdgePropertySource) bool {
	if s.Relation != "" {
		return true
	}
	for _, link := range s.Links {
		if link.Relation != "" {
			return true
		}
	}
	return false
}

// EndpointKey retains admission inputs and whether this anchor supplied
// membership relations. Ordinary rows keep their existing token encoding.
func EndpointKey(s driver.EdgePropertySource) string {
	if s.Endpoint == nil || s.Endpoint.Type == "" || s.Endpoint.Status == "" {
		return ""
	}
	raw, _ := json.Marshal(endpointAdmission{Project: s.Project, State: *s.Endpoint, Relations: HasScopeRelations(s)})
	return string(raw)
}

// Preserve the certified overlay for an unchanged endpoint whose migrated
// record no longer stores a project. The stored status remains a representative
// of its class for the lifetime of this epoch.
func EndpointUnchanged(previous string, s *driver.EdgePropertySource, policy *driver.ScopeEndpointStatusPolicy, preserveOverlay bool) bool {
	if previous == "" || s.Endpoint == nil {
		return false
	}
	var admitted endpointAdmission
	// Gaining or losing embedded membership relations changes the closure, even when
	// the status class is the same.
	if json.Unmarshal([]byte(previous), &admitted) != nil || admitted.State.Type != s.Endpoint.Type ||
		admitted.State.Archived != s.Endpoint.Archived || admitted.Relations != HasScopeRelations(*s) ||
		!policy.Equivalent(s.Endpoint.Type, admitted.State.Status, s.Endpoint.Status) {
		return false
	}
	if preserveOverlay && s.Project == "" {
		s.Project = admitted.Project
	}
	return admitted.Project == s.Project
}
func HasRelationIndexes(c driver.EdgePropertyCatalog) bool {
	if len(c.Relations) > 0 {
		return true
	}
	for _, rels := range c.RelationOverlays {
		if len(rels) > 0 {
			return true
		}
	}
	return false
}

// CheckCheckpointSources checks admitted providers at their exact generation.
// Changed and newly observed metadata is decoded with its owner contract.
// An unchanged metadata generation was authenticated at the publication fence.
func CheckCheckpointSources(s driver.CheckpointSources, got map[string]uint64, all bool, load func(string, uint64) ([]byte, error)) error {
	for key, expected := range s.Contributors {
		if got[key] != expected {
			return driver.ErrCheckpointConflict
		}
	}
	if s.Metadata != nil {
		for key, expected := range s.Metadata.Observed {
			if got[key] < expected {
				return driver.ErrCheckpointConflict
			}
		}
	}
	for key, generation := range got {
		if _, isProvider := s.Contributors[key]; isProvider {
			continue
		}
		owner, ok := s.Metadata.Owner(key)
		if !ok {
			return driver.ErrCheckpointConflict
		}
		if !all && s.Metadata.Observed[key] == generation {
			continue
		}
		raw, err := load(key, generation)
		if err != nil {
			return err
		}
		if len(raw) > driver.SourcePlaneMaxPlanBytes {
			return driver.ErrUnsupported
		}
		if err := owner.Validate(key, raw); err != nil {
			return fmt.Errorf("%w: invalid checkpoint owner payload: %v", driver.ErrCheckpointConflict, err)
		}
	}
	return nil
}

// ReceiptProgress is the storage-local result of verifying every receipt-only
// checkpoint CAS after one installation. It cannot be moved to another root.
type ReceiptProgress struct {
	StoreID      driver.StoreID `json:"storeId"`
	Incarnation  string         `json:"incarnation"`
	Publication  string         `json:"publication"`
	Installation model.Revision `json:"installation"`
	Namespace    string         `json:"namespace"`
	Base         uint64         `json:"base"`
	Through      uint64         `json:"through"`
}

func (p *ReceiptProgress) Covers(cert driver.EdgePropertyCertificate) bool {
	if p == nil {
		return false
	}
	base, ok := cert.ProviderGenerations[p.Namespace]
	return ok && p.Namespace == driver.SourcePlaneWorkflowNamespaceV1 && p.Through > base && p.Base == base &&
		cert.PublicationDigest != "" && p.Publication == cert.PublicationDigest && p.StoreID == cert.StoreID &&
		p.Incarnation == cert.Incarnation && p.Installation == cert.Generation
}
func AdvanceReceipt(cert driver.EdgePropertyCertificate, progress *ReceiptProgress, before, after driver.Checkpoint) *ReceiptProgress {
	key := driver.SourcePlaneWorkflowNamespaceV1
	base, ok := cert.ProviderGenerations[key]
	if !ok || cert.Metadata == nil || cert.PublicationDigest == "" {
		return nil
	}
	expected := base
	if progress.Covers(cert) {
		expected = progress.Through
	}
	if expected != before.Generation || !driver.WorkflowReceiptOnly(before, after) {
		return nil
	}
	return &ReceiptProgress{StoreID: cert.StoreID, Incarnation: cert.Incarnation, Publication: cert.PublicationDigest, Installation: cert.Generation, Namespace: key, Base: base, Through: after.Generation}
}
