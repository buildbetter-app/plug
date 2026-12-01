package scopemigration

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"maps"
	"math"
	"slices"
	"strings"

	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// normalizedPins owns and orders inventories before any digest is computed.
func normalizedPins(p Pins) (Pins, error) {
	if !named(p.StoreID) || !named(p.Incarnation) || !(p.SourceOntologyID == "ontology" || strings.HasPrefix(p.SourceOntologyID, "ontology/") && named(p.SourceOntologyID)) || !validDigest(p.SourceOntologyDigest) || !validDigest(p.ArchiveDigest) || !validDigest(p.OntologyDigest) || p.Head == math.MaxUint64 || p.HistoryFloor > p.Head || p.OntologyRevision == 0 || p.OntologyRevision > p.Head {
		return Pins{}, fmt.Errorf("incomplete archive, ontology, revision or index commitments")
	}
	p.IndexRoots = maps.Clone(p.IndexRoots)
	for name, root := range p.IndexRoots {
		if !named(name) || !validDigest(root) {
			return Pins{}, fmt.Errorf("invalid index commitment %q", name)
		}
	}
	p.Providers = slices.Clone(p.Providers)
	slices.SortFunc(p.Providers, func(a, b ProviderPin) int { return cmp.Compare(a.Namespace, b.Namespace) })
	for i, v := range p.Providers {
		if !named(v.Namespace) || !named(v.Binding) || v.Generation == 0 || !validDigest(v.CheckpointDigest) || !validDigest(v.LogicalDigest) || !validDigest(v.InventoryDigest) || (v.OriginDigest != "" && !validDigest(v.OriginDigest)) || (i > 0 && p.Providers[i-1].Namespace == v.Namespace) {
			return Pins{}, fmt.Errorf("invalid or ambiguous provider pin %q", v.Namespace)
		}
		if len(v.LegacyNullReceipts) > driver.SourcePlaneMaxListEntries {
			return Pins{}, fmt.Errorf("legacy null receipt inventory exceeds its bound")
		}
		p.Providers[i].LegacyNullReceipts = slices.Clone(v.LegacyNullReceipts)
		for j, proof := range v.LegacyNullReceipts {
			if !validDigest(proof) || j > 0 && v.LegacyNullReceipts[j-1] >= proof {
				return Pins{}, fmt.Errorf("invalid or unordered legacy null receipt inventory")
			}
		}
	}
	return p, nil
}

type inventory struct {
	pins          Pins
	current       map[string]Version
	names         map[string]bool
	occupied      map[string]bool
	history       []Historical
	routes        []ProviderItem
	partitions    []SourcePartition
	providerNodes []ProviderNode
	digest        string
}

// Names returns sorted names from retained history, current records and the
// pinned provider correspondences and configured source ontology overlays. A trusted allocator may bind these names
// to explicit IDs before Build; Build never mints a second choice on replay.
func Names(input Input) ([]string, error) {
	scan, err := scanInput(input)
	if err != nil {
		return nil, err
	}
	return slices.Sorted(maps.Keys(scan.names)), nil
}

func scanInput(input Input) (inventory, error) {
	var s inventory
	var err error
	s.pins, err = normalizedPins(input.Pins)
	if err != nil {
		return s, err
	}
	if len(input.SourceOntologyBody) == 0 || bytesHash(input.SourceOntologyBody) != s.pins.SourceOntologyDigest {
		return s, fmt.Errorf("installed protected ontology required at the pinned digest")
	}
	if s.pins.HistoryFloor != 0 && !input.BaselineComplete {
		return s, fmt.Errorf("retained history requires a complete floor snapshot")
	}
	s.current = map[string]Version{}
	s.occupied = map[string]bool{}
	s.names = map[string]bool{}
	installed, err := ontology.DecodeSource(input.SourceOntologyBody)
	if err != nil {
		return s, err
	}
	for name := range installed.Overlays {
		if !named(name) {
			return s, fmt.Errorf("invalid legacy ontology overlay name %q", name)
		}
		s.names[name] = true
	}
	input.Versions = slices.Clone(input.Versions)
	slices.SortFunc(input.Versions, func(a, b Version) int { return cmp.Or(cmp.Compare(a.ID, b.ID), cmp.Compare(a.Revision, b.Revision)) })
	input.ReservedKeys = slices.Sorted(slices.Values(input.ReservedKeys))
	for _, key := range input.ReservedKeys {
		if !named(key) {
			return s, fmt.Errorf("empty or malformed reserved key")
		}
		s.occupied[key] = true
	}
	slugOwners := map[string]string{}
	slugRetired := map[string]bool{}
	h := sha256.New()
	sourcePins := s.pins
	sourcePins.IndexRoots = nil // coverage certifies the scan; the source digest precedes that certification
	if err := hashRecord(h, sourcePins); err != nil {
		return s, err
	}
	if err := hashRecord(h, input.ReservedKeys); err != nil {
		return s, err
	}
	var previousID, previousSlug string
	for i, version := range input.Versions {
		first := i == 0 || previousID != version.ID
		if !named(version.ID) || version.Revision == 0 || version.Revision > s.pins.Head || (!first && version.Revision == input.Versions[i-1].Revision) {
			return s, fmt.Errorf("invalid or duplicate version %q at %d", version.ID, version.Revision)
		}
		if version.Baseline {
			if !first || !input.BaselineComplete || version.Deleted || s.pins.HistoryFloor == 0 || version.Revision > s.pins.HistoryFloor {
				return s, fmt.Errorf("invalid floor baseline %q", version.ID)
			}
		} else if version.Revision <= s.pins.HistoryFloor {
			return s, fmt.Errorf("unmarked version at or below floor %q", version.ID)
		}
		if first {
			previousSlug = ""
		}
		entry := Historical{ID: version.ID, Revision: version.Revision}
		s.occupied[version.ID] = true
		slug := ""
		if version.Deleted {
			if len(version.Body) > 0 || first {
				return s, fmt.Errorf("orphan deletion or deletion with body for %q", version.ID)
			}
			delete(s.current, version.ID)
		} else {
			row, err := readLegacy(version.ID, version.Body)
			if err != nil {
				return s, err
			}
			slug = row.slug
			if row.name != "" {
				s.names[row.name] = true
			}
			s.current[version.ID] = version
			entry.BodyDigest = bytesHash(version.Body)
		}
		if previousSlug != "" && previousSlug != slug {
			slugRetired[previousSlug] = true
		}
		if slug != "" {
			if owner, used := slugOwners[slug]; (used && owner != version.ID) || slugRetired[slug] {
				return s, fmt.Errorf("conflicting or retired slug %q", slug)
			}
			slugOwners[slug] = version.ID
		}
		s.history = append(s.history, entry)
		if err := hashRecord(h, entry); err != nil {
			return s, err
		}
		previousID, previousSlug = version.ID, slug
	}
	for slug := range slugOwners {
		if s.occupied[slug] {
			return s, fmt.Errorf("slug/ID or archived key collision %q", slug)
		}
		s.occupied[slug] = true
	}
	providers := map[string]bool{}
	for _, p := range s.pins.Providers {
		providers[p.Namespace] = true
	}
	s.partitions = slices.Clone(input.SourcePartitions)
	slices.SortFunc(s.partitions, func(a, b SourcePartition) int {
		return cmp.Or(cmp.Compare(a.Provider, b.Provider), cmp.Compare(a.Name, b.Name))
	})
	for i, partition := range s.partitions {
		if !providers[partition.Provider] || !named(partition.Name) || (i > 0 && s.partitions[i-1] == partition) {
			return s, fmt.Errorf("invalid or repeated source partition %q/%q", partition.Provider, partition.Name)
		}
		s.names[partition.Name] = true
		if err := hashRecord(h, partition); err != nil {
			return s, err
		}
	}
	s.routes = slices.Clone(input.ProviderItems)
	slices.SortFunc(s.routes, func(a, b ProviderItem) int {
		return cmp.Or(cmp.Compare(a.Provider, b.Provider), cmp.Compare(a.SourceName, b.SourceName), cmp.Compare(a.Plane, b.Plane), cmp.Compare(a.SourceID, b.SourceID), cmp.Compare(a.ID, b.ID))
	})
	reservedBeforeProviders := maps.Clone(s.occupied)
	s.providerNodes = slices.Clone(input.ProviderNodes)
	slices.SortFunc(s.providerNodes, func(a, b ProviderNode) int { return cmp.Compare(a.ID, b.ID) })
	providerNodes := map[string]ProviderNode{}
	for _, node := range s.providerNodes {
		if !providers[node.Provider] || !named(node.ID) || !named(node.Type) || !named(node.ScopeName) || !named(node.Status) || s.occupied[node.ID] {
			return s, fmt.Errorf("invalid or conflicting provider-owned node %q", node.ID)
		}
		providerNodes[node.ID] = node
		s.occupied[node.ID] = true
		s.names[node.ScopeName] = true
		if err := hashRecord(h, node); err != nil {
			return s, err
		}
	}
	for i, row := range s.routes {
		if !providers[row.Provider] || !named(row.Plane) || !named(row.SourceName) || !named(row.SourceID) || (row.ID != "" && !named(row.ID)) || (row.Live && (!named(row.ID) || !named(row.Type))) {
			return s, fmt.Errorf("incomplete provider route %q/%q", row.Provider, row.SourceID)
		}
		if row.ScopeName != "" {
			if !named(row.ScopeName) {
				return s, fmt.Errorf("invalid provider owner %q", row.ID)
			}
			s.names[row.ScopeName] = true
		}
		if row.Live && !row.Durable && (!named(row.ScopeName) || !named(row.Status)) {
			return s, fmt.Errorf("live provider item %q lacks observed owner or status", row.ID)
		}
		if i > 0 {
			prior := s.routes[i-1]
			if prior.Provider == row.Provider && prior.SourceName == row.SourceName && prior.Plane == row.Plane && prior.SourceID == row.SourceID && prior.Durable == row.Durable {
				return s, fmt.Errorf("duplicate provider route %q/%q", row.Provider, row.SourceID)
			}
		}
		s.names[row.SourceName] = true
		if row.ID != "" {
			if node, ok := providerNodes[row.ID]; ok && row.Live && (node.Provider != row.Provider || node.Type != row.Type || node.ScopeName != row.ScopeName || node.Status != row.Status || row.Durable) {
				return s, fmt.Errorf("route disagrees with provider-owned node %q", row.ID)
			}
			if row.Live && !row.Durable && reservedBeforeProviders[row.ID] {
				return s, fmt.Errorf("provider target conflicts with reserved identity %q", row.ID)
			}
			if _, collides := slugOwners[row.ID]; collides {
				return s, fmt.Errorf("provider ID collides with slug %q", row.ID)
			}
			s.occupied[row.ID] = true
		}
		if err := hashRecord(h, row); err != nil {
			return s, err
		}
	}
	s.digest = hex.EncodeToString(h.Sum(nil))
	return s, nil
}
