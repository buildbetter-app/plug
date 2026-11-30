package scopecoverage

import (
	"bytes"
	"encoding/json"
	"maps"
	"slices"
	"strings"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// Direct ranks use the same bucket identity as LookupEdgeProperty. The
// selected overlay chooses the declaration and the order; a source in any
// overlay can contribute if its relation, kind and compiled index match.
func directReadyMemberships(catalog driver.EdgePropertyCatalog, snapshot ontology.Snapshot, overlay string, sources []driver.EdgePropertySource) (map[driver.ScopeReadyKey][]string, error) {
	type declaration struct{ overlay, relation, kind string }
	type rule struct {
		index      string
		properties model.LinkProperties
	}
	rules := map[declaration]rule{}
	sourceOverlays := append([]string{""}, slices.Sorted(maps.Keys(catalog.RelationOverlays))...)
	for name, relation := range snapshot.Effective(overlay).Document().ScopeRelations {
		if relation.Archived {
			continue
		}
		index, ok := ontology.ScopeMembershipIndex(relation)
		if !ok {
			continue
		}
		// Storage includes the complete JSON declaration in its bucket key,
		// including index name, direction, covered endpoint and predicate.
		want, err := json.Marshal(index)
		if err != nil {
			return nil, err
		}
		r := rule{index: index.Name, properties: model.LinkProperties{}}
		for path, value := range index.Predicate {
			if property, ok := strings.CutPrefix(path, "properties."); ok {
				raw, err := json.Marshal(value)
				if err != nil {
					return nil, err
				}
				r.properties[property] = raw
			}
		}
		for _, sourceOverlay := range sourceOverlays {
			for _, candidate := range catalog.EffectiveRelation(sourceOverlay, name)[relation.EdgeKind] {
				if candidate.Name != index.Name {
					continue
				}
				got, err := json.Marshal(candidate)
				if err != nil {
					return nil, err
				}
				if bytes.Equal(got, want) {
					rules[declaration{sourceOverlay, name, relation.EdgeKind}] = r
				}
			}
		}
	}
	members := map[driver.ScopeReadyKey][]string{}
	for _, source := range sources {
		sourceOverlay := snapshot.EffectiveOverlay(source.Project)
		for _, link := range source.Links {
			relation := link.Relation
			if relation == "" {
				relation = source.Relation
			}
			r, ok := rules[declaration{sourceOverlay, relation, link.Kind}]
			if !ok || !link.Active || !matchesIndexedProperties(link.Properties, r.properties) {
				continue
			}
			scope := driver.ScopeReadyKey{Overlay: overlay, Relation: relation, Target: link.To.ID, Index: r.index}
			members[scope] = append(members[scope], source.Source.ID)
		}
	}
	for scope, ids := range members {
		slices.Sort(ids)
		members[scope] = slices.Compact(ids)
	}
	return members, nil
}

func matchesIndexedProperties(properties, predicate model.LinkProperties) bool {
	for property, value := range predicate {
		if !bytes.Equal(properties[property], value) {
			return false
		}
	}
	return true
}
