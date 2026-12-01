package recordimage

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"unicode"

	"github.com/buildbetter-app/plugs/internal/core/model"
)

// ImportedSourceEdgePrefix identifies dependency provenance retained by source import.
const ImportedSourceEdgePrefix = "source/edge/"

// IsImportedSourceEdgeID recognizes a nonempty, valid dependency mirror ID.
func IsImportedSourceEdgeID(id string) bool {
	return strings.HasPrefix(id, ImportedSourceEdgePrefix) && len(id) > len(ImportedSourceEdgePrefix) && validNodeKey(id)
}

// NodeRef identifies a branch-zero graph node by its immutable ID and type.
type NodeRef struct {
	Type string `json:"type"`
	ID   string `json:"id"`
}

func validNodeKey(s string) bool {
	return strings.TrimSpace(s) == s && s != "" && !strings.ContainsFunc(s, unicode.IsControl)
}

func (n *NodeRef) UnmarshalJSON(raw []byte) error {
	var value NodeRef
	if err := model.DecodeLinkMembers(raw, map[string]any{"type": &value.Type, "id": &value.ID}); err != nil {
		return err
	}
	if !validNodeKey(value.Type) || !validNodeKey(value.ID) {
		return fmt.Errorf("typed node reference requires type and id")
	}
	*n = value
	return nil
}

// Edge is the standalone persisted relation image. SourceRevision, SourceName
// and Provider carry optional provenance of an imported or migrated edge.
type Edge struct {
	Kind           string               `json:"kind"`
	Relation       string               `json:"relation"`
	Source         NodeRef              `json:"source"`
	Target         NodeRef              `json:"target"`
	Properties     model.LinkProperties `json:"properties,omitempty"`
	Revision       uint64               `json:"revision"`
	SourceRevision uint64               `json:"sourceRevision,omitempty"`
	SourceName     string               `json:"sourceName,omitempty"`
	Provider       string               `json:"provider,omitempty"`
	Archived       bool                 `json:"archived,omitempty"`
}

// StorageID preserves the physical identity of a relationship across migration
// and ordinary transactions. The property values and revision are mutable.
func (e Edge) StorageID() string {
	raw, _ := json.Marshal([]string{e.Relation, e.Source.Type, e.Source.ID, e.Target.Type, e.Target.ID})
	digest := sha256.Sum256(raw)
	return "migration/projects-as-nodes/v1/edge/" + hex.EncodeToString(digest[:])
}

// ChangedPaths names the relation, its target and the supplied property values
// in the member's logical link set.
func (e Edge) ChangedPaths() []string {
	escape := func(s string) string { return strings.ReplaceAll(strings.ReplaceAll(s, "~", "~0"), "/", "~1") }
	path := "/links/" + escape(e.Relation) + "/" + escape(e.Target.ID)
	paths := []string{path}
	for k := range e.Properties {
		paths = append(paths, path+"/properties/"+escape(k))
	}
	sort.Strings(paths)
	return paths
}

func DecodeEdge(raw []byte) (Edge, error) {
	var e Edge
	var archived *bool
	var sourceRevision *uint64
	var sourceName, provider *string
	members := map[string]any{"kind": &e.Kind, "relation": &e.Relation, "source": &e.Source, "target": &e.Target, "properties": &e.Properties, "revision": &e.Revision, "archived": &archived, "sourceRevision": &sourceRevision, "sourceName": &sourceName, "provider": &provider}
	if err := model.DecodeLinkMembers(raw, members); err != nil {
		return Edge{}, err
	}
	if !model.ValidLinkKind(e.Kind) || !validNodeKey(e.Relation) || e.Source.ID == "" || e.Target.ID == "" || e.Revision == 0 {
		return Edge{}, fmt.Errorf("relation requires kind, relation, revision and typed endpoints")
	}
	if _, missing := members["archived"]; !missing {
		if archived == nil {
			return Edge{}, fmt.Errorf("archived must be boolean")
		}
		e.Archived = *archived
	}
	if _, missing := members["sourceRevision"]; !missing {
		if sourceRevision == nil || *sourceRevision == 0 || *sourceRevision > e.Revision {
			return Edge{}, fmt.Errorf("invalid relation source revision")
		}
		e.SourceRevision = *sourceRevision
	}
	for key, field := range map[string]**string{"sourceName": &sourceName, "provider": &provider} {
		if _, missing := members[key]; !missing && (*field == nil || !validNodeKey(**field)) {
			return Edge{}, fmt.Errorf("invalid %s", key)
		}
	}
	if sourceName != nil {
		e.SourceName = *sourceName
	}
	if provider != nil {
		e.Provider = *provider
	}
	return e, nil
}

// UnmarshalJSON shares persisted-image validation with generic JSON readers.
func (e *Edge) UnmarshalJSON(data []byte) error {
	value, err := DecodeEdge(data)
	if err == nil {
		*e = value
	}
	return err
}

var _ json.Unmarshaler = (*Edge)(nil)
