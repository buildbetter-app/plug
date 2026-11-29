package scopeprojection

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/pipeline"
	"github.com/buildbetter-app/plugs/internal/core/recordimage"
	"github.com/buildbetter-app/plugs/internal/core/scopeclosure"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

func named(s string) bool {
	return s != "" && utf8.ValidString(s) && strings.TrimSpace(s) == s && !strings.ContainsFunc(s, unicode.IsControl)
}

// selectedMembers inspects the original tokens before encoding/json can
// overwrite a duplicate or fold the case of an identity or admission field.
func selectedMembers(raw []byte, keys ...string) (map[string][]byte, error) {
	out := make(map[string][]byte)
	err := model.VisitJSONObject(raw, func(key string, value []byte) error {
		for _, name := range keys {
			if strings.EqualFold(key, name) {
				if key != name || out[name] != nil {
					return fmt.Errorf("noncanonical or repeated member %q", key)
				}
				out[name] = value
				break
			}
		}
		return nil
	})
	return out, err
}

func nonNull(raw []byte, dst any) error {
	if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return fmt.Errorf("unexpected null graph member")
	}
	return json.Unmarshal(raw, dst)
}

type storedNode struct {
	document recordimage.Document
	status   string
	archived bool
}

func decodeNode(row driver.Record) (storedNode, error) {
	var node storedNode
	if !utf8.Valid(row.Body) || !json.Valid(row.Body) {
		return node, fmt.Errorf("invalid node JSON")
	}
	doc, err := pipeline.DecodeDocument(row.Body)
	if err != nil {
		return node, err
	}
	if doc.ID != row.Ref.ID || !named(doc.Type) {
		return node, fmt.Errorf("invalid node identity for %q", row.Ref.ID)
	}
	top, err := selectedMembers(row.Body, "id", "type", "project", "fields", "revision", "status", "archived", "parent", "links")
	if err != nil {
		return node, err
	}
	if top["project"] != nil && (bytes.Equal(top["project"], []byte("null")) || doc.Project != "" && !named(doc.Project)) {
		return node, fmt.Errorf("invalid node project")
	}
	if v := top["revision"]; v != nil {
		var rev model.Revision
		if err := nonNull(v, &rev); err != nil || rev != row.Revision {
			return node, fmt.Errorf("node revision differs from storage")
		}
	}
	if v := top["archived"]; v != nil {
		if err := nonNull(v, &node.archived); err != nil {
			return node, err
		}
	}
	fields, err := selectedMembers(top["fields"], "status")
	if err != nil {
		return node, err
	}
	for _, v := range [][]byte{fields["status"], top["status"]} {
		if v == nil {
			continue
		}
		var s string
		if err := nonNull(v, &s); err != nil || !named(s) || node.status != "" && s != node.status {
			return node, fmt.Errorf("invalid or conflicting node status")
		}
		node.status = s
	}
	if node.status == "" {
		return node, fmt.Errorf("missing node status")
	}
	// Ref.UnmarshalJSON checks the selected arm. Check original names too:
	// an additional case-folded alias could otherwise change that arm's ID.
	if v := top["parent"]; v != nil && !bytes.Equal(v, []byte("null")) {
		if _, err := selectedMembers(v, "id", "branch", "key"); err != nil {
			return node, err
		}
	}
	if v := top["links"]; v != nil {
		var links []struct{ To json.RawMessage }
		if err := nonNull(v, &links); err != nil {
			return node, err
		}
		for _, link := range links {
			if _, err := selectedMembers(link.To, "id", "branch", "key"); err != nil {
				return node, err
			}
		}
	}
	node.document = doc
	return node, nil
}

// ProviderStatus translates the checkpoint's three internal states through
// the same compiled slots used by the workflow service.
func ProviderStatus(e ontology.Effective, typ, status string) (string, bool) {
	switch status {
	case "open":
		return e.InitialStatus(typ)
	case "claimed":
		return e.SlotStatus(typ, ontology.Claim)
	case "closed":
		return e.SlotStatus(typ, ontology.Close)
	default:
		return "", false
	}
}

func (p *projection) addNode(n scopeclosure.Node, project string) error {
	if !named(n.ID) || !named(n.Type) || !named(n.Status) || project != "" && !named(project) {
		return fmt.Errorf("invalid graph node %q", n.ID)
	}
	if _, ok := p.nodes[n.ID]; ok {
		return fmt.Errorf("conflicting graph identities for %q", n.ID)
	}
	n.SourceOverlay = p.snapshot.EffectiveOverlay(project)
	doc, ok := p.documents[n.SourceOverlay]
	if !ok {
		doc = p.snapshot.Effective(project).Document()
		p.documents[n.SourceOverlay] = doc
	}
	typ, typeOK := doc.Types[n.Type]
	w, workflowOK := doc.Workflows[typ.Workflow]
	s, statusOK := doc.Statuses[n.Status]
	if !typeOK || !workflowOK || !statusOK || !slices.Contains(w.Statuses, n.Status) ||
		!n.Archived && (typ.Archived || w.Archived || s.Archived) {
		return fmt.Errorf("node %q has invalid type or status in overlay %q", n.ID, project)
	}
	p.nodes[n.ID] = n
	p.projects[n.ID] = project
	p.graph.Nodes = append(p.graph.Nodes, n)
	return nil
}

// MigratedDocument decodes the core node envelope produced by the sealed
// migration. The caller retains the raw envelope for subsequent field edits.
func MigratedDocument(row driver.Record) (recordimage.Document, string, string, error) {
	n, name, err := migratedNode(row)
	return n.document, name, n.status, err
}

// MigratedEndpoint validates the migrated core envelope and returns the
// same endpoint status, type and archive flag used by graph projection.
func MigratedEndpoint(row driver.Record) (scopeclosure.Node, error) {
	n, _, err := migratedNode(row)
	if err != nil {
		return scopeclosure.Node{}, err
	}
	return scopeclosure.Node{ID: row.Ref.ID, Type: n.document.Type, Status: n.status, Archived: n.archived, Revision: row.Revision}, nil
}

func migratedNode(row driver.Record) (storedNode, string, error) {
	node, err := decodeNode(row)
	if err != nil {
		return storedNode{}, "", err
	}
	var name string
	seen := map[string]bool{}
	// Top-level extensions are copied verbatim as RawMessages when fields
	// change. Never collapse ambiguous members during that reconstruction.
	err = model.VisitJSONObject(row.Body, func(key string, raw []byte) error {
		if seen[key] {
			return fmt.Errorf("duplicate migrated member %q", key)
		}
		seen[key] = true
		switch {
		case strings.EqualFold(key, "labels"):
			return fmt.Errorf("legacy labels mirror in migrated node %q", row.Ref.ID)
		case strings.EqualFold(key, "name"):
			if key != "name" {
				return fmt.Errorf("noncanonical migrated name")
			}
			return nonNull(raw, &name)
		case key == "fields":
			fields := map[string]bool{}
			return model.VisitJSONObject(raw, func(field string, _ []byte) error {
				if fields[field] {
					return fmt.Errorf("duplicate migrated field %q", field)
				}
				fields[field] = true
				return nil
			})
		}
		return nil
	})
	if err != nil {
		return storedNode{}, "", err
	}
	if !seen["status"] || !seen["revision"] || seen["project"] || strings.TrimSpace(name) == "" {
		return storedNode{}, "", fmt.Errorf("invalid migrated envelope for %q", row.Ref.ID)
	}
	if title, exists := node.document.Fields["title"]; exists && title != name {
		return storedNode{}, "", fmt.Errorf("node title differs from its core name")
	}
	return node, name, nil
}
