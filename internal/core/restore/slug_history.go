package restore

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/pipeline"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// checkSlugHistory starts from the authenticated inventory at R. The
// changeset log enumerates every subsequent node edit and its retained
// version supplies the slug (including absence). A head-only archive uses
// this same proof before dropping earlier versions from its wire image.
func (a *allocationHistory) checkSlugHistory(ctx context.Context, origin driver.Reader, seed *allocationHistory, versions []driver.Version, changes []model.Changeset, head model.Revision) error {
	nodes := map[string]bool{}
	var cursor *driver.Cursor
	for {
		page, err := origin.Query(ctx, driver.Query{Filter: map[string]any{"kind": "bead"}, Limit: 1000, Cursor: cursor})
		if err != nil {
			return err
		}
		if page.AsOf != model.Natural64(a.marker) {
			return fmt.Errorf("cutover node scan changed revision")
		}
		for _, row := range page.Items {
			if row.Kind != "bead" || !row.Ref.IsID() || !row.Ref.Branch.IsZero() || nodes[row.Ref.ID] || seed.names[row.Ref.ID].Kind != driver.NameID {
				return fmt.Errorf("unsealed node in cutover inventory")
			}
			nodes[row.Ref.ID] = true
		}
		if page.NextCursor == nil {
			break
		}
		if len(page.Items) == 0 || cursor != nil && page.NextCursor.Index == cursor.Index {
			return fmt.Errorf("cutover node scan did not advance")
		}
		cursor = page.NextCursor
	}

	type point struct {
		id       string
		revision model.Revision
	}
	type image struct {
		slug    string
		deleted bool
	}
	type nodeEdit struct {
		at      point
		deleted bool
	}
	var edits []nodeEdit
	incarnation := origin.Snapshot().Incarnation
	last := a.marker
	for _, cs := range changes {
		rev, err := cs.Revision.Uint64()
		if err != nil {
			return err
		}
		if rev <= a.marker {
			continue
		}
		if rev != last+1 || cs.Incarnation != incarnation || !cs.Branch.IsZero() {
			return fmt.Errorf("gap in post-cutover slug history")
		}
		last = rev
		for id := range cs.Allocations {
			nodes[id] = true
		}
		for _, edit := range cs.Changes {
			if edit.Ref.IsID() && edit.Ref.Branch.IsZero() && nodes[edit.Ref.ID] {
				edits = append(edits, nodeEdit{point{edit.Ref.ID, cs.Revision}, edit.Op == model.OpDelete})
			}
		}
	}
	if model.Natural64(last) != head {
		return fmt.Errorf("slug history ends before the dump head")
	}

	images := map[point]image{}
	for _, v := range versions {
		if !v.Ref.IsID() || !v.Ref.Branch.IsZero() || !nodes[v.Ref.ID] {
			continue
		}
		at, err := v.Revision.Uint64()
		if err != nil {
			return err
		}
		if at <= a.marker {
			continue
		}
		k := point{v.Ref.ID, v.Revision}
		if _, duplicate := images[k]; duplicate {
			return fmt.Errorf("duplicate retained node version")
		}
		slug, err := versionSlug(v)
		if err != nil {
			return fmt.Errorf("node %q version %s: %w", k.id, k.revision, err)
		}
		images[k] = image{slug, v.Deleted}
	}

	active := map[string]string{}
	expected := map[string]driver.NameReservation{}
	for spelling, claim := range seed.names {
		switch claim.Kind {
		case driver.NameSlug:
			expected[spelling] = claim
		case driver.NameID:
			active[claim.ID] = claim.CurrentSlug
		}
	}
	for _, edit := range edits {
		id, rev := edit.at.id, edit.at.revision
		v, ok := images[edit.at]
		if !ok || edit.deleted != v.deleted {
			return fmt.Errorf("node %q has no matching retained version at %s", id, rev)
		}
		delete(images, edit.at)
		if active[id] == v.slug {
			continue
		}
		if prev := active[id]; prev != "" {
			claim := expected[prev]
			if claim.ID != id || claim.Retired != "" {
				return fmt.Errorf("conflicting historical owner of %q", prev)
			}
			claim.Retired = rev
			expected[prev] = claim
		}
		if v.slug != "" {
			if _, used := expected[v.slug]; used || a.names[v.slug].Kind == driver.NameID {
				return fmt.Errorf("historical slug %q was reused", v.slug)
			}
			expected[v.slug] = driver.NameReservation{Kind: driver.NameSlug, ID: id, From: rev}
		}
		active[id] = v.slug
	}
	if len(images) != 0 {
		return fmt.Errorf("retained node version absent from changeset history")
	}
	actual := map[string]driver.NameReservation{}
	for spelling, claim := range a.names {
		if claim.Kind == driver.NameSlug {
			actual[spelling] = claim
		}
	}
	if !maps.Equal(expected, actual) {
		return fmt.Errorf("permanent slug intervals differ from retained node versions")
	}
	return nil
}

// Drivers persist a full base, a tombstone, or one root replacement. Read
// the physical image without projecting through today's name registry.
func versionSlug(v driver.Version) (string, error) {
	if v.Deleted {
		if len(v.Patch) != 0 || len(v.Body) != 0 {
			return "", fmt.Errorf("node tombstone carries content")
		}
		return "", nil
	}
	body := v.Body
	if v.Base {
		if len(v.Patch) != 0 {
			return "", fmt.Errorf("base version carries a patch")
		}
	} else {
		var ops []json.RawMessage
		if len(v.Body) != 0 || json.Unmarshal(v.Patch, &ops) != nil || len(ops) != 1 {
			return "", fmt.Errorf("invalid node replacement patch")
		}
		var op string
		var path *string
		var value json.RawMessage
		members := map[string]any{"op": &op, "path": &path, "value": &value}
		if err := model.DecodeLinkMembers(ops[0], members); err != nil || len(members) != 0 || op != "replace" || path == nil || *path != "" {
			return "", fmt.Errorf("invalid node root replacement")
		}
		body = value
	}
	doc, err := pipeline.DecodeDocument(body)
	if err != nil {
		return "", err
	}
	if doc.Name == "" || doc.ID != v.Ref.ID || doc.CheckNodeRevision(v.Revision) != nil {
		return "", fmt.Errorf("invalid retained node identity")
	}
	if doc.Slug == nil {
		return "", nil
	}
	return *doc.Slug, nil
}
