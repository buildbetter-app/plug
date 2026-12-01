package scoperehearsal

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/recordimage"
	"github.com/buildbetter-app/plugs/internal/core/scopemigration"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

const pageSize = 256

type retainedSlug struct {
	id, slug string
	revision model.Revision
}

type retainedImage struct {
	slugs   []retainedSlug
	input   scopemigration.Input
	records map[string]driver.Record
	first   map[string]model.Revision
	history string
}

// Capture from the retained floor, including records which exist only in
// historical revisions. The pages of changesets and versions all belong to
// the same reader. Each historical Get is explicitly pinned to its revision.
func capture(ctx context.Context, store driver.Store, head driver.Reader, floor model.Revision) (retainedImage, error) {
	view := head.Snapshot()
	out := retainedImage{records: make(map[string]driver.Record), first: make(map[string]model.Revision)}
	if view.At == nil {
		return out, fmt.Errorf("migration requires a revision-pinned reader")
	}
	hash := sha256.New()
	w := json.NewEncoder(hash)
	if err := w.Encode([]string{"scope-migration/history/v1", view.Incarnation, floor.String(), view.At.String()}); err != nil {
		return out, err
	}
	allRefs := map[string]model.Ref{}
	kinds := map[string]string{}
	type interval struct {
		key      string
		revision model.Revision
	}
	expected := map[interval]bool{}
	inventory, ok := head.(interface {
		VisitRetainedVersionRefs(context.Context, func(model.Ref, string) error) error
		RetainedImageDigest(context.Context) (string, error)
	})
	if !ok {
		return out, driver.ErrUnsupported
	}
	physicalDigest, err := inventory.RetainedImageDigest(ctx)
	if err != nil {
		return out, err
	}
	if err := w.Encode(physicalDigest); err != nil {
		return out, err
	}
	if err := inventory.VisitRetainedVersionRefs(ctx, func(ref model.Ref, kind string) error {
		key, err := driver.EncodeLockKey(driver.LockKey{Kind: driver.LockRecord, Ref: &ref})
		if err != nil {
			return err
		}
		allRefs[key], kinds[key] = ref, kind
		return nil
	}); err != nil {
		return out, err
	}
	// A non-bead row can reserve an ID, including after deletion.
	reserved := map[string]bool{}
	remember := func(row driver.Record, baseline bool) error {
		key, err := driver.EncodeLockKey(driver.LockKey{Kind: driver.LockRecord, Ref: &row.Ref})
		if err != nil {
			return err
		}
		if kinds[key] != row.Kind {
			return fmt.Errorf("record %q has no matching version inventory", key)
		}
		if row.Kind == "bead" {
			if !row.Ref.IsID() || !row.Ref.Branch.IsZero() || row.Ref.ID == "" {
				return fmt.Errorf("unsupported bead identity in retained image")
			}
			revision, err := row.Revision.Uint64()
			if err != nil {
				return err
			}
			out.input.Versions = append(out.input.Versions, scopemigration.Version{
				ID: row.Ref.ID, Revision: revision, Body: row.Body, Baseline: baseline,
			})
		} else if row.Ref.IsID() {
			reserved[row.Ref.ID] = true
		}
		// Keep graph and ontology bodies. Provenance-only records still reserve IDs.
		standaloneEdge := row.Kind == "edge" && !recordimage.IsImportedSourceEdgeID(row.Ref.ID)
		if row.Kind != "bead" && row.Kind != "ontology" && !standaloneEdge {
			row.Body = nil
		}
		out.records[key] = row
		return nil
	}

	base, err := store.Read(ctx, driver.View{At: &floor, Incarnation: view.Incarnation})
	if err != nil {
		return out, err
	}
	err = visitRecords(ctx, base, func(row driver.Record) error { return remember(row, true) })
	closeErr := base.Close()
	if err != nil {
		return out, err
	}
	if closeErr != nil {
		return out, closeErr
	}
	out.input.BaselineComplete = true
	cursor := driver.Cursor{Incarnation: view.Incarnation, Revision: floor, Method: "changesets"}
	for {
		entries, err := head.Changesets(ctx, &cursor, pageSize)
		if err != nil {
			return out, err
		}
		if len(entries) == 0 {
			break
		}
		for _, entry := range entries {
			previous, err := cursor.Revision.Uint64()
			if err != nil || previous == ^uint64(0) || entry.Revision != model.Natural64(previous+1) || entry.Incarnation != view.Incarnation {
				return out, fmt.Errorf("invalid changeset at revision %s", entry.Revision)
			}
			if err := w.Encode(entry); err != nil {
				return out, err
			}
			changed := map[string]model.Ref{}
			for _, change := range entry.Changes {
				key, err := driver.EncodeLockKey(driver.LockKey{Kind: driver.LockRecord, Ref: &change.Ref})
				if err != nil {
					return out, err
				}
				changed[key] = change.Ref
				if kinds[key] == "bead" {
					expected[interval{key, entry.Revision}] = change.Op == model.OpDelete
				}
			}
			if len(changed) > 0 {
				at, err := store.Read(ctx, driver.View{At: &entry.Revision, Incarnation: view.Incarnation})
				if err != nil {
					return out, err
				}
				refs := sortedRefs(changed)
				rows, err := at.Get(ctx, refs)
				closeErr := at.Close()
				if err != nil {
					return out, err
				}
				if closeErr != nil {
					return out, closeErr
				}
				for _, row := range rows {
					key, err := driver.EncodeLockKey(driver.LockKey{Kind: driver.LockRecord, Ref: &row.Ref})
					if err != nil {
						return out, err
					}
					if _, ok := changed[key]; !ok || row.Revision != entry.Revision {
						return out, fmt.Errorf("unexpected changed record at revision %s", entry.Revision)
					}
					delete(changed, key)
					if err := remember(row, false); err != nil {
						return out, err
					}
				}
				for _, ref := range sortedRefs(changed) {
					key, _ := driver.EncodeLockKey(driver.LockKey{Kind: driver.LockRecord, Ref: &ref})
					row := out.records[key]
					if row.Kind == "bead" {
						rev, _ := entry.Revision.Uint64()
						out.input.Versions = append(out.input.Versions, scopemigration.Version{ID: ref.ID, Revision: rev, Deleted: true})
					} else if ref.IsID() {
						reserved[ref.ID] = true
					}
					delete(out.records, key)
				}
			}
			cursor.Revision = entry.Revision
		}
	}

	if cursor.Revision.String() != view.At.String() {
		return out, fmt.Errorf("changesets end at %s, expected %s", cursor.Revision, *view.At)
	}
	// Hash the retained storage representation, including patch bytes and
	// tombstones. Rematerializing a historical JSON object could lose these.
	for _, ref := range sortedRefs(allRefs) {
		key, _ := driver.EncodeLockKey(driver.LockKey{Kind: driver.LockRecord, Ref: &ref})
		if ref.IsID() && (kinds[key] != "bead" || out.records[key].Kind == "") {
			reserved[ref.ID] = true
		}
		var cursor *driver.Cursor
		var previousSlug string
		for {
			page, err := head.Versions(ctx, ref, driver.PageReq{Cursor: cursor, Limit: pageSize})
			if err != nil {
				return out, err
			}
			for _, version := range page.Items {
				if ref.IsID() {
					first, ok := out.first[ref.ID]
					cmp, err := version.Revision.Compare(first)
					if err != nil {
						return out, err
					}
					if !ok || cmp < 0 {
						out.first[ref.ID] = version.Revision
					}
				}
				if kinds[key] == "bead" {
					// Even versions before the supported read floor can contain
					// a former slug. Its spelling must remain unavailable forever.
					slug, err := physicalSlug(version)
					if err != nil {
						return out, fmt.Errorf("read slug of %q at %s: %w", ref.ID, version.Revision, err)
					}
					if slug != previousSlug {
						out.slugs = append(out.slugs, retainedSlug{ref.ID, slug, version.Revision})
						previousSlug = slug
					}
					after, err := version.Revision.Compare(floor)
					if err != nil {
						return out, err
					}
					if after > 0 {
						v := interval{key, version.Revision}
						deleted, found := expected[v]
						if !found || deleted != version.Deleted {
							return out, fmt.Errorf("record version for %q at %s differs from changeset", ref.ID, version.Revision)
						}
						delete(expected, v)
					}
				}
				if err := w.Encode(version); err != nil {
					return out, err
				}
			}
			cursor = page.NextCursor
			if cursor == nil {
				break
			}
		}
	}
	if len(expected) != 0 {
		return out, fmt.Errorf("changeset references %d missing bead versions", len(expected))
	}
	for id := range reserved {
		out.input.ReservedKeys = append(out.input.ReservedKeys, id)
	}
	sort.Strings(out.input.ReservedKeys)
	out.history = hex.EncodeToString(hash.Sum(nil))
	return out, nil
}

func sortedRefs(set map[string]model.Ref) []model.Ref {
	keys := make([]string, 0, len(set))
	for key := range set {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	refs := make([]model.Ref, 0, len(keys))
	for _, key := range keys {
		refs = append(refs, set[key])
	}
	return refs
}

func visitRecords(ctx context.Context, reader driver.Reader, visit func(driver.Record) error) error {
	var cursor *driver.Cursor
	for {
		page, err := reader.Query(ctx, driver.Query{Cursor: cursor, Limit: pageSize})
		if err != nil {
			return err
		}
		for _, row := range page.Items {
			if err := visit(row); err != nil {
				return err
			}
		}
		cursor = page.NextCursor
		if cursor == nil {
			return nil
		}
	}
}
