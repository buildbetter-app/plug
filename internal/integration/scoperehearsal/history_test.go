package scoperehearsal

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/storage/conformance"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

type missingInterval struct {
	driver.Reader
	missingOperation bool
}

func (m missingInterval) RetainedImageDigest(ctx context.Context) (string, error) {
	return m.Reader.(interface {
		RetainedImageDigest(context.Context) (string, error)
	}).RetainedImageDigest(ctx)
}

func (m missingInterval) VisitRetainedVersionRefs(ctx context.Context, visit func(model.Ref, string) error) error {
	return m.Reader.(interface {
		VisitRetainedVersionRefs(context.Context, func(model.Ref, string) error) error
	}).VisitRetainedVersionRefs(ctx, visit)
}

func (m missingInterval) Changesets(ctx context.Context, cursor *driver.Cursor, limit int) ([]model.Changeset, error) {
	entries, err := m.Reader.Changesets(ctx, cursor, limit)
	if err != nil {
		return nil, err
	}
	result := make([]model.Changeset, 0, len(entries))
	for _, entry := range entries {
		if entry.Revision == model.Natural64(2) {
			if !m.missingOperation {
				continue
			}
			entry.Changes = nil
		}
		result = append(result, entry)
	}
	return result, nil
}

func TestHistoryCaptureRejectsMissingMoveInChangesets(t *testing.T) {
	ctx := context.Background()
	s := openSQLite(t, t.TempDir()+"/db")
	defer s.Close()
	lease, err := s.Lease(ctx, "seed", driver.LeaseTTL)
	if err != nil {
		t.Fatal(err)
	}
	for i, project := range []string{"A", "B", "A"} {
		op := model.OpPatch
		if i == 0 {
			op = model.OpCreate
		}
		_, err := conformance.Seed(ctx, s, lease, driver.ChangesetHeader{}, []conformance.FixtureChange{{Op: op, Kind: "bead", Ref: model.RefByID("item", "0"), Body: testJSON(t, map[string]any{"id": "item", "type": "issue", "project": project, "slug": []any{"first", "second", nil}[i], "fields": map[string]any{"title": "item", "status": "todo"}}), Graph: &conformance.FixtureGraphSource{}}})
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := lease.Release(ctx); err != nil {
		t.Fatal(err)
	}
	meta, err := s.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	r, err := s.Read(ctx, driver.View{At: &meta.Head, Incarnation: meta.Incarnation})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	valid, err := capture(ctx, s, r, meta.HistoryFloor)
	if err != nil || len(valid.input.Versions) != 3 {
		t.Fatalf("complete history: %v, %d versions", err, len(valid.input.Versions))
	}
	// The floor view omits the first version; spelling preservation includes
	// its retired slug and the later root-replacement and clearing transitions.
	floor, err := capture(ctx, s, r, model.Natural64(2))
	if err != nil {
		t.Fatal(err)
	}
	wantSlugs := []retainedSlug{{"item", "first", model.Natural64(1)}, {"item", "second", model.Natural64(2)}, {"item", "", model.Natural64(3)}}
	if !slices.Equal(floor.slugs, wantSlugs) {
		t.Fatalf("retained spelling changes: %+v", floor.slugs)
	}
	for _, tc := range []struct {
		name, want string
		op         bool
	}{{"missing revision", "invalid changeset at revision 3", false}, {"missing operation", "version for \"item\" at 2 differs from changeset", true}} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := capture(ctx, s, missingInterval{r, tc.op}, meta.HistoryFloor)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
		})
	}
}
