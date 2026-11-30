package restore_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/restore"
	"github.com/buildbetter-app/plugs/internal/core/scopemigration"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/buildbetter-app/plugs/internal/storage/memory"
)

func TestMarkedNativeRestoreRejectsMalformedEdgeHistory(t *testing.T) {
	ctx := t.Context()
	source := memory.New()
	defer source.Close()
	lease := markedTestLease(t, source)
	_, cutover := publishMarkedCutover(t, source, lease)
	meta, err := source.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := source.Read(ctx, driver.View{Incarnation: meta.Incarnation, At: &cutover})
	if err != nil {
		t.Fatal(err)
	}
	edges, err := reader.Query(ctx, driver.Query{Filter: map[string]any{"kind": "edge"}, Limit: 2})
	_ = reader.Close()
	if err != nil || len(edges.Items) != 1 {
		t.Fatalf("cutover edges: %+v, %v", edges, err)
	}
	row := edges.Items[0]
	edge, err := scopemigration.DecodeStoredEdge(row)
	if err != nil {
		t.Fatal(err)
	}
	marshal := func(t *testing.T, v any) []byte {
		t.Helper()
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	publishReplacement := func() {
		t.Helper()
		edge.Revision++
		next := row
		next.Revision, next.Body = model.Natural64(edge.Revision), marshal(t, edge)
		base := driver.CoreSnapshotExpectation{StoreID: meta.StoreID, Incarnation: meta.Incarnation, Head: row.Revision}
		coverage, err := scopemigration.PrepareCoverageRefresh(ctx, source, base, []driver.Record{next}, nil, nil)
		if err != nil || coverage == nil {
			t.Fatalf("prepare replacement coverage at %s: %v", next.Revision, err)
		}
		keys := append(coverage.Locks(), driver.LockKey{Kind: driver.LockRecord, Ref: &row.Ref})
		tx, locks := markedWrite(t, source, lease, keys)
		defer tx.Close()
		if err := tx.Put(ctx, next); err != nil {
			t.Fatal(err)
		}
		if err := coverage.Stage(ctx, tx); err != nil {
			t.Fatal(err)
		}
		entry, err := tx.Commit(ctx, driver.ChangesetHeader{
			Incarnation: meta.Incarnation, Kind: model.ChangesetWrite, Principal: markedOwner, LockKeys: locks,
			Changes: []model.ChangeRecord{{Ref: row.Ref, Op: model.OpPatch, FromRevision: row.Revision}},
		})
		if err != nil || entry.Revision != next.Revision {
			t.Fatalf("publish edge replacement: %s, %v", entry.Revision, err)
		}
		row = next
	}
	for range 2 {
		publishReplacement()
	}

	for _, mode := range []string{"head", "full"} {
		data, _, err := restore.Dump(ctx, source, mode)
		if err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct {
			name   string
			at     uint64
			change func(*scopemigration.Edge)
			hint   string
		}{
			{"superseded revision", edge.Revision - 1, func(e *scopemigration.Edge) { e.Revision++ }, "revision differs from storage"},
			{"untyped head endpoint", edge.Revision, func(e *scopemigration.Edge) { e.Target.Type = "" }, "typed node reference requires type and id"},
			{"mismatched migration key", edge.Revision, func(e *scopemigration.Edge) { e.Source.ID = "other-issue" }, "differs from its migration record key"},
		} {
			t.Run(mode+"/"+tc.name, func(t *testing.T) {
				good := edge
				good.Revision = tc.at
				bad := good
				tc.change(&bad)
				before, after := marshal(t, good), marshal(t, bad)
				replace := func(raw []byte) []byte {
					if bytes.Count(raw, before) != 1 {
						t.Fatal("missing unique original edge body")
					}
					return bytes.Replace(raw, before, after, 1)
				}
				changes := map[string]func([]byte) []byte{
					"versions.ndjson": func(raw []byte) []byte {
						lines := bytes.Split(raw, []byte{'\n'})
						for i, line := range lines {
							if len(line) == 0 {
								continue
							}
							var v driver.Version
							if err := json.Unmarshal(line, &v); err != nil {
								t.Fatal(err)
							}
							if v.Ref.ID == row.Ref.ID && v.Revision == model.Natural64(tc.at) {
								v.Patch = replace(v.Patch)
								lines[i] = marshal(t, v)
							}
						}
						return bytes.Join(lines, []byte{'\n'})
					},
				}
				// Preserve exact head/version agreement when corrupting the last
				// replacement. The superseded version has a valid successor.
				if tc.at == edge.Revision {
					changes["records/native.ndjson"] = replace
				}
				forged := rewriteMarkedMembers(t, data, changes)
				err := assertMarkedRestoreRefusal(t, forged, "restore_violation")
				var refusal *model.Error
				if !errors.As(err, &refusal) || !strings.Contains(refusal.Data.Hint, tc.hint) {
					t.Fatalf("unexpected edge refusal: %#v", err)
				}
			})
		}
	}
}
