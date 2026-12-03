package gateattest

import (
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/pipeline"
	serverevents "github.com/buildbetter-app/plugs/internal/server/events"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

func TestRecordGateNodeLockRequests(t *testing.T) {
	gate := model.RefByID("review-1", "")
	record := testNode("review-1")
	base := []driver.LockRequest{
		{Key: driver.LockKey{Kind: driver.LockRecord, Ref: &record}, Mode: driver.LockUpdate},
		{Key: driver.LockKey{Kind: driver.LockSentinel, Sentinel: "bead/review-1"}, Mode: driver.LockUpdate},
		{Key: driver.GraphBlockingSentinelLock, Mode: driver.LockUpdate},
	}
	got, err := RecordGateNode{}.LockRequests(gate)
	if err != nil || !sameLocks(got, base) {
		t.Fatalf("locks without a sort classifier: %s %v", describe(got), err)
	}
	sortKey := driver.DerivedRowKey{Table: driver.DerivedSortKey, Key: "ready/review-1"}
	withSort := append(slices.Clone(base), driver.LockRequest{Key: driver.LockKey{Kind: driver.LockDerived, Derived: &sortKey}, Mode: driver.LockUpdate})
	node := RecordGateNode{SortKey: func(pipeline.Document, time.Time) (int, int, bool, error) { return 0, 0, false, nil }}
	got, err = node.LockRequests(gate)
	if err != nil || !sameLocks(got, withSort) {
		t.Fatalf("locks with a sort classifier: %s %v", describe(got), err)
	}
	if err := driver.ValidateLockSet(got); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []model.Ref{model.RefByID("review-1", model.Natural64(1)), model.RefByKey("review"), model.RefByID("", ""), model.RefByID("a/b", "")} {
		if _, err := node.LockRequests(bad); !errors.Is(err, ErrInvalidKey) {
			t.Errorf("locks of %+v: %v", bad, err)
		}
	}
}

func sameLocks(a, b []driver.LockRequest) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		x, errX := driver.EncodeLockKey(a[i].Key)
		y, errY := driver.EncodeLockKey(b[i].Key)
		if errX != nil || errY != nil || x != y || a[i].Mode != b[i].Mode {
			return false
		}
	}
	return true
}

func TestRecordGateNodeRead(t *testing.T) {
	forEngines(t, func(t *testing.T, h *testHost) {
		h.seedSource(t)
		release, review := h.seedPair(t, "1")
		node := RecordGateNode{SortKey: h.rules.ReadySortKey}
		h.read(t, func(r driver.Reader) {
			state, found, err := node.Read(h.ctx, r, model.RefByID("review-1", ""))
			want := NodeState{Ref: testNode("review-1"), Kind: "bead", Type: "review", Project: testProject, Status: StatusPending, Revision: review}
			if err != nil || !found || !reflect.DeepEqual(state, want) {
				t.Fatalf("review read %+v found=%v err=%v, want %+v", state, found, err, want)
			}
			state, found, err = node.Read(h.ctx, r, testNode("release-1"))
			if err != nil || !found || state.Type != "release" || state.Status != "staged" || state.Revision.String() != release.String() || state.Unsupported != "" {
				t.Fatalf("release read %+v found=%v err=%v", state, found, err)
			}
			if state, found, err = node.Read(h.ctx, r, testNode("review-missing")); err != nil || found || state != (NodeState{}) {
				t.Fatalf("missing read %+v found=%v err=%v", state, found, err)
			}
			state, found, err = node.Read(h.ctx, r, testSourceRef)
			if err != nil || !found || state.Kind != "ontology" || state.Type != "" || state.Status != "" {
				t.Fatalf("non-bead read %+v found=%v err=%v", state, found, err)
			}
			if _, _, err := node.Read(h.ctx, r, model.RefByKey("review-1")); !errors.Is(err, ErrInvalidKey) {
				t.Fatalf("key ref read: %v", err)
			}
		})
	})
}

func TestRecordGateNodeShapes(t *testing.T) {
	legacy := func() pipeline.Document {
		return pipeline.Document{ID: "review-1", Type: "review", Project: testProject, Fields: map[string]any{"status": "pending", "title": "Review 1"}}
	}
	if got := unsupportedShape(legacy()); got != "" {
		t.Fatalf("legacy gate node is unsupported: %s", got)
	}
	slug := "review"
	parent := testNode("epic-1")
	for _, c := range []struct {
		want   string
		mutate func(*pipeline.Document)
	}{
		{"named node", func(d *pipeline.Document) { d.Name = "Review 1" }},
		{"named node", func(d *pipeline.Document) { d.Slug = &slug }},
		{"node with edges", func(d *pipeline.Document) { d.Links = []pipeline.Link{{To: testNode("release-1"), Kind: "relates-to"}} }},
		{"node with edges", func(d *pipeline.Document) { d.Parent = &parent }},
		{"claimed node", func(d *pipeline.Document) { d.Lease = &pipeline.ClaimLease{} }},
		{"archived node", func(d *pipeline.Document) { d.Archived = true }},
		{"legacy node with a top-level status", func(d *pipeline.Document) { d.Status = "pending" }},
		{"node without a valid status", func(d *pipeline.Document) { delete(d.Fields, "status") }},
		{"node without a valid status", func(d *pipeline.Document) { d.Fields["status"] = 3 }},
		{"node without a valid status", func(d *pipeline.Document) { d.Fields["status"] = "two words" }},
	} {
		d := legacy()
		c.mutate(&d)
		if got := unsupportedShape(d); got != c.want {
			t.Errorf("got %q, want %q", got, c.want)
		}
	}
}

// TestRecordGateNodeStage moves a seeded review node from pending to
// accepted in a real transaction, commits it with the returned change and
// event plan, and reads everything back: the record through
// pipeline.DecodeDocument, the sentinels, the ready sort row, the committed
// changeset, and the bead.updated event through the server history
// materializer. A later ordinary pipeline write to the same node succeeds.
func TestRecordGateNodeStage(t *testing.T) {
	forEngines(t, func(t *testing.T, h *testHost) {
		_, before := h.seedPair(t, "1")
		node := RecordGateNode{SortKey: h.rules.ReadySortKey}
		gate := model.RefByID("review-1", "")
		locks, err := node.LockRequests(gate)
		if err != nil {
			t.Fatal(err)
		}
		var original pipeline.Document
		h.read(t, func(r driver.Reader) {
			record, found, err := readRecord(h.ctx, r, testNode("review-1"))
			if err != nil || !found {
				t.Fatalf("seeded review: %v", err)
			}
			if original, err = pipeline.DecodeDocument(record.Body); err != nil {
				t.Fatal(err)
			}
		})
		now := time.Date(2026, 12, 2, 23, 30, 0, 0, time.UTC)
		key := testKey("stage/review-1")
		tx := h.write(t)
		if _, err := tx.Lock(h.ctx, locks); err != nil {
			t.Fatal(err)
		}
		head, err := tx.Head(h.ctx)
		if err != nil {
			t.Fatal(err)
		}
		revision, err := nextRevision(head)
		if err != nil {
			t.Fatal(err)
		}
		transition := NodeTransition{Gate: gate, Action: ActionAuthorizeRelease, From: StatusPending, To: StatusAccepted, Method: Method,
			Revision: revision, Now: now, Cause: model.EventCause{Root: key, Depth: model.Natural64(0), Chain: []string{}}, Chain: []string{}}

		// Refused transitions stage nothing.
		for name, mutate := range map[string]func(*NodeTransition){
			"wrong source":     func(n *NodeTransition) { n.From = StatusDeclined },
			"no-op":            func(n *NodeTransition) { n.To = n.From },
			"zero revision":    func(n *NodeTransition) { n.Revision = model.Natural64(0) },
			"no cause root":    func(n *NodeTransition) { n.Cause.Root = "" },
			"no cause chain":   func(n *NodeTransition) { n.Cause.Chain = nil },
			"no instant":       func(n *NodeTransition) { n.Now = time.Time{} },
			"branch gate":      func(n *NodeTransition) { n.Gate = model.RefByID("review-1", model.Natural64(2)) },
			"invalid action":   func(n *NodeTransition) { n.Action = "two words" },
			"missing node":     func(n *NodeTransition) { n.Gate = testNode("review-missing") },
			"control in chain": func(n *NodeTransition) { n.Chain = []string{"a\nb"} },
		} {
			bad := transition
			mutate(&bad)
			if _, err := node.Stage(h.ctx, tx, bad); err == nil {
				t.Errorf("%s: staged", name)
			}
		}

		change, err := node.Stage(h.ctx, tx, transition)
		if err != nil {
			t.Fatal(err)
		}
		wantChange := model.ChangeRecord{Ref: testNode("review-1"), Op: model.OpPatch, FromRevision: before, ChangedPaths: []string{"/status"}}
		if !reflect.DeepEqual(change.Change, wantChange) {
			t.Fatalf("change %+v, want %+v", change.Change, wantChange)
		}
		if len(change.Events) != 1 {
			t.Fatalf("events %+v", change.Events)
		}
		event := change.Events[0]
		if event.Type != model.EventBeadUpdated || event.Resource.Kind != "bead" || event.Resource.Ref.ID != "review-1" ||
			event.Provenance.Method != Method || event.Provenance.Slot != "" || !reflect.DeepEqual(event.Provenance.SetBy, map[string]string{"status": Method}) ||
			event.Provenance.Cause.Root != key || event.Provenance.Chain == nil {
			t.Fatalf("event %+v", event)
		}
		set := model.Changeset{Kind: model.ChangesetWrite, Revision: revision, Changes: []model.ChangeRecord{change.Change}, Chain: []string{}, Events: change.Events}
		if err := set.ValidateEvents(); err != nil {
			t.Fatal(err)
		}
		result, _ := json.Marshal(map[string]string{"status": StatusAccepted})
		entry, err := tx.Commit(h.ctx, driver.ChangesetHeader{
			Incarnation: h.meta(t).Incarnation, Kind: model.ChangesetWrite, Time: now, Principal: testFixture(), Chain: []string{},
			IdempotencyKey: key, Method: Method, RequestHash: Frame("request", key),
			Response: model.Commit{Revision: revision, Results: []model.OpResult{{Ref: testNode("review-1"), Revision: revision, Record: result}}, Warnings: []model.Warning{}},
			Changes:  []model.ChangeRecord{change.Change}, Events: model.CloneEventDescriptors(change.Events), LockKeys: LockKeysOf(locks),
		})
		if err != nil {
			t.Fatal(err)
		}
		if entry.Revision.String() != revision.String() {
			t.Fatalf("committed at %s, want %s", entry.Revision, revision)
		}

		h.read(t, func(r driver.Reader) {
			record, found, err := readRecord(h.ctx, r, testNode("review-1"))
			if err != nil || !found || record.Revision.String() != revision.String() || record.Kind != "bead" {
				t.Fatalf("readback record %+v %v", record, err)
			}
			doc, err := pipeline.DecodeDocument(record.Body)
			if err != nil {
				t.Fatalf("readback decode: %v", err)
			}
			if doc.Fields["status"] != StatusAccepted {
				t.Fatalf("readback status %v", doc.Fields["status"])
			}
			unchanged := original
			unchanged.Fields = map[string]any{}
			for name, value := range original.Fields {
				unchanged.Fields[name] = value
			}
			unchanged.Fields["status"] = StatusAccepted
			if !reflect.DeepEqual(doc, unchanged) {
				t.Fatalf("readback changed more than the status:\n got %+v\nwant %+v", doc, unchanged)
			}
			state, _, err := node.Read(h.ctx, r, gate)
			if err != nil || state.Status != StatusAccepted || state.Revision.String() != revision.String() {
				t.Fatalf("node read after the transition %+v %v", state, err)
			}
			sentinels, err := r.Observe(h.ctx, []driver.LockKey{{Kind: driver.LockSentinel, Sentinel: "bead/review-1"}, driver.GraphBlockingSentinelLock})
			if err != nil {
				t.Fatal(err)
			}
			for _, s := range sentinels {
				if s.Revision.String() != revision.String() {
					t.Fatalf("sentinel %+v not bumped to %s", s.Key, revision)
				}
			}
			rows, err := r.DerivedRows(h.ctx, driver.DerivedSortKey, "ready/review-1")
			if err != nil || len(rows) != 1 {
				t.Fatalf("sort rows %+v %v", rows, err)
			}
			id, sortKey, err := pipeline.DecodeReadySortKey(rows[0])
			if err != nil || id != "review-1" || sortKey.Revision.String() != revision.String() || !sortKey.RankedAt.Equal(now) {
				t.Fatalf("sort row %s %+v %v", id, sortKey, err)
			}
			cursor := driver.Cursor{Incarnation: r.Snapshot().Incarnation, Revision: head}
			sets, err := r.Changesets(h.ctx, &cursor, 10)
			if err != nil || len(sets) != 1 {
				t.Fatalf("changesets after %s: %d %v", head, len(sets), err)
			}
			committed := sets[0]
			if committed.Revision.String() != revision.String() || len(committed.Changes) != 1 || !reflect.DeepEqual(committed.Changes[0], wantChange) ||
				len(committed.Events) != 1 || committed.Events[0].Type != model.EventBeadUpdated || committed.IdempotencyKey != key {
				t.Fatalf("committed changeset %+v", committed)
			}
			materialized, err := serverevents.HistoryMaterializer{Store: h.store}.Materialize(h.ctx, committed, 0)
			if err != nil {
				t.Fatalf("materialize bead.updated: %v (unsupported=%v)", err, errors.Is(err, driver.ErrUnsupported))
			}
			beforeFields, _ := materialized.Before["fields"].(map[string]any)
			afterFields, _ := materialized.After["fields"].(map[string]any)
			if materialized.Type != model.EventBeadUpdated || materialized.Resource != "bead/review-1" || !slices.Equal(materialized.Changed, []string{"/status"}) ||
				beforeFields["status"] != StatusPending || afterFields["status"] != StatusAccepted || materialized.SetBy["status"] != Method {
				t.Fatalf("materialized %+v", materialized)
			}
		})

		// The ordinary pipeline still writes the node after the transition.
		commit, err := h.seeder.Apply(h.ctx, testFixture(),
			model.ChangeSet{Ops: []model.Op{{Kind: model.OpPatch, Patch: &model.PatchOp{Target: testNode("review-1"), Fields: map[string]any{"title": "Review 1 renamed"}}}}},
			model.WriteMeta{Method: "bead.update", Project: testProject, IdempotencyKey: testKey("rename/review-1")})
		if err != nil {
			t.Fatalf("pipeline write after the transition: %v", err)
		}
		h.read(t, func(r driver.Reader) {
			record, _, err := readRecord(h.ctx, r, testNode("review-1"))
			if err != nil || record.Revision.String() != commit.Revision.String() {
				t.Fatalf("pipeline readback %+v %v", record, err)
			}
			doc, err := pipeline.DecodeDocument(record.Body)
			if err != nil || doc.Fields["status"] != StatusAccepted || doc.Fields["title"] != "Review 1 renamed" {
				t.Fatalf("pipeline readback %+v %v", doc.Fields, err)
			}
		})
	})
}
