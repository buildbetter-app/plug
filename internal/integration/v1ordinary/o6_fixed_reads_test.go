package v1ordinary_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"reflect"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/pipeline"
)

// TestO6FixedReads: on the installed host, the V0 fixed-policy query
// baselines still hold through the public route: Q4 bead.ready pages under
// real User read authority over issues an authenticated sponsored Agent
// created; Q6 is the positive countOnly total plus the typed invalid_params
// refusal of groupByType on the unmarked store (the catalog removes it); Q5
// bead.claimNext by a sponsored Agent claims, then returns a durable null
// that replays.
//
// The binding V1 host carries the User-close lifecycle policy that O2's
// installed close authority needs. With it, the transition-permission
// observer enforces the issue's Permission guard and lifecycle grants can only
// name Users, so the V0 Q5 claim cannot match on that host (pre-existing V0
// composition interaction, evidenced per request by the permission guard
// violation). The cell therefore records the actual Q5 bead.claimNext on the
// binding host literally and is RED when it does not match the V0 baseline.
// As a separately recorded control, Q5 claim/null then runs on the same store
// with the same composition rebuilt without the lifecycle policy, the shape of
// the V0 Q5 baseline (b04). Nothing is retried.
func TestO6FixedReads(t *testing.T) { runCell(t, cellO6, testO6FixedReads) }

func testO6FixedReads(f *fixture) {
	// Fixture-authored corpus: creation order b, a, c with priorities 1, 0, 2.
	// Recent ready beads order by priority, then creation, then ID, so the
	// authored ready order is a, b, c.
	b := f.createIssue("q4-create-b", author, "Q4 corpus b", 1)
	a := f.createIssue("q4-create-a", author, "Q4 corpus a", 0)
	c := f.createIssue("q4-create-c", author, "Q4 corpus c", 2)
	wantOrder := []string{a, b, c}

	// Q4: one item per page, following nextCursor until it is absent (the
	// V0 paging baseline: every page but an optional empty last one holds
	// exactly one item).
	got, pages := []string{}, [][]string{}
	cursor := ""
	for page := 1; ; page++ {
		if page > len(wantOrder)+1 {
			f.t.Fatalf("Q4 paging did not terminate after %d pages", page-1)
		}
		params := object{"limit": 1}
		if cursor != "" {
			params["cursor"] = cursor
		}
		r := f.read(fmt.Sprintf("q4-ready-page-%d", page), reader, "bead.ready", params)
		items, next := readyPage(f, r)
		got, pages = append(got, items...), append(pages, items)
		if next == "" {
			if len(items) > 1 {
				f.t.Fatalf("Q4 final page %d has %d items", page, len(items))
			}
			break
		}
		if len(items) != 1 {
			f.t.Fatalf("Q4 page %d has %d items, want 1", page, len(items))
		}
		cursor = next
	}
	if !reflect.DeepEqual(got, wantOrder) {
		f.t.Fatalf("Q4 ready order %v, want %v", got, wantOrder)
	}
	f.record("readback.jsonl", object{"cell": f.cell, "engine": f.engine.name, "step": "q4-ready-pages", "label": "public-wire page structure",
		"pages": pages, "authored_order": wantOrder})
	// The fixed component grants Agents no read: their ready page is empty.
	if items, next := readyPage(f, f.read("q4-ready-agent-empty", worker, "bead.ready", object{"limit": 10})); len(items) != 0 || next != "" {
		f.t.Fatalf("Agent ready page = %v next=%q, want empty", items, next)
	}

	// Q6: positive countOnly total, then the typed groupByType refusal.
	countReply := f.read("q6-count-only", reader, "bead.ready", object{"countOnly": true, "limit": 1000})
	var count map[string]json.RawMessage
	if err := json.Unmarshal(countReply.result(), &count); err != nil {
		f.t.Fatal(err)
	}
	var total int
	if err := json.Unmarshal(count["count"], &total); err != nil || total != len(wantOrder) || string(count["items"]) != "[]" {
		f.t.Fatalf("Q6 count = %s, want %d with no items", countReply.result(), len(wantOrder))
	}
	var asOf struct {
		Revision    model.Revision `json:"revision"`
		Incarnation string         `json:"incarnation"`
	}
	m := f.meta()
	if err := json.Unmarshal(count["asOf"], &asOf); err != nil || asOf.Revision != m.Head || asOf.Incarnation != m.Incarnation {
		f.t.Fatalf("Q6 asOf %s, want head %s", count["asOf"], m.Head)
	}
	for _, member := range []string{"nextCursor", "groups", "elisions"} {
		if _, ok := count[member]; ok {
			f.t.Fatalf("Q6 countOnly emitted %s", member)
		}
	}
	f.refuse("q6-group-by-type-unmarked", reader, "bead.ready", object{"countOnly": true, "groupByType": true}, "", refusal("invalid_params"))

	// Q5 on the binding host: the actual V0 Q5 method on a dedicated
	// candidate, recorded literally against the V0 baseline (a claim commit).
	d := f.createIssue("q5-create-binding-candidate", author, "Q5 binding-host candidate", 3)
	f.q5BindingHost(object{"filter": object{"resources": []string{d}}})
	// Cause evidence: the installed User-close lifecycle policy configures the
	// transition-permission observer, so the stock issue's Permission guard is
	// enforced on todo -> in_progress, and a lifecycle grant can only name a
	// User. The sponsored Agent's direct claim is refused with zero writes.
	f.refuse("q5-claim-refused-under-lifecycle-policy", worker, "bead.claim", object{"id": idRef(a)}, key(f.cell+"/q5-claim-under-policy"),
		refusal("ontology_guard_failed").violating("permission"))
	// Q5 baseline shape: the V0 claim/null baseline (b04) has no lifecycle
	// policy. Rebuild the same composition on the same store without it.
	f.deviate("q5-host-without-lifecycle-policy", "control, not a substitute: Q5 claim/null runs on the same store and the same composition rebuilt without the User-close lifecycle policy; "+
		"on the binding host the V0 Q5 baseline does not hold (step q5-claimnext-binding-host is RED; cause evidence step q5-claim-refused-under-lifecycle-policy), and the V0 Q5 baseline (b04) has no lifecycle policy")
	f.rebind(hostOptions{Extensions: true, Lifecycle: false})

	// Q5: the sponsored Agent claims the selected issue, then the same
	// selector is exhausted and returns a durable null that replays.
	selector := object{"filter": object{"resources": []string{a}}}
	claimKey := key(f.cell + "/q5-claim")
	claimed := f.write("q5-claim", worker, "bead.claimNext", selector, claimKey, model.EventBeadClaimed)
	f.claimImage(claimed, a)
	nullKey := key(f.cell + "/q5-null")
	empty := f.step(call{step: "q5-null", by: worker, method: "bead.claimNext", params: selector, key: nullKey}, want{outcome: nulls})
	replayed := f.replay("q5-null-replay", worker, "bead.claimNext", selector, nullKey, empty)
	if !replayed.isNull() {
		f.t.Fatal("Q5 null replay is not null")
	}
	f.replay("q5-claim-replay", worker, "bead.claimNext", selector, claimKey, claimed)
}

// readyPage decodes one bead.ready page into item IDs and the next cursor.
func readyPage(f *fixture, r reply) ([]string, string) {
	f.t.Helper()
	var page struct {
		Items []struct {
			ID string `json:"id"`
		} `json:"items"`
		NextCursor *string `json:"nextCursor"`
	}
	if err := json.Unmarshal(r.result(), &page); err != nil {
		f.t.Fatalf("%s: decode ready page: %v", r.step, err)
	}
	ids := []string{}
	for _, item := range page.Items {
		ids = append(ids, item.ID)
	}
	next := ""
	if page.NextCursor != nil {
		next = *page.NextCursor
	}
	return ids, next
}

// claimImage checks the claim commit against the stored row (readback): one
// result for the selected issue, the hydrated stored image, the authenticated
// Agent as lease principal, in_progress status and the default 300 s lease.
func (f *fixture) claimImage(r reply, id string) {
	f.t.Helper()
	c := f.commitOf(r, 1)
	if c.Results[0].Ref.ID != id || c.LeaseTtlMs == nil || c.LeaseExpiresAt == nil {
		f.t.Fatalf("%s: claim commit lacks the selected issue or lease outcome", r.step)
	}
	s := f.state()
	row, ok := s.record(id)
	if !ok {
		f.t.Fatalf("%s: claimed row is missing", r.step)
	}
	var returned, stored bytes.Buffer
	if json.Compact(&returned, c.Results[0].Record) != nil || json.Compact(&stored, row.Body) != nil || !bytes.Equal(returned.Bytes(), stored.Bytes()) {
		f.t.Fatalf("%s: claim result is not the stored image", r.step)
	}
	doc, err := pipeline.DecodeDocument(row.Body)
	if err != nil {
		f.t.Fatal(err)
	}
	if doc.Lease == nil || !reflect.DeepEqual(doc.Lease.Principal, worker) || doc.Fields["status"] != "in_progress" ||
		doc.Lease.TtlMs != model.Natural64(300000) || *c.LeaseTtlMs != doc.Lease.TtlMs || !c.LeaseExpiresAt.Equal(doc.Lease.ExpiresAt) {
		f.t.Fatalf("%s: claim lease or status differs from the authenticated Agent claim", r.step)
	}
	// The lease starts inside the HTTP call; one second absorbs timestamp
	// truncation of the stored instant.
	if doc.Lease.ExpiresAt.Before(r.started.Add(5*time.Minute-time.Second)) || doc.Lease.ExpiresAt.After(r.finished.Add(5*time.Minute+time.Second)) {
		f.t.Fatalf("%s: claim lease start is outside the HTTP call", r.step)
	}
	f.record("readback.jsonl", object{"cell": f.cell, "engine": f.engine.name, "step": r.step, "label": "readback: stored claimed row",
		"id": id, "lease_principal": doc.Lease.Principal, "status": doc.Fields["status"], "revision": row.Revision})
}

// q5BindingHost sends the V0 Q5 request (bead.claimNext by the sponsored
// Agent) once on the binding V1 host and records the observed outcome
// literally. The V0 baseline expects a claim commit; any other outcome marks
// the step and the cell RED with its code, details, trace ID and elapsed
// time, and a refusal must still have written nothing. It never retries and
// uses Errorf so the separately recorded control still runs.
func (f *fixture) q5BindingHost(selector object) {
	f.t.Helper()
	f.steps++
	c := call{step: "q5-claimnext-binding-host", by: worker, method: "bead.claimNext", params: selector, key: key(f.cell + "/q5-claimnext-binding-host")}
	f.track(c.by, c.method, c.key)
	before := f.state()
	r := f.send(c)
	after := f.state()
	f.recordDigests(c.step, "binding-host-q5", before, after)
	verdict := "PASS"
	if r.code != "" || r.isNull() || len(r.result()) == 0 {
		verdict = "RED"
		f.redSteps = append(f.redSteps, c.step)
		trace := ""
		if r.err != nil {
			trace = r.err.Data.TraceID
		}
		f.t.Errorf("%s: the V0 Q5 baseline expects a claim commit on the binding V1 host; observed code=%q null=%v details=%v (traceId %s, elapsed %s)",
			c.step, r.code, r.isNull(), errorDetails(r), trace, r.elapsed())
		if r.code != "" {
			f.sameState(c.step, before, after)
		}
	}
	f.record("steps.jsonl", object{"cell": f.cell, "engine": f.engine.name, "host": f.hostName, "step": c.step, "method": c.method,
		"principal": c.by, "kind": "baseline-comparison", "expected": "V0 Q5 claim commit", "observed_code": r.code, "observed_null": r.isNull(),
		"observed_details": errorDetails(r), "head_before": before.Meta.Head, "head_after": after.Meta.Head,
		"changesets": newChangesets(before, after), "verdict": verdict})
}
