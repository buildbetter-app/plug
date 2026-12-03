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

// TestO6FixedReadsI (cell O6-fixed-reads/I): on Profile I, the V1 host
// without the User-close lifecycle policy, the V0 fixed-policy Q4 and Q5
// baselines hold through the public route: Q4 bead.ready pages under real
// User read authority over issues an authenticated sponsored Agent created;
// Q5 bead.claimNext by a sponsored Agent claims, then returns a durable null
// that replays. Q6 on Profile I is only the positive ungrouped countOnly
// total plus the typed invalid_params refusal of groupByType on the unmarked
// store (the catalog removes it); it is not the V0 grouped count. This host
// serves no grouped count (no groupByType, no view.run), so the cell records
// the grouped count NOT_RUN with its substitute coverage. Profile I is the
// profile V1 qualifies Q5 on (owner decision 2026-12-02); it is not a
// substitute for the Profile L result, which O6-fixed-reads/L records
// separately. Nothing is retried.
func TestO6FixedReadsI(t *testing.T) { runCell(t, cellO6I, testO6FixedReads) }

// TestO6FixedReadsL (cell O6-fixed-reads/L): on Profile L, the same
// composition plus the User-close lifecycle policy that O2's close authority
// needs, the V0 Q5 request (bead.claimNext by the sponsored Agent) is sent
// once and recorded literally; nothing is retried. Observed on this code: it
// never returns the V0 claim. It stalls until a budget expires and returns
// busy or authz_unavailable with no details, usually at the 30 s httpjson
// request timeout and sometimes earlier through the 50 ms authorization chain
// budget; the code and elapsed time vary by run, and each run's trace ID and
// elapsed time are in the test log and wire.jsonl. The cell is therefore RED.
// Cause unconfirmed by this cell's evidence. Suspected, from a reviewer's
// per-request diagnostics of one stalled request: the claimNext candidate
// loop in GuardedService.ClaimNextWithOutcome restarts without bound when the
// candidate's claim is refused by the stock issue's Permission guard, which
// the transition-permission observer enforces under the lifecycle policy. A
// reviewer probe reproduced the same stall on the predecessor composition at
// 29135a2dd, so V1 does not introduce it. The direct bead.claim of an
// equivalent candidate is recorded afterwards as a related control (it
// refuses ontology_guard_failed with the permission guard); it is a different
// method and says nothing about the claimNext outcome.
func TestO6FixedReadsL(t *testing.T) { runCell(t, cellO6L, testO6FixedReadsL) }

func testO6FixedReadsL(f *fixture) {
	a := f.createIssue("q5-create-binding-candidate", author, "Q5 Profile L candidate", 3)
	f.q5BindingHost(object{"filter": object{"resources": []string{a}}})
	// Related control, not cause evidence: a direct claim of the candidate.
	f.refuse("q5-claim-refused-under-lifecycle-policy", worker, "bead.claim", object{"id": idRef(a)}, key(f.cell+"/q5-claim-under-policy"),
		refusal("ontology_guard_failed").violating("permission"))
}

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

	// Q6 on Profile I: the positive ungrouped countOnly total, then the typed
	// groupByType refusal of the unmarked catalog.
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
	f.refuse("q6-group-by-type-unmarked", reader, "bead.ready", object{"countOnly": true, "groupByType": true}, "",
		refusal("invalid_params").hinting(`unknown parameter "groupByType"`))
	// The V0 Q6 baseline is a grouped count. This host serves none, so the
	// total and the refusal above qualify no grouped count.
	f.notRun("o6-q6-grouped-count-at-public-wire",
		"the unmarked catalog strips bead.ready groupByType and authzrpc.New binds no view.run, so Profile I serves no grouped count",
		"V0 CP7 viewops grouped count (V0-Q1/V0-Q2); integrated V-REL-q4-q5-q6 view.run type summary")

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
// Agent) once on the bound host (Profile L) and records the observed outcome
// literally. The V0 baseline expects a claim commit; any other outcome marks
// the step and the cell RED with its code, details, trace ID and elapsed
// time, and a refusal must still have written nothing. It never retries and
// uses Errorf so the separately recorded control still runs. Its step line is
// written in a defer, so an assertion that stops it still records RED.
func (f *fixture) q5BindingHost(selector object) {
	f.t.Helper()
	f.steps++
	c := call{step: "q5-claimnext-profile-L", by: worker, method: "bead.claimNext", params: selector, key: key(f.cell + "/q5-claimnext-profile-L")}
	f.track(c.by, c.method, c.key)
	var r reply
	var before, after durableState
	done, red := false, false
	defer func() {
		verdict := "PASS"
		if red || !done {
			verdict = "RED"
			f.redSteps = append(f.redSteps, c.step)
		}
		trace := ""
		if r.err != nil {
			trace = r.err.Data.TraceID
		}
		f.record("steps.jsonl", object{"cell": f.cell, "engine": f.engine.name, "host": f.hostName, "step": c.step, "method": c.method,
			"principal": c.by, "kind": "baseline-comparison", "expected": "V0 Q5 claim commit", "observed_code": r.code, "observed_null": r.isNull(),
			"observed_details": errorDetails(r), "trace_id": trace, "elapsed_ms": r.elapsed().Milliseconds(), "head_before": before.Meta.Head, "head_after": after.Meta.Head,
			"changesets": newChangesets(before, after), "verdict": verdict})
	}()
	before = f.state()
	r = f.send(c)
	after = f.state()
	f.recordDigests(c.step, "binding-host-q5", before, after)
	if r.code != "" || r.isNull() || len(r.result()) == 0 {
		red = true
		trace := ""
		if r.err != nil {
			trace = r.err.Data.TraceID
		}
		f.t.Errorf("%s: the V0 Q5 baseline expects a claim commit; on Profile L observed code=%q null=%v details=%v (traceId %s, elapsed %s)",
			c.step, r.code, r.isNull(), errorDetails(r), trace, r.elapsed())
		if r.code != "" {
			f.sameState(c.step, before, after)
		}
	}
	done = true
}
