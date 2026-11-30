package scopequeryperf_test

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"sort"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/recordimage"
	"github.com/buildbetter-app/plugs/internal/core/scopecoverage"
	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// The benchmark enters through the guarded public read service. The fixture's
// project grant is resolved by authzrpc, while typed membership and cursor
// commitments are resolved by the migrated domain service.
func (f *fixture) admitted(ctx context.Context, r driver.Reader, scope string, nested bool, visibility string) (map[string]bool, int, error) {
	records, err := r.Get(ctx, []model.Ref{f.source.Ref, ref("visibility/" + visibility)})
	if err != nil {
		return nil, 0, err
	}
	var source driver.Record
	var grant visibilityGrant
	for _, v := range records {
		switch v.Ref.ID {
		case f.source.Ref.ID:
			source = v
		case "visibility/" + visibility:
			if v.Kind != "benchmark_grants" {
				return nil, 0, fmt.Errorf("invalid grant fixture")
			}
			if err = json.Unmarshal(v.Body, &grant); err != nil {
				return nil, 0, err
			}
		}
	}
	if source.Kind != "ontology" || grant.IDs == nil || grant.Principal.Kind != actor.Kind || grant.Principal.ID != actor.ID {
		return nil, 0, fmt.Errorf("missing ontology or pinned grant inventory")
	}
	members := map[string]bool{}
	examined := 0
	if nested {
		image, err := scopecoverage.ReadClosure(ctx, r, source, f.snap, project)
		if err != nil {
			return nil, 0, err
		}
		// Rows are sorted by relation, ancestor, then member. Verification
		// above consumes the complete persisted image on every fresh read.
		i := sort.Search(len(image.Rows), func(i int) bool {
			x := image.Rows[i]
			return x.Relation > relation || x.Relation == relation && x.Ancestor >= scope
		})
		for ; i < len(image.Rows); i++ {
			row := image.Rows[i]
			if row.Relation != relation || row.Ancestor != scope {
				break
			}
			examined++
			members[row.Member] = true
		}
	} else {
		if _, err := scopecoverage.Read(ctx, r, source, f.snap); err != nil {
			return nil, 0, err
		}
		indexReader, ok := r.(driver.EdgePropertyIndexReader)
		if !ok {
			return nil, 0, fmt.Errorf("missing property reader")
		}
		target := ref(scope)
		rows, more, err := indexReader.LookupEdgeProperty(ctx, driver.EdgePropertyQuery{OntologyDigest: f.snap.Digest(), Project: f.snap.EffectiveOverlay(project), Kind: kind, Relation: relation, Index: index, Target: &target, Limit: driver.SourceLinkMaxLimit})
		if err != nil || more {
			return nil, 0, fmt.Errorf("complete bounded direct membership: more=%t err=%v", more, err)
		}
		for _, row := range rows {
			members[row.Source.ID] = true
		}
		examined = len(rows)
	}
	allowed := map[string]bool{}
	for _, id := range grant.IDs {
		if members[id] {
			allowed[id] = true
		}
	}
	return allowed, examined, nil
}

func (f *fixture) expected(cohort, visibility string) ([]string, map[string]int) {
	permit := map[string]bool{}
	for _, id := range f.grantIDs[visibility] {
		permit[id] = true
	}
	var ids []string
	group := map[string]int{}
	ranks := map[string]int{}
	for i := 0; i < f.cohortSize; i++ {
		id := idFor(cohort, i)
		typ, ready := f.groups[id]
		if !ready || !permit[id] {
			continue
		}
		ids = append(ids, id)
		ranks[id] = i % 5
		group[typ]++
	}
	slices.SortFunc(ids, func(a, b string) int { return cmp.Or(cmp.Compare(ranks[a], ranks[b]), cmp.Compare(a, b)) })
	return ids, group
}

type measure struct {
	elapsed                    []time.Duration
	members, visited, returned int
}

func (m measure) report(t *testing.T, name string, budget time.Duration) {
	t.Helper()
	slices.Sort(m.elapsed)
	n := len(m.elapsed)
	if n == 0 {
		t.Fatal("empty measurements")
	}
	p95 := m.elapsed[(95*n+99)/100-1]
	verdict := "MEASURED"
	if budget > 0 {
		verdict = "PASS"
		if p95 >= budget {
			verdict = "MISS"
		}
	}
	t.Logf("SCOPE_QUERY case=%s operation=%s samples=%d p50_ms=%.3f p95_ms=%.3f target_ms=%.3f target_status=%s member_candidates=%d ready_candidates=%d returned=%d", t.Name(), name, n, float64(m.elapsed[(n-1)/2].Microseconds())/1000, float64(p95.Microseconds())/1000, float64(budget.Microseconds())/1000, verdict, m.members, m.visited, m.returned)
	if verdict == "MISS" {
		t.Errorf("%s p95 %s exceeds the strict target <%s", name, p95, budget)
	}
}

const warmups = 3
const samples = 20

func TestCertifiedScopeQueryPerformance(t *testing.T) {
	for _, engine := range []string{"sqlite", "postgres"} {
		t.Run(engine, func(t *testing.T) {
			f := openFixture(t, engine, cohortSize)
			t.Logf("SCOPE_FIXTURE engine=%s issues=%d page_size=50 grouped_count=sql visibility=dense_all,sparse_refs_160_per_cohort", engine, benchmarkCorpusSize)
			for _, cohort := range []string{"one", "many"} {
				for _, nested := range []bool{false, true} {
					for _, visibility := range []string{"dense", "sparse"} {
						shape := "direct"
						if nested {
							shape = "nested"
						}
						for _, temperature := range []string{"warm_service", "cold_service"} {
							t.Run(cohort+"/"+shape+"/"+visibility+"/"+temperature, func(t *testing.T) { f.measureQueries(t, cohort, nested, visibility, temperature == "cold_service") })
						}
					}
				}
			}
		})
	}
}

// Each cold measurement starts with a new service over the same open store.
// A continuation is a second public call carrying only the signed cursor.
func (f *fixture) measureQueries(t *testing.T, cohort string, nested bool, visibility string, cold bool) {
	t.Helper()
	want, wantGroups := f.expected(cohort, visibility)
	var pages, continuations, counts measure
	readPage := func(read *fixture, cursor string) (publicReadyResult, time.Duration, int) {
		start := time.Now()
		page, payloads, code := read.publicReady(t, cohort, nested, visibility, 50, cursor, false)
		elapsed := time.Since(start)
		if code != "" || page.AsOf.Revision != f.source.Revision || payloads > 60 {
			t.Fatalf("public page revision=%v code=%q payloads=%d", page.AsOf.Revision, code, payloads)
		}
		return page, elapsed, payloads
	}
	for i := -warmups; i < samples; i++ {
		read := *f
		if cold {
			read.public = read.newGuarded(t)
		}
		page, elapsed, payloads := readPage(&read, "")
		assertPublicOrder(t, page, want[:50])
		if page.NextCursor == "" {
			t.Fatal("first page lacks a continuation")
		}
		if i == -warmups {
			_, _, code := read.publicReady(t, cohort, !nested, visibility, 50, page.NextCursor, false)
			if code != "cursor_invalid" {
				t.Fatalf("cursor accepted under another scope: %q", code)
			}
		}
		next, nextElapsed, nextPayloads := readPage(&read, page.NextCursor)
		assertPublicOrder(t, next, want[50:100])
		if i >= 0 {
			pages.elapsed = append(pages.elapsed, elapsed)
			pages.visited, pages.returned = payloads, len(page.Items)
			continuations.elapsed = append(continuations.elapsed, nextElapsed)
			continuations.visited, continuations.returned = nextPayloads, len(next.Items)
		}
		if cold {
			read.public = read.newGuarded(t)
		}
		start := time.Now()
		grouped, payloads, code := read.publicReady(t, cohort, nested, visibility, 50, "", true)
		elapsed = time.Since(start)
		if code != "" || grouped.AsOf.Revision != f.source.Revision || grouped.Count != len(want) ||
			!maps.Equal(grouped.Groups, wantGroups) || len(grouped.Items) != 0 || grouped.NextCursor != "" || payloads > 10 {
			t.Fatalf("grouped count=%d groups=%v code=%q payloads=%d", grouped.Count, grouped.Groups, code, payloads)
		}
		if i >= 0 {
			counts.elapsed = append(counts.elapsed, elapsed)
			counts.visited, counts.returned = payloads, len(grouped.Groups)
		}
	}
	pages.report(t, "ordered_page", 50*time.Millisecond)
	continuations.report(t, "ordered_continuation", 50*time.Millisecond)
	counts.report(t, "grouped_ready_count", 250*time.Millisecond)
}

func assertPublicOrder(t *testing.T, page publicReadyResult, want []string) {
	t.Helper()
	var ids []string
	for _, item := range page.Items {
		ids = append(ids, item.ID)
	}
	if !slices.Equal(ids, want) {
		t.Fatalf("ordered page %v, want %v", ids, want)
	}
}

func TestCertifiedScopeMembershipChurn(t *testing.T) {
	for _, engine := range []string{"sqlite", "postgres"} {
		t.Run(engine, func(t *testing.T) { openFixture(t, engine, 64).churnAndClaim(t) })
	}
}

func (f *fixture) record(t *testing.T, r driver.Reader, id model.Ref) driver.Record {
	t.Helper()
	rows, err := r.Get(t.Context(), []model.Ref{id})
	if err != nil || len(rows) != 1 {
		t.Fatalf("lookup %s: rows=%d error=%v", id.ID, len(rows), err)
	}
	return rows[0]
}
func (f *fixture) current(t *testing.T, id model.Ref) driver.Record {
	t.Helper()
	m := storeMeta(t, f.store)
	r, err := f.store.Read(t.Context(), driver.View{Incarnation: m.Incarnation, At: &m.Head})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	return f.record(t, r, id)
}
func (f *fixture) assertMembership(t *testing.T, revision model.Revision, id string, present bool) {
	t.Helper()
	m := storeMeta(t, f.store)
	r, err := f.store.Read(t.Context(), driver.View{Incarnation: m.Incarnation, At: &revision})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	for _, shape := range []struct {
		target string
		nested bool
	}{{"one-leaf", false}, {"one-root", true}} {
		members, _, err := f.admitted(t.Context(), r, shape.target, shape.nested, "dense")
		if err != nil || members[id] != present {
			t.Fatalf("membership %s/%s at %s: got %t, want %t: %v", shape.target, id, revision, members[id], present, err)
		}
	}
}

func (f *fixture) churn(t *testing.T, candidate string) {
	t.Helper()
	var rebuild, mutations measure
	edgeID := edgeRef(candidate, "one-leaf")
	for i := -warmups; i < samples; i++ {
		r := f.current(t, edgeID)
		edge, err := recordimage.DecodeEdge(r.Body)
		if err != nil {
			t.Fatal(err)
		}
		old := f.source.Revision
		n, err := old.Uint64()
		if err != nil {
			t.Fatal(err)
		}
		edge.Revision = n + 1
		edge.Archived = !edge.Archived
		r.Body = asJSON(t, edge)
		start := time.Now()
		timing := f.publish(t, &r, lockedCheck{})
		elapsed := time.Since(start)
		if !timing.committed {
			t.Fatal("membership mutation refused")
		}
		f.assertMembership(t, old, candidate, edge.Archived)
		f.assertMembership(t, f.source.Revision, candidate, !edge.Archived)
		if i >= 0 {
			rebuild.elapsed = append(rebuild.elapsed, timing.rebuilt)
			mutations.elapsed = append(mutations.elapsed, elapsed)
		}
	}
	rebuild.report(t, "membership_churn_full_rebuild", 0)
	mutations.report(t, "membership_churn_rebuild_and_commit", 0)
}

// This benchmarks the writer-side selection probe and real lease mutation.
// The public claim RPC's idempotency and receipt serialization are out of scope.
func (f *fixture) claimCheck(t *testing.T, target, id string, nested bool) lockedCheck {
	t.Helper()
	return lockedCheck{refs: []model.Ref{ref(target), ref("visibility/dense")}, run: func(tx driver.WriteTx) bool {
		ctx := t.Context()
		scope := f.record(t, tx, ref(target))
		var d recordimage.Document
		if err := json.Unmarshal(scope.Body, &d); err != nil {
			t.Fatal(err)
		}
		status, _ := d.Fields["status"].(string)
		allowed, _, err := f.admitted(ctx, tx, target, nested, "dense")
		if err != nil {
			t.Fatal(err)
		}
		if !f.snap.Effective(project).ActiveScope("collection", d.Type, status) || !allowed[id] {
			return false
		}
		ready, err := f.service.ReadyCandidates(ctx, actor, service.ReadyRequest{Project: project, Scope: &service.ScopeSelector{Type: "collection", ID: target, Relation: relation, Nested: nested}, Filter: &service.Filter{Resources: []string{id}}}, tx)
		if err != nil {
			t.Fatal(err)
		}
		return len(ready) == 1 && ready[0].ID == id
	}}
}

func (f *fixture) proposeClaim(t *testing.T, id string) (driver.Record, recordimage.Document) {
	t.Helper()
	r := f.current(t, ref(id))
	var d recordimage.Document
	if err := json.Unmarshal(r.Body, &d); err != nil {
		t.Fatal(err)
	}
	if d.Lease != nil {
		t.Fatalf("%s already leased", id)
	}
	status, ok := f.snap.Effective(project).SlotStatus(d.Type, ontology.Claim)
	if !ok {
		t.Fatalf("missing claim slot for %s", d.Type)
	}
	now := time.Now().UTC()
	d.StartedAt = &now
	d.Fields["status"] = status
	d.Lease = &recordimage.ClaimLease{Principal: actor, Agent: "bench", ExpiresAt: now.Add(time.Hour), TtlMs: model.Natural64(3600000), Epoch: model.Natural64(1)}
	r.Body = asJSON(t, d)
	return r, d
}

func (f *fixture) readyPage(t *testing.T, cohort string, nested bool, visibility string, limit int, position *service.PagePosition) (service.BeadPage, int, int) {
	t.Helper()
	target := cohort + "-leaf"
	if nested {
		target = cohort + "-root"
	}
	page, err := f.service.Ready(t.Context(), actor, service.ReadyRequest{Project: project, Scope: &service.ScopeSelector{Type: "collection", ID: target, Relation: relation, Nested: nested}, Limit: limit, Position: position})
	if err != nil {
		t.Fatal(err)
	}
	return page, f.cohortSize, len(page.Items)
}

func (f *fixture) churnAndClaim(t *testing.T) {
	t.Helper()
	page, _, _ := f.readyPage(t, "one", true, "dense", 1, nil)
	if len(page.Items) != 1 {
		t.Fatal("missing initial winner")
	}
	candidate := page.Items[0].ID
	stale, _ := f.proposeClaim(t, candidate)
	f.churn(t, candidate)
	// The alternating churn ends with the candidate's only membership archived.
	// A writer recomputes admission before it can stage the stale winner.
	current := f.source.Revision
	if f.publish(t, &stale, f.claimCheck(t, "one-root", candidate, true)).committed || storeMeta(t, f.store).Head != current {
		t.Fatal("stale claim advanced head")
	}
	stored := f.current(t, ref(candidate))
	var rejected recordimage.Document
	if err := json.Unmarshal(stored.Body, &rejected); err != nil || rejected.Lease != nil || stored.Revision != stale.Revision {
		t.Fatalf("refused candidate's record changed: %v", err)
	}
	for _, nested := range []bool{false, true} {
		name, target := "direct", "many-leaf"
		if nested {
			name, target = "nested", "many-root"
		}
		t.Run(name, func(t *testing.T) {
			var writes, rechecks, rebuilds, commits measure
			for i := -warmups; i < samples; i++ {
				start := time.Now()
				page, examined, visits := f.readyPage(t, "many", nested, "dense", 1, nil)
				if len(page.Items) != 1 {
					t.Fatal("no claim candidate")
				}
				winner := page.Items[0]
				edited, doc := f.proposeClaim(t, winner.ID)
				timing := f.publish(t, &edited, f.claimCheck(t, target, winner.ID, nested))
				if !timing.committed {
					t.Fatal("fresh claimant rejected")
				}
				elapsed := time.Since(start)
				r := f.current(t, edited.Ref)
				var got recordimage.Document
				if err := json.Unmarshal(r.Body, &got); err != nil || got.Lease == nil || !reflect.DeepEqual(got.Lease, doc.Lease) || got.Fields["status"] != doc.Fields["status"] {
					t.Fatalf("locked claim readback for %s: %+v %v", winner.ID, got.Lease, err)
				}
				if i >= 0 {
					writes.elapsed = append(writes.elapsed, elapsed)
					writes.members, writes.visited, writes.returned = examined, visits, 1
					rechecks.elapsed = append(rechecks.elapsed, timing.lockedRecheck)
					rebuilds.elapsed = append(rebuilds.elapsed, timing.rebuilt)
					commits.elapsed = append(commits.elapsed, timing.publication)
				}
			}
			writes.report(t, "select_recheck_commit_lease_and_recertify", 0)
			rechecks.report(t, "acquire_locks_and_recheck_ready_membership_grant", 0)
			rebuilds.report(t, "claim_full_rebuild_before_lock", 0)
			commits.report(t, "stage_and_commit_lease_and_certification", 0)
		})
	}
}
