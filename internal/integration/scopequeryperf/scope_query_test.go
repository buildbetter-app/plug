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
	"sync/atomic"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/recordimage"
	"github.com/buildbetter-app/plugs/internal/core/scopecoverage"
	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// The signed/grant-discovery RPC adapter is outside this measurement. These
// fixtures persist allow lists for one principal and intersect them
// with certified membership on the same reader used by production ready.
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
		rows, more, err := indexReader.LookupEdgeProperty(ctx, driver.EdgePropertyQuery{OntologyDigest: f.snap.Digest(), Project: project, Kind: kind, Relation: relation, Index: index, Target: &target, Limit: driver.SourceLinkMaxLimit})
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

func (f *fixture) readyPage(t *testing.T, cohort string, nested bool, visibility string, limit int, position *service.PagePosition) (service.BeadPage, int, int) {
	t.Helper()
	target := cohort + "-leaf"
	if nested {
		target = cohort + "-root"
	}
	allowed := map[string]bool{}
	for _, id := range f.grantIDs[visibility] {
		allowed[id] = true
	}
	examined, visited := len(allowed), 0
	page, err := f.service.ReadyWithFilter(t.Context(), actor, service.ReadyRequest{
		Project: project, Scope: &service.ScopeSelector{Type: "collection", ID: target, Relation: relation, Nested: nested}, Limit: limit, Position: position,
	}, func(_ context.Context, _ driver.Reader, bead service.Bead) (bool, error) {
		visited++
		return allowed[bead.ID], nil
	})
	if err != nil || page.AsOf.Revision != f.source.Revision {
		t.Fatalf("ready revision %s want %s: %v", page.AsOf.Revision, f.source.Revision, err)
	}
	return page, examined, visited
}

func (f *fixture) expected(cohort, visibility string) ([]string, map[string]int) {
	permit := map[string]bool{}
	for _, id := range f.grantIDs[visibility] {
		permit[id] = true
	}
	var ids []string
	group := map[string]int{}
	ranks := map[string]int{}
	for i := 0; i < cohortSize; i++ {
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

type queryCount struct{ queries atomic.Int64 }

func (c *queryCount) ObserveReadWork(kind driver.ReadWorkKind, amount int64) {
	if kind == driver.ReadQueryCalls {
		c.queries.Add(amount)
	}
}

// A cold read must actually load the ordinary graph. A new request at the
// same view must rerun its grants, and mutation of a response cannot leak.
func (f *fixture) checkGuardedReads(t *testing.T) {
	t.Helper()
	testID := idFor("one", 5)
	for i := 0; i < 3; i++ {
		var work queryCount
		ctx := driver.WithReadWorkObserver(t.Context(), &work)
		calls := 0
		start := time.Now()
		page, err := f.service.ReadyWithFilter(ctx, actor, service.ReadyRequest{Project: project, Limit: 1}, func(ctx context.Context, r driver.Reader, b service.Bead) (bool, error) {
			calls++
			if b.ID != testID {
				return false, nil
			}
			allowed, _, err := f.admitted(ctx, r, "one-leaf", false, "dense")
			if err != nil {
				return false, err
			}
			b.Fields["status"] = "caller-mutated"
			return allowed[b.ID] && i != 1, nil
		})
		elapsed := time.Since(start)
		if err != nil || calls == 0 || (work.queries.Load() > 0) != (i == 0) {
			t.Fatalf("guarded read %d queries=%d auth_calls=%d: %v", i, work.queries.Load(), calls, err)
		}
		if i == 1 {
			if len(page.Items) != 0 {
				t.Fatal("changed permission still exposed an item")
			}
		} else {
			if len(page.Items) != 1 || page.Items[0].ID != testID || page.Items[0].Fields["status"] != "todo" {
				t.Fatal("wrong winner or caller mutation leaked into candidate")
			}
			page.Items[0].Fields["status"] = "response-mutated"
		}
		t.Logf("SCOPE_CACHE request=%d graph_query_calls=%d authorization_calls=%d elapsed_ms=%.3f", i+1, work.queries.Load(), calls, float64(elapsed.Microseconds())/1000)
	}
}
func TestCertifiedScopeQueryPerformance(t *testing.T) {
	for _, engine := range []string{"sqlite", "postgres"} {
		t.Run(engine, func(t *testing.T) {
			f := openFixture(t, engine)
			t.Run("cold_and_warm_guarded_reads", f.checkGuardedReads)
			t.Run("cold_source_cost", f.measureSourceCost)
			t.Logf("SCOPE_FIXTURE engine=%s issues=%d membership_cohorts=1,2 nested_depth=2 visibility=dense_all,sparse_every_17 page_size=50 measured_corpus=%d grouped_page_size=256 cache_matrix=warm_service,cold_service db_cache=warm current_ready_order=service.ReadyWithFilter membership_plan=certified_scope_first grouped_count_path=complete_authorized_ready_pages grants=fixture_allow_list", engine, benchmarkCorpusSize, benchmarkCorpusSize)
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
			t.Run("membership_churn_and_locked_claim", func(t *testing.T) { f.churnAndClaim(t) })
		})
	}
}

// This isolates mandatory cold work using the same SQL reader, source and
// page shape as the guarded service. It excludes document decoding, schema
// validation, eligibility, ordering and response construction. The combined
// duration measures these calls in sequence without summing percentiles.
func (f *fixture) measureSourceCost(t *testing.T) {
	t.Helper()
	ctx := t.Context()
	m := storeMeta(t, f.store)
	for _, nested := range []bool{false, true} {
		name, target := "direct", "many-leaf"
		if nested {
			name, target = "nested", "many-root"
		}
		t.Run(name, func(t *testing.T) {
			var proof, scan, membership, combined measure
			for i := -warmups; i < samples; i++ {
				r, err := f.store.Read(ctx, driver.View{Incarnation: m.Incarnation, At: &m.Head})
				if err != nil {
					t.Fatal(err)
				}
				start := time.Now()
				source := f.record(t, r, f.source.Ref)
				if err := scopecoverage.VerifyInstallation(ctx, r, source, f.snap); err != nil {
					r.Close()
					t.Fatal(err)
				}
				proofTime := time.Since(start)
				scanStart := time.Now()
				count := 0
				var cursor *driver.Cursor
				for {
					page, err := r.Query(ctx, driver.Query{Filter: map[string]any{"kind": "bead"}, Limit: 1000, Cursor: cursor})
					if err != nil || page.AsOf != m.Head {
						r.Close()
						t.Fatalf("bad raw graph page at %v: %v", page.AsOf, err)
					}
					count += len(page.Items)
					cursor = page.NextCursor
					if cursor == nil {
						break
					}
				}
				scanTime := time.Since(scanStart)
				if count != 2*cohortSize+5 {
					r.Close()
					t.Fatalf("incomplete cold scan: %d", count)
				}
				memberStart := time.Now()
				allowed, _, err := f.admitted(ctx, r, target, nested, "dense")
				memberTime := time.Since(memberStart)
				total := time.Since(start)
				if closeErr := r.Close(); closeErr != nil {
					t.Fatal(closeErr)
				}
				if err != nil || len(allowed) != cohortSize {
					t.Fatalf("membership inputs=%d, error=%v", len(allowed), err)
				}
				if i >= 0 {
					proof.elapsed = append(proof.elapsed, proofTime)
					scan.elapsed = append(scan.elapsed, scanTime)
					membership.elapsed = append(membership.elapsed, memberTime)
					combined.elapsed = append(combined.elapsed, total)
				}
			}
			proof.report(t, "protected_source_certificate_and_images", 0)
			scan.report(t, "raw_ordinary_record_pages", 0)
			membership.report(t, "membership_and_grants", 0)
			combined.report(t, "cold_proof_scan_membership_before_ready_validation", 0)
		})
	}
}

// Each cold operation starts with a newly constructed service on the same
// opened SQL store. OS and database pages remain warm and continuations use
// one service for the entire grouped query.
func (f *fixture) measureQueries(t *testing.T, cohort string, nested bool, visibility string, cold bool) {
	t.Helper()
	want, wantGroups := f.expected(cohort, visibility)
	first, _, _ := f.readyPage(t, cohort, nested, visibility, 50, nil)
	if len(want) <= 50 || first.Next == nil {
		t.Fatal("fixture must exercise at least one ordered continuation")
	}
	next, _, _ := f.readyPage(t, cohort, nested, visibility, 50, first.Next)
	var nextIDs []string
	for _, item := range next.Items {
		nextIDs = append(nextIDs, item.ID)
	}
	if !slices.Equal(nextIDs, want[50:min(100, len(want))]) {
		t.Fatalf("ordered continuation %v, want %v", nextIDs, want[50:min(100, len(want))])
	}
	var pages, counts measure
	for i := -warmups; i < samples; i++ {
		read := *f
		if cold {
			read.service = f.newService()
		}
		start := time.Now()
		page, examined, visited := read.readyPage(t, cohort, nested, visibility, 50, nil)
		elapsed := time.Since(start)
		var ids []string
		for _, item := range page.Items {
			ids = append(ids, item.ID)
		}
		if !slices.Equal(ids, want[:min(50, len(want))]) {
			t.Fatalf("ordered page %v, want %v", ids, want[:min(50, len(want))])
		}
		if i >= 0 {
			pages.elapsed = append(pages.elapsed, elapsed)
			pages.members, pages.visited, pages.returned = examined, visited, len(ids)
		}
		if cold {
			read.service = f.newService()
		}
		start = time.Now()
		grouped := map[string]int{}
		var position *service.PagePosition
		scanned, members := 0, 0
		for {
			batch, e, v := read.readyPage(t, cohort, nested, visibility, 256, position)
			scanned += v
			members += e
			for _, item := range batch.Items {
				grouped[item.Type]++
			}
			position = batch.Next
			if position == nil {
				break
			}
		}
		elapsed = time.Since(start)
		if !maps.Equal(grouped, wantGroups) {
			t.Fatalf("groups %v, want %v", grouped, wantGroups)
		}
		if i >= 0 {
			counts.elapsed = append(counts.elapsed, elapsed)
			counts.members, counts.visited, counts.returned = members, scanned, len(grouped)
		}
	}
	pages.report(t, "ordered_page", 50*time.Millisecond)
	counts.report(t, "grouped_ready_count", 250*time.Millisecond)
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
		ready, err := f.service.ReadyCandidates(ctx, actor, service.ReadyRequest{Project: project, Filter: &service.Filter{Resources: []string{id}}}, tx)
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
