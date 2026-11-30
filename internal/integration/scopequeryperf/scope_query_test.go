package scopequeryperf_test

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"sort"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/authz"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/recordimage"
	"github.com/buildbetter-app/plugs/internal/core/scopecoverage"
	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/internal/plugins/authzfixed"
	"github.com/buildbetter-app/plugs/internal/server/authzrpc"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/buildbetter-app/plugs/plugins/workflow"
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
	elapsed []time.Duration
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
	t.Logf("SCOPE_QUERY case=%s operation=%s samples=%d p50_ms=%.3f p95_ms=%.3f target_ms=%.3f target_status=%s", t.Name(), name, n, float64(m.elapsed[(n-1)/2].Microseconds())/1000, float64(p95.Microseconds())/1000, float64(budget.Microseconds())/1000, verdict)
	if verdict == "MISS" {
		t.Errorf("%s p95 %s exceeds the strict target <%s", name, p95, budget)
	}
}

const warmups = 3
const samples = 20
const queryPageSize = 50

func TestCertifiedScopeQueryPerformance(t *testing.T) {
	for _, engine := range []string{"sqlite", "postgres"} {
		t.Run(engine, func(t *testing.T) {
			for _, nested := range []bool{false, true} {
				shape := "direct"
				if nested {
					shape = "nested"
				}
				t.Run(shape, func(t *testing.T) {
					f := openFixture(t, engine, cohortSize, nested)
					t.Logf("SCOPE_FIXTURE engine=%s issues=%d head=%s migration=%s page_size=50 grouped_count=sql visibility=dense_all,sparse_refs_160_per_cohort", engine, benchmarkCorpusSize, f.head, f.snap.MigrationRevision())
					for _, cohort := range []string{"one", "many"} {
						for _, visibility := range []string{"dense", "sparse"} {
							for _, temperature := range []string{"warm_service", "cold_service"} {
								t.Run(cohort+"/"+visibility+"/"+temperature, func(t *testing.T) {
									f.measureQueries(t, engine, cohort, nested, visibility, temperature == "cold_service")
								})
							}
						}
					}
				})
			}
		})
	}
}

// Cold latency starts with the first HTTP request to a freshly bound service
// over an open store. Binding is server startup. Request encoding, auth,
// dispatch, SQL reads and response decoding are all inside the timer, including
// when a new service receives a signed continuation from the preceding service.
func (f *fixture) measureQueries(t *testing.T, engine, cohort string, nested bool, visibility string, cold bool) {
	t.Helper()
	want, wantGroups := f.expected(cohort, visibility)
	var pages, continuations, counts measure
	var firstPageMaxPayloads, continuationMaxPayloads, countMaxPayloads int
	readPage := func(read *fixture, cursor string) (publicReadyResult, time.Duration, int) {
		start := time.Now()
		page, payloads, code := read.publicReady(t, cohort, nested, visibility, queryPageSize, cursor, false)
		elapsed := time.Since(start)
		if code != "" || page.AsOf.Revision != f.head || payloads > 60 {
			t.Fatalf("public page revision=%v code=%q payloads=%d", page.AsOf.Revision, code, payloads)
		}
		return page, elapsed, payloads
	}
	for i := -warmups; i < samples; i++ {
		read := *f
		var plans []driver.ScopeReadyPlan
		if i == -warmups {
			read.observePlan = func(p driver.ScopeReadyPlan) { plans = append(plans, p) }
		}
		if cold {
			read.public = read.newGuarded(t)
		}
		page, elapsed, payloads := readPage(&read, "")
		assertPublicOrder(t, page, want[:queryPageSize])
		if page.NextCursor == "" {
			t.Fatal("first page lacks a continuation")
		}
		if i == -warmups {
			_, _, code := read.publicReady(t, map[string]string{"one": "many", "many": "one"}[cohort], nested, visibility, queryPageSize, page.NextCursor, false)
			if code != "cursor_invalid" {
				t.Fatalf("cursor accepted under another scope: %q", code)
			}
		}
		if cold {
			read.public = read.newGuarded(t)
		}
		next, nextElapsed, nextPayloads := readPage(&read, page.NextCursor)
		assertPublicOrder(t, next, want[queryPageSize:2*queryPageSize])
		if i >= 0 {
			pages.elapsed = append(pages.elapsed, elapsed)
			firstPageMaxPayloads = max(firstPageMaxPayloads, payloads)
			continuations.elapsed = append(continuations.elapsed, nextElapsed)
			continuationMaxPayloads = max(continuationMaxPayloads, nextPayloads)
		}
		if cold {
			read.public = read.newGuarded(t)
		}
		start := time.Now()
		grouped, payloads, code := read.publicReady(t, cohort, nested, visibility, queryPageSize, "", true)
		elapsed = time.Since(start)
		if code != "" || grouped.AsOf.Revision != f.head || grouped.Count != len(want) ||
			!maps.Equal(grouped.Groups, wantGroups) || len(grouped.Items) != 0 || grouped.NextCursor != "" || payloads > 10 {
			t.Fatalf("grouped count=%d groups=%v code=%q payloads=%d", grouped.Count, grouped.Groups, code, payloads)
		}
		if i >= 0 {
			counts.elapsed = append(counts.elapsed, elapsed)
			countMaxPayloads = max(countMaxPayloads, payloads)
		}
		if i == -warmups {
			checkScopeReadyPlans(t, engine, visibility, plans)
		}
	}
	t.Logf("SCOPE_QUERY_WORK case=%s fixture_cohort_items=%d expected_visible_ready_items=%d verified_page_size=%d verified_grouped_result_rows=%d first_page_max_payload_records_materialized=%d continuation_max_payload_records_materialized=%d grouped_count_max_payload_records_materialized=%d", t.Name(), f.cohortSize, len(want), queryPageSize, len(wantGroups), firstPageMaxPayloads, continuationMaxPayloads, countMaxPayloads)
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
		t.Run(engine, func(t *testing.T) { openScopeStore(t, engine, 64, true, false).churnAndClaim(t) })
	}
}

func TestScopeReadyEmptyIntersectionChecksWholeScope(t *testing.T) {
	for _, engine := range []string{"sqlite", "postgres"} {
		t.Run(engine, func(t *testing.T) {
			f := openFixture(t, engine, 8, false)
			const scope = "one-leaf"
			check := func(t *testing.T, now time.Time, wantErr error) {
				t.Helper()
				ctx := t.Context()
				meta := storeMeta(t, f.store)
				r, err := f.store.Read(ctx, driver.View{Incarnation: meta.Incarnation, At: &meta.Head})
				if err != nil {
					t.Fatal(err)
				}
				defer r.Close()
				cert, err := r.(driver.EdgePropertyIndexReader).EdgePropertyCoverage(ctx, f.snap.Digest())
				if err != nil {
					t.Fatal(err)
				}
				member := idFor("one", 1)
				q := driver.ScopeReadyQuery{
					Key:            driver.ScopeReadyKey{Overlay: f.snap.EffectiveOverlay(scope), Relation: relation, Target: scope, Index: index},
					OntologyDigest: f.snap.Digest(), PublicationDigest: cert.PublicationDigest, Now: now,
					MaxCandidates: 8, MaxWork: 8, MaxDepth: 1, Limit: 1, Resources: []string{member},
				}
				for _, grouped := range []bool{false, true} {
					q.Grouped = grouped
					for _, allowed := range [][]string{{member}, {idFor("one", 2)}, {}} {
						q.Allowed = allowed
						plans := 0
						observed := driver.WithScopeReadyPlanObserver(ctx, func(driver.ScopeReadyPlan) { plans++ })
						page, err := r.(driver.ScopeReadyReader).SelectScopeReady(observed, q)
						if !errors.Is(err, wantErr) {
							t.Fatalf("grouped=%t allowed=%v: got %v, want %v", grouped, allowed, err, wantErr)
						}
						matches := len(allowed) == 1 && allowed[0] == member
						if wantErr != nil || !matches {
							if plans != 0 || page.More || page.Last != nil || len(page.IDs) != 0 || len(page.Groups) != 0 ||
								(wantErr == nil && grouped && page.Groups == nil) {
								t.Fatalf("grouped=%t allowed=%v: unexpected page %+v, member SQL plans=%d", grouped, allowed, page, plans)
							}
						} else if plans != 1 || page.More || grouped && !maps.Equal(page.Groups, map[string]int{f.groups[member]: 1}) ||
							!grouped && !slices.Equal(page.IDs, []string{member}) {
							t.Fatalf("matching grant control: grouped=%t page=%+v member SQL plans=%d", grouped, page, plans)
						}
					}
				}
			}
			expiry := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
			beforeExpiry := expiry.Add(-time.Nanosecond)
			t.Run("covered", func(t *testing.T) { check(t, expiry, nil) })

			// Ordinary claim changes the member to in_progress, which is already
			// excluded by status. Publish a retained lease on a ready-eligible member.
			record := f.current(t, ref(idFor("one", 3)))
			var doc recordimage.Document
			if err := json.Unmarshal(record.Body, &doc); err != nil {
				t.Fatal(err)
			}
			head, err := storeMeta(t, f.store).Head.Uint64()
			if err != nil {
				t.Fatal(err)
			}
			doc.Revision = model.Natural64(head + 1)
			doc.Lease = &recordimage.ClaimLease{Principal: actor, ExpiresAt: expiry, TtlMs: model.Natural64(60000), Epoch: model.Natural64(f.lease.Epoch())}
			record.Body, err = doc.Body()
			if err != nil {
				t.Fatal(err)
			}
			f.publish(t, &record, lockedCheck{})
			t.Run("before_expiry", func(t *testing.T) { check(t, beforeExpiry, nil) })
			t.Run("expired_lease", func(t *testing.T) { check(t, expiry, driver.ErrUnsupported) })
			// A different member now requires domain evaluation even before lease expiry.
			setNote := func(value, key string) {
				t.Helper()
				cs := model.ChangeSet{Ops: []model.Op{{Kind: model.OpSetMeta, SetMeta: &model.SetMetaOp{
					Target: ref(idFor("one", 4)), Key: "note", Value: json.RawMessage(value),
				}}}}
				if _, err := f.service.Apply(t.Context(), actor, cs, model.WriteMeta{Project: scope, IdempotencyKey: key}); err != nil {
					t.Fatal(err)
				}
			}
			setNote("true", "45556666777788889999000011112222")
			t.Run("dynamic_member", func(t *testing.T) { check(t, beforeExpiry, driver.ErrUnsupported) })
			setNote("null", "56667777888899990000111122223333")
			t.Run("static_again", func(t *testing.T) { check(t, beforeExpiry, nil) })
		})
	}
}

// A continuation issued before a priority edit and an ordinary claim seeks
// past its original tuple even when its anchor has left Ready at the new Head.
func TestScopeReadyIndexSurvivesOrdinaryHeadAdvance(t *testing.T) {
	for _, engine := range []string{"sqlite", "postgres"} {
		t.Run(engine, func(t *testing.T) {
			f := openFixture(t, engine, 64, false)
			want, groups := f.expected("one", "dense")
			var plans []driver.ScopeReadyPlan
			f.observePlan = func(plan driver.ScopeReadyPlan) { plans = append(plans, plan) }
			page, payloads, code := f.publicReady(t, "one", false, "dense", queryPageSize, "", false)
			if code != "" || page.AsOf.Revision != f.head || page.NextCursor == "" || payloads > queryPageSize+10 {
				t.Fatalf("initial indexed page head=%v code=%q payloads=%d", page.AsOf.Revision, code, payloads)
			}
			assertPublicOrder(t, page, want[:queryPageSize])
			cursor, anchor := page.NextCursor, want[queryPageSize-1]

			// ID 1 moves from priority 1 to the head of priority 0, before
			// every previously visible row. The old anchor is then leased.
			moved := idFor("one", 1)
			if _, err := f.service.Update(t.Context(), actor, service.UpdateRequest{
				ID: ref(moved), Fields: map[string]any{"priority": 0},
			}, model.WriteMeta{Project: "one-leaf", IdempotencyKey: "22334455667788990011223344556677"}); err != nil {
				t.Fatal(err)
			}
			claim, err := f.service.Claim(t.Context(), actor, service.ClaimRequest{
				ID: ref(anchor), Scope: &service.ScopeSelector{ID: "one-leaf", Type: "collection"},
			}, model.WriteMeta{Project: "one-leaf", IdempotencyKey: "33445566778899001122334455667788"})
			if err != nil {
				t.Fatal(err)
			}
			f.head = storeMeta(t, f.store).Head
			if claim.Commit.Revision != f.head || claim.LeaseExpiresAt.IsZero() || len(claim.Commit.Results) != 1 ||
				claim.Commit.Results[0].Ref.ID != anchor || f.head == page.AsOf.Revision {
				t.Fatalf("ordinary claim of %s did not commit its lease at Head %v: %+v", anchor, f.head, claim)
			}
			scope := &service.ScopeSelector{Type: "collection", ID: "one-leaf"}
			history, err := f.service.History(t.Context(), actor, service.HistoryRequest{
				Project: scope.ID, Scope: scope, AsOf: service.AsOf{Revision: f.head},
				Filter: &service.Filter{Resources: []string{anchor, idFor("many", 1)}},
			})
			if err != nil || len(history.Items) != 1 || history.Items[0].ID != anchor || history.Items[0].Project != "" {
				t.Fatalf("scoped history dropped its projectless member or returned another cohort: %+v, %v", history.Items, err)
			}
			brief, err := f.service.Brief(t.Context(), actor, service.BriefRequest{Project: scope.ID, Scope: scope})
			if err != nil || len(brief.Claims) != 1 || brief.Claims[0].ID != anchor {
				t.Fatalf("scoped brief lost its durable claim: %+v, %v", brief.Claims, err)
			}

			current := []string{moved}
			for _, id := range want {
				if id != moved && id != anchor {
					current = append(current, id)
				}
			}
			groups[f.groups[anchor]]--
			f.public = f.newGuarded(t)
			fresh, payloads, code := f.publicReady(t, "one", false, "dense", queryPageSize, "", false)
			if code != "" || fresh.AsOf.Revision != f.head || payloads > queryPageSize+10 {
				t.Fatalf("updated first page head=%v code=%q payloads=%d", fresh.AsOf.Revision, code, payloads)
			}
			assertPublicOrder(t, fresh, current[:queryPageSize])
			next, payloads, code := f.publicReady(t, "one", false, "dense", queryPageSize, cursor, false)
			if code != "" || next.AsOf.Revision != f.head || next.NextCursor != "" || payloads > len(want)-queryPageSize+10 {
				t.Fatalf("updated continuation head=%v code=%q payloads=%d", next.AsOf.Revision, code, payloads)
			}
			assertPublicOrder(t, next, want[queryPageSize:])
			grouped, groupedPayloads, code := f.publicReady(t, "one", false, "dense", queryPageSize, "", true)
			if code != "" || grouped.AsOf.Revision != f.head || grouped.Count != len(current) ||
				!maps.Equal(grouped.Groups, groups) || len(grouped.Items) != 0 || grouped.NextCursor != "" || groupedPayloads > 10 {
				t.Fatalf("updated grouped count=%d groups=%v code=%q payloads=%d", grouped.Count, grouped.Groups, code, groupedPayloads)
			}
			if len(plans) != 4 {
				t.Fatalf("expected SQL plans for both first pages, continuation and count, got %v", plans)
			}
			for i, plan := range plans {
				if plan.Engine != engine || len(plan.Steps) == 0 || plan.Continuation != (i == 2) || plan.Grouped != (i == 3) {
					t.Fatalf("unexpected SQL plan %d: %+v", i, plan)
				}
			}
		})
	}
}

func TestMarkedAnonymousScopeReadyHonorsNodeReadPolicy(t *testing.T) {
	f := openFixture(t, "sqlite", 8, false)
	anonymous := model.PrincipalRef{Kind: "anonymous", ID: "anonymous"}
	selector := &service.ScopeSelector{Type: "collection", ID: "one-leaf"}
	want, groups := f.expected("one", "dense")
	public := f.newService(t, service.WithPublicNodeReferenceAccess(""))
	route, err := public.ScopeProject(t.Context(), selector.ID)
	if err != nil {
		t.Fatal(err)
	}
	req := service.ReadyRequest{Scope: selector, Project: route, Limit: 2, GroupByType: true}
	var plans []bool
	ctx := service.WithNodeReferenceCaller(t.Context(), route, "")
	ctx = driver.WithScopeReadyPlanObserver(ctx, func(p driver.ScopeReadyPlan) { plans = append(plans, p.Grouped) })
	page, err := public.Ready(ctx, anonymous, req)
	if err != nil || len(page.Items) != req.Limit || page.Items[0].ID != want[0] || page.Next == nil {
		t.Fatalf("public page %+v, error %v", page, err)
	}
	count, err := public.ReadyCount(ctx, anonymous, req)
	if err != nil || count.Count != len(want) || !maps.Equal(count.Groups, groups) || !slices.Equal(plans, []bool{false, true}) {
		t.Fatalf("public count %+v, SQL plans %v, error %v", count, plans, err)
	}

	checked := 0
	custom := service.WithNodeReferenceAccess("", func(_ context.Context, _ model.PrincipalRef, _ driver.Reader, ref model.Ref) error {
		checked++
		if ref.ID == want[0] || ref.ID == req.Scope.ID {
			return nil
		}
		return &model.Error{Data: model.ErrorData{Code: "forbidden"}}
	})
	restricted := f.newService(t, custom)
	ctx = service.WithNodeReferenceCaller(t.Context(), route, "")
	ctx = driver.WithScopeReadyPlanObserver(ctx, func(driver.ScopeReadyPlan) { t.Fatal("custom read policy was bypassed by SQL") })
	page, err = restricted.Ready(ctx, anonymous, req)
	if err != nil || len(page.Items) != 1 || page.Items[0].ID != want[0] || checked == 0 {
		t.Fatalf("custom page %+v, point decisions %d, error %v", page, checked, err)
	}
	count, err = restricted.ReadyCount(ctx, anonymous, req)
	if err != nil || count.Count != 1 {
		t.Fatalf("custom count %+v, error %v", count, err)
	}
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

func (f *fixture) readyPage(t *testing.T, cohort string, nested bool) service.BeadPage {
	t.Helper()
	target := cohort + "-leaf"
	if nested {
		target = cohort + "-root"
	}
	page, err := f.service.Ready(t.Context(), actor, service.ReadyRequest{Project: project, Scope: &service.ScopeSelector{Type: "collection", ID: target, Relation: relation, Nested: nested}, Limit: 1})
	if err != nil {
		t.Fatal(err)
	}
	return page
}

func (f *fixture) churnAndClaim(t *testing.T) {
	t.Helper()
	page := f.readyPage(t, "one", true)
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
				page := f.readyPage(t, "many", nested)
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

func TestScopedWorkflowReceiptChecksTheReturnedItem(t *testing.T) {
	ctx := t.Context()
	f := openFixture(t, "sqlite", 8, false)
	scope := &service.ScopeSelector{Type: "collection", ID: "one-leaf", Relation: relation}
	req := service.ClaimNextRequest{Project: scope.ID, Scope: scope}
	// The retained item shares a physical partition with members but has no
	// membership edge in this scope. A provider result cannot prove that edge.
	invoked, err := f.service.WorkflowInvoke(ctx, actor, workflow.InvokeRequest{
		Template: "receipt", Project: scope.ID, Mode: "ephemeral",
		Checklist: []workflow.ChecklistItem{{Label: "outside", Title: "Outside queue", Type: "collection"}},
	}, model.WriteMeta{IdempotencyKey: "cccc4444555566667777888899990000"})
	if err != nil || len(invoked.Items) != 1 {
		t.Fatalf("invoke outside item: %v, %v", invoked, err)
	}
	identity, err := service.ClaimNextRequestIdentity(req)
	if err != nil {
		t.Fatal(err)
	}
	m := model.WriteMeta{Project: req.Project, Method: "bead.claimNext", IdempotencyKey: "dddd4444555566667777888899990000", ClaimNextIdentity: identity}
	provider := f.stockWorkflow(t)
	item, found, replayed, err := provider.ClaimNextSelected(ctx, actor, ref(invoked.Items[0].ID), req.Project, nil, m)
	if err != nil || !found || replayed || item.ID != invoked.Items[0].ID {
		t.Fatalf("selected provider receipt: %v found=%t replayed=%t err=%v", item, found, replayed, err)
	}
	// Re-certify after the provider checkpoint mutation. Only the absent
	// membership can reject the returned item on this current pinned image.
	f.publish(t, nil, lockedCheck{})
	got, retained, err := f.service.ReplayWorkflowClaimNext(ctx, actor, req, m)
	var typed *model.Error
	if !retained || got != nil || !errors.As(err, &typed) || typed.Data.Code != "precondition_failed" {
		t.Fatalf("out-of-scope receipt: %v retained=%t err=%v", got, retained, err)
	}
}

func TestGuardedClaimNextAuthorizesMigratedMemberAtWriteAndReplay(t *testing.T) {
	ctx := t.Context()
	f := openFixture(t, "sqlite", 8, false)
	scope := &service.ScopeSelector{Type: "collection", ID: "one-leaf"}
	route, err := f.service.ScopeProject(ctx, scope.ID)
	if err != nil {
		t.Fatal(err)
	}
	ns := f.public.Namespace
	projectRef := ref("selected-project-registry")
	facts := authzfixed.Facts{Namespace: ns, Projects: []authzfixed.Project{{Ref: projectRef, Name: route, InstallationID: ns.InstallationID, Active: true}},
		Grants: []authz.Grant{{Subject: authz.SubjectRef{Kind: "user", ID: actor.ID}, Scope: authz.Scope{Kind: authz.ProjectScope, Ref: projectRef}, Role: "involved"}}}
	source, err := authzrpc.NewMutableFacts(facts)
	if err != nil {
		t.Fatal(err)
	}
	server, err := authzrpc.New(ctx, authzrpc.Config{Store: f.store, Lease: f.lease, Provider: f.credentials, Facts: source, Namespace: ns,
		Workflow: f.stockWorkflow(t), DefaultProject: route, Ontology: service.NewOntology(f.snap.Effective), HistoricalOntology: service.StaticOntologySource(f.source.Ref)})
	if err != nil {
		t.Fatal(err)
	}
	by := model.PrincipalRef{Kind: "agent", ID: "scope-claim-agent", Sponsor: &actor}
	id := idFor("one", 1)
	req := service.ClaimNextRequest{Project: route, Scope: scope, Filter: &service.Filter{Resources: []string{id}}}
	m := model.WriteMeta{IdempotencyKey: "ba000000000000000000000000000001"}
	for _, replay := range []bool{false, true} {
		result, err := server.Service.ClaimNextWithOutcome(ctx, by, req, m)
		if err != nil || result == nil || result.NullResult || result.Replayed != replay || len(result.Commit.Results) != 1 || result.Commit.Results[0].Ref.ID != id {
			t.Fatalf("claim replay=%t: %+v, %v", replay, result, err)
		}
	}
	facts.Grants = nil
	if err := source.Replace(facts); err != nil {
		t.Fatal(err)
	}
	result, err := server.Service.ClaimNextWithOutcome(ctx, by, req, m)
	var refused *model.Error
	if result != nil || !errors.As(err, &refused) || refused.Data.Code != "forbidden" {
		t.Fatalf("revoked claim replay: %+v, %v", result, err)
	}
}

func TestScopedCompactionRechecksSelectedMember(t *testing.T) {
	ctx := t.Context()
	f := openFixture(t, "sqlite", 64, true)
	// Both candidates have a secondary membership in the selected folder.
	// Their primary membership in many-leaf supplies their declared overlay.
	scope := &service.ScopeSelector{Type: "folder", ID: "second-leaf"}
	first, second, outside := idFor("many", 0), idFor("many", 11), idFor("one", 0)
	for i, row := range []struct{ id, route, closed string }{
		{outside, "one-leaf", "2000-01-01T00:00:00Z"},
		{first, "many-leaf", "2000-01-02T00:00:00Z"},
		{second, "many-leaf", "2000-01-03T00:00:00Z"},
	} {
		_, err := f.service.Update(ctx, actor, service.UpdateRequest{
			ID: ref(row.id), Fields: map[string]any{"description": "full original description", "closed_at": row.closed},
		}, model.WriteMeta{Project: row.route, IdempotencyKey: fmt.Sprintf("%032x", i+1000)})
		if err != nil {
			t.Fatal(err)
		}
	}

	var calls int
	svc := f.newService(t, service.WithCompaction(service.CompactionConfig{
		Summary: service.CompactionSummaryFunc(func(_ context.Context, input service.CompactionInput) (string, error) {
			calls++
			if input.Ref.ID != second {
				t.Fatalf("summarizer received %q, want %q", input.Ref.ID, second)
			}
			member := f.current(t, edgeRef(second, scope.ID))
			edge, err := recordimage.DecodeEdge(member.Body)
			if err != nil {
				t.Fatal(err)
			}
			if string(edge.Properties["enrolled"]) != "false" || edge.Target.ID != scope.ID {
				t.Fatalf("expected secondary membership in %q, got %+v", scope.ID, edge)
			}
			head, err := storeMeta(t, f.store).Head.Uint64()
			if err != nil {
				t.Fatal(err)
			}
			edge.Target.ID, edge.Revision = "one-leaf", head+1
			member.Body = asJSON(t, edge)
			if !f.publish(t, &member, lockedCheck{}).committed {
				t.Fatal("membership move did not commit")
			}
			return "short", nil
		}),
	}))
	meta := model.WriteMeta{Project: scope.ID, IdempotencyKey: "aabb2211221122112211221122112211"}
	req := service.CompactionRequest{Scope: scope, DryRun: true}
	for _, want := range []string{first, second} {
		preview, err := svc.CompactWithOutcome(ctx, actor, req, meta)
		if err != nil || !preview.Commit.WouldCommit || len(preview.Commit.Results) != 1 || preview.Commit.Results[0].Ref.ID != want {
			t.Fatalf("scoped preview want %q, got %+v, %v", want, preview, err)
		}
		req.AfterID = &first
	}
	req.AfterID = &outside
	_, err := svc.CompactWithOutcome(ctx, actor, req, meta)
	var typed *model.Error
	if !errors.As(err, &typed) || typed.Data.Code != "invalid_params" {
		t.Fatalf("outside cursor admitted: %v", err)
	}
	req.AfterID, req.DryRun = &first, false
	before := f.current(t, ref(second))
	_, err = svc.CompactWithOutcome(ctx, actor, req, meta)
	if calls != 1 || !errors.As(err, &typed) || typed.Data.Code != "precondition_failed" ||
		typed.Data.Hint != "selected item is no longer in the typed scope" || typed.Data.Details["id"] != second {
		t.Fatalf("compaction after membership move: summaries=%d, err=%v", calls, err)
	}
	if after := f.current(t, ref(second)); after.Revision != before.Revision {
		t.Fatalf("moved member was compacted at %s (before %s)", after.Revision, before.Revision)
	}
	req.AfterID, req.DryRun = &second, true
	if _, err := svc.CompactWithOutcome(ctx, actor, req, meta); !errors.As(err, &typed) || typed.Data.Code != "invalid_params" {
		t.Fatalf("moved member still accepted as a cursor in %s: %v", scope.ID, err)
	}
	// Direct lookup through the enrolled=true index still selects the
	// same record under its primary membership after the secondary move.
	req.Scope = &service.ScopeSelector{Type: "folder", ID: "many-leaf", Relation: relation}
	req.AfterID, meta.Project = &first, req.Scope.ID
	preview, err := svc.CompactWithOutcome(ctx, actor, req, meta)
	if err != nil || !preview.Commit.WouldCommit || len(preview.Commit.Results) != 1 || preview.Commit.Results[0].Ref.ID != second {
		t.Fatalf("primary membership preview after move: %+v, %v", preview, err)
	}
}
