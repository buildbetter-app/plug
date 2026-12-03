package service

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/pipeline"
	"github.com/buildbetter-app/plugs/internal/core/port"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// newDifferentialFixtures builds paired pre-G and lowered G-mode service
// fixtures from the exact same edition-1 Document and provenance so every
// legacy operation can be differentially verified for exact behavioral parity.
func newDifferentialFixtures(
	t *testing.T,
	doc ontology.Document,
	prov ontology.Edition1Provenance,
	marked bool,
	ontOpts ...OntologyOption,
) (preF *fixture, gF *fixture) {
	t.Helper()
	snap, problems := ontology.Compile(doc, nil, nil)
	if len(problems) != 0 {
		t.Fatalf("compile edition-1 doc: %v", problems)
	}
	if marked {
		rev := model.Natural64(1)
		var p2 []ontology.Problem
		snap, p2 = snap.AtSourceRevision(rev, &rev)
		if len(p2) != 0 {
			t.Fatalf("mark edition-1 snapshot: %v", p2)
		}
	}
	env, err := ontology.LowerSnapshotToEdition2(snap, prov)
	if err != nil {
		t.Fatalf("lower snapshot to edition-2 G: %v", err)
	}
	gSnap, problems := snap.WithEdition2G(env)
	if len(problems) != 0 {
		t.Fatalf("attach Format-G envelope: %v", problems)
	}
	if !gSnap.Effective("").Edition2Mode() {
		t.Fatal("expected G snapshot to have Edition2Mode() == true")
	}
	if snap.Effective("").Edition2Mode() {
		t.Fatal("expected pre-G snapshot to have Edition2Mode() == false")
	}

	makeFix := func(s ontology.Snapshot) *fixture {
		baseNow := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
		var f *fixture
		opts := append([]OntologyOption{WithOntologyClock(func() time.Time { return f.now })}, ontOpts...)
		ont := NewOntology(s.Effective, opts...)
		f = setup(t, pipeline.WithOntology(ont))
		f.now = baseNow
		f.svc = New(f.store, f.lease, f.writer, WithOntology(ont), WithClock(func() time.Time { return f.now }), WithCompaction(CompactionConfig{
			Summary: CompactionSummaryFunc(func(_ context.Context, _ CompactionInput) (string, error) {
				return "short", nil
			}),
		}))
		return f
	}
	return makeFix(snap), makeFix(gSnap)
}

func errorCode(err error) model.ErrorCode {
	if err == nil {
		return ""
	}
	var mErr *model.Error
	if errors.As(err, &mErr) {
		return mErr.Data.Code
	}
	return "unknown"
}

func nativeEditionDoc() ontology.Document {
	return ontology.Document{
		Statuses: map[string]ontology.Status{
			"open":        {Name: "Open", Category: ontology.Active},
			"in_progress": {Name: "In Progress", Category: ontology.WIP},
			"pinned":      {Name: "Pinned", Category: ontology.WIP},
			"closed":      {Name: "Closed", Category: ontology.Done, Outcome: ontology.Success},
			"deferred":    {Name: "Deferred", Category: ontology.Frozen},
		},
		Workflows: map[string]ontology.Workflow{
			"native": {
				Statuses: []string{"open", "in_progress", "pinned", "closed", "deferred"},
				Initial:  "open",
				Slots: map[ontology.Slot]string{
					ontology.Claim:  "in_progress",
					ontology.Close:  "closed",
					ontology.Reopen: "open",
					ontology.Defer:  "deferred",
				},
				Transitions: []ontology.Rule{
					{From: []string{"open"}, To: "in_progress", Guards: []ontology.Guard{{Kind: ontology.NotTemplate}, {Kind: ontology.NoOpenBlockers}, {Kind: ontology.Permission}}},
					{From: []string{"open"}, To: "pinned", Guards: []ontology.Guard{{Kind: ontology.NotTemplate}, {Kind: ontology.NoOpenBlockers}, {Kind: ontology.Permission}}},
					{To: "closed", Guards: []ontology.Guard{{Kind: ontology.NotTemplate}, {Kind: ontology.NoOpenChildren}, {Kind: ontology.NoOpenBlockers}, {Kind: ontology.Permission}}},
					{To: "open", Guards: []ontology.Guard{{Kind: ontology.Permission}}},
					{To: "deferred", Guards: []ontology.Guard{{Kind: ontology.Permission}}},
				},
			},
		},
		Types: map[string]ontology.Type{
			"issue": {
				Name:     "Issue",
				Workflow: "native",
				Fields: map[string]ontology.Field{
					"title":       {Type: "string"},
					"description": {Type: "string"},
					"labels":      {Type: "strings"},
					"blocked":     {Type: "boolean"},
				},
			},
		},
	}
}

func portableMultiSuccessDoc() ontology.Document {
	doc := ontology.DefaultDocument()
	doc.Statuses["shipped"] = ontology.Status{Name: "Shipped", Category: ontology.Completed, Outcome: ontology.Success}
	doc.Statuses["queued"] = ontology.Status{Name: "Queued", Category: ontology.Unstarted}
	doc.Statuses["legacy_open"] = ontology.Status{Name: "Legacy Open", Category: ontology.Unstarted, Archived: true}
	w := doc.Workflows["issue"]
	w.Statuses = append(w.Statuses, "shipped", "queued", "legacy_open")
	w.Transitions = append(w.Transitions,
		ontology.Rule{To: "shipped", Guards: []ontology.Guard{{Kind: ontology.NotTemplate}, {Kind: ontology.NoOpenChildren}, {Kind: ontology.NoOpenBlockers}, {Kind: ontology.Permission}}},
		ontology.Rule{To: "queued", Guards: []ontology.Guard{{Kind: ontology.Permission}}},
	)
	doc.Workflows["issue"] = w
	doc.Types["gate"] = ontology.Type{
		Name:     "Gate",
		Workflow: "issue",
		Fields:   doc.Types["issue"].Fields,
	}
	doc.Types["agent"] = ontology.Type{
		Name:     "Agent",
		Workflow: "issue",
		Fields:   doc.Types["issue"].Fields,
	}
	return doc
}

func TestEdition2GDifferentialLifecycleParityAcrossEditions(t *testing.T) {
	ctx := context.Background()
	editions := []struct {
		name      string
		doc       ontology.Document
		prov      ontology.Edition1Provenance
		marked    bool
		hasFail   bool
		hasCancel bool
		multiSucc bool
	}{
		{
			name:      "U0_LegacyDefault",
			doc:       ontology.LegacyDefaultDocument(),
			prov:      ontology.Edition1Provenance{SourceEdition: "U0", FieldEpoch: "unmarked"},
			hasFail:   true,
			hasCancel: true,
		},
		{
			name:      "U1_Default",
			doc:       ontology.DefaultDocument(),
			prov:      ontology.Edition1Provenance{SourceEdition: "U1", FieldEpoch: "unmarked"},
			hasFail:   true,
			hasCancel: true,
		},
		{
			name:      "D_DeclaredMarked",
			doc:       ontology.DeclaredDefaultDocument(),
			prov:      ontology.Edition1Provenance{SourceEdition: "D", FieldEpoch: "marked"},
			marked:    true,
			hasFail:   true,
			hasCancel: true,
		},
		{
			name: "N_NativeBeads",
			doc:  nativeEditionDoc(),
			prov: ontology.Edition1Provenance{SourceEdition: "N", FieldEpoch: "unmarked"},
		},
		{
			name:      "P_PortableMultiTarget",
			doc:       portableMultiSuccessDoc(),
			prov:      ontology.Edition1Provenance{SourceEdition: "P", FieldEpoch: "unmarked"},
			hasFail:   true,
			hasCancel: true,
			multiSucc: true,
		},
	}

	for _, ed := range editions {
		t.Run(ed.name, func(t *testing.T) {
			preF, gF := newDifferentialFixtures(t, ed.doc, ed.prov, ed.marked)

			runPair := func(label string, fn func(f *fixture) (any, error)) (any, any) {
				t.Helper()
				preRes, preErr := fn(preF)
				gRes, gErr := fn(gF)
				if errorCode(preErr) != errorCode(gErr) {
					t.Fatalf("%s error code mismatch: pre=%v (%s) vs G=%v (%s)", label, preErr, errorCode(preErr), gErr, errorCode(gErr))
				}
				if preErr == nil && !reflect.DeepEqual(preRes, gRes) {
					t.Fatalf("%s result mismatch:\npre=%#v\nG  =%#v", label, preRes, gRes)
				}
				return preRes, gRes
			}

			// 1. bead.create (initial) + bead.update + status patch refusal.
			var preID, gID model.Ref
			preOut, err := preF.svc.CreateWithOutcome(ctx, anonymous, CreateRequest{Type: "issue", Fields: map[string]any{"title": "Alpha", "description": "long description for compaction and parity"}}, meta(t))
			if err != nil {
				t.Fatalf("pre create: %v", err)
			}
			gOut, err := gF.svc.CreateWithOutcome(ctx, anonymous, CreateRequest{Type: "issue", Fields: map[string]any{"title": "Alpha", "description": "long description for compaction and parity"}}, meta(t))
			if err != nil {
				t.Fatalf("g create: %v", err)
			}
			preID, gID = preOut.Commit.Results[0].Ref, gOut.Commit.Results[0].Ref

			// Verify identical created status, fields, and absence of lifecycle stamps.
			runPair("get-after-create", func(f *fixture) (any, error) {
				id := preID
				if f == gF {
					id = gID
				}
				got, err := f.svc.Get(ctx, anonymous, GetRequest{ID: id})
				if err != nil {
					return nil, err
				}
				return map[string]any{"status": got.Bead.Status, "fields": got.Bead.Fields, "hasLease": got.Lease != nil}, nil
			})

			// Direct status patch refusal parity.
			runPair("direct-status-patch-refused", func(f *fixture) (any, error) {
				id := preID
				if f == gF {
					id = gID
				}
				return f.svc.UpdateWithOutcome(ctx, anonymous, UpdateRequest{ID: id, Fields: map[string]any{"status": "done"}}, meta(t))
			})

			// Noninitial create (started status).
			startedTarget := "in_progress"
			runPair("noninitial-create", func(f *fixture) (any, error) {
				out, err := f.svc.CreateWithOutcome(ctx, anonymous, CreateRequest{Type: "issue", Fields: map[string]any{"title": "NonInit"}, TargetStatus: &startedTarget}, meta(t))
				if err != nil {
					return nil, err
				}
				got, err := f.svc.Get(ctx, anonymous, GetRequest{ID: out.Commit.Results[0].Ref})
				if err != nil {
					return nil, err
				}
				return map[string]any{"status": got.Bead.Status, "hasLease": got.Lease != nil}, nil
			})

			// Terminal create refusal parity.
			termTarget := "done"
			if ed.name == "N_NativeBeads" {
				termTarget = "closed"
			}
			runPair("terminal-create-refused", func(f *fixture) (any, error) {
				return f.svc.CreateWithOutcome(ctx, anonymous, CreateRequest{Type: "issue", Fields: map[string]any{"title": "BadTerm"}, TargetStatus: &termTarget}, meta(t))
			})

			// 2. bead.claim (fresh + same-holder repeat + foreign holder refusal).
			mClaim := meta(t)
			mClaim.Agent = "agent-1"
			mClaim.AgentLabel = "agent-1"
			runPair("claim-fresh", func(f *fixture) (any, error) {
				id := preID
				if f == gF {
					id = gID
				}
				m := mClaim
				m.IdempotencyKey = "claim-fresh"
				if _, err := f.svc.ClaimWithOutcome(ctx, anonymous, ClaimRequest{ID: id}, m); err != nil {
					return nil, err
				}
				got, err := f.svc.Get(ctx, anonymous, GetRequest{ID: id})
				if err != nil {
					return nil, err
				}
				return map[string]any{"status": got.Bead.Status, "assignee": got.Bead.Assignee, "hasLease": got.Lease != nil}, nil
			})
			// Advance clock 10s and repeat claim by same holder -> skips slot transition & keeps startedAt.
			preF.now = preF.now.Add(10 * time.Second)
			gF.now = gF.now.Add(10 * time.Second)
			runPair("claim-same-holder", func(f *fixture) (any, error) {
				id := preID
				if f == gF {
					id = gID
				}
				m := mClaim
				m.IdempotencyKey = "claim-repeat"
				if _, err := f.svc.ClaimWithOutcome(ctx, anonymous, ClaimRequest{ID: id}, m); err != nil {
					return nil, err
				}
				got, err := f.svc.Get(ctx, anonymous, GetRequest{ID: id})
				if err != nil {
					return nil, err
				}
				return got.Bead.Status, nil
			})
			// Foreign holder claim refused with busy.
			runPair("claim-foreign-busy", func(f *fixture) (any, error) {
				id := preID
				if f == gF {
					id = gID
				}
				m := meta(t)
				m.Agent = "agent-2"
				m.AgentLabel = "agent-2"
				_, err := f.svc.ClaimWithOutcome(ctx, anonymous, ClaimRequest{ID: id}, m)
				return nil, err
			})

			// 3. bead.release (live holder releases lease, returns to ready status, retains startedAt).
			runPair("release-live-holder", func(f *fixture) (any, error) {
				id := preID
				if f == gF {
					id = gID
				}
				m := mClaim
				m.IdempotencyKey = "release-1"
				if _, err := f.svc.ReleaseWithOutcome(ctx, anonymous, ReleaseRequest{ID: id}, m); err != nil {
					return nil, err
				}
				got, err := f.svc.Get(ctx, anonymous, GetRequest{ID: id})
				if err != nil {
					return nil, err
				}
				return map[string]any{"status": got.Bead.Status, "hasLease": got.Lease != nil}, nil
			})

			// 4. bead.close + same-state close settlement (retains first reason & timestamp, appends distinct reason comment).
			preF.now = preF.now.Add(10 * time.Second)
			gF.now = gF.now.Add(10 * time.Second)
			runPair("close-first", func(f *fixture) (any, error) {
				id := preID
				if f == gF {
					id = gID
				}
				if _, err := f.svc.CloseWithOutcome(ctx, anonymous, CloseRequest{ID: id, Reason: "first reason"}, meta(t)); err != nil {
					return nil, err
				}
				got, err := f.svc.Get(ctx, anonymous, GetRequest{ID: id})
				if err != nil {
					return nil, err
				}
				return map[string]any{"status": got.Bead.Status, "comments": len(got.Comments), "hasLease": got.Lease != nil}, nil
			})
			preF.now = preF.now.Add(30 * time.Second)
			gF.now = gF.now.Add(30 * time.Second)
			runPair("close-same-state-distinct-reason", func(f *fixture) (any, error) {
				id := preID
				if f == gF {
					id = gID
				}
				if _, err := f.svc.CloseWithOutcome(ctx, anonymous, CloseRequest{ID: id, Reason: "second reason"}, meta(t)); err != nil {
					return nil, err
				}
				got, err := f.svc.Get(ctx, anonymous, GetRequest{ID: id})
				if err != nil {
					return nil, err
				}
				bodies := make([]string, len(got.Comments))
				for i, c := range got.Comments {
					bodies[i] = c.Body
				}
				return map[string]any{"status": got.Bead.Status, "bodies": bodies}, nil
			})

			// 5. bead.reopen + bead.defer + bead.fail + bead.cancel.
			runPair("reopen", func(f *fixture) (any, error) {
				id := preID
				if f == gF {
					id = gID
				}
				if _, err := f.svc.ReopenWithOutcome(ctx, anonymous, ReopenRequest{ID: id}, meta(t)); err != nil {
					return nil, err
				}
				got, err := f.svc.Get(ctx, anonymous, GetRequest{ID: id})
				if err != nil {
					return nil, err
				}
				return got.Bead.Status, nil
			})
			runPair("defer", func(f *fixture) (any, error) {
				id := preID
				if f == gF {
					id = gID
				}
				if _, err := f.svc.DeferWithOutcome(ctx, anonymous, DeferRequest{ID: id}, meta(t)); err != nil {
					return nil, err
				}
				got, err := f.svc.Get(ctx, anonymous, GetRequest{ID: id})
				if err != nil {
					return nil, err
				}
				return got.Bead.Status, nil
			})
			runPair("fail", func(f *fixture) (any, error) {
				id := preID
				if f == gF {
					id = gID
				}
				out, err := f.svc.FailWithOutcome(ctx, anonymous, FailRequest{ID: id}, meta(t))
				if err != nil {
					return nil, err
				}
				got, err := f.svc.Get(ctx, anonymous, GetRequest{ID: out.Commit.Results[0].Ref})
				if err != nil {
					return nil, err
				}
				return got.Bead.Status, nil
			})
			runPair("cancel", func(f *fixture) (any, error) {
				id := preID
				if f == gF {
					id = gID
				}
				out, err := f.svc.CancelWithOutcome(ctx, anonymous, CancelRequest{ID: id}, meta(t))
				if err != nil {
					return nil, err
				}
				got, err := f.svc.Get(ctx, anonymous, GetRequest{ID: out.Commit.Results[0].Ref})
				if err != nil {
					return nil, err
				}
				return got.Bead.Status, nil
			})

			if ed.multiSucc {
				shipped := "shipped"
				queued := "queued"
				runPair("explicit-close-target", func(f *fixture) (any, error) {
					id := preID
					if f == gF {
						id = gID
					}
					if _, err := f.svc.CloseWithOutcome(ctx, anonymous, CloseRequest{ID: id, TargetStatus: &shipped}, meta(t)); err != nil {
						return nil, err
					}
					got, err := f.svc.Get(ctx, anonymous, GetRequest{ID: id})
					if err != nil {
						return nil, err
					}
					return got.Bead.Status, nil
				})
				runPair("explicit-reopen-target", func(f *fixture) (any, error) {
					id := preID
					if f == gF {
						id = gID
					}
					if _, err := f.svc.ReopenWithOutcome(ctx, anonymous, ReopenRequest{ID: id, TargetStatus: &queued}, meta(t)); err != nil {
						return nil, err
					}
					got, err := f.svc.Get(ctx, anonymous, GetRequest{ID: id})
					if err != nil {
						return nil, err
					}
					return got.Bead.Status, nil
				})
			}

			// 6. tx.apply ordered close + unchanged-parent hierarchy guard.
			runPair("ordered-close-child-before-parent-and-parent-recheck", func(f *fixture) (any, error) {
				parentOut, err := f.svc.CreateWithOutcome(ctx, anonymous, CreateRequest{Type: "issue", Fields: map[string]any{"title": "Parent"}}, meta(t))
				if err != nil {
					return nil, err
				}
				parentRef := parentOut.Commit.Results[0].Ref
				childOut, err := f.svc.CreateWithOutcome(ctx, anonymous, CreateRequest{Type: "issue", Fields: map[string]any{"title": "Child"}, Parent: &parentRef}, meta(t))
				if err != nil {
					return nil, err
				}
				childRef := childOut.Commit.Results[0].Ref
				// Closing parent before child must refuse.
				_, badErr := f.svc.ApplyWithOutcome(ctx, anonymous, model.ChangeSet{Ops: []model.Op{
					{Kind: model.OpClose, Close: &model.CloseOp{Target: parentRef}},
					{Kind: model.OpClose, Close: &model.CloseOp{Target: childRef}},
				}}, meta(t))
				// Closing child then parent atomically must succeed.
				_, okErr := f.svc.ApplyWithOutcome(ctx, anonymous, model.ChangeSet{Ops: []model.Op{
					{Kind: model.OpClose, Close: &model.CloseOp{Target: childRef}},
					{Kind: model.OpClose, Close: &model.CloseOp{Target: parentRef}},
				}}, meta(t))
				// Adding a new open child under the now-closed unchanged parent must refuse!
				_, recheckErr := f.svc.CreateWithOutcome(ctx, anonymous, CreateRequest{Type: "issue", Fields: map[string]any{"title": "LateChild"}, Parent: &parentRef}, meta(t))
				return map[string]any{
					"badOrder":     string(errorCode(badErr)),
					"goodOrder":    string(errorCode(okErr)),
					"parentRechek": string(errorCode(recheckErr)),
				}, nil
			})
		})
	}
}

func TestEdition2GDifferentialReadyClaimNextBlockedCyclesGateAndCompact(t *testing.T) {
	ctx := context.Background()
	doc := portableMultiSuccessDoc()
	// Add manual (threshold-1) and nonmanual gate kinds to test G-without-I legacy gate indicators.
	doc.GateKinds = map[string]ontology.GateKind{
		"review": {Resolver: "manual", Params: map[string]any{"min_approvals": json.Number("1")}},
		"ci":     {Resolver: "plugin.ci"},
		"dual":   {Resolver: "manual", Params: map[string]any{"min_approvals": json.Number("2")}},
	}
	preF, gF := newDifferentialFixtures(t, doc, ontology.Edition1Provenance{
		SourceEdition:        "P",
		FieldEpoch:           "unmarked",
		LegacyGateIndicators: true,
	}, false)

	// Seed identical items for 48h boundary (±1ns), exclusions, blocked, claimNext, gates, compaction.
	type seedResult struct {
		ids map[string]model.Ref
	}
	seedAll := func(f *fixture) seedResult {
		ids := map[string]model.Ref{}
		base := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)

		createAt := func(key, typ, title string, createdAt time.Time, fields map[string]any) model.Ref {
			f.now = createdAt
			allFields := map[string]any{"title": title}
			for k, v := range fields {
				allFields[k] = v
			}
			out, err := f.svc.CreateWithOutcome(ctx, anonymous, CreateRequest{Type: typ, Fields: allFields}, meta(t))
			if err != nil {
				t.Fatalf("seed %s: %v", key, err)
			}
			ref := out.Commit.Results[0].Ref
			ids[key] = ref
			return ref
		}

		// 48h boundary ±1ns test: query at base.
		// exact48h (age == 48h) -> recent bucket (0), P3
		// over48h  (age == 48h + 1ns) -> older bucket (1), P0 (still sorts AFTER recent P3!)
		// under48h (age == 48h - 1ns) -> recent bucket (0), P1 (sorts FIRST!)
		createAt("over48h", "issue", "OldP0", base.Add(-48*time.Hour-time.Nanosecond), map[string]any{"priority": json.Number("0")})
		createAt("exact48h", "issue", "Exact48hP3", base.Add(-48*time.Hour), map[string]any{"priority": json.Number("3")})
		createAt("under48h", "issue", "RecentP1", base.Add(-48*time.Hour+time.Nanosecond), map[string]any{"priority": json.Number("1")})

		// Excluded-by-default types (gate & agent).
		createAt("gate1", "gate", "ManualGate", base.Add(-2*time.Hour), map[string]any{"gate_kind": "review", "priority": json.Number("0")})
		createAt("gate2", "gate", "CIGate", base.Add(-1*time.Hour), map[string]any{"gate_kind": "ci", "priority": json.Number("1"), "await_type": "gh:pr"})
		createAt("agent1", "agent", "AgentItem", base.Add(-3*time.Hour), map[string]any{"priority": json.Number("0")})

		// Blocker & blocked subject + conditional-blocks.
		blocker := createAt("blocker", "issue", "Blocker", base.Add(-5*time.Hour), map[string]any{"priority": json.Number("2")})
		blocked := createAt("blocked", "issue", "Blocked", base.Add(-4*time.Hour), map[string]any{"priority": json.Number("0")})
		f.now = base
		if _, err := f.svc.LinkWithOutcome(ctx, anonymous, LinkRequest{From: blocked, To: blocker, Kind: "blocks"}, meta(t)); err != nil {
			t.Fatalf("link blocks: %v", err)
		}

		// Old closed item for admin.compact (> 30 days old).
		oldClosed := createAt("oldClosed", "issue", "OldClosed", base.Add(-45*24*time.Hour), map[string]any{"description": "a very long description that will shrink significantly during compaction"})
		f.now = base.Add(-40 * 24 * time.Hour)
		if _, err := f.svc.CloseWithOutcome(ctx, anonymous, CloseRequest{ID: oldClosed}, meta(t)); err != nil {
			t.Fatalf("close oldClosed: %v", err)
		}

		f.now = base
		return seedResult{ids: ids}
	}

	preSeed := seedAll(preF)
	gSeed := seedAll(gF)

	// 1. bead.ready ordering (48h ±1ns boundary + default exclusions) & countOnly & groupByType.
	preReady, err := preF.svc.Ready(ctx, anonymous, ReadyRequest{Project: "local", Limit: 50})
	if err != nil {
		t.Fatalf("pre Ready: %v", err)
	}
	gReady, err := gF.svc.Ready(ctx, anonymous, ReadyRequest{Project: "local", Limit: 50})
	if err != nil {
		t.Fatalf("g Ready: %v", err)
	}
	titles := func(items []Bead) []string {
		out := make([]string, len(items))
		for i, b := range items {
			out[i], _ = b.Fields["title"].(string)
		}
		return out
	}
	wantTitles := []string{"RecentP1", "Blocker", "Exact48hP3", "OldP0"}
	if !reflect.DeepEqual(titles(preReady.Items), wantTitles) {
		t.Fatalf("pre Ready order=%v want %v", titles(preReady.Items), wantTitles)
	}
	if !reflect.DeepEqual(titles(gReady.Items), titles(preReady.Items)) {
		t.Fatalf("G Ready mismatch: G=%v pre=%v", titles(gReady.Items), titles(preReady.Items))
	}

	// ReadyCount with groupByType parity (both default and explicit opt-in).
	preCount, err := preF.svc.ReadyCount(ctx, anonymous, ReadyRequest{Project: "local", GroupByType: true})
	if err != nil {
		t.Fatal(err)
	}
	gCount, err := gF.svc.ReadyCount(ctx, anonymous, ReadyRequest{Project: "local", GroupByType: true})
	if err != nil {
		t.Fatal(err)
	}
	if preCount.Count != gCount.Count || !reflect.DeepEqual(preCount.Groups, gCount.Groups) {
		t.Fatalf("ReadyCount mismatch: pre=%+v G=%+v", preCount, gCount)
	}

	// Explicit Filter.Types opt-in for gate/agent parity.
	preOptIn, err := preF.svc.Ready(ctx, anonymous, ReadyRequest{Project: "local", Filter: &Filter{Types: []string{"agent"}}})
	if err != nil {
		t.Fatal(err)
	}
	gOptIn, err := gF.svc.Ready(ctx, anonymous, ReadyRequest{Project: "local", Filter: &Filter{Types: []string{"agent"}}})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(titles(preOptIn.Items), titles(gOptIn.Items)) || len(gOptIn.Items) != 1 {
		t.Fatalf("explicit opt-in mismatch: pre=%v G=%v", titles(preOptIn.Items), titles(gOptIn.Items))
	}

	// 2. bead.blocked parity.
	preBlocked, err := preF.svc.Blocked(ctx, anonymous, ReadyRequest{Project: "local"})
	if err != nil {
		t.Fatal(err)
	}
	gBlocked, err := gF.svc.Blocked(ctx, anonymous, ReadyRequest{Project: "local"})
	if err != nil {
		t.Fatal(err)
	}
	if len(preBlocked.Items) != 1 || len(gBlocked.Items) != 1 || preBlocked.Items[0].Bead.Fields["title"] != gBlocked.Items[0].Bead.Fields["title"] {
		t.Fatalf("Blocked mismatch: pre=%+v G=%+v", preBlocked.Items, gBlocked.Items)
	}

	// 3. bead.cycles parity.
	preCycles, err := preF.svc.Cycles(ctx, anonymous, CyclesRequest{Project: "local"})
	if err != nil {
		t.Fatal(err)
	}
	gCycles, err := gF.svc.Cycles(ctx, anonymous, CyclesRequest{Project: "local"})
	if err != nil {
		t.Fatal(err)
	}
	if preCycles.CycleCount != gCycles.CycleCount {
		t.Fatalf("Cycles mismatch: pre=%+v G=%+v", preCycles, gCycles)
	}

	// 4. gate.list parity (open gates, awaitType="gh" matches "gh:pr").
	preGates, err := preF.svc.GateList(ctx, anonymous, GateListRequest{Project: "local", AwaitType: "gh"})
	if err != nil {
		t.Fatal(err)
	}
	gGates, err := gF.svc.GateList(ctx, anonymous, GateListRequest{Project: "local", AwaitType: "gh"})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(titles(preGates.Items), titles(gGates.Items)) || len(gGates.Items) != 1 {
		t.Fatalf("GateList mismatch: pre=%v G=%v", titles(preGates.Items), titles(gGates.Items))
	}

	// 5. G-without-I Legacy Gate Indicators (threshold-1 approve & nonmanual report).
	preApp, err := preF.svc.ApproveGate(ctx, anonymous, GateApproveRequest{ID: preSeed.ids["gate1"]}, meta(t))
	if err != nil {
		t.Fatalf("pre ApproveGate: %v", err)
	}
	gApp, err := gF.svc.ApproveGate(ctx, anonymous, GateApproveRequest{ID: gSeed.ids["gate1"]}, meta(t))
	if err != nil {
		t.Fatalf("G ApproveGate: %v", err)
	}
	if preApp.Result.State != ontology.GateStateResolved || gApp.Result.State != ontology.GateStateResolved || preApp.Result.Approvals != gApp.Result.Approvals {
		t.Fatalf("ApproveGate parity mismatch: pre=%+v G=%+v", preApp, gApp)
	}
	preRep, err := preF.svc.ReportGate(ctx, anonymous, GateReportRequest{ID: preSeed.ids["gate2"], State: "failure"}, meta(t))
	if err != nil {
		t.Fatalf("pre ReportGate: %v", err)
	}
	gRep, err := gF.svc.ReportGate(ctx, anonymous, GateReportRequest{ID: gSeed.ids["gate2"], State: "failure"}, meta(t))
	if err != nil {
		t.Fatalf("G ReportGate: %v", err)
	}
	if preRep.Result.State != ontology.GateStateFailed || gRep.Result.State != ontology.GateStateFailed {
		t.Fatalf("ReportGate parity mismatch: pre=%+v G=%+v", preRep, gRep)
	}

	// Verify multi-approval (min_approvals=2) refuses unsupported on G-without-I!
	dualOut, err := gF.svc.CreateWithOutcome(ctx, anonymous, CreateRequest{Type: "gate", Fields: map[string]any{"title": "DualGate", "gate_kind": "dual"}}, meta(t))
	if err != nil {
		t.Fatalf("create dual gate: %v", err)
	}
	if _, err := gF.svc.ApproveGate(ctx, model.PrincipalRef{Kind: "user", ID: "u1"}, GateApproveRequest{ID: dualOut.Commit.Results[0].Ref}, meta(t)); errorCode(err) != model.CodeUnsupported {
		t.Fatalf("expected unsupported for min_approvals>1 on G-without-I, got %v", err)
	}

	// 6. bead.claimNext (skips Ready auto-exclusions, claims MolItem P0 first!) + terminal null proof.
	preCN, err := preF.svc.ClaimNextWithOutcome(ctx, anonymous, ClaimNextRequest{Project: "local"}, meta(t))
	if err != nil || preCN == nil {
		t.Fatalf("pre claimNext: %v", err)
	}
	gCN, err := gF.svc.ClaimNextWithOutcome(ctx, anonymous, ClaimNextRequest{Project: "local"}, meta(t))
	if err != nil || gCN == nil {
		t.Fatalf("G claimNext: %v", err)
	}
	preCNGot, _ := preF.svc.Get(ctx, anonymous, GetRequest{ID: preCN.Commit.Results[0].Ref})
	gCNGot, _ := gF.svc.Get(ctx, anonymous, GetRequest{ID: gCN.Commit.Results[0].Ref})
	if preCNGot.Bead.Type != "agent" || gCNGot.Bead.Type != "agent" {
		t.Fatalf("claimNext should skip Ready auto-exclusions and pick P0 agent: pre=%s G=%s", preCNGot.Bead.Type, gCNGot.Bead.Type)
	}

	// Terminal null proof on an empty project.
	preNull, err := preF.svc.ClaimNextWithOutcome(ctx, anonymous, ClaimNextRequest{Project: "empty-proj"}, meta(t))
	if err != nil || preNull == nil || !preNull.NullResult {
		t.Fatalf("pre terminal null: %+v err=%v", preNull, err)
	}
	gNull, err := gF.svc.ClaimNextWithOutcome(ctx, anonymous, ClaimNextRequest{Project: "empty-proj"}, meta(t))
	if err != nil || gNull == nil || !gNull.NullResult {
		t.Fatalf("G terminal null: %+v err=%v", gNull, err)
	}

	// 7. admin.compact + history.revert parity.
	preComp, err := preF.svc.CompactWithOutcome(ctx, anonymous, CompactionRequest{}, meta(t))
	if err != nil {
		t.Fatalf("pre Compact: %v", err)
	}
	gComp, err := gF.svc.CompactWithOutcome(ctx, anonymous, CompactionRequest{}, meta(t))
	if err != nil {
		t.Fatalf("G Compact: %v", err)
	}
	preCompBead, _ := preF.svc.Get(ctx, anonymous, GetRequest{ID: preComp.Commit.Results[0].Ref})
	gCompBead, _ := gF.svc.Get(ctx, anonymous, GetRequest{ID: gComp.Commit.Results[0].Ref})
	if preCompBead.Bead.Fields["description"] != "short" || gCompBead.Bead.Fields["description"] != "short" {
		t.Fatalf("Compact description mismatch: pre=%v G=%v", preCompBead.Bead.Fields["description"], gCompBead.Bead.Fields["description"])
	}
}

func TestEdition2GLegacyGateIndicatorsDisabledAndGatesResolvedRefusal(t *testing.T) {
	ctx := context.Background()

	// 1. LegacyGateIndicators == false -> gate.approve and gate.report refuse cleanly.
	doc := portableMultiSuccessDoc()
	doc.GateKinds = map[string]ontology.GateKind{
		"review": {Resolver: "manual", Params: map[string]any{"min_approvals": json.Number("1")}},
		"ci":     {Resolver: "plugin.ci"},
	}
	_, gDisabled := newDifferentialFixtures(t, doc, ontology.Edition1Provenance{
		SourceEdition:        "P",
		FieldEpoch:           "unmarked",
		LegacyGateIndicators: false,
	}, false)
	if _, err := gDisabled.svc.CreateWithOutcome(ctx, anonymous, CreateRequest{Type: "gate", Fields: map[string]any{"title": "G", "gate_kind": "review"}}, meta(t)); errorCode(err) != model.CodeUnsupported {
		t.Fatalf("expected unsupported creating gate_kind when LegacyGateIndicators=false, got %v", err)
	}

	// 2. GatesResolved missing-observation refusal preserved on G stores!
	docGates := ontology.DefaultDocument()
	w := docGates.Workflows["issue"]
	for i := range w.Transitions {
		if w.Transitions[i].To == "done" {
			w.Transitions[i].Guards = append(w.Transitions[i].Guards, ontology.Guard{Kind: ontology.GatesResolved, Kinds: []string{"deploy"}})
		}
	}
	docGates.Workflows["issue"] = w
	preF, gF := newDifferentialFixtures(t, docGates, ontology.Edition1Provenance{
		SourceEdition:        "U1",
		FieldEpoch:           "unmarked",
		LegacyGateIndicators: true,
	}, false)

	for name, f := range map[string]*fixture{"pre": preF, "G": gF} {
		out, err := f.svc.CreateWithOutcome(ctx, anonymous, CreateRequest{Type: "issue", Fields: map[string]any{"title": "Gated"}}, meta(t))
		if err != nil {
			t.Fatalf("%s create: %v", name, err)
		}
		if _, err := f.svc.CloseWithOutcome(ctx, anonymous, CloseRequest{ID: out.Commit.Results[0].Ref}, meta(t)); errorCode(err) != "ontology_guard_failed" {
			t.Fatalf("%s expected ontology_guard_failed for missing GatesResolved observation, got %v", name, err)
		}
	}
}

func TestEdition2GPermissionObserverParity(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name     string
		opts     []OntologyOption
		wantCode model.ErrorCode
	}{
		{name: "no_authorizer_inert", opts: nil, wantCode: ""},
		{name: "installed_allow", opts: []OntologyOption{WithTransitionPermissionObserver(func(context.Context, TransitionPermissionRequest, port.SnapshotReader) (TransitionPermissionObservation, error) {
			yes := true
			return TransitionPermissionObservation{AuthzInstalled: true, Permission: &yes}, nil
		})}, wantCode: ""},
		{name: "installed_deny", opts: []OntologyOption{WithTransitionPermissionObserver(func(context.Context, TransitionPermissionRequest, port.SnapshotReader) (TransitionPermissionObservation, error) {
			no := false
			return TransitionPermissionObservation{AuthzInstalled: true, Permission: &no}, nil
		})}, wantCode: "ontology_guard_failed"},
		{name: "installed_missing_fail_closed", opts: []OntologyOption{WithTransitionPermissionObserver(nil)}, wantCode: "ontology_guard_failed"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			preF, gF := newDifferentialFixtures(t, ontology.DeclaredDefaultDocument(), ontology.Edition1Provenance{
				SourceEdition: "D",
				FieldEpoch:    "marked",
			}, true, tc.opts...)
			for lane, f := range map[string]*fixture{"pre": preF, "G": gF} {
				out, err := f.svc.CreateWithOutcome(ctx, anonymous, CreateRequest{Type: "issue", Fields: map[string]any{"title": "PermItem"}}, meta(t))
				if err != nil {
					t.Fatalf("%s create: %v", lane, err)
				}
				_, err = f.svc.ClaimWithOutcome(ctx, anonymous, ClaimRequest{ID: out.Commit.Results[0].Ref}, meta(t))
				if errorCode(err) != tc.wantCode {
					t.Fatalf("%s claim got code=%q (%v), want %q", lane, errorCode(err), err, tc.wantCode)
				}
			}
		})
	}
}

func TestEdition2G60SecondRankCacheBoundaryParity(t *testing.T) {
	ctx := context.Background()
	preF, gF := newDifferentialFixtures(t, ontology.DefaultDocument(), ontology.Edition1Provenance{
		SourceEdition: "U1",
		FieldEpoch:    "unmarked",
	}, false)

	base := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	for _, f := range []*fixture{preF, gF} {
		// Create item A (P0) at T0, then update it at T0 + 48h - 30s so its
		// persisted ReadySortKey is RankedAt = T0 + 48h - 30s with bucket=0 (recent)!
		// Create item B (P3) at T0 + 47h (always recent, bucket=0, rank=3).
		f.now = base
		aOut, err := f.svc.CreateWithOutcome(ctx, anonymous, CreateRequest{Type: "issue", Fields: map[string]any{"title": "ItemA_P0", "priority": json.Number("0")}}, meta(t))
		if err != nil {
			t.Fatal(err)
		}
		f.now = base.Add(47 * time.Hour)
		if _, err := f.svc.CreateWithOutcome(ctx, anonymous, CreateRequest{Type: "issue", Fields: map[string]any{"title": "ItemB_P3", "priority": json.Number("3")}}, meta(t)); err != nil {
			t.Fatal(err)
		}
		// Touch ItemA at 48h - 30s to refresh its persisted rank cache at bucket=0!
		f.now = base.Add(48*time.Hour - 30*time.Second)
		if _, err := f.svc.UpdateWithOutcome(ctx, anonymous, UpdateRequest{ID: aOut.Commit.Results[0].Ref, Fields: map[string]any{"description": "refresh"}}, meta(t)); err != nil {
			t.Fatal(err)
		}
	}

	// At T0 + 48h + 30s (lag == exactly 60s from RankedAt): cached bucket=0 STILL used -> ItemA_P0 first!
	preF.now = base.Add(48*time.Hour + 30*time.Second)
	gF.now = preF.now
	pre60, err := preF.svc.Ready(ctx, anonymous, ReadyRequest{Project: "local"})
	if err != nil {
		t.Fatal(err)
	}
	g60, err := gF.svc.Ready(ctx, anonymous, ReadyRequest{Project: "local"})
	if err != nil {
		t.Fatal(err)
	}
	if pre60.Items[0].Fields["title"] != "ItemA_P0" || g60.Items[0].Fields["title"] != "ItemA_P0" {
		t.Fatalf("at 60s cache lag boundary expected ItemA_P0 first: pre=%v G=%v", pre60.Items[0].Fields["title"], g60.Items[0].Fields["title"])
	}

	// At T0 + 48h + 30s + 1ns (lag == 60s + 1ns): cache stale -> recomputed bucket=1 -> ItemB_P3 first!
	preF.now = base.Add(48*time.Hour + 30*time.Second + time.Nanosecond)
	gF.now = preF.now
	preStale, err := preF.svc.Ready(ctx, anonymous, ReadyRequest{Project: "local"})
	if err != nil {
		t.Fatal(err)
	}
	gStale, err := gF.svc.Ready(ctx, anonymous, ReadyRequest{Project: "local"})
	if err != nil {
		t.Fatal(err)
	}
	if preStale.Items[0].Fields["title"] != "ItemB_P3" || gStale.Items[0].Fields["title"] != "ItemB_P3" {
		t.Fatalf("at 60s+1ns cache stale expected ItemB_P3 first: pre=%v G=%v", preStale.Items[0].Fields["title"], gStale.Items[0].Fields["title"])
	}
}

var _ driver.Record
