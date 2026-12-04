package gformat_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/cli"
	"github.com/buildbetter-app/plugs/internal/core/authz"
	"github.com/buildbetter-app/plugs/internal/core/dumpformat"
	"github.com/buildbetter-app/plugs/internal/core/gedition"
	"github.com/buildbetter-app/plugs/internal/core/gswitch"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/ontology/edition2"
	"github.com/buildbetter-app/plugs/internal/core/pipeline"
	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/internal/plugins/authnapikey"
	"github.com/buildbetter-app/plugs/internal/plugins/authzfixed"
	"github.com/buildbetter-app/plugs/internal/server/authzrpc"
	"github.com/buildbetter-app/plugs/internal/server/composition"
	"github.com/buildbetter-app/plugs/internal/server/transport/httpjson"
	"github.com/buildbetter-app/plugs/internal/storage/conformance"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

type b1SeedIDs struct {
	epic        string
	child       string
	blocker     string
	blocked     string
	claimTarget string
	failTarget  string
	cancelItem  string
	deferItem   string
	closedItem  string
	closeEqItem string
	cycleA      string
	cycleB      string
	gateItem    string
	staleItem   string
	compactItem string
	baseRev     model.Revision
}

func seedB1PreGStore(t *testing.T, ctx context.Context, eng engineKind, dsn string) b1SeedIDs {
	t.Helper()
	store := openRawStore(t, ctx, eng, dsn, false)
	lease, err := store.Lease(ctx, "seed-b1", driver.LeaseTTL)
	if err != nil {
		_ = store.Close()
		t.Fatal(err)
	}
	oldTime := time.Now().UTC().AddDate(0, 0, -45)
	mkDoc := func(id, typ, status, title string, extra map[string]any, links []pipeline.Link, closedAt *time.Time) json.RawMessage {
		fields := map[string]any{"status": status, "title": title}
		for k, v := range extra {
			fields[k] = v
		}
		doc := pipeline.Document{
			ID:        id,
			Project:   "local",
			Type:      typ,
			Fields:    fields,
			Links:     links,
			CreatedAt: &oldTime,
			ClosedAt:  closedAt,
		}
		raw, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}

	// Seed an edition-1 Beads ontology (issue, task, epic, gate), an old open stale item,
	// an old closed compactable item with long description, a 2-node blocks cycle (for bead.cycles),
	// and an open gate awaiting "gh:pr".
	b1Doc := ontology.DefaultDocument()
	issueType := b1Doc.Types["issue"]
	b1Doc.Types["task"] = ontology.Type{Name: "Task", Workflow: "issue", Fields: issueType.Fields}
	b1Doc.Types["epic"] = ontology.Type{Name: "Epic", Workflow: "issue", Fields: issueType.Fields}
	b1Doc.Types["gate"] = ontology.Type{Name: "Gate", Workflow: "issue", Fields: issueType.Fields}
	b1OntBody, err := service.MarshalOntologySource(service.OntologySource{Base: b1Doc})
	if err != nil {
		t.Fatal(err)
	}

	staleID := "b1-stale-old"
	compactID := "b1-compact-old"
	gateID := "b1-gate-open"
	longDesc := strings.Repeat("detailed historical specification paragraph; ", 40)

	if _, err := conformance.Seed(ctx, store, lease, driver.ChangesetHeader{
		Time:      oldTime.Add(-time.Minute),
		Principal: model.PrincipalRef{Kind: "anonymous", ID: "anonymous"},
	}, []conformance.FixtureChange{
		{Ref: model.RefByID("ontology", "0"), Kind: "ontology", Op: model.OpCreate, Body: b1OntBody},
		{Ref: model.RefByID(staleID, "0"), Kind: "bead", Op: model.OpCreate, Body: mkDoc(staleID, "issue", "todo", "Stale Old Item", map[string]any{"priority": 2}, nil, nil)},
		{Ref: model.RefByID(compactID, "0"), Kind: "bead", Op: model.OpCreate, Body: mkDoc(compactID, "issue", "todo", "Compactable Closed Item", map[string]any{"description": longDesc, "priority": 3}, nil, nil)},
		{Ref: model.RefByID(gateID, "0"), Kind: "bead", Op: model.OpCreate, Body: mkDoc(gateID, "gate", "todo", "GH Gate Open", map[string]any{"await_type": "gh:pr", "await_id": "42"}, nil, nil)},
	}); err != nil {
		_ = lease.Release(ctx)
		_ = store.Close()
		t.Fatalf("seed B1 historical baseline: %v", err)
	}
	if _, err := conformance.Seed(ctx, store, lease, driver.ChangesetHeader{
		Time:      oldTime,
		Principal: model.PrincipalRef{Kind: "anonymous", ID: "anonymous"},
	}, []conformance.FixtureChange{
		{Ref: model.RefByID(compactID, "0"), Kind: "bead", Op: model.OpPatch, Body: mkDoc(compactID, "issue", "done", "Compactable Closed Item", map[string]any{"description": longDesc, "priority": 3}, nil, &oldTime)},
	}); err != nil {
		_ = lease.Release(ctx)
		_ = store.Close()
		t.Fatalf("seed B1 historical close transition: %v", err)
	}
	_ = lease.Release(ctx)
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	// Now populate live workflow items via real pre-G composition RPC so receipts,
	// comments, parent-child hierarchy, links, claims, and lifecycle states are genuine.
	srv := openComposedRuntime(t, ctx, eng, dsn, false, func(c *composition.Config) {
		c.Ontology = &composition.OntologyConfig{Source: service.StaticOntologySource(model.RefByID("ontology", model.Natural64(0)))}
	})
	defer srv.Close()

	create := func(typ, title string, prio int, parent *string, keyLabel string) string {
		params := map[string]any{
			"type":   typ,
			"fields": map[string]any{"title": title, "priority": prio},
			"_meta":  map[string]any{"project": "local", "idempotencyKey": idempotencyKey(keyLabel), "return": "full"},
		}
		if parent != nil {
			params["parent"] = map[string]any{"id": *parent}
		}
		return commitFirstID(t, srv.mustCall(ctx, "bead.create", params))
	}

	epicID := create("epic", "B1 Parent Epic", 3, nil, "b1-epic")
	childID := create("task", "B1 Child Task", 3, &epicID, "b1-child")
	blockerID := create("task", "B1 Blocker Task", 0, nil, "b1-blocker")
	blockedID := create("task", "B1 Blocked Task", 1, nil, "b1-blocked")
	claimTargetID := create("issue", "B1 Claim Target", 2, nil, "b1-claim-target")
	failTargetID := create("issue", "B1 Fail Target", 2, nil, "b1-fail-target")
	cancelItemID := create("issue", "B1 Cancel Target", 2, nil, "b1-cancel-target")
	deferItemID := create("issue", "B1 Defer Target", 2, nil, "b1-defer-target")
	closedItemID := create("issue", "B1 Close Omitted Target", 2, nil, "b1-close-omitted")
	closeEqItemID := create("issue", "B1 Close Equal Target", 2, nil, "b1-close-equal")

	// Link blocked -> blocker (in Plug, blocks link goes from blocked dependent to its blocker).
	srv.mustCall(ctx, "bead.link", map[string]any{
		"from":  map[string]any{"id": blockedID},
		"to":    map[string]any{"id": blockerID},
		"kind":  "blocks",
		"_meta": map[string]any{"project": "local", "idempotencyKey": idempotencyKey("b1-link-block")},
	})
	// Add a comment on childID and claim + update blockerID's description.
	srv.mustCall(ctx, "bead.comment", map[string]any{
		"id":    map[string]any{"id": childID},
		"body":  "pre-G initial note",
		"_meta": map[string]any{"project": "local", "idempotencyKey": idempotencyKey("b1-comment")},
	})
	updateRaw := srv.mustCall(ctx, "bead.update", map[string]any{
		"id":     map[string]any{"id": claimTargetID},
		"fields": map[string]any{"description": "initial pre-G description"},
		"_meta":  map[string]any{"project": "local", "idempotencyKey": idempotencyKey("b1-update-init")},
	})

	return b1SeedIDs{
		epic:        epicID,
		child:       childID,
		blocker:     blockerID,
		blocked:     blockedID,
		claimTarget: claimTargetID,
		failTarget:  failTargetID,
		cancelItem:  cancelItemID,
		deferItem:   deferItemID,
		closedItem:  closedItemID,
		closeEqItem: closeEqItemID,
		gateItem:    gateID,
		staleItem:   staleID,
		compactItem: compactID,
		baseRev:     commitRevision(t, updateRaw),
	}
}

type b1ParitySnapshot struct {
	getTitle          string
	getComments       int
	readyTitles       []string
	readyCount        int64
	blockedTitles     []string
	cycleCount        int64
	gateTitles        []string
	staleTitles       []string
	createdStatus     string
	updatedDesc       string
	claimedStatus     string
	claimNextTitle    string
	claimNextNull     bool
	closeOmittedStat  string
	closeEqualStat    string
	failedStatus      string
	canceledStatus    string
	reopenedStatus    string
	deferredStatus    string
	txCloseParentStat string
	txCloseChildStat  string
	compactedDesc     string
	historyQueryCount int
	historyGetTitle   string
	historyDiffPaths  []string
	eventTypes        []string
}

func runB1DifferentialWorkload(t *testing.T, ctx context.Context, srv *liveRuntime, ids b1SeedIDs) b1ParitySnapshot {
	t.Helper()
	var snap b1ParitySnapshot

	// 1. bead.get
	gotChildRaw := srv.mustCall(ctx, "bead.get", map[string]any{"id": map[string]any{"id": ids.child}})
	gotChildEnv := decodeMap(t, gotChildRaw)
	childFields := beadOf(t, gotChildRaw)["fields"].(map[string]any)
	snap.getTitle, _ = childFields["title"].(string)
	if comments, ok := gotChildEnv["comments"].([]any); ok {
		snap.getComments = len(comments)
	}

	// 2. bead.ready (list + countOnly)
	readyPage := decodeMap(t, srv.mustCall(ctx, "bead.ready", map[string]any{
		"_meta": map[string]any{"project": "local"},
	}))
	for _, rawItem := range readyPage["items"].([]any) {
		m := rawItem.(map[string]any)
		f := m["fields"].(map[string]any)
		snap.readyTitles = append(snap.readyTitles, f["title"].(string))
	}
	readyCnt := decodeMap(t, srv.mustCall(ctx, "bead.ready", map[string]any{
		"countOnly": true,
		"_meta":     map[string]any{"project": "local"},
	}))
	cntNum, err := readyCnt["count"].(json.Number).Int64()
	if err != nil {
		t.Fatalf("parse ready count: %v", err)
	}
	snap.readyCount = cntNum

	// 3. bead.blocked
	blockedResp := decodeMap(t, srv.mustCall(ctx, "bead.blocked", map[string]any{
		"_meta": map[string]any{"project": "local"},
	}))
	for _, rawItem := range blockedResp["items"].([]any) {
		m := rawItem.(map[string]any)
		b := m["bead"].(map[string]any)
		f := b["fields"].(map[string]any)
		snap.blockedTitles = append(snap.blockedTitles, f["title"].(string))
	}
	sort.Strings(snap.blockedTitles)

	// 4. bead.cycles
	cyclesResp := decodeMap(t, srv.mustCall(ctx, "bead.cycles", map[string]any{
		"_meta": map[string]any{"project": "local"},
	}))
	if cc, ok := cyclesResp["cycleCount"].(json.Number); ok {
		snap.cycleCount, _ = cc.Int64()
	}

	// 5. gate.list
	gateResp := decodeMap(t, srv.mustCall(ctx, "gate.list", map[string]any{
		"awaitType": "gh",
		"_meta":     map[string]any{"project": "local"},
	}))
	for _, rawItem := range gateResp["items"].([]any) {
		m := rawItem.(map[string]any)
		f := m["fields"].(map[string]any)
		snap.gateTitles = append(snap.gateTitles, f["title"].(string))
	}

	// 6. view.run stale
	staleResp := decodeMap(t, srv.mustCall(ctx, "view.run", map[string]any{
		"definition": map[string]any{"filter": map[string]any{}},
		"stale":      map[string]any{"days": 30},
		"_meta":      map[string]any{"project": "local"},
	}))
	for _, rawItem := range staleResp["items"].([]any) {
		m := rawItem.(map[string]any)
		if title, ok := m["title"].(string); ok {
			snap.staleTitles = append(snap.staleTitles, title)
		} else if f, ok := m["fields"].(map[string]any); ok {
			if title, ok := f["title"].(string); ok {
				snap.staleTitles = append(snap.staleTitles, title)
			}
		}
	}
	sort.Strings(snap.staleTitles)

	// 7. bead.create + bead.update
	createdID := commitFirstID(t, srv.mustCall(ctx, "bead.create", map[string]any{
		"type":   "task",
		"fields": map[string]any{"title": "B1 Live Created", "priority": 3},
		"_meta":  map[string]any{"project": "local", "idempotencyKey": idempotencyKey("b1-live-create"), "return": "full"},
	}))
	gotCreated := beadOf(t, srv.mustCall(ctx, "bead.get", map[string]any{"id": map[string]any{"id": createdID}}))
	snap.createdStatus = gotCreated["status"].(string)

	updRaw := srv.mustCall(ctx, "bead.update", map[string]any{
		"id":     map[string]any{"id": ids.claimTarget},
		"fields": map[string]any{"description": "updated during parity workload"},
		"_meta":  map[string]any{"project": "local", "idempotencyKey": idempotencyKey("b1-live-update"), "return": "full"},
	})
	afterUpdateRev := commitRevision(t, updRaw)
	gotUpdated := beadOf(t, srv.mustCall(ctx, "bead.get", map[string]any{"id": map[string]any{"id": ids.claimTarget}}))
	snap.updatedDesc = gotUpdated["fields"].(map[string]any)["description"].(string)

	// 8. bead.claim
	srv.mustCall(ctx, "bead.claim", map[string]any{
		"id":    map[string]any{"id": ids.claimTarget},
		"_meta": map[string]any{"project": "local", "agent": "worker-1", "idempotencyKey": idempotencyKey("b1-live-claim")},
	})
	gotClaimed := beadOf(t, srv.mustCall(ctx, "bead.get", map[string]any{"id": map[string]any{"id": ids.claimTarget}}))
	snap.claimedStatus = gotClaimed["status"].(string)

	// 9. bead.claimNext (positive AND terminal null)
	cnRaw := srv.mustCall(ctx, "bead.claimNext", map[string]any{
		"_meta": map[string]any{"project": "local", "agent": "worker-2", "idempotencyKey": idempotencyKey("b1-live-claimnext")},
	})
	cnID := commitFirstID(t, cnRaw)
	gotCN := beadOf(t, srv.mustCall(ctx, "bead.get", map[string]any{"id": map[string]any{"id": cnID}}))
	snap.claimNextTitle = gotCN["fields"].(map[string]any)["title"].(string)

	cnNullRaw := srv.mustCall(ctx, "bead.claimNext", map[string]any{
		"_meta": map[string]any{"project": "empty-project-none", "agent": "worker-2", "idempotencyKey": idempotencyKey("b1-live-claimnext-null")},
	})
	snap.claimNextNull = strings.TrimSpace(string(cnNullRaw)) == "null"

	// 10. bead.close (omitted targetStatus AND explicit-equal targetStatus)
	srv.mustCall(ctx, "bead.close", map[string]any{
		"id":     map[string]any{"id": ids.closedItem},
		"reason": "completed",
		"_meta":  map[string]any{"project": "local", "idempotencyKey": idempotencyKey("b1-close-omitted-live")},
	})
	snap.closeOmittedStat = beadOf(t, srv.mustCall(ctx, "bead.get", map[string]any{"id": map[string]any{"id": ids.closedItem}}))["status"].(string)

	srv.mustCall(ctx, "bead.close", map[string]any{
		"id":           map[string]any{"id": ids.closeEqItem},
		"targetStatus": "done",
		"reason":       "completed-explicit",
		"_meta":        map[string]any{"project": "local", "idempotencyKey": idempotencyKey("b1-close-eq-live")},
	})
	snap.closeEqualStat = beadOf(t, srv.mustCall(ctx, "bead.get", map[string]any{"id": map[string]any{"id": ids.closeEqItem}}))["status"].(string)

	// 11. bead.fail, bead.cancel, bead.reopen, bead.defer
	srv.mustCall(ctx, "bead.fail", map[string]any{
		"id":     map[string]any{"id": ids.failTarget},
		"reason": "failed-check",
		"_meta":  map[string]any{"project": "local", "idempotencyKey": idempotencyKey("b1-fail-live")},
	})
	snap.failedStatus = beadOf(t, srv.mustCall(ctx, "bead.get", map[string]any{"id": map[string]any{"id": ids.failTarget}}))["status"].(string)

	srv.mustCall(ctx, "bead.cancel", map[string]any{
		"id":     map[string]any{"id": ids.cancelItem},
		"reason": "no-longer-needed",
		"_meta":  map[string]any{"project": "local", "idempotencyKey": idempotencyKey("b1-cancel-live")},
	})
	snap.canceledStatus = beadOf(t, srv.mustCall(ctx, "bead.get", map[string]any{"id": map[string]any{"id": ids.cancelItem}}))["status"].(string)

	srv.mustCall(ctx, "bead.reopen", map[string]any{
		"id":     map[string]any{"id": ids.closedItem},
		"reason": "reopened-for-follow-up",
		"_meta":  map[string]any{"project": "local", "idempotencyKey": idempotencyKey("b1-reopen-live")},
	})
	snap.reopenedStatus = beadOf(t, srv.mustCall(ctx, "bead.get", map[string]any{"id": map[string]any{"id": ids.closedItem}}))["status"].(string)

	srv.mustCall(ctx, "bead.defer", map[string]any{
		"id":     map[string]any{"id": ids.deferItem},
		"reason": "later-milestone",
		"_meta":  map[string]any{"project": "local", "idempotencyKey": idempotencyKey("b1-defer-live")},
	})
	snap.deferredStatus = beadOf(t, srv.mustCall(ctx, "bead.get", map[string]any{"id": map[string]any{"id": ids.deferItem}}))["status"].(string)

	// 12. tx.apply ordered close (child before parent in a single atomic changeset)
	srv.mustCall(ctx, "tx.apply", map[string]any{
		"changeSet": map[string]any{
			"ops": []any{
				map[string]any{"kind": "close", "target": map[string]any{"id": ids.child}, "reason": "child-done"},
				map[string]any{"kind": "close", "target": map[string]any{"id": ids.epic}, "reason": "epic-done"},
			},
		},
		"_meta": map[string]any{"project": "local", "idempotencyKey": idempotencyKey("b1-tx-ordered-close")},
	})
	snap.txCloseChildStat = beadOf(t, srv.mustCall(ctx, "bead.get", map[string]any{"id": map[string]any{"id": ids.child}}))["status"].(string)
	snap.txCloseParentStat = beadOf(t, srv.mustCall(ctx, "bead.get", map[string]any{"id": map[string]any{"id": ids.epic}}))["status"].(string)

	// 13. admin.compact
	srv.mustCall(ctx, "admin.compact", map[string]any{
		"_meta": map[string]any{"project": "local", "idempotencyKey": idempotencyKey("b1-compact-live")},
	})
	gotComp := beadOf(t, srv.mustCall(ctx, "bead.get", map[string]any{"id": map[string]any{"id": ids.compactItem}}))
	snap.compactedDesc = gotComp["fields"].(map[string]any)["description"].(string)

	// 14. history.query, history.get, history.diff
	hq := decodeMap(t, srv.mustCall(ctx, "history.query", map[string]any{
		"asOf":  map[string]any{"revision": ids.baseRev},
		"_meta": map[string]any{"project": "local"},
	}))
	snap.historyQueryCount = len(hq["items"].([]any))

	hg := decodeMap(t, srv.mustCall(ctx, "history.get", map[string]any{
		"ref":  map[string]any{"id": ids.claimTarget},
		"asOf": map[string]any{"revision": ids.baseRev},
	}))
	hgBody := hg["body"].(map[string]any)
	snap.historyGetTitle = hgBody["fields"].(map[string]any)["title"].(string)

	hd := decodeMap(t, srv.mustCall(ctx, "history.diff", map[string]any{
		"ref":          map[string]any{"id": ids.claimTarget},
		"fromRevision": ids.baseRev,
		"toRevision":   afterUpdateRev,
	}))
	if paths, ok := hd["changedPaths"].([]any); ok {
		for _, rawPath := range paths {
			if p, ok := rawPath.(string); ok {
				snap.historyDiffPaths = append(snap.historyDiffPaths, p)
			}
		}
		sort.Strings(snap.historyDiffPaths)
	}

	// 15. event.list scanning the full log (across pre-G and, on Format G, across G control changeset!)
	evPage := decodeMap(t, srv.mustCall(ctx, "event.list", map[string]any{
		"filter": map[string]any{},
		"limit":  500,
	}))
	seenTypes := map[string]bool{}
	for _, rawEv := range evPage["events"].([]any) {
		em := rawEv.(map[string]any)
		if tp, ok := em["type"].(string); ok {
			seenTypes[tp] = true
		}
	}
	for tp := range seenTypes {
		snap.eventTypes = append(snap.eventTypes, tp)
	}
	sort.Strings(snap.eventTypes)

	return snap
}

func TestAcceptanceB1_PreGVsPostGDifferential(t *testing.T) {
	eachEngine(t, func(t *testing.T, eng engineKind) {
		ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
		defer cancel()

		compactCfg := &service.CompactionConfig{
			ThresholdDays: map[int]int{1: 30, 2: 90},
			Summary: service.CompactionSummaryFunc(func(_ context.Context, _ service.CompactionInput) (string, error) {
				return "compacted-summary", nil
			}),
		}

		// Populate two identical pre-G stores: storeA executes the workload directly on pre-G;
		// storeB undergoes a real quiesced physical switch to Format G before running the exact same workload!
		preDSN := newPreGTarget(t, eng, "b1-pre")
		switchSrcDSN := newPreGTarget(t, eng, "b1-switch-src")

		preIDs := seedB1PreGStore(t, ctx, eng, preDSN)
		srcIDs := seedB1PreGStore(t, ctx, eng, switchSrcDSN)

		// Run full workload on Pre-G baseline.
		preSrv := openComposedRuntime(t, ctx, eng, preDSN, false, func(c *composition.Config) {
			c.Compaction = compactCfg
			c.Ontology = &composition.OntologyConfig{Source: service.StaticOntologySource(model.RefByID("ontology", model.Natural64(0)))}
		})
		preSnap := runB1DifferentialWorkload(t, ctx, preSrv, preIDs)
		preSrv.Close()

		// Physically switch storeB to Format G (SQLite v5 / Postgres plug_postgres_g2) and open via stock composition.Open.
		sw := switchStoreToG(t, ctx, eng, switchSrcDSN, gswitch.SwitchRequest{
			SwitchID:        "b1-diff-switch-" + string(eng),
			AllowPreRSource: true,
		})
		gSrv := openComposedRuntime(t, ctx, eng, sw.targetDSN, true, func(c *composition.Config) {
			c.Compaction = compactCfg
		})
		assertStrictGWithoutI(t, ctx, gSrv)
		gSnap := runB1DifferentialWorkload(t, ctx, gSrv, srcIDs)

		// Exact parity across EVERY single B1 operation!
		if !reflect.DeepEqual(preSnap, gSnap) {
			t.Fatalf("B1 Pre-G vs Format-G parity mismatch on %s:\n  pre=%+v\n  G  =%+v", eng, preSnap, gSnap)
		}
		if gSnap.readyCount == 0 || !gSnap.claimNextNull || len(gSnap.blockedTitles) == 0 ||
			len(gSnap.gateTitles) == 0 || len(gSnap.staleTitles) == 0 || gSnap.compactedDesc != "compacted-summary" ||
			gSnap.txCloseChildStat != "done" || gSnap.txCloseParentStat != "done" {
			t.Fatalf("B1 sanity invariant failed on %s: %+v", eng, gSnap)
		}
		gSrv.Close()

		// Positive bead.cycles parity on a pre-existing cyclic graph switched to Format G!
		cycDSN := newPreGTarget(t, eng, "b1-cycles")
		{
			st := openRawStore(t, ctx, eng, cycDSN, false)
			ls, err := st.Lease(ctx, "seed-b1-cyc", driver.LeaseTTL)
			if err != nil {
				_ = st.Close()
				t.Fatal(err)
			}
			now := time.Now().UTC()
			docA, _ := json.Marshal(pipeline.Document{
				ID: "cyc-a", Project: "local", Type: "issue", CreatedAt: &now,
				Fields: map[string]any{"status": "todo", "title": "Cycle A"},
				Links:  []pipeline.Link{{Kind: "blocks", To: model.RefByID("cyc-b", "0")}},
			})
			docB, _ := json.Marshal(pipeline.Document{
				ID: "cyc-b", Project: "local", Type: "issue", CreatedAt: &now,
				Fields: map[string]any{"status": "todo", "title": "Cycle B"},
				Links:  []pipeline.Link{{Kind: "blocks", To: model.RefByID("cyc-a", "0")}},
			})
			if _, err := conformance.Seed(ctx, st, ls, driver.ChangesetHeader{
				Time:      now,
				Principal: model.PrincipalRef{Kind: "anonymous", ID: "anonymous"},
			}, []conformance.FixtureChange{
				{Ref: model.RefByID("cyc-a", "0"), Kind: "bead", Op: model.OpCreate, Body: docA},
				{Ref: model.RefByID("cyc-b", "0"), Kind: "bead", Op: model.OpCreate, Body: docB},
			}); err != nil {
				_ = ls.Release(ctx)
				_ = st.Close()
				t.Fatal(err)
			}
			_ = ls.Release(ctx)
			_ = st.Close()
		}
		preCycSrv := openComposedRuntime(t, ctx, eng, cycDSN, false, nil)
		preCycRes := decodeMap(t, preCycSrv.mustCall(ctx, "bead.cycles", map[string]any{"_meta": map[string]any{"project": "local"}}))
		preCycSrv.Close()
		swCyc := switchStoreToG(t, ctx, eng, cycDSN, gswitch.SwitchRequest{
			SwitchID:        "b1-cycles-switch-" + string(eng),
			AllowPreRSource: true,
		})
		gCycSrv := openComposedRuntime(t, ctx, eng, swCyc.targetDSN, true, nil)
		gCycRes := decodeMap(t, gCycSrv.mustCall(ctx, "bead.cycles", map[string]any{"_meta": map[string]any{"project": "local"}}))
		gCycSrv.Close()
		preCC, _ := preCycRes["cycleCount"].(json.Number).Int64()
		gCC, _ := gCycRes["cycleCount"].(json.Number).Int64()
		if preCC != 1 || gCC != 1 {
			t.Fatalf("B1 positive bead.cycles parity mismatch on %s: pre=%d G=%d", eng, preCC, gCC)
		}

		// Also verify real R-marked predecessor (AllowPreRSource: false) + bead.ready groupByType:true over HTTP RPC!
		rPreDSN := newPreGTarget(t, eng, "b1-r-pre")
		rSrcDSN := newPreGTarget(t, eng, "b1-r-src")
		teamPre, _, _ := seedRMarkedStore(t, ctx, eng, rPreDSN)
		teamSrc, _, _ := seedRMarkedStore(t, ctx, eng, rSrcDSN)

		rPreSrv := openComposedRuntime(t, ctx, eng, rPreDSN, false, func(c *composition.Config) {
			c.Ontology = &composition.OntologyConfig{Source: service.StaticOntologySource(model.RefByID("ontology/r-marked", model.Natural64(0)))}
		})
		rPreGroup := decodeMap(t, rPreSrv.mustCall(ctx, "bead.ready", map[string]any{
			"countOnly":   true,
			"groupByType": true,
			"_meta":       map[string]any{"scope": map[string]any{"type": "group", "id": teamPre}},
		}))
		rPreSrv.Close()

		swR := switchStoreToG(t, ctx, eng, rSrcDSN, gswitch.SwitchRequest{
			SwitchID:        "b1-r-marked-" + string(eng),
			AllowPreRSource: false,
		})
		rGSrv := openComposedRuntime(t, ctx, eng, swR.targetDSN, true, func(c *composition.Config) {
			c.Ontology = &composition.OntologyConfig{Source: service.StaticOntologySource(model.RefByID("ontology/r-marked", model.Natural64(0)))}
		})
		assertStrictGWithoutI(t, ctx, rGSrv)
		rGGroup := decodeMap(t, rGSrv.mustCall(ctx, "bead.ready", map[string]any{
			"countOnly":   true,
			"groupByType": true,
			"_meta":       map[string]any{"scope": map[string]any{"type": "group", "id": teamSrc}},
		}))
		if !reflect.DeepEqual(rPreGroup["count"], rGGroup["count"]) || !reflect.DeepEqual(rPreGroup["groups"], rGGroup["groups"]) {
			t.Fatalf("B1 R-marked ready groupByType mismatch on %s: pre=%+v G=%+v", eng, rPreGroup, rGGroup)
		}
		rGSrv.Close()
	})
}

func TestAcceptanceB1_NativeBeadsLoweredOnFormatG(t *testing.T) {
	// Load Native Beads (N) dynamically from the verified archive (zero hardcoded status literals).
	tarPath := repoPath(t, "internal/core/dumpformat/testdata/producer-0f44-reprocody.tar")
	archive, err := dumpformat.ReadFile(tarPath)
	if err != nil {
		t.Fatalf("read native Beads archive: %v", err)
	}
	nativeSource, ok := archive.NativeStatusOntology()
	if !ok {
		t.Fatal("native Beads archive missing status category contract")
	}
	nativeOntBytes, err := service.MarshalOntologySource(service.OntologySource{
		Base:     nativeSource.Base,
		Overlays: nativeSource.Overlays,
	})
	if err != nil {
		t.Fatal(err)
	}

	eachEngine(t, func(t *testing.T, eng engineKind) {
		ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		defer cancel()

		srcDSN := newPreGTarget(t, eng, "b1-native-src")
		store := openRawStore(t, ctx, eng, srcDSN, false)
		lease, err := store.Lease(ctx, "seed-native", driver.LeaseTTL)
		if err != nil {
			_ = store.Close()
			t.Fatal(err)
		}
		if _, err := conformance.Seed(ctx, store, lease, driver.ChangesetHeader{
			Time:      time.Now().UTC(),
			Principal: model.PrincipalRef{Kind: "system", ID: "system:native-seed"},
		}, []conformance.FixtureChange{
			{Ref: model.RefByID("ontology", model.Natural64(0)), Kind: "ontology", Op: model.OpCreate, Body: nativeOntBytes},
		}); err != nil {
			_ = lease.Release(ctx)
			_ = store.Close()
			t.Fatalf("seed native Beads ontology: %v", err)
		}
		_ = lease.Release(ctx)
		if err := store.Close(); err != nil {
			t.Fatal(err)
		}

		sw := switchStoreToG(t, ctx, eng, srcDSN, gswitch.SwitchRequest{
			SwitchID:        "b1-native-switch-" + string(eng),
			SourceEdition:   gedition.SourceEditionN,
			AllowPreRSource: true,
		})
		gSrv := openComposedRuntime(t, ctx, eng, sw.targetDSN, true, nil)
		assertStrictGWithoutI(t, ctx, gSrv)
		if gSrv.rt.Edition().SourceEdition != gedition.SourceEditionN {
			t.Fatalf("expected SourceEdition=N, got %q", gSrv.rt.Edition().SourceEdition)
		}

		// Pick an active ready-eligible workflow type from the dynamically loaded Native Beads document
		// (avoiding Beads ready-excluded types such as agent/gate).
		chosenType := "issue"
		if tv, ok := nativeSource.Base.Types[chosenType]; !ok || tv.Archived {
			chosenType = ""
			for tk, tv := range nativeSource.Base.Types {
				if !tv.Archived && tk != "agent" && tk != "gate" {
					if chosenType == "" || tk < chosenType {
						chosenType = tk
					}
				}
			}
		}
		if chosenType == "" {
			t.Fatal("native Beads document has no active types")
		}
		id := commitFirstID(t, gSrv.mustCall(ctx, "bead.create", map[string]any{
			"type":   chosenType,
			"fields": map[string]any{"title": "Native Lowered Item"},
			"_meta":  map[string]any{"project": "local", "idempotencyKey": idempotencyKey("b1-native-create")},
		}))
		gSrv.mustCall(ctx, "bead.claim", map[string]any{
			"id":    map[string]any{"id": id},
			"_meta": map[string]any{"project": "local", "agent": "native-worker", "idempotencyKey": idempotencyKey("b1-native-claim")},
		})
		gSrv.mustCall(ctx, "bead.close", map[string]any{
			"id":     map[string]any{"id": id},
			"reason": "native-finished",
			"_meta":  map[string]any{"project": "local", "agent": "native-worker", "idempotencyKey": idempotencyKey("b1-native-close")},
		})
		gSrv.mustCall(ctx, "bead.reopen", map[string]any{
			"id":     map[string]any{"id": id},
			"reason": "native-reopened",
			"_meta":  map[string]any{"project": "local", "idempotencyKey": idempotencyKey("b1-native-reopen")},
		})
		readyResp := decodeMap(t, gSrv.mustCall(ctx, "bead.ready", map[string]any{
			"_meta": map[string]any{"project": "local"},
		}))
		if len(readyResp["items"].([]any)) == 0 {
			t.Fatalf("expected reopened native Beads item to appear in bead.ready")
		}
		gSrv.Close()
	})
}

func TestAcceptanceB2_LegacyGateIndicatorsAndFixedPolicyF(t *testing.T) {
	eachEngine(t, func(t *testing.T, eng engineKind) {
		ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
		defer cancel()

		// Build edition-1 ontology with manual threshold-1 gate ("review"), multi-approval gate ("dual"),
		// nonmanual gate ("ci"), dedicated gate workflow without GatesResolved guard, and a GatesResolved
		// close guard ("deploy") on issue.
		doc := ontology.DefaultDocument()
		gateWF := doc.Workflows["issue"]
		gateWF.Transitions = append([]ontology.Rule(nil), gateWF.Transitions...)
		doc.Workflows["gate_flow"] = gateWF
		doc.Types["gate"] = ontology.Type{Name: "Gate", Workflow: "gate_flow", Fields: doc.Types["issue"].Fields}
		doc.GateKinds = map[string]ontology.GateKind{
			"review": {Resolver: "manual", Params: map[string]any{"min_approvals": json.Number("1")}},
			"dual":   {Resolver: "manual", Params: map[string]any{"min_approvals": json.Number("2")}},
			"ci":     {Resolver: "plugin.ci"},
		}
		w := doc.Workflows["issue"]
		w.Transitions = append([]ontology.Rule(nil), w.Transitions...)
		for i := range w.Transitions {
			if w.Transitions[i].To == "done" {
				w.Transitions[i].Guards = append(append([]ontology.Guard(nil), w.Transitions[i].Guards...), ontology.Guard{Kind: ontology.GatesResolved, Kinds: []string{"deploy"}})
			}
		}
		doc.Workflows["issue"] = w
		ontBody, err := service.MarshalOntologySource(service.OntologySource{Base: doc})
		if err != nil {
			t.Fatal(err)
		}

		seedGateSource := func(label string) (dsn, manualGateID, pendingNonmanualID, staleNonmanualID, gatedIssueID string) {
			dsn = newPreGTarget(t, eng, label)
			store := openRawStore(t, ctx, eng, dsn, false)
			lease, err := store.Lease(ctx, "seed-b2", driver.LeaseTTL)
			if err != nil {
				_ = store.Close()
				t.Fatal(err)
			}
			now := time.Now().UTC()
			mkGate := func(id, title, kind, state string) json.RawMessage {
				raw, err := json.Marshal(pipeline.Document{
					ID: id, Project: "local", Type: "gate", CreatedAt: &now,
					Fields: map[string]any{
						"status":     "todo",
						"title":      title,
						"gate_kind":  kind,
						"gate_state": state,
					},
				})
				if err != nil {
					t.Fatal(err)
				}
				return raw
			}
			manualGateID = "b2-gate-manual"
			pendingNonmanualID = "b2-gate-pending"
			staleNonmanualID = "b2-gate-stale"
			gatedIssueID = "b2-gated-issue"
			issueBody, _ := json.Marshal(pipeline.Document{
				ID: gatedIssueID, Project: "local", Type: "issue", CreatedAt: &now,
				Fields: map[string]any{"status": "todo", "title": "Issue With GatesResolved Guard"},
			})
			if _, err := conformance.Seed(ctx, store, lease, driver.ChangesetHeader{
				Time:      now,
				Principal: model.PrincipalRef{Kind: "system", ID: "system:b2-seed"},
			}, []conformance.FixtureChange{
				{Ref: model.RefByID("ontology", model.Natural64(0)), Kind: "ontology", Op: model.OpCreate, Body: ontBody},
				{Ref: model.RefByID(manualGateID, "0"), Kind: "bead", Op: model.OpCreate, Body: mkGate(manualGateID, "Manual Review Gate", "review", "pending")},
				{Ref: model.RefByID(pendingNonmanualID, "0"), Kind: "bead", Op: model.OpCreate, Body: mkGate(pendingNonmanualID, "Pending CI Gate", "ci", "pending")},
				{Ref: model.RefByID(staleNonmanualID, "0"), Kind: "bead", Op: model.OpCreate, Body: mkGate(staleNonmanualID, "Stale CI Gate", "ci", "stale")},
				{Ref: model.RefByID(gatedIssueID, "0"), Kind: "bead", Op: model.OpCreate, Body: issueBody},
			}); err != nil {
				_ = lease.Release(ctx)
				_ = store.Close()
				t.Fatalf("seed B2 gates: %v", err)
			}
			_ = lease.Release(ctx)
			if err := store.Close(); err != nil {
				t.Fatal(err)
			}
			return
		}

		// Part 1: LegacyGateIndicatorsEnabled: true
		srcOn, manID, pendID, staleID, gatedIssueID := seedGateSource("b2-on")
		swOn := switchStoreToG(t, ctx, eng, srcOn, gswitch.SwitchRequest{
			SwitchID:                    "b2-gates-on-" + string(eng),
			AllowPreRSource:             true,
			LegacyGateIndicatorsEnabled: true,
		})
		gOn := openComposedRuntime(t, ctx, eng, swOn.targetDSN, true, nil)
		assertStrictGWithoutI(t, ctx, gOn)

		// 1a. Pending nonmanual gate.report -> success + exact idempotent replay.
		repPendKey := idempotencyKey("b2-report-pending")
		repPendEnv := gOn.call(ctx, "gate.report", map[string]any{
			"id":      map[string]any{"id": pendID},
			"state":   "success",
			"details": map[string]any{"build": "green"},
			"_meta":   map[string]any{"project": "local", "idempotencyKey": repPendKey},
		})
		if repPendEnv.Error != nil || repPendEnv.Meta.Replayed {
			t.Fatalf("pending gate.report failed: err=%+v replayed=%t", repPendEnv.Error, repPendEnv.Meta.Replayed)
		}
		repPendRes := decodeMap(t, repPendEnv.Result)
		if repPendRes["state"] != ontology.GateStateResolved {
			t.Fatalf("pending gate.report state=%v, want resolved", repPendRes["state"])
		}
		repPendReplay := gOn.call(ctx, "gate.report", map[string]any{
			"id":      map[string]any{"id": pendID},
			"state":   "success",
			"details": map[string]any{"build": "green"},
			"_meta":   map[string]any{"project": "local", "idempotencyKey": repPendKey},
		})
		if repPendReplay.Error != nil || !repPendReplay.Meta.Replayed || !bytes.Equal(repPendEnv.Result, repPendReplay.Result) {
			t.Fatalf("pending gate.report replay mismatch: err=%+v replayed=%t", repPendReplay.Error, repPendReplay.Meta.Replayed)
		}

		// 1b. Stale nonmanual gate.report -> failure + exact idempotent replay.
		repStaleKey := idempotencyKey("b2-report-stale")
		repStaleEnv := gOn.call(ctx, "gate.report", map[string]any{
			"id":      map[string]any{"id": staleID},
			"state":   "failure",
			"details": map[string]any{"reason": "ci-red"},
			"_meta":   map[string]any{"project": "local", "idempotencyKey": repStaleKey},
		})
		if repStaleEnv.Error != nil || repStaleEnv.Meta.Replayed {
			t.Fatalf("stale gate.report failed: err=%+v replayed=%t", repStaleEnv.Error, repStaleEnv.Meta.Replayed)
		}
		if decodeMap(t, repStaleEnv.Result)["state"] != ontology.GateStateFailed {
			t.Fatalf("stale gate.report state=%s, want failed", repStaleEnv.Result)
		}
		repStaleReplay := gOn.call(ctx, "gate.report", map[string]any{
			"id":      map[string]any{"id": staleID},
			"state":   "failure",
			"details": map[string]any{"reason": "ci-red"},
			"_meta":   map[string]any{"project": "local", "idempotencyKey": repStaleKey},
		})
		if repStaleReplay.Error != nil || !repStaleReplay.Meta.Replayed || !bytes.Equal(repStaleEnv.Result, repStaleReplay.Result) {
			t.Fatalf("stale gate.report replay mismatch: err=%+v replayed=%t", repStaleReplay.Error, repStaleReplay.Meta.Replayed)
		}

		// 1c. Threshold-1 manual gate.approve -> resolved + event + exact idempotent replay.
		appKey := idempotencyKey("b2-approve-manual")
		appEnv := gOn.call(ctx, "gate.approve", map[string]any{
			"id":    map[string]any{"id": manID},
			"_meta": map[string]any{"project": "local", "idempotencyKey": appKey},
		})
		if appEnv.Error != nil || appEnv.Meta.Replayed {
			t.Fatalf("threshold-1 gate.approve failed: err=%+v replayed=%t", appEnv.Error, appEnv.Meta.Replayed)
		}
		if decodeMap(t, appEnv.Result)["state"] != ontology.GateStateResolved {
			t.Fatalf("gate.approve state=%s, want resolved", appEnv.Result)
		}
		appReplay := gOn.call(ctx, "gate.approve", map[string]any{
			"id":    map[string]any{"id": manID},
			"_meta": map[string]any{"project": "local", "idempotencyKey": appKey},
		})
		if appReplay.Error != nil || !appReplay.Meta.Replayed || !bytes.Equal(appEnv.Result, appReplay.Result) {
			t.Fatalf("gate.approve replay mismatch: err=%+v replayed=%t", appReplay.Error, appReplay.Meta.Replayed)
		}

		// Verify legacy gate events appeared in event.list AND zero protected effects occurred:
		// multi-approval threshold-2 refuses unsupported, and GatesResolved guard refuses missing observation!
		evResp := decodeMap(t, gOn.mustCall(ctx, "event.list", map[string]any{"filter": map[string]any{}, "limit": 200}))
		foundManualEv := false
		for _, rawEv := range evResp["events"].([]any) {
			em := rawEv.(map[string]any)
			if res, _ := em["resource"].(string); res == "bead/"+manID {
				foundManualEv = true
			}
		}
		if !foundManualEv {
			t.Fatalf("expected legacy gate event for bead/%s in event.list", manID)
		}
		dualID := commitFirstID(t, gOn.mustCall(ctx, "bead.create", map[string]any{
			"type":   "gate",
			"fields": map[string]any{"title": "Multi-Approval Gate", "gate_kind": "dual"},
			"_meta":  map[string]any{"project": "local", "idempotencyKey": idempotencyKey("b2-dual-create")},
		}))
		gOn.mustErrorCode(ctx, "gate.approve", map[string]any{
			"id":    map[string]any{"id": dualID},
			"_meta": map[string]any{"project": "local", "idempotencyKey": idempotencyKey("b2-dual-approve")},
		}, string(model.CodeUnsupported))
		gOn.mustErrorCode(ctx, "bead.close", map[string]any{
			"id":    map[string]any{"id": gatedIssueID},
			"_meta": map[string]any{"project": "local", "idempotencyKey": idempotencyKey("b2-gated-close")},
		}, "ontology_guard_failed")
		gOn.Close()

		// Part 2: LegacyGateIndicatorsEnabled: false AND pure-G genesis store refuse legacy gate mutations cleanly!
		srcOff, manOffID, pendOffID, _, _ := seedGateSource("b2-off")
		swOff := switchStoreToG(t, ctx, eng, srcOff, gswitch.SwitchRequest{
			SwitchID:                    "b2-gates-off-" + string(eng),
			AllowPreRSource:             true,
			LegacyGateIndicatorsEnabled: false,
		})
		gOff := openComposedRuntime(t, ctx, eng, swOff.targetDSN, true, nil)
		gOff.mustErrorCode(ctx, "gate.approve", map[string]any{
			"id":    map[string]any{"id": manOffID},
			"_meta": map[string]any{"project": "local", "idempotencyKey": idempotencyKey("b2-off-approve")},
		}, string(model.CodeUnsupported))
		gOff.mustErrorCode(ctx, "gate.report", map[string]any{
			"id":    map[string]any{"id": pendOffID},
			"state": "success",
			"_meta": map[string]any{"project": "local", "idempotencyKey": idempotencyKey("b2-off-report")},
		}, string(model.CodeUnsupported))
		gOff.mustErrorCode(ctx, "bead.create", map[string]any{
			"type":   "gate",
			"fields": map[string]any{"title": "Blocked Gate Create", "gate_kind": "review"},
			"_meta":  map[string]any{"project": "local", "idempotencyKey": idempotencyKey("b2-off-create")},
		}, string(model.CodeUnsupported))
		gOff.Close()

		// Pure-G genesis store via cli.Init --preset beads also refuses legacy gate mutations!
		pureDSN := newPreGTarget(t, eng, "b2-pure-gen")
		if _, err := cli.Init(ctx, cli.InitConfig{
			Preset:     gswitch.PresetBeads,
			RequestKey: "b2-pure-gen-" + string(eng),
			Storage:    cli.StorageConfig{Driver: string(eng), DSN: pureDSN},
		}); err != nil {
			t.Fatalf("cli.Init pure-G beads: %v", err)
		}
		pureSrv := openComposedRuntime(t, ctx, eng, pureDSN, true, nil)
		pureItemID := commitFirstID(t, pureSrv.mustCall(ctx, "bead.create", map[string]any{
			"type":   "issue",
			"fields": map[string]any{"title": "Pure G Node"},
			"_meta":  map[string]any{"project": "local", "idempotencyKey": idempotencyKey("b2-pure-create")},
		}))
		pureSrv.mustErrorCode(ctx, "gate.approve", map[string]any{
			"id":    map[string]any{"id": pureItemID},
			"_meta": map[string]any{"project": "local", "idempotencyKey": idempotencyKey("b2-pure-approve")},
		}, string(model.CodeUnsupported))
		pureSrv.mustErrorCode(ctx, "gate.report", map[string]any{
			"id":    map[string]any{"id": pureItemID},
			"state": "success",
			"_meta": map[string]any{"project": "local", "idempotencyKey": idempotencyKey("b2-pure-report")},
		}, string(model.CodeUnsupported))
		pureSrv.Close()

		// Part 3: Authenticated fixed-policy F host (authzrpc + authzfixed) over switched Format-G store!
		authSrcDSN := newPreGTarget(t, eng, "b2-authz-src")
		authProject := "b2-fixed-proj"
		policyRef := model.RefByID("lifecycle-policy/b2-user-close", model.Natural64(0))
		ownerUser := model.PrincipalRef{Kind: "user", ID: "user:b2-owner"}
		sponsoredAgent := model.PrincipalRef{Kind: "agent", ID: "agent:b2-worker", Sponsor: &ownerUser}
		outsider := model.PrincipalRef{Kind: "agent", ID: "agent:b2-outsider", Sponsor: &model.PrincipalRef{Kind: "user", ID: "user:b2-outsider"}}
		var ns authz.Namespace
		{
			st := openRawStore(t, ctx, eng, authSrcDSN, false)
			ls, err := st.Lease(ctx, "seed-b2-auth", driver.LeaseTTL)
			if err != nil {
				_ = st.Close()
				t.Fatal(err)
			}
			m0, err := st.Meta(ctx)
			if err != nil {
				_ = ls.Release(ctx)
				_ = st.Close()
				t.Fatal(err)
			}
			ns = authz.Namespace{
				StoreID:        string(m0.StoreID),
				Incarnation:    m0.Incarnation,
				InstallationID: "fixed-g",
				Authority:      model.RefByID("authority", model.Natural64(0)),
			}
			defBody, _ := service.MarshalOntologySource(service.OntologySource{Base: ontology.DefaultDocument()})
			policyBody, err := json.Marshal(authzrpc.LifecyclePolicy{
				Namespace: ns,
				Grants: []authzrpc.LifecycleGrant{
					{Principal: ownerUser, Project: model.RefByID(authProject, model.Natural64(0)), Type: "issue", FromStatus: "todo", ToStatus: "done", Actions: []authz.Action{authz.Modify, authz.Transition}, Effect: authz.Allow},
					{Principal: ownerUser, Project: model.RefByID(authProject, model.Natural64(0)), Type: "issue", FromStatus: "done", ToStatus: "done", Actions: []authz.Action{authz.Modify, authz.Transition}, Effect: authz.Allow},
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := conformance.Seed(ctx, st, ls, driver.ChangesetHeader{
				Time:      time.Now().UTC(),
				Principal: model.PrincipalRef{Kind: "system", ID: "system:b2-auth"},
			}, []conformance.FixtureChange{
				{Ref: model.RefByID("ontology", model.Natural64(0)), Kind: "ontology", Op: model.OpCreate, Body: defBody},
				{Ref: policyRef, Kind: "lifecycle_policy", Op: model.OpCreate, Body: policyBody},
			}); err != nil {
				_ = ls.Release(ctx)
				_ = st.Close()
				t.Fatalf("seed authz pre-G: %v", err)
			}
			_ = ls.Release(ctx)
			_ = st.Close()
		}
		swAuth := switchStoreToG(t, ctx, eng, authSrcDSN, gswitch.SwitchRequest{
			SwitchID:                    "b2-authz-switch-" + string(eng),
			AllowPreRSource:             true,
			LegacyGateIndicatorsEnabled: true,
		})

		gStore := openRawStore(t, ctx, eng, swAuth.targetDSN, true)
		defer gStore.Close()
		gLease, err := gStore.Lease(ctx, "b2-authz-host", driver.LeaseTTL)
		if err != nil {
			t.Fatal(err)
		}
		defer gLease.Release(ctx)
		// Compile Format-G snapshot directly from the switched Format-G marker!
		envG, err := edition2.CompileSealedEnvelopeG(swAuth.result.Marker.EnvelopeJSON)
		if err != nil {
			t.Fatalf("CompileSealedEnvelopeG: %v", err)
		}
		snapG, problems := ontology.CompileEdition2G(envG)
		if len(problems) != 0 {
			t.Fatalf("CompileEdition2G: %v", problems)
		}
		if !snapG.Effective(authProject).Edition2Mode() {
			t.Fatal("expected Format-G Edition2Mode on fixed-policy F host")
		}

		facts, err := authzrpc.NewMutableFacts(authzfixed.Facts{
			Namespace: ns,
			Projects: []authzfixed.Project{
				{Ref: model.RefByID(authProject, model.Natural64(0)), Name: authProject, InstallationID: "fixed-g", Active: true},
			},
			Grants: []authz.Grant{
				{Subject: authz.SubjectRef{Kind: "user", ID: ownerUser.ID}, Scope: authz.Scope{Kind: authz.ProjectScope, Ref: model.RefByID(authProject, model.Natural64(0))}, Role: "involved"},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		keys := authnapikey.New(authnapikey.Config{AuthorizationInstalled: func() bool { return true }})
		app, err := authzrpc.New(ctx, authzrpc.Config{
			Store:           gStore,
			Lease:           gLease,
			Provider:        keys,
			Facts:           facts,
			Namespace:       ns,
			DefaultProject:  authProject,
			Hierarchy:       true,
			Ontology:        service.NewOntology(snapG.Effective),
			LifecyclePolicy: &authzrpc.LifecyclePolicyConfig{Ref: policyRef},
		})
		if err != nil {
			t.Fatalf("authzrpc.New over switched Format-G store: %v", err)
		}
		authSrv := httptest.NewServer(app.Handler)
		defer authSrv.Close()

		callAuth := func(by model.PrincipalRef, method string, params map[string]any) rpcEnvelope {
			t.Helper()
			issued, err := keys.Issue(by, time.Now().Add(time.Hour))
			if err != nil {
				t.Fatal(err)
			}
			body, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
			if err != nil {
				t.Fatal(err)
			}
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, authSrv.URL+httpjson.Path, bytes.NewReader(body))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Plug-RPC", "1")
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Authorization", "Bearer "+issued.Token)
			resp, err := authSrv.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			raw, _ := io.ReadAll(resp.Body)
			var env rpcEnvelope
			if err := json.Unmarshal(raw, &env); err != nil {
				t.Fatalf("decode authz response for %s: %v body=%s", method, err, raw)
			}
			return env
		}

		// Authorized sponsored agent creates & owner reads; outsider is refused on both read and write!
		createEnv := callAuth(sponsoredAgent, "bead.create", map[string]any{
			"type":   "issue",
			"fields": map[string]any{"title": "Authz Fixed G Issue"},
			"_meta":  map[string]any{"project": authProject, "idempotencyKey": idempotencyKey("b2-auth-create"), "return": "full"},
		})
		if createEnv.Error != nil {
			t.Fatalf("sponsoredAgent bead.create failed: %+v", createEnv.Error)
		}
		itemID := commitFirstID(t, createEnv.Result)
		if env := callAuth(ownerUser, "bead.get", map[string]any{"id": map[string]any{"id": itemID}}); env.Error != nil {
			t.Fatalf("ownerUser bead.get failed: %+v", env.Error)
		}

		if env := callAuth(outsider, "bead.get", map[string]any{"id": map[string]any{"id": itemID}}); env.Error == nil || (env.Error.Data.Code != "forbidden" && env.Error.Data.Code != "not_found") {
			t.Fatalf("outsider bead.get should be denied, got %+v", env)
		}
		if env := callAuth(outsider, "bead.create", map[string]any{
			"type":   "issue",
			"fields": map[string]any{"title": "Outsider Write"},
			"_meta":  map[string]any{"project": authProject, "idempotencyKey": idempotencyKey("b2-auth-out-create")},
		}); env.Error == nil || env.Error.Data.Code != "forbidden" {
			t.Fatalf("outsider bead.create should fail forbidden, got %+v", env)
		}

		// Exact G1 explicit-equal bead.close AND tx.apply close target refusal on fixed-policy F host!
		if env := callAuth(ownerUser, "bead.close", map[string]any{
			"id":           map[string]any{"id": itemID},
			"targetStatus": "done",
			"_meta":        map[string]any{"project": authProject, "idempotencyKey": idempotencyKey("b2-auth-close-eq")},
		}); env.Error == nil || env.Error.Data.Code != "forbidden" {
			t.Fatalf("expected G1 explicit-equal bead.close forbidden on fixed-policy F host, got %+v", env)
		}
		if env := callAuth(ownerUser, "tx.apply", map[string]any{
			"changeSet": map[string]any{"ops": []any{map[string]any{"kind": "close", "target": map[string]any{"id": itemID}, "targetStatus": "done"}}},
			"_meta":     map[string]any{"project": authProject, "idempotencyKey": idempotencyKey("b2-auth-tx-close-eq")},
		}); env.Error == nil || env.Error.Data.Code != "forbidden" {
			t.Fatalf("expected G1 explicit-equal tx.apply close forbidden on fixed-policy F host, got %+v", env)
		}
		// Sponsored agent close also refused by lifecycle policy, while owner omitted-target close succeeds!
		if env := callAuth(sponsoredAgent, "bead.close", map[string]any{
			"id":    map[string]any{"id": itemID},
			"_meta": map[string]any{"project": authProject, "idempotencyKey": idempotencyKey("b2-auth-agent-close")},
		}); env.Error == nil || env.Error.Data.Code != "forbidden" {
			t.Fatalf("expected sponsored agent close forbidden under lifecycle policy, got %+v", env)
		}
		if env := callAuth(ownerUser, "bead.close", map[string]any{
			"id":    map[string]any{"id": itemID},
			"_meta": map[string]any{"project": authProject, "idempotencyKey": idempotencyKey("b2-auth-owner-close")},
		}); env.Error != nil {
			t.Fatalf("owner omitted-target bead.close failed: %+v", env.Error)
		}

		// Old fixed-policy gate methods MUST remain unbound (method_not_found)!
		for _, gateMethod := range []string{"gate.approve", "gate.report"} {
			if env := callAuth(ownerUser, gateMethod, map[string]any{
				"id":    map[string]any{"id": itemID},
				"_meta": map[string]any{"project": authProject, "idempotencyKey": idempotencyKey("b2-auth-" + gateMethod)},
			}); env.Error == nil || env.Error.Data.Code != "method_not_found" {
				t.Fatalf("expected %s to fail method_not_found on fixed-policy F host, got %+v", gateMethod, env)
			}
		}
	})
}

func TestAcceptanceB3_GeneralizedOntologiesAndStrictGWithoutI(t *testing.T) {
	minimalPath := repoPath(t, "engdocs/design/plug/spec/minimal-document.json")
	minimalBytes, err := os.ReadFile(minimalPath)
	if err != nil {
		t.Fatalf("read minimal-document.json: %v", err)
	}

	renamedBareJSON := `{
		"format": "plug.ontology/2",
		"statuses": {"available": {"name": "Available"}},
		"workflows": {"folio_flow": {"statuses": ["available"], "initial": "available"}},
		"types": {"folio": {"name": "Folio", "workflow": "folio_flow"}}
	}`

	richEnvelopeJSON := `{
		"format": "plug.ontology/2",
		"base": {
			"format": "plug.ontology/2",
			"statuses": {
				"draft": {"name": "Draft"},
				"review": {"name": "In Review"},
				"published": {"name": "Published"},
				"publish_alt": {"name": "Published Alt"}
			},
			"guards": {
				"is_published": {"op": "status_in", "set": "terminal"},
				"deps_clear": {"op": "satisfied", "relation": "depends_link"}
			},
			"workflows": {
				"editorial": {
					"statuses": ["draft", "review", "published", "publish_alt"],
					"initial": "draft",
					"state_sets": {
						"ready": ["draft"],
						"started": ["review"],
						"terminal": ["published", "publish_alt"]
					},
					"actions": {
						"submit_review": {
							"from": ["draft"],
							"targets": ["review"],
							"default": "review",
							"effects": [{"op": "acquire_lease", "when": "changed"}]
						},
						"publish": {
							"from": ["review"],
							"targets": ["published", "publish_alt"],
							"default": "published",
							"guards": ["deps_clear"],
							"effects": [
								{"op": "stamp_close", "when": "changed"},
								{"op": "release_lease", "when": "admitted"}
							]
						}
					}
				}
			},
			"types": {
				"brief": {
					"name": "Brief",
					"workflow": "editorial",
					"fields": {
						"title": {"type": "string", "max_scalars": 64},
						"f_enum": {"type": "enum", "values": ["alpha", "beta"], "default": "alpha"},
						"f_bool": {"type": "boolean", "default": true},
						"f_int": {"type": "integer", "minimum": 0, "maximum": 100, "default": 5},
						"f_num": {"type": "number", "minimum": 0, "maximum": 1000},
						"f_strs": {"type": "strings", "max_items": 4, "unique": true, "nullable": true, "null_normalization": "empty_list"},
						"f_list": {"type": "list", "items": {"type": "integer", "minimum": 0}, "max_items": 5, "unique": true},
						"f_date": {"type": "date"},
						"f_ts": {"type": "timestamp"},
						"f_ref": {"type": "node_ref", "target_types": ["brief"]},
						"f_refs": {"type": "node_ref", "many": true, "target_types": ["brief"], "max_items": 3},
						"f_dur": {"type": "duration", "minimum": 0},
						"f_obj": {"type": "object", "properties": {"k": {"type": "string", "required": true}, "v": {"type": "integer", "default": 7}}},
						"f_json": {"type": "json", "max_bytes": 256},
						"f_create_only": {"type": "string", "write": "create_only"},
						"f_immutable": {"type": "string", "write": "immutable"},
						"f_protected": {"type": "string", "write": "protected"},
						"f_null_str": {"type": "string", "nullable": true}
					}
				},
				"folder": {
					"name": "Folder",
					"workflow": "editorial",
					"fields": {
						"title": {"type": "string"},
						"f_int": {"type": "integer", "minimum": 0, "maximum": 100, "default": 5}
					}
				},
				"archive_box": {
					"name": "Archive Box",
					"workflow": "editorial",
					"fields": {
						"title": {"type": "string"}
					}
				}
			},
			"edge_kinds": {
				"parent_folder": {
					"name": "Parent Folder",
					"source_types": ["brief"],
					"target_types": ["folder"],
					"target_arms": ["local"],
					"hierarchy": "single_parent",
					"acyclic": true,
					"pair_unique": "kind",
					"on_delete": "restrict"
				},
				"dag_group": {
					"name": "DAG Group",
					"source_types": ["brief", "folder"],
					"target_types": ["brief", "folder"],
					"target_arms": ["local"],
					"hierarchy": "dag",
					"acyclic": true,
					"pair_unique": "kind",
					"on_delete": "detach"
				},
				"depends_link": {
					"name": "Depends Link",
					"target_arms": ["local"],
					"acyclic": "dep_group",
					"pair_unique": "excl_dep",
					"on_delete": "detach",
					"satisfaction": "is_published"
				}
			},
			"scope_types": {
				"workspace": {
					"node_type": "folder",
					"active": {"status_in": ["draft", "review"]}
				},
				"inactive_scope": {
					"node_type": "archive_box",
					"active": {"status_in": []}
				}
			},
			"queues": {
				"editorial_queue": {
					"candidate_types": ["brief", "folder"],
					"predicate": {"op": "status_in", "set": "ready"},
					"order": {
						"age_case": {
							"instant": "createdAt",
							"window_ns": 3600000000000,
							"recent": [{"field": "fields.f_int", "direction": "asc"}, {"field": "createdAt", "direction": "asc"}],
							"older": [{"field": "createdAt", "direction": "asc"}]
						}
					},
					"consumers": {
						"list": {"selection_defaults": {"excluded_types": ["folder"]}},
						"count": {"selection_defaults": {"excluded_types": ["folder"]}},
						"claim": {"action": "submit_review"}
					}
				}
			}
		},
		"overlays": {
			"workspace/ws-1": {
				"format": "plug.ontology/2",
				"types": {
					"brief": {
						"name": "Workspace Brief",
						"workflow": "editorial",
						"fields": {
							"title": {"type": "string", "max_scalars": 64},
							"f_enum": {"type": "enum", "values": ["alpha", "beta"], "default": "beta"},
							"f_bool": {"type": "boolean", "default": true},
							"f_int": {"type": "integer", "minimum": 0, "maximum": 100, "default": 1},
							"f_num": {"type": "number", "minimum": 0, "maximum": 1000},
							"f_strs": {"type": "strings", "max_items": 4, "unique": true, "nullable": true, "null_normalization": "empty_list"},
							"f_list": {"type": "list", "items": {"type": "integer", "minimum": 0}, "max_items": 5, "unique": true},
							"f_date": {"type": "date"},
							"f_ts": {"type": "timestamp"},
							"f_ref": {"type": "node_ref", "target_types": ["brief"]},
							"f_refs": {"type": "node_ref", "many": true, "target_types": ["brief"], "max_items": 3},
							"f_dur": {"type": "duration", "minimum": 0},
							"f_obj": {"type": "object", "properties": {"k": {"type": "string", "required": true}, "v": {"type": "integer", "default": 7}}},
							"f_json": {"type": "json", "max_bytes": 256},
							"f_create_only": {"type": "string", "write": "create_only"},
							"f_immutable": {"type": "string", "write": "immutable"},
							"f_protected": {"type": "string", "write": "protected"},
							"f_null_str": {"type": "string", "nullable": true},
							"workspace_tag": {"type": "string", "default": "ws1"}
						}
					}
				}
			}
		}
	}`

	eachEngine(t, func(t *testing.T, eng engineKind) {
		ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
		defer cancel()

		// Part 1: Bare 1-state minimal-document.json AND renamed equivalent (folio/available).
		for _, tc := range []struct {
			name      string
			rawDoc    []byte
			typeKey   string
			statusKey string
		}{
			{"minimal_document", minimalBytes, "document", "published"},
			{"renamed_folio_available", []byte(renamedBareJSON), "folio", "available"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				ontFile := filepath.Join(t.TempDir(), tc.name+".json")
				if err := os.WriteFile(ontFile, tc.rawDoc, 0o600); err != nil {
					t.Fatal(err)
				}
				dsn := newPreGTarget(t, eng, "b3-"+tc.name)
				if _, err := cli.Init(ctx, cli.InitConfig{
					OntologyFile: ontFile,
					RequestKey:   "b3-" + tc.name + "-" + string(eng),
					Storage:      cli.StorageConfig{Driver: string(eng), DSN: dsn},
				}); err != nil {
					t.Fatalf("cli.Init %s: %v", tc.name, err)
				}
				srv := openComposedRuntime(t, ctx, eng, dsn, true, func(c *composition.Config) {
					c.Ontology = &composition.OntologyConfig{
						Source: service.StaticOntologySource(model.RefByID(cli.GenesisOntologySourceID, model.Natural64(0))),
					}
				})
				assertStrictGWithoutI(t, ctx, srv)
				id := commitFirstID(t, srv.mustCall(ctx, "bead.create", map[string]any{
					"type":   tc.typeKey,
					"fields": map[string]any{},
					"_meta":  map[string]any{"project": "local", "idempotencyKey": idempotencyKey("b3-bare-" + tc.name)},
				}))
				gotRaw := srv.mustCall(ctx, "bead.get", map[string]any{"id": map[string]any{"id": id}})
				gotEnv := decodeMap(t, gotRaw)
				got := beadOf(t, gotRaw)
				if got["status"] != tc.statusKey {
					t.Fatalf("bare node status=%v, want %q", got["status"], tc.statusKey)
				}
				if got["closedAt"] != nil || got["closedReason"] != nil || gotEnv["lease"] != nil {
					t.Fatalf("bare 1-state node must carry zero lifecycle stamps/leases: bead=%+v env=%+v", got, gotEnv)
				}
				// Legacy slot verb refused on bare pure-G ontology!
				srv.mustErrorCode(ctx, "bead.close", map[string]any{
					"id":    map[string]any{"id": id},
					"_meta": map[string]any{"project": "local", "idempotencyKey": idempotencyKey("b3-bare-close-" + tc.name)},
				}, "ontology_use_slot_verb", string(model.CodeUnsupported))
				srv.Close()
			})
		}

		// Part 2: Rich renamed multi-state ontology (brief/folder) + all 13 field kinds + write classes +
		// structural edge_kinds + custom queues with age_case + literal scope_types.status_in +
		// node.transition (default & explicit targetStatus) + live ontology.{get,describe,schema,check,plan,diff}!
		richFile := filepath.Join(t.TempDir(), "rich-editorial.json")
		if err := os.WriteFile(richFile, []byte(richEnvelopeJSON), 0o600); err != nil {
			t.Fatal(err)
		}
		richDSN := newPreGTarget(t, eng, "b3-rich")
		if _, err := cli.Init(ctx, cli.InitConfig{
			OntologyFile: richFile,
			RequestKey:   "b3-rich-" + string(eng),
			Storage:      cli.StorageConfig{Driver: string(eng), DSN: richDSN},
		}); err != nil {
			t.Fatalf("cli.Init rich ontology: %v", err)
		}
		srv := openComposedRuntime(t, ctx, eng, richDSN, true, func(c *composition.Config) {
			c.Ontology = &composition.OntologyConfig{
				Source: service.StaticOntologySource(model.RefByID(cli.GenesisOntologySourceID, model.Natural64(0))),
			}
		})
		assertStrictGWithoutI(t, ctx, srv)

		// 2a. Protected field refused; all 13 Edition-2 field kinds + write classes + nullability enforced!
		srv.mustErrorCode(ctx, "bead.create", map[string]any{
			"type":   "brief",
			"fields": map[string]any{"title": "Bad", "f_protected": "secret"},
			"_meta":  map[string]any{"project": "local", "idempotencyKey": idempotencyKey("b3-prot-fail")},
		}, "protected_record")

		refTargetID := commitFirstID(t, srv.mustCall(ctx, "bead.create", map[string]any{
			"type":   "brief",
			"fields": map[string]any{"title": "Reference Brief", "f_int": 10},
			"_meta":  map[string]any{"project": "local", "idempotencyKey": idempotencyKey("b3-ref-target")},
		}))
		briefID := commitFirstID(t, srv.mustCall(ctx, "bead.create", map[string]any{
			"type": "brief",
			"fields": map[string]any{
				"title":         "Full Thirteen Kinds Brief",
				"f_int":         2,
				"f_num":         42.5,
				"f_strs":        nil,
				"f_list":        []any{1, 2, 3},
				"f_date":        "2026-12-03",
				"f_ts":          "2026-12-03T12:00:00Z",
				"f_ref":         map[string]any{"id": refTargetID},
				"f_refs":        []any{map[string]any{"id": refTargetID}},
				"f_dur":         5000000000,
				"f_obj":         map[string]any{"k": "author"},
				"f_json":        map[string]any{"meta": []any{1, true}},
				"f_create_only": "initial-tag",
				"f_null_str":    nil,
			},
			"_meta": map[string]any{"project": "local", "idempotencyKey": idempotencyKey("b3-brief-13")},
		}))
		gotBrief := beadOf(t, srv.mustCall(ctx, "bead.get", map[string]any{"id": map[string]any{"id": briefID}}))
		bFields := gotBrief["fields"].(map[string]any)
		if bFields["f_enum"] != "alpha" || bFields["f_bool"] != true {
			t.Fatalf("expected absent defaults applied: enum=%v bool=%v", bFields["f_enum"], bFields["f_bool"])
		}
		if strs, ok := bFields["f_strs"].([]any); !ok || len(strs) != 0 {
			t.Fatalf("expected nullable empty_list normalized to [], got %#v", bFields["f_strs"])
		}
		if v, exists := bFields["f_null_str"]; !exists || v != nil {
			t.Fatalf("expected nullable f_null_str preserved as nil, got exists=%t val=%v", exists, v)
		}
		// create_only refused on update; immutable allowed once then refused.
		srv.mustErrorCode(ctx, "bead.update", map[string]any{
			"id":     map[string]any{"id": briefID},
			"fields": map[string]any{"f_create_only": "mutated"},
			"_meta":  map[string]any{"project": "local", "idempotencyKey": idempotencyKey("b3-create-only-mut")},
		}, "invalid_params")
		srv.mustCall(ctx, "bead.update", map[string]any{
			"id":     map[string]any{"id": briefID},
			"fields": map[string]any{"f_immutable": "sealed-once"},
			"_meta":  map[string]any{"project": "local", "idempotencyKey": idempotencyKey("b3-imm-1")},
		})
		srv.mustErrorCode(ctx, "bead.update", map[string]any{
			"id":     map[string]any{"id": briefID},
			"fields": map[string]any{"f_immutable": "sealed-twice"},
			"_meta":  map[string]any{"project": "local", "idempotencyKey": idempotencyKey("b3-imm-2")},
		}, "invalid_params")

		// 2b. Structural edge_kinds (single_parent, dag, acyclic, pair_unique, on_delete: restrict|detach).
		folder1 := commitFirstID(t, srv.mustCall(ctx, "bead.create", map[string]any{
			"type":   "folder",
			"fields": map[string]any{"title": "Folder One"},
			"_meta":  map[string]any{"project": "local", "idempotencyKey": idempotencyKey("b3-folder-1")},
		}))
		folder2 := commitFirstID(t, srv.mustCall(ctx, "bead.create", map[string]any{
			"type":   "folder",
			"fields": map[string]any{"title": "Folder Two"},
			"_meta":  map[string]any{"project": "local", "idempotencyKey": idempotencyKey("b3-folder-2")},
		}))
		srv.mustCall(ctx, "bead.link", map[string]any{
			"from":  map[string]any{"id": briefID},
			"to":    map[string]any{"id": folder1},
			"kind":  "parent_folder",
			"_meta": map[string]any{"project": "local", "idempotencyKey": idempotencyKey("b3-link-pf1")},
		})
		// Second parent_folder refused by single_parent!
		srv.mustErrorCode(ctx, "bead.link", map[string]any{
			"from":  map[string]any{"id": briefID},
			"to":    map[string]any{"id": folder2},
			"kind":  "parent_folder",
			"_meta": map[string]any{"project": "local", "idempotencyKey": idempotencyKey("b3-link-pf2")},
		}, "ontology_guard_failed", "invalid_params", "conflict")
		// Acyclic depends_link cycle refused!
		srv.mustCall(ctx, "bead.link", map[string]any{
			"from":  map[string]any{"id": briefID},
			"to":    map[string]any{"id": refTargetID},
			"kind":  "depends_link",
			"_meta": map[string]any{"project": "local", "idempotencyKey": idempotencyKey("b3-link-dep1")},
		})
		srv.mustErrorCode(ctx, "bead.link", map[string]any{
			"from":  map[string]any{"id": refTargetID},
			"to":    map[string]any{"id": briefID},
			"kind":  "depends_link",
			"_meta": map[string]any{"project": "local", "idempotencyKey": idempotencyKey("b3-link-dep-cycle")},
		}, "cycle_detected", "ontology_guard_failed", "conflict")
		// Delete folder1 refused by on_delete: restrict while briefID links to it!
		srv.mustErrorCode(ctx, "tx.apply", map[string]any{
			"changeSet": map[string]any{"ops": []any{map[string]any{"kind": "delete", "target": map[string]any{"id": folder1}}}},
			"_meta":     map[string]any{"project": "local", "idempotencyKey": idempotencyKey("b3-del-restrict")},
		}, "ontology_guard_failed", "precondition_failed", "conflict")
		// Delete folder2 linked via on_delete: detach succeeds!
		detachNode := commitFirstID(t, srv.mustCall(ctx, "bead.create", map[string]any{
			"type":   "brief",
			"fields": map[string]any{"title": "Detachable Node"},
			"_meta":  map[string]any{"project": "local", "idempotencyKey": idempotencyKey("b3-detach-node")},
		}))
		srv.mustCall(ctx, "bead.link", map[string]any{
			"from":  map[string]any{"id": detachNode},
			"to":    map[string]any{"id": folder2},
			"kind":  "dag_group",
			"_meta": map[string]any{"project": "local", "idempotencyKey": idempotencyKey("b3-link-dag")},
		})
		srv.mustCall(ctx, "tx.apply", map[string]any{
			"changeSet": map[string]any{"ops": []any{map[string]any{"kind": "delete", "target": map[string]any{"id": folder2}}}},
			"_meta":     map[string]any{"project": "local", "idempotencyKey": idempotencyKey("b3-del-detach")},
		})

		// 2c. Custom queues with age_case + scope_types literal status_in!
		qPage, err := srv.rt.Service.QueueList(ctx, model.PrincipalRef{Kind: "anonymous", ID: "anonymous"}, service.QueueRequest{
			Queue:   "editorial_queue",
			Project: "local",
		})
		if err != nil {
			t.Fatalf("QueueList editorial_queue: %v", err)
		}
		// briefID (f_int=2) must rank ahead of refTargetID (f_int=10), and folder1 must be excluded by default!
		if len(qPage.Items) < 2 || qPage.Items[0].ID != briefID {
			t.Fatalf("QueueList age_case order unexpected: got %+v (want briefID %s first)", qPage.Items, briefID)
		}
		for _, item := range qPage.Items {
			if item.Type == "folder" {
				t.Fatalf("QueueList should exclude folder by default, got %+v", item)
			}
		}
		// Verify literal scope_types.active.status_in from compiled Format-G ontology!
		envRich, err := edition2.CompileEnvelopeG([]byte(richEnvelopeJSON))
		if err != nil {
			t.Fatal(err)
		}
		snapRich, _ := ontology.CompileEdition2G(envRich)
		effRich := snapRich.Effective("")
		if !effRich.ActiveScope("workspace", "folder", "draft") || !effRich.ActiveScope("workspace", "folder", "review") || effRich.ActiveScope("workspace", "folder", "published") {
			t.Fatalf("workspace literal status_in mismatch")
		}
		if effRich.ActiveScope("inactive_scope", "archive_box", "draft") {
			t.Fatalf("empty status_in [] must admit zero active statuses")
		}

		// 2d. node.transition with default AND explicit targetStatus!
		// First publish refTargetID via explicit targetStatus="publish_alt" so depends_link is satisfied!
		srv.mustCall(ctx, "node.transition", map[string]any{
			"id":     map[string]any{"id": refTargetID},
			"action": "submit_review",
			"_meta":  map[string]any{"project": "local", "agent": "editor-a", "idempotencyKey": idempotencyKey("b3-tr-ref-submit")},
		})
		srv.mustCall(ctx, "node.transition", map[string]any{
			"id":           map[string]any{"id": refTargetID},
			"action":       "publish",
			"targetStatus": "publish_alt",
			"_meta":        map[string]any{"project": "local", "agent": "editor-a", "idempotencyKey": idempotencyKey("b3-tr-ref-pubalt")},
		})
		if st := beadOf(t, srv.mustCall(ctx, "bead.get", map[string]any{"id": map[string]any{"id": refTargetID}}))["status"]; st != "publish_alt" {
			t.Fatalf("node.transition explicit targetStatus got %v, want publish_alt", st)
		}
		// Now transition briefID through submit_review -> publish (default target -> "published")!
		srv.mustCall(ctx, "node.transition", map[string]any{
			"id":     map[string]any{"id": briefID},
			"action": "submit_review",
			"_meta":  map[string]any{"project": "local", "agent": "editor-b", "idempotencyKey": idempotencyKey("b3-tr-brief-submit")},
		})
		srv.mustCall(ctx, "node.transition", map[string]any{
			"id":     map[string]any{"id": briefID},
			"action": "publish",
			"_meta":  map[string]any{"project": "local", "agent": "editor-b", "idempotencyKey": idempotencyKey("b3-tr-brief-pub")},
		})
		if st := beadOf(t, srv.mustCall(ctx, "bead.get", map[string]any{"id": map[string]any{"id": briefID}}))["status"]; st != "published" {
			t.Fatalf("node.transition default target got %v, want published", st)
		}

		// 2e. Live ontology.{get,describe,schema,check,plan,diff} over RPC with target base & scope + malformed refusals!
		baseTarget := map[string]any{"kind": "base"}
		scopeTarget := map[string]any{"kind": "scope", "scope": map[string]any{"type": "workspace", "id": "ws-1"}}

		baseGet := srv.mustCall(ctx, "ontology.get", map[string]any{"target": baseTarget})
		if bytes.Contains(baseGet, []byte(`"Workspace Brief"`)) {
			t.Fatalf("ontology.get base unexpectedly included scope overlay: %s", baseGet)
		}
		scopeGet := srv.mustCall(ctx, "ontology.get", map[string]any{"target": scopeTarget})
		if !bytes.Contains(scopeGet, []byte(`"Workspace Brief"`)) {
			t.Fatalf("ontology.get scope missing overlay: %s", scopeGet)
		}

		baseDesc := srv.mustCall(ctx, "ontology.describe", map[string]any{"target": baseTarget, "type": "brief"})
		if !bytes.Contains(baseDesc, []byte(`"Brief"`)) {
			t.Fatalf("ontology.describe base missing Brief: %s", baseDesc)
		}
		scopeDesc := srv.mustCall(ctx, "ontology.describe", map[string]any{"target": scopeTarget, "type": "brief"})
		if !bytes.Contains(scopeDesc, []byte(`"Workspace Brief"`)) {
			t.Fatalf("ontology.describe scope missing Workspace Brief: %s", scopeDesc)
		}

		baseSchema := decodeMap(t, srv.mustCall(ctx, "ontology.schema", map[string]any{"target": baseTarget, "type": "brief", "status": "draft"}))
		if baseSchema["type"] != "brief" {
			t.Fatalf("ontology.schema base unexpected: %+v", baseSchema)
		}
		scopeSchema := decodeMap(t, srv.mustCall(ctx, "ontology.schema", map[string]any{"target": scopeTarget, "type": "brief", "status": "draft"}))
		if scopeSchema["type"] != "brief" {
			t.Fatalf("ontology.schema scope unexpected: %+v", scopeSchema)
		}

		srv.mustCall(ctx, "ontology.check", map[string]any{"target": baseTarget})
		srv.mustCall(ctx, "ontology.check", map[string]any{"target": scopeTarget})

		planRaw := srv.mustCall(ctx, "ontology.plan", map[string]any{
			"target":   baseTarget,
			"document": json.RawMessage(richEnvelopeJSON),
		})
		if len(planRaw) == 0 {
			t.Fatal("ontology.plan base returned empty result")
		}
		var richEnvObj struct {
			Overlays map[string]json.RawMessage `json:"overlays"`
		}
		if err := json.Unmarshal([]byte(richEnvelopeJSON), &richEnvObj); err != nil {
			t.Fatal(err)
		}
		updatedOverlay := bytes.ReplaceAll(richEnvObj.Overlays["workspace/ws-1"], []byte(`"Workspace Brief"`), []byte(`"Workspace Brief Updated"`))
		srv.mustCall(ctx, "ontology.plan", map[string]any{
			"target":   scopeTarget,
			"document": json.RawMessage(updatedOverlay),
		})
		// M1 invariant: named scope target with no declared overlay refuses overlay edit.
		srv.mustErrorCode(ctx, "ontology.plan", map[string]any{
			"target":   map[string]any{"kind": "scope", "scope": map[string]any{"type": "workspace", "id": "ws-undeclared"}},
			"document": json.RawMessage(updatedOverlay),
		}, "not_found")

		srv.mustCall(ctx, "ontology.diff", map[string]any{
			"target":       baseTarget,
			"fromRevision": 1,
			"toRevision":   1,
		})
		srv.mustCall(ctx, "ontology.diff", map[string]any{
			"target":       scopeTarget,
			"fromRevision": 1,
			"toRevision":   1,
		})

		// Refusals: slug in target, mixed project+target, and unknown fields in target!
		srv.mustErrorCode(ctx, "ontology.get", map[string]any{
			"target": map[string]any{"kind": "scope", "scope": map[string]any{"type": "workspace", "slug": "ws-1"}},
		}, "invalid_params")
		srv.mustErrorCode(ctx, "ontology.get", map[string]any{
			"project": "local",
			"target":  baseTarget,
		}, "invalid_params")
		srv.mustErrorCode(ctx, "ontology.get", map[string]any{
			"target": map[string]any{"kind": "base", "extraUnknown": true},
		}, "invalid_params")

		srv.Close()
	})
}
