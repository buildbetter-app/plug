package workflow

import (
	"bytes"
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// Each fresh reader owns an independent copy of the same cold image. The
// scanner has only a joint snapshot; attempts to open a store or write cannot
// be implemented by this fixture.
type scopeSnapshot struct {
	driver.Reader
	head  driver.CoreSnapshotExpectation
	cp    driver.Checkpoint
	rows  map[string]driver.Record
	reads int
}

func (s *scopeSnapshot) Snapshot() driver.View {
	return driver.View{Incarnation: s.head.Incarnation, At: &s.head.Head}
}
func (s *scopeSnapshot) SourcePlaneCheckpoint(key string) (driver.Checkpoint, error) {
	if key != driver.SourcePlaneWorkflowNamespaceV1 {
		return driver.Checkpoint{}, driver.ErrUnsupported
	}
	s.reads++
	return driver.Checkpoint{Generation: s.cp.Generation, Payload: bytes.Clone(s.cp.Payload)}, nil
}
func (s *scopeSnapshot) Get(_ context.Context, refs []driver.Ref) ([]driver.Record, error) {
	var rows []driver.Record
	for _, ref := range refs {
		if row, ok := s.rows[ref.ID]; ok {
			rows = append(rows, row)
		}
	}
	return rows, nil
}
func scopeJSON(t *testing.T, value any) []byte {
	t.Helper()
	b, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func scopeEnvelope(t *testing.T, generation uint64, logical []byte, source *driver.SourcePlaneOriginBindingV1) driver.Checkpoint {
	t.Helper()
	ns := map[string]any{"values": map[string]any{stateKey: map[string]any{"revision": generation, "value": json.RawMessage(logical)}}}
	if source != nil {
		ns["sourceOrigin"] = source
	}
	return driver.Checkpoint{Generation: generation, Payload: scopeJSON(t, ns)}
}

func scopeGraphFixture() (persisted, map[string]driver.Record) {
	const a, b, runID = ItemPrefix + "a", ItemPrefix + "b", "workflow:run/r"
	principal := model.PrincipalRef{Kind: "user", ID: "owner"}
	key, _ := driver.PrincipalKey(principal)
	owner := ownerState{Project: "p", Principal: key, Agent: effectiveAgent(principal, model.WriteMeta{})}
	run := runState{ID: runID, Project: "p", State: "active", Owner: owner, ItemIDs: []string{a, b}}
	edge := relationState{From: a, To: model.Ref{ID: b}, Kind: "needs", Properties: model.LinkProperties{"rank": json.RawMessage("9007199254740993")}}
	in := relationState{From: "durable", To: model.Ref{ID: b}, Kind: "checks", Properties: model.LinkProperties{"enabled": json.RawMessage("true")}}
	return persisted{Runs: map[string]runState{runID: run}, Items: map[string]itemState{
		a: {ID: a, RunID: runID, Project: "p", Label: "same", Title: "Closed but present", Type: "task", Status: "closed", Owner: owner, Links: []relationState{edge}},
		b: {ID: b, RunID: runID, Project: "p", Label: "second", Title: "Open", Type: "task", Status: "open", Owner: owner, Parent: &model.Ref{ID: a}, Inbound: []relationState{edge, in}},
	}, Receipts: map[string]receiptState{}}, map[string]driver.Record{"durable": {Ref: model.Ref{ID: "durable"}, Kind: "bead"}}
}

func TestOrdinaryRestoreCheckpointAcceptsParallelMixedPlaneLinks(t *testing.T) {
	state, _ := scopeGraphFixture()
	item := state.Items[ItemPrefix+"a"]
	edge := relationState{From: item.ID, To: model.Ref{ID: "absent-ordinary"}, Kind: "needs"}
	item.Links = append(item.Links, edge, edge)
	state.Items[item.ID] = item
	cp := scopeEnvelope(t, 4, scopeJSON(t, state), nil)
	items, err := ValidateOrdinaryRestoreCheckpoint(t.Context(), cp, nil)
	if err != nil || len(items) != len(state.Items) {
		t.Fatalf("valid ordinary links: items=%v err=%v", items, err)
	}
}

func TestScopeCheckpointColdScanBindsPresenceRelationsAndGeneration(t *testing.T) {
	ctx := context.Background()
	head := driver.CoreSnapshotExpectation{StoreID: "store", Incarnation: "inc", Head: model.Natural64(4)}
	state, rows := scopeGraphFixture()
	logical := scopeJSON(t, state)
	cp := scopeEnvelope(t, 7, logical, nil)
	check := func(cp driver.Checkpoint) ScopeCheckpointInventory {
		reader := &scopeSnapshot{head: head, cp: cp, rows: rows}
		out, err := ScanScopeCheckpoint(ctx, reader, head, nil)
		if err != nil || reader.reads != 1 {
			t.Fatalf("cold reads=%d err=%v", reader.reads, err)
		}
		return out
	}
	first := check(cp)
	if first.Namespace.Key != driver.SourcePlaneWorkflowNamespaceV1 || first.Namespace.Expected != 7 || first.Revision != 7 || first.CheckpointSHA256 != sourceImageHash(cp.Payload) || first.LogicalSHA256 != sourceImageHash(logical) ||
		len(first.Items) != 2 || first.Items[0].Status != "closed" || len(first.Relations) != 3 || len(first.Routes) != 0 || len(first.Partitions) != 0 {
		t.Fatalf("wrong provider inventory: %+v", first)
	}
	props := map[string]string{}
	for _, rel := range first.Relations {
		for k, v := range rel.Properties {
			props[k] = string(v)
		}
	}
	if !reflect.DeepEqual(props, map[string]string{"rank": "9007199254740993", "enabled": "true"}) {
		t.Fatal("lost typed properties", props)
	}
	if got := check(cp); !reflect.DeepEqual(first, got) {
		t.Fatal("cold restart changed the inventory")
	}
	newCP := cp
	newCP.Generation++
	if next := check(newCP); next.InventorySHA256 == first.InventorySHA256 || next.CheckpointSHA256 != first.CheckpointSHA256 {
		t.Fatal("namespace generation missing from digest")
	}
	changed := head
	changed.Head = model.Natural64(5)
	if got, err := ScanScopeCheckpoint(ctx, &scopeSnapshot{head: head, cp: cp, rows: rows}, changed, nil); err == nil || got.InventorySHA256 != "" {
		t.Fatal("accepted stale graph revision")
	}
	item := state.Items[ItemPrefix+"b"]
	item.Inbound = item.Inbound[1:]
	state.Items[item.ID] = item
	if got, err := ScanScopeCheckpoint(ctx, &scopeSnapshot{head: head, cp: scopeEnvelope(t, 8, scopeJSON(t, state), nil), rows: rows}, head, nil); err == nil || len(got.Items) != 0 {
		t.Fatal("accepted missing workflow mirror")
	}
	delete(rows, "durable")
	if got, err := ScanScopeCheckpoint(ctx, &scopeSnapshot{head: head, cp: cp, rows: rows}, head, nil); err == nil || len(got.Relations) != 0 {
		t.Fatal("certified dangling durable endpoint")
	}
}

func TestScopeCheckpointPreservesKnownSourceRoutesAfterRetirement(t *testing.T) {
	state, rows := scopeGraphFixture()
	const project = "p"
	route := driver.SourcePlaneRouteV1{Project: project, SourceID: "same", ActiveTargetID: ItemPrefix + "a", DurableTargetID: "durable", Preference: "active-first"}
	other := driver.SourcePlaneRouteV1{Project: project, SourceID: "second", ActiveTargetID: ItemPrefix + "b", Preference: "active-first"}
	plan := &driver.SourcePlanePlanV1{Entities: []driver.SourcePlaneEntityV1{
		{Source: driver.SourceEntityKey{Project: project, Plane: "issues", ID: "same"}, TargetKind: "bead", TargetID: "durable", Route: route},
		{Source: driver.SourceEntityKey{Project: project, Plane: "wisps", ID: "same"}, TargetKind: "workflow:item", TargetID: ItemPrefix + "a", Route: route},
		{Source: driver.SourceEntityKey{Project: project, Plane: "wisps", ID: "second"}, TargetKind: "workflow:item", TargetID: ItemPrefix + "b", Route: other},
	}, Origins: []driver.SourcePlaneOriginV1{{Project: "only-in-origins"}}}
	plan.Principals = []driver.SourcePlanePrincipalV1{{Key: "owner", PrincipalJSON: []byte(`{"kind":"user","id":"owner"}`)}}
	plan.Runs = []driver.SourcePlaneRunV1{{Project: project, TargetID: "workflow:run/r", PrincipalKey: "owner", Members: []driver.SourceEntityKey{plan.Entities[1].Source, plan.Entities[2].Source}}}
	collect := func() ScopeCheckpointInventory {
		t.Helper()
		var out ScopeCheckpointInventory
		if err := out.collectScopeGraph(context.Background(), &scopeSnapshot{rows: rows}, state, plan); err != nil {
			t.Fatal(err)
		}
		return out
	}
	if out := collect(); len(out.Routes) != 3 || out.Routes[0].SelectedTargetID != route.ActiveTargetID || !out.Routes[1].Present || len(out.Items) != 2 {
		t.Fatal("closed active candidate lost", out)
	}
	state.Items, state.Runs = nil, nil
	if out := collect(); out.Routes[1].Present || !out.Routes[0].Present || out.Routes[1].SelectedTargetID != "durable" || len(out.Items) != 0 {
		t.Fatal("failed durable fallback", out)
	}
	base := driver.CoreSnapshotExpectation{StoreID: "store", Incarnation: "inc", Head: model.Natural64(4)}
	before := collect()
	before.Head = base
	before.Namespace = driver.CheckpointExpectation{StoreID: base.StoreID, Incarnation: base.Incarnation, Key: driver.SourcePlaneWorkflowNamespaceV1, Expected: 1}
	if err := before.seal(); err != nil {
		t.Fatal(err)
	}
	cached, ok := CacheScopeCheckpointInventory(before)
	if !ok {
		t.Fatal("verified inventory did not fit the cache")
	}
	delete(rows, "durable")
	out := collect()
	if len(out.Items) != 0 || len(out.Routes) != 3 || out.Routes[0].Present || out.Routes[0].SelectedTargetID != "" || out.Routes[0].Source.Plane == out.Routes[1].Source.Plane || !reflect.DeepEqual(out.Partitions, []string{"only-in-origins", "p"}) {
		t.Fatal("dead routes or inert partition turned into membership", out)
	}
	after := base
	after.Head = model.Natural64(5)
	out.Head, out.Namespace = after, before.Namespace
	if err := out.seal(); err != nil {
		t.Fatal(err)
	}
	rebound, err := RebindCachedScopeInventory(t.Context(), cached, &scopeSnapshot{head: after, rows: rows}, after, before.Namespace)
	if err != nil || !reflect.DeepEqual(rebound, out) || rebound.InventorySHA256 == before.InventorySHA256 {
		t.Fatalf("rebound route inventory differs from cold inventory: %+v %v", rebound, err)
	}
	rebound.Routes[0].TargetID = "modified"
	if cached.Routes[0].TargetID != "durable" || !cached.Routes[0].Present {
		t.Fatal("rebind mutated cached source routes")
	}
}

func TestScopeCheckpointColdRecoveryChecksAdmittedOriginAndBinding(t *testing.T) {
	ctx := context.Background()
	head := driver.CoreSnapshotExpectation{StoreID: "target", Incarnation: "installed", Head: model.Natural64(3)}
	plan, records := reverseSizeFixture(t, 8)
	prepared, err := new(Provider).PrepareSourceRestore(ctx, plan, records)
	if err != nil {
		t.Fatal(err)
	}
	logical := prepared.LogicalImage()
	plan.Providers[0].LogicalImageSize = uint64(len(logical))
	plan.Providers[0].LogicalImageSHA256 = sourceImageHash(logical)
	committed, err := driver.NewSourcePlaneImportBindingV1(plan)
	if err != nil {
		t.Fatal(err)
	}
	originSHA, err := SourceOriginDigest(ctx, logical)
	if err != nil {
		t.Fatal(err)
	}
	origin := driver.SourcePlaneOriginBindingV1{Version: driver.SourcePlaneOriginVersionV1, JointPlanDigest: committed.JointPlanDigest, RequestHash: strings.Repeat("a", 64), StoreID: head.StoreID, Incarnation: head.Incarnation, Namespace: driver.SourcePlaneWorkflowNamespaceV1, InitialGeneration: 1, LogicalImageSHA256: sourceImageHash(logical), Lifetime: plan.Target.Lifetime}
	initial := scopeEnvelope(t, 1, logical, &origin)
	binding := driver.SourcePlaneProviderCommitV1{Provider: plan.Providers[0], Origin: origin, EnvelopeSHA256: sourceImageHash(initial.Payload)}
	receipt := driver.SourcePlaneCommitBindingV1{Version: driver.SourcePlaneCommitVersionV1, StoreID: head.StoreID, Incarnation: head.Incarnation, Revision: model.Natural64(1), JointPlanDigest: committed.JointPlanDigest, RequestHash: origin.RequestHash, Providers: []driver.SourcePlaneProviderCommitV1{binding}}
	row := driver.Record{Kind: "instance_config", Ref: model.Ref{ID: driver.SourcePlaneCommitRecordID}, Revision: receipt.Revision, Body: scopeJSON(t, receipt)}
	a := ScopeSourceAdmission{Binding: binding, Plan: committed, OriginSHA256: originSHA}
	scan := func(cp driver.Checkpoint, head driver.CoreSnapshotExpectation, a *ScopeSourceAdmission) (ScopeCheckpointInventory, error) {
		reader := &scopeSnapshot{head: head, cp: cp, rows: map[string]driver.Record{row.Ref.ID: row}}
		return ScanScopeCheckpoint(ctx, reader, head, a)
	}
	before, err := scan(initial, head, &a)
	if err != nil {
		t.Fatal(err)
	}
	if len(before.Items) != 0 || !reflect.DeepEqual(before.Partitions, []string{"p"}) || before.OriginSHA256 != originSHA {
		t.Fatal("missing inert partition", before)
	}
	var value persisted
	if err := json.Unmarshal(logical, value.decodeTarget()); err != nil {
		t.Fatal(err)
	}
	value.Audit = []auditState{{Event: "ordinary update"}}
	advanced := scopeEnvelope(t, 2, scopeJSON(t, value), &origin)
	after, err := scan(advanced, head, &a)
	if err != nil || after.OriginSHA256 != before.OriginSHA256 || after.LogicalSHA256 == before.LogicalSHA256 || after.InventorySHA256 == before.InventorySHA256 {
		t.Fatal("bad advanced recovery", after, err)
	}
	if restart, err := scan(advanced, head, &a); err != nil || !reflect.DeepEqual(after, restart) {
		t.Fatal("advanced restart", err)
	}
	value.Source.Records[0].ID = "changed"
	foreign := head
	foreign.Incarnation = "foreign"
	wrong := a
	wrong.Plan.JointPlanDigest = strings.Repeat("0", 64)
	for _, tc := range []struct {
		name string
		cp   driver.Checkpoint
		head driver.CoreSnapshotExpectation
		a    *ScopeSourceAdmission
	}{
		{"missing_admission", advanced, head, nil}, {"missing_namespace", driver.Checkpoint{}, head, &a}, {"foreign_store_incarnation", advanced, foreign, &a}, {"unmatched_plan", advanced, head, &wrong}, {"changed_origin_after_initial", scopeEnvelope(t, 2, scopeJSON(t, value), &origin), head, &a}, {"wrong_initial_envelope", driver.Checkpoint{Generation: 1, Payload: advanced.Payload}, head, &a},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := scan(tc.cp, tc.head, tc.a); err == nil || got.InventorySHA256 != "" || len(got.Partitions) != 0 {
				t.Fatal("refusal returned partial inventory", got, err)
			}
		})
	}
}

type scopeCompleteInventory struct {
	*scopeSnapshot
	keys []string
}

func (s *scopeCompleteInventory) SourcePlaneCheckpoint(string) (driver.Checkpoint, error) {
	return driver.Checkpoint{}, driver.ErrUnsupported
}
func (s *scopeCompleteInventory) CheckpointKeys() ([]string, error) { return s.keys, nil }

func TestScopeCheckpointProvesAbsentNamespaceInPinnedCompleteInventory(t *testing.T) {
	head := driver.CoreSnapshotExpectation{StoreID: "store", Incarnation: "inc", Head: model.Natural64(2)}
	s := &scopeCompleteInventory{scopeSnapshot: &scopeSnapshot{head: head}, keys: []string{"unrelated"}}
	got, err := ScanScopeCheckpoint(context.Background(), s, head, nil)
	if err != nil || got.Namespace.Expected != 0 || got.InventorySHA256 == "" {
		t.Fatal("absent namespace failed", got, err)
	}
	s.keys = append(s.keys, driver.SourcePlaneWorkflowNamespaceV1)
	got, err = ScanScopeCheckpoint(context.Background(), s, head, nil)
	if err == nil || got.InventorySHA256 != "" {
		t.Fatal("unreadable present key was counted as absent", got, err)
	}
}
