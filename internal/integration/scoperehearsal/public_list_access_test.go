package scoperehearsal

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/api/wire"
	"github.com/buildbetter-app/plugs/internal/client"
	"github.com/buildbetter-app/plugs/internal/core/authz"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/ontologyops"
	"github.com/buildbetter-app/plugs/internal/core/pipeline"
	"github.com/buildbetter-app/plugs/internal/core/scopemigration"
	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/internal/plugins/authnapikey"
	"github.com/buildbetter-app/plugs/internal/plugins/authzfixed"
	"github.com/buildbetter-app/plugs/internal/server/authzrpc"
	"github.com/buildbetter-app/plugs/internal/server/composition"
	"github.com/buildbetter-app/plugs/internal/server/pluginhost"
	"github.com/buildbetter-app/plugs/internal/server/rpc"
	"github.com/buildbetter-app/plugs/internal/server/transport/inprocess"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/buildbetter-app/plugs/plugins/workflow"
)

type pointListIDs struct{ denied, visible, tail string }
type pointListEndpoints struct{ parent, public, private string }

type pointListBead struct {
	ID, Type, Kind string
	WorkflowRunID  *string
	Parent         json.RawMessage
	Links          []workflow.RelationView
}

type pointListPage struct {
	Items []struct {
		pointListBead
		Bead                           pointListBead
		BlockedBy                      []model.Ref
		BlockedByCount, HiddenBlockers int
	}
	AsOf       service.AsOf
	Count      *int
	NextCursor string
}

func TestMarkedPublicListsHonorPointAccess(t *testing.T) {
	ctx := t.Context()
	by := model.PrincipalRef{Kind: "user", ID: "user:list-reader"}
	caller := rpc.WithPrincipal(ctx, by)
	const project = "Current"
	const publicNote, privateNote = "readable edge payload", "restricted edge payload"
	ref := func(id string) model.Ref { return model.RefByID(id, "0") }
	note := func(payload string) model.LinkProperties {
		return model.LinkProperties{"note": testJSON(t, payload)}
	}
	meta := func(key int) model.WriteMeta {
		return model.WriteMeta{Project: project, IdempotencyKey: fmt.Sprintf("%032x", key)}
	}
	openProvider := func(store driver.Store, lease driver.ActiveLease, incarnation string) *workflow.Provider {
		t.Helper()
		checkpoints, err := driver.RequireWorkflowCheckpointStore(store, lease)
		if err != nil {
			t.Fatal(err)
		}
		state, err := pluginhost.NewWorkflowRuntimeState(checkpoints, lease)
		if err != nil {
			t.Fatal(err)
		}
		provider, err := workflow.New(state)
		if err != nil {
			t.Fatal(err)
		}
		return provider.WithIdentity(workflow.Alias, "default", incarnation)
	}

	retained := pointListIDs{"history-00-denied", "history-10-visible", "history-20-tail"}
	// Both seed commits precede the fixture's fixed cutover timestamp.
	historicalInstant := time.Date(2026, 11, 28, 0, 0, 0, 0, time.UTC)
	ordinary := pointListEndpoints{"list-parent", "list-public-endpoint", "list-private-endpoint"}
	var providerReady, providerGates pointListIDs
	var readyRun, gateRun string
	var providerEndpoints, gateEndpoints pointListEndpoints
	var historical model.Revision
	path, proof, base := migratedShadowWithSeed(t, 1, func(store driver.Store, lease driver.ActiveLease) (int, uint64) {
		ids := []string{retained.denied, retained.visible, retained.tail, ordinary.parent, ordinary.public, ordinary.private}
		nextID := 0
		writer := pipeline.New(store, lease, pipeline.WithOntology(service.NewOntology(nil)), pipeline.WithClock(func() time.Time { return historicalInstant }), pipeline.WithIDGenerator(func() (string, error) {
			id := ids[nextID]
			nextID++
			return id, nil
		}))
		var creates []model.Op
		for _, id := range ids {
			creates = append(creates, model.Op{Kind: model.OpCreate, Create: &model.CreateOp{
				Type: "issue", Project: project, Fields: map[string]any{"title": id},
			}})
		}
		if _, err := writer.Apply(ctx, by, model.ChangeSet{Ops: creates}, meta(20)); err != nil {
			t.Fatal(err)
		}
		link := func(from, to, kind string, properties model.LinkProperties) model.Op {
			return model.Op{Kind: model.OpLink, Link: &model.LinkOp{From: ref(from), To: ref(to), LinkKind: kind, Properties: properties}}
		}
		commit, err := writer.Apply(ctx, by, model.ChangeSet{Ops: []model.Op{
			link(retained.visible, ordinary.parent, "parent-child", nil),
			link(retained.visible, ordinary.public, "related", note(publicNote)),
			link(retained.visible, ordinary.private, "related", note(privateNote)),
		}}, meta(21))
		if err != nil {
			t.Fatal(err)
		}
		historical = commit.Revision
		head, err := store.Meta(ctx)
		if err != nil {
			t.Fatal(err)
		}
		p := openProvider(store, lease, head.Incarnation)
		invoke := func(key int, template string, checklist []workflow.ChecklistItem) []workflow.ItemView {
			t.Helper()
			issued, err := p.Invoke(ctx, by, workflow.InvokeRequest{Template: template, Project: project, Mode: "ephemeral", Checklist: checklist}, meta(key))
			if err != nil || len(issued.Items) != len(checklist) {
				t.Fatalf("seed %s: %+v (%v)", template, issued, err)
			}
			return issued.Items
		}
		endpoints := invoke(22, "list-endpoints", []workflow.ChecklistItem{
			{Label: "parent", Title: "Provider parent", Type: "issue"},
			{Label: "public", Title: "Provider public endpoint", Type: "issue"},
			{Label: "private", Title: "Provider private endpoint", Type: "issue"},
		})
		providerEndpoints = pointListEndpoints{endpoints[0].ID, endpoints[1].ID, endpoints[2].ID}
		providerMembers := len(endpoints)
		seedCandidates := func(key int, typ, relation string, ends pointListEndpoints) (pointListIDs, string) {
			entries := []workflow.ChecklistItem{
				{Label: "denied", Title: "Initially denied candidate", Type: typ, Fields: map[string]any{"priority": 0}},
				{Label: "visible", Title: "Visible candidate", Type: typ, Fields: map[string]any{"priority": 1}},
				{Label: "tail", Title: "Second visible candidate", Type: typ, Fields: map[string]any{"priority": 2}},
			}
			public := workflow.RelationSpec{To: ref(ends.public), Kind: relation}
			entries[1].Links = []workflow.RelationSpec{
				{To: public.To, Kind: relation, Properties: note(publicNote)},
				{To: ref(ends.private), Kind: relation, Properties: note(privateNote)},
			}
			parent := ref(ends.parent)
			entries[1].Parent = &parent
			if relation == "blocks" {
				entries[0].Links, entries[2].Links = []workflow.RelationSpec{public}, []workflow.RelationSpec{public}
			}
			items := invoke(key, typ+"-candidates", entries)
			providerMembers += len(items)
			return pointListIDs{items[0].ID, items[1].ID, items[2].ID}, items[1].RunID
		}
		providerReady, readyRun = seedCandidates(23, "issue", "related", providerEndpoints)
		gateEndpoints = pointListEndpoints{providerEndpoints.parent, ordinary.public, ordinary.private}
		providerGates, gateRun = seedCandidates(24, ontology.GateType, "blocks", gateEndpoints)
		return len(ids) + providerMembers, 2
	}, func(source *ontology.Source) {
		gate := source.Base.Types["issue"]
		gate.Name = "Gate"
		source.Base.Types[ontology.GateType] = gate
		issue := source.Base.Workflows[gate.Workflow]
		team := source.Base.Types["team"]
		team.Workflow = "team"
		source.Base.Types["team"] = team
		source.Base.Workflows[team.Workflow] = issue
		issue.Transitions = []ontology.Rule{{From: []string{issue.Initial}, To: issue.Slots[ontology.Claim]}}
		issue.ReadyOrder = []ontology.SortField{{Field: "fields.priority", Direction: "asc"}}
		source.Base.Workflows[gate.Workflow] = issue
		membership := source.Base.ScopeRelations["assigned"]
		membership.SourceTypes = append(membership.SourceTypes, ontology.GateType)
		source.Base.ScopeRelations["assigned"] = membership
	})

	head := model.Natural64(proof.Commitment.Revision)
	incarnation := proof.Commitment.Pins.Incarnation
	denied := map[string]bool{}
	locator := service.StaticOntologySource(ref("ontology/test"))
	rt, err := composition.Open(ctx, composition.Config{
		Driver: "sqlite", DSN: path, Project: project,
		Ontology: &composition.OntologyConfig{Source: locator},
		NodeReadAccess: func(_ context.Context, actor model.PrincipalRef, current driver.Reader, target model.Ref) error {
			snapshot := current.Snapshot()
			if actor.ID != by.ID || snapshot.At == nil || *snapshot.At != head || snapshot.Incarnation != incarnation {
				return fmt.Errorf("point authority got %v at %v, want %s at %s/%s", actor, snapshot, by.ID, incarnation, head)
			}
			if denied[target.ID] {
				return &model.Error{Data: model.ErrorData{Code: "forbidden"}}
			}
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close(ctx)
	scoped, err := client.NewScoped(inprocess.New(rt.RPC), model.ScopeSelector{Type: "group", ID: "scope-now"}, "public-lists")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := scoped.Call(caller, "node.capabilities", nil, ""); err != nil {
		t.Fatalf("marked catalog: %v", err)
	}

	reset := func(ids pointListIDs, endpoints pointListEndpoints) {
		clear(denied)
		denied[ids.denied], denied[endpoints.private] = true, true
	}
	selection := func(ids pointListIDs) map[string]any {
		return map[string]any{
			"limit": 1,
			"filter": map[string]any{"resources": []model.NodeRef{
				model.NodeRefByID(ids.denied), model.NodeRefByID(ids.visible), model.NodeRefByID(ids.tail),
			}},
		}
	}
	call := func(t *testing.T, method string, params map[string]any) (pointListPage, json.RawMessage) {
		t.Helper()
		reply, err := scoped.Call(caller, method, params, "")
		var page pointListPage
		if err != nil || json.Unmarshal(reply.JSON, &page) != nil || page.Items == nil || page.AsOf.Incarnation != incarnation {
			t.Fatalf("%s: %s (%v)", method, reply.JSON, err)
		}
		for token, hidden := range denied {
			if hidden && bytes.Contains(reply.JSON, []byte(token)) {
				t.Fatalf("%s disclosed denied ID %q: %s", method, token, reply.JSON)
			}
		}
		if bytes.Contains(reply.JSON, []byte(privateNote)) {
			t.Fatalf("%s disclosed initially denied edge data: %s", method, reply.JSON)
		}
		if (denied[ordinary.public] || denied[providerEndpoints.public]) && bytes.Contains(reply.JSON, []byte(publicNote)) {
			t.Fatalf("%s disclosed revoked edge data: %s", method, reply.JSON)
		}
		return page, reply.JSON
	}
	withCursor := func(params map[string]any, cursor string) map[string]any {
		next := maps.Clone(params)
		next["cursor"] = cursor
		return next
	}
	checkCursorInvalid := func(t *testing.T, method string, params map[string]any, cursor string) {
		t.Helper()
		reply, err := scoped.Call(caller, method, withCursor(params, cursor), "")
		var refusal *wire.Error
		if !errors.As(err, &refusal) || refusal.Data.Code != "cursor_invalid" || len(reply.JSON) != 0 {
			t.Fatalf("%s continued after revocation: %s (%v)", method, reply.JSON, err)
		}
	}
	checkPage := func(t *testing.T, page pointListPage, cursor bool, ids ...string) {
		t.Helper()
		var actual []string
		for _, item := range page.Items {
			id := item.ID
			if item.Bead.ID != "" {
				id = item.Bead.ID
			}
			actual = append(actual, id)
		}
		if !slices.Equal(actual, ids) || (page.NextCursor != "") != cursor {
			t.Fatalf("got IDs %v with cursor=%t, want %v with cursor=%t", actual, page.NextCursor != "", ids, cursor)
		}
	}
	checkRelations := func(t *testing.T, bead pointListBead, endpoints pointListEndpoints, kind string, revoked bool) {
		t.Helper()
		wantParent := testJSON(t, endpoints.parent)
		if revoked {
			wantParent = []byte(`{"exists":true}`)
		}
		if !bytes.Equal(bead.Parent, wantParent) {
			t.Fatalf("parent of %s: %s, want %s", bead.ID, bead.Parent, wantParent)
		}
		var readable, projected int
		for _, link := range bead.Links {
			if link.To.ID == endpoints.public && link.Kind == kind && bytes.Equal(link.Properties["note"], testJSON(t, publicNote)) {
				readable++
			}
			if link.Kind == kind {
				projected++
			}
		}
		want := 1
		if revoked {
			want = 0
		}
		if readable != want || projected != want {
			t.Fatalf("links of %s: %+v, want %d readable %s relation(s)", bead.ID, bead.Links, want, kind)
		}
	}
	revokeEndpoints := func(endpoints pointListEndpoints) {
		denied[endpoints.parent], denied[endpoints.public] = true, true
	}

	// Only the run's point grant changes. Its readable item remains available
	// through each public projection, including the nested bead in a blocked row.
	for _, tc := range []struct {
		method string
		run    string
		item   string
		params map[string]any
	}{
		{"bead.get", readyRun, providerReady.tail, map[string]any{"id": model.NodeRefByID(providerReady.tail)}},
		{"bead.ready", readyRun, providerReady.visible, selection(providerReady)},
		{"bead.blocked", gateRun, providerGates.visible, map[string]any{"filter": map[string]any{"resources": []model.NodeRef{model.NodeRefByID(providerGates.visible)}}}},
		{"gate.list", gateRun, providerGates.visible, map[string]any{"limit": 1}},
	} {
		t.Run("RunVisibility/"+tc.method, func(t *testing.T) {
			clear(denied)
			denied[providerReady.denied], denied[providerGates.denied] = true, true
			if tc.run == "" {
				t.Fatal("seeded provider item has no run")
			}
			for _, visible := range []bool{true, false, true} {
				denied[tc.run] = !visible
				reply, err := scoped.Call(caller, tc.method, tc.params, "")
				var result struct {
					pointListPage
					Bead pointListBead
				}
				if err != nil || json.Unmarshal(reply.JSON, &result) != nil {
					t.Fatalf("%s: %s (%v)", tc.method, reply.JSON, err)
				}
				bead := result.Bead
				if tc.method != "bead.get" {
					if len(result.Items) != 1 {
						t.Fatalf("%s returned %d items, want one", tc.method, len(result.Items))
					}
					bead = result.Items[0].pointListBead
					if tc.method == "bead.blocked" {
						bead = result.Items[0].Bead
					}
				}
				if bead.ID != tc.item {
					t.Fatalf("expected readable item %q in %s", tc.item, reply.JSON)
				}
				if visible && (bead.WorkflowRunID == nil || *bead.WorkflowRunID != tc.run) {
					t.Fatalf("%s omitted readable run %q: %s", tc.method, tc.run, reply.JSON)
				}
				if !visible && (bead.WorkflowRunID != nil || bytes.Contains(reply.JSON, []byte(tc.run))) {
					t.Fatalf("%s disclosed denied run %q: %s", tc.method, tc.run, reply.JSON)
				}
			}
		})
	}

	t.Run("Ready/Provider", func(t *testing.T) {
		const method = "bead.ready"
		reset(providerReady, providerEndpoints)
		params := selection(providerReady)
		count := maps.Clone(params)
		count["countOnly"] = true
		checkCount := func(want int) {
			t.Helper()
			page, raw := call(t, method, count)
			checkPage(t, page, false)
			if page.Count == nil || *page.Count != want || page.AsOf.Revision != head {
				t.Fatalf("want Ready count %d at %s: %s", want, head, raw)
			}
		}
		first, _ := call(t, method, params)
		checkPage(t, first, true, providerReady.visible)
		checkRelations(t, first.Items[0].pointListBead, providerEndpoints, "related", false)
		last, _ := call(t, method, withCursor(params, first.NextCursor))
		checkPage(t, last, false, providerReady.tail)
		checkCount(2)

		revokeEndpoints(providerEndpoints)
		fresh, _ := call(t, method, params)
		checkPage(t, fresh, true, providerReady.visible)
		checkRelations(t, fresh.Items[0].pointListBead, providerEndpoints, "related", true)
		denied[providerReady.tail] = true
		checkCursorInvalid(t, method, params, first.NextCursor)
		checkCount(1)
		denied[providerReady.visible] = true
		empty, _ := call(t, method, params)
		checkPage(t, empty, false)
		checkCount(0)
		delete(denied, providerReady.denied)
		granted, _ := call(t, method, params)
		checkPage(t, granted, false, providerReady.denied)
	})
	for _, tc := range []struct {
		name     string
		selector map[string]any
	}{
		{"Revision", map[string]any{"revision": historical}},
		{"Instant", map[string]any{"instant": historicalInstant}},
	} {
		t.Run("History/"+tc.name, func(t *testing.T) {
			const method = "history.query"
			reset(retained, ordinary)
			params := selection(retained)
			params["asOf"] = tc.selector
			first, _ := call(t, method, params)
			checkPage(t, first, true, retained.visible)
			if first.AsOf.Revision != historical {
				t.Fatalf("history resolved to %s, want %s", first.AsOf.Revision, historical)
			}
			checkRelations(t, first.Items[0].pointListBead, ordinary, "related", false)
			last, _ := call(t, method, withCursor(params, first.NextCursor))
			checkPage(t, last, false, retained.tail)

			revokeEndpoints(ordinary)
			denied[retained.tail] = true
			last, _ = call(t, method, withCursor(params, first.NextCursor))
			checkPage(t, last, false)
			fresh, _ := call(t, method, params)
			checkPage(t, fresh, false, retained.visible)
			checkRelations(t, fresh.Items[0].pointListBead, ordinary, "related", true)
			denied[retained.visible] = true
			empty, _ := call(t, method, params)
			checkPage(t, empty, false)
			delete(denied, retained.denied)
			granted, _ := call(t, method, params)
			checkPage(t, granted, false, retained.denied)
		})
	}
	t.Run("Blocked/Mixed", func(t *testing.T) {
		const method = "bead.blocked"
		reset(providerGates, gateEndpoints)
		params := selection(providerGates)
		order := []string{providerGates.visible, providerGates.tail}
		slices.Sort(order)
		first, _ := call(t, method, params)
		checkPage(t, first, true, order[0])
		last, _ := call(t, method, withCursor(params, first.NextCursor))
		checkPage(t, last, false, order[1])
		checkReasons := func(page pointListPage, revoked bool) {
			t.Helper()
			item := page.Items[0]
			checkRelations(t, item.Bead, gateEndpoints, "blocks", revoked)
			var reasons []model.Ref
			hidden := 2
			if !revoked {
				reasons, hidden = []model.Ref{ref(gateEndpoints.public)}, 1
			}
			if item.BlockedBy == nil || !slices.Equal(item.BlockedBy, reasons) || item.BlockedByCount != 2 || item.HiddenBlockers != hidden {
				t.Fatalf("blocked reasons: %+v, want %v with %d hidden", item, reasons, hidden)
			}
		}
		if order[0] == providerGates.visible {
			checkReasons(first, false)
		} else {
			checkReasons(last, false)
		}

		revokeEndpoints(gateEndpoints)
		checkCursorInvalid(t, method, params, first.NextCursor)
		denied[providerGates.tail] = true
		fresh, _ := call(t, method, params)
		checkPage(t, fresh, false, providerGates.visible)
		checkReasons(fresh, true)
		denied[providerGates.visible] = true
		empty, _ := call(t, method, params)
		checkPage(t, empty, false)
		delete(denied, providerGates.denied)
		granted, _ := call(t, method, params)
		checkPage(t, granted, false, providerGates.denied)
	})
	t.Run("Gates/Provider", func(t *testing.T) {
		const method = "gate.list"
		reset(providerGates, gateEndpoints)
		limited := map[string]any{"limit": 1}
		all, _ := call(t, method, nil)
		checkPage(t, all, false, providerGates.visible, providerGates.tail)
		page, _ := call(t, method, limited)
		checkPage(t, page, false, providerGates.visible)
		gate := page.Items[0].pointListBead
		if gate.Kind != "workflow.item" || gate.Type != ontology.GateType {
			t.Fatalf("expected actual provider gate: %+v", gate)
		}
		checkRelations(t, gate, gateEndpoints, "blocks", false)

		revokeEndpoints(gateEndpoints)
		page, _ = call(t, method, limited)
		checkPage(t, page, false, providerGates.visible)
		checkRelations(t, page.Items[0].pointListBead, gateEndpoints, "blocks", true)
		denied[providerGates.visible] = true
		page, _ = call(t, method, limited)
		checkPage(t, page, false, providerGates.tail)
		denied[providerGates.tail] = true
		page, _ = call(t, method, limited)
		checkPage(t, page, false)
		delete(denied, providerGates.denied)
		page, _ = call(t, method, limited)
		checkPage(t, page, false, providerGates.denied)
	})
	t.Run("Gates/MovedProviderItem", func(t *testing.T) {
		current := model.ScopeSelector{Type: "group", ID: "scope-now"}
		selected := model.ScopeSelector{Type: "group", ID: "scope-old"}
		item := ref(providerGates.denied)
		editWorkflowFixtureMemberships(t, rt.Store, rt.Lease, []model.Ref{item}, []model.ScopeSelector{current}, selected, ontology.GateType)
		admission := rt.Service.ScopeSourceAdmission
		builder := ontologyops.NewCoverageBuilder(rt.Store, admission)
		editor, err := ontologyops.New(rt.Store, rt.Lease, ontologyops.Config{
			Source: locator, ScopeAdmission: admission, ValidatingPre: ontologyops.NoValidatingPre(),
			Coverage: builder, ProtectedApplier: pipeline.New(rt.Store, rt.Lease, pipeline.WithProtectedCoverage(builder)),
		})
		if err != nil {
			t.Fatal(err)
		}
		plan, err := editor.Plan(ctx, by, ontologyops.PlanRequest{Document: testJSON(t, base)})
		if err != nil || !plan.Changes.Ready {
			t.Fatalf("certify moved gate membership: %+v, %v", plan, err)
		}
		if _, err := editor.Apply(ctx, by, ontologyops.ApplyRequest{PlanDigest: plan.PlanDigest}, model.WriteMeta{IdempotencyKey: strings.Repeat("e", 32)}); err != nil {
			t.Fatal(err)
		}
		meta, err := rt.Store.Meta(ctx)
		if err != nil {
			t.Fatal(err)
		}
		head = meta.Head
		reader, err := rt.Store.Read(ctx, driver.View{Incarnation: incarnation})
		if err != nil {
			t.Fatal(err)
		}
		policy, err := scopemigration.PolicyAt(ctx, rt.Store, reader)
		if err != nil || policy == nil {
			reader.Close()
			t.Fatalf("read moved gate policy: %v", err)
		}
		partition, found, routeErr := policy.ProviderPartition(ctx, item.ID)
		member, memberErr := policy.Member(ctx, item.ID, &selected)
		reader.Close()
		if routeErr != nil || memberErr != nil || !found || partition != project || member.Scope != selected || member.Overlay != "Former" {
			t.Fatalf("gate did not move away from its provider partition: %q, %+v, %v / %v", partition, member, routeErr, memberErr)
		}
		check := func(t *testing.T, c *client.Client, want ...string) {
			t.Helper()
			reply, err := c.Call(caller, "gate.list", nil, "")
			var page pointListPage
			if err != nil || json.Unmarshal(reply.JSON, &page) != nil || page.Items == nil {
				t.Fatalf("list moved gate: %s, %v", reply.JSON, err)
			}
			checkPage(t, page, false, want...)
			if bytes.Contains(reply.JSON, []byte(project)) {
				t.Fatalf("gate list disclosed provider partition: %s", reply.JSON)
			}
		}
		t.Run("stock", func(t *testing.T) {
			c, err := client.NewScoped(inprocess.New(rt.RPC), selected, "")
			if err != nil {
				t.Fatal(err)
			}
			clear(denied)
			check(t, c, item.ID)
			denied[item.ID] = true
			check(t, c)
		})
		t.Run("guarded", func(t *testing.T) {
			ns := authz.Namespace{StoreID: string(meta.StoreID), Incarnation: incarnation, InstallationID: "fixed", Authority: ref("authority")}
			facts := authzfixed.Facts{Namespace: ns, NodeScopes: []authzfixed.NodeScope{{Ref: ref(selected.ID), Type: "team", InstallationID: ns.InstallationID}}}
			keys := authnapikey.New(authnapikey.Config{AuthorizationInstalled: func() bool { return true }})
			token, err := keys.Issue(by, time.Now().Add(time.Hour))
			if err != nil {
				t.Fatal(err)
			}
			app, err := authzrpc.New(ctx, authzrpc.Config{
				Store: rt.Store, Lease: rt.Lease, Namespace: ns, Provider: keys, Facts: authzrpc.StaticFacts{Facts: facts},
				Ontology: identityOntology(t, rt.Store), HistoricalOntology: locator,
				Workflow: openProvider(rt.Store, rt.Lease, incarnation),
			})
			if err != nil {
				t.Fatal(err)
			}
			// CP7 supplies scope-node Read. The test policy supplies the
			// additional provider Read used by native workflow reports.
			rules := &movedGateReadRules{RuleSet: app.Chain.Rules[0], scope: ref(selected.ID), allow: true}
			app.Chain.Rules[0] = rules
			c, err := client.NewScoped(authenticatedFixtureRPC{handler: app.Handler, token: token.Token}, selected, "")
			if err != nil {
				t.Fatal(err)
			}
			check(t, c, item.ID)

			// Keep scope-node Read and the project permit while excluding the gate.
			restricted := by
			restricted.Caveats = map[string]any{"refs": []model.Ref{ref(selected.ID)}}
			restrictedToken, err := keys.Issue(restricted, time.Now().Add(time.Hour))
			if err != nil {
				t.Fatal(err)
			}
			restrictedClient, err := client.NewScoped(authenticatedFixtureRPC{handler: app.Handler, token: restrictedToken.Token}, selected, "")
			if err != nil {
				t.Fatal(err)
			}
			check(t, restrictedClient)

			rules.allow = false
			check(t, c)
		})
	})
}

type movedGateReadRules struct {
	authz.RuleSet
	scope model.Ref
	allow bool
}

func (r *movedGateReadRules) Eval(ctx context.Context, facts authz.Slice, checks []authz.CheckRequest) ([]authz.Decision, error) {
	decisions, err := r.RuleSet.Eval(ctx, facts, checks)
	if err == nil && r.allow {
		for i, check := range checks {
			if check.Action == authz.Read && check.Method == "bead.get" && check.Resource == (authz.Resource{Kind: authz.Project, Ref: r.scope}) {
				decisions[i].Effect = authz.Allow
			}
		}
	}
	return decisions, err
}
