package scoperehearsal

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/buildbetter-app/plugs/internal/api/wire"
	"github.com/buildbetter-app/plugs/internal/client"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/pipeline"
	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/internal/server/pluginhost"
	"github.com/buildbetter-app/plugs/internal/server/rpc"
	"github.com/buildbetter-app/plugs/internal/server/transport/inprocess"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/buildbetter-app/plugs/plugins/workflow"
)

func reportClient(t *testing.T, svc *service.Service, incarnation, project string) *client.Client {
	t.Helper()
	registry, err := rpc.NewRegistry()
	if err != nil {
		t.Fatal(err)
	}
	if err := rpc.BindService(registry, svc); err != nil {
		t.Fatal(err)
	}
	server, err := rpc.NewForLease(t.Context(), registry, rpc.Config{Incarnation: incarnation, AuthMode: "authenticated"})
	if err != nil {
		t.Fatal(err)
	}
	var c *client.Client
	marked, err := server.ScopeSelectorsEnabled(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if marked && project != "" {
		c, err = client.NewScoped(inprocess.New(server), model.ScopeSelector{Type: "group", ID: "scope-now"}, "fixture")
	} else {
		c, err = client.New(inprocess.New(server), project, "fixture")
	}
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestMarkedBriefAndCyclePointAuthority(t *testing.T) {
	ctx := t.Context()
	by := model.PrincipalRef{Kind: "user", ID: "user:reports"}
	caller := rpc.WithPrincipal(ctx, by)
	const project, child, parent, neighbor = "Current", "task-1", "report-parent", "report-neighbor"
	ref := func(id string) model.Ref { return model.RefByID(id, "0") }
	meta := func(key string) model.WriteMeta {
		return model.WriteMeta{IdempotencyKey: strings.Repeat(key, 32), Project: project}
	}
	var issued workflow.InvokeResult
	checklist := []workflow.ChecklistItem{
		{Label: "first", Title: "First item", Type: "issue"},
		{Label: "second", Title: "Second item", Type: "issue"},
		{Label: "anchor", Title: "Mixed cycle anchor", Type: "issue"},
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
	var beforeCalls int
	path, proof, _ := migratedShadowWithSeed(t, 1, func(store driver.Store, lease driver.ActiveLease) (int, uint64) {
		ids := []string{parent, neighbor}
		writer := pipeline.New(store, lease, pipeline.WithOntology(service.NewOntology(nil)), pipeline.WithIDGenerator(func() (string, error) {
			if len(ids) == 0 {
				return "", errors.New("unexpected fixture ID allocation")
			}
			id := ids[0]
			ids = ids[1:]
			return id, nil
		}))
		legacy := service.New(store, lease, writer, service.WithNodeReferenceAccess("", func(context.Context, model.PrincipalRef, driver.Reader, model.Ref) error {
			beforeCalls++
			return &model.Error{Data: model.ErrorData{Code: "forbidden"}}
		}))
		if _, err := legacy.Claim(ctx, by, service.ClaimRequest{ID: ref(child)}, meta("1")); err != nil {
			t.Fatal(err)
		}
		create := func(id string) model.Op {
			return model.Op{Kind: model.OpCreate, Create: &model.CreateOp{Type: "issue", Project: project, Fields: map[string]any{"title": id}}}
		}
		if _, err := writer.Apply(ctx, by, model.ChangeSet{Ops: []model.Op{create(parent), create(neighbor)}}, meta("2")); err != nil {
			t.Fatal(err)
		}
		link := func(from, to, kind, note string) model.Op {
			op := &model.LinkOp{From: ref(from), To: ref(to), LinkKind: kind}
			if note != "" {
				op.Properties = model.LinkProperties{"note": testJSON(t, note)}
			}
			return model.Op{Kind: model.OpLink, Link: op}
		}
		ops := []model.Op{link(child, parent, "parent-child", "parent detail"), link(child, neighbor, "related", "neighbor detail"), link(parent, neighbor, "blocks", ""), link(neighbor, parent, "tracks", "")}
		if _, err := writer.Apply(ctx, by, model.ChangeSet{Ops: ops}, meta("3")); err != nil {
			t.Fatal(err)
		}
		memory := service.New(store, lease, pipeline.New(store, lease))
		for _, seed := range []struct{ key, token string }{{"allowed-memory", "4"}, {"denied-memory", "5"}} {
			if _, err := memory.MemorySave(ctx, by, service.MemorySaveRequest{Key: seed.key, Content: seed.key}, meta(seed.token)); err != nil {
				t.Fatal(err)
			}
		}
		head, err := store.Meta(ctx)
		if err != nil {
			t.Fatal(err)
		}
		old := reportClient(t, legacy, head.Incarnation, project)
		got, err := old.Call(caller, "bead.cycles", map[string]any{"includeTracks": true}, "")
		if err != nil || !bytes.Contains(got.JSON, []byte(parent)) || !bytes.Contains(got.JSON, []byte(neighbor)) {
			t.Fatalf("unmarked ordinary cycle: %s %v", got.JSON, err)
		}
		got, err = old.Call(caller, "agent.brief", nil, "")
		if err != nil || !bytes.Contains(got.JSON, []byte("parent detail")) || !bytes.Contains(got.JSON, []byte("neighbor detail")) || beforeCalls != 0 {
			t.Fatalf("unmarked claim projection: %s calls=%d err=%v", got.JSON, beforeCalls, err)
		}
		// Issue before migration so the installed certificate includes the
		// operational checkpoint used by the marked Ready read.
		provider := openProvider(store, lease, head.Incarnation)
		issued, err = provider.Invoke(ctx, by, workflow.InvokeRequest{Template: "reports", Project: project, Mode: "ephemeral", Checklist: checklist}, meta("6"))
		if err != nil || len(issued.Items) != len(checklist) {
			t.Fatalf("workflow items: %+v %v", issued, err)
		}
		return 5, 5
	}, func(source *ontology.Source) {
		workflow := source.Base.Workflows["issue"]
		workflow.Transitions = []ontology.Rule{{From: []string{"todo"}, To: "in_progress"}}
		source.Base.Workflows["issue"] = workflow
	})
	store := openSQLite(t, path)
	defer store.Close()
	lease, err := store.Lease(ctx, "marked-reports", driver.LeaseTTL)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Release(ctx)
	installed := identityOntology(t, store)
	provider := openProvider(store, lease, proof.Commitment.Pins.Incarnation)
	denied := map[string]bool{}
	checks := map[string]int{}
	var unavailable string
	svc := service.New(store, lease, pipeline.New(store, lease), service.WithOntology(installed), service.WithWorkflow(provider),
		service.WithWorkflowOntologySource(service.StaticOntologySource(ref("ontology/test")), false),
		service.WithReadPolicyGeneration(func(context.Context) (uint64, error) { return 0, nil }),
		service.WithMemoryReadAuthorizer(service.MemoryReadAuthorizerFunc(func(_ context.Context, who model.PrincipalRef, memory service.Memory) (bool, error) {
			return who.ID == by.ID && memory.Key != "denied-memory", nil
		})),
		service.WithNodeWriteReferenceAccess(func(_ context.Context, who model.PrincipalRef, current driver.Reader, target model.Ref, method string) error {
			if who.ID == by.ID && current.Snapshot().At != nil && method == "bead.link" &&
				(target.ID == issued.Items[0].ID || target.ID == issued.Items[1].ID) {
				return nil
			}
			return &model.Error{Data: model.ErrorData{Code: "forbidden"}}
		}),
		service.WithNodeReferenceAccess("", func(_ context.Context, who model.PrincipalRef, current driver.Reader, target model.Ref) error {
			checks[target.ID]++
			if who.ID != by.ID || current.Snapshot().At == nil {
				return errors.New("point policy received an unbound principal or snapshot")
			}
			if target.ID == unavailable {
				return &model.Error{Data: model.ErrorData{Code: "authz_unavailable"}}
			}
			if denied[target.ID] {
				return &model.Error{Data: model.ErrorData{Code: "forbidden"}}
			}
			return nil
		}))
	global := reportClient(t, svc, proof.Commitment.Pins.Incarnation, "")
	scoped := reportClient(t, svc, proof.Commitment.Pins.Incarnation, project)
	first, second := issued.Items[0].ID, issued.Items[1].ID
	t.Run("BriefClaimsAndSections", func(t *testing.T) {
		for _, stage := range []string{"readable", "parent_revoked", "neighbor_revoked", "claim_owner_revoked"} {
			denied[parent] = stage == "parent_revoked"
			denied[neighbor] = stage == "neighbor_revoked"
			denied[child] = stage == "claim_owner_revoked"
			got, err := global.Call(caller, "agent.brief", nil, "")
			if err != nil {
				t.Fatal(err)
			}
			var out struct {
				WhoAmI struct {
					Principal      model.PrincipalRef
					DefaultProject string
				}
				Claims []struct {
					ID     string
					Parent any
					Links  []struct {
						To         model.Ref
						Properties map[string]any
					}
				}
				ReadyTop, RecentChanges      []json.RawMessage
				OntologySummary, Conventions map[string]any
				Memories                     []service.Memory
			}
			if err := json.Unmarshal(got.JSON, &out); err != nil || out.WhoAmI.Principal.ID != by.ID || out.WhoAmI.DefaultProject != "" || out.Claims == nil ||
				out.ReadyTop == nil || len(out.ReadyTop) != 0 || out.RecentChanges == nil || len(out.RecentChanges) != 0 ||
				out.OntologySummary == nil || len(out.OntologySummary) != 0 || out.Conventions == nil || len(out.Conventions) != 0 ||
				len(out.Memories) != 1 || out.Memories[0].Content != "allowed-memory" || bytes.Contains(got.JSON, []byte("denied-memory")) {
				t.Fatalf("%s brief sections: %s (%v)", stage, got.JSON, err)
			}
			if denied[child] {
				if len(out.Claims) != 0 || bytes.Contains(got.JSON, []byte(child)) || bytes.Contains(got.JSON, []byte("neighbor detail")) {
					t.Fatalf("revoked claim owner leaked: %s", got.JSON)
				}
				continue
			}
			if len(out.Claims) != 1 || out.Claims[0].ID != child {
				t.Fatalf("readable claim missing: %s", got.JSON)
			}
			props := map[string]any{}
			for _, link := range out.Claims[0].Links {
				props[link.To.ID] = link.Properties["note"]
			}
			if denied[neighbor] {
				if bytes.Contains(got.JSON, []byte(neighbor)) || bytes.Contains(got.JSON, []byte("neighbor detail")) {
					t.Fatalf("revoked neighbor or property leaked: %s", got.JSON)
				}
			} else if props[neighbor] != "neighbor detail" {
				t.Fatalf("readable endpoint lost its property: %s", got.JSON)
			}
			if denied[parent] {
				if !reflect.DeepEqual(out.Claims[0].Parent, map[string]any{"exists": true}) || bytes.Contains(got.JSON, []byte(parent)) || bytes.Contains(got.JSON, []byte("parent detail")) {
					t.Fatalf("revoked parent or property leaked: %s", got.JSON)
				}
			} else if out.Claims[0].Parent != parent || props[parent] != "parent detail" {
				t.Fatalf("readable parent or property missing: %s", got.JSON)
			}
		}
		clear(denied)
		for _, id := range []string{child, parent, neighbor} {
			unavailable = id
			got, err := global.Call(caller, "agent.brief", nil, "")
			var refusal *wire.Error
			if !errors.As(err, &refusal) || refusal.Data.Code != "authz_unavailable" || len(got.JSON) != 0 {
				t.Fatalf("unavailable brief policy for %s: %s %v", id, got.JSON, err)
			}
		}
		unavailable = ""
		for _, revoke := range []bool{false, true} {
			denied[second] = revoke
			got, err := scoped.Call(caller, "agent.brief", nil, "")
			var out struct{ ReadyTop []struct{ ID string } }
			if err != nil || json.Unmarshal(got.JSON, &out) != nil {
				t.Fatalf("scoped brief: %s %#v", got.JSON, err)
			}
			ids := []string{}
			for _, b := range out.ReadyTop {
				ids = append(ids, b.ID)
			}
			if !slices.Contains(ids, first) || slices.Contains(ids, second) == revoke {
				t.Fatalf("ready section ignored current point policy: %s", got.JSON)
			}
		}
		clear(denied)
	})
	// Each report below has at most one anchored two-member cycle. Check the
	// exact member IDs, redacted positions and counts, including total denial.
	checkCycle := func(t *testing.T, visible ...string) {
		t.Helper()
		got, err := scoped.Call(caller, "bead.cycles", map[string]any{"includeTracks": true, "includeEphemeral": true}, "")
		var out service.CyclesResult
		if err != nil || json.Unmarshal(got.JSON, &out) != nil || out.Truncated {
			t.Fatalf("cycle report for %v: %s %v", visible, got.JSON, err)
		}
		if len(visible) == 0 {
			if len(out.Items) != 0 || !out.CycleCount.IsZero() {
				t.Fatalf("hidden cycle disclosed: %s", got.JSON)
			}
			return
		}
		if len(out.Items) != 1 || out.CycleCount.String() != "1" {
			t.Fatalf("expected one anchored cycle, got %s", got.JSON)
		}
		cycle := out.Items[0]
		wantHidden := 2 - len(visible)
		if len(cycle.Path) != 2 || cycle.MemberCount.String() != "2" || cycle.Partial != (wantHidden != 0) || cycle.UnreadableCount != model.Natural64(uint64(wantHidden)) {
			t.Fatalf("cycle counts for %v: %s", visible, got.JSON)
		}
		var ids []string
		for _, member := range cycle.Path {
			switch {
			case member.Ref != nil && !member.Unreadable:
				ids = append(ids, member.Ref.ID)
			case member.Ref == nil && member.Unreadable:
			default:
				t.Fatalf("invalid cycle member: %s", got.JSON)
			}
		}
		slices.Sort(ids)
		slices.Sort(visible)
		if !slices.Equal(ids, visible) {
			t.Fatalf("cycle member IDs %v, want %v", ids, visible)
		}
	}
	t.Run("OrdinaryAndWorkflowCycles", func(t *testing.T) {
		clear(denied)
		for _, item := range []struct{ from, to, kind, key string }{{first, second, "blocks", "7"}, {second, first, "tracks", "8"}} {
			_, err := scoped.Call(caller, "bead.link", map[string]any{"from": model.NodeRefByID(item.from), "to": model.NodeRefByID(item.to), "kind": item.kind}, strings.Repeat(item.key, 32))
			if err != nil {
				t.Fatal(err)
			}
		}
		clear(checks)
		params := map[string]any{"includeTracks": true}
		// The ordinary cycle is anchored by certified scope membership, and
		// both hydrated members still need current point decisions.
		got, err := scoped.Call(caller, "bead.cycles", params, "")
		var result service.CyclesResult
		if err != nil || json.Unmarshal(got.JSON, &result) != nil || result.CycleCount != "1" || len(result.Items) != 1 || checks[parent] == 0 || checks[neighbor] == 0 {
			t.Fatalf("marked ordinary graph: %s checks=%v err=%v", got.JSON, checks, err)
		}
		unavailable = parent
		got, err = scoped.Call(caller, "bead.cycles", params, "")
		var refusal *wire.Error
		if !errors.As(err, &refusal) || refusal.Data.Code != "authz_unavailable" || len(got.JSON) != 0 {
			t.Fatalf("unavailable ordinary policy: %s %v", got.JSON, err)
		}
		unavailable = ""
		// Hide the ordinary cycle when checking the separate workflow cycle.
		denied[parent], denied[neighbor] = true, true
		for _, stage := range []string{"readable", "partial", "wholly_hidden"} {
			denied[second], denied[first] = stage != "readable", stage == "wholly_hidden"
			point, err := scoped.Call(caller, "bead.get", map[string]any{"id": model.NodeRefByID(second)}, "")
			if denied[second] {
				var refusal *wire.Error
				if !errors.As(err, &refusal) || refusal.Data.Code != "not_found" {
					t.Fatalf("%s point read for revoked member: %s %v", stage, point.JSON, err)
				}
			} else if err != nil || !bytes.Contains(point.JSON, []byte(second)) {
				t.Fatalf("visible member missing from point read: %s %v", point.JSON, err)
			}
			switch stage {
			case "readable":
				checkCycle(t, first, second)
			case "partial":
				checkCycle(t, first)
			case "wholly_hidden":
				checkCycle(t)
			}
		}
	})
	t.Run("MixedCycleProjectsOrdinaryMember", func(t *testing.T) {
		// The provider owns both directions of a relation with a workflow
		// endpoint. Seed its checkpoint with a loop across the two planes.
		anchor := issued.Items[2].ID
		for _, link := range []struct{ from, to, kind, key string }{{anchor, child, "blocks", "9"}, {child, anchor, "tracks", "a"}} {
			if _, err := provider.Link(ctx, by, workflow.LinkRequest{From: ref(link.from), To: ref(link.to), Kind: link.kind}, meta(link.key)); err != nil {
				t.Fatal(err)
			}
		}
		clear(denied)
		denied[first], denied[second] = true, true
		denied[parent], denied[neighbor] = true, true
		checkCycle(t, anchor, child)
		denied[child] = true
		checkCycle(t, anchor)
		denied[child], denied[anchor] = false, true
		checkCycle(t, child)
		denied[child] = true
		checkCycle(t)
	})
}
