package scoperehearsal

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/api/wire"
	"github.com/buildbetter-app/plugs/internal/client"
	"github.com/buildbetter-app/plugs/internal/core/authz"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/pipeline"
	"github.com/buildbetter-app/plugs/internal/core/port"
	"github.com/buildbetter-app/plugs/internal/core/scopemigration"
	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/internal/plugins/authnapikey"
	"github.com/buildbetter-app/plugs/internal/plugins/authzfixed"
	"github.com/buildbetter-app/plugs/internal/server/authzrpc"
	"github.com/buildbetter-app/plugs/internal/server/pluginhost"
	"github.com/buildbetter-app/plugs/internal/server/rpc"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/buildbetter-app/plugs/plugins/workflow"
)

const (
	invokeMethod  = "x.workflow.invoke"
	promoteMethod = "x.workflow.run.promote"
	demoteMethod  = "x.workflow.run.demote"
	moveTitle     = "Synthetic workflow item"
	edgeNote      = "Synthetic edge property"
)

// The marked fixture supplies the legacy project partition at the trusted
// provider boundary. Marked bead bodies have no legacy project member, which
// the stock service's lifecycle adapters still require. The provider CAS and
// the joint core/checkpoint publications use the real marked SQLite store.
type workflowReadbackFixture struct {
	*service.Service
	t        *testing.T
	provider *workflow.Provider
	writer   *pipeline.Writer
	store    driver.Store
}

func (f workflowReadbackFixture) WorkflowInvoke(ctx context.Context, by model.PrincipalRef, req workflow.InvokeRequest, meta model.WriteMeta) (workflow.InvokeResult, error) {
	if meta.DryRun || req.Mode != "ephemeral" {
		return f.Service.WorkflowInvoke(ctx, by, req, meta)
	}
	meta.Project = req.Project
	return f.provider.Invoke(ctx, by, req, meta)
}

func (f workflowReadbackFixture) WorkflowPromote(ctx context.Context, by model.PrincipalRef, req workflow.PromoteRequest, meta model.WriteMeta) (workflow.PromoteResult, error) {
	return f.provider.PromoteAtomic(ctx, by, req, meta, func(item workflow.ItemView, _ workflow.PromoteResult, state workflow.PreparedState) error {
		ops := []model.Op{{Kind: model.OpPatch, Patch: &model.PatchOp{Target: req.Target, Name: item.Title, Fields: map[string]any{}}}}
		return f.publish(ctx, by, meta, ops, state)
	})
}

func (f workflowReadbackFixture) WorkflowDemote(ctx context.Context, by model.PrincipalRef, req workflow.DemoteRequest, meta model.WriteMeta) (workflow.DemoteResult, error) {
	var ops []model.Op
	return f.provider.DemoteAtomic(ctx, by, req, meta, func() (workflow.DemoteRequest, error) {
		reader, err := service.ReadAsOf(ctx, f.store, nil)
		if err != nil {
			return req, err
		}
		defer reader.Close()
		rows, err := reader.Get(ctx, []model.Ref{req.Source})
		if err != nil || len(rows) != 1 {
			return req, errors.New("missing synthetic demotion source")
		}
		doc, err := pipeline.DecodeDocument(rows[0].Body)
		if err != nil {
			return req, err
		}
		image := req
		image.Project, image.Type, image.Title, image.Parent = meta.Project, doc.Type, doc.Name, doc.Parent
		for _, link := range doc.Links {
			image.Links = append(image.Links, workflow.RelationSpec{To: link.To, Kind: link.Kind, Properties: link.Properties})
			ops = append(ops, model.Op{Kind: model.OpUnlink, Link: &model.LinkOp{From: req.Source, To: link.To, LinkKind: link.Kind}})
		}
		ops = append(ops, model.Op{Kind: model.OpDelete, Delete: &model.DeleteOp{Target: req.Source}})
		return image, nil
	}, func(_ workflow.DemoteResult, state workflow.PreparedState) error {
		return f.publish(ctx, by, meta, ops, state)
	})
}

func (f workflowReadbackFixture) publish(ctx context.Context, by model.PrincipalRef, meta model.WriteMeta, ops []model.Op, state workflow.PreparedState) error {
	checkpoint, err := state.Checkpoint(ctx)
	if err != nil {
		return err
	}
	_, err = f.writer.ApplyWorkflowMove(ctx, by, model.ChangeSet{Ops: ops}, meta, checkpoint, nil)
	if err != nil {
		f.t.Logf("fixture publication: %v", err)
	}
	return err
}

func TestWorkflowReadbackUsesPostPublicationAuthority(t *testing.T) {
	for _, marked := range []bool{false, true} {
		name := "Unmarked"
		if marked {
			name = "Marked"
		}
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			owner := model.PrincipalRef{Kind: "user", ID: "user:workflow-readback"}
			ctx = rpc.WithPrincipal(ctx, owner)
			const project = "Current"
			path := filepath.Join(t.TempDir(), "legacy.sqlite")
			workType := "issue"
			if marked {
				workType = "work"
				path, _, _ = migratedShadow(t, 1, func(source *ontology.Source) {
					work := source.Base.Types["issue"]
					work.Name = "Work"
					source.Base.Types[workType] = work
				})
			}
			store := openSQLite(t, path)
			defer store.Close()
			lease, err := store.Lease(ctx, "workflow-readback", driver.LeaseTTL)
			if err != nil {
				t.Fatal(err)
			}
			defer lease.Release(ctx)
			head, err := store.Meta(ctx)
			if err != nil {
				t.Fatal(err)
			}
			runtime := service.NewOntology(nil)
			if marked {
				runtime = identityOntology(t, store)
			}
			writer := pipeline.New(store, lease, append(service.NodeIdentityOptions(store, nil), pipeline.WithOntology(runtime))...)
			var target model.Ref
			var denyMovedTarget, sawMovedTarget, denyItems bool
			var reads int
			checked := map[string]int{}
			denied, unavailable := map[string]bool{}, map[string]bool{}
			provider := openWorkflowProvider(t, store, lease)
			if marked {
				checkpoints, err := driver.RequireWorkflowCheckpointStore(store, lease)
				if err != nil {
					t.Fatal(err)
				}
				state, err := pluginhost.NewWorkflowRuntimeState(checkpoints, lease)
				if err != nil {
					t.Fatal(err)
				}
				provider, err = workflow.New(state)
				if err != nil {
					t.Fatal(err)
				}
				provider.WithIdentity(workflow.Alias, "default", head.Incarnation)
			}
			domain := service.New(store, lease, writer, service.WithOntology(runtime), service.WithWorkflow(provider),
				service.WithNodeReferenceAccess("", func(ctx context.Context, by model.PrincipalRef, current driver.Reader, ref model.Ref) error {
					reads++
					checked[ref.ID]++
					if by.ID != owner.ID || current.Snapshot().At == nil {
						return errors.New("readback policy received an unbound principal or snapshot")
					}
					if denyMovedTarget && ref.ID == target.ID {
						rows, err := current.Get(ctx, []model.Ref{target})
						if err == nil && len(rows) == 1 && bytes.Contains(rows[0].Body, []byte(moveTitle)) {
							sawMovedTarget = true
							return &model.Error{Data: model.ErrorData{Code: "forbidden"}}
						}
					}
					if unavailable[ref.ID] {
						return &model.Error{Data: model.ErrorData{Code: "authz_unavailable"}}
					}
					if denied[ref.ID] || denyItems && strings.HasPrefix(ref.ID, workflow.ItemPrefix) {
						return &model.Error{Data: model.ErrorData{Code: "forbidden"}}
					}
					return nil
				}))
			registry, err := rpc.NewRegistry()
			if err != nil {
				t.Fatal(err)
			}
			var bound rpc.Service = domain
			if marked {
				verifier := scopemigration.NewIdentityVerifier(store)
				creationRevision := func(ctx context.Context, r port.SnapshotReader) (model.Revision, error) {
					epoch, err := verifier.Epoch(ctx, r)
					if epoch == nil {
						return "0", err
					}
					return model.Natural64(epoch.Revision), err
				}
				// The fixture's moves exercise the checkpoint publication primitive
				// with unscoped work nodes and a fixed test title convention.
				moveWriter := pipeline.New(store, lease, pipeline.WithOntology(runtime), pipeline.WithCreationRevision(creationRevision),
					pipeline.WithIdentityEpoch(func(ctx context.Context, r port.SnapshotReader) (bool, error) {
						revision, err := creationRevision(ctx, r)
						return !revision.IsZero(), err
					}), pipeline.WithNameEditPolicy(func(context.Context, port.SnapshotReader, []pipeline.NameEdit) error { return nil }))
				bound = workflowReadbackFixture{domain, t, provider, moveWriter, store}
			}
			if err := rpc.BindService(registry, bound); err != nil {
				t.Fatal(err)
			}
			server, err := rpc.NewForLease(ctx, registry, rpc.Config{Incarnation: head.Incarnation, AuthMode: "authenticated", DefaultProject: project})
			if err != nil {
				t.Fatal(err)
			}
			catalog, err := wire.DefaultCatalog()
			if marked {
				catalog, err = wire.NodeCatalog()
			}
			if err != nil {
				t.Fatal(err)
			}
			call := func(method, key string, params, meta map[string]any) (json.RawMessage, *wire.Error) {
				t.Helper()
				meta["project"], meta["idempotencyKey"] = project, strings.Repeat(key, 32)
				params["_meta"] = meta
				request := testJSON(t, map[string]any{"jsonrpc": "2.0", "id": "synthetic", "method": method, "params": params})
				var out struct {
					Result json.RawMessage
					Error  *wire.Error
				}
				if err := json.Unmarshal(server.Dispatch(ctx, request), &out); err != nil {
					t.Fatal(err)
				}
				return out.Result, out.Error
			}
			success := func(method, key string, params map[string]any) json.RawMessage {
				t.Helper()
				out, refusal := call(method, key, params, map[string]any{})
				desc, _ := catalog.Descriptor(method)
				if refusal != nil {
					t.Fatalf("%s refusal=%+v", method, refusal.Data)
				}
				if err := catalog.ValidateResult(desc, out); err != nil {
					t.Fatalf("%s result=%s refusal=%+v contract=%v", method, out, refusal, err)
				}
				return out
			}
			create := func(key, title string, parent *model.Ref) model.Ref {
				t.Helper()
				v, err := domain.Create(ctx, owner, service.CreateRequest{Type: workType, Parent: parent, Fields: map[string]any{"title": title}}, model.WriteMeta{Project: project, IdempotencyKey: strings.Repeat(key, 32)})
				if err != nil || len(v.Results) != 1 {
					t.Fatalf("create %s: %+v %v", title, v, err)
				}
				return v.Results[0].Ref
			}
			parent, neighbor := create("1", "Readback parent", nil), create("2", "Readback neighbor", nil)
			if marked {
				target = create("3", "Readback target", &parent)
				link := model.Op{Kind: model.OpLink, Link: &model.LinkOp{From: target, To: neighbor, LinkKind: "related", Properties: model.LinkProperties{"note": testJSON(t, edgeNote)}}}
				if _, err := writer.Apply(ctx, owner, model.ChangeSet{Ops: []model.Op{link}}, model.WriteMeta{Project: project, Method: "tx.apply", IdempotencyKey: strings.Repeat("8", 32)}); err != nil {
					t.Fatal(err)
				}
			} else {
				target = create("3", "Readback target", nil)
			}
			checkpoint := func() driver.Checkpoint {
				t.Helper()
				cp, err := store.(driver.CheckpointStore).LoadCheckpoint(ctx, driver.SourcePlaneWorkflowNamespaceV1)
				if err != nil {
					t.Fatal(err)
				}
				return cp
			}
			stable := func(before driver.Checkpoint, want, got json.RawMessage) {
				t.Helper()
				after := checkpoint()
				if !bytes.Equal(want, got) || before.Generation != after.Generation || !bytes.Equal(before.Payload, after.Payload) {
					t.Fatalf("readback changed with the same policy or rewrote its checkpoint: want=%s got=%s", want, got)
				}
			}
			contains := func(raw json.RawMessage, want bool, values ...string) {
				t.Helper()
				for _, value := range values {
					if value == "" || bytes.Contains(raw, []byte(value)) != want {
						t.Fatalf("containment of %q, want %t in %s", value, want, raw)
					}
				}
			}
			if marked {
				params := map[string]any{"template": "preview", "project": project, "mode": "permanent", "checklist": []workflow.ChecklistItem{{Label: "preview", Title: "Preview work", Type: workType}}}
				before, calls := checkpoint(), reads
				preview, refusal := call(invokeMethod, "9", params, map[string]any{"dryRun": true})
				if refusal != nil || reads != calls {
					t.Fatalf("permanent dry run: %s %+v, reads %d to %d", preview, refusal, calls, reads)
				}
				stable(before, json.RawMessage(`{"plane":"permanent","items":[]}`), preview)
			}
			invoke := map[string]any{"template": "readback", "project": project, "mode": "ephemeral", "checklist": []workflow.ChecklistItem{
				{Label: "moving", Title: moveTitle, Type: workType, Parent: &parent,
					Links:    []workflow.RelationSpec{{To: neighbor, Kind: "related", Properties: model.LinkProperties{"note": testJSON(t, edgeNote)}}},
					Metadata: map[string]any{"exact": json.Number("9007199254740993")}},
				{Label: "remaining", Title: "Remaining item", Type: workType},
			}}
			denied[parent.ID], unavailable[neighbor.ID] = true, true
			first := success(invokeMethod, "4", invoke)
			var invoked workflow.InvokeResult
			if err := json.Unmarshal(first, &invoked); err != nil || len(invoked.Items) != 2 || invoked.Run == nil {
				t.Fatalf("workflow invoke: %s %v, checked=%v", first, err, checked)
			}
			invokeCheckpoint := checkpoint()
			stable(invokeCheckpoint, first, success(invokeMethod, "4", invoke))
			contains(first, !marked, parent.ID, neighbor.ID, edgeNote)
			contains(invokeCheckpoint.Payload, true, parent.ID, neighbor.ID, edgeNote)
			contains(first, true, "9007199254740993", invoked.Items[0].ID, invoked.Run.ID)
			if marked {
				denied[invoked.Run.ID] = true
				projected := success(invokeMethod, "4", invoke)
				contains(projected, false, invoked.Run.ID, `"runId"`)
				contains(projected, true, invoked.Items[0].ID)
				denyItems = true
				stable(invokeCheckpoint, json.RawMessage(`{"plane":"ephemeral","items":[]}`), success(invokeMethod, "4", invoke))
				denyItems = false
			}
			clear(denied)
			clear(unavailable)
			granted := success(invokeMethod, "4", invoke)
			contains(granted, true, parent.ID, neighbor.ID, edgeNote, invoked.Run.ID)
			stable(invokeCheckpoint, granted, success(invokeMethod, "4", invoke))

			source := model.RefByID(invoked.Items[0].ID, "0")
			promote := map[string]any{"item": map[string]string{"id": source.ID}, "target": map[string]string{"id": target.ID}}
			denyMovedTarget = true
			first = success(promoteMethod, "5", promote)
			promoteCheckpoint := checkpoint()
			if marked {
				if !sawMovedTarget || string(first) != `{}` {
					t.Fatalf("promotion did not return redacted success under post-publication denial: %s", first)
				}
				stable(promoteCheckpoint, first, success(promoteMethod, "5", promote))
			} else {
				contains(first, true, source.ID, target.ID, edgeNote)
			}
			denyMovedTarget = false
			granted = success(promoteMethod, "5", promote)
			contains(granted, true, target.ID)
			contains(granted, !marked, source.ID, `"generation"`)
			stable(promoteCheckpoint, granted, success(promoteMethod, "5", promote))
			contains(promoteCheckpoint.Payload, true, source.ID, target.ID)

			demote := map[string]any{"source": map[string]string{"id": target.ID}, "template": "readback", "label": "moved"}
			first = success(demoteMethod, "6", demote)
			var demoted workflow.DemoteResult
			if err := json.Unmarshal(first, &demoted); err != nil || demoted.Item.ID == "" || demoted.Run.ID == "" {
				t.Fatalf("workflow demote: %s %v", first, err)
			}
			demoteCheckpoint := checkpoint()
			contains(first, true, parent.ID, neighbor.ID, edgeNote, moveTitle)
			stable(demoteCheckpoint, first, success(demoteMethod, "6", demote))
			unavailable[demoted.Item.ID] = true
			if marked {
				stable(demoteCheckpoint, json.RawMessage(`{}`), success(demoteMethod, "6", demote))
				delete(unavailable, demoted.Item.ID)
				denied[neighbor.ID], denied[parent.ID] = true, true
				redacted := success(demoteMethod, "6", demote)
				contains(redacted, true, demoted.Item.ID, demoted.Run.ID, moveTitle)
				contains(redacted, false, parent.ID, neighbor.ID, edgeNote)
				stable(demoteCheckpoint, redacted, success(demoteMethod, "6", demote))
			} else {
				stable(demoteCheckpoint, first, success(demoteMethod, "6", demote))
				if reads != 0 {
					t.Fatalf("stock workflow responses checked point policy %d times", reads)
				}
			}
			before := reads
			bad, refusal := call(invokeMethod, "7", invoke, map[string]any{"dryRun": true})
			if len(bad) != 0 || refusal == nil || refusal.Data.Code != "invalid_params" || reads != before {
				t.Fatalf("ephemeral dry run invoked readback policy: %s %+v, reads %d to %d", bad, refusal, before, reads)
			}
		})
	}
}

func TestMarkedWorkflowMovesRequireSeparateWriterAuthority(t *testing.T) {
	ctx := t.Context()
	const project = "Current"
	by := model.PrincipalRef{Kind: "agent", ID: "agent:workflow-worker", Sponsor: &model.PrincipalRef{Kind: "user", ID: "user:workflow-sponsor"}}
	var item model.Ref
	path, _, _ := migratedShadowWithSeed(t, 1, func(store driver.Store, lease driver.ActiveLease) (int, uint64) {
		provider := openWorkflowProvider(t, store, lease)
		result, err := provider.Invoke(ctx, by, workflow.InvokeRequest{
			Project: project, Mode: "ephemeral", Template: "move-boundary",
			Checklist: []workflow.ChecklistItem{{Label: "one", Title: moveTitle, Type: "issue"}},
		}, model.WriteMeta{Project: project, Method: invokeMethod, IdempotencyKey: strings.Repeat("1", 32)})
		if err != nil || len(result.Items) != 1 {
			t.Fatalf("seed workflow: %+v %v", result, err)
		}
		item = model.RefByID(result.Items[0].ID, "0")
		return 1, 0 // One additional membership at migration. The seed only writes a checkpoint.
	})
	store := openSQLite(t, path)
	defer store.Close()
	lease, err := store.Lease(ctx, "workflow-move-boundary", driver.LeaseTTL)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Release(ctx)
	meta, err := store.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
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
	provider.WithIdentity(workflow.Alias, "default", meta.Incarnation)
	ref := func(id string) model.Ref { return model.RefByID(id, "0") }
	target := ref("task-1")
	scope := model.ScopeSelector{Type: "group", ID: "scope-now"}
	ns := authz.Namespace{StoreID: string(meta.StoreID), Incarnation: meta.Incarnation, InstallationID: "fixed", Authority: ref("authority")}
	facts := authzfixed.Facts{
		Namespace:  ns,
		NodeScopes: []authzfixed.NodeScope{{Ref: ref(scope.ID), Type: "team", InstallationID: ns.InstallationID}},
		Grants: []authz.Grant{{
			Subject: authz.SubjectRef{Kind: "user", ID: by.Sponsor.ID},
			Scope:   authz.Scope{Kind: authz.NodeScope, Ref: ref(scope.ID)}, Role: "involved",
		}},
	}
	keys := authnapikey.New(authnapikey.Config{AuthorizationInstalled: func() bool { return true }})
	app, err := authzrpc.New(ctx, authzrpc.Config{
		Store: store, Lease: lease, Provider: keys, Facts: authzrpc.StaticFacts{Facts: facts}, Namespace: ns,
		DefaultProject: project, Ontology: identityOntology(t, store), Workflow: provider,
	})
	if err != nil {
		t.Fatal(err)
	}
	reader, err := service.ReadAsOf(ctx, store, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	policy, err := scopemigration.PolicyAt(ctx, store, reader)
	if err != nil || policy == nil {
		t.Fatalf("missing certified policy: %v", err)
	}
	rows, err := reader.Get(ctx, []model.Ref{target})
	if err != nil || len(rows) != 1 {
		t.Fatalf("read ordinary endpoint: %v", err)
	}
	doc, err := pipeline.DecodeDocument(rows[0].Body)
	if err != nil || doc.Project != "" || doc.Name == "" {
		t.Fatalf("expected a marked ordinary endpoint: %s %v", rows[0].Body, err)
	}
	for _, endpoint := range []model.Ref{target, item} {
		member, err := policy.Member(ctx, endpoint.ID, &scope)
		if err != nil || member.Scope != scope || member.Overlay != project {
			t.Fatalf("certified membership for %s: %+v %v", endpoint.ID, member, err)
		}
	}
	if partition, ok, err := policy.ProviderPartition(ctx, item.ID); err != nil || !ok || partition != project {
		t.Fatalf("provider partition for %s: %q %t %v", item.ID, partition, ok, err)
	}
	scoped := model.WithScope(ctx, scope)
	check := func(ctx context.Context, kind authz.ResourceKind, method string, resource model.Ref, want bool) {
		t.Helper()
		bound, err := app.Checker.BindAuthorization(ctx, reader, by, authz.Modify, kind, method)
		if err != nil {
			t.Fatal(err)
		}
		allowed, err := bound.Check(ctx, []model.Ref{resource})
		if err != nil || len(allowed) != 1 || allowed[0] != want {
			t.Fatalf("%s %s allowed=%v, want %t, error=%v", kind, method, allowed, want, err)
		}
	}
	check(scoped, authz.Project, "", ref(scope.ID), true)
	check(scoped, authz.Bead, "bead.update", target, true)
	check(scoped, authz.Bead, "bead.update", item, true)
	check(model.WithScope(ctx, model.ScopeSelector{Type: "group", ID: "scope-old"}), authz.Bead, "bead.update", target, false)
	// The Writer checks the actual move method on the ordinary endpoint.
	for _, method := range []string{promoteMethod, demoteMethod} {
		check(scoped, authz.Bead, method, target, false)
	}
	if err := reader.Close(); err != nil {
		t.Fatal(err)
	}
	checkpoint := func() driver.Checkpoint {
		t.Helper()
		cp, err := checkpoints.LoadCheckpoint(ctx, driver.SourcePlaneWorkflowNamespaceV1)
		if err != nil {
			t.Fatal(err)
		}
		return cp
	}
	issued, err := keys.Issue(by, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	rpcClient, err := client.New(authenticatedFixtureRPC{handler: app.Handler, token: issued.Token}, project, "fixture")
	if err != nil {
		t.Fatal(err)
	}
	before := checkpoint()
	address := func(ref model.Ref) map[string]string { return map[string]string{"id": ref.ID} }
	for _, move := range []struct {
		method, key string
		params      map[string]any
	}{
		{promoteMethod, "2", map[string]any{"item": address(item), "target": address(target)}},
		{demoteMethod, "3", map[string]any{"source": address(target), "template": "move-boundary", "label": "move"}},
	} {
		t.Run(move.method, func(t *testing.T) {
			_, err := rpcClient.Call(ctx, move.method, move.params, strings.Repeat(move.key, 32))
			var refusal *wire.Error
			if !errors.As(err, &refusal) || refusal.Data.Code != "forbidden" || refusal.Data.Hint != "workflow project is not authorized" {
				t.Fatalf("expected the production project authority refusal, got %v", err)
			}
			after, err := store.Meta(ctx)
			cp := checkpoint()
			if err != nil || after.Head != meta.Head || cp.Generation != before.Generation || !bytes.Equal(cp.Payload, before.Payload) {
				t.Fatalf("refused move changed the graph head or provider checkpoint: %v", err)
			}
		})
	}
	if _, err := rpcClient.Call(ctx, "bead.update", map[string]any{"id": address(target), "name": "Scoped update", "fields": map[string]any{}}, strings.Repeat("4", 32)); err != nil {
		t.Fatalf("the same grant must authorize the stock update: %v", err)
	}
	after, err := store.Meta(ctx)
	if err != nil || after.Head == meta.Head {
		t.Fatalf("scoped update did not publish: %v", err)
	}
}
