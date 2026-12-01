package scoperehearsal

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/api/wire"
	"github.com/buildbetter-app/plugs/internal/client"
	"github.com/buildbetter-app/plugs/internal/core/authz"
	coreevents "github.com/buildbetter-app/plugs/internal/core/events"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/ontologyops"
	"github.com/buildbetter-app/plugs/internal/core/pipeline"
	"github.com/buildbetter-app/plugs/internal/core/port"
	"github.com/buildbetter-app/plugs/internal/core/scopecoverage"
	"github.com/buildbetter-app/plugs/internal/core/scopemigration"
	"github.com/buildbetter-app/plugs/internal/core/scopeprojection"
	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/internal/plugins/authnapikey"
	"github.com/buildbetter-app/plugs/internal/plugins/authzfixed"
	"github.com/buildbetter-app/plugs/internal/server/authn"
	"github.com/buildbetter-app/plugs/internal/server/authzrpc"
	"github.com/buildbetter-app/plugs/internal/server/composition"
	servertsevents "github.com/buildbetter-app/plugs/internal/server/events"
	"github.com/buildbetter-app/plugs/internal/server/pluginhost"
	"github.com/buildbetter-app/plugs/internal/server/rpc"
	"github.com/buildbetter-app/plugs/internal/storage/conformance"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/buildbetter-app/plugs/internal/storage/sqlite"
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
	// The synthetic publisher intentionally exercises the unscoped move
	// primitive after the transport has selected its provider partition.
	meta.Scope = nil
	_, err = f.writer.ApplyWorkflowMove(model.WithoutScope(ctx), by, model.ChangeSet{Ops: ops}, meta, checkpoint, nil)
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
			var generation uint64
			var duringRead func(model.Ref)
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
				service.WithReadPolicyGeneration(func(context.Context) (uint64, error) { return generation, nil }),
				service.WithNodeReferenceAccess("", func(ctx context.Context, by model.PrincipalRef, current driver.Reader, ref model.Ref) error {
					reads++
					checked[ref.ID]++
					if duringRead != nil {
						duringRead(ref)
					}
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
				meta["idempotencyKey"] = strings.Repeat(key, 32)
				if marked {
					meta["scope"] = model.ScopeSelector{Type: "group", ID: "scope-now"}
					delete(params, "project")
				} else {
					meta["project"] = project
				}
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
				before, calls, scopeCalls := checkpoint(), reads, checked["scope-now"]
				preview, refusal := call(invokeMethod, "9", params, map[string]any{"dryRun": true})
				if refusal != nil || reads-calls != checked["scope-now"]-scopeCalls {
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
			generation++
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
				t.Run("host_revocation_during_replay", func(t *testing.T) {
					firstID, secondID := invoked.Items[0].ID, invoked.Items[1].ID
					var sawFirst, revoked bool
					duringRead = func(ref model.Ref) {
						if ref.ID == firstID {
							sawFirst = true
						}
						if ref.ID == secondID && sawFirst && !revoked {
							denied[firstID] = true
							generation++
							revoked = true
						}
					}
					defer func() {
						duringRead = nil
						delete(denied, firstID)
						generation++
					}()
					stable(invokeCheckpoint, json.RawMessage(`{"plane":"ephemeral","items":[]}`), success(invokeMethod, "4", invoke))
					if !revoked {
						t.Fatal("later workflow item never changed the earlier grant")
					}
					duringRead = nil
					replay := success(invokeMethod, "4", invoke)
					contains(replay, false, firstID)
					contains(replay, true, secondID)
					stable(invokeCheckpoint, replay, success(invokeMethod, "4", invoke))
				})
				generation++
				denied[invoked.Run.ID] = true
				projected := success(invokeMethod, "4", invoke)
				contains(projected, false, invoked.Run.ID, `"runId"`)
				contains(projected, true, invoked.Items[0].ID)
				generation++
				denyItems = true
				stable(invokeCheckpoint, json.RawMessage(`{"plane":"ephemeral","items":[]}`), success(invokeMethod, "4", invoke))
				generation++
				denyItems = false
			}
			generation++
			clear(denied)
			clear(unavailable)
			granted := success(invokeMethod, "4", invoke)
			contains(granted, true, parent.ID, neighbor.ID, edgeNote, invoked.Run.ID)
			stable(invokeCheckpoint, granted, success(invokeMethod, "4", invoke))

			source := model.RefByID(invoked.Items[0].ID, "0")
			promote := map[string]any{"item": map[string]string{"id": source.ID}, "target": map[string]string{"id": target.ID}}
			generation++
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
			generation++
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
			if marked && (demoted.Run.Project != "" || demoted.Item.Project != "" || bytes.Contains(first, []byte(`"project"`))) {
				t.Fatalf("typed demotion exposed the provider partition: %s", first)
			}
			stable(demoteCheckpoint, first, success(demoteMethod, "6", demote))
			generation++
			unavailable[demoted.Item.ID] = true
			if marked {
				stable(demoteCheckpoint, json.RawMessage(`{}`), success(demoteMethod, "6", demote))
				generation++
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

// The replacement enters Write while MutableFacts holds its mutex. Let the
// empty queue proceed only after it owns Head and that replacement has begun.
type queuePublicationStore struct {
	*sqlite.Store
	claimHead          chan struct{}
	replacementEntered chan struct{}
}

func (s *queuePublicationStore) Write(ctx context.Context, lease driver.ActiveLease) (driver.WriteTx, error) {
	if s.claimHead == nil {
		return s.Store.Write(ctx, lease)
	}
	if driver.PublicationMethod(ctx) != "bead.claimNext" {
		select {
		case <-s.replacementEntered:
		default:
			close(s.replacementEntered)
		}
		return s.Store.Write(ctx, lease)
	}
	tx, err := s.Store.Write(ctx, lease)
	if err != nil {
		return nil, err
	}
	return &queuePublicationTx{
		WriteTx: tx, EdgePropertyIndexReader: tx.(driver.EdgePropertyIndexReader),
		EdgePropertyInstallReader:  tx.(driver.EdgePropertyInstallReader),
		CheckpointInventoryGuardTx: tx.(driver.CheckpointInventoryGuardTx),
		claimHead:                  s.claimHead, replacementEntered: s.replacementEntered,
	}, nil
}

type queuePublicationTx struct {
	driver.WriteTx
	driver.EdgePropertyIndexReader
	driver.EdgePropertyInstallReader
	driver.CheckpointInventoryGuardTx
	claimHead          chan struct{}
	replacementEntered chan struct{}
}

func (t *queuePublicationTx) Head(ctx context.Context) (model.Revision, error) {
	head, err := t.WriteTx.Head(ctx)
	if err != nil {
		return "", err
	}
	select {
	case <-t.claimHead:
	default:
		close(t.claimHead)
	}
	select {
	case <-t.replacementEntered:
		return head, nil
	case <-ctx.Done():
		return "", ctx.Err()
	}
}

func TestGuardedFreshTypedClaimNextUsesScopeModify(t *testing.T) {
	ctx := t.Context()
	path, _, _ := migratedShadow(t, 1, markClaimable)
	store := &queuePublicationStore{Store: openSQLite(t, path).(*sqlite.Store)}
	defer store.Close()
	lease, err := store.Lease(ctx, "guarded-typed-queue", driver.LeaseTTL)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Release(ctx)
	meta, err := store.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	scope := model.ScopeSelector{Type: "group", ID: "scope-now"}
	scopeRef := model.RefByID(scope.ID, "0")
	sponsor := model.PrincipalRef{Kind: "user", ID: "user:queue-sponsor"}
	agent := model.PrincipalRef{Kind: "agent", ID: "agent:queue-worker", Sponsor: &sponsor}
	ns := authz.Namespace{StoreID: string(meta.StoreID), Incarnation: meta.Incarnation, InstallationID: "fixed", Authority: model.RefByID("authority", "0")}
	facts := authzfixed.Facts{Namespace: ns, NodeScopes: []authzfixed.NodeScope{{Ref: scopeRef, Type: "team", InstallationID: ns.InstallationID}}}
	authority, err := authzrpc.NewMutableFacts(facts)
	if err != nil {
		t.Fatal(err)
	}
	keys := authnapikey.New(authnapikey.Config{AuthorizationInstalled: func() bool { return true }})
	issued, err := keys.Issue(agent, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	app, err := authzrpc.New(ctx, authzrpc.Config{
		Store: store, Lease: lease, Provider: keys, Facts: authority, Namespace: ns,
		Ontology: identityOntology(t, store), HistoricalOntology: service.StaticOntologySource(model.RefByID("ontology/test", "0")),
	})
	if err != nil {
		t.Fatal(err)
	}
	c, err := client.NewScoped(authenticatedFixtureRPC{handler: app.Handler, token: issued.Token}, scope, "")
	if err != nil {
		t.Fatal(err)
	}
	call := func(key string) (client.Result, error) {
		return c.Call(ctx, "bead.claimNext", map[string]any{"filter": map[string]any{"includeEphemeral": false}}, strings.Repeat(key, 32))
	}
	refuse := func(key string) {
		t.Helper()
		before, err := store.Meta(ctx)
		if err != nil {
			t.Fatal(err)
		}
		reply, err := call(key)
		var denial *wire.Error
		if !errors.As(err, &denial) || denial.Data.Code != "forbidden" || len(reply.JSON) != 0 {
			t.Fatalf("sponsored agent without selected grant: %s, %v", reply.JSON, err)
		}
		after, err := store.Meta(ctx)
		if err != nil || after.Head != before.Head {
			t.Fatalf("denied queue advanced head: %+v, %v", after, err)
		}
	}
	refuse("1")
	facts.Grants = []authz.Grant{{
		Subject: authz.SubjectRef{Kind: sponsor.Kind, ID: sponsor.ID},
		Scope:   authz.Scope{Kind: authz.NodeScope, Ref: scopeRef}, Role: "involved",
	}}
	if err := authority.Replace(facts); err != nil {
		t.Fatal(err)
	}
	_, err = c.Call(ctx, "bead.get", map[string]any{"id": model.NodeRefByID(scope.ID)}, "")
	var deniedRead *wire.Error
	if !errors.As(err, &deniedRead) || deniedRead.Data.Code != "not_found" {
		t.Fatalf("scope Modify must leave ordinary Read denied: %v", err)
	}
	reply, err := call("2")
	if err != nil || reply.Replayed || bytes.Equal(reply.JSON, []byte("null")) {
		t.Fatalf("fresh sponsored claim: %s, %v", reply.JSON, err)
	}
	head, err := store.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := store.Read(ctx, driver.View{Incarnation: head.Incarnation})
	if err != nil {
		t.Fatal(err)
	}
	rows, err := reader.Get(ctx, []model.Ref{model.RefByID("task-1", "0")})
	reader.Close()
	if err != nil || len(rows) != 1 {
		t.Fatalf("read claimed item: %v, %v", rows, err)
	}
	doc, err := pipeline.DecodeDocument(rows[0].Body)
	if err != nil || doc.Status != "in_progress" || doc.Lease == nil || doc.Lease.Principal.ID != agent.ID {
		t.Fatalf("guarded queue did not claim the member: %s, %v", rows[0].Body, err)
	}
	if !t.Run("empty queue while ACL replacement waits", func(t *testing.T) {
		before, err := store.Meta(ctx)
		if err != nil {
			t.Fatal(err)
		}
		headHeld := make(chan struct{})
		replacementEntered := make(chan struct{})
		store.claimHead = headHeld
		store.replacementEntered = replacementEntered
		next := facts
		next.Grants = nil
		replaced := make(chan error, 1)
		go func() {
			select {
			case <-headHeld:
				replaced <- authority.Replace(next)
			case <-ctx.Done():
				replaced <- ctx.Err()
			}
		}()
		type answer struct {
			result client.Result
			err    error
		}
		claimed := make(chan answer, 1)
		go func() {
			params := map[string]any{"filter": map[string]any{"includeEphemeral": false, "types": []string{"team"}}}
			result, err := c.Call(ctx, "bead.claimNext", params, strings.Repeat("4", 32))
			claimed <- answer{result, err}
		}()
		deadline := time.NewTimer(5 * time.Second)
		defer deadline.Stop()
		select {
		case got := <-claimed:
			if got.err != nil || string(got.result.JSON) != "null" || got.result.Replayed {
				t.Errorf("authorized empty queue: %s, %v", got.result.JSON, got.err)
			}
		case <-deadline.C:
			// Release the lease so a regression can unwind its held locks.
			_ = lease.Release(ctx)
			t.Fatal("terminal claim blocked behind concurrent ACL replacement")
		}
		select {
		case err := <-replaced:
			if err != nil {
				t.Fatal(err)
			}
		case <-deadline.C:
			_ = lease.Release(ctx)
			t.Fatal("ACL replacement did not finish after terminal publication")
		}
		store.claimHead = nil
		store.replacementEntered = nil
		after, err := store.Meta(ctx)
		at, _ := before.Head.Uint64()
		if err != nil || after.Head != model.Natural64(at+2) {
			t.Fatalf("expected one terminal receipt and one ACL publication: %+v, %v", after, err)
		}
	}) {
		return
	}
	refuse("3")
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
	rpcClient, err := client.NewScoped(authenticatedFixtureRPC{handler: app.Handler, token: issued.Token}, model.ScopeSelector{Type: "group", ID: "scope-now"}, "fixture")
	if err != nil {
		t.Fatal(err)
	}
	before := checkpoint()
	t.Run("stale routed partition", func(t *testing.T) {
		// Routing used an earlier overlay. The current certified scope still
		// grants Modify, but only for its current partition.
		stale := model.WriteMeta{Project: "Former", Scope: &scope}
		_, promoteErr := app.Service.WorkflowPromote(scoped, by, workflow.PromoteRequest{}, stale)
		_, demoteErr := app.Service.WorkflowDemote(scoped, by, workflow.DemoteRequest{}, stale)
		for method, err := range map[string]error{promoteMethod: promoteErr, demoteMethod: demoteErr} {
			var refusal *model.Error
			if !errors.As(err, &refusal) || refusal.Data.Code != "forbidden" || refusal.Data.Hint != "workflow scope changed" {
				t.Fatalf("%s accepted a stale partition: %v", method, err)
			}
		}
		after, err := store.Meta(ctx)
		cp := checkpoint()
		if err != nil || after.Head != meta.Head || cp.Generation != before.Generation || !bytes.Equal(cp.Payload, before.Payload) {
			t.Fatalf("stale partition changed graph or provider state: %v", err)
		}
	})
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

func TestMarkedNativeWorkflowCommentAndCloseUseMappedProjectAuthority(t *testing.T) {
	for _, method := range []string{"bead.comment", "bead.close"} {
		t.Run(method, func(t *testing.T) {
			ctx := t.Context()
			const current, former = "Current", "Former"
			const message = "Native provider scope test"
			owner := model.PrincipalRef{Kind: "agent", ID: "agent:item-owner", Sponsor: &model.PrincipalRef{Kind: "user", ID: "user:item-sponsor"}}
			ref := func(id string) model.Ref { return model.RefByID(id, "0") }
			receiptKey, freshKey := strings.Repeat("2", 32), strings.Repeat("3", 32)
			var retained, fresh, last model.Ref
			path, proof, base := migratedShadowWithSeed(t, 1, func(store driver.Store, lease driver.ActiveLease) (int, uint64) {
				p := openWorkflowProvider(t, store, lease)
				run, err := p.Invoke(ctx, owner, workflow.InvokeRequest{
					Project: current, Mode: "ephemeral", Template: "native-scope",
					Checklist: []workflow.ChecklistItem{
						{Label: "receipt", Title: "Retained operation", Type: "issue"},
						{Label: "fresh", Title: "Fresh operation", Type: "issue"},
						{Label: "open", Title: "Keep the run active", Type: "issue"},
					},
				}, model.WriteMeta{Method: invokeMethod, Project: current, IdempotencyKey: strings.Repeat("1", 32)})
				if err != nil || len(run.Items) != 3 {
					t.Fatalf("seed native run: %+v %v", run, err)
				}
				// The public ID arm omits branch; receipt identity hashes its exact encoding.
				retained, fresh, last = model.Ref{ID: run.Items[0].ID}, model.Ref{ID: run.Items[1].ID}, model.Ref{ID: run.Items[2].ID}
				// Seal the receipt and its item in the same migration as the
				// membership. Replay will then exercise the certified generation.
				meta := model.WriteMeta{Method: method, Project: current, IdempotencyKey: receiptKey}
				if method == "bead.comment" {
					_, err = p.Comment(ctx, owner, retained, message, meta)
				} else {
					_, err = p.Close(ctx, owner, retained, message, meta)
				}
				if err != nil {
					t.Fatal(err)
				}
				return len(run.Items), 0
			}, func(source *ontology.Source) {
				w := source.Base.Workflows["issue"]
				w.Transitions = []ontology.Rule{{From: []string{w.Initial}, To: w.Slots[ontology.Close]}}
				source.Base.Workflows["issue"] = w
			})

			store := openSQLite(t, path)
			defer store.Close()
			lease, err := store.Lease(ctx, "native-item-authority", driver.LeaseTTL)
			if err != nil {
				t.Fatal(err)
			}
			defer lease.Release(ctx)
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
			pins := proof.Commitment.Pins
			provider.WithIdentity(workflow.Alias, "default", pins.Incarnation)
			ns := authz.Namespace{StoreID: pins.StoreID, Incarnation: pins.Incarnation, InstallationID: "fixed", Authority: ref("authority")}
			currentProject := authzfixed.Project{Ref: ref("legacy-current-registry"), Name: current, InstallationID: ns.InstallationID, Active: true}
			formerProject := authzfixed.Project{Ref: ref("legacy-former-registry"), Name: former, InstallationID: ns.InstallationID, Active: true}
			grant := func(p authzfixed.Project) authz.Grant {
				return authz.Grant{Subject: authz.SubjectRef{Kind: "user", ID: owner.Sponsor.ID}, Scope: authz.Scope{Kind: authz.ProjectScope, Ref: p.Ref}, Role: "involved"}
			}
			facts := authzfixed.Facts{Namespace: ns, Projects: []authzfixed.Project{currentProject, formerProject}, Grants: []authz.Grant{grant(currentProject), grant(formerProject)}}
			authority, err := authzrpc.NewMutableFacts(facts)
			if err != nil {
				t.Fatal(err)
			}
			keys := authnapikey.New(authnapikey.Config{AuthorizationInstalled: func() bool { return true }})
			app, err := authzrpc.New(ctx, authzrpc.Config{
				Store: store, Lease: lease, Provider: keys, Facts: authority, Namespace: ns,
				DefaultProject: current, Ontology: identityOntology(t, store), Workflow: provider,
			})
			if err != nil {
				t.Fatal(err)
			}
			key, err := keys.Issue(owner, time.Now().Add(time.Hour))
			if err != nil {
				t.Fatal(err)
			}
			callWithText := func(project string, target model.Ref, token, text string) (client.Result, error) {
				t.Helper()
				scope := model.ScopeSelector{Type: "group", ID: "scope-now"}
				if project != "Current" {
					scope.ID = "scope-old"
				}
				c, err := client.NewScoped(authenticatedFixtureRPC{handler: app.Handler, token: key.Token}, scope, "")
				if err != nil {
					t.Fatal(err)
				}
				params := map[string]any{"id": model.NodeRefByID(target.ID)}
				if method == "bead.comment" {
					params["body"] = text
				} else {
					params["reason"] = text
				}
				return c.Call(ctx, method, params, token)
			}
			call := func(project string, target model.Ref, token string) (client.Result, error) {
				return callWithText(project, target, token, message)
			}
			snapshot := func() (driver.Checkpoint, model.Revision) {
				t.Helper()
				cp, err := checkpoints.LoadCheckpoint(ctx, driver.SourcePlaneWorkflowNamespaceV1)
				if err != nil {
					t.Fatal(err)
				}
				meta, err := store.Meta(ctx)
				if err != nil {
					t.Fatal(err)
				}
				return cp, meta.Head
			}
			unchanged := func(cp driver.Checkpoint, head model.Revision) {
				t.Helper()
				after, revision := snapshot()
				if after.Generation != cp.Generation || !bytes.Equal(after.Payload, cp.Payload) || revision != head {
					t.Fatalf("write changed checkpoint %d to %d or graph head %s to %s", cp.Generation, after.Generation, head, revision)
				}
			}
			deny := func(project string, target model.Ref, token string) {
				t.Helper()
				cp, head := snapshot()
				reply, err := call(project, target, token)
				var refusal *wire.Error
				if !errors.As(err, &refusal) || (refusal.Data.Code != "forbidden" && refusal.Data.Code != "not_found") || len(reply.JSON) != 0 || reply.Replayed {
					t.Fatalf("expected authorization refusal for %s: %+v %v", project, reply, err)
				}
				unchanged(cp, head)
			}
			// The agent has Modify in both projects, but only Current owns this
			// provider item. A grant for Former cannot authorize the same item.
			deny(former, fresh, freshKey)
			facts.Grants = []authz.Grant{grant(formerProject)}
			if err := authority.Replace(facts); err != nil {
				t.Fatal(err)
			}
			deny(current, fresh, freshKey)
			deny(current, retained, receiptKey)
			facts.Grants = []authz.Grant{grant(currentProject)}
			if err := authority.Replace(facts); err != nil {
				t.Fatal(err)
			}
			before, head := snapshot()
			replayed, err := call(current, retained, receiptKey)
			if err != nil || !replayed.Replayed || len(replayed.JSON) == 0 || bytes.Contains(replayed.JSON, []byte(retained.ID)) {
				t.Fatalf("Modify-only retained receipt: %+v %v", replayed, err)
			}
			unchanged(before, head)
			reply, err := call(current, fresh, freshKey)
			if err != nil || reply.Replayed || len(reply.JSON) == 0 || bytes.Contains(reply.JSON, []byte(fresh.ID)) {
				t.Fatalf("Modify-only fresh operation: %+v %v", reply, err)
			}
			after, publishedHead := snapshot()
			if after.Generation != before.Generation+1 {
				t.Fatalf("expected one checkpoint publication, generation %d -> %d", before.Generation, after.Generation)
			}
			var image struct {
				Values map[string]struct {
					Value struct {
						Items map[string]struct {
							ID, Project, Status string
							Comments            []workflow.CommentView
						}
					}
				}
			}
			if err := json.Unmarshal(after.Payload, &image); err != nil {
				t.Fatal(err)
			}
			saved := image.Values["workflow/state"].Value.Items[fresh.ID]
			if saved.ID != fresh.ID || saved.Project != current {
				t.Fatalf("wrong published item: %+v", saved)
			}
			if method == "bead.comment" && (len(saved.Comments) != 1 || saved.Comments[0].Body != message || !reflect.DeepEqual(saved.Comments[0].Principal, owner)) ||
				method == "bead.close" && saved.Status != "closed" {
				t.Fatalf("missing native mutation: %+v", saved)
			}
			stale := func(target model.Ref, token string) {
				t.Helper()
				cp, head := snapshot()
				result, err := call(current, target, token)
				var refusal *wire.Error
				if !errors.As(err, &refusal) || refusal.Data.Code != "authz_unavailable" || result.Replayed || len(result.JSON) != 0 {
					t.Fatalf("stale provider certificate: %+v %v", result, err)
				}
				unchanged(cp, head)
			}
			checkCoverage := func(t *testing.T, head model.Revision, generation uint64, archived ...scopemigration.Edge) {
				t.Helper()
				r, err := store.Read(ctx, driver.View{Incarnation: pins.Incarnation, At: &head})
				if err != nil {
					t.Fatal(err)
				}
				defer r.Close()
				rows, err := r.Get(ctx, []model.Ref{ref("ontology/test")})
				if err != nil || len(rows) != 1 {
					t.Fatalf("read installed ontology: %+v %v", rows, err)
				}
				authored, err := service.DecodeOntologySource(rows[0].Body)
				if err != nil {
					t.Fatal(err)
				}
				compiled, problems := service.CompileStoredOntology(ctx, r, rows[0], authored)
				if len(problems) != 0 {
					t.Fatalf("compile published ontology: %+v", problems)
				}
				image, err := scopecoverage.ReadClosure(ctx, r, rows[0], compiled, "")
				if err != nil || image.Binding.Revision != head || image.Binding.WorkflowGeneration != generation {
					t.Fatalf("read closure for revision %s and generation %d: %+v %v", head, generation, image.Binding, err)
				}
				for _, edge := range archived {
					rows, err := r.Get(ctx, []model.Ref{ref(edge.StorageID())})
					if err != nil || len(rows) != 1 {
						t.Fatalf("retired edge %s: %+v %v", edge.StorageID(), rows, err)
					}
					retired, err := scopemigration.DecodeStoredEdge(rows[0])
					if err != nil || !retired.Archived || rows[0].Revision != head {
						t.Fatalf("edge not archived in terminal revision %s: %+v %v", head, retired, err)
					}
				}
			}
			admission := func(context.Context) (*workflow.ScopeSourceAdmission, error) { return nil, nil }
			builder := ontologyops.NewCoverageBuilder(store, admission)
			editor, err := ontologyops.New(store, lease, ontologyops.Config{
				Source: service.StaticOntologySource(ref("ontology/test")), ScopeAdmission: admission,
				ValidatingPre: ontologyops.NoValidatingPre(), Coverage: builder,
				ProtectedApplier: pipeline.New(store, lease, pipeline.WithProtectedCoverage(builder)),
			})
			if err != nil {
				t.Fatal(err)
			}
			maintenance := model.PrincipalRef{Kind: "user", ID: "fixture-maintenance"}
			plan := func() (ontologyops.PlanResult, error) {
				return editor.Plan(ctx, maintenance, ontologyops.PlanRequest{Document: testJSON(t, base)})
			}
			refresh := func(key string) {
				t.Helper()
				p, err := plan()
				if err != nil || !p.Changes.Ready || p.Changes.CoverageDigest == "" {
					t.Fatalf("explicit coverage plan: %+v %v", p, err)
				}
				if _, err := editor.Apply(ctx, maintenance, ontologyops.ApplyRequest{PlanDigest: p.PlanDigest}, model.WriteMeta{IdempotencyKey: strings.Repeat(key, 32)}); err != nil {
					t.Fatalf("explicit coverage publication: %v", err)
				}
			}
			refresh("a")
			checkReplay := func(project string, target model.Ref, key string, first client.Result) {
				t.Helper()
				cp, head := snapshot()
				again, err := call(project, target, key)
				var body struct{ Results json.RawMessage }
				if err != nil || !again.Replayed || !bytes.Equal(again.JSON, first.JSON) ||
					json.Unmarshal(again.JSON, &body) != nil || string(body.Results) != "[]" || bytes.Contains(again.JSON, []byte(target.ID)) {
					t.Fatalf("Modify-only replay: fresh=%s replay=%+v err=%v", first.JSON, again, err)
				}
				unchanged(cp, head)
			}
			checkCoverage(t, publishedHead, after.Generation)
			checkReplay(current, fresh, freshKey, reply)
			staleTarget, staleKey := fresh, freshKey
			if method == "bead.close" {
				t.Run("terminal_replay_after_membership_retirement", func(t *testing.T) {
					currentScope := model.ScopeSelector{Type: "group", ID: "scope-now"}
					formerScope := model.ScopeSelector{Type: "group", ID: "scope-old"}
					// Move the last live item to Former; its provider partition remains Current.
					editWorkflowFixtureMemberships(t, store, lease, []model.Ref{last}, []model.ScopeSelector{currentScope}, formerScope, "issue")
					refresh("b")
					terminalKey := strings.Repeat("4", 32)
					deny(former, last, terminalKey)
					facts.Grants = []authz.Grant{grant(formerProject)}
					if err := authority.Replace(facts); err != nil {
						t.Fatal(err)
					}
					before, beforeHead := snapshot()
					closed, err := call(former, last, terminalKey)
					if err != nil || closed.Replayed || len(closed.JSON) == 0 {
						t.Fatalf("completing marked close: %+v %v", closed, err)
					}
					after, head := snapshot()
					var retired struct {
						Values map[string]struct {
							Value struct {
								Items, Runs map[string]json.RawMessage
								Receipts    map[string]struct {
									ItemID, Project, Method, Key string
									Terminal                     bool
									CloseScope                   *model.ScopeSelector
								}
							}
						}
					}
					if err := json.Unmarshal(after.Payload, &retired); err != nil {
						t.Fatal(err)
					}
					state := retired.Values["workflow/state"].Value
					if len(state.Items) != 0 || len(state.Runs) != 0 || after.Generation != before.Generation+1 {
						t.Fatalf("terminal close retained run or items, or changed generation %d -> %d", before.Generation, after.Generation)
					}
					found := false
					for _, receipt := range state.Receipts {
						if receipt.Method == method && receipt.Key == terminalKey {
							found = receipt.Terminal && receipt.ItemID == last.ID && receipt.Project == current && receipt.CloseScope != nil && *receipt.CloseScope == formerScope
						}
					}
					if !found {
						t.Fatal("completing receipt lost its authorized scope")
					}
					previous, err := beforeHead.Uint64()
					if err != nil || head != model.Natural64(previous+1) {
						t.Fatalf("terminal graph publication: %s -> %s (%v)", beforeHead, head, err)
					}
					membership := func(item model.Ref, scope model.ScopeSelector) scopemigration.Edge {
						return scopemigration.Edge{Source: scopemigration.NodeRef{Type: "issue", ID: item.ID}, Target: scopemigration.NodeRef{Type: "team", ID: scope.ID}, Relation: "assigned"}
					}
					checkCoverage(t, head, after.Generation, membership(retained, currentScope), membership(fresh, currentScope), membership(last, formerScope))
					checkReplay(former, last, terminalKey, closed)
					checkEventReadAcrossWorkflowRetirement(t, store, lease, owner, pins.Incarnation, beforeHead, head)
					deny(current, last, terminalKey)
					deny(current, last, strings.Repeat("5", 32))
					deny(current, fresh, freshKey) // earlier close has no completing membership proof
					cp, head := snapshot()
					changed, err := callWithText(former, last, terminalKey, "different reason")
					var refusal *wire.Error
					if !errors.As(err, &refusal) || refusal.Data.Code != "forbidden" || len(changed.JSON) != 0 || changed.Replayed {
						t.Fatalf("changed terminal request: %+v %v", changed, err)
					}
					unchanged(cp, head)
					facts.Grants = []authz.Grant{grant(currentProject)}
					if err := authority.Replace(facts); err != nil {
						t.Fatal(err)
					}
					deny(former, last, terminalKey)
					facts.Grants = []authz.Grant{grant(formerProject)}
					if err := authority.Replace(facts); err != nil {
						t.Fatal(err)
					}
					checkReplay(former, last, terminalKey, closed)
					staleTarget, staleKey = last, terminalKey
				})
			}
			// Advance the physical checkpoint outside the trusted publisher.
			// Even identical bytes have no proof for this new generation.
			cp, _ := snapshot()
			if _, err := checkpoints.SaveCheckpoint(ctx, lease, driver.SourcePlaneWorkflowNamespaceV1, cp.Generation, cp.Payload); err != nil {
				t.Fatal(err)
			}
			stale(staleTarget, staleKey)
		})
	}
}

func checkEventReadAcrossWorkflowRetirement(t *testing.T, store driver.Store, lease driver.ActiveLease, by model.PrincipalRef, incarnation string, before, retired model.Revision) {
	t.Helper()
	ctx := t.Context()
	log := servertsevents.Log{Store: store}
	materializer := servertsevents.HistoryMaterializer{Store: store}
	reader := coreevents.Reader{Log: log, Materializer: materializer, Authorization: coreevents.AllowAll{}}
	position := coreevents.Position{Incarnation: incarnation, Revision: before}
	sets, err := log.Scan(ctx, position, 2)
	if err != nil || len(sets) != 2 || sets[1].Revision != retired || len(sets[1].Changes) != 3 {
		t.Fatalf("read changesets around workflow retirement: %+v, %v", sets, err)
	}
	count := len(sets[0].Changes)
	if sets[0].Events != nil {
		count = len(sets[0].Events)
	}
	position.Index = model.Natural64(uint64(max(0, count-1)))

	visible := model.RefByID("event-after-workflow-retirement", "0")
	following, err := conformance.Seed(ctx, store, lease, driver.ChangesetHeader{}, []conformance.FixtureChange{
		{Ref: visible, Kind: "view", Op: model.OpCreate, Body: []byte(`{"name":"Visible after close"}`)},
	})
	if err != nil {
		t.Fatal(err)
	}
	terminalPage, err := reader.Read(ctx, coreevents.ReadRequest{After: position, Principal: by, Limit: 10, OneChangeset: true})
	if err != nil || terminalPage.Position.Revision != retired || terminalPage.Position.Index != model.Natural64(2) || len(terminalPage.Events()) != 0 {
		t.Fatalf("terminal close must advance the cursor without an event: %+v, %v", terminalPage, err)
	}
	page, err := reader.Read(ctx, coreevents.ReadRequest{After: position, Principal: by, Limit: 10})
	if err != nil || page.Position.Revision != following.Revision {
		t.Fatalf("event page did not advance past terminal close: %+v, %v", page, err)
	}
	got := page.Events()
	if len(got) != 1 || got[0].Durable == nil || got[0].Durable.Resource != "view/"+visible.ID {
		t.Fatalf("event page must contain only the subsequent public event: %+v", got)
	}

	t.Run("forged retirement", func(t *testing.T) {
		set := sets[1]
		// Even a genuine seal cannot be reused by an unrelated commit.
		_, err := conformance.Seed(ctx, store, lease, driver.ChangesetHeader{Principal: set.Principal, Chain: set.Chain}, []conformance.FixtureChange{
			{Ref: visible, Kind: "view", Op: model.OpPatch, Body: []byte(`{"name":"Forged retirement"}`)},
		})
		if !errors.Is(err, driver.ErrUnsupported) {
			t.Fatalf("commit accepted copied workflow retirement seal: %v", err)
		}
		set.Chain = []string{model.WorkflowMembershipRetirementPrefix + strings.Repeat("0", 64)}
		if internal, err := materializer.VerifyInternalChanges(ctx, set); internal || !errors.Is(err, driver.ErrUnsupported) {
			t.Fatalf("forged retirement must fail closed: internal=%v, err=%v", internal, err)
		}
		set.Chain = nil
		if _, err := materializer.Materialize(ctx, set, 0); !errors.Is(err, driver.ErrUnsupported) {
			t.Fatalf("unsealed plugin changes must fail closed: %v", err)
		}
	})
}

// Model an independently committed membership move.
func editWorkflowFixtureMemberships(t *testing.T, store driver.Store, lease driver.ActiveLease, items []model.Ref, targets []model.ScopeSelector, replacement model.ScopeSelector, itemType string) {
	t.Helper()
	ctx := t.Context()
	meta, err := store.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	inv, err := store.(driver.CheckpointInventoryStore).ReadCheckpointInventory(ctx, driver.View{Incarnation: meta.Incarnation, At: &meta.Head})
	if err != nil {
		t.Fatal(err)
	}
	defer inv.Close()
	head, err := meta.Head.Uint64()
	if err != nil {
		t.Fatal(err)
	}
	source, err := inv.Get(ctx, []model.Ref{{ID: "ontology/test"}})
	if err != nil || len(source) != 1 {
		t.Fatalf("read fixture ontology: %v %v", source, err)
	}
	document, err := ontology.DecodeSource(source[0].Body)
	if err != nil {
		t.Fatal(err)
	}
	snapshot, problems := document.Candidate(source[0].Revision)
	if len(problems) != 0 {
		t.Fatal(problems)
	}
	provider, err := workflow.ScanScopeCheckpoint(ctx, inv, driver.CoreSnapshotExpectation{StoreID: meta.StoreID, Incarnation: meta.Incarnation, Head: meta.Head}, nil)
	if err != nil {
		t.Fatal(err)
	}
	var records []driver.Record
	members, scopes, err := scopemigration.ReadPinnedOverlayBindings(ctx, store, inv, snapshot, provider)
	if err != nil {
		t.Fatal(err)
	}
	overlay, found := scopes[replacement.ID]
	if !found || overlay == "" {
		t.Fatalf("missing fixture target binding for %s", replacement.ID)
	}
	for _, item := range items {
		members[item.ID] = overlay
	}
	// Supply the endpoint images and sealed target contexts used by
	// the production projector to validate the new active membership.
	if err := visitRecords(ctx, inv, func(row driver.Record) error {
		if row.Kind == "bead" {
			records = append(records, row)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	changes := map[string]indexedFixtureEdge{}
	add := func(edge scopemigration.Edge, from model.Revision) {
		row := driver.Record{Kind: "edge", Ref: model.Ref{ID: edge.StorageID()}, Revision: model.Natural64(head + 1), Body: testJSON(t, edge)}
		records = append(records, row)
		changes[row.Ref.ID] = indexedFixtureEdge{record: row, from: from}
	}
	for i, item := range items {
		edge := scopemigration.Edge{Source: scopemigration.NodeRef{Type: itemType, ID: item.ID}, Target: scopemigration.NodeRef{Type: "team", ID: targets[i].ID}, Relation: "assigned"}
		id := model.Ref{ID: edge.StorageID()}
		rows, err := inv.Get(ctx, []model.Ref{id})
		if err != nil || len(rows) != 1 || rows[0].Kind != "edge" {
			t.Fatalf("missing exact fixture membership %s -> %s: %v", item.ID, targets[i].ID, err)
		}
		var original scopemigration.Edge
		if err := json.Unmarshal(rows[0].Body, &original); err != nil || original.Archived || original.StorageID() != id.ID {
			t.Fatalf("expected active fixture membership: %+v %v", original, err)
		}
		original.Archived, original.Revision = true, head+1
		add(original, rows[0].Revision)
		edge.Kind, edge.Target.ID, edge.Revision, edge.Properties = original.Kind, replacement.ID, head+1, original.Properties
		add(edge, "0")
	}
	graph, err := scopeprojection.CollectWithBindings(snapshot, records, provider, members, scopes)
	if err != nil {
		t.Fatal(err)
	}
	var indexed []indexedFixtureEdge
	for _, projection := range graph.Sources {
		if e, ok := changes[projection.Anchor.ID]; ok && projection.Namespace == "" {
			e.projection = projection
			indexed = append(indexed, e)
		}
	}
	if len(indexed) != len(changes) {
		t.Fatalf("projected %d of %d fixture edges", len(indexed), len(changes))
	}
	writeIndexedFixtureEdges(t, ctx, store, lease, meta, indexed)
}

type stockWorkflowCheck struct {
	stage    port.AuthorizationStage
	proposal port.ProposedChange
}

type stockWorkflowPolicy struct {
	mu                      sync.Mutex
	allowProject, allowItem bool
	checks                  []stockWorkflowCheck
}

func (p *stockWorkflowPolicy) setGrants(project, item bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.allowProject, p.allowItem = project, item
}

func (p *stockWorkflowPolicy) takeChecks() []stockWorkflowCheck {
	p.mu.Lock()
	defer p.mu.Unlock()
	checks := p.checks
	p.checks = nil
	return checks
}

func (p *stockWorkflowPolicy) Authorize(_ context.Context, stage port.AuthorizationStage, proposal port.ProposedChange, _ port.SnapshotReader) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.checks = append(p.checks, stockWorkflowCheck{stage, proposal})
	allowed := p.allowProject
	if len(proposal.Changes) != 0 {
		allowed = p.allowItem
	}
	if !allowed {
		return &model.Error{Data: model.ErrorData{Code: "forbidden"}}
	}
	return nil
}

func (*stockWorkflowPolicy) EventContext(_ context.Context, p port.ProposedChange, _ port.SnapshotReader) (port.EventContext, error) {
	return port.EventContext{Cause: model.EventCause{Root: p.RequestID, Depth: "0", Chain: []string{}}, Chain: []string{"stock-workflow-policy"}}, nil
}

func TestStockMarkedProviderWritesRequireCurrentAuthorityBeforeReceiptCleanup(t *testing.T) {
	ctx := t.Context()
	const project = "Current"
	owner := model.PrincipalRef{Kind: "user", ID: "user:stock-workflow-owner"}
	emptySelector := &service.Filter{Types: []string{"team"}}
	selector, err := service.ClaimNextRequestIdentity(service.ClaimNextRequest{Project: project, Filter: emptySelector})
	if err != nil {
		t.Fatal(err)
	}
	key := func(digit string) string { return strings.Repeat(digit, 32) }
	var item model.Ref
	path, _, _ := migratedShadowWithSeed(t, 1, func(store driver.Store, lease driver.ActiveLease) (int, uint64) {
		provider := openWorkflowProvider(t, store, lease)
		run, err := provider.Invoke(ctx, owner, workflow.InvokeRequest{
			Project: project, Mode: "ephemeral", Template: "stock-checkpoint",
			Checklist: []workflow.ChecklistItem{{Label: "one", Title: "Provider item", Type: "issue"}},
		}, model.WriteMeta{Method: invokeMethod, Project: project, IdempotencyKey: key("1")})
		if err != nil || len(run.Items) != 1 {
			t.Fatalf("seed provider item: %+v %v", run, err)
		}
		item = model.RefByID(run.Items[0].ID, "0")
		seedEmpty := func(digit string) {
			t.Helper()
			_, found, replayed, err := provider.ClaimNext(ctx, owner, project, emptySelector.Types, model.WriteMeta{
				Project: project, Method: "bead.claimNext", IdempotencyKey: key(digit), ClaimNextIdentity: selector,
			})
			if err != nil || found || replayed {
				t.Fatalf("seed empty claim receipt: found=%t replayed=%t err=%v", found, replayed, err)
			}
		}
		seedEmpty("2")
		// Write the expired fixture last so an ordinary provider load cannot
		// collect it before the marked runtime handles its first request.
		expiredClock := time.Now().Add(-2 * driver.IdempotencyWindow)
		provider.WithClock(func() time.Time { return expiredClock })
		seedEmpty("3")
		return 1, 0
	})
	policy := new(stockWorkflowPolicy)
	keys := authnapikey.New(authnapikey.Config{})
	token, err := keys.Issue(owner, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	rt, err := composition.Open(ctx, composition.Config{
		Driver: "sqlite", DSN: path, Project: project, AuthMode: "authenticated",
		Auth: authn.Config{Provider: keys},
		Ontology: &composition.OntologyConfig{
			Source:        service.StaticOntologySource(model.RefByID("ontology/test", "0")),
			AuthorizeRead: func(context.Context, model.PrincipalRef, model.ResourceRef, string) error { return nil },
			Authorizer:    policy, EventContext: policy,
		},
		ReadPolicyGeneration: coreevents.StaticReadPolicyGeneration,
		NodeReadAccess:       func(context.Context, model.PrincipalRef, driver.Reader, model.Ref) error { return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close(context.Background())
	c, err := client.NewScoped(authenticatedFixtureRPC{handler: rt.HTTPHandler, token: token.Token}, model.ScopeSelector{Type: "group", ID: "scope-now"}, "")
	if err != nil {
		t.Fatal(err)
	}
	checkpoint := func() driver.Checkpoint {
		t.Helper()
		cp, err := rt.Store.(driver.CheckpointStore).LoadCheckpoint(ctx, driver.SourcePlaneWorkflowNamespaceV1)
		if err != nil {
			t.Fatal(err)
		}
		return cp
	}
	type receipt struct {
		Key, Method, ItemID string
		ExpiresAt           time.Time
	}
	type providerImage struct {
		Items map[string]struct {
			Metadata map[string]any
			Comments []workflow.CommentView
		}
		Receipts map[string]receipt
	}
	decode := func(cp driver.Checkpoint) providerImage {
		t.Helper()
		var envelope struct {
			Values map[string]struct{ Value providerImage }
		}
		if err := json.Unmarshal(cp.Payload, &envelope); err != nil {
			t.Fatal(err)
		}
		return envelope.Values["workflow/state"].Value
	}
	receiptFor := func(image providerImage, digit string) receipt {
		for _, r := range image.Receipts {
			if r.Key == key(digit) {
				return r
			}
		}
		return receipt{}
	}
	before := checkpoint()
	initial := decode(before)
	expired, retained := receiptFor(initial, "3").ExpiresAt, receiptFor(initial, "2").ExpiresAt
	if now := time.Now(); expired.IsZero() || !expired.Before(now) || !retained.After(now) {
		t.Fatalf("expected an expired and a retained provider receipt, got %v and %v", expired, retained)
	}
	type command struct {
		method, digit string
		params        map[string]any
	}
	id := map[string]string{"id": item.ID}
	comment := command{"bead.comment", "4", map[string]any{"id": id, "body": "Checkpoint comment"}}
	update := command{"bead.update", "5", map[string]any{"id": id, "fields": map[string]any{"metadata": map[string]any{"note": "Checkpoint edit"}}}}
	claim := func(digit string) command {
		return command{"bead.claimNext", digit, map[string]any{"filter": map[string]any{"types": emptySelector.Types}}}
	}
	checkPolicy := func(cmd command, want ...port.AuthorizationStage) {
		t.Helper()
		var stages []port.AuthorizationStage
		for _, check := range policy.takeChecks() {
			p := check.proposal
			wantProject := project
			if cmd.method == "bead.claimNext" && (cmd.digit == "3" || cmd.digit == "6") {
				// Expired and unknown keys reach the typed core terminal decision.
				wantProject = ""
			}
			wantScope := model.ScopeSelector{Type: "group", ID: "scope-now"}
			if p.Meta.Method != cmd.method || p.Meta.Project != wantProject || p.Meta.Scope == nil || *p.Meta.Scope != wantScope || !reflect.DeepEqual(p.Principal, owner) {
				t.Fatalf("%s: unexpected policy proposal method=%q project=%q scope=%+v principal=%+v", cmd.method, p.Meta.Method, p.Meta.Project, p.Meta.Scope, p.Principal)
			}
			if cmd.method == "bead.claimNext" {
				if len(p.Changes) != 0 {
					t.Fatalf("empty selector authorized item changes: %+v", p.Changes)
				}
			} else {
				if len(p.Changes) != 1 {
					t.Fatalf("%s: expected one workflow item change, got %+v", cmd.method, p.Changes)
				}
				target := p.Changes[0].Resource
				if target.Kind != "workflow_item" || !target.Ref.IsID() || target.Ref.ID != item.ID || !target.Ref.Branch.IsZero() {
					t.Fatalf("%s: policy checked unexpected target %+v", cmd.method, target)
				}
			}
			stages = append(stages, check.stage)
		}
		if !slices.Equal(stages, want) {
			t.Fatalf("%s %s: policy stages %v, want %v", cmd.method, cmd.digit, stages, want)
		}
	}
	refuse := func(cmd command, expected driver.Checkpoint, stage port.AuthorizationStage) {
		t.Helper()
		got, err := c.Call(ctx, cmd.method, cmd.params, key(cmd.digit))
		var refusal *wire.Error
		if !errors.As(err, &refusal) || refusal.Data.Code != "forbidden" || got.Replayed || len(got.JSON) != 0 {
			t.Fatalf("%s %s: expected configured write denial, got %+v %v", cmd.method, cmd.digit, got, err)
		}
		checkPolicy(cmd, stage)
		after := checkpoint()
		if after.Generation != expected.Generation || !bytes.Equal(after.Payload, expected.Payload) {
			t.Fatalf("%s %s changed the refused checkpoint, generation %d to %d", cmd.method, cmd.digit, expected.Generation, after.Generation)
		}
	}
	policy.setGrants(true, false)
	for _, cmd := range []command{comment, update} {
		refuse(cmd, before, port.AuthorizeBefore)
	}
	policy.setGrants(false, false)
	refuse(claim("2"), before, port.AuthorizeReplay)
	refuse(claim("3"), before, port.AuthorizeBefore)
	refuse(claim("6"), before, port.AuthorizeBefore)
	policy.setGrants(true, true)
	for _, cmd := range []command{claim("2"), comment, update} {
		got, err := c.Call(ctx, cmd.method, cmd.params, key(cmd.digit))
		if err != nil {
			t.Fatalf("%s: allowed operation failed: %+v %v", cmd.method, got, err)
		}
		if cmd.method == "bead.claimNext" {
			checkPolicy(cmd, port.AuthorizeReplay)
			if !got.Replayed || string(got.JSON) != "null" {
				t.Fatalf("allowed queue replay: %+v", got)
			}
		} else {
			checkPolicy(cmd, port.AuthorizeBefore, port.AuthorizeAfter)
			if got.Replayed || !bytes.Contains(got.JSON, []byte(item.ID)) {
				t.Fatalf("allowed provider write: %+v", got)
			}
		}
	}
	after := checkpoint()
	image := decode(after)
	if after.Generation <= before.Generation || receiptFor(image, "3").Key != "" || !bytes.Contains(after.Payload, []byte("workflow.receipt.gc")) {
		t.Fatal("allowed operations did not publish the writes and collect the expired receipt")
	}
	saved := image.Items[item.ID]
	if len(saved.Comments) != 1 || saved.Comments[0].Body != "Checkpoint comment" || !reflect.DeepEqual(saved.Comments[0].Principal, owner) || saved.Metadata["note"] != "Checkpoint edit" {
		t.Fatalf("unexpected committed item %s: %+v", item.ID, saved)
	}
	for _, cmd := range []command{comment, update} {
		r := receiptFor(image, cmd.digit)
		if r.Key != key(cmd.digit) || r.Method != cmd.method || r.ItemID != item.ID || !r.ExpiresAt.After(time.Now()) {
			t.Fatalf("%s: missing or incorrect retained receipt: %+v", cmd.method, r)
		}
	}
	policy.setGrants(true, false)
	for _, cmd := range []command{comment, update} {
		refuse(cmd, after, port.AuthorizeReplay)
	}
	policy.setGrants(false, false)
	refuse(claim("2"), after, port.AuthorizeReplay)
}

type stockRelationPolicy struct {
	stockWorkflowPolicy
	deniedEndpoint string
	advance        func()
}

func (p *stockRelationPolicy) Authorize(ctx context.Context, stage port.AuthorizationStage, proposal port.ProposedChange, _ port.SnapshotReader) error {
	if scope := model.ScopeFromContext(ctx); scope == nil || proposal.Meta.Scope == nil || *scope != *proposal.Meta.Scope ||
		scope.ID != "scope-now" || len(proposal.Changes) != 2 {
		return &model.Error{Data: model.ErrorData{Code: "internal_error", Hint: "missing relation authorization binding"}}
	}
	for _, change := range proposal.Changes {
		if change.Resource.Ref.ID == p.deniedEndpoint {
			return &model.Error{Data: model.ErrorData{Code: "forbidden"}}
		}
		if change.Op.Link == nil || len(change.Before) == 0 || stage != port.AuthorizeReplay && len(change.After) == 0 {
			return &model.Error{Data: model.ErrorData{Code: "internal_error", Hint: "missing relation endpoint images"}}
		}
	}
	if stage == port.AuthorizeAfter && p.advance != nil {
		p.advance()
	}
	return nil
}

func TestStockMarkedWorkflowRelationsRequireCurrentScopeAndEndpointAuthority(t *testing.T) {
	ctx := t.Context()
	owner := model.PrincipalRef{Kind: "user", ID: "user:relation-owner"}
	const partition = "Current"
	var issued workflow.InvokeResult
	path, _, _ := migratedShadowWithSeed(t, 1, func(store driver.Store, lease driver.ActiveLease) (int, uint64) {
		var err error
		issued, err = openWorkflowProvider(t, store, lease).Invoke(ctx, owner, workflow.InvokeRequest{
			Project: partition, Mode: "ephemeral", Template: "relation-authority",
			Checklist: []workflow.ChecklistItem{
				{Label: "source", Title: "Workflow source", Type: "issue"},
				{Label: "target", Title: "Workflow target", Type: "issue"},
			},
		}, model.WriteMeta{Project: partition, IdempotencyKey: strings.Repeat("a", 32)})
		if err != nil || len(issued.Items) != 2 {
			t.Fatalf("seed workflow: %+v %v", issued, err)
		}
		return len(issued.Items), 0
	})
	scope := model.ScopeSelector{Type: "group", ID: "scope-now"}
	allowScope := false
	var generation uint64
	policy := new(stockRelationPolicy)
	keys := authnapikey.New(authnapikey.Config{})
	token, err := keys.Issue(owner, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	config := composition.Config{
		Driver: "sqlite", DSN: path, AuthMode: "authenticated",
		Auth: authn.Config{Provider: keys},
		Ontology: &composition.OntologyConfig{
			Source:        service.StaticOntologySource(model.RefByID("ontology/test", "0")),
			AuthorizeRead: func(context.Context, model.PrincipalRef, model.ResourceRef, string) error { return nil },
			Authorizer:    policy, EventContext: policy,
		},
		ReadPolicyGeneration: func(context.Context) (uint64, error) { return generation, nil },
		NodeReadAccess: func(_ context.Context, _ model.PrincipalRef, _ driver.Reader, ref model.Ref) error {
			if ref.ID == scope.ID && !allowScope {
				return &model.Error{Data: model.ErrorData{Code: "forbidden"}}
			}
			return nil
		},
	}
	targets := []struct{ name, target string }{
		{"workflow-to-workflow", issued.Items[1].ID},
		{"workflow-to-ordinary", "task-1"},
	}
	t.Run("read_policy_without_write_authority", func(t *testing.T) {
		readOnlyPolicy := config
		readOnlyOntology := *config.Ontology
		readOnlyOntology.Authorizer, readOnlyOntology.EventContext = nil, nil
		readOnlyPolicy.Ontology = &readOnlyOntology
		allowScope = true
		rt, err := composition.Open(ctx, readOnlyPolicy)
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			if err := rt.Close(context.Background()); err != nil {
				t.Errorf("close read-only-policy composition: %v", err)
			}
		}()
		selected, err := client.NewScoped(authenticatedFixtureRPC{handler: rt.HTTPHandler, token: token.Token}, scope, "")
		if err != nil {
			t.Fatal(err)
		}
		store := rt.Store.(driver.CheckpointStore)
		before, err := store.LoadCheckpoint(ctx, driver.SourcePlaneWorkflowNamespaceV1)
		if err != nil {
			t.Fatal(err)
		}
		for i, target := range targets {
			for j, method := range []string{"bead.link", "bead.unlink"} {
				params := map[string]any{"from": model.NodeRefByID(issued.Items[0].ID), "to": model.NodeRefByID(target.target), "kind": "related"}
				got, err := selected.Call(ctx, method, params, fmt.Sprintf("%032x", i*2+j+1))
				var refusal *wire.Error
				if !errors.As(err, &refusal) || refusal.Data.Code != "authz_unavailable" || got.Replayed || len(got.JSON) != 0 {
					t.Errorf("%s %s without write authority: %+v %v", target.name, method, got, err)
				}
				after, err := store.LoadCheckpoint(ctx, driver.SourcePlaneWorkflowNamespaceV1)
				if err != nil || after.Generation != before.Generation || !bytes.Equal(after.Payload, before.Payload) {
					t.Fatalf("refused %s changed provider checkpoint: %v", method, err)
				}
			}
		}
	})
	rt, err := composition.Open(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close(context.Background())
	transport := authenticatedFixtureRPC{handler: rt.HTTPHandler, token: token.Token}
	selected, err := client.NewScoped(transport, scope, "")
	if err != nil {
		t.Fatal(err)
	}
	checkpoint := func() driver.Checkpoint {
		t.Helper()
		cp, err := rt.Store.(driver.CheckpointStore).LoadCheckpoint(ctx, driver.SourcePlaneWorkflowNamespaceV1)
		if err != nil {
			t.Fatal(err)
		}
		return cp
	}
	for _, tc := range targets {
		t.Run(tc.name, func(t *testing.T) {
			params := map[string]any{"from": model.NodeRefByID(issued.Items[0].ID), "to": model.NodeRefByID(tc.target), "kind": "related"}
			for _, method := range []string{"bead.link", "bead.unlink"} {
				t.Run(method, func(t *testing.T) {
					before := checkpoint()
					key := fmt.Sprintf("%032x", before.Generation+100)
					refuse := func(code string) {
						t.Helper()
						got, err := selected.Call(ctx, method, params, key)
						var refusal *wire.Error
						if !errors.As(err, &refusal) || refusal.Data.Code != code || got.Replayed || len(got.JSON) != 0 {
							t.Fatalf("%s want %s: %+v %v", method, code, got, err)
						}
						after := checkpoint()
						if after.Generation != before.Generation || !bytes.Equal(after.Payload, before.Payload) {
							t.Fatalf("refused %s changed provider checkpoint", method)
						}
					}
					allowScope = false
					generation++
					refuse("not_found")
					allowScope = true
					generation++
					for _, id := range []string{issued.Items[0].ID, tc.target} {
						policy.deniedEndpoint = id
						refuse("forbidden")
					}
					policy.deniedEndpoint = ""
					policy.advance = func() { generation++ }
					refuse("write_conflict")
					policy.advance = nil
					got, err := selected.Call(ctx, method, params, key)
					if err != nil || got.Replayed || checkpoint().Generation != before.Generation+1 {
						t.Fatalf("authorized %s failed: %+v %v", method, got, err)
					}
					if err := rt.Service.CheckScopeAccess(ctx, owner, scope); err != nil {
						t.Fatalf("scope coverage after %s: %v", method, err)
					}
					before = checkpoint()
					replay, err := selected.Call(ctx, method, params, key)
					after := checkpoint()
					if err != nil || !replay.Replayed || !bytes.Equal(replay.JSON, got.JSON) ||
						after.Generation != before.Generation || !bytes.Equal(after.Payload, before.Payload) {
						t.Fatalf("authorized %s replay: %+v %v", method, replay, err)
					}
					allowScope = false
					generation++
					refuse("not_found")
				})
			}
		})
	}
}
