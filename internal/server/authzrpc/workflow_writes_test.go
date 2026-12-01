package authzrpc

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/authz"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/pipeline"
	"github.com/buildbetter-app/plugs/internal/core/port"
	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/internal/server/pluginhost"
	"github.com/buildbetter-app/plugs/internal/server/rpc"
	"github.com/buildbetter-app/plugs/internal/server/transport/httpjson"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	workflowplugin "github.com/buildbetter-app/plugs/plugins/workflow"
)

func workflowWriteParams(t *testing.T, f *workflowClaimNextFixture, method string) map[string]any {
	t.Helper()
	if method == "x.workflow.invoke" {
		return map[string]any{"template": "template", "project": "project", "mode": "ephemeral", "checklist": []workflowplugin.ChecklistItem{{Label: "first", Title: "private first item"}, {Label: "second", Title: "private second item"}}}
	}
	items := f.invoke(t, 200, 2)
	params := map[string]any{"id": model.RefByID(items[0].ID, model.Natural64(0))}
	if method == "bead.comment" {
		params["body"] = "private comment"
	} else {
		params["reason"] = "completed item"
	}
	return params
}

func workflowWriteCall(t *testing.T, f *workflowClaimNextFixture, method string, params map[string]any, key int, project string) workflowClaimNextReply {
	t.Helper()
	issued, err := f.keys.Issue(f.by, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	params["_meta"] = map[string]any{"project": project, "idempotencyKey": fmt.Sprintf("%032x", key), "agent": "client-label"}
	body, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1"+httpjson.Path, bytes.NewReader(body))
	req.RemoteAddr = "127.0.0.1:12345"
	req.Header.Set("Plug-RPC", "1")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+issued.Token)
	response := httptest.NewRecorder()
	f.app.Handler.ServeHTTP(response, req)
	if response.Code != http.StatusOK {
		t.Fatalf("HTTP status=%d", response.Code)
	}
	var got workflowClaimNextReply
	if err := json.Unmarshal(response.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	return got
}

func workflowWriteCheckpoint(t *testing.T, f *workflowClaimNextFixture) driver.Checkpoint {
	t.Helper()
	checkpoint, err := f.store.(driver.CheckpointStore).LoadCheckpoint(context.Background(), "plugin/"+workflowplugin.Alias+"/default/durable")
	if err != nil {
		t.Fatal(err)
	}
	return checkpoint
}

func workflowWriteSuccess(t *testing.T, got workflowClaimNextReply) {
	t.Helper()
	if got.Error != nil || len(got.Result) == 0 || bytes.Equal(got.Result, []byte("null")) {
		t.Fatalf("authorized workflow write failed: %+v result=%s", got.Error, got.Result)
	}
}

func TestWorkflowWritesCurrentProjectPolicy(t *testing.T) {
	for _, method := range []string{"x.workflow.invoke", "bead.comment", "bead.close"} {
		for _, phase := range []string{"live", "receipt-replay"} {
			for _, denial := range []string{"revoked-grant", "inactive-project", "facts-unavailable"} {
				t.Run(method+"/"+phase+"/"+denial, func(t *testing.T) {
					f := newWorkflowClaimNextFixture(t)
					params := workflowWriteParams(t, f, method)
					if phase == "receipt-replay" {
						workflowWriteSuccess(t, workflowWriteCall(t, f, method, params, 201, "project"))
					}
					before := workflowWriteCheckpoint(t, f)
					want := model.ErrorCode("forbidden")
					switch denial {
					case "revoked-grant":
						f.revoke(t)
					case "inactive-project":
						f.facts.Projects[0].Active = false
						if err := f.source.Replace(f.facts); err != nil {
							t.Fatal(err)
						}
					case "facts-unavailable":
						f.app.Checker.source = &workflowClaimNextFacts{FactsSource: f.source, failure: errors.New("facts unavailable")}
						want = "authz_unavailable"
					}
					workflowClaimNextDenied(t, workflowWriteCall(t, f, method, params, 201, "project"), want)
					after := workflowWriteCheckpoint(t, f)
					if before.Generation != after.Generation || !bytes.Equal(before.Payload, after.Payload) {
						t.Fatal("current denial changed the provider checkpoint, receipt or audit")
					}
				})
			}
		}
	}
}

func TestWorkflowWritesCheckImmutableResourceOnEveryRetry(t *testing.T) {
	for _, method := range []string{"x.workflow.invoke", "bead.comment", "bead.close"} {
		t.Run(method, func(t *testing.T) {
			f := newWorkflowClaimNextFixture(t)
			params := workflowWriteParams(t, f, method)
			rules := &workflowClaimNextCheckedRules{RuleSet: f.app.Checker.chain.Rules[0]}
			f.app.Checker.chain.Rules = []authz.RuleSet{rules}
			first := workflowWriteCall(t, f, method, params, 202, "project")
			workflowWriteSuccess(t, first)
			before := workflowWriteCheckpoint(t, f)
			retry := workflowWriteCall(t, f, method, params, 202, "project")
			workflowWriteSuccess(t, retry)
			after := workflowWriteCheckpoint(t, f)
			if !bytes.Equal(first.Result, retry.Result) || before.Generation != after.Generation || !bytes.Equal(before.Payload, after.Payload) {
				t.Fatal("authorized receipt retry changed its result or provider state")
			}
			if len(rules.checks) != 2 {
				t.Fatalf("first write and receipt retry did not each check current policy: %+v", rules.checks)
			}
			for _, req := range rules.checks {
				if req.Action != authz.Modify || req.Resource.Kind != authz.Project || req.Resource.Ref.ID != "project:immutable-claimnext" || req.Method != "" {
					t.Fatalf("wrong current project authority mapping: %+v", req)
				}
			}
		})
	}
}

func TestWorkflowWritesPreflightAuthorityFence(t *testing.T) {
	for _, method := range []string{"x.workflow.invoke", "bead.comment", "bead.close"} {
		t.Run(method, func(t *testing.T) {
			f := newWorkflowClaimNextFixture(t)
			params := workflowWriteParams(t, f, method)
			before := workflowWriteCheckpoint(t, f)
			revoked := false
			f.app.Checker.source = &workflowClaimNextFacts{FactsSource: f.source, onLoad: func() error {
				if !revoked {
					revoked = true
					f.facts.Grants = nil
					return f.source.Replace(f.facts)
				}
				return nil
			}}
			workflowClaimNextDenied(t, workflowWriteCall(t, f, method, params, 203, "project"), "authz_unavailable")
			after := workflowWriteCheckpoint(t, f)
			if !revoked || before.Generation != after.Generation || !bytes.Equal(before.Payload, after.Payload) {
				t.Fatal("changed preflight authority reached the provider checkpoint")
			}
		})
	}
}

// This wrapper changes current authority after a real provider mutation or
// receipt reply. Refusing its response does not establish atomic rollback.
type workflowWriteRevokingDelegate struct {
	*service.Service
	after func()
}

func (d *workflowWriteRevokingDelegate) WorkflowInvoke(ctx context.Context, by model.PrincipalRef, req workflowplugin.InvokeRequest, meta model.WriteMeta) (workflowplugin.InvokeResult, error) {
	out, err := d.Service.WorkflowInvoke(ctx, by, req, meta)
	if err == nil && d.after != nil {
		d.after()
	}
	return out, err
}

func (d *workflowWriteRevokingDelegate) CommentWithOutcome(ctx context.Context, by model.PrincipalRef, req service.CommentRequest, meta model.WriteMeta) (port.WriteOutcome, error) {
	out, err := d.Service.CommentWithOutcome(ctx, by, req, meta)
	if err == nil && d.after != nil {
		d.after()
	}
	return out, err
}

func (d *workflowWriteRevokingDelegate) CloseWithOutcome(ctx context.Context, by model.PrincipalRef, req service.CloseRequest, meta model.WriteMeta) (port.WriteOutcome, error) {
	out, err := d.Service.CloseWithOutcome(ctx, by, req, meta)
	if err == nil && d.after != nil {
		d.after()
	}
	return out, err
}

func TestWorkflowWritesPublicationAuthorityFence(t *testing.T) {
	for _, method := range []string{"x.workflow.invoke", "bead.comment", "bead.close"} {
		for _, phase := range []string{"live", "receipt-replay"} {
			t.Run(method+"/"+phase, func(t *testing.T) {
				f := newWorkflowClaimNextFixture(t)
				params := workflowWriteParams(t, f, method)
				delegate := &workflowWriteRevokingDelegate{Service: f.domain}
				f.app.Service.delegate = delegate
				if phase == "receipt-replay" {
					workflowWriteSuccess(t, workflowWriteCall(t, f, method, params, 204, "project"))
				}
				before := workflowWriteCheckpoint(t, f)
				revoked := false
				delegate.after = func() { revoked = true; f.revoke(t) }
				workflowClaimNextDenied(t, workflowWriteCall(t, f, method, params, 204, "project"), "authz_unavailable")
				after := workflowWriteCheckpoint(t, f)
				if !revoked {
					t.Fatal("authority did not change at the provider result boundary")
				}
				if phase == "live" && after.Generation <= before.Generation {
					t.Fatal("test did not exercise a committed mutation before response refusal")
				}
				if phase == "receipt-replay" && (after.Generation != before.Generation || !bytes.Equal(before.Payload, after.Payload)) {
					t.Fatal("receipt retry mutated provider state")
				}
			})
		}
	}
}

type markedWorkflowWriteDelegate struct{ *workflowWriteRevokingDelegate }

func (markedWorkflowWriteDelegate) NodeReferencesEnabled(context.Context) (bool, error) {
	return true, nil
}

func (d markedWorkflowWriteDelegate) UpdateWithOutcome(ctx context.Context, by model.PrincipalRef, req service.UpdateRequest, meta model.WriteMeta) (port.WriteOutcome, error) {
	return d.afterOutcome(d.Service.UpdateWithOutcome(ctx, by, req, meta))
}

func (d markedWorkflowWriteDelegate) ClaimWithOutcome(ctx context.Context, by model.PrincipalRef, req service.ClaimRequest, meta model.WriteMeta) (port.WriteOutcome, error) {
	// This fixture marks the RPC catalog only. Its provider is on an unmarked
	// ledger, so supply the provider request for that actual storage contract.
	req.Scope = nil
	return d.afterOutcome(d.Service.ClaimWithOutcome(ctx, by, req, meta))
}

func (d markedWorkflowWriteDelegate) LinkWithOutcome(ctx context.Context, by model.PrincipalRef, req service.LinkRequest, meta model.WriteMeta) (port.WriteOutcome, error) {
	return d.afterOutcome(d.Service.LinkWithOutcome(ctx, by, req, meta))
}

func (d markedWorkflowWriteDelegate) UnlinkWithOutcome(ctx context.Context, by model.PrincipalRef, req service.LinkRequest, meta model.WriteMeta) (port.WriteOutcome, error) {
	return d.afterOutcome(d.Service.UnlinkWithOutcome(ctx, by, req, meta))
}

func (d markedWorkflowWriteDelegate) ReplayWorkflowClaimNext(ctx context.Context, by model.PrincipalRef, req service.ClaimNextRequest, meta model.WriteMeta) (*port.WriteOutcome, bool, error) {
	out, found, err := d.Service.ReplayWorkflowClaimNext(ctx, by, req, meta)
	if err == nil && found && d.after != nil {
		d.after()
	}
	return out, found, err
}

func (d markedWorkflowWriteDelegate) afterOutcome(out port.WriteOutcome, err error) (port.WriteOutcome, error) {
	if err == nil && d.after != nil {
		d.after()
	}
	return out, err
}

func TestMarkedWorkflowCommitsKeepSuccessAndReplayUnderCurrentAndRevokedReadback(t *testing.T) {
	for _, route := range []string{"bead.update", "bead.claim", "bead.comment", "bead.close", "bead.link", "bead.unlink", "bead.claimNext", "bead.claimNext/late-fallback"} {
		for _, authority := range []string{"current", "revoked"} {
			t.Run(route+"/"+authority, func(t *testing.T) {
				f := newWorkflowClaimNextFixture(t)
				ctx := rpc.WithPrincipal(t.Context(), f.by)
				store, err := driver.RequireWorkflowCheckpointStore(f.store, f.lease)
				if err != nil {
					t.Fatal(err)
				}
				state, err := pluginhost.NewWorkflowRuntimeState(store, f.lease)
				if err != nil {
					t.Fatal(err)
				}
				f.provider, err = workflowplugin.New(state)
				if err != nil {
					t.Fatal(err)
				}
				f.provider.WithIdentity(workflowplugin.Alias, "default", f.app.Namespace.Incarnation).WithClock(func() time.Time { return f.now })
				revoked := false
				var generation uint64
				var reads []model.Ref
				// Keep the synthetic catalog marker used by the guarded tests.
				// The provider, its joint readback, and its SQLite saves are real.
				f.domain = service.New(f.store, f.lease, pipeline.New(f.store, f.lease), service.WithWorkflow(f.provider),
					service.WithReadPolicyGeneration(func(context.Context) (uint64, error) { return generation, nil }),
					service.WithNodeReferenceAccess("", func(_ context.Context, _ model.PrincipalRef, _ driver.Reader, ref model.Ref) error {
						reads = append(reads, ref)
						if revoked {
							return notFound()
						}
						return nil
					}))
				d := markedWorkflowWriteDelegate{&workflowWriteRevokingDelegate{Service: f.domain}}
				f.app.Service.delegate = d
				f.app.Service.claimNextPage = f.domain.ClaimNextReadyPage
				f.app.Service.commitEmpty = f.domain.CommitClaimNextEmpty
				server := newMarkedWorkflowWriteServer(t, f, ctx)

				items := f.invoke(t, 267, 2)
				ref := model.RefByID(items[0].ID, "0")
				other := model.RefByID(items[1].ID, "0")
				method := route
				params := map[string]any{"id": model.NodeRefByID(ref.ID)}
				switch route {
				case "bead.claimNext/late-fallback":
					method = "bead.claimNext"
					f.app.Service.claimNextPage = func(context.Context, model.PrincipalRef, service.ReadyRequest) (service.BeadPage, error) {
						return service.BeadPage{}, nil
					}
					f.app.Service.commitEmpty = func(ctx context.Context, by model.PrincipalRef, req service.ClaimNextRequest, meta model.WriteMeta, probe port.ClaimNextReadyProbe) (port.WriteOutcome, error) {
						return d.afterOutcome(f.domain.CommitClaimNextEmpty(ctx, by, req, meta, probe))
					}
					fallthrough
				case "bead.claimNext":
					params = map[string]any{"filter": map[string]any{"resources": []model.NodeRef{model.NodeRefByID(ref.ID)}}}
				case "bead.update":
					params["fields"] = map[string]any{"title": "updated title"}
				case "bead.comment":
					params["body"] = "durable comment"
				case "bead.close":
					params["reason"] = "closed after review"
				case "bead.link", "bead.unlink":
					params = map[string]any{"from": model.NodeRefByID(ref.ID), "to": model.NodeRefByID(other.ID), "kind": "related"}
					if route == "bead.unlink" {
						_, err := f.domain.LinkWithOutcome(ctx, f.by, service.LinkRequest{From: ref, To: other, Kind: "related"}, workflowClaimNextMeta("bead.link", 268))
						if err != nil {
							t.Fatal(err)
						}
					}
				}
				grants := f.facts.Grants
				boundaries := 0
				d.after = func() {
					boundaries++
					reads = nil // Count only checks after the provider returned.
					if authority == "revoked" {
						generation++
						revoked = true
						f.revoke(t)
					}
				}
				before := workflowWriteCheckpoint(t, f)
				var firstResult json.RawMessage
				for _, replay := range []bool{false, true} {
					generation++
					reads, revoked = nil, false
					f.facts.Grants = grants
					if err := f.source.Replace(f.facts); err != nil {
						t.Fatal(err)
					}
					reply := markedWorkflowWriteCall(t, ctx, server, method, params, 269)
					workflowWriteSuccess(t, reply)
					if reply.Meta.Replayed != replay {
						t.Fatalf("replayed = %t, want %t", reply.Meta.Replayed, replay)
					}
					if replay && !bytes.Equal(firstResult, reply.Result) {
						t.Fatalf("replay changed the projected result: first=%s replay=%s", firstResult, reply.Result)
					}
					firstResult = reply.Result
					if len(reads) != 1 || reads[0] != ref {
						t.Fatalf("readback point checks = %+v, want %v", reads, ref)
					}
					var commit model.Commit
					if err := json.Unmarshal(reply.Result, &commit); err != nil {
						t.Fatal(err)
					}
					if revoked {
						if len(commit.Results) != 0 || commit.LeaseExpiresAt != nil || commit.LeaseTtlMs != nil || bytes.Contains(reply.Result, []byte(ref.ID)) {
							t.Fatalf("revoked readback leaked the target or lease: %s", reply.Result)
						}
					} else if len(commit.Results) != 1 || commit.Results[0].Ref != ref {
						t.Fatalf("current readback lost the target: %s", reply.Result)
					} else if method == "bead.claim" || method == "bead.claimNext" {
						workflowClaimNextCommit(t, reply)
					}
					after := workflowWriteCheckpoint(t, f)
					if replay && (after.Generation != before.Generation || !bytes.Equal(after.Payload, before.Payload)) {
						t.Fatal("receipt replay changed durable provider state")
					}
					if !replay && (after.Generation != before.Generation+1 || bytes.Equal(after.Payload, before.Payload)) {
						t.Fatal("initial write did not publish one durable provider checkpoint")
					}
					before = after
				}
				if boundaries != 2 {
					t.Fatalf("provider result boundaries exercised = %d, want 2", boundaries)
				}
				if revoked {
					workflowClaimNextDenied(t, markedWorkflowWriteCall(t, ctx, server, method, params, 269), "forbidden")
					after := workflowWriteCheckpoint(t, f)
					if after.Generation != before.Generation || !bytes.Equal(after.Payload, before.Payload) {
						t.Fatal("denial at preflight changed the provider checkpoint")
					}
				}
			})
		}
	}
}

func TestDeniedMarkedClaimNextLeavesExpiredWorkflowReceiptsForAuthorizedCleanup(t *testing.T) {
	f := newWorkflowClaimNextFixture(t)
	ctx := rpc.WithPrincipal(t.Context(), f.by)
	f.app.Service.delegate = markedWorkflowWriteDelegate{&workflowWriteRevokingDelegate{Service: f.domain}}
	server := newMarkedWorkflowWriteServer(t, f, ctx)
	identity, err := service.ClaimNextRequestIdentity(service.ClaimNextRequest{Project: "project"})
	if err != nil {
		t.Fatal(err)
	}
	putEmpty := func(key int) {
		t.Helper()
		meta := workflowClaimNextMeta("bead.claimNext", key)
		meta.ClaimNextIdentity = identity
		if _, found, replayed, err := f.provider.ClaimNext(ctx, f.by, meta.Project, nil, meta); err != nil || found || replayed {
			t.Fatalf("initial empty receipt %d: found=%v replayed=%v error=%v", key, found, replayed, err)
		}
	}
	const expired, retained = 340, 341
	putEmpty(expired)
	f.now = f.now.Add(driver.IdempotencyWindow / 2)
	putEmpty(retained)
	f.now = f.now.Add(driver.IdempotencyWindow / 2)
	before := workflowWriteCheckpoint(t, f)
	grants := f.facts.Grants
	f.revoke(t)
	walks := 0
	f.app.Service.claimNextPage = func(ctx context.Context, by model.PrincipalRef, req service.ReadyRequest) (service.BeadPage, error) {
		walks++
		return f.domain.ClaimNextReadyPage(ctx, by, req)
	}
	call := func(key int) workflowClaimNextReply {
		return markedWorkflowWriteCall(t, ctx, server, "bead.claimNext", map[string]any{}, key)
	}
	for _, key := range []int{retained, expired} {
		workflowClaimNextDenied(t, call(key), "forbidden")
		if (walks != 0) != (key == expired) {
			t.Fatalf("key %d: queue walks=%d, only an expired receipt should reach the live queue", key, walks)
		}
		after := workflowWriteCheckpoint(t, f)
		if after.Generation != before.Generation || !bytes.Equal(after.Payload, before.Payload) {
			t.Fatalf("denied claim for key %d changed the workflow checkpoint", key)
		}
	}
	f.facts.Grants = grants
	if err := f.source.Replace(f.facts); err != nil {
		t.Fatal(err)
	}
	if reply := call(retained); reply.Error != nil || !reply.Meta.Replayed || string(reply.Result) != "null" {
		t.Fatalf("authorized empty replay: %+v", reply)
	}
	after := workflowWriteCheckpoint(t, f)
	if after.Generation != before.Generation+1 || !bytes.Contains(after.Payload, []byte("workflow.receipt.gc")) {
		t.Fatal("authorized replay did not collect the expired receipt")
	}
}

func TestMarkedWorkflowInvokeKeepsSuccessWhenAuthorityChangesAfterWrite(t *testing.T) {
	f := newWorkflowClaimNextFixture(t)
	ctx := rpc.WithPrincipal(t.Context(), f.by)
	delegate := &workflowWriteRevokingDelegate{Service: f.domain}
	f.app.Service.delegate = markedWorkflowWriteDelegate{delegate}
	server := newMarkedWorkflowWriteServer(t, f, ctx)
	before := workflowWriteCheckpoint(t, f)
	delegate.after = func() { f.revoke(t) }
	params := workflowWriteParams(t, f, "x.workflow.invoke")
	delete(params, "project")
	reply := markedWorkflowWriteCall(t, ctx, server, "x.workflow.invoke", params, 266)
	workflowWriteSuccess(t, reply)
	after := workflowWriteCheckpoint(t, f)
	if string(reply.Result) != `{"plane":"ephemeral","items":[]}` || after.Generation <= before.Generation || !bytes.Contains(after.Payload, []byte("private first item")) {
		t.Fatalf("expected committed invocation and bounded response, generation %d to %d, result %s", before.Generation, after.Generation, reply.Result)
	}
}

// These readback tests select the marked wire contract over an unmarked
// ledger. Translate only the fixture selector at the domain boundary so the
// real legacy project grants, provider receipt lookup and SQLite CAS still run.
type markedWorkflowWriteRPC struct{ *GuardedService }

var markedWorkflowTestScope = model.ScopeSelector{Type: "group", ID: "immutable-claimnext"}

func (markedWorkflowWriteRPC) ScopeWorkflowProject(_ context.Context, _ model.PrincipalRef, scope model.ScopeSelector) (string, error) {
	if scope != markedWorkflowTestScope {
		return "", forbidden("unexpected workflow fixture scope")
	}
	return "project", nil
}

func (s markedWorkflowWriteRPC) ClaimNextWithOutcome(ctx context.Context, by model.PrincipalRef, req service.ClaimNextRequest, meta model.WriteMeta) (*port.WriteOutcome, error) {
	req.Scope, meta.Scope = nil, nil
	return s.GuardedService.ClaimNextWithOutcome(model.WithoutScope(ctx), by, req, meta)
}

func (s markedWorkflowWriteRPC) WorkflowInvoke(ctx context.Context, by model.PrincipalRef, req workflowplugin.InvokeRequest, meta model.WriteMeta) (workflowplugin.InvokeResult, error) {
	meta.Scope = nil
	return s.GuardedService.WorkflowInvoke(model.WithoutScope(ctx), by, req, meta)
}

func (s markedWorkflowWriteRPC) ProjectCommitResults(ctx context.Context, by model.PrincipalRef, results []model.OpResult, memoryWrite bool) ([]model.OpResult, bool) {
	ctx = service.WithNodeReferenceCaller(model.WithoutScope(ctx), "project", "fixture")
	return s.GuardedService.ProjectCommitResults(ctx, by, results, memoryWrite)
}

func newMarkedWorkflowWriteServer(t *testing.T, f *workflowClaimNextFixture, ctx context.Context) *rpc.Server {
	t.Helper()
	registry, err := rpc.NewRegistry()
	if err != nil {
		t.Fatal(err)
	}
	if err := rpc.BindService(registry, markedWorkflowWriteRPC{f.app.Service}); err != nil {
		t.Fatal(err)
	}
	server, err := rpc.NewForLease(ctx, registry, rpc.Config{Incarnation: f.app.Namespace.Incarnation, AuthMode: "authenticated"})
	if err != nil {
		t.Fatal(err)
	}
	return server
}

func markedWorkflowWriteCall(t *testing.T, ctx context.Context, server *rpc.Server, method string, params map[string]any, key int) workflowClaimNextReply {
	t.Helper()
	params["_meta"] = map[string]any{"idempotencyKey": fmt.Sprintf("%032x", key), "agent": "fixture", "scope": markedWorkflowTestScope}
	input, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": "marked-write", "method": method, "params": params})
	if err != nil {
		t.Fatal(err)
	}
	var reply workflowClaimNextReply
	if err := json.Unmarshal(server.Dispatch(ctx, input), &reply); err != nil {
		t.Fatal(err)
	}
	return reply
}

func TestB26LifecycleDeniedProjectDoesNotPublish(t *testing.T) {
	for _, method := range []string{"x.workflow.run.promote", "x.workflow.run.demote"} {
		t.Run(method, func(t *testing.T) {
			f := newWorkflowClaimNextFixture(t)
			item := model.RefByID(f.invoke(t, 260, 1)[0].ID, model.Natural64(0))
			before := workflowWriteCheckpoint(t, f)
			f.revoke(t)
			var err error
			if method == "x.workflow.run.promote" {
				_, err = f.app.Service.WorkflowPromote(context.Background(), f.by, workflowplugin.PromoteRequest{Item: item, Target: model.RefByID("ordinary-target", model.Natural64(0))}, workflowClaimNextMeta(method, 261))
			} else {
				_, err = f.app.Service.WorkflowDemote(context.Background(), f.by, workflowplugin.DemoteRequest{Source: model.RefByID("ordinary-source", model.Natural64(0)), Template: "demote", Label: "item"}, workflowClaimNextMeta(method, 261))
			}
			var denied *model.Error
			if !errors.As(err, &denied) || denied.Data.Code != "forbidden" {
				t.Fatalf("project denial=%v", err)
			}
			after := workflowWriteCheckpoint(t, f)
			if before.Generation != after.Generation || !bytes.Equal(before.Payload, after.Payload) {
				t.Fatal("denied lifecycle mutated namespace")
			}
		})
	}
}
