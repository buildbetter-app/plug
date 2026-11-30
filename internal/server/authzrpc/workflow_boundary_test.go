package authzrpc

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/buildbetter-app/plugs/internal/core/authz"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/port"
	"github.com/buildbetter-app/plugs/internal/core/scopeclosure"
	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/internal/server/rpc"
	"github.com/buildbetter-app/plugs/internal/storage/conformance"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	workflowplugin "github.com/buildbetter-app/plugs/plugins/workflow"
)

func workflowBoundaryCall(f *workflowClaimNextFixture, method string, ref model.Ref, expect []model.Precondition, meta model.WriteMeta) error {
	ctx := context.Background()
	switch method {
	case "bead.get":
		_, err := f.domain.Get(ctx, f.by, service.GetRequest{ID: ref, Agent: meta.Agent})
		return err
	case "bead.claim":
		_, err := f.domain.ClaimWithOutcome(ctx, f.by, service.ClaimRequest{ID: ref, Expect: expect}, meta)
		return err
	case "bead.comment":
		_, err := f.domain.CommentWithOutcome(ctx, f.by, service.CommentRequest{ID: ref, Body: "private comment", Expect: expect}, meta)
		return err
	case "bead.close":
		_, err := f.domain.CloseWithOutcome(ctx, f.by, service.CloseRequest{ID: ref, Reason: "completed", Expect: expect}, meta)
		return err
	case "bead.claimNext":
		_, err := f.domain.ClaimNextWithOutcome(ctx, f.by, service.ClaimNextRequest{Project: "project"}, meta)
		return err
	default:
		_, err := f.domain.WorkflowInvoke(ctx, f.by, workflowplugin.InvokeRequest{Template: "template", Project: "project", Mode: "ephemeral", Checklist: []workflowplugin.ChecklistItem{{Label: "first", Title: "private invocation"}}}, meta)
		return err
	}
}

func workflowBoundaryError(t *testing.T, err error, code model.ErrorCode) {
	t.Helper()
	var typed *model.Error
	if !errors.As(err, &typed) || typed.Data.Code != code {
		t.Fatalf("want %s, got %v", code, err)
	}
}

func TestWorkflowItemReferenceBoundary(t *testing.T) {
	f := newWorkflowClaimNextFixture(t)
	ref := model.RefByID(f.invoke(t, 300, 2)[0].ID, model.Natural64(0))
	before := workflowWriteCheckpoint(t, f)
	refs := map[string]model.Ref{
		"branch":        model.RefByID(ref.ID, model.Natural64(1)),
		"local-alias":   model.RefByKey(ref.ID),
		"missing-id":    model.RefByID(workflowplugin.ItemPrefix, model.Natural64(0)),
		"short":         model.RefByID(workflowplugin.ItemPrefix+"abc", model.Natural64(0)),
		"uppercase":     model.RefByID(workflowplugin.ItemPrefix+strings.Repeat("A", 32), model.Natural64(0)),
		"extra-segment": model.RefByID(ref.ID+"/extra", model.Natural64(0)),
		"run":           model.RefByID("workflow:run/"+strings.Repeat("a", 32), model.Natural64(0)),
	}
	for name, invalid := range refs {
		for _, method := range []string{"bead.get", "bead.claim", "bead.comment", "bead.close"} {
			t.Run(name+"/"+method, func(t *testing.T) {
				workflowBoundaryError(t, workflowBoundaryCall(f, method, invalid, nil, workflowClaimNextMeta(method, 301)), "invalid_params")
			})
		}
	}
	current, err := f.store.Meta(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.domain.Get(context.Background(), f.by, service.GetRequest{ID: ref, AsOf: &service.AsOf{Revision: current.Head, Incarnation: current.Incarnation}})
	workflowBoundaryError(t, err, "invalid_params")
	version := model.Natural64(1)
	_, err = f.domain.UpdateWithOutcome(context.Background(), f.by, service.UpdateRequest{ID: ref, Fields: map[string]any{"title": "versioned overwrite"}, Expect: []model.Precondition{{Ref: ref, Revision: &version}}}, workflowClaimNextMeta("bead.update", 302))
	workflowBoundaryError(t, err, "invalid_params")
	unknown := model.RefByID(workflowplugin.ItemPrefix+strings.Repeat("0", 32), model.Natural64(0))
	workflowBoundaryError(t, workflowBoundaryCall(f, "bead.get", unknown, nil, workflowClaimNextMeta("bead.get", 303)), "not_found")
	after := workflowWriteCheckpoint(t, f)
	if before.Generation != after.Generation || !bytes.Equal(before.Payload, after.Payload) {
		t.Fatal("invalid or historical reference reached provider mutation")
	}
}

func TestWorkflowUnsupportedOptionsDoNotWriteOrReplay(t *testing.T) {
	for _, method := range []string{"x.workflow.invoke", "bead.claimNext", "bead.claim", "bead.comment", "bead.close"} {
		for _, phase := range []string{"live", "receipt-replay"} {
			for _, option := range []string{"dryRun", "expect"} {
				if option == "expect" && (method == "x.workflow.invoke" || method == "bead.claimNext") {
					continue
				}
				t.Run(method+"/"+phase+"/"+option, func(t *testing.T) {
					f := newWorkflowClaimNextFixture(t)
					ref := model.RefByID(f.invoke(t, 310, 2)[0].ID, model.Natural64(0))
					meta := workflowClaimNextMeta(method, 311)
					if phase == "receipt-replay" {
						if err := workflowBoundaryCall(f, method, ref, nil, meta); err != nil {
							t.Fatal(err)
						}
					}
					before := workflowWriteCheckpoint(t, f)
					var expect []model.Precondition
					if option == "dryRun" {
						meta.DryRun = true
					} else {
						revision := model.Natural64(1)
						expect = []model.Precondition{{Ref: ref, Revision: &revision}}
					}
					workflowBoundaryError(t, workflowBoundaryCall(f, method, ref, expect, meta), "invalid_params")
					after := workflowWriteCheckpoint(t, f)
					if before.Generation != after.Generation || !bytes.Equal(before.Payload, after.Payload) {
						t.Fatal("unsupported option changed workflow state, receipt or audit")
					}
				})
			}
		}
	}
}

func TestWorkflowItemWritesRequireProjectScope(t *testing.T) {
	for _, method := range []string{"bead.claim", "bead.comment", "bead.close"} {
		t.Run(method, func(t *testing.T) {
			f := newWorkflowClaimNextFixture(t)
			ref := model.RefByID(f.invoke(t, 320, 2)[0].ID, model.Natural64(0))
			before := workflowWriteCheckpoint(t, f)
			meta := workflowClaimNextMeta(method, 321)
			meta.Project = ""
			workflowBoundaryError(t, workflowBoundaryCall(f, method, ref, nil, meta), "project_required")
			after := workflowWriteCheckpoint(t, f)
			if before.Generation != after.Generation || !bytes.Equal(before.Payload, after.Payload) {
				t.Fatal("unscoped workflow write reached provider mutation")
			}
		})
	}
}

// A durable external edge remains subject to the Writer's authorization. This
// boundary probe makes any attempted workflow-authority/lookup path fail and
// retains the exact delegate refusal instead of granting a write in the test.
type externalWorkflowBoundaryDelegate struct {
	rpc.Service
	request service.LinkRequest
	called  bool
	refusal error
}

func (d *externalWorkflowBoundaryDelegate) LinkWithOutcome(_ context.Context, _ model.PrincipalRef, req service.LinkRequest, _ model.WriteMeta) (port.WriteOutcome, error) {
	d.called, d.request = true, req
	return port.WriteOutcome{}, d.refusal
}
func (d *externalWorkflowBoundaryDelegate) UnlinkWithOutcome(ctx context.Context, by model.PrincipalRef, req service.LinkRequest, meta model.WriteMeta) (port.WriteOutcome, error) {
	return d.LinkWithOutcome(ctx, by, req, meta)
}
func TestB14GuardedExternalWorkflowSpellingPreservesWriterRefusal(t *testing.T) {
	for _, target := range []string{"workflow:item/0123456789abcdef0123456789abcdef", "workflow:item/ opaque 外部 "} {
		for _, unlink := range []bool{false, true} {
			t.Run(target+map[bool]string{false: "/link", true: "/unlink"}[unlink], func(t *testing.T) {
				denied := &model.Error{Data: model.ErrorData{Code: "forbidden", Hint: "actual delegate refusal"}}
				d := &externalWorkflowBoundaryDelegate{refusal: denied}
				guard := &GuardedService{delegate: d}
				req := service.LinkRequest{From: model.RefByID("ordinary-source", model.Natural64(0)), To: model.RefByID(target, model.Natural64(0)), Kind: "blocks", TargetKind: model.LinkTargetExternal}
				var err error
				if unlink {
					_, err = guard.UnlinkWithOutcome(context.Background(), model.PrincipalRef{}, req, model.WriteMeta{})
				} else {
					_, err = guard.LinkWithOutcome(context.Background(), model.PrincipalRef{}, req, model.WriteMeta{})
				}
				if err != denied || !d.called || d.request.To.ID != target || d.request.TargetKind != model.LinkTargetExternal {
					t.Fatalf("opaque external lost Writer refusal/identity: called=%v request=%+v error=%v", d.called, d.request, err)
				}
			})
		}
	}
}

func TestWorkflowGetProjectsIncomingAndOutgoingOrdinaryNeighbors(t *testing.T) {
	ctx := t.Context()
	f := newWorkflowClaimNextFixture(t)
	f.by = *f.by.Sponsor
	f.app.Checker.chain.Rules = append(f.app.Checker.chain.Rules, &workflowReadRules{namespace: f.app.Namespace})
	run, err := f.provider.Invoke(ctx, f.by, workflowplugin.InvokeRequest{Template: "template", Project: "project", Mode: "ephemeral", Checklist: []workflowplugin.ChecklistItem{{Label: "first", Title: "Item", Type: "task"}}}, workflowClaimNextMeta("x.workflow.invoke", 932))
	if err != nil {
		t.Fatal(err)
	}
	item := model.RefByID(run.Items[0].ID, "0")
	in, out := model.RefByID("incoming-neighbor", "0"), model.RefByID("outgoing-neighbor", "0")
	for i, ref := range []model.Ref{in, out} {
		body, err := json.Marshal(map[string]any{"id": ref.ID, "project": "project", "type": "issue", "fields": map[string]any{"title": ref.ID, "status": "todo"}})
		if err != nil {
			t.Fatal(err)
		}
		_, err = conformance.Seed(ctx, f.store, f.lease, driver.ChangesetHeader{}, []conformance.FixtureChange{{Ref: ref, Kind: "bead", Op: model.OpCreate, Body: body}})
		if err != nil {
			t.Fatal(err)
		}
		from, to := ref, item
		if i == 1 {
			from, to = item, ref
		}
		_, err = f.provider.Link(ctx, f.by, workflowplugin.LinkRequest{From: from, To: to, Kind: "related", Properties: model.LinkProperties{"weight": json.RawMessage("3")}}, workflowClaimNextMeta("bead.link", 933+i))
		if err != nil {
			t.Fatal(err)
		}
	}
	read := func(by model.PrincipalRef) service.GetResult {
		t.Helper()
		got, err := f.app.Service.Get(ctx, by, service.GetRequest{ID: item, Project: "project"})
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	full := read(f.by)
	if len(full.Bead.Links) != 2 {
		t.Fatalf("ordinary neighbors: %+v", full.Bead.Links)
	}
	for _, allowed := range []model.Ref{in, out} {
		by := f.by
		by.Caveats = map[string]any{"refs": []model.Ref{item, f.facts.Projects[0].Ref, allowed}}
		got := read(by)
		if len(got.Bead.Links) != 1 {
			t.Fatalf("want only %s: %+v", allowed.ID, got.Bead.Links)
		}
		link := got.Bead.Links[0]
		if allowed == in && (link.From != in.ID || link.To.ID != item.ID) || allowed == out && (link.From != item.ID || link.To.ID != out.ID) || string(link.Properties["weight"]) != "3" {
			t.Fatalf("wrong permitted relation: %+v", link)
		}
	}
}

type partitionPolicy struct {
	scopePolicy
	selector model.ScopeSelector
	id       string
}

func (p partitionPolicy) ProviderPartition(_ context.Context, id string) (string, bool, error) {
	return "physical", id == p.id, nil
}
func (p partitionPolicy) Member(_ context.Context, id string, selector *model.ScopeSelector) (scopeclosure.MemberPolicy, error) {
	if id != p.id || selector != nil && *selector != p.selector {
		return scopeclosure.MemberPolicy{}, scopeclosure.ErrNotMember
	}
	return scopeclosure.MemberPolicy{Scope: p.selector, Overlay: "workflow-overlay"}, nil
}

func TestMarkedWorkflowAuthorizationProvesProviderPartitionAtEveryStage(t *testing.T) {
	policy := partitionPolicy{id: "workflow:item/one", selector: model.ScopeSelector{Type: "collection", ID: "node"}}
	base := &slice{selected: &policy.selector, scopes: &scopeFactsView{policy: policy}}
	ctx := context.Background()
	ref := model.Ref{ID: policy.id}
	image := []byte(`{"id":"workflow:item/one","project":"physical"}`)
	change := port.Change{Resource: model.ResourceRef{Kind: "workflow_item", Ref: ref}, Before: image, After: image, Op: model.Op{Kind: model.OpPatch}}
	propose := func(ch port.Change, stage port.AuthorizationStage, physical string, want bool) {
		t.Helper()
		p := port.ProposedChange{Changes: []port.Change{ch}, Meta: model.WriteMeta{Method: "bead.update", Project: physical}}
		facts, err := sourceAuthorizationSlice(ctx, base, stage, p, false)
		if want {
			if err != nil || facts != base {
				t.Fatalf("lost scoped authority: %v", err)
			}
		} else {
			workflowBoundaryError(t, err, "forbidden")
		}
	}
	for _, stage := range []port.AuthorizationStage{port.AuthorizeBefore, port.AuthorizeAfter, port.AuthorizeReplay} {
		propose(change, stage, "", true)
		propose(change, stage, "physical", true)
		propose(change, stage, "workflow-overlay", false)
		absent := change
		absent.Resource.Ref = model.Ref{ID: "workflow:item/missing"}
		propose(absent, stage, "physical", false)
		other := model.ScopeSelector{Type: "collection", ID: "foreign"}
		base.selected = &other
		propose(change, stage, "", false)
		base.selected = &policy.selector
	}
	for _, bad := range []string{`{"id":"workflow:item/one","project":"workflow-overlay"}`, `{"id":"other","project":"physical"}`,
		`{"id":"workflow:item/one","Project":"physical"}`, `{"id":"other","id":"workflow:item/one","project":"physical"}`} {
		for _, stage := range []port.AuthorizationStage{port.AuthorizeBefore, port.AuthorizeAfter} {
			ch := change
			ch.Before = []byte(bad)
			propose(ch, stage, "", false)
			ch.Before, ch.After = image, []byte(bad)
			propose(ch, stage, "", false)
		}
	}
	ch := change
	ch.After = nil
	propose(ch, port.AuthorizeAfter, "", false)
	ch.Op.Kind = model.OpClose
	propose(ch, port.AuthorizeAfter, "", true)

	// A slash-shaped name alone cannot refer to a provider item even for
	// an unscoped public read. Source-facing aliases await a pinned resolver.
	base.selected = nil
	ok, err := base.AdmitResource(ctx, authz.Resource{Kind: authz.Bead, Ref: model.Ref{ID: "workflow:item/invented"}})
	if err != nil || ok {
		t.Fatalf("invented provider identity admitted: %v / %v", ok, err)
	}
	ok, err = (&GuardedService{}).sourceReadAddress(ctx, authz.Caller{}, base, ref, "physical", "bead.get")
	if err != nil || ok {
		t.Fatalf("source alias admitted without a pinned resolver: %v / %v", ok, err)
	}
}
