package service

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/buildbetter-app/plugs/internal/core/gatestate"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/pipeline"
	"github.com/buildbetter-app/plugs/internal/core/port"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// transitionRecorder stands in for the Writer so these tests observe exactly
// what the typed action route hands to it. It never writes.
type transitionRecorder struct {
	calls   int
	ctx     context.Context
	by      model.PrincipalRef
	cs      model.ChangeSet
	meta    model.WriteMeta
	outcome port.WriteOutcome
}

func (w *transitionRecorder) Apply(ctx context.Context, by model.PrincipalRef, cs model.ChangeSet, meta model.WriteMeta) (model.Commit, error) {
	v, err := w.ApplyWithOutcome(ctx, by, cs, meta)
	return v.Commit, err
}

func (w *transitionRecorder) ApplyWithOutcome(ctx context.Context, by model.PrincipalRef, cs model.ChangeSet, meta model.WriteMeta) (port.WriteOutcome, error) {
	w.calls++
	w.ctx, w.by, w.cs, w.meta = ctx, by, cs, meta
	return w.outcome, nil
}

// transitionHook is an inert obligation hook with a recognizable identity.
type transitionHook struct{ name string }

func (h transitionHook) String() string { return "transition-hook-" + h.name }

func (transitionHook) PlanObligation(context.Context, gatestate.TxReader, gatestate.ObligationRequest) ([]driver.LockRequest, error) {
	return nil, nil
}

func (transitionHook) ConsumeObligation(context.Context, driver.WriteTx, gatestate.ObligationRequest) (gatestate.ObligationReceipt, error) {
	return gatestate.ObligationReceipt{}, nil
}

// boundObligationHook reads the innermost value bound under the pipeline's
// private obligation hook key from the context's String form, which lists
// bindings outermost first and renders a value through its String method or
// its type name. It returns "" when no hook is bound.
func boundObligationHook(ctx context.Context) string {
	const marker = ".WithValue(pipeline.obligationHookKey, "
	text := fmt.Sprint(ctx)
	start := strings.LastIndex(text, marker)
	if start < 0 {
		return ""
	}
	rest := text[start+len(marker):]
	end := strings.Index(rest, ")")
	if end < 0 {
		return ""
	}
	return rest[:end]
}

func transitionFixture(t *testing.T) (*fixture, *transitionRecorder) {
	t.Helper()
	f := setup(t)
	recorder := &transitionRecorder{outcome: port.WriteOutcome{
		Commit:   model.Commit{Revision: model.Natural64(7), Results: []model.OpResult{{Ref: model.RefByID("pl-0123", model.Natural64(0)), Revision: model.Natural64(7)}}, Warnings: []model.Warning{}},
		Replayed: true,
	}}
	f.svc.writer = recorder
	return f, recorder
}

func TestTransitionLowersToOneEmptyPatchUnderNodeTransition(t *testing.T) {
	f, recorder := transitionFixture(t)
	target := model.RefByID("pl-0123", model.Natural64(0))
	revision := model.Natural64(3)
	expect := []model.Precondition{{Ref: target, Revision: &revision}}
	stale := "done"
	in := meta(t)
	in.Return, in.DryRun, in.Traceparent = "minimal", true, "00-0123456789abcdef0123456789abcdef-0123456789abcdef-01"
	// Trusted lowering context belongs to the route, never to the caller's meta.
	in.Method, in.Action, in.TargetStatus = "bead.update", "caller-action", &stale
	out, err := f.svc.TransitionWithOutcome(context.Background(), anonymous, TransitionRequest{ID: target, Action: "publish", Expect: expect}, in)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(out, recorder.outcome) {
		t.Fatalf("outcome was not the Writer's own outcome: %+v", out)
	}
	if recorder.calls != 1 || !reflect.DeepEqual(recorder.by, anonymous) {
		t.Fatalf("writer calls=%d by=%+v", recorder.calls, recorder.by)
	}
	if len(recorder.cs.Ops) != 1 {
		t.Fatalf("lowered ops=%d, want one patch", len(recorder.cs.Ops))
	}
	op := recorder.cs.Ops[0]
	if op.Kind != model.OpPatch || op.Patch == nil || op.Create != nil || op.Close != nil || op.Comment != nil {
		t.Fatalf("lowered op is not a lone patch: %+v", op)
	}
	if op.Patch.Target != target || op.Patch.Fields == nil || len(op.Patch.Fields) != 0 || op.Patch.Name != "" || op.Patch.Slug != nil {
		t.Fatalf("patch must be empty and address only the target: %+v", op.Patch)
	}
	if !reflect.DeepEqual(recorder.cs.Expect, expect) {
		t.Fatalf("expectations were not carried unchanged: %+v", recorder.cs.Expect)
	}
	want := in
	want.Method, want.Action, want.TargetStatus = NodeTransitionMethod, "publish", nil
	if !reflect.DeepEqual(recorder.meta, want) {
		t.Fatalf("write meta = %+v, want %+v", recorder.meta, want)
	}
	encoded, err := json.Marshal(recorder.cs)
	if err != nil || string(encoded) != `{"ops":[{"kind":"patch","target":{"id":"pl-0123","branch":0},"fields":{}}],"expect":[{"ref":{"id":"pl-0123","branch":0},"revision":3}]}` {
		t.Fatalf("lowered change set encodes as %s (%v)", encoded, err)
	}
}

func TestTransitionRefusesBeforeAnyWrite(t *testing.T) {
	target := model.RefByID("pl-0123", model.Natural64(0))
	for _, tc := range []struct {
		name string
		by   model.PrincipalRef
		req  TransitionRequest
		edit func(*model.WriteMeta)
		code model.ErrorCode
	}{
		{name: "empty action", req: TransitionRequest{ID: target}, code: "invalid_params"},
		{name: "key reference", req: TransitionRequest{ID: model.RefByKey("subject"), Action: "publish"}, code: "invalid_params"},
		{name: "empty id", req: TransitionRequest{ID: model.RefByID("", model.Natural64(0)), Action: "publish"}, code: "invalid_params"},
		{name: "other branch", req: TransitionRequest{ID: model.RefByID("pl-0123", model.Natural64(1)), Action: "publish"}, code: "invalid_params"},
		{name: "workflow item", req: TransitionRequest{ID: model.RefByID("workflow:item/run/1", model.Natural64(0)), Action: "publish"}, code: "invalid_params"},
		{name: "missing project", req: TransitionRequest{ID: target, Action: "publish"}, edit: func(m *model.WriteMeta) { m.Project = "" }, code: "project_required"},
		{name: "invalid principal", by: model.PrincipalRef{Kind: "robot", ID: "r-1"}, req: TransitionRequest{ID: target, Action: "publish"}, code: "invalid_params"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, recorder := transitionFixture(t)
			in := meta(t)
			if tc.edit != nil {
				tc.edit(&in)
			}
			by := anonymous
			if tc.by.Kind != "" {
				by = tc.by
			}
			out, err := f.svc.TransitionWithOutcome(context.Background(), by, tc.req, in)
			wantCode(t, err, tc.code)
			if recorder.calls != 0 || !reflect.DeepEqual(out, port.WriteOutcome{}) {
				t.Fatalf("refusal reached the Writer: calls=%d outcome=%+v", recorder.calls, out)
			}
			_, err = f.svc.TransitionWithObligations(context.Background(), by, tc.req, in, transitionHook{name: "unused"})
			wantCode(t, err, tc.code)
			if recorder.calls != 0 {
				t.Fatal("refusal with a bound hook reached the Writer")
			}
		})
	}
}

func TestTransitionObligationHookIsBoundForOneCall(t *testing.T) {
	target := model.RefByID("pl-0123", model.Natural64(0))
	req := TransitionRequest{ID: target, Action: "deploy"}
	outer := pipeline.WithObligationHook(context.Background(), transitionHook{name: "outer"})
	for _, tc := range []struct {
		name string
		call func(*Service) (port.WriteOutcome, error)
		want string
	}{
		{"no hook keeps the refusing default", func(s *Service) (port.WriteOutcome, error) {
			return s.TransitionWithOutcome(context.Background(), anonymous, req, meta(t))
		}, ""},
		{"outcome route keeps a host context hook", func(s *Service) (port.WriteOutcome, error) {
			return s.TransitionWithOutcome(outer, anonymous, req, meta(t))
		}, "transition-hook-outer"},
		{"explicit hook binds that hook", func(s *Service) (port.WriteOutcome, error) {
			return s.TransitionWithObligations(context.Background(), anonymous, req, meta(t), transitionHook{name: "host"})
		}, "transition-hook-host"},
		{"explicit hook shadows an outer hook", func(s *Service) (port.WriteOutcome, error) {
			return s.TransitionWithObligations(outer, anonymous, req, meta(t), transitionHook{name: "host"})
		}, "transition-hook-host"},
		{"nil hook binds the refusing default over an outer hook", func(s *Service) (port.WriteOutcome, error) {
			return s.TransitionWithObligations(outer, anonymous, req, meta(t), nil)
		}, "gatestate.RefuseObligations"},
		{"typed nil hook fails closed", func(s *Service) (port.WriteOutcome, error) {
			return s.TransitionWithObligations(outer, anonymous, req, meta(t), (*transitionHook)(nil))
		}, "gatestate.RefuseObligations"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, recorder := transitionFixture(t)
			if _, err := tc.call(f.svc); err != nil {
				t.Fatal(err)
			}
			if recorder.calls != 1 || recorder.meta.Method != NodeTransitionMethod || recorder.meta.Action != "deploy" {
				t.Fatalf("writer calls=%d meta=%+v", recorder.calls, recorder.meta)
			}
			if got := boundObligationHook(recorder.ctx); got != tc.want {
				t.Fatalf("hook bound for the Writer = %q, want %q (context %v)", got, tc.want, recorder.ctx)
			}
		})
	}
	// The context outside the call never gains the call's hook.
	if got := boundObligationHook(outer); got != "transition-hook-outer" {
		t.Fatalf("caller context changed: %q", got)
	}
}
