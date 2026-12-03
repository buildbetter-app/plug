package ontologyrpc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/buildbetter-app/plugs/internal/api/wire"
	"github.com/buildbetter-app/plugs/internal/core/gedition"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/ontologyops"
	"github.com/buildbetter-app/plugs/internal/server/rpc"
	"github.com/buildbetter-app/plugs/internal/server/transport/inprocess"
)

type spyOntologyService struct {
	calls   int
	method  string
	project string
}

func (s *spyOntologyService) Get(_ context.Context, _ model.PrincipalRef, project string) (ontologyops.Result, error) {
	s.calls++
	s.method = "ontology.get"
	s.project = project
	doc := ontology.DefaultDocument()
	return ontologyops.Result{Revision: model.Natural64(1), Document: &doc, Problems: []ontologyops.Problem{}}, nil
}

func (s *spyOntologyService) Describe(_ context.Context, _ model.PrincipalRef, project, _ string) (ontologyops.Result, error) {
	s.calls++
	s.method = "ontology.describe"
	s.project = project
	doc := ontology.DefaultDocument()
	return ontologyops.Result{Revision: model.Natural64(1), Document: &doc, Problems: []ontologyops.Problem{}}, nil
}

func (s *spyOntologyService) Schema(_ context.Context, _ model.PrincipalRef, project, _, _ string) (map[string]any, error) {
	s.calls++
	s.method = "ontology.schema"
	s.project = project
	return map[string]any{"type": "object"}, nil
}

func (s *spyOntologyService) Check(_ context.Context, _ model.PrincipalRef, project string) (ontologyops.CheckResult, error) {
	s.calls++
	s.method = "ontology.check"
	s.project = project
	return ontologyops.CheckResult{OK: true, Problems: []ontologyops.Problem{}}, nil
}

func (s *spyOntologyService) Plan(_ context.Context, _ model.PrincipalRef, req ontologyops.PlanRequest) (ontologyops.PlanResult, error) {
	s.calls++
	s.method = "ontology.plan"
	s.project = req.Project
	return ontologyops.PlanResult{
		BaseRevision: model.Natural64(1),
		PlanDigest:   strings.Repeat("a", 64),
		Violations:   []model.Violation{},
		Warnings:     []model.Warning{},
		Changes: ontologyops.PlannedRevision{
			Digest:       strings.Repeat("a", 64),
			BaseRevision: model.Natural64(1),
			Principal:    anonymousCaller,
			Source: ontologyops.SourceGuard{
				Ref:      model.RefByID("ontology/spy", model.Natural64(0)),
				Revision: model.Natural64(1),
			},
			Expect: []model.Precondition{},
			Ready:  true,
		},
	}, nil
}

func (s *spyOntologyService) History(_ context.Context, _ model.PrincipalRef, project string, _ model.Revision, _ int) (ontologyops.HistoryResult, error) {
	s.calls++
	s.method = "ontology.history"
	s.project = project
	return ontologyops.HistoryResult{Revisions: []model.Changeset{}}, nil
}

func (s *spyOntologyService) Diff(_ context.Context, _ model.PrincipalRef, project string, from, to model.Revision) (ontologyops.DiffResult, error) {
	s.calls++
	s.method = "ontology.diff"
	s.project = project
	return ontologyops.DiffResult{FromRevision: from, ToRevision: to, Patch: []ontologyops.Patch{}}, nil
}

func newSpyRPC(t *testing.T, spy *spyOntologyService) *inprocess.Transport {
	t.Helper()
	reg, err := rpc.NewFormatGRegistry()
	if err != nil {
		t.Fatal(err)
	}
	if err := Bind(reg, spy); err != nil {
		t.Fatal(err)
	}
	srv, err := rpc.New(reg, rpc.Config{
		Incarnation:      "target-test-inc",
		DefaultProject:   "injected-default-project",
		OntologyRevision: model.Natural64(1),
	})
	if err != nil {
		t.Fatal(err)
	}
	return inprocess.New(srv)
}

func TestManagementTargetRoutesBaseAndCanonicalScope(t *testing.T) {
	spy := &spyOntologyService{}
	transport := newSpyRPC(t, spy)
	scopeSel := model.ScopeSelector{Type: "project", ID: "0000000042"}
	wantScopeKey := gedition.CanonicalScopeKey(scopeSel)

	methods := []struct {
		name  string
		extra string
	}{
		{"ontology.get", ""},
		{"ontology.describe", `,"type":"issue"`},
		{"ontology.schema", `,"type":"issue"`},
		{"ontology.check", ""},
		{"ontology.plan", `,"document":{"types":{}}`},
		{"ontology.history", ""},
		{"ontology.diff", `,"fromRevision":1,"toRevision":2`},
	}

	for _, m := range methods {
		t.Run(m.name+"/base_bypasses_default", func(t *testing.T) {
			spy.calls = 0
			spy.project = "sentinel"
			req := fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":%q,"params":{"target":{"kind":"base"}%s}}`, m.name, m.extra)
			resp, err := transport.RoundTrip(context.Background(), []byte(req))
			if err != nil {
				t.Fatal(err)
			}
			var out struct {
				Result json.RawMessage `json:"result"`
				Error  *wire.Error     `json:"error"`
			}
			if err := json.Unmarshal(resp, &out); err != nil || out.Error != nil || len(out.Result) == 0 {
				t.Fatalf("base target failed for %s: %s (err=%v)", m.name, resp, err)
			}
			if spy.calls != 1 || spy.project != "" {
				t.Fatalf("base target did not bypass default project: calls=%d project=%q", spy.calls, spy.project)
			}
		})

		t.Run(m.name+"/scope_passes_canonical_key", func(t *testing.T) {
			spy.calls = 0
			spy.project = ""
			req := fmt.Sprintf(`{"jsonrpc":"2.0","id":2,"method":%q,"params":{"target":{"kind":"scope","scope":{"type":"project","id":"0000000042"}}%s}}`, m.name, m.extra)
			resp, err := transport.RoundTrip(context.Background(), []byte(req))
			if err != nil {
				t.Fatal(err)
			}
			var out struct {
				Result json.RawMessage `json:"result"`
				Error  *wire.Error     `json:"error"`
			}
			if err := json.Unmarshal(resp, &out); err != nil || out.Error != nil || len(out.Result) == 0 {
				t.Fatalf("scope target failed for %s: %s (err=%v)", m.name, resp, err)
			}
			if spy.calls != 1 || spy.project != wantScopeKey {
				t.Fatalf("scope target got calls=%d project=%q, want %q", spy.calls, spy.project, wantScopeKey)
			}
		})
	}
}

func TestManagementTargetRejectsInvalidAndMixedBeforeDispatch(t *testing.T) {
	spy := &spyOntologyService{}
	transport := newSpyRPC(t, spy)

	cases := []struct {
		name   string
		method string
		params string
	}{
		{"mixed_project_and_base_target", "ontology.get", `{"project":"p","target":{"kind":"base"}}`},
		{"mixed_empty_project_and_base_target", "ontology.get", `{"project":"","target":{"kind":"base"}}`},
		{"mixed_project_and_scope_target", "ontology.schema", `{"project":"p","target":{"kind":"scope","scope":{"type":"project","id":"0000000001"}},"type":"issue"}`},
		{"missing_scope_type", "ontology.get", `{"target":{"kind":"scope","scope":{"id":"0000000001"}}}`},
		{"missing_scope_id", "ontology.describe", `{"target":{"kind":"scope","scope":{"type":"project"}}}`},
		{"slug_in_management_target", "ontology.check", `{"target":{"kind":"scope","scope":{"type":"project","id":"0000000001","slug":"my-slug"}}}`},
		{"slug_only_in_management_target", "ontology.history", `{"target":{"kind":"scope","scope":{"type":"project","slug":"my-slug"}}}`},
		{"unknown_target_field", "ontology.diff", `{"fromRevision":1,"toRevision":2,"target":{"kind":"base","extra":true}}`},
		{"unknown_scope_field", "ontology.plan", `{"document":{"types":{}},"target":{"kind":"scope","scope":{"type":"project","id":"0000000001","extra":1}}}`},
		{"mixed_base_with_scope", "ontology.get", `{"target":{"kind":"base","scope":{"type":"project","id":"0000000001"}}}`},
		{"null_target", "ontology.get", `{"target":null}`},
		{"unknown_kind", "ontology.get", `{"target":{"kind":"workspace"}}`},
		{"schema_missing_project_and_target", "ontology.schema", `{"type":"issue"}`},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			spy.calls = 0
			req := fmt.Sprintf(`{"jsonrpc":"2.0","id":9,"method":%q,"params":%s}`, tc.method, tc.params)
			resp, err := transport.RoundTrip(context.Background(), []byte(req))
			if err != nil {
				t.Fatal(err)
			}
			var out struct {
				Result json.RawMessage `json:"result"`
				Error  *wire.Error     `json:"error"`
			}
			if err := json.Unmarshal(resp, &out); err != nil {
				t.Fatalf("unmarshal response: %v (%s)", err, resp)
			}
			if out.Error == nil || out.Error.Data.Code != "invalid_params" || len(out.Result) != 0 {
				t.Fatalf("want invalid_params refusal, got %s", resp)
			}
			if spy.calls != 0 {
				t.Fatalf("service was dispatched %d times despite invalid target", spy.calls)
			}
		})
	}
}

func TestDispatchDirectTargetDefenseInDepth(t *testing.T) {
	spy := &spyOntologyService{}
	directInvalid := []string{
		`{"project":"p","target":{"kind":"base"}}`,
		`{"target":null}`,
		`{"target":{"kind":"base","scope":{"type":"project","id":"0000000001"}}}`,
		`{"target":{"kind":"scope","scope":{"type":"project","id":"0000000001","slug":"bad"}}}`,
		`{"target":{"kind":"scope","scope":{"type":"project"}}}`,
		`{"target":{"kind":"base","unknown":1}}`,
	}
	for _, raw := range directInvalid {
		spy.calls = 0
		_, err := dispatch(context.Background(), spy, rpc.Call{
			Method:    "ontology.get",
			Params:    json.RawMessage(raw),
			Meta:      wire.Meta{Project: "default-project"},
			Principal: anonymousCaller,
		})
		var domainErr *model.Error
		if !errors.As(err, &domainErr) || domainErr.Data.Code != "invalid_params" {
			t.Fatalf("direct dispatch(%s) got err=%v, want invalid_params", raw, err)
		}
		if spy.calls != 0 {
			t.Fatalf("direct dispatch(%s) invoked service %d times", raw, spy.calls)
		}
	}
}
