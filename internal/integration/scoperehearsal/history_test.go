package scoperehearsal

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/api/wire"
	"github.com/buildbetter-app/plugs/internal/cli"
	"github.com/buildbetter-app/plugs/internal/client"
	"github.com/buildbetter-app/plugs/internal/core/authz"
	coreevents "github.com/buildbetter-app/plugs/internal/core/events"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/pipeline"
	"github.com/buildbetter-app/plugs/internal/core/restore"
	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/internal/core/viewops"
	"github.com/buildbetter-app/plugs/internal/plugins/authnapikey"
	"github.com/buildbetter-app/plugs/internal/plugins/authzfixed"
	"github.com/buildbetter-app/plugs/internal/server/authzrpc"
	"github.com/buildbetter-app/plugs/internal/server/composition"
	"github.com/buildbetter-app/plugs/internal/server/events"
	"github.com/buildbetter-app/plugs/internal/server/rpc"
	"github.com/buildbetter-app/plugs/internal/server/transport/inprocess"
	"github.com/buildbetter-app/plugs/internal/storage/conformance"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

type missingInterval struct {
	driver.Reader
	missingOperation bool
}

func (m missingInterval) RetainedImageDigest(ctx context.Context) (string, error) {
	return m.Reader.(interface {
		RetainedImageDigest(context.Context) (string, error)
	}).RetainedImageDigest(ctx)
}

func (m missingInterval) VisitRetainedVersionRefs(ctx context.Context, visit func(model.Ref, string) error) error {
	return m.Reader.(interface {
		VisitRetainedVersionRefs(context.Context, func(model.Ref, string) error) error
	}).VisitRetainedVersionRefs(ctx, visit)
}

func (m missingInterval) Changesets(ctx context.Context, cursor *driver.Cursor, limit int) ([]model.Changeset, error) {
	entries, err := m.Reader.Changesets(ctx, cursor, limit)
	if err != nil {
		return nil, err
	}
	result := make([]model.Changeset, 0, len(entries))
	for _, entry := range entries {
		if entry.Revision == model.Natural64(2) {
			if !m.missingOperation {
				continue
			}
			entry.Changes = nil
		}
		result = append(result, entry)
	}
	return result, nil
}

func TestHistoryCaptureRejectsMissingMoveInChangesets(t *testing.T) {
	ctx := context.Background()
	s := openSQLite(t, t.TempDir()+"/db")
	defer s.Close()
	lease, err := s.Lease(ctx, "seed", driver.LeaseTTL)
	if err != nil {
		t.Fatal(err)
	}
	for i, project := range []string{"A", "B", "A"} {
		op := model.OpPatch
		if i == 0 {
			op = model.OpCreate
		}
		_, err := conformance.Seed(ctx, s, lease, driver.ChangesetHeader{}, []conformance.FixtureChange{{Op: op, Kind: "bead", Ref: model.RefByID("item", "0"), Body: testJSON(t, map[string]any{"id": "item", "type": "issue", "project": project, "slug": []any{"first", "second", nil}[i], "fields": map[string]any{"title": "item", "status": "todo"}}), Graph: &conformance.FixtureGraphSource{}}})
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := lease.Release(ctx); err != nil {
		t.Fatal(err)
	}
	meta, err := s.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	r, err := s.Read(ctx, driver.View{At: &meta.Head, Incarnation: meta.Incarnation})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	valid, err := capture(ctx, s, r, meta.HistoryFloor)
	if err != nil || len(valid.input.Versions) != 3 {
		t.Fatalf("complete history: %v, %d versions", err, len(valid.input.Versions))
	}
	// The floor view omits the first version; spelling preservation includes
	// its retired slug and the later root-replacement and clearing transitions.
	floor, err := capture(ctx, s, r, model.Natural64(2))
	if err != nil {
		t.Fatal(err)
	}
	wantSlugs := []retainedSlug{{"item", "first", model.Natural64(1)}, {"item", "second", model.Natural64(2)}, {"item", "", model.Natural64(3)}}
	if !slices.Equal(floor.slugs, wantSlugs) {
		t.Fatalf("retained spelling changes: %+v", floor.slugs)
	}
	for _, tc := range []struct {
		name, want string
		op         bool
	}{{"missing revision", "invalid changeset at revision 3", false}, {"missing operation", "version for \"item\" at 2 differs from changeset", true}} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := capture(ctx, s, missingInterval{r, tc.op}, meta.HistoryFloor)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
		})
	}
}

type disclosureView struct{}

func (disclosureView) GetView(context.Context, model.PrincipalRef, string) (viewops.Definition, error) {
	return viewops.Definition{Filter: &viewops.Filter{Types: []string{"issue"}}}, nil
}

func TestMarkedViewUsesCurrentPointPolicyAndRequiresEventAuthority(t *testing.T) {
	ctx := t.Context()
	const privateID = "private-parent"
	const privateTitle = "Confidential parent"
	by := model.PrincipalRef{Kind: "user", ID: "view-reader"}
	var historical model.Revision
	path, proof, _ := migratedShadowWithSeed(t, 1, func(store driver.Store, lease driver.ActiveLease) (int, uint64) {
		writer := pipeline.New(store, lease, pipeline.WithOntology(service.NewOntology(nil)), pipeline.WithIDGenerator(func() (string, error) { return privateID, nil }))
		changes := model.ChangeSet{Ops: []model.Op{
			{Kind: model.OpCreate, Create: &model.CreateOp{Key: "parent", Type: "issue", Project: "Current", Fields: map[string]any{"title": privateTitle}}},
			{Kind: model.OpLink, Link: &model.LinkOp{From: model.RefByID("task-1", "0"), To: model.Ref{Key: "parent"}, LinkKind: "parent-child"}},
		}}
		commit, err := writer.Apply(ctx, by, changes, model.WriteMeta{Method: "tx.apply", Project: "Current", IdempotencyKey: strings.Repeat("e", 32)})
		if err != nil {
			t.Fatal(err)
		}
		historical = commit.Revision
		return 1, 1
	})
	read := rpc.WithPrincipal(ctx, by)
	for _, dedicated := range []bool{false, true} {
		name := "point_policy"
		if dedicated {
			name = "dedicated_view_policy"
		}
		t.Run(name, func(t *testing.T) {
			var generation uint64
			var denyChild, denyView bool
			var pointCalls, viewCalls, batchCalls int
			var viewDenies bool
			cfg := composition.Config{
				Driver: "sqlite", DSN: path, Project: "Current", ViewReader: disclosureView{},
				ReadPolicyGeneration: func(context.Context) (uint64, error) { return generation, nil },
				Ontology:             &composition.OntologyConfig{Source: service.StaticOntologySource(model.RefByID("ontology/test", "0"))},
				NodeReadAccess: func(_ context.Context, caller model.PrincipalRef, current driver.Reader, ref model.Ref) error {
					pointCalls++
					at := current.Snapshot().At
					if caller.ID != by.ID || at == nil || at.String() != model.Natural64(proof.Commitment.Revision).String() {
						t.Fatalf("historical view authorized against wrong principal or snapshot: %+v @ %v", caller, at)
					}
					switch {
					case ref.ID == privateID || ref.ID == "issues" && denyView:
						return &model.Error{Data: model.ErrorData{Code: "forbidden"}}
					case ref.ID == "task-1" && denyChild:
						return &model.Error{Data: model.ErrorData{Code: "not_found"}}
					default:
						return nil
					}
				},
			}
			if dedicated {
				cfg.AuthorizeRead = func(_ context.Context, caller model.PrincipalRef, resource model.ResourceRef, project string) error {
					viewCalls++
					if caller.ID != by.ID || resource.Kind != "bead" {
						t.Fatalf("unexpected dedicated view subject: %+v %q %+v", caller, project, resource)
					}
					if viewDenies {
						return &model.Error{Data: model.ErrorData{Code: "forbidden"}}
					}
					return nil
				}
				cfg.AuthorizeReadBatch = func(_ context.Context, _ model.PrincipalRef, refs []model.ResourceRef) ([]bool, error) {
					batchCalls++
					decisions := make([]bool, len(refs))
					for i := range decisions {
						decisions[i] = !viewDenies
					}
					return decisions, nil
				}
			}
			rt, err := composition.Open(ctx, cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer rt.Close(context.Background())
			c, err := client.NewScoped(inprocess.New(rt.RPC), model.ScopeSelector{Type: "group", ID: "scope-now"}, "fixture")
			if err != nil {
				t.Fatal(err)
			}
			for _, revoked := range []bool{false, true} {
				generation++
				denyChild = revoked
				reply, err := c.Call(read, "view.run", map[string]any{
					"asOf":       map[string]any{"revision": historical},
					"definition": map[string]any{"filter": map[string]any{"types": []string{"issue"}}},
				}, "")
				if err != nil {
					t.Fatal(err)
				}
				var result struct {
					Items []struct {
						ID     string
						Parent map[string]bool
					}
				}
				if err := json.Unmarshal(reply.JSON, &result); err != nil || bytes.Contains(reply.JSON, []byte(privateID)) || bytes.Contains(reply.JSON, []byte(privateTitle)) {
					t.Fatalf("historical view disclosed a denied row or parent: %s (%v)", reply.JSON, err)
				}
				explanation, explainErr := c.Call(read, "view.explain", map[string]any{"viewId": "issues", "itemId": "task-1"}, "")
				var denied *wire.Error
				if revoked {
					if !errors.As(explainErr, &denied) || denied.Data.Code != "not_found" || len(explanation.JSON) != 0 {
						t.Fatalf("revoked explanation: %s, %v", explanation.JSON, explainErr)
					}
				} else if explainErr != nil || !bytes.Contains(explanation.JSON, []byte("task-1")) {
					t.Fatalf("authorized explanation: %s, %v", explanation.JSON, explainErr)
				}
				count, err := c.Call(read, "view.run", map[string]any{"viewId": "issues", "countOnly": true, "asOf": map[string]any{"revision": historical}}, "")
				var counted struct{ Count *int }
				if err != nil || json.Unmarshal(count.JSON, &counted) != nil || counted.Count == nil || *counted.Count != len(result.Items) {
					t.Fatalf("view count and readable items disagree: %s, %v", count.JSON, err)
				}
				if revoked {
					if len(result.Items) != 0 {
						t.Fatalf("revoked row returned: %s", reply.JSON)
					}
				} else if len(result.Items) != 1 || result.Items[0].ID != "task-1" || len(result.Items[0].Parent) != 1 || !result.Items[0].Parent["exists"] {
					t.Fatalf("expected readable child with an existence-only parent: %s", reply.JSON)
				}
			}
			if dedicated {
				generation++
				denyChild, viewDenies = false, true
				for _, countOnly := range []bool{false, true} {
					reply, err := c.Call(read, "view.run", map[string]any{"viewId": "issues", "countOnly": countOnly, "asOf": map[string]any{"revision": historical}}, "")
					var result struct {
						Items []json.RawMessage
						Count *int
					}
					if err != nil || json.Unmarshal(reply.JSON, &result) != nil || len(result.Items) != 0 || countOnly && (result.Count == nil || *result.Count != 0) {
						t.Fatalf("view policy denial was lost: %s, %v", reply.JSON, err)
					}
				}
			}
			// Revoke the saved view itself while its rows remain readable. Run,
			// explain and the watch resolver must lose the same definition.
			generation++
			denyChild, viewDenies, denyView = false, false, true
			for _, readView := range []struct {
				method string
				params map[string]any
			}{
				{"view.run", map[string]any{"viewId": "issues", "asOf": map[string]any{"revision": historical}}},
				{"view.explain", map[string]any{"viewId": "issues", "itemId": "task-1"}},
			} {
				reply, err := c.Call(read, readView.method, readView.params, "")
				var refused *wire.Error
				if !errors.As(err, &refused) || refused.Data.Code != "not_found" || len(reply.JSON) != 0 {
					t.Fatalf("revoked saved view in %s: %s %v", readView.method, reply.JSON, err)
				}
			}
			binding, err := rt.Views.WatchBinding(ctx, by, "issues")
			var hidden *model.Error
			if !errors.As(err, &hidden) || hidden.Data.Code != "not_found" || binding.PolicyVersion != "" || binding.Incarnation != "" {
				t.Fatalf("revoked saved view produced a watch binding: %+v %v", binding, err)
			}
			if pointCalls == 0 || dedicated && (viewCalls == 0 || batchCalls == 0) {
				t.Fatalf("unexpected authorization routing: point=%d dedicated=%d", pointCalls, viewCalls)
			}
			reply, err := c.Call(read, "event.list", map[string]any{"filter": map[string]any{}, "limit": 10}, "")
			var absent *wire.Error
			if !errors.As(err, &absent) || absent.Data.Code != "method_not_found" || len(reply.JSON) != 0 {
				t.Fatalf("event.list admitted with no event authority: %s %v", reply.JSON, err)
			}
		})
	}
}

type viewReleaseReadiness func()

func (r viewReleaseReadiness) Pending(context.Context, driver.Reader, []model.Ref) (map[string]viewops.ReadinessState, error) {
	r()
	return nil, nil
}

func TestMarkedViewReleaseRechecksRowsSavedDefinitionsAndCounts(t *testing.T) {
	ctx := t.Context()
	path, _, _ := migratedShadow(t, 1)
	by := model.PrincipalRef{Kind: "user", ID: "view-reader"}
	read := rpc.WithPrincipal(ctx, by)
	grant := model.RefByID("view-read-grant", "0")
	var host *composition.Runtime
	setGrant := func(op model.OpKind, enabled bool) {
		t.Helper()
		_, err := conformance.Seed(ctx, host.Store, host.Lease, driver.ChangesetHeader{}, []conformance.FixtureChange{{
			Ref: grant, Kind: "grant", Op: op, Body: testJSON(t, enabled),
		}})
		if err != nil {
			t.Fatal(err)
		}
	}
	var generation uint64
	var governed string
	var duringRender, afterPoint, duringAuthorize func()
	var dedicatedDenied bool
	once := func(hook *func()) {
		if run := *hook; run != nil {
			*hook = nil
			run()
		}
	}
	cfg := composition.Config{
		Driver: "sqlite", DSN: path, Project: "Current", ViewReader: disclosureView{},
		ReadPolicyGeneration: func(context.Context) (uint64, error) { return generation, nil },
		Ontology:             &composition.OntologyConfig{Source: service.StaticOntologySource(model.RefByID("ontology/test", "0"))},
		Readiness:            viewReleaseReadiness(func() { once(&duringRender) }),
		NodeReadAccess: func(ctx context.Context, principal model.PrincipalRef, current driver.Reader, ref model.Ref) error {
			if principal.ID != by.ID {
				t.Fatalf("unexpected principal: %+v", principal)
			}
			if ref.ID != governed {
				return nil
			}
			rows, err := current.Get(ctx, []model.Ref{grant})
			if err != nil {
				return err
			}
			if len(rows) != 1 || string(rows[0].Body) != "true" {
				return ontologyFixtureDenied(ref.ID)
			}
			once(&afterPoint)
			return nil
		},
		AuthorizeRead: func(_ context.Context, _ model.PrincipalRef, r model.ResourceRef, _ string) error {
			once(&duringAuthorize)
			if dedicatedDenied {
				return ontologyFixtureDenied(r.Ref.ID)
			}
			return nil
		},
		AuthorizeReadBatch: func(_ context.Context, _ model.PrincipalRef, refs []model.ResourceRef) ([]bool, error) {
			visible := make([]bool, len(refs))
			for i := range visible {
				visible[i] = !dedicatedDenied
			}
			return visible, nil
		},
	}
	var err error
	host, err = composition.Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer host.Close(context.Background())
	setGrant(model.OpCreate, true)
	for _, tc := range []struct {
		name, method, governed, revokeAt, want string
		saved, count, grouped, summary         bool
	}{
		{name: "inline row", governed: "task-1", revokeAt: "readiness", want: "task-1"},
		{name: "saved row", saved: true, governed: "task-1", revokeAt: "readiness", want: "task-1"},
		{name: "saved definition", saved: true, governed: "issues", revokeAt: "readiness", want: "task-1"},
		{name: "explanation", method: "view.explain", saved: true, governed: "issues", revokeAt: "after saved definition", want: "task-1"},
		{name: "exact count", count: true, governed: "task-1", revokeAt: "point", want: `"count":1`},
		{name: "groups with rows", grouped: true, governed: "task-1", revokeAt: "readiness", want: "task-1"},
		{name: "type counts", grouped: true, summary: true, governed: "task-1", revokeAt: "readiness", want: `"count":1`},
		{name: "host row policy", governed: "task-1", revokeAt: "host policy", want: "task-1"},
		{name: "host batch policy", grouped: true, summary: true, governed: "task-1", revokeAt: "host policy", want: `"count":1`},
		{name: "commit during final decision", governed: "task-1", revokeAt: "release", want: "task-1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			generation++
			governed, dedicatedDenied = tc.governed, false
			setGrant(model.OpPatch, true)
			method := tc.method
			params := map[string]any{}
			if method == "view.explain" {
				params["itemId"] = "task-1"
			} else {
				method = "view.run"
				params["asOf"] = map[string]any{"revision": 2}
				if tc.count {
					params["countOnly"] = true
				}
			}
			if tc.saved {
				params["viewId"] = "issues"
			} else {
				def := map[string]any{"filter": map[string]any{"query": "id=task-1"}, "fields": []string{"fields.title"}}
				if tc.grouped {
					def["groupBy"] = []string{"type"}
				}
				if tc.summary {
					def["fields"] = []string{}
				}
				params["definition"] = def
			}
			result, refusal := dispatchOntologyRead(t, host, read, method, params)
			if refusal != nil || !bytes.Contains(result, []byte(tc.want)) {
				t.Fatalf("stable authority: result=%s error=%+v", result, refusal)
			}
			revoked := false
			revoke := func() {
				setGrant(model.OpPatch, false)
				revoked = true
			}
			switch tc.revokeAt {
			case "readiness":
				duringRender = revoke
			case "point":
				afterPoint = revoke
			case "after saved definition":
				duringAuthorize = revoke
			case "release":
				// Revoke after the release pass samples an allowed decision.
				duringRender = func() { afterPoint = revoke }
			case "host policy":
				// Host-owned policy can change without advancing the ledger.
				duringRender = func() {
					generation++
					dedicatedDenied, revoked = true, true
				}
			}
			result, refusal = dispatchOntologyRead(t, host, read, method, params)
			if !revoked || len(result) != 0 || refusal == nil || refusal.Data.Code != "authz_unavailable" || len(refusal.Data.Details) != 0 {
				t.Fatalf("revoked=%v result=%s error=%+v", revoked, result, refusal)
			}
		})
	}
}

func TestMarkedViewFencesHostPolicyGenerationAtRelease(t *testing.T) {
	ctx := t.Context()
	by := model.PrincipalRef{Kind: "user", ID: "view-reader"}
	const firstID, secondID = "task-1", "view-second"
	var revision model.Revision
	path, _, _ := migratedShadowWithSeed(t, 1, func(store driver.Store, lease driver.ActiveLease) (int, uint64) {
		writer := pipeline.New(store, lease, pipeline.WithOntology(service.NewOntology(nil)), pipeline.WithIDGenerator(func() (string, error) { return secondID, nil }))
		op := model.Op{Kind: model.OpCreate, Create: &model.CreateOp{Type: "issue", Project: "Current", Fields: map[string]any{"title": secondID}}}
		commit, err := writer.Apply(ctx, by, model.ChangeSet{Ops: []model.Op{op}},
			model.WriteMeta{Method: "tx.apply", Project: "Current", IdempotencyKey: strings.Repeat("f", 32)})
		if err != nil {
			t.Fatal(err)
		}
		revision = commit.Revision
		return 1, 1
	})
	for _, name := range []string{"inline_rows", "saved_definition", "exact_count", "grouped_rows", "type_summary", "missing_generation", "unavailable_generation"} {
		t.Run(name, func(t *testing.T) {
			var generation uint64
			var armed, release, revoked, savedChecked, unavailable bool
			var samples, batchCalls int
			var firstChecked, deniedID string
			cfg := composition.Config{
				Driver: "sqlite", DSN: path, Project: "Current", ViewReader: disclosureView{},
				Ontology: &composition.OntologyConfig{Source: service.StaticOntologySource(model.RefByID("ontology/test", "0"))},
				ReadPolicyGeneration: func(context.Context) (uint64, error) {
					samples++
					// Arm after the domain has scanned and rechecked its result.
					// The next point decisions belong to the final RPC release.
					if armed && samples == 2 {
						release = true
					}
					if unavailable {
						return 0, errors.New("fixture-private-policy-source")
					}
					return generation, nil
				},
				NodeReadAccess: func(_ context.Context, who model.PrincipalRef, _ driver.Reader, ref model.Ref) error {
					if who.ID != by.ID {
						t.Fatalf("unexpected caller: %+v", who)
					}
					if ref.ID == deniedID {
						return ontologyFixtureDenied(ref.ID)
					}
					if !release {
						return nil
					}
					if ref.ID == "issues" {
						savedChecked = true
						return nil
					}
					if firstChecked == "" {
						firstChecked = ref.ID
					} else if ref.ID != firstChecked && !revoked {
						// Invalidate an already checked permission, leaving the
						// current row allowed and the SQLite graph untouched.
						deniedID = firstChecked
						if name == "saved_definition" {
							if !savedChecked {
								t.Fatal("saved definition was not yet authorized at release")
							}
							deniedID = "issues"
						}
						generation++
						revoked = true
						unavailable = name == "unavailable_generation"
					}
					return nil
				},
				AuthorizeRead: func(context.Context, model.PrincipalRef, model.ResourceRef, string) error { return nil },
				AuthorizeReadBatch: func(_ context.Context, _ model.PrincipalRef, refs []model.ResourceRef) ([]bool, error) {
					batchCalls++
					visible := make([]bool, len(refs))
					for i := range refs {
						visible[i] = true
					}
					return visible, nil
				},
			}
			if name == "missing_generation" {
				cfg.ReadPolicyGeneration = nil
			}
			host, err := composition.Open(ctx, cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer host.Close(context.Background())
			meta, err := host.Store.Meta(ctx)
			if err != nil {
				t.Fatal(err)
			}
			params := map[string]any{"asOf": map[string]any{"revision": revision}}
			def := map[string]any{"filter": map[string]any{"types": []string{"issue"}}, "fields": []string{"fields.title"}}
			if name == "saved_definition" {
				params["viewId"] = "issues"
			} else {
				params["definition"] = def
			}
			if name == "exact_count" {
				params["countOnly"] = true
			}
			if name == "grouped_rows" || name == "type_summary" {
				def["groupBy"] = []string{"type"}
			}
			if name == "type_summary" {
				def["fields"] = []string{}
			}
			call := func() (json.RawMessage, *wire.Error) {
				return dispatchOntologyRead(t, host, rpc.WithPrincipal(ctx, by), "view.run", params)
			}
			counts := name == "type_summary" || name == "exact_count"
			if name != "missing_generation" {
				result, refusal := call()
				bothRows := bytes.Contains(result, []byte(firstID)) && bytes.Contains(result, []byte(secondID))
				if refusal != nil || counts && (!bytes.Contains(result, []byte(`"count":2`)) || batchCalls == 0) || !counts && !bothRows {
					t.Fatalf("stable two-row report: %s %+v", result, refusal)
				}
			}
			samples, armed = 0, true
			result, refusal := call()
			wantHint := "view read authority changed before release"
			if name == "missing_generation" || name == "unavailable_generation" {
				wantHint = "read policy generation is unavailable"
			}
			if len(result) != 0 || refusal == nil || refusal.Data.Code != "authz_unavailable" || !refusal.Data.Retryable ||
				len(refusal.Data.Details) != 0 || refusal.Data.Hint != wantHint || (name != "missing_generation" && (!revoked || samples != 3)) {
				t.Fatalf("released with changed or missing host authority: result=%s err=%+v samples=%d revoked=%t", result, refusal, samples, revoked)
			}
			after, err := host.Store.Meta(ctx)
			if err != nil || after.Incarnation != meta.Incarnation || after.Head != meta.Head {
				t.Fatalf("host-only change altered graph authority: %+v, %v", after, err)
			}
		})
	}
}

func TestMarkedExplicitIDHistoryAdmitsOnlyBeadsAndPublicMemory(t *testing.T) {
	ctx := t.Context()
	by := model.PrincipalRef{Kind: "user", ID: "user:history-reader"}
	memory := model.RefByID("retained-memory", "0")
	var historical model.Revision
	path, proof, _ := migratedShadowWithSeed(t, 1, func(store driver.Store, lease driver.ActiveLease) (int, uint64) {
		for i, content := range []string{"first memory", "latest memory"} {
			op := model.OpCreate
			if i == 1 {
				op = model.OpPatch
			}
			commit, err := conformance.Seed(ctx, store, lease, driver.ChangesetHeader{}, []conformance.FixtureChange{{
				Ref: memory, Kind: "memory", Op: op, Body: testJSON(t, pipeline.MemoryDocument{ID: memory.ID, Key: "shared", Content: content}),
			}})
			if err != nil {
				t.Fatal(err)
			}
			if i == 0 {
				historical = commit.Revision
			}
		}
		return 0, 2
	})
	head := model.Natural64(proof.Commitment.Revision)
	var revoked bool
	rt, err := composition.Open(ctx, composition.Config{
		Driver: "sqlite", DSN: path, Project: "Current",
		Ontology: &composition.OntologyConfig{Source: service.StaticOntologySource(model.RefByID("ontology/test", "0"))},
		NodeReadAccess: func(_ context.Context, caller model.PrincipalRef, reader driver.Reader, ref model.Ref) error {
			current := reader.Snapshot().At
			if current == nil || *current != head || caller.ID != by.ID || ref.ID != "task-1" {
				t.Fatalf("unexpected bead authority input %v %v %v", current, caller, ref)
			}
			if revoked {
				return &model.Error{Data: model.ErrorData{Code: "forbidden"}}
			}
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close(ctx)
	reader, err := service.ReadAsOf(ctx, rt.Store, nil)
	if err != nil {
		t.Fatal(err)
	}
	edges, err := reader.Query(ctx, driver.Query{Filter: map[string]any{"kind": "edge"}, Limit: 2})
	reader.Close()
	if err != nil || len(edges.Items) != 1 {
		t.Fatalf("expected the published membership edge, got %v (%v)", edges.Items, err)
	}
	// Trusted administrative readers use retained storage history without the
	// node RPC context, including on the same certified store.
	mapping := model.RefByID(model.ScopeMigrationMappingID, "0")
	version, err := rt.Service.HistoryGet(ctx, by, service.HistoryVersionRequest{Ref: mapping, AsOf: service.AsOf{Revision: head}})
	if err != nil || version.Ref.ID != mapping.ID || len(version.Body) == 0 {
		t.Fatalf("trusted mapping history unavailable: %+v %v", version, err)
	}
	t.Run("EmbeddedBindingRequiresNodeAccess", func(t *testing.T) {
		domain := service.New(rt.Store, rt.Lease, pipeline.New(rt.Store, rt.Lease))
		registry, err := rpc.NewRegistry()
		if err != nil {
			t.Fatal(err)
		}
		config := rpc.Config{Incarnation: proof.Commitment.Pins.Incarnation}
		constructors := map[string]func() (*rpc.Server, error){
			"New":         func() (*rpc.Server, error) { return rpc.New(registry, config) },
			"NewForLease": func() (*rpc.Server, error) { return rpc.NewForLease(ctx, registry, config) },
		}
		var before []*rpc.Server
		for _, newServer := range constructors {
			server, err := newServer()
			if err != nil {
				t.Fatal(err)
			}
			before = append(before, server)
		}
		if err := rpc.BindService(registry, domain); err != nil {
			t.Fatal(err)
		}
		for _, server := range before {
			reply := server.Dispatch(ctx, []byte(`{"jsonrpc":"2.0","id":1,"method":"history.get","params":{}}`))
			var response struct{ Error *wire.Error }
			if err := json.Unmarshal(reply, &response); err != nil || response.Error == nil || response.Error.Data.Code != "method_not_found" {
				t.Fatalf("late service binding changed the existing server: %s %v", reply, err)
			}
		}
		for ctor, newServer := range constructors {
			server, err := newServer()
			var unavailable *model.Error
			if server != nil || !errors.As(err, &unavailable) || unavailable.Data.Code != "authz_unavailable" {
				t.Fatalf("%s bound a marked catalog without node access: server=%p err=%v", ctor, server, err)
			}
		}
		trusted, err := domain.HistoryGet(ctx, by, service.HistoryVersionRequest{Ref: mapping, AsOf: service.AsOf{Revision: head}})
		if err != nil || trusted.Ref.ID != mapping.ID || len(trusted.Body) == 0 {
			t.Fatalf("direct history after refused RPC binding: %+v %v", trusted, err)
		}
	})
	t.Run("ForwardedServiceAndIndependentStores", func(t *testing.T) {
		type forwarded struct{ rpc.Service }
		type resolveOnly interface {
			ResolveNodeReference(context.Context, model.PrincipalRef, model.NodeRef, *service.AsOf) (model.Ref, error)
			ResolveScalarNodeReference(context.Context, model.PrincipalRef, string, *service.AsOf) (model.Ref, error)
		}
		type withoutPolicy struct {
			rpc.Service
			resolveOnly
		}
		policyHost := func(point service.NodeReadAccess, options ...service.Option) rpc.Service {
			options = append(options, service.WithNodeReferenceAccess("", point))
			return service.New(rt.Store, rt.Lease, pipeline.New(rt.Store, rt.Lease), options...)
		}
		manager := restore.NewManager(rt.Store, rt.Lease)
		// The second manager has a different store handle. It cannot borrow
		// this service's policy even when both stores report a marked epoch.
		other := restore.NewManager(struct{ driver.Store }{rt.Store}, rt.Lease)
		cases := []struct {
			name     string
			domain   rpc.Service
			admin    *restore.Manager
			txOnly   bool
			admitted bool
		}{
			{name: "nil-point-policy", domain: policyHost(nil)},
			{name: "nil-point-policy-authenticated", domain: policyHost(nil, service.WithAuthorizationInstalled(func() bool { return true }))},
			{name: "nil-point-policy-with-admin", domain: policyHost(nil), admin: manager},
			{name: "explicit-unrestricted-policy", domain: policyHost(func(context.Context, model.PrincipalRef, driver.Reader, model.Ref) error { return nil }), admitted: true},
			{name: "resolver-erased", domain: forwarded{rt.Service}},
			{name: "policy-erased", domain: withoutPolicy{rt.Service, rt.Service}},
			{name: "resolver-erased-with-admin", domain: forwarded{rt.Service}, admin: manager},
			{name: "admin-only", admin: manager},
			{name: "tx-only", domain: forwarded{rt.Service}, txOnly: true},
			{name: "unrelated-marked-admin", domain: rt.Service, admin: other},
			{name: "bound-policy-and-admin", domain: rt.Service, admin: manager, admitted: true},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				registry, err := rpc.NewRegistry()
				if err != nil {
					t.Fatal(err)
				}
				if tc.admin != nil {
					if err := rpc.BindAdmin(registry, tc.admin); err != nil {
						t.Fatal(err)
					}
				}
				if tc.txOnly {
					err = rpc.BindTxApply(registry, tc.domain)
				} else if tc.domain != nil {
					err = rpc.BindService(registry, tc.domain)
				}
				if err != nil {
					t.Fatal(err)
				}
				config := rpc.Config{Incarnation: proof.Commitment.Pins.Incarnation}
				for _, newServer := range []func() (*rpc.Server, error){
					func() (*rpc.Server, error) { return rpc.New(registry, config) },
					func() (*rpc.Server, error) { return rpc.NewForLease(ctx, registry, config) },
				} {
					server, err := newServer()
					if tc.admitted {
						if err != nil {
							t.Fatal(err)
						}
						doc, err := server.OpenRPC(ctx, by)
						if err != nil || !bytes.Contains(doc, []byte(`"node.resolve"`)) {
							t.Fatalf("marked catalog: %v", err)
						}
						continue
					}
					var refused *model.Error
					if server != nil || !errors.As(err, &refused) || refused.Data.Code != "authz_unavailable" {
						t.Fatalf("marked binding: server=%p err=%v", server, err)
					}
				}
			})
		}
	})
	c, err := client.New(inprocess.New(rt.RPC), "", "history-fixture")
	if err != nil {
		t.Fatal(err)
	}
	for _, denied := range []bool{false, true} {
		revoked = denied
		current := rpc.WithPrincipal(ctx, by)
		reply, err := c.Call(current, "memory.get", map[string]any{"id": memory.ID}, "")
		var missing *wire.Error
		if !errors.As(err, &missing) || missing.Data.Code != "not_found" || len(reply.JSON) != 0 {
			t.Fatalf("memory.get with only a bead policy: %s %v", reply.JSON, err)
		}
		reply, err = c.Call(current, "memory.list", map[string]any{}, "")
		var page struct{ Items []service.Memory }
		if err != nil || json.Unmarshal(reply.JSON, &page) != nil || page.Items == nil || len(page.Items) != 0 {
			t.Fatalf("memory.list with only a bead policy: %s %v", reply.JSON, err)
		}
		for _, id := range []string{edges.Items[0].Ref.ID, model.ScopeMigrationMappingID, model.ScopeMigrationMarkerID, "ontology/test", "missing-record", "task-1", memory.ID} {
			ref := model.NodeRefByID(id)
			for _, read := range []struct {
				method string
				params map[string]any
				token  string
			}{
				{"history.get", map[string]any{"ref": ref, "asOf": map[string]any{"revision": historical}}, "first memory"},
				{"history.get", map[string]any{"ref": ref, "asOf": map[string]any{"revision": head}}, "latest memory"},
				{"history.diff", map[string]any{"ref": ref, "fromRevision": historical, "toRevision": head}, "latest memory"},
				{"history.diff", map[string]any{"ref": ref, "fromRevision": head, "toRevision": head}, ""},
			} {
				reply, err := c.Call(rpc.WithPrincipal(ctx, by), read.method, read.params, "")
				if id != "task-1" || denied {
					var refusal *wire.Error
					if !errors.As(err, &refusal) || refusal.Data.Code != "not_found" || len(refusal.Data.Details) != 0 || len(reply.JSON) != 0 {
						t.Fatalf("%s disclosed %s (revoked=%v): %s %v", read.method, id, denied, reply.JSON, err)
					}
					continue
				}
				if err != nil {
					t.Fatalf("%s refused %s (revoked=%v): %v", read.method, id, denied, err)
				}
				want := read.token
				if want == "" {
					want = `"patch":[]`
				} else if id != memory.ID {
					want = "task-1"
				}
				if !bytes.Contains(reply.JSON, []byte(want)) {
					t.Fatalf("%s returned the wrong retained content for %s: %s", read.method, id, reply.JSON)
				}
			}
		}
	}
}

// The independent policy permits every event envelope while withholding its
// images. Even ID-only historical envelopes require current node authority.
type eventEnvelopePolicy struct{ coreevents.AllowAll }

func (eventEnvelopePolicy) Read(context.Context, model.PrincipalRef, model.DurableEvent) (coreevents.Visibility, error) {
	return coreevents.Visibility{Readable: true, Redacted: true}, nil
}

func TestMarkedEventListIntersectsPointPolicyForRetainedOwners(t *testing.T) {
	ctx := t.Context()
	path, proof, _ := migratedShadow(t, 1)
	by := model.PrincipalRef{Kind: "user", ID: "event-reader"}
	denied := ""
	config := composition.Config{
		Driver: "sqlite", DSN: path, Project: "Current",
		Ontology: &composition.OntologyConfig{
			Source:        service.StaticOntologySource(model.RefByID("ontology/test", "0")),
			AuthorizeRead: func(context.Context, model.PrincipalRef, model.ResourceRef, string) error { return nil },
		},
		EventAuthorization: eventEnvelopePolicy{},
		NodeReadAccess: func(_ context.Context, caller model.PrincipalRef, r driver.Reader, ref model.Ref) error {
			if caller.ID != by.ID || r.Snapshot().At == nil || *r.Snapshot().At != model.Natural64(proof.Commitment.Revision) {
				t.Fatalf("retained event used the wrong policy snapshot: %+v %+v", caller, r.Snapshot())
			}
			if ref.ID == denied {
				return &model.Error{Data: model.ErrorData{Code: "forbidden"}}
			}
			return nil
		},
	}
	t.Run("unversioned_host_policy", func(t *testing.T) {
		rt, err := composition.Open(ctx, config)
		if err != nil {
			t.Fatal(err)
		}
		defer rt.Close(context.Background())
		c, err := client.New(inprocess.New(rt.RPC), "", "fixture")
		if err != nil {
			t.Fatal(err)
		}
		reply, err := c.Call(rpc.WithPrincipal(ctx, by), "event.list", map[string]any{"filter": map[string]any{}, "limit": 1}, "")
		var refusal *wire.Error
		if !errors.As(err, &refusal) || refusal.Data.Code != "authz_unavailable" || !refusal.Data.Retryable ||
			len(refusal.Data.Details) != 0 || len(reply.JSON) != 0 {
			t.Fatalf("marked event.list without a host generation: %s %v", reply.JSON, err)
		}
	})
	var generation uint64
	config.ReadPolicyGeneration = func(context.Context) (uint64, error) { return generation, nil }
	rt, err := composition.Open(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close(context.Background())
	c, err := client.New(inprocess.New(rt.RPC), "", "fixture")
	if err != nil {
		t.Fatal(err)
	}
	// Both owners were created in the first changeset. gone-1 was deleted
	// before migration, but its retained event still follows current policy.
	for _, tc := range []struct{ deny, want string }{{"task-1", "gone-1"}, {"gone-1", "task-1"}} {
		denied = tc.deny
		generation++
		reply, err := c.Call(rpc.WithPrincipal(ctx, by), "event.list", map[string]any{"filter": map[string]any{"events": []string{"bead.created"}}, "limit": 1}, "")
		if err != nil {
			t.Fatal(err)
		}
		var page struct{ Events []model.Event }
		if err := json.Unmarshal(reply.JSON, &page); err != nil || len(page.Events) != 1 || page.Events[0].Durable == nil ||
			page.Events[0].Durable.Resource != "bead/"+tc.want || bytes.Contains(reply.JSON, []byte(tc.deny)) {
			t.Fatalf("current denial of %q: %s (%v)", tc.deny, reply.JSON, err)
		}
	}
	t.Run("from_origin_skips_authenticated_migration", func(t *testing.T) {
		denied = "gone-1"
		generation++
		position := coreevents.Position{Incarnation: proof.Commitment.Pins.Incarnation, Revision: model.Natural64(proof.Commitment.Revision)}
		sets, err := (events.Log{Store: rt.Store}).Scan(ctx, position, 1)
		if err != nil || len(sets) != 1 || sets[0].Kind != model.ChangesetMigration || sets[0].Events != nil ||
			len(sets[0].Changes) == 0 || !slices.Contains(sets[0].Changes[0].ChangedPaths, "*") {
			t.Fatalf("expected a rehearsal migration without event descriptors: %v", err)
		}
		materializer := events.HistoryMaterializer{Store: rt.Store}
		internal := 0
		for i, change := range sets[0].Changes {
			if change.Ref.ID != model.ScopeMigrationMarkerID && change.Ref.ID != model.ScopeMigrationMappingID {
				continue
			}
			internal++
			_, _, err := materializer.MaterializeForRead(ctx, sets[0], i)
			if !errors.Is(err, coreevents.ErrInternalChange) {
				t.Fatalf("unauthenticated internal migration change %s: %v", change.Ref.ID, err)
			}
		}
		if internal != 2 {
			t.Fatalf("expected two internal migration changes, got %d", internal)
		}
		var out bytes.Buffer
		session := cli.Session{Client: c, Out: &out, Err: io.Discard}
		err = session.Run(rpc.WithPrincipal(ctx, by), []string{"events", "export", "--event", "bead.created", "--page-size", "1"})
		if err != nil || !bytes.Contains(out.Bytes(), []byte("bead/task-1")) || bytes.Contains(out.Bytes(), []byte(denied)) || bytes.Contains(out.Bytes(), []byte(model.ScopeMigrationMarkerID)) {
			t.Fatalf("authenticated migration export: %s, %v", out.Bytes(), err)
		}
	})
}

// A reader can resume an existing export at a membership event. The cursor
// identifies the position, and each replay still requires both current grants.
func TestMarkedCLIEventExportChecksBothMembershipEndpoints(t *testing.T) {
	ctx := t.Context()
	path, proof, _ := migratedShadow(t, 1)
	by := model.PrincipalRef{Kind: "user", ID: "fixture"}
	key := bytes.Repeat([]byte{42}, 32)
	var hidden string
	var generation uint64
	rt, err := composition.Open(ctx, composition.Config{
		Driver: "sqlite", DSN: path, Project: "Current", CursorKey: key,
		Ontology:             &composition.OntologyConfig{Source: service.StaticOntologySource(model.RefByID("ontology/test", "0")), AuthorizeRead: func(context.Context, model.PrincipalRef, model.ResourceRef, string) error { return nil }},
		EventAuthorization:   coreevents.AllowAll{},
		ReadPolicyGeneration: func(context.Context) (uint64, error) { return generation, nil },
		NodeReadAccess: func(_ context.Context, caller model.PrincipalRef, current driver.Reader, ref model.Ref) error {
			if caller.ID != by.ID || current.Snapshot().At == nil {
				t.Fatal("missing current point check")
			}
			if ref.ID == hidden {
				return &model.Error{Data: model.ErrorData{Code: "forbidden"}}
			}
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close(context.Background())
	target := model.ScopeSelector{Type: "group", ID: "scope-now"}
	runtime := identityOntology(t, rt.Store)
	opts := append(service.NodeIdentityOptions(rt.Store, nil), pipeline.WithOntology(runtime), pipeline.WithAuthorizer(&scopedCreateAccess{}))
	writer := service.New(rt.Store, rt.Lease, pipeline.New(rt.Store, rt.Lease, opts...), service.WithOntology(runtime))
	membership := model.CreateMembership{Relation: "assigned", Properties: model.LinkProperties{"primary": json.RawMessage("true")}}
	created, err := writer.Create(ctx, by, service.CreateRequest{Type: "issue", Name: "Exported item", Membership: &membership}, model.WriteMeta{Scope: &target, IdempotencyKey: strings.Repeat("2c", 16)})
	if err != nil || len(created.Results) != 1 {
		t.Fatalf("scoped create: %v", err)
	}
	item := created.Results[0].Ref.ID
	boundary := coreevents.Position{Incarnation: proof.Commitment.Pins.Incarnation, Revision: created.Revision}
	sets, err := (events.Log{Store: rt.Store}).Scan(ctx, boundary, 1)
	if err != nil || len(sets) != 1 {
		t.Fatalf("membership event changeset: %v", err)
	}
	edgeIndex := slices.IndexFunc(sets[0].Events, func(d model.EventDescriptor) bool { return d.Type == model.EventEdgeCreated })
	if edgeIndex < 1 {
		t.Fatal("membership event must follow its source creation")
	}
	boundary.Index = model.Natural64(uint64(edgeIndex - 1))
	codec, err := events.NewCursorCodec(key)
	if err != nil {
		t.Fatal(err)
	}
	filter := coreevents.Filter{Types: []string{string(model.EventEdgeCreated)}}
	binding, err := events.BindingFor("event.list", filter, by, "", "")
	if err != nil {
		t.Fatal(err)
	}
	cursor, err := codec.Encode(boundary, binding)
	if err != nil {
		t.Fatal(err)
	}
	c, err := client.New(inprocess.New(rt.RPC), "", "export")
	if err != nil {
		t.Fatal(err)
	}
	for _, denied := range []string{item, "", target.ID} {
		hidden = denied
		generation++
		var out bytes.Buffer
		session := cli.Session{Client: c, Out: &out, Err: io.Discard}
		if err := session.Run(rpc.WithPrincipal(ctx, by), []string{"events", "export", "--after", cursor, "--event", string(model.EventEdgeCreated), "--page-size", "1"}); err != nil {
			var problem *wire.Error
			if errors.As(err, &problem) {
				t.Fatalf("event export: %+v", problem.Data)
			}
			t.Fatal(err)
		}
		if denied != "" {
			if out.Len() != 0 {
				t.Fatal("export returned bytes for an unreadable endpoint")
			}
			continue
		}
		var event model.Event
		if err := json.Unmarshal(out.Bytes(), &event); err != nil || event.Durable == nil || event.Durable.Resource != "bead/"+item || !slices.Contains(event.Durable.Changed, "/links/assigned/scope-now/properties/primary") {
			t.Fatalf("expected writer-produced membership event: %v", err)
		}
		for _, token := range []string{target.ID, `"primary":true`} {
			if !bytes.Contains(out.Bytes(), []byte(token)) {
				t.Fatalf("missing authorized event value %q", token)
			}
		}
	}
}

func TestGuardedTypedHistoryAcrossCutover(t *testing.T) {
	ctx := t.Context()
	path, proof, _ := migratedShadow(t, 1)
	store := openSQLite(t, path)
	defer store.Close()
	lease, err := store.Lease(ctx, "guarded-history", driver.LeaseTTL)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Release(ctx)
	scope := model.ScopeSelector{Type: "group", ID: "scope-now"}
	ref := func(id string) model.Ref { return model.RefByID(id, "0") }
	principal := model.PrincipalRef{Kind: "user", ID: "user:history-reader", Caveats: map[string]any{
		"refs": []model.Ref{ref(scope.ID), ref("task-1"), ref("gone-1")},
	}}
	pins := proof.Commitment.Pins
	ns := authz.Namespace{StoreID: pins.StoreID, Incarnation: pins.Incarnation, InstallationID: "fixed", Authority: ref("authority")}
	facts := authzfixed.Facts{
		Namespace:  ns,
		NodeScopes: []authzfixed.NodeScope{{Ref: ref(scope.ID), Type: "team", InstallationID: ns.InstallationID}},
	}
	keys := authnapikey.New(authnapikey.Config{AuthorizationInstalled: func() bool { return true }})
	token, err := keys.Issue(principal, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	app, err := authzrpc.New(ctx, authzrpc.Config{
		Store: store, Lease: lease, Namespace: ns, Facts: authzrpc.StaticFacts{Facts: facts}, Provider: keys,
		Ontology:           identityOntology(t, store),
		HistoricalOntology: service.StaticOntologySource(ref("ontology/test")),
	})
	if err != nil {
		t.Fatal(err)
	}
	after, err := conformance.Seed(ctx, store, lease, driver.ChangesetHeader{}, []conformance.FixtureChange{{
		Ref: ref("config/history-fixture"), Kind: "config", Op: model.OpCreate, Body: []byte(`{}`),
	}})
	if err != nil {
		t.Fatal(err)
	}
	c, err := client.NewScoped(authenticatedFixtureRPC{handler: app.Handler, token: token.Token}, scope, "")
	if err != nil {
		t.Fatal(err)
	}
	readAt := func(at model.Revision) (client.Result, error) {
		return c.Call(ctx, "history.query", map[string]any{"asOf": map[string]any{"revision": at}}, "")
	}
	revisions := []model.Revision{model.Natural64(proof.Commitment.Revision - 1), after.Revision}
	for _, revision := range revisions {
		result, err := readAt(revision)
		if err != nil || !bytes.Contains(result.JSON, []byte("task-1")) || bytes.Contains(result.JSON, []byte("gone-1")) {
			t.Fatalf("authorized history at %s: %s, %v", revision, result.JSON, err)
		}
	}
	// Revoke the credential which could read the scope, then reissue the
	// same subject with a point restriction that still admits the member.
	if !keys.Revoke(token.ID) {
		t.Fatal("history reader credential was not revoked")
	}
	principal.Caveats["refs"] = []model.Ref{ref("task-1")}
	narrow, err := keys.Issue(principal, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	c, err = client.NewScoped(authenticatedFixtureRPC{handler: app.Handler, token: narrow.Token}, scope, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, revision := range revisions {
		result, err := readAt(revision)
		var refusal *wire.Error
		if !errors.As(err, &refusal) || refusal.Data.Code != "not_found" || len(result.JSON) != 0 {
			t.Fatalf("revoked history at %s: %s, %v", revision, result.JSON, err)
		}
	}
}
