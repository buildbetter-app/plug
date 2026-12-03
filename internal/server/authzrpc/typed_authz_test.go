package authzrpc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/authz"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/ontology/edition2"
	"github.com/buildbetter-app/plugs/internal/core/port"
	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/internal/plugins/authnapikey"
	"github.com/buildbetter-app/plugs/internal/plugins/authzfixed"
	"github.com/buildbetter-app/plugs/internal/plugins/authzpermits"
	"github.com/buildbetter-app/plugs/internal/storage/conformance"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/buildbetter-app/plugs/internal/storage/memory"
)

const (
	typedTestProject   = "v1-project"
	typedOtherProject  = "other-project"
	typedClosedProject = "closed-project"
	typedCreatedAt     = "2026-12-02T00:00:00Z"
	typedGateKey       = "\x00gate/0/deploy"
)

func typedRef(id string) model.Ref { return model.RefByID(id, model.Natural64(0)) }

func typedAuthor() model.PrincipalRef {
	return model.PrincipalRef{Kind: "agent", ID: "agent:v1-author", Sponsor: &model.PrincipalRef{Kind: "user", ID: "user:v1-owner"}}
}

func typedWorker() model.PrincipalRef {
	return model.PrincipalRef{Kind: "agent", ID: "agent:v1-worker", Sponsor: &model.PrincipalRef{Kind: "user", ID: "user:v1-owner"}}
}

// typedTestLayer mirrors the committed V1 extension document. The compiler
// package owns decoding; authorization needs only the compiled catalog.
func typedTestLayer() *edition2.Catalog {
	return &edition2.Catalog{
		Format: edition2.Format,
		Statuses: map[string]edition2.Status{
			"draft": {Key: "draft", Name: "Draft"}, "published": {Key: "published", Name: "Published"},
			"staged": {Key: "staged", Name: "Staged"}, "shipped": {Key: "shipped", Name: "Shipped"},
			"pending": {Key: "pending", Name: "Pending"}, "accepted": {Key: "accepted", Name: "Accepted"}, "declined": {Key: "declined", Name: "Declined"},
		},
		Workflows: map[string]edition2.Workflow{
			"editorial": {Key: "editorial", Statuses: []string{"draft", "published"}, Initial: "draft", Actions: map[string]edition2.Action{
				"publish": {Key: "publish", Workflow: "editorial", From: []string{"draft"}, Targets: []string{"published"}, Default: "published", Guards: []string{"brief_text_approved"}}}},
			"shipment": {Key: "shipment", Statuses: []string{"staged", "shipped"}, Initial: "staged", Actions: map[string]edition2.Action{
				"deploy": {Key: "deploy", Workflow: "shipment", From: []string{"staged"}, Targets: []string{"shipped"}, Default: "shipped",
					Obligation: &edition2.Obligation{Policy: "deploy_review", Gate: edition2.GateBinding{Relation: "review_gate"}, WorkloadFields: []string{"artifact_digest"}, GateType: "review"}}}},
			"assessment": {Key: "assessment", Statuses: []string{"pending", "accepted", "declined"}, Initial: "pending", Actions: map[string]edition2.Action{
				"authorize_release": {Key: "authorize_release", Workflow: "assessment", From: []string{"pending"}, Targets: []string{"accepted"}, Default: "accepted"},
				"reject_release":    {Key: "reject_release", Workflow: "assessment", From: []string{"pending"}, Targets: []string{"declined"}, Default: "declined"}}},
		},
		Types: map[string]edition2.Type{
			"brief":   {Key: "brief", Name: "Brief", Workflow: "editorial", Fields: map[string]edition2.Field{"approved_text": {Key: "approved_text", Kind: edition2.KindBoolean, Write: edition2.WriteOrdinary}}},
			"release": {Key: "release", Name: "Release", Workflow: "shipment", Fields: map[string]edition2.Field{"artifact_digest": {Key: "artifact_digest", Kind: edition2.KindString, Required: true, Write: edition2.WriteCreateOnly}}},
			"review":  {Key: "review", Name: "Review", Workflow: "assessment", AttestationPolicy: "deploy_review"},
		},
		Guards: map[string]edition2.Predicate{"brief_text_approved": {Op: edition2.OpFieldEquals, Path: "fields.approved_text", Value: json.RawMessage(`true`)}},
		EdgeKinds: map[string]edition2.EdgeKind{"review_gate": {Key: "review_gate", Name: "Review gate", SourceTypes: []string{"release"}, TargetTypes: []string{"review"},
			TargetArms: []string{"local"}, OnDelete: "restrict", Protected: true}},
		Policies: map[string]edition2.Policy{"deploy_review": {Key: "deploy_review", OnSuccess: "authorize_release", OnFailure: "reject_release", Disclosure: "visible_summary"}},
	}
}

// typedTestOntology installs the V1 host catalog: the stock edition-1 Beads
// document with the layer's structural projection, and the layer attached.
func typedTestOntology(t *testing.T) *service.Ontology {
	t.Helper()
	layer := typedTestLayer()
	doc, err := ontology.MergeEdition2Projection(ontology.DefaultDocument(), layer)
	if err != nil {
		t.Fatal(err)
	}
	snapshot, problems := ontology.Compile(doc, nil, nil)
	if len(problems) != 0 {
		t.Fatalf("compile problems: %#v", problems)
	}
	snapshot, problems = snapshot.WithEdition2(layer)
	if len(problems) != 0 {
		t.Fatalf("layer problems: %#v", problems)
	}
	return service.NewOntology(snapshot.Effective)
}

// typedV1Tuples are the design's V1 permits.
func typedV1Tuples() []authzpermits.Tuple {
	author := authzpermits.Principal{Kind: "agent", ID: "agent:v1-author", Sponsor: &authzpermits.Principal{Kind: "user", ID: "user:v1-owner"}}
	project := typedRef(typedTestProject)
	return []authzpermits.Tuple{
		{Principal: author, Action: authz.Create, Type: "brief", Project: project},
		{Principal: author, Action: authz.Create, Type: "release", Project: project},
		{Principal: author, Action: authz.Create, Type: "review", Project: project},
		{Principal: author, Action: authz.Transition, Type: "brief", Project: project, TransitionAction: "publish"},
		{Principal: author, Action: authz.Transition, Type: "release", Project: project, TransitionAction: "deploy"},
		{Principal: authzpermits.Principal{Kind: "user", ID: "user:v1-approver"}, Action: authz.Attest, Type: "review", Project: project, Statement: "approve", Issuer: "people_idp"},
		{Principal: authzpermits.Principal{Kind: "service", ID: "service:v1-ci"}, Action: authz.Attest, Type: "review", Project: project, Statement: "ci_pass", Issuer: "build_issuer"},
		{Principal: authzpermits.Principal{Kind: "service", ID: "service:v1-ci"}, Action: authz.Attest, Type: "review", Project: project, Statement: "ci_fail", Issuer: "build_issuer"},
	}
}

type typedFixture struct {
	store  driver.Store
	lease  driver.ActiveLease
	facts  *MutableFacts
	base   authzfixed.Facts
	app    *Composition
	bodies map[string][]byte
}

func typedNode(id, typ, project string, fields map[string]any, links ...string) map[string]any {
	body := map[string]any{"id": id, "type": typ, "project": project, "createdAt": typedCreatedAt, "fields": fields}
	if len(links) != 0 {
		values := make([]any, len(links))
		for i, target := range links {
			values[i] = map[string]any{"to": map[string]any{"id": target}, "kind": "review_gate"}
		}
		body["links"] = values
	}
	return body
}

func typedJSON(t *testing.T, value any) json.RawMessage {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func newTypedFixture(t *testing.T, hierarchy, lifecycle bool) *typedFixture {
	t.Helper()
	ctx := context.Background()
	f := &typedFixture{store: memory.New(), bodies: map[string][]byte{}}
	t.Cleanup(func() { _ = f.store.Close() })
	var err error
	f.lease, err = f.store.Lease(ctx, "typed-authz", driver.LeaseTTL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.lease.Release(ctx) })
	rows := map[string]map[string]any{
		"brief-draft":     typedNode("brief-draft", "brief", typedTestProject, map[string]any{"title": "Draft brief", "status": "draft", "approved_text": true}),
		"brief-published": typedNode("brief-published", "brief", typedTestProject, map[string]any{"title": "Published brief", "status": "published", "approved_text": true}),
		"brief-other":     typedNode("brief-other", "brief", typedOtherProject, map[string]any{"title": "Other brief", "status": "draft", "approved_text": true}),
		"brief-closed":    typedNode("brief-closed", "brief", typedClosedProject, map[string]any{"title": "Closed brief", "status": "draft", "approved_text": true}),
		"release-staged":  typedNode("release-staged", "release", typedTestProject, map[string]any{"title": "Staged release", "status": "staged", "artifact_digest": "sha256:feed"}),
		"release-new":     typedNode("release-new", "release", typedTestProject, map[string]any{"title": "New release", "status": "staged", "artifact_digest": "sha256:cafe"}, "review-new"),
		"review-new":      typedNode("review-new", "review", typedTestProject, map[string]any{"title": "review_gate deploy gate for release-new", "status": "pending"}),
		"issue-open":      typedNode("issue-open", "issue", typedTestProject, map[string]any{"title": "Open issue", "status": "open", "priority": 2}),
	}
	var changes []conformance.FixtureChange
	for id, body := range rows {
		f.bodies[id] = typedJSON(t, body)
		changes = append(changes, conformance.FixtureChange{Ref: typedRef(id), Kind: "bead", Op: model.OpCreate, Body: f.bodies[id]})
	}
	if _, err := conformance.Seed(ctx, f.store, f.lease, driver.ChangesetHeader{}, changes); err != nil {
		t.Fatal(err)
	}
	meta, err := f.store.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	ns := authz.Namespace{StoreID: string(meta.StoreID), Incarnation: meta.Incarnation, InstallationID: "fixed", Authority: typedRef("authority")}
	f.base.Namespace = ns
	for _, project := range []struct {
		name   string
		active bool
	}{{typedTestProject, true}, {typedOtherProject, true}, {typedClosedProject, false}} {
		f.base.Projects = append(f.base.Projects, authzfixed.Project{Ref: typedRef(project.name), Name: project.name, InstallationID: "fixed", Active: project.active})
	}
	for _, project := range []string{typedTestProject, typedOtherProject, typedClosedProject} {
		f.base.Grants = append(f.base.Grants, authz.Grant{Subject: authz.SubjectRef{Kind: "user", ID: "user:v1-owner"}, Scope: authz.Scope{Kind: authz.ProjectScope, Ref: typedRef(project)}, Role: "involved"})
	}
	f.facts, err = NewMutableFacts(f.base)
	if err != nil {
		t.Fatal(err)
	}
	config := Config{
		Store: f.store, Lease: f.lease, Provider: authnapikey.New(authnapikey.Config{AuthorizationInstalled: func() bool { return true }}),
		Facts: f.facts, Namespace: ns, DefaultProject: typedTestProject, Ontology: typedTestOntology(t), Hierarchy: hierarchy,
	}
	if lifecycle {
		config.LifecyclePolicy = &LifecyclePolicyConfig{Ref: typedRef("lifecycle-policy")}
	}
	f.app, err = New(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// install places the permit component in the live chain, as the V1 host
// extension does from BindHost.
func (f *typedFixture) install(t *testing.T, tuples ...authzpermits.Tuple) {
	t.Helper()
	rules, err := authzpermits.New(f.app.Namespace, tuples)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.app.Checker.InstallRuleSet(rules); err != nil {
		t.Fatal(err)
	}
}

func (f *typedFixture) reader(t *testing.T) port.SnapshotReader {
	t.Helper()
	meta, err := f.store.Meta(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	r, err := f.store.Read(context.Background(), driver.View{Incarnation: meta.Incarnation})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Close() })
	return r
}

func (f *typedFixture) authorize(t *testing.T, stage port.AuthorizationStage, proposal port.ProposedChange) error {
	t.Helper()
	_, err := typedRetry(t, func() (struct{}, error) {
		return struct{}{}, f.app.Checker.Authorize(context.Background(), stage, typedDetach(t, proposal), f.reader(t))
	})
	return err
}

// typedRetry repeats one authorization call only when the chain's 50 ms
// per-component wall-clock budget expired: a retryable authz_unavailable
// whose cause is context.DeadlineExceeded, which a heavily loaded host can
// produce. Every other answer, including any other unavailable error, is
// returned unchanged, so each decision assertion applies to the final answer.
func typedRetry[T any](t *testing.T, call func() (T, error)) (T, error) {
	t.Helper()
	var value T
	var err error
	for attempt := 1; attempt <= 5; attempt++ {
		started := time.Now()
		value, err = call()
		if !typedBudgetExpired(err) {
			return value, err
		}
		// Package unit tests only (owner rule): log every retried attempt
		// with its attempt number, error code and elapsed time. Public-wire
		// acceptance cells never retry.
		t.Logf("typed retry attempt %d: code=authz_unavailable cause=%v elapsed=%s", attempt, context.DeadlineExceeded, time.Since(started))
	}
	return value, err
}

func typedBudgetExpired(err error) bool {
	var value *model.Error
	return errors.As(err, &value) && value.Data.Code == "authz_unavailable" && value.Data.Retryable &&
		strings.Contains(value.Message, context.DeadlineExceeded.Error())
}

func (f *typedFixture) deactivate(t *testing.T, project string) {
	t.Helper()
	facts := f.base
	facts.Projects = append([]authzfixed.Project(nil), f.base.Projects...)
	for i := range facts.Projects {
		if facts.Projects[i].Name == project {
			facts.Projects[i].Active = false
		}
	}
	if err := f.facts.Replace(facts); err != nil {
		t.Fatal(err)
	}
}

// typedDetach crosses the same JSON boundary as the Writer's callback clone,
// so absent images arrive as explicit JSON null.
func typedDetach(t *testing.T, proposal port.ProposedChange) port.ProposedChange {
	t.Helper()
	data, err := json.Marshal(proposal)
	if err != nil {
		t.Fatal(err)
	}
	var out port.ProposedChange
	if err := json.Unmarshal(data, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func typedProposal(by model.PrincipalRef, method string, changes ...port.Change) port.ProposedChange {
	return port.ProposedChange{RequestID: "typed-request", Principal: by, Meta: model.WriteMeta{Method: method, Project: typedTestProject}, Changes: changes}
}

func typedCreateChange(t *testing.T, id, key, typ, project string, fields map[string]any, links ...string) port.Change {
	t.Helper()
	return port.Change{Resource: model.ResourceRef{Kind: "bead", Ref: typedRef(id)},
		Op:    model.Op{Kind: model.OpCreate, Create: &model.CreateOp{Kind: model.OpCreate, Key: key, Type: typ, Project: project, Fields: fields}},
		After: typedJSON(t, typedNode(id, typ, project, fields, links...))}
}

// typedReleaseChanges is the Writer proposal of one release create with its
// host-generated gate: the subject create, the gate create and the private
// subject-to-gate edge, all three images final.
func typedReleaseChanges(t *testing.T, subject, gate, project string) []port.Change {
	t.Helper()
	release := typedCreateChange(t, subject, "release", "release", project, map[string]any{"artifact_digest": "sha256:feed"}, gate)
	review := typedCreateChange(t, gate, typedGateKey, "review", project, map[string]any{"title": "review_gate deploy gate for " + subject})
	link := port.Change{Resource: release.Resource, After: release.After,
		Op: model.Op{Kind: model.OpLink, Link: &model.LinkOp{Kind: model.OpLink, From: model.RefByKey("release"), To: model.RefByKey(typedGateKey), LinkKind: "review_gate"}}}
	return []port.Change{release, review, link}
}

func typedBriefCreate(t *testing.T, id, project string) port.Change {
	t.Helper()
	return typedCreateChange(t, id, "", "brief", project, map[string]any{"title": "New brief", "approved_text": false})
}

// typedTransitionChange is the Writer proposal of node.transition: one empty
// patch whose final image may differ only by its dispatched status.
func (f *typedFixture) typedTransitionChange(t *testing.T, id string, mutate func(map[string]any)) port.Change {
	t.Helper()
	change := port.Change{Resource: model.ResourceRef{Kind: "bead", Ref: typedRef(id)},
		Op:     model.Op{Kind: model.OpPatch, Patch: &model.PatchOp{Kind: model.OpPatch, Target: typedRef(id), Fields: map[string]any{}}},
		Before: append(json.RawMessage(nil), f.bodies[id]...), After: append(json.RawMessage(nil), f.bodies[id]...), SetBy: map[string]string{}}
	if mutate != nil {
		var after map[string]any
		if err := json.Unmarshal(f.bodies[id], &after); err != nil {
			t.Fatal(err)
		}
		mutate(after)
		change.After = typedJSON(t, after)
		change.SetBy = map[string]string{"fields.status": "request"}
	}
	return change
}

func typedTransitionProposal(by model.PrincipalRef, action string, changes ...port.Change) port.ProposedChange {
	return port.ProposedChange{RequestID: "typed-transition", Principal: by,
		Meta: model.WriteMeta{Method: "node.transition", Action: action, Project: typedTestProject}, Changes: changes}
}

// typedExpect is one revision precondition on a node.
func typedExpect(id string) model.Precondition {
	revision := model.Natural64(1)
	return model.Precondition{Ref: typedRef(id), Revision: &revision}
}

func typedSetStatus(status string) func(map[string]any) {
	return func(body map[string]any) { body["fields"].(map[string]any)["status"] = status }
}

func typedRequireCode(t *testing.T, err error, code model.ErrorCode) {
	t.Helper()
	var value *model.Error
	if !errors.As(err, &value) || value.Data.Code != code {
		t.Fatalf("error = %v, want %s", err, code)
	}
}

func typedRequireDenied(t *testing.T, err error, hint string) {
	t.Helper()
	var value *model.Error
	if !errors.As(err, &value) || value.Data.Code != "forbidden" || !strings.Contains(value.Data.Hint, hint) {
		t.Fatalf("error = %v (%+v), want forbidden containing %q", err, value, hint)
	}
}

var typedWriteStages = []port.AuthorizationStage{port.AuthorizeBefore, port.AuthorizeAfter}

func TestTypedCreateRequiresTheExactCreatePermit(t *testing.T) {
	for _, hierarchy := range []bool{false, true} {
		for _, lifecycle := range []bool{false, true} {
			t.Run(fmt.Sprintf("hierarchy=%v/lifecycle=%v", hierarchy, lifecycle), func(t *testing.T) {
				release := typedProposal(typedAuthor(), "bead.create", typedReleaseChanges(t, "release-a", "review-a", typedTestProject)...)
				batch := typedProposal(typedAuthor(), "tx.apply", append([]port.Change{typedBriefCreate(t, "brief-a", typedTestProject)}, typedReleaseChanges(t, "release-b", "review-b", typedTestProject)...)...)
				brief := typedProposal(typedAuthor(), "bead.create", typedBriefCreate(t, "brief-b", typedTestProject))

				// CP7 alone grants no create, even to a sponsored Agent whose
				// sponsor is involved and would pass the hierarchy adapter.
				fixed := newTypedFixture(t, hierarchy, lifecycle)
				for _, stage := range typedWriteStages {
					for _, proposal := range []port.ProposedChange{release, batch, brief} {
						typedRequireDenied(t, fixed.authorize(t, stage, proposal), "typed create is not permitted")
					}
				}

				permitted := newTypedFixture(t, hierarchy, lifecycle)
				permitted.install(t, typedV1Tuples()...)
				for _, stage := range typedWriteStages {
					for _, proposal := range []port.ProposedChange{release, batch, brief} {
						if err := permitted.authorize(t, stage, proposal); err != nil {
							t.Fatalf("%s %s: %v", stage, proposal.Meta.Method, err)
						}
					}
				}
				// The Writer's undetached proposal (nil images) is equivalent.
				if _, err := typedRetry(t, func() (struct{}, error) {
					return struct{}{}, permitted.app.Checker.Authorize(context.Background(), port.AuthorizeBefore, release, permitted.reader(t))
				}); err != nil {
					t.Fatal(err)
				}
			})
		}
	}
}

func TestTypedCreateDeniesEveryOtherTuple(t *testing.T) {
	f := newTypedFixture(t, true, true)
	closed := authzpermits.Tuple{Principal: authzpermits.Principal{Kind: "agent", ID: "agent:v1-author", Sponsor: &authzpermits.Principal{Kind: "user", ID: "user:v1-owner"}},
		Action: authz.Create, Type: "brief", Project: typedRef(typedClosedProject)}
	f.install(t, append(typedV1Tuples(), closed)...)
	sponsoredBy := func(user string) model.PrincipalRef {
		p := typedAuthor()
		p.Sponsor = &model.PrincipalRef{Kind: "user", ID: user}
		return p
	}
	caveated := typedAuthor()
	caveated.Caveats = map[string]any{"actions": []any{"create"}}
	unsponsored := typedAuthor()
	unsponsored.Sponsor = nil
	noProject := typedProposal(typedAuthor(), "bead.create", typedCreateChange(t, "brief-c", "", "brief", "", map[string]any{"title": "No project"}))
	noProject.Meta.Project = ""
	for _, row := range []struct {
		name     string
		proposal port.ProposedChange
		hint     string
	}{
		{"another agent", typedProposal(typedWorker(), "bead.create", typedReleaseChanges(t, "release-c", "review-c", typedTestProject)...), "typed create is not permitted"},
		{"the sponsor user", typedProposal(model.PrincipalRef{Kind: "user", ID: "user:v1-owner"}, "bead.create", typedBriefCreate(t, "brief-d", typedTestProject)), "typed create is not permitted"},
		{"another sponsor", typedProposal(sponsoredBy("user:v1-reader"), "bead.create", typedBriefCreate(t, "brief-e", typedTestProject)), "typed create is not permitted"},
		{"no sponsor", typedProposal(unsponsored, "bead.create", typedBriefCreate(t, "brief-f", typedTestProject)), "typed create is not permitted"},
		{"caveated author", typedProposal(caveated, "bead.create", typedBriefCreate(t, "brief-g", typedTestProject)), "typed create is not permitted"},
		{"another project", typedProposal(typedAuthor(), "bead.create", typedReleaseChanges(t, "release-d", "review-d", typedOtherProject)...), "typed create is not permitted"},
		// Project registry state is never disclosed before the permit: an
		// inactive, unregistered or absent project refuses like a missing
		// permit.
		{"inactive project", typedProposal(typedAuthor(), "bead.create", typedBriefCreate(t, "brief-h", typedClosedProject)), typedCreateDenied},
		{"unregistered project", typedProposal(typedAuthor(), "bead.create", typedBriefCreate(t, "brief-i", "missing-project")), typedCreateDenied},
		{"no project", noProject, typedCreateDenied},
	} {
		t.Run(row.name, func(t *testing.T) {
			for _, stage := range typedWriteStages {
				typedRequireDenied(t, f.authorize(t, stage, row.proposal), row.hint)
			}
		})
	}
	t.Run("wrong type", func(t *testing.T) {
		author := authzpermits.Principal{Kind: "agent", ID: "agent:v1-author", Sponsor: &authzpermits.Principal{Kind: "user", ID: "user:v1-owner"}}
		project := typedRef(typedTestProject)
		// The subject permit alone does not create its generated gate, and a
		// release or review permit is not a brief permit.
		g := newTypedFixture(t, true, true)
		g.install(t,
			authzpermits.Tuple{Principal: author, Action: authz.Create, Type: "release", Project: project},
			authzpermits.Tuple{Principal: author, Action: authz.Transition, Type: "brief", Project: project, TransitionAction: "publish"})
		for _, proposal := range []port.ProposedChange{
			typedProposal(typedAuthor(), "bead.create", typedReleaseChanges(t, "release-e", "review-e", typedTestProject)...),
			typedProposal(typedAuthor(), "bead.create", typedBriefCreate(t, "brief-j", typedTestProject)),
		} {
			for _, stage := range typedWriteStages {
				typedRequireDenied(t, g.authorize(t, stage, proposal), "typed create is not permitted")
			}
		}
		if err := g.authorize(t, port.AuthorizeBefore, typedProposal(typedAuthor(), "bead.create", typedCreateChange(t, "release-f", "", "release", typedTestProject, map[string]any{"artifact_digest": "sha256:feed"}))); err != nil {
			t.Fatalf("the exact release permit was refused: %v", err)
		}
	})
}

func TestTypedCreateRefusesMixedAndUnsupportedCompositions(t *testing.T) {
	f := newTypedFixture(t, true, true)
	f.install(t, typedV1Tuples()...)
	brief := func() port.Change { return typedBriefCreate(t, "brief-k", typedTestProject) }
	issue := typedCreateChange(t, "issue-new", "", "issue", typedTestProject, map[string]any{"title": "New issue"})
	patchIssue := port.Change{Resource: model.ResourceRef{Kind: "bead", Ref: typedRef("issue-open")},
		Op:     model.Op{Kind: model.OpPatch, Patch: &model.PatchOp{Kind: model.OpPatch, Target: typedRef("issue-open"), Fields: map[string]any{"title": "Renamed"}}},
		Before: f.bodies["issue-open"], After: f.bodies["issue-open"]}
	linked := typedCreateChange(t, "brief-l", "linked", "brief", typedTestProject, map[string]any{"title": "Linked"}, "issue-open")
	linkOut := port.Change{Resource: linked.Resource, After: linked.After,
		Op: model.Op{Kind: model.OpLink, Link: &model.LinkOp{Kind: model.OpLink, From: model.RefByKey("linked"), To: typedRef("issue-open"), LinkKind: "review_gate"}}}
	releaseChanges := typedReleaseChanges(t, "release-g", "review-g", typedTestProject)
	unlink := releaseChanges[2]
	unlink.Op = model.Op{Kind: model.OpUnlink, Link: &model.LinkOp{Kind: model.OpUnlink, From: model.RefByKey("release"), To: model.RefByKey(typedGateKey), LinkKind: "review_gate"}}
	external := releaseChanges[2]
	external.Op = model.Op{Kind: model.OpLink, Link: &model.LinkOp{Kind: model.OpLink, TargetKind: model.LinkTargetExternal, From: model.RefByKey("release"), To: typedRef("external:ci/run"), LinkKind: "review_gate"}}
	withParent := brief()
	parent := typedRef("brief-draft")
	withParent.Op.Create.Parent = &parent
	withMember := func(key string, value any) port.Change {
		change := brief()
		var body map[string]any
		if err := json.Unmarshal(change.After, &body); err != nil {
			t.Fatal(err)
		}
		body[key] = value
		change.After = typedJSON(t, body)
		return change
	}
	existing := brief()
	existing.Before = f.bodies["brief-draft"]
	retyped := brief()
	retyped.After = typedJSON(t, typedNode("brief-k", "release", typedTestProject, map[string]any{"title": "New brief"}))
	moved := brief()
	moved.After = typedJSON(t, typedNode("brief-k", "brief", typedOtherProject, map[string]any{"title": "New brief"}))
	disguised := issue
	disguised.After = typedJSON(t, typedNode("issue-new", "brief", typedTestProject, map[string]any{"title": "New issue"}))
	expecting := typedProposal(typedAuthor(), "bead.create", brief())
	expecting.Expect = []model.Precondition{typedExpect("brief-draft")}
	for _, row := range []struct {
		name     string
		proposal port.ProposedChange
		hint     string
	}{
		{"owned and ordinary creates", typedProposal(typedAuthor(), "tx.apply", brief(), issue), typedMixedHint},
		{"ordinary create first", typedProposal(typedAuthor(), "tx.apply", issue, brief()), typedMixedHint},
		{"owned create and existing patch", typedProposal(typedAuthor(), "tx.apply", brief(), patchIssue), typedMixedHint},
		{"edge to an existing node", typedProposal(typedAuthor(), "tx.apply", linked, linkOut), typedMixedHint},
		{"image edge to an existing node", typedProposal(typedAuthor(), "bead.create", linked), typedMixedHint},
		{"unlink", typedProposal(typedAuthor(), "bead.create", releaseChanges[0], releaseChanges[1], unlink), typedMixedHint},
		{"external edge", typedProposal(typedAuthor(), "bead.create", releaseChanges[0], releaseChanges[1], external), typedMixedHint},
		{"parent", typedProposal(typedAuthor(), "bead.create", withParent), "parent"},
		{"labels", typedProposal(typedAuthor(), "bead.create", withMember("labels", []any{"secret"})), "unsupported typed create assignment"},
		{"metadata", typedProposal(typedAuthor(), "bead.create", withMember("metadata", map[string]any{"k": "v"})), "unsupported typed create assignment"},
		{"owner", typedProposal(typedAuthor(), "bead.create", withMember("owner", "user:v1-owner")), "unsupported typed create assignment"},
		{"existing node", typedProposal(typedAuthor(), "bead.create", existing), "typed create requires a new node"},
		{"image type", typedProposal(typedAuthor(), "bead.create", retyped), "invalid typed create image"},
		{"image project", typedProposal(typedAuthor(), "bead.create", moved), "typed create project differs"},
		{"owned image of an ordinary create", typedProposal(typedAuthor(), "bead.create", disguised), typedMixedHint},
		{"expectation", expecting, "expectations"},
		{"claim method", typedProposal(typedAuthor(), "bead.claim", brief()), "unsupported typed create method"},
	} {
		t.Run(row.name, func(t *testing.T) {
			for _, stage := range typedWriteStages {
				typedRequireDenied(t, f.authorize(t, stage, row.proposal), row.hint)
			}
		})
	}
	t.Run("seeded identifier", func(t *testing.T) {
		taken := typedCreateChange(t, "brief-draft", "", "brief", typedTestProject, map[string]any{"title": "Taken"})
		typedRequireDenied(t, f.authorize(t, port.AuthorizeBefore, typedProposal(typedAuthor(), "bead.create", taken)), "typed create requires a new node")
	})
}

func TestTypedCreateReplayRechecksCurrentAuthority(t *testing.T) {
	replayOf := func(id, typ string, after json.RawMessage) port.ProposedChange {
		change := port.Change{Resource: model.ResourceRef{Kind: "bead", Ref: typedRef(id)},
			Op:    model.Op{Kind: model.OpCreate, Create: &model.CreateOp{Kind: model.OpCreate, Key: "release", Type: typ, Project: typedTestProject, Fields: map[string]any{"artifact_digest": "sha256:cafe"}}},
			After: after}
		return typedProposal(typedAuthor(), "bead.create", change)
	}
	f := newTypedFixture(t, true, true)
	f.install(t, typedV1Tuples()...)
	// The receipt names only the caller's subject; its generated gate edge is
	// private and is not part of the replayed results.
	for _, after := range []json.RawMessage{f.bodies["release-new"], nil} {
		if err := f.authorize(t, port.AuthorizeReplay, replayOf("release-new", "release", after)); err != nil {
			t.Fatalf("current permit replay: %v", err)
		}
	}
	typedRequireDenied(t, f.authorize(t, port.AuthorizeReplay, replayOf("release-gone", "release", nil)), typedCreateDenied)
	typedRequireDenied(t, f.authorize(t, port.AuthorizeReplay, replayOf("brief-draft", "release", nil)), typedCreateDenied)

	fixed := newTypedFixture(t, true, true)
	typedRequireDenied(t, fixed.authorize(t, port.AuthorizeReplay, replayOf("release-new", "release", fixed.bodies["release-new"])), "typed create is not permitted")

	f.deactivate(t, typedTestProject)
	typedRequireDenied(t, f.authorize(t, port.AuthorizeReplay, replayOf("release-new", "release", f.bodies["release-new"])), typedCreateDenied)
}

func TestTypedTransitionRequiresTheExactActionPermit(t *testing.T) {
	for _, hierarchy := range []bool{false, true} {
		for _, lifecycle := range []bool{false, true} {
			t.Run(fmt.Sprintf("hierarchy=%v/lifecycle=%v", hierarchy, lifecycle), func(t *testing.T) {
				fixed := newTypedFixture(t, hierarchy, lifecycle)
				f := newTypedFixture(t, hierarchy, lifecycle)
				f.install(t, typedV1Tuples()...)
				for _, stage := range typedWriteStages {
					var mutate func(map[string]any)
					if stage == port.AuthorizeAfter {
						mutate = typedSetStatus("published")
					}
					publish := typedTransitionProposal(typedAuthor(), "publish", f.typedTransitionChange(t, "brief-draft", mutate))
					typedRequireDenied(t, fixed.authorize(t, stage, publish), "typed transition is not permitted")
					if err := f.authorize(t, stage, publish); err != nil {
						t.Fatalf("%s: %v", stage, err)
					}
					publish.Expect = []model.Precondition{typedExpect("brief-draft")}
					if err := f.authorize(t, stage, publish); err != nil {
						t.Fatalf("%s with its own expectation: %v", stage, err)
					}
				}
				deploy := typedTransitionProposal(typedAuthor(), "deploy", f.typedTransitionChange(t, "release-staged", typedSetStatus("shipped")))
				if err := f.authorize(t, port.AuthorizeAfter, deploy); err != nil {
					t.Fatalf("deploy: %v", err)
				}
			})
		}
	}
}

func TestTypedTransitionDeniesEveryOtherAction(t *testing.T) {
	f := newTypedFixture(t, true, true)
	closed := authzpermits.Tuple{Principal: authzpermits.Principal{Kind: "agent", ID: "agent:v1-author", Sponsor: &authzpermits.Principal{Kind: "user", ID: "user:v1-owner"}},
		Action: authz.Transition, Type: "brief", Project: typedRef(typedClosedProject), TransitionAction: "publish"}
	f.install(t, append(typedV1Tuples(), closed)...)
	draft := func() port.Change { return f.typedTransitionChange(t, "brief-draft", nil) }
	twice := typedTransitionProposal(typedAuthor(), "publish", draft(), draft())
	nonEmpty := draft()
	nonEmpty.Op.Patch.Fields = map[string]any{"approved_text": true}
	closeOp := draft()
	closeOp.Op = model.Op{Kind: model.OpClose, Close: &model.CloseOp{Kind: model.OpClose, Target: typedRef("brief-draft")}}
	elsewhere := draft()
	elsewhere.Op.Patch.Target = typedRef("brief-other")
	foreignExpect := typedTransitionProposal(typedAuthor(), "publish", draft())
	foreignExpect.Expect = []model.Precondition{typedExpect("brief-other")}
	selector := typedTransitionProposal(typedAuthor(), "publish", draft())
	status := "published"
	selector.Meta.TargetStatus = &status
	missing := port.Change{Resource: model.ResourceRef{Kind: "bead", Ref: typedRef("brief-gone")},
		Op:     model.Op{Kind: model.OpPatch, Patch: &model.PatchOp{Kind: model.OpPatch, Target: typedRef("brief-gone"), Fields: map[string]any{}}},
		Before: f.bodies["brief-draft"], After: f.bodies["brief-draft"]}
	for _, row := range []struct {
		name     string
		proposal port.ProposedChange
		hint     string
	}{
		{"action of another type", typedTransitionProposal(typedAuthor(), "deploy", draft()), "typed transition is not permitted"},
		{"undeclared action", typedTransitionProposal(typedAuthor(), "bogus", draft()), "typed transition is not permitted"},
		{"another agent", typedTransitionProposal(typedWorker(), "publish", draft()), "typed transition is not permitted"},
		{"the sponsor user", typedTransitionProposal(model.PrincipalRef{Kind: "user", ID: "user:v1-owner"}, "publish", draft()), "typed transition is not permitted"},
		{"another project", typedTransitionProposal(typedAuthor(), "publish", f.typedTransitionChange(t, "brief-other", nil)), "typed transition is not permitted"},
		// Stored state is never disclosed before the permit: an inactive
		// project, an ordinary node and a missing node refuse like a missing
		// permit.
		{"inactive project", typedTransitionProposal(typedAuthor(), "publish", f.typedTransitionChange(t, "brief-closed", nil)), typedTransitionDenied},
		{"ordinary node", typedTransitionProposal(typedAuthor(), "publish", f.typedTransitionChange(t, "issue-open", nil)), typedTransitionDenied},
		{"missing node", typedTransitionProposal(typedAuthor(), "publish", missing), typedTransitionDenied},
		{"no action", typedTransitionProposal(typedAuthor(), "", draft()), "typed action"},
		{"two changes", twice, "exactly one node"},
		{"field patch", typedTransitionProposal(typedAuthor(), "publish", nonEmpty), "empty patch"},
		{"close operation", typedTransitionProposal(typedAuthor(), "publish", closeOp), "empty patch"},
		{"patch of another node", typedTransitionProposal(typedAuthor(), "publish", elsewhere), "empty patch"},
		{"foreign expectation", foreignExpect, "expectations"},
		{"close selector", selector, "only its typed action"},
	} {
		t.Run(row.name, func(t *testing.T) {
			for _, stage := range typedWriteStages {
				typedRequireDenied(t, f.authorize(t, stage, row.proposal), row.hint)
			}
		})
	}
}

// A caller without the permit gets one identical refusal from the typed
// routes whatever the stored state: for node.transition an owned node in an
// active or inactive project, a generated gate, an ordinary node and a
// missing node; for an owned create an active, inactive, unregistered or
// absent project. No hint names a node's type or the project registry state.
// A caveated key is such a caller too (permits never match a caveated
// principal, even the author's), and a caveat that fails the typed decision
// (an action outside "actions", a node or create outside "projects") refuses
// exactly like the missing permit: the chain decides only after the stored
// state checks passed, so its deny reason would tell owned nodes in active
// projects and active project names apart.
func TestTypedRefusalsAreUniformBeforeThePermit(t *testing.T) {
	f := newTypedFixture(t, true, true)
	f.install(t, typedV1Tuples()...)
	stranger := model.PrincipalRef{Kind: "agent", ID: "agent:v1-bot", Sponsor: &model.PrincipalRef{Kind: "user", ID: "user:v1-stranger"}}
	caveated := func(by model.PrincipalRef, caveats map[string]any) model.PrincipalRef {
		by.Caveats = caveats
		return by
	}
	reads := caveated(stranger, map[string]any{"actions": []any{"read"}})
	modifies := caveated(stranger, map[string]any{"actions": []any{"modify"}})
	inProject := caveated(stranger, map[string]any{"projects": []any{map[string]any{"id": typedTestProject}}})
	authorReads := caveated(typedAuthor(), map[string]any{"actions": []any{"read"}})
	missing := port.Change{Resource: model.ResourceRef{Kind: "bead", Ref: typedRef("brief-gone")},
		Op:     model.Op{Kind: model.OpPatch, Patch: &model.PatchOp{Kind: model.OpPatch, Target: typedRef("brief-gone"), Fields: map[string]any{}}},
		Before: f.bodies["brief-draft"], After: f.bodies["brief-draft"]}
	noProject := typedProposal(stranger, "bead.create", typedCreateChange(t, "brief-u4", "", "brief", "", map[string]any{"title": "No project"}))
	noProject.Meta.Project = ""
	uniform := func(t *testing.T, hint string, proposals map[string]port.ProposedChange) {
		t.Helper()
		for _, stage := range typedWriteStages {
			var first *model.ErrorData
			for name, proposal := range proposals {
				err := f.authorize(t, stage, proposal)
				var value *model.Error
				if !errors.As(err, &value) || value.Data.Code != "forbidden" || value.Data.Hint != hint {
					t.Fatalf("%s %s: error %v (%+v), want forbidden %q", stage, name, err, value, hint)
				}
				if first == nil {
					first = &value.Data
				} else if !reflect.DeepEqual(*first, value.Data) {
					t.Fatalf("%s %s: error data %+v differs from %+v", stage, name, value.Data, *first)
				}
			}
		}
	}
	uniform(t, typedTransitionDenied, map[string]port.ProposedChange{
		"owned node":       typedTransitionProposal(stranger, "publish", f.typedTransitionChange(t, "brief-draft", nil)),
		"inactive project": typedTransitionProposal(stranger, "publish", f.typedTransitionChange(t, "brief-closed", nil)),
		"guarded subject":  typedTransitionProposal(stranger, "deploy", f.typedTransitionChange(t, "release-staged", nil)),
		"generated gate":   typedTransitionProposal(stranger, "authorize_release", f.typedTransitionChange(t, "review-new", nil)),
		"ordinary node":    typedTransitionProposal(stranger, "publish", f.typedTransitionChange(t, "issue-open", nil)),
		"missing node":     typedTransitionProposal(stranger, "publish", missing),

		"read caveat, owned node":                typedTransitionProposal(reads, "publish", f.typedTransitionChange(t, "brief-draft", nil)),
		"read caveat, guarded subject":           typedTransitionProposal(reads, "deploy", f.typedTransitionChange(t, "release-staged", nil)),
		"read caveat, generated gate":            typedTransitionProposal(reads, "authorize_release", f.typedTransitionChange(t, "review-new", nil)),
		"read caveat, inactive project":          typedTransitionProposal(reads, "publish", f.typedTransitionChange(t, "brief-closed", nil)),
		"read caveat, ordinary node":             typedTransitionProposal(reads, "publish", f.typedTransitionChange(t, "issue-open", nil)),
		"modify caveat, owned node":              typedTransitionProposal(modifies, "publish", f.typedTransitionChange(t, "brief-draft", nil)),
		"modify caveat, guarded subject":         typedTransitionProposal(modifies, "deploy", f.typedTransitionChange(t, "release-staged", nil)),
		"modify caveat, generated gate":          typedTransitionProposal(modifies, "authorize_release", f.typedTransitionChange(t, "review-new", nil)),
		"project caveat, another active project": typedTransitionProposal(inProject, "publish", f.typedTransitionChange(t, "brief-other", nil)),
		"project caveat, its own project":        typedTransitionProposal(inProject, "publish", f.typedTransitionChange(t, "brief-draft", nil)),
		"author read caveat, owned node":         typedTransitionProposal(authorReads, "publish", f.typedTransitionChange(t, "brief-draft", nil)),
	})
	uniform(t, typedCreateDenied, map[string]port.ProposedChange{
		"active project":       typedProposal(stranger, "bead.create", typedBriefCreate(t, "brief-u1", typedTestProject)),
		"inactive project":     typedProposal(stranger, "bead.create", typedBriefCreate(t, "brief-u2", typedClosedProject)),
		"unregistered project": typedProposal(stranger, "bead.create", typedBriefCreate(t, "brief-u3", "missing-project")),
		"no project":           noProject,

		"read caveat, active project":            typedProposal(reads, "bead.create", typedBriefCreate(t, "brief-u5", typedTestProject)),
		"read caveat, inactive project":          typedProposal(reads, "bead.create", typedBriefCreate(t, "brief-u6", typedClosedProject)),
		"modify caveat, active project":          typedProposal(modifies, "bead.create", typedBriefCreate(t, "brief-u7", typedTestProject)),
		"project caveat, another active project": typedProposal(inProject, "bead.create", typedBriefCreate(t, "brief-u8", typedOtherProject)),
		"project caveat, its own project":        typedProposal(inProject, "bead.create", typedBriefCreate(t, "brief-u9", typedTestProject)),
		"project caveat, unregistered project":   typedProposal(inProject, "bead.create", typedBriefCreate(t, "brief-u10", "missing-project")),
		"author read caveat, active project":     typedProposal(authorReads, "bead.create", typedReleaseChanges(t, "release-u1", "review-u1", typedTestProject)...),
	})
}

func TestTypedTransitionMayChangeOnlyTheStatus(t *testing.T) {
	f := newTypedFixture(t, true, true)
	f.install(t, typedV1Tuples()...)
	published := typedSetStatus("published")
	stale := f.typedTransitionChange(t, "brief-draft", published)
	stale.Before = typedJSON(t, typedNode("brief-draft", "brief", typedTestProject, map[string]any{"title": "Draft brief", "status": "draft", "approved_text": false}))
	absent := f.typedTransitionChange(t, "brief-draft", published)
	absent.Before = nil
	deputy := f.typedTransitionChange(t, "brief-draft", published)
	deputy.SetBy = map[string]string{"fields.status": "plugin-binding"}
	for _, row := range []struct {
		name   string
		change port.Change
		hint   string
	}{
		{"field", f.typedTransitionChange(t, "brief-draft", func(body map[string]any) {
			published(body)
			body["fields"].(map[string]any)["approved_text"] = false
		}), "only the node status"},
		{"project", f.typedTransitionChange(t, "brief-draft", func(body map[string]any) {
			published(body)
			body["project"] = typedOtherProject
		}), "permission-bearing reassignment is unsupported: project"},
		{"labels", f.typedTransitionChange(t, "brief-draft", func(body map[string]any) {
			published(body)
			body["labels"] = []any{"secret"}
		}), "permission-bearing reassignment is unsupported: labels"},
		{"parent", f.typedTransitionChange(t, "brief-draft", func(body map[string]any) {
			published(body)
			body["parent"] = map[string]any{"id": "brief-other"}
		}), "permission-bearing reassignment is unsupported: parent"},
		{"type", f.typedTransitionChange(t, "brief-draft", func(body map[string]any) {
			published(body)
			body["type"] = "release"
		}), "permission-bearing reassignment is unsupported: type"},
		{"comment", f.typedTransitionChange(t, "brief-draft", func(body map[string]any) {
			published(body)
			body["comments"] = []any{map[string]any{"body": "note"}}
		}), "only the node status"},
		{"other target", f.typedTransitionChange(t, "brief-draft", typedSetStatus("shipped")), "authorized action target"},
		{"status removed", f.typedTransitionChange(t, "brief-draft", func(body map[string]any) {
			delete(body["fields"].(map[string]any), "status")
		}), "authorized action target"},
		{"deputy", deputy, "deputy mutation"},
		{"stale image", stale, "stored node image changed"},
		{"absent image", absent, "stored and proposed images"},
	} {
		t.Run(row.name, func(t *testing.T) {
			typedRequireDenied(t, f.authorize(t, port.AuthorizeAfter, typedTransitionProposal(typedAuthor(), "publish", row.change)), row.hint)
		})
	}
	t.Run("undeclared action target", func(t *testing.T) {
		g := newTypedFixture(t, true, true)
		author := authzpermits.Principal{Kind: "agent", ID: "agent:v1-author", Sponsor: &authzpermits.Principal{Kind: "user", ID: "user:v1-owner"}}
		g.install(t, authzpermits.Tuple{Principal: author, Action: authz.Transition, Type: "brief", Project: typedRef(typedTestProject), TransitionAction: "bogus"})
		// Even a host permit for an undeclared action admits no status change:
		// its target is unknown, so only typed validation can answer it.
		typedRequireDenied(t, g.authorize(t, port.AuthorizeAfter, typedTransitionProposal(typedAuthor(), "bogus", g.typedTransitionChange(t, "brief-draft", published))), "authorized action target")
		if err := g.authorize(t, port.AuthorizeBefore, typedTransitionProposal(typedAuthor(), "bogus", g.typedTransitionChange(t, "brief-draft", nil))); err != nil {
			t.Fatalf("an unchanged image needs only the permit: %v", err)
		}
	})
}

func TestTypedTransitionReplayRechecksCurrentAuthority(t *testing.T) {
	replayOf := func(f *typedFixture, after json.RawMessage) port.ProposedChange {
		change := port.Change{Resource: model.ResourceRef{Kind: "bead", Ref: typedRef("brief-published")},
			Op:    model.Op{Kind: model.OpPatch, Patch: &model.PatchOp{Kind: model.OpPatch, Target: typedRef("brief-published"), Fields: map[string]any{}}},
			After: after}
		return typedTransitionProposal(typedAuthor(), "publish", change)
	}
	f := newTypedFixture(t, true, true)
	f.install(t, typedV1Tuples()...)
	for _, after := range []json.RawMessage{f.bodies["brief-published"], nil} {
		if err := f.authorize(t, port.AuthorizeReplay, replayOf(f, after)); err != nil {
			t.Fatalf("current permit replay: %v", err)
		}
	}
	other := replayOf(f, nil)
	other.Principal = typedWorker()
	typedRequireDenied(t, f.authorize(t, port.AuthorizeReplay, other), "typed transition is not permitted")

	fixed := newTypedFixture(t, true, true)
	typedRequireDenied(t, fixed.authorize(t, port.AuthorizeReplay, replayOf(fixed, fixed.bodies["brief-published"])), "typed transition is not permitted")

	f.deactivate(t, typedTestProject)
	typedRequireDenied(t, f.authorize(t, port.AuthorizeReplay, replayOf(f, nil)), typedTransitionDenied)
}

func TestTypedActionRequiresTheTransitionRoute(t *testing.T) {
	f := newTypedFixture(t, true, true)
	f.install(t, typedV1Tuples()...)
	update := f.typedTransitionChange(t, "brief-draft", nil)
	update.Op.Patch.Fields = map[string]any{"approved_text": false}
	for _, method := range []string{"bead.update", "tx.apply", "bead.close"} {
		proposal := typedProposal(typedAuthor(), method, update)
		proposal.Meta.Action = "publish"
		for _, stage := range []port.AuthorizationStage{port.AuthorizeBefore, port.AuthorizeAfter, port.AuthorizeReplay} {
			typedRequireDenied(t, f.authorize(t, stage, proposal), "a typed action requires node.transition")
		}
	}
}

func TestTypedOrdinaryWritesKeepTheirRoutes(t *testing.T) {
	for _, hierarchy := range []bool{false, true} {
		for _, installed := range []bool{false, true} {
			t.Run(fmt.Sprintf("hierarchy=%v/permits=%v", hierarchy, installed), func(t *testing.T) {
				f := newTypedFixture(t, hierarchy, true)
				if installed {
					f.install(t, typedV1Tuples()...)
				}
				// bead.update of an owned brief by a CP7 Agent keeps the fixed route.
				update := f.typedTransitionChange(t, "brief-draft", func(body map[string]any) {
					body["fields"].(map[string]any)["approved_text"] = false
				})
				update.Op.Patch.Fields = map[string]any{"approved_text": false}
				update.SetBy = map[string]string{"fields.approved_text": "request"}
				for _, stage := range typedWriteStages {
					if err := f.authorize(t, stage, typedProposal(typedAuthor(), "bead.update", update)); err != nil {
						t.Fatalf("CP7 update of an owned node %s: %v", stage, err)
					}
					// The fixed component still grants Users no update.
					typedRequireCode(t, f.authorize(t, stage, typedProposal(model.PrincipalRef{Kind: "user", ID: "user:v1-owner"}, "bead.update", update)), "forbidden")
				}
				// Ordinary creates keep the hierarchy adapter or the fixed refusal.
				issue := typedProposal(typedAuthor(), "bead.create", typedCreateChange(t, "issue-new", "", "issue", typedTestProject, map[string]any{"title": "New issue"}))
				for _, stage := range typedWriteStages {
					err := f.authorize(t, stage, issue)
					if hierarchy && err != nil {
						t.Fatalf("hierarchy create of an ordinary type %s: %v", stage, err)
					}
					if !hierarchy {
						typedRequireCode(t, err, "forbidden")
					}
				}
			})
		}
	}
}
