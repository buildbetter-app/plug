package authzrpc

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/authz"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/ontology/edition2"
	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/internal/plugins/authnapikey"
	"github.com/buildbetter-app/plugs/internal/plugins/authzfixed"
	"github.com/buildbetter-app/plugs/internal/plugins/authzpermits"
	"github.com/buildbetter-app/plugs/internal/server/transport/httpjson"
	"github.com/buildbetter-app/plugs/internal/storage/conformance"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/buildbetter-app/plugs/internal/storage/memory"
	"github.com/buildbetter-app/plugs/internal/storage/sqlite"
)

// V1 host wire regressions. Each fixture composes the binding V1 host shape
// (the compiled V1 extension layer over the stock edition-1 catalog, the
// tracked ontology audit, Hierarchy, MutableFacts and API-key authentication,
// profile I without a lifecycle policy) with or without the V1 extension on
// a fresh memory or SQLite store, and drives the production HTTP handler.
// Every request is sent once; nothing here retries.

const (
	v1HostProject       = "v1-project"
	v1HostClosedProject = "closed-project"
	v1HostGhostProject  = "ghost-project"
	// v1HostOtherProject is a second active project with no grant or permit.
	v1HostOtherProject = "other-project"
)

var (
	v1HostSource = model.RefByID("ontology/v1-host", model.Natural64(0))
	v1HostAuthor = model.PrincipalRef{Kind: "agent", ID: "agent:v1-author", Sponsor: &model.PrincipalRef{Kind: "user", ID: "user:v1-owner"}}
	v1HostWorker = model.PrincipalRef{Kind: "agent", ID: "agent:v1-worker", Sponsor: &model.PrincipalRef{Kind: "user", ID: "user:v1-owner"}}
	// v1HostBot is authenticated but holds no permit, no CP7 authority and no
	// involved sponsor.
	v1HostBot = model.PrincipalRef{Kind: "agent", ID: "agent:v1-bot", Sponsor: &model.PrincipalRef{Kind: "user", ID: "user:v1-stranger"}}
)

type v1HostFixture struct {
	t     *testing.T
	ctx   context.Context
	name  string
	store driver.Store
	lease driver.ActiveLease
	base  authzfixed.Facts
	facts *MutableFacts
	keys  *authnapikey.Provider
	app   *Composition
	seq   int
}

// v1HostEngines runs one test on a fresh memory and a fresh SQLite store.
func v1HostEngines(t *testing.T, run func(t *testing.T, engine string)) {
	for _, engine := range []string{"memory", "sqlite"} {
		t.Run(engine, func(t *testing.T) { run(t, engine) })
	}
}

func newV1HostFixture(t *testing.T, engine string, extension bool, seed ...conformance.FixtureChange) *v1HostFixture {
	t.Helper()
	ctx := context.Background()
	var store driver.Store
	switch engine {
	case "memory":
		store = memory.New()
	case "sqlite":
		opened, err := (sqlite.Driver{}).Open(ctx, driver.Config{DSN: filepath.Join(t.TempDir(), "v1-host.db")})
		if err != nil {
			t.Fatal(err)
		}
		store = opened
	default:
		t.Fatalf("unknown engine %s", engine)
	}
	t.Cleanup(func() { _ = store.Close() })
	lease, err := store.Lease(ctx, "v1-host-regressions", driver.LeaseTTL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = lease.Release(context.Background()) })

	layer, err := edition2.Compile(edition2.V1ExtensionDocument())
	if err != nil {
		t.Fatal(err)
	}
	document, err := ontology.MergeEdition2Projection(ontology.DefaultDocument(), layer)
	if err != nil {
		t.Fatal(err)
	}
	snapshot, problems := ontology.Compile(document, nil, nil)
	if len(problems) != 0 {
		t.Fatalf("compile problems: %+v", problems)
	}
	if snapshot, problems = snapshot.WithEdition2(layer); len(problems) != 0 {
		t.Fatalf("attach problems: %+v", problems)
	}
	source, err := service.MarshalOntologySource(service.OntologySource{Base: document})
	if err != nil {
		t.Fatal(err)
	}
	changes := append([]conformance.FixtureChange{{Ref: v1HostSource, Kind: "ontology", Op: model.OpCreate, Body: source, ChangedPaths: []string{"base"}}}, seed...)
	if _, err := conformance.Seed(ctx, store, lease, driver.ChangesetHeader{Principal: model.PrincipalRef{Kind: "system", ID: "v1-host-fixture"}}, changes); err != nil {
		t.Fatal(err)
	}
	meta, err := store.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	f := &v1HostFixture{t: t, ctx: ctx, store: store, lease: lease}
	f.base = authzfixed.Facts{
		Namespace: authz.Namespace{StoreID: string(meta.StoreID), Incarnation: meta.Incarnation, InstallationID: "fixed", Authority: model.RefByID("authority", model.Natural64(0))},
		Projects: []authzfixed.Project{
			{Ref: model.RefByID(v1HostProject, model.Natural64(0)), Name: v1HostProject, InstallationID: "fixed", Active: true},
			{Ref: model.RefByID(v1HostClosedProject, model.Natural64(0)), Name: v1HostClosedProject, InstallationID: "fixed", Active: false},
			{Ref: model.RefByID(v1HostOtherProject, model.Natural64(0)), Name: v1HostOtherProject, InstallationID: "fixed", Active: true},
		},
		Grants: []authz.Grant{{Subject: authz.SubjectRef{Kind: "user", ID: "user:v1-owner"}, Scope: authz.Scope{Kind: authz.ProjectScope, Ref: model.RefByID(v1HostProject, model.Natural64(0))}, Role: "involved"}},
	}
	if f.facts, err = NewMutableFacts(f.base); err != nil {
		t.Fatal(err)
	}
	f.keys = authnapikey.New(authnapikey.Config{AuthorizationInstalled: func() bool { return true }})
	config := Config{
		Store: store, Lease: lease, Provider: f.keys, Facts: f.facts, Namespace: f.base.Namespace, DefaultProject: v1HostProject, Hierarchy: true,
		Ontology: service.NewOntology(snapshot.Effective),
		Audit:    service.NewTrackedOntologyAudit(service.StaticOntologySource(v1HostSource)),
	}
	f.name = "cp7-alone-profile-I"
	if extension {
		f.name = "v1-profile-I"
		config.Extensions = []HostExtension{&V1OrdinaryExtension{Permits: V1OrdinaryPermits(V1OrdinaryPrincipals{
			Project:  model.RefByID(v1HostProject, model.Natural64(0)),
			Author:   authzpermits.Principal{Kind: "agent", ID: "agent:v1-author", Sponsor: &authzpermits.Principal{Kind: "user", ID: "user:v1-owner"}},
			Approver: authzpermits.Principal{Kind: "user", ID: "user:v1-approver"},
			CI:       authzpermits.Principal{Kind: "service", ID: "service:v1-ci"},
		})}}
	}
	if f.app, err = New(ctx, config); err != nil {
		t.Fatal(err)
	}
	return f
}

// v1HostReply is one JSON-RPC response with its exact bytes.
type v1HostReply struct {
	raw     []byte
	result  json.RawMessage
	data    map[string]any
	elapsed time.Duration
}

func (r v1HostReply) code() string {
	code, _ := r.data["code"].(string)
	return code
}

// errorData returns error.data without its per-request trace ID, so two
// refusals can be compared byte for byte.
func (r v1HostReply) errorData(t *testing.T) string {
	t.Helper()
	data := map[string]any{}
	for name, value := range r.data {
		if name != "traceId" {
			data[name] = value
		}
	}
	encoded, err := json.Marshal(data)
	if err != nil {
		t.Fatal(err)
	}
	return string(encoded)
}

func v1HostKey(label string) string {
	sum := sha256.Sum256([]byte("v1-host-regression/" + label))
	return hex.EncodeToString(sum[:16])
}

// call sends one request through the production handler, exactly once.
func (f *v1HostFixture) call(by model.PrincipalRef, method string, params map[string]any, key string) v1HostReply {
	f.t.Helper()
	if err := f.lease.Renew(f.ctx); err != nil {
		f.t.Fatal(err)
	}
	issued, err := f.keys.Issue(by, time.Now().Add(time.Hour))
	if err != nil {
		f.t.Fatal(err)
	}
	withMeta := map[string]any{}
	for name, value := range params {
		withMeta[name] = value
	}
	meta, _ := withMeta["_meta"].(map[string]any)
	if meta == nil {
		meta = map[string]any{"project": v1HostProject}
	}
	if key != "" {
		meta["idempotencyKey"], meta["return"] = key, "full"
	}
	withMeta["_meta"] = meta
	f.seq++
	body, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": f.seq, "method": method, "params": withMeta})
	if err != nil {
		f.t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1"+httpjson.Path, bytes.NewReader(body))
	req.RemoteAddr = "127.0.0.1:12345"
	req.Header.Set("Plug-RPC", "1")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+issued.Token)
	response := httptest.NewRecorder()
	started := time.Now()
	f.app.Handler.ServeHTTP(response, req)
	reply := v1HostReply{raw: response.Body.Bytes(), elapsed: time.Since(started)}
	if response.Code != http.StatusOK {
		f.t.Fatalf("%s %s: HTTP %d: %s", f.name, method, response.Code, reply.raw)
	}
	var envelope struct {
		Result json.RawMessage `json:"result"`
		Error  *struct {
			Data map[string]any `json:"data"`
		} `json:"error"`
	}
	if err := json.Unmarshal(reply.raw, &envelope); err != nil {
		f.t.Fatalf("%s %s: decode response: %v", f.name, method, err)
	}
	reply.result = envelope.Result
	if envelope.Error != nil {
		reply.data = envelope.Error.Data
		if reply.data == nil {
			reply.data = map[string]any{}
		}
	}
	return reply
}

// commit requires a fresh commit and returns it. A refusal fails with its
// code, trace ID and elapsed time.
func (f *v1HostFixture) commit(step string, by model.PrincipalRef, method string, params map[string]any) model.Commit {
	f.t.Helper()
	reply := f.call(by, method, params, v1HostKey(f.name+"/"+step))
	if reply.data != nil {
		f.t.Fatalf("%s %s: %s refused %s (trace %v) after %s: %s", f.name, step, method, reply.code(), reply.data["traceId"], reply.elapsed, reply.raw)
	}
	var commit model.Commit
	if err := json.Unmarshal(reply.result, &commit); err != nil || len(commit.Results) == 0 {
		f.t.Fatalf("%s %s: commit %s: %v", f.name, step, reply.result, err)
	}
	return commit
}

func (f *v1HostFixture) head() model.Revision {
	f.t.Helper()
	meta, err := f.store.Meta(f.ctx)
	if err != nil {
		f.t.Fatal(err)
	}
	return meta.Head
}

func v1HostIssue(title string) map[string]any {
	return map[string]any{"type": "issue", "fields": map[string]any{"title": title, "priority": 1}}
}

func v1HostID(id string) map[string]any { return map[string]any{"id": id} }

// The V1 extension must not change what an ordinary write costs. With the
// Writer's audit installed, the event-context check runs AuthorizeAfter on a
// bounded snapshot; on the V1 host these writes used to exceed it and refuse
// authz_unavailable where the CP7-alone host commits them. Both hosts must
// commit every one.
func TestV1HostKeepsOrdinaryWriteBudgets(t *testing.T) {
	v1HostEngines(t, func(t *testing.T, engine string) {
		for _, extension := range []bool{false, true} {
			f := newV1HostFixture(t, engine, extension)
			t.Run(f.name, func(t *testing.T) {
				f.t = t
				parent := f.commit("parent", v1HostAuthor, "bead.create", v1HostIssue("parent")).Results[0].Ref.ID
				child := v1HostIssue("child")
				child["parent"] = v1HostID(parent)
				f.commit("create-with-parent", v1HostAuthor, "bead.create", child)
				f.commit("tx-parent-child", v1HostAuthor, "tx.apply", map[string]any{"changeSet": map[string]any{"ops": []any{
					map[string]any{"kind": "create", "key": "p", "type": "issue", "fields": map[string]any{"title": "tx parent", "priority": 1}},
					map[string]any{"kind": "create", "type": "issue", "parent": map[string]any{"key": "p"}, "fields": map[string]any{"title": "tx child", "priority": 1}},
				}}})
				for _, n := range []int{2, 7} {
					ops := make([]any, n)
					for i := range ops {
						ops[i] = map[string]any{"kind": "create", "type": "issue", "fields": map[string]any{"title": fmt.Sprintf("batch %d of %d", i, n), "priority": 1}}
					}
					commit := f.commit(fmt.Sprintf("tx-%d-creates", n), v1HostAuthor, "tx.apply", map[string]any{"changeSet": map[string]any{"ops": ops}})
					if len(commit.Results) != n {
						t.Fatalf("tx.apply of %d creates returned %d results", n, len(commit.Results))
					}
				}
				var issues []model.OpResult
				for i := range 3 {
					issues = append(issues, f.commit(fmt.Sprintf("expected-%d", i), v1HostAuthor, "bead.create", v1HostIssue(fmt.Sprintf("expected %d", i))).Results[0])
				}
				expect := []any{
					map[string]any{"ref": v1HostID(issues[1].Ref.ID), "revision": issues[1].Revision},
					map[string]any{"ref": v1HostID(issues[2].Ref.ID), "revision": issues[2].Revision},
				}
				f.commit("update-two-expectations", v1HostWorker, "bead.update", map[string]any{"id": v1HostID(issues[0].Ref.ID), "fields": map[string]any{"title": "renamed"}, "expect": expect})
				f.commit("claim-two-expectations", v1HostWorker, "bead.claim", map[string]any{"id": v1HostID(issues[0].Ref.ID), "expect": expect})
			})
		}
	})
}

// v1HostNode is a seeded legacy node body (labelled fixture seeding).
func v1HostNode(t *testing.T, id, typ, project string, fields map[string]any) conformance.FixtureChange {
	t.Helper()
	body, err := json.Marshal(map[string]any{"id": id, "type": typ, "project": project, "createdAt": "2026-12-02T00:00:00Z", "fields": fields})
	if err != nil {
		t.Fatal(err)
	}
	return conformance.FixtureChange{Ref: model.RefByID(id, model.Natural64(0)), Kind: "bead", Op: model.OpCreate, Body: body}
}

// A caller without a permit gets one byte-identical public refusal from the
// typed routes, whatever the target: node.transition on an ordinary issue, an
// owned brief, a guarded release, its generated gate, a brief in another
// active project, in an inactive project or in an unregistered one; an owned
// create in an active, another active, inactive or unregistered project. An
// operator-issued caveated key of the same Agent gets the same bytes when its
// caveats fail the typed decision (actions [read] or [modify], or projects
// [v1-project] against a node or create in another project), so a caveat
// never tells owned nodes in active projects, or active project names, apart.
// Nothing is written.
func TestV1HostTypedRefusalsAreUniform(t *testing.T) {
	v1HostEngines(t, func(t *testing.T, engine string) {
		f := newV1HostFixture(t, engine, true,
			v1HostNode(t, "pl-closed-brief", "brief", v1HostClosedProject, map[string]any{"title": "Closed brief", "status": "draft"}),
			v1HostNode(t, "pl-ghost-brief", "brief", v1HostGhostProject, map[string]any{"title": "Ghost brief", "status": "draft"}),
			v1HostNode(t, "pl-other-brief", "brief", v1HostOtherProject, map[string]any{"title": "Other brief", "status": "draft"}))
		issue := f.commit("issue", v1HostAuthor, "bead.create", v1HostIssue("plain")).Results[0].Ref.ID
		brief := f.commit("brief", v1HostAuthor, "bead.create", map[string]any{"type": "brief", "fields": map[string]any{"title": "Brief"}}).Results[0].Ref.ID
		release := f.commit("release", v1HostAuthor, "bead.create", map[string]any{"type": "release", "fields": map[string]any{"title": "Release", "artifact_digest": "sha256:uniform"}}).Results[0]
		var gate string
		if doc, err := decodeV1HostRecord(release.Record); err != nil || len(doc.Links) != 1 {
			t.Fatalf("release image: %v %+v", err, doc)
		} else {
			gate = doc.Links[0].To.ID
		}
		uniform := func(label, hint string, requests map[string]func(n int) v1HostReply) {
			t.Helper()
			var want string
			n := 0
			for name, send := range requests {
				n++
				before := f.head()
				reply := send(n)
				if after := f.head(); after.String() != before.String() {
					t.Fatalf("%s %s: a refused probe moved the head %s -> %s", label, name, before, after)
				}
				if reply.code() != "forbidden" || reply.data["hint"] != hint {
					t.Fatalf("%s %s: %s", label, name, reply.raw)
				}
				data := reply.errorData(t)
				if want == "" {
					want = data
				} else if data != want {
					t.Fatalf("%s %s: error.data %s differs from %s", label, name, data, want)
				}
			}
		}
		// Caveated keys of v1HostBot (authnapikey issues scoped keys because
		// authorization is installed).
		scoped := func(caveats map[string]any) model.PrincipalRef {
			by := v1HostBot
			by.Caveats = caveats
			return by
		}
		reads := scoped(map[string]any{"actions": []any{"read"}})
		modifies := scoped(map[string]any{"actions": []any{"modify"}})
		inProject := scoped(map[string]any{"projects": []any{map[string]any{"id": v1HostProject}}})
		transitionAs := func(by model.PrincipalRef, label, id, action string) func(int) v1HostReply {
			return func(n int) v1HostReply {
				return f.call(by, "node.transition", map[string]any{"id": v1HostID(id), "action": action}, v1HostKey(fmt.Sprintf("transition/%s/%s/%s/%d", label, id, action, n)))
			}
		}
		transition := func(id, action string) func(int) v1HostReply { return transitionAs(v1HostBot, "plain", id, action) }
		transitions := map[string]func(int) v1HostReply{
			"issue":                 transition(issue, "x"),
			"brief":                 transition(brief, "publish"),
			"release":               transition(release.Ref.ID, "deploy"),
			"gate":                  transition(gate, "authorize_release"),
			"other-project":         transition("pl-other-brief", "publish"),
			"inactive-project":      transition("pl-closed-brief", "publish"),
			"unregistered-project":  transition("pl-ghost-brief", "publish"),
			"issue-unknown-action":  transition(issue, "deploy"),
			"gate-unknown-action":   transition(gate, "x"),
			"brief-unknown-action":  transition(brief, "x"),
			"closed-unknown-action": transition("pl-closed-brief", "x"),

			"read-caveat-issue":            transitionAs(reads, "read", issue, "x"),
			"read-caveat-brief":            transitionAs(reads, "read", brief, "publish"),
			"read-caveat-release":          transitionAs(reads, "read", release.Ref.ID, "deploy"),
			"read-caveat-gate":             transitionAs(reads, "read", gate, "authorize_release"),
			"read-caveat-inactive-project": transitionAs(reads, "read", "pl-closed-brief", "publish"),
			"modify-caveat-brief":          transitionAs(modifies, "modify", brief, "publish"),
			"modify-caveat-release":        transitionAs(modifies, "modify", release.Ref.ID, "deploy"),
			"modify-caveat-gate":           transitionAs(modifies, "modify", gate, "authorize_release"),
			"project-caveat-other-project": transitionAs(inProject, "project", "pl-other-brief", "publish"),
			"project-caveat-own-project":   transitionAs(inProject, "project", brief, "publish"),
		}
		uniform("node.transition", typedTransitionDenied, transitions)
		createAs := func(by model.PrincipalRef, label, project string) func(int) v1HostReply {
			return func(n int) v1HostReply {
				return f.call(by, "bead.create", map[string]any{"type": "release", "fields": map[string]any{"artifact_digest": "sha256:probe"}, "_meta": map[string]any{"project": project}},
					v1HostKey(fmt.Sprintf("create/%s/%s/%d", label, project, n)))
			}
		}
		create := func(project string) func(int) v1HostReply { return createAs(v1HostBot, "plain", project) }
		uniform("owned create", typedCreateDenied, map[string]func(int) v1HostReply{
			"active-project":       create(v1HostProject),
			"other-active-project": create(v1HostOtherProject),
			"inactive-project":     create(v1HostClosedProject),
			"unregistered-project": create(v1HostGhostProject),

			"read-caveat-active-project":          createAs(reads, "read", v1HostProject),
			"read-caveat-inactive-project":        createAs(reads, "read", v1HostClosedProject),
			"modify-caveat-active-project":        createAs(modifies, "modify", v1HostProject),
			"project-caveat-other-active-project": createAs(inProject, "project", v1HostOtherProject),
			"project-caveat-own-project":          createAs(inProject, "project", v1HostProject),
			"project-caveat-unregistered-project": createAs(inProject, "project", v1HostGhostProject),
		})
		// The same holds after the nodes' project is deactivated (replacing
		// the authority facts publishes its own empty system changeset).
		facts := f.base
		facts.Projects = append([]authzfixed.Project(nil), f.base.Projects...)
		facts.Projects[0].Active = false
		if err := f.facts.Replace(facts); err != nil {
			t.Fatal(err)
		}
		uniform("node.transition after deactivation", typedTransitionDenied, transitions)
	})
}

// An unauthorized caller linking or unlinking a guarded release to its
// generated gate gets the same public refusal as for an ordinary endpoint,
// for every link kind, so the protected review_gate binding is not revealed.
func TestV1HostHidesTheGateEdgeBeforeAuthorization(t *testing.T) {
	v1HostEngines(t, func(t *testing.T, engine string) {
		f := newV1HostFixture(t, engine, true)
		release := f.commit("release", v1HostAuthor, "bead.create", map[string]any{"type": "release", "fields": map[string]any{"title": "Release", "artifact_digest": "sha256:edge"}}).Results[0]
		doc, err := decodeV1HostRecord(release.Record)
		if err != nil || len(doc.Links) != 1 {
			t.Fatalf("release image: %v %+v", err, doc)
		}
		gate := doc.Links[0].To.ID
		issue := f.commit("issue", v1HostAuthor, "bead.create", v1HostIssue("neighbor")).Results[0].Ref.ID
		head := f.head()
		var want string
		n := 0
		for _, method := range []string{"bead.link", "bead.unlink"} {
			for _, kind := range []string{"blocks", "related", "review_gate"} {
				for _, to := range []string{gate, issue} {
					n++
					reply := f.call(v1HostBot, method, map[string]any{"from": v1HostID(release.Ref.ID), "to": v1HostID(to), "kind": kind}, v1HostKey(fmt.Sprintf("edge/%d", n)))
					if reply.code() != "forbidden" {
						t.Fatalf("%s %s to %s: %s", method, kind, to, reply.raw)
					}
					data := reply.errorData(t)
					if want == "" {
						want = data
					} else if data != want {
						t.Fatalf("%s %s to %s: error.data %s differs from %s", method, kind, to, data, want)
					}
				}
			}
		}
		if after := f.head(); after.String() != head.String() {
			t.Fatalf("refused probes moved the head %s -> %s", head, after)
		}
	})
}

// v1HostDocument is the readback subset of a node image.
type v1HostDocument struct {
	Links []struct {
		To   model.Ref `json:"to"`
		Kind string    `json:"kind"`
	} `json:"links"`
}

func decodeV1HostRecord(raw json.RawMessage) (v1HostDocument, error) {
	var doc v1HostDocument
	err := json.Unmarshal(raw, &doc)
	return doc, err
}
