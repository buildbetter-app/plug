package semantic_test

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/pipeline"
	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/internal/plugins/authnapikey"
	"github.com/buildbetter-app/plugs/internal/server/authzrpc"
	"github.com/buildbetter-app/plugs/internal/server/pluginhost"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	workflowplugin "github.com/buildbetter-app/plugs/plugins/workflow"
)

const b08Route = "B08 stock Writer and workflow + API-key authn over loopback HTTP"
const noProviderRoute = "stock loopback HTTP, anonymous, no providers"

func b08Catalog() ontology.Document {
	d := ontology.DefaultDocument()
	d.Statuses["b08-queued"] = ontology.Status{Name: "Queued", Category: ontology.Active}
	d.Statuses["b08-finished"] = ontology.Status{Name: "Finished", Category: ontology.Done, Outcome: ontology.Success}
	w := d.Workflows["issue"]
	w.Slots = map[ontology.Slot]string{ontology.Claim: "in_progress", ontology.Close: "b08-finished", ontology.Reopen: "b08-queued", ontology.Fail: "failed", ontology.Cancel: "canceled", ontology.Defer: "backlog"}
	w.Statuses = append(w.Statuses, "b08-queued", "b08-finished")
	w.Initial = "b08-queued"
	w.Transitions = append(w.Transitions,
		ontology.Rule{To: "b08-queued", Guards: []ontology.Guard{{Kind: ontology.Permission}}},
		ontology.Rule{To: "b08-finished", Guards: []ontology.Guard{{Kind: ontology.NotTemplate}, {Kind: ontology.NoOpenChildren}, {Kind: ontology.NoOpenBlockers}, {Kind: ontology.Permission}}},
	)
	d.Workflows["b08-flow"] = w
	base := d.Types["issue"]
	base.Workflow = "b08-flow"
	base.Fields["proof"] = ontology.Field{Type: "string"}
	d.Types["b08-item"] = base
	permitted := w
	permitted.Transitions = append([]ontology.Rule(nil), w.Transitions...)
	last := len(permitted.Transitions) - 1
	permitted.Transitions[last].Guards = nil
	for _, guard := range w.Transitions[last].Guards {
		if guard.Kind != ontology.NoOpenChildren {
			permitted.Transitions[last].Guards = append(permitted.Transitions[last].Guards, guard)
		}
	}
	d.Workflows["b08-child-permitted"] = permitted
	permittedType := base
	permittedType.Workflow = "b08-child-permitted"
	d.Types["b08-child-permitted"] = permittedType
	for _, extra := range []struct {
		Name  string
		Guard ontology.Guard
	}{
		{"required", ontology.Guard{Kind: ontology.FieldsRequired, Fields: []string{"proof"}}},
		{"evidence", ontology.Guard{Kind: ontology.EvidenceRequired, Kinds: []string{"link"}}},
		{"gate", ontology.Guard{Kind: ontology.GatesResolved, Kinds: []string{"b08-ci"}}},
	} {
		flow := w
		flow.Transitions = append([]ontology.Rule(nil), w.Transitions...)
		last := len(flow.Transitions) - 1
		flow.Transitions[last].Guards = append(append([]ontology.Guard(nil), flow.Transitions[last].Guards...), extra.Guard)
		d.Workflows["b08-"+extra.Name] = flow
		kind := base
		kind.Workflow = "b08-" + extra.Name
		d.Types["b08-"+extra.Name] = kind
	}
	d.GateKinds = map[string]ontology.GateKind{"b08-ci": {Resolver: "b08-ci-resolver"}}
	return d
}

func (h *host) withWorkflow() *service.Service {
	h.t.Helper()
	checkpoints, err := driver.RequireWorkflowCheckpointStore(h.store, h.lease)
	check(h.t, err)
	state, err := pluginhost.NewWorkflowRuntimeState(checkpoints, h.lease)
	check(h.t, err)
	provider, err := workflowplugin.New(state)
	check(h.t, err)
	provider.WithClock(func() time.Time { return h.clock }).WithIdentity(workflowplugin.Alias, "default", h.meta().Incarnation)
	return h.stock(h.sourceOntology(), service.WithWorkflow(provider))
}

func (h *host) assertGate(out observation, id model.Ref, state, status, approvals string, details object) {
	h.t.Helper()
	var result struct {
		State     string
		Approvals model.Natural
	}
	decode(h.t, out.Result, &result)
	equal(h.t, "gate response state", result.State, state)
	equal(h.t, "gate response approvals", result.Approvals.String(), approvals)
	c := h.commit(out)
	if len(c.Results) != 1 {
		h.t.Fatal("gate result did not contain one image")
	}
	equal(h.t, "gate result ID", c.Results[0].Ref.ID, id.ID)
	equal(h.t, "gate image revision", c.Results[0].Revision, c.Revision)
	if len(out.Entries) == 1 {
		entry := out.Entries[0]
		equal(h.t, "gate history revision", entry.Revision, c.Revision)
		equal(h.t, "gate history image count", len(entry.Changes), 1)
		if len(entry.Changes) == 1 {
			equal(h.t, "gate history image ID", entry.Changes[0].Ref.ID, id.ID)
		}
		for _, e := range entry.Events {
			equal(h.t, "gate event resource ID", e.Resource.Ref.ID, id.ID)
			equal(h.t, "gate event change index", e.ChangeIndex.IsZero(), true)
		}
	}
	d, err := pipeline.DecodeDocument(c.Results[0].Record)
	check(h.t, err)
	equal(h.t, "gate image state", d.Fields["gate_state"], state)
	equal(h.t, "gate image status", d.Fields["status"], status)
	equal(h.t, "gate image approvals", fmt.Sprint(d.Fields["gate_approval_count"]), approvals)
	if details != nil {
		equal(h.t, "gate image details", d.Fields["gate_details"], details)
	}
}

func TestGatesPostgresSemantic(t *testing.T) {
	r := recordCell(t, "V0-S3-GATE", "abcde")
	owner := model.PrincipalRef{Kind: "user", ID: "user:b08-owner"}
	resolver := model.PrincipalRef{Kind: "service", ID: "service:b08-ci-resolver"}
	r.sub("a", b08Route, func() {
		h := newHost(r, "b08-public", "ontology/b08-public-acceptance", service.OntologySource{Base: b08Catalog()})
		h.bind = func() {
			h.stopRoute()
			h.keys = authnapikey.New(authnapikey.Config{})
			h.bindRPC(h.withWorkflow(), true, b08Route)
		}
		h.bind()
		gate := h.create("external-gate", owner, "b08-item", object{"title": "external-gate", "gate_kind": "b08-ci"}, nil)
		dependent := h.create("external-dependent", owner, "b08-item", object{"title": "external-dependent"}, nil)
		h.write("external-gate-blocks", owner, "bead.link", object{"from": dependent, "to": gate, "kind": "blocks"}, "", model.EventBeadLinked)
		h.list("before-external-report", owner, "bead.ready", object{"limit": 100}, gate.ID)
		details := object{"provider": "b08-public-resolver", "result": "success", "attempt": json.Number("1")}
		params := object{"id": gate, "state": "success", "details": details}
		out := h.write("resolve-external-gate", resolver, "gate.report", params, "", model.EventBeadClosed, model.EventGateReported)
		h.assertGate(out, gate, "resolved", "b08-finished", "0", details)
		h.list("dependent-ready", owner, "bead.ready", object{"limit": 100}, dependent.ID)
		h.call("external-report-replay", resolver, "gate.report", params, key("resolve-external-gate"), "", "", expectation{original: &out})
		h.reopen("external-report-cold")
		h.call("external-report-cold-replay", resolver, "gate.report", params, key("resolve-external-gate"), "", "", expectation{original: &out})
		h.get("external-report-cold-readback", owner, gate, object{"status": "b08-finished", "gate_kind": "b08-ci", "gate_state": "resolved", "gate_details": details})
		h.list("dependent-cold-ready", owner, "bead.ready", object{"limit": 100}, dependent.ID)
		h.refuse("terminal-external-report-fresh-key", resolver, "gate.report", params, "precondition_failed", "")
	})
	r.sub("b", b08Route, func() {
		h := newHost(r, "b08-public", "ontology/b08-public-acceptance", service.OntologySource{Base: b08Catalog()})
		h.bind = func() {
			h.stopRoute()
			h.keys = authnapikey.New(authnapikey.Config{})
			h.bindRPC(h.withWorkflow(), true, b08Route)
		}
		h.bind()
		guarded := h.create("guarded-bead", owner, "b08-gate", object{"title": "unobserved gate guard"}, nil)
		close := object{"id": guarded}
		h.refuse("gates-resolved-before", owner, "bead.close", close, "ontology_guard_failed", "gates_resolved")
		gate := h.create("separate-gate", owner, "b08-item", object{"title": "another external gate", "gate_kind": "b08-ci"}, nil)
		out := h.write("resolve-separate-gate", resolver, "gate.report", object{"id": gate, "state": "success"}, "", model.EventBeadClosed, model.EventGateReported)
		h.assertGate(out, gate, "resolved", "b08-finished", "0", nil)
		h.refuse("gates-resolved-after", owner, "bead.close", close, "ontology_guard_failed", "gates_resolved")
	})
	r.sub("c", noProviderRoute, func() {
		doc := ontology.DefaultDocument()
		doc.GateKinds = map[string]ontology.GateKind{
			"single_approval": {Resolver: "builtin.manual"},
			"external":        {Resolver: "plugin.external"},
		}
		h := newHost(r, "local", "ontology/stock-gate-baseline", service.OntologySource{Base: doc})
		h.bind = func() { h.bindRPC(h.stock(h.sourceOntology()), false, noProviderRoute) }
		h.bind()
		manual := h.create("manual-gate", anonymous, "issue", object{"title": "threshold one", "gate_kind": "single_approval"}, nil)
		approve := object{"id": manual}
		accepted := h.write("approve-once", anonymous, "gate.approve", approve, "", model.EventBeadClosed, model.EventGateApproved)
		h.assertGate(accepted, manual, "resolved", "done", "1", nil)
		h.call("approve-replay", anonymous, "gate.approve", approve, key("approve-once"), "", "", expectation{original: &accepted})
		h.get("approve-readback", anonymous, manual, object{"status": "done", "gate_state": "resolved", "gate_approval_count": json.Number("1")})
		created := h.write("pending-external", anonymous, "bead.create", object{"type": "issue", "fields": object{"title": "pending external", "gate_kind": "external"}}, "pending-external", model.EventBeadCreated)
		c := h.commit(created)
		external := c.Results[0].Ref
		h.get("pending-external-read", anonymous, external, object{"status": "todo", "gate_kind": "external"})
		h.write("edit-pending-external", anonymous, "bead.update", object{"id": external, "fields": object{"title": "still pending"}}, "", model.EventBeadUpdated)
		report := object{"id": external, "state": "success", "details": object{"provider": "fixture"}}
		h.refuse("literal-pending-outcome", anonymous, "gate.report", object{"id": external, "state": "pending"}, "invalid_params", "")
		stale := object{"id": external, "state": "success", "details": report["details"], "expect": []object{{"ref": external, "revision": c.Revision}}}
		h.refuse("stale-report-expectation", anonymous, "gate.report", stale, "precondition_failed", "")
		reported := h.write("report-pending-external", anonymous, "gate.report", report, "", model.EventBeadClosed, model.EventGateReported)
		h.assertGate(reported, external, "resolved", "done", "0", object{"provider": "fixture"})
		h.call("report-pending-replay", anonymous, "gate.report", report, key("report-pending-external"), "", "", expectation{original: &reported})
		h.reopen("stock-gate-cold")
		h.call("approve-cold-replay", anonymous, "gate.approve", approve, key("approve-once"), "", "", expectation{original: &accepted})
		h.call("report-pending-cold-replay", anonymous, "gate.report", report, key("report-pending-external"), "", "", expectation{original: &reported})
	})
	r.sub("d", fixedRoute, func() {
		doc := ontology.DefaultDocument()
		doc.GateKinds = map[string]ontology.GateKind{"single_approval": {Resolver: "builtin.manual"}, "external": {Resolver: "plugin.external"}}
		h := newHost(r, "b14-fixed-project", "ontology/fixed-gate-write-baseline", service.OntologySource{Base: doc})
		h.keys = authnapikey.New(authnapikey.Config{})
		h.bindRPC(h.stock(h.sourceOntology()), true, stockRoute)
		manual := h.create("fixed-manual", owner, "issue", object{"title": "manual", "gate_kind": "single_approval"}, nil)
		external := h.create("fixed-external", owner, "issue", object{"title": "external", "gate_kind": "external"}, nil)
		facts := h.fixedFacts(owner, h.project)
		mutable, err := authzrpc.NewMutableFacts(facts)
		check(h.t, err)
		h.bindFixed(mutable, facts.Namespace, h.sourceOntology(), nil)
		h.refuse("fixed-gate-approve", owner, "gate.approve", object{"id": manual}, "method_not_found", "")
		h.refuse("fixed-gate-report", resolver, "gate.report", object{"id": external, "state": "success"}, "method_not_found", "")
	})
	r.sub("e", b08Route, func() {
		doc := ontology.DefaultDocument()
		doc.Types[ontology.GateType] = ontology.Type{Name: "Gate", Workflow: "issue", Fields: map[string]ontology.Field{
			"title": {Type: "string"}, "description": {Type: "string"}, "labels": {Type: "strings"}, "blocked": {Type: "boolean"},
		}}
		h := newHost(r, "local", "ontology/b14-gates", service.OntologySource{Base: doc})
		h.keys = authnapikey.New(authnapikey.Config{})
		h.bindRPC(h.withWorkflow(), true, b08Route)
		create := func(label, awaitType string, priority int) string {
			return h.create(label, owner, "gate", object{"title": label, "await_type": awaitType, "priority": priority}, nil).ID
		}
		old := create("older-github-gate", "gh:run", 1)
		h.clock = h.clock.Add(time.Hour)
		first := create("first-by-priority", "timer", 0)
		a := create("new-github-a", "gh:run", 1)
		b := create("new-github-b", "gh:run", 1)
		last := create("last-by-priority", "opaque", 2)
		ties := sortedIDs([]string{a, b})
		order := append([]string{first}, ties...)
		order = append(order, old, last)
		h.list("gate-list-order", owner, "gate.list", object{}, order...)
		h.list("gate-list-limit", owner, "gate.list", object{"limit": 2}, order[:2]...)
		h.list("gate-list-await-after-limit-one", owner, "gate.list", object{"limit": 1, "awaitType": "gh"})
		h.list("gate-list-await-after-limit-two", owner, "gate.list", object{"limit": 2, "awaitType": "gh"}, order[1])
		h.list("gate-list-exact-await-type", owner, "gate.list", object{"awaitType": "opaque"}, last)
	})
}
