package semantic_test

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"sort"
	"testing"

	"github.com/buildbetter-app/plugs/internal/core/authz"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/pipeline"
	"github.com/buildbetter-app/plugs/internal/core/port"
	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/internal/plugins/authnapikey"
	"github.com/buildbetter-app/plugs/internal/plugins/authzfixed"
	"github.com/buildbetter-app/plugs/internal/server/authzrpc"
)

const fixedRoute = "authzrpc.New + API-key authn over loopback HTTP"
const installedRoute = "fixed Checker/GuardedService + API-key authn over loopback HTTP"
const stockRoute = "stock rpc.BindService + loopback HTTP (no authorization plugin)"

func (h *host) fixedFacts(user model.PrincipalRef, projects ...string) authzfixed.Facts {
	m := h.meta()
	facts := authzfixed.Facts{Namespace: authz.Namespace{StoreID: string(m.StoreID), Incarnation: m.Incarnation, InstallationID: "fixed", Authority: ref("authority")}}
	for _, name := range projects {
		facts.Projects = append(facts.Projects, authzfixed.Project{Ref: ref(name), Name: name, InstallationID: "fixed", Active: true})
		facts.Grants = append(facts.Grants, authz.Grant{Subject: authz.SubjectRef{Kind: user.Kind, ID: user.ID}, Scope: authz.Scope{Kind: authz.ProjectScope, Ref: ref(name)}, Role: "involved"})
	}
	return facts
}

func (h *host) bindFixed(facts *authzrpc.MutableFacts, ns authz.Namespace, selected *service.Ontology, lifecycle *authzrpc.LifecyclePolicyConfig) {
	h.t.Helper()
	h.stopRoute()
	h.keys = authnapikey.New(authnapikey.Config{AuthorizationInstalled: func() bool { return true }})
	app, err := authzrpc.New(h.ctx, authzrpc.Config{
		Store: h.store, Lease: h.lease, Facts: facts, Namespace: ns,
		Provider: h.keys, DefaultProject: h.project, Hierarchy: true, Ontology: selected,
		Audit: service.NewTrackedOntologyAudit(service.StaticOntologySource(h.source)), LifecyclePolicy: lifecycle,
	})
	check(h.t, err)
	h.listen(app.Handler, fixedRoute)
}

func TestB14PostgresSemantic(t *testing.T) {
	r := recordCell(t, "V0-S1-B14", "abcdefg")
	h := newHost(r, "b14-fixed-project", "ontology/b14-fixed-policy", service.OntologySource{Base: ontology.DefaultDocument()})
	sponsor := model.PrincipalRef{Kind: "user", ID: "user:b14-owner"}
	worker := model.PrincipalRef{Kind: "agent", ID: "agent:b14-worker", Sponsor: &sponsor}
	reader := model.PrincipalRef{Kind: "user", ID: "user:b14-reader"}
	base := h.fixedFacts(sponsor, h.project)
	current := base
	var mutable *authzrpc.MutableFacts
	h.bind = func() {
		var err error
		mutable, err = authzrpc.NewMutableFacts(current)
		check(h.t, err)
		h.bindFixed(mutable, current.Namespace, nil, nil)
	}
	h.bind()
	var subject, control model.Ref
	var update object
	var original observation
	readSubject := func(step string, template bool) {
		h.get(step, reader, subject, object{"title": "ordinary subject", "status": "todo", "priority": json.Number("2"), "template": template})
		out := h.read(step+"-ready", reader, "bead.ready", object{"limit": 1000})
		want := []string{control.ID}
		if !template {
			want = append(want, subject.ID)
		}
		equal(h.t, step+" sorted readiness", sortedIDs(out.IDs), sortedIDs(want))
	}
	grant := func(step string, allow bool) {
		h.t.Helper()
		before := h.state()
		current = base
		if !allow {
			current.Grants = nil
		}
		check(h.t, mutable.Replace(current))
		after := h.state()
		equal(h.t, step+" ACL head movement", after.head-before.head, uint64(1))
		equal(h.t, step+" ACL history", len(after.history)-len(before.history), 1)
		equal(h.t, step+" ACL receipts", reflect.DeepEqual(after.receipts, before.receipts), true)
		h.append("host-actions.jsonl", object{"cell": h.subcell, "step": step, "route": "MutableFacts.Replace", "before": before.digest, "after": after.digest, "changeset": after.history[len(after.history)-1]})
	}
	correctedKey := key("reserved-gate_kind")
	r.sub("a", fixedRoute, func() {
		subject = h.create("subject", worker, "issue", object{"title": "ordinary subject"}, nil)
		control = h.create("control", worker, "issue", object{"title": "independent ready control"}, nil)
		update = object{"id": subject, "fields": object{"template": true}}
		readSubject("baseline", false)
		for _, member := range []struct {
			name  string
			value any
		}{
			{"gate_kind", "human_approval"},
			{"gate_state", "resolved"},
			{"gate_approvals", []any{object{"principal": sponsor, "token": "synthetic-observation"}}},
			{"gate_approval_count", 1},
			{"gate_details", object{"resolver": "synthetic-resolver"}},
		} {
			step := "reserved-" + member.name
			out := h.refuse(step, worker, "bead.update", object{"id": subject, "fields": object{"title": "must roll back", "template": true, member.name: member.value}}, "ontology_use_slot_verb", "")
			equal(h.t, step+" receipt absent", out.Receipt == nil, true)
			readSubject("read-"+step, false)
		}
	})
	if update == nil {
		r.notRun("bcdefg", "B14 fixture did not provision both ordinary public records")
		return
	}
	r.sub("b", fixedRoute, func() {
		for _, mode := range []string{"missing", "invalid"} {
			step := "credential-" + mode
			out := h.call(step, anonymous, "bead.update", update, key(step), mode, "", expectation{code: "unauthenticated"})
			equal(h.t, step+" receipt absent", out.Receipt == nil, true)
		}
	})
	r.sub("c", fixedRoute, func() {
		original = h.call("corrected-template", worker, "bead.update", update, correctedKey, "", "", expectation{events: []model.DurableEventType{model.EventBeadUpdated}})
		if len(original.Entries) == 1 {
			entry := original.Entries[0]
			equal(h.t, "fixed audit chain", entry.Chain, []string{"authz/fixed"})
			equal(h.t, "fixed audit target count", len(entry.Changes), 1)
			if len(entry.Changes) == 1 {
				equal(h.t, "fixed audit target", entry.Changes[0].Ref.ID, subject.ID)
			}
		}
		readSubject("template-now", true)
	})
	r.sub("d", fixedRoute, func() {
		h.write("clear-template", worker, "bead.update", object{"id": subject, "fields": object{"template": false}}, "", model.EventBeadUpdated)
		h.call("stale-replay", worker, "bead.update", update, correctedKey, "", "", expectation{original: &original})
		readSubject("after-stale-replay", false)
	})
	r.sub("e", fixedRoute, func() {
		grant("revoke-project-grant", false)
		out := h.call("revoked-replay", worker, "bead.update", update, correctedKey, "", "", expectation{code: "forbidden"})
		equal(h.t, "revoked original receipt", reflect.DeepEqual(out.Receipt, original.Receipt), true)
		fresh := h.refuse("revoked-fresh", worker, "bead.update", update, "forbidden", "")
		equal(h.t, "revoked fresh receipt absent", fresh.Receipt == nil, true)
		readSubject("after-revocation", false)
	})
	r.sub("f", fixedRoute, func() {
		h.reopen("revoked-store-reopen")
		out := h.call("cold-revoked-replay", worker, "bead.update", update, correctedKey, "", "", expectation{code: "forbidden"})
		equal(h.t, "cold revoked original receipt", reflect.DeepEqual(out.Receipt, original.Receipt), true)
		readSubject("after-revoked-cold", false)
	})
	r.sub("g", fixedRoute, func() {
		grant("restore-project-grant", true)
		h.call("restored-replay", worker, "bead.update", update, correctedKey, "", "", expectation{original: &original})
		readSubject("after-restored-replay", false)
	})
}

const nativeProject = "g1-native"
const nativeType = "native-work-item"

var user = model.PrincipalRef{Kind: "user", ID: "user:g1-owner"}
var sponsoredAgent = model.PrincipalRef{Kind: "agent", ID: "agent:g1-worker", Sponsor: &user}
var outsider = model.PrincipalRef{Kind: "agent", ID: "agent:g1-outsider", Sponsor: &model.PrincipalRef{Kind: "user", ID: "user:g1-outsider"}}

func nativeDocument() ontology.Document {
	d := ontology.DefaultDocument()
	statuses := map[string]ontology.Status{
		"native-open":           {Name: "Native open", Category: ontology.Active},
		"native-ready-alt":      {Name: "Native alternate ready", Category: ontology.Active},
		"native-ready-no-route": {Name: "No reopen transition", Category: ontology.Active},
		"native-working":        {Name: "Native working", Category: ontology.WIP},
		"native-frozen":         {Name: "Native frozen", Category: ontology.Frozen},
		"native-done":           {Name: "Native done", Category: ontology.Done, Outcome: ontology.Success},
		"native-done-alt":       {Name: "Native alternate done", Category: ontology.Done, Outcome: ontology.Success},
		"native-done-no-route":  {Name: "No close transition", Category: ontology.Done, Outcome: ontology.Success},
		"native-failed":         {Name: "Failure", Category: ontology.Completed, Outcome: ontology.Failure},
		"native-archived":       {Name: "Archived", Category: ontology.Active, Archived: true},
		"foreign-active":        {Name: "Different workflow", Category: ontology.Active},
	}
	names := []string{}
	for name, s := range statuses {
		d.Statuses[name] = s
		if name != "foreign-active" {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	closeGuards := []ontology.Guard{{Kind: ontology.NotTemplate}, {Kind: ontology.NoOpenChildren}, {Kind: ontology.NoOpenBlockers}, {Kind: ontology.Permission}}
	d.Workflows["native-flow"] = ontology.Workflow{Statuses: names, Initial: "native-open", Slots: map[ontology.Slot]string{ontology.Claim: "native-working", ontology.Close: "native-done", ontology.Reopen: "native-open"}, Transitions: []ontology.Rule{
		{From: []string{"native-open"}, To: "native-working", Guards: []ontology.Guard{{Kind: ontology.NotTemplate}, {Kind: ontology.NoOpenBlockers}, {Kind: ontology.Permission}}},
		{To: "native-frozen", Guards: []ontology.Guard{{Kind: ontology.Permission}}},
		{To: "native-open", Guards: []ontology.Guard{{Kind: ontology.Permission}}},
		{From: []string{"native-open", "native-done", "native-done-alt"}, To: "native-ready-alt", Guards: []ontology.Guard{{Kind: ontology.Permission}}},
		{To: "native-done", Guards: closeGuards},
		{To: "native-done-alt", Guards: append(append([]ontology.Guard{}, closeGuards...), ontology.Guard{Kind: ontology.FieldsRequired, Fields: []string{"proof"}})},
	}}
	d.Types[nativeType] = ontology.Type{Name: "Native work item", Workflow: "native-flow", Fields: map[string]ontology.Field{"title": {Type: "string"}, "proof": {Type: "string"}, "labels": {Type: "strings"}}}
	return d
}

type lifecycleHost struct {
	*host
	facts       authzfixed.Facts
	policy      *authzrpc.LifecyclePolicyConfig
	composed    bool
	unavailable bool
}

func newLifecycleHost(r *recorder, document ontology.Document) *lifecycleHost {
	src := service.OntologySource{Base: document, Overlays: map[string]ontology.Document{
		"g1-other": {Statuses: map[string]ontology.Status{"native-ready-alt": {Name: "Other project frozen", Category: ontology.Frozen}}},
	}}
	f := &lifecycleHost{host: newHost(r, nativeProject, "ontology/g1-exact-status", src)}
	f.facts = f.fixedFacts(user, nativeProject, "g1-other")
	f.bind = f.bindPolicy
	f.bind()
	return f
}

func (f *lifecycleHost) bindPolicy() {
	f.t.Helper()
	f.stopRoute()
	if f.policy == nil {
		f.authzInstalled = false
		f.bindRPC(f.stock(f.sourceOntology()), false, stockRoute)
		return
	}
	facts, err := authzrpc.NewMutableFacts(f.facts)
	check(f.t, err)
	f.authzInstalled = true
	if f.composed {
		f.bindFixed(facts, f.facts.Namespace, f.sourceOntology(), f.policy)
		return
	}
	f.keys = authnapikey.New(authnapikey.Config{AuthorizationInstalled: func() bool { return true }})
	var checker *authzrpc.Checker
	var observer service.TransitionPermissionObserver
	if !f.unavailable {
		observer = func(ctx context.Context, q service.TransitionPermissionRequest, reader port.SnapshotReader) (service.TransitionPermissionObservation, error) {
			return checker.ObserveTransitionPermission(ctx, q, reader)
		}
	}
	o := f.sourceOntology(service.WithTransitionPermissionObserver(observer))
	checker, err = authzrpc.NewChecker(f.ctx, f.store, f.lease, o, authzrpc.AuthorityConfig{Facts: facts, Namespace: f.facts.Namespace, Hierarchy: true, LifecyclePolicy: f.policy})
	check(f.t, err)
	options := append(f.writerOptions(o), pipeline.WithAuthorizer(checker), pipeline.WithEventContext(checker))
	writer := pipeline.New(f.store, f.lease, options...)
	domain := service.New(f.store, f.lease, writer, service.WithOntology(o), service.WithAuthorizationInstalled(func() bool { return true }))
	f.bindRPC(checker.GuardService(domain), true, installedRoute)
}

func (f *lifecycleHost) install(closeGrants bool) {
	f.t.Helper()
	f.stopRoute()
	var grants []authzrpc.LifecycleGrant
	if closeGrants {
		for _, from := range []string{"native-open", "native-done"} {
			grants = append(grants, authzrpc.LifecycleGrant{Principal: user, Project: ref(f.project), Type: nativeType, FromStatus: from, ToStatus: "native-done", Actions: []authz.Action{authz.Modify, authz.Transition}, Effect: authz.Allow})
		}
	}
	p := ref("lifecycle-policy/g1-user-close")
	f.seed(p, "lifecycle_policy", marshal(f.t, authzrpc.LifecyclePolicy{Namespace: f.facts.Namespace, Grants: grants}))
	f.policy = &authzrpc.LifecyclePolicyConfig{Ref: p}
	f.bind()
}

func closeParams(id model.Ref, target, reason string) object {
	params := object{"id": id, "reason": reason}
	if target != "" {
		params["targetStatus"] = target
	}
	return params
}

func tx(ops ...object) object { return object{"changeSet": object{"ops": ops}} }

func closeOp(id model.Ref, target, reason string) object {
	params := object{"kind": "close", "target": id, "reason": reason}
	if target != "" {
		params["targetStatus"] = target
	}
	return params
}

func (f *lifecycleHost) provision(label, target string, extra object) model.Ref {
	if extra == nil {
		extra = object{}
	}
	if target != "" {
		extra["targetStatus"] = target
	}
	return f.create(label, anonymous, nativeType, object{"title": label, "proof": "checked"}, extra)
}

func (h *host) closeImage(out observation, id model.Ref, reason, status string, by model.PrincipalRef) {
	h.t.Helper()
	commit := h.commit(out)
	if len(commit.Results) == 0 {
		h.t.Fatal("close returned no record image")
	}
	// The named route emits one result per operation, including its inline
	// reason. Both operations address the same bead.
	for _, result := range commit.Results {
		equal(h.t, "close commit result ID", result.Ref.ID, id.ID)
	}
	d, err := pipeline.DecodeDocument(commit.Results[len(commit.Results)-1].Record)
	check(h.t, err)
	equal(h.t, "close image status", d.Fields["status"], status)
	equal(h.t, "close sets closedAt", d.ClosedAt != nil, true)
	equal(h.t, "one close reason", len(d.Comments), 1)
	if len(d.Comments) == 1 {
		equal(h.t, "close reason", d.Comments[0].Body, reason)
		equal(h.t, "close reason author", d.Comments[0].Principal, by)
	}
}

func TestG1PostgresSemantic(t *testing.T) {
	r := recordCell(t, "V0-S2-G1", "abcdefg")
	f := newLifecycleHost(r, nativeDocument())
	var id, batch, uncovered, parent model.Ref
	prepared := false
	r.sub("b", installedRoute, func() {
		id = f.provision("installed-user-base", "", nil)
		batch = f.provision("installed-user-batch", "", nil)
		uncovered = f.provision("installed-user-uncovered", "native-ready-alt", nil)
		parent = f.provision("installed-user-parent", "", nil)
		f.provision("installed-user-child", "", object{"parent": parent})
		f.install(true)
		prepared = true
		f.get("before-selectors", user, id, object{"status": "native-open"})
		for _, target := range []string{"native-done", "native-done-alt"} {
			f.refuse("explicit-"+target, user, "bead.close", closeParams(id, target, "uncovered exact selector"), "forbidden", "")
			f.refuse("explicit-tx-"+target, user, "tx.apply", tx(closeOp(id, target, "uncovered exact selector")), "forbidden", "")
		}
	})
	if prepared {
		r.sub("a", installedRoute, func() {
			params := closeParams(id, "", "existing User close")
			closed := f.write("user-default-close", user, "bead.close", params, "", model.EventBeadClosed)
			f.closeImage(closed, id, "existing User close", "native-done", user)
			f.get("read-default-close", user, id, object{"status": "native-done"})
			f.call("user-default-close-replay", user, "bead.close", params, key("user-default-close"), "", "", expectation{original: &closed})
			f.reopen("default-close-cold-reopen")
			f.call("user-default-close-cold-replay", user, "bead.close", params, key("user-default-close"), "", "", expectation{original: &closed})
			f.get("read-default-close-cold", user, id, object{"status": "native-done"})
		})
		r.sub("c", installedRoute, func() {
			f.refuse("user-create", user, "bead.create", object{"type": nativeType, "targetStatus": "native-ready-alt", "fields": object{"title": "unsupported User create"}}, "forbidden", "")
			f.refuse("user-update", user, "bead.update", object{"id": id, "fields": object{"title": "unsupported User update"}}, "forbidden", "")
			f.refuse("from-status-uncovered", user, "bead.close", closeParams(uncovered, "", "uncovered from status"), "forbidden", "")
			f.refuse("open-child", user, "bead.close", closeParams(parent, "", "open child must block"), "ontology_guard_failed", "no_open_children")
			for _, who := range []model.PrincipalRef{sponsoredAgent, outsider} {
				f.refuse("close-"+who.ID, who, "bead.close", closeParams(batch, "", "no Agent close permit"), "forbidden", "")
			}
			for _, who := range []model.PrincipalRef{user, sponsoredAgent} {
				f.refuse("reopen-"+who.ID, who, "bead.reopen", closeParams(id, "native-ready-alt", "uncovered reopen"), "forbidden", "")
				create := object{"kind": "create", "key": "uncovered-new", "type": nativeType, "targetStatus": "native-ready-alt", "fields": object{"title": "unsupported create"}}
				target := model.RefByKey("uncovered-new")
				for _, followup := range []object{
					{"kind": "patch", "target": target, "fields": object{"title": "unsupported followup"}},
					{"kind": "comment", "target": target, "body": "unsupported followup"},
					{"kind": "setMeta", "target": target, "key": "fixture", "value": "unsupported followup"},
				} {
					f.refuse(fmt.Sprintf("create-%s-%s", followup["kind"], who.ID), who, "tx.apply", tx(create, followup), "forbidden", "")
				}
			}
		})
		r.sub("d", installedRoute, func() {
			closed := f.write("user-default-tx-close", user, "tx.apply", tx(closeOp(batch, "", "existing User batch close")), "", model.EventBeadClosed)
			f.closeImage(closed, batch, "existing User batch close", "native-done", user)
			f.get("read-default-tx-close", user, batch, object{"status": "native-done"})
		})
	} else {
		r.notRun("acd", "G1 fixture did not finish stock provisioning and lifecycle-policy install")
	}
	r.sub("e", installedRoute, func() {
		f := newLifecycleHost(r, nativeDocument())
		f.install(false)
		f.agentCreates("observed", nativeType, object{"title": "existing initial create"})
		f.unavailable = true
		f.bind()
		f.agentCreates("unavailable", nativeType, object{"title": "existing initial create"})
	})
	r.sub("f", fixedRoute, func() {
		f := newLifecycleHost(r, nativeDocument())
		target := f.provision("composed-custom-type", "", nil)
		f.composed = true
		f.install(true)
		f.get("composed-before-close", user, target, object{"status": "native-open"})
		params := closeParams(target, "", "composed User close")
		closed := f.write("composed-close", user, "bead.close", params, "", model.EventBeadClosed)
		f.get("composed-after-close", user, target, object{"status": "native-done"})
		f.agentCreates("composed", nativeType, object{"title": "composed Agent create"})
		f.reopen("composed-cold")
		f.call("composed-cold-replay", user, "bead.close", params, key("composed-close"), "", "", expectation{original: &closed})
	})
	r.sub("g", fixedRoute, func() {
		doc := nativeDocument()
		gate := doc.Types[nativeType]
		gate.Name = "Installed gate"
		doc.Types[ontology.GateType] = gate
		f := newLifecycleHost(r, doc)
		gateFields := func(label string) object { return object{"title": label, "proof": "checked", "await_type": "timer"} }
		openGate := f.create("joint-open-gate", anonymous, ontology.GateType, gateFields("open"), nil)
		closedGate := f.create("joint-closed-gate", anonymous, ontology.GateType, gateFields("closed"), nil)
		altGate := f.create("joint-alt-gate", anonymous, ontology.GateType, gateFields("alternate"), nil)
		f.write("joint-gate-close", anonymous, "bead.close", closeParams(closedGate, "", "default gate close"), "", model.EventBeadClosed)
		f.write("joint-gate-close-alt", anonymous, "bead.close", closeParams(altGate, "native-done-alt", "alternate gate close"), "", model.EventBeadClosed)
		target := f.provision("joint-native-user-close", "", nil)
		f.composed = true
		f.install(true)
		list := func(step string, all bool, want ...model.Ref) {
			out := f.read(step, user, "gate.list", object{"all": all})
			ids := []string{}
			for _, id := range want {
				ids = append(ids, id.ID)
			}
			equal(f.t, step+" gate membership", sortedIDs(out.IDs), sortedIDs(ids))
		}
		list("joint-open-list", false, openGate, altGate)
		list("joint-all-list", true, openGate, closedGate, altGate)
		params := closeParams(target, "", "joint User close")
		closed := f.write("joint-native-close", user, "bead.close", params, "", model.EventBeadClosed)
		f.get("joint-native-read", user, target, object{"status": "native-done"})
		initial := f.agentCreates("joint", ontology.GateType, gateFields("Agent gate"))
		f.refuse("joint-exact-gate-close", user, "bead.close", closeParams(openGate, "native-done-alt", "unsupported selector"), "forbidden", "")
		f.reopen("joint-cold")
		list("joint-cold-open-list", false, append([]model.Ref{openGate, altGate}, initial...)...)
		list("joint-cold-all-list", true, append([]model.Ref{openGate, closedGate, altGate}, initial...)...)
		f.call("joint-cold-replay", user, "bead.close", params, key("joint-native-close"), "", "", expectation{original: &closed})
	})
}

func (f *lifecycleHost) agentCreates(label, kind string, fields object) []model.Ref {
	f.t.Helper()
	ids := []model.Ref{}
	for _, target := range []string{"", "native-open", "native-ready-alt"} {
		name := label + "-" + target
		params := object{"type": kind, "fields": fields}
		op := object{"kind": "create", "type": kind, "fields": fields}
		if target != "" {
			params["targetStatus"], op["targetStatus"] = target, target
		}
		if target == "native-ready-alt" {
			f.refuse(name+"-named", sponsoredAgent, "bead.create", params, "ontology_guard_failed", "permission")
			f.refuse(name+"-tx", sponsoredAgent, "tx.apply", tx(op), "ontology_guard_failed", "permission")
			continue
		}
		for _, call := range []struct {
			method, suffix string
			params         object
		}{
			{"bead.create", "-named", params},
			{"tx.apply", "-tx", tx(op)},
		} {
			step := name + call.suffix
			result := f.write(step, sponsoredAgent, call.method, call.params, step, model.EventBeadCreated)
			if len(result.Result) == 0 {
				continue
			}
			id := f.commit(result).Results[0].Ref
			ids = append(ids, id)
			f.get("read-"+step, user, id, object{"status": "native-open"})
		}
	}
	return ids
}
