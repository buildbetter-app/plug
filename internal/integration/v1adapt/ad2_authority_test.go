package v1adapt_test

import (
	"errors"
	"fmt"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/authz"
	"github.com/buildbetter-app/plugs/internal/core/gateattest"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/server/authzrpc"
	"github.com/buildbetter-app/plugs/internal/server/v1attestcompose"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// TestAD2Authority: on the stock host, the attest Authority adapter decides
// one attest check per statement class through the real chain, the host
// checker's typed chain. With the explicit permits installed (Profile I)
// each statement is allowed for the principal and issuer of its tuple and
// refused for the wrong issuer; with CP7 alone (the same store and
// configuration without the V1 extension) every check is refused. Visible
// is the checker's own bead.get decision on the gate.
//
// Routes: every decision is go-api (Authority.Decide on a planning snapshot
// opened as the attest writer opens it). There is no public attest decision
// method, and a wrong-issuer check cannot be sent on the wire, where the
// issuer is the caller's own credential issuer. The release is created on
// the public wire, and the CP7-alone host refuses a typed create on the
// public wire, which shows that host carries no permit rule set.
func TestAD2Authority(t *testing.T) { runCell(t, cellAD2, testAD2Authority) }

var _ = registerCell(cellAD2, "go-api Authority.Decide on the host checker's typed chain for every statement class, "+
	"on Profile I and on CP7 alone over the same store; public-wire release create and CP7-alone create refusal; labelled readback")

// authorityRow is one row of the DESIGN 6.4 table.
type authorityRow struct {
	n         int
	by        model.PrincipalRef
	label     string
	statement string
	issuer    string
	about     string
	// profileI and cp7 are the expected (Permit, Visible) on Profile I and
	// on CP7 alone.
	profileI, cp7 [2]bool
}

var authorityRows = []authorityRow{
	{n: 1, by: approver, label: "approver", statement: "approve", issuer: "people_idp", about: "tuple holder, right issuer", profileI: [2]bool{true, true}, cp7: [2]bool{false, true}},
	{n: 2, by: ciService, label: "ci", statement: "ci_pass", issuer: "build_issuer", about: "tuple holder, right issuer", profileI: [2]bool{true, false}, cp7: [2]bool{false, false}},
	{n: 3, by: ciService, label: "ci", statement: "ci_fail", issuer: "build_issuer", about: "tuple holder, right issuer", profileI: [2]bool{true, false}, cp7: [2]bool{false, false}},
	{n: 4, by: approver, label: "approver", statement: "approve", issuer: "build_issuer", about: "wrong issuer", profileI: [2]bool{false, true}, cp7: [2]bool{false, true}},
	{n: 5, by: ciService, label: "ci", statement: "ci_pass", issuer: "people_idp", about: "wrong issuer", profileI: [2]bool{false, false}, cp7: [2]bool{false, false}},
	{n: 6, by: ciService, label: "ci", statement: "ci_fail", issuer: "people_idp", about: "wrong issuer", profileI: [2]bool{false, false}, cp7: [2]bool{false, false}},
	{n: 7, by: approver, label: "approver", statement: "ci_pass", issuer: "build_issuer", about: "another principal's statement", profileI: [2]bool{false, true}, cp7: [2]bool{false, true}},
	{n: 8, by: ciService, label: "ci", statement: "approve", issuer: "people_idp", about: "another principal's statement", profileI: [2]bool{false, false}, cp7: [2]bool{false, false}},
	{n: 9, by: author, label: "author", statement: "approve", issuer: "people_idp", about: "no attest tuple (agent sponsored by user:v1-owner)", profileI: [2]bool{false, false}, cp7: [2]bool{false, false}},
}

func testAD2Authority(f *fixture) {
	g := f.createRelease("ad2-create-release", artifactDigest("ad2-release"), key(f.cell+"/release"))
	f.requireNewGateKeys("ad2-create-release", g, f.lastBefore, f.lastAfter)

	// The target the attest writer would build for this gate: the gate node's
	// stored type and project and the sealed instance's subject and policy.
	var target gateattest.AttestTarget
	f.local("ad2-gate-target", routeReadback, func(c *check) {
		instance := f.sealedInstance("ad2-gate-target", g)
		snapshot := f.planningSnapshot()
		defer snapshot.Close()
		node, found, err := gateattest.RecordGateNode{}.Read(f.ctx, snapshot, nodeRef(g.Gate))
		if err != nil || !found {
			c.expect(false, "read the gate node: found=%t err=%v", found, err)
			return
		}
		f.record("readback.jsonl", object{"cell": f.cell, "engine": f.engine.name, "step": "ad2-gate-target",
			"label": "readback: gate node as the attest writer reads it (gateattest.RecordGateNode.Read on a planning snapshot)",
			"gate":  g.Gate, "kind": node.Kind, "type": node.Type, "project": node.Project, "status": node.Status,
			"revision": node.Revision, "unsupported_shape_diagnostic": node.Unsupported})
		c.expect(node.Kind == "bead" && node.Type == typeReview && node.Project == project && node.Status == "pending",
			"gate node kind=%q type=%q project=%q status=%q, want a pending review bead in %s", node.Kind, node.Type, node.Project, node.Status, project)
		c.expect(instance.Policy == "deploy_review", "sealed policy %q, want deploy_review", instance.Policy)
		target = gateattest.AttestTarget{Gate: nodeRef(g.Gate), Subject: nodeRef(g.Subject), GateType: node.Type, Project: node.Project, Policy: instance.Policy}
		c.note("target", target)
	})
	if target.Gate.ID == "" {
		f.t.FailNow()
	}

	f.decideAll(target)

	f.rebind(cp7Alone)
	f.refuse("ad2-cp7-alone-release-create", author, "bead.create", releaseFields(artifactDigest("ad2-cp7-alone-release")), key(f.cell+"/cp7-alone-release"), refusal("forbidden"))
	f.decideAll(target)
}

// decideAll builds the Authority adapter on the running host (its checker,
// the very facts source it was given, its namespace, store and lease),
// checks the chain structure, asks every row once, and requires that the
// decisions wrote nothing.
func (f *fixture) decideAll(target gateattest.AttestTarget) {
	f.t.Helper()
	host := f.hostName
	var authority *v1attestcompose.Authority
	f.local("ad2-"+host+"-authority", routeConstruction, func(c *check) {
		typed, base := len(f.app.Checker.Chain().Rules), len(f.app.Chain.Rules)
		want := 1
		if f.composed.Extensions {
			want = 2
		}
		c.note("typed_chain_rule_sets", typed)
		c.note("base_chain_rule_sets", base)
		c.expect(typed == want, "the typed chain has %d rule sets, want %d (CP7, plus the permits on Profile I)", typed, want)
		c.expect(base == 1, "the base chain copy has %d rule sets, want CP7 only", base)
		if f.composed.Extensions {
			production := authzrpc.V1OrdinaryPermits(authzrpc.V1OrdinaryPrincipals{Project: ref(project), Author: permitAuthor, Approver: permitApprover, CI: permitCI})
			c.expect(reflect.DeepEqual(v1Permits(), production), "the installed tuples differ from authzrpc.V1OrdinaryPermits for the same principals")
		}
		built, err := v1attestcompose.NewAuthority(f.ctx, v1attestcompose.AuthorityConfig{
			Checker: f.app.Checker, Facts: f.factsSource, Namespace: f.app.Namespace, Store: f.store, Lease: f.lease,
		})
		if err != nil {
			c.expect(false, "construct the authority adapter: %v", err)
			return
		}
		authority = built
	})
	if authority == nil {
		f.t.FailNow()
	}
	before := f.state()
	for _, row := range authorityRows {
		f.decide(authority, row, target)
	}
	after := f.state()
	f.local("ad2-"+host+"-decisions-wrote-nothing", routeReadback, func(c *check) {
		f.recordDigests("ad2-"+host+"-decisions", routeGoAPI, before, after)
		diffs := stateDiffs(before, after)
		c.note("changed", diffs)
		c.expect(len(diffs) == 0, "the authority decisions changed durable state: %s", strings.Join(diffs, "; "))
	})
}

// decide asks the authority one row on a fresh planning snapshot, exactly
// once, and requires the expected Permit and Visible for the running host, a
// valid fence holding the namespace's ACL and context read facts and the
// plugins and ontology sentinels, and the checker's chain marker. An error,
// including a retryable authz_unavailable, is recorded with its elapsed time
// and makes the row RED; it is never retried.
func (f *fixture) decide(authority *v1attestcompose.Authority, row authorityRow, base gateattest.AttestTarget) {
	f.t.Helper()
	expected := row.profileI
	if !f.composed.Extensions {
		expected = row.cp7
	}
	target := base
	target.Statement, target.Issuer = row.statement, row.issuer
	step := fmt.Sprintf("ad2-%s-row-%d", f.hostName, row.n)
	f.local(step, routeGoAPI, func(c *check) {
		c.note("row", row.n)
		c.note("by", row.by)
		c.note("statement", row.statement)
		c.note("issuer", row.issuer)
		c.note("about", row.about)
		c.note("expected", object{"permit": expected[0], "visible": expected[1]})
		f.renew()
		snapshot := f.planningSnapshot()
		at := snapshot.Snapshot().At
		started := time.Now()
		decision, err := authority.Decide(f.ctx, snapshot, row.by, target)
		elapsed := time.Since(started)
		closeErr := snapshot.Close()
		line := object{"cell": f.cell, "engine": f.engine.name, "host": f.hostName, "step": step, "route": routeGoAPI,
			"row": row.n, "by": row.by, "principal": row.label, "about": row.about, "target": target, "snapshot_at": at,
			"expected": object{"permit": expected[0], "visible": expected[1]}, "elapsed_ms": elapsed.Milliseconds(), "retries": "none (evidence rule)"}
		defer func() {
			line["verdict"] = "PASS"
			if len(c.problems) != 0 {
				line["verdict"], line["problems"] = "RED", c.problems
			}
			f.record("decisions.jsonl", line)
		}()
		c.expect(closeErr == nil, "close the planning snapshot: %v", closeErr)
		if err != nil {
			code, retryable := "", false
			var failure *model.Error
			if errors.As(err, &failure) {
				code, retryable = string(failure.Data.Code), failure.Data.Retryable
			}
			line["error"] = object{"code": code, "retryable": retryable, "message": err.Error(), "load_average": loadAverage()}
			diagnosis := "cause unconfirmed"
			if code == "authz_unavailable" && strings.Contains(err.Error(), "deadline exceeded") {
				diagnosis = "the error reports an expired authorization budget; why it expired is unconfirmed; host load suspected"
			}
			line["diagnosis"] = diagnosis
			c.expect(false, "Decide refused with code %q (retryable %t) after %s: %v; no retry by evidence rule; %s", code, retryable, elapsed, err, diagnosis)
			return
		}
		fence := make([]string, 0, len(decision.Fence))
		for _, key := range decision.Fence {
			encoded, err := driver.EncodeLockKey(key)
			c.expect(err == nil, "fence key does not encode: %v", err)
			fence = append(fence, encoded)
		}
		line["observed"] = object{"permit": decision.Permit, "visible": decision.Visible}
		line["fence"], line["chain"] = fence, decision.Chain
		line["writer_would_answer"] = writerAnswer(decision)
		c.note("observed", object{"permit": decision.Permit, "visible": decision.Visible})
		c.note("writer_would_answer", writerAnswer(decision))
		c.expect(decision.Permit == expected[0], "permit %t, want %t", decision.Permit, expected[0])
		c.expect(decision.Visible == expected[1], "visible %t, want %t", decision.Visible, expected[1])
		c.expect(decision.Validate() == nil, "invalid decision: %v", decision.Validate())
		c.expect(driver.ValidateLockKeys(decision.Fence) == nil, "the fence is not a valid lock key set: %v", driver.ValidateLockKeys(decision.Fence))
		c.expect(slices.IsSorted(fence) && len(slices.Compact(slices.Clone(fence))) == len(fence), "the fence is not sorted and duplicate-free: %v", fence)
		for _, required := range requiredFence(f.app.Namespace) {
			c.expect(slices.Contains(fence, required), "the fence lacks %s", required)
		}
		c.expect(slices.Equal(decision.Chain, []string{"authz/fixed"}), "chain %v, want [authz/fixed]", decision.Chain)
	})
}

// planningSnapshot opens the snapshot the attest writer plans on: the head
// of the store's current incarnation (gateattest Writer.reader).
func (f *fixture) planningSnapshot() driver.Reader {
	f.t.Helper()
	m := f.meta()
	snapshot, err := f.store.Read(f.ctx, driver.View{Incarnation: m.Incarnation})
	if err != nil {
		f.t.Fatal("open the planning snapshot:", err)
	}
	if snapshot.Snapshot().At == nil {
		_ = snapshot.Close()
		f.t.Fatal("the driver returned an unbound planning snapshot")
	}
	return snapshot
}

// requiredFence lists, encoded, the keys every attest decision depends on:
// the namespace's ACL and context read facts and the plugins and ontology
// sentinels.
func requiredFence(ns authz.Namespace) []string {
	keys := []driver.LockKey{driver.PluginsSentinelLock, driver.OntologySentinelLock}
	for _, dependency := range []authz.Dependency{authz.ACLDependency(ns), authz.ContextDependency(ns)} {
		fact, err := driver.NewReadFact(dependency.Key)
		if err != nil {
			return []string{"invalid read fact " + dependency.Key}
		}
		keys = append(keys, driver.LockKey{Kind: driver.LockReadFact, Fact: fact})
	}
	out := make([]string, 0, len(keys))
	for _, key := range keys {
		encoded, err := driver.EncodeLockKey(key)
		if err != nil {
			encoded = "unencodable: " + err.Error()
		}
		out = append(out, encoded)
	}
	return out
}

// writerAnswer is what the gate.attest writer does with a decision
// (gateattest writer.go authorize): a permit proceeds; without one, a
// visible gate is forbidden {reason: attest_permit} and a hidden gate is not
// found. It is derived evidence, never an assertion input.
func writerAnswer(d gateattest.AuthorityDecision) string {
	switch {
	case d.Permit:
		return "proceeds"
	case d.Visible:
		return "forbidden {reason: attest_permit}"
	default:
		return "not_found"
	}
}

// loadAverage is the host's load average when a decision failed, a
// per-request diagnostic. It is empty where /proc is unavailable.
func loadAverage() string {
	raw, err := os.ReadFile("/proc/loadavg")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(raw))
}
