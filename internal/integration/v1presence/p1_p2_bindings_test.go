package v1presence_test

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/presence"
	"github.com/buildbetter-app/plugs/internal/core/principal"
)

// rawKey has an issuer ring mint a genuine bearer that the protected registry
// never recorded (no credential binding exists for it).
func (h *host) rawKey(issuerName string, subject model.PrincipalRef) string {
	h.t.Helper()
	issuer := h.people
	if issuerName == buildIssuer {
		issuer = h.build
	}
	issued, err := issuer.Ring().Issue(subject, h.clock.now().Add(time.Hour))
	if err != nil {
		h.t.Fatal(err)
	}
	h.tokens = append(h.tokens, issued.Token)
	return issued.Token
}

// readback of the protected caller resolution for a fixture identity.
func (h *host) resolve(step, who string) principal.Caller {
	h.t.Helper()
	id := h.ids[who]
	caller, err := h.registry.Resolve(h.ctx, principal.Verified{Issuer: id.issuer.Name(), CredentialID: id.credential.ID,
		Subject: id.subject, Kind: id.kind, ExpiresAt: id.credential.ExpiresAt}, h.clock.now())
	if err != nil {
		h.t.Fatal(err)
	}
	h.ev.readback(step, "protected caller resolution", callerView(caller))
	return caller
}

// callerView is a JSON-safe projection of a resolution; zero-authority
// resolutions carry no principal or actor.
func callerView(c principal.Caller) map[string]any {
	view := map[string]any{"installation": c.Installation, "issuer": c.Issuer, "subject": c.Subject, "kind": c.Kind,
		"principal": c.Principal.ID, "principalType": c.PrincipalType, "actorKind": c.Actor.Kind, "actorID": c.Actor.ID,
		"sponsorPresent": c.SponsorPresent, "credentialID": c.CredentialID, "credentialGeneration": c.CredentialGeneration,
		"bindingGeneration": c.BindingGeneration, "issuerGeneration": c.IssuerGeneration, "nodeGeneration": c.NodeGeneration,
		"audience": c.Audience, "expiresAt": c.ExpiresAt, "fields": c.Fields, "active": c.Active, "reason": c.Reason}
	if c.Sponsor != nil {
		view["sponsor"] = c.Sponsor.Kind + ":" + c.Sponsor.ID
	}
	var teams []string
	for _, team := range c.MemberOf {
		teams = append(teams, team.ID)
	}
	view["memberOf"] = teams
	return view
}

// P1-bindings: (issuer, subject, kind) resolves to exactly one principal;
// unknown, ambiguous, retired, inactive and mismatched bindings supply zero
// authority; a params-supplied actor is refused or ignored.
func TestP1Bindings(t *testing.T) {
	engines(t, func(t *testing.T, e engine) {
		h := newHost(t, e, "P1-bindings")

		// Exactly one principal per (issuer, subject, kind), host-bound actor.
		for who, want := range map[string]string{"alice": "user:hum-alice", "bob": "user:hum-bob", "ci": "service:svc-ci", "worker": "agent:agt-worker"} {
			caller := h.resolve("resolve-"+who, who)
			if !caller.Active || caller.Actor.ID != want || caller.Principal.ID != h.ids[who].node.ID || caller.Issuer != h.ids[who].issuer.Name() || caller.Subject != h.ids[who].subject {
				t.Fatalf("%s resolves to %+v", who, caller)
			}
		}
		worker := h.resolve("resolve-worker-sponsor", "worker")
		if worker.Sponsor == nil || worker.Sponsor.ID != "user:hum-alice" || worker.Actor.Sponsor == nil || worker.Actor.Sponsor.ID != "user:hum-alice" {
			t.Fatalf("agent sponsor = %+v", worker)
		}
		before := h.digest()
		h.ok("read-alice", h.call("read-alice", "alice", "bead.ready", map[string]any{"limit": 10}))
		h.conserve("read-alice", before)

		// The executing actor is the host-bound actor: a begin whose bound
		// operation carries an actor-shaped member still binds alice.
		op := attestOperation("p1")
		op.Params["actor"] = map[string]any{"kind": "user", "id": "user:hum-bob"}
		begun, r := h.begin("begin-with-param-actor", "alice", op, nil)
		h.ok("begin-with-param-actor", r)
		c, _ := h.challenge("readback-param-actor", begun.ChallengeID)
		if c.Binding.Actor.ID != "user:hum-alice" || c.Binding.Person.ID != "hum-alice" || c.Binding.Issuer != peopleIssuer || c.Binding.Subject != "alice@people" {
			t.Fatalf("challenge actor came from params: %+v", c.Binding)
		}

		// A params-supplied actor is refused at the closed wire boundary.
		before = h.digest()
		r = h.call("meta-principal", "alice", "bead.ready", map[string]any{"limit": 10, "_meta": map[string]any{"principal": map[string]any{"kind": "user", "id": "user:hum-bob"}}})
		h.refusedCode("meta-principal", r, "invalid_params")
		h.conserve("meta-principal", before)
		params := beginParams(attestOperation("p1-actor"), nil)
		params["actor"] = map[string]any{"kind": "user", "id": "user:hum-bob"}
		r = h.call("begin-actor-param", "alice", "auth.stepUp.begin", params)
		h.refusedCode("begin-actor-param", r, "invalid_params")
		h.conserve("begin-actor-param", before)

		// Zero authority for every unrecognized, ambiguous, retired, inactive,
		// mismatched, revoked or expired binding.
		unknown := h.rawKey(peopleIssuer, model.PrincipalRef{Kind: "user", ID: "user:mallory@people"})
		h.unauthenticated("unknown-binding", h.callToken("unknown-binding", "mallory", unknown, "bead.ready", map[string]any{"limit": 10}))
		h.conserve("unknown-binding", before)

		kindMismatch := h.rawKey(peopleIssuer, model.PrincipalRef{Kind: "service", ID: "service:alice@people"})
		h.unauthenticated("mismatched-kind", h.callToken("mismatched-kind", "alice-as-service", kindMismatch, "bead.ready", map[string]any{"limit": 10}))
		h.conserve("mismatched-kind", before)

		untrusted := h.rawKey(buildIssuer, model.PrincipalRef{Kind: "user", ID: "user:alice@people"})
		h.unauthenticated("untrusted-issuer", h.callToken("untrusted-issuer", "alice-from-build", untrusted, "bead.ready", map[string]any{"limit": 10}))
		h.conserve("untrusted-issuer", before)

		add := func(label, subject, node string) *identity {
			id := &identity{label: label, issuer: h.people, subject: subject, kind: principal.KindUser, node: nodeRef(node), nodeType: "human"}
			h.addIdentity(id, map[string]string{"employment": "current"}, nil)
			return id
		}
		carol := add("carol", "carol@people", "hum-carol")
		dave := add("dave", "dave@people", "hum-dave")
		erin := add("erin", "erin@people", "hum-erin")
		frank := add("frank", "frank@people", "hum-frank")
		for _, id := range []*identity{carol, dave, erin, frank} {
			h.ok("baseline-"+id.label, h.call("baseline-"+id.label, id.label, "bead.ready", map[string]any{"limit": 10}))
		}
		if _, err := h.registry.PutNode(h.ctx, principal.Node{Ref: nodeRef("hum-carol-2"), Type: "human", Status: principal.StatusActive}); err != nil {
			t.Fatal(err)
		}
		if _, err := h.registry.Bind(h.ctx, peopleIssuer, carol.subject, principal.KindUser, nodeRef("hum-carol-2")); err != nil {
			t.Fatal(err)
		}
		if _, err := h.registry.RetireTarget(h.ctx, peopleIssuer, dave.subject, principal.KindUser, dave.node); err != nil {
			t.Fatal(err)
		}
		if _, err := h.registry.SetNodeStatus(h.ctx, erin.node, principal.StatusInactive); err != nil {
			t.Fatal(err)
		}
		if _, err := h.registry.RevokeCredential(h.ctx, peopleIssuer, frank.credential.ID); err != nil {
			t.Fatal(err)
		}
		before = h.digest()
		for _, c := range []struct {
			who    string
			reason principal.Reason
		}{{"carol", principal.ReasonAmbiguous}, {"dave", principal.ReasonRetired}, {"erin", principal.ReasonInactive}, {"frank", principal.ReasonRetired}} {
			step := "zero-authority-" + c.who + "-" + string(c.reason)
			caller := h.resolve(step+"-readback", c.who)
			if caller.Active || caller.Reason != c.reason {
				t.Fatalf("%s: resolution %+v, want inactive %s", step, caller, c.reason)
			}
			h.unauthenticated(step, h.call(step, c.who, "bead.ready", map[string]any{"limit": 10}))
			r := h.call(step+"-begin", c.who, "auth.stepUp.begin", beginParams(attestOperation("p1-"+c.who), nil))
			h.unauthenticated(step+"-begin", r)
		}
		h.conserve("zero-authority", before)

		// An agent's authority depends on its exact sponsor's live state.
		ivan := add("ivan", "ivan@people", "hum-ivan")
		ivanActor := model.PrincipalRef{Kind: "user", ID: "user:" + ivan.node.ID}
		helper := &identity{label: "helper", issuer: h.people, subject: "helper-agent", kind: principal.KindAgent, node: nodeRef("agt-helper"), nodeType: "agent", sponsor: &ivanActor}
		h.addIdentity(helper, nil, nil)
		h.ok("sponsored-agent-admitted", h.call("sponsored-agent-admitted", "helper", "bead.ready", map[string]any{"limit": 10}))
		if _, err := h.registry.SetNodeStatus(h.ctx, ivan.node, principal.StatusInactive); err != nil {
			t.Fatal(err)
		}
		before = h.digest()
		caller := h.resolve("zero-authority-helper-sponsor-readback", "helper")
		if caller.Active || caller.Reason != principal.ReasonSponsor {
			t.Fatalf("agent with an inactive sponsor resolves to %+v", callerView(caller))
		}
		h.unauthenticated("zero-authority-helper-sponsor", h.call("zero-authority-helper-sponsor", "helper", "bead.ready", map[string]any{"limit": 10}))
		h.conserve("zero-authority-helper-sponsor", before)

		// Expiry is half-open: a credential at its expiry instant is refused.
		gina := &identity{label: "gina", issuer: h.people, subject: "gina@people", kind: principal.KindUser, node: nodeRef("hum-gina"), nodeType: "human"}
		h.addIdentity(gina, nil, nil)
		h.clock.advance(gina.credential.ExpiresAt.Sub(h.clock.now()))
		before = h.digest()
		r = h.call("expired-credential", "gina", "bead.ready", map[string]any{"limit": 10})
		if r.Status != 401 || r.Error == nil || r.Error.Data.Code != "token_expired" {
			t.Fatalf("expired credential: HTTP %d %s", r.Status, r.Response)
		}
		h.conserve("expired-credential", before)
	})
}

// P2-service: the CI verifier service authenticates through its own issuer
// and binding and cannot obtain or present a human's proof.
func TestP2Service(t *testing.T) {
	engines(t, func(t *testing.T, e engine) {
		h := newHost(t, e, "P2-service")
		h.ev.proof = "public-wire for admission, auth.stepUp.begin/complete and reads; the service presenting a human's handle runs the production presence.Seam in-process inside a real driver.WriteTx (brief item 5 test-only consuming effect)"
		ci := h.resolve("resolve-ci", "ci")
		if !ci.Active || ci.Issuer != buildIssuer || ci.Kind != principal.KindService || ci.PrincipalType != "ci_verifier" ||
			ci.Actor.Kind != "service" || ci.Actor.ID != "service:svc-ci" || ci.Sponsor != nil || ci.SponsorPresent ||
			len(ci.MemberOf) != 1 || ci.MemberOf[0].ID != teamID || ci.CredentialID == h.ids["alice"].credential.ID {
			t.Fatalf("service resolution = %+v", ci)
		}

		// Admitted through its own binding: the request passes authentication
		// (not 401) and reaches the guarded read, which returns a page.
		before := h.digest()
		r := h.call("service-read", "ci", "bead.ready", map[string]any{"limit": 10})
		admitted := func(step string, r reply) {
			var page struct {
				Items []json.RawMessage `json:"items"`
			}
			if r.Status != 200 || r.Error != nil || json.Unmarshal(r.Result, &page) != nil || page.Items == nil {
				t.Fatalf("%s: service not admitted: HTTP %d %s", step, r.Status, r.Response)
			}
		}
		admitted("service-read", r)
		h.conserve("service-read", before)

		// A service cannot begin a human ceremony.
		r = h.call("service-begin", "ci", "auth.stepUp.begin", beginParams(attestOperation("p2-ci"), nil))
		h.refusedPresence("service-begin", r, presence.ClassWrong, "actor_not_human")
		h.conserve("service-begin", before)

		// A human's challenge cannot be completed or presented by the service.
		op := attestOperation("p2")
		begun, r := h.begin("alice-begin", "alice", op, gateBinding("p2"))
		h.ok("alice-begin", r)
		before = h.digest()
		r = h.complete("service-completes-human", "ci", begun.ChallengeID, h.assert("alice", begun.PublicKey))
		h.refusedPresence("service-completes-human", r, presence.ClassMissing, "challenge_unknown")
		h.conserve("service-completes-human", before)
		h.ok("alice-complete", h.complete("alice-complete", "alice", begun.ChallengeID, h.assert("alice", begun.PublicKey)))
		before = h.digest()
		_, err := h.consumeEffect("service-presents-human-proof", carrierFor(begun.ChallengeID), h.wantBinding("ci", op, gateBinding("p2")), effectCommit)
		h.refusedLocal("service-presents-human-proof", err, presence.ClassWrong, "actor_not_human")
		h.conserve("service-presents-human-proof", before)
		h.requireState("human-challenge-still-confirmed", begun.ChallengeID, presence.StateConfirmed)

		// A sponsored agent never supplies its sponsor's presence: it cannot
		// begin, complete its sponsor's challenge or present its handle.
		h.ok("agent-admitted", h.call("agent-admitted", "worker", "bead.ready", map[string]any{"limit": 10}))
		before = h.digest()
		r = h.call("agent-begin", "worker", "auth.stepUp.begin", beginParams(attestOperation("p2-agent"), nil))
		h.refusedPresence("agent-begin", r, presence.ClassWrong, "actor_not_human")
		h.conserve("agent-begin", before)
		sponsorOp := attestOperation("p2-sponsor")
		sponsorChallenge, r := h.begin("sponsor-begin", "alice", sponsorOp, nil)
		h.ok("sponsor-begin", r)
		before = h.digest()
		r = h.complete("agent-completes-sponsor", "worker", sponsorChallenge.ChallengeID, h.assert("alice", sponsorChallenge.PublicKey))
		h.refusedPresence("agent-completes-sponsor", r, presence.ClassMissing, "challenge_unknown")
		h.conserve("agent-completes-sponsor", before)
		h.ok("sponsor-complete", h.complete("sponsor-complete", "alice", sponsorChallenge.ChallengeID, h.assert("alice", sponsorChallenge.PublicKey)))
		before = h.digest()
		_, err = h.consumeEffect("agent-presents-sponsor-proof", carrierFor(sponsorChallenge.ChallengeID), h.wantBinding("worker", sponsorOp, nil), effectCommit)
		h.refusedLocal("agent-presents-sponsor-proof", err, presence.ClassWrong, "actor_not_human")
		h.conserve("agent-presents-sponsor-proof", before)
		h.requireState("sponsor-challenge-still-confirmed", sponsorChallenge.ChallengeID, presence.StateConfirmed)

		// A same-name credential from the service's issuer cannot act as the
		// human, and a service credential presented as a user is refused.
		sameName := h.rawKey(buildIssuer, model.PrincipalRef{Kind: "user", ID: "user:alice@people"})
		h.unauthenticated("same-name-other-issuer", h.callToken("same-name-other-issuer", "alice-from-build", sameName, "auth.stepUp.begin", beginParams(attestOperation("p2-same"), nil)))
		h.conserve("same-name-other-issuer", before)
		asUser := h.rawKey(buildIssuer, model.PrincipalRef{Kind: "user", ID: "user:ci-runner"})
		h.unauthenticated("service-subject-as-user", h.callToken("service-subject-as-user", "ci-as-user", asUser, "bead.ready", map[string]any{"limit": 10}))
		h.conserve("service-subject-as-user", before)

		// The service credential remains independently admitted afterwards.
		admitted("service-still-admitted", h.call("service-still-admitted", "ci", "bead.ready", map[string]any{"limit": 10}))
		raw, _ := json.Marshal(ci)
		if strings.Contains(string(raw), h.ids["ci"].token) {
			t.Fatal("resolution readback carries a bearer")
		}
	})
}
