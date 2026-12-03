package v1fence_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/authorityfloor"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/publication"
	"github.com/buildbetter-app/plugs/internal/plugins/authnapikey"
	"github.com/buildbetter-app/plugs/internal/server/authn"
	"github.com/buildbetter-app/plugs/internal/server/owner"
)

// stopEvents counts the store writes and floor calls recorded after mark.
func writesAndFloor(events []publication.Event) (writes, floor int) {
	for _, event := range events {
		switch {
		case event.Source == publication.SourceStore && writeKinds[event.Kind]:
			writes++
		case event.Source == publication.SourceFloor:
			floor++
		}
	}
	return writes, floor
}

func subscribeAll(t *testing.T, h *host, c *conn, token, label string) subscription {
	t.Helper()
	return subscribeFrom(t, h, c, token, label, "")
}

func subscribeFrom(t *testing.T, h *host, c *conn, token, label, from string) subscription {
	t.Helper()
	h.renew()
	params := map[string]any{"filter": map[string]any{}}
	if from != "" {
		params["from"] = from
	}
	return decodeResult[subscription](t, c.call(token, label, "event.subscribe", params, nil))
}

// watchReset is the terminal reset control a watch sends when the client
// must resubscribe from snapshotCursor.
type watchReset struct {
	Events []struct {
		Type    string `json:"type"`
		Details struct {
			Reason         string `json:"reason"`
			SnapshotCursor string `json:"snapshotCursor"`
		} `json:"details"`
	} `json:"events"`
}

// openWatch opens an event.subscribe watch and its NDJSON stream for token
// on c, following the watch protocol: a terminal watch.reset (for example the
// ontology_changed reset of a fresh fixture whose first changeset is the
// ontology source) is answered by resubscribing from its snapshot cursor. It
// returns the stream after its first non-reset snapshot frame.
func openWatch(t *testing.T, h *host, c *conn, token, label string) (subscription, *watchStream, watchFrame) {
	t.Helper()
	from := ""
	for attempt := 0; attempt < 4; attempt++ {
		sub := subscribeFrom(t, h, c, token, label, from)
		stream := c.stream(token, sub.ID)
		if stream.Status != http.StatusOK {
			t.Fatalf("watch stream for %s: HTTP %d", label, stream.Status)
		}
		first, ok := stream.next(10 * time.Second)
		if !ok || first.Err != nil {
			t.Fatalf("watch snapshot for %s: ok=%v %+v", label, ok, first)
		}
		var reset watchReset
		if err := json.Unmarshal(first.Bytes, &reset); err != nil {
			t.Fatalf("watch snapshot for %s: %v", label, err)
		}
		cursor := ""
		for _, event := range reset.Events {
			if event.Type == "watch.reset" {
				cursor = event.Details.SnapshotCursor
			}
		}
		if cursor == "" {
			return sub, stream, first
		}
		if next, ok := stream.next(10 * time.Second); !ok || next.Err == nil {
			t.Fatalf("watch for %s continued after a terminal reset: ok=%v %+v", label, ok, next)
		}
		from = cursor
	}
	t.Fatalf("watch for %s kept resetting", label)
	return subscription{}, nil, watchFrame{}
}

func createBead(t *testing.T, h *host, c *conn, token, label, title string) wireCall {
	t.Helper()
	h.renew()
	// Setup, not the behaviour under test: a transient time-limit refusal is
	// resent under the classified, zero-write-proven, recorded rules of
	// setupCall (transient_test.go).
	call := setupCall(t, h, c, token, label, "bead.create", map[string]any{"type": "issue", "fields": map[string]any{"title": title}},
		map[string]any{"project": project, "idempotencyKey": idem(label + ":" + title), "return": "full"})
	if call.Status != http.StatusOK || call.Reply.Error != nil {
		t.Fatalf("create %s: %s", title, describe(call))
	}
	return call
}

func readyPage(t *testing.T, h *host, c *conn, token, label string) wireCall {
	t.Helper()
	h.renew()
	return c.call(token, label, "bead.ready", map[string]any{"limit": 50}, map[string]any{"project": project})
}

// Credential issuers of the F4 host. The fixture notice issuer's namespace
// is issuerCredentials: the credentials of its own key ring. The host's own
// API-key ring reports localCredentials, outside every notice issuer's
// namespace.
const (
	issuerCredentials = "v1fence-issuer"
	localCredentials  = "v1fence-local"
)

// issuedProvider admits the host's API keys and the fixture issuer's keys
// and reports which credential issuer verified each, as a multi-issuer
// credential provider does. The owner records that issuer per stop key at
// admission; an issuer notice may name only keys of its own namespace.
type issuedProvider struct {
	local, issued *authnapikey.Provider
}

func (p issuedProvider) Authenticate(ctx context.Context, token string) (model.PrincipalRef, error) {
	principal, _, err := p.AuthenticateCredential(ctx, token)
	return principal, err
}

func (p issuedProvider) AuthenticateCredential(ctx context.Context, token string) (model.PrincipalRef, authn.Credential, error) {
	for _, ring := range []struct {
		issuer string
		keys   *authnapikey.Provider
	}{{localCredentials, p.local}, {issuerCredentials, p.issued}} {
		principal, err := ring.keys.Authenticate(ctx, token)
		if errors.Is(err, authn.ErrUnauthenticated) {
			continue
		}
		if err != nil {
			return model.PrincipalRef{}, authn.Credential{}, err
		}
		// The API key's public identifier; the secret part is never used.
		id, _, _ := strings.Cut(strings.TrimPrefix(token, "plg_k_"), "_")
		return principal, authn.Credential{Issuer: ring.issuer, Subject: principal.ID, Kind: principal.Kind, ID: id}, nil
	}
	return model.PrincipalRef{}, authn.Credential{}, authn.ErrUnauthenticated
}

func issueFrom(t *testing.T, ring *authnapikey.Provider, by model.PrincipalRef) string {
	t.Helper()
	issued, err := ring.Issue(by, time.Now().Add(2*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	return issued.Token
}

// TestF4Stop: keyed stop through identity.stop with full acknowledgement;
// with the registry unreachable the local deny is durable, every route
// denies the key immediately and the response is the durable floor-pending
// result; a retry after recovery commits exactly one confirmation; a
// completed replay makes zero new writes; a trusted issuer stops only a key
// of its own credential namespace on this installation, and a notice naming
// another namespace's key or signed for another installation makes zero
// writes and zero floor calls; the stops and their replays survive a clean
// close and cold reopen.
func TestF4Stop(t *testing.T) {
	forEachEngine(t, func(t *testing.T, e engine) {
		ev := newEvidence(t, "F4-stop", e.name)
		recorder := &publication.Recorder{}
		floor := startRegistry(t, installation, e.storeDir())
		issued := authnapikey.New(authnapikey.Config{AuthorizationInstalled: func() bool { return true }})
		h := newHost(t, e, floor, recorder, hostOptions{floorTimeout: 2 * time.Second, provider: func(local *authnapikey.Provider) authn.Provider {
			return issuedProvider{local: local, issued: issued}
		}})
		h.start()
		calls := &journal{}
		ev.attach(recorder, calls)
		c := h.conn(calls)
		bystander := h.issue(readerUser)
		creator := h.issue(worker("f4-creator"))
		first := h.issue(worker("f4-first"))
		// second holds a watch stream, so it is a user (the fixed policy grants
		// event and bead reads to users).
		second := h.issue(model.PrincipalRef{Kind: "user", ID: "user:v1fence-f4-second"})
		// third is a credential of the fixture issuer's own key ring: its
		// credential issuer is in the notice issuer's namespace.
		third := issueFrom(t, issued, worker("f4-third"))
		createBead(t, h, c, creator, "creator", "f4 seed")

		// 1. Full acknowledgement.
		h.renew()
		full := c.call(first, "first", owner.StopMethod, map[string]any{"statusSecret": secret("f4-first")}, map[string]any{"idempotencyKey": idem("f4-first")})
		ack := decodeResult[owner.StopStatus](t, full)
		if ack.Status != owner.StatusStopped || !ack.Confirmed || ack.Sequence != 1 || ack.Replayed {
			t.Fatalf("full ack = %+v", ack)
		}
		h.renew()
		refusedCall(t, c.call(first, "first", "bead.ready", map[string]any{"limit": 5}, map[string]any{"project": project}), http.StatusUnauthorized, "unauthenticated")
		if call := readyPage(t, h, c, bystander, "bystander"); call.Status != http.StatusOK {
			t.Fatalf("bystander after first stop: %s", describe(call))
		}

		// 2. Completed replay: zero writes and zero floor calls.
		generation, _ := h.journalCheckpoint()
		mark := recorder.Mark()
		probeBefore := h.probe.sample(t)
		replay := h.statusBySecret(c, secret("f4-first"))
		var replayed owner.StopStatus
		if replay.Status != http.StatusOK || json.Unmarshal([]byte(replay.Body), &replayed) != nil || replayed.StopID != ack.StopID || !replayed.Confirmed || !replayed.Replayed {
			t.Fatalf("status replay: %s", describe(replay))
		}
		probeAfter := h.probe.sample(t)
		if writes, calls := writesAndFloor(recorder.Since(mark)); writes != 0 || calls != 0 {
			t.Fatalf("completed replay made %d store writes and %d floor calls", writes, calls)
		}
		if same, why := h.probe.sameWrites(probeBefore, probeAfter); !same {
			t.Fatalf("completed replay changed the engine: %s", why)
		}
		if after, _ := h.journalCheckpoint(); after != generation {
			t.Fatalf("completed replay changed the journal generation %d -> %d", generation, after)
		}

		// 3. Registry unreachable: durable floor-pending and immediate denial.
		h.renew()
		watcher := h.conn(calls)
		sub, stream, _ := openWatch(t, h, watcher, second, "second")
		floor.kill(t)
		h.renew()
		pending := c.call(second, "second", owner.StopMethod, map[string]any{"statusSecret": secret("f4-second")}, map[string]any{"idempotencyKey": idem("f4-second")})
		pend := decodeResult[owner.StopStatus](t, pending)
		if pend.Status != owner.StatusFloorPending || pend.Confirmed || pend.Sequence != 2 {
			t.Fatalf("floor-pending result = %+v", pend)
		}
		pendingGeneration, pendingJournal := h.journalCheckpoint()
		h.renew()
		refusedCall(t, c.call(second, "second", "bead.ready", map[string]any{"limit": 5}, map[string]any{"project": project}), http.StatusUnauthorized, "unauthenticated")
		h.renew()
		refusedCall(t, c.call(second, "second", "bead.create", map[string]any{"type": "issue", "fields": map[string]any{"title": "after stop"}}, map[string]any{"project": project, "idempotencyKey": idem("f4-second-create")}), http.StatusUnauthorized, "unauthenticated")
		h.renew()
		refusedCall(t, c.call(second, "second", "event.subscribe", map[string]any{"filter": map[string]any{}}, nil), http.StatusUnauthorized, "unauthenticated")
		if fresh := h.conn(calls).stream(second, sub.ID); fresh.Status != http.StatusUnauthorized {
			t.Fatalf("stopped key opened a watch stream: HTTP %d", fresh.Status)
		}
		createBead(t, h, c, creator, "creator", "f4 after pending stop")
		if frame, ok := stream.next(10 * time.Second); !ok || frame.Err == nil || len(frame.Bytes) != 0 {
			t.Fatalf("existing stream of the stopped key delivered a new frame or stayed open: %+v ok=%v", frame, ok)
		}
		if !stoppedEnd(recorder.Events(), sub.ID) {
			t.Fatalf("the end of the stopped key's stream is not attributed to the stop")
		}
		if call := readyPage(t, h, c, bystander, "bystander"); call.Status != http.StatusOK {
			t.Fatalf("bystander while the floor is down: %s", describe(call))
		}

		// 4. Recovery: exactly one confirmation and one full acknowledgement.
		// The mark precedes the restart: after an outage the owner's floor
		// sender resumes on its own with bounded backoff, so the one
		// confirmation can land before the status retry asks for it.
		mark = recorder.Mark()
		floor.restart(t)
		retry := h.statusBySecret(c, secret("f4-second"))
		var confirmed owner.StopStatus
		if retry.Status != http.StatusOK || json.Unmarshal([]byte(retry.Body), &confirmed) != nil || confirmed.Status != owner.StatusStopped || !confirmed.Confirmed || confirmed.StopID != pend.StopID {
			t.Fatalf("retry after recovery: %s", describe(retry))
		}
		confirmedGeneration, _ := h.journalCheckpoint()
		if confirmedGeneration != pendingGeneration+1 {
			t.Fatalf("recovery committed %d journal publications, want exactly one", confirmedGeneration-pendingGeneration)
		}
		if writes, _ := writesAndFloor(recorder.Since(mark)); writes != 1 {
			t.Fatalf("recovery made %d store writes, want one confirmation", writes)
		}
		mark = recorder.Mark()
		again := h.statusBySecret(c, secret("f4-second"))
		if again.Status != http.StatusOK || again.Body != retry.Body {
			t.Fatalf("replay after confirmation differs: %s vs %s", again.Body, retry.Body)
		}
		if writes, calls := writesAndFloor(recorder.Since(mark)); writes != 0 || calls != 0 {
			t.Fatalf("confirmed replay made %d writes and %d floor calls", writes, calls)
		}
		if state := readFloor(t, floor); len(state.Entries) != 2 || state.Entries[1].StopID != pend.StopID || state.Current.Sequence != 2 {
			t.Fatalf("floor after recovery = %+v", state)
		}

		// 5. Trusted issuer stops. The issuer's own credential is admitted
		// first, so the owner records its credential issuer. A notice naming a
		// key of the host's own API-key ring (outside the issuer's namespace)
		// and a notice signed for another installation are refused with no
		// store write, no engine write, no journal publication and no floor
		// call; both named keys keep working.
		h.renew()
		if call := readyPage(t, h, c, third, "third"); call.Status != http.StatusOK {
			t.Fatalf("the issuer's credential before its stop: %s", describe(call))
		}
		refusals := map[string]wireCall{}
		for _, refusal := range []struct {
			label  string
			notice owner.IssuerNotice
		}{
			{"foreign-namespace", owner.IssuerNotice{Installation: installation, Notice: "notice-foreign-" + nonce()[:8], Key: string(publication.CredentialKey(bystander)), Lifetime: owner.LifetimeCredential}},
			{"other-installation", owner.IssuerNotice{Installation: installation + "-other", Notice: "notice-elsewhere-" + nonce()[:8], Key: string(publication.CredentialKey(third)), Lifetime: owner.LifetimeCredential}},
		} {
			before, _ := h.journalCheckpoint()
			mark := recorder.Mark()
			probeBefore := h.probe.sample(t)
			refused := h.issuerStop(calls, refusal.notice)
			probeAfter := h.probe.sample(t)
			if refused.Status != http.StatusForbidden || refused.Body != `{"error":"forbidden"}` {
				t.Fatalf("%s issuer notice: %s", refusal.label, describe(refused))
			}
			if writes, floorCalls := writesAndFloor(recorder.Since(mark)); writes != 0 || floorCalls != 0 {
				t.Fatalf("%s issuer notice made %d store writes and %d floor calls", refusal.label, writes, floorCalls)
			}
			if same, why := h.probe.sameWrites(probeBefore, probeAfter); !same {
				t.Fatalf("%s issuer notice changed the engine: %s", refusal.label, why)
			}
			if after, _ := h.journalCheckpoint(); after != before {
				t.Fatalf("%s issuer notice changed the journal generation %d -> %d", refusal.label, before, after)
			}
			refusals[refusal.label] = refused
		}
		for label, token := range map[string]string{"bystander": bystander, "third": third} {
			if call := readyPage(t, h, c, token, label); call.Status != http.StatusOK {
				t.Fatalf("%s after the refused issuer notices: %s", label, describe(call))
			}
		}
		ev.write("issuer-refusals", refusals)

		// The issuer stops its own credential while the registry is
		// unreachable: durable floor-pending and immediate denial; after
		// recovery exactly one confirmation is committed (by the floor
		// sender's own resume or for the retried notice, so the generation
		// and the mark precede the restart) and retrying the identical
		// notice returns one full acknowledgement; a completed replay makes
		// zero writes.
		floor.kill(t)
		notice := owner.IssuerNotice{Installation: installation, Notice: "notice-" + nonce()[:8], Key: string(publication.CredentialKey(third)), Lifetime: owner.LifetimeCredential}
		issuerStopped := h.issuerStop(calls, notice)
		var issuerPending owner.StopStatus
		if issuerStopped.Status != http.StatusOK || json.Unmarshal([]byte(issuerStopped.Body), &issuerPending) != nil || issuerPending.Status != owner.StatusFloorPending || issuerPending.Sequence != 3 {
			t.Fatalf("issuer stop with the floor down: %s", describe(issuerStopped))
		}
		h.renew()
		refusedCall(t, c.call(third, "third", "bead.ready", map[string]any{"limit": 5}, map[string]any{"project": project}), http.StatusUnauthorized, "unauthenticated")
		issuerGeneration, _ := h.journalCheckpoint()
		mark = recorder.Mark()
		floor.restart(t)
		retried := h.issuerStop(calls, notice)
		var issuerAck owner.StopStatus
		if retried.Status != http.StatusOK || json.Unmarshal([]byte(retried.Body), &issuerAck) != nil || issuerAck.Status != owner.StatusStopped || !issuerAck.Confirmed || issuerAck.StopID != issuerPending.StopID {
			t.Fatalf("issuer retry after recovery: %s", describe(retried))
		}
		if after, _ := h.journalCheckpoint(); after != issuerGeneration+1 {
			t.Fatalf("recovery and the issuer retry committed %d journal publications, want exactly one", after-issuerGeneration)
		}
		if writes, _ := writesAndFloor(recorder.Since(mark)); writes != 1 {
			t.Fatalf("recovery and the issuer retry made %d store writes, want one confirmation", writes)
		}
		mark = recorder.Mark()
		if again := h.issuerStop(calls, notice); again.Status != http.StatusOK || again.Body != retried.Body {
			t.Fatalf("issuer replay: %s", describe(again))
		}
		if writes, calls := writesAndFloor(recorder.Since(mark)); writes != 0 || calls != 0 {
			t.Fatalf("issuer replay made %d writes and %d floor calls", writes, calls)
		}

		// 6. Readability of the event log after stops.
		h.renew()
		list := c.call(bystander, "bystander", "event.list", map[string]any{"filter": map[string]any{}, "limit": 100}, nil)
		if list.Status != http.StatusOK || list.Reply.Error != nil {
			t.Fatalf("event.list after stops: %s", describe(list))
		}

		// 7. Clean close, cold reopen and durable readback.
		closed, err := h.owner.Close(context.Background())
		if err != nil || closed.Entries != 3 || closed.Sequence != 3 {
			t.Fatalf("clean close after stops: %+v %v", closed, err)
		}
		h.reopen()
		reopened := h.start()
		if reopened.Term != 2 || reopened.Entries != 3 {
			t.Fatalf("reopened term = %+v", reopened)
		}
		c = h.conn(calls)
		for _, token := range []string{first, second, third} {
			h.renew()
			refusedCall(t, c.call(token, "stopped", "bead.ready", map[string]any{"limit": 5}, map[string]any{"project": project}), http.StatusUnauthorized, "unauthenticated")
		}
		if call := readyPage(t, h, c, bystander, "bystander"); call.Status != http.StatusOK {
			t.Fatalf("bystander after cold reopen: %s", describe(call))
		}
		mark = recorder.Mark()
		cold := h.statusBySecret(c, secret("f4-first"))
		var coldAck owner.StopStatus
		if cold.Status != http.StatusOK || json.Unmarshal([]byte(cold.Body), &coldAck) != nil || coldAck.StopID != ack.StopID || coldAck.Chain != ack.Chain || !coldAck.Confirmed {
			t.Fatalf("cold status replay: %s", describe(cold))
		}
		if writes, calls := writesAndFloor(recorder.Since(mark)); writes != 0 || calls != 0 {
			t.Fatalf("cold replay made %d writes and %d floor calls", writes, calls)
		}
		finalGeneration, finalJournal := h.journalCheckpoint()

		// 8. Floor continuity fault: the registry is restored to an older
		// copy of its file while term 2 serves. The next stop commits its
		// local deny, the registry refuses the append as skipped, and the
		// owner latches I admission closed instead of reporting floor-pending.
		beforeFourth := floor.snapshot(t)
		fourth := h.issue(worker("f4-fourth"))
		fifth := h.issue(worker("f4-fifth"))
		h.renew()
		fourthAck := decodeResult[owner.StopStatus](t, c.call(fourth, "fourth", owner.StopMethod, map[string]any{"statusSecret": secret("f4-fourth")}, map[string]any{"idempotencyKey": idem("f4-fourth")}))
		if fourthAck.Status != owner.StatusStopped || fourthAck.Term != 2 || fourthAck.Sequence != 1 {
			t.Fatalf("stop in term 2 = %+v", fourthAck)
		}
		floor.restoreSnapshot(t, beforeFourth)
		h.renew()
		faulted := c.call(fifth, "fifth", owner.StopMethod, map[string]any{"statusSecret": secret("f4-fifth")}, map[string]any{"idempotencyKey": idem("f4-fifth")})
		refusedCall(t, faulted, http.StatusServiceUnavailable, "lease_not_held")
		h.renew()
		refusedCall(t, c.call(bystander, "bystander", "bead.ready", map[string]any{"limit": 5}, map[string]any{"project": project}), http.StatusServiceUnavailable, "lease_not_held")
		if hp := readHealth(t, c); hp.Serving {
			t.Fatalf("owner still serves after a floor continuity fault: %+v", hp)
		}
		faultTraced := false
		for _, event := range recorder.Events() {
			if event.Kind == "floor_continuity_fault" {
				faultTraced = true
			}
		}
		if !faultTraced {
			t.Fatal("no floor continuity fault was traced")
		}
		if err := h.owner.Recover(context.Background()); !errors.Is(err, owner.ErrContinuity) {
			t.Fatalf("recover against the diverged floor: %v", err)
		}
		if hp := readHealth(t, c); hp.Serving {
			t.Fatal("recover reopened admission against a diverged floor")
		}
		ev.write("continuity-fault", map[string]any{"fourth": fourthAck, "faulted": faulted})
		ev.write("registry-state", readFloor(t, floor))
		ev.write("registry-processes", floor.history())
		ev.write("journal-readback", map[string]any{"pendingGeneration": pendingGeneration, "pending": pendingJournal, "confirmedGeneration": confirmedGeneration, "finalGeneration": finalGeneration, "final": finalJournal})
		ev.write("acks", map[string]any{"full": ack, "replay": replayed, "pending": pend, "confirmed": confirmed, "issuerPending": issuerPending, "issuer": issuerAck, "cold": coldAck, "closed": closed, "reopened": reopened})
		ev.note("registry killed with SIGKILL before the second stop was sent (not during it) and restarted on the same file and address before the status retry; killed again before the issuer notice and restarted before its retry")
		ev.note("issuer notices are bound to the installation and scoped to the issuer's credential namespace: a notice naming a key of the host's own API-key ring and a notice signed for another installation were refused with 403 and no write or floor call")
		_ = authorityfloor.StatusOpen
	})
}
