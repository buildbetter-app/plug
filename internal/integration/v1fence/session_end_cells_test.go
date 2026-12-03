package v1fence_test

import (
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/publication"
	"github.com/buildbetter-app/plugs/internal/server/owner"
)

// subscribeSetup opens an event.subscribe watch as cell setup. A refusal
// before any watch opened (the transport's authentication admission or the
// authorization chain answering unavailable within its 50 ms budget on a
// loaded host) is retried at most twice, logged.
func subscribeSetup(t *testing.T, h *host, c *conn, token, label, from string) subscription {
	t.Helper()
	params := map[string]any{"filter": map[string]any{}}
	if from != "" {
		params["from"] = from
	}
	for attempt := 0; ; attempt++ {
		h.renew()
		call := c.call(token, label, "event.subscribe", params, nil)
		if attempt < 2 && (unavailableAtAdmission(call) || call.Reply.code() == "authz_unavailable") {
			t.Logf("%s: event.subscribe retry %d after an unavailable admission or authorization (load): %s", label, attempt+1, describe(call))
			continue
		}
		return decodeResult[subscription](t, call)
	}
}

// fromFloorHalts checks the precondition the session cells rely on: on this
// host a from-floor event.subscribe snapshot is a terminal watch.reset (the
// seeded ontology's boundary), which halts the watch at once. It attaches a
// separate probe credential's from-floor watch and requires the reset
// followed by the stream's end.
func fromFloorHalts(t *testing.T, h *host, c *conn, token string) json.RawMessage {
	t.Helper()
	sub := subscribeSetup(t, h, c, token, "p1-session-probe", "")
	stream := c.stream(token, sub.ID)
	if stream.Status != http.StatusOK {
		t.Fatalf("probe: attach HTTP %d", stream.Status)
	}
	first, ok := stream.next(10 * time.Second)
	var reset watchReset
	if !ok || first.Err != nil || json.Unmarshal(first.Bytes, &reset) != nil || len(reset.Events) == 0 || reset.Events[len(reset.Events)-1].Type != "watch.reset" {
		t.Fatalf("probe: a from-floor snapshot is not a terminal reset on this host: ok=%v %+v", ok, first)
	}
	if next, ok := stream.next(10 * time.Second); !ok || next.Err == nil {
		t.Fatalf("probe: the from-floor watch continued after its terminal reset: ok=%v %+v", ok, next)
	}
	stream.close()
	return json.RawMessage(first.Bytes)
}

// TestCredentialSessionEndCells (P-1 residual) ends a credential's watch
// session, and every watch it opened, as soon as the credential's authority
// ends, on both engines through the public routes. The provider is the
// TEST-ONLY credentialRing (lifetime_cells_test.go): every key reports an
// expiry an hour out, and the owner keeps its default five-minute idle TTL,
// so neither can close a watch within these cells. Each reader holds two
// unattached watches: a halted one (from the floor: its terminal snapshot
// reset halts it) and a polling one (from that reset's cursor).
//
//   - revoke: the reader's key is revoked at the provider; the transport's
//     authentication admission refuses its next request (401
//     unauthenticated), and both watches close with one session end
//     (unauthenticated);
//   - stop: the reader stops its own key; once the stop's deny is installed
//     both watches close with one session end (stopped), and the halted
//     watch can no longer be attached (401).
func TestCredentialSessionEndCells(t *testing.T) {
	forEachEngine(t, func(t *testing.T, e engine) {
		ev := newEvidence(t, "P1-session-ends", e.name)
		recorder := &publication.Recorder{}
		floor := startRegistry(t, installation, e.storeDir())
		h, ring := newRingHost(t, e, floor, recorder, hostOptions{})
		h.start()
		calls := &journal{}
		ev.attach(recorder, calls)
		c := h.conn(calls)
		results := map[string]any{"sessionTTL": owner.DefaultSessionTTL.String()}
		results["fromFloorReset"] = fromFloorHalts(t, h, c, ring.issue(t, model.PrincipalRef{Kind: "user", ID: "user:v1fence-p1-session-probe"}, time.Now().Add(time.Hour)).Token)
		// Each case reports watches that outlive the credential's authority
		// without stopping the cell, so both cases run.
		results["revoke"] = sessionEndAtRevoke(t, h, ring, recorder, c)
		results["stop"] = sessionEndAtStop(t, h, ring, recorder, c)
		ev.write("cells", results)
		ev.note("provider: TEST-ONLY credentialRing view of the fixture authnapikey ring; every key reports an expiry an hour out; the owner's default %v idle TTL applies", owner.DefaultSessionTTL)
	})
}

// sessionWatches opens the case's two unattached watches for a key the
// ring issues with an expiry an hour out: a halted one (from the floor) and
// a polling one (from its reset cursor).
func sessionWatches(t *testing.T, h *host, ring *credentialRing, c *conn, label string) (reader string, key publication.Key, expires time.Time, halted, polling subscription) {
	t.Helper()
	expires = time.Now().Add(time.Hour).Truncate(time.Millisecond).UTC()
	issued := ring.issue(t, model.PrincipalRef{Kind: "user", ID: "user:v1fence-" + label}, expires)
	reader, key = issued.Token, publication.CredentialKey(issued.Token)
	halted = subscribeSetup(t, h, c, reader, label, "")
	polling = subscribeSetup(t, h, c, reader, label, halted.Cursor)
	if count := h.owner.Watch().WatchCount(key); count != 2 {
		t.Fatalf("%s: the credential has %d open watches, want 2", label, count)
	}
	return reader, key, expires, halted, polling
}

// watchesClosed waits until key has no open watch and returns when; after
// 10 s (far below the reported expiry and the idle TTL) it records the
// surviving watches as the case's failure. It renews the store lease while
// it waits (the lease TTL is 10 s).
func watchesClosed(t *testing.T, h *host, key publication.Key, what string) (time.Time, bool) {
	t.Helper()
	deadline, renew := time.Now().Add(10*time.Second), time.Now().Add(2*time.Second)
	for {
		if h.owner.Watch().WatchCount(key) == 0 {
			return time.Now().UTC(), true
		}
		if time.Now().After(deadline) {
			t.Errorf("%s: %d watches of the credential are still open 10s later", what, h.owner.Watch().WatchCount(key))
			return time.Time{}, false
		}
		if time.Now().After(renew) {
			h.renew()
			renew = time.Now().Add(2 * time.Second)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// sessionEndAtRevoke: the reader's key is revoked at the provider while it
// has only unattached watches; the transport's authentication admission
// refuses its next request (401 unauthenticated), and both watches close
// with one session end (unauthenticated).
func sessionEndAtRevoke(t *testing.T, h *host, ring *credentialRing, recorder *publication.Recorder, c *conn) map[string]any {
	t.Helper()
	label := "p1-session-revoked"
	reader, key, expires, halted, polling := sessionWatches(t, h, ring, c, label)
	ring.mu.Lock()
	issued := ring.keys[sha256.Sum256([]byte(reader))]
	ring.mu.Unlock()
	mark := recorder.Mark()
	if !h.keys.Revoke(issued.ID) {
		t.Fatal("revoke: the provider did not revoke the key")
	}
	revoked := time.Now().UTC()
	var refused wireCall
	for attempt := 0; attempt < 3; attempt++ {
		h.renew()
		refused = c.call(reader, label, "bead.ready", map[string]any{"limit": 5}, map[string]any{"project": project})
		if !unavailableAtAdmission(refused) {
			break
		}
		t.Logf("revoke: retry %d after an unavailable authentication admission (load): %s", attempt+1, describe(refused))
	}
	refusedCall(t, refused, http.StatusUnauthorized, "unauthenticated")
	record := map[string]any{"expiresAt": expires, "halted": halted.ID, "polling": polling.ID, "revokedAt": revoked, "refusal": refused}
	closed, ok := watchesClosed(t, h, key, "revoke")
	if !ok {
		return record
	}
	events := recorder.Since(mark)
	sessionEnd := keyEvents(events, owner.EventSessionEnd, key)
	if len(sessionEnd) != 1 || sessionEnd[0].Error != "unauthenticated" {
		t.Errorf("revoke: session ends %+v; want one unauthenticated end", sessionEnd)
	}
	noWriteFrom(t, "revoke", events, key, revoked)
	record["watchesClosedBy"], record["sessionEnd"] = closed, sessionEnd
	return record
}

// sessionEndAtStop: the reader stops its own key while it has a halted and
// a polling unattached watch; once the stop's deny is installed both close
// with one session end (stopped), and the halted watch can no longer be
// attached (401).
func sessionEndAtStop(t *testing.T, h *host, ring *credentialRing, recorder *publication.Recorder, c *conn) map[string]any {
	t.Helper()
	label := "p1-session-stopped"
	reader, key, expires, halted, polling := sessionWatches(t, h, ring, c, label)
	mark := recorder.Mark()
	answer := stopCall(t, h, c, reader, label)
	record := map[string]any{"expiresAt": expires, "halted": halted.ID, "polling": polling.ID, "stopAnswer": answer}
	if answer.Status == http.StatusOK && answer.Reply.Error == nil {
		record["status"] = committedStopStatus(t, h, "stop", reader, answer)
	} else if _, stopped := h.owner.Fence().Denied(key); !stopped {
		t.Fatalf("stop: the stop did not commit: %s", describe(answer))
	}
	closed, ok := watchesClosed(t, h, key, "stop")
	if !ok {
		return record
	}
	events := recorder.Since(mark)
	sessionEnd := keyEvents(events, owner.EventSessionEnd, key)
	if len(sessionEnd) != 1 || sessionEnd[0].Error != "stopped" {
		t.Errorf("stop: session ends %+v; want one stopped end", sessionEnd)
	} else {
		deny, end := denyIndex(events, key), -1
		for i, event := range events {
			if event.Seq == sessionEnd[0].Seq {
				end = i
			}
		}
		if deny < 0 || end < deny {
			t.Errorf("stop: the session ended at event %d, not after the deny at %d", end, deny)
		}
	}
	attach := c.stream(reader, halted.ID)
	if attach.Status != http.StatusUnauthorized {
		t.Errorf("stop: attach of the halted watch with the stopped key: HTTP %d", attach.Status)
	}
	attach.close()
	record["watchesClosedBy"], record["sessionEnd"], record["attachAfterStop"] = closed, sessionEnd, attach.Status
	return record
}
