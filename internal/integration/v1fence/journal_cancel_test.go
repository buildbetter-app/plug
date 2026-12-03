package v1fence_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/publication"
	"github.com/buildbetter-app/plugs/internal/server/owner"
	"github.com/buildbetter-app/plugs/internal/server/transport/httpjson"
)

// commitHold is a TEST-ONLY owner tracer (hostOptions.tracer) that holds the
// first fence commit_begin of one method after it is armed. The fence
// reports commit_begin inside the writer's native pre-COMMIT callback, right
// after gate.Acquire took the exclusive side and before COMMIT, so the held
// writer keeps its transaction, its locks and the fence's exclusive side.
// Nothing else is held.
type commitHold struct {
	method string

	mu      sync.Mutex
	armed   bool
	reached chan publication.Event
	release chan struct{}
	once    *sync.Once
}

func newCommitHold(t *testing.T, method string) *commitHold {
	hold := &commitHold{method: method}
	t.Cleanup(hold.unhold)
	return hold
}

// arm holds the next commit_begin of the method.
func (c *commitHold) arm() {
	c.mu.Lock()
	c.armed, c.reached, c.release, c.once = true, make(chan publication.Event, 1), make(chan struct{}), &sync.Once{}
	c.mu.Unlock()
}

// unhold releases a held writer (and is a no-op otherwise).
func (c *commitHold) unhold() {
	c.mu.Lock()
	release, once := c.release, c.once
	c.mu.Unlock()
	if once != nil {
		once.Do(func() { close(release) })
	}
}

func (c *commitHold) Trace(event publication.Event) {
	if event.Source != publication.SourceFence || event.Kind != publication.EventCommitBegin || event.Method != c.method {
		return
	}
	c.mu.Lock()
	armed, reached, release := c.armed, c.reached, c.release
	c.armed = false
	c.mu.Unlock()
	if !armed {
		return
	}
	reached <- event
	select {
	case <-release:
	case <-time.After(60 * time.Second):
	}
}

// held waits until the armed commit_begin is held.
func (c *commitHold) held(t *testing.T) publication.Event {
	t.Helper()
	c.mu.Lock()
	reached := c.reached
	c.mu.Unlock()
	select {
	case event := <-reached:
		return event
	case <-time.After(30 * time.Second):
		t.Fatal("the armed commit was not held")
		return publication.Event{}
	}
}

// rawStop sends identity.stop for token on a new raw TCP connection and
// returns the connection without reading. The request is never recorded:
// it carries the bearer and the status secret.
func rawStop(t *testing.T, h *host, token, statusSecret, idempotencyKey string) *net.TCPConn {
	t.Helper()
	body, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": owner.StopMethod,
		"params": map[string]any{"statusSecret": statusSecret, "_meta": map[string]any{"idempotencyKey": idempotencyKey}}})
	if err != nil {
		t.Fatal(err)
	}
	address := h.public.Listener.Addr().String()
	conn, err := net.Dial("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	request := "POST " + httpjson.Path + " HTTP/1.1\r\nHost: " + address + "\r\nPlug-RPC: 1\r\nContent-Type: application/json\r\nAuthorization: Bearer " + token +
		"\r\nContent-Length: " + strconv.Itoa(len(body)) + "\r\n\r\n"
	if _, err := conn.Write(append([]byte(request), body...)); err != nil {
		t.Fatal(err)
	}
	return conn.(*net.TCPConn)
}

// journalStop is one stop as the owner journal records it.
type journalStop struct {
	StopID       string          `json:"stopId"`
	Key          string          `json:"key"`
	Term         uint64          `json:"term"`
	Sequence     uint64          `json:"sequence"`
	Confirmation json.RawMessage `json:"confirmation,omitempty"`
}

// journalStopOf reads the owner journal back from the store and returns the
// stop of key.
func journalStopOf(t *testing.T, h *host, key publication.Key) (uint64, journalStop, bool) {
	t.Helper()
	generation, raw := h.journalCheckpoint()
	var state struct {
		Stops []journalStop `json:"stops"`
	}
	if err := json.Unmarshal(raw, &state); err != nil {
		t.Fatalf("journal readback: %v", err)
	}
	for _, stop := range state.Stops {
		if stop.Key == string(key) {
			return generation, stop, true
		}
	}
	return generation, journalStop{}, false
}

// latchEvents returns the fence's indeterminate and latch events and the
// owner's journal resolutions recorded after mark.
func latchEvents(recorder *publication.Recorder, mark uint64) []publication.Event {
	var out []publication.Event
	for _, event := range recorder.Since(mark) {
		switch {
		case event.Source == publication.SourceFence && (event.Kind == publication.EventIndeterminate || event.Kind == publication.EventLatched || event.Kind == publication.EventLatchRecovered):
			out = append(out, event)
		case event.Source == owner.SourceOwner && (event.Kind == owner.EventJournalResolved || event.Kind == owner.EventIndeterminateLatched):
			out = append(out, event)
		}
	}
	return out
}

// stopOutcome waits for the end of the stop's journal publication after
// mark (its fence commit ticket ends committed, aborted or indeterminate,
// or the fence refuses it) and returns that event and every event so far.
func stopOutcome(t *testing.T, recorder *publication.Recorder, mark uint64) (publication.Event, []publication.Event) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for {
		events := recorder.Events()
		for _, event := range events {
			if event.Seq <= mark || event.Source != publication.SourceFence || event.Method != owner.StopMethod {
				continue
			}
			switch event.Kind {
			case publication.EventCommitted, publication.EventAborted, publication.EventIndeterminate, publication.EventCommitRefused:
				return event, events
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("the stop's journal publication did not end")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// TestJournalCancel: a caller sends identity.stop and leaves (closes its
// connection) while the stop's journal publication holds the fence's
// exclusive side after gate.Acquire, before COMMIT. The server cancels the
// request; the publication, which runs on the owner's own context, still
// commits: no latch, a durable deny in the journal, the key is refused with
// 401 from then on, nothing is written to the gone client, and the floor
// confirmation is recorded through the status route. PostgreSQL is the
// engine whose COMMIT a caller's cancellation could reach; SQLite, which
// already commits under context.WithoutCancel, is the control.
func TestJournalCancel(t *testing.T) {
	forEachEngine(t, func(t *testing.T, e engine) {
		ev := newEvidence(t, "journal-cancel", e.name)
		recorder := &publication.Recorder{}
		floor := startRegistry(t, installation, e.storeDir())
		hold := newCommitHold(t, owner.StopMethod)
		h := newHost(t, e, floor, recorder, hostOptions{floorTimeout: 2 * time.Second, tracer: hold})
		// Release a held writer before the host's cleanup closes its store.
		t.Cleanup(hold.unhold)
		h.start()
		calls := &journal{}
		ev.attach(recorder, calls)
		c := h.conn(calls)
		victim := h.issue(worker("journal-cancel-victim"))
		key := publication.CredentialKey(victim)
		bystander := h.issue(readerUser)
		before, _ := h.journalCheckpoint()

		served := make(chan context.Context, 1)
		h.hooks.setAdmission(func(ctx context.Context, keys []publication.Key, methods []string) {
			if len(methods) == 1 && methods[0] == owner.StopMethod && len(keys) == 1 && keys[0] == key {
				select {
				case served <- ctx:
				default:
				}
			}
		})
		defer h.hooks.clear()

		h.renew()
		hold.arm()
		mark := recorder.Mark()
		client := rawStop(t, h, victim, secret("journal-cancel-victim"), idem("journal-cancel-victim"))
		var request context.Context
		select {
		case request = <-served:
		case <-time.After(30 * time.Second):
			t.Fatal("the stop request was not admitted")
		}
		begin := hold.held(t)
		// The client leaves while the stop's journal publication holds the
		// fence after gate.Acquire; the server cancels the request.
		if err := client.CloseWrite(); err != nil {
			t.Fatal(err)
		}
		select {
		case <-request.Done():
		case <-time.After(30 * time.Second):
			t.Fatal("the server did not cancel the request of the gone client")
		}
		// A context derived from the request with context.AfterFunc ends on
		// its own goroutine shortly after it: wait, so a publication that
		// still ended with its caller would observe the cancellation before
		// COMMIT.
		time.Sleep(100 * time.Millisecond)
		hold.unhold()

		_ = client.SetReadDeadline(time.Now().Add(30 * time.Second))
		rest, err := io.ReadAll(client)
		if len(rest) != 0 {
			t.Fatalf("the gone client received %d bytes", len(rest))
		}
		var netErr net.Error
		if err != nil && errors.As(err, &netErr) && netErr.Timeout() {
			t.Fatal("the server kept the gone client's connection open")
		}
		outcome, events := stopOutcome(t, recorder, mark)
		if outcome.Kind != publication.EventCommitted {
			t.Fatalf("the stop's journal publication ended %s (%s) after its caller left; want committed", outcome.Kind, outcome.Error)
		}

		// No latch and no unknown outcome.
		if status := h.owner.Fence().Status(); status.Latched {
			t.Fatalf("fence after the cancelled stop = %+v", status)
		}
		if latches := latchEvents(recorder, mark); len(latches) != 0 {
			t.Fatalf("the cancelled stop latched or reported an unknown outcome: %+v", latches)
		}
		if hp := readHealth(t, c); !hp.Serving {
			t.Fatalf("health after the cancelled stop = %+v", hp)
		}
		// A durable deny in the journal, installed in the fence. The owner's
		// background floor sender may already have recorded this stop's own
		// confirmation (one more journal publication, owner.confirm) before
		// this readback; anything else moving the journal is a failure.
		generation, stop, ok := journalStopOf(t, h, key)
		confirmedEarly := len(stop.Confirmation) != 0 && string(stop.Confirmation) != "null"
		stopCommits, confirmCommits := 0, 0
		for _, event := range recorder.Since(mark) {
			if event.Source != publication.SourceFence || event.Kind != publication.EventCommitted {
				continue
			}
			switch event.Method {
			case "identity.stop":
				stopCommits++
			case "owner.confirm":
				confirmCommits++
			}
		}
		wantGeneration := before + 1
		if confirmedEarly {
			wantGeneration = before + 2
		}
		// The trace is read after the journal: a confirmation committed in
		// between shows in the trace but not in the readback, never the
		// reverse.
		confirmsConsistent := confirmCommits <= 1 && (!confirmedEarly || confirmCommits == 1)
		if !ok || generation != wantGeneration || stop.Term != 1 || stopCommits != 1 || !confirmsConsistent {
			t.Fatalf("journal after the cancelled stop: generation %d -> %d (confirmed early %v), stop %+v %v, identity.stop commits %d, owner.confirm commits %d",
				before, generation, confirmedEarly, stop, ok, stopCommits, confirmCommits)
		}
		if record, denied := h.owner.Fence().Denied(key); !denied || record.StopID != stop.StopID {
			t.Fatalf("fence deny after the cancelled stop = %+v %v", record, denied)
		}
		// The key is refused; a bystander is served.
		h.renew()
		refusedCall(t, c.call(victim, "victim", "bead.ready", map[string]any{"limit": 5}, map[string]any{"project": project}), http.StatusUnauthorized, "unauthenticated")
		if call := readyPage(t, h, c, bystander, "bystander"); call.Status != http.StatusOK {
			t.Fatalf("bystander after the cancelled stop: %s", describe(call))
		}
		// The floor confirmation is recorded: the status route reconciles
		// the pending stop on its own request (or reports the confirmation
		// another sender already recorded).
		status := h.statusBySecret(c, secret("journal-cancel-victim"))
		var confirmed owner.StopStatus
		if status.Status != http.StatusOK || json.Unmarshal([]byte(status.Body), &confirmed) != nil || confirmed.Status != owner.StatusStopped || !confirmed.Confirmed || confirmed.StopID != stop.StopID {
			t.Fatalf("status of the cancelled stop: %s", describe(status))
		}
		if _, stop, _ = journalStopOf(t, h, key); len(stop.Confirmation) == 0 || string(stop.Confirmation) == "null" {
			t.Fatalf("the journal holds no confirmation for the cancelled stop: %+v", stop)
		}
		if state := readFloor(t, floor); len(state.Entries) != 1 || state.Entries[0].StopID != stop.StopID {
			t.Fatalf("floor after the cancelled stop = %+v", state)
		}
		h.renew()
		refusedCall(t, c.call(victim, "victim", "bead.ready", map[string]any{"limit": 5}, map[string]any{"project": project}), http.StatusUnauthorized, "unauthenticated")

		ev.write("held-commit", begin)
		ev.write("journal-readback", map[string]any{"generationBefore": before, "generation": generation, "stop": stop})
		ev.write("status", confirmed)
		ev.write("commit-events", eventsAfterSeq(events, mark))
		ev.note("identity.stop held at its fence commit_begin (after gate.Acquire, before COMMIT); the raw client half-closed; the server's request context ended before release")
	})
}

// TestJournalUnknownOutcomeResolves holds a stop's journal publication at
// its fence commit_begin on PostgreSQL, arms a real COMMIT fault in the
// TEST-ONLY wire proxy and releases it. Either way the driver reports an
// unknown outcome, admission latches, and the owner resolves it on its own
// context by draining the journal lock and reading the staged write back:
//   - acknowledgement drop: PostgreSQL committed. The owner reopens
//     admission with the stop installed and the caller gets the full
//     acknowledgement.
//   - COMMIT cut: PostgreSQL rolled back. The owner reopens admission, the
//     caller gets a retryable busy refusal (not the unknown outcome), the
//     key still works, and a retry of the same request commits the stop.
func TestJournalUnknownOutcomeResolves(t *testing.T) {
	for _, e := range engines(t) {
		if e.name != "postgres" {
			continue
		}
		e := e
		t.Run(e.name, func(t *testing.T) {
			ev := newEvidence(t, "journal-unknown-outcome", e.name)
			recorder := &publication.Recorder{}
			floor := startRegistry(t, installation, e.storeDir())
			// Created before the host so its cleanup runs after the host
			// closes its store.
			proxy := newPGProxy(t, pgProxyTarget(t, e))
			ev.attachValue("proxy", func() any { return proxy.stats() })
			hold := newCommitHold(t, owner.StopMethod)
			h := newHost(t, e, floor, recorder, hostOptions{floorTimeout: 2 * time.Second, pgProxy: proxy, tracer: hold})
			// Release a held writer before the host's cleanup closes its store.
			t.Cleanup(hold.unhold)
			h.start()
			calls := &journal{}
			ev.attach(recorder, calls)
			c := h.conn(calls)

			faulted := func(label string, arm func()) (publication.Key, string, wireCall, uint64) {
				t.Helper()
				token := h.issue(worker(label))
				h.renew()
				hold.arm()
				mark := recorder.Mark()
				reply := c.goCall(token, label, owner.StopMethod, map[string]any{"statusSecret": secret(label)}, map[string]any{"idempotencyKey": idem(label)})
				hold.held(t)
				arm()
				hold.unhold()
				return publication.CredentialKey(token), token, await(t, reply), mark
			}
			resolved := func(mark uint64, outcome string) {
				t.Helper()
				var kinds []string
				for _, event := range latchEvents(recorder, mark) {
					kinds = append(kinds, event.Kind+"/"+event.Error)
				}
				want := []string{publication.EventIndeterminate + "/journal publication outcome unknown", owner.EventJournalResolved + "/" + outcome, publication.EventLatchRecovered + "/"}
				if len(kinds) != len(want) {
					t.Fatalf("latch trace %v, want %v", kinds, want)
				}
				for i := range want {
					if kinds[i] != want[i] {
						t.Fatalf("latch trace %v, want %v", kinds, want)
					}
				}
				if h.owner.Fence().Status().Latched {
					t.Fatalf("fence after the resolved outcome = %+v", h.owner.Fence().Status())
				}
			}

			// 1. The acknowledgement of a COMMIT that PostgreSQL performed is
			// dropped.
			baseline := len(proxy.faultLog())
			ackKey, ackToken, ack, ackMark := faulted("journal-ack-drop", proxy.armCommitAckDrop)
			ackStatus := decodeResult[owner.StopStatus](t, ack)
			if ackStatus.Status != owner.StatusStopped || !ackStatus.Confirmed {
				t.Fatalf("stop with a dropped COMMIT acknowledgement = %+v", ackStatus)
			}
			if faults := proxy.faultLog()[baseline:]; len(faults) != 1 || faults[0].Mode != proxyCommitAckDrop {
				t.Fatalf("proxy faults %+v; want one acknowledgement drop", faults)
			}
			resolved(ackMark, owner.ResolvedCommitted)
			if _, stop, ok := journalStopOf(t, h, ackKey); !ok || stop.StopID != ackStatus.StopID {
				t.Fatalf("journal after the dropped acknowledgement: %+v %v", stop, ok)
			}
			h.renew()
			refusedCall(t, c.call(ackToken, "ack-drop", "bead.ready", map[string]any{"limit": 5}, map[string]any{"project": project}), http.StatusUnauthorized, "unauthenticated")

			// 2. The COMMIT is cut before PostgreSQL receives it.
			before, _ := h.journalCheckpoint()
			baseline = len(proxy.faultLog())
			cutKey, cutToken, cut, cutMark := faulted("journal-commit-cut", proxy.armCommitCut)
			if cut.Reply.Error == nil || cut.Reply.code() != "busy" || !cut.Reply.Error.Data.Retryable || cut.Reply.Error.Data.Details["outcome"] != nil {
				t.Fatalf("stop with a cut COMMIT: %s; want a retryable busy refusal", describe(cut))
			}
			if faults := proxy.faultLog()[baseline:]; len(faults) != 1 || faults[0].Mode != proxyCommitCut {
				t.Fatalf("proxy faults %+v; want one COMMIT cut", faults)
			}
			resolved(cutMark, owner.ResolvedNotCommitted)
			if generation, _, ok := journalStopOf(t, h, cutKey); ok || generation != before {
				t.Fatalf("the cut stop published: generation %d -> %d, stop present %v", before, generation, ok)
			}
			if _, denied := h.owner.Fence().Denied(cutKey); denied {
				t.Fatal("the cut stop's deny is installed")
			}
			if call := readyPage(t, h, c, cutToken, "commit-cut"); call.Status != http.StatusOK {
				t.Fatalf("the key of the cut stop: %s", describe(call))
			}
			h.renew()
			retry := c.call(cutToken, "journal-commit-cut", owner.StopMethod, map[string]any{"statusSecret": secret("journal-commit-cut")}, map[string]any{"idempotencyKey": idem("journal-commit-cut")})
			if retried := decodeResult[owner.StopStatus](t, retry); retried.Status != owner.StatusStopped || !retried.Confirmed {
				t.Fatalf("retry of the cut stop = %+v", retried)
			}
			h.renew()
			refusedCall(t, c.call(cutToken, "commit-cut", "bead.ready", map[string]any{"limit": 5}, map[string]any{"project": project}), http.StatusUnauthorized, "unauthenticated")

			ev.write("ack-drop", map[string]any{"status": ackStatus, "trace": latchEvents(recorder, ackMark)})
			ev.write("commit-cut", map[string]any{"reply": cut, "trace": latchEvents(recorder, cutMark)})
			ev.write("proxy-faults", proxy.faultLog())
			ev.note("stop journal publications held at the fence commit_begin; the TEST-ONLY pgProxy armed while held, so the next COMMIT on the host's store is the stop's")
		})
	}
}

// eventsAfterSeq returns the events after mark.
func eventsAfterSeq(events []publication.Event, mark uint64) []publication.Event {
	var out []publication.Event
	for _, event := range events {
		if event.Seq > mark {
			out = append(out, event)
		}
	}
	return out
}
