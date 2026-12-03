package v1fence_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/publication"
	"github.com/buildbetter-app/plugs/internal/server/owner"
	"github.com/buildbetter-app/plugs/internal/server/transport/httpjson"
)

// queuedCall is one stop or status poll made while the registry is paused.
type queuedCall struct {
	label string
	call  wireCall
	err   error
}

// latency is a queued call's socket-observed duration.
func (q queuedCall) latency() time.Duration { return q.call.Finished.Sub(q.call.Started) }

// leaveDuringStop sends identity.stop for token on its own connection and
// cancels the request once the stop's deny is installed: the caller leaves
// while its stop waits for the floor. It returns the caller's own error.
func leaveDuringStop(t *testing.T, h *host, recorder *publication.Recorder, token, label string) error {
	t.Helper()
	body, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": owner.StopMethod,
		"params": map[string]any{"statusSecret": secret(label), "_meta": map[string]any{"idempotencyKey": idem(label)}}})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, h.public.URL+httpjson.Path, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Plug-RPC", "1")
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer "+token)
	client := &http.Client{Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true}}
	done := make(chan error, 1)
	go func() {
		response, err := client.Do(request)
		if err == nil {
			_, _ = io.Copy(io.Discard, response.Body)
			_ = response.Body.Close()
			err = fmt.Errorf("the stop answered HTTP %d before its caller left", response.StatusCode)
		}
		done <- err
	}()
	key := publication.CredentialKey(token)
	waitTrace(t, recorder, func(event publication.Event) bool {
		return event.Kind == publication.EventDenyInstalled && len(event.Keys) == 1 && event.Keys[0] == key
	})
	cancel()
	select {
	case err := <-done:
		return err
	case <-time.After(30 * time.Second):
		t.Fatal("the leaving caller's request did not end")
		return nil
	}
}

// TestF4StopQueue is the F4 queue control for the single floor sender. The
// registry is paused with SIGSTOP (its listener accepts but never answers).
// Concurrent identity.stop calls and status polls each answer the durable
// floor-pending status within about FloorTimeout, never busy; an unrelated
// reader is served meanwhile; a stop whose _meta.deadlineMs ends first and a
// stop whose caller leaves are answered or abandoned without cancelling
// their confirmation. After the registry resumes, every stop is confirmed
// exactly once: one journal publication per stop, one floor entry per stop
// in journal order, and no latch.
func TestF4StopQueue(t *testing.T) {
	forEachEngine(t, func(t *testing.T, e engine) {
		const (
			floorTimeout = 2 * time.Second
			stops        = 24
			polls        = 12
			deadlineMs   = 800
		)
		// Old behavior queued each stop behind every earlier floor append:
		// the k-th stop answered after about k * floorTimeout, or busy. A
		// single sender answers every stop within one floor wait.
		limit := floorTimeout + 4*time.Second
		ev := newEvidence(t, "F4-stop-queue", e.name)
		recorder := &publication.Recorder{}
		floor := startRegistry(t, installation, e.storeDir())
		h := newHost(t, e, floor, recorder, hostOptions{floorTimeout: floorTimeout})
		h.start()
		calls := &journal{}
		ev.attach(recorder, calls)
		c := h.conn(calls)
		reader := h.issue(readerUser)
		creator := h.issue(worker("queue-creator"))
		createBead(t, h, c, creator, "creator", "queue seed")
		labels := make([]string, stops)
		tokens := make([]string, stops)
		conns := make([]*conn, stops)
		for i := range tokens {
			labels[i] = fmt.Sprintf("queue-%02d", i)
			tokens[i] = h.issue(worker(labels[i]))
			conns[i] = h.conn(calls)
		}
		pollConns := make([]*conn, polls)
		for i := range pollConns {
			pollConns[i] = h.conn(calls)
		}
		deadlineToken := h.issue(worker("queue-deadline"))
		leaver := h.issue(worker("queue-leaver"))

		h.renew()
		base, _ := h.journalCheckpoint()
		floor.pause(t)

		// 1. Concurrent stops against the paused registry. They start 10 ms
		// apart, so authentication sees no burst, and all of them wait on the
		// floor at once.
		results := make(chan queuedCall, stops)
		for i := range tokens {
			go func() {
				call, err := conns[i].callE(tokens[i], labels[i], owner.StopMethod, map[string]any{"statusSecret": secret(labels[i])}, map[string]any{"idempotencyKey": idem(labels[i])})
				results <- queuedCall{label: labels[i], call: call, err: err}
			}()
			time.Sleep(10 * time.Millisecond)
		}
		answered := map[string]owner.StopStatus{}
		var slowest time.Duration
		// accept requires one stop's answer to be the durable floor-pending
		// status within the bound.
		accept := func(got queuedCall) {
			t.Helper()
			if got.err != nil {
				t.Fatalf("stop %s: %v", got.label, got.err)
			}
			status := decodeResult[owner.StopStatus](t, got.call)
			if status.Status != owner.StatusFloorPending || status.Confirmed || status.Sequence == 0 || status.Sequence > stops || got.latency() > limit {
				t.Fatalf("stop %s = %+v after %v, want the floor-pending status within %v", got.label, status, got.latency(), limit)
			}
			answered[got.label] = status
			slowest = max(slowest, got.latency())
		}
		keys := map[publication.Key]bool{}
		for _, token := range tokens {
			keys[publication.CredentialKey(token)] = true
		}
		deadline := time.Now().Add(60 * time.Second)
		for {
			// An answer that arrives before every deny is installed must
			// already be the floor-pending status: a refused stop fails here
			// at once instead of leaving its deny missing.
			for drained := false; !drained; {
				select {
				case got := <-results:
					accept(got)
				default:
					drained = true
				}
			}
			installed := 0
			for _, event := range recorder.Events() {
				if event.Kind == publication.EventDenyInstalled && len(event.Keys) == 1 && keys[event.Keys[0]] {
					installed++
				}
			}
			if installed == stops {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("%d of %d stops installed their deny", installed, stops)
			}
			time.Sleep(5 * time.Millisecond)
		}

		// 2. Status polls of committed stops while the stops still wait.
		pollResults := make(chan queuedCall, polls)
		for i := range pollConns {
			go func() {
				body, err := json.Marshal(map[string]string{"statusSecret": secret(labels[i])})
				if err != nil {
					pollResults <- queuedCall{label: labels[i], err: err}
					return
				}
				call, err := pollConns[i].postE("", "status-secret", "stop-status", owner.StopStatusPath, body)
				pollResults <- queuedCall{label: labels[i], call: call, err: err}
			}()
		}

		// 3. An unrelated reader is served while stops and polls wait.
		read := c.call(reader, "reader", "bead.ready", map[string]any{"limit": 50}, map[string]any{"project": project})
		if read.Status != http.StatusOK || read.Reply.Error != nil {
			t.Fatalf("unrelated reader while stops wait: %s", describe(read))
		}

		for len(answered) < stops {
			accept(<-results)
		}
		var slowestPoll time.Duration
		for range polls {
			got := <-pollResults
			if got.err != nil {
				t.Fatalf("poll %s: %v", got.label, got.err)
			}
			var status owner.StopStatus
			if got.call.Status != http.StatusOK || json.Unmarshal([]byte(got.call.Body), &status) != nil || status.Status != owner.StatusFloorPending ||
				status.StopID != answered[got.label].StopID || got.latency() > limit {
				t.Fatalf("poll %s after %v: %s", got.label, got.latency(), describe(got.call))
			}
			slowestPoll = max(slowestPoll, got.latency())
		}

		// 4. _meta.deadlineMs bounds the wait, not the confirmation.
		h.renew()
		bounded := c.call(deadlineToken, "queue-deadline", owner.StopMethod, map[string]any{"statusSecret": secret("queue-deadline")},
			map[string]any{"idempotencyKey": idem("queue-deadline"), "deadlineMs": deadlineMs})
		boundedStatus := decodeResult[owner.StopStatus](t, bounded)
		if boundedStatus.Status != owner.StatusFloorPending || bounded.Finished.Sub(bounded.Started) >= floorTimeout {
			t.Fatalf("deadline-bounded stop = %+v after %v, want floor-pending before the %v floor wait", boundedStatus, bounded.Finished.Sub(bounded.Started), floorTimeout)
		}

		// 5. A caller that leaves while its stop waits.
		if err := leaveDuringStop(t, h, recorder, leaver, "queue-leaver"); !errors.Is(err, context.Canceled) {
			t.Fatalf("leaving caller: %v, want its own cancellation", err)
		}
		waitTrace(t, recorder, func(event publication.Event) bool {
			return event.Source == owner.SourceOwner && event.Kind == owner.EventFloorPending && event.Error == "caller cancelled"
		})
		deadlined := false
		for _, event := range recorder.Events() {
			if event.Kind == owner.EventFloorPending && event.Error == "caller deadline" {
				deadlined = true
			}
		}
		if !deadlined {
			t.Fatal("no stop wait ended at its caller's deadline")
		}

		// No call was refused as busy, and nothing latched.
		for _, call := range calls.all() {
			if call.Reply.code() == "busy" || call.Status == http.StatusServiceUnavailable || call.Status == http.StatusTooManyRequests {
				t.Fatalf("a call was refused while the registry was paused: %s", describe(call))
			}
		}
		if hp := readHealth(t, c); !hp.Serving || h.owner.Fence().Status().Latched {
			t.Fatalf("health while the registry is paused: %+v", hp)
		}
		committed, _ := h.journalCheckpoint()
		total := stops + 2
		if committed != base+uint64(total) {
			t.Fatalf("stop commits while paused = %d, want %d (no confirmation can happen)", committed-base, total)
		}

		// 6. Resume: every stop is confirmed exactly once.
		h.renew()
		mark := recorder.Mark()
		floor.resume(t)
		all := append(append([]string(nil), labels...), "queue-deadline", "queue-leaver")
		confirmed := map[string]owner.StopStatus{}
		deadline = time.Now().Add(60 * time.Second)
		for len(confirmed) < total {
			for _, label := range all {
				if _, done := confirmed[label]; done {
					continue
				}
				poll := h.statusBySecret(c, secret(label))
				var status owner.StopStatus
				if poll.Status != http.StatusOK || json.Unmarshal([]byte(poll.Body), &status) != nil {
					t.Fatalf("status of %s after resume: %s", label, describe(poll))
				}
				if status.Confirmed && status.Status == owner.StatusStopped {
					confirmed[label] = status
				}
			}
			if time.Now().After(deadline) {
				t.Fatalf("%d of %d stops confirmed after resume", len(confirmed), total)
			}
		}
		final, finalJournal := h.journalCheckpoint()
		if final != committed+uint64(total) {
			t.Fatalf("confirmation publications = %d, want exactly %d", final-committed, total)
		}
		if writes, _ := writesAndFloor(recorder.Since(mark)); writes != total {
			t.Fatalf("store writes after resume = %d, want %d confirmations", writes, total)
		}
		var readback struct {
			Stops []struct {
				StopID       string          `json:"stopId"`
				Sequence     uint64          `json:"sequence"`
				Confirmation json.RawMessage `json:"confirmation"`
			} `json:"stops"`
		}
		if err := json.Unmarshal(finalJournal, &readback); err != nil || len(readback.Stops) != total {
			t.Fatalf("journal readback: %d stops, %v", len(readback.Stops), err)
		}
		state := readFloor(t, floor)
		if len(state.Entries) != total || state.Current.Sequence != uint64(total) {
			t.Fatalf("floor after resume: %d entries, sequence %d", len(state.Entries), state.Current.Sequence)
		}
		for i, stop := range readback.Stops {
			if stop.Sequence != uint64(i+1) || len(stop.Confirmation) == 0 || string(stop.Confirmation) == "null" || state.Entries[i].StopID != stop.StopID {
				t.Fatalf("journal stop %d = %+v, floor entry %+v", i, stop, state.Entries[i])
			}
		}
		for label, status := range confirmed {
			if pending, ok := answered[label]; ok && (pending.StopID != status.StopID || pending.Sequence != status.Sequence) {
				t.Fatalf("%s confirmed as %+v, answered as %+v", label, status, pending)
			}
		}
		if hp := readHealth(t, c); !hp.Serving || h.owner.Fence().Status().Latched {
			t.Fatalf("health after resume: %+v", hp)
		}
		closed, err := h.owner.Close(context.Background())
		if err != nil || closed.Entries != total || closed.Sequence != uint64(total) {
			t.Fatalf("clean close after the queue: %+v %v", closed, err)
		}

		ordered := make([]string, 0, len(answered))
		for label := range answered {
			ordered = append(ordered, label)
		}
		sort.Strings(ordered)
		ev.write("queue", map[string]any{
			"floorTimeout": floorTimeout.String(), "limit": limit.String(), "stops": stops, "polls": polls,
			"slowestStop": slowest.String(), "slowestPoll": slowestPoll.String(),
			"deadlineStop": map[string]any{"deadlineMs": deadlineMs, "latency": bounded.Finished.Sub(bounded.Started).String(), "status": boundedStatus},
			"answered":     answered, "order": ordered, "confirmed": confirmed, "unrelatedReader": read.Status,
		})
		ev.write("journal-readback", map[string]any{"base": base, "committed": committed, "final": final, "journal": finalJournal})
		ev.write("registry-state", state)
		ev.write("registry-processes", floor.history())
		ev.note("registry paused with SIGSTOP before %d concurrent stops and %d status polls, resumed after every answer; FloorTimeout %v, answer bound %v, slowest stop %v, slowest poll %v", stops, polls, floorTimeout, limit, slowest, slowestPoll)
		ev.note("the leaving caller's request is cancelled by its client after its deny is installed, so the wire journal has no entry for it; its stop is confirmed after resume like the others")
	})
}
