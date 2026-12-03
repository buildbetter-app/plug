package owner

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/publication"
	"github.com/buildbetter-app/plugs/internal/server/transport/httpjson"
)

// asyncReply is the outcome of a JSON-RPC call made on another goroutine.
type asyncReply struct {
	reply rpcReply
	err   error
}

// callAsync posts one JSON-RPC call to the owner's public handler, as call
// does, on its own goroutine, and delivers the reply.
func (h *termHarness) callAsync(token, method string, params map[string]any) <-chan asyncReply {
	out := make(chan asyncReply, 1)
	values := map[string]any{"_meta": map[string]any{"project": termProject}}
	for name, value := range params {
		values[name] = value
	}
	body, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": h.seq.Add(1), "method": method, "params": values})
	if err != nil {
		out <- asyncReply{err: err}
		return out
	}
	url, client := h.server.URL+httpjson.Path, h.server.Client()
	go func() {
		request, err := http.NewRequestWithContext(h.ctx, http.MethodPost, url, bytes.NewReader(body))
		if err != nil {
			out <- asyncReply{err: err}
			return
		}
		request.Header.Set("Plug-RPC", "1")
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Authorization", "Bearer "+token)
		response, err := client.Do(request)
		if err != nil {
			out <- asyncReply{err: err}
			return
		}
		raw, err := io.ReadAll(response.Body)
		_ = response.Body.Close()
		if err != nil {
			out <- asyncReply{err: err}
			return
		}
		var reply rpcReply
		if err := json.Unmarshal(raw, &reply); err != nil {
			out <- asyncReply{err: fmt.Errorf("HTTP %d %s: %w", response.StatusCode, raw, err)}
			return
		}
		reply.status, reply.header, reply.raw = response.StatusCode, response.Header, raw
		out <- asyncReply{reply: reply}
	}()
	return out
}

// awaitReply receives one asynchronous reply.
func awaitReply(t *testing.T, ch <-chan asyncReply, what string) rpcReply {
	t.Helper()
	select {
	case got := <-ch:
		if got.err != nil {
			t.Fatalf("%s: %v", what, got.err)
		}
		return got.reply
	case <-time.After(30 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
		return rpcReply{}
	}
}

// TestUndecidedStopLatchesOnce (R-7): an identity.stop through the public
// route whose journal publication commits but reports an unknown outcome that
// the owner cannot decide (TEST-ONLY journal faults: the native COMMIT
// publishes, the call reports driver.ErrIndeterminate, and the resolution's
// drain of the journal lock is refused). The journal's commit gate latches
// admission once for that outcome; the answer is the typed unknown-outcome
// response without a second latch: the latch epoch moves by exactly 1 and
// the owner traces no ordinary-commit latch (indeterminate_latched). An
// operator Recover that runs concurrently with the answer succeeds, installs
// the published stop and reopens admission for a bystander:
//   - across the answer: Recover reads the latch epoch while the stop's
//     resolution is held, the answer is written, then Recover completes;
//   - before the answer: Recover completes while the resolution is held, and
//     the answer that follows leaves admission open.
func TestUndecidedStopLatchesOnce(t *testing.T) {
	for _, tc := range []struct {
		name   string
		across bool
	}{
		{name: "recover across the answer", across: true},
		{name: "recover before the answer", across: false},
	} {
		t.Run(tc.name, func(t *testing.T) { undecidedStopLatchesOnce(t, tc.across) })
	}
}

func undecidedStopLatchesOnce(t *testing.T, across bool) {
	h := newTermHarness(t)
	h.start()
	token := h.issue(termAgent)
	key := publication.CredentialKey(token)
	epoch := h.owner.Fence().LatchEpoch()
	mark := h.recorder.Mark()

	// The journal store's writes in order: 1 the stop's publication, 2 the
	// resolution's drain (refused: the outcome stays undecided), 3 Recover's
	// drain, which reads the journal lock after Recover read the latch epoch.
	resolution, recoverDrain := newCommitPause(), newCommitPause()
	t.Cleanup(resolution.unhold)
	t.Cleanup(recoverDrain.unhold)
	var writes atomic.Int64
	h.faults.setOnWrite(func(context.Context) {
		switch writes.Add(1) {
		case 2:
			close(resolution.reached)
			<-resolution.release
		case 3:
			if across {
				close(recoverDrain.reached)
				<-recoverDrain.release
			}
		}
	})
	h.faults.arm(faultLandsUnknown, true)
	params := map[string]any{"_meta": map[string]any{"idempotencyKey": idempotencyKey("stop-undecided-http")}}
	answered := h.callAsync(token, StopMethod, params)
	for attempt := 1; ; attempt++ {
		select {
		case <-resolution.reached:
		case got := <-answered:
			// Only a transport refusal can answer before the resolution: the
			// authentication admission's 50 ms budget ran out on a loaded
			// host, and nothing was dispatched. Retry with the same key.
			if got.err == nil && admissionUnavailable(got.reply) && attempt < 5 {
				t.Logf("attempt %d: the stop's admission was refused as unavailable (load): HTTP %d %s", attempt, got.reply.status, got.reply.raw)
				answered = h.callAsync(token, StopMethod, params)
				continue
			}
			t.Fatalf("the stop answered before its outcome resolved: %+v", got)
		case <-time.After(30 * time.Second):
			t.Fatal("timed out waiting for the undecided stop's resolution")
		}
		break
	}
	if got, status := h.owner.Fence().LatchEpoch(), h.owner.Fence().Status(); got != epoch+1 || !status.Latched {
		t.Fatalf("while the stop's outcome resolves: latch epoch %d (was %d), status %+v; want the journal's one latch", got, epoch, status)
	}

	recovered := make(chan error, 1)
	go func() { recovered <- h.owner.Recover(h.ctx) }()
	var reply rpcReply
	hint := indeterminateHint
	if across {
		// Recover has read the latch epoch; its drain waits.
		awaitClosed(t, recoverDrain.reached, "Recover's drain")
		resolution.unhold()
		reply = awaitReply(t, answered, "the undecided stop's answer")
		if got := h.owner.Fence().LatchEpoch(); got != epoch+1 {
			t.Errorf("the stop's answer moved the latch epoch to %d (was %d); want only the journal's latch", got, epoch)
		}
		recoverDrain.unhold()
		if err := awaitErr(t, recovered, "Recover"); err != nil {
			t.Fatalf("Recover across the undecided stop's answer = %v; want success", err)
		}
	} else {
		if err := awaitErr(t, recovered, "Recover"); err != nil {
			t.Fatalf("Recover while the undecided stop resolves = %v; want success", err)
		}
		resolution.unhold()
		reply = awaitReply(t, answered, "the undecided stop's answer")
		hint = indeterminateRetryHint
	}
	if reply.status != http.StatusServiceUnavailable || reply.Error == nil || len(reply.Result) != 0 || reply.Error.Data.Code != "busy" ||
		!reply.Error.Data.Retryable || reply.Error.Data.Hint != hint || reply.Error.Data.Details["outcome"] != "unknown" {
		t.Fatalf("identity.stop with an undecided outcome: HTTP %d %s; want 503 busy, outcome unknown, hint %q", reply.status, reply.raw, hint)
	}
	if h.faults.firedCount() != 1 || writes.Load() != 3 {
		t.Fatalf("the fault fired %d times over %d journal writes; want 1 over 3", h.faults.firedCount(), writes.Load())
	}

	// One latch for the one outcome, cleared by Recover.
	if got, status := h.owner.Fence().LatchEpoch(), h.owner.Fence().Status(); got != epoch+1 || status.Latched || !h.owner.Fence().Serving() {
		t.Fatalf("after the answer and Recover: latch epoch %d (was %d), status %+v; want epoch +1, serving", got, epoch, status)
	}
	indeterminate := fenceEvents(h.recorder, mark, publication.EventIndeterminate)
	if len(indeterminate) != 1 || indeterminate[0].Method != StopMethod {
		t.Fatalf("fence indeterminate events %+v; want the stop's one", indeterminate)
	}
	if latched := fenceEvents(h.recorder, mark, publication.EventLatched); len(latched) != 0 {
		t.Fatalf("fence latches beside the journal's: %+v", latched)
	}
	if resolved := ownerEvents(h.recorder, mark, EventJournalResolved); len(resolved) != 1 || resolved[0].Error != ResolvedUnknown || resolved[0].Method != StopMethod {
		t.Fatalf("journal resolutions %+v; want one unknown", resolved)
	}
	if ordinary := append(ownerEvents(h.recorder, mark, EventIndeterminateLatched), ownerEvents(h.recorder, mark, EventIndeterminateResolved)...); len(ordinary) != 0 {
		t.Fatalf("the stop was traced as an ordinary commit: %+v", ordinary)
	}
	recoveredEvents := fenceEvents(h.recorder, mark, publication.EventLatchRecovered)
	if refused := fenceEvents(h.recorder, mark, publication.EventRecoverRefused); len(recoveredEvents) != 1 || len(refused) != 0 {
		t.Fatalf("recoveries %+v refused %+v; want Recover's one", recoveredEvents, refused)
	}

	// Recover installed the durable stop the undecided publication wrote.
	state, _ := h.journal()
	if _, ok := stopIn(state, key); !ok {
		t.Fatal("the published stop is not in the journal")
	}
	if _, denied := h.owner.Fence().Denied(key); !denied {
		t.Fatal("Recover did not install the published stop")
	}
	if reply := h.callAdmitted(t, token, "bead.ready", map[string]any{"limit": 5}); reply.status != http.StatusUnauthorized {
		t.Fatalf("the stopped key after Recover: HTTP %d %s", reply.status, reply.raw)
	}
	if reply := h.callAdmitted(t, h.issue(termUser), "bead.ready", map[string]any{"limit": 5}); reply.status != http.StatusOK || reply.Error != nil {
		t.Fatalf("a bystander after the undecided stop and Recover: HTTP %d %s", reply.status, reply.raw)
	}
}

// callAdmitted is call, retried (at most four times, logged) while the
// transport's authentication admission refuses it as unavailable because
// its 50 ms budget ran out on a loaded host; such a call was never
// dispatched.
func (h *termHarness) callAdmitted(t *testing.T, token, method string, params map[string]any) rpcReply {
	t.Helper()
	reply := h.call(token, method, params)
	for attempt := 1; attempt < 5 && admissionUnavailable(reply); attempt++ {
		t.Logf("%s retry %d after an unavailable admission (load): HTTP %d %s", method, attempt, reply.status, reply.raw)
		reply = h.call(token, method, params)
	}
	return reply
}

// TestOrdinaryCommitSkipsOnlyAnIdentityStopAnswer: release latches for every
// unresolved element except one that unambiguously answers an identity.stop
// call of the request; a null, unmatched or repeated id names no call, so
// its element is latched as an ordinary commit.
func TestOrdinaryCommitSkipsOnlyAnIdentityStopAnswer(t *testing.T) {
	cell := func(body string) *rpcRequest {
		calls, batch := requestCalls([]byte(body))
		return &rpcRequest{calls: calls, methods: callMethods(calls), batch: batch}
	}
	element := func(id string) string {
		return `{"jsonrpc":"2.0","id":` + id + `,"error":{"code":-32016,"message":"server or driver busy","data":{"code":"busy","retryable":true,"details":{"outcome":"unknown","idempotencyKey":"k"}}}}`
	}
	call := func(id, method string) string { return `{"jsonrpc":"2.0","id":` + id + `,"method":"` + method + `"}` }
	for _, tc := range []struct {
		name     string
		request  *rpcRequest
		response string
		ordinary string // the latched element's id; empty when none is latched
	}{
		{name: "single stop", request: cell(call("1", StopMethod)), response: element("1")},
		{name: "single stop answered with a null id", request: cell(call("1", StopMethod)), response: element("null")},
		{name: "single ordinary write", request: cell(call("1", "bead.create")), response: element("1"), ordinary: "1"},
		{name: "batch stop only", request: cell("[" + call("1", StopMethod) + "," + call("2", "bead.create") + "]"), response: "[" + element("1") + "]"},
		{name: "batch stop with a string id", request: cell("[" + call(`"s"`, StopMethod) + "]"), response: "[" + element(`"s"`) + "]"},
		{name: "batch stop and ordinary write", request: cell("[" + call("1", StopMethod) + "," + call("2", "bead.create") + "]"), response: "[" + element("1") + "," + element("2") + "]", ordinary: "2"},
		{name: "batch repeated id", request: cell("[" + call("1", StopMethod) + "," + call("1", "bead.create") + "]"), response: "[" + element("1") + "]", ordinary: "1"},
		{name: "batch null id", request: cell("[" + call("null", StopMethod) + "]"), response: "[" + element("null") + "]", ordinary: "null"},
		{name: "batch unmatched id", request: cell("[" + call("1", StopMethod) + "]"), response: "[" + element("2") + "]", ordinary: "2"},
		{name: "batch id spelled differently", request: cell("[" + call("1", StopMethod) + "]"), response: "[" + element(`"1"`) + "]", ordinary: `"1"`},
		{name: "no dispatched calls", request: &rpcRequest{}, response: element("1"), ordinary: "1"},
		{name: "nil request", request: nil, response: element("1"), ordinary: "1"},
	} {
		unresolved := unresolvedCommits([]byte(tc.response))
		if len(unresolved) == 0 {
			t.Fatalf("%s: no unresolved element in %s", tc.name, tc.response)
		}
		got, ok := tc.request.ordinaryCommit(unresolved)
		if ok != (tc.ordinary != "") || (ok && string(got.id) != tc.ordinary) {
			t.Errorf("%s: ordinary commit = %s (%v); want %q", tc.name, got.id, ok, tc.ordinary)
		}
	}
}
