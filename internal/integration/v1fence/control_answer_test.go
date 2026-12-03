package v1fence_test

import (
	"context"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/publication"
	"github.com/buildbetter-app/plugs/internal/server/owner"
)

// unavailableAtAdmission reports whether the transport's authentication
// admission refused a call as unavailable (the provider chain's 50 ms
// budget on a loaded host). Nothing was dispatched.
func unavailableAtAdmission(call wireCall) bool {
	return call.Status == http.StatusServiceUnavailable && call.Reply.code() == "authn_unavailable"
}

// stopCall calls identity.stop for token's own credential with a status
// secret. A call the transport's authentication admission refused as
// unavailable was never dispatched (no stop, no deny); it is retried with
// the same idempotency key at most twice, logged, as a client must.
func stopCall(t *testing.T, h *host, c *conn, token, label string) wireCall {
	t.Helper()
	key := publication.CredentialKey(token)
	for attempt := 0; ; attempt++ {
		h.renew()
		call := c.call(token, label, owner.StopMethod, map[string]any{"statusSecret": secret(label)}, map[string]any{"idempotencyKey": idem(label)})
		if !unavailableAtAdmission(call) || attempt == 2 {
			return call
		}
		if _, stopped := h.owner.Fence().Denied(key); stopped {
			t.Fatalf("%s: the transport refused the stop as unavailable, yet its key is denied: %s", label, describe(call))
		}
		t.Logf("%s: retry %d after the transport's authentication admission was unavailable (load): %s", label, attempt+1, describe(call))
	}
}

// committedStopStatus requires an HTTP 200 answer with the committed stop's
// durable status (stopped, or the local deny effective and the floor
// pending) and the stop's deny installed.
func committedStopStatus(t *testing.T, h *host, what, token string, call wireCall) owner.StopStatus {
	t.Helper()
	status := decodeResult[owner.StopStatus](t, call)
	if (status.Status != owner.StatusStopped && status.Status != owner.StatusFloorPending) || status.StopID == "" || status.Sequence == 0 {
		t.Fatalf("%s: stop status %+v, want the committed stop's status", what, status)
	}
	if _, stopped := h.owner.Fence().Denied(publication.CredentialKey(token)); !stopped {
		t.Fatalf("%s: the stop's deny is not installed", what)
	}
	return status
}

// keylessRPC matches the staged answer of an initiating identity.stop
// request: an RPC frame that depends on no key.
func keylessRPC(info publication.FrameInfo) bool {
	return info.Route == owner.RouteRPC && len(info.Keys) == 0
}

// stopAnswerTrace returns the fence events of the one keyless RPC frame
// staged (or refused at staging) after mark.
func stopAnswerTrace(t *testing.T, recorder *publication.Recorder, mark uint64, what string) []publication.Event {
	t.Helper()
	events := recorder.Since(mark)
	streams := map[string]bool{}
	for _, event := range events {
		if event.Source == publication.SourceFence && event.Route == owner.RouteRPC && len(event.Keys) == 0 &&
			(event.Kind == publication.EventStage || event.Kind == publication.EventStageRefused) {
			streams[event.Stream] = true
		}
	}
	if len(streams) != 1 {
		t.Fatalf("%s: want exactly one keyless answer frame, got streams %v", what, streams)
	}
	var trace []publication.Event
	for _, event := range events {
		if event.Source == publication.SourceFence && streams[event.Stream] {
			trace = append(trace, event)
		}
	}
	return trace
}

func traceKinds(trace []publication.Event) string {
	kinds := make([]string, len(trace))
	for i, event := range trace {
		kinds[i] = event.Kind
	}
	return strings.Join(kinds, ",")
}

// controlReleased requires a stop answer's frame to be staged and admitted
// in the fence's control lane and written completely.
func controlReleased(t *testing.T, what string, trace []publication.Event) {
	t.Helper()
	if got := traceKinds(trace); got != "stage,admit,write_begin,write_end" {
		t.Fatalf("%s: the stop answer's frame trace is %s; want stage,admit,write_begin,write_end", what, got)
	}
	if trace[0].Detail != publication.LaneControl || trace[1].Detail != publication.LaneControl || trace[3].Error != "" {
		t.Fatalf("%s: the stop answer was not released in the control lane: %+v", what, trace)
	}
}

// TestStopAnswerControlLane releases the answer of a committed identity.stop
// as a control response (Storage K2: control responses are bounded
// independently of blocked data queues; M3: after the local commit the
// caller gets the durable status), on both engines through the public
// route, with the K2 fence defaults (25 ms ordinary admission budget,
// 250 ms publication budget) and a one-slot data lane:
//
//   - saturated: one paused data frame holds the data lane, so an ordinary
//     read is refused at reservation (release capacity); the stop's answer
//     is HTTP 200 with the stop's status, released in the control lane;
//   - held: a TEST-ONLY control ticket holds the fence's exclusive side
//     across the answer's admission for four ordinary admission budgets (as
//     the next stop's commit or a floor confirmation does across its native
//     COMMIT); the answer is HTTP 200 with the stop's status and its
//     admission waited past the ordinary budget;
//   - latched (control): admission latched before the answer's admission
//     still refuses it with the typed latched answer.
func TestStopAnswerControlLane(t *testing.T) {
	forEachEngine(t, func(t *testing.T, e engine) {
		ev := newEvidence(t, "K2-stop-answer-control-lane", e.name)
		recorder := &publication.Recorder{}
		floor := startRegistry(t, installation, e.storeDir())
		h := newHost(t, e, floor, recorder, hostOptions{fence: publication.Config{MaxSlots: 1}})
		h.start()
		calls := &journal{}
		ev.attach(recorder, calls)
		cfg := h.owner.Fence().Config()
		results := map[string]any{"admissionBudget": cfg.AdmissionBudget.String(), "publicationBudget": cfg.PublicationBudget.String(), "maxSlots": cfg.MaxSlots}
		// Each case reports a wrong answer without stopping the cell, so
		// every case runs.
		results["saturated"] = stopAnswerSaturated(t, h, recorder, calls)
		results["held"] = stopAnswerHeld(t, h, recorder, calls)
		results["latched"] = stopAnswerLatched(t, h, recorder, calls)
		if stats := h.owner.Fence().Stats(); stats.OutstandingControl != 0 {
			t.Errorf("the control lane kept %d reservations", stats.OutstandingControl)
		}
		ev.write("cells", results)
		ev.note("fence: K2 defaults except MaxSlots 1; the paused data frame and the control ticket are TEST-ONLY seams (fence Admitted/Staged hooks, a control CommitTicket on the owner's fence)")
	})
}

// answered reports whether a stop answer is HTTP 200 with a result, and
// otherwise records the wrong answer as the case's failure.
func answered(t *testing.T, what string, call wireCall) bool {
	t.Helper()
	if call.Status != http.StatusOK || call.Reply.Error != nil || len(call.Reply.Result) == 0 {
		t.Errorf("%s: want HTTP 200 with the committed stop's status, got %s", what, describe(call))
		return false
	}
	return true
}

// stopAnswerSaturated: one paused data frame holds the one-slot data lane;
// an ordinary read is refused at reservation, and the stop's answer is
// HTTP 200 with its status, released in the control lane.
func stopAnswerSaturated(t *testing.T, h *host, recorder *publication.Recorder, calls *journal) map[string]any {
	t.Helper()
	c := h.conn(calls)
	reader, probe, stopper := h.issue(readerUser), h.issue(readerUser), h.issue(worker("k2-control-saturated"))
	readerKey := publication.CredentialKey(reader)
	reached, release := make(chan publication.FrameInfo, 1), make(chan struct{})
	var once, opened sync.Once
	open := func() { opened.Do(func() { close(release) }) }
	defer open()
	h.hooks.set(nil, func(_ context.Context, info publication.FrameInfo) {
		if info.Route != owner.RouteRPC || !hasKey(info.Keys, readerKey) {
			return
		}
		once.Do(func() {
			reached <- info
			<-release
		})
	}, nil)
	defer h.hooks.clear()
	h.renew()
	paused := h.conn(calls).goCall(reader, "k2-control-reader", "bead.ready", map[string]any{"limit": 5}, map[string]any{"project": project})
	var held publication.FrameInfo
	select {
	case held = <-reached:
	case <-time.After(30 * time.Second):
		t.Fatal("saturated: the data frame was not paused")
	}
	if stats := h.owner.Fence().Stats(); stats.OutstandingFrames != 1 {
		t.Fatalf("saturated: %d data frames outstanding while one is paused, want the lane's one slot", stats.OutstandingFrames)
	}
	var saturated wireCall
	for attempt := 0; attempt < 3; attempt++ {
		saturated = c.call(probe, "k2-control-probe", "bead.ready", map[string]any{"limit": 5}, map[string]any{"project": project})
		if !unavailableAtAdmission(saturated) {
			break
		}
		t.Logf("saturated: probe retry %d after an unavailable authentication admission (load): %s", attempt+1, describe(saturated))
	}
	if saturated.Status != http.StatusServiceUnavailable || saturated.Reply.code() != "busy" || saturated.Reply.Error.Data.Hint != "release capacity" {
		t.Fatalf("saturated: an ordinary read while the lane is full: %s; want busy release capacity", describe(saturated))
	}
	mark := recorder.Mark()
	answer := stopCall(t, h, c, stopper, "k2-control-saturated")
	record := map[string]any{"pausedDataFrame": held, "dataLaneRefusal": saturated, "stopAnswer": answer}
	if !answered(t, "saturated", answer) {
		open()
		record["pausedCompleted"] = await(t, paused)
		return record
	}
	record["status"] = committedStopStatus(t, h, "saturated", stopper, answer)
	trace := stopAnswerTrace(t, recorder, mark, "saturated")
	controlReleased(t, "saturated", trace)
	if stats := h.owner.Fence().Stats(); stats.OutstandingFrames != 1 {
		t.Fatalf("saturated: the paused data frame no longer holds the lane: %+v", stats)
	}
	open()
	completed := await(t, paused)
	if completed.Status != http.StatusOK || completed.BodySHA256 != held.Digest {
		t.Fatalf("saturated: the paused read did not complete with its admitted bytes: %s", describe(completed))
	}
	record["answerTrace"], record["pausedCompleted"] = trace, completed
	return record
}

// stopAnswerHeld: a TEST-ONLY control ticket holds the fence's exclusive
// side from the answer's staged point for four ordinary admission budgets;
// the answer is HTTP 200 with its status and its admission waited past the
// ordinary budget.
func stopAnswerHeld(t *testing.T, h *host, recorder *publication.Recorder, calls *journal) map[string]any {
	t.Helper()
	c := h.conn(calls)
	budget := h.owner.Fence().Config().AdmissionBudget
	holdFor := 4 * budget
	stopper := h.issue(worker("k2-control-held"))
	var hold sync.Once
	heldAt := make(chan time.Time, 1)
	h.hooks.set(func(_ context.Context, info publication.FrameInfo) {
		if !keylessRPC(info) {
			return
		}
		hold.Do(func() {
			// TEST-ONLY: a control ticket on the owner's fence from the
			// answer's staged point, released after holdFor.
			ticket, err := h.owner.Fence().BeginCommit(context.Background(), publication.CommitIntent{Control: true, Method: "test.hold-across-stop-answer"})
			if err != nil {
				heldAt <- time.Time{}
				return
			}
			heldAt <- time.Now().UTC()
			go func() {
				time.Sleep(holdFor)
				ticket.Aborted()
			}()
		})
	}, nil, nil)
	mark := recorder.Mark()
	answer := stopCall(t, h, c, stopper, "k2-control-held")
	h.hooks.clear()
	var at time.Time
	select {
	case at = <-heldAt:
	default:
	}
	if at.IsZero() {
		t.Fatalf("held: the TEST-ONLY control ticket did not hold the fence at the answer's staged point: %s", describe(answer))
	}
	record := map[string]any{"holdFor": holdFor.String(), "heldAt": at, "stopAnswer": answer}
	if !answered(t, "held", answer) {
		return record
	}
	record["status"] = committedStopStatus(t, h, "held", stopper, answer)
	trace := stopAnswerTrace(t, recorder, mark, "held")
	controlReleased(t, "held", trace)
	if wait := time.Duration(trace[1].WaitNanos); wait <= budget {
		t.Fatalf("held: the answer's admission waited %v, not past the %v ordinary budget", wait, budget)
	}
	record["answerTrace"], record["admissionWait"] = trace, time.Duration(trace[1].WaitNanos).String()
	return record
}

// stopAnswerLatched (control): admission latched before the answer's
// admission still refuses it with the typed latched answer; Recover reopens.
func stopAnswerLatched(t *testing.T, h *host, recorder *publication.Recorder, calls *journal) map[string]any {
	t.Helper()
	c := h.conn(calls)
	stopper := h.issue(worker("k2-control-latched"))
	var latch sync.Once
	h.hooks.set(func(_ context.Context, info publication.FrameInfo) {
		if keylessRPC(info) {
			latch.Do(func() { h.owner.Fence().Latch("k2 control cell: latch before the stop answer's admission") })
		}
	}, nil, nil)
	mark := recorder.Mark()
	answer := stopCall(t, h, c, stopper, "k2-control-latched")
	h.hooks.clear()
	refusedCall(t, answer, http.StatusServiceUnavailable, "lease_not_held")
	if answer.Reply.Error.Data.Hint != "owner admission is latched pending reconciliation" {
		t.Fatalf("latched: %s; want the latched refusal", describe(answer))
	}
	trace := stopAnswerTrace(t, recorder, mark, "latched")
	if traceKinds(trace) != "stage,admit_refused" || trace[1].Error != "latched" || trace[1].Detail != publication.LaneControl {
		t.Errorf("latched: the answer's trace %+v; want a control-lane stage refused at admission as latched", trace)
	}
	if err := h.owner.Recover(context.Background()); err != nil {
		t.Fatalf("latched: recover: %v", err)
	}
	if hp := readHealth(t, c); !hp.Serving {
		t.Fatalf("latched: health after recover: %+v", hp)
	}
	return map[string]any{"stopAnswer": answer, "answerTrace": trace}
}
