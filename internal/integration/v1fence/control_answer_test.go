package v1fence_test

import (
	"context"
	"encoding/json"
	"fmt"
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

// burstStop is one identity.stop of the burst with every attempt it made,
// in order. An attempt the transport's authentication admission refused as
// unavailable was never dispatched; it is retried with the same idempotency
// key at most twice, as a client must.
type burstStop struct {
	label    string
	attempts []wireCall
	err      error
}

// burstStopCall sends one identity.stop of the burst for token's own
// credential with a status secret. It is safe on any goroutine.
func burstStopCall(c *conn, token, label string) burstStop {
	out := burstStop{label: label}
	for attempt := 0; attempt < 3; attempt++ {
		call, err := c.callE(token, label, owner.StopMethod, map[string]any{"statusSecret": secret(label)}, map[string]any{"idempotencyKey": idem(label)})
		if err != nil {
			out.err = err
			return out
		}
		out.attempts = append(out.attempts, call)
		if !unavailableAtAdmission(call) {
			break
		}
	}
	return out
}

// dispatched reports whether the transport dispatched call: it was refused
// neither by the authentication admission as unavailable nor by the
// transport's request concurrency limit.
func dispatched(call wireCall) bool {
	return !unavailableAtAdmission(call) && !(call.Status == http.StatusTooManyRequests && call.Reply.code() == "rate_limited")
}

// statusPoll is one status-secret read of a burst stop.
type statusPoll struct {
	label string
	call  wireCall
	err   error
}

// TestStopAnswerBurst is P-8's 64-stop scenario on the control lane (R-4), on
// both engines, with the K2 default fence budgets and limits (25 ms ordinary
// admission, 250 ms publication, 1,024 data slots), the owner's default 2 s
// floor timeout and the transport's default 64 concurrent requests: 64
// distinct credentials call identity.stop 25 ms apart against a registry
// paused with SIGSTOP. Every stop commits locally and waits out its floor
// budget while later stops' commits take the fence's exclusive side, so a
// stop's answer can meet an exclusive holder at its admission.
//
//   - every committed stop is answered HTTP 200 with its floor-pending
//     status, its deny is installed, and its answer is admitted and written
//     in the fence's control lane with no control-lane refusal;
//   - no stop attempt is answered 503 busy;
//   - every retry of a committed stop, through the status-secret route (the
//     only route its stopped credential still has), returns the recorded
//     status, not busy;
//   - an unrelated reader during the burst is served or gets only a typed
//     retryable refusal, recorded;
//   - nothing latches; after the registry resumes, every stop is confirmed
//     exactly once and the term closes cleanly.
//
// A stop that never committed (refused by the transport before dispatch:
// authn_unavailable on a loaded host, or rate_limited at its request
// concurrency limit; or refused by its handler before the commit with a
// typed retryable answer) is recorded, must have no deny, and is retried
// with the same idempotency key after the burst.
func TestStopAnswerBurst(t *testing.T) {
	forEachEngine(t, func(t *testing.T, e engine) {
		const (
			stops   = 64
			spacing = 25 * time.Millisecond
		)
		ev := newEvidence(t, "K2-stop-answer-burst", e.name)
		recorder := &publication.Recorder{}
		floor := startRegistry(t, installation, e.storeDir())
		h := newHost(t, e, floor, recorder, hostOptions{})
		h.start()
		calls := &journal{}
		ev.attach(recorder, calls)
		cfg := h.owner.Fence().Config()
		// The burst record is written at cleanup, also when the cell fails.
		record := map[string]any{
			"stops": stops, "spacing": spacing.String(), "admissionBudget": cfg.AdmissionBudget.String(), "publicationBudget": cfg.PublicationBudget.String(),
			"maxSlots": cfg.MaxSlots, "floorTimeout": "2s (owner default)",
		}
		ev.attachValue("burst", func() any { return record })
		ev.attachValue("registry-processes", func() any { return floor.history() })
		c := h.conn(calls)
		reader := h.issue(readerUser)
		labels, tokens, conns := make([]string, stops), make([]string, stops), make([]*conn, stops)
		pollConns := make([]*conn, stops)
		for i := range labels {
			labels[i] = fmt.Sprintf("k2-burst-%02d", i)
			tokens[i] = h.issue(worker(labels[i]))
			conns[i], pollConns[i] = h.conn(calls), h.conn(calls)
		}
		readerConns := []*conn{h.conn(calls), h.conn(calls), h.conn(calls)}

		// The store lease (10 s) is renewed in the background while the
		// burst, its answers and the status reads run; no store write is
		// counted in this cell.
		var renewMu sync.Mutex
		var renewFailures []string
		stopRenew, renewStopped := make(chan struct{}), make(chan struct{})
		h.renew()
		go func() {
			defer close(renewStopped)
			ticker := time.NewTicker(2 * time.Second)
			defer ticker.Stop()
			for {
				select {
				case <-stopRenew:
					return
				case <-ticker.C:
					if err := h.lease.Renew(context.Background()); err != nil {
						renewMu.Lock()
						renewFailures = append(renewFailures, err.Error())
						renewMu.Unlock()
					}
				}
			}
		}()
		endRenew := sync.OnceFunc(func() {
			close(stopRenew)
			<-renewStopped
		})
		t.Cleanup(endRenew)

		base, _ := h.journalCheckpoint()
		floor.pause(t)
		mark := recorder.Mark()

		// 1. The burst, with an unrelated reader a quarter, half and three
		// quarters into it (at most 49 requests in flight then, below the
		// transport's 64).
		results := make(chan burstStop, stops)
		var readers []<-chan asyncCall
		started := time.Now()
		for i := range tokens {
			go func() { results <- burstStopCall(conns[i], tokens[i], labels[i]) }()
			if i%16 == 15 && len(readers) < len(readerConns) {
				readers = append(readers, readerConns[len(readers)].goCall(reader, "k2-burst-reader", "bead.ready", map[string]any{"limit": 5}, map[string]any{"project": project}))
			}
			time.Sleep(spacing)
		}
		burst := make(map[string]burstStop, stops)
		for range stops {
			select {
			case got := <-results:
				burst[got.label] = got
			case <-time.After(90 * time.Second):
				t.Fatalf("%d of %d burst stops answered", len(burst), stops)
			}
		}
		record["answeredWithin"] = time.Since(started).String()

		// 2. Every committed stop answered 200 with its status; no attempt
		// answered 503 busy; a stop that never committed has no deny.
		statuses := map[string]owner.StopStatus{}
		var uncommitted []int
		uncommittedAnswers := map[string]wireCall{}
		answers := 0
		record["answered"], record["neverCommittedAnswers"] = statuses, uncommittedAnswers
		for i, label := range labels {
			got := burst[label]
			if got.err != nil || len(got.attempts) == 0 {
				t.Fatalf("stop %s: %v", label, got.err)
			}
			for _, attempt := range got.attempts {
				if attempt.Status == http.StatusServiceUnavailable && attempt.Reply.code() == "busy" {
					t.Errorf("stop %s was answered 503 busy: %s", label, describe(attempt))
				}
				if dispatched(attempt) {
					answers++
				}
			}
			final := got.attempts[len(got.attempts)-1]
			_, denied := h.owner.Fence().Denied(publication.CredentialKey(tokens[i]))
			switch {
			case final.Status == http.StatusOK && final.Reply.Error == nil && len(final.Reply.Result) != 0:
				var status owner.StopStatus
				if err := json.Unmarshal(final.Reply.Result, &status); err != nil || status.Status != owner.StatusFloorPending || status.Confirmed || status.StopID == "" || status.Sequence == 0 || !denied {
					t.Errorf("stop %s: %s, deny installed %v; want the committed stop's floor-pending status", label, describe(final), denied)
					continue
				}
				statuses[label] = status
			case !denied && final.Status == http.StatusOK && final.Reply.Error != nil && final.Reply.Error.Data.Retryable && len(final.Reply.Result) == 0,
				!denied && !dispatched(final):
				// Never committed: refused before dispatch, or by the handler
				// before its commit. Retried below.
				t.Logf("stop %s never committed in the burst (typed retryable refusal, retried after it): %s", label, describe(final))
				uncommitted = append(uncommitted, i)
				uncommittedAnswers[label] = final
			default:
				t.Errorf("stop %s: %s (deny installed %v); want HTTP 200 with the committed stop's status", label, describe(final), denied)
			}
		}
		var readerCalls []wireCall
		for _, ch := range readers {
			call := await(t, ch)
			readerCalls = append(readerCalls, call)
			record["unrelatedReaders"] = readerCalls
			served := call.Status == http.StatusOK && call.Reply.Error == nil && len(call.Reply.Result) != 0
			typed := call.Reply.Error != nil && call.Reply.Error.Data.Retryable && len(call.Reply.Result) == 0
			if !served && !typed {
				t.Errorf("unrelated reader during the burst: %s; want served or a typed retryable refusal", describe(call))
			}
		}
		retried := map[string]wireCall{}
		record["retries"] = retried
		for _, i := range uncommitted {
			call := stopCall(t, h, conns[i], tokens[i], labels[i])
			if dispatched(call) {
				answers++
			}
			if !answered(t, "retry of "+labels[i], call) {
				continue
			}
			status := committedStopStatus(t, h, "retry of "+labels[i], tokens[i], call)
			if status.Status != owner.StatusFloorPending {
				t.Errorf("retry of %s: %+v; want the floor-pending status", labels[i], status)
			}
			statuses[labels[i]], retried[labels[i]] = status, call
		}
		if len(statuses) != stops {
			t.Fatalf("%d of %d stops committed with their status", len(statuses), stops)
		}

		// 3. Every stop answer went through the control lane, none refused.
		var controlAdmits, waitedPast int
		var maxWait time.Duration
		for _, event := range recorder.Since(mark) {
			if event.Source != publication.SourceFence || event.Detail != publication.LaneControl {
				continue
			}
			switch event.Kind {
			case publication.EventAdmit:
				controlAdmits++
				wait := time.Duration(event.WaitNanos)
				maxWait = max(maxWait, wait)
				if wait > cfg.AdmissionBudget {
					waitedPast++
				}
			case publication.EventStageRefused, publication.EventAdmitRefused:
				t.Errorf("a stop answer was refused in the control lane: %+v", event)
			}
		}
		record["controlLane"] = map[string]any{"admits": controlAdmits, "dispatchedStops": answers, "waitedPastOrdinaryBudget": waitedPast, "maxAdmissionWait": maxWait.String()}
		if controlAdmits != answers {
			t.Errorf("%d stop answers admitted in the control lane; want all %d dispatched stops", controlAdmits, answers)
		}

		// 4. The status-secret retry of every stop returns its recorded
		// status, never busy, while the registry is still paused.
		polls := make(chan statusPoll, stops)
		for i, label := range labels {
			go func() {
				body, err := json.Marshal(map[string]string{"statusSecret": secret(label)})
				if err != nil {
					polls <- statusPoll{label: label, err: err}
					return
				}
				call, err := pollConns[i].postE("", "status-secret:"+label, "stop-status", owner.StopStatusPath, body)
				polls <- statusPoll{label: label, call: call, err: err}
			}()
		}
		statusRetries := map[string]wireCall{}
		record["statusRetries"] = statusRetries
		for range labels {
			var got statusPoll
			select {
			case got = <-polls:
			case <-time.After(90 * time.Second):
				t.Fatalf("%d of %d status retries answered", len(statusRetries), stops)
			}
			if got.err != nil {
				t.Fatalf("status retry of %s: %v", got.label, got.err)
			}
			statusRetries[got.label] = got.call
			want := statuses[got.label]
			var status owner.StopStatus
			if got.call.Status != http.StatusOK || json.Unmarshal([]byte(got.call.Body), &status) != nil || status.Status != owner.StatusFloorPending || status.Confirmed ||
				status.StopID != want.StopID || status.Sequence != want.Sequence || status.Term != want.Term {
				t.Errorf("status retry of %s: %s; want the recorded status %+v", got.label, describe(got.call), want)
			}
		}
		if hp := readHealth(t, c); !hp.Serving || h.owner.Fence().Status().Latched {
			t.Fatalf("health after the burst: %+v (fence %+v)", hp, h.owner.Fence().Status())
		}
		committed, _ := h.journalCheckpoint()
		if committed != base+stops {
			t.Fatalf("stop commits while paused = %d, want %d (one per stop, no confirmation)", committed-base, stops)
		}
		endRenew()
		renewMu.Lock()
		failures := append([]string(nil), renewFailures...)
		renewMu.Unlock()
		if len(failures) != 0 {
			t.Fatalf("background lease renewals failed: %v", failures)
		}

		// 5. Resume: one floor pass confirms every stop exactly once.
		h.renew()
		floor.resume(t)
		var final uint64
		var finalJournal json.RawMessage
		deadline := time.Now().Add(90 * time.Second)
		for {
			h.renew()
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			err := h.owner.Reconcile(ctx)
			cancel()
			generation, raw := h.journalCheckpoint()
			var readback struct {
				Stops []struct {
					Confirmation json.RawMessage `json:"confirmation"`
				} `json:"stops"`
			}
			if jerr := json.Unmarshal(raw, &readback); jerr != nil {
				t.Fatal(jerr)
			}
			confirmed := 0
			for _, stop := range readback.Stops {
				if len(stop.Confirmation) != 0 && string(stop.Confirmation) != "null" {
					confirmed++
				}
			}
			if confirmed == stops && len(readback.Stops) == stops {
				final, finalJournal = generation, raw
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("%d of %d stops confirmed after resume (last reconcile: %v)", confirmed, stops, err)
			}
			t.Logf("reconcile after resume: %d of %d confirmed (%v); again", confirmed, stops, err)
		}
		if final != committed+stops {
			t.Fatalf("confirmation publications = %d, want exactly %d", final-committed, stops)
		}
		state := readFloor(t, floor)
		if len(state.Entries) != stops || state.Current.Sequence != stops {
			t.Fatalf("floor after resume: %d entries, sequence %d", len(state.Entries), state.Current.Sequence)
		}
		if hp := readHealth(t, c); !hp.Serving || h.owner.Fence().Status().Latched {
			t.Fatalf("health after resume: %+v", hp)
		}
		h.renew()
		closed, err := h.owner.Close(context.Background())
		if err != nil || closed.Entries != stops || closed.Sequence != stops {
			t.Fatalf("clean close after the burst: %+v %v", closed, err)
		}

		ev.write("journal-readback", map[string]any{"base": base, "committed": committed, "final": final, "journal": finalJournal})
		ev.write("registry-state", state)
		ev.note("registry paused with SIGSTOP before %d identity.stop calls from distinct credentials %v apart and resumed after every answer and status retry; K2 fence defaults, owner default 2 s floor timeout, transport default 64 concurrent requests", stops, spacing)
		ev.note("%d stop answers were admitted in the control lane, %d of them after waiting past the %v ordinary admission budget (max %v); %d stops never committed in the burst and were retried", controlAdmits, waitedPast, cfg.AdmissionBudget, maxWait, len(uncommitted))
	})
}
