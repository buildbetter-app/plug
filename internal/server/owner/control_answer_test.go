package owner

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/publication"
	"github.com/buildbetter-app/plugs/internal/server/transport/httpjson"
)

// These tests release the answer of the initiating identity.stop request as
// a control response (Storage K2: control responses are bounded
// independently of blocked data queues; M3: after the local commit the
// caller gets the durable status). They run on the owner's production
// composition over loopback HTTP on SQLite with the K2 ordinary admission
// budget (25 ms) and stop publication budget (250 ms). The fence's Staged and
// Admitted hooks and a control ticket held on the owner's fence are TEST-ONLY
// seams: they pause or hold the fence exactly where a paused data frame or
// another exclusive holder (the next stop's commit, a floor confirmation)
// would.

// postRPC posts one JSON-RPC call with exactly params and meta. It reports
// failures as errors, so it can run on a goroutine other than the test's.
func postRPC(f *watchFixture, ctx context.Context, token, method string, params, meta map[string]any) (rpcReply, error) {
	values := map[string]any{}
	for name, value := range params {
		values[name] = value
	}
	if len(meta) != 0 {
		values["_meta"] = meta
	}
	body, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": f.seq.Add(1), "method": method, "params": values})
	if err != nil {
		return rpcReply{}, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, f.server.URL+httpjson.Path, bytes.NewReader(body))
	if err != nil {
		return rpcReply{}, err
	}
	request.Header.Set("Plug-RPC", "1")
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer "+token)
	response, err := f.server.Client().Do(request)
	if err != nil {
		return rpcReply{}, err
	}
	raw, err := io.ReadAll(response.Body)
	_ = response.Body.Close()
	if err != nil {
		return rpcReply{}, err
	}
	var reply rpcReply
	if err := json.Unmarshal(raw, &reply); err != nil {
		return rpcReply{}, fmt.Errorf("%s: HTTP %d %s: %w", method, response.StatusCode, raw, err)
	}
	reply.status, reply.header, reply.raw = response.StatusCode, response.Header, raw
	return reply, nil
}

// stopSelf calls identity.stop for token's own credential with a status
// secret and returns the socket-observed answer.
func stopSelf(t *testing.T, f *watchFixture, token, label string) rpcReply {
	t.Helper()
	secret := fmt.Sprintf("%-40s", "owner-control-answer-secret:"+label)
	reply, err := postRPC(f, f.ctx, token, StopMethod, map[string]any{"statusSecret": secret}, map[string]any{"idempotencyKey": idempotencyKey("control-answer:" + label)})
	if err != nil {
		t.Fatalf("identity.stop %s: %v", label, err)
	}
	return reply
}

// stopStatusOf requires an HTTP 200 answer carrying the committed stop's
// durable status (stopped, or the local deny effective and the floor
// pending).
func stopStatusOf(t *testing.T, what string, reply rpcReply) StopStatus {
	t.Helper()
	var status StopStatus
	if reply.status != http.StatusOK || reply.Error != nil || json.Unmarshal(reply.Result, &status) != nil ||
		(status.Status != StatusStopped && status.Status != StatusFloorPending) || status.StopID == "" || status.Sequence == 0 {
		t.Fatalf("%s: want HTTP 200 with the stop's status, got HTTP %d %s", what, reply.status, reply.raw)
	}
	return status
}

// keylessAnswer reports whether a staged frame is the answer of an
// initiating identity.stop request: an RPC frame that depends on no key.
func keylessAnswer(info publication.FrameInfo) bool {
	return info.Route == RouteRPC && len(info.Keys) == 0
}

// answerTrace returns the fence events of the one keyless RPC frame staged
// or refused at staging after mark.
func answerTrace(t *testing.T, events []publication.Event, mark uint64) []publication.Event {
	t.Helper()
	streams := map[string]bool{}
	for _, event := range eventsAfter(events, mark, func(event publication.Event) bool {
		return event.Source == publication.SourceFence && event.Route == RouteRPC && len(event.Keys) == 0 &&
			(event.Kind == publication.EventStage || event.Kind == publication.EventStageRefused)
	}) {
		streams[event.Stream] = true
	}
	if len(streams) != 1 {
		t.Fatalf("want exactly one keyless answer frame after mark %d, got streams %v", mark, streams)
	}
	return eventsAfter(events, mark, func(event publication.Event) bool {
		return event.Source == publication.SourceFence && streams[event.Stream]
	})
}

// releasedInControlLane requires a stop answer's trace to be one control-lane
// frame staged, admitted and written, and the control lane to drain.
func releasedInControlLane(t *testing.T, f *watchFixture, what string, trace []publication.Event) {
	t.Helper()
	if got := strings.Join(kinds(trace), ","); got != "stage,admit,write_begin,write_end" {
		t.Fatalf("%s: the stop answer's frame trace is %s; want stage,admit,write_begin,write_end", what, got)
	}
	if trace[0].Detail != publication.LaneControl || trace[1].Detail != publication.LaneControl || trace[3].Error != "" {
		t.Fatalf("%s: the stop answer was not released in the control lane: %+v", what, trace)
	}
	waitFor(t, "the control lane to drain", func() bool { return f.owner.Fence().Stats().OutstandingControl == 0 })
}

// TestStopAnswerIsReleasedAsAControlResponse: the committed identity.stop's
// status reaches its caller (HTTP 200) while the data lane is saturated by a
// paused data frame, and while another exclusive holder keeps the fence
// across the answer's admission for longer than the 25 ms ordinary
// admission budget. A latch raised before the answer's admission still
// refuses it.
func TestStopAnswerIsReleasedAsAControlResponse(t *testing.T) {
	f, _ := newLifetimeFixture(t, lifetimeOptions{fence: func(config *publication.Config) {
		config.AdmissionBudget, config.PublicationBudget, config.MaxSlots = 25*time.Millisecond, 250*time.Millisecond, 1
	}})
	budget := f.owner.Fence().Config().AdmissionBudget

	t.Run("saturated data lane", func(t *testing.T) {
		reader, probe, stopper := f.token(watchUser), f.token(watchUser), f.token(watchUser)
		readerKey := publication.CredentialKey(reader)
		reached, release := make(chan publication.FrameInfo, 1), make(chan struct{})
		var once, opened sync.Once
		open := func() { opened.Do(func() { close(release) }) }
		defer open()
		hook := frameHook(func(_ context.Context, info publication.FrameInfo) {
			if info.Route != RouteRPC || !containsKey(info.Keys, readerKey) {
				return
			}
			once.Do(func() {
				reached <- info
				<-release
			})
		})
		f.admitted.Store(&hook)
		defer f.admitted.Store(nil)
		paused := make(chan error, 1)
		go func() {
			reply, err := postRPC(f, f.ctx, reader, "bead.ready", map[string]any{"limit": 5}, map[string]any{"project": watchProject})
			if err == nil && reply.status != http.StatusOK {
				err = fmt.Errorf("paused read: HTTP %d %s", reply.status, reply.raw)
			}
			paused <- err
		}()
		held := waitInfo(t, reached)
		if stats := f.owner.Fence().Stats(); stats.OutstandingFrames != 1 {
			t.Fatalf("outstanding data frames while the read is paused = %d, want the lane's one slot", stats.OutstandingFrames)
		}
		// Control: the data lane refuses an ordinary result at reservation.
		saturated, err := postRPC(f, f.ctx, probe, "bead.ready", map[string]any{"limit": 5}, map[string]any{"project": watchProject})
		if err != nil {
			t.Fatal(err)
		}
		if saturated.status != http.StatusServiceUnavailable || saturated.Error == nil || saturated.Error.Data.Code != "busy" || saturated.Error.Data.Hint != "release capacity" {
			t.Fatalf("an ordinary read while the lane is saturated: HTTP %d %s; want busy release capacity", saturated.status, saturated.raw)
		}

		mark := f.recorder.Mark()
		answer := stopSelf(t, f, stopper, "saturated")
		status := stopStatusOf(t, "identity.stop while the data lane is saturated", answer)
		if _, stopped := f.owner.Fence().Denied(publication.CredentialKey(stopper)); !stopped {
			t.Fatal("the stop's deny is not installed")
		}
		releasedInControlLane(t, f, "saturated data lane", answerTrace(t, f.recorder.Events(), mark))
		if stats := f.owner.Fence().Stats(); stats.OutstandingFrames != 1 {
			t.Fatalf("the paused data frame no longer holds the lane's slot: %+v", stats)
		}
		open()
		if err := <-paused; err != nil {
			t.Fatal(err)
		}
		waitFor(t, "the paused read to drain", func() bool { return f.owner.Fence().Stats().OutstandingFrames == 0 })
		t.Logf("paused data frame %s; answer %+v", held.Stream, status)
	})

	t.Run("exclusive holder across the answer's admission", func(t *testing.T) {
		stopper := f.token(watchUser)
		const holdFor = 150 * time.Millisecond
		var once sync.Once
		held := make(chan time.Time, 1)
		hook := frameHook(func(_ context.Context, info publication.FrameInfo) {
			if !keylessAnswer(info) {
				return
			}
			once.Do(func() {
				// TEST-ONLY: hold the exclusive side from the answer's staged
				// point, as the next stop's commit or a floor confirmation
				// does across its native COMMIT.
				ticket, err := f.owner.Fence().BeginCommit(context.Background(), publication.CommitIntent{Control: true, Method: "test.hold-across-answer"})
				if err != nil {
					held <- time.Time{}
					return
				}
				held <- time.Now()
				go func() {
					time.Sleep(holdFor)
					ticket.Aborted()
				}()
			})
		})
		f.staged.Store(&hook)
		defer f.staged.Store(nil)
		mark := f.recorder.Mark()
		answer := stopSelf(t, f, stopper, "held")
		f.staged.Store(nil)
		if at := <-held; at.IsZero() {
			t.Fatal("the TEST-ONLY hold could not take the exclusive side")
		}
		stopStatusOf(t, "identity.stop while another exclusive holder keeps the fence", answer)
		trace := answerTrace(t, f.recorder.Events(), mark)
		releasedInControlLane(t, f, "exclusive holder", trace)
		if wait := time.Duration(trace[1].WaitNanos); wait <= budget {
			t.Fatalf("the answer's admission waited %v, not past the %v ordinary budget: the hold did not cross it", wait, budget)
		}
	})

	t.Run("latched before the answer's admission", func(t *testing.T) {
		stopper := f.token(watchUser)
		var once sync.Once
		hook := frameHook(func(_ context.Context, info publication.FrameInfo) {
			if keylessAnswer(info) {
				once.Do(func() { f.owner.Fence().Latch("test latch before the stop answer's admission") })
			}
		})
		f.staged.Store(&hook)
		defer f.staged.Store(nil)
		mark := f.recorder.Mark()
		answer := stopSelf(t, f, stopper, "latched")
		f.staged.Store(nil)
		if answer.status != http.StatusServiceUnavailable || answer.Error == nil || answer.Error.Data.Code != "lease_not_held" || answer.Error.Data.Hint != latchedHint || len(answer.Result) != 0 {
			t.Fatalf("identity.stop answer while latched: HTTP %d %s; want the latched refusal", answer.status, answer.raw)
		}
		trace := answerTrace(t, f.recorder.Events(), mark)
		if got := strings.Join(kinds(trace), ","); got != "stage,admit_refused" || trace[1].Error != "latched" || trace[1].Detail != publication.LaneControl {
			t.Fatalf("the latched stop answer's frame trace %+v; want a control-lane stage refused at admission as latched", trace)
		}
		if stats := f.owner.Fence().Stats(); stats.OutstandingControl != 0 {
			t.Fatalf("the refused answer kept its control slot: %+v", stats)
		}
		if err := f.owner.Recover(f.ctx); err != nil {
			t.Fatalf("Recover: %v", err)
		}
	})
}
