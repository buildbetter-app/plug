package v1fence_test

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/publication"
	"github.com/buildbetter-app/plugs/internal/server/owner"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// pauseGate blocks the first hook invocation that matches, reports it, and
// releases it when the test opens it. Later invocations pass through.
type pauseGate struct {
	match   func(publication.FrameInfo) bool
	once    sync.Once
	reached chan publication.FrameInfo
	release chan struct{}
	opened  sync.Once
}

// newPauseGate returns a closed gate and registers its opening as a test
// cleanup. Call it after newHost: cleanups run last-in first-out, so a test
// that fails inside the pause window opens the gate before the host's
// servers close (httptest.Server.Close waits for every active handler, so a
// handler left blocked in the gate would hang the test binary).
func newPauseGate(t *testing.T, match func(publication.FrameInfo) bool) *pauseGate {
	t.Helper()
	g := &pauseGate{match: match, reached: make(chan publication.FrameInfo, 1), release: make(chan struct{})}
	t.Cleanup(g.open)
	return g
}

// open releases the paused invocation. It is safe to call more than once.
func (g *pauseGate) open() { g.opened.Do(func() { close(g.release) }) }

func (g *pauseGate) hook(_ context.Context, info publication.FrameInfo) {
	if !g.match(info) {
		return
	}
	fired := false
	g.once.Do(func() { fired = true })
	if !fired {
		return
	}
	g.reached <- info
	<-g.release
}

func (g *pauseGate) wait(t *testing.T) publication.FrameInfo {
	t.Helper()
	select {
	case info := <-g.reached:
		return info
	case <-time.After(20 * time.Second):
		t.Fatal("paused frame was not reached")
		return publication.FrameInfo{}
	}
}

func keyed(token, route string) func(publication.FrameInfo) bool {
	key := publication.CredentialKey(token)
	return func(info publication.FrameInfo) bool {
		if info.Route != route {
			return false
		}
		for _, k := range info.Keys {
			if k == key {
				return true
			}
		}
		return false
	}
}

func traceIndex(events []publication.Event, kind, stream string, sequence uint64) int {
	for i, event := range events {
		if event.Source == publication.SourceFence && event.Kind == kind && event.Stream == stream && event.Sequence == sequence {
			return i
		}
	}
	return -1
}

// stoppedEnd reports whether the trace attributes the end of a watch stream
// to a keyed stop: a frame refused at admission as stopped, or the stream's
// authority recheck ending it as stopped.
func stoppedEnd(events []publication.Event, stream string) bool {
	for _, event := range events {
		if event.Stream != stream || event.Error != "stopped" {
			continue
		}
		if (event.Source == publication.SourceFence && event.Kind == publication.EventAdmitRefused) || (event.Source == owner.SourceOwner && event.Kind == owner.EventWatchEnd) {
			return true
		}
	}
	return false
}

// waitTrace waits until the server-side trace has an event matching match.
// A client can read a frame's bytes before the server goroutine records the
// frame's write_end, so order checks wait for it.
func waitTrace(t *testing.T, recorder *publication.Recorder, match func(publication.Event) bool) []publication.Event {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		events := recorder.Events()
		for _, event := range events {
			if match(event) {
				return events
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("expected trace event not recorded")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func writeEnd(info publication.FrameInfo) func(publication.Event) bool {
	return func(event publication.Event) bool {
		return event.Source == publication.SourceFence && event.Kind == publication.EventWriteEnd && event.Stream == info.Stream && event.Sequence == info.Sequence
	}
}

func denyIndex(events []publication.Event, key publication.Key) int {
	for i, event := range events {
		if event.Kind == publication.EventDenyInstalled && len(event.Keys) == 1 && event.Keys[0] == key {
			return i
		}
	}
	return -1
}

// selfStop stops token's own credential on a separate connection.
func selfStop(t *testing.T, h *host, calls *journal, token, label string) owner.StopStatus {
	t.Helper()
	h.renew()
	call := h.conn(calls).call(token, label, owner.StopMethod, map[string]any{"statusSecret": secret(label)}, map[string]any{"idempotencyKey": idem(label)})
	return decodeResult[owner.StopStatus](t, call)
}

// TestF5Orderings establishes both orderings of a staged frame and a staged
// commit against a keyed stop, with socket-observed bytes and sequences.
func TestF5Orderings(t *testing.T) {
	forEachEngine(t, func(t *testing.T, e engine) {
		ev := newEvidence(t, "F5-orderings", e.name)
		recorder := &publication.Recorder{}
		floor := startRegistry(t, installation, e.storeDir())
		h := newHost(t, e, floor, recorder, hostOptions{})
		h.start()
		calls := &journal{}
		ev.attach(recorder, calls)
		creator := h.issue(worker("f5-creator"))
		createBead(t, h, h.conn(calls), creator, "creator", "f5 seed")
		results := map[string]any{}

		// (a) RPC frame admitted before the stop: delivered afterwards on the
		// same live connection with its admitted sequence and exact bytes.
		{
			token := h.issue(worker("f5-a-rpc"))
			gate := newPauseGate(t, keyed(token, owner.RouteRPC))
			h.hooks.set(nil, gate.hook, nil)
			c := h.conn(calls)
			h.renew()
			got := c.goCall(token, "a-rpc", "bead.ready", map[string]any{"limit": 50}, map[string]any{"project": project})
			info := gate.wait(t)
			stop := selfStop(t, h, calls, token, "f5-a-rpc-stop")
			gate.open()
			call := await(t, got)
			h.hooks.clear()
			events := waitTrace(t, recorder, writeEnd(info))
			if call.Status != http.StatusOK || call.BodySHA256 != info.Digest || call.Reply.Error != nil {
				t.Fatalf("(a) admitted frame after stop: digest %s want %s: %s", call.BodySHA256, info.Digest, describe(call))
			}
			admit, deny, end := traceIndex(events, publication.EventAdmit, info.Stream, info.Sequence), denyIndex(events, publication.CredentialKey(token)), traceIndex(events, publication.EventWriteEnd, info.Stream, info.Sequence)
			if !(admit >= 0 && deny > admit && end > deny) {
				t.Fatalf("(a) order admit=%d deny=%d write_end=%d", admit, deny, end)
			}
			h.renew()
			refusedCall(t, h.conn(calls).call(token, "a-rpc", "bead.ready", map[string]any{"limit": 5}, map[string]any{"project": project}), http.StatusUnauthorized, "unauthenticated")
			results["a-rpc"] = map[string]any{"frame": info, "stop": stop, "connection": call.Connection, "bodySha256": call.BodySHA256, "order": []int{admit, deny, end}}
		}

		// (b) RPC frame staged before the stop: zero stale bytes, typed
		// refusal; a retry on a fresh connection rechecks current authority.
		{
			token := h.issue(worker("f5-b-rpc"))
			gate := newPauseGate(t, keyed(token, owner.RouteRPC))
			h.hooks.set(gate.hook, nil, nil)
			c := h.conn(calls)
			h.renew()
			got := c.goCall(token, "b-rpc", "bead.ready", map[string]any{"limit": 50}, map[string]any{"project": project})
			info := gate.wait(t)
			stop := selfStop(t, h, calls, token, "f5-b-rpc-stop")
			gate.open()
			call := await(t, got)
			h.hooks.clear()
			refusedCall(t, call, http.StatusUnauthorized, "unauthenticated")
			if call.BodySHA256 == info.Digest || strings.Contains(call.Body, `"items"`) {
				t.Fatalf("(b) stale bytes reached the socket: %s", describe(call))
			}
			// The staged response carried the transport's nosniff header; the
			// fence refusal writes only its own fresh headers.
			if call.Header.Get("X-Content-Type-Options") != "" {
				t.Fatalf("(b) a staged response header reached the socket: %v", call.Header)
			}
			events := recorder.Events()
			if traceIndex(events, publication.EventAdmitRefused, info.Stream, info.Sequence) < 0 || traceIndex(events, publication.EventWriteBegin, info.Stream, info.Sequence) >= 0 {
				t.Fatalf("(b) staged frame was not refused at admission")
			}
			h.renew()
			retry := h.conn(calls).call(token, "b-rpc", "bead.ready", map[string]any{"limit": 5}, map[string]any{"project": project})
			refusedCall(t, retry, http.StatusUnauthorized, "unauthenticated")
			if retry.Connection == call.Connection {
				t.Fatalf("(b) retry reused the connection %s", retry.Connection)
			}
			results["b-rpc"] = map[string]any{"frame": info, "stop": stop, "refusal": call, "retry": retry}
		}

		// (a) watch frame admitted before the stop: delivered on the same
		// stream with its admitted sequence and exact bytes; the next frame
		// after the stop is refused and the stream ends without it.
		{
			token := h.issue(readerUser)
			c := h.conn(calls)
			_, stream, _ := openWatch(t, h, c, token, "a-watch")
			gate := newPauseGate(t, keyed(token, owner.RouteWatch))
			h.hooks.set(nil, gate.hook, nil)
			createBead(t, h, h.conn(calls), creator, "creator", "f5 watch a")
			info := gate.wait(t)
			stop := selfStop(t, h, calls, token, "f5-a-watch-stop")
			gate.open()
			frame, ok := stream.next(10 * time.Second)
			h.hooks.clear()
			if !ok || frame.Err != nil || digest(frame.Bytes) != info.Digest || frame.Partial {
				t.Fatalf("(a watch) admitted frame after stop: ok=%v err=%v digest=%s want %s", ok, frame.Err, digest(frame.Bytes), info.Digest)
			}
			events := waitTrace(t, recorder, writeEnd(info))
			admit, deny, end := traceIndex(events, publication.EventAdmit, info.Stream, info.Sequence), denyIndex(events, publication.CredentialKey(token)), traceIndex(events, publication.EventWriteEnd, info.Stream, info.Sequence)
			if !(admit >= 0 && deny > admit && end > deny) {
				t.Fatalf("(a watch) order admit=%d deny=%d write_end=%d", admit, deny, end)
			}
			createBead(t, h, h.conn(calls), creator, "creator", "f5 watch after stop")
			next, ok := stream.next(10 * time.Second)
			if !ok || next.Err == nil {
				t.Fatalf("(a watch) stream delivered a frame after the stop: ok=%v %q", ok, next.Bytes)
			}
			if !stoppedEnd(recorder.Events(), info.Stream) {
				t.Fatalf("(a watch) the stream end is not attributed to the stop")
			}
			results["a-watch"] = map[string]any{"frame": info, "stop": stop, "connection": stream.Connection, "bytes": string(frame.Bytes), "order": []int{admit, deny, end}, "afterStop": next.Err.Error()}
		}

		// (b) watch frame staged before the stop: zero stale frame bytes.
		{
			token := h.issue(readerUser)
			c := h.conn(calls)
			_, stream, _ := openWatch(t, h, c, token, "b-watch")
			gate := newPauseGate(t, keyed(token, owner.RouteWatch))
			h.hooks.set(gate.hook, nil, nil)
			createBead(t, h, h.conn(calls), creator, "creator", "f5 watch b")
			info := gate.wait(t)
			stop := selfStop(t, h, calls, token, "f5-b-watch-stop")
			gate.open()
			frame, ok := stream.next(10 * time.Second)
			h.hooks.clear()
			if !ok || frame.Err == nil || len(frame.Bytes) != 0 {
				t.Fatalf("(b watch) staged frame reached the socket: ok=%v bytes=%q err=%v", ok, frame.Bytes, frame.Err)
			}
			if traceIndex(recorder.Events(), publication.EventAdmitRefused, info.Stream, info.Sequence) < 0 || !stoppedEnd(recorder.Events(), info.Stream) {
				t.Fatalf("(b watch) no stopped admission refusal for the staged frame")
			}
			results["b-watch"] = map[string]any{"frame": info, "stop": stop, "streamEnd": frame.Err.Error()}
		}

		// (a) commit admitted before the stop: its receipt is released.
		{
			token := h.issue(worker("f5-a-commit"))
			gate := newPauseGate(t, keyed(token, owner.RouteRPC))
			h.hooks.set(nil, gate.hook, nil)
			c := h.conn(calls)
			h.renew()
			got := c.goCall(token, "a-commit", "bead.create", map[string]any{"type": "issue", "fields": map[string]any{"title": "f5 commit a"}}, map[string]any{"project": project, "idempotencyKey": idem("f5-a-commit"), "return": "full"})
			info := gate.wait(t)
			stop := selfStop(t, h, calls, token, "f5-a-commit-stop")
			gate.open()
			call := await(t, got)
			h.hooks.clear()
			if call.Status != http.StatusOK || call.Reply.Error != nil || call.BodySHA256 != info.Digest {
				t.Fatalf("(a commit) receipt after stop: %s", describe(call))
			}
			var commit struct {
				Results []struct {
					Ref struct {
						ID string `json:"id"`
					} `json:"ref"`
				} `json:"results"`
			}
			if json.Unmarshal(call.Reply.Result, &commit) != nil || len(commit.Results) != 1 || commit.Results[0].Ref.ID == "" {
				t.Fatalf("(a commit) receipt: %s", call.Reply.Result)
			}
			id := commit.Results[0].Ref.ID
			if !beadExists(t, h, id) {
				t.Fatalf("(a commit) committed bead %s is missing", id)
			}
			results["a-commit"] = map[string]any{"frame": info, "stop": stop, "receipt": call.Body, "bead": id}
		}

		// (b) commit staged before the stop: the commit's write transaction
		// is open when the stop installs its deny, and the owner's pre-COMMIT
		// stop check refuses it: zero stale commits and zero receipt bytes.
		// The refusal comes from the owner's CheckCommit at the pipeline's
		// pre-commit authority check (Writer.transact, before tx.Commit,
		// under Lock and Head; on SQLite before the publication gate and
		// BEGIN IMMEDIATE), so the driver-level callback is not reached here.
		// F6 block G pins the driver-level callback separately.
		//
		// The commit is paused inside the store, just after the counting
		// store's inner Write returned (writePause): its write and lock sets
		// are built and its transaction is open, but it has not taken Lock or
		// Head. That is the last point at which a staged commit can still
		// interleave with a keyed stop. Graph writers serialize on Head (the
		// SQLite head file lock, the PostgreSQL meta row FOR UPDATE), and the
		// stop's journal publication takes Head before its own pre-COMMIT
		// callback installs the deny. A commit paused at its pre-COMMIT fence
		// check already holds Head, so the stop's journal commit, and with it
		// deny_installed, would wait until that commit had passed the fence
		// and committed: such a commit is entirely earlier than the stop,
		// which is ordering (a) above, not (b).
		{
			token := h.issue(worker("f5-b-commit"))
			key := publication.CredentialKey(token)
			// Only bead.create's own Write matches: the stop's journal
			// publication carries no caller keys and no RPC method
			// (publicationContext), and the pause fires once.
			pause := h.store.pauseWrite(t, matchKeyMethod(key, "bead.create"))
			c := h.conn(calls)
			h.renew()
			headBefore := h.meta().Head
			got := c.goCall(token, "b-commit", "bead.create", map[string]any{"type": "issue", "fields": map[string]any{"title": "f5 commit b"}}, map[string]any{"project": project, "idempotencyKey": idem("f5-b-commit"), "return": "full"})
			request := pause.wait(t)
			// A read while the commit's write transaction is open is served
			// normally.
			bystander := h.issue(readerUser)
			during := readyPage(t, h, h.conn(calls), bystander, "bystander")
			if during.Status != http.StatusOK || during.Reply.Error != nil {
				t.Fatalf("(b commit) read during the paused commit: %s", describe(during))
			}
			stop := selfStop(t, h, calls, token, "f5-b-commit-stop")
			pause.open()
			call := await(t, got)
			refusedCall(t, call, http.StatusUnauthorized, "unauthenticated")
			if headAfter := h.meta().Head; headAfter.String() != headBefore.String() {
				t.Fatalf("(b commit) stale commit: head %s -> %s", headBefore, headAfter)
			}
			order := stagedCommit(recorder.Events(), request, key)
			// read_open and write_open of the paused commit precede the stop's
			// deny_installed, which precedes the owner's pre-COMMIT stop check
			// refusing that same transaction (at the pipeline-level check).
			if !(order.ReadOpen >= 0 && order.ReadOpen < order.DenyInstalled && order.WriteOpen >= 0 && order.WriteOpen < order.WritePaused &&
				order.WritePaused < order.DenyInstalled && order.DenyInstalled < order.WriteResumed && order.WriteResumed < order.CommitRefused) {
				t.Fatalf("(b commit) order %+v", order)
			}
			if order.WriteOpens != 1 {
				t.Fatalf("(b commit) the request opened %d write transactions; the refused commit must be the paused one", order.WriteOpens)
			}
			// Nothing was published: the fence never passed the commit and no
			// response byte of the request was written (the head is unchanged
			// and the 401 carries no result, checked above).
			if order.CommitChecked != 0 || order.WriteBegins != 0 {
				t.Fatalf("(b commit) published: commit_checked=%d write_begin=%d", order.CommitChecked, order.WriteBegins)
			}
			results["b-commit"] = map[string]any{"request": request, "stop": stop, "refusal": call, "head": headBefore.String(), "readDuringPause": during, "order": order}
			ev.note("F5 ordering (b) commit: bead.create is paused inside its open store write transaction (TEST-ONLY write pause, just after the counting store's inner Write returned, before Lock and Head); a bystander read and the self-stop run while it is paused. The trace shows the commit's read_open and write_open before the stop's deny_installed, and the owner's pre-COMMIT stop check (CheckCommit at the pipeline's pre-commit authority check in Writer.transact, under Lock and Head and before tx.Commit; the driver-level callback is not reached, and F6 block G pins that level) refusing the same transaction with commit_refused \"stopped\" after it. A pause at the pre-COMMIT fence check itself cannot interleave with a stop: by then the commit holds Head (the SQLite head file lock, the PostgreSQL meta row FOR UPDATE), and the stop's journal publication must take Head before its own pre-COMMIT callback installs the deny, so the stop waits until that commit has passed the fence and committed. Such a commit is entirely earlier than the stop, which is ordering (a).")
		}

		ev.write("orderings", results)
	})
}

// stagedCommitOrder is the trace order of the F5 ordering (b) commit: the
// trace positions (-1 when absent) of its request's first read_open and
// write_open, the TEST-ONLY write_paused and write_resumed, the stop's
// deny_installed, the commit fence's commit_refused "stopped" and the
// release fence's admit_refused, and the counts that show the refused
// commit is the paused transaction and that nothing of it was published.
type stagedCommitOrder struct {
	ReadOpen      int `json:"readOpen"`
	WriteOpen     int `json:"writeOpen"`
	WritePaused   int `json:"writePaused"`
	DenyInstalled int `json:"denyInstalled"`
	WriteResumed  int `json:"writeResumed"`
	CommitRefused int `json:"commitRefused"`
	AdmitRefused  int `json:"admitRefused"`
	// WriteOpens counts the request's write transactions.
	WriteOpens int `json:"writeOpens"`
	// CommitChecked counts the request's commit fence passes and
	// WriteBegins its response writes.
	CommitChecked int `json:"commitChecked"`
	WriteBegins   int `json:"writeBegins"`
}

func stagedCommit(events []publication.Event, request string, key publication.Key) stagedCommitOrder {
	order := stagedCommitOrder{ReadOpen: -1, WriteOpen: -1, WritePaused: -1, DenyInstalled: denyIndex(events, key), WriteResumed: -1, CommitRefused: -1, AdmitRefused: -1}
	first := func(at *int, i int) {
		if *at < 0 {
			*at = i
		}
	}
	for i, event := range events {
		if request == "" || event.Stream != request {
			continue
		}
		switch {
		case event.Source == publication.SourceStore && event.Kind == storeRead:
			first(&order.ReadOpen, i)
		case event.Source == publication.SourceStore && event.Kind == storeWriteOpen:
			first(&order.WriteOpen, i)
			order.WriteOpens++
		case event.Source == publication.SourceStore && event.Kind == storeWritePaused:
			first(&order.WritePaused, i)
		case event.Source == publication.SourceStore && event.Kind == storeWriteResumed:
			first(&order.WriteResumed, i)
		case event.Source == publication.SourceFence && event.Kind == publication.EventCommitRefused && event.Error == "stopped" && len(event.Keys) == 1 && event.Keys[0] == key:
			first(&order.CommitRefused, i)
		case event.Source == publication.SourceFence && event.Kind == publication.EventCommitChecked:
			order.CommitChecked++
		case event.Source == publication.SourceFence && event.Kind == publication.EventAdmitRefused:
			first(&order.AdmitRefused, i)
		case event.Source == publication.SourceFence && event.Kind == publication.EventWriteBegin:
			order.WriteBegins++
		}
	}
	return order
}

// beadExists reads a bead through a read-only snapshot (labelled readback).
func beadExists(t *testing.T, h *host, id string) bool {
	t.Helper()
	reader, err := h.raw.Read(h.ctx, driver.View{Incarnation: h.meta().Incarnation})
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	records, err := reader.Get(h.ctx, []model.Ref{ref(id)})
	return err == nil && len(records) == 1 && len(records[0].Body) != 0
}
