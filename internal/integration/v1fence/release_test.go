package v1fence_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/publication"
	"github.com/buildbetter-app/plugs/internal/server/owner"
	"github.com/buildbetter-app/plugs/internal/server/transport/httpjson"
)

// releaseRecord is the evidence for one public response released through the
// fence: the staged binding, engine samples taken at the staged point (after
// the domain call, before admission) and after the client read the bytes,
// the trace window from stage to write_end, and the JSON-RPC result or watch
// event the case asserted on the released bytes.
type releaseRecord struct {
	Case        string                `json:"case"`
	Frame       publication.FrameInfo `json:"frame"`
	Before      engineSample          `json:"engineBefore"`
	After       engineSample          `json:"engineAfter"`
	SameEngine  bool                  `json:"sameEngine"`
	EngineDiff  string                `json:"engineDiff,omitempty"`
	BodySHA256  string                `json:"bodySha256"`
	Connection  string                `json:"connection"`
	Window      []publication.Event   `json:"window"`
	AdmitWaitNS int64                 `json:"admitWaitNanos"`
	Status      int                   `json:"status"`
	Outcome     string                `json:"outcome"`
}

// stagedSampler samples the engine at the first staged frame that matches.
type stagedSampler struct {
	h      *host
	match  func(publication.FrameInfo) bool
	mu     sync.Mutex
	fired  bool
	info   publication.FrameInfo
	before engineSample
	err    error
}

func (s *stagedSampler) hook(_ context.Context, info publication.FrameInfo) {
	if !s.match(info) {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fired {
		return
	}
	s.fired = true
	s.info = info
	s.before, s.err = s.h.probe.sampleErr()
}

func (s *stagedSampler) result(t *testing.T) (publication.FrameInfo, engineSample) {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.fired {
		t.Fatal("no staged frame matched the release case")
	}
	if s.err != nil {
		t.Fatalf("engine sample at the staged point: %v", s.err)
	}
	return s.info, s.before
}

// measure runs one public call and builds its release record. do performs
// the call and returns the socket-observed body digest, connection and
// HTTP status.
func measure(t *testing.T, h *host, recorder *publication.Recorder, name string, match func(publication.FrameInfo) bool, do func() (string, string, int)) releaseRecord {
	t.Helper()
	h.renew()
	sampler := &stagedSampler{h: h, match: match}
	h.hooks.set(sampler.hook, nil, nil)
	bodyDigest, connection, status := do()
	h.hooks.clear()
	info, before := sampler.result(t)
	// The client can read the bytes before the server goroutine records the
	// frame's write_end, so wait for it: the window and the engine sample
	// after it then cover the whole release, stage to write_end.
	events := waitTrace(t, recorder, writeEnd(info))
	after := h.probe.sample(t)
	record := releaseRecord{Case: name, Frame: info, Before: before, After: after, BodySHA256: bodyDigest, Connection: connection, Status: status}
	record.SameEngine, record.EngineDiff = h.probe.sameWrites(before, after)
	if !record.SameEngine {
		t.Errorf("%s: engine write during release: %s", name, record.EngineDiff)
	}
	if bodyDigest != info.Digest {
		t.Errorf("%s: socket bytes %s differ from the admitted frame %s", name, bodyDigest, info.Digest)
	}
	record.Window = releaseWindow(t, events, info.Route, info.Stream, info.Sequence)
	for _, event := range record.Window {
		if event.Kind == publication.EventAdmit {
			record.AdmitWaitNS = event.WaitNanos
		}
	}
	if budget := h.owner.Fence().Config().AdmissionBudget; time.Duration(record.AdmitWaitNS) > budget {
		t.Errorf("%s: admission wait %v exceeds the budget %v", name, time.Duration(record.AdmitWaitNS), budget)
	}
	return record
}

// rpcCase returns measure's call for one JSON-RPC request and the
// socket-observed call it fills in. measure checks only the release (HTTP
// status, bytes and trace window); a JSON-RPC error is HTTP 200 and is
// released exactly like a result, so each case asserts its JSON-RPC outcome
// on the returned call.
func rpcCase(c *conn, token, label, method string, params, meta map[string]any) (func() (string, string, int), *wireCall) {
	call := &wireCall{}
	return func() (string, string, int) {
		*call = c.call(token, label, method, params, meta)
		return call.BodySHA256, call.Connection, call.Status
	}, call
}

// receiptRef asserts a write receipt with exactly one ref and returns its
// id.
func receiptRef(t *testing.T, name string, call wireCall) string {
	t.Helper()
	var receipt struct {
		Results []struct {
			Ref struct {
				ID string `json:"id"`
			} `json:"ref"`
		} `json:"results"`
	}
	if call.Status != http.StatusOK || call.Reply.Error != nil || json.Unmarshal(call.Reply.Result, &receipt) != nil || len(receipt.Results) != 1 || receipt.Results[0].Ref.ID == "" {
		t.Fatalf("%s: want a write receipt with one ref, got %s", name, describe(call))
	}
	return receipt.Results[0].Ref.ID
}

// pageIDs asserts a Q4 page result and returns its item ids.
func pageIDs(t *testing.T, name string, call wireCall) []string {
	t.Helper()
	var page struct {
		Items []struct {
			ID string `json:"id"`
		} `json:"items"`
	}
	if call.Reply.Error != nil || json.Unmarshal(call.Reply.Result, &page) != nil || page.Items == nil {
		t.Errorf("%s: want a page result, got %s", name, describe(call))
		return nil
	}
	ids := make([]string, 0, len(page.Items))
	for _, item := range page.Items {
		ids = append(ids, item.ID)
	}
	return ids
}

// claimRef returns the ref id of a Q5 claim, or "" for a result of exactly
// null. A JSON-RPC error, a missing result or a claim without exactly one
// ref fails the test.
func claimRef(t *testing.T, name string, call wireCall) string {
	t.Helper()
	if call.Status != http.StatusOK || call.Reply.Error != nil || len(call.Reply.Result) == 0 {
		t.Fatalf("%s: want a claim or null, got %s", name, describe(call))
	}
	if string(call.Reply.Result) == "null" {
		return ""
	}
	var claim struct {
		Results []struct {
			Ref struct {
				ID string `json:"id"`
			} `json:"ref"`
		} `json:"results"`
	}
	if json.Unmarshal(call.Reply.Result, &claim) != nil || len(claim.Results) != 1 || claim.Results[0].Ref.ID == "" {
		t.Fatalf("%s: want a claim with one ref, got %s", name, describe(call))
	}
	return claim.Results[0].Ref.ID
}

// watchedEvent reports whether a watch frame carries, in a watch.delta, the
// bead.created event of bead id with title.
func watchedEvent(frame []byte, id, title string) error {
	var decoded struct {
		Events []struct {
			Type    string `json:"type"`
			Details struct {
				Events []struct {
					Type  string `json:"type"`
					After struct {
						ID     string `json:"id"`
						Fields struct {
							Title string `json:"title"`
						} `json:"fields"`
					} `json:"after"`
				} `json:"events"`
			} `json:"details"`
		} `json:"events"`
	}
	if err := json.Unmarshal(frame, &decoded); err != nil {
		return fmt.Errorf("decode the frame: %w", err)
	}
	for _, control := range decoded.Events {
		if control.Type != "watch.delta" {
			continue
		}
		for _, event := range control.Details.Events {
			if event.Type == "bead.created" && event.After.ID == id && event.After.Fields.Title == title {
				return nil
			}
		}
	}
	return fmt.Errorf("the frame carries no bead.created event of %s %q: %s", id, title, frame)
}

// TestF3Release releases a write receipt, a Q4 page, Q6 counts, a Q5 claim,
// a Q5 null and a watch frame through the fence with zero database writes,
// zero SQLite publication locks or BEGIN IMMEDIATE, zero PostgreSQL write
// transactions and zero floor calls attributable to release, and runs the K2
// deadline and saturation controls with measured waits.
func TestF3Release(t *testing.T) {
	forEachEngine(t, func(t *testing.T, e engine) {
		ev := newEvidence(t, "F3-release", e.name)
		recorder := &publication.Recorder{}
		floor := startRegistry(t, installation, e.storeDir())
		h := newHost(t, e, floor, recorder, hostOptions{fence: publication.Config{MaxSlots: 2}})
		h.start()
		calls := &journal{}
		ev.attach(recorder, calls)
		c := h.conn(calls)
		reader := h.issue(readerUser)
		creator := h.issue(worker("f3-creator"))
		claimer := h.issue(worker("f3-claimer"))
		readerKey, creatorKey, claimerKey := publication.CredentialKey(reader), publication.CredentialKey(creator), publication.CredentialKey(claimer)
		match := func(key publication.Key, route string) func(publication.FrameInfo) bool {
			return func(info publication.FrameInfo) bool {
				return info.Route == route && len(info.Keys) == 1 && info.Keys[0] == key
			}
		}
		var records []releaseRecord

		// Every case asserts its JSON-RPC result (or watch event) on the
		// released bytes, not only the release itself.

		// Write receipt.
		do, receipt := rpcCase(c, creator, "creator", "bead.create",
			map[string]any{"type": "issue", "fields": map[string]any{"title": "f3 one"}}, map[string]any{"project": project, "idempotencyKey": idem("f3-one"), "return": "full"})
		record := measure(t, h, recorder, "write-receipt", match(creatorKey, owner.RouteRPC), do)
		one := receiptRef(t, "write-receipt", *receipt)
		record.Outcome = "write receipt for " + one
		records = append(records, record)
		two := receiptRef(t, "create f3 two", createBead(t, h, c, creator, "creator", "f3 two"))
		created := []string{one, two}

		// Q4 page: it lists the created beads.
		do, page := rpcCase(c, reader, "reader", "bead.ready", map[string]any{"limit": 50}, map[string]any{"project": project})
		record = measure(t, h, recorder, "q4-page", match(readerKey, owner.RouteRPC), do)
		ids := pageIDs(t, "q4-page", *page)
		for _, id := range created {
			if !slices.Contains(ids, id) {
				t.Errorf("q4-page: the page %v lacks the created bead %s", ids, id)
			}
		}
		record.Outcome = fmt.Sprintf("page of %d items %v", len(ids), ids)
		records = append(records, record)

		// Q6 count: the two ready beads.
		do, counted := rpcCase(c, reader, "reader", "bead.ready", map[string]any{"countOnly": true, "limit": 50}, map[string]any{"project": project})
		record = measure(t, h, recorder, "q6-count", match(readerKey, owner.RouteRPC), do)
		var ready struct {
			Count *int `json:"count"`
		}
		if counted.Reply.Error != nil || json.Unmarshal(counted.Reply.Result, &ready) != nil || ready.Count == nil || *ready.Count != len(created) {
			t.Errorf("q6-count: want count %d, got %s", len(created), describe(*counted))
		} else {
			record.Outcome = fmt.Sprintf("count %d", *ready.Count)
		}
		records = append(records, record)

		// Q6 grouped count: an expected refusal on this fixture, not a grouped
		// count. The host serves the unmigrated public catalog
		// (wire.UnmarkedCatalog), which has neither _meta.scope nor
		// groupByType, and the RPC service answers groupByType only with
		// countOnly and a typed scope, so no grouped count can be requested
		// here. Parameter validation refuses the request with a typed
		// invalid_params error, a JSON-RPC error carried in HTTP 200 that is
		// released through the fence like a result.
		do, grouped := rpcCase(c, reader, "reader", "bead.ready",
			map[string]any{"countOnly": true, "groupByType": true, "limit": 50}, map[string]any{"project": project, "scope": map[string]any{"type": "project", "id": project}})
		record = measure(t, h, recorder, "q6-grouped", match(readerKey, owner.RouteRPC), do)
		if grouped.Reply.Error == nil || grouped.Reply.code() != "invalid_params" || len(grouped.Reply.Result) != 0 || !strings.Contains(grouped.Reply.Error.Data.Hint, `unknown member "scope"`) {
			t.Errorf("q6-grouped: want the expected invalid_params refusal of the unknown _meta.scope, got %s", describe(*grouped))
		} else {
			record.Outcome = "expected refusal: invalid_params, " + grouped.Reply.Error.Data.Hint
		}
		records = append(records, record)

		// Q5 claim: a claim of one of the created beads.
		do, claim := rpcCase(c, claimer, "claimer", "bead.claimNext", map[string]any{}, map[string]any{"project": project, "idempotencyKey": idem("f3-claim-1")})
		record = measure(t, h, recorder, "q5-claim", match(claimerKey, owner.RouteRPC), do)
		firstClaim := claimRef(t, "q5-claim", *claim)
		if firstClaim == "" {
			t.Fatalf("q5-claim: want a claim, got a null result: %s", describe(*claim))
		}
		record.Outcome = "claim of " + firstClaim
		records = append(records, record)
		// Claim the rest. A null is accepted only after non-null claims of
		// every created bead (so never before a non-null claim), and the
		// drain must end in a null within its bound.
		claimed := []string{firstClaim}
		drained := false
		for i := 2; i < 10 && !drained; i++ {
			h.renew()
			id := claimRef(t, "drain claims", c.call(claimer, "claimer", "bead.claimNext", map[string]any{}, map[string]any{"project": project, "idempotencyKey": idem(fmt.Sprintf("f3-claim-%d", i))}))
			switch {
			case id != "":
				claimed = append(claimed, id)
			case len(claimed) < len(created):
				t.Fatalf("drain claims: a null result while a created bead is unclaimed (claimed %v of %v)", claimed, created)
			default:
				drained = true
			}
		}
		if !drained {
			t.Fatalf("drain claims: claimNext never returned null after claiming %v", claimed)
		}
		slices.Sort(claimed)
		if want := slices.Sorted(slices.Values(created)); !slices.Equal(claimed, want) {
			t.Errorf("drain claims: claimed %v, want each created bead %v exactly once", claimed, want)
		}
		// Q5 null: a result of exactly null.
		do, empty := rpcCase(c, claimer, "claimer", "bead.claimNext", map[string]any{}, map[string]any{"project": project, "idempotencyKey": idem("f3-claim-null")})
		record = measure(t, h, recorder, "q5-null", match(claimerKey, owner.RouteRPC), do)
		if empty.Status != http.StatusOK || empty.Reply.Error != nil || string(empty.Reply.Result) != "null" {
			t.Errorf("q5-null: want a result of exactly null, got %s", describe(*empty))
		} else {
			record.Outcome = "null"
		}
		records = append(records, record)

		// Watch frame: the bead.created event of the watched bead.
		watcher := h.conn(calls)
		_, stream, _ := openWatch(t, h, watcher, reader, "reader")
		var watched string
		var watchedFrame []byte
		record = measure(t, h, recorder, "watch-frame", match(readerKey, owner.RouteWatch), func() (string, string, int) {
			watched = receiptRef(t, "create f3 watched", createBead(t, h, c, creator, "creator", "f3 watched"))
			frame, ok := stream.next(10 * time.Second)
			if !ok || frame.Err != nil || frame.Partial {
				t.Fatalf("watch frame: ok=%v %+v", ok, frame)
			}
			watchedFrame = frame.Bytes
			return digest(frame.Bytes), stream.Connection, stream.Status
		})
		if err := watchedEvent(watchedFrame, watched, "f3 watched"); err != nil {
			t.Errorf("watch-frame: %v", err)
		} else {
			record.Outcome = `bead.created event of ` + watched + ` "f3 watched"`
		}
		records = append(records, record)
		for _, record := range records {
			if record.Status != http.StatusOK {
				t.Errorf("%s: HTTP %d", record.Case, record.Status)
			}
		}

		// K2 deadline control: the exclusive side is held longer than the
		// admission budget; the release refuses with a measured wait at the
		// budget and no response bytes.
		budget := h.owner.Fence().Config().AdmissionBudget
		h.renew()
		hold, err := h.owner.Fence().BeginCommit(context.Background(), publication.CommitIntent{Control: true, Method: "test.hold"})
		if err != nil {
			t.Fatal(err)
		}
		started := time.Now()
		blocked := c.call(reader, "reader", "bead.ready", map[string]any{"limit": 50}, map[string]any{"project": project})
		elapsed := time.Since(started)
		hold.Aborted()
		refusedCall(t, blocked, http.StatusServiceUnavailable, "busy")
		var deadlineWait time.Duration
		for _, event := range recorder.Events() {
			if event.Kind == publication.EventAdmitRefused && event.Error == "deadline" {
				deadlineWait = time.Duration(event.WaitNanos)
			}
		}
		if deadlineWait < budget || deadlineWait > budget+250*time.Millisecond {
			t.Fatalf("deadline refusal waited %v, want about %v", deadlineWait, budget)
		}

		// K2 saturation control: both slots held by admitted frames paused
		// before their write; a third response is refused at staging with
		// no wait, then the paused frames complete. The paused frames are
		// released by open, which also runs at cleanup before the host's
		// servers close (cleanups run last-in first-out), so a failure inside
		// the pause window cannot leave a handler blocked in the hook.
		var paused sync.WaitGroup
		release := make(chan struct{})
		var opened sync.Once
		open := func() { opened.Do(func() { close(release) }) }
		t.Cleanup(open)
		var count sync.Mutex
		admittedFrames := 0
		h.hooks.set(nil, func(_ context.Context, info publication.FrameInfo) {
			if info.Route != owner.RouteRPC || len(info.Keys) != 1 || info.Keys[0] != readerKey {
				return
			}
			count.Lock()
			admittedFrames++
			mine := admittedFrames <= 2
			count.Unlock()
			if mine {
				paused.Done()
				<-release
			}
		}, nil)
		paused.Add(2)
		h.renew()
		var results []<-chan asyncCall
		for i := 0; i < 2; i++ {
			results = append(results, h.conn(calls).goCall(reader, "reader", "bead.ready", map[string]any{"limit": 50}, map[string]any{"project": project}))
		}
		allPaused := make(chan struct{})
		go func() {
			paused.Wait()
			close(allPaused)
		}()
		select {
		case <-allPaused:
		case <-time.After(20 * time.Second):
			t.Fatal("the two saturating frames were not admitted and paused")
		}
		saturatedStart := time.Now()
		saturated := h.conn(calls).call(reader, "reader", "bead.ready", map[string]any{"limit": 50}, map[string]any{"project": project})
		saturatedElapsed := time.Since(saturatedStart)
		open()
		first, second := await(t, results[0]), await(t, results[1])
		h.hooks.clear()
		refusedCall(t, saturated, http.StatusServiceUnavailable, "busy")
		if first.Status != http.StatusOK || second.Status != http.StatusOK {
			t.Fatalf("paused frames after saturation: %s / %s", describe(first), describe(second))
		}
		capacityRefusals := 0
		for _, event := range recorder.Events() {
			if event.Kind == publication.EventStageRefused && event.Error == "capacity" {
				capacityRefusals++
			}
		}
		if capacityRefusals == 0 {
			t.Fatal("no capacity refusal recorded")
		}
		slow := slowSinkControl(t, h, recorder, reader, readerKey, creator)
		stats := h.owner.Fence().Stats()
		ev.write("slow-sink", slow)
		ev.write("releases", records)
		ev.write("controls", map[string]any{
			"admissionBudget": budget.String(), "deadlineWait": deadlineWait.String(), "deadlineClientElapsed": elapsed.String(), "deadlineRefusal": blocked,
			"saturatedClientElapsed": saturatedElapsed.String(), "saturatedRefusal": saturated, "capacityRefusals": capacityRefusals, "stats": stats,
		})
		ev.note("Each release case asserts its JSON-RPC result or watch event, recorded as the release record's outcome: write-receipt one ref; q4-page lists both created beads; q6-count is 2; q5-claim claims a created bead (the drain then claims the other and ends in null); q5-null is exactly null; watch-frame carries the bead.created event of \"f3 watched\".")
		ev.note("q6-grouped is an expected refusal, not a grouped count: the host serves the unmigrated public catalog, which has neither _meta.scope nor groupByType, so the request is refused at parameter validation with invalid_params (unknown member \"scope\"), a JSON-RPC error in HTTP 200 that is released through the fence like a result. No grouped count can be requested on this fixture.")
	})
}

// smallBufferListener shrinks the kernel send buffer of every accepted
// connection, so a peer that stops reading blocks the server's write.
type smallBufferListener struct{ net.Listener }

func (l smallBufferListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err == nil {
		if tcp, ok := conn.(*net.TCPConn); ok {
			_ = tcp.SetWriteBuffer(4 << 10)
		}
	}
	return conn, err
}

// slowSinkRecord is the evidence of the slow-sink control.
type slowSinkRecord struct {
	ResponseBytes   int                   `json:"responseBytes"`
	Frame           publication.FrameInfo `json:"frame"`
	WriteEndError   string                `json:"writeEndError"`
	BlockedFor      string                `json:"blockedFor"`
	FrameLifetime   string                `json:"frameLifetime"`
	OutstandingLeft int                   `json:"outstandingFramesAfter"`
}

// slowSinkControl serves the owner on a listener with tiny send buffers and
// requests a large Q4 page from a raw client with a tiny receive buffer that
// never reads. The admitted frame's write must end with a deadline error at
// its admitted lifetime and release its reservation (K2 finite write
// deadline), instead of holding the slot indefinitely.
func slowSinkControl(t *testing.T, h *host, recorder *publication.Recorder, reader string, readerKey publication.Key, creator string) slowSinkRecord {
	t.Helper()
	c := h.conn(nil)
	big := strings.Repeat("v1fence slow sink payload ", 400)
	for i := 0; i < 24; i++ {
		createBead(t, h, c, creator, "creator", fmt.Sprintf("%s %02d", big, i))
	}
	server := httptest.NewUnstartedServer(nil)
	server.Config = h.owner.HTTPServer()
	server.Listener = smallBufferListener{server.Listener}
	server.Start()
	defer server.Close()
	h.renew()
	body := []byte(`{"jsonrpc":"2.0","id":1,"method":"bead.ready","params":{"limit":100,"_meta":{"project":"` + project + `"}}}`)
	raw, err := net.Dial("tcp", server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	if tcp, ok := raw.(*net.TCPConn); ok {
		_ = tcp.SetReadBuffer(1 << 10)
	}
	mark := recorder.Mark()
	request := "POST " + httpjson.Path + " HTTP/1.1\r\nHost: " + server.Listener.Addr().String() + "\r\nPlug-RPC: 1\r\nContent-Type: application/json\r\nAuthorization: Bearer " + reader +
		"\r\nContent-Length: " + strconv.Itoa(len(body)) + "\r\n\r\n"
	if _, err := raw.Write(append([]byte(request), body...)); err != nil {
		t.Fatal(err)
	}
	// Never read: wait for the admitted frame's write to end.
	start := time.Now()
	deadline := start.Add(h.owner.Fence().Config().FrameLifetime + 15*time.Second)
	var record slowSinkRecord
	for record.WriteEndError == "" {
		if time.Now().After(deadline) {
			t.Fatalf("the slow sink's admitted write never ended (outstanding %d)", h.owner.Fence().Stats().OutstandingFrames)
		}
		for _, event := range recorder.Since(mark) {
			if event.Source != publication.SourceFence || event.Route != "rpc" {
				continue
			}
			if event.Kind == publication.EventStage && len(event.Keys) == 1 && event.Keys[0] == readerKey {
				record.Frame = publication.FrameInfo{Route: event.Route, Connection: event.Connection, Stream: event.Stream, Sequence: event.Sequence, Length: event.Length, Digest: event.Digest}
			}
			if event.Kind == publication.EventWriteEnd && record.Frame.Stream != "" && event.Stream == record.Frame.Stream && event.Error != "" {
				record.WriteEndError = event.Error
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	record.BlockedFor = time.Since(start).Round(time.Millisecond).String()
	record.ResponseBytes = record.Frame.Length
	record.FrameLifetime = h.owner.Fence().Config().FrameLifetime.String()
	if record.ResponseBytes < 64<<10 {
		t.Fatalf("slow-sink response is too small to block: %d bytes", record.ResponseBytes)
	}
	waitIdle := time.Now().Add(5 * time.Second)
	for h.owner.Fence().Stats().OutstandingFrames != 0 && time.Now().Before(waitIdle) {
		time.Sleep(10 * time.Millisecond)
	}
	record.OutstandingLeft = h.owner.Fence().Stats().OutstandingFrames
	if record.OutstandingLeft != 0 {
		t.Fatalf("the slow sink's frame kept its reservation: %d outstanding", record.OutstandingLeft)
	}
	return record
}
