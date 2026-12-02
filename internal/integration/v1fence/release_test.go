package v1fence_test

import (
	"context"
	"fmt"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/publication"
	"github.com/buildbetter-app/plugs/internal/server/owner"
)

// releaseRecord is the evidence for one public response released through the
// fence: the staged binding, engine samples taken at the staged point (after
// the domain call, before admission) and after the client read the bytes,
// and the trace window from stage to write_end.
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
	after := h.probe.sample(t)
	h.hooks.clear()
	info, before := sampler.result(t)
	record := releaseRecord{Case: name, Frame: info, Before: before, After: after, BodySHA256: bodyDigest, Connection: connection, Status: status}
	record.SameEngine, record.EngineDiff = h.probe.sameWrites(before, after)
	if !record.SameEngine {
		t.Errorf("%s: engine write during release: %s", name, record.EngineDiff)
	}
	if bodyDigest != info.Digest {
		t.Errorf("%s: socket bytes %s differ from the admitted frame %s", name, bodyDigest, info.Digest)
	}
	events := recorder.Events()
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

func rpcCase(c *conn, token, label, method string, params, meta map[string]any) func() (string, string, int) {
	return func() (string, string, int) {
		call := c.call(token, label, method, params, meta)
		return call.BodySHA256, call.Connection, call.Status
	}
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

		// Write receipt.
		records = append(records, measure(t, h, recorder, "write-receipt", match(creatorKey, owner.RouteRPC), rpcCase(c, creator, "creator", "bead.create",
			map[string]any{"type": "issue", "fields": map[string]any{"title": "f3 one"}}, map[string]any{"project": project, "idempotencyKey": idem("f3-one"), "return": "full"})))
		createBead(t, h, c, creator, "creator", "f3 two")

		// Q4 page.
		records = append(records, measure(t, h, recorder, "q4-page", match(readerKey, owner.RouteRPC), rpcCase(c, reader, "reader", "bead.ready",
			map[string]any{"limit": 50}, map[string]any{"project": project})))
		// Q6 count.
		records = append(records, measure(t, h, recorder, "q6-count", match(readerKey, owner.RouteRPC), rpcCase(c, reader, "reader", "bead.ready",
			map[string]any{"countOnly": true, "limit": 50}, map[string]any{"project": project})))
		// Q6 grouped count (typed scope); its typed outcome is released too.
		records = append(records, measure(t, h, recorder, "q6-grouped", match(readerKey, owner.RouteRPC), rpcCase(c, reader, "reader", "bead.ready",
			map[string]any{"countOnly": true, "groupByType": true, "limit": 50}, map[string]any{"project": project, "scope": map[string]any{"type": "project", "id": project}})))
		// Q5 claim, then claim the rest, then Q5 null.
		records = append(records, measure(t, h, recorder, "q5-claim", match(claimerKey, owner.RouteRPC), rpcCase(c, claimer, "claimer", "bead.claimNext",
			map[string]any{}, map[string]any{"project": project, "idempotencyKey": idem("f3-claim-1")})))
		for i := 2; i < 10; i++ {
			h.renew()
			call := c.call(claimer, "claimer", "bead.claimNext", map[string]any{}, map[string]any{"project": project, "idempotencyKey": idem(fmt.Sprintf("f3-claim-%d", i))})
			if call.Status != http.StatusOK || call.Reply.Error != nil {
				t.Fatalf("drain claims: %s", describe(call))
			}
			if string(call.Reply.Result) == "null" {
				break
			}
		}
		records = append(records, measure(t, h, recorder, "q5-null", match(claimerKey, owner.RouteRPC), rpcCase(c, claimer, "claimer", "bead.claimNext",
			map[string]any{}, map[string]any{"project": project, "idempotencyKey": idem("f3-claim-null")})))

		// Watch frame.
		watcher := h.conn(calls)
		_, stream, _ := openWatch(t, h, watcher, reader, "reader")
		records = append(records, measure(t, h, recorder, "watch-frame", match(readerKey, owner.RouteWatch), func() (string, string, int) {
			createBead(t, h, c, creator, "creator", "f3 watched")
			frame, ok := stream.next(10 * time.Second)
			if !ok || frame.Err != nil || frame.Partial {
				t.Fatalf("watch frame: ok=%v %+v", ok, frame)
			}
			return digest(frame.Bytes), stream.Connection, stream.Status
		}))
		for _, record := range records {
			if record.Case != "q6-grouped" && record.Status != http.StatusOK {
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
		// no wait, then the paused frames complete.
		var paused sync.WaitGroup
		release := make(chan struct{})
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
		results := make(chan wireCall, 2)
		for i := 0; i < 2; i++ {
			conn := h.conn(calls)
			go func() {
				results <- conn.call(reader, "reader", "bead.ready", map[string]any{"limit": 50}, map[string]any{"project": project})
			}()
		}
		paused.Wait()
		saturatedStart := time.Now()
		saturated := h.conn(calls).call(reader, "reader", "bead.ready", map[string]any{"limit": 50}, map[string]any{"project": project})
		saturatedElapsed := time.Since(saturatedStart)
		close(release)
		first, second := <-results, <-results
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
		stats := h.owner.Fence().Stats()
		ev.write("releases", records)
		ev.write("controls", map[string]any{
			"admissionBudget": budget.String(), "deadlineWait": deadlineWait.String(), "deadlineClientElapsed": elapsed.String(), "deadlineRefusal": blocked,
			"saturatedClientElapsed": saturatedElapsed.String(), "saturatedRefusal": saturated, "capacityRefusals": capacityRefusals, "stats": stats,
		})
		ev.note("q6-grouped records whatever typed outcome the unmigrated fixture returns for groupByType; it is released through the fence either way")
	})
}
