package gateattest

import (
	"bytes"
	"context"
	"encoding/json"
	"slices"
	"sync"
	"testing"

	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// Receipt-first replay under concurrency. A call reads its receipt first,
// on the snapshot it pins for planning; planning then reads the epoch's
// records at their latest committed state, and the locked half rechecks
// under its locks. An execution of the very same request (same principal,
// method and key; a lost-reply retry and its original) can commit inside
// either window. The tests below force each window deterministically with a
// one-shot hook and require the answer a call that started after that
// commit gets: the original result bytes for the same request and
// idempotency_key_reused for a changed one, with nothing written by the
// overlapping call.

// peekHook is a labelled test wrapper around the production checkpoint
// storage port: it forwards every call and runs one armed hook immediately
// before the first Peek of one key.
type peekHook struct {
	Storage
	mu    sync.Mutex
	key   string
	hook  func()
	fired int
}

func (s *peekHook) arm(key string, hook func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.key, s.hook = key, hook
}

func (s *peekHook) Peek(ctx context.Context, key string) (driver.Checkpoint, error) {
	s.mu.Lock()
	var hook func()
	if key == s.key && s.hook != nil {
		hook, s.hook = s.hook, nil
		s.fired++
	}
	s.mu.Unlock()
	if hook != nil {
		hook()
	}
	return s.Storage.Peek(ctx, key)
}

func (s *peekHook) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.fired
}

// overlappingWriter is a second writer over the fixture's audited store,
// lease and ports, standing for another handler of the same host serving
// the overlapping call, whose storage port carries a peek hook.
func overlappingWriter(t *testing.T, f *writerFixture) (*Writer, *peekHook) {
	t.Helper()
	hooked := &peekHook{Storage: f.storage}
	w, err := NewWriter(f.audit, f.h.lease, Ports{Principals: f.principals, Presence: f.presence, Authority: f.authority, Fence: f.fence,
		Instances: f.instances, Policies: f.policies, GateNode: f.node, Storage: hooked, Clock: f.clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	return w, hooked
}

// requireTerminalOriginal requires the original execution to have settled
// the epoch with outcome, as a fresh execution.
func requireTerminalOriginal(t *testing.T, label string, out AttestOutcome, err error, outcome Outcome) {
	t.Helper()
	if err != nil {
		t.Fatalf("%s: the original execution: %v", label, err)
	}
	result, derr := DecodeResult(out.Result)
	if derr != nil || out.Replayed || result.Decision == nil || result.Decision.Outcome != outcome {
		t.Fatalf("%s: the original did not settle the epoch with %s: %s (%v)", label, outcome, out.Result, derr)
	}
}

// TestWriterReplayRacePlanning commits a terminal original (service:ci2's
// veto, ci_fail) inside an overlapping call's planning window: after the
// overlapping call pinned its snapshot and found no receipt there, and
// immediately before its first Peek of the epoch's decision key. Planning
// then sees the settled epoch. The identical request replays the original
// result bytes, and a changed request under the same key (ci_pass) refuses
// idempotency_key_reused, exactly as when sent after the original; neither
// writes anything or begins a fence admission. Control: the same window
// with a pending original replays too.
func TestWriterReplayRacePlanning(t *testing.T) {
	forEngines(t, func(t *testing.T, h *testHost) {
		f := newWriterFixture(t, h)
		f.seedGate(t, "2", nil)
		f.seedGate(t, "3", nil)
		overlapping, hooked := overlappingWriter(t, f)

		// 1. The identical request overlapping its terminal original.
		key := testKey("race/planning/identical")
		f.scopes["service:ci2 "+key] = [2]string{"service:ci2", key}
		req := f.request(t, attestArgs{gate: "review-1", statement: StatementCIFail}, key)
		var original AttestOutcome
		var originalErr error
		var afterOriginal map[string]string
		var ticketsAfterOriginal int
		hooked.arm(keyOf(DecisionKey(testNode("review-1"), 1)), func() {
			original, originalErr = f.writer.Attest(h.ctx, testCI2, req)
			afterOriginal, ticketsAfterOriginal = f.image(t), f.fence.count()
		})
		mark := f.audit.mark()
		out, err := overlapping.Attest(h.ctx, testCI2, req)
		if hooked.count() != 1 {
			t.Fatalf("identical: the window hook fired %d times, want 1", hooked.count())
		}
		requireTerminalOriginal(t, "identical", original, originalErr, OutcomeFailure)
		if err != nil || !out.Replayed || !bytes.Equal(out.Result, original.Result) || out.Revision.String() != original.Revision.String() {
			t.Fatalf("identical: the overlapping retry did not replay the original bytes: %+v %v", out, err)
		}
		if txs := f.audit.since(mark); len(txs) != 1 || !slices.Equal(txs[0].committed(), []string{"Commit"}) {
			t.Fatalf("identical: want only the original's commit, got %d write transactions", len(txs))
		}
		if f.fence.count() != ticketsAfterOriginal {
			t.Errorf("identical: the overlapping retry began a fence admission")
		}
		f.assertUnchanged(t, afterOriginal, "identical: the overlapping retry")
		if again, err := f.writer.Attest(h.ctx, testCI2, req); err != nil || !again.Replayed || !bytes.Equal(again.Result, original.Result) {
			t.Fatalf("identical: a later identical call did not replay: %+v %v", again, err)
		}

		// 2. A changed request under the same key overlapping the original.
		key = testKey("race/planning/changed")
		f.scopes["service:ci2 "+key] = [2]string{"service:ci2", key}
		first := f.request(t, attestArgs{gate: "review-2", statement: StatementCIFail}, key)
		changed := f.request(t, attestArgs{gate: "review-2", statement: StatementCIPass}, key)
		hooked.arm(keyOf(DecisionKey(testNode("review-2"), 1)), func() {
			original, originalErr = f.writer.Attest(h.ctx, testCI2, first)
			afterOriginal, ticketsAfterOriginal = f.image(t), f.fence.count()
		})
		mark = f.audit.mark()
		_, err = overlapping.Attest(h.ctx, testCI2, changed)
		if hooked.count() != 2 {
			t.Fatalf("changed: the window hook fired %d times in all, want 2", hooked.count())
		}
		requireTerminalOriginal(t, "changed", original, originalErr, OutcomeFailure)
		if got := refusalOf(t, err); got.Code != CodeIdempotencyKeyReused {
			t.Fatalf("changed: the overlapping changed request refused %+v, want idempotency_key_reused", got)
		}
		if txs := f.audit.since(mark); len(txs) != 1 {
			t.Fatalf("changed: want only the original's commit, got %d write transactions", len(txs))
		}
		if f.fence.count() != ticketsAfterOriginal {
			t.Errorf("changed: the overlapping changed request began a fence admission")
		}
		f.assertUnchanged(t, afterOriginal, "changed: the overlapping changed request")
		if _, err := f.writer.Attest(h.ctx, testCI2, changed); refusalOf(t, err).Code != CodeIdempotencyKeyReused {
			t.Fatalf("changed: the same changed request sent later: %v", err)
		}

		// 3. Control: a pending original in the same window replays.
		key = testKey("race/planning/pending")
		f.scopes["service:ci "+key] = [2]string{"service:ci", key}
		pending := f.request(t, attestArgs{gate: "review-3", statement: StatementCIPass}, key)
		hooked.arm(keyOf(DecisionKey(testNode("review-3"), 1)), func() {
			original, originalErr = f.writer.Attest(h.ctx, testCI, pending)
			afterOriginal = f.image(t)
		})
		out, err = overlapping.Attest(h.ctx, testCI, pending)
		if originalErr != nil || hooked.count() != 3 {
			t.Fatalf("pending: original %v, hook fired %d times in all", originalErr, hooked.count())
		}
		if result, derr := DecodeResult(original.Result); derr != nil || result.Decision != nil {
			t.Fatalf("pending: the original was not pending: %s", original.Result)
		}
		if err != nil || !out.Replayed || !bytes.Equal(out.Result, original.Result) {
			t.Fatalf("pending: the overlapping retry did not replay: %+v %v", out, err)
		}
		f.assertUnchanged(t, afterOriginal, "pending: the overlapping retry")
	})
}

// TestWriterReplayRaceLocked commits a terminal original inside an
// overlapping call's locked window: the overlapping call planned completely
// (its expectation on the gate revision held on its snapshot) and the
// original commits, moving the gate, before the overlapping call takes its
// locks. Under the locks the call's receipt is checked first, so the
// identical request replays the original bytes and a changed request under
// the same key refuses idempotency_key_reused, rather than either failing
// its now stale gate expectation; neither stages or commits anything.
func TestWriterReplayRaceLocked(t *testing.T) {
	forEngines(t, func(t *testing.T, h *testHost) {
		f := newWriterFixture(t, h)
		f.seedGate(t, "2", nil)
		expectGate := func(gate string) []any {
			revision := h.records(t, testNode(gate)).Revision
			return []any{map[string]any{"ref": map[string]string{"id": gate}, "revision": json.RawMessage(revision.String())}}
		}

		// 1. The identical request, carrying a gate expectation.
		key := testKey("race/locked/identical")
		f.scopes["service:ci2 "+key] = [2]string{"service:ci2", key}
		args := attestArgs{gate: "review-1", statement: StatementCIFail, expect: expectGate("review-1")}
		var original AttestOutcome
		var originalErr error
		var afterOriginal map[string]string
		f.principals.arm("service:ci2", func() {
			original, originalErr = f.attest(t, testCI2, args, key)
			afterOriginal = f.image(t)
		})
		mark := f.audit.mark()
		out, err := f.attest(t, testCI2, args, key)
		requireTerminalOriginal(t, "identical", original, originalErr, OutcomeFailure)
		if err != nil || !out.Replayed || !bytes.Equal(out.Result, original.Result) || out.Revision.String() != original.Revision.String() {
			t.Fatalf("identical: the overlapping retry with a gate expectation did not replay the original bytes: %+v %v", out, err)
		}
		txs := f.audit.since(mark)
		if len(txs) != 2 || !slices.Equal(txs[0].committed(), []string{"Commit"}) || len(txs[1].committed()) != 0 || len(txs[1].staged) != 0 ||
			!slices.Contains(txs[1].callLog(), "Head") {
			t.Fatalf("identical: want the original's commit, then one locked attempt that staged and committed nothing (%d transactions)", len(txs))
		}
		if f.fence.count() != 1 {
			t.Errorf("identical: the overlapping retry began a fence admission: %v", f.fence.events())
		}
		f.assertUnchanged(t, afterOriginal, "identical: the overlapping retry")

		// 2. A changed request under the same key, carrying the expectation.
		key = testKey("race/locked/changed")
		f.scopes["service:ci2 "+key] = [2]string{"service:ci2", key}
		expect := expectGate("review-2")
		first := attestArgs{gate: "review-2", statement: StatementCIFail, expect: expect}
		changed := attestArgs{gate: "review-2", statement: StatementCIPass, expect: expect}
		f.principals.arm("service:ci2", func() {
			original, originalErr = f.attest(t, testCI2, first, key)
			afterOriginal = f.image(t)
		})
		mark, tickets := f.audit.mark(), f.fence.count()
		_, err = f.attest(t, testCI2, changed, key)
		requireTerminalOriginal(t, "changed", original, originalErr, OutcomeFailure)
		if got := refusalOf(t, err); got.Code != CodeIdempotencyKeyReused {
			t.Fatalf("changed: the overlapping changed request refused %+v, want idempotency_key_reused", got)
		}
		txs = f.audit.since(mark)
		if len(txs) != 2 || len(txs[1].committed()) != 0 || len(txs[1].staged) != 0 {
			t.Fatalf("changed: want the original's commit, then one locked attempt that staged and committed nothing (%d transactions)", len(txs))
		}
		if f.fence.count() != tickets+1 {
			t.Errorf("changed: admissions %d, want only the original's", f.fence.count()-tickets)
		}
		f.assertUnchanged(t, afterOriginal, "changed: the overlapping changed request")
	})
}
