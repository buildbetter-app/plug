package publication

import (
	"context"
	"errors"
	"testing"
	"time"
)

// Ordering (a): a frame admitted before a keyed stop is still written after
// the stop is installed, on its connection, with its sequence and its exact
// bytes (K2: an earlier admitted frame may drain within its lifetime).
func TestOrderingFrameAdmittedBeforeAStopStillWrites(t *testing.T) {
	f, recorder := newOpenFence(t, Config{})
	key := CredentialKey("bearer-ordering-a")
	body := `{"jsonrpc":"2.0","id":41,"result":{"items":[1,2,3]}}`
	admitted := admitFrame(t, f, testFrame("conn-a", "page", 41, body, key))

	record := stopRecord(key, "stop-ordering-a", 1)
	installStop(t, f, record)
	if got, denied := f.Denied(key); !denied || got != record {
		t.Fatalf("Denied = %+v, %v", got, denied)
	}
	// A new admission for the key after the stop is refused...
	if _, err := stageFrame(t, f, testFrame("conn-a", "next-page", 42, body, key)).Admit(context.Background()); !errors.Is(err, ErrStopped) {
		t.Fatalf("admission after the stop = %v, want ErrStopped", err)
	}
	// ...while the frame admitted before it still drains, unchanged.
	if got := writeAll(t, admitted); string(got) != body {
		t.Fatalf("transport received %q, want %q", got, body)
	}
	if info := admitted.Info(); info.Sequence != 41 || info.Connection != "conn-a" || info.Digest != digestOf([]byte(body)) {
		t.Fatalf("admitted binding = %+v", info)
	}
	events := recorder.Events()
	admit := oneEvent(t, events, EventAdmit, "page")
	installed := oneEvent(t, events, EventDenyInstalled, "stop-ordering-a")
	begin := oneEvent(t, events, EventWriteBegin, "page")
	if !(admit.Seq < installed.Seq && installed.Seq < begin.Seq) || begin.Sequence != 41 {
		t.Fatalf("trace admit=%d deny=%d write=%d (sequence %d)", admit.Seq, installed.Seq, begin.Seq, begin.Sequence)
	}
}

// Ordering (b): a frame staged before a keyed stop and admitted after it is
// refused, and no byte of it can be written.
func TestOrderingFrameStagedBeforeAStopIsRefused(t *testing.T) {
	f, recorder := newOpenFence(t, Config{})
	ctx := context.Background()
	key := CredentialKey("bearer-ordering-b")
	body := `{"jsonrpc":"2.0","id":7,"result":{"claimed":"issue-7"}}`
	staged := stageFrame(t, f, testFrame("conn-b", "claim", 7, body, key))
	record := stopRecord(key, "stop-ordering-b", 1)
	installStop(t, f, record)

	admitted, err := staged.Admit(ctx)
	var stopped *StoppedError
	if admitted != nil || !errors.As(err, &stopped) || stopped.Record != record {
		t.Fatalf("Admit after the stop = %v, %v; want the stop's refusal and no write capability", admitted, err)
	}
	assertIdle(t, f, "after the refusal")
	digest := digestOf([]byte(body))
	for _, event := range recorder.Events() {
		if (event.Kind == EventWriteBegin || event.Kind == EventWriteEnd || event.Kind == EventAdmit) && event.Digest == digest {
			t.Fatalf("stale frame reached %s", event.Kind)
		}
	}
	// A retry stages afresh and rechecks current authority: still refused.
	if _, err := stageFrame(t, f, testFrame("conn-retry", "claim", 7, body, key)).Admit(ctx); !errors.Is(err, ErrStopped) {
		t.Fatalf("retry = %v, want ErrStopped", err)
	}
	// Frames that do not depend on the key are unaffected.
	if got := writeAll(t, admitFrame(t, f, testFrame("conn-b", "unrelated", 1, "unrelated", CredentialKey("bearer-unrelated")))); string(got) != "unrelated" {
		t.Fatalf("unrelated frame wrote %q", got)
	}
}

// Ordering (c): the ordinary commit check refuses a stopped key and passes
// otherwise.
func TestCheckCommitComparesTheStopSet(t *testing.T) {
	f, recorder := newOpenFence(t, Config{})
	keyA, keyB := CredentialKey("bearer-commit-a"), CredentialKey("bearer-commit-b")
	ctx := WithRequest(WithKeys(context.Background(), keyA, keyB), "request-1")
	if err := f.CheckCommit(ctx); err != nil {
		t.Fatalf("CheckCommit before the stop: %v", err)
	}
	checked := oneEvent(t, recorder.Events(), EventCommitChecked, "request-1")
	if !sameKeys(checked.Keys, []Key{keyA, keyB}) || checked.Term != 1 {
		t.Fatalf("commit_checked = %+v", checked)
	}

	record := stopRecord(keyB, "stop-commit-b", 1)
	installStop(t, f, record)
	err := f.CheckCommit(ctx)
	var stopped *StoppedError
	if !errors.As(err, &stopped) || stopped.Record != record {
		t.Fatalf("CheckCommit after the stop = %v, want the stop's refusal", err)
	}
	refused := oneEvent(t, recorder.Events(), EventCommitRefused, "request-1")
	if refused.Error != "stopped" || !sameKeys(refused.Keys, []Key{keyA, keyB}) {
		t.Fatalf("commit_refused = %+v", refused)
	}
	if err := f.CheckCommit(WithKeys(context.Background(), keyA)); err != nil {
		t.Fatalf("CheckCommit for an unstopped key: %v", err)
	}
	if err := f.CheckCommit(context.Background()); err != nil {
		t.Fatalf("CheckCommit without keys: %v", err)
	}
	var nilCtx context.Context
	if err := f.CheckCommit(nilCtx); !errors.Is(err, ErrInvalid) {
		t.Fatalf("CheckCommit(nil) = %v", err)
	}
	if stats := f.Stats(); stats.CommitRefusals != 1 {
		t.Fatalf("CommitRefusals = %d, want 1", stats.CommitRefusals)
	}
}

// Ordering (c): a commit check made while its writer holds a ticket joins
// that ticket instead of acquiring the fence again.
func TestCheckCommitJoinsABoundTicket(t *testing.T) {
	const budget = 100 * time.Millisecond
	f, _ := newOpenFence(t, Config{PublicationBudget: budget})
	keyA, keyB := CredentialKey("bearer-join-a"), CredentialKey("bearer-join-b")
	installStop(t, f, stopRecord(keyB, "stop-join-b", 1))
	ticket, err := f.BeginCommit(context.Background(), CommitIntent{Keys: []Key{keyA}, Method: "gate.attest"})
	if err != nil {
		t.Fatalf("BeginCommit: %v", err)
	}
	joined := WithTicket(WithKeys(context.Background(), keyA), ticket)
	if TicketFrom(joined) != ticket {
		t.Fatal("TicketFrom did not return the bound ticket")
	}
	// The exclusive side is held by this goroutine's ticket: only a joined
	// comparison can pass here.
	if err := f.CheckCommit(joined); err != nil {
		t.Fatalf("joined CheckCommit: %v", err)
	}
	if err := f.CheckCommit(WithTicket(WithKeys(context.Background(), keyB), ticket)); !errors.Is(err, ErrStopped) {
		t.Fatalf("joined CheckCommit for a stopped key = %v, want ErrStopped", err)
	}
	// Negative control: without the binding the check would wait out the
	// publication budget behind its own writer and refuse.
	start := time.Now()
	if err := f.CheckCommit(WithKeys(context.Background(), keyA)); !errors.Is(err, ErrDeadline) {
		t.Fatalf("unbound CheckCommit under a held ticket = %v, want ErrDeadline", err)
	}
	if elapsed := time.Since(start); elapsed < budget || elapsed > budget+2*time.Second {
		t.Fatalf("unbound CheckCommit refused after %v, want about %v", elapsed, budget)
	}
	ticket.Committed()
	// A finished ticket is not joined: the check acquires the shared side.
	if err := f.CheckCommit(joined); err != nil {
		t.Fatalf("CheckCommit with a finished ticket: %v", err)
	}
	if err := f.CheckCommit(WithTicket(WithKeys(context.Background(), keyB), ticket)); !errors.Is(err, ErrStopped) {
		t.Fatalf("CheckCommit with a finished ticket for a stopped key = %v", err)
	}
}

// A ticket bound to the context by another fence (another owner instance in
// the same process) must not stand in for this fence's own comparison.
func TestCheckCommitDoesNotJoinAnotherFencesTicket(t *testing.T) {
	a, _ := newOpenFence(t, Config{})
	b, _ := newOpenFence(t, Config{})
	key := CredentialKey("bearer-other-owner")
	record := stopRecord(key, "stop-other-owner", 1)
	installStop(t, b, record)
	ticket, err := a.BeginCommit(context.Background(), CommitIntent{Method: "gate.attest"})
	if err != nil {
		t.Fatalf("BeginCommit: %v", err)
	}
	defer ticket.Aborted()
	err = b.CheckCommit(WithTicket(WithKeys(context.Background(), key), ticket))
	var stopped *StoppedError
	if !errors.As(err, &stopped) || stopped.Record != record {
		t.Fatalf("CheckCommit on the stopping fence with another fence's ticket = %v, want its stop", err)
	}
}

// Ordering (d): a commit gate takes the exclusive side, holds it across the
// native commit and installs its staged deny at Committed; a concurrent
// admission waits and then observes the deny.
func TestCommitGateInstallsItsDenyAtCommitted(t *testing.T) {
	f, recorder := newOpenFence(t, Config{AdmissionBudget: testTimeout, PublicationBudget: testTimeout})
	ctx := context.Background()
	key := CredentialKey("bearer-gate")
	record := stopRecord(key, "stop-gate", 1)
	gate := f.Gate(CommitIntent{Method: "identity.stop", Request: "stop-request-gate"})
	if gate.Ticket() != nil || gate.Term() != 0 || gate.Wait() != 0 {
		t.Fatal("an unacquired gate reports a ticket")
	}
	gate.Committed() // no-ops before Acquire
	gate.Aborted()
	if err := gate.Deny(record); err != nil {
		t.Fatalf("Deny before Acquire: %v", err)
	}
	if err := gate.Deny(StopRecord{Key: key}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("Deny with an incomplete record = %v", err)
	}
	if err := gate.Acquire(ctx); err != nil {
		t.Fatalf("Acquire: %v", err)
	}
	if ticket := gate.Ticket(); ticket == nil || !ticket.Active() || gate.Term() != 1 {
		t.Fatalf("after Acquire ticket=%v term=%d", ticket, gate.Term())
	}
	// The native driver may run its pre-COMMIT callback again: the second
	// Acquire rechecks under the held side without waiting on itself.
	if err := gate.Acquire(ctx); err != nil {
		t.Fatalf("second Acquire: %v", err)
	}
	if readers, _, writer := gateCounts(f.gate); !writer || readers != 0 {
		t.Fatalf("gate readers=%d writer=%v, want the exclusive side held", readers, writer)
	}
	if _, denied := f.Denied(key); denied {
		t.Fatal("deny visible before the native commit was confirmed")
	}

	staged := stageFrame(t, f, testFrame("conn", "protected", 1, "protected", key))
	waiter := newBlockSignal(ctx)
	done := admitAsync(staged, waiter)
	awaitSignal(t, waiter.blocked, "admission to wait for the commit")
	select {
	case result := <-done:
		t.Fatalf("admission completed while the commit held the fence: %v", result.err)
	default:
	}
	gate.Committed()

	result := awaitAdmit(t, done)
	var stopped *StoppedError
	if !errors.As(result.err, &stopped) || stopped.Record != record {
		t.Fatalf("admission after the commit = %v, want the installed deny", result.err)
	}
	if got, denied := f.Denied(key); !denied || got != record {
		t.Fatalf("Denied = %+v, %v", got, denied)
	}
	if err := gate.Acquire(ctx); !errors.Is(err, ErrInvalid) {
		t.Fatalf("Acquire after Committed = %v, want ErrInvalid", err)
	}
	if err := gate.Deny(stopRecord(CredentialKey("late"), "stop-late", 2)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("Deny after Committed = %v, want ErrInvalid", err)
	}
	gate.Committed() // a second Committed must not release the side again
	gate.Aborted()
	if readers, waiting, writer := gateCounts(f.gate); readers != 0 || waiting != 0 || writer {
		t.Fatalf("gate readers=%d waiting=%d writer=%v after the commit", readers, waiting, writer)
	}
	if gate.Wait() > testTimeout {
		t.Fatalf("gate wait %v", gate.Wait())
	}

	events := recorder.Events()
	begin := oneEvent(t, events, EventCommitBegin, "stop-request-gate")
	installed := oneEvent(t, events, EventDenyInstalled, "stop-gate")
	committed := oneEvent(t, events, EventCommitted, "stop-request-gate")
	refused := oneEvent(t, events, EventAdmitRefused, "protected")
	if !(begin.Seq < installed.Seq && installed.Seq < committed.Seq && committed.Seq < refused.Seq) {
		t.Fatalf("trace begin=%d deny=%d committed=%d refused=%d", begin.Seq, installed.Seq, committed.Seq, refused.Seq)
	}
	if begin.Method != "identity.stop" || committed.Method != "identity.stop" {
		t.Fatalf("commit events = %+v, %+v", begin, committed)
	}
}

// Ordering (d): an aborted commit installs nothing; the waiting admission
// proceeds under the old stop set.
func TestCommitGateAbortedInstallsNothing(t *testing.T) {
	f, recorder := newOpenFence(t, Config{AdmissionBudget: testTimeout})
	ctx := context.Background()
	key := CredentialKey("bearer-aborted")
	gate := f.Gate(CommitIntent{Method: "identity.stop", Request: "stop-request-aborted"})
	if err := gate.Acquire(ctx); err != nil {
		t.Fatalf("Acquire: %v", err)
	}
	// A deny staged after Acquire joins the held ticket.
	if err := gate.Deny(stopRecord(key, "stop-aborted", 1)); err != nil {
		t.Fatalf("Deny after Acquire: %v", err)
	}
	staged := stageFrame(t, f, testFrame("conn", "survivor", 1, "survivor", key))
	waiter := newBlockSignal(ctx)
	done := admitAsync(staged, waiter)
	awaitSignal(t, waiter.blocked, "admission to wait for the commit")
	gate.Aborted()

	result := awaitAdmit(t, done)
	if result.err != nil {
		t.Fatalf("admission after an aborted commit: %v", result.err)
	}
	if got := writeAll(t, result.admitted); string(got) != "survivor" {
		t.Fatalf("wrote %q", got)
	}
	if _, denied := f.Denied(key); denied {
		t.Fatal("an aborted commit installed its deny")
	}
	events := recorder.Events()
	if installed := eventsOf(events, EventDenyInstalled); len(installed) != 0 {
		t.Fatalf("deny_installed after an abort: %+v", installed)
	}
	aborted := oneEvent(t, events, EventAborted, "stop-request-aborted")
	admit := oneEvent(t, events, EventAdmit, "survivor")
	if aborted.Seq > admit.Seq {
		t.Fatalf("trace aborted=%d admit=%d", aborted.Seq, admit.Seq)
	}
	if stats := f.Stats(); stats.Denies != 0 {
		t.Fatalf("Denies = %d", stats.Denies)
	}
}

// A refused gate stays refused, and a gate that never acquired is inert.
func TestCommitGateRefusalIsFinal(t *testing.T) {
	f := newTestFence(t, Config{})
	ctx := context.Background()
	gate := f.Gate(CommitIntent{Method: "identity.stop"})
	gate.Indeterminate("never acquired")
	if f.Status().Latched {
		t.Fatal("an unacquired gate latched the fence")
	}
	if err := gate.Acquire(ctx); !errors.Is(err, ErrNotServing) {
		t.Fatalf("Acquire before open = %v", err)
	}
	openTerm(t, f, 1)
	if err := gate.Acquire(ctx); !errors.Is(err, ErrNotServing) {
		t.Fatalf("Acquire on a refused gate = %v, want the original refusal", err)
	}
	fresh := f.Gate(CommitIntent{Method: "identity.stop"})
	if err := fresh.Acquire(ctx); err != nil {
		t.Fatalf("fresh gate: %v", err)
	}
	fresh.Aborted()
	var empty CommitGate
	if err := empty.Acquire(ctx); !errors.Is(err, ErrInvalid) {
		t.Fatalf("zero gate Acquire = %v", err)
	}
	var missing *CommitGate
	if err := missing.Acquire(ctx); !errors.Is(err, ErrInvalid) {
		t.Fatalf("nil gate Acquire = %v", err)
	}
}

// Denies are monotone: a later deny for an already denied key keeps the
// first durable stop, in separate publications and within one publication.
func TestDeniesAreMonotone(t *testing.T) {
	f, recorder := newOpenFence(t, Config{})
	ctx := context.Background()
	key := CredentialKey("bearer-monotone")
	first := stopRecord(key, "stop-first", 1)
	second := StopRecord{Key: key, StopID: "stop-second", Lifetime: "session", Term: 1, Sequence: 2}

	firstGate := f.Gate(CommitIntent{Method: "identity.stop", Request: "first"})
	if err := firstGate.Deny(first); err != nil {
		t.Fatalf("Deny: %v", err)
	}
	if err := firstGate.Acquire(ctx); err != nil {
		t.Fatalf("Acquire: %v", err)
	}
	firstGate.Committed()
	secondGate := f.Gate(CommitIntent{Method: "identity.stop", Request: "second"})
	if err := secondGate.Acquire(ctx); err != nil {
		t.Fatalf("Acquire: %v", err)
	}
	if err := secondGate.Deny(second); err != nil {
		t.Fatalf("Deny: %v", err)
	}
	secondGate.Committed()
	if got, denied := f.Denied(key); !denied || got != first {
		t.Fatalf("Denied = %+v, want the first stop %+v", got, first)
	}

	other := CredentialKey("bearer-monotone-batch")
	batchFirst := stopRecord(other, "stop-batch-first", 3)
	batchSecond := stopRecord(other, "stop-batch-second", 4)
	installStop(t, f, batchFirst, batchSecond)
	if got, _ := f.Denied(other); got != batchFirst {
		t.Fatalf("Denied within one publication = %+v, want %+v", got, batchFirst)
	}

	if stats := f.Stats(); stats.Denies != 2 {
		t.Fatalf("Denies = %d, want the two installed stops", stats.Denies)
	}
	// The trace reports exactly the installed stops, never the ignored ones.
	installed := eventsOf(recorder.Events(), EventDenyInstalled)
	if len(installed) != 2 || installed[0].Stream != "stop-first" || installed[1].Stream != "stop-batch-first" {
		t.Fatalf("deny_installed events = %+v, want stop-first and stop-batch-first only", installed)
	}
	if records := f.DeniedRecords(); len(records) != 2 || records[0] != first || records[1] != batchFirst {
		t.Fatalf("DeniedRecords = %+v", records)
	}
	if status := f.Status(); status.Denied != 2 {
		t.Fatalf("status = %+v", status)
	}
}

func TestDeniedRecordsAreOrderedByTermAndSequence(t *testing.T) {
	durable := []StopRecord{
		{Key: "credential:c", StopID: "stop-c", Lifetime: "credential", Term: 2, Sequence: 1},
		{Key: "credential:a", StopID: "stop-a", Lifetime: "credential", Term: 1, Sequence: 9},
		{Key: "credential:b", StopID: "stop-b", Lifetime: "credential", Term: 1, Sequence: 2},
	}
	f := newTestFence(t, Config{})
	openTerm(t, f, 3, durable...)
	records := f.DeniedRecords()
	want := []string{"stop-b", "stop-a", "stop-c"}
	if len(records) != len(want) {
		t.Fatalf("DeniedRecords = %+v", records)
	}
	for i, record := range records {
		if record.StopID != want[i] {
			t.Fatalf("DeniedRecords = %+v, want order %v", records, want)
		}
	}
	var missing *Fence
	if _, denied := missing.Denied("credential:a"); denied {
		t.Fatal("a nil fence reports a deny")
	}
	if _, denied := f.Denied(""); denied {
		t.Fatal("the empty key reports a deny")
	}
}

func TestTicketValidationAndNilSafety(t *testing.T) {
	f, _ := newOpenFence(t, Config{})
	ctx := context.Background()
	var nilCtx context.Context
	var nilFence *Fence
	if _, err := nilFence.BeginCommit(ctx, CommitIntent{}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("nil fence BeginCommit = %v", err)
	}
	if _, err := f.BeginCommit(nilCtx, CommitIntent{}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("BeginCommit(nil) = %v", err)
	}
	if err := nilFence.CheckCommit(ctx); !errors.Is(err, ErrInvalid) {
		t.Fatalf("nil fence CheckCommit = %v", err)
	}
	ended, end := context.WithCancel(ctx)
	end()
	if _, err := f.BeginCommit(ended, CommitIntent{Method: "bead.update"}); !errors.Is(err, ErrDeadline) {
		t.Fatalf("BeginCommit with an ended context = %v", err)
	}
	if err := f.CheckCommit(ended); !errors.Is(err, ErrDeadline) {
		t.Fatalf("CheckCommit with an ended context = %v", err)
	}

	var ticket *CommitTicket
	if ticket.Term() != 0 || ticket.Wait() != 0 || ticket.Active() {
		t.Fatal("nil ticket reports state")
	}
	if err := ticket.Check("credential:x"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("nil ticket Check = %v", err)
	}
	if err := ticket.Deny(stopRecord("credential:x", "stop-x", 1)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("nil ticket Deny = %v", err)
	}
	ticket.Committed()
	ticket.Aborted()
	ticket.Indeterminate("nil")

	held, err := f.BeginCommit(ctx, CommitIntent{Method: "bead.update"})
	if err != nil {
		t.Fatalf("BeginCommit: %v", err)
	}
	for _, invalid := range []StopRecord{
		{StopID: "s", Lifetime: "l", Term: 1, Sequence: 1},
		{Key: "k", Lifetime: "l", Term: 1, Sequence: 1},
		{Key: "k", StopID: "s", Term: 1, Sequence: 1},
		{Key: "k", StopID: "s", Lifetime: "l", Sequence: 1},
		{Key: "k", StopID: "s", Lifetime: "l", Term: 1},
	} {
		if err := held.Deny(invalid); !errors.Is(err, ErrInvalid) {
			t.Fatalf("Deny(%+v) = %v, want ErrInvalid", invalid, err)
		}
	}
	held.Committed()
	if err := held.Check("credential:x"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("Check on a finished ticket = %v", err)
	}
	if held.Active() {
		t.Fatal("a committed ticket is still active")
	}
}
