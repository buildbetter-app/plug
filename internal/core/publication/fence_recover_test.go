package publication

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// TestLatchEpochAdvancesOnEveryLatchAndIndeterminate checks that every Latch
// call and every indeterminate commit advances the latch epoch, also while
// admission is already latched, that a ticket reports the epoch its
// Indeterminate set and whether it raised the latch, and that recovery does
// not advance the epoch.
func TestLatchEpochAdvancesOnEveryLatchAndIndeterminate(t *testing.T) {
	ctx := context.Background()
	f, _ := newOpenFence(t, Config{})
	if got := f.LatchEpoch(); got != 0 {
		t.Fatalf("epoch of a new fence = %d", got)
	}

	first := holdExclusive(t, f)
	if epoch, raised := first.LatchEpoch(); epoch != 0 || raised {
		t.Fatalf("ticket before Indeterminate reports epoch %d raised %v", epoch, raised)
	}
	first.Indeterminate("first unknown outcome")
	if epoch, raised := first.LatchEpoch(); epoch != 1 || !raised || f.LatchEpoch() != 1 {
		t.Fatalf("first indeterminate commit: ticket epoch %d raised %v, fence epoch %d; want 1, true, 1", epoch, raised, f.LatchEpoch())
	}
	f.Latch("a fault while latched")
	if got := f.LatchEpoch(); got != 2 {
		t.Fatalf("Latch while latched left the epoch at %d, want 2", got)
	}
	second := holdExclusive(t, f)
	second.Indeterminate("second unknown outcome")
	if epoch, raised := second.LatchEpoch(); epoch != 3 || raised {
		t.Fatalf("indeterminate commit while latched: epoch %d raised %v; want 3, false", epoch, raised)
	}
	aborted := holdExclusive(t, f)
	aborted.Aborted()
	if epoch, raised := aborted.LatchEpoch(); epoch != 0 || raised || f.LatchEpoch() != 3 {
		t.Fatalf("an aborted ticket reports epoch %d raised %v (fence %d)", epoch, raised, f.LatchEpoch())
	}

	gate := f.Gate(CommitIntent{Control: true, Method: "owner.confirm"})
	if epoch, raised := gate.LatchEpoch(); epoch != 0 || raised {
		t.Fatalf("gate before Acquire reports epoch %d raised %v", epoch, raised)
	}
	if err := gate.Acquire(ctx); err != nil {
		t.Fatalf("gate Acquire: %v", err)
	}
	gate.Indeterminate("gate unknown outcome")
	if epoch, raised := gate.LatchEpoch(); epoch != 4 || raised {
		t.Fatalf("gate Indeterminate while latched: epoch %d raised %v; want 4, false", epoch, raised)
	}

	if err := f.Recover(ctx, f.LatchEpoch(), nil); err != nil {
		t.Fatalf("Recover at the current epoch: %v", err)
	}
	if f.Status().Latched || f.LatchEpoch() != 4 {
		t.Fatalf("after Recover: latched %v epoch %d; want unlatched at epoch 4", f.Status().Latched, f.LatchEpoch())
	}
	third := holdExclusive(t, f)
	third.Indeterminate("third unknown outcome")
	if epoch, raised := third.LatchEpoch(); epoch != 5 || !raised {
		t.Fatalf("indeterminate commit after recovery: epoch %d raised %v; want 5, true", epoch, raised)
	}
}

// recoveryTrace returns the kinds (with error codes) of the fence events
// recorded after mark.
func recoveryTrace(recorder *Recorder, mark uint64) string {
	var kinds []string
	for _, event := range recorder.Since(mark) {
		if event.Error != "" {
			kinds = append(kinds, event.Kind+"/"+event.Error)
			continue
		}
		kinds = append(kinds, event.Kind)
	}
	return strings.Join(kinds, ",")
}

// TestRecoverRefusesALatchRaisedAfterTheEpochRead is the fault interleaving:
// the owner reads the latch epoch and its durable state, then another fault
// (for example a floor continuity fault found by a concurrent reconcile)
// latches again. The recovery against the older read must not clear that
// latch: it installs nothing, stays latched and returns ErrLatched. A
// recovery that reads after the fault reopens admission.
func TestRecoverRefusesALatchRaisedAfterTheEpochRead(t *testing.T) {
	ctx := context.Background()
	f, recorder := newOpenFence(t, Config{})
	key := CredentialKey("bearer-later-latch")
	durable := stopRecord(key, "stop-later-latch", 1)
	latch(t, f)
	epoch := f.LatchEpoch()

	f.Latch("floor continuity fault after the owner's read")
	mark := recorder.Mark()
	if err := f.Recover(ctx, epoch, []StopRecord{durable}); !errors.Is(err, ErrLatched) {
		t.Fatalf("Recover against a read older than the last latch = %v, want ErrLatched", err)
	}
	if status := f.Status(); !status.Latched || f.Serving() || status.Denied != 0 {
		t.Fatalf("status after the refused recovery = %+v; want latched with nothing installed", status)
	}
	if _, _, writer := gateCounts(f.gate); writer {
		t.Fatal("the refused recovery kept the exclusive side")
	}
	if got, want := recoveryTrace(recorder, mark), "commit_begin,recover_refused/latch_epoch_changed,aborted"; got != want {
		t.Fatalf("refused recovery trace %q, want %q", got, want)
	}
	if _, err := stageFrame(t, f, testFrame("conn", "refused", 1, "refused")).Admit(ctx); !errors.Is(err, ErrLatched) {
		t.Fatalf("Admit after the refused recovery = %v, want ErrLatched", err)
	}

	if err := f.Recover(ctx, f.LatchEpoch(), []StopRecord{durable}); err != nil {
		t.Fatalf("Recover after reading again: %v", err)
	}
	if record, denied := f.Denied(key); !denied || record != durable || !f.Serving() {
		t.Fatalf("after the second recovery: denied %v %+v serving %v", denied, record, f.Serving())
	}
}

// TestRecoverRefusesAfterALaterIndeterminateCommit is the stop interleaving:
// a keyed stop holds the exclusive side through its COMMIT with its deny
// staged, admission is latched by an unrelated fault, and the owner reads
// the latch epoch and a journal that does not contain the stop yet, then
// waits for the exclusive side. The stop's COMMIT lands but reports an
// unknown outcome, which latches again and drops the staged deny. The
// recovery must refuse: reopening with the old stop set would admit the
// durably stopped key. Reading again afterwards installs the stop.
func TestRecoverRefusesAfterALaterIndeterminateCommit(t *testing.T) {
	ctx := context.Background()
	f, recorder := newOpenFence(t, Config{PublicationBudget: testTimeout})
	key := CredentialKey("bearer-indeterminate-stop")
	durable := stopRecord(key, "stop-indeterminate", 1)

	stop, err := f.BeginCommit(ctx, CommitIntent{Keys: []Key{key}, Method: "identity.stop", Request: "stop-s"})
	if err != nil {
		t.Fatalf("BeginCommit(identity.stop): %v", err)
	}
	if err := stop.Deny(durable); err != nil {
		t.Fatalf("Deny: %v", err)
	}
	f.Latch("ordinary commit outcome unknown")
	epoch := f.LatchEpoch()

	signal := newBlockSignal(context.Background())
	done := make(chan error, 1)
	go func() { done <- f.Recover(signal, epoch, nil) }()
	awaitSignal(t, signal.blocked, "the recovery waiting for the exclusive side")
	stop.Indeterminate("journal publication outcome unknown")
	if err := awaitError(t, done, "Recover"); !errors.Is(err, ErrLatched) {
		t.Fatalf("Recover after the stop's indeterminate commit = %v, want ErrLatched", err)
	}
	if _, denied := f.Denied(key); denied || !f.Status().Latched || f.Serving() {
		t.Fatalf("after the refused recovery: denied %v status %+v; want latched and nothing installed", denied, f.Status())
	}
	refused := eventsOf(recorder.Events(), EventRecoverRefused)
	indeterminate := eventsOf(recorder.Events(), EventIndeterminate)
	if len(refused) != 1 || refused[0].Error != ReasonLatchEpochChanged || len(indeterminate) != 1 || indeterminate[0].Seq > refused[0].Seq {
		t.Fatalf("trace indeterminate=%+v refused=%+v; want the stop's unknown outcome before one refusal", indeterminate, refused)
	}

	if err := f.Recover(ctx, f.LatchEpoch(), []StopRecord{durable}); err != nil {
		t.Fatalf("Recover with the stop read back: %v", err)
	}
	var stopped *StoppedError
	if _, err := stageFrame(t, f, testFrame("conn", "keyed", 1, "keyed", key)).Admit(ctx); !errors.As(err, &stopped) || stopped.Record != durable {
		t.Fatalf("keyed Admit after recovery = %v, want the durable stop", err)
	}
}

// TestRecoverFromReadsUnderTheExclusiveSide checks that RecoverFrom reads
// the durable stops while it holds the exclusive side, so no fenced
// publication can commit between the read and the reopening, and that a
// read error keeps the latch and releases the side.
func TestRecoverFromReadsUnderTheExclusiveSide(t *testing.T) {
	ctx := context.Background()
	f, _ := newOpenFence(t, Config{})
	key := CredentialKey("bearer-read-under-fence")
	durable := stopRecord(key, "stop-read-under-fence", 1)
	latch(t, f)

	reads := 0
	err := f.RecoverFrom(ctx, f.LatchEpoch(), func(context.Context) ([]StopRecord, error) {
		reads++
		if _, _, writer := gateCounts(f.gate); !writer {
			t.Error("RecoverFrom read the durable stops without the exclusive side")
		}
		if _, err := f.gate.lock(ctx, pastDeadline()); !errors.Is(err, ErrDeadline) {
			t.Errorf("another writer took the exclusive side during the read: %v", err)
		}
		return []StopRecord{durable}, nil
	})
	if err != nil || reads != 1 {
		t.Fatalf("RecoverFrom = %v after %d reads", err, reads)
	}
	if record, denied := f.Denied(key); !denied || record != durable || f.Status().Latched {
		t.Fatalf("after RecoverFrom: denied %v %+v latched %v", denied, record, f.Status().Latched)
	}

	latch(t, f)
	unavailable := errors.New("journal unavailable")
	if err := f.RecoverFrom(ctx, f.LatchEpoch(), func(context.Context) ([]StopRecord, error) { return nil, unavailable }); !errors.Is(err, unavailable) {
		t.Fatalf("RecoverFrom with a failed read = %v", err)
	}
	if _, _, writer := gateCounts(f.gate); writer || !f.Status().Latched {
		t.Fatalf("a failed read: exclusive side held %v, latched %v; want released and latched", writer, f.Status().Latched)
	}
	if err := f.RecoverFrom(ctx, f.LatchEpoch(), nil); !errors.Is(err, ErrInvalid) {
		t.Fatalf("RecoverFrom without a read = %v, want ErrInvalid", err)
	}
}
