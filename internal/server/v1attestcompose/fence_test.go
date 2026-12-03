package v1attestcompose

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/gateattest"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/publication"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// openFenceForTest returns a real publication fence that reports into a
// fresh recorder, with owner term 1 open. Like the fence leaf's own tests
// (internal/core/publication/helpers_test.go, newOpenFence and openTerm), a
// labelled control commit opens the term, as the owner's start does.
func openFenceForTest(t *testing.T) (*publication.Fence, *publication.Recorder) {
	t.Helper()
	recorder := &publication.Recorder{}
	fence, err := publication.New(publication.Config{Tracer: recorder})
	if err != nil {
		t.Fatal(err)
	}
	ticket, err := fence.BeginCommit(context.Background(), publication.CommitIntent{Control: true, Method: "owner.start"})
	if err != nil {
		t.Fatal("open the term:", err)
	}
	if err := ticket.Open(1, nil); err != nil {
		ticket.Aborted()
		t.Fatal("open the term:", err)
	}
	ticket.Committed()
	return fence, recorder
}

// stopForTest installs keyed denies through a data commit, the way the
// identity.stop writer does (internal/core/publication/helpers_test.go,
// installStop).
func stopForTest(t *testing.T, fence *publication.Fence, keys ...publication.Key) {
	t.Helper()
	ticket, err := fence.BeginCommit(context.Background(), publication.CommitIntent{Method: "identity.stop", Request: "stop-request"})
	if err != nil {
		t.Fatal("begin the stop:", err)
	}
	first := uint64(len(fence.DeniedRecords())) + 1
	records := make([]publication.StopRecord, len(keys))
	for i, key := range keys {
		records[i] = publication.StopRecord{Key: key, StopID: fmt.Sprintf("stop-%d", first+uint64(i)), Lifetime: "credential", Term: 1, Sequence: first + uint64(i)}
	}
	if err := ticket.Deny(records...); err != nil {
		ticket.Aborted()
		t.Fatal("stage the stop:", err)
	}
	ticket.Committed()
}

// requestContext is a request context as the owner binds it at request
// entry: a request nonce and the stop keys of the admitted credential.
func requestContext(request string, keys ...publication.Key) context.Context {
	return publication.WithKeys(publication.WithRequest(context.Background(), request), keys...)
}

// kinds lists the kinds of events.
func kinds(events []publication.Event) []string {
	out := make([]string, len(events))
	for i, event := range events {
		out[i] = event.Kind
	}
	return out
}

// beginTicket begins one gate.attest admission through the adapter.
func beginTicket(t *testing.T, adapter *Fence, ctx context.Context) *fenceTicket {
	t.Helper()
	ticket, err := adapter.Begin(ctx, gateattest.FenceIntent{Method: gateattest.Method})
	if err != nil {
		t.Fatal("begin:", err)
	}
	concrete, ok := ticket.(*fenceTicket)
	if !ok {
		t.Fatalf("Begin returned %T", ticket)
	}
	return concrete
}

// writerCheck mirrors the attest writer's admission check
// (internal/core/gateattest/writer.go:1235-1254, admissionCheck): the
// driver calls acquire inside its publication boundary, and the check
// records that the callback ran and its first error.
type writerCheck struct {
	ticket gateattest.FenceTicket
	mu     sync.Mutex
	ran    bool
	err    error
}

func (a *writerCheck) acquire(ctx context.Context) error {
	err := a.ticket.Acquire(ctx)
	a.mu.Lock()
	defer a.mu.Unlock()
	a.ran = true
	if err != nil && a.err == nil {
		a.err = err
	}
	return err
}

// settleAsWriter reports one commit outcome to the ticket exactly as the
// attest writer does (internal/core/gateattest/writer.go:1255-1288,
// published and unpublished): a nil commit error is Committed when the
// fence callback ran and Indeterminate("the store published without running
// the publication fence") when it did not; an error driver.Indeterminate
// recognizes is Indeterminate("commit outcome unknown"); any other error is
// Aborted.
func settleAsWriter(a *writerCheck, commitErr error) {
	a.mu.Lock()
	ran := a.ran
	a.mu.Unlock()
	if commitErr == nil {
		if !ran {
			a.ticket.Indeterminate("the store published without running the publication fence")
			return
		}
		a.ticket.Committed()
		return
	}
	if _, unknown := driver.Indeterminate(commitErr); unknown {
		a.ticket.Indeterminate("commit outcome unknown")
		return
	}
	a.ticket.Aborted()
}

// TestNewFenceRefusesANilFence is F7, with Begin's own input checks.
func TestNewFenceRefusesANilFence(t *testing.T) {
	if adapter, err := NewFence(nil); !errors.Is(err, ErrNoFence) || adapter != nil {
		t.Fatalf("NewFence(nil) = %v %v, want ErrNoFence", adapter, err)
	}
	var unbuilt *Fence
	if _, err := unbuilt.Begin(context.Background(), gateattest.FenceIntent{Method: gateattest.Method}); !errors.Is(err, ErrNoFence) {
		t.Fatalf("Begin on an unconstructed adapter = %v, want ErrNoFence", err)
	}
	fence, _ := openFenceForTest(t)
	adapter, err := NewFence(fence)
	if err != nil {
		t.Fatal(err)
	}
	var noContext context.Context
	if _, err := adapter.Begin(noContext, gateattest.FenceIntent{Method: gateattest.Method}); err == nil {
		t.Fatal("an admission without a context was begun")
	}
	if _, err := adapter.Begin(context.Background(), gateattest.FenceIntent{}); err == nil {
		t.Fatal("an admission without a method was begun")
	}
}

// TestFenceBeginTakesNoSide is F1: Begin is lazy. Right after it the
// owner's CheckCommit takes and releases the shared side at once, and
// nothing was traced or held.
func TestFenceBeginTakesNoSide(t *testing.T) {
	fence, recorder := openFenceForTest(t)
	adapter, err := NewFence(fence)
	if err != nil {
		t.Fatal(err)
	}
	key := publication.CredentialKey("approver-bearer-f1")
	ctx := requestContext("request-f1", key)
	mark := recorder.Mark()
	ticket := beginTicket(t, adapter, ctx)
	if events := recorder.Since(mark); len(events) != 0 {
		t.Fatalf("Begin traced %v", kinds(events))
	}
	if ticket.gate.Ticket() != nil {
		t.Fatal("Begin acquired the exclusive side")
	}
	checkCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if err := fence.CheckCommit(checkCtx); err != nil {
		t.Fatalf("the owner's CheckCommit after Begin = %v, want nil", err)
	}
	events := recorder.Since(mark)
	if !reflect.DeepEqual(kinds(events), []string{publication.EventCommitChecked}) ||
		!reflect.DeepEqual(events[0].Keys, []publication.Key{key}) || events[0].Stream != "request-f1" {
		t.Fatalf("events after Begin and CheckCommit = %+v", events)
	}
	ticket.Aborted()
	if fence.Status().Latched {
		t.Fatal("an unacquired admission latched the fence")
	}
}

// TestFenceIntentCarriesContextKeysAndRequest is F2: the commit intent's
// keys and request come from the context, and its method from the attest
// intent. Nothing else from the attest intent reaches it.
func TestFenceIntentCarriesContextKeysAndRequest(t *testing.T) {
	fence, recorder := openFenceForTest(t)
	adapter, err := NewFence(fence)
	if err != nil {
		t.Fatal(err)
	}
	caller, session := publication.CredentialKey("approver-bearer-f2"), publication.Key("session:f2")
	ctx := requestContext("request-f2", caller, session)
	mark := recorder.Mark()
	ticket, err := adapter.Begin(ctx, gateattest.FenceIntent{
		Method: gateattest.Method, Actor: unitApprover(), Gate: unitGateRef(), Epoch: 1,
		IdempotencyKey: unitIdempotencyKey("f2"), Terminal: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := ticket.Acquire(ctx); err != nil {
		t.Fatal(err)
	}
	ticket.Committed()
	events := recorder.Since(mark)
	if !reflect.DeepEqual(kinds(events), []string{publication.EventCommitBegin, publication.EventCommitted}) {
		t.Fatalf("events = %v", kinds(events))
	}
	for _, event := range events {
		if !reflect.DeepEqual(event.Keys, publication.KeysFrom(ctx)) || event.Stream != publication.RequestFrom(ctx) || event.Method != gateattest.Method {
			t.Fatalf("%s carries keys %v, request %q, method %q; want the context's %v, %q and %q",
				event.Kind, event.Keys, event.Stream, event.Method, publication.KeysFrom(ctx), publication.RequestFrom(ctx), gateattest.Method)
		}
	}
	// A context without keys or a request binds none: the adapter never
	// invents a key.
	bare := context.Background()
	mark = recorder.Mark()
	other := beginTicket(t, adapter, bare)
	if err := other.Acquire(bare); err != nil {
		t.Fatal(err)
	}
	other.Aborted()
	events = recorder.Since(mark)
	if !reflect.DeepEqual(kinds(events), []string{publication.EventCommitBegin, publication.EventAborted}) || len(events[0].Keys) != 0 || events[0].Stream != "" {
		t.Fatalf("events for a bare context = %+v", events)
	}
}

// TestFenceTicketForwardsOutcomesWithAHeldTicket is F3: with the exclusive
// side held, each terminal call reaches the commit gate.
func TestFenceTicketForwardsOutcomesWithAHeldTicket(t *testing.T) {
	for _, c := range []struct {
		name    string
		finish  func(gateattest.FenceTicket)
		kind    string
		reason  string
		latched bool
	}{
		{"committed", func(ticket gateattest.FenceTicket) { ticket.Committed() }, publication.EventCommitted, "", false},
		{"aborted", func(ticket gateattest.FenceTicket) { ticket.Aborted() }, publication.EventAborted, "", false},
		{"indeterminate", func(ticket gateattest.FenceTicket) { ticket.Indeterminate("commit outcome unknown") }, publication.EventIndeterminate, "commit outcome unknown", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			fence, recorder := openFenceForTest(t)
			adapter, err := NewFence(fence)
			if err != nil {
				t.Fatal(err)
			}
			ctx := requestContext("request-f3", publication.CredentialKey("caller-bearer-f3"))
			ticket := beginTicket(t, adapter, ctx)
			mark := recorder.Mark()
			if err := ticket.Acquire(ctx); err != nil {
				t.Fatal(err)
			}
			if ticket.gate.Ticket() == nil || !ticket.gate.Ticket().Active() {
				t.Fatal("Acquire did not hold the exclusive side")
			}
			c.finish(ticket)
			events := recorder.Since(mark)
			if !reflect.DeepEqual(kinds(events), []string{publication.EventCommitBegin, c.kind}) || events[1].Error != c.reason {
				t.Fatalf("events = %+v", events)
			}
			if ticket.gate.Ticket().Active() {
				t.Fatal("the exclusive side is still held after the terminal call")
			}
			if fence.Status().Latched != c.latched {
				t.Fatalf("latched = %t, want %t", fence.Status().Latched, c.latched)
			}
			err = fence.CheckCommit(ctx)
			switch {
			case c.latched && !errors.Is(err, publication.ErrLatched):
				t.Fatalf("a data commit after an unknown outcome = %v, want ErrLatched", err)
			case !c.latched && err != nil:
				t.Fatalf("a data commit after %s = %v, want nil (side released)", c.name, err)
			}
			// A second terminal call is a no-op.
			mark = recorder.Mark()
			ticket.Aborted()
			ticket.Committed()
			if events := recorder.Since(mark); len(events) != 0 {
				t.Fatalf("a second terminal call traced %v", kinds(events))
			}
		})
	}
}

// TestFenceTicketLatchesWithoutATicket is F4: with no ticket held, a success
// (latch A) and an unknown outcome (latch B) latch the fence; an abort does
// nothing.
func TestFenceTicketLatchesWithoutATicket(t *testing.T) {
	for _, c := range []struct {
		name    string
		acquire bool // try Acquire first; a stop refuses it, so no ticket is held
		finish  func(gateattest.FenceTicket)
		latch   string // "" means no latch and no event
	}{
		{"success_without_acquire", false, func(ticket gateattest.FenceTicket) { ticket.Committed() }, latchPublishedWithoutTicket},
		{"success_after_a_refused_acquire", true, func(ticket gateattest.FenceTicket) { ticket.Committed() }, latchPublishedWithoutTicket},
		{"unknown_without_acquire", false, func(ticket gateattest.FenceTicket) { ticket.Indeterminate("commit outcome unknown") }, "commit outcome unknown"},
		{"published_without_the_fence", false, func(ticket gateattest.FenceTicket) {
			ticket.Indeterminate("the store published without running the publication fence")
		}, "the store published without running the publication fence"},
		{"unknown_after_a_refused_acquire", true, func(ticket gateattest.FenceTicket) { ticket.Indeterminate("commit outcome unknown") }, "commit outcome unknown"},
		{"unknown_without_a_reason", false, func(ticket gateattest.FenceTicket) { ticket.Indeterminate("") }, latchUnknownWithoutTicket},
		{"abort_without_acquire", false, func(ticket gateattest.FenceTicket) { ticket.Aborted() }, ""},
		{"abort_after_a_refused_acquire", true, func(ticket gateattest.FenceTicket) { ticket.Aborted() }, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			fence, recorder := openFenceForTest(t)
			adapter, err := NewFence(fence)
			if err != nil {
				t.Fatal(err)
			}
			key := publication.CredentialKey("caller-bearer-f4")
			ctx := requestContext("request-f4", key)
			ticket := beginTicket(t, adapter, ctx)
			if c.acquire {
				stopForTest(t, fence, key)
				if err := ticket.Acquire(ctx); err == nil {
					t.Fatal("Acquire on a stopped key succeeded")
				}
			}
			if ticket.gate.Ticket() != nil {
				t.Fatal("a ticket is held")
			}
			mark := recorder.Mark()
			c.finish(ticket)
			events := recorder.Since(mark)
			if c.latch == "" {
				if len(events) != 0 || fence.Status().Latched {
					t.Fatalf("an abort with no ticket traced %v, latched %t", kinds(events), fence.Status().Latched)
				}
				return
			}
			if !reflect.DeepEqual(kinds(events), []string{publication.EventLatched}) || events[0].Error != c.latch {
				t.Fatalf("events = %+v, want one latch with reason %q", events, c.latch)
			}
			if !fence.Status().Latched || fence.Serving() {
				t.Fatal("the fence is not latched")
			}
			if err := fence.CheckCommit(requestContext("request-after-latch")); !errors.Is(err, publication.ErrLatched) {
				t.Fatalf("a data commit after the latch = %v, want ErrLatched", err)
			}
		})
	}
}

// TestFenceAcquireRefusesAStoppedKeyWithTheTypedRefusal is F5, with the
// other fence refusals passing through unchanged.
func TestFenceAcquireRefusesAStoppedKeyWithTheTypedRefusal(t *testing.T) {
	fence, recorder := openFenceForTest(t)
	adapter, err := NewFence(fence)
	if err != nil {
		t.Fatal(err)
	}
	stopped := publication.CredentialKey("stopped-bearer-f5")
	stopForTest(t, fence, stopped)
	ctx := requestContext("request-f5", publication.CredentialKey("live-bearer-f5"), stopped)
	ticket := beginTicket(t, adapter, ctx)
	mark := recorder.Mark()
	err = ticket.Acquire(ctx)
	refusal, ok := gateattest.RefusalOf(err)
	if !ok || refusal != (gateattest.Refusal{Code: gateattest.CodeForbidden, Reason: "stopped"}) {
		t.Fatalf("Acquire on a stopped key = %v (%+v, typed %t), want forbidden/stopped", err, refusal, ok)
	}
	var failure *model.Error
	if !errors.As(err, &failure) || !failure.NotRetryable || failure.Data.Retryable {
		t.Fatalf("the stop refusal is retryable: %+v", failure)
	}
	if strings.Contains(err.Error(), string(stopped)) || strings.Contains(fmt.Sprint(failure.Data.Details), string(stopped)) {
		t.Fatal("the stop refusal names the stop key")
	}
	events := recorder.Since(mark)
	if !reflect.DeepEqual(kinds(events), []string{publication.EventCommitRefused}) || events[0].Error != "stopped" || events[0].Method != gateattest.Method {
		t.Fatalf("events = %+v", events)
	}
	if ticket.gate.Ticket() != nil {
		t.Fatal("a refused acquisition holds a ticket")
	}
	ticket.Aborted()
	if fence.Status().Latched {
		t.Fatal("a refused acquisition latched the fence")
	}

	// Other refusals keep their fence error.
	notOpen, err := publication.New(publication.Config{})
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		fence *publication.Fence
		want  error
	}{
		"term not open": {notOpen, publication.ErrNotServing},
		"latched":       {func() *publication.Fence { f, _ := openFenceForTest(t); f.Latch("test latch"); return f }(), publication.ErrLatched},
	} {
		adapter, err := NewFence(c.fence)
		if err != nil {
			t.Fatal(err)
		}
		ctx := requestContext("request-f5-"+name, publication.CredentialKey("bearer-"+name))
		err = beginTicket(t, adapter, ctx).Acquire(ctx)
		if !errors.Is(err, c.want) {
			t.Fatalf("%s: Acquire = %v, want %v", name, err, c.want)
		}
		if _, typed := gateattest.RefusalOf(err); typed {
			t.Fatalf("%s: a fence error became a typed refusal", name)
		}
	}
}

// TestFenceKeepsTheOwnerCheckCommitFirst is F6: bound as the writer binds
// it, inside the owner's request-level CheckCommit, the adapter's Acquire
// runs second. With the request's key stopped, the owner's check refuses
// first and Acquire never runs.
func TestFenceKeepsTheOwnerCheckCommitFirst(t *testing.T) {
	fence, recorder := openFenceForTest(t)
	adapter, err := NewFence(fence)
	if err != nil {
		t.Fatal(err)
	}
	key := publication.CredentialKey("caller-bearer-f6")
	request := driver.WithWorkflowScopeAuthority(requestContext("request-f6", key), fence.CheckCommit)

	ticket := beginTicket(t, adapter, request)
	mark := recorder.Mark()
	commit := driver.WithWorkflowScopeAuthority(request, ticket.Acquire)
	if err := driver.ValidateWorkflowScopeAuthority(commit); err != nil {
		t.Fatalf("the chained pre-COMMIT callbacks = %v", err)
	}
	ticket.Committed()
	if got := kinds(recorder.Since(mark)); !reflect.DeepEqual(got, []string{publication.EventCommitChecked, publication.EventCommitBegin, publication.EventCommitted}) {
		t.Fatalf("events = %v, want the owner's check, then the adapter's acquisition", got)
	}

	stopForTest(t, fence, key)
	stoppedTicket := beginTicket(t, adapter, request)
	mark = recorder.Mark()
	err = driver.ValidateWorkflowScopeAuthority(driver.WithWorkflowScopeAuthority(request, stoppedTicket.Acquire))
	if !errors.Is(err, publication.ErrStopped) {
		t.Fatalf("the chained callbacks on a stopped key = %v, want the owner's ErrStopped", err)
	}
	events := recorder.Since(mark)
	if !reflect.DeepEqual(kinds(events), []string{publication.EventCommitRefused}) || events[0].Method != "" || events[0].Error != "stopped" {
		t.Fatalf("events = %+v, want only the owner's refusal", events)
	}
	if stoppedTicket.gate.Ticket() != nil {
		t.Fatal("the adapter's Acquire ran after the owner's check refused")
	}
	stoppedTicket.Aborted()
	if fence.Status().Latched {
		t.Fatal("an outer refusal latched the fence")
	}
}

// TestFenceContributorStopNotEnforcedKnownGapR5 pins today's behavior under
// request R5. FenceIntent.Contributors names the earlier contributors a
// terminal decision depends on, and the port contract says a stop on any of
// them refuses the commit. The adapter cannot honor that: only bearer keys
// can be stopped, a contributor's identity carries none, and the owner binds
// only the caller's own key. So with the approver's key stopped, CI's
// terminal admission that counts the approver is still admitted. This test
// must flip when R5 lands.
func TestFenceContributorStopNotEnforcedKnownGapR5(t *testing.T) {
	fence, recorder := openFenceForTest(t)
	adapter, err := NewFence(fence)
	if err != nil {
		t.Fatal(err)
	}
	ciKey := publication.CredentialKey("ci-bearer-r5")
	approverKey := publication.CredentialKey("approver-bearer-r5")
	stopForTest(t, fence, approverKey)
	approver := gateattest.Identity{
		Installation: unitInstallation, Issuer: unitPeopleIssuer, Subject: "v1-approver", Kind: "user",
		Principal: unitRef("v1-approver"), PrincipalType: "human", Actor: unitApprover(), CredentialID: "approver-credential",
		CredentialGeneration: 1, BindingGeneration: 1, IssuerGeneration: 1, NodeGeneration: 1,
		ExpiresAt: time.Now().Add(time.Hour).UTC(),
	}
	if err := approver.Validate(); err != nil {
		t.Fatal(err)
	}
	ctx := requestContext("ci-terminal-call", ciKey)
	mark := recorder.Mark()
	ticket, err := adapter.Begin(ctx, gateattest.FenceIntent{
		Method: gateattest.Method, Actor: unitCI(), Contributors: []gateattest.Identity{approver},
		Gate: unitGateRef(), Epoch: 1, IdempotencyKey: unitIdempotencyKey("r5"), Terminal: true,
	})
	if err != nil {
		t.Fatalf("Begin with a stopped contributor = %v (known gap R5: admitted today)", err)
	}
	if err := ticket.Acquire(ctx); err != nil {
		t.Fatalf("Acquire with a stopped contributor = %v (known gap R5: admitted today)", err)
	}
	ticket.Committed()
	events := recorder.Since(mark)
	if !reflect.DeepEqual(kinds(events), []string{publication.EventCommitBegin, publication.EventCommitted}) ||
		!reflect.DeepEqual(events[0].Keys, []publication.Key{ciKey}) {
		t.Fatalf("events = %+v: the commit is fenced on the caller's key only", events)
	}
	if _, stopped := fence.Denied(approverKey); !stopped {
		t.Fatal("the approver's key is not stopped; the pin proves nothing")
	}
}

// TestFenceOutcomesAsTheWriterReportsThem drives every commit outcome
// through the writer's own mapping (settleAsWriter) into the adapter: nil
// is Committed, an unknown outcome is Indeterminate, anything else is
// Aborted, each with the callback having acquired, having been refused or
// never having run.
func TestFenceOutcomesAsTheWriterReportsThem(t *testing.T) {
	unknown := fmt.Errorf("commit: %w", driver.ErrIndeterminate{IdempotencyKey: "k"})
	determinate := fmt.Errorf("commit: %w", driver.ErrCheckpointConflict)
	for _, c := range []struct {
		name     string
		callback string // "acquired", "refused" or "not_run"
		err      error
		events   []string
		reason   string
		latched  bool
	}{
		{"nil_acquired", "acquired", nil, []string{publication.EventCommitted}, "", false},
		{"nil_refused", "refused", nil, []string{publication.EventLatched}, latchPublishedWithoutTicket, true},
		{"nil_not_run", "not_run", nil, []string{publication.EventLatched}, "the store published without running the publication fence", true},
		{"unknown_acquired", "acquired", unknown, []string{publication.EventIndeterminate}, "commit outcome unknown", true},
		{"unknown_refused", "refused", unknown, []string{publication.EventLatched}, "commit outcome unknown", true},
		{"unknown_not_run", "not_run", unknown, []string{publication.EventLatched}, "commit outcome unknown", true},
		{"error_acquired", "acquired", determinate, []string{publication.EventAborted}, "", false},
		{"error_refused", "refused", determinate, nil, "", false},
		{"error_not_run", "not_run", determinate, nil, "", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			fence, recorder := openFenceForTest(t)
			adapter, err := NewFence(fence)
			if err != nil {
				t.Fatal(err)
			}
			key := publication.CredentialKey("caller-bearer-outcomes")
			ctx := requestContext("request-outcomes", key)
			check := &writerCheck{ticket: beginTicket(t, adapter, ctx)}
			switch c.callback {
			case "refused":
				stopForTest(t, fence, key)
				if err := check.acquire(ctx); err == nil {
					t.Fatal("the refused callback acquired")
				}
			case "acquired":
				if err := check.acquire(ctx); err != nil {
					t.Fatal(err)
				}
			}
			mark := recorder.Mark()
			settleAsWriter(check, c.err)
			events := recorder.Since(mark)
			if got := kinds(events); !reflect.DeepEqual(got, c.events) && !(len(got) == 0 && len(c.events) == 0) {
				t.Fatalf("events = %v, want %v", got, c.events)
			}
			if len(events) == 1 && events[0].Error != c.reason {
				t.Fatalf("reason %q, want %q", events[0].Error, c.reason)
			}
			if fence.Status().Latched != c.latched {
				t.Fatalf("latched = %t, want %t", fence.Status().Latched, c.latched)
			}
		})
	}
}

// TestFenceOnBothEngines commits through real stores, bound as the writer
// binds the fence: the owner's CheckCommit on the request context, the
// adapter's Acquire through the writer's check, a real no-op commit, then
// the writer's outcome mapping. It runs through the tripwire store, so it
// also shows that Begin and Acquire make no store-level call inside the
// transaction.
func TestFenceOnBothEngines(t *testing.T) {
	onBothEngines(t, func(t *testing.T, open storeOpener) {
		raw := open(t)
		lease := unitLease(t, raw)
		store := &tripwireStore{inner: raw}

		// commitThrough stages marker in one transaction and commits it
		// behind the fence. inner, when set, is bound after the adapter's
		// Acquire (a later pre-COMMIT callback). replace, when set, turns
		// the real commit result into another (a labelled fault injection).
		commitThrough := func(fence *publication.Fence, request context.Context, marker string, inner func(context.Context) error, replace func(error) error) (*writerCheck, error) {
			t.Helper()
			adapter, err := NewFence(fence)
			if err != nil {
				t.Fatal(err)
			}
			fact, err := driver.NewReadFact(marker)
			if err != nil {
				t.Fatal(err)
			}
			locks := []driver.LockRequest{{Key: driver.LockKey{Kind: driver.LockReadFact, Fact: fact}, Mode: driver.LockUpdate}}
			header := fixtureHeader(t, raw, locks)
			tx, err := store.Write(request, lease)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Close()
			defer tx.Rollback(context.Background())
			if _, err := tx.Lock(request, locks); err != nil {
				t.Fatal(err)
			}
			if _, err := tx.Head(request); err != nil {
				t.Fatal(err)
			}
			if err := tx.(driver.CheckpointWriteTx).StageCheckpoint(request, marker, 0, []byte(`{"marker":true}`)); err != nil {
				t.Fatal(err)
			}
			// As the writer does: Begin right before the commit, then
			// bind the check as the inner pre-COMMIT callback.
			ticket, err := adapter.Begin(request, gateattest.FenceIntent{Method: gateattest.Method})
			if err != nil {
				t.Fatal(err)
			}
			check := &writerCheck{ticket: ticket}
			fenced := driver.WithWorkflowScopeAuthority(request, check.acquire)
			if inner != nil {
				fenced = driver.WithWorkflowScopeAuthority(fenced, inner)
			}
			_, err = tx.(driver.NoopCommitter).CommitNoop(fenced, header)
			if replace != nil {
				err = replace(err)
			}
			settleAsWriter(check, err)
			return check, err
		}
		markerGeneration := func(marker string) uint64 {
			t.Helper()
			checkpoint, err := raw.(driver.CheckpointStore).LoadCheckpoint(context.Background(), marker)
			if err != nil {
				t.Fatal(err)
			}
			return checkpoint.Generation
		}
		// ownerRequest is a request context as owner.serveRPC binds it:
		// a nonce, the caller's credential key and the fence's CheckCommit.
		ownerRequest := func(fence *publication.Fence, nonce string, key publication.Key) context.Context {
			return driver.WithWorkflowScopeAuthority(requestContext(nonce, key), fence.CheckCommit)
		}
		eventsFor := func(recorder *publication.Recorder, nonce string) []publication.Event {
			var out []publication.Event
			for _, event := range recorder.Events() {
				if event.Stream == nonce {
					out = append(out, event)
				}
			}
			return out
		}

		t.Run("committed", func(t *testing.T) {
			fence, recorder := openFenceForTest(t)
			key := publication.CredentialKey("bearer-committed")
			check, err := commitThrough(fence, ownerRequest(fence, "nonce-committed", key), "v1attestcompose-unit/fence-committed", nil, nil)
			if err != nil || !check.ran || check.err != nil {
				t.Fatalf("commit = %v (callback ran %t, error %v)", err, check.ran, check.err)
			}
			events := eventsFor(recorder, "nonce-committed")
			if !reflect.DeepEqual(kinds(events), []string{publication.EventCommitChecked, publication.EventCommitBegin, publication.EventCommitted}) ||
				!reflect.DeepEqual(events[1].Keys, []publication.Key{key}) || events[1].Method != gateattest.Method {
				t.Fatalf("events = %+v", events)
			}
			if fence.Status().Latched || markerGeneration("v1attestcompose-unit/fence-committed") != 1 {
				t.Fatal("the committed write is not published, or the fence latched")
			}
		})

		t.Run("aborted_after_acquisition", func(t *testing.T) {
			// A later pre-COMMIT callback refuses after the adapter
			// acquired: the driver returns that refusal determinately and
			// publishes nothing.
			fence, recorder := openFenceForTest(t)
			refusal := errors.New("v1attestcompose unit: a later pre-COMMIT check refused")
			check, err := commitThrough(fence, ownerRequest(fence, "nonce-aborted", publication.CredentialKey("bearer-aborted")),
				"v1attestcompose-unit/fence-aborted", func(context.Context) error { return refusal }, nil)
			if !errors.Is(err, refusal) || !check.ran || check.err != nil {
				t.Fatalf("commit = %v (callback ran %t, error %v), want the later refusal", err, check.ran, check.err)
			}
			if _, unknown := driver.Indeterminate(err); unknown {
				t.Fatal("a callback refusal was reported as an unknown outcome")
			}
			if got := kinds(eventsFor(recorder, "nonce-aborted")); !reflect.DeepEqual(got, []string{publication.EventCommitChecked, publication.EventCommitBegin, publication.EventAborted}) {
				t.Fatalf("events = %v", got)
			}
			if fence.Status().Latched || !fence.Serving() || markerGeneration("v1attestcompose-unit/fence-aborted") != 0 {
				t.Fatal("an aborted commit published, or the fence latched")
			}
		})

		t.Run("stopped_before_acquisition", func(t *testing.T) {
			fence, recorder := openFenceForTest(t)
			key := publication.CredentialKey("bearer-stopped")
			stopForTest(t, fence, key)
			check, err := commitThrough(fence, ownerRequest(fence, "nonce-stopped", key), "v1attestcompose-unit/fence-stopped", nil, nil)
			if !errors.Is(err, publication.ErrStopped) || check.ran {
				t.Fatalf("commit = %v (callback ran %t), want the owner's ErrStopped before the adapter", err, check.ran)
			}
			events := eventsFor(recorder, "nonce-stopped")
			if !reflect.DeepEqual(kinds(events), []string{publication.EventCommitRefused}) || events[0].Error != "stopped" {
				t.Fatalf("events = %+v", events)
			}
			if fence.Status().Latched || markerGeneration("v1attestcompose-unit/fence-stopped") != 0 {
				t.Fatal("a stopped commit published, or the fence latched")
			}
		})

		t.Run("unknown_outcome_with_a_held_ticket", func(t *testing.T) {
			// Labelled fault injection: the real commit runs, then its
			// result is reported as unknown, as a lost COMMIT reply would.
			fence, recorder := openFenceForTest(t)
			check, err := commitThrough(fence, ownerRequest(fence, "nonce-unknown", publication.CredentialKey("bearer-unknown")),
				"v1attestcompose-unit/fence-unknown", nil, func(err error) error {
					if err != nil {
						t.Fatalf("the injected commit failed for real: %v", err)
					}
					return driver.ErrIndeterminate{IdempotencyKey: "fault-injection"}
				})
			if _, unknown := driver.Indeterminate(err); !unknown || !check.ran || check.err != nil {
				t.Fatalf("commit = %v (callback ran %t, error %v)", err, check.ran, check.err)
			}
			events := eventsFor(recorder, "nonce-unknown")
			if !reflect.DeepEqual(kinds(events), []string{publication.EventCommitChecked, publication.EventCommitBegin, publication.EventIndeterminate}) ||
				events[2].Error != "commit outcome unknown" {
				t.Fatalf("events = %+v", events)
			}
			if !fence.Status().Latched {
				t.Fatal("an unknown outcome did not latch the fence")
			}
		})

		if got := store.recorded(); len(got) != 0 {
			t.Fatalf("store-level calls inside the transactions: %v", got)
		}
	})
}
