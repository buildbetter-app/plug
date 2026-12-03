package owner

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/publication"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// journalCaller returns a caller context with a stop key, trace attribution,
// a refusing pre-COMMIT callback and a one-minute deadline.
func journalCaller(t *testing.T) (context.Context, context.CancelFunc, error) {
	t.Helper()
	refused := errors.New("caller's fence check")
	caller := publication.WithKeys(context.Background(), publication.CredentialKey("token-caller"))
	caller = publication.WithRequest(caller, "request-1")
	caller = publication.WithConnection(caller, "connection-1")
	caller = driver.WithWorkflowScopeAuthority(caller, func(context.Context) error { return refused })
	caller, cancel := context.WithTimeout(caller, time.Minute)
	if err := driver.ValidateWorkflowScopeAuthority(caller); !errors.Is(err, refused) {
		cancel()
		t.Fatalf("the caller context should carry its callback: %v", err)
	}
	return caller, cancel, refused
}

// checkStripped checks that ctx carries the caller's trace attribution and
// none of its keys or pre-COMMIT callback.
func checkStripped(t *testing.T, what string, ctx context.Context) {
	t.Helper()
	if keys := publication.KeysFrom(ctx); len(keys) != 0 {
		t.Fatalf("%s kept the caller's keys: %v", what, keys)
	}
	if err := driver.ValidateWorkflowScopeAuthority(ctx); err != nil {
		t.Fatalf("%s kept the caller's pre-COMMIT callback: %v", what, err)
	}
	if publication.RequestFrom(ctx) != "request-1" || publication.ConnectionFrom(ctx) != "connection-1" {
		t.Fatalf("%s lost the trace attribution: %q %q", what, publication.RequestFrom(ctx), publication.ConnectionFrom(ctx))
	}
}

// TestPublicationContextOutlivesTheCaller checks the owner's own context of
// a journal publication: it does not inherit the caller's keys or
// pre-COMMIT callback, keeps the trace attribution, has the owner journal
// budget as its only deadline, and does not end when the caller cancels or
// passes its deadline, so a caller cannot reach the native COMMIT.
func TestPublicationContextOutlivesTheCaller(t *testing.T) {
	caller, cancelCaller, _ := journalCaller(t)
	defer cancelCaller()

	before := time.Now()
	ctx, release := publicationContext(caller, time.Hour)
	defer release()
	checkStripped(t, "publication context", ctx)
	got, ok := ctx.Deadline()
	if want, _ := caller.Deadline(); !ok || got.Equal(want) || got.Before(before.Add(time.Hour)) || got.After(time.Now().Add(time.Hour)) {
		t.Fatalf("publication context deadline = %v %v; want the one-hour owner budget, not the caller's %v", got, ok, want)
	}
	cancelCaller()
	<-caller.Done()
	select {
	case <-ctx.Done():
		t.Fatalf("publication context ended with the caller: %v", ctx.Err())
	case <-time.After(50 * time.Millisecond):
	}

	expired, cancelExpired := context.WithDeadline(publication.WithRequest(context.Background(), "request-2"), time.Now().Add(-time.Second))
	defer cancelExpired()
	ctx, release = publicationContext(expired, time.Hour)
	defer release()
	if err := ctx.Err(); err != nil || publication.RequestFrom(ctx) != "request-2" {
		t.Fatalf("publication context of an expired caller: %v %q; want live with its attribution", err, publication.RequestFrom(ctx))
	}

	short, cancelShort := publicationContext(context.Background(), time.Millisecond)
	defer cancelShort()
	select {
	case <-short.Done():
		if !errors.Is(short.Err(), context.DeadlineExceeded) {
			t.Fatalf("an exhausted owner budget ended the publication context with %v", short.Err())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the owner budget did not bound the publication context")
	}
}

// TestReadContextEndsWithTheCaller checks the context of the reads before a
// journal publication: stripped like the publication context, with the
// caller's deadline, and ended by the caller's cancellation.
func TestReadContextEndsWithTheCaller(t *testing.T) {
	caller, cancelCaller, _ := journalCaller(t)
	defer cancelCaller()

	ctx, release := readContext(caller)
	defer release()
	checkStripped(t, "read context", ctx)
	want, _ := caller.Deadline()
	if got, ok := ctx.Deadline(); !ok || !got.Equal(want) {
		t.Fatalf("read context deadline = %v %v, want %v", got, ok, want)
	}
	if err := waiting(ctx); err != nil {
		t.Fatalf("waiting with a live caller: %v", err)
	}
	cancelCaller()
	select {
	case <-ctx.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("read context did not end with the caller")
	}
	if err := waiting(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("waiting after the caller cancelled = %v", err)
	}

	// A deadline that has passed refuses even before the context's own timer
	// has fired.
	passed := deadlineOnly{Context: context.Background(), deadline: time.Now().Add(-time.Millisecond)}
	if err := waiting(passed); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("waiting past the caller's deadline = %v", err)
	}
}

// deadlineOnly reports a deadline without ending.
type deadlineOnly struct {
	context.Context
	deadline time.Time
}

func (c deadlineOnly) Deadline() (time.Time, bool) { return c.deadline, true }

// TestAcquireWithinCapsTheFenceWaitByTheCallerDeadline checks the gate
// callback of a journal publication: the fence wait is capped by the
// caller's deadline (a refusal there is a rollback before COMMIT), the
// caller's cancellation does not refuse it, and without a caller deadline
// the publication budget alone bounds it.
func TestAcquireWithinCapsTheFenceWaitByTheCallerDeadline(t *testing.T) {
	fence, err := publication.New(publication.Config{PublicationBudget: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	holder, err := fence.BeginCommit(ctx, publication.CommitIntent{Control: true, Method: "test.hold"})
	if err != nil {
		t.Fatal(err)
	}
	soon, cancelSoon := context.WithTimeout(ctx, 30*time.Millisecond)
	defer cancelSoon()
	gate := fence.Gate(publication.CommitIntent{Control: true, Method: "owner.confirm"})
	started := time.Now()
	if err := acquireWithin(soon, gate)(ctx); !errors.Is(err, publication.ErrDeadline) || time.Since(started) > 10*time.Second {
		t.Fatalf("a fence wait past the caller's deadline = %v after %v, want ErrDeadline", err, time.Since(started))
	}
	holder.Aborted()

	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	gate = fence.Gate(publication.CommitIntent{Control: true, Method: "owner.confirm"})
	if err := acquireWithin(cancelled, gate)(ctx); err != nil {
		t.Fatalf("a cancelled caller refused the fence wait: %v", err)
	}
	gate.Aborted()
}
