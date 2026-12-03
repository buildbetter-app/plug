package owner

import (
	"net/http"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/publication"
)

// These tests end a credential's watch session, and with it every watch the
// credential opened (attached or not, halted or not), as soon as the
// credential's authority ends, instead of at a reported expiry that may be
// far away. The provider is the TEST-ONLY expiringRing (lifetime_test.go):
// each key reports an expiry an hour out, so neither the expiry nor (except
// in the idle test) the default five-minute idle TTL can close a watch
// within these tests. A from-floor event.subscribe on this fixture ends at
// the seeded ontology with a terminal reset, which halts the watch at once;
// a subscribe from that reset's cursor polls.

// sessionWait bounds how long a test waits for an ended session's watches to
// close: far below the reported expiry and the default idle TTL.
const sessionWait = 10 * time.Second

// unattachedWatches opens a halted (from-floor) and a polling (from the
// reset cursor) watch for token without attaching either.
func unattachedWatches(f *watchFixture, token string) (halted, polling openedWatch) {
	f.t.Helper()
	params := map[string]any{"filter": map[string]any{}}
	halted = f.subscribe(token, "event.subscribe", params)
	polling = f.subscribe(token, "event.subscribe", map[string]any{"filter": map[string]any{}, "from": halted.Cursor})
	return halted, polling
}

// waitClosed waits until key has no open watch and reports how long that
// took, failing after sessionWait.
func waitClosed(t *testing.T, f *watchFixture, key publication.Key, what string) time.Duration {
	t.Helper()
	start := time.Now()
	for f.watch.WatchCount(key) != 0 {
		if time.Since(start) > sessionWait {
			t.Fatalf("%s: %d watches of the credential are still open %v later", what, f.watch.WatchCount(key), sessionWait)
		}
		time.Sleep(5 * time.Millisecond)
	}
	return time.Since(start)
}

// oneSessionEnd requires exactly one session end of key after mark, with
// reason.
func oneSessionEnd(t *testing.T, f *watchFixture, mark uint64, key publication.Key, reason, what string) publication.Event {
	t.Helper()
	ends := sessionEnds(f.recorder.Events(), mark, key)
	if len(ends) != 1 || ends[0].Error != reason {
		t.Fatalf("%s: session ends %+v; want one %s end", what, ends, reason)
	}
	return ends[0]
}

// TestSessionIdleTTLBoundsAReportedExpiry: a credential whose provider
// reports an expiry an hour out, and whose holder makes no further request,
// loses its session after the idle TTL: both its unattached watches close
// with the reason session_idle, long before the expiry.
func TestSessionIdleTTLBoundsAReportedExpiry(t *testing.T) {
	const ttl = time.Second
	f, ring := newLifetimeFixture(t, lifetimeOptions{credentials: true, sessionTTL: ttl})
	reader := ring.issue(t, watchUser, time.Now().Add(time.Hour))
	key := publication.CredentialKey(reader)
	mark := f.recorder.Mark()
	unattachedWatches(f, reader)
	if count := f.watch.WatchCount(key); count != 2 {
		t.Fatalf("open watches = %d, want 2", count)
	}
	opened := time.Now()
	waitClosed(t, f, key, "idle credential with a reported expiry")
	if elapsed := time.Since(opened); elapsed < ttl/2 {
		t.Fatalf("the watches closed %v after the last admission, before the %v idle TTL", elapsed, ttl)
	}
	oneSessionEnd(t, f, mark, key, "session_idle", "idle credential with a reported expiry")
}

// TestStopEndsTheSessionOfItsKey: identity.stop of a credential with a
// halted and a polling unattached watch ends the credential's session when
// the stop's deny is installed: both watches close at once with the reason
// stopped, and the halted watch can no longer be attached.
func TestStopEndsTheSessionOfItsKey(t *testing.T) {
	f, ring := newLifetimeFixture(t, lifetimeOptions{credentials: true})
	reader := ring.issue(t, watchUser, time.Now().Add(time.Hour))
	key := publication.CredentialKey(reader)
	halted, _ := unattachedWatches(f, reader)
	mark := f.recorder.Mark()
	stopStatusOf(t, "identity.stop", stopSelf(t, f, reader, "session-end"))
	waitClosed(t, f, key, "stopped credential")
	oneSessionEnd(t, f, mark, key, "stopped", "stopped credential")
	f.refused(reader, halted.SubscriptionID, http.StatusUnauthorized, "unauthenticated")
}

// TestStoppedAttachEndsTheSession: a deny installed without the stop path
// (TEST-ONLY control commit) is enforced by every watch of the key within a
// coalescing window, halted ones included; the refused attach of the
// stopped key then ends the credential's session with the reason stopped.
func TestStoppedAttachEndsTheSession(t *testing.T) {
	f, ring := newLifetimeFixture(t, lifetimeOptions{credentials: true})
	reader := ring.issue(t, watchUser, time.Now().Add(time.Hour))
	halted, _ := unattachedWatches(f, reader)
	key := f.deny(reader)
	waitClosed(t, f, key, "denied credential")
	mark := f.recorder.Mark()
	f.refused(reader, halted.SubscriptionID, http.StatusUnauthorized, "unauthenticated")
	oneSessionEnd(t, f, mark, key, "stopped", "refused attach of a stopped key")
}

// TestHaltedWatchRechecksAuthority: a halted unattached watch rechecks the
// stream authority every coalescing window like a polling one, so it closes
// once the owner latches admission.
func TestHaltedWatchRechecksAuthority(t *testing.T) {
	f, ring := newLifetimeFixture(t, lifetimeOptions{credentials: true})
	reader := ring.issue(t, watchUser, time.Now().Add(time.Hour))
	key := publication.CredentialKey(reader)
	params := map[string]any{"filter": map[string]any{}}
	f.subscribe(reader, "event.subscribe", params)
	if count := f.watch.WatchCount(key); count != 1 {
		t.Fatalf("open watches = %d, want the halted one", count)
	}
	f.owner.Fence().Latch("test latch with a halted watch")
	waitClosed(t, f, key, "halted watch of a latched owner")
	if err := f.owner.Recover(f.ctx); err != nil {
		t.Fatalf("Recover: %v", err)
	}
}
