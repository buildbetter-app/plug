package v1compose_test

import (
	"context"
	"net/http"
	"os"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/presence"
	"github.com/buildbetter-app/plugs/internal/core/publication"
	"github.com/buildbetter-app/plugs/internal/server/owner"
	"github.com/buildbetter-app/plugs/internal/server/v1compose"
)

// fenceDefectProbes opts in to the fence defect probes. A probe asserts what
// the V1 specification requires of a fence behaviour that the compose review
// found wrong; it is expected RED until the fence changes, so a default run
// skips it. A probe is evidence for the fence owner, not a cell of the
// compose brief.
const fenceDefectProbes = "PLUG_V1COMPOSE_FENCE_DEFECT_PROBES"

const (
	// p1CopyAge outlasts the registry's one-second admission copy
	// (principal.admissionTTL), so the owner's re-admission reads the store.
	p1CopyAge = 1100 * time.Millisecond
	// p1ReadDelay outlasts the authenticator's 50 ms admission budget
	// (authn.Authenticator.Admit) on every re-admission attempt.
	p1ReadDelay = 250 * time.Millisecond
	p1Method    = "auth.stepUp.begin"
)

// TestFenceDefectP1RetryableAfterPublishedCommit probes fence defect P-1.
// Since the fence's P-1 fix the owner re-admits a request's bearer through
// the provider chain before it stages the result frame (owner.releaseFrame).
// When the provider is unavailable on every re-admission attempt, the owner
// answers HTTP 503 authn_unavailable with retryable true, also when the
// request's protected commit has already published. Storage K2 allows a
// retryable unavailable only for a proven precommit failure; a client that
// trusts the flag duplicates a non-idempotent write, and auth.stepUp.begin
// mints a fresh challenge on every call.
//
// The probe forces exactly that, with nothing simulated but the store's
// latency: a one-shot AfterAdmission hook arms the instrumented store to
// delay, past the 50 ms admission budget, every registry read the request
// makes after its own protected commit (instrStore.slowAfterCommit), and
// then waits out the registry's one-second admission copy before the request
// dispatches, so the owner's re-admission must read the store. The commit
// itself, the gate, the provider chain and the owner's answer are the
// production ones.
//
// It first requires that the forced scenario happened (the request's
// protected commit published one challenge, then the owner's re-admission
// refused the frame as authn_unavailable after slowed registry reads);
// otherwise the probe is inconclusive and fails as such. It then follows the
// answer's retryable flag as a client would, resending the identical request,
// and records the duplicate that creates. The verdict is K2's: an answer to
// a request whose commit published must not invite a duplicate, so it must
// not be retryable unless it reports the commit's outcome (data.details).
// Today the owner answers a bare retryable authn_unavailable, so the probe
// is RED on both engines.
func TestFenceDefectP1RetryableAfterPublishedCommit(t *testing.T) {
	if os.Getenv(fenceDefectProbes) != "1" {
		t.Skipf("fence defect probe P-1 (expected RED until the owner stops answering a retryable authn_unavailable after a published commit); set %s=1 to run it", fenceDefectProbes)
	}
	forEachEngine(t, func(t *testing.T, e engine) {
		h := newHost(t, e, "P1-fence-defect-probe", hostOptions{})
		h.ev.proof = "fence defect probe (opt-in, not a compose cell): public-wire loopback exchanges; the store latency after the request's commit is injected by the instrumented wrapper; store readback and the fence trace are labelled"
		key := h.keyOf("alice")
		token := h.ids["alice"].token
		const label = "p1-probe"
		op := attestOperation(label)
		params := beginParams(op, gateBinding(label))
		challengePrefix := presence.KeyPrefix + "challenge/"

		before := h.digest()
		keysBefore := h.protectedKeys()
		mark := h.record.Mark()
		calls, txs := h.store.mark()
		requests := make(chan string, 1)
		var fired atomic.Bool
		h.hooks.set(func(ctx context.Context, keys []publication.Key, methods []string) {
			// Server goroutine, before dispatch: no t calls. One shot, exact
			// method and key.
			if len(methods) != 1 || methods[0] != p1Method || !onlyKey(keys, key) || !fired.CompareAndSwap(false, true) {
				return
			}
			request := publication.RequestFrom(ctx)
			h.store.slowAfterCommit(request, p1ReadDelay)
			time.Sleep(p1CopyAge)
			requests <- request
		})
		var r reply
		for try := 1; ; try++ {
			attemptBefore := h.digest()
			r = h.callOnce("p1/begin", "alice", token, p1Method, params, attemptBefore)
			if fired.Load() || r.Status != http.StatusServiceUnavailable || r.Error == nil || r.Error.Data.Code != "authn_unavailable" || try > maxAdmissionRetries {
				break
			}
			// The transport's own admission refused before dispatch: the hook
			// never fired and nothing was armed or written.
			h.conserve("p1/begin/transient-admission", attemptBefore)
			h.ev.transient("authn-before-dispatch", "p1/begin", map[string]any{"attempt": try})
			t.Logf("p1/begin: attempt %d: authn_unavailable before dispatch; nothing durable changed; retried", try)
		}
		h.hooks.set(nil)
		slowed := h.store.slowAfterCommit("", 0)
		var request string
		select {
		case request = <-requests:
		default:
			t.Fatalf("p1/begin: inconclusive: the admission hook did not fire (HTTP %d %s)", r.Status, r.Response)
		}

		// The forced scenario happened: the request dispatched, passed its own
		// commit check, took the exclusive side and committed its protected
		// write, and only then did the owner's re-admission of its bearer find
		// the provider unavailable and refuse the result frame before staging.
		dispatched, events := h.requestEvents(mark, p1Method)
		if dispatched != request {
			t.Fatalf("p1: inconclusive: dispatch request %q, hook saw %q", dispatched, request)
		}
		want := []sourceKind{
			{owner.SourceOwner, owner.EventDispatch},
			{publication.SourceFence, publication.EventCommitChecked},
			{publication.SourceFence, publication.EventCommitBegin},
			{publication.SourceFence, publication.EventCommitted},
			{owner.SourceOwner, owner.EventCredentialRefused},
		}
		if got := sourceKinds(events); !reflect.DeepEqual(got, want) {
			t.Fatalf("p1: inconclusive: request events %v, want %v (HTTP %d %s)", got, want, r.Status, r.Response)
		}
		committed, refusal := events[3], events[4]
		if committed.Method != v1compose.MethodPresenceCommit || !onlyKey(committed.Keys, key) || refusal.Error != "authn_unavailable" ||
			refusal.Route != owner.RouteRPC || refusal.Sequence != 1 || !onlyKey(refusal.Keys, key) {
			t.Fatalf("p1: inconclusive: commit %+v and release refusal %+v are not the protected commit and the re-admission's unavailable provider", committed, refusal)
		}
		if len(slowed) == 0 {
			t.Fatal("p1: inconclusive: no registry read of the request was delayed after its commit")
		}
		_, violations, done := h.store.since(calls, txs)
		if len(violations) != 0 {
			t.Fatalf("p1: store-level calls inside write transactions: %+v", violations)
		}
		if len(done) != 1 || done[0].Request != request || done[0].Outcome != "committed" || len(done[0].Staged) != 1 || !strings.HasPrefix(done[0].Staged[0], challengePrefix) {
			t.Fatalf("p1: inconclusive: transactions %+v, want the request's one committed challenge write", done)
		}
		published := h.graphUnchanged("p1/published", before)
		gained := keyDiff(keysBefore, h.protectedKeys())
		if published.Protected == before.Protected || len(gained) != 1 || gained[0] != done[0].Staged[0] {
			t.Fatalf("p1: inconclusive: protected keys gained %v; want exactly the committed challenge", gained)
		}
		first := h.orphanChallenge("p1/published-challenge", gained[0])
		if first.State != presence.StatePending || first.Binding.IdempotencyKey != op.Key || strings.Contains(string(r.Response), first.ID) {
			t.Fatalf("p1: inconclusive: published challenge %+v (handle on the wire %v)", first, strings.Contains(string(r.Response), first.ID))
		}

		// The answer to that published request, and what a client that
		// follows its retryable flag does: resend the identical request.
		invites := r.Error != nil && r.Error.Data.Retryable && len(r.Error.Data.Details) == 0
		var answer map[string]any
		if r.Error != nil {
			answer = map[string]any{"httpStatus": r.Status, "jsonRpcCode": r.Error.Code, "code": r.Error.Data.Code, "retryable": r.Error.Data.Retryable,
				"hint": r.Error.Data.Hint, "details": r.Error.Data.Details}
		} else {
			answer = map[string]any{"httpStatus": r.Status, "result": true}
		}
		retryBefore := h.digest()
		retried, retry := h.begin("p1/retry-as-invited", "alice", op, gateBinding(label))
		var second presence.Challenge
		duplicate := false
		if retry.Error == nil && retried.ChallengeID != "" {
			second, _ = h.challenge("p1/retry-challenge", retried.ChallengeID)
			duplicate = retried.ChallengeID != first.ID && second.State == presence.StatePending && second.Binding.IdempotencyKey == op.Key
		}
		gainedTotal := keyDiff(keysBefore, h.protectedKeys())
		finding := map[string]any{
			"probe": "P-1", "engine": e.name, "request": request,
			"requestEvents": events, "slowedReads": slowed, "transaction": done[0],
			"publishedChallenge": map[string]any{"key": gained[0], "state": first.State, "idempotencyKey": first.Binding.IdempotencyKey},
			"answer":             answer, "invitesDuplicate": invites,
			"followedTheFlag": map[string]any{"httpStatus": retry.Status, "secondChallengeId": retried.ChallengeID,
				"secondChallengePending": second.State == presence.StatePending, "duplicateForTheSameOperation": duplicate,
				"protectedKeysGained": len(gainedTotal), "digestBefore": retryBefore},
			"spec": "Storage K2 (generalized-ontology-storage.md): a proven precommit failure can return retryable unavailable, and unknown commit follows the closed-latch rule",
		}
		h.ev.write("p1-probe.json", finding)
		h.ev.readback("p1", "fence defect probe P-1 finding", finding)
		h.requireNoViolations()
		if invites {
			t.Fatalf("fence defect P-1: after the request's protected commit published challenge %s, the owner answered HTTP %d %s retryable=%v with no outcome (%s); following the flag published a second pending challenge for the same operation (duplicate %v, %d protected keys gained)",
				gained[0], r.Status, r.Error.Data.Code, r.Error.Data.Retryable, r.Response, duplicate, len(gainedTotal))
		}
	})
}
