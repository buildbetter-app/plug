package v1fence_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/publication"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// commitRefusalHint is the hint of a deadline refusal of the owner's
// pre-COMMIT check (internal/server/owner refusal.go).
const commitRefusalHint = "commit deadline; this publication was rolled back; retry with the same idempotency key"

// partialHoldLead is how long the hold keeps the armed request's passed
// check (and with it the fence's shared side) so the hold's control ticket
// queues as a waiting writer before the request's next check.
const partialHoldLead = 100 * time.Millisecond

// partialHold is a TEST-ONLY owner tracer (hostOptions.tracer) that refuses
// one later publication of one armed request. Right after the request's
// after-th passed pre-COMMIT check (commit_checked) it takes the fence's
// exclusive side with a control ticket, as another exclusive holder (a
// stop's journal commit, a floor confirmation, Recover or BeginClose) does,
// so the request's next pre-COMMIT check waits out the publication budget
// and the owner's own check refuses it before its COMMIT. It releases the
// side at that refusal. It never refuses anything itself.
type partialHold struct {
	fence atomic.Pointer[publication.Fence]

	mu      sync.Mutex
	key     publication.Key
	after   int
	request string
	passed  int
	done    bool
	ticket  *publication.CommitTicket
	took    chan error
	refused chan publication.Event
}

func (p *partialHold) arm(key publication.Key, after int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.key, p.after, p.request, p.passed, p.done, p.ticket = key, after, "", 0, false, nil
	p.took, p.refused = make(chan error, 1), make(chan publication.Event, 1)
}

// disarm stops matching and releases a ticket still held (for example when
// the hold missed the request's next check).
func (p *partialHold) disarm() (passed int, request string) {
	p.mu.Lock()
	ticket := p.ticket
	passed, request = p.passed, p.request
	p.key, p.ticket, p.done = "", nil, true
	p.mu.Unlock()
	if ticket != nil {
		ticket.Aborted()
	}
	return passed, request
}

func (p *partialHold) Trace(event publication.Event) {
	if event.Source != publication.SourceFence {
		return
	}
	switch event.Kind {
	case publication.EventCommitChecked:
		p.mu.Lock()
		if p.key == "" || p.done || !hasKey(event.Keys, p.key) || (p.request != "" && event.Stream != p.request) {
			p.mu.Unlock()
			return
		}
		p.request = event.Stream
		p.passed++
		start, took := p.passed == p.after, p.took
		p.mu.Unlock()
		if !start {
			return
		}
		go func() {
			ticket, err := p.fence.Load().BeginCommit(context.Background(), publication.CommitIntent{Control: true, Method: "test.hold-after-publication"})
			if err == nil {
				p.mu.Lock()
				if p.done {
					p.mu.Unlock()
					ticket.Aborted()
				} else {
					p.ticket = ticket
					p.mu.Unlock()
				}
			}
			took <- err
		}()
		time.Sleep(partialHoldLead)
	case publication.EventCommitRefused:
		p.mu.Lock()
		if p.key == "" || p.done || p.request == "" || event.Stream != p.request {
			p.mu.Unlock()
			return
		}
		ticket, refused := p.ticket, p.refused
		p.ticket, p.done = nil, true
		p.mu.Unlock()
		if ticket != nil {
			ticket.Aborted()
		}
		select {
		case refused <- event:
		default:
		}
	}
}

// checkpointState reads one checkpoint's generation and payload through an
// independent readback handle (generation 0 when absent; an empty payload,
// such as the lease overlay a claim clears, leaves payload unchanged).
func checkpointState(t *testing.T, store driver.Store, key string, payload any) uint64 {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	checkpoint, err := store.(fullStore).LoadCheckpoint(ctx, key)
	if errors.Is(err, driver.ErrNotFound) {
		return 0
	}
	if err != nil {
		t.Fatal(err)
	}
	if len(checkpoint.Payload) == 0 {
		return checkpoint.Generation
	}
	if err := json.Unmarshal(checkpoint.Payload, payload); err != nil {
		t.Fatalf("checkpoint %s: %v", key, err)
	}
	return checkpoint.Generation
}

type overlayState struct {
	ExpiresAt     time.Time `json:"expiresAt"`
	LastHeartbeat time.Time `json:"lastHeartbeat"`
}

// heartbeatSpacing is how old the lease overlay's last heartbeat must be
// before a heartbeat arms a new expiry: within a second of the last one the
// pipeline reuses the current expiry and skips the overlay save.
const heartbeatSpacing = 1500 * time.Millisecond

// transientRefusal reports a refusal before any publication of the call:
// the transport's authentication admission or the authorization chain
// answering unavailable within its 50 ms budget on a loaded host.
func transientRefusal(call wireCall) bool {
	return unavailableAtAdmission(call) || call.Reply.code() == "authz_unavailable"
}

type receiptState struct {
	State          string    `json:"state"`
	LeaseExpiresAt time.Time `json:"leaseExpiresAt"`
}

// TestCommitHintAfterPartialHeartbeat (P-9) refuses a later publication of
// one bead.heartbeat on a claimed bead, on both engines through the public
// route, with the K2 publication budget. A heartbeat publishes three times,
// each behind the owner's pre-COMMIT check: it reserves its receipt, saves
// the lease overlay (extending the lease) and publishes the receipt. A
// TEST-ONLY control ticket holds the fence right after the after-th passed
// check, so the owner's own check refuses the next publication:
//
//   - overlay (after 1): the reserved receipt is durable, the overlay is
//     unchanged;
//   - receipt (after 2): the overlay is durable and the lease extended, the
//     receipt is still reserved.
//
// Either way the caller gets a released retryable busy whose hint claims
// only this publication's rollback (never that nothing was committed), and
// a retry with the same idempotency key completes with the reserved lease
// expiry; after the receipt refusal it is a replay of the already-extended
// lease.
func TestCommitHintAfterPartialHeartbeat(t *testing.T) {
	forEachEngine(t, func(t *testing.T, e engine) {
		ev := newEvidence(t, "P9-commit-hint-partial", e.name)
		recorder := &publication.Recorder{}
		floor := startRegistry(t, installation, e.storeDir())
		hold := &partialHold{}
		h := newHost(t, e, floor, recorder, hostOptions{tracer: hold})
		hold.fence.Store(h.owner.Fence())
		t.Cleanup(func() { hold.disarm() })
		h.start()
		calls := &journal{}
		ev.attach(recorder, calls)
		c := h.conn(calls)
		direct := directStore(t, h.e)
		by := worker("p9-partial")
		token := h.issue(by)
		writerKey := publication.CredentialKey(token)
		bead := createdBead(t, setupBead(t, h, c, token, "p9-partial", "p9 partial heartbeat"))
		var claim wireCall
		for attempt := 0; attempt < 3; attempt++ {
			h.renew()
			claim = c.call(token, "p9-partial", "bead.claim", map[string]any{"id": map[string]any{"id": bead}}, map[string]any{"project": project, "idempotencyKey": idem("p9-partial-claim")})
			if !transientRefusal(claim) {
				break
			}
			t.Logf("claim: retry %d with the same key after a transient refusal (load): %s", attempt+1, describe(claim))
		}
		if claim.Status != http.StatusOK || claim.Reply.Error != nil {
			t.Fatalf("claim: %s", describe(claim))
		}
		heartbeat := func(key string) wireCall {
			h.renew()
			return c.call(token, "p9-partial", "bead.heartbeat", map[string]any{"id": map[string]any{"id": bead}}, map[string]any{"project": project, "idempotencyKey": key})
		}
		results := map[string]any{"publicationBudget": h.owner.Fence().Config().PublicationBudget.String(), "claim": claim}
		overlayKey := leaseOverlayKey(bead)

		for _, tc := range []struct {
			name  string
			after int
		}{{"overlay", 1}, {"receipt", 2}} {
			var record map[string]any
			for attempt := 1; ; attempt++ {
				key := idem("p9-partial-" + tc.name + "-" + nonce())
				receiptKey := heartbeatReceiptKey(t, by, key)
				var overlayBefore overlayState
				generationBefore := checkpointState(t, direct, overlayKey, &overlayBefore)
				if wait := time.Until(overlayBefore.LastHeartbeat.Add(heartbeatSpacing)); wait > 0 {
					time.Sleep(wait)
				}
				mark := recorder.Mark()
				hold.arm(writerKey, tc.after)
				refused := heartbeat(key)
				passed, request := hold.disarm()
				var refusal publication.Event
				select {
				case refusal = <-hold.refused:
				default:
				}
				if refusal.Kind == "" {
					// The hold did not catch the next check (it could not
					// queue in time, or the request was refused before its
					// publications by an unavailable admission or
					// authorization on a loaded host): a harness miss, not the
					// behaviour under test. Retry with a fresh key.
					if attempt == 3 {
						t.Fatalf("%s: the TEST-ONLY hold never refused the heartbeat's publication %d (passed %d checks): %s", tc.name, tc.after+1, passed, describe(refused))
					}
					t.Logf("%s: attempt %d: the hold missed (passed %d checks): %s", tc.name, attempt, passed, describe(refused))
					continue
				}
				// The behaviour under test: the owner's own check refused this
				// publication after the earlier ones committed.
				retryableBusy(t, tc.name, refused)
				if hint := refused.Reply.Error.Data.Hint; hint != commitRefusalHint || strings.Contains(hint, "nothing") {
					// Reported without stopping the cell: the readback below
					// shows what this publication's predecessors committed.
					t.Errorf("%s: hint %q; want %q", tc.name, hint, commitRefusalHint)
				}
				if passed != tc.after || refusal.Error != "deadline" || refusal.Stream != request {
					t.Fatalf("%s: %d checks passed and refusal %+v; want %d passed and one deadline refusal of the request", tc.name, passed, refusal, tc.after)
				}
				var overlayAfter overlayState
				var receipt receiptState
				generationAfter := checkpointState(t, direct, overlayKey, &overlayAfter)
				receiptGeneration := checkpointState(t, direct, receiptKey, &receipt)
				if receiptGeneration == 0 || receipt.State != "reserved" || receipt.LeaseExpiresAt.IsZero() {
					t.Fatalf("%s: the receipt reserved before the refusal is not durable: generation %d %+v", tc.name, receiptGeneration, receipt)
				}
				switch tc.after {
				case 1:
					if generationAfter != generationBefore {
						t.Fatalf("overlay: the refused overlay save published: generation %d -> %d", generationBefore, generationAfter)
					}
				case 2:
					if generationAfter != generationBefore+1 || !overlayAfter.ExpiresAt.Equal(receipt.LeaseExpiresAt) || !overlayAfter.ExpiresAt.After(overlayBefore.ExpiresAt) {
						t.Fatalf("receipt: the overlay saved before the refusal is not durable: generation %d -> %d, expiry %v -> %v, reserved %v",
							generationBefore, generationAfter, overlayBefore.ExpiresAt, overlayAfter.ExpiresAt, receipt.LeaseExpiresAt)
					}
				}
				again := heartbeat(key)
				for retry := 1; retry <= 2 && transientRefusal(again); retry++ {
					t.Logf("%s: same-key retry %d after a transient refusal (load): %s", tc.name, retry, describe(again))
					again = heartbeat(key)
				}
				var lease struct {
					LeaseExpiresAt time.Time `json:"leaseExpiresAt"`
				}
				if again.Status != http.StatusOK || again.Reply.Error != nil || json.Unmarshal(again.Reply.Result, &lease) != nil || !lease.LeaseExpiresAt.Equal(receipt.LeaseExpiresAt) {
					t.Fatalf("%s: retry with the same key: %s; want the reserved lease expiry %v", tc.name, describe(again), receipt.LeaseExpiresAt)
				}
				if tc.after == 2 && !again.Reply.Meta.Replayed {
					t.Fatalf("receipt: the retry did not replay the committed overlay's lease: %s", describe(again))
				}
				var published receiptState
				checkpointState(t, direct, receiptKey, &published)
				if published.State != "published" {
					t.Fatalf("%s: the retry left the receipt %+v", tc.name, published)
				}
				record = map[string]any{"attempts": attempt, "request": request, "checksPassed": passed, "commitRefused": refusal, "refusal": refused,
					"overlayGenerationBefore": generationBefore, "overlayGenerationAfter": generationAfter, "overlayExpiryBefore": overlayBefore.ExpiresAt,
					"overlayExpiryAfter": overlayAfter.ExpiresAt, "receiptAfterRefusal": receipt, "retry": again, "receiptAfterRetry": published,
					"fenceEvents": len(recorder.Since(mark))}
				break
			}
			results[tc.name] = record
		}
		ev.write("cells", results)
		ev.note("hold: TEST-ONLY owner tracer that takes a control ticket on the owner's fence right after the armed heartbeat's passed pre-COMMIT check; the refusal and its hint come from the owner's own checkCommit")
	})
}
