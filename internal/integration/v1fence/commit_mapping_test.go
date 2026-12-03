package v1fence_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/publication"
	"github.com/buildbetter-app/plugs/internal/server/owner"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// exclusiveHold holds the fence's exclusive side with a control ticket, as a
// slow owner-journal publication does, and releases it at the first staged
// RPC frame of one credential: by then that request's pre-COMMIT check has
// already run out of its publication budget, and the release lets the
// refusal itself be admitted and written.
type exclusiveHold struct {
	ticket   *publication.CommitTicket
	once     sync.Once
	staged   chan publication.FrameInfo
	released time.Time
}

func holdExclusive(t *testing.T, h *host, token string) *exclusiveHold {
	t.Helper()
	ticket, err := h.owner.Fence().BeginCommit(context.Background(), publication.CommitIntent{Control: true, Method: "test.hold-exclusive"})
	if err != nil {
		t.Fatal(err)
	}
	hold := &exclusiveHold{ticket: ticket, staged: make(chan publication.FrameInfo, 1)}
	match := keyed(token, owner.RouteRPC)
	h.hooks.set(func(_ context.Context, info publication.FrameInfo) {
		if !match(info) {
			return
		}
		hold.once.Do(func() {
			hold.released = time.Now().UTC()
			ticket.Aborted()
			hold.staged <- info
		})
	}, nil, nil)
	t.Cleanup(ticket.Aborted) // idempotent
	return hold
}

func (hold *exclusiveHold) frame(t *testing.T) publication.FrameInfo {
	t.Helper()
	select {
	case info := <-hold.staged:
		return info
	case <-time.After(30 * time.Second):
		t.Fatal("the held request's response was never staged")
		return publication.FrameInfo{}
	}
}

// commitRefusals returns the fence's commit refusals of request.
func commitRefusals(events []publication.Event, request string) []publication.Event {
	var out []publication.Event
	for _, event := range events {
		if event.Source == publication.SourceFence && event.Kind == publication.EventCommitRefused && event.Stream == request {
			out = append(out, event)
		}
	}
	return out
}

// retryableBusy requires a released JSON-RPC busy error (HTTP 200,
// -32016, data.code busy, retryable) without a result.
func retryableBusy(t *testing.T, what string, call wireCall) {
	t.Helper()
	if call.Status != http.StatusOK || call.Reply.Error == nil || call.Reply.Error.Code != -32016 || call.Reply.code() != "busy" ||
		!call.Reply.Error.Data.Retryable || len(call.Reply.Result) != 0 {
		t.Fatalf("%s: want a released retryable busy (-32016) without a result, got %s", what, describe(call))
	}
}

// checkpointGeneration reads one checkpoint's generation through an
// independent readback handle (0 when absent).
func checkpointGeneration(t *testing.T, store driver.Store, key string) uint64 {
	t.Helper()
	full, ok := store.(fullStore)
	if !ok {
		t.Fatalf("readback store %T lacks LoadCheckpoint", store)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	checkpoint, err := full.LoadCheckpoint(ctx, key)
	if errors.Is(err, driver.ErrNotFound) {
		return 0
	}
	if err != nil {
		t.Fatal(err)
	}
	return checkpoint.Generation
}

// leaseOverlayKey and heartbeatReceiptKey are the pipeline's checkpoint keys
// of a bead's heartbeat lease overlay and of one heartbeat's idempotency
// receipt (no agent label), as the authzrpc claim tests derive them.
func leaseOverlayKey(id string) string {
	digest := sha256.Sum256([]byte("plug/lease/" + id))
	return "plug/lease/" + hex.EncodeToString(digest[:])
}

func heartbeatReceiptKey(t *testing.T, by model.PrincipalRef, key string) string {
	t.Helper()
	principal, err := driver.PrincipalKey(by)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte(principal + "\x00\x00bead.heartbeat\x00" + key))
	return "plug/heartbeat/" + hex.EncodeToString(digest[:])
}

// TestCommitMapping (P-9) drives ordinary writes into the pre-COMMIT fence
// check's deadline on both engines by holding the fence's exclusive side
// with a control ticket, through the public HTTP route:
//
//   - bead.create: the check runs out of its publication budget, the write
//     rolls back, and the caller receives a released retryable busy, never
//     internal_error; the head and the idempotency receipt are unchanged
//     (direct readback), and a retry with the same key commits exactly once;
//   - bead.heartbeat on a claimed bead (a headless checkpoint save): when
//     its save reaches the check (required on PostgreSQL), the same
//     retryable busy, with the lease overlay and the heartbeat receipt
//     unchanged, and a retry with the same key succeeds.
func TestCommitMapping(t *testing.T) {
	forEachEngine(t, func(t *testing.T, e engine) {
		ev := newEvidence(t, "P9-commit-mapping", e.name)
		recorder := &publication.Recorder{}
		floor := startRegistry(t, installation, e.storeDir())
		h := newHost(t, e, floor, recorder, hostOptions{})
		h.start()
		calls := &journal{}
		ev.attach(recorder, calls)
		c := h.conn(calls)
		direct := directStore(t, h.e)
		by := worker("p9-writer")
		token := h.issue(by)
		budget := h.owner.Fence().Config().PublicationBudget
		results := map[string]any{"publicationBudget": budget.String()}

		// bead.create into the commit deadline.
		key := idem("p9-create")
		before := directReadback(t, direct, by, "bead.create", key)
		if before.Receipt {
			t.Fatal("create: a receipt exists before the call")
		}
		h.renew()
		hold := holdExclusive(t, h, token)
		mark := recorder.Mark()
		refused := beadCreate(c, token, "p9-writer", "p9 refused at the commit deadline", key)
		info := hold.frame(t)
		h.hooks.clear()
		retryableBusy(t, "create", refused)
		refusals := commitRefusals(recorder.Since(mark), info.Stream)
		if len(refusals) != 1 || refusals[0].Error != "deadline" || time.Duration(refusals[0].WaitNanos) < budget {
			t.Fatalf("create: commit refusals %+v; want one deadline refusal after the %v budget", refusals, budget)
		}
		after := directReadback(t, direct, by, "bead.create", key)
		if after != before {
			t.Fatalf("create: the refused commit published: before %+v after %+v", before, after)
		}
		h.renew()
		retry := beadCreate(c, token, "p9-writer", "p9 refused at the commit deadline", key)
		bead := createdBead(t, retry)
		if retry.Reply.Meta.Replayed {
			t.Fatalf("create: the retry replayed a receipt: %s", describe(retry))
		}
		committed := directReadback(t, direct, by, "bead.create", key)
		if !committed.Receipt || committed.Head != before.Head+1 || !directBeadExists(t, direct, bead) {
			t.Fatalf("create: the retry did not commit exactly once: before %+v after %+v", before, committed)
		}
		results["create"] = map[string]any{"request": info.Stream, "heldReleasedAt": hold.released, "refusal": refused, "commitRefusals": refusals,
			"readbackBefore": before, "readbackAfterRefusal": after, "retry": retry, "readbackAfterRetry": committed}

		// bead.heartbeat on a claimed bead.
		h.renew()
		claim := c.call(token, "p9-writer", "bead.claim", map[string]any{"id": map[string]any{"id": bead}}, map[string]any{"project": project, "idempotencyKey": idem("p9-claim")})
		if claim.Status != http.StatusOK || claim.Reply.Error != nil {
			t.Fatalf("heartbeat: claim: %s", describe(claim))
		}
		heartbeat := func(key string) wireCall {
			return c.call(token, "p9-writer", "bead.heartbeat", map[string]any{"id": map[string]any{"id": bead}}, map[string]any{"project": project, "idempotencyKey": key})
		}
		h.renew()
		mark = recorder.Mark()
		baseline := heartbeat(idem("p9-heartbeat-baseline"))
		if baseline.Status != http.StatusOK || baseline.Reply.Error != nil {
			t.Fatalf("heartbeat: baseline: %s", describe(baseline))
		}
		baselineRequest := frameOf(t, recorder, mark, publication.CredentialKey(token)).Stream
		reached := 0
		for _, event := range recorder.Since(mark) {
			if event.Source == publication.SourceFence && event.Kind == publication.EventCommitChecked && event.Stream == baselineRequest {
				reached++
			}
		}
		record := map[string]any{"claim": claim, "baseline": baseline, "baselineChecks": reached}
		if reached == 0 {
			if e.name == "postgres" {
				t.Fatal("heartbeat: the PostgreSQL heartbeat save did not reach the pre-COMMIT fence check")
			}
			ev.note("heartbeat: the %s heartbeat save did not reach the pre-COMMIT fence check; the held case is not applicable", e.name)
			results["heartbeat"] = record
			ev.write("cells", results)
			return
		}
		heartbeatKey := idem("p9-heartbeat-held")
		overlay, receipt := leaseOverlayKey(bead), heartbeatReceiptKey(t, by, heartbeatKey)
		overlayBefore, receiptBefore := checkpointGeneration(t, direct, overlay), checkpointGeneration(t, direct, receipt)
		if receiptBefore != 0 {
			t.Fatal("heartbeat: a receipt exists before the held call")
		}
		h.renew()
		hold = holdExclusive(t, h, token)
		mark = recorder.Mark()
		held := heartbeat(heartbeatKey)
		info = hold.frame(t)
		h.hooks.clear()
		retryableBusy(t, "heartbeat", held)
		refusals = commitRefusals(recorder.Since(mark), info.Stream)
		if len(refusals) != 1 || refusals[0].Error != "deadline" {
			t.Fatalf("heartbeat: commit refusals %+v; want one deadline refusal", refusals)
		}
		overlayAfter, receiptAfter := checkpointGeneration(t, direct, overlay), checkpointGeneration(t, direct, receipt)
		if overlayAfter != overlayBefore || receiptAfter != 0 {
			t.Fatalf("heartbeat: the refused save published: overlay %d -> %d, receipt %d", overlayBefore, overlayAfter, receiptAfter)
		}
		h.renew()
		again := heartbeat(heartbeatKey)
		var lease struct {
			LeaseExpiresAt time.Time `json:"leaseExpiresAt"`
		}
		if again.Status != http.StatusOK || again.Reply.Error != nil || json.Unmarshal(again.Reply.Result, &lease) != nil || lease.LeaseExpiresAt.IsZero() {
			t.Fatalf("heartbeat: retry: %s", describe(again))
		}
		if generation := checkpointGeneration(t, direct, receipt); generation == 0 {
			t.Fatal("heartbeat: the retry left no receipt")
		}
		record["held"] = map[string]any{"request": info.Stream, "heldReleasedAt": hold.released, "refusal": held, "commitRefusals": refusals,
			"overlayGenerationBefore": overlayBefore, "overlayGenerationAfter": overlayAfter, "receiptGenerationAfter": receiptAfter, "retry": again}
		results["heartbeat"] = record
		ev.write("cells", results)
	})
}
