package v1compose_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/api/wire"
	"github.com/buildbetter-app/plugs/internal/core/presence"
	"github.com/buildbetter-app/plugs/internal/core/publication"
	"github.com/buildbetter-app/plugs/internal/server/owner"
	"github.com/buildbetter-app/plugs/internal/server/v1compose"
)

// C4-error-typing: each owner publication fence sentinel that a step-up
// call (auth.stepUp.begin and auth.stepUp.complete) can meet between
// admission and its protected commit reaches the public wire as its typed,
// retryable class from the closed catalog, never as internal_error, and
// publishes nothing. Every refused request is then retried unchanged and
// succeeds, so the retryable flag is honest.
//
// Three layers can write the refusal. The cell attributes each case to
// exactly one of them from the fence trace of the request, never from the
// hint: the intent method of the request's single commit refusal and the
// admit or admit_refused of its response frame. The hint tells the layers
// apart only for a deadline ("commit deadline; this publication was rolled
// back; retry with the same idempotency key",
// "publication fence deadline; retry" and "release deadline"); latched and
// not-serving refusals carry the same code and hint in every layer.
//
//   - the owner commit check (owner.Owner.checkCommit -> commitRefusal): the
//     request's own pre-COMMIT check, which runs first in the outer-first
//     callback chain, refuses (commit_refused with no intent method) with a
//     typed error that stepup.MapError passes through; the owner releases it
//     through the fence as an ordinary HTTP 200 frame;
//   - the step-up mapping (stepup.MapError -> stepup.FenceError): the
//     request's own check passed and the protected commit gate's acquisition
//     refuses with a raw fence sentinel (commit_refused with the
//     presence.protected or principal.protected intent); the typed JSON-RPC
//     error is released through the fence as an HTTP 200 frame;
//   - the owner release refusal (Owner.refuse): the fence refuses the
//     response frame itself, so the owner writes HTTP 503 with the typed
//     refusal in its closed control shape and none of the handler's bytes.
//     Its JSON-RPC id is recorded, not pinned (controlID): the owner answers
//     null today although the request's id is known after dispatch.
//
// The step-up mapping is reached only by a sentinel that arrives after the
// request's own check passed and before the protected gate acquires. The
// protected-gate cases place it there through a test seam on the fence
// tracer (traceTap): a one-shot callback on the request's own commit_checked
// event latches admission, or sleeps past the request's dispatch deadline
// (_meta.deadlineMs) while the request still holds the shared side.
//
// The owner re-admits the request's bearer through the provider chain
// before it stages the result frame. The registry serves that re-admission
// from its one-second admission copy, except in deadline-at-protected-gate,
// whose pause past its 2 s dispatch deadline always outlives the copy, so its
// re-admission reads the store; on a loaded host those reads can outrun the
// authenticator's 50 ms budget on every re-admission attempt, and the owner
// then answers a retryable authn_unavailable after the injected fault was
// already refused at commit. Such an attempt is verified exactly (the
// fault's commit refusal, the owner's credential_refused, a rolled-back
// transaction and nothing durable changed), recorded as a transient in the
// evidence table and summary.json, logged with t.Logf, cleared and driven
// again. Only that case may be driven again, at most c4Attempts attempts in
// all, and at most c4TransientCap transients per engine; a transient in any
// other case, or one more on the engine, fails the cell. Every case must
// still complete one attempt with all of its checks.
//
// ErrStopped (unauthenticated, not retryable) is driven end to end by
// C2-stop-race and is not re-driven here. The step-up mapping table is
// unit-tested against every sentinel in internal/server/stepup
// (TestMapErrorTypesOwnerFenceRefusals), and the owner commit check's in
// internal/server/owner (TestCommitRefusalsAreTyped and
// TestCommitDeadlineAnswersRetryableBusy); this cell proves the wire.
func TestC4ErrorTyping(t *testing.T) {
	forEachEngine(t, func(t *testing.T, e engine) {
		stage := &c4Staged{}
		h := newHost(t, e, "C4-error-typing", hostOptions{fence: publication.Config{
			AdmissionBudget:   c4AdmissionBudget,
			PublicationBudget: c4Budget,
			Hooks:             publication.Hooks{Staged: stage.hook},
		}})
		c := &c4Cell{h: h, stage: stage, cat: newC4Catalog(t), stores: []*instrStore{h.store}, transients: []map[string]any{}}
		if got := h.app.Fence().Config(); got.PublicationBudget != c4Budget || got.AdmissionBudget != c4AdmissionBudget {
			t.Fatalf("fence publication budget %s and admission budget %s, want %s and %s", got.PublicationBudget, got.AdmissionBudget, c4Budget, c4AdmissionBudget)
		}

		// ErrDeadline at the commit: an exclusive holder outlasts the
		// request's own commit check's publication budget; the hold ends
		// before the response frame is admitted, so the owner commit check's
		// typed error reaches the wire.
		c.begin("deadline-at-commit/begin", c4DeadlineAtCommit)
		c.complete("deadline-at-commit/complete", c4DeadlineAtCommit)
		// ErrDeadline at the commit and again at release: the hold also
		// outlasts the response frame's admission budget.
		c.begin("deadline-through-release/begin", c4DeadlineThroughRelease)
		c.complete("deadline-through-release/complete", c4DeadlineThroughRelease)
		// ErrLatched: admission latches between admission and commit and
		// stays latched through release; the owner recovers afterwards.
		c.begin("latched/begin", c4Latched)
		c.complete("latched/complete", c4Latched)
		// ErrLatched with the owner's recovery landing between the refused
		// commit and the release: the owner commit check's typed error reaches
		// the wire.
		c.begin("latched-recovered-before-release/begin", c4LatchedRecovered)
		c.complete("latched-recovered-before-release/complete", c4LatchedRecovered)
		// ErrNotServing: the owner's own close transition lands between
		// admission and commit; the term is closed and the next one opened.
		c.begin("not-serving/begin", c4NotServing)
		c.complete("not-serving/complete", c4NotServing)
		// ErrLatched at the protected gate: admission latches after the
		// request's own check passed and before the gate acquires; the
		// owner's recovery lands before the release, so the step-up mapping
		// reaches the wire.
		c.begin("latched-at-protected-gate/begin", c4LatchedAtGate)
		c.complete("latched-at-protected-gate/complete", c4LatchedAtGate)
		// ErrDeadline at the protected gate: the request's dispatch deadline
		// ends after its own check passed and before the gate acquires.
		c.begin("deadline-at-protected-gate/begin", c4DeadlineAtGate)
		c.complete("deadline-at-protected-gate/complete", c4DeadlineAtGate)

		h.ev.write("c4-error-table.json", map[string]any{
			"cell": "C4-error-typing", "engine": e.name,
			"publicationBudget": c4Budget.String(),
			"admissionBudget":   c4AdmissionBudget.String(),
			"cases":             c.rows,
			"notDrivenHere": []map[string]any{{
				"sentinel": "publication.ErrStopped", "class": "unauthenticated", "retryable": false,
				"coveredBy": "C2-stop-race (keyed stop between admission and commit, through the public route)",
			}, {
				"sentinel": "publication.ErrCapacity, publication.ErrExpired", "class": "busy", "retryable": true,
				"coveredBy": "not reachable by a step-up commit (release-lane refusals only); the step-up mapping is unit-tested",
			}, {
				"sentinel": "publication.ErrCancelled", "class": "busy", "retryable": true,
				"coveredBy": "not observable on the wire: the owner commit check types it as busy, but the caller is gone, so the response is abandoned and no bytes are sent; the owner mapping is unit-tested",
			}},
			"mappingUnitTest": []string{
				"internal/server/stepup/stepup_test.go TestMapErrorTypesOwnerFenceRefusals",
				"internal/server/owner/lifetime_test.go TestCommitRefusalsAreTyped",
				"internal/server/owner/lifetime_test.go TestCommitDeadlineAnswersRetryableBusy",
			},
			"layers":     map[string]string{c4LayerCommitCheck: c4LayerCommitCheckText, c4LayerStepUp: c4LayerStepUpText, c4LayerRelease: c4LayerReleaseText},
			"transients": c.transients,
			"transientPolicy": map[string]any{
				"count": len(c.transients), "capPerEngine": c4TransientCap, "attemptsPerCase": c4Attempts,
				"redrivenCase": c4DeadlineAtGate.name,
				"why":          "the case's pause past its dispatch deadline outlives the registry's one-second admission copy, so the owner's release re-admission reads the store and can find the provider unavailable on a loaded host; any other case's transient fails the cell",
			},
		})
		if len(c.transients) != 0 {
			t.Logf("C4 %s: %d release re-admission transient(s) re-driven (cap %d): %v", e.name, len(c.transients), c4TransientCap, c.transients)
		}

		// The strict store tripwire: no store-level call while a write
		// transaction was open, on every wrapper this cell used (one per
		// cold reopen).
		for i, store := range c.stores {
			if log := store.log(); len(log.Violations) != 0 {
				t.Fatalf("store wrapper %d: store-level calls inside write transactions: %+v", i, log.Violations)
			}
		}
	})
}

const (
	c4Begin    = "auth.stepUp.begin"
	c4Complete = "auth.stepUp.complete"
	// c4Budget is the fence's publication budget for this cell: the longest
	// a commit (or a commit check) waits for its side of the fence.
	c4Budget = 150 * time.Millisecond
	// c4AdmissionBudget is the fence's admission budget for this cell, raised
	// from the K2 default (25 ms) so that a loaded host's scheduling delay
	// cannot turn an admitted case's release into a deadline refusal. The
	// deadline-through-release case still outlasts it with its hold.
	c4AdmissionBudget = 250 * time.Millisecond
	// c4GateDeadline is the dispatch deadline (_meta.deadlineMs) of the
	// deadline-at-protected-gate case; its tap callback outlasts it while
	// the request's own passed check holds the shared side. It stays at 2 s,
	// above the registry's 1 s admission copy, on purpose: the request must
	// reach its own commit check before the deadline. On this host the
	// case's dispatch-to-commit_checked delay reached 200 ms and 237 ms on
	// PostgreSQL (fenceadapt-cells-03 and -08 traces), and its commit
	// refusal to staging (the re-admission) took 115-195 ms. The copy is
	// loaded at or before the request's admission, so no deadline under 1 s
	// both surely reaches the gate and keeps the re-admission inside the
	// copy. A late check would turn the case into the owner commit check's
	// deadline, a layer flip that no re-drive can clear; the store read at
	// re-admission is bounded instead (c4Attempts, c4TransientCap).
	c4GateDeadline = 2 * time.Second
	// c4HoldMethod labels the cell's exclusive hold in the fence trace.
	c4HoldMethod = "test.hold"
	// c4Attempts bounds the attempts of one deadline-at-protected-gate case
	// when the owner's release re-admission is transiently unavailable
	// (drive).
	c4Attempts = 3
	// c4TransientCap bounds the release re-admission transients one engine
	// may absorb across the whole cell; one more fails the cell.
	c4TransientCap = 2

	c4LayerCommitCheck     = "owner-commit-check"
	c4LayerStepUp          = "stepup"
	c4LayerRelease         = "owner-release"
	c4LayerCommitCheckText = "owner commit check (owner.Owner.checkCommit -> commitRefusal): the request's own pre-COMMIT check refused with a typed error that stepup.MapError passes through; released through the fence as an HTTP 200 frame"
	c4LayerStepUpText      = "step-up handler mapping (stepup.MapError -> stepup.FenceError) of a raw sentinel from the protected commit gate's acquisition; the typed JSON-RPC error is released through the fence as an HTTP 200 frame"
	c4LayerReleaseText     = "owner release refusal (Owner.refuse): the fence refused the response frame, so the owner wrote HTTP 503 with the typed refusal"
)

// c4Fault is one way a fence sentinel is made to meet the step-up commit.
type c4Fault struct {
	name     string
	sentinel string
	// want is the exact wire result and fence attribution.
	status int
	code   string
	hint   string
	layer  string
	commit string // fence reason of the request's commit refusal
	// gate is the intent method of that refusal: "" when the request's own
	// commit check refused, the protected gate's method when the gate did.
	gate    string
	release string // "" when the response frame is admitted, else the admit_refused reason
	// staged reports that the case acts in the fence's Staged release hook.
	staged bool
	// deadline, when set, is the call's dispatch deadline (_meta.deadlineMs).
	deadline time.Duration
}

var (
	// c4DeadlineAtCommit pins the owner commit check's hint exactly: the hint
	// is what tells the three deadline layers apart on the wire. The fence's
	// round 2 reworded it (owner refusal.go commitRefusalHint): the earlier
	// "nothing was committed" was false for requests that publish more than
	// once, and the hint now says only that this publication was rolled back
	// and names the safe retry. The pin follows the fence's wording exactly.
	c4DeadlineAtCommit = c4Fault{name: "deadline-at-commit", sentinel: "publication.ErrDeadline",
		status: http.StatusOK, code: "busy", hint: "commit deadline; this publication was rolled back; retry with the same idempotency key", layer: c4LayerCommitCheck, commit: "deadline", staged: true}
	c4DeadlineThroughRelease = c4Fault{name: "deadline-through-release", sentinel: "publication.ErrDeadline",
		status: http.StatusServiceUnavailable, code: "busy", hint: "release deadline", layer: c4LayerRelease, commit: "deadline", release: "deadline"}
	c4Latched = c4Fault{name: "latched", sentinel: "publication.ErrLatched",
		status: http.StatusServiceUnavailable, code: "lease_not_held", hint: "owner admission is latched pending reconciliation", layer: c4LayerRelease, commit: "latched", release: "latched"}
	c4LatchedRecovered = c4Fault{name: "latched-recovered-before-release", sentinel: "publication.ErrLatched",
		status: http.StatusOK, code: "lease_not_held", hint: "owner admission is latched pending reconciliation", layer: c4LayerCommitCheck, commit: "latched", staged: true}
	c4NotServing = c4Fault{name: "not-serving", sentinel: "publication.ErrNotServing",
		status: http.StatusServiceUnavailable, code: "lease_not_held", hint: "owner term is not open", layer: c4LayerRelease, commit: "not_serving", release: "not_serving"}
	c4LatchedAtGate = c4Fault{name: "latched-at-protected-gate", sentinel: "publication.ErrLatched",
		status: http.StatusOK, code: "lease_not_held", hint: "owner admission is latched pending reconciliation", layer: c4LayerStepUp, commit: "latched",
		gate: v1compose.MethodPresenceCommit, staged: true}
	c4DeadlineAtGate = c4Fault{name: "deadline-at-protected-gate", sentinel: "publication.ErrDeadline",
		status: http.StatusOK, code: "busy", hint: "publication fence deadline; retry", layer: c4LayerStepUp, commit: "deadline",
		gate: v1compose.MethodPresenceCommit, deadline: c4GateDeadline}
)

// order is the exact fence order of the request's own events: its passed
// commit check when the gate refused, the commit refusal, the staged
// response frame, then the frame's admission and write or its refusal.
func (f c4Fault) order() []string {
	var out []string
	if f.gate != "" {
		out = append(out, publication.EventCommitChecked)
	}
	out = append(out, publication.EventCommitRefused, publication.EventStage)
	if f.release == "" {
		return append(out, publication.EventAdmit, publication.EventWriteBegin, publication.EventWriteEnd)
	}
	return append(out, publication.EventAdmitRefused)
}

// meta adds the case's dispatch deadline to the call's params.
func (f c4Fault) meta(params map[string]any) map[string]any {
	if f.deadline != 0 {
		params["_meta"] = map[string]any{"deadlineMs": f.deadline.Milliseconds()}
	}
	return params
}

// c4Row is one line of the evidence table.
type c4Row struct {
	Case                string `json:"case"`
	Sentinel            string `json:"sentinel"`
	Method              string `json:"method"`
	Term                uint64 `json:"term"`
	Request             string `json:"request"`
	HTTPStatus          int    `json:"httpStatus"`
	JSONRPCCode         int    `json:"jsonRpcCode"`
	Code                string `json:"code"`
	Retryable           bool   `json:"retryable"`
	Hint                string `json:"hint"`
	Layer               string `json:"layer"`
	CommitRefusal       string `json:"commitRefusal"`
	CommitRefusalMethod string `json:"commitRefusalMethod"`
	CommitWaitNanos     int64  `json:"commitWaitNanos"`
	Release             string `json:"release"`
	FenceOrder          string `json:"fenceOrder"`
	Retry               string `json:"retry"`
	// ResponseID is the refusal's raw JSON-RPC id: the request's id for a
	// frame released through the fence, and for an owner release refusal
	// whatever the owner answered (null today), recorded, not pinned.
	ResponseID string `json:"responseId"`
	Attempt    int    `json:"attempt"`
}

// c4Staged routes the fence's Staged hook (a trusted composition callback
// that runs after a response frame is frozen and before its admission,
// outside the fence) to one armed request stream, once.
type c4Staged struct {
	mu     sync.Mutex
	stream string
	fn     func() error
	ran    bool
	err    error
}

func (s *c4Staged) hook(_ context.Context, info publication.FrameInfo) {
	s.mu.Lock()
	if s.fn == nil || s.ran || info.Route != owner.RouteRPC || info.Stream != s.stream {
		s.mu.Unlock()
		return
	}
	s.ran = true
	fn := s.fn
	s.mu.Unlock()
	err := fn()
	s.mu.Lock()
	s.err = err
	s.mu.Unlock()
}

func (s *c4Staged) arm(stream string, fn func() error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stream, s.fn, s.ran, s.err = stream, fn, false, nil
}

func (s *c4Staged) disarm() (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ran, err := s.ran, s.err
	s.stream, s.fn, s.ran, s.err = "", nil, false, nil
	return ran, err
}

// c4Catalog is the closed wire catalog's view of the step-up descriptors.
type c4Catalog struct {
	declared map[string]map[string]bool
	errors   map[string]wire.ErrorDesc
}

func newC4Catalog(t *testing.T) *c4Catalog {
	t.Helper()
	cat, err := wire.DefaultCatalog()
	if err != nil {
		t.Fatal(err)
	}
	var components struct {
		Errors map[string]struct {
			Data struct {
				Properties struct {
					Code struct {
						Const string `json:"const"`
					} `json:"code"`
				} `json:"properties"`
			} `json:"data"`
		} `json:"errors"`
	}
	if err := json.Unmarshal(cat.ComponentsJSON(), &components); err != nil {
		t.Fatal(err)
	}
	c := &c4Catalog{declared: map[string]map[string]bool{}, errors: map[string]wire.ErrorDesc{}}
	for _, desc := range cat.ErrorCatalog() {
		c.errors[desc.Code] = desc
	}
	for _, method := range []string{c4Begin, c4Complete} {
		desc, ok := cat.Descriptor(method)
		if !ok {
			t.Fatalf("catalog has no %s descriptor", method)
		}
		c.declared[method] = map[string]bool{}
		for _, ref := range desc.Errors {
			name := strings.TrimPrefix(ref, "#/components/errors/")
			component, ok := components.Errors[name]
			if !ok || component.Data.Properties.Code.Const == "" {
				t.Fatalf("%s error reference %q does not resolve to a coded component", method, ref)
			}
			c.declared[method][component.Data.Properties.Code.Const] = true
		}
		for _, code := range []string{"busy", "lease_not_held", "unauthenticated"} {
			if !c.declared[method][code] {
				t.Fatalf("%s does not declare %s", method, code)
			}
		}
		if c.declared[method]["internal_error"] {
			t.Fatalf("%s declares internal_error", method)
		}
	}
	return c
}

// check requires the reply's code to be declared by the method's
// descriptor, its JSON-RPC number and retryable flag to be the closed
// catalog's for that code, and the code never to be internal_error.
func (c *c4Catalog) check(t *testing.T, step, method string, r reply) {
	t.Helper()
	code := r.Error.Data.Code
	desc, known := c.errors[code]
	if code == "internal_error" || !c.declared[method][code] || !known || r.Error.Code != desc.JSONRPC || r.Error.Data.Retryable != desc.Retryable {
		t.Fatalf("%s: %s refusal %s (JSON-RPC %d, retryable %v) is not the declared catalog class %+v", step, method, code, r.Error.Code, r.Error.Data.Retryable, desc)
	}
}

type c4Cell struct {
	h      *host
	stage  *c4Staged
	cat    *c4Catalog
	stores []*instrStore
	rows   []c4Row
	// transients records case attempts cleared by unavailableAtRelease.
	transients []map[string]any
}

// begin drives one auth.stepUp.begin case.
func (c *c4Cell) begin(name string, fault c4Fault) {
	c.h.t.Helper()
	params := beginParams(attestOperation("c4-"+name), gateBinding("c4-"+name))
	c.drive(name, fault, c4Begin, fault.meta(params), "")
}

// complete begins a fresh challenge (successfully) and drives one
// auth.stepUp.complete case with a valid assertion for it.
func (c *c4Cell) complete(name string, fault c4Fault) {
	h := c.h
	h.t.Helper()
	begun, r := h.begin("c4/"+name+"/prepare-begin", "alice", attestOperation("c4-"+name), gateBinding("c4-"+name))
	h.ok("c4/"+name+"/prepare-begin", r)
	params := map[string]any{"challengeId": begun.ChallengeID, "credential": h.assert("alice", begun.PublicKey)}
	c.drive(name, fault, c4Complete, fault.meta(params), begun.ChallengeID)
}

// drive runs one case. An attempt of deadline-at-protected-gate whose answer
// is the owner's transient authn_unavailable from its re-admission of the
// bearer before release (unavailableAtRelease) is verified, cleared and
// driven again, at most c4Attempts times in all and within the engine's
// c4TransientCap; every other answer, and such an answer in any other case,
// is asserted exactly.
func (c *c4Cell) drive(name string, fault c4Fault, method string, params map[string]any, challengeID string) {
	c.h.t.Helper()
	for attempt := 1; !c.attempt(name, fault, method, params, challengeID, attempt); attempt++ {
		if attempt == c4Attempts {
			c.h.t.Fatalf("c4/%s: the owner's release re-admission was unavailable in all %d attempts", name, attempt)
		}
	}
}

// attempt sends one step-up call as alice with the fault injected by a
// one-shot AfterAdmission hook (between admission and the protected
// commit), asserts the exact wire refusal, its catalog class and envelope,
// its layer, the request's fence decisions, that nothing durable changed,
// and then retries the identical request after the fault cleared. It
// reports false, after verifying and clearing the attempt, only when the
// answer was the release re-admission's transient authn_unavailable.
func (c *c4Cell) attempt(name string, fault c4Fault, method string, params map[string]any, challengeID string, attempt int) bool {
	h, t := c.h, c.h.t
	t.Helper()
	step := "c4/" + name
	if attempt > 1 {
		step = fmt.Sprintf("%s/attempt-%d", step, attempt)
	}
	key := h.keyOf("alice")
	term := h.term
	before := h.digest()
	mark := h.record.Mark()
	calls, txs := h.store.mark()

	requests := make(chan string, 1)
	errs := make(chan error, 4)
	released := make(chan struct{})
	var fired atomic.Bool
	h.hooks.set(func(ctx context.Context, keys []publication.Key, methods []string) {
		// Server goroutine: no t calls. One shot, exact method and key.
		if len(methods) != 1 || methods[0] != method || len(keys) != 1 || keys[0] != key || !fired.CompareAndSwap(false, true) {
			return
		}
		request := publication.RequestFrom(ctx)
		if err := c.inject(fault, request, mark, released); err != nil {
			errs <- err
		}
		requests <- request
	})
	r := c.call(step, method, params, &fired)
	h.hooks.set(nil)
	h.tap.set(nil)
	stagedRan, stagedErr := c.stage.disarm()
	var request string
	select {
	case request = <-requests:
	default:
		t.Fatalf("%s: the admission hook did not fire", step)
	}
	select {
	case <-released:
	case <-time.After(15 * time.Second):
		t.Fatalf("%s: the exclusive hold was never released", step)
	}
	close(errs)
	for err := range errs {
		t.Fatalf("%s: fault injection: %v", step, err)
	}
	if stagedErr != nil {
		t.Fatalf("%s: release-path hook: %v", step, stagedErr)
	}
	if r.Status == http.StatusServiceUnavailable && r.Error != nil && r.Error.Data.Code == "authn_unavailable" {
		// Verified exactly first, so even a failing transient leaves its
		// proof in the evidence, then bounded: only the gate deadline case,
		// and at most c4TransientCap per engine.
		transient := c.unavailableAtRelease(step, fault, method, request, mark, calls, txs, before, stagedRan, r)
		t.Logf("%s: transient %d (attempt %d of %d): the owner's release re-admission answered authn_unavailable after the fault's commit refusal (request %s); nothing durable changed",
			step, len(c.transients), attempt, c4Attempts, request)
		if fault.name != c4DeadlineAtGate.name {
			t.Fatalf("%s: a release re-admission transient in a case that is never driven again (only %s is): %v", step, c4DeadlineAtGate.name, transient)
		}
		if len(c.transients) > c4TransientCap {
			t.Fatalf("%s: %d release re-admission transients on this engine, more than the cap of %d: %v", step, len(c.transients), c4TransientCap, c.transients)
		}
		c.clearTransient(step, fault)
		return false
	}
	if stagedRan != fault.staged {
		t.Fatalf("%s: release-path hook ran %v, want %v", step, stagedRan, fault.staged)
	}

	// The wire: exact HTTP status, code, retryable flag and hint; the class
	// is declared by the descriptor and matches the closed catalog; the
	// envelope is the layer's.
	h.refused(step, r, fault.status, fault.code, true)
	if r.Error.Data.Hint != fault.hint {
		t.Fatalf("%s: hint %q, want %q (%s)", step, r.Error.Data.Hint, fault.hint, r.Response)
	}
	c.cat.check(t, step, method, r)
	responseID := c.envelope(step, r)

	// Nothing durable changed: the graph, head, protected records, other
	// checkpoints and the owner journal are all unchanged (labelled
	// readback).
	h.conserve(step, before)
	if challengeID != "" {
		pending, generation := h.challenge(step+"/readback-pending", challengeID)
		if generation != 1 || pending.State != presence.StatePending {
			t.Fatalf("%s: challenge generation %d state %s after the refused complete", step, generation, pending.State)
		}
	}

	// The fence's decisions for this request (labelled trace diagnostics).
	order, wait := c.requireFenceDecisions(step, fault, method, request, mark)
	c.requireRolledBack(step, method, request, calls, txs)

	// Clear the fault the way the owner would, then retry the identical
	// request.
	switch fault.name {
	case c4Latched.name:
		if err := h.app.Recover(h.ctx); err != nil {
			t.Fatalf("%s: owner recovery: %v", step, err)
		}
		if !h.app.Fence().Serving() {
			t.Fatalf("%s: the fence does not serve after recovery", step)
		}
	case c4NotServing.name:
		if method == c4Begin {
			// The term no longer serves: a new request is refused at the
			// owner's admission before dispatch.
			refusedMark := h.record.Mark()
			admission := h.call(step+"/after-close", "alice", method, params)
			h.refused(step+"/after-close", admission, http.StatusServiceUnavailable, "lease_not_held", true)
			entry := h.eventsOf(refusedMark, owner.EventRefusedNew, "")
			if admission.Error.Data.Hint != "owner term is not open" || len(entry) != 1 || entry[0].Error != publication.Reason(publication.ErrNotServing) ||
				len(h.eventsOf(refusedMark, owner.EventDispatch, "")) != 0 {
				t.Fatalf("%s: after the close transition: %s (entry refusals %+v)", step, admission.Response, entry)
			}
			c.cat.check(t, step+"/after-close", method, admission)
		}
		h.reopen(step + "/reopen")
		c.stores = append(c.stores, h.store)
	}
	retry := h.call(step+"/retry", "alice", method, params)
	h.ok(step+"/retry", retry)
	outcome := "identical request succeeded"
	if challengeID != "" {
		var result struct {
			State string `json:"state"`
		}
		if err := json.Unmarshal(retry.Result, &result); err != nil || result.State != "confirmed" {
			t.Fatalf("%s: retried complete %s (%v)", step, retry.Response, err)
		}
		confirmed, generation := h.challenge(step+"/readback-confirmed", challengeID)
		if generation != 2 || confirmed.State != presence.StateConfirmed {
			t.Fatalf("%s: retried complete left generation %d state %s", step, generation, confirmed.State)
		}
		outcome = "identical request (same challenge, same assertion) confirmed the challenge"
	}
	if fault.name == c4NotServing.name {
		outcome += " in the next term"
	}

	// The summary row is filled from observed values: the request's own
	// commit refusal and release decision in the fence trace, and the wire.
	commitRefusal, refusalMethod, release := c4Observed(h, request, mark)
	layer := c4Layer(refusalMethod, release)
	wantRelease := "admitted"
	if fault.release != "" {
		wantRelease = "admit_refused:" + fault.release
	}
	if layer != fault.layer || commitRefusal != fault.commit || refusalMethod != fault.gate || release != wantRelease {
		t.Fatalf("%s: observed layer %s, commit refusal %q by %q and release %q; the case expects %s, %q by %q and %q",
			step, layer, commitRefusal, refusalMethod, release, fault.layer, fault.commit, fault.gate, wantRelease)
	}
	row := c4Row{Case: name, Sentinel: c4SentinelOf(commitRefusal), Method: method, Term: term, Request: request, HTTPStatus: r.Status,
		JSONRPCCode: r.Error.Code, Code: r.Error.Data.Code, Retryable: r.Error.Data.Retryable, Hint: r.Error.Data.Hint,
		Layer: layer, CommitRefusal: commitRefusal, CommitRefusalMethod: refusalMethod, CommitWaitNanos: wait, Release: release,
		FenceOrder: joined(order), Retry: outcome, ResponseID: responseID, Attempt: attempt}
	c.rows = append(c.rows, row)
	h.ev.readback(step, "C4 case summary", row)
	return true
}

// call sends the case's request as alice. A transport-admission
// authn_unavailable arrives before dispatch, so the one-shot admission hook
// has not fired and no fault was injected: like callToken, the cell records
// and logs it, requires it to change nothing durable and sends the request
// again, at most maxAdmissionRetries times. Any other answer, including an
// authn_unavailable after the hook fired, is returned unchanged.
func (c *c4Cell) call(step, method string, params map[string]any, fired *atomic.Bool) reply {
	h := c.h
	h.t.Helper()
	for try := 1; ; try++ {
		before := h.digest()
		r := h.callOnce(step, "alice", h.ids["alice"].token, method, params, before)
		if r.Status != http.StatusServiceUnavailable || r.Error == nil || r.Error.Data.Code != "authn_unavailable" || fired.Load() || try > maxAdmissionRetries {
			return r
		}
		h.conserve(step+"/transient-admission", before)
		h.admissionRetries++
		detail := map[string]any{"attempt": try, "method": method}
		h.ev.readback(step, "transient admission unavailable (retryable 503 before dispatch, no fault injected); retried", detail)
		h.ev.transient("authn-before-dispatch", step, detail)
		h.t.Logf("%s: attempt %d: HTTP 503 authn_unavailable before dispatch (the admission hook never fired, no fault injected); nothing durable changed; retry %d of %d", step, try, try, maxAdmissionRetries)
		time.Sleep(25 * time.Millisecond)
	}
}

// unavailableAtRelease verifies and records one attempt whose answer was a
// transient authn_unavailable (HTTP 503, retryable) from the owner's
// re-admission of the request's bearer before release: on a loaded host the
// provider chain can run out of its admission budget on every one of the
// owner's re-admission attempts. The attempt must show exactly that, after
// the injected fault was refused at commit: the request's events are its
// dispatch, its passed commit check in the protected-gate cases, the
// fault's commit refusal and the owner's credential_refused
// (authn_unavailable, route rpc, sequence 1, alice's key); its result frame
// never entered the fence; its one transaction rolled back; and nothing
// durable changed. The transient is recorded in the evidence table and the
// cell's summary.json; attempt decides whether the case may be driven again.
func (c *c4Cell) unavailableAtRelease(step string, fault c4Fault, method, request string, mark uint64, calls, txs int, before digest, stagedRan bool, r reply) map[string]any {
	h, t := c.h, c.h.t
	t.Helper()
	dispatched, events := h.requestEvents(mark, method)
	if dispatched != request {
		t.Fatalf("%s: dispatch request %q, hook saw %q", step, dispatched, request)
	}
	var got []string
	for _, event := range events {
		got = append(got, event.Source+":"+event.Kind)
	}
	want := []string{owner.SourceOwner + ":" + owner.EventDispatch}
	if fault.gate != "" {
		want = append(want, publication.SourceFence+":"+publication.EventCommitChecked)
	}
	want = append(want, publication.SourceFence+":"+publication.EventCommitRefused, owner.SourceOwner+":"+owner.EventCredentialRefused)
	if !slices.Equal(got, want) || stagedRan {
		t.Fatalf("%s: HTTP %d %s with request events %s (release hook ran %v); only the release re-admission's authn_unavailable after the fault's commit refusal is a transient",
			step, r.Status, r.Response, joined(got), stagedRan)
	}
	refusal, readmit := events[len(events)-2], events[len(events)-1]
	if refusal.Error != fault.commit || refusal.Method != fault.gate || readmit.Error != "authn_unavailable" || readmit.Route != owner.RouteRPC ||
		readmit.Sequence != 1 || !onlyKey(readmit.Keys, h.keyOf("alice")) {
		t.Fatalf("%s: commit refusal %+v and release refusal %+v are not the fault's refusal and the re-admission's unavailable provider", step, refusal, readmit)
	}
	if !r.Error.Data.Retryable {
		t.Fatalf("%s: the release re-admission's refusal is not retryable: %s", step, r.Response)
	}
	h.conserve(step+"/transient-release", before)
	c.requireRolledBack(step+"/transient-release", method, request, calls, txs)
	transient := map[string]any{"step": step, "case": fault.name, "method": method, "request": request, "commitRefusal": refusal.Error, "commitRefusalMethod": refusal.Method,
		"releaseRefusal": readmit.Error, "httpStatus": r.Status, "code": r.Error.Data.Code,
		"msFromDispatchToReleaseRefusal": readmit.At.Sub(events[0].At).Milliseconds()}
	c.transients = append(c.transients, transient)
	h.ev.transient("c4-release-readmission", step, transient)
	h.ev.readback(step, "transient: the owner's release re-admission found the provider unavailable after the fault's commit refusal; nothing durable changed", transient)
	return transient
}

// clearTransient clears the fault of a verified transient attempt the way
// the owner would (a closing term is reopened, a latch recovered), so the
// case can be driven again.
func (c *c4Cell) clearTransient(step string, fault c4Fault) {
	h, t := c.h, c.h.t
	t.Helper()
	switch {
	case fault.name == c4NotServing.name:
		h.reopen(step + "/transient-reopen")
		c.stores = append(c.stores, h.store)
	case h.app.Fence().Status().Latched:
		if err := h.app.Recover(h.ctx); err != nil {
			t.Fatalf("%s: owner recovery after the transient: %v", step, err)
		}
	}
	if !h.app.Fence().Serving() {
		t.Fatalf("%s: the fence does not serve after clearing the transient attempt", step)
	}
}

// envelope requires the refusal's JSON-RPC envelope and returns its raw id.
// A frame released through the fence (HTTP 200) is the dispatcher's own
// error response and echoes the request's id exactly. An owner release
// refusal (HTTP 503) is the owner's closed control shape (members error, id
// and jsonrpc only; data members code, hint, retryable and traceId only, so
// no result and none of the handler's bytes); its id is recorded, not
// pinned (controlID): the owner answers null today although the request's
// id is known after dispatch, a JSON-RPC 2.0 deviation the fence review's
// round-2 f6 lens noted, so null or the request's own id is accepted. The
// HTTP status, the absent result and details, and the trace's
// admit_refused prove the refusal is the owner's. Neither carries
// data.details.
func (c *c4Cell) envelope(step string, r reply) string {
	h, t := c.h, c.h.t
	t.Helper()
	if r.Error.Data.Details != nil {
		t.Fatalf("%s: details %v, want none (%s)", step, r.Error.Data.Details, r.Response)
	}
	if r.Status != http.StatusOK {
		controlShape(t, step, r.Response, "code", "hint", "retryable", "traceId")
		return h.controlID(step, r)
	}
	var request, response struct {
		ID json.RawMessage `json:"id"`
	}
	if err := json.Unmarshal(r.Request, &request); err != nil || len(request.ID) == 0 {
		t.Fatalf("%s: request id: %v", step, err)
	}
	if err := json.Unmarshal(r.Response, &response); err != nil {
		t.Fatalf("%s: response envelope: %v", step, err)
	}
	if string(response.ID) != string(request.ID) || string(request.ID) == "null" {
		t.Fatalf("%s: response id %s, want the request's id %s (%s)", step, response.ID, request.ID, r.Response)
	}
	return string(response.ID)
}

// c4Observed reads the request's commit refusal reason and intent method and
// the release decision of its response frame from the fence trace after
// mark.
func c4Observed(h *host, request string, mark uint64) (commitRefusal, refusalMethod, release string) {
	release = "none"
	for _, event := range h.record.Since(mark) {
		if event.Stream != request || event.Source != publication.SourceFence {
			continue
		}
		switch event.Kind {
		case publication.EventCommitRefused:
			commitRefusal, refusalMethod = event.Error, event.Method
		case publication.EventAdmit:
			release = "admitted"
		case publication.EventAdmitRefused:
			release = "admit_refused:" + event.Error
		}
	}
	return commitRefusal, refusalMethod, release
}

// c4Layer derives the refusing layer from the fence trace alone: a refused
// response frame is the owner release refusal; an admitted frame carries the
// owner commit check's typed error when the commit refusal has no intent
// method, and the step-up mapping's when a protected commit gate refused.
func c4Layer(refusalMethod, release string) string {
	switch {
	case strings.HasPrefix(release, "admit_refused:"):
		return c4LayerRelease
	case release != "admitted":
		return "unobserved:" + release
	case refusalMethod == "":
		return c4LayerCommitCheck
	case refusalMethod == v1compose.MethodPresenceCommit || refusalMethod == v1compose.MethodRegistryCommit:
		return c4LayerStepUp
	default:
		return "unobserved:" + refusalMethod
	}
}

// c4SentinelOf names the fence sentinel behind a trace refusal reason.
func c4SentinelOf(reason string) string {
	switch reason {
	case publication.Reason(publication.ErrDeadline):
		return "publication.ErrDeadline"
	case publication.Reason(publication.ErrLatched):
		return "publication.ErrLatched"
	case publication.Reason(publication.ErrNotServing):
		return "publication.ErrNotServing"
	case publication.Reason(publication.ErrStopped):
		return "publication.ErrStopped"
	default:
		return "unobserved:" + reason
	}
}

// inject runs on the server goroutine between admission and dispatch, and
// therefore before the step-up handler's protected commit. It never calls t.
func (c *c4Cell) inject(fault c4Fault, request string, mark uint64, released chan struct{}) error {
	h := c.h
	recoverBeforeRelease := func() {
		// The owner's own recovery (journal readback against the external
		// floor, then the fence's control commit) lands after the refused
		// commit and before the response frame's admission.
		c.stage.arm(request, func() error {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			return h.app.Recover(ctx)
		})
	}
	switch fault.name {
	case c4DeadlineAtCommit.name:
		// The response frame is staged only after the hold ended, so its
		// admission never races the hold (the hold ends on the commit's
		// deadline refusal, well before the handler returns).
		c.stage.arm(request, func() error {
			select {
			case <-released:
				return nil
			case <-time.After(5 * time.Second):
				return errors.New("the exclusive hold outlived the staged response frame")
			}
		})
		return c.hold(request, mark, publication.EventCommitRefused, released)
	case c4DeadlineThroughRelease.name:
		return c.hold(request, mark, publication.EventAdmitRefused, released)
	case c4Latched.name:
		close(released)
		// The same transition an indeterminate publication or a floor
		// continuity fault applies: data admission and data commits latch.
		h.app.Fence().Latch("c4: latched between admission and commit")
		return nil
	case c4LatchedRecovered.name:
		close(released)
		recoverBeforeRelease()
		h.app.Fence().Latch("c4: latched between admission and commit")
		return nil
	case c4NotServing.name:
		close(released)
		// The owner's own close transition (the first step of Owner.Close):
		// data admission and data commits stop.
		return h.app.Fence().BeginClose(context.Background())
	case c4LatchedAtGate.name:
		close(released)
		recoverBeforeRelease()
		c.onChecked(request, func() {
			h.app.Fence().Latch("c4: latched between the request's check and the protected gate")
		})
		return nil
	case c4DeadlineAtGate.name:
		close(released)
		c.onChecked(request, func() {
			// The request's own check passed; its dispatch deadline
			// (_meta.deadlineMs) ends before the protected gate acquires.
			time.Sleep(c4GateDeadline + 100*time.Millisecond)
		})
		return nil
	default:
		close(released)
		return errors.New("unknown fault " + fault.name)
	}
}

// onChecked installs a one-shot callback on the request's own commit_checked
// event through the host's trace tap (a test seam, see traceTap); drive
// clears the tap after each call.
func (c *c4Cell) onChecked(request string, fn func()) {
	var once atomic.Bool
	c.h.tap.set(func(event publication.Event) {
		if event.Source == publication.SourceFence && event.Kind == publication.EventCommitChecked && event.Stream == request && once.CompareAndSwap(false, true) {
			fn()
		}
	})
}

// hold takes the fence's exclusive side as a trusted control writer (as a
// keyed stop's commit or a term transition does) and keeps it until the
// request's fence event of kind is recorded with reason deadline, so the
// step-up commit's own check waits out the whole publication budget. A
// bounded fallback always ends the hold. It never calls t.
func (c *c4Cell) hold(request string, mark uint64, kind string, released chan struct{}) error {
	h := c.h
	ticket, err := h.app.Fence().BeginCommit(context.Background(), publication.CommitIntent{Control: true, Method: c4HoldMethod, Request: "c4-hold-" + request})
	if err != nil {
		close(released)
		return err
	}
	go func() {
		defer close(released)
		limit := time.Now().Add(10 * time.Second)
		for time.Now().Before(limit) {
			for _, event := range h.record.Since(mark) {
				if event.Source == publication.SourceFence && event.Stream == request && event.Kind == kind && event.Error == "deadline" {
					ticket.Aborted()
					return
				}
			}
			time.Sleep(250 * time.Microsecond)
		}
		ticket.Aborted()
	}()
	return nil
}

// requireFenceDecisions asserts the fence's decisions for the request: the
// exact order of its own fence events; one commit refusal with the fault's
// reason, by the request's own commit check or, in the protected-gate cases,
// by the gate after the request's check passed once; nothing took the
// exclusive side, committed or reported an unknown outcome for it; no owner
// credential refusal or indeterminate latch of it; the injected transition
// at its place in the global trace; and the response frame admitted or
// refused as the fault predicts.
func (c *c4Cell) requireFenceDecisions(step string, fault c4Fault, method, request string, mark uint64) ([]string, int64) {
	h, t := c.h, c.h.t
	t.Helper()
	dispatched, events := h.requestEvents(mark, method)
	if dispatched != request {
		t.Fatalf("%s: dispatch request %q, hook saw %q", step, dispatched, request)
	}
	order := kinds(events)
	var dispatch, checked, refusal, stage, admit, admitRefused, writeBegin []publication.Event
	for _, event := range events {
		switch {
		case event.Source == owner.SourceOwner && event.Kind == owner.EventDispatch:
			dispatch = append(dispatch, event)
		case event.Source == owner.SourceOwner && (event.Kind == owner.EventCredentialRefused || event.Kind == owner.EventIndeterminateLatched):
			t.Fatalf("%s: the owner recorded %s for the request: %+v", step, event.Kind, event)
		case event.Source != publication.SourceFence:
		case event.Kind == publication.EventCommitRefused:
			refusal = append(refusal, event)
		case event.Kind == publication.EventCommitChecked && fault.gate != "":
			checked = append(checked, event)
		case event.Kind == publication.EventCommitBegin, event.Kind == publication.EventCommitted,
			event.Kind == publication.EventCommitChecked, event.Kind == publication.EventIndeterminate:
			t.Fatalf("%s: the refused request reached %s (%s): %s", step, event.Kind, event.Method, joined(order))
		case event.Kind == publication.EventStage:
			stage = append(stage, event)
		case event.Kind == publication.EventAdmit:
			admit = append(admit, event)
		case event.Kind == publication.EventAdmitRefused:
			admitRefused = append(admitRefused, event)
		case event.Kind == publication.EventWriteBegin:
			writeBegin = append(writeBegin, event)
		}
	}
	if want := fault.order(); !slices.Equal(order, want) {
		t.Fatalf("%s: request fence order %s, want %s", step, joined(order), joined(want))
	}
	if len(dispatch) != 1 || len(refusal) != 1 || refusal[0].Error != fault.commit || refusal[0].Method != fault.gate {
		t.Fatalf("%s: want one commit refusal %q with intent %q, got %+v (%s)", step, fault.commit, fault.gate, refusal, joined(order))
	}
	if fault.gate != "" && (len(checked) != 1 || checked[0].Error != "" || checked[0].Seq > refusal[0].Seq) {
		t.Fatalf("%s: want the request's own commit check passed once before the gate's refusal, got %+v", step, checked)
	}
	wait := refusal[0].WaitNanos
	switch {
	case fault.name == c4DeadlineAtGate.name:
		// The dispatch deadline had passed when the gate asked: it refuses
		// before any wait.
		if wait != 0 {
			t.Fatalf("%s: the gate's deadline refusal waited %s, want none", step, time.Duration(wait))
		}
	case fault.commit == "deadline" && time.Duration(wait) < c4Budget-5*time.Millisecond:
		t.Fatalf("%s: the deadline refusal waited %s, less than the %s publication budget", step, time.Duration(wait), c4Budget)
	}
	switch fault.release {
	case "":
		if len(admit) != 1 || len(admitRefused) != 0 || len(writeBegin) != 1 || admit[0].Seq < refusal[0].Seq {
			t.Fatalf("%s: want the response frame admitted and written after the refusal: %s", step, joined(order))
		}
	default:
		if len(admit) != 0 || len(writeBegin) != 0 || len(admitRefused) != 1 || admitRefused[0].Error != fault.release {
			t.Fatalf("%s: want the response frame refused (%s) and nothing written: %s", step, fault.release, joined(order))
		}
	}

	// The injected transition, located in the global trace order.
	between := func(kind, label string, after, before uint64) publication.Event {
		t.Helper()
		for _, event := range h.record.Since(mark) {
			if event.Source == publication.SourceFence && event.Kind == kind && (label == "" || event.Method == label) && event.Seq > after && event.Seq < before {
				return event
			}
		}
		t.Fatalf("%s: no %s %s between trace seq %d and %d", step, kind, label, after, before)
		return publication.Event{}
	}
	// The owner's recovery in the Staged hook: its control commit begins,
	// clears the latch and commits, all after the frame was staged and
	// before it was admitted.
	recovered := func() {
		t.Helper()
		begun := between(publication.EventCommitBegin, "owner.recover", stage[0].Seq, admit[0].Seq)
		cleared := between(publication.EventLatchRecovered, "", begun.Seq, admit[0].Seq)
		between(publication.EventCommitted, "owner.recover", cleared.Seq, admit[0].Seq)
	}
	switch fault.name {
	case c4DeadlineAtCommit.name:
		between(publication.EventCommitBegin, c4HoldMethod, 0, refusal[0].Seq)
		between(publication.EventAborted, c4HoldMethod, refusal[0].Seq, admit[0].Seq)
	case c4DeadlineThroughRelease.name:
		between(publication.EventCommitBegin, c4HoldMethod, 0, refusal[0].Seq)
		between(publication.EventAborted, c4HoldMethod, admitRefused[0].Seq, ^uint64(0))
	case c4Latched.name:
		between(publication.EventLatched, "", dispatch[0].Seq, refusal[0].Seq)
	case c4LatchedRecovered.name:
		between(publication.EventLatched, "", dispatch[0].Seq, refusal[0].Seq)
		recovered()
	case c4NotServing.name:
		between(publication.EventTermClosing, "", dispatch[0].Seq, refusal[0].Seq)
	case c4LatchedAtGate.name:
		between(publication.EventLatched, "", checked[0].Seq, refusal[0].Seq)
		between(publication.EventLatchRecovered, "", refusal[0].Seq, admit[0].Seq)
		recovered()
	}
	// No protected commit of either kind began for this request.
	for _, label := range []string{v1compose.MethodPresenceCommit, v1compose.MethodRegistryCommit} {
		for _, event := range h.eventsOf(mark, publication.EventCommitBegin, label) {
			if event.Stream == request {
				t.Fatalf("%s: a %s commit took the exclusive side", step, label)
			}
		}
	}
	h.ev.readback(step, "fence decisions of the request", map[string]any{"request": request, "order": order,
		"commitRefusal": map[string]any{"error": refusal[0].Error, "method": refusal[0].Method, "waitNanos": wait, "keys": refusal[0].Keys}})
	return order, wait
}

// requireRolledBack requires (labelled store diagnostics) that the request
// opened exactly one write transaction of the canonical shape whose commit
// returned an error and which rolled back, staging the method's protected
// checkpoints (one challenge for begin; the authenticator and the challenge
// for complete).
func (c *c4Cell) requireRolledBack(step, method, request string, calls, txs int) {
	h, t := c.h, c.h.t
	t.Helper()
	_, violations, done := h.store.since(calls, txs)
	if len(violations) != 0 {
		t.Fatalf("%s: store-level calls inside write transactions: %+v", step, violations)
	}
	var mine []txRecord
	for _, tx := range done {
		if tx.Request == request {
			mine = append(mine, tx)
		}
	}
	staged := 1
	if method == c4Complete {
		staged = 2
	}
	if len(mine) != 1 || mine[0].Outcome != "rolled-back" || !slices.Equal(mine[0].Phases, []string{"open", "lock", "head", "commit", "commit-error"}) ||
		len(mine[0].Staged) != staged {
		t.Fatalf("%s: the request's write transactions %+v, want one that staged %d checkpoints, failed its commit and rolled back", step, mine, staged)
	}
	h.ev.readback(step, "write transaction of the refused request", mine[0])
}
