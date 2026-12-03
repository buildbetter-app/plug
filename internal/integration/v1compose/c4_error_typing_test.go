package v1compose_test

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
// Two layers can write the refusal, and the cell attributes each case to
// exactly one of them from the HTTP status and the fence trace of the
// request (admit or admit_refused of its response frame); the hint alone
// does not distinguish the layers for latched and not-serving refusals:
//
//   - the step-up mapping (stepup.MapError -> stepup.FenceError): the
//     handler returns a typed JSON-RPC error that the owner releases through
//     the fence as an ordinary HTTP 200 frame;
//   - the owner release refusal (Owner.refuse): the fence refuses the
//     response frame itself, so the owner writes HTTP 503 with the typed
//     refusal and none of the handler's bytes.
//
// ErrStopped (unauthenticated, not retryable) is driven end to end by
// C2-stop-race and is not re-driven here. The step-up mapping table itself
// is unit-tested against every sentinel in internal/server/stepup
// (TestMapErrorTypesOwnerFenceRefusals); this cell proves the wire.
func TestC4ErrorTyping(t *testing.T) {
	forEachEngine(t, func(t *testing.T, e engine) {
		stage := &c4Staged{}
		h := newHost(t, e, "C4-error-typing", hostOptions{fence: publication.Config{
			PublicationBudget: c4Budget,
			Hooks:             publication.Hooks{Staged: stage.hook},
		}})
		c := &c4Cell{h: h, stage: stage, cat: newC4Catalog(t), stores: []*instrStore{h.store}}
		if got := h.app.Fence().Config().PublicationBudget; got != c4Budget {
			t.Fatalf("fence publication budget %s, want %s", got, c4Budget)
		}

		// ErrDeadline at the commit: an exclusive holder outlasts the step-up
		// commit's publication budget; the hold ends before the response
		// frame is admitted, so the handler's typed error reaches the wire.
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
		// commit and the release: the handler's mapping reaches the wire.
		c.begin("latched-recovered-before-release/begin", c4LatchedRecovered)
		c.complete("latched-recovered-before-release/complete", c4LatchedRecovered)
		// ErrNotServing: the owner's own close transition lands between
		// admission and commit; the term is closed and the next one opened.
		c.begin("not-serving/begin", c4NotServing)
		c.complete("not-serving/complete", c4NotServing)

		h.ev.write("c4-error-table.json", map[string]any{
			"cell": "C4-error-typing", "engine": e.name,
			"publicationBudget": c4Budget.String(),
			"cases":             c.rows,
			"notDrivenHere": []map[string]any{{
				"sentinel": "publication.ErrStopped", "class": "unauthenticated", "retryable": false,
				"coveredBy": "C2-stop-race (keyed stop between admission and commit, through the public route)",
			}, {
				"sentinel": "publication.ErrCapacity, publication.ErrExpired", "class": "busy", "retryable": true,
				"coveredBy": "not reachable by a step-up commit (release-lane refusals only); the step-up mapping is unit-tested",
			}},
			"mappingUnitTest": "internal/server/stepup/stepup_test.go TestMapErrorTypesOwnerFenceRefusals",
			"layers":          map[string]string{c4LayerStepUp: c4LayerStepUpText, c4LayerRelease: c4LayerReleaseText},
		})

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
	// c4HoldMethod labels the cell's exclusive hold in the fence trace.
	c4HoldMethod = "test.hold"

	c4LayerStepUp      = "stepup"
	c4LayerRelease     = "owner-release"
	c4LayerStepUpText  = "step-up handler mapping (stepup.MapError -> stepup.FenceError); the typed JSON-RPC error is released through the fence as an HTTP 200 frame"
	c4LayerReleaseText = "owner release refusal (Owner.refuse): the fence refused the response frame, so the owner wrote HTTP 503 with the typed refusal"
)

// c4Fault is one way a fence sentinel is made to meet the step-up commit.
type c4Fault struct {
	name     string
	sentinel string
	// want is the exact wire result and fence attribution.
	status  int
	code    string
	hint    string
	layer   string
	commit  string // fence reason of the request's commit refusal
	release string // "" when the response frame is admitted, else the admit_refused reason
}

var (
	c4DeadlineAtCommit = c4Fault{name: "deadline-at-commit", sentinel: "publication.ErrDeadline",
		status: http.StatusOK, code: "busy", hint: "publication fence deadline; retry", layer: c4LayerStepUp, commit: "deadline"}
	c4DeadlineThroughRelease = c4Fault{name: "deadline-through-release", sentinel: "publication.ErrDeadline",
		status: http.StatusServiceUnavailable, code: "busy", hint: "release deadline", layer: c4LayerRelease, commit: "deadline", release: "deadline"}
	c4Latched = c4Fault{name: "latched", sentinel: "publication.ErrLatched",
		status: http.StatusServiceUnavailable, code: "lease_not_held", hint: "owner admission is latched pending reconciliation", layer: c4LayerRelease, commit: "latched", release: "latched"}
	c4LatchedRecovered = c4Fault{name: "latched-recovered-before-release", sentinel: "publication.ErrLatched",
		status: http.StatusOK, code: "lease_not_held", hint: "owner admission is latched pending reconciliation", layer: c4LayerStepUp, commit: "latched"}
	c4NotServing = c4Fault{name: "not-serving", sentinel: "publication.ErrNotServing",
		status: http.StatusServiceUnavailable, code: "lease_not_held", hint: "owner term is not open", layer: c4LayerRelease, commit: "not_serving", release: "not_serving"}
)

// c4Row is one line of the evidence table.
type c4Row struct {
	Case            string `json:"case"`
	Sentinel        string `json:"sentinel"`
	Method          string `json:"method"`
	Term            uint64 `json:"term"`
	Request         string `json:"request"`
	HTTPStatus      int    `json:"httpStatus"`
	JSONRPCCode     int    `json:"jsonRpcCode"`
	Code            string `json:"code"`
	Retryable       bool   `json:"retryable"`
	Hint            string `json:"hint"`
	Layer           string `json:"layer"`
	CommitRefusal   string `json:"commitRefusal"`
	CommitWaitNanos int64  `json:"commitWaitNanos"`
	Release         string `json:"release"`
	FenceOrder      string `json:"fenceOrder"`
	Retry           string `json:"retry"`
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
}

// begin drives one auth.stepUp.begin case.
func (c *c4Cell) begin(name string, fault c4Fault) {
	c.h.t.Helper()
	params := beginParams(attestOperation("c4-"+name), gateBinding("c4-"+name))
	c.drive(name, fault, c4Begin, params, "")
}

// complete begins a fresh challenge (successfully) and drives one
// auth.stepUp.complete case with a valid assertion for it.
func (c *c4Cell) complete(name string, fault c4Fault) {
	h := c.h
	h.t.Helper()
	begun, r := h.begin("c4/"+name+"/prepare-begin", "alice", attestOperation("c4-"+name), gateBinding("c4-"+name))
	h.ok("c4/"+name+"/prepare-begin", r)
	params := map[string]any{"challengeId": begun.ChallengeID, "credential": h.assert("alice", begun.PublicKey)}
	c.drive(name, fault, c4Complete, params, begun.ChallengeID)
}

// drive sends one step-up call as alice with the fault injected by a
// one-shot AfterAdmission hook (between admission and the protected
// commit), asserts the exact wire refusal, its catalog class, its layer,
// the request's fence decisions, that nothing was published, and then
// retries the identical request after the fault cleared.
func (c *c4Cell) drive(name string, fault c4Fault, method string, params map[string]any, challengeID string) {
	h, t := c.h, c.h.t
	t.Helper()
	step := "c4/" + name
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
	r := h.call(step, "alice", method, params)
	h.hooks.set(nil)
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
	if wantStaged := fault.name == c4DeadlineAtCommit.name || fault.name == c4LatchedRecovered.name; stagedRan != wantStaged {
		t.Fatalf("%s: release-path hook ran %v, want %v", step, stagedRan, wantStaged)
	}

	// The wire: exact HTTP status, code, retryable flag and hint; the class
	// is declared by the descriptor and matches the closed catalog.
	h.refused(step, r, fault.status, fault.code, true)
	if r.Error.Data.Hint != fault.hint {
		t.Fatalf("%s: hint %q, want %q (%s)", step, r.Error.Data.Hint, fault.hint, r.Response)
	}
	c.cat.check(t, step, method, r)

	// Nothing published: graph, head, protected records and other
	// checkpoints are unchanged (labelled readback).
	h.nothingPublished(step, before)
	if challengeID != "" {
		pending, generation := h.challenge(step+"/readback-pending", challengeID)
		if generation != 1 || pending.State != presence.StatePending {
			t.Fatalf("%s: challenge generation %d state %s after the refused complete", step, generation, pending.State)
		}
	}

	// The fence's decisions for this request (labelled trace diagnostics).
	order, wait := c.requireFenceDecisions(step, fault, method, request, mark)
	c.requireRolledBack(step, request, calls, txs)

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
			if admission.Error.Data.Hint != "owner term is not open" || len(h.eventsOf(refusedMark, owner.EventRefusedNew, "")) != 1 || len(h.eventsOf(refusedMark, owner.EventDispatch, "")) != 0 {
				t.Fatalf("%s: after the close transition: %s", step, admission.Response)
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
	commitRefusal, release := c4Observed(h, request, mark)
	layer := c4LayerStepUp
	if release != "admitted" {
		layer = c4LayerRelease
	}
	if layer != fault.layer || commitRefusal != fault.commit || (fault.release != "" && release != "admit_refused:"+fault.release) {
		t.Fatalf("%s: observed layer %s, commit refusal %q and release %q; the case expects %s, %q and %q", step, layer, commitRefusal, release, fault.layer, fault.commit, fault.release)
	}
	row := c4Row{Case: name, Sentinel: c4SentinelOf(commitRefusal), Method: method, Term: term, Request: request, HTTPStatus: r.Status,
		JSONRPCCode: r.Error.Code, Code: r.Error.Data.Code, Retryable: r.Error.Data.Retryable, Hint: r.Error.Data.Hint,
		Layer: layer, CommitRefusal: commitRefusal, CommitWaitNanos: wait, Release: release, FenceOrder: joined(order), Retry: outcome}
	c.rows = append(c.rows, row)
	h.ev.readback(step, "C4 case summary", row)
}

// c4Observed reads the request's commit refusal reason and the release
// decision of its response frame from the fence trace after mark.
func c4Observed(h *host, request string, mark uint64) (commitRefusal, release string) {
	release = "none"
	for _, event := range h.record.Since(mark) {
		if event.Stream != request || event.Source != publication.SourceFence {
			continue
		}
		switch event.Kind {
		case publication.EventCommitRefused:
			commitRefusal = event.Error
		case publication.EventAdmit:
			release = "admitted"
		case publication.EventAdmitRefused:
			release = "admit_refused:" + event.Error
		}
	}
	return commitRefusal, release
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
		// The owner's own recovery (journal readback against the external
		// floor, then the fence's control commit) lands after the refused
		// commit and before the response frame's admission.
		c.stage.arm(request, func() error {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			return h.app.Recover(ctx)
		})
		h.app.Fence().Latch("c4: latched between admission and commit")
		return nil
	case c4NotServing.name:
		close(released)
		// The owner's own close transition (the first step of Owner.Close):
		// data admission and data commits stop.
		return h.app.Fence().BeginClose(context.Background())
	default:
		close(released)
		return errors.New("unknown fault " + fault.name)
	}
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

// requireFenceDecisions asserts the fence's decisions for the request: one
// commit refusal by the request's own commit check with the fault's reason
// (the protected commit gate never took the exclusive side and nothing
// committed), the injected transition between dispatch and that refusal,
// and the response frame admitted or refused as the fault predicts.
func (c *c4Cell) requireFenceDecisions(step string, fault c4Fault, method, request string, mark uint64) ([]string, int64) {
	h, t := c.h, c.h.t
	t.Helper()
	dispatched, events := h.requestEvents(mark, method)
	if dispatched != request {
		t.Fatalf("%s: dispatch request %q, hook saw %q", step, dispatched, request)
	}
	order := kinds(events)
	var dispatch, refusal, admit, admitRefused, writeBegin []publication.Event
	for _, event := range events {
		switch {
		case event.Source == owner.SourceOwner && event.Kind == owner.EventDispatch:
			dispatch = append(dispatch, event)
		case event.Source != publication.SourceFence:
		case event.Kind == publication.EventCommitRefused:
			refusal = append(refusal, event)
		case event.Kind == publication.EventCommitBegin, event.Kind == publication.EventCommitted,
			event.Kind == publication.EventCommitChecked, event.Kind == publication.EventIndeterminate:
			t.Fatalf("%s: the refused request reached %s (%s): %s", step, event.Kind, event.Method, joined(order))
		case event.Kind == publication.EventAdmit:
			admit = append(admit, event)
		case event.Kind == publication.EventAdmitRefused:
			admitRefused = append(admitRefused, event)
		case event.Kind == publication.EventWriteBegin:
			writeBegin = append(writeBegin, event)
		}
	}
	if len(dispatch) != 1 || len(refusal) != 1 || refusal[0].Error != fault.commit || refusal[0].Method != "" {
		t.Fatalf("%s: want one commit refusal %q by the request's own commit check, got %+v (%s)", step, fault.commit, refusal, joined(order))
	}
	wait := refusal[0].WaitNanos
	if fault.commit == "deadline" && time.Duration(wait) < c4Budget-5*time.Millisecond {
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
		between(publication.EventLatchRecovered, "", refusal[0].Seq, admit[0].Seq)
	case c4NotServing.name:
		between(publication.EventTermClosing, "", dispatch[0].Seq, refusal[0].Seq)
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
		"commitRefusal": map[string]any{"error": refusal[0].Error, "waitNanos": wait, "keys": refusal[0].Keys}})
	return order, wait
}

// requireRolledBack requires (labelled store diagnostics) that the request
// opened exactly one write transaction, that its commit returned an error,
// and that it never committed.
func (c *c4Cell) requireRolledBack(step, request string, calls, txs int) {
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
	if len(mine) != 1 || mine[0].Outcome == "committed" || mine[0].Outcome == "published-reply-lost" || !strings.Contains(strings.Join(mine[0].Phases, ","), "commit-error") {
		t.Fatalf("%s: the request's write transactions %+v, want one that failed its commit and did not publish", step, mine)
	}
	h.ev.readback(step, "write transaction of the refused request", mine[0])
}
