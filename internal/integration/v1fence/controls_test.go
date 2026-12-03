package v1fence_test

import (
	"bufio"
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/publication"
	"github.com/buildbetter-app/plugs/internal/plugins/authnapikey"
	"github.com/buildbetter-app/plugs/internal/server/authn"
	"github.com/buildbetter-app/plugs/internal/server/owner"
	"github.com/buildbetter-app/plugs/internal/server/transport/httpjson"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// F6-release-controls: the release seam's admission outcomes, the K2
// deadlines, local deny against floor confirmation, reads during a paused
// preparation, an indeterminate ordinary commit, and the egress evidence of
// every read and watch release window (PLAN-F6.md blocks A to I).
const (
	f6CellName = "F6-release-controls"
	// f6Slack is how far a measured budget wait may overrun its budget before
	// a control fails: timer and scheduling latency on a shared host
	// (observed overruns are about 1 ms).
	f6Slack = 50 * time.Millisecond
	// f6MaxSlots is the F6 host's slot capacity; block B saturates it.
	f6MaxSlots = 2
	// f6MaxFrameBytes is the F6 host's ordinary frame size, small enough that
	// the too-large control can publish a larger page cheaply.
	f6MaxFrameBytes = 64 << 10
	// f6FloorTimeout bounds each external floor call of the F6 owner.
	f6FloorTimeout = 3 * time.Second
	// f6AdmissionSamples is the number of accepted reads behind the K2
	// admission-wait statistics (at least 50).
	f6AdmissionSamples = 60
	// f6LocalDenyBudget is the K2 stop local fence/publication budget
	// (storage K2, generalized-ontology-storage.md:59).
	f6LocalDenyBudget = 250 * time.Millisecond
	// f6LatchedHint is the hint of the owner's typed latched refusal.
	f6LatchedHint = "owner admission is latched pending reconciliation"
	// f6TooLargeHint is the hint of the owner's typed too-large refusal.
	f6TooLargeHint = "the result exceeds the ordinary release frame size"
	// f6MaxAttempts bounds the authz_unavailable retries of one call.
	f6MaxAttempts = 8
	// f6RetryNote states the cell's only retry rule in the evidence.
	f6RetryNote = "a call answered with the retryable authz_unavailable (-32005) is repeated with the identical request (a write keeps its idempotency key), at most 8 times; " +
		"the fixed authorization chain answers it when its 50 ms budget (internal/core/authz/chain.go) runs out on a loaded host. " +
		"Every retry is listed in authz-retries.json, and every attempt of a measured read keeps its own validated release window. No typed refusal under test is retried."
)

// f6Outcome is one admission outcome definition stated in the evidence.
type f6Outcome struct {
	Outcome string `json:"outcome"`
	Meaning string `json:"meaning"`
	Trace   string `json:"trace"`
	Wire    string `json:"wire"`
}

// f6Outcomes are the admission outcome definitions this cell checks. The
// design docs name the outcomes but do not define them; these are inferred
// from storage K2 (generalized-ontology-storage.md:53-59) and the slices
// control rows (generalized-ontology-slices.md:113,138), as in PLAN-F6.md.
var f6Outcomes = []f6Outcome{
	{Outcome: "offered", Meaning: "every admission attempt presented after preparation, whether or not capacity was reserved",
		Trace: "stage or stage_refused", Wire: "n/a"},
	{Outcome: "accepted", Meaning: "the frame became drainable",
		Trace: "admit (with waitNanos), then write_begin and write_end", Wire: "200 with the admitted bytes (socket digest = admitted digest)"},
	{Outcome: "full", Meaning: "slot, byte or frame-size capacity refused at reservation",
		Trace: "stage_refused capacity or too_large", Wire: "503, JSON-RPC -32016 busy, hint \"release capacity\", retryable (too large: -32057 unsupported, not retryable)"},
	{Outcome: "expired", Meaning: "the admission budget ran out (deadline), or the frame lifetime was reached at final validation or at write start (expired; equality counts as expired)",
		Trace: "admit_refused deadline or expired, or write_refused expired", Wire: "503 -32016 busy, hint \"release deadline\" or \"release expired\", retryable"},
	{Outcome: "cancelled", Meaning: "the caller's connection ended before the write started; zero bytes; capacity released",
		Trace: "admit_refused or write_refused cancelled; watch: watch_end cancelled", Wire: "none (the client is gone); the raw client sees no response bytes"},
}

// f6Instruments labels every TEST-ONLY instrument and fault this cell uses.
var f6Instruments = map[string]string{
	"fenceClock": "TEST-ONLY fence clock (publication.Config.Clock of this cell's host only): real time plus an offset, or pinned to one instant. " +
		"Frame lifetimes use it (stage deadline, final admission, write start); it is moved only while one paused frame is in flight and reset at once.",
	"pauseHooks": "TEST-ONLY fence Staged and Admitted hooks (publication.Hooks, trusted composition callbacks) that pause one matching frame; " +
		"every pause is released at test cleanup so a failure cannot leave a handler blocked.",
	"controlTicket": "TEST-ONLY control ticket (Fence.BeginCommit with Control true) holding the exclusive publication side; released exactly once.",
	"commitGate": "TEST-ONLY pre-COMMIT callback bound by a test httpjson BeforeDispatch for one writer request only " +
		"(driver.WithWorkflowScopeAuthority). The inner binding replaces the owner's CheckCommit binding for that request, so the gate calls the owner's own " +
		"CheckCommit (owner.Owner.CheckCommit: the fence's check with the owner's commit-refusal mapping) on the commit's own context: the gated writer is checked and answered exactly as production checks and answers it.",
	"resolutionHook": "TEST-ONLY owner Hooks.Resolving: it runs after the owner latched admission for an unresolved indeterminate ordinary commit and before the owner's resolution " +
		"(drain, then reopen). Block H holds it to observe the latched window and releases it (every hold is also released at cleanup); other controls only take a transaction-ID mark there.",
	"headHolder": "TEST-ONLY write transaction on the host's store and lease holding the empty lock set and Head, as any graph writer holds Head through its COMMIT, " +
		"so the owner's drain cannot complete within its resolution budget (block H's undecided case); rolled back by the test.",
	"headLocker": "TEST-ONLY xmax of plug_postgres.meta read on the probe's direct connection: while a transaction is in progress after Head (SELECT ... FOR UPDATE of that row), it is that transaction's ID.",
	"callerProbe": "TEST-ONLY runtime.Callers lookup of the function that invoked driver.ValidateWorkflowScopeAuthority, naming the pause level " +
		"(internal/core/pipeline: pipeline level; internal/storage/sqlite or postgres: driver level).",
	"lockProbe": "TEST-ONLY SQLite inotify probe of the plug publication and head lock files (lockprobe_linux_test.go); counts are exact for zero.",
	"sqliteWriterProbe": "TEST-ONLY raw SQLite connection (not the store, not the plug lock files) trying BEGIN IMMEDIATE with busy_timeout 0: " +
		"SQLITE_BUSY means another connection holds the write lock; a success is rolled back at once.",
	"xidBoundary": "TEST-ONLY exact PostgreSQL transaction-ID boundary (engineProbe.xidMark, cluster-wide, autovacuum off).",
	"storeBegins": "TEST-ONLY countingStore read_begin and write_begin events, attributed by request and connection.",
	"byteCounter": "TEST-ONLY byte-counting listener of a second server for the same owner handler; it counts the bytes the server handed to each accepted connection.",
	"pgProxy": "TEST-ONLY PostgreSQL wire proxy; its COMMIT cut is a REAL engine fault (the server never receives COMMIT and rolls the transaction back). " +
		"Its COMMIT hold keeps one COMMIT unforwarded with both sides open (the transaction stays in progress holding Head) until the client side sends anything or ends, " +
		"or the test releases it; then it closes both sides and the server rolls the transaction back.",
	"simulatedCommit": simulatedCommitLabel + " (TEST-ONLY SQLite wrapper, faults_test.go).",
	"registryPause":   "SIGSTOP and SIGCONT of the external registry process (registryProcess.pause and resume).",
}

// f6RaceDetector reports whether the test binary was built with -race. The
// race detector slows the store work inside a local deny several fold, so the
// wall-clock K2 bound on dispatch to deny_installed is asserted only without
// it; the fence's own measured waits are asserted in both builds.
var f6RaceDetector = func() bool {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return false
	}
	for _, setting := range info.Settings {
		if setting.Key == "-race" {
			return setting.Value == "true"
		}
	}
	return false
}()

func f6User(name string) model.PrincipalRef {
	return model.PrincipalRef{Kind: "user", ID: "user:v1fence-f6-" + name}
}

// TestF6ReleaseControls is the F6-release-controls cell on SQLite and
// PostgreSQL, through the public loopback HTTP and watch transports:
//
//	A offered and accepted (a read page and a watch frame);
//	B full (slot saturation on a two-slot host, and a too-large frame);
//	C expired (the 25 ms admission deadline, frame lifetime at final
//	  admission and at write start, equality and past, on an offset clock);
//	D cancelled (an RPC frame staged or admitted, then reset; a watch stream
//	  closed while its frame is staged);
//	E K2 deadlines (accepted admission waits, the refused deadline wait, the
//	  250 ms stop budget with its typed failure, saturation);
//	F the local deny measured apart from floor confirmation;
//	G reads during a paused preparation at the pipeline-level and the
//	  driver-level pre-COMMIT call;
//	H an indeterminate ordinary commit (PostgreSQL: a real COMMIT cut;
//	  SQLite: the labelled simulated fault);
//	I egress lock and transaction evidence for every read and watch release
//	  window of A and G.
func TestF6ReleaseControls(t *testing.T) {
	forEachEngine(t, func(t *testing.T, e engine) {
		c := newF6Cell(t, e)
		c.offeredAccepted()
		c.full()
		c.expired()
		c.cancelled()
		c.deadlines()
		c.pausedPreparation()
		c.denyVersusFloor()
		c.indeterminate()
		c.tooLarge()
		c.outcomeSummary()
	})
}

// f6Cell is one engine's run of the cell.
type f6Cell struct {
	t        *testing.T
	e        engine
	ev       *evidence
	recorder *publication.Recorder
	floor    *registryProcess
	h        *host
	calls    *journal
	clock    *fenceClock
	gate     *dispatchGate
	proxy    *pgProxy
	// issued is the fixture notice issuer's own key ring (see F4): keys
	// issued from it report the issuer's credential namespace at admission.
	issued  *authnapikey.Provider
	locks   *lockProbe
	markers int

	creator, reader       string
	creatorKey, readerKey publication.Key

	// Evidence files, written at cleanup (also when the cell fails).
	admissions map[string]any
	deadline   map[string]any
	stopBudget map[string]any
	denyFloor  map[string]any
	paused     map[string]any
	indeterm   map[string]any
	windows    []egressRecord
	retries    []f6AuthzRetry
}

func newF6Cell(t *testing.T, e engine) *f6Cell {
	t.Helper()
	c := &f6Cell{t: t, e: e, recorder: &publication.Recorder{}, clock: &fenceClock{}, gate: &dispatchGate{},
		admissions: map[string]any{}, deadline: map[string]any{}, stopBudget: map[string]any{}, denyFloor: map[string]any{},
		paused: map[string]any{}, indeterm: map[string]any{}}
	c.ev = newEvidence(t, f6CellName, e.name)
	c.floor = startRegistry(t, installation, e.storeDir())
	c.issued = authnapikey.New(authnapikey.Config{AuthorizationInstalled: func() bool { return true }})
	opts := hostOptions{
		fence:          publication.Config{MaxSlots: f6MaxSlots, MaxFrameBytes: f6MaxFrameBytes, Clock: c.clock.now},
		floorTimeout:   f6FloorTimeout,
		beforeDispatch: c.gate.beforeDispatch,
		// As in F4: the host's API keys plus the notice issuer's ring, with
		// the credential issuer reported at admission, so a trusted issuer
		// stop can name a key of its own namespace.
		provider: func(local *authnapikey.Provider) authn.Provider {
			return issuedProvider{local: local, issued: c.issued}
		},
	}
	if e.name == "postgres" {
		// Created before the host so its cleanup runs after the host closes
		// its store.
		c.proxy = newPGProxy(t, pgProxyTarget(t, e))
		opts.pgProxy = c.proxy
		c.ev.attachValue("proxy", func() any { return c.proxy.stats() })
	}
	c.h = newHost(t, e, c.floor, c.recorder, opts)
	c.gate.bind(c.h.owner)
	c.h.start()
	c.calls = &journal{}
	c.ev.attach(c.recorder, c.calls)
	if e.name == "sqlite" {
		c.locks = newLockProbe(t, e.dsn)
	}
	c.ev.attachValue("admissions", func() any { return c.admissions })
	c.ev.attachValue("deadlines", func() any { return c.deadline })
	c.ev.attachValue("stop-budget", func() any { return c.stopBudget })
	c.ev.attachValue("deny-vs-floor", func() any { return c.denyFloor })
	c.ev.attachValue("paused-preparation", func() any { return c.paused })
	c.ev.attachValue("indeterminate", func() any { return c.indeterm })
	c.ev.attachValue("egress-locks", func() any { return c.windows })
	c.ev.attachValue("authz-retries", func() any { return map[string]any{"rule": f6RetryNote, "retries": c.retries} })
	cfg := c.h.owner.Fence().Config()
	c.ev.write("outcomes", map[string]any{
		"definitions": f6Outcomes,
		"source":      "inferred from storage K2 (generalized-ontology-storage.md:53-59) and slices:113,138 (PLAN-F6.md); the design docs name the outcomes but do not define them",
		"instruments": f6Instruments,
		"host": map[string]any{
			"admissionBudget": cfg.AdmissionBudget.String(), "publicationBudget": cfg.PublicationBudget.String(), "frameLifetime": cfg.FrameLifetime.String(),
			"maxSlots": cfg.MaxSlots, "maxFrameBytes": cfg.MaxFrameBytes, "maxPayloadBytes": cfg.MaxPayloadBytes, "maxPerConnection": cfg.MaxPerConnection,
			"floorTimeout": f6FloorTimeout.String(), "slack": f6Slack.String(), "localDenyBudget": f6LocalDenyBudget.String(),
			"raceDetector": f6RaceDetector,
		},
		"retries":            f6RetryNote,
		"instrumentControls": "the positive and negative controls of the lock probe, the transaction-ID boundary, the begin events, the pgProxy faults and the simulated commit are TestInstrumentControls (cell F6-instrument-controls)",
	})
	c.ev.note("instrument controls: TestInstrumentControls (F6-instrument-controls)")
	if e.name == "sqlite" {
		c.ev.note("indeterminate commit: %s", simulatedCommitLabel)
	} else {
		c.ev.note("indeterminate commit: REAL engine fault, TEST-ONLY pgProxy COMMIT cut armed from the writer's driver-level pre-COMMIT callback")
		c.ev.note("caller ends during COMMIT: REAL engine transaction, TEST-ONLY pgProxy COMMIT hold; the caller resets its connection or its _meta.deadlineMs passes")
	}
	c.ev.note("indeterminate resolution: the TEST-ONLY owner Hooks.Resolving holds the owner's resolution in block H; undecided case: the TEST-ONLY head holder")
	c.creator = c.h.issue(worker("f6-creator"))
	c.reader = c.h.issue(readerUser)
	c.creatorKey, c.readerKey = publication.CredentialKey(c.creator), publication.CredentialKey(c.reader)
	return c
}

// ---- TEST-ONLY instruments ----

// fenceClock is the TEST-ONLY fence clock of the F6 host: real time plus an
// offset, or one pinned instant. Only frame lifetimes use it. The socket
// write deadline derives from the admitted frame deadline, so the clock is
// moved only while one paused frame is in flight and reset right after.
type fenceClock struct {
	mu     sync.Mutex
	offset time.Duration
	pinned *time.Time
}

func (c *fenceClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.pinned != nil {
		return *c.pinned
	}
	return time.Now().Add(c.offset)
}

// pin makes the clock answer exactly at until reset.
func (c *fenceClock) pin(at time.Time) {
	c.mu.Lock()
	c.pinned = &at
	c.mu.Unlock()
}

// advance moves the clock forward by d.
func (c *fenceClock) advance(d time.Duration) {
	c.mu.Lock()
	c.offset += d
	c.mu.Unlock()
}

func (c *fenceClock) reset() {
	c.mu.Lock()
	c.offset, c.pinned = 0, nil
	c.mu.Unlock()
}

// framePause pauses the first fence hook invocation that matches, hands the
// test the frame binding and the server-side request context, and holds the
// frame until the test opens it. Cleanup opens it too, so a failed assertion
// never leaves a server handler blocked.
type framePause struct {
	match   func(publication.FrameInfo) bool
	fired   atomic.Bool
	reached chan pausedFrame
	release chan struct{}
	once    sync.Once
}

// pausedFrame is a frame held by a framePause.
type pausedFrame struct {
	info publication.FrameInfo
	ctx  context.Context
}

func newFramePause(t *testing.T, match func(publication.FrameInfo) bool) *framePause {
	t.Helper()
	p := &framePause{match: match, reached: make(chan pausedFrame, 1), release: make(chan struct{})}
	t.Cleanup(p.open)
	return p
}

func (p *framePause) hook(ctx context.Context, info publication.FrameInfo) {
	if !p.match(info) || !p.fired.CompareAndSwap(false, true) {
		return
	}
	p.reached <- pausedFrame{info: info, ctx: ctx}
	<-p.release
}

func (p *framePause) open() { p.once.Do(func() { close(p.release) }) }

func (p *framePause) wait(t *testing.T, what string) pausedFrame {
	t.Helper()
	select {
	case paused := <-p.reached:
		return paused
	case <-time.After(20 * time.Second):
		t.Fatalf("%s: the frame was not paused", what)
		return pausedFrame{}
	}
}

// controlHold is a TEST-ONLY control ticket holding the fence's exclusive
// side, released exactly once (by the test, a hook or cleanup).
type controlHold struct {
	ticket *publication.CommitTicket
	method string
	once   sync.Once
	mu     sync.Mutex
	at     time.Time
}

func (c *f6Cell) hold(method string) *controlHold {
	c.t.Helper()
	ticket, err := c.h.owner.Fence().BeginCommit(context.Background(), publication.CommitIntent{Control: true, Method: method})
	if err != nil {
		c.t.Fatalf("TEST-ONLY control ticket %s: %v", method, err)
	}
	hold := &controlHold{ticket: ticket, method: method}
	c.t.Cleanup(hold.release)
	return hold
}

func (h *controlHold) release() {
	h.once.Do(func() {
		h.mu.Lock()
		h.at = time.Now().UTC()
		h.mu.Unlock()
		h.ticket.Aborted()
	})
}

func (h *controlHold) releasedAt() time.Time {
	h.release()
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.at
}

// commitCall is one invocation of a commit plan's pre-COMMIT callback.
// CheckCommit is the typed code of the owner's refusal ("" when the owner's
// CheckCommit admitted the commit).
type commitCall struct {
	Index       int       `json:"index"`
	Request     string    `json:"request"`
	Caller      string    `json:"caller"`
	Level       string    `json:"level"`
	Paused      bool      `json:"paused"`
	DriverHook  bool      `json:"driverActionRan"`
	CheckCommit string    `json:"ownerCheckCommit"`
	At          time.Time `json:"at"`
}

// refusalCode is the typed code of an owner pre-COMMIT refusal ("" when the
// commit was admitted).
func refusalCode(err error) string {
	if err == nil {
		return ""
	}
	var typed *model.Error
	if errors.As(err, &typed) {
		return string(typed.Data.Code)
	}
	return "untyped: " + publication.Reason(err)
}

// commitPlan arms the TEST-ONLY pre-COMMIT gate for the next /rpc/v1
// request of one credential and method (the first matching request only).
type commitPlan struct {
	key    publication.Key
	method string
	// pauseAt pauses the first callback invoked at this level ("pipeline" or
	// "driver"); "" never pauses.
	pauseAt string
	// atDriver runs once at the first driver-level callback, after the owner
	// fence's CheckCommit admitted the commit (for example arming the pgProxy
	// COMMIT cut, so the next COMMIT on the wire is this writer's).
	atDriver func()

	reached chan commitCall
	release chan struct{}
	once    sync.Once

	mu        sync.Mutex
	request   string
	count     int
	paused    bool
	driverRan bool
	calls     []commitCall
}

func (p *commitPlan) open() { p.once.Do(func() { close(p.release) }) }

// waitOrAnswer returns the paused callback, or the writer's answer as soon
// as it answers without pausing.
func (p *commitPlan) waitOrAnswer(t *testing.T, what string, writer <-chan asyncCall) (commitCall, *asyncCall) {
	t.Helper()
	select {
	case call := <-p.reached:
		return call, nil
	case got := <-writer:
		return commitCall{}, &got
	case <-time.After(20 * time.Second):
		t.Fatalf("%s: the writer's pre-COMMIT callback was not paused", what)
		return commitCall{}, nil
	}
}

// record returns the plan's callback invocations and the bound request.
func (p *commitPlan) record() (string, []commitCall) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.request, append([]commitCall(nil), p.calls...)
}

func (p *commitPlan) check(ctx context.Context, o *owner.Owner) error {
	caller := validateCaller()
	call := commitCall{Request: publication.RequestFrom(ctx), Caller: caller, Level: callerLevel(caller), At: time.Now().UTC()}
	p.mu.Lock()
	p.count++
	call.Index = p.count
	call.Paused = p.pauseAt != "" && call.Level == p.pauseAt && !p.paused
	if call.Paused {
		p.paused = true
	}
	p.mu.Unlock()
	if call.Paused {
		p.reached <- call
		<-p.release
	}
	// The owner binds its CheckCommit (the fence's check with the owner's
	// commit-refusal mapping) as the pre-COMMIT callback; this binding
	// replaced it for the writer's request, so run exactly it here.
	err := o.CheckCommit(ctx)
	call.CheckCommit = refusalCode(err)
	if err == nil && call.Level == "driver" && p.atDriver != nil {
		p.mu.Lock()
		run := !p.driverRan
		p.driverRan = true
		p.mu.Unlock()
		if run {
			p.atDriver()
			call.DriverHook = true
		}
	}
	p.mu.Lock()
	p.calls = append(p.calls, call)
	p.mu.Unlock()
	return err
}

// dispatchGate is the cell's TEST-ONLY BeforeDispatch seam: it binds an
// armed commit plan's callback to the first matching request and leaves
// every other request untouched.
type dispatchGate struct {
	mu    sync.Mutex
	owner *owner.Owner
	plan  *commitPlan
}

func (g *dispatchGate) bind(o *owner.Owner) {
	g.mu.Lock()
	g.owner = o
	g.mu.Unlock()
}

func (g *dispatchGate) arm(t *testing.T, plan *commitPlan) *commitPlan {
	t.Helper()
	plan.reached, plan.release = make(chan commitCall, 1), make(chan struct{})
	t.Cleanup(plan.open)
	g.mu.Lock()
	if g.plan != nil {
		g.mu.Unlock()
		t.Fatal("a commit plan is already armed")
	}
	g.plan = plan
	g.mu.Unlock()
	t.Cleanup(func() {
		g.mu.Lock()
		if g.plan == plan {
			g.plan = nil
		}
		g.mu.Unlock()
	})
	return plan
}

func (g *dispatchGate) beforeDispatch(ctx context.Context, data []byte) context.Context {
	g.mu.Lock()
	plan, o := g.plan, g.owner
	if plan == nil || o == nil || !hasKey(publication.KeysFrom(ctx), plan.key) || rpcMethod(data) != plan.method {
		g.mu.Unlock()
		return ctx
	}
	g.plan = nil
	g.mu.Unlock()
	plan.mu.Lock()
	plan.request = publication.RequestFrom(ctx)
	plan.mu.Unlock()
	return driver.WithWorkflowScopeAuthority(ctx, func(ctx context.Context) error { return plan.check(ctx, o) })
}

// onResolving is the owner's TEST-ONLY Hooks.Resolving on the cell's hosts
// (host bind): it runs the callback set with setResolving, if any.
func (i *interceptor) onResolving(ctx context.Context) {
	i.mu.Lock()
	fn := i.resolving
	i.mu.Unlock()
	if fn != nil {
		fn(ctx)
	}
}

func (i *interceptor) setResolving(fn func(context.Context)) {
	i.mu.Lock()
	i.resolving = fn
	i.mu.Unlock()
}

// rpcMethod returns the method of a single JSON-RPC request body.
func rpcMethod(data []byte) string {
	var envelope struct {
		Method string `json:"method"`
	}
	if json.Unmarshal(data, &envelope) != nil {
		return ""
	}
	return envelope.Method
}

// validateCaller returns the function that invoked
// driver.ValidateWorkflowScopeAuthority on the current stack (TEST-ONLY).
func validateCaller() string {
	pcs := make([]uintptr, 64)
	frames := runtime.CallersFrames(pcs[:runtime.Callers(2, pcs)])
	next := false
	for {
		frame, more := frames.Next()
		if next {
			return frame.Function
		}
		if strings.HasSuffix(frame.Function, "/internal/storage/driver.ValidateWorkflowScopeAuthority") {
			next = true
		}
		if !more {
			return ""
		}
	}
}

// callerLevel classifies a pre-COMMIT caller: the pipeline's call (locks and
// Head held) or a native driver's call (immediately before COMMIT).
func callerLevel(caller string) string {
	switch {
	case strings.Contains(caller, "/internal/core/pipeline."):
		return "pipeline"
	case strings.Contains(caller, "/internal/storage/sqlite."), strings.Contains(caller, "/internal/storage/postgres."):
		return "driver"
	default:
		return "other"
	}
}

// byteCounter is the TEST-ONLY byte-counting listener of the cancelled
// controls. It wraps every connection a second server of the same owner
// handler accepts and counts, per client address, the bytes the server
// handed to the socket and whether it closed the connection. It sees only
// that server's connections.
type byteCounter struct {
	mu    sync.Mutex
	conns map[string]*countedConn
}

type countedConn struct {
	net.Conn
	mu      sync.Mutex
	offered int64
	written int64
	closed  bool
}

// connBytes is one counted connection's state.
type connBytes struct {
	Offered int64 `json:"bytesOffered"`
	Written int64 `json:"bytesWritten"`
	Closed  bool  `json:"closedByServer"`
	Known   bool  `json:"accepted"`
}

func (c *countedConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	c.mu.Lock()
	c.offered += int64(len(p))
	c.written += int64(n)
	c.mu.Unlock()
	return n, err
}

func (c *countedConn) Close() error {
	c.mu.Lock()
	c.closed = true
	c.mu.Unlock()
	return c.Conn.Close()
}

type countingListener struct {
	net.Listener
	counter *byteCounter
}

func (l countingListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	counted := &countedConn{Conn: conn}
	l.counter.mu.Lock()
	l.counter.conns[conn.RemoteAddr().String()] = counted
	l.counter.mu.Unlock()
	return counted, nil
}

func (b *byteCounter) stat(client string) connBytes {
	b.mu.Lock()
	conn := b.conns[client]
	b.mu.Unlock()
	if conn == nil {
		return connBytes{}
	}
	conn.mu.Lock()
	defer conn.mu.Unlock()
	return connBytes{Offered: conn.offered, Written: conn.written, Closed: conn.closed, Known: true}
}

// closedStat waits until the server closed the client's connection.
func (b *byteCounter) closedStat(t *testing.T, client string) connBytes {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		stat := b.stat(client)
		if stat.Closed {
			return stat
		}
		if time.Now().After(deadline) {
			t.Fatalf("the server did not close the connection of %s: %+v", client, stat)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// sqliteWriterHeld is the TEST-ONLY SQLite writer probe (see f6Instruments).
func sqliteWriterHeld(t *testing.T, path string) (bool, string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	conn, err := db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, "PRAGMA busy_timeout=0"); err != nil {
		t.Fatal(err)
	}
	_, err = conn.ExecContext(ctx, "BEGIN IMMEDIATE")
	if err == nil {
		if _, err := conn.ExecContext(ctx, "ROLLBACK"); err != nil {
			t.Fatalf("TEST-ONLY SQLite writer probe rollback: %v", err)
		}
		return false, ""
	}
	var coded interface{ Code() int }
	if errors.As(err, &coded) && coded.Code()&0xff == 5 {
		return true, "SQLITE_BUSY"
	}
	t.Fatalf("TEST-ONLY SQLite writer probe: %v", err)
	return false, ""
}

// ---- Egress windows (block I) ----

// egressRecord is the release-window evidence of one read or watch frame:
// stage to write_end, with the TEST-ONLY engine instruments marked at the
// staged point and read after write_end.
type egressRecord struct {
	Case             string                `json:"case"`
	Attempt          int                   `json:"attempt"`
	Route            string                `json:"route"`
	Frame            publication.FrameInfo `json:"frame"`
	Status           int                   `json:"status"`
	SocketSHA256     string                `json:"socketBodySha256"`
	SocketMatches    bool                  `json:"socketMatchesAdmitted"`
	ClientConnection string                `json:"clientConnection"`
	Admitted         bool                  `json:"admitted"`
	AdmitWaitNanos   int64                 `json:"admitWaitNanos"`
	WriteEnd         publication.Event     `json:"writeEnd"`
	StoreWrites      int                   `json:"storeWritesInWindow"`
	FloorEvents      int                   `json:"floorEventsInWindow"`
	AttributedBegins []publication.Event   `json:"beginsAttributedToFrame"`
	OtherBegins      []publication.Event   `json:"unattributedBeginsInWindow"`
	LockOpens        *lockOpens            `json:"lockOpens,omitempty"`
	XIDMark          uint64                `json:"xidMarkAtStaged,omitempty"`
	XIDUnassigned    *bool                 `json:"xidUnassignedAfterWriteEnd,omitempty"`
	EngineAtStaged   engineSample          `json:"engineAtStaged"`
	EngineAfter      engineSample          `json:"engineAfterWriteEnd"`
	SameEngine       bool                  `json:"sameEngine"`
	EngineDiff       string                `json:"engineDiff,omitempty"`
	Window           []publication.Event   `json:"window"`
}

// egressWindow marks the TEST-ONLY instruments at the staged point of the
// first frame that matches.
type egressWindow struct {
	c       *f6Cell
	name    string
	attempt int
	match   func(publication.FrameInfo) bool
	start   string
	end     string

	mu     sync.Mutex
	fired  bool
	info   publication.FrameInfo
	before engineSample
	xid    uint64
	err    error
}

func (c *f6Cell) marker(name string) string {
	c.markers++
	return fmt.Sprintf("%s-%d", name, c.markers)
}

func (c *f6Cell) window(name string, match func(publication.FrameInfo) bool) *egressWindow {
	return &egressWindow{c: c, name: name, attempt: 1, match: match, start: c.marker(name + "-staged"), end: c.marker(name + "-end")}
}

func (w *egressWindow) hook(_ context.Context, info publication.FrameInfo) {
	if !w.match(info) {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.fired {
		return
	}
	w.fired, w.info = true, info
	if w.before, w.err = w.c.h.probe.sampleErr(); w.err != nil {
		return
	}
	switch w.c.e.name {
	case "sqlite":
		w.err = w.c.locks.markErr(w.start)
	case "postgres":
		w.xid, w.err = w.c.h.probe.xidMarkErr()
	}
}

// finish waits for the frame's write_end and checks the window: the socket
// bytes are the admitted bytes, admission waited within budget, and the
// window has no store write, no floor event, no store begin attributed to the
// frame's request or connection, no SQLite lock-file open and no PostgreSQL
// transaction-ID assignment.
func (w *egressWindow) finish(socketDigest, connection string, status int) egressRecord {
	t := w.c.t
	t.Helper()
	w.mu.Lock()
	fired, info, before, xid, err := w.fired, w.info, w.before, w.xid, w.err
	w.mu.Unlock()
	if !fired {
		t.Fatalf("%s: no staged frame matched", w.name)
	}
	if err != nil {
		t.Fatalf("%s: TEST-ONLY egress instrument at the staged point: %v", w.name, err)
	}
	events := waitTrace(t, w.c.recorder, writeEnd(info))
	rec := egressRecord{Case: w.name, Attempt: w.attempt, Route: info.Route, Frame: info, Status: status, SocketSHA256: socketDigest, ClientConnection: connection, EngineAtStaged: before}
	switch w.c.e.name {
	case "sqlite":
		w.c.locks.mark(w.end)
		opens := w.c.locks.count(w.start, w.end)
		rec.LockOpens = &opens
		if opens.Publication != 0 || opens.Head != 0 {
			t.Errorf("%s: the release window opened SQLite lock files: %+v", w.name, opens)
		}
	case "postgres":
		unassigned := w.c.h.probe.xidUnassigned(t, xid)
		rec.XIDMark, rec.XIDUnassigned = xid, &unassigned
		if !unassigned {
			t.Errorf("%s: transaction ID %d marked at the staged point was assigned before write_end", w.name, xid)
		}
	}
	rec.EngineAfter = w.c.h.probe.sample(t)
	rec.SameEngine, rec.EngineDiff = w.c.h.probe.sameWrites(before, rec.EngineAfter)
	if !rec.SameEngine {
		t.Errorf("%s: engine write during the release window: %s", w.name, rec.EngineDiff)
	}
	rec.Window = releaseWindow(t, events, info.Route, info.Stream, info.Sequence)
	for _, event := range rec.Window {
		switch {
		case event.Source == publication.SourceStore && writeKinds[event.Kind]:
			rec.StoreWrites++
		case event.Source == publication.SourceFloor:
			rec.FloorEvents++
		case event.Source == publication.SourceFence && event.Stream == info.Stream && event.Sequence == info.Sequence && event.Kind == publication.EventAdmit:
			rec.Admitted, rec.AdmitWaitNanos = true, event.WaitNanos
		case event.Source == publication.SourceFence && event.Stream == info.Stream && event.Sequence == info.Sequence && event.Kind == publication.EventWriteEnd:
			rec.WriteEnd = event
		}
	}
	for _, begin := range storeBegins(rec.Window) {
		if begin.Stream == info.Stream || begin.Connection == info.Connection {
			rec.AttributedBegins = append(rec.AttributedBegins, begin)
		} else {
			rec.OtherBegins = append(rec.OtherBegins, begin)
		}
	}
	if len(rec.AttributedBegins) != 0 {
		t.Errorf("%s: store transactions began for the frame's request or connection inside its release window: %+v", w.name, rec.AttributedBegins)
	}
	if budget := w.c.h.owner.Fence().Config().AdmissionBudget; !rec.Admitted || time.Duration(rec.AdmitWaitNanos) > budget {
		t.Errorf("%s: admitted=%v with wait %v, want an admission within %v", w.name, rec.Admitted, time.Duration(rec.AdmitWaitNanos), budget)
	}
	if rec.WriteEnd.Error != "" {
		t.Errorf("%s: write_end failed: %s", w.name, rec.WriteEnd.Error)
	}
	rec.SocketMatches = socketDigest == info.Digest
	if !rec.SocketMatches {
		t.Errorf("%s: socket bytes %s differ from the admitted frame %s", w.name, socketDigest, info.Digest)
	}
	w.c.windows = append(w.c.windows, rec)
	return rec
}

// measureRPC releases one /rpc/v1 response for key with its egress window.
// An authz_unavailable answer is itself a released frame: its window is
// validated and kept, and the call is repeated with a fresh window.
func (c *f6Cell) measureRPC(name string, key publication.Key, do func() wireCall) (egressRecord, wireCall) {
	c.t.Helper()
	for attempt := 1; ; attempt++ {
		w := c.window(name, func(info publication.FrameInfo) bool { return info.Route == owner.RouteRPC && hasKey(info.Keys, key) })
		w.attempt = attempt
		c.h.hooks.set(w.hook, nil, nil)
		call := do()
		c.h.hooks.clear()
		rec := w.finish(call.BodySHA256, call.Connection, call.Status)
		if !authzUnavailable(call) || attempt == f6MaxAttempts {
			return rec, call
		}
		c.noteRetry(name, attempt, call)
	}
}

// f6AuthzRetry is one retried answer (see f6RetryNote).
type f6AuthzRetry struct {
	Call    string    `json:"call"`
	Attempt int       `json:"attempt"`
	Answer  string    `json:"answer"`
	At      time.Time `json:"at"`
}

// authzUnavailable reports the retryable authz_unavailable answer of the
// fixed authorization chain (see f6RetryNote).
func authzUnavailable(call wireCall) bool {
	return call.Status == http.StatusOK && call.Reply.Error != nil && call.Reply.code() == "authz_unavailable" && call.Reply.Error.Data.Retryable
}

func (c *f6Cell) noteRetry(label string, attempt int, call wireCall) {
	c.retries = append(c.retries, f6AuthzRetry{Call: label, Attempt: attempt, Answer: call.Body, At: time.Now().UTC()})
}

// retry repeats do while it answers authzUnavailable, at most f6MaxAttempts
// times, and returns the last answer and the number of attempts.
func (c *f6Cell) retry(label string, do func() wireCall) (wireCall, int) {
	for attempt := 1; ; attempt++ {
		call := do()
		if !authzUnavailable(call) || attempt == f6MaxAttempts {
			return call, attempt
		}
		c.noteRetry(label, attempt, call)
		time.Sleep(time.Duration(attempt) * 20 * time.Millisecond)
	}
}

// create makes one bead as the creator: createBead (stop_test.go) with
// authz_unavailable retries under the same idempotency key.
func (c *f6Cell) create(conn *conn, label, title string) wireCall {
	c.t.Helper()
	c.h.renew()
	call, _ := c.retry("bead.create "+label, func() wireCall {
		return conn.call(c.creator, "creator", "bead.create", map[string]any{"type": "issue", "fields": map[string]any{"title": title}},
			map[string]any{"project": project, "idempotencyKey": idem("creator:" + title), "return": "full"})
	})
	if call.Status != http.StatusOK || call.Reply.Error != nil {
		c.t.Fatalf("create %s: %s", label, describe(call))
	}
	return call
}

// subscribe opens an event.subscribe watch for token: subscribeFrom
// (stop_test.go) with authz_unavailable retries.
func (c *f6Cell) subscribe(conn *conn, token, label, from string) subscription {
	c.t.Helper()
	c.h.renew()
	params := map[string]any{"filter": map[string]any{}}
	if from != "" {
		params["from"] = from
	}
	call, _ := c.retry("event.subscribe "+label, func() wireCall { return conn.call(token, label, "event.subscribe", params, nil) })
	return decodeResult[subscription](c.t, call)
}

// openWatch is openWatch (stop_test.go) with the subscriptions made through
// subscribe: a terminal watch.reset is answered by resubscribing from its
// snapshot cursor, and the stream is returned after its first non-reset
// frame.
func (c *f6Cell) openWatch(conn *conn, token, label string) (subscription, *watchStream) {
	t := c.t
	t.Helper()
	from := ""
	for attempt := 0; attempt < 4; attempt++ {
		sub := c.subscribe(conn, token, label, from)
		stream := conn.stream(token, sub.ID)
		if stream.Status != http.StatusOK {
			t.Fatalf("watch stream for %s: HTTP %d", label, stream.Status)
		}
		first, ok := stream.next(10 * time.Second)
		if !ok || first.Err != nil {
			t.Fatalf("watch snapshot for %s: ok=%v %+v", label, ok, first)
		}
		var reset watchReset
		if err := json.Unmarshal(first.Bytes, &reset); err != nil {
			t.Fatalf("watch snapshot for %s: %v", label, err)
		}
		cursor := ""
		for _, event := range reset.Events {
			if event.Type == "watch.reset" {
				cursor = event.Details.SnapshotCursor
			}
		}
		if cursor == "" {
			return sub, stream
		}
		if next, ok := stream.next(10 * time.Second); !ok || next.Err == nil {
			t.Fatalf("watch for %s continued after a terminal reset: ok=%v %+v", label, ok, next)
		}
		from = cursor
	}
	t.Fatalf("watch for %s kept resetting", label)
	return subscription{}, nil
}

// ---- Trace helpers ----

// ownStream returns the request identity of the one /rpc/v1 dispatch made
// for key after mark (the owner's dispatch event): a refusal or admission
// event with that stream is the call's own.
func (c *f6Cell) ownStream(mark uint64, key publication.Key) string {
	c.t.Helper()
	var streams []string
	for _, event := range c.recorder.Since(mark) {
		if event.Source == owner.SourceOwner && event.Kind == owner.EventDispatch && hasKey(event.Keys, key) {
			streams = append(streams, event.Stream)
		}
	}
	if len(streams) != 1 || streams[0] == "" {
		c.t.Fatalf("want exactly one dispatch for the credential after the mark, got %q", streams)
	}
	return streams[0]
}

// waitEvent waits until an event after mark matches and returns it.
func (c *f6Cell) waitEvent(mark uint64, what string, match func(publication.Event) bool) publication.Event {
	c.t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		for _, event := range c.recorder.Since(mark) {
			if match(event) {
				return event
			}
		}
		if time.Now().After(deadline) {
			c.t.Fatalf("%s: expected trace event not recorded", what)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func fenceKind(kind, stream string) func(publication.Event) bool {
	return func(event publication.Event) bool {
		return event.Source == publication.SourceFence && event.Kind == kind && event.Stream == stream
	}
}

func countWhere(events []publication.Event, match func(publication.Event) bool) int {
	n := 0
	for _, event := range events {
		if match(event) {
			n++
		}
	}
	return n
}

// waitOutstanding waits until the fence has no reserved frame.
func (c *f6Cell) waitOutstanding() publication.Stats {
	c.t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		stats := c.h.owner.Fence().Stats()
		if stats.OutstandingFrames == 0 && stats.OutstandingBytes == 0 {
			return stats
		}
		if time.Now().After(deadline) {
			c.t.Fatalf("reserved frames were not released: %+v", stats)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// f6TypedRefusal asserts a typed refusal: HTTP status, JSON-RPC code,
// data.code, retryable and the exact hint, with no result.
func f6TypedRefusal(t *testing.T, label string, call wireCall, status, rpcCode int, code, hint string, retryable bool) {
	t.Helper()
	reply := call.Reply
	if call.Status != status || reply.Error == nil || len(reply.Result) != 0 || reply.Error.Code != rpcCode || reply.code() != code ||
		reply.Error.Data.Retryable != retryable || reply.Error.Data.Hint != hint {
		t.Errorf("%s: want HTTP %d, %d %s hint %q retryable %v and no result, got %s", label, status, rpcCode, code, hint, retryable, describe(call))
	}
}

// f6Titles collects the title of every "fields" object in a JSON value.
func f6Titles(raw json.RawMessage) []string {
	var value any
	if json.Unmarshal(raw, &value) != nil {
		return nil
	}
	var out []string
	var walk func(any)
	walk = func(node any) {
		switch typed := node.(type) {
		case map[string]any:
			if fields, ok := typed["fields"].(map[string]any); ok {
				if title, ok := fields["title"].(string); ok {
					out = append(out, title)
				}
			}
			for _, child := range typed {
				walk(child)
			}
		case []any:
			for _, child := range typed {
				walk(child)
			}
		}
	}
	walk(value)
	sort.Strings(out)
	return out
}

func f6Contains(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

// f6Health is the owner's /healthz answer.
type f6Health struct {
	Status  string `json:"status"`
	Serving bool   `json:"serving"`
	Latched bool   `json:"latched"`
	Phase   string `json:"phase"`
	Term    uint64 `json:"term"`
}

func readF6Health(t *testing.T, c *conn) f6Health {
	t.Helper()
	status, raw := c.get(owner.HealthPath)
	if status != http.StatusOK {
		t.Fatalf("health HTTP %d %s", status, raw)
	}
	var out f6Health
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// closeWatch closes a watch stream and unsubscribes its subscription, so no
// later frame is staged for it. The unsubscribe outcome is returned as is.
func (c *f6Cell) closeWatch(token, label string, sub subscription, stream *watchStream) wireCall {
	c.t.Helper()
	stream.close()
	return c.h.conn(c.calls).call(token, label, "event.unsubscribe", map[string]any{"subscriptionId": sub.ID}, nil)
}

// streamBody reads a stream response to its end.
func streamBody(t *testing.T, s *watchStream) []byte {
	t.Helper()
	var body []byte
	for {
		frame, ok := s.next(10 * time.Second)
		if !ok {
			t.Fatal("the stream response did not end")
		}
		body = append(body, frame.Bytes...)
		if frame.Err != nil {
			return body
		}
	}
}

func readyParams() (map[string]any, map[string]any) {
	return map[string]any{"limit": 50}, map[string]any{"project": project}
}

func durations(values []int64) []string {
	out := make([]string, len(values))
	for i, value := range values {
		out[i] = time.Duration(value).String()
	}
	return out
}

// nearestRank returns the nearest-rank percentile p (0 < p <= 1) of values.
func nearestRank(values []int64, p float64) int64 {
	if len(values) == 0 {
		return 0
	}
	sorted := append([]int64(nil), values...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })
	rank := int(math.Ceil(p * float64(len(sorted))))
	if rank < 1 {
		rank = 1
	}
	return sorted[rank-1]
}

// ---- A. Offered and accepted (with I) ----

func (c *f6Cell) offeredAccepted() {
	t, h := c.t, c.h
	t.Helper()
	conn := h.conn(c.calls)
	c.create(conn, "seed one", "f6 seed one")
	c.create(conn, "seed two", "f6 seed two")

	// A read page.
	h.renew()
	rc := h.conn(c.calls)
	params, meta := readyParams()
	page, call := c.measureRPC("A-read-page", c.readerKey, func() wireCall { return rc.call(c.reader, "reader", "bead.ready", params, meta) })
	if call.Status != http.StatusOK || call.Reply.Error != nil {
		t.Fatalf("A: read page: %s", describe(call))
	}
	if titles := f6Titles(call.Reply.Result); !f6Contains(titles, "f6 seed one") || !f6Contains(titles, "f6 seed two") {
		t.Errorf("A: the released page lacks the seeded beads: %v", titles)
	}

	// A watch frame.
	h.renew()
	wc := h.conn(c.calls)
	sub, stream := c.openWatch(wc, c.reader, "reader")
	w := c.window("A-watch-frame", func(info publication.FrameInfo) bool {
		return info.Route == owner.RouteWatch && hasKey(info.Keys, c.readerKey)
	})
	h.hooks.set(w.hook, nil, nil)
	c.create(conn, "watched", "f6 watched")
	frame, ok := stream.next(10 * time.Second)
	h.hooks.clear()
	if !ok || frame.Err != nil || frame.Partial {
		t.Fatalf("A: watch frame: ok=%v %+v", ok, frame)
	}
	watched := w.finish(digest(frame.Bytes), stream.Connection, stream.Status)
	if !bytes.Contains(frame.Bytes, []byte(`"title":"f6 watched"`)) {
		t.Errorf("A: the released watch frame does not carry the watched bead's event")
	}
	unsubscribed := c.closeWatch(c.reader, "reader", sub, stream)
	c.admissions["A-offered-accepted"] = map[string]any{
		"outcome": "accepted", "readPage": page, "readPageTitles": f6Titles(call.Reply.Result),
		"watchFrame": watched, "subscription": sub.ID, "unsubscribe": unsubscribed.Body,
	}
}

// ---- B. Full ----

func (c *f6Cell) full() {
	t, h := c.t, c.h
	t.Helper()
	token, saturated := h.issue(f6User("full")), h.issue(f6User("saturated"))
	key, saturatedKey := publication.CredentialKey(token), publication.CredentialKey(saturated)
	var admitted atomic.Int32
	reached := make(chan publication.FrameInfo, f6MaxSlots)
	release := make(chan struct{})
	var once sync.Once
	open := func() { once.Do(func() { close(release) }) }
	t.Cleanup(open)
	h.hooks.set(nil, func(_ context.Context, info publication.FrameInfo) {
		if info.Route != owner.RouteRPC || !hasKey(info.Keys, key) || admitted.Add(1) > f6MaxSlots {
			return
		}
		reached <- info
		<-release
	}, nil)
	defer h.hooks.clear()
	h.renew()
	params, meta := readyParams()
	var pending []<-chan asyncCall
	for i := 0; i < f6MaxSlots; i++ {
		pending = append(pending, h.conn(c.calls).goCall(token, "f6-full", "bead.ready", params, meta))
	}
	var held []publication.FrameInfo
	for i := 0; i < f6MaxSlots; i++ {
		select {
		case info := <-reached:
			held = append(held, info)
		case <-time.After(20 * time.Second):
			t.Fatal("B: the admitted frames were not paused")
		}
	}
	heldStats := h.owner.Fence().Stats()
	if heldStats.OutstandingFrames != f6MaxSlots {
		t.Errorf("B: %d frames outstanding while %d are paused", heldStats.OutstandingFrames, f6MaxSlots)
	}
	mark := c.recorder.Mark()
	start := time.Now()
	refused := h.conn(c.calls).call(saturated, "f6-saturated", "bead.ready", params, meta)
	elapsed := time.Since(start)
	open()
	var completed []wireCall
	for _, ch := range pending {
		completed = append(completed, await(t, ch))
	}
	h.hooks.clear()
	f6TypedRefusal(t, "B: saturated call", refused, http.StatusServiceUnavailable, -32016, "busy", "release capacity", true)
	stream := c.ownStream(mark, saturatedKey)
	events := c.recorder.Since(mark)
	var stageRefused publication.Event
	if countWhere(events, fenceKind(publication.EventStageRefused, stream)) != 1 {
		t.Fatalf("B: want exactly one stage_refused for the saturated call's own stream %s", stream)
	}
	for _, event := range events {
		if fenceKind(publication.EventStageRefused, stream)(event) {
			stageRefused = event
		}
		if event.Source == publication.SourceFence && event.Stream == stream && event.Kind != publication.EventStageRefused {
			t.Errorf("B: the saturated call's frame reached %s after its refusal at reservation", event.Kind)
		}
	}
	if stageRefused.Error != "capacity" || stageRefused.WaitNanos != 0 || !hasKey(stageRefused.Keys, saturatedKey) {
		t.Errorf("B: stage_refused %+v, want capacity with no wait for the saturated credential", stageRefused)
	}
	digests := map[string]bool{}
	for _, info := range held {
		digests[info.Digest] = true
		waitTrace(t, c.recorder, writeEnd(info))
	}
	// The paused frames complete with exactly their admitted bytes; what the
	// dispatch answered inside them (a page, or a retryable error such as
	// authz_unavailable) does not change the release outcome.
	var answers []string
	for _, call := range completed {
		if call.Status != http.StatusOK || !digests[call.BodySHA256] {
			t.Errorf("B: a paused frame did not complete with its admitted bytes: %s", describe(call))
		}
		answers = append(answers, map[bool]string{true: "result", false: "error " + call.Reply.code()}[call.Reply.Error == nil])
	}
	after := c.waitOutstanding()
	record := map[string]any{
		"outcome": "full", "maxSlots": f6MaxSlots, "pausedAdmitted": held, "outstandingWhilePaused": heldStats.OutstandingFrames,
		"refusal": refused, "refusalStream": stream, "stageRefused": stageRefused, "clientElapsed": elapsed.String(),
		"pausedCompleted": completed, "pausedAnswers": answers, "statsAfter": after,
	}
	c.admissions["B-full-slots"] = record
	c.deadline["saturation"] = map[string]any{"typedFailure": refused.Body, "stageRefused": stageRefused, "clientElapsed": elapsed.String(), "note": "refused at reservation with no wait (stage_refused carries no waitNanos)"}
}

// ---- C. Expired ----

func (c *f6Cell) expired() {
	t, h := c.t, c.h
	t.Helper()
	token := h.issue(f6User("expired"))
	key := publication.CredentialKey(token)
	cfg := h.owner.Fence().Config()
	params, meta := readyParams()
	var records []map[string]any

	// The admission budget: the exclusive side is held across the call.
	h.renew()
	mark := c.recorder.Mark()
	hold := c.hold("f6.hold.admission-deadline")
	start := time.Now()
	call := h.conn(c.calls).call(token, "f6-expired", "bead.ready", params, meta)
	elapsed := time.Since(start)
	hold.release()
	f6TypedRefusal(t, "C: admission deadline", call, http.StatusServiceUnavailable, -32016, "busy", "release deadline", true)
	stream := c.ownStream(mark, key)
	refusal := c.waitEvent(mark, "C: admission deadline refusal", fenceKind(publication.EventAdmitRefused, stream))
	wait := time.Duration(refusal.WaitNanos)
	if refusal.Error != "deadline" || wait < cfg.AdmissionBudget || wait > cfg.AdmissionBudget+f6Slack {
		t.Errorf("C: the call's own admit_refused %+v, want deadline with a wait in [%v, %v]", refusal, cfg.AdmissionBudget, cfg.AdmissionBudget+f6Slack)
	}
	if countWhere(c.recorder.Since(mark), fenceKind(publication.EventWriteBegin, stream)) != 0 {
		t.Errorf("C: the deadline-refused frame began a write")
	}
	deadline := map[string]any{"case": "C-admission-deadline", "outcome": "expired", "refusal": call, "admitRefused": refusal,
		"wait": wait.String(), "budget": cfg.AdmissionBudget.String(), "slack": f6Slack.String(), "clientElapsed": elapsed.String(), "hold": hold.method}
	records = append(records, deadline)
	c.deadline["refusedAdmissionDeadline"] = deadline

	// The frame lifetime at final admission and at write start: equality
	// with the deadline and a clock past it both count as expired.
	cases := []struct{ name, point, mode string }{
		{"C-lifetime-admission-equal", "staged", "equal"},
		{"C-lifetime-admission-past", "staged", "past"},
		{"C-lifetime-write-equal", "admitted", "equal"},
		{"C-lifetime-write-past", "admitted", "past"},
	}
	for _, cc := range cases {
		records = append(records, c.expiredLifetime(cc.name, cc.point, cc.mode, token, key))
	}
	c.admissions["C-expired"] = records
}

func (c *f6Cell) expiredLifetime(name, point, mode, token string, key publication.Key) map[string]any {
	t, h := c.t, c.h
	t.Helper()
	cfg := h.owner.Fence().Config()
	pause := newFramePause(t, func(info publication.FrameInfo) bool { return info.Route == owner.RouteRPC && hasKey(info.Keys, key) })
	if point == "staged" {
		h.hooks.set(pause.hook, nil, nil)
	} else {
		h.hooks.set(nil, pause.hook, nil)
	}
	defer h.hooks.clear()
	defer c.clock.reset()
	h.renew()
	mark := c.recorder.Mark()
	params, meta := readyParams()
	pending := h.conn(c.calls).goCall(token, "f6-expired", "bead.ready", params, meta)
	paused := pause.wait(t, name)
	switch mode {
	case "equal":
		c.clock.pin(paused.info.Deadline)
	default:
		c.clock.advance(cfg.FrameLifetime)
	}
	clockAt := c.clock.now()
	pause.open()
	call := await(t, pending)
	c.clock.reset()
	f6TypedRefusal(t, name, call, http.StatusServiceUnavailable, -32016, "busy", "release expired", true)
	kind := publication.EventAdmitRefused
	if point == "admitted" {
		kind = publication.EventWriteRefused
	}
	refusal := c.waitEvent(mark, name, fenceKind(kind, paused.info.Stream))
	if refusal.Error != "expired" {
		t.Errorf("%s: %s %+v, want expired", name, kind, refusal)
	}
	events := c.recorder.Since(mark)
	if countWhere(events, fenceKind(publication.EventWriteBegin, paused.info.Stream)) != 0 {
		t.Errorf("%s: the expired frame began a write", name)
	}
	if point == "admitted" && countWhere(events, fenceKind(publication.EventAdmit, paused.info.Stream)) != 1 {
		t.Errorf("%s: the frame was not admitted before its write start expired", name)
	}
	if mode == "equal" && !clockAt.Equal(paused.info.Deadline) {
		t.Errorf("%s: the fence clock %v is not pinned at the frame deadline %v", name, clockAt, paused.info.Deadline)
	}
	return map[string]any{"case": name, "outcome": "expired", "point": point, "clock": mode, "frame": paused.info,
		"fenceClockAtCheck": clockAt, "refusal": call, "event": refusal, "frameLifetime": cfg.FrameLifetime.String()}
}

// ---- D. Cancelled ----

func (c *f6Cell) cancelled() {
	t, h := c.t, c.h
	t.Helper()
	counter := &byteCounter{conns: map[string]*countedConn{}}
	server := httptest.NewUnstartedServer(nil)
	server.Config = h.owner.HTTPServer()
	server.Listener = countingListener{Listener: server.Listener, counter: counter}
	server.Start()
	t.Cleanup(server.Close)
	token := h.issue(f6User("cancel-raw"))
	key := publication.CredentialKey(token)
	var records []map[string]any
	for _, point := range []string{"staged", "admitted"} {
		records = append(records, c.cancelledRPC(server.Listener.Addr().String(), counter, point, token, key))
	}
	records = append(records, c.cancelledWatch(server.URL, counter))
	c.admissions["D-cancelled"] = records
}

// f6RawRPC posts one /rpc/v1 request on a raw TCP connection and returns it
// unread. The bearer is written to the socket only, never to evidence.
func f6RawRPC(t *testing.T, addr, token string, body []byte) *net.TCPConn {
	t.Helper()
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	tcp := conn.(*net.TCPConn)
	t.Cleanup(func() { _ = tcp.Close() })
	request := "POST " + httpjson.Path + " HTTP/1.1\r\nHost: " + addr + "\r\nPlug-RPC: 1\r\nContent-Type: application/json\r\nAuthorization: Bearer " + token +
		"\r\nContent-Length: " + strconv.Itoa(len(body)) + "\r\n\r\n"
	if _, err := tcp.Write(append([]byte(request), body...)); err != nil {
		t.Fatal(err)
	}
	return tcp
}

// waitDone waits until the server-side request context ended.
func waitDone(t *testing.T, ctx context.Context, what string) {
	t.Helper()
	select {
	case <-ctx.Done():
	case <-time.After(10 * time.Second):
		t.Fatalf("%s: the server's request context did not end", what)
	}
}

func (c *f6Cell) cancelledRPC(addr string, counter *byteCounter, point, token string, key publication.Key) map[string]any {
	t, h := c.t, c.h
	t.Helper()
	name := "D-rpc-" + point + "-reset"
	pause := newFramePause(t, func(info publication.FrameInfo) bool { return info.Route == owner.RouteRPC && hasKey(info.Keys, key) })
	if point == "staged" {
		h.hooks.set(pause.hook, nil, nil)
	} else {
		h.hooks.set(nil, pause.hook, nil)
	}
	defer h.hooks.clear()
	h.renew()
	before := h.owner.Fence().Stats()
	mark := c.recorder.Mark()
	body := []byte(`{"jsonrpc":"2.0","id":1,"method":"bead.ready","params":{"limit":50,"_meta":{"project":"` + project + `"}}}`)
	raw := f6RawRPC(t, addr, token, body)
	client := raw.LocalAddr().String()
	paused := pause.wait(t, name)
	// SO_LINGER 0: closing sends a reset instead of a FIN.
	if err := raw.SetLinger(0); err != nil {
		t.Fatal(err)
	}
	resetAt := time.Now().UTC()
	if err := raw.Close(); err != nil {
		t.Fatal(err)
	}
	waitDone(t, paused.ctx, name)
	contextEnded := time.Now().UTC()
	pause.open()
	kind := publication.EventAdmitRefused
	if point == "admitted" {
		kind = publication.EventWriteRefused
	}
	refusal := c.waitEvent(mark, name, fenceKind(kind, paused.info.Stream))
	if refusal.Error != "cancelled" {
		t.Errorf("%s: %s %+v, want cancelled", name, kind, refusal)
	}
	if point == "staged" && refusal.WaitNanos != 0 {
		t.Errorf("%s: the cancelled admission waited %v, want a refusal before any wait", name, time.Duration(refusal.WaitNanos))
	}
	events := c.recorder.Since(mark)
	if countWhere(events, fenceKind(publication.EventWriteBegin, paused.info.Stream)) != 0 {
		t.Errorf("%s: the cancelled frame began a write", name)
	}
	if point == "admitted" && countWhere(events, fenceKind(publication.EventAdmit, paused.info.Stream)) != 1 {
		t.Errorf("%s: the frame was not admitted before its caller went away", name)
	}
	after := c.waitOutstanding()
	if after.Refused <= before.Refused || after.Written != before.Written {
		t.Errorf("%s: fence counters before %+v after %+v, want one more refusal and no write", name, before, after)
	}
	socket := counter.closedStat(t, client)
	if !socket.Known || socket.Offered != 0 || socket.Written != 0 {
		t.Errorf("%s: the server handed %d bytes (%d written) to the reset connection, want none", name, socket.Offered, socket.Written)
	}
	return map[string]any{"case": name, "outcome": "cancelled", "point": point, "frame": paused.info, "resetAt": resetAt,
		"serverContextEnded": contextEnded, "event": refusal, "statsBefore": before, "statsAfter": after, "serverSocket": socket,
		"client": "raw TCP, SO_LINGER 0 reset"}
}

func (c *f6Cell) cancelledWatch(base string, counter *byteCounter) map[string]any {
	t, h := c.t, c.h
	t.Helper()
	const name = "D-watch-staged-close"
	token := h.issue(f6User("cancel-watch"))
	key := publication.CredentialKey(token)
	wc := newConn(t, base, c.calls)
	sub, stream := c.openWatch(wc, token, "f6-cancel-watch")
	pause := newFramePause(t, func(info publication.FrameInfo) bool { return info.Route == owner.RouteWatch && hasKey(info.Keys, key) })
	h.hooks.set(pause.hook, nil, nil)
	defer h.hooks.clear()
	mark := c.recorder.Mark()
	c.create(h.conn(c.calls), "cancelled watch", "f6 cancelled watch")
	paused := pause.wait(t, name)
	if paused.info.Stream != sub.ID {
		t.Fatalf("%s: the paused frame belongs to stream %s, want %s", name, paused.info.Stream, sub.ID)
	}
	// The stream's handler is blocked in the hook: nothing more is written
	// on its connection until the pause opens.
	atStage := counter.stat(stream.Connection)
	stream.close()
	waitDone(t, paused.ctx, name)
	pause.open()
	refusal := c.waitEvent(mark, name, fenceKind(publication.EventAdmitRefused, sub.ID))
	if refusal.Error != "cancelled" {
		t.Errorf("%s: admit_refused %+v, want cancelled", name, refusal)
	}
	end := c.waitEvent(mark, name+" end", func(event publication.Event) bool {
		return event.Source == owner.SourceOwner && event.Kind == owner.EventWatchEnd && event.Stream == sub.ID
	})
	if end.Error != "cancelled" {
		t.Errorf("%s: watch_end %+v, want cancelled", name, end)
	}
	if countWhere(c.recorder.Since(mark), fenceKind(publication.EventWriteBegin, sub.ID)) != 0 {
		t.Errorf("%s: the staged frame began a write after its stream closed", name)
	}
	final := counter.closedStat(t, stream.Connection)
	if !atStage.Known || final.Offered != atStage.Offered {
		t.Errorf("%s: the server handed %d more bytes to the closed stream", name, final.Offered-atStage.Offered)
	}
	after := c.waitOutstanding()
	unsubscribed := h.conn(c.calls).call(token, "f6-cancel-watch", "event.unsubscribe", map[string]any{"subscriptionId": sub.ID}, nil)
	return map[string]any{"case": name, "outcome": "cancelled", "frame": paused.info, "admitRefused": refusal, "watchEnd": end,
		"serverSocketAtStage": atStage, "serverSocketFinal": final, "statsAfter": after, "unsubscribe": unsubscribed.Body}
}

// ---- E. K2 deadlines ----

func (c *f6Cell) deadlines() {
	t, h := c.t, c.h
	t.Helper()
	cfg := h.owner.Fence().Config()
	token := h.issue(f6User("k2"))
	key := publication.CredentialKey(token)
	conn := h.conn(c.calls)
	params, meta := readyParams()
	mark := c.recorder.Mark()
	for i := 0; i < f6AdmissionSamples; i++ {
		if i%10 == 0 {
			h.renew()
		}
		call, _ := c.retry("E accepted read", func() wireCall { return conn.call(token, "f6-k2", "bead.ready", params, meta) })
		if call.Status != http.StatusOK || call.Reply.Error != nil {
			t.Fatalf("E: accepted read %d: %s", i, describe(call))
		}
	}
	var streams []string
	waits := map[string]int64{}
	deadline := time.Now().Add(10 * time.Second)
	for {
		streams, waits = streams[:0], map[string]int64{}
		ended := 0
		for _, event := range c.recorder.Since(mark) {
			if event.Source != publication.SourceFence || event.Route != owner.RouteRPC {
				continue
			}
			switch {
			case event.Kind == publication.EventAdmit && hasKey(event.Keys, key):
				streams = append(streams, event.Stream)
				waits[event.Stream] = event.WaitNanos
			case event.Kind == publication.EventWriteEnd && event.Error == "":
				if _, ok := waits[event.Stream]; ok {
					ended++
				}
			}
		}
		// Every frame of the credential counts, including the released
		// answers of retried reads: each was admitted and written.
		if (len(streams) >= f6AdmissionSamples && ended == len(streams)) || time.Now().After(deadline) {
			if len(streams) < f6AdmissionSamples || ended != len(streams) {
				t.Fatalf("E: %d admitted and %d written frames, want at least %d accepted frames", len(streams), ended, f6AdmissionSamples)
			}
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	values := make([]int64, 0, len(streams))
	for _, stream := range streams {
		values = append(values, waits[stream])
	}
	maxWait, p95 := nearestRank(values, 1), nearestRank(values, 0.95)
	if time.Duration(maxWait) > cfg.AdmissionBudget || time.Duration(p95) > cfg.AdmissionBudget {
		t.Errorf("E: accepted admission waits max %v p95 %v exceed the budget %v", time.Duration(maxWait), time.Duration(p95), cfg.AdmissionBudget)
	}
	c.deadline["acceptedAdmission"] = map[string]any{
		"samples": len(values), "budget": cfg.AdmissionBudget.String(), "max": time.Duration(maxWait).String(), "p95NearestRank": time.Duration(p95).String(),
		"waits": durations(values),
	}
	c.stopBudget["identity.stop"] = c.stopBudgetSelf()
	c.stopBudget["issuer-stop"] = c.stopBudgetIssuer()
	c.stopBudget["budget"] = cfg.PublicationBudget.String()
	c.stopBudget["slack"] = f6Slack.String()
}

// stopBudgetSelf holds the exclusive side across identity.stop: the stop's
// commit waits out the 250 ms publication budget and is refused before
// COMMIT, the caller gets the typed busy "stop deadline", and nothing is
// denied or published. A retry without the hold is stopped.
func (c *f6Cell) stopBudgetSelf() map[string]any {
	t, h := c.t, c.h
	t.Helper()
	fence := h.owner.Fence()
	budget := fence.Config().PublicationBudget
	token := h.issue(worker("f6-stop-budget"))
	key := publication.CredentialKey(token)
	conn := h.conn(c.calls)
	params, meta := map[string]any{"statusSecret": secret("f6-stop-budget")}, map[string]any{"idempotencyKey": idem("f6-stop-budget")}
	generation, _ := h.journalCheckpoint()
	denied := fence.Status().Denied
	h.renew()
	mark := c.recorder.Mark()
	hold := c.hold("f6.hold.stop-budget")
	// The initiating stop's answer is staged with no keys. Its stage means the
	// stop's commit already ended, so the hook releases the hold there and
	// the typed answer is admitted at once.
	h.hooks.set(func(_ context.Context, info publication.FrameInfo) {
		if info.Route == owner.RouteRPC && len(info.Keys) == 0 {
			hold.release()
		}
	}, nil, nil)
	start := time.Now()
	refused := conn.call(token, "f6-stop-budget", owner.StopMethod, params, meta)
	elapsed := time.Since(start)
	h.hooks.clear()
	releasedAt := hold.releasedAt()
	f6TypedRefusal(t, "E: identity.stop over the stop budget", refused, http.StatusOK, -32016, "busy", "stop deadline", true)
	events := c.recorder.Since(mark)
	var refusals []publication.Event
	refusedAt, abortedAt := -1, -1
	for i, event := range events {
		switch {
		case event.Source == publication.SourceFence && event.Kind == publication.EventCommitRefused && event.Method == owner.StopMethod:
			refusals = append(refusals, event)
			refusedAt = i
		case event.Source == publication.SourceFence && event.Kind == publication.EventAborted && event.Method == hold.method:
			abortedAt = i
		case event.Kind == publication.EventDenyInstalled && hasKey(event.Keys, key):
			t.Errorf("E: the refused stop installed a deny: %+v", event)
		}
	}
	if len(refusals) != 1 {
		t.Fatalf("E: want exactly one commit_refused for %s, got %+v", owner.StopMethod, refusals)
	}
	wait := time.Duration(refusals[0].WaitNanos)
	if refusals[0].Error != "deadline" || wait < budget || wait > budget+f6Slack {
		t.Errorf("E: commit_refused %+v, want deadline with a wait in [%v, %v]", refusals[0], budget, budget+f6Slack)
	}
	if abortedAt < refusedAt {
		t.Errorf("E: the hold was released (seq index %d) before the stop's commit was refused (%d)", abortedAt, refusedAt)
	}
	if _, stopped := fence.Denied(key); stopped || fence.Status().Denied != denied {
		t.Errorf("E: the refused stop left a local deny")
	}
	after, _ := h.journalCheckpoint()
	if after != generation {
		t.Errorf("E: the refused stop changed the journal generation %d -> %d", generation, after)
	}
	h.renew()
	still, _ := c.retry("E key still authenticates", func() wireCall {
		return conn.call(token, "f6-stop-budget", "bead.ready", map[string]any{"limit": 5}, map[string]any{"project": project})
	})
	if still.Status != http.StatusOK || still.Reply.Error != nil {
		t.Errorf("E: the key no longer authenticates after the refused stop: %s", describe(still))
	}
	h.renew()
	retry := conn.call(token, "f6-stop-budget", owner.StopMethod, params, meta)
	status := decodeResult[owner.StopStatus](t, retry)
	if status.Status != owner.StatusStopped || !status.Confirmed {
		t.Errorf("E: the retry without the hold = %+v, want stopped and confirmed", status)
	}
	if _, stopped := fence.Denied(key); !stopped {
		t.Errorf("E: the retried stop did not deny the key")
	}
	return map[string]any{"refusal": refused, "clientElapsed": elapsed.String(), "commitRefused": refusals[0], "wait": wait.String(),
		"holdReleasedAt": releasedAt, "journalGeneration": generation, "journalGenerationAfterRefusal": after,
		"keyAuthenticatesAfterRefusal": still.Status, "retry": status}
}

// stopBudgetIssuer is the same control for the trusted issuer-stop route,
// whose control answer is 503 {"error":"busy"}.
func (c *f6Cell) stopBudgetIssuer() map[string]any {
	t, h := c.t, c.h
	t.Helper()
	fence := h.owner.Fence()
	budget := fence.Config().PublicationBudget
	// A key of the notice issuer's own namespace, presented once so this
	// owner records its credential issuer at admission (an issuer may stop
	// only keys of its namespace; an unrecorded key fails closed).
	token := issueFrom(t, c.issued, worker("f6-issuer-budget"))
	key := publication.CredentialKey(token)
	h.renew()
	if presented := h.conn(c.calls).call(token, "f6-issuer-budget", "bead.ready", map[string]any{"limit": 1}, map[string]any{"project": project}); presented.Status == http.StatusUnauthorized {
		t.Errorf("E: the issuer-namespace key did not authenticate: %s", describe(presented))
	}
	notice := owner.IssuerNotice{Installation: installation, Notice: "f6-notice-" + nonce()[:8], Key: string(key), Lifetime: owner.LifetimeCredential}
	scope := "issuer:v1fence-issuer:" + notice.Notice
	generation, _ := h.journalCheckpoint()
	h.renew()
	mark := c.recorder.Mark()
	hold := c.hold("f6.hold.issuer-stop")
	start := time.Now()
	refused := h.issuerStop(c.calls, notice)
	elapsed := time.Since(start)
	hold.release()
	var answer map[string]string
	if refused.Status != http.StatusServiceUnavailable || json.Unmarshal([]byte(refused.Body), &answer) != nil || answer["error"] != "busy" {
		t.Errorf("E: issuer stop over the stop budget: %s", describe(refused))
	}
	var refusals []publication.Event
	for _, event := range c.recorder.Since(mark) {
		if event.Source == publication.SourceFence && event.Kind == publication.EventCommitRefused && event.Stream == scope {
			refusals = append(refusals, event)
		}
		if event.Kind == publication.EventDenyInstalled && hasKey(event.Keys, key) {
			t.Errorf("E: the refused issuer stop installed a deny: %+v", event)
		}
	}
	if len(refusals) != 1 {
		t.Fatalf("E: want exactly one commit_refused for the issuer stop %s, got %+v", scope, refusals)
	}
	wait := time.Duration(refusals[0].WaitNanos)
	if refusals[0].Error != "deadline" || refusals[0].Method != owner.StopMethod || wait < budget || wait > budget+f6Slack {
		t.Errorf("E: issuer commit_refused %+v, want deadline with a wait in [%v, %v]", refusals[0], budget, budget+f6Slack)
	}
	if _, stopped := fence.Denied(key); stopped {
		t.Errorf("E: the refused issuer stop left a local deny")
	}
	after, _ := h.journalCheckpoint()
	if after != generation {
		t.Errorf("E: the refused issuer stop changed the journal generation %d -> %d", generation, after)
	}
	h.renew()
	still, _ := c.retry("E issuer-targeted key still authenticates", func() wireCall {
		return h.conn(c.calls).call(token, "f6-issuer-budget", "bead.ready", map[string]any{"limit": 5}, map[string]any{"project": project})
	})
	if still.Status != http.StatusOK || still.Reply.Error != nil {
		t.Errorf("E: the issuer-targeted key no longer authenticates after the refused stop: %s", describe(still))
	}
	h.renew()
	retry := h.issuerStop(c.calls, notice)
	var status owner.StopStatus
	if retry.Status != http.StatusOK || json.Unmarshal([]byte(retry.Body), &status) != nil || status.Status != owner.StatusStopped || !status.Confirmed {
		t.Errorf("E: the issuer retry without the hold: %s", describe(retry))
	}
	return map[string]any{"refusal": refused, "clientElapsed": elapsed.String(), "commitRefused": refusals[0], "wait": wait.String(),
		"journalGeneration": generation, "journalGenerationAfterRefusal": after, "keyAuthenticatesAfterRefusal": still.Status, "retry": status}
}

// ---- F. Local deny distinct from floor confirmation ----

func (c *f6Cell) denyVersusFloor() {
	t, h := c.t, c.h
	t.Helper()
	fence := h.owner.Fence()
	token := h.issue(f6User("floor"))
	key := publication.CredentialKey(token)
	statusSecret := secret("f6-floor")
	sub := c.subscribe(h.conn(c.calls), token, "f6-floor", "")
	generation, _ := h.journalCheckpoint()
	h.renew()
	c.floor.pause(t)
	mark := c.recorder.Mark()
	start := time.Now()
	pending := h.conn(c.calls).goCall(token, "f6-floor", owner.StopMethod, map[string]any{"statusSecret": statusSecret}, map[string]any{"idempotencyKey": idem("f6-floor")})
	deny := c.waitEvent(mark, "F: deny_installed", func(event publication.Event) bool {
		return event.Kind == publication.EventDenyInstalled && len(event.Keys) == 1 && event.Keys[0] == key
	})
	denySeen := time.Since(start)
	// While the stop's response is outstanding, every route denies the key.
	check := h.conn(c.calls)
	ready := check.call(token, "f6-floor", "bead.ready", map[string]any{"limit": 5}, map[string]any{"project": project})
	create := check.call(token, "f6-floor", "bead.create", map[string]any{"type": "issue", "fields": map[string]any{"title": "f6 after deny"}},
		map[string]any{"project": project, "idempotencyKey": idem("f6-floor-create")})
	subscribe := check.call(token, "f6-floor", "event.subscribe", map[string]any{"filter": map[string]any{}}, nil)
	fresh := h.conn(c.calls).stream(token, sub.ID)
	checksDone := time.Since(start)
	var response asyncCall
	outstanding := true
	select {
	case response = <-pending:
		outstanding = false
	default:
	}
	if !outstanding {
		t.Errorf("F: the stop response arrived (%v) before the denial checks ended (%v)", time.Since(start), checksDone)
	}
	refusedCall(t, ready, http.StatusUnauthorized, "unauthenticated")
	refusedCall(t, create, http.StatusUnauthorized, "unauthenticated")
	refusedCall(t, subscribe, http.StatusUnauthorized, "unauthenticated")
	if fresh.Status != http.StatusUnauthorized {
		t.Errorf("F: a fresh watch stream of the denied key: HTTP %d", fresh.Status)
	}
	var answered wireCall
	if outstanding {
		answered = await(t, pending)
	} else {
		if response.err != nil {
			t.Fatalf("F: stop: %v", response.err)
		}
		answered = response.call
	}
	elapsed := time.Since(start)
	pendingStatus := decodeResult[owner.StopStatus](t, answered)
	if pendingStatus.Status != owner.StatusFloorPending || pendingStatus.Confirmed {
		t.Fatalf("F: the stop with the registry paused = %+v, want %s", pendingStatus, owner.StatusFloorPending)
	}
	pendingGeneration, _ := h.journalCheckpoint()
	if pendingGeneration != generation+1 {
		t.Errorf("F: the pending stop made %d journal publications, want one", pendingGeneration-generation)
	}
	events := c.recorder.Since(mark)
	index := func(match func(publication.Event) bool) int {
		for i, event := range events {
			if match(event) {
				return i
			}
		}
		return -1
	}
	dispatchAt := index(func(event publication.Event) bool {
		return event.Source == owner.SourceOwner && event.Kind == owner.EventDispatch && event.Method == owner.StopMethod && hasKey(event.Keys, key)
	})
	denyAt := index(func(event publication.Event) bool { return event.Seq == deny.Seq })
	beginAt := -1
	for i := dispatchAt + 1; dispatchAt >= 0 && i < denyAt; i++ {
		if events[i].Source == publication.SourceFence && events[i].Kind == publication.EventCommitBegin && events[i].Method == owner.StopMethod {
			beginAt = i
		}
	}
	if dispatchAt < 0 || beginAt < 0 || denyAt < 0 {
		t.Fatalf("F: dispatch %d, commit_begin %d, deny_installed %d not found in order", dispatchAt, beginAt, denyAt)
	}
	localDeny := deny.At.Sub(events[dispatchAt].At)
	commitWait := time.Duration(events[beginAt].WaitNanos)
	if commitWait > fence.Config().PublicationBudget {
		t.Errorf("F: the stop's commit_begin waited %v, want at most %v", commitWait, fence.Config().PublicationBudget)
	}
	if localDeny > f6LocalDenyBudget && !f6RaceDetector {
		t.Errorf("F: local deny took %v (commit_begin wait %v), want at most %v", localDeny, commitWait, f6LocalDenyBudget)
	}

	// Resume the registry; the status route confirms the stop exactly once.
	h.renew()
	c.floor.resume(t)
	var confirmed owner.StopStatus
	var polls int
	pollEnd := time.Now().Add(20 * time.Second)
	for {
		polls++
		status := h.statusBySecret(h.conn(c.calls), statusSecret)
		if status.Status == http.StatusOK && json.Unmarshal([]byte(status.Body), &confirmed) == nil && confirmed.Status == owner.StatusStopped {
			break
		}
		if time.Now().After(pollEnd) {
			t.Fatalf("F: the stop was not confirmed after the registry resumed: %s", describe(status))
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !confirmed.Confirmed || confirmed.StopID != pendingStatus.StopID {
		t.Errorf("F: confirmed status %+v for stop %s", confirmed, pendingStatus.StopID)
	}
	// The floor append ordering is read from the whole trace after the
	// confirmation: wherever the sender runs, its first append for this
	// stop is traced when that call ends.
	all := c.recorder.Since(mark)
	var confirms []publication.Event
	var firstAppend, successful publication.Event
	appendAt := -1
	for i, event := range all {
		if event.Source == publication.SourceFence && event.Kind == publication.EventCommitted && event.Method == "owner.confirm" && event.Stream == pendingStatus.StopID {
			confirms = append(confirms, event)
		}
		if event.Source == publication.SourceFloor && event.Kind == "append" && event.Term == pendingStatus.Term && event.Sequence == pendingStatus.Sequence {
			if appendAt < 0 {
				appendAt, firstAppend = i, event
			}
			if event.Error == "" {
				successful = event
			}
		}
	}
	// events is a prefix of all (both start at mark), so denyAt indexes both.
	if appendAt <= denyAt {
		t.Errorf("F: the first floor append (index %d) does not follow deny_installed (index %d)", appendAt, denyAt)
	}
	appendStartAfterDeny := firstAppend.At.Add(-time.Duration(firstAppend.WaitNanos)).Sub(deny.At)
	if appendAt >= 0 && appendStartAfterDeny < -5*time.Millisecond {
		t.Errorf("F: the floor append started %v before deny_installed", -appendStartAfterDeny)
	}
	if successful.Seq == 0 {
		t.Errorf("F: no successful floor append was traced for the confirmed stop")
	}
	if n := countWhere(all[:denyAt], func(event publication.Event) bool { return event.Source == publication.SourceFloor }); n != 0 {
		t.Errorf("F: %d floor calls ended before the local deny was installed; the deny must not wait for the floor", n)
	}
	if len(confirms) != 1 {
		t.Fatalf("F: want exactly one owner.confirm commit for %s, got %d", pendingStatus.StopID, len(confirms))
	}
	confirmedGeneration, _ := h.journalCheckpoint()
	if confirmedGeneration != pendingGeneration+1 {
		t.Errorf("F: confirmation made %d journal publications, want exactly one", confirmedGeneration-pendingGeneration)
	}
	floorLatency := confirms[0].At.Sub(deny.At)
	c.denyFloor["localDeny"] = map[string]any{
		"definition": "owner dispatch of identity.stop to the fence's deny_installed, with the stop's commit_begin wait; measured with the registry SIGSTOPped",
		"dispatch":   events[dispatchAt], "commitBegin": events[beginAt], "denyInstalled": deny,
		"localDeny": localDeny.String(), "commitBeginWait": commitWait.String(), "budget": f6LocalDenyBudget.String(),
		"localDenyBoundAsserted": !f6RaceDetector, "raceDetector": f6RaceDetector,
		"denyObservedAfter": denySeen.String(), "denyPrecedesFloorAppend": appendAt > denyAt, "firstAppendStartAfterDeny": appendStartAfterDeny.String(),
		"floorEventsBeforeDeny": countWhere(all[:denyAt], func(event publication.Event) bool { return event.Source == publication.SourceFloor }),
	}
	c.denyFloor["whileOutstanding"] = map[string]any{
		"responseOutstanding": outstanding, "checksEndedAfter": checksDone.String(),
		"bead.ready": ready, "bead.create": create, "event.subscribe": subscribe, "watchStreamStatus": fresh.Status,
	}
	c.denyFloor["response"] = map[string]any{"status": pendingStatus, "clientElapsed": elapsed.String(), "floorTimeout": f6FloorTimeout.String(),
		"journalGeneration": generation, "pendingGeneration": pendingGeneration}
	c.denyFloor["floorConfirmation"] = map[string]any{
		"definition":  "deny_installed to the owner.confirm commit of the same stop, after the registry resumed; recorded apart from the local deny",
		"latency":     floorLatency.String(),
		"firstAppend": firstAppend, "firstAppendWait": time.Duration(firstAppend.WaitNanos).String(),
		"successfulAppend": successful, "successfulAppendWait": time.Duration(successful.WaitNanos).String(),
		"confirmCommit": confirms[0], "confirmed": confirmed, "statusPolls": polls, "confirmedGeneration": confirmedGeneration,
	}
}

// ---- G. Read during a paused preparation (with I) ----

func (c *f6Cell) pausedPreparation() {
	t, h := c.t, c.h
	t.Helper()
	conn := h.conn(c.calls)
	target := createdBead(t, c.create(conn, "g target", "f6 g target v0"))
	// event.list from an empty cursor stops at the ontology changeset
	// (revision 1) with a continuation cursor; every later list of the
	// target continues from it.
	first, initial, _, base := c.targetEvents(conn, target, "")
	if initial != 0 || base == "" {
		t.Fatalf("G: the first event.list page: %s", describe(first))
	}
	var cases, inconclusive []map[string]any
	for i, level := range []string{"pipeline", "driver"} {
		for attempt := 1; ; attempt++ {
			record, expired := c.pausedCase(i, level, target, base, attempt)
			if !expired {
				cases = append(cases, record)
				break
			}
			inconclusive = append(inconclusive, record)
			if attempt == 3 {
				t.Fatalf("G: the writer's own write budget ran out during every pause at the %s level", level)
			}
		}
	}
	c.paused["target"] = target
	c.paused["eventList"] = "the target's events from the continuation cursor after the ontology changeset (revision 1); during each pause, the page from the committed head taken just before the write"
	c.paused["cases"] = cases
	c.paused["inconclusive"] = inconclusive
}

// targetEvents lists the durable events of one bead through event.list from
// the cursor after ("" for the start) and returns the call, the event count,
// the titles of their images and the page's continuation cursor.
func (c *f6Cell) targetEvents(conn *conn, target, after string) (wireCall, int, []string, string) {
	c.t.Helper()
	call, _ := c.retry("event.list "+target, func() wireCall { return c.listTarget(conn, target, after) })
	count, titles, cursor, ok := targetPage(call)
	if !ok {
		c.t.Fatalf("event.list for %s: %s", target, describe(call))
	}
	return call, count, titles, cursor
}

// listTarget is one event.list call for the target bead's resource.
func (c *f6Cell) listTarget(conn *conn, target, after string) wireCall {
	params := map[string]any{"filter": map[string]any{"resources": []string{"bead/" + target}}, "limit": 100}
	if after != "" {
		params["after"] = after
	}
	return conn.call(c.reader, "reader", owner.EventListMethod, params, nil)
}

// targetPage decodes an event.list page: its event count, the titles of the
// events' images and its continuation cursor.
func targetPage(call wireCall) (int, []string, string, bool) {
	var page struct {
		Events []json.RawMessage `json:"events"`
		Cursor string            `json:"cursor"`
	}
	if call.Status != http.StatusOK || call.Reply.Error != nil || json.Unmarshal(call.Reply.Result, &page) != nil {
		return 0, nil, "", false
	}
	return len(page.Events), f6Titles(call.Reply.Result), page.Cursor, true
}

// pausedCase runs one paused preparation. It reports expired (and records
// the attempt as inconclusive) when the writer's own write budget (2 s for
// preparation through COMMIT, pipeline/apply.go) ran out during the pause on a
// loaded host: the owner's CheckCommit, which the TEST-ONLY commit gate runs,
// then refused the writer's commit before COMMIT as a deadline, answered as
// the owner answers it in production: a retryable busy, nothing committed.
func (c *f6Cell) pausedCase(i int, level, target, base string, attempt int) (map[string]any, bool) {
	t, h := c.t, c.h
	t.Helper()
	label := fmt.Sprintf("G%d-%s", i+1, level)
	if attempt > 1 {
		label = fmt.Sprintf("%s-attempt%d", label, attempt)
	}
	oldTitle, newTitle := fmt.Sprintf("f6 g target v%d", i), fmt.Sprintf("f6 g target v%d", i+1)
	h.renew()
	// head is the target's continuation cursor at the committed head just
	// before the write: a page from it has no event until the write commits.
	_, eventsBefore, _, head := c.targetEvents(h.conn(c.calls), target, base)
	if eventsBefore != i+1 || head == "" {
		t.Errorf("%s: event.list shows %d events of the target before the update, want %d", label, eventsBefore, i+1)
	}
	var (
		plan        *commitPlan
		update      <-chan asyncCall
		pausedCall  commitCall
		startMarker string
		xidStart    uint64
	)
	for try := 1; ; try++ {
		plan = c.gate.arm(t, &commitPlan{key: c.creatorKey, method: "bead.update", pauseAt: level})
		h.renew()
		switch c.e.name {
		case "sqlite":
			startMarker = c.marker(label + "-writer-start")
			c.locks.mark(startMarker)
		case "postgres":
			xidStart = h.probe.xidMark(t)
		}
		update = h.conn(c.calls).goCall(c.creator, "creator", "bead.update", map[string]any{"id": map[string]any{"id": target}, "fields": map[string]any{"title": newTitle}},
			map[string]any{"project": project, "idempotencyKey": idem("f6-" + label), "return": "full"})
		call, answered := plan.waitOrAnswer(t, label, update)
		if answered == nil {
			pausedCall = call
			break
		}
		// A writer refused before any commit callback (authz_unavailable)
		// is retried with the same idempotency key on a fresh plan.
		_, calls := plan.record()
		if answered.err == nil && authzUnavailable(answered.call) && len(calls) == 0 && try < f6MaxAttempts {
			c.noteRetry(label+" writer", try, answered.call)
			continue
		}
		t.Fatalf("%s: the writer answered without pausing (callbacks %+v): %s %v", label, calls, describe(answered.call), answered.err)
	}
	if pausedCall.Level != level {
		t.Fatalf("%s: paused at %s (%s), want the %s-level call", label, pausedCall.Level, pausedCall.Caller, level)
	}
	// What the paused writer holds. Nothing renews the lease here: at the
	// driver level on SQLite the writer holds the publication gate.
	held := map[string]any{"call": pausedCall}
	switch c.e.name {
	case "sqlite":
		pauseMarker := c.marker(label + "-paused")
		c.locks.mark(pauseMarker)
		opens := c.locks.count(startMarker, pauseMarker)
		writerHeld, code := sqliteWriterHeld(t, c.e.dsn)
		held["writerLockOpensBeforePause"], held["writeLockHeldByAnotherConnection"], held["writerProbe"] = opens, writerHeld, code
		switch level {
		case "pipeline":
			if opens.Head < 1 || opens.Publication != 0 || writerHeld {
				t.Errorf("%s: want the head lock held without the publication gate or BEGIN IMMEDIATE, got opens %+v write lock held %v", label, opens, writerHeld)
			}
		case "driver":
			if opens.Head < 1 || opens.Publication < 1 || !writerHeld {
				t.Errorf("%s: want the publication gate and BEGIN IMMEDIATE held, got opens %+v write lock held %v", label, opens, writerHeld)
			}
		}
	case "postgres":
		// At both levels the paused writer holds its locks and Head: one of
		// its transaction IDs is in progress and is the meta row's head
		// locker (Head is SELECT ... FOR UPDATE of that row).
		xidPaused := h.probe.xidMark(t)
		statuses := c.xidStatuses(xidStart, xidPaused)
		inProgress := 0
		for _, status := range statuses {
			if status.Status == "in progress" {
				inProgress++
			}
		}
		locker := headLocker(t, h.probe)
		held["writerTransactionIds"], held["headLocker"], held["headHeldByAnInProgressWriterTransaction"] = statuses, locker, holdsHead(statuses, locker)
		if inProgress == 0 {
			t.Errorf("%s: no transaction ID of the paused writer is in progress: %+v", label, statuses)
		}
		if !holdsHead(statuses, locker) {
			t.Errorf("%s: Head (the meta row's lock, xmax %d) is not held by an in-progress transaction of the paused writer: %+v", label, locker, statuses)
		}
	}
	// Reads on another connection while the writer is paused.
	rc := h.conn(c.calls)
	get, getCall := c.measureRPC(label+"-bead.get", c.readerKey, func() wireCall {
		return rc.call(c.reader, "reader", "bead.get", map[string]any{"id": map[string]any{"id": target}}, nil)
	})
	params, meta := readyParams()
	ready, readyCall := c.measureRPC(label+"-bead.ready", c.readerKey, func() wireCall {
		return rc.call(c.reader, "reader", "bead.ready", params, meta)
	})
	list, listCall := c.measureRPC(label+"-event.list", c.readerKey, func() wireCall { return c.listTarget(rc, target, head) })
	listCount, listTitles, _, listOK := targetPage(listCall)
	for name, call := range map[string]wireCall{"bead.get": getCall, "bead.ready": readyCall} {
		titles := f6Titles(call.Reply.Result)
		if call.Status != http.StatusOK || call.Reply.Error != nil || !f6Contains(titles, oldTitle) || f6Contains(titles, newTitle) {
			t.Errorf("%s: %s during the pause shows %v, want the committed %q only: %s", label, name, titles, oldTitle, describe(call))
		}
	}
	if !listOK || listCount != 0 || f6Contains(listTitles, newTitle) {
		t.Errorf("%s: event.list from the committed head during the pause shows %d events (titles %v), want none: %s", label, listCount, listTitles, describe(listCall))
	}
	select {
	case got := <-update:
		t.Fatalf("%s: the paused writer answered during the pause: %+v", label, got)
	default:
	}
	plan.open()
	written := await(t, update)
	request, calls := plan.record()
	record := map[string]any{
		"case": label, "level": level, "writerRequest": request, "callbacks": calls, "held": held,
		"committedTitle": oldTitle, "writtenTitle": newTitle, "eventsBefore": eventsBefore, "eventsDuringPause": listCount,
		"reads": []egressRecord{get, ready, list}, "writer": written,
	}
	if written.Status == http.StatusOK && written.Reply.code() == "busy" && written.Reply.Error.Data.Retryable {
		for _, event := range c.recorder.Events() {
			if event.Source == publication.SourceFence && event.Kind == publication.EventCommitRefused && event.Stream == request && event.Error == "deadline" {
				record["inconclusive"] = "the writer's own write budget ran out during the pause; the owner's CheckCommit (run by the TEST-ONLY commit gate) refused its commit before COMMIT as a deadline, " +
					"answered as production answers it: a retryable busy, nothing committed"
				record["commitRefused"] = event
				return record, true
			}
		}
	}
	if written.Status != http.StatusOK || written.Reply.Error != nil || !f6Contains(f6Titles(written.Reply.Result), newTitle) {
		t.Fatalf("%s: the released writer: %s", label, describe(written))
	}
	h.renew()
	rereader := h.conn(c.calls)
	reread, _ := c.retry(label+" re-read", func() wireCall {
		return rereader.call(c.reader, "reader", "bead.get", map[string]any{"id": map[string]any{"id": target}}, nil)
	})
	if titles := f6Titles(reread.Reply.Result); !f6Contains(titles, newTitle) {
		t.Errorf("%s: the re-read after the commit shows %v, want %q", label, titles, newTitle)
	}
	_, eventsAfter, _, _ := c.targetEvents(rereader, target, base)
	if eventsAfter != eventsBefore+1 {
		t.Errorf("%s: event.list after the commit has %d events, want %d", label, eventsAfter, eventsBefore+1)
	}
	_, newEvents, newTitles, _ := c.targetEvents(rereader, target, head)
	if newEvents != 1 || !f6Contains(newTitles, newTitle) {
		t.Errorf("%s: event.list from the pre-write head after the commit shows %d events (titles %v), want the one update to %q", label, newEvents, newTitles, newTitle)
	}
	for _, call := range calls {
		if call.Request != request || call.CheckCommit != "" {
			t.Errorf("%s: pre-COMMIT callback %+v, want the writer's request %s admitted by the owner fence", label, call, request)
		}
	}
	record["eventsAfter"], record["eventsFromHeadAfter"], record["reread"] = eventsAfter, newEvents, f6Titles(reread.Reply.Result)
	return record, false
}

// xidStatuses returns pg_xact_status of every transaction ID in [from, to)
// without waiting for running ones (TEST-ONLY).
func (c *f6Cell) xidStatuses(from, to uint64) []xidOutcome {
	c.t.Helper()
	return probeXIDStatuses(c.t, c.h.probe, from, to)
}

// ---- H. Indeterminate ordinary commit ----

// indeterminate is block H. An ordinary commit whose result reports an
// unresolved indeterminate outcome latches admission at once, and the owner
// then resolves it on its own context: it drains the store's Head and
// reopens admission over the durable stops.
//
//	H1 the latched window, observed while the owner's resolution is held
//	   (TEST-ONLY Hooks.Resolving): new RPC, new watch, a frame staged before
//	   the latch and /healthz refuse with the typed latched result; released,
//	   the resolution reopens admission without Owner.Recover, the caller
//	   gets the typed unknown outcome with the retry hint, and a retry with
//	   the same key commits once;
//	H2 a resolution that cannot decide (another writer holds Head past its
//	   budget) stays latched until Owner.Recover;
//	H3 (PostgreSQL) a caller that ends its request while its COMMIT is in
//	   flight (held by the TEST-ONLY pgProxy) leaves no lasting latch, by a
//	   reset connection and by a _meta.deadlineMs that passes.
func (c *f6Cell) indeterminate() {
	c.indeterminateLatchedWindow()
	c.indeterminateUndecided()
	if c.e.name == "postgres" {
		c.callerEndsDuringCommit("reset")
		c.callerEndsDuringCommit("deadline")
	}
}

// resolutionHold is block H's TEST-ONLY owner Hooks.Resolving: it holds the
// first resolution after it is installed until the test opens it (cleanup
// opens it too, so a failure never leaves a handler blocked).
type resolutionHold struct {
	reached chan resolutionStart
	release chan struct{}
	once    sync.Once
	fired   atomic.Bool
}

// resolutionStart is the request a held resolution belongs to.
type resolutionStart struct {
	Request    string `json:"request"`
	Connection string `json:"connection"`
}

func (r *resolutionHold) open() { r.once.Do(func() { close(r.release) }) }

func (c *f6Cell) holdResolution() *resolutionHold {
	r := &resolutionHold{reached: make(chan resolutionStart, 1), release: make(chan struct{})}
	c.t.Cleanup(r.open)
	c.h.hooks.setResolving(func(ctx context.Context) {
		if !r.fired.CompareAndSwap(false, true) {
			return
		}
		r.reached <- resolutionStart{Request: publication.RequestFrom(ctx), Connection: publication.ConnectionFrom(ctx)}
		<-r.release
	})
	return r
}

// indeterminateFault is the engine's indeterminate commit fault for one
// credential's bead.create: the SIMULATED SQLite fault, or on PostgreSQL a
// commit plan that arms the REAL pgProxy COMMIT cut from the writer's
// driver-level pre-COMMIT callback.
type indeterminateFault struct {
	sqlite   *simulatedCommitFault
	plan     *commitPlan
	baseline int
}

func (c *f6Cell) armIndeterminate(key publication.Key) *indeterminateFault {
	if c.e.name == "sqlite" {
		return &indeterminateFault{sqlite: c.h.store.armSimulatedIndeterminateCommit(c.t, matchKeyMethod(key, "bead.create"))}
	}
	return &indeterminateFault{baseline: len(c.proxy.faultLog())}
}

// attempt arms what one attempt needs (PostgreSQL: a fresh commit plan).
func (f *indeterminateFault) attempt(c *f6Cell, key publication.Key) {
	if f.sqlite == nil {
		f.plan = c.gate.arm(c.t, &commitPlan{key: key, method: "bead.create", atDriver: c.proxy.armCommitCut})
	}
}

// unspent reports whether no commit of the attempt reached the fault.
func (f *indeterminateFault) unspent() bool {
	if f.sqlite != nil {
		return f.sqlite.boundRequest() == "" && len(f.sqlite.fired()) == 0
	}
	_, calls := f.plan.record()
	return len(calls) == 0
}

// check requires that the fault fired exactly once for request and records
// its evidence.
func (f *indeterminateFault) check(c *f6Cell, label, request string, record map[string]any) {
	t := c.t
	if f.sqlite != nil {
		fired := f.sqlite.fired()
		if len(fired) != 1 || fired[0].Outcome != simulatedReportedUnknown || fired[0].Request != request {
			t.Errorf("%s: simulated commit records %+v, want one reported-unknown commit of request %s", label, fired, request)
		}
		record["fault"] = simulatedCommitLabel
		record["simulatedCommits"], record["wrappedTransactions"] = fired, f.sqlite.wrapped()
		return
	}
	faults := c.proxy.faultLog()[f.baseline:]
	bound, calls := f.plan.record()
	armedAtDriver := false
	for _, call := range calls {
		if call.DriverHook && call.Level == "driver" && strings.Contains(call.Caller, "/internal/storage/postgres.") {
			armedAtDriver = true
		}
	}
	if len(faults) != 1 || faults[0].Mode != proxyCommitCut || c.proxy.armed() || !armedAtDriver || bound != request {
		t.Errorf("%s: want one COMMIT cut armed at the writer's driver-level callback, got faults %+v callbacks %+v (request %s)", label, faults, calls, bound)
	}
	record["fault"] = "REAL engine fault: TEST-ONLY pgProxy COMMIT cut armed from the writer's driver-level pre-COMMIT callback"
	record["proxyFaults"], record["callbacks"] = faults, calls
}

// spentOnce requires that the retry did not fire the fault again.
func (f *indeterminateFault) spentOnce(c *f6Cell, label string, retryMark uint64) {
	if f.sqlite != nil {
		if countKind(c.recorder.Since(retryMark), storeFaultInjected) != 0 || len(f.sqlite.fired()) != 1 {
			c.t.Errorf("%s: the spent simulated fault fired again", label)
		}
		return
	}
	if len(c.proxy.faultLog()) != f.baseline+1 {
		c.t.Errorf("%s: the retry was faulted too: %+v", label, c.proxy.faultLog())
	}
}

// faultedCreate sends the faulted bead.create with key until the owner's
// resolution of its unknown outcome is held, and returns the pending call,
// the held resolution and the recorder mark of that attempt. A create
// refused before any commit (authz_unavailable) is sent again with the same
// key while the fault is unspent.
func (c *f6Cell) faultedCreate(label string, fault *indeterminateFault, faultKey publication.Key, token, key, title string, hold *resolutionHold) (<-chan asyncCall, resolutionStart, uint64) {
	t, h := c.t, c.h
	t.Helper()
	for attempt := 1; ; attempt++ {
		fault.attempt(c, faultKey)
		h.renew()
		mark := c.recorder.Mark()
		pending := h.conn(c.calls).goCall(token, label, "bead.create", map[string]any{"type": "issue", "fields": map[string]any{"title": title}},
			map[string]any{"project": project, "idempotencyKey": key, "return": "full"})
		select {
		case held := <-hold.reached:
			return pending, held, mark
		case got := <-pending:
			if got.err == nil && authzUnavailable(got.call) && fault.unspent() && attempt < f6MaxAttempts {
				c.noteRetry(label, attempt, got.call)
				continue
			}
			t.Fatalf("%s: the faulted create answered before the owner's resolution was held: %s %v", label, describe(got.call), got.err)
		case <-time.After(60 * time.Second):
			t.Fatalf("%s: the owner's resolution was never held", label)
		}
	}
}

// retryOnce retries the faulted create with the same key after admission
// reopened and requires that the store holds exactly one commit of it.
func (c *f6Cell) retryOnce(label string, fault *indeterminateFault, direct driver.Store, by model.PrincipalRef, token, key, title string, before readback, record map[string]any) {
	t, h := c.t, c.h
	t.Helper()
	h.renew()
	retryMark := c.recorder.Mark()
	retry, attempts := c.retry(label+" retry", func() wireCall {
		return beadCreate(h.conn(c.calls), token, label, title, key)
	})
	bead := createdBead(t, retry)
	// Only a retry that was itself retried may replay its own first commit;
	// the direct readback below proves exactly one commit either way.
	if retry.Reply.Meta.Replayed && attempts == 1 {
		t.Errorf("%s: the retry replayed a receipt: %s", label, describe(retry))
	}
	afterRetry := directReadback(t, direct, by, "bead.create", key)
	exists := directBeadExists(t, direct, bead)
	if !afterRetry.Receipt || afterRetry.Head != before.Head+1 || !exists {
		t.Errorf("%s: the retry did not commit exactly once: before %+v after %+v bead %v", label, before, afterRetry, exists)
	}
	if fault != nil {
		fault.spentOnce(c, label, retryMark)
	}
	record["retry"], record["bead"], record["readbackAfterRetry"], record["retryBeadExists"] = retry, bead, afterRetry, exists
}

// indeterminateLatchedWindow is H1.
func (c *f6Cell) indeterminateLatchedWindow() {
	t, h := c.t, c.h
	t.Helper()
	const label = "H"
	by := worker("f6-indeterminate")
	token := h.issue(by)
	faultKey := publication.CredentialKey(token)
	key := idem("f6-indeterminate")
	direct := directStore(t, h.e)
	before := directReadback(t, direct, by, "bead.create", key)
	if before.Receipt {
		t.Fatal("H: a receipt exists before the call")
	}
	latchToken := h.issue(f6User("latch"))
	latchKey := publication.CredentialKey(latchToken)
	other := h.issue(f6User("latch-other"))
	sub := c.subscribe(h.conn(c.calls), latchToken, "f6-latch", "")

	// A frame staged before the latch, held at Staged.
	pause := newFramePause(t, func(info publication.FrameInfo) bool {
		return info.Route == owner.RouteRPC && hasKey(info.Keys, latchKey)
	})
	h.hooks.set(pause.hook, nil, nil)
	defer h.hooks.clear()
	h.renew()
	params, meta := readyParams()
	pendingRead := h.conn(c.calls).goCall(latchToken, "f6-latch", "bead.ready", params, meta)
	staged := pause.wait(t, "H: frame staged before the latch")

	// The owner's resolution of the unknown outcome is held after the latch.
	hold := c.holdResolution()
	defer h.hooks.setResolving(nil)
	fault := c.armIndeterminate(faultKey)
	pending, held, mark := c.faultedCreate("f6-indeterminate", fault, faultKey, token, key, "f6 indeterminate", hold)
	latched := latchedRequest(t, h, c.recorder, mark, key)
	if held.Request != latched.Stream {
		t.Errorf("H: the held resolution belongs to request %s, want the latched request %s", held.Request, latched.Stream)
	}
	events := c.recorder.Since(mark)
	latchAt, ownerAt := -1, -1
	for i, event := range events {
		switch {
		case event.Source == publication.SourceFence && event.Kind == publication.EventLatched && latchAt < 0:
			latchAt = i
		case event.Source == owner.SourceOwner && event.Kind == owner.EventIndeterminateLatched:
			ownerAt = i
		}
	}
	if latchAt < 0 || ownerAt < latchAt || events[latchAt].Error != "ordinary commit outcome unknown: bead.create" {
		t.Fatalf("H: the fence latch (index %d) must precede indeterminate_latched (index %d) with the commit's method", latchAt, ownerAt)
	}
	select {
	case got := <-pending:
		t.Fatalf("H: the faulted create answered while the owner's resolution was held: %s %v", describe(got.call), got.err)
	default:
	}

	// While latched: new RPC, new watch stream, the held frame and health.
	newRPC := h.conn(c.calls).call(other, "f6-latch-other", "bead.ready", params, meta)
	f6TypedRefusal(t, "H: a new RPC while latched", newRPC, http.StatusServiceUnavailable, -32021, "lease_not_held", f6LatchedHint, true)
	stream := h.conn(c.calls).stream(latchToken, sub.ID)
	streamRaw := streamBody(t, stream)
	var streamReply rpcReply
	if stream.Status != http.StatusServiceUnavailable || json.Unmarshal(streamRaw, &streamReply) != nil || streamReply.code() != "lease_not_held" ||
		streamReply.Error.Data.Hint != f6LatchedHint || len(streamReply.Result) != 0 {
		t.Errorf("H: a new watch stream while latched: HTTP %d %s", stream.Status, streamRaw)
	}
	health := readF6Health(t, h.conn(nil))
	if !health.Latched || health.Serving {
		t.Errorf("H: /healthz while latched = %+v", health)
	}
	pause.open()
	heldCall := await(t, pendingRead)
	f6TypedRefusal(t, "H: a frame staged before the latch", heldCall, http.StatusServiceUnavailable, -32021, "lease_not_held", f6LatchedHint, true)
	heldRefusal := c.waitEvent(mark, "H: admit_refused latched", fenceKind(publication.EventAdmitRefused, staged.info.Stream))
	if heldRefusal.Error != "latched" {
		t.Errorf("H: the frame staged before the latch: %+v, want admit_refused latched", heldRefusal)
	}
	refusedNew := map[string]int{}
	for _, event := range c.recorder.Since(mark) {
		if event.Source == owner.SourceOwner && event.Kind == owner.EventRefusedNew && event.Error == "latched" {
			refusedNew[event.Route]++
		}
	}
	if refusedNew[owner.RouteRPC] < 1 || refusedNew[owner.RouteWatch] < 1 {
		t.Errorf("H: dispatch_refused latched events by route = %v, want rpc and watch", refusedNew)
	}
	if resolved := countWhere(c.recorder.Since(mark), func(event publication.Event) bool {
		return event.Source == owner.SourceOwner && event.Kind == owner.EventIndeterminateResolved
	}); resolved != 0 {
		t.Errorf("H: %d resolutions traced while the resolution was held", resolved)
	}
	afterFault := directReadback(t, direct, by, "bead.create", key)
	if afterFault != before {
		t.Errorf("H: the faulted create published: before %+v after %+v", before, afterFault)
	}

	// Released, the owner's resolution drains the store's Head and reopens
	// admission (no Owner.Recover); then the caller gets the typed unknown
	// outcome with the retry hint, and none of the buffered result.
	hold.open()
	faulted := await(t, pending)
	unknownOutcome(t, faulted, key, unknownRetryHint)
	if faulted.Header.Get("X-Content-Type-Options") != "" || strings.Contains(faulted.Body, `"results"`) {
		t.Errorf("H: part of the buffered response reached the socket: %s", describe(faulted))
	}
	_, resolved := resolvedRequest(t, c.recorder, mark, key, owner.OrdinaryResolved)
	reopened := readF6Health(t, h.conn(nil))
	if !reopened.Serving || reopened.Latched || !h.owner.Fence().Serving() {
		t.Errorf("H: after the owner's resolution /healthz = %+v, fence %+v; want serving without Owner.Recover", reopened, h.owner.Fence().Status())
	}
	record := map[string]any{"faulted": faulted, "latchedEvent": latched, "fenceLatch": events[latchAt], "heldResolution": held, "newRPC": newRPC,
		"newWatchStream": map[string]any{"status": stream.Status, "body": string(streamRaw)}, "health": health,
		"heldFrame": staged.info, "heldFrameAnswer": heldCall, "heldFrameRefusal": heldRefusal, "dispatchRefused": refusedNew,
		"resolvedEvent": resolved, "healthAfterResolution": reopened, "readbackBefore": before, "readbackAfterFault": afterFault}
	fault.check(c, label, latched.Stream, record)

	// Admission reopened without Owner.Recover: a read, then the retry with
	// the same key, which commits exactly once.
	h.renew()
	read, _ := c.retry("H read after the resolution", func() wireCall {
		return h.conn(c.calls).call(latchToken, "f6-latch", "bead.ready", params, meta)
	})
	if read.Status != http.StatusOK || read.Reply.Error != nil {
		t.Errorf("H: a read after the resolution: %s", describe(read))
	}
	record["readAfterResolution"] = read.Status
	c.retryOnce("f6-indeterminate", fault, direct, by, token, key, "f6 indeterminate", before, record)
	c.indeterm["H"] = record
}

// holdHead is the TEST-ONLY head holder: a write transaction on the host's
// raw store and lease that takes the empty lock set and Head, as a graph
// writer holds Head through its COMMIT. It returns the rollback (once; also
// run at cleanup).
func (c *f6Cell) holdHead() func() {
	c.t.Helper()
	ctx := context.Background()
	tx, err := c.h.raw.Write(ctx, c.h.lease)
	if err != nil {
		c.t.Fatalf("TEST-ONLY head holder: %v", err)
	}
	var once sync.Once
	release := func() {
		once.Do(func() {
			_ = tx.Rollback(ctx)
			_ = tx.Close()
		})
	}
	c.t.Cleanup(release)
	if _, err := tx.Lock(ctx, nil); err != nil {
		release()
		c.t.Fatalf("TEST-ONLY head holder: lock: %v", err)
	}
	if _, err := tx.Head(ctx); err != nil {
		release()
		c.t.Fatalf("TEST-ONLY head holder: head: %v", err)
	}
	return release
}

// awaitRenewing waits for an async call and renews the store lease every
// 2 s meanwhile: the owner's drain and the head holder run on it.
func (c *f6Cell) awaitRenewing(what string, pending <-chan asyncCall) wireCall {
	c.t.Helper()
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	timeout := time.After(2 * time.Minute)
	for {
		select {
		case got := <-pending:
			if got.err != nil {
				c.t.Fatalf("%s: %v", what, got.err)
			}
			return got.call
		case <-ticker.C:
			c.h.renew()
		case <-timeout:
			c.t.Fatalf("%s: no answer", what)
			return wireCall{}
		}
	}
}

// indeterminateUndecided is H2: the owner's drain cannot complete because
// another native writer (the TEST-ONLY head holder) holds Head past the
// resolution budget. The resolution traces unresolved, the caller gets the
// typed unknown outcome with the latched hint, admission stays latched (also
// after that writer ends: nothing reopens it on its own), and only
// Owner.Recover reopens it; a retry with the same key then commits once.
func (c *f6Cell) indeterminateUndecided() {
	t, h := c.t, c.h
	t.Helper()
	const label = "H-undecided"
	by := worker("f6-undecided")
	token := h.issue(by)
	faultKey := publication.CredentialKey(token)
	key := idem("f6-undecided")
	direct := directStore(t, h.e)
	before := directReadback(t, direct, by, "bead.create", key)
	if before.Receipt {
		t.Fatalf("%s: a receipt exists before the call", label)
	}
	reader := h.issue(f6User("undecided-reader"))
	params, meta := readyParams()
	hold := c.holdResolution()
	defer h.hooks.setResolving(nil)
	fault := c.armIndeterminate(faultKey)
	pending, held, mark := c.faultedCreate("f6-undecided", fault, faultKey, token, key, "f6 undecided", hold)
	latched := latchedRequest(t, h, c.recorder, mark, key)
	// Another native writer takes Head while the owner holds the latch; the
	// faulted writer's transaction has already ended.
	releaseHead := c.holdHead()
	h.renew()
	holderAt := time.Now().UTC()
	hold.open()
	faulted := c.awaitRenewing(label, pending)
	answeredAfter := time.Since(holderAt)
	unknownOutcome(t, faulted, key, unknownLatchedHint)
	_, resolved := resolvedRequest(t, c.recorder, mark, key, owner.OrdinaryUnresolved)
	if !strings.HasPrefix(resolved.Detail, "drain: ") {
		t.Errorf("%s: indeterminate_resolved %+v, want unresolved by the drain", label, resolved)
	}
	if recovered := countWhere(c.recorder.Since(mark), func(event publication.Event) bool {
		return event.Source == publication.SourceFence && event.Kind == publication.EventLatchRecovered
	}); recovered != 0 || !h.owner.Fence().Status().Latched {
		t.Fatalf("%s: an undrained commit reopened admission: %d recoveries, status %+v", label, recovered, h.owner.Fence().Status())
	}
	refused := h.conn(c.calls).call(reader, "f6-undecided-reader", "bead.ready", params, meta)
	f6TypedRefusal(t, label+": a new RPC while latched", refused, http.StatusServiceUnavailable, -32021, "lease_not_held", f6LatchedHint, true)
	releaseHead()
	stillLatched := readF6Health(t, h.conn(nil))
	if !stillLatched.Latched || stillLatched.Serving {
		t.Errorf("%s: /healthz after the head holder ended = %+v, want latched until Owner.Recover", label, stillLatched)
	}
	afterFault := directReadback(t, direct, by, "bead.create", key)
	if afterFault != before {
		t.Errorf("%s: the faulted create published: before %+v after %+v", label, before, afterFault)
	}
	record := map[string]any{"faulted": faulted, "latchedEvent": latched, "heldResolution": held, "resolvedEvent": resolved,
		"answeredAfterHeadHolder": answeredAfter.String(), "newRPCWhileLatched": refused, "healthAfterHeadHolderEnded": stillLatched,
		"readbackBefore": before, "readbackAfterFault": afterFault}
	fault.check(c, label, latched.Stream, record)

	// Only the operator's Owner.Recover reopens admission.
	recoverLatch(t, h, c.recorder)
	record["recoveredBy"] = "Owner.Recover"
	c.retryOnce("f6-undecided", fault, direct, by, token, key, "f6 undecided", before, record)
	c.indeterm[label] = record
}

// rawAnswer is a raw client's parsed HTTP answer.
type rawAnswer struct {
	status int
	body   []byte
}

// readRawAnswer reads one HTTP response from a raw client connection.
func readRawAnswer(conn net.Conn, out chan<- rawAnswer) {
	response, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		return
	}
	body, _ := io.ReadAll(response.Body)
	_ = response.Body.Close()
	out <- rawAnswer{status: response.StatusCode, body: body}
}

// refusedBeforeCommit reports whether a create answer is a retryable
// refusal made before any COMMIT on a loaded host: authz_unavailable, or
// (with a caller deadline) the deadline passing before the commit.
func refusedBeforeCommit(reply rpcReply, deadline bool) bool {
	if reply.Error == nil || !reply.Error.Data.Retryable {
		return false
	}
	switch reply.code() {
	case "authz_unavailable":
		return true
	case "busy":
		return deadline && reply.Error.Data.Hint == "request deadline or cancellation reached"
	}
	return false
}

// noteRefusedBeforeCommit records an H3 attempt that was refused before its
// COMMIT was held: authz_unavailable under the cell's retry rule
// (noteRetry), a caller deadline that passed before COMMIT in the case's
// record. Either way nothing reached COMMIT and the attempt is repeated with
// the same key on a fresh hold.
func (c *f6Cell) noteRefusedBeforeCommit(label string, attempt int, call wireCall, record map[string]any) {
	if authzUnavailable(call) {
		c.noteRetry(label, attempt, call)
		return
	}
	passed, _ := record["deadlinePassedBeforeCommit"].([]string)
	record["deadlinePassedBeforeCommit"] = append(passed, call.Body)
}

// callerEndsDuringCommit is H3, block H's PostgreSQL negative control: an
// ordinary bead.create's COMMIT is in flight (held unforwarded by the
// TEST-ONLY pgProxy, its transaction in progress) when the caller ends its
// request, by resetting its connection ("reset") or by a _meta.deadlineMs
// that passes ("deadline"). The writer reports an unknown outcome and the
// owner latches, but its resolution drains the transaction (the proxy
// closed it once the client gave up, so the server rolled it back) and
// reopens admission: no lasting latch and no Owner.Recover. The reset
// caller receives nothing (the server hands no byte to its socket); the
// deadline caller receives the typed unknown outcome with the retry hint. A
// retry with the same key commits exactly once.
func (c *f6Cell) callerEndsDuringCommit(mode string) {
	t, h := c.t, c.h
	t.Helper()
	label := "H-caller-ends-" + mode
	by := worker("f6-caller-ends-" + mode)
	token := h.issue(by)
	key := idem("f6-caller-ends-" + mode)
	direct := directStore(t, h.e)
	before := directReadback(t, direct, by, "bead.create", key)
	if before.Receipt {
		t.Fatalf("%s: a receipt exists before the call", label)
	}
	baseline := len(c.proxy.faultLog())
	marks, unhook := resolutionMarks(h)
	defer unhook()
	record := map[string]any{"case": label, "readbackBefore": before}
	var (
		from, mark uint64
		hold       *proxyHold
	)
	switch mode {
	case "reset":
		// A second server for the same owner handler counts the bytes it
		// hands to each client socket.
		counter := &byteCounter{conns: map[string]*countedConn{}}
		server := httptest.NewUnstartedServer(nil)
		server.Config = h.owner.HTTPServer()
		server.Listener = countingListener{Listener: server.Listener, counter: counter}
		server.Start()
		t.Cleanup(server.Close)
		body, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "bead.create",
			"params": map[string]any{"type": "issue", "fields": map[string]any{"title": "f6 caller ends reset"},
				"_meta": map[string]any{"project": project, "idempotencyKey": key, "return": "full"}}})
		if err != nil {
			t.Fatal(err)
		}
		var raw *net.TCPConn
	attempts:
		for attempt := 1; ; attempt++ {
			h.renew()
			from = h.probe.xidMark(t)
			hold = c.proxy.armCommitHold()
			mark = c.recorder.Mark()
			raw = f6RawRPC(t, server.Listener.Addr().String(), token, body)
			answered := make(chan rawAnswer, 1)
			go readRawAnswer(raw, answered)
			select {
			case <-hold.held:
				break attempts
			case answer := <-answered:
				c.proxy.disarm()
				_ = raw.Close()
				var reply rpcReply
				if json.Unmarshal(answer.body, &reply) == nil && refusedBeforeCommit(reply, false) && attempt < f6MaxAttempts {
					c.noteRefusedBeforeCommit(label, attempt, wireCall{Method: "bead.create", Status: answer.status, Body: string(answer.body), Reply: reply}, record)
					continue
				}
				t.Fatalf("%s: the create answered without reaching COMMIT: HTTP %d %s", label, answer.status, answer.body)
			case <-time.After(60 * time.Second):
				t.Fatalf("%s: the create's COMMIT was never held", label)
			}
		}
		client := raw.LocalAddr().String()
		// While held, the writer's transaction is in progress and holds Head.
		heldXIDs, locker := heldWriter(t, label, h, from)
		record["transactionIdsWhileHeld"], record["headLockerWhileHeld"] = heldXIDs, locker
		// SO_LINGER 0: closing sends a reset instead of a FIN.
		if err := raw.SetLinger(0); err != nil {
			t.Fatal(err)
		}
		record["resetAt"] = time.Now().UTC()
		if err := raw.Close(); err != nil {
			t.Fatal(err)
		}
		latched, resolved := resolvedRequest(t, c.recorder, mark, key, owner.OrdinaryResolved)
		socket := counter.closedStat(t, client)
		if !socket.Known || socket.Offered != 0 || socket.Written != 0 {
			t.Errorf("%s: the server handed %d bytes (%d written) to the reset caller, want none", label, socket.Offered, socket.Written)
		}
		record["latchedEvent"], record["resolvedEvent"], record["serverSocket"] = latched, resolved, socket
		record["client"] = "raw TCP, SO_LINGER 0 reset while its COMMIT is held"
		c.endedCommit(label, record, from, locker, marks, baseline)
	case "deadline":
		const deadlineMs = 1500
		var pending <-chan asyncCall
		sent := time.Now()
	deadlines:
		for attempt := 1; ; attempt++ {
			h.renew()
			from = h.probe.xidMark(t)
			hold = c.proxy.armCommitHold()
			mark = c.recorder.Mark()
			sent = time.Now()
			pending = h.conn(c.calls).goCall(token, label, "bead.create", map[string]any{"type": "issue", "fields": map[string]any{"title": "f6 caller ends deadline"}},
				map[string]any{"project": project, "idempotencyKey": key, "return": "full", "deadlineMs": deadlineMs})
			select {
			case <-hold.held:
				break deadlines
			case got := <-pending:
				c.proxy.disarm()
				if got.err == nil && refusedBeforeCommit(got.call.Reply, true) && attempt < f6MaxAttempts {
					c.noteRefusedBeforeCommit(label, attempt, got.call, record)
					continue
				}
				t.Fatalf("%s: the create answered without reaching COMMIT: %s %v", label, describe(got.call), got.err)
			case <-time.After(60 * time.Second):
				t.Fatalf("%s: the create's COMMIT was never held", label)
			}
		}
		// Nothing releases the hold: the caller's deadline passes during
		// COMMIT, pgx gives up and the proxy closes the held connection.
		faulted := await(t, pending)
		record["answeredAfter"], record["deadlineMs"] = time.Since(sent).String(), deadlineMs
		unknownOutcome(t, faulted, key, unknownRetryHint)
		latched, resolved := resolvedRequest(t, c.recorder, mark, key, owner.OrdinaryResolved)
		record["faulted"], record["latchedEvent"], record["resolvedEvent"] = faulted, latched, resolved
		// The writer's transaction ended before the resolution began; it is
		// the one in progress while held (recorded, not asserted here: the
		// caller's deadline may pass during the probe's queries; the commit
		// hold's instrument control asserts it).
		c.endedCommit(label, record, from, 0, marks, baseline)
	}
	afterFault := directReadback(t, direct, by, "bead.create", key)
	if afterFault != before {
		t.Errorf("%s: the held COMMIT published: before %+v after %+v", label, before, afterFault)
	}
	record["readbackAfterFault"] = afterFault
	c.retryOnce(label, nil, direct, by, token, key, "f6 caller ends "+mode, before, record)
	if len(c.proxy.faultLog()) != baseline+2 {
		t.Errorf("%s: the retry was held or faulted too: %+v", label, c.proxy.faultLog()[baseline:])
	}
	c.indeterm[label] = record
}

// endedCommit checks what a caller that ended during its held COMMIT left
// behind: admission open again without Owner.Recover, the proxy's one hold
// ended because the client gave up, the writer's transaction aborted before
// the owner's resolution began (when locker is known, that transaction is
// the head locker), and only the drain's rolled-back transaction after it.
func (c *f6Cell) endedCommit(label string, record map[string]any, from, locker uint64, marks <-chan uint64, baseline int) {
	t, h := c.t, c.h
	t.Helper()
	health := readF6Health(t, h.conn(nil))
	if !health.Serving || health.Latched || !h.owner.Fence().Serving() {
		t.Errorf("%s: /healthz after the owner's resolution = %+v, fence %+v; want serving with no lasting latch", label, health, h.owner.Fence().Status())
	}
	faults := c.proxy.faultLog()[baseline:]
	if len(faults) != 2 || faults[0].Mode != proxyCommitHold || faults[1].Mode != proxyCommitHoldCut || faults[1].Tag != proxyHoldClientGone ||
		faults[0].Connection != faults[1].Connection || c.proxy.armed() {
		t.Errorf("%s: want one COMMIT hold ended because the client gave up, got %+v (armed %v)", label, faults, c.proxy.armed())
	}
	resolutionAt := resolutionMark(t, marks)
	xids := h.probe.xidOutcomes(t, from, resolutionAt)
	if locker != 0 {
		lockerAborted(t, label, xids, locker)
	} else {
		aborted := 0
		for _, x := range xids {
			if x.Status == "aborted" {
				aborted++
			}
		}
		if aborted == 0 {
			t.Errorf("%s: no transaction ID of the request aborted before its resolution: %+v", label, xids)
		}
	}
	drained := h.probe.xidOutcomes(t, resolutionAt, h.probe.xidMark(t))
	drainedOnly(t, label, drained)
	record["healthAfterResolution"], record["proxyFaults"] = health, faults
	record["transactionIdsBeforeResolution"], record["transactionIdMarkAtResolution"], record["transactionIdsFromResolution"] = xids, resolutionAt, drained
	record["recoveredBy"] = "the owner's resolution (no Owner.Recover)"
}

// ---- B (frame size). Too large ----

// tooLarge publishes a page larger than the host's frame size; the frame is
// refused at reservation as too large (not retryable). It runs last: the
// large beads would refuse every later page.
func (c *f6Cell) tooLarge() {
	t, h := c.t, c.h
	t.Helper()
	conn := h.conn(c.calls)
	big := strings.Repeat("v1fence f6 too large payload ", 360)
	for i := 0; i < 8; i++ {
		c.create(conn, fmt.Sprintf("too large %02d", i), fmt.Sprintf("%s %02d", big, i))
	}
	token := h.issue(f6User("too-large"))
	key := publication.CredentialKey(token)
	h.renew()
	var mark uint64
	params, meta := readyParams()
	refused, _ := c.retry("B too large", func() wireCall {
		mark = c.recorder.Mark()
		return h.conn(c.calls).call(token, "f6-too-large", "bead.ready", params, meta)
	})
	f6TypedRefusal(t, "B: too large", refused, http.StatusServiceUnavailable, -32057, "unsupported", f6TooLargeHint, false)
	stream := c.ownStream(mark, key)
	refusal := c.waitEvent(mark, "B: too large", fenceKind(publication.EventStageRefused, stream))
	if refusal.Error != "too_large" || int64(refusal.Length) <= f6MaxFrameBytes {
		t.Errorf("B: stage_refused %+v, want too_large for a frame over %d bytes", refusal, f6MaxFrameBytes)
	}
	if countWhere(c.recorder.Since(mark), fenceKind(publication.EventStage, stream)) != 0 {
		t.Errorf("B: the too-large frame was staged")
	}
	c.admissions["B-full-too-large"] = map[string]any{"outcome": "full", "maxFrameBytes": f6MaxFrameBytes, "refusal": refused, "stageRefused": refusal}
}

// ---- Outcome summary over the whole cell trace ----

// outcomeTally counts the admission outcomes over every frame of the cell.
type outcomeTally struct {
	Offered         int            `json:"offered"`
	Staged          int            `json:"staged"`
	Accepted        int            `json:"accepted"`
	Full            int            `json:"full"`
	Expired         int            `json:"expired"`
	Cancelled       int            `json:"cancelled"`
	OtherRefusals   map[string]int `json:"otherRefusals"`
	WriteFailures   map[string]int `json:"writeFailures"`
	AcceptedWaitMax string         `json:"acceptedWaitMax"`
	AcceptedWaitP95 string         `json:"acceptedWaitP95NearestRank"`
}

func (c *f6Cell) outcomeSummary() {
	t := c.t
	t.Helper()
	tally := outcomeTally{OtherRefusals: map[string]int{}, WriteFailures: map[string]int{}}
	type frameKey struct {
		stream   string
		sequence uint64
	}
	admits := map[frameKey]int64{}
	var waits []int64
	for _, event := range c.recorder.Events() {
		if event.Source != publication.SourceFence {
			continue
		}
		id := frameKey{event.Stream, event.Sequence}
		switch event.Kind {
		case publication.EventStage:
			tally.Offered++
			tally.Staged++
		case publication.EventStageRefused:
			tally.Offered++
			if event.Error == "capacity" || event.Error == "too_large" {
				tally.Full++
			} else {
				tally.OtherRefusals["stage_refused "+event.Error]++
			}
		case publication.EventAdmit:
			admits[id] = event.WaitNanos
		case publication.EventAdmitRefused, publication.EventWriteRefused:
			switch {
			case event.Error == "cancelled":
				tally.Cancelled++
			case event.Error == "expired", event.Kind == publication.EventAdmitRefused && event.Error == "deadline":
				tally.Expired++
			default:
				tally.OtherRefusals[event.Kind+" "+event.Error]++
			}
		case publication.EventWriteEnd:
			wait, ok := admits[id]
			switch {
			case ok && event.Error == "":
				tally.Accepted++
				waits = append(waits, wait)
			case event.Error != "":
				tally.WriteFailures[event.Error]++
			}
		}
	}
	tally.AcceptedWaitMax = time.Duration(nearestRank(waits, 1)).String()
	tally.AcceptedWaitP95 = time.Duration(nearestRank(waits, 0.95)).String()
	if tally.Full < 2 || tally.Expired < 5 || tally.Cancelled < 3 || tally.Accepted < f6AdmissionSamples || tally.Offered < tally.Staged+tally.Full {
		t.Errorf("outcome tally %+v: want every outcome observed (full >= 2, expired >= 5, cancelled >= 3, accepted >= %d)", tally, f6AdmissionSamples)
	}
	c.admissions["tally"] = tally
	c.admissions["definitions"] = f6Outcomes
}
