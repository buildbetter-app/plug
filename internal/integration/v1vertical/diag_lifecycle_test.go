package v1vertical_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode"

	"github.com/buildbetter-app/plugs/internal/integration/v1host"
	"github.com/buildbetter-app/plugs/internal/server/authzrpc"
)

// Opt-in diagnostics of the harness. They are not brief cells: they run in
// their own suite, never count toward H1-H4, and stay NOT_RUN unless
// PLUG_V1_DIAGNOSTICS names them (names separated by commas or spaces; an
// unknown name fails the test, so a typo never passes silently).
const (
	diagnosticsSuite = "v1-vertical-diagnostics"
	diagnosticsEnv   = "PLUG_V1_DIAGNOSTICS"
)

// lifecycleRoute is the public route of D-lifecycle-q5. Like harnessRoute,
// it must not read as a credential to the redactor.
const lifecycleRoute = "POST /rpc/v1 over loopback httptest into the stock fixed CP7 host with the exact " +
	"User-close lifecycle policy (authzrpc.New with Hierarchy and LifecyclePolicy, authnapikey API keys)"

// diagnosticCell is one opt-in diagnostic: its cell id, the name that
// requests it in PLUG_V1_DIAGNOSTICS, its route and its body.
type diagnosticCell struct {
	id, name, route string
	run             cellBody
}

func diagnosticCells() []diagnosticCell {
	return []diagnosticCell{
		{id: "D-lifecycle-q5", name: "lifecycle-q5", route: lifecycleRoute, run: runDiagLifecycleQ5},
	}
}

// requestedDiagnostics parses PLUG_V1_DIAGNOSTICS.
func requestedDiagnostics(raw string) (map[string]bool, error) {
	known := map[string]bool{}
	var names []string
	for _, d := range diagnosticCells() {
		known[d.name] = true
		names = append(names, d.name)
	}
	out := map[string]bool{}
	for _, name := range strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || unicode.IsSpace(r) }) {
		if !known[name] {
			return nil, fmt.Errorf("%s names the unknown diagnostic %q (known: %s)", diagnosticsEnv, name, strings.Join(names, ", "))
		}
		out[name] = true
	}
	return out, nil
}

func TestRequestedDiagnostics(t *testing.T) {
	for _, tc := range []struct {
		raw  string
		want []string
		err  bool
	}{
		{"", nil, false},
		{"  ", nil, false},
		{"lifecycle-q5", []string{"lifecycle-q5"}, false},
		{" lifecycle-q5 , lifecycle-q5 ", []string{"lifecycle-q5"}, false},
		{"lifecycle-q6", nil, true},
		{"lifecycle-q5,all", nil, true},
	} {
		got, err := requestedDiagnostics(tc.raw)
		if (err != nil) != tc.err || !slices.Equal(sortedKeys(got), tc.want) {
			t.Fatalf("requestedDiagnostics(%q) = %v, %v; want %v (error %t)", tc.raw, sortedKeys(got), err, tc.want, tc.err)
		}
	}
}

// TestDiagnostics records every opt-in diagnostic on both engines in suite
// v1-vertical-diagnostics: NOT_RUN with the reason unless requested, else
// its literal status.
func TestDiagnostics(t *testing.T) {
	requested, err := requestedDiagnostics(os.Getenv(diagnosticsEnv))
	if err != nil {
		t.Fatal(err)
	}
	v1host.Engines(t, func(t *testing.T, e v1host.Engine) {
		cells := diagnosticCells()
		var ids []string
		for _, d := range cells {
			ids = append(ids, d.id)
		}
		rec := v1host.NewRecorder(t, diagnosticsSuite, e, ids...)
		for _, d := range cells {
			if !requested[d.name] {
				rec.NotRun(d.id, "not executed: opt-in diagnostic not requested (set "+diagnosticsEnv+"="+d.name+")")
				continue
			}
			rec.Cell(d.id, d.route, func(t *testing.T, c *v1host.Cell) {
				d.run(t, c, rec, e.Fresh(t))
			})
		}
		for _, d := range cells {
			status, reason, _ := rec.Status(d.id)
			t.Logf("%s %s: %s %s", rec.Engine(), d.id, status, reason)
		}
	})
}

// lifecycleState is the host's lease and store head at one moment: the
// lease status (epoch, lost, the driver's loss reason, background renewals
// and the first renewal error) and a labelled readback digest.
type lifecycleState struct {
	Lease      v1host.LeaseStatus `json:"lease"`
	Head       uint64             `json:"head"`
	Changesets int                `json:"changesets"`
	Receipts   int                `json:"receipts"`
	Records    int                `json:"records"`
	Digest     string             `json:"digest"`
	Readback   string             `json:"readback_error,omitempty"`

	digest *v1host.StoreDigest
}

// lifecycleRequest is the per-request diagnostic record of D-lifecycle-q5,
// written to notes.jsonl as kind lifecycle-q5-request.
type lifecycleRequest struct {
	Label      string         `json:"label"`
	Method     string         `json:"method"`
	Role       string         `json:"role"`
	Seq        int            `json:"seq"`
	HTTPStatus int            `json:"http_status"`
	ErrorCode  string         `json:"error_code,omitempty"`
	Hint       string         `json:"hint,omitempty"`
	Retryable  bool           `json:"retryable,omitempty"`
	Details    map[string]any `json:"details,omitempty"`
	Transport  string         `json:"transport_error,omitempty"`
	ElapsedMS  int64          `json:"elapsed_ms"`
	// Attempt is the send that answered: 1 for a subject request, which is
	// never resent; a setup create resent after transient refusals has a
	// higher attempt, and those refusals are in wire.jsonl and notes.jsonl.
	Attempt int            `json:"attempt"`
	Before  lifecycleState `json:"before"`
	After   lifecycleState `json:"after"`
	// StallCaptures counts the goroutine captures taken while the request
	// was still in flight (notes kind lifecycle-q5-stall).
	StallCaptures int `json:"stall_captures"`

	x      v1host.Exchange
	stalls []lifecycleStall
}

// stallMarks are the moments, after a request starts, at which a request
// still in flight has the server-side goroutines of this test process
// captured: the host serves in-process, so the captures show where the
// request waits. Two captures show whether it progresses.
func stallMarks() []time.Duration { return []time.Duration{10 * time.Second, 25 * time.Second} }

// lifecycleStall is one capture of the goroutines that run server,
// service or storage code while a request is in flight.
type lifecycleStall struct {
	Label      string `json:"label"`
	AfterMS    int64  `json:"after_ms"`
	Goroutines int    `json:"goroutines"`
	Stacks     string `json:"stacks"`
}

// stallWatch captures server-side goroutines at each stall mark until it is
// stopped.
type stallWatch struct {
	mu       sync.Mutex
	captures []lifecycleStall
	timers   []*time.Timer
	running  sync.WaitGroup
}

func watchStall(label string) *stallWatch {
	w := &stallWatch{}
	start := time.Now()
	marks := stallMarks()
	w.running.Add(len(marks))
	for _, mark := range marks {
		w.timers = append(w.timers, time.AfterFunc(mark, func() {
			defer w.running.Done()
			stacks, n := serverGoroutines()
			w.mu.Lock()
			defer w.mu.Unlock()
			w.captures = append(w.captures, lifecycleStall{Label: label, AfterMS: time.Since(start).Milliseconds(), Goroutines: n, Stacks: stacks})
		}))
	}
	return w
}

// stop cancels the captures not yet started, waits for one in progress and
// returns those taken, in order.
func (w *stallWatch) stop() []lifecycleStall {
	for _, timer := range w.timers {
		if timer.Stop() {
			w.running.Done()
		}
	}
	w.running.Wait()
	w.mu.Lock()
	defer w.mu.Unlock()
	return slices.Clone(w.captures)
}

// serverGoroutines returns the stacks of this process's goroutines that run
// server, core or storage code, and their number. Stack text holds function
// names, files and argument words, never request bytes or credentials.
func serverGoroutines() (string, int) {
	buf := make([]byte, 32<<20)
	buf = buf[:runtime.Stack(buf, true)]
	var keep []string
	for _, g := range strings.Split(string(buf), "\n\n") {
		if strings.Contains(g, "/internal/server/") || strings.Contains(g, "/internal/core/") || strings.Contains(g, "/internal/storage/") {
			keep = append(keep, g)
		}
	}
	return strings.Join(keep, "\n\n"), len(keep)
}

// lifecycleCheck is one verdict of D-lifecycle-q5.
type lifecycleCheck struct {
	Name     string   `json:"name"`
	Status   string   `json:"status"`
	Problems []string `json:"problems,omitempty"`
}

// runDiagLifecycleQ5 is diagnostic D-lifecycle-q5: H2's workload, Q5 claim
// and Q5 null on the H1 lifecycle profile (the default ontology with the
// exact owner issue todo->done User-close policy), plus the owner's default
// bead.close. The step "requests" sends every call through the public route
// and records, before and after each one, the host lease status and a
// labelled readback head (notes kind lifecycle-q5-request), with goroutine
// captures of a request still in flight at the stall marks; it fails only
// if a call gets no HTTP response. Between the null and the close it also
// records, unchecked, the same Agent's direct bead.claim of the same bead.
// The step "checks" then requires the writes, the claim (one write, the
// Agent's lease), the null (a terminal receipt), the close (one write,
// status done) and a lease held throughout, and records each verdict with
// computed observations. Planning spike F4 saw the claim lose the storage
// lease on SQLite; any RED is recorded with cause unconfirmed.
func runDiagLifecycleQ5(t *testing.T, c *v1host.Cell, rec *v1host.Recorder, e v1host.Engine) {
	ctx, cancel := context.WithTimeout(context.Background(), cellTimeout)
	defer cancel()
	c.Declare("open", "requests", "checks")
	var s session
	var requests []*lifecycleRequest
	var alpha, beta string

	c.Step("open", func(t *testing.T) {
		s = openHost(ctx, t, c, rec, e, v1host.HostConfig{
			InstallLifecycle: true,
			Lifecycle: []authzrpc.LifecycleGrant{
				v1host.CloseGrant(v1host.DefaultProject, role(t, v1host.RoleOwner), "issue", "todo", "done"),
			},
		})
		d := s.digest(t, "open", "after")
		if d.Head != 1 || d.Changesets != 1 || d.Receipts != 0 || d.Records != 2 {
			t.Fatalf("seeded store: head %d changesets %d receipts %d records %d; want 1, 1, 0, 2", d.Head, d.Changesets, d.Receipts, d.Records)
		}
	})

	c.Step("requests", func(t *testing.T) {
		// The subject requests (the Q5 claim and null, the direct claim and
		// the close) are the literal record: each is sent once
		// (WithoutTransientRetry), so its outcome is recorded as it came. The
		// setup creates may be resent after a transient time-limit refusal
		// that provably wrote nothing (attempt 150: a create refused that way
		// ended the PostgreSQL record before its subject), like any harness
		// call; such a refusal stays in wire.jsonl and notes.jsonl.
		probe := func(label, role, method string, params map[string]any, literal bool) *lifecycleRequest {
			t.Helper()
			r := &lifecycleRequest{Label: label, Role: role}
			r.Before = lifecycleProbeState(ctx, c, s.h, label, "before")
			watch := watchStall(label)
			callCtx := s.ctx
			if literal {
				callCtx = v1host.WithoutTransientRetry(callCtx)
			}
			r.x = s.h.Client().Call(callCtx, c, label, s.h.Credential(role), method, params, s.keyed(label))
			stalls := watch.stop()
			r.After = lifecycleProbeState(ctx, c, s.h, label, "after")
			r.StallCaptures, r.stalls = len(stalls), stalls
			for _, stall := range stalls {
				c.Note("lifecycle-q5-stall", stall)
			}
			x := r.x
			r.Method, r.Seq, r.HTTPStatus, r.ErrorCode, r.Transport, r.ElapsedMS = x.Method, x.Seq, x.HTTPStatus, x.ErrorCode, x.TransportError, x.Elapsed.Milliseconds()
			r.Attempt = x.Attempt
			if x.Error != nil {
				r.Hint, r.Retryable, r.Details = x.Error.Data.Hint, x.Error.Data.Retryable, x.Error.Data.Details
			}
			c.Note("lifecycle-q5-request", r)
			t.Logf("%s %s %s: HTTP %d code %q in %d ms; lease lost %t -> %t (epoch %d -> %d, renewals %d -> %d); head %d -> %d",
				label, role, r.Method, r.HTTPStatus, r.ErrorCode, r.ElapsedMS, r.Before.Lease.Lost, r.After.Lease.Lost,
				r.Before.Lease.Epoch, r.After.Lease.Epoch, r.Before.Lease.Renewals, r.After.Lease.Renewals, r.Before.Head, r.After.Head)
			requests = append(requests, r)
			if x.TransportError != "" || x.HTTPStatus == 0 {
				t.Fatalf("%s: no HTTP response: %s", label, x.TransportError)
			}
			return r
		}
		created := map[string]string{}
		for _, b := range []struct{ name, title string }{{"alpha", "d-alpha"}, {"beta", "d-beta"}} {
			r := probe("create."+b.name, v1host.RoleWorker, "bead.create", map[string]any{"type": "issue", "fields": map[string]any{"title": b.title}}, false)
			var commit commitResult
			if r.x.Error == nil && r.x.DecodeResult(&commit) == nil && len(commit.Results) == 1 {
				created[b.name] = commit.Results[0].Ref.ID
			}
		}
		alpha, beta = created["alpha"], created["beta"]
		if alpha == "" || beta == "" {
			t.Fatalf("the workload creates did not both return a bead (alpha %t, beta %t); see the lifecycle-q5-request notes", alpha != "", beta != "")
		}
		claim := map[string]any{"filter": map[string]any{"resources": []string{alpha}}}
		probe("q5-claim", v1host.RoleWorker, "bead.claimNext", claim, true)
		probe("q5-null", v1host.RoleWorker, "bead.claimNext", claim, true)
		// Not a Q5 step: the same Agent's direct claim of the same bead,
		// recorded (never checked) to show the outcome of the one claim
		// claimNext attempts.
		probe("claim-direct", v1host.RoleWorker, "bead.claim", map[string]any{"id": map[string]any{"id": alpha}}, true)
		probe("close", v1host.RoleOwner, "bead.close", map[string]any{"id": map[string]any{"id": beta}}, true)
	})

	c.Step("checks", func(t *testing.T) {
		byLabel := map[string]*lifecycleRequest{}
		for _, r := range requests {
			byLabel[r.Label] = r
		}
		var checks []lifecycleCheck
		check := func(name string, problems []string) {
			status := v1host.StatusPass
			if len(problems) != 0 {
				status = v1host.StatusRed
			}
			checks = append(checks, lifecycleCheck{Name: name, Status: status, Problems: problems})
		}
		written := func(r *lifecycleRequest, want v1host.WriteDelta) []string {
			var p []string
			for _, problem := range v1host.OutcomeProblems(r.x, http.StatusOK, "") {
				p = append(p, r.Label+": "+problem)
			}
			if r.Before.digest == nil || r.After.digest == nil {
				return append(p, r.Label+": no readback digest around the request")
			}
			for _, problem := range v1host.WriteProblems(*r.Before.digest, *r.After.digest, want) {
				p = append(p, r.Label+": "+problem)
			}
			return p
		}

		var p []string
		for _, label := range []string{"create.alpha", "create.beta"} {
			p = append(p, written(byLabel[label], v1host.WriteDelta{Head: 1, Receipts: 1, Records: 1})...)
		}
		check("creates", p)

		r := byLabel["q5-claim"]
		p = written(r, v1host.WriteDelta{Head: 1, Receipts: 1})
		if r.x.Error == nil {
			claimed, err := v1host.ParseClaim(r.x.Result)
			switch {
			case err != nil:
				p = append(p, "q5-claim: "+err.Error())
			case claimed.Null || !slices.Equal(claimed.IDs(), []string{alpha}):
				p = append(p, fmt.Sprintf("q5-claim: claimed %v (null %t), want the first workload bead", claimed.IDs(), claimed.Null))
			case claimed.Results[0].Status != "in_progress" || claimed.Results[0].Lease == nil || !samePrincipal(claimed.Results[0].Lease.Principal, s.h.Principal(v1host.RoleWorker)):
				p = append(p, "q5-claim: the claimed bead is not in_progress under the worker's lease")
			}
		}
		check("claim", p)

		r = byLabel["q5-null"]
		p = written(r, v1host.WriteDelta{Head: 1, Receipts: 1})
		if r.x.Error == nil {
			if null, err := v1host.ParseClaim(r.x.Result); err != nil || !null.Null {
				p = append(p, fmt.Sprintf("q5-null: %+v %v; want the JSON null", null, err))
			}
		}
		check("null", p)

		r = byLabel["close"]
		p = written(r, v1host.WriteDelta{Head: 1, Receipts: 1})
		if r.x.Error == nil {
			var commit commitResult
			var record beadRecord
			if err := r.x.DecodeResult(&commit); err != nil || len(commit.Results) != 1 || json.Unmarshal(commit.Results[0].Record, &record) != nil ||
				record.ID != beta || record.Fields["status"] != "done" {
				p = append(p, fmt.Sprintf("close: the result is not the second workload bead with status done (%v)", err))
			}
		}
		check("close", p)

		p = nil
		epoch := requests[0].Before.Lease.Epoch
		for _, r := range requests {
			for phase, st := range map[string]lifecycleState{"before": r.Before, "after": r.After} {
				if st.Lease.Lost || st.Lease.Epoch != epoch || st.Lease.RenewError != "" {
					p = append(p, fmt.Sprintf("%s %s: lease lost %t epoch %d (start %d) loss %q renew error %q",
						r.Label, phase, st.Lease.Lost, st.Lease.Epoch, epoch, st.Lease.LossReason, st.Lease.RenewError))
				}
			}
		}
		slices.Sort(p)
		check("lease-held", p)

		var failed []string
		for _, ch := range checks {
			if ch.Status != v1host.StatusPass {
				failed = append(failed, ch.Name)
				for _, problem := range ch.Problems {
					t.Errorf("check %s: %s", ch.Name, problem)
				}
			}
		}
		verdict := map[string]any{"checks": checks, "failed": failed, "observations": lifecycleObservations(requests)}
		if len(failed) != 0 {
			// Attribution discipline: the records show what happened and
			// where the request goroutine was, not why. Suspicions are
			// written in the leaf's progress notes.
			verdict["cause"] = "unconfirmed"
			verdict["reference"] = "planning spike F4 (attempts 5-7, SQLite, no background lease renewal): the claim lost the storage lease"
		}
		c.Note("lifecycle-q5-verdict", verdict)
	})
}

// requestTimeout is the httpjson default RequestTimeout, which bounds every
// public request of the host.
const requestTimeout = 30 * time.Second

// lifecycleObservations states facts computed from the records: requests
// that ran to the request timeout, the lease over the whole sequence, the
// request goroutines of every stall capture, and the direct claim.
func lifecycleObservations(requests []*lifecycleRequest) []string {
	var out []string
	held, renewals, epoch := true, 0, uint64(0)
	for i, r := range requests {
		if i == 0 {
			epoch = r.Before.Lease.Epoch
		}
		for _, st := range []lifecycleState{r.Before, r.After} {
			if st.Lease.Lost || st.Lease.Epoch != epoch || st.Lease.RenewError != "" {
				held = false
			}
			renewals = max(renewals, st.Lease.Renewals)
		}
		if time.Duration(r.ElapsedMS)*time.Millisecond >= requestTimeout-time.Second {
			out = append(out, fmt.Sprintf("%s (%s by %s) ran %d ms, the %s httpjson RequestTimeout, and ended HTTP %d %q (hint %q)",
				r.Label, r.Method, r.Role, r.ElapsedMS, requestTimeout, r.HTTPStatus, r.ErrorCode, r.Hint))
		}
		for _, stall := range r.stalls {
			for _, g := range requestFrames(stall.Stacks) {
				out = append(out, fmt.Sprintf("%s at %d ms: request goroutine %s", r.Label, stall.AfterMS, g))
			}
		}
		if r.Label == "claim-direct" {
			outcome := "a result"
			if r.ErrorCode != "" {
				outcome = fmt.Sprintf("%q (hint %q)", r.ErrorCode, r.Hint)
			}
			out = append(out, fmt.Sprintf("claim-direct (bead.claim of the same bead by the same Agent) ended HTTP %d with %s in %d ms, head %d -> %d",
				r.HTTPStatus, outcome, r.ElapsedMS, r.Before.Head, r.After.Head))
		}
	}
	if held {
		out = append(out, fmt.Sprintf("the storage lease stayed held over every request: epoch %d, never lost, %d background renewals, no renewal error", epoch, renewals))
	} else {
		out = append(out, "the storage lease was lost, changed epoch or failed a renewal during the sequence (see the lifecycle-q5-request notes)")
	}
	return out
}

// requestFrames summarizes a stall capture: for each goroutine serving a
// JSON-RPC request (it runs rpc.(*Server).Dispatch), its scheduler state
// and its three innermost functions of this module, innermost first.
func requestFrames(stacks string) []string {
	var out []string
	for _, g := range strings.Split(stacks, "\n\n") {
		if !strings.Contains(g, "/internal/server/rpc.(*Server).Dispatch(") {
			continue
		}
		lines := strings.Split(g, "\n")
		state := lines[0]
		if i := strings.Index(state, "["); i >= 0 {
			if j := strings.Index(state[i:], "]"); j > 0 {
				state = state[i+1 : i+j]
			}
		}
		var frames []string
		for _, l := range lines[1:] {
			if strings.HasPrefix(l, "\t") || strings.HasPrefix(l, "created by") || !strings.Contains(l, "buildbetter-app/plugs/internal/") {
				continue
			}
			frames = append(frames, stackFunction(l))
			if len(frames) == 3 {
				break
			}
		}
		out = append(out, "["+state+"] "+strings.Join(frames, " < "))
	}
	return out
}

// stackFunction strips the argument list and the module path from one
// function line of a goroutine stack.
func stackFunction(line string) string {
	line = strings.TrimSpace(line)
	if strings.HasSuffix(line, ")") {
		depth := 0
	scan:
		for i := len(line) - 1; i >= 0; i-- {
			switch line[i] {
			case ')':
				depth++
			case '(':
				if depth--; depth == 0 {
					line = line[:i]
					break scan
				}
			}
		}
	}
	return strings.TrimPrefix(line, "github.com/buildbetter-app/plugs/")
}

func TestStackSummary(t *testing.T) {
	stacks := "goroutine 7 [select]:\nnet/http.(*persistConn).writeLoop(0x1)\n\t/usr/lib/go/src/net/http/transport.go:2600 +0x1\n\n" +
		"goroutine 91 [runnable]:\nmodernc.org/sqlite.newRows({0x1, 0x2}, 0x3)\n\t/x/rows.go:1 +0x1\n" +
		"github.com/buildbetter-app/plugs/internal/storage/sourceindex.Dialect.ReadCoverage(0x0, {0x1, 0x2})\n\t/x/a.go:1 +0x1\n" +
		"github.com/buildbetter-app/plugs/internal/core/pipeline.(*Writer).pre(0x1, {0x1, 0x2}, 0x3)\n\t/x/b.go:2 +0x1\n" +
		"github.com/buildbetter-app/plugs/internal/core/pipeline.(*Writer).applyWithOutcome(_, {_, _}, {{_, _}, _}, ...)\n\t/x/c.go:3 +0x1\n" +
		"github.com/buildbetter-app/plugs/internal/core/service.(*Service).apply(_, {_, _})\n\t/x/d.go:4 +0x1\n" +
		"github.com/buildbetter-app/plugs/internal/server/rpc.(*Server).Dispatch(0x1, {0x2, 0x3}, {0x4?, 0x5?})\n\t/x/e.go:5 +0x1\n" +
		"created by net/http.(*Server).Serve in goroutine 55\n\t/x/f.go:6 +0x1"
	got := requestFrames(stacks)
	want := []string{"[runnable] internal/storage/sourceindex.Dialect.ReadCoverage < internal/core/pipeline.(*Writer).pre < internal/core/pipeline.(*Writer).applyWithOutcome"}
	if !slices.Equal(got, want) {
		t.Fatalf("requestFrames = %q, want %q", got, want)
	}
}

// lifecycleProbeState reads the host's lease status and a labelled readback
// digest. A readback failure is recorded, not fatal: the diagnostic keeps
// probing a host whose storage lease may be lost.
func lifecycleProbeState(ctx context.Context, c *v1host.Cell, h *v1host.Host, label, phase string) lifecycleState {
	st := lifecycleState{Lease: h.LeaseStatus()}
	readCtx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	d, err := h.Engine().ReadDigest(readCtx)
	if err != nil {
		st.Readback = err.Error()
		return st
	}
	c.Digest(label, phase, d)
	st.Head, st.Changesets, st.Receipts, st.Records, st.Digest, st.digest = d.Head, d.Changesets, d.Receipts, d.Records, d.Digest, &d
	return st
}
