package v1host

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/model"
)

// Evidence files of one recorder directory, $TEST_UNDECLARED_OUTPUTS_DIR/
// <suite>/<engine>/.
const (
	CellsFile      = "cells.json"
	WireFile       = "wire.jsonl"
	DigestsFile    = "digests.jsonl"
	RedactionsFile = "redactions.jsonl"
	EnginesFile    = "engines.jsonl"
	HostsFile      = "hosts.jsonl"
	NotesFile      = "notes.jsonl"
)

// Literal statuses of cells and steps.
const (
	StatusPass   = "PASS"
	StatusRed    = "RED"
	StatusNotRun = "NOT_RUN"
)

// ProofPublicWire marks an executed cell: it ran through the public HTTP
// JSON-RPC route.
const ProofPublicWire = "public-wire"

// SourceReadback labels digests read directly from the store through a
// separate read-only connection. Readback is never a substitute for the
// public wire.
const SourceReadback = "readback"

const (
	statusRule = "PASS: executed, every step PASS and at least one public HTTP JSON-RPC exchange; " +
		"RED: executed with a mismatch, a failed or unfinished step, a skip, a panic or no public exchange; " +
		"NOT_RUN: not executed, with the reason; " +
		"transient_refusals counts the transient time-limit refusals the host client resent or gave up on, each a zero write listed in notes.jsonl (kind transient-refusal)"
	reasonUnreached     = "not executed: the scenario did not reach this cell"
	reasonStepUnreached = "not executed: an earlier step failed or the cell ended first"
	reasonNoExchange    = "no public wire exchange"
	// A subtest that go test does not start: excluded by the -run filter
	// (or skipped by -failfast after an earlier failure).
	reasonCellNotStarted = "not executed: the cell's subtest did not start (excluded by the -run filter, or -failfast stopped the run)"
	reasonStepNotStarted = "not executed: the step's subtest did not start (excluded by the -run filter, or -failfast stopped the run); a cell runs all its steps"
)

// evidenceFiles lists every file a recorder creates, cells.json first.
func evidenceFiles() []string {
	return []string{CellsFile, WireFile, DigestsFile, RedactionsFile, EnginesFile, HostsFile, NotesFile}
}

// ledgerEnvironment names the variables a plug client would use to reach a
// ledger. The harness never needs them.
func ledgerEnvironment() []string { return []string{"PLUG_SERVER", "PLUG_TOKEN", "PLUG_LEDGER_SCOPE"} }

var (
	evidenceNamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*$`)         // suites and engines
	cellNamePattern     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`) // cells and steps
	jsonlNamePattern    = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*\.jsonl$`)
)

// Recorder writes the evidence of one suite on one engine. Every cell is
// predeclared NOT_RUN and cells.json is written atomically (temporary file,
// then rename) at creation and after every change. An executed cell becomes
// PASS only when its test passed, every step it declared or ran is PASS and
// it made at least one public wire exchange; otherwise it is RED with the
// reasons. A recorder needs an empty directory, so two recorders never mix
// evidence: use one suite name per recorder and a fresh
// TEST_UNDECLARED_OUTPUTS_DIR per run.
//
// Every line it writes passes through its Redactor first. At the end of
// the test it rewrites cells.json, scans the whole directory with Scan and
// fails the test on any secret it finds. A Recorder is safe for concurrent
// use; Cell and Cell.Step must run on the goroutine of the test that owns
// them.
type Recorder struct {
	t        *testing.T
	suite    string
	engine   string
	root     string
	dir      string
	fixture  *Postgres
	redactor *Redactor
	report   func(format string, args ...any)

	mu    sync.Mutex
	order []string
	cells map[string]*cellRecord
	seq   int
	scan  *ScanSummary
	done  bool
}

type cellRecord struct {
	status, reason, route          string
	started, ended                 time.Time
	running                        bool
	exchanges, digests, transients int
	steps                          []*stepRecord
	current                        *stepRecord
	panicked                       string
	skipped                        bool
	failedBeforeChecks             bool
	stepNotStarted                 string // the step whose subtest did not start, if any
}

type stepRecord struct {
	name, status, reason  string
	started, ended        time.Time
	exchanges, transients int
}

// NewRecorder creates the recorder of suite on e.Name under the absolute
// TEST_UNDECLARED_OUTPUTS_DIR, predeclares cells NOT_RUN, registers e's DSN
// material with the redactor and writes cells.json. It also removes the
// PLUG_SERVER, PLUG_TOKEN and PLUG_LEDGER_SCOPE variables from the process
// environment, so nothing in the test process can reach a ledger through
// them. At the end of t it finalizes cells.json and scans the evidence.
func NewRecorder(t *testing.T, suite string, e Engine, cells ...string) *Recorder {
	t.Helper()
	for _, name := range ledgerEnvironment() {
		if err := os.Unsetenv(name); err != nil {
			t.Fatal(err)
		}
	}
	r, err := newRecorder(os.Getenv(OutputsEnv), suite, e, cells)
	if err != nil {
		t.Fatal(err)
	}
	r.t = t
	r.report = t.Errorf
	t.Cleanup(r.finish)
	return r
}

func newRecorder(root, suite string, e Engine, cells []string) (*Recorder, error) {
	if !filepath.IsAbs(root) {
		return nil, fmt.Errorf("v1host: %s must name an absolute evidence directory", OutputsEnv)
	}
	if !evidenceNamePattern.MatchString(suite) {
		return nil, fmt.Errorf("v1host: invalid suite name %q", suite)
	}
	if !evidenceNamePattern.MatchString(e.Name) {
		return nil, fmt.Errorf("v1host: invalid engine name %q", e.Name)
	}
	if len(cells) == 0 {
		return nil, errors.New("v1host: a recorder predeclares at least one cell")
	}
	r := &Recorder{
		suite: suite, engine: e.Name, root: root, dir: filepath.Join(root, suite, e.Name),
		fixture: e.pg, redactor: NewRedactor(), cells: map[string]*cellRecord{},
		report: func(format string, args ...any) {
			panic(fmt.Sprintf("v1host: recorder used without a test: "+format, args...))
		},
	}
	for _, id := range cells {
		if !cellNamePattern.MatchString(id) {
			return nil, fmt.Errorf("v1host: invalid cell id %q", id)
		}
		if _, dup := r.cells[id]; dup {
			return nil, fmt.Errorf("v1host: cell %s is declared twice", id)
		}
		r.order = append(r.order, id)
		r.cells[id] = &cellRecord{status: StatusNotRun, reason: reasonUnreached}
	}
	if err := r.addEngine(e); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(r.dir, 0o700); err != nil {
		return nil, fmt.Errorf("v1host: create evidence directory: %w", err)
	}
	entries, err := os.ReadDir(r.dir)
	if err != nil {
		return nil, fmt.Errorf("v1host: read evidence directory: %w", err)
	}
	if len(entries) != 0 {
		return nil, fmt.Errorf("v1host: evidence directory %s already holds evidence; one recorder per suite and engine, and a fresh %s per run", r.dir, OutputsEnv)
	}
	for _, name := range evidenceFiles()[1:] {
		f, err := os.OpenFile(filepath.Join(r.dir, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return nil, fmt.Errorf("v1host: create %s: %w", name, err)
		}
		if err := f.Close(); err != nil {
			return nil, err
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.writeCellsLocked(); err != nil {
		return nil, err
	}
	return r, nil
}

// Dir is the recorder's evidence directory.
func (r *Recorder) Dir() string { return r.dir }

// Suite is the recorder's suite name.
func (r *Recorder) Suite() string { return r.suite }

// Engine is the recorder's engine name.
func (r *Recorder) Engine() string { return r.engine }

// Redactor is the redactor every evidence line passes through. Cells
// register their own secrets with it.
func (r *Recorder) Redactor() *Redactor { return r.redactor }

// AddEngine registers the DSN material of e (for example a Fresh location)
// with the redactor. DSNs are never written.
func (r *Recorder) AddEngine(e Engine) {
	if err := r.addEngine(e); err != nil {
		r.report("v1host recorder: %v", err)
	}
}

func (r *Recorder) addEngine(e Engine) error {
	for i, secret := range e.Secrets() {
		if err := r.redactor.AddSecret(fmt.Sprintf("dsn:%s:%s:%d", e.Name, e.Location, i), secret); err != nil {
			return err
		}
	}
	return nil
}

// AddCredential registers the bearer token of c with the redactor. Clients
// register every credential they send; issuers register at issuance.
func (r *Recorder) AddCredential(c *Credential) {
	if c == nil || c.token == nil {
		return
	}
	if err := r.redactor.AddSecret("credential:"+c.Role, []byte(c.token.value)); err != nil {
		r.report("v1host recorder: register credential %s: %v", c.Role, err)
	}
}

// Status returns the current status and reason of a cell.
func (r *Recorder) Status(id string) (status, reason string, ok bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	cr, ok := r.cells[id]
	if !ok {
		return "", "", false
	}
	return cr.status, cr.reason, true
}

// NotRun keeps a predeclared cell NOT_RUN with a specific reason. A cell
// that has run cannot become NOT_RUN.
func (r *Recorder) NotRun(id, reason string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	cr, ok := r.cells[id]
	switch {
	case !ok:
		r.report("v1host recorder: NotRun of undeclared cell %s", id)
		return
	case cr.status != StatusNotRun || cr.running:
		r.report("v1host recorder: cell %s already ran; it cannot become NOT_RUN", id)
		return
	case strings.TrimSpace(reason) == "":
		r.report("v1host recorder: NOT_RUN of cell %s needs a reason", id)
		return
	}
	cr.reason = reason
	r.saveLocked()
}

// Cell runs one predeclared cell as a subtest named id of the recorder's
// test and records its literal status. route names the public route the
// cell executes through. It returns whether the cell is PASS. A cell never
// calls t.Parallel: its subtest would return before its body ran, and the
// cell is then RED. A cell whose subtest go test does not start (excluded
// by the -run filter, or after a -failfast stop) stays NOT_RUN with that
// reason.
func (r *Recorder) Cell(id, route string, run func(t *testing.T, c *Cell)) bool {
	r.t.Helper()
	if err := r.beginCell(id, route); err != nil {
		r.t.Fatal(err)
	}
	c := &Cell{id: id, rec: r}
	var entered, settled atomic.Bool
	passed := r.t.Run(id, func(t *testing.T) {
		entered.Store(true)
		c.t = t
		defer c.settle(t, &settled)
		run(t, c)
	})
	if !entered.Load() {
		r.cellNotStarted(id)
		return false
	}
	return r.endCell(id, passed, !settled.Load())
}

// cellNotStarted returns a cell whose subtest never started to NOT_RUN.
func (r *Recorder) cellNotStarted(id string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	*r.cells[id] = cellRecord{status: StatusNotRun, reason: reasonCellNotStarted}
	r.saveLocked()
}

func (r *Recorder) beginCell(id, route string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	cr, ok := r.cells[id]
	switch {
	case r.done:
		return fmt.Errorf("v1host recorder: cell %s started after the recorder finished", id)
	case !ok:
		return fmt.Errorf("v1host recorder: cell %s is not predeclared", id)
	case cr.running || cr.status != StatusNotRun || !cr.started.IsZero():
		return fmt.Errorf("v1host recorder: cell %s already ran", id)
	case strings.TrimSpace(route) == "":
		return fmt.Errorf("v1host recorder: cell %s needs its public route", id)
	}
	cr.route, cr.running, cr.started = route, true, time.Now().UTC()
	// Pessimistic until the cell finishes: a crash, kill or timeout leaves RED.
	cr.status, cr.reason = StatusRed, "started; the cell did not finish (panic, kill or timeout)"
	r.saveLocked()
	return nil
}

func (r *Recorder) endCell(id string, passed, unfinished bool) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	cr := r.cells[id]
	cr.running, cr.ended, cr.current = false, time.Now().UTC(), nil
	facts := cellFacts{
		Passed: passed, Unfinished: unfinished, Panic: cr.panicked, Skipped: cr.skipped,
		FailedBeforeChecks: cr.failedBeforeChecks, Exchanges: cr.exchanges, StepNotStarted: cr.stepNotStarted,
	}
	for _, s := range cr.steps {
		facts.Steps = append(facts.Steps, stepFacts{Name: s.name, Status: s.status})
	}
	cr.status, cr.reason = cellOutcome(facts)
	r.saveLocked()
	return cr.status == StatusPass
}

// cellFacts is what decides a cell's status.
type cellFacts struct {
	Passed             bool   // the cell's subtest did not fail
	Unfinished         bool   // the subtest returned before the cell body finished (t.Parallel)
	Panic              string // recovered panic value, if any
	Skipped            bool
	FailedBeforeChecks bool   // the subtest had failed before the recorder's own checks
	Exchanges          int    // completed public wire exchanges
	StepNotStarted     string // a step whose subtest did not start (-run filter or -failfast)
	Steps              []stepFacts
}

type stepFacts struct{ Name, Status string }

// cellOutcome decides a cell's literal status: PASS needs a passing
// subtest, every step PASS and at least one public exchange; anything else
// executed is RED, with every reason that applies.
func cellOutcome(f cellFacts) (status, reason string) {
	var reasons []string
	if f.Unfinished {
		reasons = append(reasons, "the cell's test returned before its body finished; cells never call t.Parallel")
	}
	if f.Panic != "" {
		reasons = append(reasons, "panic: "+f.Panic)
	}
	if f.Skipped {
		reasons = append(reasons, "the cell skipped; cells never skip")
	}
	if f.StepNotStarted != "" {
		reasons = append(reasons, "step "+f.StepNotStarted+" did not start (-run filter or -failfast); a cell runs all its steps")
	}
	stepFailed := f.StepNotStarted != ""
	for _, s := range f.Steps {
		switch s.Status {
		case StatusPass:
		case StatusRed:
			stepFailed = true
			reasons = append(reasons, "step "+s.Name+" RED")
		default:
			reasons = append(reasons, "step "+s.Name+" "+s.Status)
		}
	}
	if f.Exchanges == 0 {
		reasons = append(reasons, reasonNoExchange)
	}
	if f.FailedBeforeChecks && !stepFailed {
		reasons = append(reasons, "assertions outside the cell's steps failed")
	}
	if !f.Passed && len(reasons) == 0 {
		reasons = append(reasons, "the cell's test failed")
	}
	if len(reasons) == 0 {
		return StatusPass, ""
	}
	return StatusRed, strings.Join(reasons, "; ")
}

// Cell is one executing cell. Its steps run as subtests.
type Cell struct {
	id  string
	rec *Recorder
	t   *testing.T
}

// ID is the cell id; "" for a nil cell.
func (c *Cell) ID() string {
	if c == nil {
		return ""
	}
	return c.id
}

// T is the cell's test.
func (c *Cell) T() *testing.T { return c.t }

// settle runs when the cell's test function ends: it records a panic (and
// re-panics), a skip, or a cell without any public exchange, failing the
// cell's test for the last two, and then marks the cell body finished.
func (c *Cell) settle(t *testing.T, settled *atomic.Bool) {
	if p := recover(); p != nil {
		c.rec.cellPanicked(c.id, p)
		panic(p)
	}
	failedBefore, skipped := t.Failed(), t.Skipped()
	exchanges := c.rec.cellSettled(c.id, failedBefore, skipped)
	if skipped {
		t.Errorf("cell %s skipped; a cell never skips", c.id)
	}
	if exchanges == 0 {
		t.Errorf("cell %s made no public wire exchange; a cell cannot pass without one", c.id)
	}
	settled.Store(true)
}

func (r *Recorder) cellPanicked(id string, p any) {
	r.mu.Lock()
	defer r.mu.Unlock()
	cr := r.cells[id]
	cr.panicked = truncate(fmt.Sprint(p), 500)
	cr.reason = "panic: " + cr.panicked + "; the cell did not finish"
	r.saveLocked()
}

func (r *Recorder) cellSettled(id string, failedBefore, skipped bool) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	cr := r.cells[id]
	cr.failedBeforeChecks, cr.skipped = failedBefore, skipped
	return cr.exchanges
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

// Declare predeclares steps NOT_RUN, in order, before they run. Steps that
// never run (because an earlier step failed) stay NOT_RUN and make the cell
// RED.
func (c *Cell) Declare(steps ...string) {
	c.t.Helper()
	if err := c.rec.declareSteps(c.id, steps); err != nil {
		c.t.Fatal(err)
	}
}

func (r *Recorder) declareSteps(id string, steps []string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	cr := r.cells[id]
	for _, name := range steps {
		if !cellNamePattern.MatchString(name) {
			return fmt.Errorf("v1host recorder: invalid step name %q", name)
		}
		if slices.ContainsFunc(cr.steps, func(s *stepRecord) bool { return s.name == name }) {
			return fmt.Errorf("v1host recorder: step %s of cell %s is declared twice", name, id)
		}
		cr.steps = append(cr.steps, &stepRecord{name: name, status: StatusNotRun, reason: reasonStepUnreached})
	}
	r.saveLocked()
	return nil
}

// Step runs one step of the cell as a subtest named name and records its
// status. A failed step ends the cell (the remaining steps stay NOT_RUN).
// A step that panics is recorded RED before the panic continues. A step
// never calls t.Parallel: its subtest would return before it ran, and the
// step is then RED. A step whose subtest go test does not start (excluded
// by the -run filter, or after a -failfast stop) stays NOT_RUN and ends the
// cell, which is then RED: a cell runs all its steps.
func (c *Cell) Step(name string, run func(t *testing.T)) {
	c.t.Helper()
	if err := c.rec.beginStep(c.id, name); err != nil {
		c.t.Fatal(err)
	}
	var entered, finished, skipped atomic.Bool
	passed := c.t.Run(name, func(t *testing.T) {
		entered.Store(true)
		defer func() {
			if p := recover(); p != nil {
				c.rec.endStep(c.id, name, StatusRed, "panic: "+truncate(fmt.Sprint(p), 500))
				panic(p)
			}
			if t.Skipped() {
				skipped.Store(true)
				t.Errorf("step %s skipped; a step never skips", name)
			}
			finished.Store(true)
		}()
		run(t)
	})
	if !entered.Load() {
		c.rec.stepNotStarted(c.id, name)
		c.t.Errorf("step %s: %s", name, reasonStepNotStarted)
		c.t.FailNow()
	}
	status, reason := StatusPass, ""
	switch {
	case !finished.Load():
		status, reason = StatusRed, "the step's test returned before it finished; steps never call t.Parallel"
	case skipped.Load():
		status, reason = StatusRed, "the step skipped; steps never skip"
	case !passed:
		status, reason = StatusRed, "the step's assertions failed"
	}
	c.rec.endStep(c.id, name, status, reason)
	if status != StatusPass {
		if passed {
			c.t.Errorf("step %s: %s", name, reason)
		}
		c.t.FailNow()
	}
}

func (r *Recorder) beginStep(id, name string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	cr := r.cells[id]
	if !cellNamePattern.MatchString(name) {
		return fmt.Errorf("v1host recorder: invalid step name %q", name)
	}
	if cr.current != nil {
		return fmt.Errorf("v1host recorder: step %s started while step %s runs", name, cr.current.name)
	}
	i := slices.IndexFunc(cr.steps, func(s *stepRecord) bool { return s.name == name })
	if i < 0 {
		cr.steps = append(cr.steps, &stepRecord{name: name})
		i = len(cr.steps) - 1
	} else if !cr.steps[i].started.IsZero() {
		return fmt.Errorf("v1host recorder: step %s of cell %s already ran", name, id)
	}
	s := cr.steps[i]
	s.started = time.Now().UTC()
	s.status, s.reason = StatusRed, "started; the step did not finish"
	cr.current = s
	r.saveLocked()
	return nil
}

// stepNotStarted returns a step whose subtest never started to NOT_RUN
// and notes it on the cell.
func (r *Recorder) stepNotStarted(id, name string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	cr := r.cells[id]
	for _, s := range cr.steps {
		if s.name == name {
			s.status, s.reason, s.started, s.ended = StatusNotRun, reasonStepNotStarted, time.Time{}, time.Time{}
		}
	}
	if cr.current != nil && cr.current.name == name {
		cr.current = nil
	}
	if cr.stepNotStarted == "" {
		cr.stepNotStarted = name
	}
	r.saveLocked()
}

func (r *Recorder) endStep(id, name, status, reason string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	cr := r.cells[id]
	for _, s := range cr.steps {
		if s.name == name {
			s.status, s.reason, s.ended = status, reason, time.Now().UTC()
		}
	}
	if cr.current != nil && cr.current.name == name {
		cr.current = nil
	}
	r.saveLocked()
}

// Exchanges is the number of completed public wire exchanges of the cell.
func (c *Cell) Exchanges() int {
	c.rec.mu.Lock()
	defer c.rec.mu.Unlock()
	return c.rec.cells[c.id].exchanges
}

// Digest records a store digest of the cell (labelled readback).
func (c *Cell) Digest(step, phase string, d StoreDigest) { c.rec.RecordDigest(c, step, phase, d) }

// Note records a free-form note of the cell in notes.jsonl.
func (c *Cell) Note(kind string, v any) { c.rec.RecordNote(c, kind, v) }

// RecordDigest appends one labelled readback digest to digests.jsonl. A nil
// cell records a harness-level digest.
func (r *Recorder) RecordDigest(c *Cell, step, phase string, d StoreDigest) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if cr, ok := r.cells[c.ID()]; ok {
		cr.digests++
	}
	r.appendLocked(DigestsFile, struct {
		Cell   string `json:"cell"`
		Step   string `json:"step"`
		Phase  string `json:"phase"`
		UTC    string `json:"utc"`
		Source string `json:"source"`
		StoreDigest
	}{c.ID(), step, phase, utcNow(), SourceReadback, d})
}

// RecordNote appends one note to notes.jsonl.
func (r *Recorder) RecordNote(c *Cell, kind string, v any) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.appendLocked(NotesFile, struct {
		Cell  string `json:"cell"`
		Kind  string `json:"kind"`
		UTC   string `json:"utc"`
		Value any    `json:"value"`
	}{c.ID(), kind, utcNow(), v})
}

// RecordEngine appends the non-secret identity of an engine location a
// cell uses to engines.jsonl.
func (r *Recorder) RecordEngine(c *Cell, id EngineIdentity) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.appendLocked(EnginesFile, struct {
		Cell string `json:"cell"`
		UTC  string `json:"utc"`
		EngineIdentity
	}{c.ID(), utcNow(), id})
}

// HostRecord is one hosts.jsonl entry: a lifecycle event of a cell's host.
type HostRecord struct {
	Event         string `json:"event"`      // open, reopen, rebind or close
	Generation    int    `json:"generation"` // 0 at open, n at the nth reopen or rebind
	Route         string `json:"route"`      // the public route, e.g. POST http://127.0.0.1:<port>/rpc/v1
	ListenAddress string `json:"listen_address,omitempty"`
	Location      string `json:"location,omitempty"` // non-secret engine location
	StoreID       string `json:"store_id,omitempty"`
	Incarnation   string `json:"incarnation,omitempty"`
	ConfigSHA256  string `json:"config_sha256,omitempty"`
}

// RecordHost appends one host lifecycle event to hosts.jsonl.
func (r *Recorder) RecordHost(c *Cell, h HostRecord) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.appendLocked(HostsFile, struct {
		Cell string `json:"cell"`
		UTC  string `json:"utc"`
		HostRecord
	}{c.ID(), utcNow(), h})
}

// Append appends v as one redacted JSON line to a JSONL evidence file in
// the recorder directory (lower-case name ending in .jsonl).
func (r *Recorder) Append(file string, v any) {
	if !jsonlNamePattern.MatchString(file) {
		r.report("v1host recorder: %q is not a JSONL evidence file name", file)
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.appendLocked(file, v)
}

// wireLine is one wire.jsonl entry. Request and response bytes are the
// redacted exact bytes (base64 in JSON); their SHA-256 values hash the
// originals. Headers, including Authorization, are never recorded. Attempt
// numbers the sends of one call (a host client resends the exact bytes after
// a transient refusal); trace_id is error.data.traceId.
type wireLine struct {
	Cell             string              `json:"cell"`
	Step             string              `json:"step"`
	Seq              int                 `json:"seq"`
	Method           string              `json:"method"`
	RPCID            string              `json:"rpc_id"`
	Role             string              `json:"role,omitempty"`
	Principal        *model.PrincipalRef `json:"principal,omitempty"`
	CredentialSHA256 string              `json:"credential_sha256,omitempty"`
	HTTPStatus       int                 `json:"http_status"`
	UTC              string              `json:"utc"`
	ElapsedNS        int64               `json:"elapsed_ns"`
	RequestBytes     []byte              `json:"request_bytes"`
	ResponseBytes    []byte              `json:"response_bytes"`
	RequestSHA256    string              `json:"request_sha256"`
	ResponseSHA256   string              `json:"response_sha256"`
	RequestRedacted  bool                `json:"request_redacted"`
	ResponseRedacted bool                `json:"response_redacted"`
	ErrorCode        string              `json:"error_code,omitempty"`
	TraceID          string              `json:"trace_id,omitempty"`
	Replayed         bool                `json:"replayed"`
	Attempt          int                 `json:"attempt"`
	TransportError   string              `json:"transport_error,omitempty"`
	DecodeError      string              `json:"decode_error,omitempty"`
}

// recordExchange numbers x, counts it for its cell and current step when a
// complete HTTP response arrived, and appends its redacted wire line.
func (r *Recorder) recordExchange(c *Cell, x *Exchange) {
	request, response := r.redactor.Redact(x.Request), r.redactor.Redact(x.Response)
	r.mu.Lock()
	defer r.mu.Unlock()
	r.seq++
	x.Seq = r.seq
	if c != nil && x.HTTPStatus != 0 && x.TransportError == "" {
		cr, ok := r.cells[c.id]
		switch {
		case !ok:
			r.report("v1host recorder: exchange %d names undeclared cell %s", x.Seq, c.id)
		case !cr.running:
			r.report("v1host recorder: exchange %d of cell %s arrived outside the cell's run", x.Seq, c.id)
		default:
			cr.exchanges++
			if cr.current != nil {
				cr.current.exchanges++
			}
		}
	}
	line := wireLine{
		Cell: x.Cell, Step: x.Step, Seq: x.Seq, Method: x.Method, RPCID: x.ID, Role: x.Role,
		CredentialSHA256: x.CredentialSHA256, HTTPStatus: x.HTTPStatus,
		ElapsedNS: x.Elapsed.Nanoseconds(), RequestBytes: request.Redacted, ResponseBytes: response.Redacted,
		RequestSHA256: request.OriginalSHA256, ResponseSHA256: response.OriginalSHA256,
		RequestRedacted: request.Changed(), ResponseRedacted: response.Changed(),
		ErrorCode: x.ErrorCode, TraceID: x.TraceID, Replayed: x.Replayed, Attempt: x.Attempt,
		TransportError: x.TransportError, DecodeError: x.DecodeError,
	}
	if x.Principal.Kind != "" {
		p := x.Principal
		line.Principal = &p
	}
	if !x.Started.IsZero() {
		line.UTC = x.Started.UTC().Format(time.RFC3339Nano)
	} else {
		line.UTC = utcNow()
	}
	if request.Changed() {
		r.logRedactionLocked(x.Cell, x.Step, "request", x.Seq, request)
	}
	if response.Changed() {
		r.logRedactionLocked(x.Cell, x.Step, "response", x.Seq, response)
	}
	r.appendLocked(WireFile, line)
}

// recordTransient appends one TransientNote to notes.jsonl. A transient
// refusal (n.Transient) is also counted for its cell and the cell's current
// step, in cells.json transient_refusals.
func (r *Recorder) recordTransient(c *Cell, n TransientNote) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if cr, ok := r.cells[c.ID()]; ok && n.Transient && cr.running {
		cr.transients++
		if cr.current != nil {
			cr.current.transients++
		}
		r.saveLocked()
	}
	r.appendLocked(NotesFile, struct {
		Cell  string        `json:"cell"`
		Kind  string        `json:"kind"`
		UTC   string        `json:"utc"`
		Value TransientNote `json:"value"`
	}{c.ID(), TransientNoteKind, utcNow(), n})
}

func (r *Recorder) logRedactionLocked(cell, step, field string, seq int, x Redaction) {
	r.appendLocked(RedactionsFile, struct {
		Cell  string `json:"cell"`
		Step  string `json:"step,omitempty"`
		Field string `json:"field"`
		Seq   int    `json:"seq,omitempty"`
		UTC   string `json:"utc"`
		Redaction
	}{cell, step, field, seq, utcNow(), x})
}

// appendLocked writes v as one redacted JSON line. Redactions of any file
// but redactions.jsonl itself are logged there. After finish only
// redactions.jsonl (hashes and rule labels) may still grow, when the final
// cells.json needs a redaction.
func (r *Recorder) appendLocked(file string, v any) {
	if r.done && file != RedactionsFile {
		r.report("v1host recorder: %s written after the recorder finished", file)
		return
	}
	data, err := encodeJSON(v, false)
	if err != nil {
		r.report("v1host recorder: encode %s line: %v", file, err)
		return
	}
	red := r.redactor.Redact(data)
	if red.Changed() && file != RedactionsFile {
		r.logRedactionLocked("", "", file, 0, red)
	}
	if err := appendFile(filepath.Join(r.dir, file), append(red.Redacted, '\n')); err != nil {
		r.report("v1host recorder: append %s: %v", file, err)
	}
}

func appendFile(path string, line []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	_, werr := f.Write(line)
	return errors.Join(werr, f.Close())
}

// encodeJSON encodes v without HTML escaping (so placeholders stay
// readable), indented or compact, without a trailing newline.
func encodeJSON(v any, indent bool) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if indent {
		enc.SetIndent("", "  ")
	}
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(b.Bytes(), []byte("\n")), nil
}

func utcNow() string { return time.Now().UTC().Format(time.RFC3339Nano) }

func formatUTC(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.Format(time.RFC3339Nano)
}

type cellsDocument struct {
	Suite      string              `json:"suite"`
	Engine     string              `json:"engine"`
	Rule       string              `json:"rule"`
	UpdatedUTC string              `json:"updated_utc"`
	Final      bool                `json:"final"`
	Order      []string            `json:"order"`
	Cells      map[string]cellView `json:"cells"`
	SecretScan *ScanSummary        `json:"secret_scan,omitempty"`
}

type cellView struct {
	Status     string     `json:"status"`
	Reason     string     `json:"reason,omitempty"`
	Proof      string     `json:"proof,omitempty"`
	Route      string     `json:"route,omitempty"`
	UTCStart   string     `json:"utc_start,omitempty"`
	UTCEnd     string     `json:"utc_end,omitempty"`
	Exchanges  *int       `json:"exchanges,omitempty"`
	Digests    *int       `json:"digests,omitempty"`
	Transients *int       `json:"transient_refusals,omitempty"`
	Steps      []stepView `json:"steps,omitempty"`
}

type stepView struct {
	Name       string `json:"name"`
	Status     string `json:"status"`
	Reason     string `json:"reason,omitempty"`
	Exchanges  int    `json:"exchanges"`
	Transients int    `json:"transient_refusals,omitempty"`
	UTCStart   string `json:"utc_start,omitempty"`
	UTCEnd     string `json:"utc_end,omitempty"`
}

func (r *Recorder) cellsDocumentLocked() cellsDocument {
	doc := cellsDocument{
		Suite: r.suite, Engine: r.engine, Rule: statusRule, UpdatedUTC: utcNow(), Final: r.done,
		Order: slices.Clone(r.order), Cells: map[string]cellView{}, SecretScan: r.scan,
	}
	for _, id := range r.order {
		cr := r.cells[id]
		v := cellView{Status: cr.status, Reason: cr.reason}
		if !cr.started.IsZero() {
			exchanges, digests, transients := cr.exchanges, cr.digests, cr.transients
			v.Proof, v.Route = ProofPublicWire, cr.route
			v.UTCStart, v.UTCEnd = formatUTC(cr.started), formatUTC(cr.ended)
			v.Exchanges, v.Digests, v.Transients = &exchanges, &digests, &transients
			for _, s := range cr.steps {
				v.Steps = append(v.Steps, stepView{
					Name: s.name, Status: s.status, Reason: s.reason, Exchanges: s.exchanges, Transients: s.transients,
					UTCStart: formatUTC(s.started), UTCEnd: formatUTC(s.ended),
				})
			}
		}
		doc.Cells[id] = v
	}
	return doc
}

// writeCellsLocked redacts and atomically writes cells.json.
func (r *Recorder) writeCellsLocked() error {
	data, err := encodeJSON(r.cellsDocumentLocked(), true)
	if err != nil {
		return fmt.Errorf("v1host recorder: encode %s: %w", CellsFile, err)
	}
	red := r.redactor.Redact(data)
	if red.Changed() {
		r.logRedactionLocked("", "", CellsFile, 0, red)
	}
	if err := writeFileAtomic(filepath.Join(r.dir, CellsFile), append(red.Redacted, '\n')); err != nil {
		return fmt.Errorf("v1host recorder: write %s: %w", CellsFile, err)
	}
	return nil
}

func (r *Recorder) saveLocked() {
	if err := r.writeCellsLocked(); err != nil {
		r.report("%v", err)
	}
}

// finish runs at the end of the recorder's test: unfinished cells stay RED,
// cells.json is finalized, the directory is scanned for secrets and the
// scan summary is added to cells.json.
func (r *Recorder) finish() {
	r.mu.Lock()
	for _, id := range r.order {
		if cr := r.cells[id]; cr.running {
			cr.running = false
			cr.status = StatusRed
		}
	}
	r.done = true
	r.saveLocked()
	r.mu.Unlock()

	summary, err := r.Scan()
	if err != nil {
		r.report("v1host recorder: evidence secret scan: %v", err)
	}
	for _, h := range summary.Hits {
		r.report("v1host recorder: evidence secret scan: %s line %d (%s view): %s", h.File, h.Line, h.View, h.Rule)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.scan = &summary
	r.saveLocked()
}

// ScanHit is one secret found in evidence: where, in which view and by
// which rule. It never contains the secret.
type ScanHit struct {
	File string `json:"file"`
	Line int    `json:"line"`
	View string `json:"view"`
	Rule string `json:"rule"`
}

// ScanSummary is the outcome of a secret scan.
type ScanSummary struct {
	UTC      string    `json:"utc"`
	Files    []string  `json:"files"`
	Bytes    int64     `json:"bytes"`
	Views    int       `json:"views"`
	Literals int       `json:"literals"`
	Rules    []string  `json:"rules"`
	Hits     []ScanHit `json:"hits"`
}

// scanRuleNames lists the pattern rules every scan applies besides the
// registered literals.
func scanRuleNames() []string {
	return []string{"literal:<label>", "field:<name> with a value other than " + Redacted, "api-key", "bearer", "connection-url"}
}

// Scan reads every file in the recorder directory, the PostgreSQL fixture
// evidence of the recorder's engine (postgres-<name>.json and its reaper
// log, when present) and extra, and reports every registered literal
// secret, credential field with a value other than the placeholder, Plug
// API key, bearer credential and connection URL it finds. Each file is
// scanned raw line by line, then as JSON: every string (keys included) is
// scanned decoded, and a string that decodes as base64 (the exact wire
// bytes) is scanned decoded, and as JSON again.
func (r *Recorder) Scan(extra ...string) (ScanSummary, error) {
	// Hold the recorder lock so no write (or atomic rename) runs mid-scan.
	r.mu.Lock()
	defer r.mu.Unlock()
	files, err := r.scanFiles(extra)
	if err != nil {
		return ScanSummary{UTC: utcNow(), Hits: []ScanHit{}}, err
	}
	fieldRE, secrets := r.redactor.snapshot()
	s := scanner{fieldRE: fieldRE, secrets: secrets, seen: map[ScanHit]bool{}}
	summary := ScanSummary{UTC: utcNow(), Literals: len(secrets), Rules: scanRuleNames(), Hits: []ScanHit{}}
	for _, path := range files {
		data, err := os.ReadFile(path)
		if err != nil {
			return summary, err
		}
		name := path
		if rel, err := filepath.Rel(r.root, path); err == nil && !strings.HasPrefix(rel, "..") {
			name = rel
		}
		summary.Files = append(summary.Files, name)
		summary.Bytes += int64(len(data))
		s.document(name, data)
	}
	summary.Views = s.views
	summary.Hits = append(summary.Hits, s.hits...)
	return summary, nil
}

// ScanSecrets runs Scan and fails t (without stopping it) on any hit or
// error. Hits name the file, line, view and rule, never the secret.
func (r *Recorder) ScanSecrets(t testing.TB, extra ...string) ScanSummary {
	t.Helper()
	summary, err := r.Scan(extra...)
	if err != nil {
		t.Errorf("evidence secret scan: %v", err)
	}
	for _, h := range summary.Hits {
		t.Errorf("evidence secret scan: %s line %d (%s view): %s", h.File, h.Line, h.View, h.Rule)
	}
	t.Logf("evidence secret scan: %d files, %d bytes, %d views, %d literals, %d hits", len(summary.Files), summary.Bytes, summary.Views, summary.Literals, len(summary.Hits))
	return summary
}

func (r *Recorder) scanFiles(extra []string) ([]string, error) {
	var files []string
	err := filepath.WalkDir(r.dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Type().IsRegular() {
			files = append(files, path)
		} else if !d.IsDir() {
			return fmt.Errorf("v1host: evidence directory holds a non-regular file %s", path)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if r.fixture != nil {
		evidence := r.fixture.EvidencePath(r.root)
		for _, path := range []string{evidence, strings.TrimSuffix(evidence, ".json") + ".reaper.log"} {
			if info, err := os.Stat(path); err == nil && info.Mode().IsRegular() {
				files = append(files, path)
			}
		}
	}
	for _, path := range extra {
		info, err := os.Stat(path)
		if err != nil {
			return nil, err
		}
		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("v1host: scan target %s is not a regular file", path)
		}
		files = append(files, path)
	}
	slices.Sort(files)
	return slices.Compact(files), nil
}

// Scan patterns besides the redactor's own field rule and literals.
var (
	scanAPIKey = regexp.MustCompile(`plg_k_[0-9a-f]{32}_`)
	scanBearer = regexp.MustCompile(`(?i)bearer[ \t]+([^\s"]+)`)
	scanURL    = regexp.MustCompile(`(?i)(?:postgres(?:ql)?|sqlite|mysql|file):(?://|\\/\\/)`)
)

const maxScanDepth = 3

type scanner struct {
	fieldRE *regexp.Regexp
	secrets []literalSecret
	views   int
	hits    []ScanHit
	seen    map[ScanHit]bool
}

// document scans data raw, line by line, then as JSON: line by line when
// every non-empty line is a JSON value (JSONL), otherwise as one document
// (reported as line 0) when it is valid JSON, otherwise every line that is
// a JSON value on its own.
func (s *scanner) document(file string, data []byte) {
	lines := bytes.Split(data, []byte("\n"))
	jsonl := true
	for i, line := range lines {
		s.text(file, i+1, "raw", line)
		if len(bytes.TrimSpace(line)) != 0 && !json.Valid(line) {
			jsonl = false
		}
	}
	if !jsonl && json.Valid(data) {
		s.json(file, 0, "json", data, 0)
		return
	}
	for i, line := range lines {
		if len(bytes.TrimSpace(line)) != 0 && json.Valid(line) {
			s.json(file, i+1, "json", line, 0)
		}
	}
}

func (s *scanner) json(file string, line int, view string, data []byte, depth int) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return
	}
	walkStrings(v, func(str string) {
		s.text(file, line, view, []byte(str))
		if depth >= maxScanDepth {
			return
		}
		if decoded, ok := decodeBase64(str); ok {
			s.text(file, line, view+">base64", decoded)
			if json.Valid(decoded) {
				s.json(file, line, view+">base64>json", decoded, depth+1)
			}
		}
	})
}

func decodeBase64(s string) ([]byte, bool) {
	if len(s) < 4 || len(s)%4 != 0 {
		return nil, false
	}
	b, err := base64.StdEncoding.DecodeString(s)
	return b, err == nil && len(b) != 0
}

func walkStrings(v any, visit func(string)) {
	switch x := v.(type) {
	case string:
		visit(x)
	case []any:
		for _, e := range x {
			walkStrings(e, visit)
		}
	case map[string]any:
		for k, e := range x {
			visit(k)
			walkStrings(e, visit)
		}
	}
}

func (s *scanner) text(file string, line int, view string, text []byte) {
	s.views++
	hit := func(rule string) {
		h := ScanHit{File: file, Line: line, View: view, Rule: rule}
		if !s.seen[h] {
			s.seen[h] = true
			s.hits = append(s.hits, h)
		}
	}
	for _, secret := range s.secrets {
		if bytes.Contains(text, secret.value) {
			hit("literal:" + secret.label)
		}
	}
	for _, m := range s.fieldRE.FindAllSubmatch(text, -1) {
		if string(m[3]) != `"`+Redacted+`"` {
			hit("field:" + string(m[1]))
		}
	}
	if scanAPIKey.Match(text) {
		hit("api-key")
	}
	for _, m := range scanBearer.FindAllSubmatch(text, -1) {
		if !bytes.HasPrefix(m[1], []byte(Redacted)) {
			hit("bearer")
		}
	}
	if scanURL.Match(text) {
		hit("connection-url")
	}
}
