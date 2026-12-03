package v1host

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// Unit tests of the evidence recorder. They use a temporary
// TEST_UNDECLARED_OUTPUTS_DIR, SQLite engines that are never opened and an
// httptest stub; they are not acceptance cells. Outcomes that must fail a
// test (RED cells) run in a child process of the test binary.

// errorTB records Errorf and Logf without failing the enclosing test.
type errorTB struct {
	testing.TB
	mu     sync.Mutex
	errors []string
	logs   []string
}

func (e *errorTB) Helper() {}

func (e *errorTB) Errorf(format string, args ...any) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.errors = append(e.errors, fmt.Sprintf(format, args...))
}

func (e *errorTB) Logf(format string, args ...any) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.logs = append(e.logs, fmt.Sprintf(format, args...))
}

type cellsFile struct {
	Suite      string              `json:"suite"`
	Engine     string              `json:"engine"`
	Rule       string              `json:"rule"`
	UpdatedUTC string              `json:"updated_utc"`
	Final      bool                `json:"final"`
	Order      []string            `json:"order"`
	Cells      map[string]cellView `json:"cells"`
	SecretScan *ScanSummary        `json:"secret_scan"`
}

func readCells(t *testing.T, path string) cellsFile {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var doc cellsFile
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	return doc
}

func TestNewRecorderRefusals(t *testing.T) {
	root := t.TempDir()
	e := newSQLiteEngine(t)
	for _, c := range []struct {
		name, root, suite string
		e                 Engine
		cells             []string
		want              string
	}{
		{"relative root", "relative", "unit", e, []string{"A"}, "absolute"},
		{"empty root", "", "unit", e, []string{"A"}, "absolute"},
		{"suite name", root, "Unit Suite", e, []string{"A"}, "suite name"},
		{"suite path", root, "../unit", e, []string{"A"}, "suite name"},
		{"engine name", root, "unit", Engine{Name: "SQLite"}, []string{"A"}, "engine name"},
		{"no cells", root, "unit", e, nil, "at least one cell"},
		{"duplicate cell", root, "unit", e, []string{"A", "A"}, "declared twice"},
		{"cell path", root, "unit", e, []string{"a/b"}, "invalid cell id"},
	} {
		if _, err := newRecorder(c.root, c.suite, c.e, c.cells); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Fatalf("%s: %v", c.name, err)
		}
	}
	used := filepath.Join(root, "used", EngineSQLite)
	if err := os.MkdirAll(used, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(used, "stale.jsonl"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := newRecorder(root, "used", e, []string{"A"}); err == nil || !strings.Contains(err.Error(), "already holds evidence") {
		t.Fatalf("a used evidence directory was accepted: %v", err)
	}
	if _, err := newRecorder(root, "fresh", e, []string{"A"}); err != nil {
		t.Fatal(err)
	}
	if _, err := newRecorder(root, "fresh", e, []string{"A"}); err == nil {
		t.Fatal("a second recorder of the same suite and engine was accepted")
	}
}

func TestRecorderPredeclaresCells(t *testing.T) {
	for _, name := range ledgerEnvironment() {
		t.Setenv(name, "unit-placeholder")
	}
	rec := newTestRecorder(t, "A-first", "B-second")
	for _, name := range ledgerEnvironment() {
		if _, set := os.LookupEnv(name); set {
			t.Fatalf("%s is still set after NewRecorder", name)
		}
	}
	if rec.Dir() != filepath.Join(os.Getenv(OutputsEnv), "unit", EngineSQLite) || rec.Suite() != "unit" || rec.Engine() != EngineSQLite {
		t.Fatalf("recorder identity: %s %s %s", rec.Dir(), rec.Suite(), rec.Engine())
	}
	entries, err := os.ReadDir(rec.Dir())
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, entry := range entries {
		names = append(names, entry.Name())
		if info, err := entry.Info(); err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("%s mode: %v %v", entry.Name(), info.Mode(), err)
		}
	}
	want := evidenceFiles()
	slices.Sort(want)
	if !slices.Equal(names, want) {
		t.Fatalf("evidence files %v, want %v (no temporary files)", names, want)
	}
	doc := readCells(t, filepath.Join(rec.Dir(), CellsFile))
	if doc.Suite != "unit" || doc.Engine != EngineSQLite || doc.Final || !slices.Equal(doc.Order, []string{"A-first", "B-second"}) || len(doc.Cells) != 2 || doc.Rule == "" {
		t.Fatalf("initial cells.json: %+v", doc)
	}
	for _, id := range doc.Order {
		if c := doc.Cells[id]; c.Status != StatusNotRun || c.Reason != reasonUnreached || c.Proof != "" || c.Exchanges != nil {
			t.Fatalf("cell %s starts %+v, want NOT_RUN", id, c)
		}
	}
	rec.NotRun("B-second", "unit: deliberately not run")
	if c := readCells(t, filepath.Join(rec.Dir(), CellsFile)).Cells["B-second"]; c.Status != StatusNotRun || c.Reason != "unit: deliberately not run" {
		t.Fatalf("NotRun did not rewrite cells.json: %+v", c)
	}
	if status, reason, ok := rec.Status("B-second"); !ok || status != StatusNotRun || reason != "unit: deliberately not run" {
		t.Fatalf("Status: %s %q %t", status, reason, ok)
	}
	if _, _, ok := rec.Status("C-undeclared"); ok {
		t.Fatal("Status of an undeclared cell")
	}
	if got := rec.Redactor().secretCount(); got != 2 {
		t.Fatalf("the engine's DSN material is not registered: %d secrets", got)
	}
	rec.Append("custom.jsonl", map[string]any{"dsn": "postgres://u@h/db", "n": 1})
	rec.RecordEngine(nil, EngineIdentity{Engine: EngineSQLite, Location: "v1host-unit.db", Version: "3"})
	rec.RecordHost(nil, HostRecord{Event: "open", Route: "POST http://127.0.0.1:1/rpc/v1"})
	rec.RecordDigest(nil, "harness", "before", StoreDigest{Engine: EngineSQLite, Head: 1})
	rec.RecordNote(nil, "unit", "note")
	custom, err := os.ReadFile(filepath.Join(rec.Dir(), "custom.jsonl"))
	if err != nil || string(custom) != `{"dsn":"<redacted>","n":1}`+"\n" {
		t.Fatalf("Append is not redacted: %s %v", custom, err)
	}
	for file, field := range map[string]string{EnginesFile: "location", HostsFile: "event", DigestsFile: "source", NotesFile: "kind"} {
		lines := readJSONLines(t, filepath.Join(rec.Dir(), file))
		if len(lines) != 1 || lines[0][field] == nil || lines[0]["cell"] != "" || lines[0]["utc"] == "" {
			t.Fatalf("%s: %v", file, lines)
		}
	}
	if lines := readJSONLines(t, filepath.Join(rec.Dir(), DigestsFile)); lines[0]["source"] != SourceReadback || lines[0]["head"] != float64(1) {
		t.Fatalf("digest line: %v", lines[0])
	}
	redactions := readJSONLines(t, filepath.Join(rec.Dir(), RedactionsFile))
	if len(redactions) != 1 || redactions[0]["field"] != "custom.jsonl" || fmt.Sprint(redactions[0]["rules"]) != "[field:dsn]" {
		t.Fatalf("the Append redaction is not logged: %v", redactions)
	}
}

func TestCellOutcome(t *testing.T) {
	pass := []stepFacts{{"a", StatusPass}, {"b", StatusPass}}
	for _, c := range []struct {
		name   string
		facts  cellFacts
		status string
		reason string
	}{
		{"pass", cellFacts{Passed: true, Exchanges: 2, Steps: pass}, StatusPass, ""},
		{"pass without steps", cellFacts{Passed: true, Exchanges: 1}, StatusPass, ""},
		{"no exchange", cellFacts{Passed: true, Steps: pass}, StatusRed, reasonNoExchange},
		{"failed step", cellFacts{Exchanges: 1, FailedBeforeChecks: true, Steps: []stepFacts{{"a", StatusPass}, {"b", StatusRed}, {"c", StatusNotRun}}}, StatusRed, "step b RED; step c NOT_RUN"},
		{"declared step never ran", cellFacts{Passed: true, Exchanges: 1, Steps: []stepFacts{{"a", StatusPass}, {"b", StatusNotRun}}}, StatusRed, "step b NOT_RUN"},
		{"outside the steps", cellFacts{Exchanges: 1, FailedBeforeChecks: true, Steps: pass}, StatusRed, "assertions outside the cell's steps failed"},
		{"panic", cellFacts{Panic: "boom", Exchanges: 1}, StatusRed, "panic: boom"},
		{"skip", cellFacts{Passed: true, Skipped: true, Exchanges: 1}, StatusRed, "the cell skipped; cells never skip"},
		{"failed for no recorded reason", cellFacts{Exchanges: 1}, StatusRed, "the cell's test failed"},
		{"parallel cell", cellFacts{Passed: true, Unfinished: true, Exchanges: 1}, StatusRed, "the cell's test returned before its body finished; cells never call t.Parallel"},
		{"step not started", cellFacts{Exchanges: 1, FailedBeforeChecks: true, StepNotStarted: "b", Steps: []stepFacts{{"a", StatusPass}, {"b", StatusNotRun}, {"c", StatusNotRun}}},
			StatusRed, "step b did not start (-run filter or -failfast); a cell runs all its steps; step b NOT_RUN; step c NOT_RUN"},
		{"everything", cellFacts{Panic: "boom", Skipped: true, Steps: []stepFacts{{"a", StatusRed}}}, StatusRed, "panic: boom; the cell skipped; cells never skip; step a RED; " + reasonNoExchange},
	} {
		status, reason := cellOutcome(c.facts)
		if status != c.status || reason != c.reason {
			t.Fatalf("%s: %s %q, want %s %q", c.name, status, reason, c.status, c.reason)
		}
	}
}

const recorderChildEnv = "V1HOST_RECORDER_CHILD"

// TestRecorderChildProcess is the body of TestRecorderLifecycle's child
// process, where cells deliberately go RED. Without the child variable it
// returns at once.
func TestRecorderChildProcess(t *testing.T) {
	if os.Getenv(recorderChildEnv) != "1" {
		return
	}
	stub := newStub(t)
	rec := NewRecorder(t, "unit", newSQLiteEngine(t), "C1-pass", "C2-no-exchange", "C3-failed-step", "C4-not-run", "C5-unreached", "C6-outside-steps", "C7-parallel-step",
		"C8-filtered", "C9-filtered-step")
	initial, err := os.ReadFile(filepath.Join(rec.Dir(), CellsFile))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(os.Getenv(OutputsEnv), "initial-cells.json"), initial, 0o600); err != nil {
		t.Fatal(err)
	}
	client := mustClient(t, rec, stub.URL)
	owner := mustCredential(t, "owner", user("child-owner"), fakeToken(11))
	ctx := context.Background()
	rec.NotRun("C4-not-run", "unit: deliberately not run")
	rec.Cell("C1-pass", "unit stub", func(t *testing.T, c *Cell) {
		c.Declare("call", "record")
		c.Step("call", func(t *testing.T) { RequireOK(t, client.Call(ctx, c, "call", owner, "stub.ok", nil, Meta{})) })
		c.Step("record", func(t *testing.T) {
			c.Digest("record", "after", StoreDigest{Engine: EngineSQLite, StoreID: "unit", Head: 1})
			c.Note("unit", map[string]any{"ok": true})
		})
	})
	rec.Cell("C2-no-exchange", "unit stub", func(t *testing.T, c *Cell) {
		c.Step("quiet", func(t *testing.T) {})
	})
	var finished *Cell
	rec.Cell("C3-failed-step", "unit stub", func(t *testing.T, c *Cell) {
		finished = c
		c.Declare("first", "second", "third")
		c.Step("first", func(t *testing.T) { RequireOK(t, client.Call(ctx, c, "first", owner, "stub.ok", nil, Meta{})) })
		c.Step("second", func(t *testing.T) { t.Fatal("unit: deliberate step failure") })
		c.Step("third", func(t *testing.T) { t.Error("unit: an unreachable step ran") })
	})
	rec.Cell("C6-outside-steps", "unit stub", func(t *testing.T, c *Cell) {
		RequireOK(t, client.Call(ctx, c, "direct", owner, "stub.ok", nil, Meta{}))
		t.Error("unit: deliberate failure outside any step")
	})
	// An exchange of a finished cell is refused as cell evidence.
	client.Call(ctx, finished, "late", owner, "stub.ok", nil, Meta{})
	rec.Cell("C7-parallel-step", "unit stub", func(t *testing.T, c *Cell) {
		c.Step("call", func(t *testing.T) { RequireOK(t, client.Call(ctx, c, "call", owner, "stub.ok", nil, Meta{})) })
		c.Step("parallel", func(t *testing.T) { t.Parallel() })
	})
	// The parent's -test.run pattern excludes cell C8 and step "excluded":
	// their subtests never start.
	if rec.Cell("C8-filtered", "unit stub", func(t *testing.T, c *Cell) {
		RequireOK(t, client.Call(ctx, c, "call", owner, "stub.ok", nil, Meta{}))
		t.Error("unit: an excluded cell ran")
	}) {
		t.Error("unit: an excluded cell reported PASS")
	}
	rec.Cell("C9-filtered-step", "unit stub", func(t *testing.T, c *Cell) {
		c.Declare("kept", "excluded", "after")
		c.Step("kept", func(t *testing.T) { RequireOK(t, client.Call(ctx, c, "kept", owner, "stub.ok", nil, Meta{})) })
		c.Step("excluded", func(t *testing.T) { t.Error("unit: an excluded step ran") })
		c.Step("after", func(t *testing.T) { t.Error("unit: a step after an excluded step ran") })
	})
}

func TestRecorderLifecycle(t *testing.T) {
	root := t.TempDir()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	// The pattern runs every child cell but C8 and every step but "excluded".
	run := "-test.run=^TestRecorderChildProcess$/^C[1-79]-/^(call|record|quiet|first|second|third|parallel|kept|after)$"
	cmd := exec.CommandContext(ctx, os.Args[0], run, "-test.count=1", "-test.v")
	cmd.Env = append(os.Environ(), recorderChildEnv+"=1", OutputsEnv+"="+root)
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 1 {
		t.Fatalf("child process: want exit status 1 from its deliberate RED cells, got %v\n%s", err, out)
	}
	for _, want := range []string{
		"--- PASS: TestRecorderChildProcess/C1-pass",
		"--- FAIL: TestRecorderChildProcess/C2-no-exchange",
		"cell C2-no-exchange made no public wire exchange",
		"--- FAIL: TestRecorderChildProcess/C3-failed-step/second",
		"--- FAIL: TestRecorderChildProcess/C6-outside-steps",
		"exchange 4 of cell C3-failed-step arrived outside the cell's run",
		"step parallel: the step's test returned before it finished",
		"--- FAIL: TestRecorderChildProcess/C9-filtered-step",
		"step excluded: " + reasonStepNotStarted,
	} {
		if !bytes.Contains(out, []byte(want)) {
			t.Fatalf("child output lacks %q:\n%s", want, out)
		}
	}
	for _, never := range []string{"an unreachable step ran", "an excluded cell", "an excluded step ran", "a step after an excluded step ran"} {
		if bytes.Contains(out, []byte(never)) {
			t.Fatalf("child output holds %q: a step or cell ran that must not have", never)
		}
	}

	initial := readCells(t, filepath.Join(root, "initial-cells.json"))
	if initial.Final || len(initial.Cells) != 9 {
		t.Fatalf("initial cells.json: %+v", initial)
	}
	for _, id := range initial.Order {
		if c := initial.Cells[id]; c.Status != StatusNotRun || c.Reason != reasonUnreached {
			t.Fatalf("cell %s starts %+v, want NOT_RUN", id, c)
		}
	}

	dir := filepath.Join(root, "unit", EngineSQLite)
	final := readCells(t, filepath.Join(dir, CellsFile))
	if !final.Final || final.SecretScan == nil || len(final.SecretScan.Hits) != 0 || len(final.SecretScan.Files) != len(evidenceFiles()) {
		t.Fatalf("final cells.json: final %t scan %+v", final.Final, final.SecretScan)
	}
	count := func(v *int) int {
		if v == nil {
			return -1
		}
		return *v
	}
	type step struct{ name, status string }
	steps := func(c cellView) []step {
		var out []step
		for _, s := range c.Steps {
			out = append(out, step{s.Name, s.Status})
		}
		return out
	}
	for id, want := range map[string]struct {
		status, reason string
		exchanges      int
		steps          []step
	}{
		"C1-pass":          {StatusPass, "", 1, []step{{"call", StatusPass}, {"record", StatusPass}}},
		"C2-no-exchange":   {StatusRed, reasonNoExchange, 0, []step{{"quiet", StatusPass}}},
		"C3-failed-step":   {StatusRed, "step second RED; step third NOT_RUN", 1, []step{{"first", StatusPass}, {"second", StatusRed}, {"third", StatusNotRun}}},
		"C4-not-run":       {StatusNotRun, "unit: deliberately not run", -1, nil},
		"C5-unreached":     {StatusNotRun, reasonUnreached, -1, nil},
		"C6-outside-steps": {StatusRed, "assertions outside the cell's steps failed", 1, nil},
		"C7-parallel-step": {StatusRed, "step parallel RED", 1, []step{{"call", StatusPass}, {"parallel", StatusRed}}},
		"C8-filtered":      {StatusNotRun, reasonCellNotStarted, -1, nil},
		"C9-filtered-step": {StatusRed, "step excluded did not start (-run filter or -failfast); a cell runs all its steps; step excluded NOT_RUN; step after NOT_RUN", 1,
			[]step{{"kept", StatusPass}, {"excluded", StatusNotRun}, {"after", StatusNotRun}}},
	} {
		c := final.Cells[id]
		if c.Status != want.status || c.Reason != want.reason || count(c.Exchanges) != want.exchanges || !slices.Equal(steps(c), want.steps) {
			t.Fatalf("cell %s: %+v %v, want %+v", id, c, steps(c), want)
		}
		ran := want.exchanges >= 0
		if ran != (c.Proof == ProofPublicWire && c.Route == "unit stub" && c.UTCStart != "" && c.UTCEnd != "") {
			t.Fatalf("cell %s execution facts: %+v", id, c)
		}
	}
	if c := final.Cells["C1-pass"]; count(c.Digests) != 1 || c.Steps[0].Exchanges != 1 || c.Steps[1].Exchanges != 0 {
		t.Fatalf("C1 counters: %+v", c)
	}
	if c := final.Cells["C3-failed-step"]; c.Steps[1].Reason != "the step's assertions failed" || c.Steps[2].Reason != reasonStepUnreached || c.Steps[2].UTCStart != "" {
		t.Fatalf("C3 steps: %+v", c.Steps)
	}
	if c := final.Cells["C9-filtered-step"]; c.Steps[1].Reason != reasonStepNotStarted || c.Steps[1].UTCStart != "" || c.Steps[1].Exchanges != 0 || c.Steps[2].Reason != reasonStepUnreached {
		t.Fatalf("C9 steps: %+v", c.Steps)
	}

	wire := readJSONLines(t, filepath.Join(dir, WireFile))
	var cells []string
	for _, line := range wire {
		cells = append(cells, fmt.Sprint(line["cell"]))
	}
	if !slices.Equal(cells, []string{"C1-pass", "C3-failed-step", "C6-outside-steps", "C3-failed-step", "C7-parallel-step", "C9-filtered-step"}) {
		t.Fatalf("wire.jsonl cells: %v", cells)
	}
	if lines := readJSONLines(t, filepath.Join(dir, DigestsFile)); len(lines) != 1 || lines[0]["cell"] != "C1-pass" || lines[0]["source"] != SourceReadback {
		t.Fatalf("digests.jsonl: %v", lines)
	}
	if lines := readJSONLines(t, filepath.Join(dir, NotesFile)); len(lines) != 1 || lines[0]["kind"] != "unit" {
		t.Fatalf("notes.jsonl: %v", lines)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != len(evidenceFiles()) {
		t.Fatalf("the evidence directory holds other files (temporary cells.json copies?): %v %v", entries, err)
	}
}

func TestScanSecrets(t *testing.T) {
	stub := newStub(t)
	rec := newTestRecorder(t, "S1-scan")
	client := mustClient(t, rec, stub.URL)
	ownerToken := fakeToken(1)
	owner := mustCredential(t, "owner", user("v1-owner"), ownerToken)
	planted := fakeToken(2)
	dsn := "postgres://unit@127.0.0.1:9/unit?sslmode=disable&application_name=unit-scan"
	for label, value := range map[string]string{"unit:planted": planted, "unit:dsn": dsn} {
		if err := rec.Redactor().AddSecret(label, []byte(value)); err != nil {
			t.Fatal(err)
		}
	}
	ctx := context.Background()
	passed := rec.Cell("S1-scan", "unit stub", func(t *testing.T, c *Cell) {
		c.Step("echo", func(t *testing.T) {
			x := client.Call(ctx, c, "echo", owner, "stub.echo", map[string]any{"token": ownerToken, "description": dsn, "copy": planted}, Meta{Project: "unit"})
			RequireOK(t, x)
			if !bytes.Contains(x.Response, []byte(planted)) {
				t.Fatal("the in-memory response lacks the echoed secret")
			}
		})
		c.Step("clean", func(t *testing.T) {
			s, err := rec.Scan()
			if err != nil || len(s.Hits) != 0 {
				t.Fatalf("redacted evidence has secrets: %+v %v", s.Hits, err)
			}
			if s.Literals != 5 || s.Views == 0 || s.Bytes == 0 || len(s.Files) != len(evidenceFiles()) {
				t.Fatalf("scan summary: %+v", s)
			}
		})
		c.Step("planted", func(t *testing.T) {
			encoded := base64.StdEncoding.EncodeToString([]byte(`{"jsonrpc":"2.0","id":1,"result":{"x":"` + planted + `"}}`))
			escaped, err := json.Marshal(map[string]string{"error": "dial " + dsn})
			if err != nil {
				t.Fatal(err)
			}
			for _, c := range []struct {
				file, content string
				rules         []string
				view          string
			}{
				{"planted-raw.txt", "leak " + planted + "\n", []string{"literal:unit:planted", "api-key"}, "raw"},
				{"planted-wire.jsonl", `{"response_bytes":"` + encoded + `"}` + "\n", []string{"literal:unit:planted", "api-key"}, "json>base64"},
				{"planted-escaped.jsonl", string(escaped) + "\n", []string{"literal:unit:dsn", "connection-url"}, "json"},
				{"planted-nested.jsonl", `{"body":"{\"secret\":\"hunter2-unregistered\"}"}` + "\n", []string{"field:secret"}, "json"},
				{"planted-field.log", `{"password":"x"}` + "\n", []string{"field:password"}, "raw"},
				{"planted-bearer.log", "Authorization: Bearer abcdef\n", []string{"bearer"}, "raw"},
				{"planted-url.log", "mysql://root@db/x\n", []string{"connection-url"}, "raw"},
				{"planted-key.log", "key " + fakeToken(9) + "\n", []string{"api-key"}, "raw"},
			} {
				path := filepath.Join(rec.Dir(), c.file)
				if err := os.WriteFile(path, []byte(c.content), 0o600); err != nil {
					t.Fatal(err)
				}
				s, err := rec.Scan()
				if rmErr := os.Remove(path); rmErr != nil {
					t.Fatal(rmErr)
				}
				if err != nil {
					t.Fatal(err)
				}
				for _, rule := range c.rules {
					if !slices.ContainsFunc(s.Hits, func(h ScanHit) bool {
						return h.File == filepath.Join("unit", EngineSQLite, c.file) && h.Rule == rule && h.Line == 1 && strings.HasPrefix(h.View, c.view)
					}) {
						t.Fatalf("%s: no %s hit in the %s view: %+v", c.file, rule, c.view, s.Hits)
					}
				}
				for _, h := range s.Hits {
					if h.File != filepath.Join("unit", EngineSQLite, c.file) {
						t.Fatalf("%s: a hit outside the planted file: %+v", c.file, h)
					}
				}
				summary, err := json.Marshal(s)
				if err != nil {
					t.Fatal(err)
				}
				for _, secret := range []string{planted, dsn, "hunter2-unregistered", "abcdef\"", "root@db"} {
					if bytes.Contains(summary, []byte(secret)) {
						t.Fatalf("%s: the scan summary repeats a secret", c.file)
					}
				}
			}
			outside := filepath.Join(t.TempDir(), "outside.json")
			if err := os.WriteFile(outside, []byte(`{"dsn":"`+planted+`"}`), 0o600); err != nil {
				t.Fatal(err)
			}
			tb := &errorTB{TB: t}
			s := rec.ScanSecrets(tb, outside)
			if len(s.Hits) == 0 || len(tb.errors) != len(s.Hits) || !strings.Contains(tb.errors[0], "outside.json") || len(tb.logs) != 1 {
				t.Fatalf("ScanSecrets did not report the extra file: %+v %v", s.Hits, tb.errors)
			}
			for _, e := range tb.errors {
				if strings.Contains(e, planted) {
					t.Fatal("ScanSecrets repeats the secret")
				}
			}
			if _, err := rec.Scan(filepath.Join(t.TempDir(), "missing.json")); err == nil {
				t.Fatal("a missing extra file was not an error")
			}
			if s, err := rec.Scan(); err != nil || len(s.Hits) != 0 {
				t.Fatalf("hits remain after removing the planted files: %+v %v", s.Hits, err)
			}
		})
	})
	if !passed {
		t.Fatal("the scan cell did not pass")
	}
}
