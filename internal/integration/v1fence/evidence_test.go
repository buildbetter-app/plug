package v1fence_test

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/publication"
)

// evidence writes one cell's files under TEST_UNDECLARED_OUTPUTS_DIR (or a
// temporary directory) and records the cell status at cleanup: PASS only when
// every assertion of the executed cell held, otherwise RED.
type evidence struct {
	t      *testing.T
	cell   string
	engine string
	dir    string
	mu     sync.Mutex
	files  map[string]string
	notes  []string
	start  time.Time
	// attached sources are written at finish, also when the cell fails.
	recorder interface{ Events() []publication.Event }
	calls    *journal
	extra    map[string]func() any
}

type cellRecord struct {
	Cell     string            `json:"cell"`
	Engine   string            `json:"engine"`
	Test     string            `json:"test"`
	Status   string            `json:"status"`
	Started  time.Time         `json:"started"`
	Finished time.Time         `json:"finished"`
	Files    map[string]string `json:"files"`
	Notes    []string          `json:"notes"`
	// TransientRefusals counts the transient time-limit refusals that
	// setupCall classified and resent for this cell's setup steps; every
	// refusal it saw is in transient-refusals.json.
	TransientRefusals int `json:"transient_refusals"`
}

func outputRoot(t *testing.T) string {
	if root := os.Getenv("TEST_UNDECLARED_OUTPUTS_DIR"); root != "" {
		return root
	}
	return t.TempDir()
}

func newEvidence(t *testing.T, cell, engine string) *evidence {
	t.Helper()
	dir := filepath.Join(outputRoot(t), "v1fence", cell, engine)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	e := &evidence{t: t, cell: cell, engine: engine, dir: dir, files: map[string]string{}, start: time.Now().UTC()}
	t.Cleanup(e.finish)
	return e
}

// write stores value as indented JSON and returns its path. Callers never
// pass bearer material; DSNs are redacted defensively.
func (e *evidence) write(name string, value any) string {
	e.t.Helper()
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		e.t.Fatal(err)
	}
	data = []byte(redactDSN(string(data)) + "\n")
	path := filepath.Join(e.dir, strings.ReplaceAll(name, "/", "_")+".json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		e.t.Fatal(err)
	}
	e.mu.Lock()
	e.files[filepath.Base(path)] = digest(data)
	e.mu.Unlock()
	return path
}

// writeQuiet is write for cleanup: it records failures instead of failing.
func (e *evidence) writeQuiet(name string, value any) {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		e.note("evidence %s: %v", name, err)
		return
	}
	data = []byte(redactDSN(string(data)) + "\n")
	path := filepath.Join(e.dir, strings.ReplaceAll(name, "/", "_")+".json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		e.note("evidence %s: %v", name, err)
		return
	}
	e.mu.Lock()
	e.files[filepath.Base(path)] = digest(data)
	e.mu.Unlock()
}

func (e *evidence) note(format string, args ...any) {
	e.mu.Lock()
	e.notes = append(e.notes, fmt.Sprintf(format, args...))
	e.mu.Unlock()
}

// attach registers the trace recorder and wire journal written at finish.
func (e *evidence) attach(recorder interface{ Events() []publication.Event }, calls *journal) {
	e.mu.Lock()
	e.recorder, e.calls = recorder, calls
	e.mu.Unlock()
}

// attachValue registers a value computed and written at finish.
func (e *evidence) attachValue(name string, value func() any) {
	e.mu.Lock()
	if e.extra == nil {
		e.extra = map[string]func() any{}
	}
	e.extra[name] = value
	e.mu.Unlock()
}

func (e *evidence) finish() {
	e.mu.Lock()
	recorder, calls, extra := e.recorder, e.calls, e.extra
	e.mu.Unlock()
	if recorder != nil {
		e.writeQuiet("trace", recorder.Events())
	}
	if calls != nil {
		e.writeQuiet("wire", calls.all())
	}
	for name, value := range extra {
		e.writeQuiet(name, value())
	}
	transient := transientLogFor(e.t).all()
	retried := 0
	for _, note := range transient {
		if note.Transient {
			retried++
		}
	}
	if len(transient) != 0 {
		e.writeQuiet("transient-refusals", transient)
	}
	status := "PASS"
	if e.t.Failed() {
		status = "RED"
	}
	e.mu.Lock()
	record := cellRecord{Cell: e.cell, Engine: e.engine, Test: e.t.Name(), Status: status, Started: e.start, Finished: time.Now().UTC(), Files: map[string]string{}, Notes: append([]string(nil), e.notes...), TransientRefusals: retried}
	for name, sum := range e.files {
		record.Files[name] = sum
	}
	e.mu.Unlock()
	names := make([]string, 0, len(record.Files))
	for name := range record.Files {
		names = append(names, name)
	}
	sort.Strings(names)
	data, err := json.MarshalIndent(record, "", "  ")
	if err != nil {
		return
	}
	_ = os.WriteFile(filepath.Join(e.dir, "cell.json"), append(data, '\n'), 0o600)
}
