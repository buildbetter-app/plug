package v1adapt_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

// Cell IDs of the v1-adapt task (brief 70).
const (
	cellAD1 = "AD1-policy-digest"
	cellAD2 = "AD2-authority"
	cellAD3 = "AD3-obligation"
	cellAD4 = "AD4-no-tx-store-reads"
)

// cellIDs is the catalog of the brief's cells. Every engine's cells.json
// lists all of them.
var cellIDs = []string{cellAD1, cellAD2, cellAD3, cellAD4}

// cellProofs maps each implemented cell to what its evidence proves and
// through which routes. Each cell file registers its own cell with
// registerCell, so a catalogued cell without a registration is reported
// NOT_RUN as not implemented in this package.
var cellProofs = map[string]string{}

// registerCell records that this package implements cell, with its proof.
// Cell files call it from a package-level variable initializer.
func registerCell(cell, proof string) bool {
	if !slices.Contains(cellIDs, cell) {
		panic("v1adapt: cell " + cell + " is not catalogued")
	}
	cellProofs[cell] = proof
	return true
}

// Route labels (DESIGN 6.1). Every step line names the route it used, so a
// pass on a labelled direct route never reads as a public-wire pass.
const (
	// routeWire is one JSON-RPC request over loopback HTTP to the host's real
	// handler, with no retry.
	routeWire = "public-wire"
	// routeGoAPI is a direct call of an exported adapter API (AD2: the
	// Authority adapter's Decide; there is no public attest decision method).
	routeGoAPI = "go-api"
	// routeReadback is a labelled direct read of the store or of host state.
	routeReadback = "readback"
	// routeConstruction is the construction of an adapter from explicit
	// inputs, outside any request.
	routeConstruction = "construction"
	// routeDirectHook is a labelled direct call of the obligation hook a
	// v1attestcompose.Attestation returns, outside any request (AD3 and AD4:
	// the second consumption, which the public route refuses earlier).
	routeDirectHook = "direct-hook"
	// routeLocal is a step that runs only in the test process: the virtual
	// authenticator's assertion, and AD4's tripwire controls.
	routeLocal = "local"
)

// cellFile is the per-cell evidence file name; cell IDs may contain "/".
func cellFile(cell string) string { return strings.ReplaceAll(cell, "/", "_") + ".json" }

type object = map[string]any

// evidence appends evidence lines for one engine under
// <root>/<engine>/. Every write is serialized; concurrent cells or requests
// never interleave a line.
type evidence struct {
	mu  sync.Mutex
	dir string
}

// sinkFor opens the evidence directory of one engine. Cells run
// sequentially, so each cell owns its sink while it runs.
func sinkFor(t *testing.T, engineName string) *evidence {
	t.Helper()
	if evidenceRoot == "" {
		t.Fatal("evidence root is not initialized; TestMain must run")
	}
	sink := &evidence{dir: filepath.Join(evidenceRoot, engineName)}
	if err := os.MkdirAll(filepath.Join(sink.dir, "cells"), 0o700); err != nil {
		t.Fatal(err)
	}
	return sink
}

func (e *evidence) append(name string, line any) error {
	raw, err := json.Marshal(line)
	if err != nil {
		return err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	h, err := os.OpenFile(filepath.Join(e.dir, name), os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	_, err = h.Write(append(raw, '\n'))
	if closeErr := h.Close(); err == nil {
		err = closeErr
	}
	return err
}

func (e *evidence) save(name string, value any) error {
	raw, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	return os.WriteFile(filepath.Join(e.dir, name), append(raw, '\n'), 0o600)
}

// Evidence keeps exact bytes unless a credential-shaped member or connection
// URL needs redaction; assertions always use the original bytes.
var credentialFields = regexp.MustCompile(`(?i)("(?:token|accessToken|refreshToken|apiKey|authorization|dsn|databaseUrl|password)"[[:space:]]*:[[:space:]]*)"([^"\\]|\\.)*"`)
var connectionURLs = regexp.MustCompile(`(?i)(?:postgres(?:ql)?|sqlite|mysql|file)://[^"[:space:]]+`)
var bearerTokens = regexp.MustCompile(`plg_k_[0-9a-f]{32}_[A-Za-z0-9_-]{43}`)

// challengeHandles matches a step-up challenge handle. Evidence keeps its
// SHA-256 ("sha256:<hex>") instead of the handle, so begin, complete and
// the attest call can still be matched.
var challengeHandles = regexp.MustCompile(`("challengeId"[[:space:]]*:[[:space:]]*)"([^"\\]*)"`)

func hashChallengeHandles(raw []byte) []byte {
	return challengeHandles.ReplaceAllFunc(raw, func(match []byte) []byte {
		parts := challengeHandles.FindSubmatch(match)
		out := append([]byte{}, parts[1]...)
		return append(out, []byte(`"sha256:`+sha256Hex(parts[2])+`"`)...)
	})
}

func sha256Hex(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// redact returns the evidence form of original and records the SHA-256 of
// the original whenever it differs.
func (f *fixture) redact(step, field string, original []byte) string {
	redacted := credentialFields.ReplaceAll(original, []byte(`${1}"<redacted>"`))
	redacted = connectionURLs.ReplaceAll(redacted, []byte("<redacted>"))
	redacted = bearerTokens.ReplaceAll(redacted, []byte("<redacted-bearer>"))
	redacted = hashChallengeHandles(redacted)
	if !bytes.Equal(redacted, original) {
		f.record("redactions.jsonl", object{"cell": f.cell, "engine": f.engine.name, "step": step, "field": field, "original_sha256": sha256Hex(original)})
	}
	return string(redacted)
}

func (f *fixture) record(name string, line any) {
	f.t.Helper()
	if err := f.sink.append(name, line); err != nil {
		f.t.Fatalf("write evidence %s: %v", name, err)
	}
}

// cellResult is the per-cell, per-engine status file aggregated by TestMain.
type cellResult struct {
	Cell   string `json:"cell"`
	Engine string `json:"engine"`
	Status string `json:"status"`
	// Hosts are the host compositions the cell bound, in order.
	Hosts    []string  `json:"hosts,omitempty"`
	Reason   string    `json:"reason,omitempty"`
	Proof    string    `json:"proof,omitempty"`
	Routes   []string  `json:"routes,omitempty"`
	Started  time.Time `json:"started"`
	Finished time.Time `json:"finished"`
	Steps    int       `json:"steps"`
	RedSteps []string  `json:"red_steps,omitempty"`
	// Deviations are documented departures from the binding design's cell
	// shape, each with the step that shows why. A cell with a deviation is
	// never PASS.
	Deviations []string `json:"deviations,omitempty"`
}

// runCell runs one cell on both engines, each on a fresh store and stock
// Profile I host, and writes PASS or RED for every engine it ran.
func runCell(t *testing.T, cell string, run func(*fixture)) {
	t.Helper()
	runCellOn(t, cell, newFixture, run)
}

// fixtureBuilder opens a fresh store on one engine and composes the cell's
// host on it.
type fixtureBuilder func(t *testing.T, cell string, e engine, sink *evidence) *fixture

// runCellOn runs one cell on both engines, each on a fresh store and the
// host build composes, and writes PASS or RED for every engine it ran.
func runCellOn(t *testing.T, cell string, build fixtureBuilder, run func(*fixture)) {
	t.Helper()
	if _, registered := cellProofs[cell]; !registered {
		t.Fatalf("cell %s is not registered with registerCell", cell)
	}
	for _, name := range engineNames {
		sink := sinkFor(t, name)
		started := time.Now().UTC()
		var f *fixture
		ok := t.Run(name, func(t *testing.T) {
			f = build(t, cell, openEngine(t, name), sink)
			run(f)
		})
		result := cellResult{Cell: cell, Engine: name, Status: "PASS", Proof: cellProofs[cell], Started: started, Finished: time.Now().UTC()}
		if f != nil {
			result.Hosts, result.Steps, result.RedSteps, result.Deviations = f.hosts, f.steps, f.redSteps, f.deviations
			result.Routes = sortedKeys(f.routes)
		}
		switch {
		case !ok:
			result.Status = "RED"
			result.Reason = "an assertion failed; see red_steps, steps.jsonl and the go test log"
		case len(result.RedSteps) != 0:
			result.Status = "RED"
			result.Reason = "a step recorded RED; see steps.jsonl"
		case len(result.Deviations) != 0:
			// PASS is only for a fully executed cell that matches the binding
			// design; a documented deviation does not match it.
			result.Status = "RED"
			result.Reason = "the cell deviates from the binding design; see deviations and steps.jsonl"
		}
		if err := sink.save(filepath.Join("cells", cellFile(cell)), result); err != nil {
			t.Error(err)
		}
	}
}

// aggregateCells writes <root>/<engine>/cells.json with every cell ID, the
// literal status and the SHA-256 of each evidence file.
func aggregateCells(root string) error {
	var errs []error
	for _, name := range engineNames {
		dir := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Join(dir, "cells"), 0o700); err != nil {
			return err
		}
		cells := []cellResult{}
		for _, cell := range cellIDs {
			raw, err := os.ReadFile(filepath.Join(dir, "cells", cellFile(cell)))
			if errors.Is(err, fs.ErrNotExist) {
				reason := "not executed in this run"
				if _, registered := cellProofs[cell]; !registered {
					reason = "not implemented in this package yet"
				}
				cells = append(cells, cellResult{Cell: cell, Engine: name, Status: "NOT_RUN", Reason: reason})
				continue
			}
			if err != nil {
				errs = append(errs, err)
				continue
			}
			var result cellResult
			if err := json.Unmarshal(raw, &result); err != nil {
				errs = append(errs, fmt.Errorf("%s/%s: %w", name, cell, err))
				continue
			}
			cells = append(cells, result)
		}
		files := map[string]string{}
		entries, err := os.ReadDir(dir)
		if err != nil {
			return err
		}
		for _, entry := range entries {
			if entry.IsDir() || entry.Name() == "cells.json" {
				continue
			}
			raw, err := os.ReadFile(filepath.Join(dir, entry.Name()))
			if err != nil {
				return err
			}
			files[entry.Name()] = sha256Hex(raw)
		}
		out := object{"engine": name, "build": buildName(), "cells": cells, "evidence_sha256": files}
		raw, err := json.MarshalIndent(out, "", "  ")
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(dir, "cells.json"), append(raw, '\n'), 0o600); err != nil {
			return err
		}
	}
	return errors.Join(errs...)
}

// writeNotRunCells records NOT_RUN for every cell when the engine fixture
// itself could not start.
func writeNotRunCells(root, reason string) error {
	for _, name := range engineNames {
		dir := filepath.Join(root, name)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
		cells := []cellResult{}
		for _, cell := range cellIDs {
			cells = append(cells, cellResult{Cell: cell, Engine: name, Status: "NOT_RUN", Reason: reason})
		}
		raw, err := json.MarshalIndent(object{"engine": name, "build": buildName(), "cells": cells}, "", "  ")
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(dir, "cells.json"), append(raw, '\n'), 0o600); err != nil {
			return err
		}
	}
	return nil
}

func buildName() string { return "v1-adapt-cells" }

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for key := range m {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

// check collects the mismatches of one non-wire step. Its verdict is its
// own: an earlier failed step never makes it RED, and a mismatch here never
// hides behind a pass elsewhere.
type check struct {
	problems []string
	// data holds the observed values the step line records.
	data object
}

// expect records a mismatch unless ok.
func (c *check) expect(ok bool, format string, args ...any) {
	if !ok {
		c.problems = append(c.problems, fmt.Sprintf(format, args...))
	}
}

// note records an observed value on the step line.
func (c *check) note(name string, value any) { c.data[name] = value }

// local runs one step that is not a public-wire request (go-api, readback
// or construction) and records its line in steps.jsonl with its route and
// literal verdict. Mismatches collected with check.expect fail the test
// without stopping the cell, so every later step still runs and records its
// own verdict; a fatal assertion inside run stops the cell and the step is
// RED.
func (f *fixture) local(step, route string, run func(c *check)) bool {
	f.t.Helper()
	f.steps++
	f.routes[route] = true
	f.labelStep(step)
	c := &check{data: object{}}
	done := false
	started := time.Now().UTC()
	defer func() {
		verdict := "PASS"
		if !done || len(c.problems) != 0 {
			verdict = "RED"
			f.redSteps = append(f.redSteps, step)
		}
		line := object{"cell": f.cell, "engine": f.engine.name, "host": f.hostName, "step": step, "route": route,
			"started": started, "finished": time.Now().UTC(), "verdict": verdict}
		if len(c.problems) != 0 {
			line["problems"] = c.problems
		}
		if !done {
			line["stopped"] = "a fatal assertion stopped the step; see the go test log"
		}
		for name, value := range c.data {
			line[name] = value
		}
		f.record("steps.jsonl", line)
	}()
	run(c)
	if len(c.problems) != 0 {
		f.t.Errorf("%s: %s", step, strings.Join(c.problems, "; "))
	}
	done = true
	return len(c.problems) == 0
}

// labelStep names the store-level calls of the step that follows on the AD4
// strict wrapper ("flow:<step>", "controls:<step>"); it does nothing without
// a wrapper or a label prefix.
func (f *fixture) labelStep(step string) {
	if f.full != nil && f.labelPrefix != "" {
		f.full.phase(f.labelPrefix + step)
	}
}

// deviate records a documented departure from the binding design's cell
// shape in the cell result and the step log. A deviation is never a PASS:
// its step verdict is DEVIATION and runCell refuses PASS for the cell.
func (f *fixture) deviate(step, reason string) {
	f.deviations = append(f.deviations, reason)
	f.record("steps.jsonl", object{"cell": f.cell, "engine": f.engine.name, "host": f.hostName, "step": step, "kind": "deviation", "reason": reason, "verdict": "DEVIATION"})
}
