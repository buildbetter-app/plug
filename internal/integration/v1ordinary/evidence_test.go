package v1ordinary_test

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
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

// Cell IDs of the V1 ordinary leaf.
const (
	cellO1  = "O1-brief"
	cellO2  = "O2-close-alias"
	cellO3  = "O3-permits"
	cellO4  = "O4-generated-gate"
	cellO5  = "O5-protected-fields"
	cellO6I = "O6-fixed-reads/I"
	cellO6L = "O6-fixed-reads/L"
	cellO4N = "O4-generated-gate/N"
	cellO5N = "O5-protected-fields/N"
)

var cellIDs = []string{cellO1, cellO2, cellO3, cellO4, cellO4N, cellO5, cellO5N, cellO6I, cellO6L}

// testedProfiles names the profile a cell qualifies when it differs from the
// profile it binds first: the /N cells set up on Profile I and test on N.
var testedProfiles = map[string]hostOptions{cellO4N: profileN, cellO5N: profileN}

func testedProfile(cell string) hostOptions {
	if profile, ok := testedProfiles[cell]; ok {
		return profile
	}
	return profileFor(cell)
}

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
	Cell     string    `json:"cell"`
	Engine   string    `json:"engine"`
	Status   string    `json:"status"`
	Host     string    `json:"host,omitempty"`
	Profile  string    `json:"profile,omitempty"`
	Reason   string    `json:"reason,omitempty"`
	Proof    string    `json:"proof,omitempty"`
	Started  time.Time `json:"started"`
	Finished time.Time `json:"finished"`
	Steps    int       `json:"steps"`
	RedSteps []string  `json:"red_steps,omitempty"`
	// Deviations are documented departures from the binding design's cell
	// shape, each with the step that shows why. A cell with a deviation is
	// never PASS.
	Deviations []string `json:"deviations,omitempty"`
	// NotRun lists designed checks this host cannot reach on the public wire,
	// each with its reason and the unit coverage that exercises it instead.
	// The cell's status covers only what it executed.
	NotRun []string `json:"not_run,omitempty"`
}

// runCell runs one cell on both engines, each on a fresh store and one host,
// and writes PASS or RED for every engine it ran.
func runCell(t *testing.T, cell string, run func(*fixture)) {
	t.Helper()
	for _, name := range engineNames {
		sink := sinkFor(t, name)
		started := time.Now().UTC()
		var f *fixture
		ok := t.Run(name, func(t *testing.T) {
			f = newFixture(t, cell, openEngine(t, name), sink)
			run(f)
		})
		result := cellResult{Cell: cell, Engine: name, Status: "PASS", Proof: "public-wire loopback HTTP", Started: started, Finished: time.Now().UTC()}
		if f != nil {
			result.Host, result.Steps, result.RedSteps, result.Deviations = "v1-profile-"+profileName(testedProfile(cell)), f.steps, f.redSteps, f.deviations
			result.Profile, result.NotRun = profileName(testedProfile(cell)), f.notRunChecks
		}
		switch {
		case !ok:
			result.Status = "RED"
			result.Reason = "an assertion failed; see steps.jsonl and the go test log"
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
				cells = append(cells, cellResult{Cell: cell, Engine: name, Status: "NOT_RUN", Reason: "not executed in this run"})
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

func buildName() string { return "v1-extension-host" }

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for key := range m {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}
