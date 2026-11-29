package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	_ "github.com/buildbetter-app/plugs/internal/storage/postgres"
	"github.com/buildbetter-app/plugs/internal/storage/sqlite"
	"github.com/buildbetter-app/plugs/internal/testclock"
)

// These pins identify the coordinator's SQLite backup, not a service path.
const s4ScratchSHA = "5af09b3b4f96d5fd89507b6754239c7bf071cf2386e1e3f3a15a32ced3f772b1"
const s4ScratchConfigSHA = "574abe76c9b417c0d61dee31f6c7c7e635bb28ea48f2a5a84d867729bf242288"

func s4ScratchFile(t *testing.T, path string) string {
	t.Helper()
	p, err := filepath.EvalSymlinks(path)
	if err != nil || !filepath.IsAbs(p) || !strings.HasPrefix(p, "/tmp/plug-swarm/") {
		t.Fatalf("expected a coordinator-staged scratch file: %q, %v", path, err)
	}
	info, err := os.Stat(p)
	if err != nil || !info.Mode().IsRegular() {
		t.Fatalf("scratch input must be a regular file: %q, %v", p, err)
	}
	return p
}

func s4FileDigest(t *testing.T, path string) string {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func stageUnmarkedScratch(t *testing.T, backup, expectedSHA string) string {
	t.Helper()
	source := s4ScratchFile(t, backup)
	if got := s4FileDigest(t, source); got != expectedSHA {
		t.Fatalf("scratch SQLite SHA-256 %s, expected %s", got, expectedSHA)
	}
	dest := filepath.Join(t.TempDir(), "ledger.db")
	// The coordinator supplies a completed backup. A WAL or rollback journal
	// with content would introduce unhashed input. Immutable read-only opening
	// also prevents SQLite from creating sidecars alongside the original.
	const script = `import pathlib, sqlite3, sys
p = pathlib.Path(sys.argv[1])
for suffix in ("-wal", "-journal"):
    sidecar = pathlib.Path(str(p) + suffix)
    if sidecar.exists() and sidecar.stat().st_size:
        raise ValueError("scratch backup has a nonempty journal")
src = sqlite3.connect(p.as_uri() + "?mode=ro&immutable=1", uri=True)
dst = sqlite3.connect(sys.argv[2])
try:
    src.backup(dst)
finally:
    dst.close()
    src.close()`
	if out, err := exec.CommandContext(t.Context(), "python3", "-I", "-c", script, source, dest).CombinedOutput(); err != nil {
		t.Fatalf("SQLite backup API: %v: %s", err, out)
	}
	if got := s4FileDigest(t, source); got != expectedSHA {
		t.Fatal("scratch source changed during backup")
	}
	return dest
}

func stockScratchConfig(t *testing.T, kind, dsn, project string) string {
	t.Helper()
	if strings.ContainsAny(dsn+project, "\r\n") {
		t.Fatal("invalid disposable config value")
	}
	source := s4ScratchFile(t, filepath.Join(filepath.Dir(os.Getenv("PLUG_S4_SCRATCH_SQLITE")), ".plug", "config.yaml"))
	data, err := os.ReadFile(source)
	if err != nil || fmt.Sprintf("%x", sha256.Sum256(data)) != s4ScratchConfigSHA {
		t.Fatalf("scratch config pin mismatch: %v", err)
	}
	lines := strings.Split(string(data), "\n")
	keys := map[string]string{"driver": kind, "dsn": dsn, "listen": "127.0.0.1:0", "project": project}
	for i, line := range lines {
		k, _, ok := strings.Cut(line, ":")
		if replacement, replace := keys[k]; ok && replace {
			lines[i] = k + ": " + replacement
			delete(keys, k)
		}
	}
	if len(keys) != 0 {
		t.Fatalf("missing scratch config keys: %v", slices.Sorted(maps.Keys(keys)))
	}
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, ".plug"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".plug", "config.yaml"), []byte(strings.Join(lines, "\n")), 0600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func s4ReadStore(t *testing.T, store driver.Store, visit func(driver.Record)) {
	t.Helper()
	ctx := t.Context()
	meta, err := store.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	r, err := store.Read(ctx, driver.View{Incarnation: meta.Incarnation, At: &meta.Head})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	var cursor *driver.Cursor
	for {
		page, err := r.Query(ctx, driver.Query{Limit: 128, Cursor: cursor})
		if err != nil {
			t.Fatal(err)
		}
		for _, row := range page.Items {
			visit(row)
		}
		if page.NextCursor == nil {
			return
		}
		cursor = page.NextCursor
	}
}

func scratchProjects(t *testing.T, db string) []string {
	t.Helper()
	store, err := (sqlite.Driver{}).Open(t.Context(), driver.Config{DSN: db})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	projects := map[string]bool{}
	meta, err := store.Meta(t.Context())
	if err != nil || meta.Head != model.Natural64(3080) {
		t.Fatalf("wrong unmarked scratch head: %s (%v)", meta.Head, err)
	}
	ontologyFound := false
	s4ReadStore(t, store, func(row driver.Record) {
		switch {
		case row.Ref.ID == model.ScopeMigrationMarkerID:
			t.Fatal("scratch ledger already has a scope migration marker")
		case row.Ref.ID == "ontology/beads-import":
			var src struct {
				Base                                json.RawMessage
				Overlays                            map[string]json.RawMessage
				MigrationRevision, CoverageRevision json.RawMessage
			}
			if err := json.Unmarshal(row.Body, &src); err != nil || len(src.Base) == 0 || src.CoverageRevision != nil {
				t.Fatalf("invalid or scope-marked scratch ontology: %v", err)
			}
			ontologyFound = true
			for p := range src.Overlays {
				projects[p] = true
			}
		case row.Kind == "bead":
			var body struct{ Project string }
			if err := json.Unmarshal(row.Body, &body); err != nil {
				t.Fatal(err)
			}
			if body.Project != "" {
				projects[body.Project] = true
			}
		}
	})
	if !ontologyFound || len(projects) == 0 {
		t.Fatal("missing installed ontology or projects")
	}
	return slices.Sorted(maps.Keys(projects))
}

func s4StockControl(t *testing.T) string {
	t.Helper()
	pin := os.Getenv("PLUG_S4_CONTROL_SHA256")
	if pin == "" {
		pin = deployedPlugSHA256
	}
	path := s4ScratchFile(t, os.Getenv("PLUG_CONTROL_BINARY"))
	dest := filepath.Join(t.TempDir(), "plug")
	if err := stageParityControl(path, dest, pin); err != nil {
		t.Fatal(err)
	}
	t.Logf("deployed stock SHA-256=%s candidate stock SHA-256=%s", pin, s4FileDigest(t, plugBinary(t)))
	return dest
}

func s4FreshPostgres(t *testing.T) string {
	t.Helper()
	return testclock.PostgresDSN(t)
}

func s4RunStock(t *testing.T, binary, endpoint, project string, args ...string) ([]byte, error) {
	t.Helper()
	base := []string{"--server", endpoint, "--project", project, "--json"}
	cmd := exec.CommandContext(t.Context(), binary, append(base, args...)...)
	cmd.Dir = t.TempDir()
	cmd.Env = append(os.Environ(), "PLUG_SERVER=", "PLUG_TOKEN=", "HOME="+cmd.Dir)
	return cmd.CombinedOutput()
}

type s4Order struct {
	First, All string
	Count      int
}

func s4OrderHash(t *testing.T, ids []string) string {
	t.Helper()
	raw, err := json.Marshal(ids)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), "python3", "-I", "-c", "import hashlib,json,sys; print(hashlib.sha256(json.dumps(json.load(sys.stdin)).encode()).hexdigest())")
	cmd.Stdin = bytes.NewReader(raw)
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(out))
}

func s4Ready(t *testing.T, binary, endpoint string, projects []string) map[string]s4Order {
	t.Helper()
	orders := map[string]s4Order{}
	for _, project := range projects {
		ids := []string{}
		seen, cursors := map[string]bool{}, map[string]bool{}
		var first, cursor string
		for {
			args := []string{"ready"}
			if cursor != "" {
				args = append(args, "--cursor", cursor)
			}
			raw, err := s4RunStock(t, binary, endpoint, project, args...)
			if err != nil {
				t.Fatalf("stock ready project=%q: %v, response bytes=%d sha256=%s", project, err, len(raw), s4SHA(raw))
			}
			var page struct {
				Items      *[]struct{ ID string }
				NextCursor *string
			}
			if err := json.Unmarshal(raw, &page); err != nil || page.Items == nil {
				t.Fatalf("invalid ready page project=%q: %v", project, err)
			}
			for _, row := range *page.Items {
				if row.ID == "" || seen[row.ID] {
					t.Fatalf("empty or repeated ready ID in project %q", project)
				}
				seen[row.ID] = true
				ids = append(ids, row.ID)
			}
			if first == "" {
				first = s4OrderHash(t, ids)
			}
			if page.NextCursor == nil {
				break
			}
			cursor = *page.NextCursor
			if cursor == "" || cursors[cursor] || len(*page.Items) == 0 {
				t.Fatalf("invalid ready continuation in project %q", project)
			}
			cursors[cursor] = true
		}
		o := s4Order{first, s4OrderHash(t, ids), len(ids)}
		orders[project] = o
		t.Logf("ready project=%q count=%d cli_first_sha256=%s complete_order_sha256=%s", project, o.Count, o.First, o.All)
	}
	return orders
}

func s4JSON(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func s4SHA(raw []byte) string { return fmt.Sprintf("%x", sha256.Sum256(raw)) }
