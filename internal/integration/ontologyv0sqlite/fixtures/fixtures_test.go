package fixtures_test

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/api/wire"
	"github.com/buildbetter-app/plugs/internal/cli"
	"github.com/buildbetter-app/plugs/internal/client"
	"github.com/buildbetter-app/plugs/internal/core/dumpformat"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/restore"
	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/internal/plugins/authnapikey"
	"github.com/buildbetter-app/plugs/internal/server/authn"
	"github.com/buildbetter-app/plugs/internal/server/composition"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

const project = "v0-fixture"
const sourceID = "ontology/v0-fixture"
const scopeID = "v0-scope"
const archiveChallenge = "v0-fixture-presence"
const archiveProof = "disposable archive fixture"

const fixturePackage = "internal/integration/ontologyv0sqlite/fixtures"

func TestFixtures(t *testing.T) {
	mode := os.Getenv("V0_FIXTURE_MODE")
	if mode == "" {
		runFixtures(t)
		return
	}
	root, err := filepath.EvalSymlinks(os.Getenv("V0_FIXTURE_ROOT"))
	must(t, err)
	if !filepath.IsAbs(root) || !strings.HasPrefix(filepath.Base(root), "capture-") {
		t.Fatal("child requires the private fixture capture directory")
	}
	switch mode {
	case "serve":
		serve(t, root)
	case "cli":
		runCLI(t, root)
	case "seed":
		makeSeed(t, root)
	case "local-typed":
		localRefusal(t, root)
	default:
		t.Fatal("unknown fixture command")
	}
}

func runFixtures(t *testing.T) {
	root := os.Getenv("V0_FIXTURE_EVIDENCE")
	packOutputs := root == ""
	if packOutputs {
		root = os.Getenv("TEST_UNDECLARED_OUTPUTS_DIR")
	} else {
		canonical, err := filepath.EvalSymlinks(root)
		must(t, err)
		if !strings.HasPrefix(canonical, "/tmp/plug-generalized-ontology-reviews-") || filepath.Base(canonical) != "leaf-fixtures" {
			t.Fatal("explicit evidence must select the disposable leaf-fixtures directory")
		}
	}
	if !filepath.IsAbs(root) {
		t.Fatal("fixture capture output directory is unavailable")
	}
	must(t, os.MkdirAll(root, 0700))
	root, err := filepath.EvalSymlinks(root)
	must(t, err)
	binary, err := os.Executable()
	must(t, err)
	python, err := exec.LookPath("python3")
	must(t, err)
	runfiles := filepath.Join(os.Getenv("TEST_SRCDIR"), os.Getenv("TEST_WORKSPACE"))
	if !filepath.IsAbs(runfiles) {
		t.Fatal("fixture runfiles are unavailable")
	}
	home, err := os.MkdirTemp(os.Getenv("TEST_TMPDIR"), "fixture-private-")
	must(t, err)
	defer os.RemoveAll(home)
	catalog, err := wire.DefaultCatalog()
	must(t, err)
	names := []string{}
	for _, desc := range catalog.Descriptors() {
		names = append(names, desc.Name)
	}
	catalogFile := filepath.Join(home, "catalog-methods.json")
	must(t, os.WriteFile(catalogFile, encode(t, names), 0600))
	cmd := exec.CommandContext(t.Context(), python, filepath.Join(runfiles, fixturePackage, "run_fixtures.py"),
		root, binary, filepath.Join(runfiles, os.Getenv("V0_FIXTURE_PLUG")),
		filepath.Join(runfiles, os.Getenv("V0_FIXTURE_REHEARSAL")), catalogFile)
	cmd.Dir = home
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + home, "TMPDIR=" + home}
	if packOutputs {
		cmd.Env = append(cmd.Env, "V0_FIXTURE_BUNDLE=1")
	}
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	must(t, cmd.Run())
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func localPath(t *testing.T, root, name string) string {
	t.Helper()
	path := filepath.Clean(os.Getenv(name))
	if !filepath.IsAbs(path) || !strings.HasPrefix(path, root+string(filepath.Separator)) {
		t.Fatalf("%s must be inside the fixture evidence root", name)
	}
	parent, err := filepath.EvalSymlinks(filepath.Dir(path))
	must(t, err)
	if parent != filepath.Dir(path) {
		t.Fatalf("%s must have a canonical parent", name)
	}
	if info, err := os.Lstat(path); err == nil && info.Mode()&os.ModeSymlink != 0 {
		t.Fatalf("%s must never follow symlinks", name)
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		must(t, err)
	}
	return path
}

func loopback(t *testing.T, endpoint string) {
	t.Helper()
	u, err := url.Parse(endpoint)
	must(t, err)
	if u.Scheme != "http" || u.Hostname() != "127.0.0.1" || u.Port() == "" || u.Port() == "7788" || u.Port() == "55433" ||
		u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		t.Fatal("fixture endpoints must use an isolated loopback port")
	}
}

func serve(t *testing.T, root string) {
	ctx := t.Context()
	db := localPath(t, root, "V0_FIXTURE_DB")
	cfg := composition.Config{Driver: "sqlite", DSN: db, Project: project, Address: composition.DefaultAddress, AuthMode: "anonymous"}
	cfg.RestorePresence = restore.PresenceVerifierFunc(func(_ context.Context, method, digest string, p restore.Presence) error {
		_, err := hex.DecodeString(digest)
		allowed := slices.Contains([]string{"admin.dump", "admin.restore.begin", "admin.restore.chunk", "admin.restore.finish"}, method)
		if !allowed || len(digest) != 64 || err != nil || p["mode"] != "presence_check" || p["challenge"] != archiveChallenge || p["proof"] != archiveProof {
			return errors.New("fixture archive presence refused")
		}
		return nil
	})
	switch os.Getenv("V0_FIXTURE_PROFILE") {
	case "stock":
	case "genesis":
		cfg.NativeImportOntology = true
	case "stored", "scoped", "scoped-archive":
		cfg.Ontology = &composition.OntologyConfig{Source: service.StaticOntologySource(model.RefByID(sourceID, "0"))}
		if os.Getenv("V0_FIXTURE_PROFILE") != "stored" {
			cfg.DefaultScope = &model.ScopeSelector{Type: "collection", ID: scopeID}
		}
		if os.Getenv("V0_FIXTURE_PROFILE") == "scoped" {
			owner := model.PrincipalRef{Kind: "user", ID: "user:v0-fixture"}
			keys := authnapikey.New(authnapikey.Config{})
			issued, err := keys.Issue(owner, time.Now().Add(time.Hour))
			must(t, err)
			// The launcher creates a fresh private home and consumes this file
			// before sending an authenticated fixture request.
			must(t, handoffBearer(issued.Token))
			cfg.AuthMode = "authenticated"
			cfg.Auth = authn.Config{Provider: keys}
			cfg.NodeReadAccess = func(_ context.Context, by model.PrincipalRef, _ driver.Reader, _ model.Ref) error {
				if by.Kind != owner.Kind || by.ID != owner.ID {
					return &model.Error{Data: model.ErrorData{Code: "forbidden"}}
				}
				return nil
			}
			cfg.Ontology.AuthorizeRead = func(_ context.Context, by model.PrincipalRef, _ model.ResourceRef, _ string) error {
				if by.Kind != owner.Kind || by.ID != owner.ID {
					return &model.Error{Data: model.ErrorData{Code: "forbidden"}}
				}
				return nil
			}
		}
	default:
		t.Fatal("unknown fixture profile")
	}
	rt, err := composition.Open(ctx, cfg)
	must(t, err)
	defer func() { _ = rt.Close(context.Background()) }()
	meta, err := rt.Store.Meta(ctx)
	must(t, err)
	probe, err := sql.Open("sqlite", (&url.URL{Scheme: "file", Path: db, RawQuery: "mode=ro"}).String())
	must(t, err)
	var sqliteVersion string
	err = probe.QueryRowContext(ctx, "SELECT sqlite_version()").Scan(&sqliteVersion)
	must(t, errors.Join(err, probe.Close()))
	listener, err := rt.Listen(ctx, composition.DefaultAddress, nil)
	must(t, err)
	address := listener.Addr().String()
	endpoint := "http://" + address
	loopback(t, endpoint)
	err = json.NewEncoder(os.Stdout).Encode(map[string]any{
		"endpoint": endpoint, "storeId": meta.StoreID, "incarnation": meta.Incarnation,
		"fixtureFile": filepath.Base(db), "head": meta.Head, "sqlite": sqliteVersion, "go": runtime.Version(),
	})
	must(t, err)
	done := make(chan error, 1)
	go func() { done <- listener.Serve() }()
	_, err = io.Copy(io.Discard, os.Stdin)
	must(t, err)
	must(t, rt.Close(ctx))
	if serveErr := <-done; serveErr != nil && !errors.Is(serveErr, net.ErrClosed) && !errors.Is(serveErr, context.Canceled) && !errors.Is(serveErr, http.ErrServerClosed) {
		must(t, serveErr)
	}
}

func handoffBearer(bearer string) error {
	home := os.Getenv("HOME")
	if !filepath.IsAbs(home) {
		return errors.New("fixture bearer handoff requires a private home")
	}
	file, err := os.OpenFile(filepath.Join(home, ".fixture-bearer"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return errors.New("create fixture bearer handoff")
	}
	_, writeErr := io.WriteString(file, bearer)
	if err := errors.Join(writeErr, file.Close()); err != nil {
		return errors.New("write fixture bearer handoff")
	}
	return nil
}

func localRefusal(t *testing.T, root string) {
	db := localPath(t, root, "V0_FIXTURE_DB")
	local, err := cli.OpenLocal(t.Context(), cli.LocalConfig{
		Factory: cli.SQLiteFactory,
		Storage: cli.StorageConfig{Driver: "sqlite", DSN: db},
	})
	if local != nil {
		_ = local.Close()
		t.Fatal("migrated fixture unexpectedly opened through the local client")
	}
	var refusal *model.Error
	if !errors.As(err, &refusal) || refusal.Data.Code != model.CodeUnsupported {
		t.Fatalf("unexpected local CLI opener result: %v", err)
	}
	must(t, json.NewEncoder(os.Stdout).Encode(map[string]any{
		"code": refusal.Data.Code, "message": refusal.Message, "hint": refusal.Data.Hint,
	}))
}

func runCLI(t *testing.T, root string) {
	endpoint := os.Getenv("V0_FIXTURE_URL")
	loopback(t, endpoint)
	transport, err := client.NewHTTP(client.HTTPConfig{Server: endpoint})
	must(t, err)
	defer transport.Close()
	c, err := client.New(transport, project, "v0-fixture-archive")
	must(t, err)
	if os.Getenv("V0_FIXTURE_PROFILE") == "scoped-archive" {
		c, err = client.NewScoped(transport, model.ScopeSelector{Type: "collection", ID: scopeID}, "v0-fixture-archive")
		must(t, err)
	}
	session := &cli.Session{Client: c, Out: os.Stdout, Err: os.Stderr, JSON: true,
		HumanPresence: map[string]any{"mode": "presence_check", "challenge": archiveChallenge, "proof": archiveProof}}
	path := localPath(t, root, "V0_FIXTURE_ARCHIVE")
	must(t, session.Run(t.Context(), []string{"dump", "--output", path, "--history", os.Getenv("V0_FIXTURE_HISTORY")}))
}

func makeSeed(t *testing.T, root string) {
	path := localPath(t, root, "V0_FIXTURE_ARCHIVE")
	input, err := os.Open(localPath(t, root, "V0_FIXTURE_TEMPLATE"))
	must(t, err)
	defer input.Close()
	archive, err := dumpformat.Read(input)
	must(t, err)
	defer archive.ReleaseNativeDecoded()
	manifest := archive.Manifest()
	if manifest.NativeHead != "0" || manifest.History != "head" || manifest.RecordCount != 0 {
		t.Fatal("seed archive requires a fresh public dump template")
	}
	// This authors offline input for the public native restore protocol. It
	// creates no database or derived rows. The two fixed years put both records
	// outside the 48-hour window and deliberately invert their priorities.
	type row struct {
		Ref      model.Ref       `json:"ref"`
		Kind     string          `json:"kind"`
		Revision model.Revision  `json:"revision"`
		Body     json.RawMessage `json:"body"`
	}
	rows := []row{{model.RefByID(sourceID, "0"), "ontology", "1", encode(t, ontology.Source{Base: ontology.DefaultDocument()})}}
	for i, record := range []struct {
		id, title string
		priority  int
	}{
		{"v0-old-first", "Old P3 first", 3},
		{"v0-old-second", "Old P0 second", 0},
	} {
		at := time.Date(2020+i, 1, 1, 0, 0, 0, 0, time.UTC)
		rows = append(rows, row{model.RefByID(record.id, "0"), "bead", "1", encode(t, map[string]any{
			"id": record.id, "type": "issue", "project": project, "createdAt": at, "updatedAt": at,
			"fields": map[string]any{"title": record.title, "status": "todo", "priority": record.priority, "template": false},
		})})
	}
	var records, versions bytes.Buffer
	for _, record := range rows {
		must(t, json.NewEncoder(&records).Encode(record))
		must(t, json.NewEncoder(&versions).Encode(driver.Version{
			Ref: record.Ref, Revision: record.Revision, Base: true, Body: record.Body,
			CreatedAt: time.Date(2021, 1, 1, 0, 0, 0, 0, time.UTC), Principal: model.PrincipalRef{Kind: "anonymous", ID: "anonymous"},
		}))
	}
	members := map[string][]byte{}
	var names []string
	for name := range manifest.Files {
		raw, ok := archive.Member(name)
		if !ok {
			t.Fatalf("empty template member %q missing", name)
		}
		members[name] = raw
		names = append(names, name)
	}
	members["records/native.ndjson"], members["versions.ndjson"] = records.Bytes(), versions.Bytes()
	allocator, err := driver.DecodeAllocatorSnapshot(members[dumpformat.NativeAllocatorMember])
	must(t, err)
	allocator.At = model.Natural64(1)
	allocatorData, err := driver.EncodeAllocatorSnapshot(allocator)
	must(t, err)
	members[dumpformat.NativeAllocatorMember] = allocatorData
	allocatorHash := sha256.Sum256(allocatorData)
	manifest.NativeAllocatorDigest = hex.EncodeToString(allocatorHash[:])
	slices.Sort(names)
	h := sha256.New()
	for _, name := range names {
		raw := members[name]
		_, _ = h.Write([]byte(name))
		_, _ = h.Write(raw)
		digest := sha256.Sum256(raw)
		manifest.Files[name] = dumpformat.File{SHA256: hex.EncodeToString(digest[:]), Size: int64(len(raw))}
	}
	manifest.NativeHead, manifest.NativeDigest = "1", hex.EncodeToString(h.Sum(nil))
	manifest.RecordCount, manifest.VersionCount = len(rows), len(rows)
	members["manifest.json"] = append(encode(t, manifest), '\n')
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	must(t, err)
	writer := tar.NewWriter(file)
	for _, name := range append([]string{"manifest.json"}, names...) {
		raw := members[name]
		must(t, writer.WriteHeader(&tar.Header{Name: name, Mode: 0600, Size: int64(len(raw)), Format: tar.FormatUSTAR}))
		_, err := writer.Write(raw)
		must(t, err)
	}
	must(t, errors.Join(writer.Close(), file.Close()))
}

func encode(t *testing.T, value any) []byte {
	t.Helper()
	raw, err := json.Marshal(value)
	must(t, err)
	return raw
}
