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

func TestFixtures(t *testing.T) {
	root, err := filepath.EvalSymlinks(os.Getenv("V0_FIXTURE_EVIDENCE"))
	must(t, err)
	if !strings.HasPrefix(root, "/tmp/plug-generalized-ontology-reviews-") || filepath.Base(root) != "leaf-fixtures" {
		t.Fatal("fixture evidence root must be the disposable leaf-fixtures directory")
	}
	switch os.Getenv("V0_FIXTURE_MODE") {
	case "serve":
		serve(t, root)
	case "cli":
		runCLI(t, root)
	case "seed":
		makeSeed(t, root)
	case "local-typed":
		localRefusal(t, root)
	default:
		binary, err := os.Executable()
		must(t, err)
		python, err := exec.LookPath("python3")
		must(t, err)
		home, err := os.MkdirTemp(root, "runner-home-")
		must(t, err)
		cmd := exec.CommandContext(t.Context(), python, filepath.Join(root, "run-fixtures.py"), root, binary, os.Getenv("PLUG_SOURCE_MODULE_ROOT"))
		cmd.Dir = root
		cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + home}
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		must(t, cmd.Run())
	}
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
	var token string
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
			token = issued.Token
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
		"db": db, "head": meta.Head, "sqlite": sqliteVersion, "go": runtime.Version(), "token": token,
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
	var args []string
	switch os.Getenv("V0_FIXTURE_CLI") {
	case "dump":
		args = []string{"dump", "--output", path, "--history", os.Getenv("V0_FIXTURE_HISTORY")}
	case "restore":
		args = []string{"restore", path, "--history", "head"}
	default:
		t.Fatal("unknown fixture CLI operation")
	}
	must(t, session.Run(t.Context(), args))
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
