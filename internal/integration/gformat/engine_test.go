package gformat_test

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
	_ "modernc.org/sqlite"

	"github.com/buildbetter-app/plugs/internal/api/wire"
	"github.com/buildbetter-app/plugs/internal/core/dumpformat"
	"github.com/buildbetter-app/plugs/internal/core/gedition"
	"github.com/buildbetter-app/plugs/internal/core/gswitch"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/pipeline"
	"github.com/buildbetter-app/plugs/internal/core/restore"
	"github.com/buildbetter-app/plugs/internal/core/scopecoverage"
	"github.com/buildbetter-app/plugs/internal/core/scopemigration"
	"github.com/buildbetter-app/plugs/internal/core/scopeprojection"
	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/internal/server/composition"
	"github.com/buildbetter-app/plugs/internal/server/transport/httpjson"
	"github.com/buildbetter-app/plugs/internal/storage/conformance"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/buildbetter-app/plugs/internal/storage/postgres"
	"github.com/buildbetter-app/plugs/internal/storage/sqlite"
	"github.com/buildbetter-app/plugs/plugins/workflow"
)

const pgTestImage = "postgres@sha256:2d2b8998d31037bf721cfdf764d76ba74171b4fab3431b7f72c27c56ddbdf9e3"

var pgTestDSN string

func pgDocker(args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "docker", append([]string{"--host=unix:///var/run/docker.sock"}, args...)...)
	for _, v := range os.Environ() {
		if !strings.HasPrefix(v, "DOCKER_HOST=") &&
			!strings.HasPrefix(v, "DOCKER_CONTEXT=") &&
			!strings.HasPrefix(v, "DOCKER_TLS=") &&
			!strings.HasPrefix(v, "DOCKER_TLS_VERIFY=") &&
			!strings.HasPrefix(v, "DOCKER_CERT_PATH=") {
			cmd.Env = append(cmd.Env, v)
		}
	}
	return cmd.CombinedOutput()
}

func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

func TestMain(m *testing.M) {
	code := func() int {
		name := "plug-gformat-pg-test-" + randomHex(8)
		out, err := pgDocker(
			"run", "-d", "--rm",
			"--label", "plug.test.run="+os.Getenv("PLUG_TEST_CONTAINER_LABEL"),
			"--name", name,
			"-e", "POSTGRES_HOST_AUTH_METHOD=trust",
			"-e", "POSTGRES_DB=plug_test",
			"-p", "127.0.0.1::5432",
			pgTestImage,
		)
		if err != nil {
			fmt.Fprintf(os.Stderr, "real PostgreSQL 17.11 start failed: %v %s\n", err, out)
			return 1
		}
		defer func() {
			if out, err := pgDocker("rm", "-f", "-v", name); err != nil {
				fmt.Fprintf(os.Stderr, "PostgreSQL cleanup failed: %v %s\n", err, out)
			}
		}()
		out, err = pgDocker("port", name, "5432/tcp")
		if err != nil {
			fmt.Fprintf(os.Stderr, "docker port failed: %v %s\n", err, out)
			return 1
		}
		addr := strings.TrimSpace(string(out))
		host, _, err := net.SplitHostPort(addr)
		if err != nil || host != "127.0.0.1" {
			fmt.Fprintf(os.Stderr, "test postgres must bind loopback, got %q\n", addr)
			return 1
		}
		pgTestDSN = "postgres://postgres@" + addr + "/plug_test?sslmode=disable"
		db, err := sql.Open("pgx", pgTestDSN)
		if err != nil {
			fmt.Fprintf(os.Stderr, "sql.Open pgx: %v\n", err)
			return 1
		}
		defer db.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		for {
			if err = db.PingContext(ctx); err == nil {
				break
			}
			if ctx.Err() != nil {
				fmt.Fprintf(os.Stderr, "test PostgreSQL never became ready: %v\n", err)
				return 1
			}
			time.Sleep(30 * time.Millisecond)
		}
		return m.Run()
	}()
	os.Exit(code)
}

type engineKind string

const (
	engineSQLite   engineKind = "sqlite"
	enginePostgres engineKind = "postgres"
)

func eachEngine(t *testing.T, fn func(t *testing.T, eng engineKind)) {
	t.Helper()
	for _, eng := range []engineKind{engineSQLite, enginePostgres} {
		eng := eng
		t.Run(string(eng), func(t *testing.T) {
			fn(t, eng)
		})
	}
}

func pgFreshDSN(t *testing.T) string {
	t.Helper()
	admin, err := sql.Open("pgx", pgTestDSN)
	if err != nil {
		t.Fatal(err)
	}
	dbName := "plug_gfmt_" + randomHex(8)
	if _, err := admin.ExecContext(context.Background(), `CREATE DATABASE "`+dbName+`"`); err != nil {
		_ = admin.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = admin.ExecContext(context.Background(), `DROP DATABASE IF EXISTS "`+dbName+`" WITH (FORCE)`)
		_ = admin.Close()
	})
	u, err := url.Parse(pgTestDSN)
	if err != nil {
		t.Fatal(err)
	}
	u.Path = "/" + dbName
	return u.String()
}

func pgDSNForRole(t *testing.T, baseDSN, role string) string {
	t.Helper()
	u, err := url.Parse(baseDSN)
	if err != nil {
		t.Fatal(err)
	}
	u.User = url.User(role)
	return u.String()
}

func pgCreateRole(t *testing.T, adminDSN, role string) {
	t.Helper()
	admin, err := sql.Open("pgx", adminDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	qRole := `"` + strings.ReplaceAll(role, `"`, `""`) + `"`
	if _, err := admin.ExecContext(context.Background(), `CREATE ROLE `+qRole+` LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE`); err != nil {
		t.Fatalf("create role %s: %v", role, err)
	}
	t.Cleanup(func() {
		db, err := sql.Open("pgx", pgTestDSN)
		if err != nil {
			return
		}
		defer db.Close()
		_, _ = db.ExecContext(context.Background(), `DROP ROLE IF EXISTS `+qRole)
	})
}

func pgGrantLegacyRole(t *testing.T, adminDSN, role string) {
	t.Helper()
	admin, err := sql.Open("pgx", adminDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	u, err := url.Parse(adminDSN)
	if err != nil {
		t.Fatal(err)
	}
	dbName := strings.TrimPrefix(u.Path, "/")
	qDB := `"` + strings.ReplaceAll(dbName, `"`, `""`) + `"`
	qRole := `"` + strings.ReplaceAll(role, `"`, `""`) + `"`
	if _, err := admin.ExecContext(context.Background(), `GRANT CONNECT, CREATE ON DATABASE `+qDB+` TO `+qRole); err != nil {
		t.Fatalf("grant legacy role %s: %v", role, err)
	}
}

func newPreGTarget(t *testing.T, eng engineKind, label string) string {
	t.Helper()
	if eng == engineSQLite {
		return filepath.Join(t.TempDir(), label+".db")
	}
	return pgFreshDSN(t)
}

func openRawStore(t *testing.T, ctx context.Context, eng engineKind, dsn string, formatG bool) driver.Store {
	t.Helper()
	cfg := driver.Config{DSN: dsn}
	if formatG {
		cfg.Options = composition.FormatGOptions()
	}
	if eng == engineSQLite {
		st, err := (sqlite.Driver{}).Open(ctx, cfg)
		if err != nil {
			t.Fatalf("open sqlite %s: %v", dsn, err)
		}
		return st
	}
	st, err := postgres.Open(ctx, cfg)
	if err != nil {
		t.Fatalf("open postgres %s: %v", dsn, err)
	}
	return st
}

// switchTarget executes a real quiesced physical R->G (or pre-R->G) switch on
// SQLite or PostgreSQL 17.11 and returns the target DSN/path, optional runtime
// role DSN, and SwitchResult.
type switchOutcome struct {
	targetDSN   string
	adminDSN    string
	oldRole     string
	runtimeRole string
	result      *gswitch.SwitchResult
}

func switchStoreToG(t *testing.T, ctx context.Context, eng engineKind, srcDSN string, req gswitch.SwitchRequest) switchOutcome {
	t.Helper()
	if req.Time.IsZero() {
		req.Time = time.Now().UTC()
	}
	if eng == engineSQLite {
		dir := t.TempDir()
		targetPath := filepath.Join(dir, "target-g.db")
		res, err := gswitch.SwitchSQLiteRToG(ctx, gswitch.SQLiteSwitchRequest{
			SourcePath:    srcDSN,
			TargetPath:    targetPath,
			SwitchRequest: req,
		})
		if err != nil {
			t.Fatalf("SwitchSQLiteRToG: %v", err)
		}
		return switchOutcome{targetDSN: targetPath, result: res}
	}
	dstAdminDSN := pgFreshDSN(t)
	oldRole := "gfmt_old_" + randomHex(4)
	runtimeRole := "gfmt_rt_" + randomHex(4)
	pgCreateRole(t, dstAdminDSN, oldRole)
	pgCreateRole(t, dstAdminDSN, runtimeRole)
	runtimeDSN := pgDSNForRole(t, dstAdminDSN, runtimeRole)
	res, err := gswitch.SwitchPostgresRToG(ctx, gswitch.PostgresSwitchRequest{
		SourceDSN:        srcDSN,
		TargetAdminDSN:   dstAdminDSN,
		TargetRuntimeDSN: runtimeDSN,
		RuntimeRole:      runtimeRole,
		OldRole:          oldRole,
		SwitchRequest:    req,
	})
	if err != nil {
		t.Fatalf("SwitchPostgresRToG: %v", err)
	}
	return switchOutcome{
		targetDSN:   runtimeDSN,
		adminDSN:    dstAdminDSN,
		oldRole:     oldRole,
		runtimeRole: runtimeRole,
		result:      res,
	}
}

type rpcEnvelope struct {
	Result json.RawMessage `json:"result"`
	Error  *wire.Error     `json:"error"`
	Meta   struct {
		Replayed bool `json:"replayed"`
	} `json:"_meta"`
}

type liveRuntime struct {
	t       *testing.T
	rt      *composition.Runtime
	api     *httptest.Server
	project string
	seq     int
}

func openComposedRuntime(t *testing.T, ctx context.Context, eng engineKind, dsn string, formatG bool, customize func(*composition.Config)) *liveRuntime {
	t.Helper()
	cfg := composition.Config{
		Driver:          string(eng),
		DSN:             dsn,
		Project:         "local",
		AuthMode:        "anonymous",
		LeaseHolder:     "gformat-test-" + randomHex(4),
		RestorePresence: trustedPresenceVerifier(),
	}
	if formatG {
		cfg.DriverOptions = composition.FormatGOptions()
	}
	if customize != nil {
		customize(&cfg)
	}
	rt, err := composition.Open(ctx, cfg)
	if err != nil {
		t.Fatalf("composition.Open(%s, formatG=%t): %v", eng, formatG, err)
	}
	api := httptest.NewServer(rt.HTTPHandler)
	lr := &liveRuntime{t: t, rt: rt, api: api, project: cfg.Project}
	t.Cleanup(func() { lr.Close() })
	return lr
}

func (l *liveRuntime) Close() {
	if l.api != nil {
		l.api.Close()
		l.api = nil
	}
	if l.rt != nil {
		_ = l.rt.Close(context.Background())
		l.rt = nil
	}
}

func (l *liveRuntime) callHTTP(ctx context.Context, token, method string, params map[string]any) rpcEnvelope {
	l.t.Helper()
	l.seq++
	if params == nil {
		params = map[string]any{}
	}
	rawReq, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      l.seq,
		"method":  method,
		"params":  params,
	})
	if err != nil {
		l.t.Fatal(err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, l.api.URL+httpjson.Path, bytes.NewReader(rawReq))
	if err != nil {
		l.t.Fatal(err)
	}
	req.Header.Set("Plug-RPC", "1")
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := l.api.Client().Do(req)
	if err != nil {
		l.t.Fatalf("HTTP %s: %v", method, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		l.t.Fatal(err)
	}
	var env rpcEnvelope
	if err := json.Unmarshal(body, &env); err != nil {
		l.t.Fatalf("decode RPC response for %s (status %d): %v body=%s", method, resp.StatusCode, err, body)
	}
	return env
}

func (l *liveRuntime) call(ctx context.Context, method string, params map[string]any) rpcEnvelope {
	l.t.Helper()
	return l.callHTTP(ctx, "", method, params)
}

func (l *liveRuntime) mustCall(ctx context.Context, method string, params map[string]any) json.RawMessage {
	l.t.Helper()
	env := l.call(ctx, method, params)
	if env.Error != nil {
		l.t.Fatalf("RPC %s failed unexpectedly: code=%q message=%q hint=%q details=%v", method, env.Error.Data.Code, env.Error.Message, env.Error.Data.Hint, env.Error.Data.Details)
	}
	return env.Result
}

func (l *liveRuntime) mustCallInProcess(ctx context.Context, method string, params map[string]any) json.RawMessage {
	l.t.Helper()
	l.seq++
	if params == nil {
		params = map[string]any{}
	}
	rawReq, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      l.seq,
		"method":  method,
		"params":  params,
	})
	if err != nil {
		l.t.Fatal(err)
	}
	rawResp := l.rt.RPC.Dispatch(ctx, rawReq)
	var env rpcEnvelope
	if err := json.Unmarshal(rawResp, &env); err != nil {
		l.t.Fatalf("inprocess RPC %s decode failed: %v raw=%s", method, err, rawResp)
	}
	if env.Error != nil {
		l.t.Fatalf("inprocess RPC %s failed: %+v", method, env.Error)
	}
	return env.Result
}

func (l *liveRuntime) mustErrorCode(ctx context.Context, method string, params map[string]any, wantCodes ...string) *wire.Error {
	l.t.Helper()
	env := l.call(ctx, method, params)
	if env.Error == nil {
		l.t.Fatalf("RPC %s succeeded unexpectedly with result=%s (wanted error in %v)", method, env.Result, wantCodes)
	}
	if len(wantCodes) > 0 && !slices.Contains(wantCodes, env.Error.Data.Code) {
		l.t.Fatalf("RPC %s error code=%q (msg=%q hint=%q), want one of %v", method, env.Error.Data.Code, env.Error.Message, env.Error.Data.Hint, wantCodes)
	}
	return env.Error
}

func decodeMap(t *testing.T, raw json.RawMessage) map[string]any {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var out map[string]any
	if err := dec.Decode(&out); err != nil {
		t.Fatalf("decode map: %v raw=%s", err, raw)
	}
	return out
}

func beadOf(t *testing.T, raw json.RawMessage) map[string]any {
	t.Helper()
	m := decodeMap(t, raw)
	b, ok := m["bead"].(map[string]any)
	if !ok {
		t.Fatalf("bead.get response missing bead object: %s", raw)
	}
	return b
}

func commitFirstID(t *testing.T, raw json.RawMessage) string {
	t.Helper()
	var c struct {
		Results []struct {
			Ref model.Ref `json:"ref"`
		} `json:"results"`
	}
	if err := json.Unmarshal(raw, &c); err != nil || len(c.Results) == 0 || c.Results[0].Ref.ID == "" {
		t.Fatalf("extract created ID from commit: err=%v raw=%s", err, raw)
	}
	return c.Results[0].Ref.ID
}

func commitRevision(t *testing.T, raw json.RawMessage) model.Revision {
	t.Helper()
	var c struct {
		Revision model.Revision `json:"revision"`
	}
	if err := json.Unmarshal(raw, &c); err != nil || c.Revision == "" {
		t.Fatalf("extract revision from commit: err=%v raw=%s", err, raw)
	}
	return c.Revision
}

func idempotencyKey(label string) string {
	sum := sha256.Sum256([]byte(label))
	return hex.EncodeToString(sum[:])[:32]
}

func sha256Hex(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func fileSHA256(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return sha256Hex(raw)
}

func repoPath(t *testing.T, rel string) string {
	t.Helper()
	if root := os.Getenv("TEST_SRCDIR"); root != "" {
		p := filepath.Join(root, os.Getenv("TEST_WORKSPACE"), rel)
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	p := filepath.Join("..", "..", "..", rel)
	if _, err := os.Stat(p); err == nil {
		return p
	}
	t.Fatalf("cannot locate fixture %q", rel)
	return ""
}

func trustedPresenceVerifier() restore.PresenceVerifier {
	return restore.PresenceVerifierFunc(func(_ context.Context, _ string, _ string, pres restore.Presence) error {
		if pres == nil || pres["mode"] != "presence_check" || pres["proof"] == "" {
			return &model.Error{Data: model.ErrorData{Code: "human_presence_required", Hint: "presence proof required"}}
		}
		return nil
	})
}

var testPresence = map[string]any{
	"mode":      "presence_check",
	"challenge": "gformat-qual-challenge",
	"proof":     "gformat-qual-proof",
}

func dumpViaRPC(t *testing.T, ctx context.Context, srv *liveRuntime, history string) ([]byte, *dumpformat.Archive) {
	t.Helper()
	var out bytes.Buffer
	cursor := ""
	for {
		params := map[string]any{
			"history":       history,
			"pageSize":      4096,
			"humanPresence": testPresence,
		}
		if cursor != "" {
			params["cursor"] = cursor
		}
		raw := srv.mustCall(ctx, "admin.dump", params)
		var page struct {
			DumpID   string  `json:"dumpId"`
			Page     uint64  `json:"page"`
			Data     string  `json:"data"`
			Done     bool    `json:"done"`
			SHA256   string  `json:"sha256"`
			NextPage *uint64 `json:"nextPage"`
		}
		if err := json.Unmarshal(raw, &page); err != nil {
			t.Fatalf("decode admin.dump page: %v", err)
		}
		chunk, err := base64.StdEncoding.DecodeString(page.Data)
		if err != nil {
			t.Fatalf("base64 decode dump page: %v", err)
		}
		if sha256Hex(chunk) != page.SHA256 {
			t.Fatalf("dump page sha256 mismatch")
		}
		out.Write(chunk)
		if page.Done {
			break
		}
		if page.NextPage == nil {
			t.Fatalf("dump page not done but missing nextPage")
		}
		cursor = fmt.Sprintf("%s:%d", page.DumpID, *page.NextPage)
	}
	archiveBytes := out.Bytes()
	archive, err := dumpformat.Read(bytes.NewReader(archiveBytes))
	if err != nil {
		t.Fatalf("dumpformat.Read dumped archive: %v", err)
	}
	return archiveBytes, archive
}

func restoreViaRPC(t *testing.T, ctx context.Context, srv *liveRuntime, archiveBytes []byte, archive *dumpformat.Archive, history string) error {
	t.Helper()
	manifestBytes, ok := archive.Member("manifest.json")
	if !ok {
		return fmt.Errorf("archive missing manifest.json")
	}
	var manifest map[string]any
	if err := json.Unmarshal(manifestBytes, &manifest); err != nil {
		return err
	}
	canonicalManifest, err := json.Marshal(archive.Manifest())
	if err != nil {
		return err
	}
	beginEnv := srv.call(ctx, "admin.restore.begin", map[string]any{
		"manifest":      manifest,
		"history":       history,
		"humanPresence": testPresence,
		"_meta":         map[string]any{"idempotencyKey": idempotencyKey("restore-begin-" + randomHex(4))},
	})
	if beginEnv.Error != nil {
		return fmt.Errorf("admin.restore.begin: %s: %s", beginEnv.Error.Data.Code, beginEnv.Error.Data.Hint)
	}
	var started struct {
		RestoreID string `json:"restoreId"`
	}
	if err := json.Unmarshal(beginEnv.Result, &started); err != nil {
		return err
	}
	const chunkSize = 4096
	for offset, page := 0, uint64(0); offset < len(archiveBytes); offset, page = offset+chunkSize, page+1 {
		end := offset + chunkSize
		if end > len(archiveBytes) {
			end = len(archiveBytes)
		}
		chunk := archiveBytes[offset:end]
		chunkEnv := srv.call(ctx, "admin.restore.chunk", map[string]any{
			"restoreId":     started.RestoreID,
			"page":          page,
			"data":          base64.StdEncoding.EncodeToString(chunk),
			"sha256":        sha256Hex(chunk),
			"humanPresence": testPresence,
			"_meta":         map[string]any{"idempotencyKey": idempotencyKey(fmt.Sprintf("restore-chunk-%s-%d", started.RestoreID, page))},
		})
		if chunkEnv.Error != nil {
			return fmt.Errorf("admin.restore.chunk page %d: %s: %s", page, chunkEnv.Error.Data.Code, chunkEnv.Error.Data.Hint)
		}
	}
	finishEnv := srv.call(ctx, "admin.restore.finish", map[string]any{
		"restoreId":      started.RestoreID,
		"manifestSha256": sha256Hex(canonicalManifest),
		"humanPresence":  testPresence,
		"_meta":          map[string]any{"idempotencyKey": idempotencyKey("restore-finish-" + randomHex(4))},
	})
	if finishEnv.Error != nil {
		return fmt.Errorf("admin.restore.finish: %s: %s", finishEnv.Error.Data.Code, finishEnv.Error.Data.Hint)
	}
	return nil
}

// tamperArchiveRecords rewrites records/native.ndjson inside a native dump tar archive
// and updates manifest.json's file checksum so tar-level checksums match while
// Format-G cryptographic manifest/section checks must reject the tampered payload.
func tamperArchiveRecords(t *testing.T, archiveBytes []byte, mutateLines func(lines [][]byte) [][]byte) []byte {
	t.Helper()
	tr := tar.NewReader(bytes.NewReader(archiveBytes))
	type entry struct {
		hdr  tar.Header
		data []byte
	}
	var entries []entry
	var recordsHash string
	var recordsSize int64
	var recordsCount int
	foundRecords := false
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("read tar: %v", err)
		}
		data, err := io.ReadAll(tr)
		if err != nil {
			t.Fatalf("read tar %s: %v", hdr.Name, err)
		}
		if hdr.Name == "records/native.ndjson" {
			foundRecords = true
			lines := bytes.Split(data, []byte("\n"))
			lines = mutateLines(lines)
			recordsCount = 0
			for _, l := range lines {
				if len(bytes.TrimSpace(l)) != 0 {
					recordsCount++
				}
			}
			data = bytes.Join(lines, []byte("\n"))
			recordsHash = sha256Hex(data)
			recordsSize = int64(len(data))
		}
		entries = append(entries, entry{hdr: *hdr, data: data})
	}
	if !foundRecords {
		t.Fatal("records/native.ndjson not found in dump archive")
	}
	for i := range entries {
		if entries[i].hdr.Name == "manifest.json" {
			var mf dumpformat.Manifest
			if err := json.Unmarshal(entries[i].data, &mf); err != nil {
				t.Fatalf("unmarshal manifest.json: %v", err)
			}
			mf.Files["records/native.ndjson"] = dumpformat.File{SHA256: recordsHash, Size: recordsSize}
			mf.RecordCount = recordsCount
			updated, err := json.Marshal(mf)
			if err != nil {
				t.Fatal(err)
			}
			entries[i].data = append(updated, '\n')
		}
	}
	var out bytes.Buffer
	tw := tar.NewWriter(&out)
	for _, e := range entries {
		h := e.hdr
		h.Size = int64(len(e.data))
		if err := tw.WriteHeader(&h); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(e.data); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

// assertStrictGWithoutI proves the Format-G runtime strictly enforces the
// G-without-I boundary across metadata, server.hello, rpc.methods,
// rpc.discover, direct route refusals, and durable storage records.
func assertStrictGWithoutI(t *testing.T, ctx context.Context, srv *liveRuntime) {
	t.Helper()
	info := srv.rt.Edition()
	if info.Edition != gedition.EditionG {
		t.Fatalf("Runtime.Edition().Edition = %q, want %q", info.Edition, gedition.EditionG)
	}
	if info.IdentitySealed {
		t.Fatalf("Runtime.Edition().IdentitySealed must be false on G-without-I store")
	}
	if !srv.rt.Edition2Mode("") {
		t.Fatalf("Runtime.Edition2Mode(\"\") must be true on Format-G store")
	}

	hello := decodeMap(t, srv.mustCall(ctx, "server.hello", nil))
	if got, _ := hello["serverVersion"].(string); got != composition.FormatGServerVersion {
		t.Fatalf("server.hello serverVersion = %q, want %q", got, composition.FormatGServerVersion)
	}
	inprocHello := decodeMap(t, srv.mustCallInProcess(ctx, "server.hello", nil))
	if got, _ := inprocHello["serverVersion"].(string); got != composition.FormatGServerVersion {
		t.Fatalf("inprocess server.hello serverVersion = %q, want %q", got, composition.FormatGServerVersion)
	}

	forbiddenProfileIRoutes := []string{
		"gate.attest",
		"presence.challenge",
		"presence.verify",
		"identity.stop",
		"identity.get",
		"identity.list",
		"grant.create",
		"grant.revoke",
	}

	methodsRaw := srv.mustCall(ctx, "rpc.methods", nil)
	var methodsResp struct {
		Methods []string `json:"methods"`
	}
	if err := json.Unmarshal(methodsRaw, &methodsResp); err != nil {
		t.Fatalf("decode rpc.methods: %v", err)
	}
	for _, name := range methodsResp.Methods {
		lower := strings.ToLower(name)
		if slices.Contains(forbiddenProfileIRoutes, lower) ||
			strings.HasPrefix(lower, "identity.") ||
			strings.HasPrefix(lower, "grant.") ||
			strings.HasPrefix(lower, "attestation.") ||
			strings.HasPrefix(lower, "enrollment.") ||
			strings.HasPrefix(lower, "auth.stepup.") {
			t.Fatalf("rpc.methods leaked Profile I route %q on G-without-I server", name)
		}
	}

	discoverRaw := srv.mustCall(ctx, "rpc.discover", nil)
	var discoverDoc struct {
		Methods []struct {
			Name string `json:"name"`
		} `json:"methods"`
	}
	if err := json.Unmarshal(discoverRaw, &discoverDoc); err != nil {
		t.Fatalf("decode rpc.discover: %v", err)
	}
	for _, m := range discoverDoc.Methods {
		lower := strings.ToLower(m.Name)
		if slices.Contains(forbiddenProfileIRoutes, lower) ||
			strings.HasPrefix(lower, "identity.") ||
			strings.HasPrefix(lower, "grant.") {
			t.Fatalf("rpc.discover leaked Profile I route %q on G-without-I server", m.Name)
		}
	}

	// Direct calls to Profile I routes MUST refuse.
	for _, method := range forbiddenProfileIRoutes {
		srv.mustErrorCode(ctx, method, map[string]any{}, "method_not_found", "unsupported")
	}

	// Verify zero Profile I records exist in storage.
	meta, err := srv.rt.Store.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	r, err := srv.rt.Store.Read(ctx, driver.View{Incarnation: meta.Incarnation, At: &meta.Head})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	var cursor *driver.Cursor
	for {
		page, err := r.Query(ctx, driver.Query{Limit: 500, Cursor: cursor})
		if err != nil {
			t.Fatal(err)
		}
		for _, rec := range page.Items {
			lowerKind := strings.ToLower(rec.Kind)
			if lowerKind == "attestation" || lowerKind == "grant" || lowerKind == "identity_seal" ||
				strings.HasPrefix(lowerKind, "profile_i") || strings.HasPrefix(rec.Ref.ID, "identity/") || strings.HasPrefix(rec.Ref.ID, "grant/") {
				t.Fatalf("found Profile I record %s/%s in G-without-I store", rec.Kind, rec.Ref.ID)
			}
		}
		if page.NextCursor == nil {
			break
		}
		cursor = page.NextCursor
	}
}

// seedRMarkedStore builds a real R-marked predecessor store with a typed scope
// ("group" -> "team" node "team-main") and one seeded legacy issue so that real
// AllowPreRSource:false R->G switches and typed _meta.scope RPCs (including
// bead.ready groupByType:true) run on both SQLite and PostgreSQL 17.11.
func seedRMarkedStore(t *testing.T, ctx context.Context, eng engineKind, dsn string) (teamID, legacyIssueID string, cutoverRev model.Revision) {
	t.Helper()
	store := openRawStore(t, ctx, eng, dsn, false)
	defer store.Close()
	lease, err := store.Lease(ctx, "seed-r-marked", driver.LeaseTTL)
	if err != nil {
		t.Fatalf("lease for R cutover: %v", err)
	}
	defer lease.Release(ctx)

	base := ontology.DefaultDocument()
	oldSrc := service.OntologySource{Base: base}
	oldBody, err := service.MarshalOntologySource(oldSrc)
	if err != nil {
		t.Fatal(err)
	}
	oldRef := model.RefByID("ontology/r-marked", model.Natural64(0))
	legacyRef := model.RefByID("r-legacy-1", model.Natural64(0))
	legacyBody := []byte(`{"id":"r-legacy-1","type":"issue","project":"local","createdAt":"2026-10-01T12:00:00Z","fields":{"status":"todo","title":"Pre-R Legacy Task","priority":2}}`)
	owner := model.PrincipalRef{Kind: "system", ID: "system:r-seed"}
	seedTime := time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC)

	if _, err := conformance.Seed(ctx, store, lease, driver.ChangesetHeader{
		Time:      seedTime,
		Principal: owner,
	}, []conformance.FixtureChange{
		{Ref: oldRef, Kind: "ontology", Op: model.OpCreate, Body: oldBody},
		{Ref: legacyRef, Kind: "bead", Op: model.OpCreate, Body: legacyBody},
	}); err != nil {
		t.Fatalf("seed pre-R baseline: %v", err)
	}

	base = ontology.DeclaredDefaultDocument()
	base.Types["team"] = ontology.Type{
		Name:     "Team",
		Workflow: "issue",
		Fields: map[string]ontology.Field{
			"priority": {Type: "integer"},
			"template": {Type: "boolean", Default: false},
		},
	}
	base.EdgeKinds = map[string]ontology.EdgeKind{
		"assignment": {
			Name:       "assignment",
			Properties: map[string]ontology.Field{"primary": {Type: "boolean", Required: true}},
			Indexes:    []ontology.EdgePropertyIndex{{Name: "primary", Property: "primary"}},
		},
	}
	base.ScopeTypes = map[string]ontology.ScopeType{
		"group": {NodeType: "team", Active: ontology.ScopeActivity{StatusCategories: []ontology.Category{ontology.Unstarted}}},
	}
	one := 1
	base.ScopeRelations = map[string]ontology.ScopeRelation{
		"owner": {
			SourceTypes:      []string{"issue"},
			TargetScopeTypes: []string{"group"},
			Directed:         true,
			EdgeKind:         "assignment",
			Membership: ontology.ScopeMembership{
				Active:     ontology.ScopeCardinality{Min: 1, Max: &one},
				Predicates: []ontology.ScopePredicate{{Property: "primary", Equals: true, Min: 1, Max: &one}},
				Overlay:    ontology.ScopeOverlay{Mode: "from_predicate", Property: "primary", Equals: true},
			},
			Indexes: []ontology.EdgePropertyIndex{
				{Name: "current-owner", Key: []string{"source_ref"}, Predicate: map[string]any{"active": true, "properties.primary": true}, Include: []string{"target_ref"}},
				{Name: "current-members", Key: []string{"target_ref"}, Predicate: map[string]any{"active": true, "properties.primary": true}, Include: []string{"source_ref"}},
			},
		},
	}
	cutover := model.Natural64(2)
	target := service.OntologySource{Base: base, MigrationRevision: &cutover, CoverageRevision: &cutover}
	snap, problems := target.Candidate(cutover)
	if len(problems) != 0 {
		t.Fatalf("compile R target ontology: %v", problems)
	}
	targetBody, err := service.MarshalOntologySource(target)
	if err != nil {
		t.Fatal(err)
	}
	facts := []driver.NameFact{
		{Spelling: "r-legacy-1", Claim: driver.NameReservation{Kind: driver.NameID, ID: "r-legacy-1", From: model.Natural64(1)}},
		{Spelling: "team-main", Claim: driver.NameReservation{Kind: driver.NameID, ID: "team-main", From: cutover}},
	}
	identityDigest, err := scopemigration.IdentityDigest(facts)
	if err != nil {
		t.Fatal(err)
	}
	meta, err := store.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	in := scopemigration.Input{
		Pins: scopemigration.Pins{
			StoreID:              string(meta.StoreID),
			Incarnation:          meta.Incarnation,
			Head:                 1,
			OntologyRevision:     1,
			ArchiveDigest:        sha256Hex([]byte("r-marked-fixture")),
			SourceOntologyID:     oldRef.ID,
			SourceOntologyDigest: sha256Hex(oldBody),
			OntologyDigest:       snap.Digest(),
			IndexRoots:           map[string]string{"identity": identityDigest},
		},
		SourceOntologyBody: oldBody,
		Versions:           []scopemigration.Version{{ID: legacyRef.ID, Revision: 1, Body: legacyBody}},
	}
	cfg := scopemigration.Config{
		Time:               seedTime.Add(time.Minute),
		Principal:          owner,
		TargetOntologyBody: targetBody,
		Relation:           "owner",
		EdgeKind:           "assignment",
		TargetType:         "team",
		SourceTypes:        []string{"issue"},
		Properties:         model.LinkProperties{"primary": json.RawMessage("true")},
		Targets:            map[string]scopemigration.Target{"local": {ID: "team-main"}},
	}
	plan, err := scopemigration.Build(in, cfg, snap)
	if err != nil {
		t.Fatalf("scopemigration.Build initial: %v", err)
	}
	coverage := buildRCutoverCoverage(t, ctx, store, meta, driver.Record{Ref: oldRef, Kind: "ontology", Revision: cutover, Body: targetBody}, snap, plan)
	in.Pins.IndexRoots["coverage"], err = coverage.Digest()
	if err != nil {
		t.Fatal(err)
	}
	plan, err = scopemigration.Build(in, cfg, snap)
	if err != nil {
		t.Fatalf("scopemigration.Build with coverage: %v", err)
	}
	pub, err := scopemigration.Stage(plan, in, cfg, snap, "")
	if err != nil {
		t.Fatalf("scopemigration.Stage: %v", err)
	}
	keys := coverage.Locks()
	header := driver.ChangesetHeader{
		Branch:      model.Natural64(0),
		Incarnation: meta.Incarnation,
		Kind:        model.ChangesetMigration,
		Chain:       pub.ReceiptChain,
		Time:        cfg.Time,
		Principal:   owner,
	}
	for _, edit := range pub.Changes {
		ref := model.RefByID(edit.ID, model.Natural64(0))
		keys = append(keys, driver.LockKey{Kind: driver.LockRecord, Ref: &ref})
		if edit.Kind == "bead" {
			sentinel, err := driver.NewBeadSentinel(edit.ID)
			if err != nil {
				t.Fatal(err)
			}
			keys = append(keys, driver.LockKey{Kind: driver.LockSentinel, Sentinel: sentinel})
		}
		op := model.OpCreate
		if edit.Before != nil {
			op = model.OpPatch
		}
		header.Changes = append(header.Changes, model.ChangeRecord{
			Ref:          ref,
			Op:           op,
			FromRevision: model.Natural64(edit.FromRevision),
			ChangedPaths: []string{"*"},
		})
	}
	for _, fact := range facts {
		keys = append(keys, driver.NameRegistryLock(fact.Spelling))
	}
	keys = sortLockKeys(t, keys)
	lockReqs := make([]driver.LockRequest, len(keys))
	for i, k := range keys {
		lockReqs[i] = driver.LockRequest{Key: k, Mode: driver.LockUpdate}
	}
	tx, err := store.Write(ctx, lease)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Close()
	if _, err := tx.Lock(ctx, lockReqs); err != nil {
		t.Fatalf("lock R cutover: %v", err)
	}
	if _, err := tx.Head(ctx); err != nil {
		t.Fatal(err)
	}
	header.LockKeys = keys
	for _, edit := range pub.Changes {
		if err := pipeline.PutSourceRecord(ctx, tx, driver.Record{
			Ref:  model.RefByID(edit.ID, model.Natural64(0)),
			Kind: edit.Kind,
			Body: edit.After,
		}); err != nil {
			t.Fatalf("put R edit %s: %v", edit.ID, err)
		}
	}
	if err := driver.StageNameFacts(ctx, tx, facts); err != nil {
		t.Fatalf("stage R name facts: %v", err)
	}
	if err := coverage.Stage(ctx, tx); err != nil {
		t.Fatalf("stage R coverage: %v", err)
	}
	sentinels := make([]driver.Sentinel, 0, len(keys))
	for _, k := range keys {
		if k.Kind == driver.LockSentinel {
			sentinels = append(sentinels, k.Sentinel)
		}
	}
	if len(sentinels) > 0 {
		if err := tx.BumpSentinels(ctx, sentinels); err != nil {
			t.Fatalf("bump R cutover sentinels: %v", err)
		}
	}
	entry, err := tx.Commit(ctx, header)
	if err != nil || entry.Revision != cutover {
		t.Fatalf("commit R cutover: entry=%+v err=%v", entry, err)
	}
	return "team-main", "r-legacy-1", cutover
}

func buildRCutoverCoverage(t *testing.T, ctx context.Context, store driver.Store, meta driver.Meta, source driver.Record, snap ontology.Snapshot, plan scopemigration.Plan) *scopecoverage.Publication {
	t.Helper()
	head := driver.CoreSnapshotExpectation{StoreID: meta.StoreID, Incarnation: meta.Incarnation, Head: meta.Head}
	inv, err := store.(driver.CheckpointInventoryStore).ReadCheckpointInventory(ctx, driver.View{Incarnation: meta.Incarnation, At: &meta.Head})
	if err != nil {
		t.Fatal(err)
	}
	defer inv.Close()
	provider, err := workflow.ScanScopeCheckpoint(ctx, inv, head, nil)
	if err != nil {
		t.Fatal(err)
	}
	sources, err := scopecoverage.CheckpointSources(ctx, inv, provider.Namespace)
	if err != nil {
		t.Fatal(err)
	}
	var records []driver.Record
	for _, change := range plan.Changes {
		if change.Kind == "bead" || change.Kind == "edge" {
			records = append(records, driver.Record{
				Ref:      model.RefByID(change.ID, model.Natural64(0)),
				Kind:     change.Kind,
				Revision: source.Revision,
				Body:     change.After,
			})
		}
	}
	members, targets := map[string]string{}, map[string]string{}
	for _, edge := range plan.Edges {
		members[edge.Source.ID] = edge.SourceName
	}
	for _, binding := range plan.Mapping {
		targets[binding.Target.ID] = binding.SourceName
	}
	graph, err := scopeprojection.CollectWithBindings(snap, records, provider, members, targets)
	if err != nil {
		t.Fatal(err)
	}
	cov, err := scopecoverage.BuildContext(ctx, scopecoverage.Input{
		Base:                head,
		Source:              source,
		Snapshot:            snap,
		Nodes:               graph.Nodes,
		ReadyNodes:          graph.ReadyNodes,
		Edges:               graph.Edges,
		Sources:             graph.Sources,
		ProviderGenerations: sources.Contributors,
		Metadata:            sources.Metadata,
		WorkflowNamespace:   provider.Namespace.Key,
		ProviderDigest:      provider.InventorySHA256,
	})
	if err != nil {
		t.Fatal(err)
	}
	return cov
}

func sortLockKeys(t *testing.T, keys []driver.LockKey) []driver.LockKey {
	t.Helper()
	encoded := make(map[string]driver.LockKey, len(keys))
	order := make([]string, 0, len(keys))
	for _, k := range keys {
		s, err := driver.EncodeLockKey(k)
		if err != nil {
			t.Fatal(err)
		}
		if _, dup := encoded[s]; !dup {
			encoded[s] = k
			order = append(order, s)
		}
	}
	sort.Strings(order)
	out := make([]driver.LockKey, len(order))
	for i, s := range order {
		out[i] = encoded[s]
	}
	return out
}
