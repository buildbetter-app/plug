package composition

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/buildbetter-app/plugs/internal/api/wire"
	"github.com/buildbetter-app/plugs/internal/client"
	"github.com/buildbetter-app/plugs/internal/core/dumpformat"
	"github.com/buildbetter-app/plugs/internal/core/restore"
)

const headDumpMethod = "admin.dump"

type dumpChallenge struct {
	key                ed25519.PublicKey
	nonce              string
	attempts, verified atomic.Int64
}

func (v *dumpChallenge) Verify(ctx context.Context, method, digest string, presence restore.Presence) error {
	v.attempts.Add(1)
	if err := ctx.Err(); err != nil {
		return err
	}
	encoded, _ := presence["proof"].(string)
	signature, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || method != headDumpMethod || presence["mode"] != "presence_check" || presence["challenge"] != v.nonce ||
		!ed25519.Verify(v.key, []byte(v.nonce+"\x00"+method+"\x00"+digest), signature) {
		return errors.New("invalid scratch dump proof")
	}
	v.verified.Add(1)
	return nil
}

func newDumpChallenge(t *testing.T) (*dumpChallenge, ed25519.PrivateKey) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		t.Fatal(err)
	}
	return &dumpChallenge{key: pub, nonce: hex.EncodeToString(nonce[:])}, key
}

func (v *dumpChallenge) proof(key ed25519.PrivateKey, digest string) map[string]any {
	return map[string]any{"mode": "presence_check", "challenge": v.nonce,
		"proof": base64.StdEncoding.EncodeToString(ed25519.Sign(key, []byte(v.nonce+"\x00"+headDumpMethod+"\x00"+digest)))}
}

func dumpHash(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

func dumpFileHash(t *testing.T, path string) string {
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

// Use ordinary production RPC pages. Only page metadata enters failure output.
func collectDumpPages(ctx context.Context, c *client.Client, p map[string]any) ([]byte, int, error) {
	var buf bytes.Buffer
	var id, cursor string
	for page := 0; ; page++ {
		params := map[string]any{"history": "head", "pageSize": 1 << 20, "humanPresence": p}
		if cursor != "" {
			params["cursor"] = cursor
		}
		result, err := c.Call(ctx, headDumpMethod, params, "")
		if err != nil {
			return nil, page, err
		}
		var data struct {
			DumpID   string `json:"dumpId"`
			Page     int    `json:"page"`
			Data     []byte `json:"data"`
			Done     bool   `json:"done"`
			NextPage *int   `json:"nextPage"`
			SHA256   string `json:"sha256"`
		}
		if err := json.Unmarshal(result.JSON, &data); err != nil {
			return nil, page, err
		}
		if page == 0 {
			id = data.DumpID
		}
		if id == "" || data.DumpID != id || data.Page != page || len(data.Data) == 0 || len(data.Data) > 1<<20 ||
			data.SHA256 != dumpHash(data.Data) || buf.Len()+len(data.Data) > dumpformat.MaxArchiveBytes {
			return nil, page, fmt.Errorf("invalid native dump page %d", page)
		}
		buf.Write(data.Data)
		if data.Done && data.NextPage == nil {
			return buf.Bytes(), page + 1, nil
		}
		if data.Done || data.NextPage == nil || *data.NextPage != page+1 {
			return nil, page, errors.New("invalid dump continuation")
		}
		cursor = fmt.Sprintf("%s:%d", id, *data.NextPage)
	}
}

func verifyScratchDumpPresence(t *testing.T) {
	t.Helper()
	v, key := newDumpChallenge(t)
	f := startRuntime(t, Config{Driver: "memory", Project: "control", Address: "127.0.0.1:0", AuthMode: "anonymous", RestorePresence: v})
	defer f.stop(t)
	expected, _, err := restore.Dump(t.Context(), f.r.Store, "head")
	if err != nil {
		t.Fatal(err)
	}
	digest := dumpHash(expected)
	_, _, err = collectDumpPages(t.Context(), f.client, v.proof(key, strings.Repeat("0", 64)))
	var invalid *wire.Error
	if !errors.As(err, &invalid) || invalid.Data.Code != "human_presence_required" || v.verified.Load() != 0 {
		t.Fatalf("bad signature control: %v", err)
	}
	got, pages, err := collectDumpPages(t.Context(), f.client, v.proof(key, digest))
	if err != nil || !bytes.Equal(got, expected) || int64(pages) != v.verified.Load() {
		t.Fatalf("signed control pages=%d: %v", pages, err)
	}
	t.Logf("presence control rejected wrong digest, verified %d page(s), SHA256=%s", pages, digest)
}

func dumpState(t *testing.T, db string) string {
	t.Helper()
	helper := filepath.Join(os.Getenv("TEST_SRCDIR"), os.Getenv("TEST_WORKSPACE"), "internal/server/composition/testdata/head_dump_scratch.py")
	b, err := exec.CommandContext(t.Context(), "python3", helper, "state", db).CombinedOutput()
	if err != nil {
		t.Fatalf("scratch application state: %s: %v", b, err)
	}
	digest := strings.TrimSpace(string(b))
	if len(digest) != 64 {
		t.Fatal("invalid application state digest")
	}
	return digest
}

// This opt-in control exercises a source-built composition on one private
// SQLite backup. The stock executable has no option for this verifier.
func TestConfiguredNativeHeadDumpOnStagedLedger(t *testing.T) {
	dir := os.Getenv("PLUG_DUMP_PROBE_DIR")
	if dir == "" {
		t.Skip("requires a staged backup prepared by head_dump_scratch.py")
	}
	real, err := filepath.EvalSymlinks(dir)
	if err != nil || real != dir || filepath.Dir(dir) != "/tmp/plug-swarm/reports/pan-head-dump-controls" {
		t.Fatal("invalid prepared scratch directory")
	}
	var seed struct {
		Source    string `json:"source"`
		SourceSHA string `json:"source_sha256"`
		BackupSHA string `json:"backup_sha256"`
		ConfigSHA string `json:"config_sha256"`
	}
	b, err := os.ReadFile(filepath.Join(dir, "backup.json"))
	if err != nil || json.Unmarshal(b, &seed) != nil {
		t.Fatal("missing SQLite backup provenance")
	}
	const sourceSHA = "5af09b3b4f96d5fd89507b6754239c7bf071cf2386e1e3f3a15a32ced3f772b1"
	if seed.SourceSHA != sourceSHA || seed.Source != "/tmp/plug-swarm/control/deployed/live-copy-20261129T153944Z/ledger/plug.db" || dumpFileHash(t, seed.Source) != sourceSHA {
		t.Fatal("unexpected staged source")
	}
	db := filepath.Join(dir, "ledger.db")
	configPath := filepath.Join(dir, ".plug", "config.yaml")
	if dumpFileHash(t, db) != seed.BackupSHA || dumpFileHash(t, configPath) != seed.ConfigSHA {
		t.Fatal("prepared database or config changed before open")
	}
	cfg, err := LoadConfigFile(configPath)
	if err != nil || cfg.DSN != db || cfg.Driver != "sqlite" || cfg.Address != "127.0.0.1:0" || cfg.Project != "ops" || cfg.Ontology == nil {
		t.Fatal("invalid scratch config", err)
	}
	verifyScratchDumpPresence(t)
	v, key := newDumpChallenge(t)
	cfg.RestorePresence = v
	f := startRuntime(t, cfg)
	meta, err := f.r.Store.Meta(t.Context())
	if err != nil || meta.Head.String() != "3080" || !f.r.Service.SourceRuntimeInstalled() {
		t.Fatalf("scratch startup at wrong state: %+v %v", meta, err)
	}
	state := dumpState(t, db)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	parent, err := exec.Command("git", "-C", os.Getenv("PLUG_SOURCE_MODULE_ROOT"), "rev-parse", os.Getenv("GITHUB_SHA")+"^").Output()
	if err != nil {
		t.Fatal(err)
	}
	report := map[string]any{"source_parent": strings.TrimSpace(string(parent)), "test_head": os.Getenv("GITHUB_SHA"), "test_executable_sha256": dumpFileHash(t, exe),
		"source_sha256": sourceSHA, "backup_sha256": seed.BackupSHA, "config_sha256": seed.ConfigSHA, "meta": meta, "application_sha256_before": state,
		"presence_public_key": hex.EncodeToString(v.key), "method": headDumpMethod, "history": "head"}
	expected, mf, coreErr := restore.Dump(t.Context(), f.r.Store, "head")
	digest := dumpHash(expected)
	raw, pages, remoteErr := collectDumpPages(t.Context(), f.client, v.proof(key, digest))
	report["rpc_pages"] = pages
	report["presence_attempts"], report["presence_verified"] = v.attempts.Load(), v.verified.Load()
	if coreErr != nil {
		// The native writer can refuse before an archive exists for D32 to
		// verify. Report the typed core error independently of the RPC mapping.
		var size *restore.ArchiveTooLargeError
		var remote *wire.Error
		if !errors.As(coreErr, &size) || size.LimitBytes != dumpformat.MaxArchiveBytes || size.ArchiveBytes <= size.LimitBytes ||
			len(expected) != 0 || len(raw) != 0 || pages != 0 || v.attempts.Load() != 0 || !errors.As(remoteErr, &remote) {
			t.Fatalf("core %T: %v; RPC %T: %v; page count %d", coreErr, coreErr, remoteErr, remoteErr, pages)
		}
		report["outcome"], report["archive_bytes"], report["limit_bytes"] = size.Code(), size.ArchiveBytes, size.LimitBytes
		report["rpc_error"] = remote
	} else {
		if remoteErr != nil || pages == 0 || v.verified.Load() != int64(pages) || !bytes.Equal(raw, expected) {
			t.Fatalf("public head dump differs from pinned native image, pages=%d err=%v", pages, remoteErr)
		}
		a, err := dumpformat.Read(bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		defer a.ReleaseNativeDecoded()
		got := a.Manifest()
		if !a.Native() || a.SHA256() != digest || got.NativeHead != meta.Head.String() || got.History != "head" || got.NativeDigest != mf.NativeDigest || got.NativeIncarnation != meta.Incarnation || got.NativeStoreID != string(meta.StoreID) {
			t.Fatal("archive has incorrect source binding")
		}
		if err := os.WriteFile(filepath.Join(dir, "head.tar"), raw, 0600); err != nil {
			t.Fatal(err)
		}
		report["outcome"], report["archive_sha256"], report["archive_bytes"], report["native_digest"] = "archive", digest, len(raw), got.NativeDigest
	}
	after, err := f.r.Store.Meta(t.Context())
	if err != nil || after != meta {
		t.Fatalf("administrative read changed store metadata: %+v %v", after, err)
	}
	report["application_sha256_after"] = dumpState(t, db)
	if state != report["application_sha256_after"] || dumpFileHash(t, seed.Source) != sourceSHA {
		t.Fatal("scratch application state or sealed input changed")
	}
	f.stop(t)
	out, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "head-dump-result.json"), append(out, '\n'), 0600); err != nil {
		t.Fatal(err)
	}
	t.Logf("configured native head result %s", out)
}
