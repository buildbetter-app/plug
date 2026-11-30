package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/api/wire"
	"github.com/buildbetter-app/plugs/internal/cli"
	"github.com/buildbetter-app/plugs/internal/client"
	"github.com/buildbetter-app/plugs/internal/core/dumpformat"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/restore"
	"github.com/buildbetter-app/plugs/internal/server/composition"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/buildbetter-app/plugs/internal/storage/postgres"
	"github.com/buildbetter-app/plugs/internal/storage/sqlite"
)

func s4OpenStore(t *testing.T, kind, dsn string) driver.Store {
	t.Helper()
	var d driver.Driver = sqlite.Driver{}
	if kind == "postgres" {
		d = postgres.Driver{}
	}
	s, err := d.Open(t.Context(), driver.Config{DSN: dsn})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func s4Client(t *testing.T, endpoint, project string) *client.Client {
	t.Helper()
	return s4ClientAs(t, endpoint, project, "restore-acceptance")
}

func s4ClientAs(t *testing.T, endpoint, project, agent string) *client.Client {
	t.Helper()
	tr, err := client.NewHTTP(client.HTTPConfig{Server: endpoint, Timeout: 2 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(tr.Close)
	c, err := client.New(tr, project, agent)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// Hash every member of each actual persisted body, preserving JSON numbers.
func s4Rows(t *testing.T, s driver.Store) map[string]string {
	t.Helper()
	ctx := t.Context()
	meta := s4Meta(t, s)
	reader, err := s.Read(ctx, driver.View{Incarnation: meta.Incarnation, At: &meta.Head})
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	all := map[string]string{}
	err = reader.(driver.NativeHeadRecordScanner).VisitNativeHeadRecords(ctx, driver.NativeHeadStorageRowBytes, func(r driver.Record) error {
		v, err := wire.DecodeJSON(r.Body)
		if err != nil {
			return err
		}
		k := s4RowKey(t, r.Kind, r.Ref)
		if _, exists := all[k]; exists {
			return fmt.Errorf("duplicate stored row %s", k)
		}
		all[k] = s4SHA(s4JSON(t, v))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return all
}
func s4RowKey(t *testing.T, kind string, ref model.Ref) string {
	t.Helper()
	return string(s4JSON(t, []string{kind, ref.ID, ref.Branch.String(), ref.Key}))
}

func s4ReadAllocators(t *testing.T, s driver.Store) driver.AllocatorInventory {
	t.Helper()
	ctx := t.Context()
	meta, err := s.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	r, err := s.Read(ctx, driver.View{Incarnation: meta.Incarnation, At: &meta.Head})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	a, err := r.(driver.AllocatorSnapshotReader).AllocatorSnapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for i, counter := range a.Inventory.Parents {
		if err := counter.Validate(meta.Incarnation, counter.Parent); err != nil {
			t.Fatal(err)
		}
		a.Inventory.Parents[i].Incarnation = "" // Store-local, checked above.
	}
	return a.Inventory
}

func s4ScratchInput(t *testing.T) string {
	t.Helper()
	db := os.Getenv("PLUG_S4_SCRATCH_SQLITE")
	if db == "" {
		t.Fatal("requires coordinator-supplied unmarked SQLite backup")
	}
	return stageUnmarkedScratch(t, db, s4ScratchSHA)
}

// The signer is owned by the disposable test client. Only the public key
// enters composition. Each operation verifies a distinct signature over its
// actual method and digest; later chunk/finish calls authorize the manifest
// whose member hashes bind the bytes being received.
type s4Verifier ed25519.PublicKey

func (v s4Verifier) Verify(ctx context.Context, method, digest string, p restore.Presence) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	challenge, _ := p["challenge"].(string)
	bundle, _ := p["proof"].(string)
	signatures := map[string]string{}
	if p["mode"] != "presence_check" || challenge == "" || digest == "" || json.Unmarshal([]byte(bundle), &signatures) != nil {
		return fmt.Errorf("scratch proof has wrong digest or encoding")
	}
	domain := method + "\x00" + digest
	sig, err := base64.StdEncoding.DecodeString(signatures[domain])
	if err != nil || !ed25519.Verify(ed25519.PublicKey(v), []byte(challenge+"\x00"+domain), sig) {
		return fmt.Errorf("invalid scratch signature for %s", method)
	}
	return nil
}

func s4Proof(t *testing.T, key ed25519.PrivateKey, digest string, methods ...string) map[string]any {
	t.Helper()
	grants := make([]s4Grant, len(methods))
	for i, m := range methods {
		grants[i] = s4Grant{m, digest}
	}
	return s4Grants(t, key, digest, grants...)
}

type s4Grant struct{ method, digest string }

func s4Grants(t *testing.T, key ed25519.PrivateKey, challenge string, grants ...s4Grant) map[string]any {
	t.Helper()
	signatures := map[string]string{}
	for _, g := range grants {
		domain := g.method + "\x00" + g.digest
		signatures[domain] = base64.StdEncoding.EncodeToString(ed25519.Sign(key, []byte(challenge+"\x00"+domain)))
	}
	return map[string]any{"mode": "presence_check", "challenge": challenge, "proof": string(s4JSON(t, signatures))}
}

type s4Host struct {
	runtime  *composition.Runtime
	server   *httptest.Server
	project  string
	attempts atomic.Int64
	verified sync.Map // method to digest from the latest successful presence check
}

func s4HostOpen(t *testing.T, kind, dsn, project string, key ed25519.PublicKey) *s4Host {
	t.Helper()
	dir := stockScratchConfig(t, kind, dsn, project)
	cfg, err := composition.LoadConfigFile(filepath.Join(dir, ".plug", "config.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	return s4OpenConfigured(t, cfg, project, key)
}

func s4Native(t *testing.T, kind, dsn string, key ed25519.PublicKey) *s4Host {
	t.Helper()
	return s4OpenConfigured(t, composition.Config{Driver: kind, DSN: dsn, Project: "pl", Address: "127.0.0.1:0", AuthMode: "anonymous"}, "pl", key)
}

type s4CountingVerifier struct {
	verifier s4Verifier
	attempts *atomic.Int64
	verified *sync.Map
}

func (v s4CountingVerifier) Verify(ctx context.Context, method, digest string, p restore.Presence) error {
	v.attempts.Add(1)
	if err := v.verifier.Verify(ctx, method, digest, p); err != nil {
		return err
	}
	v.verified.Store(method, digest)
	return nil
}

func s4OpenConfigured(t *testing.T, cfg composition.Config, project string, key ed25519.PublicKey) *s4Host {
	t.Helper()
	h := &s4Host{project: project}
	cfg.RestorePresence = s4CountingVerifier{s4Verifier(key), &h.attempts, &h.verified}
	r, err := composition.Open(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	h.runtime, h.server = r, httptest.NewServer(r.HTTPHandler)
	t.Cleanup(func() { h.close(t) })
	return h
}
func (h *s4Host) close(t *testing.T) {
	t.Helper()
	if h.runtime == nil {
		return
	}
	h.server.Close()
	if err := h.runtime.Close(context.Background()); err != nil {
		t.Error(err)
	}
	h.runtime = nil
}

func (h *s4Host) archiveCommand(t *testing.T, presence map[string]any, args ...string) error {
	t.Helper()
	sess := cli.Session{Client: s4Client(t, h.server.URL, h.project), Out: io.Discard, Err: io.Discard, HumanPresence: presence}
	return sess.Run(t.Context(), args)
}

func s4Produce(t *testing.T, h *s4Host, key ed25519.PrivateKey, history string) string {
	t.Helper()
	// Establish the digest on this same pinned, quiescent store. Discard these
	// bytes: the archive exercised below must come from the public paged RPC.
	prepare := func() (string, error) {
		raw, _, err := restore.Dump(t.Context(), h.runtime.Store, history)
		if err != nil {
			return "", err
		}
		return s4SHA(raw), nil
	}
	digest, prepareErr := prepare()
	dest := filepath.Join(t.TempDir(), history+".tar")
	if prepareErr != nil {
		t.Fatalf("prepare %s dump: %v", history, prepareErr)
	}
	if err := h.archiveCommand(t, s4Proof(t, key, digest, "admin.dump"), "dump", "--history", history, "--output", dest, "--page-size", "1048576"); err != nil {
		t.Fatalf("signed public %s dump: %v", history, err)
	}
	if got := s4FileDigest(t, dest); got != digest {
		t.Fatal("paged dump differs from admitted archive digest")
	}
	t.Logf("configured candidate composition archive history=%s sha256=%s", history, digest)
	return dest
}

func s4Manifest(t *testing.T, path string) dumpformat.Manifest {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}
	if info.Size() > dumpformat.MaxArchiveBytes {
		stream, streamErr := dumpformat.ReadNativeHeadStream(t.Context(), f, info.Size())
		if streamErr != nil {
			t.Fatal(streamErr)
		}
		return stream.Archive.Manifest()
	}
	ar, err := dumpformat.Read(f)
	if err != nil {
		t.Fatal(err)
	}
	defer ar.ReleaseNativeDecoded()
	return ar.Manifest()
}

func s4Restore(t *testing.T, h *s4Host, key ed25519.PrivateKey, path, history string) error {
	t.Helper()
	m := s4Manifest(t, path)
	manifest := s4SHA(s4JSON(t, m))
	return h.archiveCommand(t, s4Proof(t, key, manifest, "admin.restore.begin", "admin.restore.chunk", "admin.restore.finish"), "restore", path, "--history", history)
}

func s4Target(t *testing.T, kind string) string {
	t.Helper()
	if kind == "postgres" {
		return s4FreshPostgres(t)
	}
	return filepath.Join(t.TempDir(), "restored.db")
}

func TestUnmarkedScratchConfiguredFullSizeHeadStreaming(t *testing.T) {
	db := s4ScratchInput(t)
	pub, key := s4Keys(t)
	h := s4HostOpen(t, "sqlite", db, "ops", pub)
	meta := s4Meta(t, h.runtime.Store)
	if meta.Head.String() != "3080" {
		t.Fatal("requires the pinned revision 3080 backup")
	}
	before := s4CheckpointState(t, h.runtime.Store)
	// Bind the source to the exact release-side overflow receipt.
	const releaseReceipt = "/tmp/plug-swarm/reports/pan-head-dump-controls/run-9vij_o1_/head-dump-result.json"
	if s4FileDigest(t, s4ScratchFile(t, releaseReceipt)) != "2df5437ef1a19f972a58c8784c5e0994e35dead9837c417853f9613e572f4c2f" {
		t.Fatal("deployed-source overflow receipt changed")
	}
	raw, _, err := restore.Dump(t.Context(), h.runtime.Store, "head")
	var overflow *restore.ArchiveTooLargeError
	if len(raw) != 0 || !errors.As(err, &overflow) || overflow.Code() != "archive_too_large" || overflow.ArchiveBytes <= overflow.LimitBytes || overflow.LimitBytes != dumpformat.MaxArchiveBytes {
		t.Fatalf("candidate bounded dump did not return a typed overflow: %v", err)
	}
	dest := filepath.Join(t.TempDir(), "head.tar")
	err = h.archiveCommand(t, s4Proof(t, key, s4SHA(nil), "admin.dump"), "dump", "--history", "head", "--output", dest)
	var rpc *wire.Error
	if !errors.As(err, &rpc) || rpc.Data.Code != "human_presence_required" || h.attempts.Load() == 0 {
		t.Fatalf("invalid oversize proof outcome: %v", err)
	}
	if _, err := os.Stat(dest); !errors.Is(err, os.ErrNotExist) || meta != s4Meta(t, h.runtime.Store) || !maps.Equal(before, s4CheckpointState(t, h.runtime.Store)) {
		t.Fatal("oversize request published an archive or changed the source")
	}
	hash := sha256.New()
	mf, err := restore.WriteNativeHead(t.Context(), h.runtime.Store, hash)
	if err != nil {
		t.Fatal(err)
	}
	digest := fmt.Sprintf("%x", hash.Sum(nil))
	if err := h.archiveCommand(t, s4Proof(t, key, digest, "admin.dump"), "dump", "--history", "head", "--output", dest, "--page-size", "1048576"); err != nil {
		t.Fatalf("streamed live-size dump: %v", err)
	}
	if got := s4FileDigest(t, dest); got != digest {
		t.Fatalf("streamed live-size archive digest changed: got=%s want=%s", got, digest)
	}
	info, err := os.Stat(dest)
	if err != nil {
		t.Fatal(err)
	}
	if info.Size() <= dumpformat.MaxArchiveBytes || mf.NativeHead != meta.Head.String() || mf.NativeStoreID != string(meta.StoreID) || mf.NativeIncarnation != meta.Incarnation || mf.RecordCount == 0 {
		t.Fatalf("archive did not bind a live-size copy of the source head: bytes=%d", info.Size())
	}
	sourceCP := s4LoadWorkflowCheckpoint(t, h.runtime.Store)
	checkpointMember, hasCheckpoint := mf.Files[dumpformat.NativeWorkflowCheckpointMember]
	if (sourceCP.Generation > 0) != hasCheckpoint {
		t.Fatal("streamed manifest checkpoint presence differs from source")
	}
	if hasCheckpoint {
		raw, err := dumpformat.EncodeNativeWorkflowCheckpoint(sourceCP)
		if err != nil || checkpointMember.SHA256 != s4SHA(raw) || checkpointMember.Size != int64(len(raw)) {
			t.Fatalf("streamed manifest differs from source workflow checkpoint: %v", err)
		}
	}
	if meta != s4Meta(t, h.runtime.Store) || !maps.Equal(before, s4CheckpointState(t, h.runtime.Store)) {
		t.Fatal("streamed dump changed the pinned source state")
	}
	h.close(t)
	manifestDigest := s4SHA(s4JSON(t, mf))
	t.Logf("revision=%s archive_bytes=%d bounded_dump_observed_bytes=%d bounded_limit_bytes=%d archive_sha256=%s", meta.Head, info.Size(), overflow.ArchiveBytes, overflow.LimitBytes, digest)
	for _, kind := range []string{"postgres", "sqlite"} {
		t.Run(kind, func(t *testing.T) {
			dsn := s4Target(t, kind)
			// The configured ontology becomes available after the empty target is restored.
			target := s4Native(t, kind, dsn, pub)
			prior := s4Meta(t, target.runtime.Store)
			if !prior.Head.IsZero() || len(s4Rows(t, target.runtime.Store)) != 0 || s4LoadWorkflowCheckpoint(t, target.runtime.Store).Generation != 0 {
				t.Fatal("live-size restore requires a fresh target")
			}
			proof := s4Proof(t, key, manifestDigest, "admin.restore.begin", "admin.restore.chunk", "admin.restore.finish")
			if err := target.archiveCommand(t, proof, "restore", dest, "--history", "head"); err != nil {
				t.Fatalf("signed live-size restore: %v", err)
			}
			s4CheckRestorePresence(t, target, manifestDigest)
			const pageSize = 1 << 20
			wantPages := (info.Size() + pageSize - 1) / pageSize
			if attempts := target.attempts.Load(); attempts != wantPages+2 {
				t.Fatalf("restore presence checks=%d, want begin + %d upload pages + finish", attempts, wantPages)
			}
			published := s4Meta(t, target.runtime.Store)
			if published.StoreID != meta.StoreID || published.Head != model.Natural64(1) || published.HistoryFloor != published.Head || published.Incarnation == prior.Incarnation || published.Incarnation == meta.Incarnation {
				t.Fatal("live-size restore did not publish the source store at a fresh incarnation and revision one")
			}
			target.close(t)
			reopened := s4HostOpen(t, kind, dsn, "ops", pub)
			if s4Meta(t, reopened.runtime.Store) != published {
				t.Fatal("published restore metadata changed on reopen")
			}
			envelopeDigest := s4CheckReopenedWorkflow(t, sourceCP, s4LoadWorkflowCheckpoint(t, reopened.runtime.Store), published.Incarnation)
			s4CheckPublishedRows(t, reopened.runtime.Store, dest, envelopeDigest)
			s4CheckStreamedBlobs(t, reopened.runtime.Store, mf)
			t.Logf("restored_records=%d upload_pages=%d workflow_generation=%d manifest_sha256=%s", mf.RecordCount, wantPages, sourceCP.Generation, manifestDigest)
		})
	}
}

func s4CheckRestorePresence(t *testing.T, h *s4Host, manifest string) {
	t.Helper()
	for _, method := range []string{"admin.restore.begin", "admin.restore.chunk", "admin.restore.finish"} {
		if digest, ok := h.verified.Load(method); !ok || digest != manifest {
			t.Fatalf("%s did not verify presence against the producer manifest", method)
		}
	}
}

func s4LoadWorkflowCheckpoint(t *testing.T, store driver.Store) driver.Checkpoint {
	t.Helper()
	cp, err := store.(driver.CheckpointStore).LoadCheckpoint(t.Context(), driver.SourcePlaneWorkflowNamespaceV1)
	if err != nil {
		t.Fatal(err)
	}
	return cp
}

// A generation-one source-plane commitment binds the entire initial envelope.
// Later generations retain the original commitment and only rebind the origin.
func s4CheckReopenedWorkflow(t *testing.T, source, restored driver.Checkpoint, incarnation string) string {
	t.Helper()
	if restored.Generation != source.Generation {
		t.Fatalf("workflow checkpoint generation=%d, want %d", restored.Generation, source.Generation)
	}
	var envelope struct {
		Origin *driver.SourcePlaneOriginBindingV1 `json:"sourceOrigin"`
	}
	if source.Generation != 0 {
		if err := json.Unmarshal(source.Payload, &envelope); err != nil {
			t.Fatal(err)
		}
	}
	if envelope.Origin == nil {
		if !bytes.Equal(source.Payload, restored.Payload) {
			t.Fatal("ordinary workflow payload changed on restore")
		}
		return ""
	}
	wanted, rev, image, err := driver.ReadSourcePlaneCheckpointEnvelope(source)
	if err != nil {
		t.Fatal(err)
	}
	got, restoredRev, restoredImage, err := driver.ReadSourcePlaneCheckpointEnvelope(restored)
	wanted.Incarnation = incarnation
	if err != nil || wanted != got || rev != restoredRev || !bytes.Equal(image, restoredImage) {
		t.Fatalf("source workflow checkpoint changed beyond incarnation rebinding: %v", err)
	}
	if source.Generation == wanted.InitialGeneration {
		return s4SHA(restored.Payload)
	}
	return ""
}

func s4CheckStreamedBlobs(t *testing.T, store driver.Store, mf dumpformat.Manifest) {
	t.Helper()
	ctx := t.Context()
	meta := s4Meta(t, store)
	r, err := store.Read(ctx, driver.View{Incarnation: meta.Incarnation, At: &meta.Head})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	blobs := r.(driver.BlobStreamReader)
	for path, member := range mf.Files {
		hash, ok := strings.CutPrefix(path, "blobs/")
		if !ok {
			continue
		}
		input, size, err := blobs.OpenBlob(ctx, driver.Hash(hash))
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.New()
		n, err := io.Copy(sum, input)
		if err := errors.Join(err, input.Close()); err != nil || size != member.Size || n != size || fmt.Sprintf("%x", sum.Sum(nil)) != hash {
			t.Fatalf("restored evidence differs from %s: bytes=%d, want=%d err=%v", path, n, member.Size, err)
		}
	}
}

// Both stock executables must agree on fail-closed admission. Only the
// explicitly configured source compositions can supply a verified archive.
func TestUnmarkedScratchStockArchiveCompatibility(t *testing.T) {
	db := s4ScratchInput(t)
	projects := scratchProjects(t, db)
	binaries := map[string]string{"deployed": s4StockControl(t), "candidate": plugBinary(t)}
	faults := map[string]string{}
	var ref map[string]s4Order
	for _, role := range []string{"deployed", "candidate"} {
		t.Run(role+"_dump", func(t *testing.T) {
			binary := binaries[role]
			dsn := s4ScratchInput(t)
			proc := startPlugServerBinary(t, stockScratchConfig(t, "sqlite", dsn, "ops"), false, binary)
			t.Cleanup(func() { proc.stop(t) })
			actual := s4Ready(t, binary, proc.endpoint, projects)
			gold := map[string]struct {
				count  int
				digest string
			}{"ops": {114, "08be2a6a35d0a7f0c0dd6d69c7d64a3a1230e49dd6cc060393bd0daf52ac1a60"}, "sv2": {33, "26c2415a0b4179aff083260c387a0bea4d8b291b05b4ff2ad7b1d8fa17349d4d"}, "plugs-coordinator": {1, "96303fb6a75b2e11727816243316cb2323874478ffcf6cd63e481b7ad25f3a57"}}
			for p, g := range gold {
				if actual[p].First != g.digest || actual[p].Count < g.count {
					t.Fatalf("stock ready mismatch for %s", p)
				}
			}
			if role == "deployed" {
				ref = actual
			} else if !maps.Equal(ref, actual) {
				t.Fatal("binary ready counts or order differ")
			}
			dest := filepath.Join(t.TempDir(), "head.tar")
			out, err := s4RunStock(t, binary, proc.endpoint, "ops", "dump", "--output", dest, "--history", "head")
			if err == nil || !strings.Contains(string(out), "human_presence_required") {
				t.Fatalf("unexpected stock dump result: %v, sha256=%s", err, s4SHA(out))
			}
			if _, err := os.Stat(dest); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("stock dump refusal produced a file")
			}
			faults[role] = strings.TrimSpace(string(out))
		})
	}
	if faults["candidate"] == "" || faults["candidate"] != faults["deployed"] {
		t.Fatal("stock dump refusals differ")
	}
	path := s4Representative(t)
	refusal := ""
	for _, d := range []struct{ caseName, receiver string }{{"candidate_to_candidate", "candidate"}, {"deployed_to_candidate", "candidate"}, {"candidate_to_deployed", "deployed"}} {
		t.Run(d.caseName, func(t *testing.T) {
			dsn := filepath.Join(t.TempDir(), "empty.db")
			work := t.TempDir()
			if err := os.Mkdir(filepath.Join(work, ".plug"), 0700); err != nil {
				t.Fatal(err)
			}
			s4WriteNew(t, filepath.Join(work, ".plug/config.yaml"), s4NativeConfig(dsn))
			binary := binaries[d.receiver]
			proc := startPlugServerBinary(t, work, false, binary)
			t.Cleanup(func() { proc.stop(t) })
			s := s4OpenStore(t, "sqlite", dsn)
			defer s.Close()
			before := s4Meta(t, s)
			rows := s4Rows(t, s)
			beforeCp := s4CheckpointState(t, s)
			out, err := s4RunStock(t, binary, proc.endpoint, "pl", "restore", path, "--history", "head")
			response := strings.TrimSpace(string(out))
			if err == nil || !strings.Contains(response, "human_presence_required") || before != s4Meta(t, s) || !maps.Equal(rows, s4Rows(t, s)) || !maps.Equal(beforeCp, s4CheckpointState(t, s)) {
				t.Fatalf("unexpected stock restore result: %v, sha256=%s", err, s4SHA(out))
			}
			if refusal == "" {
				refusal = response
			} else if refusal != response {
				t.Fatal("stock restore refusals differ")
			}
			t.Logf("stock receiver %s: %s; no stock-produced archive; same known input refused before publication", d.receiver, response)
		})
	}
}

func TestUnmarkedScratchPresenceBindsMethodAndDigest(t *testing.T) {
	public, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	check := s4Verifier(public)
	digest := s4SHA([]byte("one archive"))
	p := s4Proof(t, key, digest, "admin.dump")
	if check.Verify(ctx, "admin.dump", digest, p) != nil || check.Verify(ctx, "admin.restore.finish", digest, p) == nil || check.Verify(ctx, "admin.dump", s4SHA([]byte("other archive")), p) == nil {
		t.Fatal("scratch D32 proof did not bind the exact RPC method and archive")
	}
	admission := s4SHA([]byte("one admitted converter operation"))
	bundle := s4Grants(t, key, digest, s4Grant{"admin.restore.finish", digest}, s4Grant{"admin.restore.begin", admission})
	if check.Verify(ctx, "admin.restore.finish", digest, bundle) != nil || check.Verify(ctx, "admin.restore.begin", admission, bundle) != nil || check.Verify(ctx, "admin.restore.finish", admission, bundle) == nil || check.Verify(ctx, "admin.restore.begin", digest, bundle) == nil {
		t.Fatal("converter authorization crossed its granted method and digest")
	}
	bundle["challenge"] = admission
	if check.Verify(ctx, "admin.restore.begin", admission, bundle) == nil {
		t.Fatal("converted grant accepted under a different challenge")
	}

}

func s4CheckpointState(t *testing.T, s driver.Store) map[string]string {
	t.Helper()
	meta, err := s.Meta(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	inv, err := s.(driver.CheckpointInventoryStore).ReadCheckpointInventory(t.Context(), driver.View{Incarnation: meta.Incarnation, At: &meta.Head})
	if err != nil {
		t.Fatal(err)
	}
	defer inv.Close()
	keys, err := inv.CheckpointKeys()
	if err != nil {
		t.Fatal(err)
	}
	result := map[string]string{}
	for _, k := range keys {
		cp, err := inv.SourcePlaneCheckpoint(k)
		if err != nil {
			t.Fatal(err)
		}
		result[k] = fmt.Sprintf("%d/%s", cp.Generation, s4SHA(cp.Payload))
	}
	return result
}

func s4Representative(t *testing.T) string {
	t.Helper()
	path := filepath.Join(os.Getenv("TEST_SRCDIR"), os.Getenv("TEST_WORKSPACE"), "internal/server/composition/testdata/server-representative-plug-dump-1.tar")
	if s4FileDigest(t, path) != "1b70534a5ff3e1da6cd9826fbdfae6ffea3436853b5e26162c588ab58fda5f67" {
		t.Fatal("representative archive digest changed")
	}
	return path
}

func s4WriteOp(t *testing.T, h *s4Host, op model.Op) model.Ref {
	t.Helper()
	res, err := s4Client(t, h.server.URL, h.project).Call(t.Context(), "tx.apply", map[string]any{"changeSet": model.ChangeSet{Ops: []model.Op{op}}}, "")
	if err != nil {
		t.Fatalf("fixture %s: %v", op.Kind, err)
	}
	var c model.Commit
	if err := json.Unmarshal(res.JSON, &c); err != nil || len(c.Results) != 1 {
		t.Fatalf("unexpected %s response: %v", op.Kind, err)
	}
	return c.Results[0].Ref
}
