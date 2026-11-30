package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/buildbetter-app/plugs/internal/api/wire"
	"github.com/buildbetter-app/plugs/internal/core/dumpformat"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/restore"
	"github.com/buildbetter-app/plugs/internal/integration/converterroundtrip"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

const s4FixtureParent = "pl-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
const s4ReferenceHash = "1b70534a5ff3e1da6cd9826fbdfae6ffea3436853b5e26162c588ab58fda5f67"

type s4Fixture struct {
	SeedSHA              string      `json:"seed_sha256"`
	ConfigSHA            string      `json:"config_sha256"`
	HeadSHA              string      `json:"head_archive_sha256"`
	ManifestSHA          string      `json:"head_manifest_sha256"`
	NativeDigest         string      `json:"native_digest"`
	TestHead             string      `json:"test_head"`
	TestBinary           string      `json:"test_executable_sha256"`
	Project              string      `json:"project"`
	Parent               string      `json:"parent_id"`
	Retired              string      `json:"retired_child_id"`
	ActiveID             string      `json:"active_item_id"`
	EndedID              string      `json:"completed_item_id"`
	ActiveRun            string      `json:"active_run_id"`
	EndedRun             string      `json:"completed_run_id"`
	InvokeKey            string      `json:"completed_invoke_key"`
	CheckpointGeneration uint64      `json:"checkpoint_generation"`
	CheckpointSHA        string      `json:"checkpoint_sha256"`
	Ready                []string    `json:"source_ready_ids"`
	RowsSHA              string      `json:"rows_sha256"`
	AllocatorSHA         string      `json:"allocator_sha256"`
	Meta                 driver.Meta `json:"source_meta"`
}

func s4Keys(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, key
}
func s4Meta(t *testing.T, s driver.Store) driver.Meta {
	t.Helper()
	meta, err := s.Meta(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return meta
}
func s4FixtureDir(t *testing.T) string {
	t.Helper()
	p := os.Getenv("PLUG_S4_BOUNDED_FIXTURE_DIR")
	real, err := filepath.EvalSymlinks(p)
	if p != real || err != nil || !strings.HasPrefix(real, "/tmp/plug-swarm/") {
		t.Fatal("requires a coordinator-owned fixture directory under /tmp/plug-swarm")
	}
	return real
}
func s4WriteNew(t *testing.T, path string, data []byte) {
	t.Helper()
	out, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		t.Fatal(err)
	}
	_, err = out.Write(data)
	if err := errors.Join(err, out.Close()); err != nil {
		t.Fatal(err)
	}
}
func s4Read(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
func s4Call(t *testing.T, h *s4Host, method string, params map[string]any, key string) json.RawMessage {
	t.Helper()
	res, err := s4Client(t, h.server.URL, h.project).Call(t.Context(), method, params, key)
	if err != nil {
		t.Fatalf("%s: %v", method, err)
	}
	return res.JSON
}
func s4Ref(id string) map[string]any { return map[string]any{"id": map[string]string{"id": id}} }
func s4Absent(t *testing.T, h *s4Host, id string) {
	t.Helper()
	_, err := s4Client(t, h.server.URL, h.project).Call(t.Context(), "bead.get", s4Ref(id), "")
	var w *wire.Error
	if !errors.As(err, &w) || w.Data.Code != "not_found" {
		t.Fatalf("absent fixture point read %s: %v", id, err)
	}
}
func s4Child(parent string) model.Op {
	ref := model.RefByID(parent, "0")
	return model.Op{Kind: model.OpCreate, Create: &model.CreateOp{Type: "issue", Project: "pl", Parent: &ref, Fields: map[string]any{"title": "Retained child counter"}}}
}

func s4WorkflowFixture(t *testing.T, h *s4Host, f *s4Fixture) {
	t.Helper()
	p := map[string]any{"template": "recovery", "project": "pl", "mode": "ephemeral", "checklist": []map[string]any{{"label": "one", "title": "Disposable checkpoint item"}}}
	invoke := func(key string) (string, string, []struct{ ID string }) {
		var result struct {
			Run   struct{ ID, State string }
			Items []struct{ ID string }
		}
		if err := json.Unmarshal(s4Call(t, h, "x.workflow.invoke", p, key), &result); err != nil || result.Run.ID == "" {
			t.Fatalf("workflow invocation: %v", err)
		}
		return result.Run.ID, result.Run.State, result.Items
	}
	f.InvokeKey = strings.Repeat("1", 64)
	id, state, items := invoke(f.InvokeKey)
	if state != "active" || len(items) != 1 || items[0].ID == "" {
		t.Fatal("completed fixture run did not begin with one active item")
	}
	f.EndedID, f.EndedRun = items[0].ID, id
	s4Call(t, h, "bead.close", s4Ref(f.EndedID), strings.Repeat("2", 64))
	id, state, items = invoke(f.InvokeKey)
	if id != f.EndedRun || state != "completed" || len(items) != 0 {
		t.Fatal("completed invoke lost its terminal receipt")
	}
	s4Absent(t, h, f.EndedID)
	id, state, items = invoke(strings.Repeat("3", 64))
	if state != "active" || len(items) != 1 || items[0].ID == "" || id == f.EndedRun || items[0].ID == f.EndedID {
		t.Fatal("missing distinct unfinished workflow")
	}
	f.ActiveRun, f.ActiveID = id, items[0].ID
	if !bytes.Contains(s4Call(t, h, "bead.get", s4Ref(f.ActiveID), ""), s4JSON(t, f.ActiveID)) {
		t.Fatal("active item not visible to its owner")
	}
}

func s4WorkflowCheckpoint(t *testing.T, s driver.Store, f s4Fixture) driver.Checkpoint {
	t.Helper()
	cp, err := s.(driver.CheckpointStore).LoadCheckpoint(t.Context(), driver.SourcePlaneWorkflowNamespaceV1)
	if err != nil || cp.Generation == 0 || len(cp.Payload) == 0 {
		t.Fatalf("missing durable workflow checkpoint: %v", err)
	}
	var envelope struct {
		Values map[string]struct {
			Value struct {
				Runs, Items map[string]json.RawMessage
				Audit       []struct{ Event, RunID, ItemID string }
				Receipts    map[string]struct {
					RunID    string
					Terminal bool
					Method   string
					ItemID   string
				}
			}
		}
	}
	if err := json.Unmarshal(cp.Payload, &envelope); err != nil {
		t.Fatal(err)
	}
	doc := envelope.Values["workflow/state"].Value
	if len(doc.Runs[f.ActiveRun]) == 0 || len(doc.Items[f.ActiveID]) == 0 || len(doc.Runs[f.EndedRun]) != 0 || len(doc.Items[f.EndedID]) != 0 {
		t.Fatal("source checkpoint does not contain distinct live and retired workflow identities")
	}
	active, ended, close := false, false, false
	for _, r := range doc.Receipts {
		switch {
		case r.RunID == f.ActiveRun && r.Method == "x.workflow.invoke" && !r.Terminal:
			active = true
		case r.RunID == f.EndedRun && r.Method == "x.workflow.invoke" && r.Terminal:
			ended = true
		case r.RunID == f.EndedRun && r.ItemID == f.EndedID && r.Method == "bead.close" && r.Terminal:
			close = true
		}
	}
	if !active || !ended || !close {
		t.Fatal("workflow receipts are missing a run or the completed item")
	}
	for _, event := range doc.Audit {
		if event.Event == "workflow.run.completed" && event.RunID == f.EndedRun && event.ItemID == f.EndedID {
			return cp
		}
	}
	t.Fatal("workflow completion audit is missing the retired item identity")
	return driver.Checkpoint{}
}

func s4OwnerReady(t *testing.T, h *s4Host) []string {
	t.Helper()
	var ids []string
	seen := map[string]bool{}
	seenCursors := map[string]bool{}
	params := map[string]any{"limit": 2}
	for {
		var page struct {
			Items      *[]struct{ ID string }
			NextCursor *string
		}
		if err := json.Unmarshal(s4Call(t, h, "bead.ready", params, ""), &page); err != nil || page.Items == nil {
			t.Fatalf("invalid ready page: %v", err)
		}
		for _, r := range *page.Items {
			if r.ID == "" || seen[r.ID] {
				t.Fatal("empty or repeated ID in ready")
			}
			ids = append(ids, r.ID)
			seen[r.ID] = true
		}
		if page.NextCursor == nil {
			return ids
		}
		next := *page.NextCursor
		if next == "" || seenCursors[next] || len(*page.Items) == 0 {
			t.Fatal("invalid ready continuation")
		}
		seenCursors[next] = true
		params["cursor"] = next
	}
}

func s4ImportedRows(t *testing.T, h *s4Host) {
	t.Helper()
	counts := map[string]int{}
	s4ReadStore(t, h.runtime.Store, func(r driver.Record) { counts[r.Kind]++ })
	if !maps.Equal(counts, map[string]int{"bead": 4, "edge": 1, "comment": 1, "config": 12, "beads-archive": 115, "restore-archive": 1, "instance_config": 2}) {
		t.Fatalf("unexpected representative import: %v", counts)
	}
	// Read actual property values, state and relation through the published API.
	statuses := map[string]bool{}
	for _, letter := range []string{"a", "b", "c", "d"} {
		id := "pl-" + strings.Repeat(letter, 32)
		var row struct {
			Bead struct {
				ID, Status string
				Fields     map[string]any
				Metadata   map[string]any
				Links      []struct{ Kind string }
			}
		}
		raw := s4Call(t, h, "bead.get", s4Ref(id), "")
		if err := json.Unmarshal(raw, &row); err != nil || row.Bead.ID != id || row.Bead.Status == "" {
			t.Fatalf("invalid imported bead: %v", err)
		}
		statuses[row.Bead.Status] = true
		if letter == "a" && (row.Bead.Fields["description"] != "disposable restore qualification ready" || row.Bead.Metadata["number"] != float64(42)) {
			t.Fatal("missing imported description or nested metadata")
		}
		if letter == "b" && !bytes.Contains(raw, []byte(`"blocks"`)) {
			t.Fatal("imported blocking edge missing from public read")
		}
	}
	if len(statuses) < 2 {
		t.Fatal("source does not exercise multiple statuses")
	}
}

const s4BlockingSource = "pl-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

func s4CheckBlockingProperties(t *testing.T, h *s4Host) {
	t.Helper()
	var result struct {
		Bead struct {
			Links []struct {
				To         model.Ref
				Kind       string
				Properties model.LinkProperties
			}
		}
	}
	if err := json.Unmarshal(s4Call(t, h, "bead.get", s4Ref(s4BlockingSource), ""), &result); err != nil {
		t.Fatal(err)
	}
	for _, link := range result.Bead.Links {
		if link.Kind == "blocks" && link.To.ID == s4FixtureParent &&
			len(link.Properties) == 2 && string(link.Properties["active"]) == "true" && string(link.Properties["weight"]) == "7" {
			return
		}
	}
	t.Fatal("blocking relation lost its endpoint or typed properties")
}

func s4RejectUnmarkedSlug(t *testing.T, h *s4Host) {
	t.Helper()
	meta := s4Meta(t, h.runtime.Store)
	before := s4Rows(t, h.runtime.Store)
	for _, test := range []struct {
		method string
		params map[string]any
		code   string
	}{
		{"bead.create", map[string]any{"type": "issue", "fields": map[string]any{"title": "slug refusal"}, "slug": "first-name"}, "unsupported"},
		{"bead.update", map[string]any{"id": map[string]string{"id": s4FixtureParent}, "slug": "second-name"}, "invalid_params"},
		{"bead.update", map[string]any{"id": map[string]string{"id": s4FixtureParent}, "slug": nil}, "invalid_params"},
	} {
		// Send the extended field over the wire even if this client version's legacy schema rejects it.
		test.params["_meta"] = map[string]any{"project": "pl", "agent": "restore-acceptance", "idempotencyKey": s4SHA(s4JSON(t, test.params))}
		raw := s4JSON(t, map[string]any{"jsonrpc": "2.0", "id": "slug", "method": test.method, "params": test.params})
		req, err := http.NewRequestWithContext(t.Context(), "POST", h.server.URL+"/rpc/v1", bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Plug-RPC", "1")
		req.Header.Set("Accept", "application/json")
		res, err := h.server.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		var result struct{ Error *wire.Error }
		err = json.NewDecoder(res.Body).Decode(&result)
		res.Body.Close()
		// Unmarked hosts may reject the new shape in the legacy wire catalog or at the migration boundary.
		if err != nil || result.Error == nil || (result.Error.Data.Code != test.code && result.Error.Data.Code != "invalid_params") {
			t.Fatalf("unmarked %s accepted slug or returned unrelated failure: %+v %v", test.method, result, err)
		}
		t.Logf("unmarked %s slug refused: %d/%s", test.method, result.Error.Code, result.Error.Data.Code)
	}
	if meta != s4Meta(t, h.runtime.Store) || !maps.Equal(before, s4Rows(t, h.runtime.Store)) {
		t.Fatal("unmarked slug refusal changed state")
	}
}

// A converter import has a second, operation-specific D32 admission at
// finish. The host checks it twice, independently of the canonical manifest.
// Use a known begin key so the signer can bind the exact converter operation
// before transmitting any write. Native head/full transfers use the stock CLI
// and its ordinary manifest-only admission.
func s4ImportRepresentative(t *testing.T, h *s4Host, key ed25519.PrivateKey) {
	t.Helper()
	path := s4Representative(t)
	body := s4Read(t, path)
	m := s4Manifest(t, path)
	inspected, err := converterroundtrip.InspectImport(t.Context(), bytes.NewReader(body))
	if err != nil || inspected.ArchiveSHA256 != s4ReferenceHash || string(inspected.SourceStoreID) != m.StoreID || len(inspected.DerivedSHA256) != 64 {
		t.Fatalf("converter fixture inspection: %v", err)
	}
	beginKey := s4SHA([]byte("bounded native fixture/import"))
	binding := struct {
		Version        string                    `json:"version"`
		Mode           string                    `json:"mode"`
		Actor          model.PrincipalRef        `json:"actor"`
		Scope          string                    `json:"scope"`
		Authority      string                    `json:"authority"`
		HistoryMode    driver.RestoreHistoryMode `json:"historyMode"`
		Operation      string                    `json:"operation"`
		SourceStoreID  string                    `json:"sourceStoreId"`
		ArchiveDigest  string                    `json:"archiveDigest"`
		DerivedDigest  string                    `json:"derivedDigest"`
		IdempotencyKey string                    `json:"idempotencyKey"`
	}{"restore-import/admission/v1", "anonymous-local", model.PrincipalRef{Kind: "anonymous", ID: "anonymous"}, "restore-acceptance", "trusted-human-presence", driver.RestoreHistoryModeSnapshot, "admin.restore.begin", m.StoreID, inspected.ArchiveSHA256, inspected.DerivedSHA256, beginKey}
	admission := s4SHA(append([]byte("plug.restore.import.admission/v1\x00"), s4JSON(t, binding)...))
	digest := s4SHA(s4JSON(t, m))
	proof := s4Grants(t, key, digest, s4Grant{"admin.restore.begin", digest}, s4Grant{"admin.restore.chunk", digest}, s4Grant{"admin.restore.finish", digest}, s4Grant{"admin.restore.begin", admission})
	call := func(method string, params map[string]any, key string) string {
		t.Helper()
		params["humanPresence"] = proof
		var response struct{ RestoreID, State string }
		raw := s4Call(t, h, method, params, key)
		if err := json.Unmarshal(raw, &response); err != nil || response.RestoreID == "" {
			t.Fatalf("%s invalid restore response: %v", method, err)
		}
		if method == "admin.restore.finish" && response.State != "complete" || method != "admin.restore.finish" && response.State != "receiving" {
			t.Fatalf("%s state %q", method, response.State)
		}
		return response.RestoreID
	}
	before := h.attempts.Load()
	id := call("admin.restore.begin", map[string]any{"manifest": m, "history": "head"}, beginKey)
	if got := call("admin.restore.chunk", map[string]any{"restoreId": id, "page": 0, "data": body, "sha256": s4SHA(body)}, ""); got != id {
		t.Fatal("converter chunk changed restore session")
	}
	if got := call("admin.restore.finish", map[string]any{"restoreId": id, "manifestSha256": digest}, ""); got != id {
		t.Fatal("converter finish changed restore session")
	}
	if h.attempts.Load()-before != 5 {
		t.Fatal("expected signed begin, chunk, finish and two converter operation admissions")
	}
	t.Logf("converter import: three manifest admissions %s and two complete operation admissions %s", digest, admission)
}

func TestUnmarkedScratchBoundedFixture(t *testing.T) {
	dir := s4FixtureDir(t)
	files, err := os.ReadDir(dir)
	if err != nil || len(files) != 0 {
		t.Fatal("fixture output directory must be empty")
	}
	pub, key := s4Keys(t)
	original := filepath.Join(t.TempDir(), "fixture.db")
	h := s4Native(t, "sqlite", original, pub)
	s4ImportRepresentative(t, h, key)
	s4ImportedRows(t, h)
	s4WriteOp(t, h, model.Op{Kind: model.OpLink, Link: &model.LinkOp{
		From: model.Ref{ID: s4BlockingSource}, To: model.Ref{ID: s4FixtureParent}, LinkKind: "blocks",
		Properties: model.LinkProperties{"active": json.RawMessage("true"), "weight": json.RawMessage("7")},
	}})
	s4CheckBlockingProperties(t, h)
	s4RejectUnmarkedSlug(t, h)
	f := s4Fixture{Project: "pl", Parent: s4FixtureParent, TestHead: os.Getenv("GITHUB_SHA")}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	f.TestBinary = s4FileDigest(t, exe)
	child := s4WriteOp(t, h, s4Child(f.Parent))
	if child.ID != f.Parent+".1" {
		t.Fatal("retired fixture child must be .1")
	}
	f.Retired = child.ID
	s4WriteOp(t, h, model.Op{Kind: model.OpDelete, Delete: &model.DeleteOp{Target: child}})
	s4Absent(t, h, f.Retired)
	// Distinct priorities make the ordinary ordering observable for both producers.
	readyProbe := func(priority int) string {
		return s4WriteOp(t, h, model.Op{Kind: model.OpCreate, Create: &model.CreateOp{
			Type: "issue", Project: f.Project,
			Fields: map[string]any{"title": fmt.Sprintf("Order probe P%d", priority), "priority": priority},
		}}).ID
	}
	lower := readyProbe(4)
	higher := readyProbe(0)
	s4WorkflowFixture(t, h, &f)
	f.Ready = s4OwnerReady(t, h)
	if first, last := slices.Index(f.Ready, higher), slices.Index(f.Ready, lower); first < 0 || last <= first {
		t.Fatal("source did not return both ordinary probes in priority order")
	}
	if !slices.Contains(f.Ready, f.ActiveID) || slices.Contains(f.Ready, f.EndedID) || !slices.Contains(f.Ready, f.Parent) {
		t.Fatal("source queue must include ordinary and active workflow items")
	}
	cp := s4WorkflowCheckpoint(t, h.runtime.Store, f)
	f.CheckpointGeneration, f.CheckpointSHA = cp.Generation, s4SHA(cp.Payload)
	f.Meta = s4Meta(t, h.runtime.Store)
	f.RowsSHA = s4SHA(s4JSON(t, s4Rows(t, h.runtime.Store)))
	f.AllocatorSHA = s4SHA(s4JSON(t, s4ReadAllocators(t, h.runtime.Store)))
	tarPath := s4Produce(t, h, key, "head")
	mf := s4Manifest(t, tarPath)
	body := s4Read(t, tarPath)
	canonical := s4JSON(t, mf)
	f.HeadSHA, f.ManifestSHA, f.NativeDigest = s4SHA(body), s4SHA(canonical), mf.NativeDigest
	if mf.NativeHead != f.Meta.Head.String() || mf.NativeIncarnation != f.Meta.Incarnation || mf.NativeStoreID != string(f.Meta.StoreID) {
		t.Fatal("native export lost source binding")
	}
	s4Evidence(t, h.runtime.Store, tarPath)
	raw, _, err := restore.Dump(t.Context(), h.runtime.Store, "full")
	var trunc driver.ErrTruncated
	if !errors.As(err, &trunc) || trunc.Floor != f.Meta.HistoryFloor || trunc.Floor.IsZero() || len(raw) != 0 {
		t.Fatalf("wrong full export outcome for head-imported source: %v", err)
	}
	h.close(t)
	f.SeedSHA, f.ConfigSHA = s4SealSeed(t, dir, original)
	s4FullFixture(t, dir)
	s4WriteNew(t, filepath.Join(dir, "head.tar"), body)
	s4WriteNew(t, filepath.Join(dir, "head.manifest.json"), canonical)
	s4WriteNew(t, filepath.Join(dir, "fixture.json"), s4JSON(t, f))
	t.Logf("sealed fixture: head=%s seed_sha256=%s tar_sha256=%s checkpoint_generation=%d checkpoint_sha256=%s", f.Meta.Head, f.SeedSHA, f.HeadSHA, f.CheckpointGeneration, f.CheckpointSHA)
}

// Require original imported tar and all its evidence members. Check both their
// archive bytes and the bytes returned by the store's snapshot-bound blob API.
func s4Evidence(t *testing.T, s driver.Store, path string) {
	t.Helper()
	original := s4Representative(t)
	required := map[string]bool{s4ReferenceHash: true}
	for _, f := range s4Manifest(t, original).Files {
		required[f.SHA256] = true
	}
	meta := s4Meta(t, s)
	r, err := s.Read(t.Context(), driver.View{Incarnation: meta.Incarnation, At: &meta.Head})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}
	var archive *dumpformat.Archive
	var stream *dumpformat.NativeHeadStream
	if info.Size() > dumpformat.MaxArchiveBytes {
		var streamErr error
		stream, streamErr = dumpformat.ReadNativeHeadStream(t.Context(), f, info.Size())
		if streamErr != nil {
			t.Fatal(streamErr)
		}
		archive = stream.Archive
	} else {
		archive, err = dumpformat.Read(f)
		if err != nil {
			t.Fatal(err)
		}
		defer archive.ReleaseNativeDecoded()
	}
	count := 0
	var total int
	for k, f := range archive.Manifest().Files {
		hash, ok := strings.CutPrefix(k, "blobs/")
		if !ok {
			continue
		}
		var image []byte
		if stream != nil {
			member, memberOK := stream.Member(k)
			if memberOK {
				image, err = io.ReadAll(member)
			}
			ok = memberOK
		} else {
			image, ok = archive.Member(k)
		}
		if !ok || s4SHA(image) != hash || f.SHA256 != hash || f.Size != int64(len(image)) {
			t.Fatal("invalid archive evidence member", k)
		}
		data, err := r.Blob(t.Context(), driver.Hash(hash))
		if err != nil || !bytes.Equal(data, image) {
			t.Fatalf("retained evidence bytes differ: %s %v", hash, err)
		}
		delete(required, hash)
		count++
		total += len(data)
	}
	if len(required) != 0 {
		t.Fatalf("missing original converter evidence digests: %v", slices.Sorted(maps.Keys(required)))
	}
	t.Logf("verified %d archive and persisted evidence blobs, %d bytes", count, total)
}

// Native restore resets graph history at revision one. Compute the complete
// expected target from the actual exported records, changing only the identity
// fields which the storage contract explicitly rebinds at publication.
func s4CheckPublishedRows(t *testing.T, s driver.Store, path, envelopeDigest string, workflowIDs ...string) {
	t.Helper()
	meta := s4Meta(t, s)
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}
	var archive *dumpformat.Archive
	var records io.Reader
	if info.Size() > dumpformat.MaxArchiveBytes {
		stream, streamErr := dumpformat.ReadNativeHeadStream(t.Context(), f, info.Size())
		if streamErr != nil {
			t.Fatal(streamErr)
		}
		archive = stream.Archive
		var ok bool
		records, ok = stream.Member("records/native.ndjson")
		if !ok {
			t.Fatal("missing native records")
		}
	} else {
		archive, err = dumpformat.Read(f)
		if err != nil {
			t.Fatal(err)
		}
		defer archive.ReleaseNativeDecoded()
		data, ok := archive.NativeMember("records/native.ndjson")
		if !ok {
			t.Fatal("missing native records")
		}
		records = bytes.NewReader(data)
	}
	expected := map[string]string{}
	decoder := json.NewDecoder(records)
	for {
		var row struct {
			Kind string
			Ref  model.Ref
			Body json.RawMessage
		}
		err := decoder.Decode(&row)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if slices.Contains(workflowIDs, row.Ref.ID) {
			t.Fatalf("provider item %s also has an ordinary row", row.Ref.ID)
		}
		v, err := wire.DecodeJSON(row.Body)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := v.(map[string]any)
		switch {
		case row.Ref.ID == "restore/archive" && row.Kind == "restore-archive":
			if incarnation, _ := body["native_incarnation"].(string); incarnation != "" {
				body["native_incarnation"] = meta.Incarnation
				if binding, ok := body["history_binding"].(map[string]any); ok {
					binding["incarnation"] = meta.Incarnation
				}
			}
		case row.Ref.ID == driver.SourcePlaneCommitRecordID && row.Kind == "instance_config":
			body["incarnation"] = meta.Incarnation
			body["revision"] = json.Number("1")
			providers, _ := body["providers"].([]any)
			for _, provider := range providers {
				binding, ok := provider.(map[string]any)
				if !ok {
					t.Fatal("invalid archived provider")
				}
				origin, ok := binding["origin"].(map[string]any)
				if !ok {
					t.Fatal("invalid archived provider origin")
				}
				origin["incarnation"] = meta.Incarnation
				if envelopeDigest != "" && origin["namespace"] == driver.SourcePlaneWorkflowNamespaceV1 {
					binding["envelopeSHA256"] = envelopeDigest
				}
			}
		}
		k := s4RowKey(t, row.Kind, row.Ref)
		if _, duplicate := expected[k]; duplicate {
			t.Fatal("duplicate native row")
		}
		expected[k] = s4SHA(s4JSON(t, v))
	}
	if len(expected) != archive.Manifest().RecordCount || !maps.Equal(expected, s4Rows(t, s)) {
		t.Fatal("reopened rows differ from full archived bodies after required incarnation rebinding")
	}
}

// The fixture starts an ordinary workflow after the converter import. Its
// checkpoint has no source origin to rebind, so every byte must survive.
func s4CheckWorkflowCheckpoint(t *testing.T, cp driver.Checkpoint, f s4Fixture, target *s4Host) {
	t.Helper()
	got := s4WorkflowCheckpoint(t, target.runtime.Store, f)
	if got.Generation != cp.Generation || !bytes.Equal(got.Payload, cp.Payload) {
		t.Fatalf("restored workflow generation=%d/%d payload_sha256=%s/%s", got.Generation, cp.Generation, s4SHA(got.Payload), f.CheckpointSHA)
	}
	var result struct{ Bead struct{ ID string } }
	if err := json.Unmarshal(s4Call(t, target, "bead.get", s4Ref(f.ActiveID), ""), &result); err != nil || result.Bead.ID != f.ActiveID {
		t.Fatalf("owner could not read restored active item %s: %v", f.ActiveID, err)
	}
	_, err := s4ClientAs(t, target.server.URL, target.project, "other-agent").Call(t.Context(), "bead.get", s4Ref(f.ActiveID), "")
	var denied *wire.Error
	if !errors.As(err, &denied) || denied.Data.Code != "forbidden" {
		t.Fatalf("another agent got an unexpected result reading the active item: %v", err)
	}
}

type s4ReleaseReceipt struct {
	Release    string      `json:"producer_release"`
	TestHead   string      `json:"test_head"`
	TestBinary string      `json:"test_executable_sha256"`
	FixtureSHA string      `json:"fixture_sha256"`
	SourceSHA  string      `json:"source_sha256"`
	Meta       driver.Meta `json:"source_meta"`
	Artifacts  map[string]struct {
		Outcome      string `json:"outcome"`
		SHA          string `json:"archive_sha256"`
		ManifestSHA  string `json:"manifest_sha256"`
		NativeDigest string `json:"native_digest"`
		Pages        int    `json:"rpc_pages"`
	} `json:"artifacts"`
}

func TestUnmarkedScratchBoundedHeadRestore(t *testing.T) {
	dir := s4FixtureDir(t)
	fixturePath := filepath.Join(dir, "fixture.json")
	var f s4Fixture
	if err := json.Unmarshal(s4Read(t, fixturePath), &f); err != nil {
		t.Fatal(err)
	}
	if f.Project != "pl" || f.Parent != s4FixtureParent || f.Retired != f.Parent+".1" || f.TestBinary == "" || f.ActiveRun == "" || f.EndedRun == "" || f.ActiveID == "" || f.EndedID == "" || s4FileDigest(t, filepath.Join(dir, ".plug/config.yaml")) != f.ConfigSHA {
		t.Fatal("invalid bounded fixture receipt")
	}
	releasePath := s4ScratchFile(t, os.Getenv("PLUG_S4_BOUNDED_DEPLOYED_RECEIPT"))
	var release s4ReleaseReceipt
	if err := json.Unmarshal(s4Read(t, releasePath), &release); err != nil {
		t.Fatal(err)
	}
	head := release.Artifacts["head"]
	if release.Release != "e8bb8123228e2836f4d37d5aa4eb3f5bf90c0681" || len(release.TestHead) != 40 || len(release.TestBinary) != 64 || release.FixtureSHA != s4FileDigest(t, fixturePath) || release.SourceSHA != f.SeedSHA || release.Meta != f.Meta || head.Outcome != "archive" || head.Pages < 1 || release.Artifacts["full"].Outcome != "history_truncated" {
		t.Fatal("deployed-source archive receipt does not bind the same fixture, history or source")
	}
	pub, key := s4Keys(t)
	seed := stageUnmarkedScratch(t, filepath.Join(dir, "seed.db"), f.SeedSHA)
	source := s4Native(t, "sqlite", seed, pub)
	src := source.runtime.Store
	cp := s4WorkflowCheckpoint(t, src, f)
	if cp.Generation <= 1 || cp.Generation != f.CheckpointGeneration || s4SHA(cp.Payload) != f.CheckpointSHA {
		t.Fatal("reopened source checkpoint differs from the sealed fixture")
	}
	checkpointMember, err := dumpformat.EncodeNativeWorkflowCheckpoint(cp)
	if err != nil {
		t.Fatal(err)
	}
	candidate := s4Manifest(t, s4ScratchFile(t, filepath.Join(dir, "head.tar")))
	deployed := s4Manifest(t, s4ScratchFile(t, filepath.Join(filepath.Dir(releasePath), "head.tar")))
	member := dumpformat.File{SHA256: s4SHA(checkpointMember), Size: int64(len(checkpointMember))}
	if candidate.Files[dumpformat.NativeWorkflowCheckpointMember] != member {
		t.Fatal("candidate archive does not bind the original workflow checkpoint and generation")
	}
	legacy := candidate
	legacy.Files = maps.Clone(candidate.Files)
	delete(legacy.Files, dumpformat.NativeWorkflowCheckpointMember)
	legacy.NativeDigest = deployed.NativeDigest
	if candidate.NativeDigest == deployed.NativeDigest || !reflect.DeepEqual(legacy, deployed) {
		t.Fatal("deployed and candidate archive manifests differ outside the workflow checkpoint")
	}
	rows := s4Rows(t, src)
	alloc := s4ReadAllocators(t, src)
	if s4Meta(t, src) != f.Meta || s4SHA(s4JSON(t, rows)) != f.RowsSHA || s4SHA(s4JSON(t, alloc)) != f.AllocatorSHA || !slices.Equal(s4OwnerReady(t, source), f.Ready) {
		t.Fatal("reopened sealed fixture differs from producer state")
	}
	ordinary := slices.DeleteFunc(slices.Clone(f.Ready), func(id string) bool { return id == f.ActiveID })
	if len(ordinary)+1 != len(f.Ready) || len(ordinary) < 3 {
		t.Fatal("source did not expose exactly one active workflow item and ordinary ready work")
	}
	for _, producer := range []struct {
		name, dir, sha, manifest, nativeDigest string
		image                                  dumpformat.Manifest
		hasCheckpoint                          bool
		wantReady                              []string
	}{
		{"candidate_to_candidate", dir, f.HeadSHA, f.ManifestSHA, f.NativeDigest, candidate, true, f.Ready},
		{"deployed_to_candidate", filepath.Dir(releasePath), head.SHA, head.ManifestSHA, head.NativeDigest, deployed, false, ordinary},
	} {
		t.Run(producer.name, func(t *testing.T) {
			path := s4ScratchFile(t, filepath.Join(producer.dir, "head.tar"))
			mf := producer.image
			if s4FileDigest(t, path) != producer.sha || s4SHA(s4JSON(t, mf)) != producer.manifest || s4FileDigest(t, filepath.Join(producer.dir, "head.manifest.json")) != producer.manifest || mf.NativeDigest != producer.nativeDigest {
				t.Fatal("archive or manifest differs from its producer receipt")
			}
			if mf.Scope != "plug-native-store" || mf.History != "head" || mf.NativeHead != f.Meta.Head.String() || mf.NativeStoreID != string(f.Meta.StoreID) || mf.NativeIncarnation != f.Meta.Incarnation {
				t.Fatal("archive differs from the sealed source head")
			}
			s4Evidence(t, src, path)
			for _, kind := range []string{"sqlite", "postgres"} {
				t.Run(kind, func(t *testing.T) {
					dsn := s4Target(t, kind)
					target := s4Native(t, kind, dsn, pub)
					previous := s4Meta(t, target.runtime.Store)
					if !previous.Head.IsZero() || len(s4Rows(t, target.runtime.Store)) != 0 {
						t.Fatal("restore target must be empty")
					}
					if err := s4Restore(t, target, key, path, "head"); err != nil {
						t.Fatalf("restore untouched %s archive: %v", producer.name, err)
					}
					s4CheckRestorePresence(t, target, producer.manifest)
					published := s4Meta(t, target.runtime.Store)
					if published.StoreID != f.Meta.StoreID || published.HistoryFloor.String() != "1" || published.Head.String() != "1" || published.Incarnation == previous.Incarnation || published.Incarnation == f.Meta.Incarnation {
						t.Fatal("wrong published revision or incarnation")
					}
					target.close(t)
					reopened := s4Native(t, kind, dsn, pub)
					s4CheckPublishedRows(t, reopened.runtime.Store, path, "", f.ActiveID, f.EndedID)
					if s4Meta(t, reopened.runtime.Store) != published || !reflect.DeepEqual(alloc, s4ReadAllocators(t, reopened.runtime.Store)) {
						t.Fatal("normalized graph, statuses, property values or allocator changed after reopen")
					}
					s4Evidence(t, reopened.runtime.Store, path)
					s4CheckBlockingProperties(t, reopened)
					if producer.hasCheckpoint {
						s4CheckWorkflowCheckpoint(t, cp, f, reopened)
					} else {
						got, err := reopened.runtime.Store.(driver.CheckpointStore).LoadCheckpoint(t.Context(), driver.SourcePlaneWorkflowNamespaceV1)
						if err != nil || got.Generation != 0 || len(got.Payload) != 0 {
							t.Fatalf("deployed archive restored an unexpected workflow checkpoint: generation=%d err=%v", got.Generation, err)
						}
						s4Absent(t, reopened, f.ActiveID)
					}
					s4Absent(t, reopened, f.EndedID)
					got := s4OwnerReady(t, reopened)
					if !slices.Equal(producer.wantReady, got) {
						t.Fatalf("restored ready ordering differs: got %v, want %v", got, producer.wantReady)
					}
					t.Logf("restored ready count=%d digest=%s", len(got), s4OrderHash(t, got))
					s4Absent(t, reopened, f.Retired)
					t.Run("RejectRetiredChildReuse", func(t *testing.T) { s4RejectRetiredChild(t, reopened, f) })
					child := s4WriteOp(t, reopened, s4Child(f.Parent))
					if child.ID != f.Parent+".2" {
						t.Fatalf("retired child ID reused or counter skipped: %q", child.ID)
					}
					reopened.close(t)
					again := s4Native(t, kind, dsn, pub)
					if !bytes.Contains(s4Call(t, again, "bead.get", s4Ref(child.ID), ""), s4JSON(t, child.ID)) {
						t.Fatal("ordinary write did not survive a second reopen")
					}
				})
			}
		})
	}
}

// Exercise the continuation method that the normal writer uses for this
// fixture's allocator, including the two update locks for candidate and fact.
func s4RejectRetiredChild(t *testing.T, h *s4Host, f s4Fixture) {
	t.Helper()
	s := h.runtime.Store
	ctx := t.Context()
	meta := s4Meta(t, s)
	rows := s4Rows(t, s)
	inventory := s4ReadAllocators(t, s)
	var prefix string
	owners := 0
	for _, profile := range inventory.Projects {
		if profile.Children[f.Parent] == 1 {
			prefix = profile.Prefix
			owners++
		}
	}
	for _, counter := range inventory.Parents {
		if counter.Parent == f.Parent && counter.LastChild == 1 {
			owners++
		}
	}
	if owners != 1 {
		t.Fatal("missing unique persisted owner of the retired child counter")
	}
	var fact driver.LockKey
	var err error
	if prefix != "" {
		fact, err = driver.AllocatorLock(prefix)
	} else {
		fact, err = driver.ParentCounterLock(meta.Incarnation, f.Parent)
	}
	if err != nil {
		t.Fatal(err)
	}
	tx, err := s.Write(ctx, h.runtime.Lease)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Close()
	ref := model.RefByID(f.Retired, "0")
	if _, err := tx.Lock(ctx, driver.LockSet{{Key: driver.LockKey{Kind: driver.LockRecord, Ref: &ref}, Mode: driver.LockUpdate}, {Key: fact, Mode: driver.LockUpdate}}); err != nil {
		t.Fatal(err)
	}
	if prefix != "" {
		err = tx.(driver.AllocatorContinuation).AllocateChild(ctx, f.Parent, f.Retired)
	} else {
		err = tx.(driver.ParentCounterContinuation).ConsumeParentChild(ctx, f.Parent, f.Retired)
	}
	if !errors.Is(err, driver.ErrConflict) || !strings.Contains(err.Error(), "counter already consumed "+f.Retired) {
		t.Fatalf("restored allocator allowed a reused child or returned an unrelated refusal: %v", err)
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if meta != s4Meta(t, s) || !maps.Equal(rows, s4Rows(t, s)) || !reflect.DeepEqual(inventory, s4ReadAllocators(t, s)) {
		t.Fatal("retired ID conflict changed persisted allocation or graph")
	}
	t.Log("retired .1 allocation refused as an already-consumed counter under update locks")
}

func s4FullSource(t *testing.T, pub ed25519.PublicKey, key ed25519.PrivateKey) (string, string, dumpformat.Manifest) {
	t.Helper()
	db := filepath.Join(t.TempDir(), "native.db")
	source := s4Native(t, "sqlite", db, pub)
	s4WriteOp(t, source, model.Op{Kind: model.OpCreate, Create: &model.CreateOp{Type: "issue", Project: "pl", Fields: map[string]any{"title": "Born native full history"}}})
	meta := s4Meta(t, source.runtime.Store)
	if !meta.HistoryFloor.IsZero() || meta.Head.IsZero() {
		t.Fatal("full refusal needs nonempty native history from revision zero")
	}
	path := s4Produce(t, source, key, "full")
	mf := s4Manifest(t, path)
	if mf.History != "full" || mf.NativeHead != meta.Head.String() || mf.ChangesetCount == 0 || mf.VersionCount == 0 {
		t.Fatal("valid full native history required")
	}
	source.close(t)
	return db, path, mf
}

func s4NativeConfig(dsn string) []byte {
	return []byte(fmt.Sprintf("driver: sqlite\ndsn: %s\nlisten: 127.0.0.1:0\nproject: pl\nrollback_window: false\n", dsn))
}

func s4SealSeed(t *testing.T, dir, original string) (string, string) {
	t.Helper()
	dest := filepath.Join(dir, "seed.db")
	// SQLite backup creates an independent closed database including committed WAL pages.
	const backup = `import sqlite3,sys,pathlib
source=sqlite3.connect(pathlib.Path(sys.argv[1]).as_uri()+"?mode=ro",uri=True)
target=sqlite3.connect(sys.argv[2])
try: source.backup(target)
finally: target.close();source.close()`
	if out, err := exec.CommandContext(t.Context(), "python3", "-I", "-c", backup, original, dest).CombinedOutput(); err != nil {
		t.Fatalf("fixture backup failed: %v %s", err, out)
	}
	seedSHA := s4FileDigest(t, dest)
	if err := os.Mkdir(filepath.Join(dir, ".plug"), 0700); err != nil {
		t.Fatal(err)
	}
	config := s4NativeConfig(dest)

	s4WriteNew(t, filepath.Join(dir, ".plug/config.yaml"), config)

	return seedSHA, s4SHA(config)
}
func s4FullFixture(t *testing.T, root string) {
	t.Helper()
	dir := filepath.Join(root, "native-full")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	pub, key := s4Keys(t)
	db, path, mf := s4FullSource(t, pub, key)
	seed, config := s4SealSeed(t, dir, db)
	raw := s4Read(t, path)
	manifest := s4JSON(t, mf)
	s4WriteNew(t, filepath.Join(dir, "full.tar"), raw)
	s4WriteNew(t, filepath.Join(dir, "full.manifest.json"), manifest)
	s4WriteNew(t, filepath.Join(dir, "fixture.json"), s4JSON(t, map[string]string{"project": "pl", "seed_sha256": seed, "config_sha256": config, "full_archive_sha256": s4SHA(raw), "full_manifest_sha256": s4SHA(manifest), "native_digest": mf.NativeDigest, "test_head": os.Getenv("GITHUB_SHA")}))
}
func TestUnmarkedScratchNativeFullRestoreRefusal(t *testing.T) {
	pub, key := s4Keys(t)
	_, path, mf := s4FullSource(t, pub, key)
	s4FullReceivers(t, pub, key, path, mf)
}

func TestUnmarkedScratchDeployedFullRestoreRefusal(t *testing.T) {
	dir := filepath.Join(s4FixtureDir(t), "native-full")
	fpath := filepath.Join(dir, "fixture.json")
	var fixture map[string]string
	if err := json.Unmarshal(s4Read(t, fpath), &fixture); err != nil {
		t.Fatal(err)
	}
	receipt := s4ScratchFile(t, os.Getenv("PLUG_S4_BOUNDED_DEPLOYED_FULL_RECEIPT"))
	var proof s4ReleaseReceipt
	if err := json.Unmarshal(s4Read(t, receipt), &proof); err != nil {
		t.Fatal(err)
	}
	receiptDir := filepath.Dir(receipt)
	path := filepath.Join(receiptDir, "full.tar")
	full := proof.Artifacts["full"]
	mf := s4Manifest(t, path)
	if proof.Release != "e8bb8123228e2836f4d37d5aa4eb3f5bf90c0681" || len(proof.TestHead) != 40 || len(proof.TestBinary) != 64 || proof.FixtureSHA != s4FileDigest(t, fpath) || proof.SourceSHA != s4FileDigest(t, filepath.Join(dir, "seed.db")) || proof.SourceSHA != fixture["seed_sha256"] || full.Outcome != "archive" || full.Pages < 1 || full.SHA != fixture["full_archive_sha256"] || full.SHA != s4FileDigest(t, path) || full.SHA != s4FileDigest(t, filepath.Join(dir, "full.tar")) || full.ManifestSHA != fixture["full_manifest_sha256"] || full.ManifestSHA != s4FileDigest(t, filepath.Join(receiptDir, "full.manifest.json")) || full.ManifestSHA != s4FileDigest(t, filepath.Join(dir, "full.manifest.json")) || full.ManifestSHA != s4SHA(s4JSON(t, mf)) {
		t.Fatal("deployed full archive or its receipt differs from candidate source")
	}
	if mf.History != "full" || mf.NativeHead != proof.Meta.Head.String() || !proof.Meta.HistoryFloor.IsZero() || mf.NativeIncarnation != proof.Meta.Incarnation || mf.NativeStoreID != string(proof.Meta.StoreID) || mf.NativeDigest != full.NativeDigest || mf.NativeDigest != fixture["native_digest"] || mf.VersionCount == 0 || mf.ChangesetCount == 0 {
		t.Fatal("invalid deployed native full history binding")
	}
	pub, key := s4Keys(t)
	s4FullReceivers(t, pub, key, path, mf)
}

func s4FullReceivers(t *testing.T, pub ed25519.PublicKey, key ed25519.PrivateKey, path string, mf dumpformat.Manifest) {
	t.Helper()
	for _, kind := range []string{"sqlite", "postgres"} {
		t.Run(kind, func(t *testing.T) {
			dsn := s4Target(t, kind)
			target := s4Native(t, kind, dsn, pub)
			before := s4Meta(t, target.runtime.Store)
			rows := s4Rows(t, target.runtime.Store)
			cp := s4CheckpointState(t, target.runtime.Store)
			alloc := s4ReadAllocators(t, target.runtime.Store)
			err := s4Restore(t, target, key, path, "full")
			var rpc *wire.Error
			if !errors.As(err, &rpc) || rpc.Data.Code != "restore_violation" || rpc.Data.Details["mode"] != "full" || rpc.Data.Details["reason"] != string(driver.RestoreHistoryReasonNotYetSupported) {
				t.Fatalf("unexpected full restore refusal: %v", err)
			}
			target.close(t)
			again := s4Native(t, kind, dsn, pub)
			if before != s4Meta(t, again.runtime.Store) || !maps.Equal(rows, s4Rows(t, again.runtime.Store)) || !maps.Equal(cp, s4CheckpointState(t, again.runtime.Store)) || !reflect.DeepEqual(alloc, s4ReadAllocators(t, again.runtime.Store)) {
				t.Fatal("typed full restore refusal changed reopened target")
			}
			t.Logf("full source head=%s native_digest=%s restore=%s/%s, target unchanged after reopen", mf.NativeHead, mf.NativeDigest, rpc.Data.Code, rpc.Data.Details["reason"])
		})
	}
}
