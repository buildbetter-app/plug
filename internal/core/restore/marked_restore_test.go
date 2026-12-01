package restore_test

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/dumpformat"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/pipeline"
	"github.com/buildbetter-app/plugs/internal/core/port"
	"github.com/buildbetter-app/plugs/internal/core/restore"
	"github.com/buildbetter-app/plugs/internal/core/scopecoverage"
	"github.com/buildbetter-app/plugs/internal/core/scopemigration"
	"github.com/buildbetter-app/plugs/internal/core/scopeprojection"
	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/internal/server/pluginhost"
	"github.com/buildbetter-app/plugs/internal/storage/conformance"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/buildbetter-app/plugs/internal/storage/memory"
	"github.com/buildbetter-app/plugs/internal/storage/postgres"
	"github.com/buildbetter-app/plugs/internal/storage/sqlite"
	"github.com/buildbetter-app/plugs/internal/testclock"
	"github.com/buildbetter-app/plugs/plugins/workflow"
)

var markedOwner = model.PrincipalRef{Kind: "user", ID: "marked-owner"}

const markedActive = workflow.ItemPrefix + "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
const markedCompleted = workflow.ItemPrefix + "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

func TestMarkedNativeRestoreAcrossDrivers(t *testing.T) {
	testMarkedNativeTransfer(t, "memory", "memory", "sqlite", "postgres")
	t.Run("sqlite_to_postgres", func(t *testing.T) {
		testMarkedNativeTransfer(t, "sqlite", "postgres")
	})
}

func testMarkedNativeTransfer(t *testing.T, sourceEngine string, targetEngines ...string) {
	t.Helper()
	ctx := t.Context()
	source, reopenSource := openMarkedTestStore(t, sourceEngine)
	defer func() { _ = source.Close() }()
	lease := markedTestLease(t, source)
	legacy, cutover := publishMarkedCutover(t, source, lease)
	refresh := pipeline.WithCoverageRefresh(func(ctx context.Context, head driver.CoreSnapshotExpectation, changes []driver.Record, mutation *driver.CheckpointMutation) (*scopecoverage.Publication, error) {
		return scopemigration.PrepareCoverageRefresh(ctx, source, head, changes, mutation, nil)
	})
	first := createMarkedNode(t, source, lease, nil, json.RawMessage(`"old-slug"`), "initial-default", refresh)
	prefixed := createMarkedNode(t, source, lease, markedTestPrefix{}, nil, "initial-prefix", refresh)
	if first.Results[0].Ref.ID != "0000000001" || prefixed.Results[0].Ref.ID != "TK-0000000001" {
		t.Fatal("fixture did not mint both allocator formats")
	}
	_, err := markedTestWriter(t, source, lease, nil, refresh).Apply(ctx, markedOwner, model.ChangeSet{Ops: []model.Op{{Kind: model.OpPatch, Patch: &model.PatchOp{
		Target: first.Results[0].Ref, Fields: map[string]any{}, Slug: json.RawMessage(`"new-slug"`),
	}}}}, model.WriteMeta{Method: "tx.apply", IdempotencyKey: sha([]byte("rename-slug"))[:32]})
	if err != nil {
		t.Fatal(err)
	}
	allocation, checkpoint := publishMarkedWorkflow(t, source, lease)
	if err := lease.Release(ctx); err != nil {
		t.Fatal(err)
	}
	if reopenSource != nil {
		if err := source.Close(); err != nil {
			t.Fatal(err)
		}
		source = reopenSource()
	}
	for _, history := range []string{"head", "full"} {
		t.Run(history, func(t *testing.T) {
			data, manifest, err := restore.Dump(ctx, source, history)
			if err != nil {
				t.Fatal(err)
			}
			archive, err := dumpformat.Read(bytes.NewReader(data))
			if err != nil {
				t.Fatal(err)
			}
			manifestObject, hash := manifestForRestore(t, archive)
			if sourceEngine == "memory" && history == "head" {
				t.Run("refusals", func(t *testing.T) { checkMarkedRefusals(t, data, cutover) })
			}
			for _, engine := range targetEngines {
				t.Run(engine, func(t *testing.T) {
					target, reopen := openMarkedTestStore(t, engine)
					defer func() { _ = target.Close() }()
					held := markedTestLease(t, target)
					proof := restore.Presence(presence)
					manager := restore.NewManager(target, held, trustedPresenceVerifier())
					session, err := manager.BeginAs(ctx, markedOwner, manifestObject, history, proof)
					if err != nil {
						t.Fatal(err)
					}
					if _, err := manager.ChunkAs(ctx, markedOwner, session.RestoreID, 0, data, sha(data), proof); err != nil {
						t.Fatal(err)
					}
					done, err := manager.Finish(ctx, session.RestoreID, hash, markedOwner, model.WriteMeta{Method: "admin.restore.finish", IdempotencyKey: "marked-finish"}, proof)
					if err != nil || done.State != "complete" || done.Incarnation == manifest.NativeIncarnation {
						t.Fatalf("restore: %+v %v", done, err)
					}
					if err := held.Release(ctx); err != nil {
						t.Fatal(err)
					}
					if reopen != nil {
						if err := target.Close(); err != nil {
							t.Fatal(err)
						}
						target = reopen()
					}
					held = markedTestLease(t, target)
					checkMarkedReopen(t, target, held, history, cutover, first, legacy, allocation, checkpoint)
				})
			}
		})
	}
}

// Install the revocation after both inventory expectations are staged and
// immediately before the engine enters its own Commit path.
type markedCommitBoundary struct {
	driver.Store
	driver.CheckpointInventoryStore
	expectInventory func()
	beforeCommit    func()
}

func (s markedCommitBoundary) Write(ctx context.Context, lease driver.ActiveLease) (driver.WriteTx, error) {
	tx, err := s.Store.Write(ctx, lease)
	if err != nil {
		return nil, err
	}
	return markedCommitBoundaryTx{
		WriteTx: tx, CheckpointWriteTx: tx.(driver.CheckpointWriteTx),
		CheckpointInventoryGuardTx: tx.(driver.CheckpointInventoryGuardTx),
		EdgePropertyIndexWriter:    tx.(driver.EdgePropertyIndexWriter),
		expectInventory:            s.expectInventory, beforeCommit: s.beforeCommit,
	}, nil
}

type markedCommitBoundaryTx struct {
	driver.WriteTx
	driver.CheckpointWriteTx
	driver.CheckpointInventoryGuardTx
	driver.EdgePropertyIndexWriter
	expectInventory func()
	beforeCommit    func()
}

func (t markedCommitBoundaryTx) ExpectCheckpointInventory(ctx context.Context, expected map[string]uint64) error {
	t.expectInventory()
	return t.CheckpointInventoryGuardTx.ExpectCheckpointInventory(ctx, expected)
}

func (t markedCommitBoundaryTx) Commit(ctx context.Context, h driver.ChangesetHeader) (model.Changeset, error) {
	t.beforeCommit()
	return t.WriteTx.Commit(ctx, h)
}

func TestMarkedWorkflowJointPublicationChecksPolicyAtCommitAcrossDrivers(t *testing.T) {
	for _, engine := range []string{"memory", "sqlite", "postgres"} {
		t.Run(engine, func(t *testing.T) {
			ctx := t.Context()
			store, _ := openMarkedTestStore(t, engine)
			defer store.Close()
			lease := markedTestLease(t, store)
			defer lease.Release(ctx)
			publishMarkedCutover(t, store, lease)
			_, before := publishMarkedWorkflow(t, store, lease)
			meta, err := store.Meta(ctx)
			if err != nil {
				t.Fatal(err)
			}
			head := driver.CoreSnapshotExpectation{StoreID: meta.StoreID, Incarnation: meta.Incarnation, Head: meta.Head}
			readInventory := func() map[string]uint64 {
				t.Helper()
				r, err := store.Read(ctx, driver.View{Incarnation: meta.Incarnation})
				if err != nil {
					t.Fatal(err)
				}
				defer r.Close()
				policy, err := scopemigration.PolicyAt(ctx, store, r)
				if err != nil || policy == nil {
					t.Fatalf("read certified scope inventory: %v", err)
				}
				return policy.Inventory()
			}
			inventory := readInventory()
			provider, err := pluginhost.NewStockWorkflow(store, lease, meta.Incarnation)
			if err != nil || provider == nil {
				t.Fatalf("open stock workflow: %v", err)
			}
			prepared, err := provider.PrepareOperations(ctx, func(staged *workflow.Provider) error {
				_, err := staged.Comment(ctx, markedOwner, model.RefByID(markedActive, "0"), "A guarded comment", model.WriteMeta{
					Project: "fixture", Method: "bead.comment", IdempotencyKey: strings.Repeat("ab", 16),
				})
				return err
			})
			if err != nil || prepared.Empty() {
				t.Fatalf("stage a workflow change: %v", err)
			}
			mutation, err := prepared.Checkpoint(ctx)
			if err != nil {
				t.Fatal(err)
			}
			refused := errors.New("workflow policy generation changed")
			var reachedCommit, revoked bool
			checks := 0
			bound, err := driver.BindWorkflowScopeFence(ctx, head, inventory, func(context.Context) error {
				checks++
				if !reachedCommit {
					t.Error("final policy check ran before the storage boundary")
				}
				if revoked {
					return refused
				}
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
			expectations := 0
			wrapped := markedCommitBoundary{
				Store: store, CheckpointInventoryStore: store.(driver.CheckpointInventoryStore),
				expectInventory: func() { expectations++ },
				beforeCommit:    func() { reachedCommit, revoked = true, true },
			}
			if err := scopemigration.PublishWorkflowCheckpoint(bound, wrapped, lease, head, mutation, nil, &head); !errors.Is(err, refused) || checks != 1 {
				t.Fatalf("late revocation: got %v after %d checks, want refusal", err, checks)
			}
			checkpoints := store.(driver.CheckpointStore)
			afterRefusal, err := checkpoints.LoadCheckpoint(ctx, mutation.Key)
			if err != nil || afterRefusal.Generation != before.Generation || !bytes.Equal(afterRefusal.Payload, before.Payload) {
				t.Fatalf("refusal changed checkpoint: generation %d, %v", afterRefusal.Generation, err)
			}
			still, err := store.Meta(ctx)
			if err != nil || head.Check(still) != nil || readInventory()[mutation.Key] != before.Generation {
				t.Fatalf("refusal changed graph or coverage: %+v, %v", still, err)
			}
			reachedCommit, revoked = false, false
			wrapped.beforeCommit = func() { reachedCommit = true }
			if err := scopemigration.PublishWorkflowCheckpoint(bound, wrapped, lease, head, mutation, nil, &head); err != nil || checks != 2 || expectations != 4 {
				t.Fatalf("joint publication: %v, policy checks=%d, inventory expectations=%d", err, checks, expectations)
			}
			published, err := store.Meta(ctx)
			at, _ := meta.Head.Uint64()
			if err != nil || published.Head != model.Natural64(at+1) || readInventory()[mutation.Key] != before.Generation+1 {
				t.Fatalf("joint publication missed graph or coverage: %+v, %v", published, err)
			}
		})
	}
}

func openMarkedTestStore(t *testing.T, engine string) (driver.Store, func() driver.Store) {
	t.Helper()
	var d driver.Driver
	var dsn string
	switch engine {
	case "memory":
		return memory.New(), nil
	case "sqlite":
		d, dsn = sqlite.Driver{}, filepath.Join(t.TempDir(), "marked.db")
	case "postgres":
		d, dsn = postgres.Driver{}, testclock.PostgresDSN(t)
	default:
		t.Fatalf("unknown fixture engine %q", engine)
	}
	open := func() driver.Store {
		t.Helper()
		store, err := d.Open(t.Context(), driver.Config{DSN: dsn})
		if err != nil {
			t.Fatal(err)
		}
		return store
	}
	return open(), open
}

func checkMarkedRefusals(t *testing.T, original []byte, cutover model.Revision) {
	t.Helper()
	for _, tc := range []struct {
		name, path string
		code       model.ErrorCode
		change     func([]byte) []byte
	}{
		{"floor at cutover", dumpformat.NativeMarkedHistoryMember, "cursor_expired", func(raw []byte) []byte {
			return bytes.Replace(raw, []byte(`"floor":2`), []byte(`"floor":`+cutover.String()), 1)
		}},
		{"forged receipt", "changesets.ndjson", "restore_violation", func(raw []byte) []byte {
			return bytes.Replace(raw, []byte("plug/migration/commitment/1/"), []byte("plug/migration/commitment/2/"), 1)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := rewriteMarkedMember(t, original, tc.path, tc.change)
			assertMarkedRestoreRefusal(t, data, tc.code)
		})
	}
	t.Run("unissued cutover counter", func(t *testing.T) {
		checkUnissuedSeedCounter(t, original)
	})
	checkMarkedWorkflowRefusals(t, original)
}

// Install the same valid counter in both inventories so their final values
// agree. No retained changeset issued an ID for this prefix.
func checkUnissuedSeedCounter(t *testing.T, original []byte) {
	t.Helper()
	addCounter := func(raw []byte) []byte {
		type row struct {
			Key   string `json:"key"`
			Value []byte `json:"value"`
		}
		var rows []row
		if err := json.Unmarshal(raw, &rows); err != nil {
			t.Fatal(err)
		}
		rows = append(rows, row{"identity/v1/counter/ZZ-", binary.BigEndian.AppendUint64(nil, 42)})
		slices.SortFunc(rows, func(a, b row) int { return strings.Compare(a.Key, b.Key) })
		data, err := json.Marshal(rows)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	data := rewriteMarkedMembers(t, original, map[string]func([]byte) []byte{
		dumpformat.NativeIdentityMember: addCounter,
		dumpformat.NativeMarkedHistoryMember: func(raw []byte) []byte {
			var member struct {
				Seed json.RawMessage `json:"cutoverRegistry"`
			}
			if err := json.Unmarshal(raw, &member); err != nil {
				t.Fatal(err)
			}
			return bytes.Replace(raw, member.Seed, addCounter(member.Seed), 1)
		},
	})
	err := assertMarkedRestoreRefusal(t, data, "restore_violation")
	var refusal *model.Error
	if !errors.As(err, &refusal) || !strings.Contains(refusal.Data.Hint, "unsealed allocation counter") {
		t.Fatalf("expected refusal of the unsealed counter at cutover, got %+v", refusal)
	}
}

func assertMarkedRestoreRefusal(t *testing.T, data []byte, code model.ErrorCode) error {
	t.Helper()
	archive, err := dumpformat.Read(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	manifest, hash := manifestForRestore(t, archive)
	ctx := t.Context()
	target := &nativeOntologyWriteCounter{Store: memory.New()}
	defer target.Close()
	before, err := target.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	manager := restore.NewManager(target, markedTestLease(t, target), trustedPresenceVerifier())
	proof := restore.Presence(presence)
	session, err := manager.BeginAs(ctx, nativeOntologyOwner, manifest, archive.Manifest().History, proof)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := manager.ChunkAs(ctx, nativeOntologyOwner, session.RestoreID, 0, data, sha(data), proof); err != nil {
		t.Fatal(err)
	}
	_, err = manager.Finish(ctx, session.RestoreID, hash, nativeOntologyOwner, nativeOntologyFinishMeta, proof)
	assertNativeOntologyRefusal(t, target, before, err, code)
	return err
}

func rewriteMarkedMember(t *testing.T, original []byte, path string, change func([]byte) []byte) []byte {
	t.Helper()
	return rewriteMarkedMembers(t, original, map[string]func([]byte) []byte{path: change})
}

// Refresh archive checksums and line counts so tests reach the independent
// history checks.
func rewriteMarkedMembers(t *testing.T, original []byte, changes map[string]func([]byte) []byte) []byte {
	t.Helper()
	r := tar.NewReader(bytes.NewReader(original))
	var headers []tar.Header
	var members [][]byte
	var commitment bytes.Buffer
	var manifest dumpformat.Manifest
	changed := 0
	for {
		header, err := r.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		raw, err := io.ReadAll(r)
		if err != nil {
			t.Fatal(err)
		}
		if header.Name == "manifest.json" {
			if err := json.Unmarshal(raw, &manifest); err != nil {
				t.Fatal(err)
			}
		} else {
			if change := changes[header.Name]; change != nil {
				next := change(raw)
				if bytes.Equal(next, raw) {
					t.Fatalf("fixture did not mutate %q", header.Name)
				}
				changed++
				raw = next
				manifest.Files[header.Name] = dumpformat.File{Size: int64(len(raw)), SHA256: sha(raw)}
				switch header.Name {
				case "records/native.ndjson":
					manifest.RecordCount = bytes.Count(raw, []byte{'\n'})
				case "versions.ndjson":
					manifest.VersionCount = bytes.Count(raw, []byte{'\n'})
				case "changesets.ndjson":
					manifest.ChangesetCount = bytes.Count(raw, []byte{'\n'})
				}
			}
			commitment.WriteString(header.Name)
			commitment.Write(raw)
		}
		headers = append(headers, *header)
		members = append(members, raw)
	}
	if changed != len(changes) {
		t.Fatalf("mutated %d archive members, want %d", changed, len(changes))
	}
	manifest.NativeDigest = sha(commitment.Bytes())
	raw, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	members[0] = append(raw, '\n')
	var output bytes.Buffer
	writer := tar.NewWriter(&output)
	for i, header := range headers {
		header.Size = int64(len(members[i]))
		if err := writer.WriteHeader(&header); err != nil {
			t.Fatal(err)
		}
		if _, err := writer.Write(members[i]); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return output.Bytes()
}

func checkMarkedReopen(t *testing.T, store driver.Store, lease driver.ActiveLease, history string, cutover model.Revision, first model.Commit, legacy []byte, allocation model.Changeset, checkpoint driver.Checkpoint) {
	t.Helper()
	ctx := t.Context()
	meta, err := store.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	wantFloor := model.Natural64(0)
	if history == "head" {
		wantFloor = model.Natural64(2)
	}
	if meta.HistoryFloor != wantFloor {
		t.Fatalf("history floor %s, want %s", meta.HistoryFloor, wantFloor)
	}
	reader, err := store.Read(ctx, driver.View{Incarnation: meta.Incarnation})
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	epoch, err := scopemigration.IdentityEpoch(ctx, store, reader)
	if err != nil || epoch == nil || model.Natural64(epoch.Revision) != cutover {
		t.Fatalf("cutover read: %+v %v", epoch, err)
	}
	before := model.Natural64(2)
	old, err := store.Read(ctx, driver.View{Incarnation: meta.Incarnation, At: &before})
	if err != nil {
		t.Fatal(err)
	}
	rows, err := old.Get(ctx, []model.Ref{model.RefByID("legacy-issue", "0")})
	_ = old.Close()
	if err != nil || len(rows) != 1 || !bytes.Equal(rows[0].Body, legacy) {
		t.Fatalf("legacy decoder image: %+v %v", rows, err)
	}
	published, err := store.Read(ctx, driver.View{Incarnation: meta.Incarnation, At: &cutover})
	if err != nil {
		t.Fatal(err)
	}
	replay, err := scopemigration.VerifyRestorePublication(ctx, store, published)
	_ = published.Close()
	if err != nil {
		t.Fatal(err)
	}
	ref := scopemigration.NodeRef{ID: "legacy-issue", Type: "issue"}
	for _, at := range []uint64{2, 3} {
		targets, err := replay.ScopesAt(at, ref, legacy, nil)
		if err != nil || len(targets) != 1 || targets[0].ID != "team-fixture" {
			t.Fatalf("scope at %d: %v %v", at, targets, err)
		}
	}
	log, err := reader.Changesets(ctx, &driver.Cursor{Incarnation: meta.Incarnation, Revision: before}, 100)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(log, func(entry model.Changeset) bool {
		return entry.Revision == allocation.Revision && entry.Incarnation == meta.Incarnation && entry.ProviderAllocation != nil && *entry.ProviderAllocation == *allocation.ProviderAllocation
	}) {
		t.Fatal("reopen lost the workflow allocation changeset")
	}
	for _, id := range []string{markedActive, markedCompleted} {
		name, err := reader.(driver.NameRegistryReader).NameReservation(ctx, id)
		rows, lookupErr := reader.Get(ctx, []model.Ref{model.RefByID(id, "0")})
		if err != nil || lookupErr != nil || len(rows) != 0 || name.Kind != driver.NameID || name.Native || name.From != allocation.Revision || name.ProviderSeal != allocation.ProviderAllocation.Seal() {
			t.Fatalf("provider reservation %q: %+v %v %v", id, name, err, lookupErr)
		}
	}
	_ = reader.Close()
	gotCheckpoint, err := store.(driver.CheckpointStore).LoadCheckpoint(ctx, driver.SourcePlaneWorkflowNamespaceV1)
	if err != nil || gotCheckpoint.Generation != checkpoint.Generation || !bytes.Equal(gotCheckpoint.Payload, checkpoint.Payload) {
		t.Fatalf("checkpoint changed on reopen: %v %v", gotCheckpoint.Generation, err)
	}
	provider := markedProvider(t, store, lease)
	nodes := service.New(store, lease, markedTestWriter(t, store, lease, nil), service.WithWorkflow(provider))
	ownerContext := service.WithNodeReferenceCaller(ctx, "fixture", "")
	if ref, err := nodes.ResolveScalarNodeReference(ownerContext, markedOwner, markedActive, nil); err != nil || ref.ID != markedActive {
		t.Fatalf("owner did not resolve active item: %v %v", ref, err)
	}
	for _, c := range []struct {
		by   model.PrincipalRef
		name string
	}{{model.PrincipalRef{Kind: "user", ID: "foreign-user"}, markedActive}, {markedOwner, markedCompleted}} {
		if _, err := nodes.ResolveScalarNodeReference(ownerContext, c.by, c.name, nil); markedCode(err) != "not_found" {
			t.Fatalf("provider reference %q: %v", c.name, err)
		}
	}
	historical := service.AsOf{Revision: first.Revision, Incarnation: meta.Incarnation}
	if got, err := nodes.ResolveScalarNodeReference(ctx, markedOwner, "old-slug", &historical); err != nil || got.ID != first.Results[0].Ref.ID {
		t.Fatalf("historical slug: %v %v", got, err)
	}
	if _, err := nodes.ResolveScalarNodeReference(ctx, markedOwner, "old-slug", nil); markedCode(err) != model.CodeSlugRetired {
		t.Fatalf("current retired slug: %v", err)
	}
	tx, _ := markedWrite(t, store, lease, driver.ProviderIdentityLocks([]string{markedActive, markedCompleted}))
	head, err := tx.Head(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{markedActive, markedCompleted} {
		reissue := driver.CheckpointMutation{Key: driver.SourcePlaneWorkflowNamespaceV1, Expected: checkpoint.Generation, Payload: checkpoint.Payload, ProviderIDs: []string{id}}
		if _, err := driver.StageProviderIdentities(ctx, tx, reissue, head); !errors.Is(err, driver.ErrConflict) {
			t.Fatalf("reissued reserved provider ID %q: %v", id, err)
		}
	}
	if err := tx.Close(); err != nil {
		t.Fatal(err)
	}
	for i, hook := range []pipeline.PrefixResolver{nil, markedTestPrefix{}} {
		want := []string{"0000000002", "TK-0000000002"}[i]
		if got := createMarkedNode(t, store, lease, hook, nil, "continued-"+want); got.Results[0].Ref.ID != want {
			t.Fatalf("resumed allocation: %+v", got)
		}
	}
	if _, _, err := restore.Dump(ctx, store, "head"); err != nil {
		t.Fatalf("redump after restored allocation: %v", err)
	}
}

func markedCode(err error) model.ErrorCode {
	var typed *model.Error
	if errors.As(err, &typed) {
		return typed.Data.Code
	}
	return ""
}

func markedTestLease(t *testing.T, store driver.Store) driver.ActiveLease {
	t.Helper()
	lease, err := store.Lease(t.Context(), "marked-restore", driver.LeaseTTL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = lease.Release(context.Background()) })
	return lease
}

func publishMarkedCutover(t *testing.T, store driver.Store, lease driver.ActiveLease, preCutover ...conformance.FixtureChange) ([]byte, model.Revision) {
	t.Helper()
	ctx := t.Context()
	base := ontology.DeclaredDefaultDocument()
	oldBody, err := service.MarshalOntologySource(service.OntologySource{Base: ontology.DefaultDocument()})
	if err != nil {
		t.Fatal(err)
	}
	legacy := []byte(`{"id":"legacy-issue","type":"issue","project":"fixture","fields":{"status":"todo","title":"Before cutover"}}`)
	oldRef := model.RefByID("ontology", "0")
	legacyRef := model.RefByID("legacy-issue", "0")
	h := driver.ChangesetHeader{}
	first := append([]conformance.FixtureChange{
		{Ref: oldRef, Kind: "ontology", Op: model.OpCreate, Body: oldBody},
		{Ref: legacyRef, Kind: "bead", Op: model.OpCreate, Body: legacy},
	}, preCutover...)
	if _, err := conformance.Seed(ctx, store, lease, h, first); err != nil {
		t.Fatal(err)
	}
	if _, err := conformance.Seed(ctx, store, lease, h, []conformance.FixtureChange{{Ref: model.RefByID("fixture-config", "0"), Kind: "config", Op: model.OpCreate, Body: []byte(`{}`)}}); err != nil {
		t.Fatal(err)
	}
	base.Types["team"] = ontology.Type{Name: "Team", Workflow: "issue", Fields: map[string]ontology.Field{
		"priority": {Type: "integer"},
		"template": {Type: "boolean", Default: false},
	}}
	base.EdgeKinds = map[string]ontology.EdgeKind{"assignment": {Name: "assignment", Properties: map[string]ontology.Field{"primary": {Type: "boolean", Required: true}}}}
	base.ScopeTypes = map[string]ontology.ScopeType{"group": {NodeType: "team", Active: ontology.ScopeActivity{StatusCategories: []ontology.Category{ontology.Unstarted}}}}
	one := 1
	base.ScopeRelations = map[string]ontology.ScopeRelation{"owner": {SourceTypes: []string{"issue"}, TargetScopeTypes: []string{"group"}, Directed: true, EdgeKind: "assignment",
		Membership: ontology.ScopeMembership{Active: ontology.ScopeCardinality{Min: 1, Max: &one}, Predicates: []ontology.ScopePredicate{{Property: "primary", Equals: true, Min: 1, Max: &one}}, Overlay: ontology.ScopeOverlay{Mode: "from_predicate", Property: "primary", Equals: true}}}}
	cutover := model.Natural64(3)
	target := service.OntologySource{Base: base, MigrationRevision: &cutover, CoverageRevision: &cutover}
	snapshot, problems := target.Candidate(cutover)
	if len(problems) != 0 {
		t.Fatal(problems)
	}
	targetBody, err := service.MarshalOntologySource(target)
	if err != nil {
		t.Fatal(err)
	}
	facts := []driver.NameFact{
		{Spelling: "legacy-issue", Claim: driver.NameReservation{Kind: driver.NameID, ID: "legacy-issue", From: model.Natural64(1)}},
		{Spelling: "team-fixture", Claim: driver.NameReservation{Kind: driver.NameID, ID: "team-fixture", From: cutover}},
	}
	identity, err := scopemigration.IdentityDigest(facts)
	if err != nil {
		t.Fatal(err)
	}
	meta, err := store.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	in := scopemigration.Input{Pins: scopemigration.Pins{StoreID: string(meta.StoreID), Incarnation: meta.Incarnation, Head: 2, OntologyRevision: 1, ArchiveDigest: sha([]byte("fixture")), SourceOntologyID: oldRef.ID, SourceOntologyDigest: sha(oldBody), OntologyDigest: snapshot.Digest(), IndexRoots: map[string]string{"identity": identity}}, SourceOntologyBody: oldBody, Versions: []scopemigration.Version{{ID: legacyRef.ID, Revision: 1, Body: legacy}}}
	cfg := scopemigration.Config{Time: time.Now().UTC(), Principal: markedOwner, TargetOntologyBody: targetBody, Relation: "owner", EdgeKind: "assignment", TargetType: "team", SourceTypes: []string{"issue"}, Properties: model.LinkProperties{"primary": json.RawMessage("true")}, Targets: map[string]scopemigration.Target{"fixture": {ID: "team-fixture"}}}
	plan, err := scopemigration.Build(in, cfg, snapshot)
	if err != nil {
		t.Fatal(err)
	}
	coverage := markedCutoverCoverage(t, store, meta, driver.Record{Ref: oldRef, Kind: "ontology", Revision: cutover, Body: targetBody}, snapshot, plan)
	in.Pins.IndexRoots["coverage"], err = coverage.Digest()
	if err != nil {
		t.Fatal(err)
	}
	plan, err = scopemigration.Build(in, cfg, snapshot)
	if err != nil {
		t.Fatal(err)
	}
	publication, err := scopemigration.Stage(plan, in, cfg, snapshot, "")
	if err != nil {
		t.Fatal(err)
	}
	keys := coverage.Locks()
	h = driver.ChangesetHeader{Incarnation: meta.Incarnation, Kind: model.ChangesetMigration, Chain: publication.ReceiptChain, Time: cfg.Time, Principal: markedOwner}
	for _, edit := range publication.Changes {
		ref := model.RefByID(edit.ID, "0")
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
		h.Changes = append(h.Changes, model.ChangeRecord{Ref: ref, Op: op, FromRevision: model.Natural64(edit.FromRevision)})
	}
	for _, fact := range facts {
		keys = append(keys, driver.NameRegistryLock(fact.Spelling))
	}
	tx, locks := markedWrite(t, store, lease, keys)
	defer tx.Close()
	h.LockKeys = locks
	for _, edit := range publication.Changes {
		if err := pipeline.PutSourceRecord(ctx, tx, driver.Record{Ref: model.RefByID(edit.ID, "0"), Kind: edit.Kind, Body: edit.After}); err != nil {
			t.Fatal(err)
		}
	}
	if err := driver.StageNameFacts(ctx, tx, facts); err != nil {
		t.Fatal(err)
	}
	if err := coverage.Stage(ctx, tx); err != nil {
		t.Fatal(err)
	}
	if entry, err := tx.Commit(ctx, h); err != nil || entry.Revision != cutover {
		t.Fatalf("migration publication: %+v %v", entry, err)
	}
	return legacy, cutover
}

func markedCutoverCoverage(t *testing.T, store driver.Store, meta driver.Meta, source driver.Record, snapshot ontology.Snapshot, plan scopemigration.Plan) *scopecoverage.Publication {
	t.Helper()
	ctx := t.Context()
	head := driver.CoreSnapshotExpectation{StoreID: meta.StoreID, Incarnation: meta.Incarnation, Head: meta.Head}
	inventory, err := store.(driver.CheckpointInventoryStore).ReadCheckpointInventory(ctx, driver.View{Incarnation: meta.Incarnation, At: &meta.Head})
	if err != nil {
		t.Fatal(err)
	}
	defer inventory.Close()
	provider, err := workflow.ScanScopeCheckpoint(ctx, inventory, head, nil)
	if err != nil {
		t.Fatal(err)
	}
	sources, err := scopecoverage.CheckpointSources(ctx, inventory, provider.Namespace)
	if err != nil {
		t.Fatal(err)
	}
	var records []driver.Record
	for _, change := range plan.Changes {
		if change.Kind == "bead" || change.Kind == "edge" {
			records = append(records, driver.Record{Ref: model.RefByID(change.ID, "0"), Kind: change.Kind, Revision: source.Revision, Body: change.After})
		}
	}
	members, targets := map[string]string{}, map[string]string{}
	for _, edge := range plan.Edges {
		members[edge.Source.ID] = edge.SourceName
	}
	for _, binding := range plan.Mapping {
		targets[binding.Target.ID] = binding.SourceName
	}
	graph, err := scopeprojection.CollectWithBindings(snapshot, records, provider, members, targets)
	if err != nil {
		t.Fatal(err)
	}
	coverage, err := scopecoverage.BuildContext(ctx, scopecoverage.Input{
		Base: head, Source: source, Snapshot: snapshot, Nodes: graph.Nodes, ReadyNodes: graph.ReadyNodes, Edges: graph.Edges, Sources: graph.Sources,
		ProviderGenerations: sources.Contributors, Metadata: sources.Metadata, WorkflowNamespace: provider.Namespace.Key, ProviderDigest: provider.InventorySHA256,
	})
	if err != nil {
		t.Fatal(err)
	}
	return coverage
}

func markedWrite(t *testing.T, store driver.Store, lease driver.ActiveLease, keys []driver.LockKey) (driver.WriteTx, []driver.LockKey) {
	t.Helper()
	ctx := t.Context()
	slices.SortFunc(keys, func(a, b driver.LockKey) int {
		left, _ := driver.EncodeLockKey(a)
		right, _ := driver.EncodeLockKey(b)
		return strings.Compare(left, right)
	})
	tx, err := store.Write(ctx, lease)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tx.Close() })
	var locks []driver.LockRequest
	var sentinels []driver.Sentinel
	for _, key := range keys {
		locks = append(locks, driver.LockRequest{Key: key, Mode: driver.LockUpdate})
		if key.Kind == driver.LockSentinel {
			sentinels = append(sentinels, key.Sentinel)
		}
	}
	if _, err := tx.Lock(ctx, locks); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Head(ctx); err != nil {
		t.Fatal(err)
	}
	if len(sentinels) != 0 {
		if err := tx.BumpSentinels(ctx, sentinels); err != nil {
			t.Fatal(err)
		}
	}
	return tx, keys
}

type markedTestPrefix struct{}

func (markedTestPrefix) ResolvePrefix(context.Context, pipeline.CreateContext) (model.PrefixDecision, error) {
	return model.PrefixDecision{Prefix: "TK-", ResolverID: "fixture-hook", Source: "trusted", PolicyDigest: strings.Repeat("a", 64)}, nil
}

func markedTestWriter(t *testing.T, store driver.Store, lease driver.ActiveLease, hook pipeline.PrefixResolver, options ...pipeline.Option) *pipeline.Writer {
	t.Helper()
	verify := scopemigration.NewIdentityVerifier(store)
	ontology := markedTestOntology(t, store)
	options = append(options, pipeline.WithIdentityEpoch(func(ctx context.Context, r port.SnapshotReader) (bool, error) {
		epoch, err := verify.Epoch(ctx, r)
		return epoch != nil, err
	}), pipeline.WithCreationIdentity(func(ctx context.Context, r port.SnapshotReader, by model.PrincipalRef, op model.CreateOp) (*pipeline.CreateContext, error) {
		epoch, err := verify.Epoch(ctx, r)
		if err != nil || epoch == nil {
			return nil, err
		}
		return &pipeline.CreateContext{Type: op.Type, Name: op.Name, Fields: op.Fields, Principal: by, Workflow: "issue", OntologyDigest: strings.Repeat("b", 64)}, nil
	}, hook), pipeline.WithOntology(ontology))
	return pipeline.New(store, lease, options...)
}

func markedTestOntology(t *testing.T, store driver.Store) *service.Ontology {
	t.Helper()
	ctx := t.Context()
	meta, err := store.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := store.Read(ctx, driver.View{Incarnation: meta.Incarnation})
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	rows, err := reader.Get(ctx, []model.Ref{model.RefByID("ontology", "0")})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 {
		t.Fatalf("marked fixture ontology row count %d", len(rows))
	}
	source, err := service.DecodeOntologySource(rows[0].Body)
	if err != nil {
		t.Fatal(err)
	}
	snapshot, problems := source.Candidate(rows[0].Revision)
	if len(problems) != 0 {
		t.Fatal(problems)
	}
	return service.NewOntology(snapshot.Effective)
}

func createMarkedNode(t *testing.T, store driver.Store, lease driver.ActiveLease, prefix pipeline.PrefixResolver, slug json.RawMessage, key string, options ...pipeline.Option) model.Commit {
	t.Helper()
	result, err := markedTestWriter(t, store, lease, prefix, options...).Apply(t.Context(), markedOwner, model.ChangeSet{Ops: []model.Op{{Kind: model.OpCreate, Create: &model.CreateOp{Type: "team", Key: "item", Name: "Marked node", Fields: map[string]any{"status": "todo"}, Slug: slug}}}}, model.WriteMeta{Method: "tx.apply", IdempotencyKey: sha([]byte(key))[:32]})
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func markedProvider(t *testing.T, store driver.Store, lease driver.ActiveLease) *workflow.Provider {
	t.Helper()
	meta, err := store.Meta(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	state, err := pluginhost.NewWorkflowRuntimeState(store.(driver.WorkflowCheckpointStore), lease)
	if err != nil {
		t.Fatal(err)
	}
	provider, err := workflow.New(state)
	if err != nil {
		t.Fatal(err)
	}
	return provider.WithIdentity("workflow", "default", meta.Incarnation)
}

func publishMarkedWorkflow(t *testing.T, store driver.Store, lease driver.ActiveLease) (model.Changeset, driver.Checkpoint) {
	t.Helper()
	ctx := t.Context()
	owner := map[string]any{"principal": "user:" + markedOwner.ID, "project": "fixture"}
	runs, items, receipts := map[string]any{}, map[string]any{}, map[string]any{}
	const activeRun = "workflow:run/active"
	const completedRun = "workflow:run/completed"
	runs[activeRun] = map[string]any{"id": activeRun, "project": "fixture", "owner": owner, "template": "fixture", "itemIds": []string{markedActive, markedCompleted}, "state": "active", "createdAt": time.Now().UTC()}
	for _, id := range []string{markedActive, markedCompleted} {
		items[id] = map[string]any{"id": id, "runId": activeRun, "label": "step", "title": "Workflow step", "type": "team", "project": "fixture", "owner": owner, "status": "open", "generation": 1}
	}
	payload := func(revision uint64) []byte {
		raw, err := json.Marshal(map[string]any{"values": map[string]any{"workflow/state": map[string]any{"revision": revision, "value": map[string]any{"runs": runs, "items": items, "receipts": receipts}}}})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	meta, err := store.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	ids := []string{markedActive, markedCompleted}
	head := driver.CoreSnapshotExpectation{StoreID: meta.StoreID, Incarnation: meta.Incarnation, Head: meta.Head}
	cp := driver.CheckpointMutation{StoreID: meta.StoreID, Incarnation: meta.Incarnation, Key: driver.SourcePlaneWorkflowNamespaceV1, Payload: payload(1), ProviderIDs: ids}
	if err := scopemigration.PublishWorkflowCheckpoint(ctx, store, lease, head, cp, nil, &head); err != nil {
		t.Fatal(err)
	}
	reader, err := store.Read(ctx, driver.View{Incarnation: meta.Incarnation})
	if err != nil {
		t.Fatal(err)
	}
	entries, err := reader.Changesets(ctx, &driver.Cursor{Incarnation: meta.Incarnation, Revision: head.Head}, 1)
	_ = reader.Close()
	if err != nil || len(entries) != 1 || entries[0].ProviderAllocation == nil {
		t.Fatalf("missing fixture workflow allocation: %+v %v", entries, err)
	}
	entry := entries[0]
	runs[activeRun].(map[string]any)["itemIds"] = []string{markedActive}
	delete(items, markedCompleted)
	receipts["completed"] = map[string]any{"itemId": markedCompleted, "runId": completedRun, "method": "bead.close", "terminal": true, "expiresAt": time.Now().Add(-time.Hour).UTC(), "result": map[string]any{}}
	checkpoints := store.(driver.CheckpointStore)
	head.Head = entry.Revision
	cp.Expected, cp.Payload, cp.ProviderIDs = 1, payload(2), nil
	if err := scopemigration.PublishWorkflowCheckpoint(ctx, store, lease, head, cp, nil, &head); err != nil {
		t.Fatal(err)
	}
	if err := markedProvider(t, store, lease).GC(ctx); err != nil {
		t.Fatal(err)
	}
	checkpoint, err := checkpoints.LoadCheckpoint(ctx, cp.Key)
	if err != nil || checkpoint.Generation != 3 || bytes.Contains(checkpoint.Payload, []byte(`"receipts":{"completed"`)) {
		t.Fatalf("expired fixture receipt remains: %v %v", checkpoint.Generation, err)
	}
	return entry, checkpoint
}
