package owner

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/authorityfloor"
	"github.com/buildbetter-app/plugs/internal/core/authz"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/publication"
	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/internal/plugins/authnapikey"
	"github.com/buildbetter-app/plugs/internal/plugins/authzfixed"
	"github.com/buildbetter-app/plugs/internal/server/authzrpc"
	"github.com/buildbetter-app/plugs/internal/server/transport/httpjson"
	"github.com/buildbetter-app/plugs/internal/storage/conformance"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/buildbetter-app/plugs/internal/storage/sqlite"
)

// These tests run one owner on a real SQLite store file with a real
// in-process authorityfloor.Registry on its own file. The only test-only
// parts are the registry controls (pause a read, refuse appends as an
// outage, roll the file back) and journalFaults, a wrapper installed as the
// owner journal's store only (o.journal.store), so no composition write
// ever passes through it.

const (
	termProject      = "owner-term-project"
	termInstallation = "inst-owner-term"
	termOwner        = "owner-term-a"
)

var (
	termUser   = model.PrincipalRef{Kind: "user", ID: "user:owner-term"}
	termSource = model.RefByID("ontology/owner-term", model.Natural64(0))
)

// ---- TEST-ONLY journal store faults ----

// journalFault is the fault of the owner journal's next CommitNoop.
type journalFault int

const (
	faultNone journalFault = iota
	// faultLandsUnknown: the native COMMIT runs and publishes, then the call
	// reports driver.ErrIndeterminate.
	faultLandsUnknown
	// faultDropsUnknown: the driver's pre-COMMIT callback runs (the fence
	// gate is acquired), the transaction rolls back without COMMIT, and the
	// call reports driver.ErrIndeterminate.
	faultDropsUnknown
)

// errJournalStoreDown is the failure of a Write that journalFaults refuses.
var errJournalStoreDown = errors.New("TEST-ONLY: journal store unavailable")

// commitPause holds one journal publication inside its pre-COMMIT callback,
// after the fence gate was acquired and before the native COMMIT.
type commitPause struct {
	reached chan struct{}
	release chan struct{}
	once    sync.Once
}

func newCommitPause() *commitPause {
	return &commitPause{reached: make(chan struct{}), release: make(chan struct{})}
}

// unhold releases the held publication (once).
func (p *commitPause) unhold() { p.once.Do(func() { close(p.release) }) }

// journalFaults wraps the owner journal's store. Unarmed it changes nothing.
type journalFaults struct {
	driver.Store
	checkpoints driver.CheckpointStore
	t           *testing.T

	mu sync.Mutex
	// fault applies to the next CommitNoop; undecided then refuses the next
	// Write, which is the outcome resolution's drain.
	fault     journalFault
	undecided bool
	pause     *commitPause
	// refuseWrites refuses that many Write calls.
	refuseWrites int
	onWrite      func(context.Context)
	fired        int
}

func newJournalFaults(t *testing.T, store driver.Store) *journalFaults {
	t.Helper()
	checkpoints, ok := store.(driver.CheckpointStore)
	if !ok {
		t.Fatalf("store %T has no checkpoints", store)
	}
	return &journalFaults{Store: store, checkpoints: checkpoints, t: t}
}

// arm sets the fault of the next CommitNoop. undecided also refuses the
// Write that follows the fault, so the owner cannot resolve the outcome.
func (s *journalFaults) arm(fault journalFault, undecided bool) {
	s.mu.Lock()
	s.fault, s.undecided = fault, undecided
	s.mu.Unlock()
}

// pauseNext holds the next CommitNoop after its fence gate was acquired.
// The hold is released at cleanup before the store closes.
func (s *journalFaults) pauseNext() *commitPause {
	pause := newCommitPause()
	s.t.Cleanup(pause.unhold)
	s.mu.Lock()
	s.pause = pause
	s.mu.Unlock()
	return pause
}

func (s *journalFaults) setOnWrite(fn func(context.Context)) {
	s.mu.Lock()
	s.onWrite = fn
	s.mu.Unlock()
}

func (s *journalFaults) firedCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.fired
}

func (s *journalFaults) take() (journalFault, bool, *commitPause) {
	s.mu.Lock()
	defer s.mu.Unlock()
	fault, undecided, pause := s.fault, s.undecided, s.pause
	s.fault, s.undecided, s.pause = faultNone, false, nil
	return fault, undecided, pause
}

func (s *journalFaults) fire(undecided bool) {
	s.mu.Lock()
	s.fired++
	if undecided {
		s.refuseWrites++
	}
	s.mu.Unlock()
}

func (s *journalFaults) Write(ctx context.Context, lease driver.ActiveLease) (driver.WriteTx, error) {
	s.mu.Lock()
	hook := s.onWrite
	refuse := s.refuseWrites > 0
	if refuse {
		s.refuseWrites--
	}
	s.mu.Unlock()
	if hook != nil {
		hook(ctx)
	}
	if refuse {
		return nil, errJournalStoreDown
	}
	tx, err := s.Store.Write(ctx, lease)
	if err != nil {
		return nil, err
	}
	stage, okStage := tx.(driver.CheckpointWriteTx)
	commit, okCommit := tx.(driver.NoopCommitter)
	if !okStage || !okCommit {
		_ = tx.Close()
		return nil, fmt.Errorf("TEST-ONLY journal faults: %T lacks checkpoint publication", tx)
	}
	return &journalTx{WriteTx: tx, stage: stage, commit: commit, faults: s}, nil
}

func (s *journalFaults) LoadCheckpoint(ctx context.Context, key string) (driver.Checkpoint, error) {
	return s.checkpoints.LoadCheckpoint(ctx, key)
}

func (s *journalFaults) SaveCheckpoint(ctx context.Context, lease driver.ActiveLease, key string, expected uint64, payload []byte) (driver.Checkpoint, error) {
	return s.checkpoints.SaveCheckpoint(ctx, lease, key, expected, payload)
}

// journalTx is a journal write transaction with the armed fault.
type journalTx struct {
	driver.WriteTx
	stage  driver.CheckpointWriteTx
	commit driver.NoopCommitter
	faults *journalFaults
}

func (tx *journalTx) StageCheckpoint(ctx context.Context, key string, expected uint64, payload []byte) error {
	return tx.stage.StageCheckpoint(ctx, key, expected, payload)
}

func (tx *journalTx) CommitNoop(ctx context.Context, h driver.ChangesetHeader) (model.Commit, error) {
	fault, undecided, pause := tx.faults.take()
	if pause != nil {
		inner := ctx
		ctx = driver.WithWorkflowScopeAuthority(ctx, func(context.Context) error {
			err := driver.ValidateWorkflowScopeAuthority(inner)
			close(pause.reached)
			<-pause.release
			return err
		})
	}
	switch fault {
	case faultLandsUnknown:
		if _, err := tx.commit.CommitNoop(ctx, h); err != nil {
			return model.Commit{}, err
		}
		tx.faults.fire(undecided)
		return model.Commit{}, driver.ErrIndeterminate{}
	case faultDropsUnknown:
		if err := driver.ValidateWorkflowScopeAuthority(ctx); err != nil {
			return model.Commit{}, err
		}
		_ = tx.WriteTx.Rollback(context.WithoutCancel(ctx))
		tx.faults.fire(undecided)
		return model.Commit{}, driver.ErrIndeterminate{}
	default:
		return tx.commit.CommitNoop(ctx, h)
	}
}

// ---- real in-process registry with test controls ----

// readPause holds one ReadCurrent result before it is returned.
type readPause struct {
	reached chan struct{}
	release chan struct{}
	once    sync.Once
}

// unhold releases the held read (once).
func (p *readPause) unhold() { p.once.Do(func() { close(p.release) }) }

// floorRegistry is a real authorityfloor.Registry on its own file.
type floorRegistry struct {
	t         *testing.T
	path      string
	signer    authorityfloor.Signer
	storeDirs []string

	mu       sync.Mutex
	registry *authorityfloor.Registry
	down     bool
	pause    *readPause
	appends  atomic.Int64
}

var _ authorityfloor.API = (*floorRegistry)(nil)

func newFloorRegistry(t *testing.T, storeDir string) *floorRegistry {
	t.Helper()
	seed := sha256.Sum256([]byte("owner term test registry seed"))
	r := &floorRegistry{t: t, path: filepath.Join(t.TempDir(), "floor", "registry.sqlite"),
		signer:    authorityfloor.Signer{Registry: "registry-owner-term", Key: ed25519.NewKeyFromSeed(seed[:])},
		storeDirs: []string{storeDir}}
	r.open()
	t.Cleanup(func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		if r.registry != nil {
			_ = r.registry.Close()
			r.registry = nil
		}
	})
	return r
}

func (r *floorRegistry) open() {
	r.t.Helper()
	registry, err := authorityfloor.OpenRegistry(context.Background(), authorityfloor.RegistryConfig{Path: r.path, Signer: r.signer, StoreDirs: r.storeDirs})
	if err != nil {
		r.t.Fatalf("open the registry: %v", err)
	}
	r.mu.Lock()
	r.registry = registry
	r.mu.Unlock()
}

func (r *floorRegistry) verifier() authorityfloor.Verifier { return r.signer.Verifier() }

func (r *floorRegistry) current() *authorityfloor.Registry {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.registry
}

// setDown makes AppendStop answer as an outage (ErrUnavailable).
func (r *floorRegistry) setDown(down bool) {
	r.mu.Lock()
	r.down = down
	r.mu.Unlock()
}

// pauseRead holds the next ReadCurrent result until released (at the
// latest at cleanup).
func (r *floorRegistry) pauseRead() *readPause {
	pause := &readPause{reached: make(chan struct{}), release: make(chan struct{})}
	r.t.Cleanup(pause.unhold)
	r.mu.Lock()
	r.pause = pause
	r.mu.Unlock()
	return pause
}

func (r *floorRegistry) OpenTerm(ctx context.Context, request authorityfloor.OpenRequest) (authorityfloor.TermReceipt, error) {
	return r.current().OpenTerm(ctx, request)
}

func (r *floorRegistry) AppendStop(ctx context.Context, request authorityfloor.AppendRequest) (authorityfloor.AppendReceipt, error) {
	r.appends.Add(1)
	r.mu.Lock()
	down := r.down
	r.mu.Unlock()
	if down {
		return authorityfloor.AppendReceipt{}, authorityfloor.ErrUnavailable
	}
	return r.current().AppendStop(ctx, request)
}

func (r *floorRegistry) CloseTerm(ctx context.Context, request authorityfloor.CloseRequest) (authorityfloor.TermReceipt, error) {
	return r.current().CloseTerm(ctx, request)
}

func (r *floorRegistry) ReadCurrent(ctx context.Context, installation string) (authorityfloor.State, error) {
	state, err := r.current().ReadCurrent(ctx, installation)
	r.mu.Lock()
	pause := r.pause
	r.pause = nil
	r.mu.Unlock()
	if pause != nil {
		close(pause.reached)
		<-pause.release
	}
	return state, err
}

// state reads the registry directly.
func (r *floorRegistry) state() authorityfloor.State {
	r.t.Helper()
	state, err := r.current().ReadCurrent(context.Background(), termInstallation)
	if err != nil {
		r.t.Fatalf("registry read: %v", err)
	}
	return state
}

// snapshot copies the registry file while it is closed.
func (r *floorRegistry) snapshot() map[string][]byte {
	r.t.Helper()
	r.closeFile()
	defer r.open()
	return copyFiles(r.t, r.path)
}

// restore rolls the registry file back to a snapshot.
func (r *floorRegistry) restore(files map[string][]byte) {
	r.t.Helper()
	r.closeFile()
	writeFiles(r.t, r.path, files)
	r.open()
}

func (r *floorRegistry) closeFile() {
	r.mu.Lock()
	registry := r.registry
	r.registry = nil
	r.mu.Unlock()
	if err := registry.Close(); err != nil {
		r.t.Fatalf("close the registry: %v", err)
	}
}

// copyFiles reads a SQLite file and its WAL and shared-memory files.
func copyFiles(t *testing.T, path string) map[string][]byte {
	t.Helper()
	files := map[string][]byte{}
	for _, suffix := range []string{"", "-wal", "-shm"} {
		data, err := os.ReadFile(path + suffix)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		files[suffix] = data
	}
	if _, ok := files[""]; !ok {
		t.Fatalf("no file at %s", path)
	}
	return files
}

// writeFiles replaces a SQLite file and its WAL and shared-memory files.
func writeFiles(t *testing.T, path string, files map[string][]byte) {
	t.Helper()
	for _, suffix := range []string{"", "-wal", "-shm"} {
		if err := os.Remove(path + suffix); err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
		if data, ok := files[suffix]; ok {
			if err := os.WriteFile(path+suffix, data, 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// ---- harness ----

type termHarness struct {
	t         *testing.T
	ctx       context.Context
	storePath string
	recorder  *publication.Recorder
	floor     *floorRegistry
	keys      *authnapikey.Provider

	store   driver.Store
	lease   driver.ActiveLease
	renewer chan struct{}
	renewed chan struct{}
	faults  *journalFaults
	owner   *Owner
	server  *httptest.Server
	seeded  bool
	seq     atomic.Int64
}

func newTermHarness(t *testing.T) *termHarness {
	t.Helper()
	h := &termHarness{t: t, ctx: context.Background(), recorder: &publication.Recorder{},
		keys: authnapikey.New(authnapikey.Config{AuthorizationInstalled: func() bool { return true }})}
	h.storePath = filepath.Join(t.TempDir(), "store", "owner-term.db")
	if err := os.MkdirAll(filepath.Dir(h.storePath), 0o700); err != nil {
		t.Fatal(err)
	}
	h.floor = newFloorRegistry(t, filepath.Dir(h.storePath))
	h.open()
	t.Cleanup(h.shutdown)
	h.build()
	return h
}

// open opens the store and its lease (renewed in the background) and seeds
// the protected ontology source once.
func (h *termHarness) open() {
	h.t.Helper()
	store, err := (sqlite.Driver{}).Open(h.ctx, driver.Config{DSN: h.storePath})
	if err != nil {
		h.t.Fatal(err)
	}
	lease, err := store.Lease(h.ctx, "owner-term", driver.LeaseTTL)
	if err != nil {
		_ = store.Close()
		h.t.Fatal(err)
	}
	h.store, h.lease = store, lease
	h.renewer, h.renewed = make(chan struct{}), make(chan struct{})
	go func(stop, done chan struct{}) {
		defer close(done)
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				_ = lease.Renew(context.Background())
			}
		}
	}(h.renewer, h.renewed)
	if h.seeded {
		return
	}
	body, err := service.MarshalOntologySource(service.OntologySource{Base: ontology.DefaultDocument()})
	if err != nil {
		h.t.Fatal(err)
	}
	if _, err := conformance.Seed(h.ctx, h.store, h.lease, driver.ChangesetHeader{Principal: model.PrincipalRef{Kind: "system", ID: "owner-term-ontology-fixture"}},
		[]conformance.FixtureChange{{Ref: termSource, Kind: "ontology", Op: model.OpCreate, Body: body}}); err != nil {
		h.t.Fatal(err)
	}
	h.seeded = true
}

// build builds a new owner (a new instance) on the open store and installs
// journalFaults as its journal's store.
func (h *termHarness) build() {
	h.t.Helper()
	meta, err := h.store.Meta(h.ctx)
	if err != nil {
		h.t.Fatal(err)
	}
	project := model.RefByID(termProject, model.Natural64(0))
	ns := authz.Namespace{StoreID: string(meta.StoreID), Incarnation: meta.Incarnation, InstallationID: "fixed", Authority: model.RefByID("authority", model.Natural64(0))}
	facts, err := authzrpc.NewMutableFacts(authzfixed.Facts{Namespace: ns,
		Projects: []authzfixed.Project{{Ref: project, Name: termProject, InstallationID: "fixed", Active: true}},
		Grants:   []authz.Grant{{Subject: authz.SubjectRef{Kind: "user", ID: termUser.ID}, Scope: authz.Scope{Kind: authz.ProjectScope, Ref: project}, Role: "involved"}},
	})
	if err != nil {
		h.t.Fatal(err)
	}
	cursorKey := sha256.Sum256([]byte("owner-term-test-cursor-key"))
	h.owner, err = New(h.ctx, Config{
		Host: authzrpc.Config{
			Store: h.store, Lease: h.lease, Provider: h.keys, Facts: facts, Namespace: ns,
			DefaultProject: termProject, Hierarchy: true, CursorKey: cursorKey[:],
			Audit: service.NewTrackedOntologyAudit(service.StaticOntologySource(termSource)),
		},
		Registry: h.floor, Verifier: h.floor.verifier(),
		Binding: Binding{Installation: termInstallation, Owner: termOwner},
		// Generous budgets keep the fence waits deterministic on a loaded
		// host; the K2 budgets are not under test here.
		Fence:  publication.Config{AdmissionBudget: 5 * time.Second, PublicationBudget: 5 * time.Second},
		Tracer: h.recorder,
	})
	if err != nil {
		h.t.Fatalf("owner.New: %v", err)
	}
	h.faults = newJournalFaults(h.t, h.store)
	h.owner.journal.store = h.faults
	h.server = httptest.NewUnstartedServer(h.owner.Handler())
	h.server.Config.ConnContext = h.owner.ConnContext
	h.server.Start()
}

// shutdown closes the server, the owner's watch transport, the lease and the
// store (no owner close).
func (h *termHarness) shutdown() {
	if h.server != nil {
		h.server.CloseClientConnections()
		h.server.Close()
		h.server = nil
	}
	if h.owner != nil {
		if w := h.owner.watchTransport(); w != nil {
			_ = w.Close()
		}
		h.owner = nil
	}
	if h.renewer != nil {
		close(h.renewer)
		<-h.renewed
		h.renewer = nil
	}
	if h.lease != nil {
		_ = h.lease.Release(context.Background())
		h.lease = nil
	}
	if h.store != nil {
		_ = h.store.Close()
		h.store = nil
	}
}

// backup copies the closed store file; restore replaces it.
func (h *termHarness) backup() map[string][]byte {
	h.t.Helper()
	h.shutdown()
	files := copyFiles(h.t, h.storePath)
	h.open()
	h.build()
	return files
}

func (h *termHarness) restore(files map[string][]byte) {
	h.t.Helper()
	h.shutdown()
	writeFiles(h.t, h.storePath, files)
	h.open()
	h.build()
}

func (h *termHarness) start() authorityfloor.TermReceipt {
	h.t.Helper()
	term, err := h.owner.Start(h.ctx)
	if err != nil {
		h.t.Fatalf("owner start: %v", err)
	}
	return term
}

// journal reads the owner journal straight from the store.
func (h *termHarness) journal() (journalState, uint64) {
	h.t.Helper()
	state, generation, err := h.owner.journal.loadGeneration(h.ctx)
	if err != nil {
		h.t.Fatal(err)
	}
	return state, generation
}

func (h *termHarness) issue(by model.PrincipalRef) string {
	h.t.Helper()
	issued, err := h.keys.Issue(by, time.Now().Add(time.Hour))
	if err != nil {
		h.t.Fatal(err)
	}
	return issued.Token
}

// selfStop is a self stop of token's own key by termUser.
func selfStop(token, request string) StopRequest {
	return StopRequest{RequestID: request, Class: ClassSelf, Key: publication.CredentialKey(token), Lifetime: LifetimeCredential, Initiator: termUser}
}

// call posts one JSON-RPC call to the owner's public handler.
func (h *termHarness) call(token, method string, params map[string]any) rpcReply {
	h.t.Helper()
	values := map[string]any{"_meta": map[string]any{"project": termProject}}
	for name, value := range params {
		values[name] = value
	}
	body, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": h.seq.Add(1), "method": method, "params": values})
	if err != nil {
		h.t.Fatal(err)
	}
	request, err := http.NewRequestWithContext(h.ctx, http.MethodPost, h.server.URL+httpjson.Path, bytes.NewReader(body))
	if err != nil {
		h.t.Fatal(err)
	}
	request.Header.Set("Plug-RPC", "1")
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer "+token)
	response, err := h.server.Client().Do(request)
	if err != nil {
		h.t.Fatalf("%s: %v", method, err)
	}
	raw, err := io.ReadAll(response.Body)
	_ = response.Body.Close()
	if err != nil {
		h.t.Fatalf("%s: %v", method, err)
	}
	var reply rpcReply
	if err := json.Unmarshal(raw, &reply); err != nil {
		h.t.Fatalf("%s: HTTP %d %s: %v", method, response.StatusCode, raw, err)
	}
	reply.status, reply.header, reply.raw = response.StatusCode, response.Header, raw
	return reply
}

// ownerEvents returns the owner events of kind recorded after mark.
func ownerEvents(recorder *publication.Recorder, mark uint64, kind string) []publication.Event {
	return eventsAfter(recorder.Events(), mark, func(event publication.Event) bool {
		return event.Source == SourceOwner && event.Kind == kind
	})
}

// fenceEvents returns the fence events of kind recorded after mark.
func fenceEvents(recorder *publication.Recorder, mark uint64, kind string) []publication.Event {
	return eventsAfter(recorder.Events(), mark, fenceKind(kind))
}

// stopIn returns the journal's stop of key.
func stopIn(state journalState, key publication.Key) (stopEntry, bool) {
	return state.stopByKey(string(key))
}
