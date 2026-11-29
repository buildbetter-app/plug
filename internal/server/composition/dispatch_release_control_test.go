package composition

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/api/wire"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/server/transport/httpjson"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/buildbetter-app/plugs/internal/storage/sqlite"
)

// This test file is shared verbatim with the candidate. Its oracle is the
// deployed product's dispatcher, service, Writer and SQLite receipt. The
// wrapper instruments only the explicitly tagged request, after real startup.
const dispatchMarker = "migration/projects-as-nodes/v1"

var errExperimentalMarker = errors.New("injected migration marker read failure")

type dispatchReadKey struct{}
type dispatchObservation struct {
	failStorage                           bool
	breakMarker                           bool
	hold                                  chan struct{}
	entered                               chan struct{}
	meta, reads, writes, marker, receipts int
}

func dispatchObserve(ctx context.Context, o *dispatchObservation) context.Context {
	return context.WithValue(ctx, dispatchReadKey{}, o)
}
func dispatchObserver(ctx context.Context) *dispatchObservation {
	o, _ := ctx.Value(dispatchReadKey{}).(*dispatchObservation)
	return o
}

type dispatchControlStore struct{ *sqlite.Store }

func (s *dispatchControlStore) Meta(ctx context.Context) (driver.Meta, error) {
	if o := dispatchObserver(ctx); o != nil {
		o.meta++
		if o.failStorage {
			return driver.Meta{}, context.DeadlineExceeded
		}
	}
	return s.Store.Meta(ctx)
}
func (s *dispatchControlStore) Read(ctx context.Context, v driver.View) (driver.Reader, error) {
	o := dispatchObserver(ctx)
	if o != nil {
		o.reads++
		if o.failStorage {
			return nil, context.DeadlineExceeded
		}
		// A publication timing binding is installed after a graph slot was
		// acquired. Blocking here keeps the slot full until the test releases it.
		if _, admitted := driver.GetPublicationTiming(ctx); admitted && o.entered != nil {
			close(o.entered)
			o.entered = nil
			<-o.hold
		}
	}
	r, err := s.Store.Read(ctx, v)
	if err != nil || o == nil || o.hold != nil {
		return r, err
	}
	return &dispatchControlReader{Reader: r, o: o}, nil
}
func (s *dispatchControlStore) Write(ctx context.Context, lease driver.ActiveLease) (driver.WriteTx, error) {
	if o := dispatchObserver(ctx); o != nil {
		o.writes++
		if o.failStorage {
			return nil, context.DeadlineExceeded
		}
	}
	return s.Store.Write(ctx, lease)
}

type dispatchControlReader struct {
	driver.Reader
	o *dispatchObservation
}

func (r *dispatchControlReader) marker(id string) error {
	if id == dispatchMarker {
		r.o.marker++
		if r.o.breakMarker {
			return errExperimentalMarker
		}
	}
	return nil
}
func (r *dispatchControlReader) Get(ctx context.Context, refs []driver.Ref) ([]driver.Record, error) {
	for _, ref := range refs {
		if err := r.marker(ref.ID); err != nil {
			return nil, err
		}
	}
	return r.Reader.Get(ctx, refs)
}
func (r *dispatchControlReader) Observe(ctx context.Context, locks []driver.LockKey) ([]driver.LockState, error) {
	for _, key := range locks {
		if key.Ref != nil {
			if err := r.marker(key.Ref.ID); err != nil {
				return nil, err
			}
		}
	}
	return r.Reader.Observe(ctx, locks)
}
func (r *dispatchControlReader) IdempotencyByKey(ctx context.Context, principal, agent, method, key string) (*driver.IdempotencyRecord, error) {
	receipt, err := r.Reader.IdempotencyByKey(ctx, principal, agent, method, key)
	if err == nil && receipt != nil {
		r.o.receipts++
	}
	return receipt, err
}

type dispatchRPCResult struct {
	ID     string
	Result json.RawMessage
	Error  *wire.Error
	Meta   struct{ Replayed bool } `json:"_meta"`
}

func dispatchRequest(method string, params json.RawMessage) []byte {
	raw, err := json.Marshal(struct {
		RPC    string          `json:"jsonrpc"`
		ID     string          `json:"id"`
		Method string          `json:"method"`
		Params json.RawMessage `json:"params"`
	}{"2.0", "control", method, params})
	if err != nil {
		panic(err)
	}
	return raw
}
func dispatchDecode(t *testing.T, raw []byte) dispatchRPCResult {
	t.Helper()
	var r dispatchRPCResult
	if err := json.Unmarshal(raw, &r); err != nil || r.ID != "control" || (r.Result == nil) == (r.Error == nil) {
		t.Fatalf("invalid RPC envelope %s: %v", raw, err)
	}
	return r
}
func dispatchRequireError(t *testing.T, raw []byte, code string) *wire.Error {
	t.Helper()
	r := dispatchDecode(t, raw)
	if r.Error == nil || r.Error.Data.Code != code {
		t.Fatalf("expected %s, received %s", code, raw)
	}
	return r.Error
}
func dispatchCreate(key string, markedOnly bool) []byte {
	p := map[string]any{"type": "issue", "fields": map[string]string{"title": "dispatch control"}, "_meta": map[string]any{"project": "dispatch", "agent": "control", "idempotencyKey": key}}
	if markedOnly {
		p["name"] = "dispatch control"
	}
	params, err := json.Marshal(p)
	if err != nil {
		panic(err)
	}
	return dispatchRequest("bead.create", params)
}

func TestUnmarkedDispatchReleaseControl(t *testing.T) {
	ctx := t.Context()
	var store *dispatchControlStore
	rt, err := Open(ctx, Config{Driver: "sqlite", DSN: filepath.Join(t.TempDir(), "control.db"), Project: "dispatch", Address: "127.0.0.1:0", HTTP: httpjson.Config{MaxConcurrentRequests: 2}, StoreFactory: func(ctx context.Context, _ string, cfg driver.Config) (driver.Store, error) {
		raw, err := (sqlite.Driver{}).Open(ctx, cfg)
		if err != nil {
			return nil, err
		}
		store = &dispatchControlStore{raw.(*sqlite.Store)}
		return store, nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := rt.Close(context.Background()); err != nil {
			t.Error(err)
		}
	})
	send := rt.RPC.Dispatch
	t.Run("UnknownMethodWithoutStorage", func(t *testing.T) {
		o := &dispatchObservation{failStorage: true}
		e := dispatchRequireError(t, send(dispatchObserve(ctx, o), dispatchRequest("controls.absent", json.RawMessage(`{}`))), "method_not_found")
		if e.Code != -32601 || o.meta+o.reads+o.writes != 0 {
			t.Fatalf("unexpected unknown-method dispatch: %+v reads %+v", e, o)
		}
		t.Log("unknown RPC -32601/method_not_found, zero store operations")
	})
	t.Run("DiscoveryAndMalformedRequestsWithoutStorage", func(t *testing.T) {
		for _, method := range []string{"rpc.methods", "rpc.describe", "rpc.discover"} {
			t.Run(method, func(t *testing.T) {
				p := json.RawMessage(`{}`)
				if method == "rpc.describe" {
					p = json.RawMessage(`{"method":"bead.create"}`)
				}
				raw := dispatchRequest(method, p)
				baseline := dispatchDecode(t, send(ctx, raw))
				o := &dispatchObservation{failStorage: true}
				actual := dispatchDecode(t, send(dispatchObserve(ctx, o), raw))
				if baseline.Error != nil || actual.Error != nil || !bytes.Equal(baseline.Result, actual.Result) {
					t.Fatalf("discovery under metadata fault: %v", actual.Error)
				}
				if method == "rpc.methods" {
					var v struct {
						Methods     []string
						MethodsHash string
					}
					if json.Unmarshal(actual.Result, &v) != nil || !slices.Contains(v.Methods, "bead.create") || len(v.MethodsHash) != 64 {
						t.Fatal("incomplete release method discovery")
					}
				}
				invalid := json.RawMessage(`{"unexpected":true}`)
				if method == "rpc.describe" {
					invalid = json.RawMessage(`{"method":123}`)
				}
				e := dispatchRequireError(t, send(dispatchObserve(ctx, o), dispatchRequest(method, invalid)), "invalid_params")
				if e.Code != -32602 || o.meta+o.reads+o.writes != 0 {
					t.Fatalf("malformed discovery should precede storage: %+v, reads %+v", e, o)
				}
				t.Logf("%s healthy and faulted discovery result_sha256=%x; malformed -32602/invalid_params hint=%q; zero store operations", method, sha256.Sum256(actual.Result), e.Data.Hint)
			})
		}
		// server.hello intentionally reads the current incarnation. Its failure
		// confirms the injected fault reaches this composition's actual store.
		o := &dispatchObservation{failStorage: true}
		r := dispatchDecode(t, send(dispatchObserve(ctx, o), dispatchRequest("server.hello", json.RawMessage(`{}`))))
		if r.Error == nil || o.meta != 1 {
			t.Fatal("metadata failure positive control did not reach the store")
		}
	})
	t.Run("InvalidCreatePrecedesFullGraphQueue", func(t *testing.T) {
		hold, entered := make(chan struct{}), make(chan struct{})
		done := make(chan []byte, 1)
		waiting, cancel := context.WithCancel(dispatchObserve(ctx, &dispatchObservation{hold: hold, entered: entered}))
		go func() { done <- send(waiting, dispatchCreate(strings.Repeat("1", 64), false)) }()
		defer func() {
			cancel()
			close(hold)
			select {
			case <-done:
			case <-time.After(15 * time.Second):
				t.Error("active request did not exit")
			}
		}()
		select {
		case <-entered:
		case <-time.After(15 * time.Second):
			t.Fatal("active request did not enter admitted storage read")
		}
		// First establish that a valid second write really does overflow.
		busy := dispatchRequireError(t, send(ctx, dispatchCreate(strings.Repeat("2", 64), false)), "busy")
		if !busy.Data.Retryable || busy.Data.Hint != "graph write queue is full" {
			t.Fatalf("queue control: %+v", busy)
		}
		e := dispatchRequireError(t, send(ctx, dispatchCreate(strings.Repeat("3", 64), true)), "invalid_params")
		if e.Code != -32602 || !strings.Contains(e.Data.Hint, "name") {
			t.Fatalf("wrong unmarked create refusal: %+v", e)
		}
		t.Logf("occupied queue: valid create=%s; name-bearing create=%s (%s)", busy.Data.Code, e.Data.Code, e.Data.Hint)
	})
	t.Run("KeyedCreateReplaysHealthyAndBrokenExperimentalMetadata", func(t *testing.T) {
		raw := dispatchCreate(strings.Repeat("4", 64), false)
		first := dispatchDecode(t, send(ctx, raw))
		var commit model.Commit
		if first.Error != nil || first.Meta.Replayed || json.Unmarshal(first.Result, &commit) != nil || len(commit.Results) != 1 || commit.Results[0].Ref.ID == "" {
			t.Fatalf("ordinary create failed: %s %+v", first.Result, first.Error)
		}
		before, err := store.Store.Meta(ctx)
		if err != nil || before.Head != commit.Revision {
			t.Fatalf("create did not commit: %v", err)
		}
		view := driver.View{Incarnation: before.Incarnation, At: &before.Head}
		for _, tc := range []struct {
			name   string
			broken bool
		}{{"Healthy", false}, {"FailedMarkerRead", true}} {
			t.Run(tc.name, func(t *testing.T) {
				// Establish the scoped fault independently. Ordinary graph and receipt
				// storage remain available, and the unmarked database stays unchanged.
				probe := &dispatchObservation{breakMarker: tc.broken}
				pc := dispatchObserve(ctx, probe)
				r, err := store.Read(pc, view)
				if err != nil {
					t.Fatal(err)
				}
				ref := model.RefByID(dispatchMarker, model.Natural64(0))
				row, err := r.Get(pc, []driver.Ref{ref})
				r.Close()
				if len(row) != 0 || probe.marker != 1 || (tc.broken && !errors.Is(err, errExperimentalMarker)) || (!tc.broken && err != nil) {
					t.Fatalf("marker fault control: %v", err)
				}
				o := &dispatchObservation{breakMarker: tc.broken}
				replay := dispatchDecode(t, send(dispatchObserve(ctx, o), raw))
				if replay.Error != nil || !replay.Meta.Replayed || !bytes.Equal(replay.Result, first.Result) || o.receipts == 0 || o.marker != 0 || o.writes != 0 {
					t.Fatalf("receipt replay changed: error=%v replayed=%v receipt_reads=%d marker_reads=%d writes=%d", replay.Error, replay.Meta.Replayed, o.receipts, o.marker, o.writes)
				}
				after, err := store.Store.Meta(ctx)
				if err != nil || after != before {
					t.Fatalf("replay published a second revision: %v", err)
				}
				t.Logf("commit=%s receipt_sha256=%x marker_reads=0 writes=0 replayed=true", commit.Revision, sha256.Sum256(replay.Result))
			})
		}
	})
}
