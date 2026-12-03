package v1attest_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http/httptest"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/authz"
	coreevents "github.com/buildbetter-app/plugs/internal/core/events"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/pipeline"
	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/internal/plugins/authnapikey"
	"github.com/buildbetter-app/plugs/internal/plugins/authzfixed"
	"github.com/buildbetter-app/plugs/internal/server/authzrpc"
	serverevents "github.com/buildbetter-app/plugs/internal/server/events"
	"github.com/buildbetter-app/plugs/internal/storage/conformance"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// hostConfig is the per-cell host composition.
type hostConfig struct {
	// Extensions builds the host extensions for one composition. It runs on
	// every bind, so a cold reopen binds fresh extension values against the
	// reopened store. Nil installs no extension.
	Extensions func(*host) ([]authzrpc.HostExtension, error)
	// Attest attaches the gate.attest extension, composed from the labelled
	// test adapters of this fixture, after Extensions on every bind. The
	// fixture's permit tuples, fence and clock survive a cold reopen; the
	// extension and its store-bound adapters are rebuilt against the
	// reopened store.
	Attest *attestFixture
}

// host is one disposable fixed-policy host for one cell on one engine: the
// stock authzrpc.New composition (fixed CP7 checker, guarded service,
// API-key authentication, HTTP JSON) behind an httptest loopback listener,
// over a real store opened from the engine DSN. Protected fixtures (the
// ontology source, beads, checkpoint records) are seeded by labelled
// fixture writers; every caller request goes through the public route.
type host struct {
	t    *testing.T
	ctx  context.Context
	e    engine
	rec  *recorder
	cell string
	cfg  hostConfig

	snapshot ontology.Snapshot
	source   service.OntologySource
	facts    authzfixed.Facts

	store         driver.Store
	lease         driver.ActiveLease
	renewStop     context.CancelFunc
	renewDone     sync.WaitGroup
	renewals      atomic.Int64
	renewFailures atomic.Int64

	keys   *authnapikey.Provider
	tokens map[string]string // principal key -> bearer of the current provider; never recorded
	comp   *authzrpc.Composition
	api    *httptest.Server
	rpc    *rpcClient
	seeder *pipeline.Writer
	seedID string
	beads  map[string]seededBead
	binds  int
}

// newHost opens a fresh store on engine e, seeds the protected fixture
// ontology and the base gate fixtures (release-1/review-1 and
// release-s/review-s), and binds the composition.
func newHost(t *testing.T, e engine, rec *recorder, cell string, cfg hostConfig) *host {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	t.Cleanup(cancel)
	h := &host{t: t, ctx: ctx, e: e, rec: rec, cell: cell, cfg: cfg}
	h.source = service.OntologySource{Base: fixtureDocument()}
	snapshot, problems := ontology.Compile(h.source.Base, h.source.Overlays, nil)
	if len(problems) != 0 {
		t.Fatalf("fixture ontology does not compile: %+v", problems)
	}
	h.snapshot = snapshot
	h.open(t)
	t.Cleanup(h.close)
	body, err := service.MarshalOntologySource(h.source)
	check(t, err)
	seeded, err := conformance.Seed(h.ctx, h.store, h.lease, driver.ChangesetHeader{Principal: fixturePrincipal()},
		[]conformance.FixtureChange{{Ref: sourceRef, Kind: "ontology", Op: model.OpCreate, Body: body}})
	if err != nil {
		t.Fatalf("seed fixture ontology: %s", redactText(err.Error()))
	}
	revision, _ := seeded.Revision.Uint64()
	h.rec.fixture(t, cell, "seed-ontology", "protected edition-1 fixture ontology source through conformance.Seed", object{
		"ref": sourceRef.ID, "revision": revision, "principal": principalKey(fixturePrincipal()), "body_sha256": sha256Hex(body),
		"types": object{"release": "shipment (staged -> shipped; artifact_digest required)", "review": "assessment (pending, accepted, declined; no ordinary transition rule)"},
	})
	m := h.meta(t)
	h.facts = authzfixed.Facts{
		Namespace: authz.Namespace{StoreID: string(m.StoreID), Incarnation: m.Incarnation, InstallationID: installation, Authority: nodeRef("authority")},
		Projects:  []authzfixed.Project{{Ref: nodeRef(project), Name: project, InstallationID: installation, Active: true}},
	}
	h.rec.fixture(t, cell, "fixed-facts", "fixed CP7 facts installed on the host (project registry; no grants)", object{
		"installation": installation, "projects": []object{{"ref": project, "name": project, "active": true}}, "grants": []object{},
	})
	h.bind(t)
	h.seedPair(t, "seed-base-1", "1")
	h.seedPair(t, "seed-base-s", "s")
	return h
}

// open opens the store on the engine DSN, takes the lease and starts the
// renewal loop a production host would run.
func (h *host) open(t testing.TB) {
	t.Helper()
	var err error
	h.store, err = h.e.driver.Open(h.ctx, driver.Config{DSN: h.e.dsn})
	if err != nil {
		t.Fatalf("open %s store: %s", h.e.name, redactText(err.Error()))
	}
	h.lease, err = h.store.Lease(h.ctx, leaseHolder, driver.LeaseTTL)
	if err != nil {
		t.Fatalf("acquire %s lease: %s", h.e.name, redactText(err.Error()))
	}
	ctx, cancel := context.WithCancel(context.Background())
	h.renewStop = cancel
	lease := h.lease
	h.renewDone.Add(1)
	go func() {
		defer h.renewDone.Done()
		ticker := time.NewTicker(driver.LeaseRenewEvery)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-lease.Lost():
				return
			case <-ticker.C:
				renewCtx, renewCancel := context.WithTimeout(ctx, driver.LeaseRenewEvery)
				err := lease.Renew(renewCtx)
				renewCancel()
				switch {
				case err == nil:
					h.renewals.Add(1)
				case ctx.Err() == nil:
					h.renewFailures.Add(1)
				}
			}
		}
	}()
}

// bind builds every host component on the current store: a fresh API-key
// provider, the stock fixed composition with the configured extensions, the
// loopback listener, and the fixture seeding writer.
func (h *host) bind(t testing.TB) {
	t.Helper()
	h.keys = authnapikey.New(authnapikey.Config{AuthorizationInstalled: func() bool { return true }})
	h.tokens = map[string]string{}
	facts, err := authzrpc.NewMutableFacts(h.facts)
	check(t, err)
	audit := service.NewTrackedOntologyAudit(service.StaticOntologySource(sourceRef))
	var extensions []authzrpc.HostExtension
	if h.cfg.Extensions != nil {
		extensions, err = h.cfg.Extensions(h)
		check(t, err)
	}
	if h.cfg.Attest != nil {
		ext, err := h.cfg.Attest.extension()
		check(t, err)
		extensions = append(extensions, ext)
	}
	h.comp, err = authzrpc.New(h.ctx, authzrpc.Config{
		Store: h.store, Lease: h.lease, Provider: h.keys, Facts: facts,
		Namespace: h.facts.Namespace, DefaultProject: project, Hierarchy: true,
		Ontology: service.NewOntology(h.snapshot.Effective), Audit: audit,
		Extensions: extensions,
	})
	if err != nil {
		t.Fatalf("bind fixed composition: %s", redactText(err.Error()))
	}
	h.api = httptest.NewServer(h.comp.Handler)
	addr, ok := h.api.Listener.Addr().(*net.TCPAddr)
	if !ok || !addr.IP.IsLoopback() {
		t.Fatal("the public route must listen on loopback")
	}
	h.rpc = &rpcClient{rec: h.rec, base: h.api.URL, http: h.api.Client()}
	// The seeding writer installs no authorizer: CP7 denies bead.create, so
	// gate and subject fixtures cannot be created through the public route.
	h.seeder = pipeline.New(h.store, h.lease,
		pipeline.WithOntology(service.NewOntology(h.snapshot.Effective)), pipeline.WithOntologyAudit(audit),
		pipeline.WithIDGenerator(func() (string, error) {
			if h.seedID == "" {
				return "", errors.New("fixture seeding requires an explicit bead ID")
			}
			return h.seedID, nil
		}))
	h.binds++
	m := h.meta(t)
	head, _ := m.Head.Uint64()
	h.rec.readback(t, h.cell, "bind", "host composition bound", object{
		"bind": h.binds, "listener": addr.String(), "store_id": string(m.StoreID), "incarnation": m.Incarnation,
		"head": head, "lease_epoch": h.lease.Epoch(), "extensions": len(extensions), "attest": h.cfg.Attest != nil,
	})
	if h.cfg.Attest != nil && h.cfg.Attest.writer() == nil {
		t.Fatal("bind: the gate.attest extension did not bind its writer")
	}
}

// close stops the listener and the renewal loop, releases the lease and
// closes the store. It is idempotent.
func (h *host) close() {
	if h.api != nil {
		h.api.Close()
		h.api = nil
	}
	h.rpc, h.comp, h.seeder = nil, nil, nil
	if h.renewStop != nil {
		h.renewStop()
		h.renewDone.Wait()
		h.renewStop = nil
	}
	if h.lease != nil {
		if err := h.lease.Release(context.Background()); err != nil {
			h.t.Error("release lease:", redactText(err.Error()))
		}
		h.lease = nil
	}
	if h.store != nil {
		if err := h.store.Close(); err != nil {
			h.t.Error("close store:", redactText(err.Error()))
		}
		h.store = nil
	}
}

func (h *host) meta(t testing.TB) driver.Meta {
	t.Helper()
	m, err := h.store.Meta(h.ctx)
	check(t, err)
	return m
}

// coldReopen is a cold restart of the host on the same DSN: stop HTTP, stop
// renewal, release the lease, close the store, then open, lease and bind
// again with a fresh key provider. Store identity, incarnation and head must
// be unchanged and the lease epoch must advance. It returns the digests
// taken just before close and just after the rebind.
func (h *host) coldReopen(t testing.TB, step string) (before, after storeDigest) {
	t.Helper()
	before = h.digest(t, step+"/before-close")
	metaBefore := h.meta(t)
	epoch := h.lease.Epoch()
	h.close()
	h.open(t)
	h.bind(t)
	metaAfter := h.meta(t)
	after = h.digest(t, step+"/after-reopen")
	h.rec.readback(t, h.cell, step, "cold reopen on the same DSN", object{
		"meta_before": metaBefore, "meta_after": metaAfter,
		"lease_epoch_before": epoch, "lease_epoch_after": h.lease.Epoch(),
	})
	if !reflect.DeepEqual(metaBefore, metaAfter) {
		t.Fatalf("%s: cold reopen changed store identity or head: before=%+v after=%+v", step, metaBefore, metaAfter)
	}
	if h.lease.Epoch() <= epoch {
		t.Fatalf("%s: cold reopen did not advance the lease epoch: %d -> %d", step, epoch, h.lease.Epoch())
	}
	return before, after
}

// waitRenewal holds the host idle for one lease renewal interval: at least
// 3.5 seconds and at least one successful renewal by the host loop.
func (h *host) waitRenewal(t testing.TB, step string) {
	t.Helper()
	started := time.Now()
	renewals, failures := h.renewals.Load(), h.renewFailures.Load()
	deadline := started.Add(4*driver.LeaseRenewEvery + 5*time.Second)
	for time.Since(started) < 3500*time.Millisecond || h.renewals.Load() <= renewals {
		if time.Now().After(deadline) {
			t.Fatalf("%s: no lease renewal within %s", step, time.Since(started))
		}
		select {
		case <-h.lease.Lost():
			t.Fatalf("%s: lease lost while idle", step)
		case <-time.After(100 * time.Millisecond):
		}
	}
	h.rec.readback(t, h.cell, step, "idle across one lease renewal interval", object{
		"elapsed_ms": time.Since(started).Milliseconds(), "renewals_before": renewals, "renewals_after": h.renewals.Load(),
		"renew_failures_before": failures, "renew_failures_after": h.renewFailures.Load(),
	})
	if h.renewFailures.Load() != failures {
		t.Fatalf("%s: lease renewal failed while idle", step)
	}
}

// token returns a bearer for p, issued by the current host provider. The
// bearer is never logged or recorded; evidence keeps the key ID's SHA-256.
func (h *host) token(t testing.TB, p model.PrincipalRef) string {
	t.Helper()
	key := principalKey(p)
	if token, ok := h.tokens[key]; ok {
		return token
	}
	issued, err := h.keys.Issue(p, time.Now().Add(2*time.Hour))
	check(t, err)
	h.tokens[key] = issued.Token
	h.rec.fixture(t, h.cell, "issue-key", "API key issued by the host authnapikey provider (the key secret is never recorded)", object{
		"principal": key, "key_id_sha256": sha256Hex([]byte(issued.ID)), "expires_at": issued.ExpiresAt.UTC(), "bind": h.binds,
	})
	return issued.Token
}

// call sends one public JSON-RPC request authenticated as p (see exchange).
func (h *host) call(t testing.TB, step string, p model.PrincipalRef, method string, params object) rpcResult {
	t.Helper()
	return h.exchange(t, step, principalKey(p), h.token(t, p), method, params)
}

// transientAttempts bounds the attempts of one public request whose
// earlier attempts the host answered with a retryable transient refusal.
const transientAttempts = 5

// exchange sends one public JSON-RPC request with an explicit bearer (empty
// for none); as is the caller's non-secret label.
//
// The host bounds authentication and the authorization chain by time
// budgets (internal/core/authz Chain.budget: 50 ms by default, 100 ms
// ceiling; authentication 50 ms), and on this shared host an evaluation can
// overrun them under load. The host then refuses with a retryable
// transient (rpcResult.transient: HTTP 503 authn_unavailable before any
// handler, HTTP 200 authz_unavailable). Such an attempt must have changed
// nothing, so it is checked and retried: a complete store digest is taken
// before each attempt, and after a transient refusal the logical digest
// and head must be unchanged and no fence admission may have begun; the
// attempt is recorded as labelled readback with its number and method, and
// the request is sent again after attempt x 50 ms, at most
// transientAttempts times. Later attempts carry the request id
// "<step>/attempt-<n>". Every other outcome, and the last attempt's, is
// returned unchanged for the cell's exact assertions, so a refusal that
// persists through the retries turns the cell RED, and a real refusal,
// never flagged retryable, is never retried.
func (h *host) exchange(t testing.TB, step, as, token, method string, params object) rpcResult {
	t.Helper()
	before := h.digest(t, step+"/transient-guard")
	for attempt := 1; ; attempt++ {
		id := step
		if attempt > 1 {
			id = fmt.Sprintf("%s/attempt-%d", step, attempt)
		}
		tickets := h.fenceTickets()
		r := h.rpc.call(t, h.ctx, h.cell, id, as, token, method, params)
		kind := r.transient()
		if kind == "" || attempt == transientAttempts {
			return r
		}
		after := h.digest(t, id+"/transient-after")
		begun := h.fenceTickets() - tickets
		changed := changedTables(before, after)
		ok := before.Logical == after.Logical && before.Head == after.Head && len(changed) == 0 && begun == 0
		h.rec.readback(t, h.cell, id+"/transient", "retryable transient refusal of the public route (a bounded admission step ran out of time); zero-write checked, then retried", object{
			"attempt": attempt, "method": method, "as": as, "http_status": r.Status, "code": kind, "retryable": true,
			"elapsed_ms": r.Elapsed.Milliseconds(), "zero_write": ok, "changed_tables": changed, "fence_admissions": begun,
			"head_before": before.Head, "head_after": after.Head, "backoff_ms": attempt * 50, "max_attempts": transientAttempts,
		})
		if !ok {
			t.Fatalf("%s: a transient %s attempt changed the store (head %d -> %d, changed %v, fence admissions %d); cause unconfirmed",
				id, kind, before.Head, after.Head, changed, begun)
		}
		time.Sleep(time.Duration(attempt) * 50 * time.Millisecond)
		before = after
	}
}

// fenceTickets is the number of admissions the attest fixture's fence has
// begun, or zero on a host without the gate.attest extension.
func (h *host) fenceTickets() int {
	if h.cfg.Attest == nil {
		return 0
	}
	return h.cfg.Attest.fence.count()
}

// beadView is the subset of a public bead.get result the cells assert.
type beadView struct {
	ID       string
	Type     string
	Project  string
	Status   string
	Revision uint64
}

// beadGet reads one bead through the public route as p.
func (h *host) beadGet(t testing.TB, step string, p model.PrincipalRef, id string) (beadView, rpcResult) {
	t.Helper()
	r := h.call(t, step, p, "bead.get", object{"id": object{"id": id}, "_meta": object{"project": project}})
	requireResult(t, step, r)
	var out struct {
		Bead struct {
			ID       string      `json:"id"`
			Type     string      `json:"type"`
			Project  string      `json:"project"`
			Status   string      `json:"status"`
			Revision json.Number `json:"revision"`
		} `json:"bead"`
	}
	dec := json.NewDecoder(bytes.NewReader(r.Result))
	dec.UseNumber()
	check(t, dec.Decode(&out))
	revision, err := model.Natural(out.Bead.Revision.String()).Uint64()
	check(t, err)
	return beadView{ID: out.Bead.ID, Type: out.Bead.Type, Project: out.Bead.Project, Status: out.Bead.Status, Revision: revision}, r
}

// eventsDiagnostic reads the complete event log through the engine events
// reader (core events Reader over the store log and history materializer,
// AllowAll) and records a summary. It is a labelled diagnostic: the fixed
// host binds no event.list route.
func (h *host) eventsDiagnostic(t testing.TB, step string) ([]model.DurableEvent, error) {
	t.Helper()
	reader := &coreevents.Reader{
		Log:           serverevents.Log{Store: h.store},
		Materializer:  serverevents.HistoryMaterializer{Store: h.store},
		Authorization: coreevents.AllowAll{},
	}
	var after coreevents.Position
	var events []model.DurableEvent
	var readErr error
	for page := 0; page < 64; page++ {
		result, err := reader.Read(h.ctx, coreevents.ReadRequest{After: after, Principal: diagnosticPrincipal(), Limit: 1000, Changesets: 1000})
		if err != nil {
			readErr = err
			break
		}
		for _, event := range result.Events() {
			if event.Durable != nil {
				events = append(events, *event.Durable)
			}
		}
		if len(result.Groups) == 0 || result.Position == after {
			break
		}
		after = result.Position
	}
	summary := make([]object, 0, len(events))
	for _, event := range events {
		summary = append(summary, object{
			"revision": event.Revision, "index": event.Index, "type": event.Type, "resource": event.Resource,
			"changed": event.Changed, "principal": principalKey(event.Principal), "chain": event.Chain, "set_by": event.SetBy,
		})
	}
	data := object{"outcome": "readable", "events": summary, "count": len(events)}
	if readErr != nil {
		data["outcome"], data["error"] = "error", redactText(readErr.Error())
		data["unsupported"] = errors.Is(readErr, driver.ErrUnsupported)
	}
	h.rec.event(t, h.cell, step, data)
	return events, readErr
}
