package owner

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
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
	"github.com/buildbetter-app/plugs/internal/server/authn"
	"github.com/buildbetter-app/plugs/internal/server/authzrpc"
	"github.com/buildbetter-app/plugs/internal/server/transport/httpjson"
	"github.com/buildbetter-app/plugs/internal/storage/conformance"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/buildbetter-app/plugs/internal/storage/sqlite"
)

// These tests drive the stop paths through the owner's public and trusted
// handlers over loopback HTTP on a real SQLite store. The external registry
// is the real authorityfloor Registry served over loopback and reached
// through its verifying client; a probe around that client counts floor
// appends and can hold them, standing in for a stalled registry.
// Credentials come from API-key rings behind a credential provider that
// reports which credential issuer verified each one.

const (
	stopProject      = "owner-stop-project"
	stopInstallation = "inst-owner-stop"
	// noticeIssuer may stop credentials of the issuerKeys credential issuer
	// and otherIssuer those of otherKeys; localKeys belongs to no notice
	// issuer.
	noticeIssuer = "notice-issuer"
	otherIssuer  = "other-issuer"
	issuerKeys   = "issuer-keys"
	localKeys    = "local-keys"
	otherKeys    = "other-keys"
)

var stopSource = model.RefByID("ontology/owner-stop", model.Natural64(0))

func stopUser(name string) model.PrincipalRef {
	return model.PrincipalRef{Kind: "user", ID: "user:owner-stop-" + name}
}

// issuedCredentials admits API keys from several rings and reports the
// ring's credential issuer, as a multi-issuer credential provider does.
type issuedCredentials struct {
	order []string
	rings map[string]*authnapikey.Provider
}

func (p issuedCredentials) Authenticate(ctx context.Context, token string) (model.PrincipalRef, error) {
	principal, _, err := p.AuthenticateCredential(ctx, token)
	return principal, err
}

func (p issuedCredentials) AuthenticateCredential(ctx context.Context, token string) (model.PrincipalRef, authn.Credential, error) {
	for _, issuer := range p.order {
		principal, err := p.rings[issuer].Authenticate(ctx, token)
		if errors.Is(err, authn.ErrUnauthenticated) {
			continue
		}
		if err != nil {
			return model.PrincipalRef{}, authn.Credential{}, err
		}
		id, _, _ := strings.Cut(strings.TrimPrefix(token, "plg_k_"), "_")
		return principal, authn.Credential{Issuer: issuer, Subject: principal.ID, Kind: principal.Kind, ID: id}, nil
	}
	return model.PrincipalRef{}, authn.Credential{}, authn.ErrUnauthenticated
}

// floorProbe wraps the registry client. It counts appends, records the most
// appends in flight at once, and can hold appends until released or until
// the call's context ends, when it reports an outage as the client does.
type floorProbe struct {
	inner authorityfloor.API

	mu        sync.Mutex
	held      chan struct{}
	appends   int
	inFlight  int
	maxFlight int
}

func (p *floorProbe) OpenTerm(ctx context.Context, request authorityfloor.OpenRequest) (authorityfloor.TermReceipt, error) {
	return p.inner.OpenTerm(ctx, request)
}

func (p *floorProbe) CloseTerm(ctx context.Context, request authorityfloor.CloseRequest) (authorityfloor.TermReceipt, error) {
	return p.inner.CloseTerm(ctx, request)
}

func (p *floorProbe) ReadCurrent(ctx context.Context, installation string) (authorityfloor.State, error) {
	return p.inner.ReadCurrent(ctx, installation)
}

func (p *floorProbe) AppendStop(ctx context.Context, request authorityfloor.AppendRequest) (authorityfloor.AppendReceipt, error) {
	p.mu.Lock()
	p.appends++
	p.inFlight++
	p.maxFlight = max(p.maxFlight, p.inFlight)
	held := p.held
	p.mu.Unlock()
	defer func() {
		p.mu.Lock()
		p.inFlight--
		p.mu.Unlock()
	}()
	if held != nil {
		select {
		case <-held:
		case <-ctx.Done():
			return authorityfloor.AppendReceipt{}, fmt.Errorf("%w: held append: %v", authorityfloor.ErrUnavailable, ctx.Err())
		}
	}
	return p.inner.AppendStop(ctx, request)
}

// hold makes later appends wait until release.
func (p *floorProbe) hold() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.held == nil {
		p.held = make(chan struct{})
	}
}

func (p *floorProbe) release() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.held != nil {
		close(p.held)
		p.held = nil
	}
}

func (p *floorProbe) counts() (appends, maxInFlight int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.appends, p.maxFlight
}

type stopFixture struct {
	t        *testing.T
	ctx      context.Context
	store    driver.Store
	recorder *publication.Recorder
	rings    map[string]*authnapikey.Provider
	floor    *floorProbe
	signers  map[string]ed25519.PrivateKey
	owner    *Owner
	public   *httptest.Server
	trusted  *httptest.Server
	seq      atomic.Int64
}

// newStopFixture builds and starts one owner whose floor calls and stop
// waits are bounded by floorTimeout.
func newStopFixture(t *testing.T, floorTimeout time.Duration) *stopFixture {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	f := &stopFixture{t: t, ctx: ctx, recorder: &publication.Recorder{}, signers: map[string]ed25519.PrivateKey{}}
	store, err := (sqlite.Driver{}).Open(ctx, driver.Config{DSN: filepath.Join(t.TempDir(), "owner-stop.db")})
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	f.store = store
	lease, err := store.Lease(ctx, "owner-stop", driver.LeaseTTL)
	if err != nil {
		_ = store.Close()
		cancel()
		t.Fatal(err)
	}
	// Nothing else renews the lease; every journal write needs it.
	renewer := make(chan struct{})
	go func() {
		defer close(renewer)
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				_ = lease.Renew(ctx)
			}
		}
	}()
	_, signingKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer := authorityfloor.Signer{Registry: "registry-owner-stop-test", Key: signingKey}
	registry, err := authorityfloor.OpenRegistry(ctx, authorityfloor.RegistryConfig{Path: filepath.Join(t.TempDir(), "registry", "floor.db"), Signer: signer})
	if err != nil {
		t.Fatal(err)
	}
	capability := make([]byte, 32)
	if _, err := rand.Read(capability); err != nil {
		t.Fatal(err)
	}
	served, err := authorityfloor.Serve(registry, "127.0.0.1:0", map[string][]byte{stopInstallation: capability})
	if err != nil {
		_ = registry.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		f.quiesce()
		if f.public != nil {
			f.public.CloseClientConnections()
			f.public.Close()
		}
		if f.trusted != nil {
			f.trusted.Close()
		}
		cancel()
		<-renewer
		if err := lease.Release(context.Background()); err != nil {
			t.Error(err)
		}
		if err := store.Close(); err != nil {
			t.Error(err)
		}
		_ = served.Close()
		_ = registry.Close()
	})
	client, err := authorityfloor.NewClient(authorityfloor.ClientConfig{
		Addr: served.Addr(), Keys: map[string][]byte{stopInstallation: capability},
		Verifier: signer.Verifier(), Tracer: f.recorder, Timeout: 10 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	f.floor = &floorProbe{inner: client}
	// Only protected host configuration is seeded.
	body, err := service.MarshalOntologySource(service.OntologySource{Base: ontology.DefaultDocument()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conformance.Seed(ctx, store, lease, driver.ChangesetHeader{Principal: model.PrincipalRef{Kind: "system", ID: "owner-stop-ontology-fixture"}},
		[]conformance.FixtureChange{{Ref: stopSource, Kind: "ontology", Op: model.OpCreate, Body: body}}); err != nil {
		t.Fatal(err)
	}
	meta, err := store.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	project := model.RefByID(stopProject, model.Natural64(0))
	ns := authz.Namespace{StoreID: string(meta.StoreID), Incarnation: meta.Incarnation, InstallationID: "fixed", Authority: model.RefByID("authority", model.Natural64(0))}
	facts, err := authzrpc.NewMutableFacts(authzfixed.Facts{Namespace: ns,
		Projects: []authzfixed.Project{{Ref: project, Name: stopProject, InstallationID: "fixed", Active: true}},
	})
	if err != nil {
		t.Fatal(err)
	}
	f.rings = map[string]*authnapikey.Provider{}
	order := []string{localKeys, issuerKeys, otherKeys}
	for _, issuer := range order {
		f.rings[issuer] = authnapikey.New(authnapikey.Config{AuthorizationInstalled: func() bool { return true }})
	}
	issuers := map[string]IssuerConfig{}
	for issuer, namespace := range map[string]string{noticeIssuer: issuerKeys, otherIssuer: otherKeys} {
		verify, sign, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		f.signers[issuer] = sign
		issuers[issuer] = IssuerConfig{Key: verify, Namespace: []string{namespace}}
	}
	f.owner, err = New(ctx, Config{
		Host: authzrpc.Config{
			Store: store, Lease: lease, Provider: issuedCredentials{order: order, rings: f.rings}, Facts: facts, Namespace: ns,
			DefaultProject: stopProject, Hierarchy: true,
			Audit: service.NewTrackedOntologyAudit(service.StaticOntologySource(stopSource)),
		},
		Registry: f.floor, Verifier: signer.Verifier(),
		Binding: Binding{Installation: stopInstallation, Owner: "owner-stop-a"},
		// Generous fence budgets keep the stop commits deterministic on a
		// loaded host; the K2 budgets are not under test here.
		Fence:        publication.Config{AdmissionBudget: 5 * time.Second, PublicationBudget: 5 * time.Second, FrameLifetime: 30 * time.Second},
		Tracer:       f.recorder,
		FloorTimeout: floorTimeout,
		Issuers:      issuers,
	})
	if err != nil {
		t.Fatalf("owner.New: %v", err)
	}
	if _, err := f.owner.Start(ctx); err != nil {
		t.Fatalf("owner start: %v", err)
	}
	f.public = httptest.NewUnstartedServer(f.owner.Handler())
	f.public.Config.ConnContext = f.owner.ConnContext
	f.public.Start()
	f.trusted = httptest.NewServer(f.owner.TrustedHandler())
	return f
}

// quiesce releases held appends, ends the owner lifetime and waits for the
// floor sender to stop, so nothing touches the store after cleanup closes it.
func (f *stopFixture) quiesce() {
	f.floor.release()
	f.owner.life.end()
	deadline := time.Now().Add(10 * time.Second)
	for {
		f.owner.sender.mu.Lock()
		running := f.owner.sender.running
		f.owner.sender.mu.Unlock()
		if !running || time.Now().After(deadline) {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func (f *stopFixture) token(issuer string, by model.PrincipalRef) string {
	f.t.Helper()
	issued, err := f.rings[issuer].Issue(by, time.Now().Add(time.Hour))
	if err != nil {
		f.t.Fatal(err)
	}
	return issued.Token
}

type stopReply struct {
	status  int
	raw     []byte
	elapsed time.Duration
	Result  json.RawMessage `json:"result"`
	Error   *struct {
		Code int             `json:"code"`
		Data model.ErrorData `json:"data"`
	} `json:"error"`
}

// rpc posts one JSON-RPC call with ctx.
func (f *stopFixture) rpc(ctx context.Context, token, method string, params, meta map[string]any) (stopReply, error) {
	values := map[string]any{}
	for name, value := range params {
		values[name] = value
	}
	if len(meta) != 0 {
		values["_meta"] = meta
	}
	body, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": f.seq.Add(1), "method": method, "params": values})
	if err != nil {
		return stopReply{}, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, f.public.URL+httpjson.Path, bytes.NewReader(body))
	if err != nil {
		return stopReply{}, err
	}
	request.Header.Set("Plug-RPC", "1")
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer "+token)
	started := time.Now()
	response, err := f.public.Client().Do(request)
	if err != nil {
		return stopReply{}, err
	}
	raw, err := io.ReadAll(response.Body)
	_ = response.Body.Close()
	if err != nil {
		return stopReply{}, err
	}
	reply := stopReply{status: response.StatusCode, raw: raw, elapsed: time.Since(started)}
	if err := json.Unmarshal(raw, &reply); err != nil {
		return stopReply{}, fmt.Errorf("%s: HTTP %d %s: %w", method, response.StatusCode, raw, err)
	}
	return reply, nil
}

// read admits token on an ordinary read: its credential issuer is recorded.
func (f *stopFixture) read(token string) stopReply {
	f.t.Helper()
	reply, err := f.rpc(f.ctx, token, "bead.ready", map[string]any{"limit": 5}, map[string]any{"project": stopProject})
	if err != nil {
		f.t.Fatal(err)
	}
	return reply
}

func (f *stopFixture) readable(token, label string) {
	f.t.Helper()
	if reply := f.read(token); reply.status != http.StatusOK || reply.Error != nil {
		f.t.Fatalf("%s: bead.ready HTTP %d %s", label, reply.status, reply.raw)
	}
}

func (f *stopFixture) refused(token, label string) {
	f.t.Helper()
	if reply := f.read(token); reply.status != http.StatusUnauthorized || reply.Error == nil || reply.Error.Data.Code != "unauthenticated" {
		f.t.Fatalf("%s: stopped key read HTTP %d %s", label, reply.status, reply.raw)
	}
}

func stopSecret(label string) string {
	return hex.EncodeToString([]byte(fmt.Sprintf("%-32s", "owner-stop-secret:"+label)))
}

func stopKey(label string) string { return idempotencyKey("owner-stop:" + label) }

// selfStop calls identity.stop for token with a status secret.
func (f *stopFixture) selfStop(ctx context.Context, token, label string, meta map[string]any) (stopReply, error) {
	merged := map[string]any{"idempotencyKey": stopKey(label)}
	for name, value := range meta {
		merged[name] = value
	}
	return f.rpc(ctx, token, StopMethod, map[string]any{"statusSecret": stopSecret(label)}, merged)
}

func (r stopReply) stopStatus(t *testing.T) StopStatus {
	t.Helper()
	var status StopStatus
	if r.status != http.StatusOK || r.Error != nil || json.Unmarshal(r.Result, &status) != nil {
		t.Fatalf("identity.stop: want a status, got HTTP %d %s", r.status, r.raw)
	}
	return status
}

// notice returns a notice of issuer for token's key, signed for this
// installation.
func (f *stopFixture) notice(issuer, token, label string) IssuerNotice {
	return f.sign(IssuerNotice{Issuer: issuer, Installation: stopInstallation, Notice: "notice-" + label, Key: string(publication.CredentialKey(token)), Lifetime: LifetimeCredential})
}

func (f *stopFixture) sign(notice IssuerNotice) IssuerNotice {
	notice.Signature = hex.EncodeToString(ed25519.Sign(f.signers[notice.Issuer], NoticeBytes(notice)))
	return notice
}

func (f *stopFixture) postIssuer(notice IssuerNotice) (int, []byte) {
	f.t.Helper()
	body, err := json.Marshal(notice)
	if err != nil {
		f.t.Fatal(err)
	}
	return f.post(f.trusted.URL+IssuerStopPath, body)
}

func (f *stopFixture) status(secret string) (int, []byte) {
	f.t.Helper()
	body, err := json.Marshal(map[string]string{"statusSecret": secret})
	if err != nil {
		f.t.Fatal(err)
	}
	return f.post(f.public.URL+StopStatusPath, body)
}

func (f *stopFixture) post(url string, body []byte) (int, []byte) {
	f.t.Helper()
	response, err := http.Post(url, "application/json", bytes.NewReader(body))
	if err != nil {
		f.t.Fatal(err)
	}
	raw, err := io.ReadAll(response.Body)
	_ = response.Body.Close()
	if err != nil {
		f.t.Fatal(err)
	}
	return response.StatusCode, raw
}

func (f *stopFixture) decodeStatus(code int, raw []byte) StopStatus {
	f.t.Helper()
	var status StopStatus
	if code != http.StatusOK || json.Unmarshal(raw, &status) != nil || status.StopID == "" {
		f.t.Fatalf("want a stop status, got HTTP %d %s", code, raw)
	}
	return status
}

// journal reads the owner journal checkpoint: its generation and stops.
func (f *stopFixture) journal() (uint64, journalState) {
	f.t.Helper()
	state, generation, err := f.owner.journal.loadGeneration(f.ctx)
	if err != nil {
		f.t.Fatal(err)
	}
	return generation, state
}

func (f *stopFixture) generation() uint64 {
	generation, _ := f.journal()
	return generation
}

// effects counts, among events, fence commit attempts, floor calls and
// installed denies.
func effects(events []publication.Event) (commits, floorCalls, denies int) {
	for _, event := range events {
		switch {
		case event.Source == publication.SourceFloor:
			floorCalls++
		case event.Kind == publication.EventCommitBegin || event.Kind == publication.EventCommitRefused:
			commits++
		case event.Kind == publication.EventDenyInstalled:
			denies++
		}
	}
	return commits, floorCalls, denies
}

// unchanged requires that nothing after mark wrote the journal, attempted a
// fenced commit, called the floor or latched admission.
func (f *stopFixture) unchanged(label string, generation, mark uint64, appends int) {
	f.t.Helper()
	if after := f.generation(); after != generation {
		f.t.Fatalf("%s: the journal generation moved %d -> %d", label, generation, after)
	}
	if commits, floorCalls, denies := effects(f.recorder.Since(mark)); commits != 0 || floorCalls != 0 || denies != 0 {
		f.t.Fatalf("%s: %d commit attempts, %d floor calls and %d installed denies", label, commits, floorCalls, denies)
	}
	if got, _ := f.floor.counts(); got != appends {
		f.t.Fatalf("%s: %d floor appends were attempted", label, got-appends)
	}
	if status := f.owner.Fence().Status(); status.Latched {
		f.t.Fatalf("%s: admission latched", label)
	}
}

func waitUntil(t *testing.T, what string, timeout time.Duration, done func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for !done() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// ---- P-6: field rules ----

// TestIssuerStopRefusesFieldsTheFloorWouldRefuse sends signed issuer notices
// whose key or lifetime breaks the external registry's field rules. Each is
// refused with 400 before any journal write, fenced commit, floor call or
// latch. The stop writer and the committing writer refuse the same targets.
// A later well-formed stop is fully acknowledged and Close succeeds.
func TestIssuerStopRefusesFieldsTheFloorWouldRefuse(t *testing.T) {
	f := newStopFixture(t, 2*time.Second)
	owned := f.token(issuerKeys, stopUser("p6-owned"))
	f.readable(owned, "owned key before the stop")
	ownedKey := string(publication.CredentialKey(owned))
	bad := []struct {
		name     string
		key      string
		lifetime string
	}{
		{"513-byte key", strings.Repeat("k", authorityfloor.MaxFieldBytes+1), LifetimeCredential},
		{"key containing a newline", ownedKey + "\n", LifetimeCredential},
		{"lifetime with a control character", ownedKey, LifetimeCredential + "\x07"},
	}
	for _, tc := range bad {
		if authorityfloor.ValidateEntry(authorityfloor.FloorEntry{Term: 1, Sequence: 1, StopID: "stop:x", Key: tc.key, Lifetime: tc.lifetime, Receipt: "r", Previous: "p", Chain: "c"}) == nil {
			t.Fatalf("%s: the registry would accept this entry; the case proves nothing", tc.name)
		}
		generation, mark := f.generation(), f.recorder.Mark()
		appends, _ := f.floor.counts()
		notice := f.sign(IssuerNotice{Issuer: noticeIssuer, Installation: stopInstallation, Notice: "notice-p6-" + strings.ReplaceAll(tc.name, " ", "-"), Key: tc.key, Lifetime: tc.lifetime})
		code, raw := f.postIssuer(notice)
		if code != http.StatusBadRequest || string(raw) != `{"error":"invalid_request"}` {
			t.Fatalf("%s: HTTP %d %s, want 400 invalid_request", tc.name, code, raw)
		}
		f.unchanged(tc.name, generation, mark, appends)
		// The stop writer refuses the target itself.
		_, err := f.owner.Stop(f.ctx, StopRequest{RequestID: "direct-p6", Class: ClassIssuer, Issuer: noticeIssuer, Key: publication.Key(tc.key), Lifetime: tc.lifetime})
		if !errors.Is(err, ErrInvalidStop) {
			t.Fatalf("%s: Stop = %v, want ErrInvalidStop", tc.name, err)
		}
		f.unchanged(tc.name+" (stop writer)", generation, mark, appends)
	}
	// The committing writer checks the floor entry before installing the
	// deny, even for a request that bypassed validation.
	term, _ := f.owner.Term()
	generation, mark := f.generation(), f.recorder.Mark()
	appends, _ := f.floor.counts()
	bypass := StopRequest{RequestID: "bypass-p6", Class: ClassSelf, Initiator: stopUser("p6-bypass"), Key: publication.Key(strings.Repeat("k", authorityfloor.MaxFieldBytes+1)), Lifetime: LifetimeCredential}
	if _, _, err := f.owner.commitStop(f.ctx, term, bypass, bypass.scope(), bypass.digest()); !errors.Is(err, ErrInvalidStop) || !errors.Is(err, authorityfloor.ErrInvalid) {
		t.Fatalf("commitStop of an invalid entry: %v, want ErrInvalidStop wrapping the registry's ErrInvalid", err)
	}
	f.unchanged("committing writer", generation, mark, appends)
	f.readable(owned, "owned key after the refusals")

	// A later well-formed issuer stop is fully acknowledged.
	ack := f.decodeStatus(f.postIssuer(f.notice(noticeIssuer, owned, "p6-valid")))
	if ack.Status != StatusStopped || !ack.Confirmed || ack.Sequence != 1 || ack.Replayed {
		t.Fatalf("well-formed issuer stop = %+v", ack)
	}
	f.refused(owned, "owned key after the stop")
	if status := f.owner.Fence().Status(); status.Latched {
		t.Fatal("admission latched")
	}
	closed, err := f.owner.Close(f.ctx)
	if err != nil || closed.Status != authorityfloor.StatusClosed || closed.Entries != 1 || closed.Sequence != 1 {
		t.Fatalf("close after the refusals = %+v, %v", closed, err)
	}
}

// TestStopRequestValidation pins the V1 stop target: the credential
// lifetime and the typed credential key, within the registry's field rules.
func TestStopRequestValidation(t *testing.T) {
	key := publication.CredentialKey("token")
	good := StopRequest{RequestID: "request-1", Class: ClassSelf, Initiator: stopUser("v"), Key: key, Lifetime: LifetimeCredential}
	if err := good.validate(); err != nil {
		t.Fatalf("valid request: %v", err)
	}
	for name, mutate := range map[string]func(*StopRequest){
		"empty request":       func(r *StopRequest) { r.RequestID = "" },
		"long request":        func(r *StopRequest) { r.RequestID = strings.Repeat("r", maxStopRequestID+1) },
		"control in request":  func(r *StopRequest) { r.RequestID = "request\n" },
		"empty key":           func(r *StopRequest) { r.Key = "" },
		"untyped key":         func(r *StopRequest) { r.Key = "session:" + key[len(credentialKeyPrefix):] },
		"short key":           func(r *StopRequest) { r.Key = key[:len(key)-1] },
		"uppercase key":       func(r *StopRequest) { r.Key = publication.Key(strings.ToUpper(string(key))) },
		"non-hex key":         func(r *StopRequest) { r.Key = key[:len(key)-1] + "g" },
		"other lifetime":      func(r *StopRequest) { r.Lifetime = "session" },
		"control in lifetime": func(r *StopRequest) { r.Lifetime = LifetimeCredential + "\x00" },
		"no initiator":        func(r *StopRequest) { r.Initiator = model.PrincipalRef{} },
		"issuer without ID":   func(r *StopRequest) { r.Class = ClassIssuer },
		"issuer with a colon": func(r *StopRequest) { r.Class, r.Issuer = ClassIssuer, "a:b" },
		"unknown class":       func(r *StopRequest) { r.Class = "broad" },
	} {
		request := good
		mutate(&request)
		if err := request.validate(); !errors.Is(err, ErrInvalidStop) {
			t.Errorf("%s: validate = %v, want ErrInvalidStop", name, err)
		}
	}
}

// ---- P-10: issuer namespace and installation binding ----

// TestIssuerStopIsBoundToItsNamespaceAndInstallation refuses, with zero
// journal writes and zero floor calls, verified notices that name a key of
// another credential issuer, a key this owner never admitted, or that were
// signed for another installation; an issuer stops a key of its own
// namespace, and a replay of its recorded notice keeps answering after the
// key's admission provenance is gone.
func TestIssuerStopIsBoundToItsNamespaceAndInstallation(t *testing.T) {
	f := newStopFixture(t, 2*time.Second)
	owned := f.token(issuerKeys, stopUser("p10-owned"))
	local := f.token(localKeys, stopUser("p10-local"))
	foreign := f.token(otherKeys, stopUser("p10-foreign"))
	unseen := f.token(issuerKeys, stopUser("p10-unseen"))
	for label, token := range map[string]string{"owned": owned, "local": local, "foreign": foreign} {
		f.readable(token, label)
	}
	elsewhere := f.notice(noticeIssuer, owned, "p10-elsewhere")
	elsewhere.Installation = "inst-elsewhere"
	elsewhere = f.sign(elsewhere)
	readdressed := elsewhere
	readdressed.Installation = stopInstallation
	refusals := []struct {
		name   string
		notice IssuerNotice
		token  string
		code   int
		body   string
	}{
		{"key of the local provider", f.notice(noticeIssuer, local, "p10-local"), local, http.StatusForbidden, `{"error":"forbidden"}`},
		{"key of another credential issuer", f.notice(noticeIssuer, foreign, "p10-foreign"), foreign, http.StatusForbidden, `{"error":"forbidden"}`},
		{"owned key named by another notice issuer", f.notice(otherIssuer, owned, "p10-other"), owned, http.StatusForbidden, `{"error":"forbidden"}`},
		{"key never admitted here", f.notice(noticeIssuer, unseen, "p10-unseen"), owned, http.StatusForbidden, `{"error":"forbidden"}`},
		{"notice signed for another installation", elsewhere, owned, http.StatusForbidden, `{"error":"forbidden"}`},
		{"notice readdressed after signing", readdressed, owned, http.StatusUnauthorized, `{"error":"unauthenticated"}`},
	}
	for _, tc := range refusals {
		generation, mark := f.generation(), f.recorder.Mark()
		appends, _ := f.floor.counts()
		code, raw := f.postIssuer(tc.notice)
		if code != tc.code || string(raw) != tc.body {
			t.Fatalf("%s: HTTP %d %s, want %d %s", tc.name, code, raw, tc.code, tc.body)
		}
		f.unchanged(tc.name, generation, mark, appends)
		f.readable(tc.token, tc.name+": the named key still works")
	}
	refused := 0
	for _, event := range f.recorder.Events() {
		if event.Kind == EventIssuerStopRefused {
			refused++
		}
	}
	if refused != 5 {
		t.Fatalf("issuer refusals traced = %d, want 5 (namespace and installation)", refused)
	}

	// The committing writer rechecks the namespace: a request that reaches
	// it for a key without admission provenance writes nothing.
	term, _ := f.owner.Term()
	generation, mark := f.generation(), f.recorder.Mark()
	appends, _ := f.floor.counts()
	direct := StopRequest{RequestID: "notice-p10-direct", Class: ClassIssuer, Issuer: noticeIssuer, Key: publication.CredentialKey(unseen), Lifetime: LifetimeCredential}
	if _, _, err := f.owner.commitStop(f.ctx, term, direct, direct.scope(), direct.digest()); !errors.Is(err, ErrIssuerNamespace) {
		t.Fatalf("committing writer: %v, want ErrIssuerNamespace", err)
	}
	f.unchanged("committing writer", generation, mark, appends)

	// The issuer stops a key of its own namespace.
	accepted := f.notice(noticeIssuer, owned, "p10-owned")
	ack := f.decodeStatus(f.postIssuer(accepted))
	if ack.Status != StatusStopped || !ack.Confirmed || ack.Sequence != 1 {
		t.Fatalf("owned issuer stop = %+v", ack)
	}
	f.refused(owned, "owned key after its issuer stop")
	_, state := f.journal()
	if len(state.Stops) != 1 || state.Stops[0].Class != ClassIssuer || state.Stops[0].Issuer != noticeIssuer {
		t.Fatalf("journal provenance of the issuer stop = %+v", state.Stops)
	}

	// A stopped key is never admitted again (here: the provenance is
	// forgotten as after a restart). The issuer's replay of its recorded
	// notice still answers its recorded stop, with no write or floor call.
	f.owner.credentials.mu.Lock()
	f.owner.credentials.byKey, f.owner.credentials.order, f.owner.credentials.oldest = nil, nil, 0
	f.owner.credentials.mu.Unlock()
	generation, mark = f.generation(), f.recorder.Mark()
	appends, _ = f.floor.counts()
	replay := f.decodeStatus(f.postIssuer(accepted))
	if replay.StopID != ack.StopID || replay.Chain != ack.Chain || !replay.Confirmed || !replay.Replayed {
		t.Fatalf("replay after the provenance is gone = %+v, want %+v replayed", replay, ack)
	}
	f.unchanged("replay", generation, mark, appends)
	if closed, err := f.owner.Close(f.ctx); err != nil || closed.Entries != 1 {
		t.Fatalf("close = %+v, %v", closed, err)
	}
}

func TestNoticeBytesBindEveryField(t *testing.T) {
	base := IssuerNotice{Issuer: "i", Installation: "inst", Notice: "n", Key: "credential:k", Lifetime: LifetimeCredential}
	seen := map[string]string{string(NoticeBytes(base)): "base"}
	for name, mutate := range map[string]func(*IssuerNotice){
		"issuer":       func(n *IssuerNotice) { n.Issuer = "j" },
		"installation": func(n *IssuerNotice) { n.Installation = "inst-2" },
		"notice":       func(n *IssuerNotice) { n.Notice = "m" },
		"key":          func(n *IssuerNotice) { n.Key = "credential:l" },
		"lifetime":     func(n *IssuerNotice) { n.Lifetime = "session" },
		// Moving bytes across a field boundary changes the encoding.
		"shifted boundary": func(n *IssuerNotice) { n.Installation, n.Notice = "instn", "" },
		"signature only":   func(n *IssuerNotice) { n.Signature = "ab" },
	} {
		notice := base
		mutate(&notice)
		encoded := string(NoticeBytes(notice))
		if name == "signature only" {
			if encoded != string(NoticeBytes(base)) {
				t.Fatal("the signature must not be part of the signed bytes")
			}
			continue
		}
		if prior, ok := seen[encoded]; ok {
			t.Fatalf("%s encodes like %s", name, prior)
		}
		seen[encoded] = name
	}
}

func TestCredentialIssuersAreBoundedAndUnambiguous(t *testing.T) {
	var c credentialIssuers
	key := publication.CredentialKey("token-a")
	if err := c.admitted(context.Background(), "token-a", stopUser("a"), &authn.Credential{Issuer: "idp-a", Kind: "user", ID: "k"}); err != nil {
		t.Fatal(err)
	}
	if issuer, ok := c.issuerOf(key); !ok || issuer != "idp-a" {
		t.Fatalf("issuer of key = %q %v", issuer, ok)
	}
	// A plain provider or a credential of another kind records nothing.
	_ = c.admitted(context.Background(), "token-b", stopUser("b"), nil)
	_ = c.admitted(context.Background(), "token-c", stopUser("c"), &authn.Credential{Issuer: "idp-a", Kind: "agent", ID: "k"})
	for _, token := range []string{"token-b", "token-c"} {
		if _, ok := c.issuerOf(publication.CredentialKey(token)); ok {
			t.Fatalf("%s gained a credential issuer", token)
		}
	}
	// A key that two issuers admitted belongs to no namespace.
	_ = c.admitted(context.Background(), "token-a", stopUser("a"), &authn.Credential{Issuer: "idp-b", Kind: "user", ID: "k"})
	_ = c.admitted(context.Background(), "token-a", stopUser("a"), &authn.Credential{Issuer: "idp-a", Kind: "user", ID: "k"})
	if issuer, ok := c.issuerOf(key); ok {
		t.Fatalf("an ambiguous key kept issuer %q", issuer)
	}
	// The record is bounded: the oldest keys are evicted first.
	var bounded credentialIssuers
	for i := 0; i <= maxCredentialIssuers; i++ {
		bounded.record(publication.Key(fmt.Sprintf("credential:%d", i)), "idp")
	}
	if len(bounded.byKey) != maxCredentialIssuers {
		t.Fatalf("records = %d, want the bound %d", len(bounded.byKey), maxCredentialIssuers)
	}
	if _, ok := bounded.issuerOf("credential:0"); ok {
		t.Fatal("the oldest record was not evicted")
	}
	if issuer, ok := bounded.issuerOf(publication.Key(fmt.Sprintf("credential:%d", maxCredentialIssuers))); !ok || issuer != "idp" {
		t.Fatal("the newest record is missing")
	}
}

// TestIssuersNeedAnExplicitNamespace refuses an issuer configuration that
// could stop keys without naming whose.
func TestIssuersNeedAnExplicitNamespace(t *testing.T) {
	verify, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for name, issuers := range map[string]map[string]IssuerConfig{
		"no namespace":       {"issuer": {Key: verify}},
		"empty namespace ID": {"issuer": {Key: verify, Namespace: []string{""}}},
		"short key":          {"issuer": {Key: verify[:8], Namespace: []string{"idp"}}},
		"colon in issuer ID": {"a:b": {Key: verify, Namespace: []string{"idp"}}},
	} {
		if _, err := copyIssuers(issuers); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	namespace := []string{"idp"}
	copied, err := copyIssuers(map[string]IssuerConfig{"issuer": {Key: verify, Namespace: namespace}})
	if err != nil {
		t.Fatal(err)
	}
	namespace[0] = "changed"
	verify[0] ^= 0xff
	if got := copied["issuer"]; got.Namespace[0] != "idp" || got.Key[0] == verify[0] {
		t.Fatal("the issuer configuration is not a private copy")
	}
}

// ---- P-2: the confirmation is not the caller's ----

// TestStopConfirmationOutlivesTheCaller makes the caller of identity.stop
// leave while its floor append is in flight, and runs another stop whose
// _meta.deadlineMs ends before the floor answers. Neither answer is busy,
// neither cancels the confirmation, admission never latches, and each stop
// is confirmed exactly once on the owner lifetime.
func TestStopConfirmationOutlivesTheCaller(t *testing.T) {
	f := newStopFixture(t, 3*time.Second)
	leaver := f.token(localKeys, stopUser("p2-leaver"))
	f.readable(leaver, "leaver")
	f.floor.hold()
	ctx, cancel := context.WithCancel(f.ctx)
	left := make(chan error, 1)
	go func() {
		_, err := f.selfStop(ctx, leaver, "p2-leaver", nil)
		left <- err
	}()
	waitUntil(t, "the held floor append", 10*time.Second, func() bool { appends, _ := f.floor.counts(); return appends >= 1 })
	cancel()
	if err := <-left; !errors.Is(err, context.Canceled) {
		t.Fatalf("the leaving caller got %v, want its own cancellation", err)
	}
	waitUntil(t, "the stop's wait to end with its caller", 10*time.Second, func() bool {
		for _, event := range f.recorder.Events() {
			if event.Kind == EventFloorPending && event.Error == "caller cancelled" {
				return true
			}
		}
		return false
	})
	generation, state := f.journal()
	if len(state.Stops) != 1 || state.Stops[0].Confirmation != nil {
		t.Fatalf("journal while the append is held = %+v", state.Stops)
	}
	f.floor.release()
	waitUntil(t, "the confirmation", 10*time.Second, func() bool {
		_, state := f.journal()
		return len(state.Stops) == 1 && state.Stops[0].Confirmation != nil
	})
	if after := f.generation(); after != generation+1 {
		t.Fatalf("confirmation publications = %d, want exactly one", after-generation)
	}
	if f.owner.Fence().Status().Latched {
		t.Fatal("the caller's departure latched admission")
	}
	if status := f.decodeStatus(f.status(stopSecret("p2-leaver"))); status.Status != StatusStopped || !status.Confirmed {
		t.Fatalf("status after the caller left = %+v", status)
	}
	// A status read on a context that has already ended still answers: the
	// stop is durable, so the read is detached from the poll.
	ended, end := context.WithCancel(f.ctx)
	end()
	if status, err := f.owner.StatusBySecret(ended, stopSecret("p2-leaver")); err != nil || !status.Confirmed {
		t.Fatalf("status on an ended context = %+v, %v", status, err)
	}

	// _meta.deadlineMs ends the wait, never the confirmation.
	short := f.token(localKeys, stopUser("p2-deadline"))
	f.floor.hold()
	reply, err := f.selfStop(f.ctx, short, "p2-deadline", map[string]any{"deadlineMs": 1000})
	if err != nil {
		t.Fatal(err)
	}
	pending := reply.stopStatus(t)
	if pending.Status != StatusFloorPending || pending.Confirmed || reply.elapsed >= 3*time.Second {
		t.Fatalf("deadline-bounded stop = %+v after %v, want floor-pending before the 3 s floor wait", pending, reply.elapsed)
	}
	generation = f.generation()
	f.floor.release()
	waitUntil(t, "the deadline stop's confirmation", 10*time.Second, func() bool {
		code, raw := f.status(stopSecret("p2-deadline"))
		var status StopStatus
		return code == http.StatusOK && json.Unmarshal(raw, &status) == nil && status.Confirmed
	})
	if after := f.generation(); after != generation+1 {
		t.Fatalf("confirmation publications = %d, want exactly one", after-generation)
	}
	if f.owner.Fence().Status().Latched {
		t.Fatal("the caller's deadline latched admission")
	}
	if closed, err := f.owner.Close(f.ctx); err != nil || closed.Entries != 2 {
		t.Fatalf("close = %+v, %v", closed, err)
	}
}

// ---- P-8: one sender, bounded waits ----

// TestConcurrentStopsWaitBoundedlyOnOneSender stalls the floor and sends
// concurrent stops and status polls. Every answer is the durable
// floor-pending status within about FloorTimeout, never busy; at most one
// floor append is ever in flight; an unrelated reader is served; after the
// floor recovers every stop is confirmed exactly once.
func TestConcurrentStopsWaitBoundedlyOnOneSender(t *testing.T) {
	const floorTimeout = 500 * time.Millisecond
	const stops = 16
	f := newStopFixture(t, floorTimeout)
	reader := f.token(localKeys, stopUser("p8-reader"))
	tokens := make([]string, stops)
	for i := range tokens {
		tokens[i] = f.token(localKeys, stopUser(fmt.Sprintf("p8-%02d", i)))
	}
	before := f.generation()
	f.floor.hold()
	replies := make([]stopReply, stops)
	errs := make([]error, stops)
	var wg sync.WaitGroup
	for i := range tokens {
		wg.Add(1)
		go func() {
			defer wg.Done()
			replies[i], errs[i] = f.selfStop(f.ctx, tokens[i], fmt.Sprintf("p8-%02d", i), nil)
		}()
		// A short stagger keeps authentication (50 ms budget) out of a burst;
		// every stop still waits on the stalled floor at the same time.
		time.Sleep(5 * time.Millisecond)
	}
	waitUntil(t, "every deny", 30*time.Second, func() bool {
		_, _, denies := effects(f.recorder.Events())
		return denies == stops
	})
	// Status polls of committed stops while the floor stalls.
	polls := make([]int, stops/2)
	pollRaw := make([][]byte, stops/2)
	pollElapsed := make([]time.Duration, stops/2)
	for i := range polls {
		wg.Add(1)
		go func() {
			defer wg.Done()
			started := time.Now()
			polls[i], pollRaw[i] = f.status(stopSecret(fmt.Sprintf("p8-%02d", i)))
			pollElapsed[i] = time.Since(started)
		}()
	}
	f.readable(reader, "unrelated reader while stops wait")
	wg.Wait()
	limit := floorTimeout + 5*time.Second
	for i, reply := range replies {
		if errs[i] != nil {
			t.Fatalf("stop %d: %v", i, errs[i])
		}
		status := reply.stopStatus(t)
		if status.Status != StatusFloorPending || status.Confirmed || reply.elapsed > limit {
			t.Fatalf("stop %d = %+v after %v, want floor-pending within %v", i, status, reply.elapsed, limit)
		}
	}
	for i := range polls {
		status := f.decodeStatus(polls[i], pollRaw[i])
		if status.Status != StatusFloorPending || pollElapsed[i] > limit {
			t.Fatalf("poll %d = %+v after %v", i, status, pollElapsed[i])
		}
	}
	if _, inFlight := f.floor.counts(); inFlight != 1 {
		t.Fatalf("floor appends in flight at once = %d, want the single sender's 1", inFlight)
	}
	committed := f.generation()
	if committed != before+stops {
		t.Fatalf("stop commits = %d, want %d", committed-before, stops)
	}
	f.floor.release()
	// Status polls signal the sender until every stop reads confirmed.
	waitUntil(t, "every confirmation", 30*time.Second, func() bool {
		for i := range tokens {
			code, raw := f.status(stopSecret(fmt.Sprintf("p8-%02d", i)))
			var status StopStatus
			if code != http.StatusOK || json.Unmarshal(raw, &status) != nil || !status.Confirmed {
				return false
			}
		}
		return true
	})
	generation, state := f.journal()
	if generation != committed+stops {
		t.Fatalf("confirmation publications = %d, want exactly %d", generation-committed, stops)
	}
	for i, stop := range state.Stops {
		if stop.Confirmation == nil || stop.Sequence != uint64(i+1) {
			t.Fatalf("stop %d = %+v", i, stop)
		}
	}
	if _, inFlight := f.floor.counts(); inFlight != 1 {
		t.Fatalf("floor appends in flight at once = %d after recovery", inFlight)
	}
	if f.owner.Fence().Status().Latched {
		t.Fatal("admission latched")
	}
	if closed, err := f.owner.Close(f.ctx); err != nil || closed.Entries != stops {
		t.Fatalf("close = %+v, %v", closed, err)
	}
}

// TestCloseDrainsTheFloorSender shows Close waiting on the single sender
// within its own context: a Close whose context ends while the floor stalls
// fails and leaves the term closing with the lifetime open; a retry seals
// the term and ends the owner lifetime, after which no sender starts.
func TestCloseDrainsTheFloorSender(t *testing.T) {
	f := newStopFixture(t, time.Second)
	token := f.token(localKeys, stopUser("close"))
	f.floor.hold()
	reply, err := f.selfStop(f.ctx, token, "close", nil)
	if err != nil {
		t.Fatal(err)
	}
	if status := reply.stopStatus(t); status.Status != StatusFloorPending {
		t.Fatalf("stop while the floor stalls = %+v", status)
	}
	short, cancel := context.WithTimeout(f.ctx, 300*time.Millisecond)
	_, err = f.owner.Close(short)
	cancel()
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("close while the floor stalls: %v, want its own deadline", err)
	}
	if f.owner.life.context().Err() != nil {
		t.Fatal("a failed close ended the owner lifetime")
	}
	f.floor.release()
	closed, err := f.owner.Close(f.ctx)
	if err != nil || closed.Status != authorityfloor.StatusClosed || closed.Entries != 1 {
		t.Fatalf("close retry = %+v, %v", closed, err)
	}
	if f.owner.life.context().Err() == nil {
		t.Fatal("a sealed close left the owner lifetime open")
	}
	f.owner.signalFloor()
	f.owner.sender.mu.Lock()
	running := f.owner.sender.running
	f.owner.sender.mu.Unlock()
	if running {
		t.Fatal("a floor sender started after close")
	}
}
