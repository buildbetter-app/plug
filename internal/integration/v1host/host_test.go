package v1host

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/authz"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/internal/plugins/authnapikey"
	"github.com/buildbetter-app/plugs/internal/server/authn"
	"github.com/buildbetter-app/plugs/internal/server/authzrpc"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// These are SQLite and in-memory tests of the host library. They are not
// acceptance cells, write their evidence under t.TempDir and claim nothing
// about PostgreSQL; the cells in internal/integration/v1vertical run the
// host on both engines.

func TestDefaultPrincipalsAndFacts(t *testing.T) {
	specs := DefaultPrincipals()
	if err := ValidatePrincipals(specs); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		RoleOwner: "user:user:v1-owner", RoleWorker: "agent:agent:v1-worker", RoleReader: "user:user:v1-reader",
		RoleVerifier: "service:service:v1-ci-verifier", RoleOutsider: "agent:agent:v1-outsider",
	}
	if len(specs) != len(want) {
		t.Fatalf("%d default principals, want %d", len(specs), len(want))
	}
	for _, s := range specs {
		if got := s.Principal.Kind + ":" + s.Principal.ID; got != want[s.Role] {
			t.Fatalf("role %s is %s, want %s", s.Role, got, want[s.Role])
		}
		if s.ProjectGrant != (s.Role == RoleOwner) {
			t.Fatalf("role %s project grant %t", s.Role, s.ProjectGrant)
		}
		if err := authn.ValidatePrincipal(s.Principal); err != nil {
			t.Fatalf("role %s: %v", s.Role, err)
		}
	}
	if s := specs[1].Principal.Sponsor; s == nil || s.Kind != "user" || s.ID != "user:v1-owner" {
		t.Fatalf("worker sponsor %+v", s)
	}
	if s := specs[4].Principal.Sponsor; s == nil || s.Kind != "user" || s.ID != "user:v1-outsider" {
		t.Fatalf("outsider sponsor %+v", s)
	}
	// Fresh values on every call: mutating one result never leaks.
	specs[1].Principal.Sponsor.ID = "user:changed"
	if DefaultPrincipals()[1].Principal.Sponsor.ID != "user:v1-owner" {
		t.Fatal("DefaultPrincipals shares state between calls")
	}

	ns := authz.Namespace{StoreID: "store", Incarnation: "incarnation", InstallationID: DefaultInstallationID, Authority: NodeRef(AuthorityID)}
	facts := HostFacts(ns, DefaultProject, DefaultPrincipals())
	if err := facts.Validate(); err != nil {
		t.Fatal(err)
	}
	if len(facts.Projects) != 1 || facts.Projects[0].Name != DefaultProject || facts.Projects[0].Ref.ID != DefaultProject ||
		!facts.Projects[0].Active || facts.Projects[0].InstallationID != DefaultInstallationID {
		t.Fatalf("projects %+v", facts.Projects)
	}
	if len(facts.Grants) != 1 || facts.Grants[0].Subject != (authz.SubjectRef{Kind: "user", ID: "user:v1-owner"}) ||
		facts.Grants[0].Scope.Kind != authz.ProjectScope || facts.Grants[0].Scope.Ref.ID != DefaultProject || facts.Grants[0].Role != "involved" {
		t.Fatalf("grants %+v", facts.Grants)
	}
	if len(facts.Teams) != 0 || len(facts.NodeScopes) != 0 {
		t.Fatalf("unexpected teams or node scopes: %+v", facts)
	}
}

func TestValidatePrincipalsRefusals(t *testing.T) {
	owner := model.PrincipalRef{Kind: "user", ID: "user:a"}
	for name, specs := range map[string][]PrincipalSpec{
		"empty":            nil,
		"invalid role":     {{Role: "Owner", Principal: owner}},
		"duplicate role":   {{Role: "a", Principal: owner}, {Role: "a", Principal: model.PrincipalRef{Kind: "user", ID: "user:b"}}},
		"system principal": {{Role: "a", Principal: model.PrincipalRef{Kind: "system", ID: "system:a"}}},
		"unprefixed id":    {{Role: "a", Principal: model.PrincipalRef{Kind: "user", ID: "a"}}},
		"unsponsored agent": {
			{Role: "a", Principal: model.PrincipalRef{Kind: "agent", ID: "agent:a"}},
		},
		"agent sponsored by agent": {
			{Role: "a", Principal: model.PrincipalRef{Kind: "agent", ID: "agent:a", Sponsor: &model.PrincipalRef{Kind: "agent", ID: "agent:b"}}},
		},
		"duplicate principal": {{Role: "a", Principal: owner}, {Role: "b", Principal: owner}},
		"agent project grant": {
			{Role: "a", Principal: model.PrincipalRef{Kind: "agent", ID: "agent:a", Sponsor: &owner}, ProjectGrant: true},
		},
		"service project grant": {{Role: "a", Principal: model.PrincipalRef{Kind: "service", ID: "service:a"}, ProjectGrant: true}},
	} {
		if err := ValidatePrincipals(specs); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestNormalize(t *testing.T) {
	cfg, err := normalize(HostConfig{})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Project != DefaultProject || cfg.InstallationID != DefaultInstallationID || cfg.SourceRef.ID != DefaultSourceID ||
		len(cfg.Source.Base.Types) == 0 || len(cfg.Principals) != len(DefaultPrincipals()) {
		t.Fatalf("defaults: %+v", cfg)
	}
	if cfg.Ontology != nil || cfg.Issuer != nil {
		t.Fatal("normalize must not fill hooks; they default at use")
	}
	record := ProtectedRecord{Ref: NodeRef("extension/v1"), Kind: "ontology_extension", Body: []byte(`{}`)}
	for name, bad := range map[string]HostConfig{
		"grants without policy":   {Lifecycle: []authzrpc.LifecycleGrant{{Type: "issue"}}},
		"source outside ontology": {SourceRef: NodeRef("policy/v1")},
		"source on a branch":      {SourceRef: model.RefByID("ontology/v1", model.Natural64(3))},
		"invalid project":         {Project: "two words"},
		"bead record":             {Records: []ProtectedRecord{{Ref: NodeRef("v1-bead"), Kind: "bead", Body: []byte(`{}`)}}},
		"empty record body":       {Records: []ProtectedRecord{{Ref: NodeRef("extension/v1"), Kind: "ontology_extension"}}},
		"duplicate record":        {Records: []ProtectedRecord{record, record}},
		"record at the source":    {Records: []ProtectedRecord{{Ref: NodeRef(DefaultSourceID), Kind: "ontology", Body: []byte(`{}`)}}},
		"record at the policy":    {InstallLifecycle: true, Records: []ProtectedRecord{{Ref: NodeRef(LifecyclePolicyID), Kind: "x", Body: []byte(`{}`)}}},
		"invalid principals":      {Principals: []PrincipalSpec{}},
	} {
		if _, err := normalize(bad); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// probeExtension records the binds of one host extension instance.
type probeExtension struct {
	bc    BindContext
	binds atomic.Int32
	store driver.Store
}

func (p *probeExtension) BindHost(_ context.Context, b *authzrpc.HostBinding) error {
	p.binds.Add(1)
	p.store = b.Store
	return nil
}

type helloResult struct {
	AuthMode       string `json:"authMode"`
	Incarnation    string `json:"incarnation"`
	DefaultProject string `json:"defaultProject"`
}

type readyPage struct {
	Items      []json.RawMessage `json:"items"`
	NextCursor string            `json:"nextCursor"`
	AsOf       struct {
		Revision int64 `json:"revision"`
	} `json:"asOf"`
}

func requireEmptyReady(t *testing.T, x Exchange, revision int64) {
	t.Helper()
	RequireOK(t, x)
	var page readyPage
	if err := x.DecodeResult(&page); err != nil {
		t.Fatal(err)
	}
	if len(page.Items) != 0 || page.NextCursor != "" || page.AsOf.Revision != revision {
		t.Fatalf("bead.ready: %d items, cursor %q, revision %d; want an empty page at revision %d", len(page.Items), page.NextCursor, page.AsOf.Revision, revision)
	}
}

func readyCall(ctx context.Context, h *Host, step string, cred *Credential) Exchange {
	return h.Client().Call(ctx, nil, step, cred, "bead.ready", map[string]any{"limit": 10}, Meta{Project: h.Project()})
}

func hostEvents(t *testing.T, rec *Recorder) []map[string]any {
	t.Helper()
	return readJSONLines(t, filepath.Join(rec.Dir(), HostsFile))
}

// TestHostSmokeSQLite is the S3 smoke test: OpenHost with the lifecycle
// policy seeds head 1 with 2 records; server.hello answers over loopback;
// the owner reads an empty ready page; Reopen keeps the comparison digest
// and serves with re-issued keys (the old ones are refused); Rebind keeps
// the keys; the Extensions factory runs once per bind with fresh
// instances; the lease is renewed in the background; and no token reaches
// the recorder files.
func TestHostSmokeSQLite(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	rec := newTestRecorder(t, "host-smoke")
	e := newSQLiteEngine(t)
	owner := DefaultPrincipals()[0].Principal
	var probes []*probeExtension
	cfg := HostConfig{
		InstallLifecycle: true,
		Lifecycle:        []authzrpc.LifecycleGrant{CloseGrant(DefaultProject, owner, "issue", "todo", "done")},
		Extensions: func(_ context.Context, b BindContext) ([]authzrpc.HostExtension, error) {
			p := &probeExtension{bc: b}
			probes = append(probes, p)
			return []authzrpc.HostExtension{p}, nil
		},
	}
	h := OpenHost(t, e, rec, nil, cfg)
	stores := []driver.Store{h.Store()}
	urls := []string{h.URL()}

	// Seeding: one changeset by system:v1-configuration, two protected
	// records (ontology source and lifecycle policy), no receipt.
	d0 := h.Digest(t, "open", "after")
	if d0.Head != 1 || d0.Changesets != 1 || d0.Receipts != 0 || d0.Records != 2 {
		t.Fatalf("seeded store: head %d changesets %d receipts %d records %d; want 1, 1, 0, 2", d0.Head, d0.Changesets, d0.Receipts, d0.Records)
	}
	checkSeedChangeset(t, ctx, h)
	if h.Namespace().StoreID != d0.StoreID || h.Namespace().Incarnation != d0.Incarnation || h.Namespace().InstallationID != DefaultInstallationID {
		t.Fatalf("namespace %+v does not match the store %s/%s", h.Namespace(), d0.StoreID, d0.Incarnation)
	}
	if u := h.URL(); !strings.HasPrefix(u, "http://127.0.0.1:") && !strings.HasPrefix(u, "http://[::1]:") {
		t.Fatalf("host URL %q is not loopback", u)
	}

	// server.hello over the loopback route. The transport admits only
	// authenticated requests once a provider is installed, hello included.
	helloParams := map[string]any{"protocolVersion": "1", "clientVersion": "v1host"}
	anonymous := h.Client().Call(ctx, nil, "hello-anonymous", nil, "server.hello", helloParams, Meta{})
	RequireErrorCode(t, anonymous, http.StatusUnauthorized, "unauthenticated")
	hello := h.Client().Call(ctx, nil, "hello", h.Credential(RoleOwner), "server.hello", helloParams, Meta{})
	RequireOK(t, hello)
	var hr helloResult
	if err := hello.DecodeResult(&hr); err != nil {
		t.Fatal(err)
	}
	if hr.AuthMode != "authenticated" || hr.Incarnation != d0.Incarnation || hr.DefaultProject != DefaultProject {
		t.Fatalf("server.hello: %+v", hr)
	}
	// The owner's ready page is empty at revision 1.
	requireEmptyReady(t, readyCall(ctx, h, "ready-open", h.Credential(RoleOwner)), 1)
	RequireZeroWrite(t, "reads", d0, h.Digest(t, "reads", "after"))

	// Background renewal: the 10 s lease is renewed every LeaseRenewEvery.
	epoch := h.LeaseStatus().Epoch
	deadline := time.Now().Add(3*driver.LeaseRenewEvery + time.Second)
	for h.LeaseStatus().Renewals == 0 && time.Now().Before(deadline) {
		time.Sleep(100 * time.Millisecond)
	}
	if s := h.LeaseStatus(); s.Renewals == 0 || s.RenewError != "" || s.Lost || s.Epoch != epoch {
		t.Fatalf("lease status after %s: %+v", 3*driver.LeaseRenewEvery, s)
	}

	// Cold reopen: no re-seed, the same comparison digest, a new lease and
	// re-issued credentials; the previous keys are refused.
	before := map[string]*Credential{}
	for _, s := range h.Principals() {
		before[s.Role] = h.Credential(s.Role)
	}
	dc := h.Digest(t, "reopen", "before")
	h.Reopen(t)
	stores, urls = append(stores, h.Store()), append(urls, h.URL())
	d1 := h.Digest(t, "reopen", "after")
	RequireZeroWrite(t, "reopen", dc, d1)
	if d1.Digest != d0.Digest || d1.Head != 1 || d1.Records != 2 {
		t.Fatalf("reopen changed the store: %+v", d1)
	}
	if s := h.LeaseStatus(); s.Epoch <= epoch || s.Lost {
		t.Fatalf("reopen lease %+v, previous epoch %d", s, epoch)
	}
	for role, old := range before {
		now := h.Credential(role)
		if now == old || now.SHA256 == old.SHA256 || !samePrincipal(now.Principal, old.Principal) {
			t.Fatalf("role %s was not re-issued for the same principal", role)
		}
	}
	stale := readyCall(ctx, h, "ready-stale-key", before[RoleOwner])
	RequireErrorCode(t, stale, http.StatusUnauthorized, "unauthenticated")
	requireEmptyReady(t, readyCall(ctx, h, "ready-reopen", h.Credential(RoleOwner)), 1)
	RequireZeroWrite(t, "reads after reopen", d1, h.Digest(t, "reads-reopen", "after"))

	// Rebind keeps the store, the lease and the credentials.
	reissued := h.Credential(RoleOwner)
	h.Rebind(t)
	stores, urls = append(stores, h.Store()), append(urls, h.URL())
	if h.Credential(RoleOwner) != reissued || h.Generation() != 2 {
		t.Fatalf("rebind changed the credentials or generation %d", h.Generation())
	}
	requireEmptyReady(t, readyCall(ctx, h, "ready-rebind", reissued), 1)

	// One fresh extension instance per bind, bound exactly once to that
	// bind's store, with a stable cursor key.
	events := []string{EventOpen, EventReopen, EventRebind}
	if len(probes) != len(events) {
		t.Fatalf("the Extensions factory ran %d times for %d binds", len(probes), len(events))
	}
	for i, p := range probes {
		if p.binds.Load() != 1 || p.bc.Event != events[i] || p.bc.Generation != i || p.store != stores[i] || p.bc.Store != stores[i] || p.bc.URL != urls[i] {
			t.Fatalf("bind %d: probe %+v binds=%d", i, p.bc.Event, p.binds.Load())
		}
		if p.bc.Ontology == nil || p.bc.Recorder != rec || string(p.bc.CursorKey) != string(probes[0].bc.CursorKey) || len(p.bc.CursorKey) < 32 {
			t.Fatalf("bind %d: incomplete bind context", i)
		}
		for j := range i {
			if probes[j] == p {
				t.Fatalf("binds %d and %d share an extension instance", j, i)
			}
		}
	}
	if stores[0] == stores[1] || stores[1] != stores[2] {
		t.Fatal("reopen must open a new store handle and rebind must keep it")
	}
	if _, err := h.Watch(); !errors.Is(err, ErrWatchNotMounted) {
		t.Fatalf("Watch without a mount: %v", err)
	}

	// Every issued token (both issuances) is a registered literal secret,
	// sent or not. The API-key pattern rule alone would also redact it, so
	// the check requires the literal rule.
	for role, old := range before {
		for _, c := range []*Credential{old, h.Credential(role)} {
			x := rec.Redactor().Redact([]byte(`{"x":"` + c.token.value + `"}`))
			if !slices.Contains(x.Rules, "literal:credential:"+role) || strings.Contains(string(x.Redacted), c.token.value) {
				t.Fatalf("the %s token is not a registered literal secret (rules %v)", role, x.Rules)
			}
		}
	}

	if err := h.Close(); err != nil {
		t.Fatal(err)
	}
	if h.Store() != nil || h.Lease() != nil || h.Client() != nil || h.URL() != "" {
		t.Fatal("Close left the host open")
	}
	if err := h.Close(); err != nil {
		t.Fatalf("a second Close: %v", err)
	}
	RequireZeroWrite(t, "close", d1, mustDigest(t, ctx, e))

	// hosts.jsonl: open, close, reopen, rebind, close with their
	// generations, one config digest, loopback routes, no secret.
	lines := hostEvents(t, rec)
	want := []struct {
		event string
		gen   float64
	}{{EventOpen, 0}, {EventClose, 0}, {EventReopen, 1}, {EventRebind, 2}, {EventClose, 2}}
	if len(lines) != len(want) {
		t.Fatalf("hosts.jsonl has %d lines, want %d", len(lines), len(want))
	}
	for i, w := range want {
		l := lines[i]
		if l["event"] != w.event || l["generation"] != w.gen || l["config_sha256"] != lines[0]["config_sha256"] ||
			l["store_id"] != d0.StoreID || l["location"] != e.Location || !strings.HasPrefix(l["route"].(string), "POST http://") {
			t.Fatalf("hosts.jsonl line %d: %v", i, l)
		}
	}
	checkBindNotes(t, rec, h)
	summary := rec.ScanSecrets(t)
	// The engine DSNs, the cursor key and 10 tokens (5 roles, issued twice).
	if len(summary.Hits) != 0 || summary.Literals < 13 {
		t.Fatalf("secret scan: %d hits, %d literals", len(summary.Hits), summary.Literals)
	}
	if !slices.Contains(summary.Files, filepath.Join("unit", EngineSQLite, WireFile)) {
		t.Fatalf("the scan did not read wire.jsonl: %v", summary.Files)
	}
}

// checkBindNotes checks notes.jsonl of the smoke host: one host-config
// note, then one host-bind note per bind naming the stored protected
// records, and credential hashes that change at reopen and not at rebind.
func checkBindNotes(t *testing.T, rec *Recorder, h *Host) {
	t.Helper()
	type bind struct {
		Event   string `json:"event"`
		Issued  bool   `json:"credentials_issued"`
		Stored  []seededRecord
		Creds   []map[string]any `json:"credentials"`
		Lease   uint64           `json:"lease_epoch"`
		Head    string           `json:"head"`
		Mounted bool             `json:"watch_mounted"`
	}
	var kinds []string
	var binds []bind
	for _, line := range readJSONLines(t, filepath.Join(rec.Dir(), NotesFile)) {
		kinds = append(kinds, line["kind"].(string))
		if line["kind"] != "host-bind" {
			continue
		}
		raw, err := json.Marshal(line["value"])
		if err != nil {
			t.Fatal(err)
		}
		var b bind
		if err := json.Unmarshal(raw, &b); err != nil {
			t.Fatal(err)
		}
		binds = append(binds, b)
	}
	if !slices.Equal(kinds, []string{"host-config", "host-bind", "host-bind", "host-bind"}) {
		t.Fatalf("notes.jsonl kinds %v", kinds)
	}
	for i, b := range binds {
		var refs []string
		for _, s := range b.Stored {
			refs = append(refs, s.Ref+"@"+s.Revision)
		}
		if !slices.Equal(refs, []string{DefaultSourceID + "@1", LifecyclePolicyID + "@1"}) || b.Head != "1" || b.Mounted || len(b.Creds) != len(h.Principals()) {
			t.Fatalf("host-bind %d: %+v", i, b)
		}
		if b.Issued != (b.Event != EventRebind) {
			t.Fatalf("host-bind %d (%s) issued=%t", i, b.Event, b.Issued)
		}
	}
	if binds[0].Creds[0]["credential_sha256"] == binds[1].Creds[0]["credential_sha256"] ||
		binds[1].Creds[0]["credential_sha256"] != binds[2].Creds[0]["credential_sha256"] ||
		binds[2].Creds[0]["credential_sha256"] != h.Credential(RoleOwner).SHA256 {
		t.Fatal("credential hashes do not follow reopen (re-issued) and rebind (kept)")
	}
	if binds[1].Lease <= binds[0].Lease || binds[2].Lease != binds[1].Lease {
		t.Fatalf("lease epochs %d, %d, %d", binds[0].Lease, binds[1].Lease, binds[2].Lease)
	}
}

// checkSeedChangeset reads the seeding changeset back through the store
// (labelled readback): revision 1 by system:v1-configuration, creating the
// source and the policy, with no idempotency key.
func checkSeedChangeset(t *testing.T, ctx context.Context, h *Host) {
	t.Helper()
	meta, err := h.Store().Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := h.Store().Read(ctx, driver.View{Incarnation: meta.Incarnation})
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	log, err := reader.Changesets(ctx, nil, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(log) != 1 {
		t.Fatalf("%d changesets, want 1", len(log))
	}
	c := log[0]
	var refs []string
	for _, change := range c.Changes {
		refs = append(refs, change.Ref.ID)
	}
	if !samePrincipal(c.Principal, ConfigurationPrincipal()) || c.IdempotencyKey != "" || !slices.Equal(refs, []string{DefaultSourceID, LifecyclePolicyID}) {
		t.Fatalf("seeding changeset: principal %+v key %q changes %v", c.Principal, c.IdempotencyKey, refs)
	}
	rows, err := reader.Get(ctx, []model.Ref{NodeRef(LifecyclePolicyID)})
	if err != nil || len(rows) != 1 || rows[0].Kind != "lifecycle_policy" {
		t.Fatalf("lifecycle policy readback: %v %+v", err, rows)
	}
	var policy authzrpc.LifecyclePolicy
	if err := json.Unmarshal(rows[0].Body, &policy); err != nil {
		t.Fatal(err)
	}
	if policy.Namespace != h.Namespace() || len(policy.Grants) != 1 || policy.Grants[0].Principal.ID != "user:v1-owner" {
		t.Fatalf("lifecycle policy: %+v", policy)
	}
}

// countingProvider counts authentications of a wrapped provider.
type countingProvider struct {
	inner authn.Provider
	calls *atomic.Int32
}

func (p countingProvider) Authenticate(ctx context.Context, token string) (model.PrincipalRef, error) {
	p.calls.Add(1)
	return p.inner.Authenticate(ctx, token)
}

// fakeWatch is a watch transport placeholder for the mount test.
type fakeWatch struct{}

func (fakeWatch) Open(context.Context, WatchRequest) (WatchStream, error) {
	return nil, errors.New("fake watch")
}

// TestHostHooks checks the composition hooks on SQLite: WrapProvider,
// Configure, Compose (with ConnContext and Close), the watch mount and
// WrapHandler (outermost), edits on Rebind and their refusals, and
// ReplaceFacts.
func TestHostHooks(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	rec := newTestRecorder(t, "host-hooks")
	e := newSQLiteEngine(t)
	var authentications, configured, composed, closed, connections, watched, wrapped atomic.Int32
	var order sync.Mutex
	var seen []string
	note := func(s string) {
		order.Lock()
		seen = append(seen, s)
		order.Unlock()
	}
	cfg := HostConfig{
		WrapProvider: func(p authn.Provider) authn.Provider { return countingProvider{inner: p, calls: &authentications} },
		Configure: func(c *authzrpc.Config) error {
			configured.Add(1)
			if !c.Hierarchy || c.DefaultProject != DefaultProject || c.LifecyclePolicy != nil || c.Audit == nil || len(c.CursorKey) < 32 || c.Ontology == nil {
				return errors.New("unexpected stock config")
			}
			return nil
		},
		Compose: func(ctx context.Context, _ BindContext, config authzrpc.Config) (Composed, error) {
			composed.Add(1)
			comp, err := authzrpc.New(ctx, config)
			if err != nil {
				return Composed{}, err
			}
			return Composed{
				Composition: comp,
				ConnContext: func(ctx context.Context, _ net.Conn) context.Context { connections.Add(1); return ctx },
				Close:       func(context.Context) error { closed.Add(1); return nil },
			}, nil
		},
		Watch: func(_ context.Context, b BindContext, comp *authzrpc.Composition, next http.Handler) (WatchTransport, http.Handler, error) {
			if comp == nil || b.URL == "" {
				return nil, nil, errors.New("incomplete watch mount")
			}
			return fakeWatch{}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				watched.Add(1)
				note("watch")
				next.ServeHTTP(w, r)
			}), nil
		},
		WrapHandler: func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				wrapped.Add(1)
				note("wrap")
				next.ServeHTTP(w, r)
			})
		},
	}
	h := OpenHost(t, e, rec, nil, cfg)
	requireEmptyReady(t, readyCall(ctx, h, "ready", h.Credential(RoleOwner)), 1)
	if authentications.Load() == 0 || configured.Load() != 1 || composed.Load() != 1 || connections.Load() == 0 || watched.Load() != 1 || wrapped.Load() != 1 {
		t.Fatalf("hooks: authentications %d configured %d composed %d connections %d watched %d wrapped %d",
			authentications.Load(), configured.Load(), composed.Load(), connections.Load(), watched.Load(), wrapped.Load())
	}
	if !slices.Equal(seen, []string{"wrap", "watch"}) {
		t.Fatalf("handler order %v, want WrapHandler outermost", seen)
	}
	if w, err := h.Watch(); err != nil || w == nil {
		t.Fatalf("Watch: %v", err)
	}

	// Edits of seeding or identity fields are refused and leave the host
	// serving; hook edits apply.
	for name, edit := range map[string]func(*HostConfig){
		"project":    func(c *HostConfig) { c.Project = "v1-other" },
		"lifecycle":  func(c *HostConfig) { c.InstallLifecycle = true },
		"principals": func(c *HostConfig) { c.Principals = c.Principals[:1] },
		"records": func(c *HostConfig) {
			c.Records = append(c.Records, ProtectedRecord{Ref: NodeRef("extension/v1"), Kind: "x", Body: []byte(`{}`)})
		},
		"sponsor replaced": func(c *HostConfig) {
			c.Principals[1].Principal.Sponsor = &model.PrincipalRef{Kind: "user", ID: "user:v1-reader"}
		},
		// In-place mutations of shared values reach only the edited copy.
		"sponsor mutated in place": func(c *HostConfig) { c.Principals[1].Principal.Sponsor.ID = "user:v1-reader" },
		"source mutated in place":  func(c *HostConfig) { c.Source.Base.Types["v1-extra"] = c.Source.Base.Types["issue"] },
	} {
		if err := h.rebind([]func(*HostConfig){edit}); err == nil || !strings.Contains(err.Error(), "never re-seeded") {
			t.Fatalf("edit %s: %v", name, err)
		}
	}
	if h.Generation() != 0 || composed.Load() != 1 {
		t.Fatal("a refused edit rebound the host")
	}
	if h.Principal(RoleWorker).Sponsor.ID != "user:v1-owner" {
		t.Fatal("a refused edit changed the host's principals")
	}
	if _, ok := h.cfg.Source.Base.Types["v1-extra"]; ok {
		t.Fatal("a refused edit changed the host's ontology source")
	}
	requireEmptyReady(t, readyCall(ctx, h, "ready-after-refusals", h.Credential(RoleOwner)), 1)
	watchedBefore, wrappedBefore := watched.Load(), wrapped.Load()
	configBefore := hostEvents(t, rec)[0]["config_sha256"]
	h.Rebind(t, func(c *HostConfig) { c.Watch, c.WrapHandler = nil, nil })
	if closed.Load() != 1 || composed.Load() != 2 {
		t.Fatalf("rebind: closed %d composed %d", closed.Load(), composed.Load())
	}
	if _, err := h.Watch(); !errors.Is(err, ErrWatchNotMounted) {
		t.Fatalf("Watch after the mount was removed: %v", err)
	}
	requireEmptyReady(t, readyCall(ctx, h, "ready-after-edit", h.Credential(RoleOwner)), 1)
	if watched.Load() != watchedBefore || wrapped.Load() != wrappedBefore {
		t.Fatal("the removed handler hooks still served")
	}
	lines := hostEvents(t, rec)
	if last := lines[len(lines)-1]; last["event"] != EventRebind || last["config_sha256"] == configBefore {
		t.Fatalf("the hook edit did not change the recorded config digest: %v", last)
	}

	// ReplaceFacts commits one ACL revision (no receipt, no record); later
	// binds use the replaced facts. A registry rename is refused with no
	// write.
	d0 := h.Digest(t, "facts", "before")
	facts := h.Facts()
	facts.Grants = append(facts.Grants, authz.Grant{
		Subject: authz.SubjectRef{Kind: "user", ID: "user:v1-reader"},
		Scope:   authz.Scope{Kind: authz.ProjectScope, Ref: NodeRef(DefaultProject)}, Role: "involved",
	})
	if err := h.ReplaceFacts(facts); err != nil {
		t.Fatal(err)
	}
	d1 := h.Digest(t, "facts", "after")
	RequireWrite(t, "replace facts", d0, d1, WriteDelta{Head: 1})
	requireEmptyReady(t, readyCall(ctx, h, "ready-after-facts", h.Credential(RoleOwner)), 2)
	renamed := h.Facts()
	renamed.Projects[0].Name = "v1-renamed"
	if err := h.ReplaceFacts(renamed); err == nil {
		t.Fatal("a project rename was accepted")
	}
	RequireZeroWrite(t, "refused facts", d1, h.Digest(t, "facts-refused", "after"))
	h.Rebind(t)
	if got := h.Facts(); len(got.Grants) != 2 {
		t.Fatalf("rebind lost the replaced facts: %+v", got.Grants)
	}
	requireEmptyReady(t, readyCall(ctx, h, "ready-after-facts-rebind", h.Credential(RoleOwner)), 2)
	if err := h.Close(); err != nil {
		t.Fatal(err)
	}
	if closed.Load() != 3 {
		t.Fatalf("Composed.Close ran %d times for 3 binds", closed.Load())
	}
}

// TestHostRefusals checks that a host never re-seeds an existing store,
// refuses an issuer that binds another principal, and fails on a source
// that does not compile; each failure leaves no open store behind.
func TestHostRefusals(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	rec := newTestRecorder(t, "host-refusals")
	e := newSQLiteEngine(t)
	principals := DefaultPrincipals()
	h, err := NewHost(ctx, e, rec, nil, HostConfig{Principals: principals})
	if err != nil {
		t.Fatal(err)
	}
	// The host keeps its own copy of the caller's configuration.
	principals[1].Principal.Sponsor.ID = "user:changed"
	principals[0].Role = "changed"
	if h.Principal(RoleWorker).Sponsor.ID != "user:v1-owner" || h.Principals()[0].Role != RoleOwner {
		t.Fatal("the caller's later changes reached the host")
	}
	h.Principals()[1].Principal.Sponsor.ID = "user:changed"
	if h.Principal(RoleWorker).Sponsor.ID != "user:v1-owner" {
		t.Fatal("Principals returned shared state")
	}
	h.Rebind(t)
	if err := h.Close(); err != nil {
		t.Fatal(err)
	}
	d := mustDigest(t, ctx, e)
	if _, err := NewHost(ctx, e, rec, nil, HostConfig{}); err == nil || !strings.Contains(err.Error(), "fresh store") {
		t.Fatalf("a second NewHost on the same store: %v", err)
	}
	RequireZeroWrite(t, "refused re-seed", d, mustDigest(t, ctx, e))
	// The refused open released its lease and store: a reopen succeeds.
	h.Reopen(t)
	requireEmptyReady(t, readyCall(ctx, h, "ready", h.Credential(RoleOwner)), 1)
	if err := h.Close(); err != nil {
		t.Fatal(err)
	}

	wrong := func(context.Context, BindContext) (Issuer, error) { return mixedIssuer{ring: newRing()}, nil }
	if _, err := NewHost(ctx, newSQLiteEngine(t), rec, nil, HostConfig{Issuer: wrong}); err == nil || !strings.Contains(err.Error(), "another role or principal") {
		t.Fatalf("an issuer binding another principal: %v", err)
	}
	// An issuer without a provider needs a Compose that installs the
	// authentication; the stock composition refuses it before serving.
	providerless := func(context.Context, BindContext) (Issuer, error) {
		return providerlessIssuer{slot: &composedRing{}}, nil
	}
	if _, err := NewHost(ctx, newSQLiteEngine(t), rec, nil, HostConfig{Issuer: providerless}); err == nil || !strings.Contains(err.Error(), "no authentication provider") {
		t.Fatalf("an issuer without a provider and no Compose: %v", err)
	}
	broken := HostConfig{Ontology: func(context.Context, OntologyInput) (*service.Ontology, error) { return nil, errors.New("refused") }}
	if _, err := NewHost(ctx, newSQLiteEngine(t), rec, nil, broken); err == nil || !strings.Contains(err.Error(), "refused") {
		t.Fatalf("a failing Ontology hook: %v", err)
	}
	if _, err := NewHost(ctx, e, nil, nil, HostConfig{}); err == nil {
		t.Fatal("a host without a recorder")
	}
}

// mixedIssuer has a real provider and issues every credential for the owner
// principal, so the host's issuance check is what refuses it.
type mixedIssuer struct{ ring *authnapikey.Provider }

func (i mixedIssuer) Provider() authn.Provider { return i.ring }

func (mixedIssuer) Issue(_ context.Context, spec PrincipalSpec, _ time.Time) (*Credential, error) {
	return NewCredential(spec.Role, model.PrincipalRef{Kind: "user", ID: "user:v1-owner"}, fakeToken(len(spec.Role)))
}

func newRing() *authnapikey.Provider {
	return authnapikey.New(authnapikey.Config{AuthorizationInstalled: func() bool { return true }})
}

// composedRing is the provider a composer builds inside Compose, shared with
// the issuer that issues from it afterwards. It has the shape of the
// presence composition, whose binding-aware provider resolves the principal
// registry its constructor creates.
type composedRing struct {
	mu   sync.Mutex
	ring *authnapikey.Provider
}

func (s *composedRing) get() *authnapikey.Provider {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ring
}

func (s *composedRing) set(ring *authnapikey.Provider) {
	s.mu.Lock()
	s.ring = ring
	s.mu.Unlock()
}

// providerlessIssuer has no provider of its own: it issues from the ring its
// composer built and refuses to issue when none exists yet.
type providerlessIssuer struct {
	slot  *composedRing
	event func(string)
}

func (providerlessIssuer) Provider() authn.Provider { return nil }

func (i providerlessIssuer) Issue(_ context.Context, spec PrincipalSpec, expiresAt time.Time) (*Credential, error) {
	ring := i.slot.get()
	if ring == nil {
		return nil, errors.New("asked to issue before Compose built the provider")
	}
	if i.event != nil {
		i.event("issue:" + spec.Role)
	}
	issued, err := ring.Issue(spec.Principal, expiresAt)
	if err != nil {
		return nil, err
	}
	return NewCredential(spec.Role, spec.Principal, issued.Token)
}

// TestHostComposerOwnsAuthentication covers the seam of a composer that
// builds the authentication itself, as the presence and fence composition
// does: the issuer has no provider, Compose receives a nil config.Provider
// and installs its own, and the host issues the credentials after Compose,
// from what Compose built, before anything is served. Reopen issues again
// after the new Compose; Rebind issues nothing and keeps the credentials.
func TestHostComposerOwnsAuthentication(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	rec := newTestRecorder(t, "host-composer-authn")
	var mu sync.Mutex
	var events []string
	event := func(s string) {
		mu.Lock()
		events = append(events, s)
		mu.Unlock()
	}
	take := func() []string {
		mu.Lock()
		defer mu.Unlock()
		out := events
		events = nil
		return out
	}
	slot := &composedRing{}
	var wrapped atomic.Int32
	cfg := HostConfig{
		Issuer: func(_ context.Context, b BindContext) (Issuer, error) {
			event("issuer:" + b.Event)
			return providerlessIssuer{slot: slot, event: event}, nil
		},
		WrapProvider: func(p authn.Provider) authn.Provider { wrapped.Add(1); return p },
		Configure: func(c *authzrpc.Config) error {
			event("configure")
			if c.Provider != nil {
				return errors.New("an issuer without a provider reached the config with one")
			}
			return nil
		},
		Compose: func(ctx context.Context, b BindContext, c authzrpc.Config) (Composed, error) {
			event("compose:" + b.Event)
			// A new store handle gets a new ring; a rebind keeps the ring,
			// as a store-backed registry keeps its credentials.
			ring := slot.get()
			if b.Event != EventRebind || ring == nil {
				ring = newRing()
			}
			c.Provider = ring
			comp, err := authzrpc.New(ctx, c)
			if err != nil {
				return Composed{}, err
			}
			slot.set(ring)
			return Composed{Composition: comp, Close: func(context.Context) error { event("close"); return nil }}, nil
		},
	}
	issued := func() []string {
		var out []string
		for _, spec := range DefaultPrincipals() {
			out = append(out, "issue:"+spec.Role)
		}
		return out
	}
	h := OpenHost(t, newSQLiteEngine(t), rec, nil, cfg)
	if got, want := take(), append([]string{"issuer:" + EventOpen, "configure", "compose:" + EventOpen}, issued()...); !slices.Equal(got, want) {
		t.Fatalf("open order %v, want %v", got, want)
	}
	if wrapped.Load() != 0 {
		t.Fatal("WrapProvider was applied to an issuer without a provider")
	}
	requireEmptyReady(t, readyCall(ctx, h, "ready", h.Credential(RoleOwner)), 1)
	for _, spec := range DefaultPrincipals() {
		c := h.Credential(spec.Role)
		x := rec.Redactor().Redact([]byte(`{"x":"` + c.token.value + `"}`))
		if !slices.Contains(x.Rules, "literal:credential:"+spec.Role) {
			t.Fatalf("the %s token is not a registered literal secret (rules %v)", spec.Role, x.Rules)
		}
	}

	old := h.Credential(RoleOwner)
	h.Reopen(t)
	if got, want := take(), append([]string{"close", "issuer:" + EventReopen, "configure", "compose:" + EventReopen}, issued()...); !slices.Equal(got, want) {
		t.Fatalf("reopen order %v, want %v", got, want)
	}
	RequireErrorCode(t, readyCall(ctx, h, "ready-stale", old), http.StatusUnauthorized, "unauthenticated")
	requireEmptyReady(t, readyCall(ctx, h, "ready-reopened", h.Credential(RoleOwner)), 1)

	kept := h.Credential(RoleOwner)
	h.Rebind(t)
	if got, want := take(), []string{"close", "configure", "compose:" + EventRebind}; !slices.Equal(got, want) {
		t.Fatalf("rebind order %v, want %v", got, want)
	}
	if h.Credential(RoleOwner) != kept {
		t.Fatal("Rebind replaced the credentials")
	}
	requireEmptyReady(t, readyCall(ctx, h, "ready-rebound", kept), 1)
	if wrapped.Load() != 0 {
		t.Fatal("WrapProvider was applied to an issuer without a provider")
	}
}

// TestHostInCell runs a host inside a recorder cell, the way the V1 cells
// do: OpenHost on the cell's test, requests in steps. The cell passes with
// its exchanges counted, and the host closes when the cell ends.
func TestHostInCell(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	rec := newTestRecorder(t, "host-cell")
	e := newSQLiteEngine(t)
	var h *Host
	passed := rec.Cell("host-cell", "POST /rpc/v1 stock fixed host (loopback)", func(t *testing.T, c *Cell) {
		h = OpenHost(t, e, rec, c, HostConfig{})
		c.Declare("ready", "digest")
		var before StoreDigest
		c.Step("ready", func(t *testing.T) {
			before = h.Digest(t, "ready", "before")
			x := h.Client().Call(ctx, c, "ready", h.Credential(RoleOwner), "bead.ready", map[string]any{"limit": 10}, Meta{Project: DefaultProject})
			requireEmptyReady(t, x, 1)
		})
		c.Step("digest", func(t *testing.T) {
			RequireZeroWrite(t, "ready", before, h.Digest(t, "digest", "after"))
		})
	})
	if !passed {
		t.Fatal("the host cell did not pass")
	}
	if h.Store() != nil {
		t.Fatal("the host outlived its cell")
	}
	status, _, _ := rec.Status("host-cell")
	if status != StatusPass {
		t.Fatalf("cell status %s", status)
	}
	lines := hostEvents(t, rec)
	if len(lines) != 2 || lines[0]["cell"] != "host-cell" || lines[1]["event"] != EventClose || lines[1]["cell"] != "host-cell" {
		t.Fatalf("hosts.jsonl: %v", lines)
	}
}

// fakeLease is an in-memory lease for the renewal loop.
type fakeLease struct {
	mu     sync.Mutex
	renews int
	fail   error
	lost   chan struct{}
}

func (f *fakeLease) Epoch() uint64 { return 7 }

func (f *fakeLease) Renew(context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.renews++
	return f.fail
}

func (f *fakeLease) Lost() <-chan struct{}         { return f.lost }
func (f *fakeLease) Release(context.Context) error { return nil }

func (f *fakeLease) setFail(err error) {
	f.mu.Lock()
	f.fail = err
	f.mu.Unlock()
}

func TestRenewalLoop(t *testing.T) {
	lease := &fakeLease{lost: make(chan struct{})}
	r := startRenewalEvery(lease, func(err error) error { return err }, 2*time.Millisecond)
	waitFor := func(what string, ok func() bool) {
		t.Helper()
		deadline := time.Now().Add(10 * time.Second)
		for !ok() {
			if time.Now().After(deadline) {
				t.Fatalf("timed out waiting for %s", what)
			}
			time.Sleep(time.Millisecond)
		}
	}
	waitFor("three renewals", func() bool { n, _ := r.status(); return n >= 3 })
	first, second := errors.New("first renewal failure"), errors.New("second renewal failure")
	lease.setFail(first)
	waitFor("a renewal error", func() bool { _, e := r.status(); return e != "" })
	lease.setFail(second)
	n, _ := r.status()
	waitFor("more renewals", func() bool { m, _ := r.status(); return m > n+2 })
	if _, e := r.status(); e != first.Error() {
		t.Fatalf("renewal error %q, want the first one", e)
	}
	close(lease.lost)
	select {
	case <-r.done:
	case <-time.After(10 * time.Second):
		t.Fatal("the renewal loop kept running after the lease was lost")
	}
	r.halt()
	r.halt()
}
