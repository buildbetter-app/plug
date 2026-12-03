package v1vertical_test

// The brief 80 fixture: the production v1compose Profile I full host
// (v1compose.New: fixed CP7 with the explicit V1 permits, presence step-up,
// the fence owner with release, stop, watch and the commit gates, and the
// digest-pinned V1 edition-2 layer) composed inside the v1host harness
// through HostConfig.Compose. Every credential is issued by the real
// principalauthn issuers (people_idp, build_issuer) on the protected
// principal registry the composition built; every human is enrolled with
// the virtual authenticator through the operator route; the authority
// floor registry is a separate process (vc_floor_test.go).

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/authz"
	"github.com/buildbetter-app/plugs/internal/core/gateattest"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology/edition2"
	"github.com/buildbetter-app/plugs/internal/core/presence"
	"github.com/buildbetter-app/plugs/internal/core/principal"
	"github.com/buildbetter-app/plugs/internal/core/publication"
	"github.com/buildbetter-app/plugs/internal/integration/v1host"
	"github.com/buildbetter-app/plugs/internal/integration/v1presence/virtualauthn"
	"github.com/buildbetter-app/plugs/internal/plugins/authnapikey"
	"github.com/buildbetter-app/plugs/internal/plugins/authzpermits"
	"github.com/buildbetter-app/plugs/internal/server/authn"
	"github.com/buildbetter-app/plugs/internal/server/authzrpc"
	"github.com/buildbetter-app/plugs/internal/server/owner"
	"github.com/buildbetter-app/plugs/internal/server/principalauthn"
	"github.com/buildbetter-app/plugs/internal/server/v1compose"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// Fixture constants. The installation must be "production": every
// deploy_review statement admits that installation only.
const (
	vcInstallation = gateattest.InstallationProduction
	vcProject      = "v1-project"
	vcOwnerID      = "v1-vertical-owner"
	vcAudience     = "plug:v1-vertical"
	vcRPID         = "plug.test"
	vcOrigin       = "https://confirm.plug.test"
	vcTeam         = gateattest.ReleaseTeamID
)

// vcAttestComposer composes the gate.attest extension and the obligation
// hook (v1compose.V1.Attest) for one bind from the bind's final
// authzrpc.Config (the attest Authority adapter needs its Facts and Caller).
// It is nil until the attest adapters (internal/server/v1attestcompose,
// brief 70) merge; a merge-time file sets it in init() and adds its BUILD
// dependency. While it is nil, every cell that needs gate.attest is NOT_RUN
// with vcAttestMissing. No port is stubbed.
var vcAttestComposer func(config authzrpc.Config) v1compose.Attestation

// vcAttestMissing is the NOT_RUN reason of the cells that need gate.attest.
const vcAttestMissing = "attest adapters not yet merged"

// Roles of the fixture's principals (v1host.PrincipalSpec.Role).
const (
	vcRoleAuthor    = "author"
	vcRoleReviewer  = "reviewer"
	vcRoleReviewer2 = "reviewer2"
	vcRoleCI        = "ci"
	vcRoleAgent     = "agent"
)

func vcRoles() []string {
	return []string{vcRoleAuthor, vcRoleReviewer, vcRoleReviewer2, vcRoleCI, vcRoleAgent}
}

func vcUser(node string) model.PrincipalRef {
	return model.PrincipalRef{Kind: "user", ID: "user:" + node}
}

// vcPrincipals are the host's callers (brief 80, "Fixture per cell"). The
// principal of registry node "<node>" of kind k is {k, "k:<node>"}, the
// actor the binding-aware provider derives. The author holds the involved
// grant, so CP7 admits the author-sponsored agent's creates and claims.
func vcPrincipals() []v1host.PrincipalSpec {
	author := vcUser("v1-author")
	return []v1host.PrincipalSpec{
		{Role: vcRoleAuthor, Principal: author, ProjectGrant: true},
		{Role: vcRoleReviewer, Principal: vcUser("v1-reviewer")},
		{Role: vcRoleReviewer2, Principal: vcUser("v1-reviewer2")},
		{Role: vcRoleCI, Principal: model.PrincipalRef{Kind: "service", ID: "service:v1-ci"}},
		{Role: vcRoleAgent, Principal: model.PrincipalRef{Kind: "agent", ID: "agent:v1-agent", Sponsor: &author}},
	}
}

// vcPermits are the explicit V1 permits: the ordinary leaf's set
// (authzrpc.V1OrdinaryPermits: create brief, release and review and the
// publish and deploy transitions for the author; attest approve as
// people_idp for the reviewer; attest ci_pass and ci_fail as build_issuer
// for CI), plus attest approve as people_idp for the second reviewer and
// the author. Brief 80 grants approve to people_idp humans on review in
// v1-project; the author's tuple lets its self-approval reach the policy's
// exclusion (guarded_subject_author) instead of an authorization refusal.
// Every tuple is exact: principal, action, type, project, statement and
// issuer.
func vcPermits(project model.Ref) []authzpermits.Tuple {
	author := authzpermits.Principal{Kind: "user", ID: "user:v1-author"}
	tuples := authzrpc.V1OrdinaryPermits(authzrpc.V1OrdinaryPrincipals{
		Project:  project,
		Author:   author,
		Approver: authzpermits.Principal{Kind: "user", ID: "user:v1-reviewer"},
		CI:       authzpermits.Principal{Kind: "service", ID: "service:v1-ci"},
	})
	approve := func(p authzpermits.Principal) authzpermits.Tuple {
		return authzpermits.Tuple{Principal: p, Action: authz.Attest, Type: edition2.V1ReviewType, Project: project,
			Statement: edition2.V1ApproveStatement, Issuer: edition2.V1HumanIssuer}
	}
	return append(tuples, approve(authzpermits.Principal{Kind: "user", ID: "user:v1-reviewer2"}), approve(author))
}

// vcIdentity is one registry principal of the fixture. token is the bearer
// secret: it leaves the fixture only inside a v1host.Credential and as a
// non-secret stop key digest.
type vcIdentity struct {
	role     string
	issuer   *principalauthn.Issuer
	subject  string
	kind     principal.Kind
	node     model.Ref
	nodeType string
	fields   map[string]string
	memberOf []model.Ref
	sponsor  *model.PrincipalRef
	enroll   bool

	token         string
	credential    principal.Credential
	authenticator *virtualauthn.Authenticator
}

// vcClock is the fixture clock of the issuers and, with vcOptions.HostClock,
// of the registry, presence, provider and owner journal
// (v1compose.Config.Now). Its offset stays zero unless a cell advances it.
type vcClock struct {
	mu     sync.Mutex
	offset time.Duration
}

func (c *vcClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return time.Now().UTC().Add(c.offset)
}

func (c *vcClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.offset += d
}

// vcAdmission routes the owner's AfterAdmission hook to the callback a cell
// installs (nil: none).
type vcAdmission struct {
	mu sync.Mutex
	fn func(ctx context.Context, keys []publication.Key, methods []string)
}

func (a *vcAdmission) set(fn func(ctx context.Context, keys []publication.Key, methods []string)) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.fn = fn
}

func (a *vcAdmission) call(ctx context.Context, keys []publication.Key, methods []string) {
	a.mu.Lock()
	fn := a.fn
	a.mu.Unlock()
	if fn != nil {
		fn(ctx, keys, methods)
	}
}

// vcFrameHooks routes the fence's Staged and Admitted release hooks to the
// callbacks a cell installs (nil: none).
type vcFrameHooks struct {
	mu               sync.Mutex
	staged, admitted func(context.Context, publication.FrameInfo)
}

func (f *vcFrameHooks) set(staged, admitted func(context.Context, publication.FrameInfo)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.staged, f.admitted = staged, admitted
}

func (f *vcFrameHooks) hooks() publication.Hooks {
	return publication.Hooks{
		Staged: func(ctx context.Context, info publication.FrameInfo) {
			f.mu.Lock()
			fn := f.staged
			f.mu.Unlock()
			if fn != nil {
				fn(ctx, info)
			}
		},
		Admitted: func(ctx context.Context, info publication.FrameInfo) {
			f.mu.Lock()
			fn := f.admitted
			f.mu.Unlock()
			if fn != nil {
				fn(ctx, info)
			}
		},
	}
}

// vcOptions tune one fixture. The zero value is the brief 80 host without
// a gate.attest route (the ordinary leaf's refusing obligation hook).
type vcOptions struct {
	// Attest composes gate.attest and the obligation hook through
	// vcAttestComposer (the attest adapters). A cell that sets it runs only
	// when the composer exists.
	Attest bool
	// CountStore wraps the store the full host uses (never the harness's
	// own seeding, lease or digests) with vcCountingStore, which reports
	// every store-level call to the fixture trace.
	CountStore bool
	// HostClock passes the fixture clock as v1compose.Config.Now (registry,
	// provider, presence, owner journal and AttestParts.Now). Off, those use
	// time.Now; the issuers always use the fixture clock.
	HostClock bool
	// WrapStore, when set, wraps the store the full host uses on every bind,
	// outside the counting store (for example a cell's wrapper that holds one
	// request's write transaction at its opening). The harness's own seeding,
	// lease and digests stay on the raw store.
	WrapStore func(driver.Store, publication.Tracer) driver.Store
}

// vcFullHost is one cell's full host on one engine location.
type vcFullHost struct {
	opts vcOptions

	clock     *vcClock
	people    *principalauthn.Issuer
	build     *principalauthn.Issuer
	operator  *virtualauthn.Operator
	floor     *vcFloor
	trace     *publication.Recorder
	admission *vcAdmission
	frames    *vcFrameHooks

	mu      sync.Mutex
	app     *v1compose.Host
	ids     map[string]*vcIdentity
	reissue bool
	binds   int

	// Host is the v1host harness host: URL, Client, Credential(role),
	// Digest, Reopen, Rebind, Close, Store and OpenWatch.
	Host *v1host.Host
}

// openVCFullHost builds the brief 80 fixture on e for cell c: the floor
// registry process, both issuers, the operator, and a v1host.Host whose
// Compose is the v1compose Profile I host with the owner term open. The
// host and the floor live until the cell ends (the floor's cleanup runs
// after the host's close, which closes the owner term against it).
func openVCFullHost(ctx context.Context, t *testing.T, c *v1host.Cell, rec *v1host.Recorder, e v1host.Engine, opts vcOptions) (*vcFullHost, session) {
	t.Helper()
	cellT := c.T()
	fx := &vcFullHost{opts: opts, clock: &vcClock{}, trace: &publication.Recorder{},
		admission: &vcAdmission{}, frames: &vcFrameHooks{}, ids: map[string]*vcIdentity{}}
	fx.people = vcNewIssuer(t, gateattest.IssuerPeople, map[principal.Kind]string{principal.KindUser: gateattest.PrincipalTypeHuman, principal.KindAgent: "agent"}, fx.clock)
	fx.build = vcNewIssuer(t, gateattest.IssuerBuild, map[principal.Kind]string{principal.KindService: gateattest.PrincipalTypeCIVerifier}, fx.clock)
	var err error
	if fx.operator, err = virtualauthn.NewOperator(); err != nil {
		t.Fatal(err)
	}
	fx.floor = startFloor(cellT, rec, vcInstallation)
	for _, id := range fx.plan() {
		fx.ids[id.role] = id
	}
	source, err := v1compose.V1OntologySource()
	if err != nil {
		t.Fatal(err)
	}
	h, err := v1host.NewHost(ctx, e, rec, c, v1host.HostConfig{
		Project:        vcProject,
		InstallationID: vcInstallation,
		Source:         source, // seeded at the source ref; v1compose.New verifies it is exactly the V1 projection
		Principals:     vcPrincipals(),
		MountViews:     true, // view.run type summary for the Q6 grouped count
		Issuer:         fx.issuerFactory,
		Compose:        fx.compose,
		Watch:          fx.watchMount,
	})
	if err != nil {
		t.Fatalf("open the full host on %s: %v", e, err)
	}
	cellT.Cleanup(func() {
		if err := h.Close(); err != nil {
			cellT.Errorf("close the full host on %s: %v", e, err)
		}
	})
	fx.Host = h
	return fx, session{ctx: ctx, c: c, h: h}
}

func vcNewIssuer(t *testing.T, name string, kinds map[principal.Kind]string, c *vcClock) *principalauthn.Issuer {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := principalauthn.NewIssuer(principalauthn.IssuerConfig{
		Name: name, Audience: vcAudience, Kinds: kinds, Now: c.now, SigningKey: key,
		Ring:       authnapikey.New(authnapikey.Config{AuthorizationInstalled: func() bool { return true }, Now: c.now}),
		MaxCeiling: principal.Ceiling{Actions: []string{"read", "attest", "write"}, Resources: []string{"*"}, Scopes: []string{"*"}, Delegation: []string{}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return issuer
}

// plan is the protected registry of the fixture: three current humans
// (people_idp, enrolled), the CI verifier in the release team
// (build_issuer) and the author-sponsored agent (people_idp).
func (fx *vcFullHost) plan() []*vcIdentity {
	current := func() map[string]string {
		return map[string]string{gateattest.FieldEmployment: gateattest.EmploymentCurrent}
	}
	sponsor := vcUser("v1-author")
	human := func(role, node string) *vcIdentity {
		return &vcIdentity{role: role, issuer: fx.people, subject: node + "@people", kind: principal.KindUser,
			node: v1host.NodeRef(node), nodeType: gateattest.PrincipalTypeHuman, fields: current(), enroll: true}
	}
	return []*vcIdentity{
		human(vcRoleAuthor, "v1-author"),
		human(vcRoleReviewer, "v1-reviewer"),
		human(vcRoleReviewer2, "v1-reviewer2"),
		{role: vcRoleCI, issuer: fx.build, subject: "v1-ci", kind: principal.KindService, node: v1host.NodeRef("v1-ci"),
			nodeType: gateattest.PrincipalTypeCIVerifier, memberOf: []model.Ref{v1host.NodeRef(vcTeam)}},
		{role: vcRoleAgent, issuer: fx.people, subject: "v1-agent", kind: principal.KindAgent, node: v1host.NodeRef("v1-agent"),
			nodeType: "agent", sponsor: &sponsor},
	}
}

// compose is HostConfig.Compose: the production v1compose.New (Profile I)
// on the bind's store and lease, the owner term opened, and (at open only)
// the protected registry installed. v1host serves the owner's public
// handler (the release fence) on its loopback listener.
func (fx *vcFullHost) compose(ctx context.Context, bc v1host.BindContext, config authzrpc.Config) (_ v1host.Composed, err error) {
	// v1host installs its own catalog and audit; with V1 the builder refuses
	// them and installs the digest-pinned V1 layer itself.
	config.Ontology, config.Audit, config.HistoricalOntology, config.LifecyclePolicy = nil, nil, nil, nil
	if fx.opts.CountStore {
		full, ok := config.Store.(vcFullStore)
		if !ok {
			return v1host.Composed{}, fmt.Errorf("store %T lacks the shared driver surface", config.Store)
		}
		config.Store = &vcCountingStore{vcFullStore: full, tracer: fx.trace}
	}
	if fx.opts.WrapStore != nil {
		config.Store = fx.opts.WrapStore(config.Store, fx.trace)
	}
	var attest v1compose.Attestation
	if fx.opts.Attest {
		if vcAttestComposer == nil {
			return v1host.Composed{}, errors.New("v1vertical: gate.attest requested but " + vcAttestMissing)
		}
		attest = vcAttestComposer(config)
	}
	floor, err := fx.floor.client(fx.trace)
	if err != nil {
		return v1host.Composed{}, err
	}
	var now func() time.Time
	if fx.opts.HostClock {
		now = fx.clock.now
	}
	app, err := v1compose.New(ctx, v1compose.Config{
		Host: config,
		V1: &v1compose.V1{Profile: v1compose.ProfileI, OntologyRef: bc.SourceRef,
			Permits: vcPermits(v1host.NodeRef(bc.Project)), Attest: attest},
		Installation: vcInstallation, Owner: vcOwnerID,
		Floor: floor, Verifier: fx.floor.verifier(),
		Issuers:      []*principalauthn.Issuer{fx.people, fx.build},
		RelyingParty: presence.RelyingParty{ID: vcRPID, Origins: []string{vcOrigin}, Timeout: presence.MaxLifetime},
		Operators:    fx.operator.Trust(),
		Methods:      []string{gateattest.Method}, HumanTypes: []string{gateattest.PrincipalTypeHuman},
		Now:          now,
		Tracer:       fx.trace,
		Fence:        publication.Config{Hooks: fx.frames.hooks()},
		Hooks:        owner.Hooks{AfterAdmission: fx.admission.call},
		FloorTimeout: 5 * time.Second,
	})
	if err != nil {
		return v1host.Composed{}, err
	}
	term, err := app.Start(ctx)
	if err != nil {
		return v1host.Composed{}, err
	}
	defer func() {
		if err != nil {
			closeCtx, cancel := context.WithTimeout(context.Background(), time.Minute)
			_, _ = app.Close(closeCtx)
			cancel()
		}
	}()
	if bc.Event == v1host.EventOpen {
		installCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
		err := fx.install(installCtx, app)
		cancel()
		if err != nil {
			return v1host.Composed{}, err
		}
	}
	fx.mu.Lock()
	fx.app = app
	fx.binds++
	fx.mu.Unlock()
	bc.Recorder.RecordNote(bc.Cell, "v1-fullhost-bind", map[string]any{
		"event": bc.Event, "generation": bc.Generation, "profile": app.Profile(), "layerDigest": app.Layer().Layer.Digest,
		"term": term.Term, "installation": vcInstallation, "floorRegistry": fx.floor.id, "attest": attest != nil,
		"floorProcess":  map[string]any{"pid": fx.floor.cmd.Process.Pid, "testPid": os.Getpid(), "listen": fx.floor.addr},
		"countingStore": fx.opts.CountStore, "hostClock": fx.opts.HostClock,
	})
	return v1host.Composed{
		Composition: app.Owner().Composition(),
		Handler:     app.Handler(), // the owner's release fence; never Composition.Handler
		ConnContext: app.Owner().ConnContext,
		Close: func(ctx context.Context) error {
			_, err := app.Close(ctx)
			return err
		},
	}, nil
}

// install writes the protected registry through the trusted host
// operations (each a fenced protected commit, so only after Start) and
// enrolls each human's virtual authenticator through the operator route. It
// runs once: the registry and the enrollments are durable across Reopen
// and Rebind, and Bind refuses an already bound target.
func (fx *vcFullHost) install(ctx context.Context, app *v1compose.Host) error {
	registry := app.Registry()
	for _, issuer := range []*principalauthn.Issuer{fx.people, fx.build} {
		if _, err := registry.PutIssuer(ctx, issuer.Entry()); err != nil {
			return fmt.Errorf("put issuer %s: %w", issuer.Name(), err)
		}
	}
	for _, role := range vcRoles() {
		id := fx.ids[role]
		node := principal.Node{Ref: id.node, Type: id.nodeType, Status: principal.StatusActive, Fields: id.fields, MemberOf: id.memberOf}
		if _, err := registry.PutNode(ctx, node); err != nil {
			return fmt.Errorf("put node %s: %w", role, err)
		}
		if _, err := registry.Bind(ctx, id.issuer.Name(), id.subject, id.kind, id.node); err != nil {
			return fmt.Errorf("bind %s: %w", role, err)
		}
	}
	for _, role := range vcRoles() {
		id := fx.ids[role]
		if !id.enroll {
			continue
		}
		a, err := virtualauthn.New(vcRPID, vcOrigin)
		if err != nil {
			return err
		}
		canonical, signature, err := fx.operator.Enroll(a, vcInstallation, vcRPID, id.node, fx.clock.now())
		if err != nil {
			return err
		}
		if _, err := app.Presence().Enroll(ctx, canonical, signature); err != nil {
			return fmt.Errorf("enroll %s: %w", role, err)
		}
		fx.mu.Lock()
		id.authenticator = a
		fx.mu.Unlock()
	}
	return nil
}

// issuerFactory is HostConfig.Issuer. Its issuer has no provider (the
// builder composes the binding-aware provider) and issues through the real
// principalauthn issuers on the registry Compose built.
func (fx *vcFullHost) issuerFactory(_ context.Context, bc v1host.BindContext) (v1host.Issuer, error) {
	return &vcIssuer{fx: fx, event: bc.Event}, nil
}

type vcIssuer struct {
	fx    *vcFullHost
	event string
}

func (i *vcIssuer) Provider() authn.Provider { return nil }

// Issue issues spec's credential through its real issuer. On a cold
// reopen it keeps the open credential unless ReissueOnReopen is set: the
// issuer rings and the durable registry survive, so the credential still
// authenticates and the replaying actor's credential stays identical.
func (i *vcIssuer) Issue(ctx context.Context, spec v1host.PrincipalSpec, _ time.Time) (*v1host.Credential, error) {
	fx := i.fx
	fx.mu.Lock()
	id, app, reissue := fx.ids[spec.Role], fx.app, fx.reissue
	token := ""
	if id != nil {
		token = id.token
	}
	fx.mu.Unlock()
	if id == nil || app == nil {
		return nil, fmt.Errorf("no registry identity or composition for role %s", spec.Role)
	}
	if i.event != v1host.EventOpen && token != "" && !reissue {
		return v1host.NewCredential(spec.Role, spec.Principal, token)
	}
	issued, err := id.issuer.Issue(ctx, app.Registry(), principalauthn.IssueRequest{
		Subject: id.subject, Kind: id.kind, Principal: id.node, Sponsor: id.sponsor,
		ExpiresAt: fx.clock.now().Add(v1host.CredentialLifetime),
	})
	if err != nil {
		return nil, fmt.Errorf("issue %s: %w", spec.Role, err)
	}
	if err := vcIssuedActor(spec.Principal, issued.Credential); err != nil {
		return nil, fmt.Errorf("issue %s: %w", spec.Role, err)
	}
	fx.mu.Lock()
	id.token, id.credential = issued.Token, issued.Credential
	fx.mu.Unlock()
	return v1host.NewCredential(spec.Role, spec.Principal, issued.Token)
}

// vcIssuedActor requires that the real issuer bound the actor the host
// expects for the role, sponsor included, so the harness's role and
// principal labels describe the credential the server will authenticate.
func vcIssuedActor(want model.PrincipalRef, credential principal.Credential) error {
	got := credential.Actor
	if got.Sponsor == nil && credential.Sponsor != nil {
		got.Sponsor = credential.Sponsor
	}
	if !samePrincipal(got, want) {
		return fmt.Errorf("the issuer bound actor %s:%s (sponsored %t), want %s:%s", got.Kind, got.ID, got.Sponsor != nil, want.Kind, want.ID)
	}
	return nil
}

// ReissueOnReopen selects whether a cold Reopen issues fresh credentials
// (true) or keeps the open ones (false, the default).
func (fx *vcFullHost) ReissueOnReopen(on bool) {
	fx.mu.Lock()
	defer fx.mu.Unlock()
	fx.reissue = on
}

// App is the v1compose host of the current bind.
func (fx *vcFullHost) App() *v1compose.Host {
	fx.mu.Lock()
	defer fx.mu.Unlock()
	return fx.app
}

// StopKey is the non-secret stop key of role's current credential.
func (fx *vcFullHost) StopKey(role string) publication.Key {
	fx.mu.Lock()
	defer fx.mu.Unlock()
	return publication.CredentialKey(fx.ids[role].token)
}

// CredentialRecord is role's issued credential record (issuer, ID,
// generation; never the token).
func (fx *vcFullHost) CredentialRecord(role string) principal.Credential {
	fx.mu.Lock()
	defer fx.mu.Unlock()
	return fx.ids[role].credential
}

// Authenticator is role's enrolled virtual authenticator (humans only).
func (fx *vcFullHost) Authenticator(role string) *virtualauthn.Authenticator {
	fx.mu.Lock()
	defer fx.mu.Unlock()
	return fx.ids[role].authenticator
}

// Node is role's registry node.
func (fx *vcFullHost) Node(role string) model.Ref { return fx.ids[role].node }

// Reissue issues a fresh credential for role through its real issuer on
// the live registry (a protected registry write) and registers it with
// rec. The host's Credential(role) keeps the earlier one.
func (fx *vcFullHost) Reissue(ctx context.Context, rec *v1host.Recorder, role string, expiresAt time.Time) (*v1host.Credential, error) {
	fx.mu.Lock()
	id, app := fx.ids[role], fx.app
	fx.mu.Unlock()
	if id == nil || app == nil {
		return nil, errors.New("no identity or composition")
	}
	issued, err := id.issuer.Issue(ctx, app.Registry(), principalauthn.IssueRequest{
		Subject: id.subject, Kind: id.kind, Principal: id.node, Sponsor: id.sponsor, ExpiresAt: expiresAt,
	})
	if err != nil {
		return nil, err
	}
	if err := vcIssuedActor(fx.Host.Principal(role), issued.Credential); err != nil {
		return nil, fmt.Errorf("reissue %s: %w", role, err)
	}
	fx.mu.Lock()
	id.token, id.credential = issued.Token, issued.Credential
	fx.mu.Unlock()
	cred, err := v1host.NewCredential(role, fx.Host.Principal(role), issued.Token)
	if err == nil {
		rec.AddCredential(cred)
	}
	return cred, err
}

// WatchURL is the owner's NDJSON watch route of the current bind.
func (fx *vcFullHost) WatchURL() string { return fx.Host.URL() + owner.WatchPath }

// Trace is the fixture trace: fence, owner, floor client and (with
// CountStore) store events.
func (fx *vcFullHost) Trace() *publication.Recorder { return fx.trace }

// watchMount is HostConfig.Watch: a transport over the owner's watch route
// (owner.WatchPath on the owner's public handler, returned unchanged).
func (fx *vcFullHost) watchMount(_ context.Context, bc v1host.BindContext, _ *authzrpc.Composition, handler http.Handler) (v1host.WatchTransport, http.Handler, error) {
	client, err := v1host.NewClient(bc.Recorder, bc.URL, nil)
	if err != nil {
		return nil, nil, err
	}
	return &vcWatch{client: client, url: bc.URL + owner.WatchPath, fx: fx, rec: bc.Recorder}, handler, nil
}

type vcWatch struct {
	client *v1host.Client
	url    string
	fx     *vcFullHost
	rec    *v1host.Recorder
}

// vcWatchRefused is a refused stream attach (HTTP status and body).
type vcWatchRefused struct {
	Status int
	Body   []byte
}

func (e *vcWatchRefused) Error() string {
	return fmt.Sprintf("watch attach refused: HTTP %d", e.Status)
}

// Open sends event.subscribe (a recorded public exchange, step
// "<step>/subscribe") with req.Params, then attaches POST /watch/v1
// {"subscriptionId":...} with the same credential. The stream lives until
// Close or the end of ctx; a terminal watch.reset frame is returned to the
// cell, which subscribes again from its snapshotCursor. A transient
// unavailability of the subscribe (vcTransient) or of the attach (HTTP 503)
// is retried at most four times under "<step>/subscribe/retry-<n>"; every
// cell wraps its watch opening in a zero-write digest check.
func (w *vcWatch) Open(ctx context.Context, req v1host.WatchRequest) (v1host.WatchStream, error) {
	params := req.Params
	if params == nil {
		params = map[string]any{"filter": map[string]any{}}
	}
	raw, subscription, err := w.open(ctx, req, params)
	if err != nil {
		return nil, err
	}
	return &vcResumingStream{w: w, ctx: ctx, req: req, params: params, cur: raw, subscription: subscription}, nil
}

// open subscribes (retrying a transient unavailability) and attaches one
// stream, returning it with its subscription ID.
func (w *vcWatch) open(ctx context.Context, req v1host.WatchRequest, params map[string]any) (*vcStream, string, error) {
	for attempt := 1; ; attempt++ {
		step := req.Step + "/subscribe"
		if attempt > 1 {
			step = fmt.Sprintf("%s/retry-%d", step, attempt)
		}
		x := w.client.Call(ctx, req.Cell, step, req.Credential, "event.subscribe", params, v1host.Meta{})
		if vcTransient(x) && attempt < 5 {
			w.rec.RecordNote(req.Cell, "watch-open-retried", map[string]any{"step": step, "attempt": attempt, "on": "subscribe",
				"code": x.ErrorCode, "httpStatus": x.HTTPStatus})
			time.Sleep(time.Duration(attempt) * 50 * time.Millisecond)
			continue
		}
		if p := v1host.OutcomeProblems(x, http.StatusOK, ""); len(p) != 0 {
			return nil, "", fmt.Errorf("event.subscribe: %s", strings.Join(p, "; "))
		}
		var opened struct {
			SubscriptionID string `json:"subscriptionId"`
		}
		if err := x.DecodeResult(&opened); err != nil || opened.SubscriptionID == "" {
			return nil, "", fmt.Errorf("event.subscribe result: %v", err)
		}
		stream, err := w.attach(ctx, req, opened.SubscriptionID)
		var refused *vcWatchRefused
		if errors.As(err, &refused) && refused.Status == http.StatusServiceUnavailable && attempt < 5 {
			w.rec.RecordNote(req.Cell, "watch-open-retried", map[string]any{"step": step, "attempt": attempt, "on": "attach",
				"httpStatus": refused.Status, "bodySHA256": vcSHA256(refused.Body)})
			time.Sleep(time.Duration(attempt) * 50 * time.Millisecond)
			continue
		}
		return stream, opened.SubscriptionID, err
	}
}

// vcWatchTransientEnds are the owner's watch_end reasons that only a loaded
// host causes: the fence refused a frame's admission within its budget
// (deadline) or its lane was full (capacity). Nothing was released, so a
// watch client resumes from the cursor of the last frame it received.
var vcWatchTransientEnds = map[string]bool{"deadline": true, "capacity": true}

// vcResumingStream is one cell-level watch stream. When the owner ends the
// stream for a transient reason (vcWatchTransientEnds, read from the
// owner's watch_end trace event of the subscription), it subscribes again
// from the cursor of the last frame the cell received, at most three times,
// and records a watch-resumed note. Any other end (a stop, a closed term,
// a refused credential, the client's own close) is returned to the cell.
type vcResumingStream struct {
	w            *vcWatch
	ctx          context.Context
	req          v1host.WatchRequest
	params       map[string]any
	cur          *vcStream
	subscription string
	cursor       string
	resumes      int
}

func (s *vcResumingStream) Next(ctx context.Context) (v1host.WatchFrame, error) {
	for {
		frame, err := s.cur.Next(ctx)
		if err == nil {
			var doc struct {
				Cursor string `json:"cursor"`
			}
			if json.Unmarshal(frame.Bytes, &doc) == nil && doc.Cursor != "" {
				s.cursor = doc.Cursor
			}
			return frame, nil
		}
		if ctx.Err() != nil || s.resumes >= 3 {
			return frame, err
		}
		reason, ended := s.w.fx.watchEnd(s.subscription)
		if !ended || !vcWatchTransientEnds[reason] {
			return frame, err
		}
		params := map[string]any{}
		for k, v := range s.params {
			params[k] = v
		}
		if s.cursor != "" {
			params["from"] = s.cursor
		}
		s.resumes++
		req := s.req
		req.Step = fmt.Sprintf("%s/resume-%d", s.req.Step, s.resumes)
		next, subscription, oerr := s.w.open(s.ctx, req, params)
		if oerr != nil {
			return frame, errors.Join(err, oerr)
		}
		s.w.rec.RecordNote(s.req.Cell, "watch-resumed", map[string]any{"step": s.req.Step, "endedSubscription": s.subscription,
			"reason": reason, "from": s.cursor, "subscription": subscription, "resume": s.resumes})
		_ = s.cur.Close()
		s.cur, s.subscription = next, subscription
	}
}

func (s *vcResumingStream) Close() error { return s.cur.Close() }

// watchEnd reports the owner's watch_end reason of subscription, if the
// owner ended that stream.
func (fx *vcFullHost) watchEnd(subscription string) (string, bool) {
	for _, event := range fx.trace.Events() {
		if event.Source == owner.SourceOwner && event.Kind == owner.EventWatchEnd && event.Stream == subscription {
			return event.Error, true
		}
	}
	return "", false
}

// attach opens POST /watch/v1 for subscription with req's credential.
func (w *vcWatch) attach(ctx context.Context, req v1host.WatchRequest, subscription string) (*vcStream, error) {
	body, err := json.Marshal(map[string]string{"subscriptionId": subscription})
	if err != nil {
		return nil, err
	}
	streamCtx, cancel := context.WithCancel(ctx)
	httpReq, err := http.NewRequestWithContext(streamCtx, http.MethodPost, w.url, bytes.NewReader(body))
	if err != nil {
		cancel()
		return nil, err
	}
	httpReq.Header.Set("Plug-RPC", "1")
	httpReq.Header.Set("Content-Type", "application/json")
	if err := req.Credential.Authorize(httpReq); err != nil {
		cancel()
		return nil, err
	}
	res, err := (&http.Client{Transport: &http.Transport{Proxy: nil, DisableCompression: true}}).Do(httpReq)
	if err != nil {
		cancel()
		return nil, err
	}
	if res.StatusCode != http.StatusOK || !strings.HasPrefix(res.Header.Get("Content-Type"), "application/x-ndjson") {
		raw, _ := io.ReadAll(io.LimitReader(res.Body, 1<<16))
		_ = res.Body.Close()
		cancel()
		return nil, &vcWatchRefused{Status: res.StatusCode, Body: raw}
	}
	return newVCStream(res.Body, cancel), nil
}

// vcStream reads NDJSON frames on its own goroutine, so Next honors ctx.
type vcStream struct {
	frames chan []byte
	errs   chan error
	done   chan struct{}
	cancel context.CancelFunc
	once   sync.Once
	mu     sync.Mutex
	seq    uint64
}

func newVCStream(body io.ReadCloser, cancel context.CancelFunc) *vcStream {
	s := &vcStream{frames: make(chan []byte, 64), errs: make(chan error, 1), done: make(chan struct{}), cancel: cancel}
	go func() {
		defer body.Close()
		reader := bufio.NewReader(body)
		for {
			line, err := reader.ReadBytes('\n')
			if trimmed := bytes.TrimSpace(line); len(trimmed) != 0 {
				select {
				case s.frames <- append([]byte(nil), trimmed...):
				case <-s.done:
					return
				}
			}
			if err != nil {
				s.errs <- err
				return
			}
		}
	}()
	return s
}

func (s *vcStream) frame(b []byte) v1host.WatchFrame {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.seq++
	return v1host.WatchFrame{Seq: s.seq, Bytes: b}
}

// Next returns the next frame; a frame read before the stream ended is
// delivered before the end (io.EOF for a clean end).
func (s *vcStream) Next(ctx context.Context) (v1host.WatchFrame, error) {
	select {
	case b := <-s.frames:
		return s.frame(b), nil
	case err := <-s.errs:
		select {
		case b := <-s.frames:
			s.errs <- err
			return s.frame(b), nil
		default:
		}
		s.errs <- err
		return v1host.WatchFrame{}, err
	case <-ctx.Done():
		return v1host.WatchFrame{}, ctx.Err()
	}
}

func (s *vcStream) Close() error {
	s.once.Do(func() {
		close(s.done)
		s.cancel()
	})
	return nil
}

var (
	_ v1host.Issuer         = (*vcIssuer)(nil)
	_ v1host.WatchTransport = (*vcWatch)(nil)
	_ v1host.WatchStream    = (*vcStream)(nil)
	_ v1host.WatchStream    = (*vcResumingStream)(nil)
	_ driver.Store          = (*vcCountingStore)(nil)
)
