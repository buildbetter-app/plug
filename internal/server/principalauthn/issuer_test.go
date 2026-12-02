package principalauthn

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/principal"
	"github.com/buildbetter-app/plugs/internal/plugins/authnapikey"
	"github.com/buildbetter-app/plugs/internal/server/authn"
)

func TestIssueExpandsAbsentCeilingDimensions(t *testing.T) {
	f := newFixture(t)
	node := f.node(nodeID(1), "human")
	f.bind(f.people, "alice", principal.KindUser, node)
	issued, err := f.people.Issue(f.ctx, f.registry, IssueRequest{
		Subject: "alice", Kind: principal.KindUser, Principal: node, ExpiresAt: f.clock.Now().Add(time.Hour),
		Ceiling: principal.Ceiling{
			Actions:    nil,                                          // absent: expands to the issuer maximum
			Resources:  nil,                                          // absent: expands to the issuer maximum
			Scopes:     []string{"project:deploy", "project:deploy"}, // explicit subset, normalized
			Delegation: nil,                                          // absent, and the maximum is empty
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	want := principal.Ceiling{
		Actions:    []string{"attest", "read"},
		Resources:  []string{"release"},
		Scopes:     []string{"project:deploy"},
		Delegation: []string{},
	}
	// An explicitly empty resource dimension denies everything. The fixed
	// checker does not intersect ceilings in V1, so the host fails closed
	// and never records (or admits) such a credential.
	if denied, err := f.people.Issue(f.ctx, f.registry, IssueRequest{Subject: "alice", Kind: principal.KindUser, Principal: node,
		ExpiresAt: f.clock.Now().Add(time.Hour), Ceiling: principal.Ceiling{Resources: []string{}}}); err == nil || denied.Token != "" {
		t.Fatal("a deny-all ceiling was recorded")
	}
	if !reflect.DeepEqual(issued.Credential.Ceiling, want) {
		t.Fatalf("issued ceiling = %#v, want %#v", issued.Credential.Ceiling, want)
	}
	// Labelled readback: the protected record carries explicit sets, and the
	// resolved caller is bounded by exactly that signed ceiling.
	records, _, err := f.registry.Load(f.ctx, verified(issued))
	if err != nil || records.Credential == nil {
		t.Fatalf("credential record was not stored: %v", err)
	}
	if !reflect.DeepEqual(records.Credential.Ceiling, want) {
		t.Fatalf("stored ceiling = %#v, want %#v", records.Credential.Ceiling, want)
	}
	caller, err := f.registry.Resolve(f.ctx, verified(issued), f.clock.Now())
	if err != nil || !caller.Active || !reflect.DeepEqual(caller.Ceiling, want) {
		t.Fatalf("resolved caller ceiling = %#v (active=%v, err=%v)", caller.Ceiling, caller.Active, err)
	}
	// Every dimension absent expands to the whole maximum.
	full, err := f.people.Issue(f.ctx, f.registry, IssueRequest{Subject: "alice", Kind: principal.KindUser, Principal: node, ExpiresAt: f.clock.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	maximum := principal.Ceiling{Actions: []string{"attest", "read"}, Resources: []string{"release"}, Scopes: []string{"project:deploy"}, Delegation: []string{}}
	if !reflect.DeepEqual(full.Credential.Ceiling, maximum) {
		t.Fatalf("absent ceiling = %#v, want the issuer maximum", full.Credential.Ceiling)
	}
	// An issuer never signs a ceiling wider than its maximum.
	for _, ceiling := range []principal.Ceiling{
		{Actions: []string{"attest", "deploy"}},
		{Resources: []string{"other"}},
		{Delegation: []string{"user"}},
		{Scopes: []string{""}},
	} {
		if issued, err := f.people.Issue(f.ctx, f.registry, IssueRequest{Subject: "alice", Kind: principal.KindUser, Principal: node, Ceiling: ceiling, ExpiresAt: f.clock.Now().Add(time.Hour)}); err == nil || issued.Token != "" {
			t.Fatalf("ceiling %#v beyond the issuer maximum was issued", ceiling)
		}
	}
}

func TestIssuedRedactsToken(t *testing.T) {
	f := newFixture(t)
	_, issued := f.enroll(f.people, "alice", principal.KindUser, nodeID(1), "human")
	if !strings.HasPrefix(issued.Token, "plg_k_"+issued.Credential.ID+"_") {
		t.Fatal("Issued.Token does not hold the bearer for its credential")
	}
	_, secret, _ := strings.Cut(strings.TrimPrefix(issued.Token, "plg_k_"), "_")
	data, err := json.Marshal(issued)
	if err != nil {
		t.Fatal(err)
	}
	rendered := []string{
		string(data), issued.String(), issued.GoString(),
		fmt.Sprint(issued), fmt.Sprintf("%v", issued), fmt.Sprintf("%+v", issued), fmt.Sprintf("%#v", issued),
		fmt.Sprintf("%s", issued), fmt.Sprintf("%q", issued), fmt.Sprintf("%x", issued), fmt.Sprintf("%d", issued),
		fmt.Sprintf("%v", &issued), fmt.Sprintf("%+v", []Issued{issued}), fmt.Errorf("wrapped: %v", issued).Error(),
	}
	for _, text := range rendered {
		if strings.Contains(text, issued.Token) || strings.Contains(text, secret) {
			t.Fatalf("formatting exposed the bearer: %q", text)
		}
	}
	if !strings.Contains(issued.String(), issued.Credential.ID) || !strings.Contains(issued.String(), "redacted") {
		t.Fatal("the redacted form does not name the credential")
	}
	var decoded struct {
		Credential json.RawMessage `json:"credential"`
	}
	if err := json.Unmarshal(data, &decoded); err != nil || len(decoded.Credential) == 0 {
		t.Fatal("JSON encoding dropped the credential binding")
	}
}

func TestIssueRecordsSignedCredentialForBindingActor(t *testing.T) {
	f := newFixture(t)
	node, issued := f.enroll(f.people, "alice", principal.KindUser, nodeID(1), "human")
	c := issued.Credential
	if c.Installation != installation || c.Issuer != peopleIssuer || c.Subject != "alice" || c.Kind != principal.KindUser ||
		c.Actor.Kind != "user" || c.Actor.ID != "user:"+node.ID || c.Principal.ID != node.ID || c.Generation != 1 ||
		c.Audience != audience || c.SponsorPresent || c.Sponsor != nil || c.Status != principal.StatusActive ||
		!c.IssuedAt.Equal(f.clock.Now()) || !c.ExpiresAt.After(c.IssuedAt) {
		t.Fatalf("recorded credential = %+v", c)
	}
	// The signature verifies with the registry entry's key over the canonical
	// statement, and nothing in the record is bearer material.
	entry := f.people.Entry()
	public, err := base64.StdEncoding.DecodeString(entry.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	signature, err := base64.StdEncoding.DecodeString(c.Signature)
	if err != nil {
		t.Fatal(err)
	}
	statement, err := principal.StatementBytes(c)
	if err != nil {
		t.Fatal(err)
	}
	if !ed25519.Verify(ed25519.PublicKey(public), principal.SigningInput(statement), signature) {
		t.Fatal("the credential signature does not verify with the issuer entry")
	}
	_, secret, _ := strings.Cut(strings.TrimPrefix(issued.Token, "plg_k_"), "_")
	record, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(record), secret) || strings.Contains(string(record), issued.Token) {
		t.Fatal("the protected credential record holds bearer material")
	}
	if entry.Name != peopleIssuer || entry.Audience != audience || entry.Status != principal.StatusActive ||
		!reflect.DeepEqual(entry.Kinds, map[principal.Kind]string{principal.KindUser: "human"}) {
		t.Fatalf("registry entry = %+v", entry)
	}
	entry.Kinds[principal.KindService] = "changed"
	if _, ok := f.people.Entry().Kinds[principal.KindService]; ok {
		t.Fatal("a caller mutated the issuer kind map through Entry")
	}
	// An explicit generation is recorded as given.
	second, err := f.people.Issue(f.ctx, f.registry, IssueRequest{Subject: "alice", Kind: principal.KindUser, Principal: node, ExpiresAt: f.clock.Now().Add(time.Hour), Generation: 7})
	if err != nil || second.Credential.Generation != 7 || second.Credential.ID == c.ID {
		t.Fatalf("explicit generation issuance = %+v, %v", second.Credential, err)
	}
}

// A refused record revokes the ring key that was already issued, so no live
// bearer outlives a binding the registry refused.
func TestRecordFailureRevokesRingKey(t *testing.T) {
	f := newFixture(t)
	node := f.node(nodeID(1), "human")
	// No binding exists for this subject, so the registry refuses the record.
	request := IssueRequest{Subject: "unbound", Kind: principal.KindUser, Principal: node, ExpiresAt: f.clock.Now().Add(time.Hour)}
	plan, err := f.people.plan(f.registry, request)
	if err != nil {
		t.Fatal(err)
	}
	key, err := f.people.ring.Issue(plan.external, plan.credential.ExpiresAt)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.people.ring.AuthenticateKey(f.ctx, key.Token); err != nil {
		t.Fatal("the ring key was not live before recording")
	}
	if _, err := f.people.record(f.ctx, f.registry, plan, key.ID); err == nil {
		t.Fatal("the registry recorded a credential without a binding")
	}
	if _, err := f.people.ring.AuthenticateKey(f.ctx, key.Token); !errors.Is(err, authn.ErrUnauthenticated) {
		t.Fatal("the ring key stayed live after its record was refused")
	}
	if got := f.reason(principal.Verified{Issuer: peopleIssuer, CredentialID: key.ID, Subject: "unbound", Kind: principal.KindUser}); got != principal.ReasonUnknown {
		t.Fatalf("refused credential reason = %q, want unknown", got)
	}
	// The public Issue path returns no bearer for a refused record.
	issued, err := f.people.Issue(f.ctx, f.registry, request)
	if err == nil || issued.Token != "" || issued.Credential.ID != "" {
		t.Fatal("Issue returned a bearer for a refused record")
	}
	if strings.Contains(err.Error(), "plg_k_") {
		t.Fatal("the refusal exposed bearer material")
	}
	// A credential for a node the issuer kind map does not admit is refused.
	robot := f.node(nodeID(2), "robot")
	f.bind(f.people, "robot", principal.KindUser, robot)
	if issued, err := f.people.Issue(f.ctx, f.registry, IssueRequest{Subject: "robot", Kind: principal.KindUser, Principal: robot, ExpiresAt: f.clock.Now().Add(time.Hour)}); err == nil || issued.Token != "" {
		t.Fatal("a credential was recorded for a node of an unadmitted type")
	}
}

func TestIssueRequestValidation(t *testing.T) {
	f := newFixture(t)
	node := f.node(nodeID(1), "human")
	f.bind(f.people, "alice", principal.KindUser, node)
	valid := IssueRequest{Subject: "alice", Kind: principal.KindUser, Principal: node, ExpiresAt: f.clock.Now().Add(time.Hour)}
	for name, edit := range map[string]func(*IssueRequest){
		"unadmitted kind": func(r *IssueRequest) { r.Kind = principal.KindService },
		"invalid kind":    func(r *IssueRequest) { r.Kind = "system" },
		"empty subject":   func(r *IssueRequest) { r.Subject = "" },
		"spaced subject":  func(r *IssueRequest) { r.Subject = "alice smith" },
		"key principal":   func(r *IssueRequest) { r.Principal = model.RefByKey("alice") },
		"branch node":     func(r *IssueRequest) { r.Principal = model.RefByID(nodeID(1), model.Natural64(1)) },
		"past expiry":     func(r *IssueRequest) { r.ExpiresAt = f.clock.Now() },
		"no expiry":       func(r *IssueRequest) { r.ExpiresAt = time.Time{} },
	} {
		request := valid
		edit(&request)
		if issued, err := f.people.Issue(f.ctx, f.registry, request); err == nil || issued.Token != "" {
			t.Fatalf("%s: invalid request was issued", name)
		}
	}
	if _, err := f.people.Issue(f.ctx, nil, valid); err == nil {
		t.Fatal("issued without a registry")
	}
	if _, err := f.people.Issue(f.ctx, f.registry, valid); err != nil {
		t.Fatalf("the valid request was refused: %v", err)
	}
}

func TestNewIssuerValidation(t *testing.T) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	inconsistent := append(ed25519.PrivateKey(nil), key...)
	inconsistent[ed25519.PrivateKeySize-1] ^= 0xff
	valid := IssuerConfig{Name: peopleIssuer, Audience: audience, Kinds: map[principal.Kind]string{principal.KindUser: "human"}, Ring: authnapikey.New(authnapikey.Config{}), SigningKey: key}
	for name, edit := range map[string]func(*IssuerConfig){
		"no name":             func(c *IssuerConfig) { c.Name = "" },
		"spaced name":         func(c *IssuerConfig) { c.Name = " people_idp" },
		"no audience":         func(c *IssuerConfig) { c.Audience = "" },
		"no kinds":            func(c *IssuerConfig) { c.Kinds = nil },
		"invalid kind":        func(c *IssuerConfig) { c.Kinds = map[principal.Kind]string{"system": "human"} },
		"empty type":          func(c *IssuerConfig) { c.Kinds = map[principal.Kind]string{principal.KindUser: ""} },
		"no ring":             func(c *IssuerConfig) { c.Ring = nil },
		"short key":           func(c *IssuerConfig) { c.SigningKey = key[:32] },
		"inconsistent key":    func(c *IssuerConfig) { c.SigningKey = inconsistent },
		"invalid ceiling":     func(c *IssuerConfig) { c.MaxCeiling = principal.Ceiling{Actions: []string{"attest", ""}} },
		"control in ceiling":  func(c *IssuerConfig) { c.MaxCeiling = principal.Ceiling{Scopes: []string{"a\nb"}} },
		"control in kind map": func(c *IssuerConfig) { c.Kinds = map[principal.Kind]string{principal.KindUser: "hu\tman"} },
	} {
		config := valid
		edit(&config)
		if issuer, err := NewIssuer(config); err == nil || issuer != nil {
			t.Fatalf("%s: issuer configuration was accepted", name)
		}
	}
	issuer, err := NewIssuer(valid)
	if err != nil {
		t.Fatal(err)
	}
	// The issuer keeps private copies of caller-owned configuration.
	valid.Kinds[principal.KindUser] = "changed"
	key[0] ^= 0xff
	if issuer.Entry().Kinds[principal.KindUser] != "human" {
		t.Fatal("a caller mutated the issuer kind map")
	}
	public := issuer.Entry().PublicKey
	key[0] ^= 0xff
	if want := base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey)); public != want {
		t.Fatal("the registry entry does not carry the signing key's verification key")
	}
	if issuer.Name() != peopleIssuer || issuer.Ring() != valid.Ring {
		t.Fatal("issuer accessors do not report the configuration")
	}
}
