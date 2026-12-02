package v1host

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/plugins/authnapikey"
	"github.com/buildbetter-app/plugs/internal/server/authn"
)

// Roles of DefaultPrincipals.
const (
	RoleOwner    = "owner"
	RoleWorker   = "worker"
	RoleReader   = "reader"
	RoleVerifier = "verifier"
	RoleOutsider = "outsider"
)

// CredentialLifetime is the validity of every credential a host issues.
const CredentialLifetime = 2 * time.Hour

// PrincipalSpec is one caller of a host: the role cells name it by, the
// principal its credential authenticates as, and whether the host facts
// give it an involved grant on the host project (Users only). The server
// derives identity from the credential alone; no request carries an actor.
type PrincipalSpec struct {
	Role         string             `json:"role"`
	Principal    model.PrincipalRef `json:"principal"`
	ProjectGrant bool               `json:"project_grant"`
}

// DefaultPrincipals returns, fresh on every call:
//
//   - owner: User user:v1-owner, with the involved grant on the project;
//   - worker: Agent agent:v1-worker sponsored by user:v1-owner;
//   - reader: User user:v1-reader, with no grant;
//   - verifier: Service service:v1-ci-verifier, with no grant;
//   - outsider: Agent agent:v1-outsider sponsored by user:v1-outsider, a
//     User with no grant.
func DefaultPrincipals() []PrincipalSpec {
	return []PrincipalSpec{
		{Role: RoleOwner, Principal: model.PrincipalRef{Kind: "user", ID: "user:v1-owner"}, ProjectGrant: true},
		{Role: RoleWorker, Principal: model.PrincipalRef{Kind: "agent", ID: "agent:v1-worker", Sponsor: &model.PrincipalRef{Kind: "user", ID: "user:v1-owner"}}},
		{Role: RoleReader, Principal: model.PrincipalRef{Kind: "user", ID: "user:v1-reader"}},
		{Role: RoleVerifier, Principal: model.PrincipalRef{Kind: "service", ID: "service:v1-ci-verifier"}},
		{Role: RoleOutsider, Principal: model.PrincipalRef{Kind: "agent", ID: "agent:v1-outsider", Sponsor: &model.PrincipalRef{Kind: "user", ID: "user:v1-outsider"}}},
	}
}

// ValidatePrincipals checks a host's principal list: at least one entry,
// unique lower-case roles, unique principals that an authentication
// provider may authenticate (User, Service, or Agent with a User or Service
// sponsor; never a system identity), and project grants on Users only.
func ValidatePrincipals(specs []PrincipalSpec) error {
	if len(specs) == 0 {
		return errors.New("v1host: a host needs at least one principal")
	}
	roles, principals := map[string]bool{}, map[string]bool{}
	for _, s := range specs {
		if !rolePattern.MatchString(s.Role) {
			return fmt.Errorf("v1host: invalid principal role %q", s.Role)
		}
		if roles[s.Role] {
			return fmt.Errorf("v1host: role %s is listed twice", s.Role)
		}
		roles[s.Role] = true
		if err := authn.ValidatePrincipal(s.Principal); err != nil {
			return fmt.Errorf("v1host: role %s: principal %s:%s cannot be authenticated: %v", s.Role, s.Principal.Kind, s.Principal.ID, err)
		}
		key, err := json.Marshal(s.Principal)
		if err != nil {
			return fmt.Errorf("v1host: role %s: %w", s.Role, err)
		}
		if principals[string(key)] {
			return fmt.Errorf("v1host: role %s repeats the principal of another role", s.Role)
		}
		principals[string(key)] = true
		if s.ProjectGrant && s.Principal.Kind != "user" {
			return fmt.Errorf("v1host: role %s: the fixed facts grant project involvement to Users only", s.Role)
		}
	}
	return nil
}

// Issuer issues bearer credentials that the host's provider authenticates.
// A host creates one issuer through its IssuerFactory at OpenHost and at
// every Reopen, before the composition, and issues one credential per
// principal with it after the composition is built and before anything is
// served; Rebind keeps the issuer and its credentials. An issuer outside
// this package builds its credentials with NewCredential.
type Issuer interface {
	// Provider is the authentication provider of the current bind, before
	// HostConfig.WrapProvider. It may be nil only when HostConfig.Compose
	// installs the authentication itself (for example a composer that builds
	// a provider over the principal registry it creates); the host refuses
	// a nil provider without Compose.
	Provider() authn.Provider
	// Issue issues a credential for spec.Principal, valid until expiresAt,
	// with role spec.Role. It runs after HostConfig.Compose, so it may use
	// what Compose built for this bind.
	Issue(ctx context.Context, spec PrincipalSpec, expiresAt time.Time) (*Credential, error)
}

// IssuerFactory creates the issuer of one open store handle.
type IssuerFactory func(context.Context, BindContext) (Issuer, error)

// NewAPIKeys is the default IssuerFactory: a fresh process-local
// authnapikey ring. Its AuthorizationInstalled predicate is true because
// every host installs the fixed authorization chain (authzrpc.New), which
// enforces Agent sponsors; it is the same predicate authzrpc.New gives the
// transport. The ring keeps only digests; a token exists once, in the
// returned credential.
func NewAPIKeys(context.Context, BindContext) (Issuer, error) {
	return &apiKeys{ring: authnapikey.New(authnapikey.Config{AuthorizationInstalled: func() bool { return true }})}, nil
}

type apiKeys struct{ ring *authnapikey.Provider }

func (k *apiKeys) Provider() authn.Provider { return k.ring }

func (k *apiKeys) Issue(_ context.Context, spec PrincipalSpec, expiresAt time.Time) (*Credential, error) {
	issued, err := k.ring.Issue(spec.Principal, expiresAt)
	if err != nil {
		return nil, fmt.Errorf("v1host: issue an API key for role %s: %w", spec.Role, err)
	}
	return NewCredential(spec.Role, spec.Principal, issued.Token)
}
