// Package principalauthn is the provisional generalized ontology V1
// binding-aware authentication for protected principals.
//
// An Issuer is a disposable genuine issuer: one API-key ring that verifies
// bearers and one Ed25519 key that signs the credential statements the
// protected principal registry records. A Provider verifies a bearer with the
// issuers' rings, resolves the issuer-verified credential through the
// protected registry and admits only the host-bound actor of an active
// binding. It never reads request params, so a caller cannot select the
// executing actor. Unknown, ambiguous, retired, inactive, mismatched and
// revoked credentials supply zero authority.
//
// The package holds no package-level mutable state; constructors take every
// dependency explicitly.
package principalauthn

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/principal"
	"github.com/buildbetter-app/plugs/internal/plugins/authnapikey"
	"github.com/buildbetter-app/plugs/internal/server/authn"
)

// IssuerConfig is trusted composition-root state for one disposable issuer.
type IssuerConfig struct {
	// Name is the issuer name recorded in the protected registry.
	Name string
	// Audience is carried by every credential this issuer signs.
	Audience string
	// Kinds maps each admitted transport kind to the authenticatable
	// principal type the issuer vouches for (for example user -> human).
	Kinds map[principal.Kind]string
	// MaxCeiling is the issuer's pinned maximum credential ceiling. Absent
	// request dimensions expand to it; a nil dimension admits nothing.
	MaxCeiling principal.Ceiling
	// Ring verifies this issuer's bearers. An issuer owns its ring; trusted
	// host code must not share it with another issuer.
	Ring *authnapikey.Provider
	// SigningKey signs credential statements.
	SigningKey ed25519.PrivateKey
	// Now is the issuer clock; nil uses time.Now.
	Now func() time.Time
}

// Issuer issues bearer credentials and records their signed bindings. Issue
// is a trusted offline host operation, not a public method.
type Issuer struct {
	name       string
	audience   string
	kinds      map[principal.Kind]string
	maxCeiling principal.Ceiling
	ring       *authnapikey.Provider
	key        ed25519.PrivateKey
	now        func() time.Time
}

// NewIssuer validates config and returns an issuer holding private copies of
// its kind map, ceiling and signing key.
func NewIssuer(config IssuerConfig) (*Issuer, error) {
	if !validName(config.Name) || !validName(config.Audience) {
		return nil, errors.New("principalauthn: issuer name and audience are required")
	}
	if len(config.Kinds) == 0 {
		return nil, errors.New("principalauthn: issuer admits no kind")
	}
	kinds := make(map[principal.Kind]string, len(config.Kinds))
	for kind, typ := range config.Kinds {
		if !kind.Valid() || !validName(typ) {
			return nil, errors.New("principalauthn: invalid issuer kind mapping")
		}
		kinds[kind] = typ
	}
	if config.Ring == nil {
		return nil, errors.New("principalauthn: issuer ring is required")
	}
	if len(config.SigningKey) != ed25519.PrivateKeySize {
		return nil, errors.New("principalauthn: issuer signing key must be Ed25519")
	}
	key := ed25519.NewKeyFromSeed(config.SigningKey.Seed())
	if !bytes.Equal(key, config.SigningKey) {
		return nil, errors.New("principalauthn: issuer signing key is inconsistent")
	}
	maxCeiling, err := normalizeCeiling(config.MaxCeiling)
	if err != nil {
		return nil, err
	}
	now := config.Now
	if now == nil {
		now = time.Now
	}
	return &Issuer{name: config.Name, audience: config.Audience, kinds: kinds, maxCeiling: maxCeiling, ring: config.Ring, key: key, now: now}, nil
}

// Name returns the issuer name.
func (i *Issuer) Name() string { return i.name }

// Ring returns the issuer's bearer ring for trusted host operations.
func (i *Issuer) Ring() *authnapikey.Provider { return i.ring }

// Entry returns the protected registry entry for this issuer: its name,
// audience, kind map and Ed25519 verification key, active. The registry
// stamps the installation and generation when the entry is installed.
func (i *Issuer) Entry() principal.Issuer {
	kinds := make(map[principal.Kind]string, len(i.kinds))
	for kind, typ := range i.kinds {
		kinds[kind] = typ
	}
	public := i.key.Public().(ed25519.PublicKey)
	return principal.Issuer{
		Name:      i.name,
		Audience:  i.audience,
		Kinds:     kinds,
		PublicKey: base64.StdEncoding.EncodeToString(public),
		Status:    principal.StatusActive,
	}
}

// IssueRequest names one credential to issue. Subject is the issuer-scoped
// stable subject, Principal the local branch-zero principal node the
// protected binding must resolve to, and Sponsor the exact sponsor of an
// agent (nil otherwise). Nil Ceiling dimensions expand to the issuer maximum;
// explicit empty dimensions stay empty and deny. Generation defaults to 1.
type IssueRequest struct {
	Subject    string
	Kind       principal.Kind
	Principal  model.Ref
	Sponsor    *model.PrincipalRef
	Ceiling    principal.Ceiling
	ExpiresAt  time.Time
	Generation uint64
}

// Issued holds the only copy of an issued bearer and its recorded credential
// binding. Formatting and JSON encoding never include the bearer; callers
// must select Token explicitly to deliver it privately.
type Issued struct {
	Token      string               `json:"-"`
	Credential principal.Credential `json:"credential"`
}

// String redacts the bearer.
func (i Issued) String() string {
	return "credential " + i.Credential.Issuer + "/" + i.Credential.ID + " (token redacted)"
}

// GoString redacts the bearer.
func (i Issued) GoString() string { return i.String() }

// Format redacts the bearer for every fmt verb, including verbs that would
// otherwise print struct fields.
func (i Issued) Format(state fmt.State, _ rune) { _, _ = io.WriteString(state, i.String()) }

// issuePlan is a validated request: the ring's issuer-scoped external
// subject and the unsigned credential without its key ID.
type issuePlan struct {
	external   model.PrincipalRef
	credential principal.Credential
}

// Issue issues a ring key for the issuer-scoped external subject, signs the
// credential statement binding it to req.Principal and records it in the
// protected registry. The registry verifies the signature, the kind mapping
// and that the binding currently resolves to exactly that principal. When
// recording fails the ring key is revoked, so no live bearer outlives a
// refused binding. The bearer is returned only in Issued.Token.
func (i *Issuer) Issue(ctx context.Context, registry *principal.Registry, req IssueRequest) (Issued, error) {
	if err := ctx.Err(); err != nil {
		return Issued{}, err
	}
	plan, err := i.plan(registry, req)
	if err != nil {
		return Issued{}, err
	}
	key, err := i.ring.Issue(plan.external, plan.credential.ExpiresAt)
	if err != nil {
		return Issued{}, fmt.Errorf("principalauthn: issue key: %w", err)
	}
	credential, err := i.record(ctx, registry, plan, key.ID)
	if err != nil {
		return Issued{}, err
	}
	return Issued{Token: key.Token, Credential: credential}, nil
}

func (i *Issuer) plan(registry *principal.Registry, req IssueRequest) (issuePlan, error) {
	if registry == nil {
		return issuePlan{}, errors.New("principalauthn: registry is required")
	}
	if !req.Kind.Valid() {
		return issuePlan{}, errors.New("principalauthn: invalid credential kind")
	}
	if _, admitted := i.kinds[req.Kind]; !admitted {
		return issuePlan{}, errors.New("principalauthn: issuer does not admit the credential kind")
	}
	if !validName(req.Subject) || strings.ContainsAny(req.Subject, " \t\r\n") {
		return issuePlan{}, errors.New("principalauthn: invalid issuer-scoped subject")
	}
	if !req.Principal.IsID() || req.Principal.ID == "" || !req.Principal.Branch.IsZero() {
		return issuePlan{}, errors.New("principalauthn: credential principal must be a branch-zero node")
	}
	var sponsor *model.PrincipalRef
	switch {
	case req.Kind == principal.KindAgent && req.Sponsor == nil:
		return issuePlan{}, errors.New("principalauthn: an agent credential requires its exact sponsor")
	case req.Kind != principal.KindAgent && req.Sponsor != nil:
		return issuePlan{}, errors.New("principalauthn: only an agent credential carries a sponsor")
	case req.Sponsor != nil:
		copied, err := clonePrincipal(*req.Sponsor)
		if err != nil {
			return issuePlan{}, errors.New("principalauthn: invalid sponsor")
		}
		sponsor = &copied
	}
	now := i.now().UTC()
	if !req.ExpiresAt.After(now) {
		return issuePlan{}, errors.New("principalauthn: credential expiry must be in the future")
	}
	generation := req.Generation
	if generation == 0 {
		generation = 1
	}
	ceiling, err := i.expandCeiling(req.Ceiling)
	if err != nil {
		return issuePlan{}, err
	}
	actor, err := principal.ActorFor(req.Kind, req.Principal, sponsor)
	if err != nil {
		return issuePlan{}, fmt.Errorf("principalauthn: %w", err)
	}
	external := model.PrincipalRef{Kind: string(req.Kind), ID: string(req.Kind) + ":" + req.Subject}
	if sponsor != nil {
		copied := *sponsor
		external.Sponsor = &copied
	}
	if err := authn.ValidatePrincipal(external); err != nil {
		return issuePlan{}, errors.New("principalauthn: invalid issuer-scoped subject")
	}
	return issuePlan{
		external: external,
		credential: principal.Credential{
			Installation:   registry.Installation(),
			Issuer:         i.name,
			Subject:        req.Subject,
			Kind:           req.Kind,
			Actor:          actor,
			Principal:      model.RefByID(req.Principal.ID, req.Principal.Branch),
			Generation:     generation,
			Audience:       i.audience,
			IssuedAt:       now,
			ExpiresAt:      req.ExpiresAt.UTC(),
			Sponsor:        sponsor,
			SponsorPresent: sponsor != nil,
			Ceiling:        ceiling,
			Status:         principal.StatusActive,
		},
	}, nil
}

// record signs the planned credential for keyID and records it. Any failure
// revokes the ring key before returning.
func (i *Issuer) record(ctx context.Context, registry *principal.Registry, plan issuePlan, keyID string) (principal.Credential, error) {
	credential := plan.credential
	credential.ID = keyID
	statement, err := principal.StatementBytes(credential)
	if err != nil {
		i.ring.Revoke(keyID)
		return principal.Credential{}, fmt.Errorf("principalauthn: credential statement: %w", err)
	}
	credential.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(i.key, principal.SigningInput(statement)))
	recorded, err := registry.RecordCredential(ctx, credential)
	if err != nil {
		i.ring.Revoke(keyID)
		return principal.Credential{}, fmt.Errorf("principalauthn: credential was not recorded: %w", err)
	}
	return recorded, nil
}

// expandCeiling replaces each nil request dimension with the issuer maximum,
// keeps explicit empty dimensions empty, and refuses any value outside the
// maximum: an issuer never signs a ceiling wider than its pinned maximum.
func (i *Issuer) expandCeiling(requested principal.Ceiling) (principal.Ceiling, error) {
	expand := func(name string, requested, maximum []string) ([]string, error) {
		if requested == nil {
			return append([]string{}, maximum...), nil
		}
		values, err := normalizeSet(name, requested)
		if err != nil {
			return nil, err
		}
		for _, value := range values {
			if _, found := slices.BinarySearch(maximum, value); !found {
				return nil, fmt.Errorf("principalauthn: requested %s ceiling exceeds the issuer maximum", name)
			}
		}
		return values, nil
	}
	var out principal.Ceiling
	var err error
	if out.Actions, err = expand("actions", requested.Actions, i.maxCeiling.Actions); err != nil {
		return principal.Ceiling{}, err
	}
	if out.Resources, err = expand("resources", requested.Resources, i.maxCeiling.Resources); err != nil {
		return principal.Ceiling{}, err
	}
	if out.Scopes, err = expand("scopes", requested.Scopes, i.maxCeiling.Scopes); err != nil {
		return principal.Ceiling{}, err
	}
	if out.Delegation, err = expand("delegation", requested.Delegation, i.maxCeiling.Delegation); err != nil {
		return principal.Ceiling{}, err
	}
	return out, nil
}

// normalizeCeiling returns explicit, sorted, duplicate-free dimensions.
func normalizeCeiling(c principal.Ceiling) (principal.Ceiling, error) {
	var out principal.Ceiling
	var err error
	if out.Actions, err = normalizeSet("actions", c.Actions); err != nil {
		return principal.Ceiling{}, err
	}
	if out.Resources, err = normalizeSet("resources", c.Resources); err != nil {
		return principal.Ceiling{}, err
	}
	if out.Scopes, err = normalizeSet("scopes", c.Scopes); err != nil {
		return principal.Ceiling{}, err
	}
	if out.Delegation, err = normalizeSet("delegation", c.Delegation); err != nil {
		return principal.Ceiling{}, err
	}
	return out, nil
}

// normalizeSet returns a non-nil, sorted, duplicate-free copy of values.
func normalizeSet(name string, values []string) ([]string, error) {
	out := make([]string, 0, len(values))
	for _, value := range values {
		if !validName(value) {
			return nil, fmt.Errorf("principalauthn: invalid %s ceiling value", name)
		}
		out = append(out, value)
	}
	slices.Sort(out)
	return slices.Compact(out), nil
}

// validName mirrors the registry's name rule: present, bounded, trimmed and
// free of control separators.
func validName(value string) bool {
	return value != "" && len(value) <= 256 && strings.TrimSpace(value) == value && !strings.ContainsAny(value, "\x00\r\n\t")
}
