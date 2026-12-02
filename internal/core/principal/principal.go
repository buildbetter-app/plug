// Package principal is the provisional protected principal-binding registry
// for generalized ontology V1.
//
// A binding maps one verified issuer, one issuer-scoped stable subject and one
// admitted transport kind (user, agent or service) to exactly one local
// principal node. A credential record persists the issuer, actor, generation,
// audience, expiry, exact sponsor or explicit absence, and the issuer-signed
// ceiling of one admitted credential. Unknown, ambiguous, retired, inactive and
// mismatched bindings supply zero authority.
//
// All records live in the store's checkpoint plane under the host-owned key
// namespace "principal/...". Checkpoints never advance the graph head and
// never appear in changesets, history, events or ordinary node reads, and no
// ordinary writer can stage them. Writers serialize on a read-fact lock named
// for each key, compare-and-set the checkpoint generation at commit, and fence
// read-only dependencies with commit-time checkpoint guards. The executing
// actor is always derived from the verified credential and the protected
// binding, never from request fields.
package principal

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// Kind is the admitted transport kind of an authenticated credential.
type Kind string

const (
	KindUser    Kind = "user"
	KindAgent   Kind = "agent"
	KindService Kind = "service"
)

// Valid reports whether k is one of the three admitted transport kinds.
func (k Kind) Valid() bool { return k == KindUser || k == KindAgent || k == KindService }

// Status is the lifecycle state of an issuer, binding target, credential or
// principal node. Only StatusActive supplies authority.
type Status string

const (
	StatusActive   Status = "active"
	StatusInactive Status = "inactive"
	StatusRetired  Status = "retired"
)

func (s Status) valid() bool {
	return s == StatusActive || s == StatusInactive || s == StatusRetired
}

// Record kinds of the host-owned protected namespace.
const (
	IssuerRecordKind     = "principal.issuer"
	NodeRecordKind       = "principal.node"
	BindingRecordKind    = "principal.binding"
	CredentialRecordKind = "principal.credential"
)

// KeyPrefix is the host-owned checkpoint key namespace. Every protected
// principal record key starts with it.
const KeyPrefix = "principal/"

// Reason names why a caller resolved to zero authority. It is a stable,
// credential-free diagnostic carried in typed refusal details.
type Reason string

const (
	ReasonUnknown    Reason = "unknown"
	ReasonAmbiguous  Reason = "ambiguous"
	ReasonRetired    Reason = "retired"
	ReasonInactive   Reason = "inactive"
	ReasonMismatched Reason = "mismatched"
	ReasonExpired    Reason = "expired"
	// ReasonCeiling: the issuer-signed ceiling explicitly denies every
	// action, resource or scope.
	ReasonCeiling Reason = "ceiling"
	// ReasonSponsor: an agent credential's exact sponsor is not a
	// registered, active, non-agent principal node (of the issuer-declared
	// type for the sponsor's kind when the issuer declares one).
	ReasonSponsor Reason = "sponsor"
)

// Issuer is the protected registry entry for one trusted issuer. Kinds maps
// each admitted transport kind to the declared authenticatable principal type
// the issuer may vouch for (for example user -> human). Key verifies the
// issuer signature over each credential statement.
type Issuer struct {
	Installation string          `json:"installation"`
	Name         string          `json:"name"`
	Audience     string          `json:"audience"`
	Kinds        map[Kind]string `json:"kinds"`
	// PublicKey is the issuer's Ed25519 verification key, standard base64.
	PublicKey  string `json:"publicKey"`
	Status     Status `json:"status"`
	Generation uint64 `json:"generation"`
}

// Node is the provisional protected principal node. Ref is the durable
// branch-zero identity. Fields carries protected scalar qualification inputs
// (for example employment) and MemberOf one-hop protected memberships.
type Node struct {
	Installation string            `json:"installation"`
	Ref          model.Ref         `json:"ref"`
	Type         string            `json:"type"`
	Status       Status            `json:"status"`
	Fields       map[string]string `json:"fields,omitempty"`
	MemberOf     []model.Ref       `json:"memberOf,omitempty"`
	Generation   uint64            `json:"generation"`
}

// Target is one principal named by a binding. More than one active target is
// an ambiguous binding and supplies zero authority.
type Target struct {
	Principal model.Ref `json:"principal"`
	Status    Status    `json:"status"`
}

// Binding is the one-hop protected external-identity binding for one
// (issuer, subject, kind) tuple.
type Binding struct {
	Installation string   `json:"installation"`
	Issuer       string   `json:"issuer"`
	Subject      string   `json:"subject"`
	Kind         Kind     `json:"kind"`
	Targets      []Target `json:"targets"`
	Generation   uint64   `json:"generation"`
}

// Ceiling is the issuer-signed maximum authority of one credential. Absent
// dimensions are expanded to the issuer maximum at issuance, so a stored
// ceiling always carries explicit sets; an empty set denies that dimension.
type Ceiling struct {
	Actions    []string `json:"actions"`
	Resources  []string `json:"resources"`
	Scopes     []string `json:"scopes"`
	Delegation []string `json:"delegation"`
}

// Credential is the persisted binding of one admitted credential. It never
// contains bearer material; ID is the issuer's public credential identifier.
type Credential struct {
	Installation   string              `json:"installation"`
	Issuer         string              `json:"issuer"`
	ID             string              `json:"id"`
	Subject        string              `json:"subject"`
	Kind           Kind                `json:"kind"`
	Actor          model.PrincipalRef  `json:"actor"`
	Principal      model.Ref           `json:"principal"`
	Generation     uint64              `json:"generation"`
	Audience       string              `json:"audience"`
	IssuedAt       time.Time           `json:"issuedAt"`
	ExpiresAt      time.Time           `json:"expiresAt"`
	Sponsor        *model.PrincipalRef `json:"sponsor,omitempty"`
	SponsorPresent bool                `json:"sponsorPresent"`
	Ceiling        Ceiling             `json:"ceiling"`
	// Signature is the issuer's Ed25519 signature, standard base64, over
	// StatementBytes of this credential.
	Signature string `json:"signature"`
	Status    Status `json:"status"`
}

// Verified is the issuer-verified, credential-free result of authenticating
// one bearer with a genuine issuer. It names a credential and an
// issuer-scoped subject; it carries no local authority by itself.
type Verified struct {
	Issuer       string    `json:"issuer"`
	CredentialID string    `json:"credentialId"`
	Subject      string    `json:"subject"`
	Kind         Kind      `json:"kind"`
	ExpiresAt    time.Time `json:"expiresAt"`
	// Session is an optional issuer session identifier; empty for API keys.
	Session string `json:"session,omitempty"`
}

// Caller is the protected resolution of one authenticated request. Active is
// true only when the issuer, binding target, principal node and credential are
// all active, the credential is unexpired and every field matches. A writer
// must refuse a Caller whose Active flag is false.
type Caller struct {
	Installation         string              `json:"installation"`
	Issuer               string              `json:"issuer"`
	Subject              string              `json:"subject"`
	Kind                 Kind                `json:"kind"`
	Principal            model.Ref           `json:"principal"`
	PrincipalType        string              `json:"principalType"`
	Actor                model.PrincipalRef  `json:"actor"`
	Sponsor              *model.PrincipalRef `json:"sponsor,omitempty"`
	SponsorPresent       bool                `json:"sponsorPresent"`
	CredentialID         string              `json:"credentialId"`
	CredentialGeneration uint64              `json:"credentialGeneration"`
	BindingGeneration    uint64              `json:"bindingGeneration"`
	IssuerGeneration     uint64              `json:"issuerGeneration"`
	NodeGeneration       uint64              `json:"nodeGeneration"`
	SponsorGeneration    uint64              `json:"sponsorGeneration,omitempty"`
	SessionGeneration    uint64              `json:"sessionGeneration"`
	Audience             string              `json:"audience"`
	ExpiresAt            time.Time           `json:"expiresAt"`
	Ceiling              Ceiling             `json:"ceiling"`
	Fields               map[string]string   `json:"fields,omitempty"`
	MemberOf             []model.Ref         `json:"memberOf,omitempty"`
	Active               bool                `json:"active"`
	Reason               Reason              `json:"reason,omitempty"`
	// Observed records the checkpoint generation of every deciding fact
	// (CallerKeys) at resolution; zero is an observed absence. Recheck
	// guards exactly these generations inside a writer's transaction.
	Observed Generations `json:"observed,omitempty"`
}

// Lookup resolves authenticated callers through the protected registry.
// Implementations hold no per-request state.
type Lookup interface {
	// Resolve maps one issuer-verified credential to its Caller from the
	// current protected registry state. Zero-authority outcomes return a
	// Caller with Active=false and a Reason, and a nil error; storage
	// failures return an error.
	Resolve(ctx context.Context, verified Verified, now time.Time) (Caller, error)
	// LockRequests returns the share read-fact locks on the issuer,
	// credential, binding and principal node facts of a resolved caller. A
	// writer joins them to its single sorted lock set before Head.
	LockRequests(caller Caller) ([]driver.LockRequest, error)
	// Recheck runs inside a writer's transaction after Lock and Head and
	// reads nothing: V1 forbids store or pool reads there. A caller resolved
	// inactive, or expired at now (half-open), returns a non-nil
	// *InactiveError and stages nothing. Otherwise it stages commit-time
	// checkpoint guards on exactly the generations recorded in
	// caller.Observed at resolution, so any registry change since then fails
	// the commit with driver.ErrCheckpointConflict. It never stages a write.
	Recheck(ctx context.Context, tx driver.WriteTx, caller Caller, now time.Time) (Caller, error)
}

// InactiveError reports a zero-authority recheck. It carries only the
// credential-free reason.
type InactiveError struct{ Reason Reason }

func (e *InactiveError) Error() string {
	return "principal: caller has zero authority (" + string(e.Reason) + ")"
}

// CallerKeys returns every protected checkpoint key that decides a resolved
// caller: issuer, credential, binding, principal node and, for an agent, the
// exact sponsor's node.
func CallerKeys(caller Caller) []string {
	verified := Verified{Issuer: caller.Issuer, CredentialID: caller.CredentialID, Subject: caller.Subject, Kind: caller.Kind}
	principal := caller.Principal
	keys := RecordKeys(caller.Installation, verified, &principal)
	if caller.Sponsor != nil {
		if ref, ok := SponsorNodeRef(*caller.Sponsor); ok {
			keys = append(keys, NodeKey(caller.Installation, ref))
		}
	}
	return keys
}

// SponsorNodeRef derives the branch-zero principal node a sponsor actor names.
func SponsorNodeRef(sponsor model.PrincipalRef) (model.Ref, bool) {
	kind := Kind(sponsor.Kind)
	if kind != KindUser && kind != KindService {
		return model.Ref{}, false
	}
	id, ok := strings.CutPrefix(sponsor.ID, string(kind)+":")
	if !ok || id == "" {
		return model.Ref{}, false
	}
	return model.RefByID(id, model.Natural64(0)), true
}

// CallerLockRequests is the default Lookup.LockRequests implementation.
func CallerLockRequests(caller Caller) ([]driver.LockRequest, error) {
	if caller.Installation == "" || !caller.Principal.IsID() {
		return nil, fmt.Errorf("principal: caller is not resolved")
	}
	var out []driver.LockRequest
	for _, key := range CallerKeys(caller) {
		lock, err := FactLock(key, driver.LockShare)
		if err != nil {
			return nil, err
		}
		out = append(out, lock)
	}
	return MergeLocks(out)
}

// IssuerKey, NodeKey, BindingKey and CredentialKey derive the host-owned
// checkpoint keys. Components are length framed so distinct tuples never
// share a key.
func IssuerKey(installation, issuer string) string {
	return KeyPrefix + "issuer/" + frame(installation, issuer)
}

func NodeKey(installation string, node model.Ref) string {
	return KeyPrefix + "node/" + frame(installation, node.ID, node.Branch.String())
}

func BindingKey(installation, issuer, subject string, kind Kind) string {
	return KeyPrefix + "binding/" + frame(installation, issuer, subject, string(kind))
}

func CredentialKey(installation, issuer, credentialID string) string {
	return KeyPrefix + "credential/" + frame(installation, issuer, credentialID)
}

// frame hashes length-framed components into a fixed-width key segment.
func frame(parts ...string) string {
	h := sha256.New()
	for _, part := range parts {
		fmt.Fprintf(h, "%d:%s;", len(part), part)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// FactLock returns the read-fact lock request that serializes access to one
// protected checkpoint key.
func FactLock(key string, mode driver.LockMode) (driver.LockRequest, error) {
	fact, err := driver.NewReadFact(key)
	if err != nil {
		return driver.LockRequest{}, err
	}
	return driver.LockRequest{Key: driver.LockKey{Kind: driver.LockReadFact, Fact: fact}, Mode: mode}, nil
}

// MergeLocks joins lock sets into one sorted, duplicate-free set. A key
// requested in both share and update mode is acquired for update.
func MergeLocks(sets ...[]driver.LockRequest) ([]driver.LockRequest, error) {
	byKey := map[string]driver.LockRequest{}
	for _, set := range sets {
		for _, request := range set {
			if err := request.Key.Validate(); err != nil {
				return nil, err
			}
			key := lockSortKey(request.Key)
			if existing, ok := byKey[key]; ok {
				if existing.Mode == driver.LockUpdate || request.Mode == driver.LockShare {
					continue
				}
			}
			byKey[key] = request
		}
	}
	keys := make([]string, 0, len(byKey))
	for key := range byKey {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	out := make([]driver.LockRequest, 0, len(keys))
	for _, key := range keys {
		out = append(out, byKey[key])
	}
	if err := driver.ValidateLockSet(out); err != nil {
		return nil, err
	}
	return out, nil
}

// lockSortKey mirrors the driver's (kind-rank, encoded-key) ordering.
func lockSortKey(key driver.LockKey) string {
	switch key.Kind {
	case driver.LockRecord:
		if key.Ref.IsID() {
			return "0:id:" + key.Ref.ID + ":" + key.Ref.Branch.String()
		}
		return "0:key:" + key.Ref.Key
	case driver.LockReadFact:
		return "1:" + string(key.Fact)
	case driver.LockSentinel:
		return "2:" + string(key.Sentinel)
	default:
		return "3:" + string(key.Derived.Table) + ":" + key.Derived.Key
	}
}

// StatementBytes is the canonical issuer-signed credential statement: every
// persisted credential field except the host-side Installation, Signature and
// Status. The issuer asserts the audience; the host records the installation.
func StatementBytes(c Credential) ([]byte, error) {
	statement := struct {
		Issuer         string              `json:"issuer"`
		ID             string              `json:"id"`
		Subject        string              `json:"subject"`
		Kind           Kind                `json:"kind"`
		Actor          model.PrincipalRef  `json:"actor"`
		Principal      model.Ref           `json:"principal"`
		Generation     uint64              `json:"generation"`
		Audience       string              `json:"audience"`
		IssuedAt       string              `json:"issuedAt"`
		ExpiresAt      string              `json:"expiresAt"`
		Sponsor        *model.PrincipalRef `json:"sponsor"`
		SponsorPresent bool                `json:"sponsorPresent"`
		Ceiling        Ceiling             `json:"ceiling"`
	}{
		Issuer: c.Issuer, ID: c.ID, Subject: c.Subject, Kind: c.Kind,
		Actor: c.Actor, Principal: c.Principal, Generation: c.Generation, Audience: c.Audience,
		IssuedAt: c.IssuedAt.UTC().Format(time.RFC3339Nano), ExpiresAt: c.ExpiresAt.UTC().Format(time.RFC3339Nano),
		Sponsor: c.Sponsor, SponsorPresent: c.SponsorPresent, Ceiling: normalizeCeiling(c.Ceiling),
	}
	return json.Marshal(statement)
}

func normalizeCeiling(c Ceiling) Ceiling {
	norm := func(in []string) []string {
		out := append([]string{}, in...)
		sort.Strings(out)
		return out
	}
	return Ceiling{Actions: norm(c.Actions), Resources: norm(c.Resources), Scopes: norm(c.Scopes), Delegation: norm(c.Delegation)}
}

// ActorFor derives the host-stamped executing actor for a principal node and
// admitted kind. An agent actor carries its exact verified sponsor.
func ActorFor(kind Kind, node model.Ref, sponsor *model.PrincipalRef) (model.PrincipalRef, error) {
	if !kind.Valid() || !node.IsID() || node.ID == "" || !node.Branch.IsZero() {
		return model.PrincipalRef{}, fmt.Errorf("principal: invalid actor derivation")
	}
	actor := model.PrincipalRef{Kind: string(kind), ID: string(kind) + ":" + node.ID}
	if kind == KindAgent {
		if sponsor == nil {
			return model.PrincipalRef{}, fmt.Errorf("principal: agent actor requires a sponsor")
		}
		copied := *sponsor
		actor.Sponsor = &copied
	}
	return actor, nil
}

func validName(value string) bool {
	return value != "" && len(value) <= 256 && strings.TrimSpace(value) == value && !strings.ContainsAny(value, "\x00\r\n\t")
}
