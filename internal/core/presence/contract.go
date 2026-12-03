// Package presence is the provisional V1 step-up presence contract: the
// humanPresence request carrier, the exact operation binding of a durable
// server-side challenge, the sealed WebAuthn assurance and the single-use
// consumption seam a protected writer calls inside its write transaction.
//
// Challenge, authenticator and owner-index records live in the store's
// checkpoint plane under the host-owned key namespace "presence/...". They
// never advance the graph head or appear in changesets, history, events or
// ordinary node reads, and no ordinary writer can stage them. A writer locks
// a challenge through the read fact named for its key, and the consumed mark
// is a checkpoint compare-and-set published atomically with that writer's
// commit.
package presence

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"strconv"
	"strings"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/principal"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/gowebpki/jcs"
)

// ModeVerifiedOperation is the only protected humanPresence mode.
const ModeVerifiedOperation = "verified_operation"

// MaxLifetime bounds every challenge; it is further capped by the
// credential and session deadline captured at issue.
const MaxLifetime = 5 * time.Minute

// Record kinds and the key prefix of the host-owned protected namespace.
const (
	ChallengeRecordKind      = "presence.challenge"
	AuthenticatorRecordKind  = "presence.authenticator"
	OwnerIndexRecordKind     = "presence.owner"
	KeyPrefix                = "presence/"
	maxChallengeIDLength     = 128
	maxParamsCanonicalLength = 1 << 20
)

// CodeHumanPresenceRequired is the only wire code for presence refusals.
// The model and wire error catalogs are closed, so every refusal uses this
// existing code (-32051, not retryable) and classifies itself through a
// closed details.class and details.reason pair.
const CodeHumanPresenceRequired model.ErrorCode = "human_presence_required"

// Class classifies a presence refusal.
type Class string

const (
	// ClassRequired: the request needs a present human and carries no
	// confirmed challenge (absent carrier or a challenge still pending).
	ClassRequired Class = "required"
	// ClassWrong: a malformed or non-verifying assertion or carrier.
	ClassWrong Class = "wrong"
	// ClassMissing: no assertion, or an unknown or absent challenge handle.
	ClassMissing Class = "missing"
	// ClassReplayed: a reused assertion, an already confirmed or consumed
	// challenge or a non-increasing signature counter.
	ClassReplayed Class = "replayed"
	// ClassStale: an expired challenge or one bound to another request,
	// actor, credential, binding, issuer or person state.
	ClassStale Class = "stale"
)

// Refusal returns a typed, credential-free presence refusal. It changes no
// authority; callers return it before staging any write.
func Refusal(class Class, reason string) *model.Error {
	return &model.Error{
		Message:      "human presence check required",
		Data:         model.ErrorData{Code: CodeHumanPresenceRequired, Details: map[string]any{"class": string(class), "reason": reason}},
		NotRetryable: true,
	}
}

// RefusalOf extracts the class and reason of a presence refusal.
func RefusalOf(err error) (Class, string, bool) {
	var failure *model.Error
	if !errors.As(err, &failure) || failure == nil || failure.Data.Code != CodeHumanPresenceRequired {
		return "", "", false
	}
	class, _ := failure.Data.Details["class"].(string)
	reason, _ := failure.Data.Details["reason"].(string)
	return Class(class), reason, true
}

// Carrier is the humanPresence request carrier on protected methods:
// {"mode":"verified_operation","challengeId":"<opaque>"}.
type Carrier struct {
	Mode        string `json:"mode"`
	ChallengeID string `json:"challengeId"`
}

// ParseCarrier strictly decodes an optional humanPresence member. Absent or
// JSON null returns present=false. Any other shape, unknown member or mode is
// a typed refusal; a carrier never names an actor or confers authority.
func ParseCarrier(raw json.RawMessage) (Carrier, bool, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return Carrier{}, false, nil
	}
	var c Carrier
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return Carrier{}, false, Refusal(ClassWrong, "carrier_malformed")
	}
	if dec.More() {
		return Carrier{}, false, Refusal(ClassWrong, "carrier_malformed")
	}
	if c.Mode != ModeVerifiedOperation {
		return Carrier{}, false, Refusal(ClassWrong, "carrier_mode")
	}
	if !ValidChallengeID(c.ChallengeID) {
		return Carrier{}, false, Refusal(ClassMissing, "challenge_absent")
	}
	return c, true, nil
}

// RequireCarrier is ParseCarrier for a request that needs a present human: an
// absent carrier refuses with class required (human_presence_required).
func RequireCarrier(raw json.RawMessage) (Carrier, error) {
	carrier, present, err := ParseCarrier(raw)
	if err != nil {
		return Carrier{}, err
	}
	if !present {
		return Carrier{}, Refusal(ClassRequired, "carrier_absent")
	}
	return carrier, nil
}

// ValidChallengeID reports whether id is a syntactically admissible opaque
// challenge handle.
func ValidChallengeID(id string) bool {
	if id == "" || len(id) > maxChallengeIDLength {
		return false
	}
	for _, r := range id {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
			return false
		}
	}
	return true
}

// GateBinding binds a challenge to one gate statement when supplied.
type GateBinding struct {
	Ref            model.Ref `json:"ref"`
	Epoch          uint64    `json:"epoch"`
	Statement      string    `json:"statement"`
	PolicyDigest   string    `json:"policyDigest"`
	WorkloadDigest string    `json:"workloadDigest"`
}

// Binding is the exact operation a challenge authorizes. The writer rebuilds
// it from the actual request, authenticated caller and live credential state
// and requires byte-equal canonical bindings.
type Binding struct {
	Store                string             `json:"store"`
	Incarnation          string             `json:"incarnation"`
	Installation         string             `json:"installation"`
	Method               string             `json:"method"`
	ParamsDigest         string             `json:"paramsDigest"`
	ExpectDigest         string             `json:"expectDigest"`
	IdempotencyKey       string             `json:"idempotencyKey"`
	Scope                string             `json:"scope,omitempty"`
	Gate                 *GateBinding       `json:"gate,omitempty"`
	Actor                model.PrincipalRef `json:"actor"`
	Person               model.Ref          `json:"person"`
	Issuer               string             `json:"issuer"`
	Subject              string             `json:"subject"`
	CredentialID         string             `json:"credentialId"`
	CredentialGeneration uint64             `json:"credentialGeneration"`
	Session              string             `json:"session,omitempty"`
	SessionGeneration    uint64             `json:"sessionGeneration"`
	BindingGeneration    uint64             `json:"bindingGeneration"`
	IssuerGeneration     uint64             `json:"issuerGeneration"`
}

// Validate checks that every mandatory binding field is present.
func (b Binding) Validate() error {
	for name, value := range map[string]string{
		"store": b.Store, "incarnation": b.Incarnation, "installation": b.Installation,
		"method": b.Method, "paramsDigest": b.ParamsDigest, "expectDigest": b.ExpectDigest,
		"idempotencyKey": b.IdempotencyKey, "issuer": b.Issuer, "subject": b.Subject, "credentialId": b.CredentialID,
	} {
		if strings.TrimSpace(value) == "" {
			return fmt.Errorf("presence binding %s is required", name)
		}
	}
	if b.Actor.Kind != "user" || b.Actor.Sponsor != nil || len(b.Actor.Caveats) != 0 || !strings.HasPrefix(b.Actor.ID, "user:") {
		return fmt.Errorf("presence binding actor must be a directly authenticated user")
	}
	if !b.Person.IsID() || b.Person.ID == "" || !b.Person.Branch.IsZero() {
		return fmt.Errorf("presence binding person must be a branch-zero node")
	}
	if b.CredentialGeneration == 0 || b.BindingGeneration == 0 || b.IssuerGeneration == 0 {
		return fmt.Errorf("presence binding generations are required")
	}
	if b.Gate != nil {
		g := b.Gate
		if !g.Ref.IsID() || g.Ref.ID == "" || g.Epoch == 0 || g.Statement == "" || g.PolicyDigest == "" || g.WorkloadDigest == "" {
			return fmt.Errorf("presence gate binding is incomplete")
		}
	}
	return nil
}

// Normalized returns b with every branch-zero ref in one canonical form, so
// a ref decoded from the wire ({"id":"x"}) and one built in Go
// (model.RefByID("x", model.Natural64(0))) bind identically.
func (b Binding) Normalized() Binding {
	b.Person = normalizeRef(b.Person)
	if b.Gate != nil {
		g := *b.Gate
		g.Ref = normalizeRef(g.Ref)
		b.Gate = &g
	}
	return b
}

func normalizeRef(r model.Ref) model.Ref {
	if r.IsID() && r.Branch.IsZero() {
		return model.RefByID(r.ID, model.Natural64(0))
	}
	return r
}

// Canonical returns the canonical JSON bytes of b with refs normalized.
func (b Binding) Canonical() ([]byte, error) {
	raw, err := json.Marshal(b.Normalized())
	if err != nil {
		return nil, err
	}
	return jcs.Transform(raw)
}

// Digest is the SHA-256 hex digest of the canonical binding.
func (b Binding) Digest() (string, error) {
	canonical, err := b.Canonical()
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canonical)
	return hex.EncodeToString(sum[:]), nil
}

// Equal reports exact canonical equality of two bindings.
func (b Binding) Equal(other Binding) bool {
	left, err := b.Canonical()
	if err != nil {
		return false
	}
	right, err := other.Canonical()
	return err == nil && bytes.Equal(left, right)
}

// RequestDigests canonicalizes protected request params with RFC 8785 JSON.
// paramsDigest covers every member except humanPresence and _meta;
// expectDigest covers the expect member (JSON null when absent). RFC 8785
// serializes numbers as IEEE-754 doubles, so params holding a number that
// a double cannot represent exactly are refused (I-JSON): two different
// requests can never share a digest.
func RequestDigests(params json.RawMessage) (paramsDigest, expectDigest string, err error) {
	if len(params) > maxParamsCanonicalLength {
		return "", "", fmt.Errorf("presence: params too large")
	}
	if err := exactNumbers(params); err != nil {
		return "", "", err
	}
	var members map[string]json.RawMessage
	dec := json.NewDecoder(bytes.NewReader(params))
	dec.UseNumber()
	if err := dec.Decode(&members); err != nil || members == nil {
		return "", "", fmt.Errorf("presence: params must be a JSON object")
	}
	delete(members, "humanPresence")
	delete(members, "_meta")
	expect, ok := members["expect"]
	if !ok {
		expect = json.RawMessage("null")
	}
	paramsRaw, err := json.Marshal(members)
	if err != nil {
		return "", "", err
	}
	paramsCanonical, err := jcs.Transform(paramsRaw)
	if err != nil {
		return "", "", err
	}
	expectCanonical, err := jcs.Transform(expect)
	if err != nil {
		return "", "", err
	}
	p := sha256.Sum256(paramsCanonical)
	e := sha256.Sum256(expectCanonical)
	return hex.EncodeToString(p[:]), hex.EncodeToString(e[:]), nil
}

// State is the lifecycle of a challenge record.
type State string

const (
	StatePending   State = "pending"
	StateConfirmed State = "confirmed"
	StateConsumed  State = "consumed"
)

// Assurance is the sealed server-side result of a verified ceremony.
type Assurance struct {
	Verifier         string    `json:"verifier"`
	CredentialID     string    `json:"credentialId"`
	SignCount        uint32    `json:"signCount"`
	UserPresent      bool      `json:"userPresent"`
	UserVerified     bool      `json:"userVerified"`
	RPID             string    `json:"rpId"`
	Origin           string    `json:"origin"`
	ConfirmedAt      time.Time `json:"confirmedAt"`
	AssertionDigest  string    `json:"assertionDigest"`
	ClientDataDigest string    `json:"clientDataDigest"`
}

// ConsumptionMark is stored on a consumed challenge record.
type ConsumptionMark struct {
	ConsumedAt    time.Time `json:"consumedAt"`
	Method        string    `json:"method"`
	BindingDigest string    `json:"bindingDigest"`
}

// Challenge is the durable protected challenge record.
type Challenge struct {
	ID               string           `json:"id"`
	Binding          Binding          `json:"binding"`
	BindingDigest    string           `json:"bindingDigest"`
	Nonce            string           `json:"nonce"`
	RPID             string           `json:"rpId"`
	Origin           string           `json:"origin"`
	AllowCredentials []string         `json:"allowCredentials"`
	IssuedAt         time.Time        `json:"issuedAt"`
	ExpiresAt        time.Time        `json:"expiresAt"`
	State            State            `json:"state"`
	Assurance        *Assurance       `json:"assurance,omitempty"`
	Consumption      *ConsumptionMark `json:"consumption,omitempty"`
}

// Consumption is returned to the committing writer for its private receipt.
type Consumption struct {
	ChallengeID   string    `json:"challengeId"`
	Binding       Binding   `json:"binding"`
	BindingDigest string    `json:"bindingDigest"`
	Assurance     Assurance `json:"assurance"`
	IssuedAt      time.Time `json:"issuedAt"`
	ExpiresAt     time.Time `json:"expiresAt"`
	ConsumedAt    time.Time `json:"consumedAt"`
	DryRun        bool      `json:"dryRun,omitempty"`
}

// Seam is the single-use consumption API a protected writer uses around its
// own driver.WriteTx. V1 forbids store or pool reads inside a write
// transaction after Lock/Head, so consumption is planned first:
//
//  1. Before opening its transaction, the writer calls Plan, which loads the
//     challenge and the principal facts and records their generations.
//  2. The writer merges plan.LockRequests() into its single sorted lock set,
//     opens the transaction, locks, and takes Head.
//  3. It calls Consume (or Check for a dry run) on the plan. Consume reads
//     nothing: it decides every refusal from the planned observation with
//     the clock sampled inside the transaction, then stages a checkpoint
//     compare-and-set of the consumed mark on the planned challenge
//     generation plus ExpectCheckpoint guards on the planned principal
//     generations. These publish atomically with the writer's commit, and
//     the writer adds no change record for them.
//
// If anything planned changed before the commit, the commit fails with
// driver.ErrCheckpointConflict and the writer replans. A rollback or failed
// commit leaves the same unexpired challenge usable.
type Seam interface {
	// Plan validates the inputs and observes the challenge and principal
	// facts. It returns input refusals (absent handle, non-human or
	// incomplete binding) and storage errors only.
	Plan(ctx context.Context, challengeID string, want Binding) (Plan, error)
	// Consume verifies the planned challenge is confirmed, unconsumed and
	// unexpired, bound to exactly want (same actor), and that the planned
	// credential, binding, issuer and person state is active with the same
	// generations, then stages the consumed mark and the guards.
	Consume(ctx context.Context, tx driver.WriteTx, plan Plan) (Consumption, error)
	// Check performs every Consume check and stages nothing (dry run).
	Check(ctx context.Context, tx driver.WriteTx, plan Plan) (Consumption, error)
}

// Plan is the pre-transaction observation of one consumption. Its zero value
// is not usable; obtain one from Seam.Plan.
type Plan struct {
	service      *Service
	challengeID  string
	want         Binding
	locks        []driver.LockRequest
	challenge    *Challenge
	challengeGen uint64
	records      principal.Records
	facts        principal.Generations
}

// LockRequests returns the update read-fact lock on the challenge and the
// share read-fact locks on the credential, binding, issuer and person facts.
// The writer merges them (principal.MergeLocks) into its one lock set.
func (p Plan) LockRequests() []driver.LockRequest {
	return append([]driver.LockRequest(nil), p.locks...)
}

// ChallengeID returns the planned challenge handle.
func (p Plan) ChallengeID() string { return p.challengeID }

// ChallengeKey derives the protected checkpoint key of a challenge ID. The
// key is a digest, so it never reveals the opaque challenge handle.
func ChallengeKey(id string) string {
	return KeyPrefix + "challenge/" + digestParts("challenge", id)
}

// AuthenticatorKey derives the protected checkpoint key of an enrolled
// WebAuthn credential.
func AuthenticatorKey(installation, rpID, credentialID string) string {
	return KeyPrefix + "authenticator/" + digestParts(installation, rpID, credentialID)
}

// OwnerIndexKey derives the protected checkpoint key listing one person's
// enrolled credential IDs for a relying party.
func OwnerIndexKey(installation, rpID string, owner model.Ref) string {
	return KeyPrefix + "owner/" + digestParts(installation, rpID, owner.ID, owner.Branch.String())
}

func digestParts(parts ...string) string {
	h := sha256.New()
	for _, part := range parts {
		fmt.Fprintf(h, "%d:%s;", len(part), part)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// exactNumbers refuses any JSON number that does not round-trip exactly
// through an IEEE-754 double.
func exactNumbers(raw json.RawMessage) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	for {
		token, err := dec.Token()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("presence: params are not valid JSON")
		}
		number, ok := token.(json.Number)
		if !ok {
			continue
		}
		exact, ok := new(big.Rat).SetString(number.String())
		if !ok {
			return fmt.Errorf("presence: params hold an invalid number")
		}
		f, err := strconv.ParseFloat(number.String(), 64)
		if err != nil {
			return fmt.Errorf("presence: params hold a number outside the double range")
		}
		rounded, ok := new(big.Rat).SetString(strconv.FormatFloat(f, 'g', -1, 64))
		if !ok || exact.Cmp(rounded) != 0 {
			return fmt.Errorf("presence: params hold a number a double cannot represent exactly")
		}
	}
}
