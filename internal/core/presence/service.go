package presence

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/principal"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// ServiceConfig is trusted composition-root state. Store and Lease are
// borrowed. Nothing here is selectable by a caller.
type ServiceConfig struct {
	Installation string
	Store        driver.Store
	Lease        driver.ActiveLease
	RelyingParty RelyingParty
	// Operators is the trusted operator key set for offline enrollment.
	Operators OperatorTrust
	// Registry resolves and rechecks the protected caller binding.
	Registry *principal.Registry
	// Methods lists the protected methods a challenge may bind.
	Methods []string
	// HumanTypes lists the declared principal node types that may perform a
	// presence ceremony (for example "human").
	HumanTypes []string
	// Now is the host clock; nil uses time.Now.
	Now func() time.Time
	// Random is the entropy source; nil uses crypto/rand.
	Random io.Reader
	// Gate optionally admits each protected commit (challenge issue,
	// confirmation, enrollment) through the owner's fence.
	Gate principal.CommitGate
}

// Service owns challenge issue, verified completion, offline enrollment and
// the single-use consumption seam. It holds no per-request state.
type Service struct {
	installation string
	store        driver.Store
	checkpoints  driver.CheckpointStore
	lease        driver.ActiveLease
	rp           RelyingParty
	operators    OperatorTrust
	registry     *principal.Registry
	methods      map[string]bool
	humanTypes   map[string]bool
	now          func() time.Time
	random       io.Reader
	gate         principal.CommitGate
}

var _ Seam = (*Service)(nil)

// EnrollmentPrincipal is the reserved host identity of the offline
// enrollment route.
var EnrollmentPrincipal = model.PrincipalRef{Kind: "system", ID: "presence-enrollment"}

// NewService validates and binds a presence service.
func NewService(config ServiceConfig) (*Service, error) {
	if config.Installation == "" || config.Store == nil || config.Lease == nil || config.Registry == nil {
		return nil, fmt.Errorf("presence: installation, store, lease and registry are required")
	}
	if config.Registry.Installation() != config.Installation {
		return nil, fmt.Errorf("presence: registry serves another installation")
	}
	if err := config.RelyingParty.Validate(); err != nil {
		return nil, err
	}
	checkpoints, ok := config.Store.(driver.CheckpointStore)
	if !ok {
		return nil, fmt.Errorf("presence: the store has no checkpoint plane: %w", driver.ErrUnsupported)
	}
	if len(config.Methods) == 0 || len(config.HumanTypes) == 0 {
		return nil, fmt.Errorf("presence: protected methods and human principal types are required")
	}
	s := &Service{
		installation: config.Installation, store: config.Store, checkpoints: checkpoints, lease: config.Lease,
		rp: config.RelyingParty, operators: config.Operators, registry: config.Registry,
		methods: map[string]bool{}, humanTypes: map[string]bool{}, now: config.Now, random: config.Random, gate: config.Gate,
	}
	s.rp.Origins = append([]string(nil), config.RelyingParty.Origins...)
	s.operators.Keys = append(s.operators.Keys[:0:0], config.Operators.Keys...)
	for _, method := range config.Methods {
		if method == "" {
			return nil, fmt.Errorf("presence: empty protected method")
		}
		s.methods[method] = true
	}
	for _, typ := range config.HumanTypes {
		s.humanTypes[typ] = true
	}
	if s.now == nil {
		s.now = time.Now
	}
	if s.random == nil {
		s.random = rand.Reader
	}
	return s, nil
}

// LeaseLost reports whether the service's store lease has been lost.
func (s *Service) LeaseLost() bool {
	select {
	case <-s.lease.Lost():
		return true
	default:
		return false
	}
}

// Uses reports whether the service is bound to exactly this store and lease.
func (s *Service) Uses(store driver.Store, lease driver.ActiveLease) bool {
	return s.store == store && s.lease == lease && s.registry.Uses(store, lease)
}

// RelyingParty returns the configured relying party.
func (s *Service) RelyingParty() RelyingParty { return s.rp }

// Installation returns the installation the service serves.
func (s *Service) Installation() string { return s.installation }

// BeginRequest names the exact protected operation a challenge authorizes.
type BeginRequest struct {
	Method         string
	Params         json.RawMessage
	IdempotencyKey string
	Scope          string
	Gate           *GateBinding
}

// Begun is the result of a successful auth.stepUp.begin.
type Begun struct {
	ChallengeID   string
	IssuedAt      time.Time
	ExpiresAt     time.Time
	Options       RequestOptions
	Binding       Binding
	BindingDigest string
}

// ownerIndex lists one person's enrolled credential IDs.
type ownerIndex struct {
	Installation  string    `json:"installation"`
	RPID          string    `json:"rpId"`
	Owner         model.Ref `json:"owner"`
	CredentialIDs []string  `json:"credentialIds"`
}

func (s *Service) eligibleHuman(caller principal.Caller) error {
	if !caller.Active {
		return Refusal(ClassWrong, "actor_inactive")
	}
	if caller.Kind != principal.KindUser || caller.Sponsor != nil || caller.SponsorPresent || !s.humanTypes[caller.PrincipalType] ||
		caller.Actor.Kind != "user" || caller.Actor.Sponsor != nil || len(caller.Actor.Caveats) != 0 {
		return Refusal(ClassWrong, "actor_not_human")
	}
	return nil
}

func (s *Service) callerKeys(binding Binding) []string {
	verified := principal.Verified{Issuer: binding.Issuer, CredentialID: binding.CredentialID, Subject: binding.Subject, Kind: principal.KindUser}
	person := binding.Person
	return principal.RecordKeys(s.installation, verified, &person)
}

// evaluateBinding re-resolves the binding's credential from loaded protected
// checkpoints and requires the same active actor and generations.
func (s *Service) evaluateBinding(current map[string]driver.Checkpoint, binding Binding, now time.Time) error {
	keys := s.callerKeys(binding)
	var rec principal.Records
	decoders := []struct {
		key  string
		kind string
		out  any
	}{
		{keys[0], principal.IssuerRecordKind, &rec.Issuer},
		{keys[1], principal.CredentialRecordKind, &rec.Credential},
		{keys[2], principal.BindingRecordKind, &rec.Binding},
		{keys[3], principal.NodeRecordKind, &rec.Node},
	}
	for _, d := range decoders {
		cp := current[d.key]
		if cp.Generation == 0 {
			continue
		}
		var err error
		switch out := d.out.(type) {
		case **principal.Issuer:
			*out = new(principal.Issuer)
			err = principal.DecodeAs(cp.Payload, d.kind, *out)
		case **principal.Credential:
			*out = new(principal.Credential)
			err = principal.DecodeAs(cp.Payload, d.kind, *out)
		case **principal.Binding:
			*out = new(principal.Binding)
			err = principal.DecodeAs(cp.Payload, d.kind, *out)
		case **principal.Node:
			*out = new(principal.Node)
			err = principal.DecodeAs(cp.Payload, d.kind, *out)
		}
		if err != nil {
			return err
		}
	}
	verified := principal.Verified{Issuer: binding.Issuer, CredentialID: binding.CredentialID, Subject: binding.Subject, Kind: principal.KindUser}
	caller := principal.Evaluate(s.installation, verified, rec, now)
	return compareCaller(caller, binding)
}

func compareCaller(caller principal.Caller, binding Binding) error {
	if !caller.Active {
		return Refusal(ClassStale, "credential_"+string(caller.Reason))
	}
	if !samePrincipal(caller.Actor, binding.Actor) || caller.Principal.ID != binding.Person.ID || !caller.Principal.Branch.IsZero() {
		return Refusal(ClassStale, "actor_mismatch")
	}
	if caller.CredentialGeneration != binding.CredentialGeneration || caller.BindingGeneration != binding.BindingGeneration ||
		caller.IssuerGeneration != binding.IssuerGeneration {
		return Refusal(ClassStale, "generation_mismatch")
	}
	return nil
}

func samePrincipal(a, b model.PrincipalRef) bool {
	left, err := json.Marshal(a)
	if err != nil {
		return false
	}
	right, err := json.Marshal(b)
	return err == nil && string(left) == string(right)
}

// Begin issues a durable challenge bound to one exact protected operation for
// an authenticated, active, directly bound human caller.
func (s *Service) Begin(ctx context.Context, caller principal.Caller, req BeginRequest) (Begun, error) {
	if err := s.eligibleHuman(caller); err != nil {
		return Begun{}, err
	}
	if !s.methods[req.Method] {
		return Begun{}, invalidParams("method is not a protected step-up operation")
	}
	if !validKey(req.IdempotencyKey) {
		return Begun{}, invalidParams("idempotencyKey is required")
	}
	paramsDigest, expectDigest, err := RequestDigests(req.Params)
	if err != nil {
		return Begun{}, invalidParams("params must be a JSON object")
	}
	if req.Gate != nil {
		g := *req.Gate
		if !g.Ref.IsID() || g.Ref.ID == "" || !g.Ref.Branch.IsZero() || g.Epoch == 0 || g.Statement == "" || g.PolicyDigest == "" || g.WorkloadDigest == "" {
			return Begun{}, invalidParams("gate binding is incomplete")
		}
	}
	meta, err := s.store.Meta(ctx)
	if err != nil {
		return Begun{}, err
	}
	binding := Binding{
		Store: string(meta.StoreID), Incarnation: meta.Incarnation, Installation: s.installation,
		Method: req.Method, ParamsDigest: paramsDigest, ExpectDigest: expectDigest, IdempotencyKey: req.IdempotencyKey,
		Scope: req.Scope, Gate: req.Gate, Actor: caller.Actor, Person: caller.Principal,
		Issuer: caller.Issuer, Subject: caller.Subject, CredentialID: caller.CredentialID,
		CredentialGeneration: caller.CredentialGeneration, BindingGeneration: caller.BindingGeneration,
		IssuerGeneration: caller.IssuerGeneration,
	}
	binding = binding.Normalized()
	if err := binding.Validate(); err != nil {
		return Begun{}, invalidParams(err.Error())
	}
	digest, err := binding.Digest()
	if err != nil {
		return Begun{}, err
	}
	var nonce [32]byte
	var handle [32]byte
	if _, err := io.ReadFull(s.random, nonce[:]); err != nil {
		return Begun{}, err
	}
	if _, err := io.ReadFull(s.random, handle[:]); err != nil {
		return Begun{}, err
	}
	id := base64.RawURLEncoding.EncodeToString(handle[:])
	challengeKey := ChallengeKey(id)
	indexKey := OwnerIndexKey(s.installation, s.rp.ID, caller.Principal)
	guards := append([]string{indexKey}, s.callerKeys(binding)...)
	var out Begun
	_, err = principal.RunProtectedWrite(ctx, s.store, s.lease, s.now, principal.ProtectedWrite{
		Gate:      s.gate,
		Principal: caller.Actor,
		Update:    []string{challengeKey},
		Guard:     guards,
		Stage: func(_ context.Context, current map[string]driver.Checkpoint, now time.Time) (map[string][]byte, error) {
			if current[challengeKey].Generation != 0 {
				return nil, fmt.Errorf("presence: challenge handle collision")
			}
			if err := s.evaluateBinding(current, binding, now); err != nil {
				return nil, err
			}
			allow, err := s.ownerCredentials(current[indexKey], caller.Principal)
			if err != nil {
				return nil, err
			}
			if len(allow) == 0 {
				return nil, Refusal(ClassMissing, "no_enrolled_authenticator")
			}
			expires := now.Add(MaxLifetime)
			if caller.ExpiresAt.Before(expires) {
				expires = caller.ExpiresAt
			}
			// A challenge needs at least one whole millisecond of life: the
			// WebAuthn timeout is in milliseconds and must be at least 1.
			if expires.Sub(now) < time.Millisecond {
				return nil, Refusal(ClassStale, "credential_deadline")
			}
			challenge := Challenge{
				ID: id, Binding: binding, BindingDigest: digest, Nonce: base64.RawURLEncoding.EncodeToString(nonce[:]),
				RPID: s.rp.ID, Origin: s.rp.Origins[0], AllowCredentials: allow,
				IssuedAt: now, ExpiresAt: expires.UTC(), State: StatePending,
			}
			payload, err := principal.EncodeEnvelope(ChallengeRecordKind, challenge)
			if err != nil {
				return nil, err
			}
			options := s.rp.Options(nonce[:], allow)
			if remaining := expires.Sub(now).Milliseconds(); remaining < options.Timeout {
				options.Timeout = remaining
			}
			out = Begun{ChallengeID: id, IssuedAt: now, ExpiresAt: challenge.ExpiresAt, Options: options, Binding: binding, BindingDigest: digest}
			return map[string][]byte{challengeKey: payload}, nil
		},
	})
	if err != nil {
		return Begun{}, err
	}
	return out, nil
}

func (s *Service) ownerCredentials(cp driver.Checkpoint, owner model.Ref) ([]string, error) {
	if cp.Generation == 0 {
		return nil, nil
	}
	var index ownerIndex
	if err := principal.DecodeAs(cp.Payload, OwnerIndexRecordKind, &index); err != nil {
		return nil, err
	}
	if index.Installation != s.installation || index.RPID != s.rp.ID || index.Owner.ID != owner.ID {
		return nil, fmt.Errorf("presence: owner index does not match its key")
	}
	return append([]string(nil), index.CredentialIDs...), nil
}

// Complete is the verifier callback from the trusted confirmation surface.
// The completing caller must be the challenge's own actor. It verifies the
// WebAuthn assertion and seals the confirmed assurance and the new signature
// counter server-side in one protected write; every refusal writes nothing.
func (s *Service) Complete(ctx context.Context, caller principal.Caller, challengeID string, assertion AssertionResponse) (Assurance, error) {
	if !ValidChallengeID(challengeID) {
		return Assurance{}, Refusal(ClassMissing, "challenge_absent")
	}
	if assertion.ID == "" && assertion.RawID == "" && assertion.Response == (AssertionEnvelope{}) && assertion.Type == "" {
		return Assurance{}, Refusal(ClassMissing, "assertion_absent")
	}
	challengeKey := ChallengeKey(challengeID)
	pre, err := s.checkpoints.LoadCheckpoint(ctx, challengeKey)
	if err != nil {
		return Assurance{}, err
	}
	if pre.Generation == 0 {
		return Assurance{}, Refusal(ClassMissing, "challenge_unknown")
	}
	var seen Challenge
	if err := principal.DecodeAs(pre.Payload, ChallengeRecordKind, &seen); err != nil {
		return Assurance{}, err
	}
	// Only the challenge's own actor learns anything about it: any other
	// caller gets exactly the unknown-handle refusal, before any check of
	// the submitted credential. Checking the allow list before any lock also
	// keeps caller-chosen credential IDs from creating lock state.
	if !caller.Active || !samePrincipal(caller.Actor, seen.Binding.Actor) {
		return Assurance{}, Refusal(ClassMissing, "challenge_unknown")
	}
	if _, err := decodeB64URL(assertion.ID, maxCredentialID); err != nil || assertion.ID == "" {
		return Assurance{}, Refusal(ClassWrong, "credential_id")
	}
	if !containsExact(seen.AllowCredentials, assertion.ID) {
		return Assurance{}, Refusal(ClassWrong, "credential_not_allowed")
	}
	authKey := AuthenticatorKey(s.installation, s.rp.ID, assertion.ID)
	guards := s.callerKeys(seen.Binding)
	// Read the store identity before the transaction: nothing reads the
	// store after Lock/Head.
	meta, err := s.store.Meta(ctx)
	if err != nil {
		return Assurance{}, err
	}
	var out Assurance
	_, err = principal.RunProtectedWrite(ctx, s.store, s.lease, s.now, principal.ProtectedWrite{
		Gate:      s.gate,
		Principal: caller.Actor,
		Update:    []string{challengeKey, authKey},
		Guard:     guards,
		Stage: func(_ context.Context, current map[string]driver.Checkpoint, now time.Time) (map[string][]byte, error) {
			var challenge Challenge
			if err := principal.DecodeAs(current[challengeKey].Payload, ChallengeRecordKind, &challenge); err != nil {
				return nil, err
			}
			if challenge.ID != challengeID || challenge.BindingDigest != seen.BindingDigest {
				return nil, Refusal(ClassMissing, "challenge_unknown")
			}
			// Only the challenge's own actor learns anything about it: any
			// other caller gets the same refusal as an unknown handle.
			if !caller.Active || !samePrincipal(caller.Actor, challenge.Binding.Actor) {
				return nil, Refusal(ClassMissing, "challenge_unknown")
			}
			switch challenge.State {
			case StatePending:
			case StateConfirmed:
				return nil, Refusal(ClassReplayed, "challenge_confirmed")
			default:
				return nil, Refusal(ClassReplayed, "challenge_consumed")
			}
			if !now.Before(challenge.ExpiresAt) {
				return nil, Refusal(ClassStale, "challenge_expired")
			}
			if string(meta.StoreID) != challenge.Binding.Store || meta.Incarnation != challenge.Binding.Incarnation {
				return nil, Refusal(ClassStale, "incarnation_changed")
			}
			if err := s.evaluateBinding(current, challenge.Binding, now); err != nil {
				return nil, err
			}
			if current[authKey].Generation == 0 {
				return nil, Refusal(ClassWrong, "credential_unknown")
			}
			var enrolled Authenticator
			if err := principal.DecodeAs(current[authKey].Payload, AuthenticatorRecordKind, &enrolled); err != nil {
				return nil, err
			}
			nonce, err := base64.RawURLEncoding.DecodeString(challenge.Nonce)
			if err != nil {
				return nil, err
			}
			if digest := assertionDigest(assertion); digest != "" && digest == enrolled.LastAssertionDigest {
				return nil, Refusal(ClassReplayed, "assertion_reused")
			}
			verified, err := s.rp.VerifyAssertion(Expectation{Challenge: nonce, AllowCredentials: challenge.AllowCredentials, Owner: challenge.Binding.Person}, enrolled, assertion)
			if err != nil {
				return nil, err
			}
			assurance := Assurance{
				Verifier: "webauthn", CredentialID: verified.CredentialID, SignCount: verified.SignCount,
				UserPresent: verified.UserPresent, UserVerified: verified.UserVerified, RPID: verified.RPID,
				Origin: verified.Origin, ConfirmedAt: now, AssertionDigest: verified.AssertionDigest,
				ClientDataDigest: verified.ClientDataDigest,
			}
			challenge.State = StateConfirmed
			challenge.Assurance = &assurance
			enrolled.SignCount = verified.SignCount
			enrolled.LastAssertionDigest = assertionDigest(assertion)
			challengePayload, err := principal.EncodeEnvelope(ChallengeRecordKind, challenge)
			if err != nil {
				return nil, err
			}
			authPayload, err := principal.EncodeEnvelope(AuthenticatorRecordKind, enrolled)
			if err != nil {
				return nil, err
			}
			out = assurance
			return map[string][]byte{challengeKey: challengePayload, authKey: authPayload}, nil
		},
	})
	if err != nil {
		return Assurance{}, err
	}
	return out, nil
}

// assertionDigest identifies the exact submitted assertion bytes.
func assertionDigest(a AssertionResponse) string {
	if a.ID == "" {
		return ""
	}
	h := sha256.New()
	for _, part := range []string{a.ID, a.Response.ClientDataJSON, a.Response.AuthenticatorData, a.Response.Signature} {
		fmt.Fprintf(h, "%d:%s;", len(part), part)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// Enroll is the trusted offline host route that admits one WebAuthn
// credential on an operator-signed enrollment statement. It is not a public
// method. The owner must be an active registered human principal node.
func (s *Service) Enroll(ctx context.Context, canonical, signature []byte) (Authenticator, error) {
	enrolled, err := s.operators.VerifyEnrollment(canonical, signature, s.rp, s.installation, s.now())
	if err != nil {
		return Authenticator{}, err
	}
	authKey := AuthenticatorKey(s.installation, s.rp.ID, enrolled.CredentialID)
	indexKey := OwnerIndexKey(s.installation, s.rp.ID, enrolled.Owner)
	nodeKey := principal.NodeKey(s.installation, enrolled.Owner)
	var out Authenticator
	_, err = principal.RunProtectedWrite(ctx, s.store, s.lease, s.now, principal.ProtectedWrite{
		Gate:      s.gate,
		Principal: EnrollmentPrincipal,
		Update:    []string{authKey, indexKey},
		Guard:     []string{nodeKey},
		Stage: func(_ context.Context, current map[string]driver.Checkpoint, now time.Time) (map[string][]byte, error) {
			if current[authKey].Generation != 0 {
				return nil, fmt.Errorf("presence: credential is already enrolled")
			}
			if current[nodeKey].Generation == 0 {
				return nil, fmt.Errorf("presence: enrollment owner is not a registered principal")
			}
			var node principal.Node
			if err := principal.DecodeAs(current[nodeKey].Payload, principal.NodeRecordKind, &node); err != nil {
				return nil, err
			}
			if node.Status != principal.StatusActive || !s.humanTypes[node.Type] {
				return nil, fmt.Errorf("presence: enrollment owner is not an active human principal")
			}
			index := ownerIndex{Installation: s.installation, RPID: s.rp.ID, Owner: enrolled.Owner}
			if current[indexKey].Generation != 0 {
				if err := principal.DecodeAs(current[indexKey].Payload, OwnerIndexRecordKind, &index); err != nil {
					return nil, err
				}
			}
			index.CredentialIDs = append(index.CredentialIDs, enrolled.CredentialID)
			sort.Strings(index.CredentialIDs)
			enrolled.EnrolledAt = now
			authPayload, err := principal.EncodeEnvelope(AuthenticatorRecordKind, enrolled)
			if err != nil {
				return nil, err
			}
			indexPayload, err := principal.EncodeEnvelope(OwnerIndexRecordKind, index)
			if err != nil {
				return nil, err
			}
			out = enrolled
			return map[string][]byte{authKey: authPayload, indexKey: indexPayload}, nil
		},
	})
	if err != nil {
		return Authenticator{}, err
	}
	return out, nil
}

// Plan implements Seam. It is the only step that reads the store: it runs
// before the writer opens its transaction, validates the inputs, loads the
// challenge and the principal facts it depends on, and records their
// generations and the lock requests. Input refusals are returned here; every
// state-dependent refusal is decided by Consume or Check inside the
// transaction from the planned observation.
func (s *Service) Plan(ctx context.Context, challengeID string, want Binding) (Plan, error) {
	if !ValidChallengeID(challengeID) {
		return Plan{}, Refusal(ClassMissing, "challenge_absent")
	}
	if err := validateWant(want); err != nil {
		return Plan{}, err
	}
	want = want.Normalized()
	key := ChallengeKey(challengeID)
	challengeLock, err := principal.FactLock(key, driver.LockUpdate)
	if err != nil {
		return Plan{}, err
	}
	locks := []driver.LockRequest{challengeLock}
	for _, factKey := range s.callerKeys(want) {
		lock, err := principal.FactLock(factKey, driver.LockShare)
		if err != nil {
			return Plan{}, err
		}
		locks = append(locks, lock)
	}
	if locks, err = principal.MergeLocks(locks); err != nil {
		return Plan{}, err
	}
	cp, err := s.checkpoints.LoadCheckpoint(ctx, key)
	if err != nil {
		return Plan{}, err
	}
	plan := Plan{service: s, challengeID: challengeID, want: want, locks: locks, challengeGen: cp.Generation}
	if cp.Generation != 0 {
		var challenge Challenge
		if err := principal.DecodeAs(cp.Payload, ChallengeRecordKind, &challenge); err != nil {
			return Plan{}, err
		}
		plan.challenge = &challenge
	}
	verified := principal.Verified{Issuer: want.Issuer, CredentialID: want.CredentialID, Subject: want.Subject, Kind: principal.KindUser}
	if plan.records, plan.facts, err = s.registry.Load(ctx, verified); err != nil {
		return Plan{}, err
	}
	return plan, nil
}

// Consume implements Seam. It reads nothing.
func (s *Service) Consume(ctx context.Context, tx driver.WriteTx, plan Plan) (Consumption, error) {
	return s.consume(ctx, tx, plan, false)
}

// Check implements Seam: every Consume check, nothing staged.
func (s *Service) Check(ctx context.Context, tx driver.WriteTx, plan Plan) (Consumption, error) {
	return s.consume(ctx, tx, plan, true)
}

func (s *Service) consume(ctx context.Context, tx driver.WriteTx, plan Plan, dryRun bool) (Consumption, error) {
	if tx == nil {
		return Consumption{}, fmt.Errorf("presence: consumption needs the writer's transaction")
	}
	if plan.service != s || plan.challengeID == "" {
		return Consumption{}, fmt.Errorf("presence: consumption needs a plan from this service")
	}
	want := plan.want
	challenge := plan.challenge
	if challenge == nil {
		return Consumption{}, Refusal(ClassMissing, "challenge_unknown")
	}
	// Only the challenge's own actor and credential learn anything about
	// it: any other binding gets the same refusal as an unknown handle.
	if challenge.ID != plan.challengeID || !sameIdentity(challenge.Binding, want) {
		return Consumption{}, Refusal(ClassMissing, "challenge_unknown")
	}
	switch challenge.State {
	case StateConfirmed:
	case StatePending:
		return Consumption{}, Refusal(ClassRequired, "challenge_unconfirmed")
	default:
		return Consumption{}, Refusal(ClassReplayed, "challenge_consumed")
	}
	if challenge.Assurance == nil {
		return Consumption{}, Refusal(ClassRequired, "challenge_unconfirmed")
	}
	// The clock is sampled inside the transaction, after the writer's locks.
	now := s.now().UTC()
	if !now.Before(challenge.ExpiresAt) {
		return Consumption{}, Refusal(ClassStale, "challenge_expired")
	}
	if reason := bindingDifference(challenge.Binding, want); reason != "" {
		return Consumption{}, Refusal(ClassStale, reason)
	}
	verified := principal.Verified{Issuer: want.Issuer, CredentialID: want.CredentialID, Subject: want.Subject, Kind: principal.KindUser}
	caller := principal.Evaluate(s.installation, verified, plan.records, now)
	if err := compareCaller(caller, want); err != nil {
		return Consumption{}, err
	}
	digest, err := want.Digest()
	if err != nil {
		return Consumption{}, err
	}
	out := Consumption{
		ChallengeID: plan.challengeID, Binding: challenge.Binding, BindingDigest: digest, Assurance: *challenge.Assurance,
		IssuedAt: challenge.IssuedAt, ExpiresAt: challenge.ExpiresAt, ConsumedAt: now, DryRun: dryRun,
	}
	if dryRun {
		return out, nil
	}
	stager, okStage := tx.(driver.CheckpointWriteTx)
	guarder, okGuard := tx.(driver.CheckpointGuardTx)
	if !okStage || !okGuard {
		return Consumption{}, fmt.Errorf("presence: transaction cannot stage checkpoints: %w", driver.ErrUnsupported)
	}
	// Guard exactly the generations observed by Plan: a registry change
	// since then fails the writer's commit with ErrCheckpointConflict.
	for _, guardKey := range s.callerKeys(want) {
		if err := guarder.ExpectCheckpoint(ctx, guardKey, plan.facts[guardKey]); err != nil {
			return Consumption{}, err
		}
	}
	consumed := *challenge
	consumed.State = StateConsumed
	consumed.Consumption = &ConsumptionMark{ConsumedAt: now, Method: want.Method, BindingDigest: digest}
	payload, err := principal.EncodeEnvelope(ChallengeRecordKind, consumed)
	if err != nil {
		return Consumption{}, err
	}
	if err := stager.StageCheckpoint(ctx, ChallengeKey(plan.challengeID), plan.challengeGen, payload); err != nil {
		return Consumption{}, err
	}
	return out, nil
}

// validateWant classifies a writer-built binding: a caller that is not a
// directly authenticated user can never present a human's proof.
func validateWant(want Binding) error {
	if want.Actor.Kind != "user" || want.Actor.Sponsor != nil || len(want.Actor.Caveats) != 0 {
		return Refusal(ClassWrong, "actor_not_human")
	}
	if err := want.Validate(); err != nil {
		return Refusal(ClassStale, "binding_incomplete")
	}
	return nil
}

// sameIdentity compares the identity half of two bindings: actor, person,
// issuer, subject, credential and session.
func sameIdentity(stored, want Binding) bool {
	return samePrincipal(stored.Actor, want.Actor) && stored.Person.ID == want.Person.ID && stored.Issuer == want.Issuer &&
		stored.Subject == want.Subject && stored.CredentialID == want.CredentialID && stored.Session == want.Session
}

// bindingDifference names the first class of difference between the stored
// and the wanted binding, or "" when they are canonically equal.
func bindingDifference(stored, want Binding) string {
	if stored.Store != want.Store || stored.Incarnation != want.Incarnation || stored.Installation != want.Installation {
		return "incarnation_mismatch"
	}
	if stored.Method != want.Method || stored.ParamsDigest != want.ParamsDigest || stored.ExpectDigest != want.ExpectDigest ||
		stored.IdempotencyKey != want.IdempotencyKey || stored.Scope != want.Scope || !sameGate(stored.Gate, want.Gate) {
		return "request_mismatch"
	}
	if !samePrincipal(stored.Actor, want.Actor) || stored.Person.ID != want.Person.ID || stored.Issuer != want.Issuer ||
		stored.Subject != want.Subject || stored.CredentialID != want.CredentialID || stored.Session != want.Session {
		return "actor_mismatch"
	}
	if stored.CredentialGeneration != want.CredentialGeneration || stored.SessionGeneration != want.SessionGeneration ||
		stored.BindingGeneration != want.BindingGeneration || stored.IssuerGeneration != want.IssuerGeneration {
		return "generation_mismatch"
	}
	if !stored.Equal(want) {
		return "binding_mismatch"
	}
	return ""
}

func sameGate(a, b *GateBinding) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return a.Ref.ID == b.Ref.ID && a.Ref.Branch.String() == b.Ref.Branch.String() && a.Epoch == b.Epoch &&
		a.Statement == b.Statement && a.PolicyDigest == b.PolicyDigest && a.WorkloadDigest == b.WorkloadDigest
}

// Challenge returns the stored challenge record and its checkpoint
// generation for labelled readback. It is not a public projection.
func (s *Service) Challenge(ctx context.Context, challengeID string) (Challenge, uint64, error) {
	if !ValidChallengeID(challengeID) {
		return Challenge{}, 0, Refusal(ClassMissing, "challenge_absent")
	}
	cp, err := s.checkpoints.LoadCheckpoint(ctx, ChallengeKey(challengeID))
	if err != nil || cp.Generation == 0 {
		return Challenge{}, cp.Generation, err
	}
	var challenge Challenge
	err = principal.DecodeAs(cp.Payload, ChallengeRecordKind, &challenge)
	return challenge, cp.Generation, err
}

// EnrolledAuthenticator returns an enrolled credential record and its
// checkpoint generation for labelled readback.
func (s *Service) EnrolledAuthenticator(ctx context.Context, credentialID string) (Authenticator, uint64, error) {
	cp, err := s.checkpoints.LoadCheckpoint(ctx, AuthenticatorKey(s.installation, s.rp.ID, credentialID))
	if err != nil || cp.Generation == 0 {
		return Authenticator{}, cp.Generation, err
	}
	var enrolled Authenticator
	err = principal.DecodeAs(cp.Payload, AuthenticatorRecordKind, &enrolled)
	return enrolled, cp.Generation, err
}

func invalidParams(hint string) *model.Error {
	return &model.Error{Message: "invalid params", Data: model.ErrorData{Code: "invalid_params", Hint: hint}, NotRetryable: true}
}

func validKey(key string) bool {
	return key != "" && len(key) <= 256 && strings.TrimSpace(key) == key && !strings.ContainsAny(key, " \t\r\n\x00")
}
