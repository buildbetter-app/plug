package principal

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// Records is the protected state that decides one credential's authority.
// A nil member is an absent record.
type Records struct {
	Issuer     *Issuer
	Credential *Credential
	Binding    *Binding
	Node       *Node
	// SponsorNode is the node an agent credential's exact sponsor names.
	SponsorNode *Node
}

// Evaluate resolves an issuer-verified credential against protected records.
// It never returns authority for an unknown, ambiguous, retired, inactive,
// expired or mismatched input: such outcomes return Active=false with a
// Reason. Evaluate is pure; callers supply records read at one snapshot or
// under write locks.
func Evaluate(installation string, verified Verified, rec Records, now time.Time) Caller {
	caller := Caller{
		Installation: installation, Issuer: verified.Issuer, Subject: verified.Subject,
		Kind: verified.Kind, CredentialID: verified.CredentialID,
	}
	deny := func(reason Reason) Caller {
		caller.Active = false
		caller.Reason = reason
		return caller
	}
	if installation == "" || !validName(verified.Issuer) || !validName(verified.Subject) || !validName(verified.CredentialID) || !verified.Kind.Valid() {
		return deny(ReasonMismatched)
	}
	issuer := rec.Issuer
	if issuer == nil || issuer.Installation != installation || issuer.Name != verified.Issuer {
		return deny(ReasonUnknown)
	}
	caller.IssuerGeneration = issuer.Generation
	switch issuer.Status {
	case StatusActive:
	case StatusRetired:
		return deny(ReasonRetired)
	default:
		return deny(ReasonInactive)
	}
	declaredType, admitted := issuer.Kinds[verified.Kind]
	if !admitted || declaredType == "" {
		return deny(ReasonMismatched)
	}
	cred := rec.Credential
	if cred == nil || cred.Installation != installation || cred.Issuer != verified.Issuer || cred.ID != verified.CredentialID {
		return deny(ReasonUnknown)
	}
	caller.CredentialGeneration = cred.Generation
	caller.Audience = cred.Audience
	caller.ExpiresAt = cred.ExpiresAt
	caller.Ceiling = cred.Ceiling
	switch cred.Status {
	case StatusActive:
	case StatusRetired:
		return deny(ReasonRetired)
	default:
		return deny(ReasonInactive)
	}
	if !verifyStatement(issuer, cred) {
		return deny(ReasonMismatched)
	}
	if cred.Subject != verified.Subject || cred.Kind != verified.Kind || cred.Audience != issuer.Audience {
		return deny(ReasonMismatched)
	}
	if !verified.ExpiresAt.IsZero() && !verified.ExpiresAt.Equal(cred.ExpiresAt) {
		return deny(ReasonMismatched)
	}
	if !now.Before(cred.ExpiresAt) {
		return deny(ReasonExpired)
	}
	// V1 records and verifies the ceiling but the fixed checker does not
	// intersect it, so an explicitly empty action, resource or scope
	// dimension fails closed here rather than admitting full authority.
	if len(cred.Ceiling.Actions) == 0 || len(cred.Ceiling.Resources) == 0 || len(cred.Ceiling.Scopes) == 0 {
		return deny(ReasonCeiling)
	}
	binding := rec.Binding
	if binding == nil || binding.Installation != installation || binding.Issuer != verified.Issuer ||
		binding.Subject != verified.Subject || binding.Kind != verified.Kind {
		return deny(ReasonUnknown)
	}
	caller.BindingGeneration = binding.Generation
	var active []Target
	retired := false
	for _, target := range binding.Targets {
		switch target.Status {
		case StatusActive:
			active = append(active, target)
		case StatusRetired:
			retired = true
		}
	}
	switch {
	case len(active) > 1:
		return deny(ReasonAmbiguous)
	case len(active) == 0 && retired:
		return deny(ReasonRetired)
	case len(active) == 0:
		return deny(ReasonInactive)
	}
	principal := active[0].Principal
	caller.Principal = principal
	if !refEqual(principal, cred.Principal) {
		return deny(ReasonMismatched)
	}
	node := rec.Node
	if node == nil || node.Installation != installation || !refEqual(node.Ref, principal) {
		return deny(ReasonUnknown)
	}
	caller.PrincipalType = node.Type
	caller.NodeGeneration = node.Generation
	if node.Type != declaredType {
		return deny(ReasonMismatched)
	}
	switch node.Status {
	case StatusActive:
	case StatusRetired:
		return deny(ReasonRetired)
	default:
		return deny(ReasonInactive)
	}
	switch verified.Kind {
	case KindAgent:
		if !cred.SponsorPresent || cred.Sponsor == nil || cred.Sponsor.Sponsor != nil || len(cred.Sponsor.Caveats) != 0 ||
			(cred.Sponsor.Kind != string(KindUser) && cred.Sponsor.Kind != string(KindService)) {
			return deny(ReasonMismatched)
		}
		// The exact sponsor must itself be a registered, active principal
		// node that is not agent-class. When this issuer declares a type for
		// the sponsor's kind, the sponsor must be of exactly that type.
		sponsorRef, ok := SponsorNodeRef(*cred.Sponsor)
		sponsor := rec.SponsorNode
		if !ok || sponsor == nil || sponsor.Installation != installation || !refEqual(sponsor.Ref, sponsorRef) ||
			sponsor.Status != StatusActive || sponsor.Type == issuer.Kinds[KindAgent] {
			return deny(ReasonSponsor)
		}
		if sponsorType, declared := issuer.Kinds[Kind(cred.Sponsor.Kind)]; declared && sponsor.Type != sponsorType {
			return deny(ReasonSponsor)
		}
		caller.SponsorGeneration = sponsor.Generation
	default:
		if cred.SponsorPresent || cred.Sponsor != nil {
			return deny(ReasonMismatched)
		}
	}
	actor, err := ActorFor(verified.Kind, principal, cred.Sponsor)
	if err != nil || !actorEqual(actor, cred.Actor) {
		return deny(ReasonMismatched)
	}
	caller.Actor = actor
	if cred.Sponsor != nil {
		sponsor := *cred.Sponsor
		caller.Sponsor = &sponsor
	}
	caller.SponsorPresent = cred.SponsorPresent
	if len(node.Fields) != 0 {
		caller.Fields = make(map[string]string, len(node.Fields))
		for k, v := range node.Fields {
			caller.Fields[k] = v
		}
	}
	caller.MemberOf = append([]model.Ref(nil), node.MemberOf...)
	caller.Active = true
	caller.Reason = ""
	return caller
}

func verifyStatement(issuer *Issuer, cred *Credential) bool {
	key, err := base64.StdEncoding.DecodeString(issuer.PublicKey)
	if err != nil || len(key) != ed25519.PublicKeySize {
		return false
	}
	signature, err := base64.StdEncoding.DecodeString(cred.Signature)
	if err != nil || len(signature) != ed25519.SignatureSize {
		return false
	}
	statement, err := StatementBytes(*cred)
	if err != nil {
		return false
	}
	return ed25519.Verify(ed25519.PublicKey(key), SigningInput(statement), signature)
}

// statementDomain separates credential statements from other signatures.
const statementDomain = "plug.principal.credential.v1\x00"

// SigningInput is the exact message an issuer signs for a credential.
func SigningInput(statement []byte) []byte {
	return append([]byte(statementDomain), statement...)
}

func refEqual(a, b model.Ref) bool {
	return a.IsID() && b.IsID() && a.ID == b.ID && a.Branch.String() == b.Branch.String()
}

func actorEqual(a, b model.PrincipalRef) bool {
	left, err := json.Marshal(a)
	if err != nil {
		return false
	}
	right, err := json.Marshal(b)
	return err == nil && bytes.Equal(left, right)
}

// RecordKeys returns the checkpoint keys that decide a verified credential:
// issuer, credential, binding and, when known, the principal node.
func RecordKeys(installation string, verified Verified, principal *model.Ref) []string {
	keys := []string{
		IssuerKey(installation, verified.Issuer),
		CredentialKey(installation, verified.Issuer, verified.CredentialID),
		BindingKey(installation, verified.Issuer, verified.Subject, verified.Kind),
	}
	if principal != nil {
		keys = append(keys, NodeKey(installation, *principal))
	}
	return keys
}

// Generations records the checkpoint generation each protected key had when
// it was loaded; zero is an observed absence.
type Generations map[string]uint64

// Load reads the protected records of a verified credential from the
// checkpoint plane. The principal node is read through the credential's
// recorded principal.
func Load(ctx context.Context, checkpoints driver.CheckpointStore, installation string, verified Verified) (Records, Generations, error) {
	if checkpoints == nil {
		return Records{}, nil, fmt.Errorf("principal: checkpoint store is unavailable: %w", driver.ErrUnsupported)
	}
	var rec Records
	gens := Generations{}
	for _, key := range RecordKeys(installation, verified, nil) {
		if err := loadInto(ctx, checkpoints, key, &rec, gens); err != nil {
			return Records{}, nil, err
		}
	}
	if rec.Credential != nil && rec.Credential.Principal.IsID() {
		if err := loadInto(ctx, checkpoints, NodeKey(installation, rec.Credential.Principal), &rec, gens); err != nil {
			return Records{}, nil, err
		}
	}
	if rec.Credential != nil && rec.Credential.Sponsor != nil {
		if ref, ok := SponsorNodeRef(*rec.Credential.Sponsor); ok {
			key := NodeKey(installation, ref)
			cp, err := checkpoints.LoadCheckpoint(ctx, key)
			if err != nil {
				return Records{}, nil, err
			}
			gens[key] = cp.Generation
			if cp.Generation != 0 {
				var node Node
				if err := DecodeAs(cp.Payload, NodeRecordKind, &node); err != nil {
					return Records{}, nil, err
				}
				rec.SponsorNode = &node
			}
		}
	}
	return rec, gens, nil
}

func loadInto(ctx context.Context, checkpoints driver.CheckpointStore, key string, rec *Records, gens Generations) error {
	cp, err := checkpoints.LoadCheckpoint(ctx, key)
	if err != nil {
		return err
	}
	gens[key] = cp.Generation
	if cp.Generation == 0 {
		return nil
	}
	kind, body, err := DecodePayload(cp.Payload)
	if err != nil {
		return err
	}
	return rec.absorb(kind, body)
}

func (rec *Records) absorb(kind string, body []byte) error {
	switch kind {
	case IssuerRecordKind:
		var v Issuer
		if err := decodeStrict(body, &v); err != nil {
			return err
		}
		rec.Issuer = &v
	case CredentialRecordKind:
		var v Credential
		if err := decodeStrict(body, &v); err != nil {
			return err
		}
		rec.Credential = &v
	case BindingRecordKind:
		var v Binding
		if err := decodeStrict(body, &v); err != nil {
			return err
		}
		rec.Binding = &v
	case NodeRecordKind:
		var v Node
		if err := decodeStrict(body, &v); err != nil {
			return err
		}
		rec.Node = &v
	default:
		return fmt.Errorf("principal: unexpected protected record kind %q", kind)
	}
	return nil
}

func decodeStrict(data []byte, out any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(out); err != nil {
		return fmt.Errorf("principal: malformed protected record: %w", err)
	}
	if dec.More() {
		return fmt.Errorf("principal: protected record has trailing data")
	}
	return nil
}

// envelope is the checkpoint payload of one protected record.
type envelope struct {
	Kind string          `json:"kind"`
	Body json.RawMessage `json:"body"`
}

// EncodePayload returns the checkpoint payload of a protected value.
func EncodePayload(value any) ([]byte, error) {
	var kind string
	switch value.(type) {
	case Issuer, *Issuer:
		kind = IssuerRecordKind
	case Credential, *Credential:
		kind = CredentialRecordKind
	case Binding, *Binding:
		kind = BindingRecordKind
	case Node, *Node:
		kind = NodeRecordKind
	default:
		return nil, fmt.Errorf("principal: unsupported record type %T", value)
	}
	return EncodeEnvelope(kind, value)
}

// EncodeEnvelope wraps a protected value of the given kind.
func EncodeEnvelope(kind string, value any) ([]byte, error) {
	body, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	return json.Marshal(envelope{Kind: kind, Body: body})
}

// DecodePayload unwraps a protected checkpoint payload.
func DecodePayload(payload []byte) (string, []byte, error) {
	var env envelope
	if err := decodeStrict(payload, &env); err != nil {
		return "", nil, err
	}
	if env.Kind == "" || len(env.Body) == 0 {
		return "", nil, fmt.Errorf("principal: protected payload is incomplete")
	}
	return env.Kind, env.Body, nil
}

// DecodeAs unwraps a payload of an expected kind into out.
func DecodeAs(payload []byte, kind string, out any) error {
	got, body, err := DecodePayload(payload)
	if err != nil {
		return err
	}
	if got != kind {
		return fmt.Errorf("principal: protected key holds kind %q, want %q", got, kind)
	}
	return decodeStrict(body, out)
}
