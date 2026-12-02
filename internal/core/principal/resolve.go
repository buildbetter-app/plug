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
		if !cred.SponsorPresent || cred.Sponsor == nil || cred.Sponsor.Sponsor != nil ||
			(cred.Sponsor.Kind != string(KindUser) && cred.Sponsor.Kind != string(KindService)) {
			return deny(ReasonMismatched)
		}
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

// RecordRefs returns the four record refs that decide a verified credential:
// issuer, credential, binding and, when known, the principal node.
func RecordRefs(installation string, verified Verified, principal *model.Ref) []model.Ref {
	refs := []model.Ref{
		IssuerRef(installation, verified.Issuer),
		CredentialRef(installation, verified.Issuer, verified.CredentialID),
		BindingRef(installation, verified.Issuer, verified.Subject, verified.Kind),
	}
	if principal != nil {
		refs = append(refs, NodeRef(installation, *principal))
	}
	return refs
}

// Load reads the protected records of a verified credential from a pinned
// snapshot or a locked write transaction. The node is read through the
// credential's recorded principal so a single Get suffices for the first
// three records and a second Get reads the node.
func Load(ctx context.Context, snapshot Getter, installation string, verified Verified) (Records, error) {
	if snapshot == nil {
		return Records{}, fmt.Errorf("principal: nil snapshot")
	}
	refs := RecordRefs(installation, verified, nil)
	records, err := snapshot.Get(ctx, refs)
	if err != nil {
		return Records{}, err
	}
	var rec Records
	for _, record := range records {
		if err := rec.absorb(record); err != nil {
			return Records{}, err
		}
	}
	if rec.Credential != nil && rec.Credential.Principal.IsID() {
		nodes, err := snapshot.Get(ctx, []model.Ref{NodeRef(installation, rec.Credential.Principal)})
		if err != nil {
			return Records{}, err
		}
		for _, record := range nodes {
			if err := rec.absorb(record); err != nil {
				return Records{}, err
			}
		}
	}
	return rec, nil
}

func (rec *Records) absorb(record driver.Record) error {
	switch record.Kind {
	case IssuerRecordKind:
		var v Issuer
		if err := decodeStrict(record.Body, &v); err != nil {
			return err
		}
		rec.Issuer = &v
	case CredentialRecordKind:
		var v Credential
		if err := decodeStrict(record.Body, &v); err != nil {
			return err
		}
		rec.Credential = &v
	case BindingRecordKind:
		var v Binding
		if err := decodeStrict(record.Body, &v); err != nil {
			return err
		}
		rec.Binding = &v
	case NodeRecordKind:
		var v Node
		if err := decodeStrict(record.Body, &v); err != nil {
			return err
		}
		rec.Node = &v
	default:
		return fmt.Errorf("principal: unexpected record kind %q", record.Kind)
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

// Encode returns the record kind and canonical body of a protected value.
func Encode(value any) (string, []byte, error) {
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
		return "", nil, fmt.Errorf("principal: unsupported record type %T", value)
	}
	body, err := json.Marshal(value)
	return kind, body, err
}
