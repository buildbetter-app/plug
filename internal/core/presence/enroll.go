package presence

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/gowebpki/jcs"
)

// EnrollmentRoute names the provisional V1 enrollment route. The repository
// has no CBOR/COSE decoder, so V1 admits a WebAuthn credential through a
// trusted offline host route on an operator enrollment statement signed by an
// operator key the host trusts (a fixture-only key in tests), instead of a
// packed attestation chained to an attestation root.
const EnrollmentRoute = "operator_statement_v1"

// enrollmentDomain separates enrollment signatures from every other use of
// an operator key.
const enrollmentDomain = "plug.presence.enrollment.v1\x00"

// MaxEnrollmentValidity bounds the life of a signed enrollment statement.
const MaxEnrollmentValidity = 10 * time.Minute

// EnrollmentStatement is the operator-signed admission of one WebAuthn
// credential public key for one human principal node.
type EnrollmentStatement struct {
	Installation string             `json:"installation"`
	RPID         string             `json:"rpId"`
	CredentialID string             `json:"credentialId"`
	Algorithm    int                `json:"algorithm"`
	PublicKey    string             `json:"publicKey"`
	Owner        model.Ref          `json:"owner"`
	OwnerActor   model.PrincipalRef `json:"ownerActor"`
	IssuedAt     time.Time          `json:"issuedAt"`
	ExpiresAt    time.Time          `json:"expiresAt"`
	Nonce        string             `json:"nonce"`
}

// CanonicalEnrollment returns the RFC 8785 bytes an operator signs.
func CanonicalEnrollment(statement EnrollmentStatement) ([]byte, error) {
	raw, err := json.Marshal(statement)
	if err != nil {
		return nil, err
	}
	return jcs.Transform(raw)
}

// EnrollmentSigningInput is the exact message an operator key signs.
func EnrollmentSigningInput(canonical []byte) []byte {
	return append([]byte(enrollmentDomain), canonical...)
}

// OperatorTrust is the host-configured set of trusted operator keys.
type OperatorTrust struct {
	Keys []ed25519.PublicKey
}

// KeyFingerprint is the SHA-256 hex digest of an operator public key.
func KeyFingerprint(key ed25519.PublicKey) string {
	sum := sha256.Sum256(key)
	return hex.EncodeToString(sum[:])
}

// VerifyEnrollment verifies a canonical signed enrollment statement for the
// relying party and installation, and returns the authenticator record to
// persist. It never trusts a caller-supplied owner without the operator
// signature; the host still checks the owner node is an active human.
func (t OperatorTrust) VerifyEnrollment(canonical, signature []byte, rp RelyingParty, installation string, now time.Time) (Authenticator, error) {
	if err := rp.Validate(); err != nil {
		return Authenticator{}, err
	}
	var statement EnrollmentStatement
	if err := json.Unmarshal(canonical, &statement); err != nil {
		return Authenticator{}, fmt.Errorf("presence: enrollment statement is malformed")
	}
	again, err := CanonicalEnrollment(statement)
	if err != nil || string(again) != string(canonical) {
		return Authenticator{}, fmt.Errorf("presence: enrollment statement is not canonical")
	}
	var signer ed25519.PublicKey
	for _, key := range t.Keys {
		if len(key) == ed25519.PublicKeySize && ed25519.Verify(key, EnrollmentSigningInput(canonical), signature) {
			signer = key
			break
		}
	}
	if signer == nil {
		return Authenticator{}, fmt.Errorf("presence: enrollment signature is not from a trusted operator")
	}
	if statement.Installation != installation || statement.RPID != rp.ID {
		return Authenticator{}, fmt.Errorf("presence: enrollment is bound to another installation or relying party")
	}
	if statement.IssuedAt.After(now) || !now.Before(statement.ExpiresAt) || statement.ExpiresAt.Sub(statement.IssuedAt) > MaxEnrollmentValidity {
		return Authenticator{}, fmt.Errorf("presence: enrollment statement is not current")
	}
	if statement.Algorithm != AlgorithmES256 {
		return Authenticator{}, fmt.Errorf("presence: enrollment algorithm is unsupported")
	}
	if raw, err := decodeB64URL(statement.CredentialID, maxCredentialID); err != nil || len(raw) < 16 {
		return Authenticator{}, fmt.Errorf("presence: enrollment credential ID is invalid")
	}
	der, err := base64.StdEncoding.DecodeString(statement.PublicKey)
	if err != nil {
		return Authenticator{}, fmt.Errorf("presence: enrollment public key is invalid")
	}
	if _, err := ParseES256PublicKey(der); err != nil {
		return Authenticator{}, fmt.Errorf("presence: enrollment public key is invalid")
	}
	if !statement.Owner.IsID() || statement.Owner.ID == "" || !statement.Owner.Branch.IsZero() {
		return Authenticator{}, fmt.Errorf("presence: enrollment owner must be a branch-zero node")
	}
	actor := statement.OwnerActor
	if actor.Kind != "user" || actor.ID != "user:"+statement.Owner.ID || actor.Sponsor != nil || len(actor.Caveats) != 0 {
		return Authenticator{}, fmt.Errorf("presence: enrollment owner actor must be the owner's direct user actor")
	}
	if len(statement.Nonce) < 16 || strings.ContainsAny(statement.Nonce, " \t\r\n") {
		return Authenticator{}, fmt.Errorf("presence: enrollment nonce is invalid")
	}
	digest := sha256.Sum256(canonical)
	return Authenticator{
		Installation: installation,
		RPID:         rp.ID,
		CredentialID: statement.CredentialID,
		Owner:        statement.Owner,
		OwnerActor:   actor,
		Algorithm:    AlgorithmES256,
		PublicKey:    statement.PublicKey,
		SignCount:    0,
		Status:       "active",
		EnrolledAt:   now.UTC(),
		Enrollment: Enrollment{
			Route:             EnrollmentRoute,
			OperatorKey:       KeyFingerprint(signer),
			StatementDigest:   hex.EncodeToString(digest[:]),
			AttestationFormat: "none",
		},
	}, nil
}
