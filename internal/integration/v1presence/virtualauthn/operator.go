package virtualauthn

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/presence"
)

// EnrollmentValidity is the life of a statement built by EnrollmentStatement.
const EnrollmentValidity = 5 * time.Minute

const enrollmentNonceLength = 32

// Operator is a fixture-only Ed25519 operator key: the trust root a test host
// configures through Trust to admit virtual authenticators on the trusted
// offline enrollment route (presence.EnrollmentRoute). It is never a
// production trust root.
type Operator struct {
	private ed25519.PrivateKey
	public  ed25519.PublicKey
}

// NewOperator generates a fresh fixture operator key.
func NewOperator() (*Operator, error) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("virtualauthn: generate operator key: %w", err)
	}
	return &Operator{private: private, public: public}, nil
}

// PublicKey returns a copy of the operator verification key.
func (o *Operator) PublicKey() ed25519.PublicKey {
	return append(ed25519.PublicKey(nil), o.public...)
}

// Trust returns an operator trust set holding only this operator's key.
func (o *Operator) Trust() presence.OperatorTrust {
	return presence.OperatorTrust{Keys: []ed25519.PublicKey{o.PublicKey()}}
}

// Enroll signs the ordinary enrollment statement of a's credential for owner
// (see Authenticator.EnrollmentStatement). canonical is
// presence.CanonicalEnrollment of the statement and signature is the Ed25519
// signature over presence.EnrollmentSigningInput(canonical): the input of the
// trusted offline enrollment route.
func (o *Operator) Enroll(a *Authenticator, installation, rpID string, owner model.Ref, now time.Time) (canonical, signature []byte, err error) {
	if a == nil {
		return nil, nil, errors.New("virtualauthn: an authenticator is required")
	}
	statement, err := a.EnrollmentStatement(installation, rpID, owner, now)
	if err != nil {
		return nil, nil, err
	}
	return o.Sign(statement)
}

// Sign canonicalizes any statement and signs it, so tests can present
// genuinely signed statements with one wrong field.
func (o *Operator) Sign(statement presence.EnrollmentStatement) (canonical, signature []byte, err error) {
	canonical, err = presence.CanonicalEnrollment(statement)
	if err != nil {
		return nil, nil, fmt.Errorf("virtualauthn: canonicalize enrollment statement: %w", err)
	}
	return canonical, o.SignRaw(canonical), nil
}

// SignRaw signs the enrollment signing input of statement bytes exactly as
// given, canonical or not, so tests can present genuinely signed but
// non-canonical statements.
func (o *Operator) SignRaw(statement []byte) []byte {
	return ed25519.Sign(o.private, presence.EnrollmentSigningInput(statement))
}

// EnrollmentStatement builds the ordinary operator enrollment statement of
// a's credential: ES256, the PKIX public key, owner and the owner's direct
// user actor "user:"+owner.ID, issued at now (UTC), valid for
// EnrollmentValidity, with a fresh 32-byte unpadded base64url nonce.
func (a *Authenticator) EnrollmentStatement(installation, rpID string, owner model.Ref, now time.Time) (presence.EnrollmentStatement, error) {
	if a == nil || a.key == nil {
		return presence.EnrollmentStatement{}, errors.New("virtualauthn: the authenticator is not initialized")
	}
	nonce := make([]byte, enrollmentNonceLength)
	if _, err := rand.Read(nonce); err != nil {
		return presence.EnrollmentStatement{}, fmt.Errorf("virtualauthn: generate enrollment nonce: %w", err)
	}
	issued := now.UTC()
	return presence.EnrollmentStatement{
		Installation: installation,
		RPID:         rpID,
		CredentialID: a.credentialID,
		Algorithm:    presence.AlgorithmES256,
		PublicKey:    a.publicKey,
		Owner:        owner,
		OwnerActor:   model.PrincipalRef{Kind: "user", ID: "user:" + owner.ID},
		IssuedAt:     issued,
		ExpiresAt:    issued.Add(EnrollmentValidity),
		Nonce:        base64.RawURLEncoding.EncodeToString(nonce),
	}, nil
}
