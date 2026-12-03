package presence

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/model"
)

// COSE algorithm identifier for ECDSA P-256 with SHA-256.
const AlgorithmES256 = -7

// Authenticator data flag bits (WebAuthn Level 2, section 6.1).
const (
	flagUserPresent  = 0x01
	flagUserVerified = 0x04
	flagAttested     = 0x40
	flagExtensions   = 0x80
)

const (
	maxClientDataLength = 4096
	maxAuthDataLength   = 1024
	maxSignatureLength  = 128
	maxCredentialID     = 1023
)

// RelyingParty is the trusted verifier configuration: the relying-party ID
// whose SHA-256 is the audience in authenticator data, and the exact origins
// of the trusted confirmation surface.
type RelyingParty struct {
	ID      string
	Origins []string
	// Timeout is advertised in request options.
	Timeout time.Duration
}

// Validate checks the relying-party configuration.
func (rp RelyingParty) Validate() error {
	if rp.ID == "" || strings.ContainsAny(rp.ID, "/: \t\r\n") || strings.ToLower(rp.ID) != rp.ID {
		return fmt.Errorf("presence: relying party ID must be a lower-case host name")
	}
	if len(rp.Origins) == 0 {
		return fmt.Errorf("presence: at least one trusted origin is required")
	}
	if rp.Timeout < 0 || rp.Timeout != 0 && rp.Timeout < time.Millisecond {
		return fmt.Errorf("presence: a request timeout must be zero or at least one millisecond")
	}
	for _, origin := range rp.Origins {
		if !strings.HasPrefix(origin, "https://") || strings.HasSuffix(origin, "/") || strings.ContainsAny(origin, " \t\r\n") {
			return fmt.Errorf("presence: trusted origin must be an https origin without a path")
		}
	}
	return nil
}

// RequestOptions is the WebAuthn PublicKeyCredentialRequestOptions returned
// by auth.stepUp.begin. Binary members use unpadded base64url.
type RequestOptions struct {
	Challenge        string              `json:"challenge"`
	RPID             string              `json:"rpId"`
	AllowCredentials []AllowedCredential `json:"allowCredentials"`
	UserVerification string              `json:"userVerification"`
	Timeout          int64               `json:"timeout"`
}

// AllowedCredential is one PublicKeyCredentialDescriptor.
type AllowedCredential struct {
	Type string `json:"type"`
	ID   string `json:"id"`
}

// AssertionResponse is the wire form of a PublicKeyCredential carrying an
// AuthenticatorAssertionResponse. Binary members use unpadded base64url.
type AssertionResponse struct {
	ID       string            `json:"id"`
	RawID    string            `json:"rawId"`
	Type     string            `json:"type"`
	Response AssertionEnvelope `json:"response"`
	// AuthenticatorAttachment and ClientExtensionResults complete the WebAuthn
	// Level 3 AuthenticationResponseJSON shape. The attachment is ignored; no
	// extensions are requested, so any extension output is refused.
	AuthenticatorAttachment string         `json:"authenticatorAttachment,omitempty"`
	ClientExtensionResults  map[string]any `json:"clientExtensionResults,omitempty"`
}

// AssertionEnvelope is the AuthenticatorAssertionResponse.
type AssertionEnvelope struct {
	ClientDataJSON    string `json:"clientDataJSON"`
	AuthenticatorData string `json:"authenticatorData"`
	Signature         string `json:"signature"`
	UserHandle        string `json:"userHandle,omitempty"`
}

// Authenticator is the protected enrolled WebAuthn credential record.
type Authenticator struct {
	Installation string             `json:"installation"`
	RPID         string             `json:"rpId"`
	CredentialID string             `json:"credentialId"`
	Owner        model.Ref          `json:"owner"`
	OwnerActor   model.PrincipalRef `json:"ownerActor"`
	Algorithm    int                `json:"algorithm"`
	// PublicKey is the PKIX DER encoding, standard base64.
	PublicKey  string     `json:"publicKey"`
	SignCount  uint32     `json:"signCount"`
	Status     string     `json:"status"`
	EnrolledAt time.Time  `json:"enrolledAt"`
	Enrollment Enrollment `json:"enrollment"`
	// LastAssertionDigest identifies the last accepted assertion so an
	// exact resubmission is classified as a replay.
	LastAssertionDigest string `json:"lastAssertionDigest,omitempty"`
}

// Enrollment records how an authenticator was admitted.
type Enrollment struct {
	Route             string `json:"route"`
	OperatorKey       string `json:"operatorKey"`
	StatementDigest   string `json:"statementDigest"`
	AttestationFormat string `json:"attestationFormat"`
}

// Expectation is the server-side state an assertion must match.
type Expectation struct {
	// Challenge is the raw challenge nonce issued by auth.stepUp.begin.
	Challenge []byte
	// AllowCredentials lists the base64url credential IDs offered in begin.
	AllowCredentials []string
	// Owner is the challenge's human principal node.
	Owner model.Ref
}

// VerifiedAssertion is the result of one successful assertion verification.
type VerifiedAssertion struct {
	CredentialID     string
	SignCount        uint32
	UserPresent      bool
	UserVerified     bool
	RPID             string
	Origin           string
	ClientDataDigest string
	AssertionDigest  string
}

type clientData struct {
	Type        string `json:"type"`
	Challenge   string `json:"challenge"`
	Origin      string `json:"origin"`
	CrossOrigin *bool  `json:"crossOrigin,omitempty"`
}

// VerifyAssertion verifies one WebAuthn assertion against the expectation and
// the enrolled authenticator. It checks, in order: credential descriptor and
// ownership, clientDataJSON type, exact challenge and trusted origin, the
// relying-party ID hash, UP and UV flags, the ES256 signature over
// authenticatorData || SHA-256(clientDataJSON) and a strictly increasing
// signature counter. It has no side effects; the caller seals the result and
// stores the new counter in the same transaction.
func (rp RelyingParty) VerifyAssertion(expect Expectation, enrolled Authenticator, response AssertionResponse) (VerifiedAssertion, error) {
	if err := rp.Validate(); err != nil {
		return VerifiedAssertion{}, err
	}
	if response.ID == "" && response.RawID == "" && response.Response == (AssertionEnvelope{}) && response.Type == "" {
		return VerifiedAssertion{}, Refusal(ClassMissing, "assertion_absent")
	}
	if response.Type != "public-key" {
		return VerifiedAssertion{}, Refusal(ClassWrong, "credential_type")
	}
	if len(response.ClientExtensionResults) != 0 {
		return VerifiedAssertion{}, Refusal(ClassWrong, "extensions")
	}
	rawID, err := decodeB64URL(response.RawID, maxCredentialID)
	if err != nil || len(rawID) == 0 || response.ID != response.RawID {
		return VerifiedAssertion{}, Refusal(ClassWrong, "credential_id")
	}
	if !containsExact(expect.AllowCredentials, response.ID) {
		return VerifiedAssertion{}, Refusal(ClassWrong, "credential_not_allowed")
	}
	if enrolled.CredentialID != response.ID || enrolled.RPID != rp.ID || enrolled.Status != "active" ||
		!enrolled.Owner.IsID() || enrolled.Owner.ID != expect.Owner.ID || !enrolled.Owner.Branch.IsZero() || !expect.Owner.Branch.IsZero() {
		return VerifiedAssertion{}, Refusal(ClassWrong, "credential_owner")
	}
	clientDataJSON, err := decodeB64URL(response.Response.ClientDataJSON, maxClientDataLength)
	if err != nil || len(clientDataJSON) == 0 {
		return VerifiedAssertion{}, Refusal(ClassWrong, "client_data")
	}
	authData, err := decodeB64URL(response.Response.AuthenticatorData, maxAuthDataLength)
	if err != nil {
		return VerifiedAssertion{}, Refusal(ClassWrong, "authenticator_data")
	}
	signature, err := decodeB64URL(response.Response.Signature, maxSignatureLength)
	if err != nil || len(signature) == 0 {
		return VerifiedAssertion{}, Refusal(ClassWrong, "signature")
	}
	if response.Response.UserHandle != "" {
		if _, err := decodeB64URL(response.Response.UserHandle, 64); err != nil {
			return VerifiedAssertion{}, Refusal(ClassWrong, "user_handle")
		}
	}
	var cd clientData
	if err := json.Unmarshal(clientDataJSON, &cd); err != nil {
		return VerifiedAssertion{}, Refusal(ClassWrong, "client_data")
	}
	if cd.Type != "webauthn.get" {
		return VerifiedAssertion{}, Refusal(ClassWrong, "client_data_type")
	}
	if len(expect.Challenge) == 0 || subtle.ConstantTimeCompare([]byte(cd.Challenge), []byte(base64.RawURLEncoding.EncodeToString(expect.Challenge))) != 1 {
		return VerifiedAssertion{}, Refusal(ClassWrong, "challenge")
	}
	if !containsExact(rp.Origins, cd.Origin) {
		return VerifiedAssertion{}, Refusal(ClassWrong, "origin")
	}
	if cd.CrossOrigin != nil && *cd.CrossOrigin {
		return VerifiedAssertion{}, Refusal(ClassWrong, "cross_origin")
	}
	if len(authData) < 37 {
		return VerifiedAssertion{}, Refusal(ClassWrong, "authenticator_data")
	}
	rpHash := sha256.Sum256([]byte(rp.ID))
	if subtle.ConstantTimeCompare(authData[:32], rpHash[:]) != 1 {
		return VerifiedAssertion{}, Refusal(ClassWrong, "rp_id")
	}
	flags := authData[32]
	if flags&flagUserPresent == 0 {
		return VerifiedAssertion{}, Refusal(ClassWrong, "user_presence")
	}
	if flags&flagUserVerified == 0 {
		return VerifiedAssertion{}, Refusal(ClassWrong, "user_verification")
	}
	if flags&(flagAttested|flagExtensions) != 0 || len(authData) != 37 {
		// Assertions carry no attested credential data; extension outputs
		// are not requested, so their presence is refused rather than parsed.
		return VerifiedAssertion{}, Refusal(ClassWrong, "authenticator_data")
	}
	counter := binary.BigEndian.Uint32(authData[33:37])
	key, err := enrolled.publicKey()
	if err != nil {
		return VerifiedAssertion{}, Refusal(ClassWrong, "credential_key")
	}
	clientDataHash := sha256.Sum256(clientDataJSON)
	signed := make([]byte, 0, len(authData)+len(clientDataHash))
	signed = append(signed, authData...)
	signed = append(signed, clientDataHash[:]...)
	digest := sha256.Sum256(signed)
	if !ecdsa.VerifyASN1(key, digest[:], signature) {
		return VerifiedAssertion{}, Refusal(ClassWrong, "signature")
	}
	if (counter != 0 || enrolled.SignCount != 0) && counter <= enrolled.SignCount {
		return VerifiedAssertion{}, Refusal(ClassReplayed, "sign_count")
	}
	assertionDigest := sha256.New()
	assertionDigest.Write(rawID)
	assertionDigest.Write(authData)
	assertionDigest.Write(clientDataHash[:])
	assertionDigest.Write(signature)
	return VerifiedAssertion{
		CredentialID:     response.ID,
		SignCount:        counter,
		UserPresent:      true,
		UserVerified:     true,
		RPID:             rp.ID,
		Origin:           cd.Origin,
		ClientDataDigest: hex.EncodeToString(clientDataHash[:]),
		AssertionDigest:  hex.EncodeToString(assertionDigest.Sum(nil)),
	}, nil
}

// Options builds the WebAuthn request options for a challenge.
func (rp RelyingParty) Options(nonce []byte, allow []string) RequestOptions {
	descriptors := make([]AllowedCredential, 0, len(allow))
	for _, id := range allow {
		descriptors = append(descriptors, AllowedCredential{Type: "public-key", ID: id})
	}
	timeout := rp.Timeout
	if timeout <= 0 || timeout > MaxLifetime {
		timeout = MaxLifetime
	}
	return RequestOptions{
		Challenge:        base64.RawURLEncoding.EncodeToString(nonce),
		RPID:             rp.ID,
		AllowCredentials: descriptors,
		UserVerification: "required",
		Timeout:          timeout.Milliseconds(),
	}
}

func (a Authenticator) publicKey() (*ecdsa.PublicKey, error) {
	if a.Algorithm != AlgorithmES256 {
		return nil, fmt.Errorf("unsupported algorithm")
	}
	der, err := base64.StdEncoding.DecodeString(a.PublicKey)
	if err != nil {
		return nil, err
	}
	return ParseES256PublicKey(der)
}

// ParseES256PublicKey parses a PKIX DER P-256 public key.
func ParseES256PublicKey(der []byte) (*ecdsa.PublicKey, error) {
	parsed, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, err
	}
	key, ok := parsed.(*ecdsa.PublicKey)
	if !ok || key.Curve != elliptic.P256() {
		return nil, fmt.Errorf("credential key is not P-256")
	}
	return key, nil
}

func decodeB64URL(value string, max int) ([]byte, error) {
	if len(value) > base64.RawURLEncoding.EncodedLen(max) {
		return nil, fmt.Errorf("value too large")
	}
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil {
		return nil, err
	}
	if base64.RawURLEncoding.EncodeToString(decoded) != value {
		return nil, fmt.Errorf("non-canonical base64url")
	}
	return decoded, nil
}

func containsExact(values []string, value string) bool {
	for _, candidate := range values {
		if len(candidate) == len(value) && subtle.ConstantTimeCompare([]byte(candidate), []byte(value)) == 1 {
			return true
		}
	}
	return false
}
