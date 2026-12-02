// Package virtualauthn is a test-only, isolated virtual WebAuthn
// authenticator with a fixture-only operator trust root for the V1 presence
// evidence slice.
//
// An Authenticator holds one ECDSA P-256 credential key and a random 32-byte
// credential ID, and answers WebAuthn request options through the ordinary
// assertion protocol: it builds clientDataJSON and 37-byte authenticatorData
// and signs authenticatorData || SHA-256(clientDataJSON) with ES256. The
// assertion side shares only the wire types with the production verifier in
// internal/core/presence, so an accepted assertion is evidence that both sides
// implement the same protocol independently. Mutations produce genuinely
// signed but wrong ceremonies for refusal tests.
//
// The repository has no CBOR/COSE decoder, so V1 does not verify packed
// attestation. A credential is enrolled through the trusted offline host route
// on an operator statement signed by an Operator: a fixture-only Ed25519 key
// that a test host trusts through Operator.Trust. Nothing in this package is a
// production trust root, and it is visible only to integration tests.
package virtualauthn

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"sync"
	"sync/atomic"

	"github.com/buildbetter-app/plugs/internal/core/presence"
)

const (
	credentialIDLength      = 32
	authenticatorDataLength = 37
	flagUserPresent         = 0x01
	flagUserVerified        = 0x04
	assertionType           = "webauthn.get"
	credentialType          = "public-key"
	userVerificationNeeded  = "required"
)

// Reasons the virtual authenticator declines to answer request options. They
// describe the client side of the ceremony and are distinct from the
// production verifier's refusal reasons.
const (
	// DeclinedRelyingParty: the options name another relying-party ID.
	DeclinedRelyingParty = "relying_party_mismatch"
	// DeclinedNotOffered: the presented credential ID is not a public-key
	// descriptor in allowCredentials.
	DeclinedNotOffered = "credential_not_offered"
	// DeclinedUserVerification: the options do not require user verification.
	DeclinedUserVerification = "user_verification_not_required"
	// DeclinedNoSigner: the ceremony names no initialized signing authenticator.
	DeclinedNoSigner = "no_signer"
	// DeclinedCounterExhausted: the stored signature counter is at its maximum.
	DeclinedCounterExhausted = "counter_exhausted"
)

// CeremonyError reports request options the authenticator declines to answer.
// A declined ceremony signs nothing and leaves the counter unchanged.
type CeremonyError struct {
	Reason string
}

func (e *CeremonyError) Error() string { return "virtualauthn: ceremony declined: " + e.Reason }

// Authenticator is an isolated virtual WebAuthn authenticator holding one
// ES256 credential scoped to one relying-party ID and answering for one
// client origin. It is safe for concurrent use: assertions are serialized by
// a mutex, so each signature carries a distinct counter.
type Authenticator struct {
	rpID   string
	origin string
	key    *ecdsa.PrivateKey
	// credentialID is the unpadded base64url form of 32 random bytes.
	credentialID string
	// publicKey is the standard base64 form of the PKIX DER public key.
	publicKey string

	mu      sync.Mutex
	counter atomic.Uint32
}

// New creates an authenticator for rpID and origin with a fresh P-256 key, a
// 32-byte random credential ID and a signature counter at zero.
func New(rpID, origin string) (*Authenticator, error) {
	if rpID == "" || origin == "" {
		return nil, errors.New("virtualauthn: relying-party ID and origin are required")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("virtualauthn: generate credential key: %w", err)
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("virtualauthn: encode credential key: %w", err)
	}
	raw := make([]byte, credentialIDLength)
	if _, err := rand.Read(raw); err != nil {
		return nil, fmt.Errorf("virtualauthn: generate credential ID: %w", err)
	}
	return &Authenticator{
		rpID:         rpID,
		origin:       origin,
		key:          key,
		credentialID: base64.RawURLEncoding.EncodeToString(raw),
		publicKey:    base64.StdEncoding.EncodeToString(der),
	}, nil
}

// CredentialID returns the credential ID as unpadded base64url.
func (a *Authenticator) CredentialID() string { return a.credentialID }

// PublicKeyPKIX returns the credential public key as standard base64 of its
// PKIX DER encoding, the form an enrollment statement carries.
func (a *Authenticator) PublicKeyPKIX() string { return a.publicKey }

// Counter returns the stored signature counter: zero before the first
// assertion, then the highest counter this authenticator has signed.
func (a *Authenticator) Counter() uint32 { return a.counter.Load() }

// Assert answers WebAuthn request options with the ordinary assertion
// ceremony, altered by mutations applied in order. The ordinary ceremony
// requires opts.UserVerification to be "required", opts.RPID to equal the
// authenticator's relying-party ID and its credential ID to be listed in
// opts.AllowCredentials (IgnoreAllowList lifts the last two). It then signs
// the next counter and returns
//
//	clientDataJSON     {"type":"webauthn.get","challenge":<opts.Challenge>,"origin":<origin>,"crossOrigin":false}
//	authenticatorData  SHA-256(rpId) || flags (UP 0x01 | UV 0x04) || counter, big-endian, 37 bytes
//	signature          ECDSA P-256 ASN.1 over SHA-256(authenticatorData || SHA-256(clientDataJSON))
//
// with every binary member as unpadded base64url, id == rawId == the
// credential ID, type "public-key" and no user handle. After signing, the
// stored counter becomes max(stored, signed counter). A declined ceremony
// returns a *CeremonyError and changes nothing. Mutations run while the
// authenticator is locked and must not call its Assert method.
func (a *Authenticator) Assert(opts presence.RequestOptions, mutations ...Mutation) (presence.AssertionResponse, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	stored := a.counter.Load()
	if stored == math.MaxUint32 {
		return presence.AssertionResponse{}, &CeremonyError{Reason: DeclinedCounterExhausted}
	}
	c := Ceremony{
		RPID:         a.rpID,
		Type:         assertionType,
		Challenge:    opts.Challenge,
		Origin:       a.origin,
		UserPresent:  true,
		UserVerified: true,
		Counter:      stored + 1,
		CredentialID: a.credentialID,
		Signer:       a,
	}
	for _, mutate := range mutations {
		if mutate != nil {
			mutate(&c)
		}
	}
	if opts.UserVerification != userVerificationNeeded {
		return presence.AssertionResponse{}, &CeremonyError{Reason: DeclinedUserVerification}
	}
	if !c.IgnoreAllowList {
		if opts.RPID != a.rpID {
			return presence.AssertionResponse{}, &CeremonyError{Reason: DeclinedRelyingParty}
		}
		if !offered(opts.AllowCredentials, c.CredentialID) {
			return presence.AssertionResponse{}, &CeremonyError{Reason: DeclinedNotOffered}
		}
	}
	if c.Signer == nil || c.Signer.key == nil {
		return presence.AssertionResponse{}, &CeremonyError{Reason: DeclinedNoSigner}
	}
	clientDataJSON, err := json.Marshal(collectedClientData{
		Type:        c.Type,
		Challenge:   c.Challenge,
		Origin:      c.Origin,
		CrossOrigin: c.CrossOrigin,
	})
	if err != nil {
		return presence.AssertionResponse{}, fmt.Errorf("virtualauthn: encode client data: %w", err)
	}
	authData := authenticatorData(c.RPID, c.UserPresent, c.UserVerified, c.Counter)
	signature, err := sign(c.Signer.key, authData, clientDataJSON)
	if err != nil {
		return presence.AssertionResponse{}, err
	}
	if c.CorruptSignature {
		// Flip the low bit of the last byte: the DER encoding stays well
		// formed while the signed value no longer verifies.
		signature[len(signature)-1] ^= 0x01
	}
	a.counter.Store(max(stored, c.Counter))
	return presence.AssertionResponse{
		ID:    c.CredentialID,
		RawID: c.CredentialID,
		Type:  credentialType,
		Response: presence.AssertionEnvelope{
			ClientDataJSON:    base64.RawURLEncoding.EncodeToString(clientDataJSON),
			AuthenticatorData: base64.RawURLEncoding.EncodeToString(authData),
			Signature:         base64.RawURLEncoding.EncodeToString(signature),
		},
	}, nil
}

// collectedClientData is the WebAuthn CollectedClientData in its serialized
// member order.
type collectedClientData struct {
	Type        string `json:"type"`
	Challenge   string `json:"challenge"`
	Origin      string `json:"origin"`
	CrossOrigin bool   `json:"crossOrigin"`
}

func offered(allow []presence.AllowedCredential, credentialID string) bool {
	for _, descriptor := range allow {
		if descriptor.Type == credentialType && descriptor.ID == credentialID {
			return true
		}
	}
	return false
}

// authenticatorData returns rpIdHash || flags || signCount with no attested
// credential data and no extensions.
func authenticatorData(rpID string, userPresent, userVerified bool, counter uint32) []byte {
	rpIDHash := sha256.Sum256([]byte(rpID))
	out := make([]byte, 0, authenticatorDataLength)
	out = append(out, rpIDHash[:]...)
	var flags byte
	if userPresent {
		flags |= flagUserPresent
	}
	if userVerified {
		flags |= flagUserVerified
	}
	out = append(out, flags)
	return binary.BigEndian.AppendUint32(out, counter)
}

// sign returns the ES256 assertion signature over
// authenticatorData || SHA-256(clientDataJSON).
func sign(key *ecdsa.PrivateKey, authData, clientDataJSON []byte) ([]byte, error) {
	clientDataHash := sha256.Sum256(clientDataJSON)
	signed := sha256.New()
	signed.Write(authData)
	signed.Write(clientDataHash[:])
	signature, err := ecdsa.SignASN1(rand.Reader, key, signed.Sum(nil))
	if err != nil {
		return nil, fmt.Errorf("virtualauthn: sign assertion: %w", err)
	}
	return signature, nil
}
