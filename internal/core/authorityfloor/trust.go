package authorityfloor

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
)

// Signer signs registry results. Only the registry process holds it.
type Signer struct {
	Registry string
	Key      ed25519.PrivateKey
}

// Verifier checks registry results against the operator-pinned public key.
// The owner never derives it from the Plug store.
type Verifier struct {
	Registry string
	Key      ed25519.PublicKey
}

func (s Signer) valid() bool { return s.Registry != "" && len(s.Key) == ed25519.PrivateKeySize }

func (v Verifier) valid() bool { return v.Registry != "" && len(v.Key) == ed25519.PublicKeySize }

func sign(key ed25519.PrivateKey, message []byte) string {
	return hex.EncodeToString(ed25519.Sign(key, message))
}

func verify(key ed25519.PublicKey, message []byte, signature string) bool {
	raw, err := hex.DecodeString(signature)
	if err != nil || len(raw) != ed25519.SignatureSize {
		return false
	}
	return ed25519.Verify(key, message, raw)
}

// SignTerm sets receipt.Registry and receipt.Signature.
func (s Signer) SignTerm(receipt TermReceipt) TermReceipt {
	receipt.Registry, receipt.Signature = s.Registry, ""
	receipt.Signature = sign(s.Key, termBytes(receipt))
	return receipt
}

// SignAppend sets receipt.Registry and receipt.Signature.
func (s Signer) SignAppend(receipt AppendReceipt) AppendReceipt {
	receipt.Registry, receipt.Signature = s.Registry, ""
	receipt.Signature = sign(s.Key, appendBytes(receipt))
	return receipt
}

// SignState sets state.Registry, the embedded term signature and
// state.Signature.
func (s Signer) SignState(state State) State {
	state.Registry, state.Signature = s.Registry, ""
	state.Current = s.SignTerm(state.Current)
	state.Signature = sign(s.Key, stateBytes(state))
	return state
}

// Term verifies a term receipt.
func (v Verifier) Term(receipt TermReceipt) error {
	if !v.valid() || receipt.Registry != v.Registry || !verify(v.Key, termBytes(receipt), receipt.Signature) {
		return ErrSignature
	}
	return nil
}

// Append verifies an append receipt, including its chain digest.
func (v Verifier) Append(receipt AppendReceipt) error {
	if !v.valid() || receipt.Registry != v.Registry || !verify(v.Key, appendBytes(receipt), receipt.Signature) {
		return ErrSignature
	}
	if ChainDigest(receipt.Installation, receipt.Entry) != receipt.Entry.Chain {
		return ErrSignature
	}
	return nil
}

// State verifies a current read: both signatures, every entry's chain link
// from the installation genesis, and the floor root.
func (v Verifier) State(state State, lineage string) error {
	if !v.valid() || state.Registry != v.Registry || !verify(v.Key, stateBytes(state), state.Signature) {
		return ErrSignature
	}
	if err := v.Term(state.Current); err != nil {
		return err
	}
	if state.Current.Term == 0 && len(state.Entries) == 0 {
		return nil
	}
	// The embedded term must describe the same installation whose chain is
	// verified below.
	if state.Current.Installation != state.Installation {
		return ErrSignature
	}
	previous := Genesis(state.Installation, lineage)
	for _, entry := range state.Entries {
		if entry.Previous != previous || ChainDigest(state.Installation, entry) != entry.Chain {
			return ErrSignature
		}
		previous = entry.Chain
	}
	if state.Current.Chain != previous || state.Current.Root != FloorRoot(state.Installation, state.Entries) || state.Current.Entries != len(state.Entries) {
		return ErrSignature
	}
	return nil
}

// RequestMAC is the capability MAC over one request: the route path and the
// exact request body, keyed by the installation capability key.
func RequestMAC(key []byte, path string, body []byte) string {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(Version + "\x00" + path + "\x00"))
	_, _ = mac.Write(body)
	return hex.EncodeToString(mac.Sum(nil))
}

// ValidRequestMAC compares a presented MAC in constant time.
func ValidRequestMAC(key []byte, path string, body []byte, presented string) bool {
	want, err := hex.DecodeString(RequestMAC(key, path, body))
	if err != nil {
		return false
	}
	got, err := hex.DecodeString(presented)
	if err != nil {
		return false
	}
	return hmac.Equal(want, got)
}
