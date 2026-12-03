package virtualauthn

// Ceremony is the complete input of one assertion. Assert fills it with the
// ordinary values, applies the mutations in order and then signs exactly the
// bytes it describes, so a mutated ceremony is still a genuine signature by
// Signer over wrong inputs.
type Ceremony struct {
	// RPID is hashed into authenticatorData as rpIdHash. Ordinary: the
	// authenticator's relying-party ID.
	RPID string
	// Type is clientDataJSON.type. Ordinary: "webauthn.get".
	Type string
	// Challenge is clientDataJSON.challenge, copied verbatim. Ordinary:
	// opts.Challenge.
	Challenge string
	// Origin is clientDataJSON.origin. Ordinary: the authenticator's origin.
	Origin string
	// CrossOrigin is clientDataJSON.crossOrigin. Ordinary: false.
	CrossOrigin bool
	// UserPresent and UserVerified set the UP (0x01) and UV (0x04) flags.
	// Ordinary: both set.
	UserPresent  bool
	UserVerified bool
	// Counter is the big-endian signature counter in authenticatorData.
	// Ordinary: the stored counter plus one. After signing, the stored
	// counter becomes max(stored, Counter).
	Counter uint32
	// CredentialID is returned as id and rawId and, unless IgnoreAllowList
	// is set, must be offered in allowCredentials. Ordinary: this
	// authenticator's credential ID.
	CredentialID string
	// Signer is the authenticator whose private key signs. Ordinary: this
	// authenticator. A different signer's own counter is not touched.
	Signer *Authenticator
	// CorruptSignature flips one bit of the signature after signing.
	CorruptSignature bool
	// IgnoreAllowList answers even when CredentialID is not offered in
	// allowCredentials or the options name another relying-party ID.
	IgnoreAllowList bool
}

// Mutation alters one ceremony before it is signed.
type Mutation func(*Ceremony)

// WithOrigin sets clientDataJSON.origin.
func WithOrigin(origin string) Mutation {
	return func(c *Ceremony) { c.Origin = origin }
}

// WithRPID hashes rpID into authenticatorData instead of the authenticator's
// relying-party ID. It does not change which request options are answered.
func WithRPID(rpID string) Mutation {
	return func(c *Ceremony) { c.RPID = rpID }
}

// WithType sets clientDataJSON.type.
func WithType(t string) Mutation {
	return func(c *Ceremony) { c.Type = t }
}

// WithChallenge sets clientDataJSON.challenge to b64 verbatim.
func WithChallenge(b64 string) Mutation {
	return func(c *Ceremony) { c.Challenge = b64 }
}

// WithoutUserVerification clears the UV flag.
func WithoutUserVerification() Mutation {
	return func(c *Ceremony) { c.UserVerified = false }
}

// WithoutUserPresence clears the UP flag.
func WithoutUserPresence() Mutation {
	return func(c *Ceremony) { c.UserPresent = false }
}

// WithCounter signs the explicit counter n. The stored counter becomes
// max(stored, n), so a lower or repeated n never rewinds it.
func WithCounter(n uint32) Mutation {
	return func(c *Ceremony) { c.Counter = n }
}

// CorruptSignature flips one bit of the signature after signing.
func CorruptSignature() Mutation {
	return func(c *Ceremony) { c.CorruptSignature = true }
}

// SignWith signs with other's private key while presenting this
// authenticator's credential ID and counter. A nil other declines the
// ceremony.
func SignWith(other *Authenticator) Mutation {
	return func(c *Ceremony) { c.Signer = other }
}

// WithCrossOrigin sets clientDataJSON.crossOrigin to true.
func WithCrossOrigin() Mutation {
	return func(c *Ceremony) { c.CrossOrigin = true }
}

// IgnoreAllowList answers even when the presented credential is not offered
// in allowCredentials or the options name another relying-party ID.
func IgnoreAllowList() Mutation {
	return func(c *Ceremony) { c.IgnoreAllowList = true }
}

// WithCredentialID presents id as both id and rawId.
func WithCredentialID(id string) Mutation {
	return func(c *Ceremony) { c.CredentialID = id }
}
