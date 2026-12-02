package edition2

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
)

// CanonicalJSON returns the canonical encoding that Digest binds: the
// encoding/json form of the compiled catalog, with struct members in
// declaration order, map keys sorted, and every raw operand and default
// already canonical compact JSON. Policy Canonical and Digest members and the
// catalog Digest are excluded. Member order, whitespace and string escapes
// of the source document therefore never change it; any compiled semantic
// change does.
func (c *Catalog) CanonicalJSON() ([]byte, error) { return json.Marshal(c) }

// seal computes each policy's canonical definition and digest, then the
// catalog digest.
func (c *compiler) seal() error {
	for key, p := range c.cat.Policies {
		canonical, err := json.Marshal(p)
		if err != nil {
			return planError(CodeInvalidValue, pointer("", "attestation_policies", key), "canonical policy encoding failed: %v", err)
		}
		p.Canonical, p.Digest = canonical, sha256Hex(canonical)
		c.cat.Policies[key] = p
	}
	canonical, err := c.cat.CanonicalJSON()
	if err != nil {
		return planError(CodeInvalidValue, "", "canonical catalog encoding failed: %v", err)
	}
	c.cat.Digest = sha256Hex(canonical)
	return nil
}

// sha256Hex is the lowercase hex SHA-256 used by both digests; for a policy
// it equals gatestate.PolicyDigest(Canonical).
func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
