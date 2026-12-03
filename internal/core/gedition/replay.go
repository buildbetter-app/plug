package gedition

import (
	"bytes"
	"encoding/json"
	"fmt"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/model"
)

// DualKeyReplayAlias seals a predecessor receipt scope alongside its Format-G
// scope key so post-G retries can safely resolve and verify dual-key hits.
type DualKeyReplayAlias struct {
	OldScopeKey    string          `json:"oldScopeKey"`
	NewScopeKey    string          `json:"newScopeKey"`
	PrincipalKind  string          `json:"principalKind"`
	PrincipalID    string          `json:"principalId"`
	AnonymousAgent string          `json:"anonymousAgent,omitempty"`
	Method         string          `json:"method"`
	CallerKey      string          `json:"callerKey"`
	RequestHash    string          `json:"requestHash"`
	Incarnation    string          `json:"incarnation"`
	ExpiresAt      time.Time       `json:"expiresAt"`
	ResponseBytes  json.RawMessage `json:"responseBytes"`
	OriginRevision model.Revision  `json:"originRevision"`
	LineageDigest  string          `json:"lineageDigest"`
}

func validLegacyPrincipalKind(kind string) bool {
	switch kind {
	case "anonymous", "user", "agent", "service", "plugin", "system":
		return true
	default:
		return false
	}
}

// Validate checks every field and anonymity invariant of a DualKeyReplayAlias.
func (a DualKeyReplayAlias) Validate() error {
	if a.OldScopeKey == "" || a.NewScopeKey == "" {
		return fmt.Errorf("gedition replay alias: oldScopeKey and newScopeKey are required")
	}
	if !validLegacyPrincipalKind(a.PrincipalKind) {
		return fmt.Errorf("gedition replay alias: invalid principalKind %q", a.PrincipalKind)
	}
	if a.PrincipalID == "" {
		return fmt.Errorf("gedition replay alias: principalId is required")
	}
	if a.AnonymousAgent != "" && a.PrincipalKind != "anonymous" {
		return fmt.Errorf("gedition replay alias: anonymousAgent is permitted only when principalKind is anonymous")
	}
	if a.Method == "" || a.CallerKey == "" || a.Incarnation == "" {
		return fmt.Errorf("gedition replay alias: method, callerKey, and incarnation are required")
	}
	if !isLowerHex64(a.RequestHash) {
		return fmt.Errorf("gedition replay alias: requestHash must be 64-char lowercase hex")
	}
	if a.ExpiresAt.IsZero() {
		return fmt.Errorf("gedition replay alias: expiresAt is required")
	}
	if len(bytes.TrimSpace(a.ResponseBytes)) == 0 || !json.Valid(a.ResponseBytes) {
		return fmt.Errorf("gedition replay alias: responseBytes must be non-empty valid JSON")
	}
	if a.OriginRevision == "" {
		return fmt.Errorf("gedition replay alias: originRevision is required")
	}
	if err := a.OriginRevision.Validate(); err != nil {
		return fmt.Errorf("gedition replay alias: invalid originRevision: %w", err)
	}
	if !isLowerHex64(a.LineageDigest) {
		return fmt.Errorf("gedition replay alias: lineageDigest must be 64-char lowercase hex")
	}
	return nil
}

// CanonicalJSON validates and canonically encodes a with UTC ExpiresAt.
func (a DualKeyReplayAlias) CanonicalJSON() ([]byte, error) {
	if err := a.Validate(); err != nil {
		return nil, err
	}
	var compact bytes.Buffer
	if err := json.Compact(&compact, a.ResponseBytes); err != nil {
		return nil, fmt.Errorf("gedition replay alias: compact responseBytes: %w", err)
	}
	a.ResponseBytes = json.RawMessage(compact.Bytes())
	a.ExpiresAt = a.ExpiresAt.UTC()
	return json.Marshal(a)
}

// Digest returns the lowercase hex SHA-256 of a's canonical JSON representation.
func (a DualKeyReplayAlias) Digest() (string, error) {
	raw, err := a.CanonicalJSON()
	if err != nil {
		return "", err
	}
	return sha256Hex(raw), nil
}

// EncodeDualKeyReplayAlias validates and canonically encodes a.
func EncodeDualKeyReplayAlias(a DualKeyReplayAlias) ([]byte, error) { return a.CanonicalJSON() }

// DecodeDualKeyReplayAlias strictly decodes and validates a DualKeyReplayAlias.
func DecodeDualKeyReplayAlias(raw []byte) (*DualKeyReplayAlias, error) {
	var a DualKeyReplayAlias
	if err := decodeStrictJSON(raw, &a); err != nil {
		return nil, err
	}
	if err := a.Validate(); err != nil {
		return nil, err
	}
	a.ExpiresAt = a.ExpiresAt.UTC()
	return &a, nil
}
