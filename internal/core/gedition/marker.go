package gedition

import (
	"bytes"
	"encoding/json"
	"fmt"

	"github.com/buildbetter-app/plugs/internal/core/model"
)

// Marker records the durable Format-G edition seal on a store. On G-without-I
// stores IdentitySealed must be false.
type Marker struct {
	StoreID                     string          `json:"storeId"`
	Incarnation                 string          `json:"incarnation"`
	Edition                     string          `json:"edition"`
	SourceEdition               string          `json:"sourceEdition"`
	Genesis                     bool            `json:"genesis"`
	PredecessorRMarkerDigest    string          `json:"predecessorRMarkerDigest,omitempty"`
	PredecessorHead             model.Revision  `json:"predecessorHead,omitempty"`
	EnvelopeDigest              string          `json:"envelopeDigest"`
	CompilationDigest           string          `json:"compilationDigest"`
	SourceSnapshotDigest        string          `json:"sourceSnapshotDigest,omitempty"`
	EnvelopeJSON                json.RawMessage `json:"envelopeJson"`
	SourcePhysicalGen           uint64          `json:"sourcePhysicalGen"`
	TargetPhysicalGen           uint64          `json:"targetPhysicalGen"`
	LegacyGateIndicatorsEnabled bool            `json:"legacyGateIndicatorsEnabled,omitempty"`
	IdentitySealed              bool            `json:"identitySealed"`
}

// Validate verifies structural and cryptographic invariants of a Format-G
// edition marker.
func (m Marker) Validate() error {
	if m.StoreID == "" {
		return fmt.Errorf("gedition marker: storeId is required")
	}
	if m.Incarnation == "" {
		return fmt.Errorf("gedition marker: incarnation is required")
	}
	if m.Edition != EditionG {
		return fmt.Errorf("gedition marker: edition %q must be %q", m.Edition, EditionG)
	}
	if !validSourceEdition(m.SourceEdition) {
		return fmt.Errorf("gedition marker: invalid sourceEdition %q", m.SourceEdition)
	}
	if m.Genesis {
		if m.SourceEdition != SourceEditionG {
			return fmt.Errorf("gedition marker: genesis marker requires sourceEdition %q", SourceEditionG)
		}
		if m.PredecessorRMarkerDigest != "" {
			return fmt.Errorf("gedition marker: genesis marker must not carry predecessorRMarkerDigest")
		}
		if m.PredecessorHead != "" && !m.PredecessorHead.IsZero() {
			return fmt.Errorf("gedition marker: genesis marker must not carry non-zero predecessorHead")
		}
		if m.SourcePhysicalGen != 0 {
			return fmt.Errorf("gedition marker: genesis marker must have sourcePhysicalGen 0")
		}
	} else {
		if m.SourceEdition == SourceEditionG {
			return fmt.Errorf("gedition marker: non-genesis marker requires a predecessor sourceEdition")
		}
		if !isLowerHex64(m.PredecessorRMarkerDigest) {
			return fmt.Errorf("gedition marker: non-genesis marker requires valid 64-hex predecessorRMarkerDigest")
		}
		if m.PredecessorHead == "" {
			return fmt.Errorf("gedition marker: non-genesis marker requires predecessorHead")
		}
		if err := m.PredecessorHead.Validate(); err != nil {
			return fmt.Errorf("gedition marker: invalid predecessorHead: %w", err)
		}
		if m.SourceSnapshotDigest != "" && !isLowerHex64(m.SourceSnapshotDigest) {
			return fmt.Errorf("gedition marker: invalid sourceSnapshotDigest")
		}
		if m.TargetPhysicalGen <= m.SourcePhysicalGen {
			return fmt.Errorf("gedition marker: targetPhysicalGen (%d) must exceed sourcePhysicalGen (%d)", m.TargetPhysicalGen, m.SourcePhysicalGen)
		}
	}
	if m.TargetPhysicalGen == 0 {
		return fmt.Errorf("gedition marker: targetPhysicalGen must be positive")
	}
	if !isLowerHex64(m.EnvelopeDigest) {
		return fmt.Errorf("gedition marker: envelopeDigest must be 64-char lowercase hex")
	}
	if !isLowerHex64(m.CompilationDigest) {
		return fmt.Errorf("gedition marker: compilationDigest must be 64-char lowercase hex")
	}
	if m.SourceSnapshotDigest != "" && !isLowerHex64(m.SourceSnapshotDigest) {
		return fmt.Errorf("gedition marker: sourceSnapshotDigest must be 64-char lowercase hex")
	}
	trimmed := bytes.TrimSpace(m.EnvelopeJSON)
	if len(trimmed) == 0 || trimmed[0] != '{' || !json.Valid(trimmed) {
		return fmt.Errorf("gedition marker: envelopeJson must be a valid JSON object")
	}
	return nil
}

// ValidateGOnly enforces all Marker invariants and refuses any marker with
// IdentitySealed == true (which belongs strictly to the separate Profile I seal).
func (m Marker) ValidateGOnly() error {
	if err := m.Validate(); err != nil {
		return err
	}
	if m.IdentitySealed {
		return fmt.Errorf("gedition marker: identitySealed must be false on G-without-I stores")
	}
	return nil
}

// CanonicalJSON encodes m as canonical JSON after validation.
func (m Marker) CanonicalJSON() ([]byte, error) {
	if err := m.Validate(); err != nil {
		return nil, err
	}
	var compact bytes.Buffer
	if err := json.Compact(&compact, m.EnvelopeJSON); err != nil {
		return nil, fmt.Errorf("gedition marker: compact envelopeJson: %w", err)
	}
	m.EnvelopeJSON = json.RawMessage(compact.Bytes())
	return json.Marshal(m)
}

// Digest returns the lowercase hex SHA-256 of m's canonical JSON representation.
func (m Marker) Digest() (string, error) {
	raw, err := m.CanonicalJSON()
	if err != nil {
		return "", err
	}
	return sha256Hex(raw), nil
}

// EncodeMarker validates and canonically encodes a Format-G marker.
func EncodeMarker(m Marker) ([]byte, error) { return m.CanonicalJSON() }

// DecodeMarker strictly decodes and validates a Format-G marker.
func DecodeMarker(raw []byte) (*Marker, error) {
	var m Marker
	if err := decodeStrictJSON(raw, &m); err != nil {
		return nil, err
	}
	if err := m.Validate(); err != nil {
		return nil, err
	}
	return &m, nil
}

// DecodeMarkerGOnly strictly decodes a Format-G marker and enforces
// ValidateGOnly (refusing IdentitySealed == true).
func DecodeMarkerGOnly(raw []byte) (*Marker, error) {
	m, err := DecodeMarker(raw)
	if err != nil {
		return nil, err
	}
	if err := m.ValidateGOnly(); err != nil {
		return nil, err
	}
	return m, nil
}
