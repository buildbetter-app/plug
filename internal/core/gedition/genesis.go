package gedition

import (
	"encoding/json"
	"fmt"
)

// GenesisReceipt seals the explicit empty R-predecessor receipt of a newly
// initialized Format-G store.
type GenesisReceipt struct {
	StoreID                string `json:"storeId"`
	Incarnation            string `json:"incarnation"`
	GenesisDigest          string `json:"genesisDigest"`
	PublishedProfile       string `json:"publishedProfile"`
	Preset                 string `json:"preset,omitempty"`
	OntologyDigest         string `json:"ontologyDigest"`
	PredecessorR           string `json:"predecessorR"`
	FormatGMarkerDigest    string `json:"formatGMarkerDigest"`
	RequestKey             string `json:"requestKey,omitempty"`
	ConnectionInstructions string `json:"connectionInstructions,omitempty"`
}

// ComputeGenesisDigest computes the canonical SHA-256 genesis digest over the
// sealed identity, profile, preset, ontology, empty predecessor, and marker
// commitment fields (excluding GenesisDigest itself and connection hint text).
func (g GenesisReceipt) ComputeGenesisDigest() (string, error) {
	payload := struct {
		StoreID             string `json:"storeId"`
		Incarnation         string `json:"incarnation"`
		PublishedProfile    string `json:"publishedProfile"`
		Preset              string `json:"preset,omitempty"`
		OntologyDigest      string `json:"ontologyDigest"`
		PredecessorR        string `json:"predecessorR"`
		FormatGMarkerDigest string `json:"formatGMarkerDigest"`
		RequestKey          string `json:"requestKey,omitempty"`
	}{
		StoreID:             g.StoreID,
		Incarnation:         g.Incarnation,
		PublishedProfile:    g.PublishedProfile,
		Preset:              g.Preset,
		OntologyDigest:      g.OntologyDigest,
		PredecessorR:        g.PredecessorR,
		FormatGMarkerDigest: g.FormatGMarkerDigest,
		RequestKey:          g.RequestKey,
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	return sha256Hex(raw), nil
}

// Validate checks every field and explicit empty R-predecessor invariant of a
// GenesisReceipt.
func (g GenesisReceipt) Validate() error {
	if g.StoreID == "" || g.Incarnation == "" {
		return fmt.Errorf("gedition genesis: storeId and incarnation are required")
	}
	if !isLowerHex64(g.GenesisDigest) {
		return fmt.Errorf("gedition genesis: genesisDigest must be 64-char lowercase hex")
	}
	if g.PublishedProfile == "" {
		return fmt.Errorf("gedition genesis: publishedProfile is required")
	}
	if !isLowerHex64(g.OntologyDigest) {
		return fmt.Errorf("gedition genesis: ontologyDigest must be 64-char lowercase hex")
	}
	if g.PredecessorR != "" && g.PredecessorR != GenesisPredecessorEmpty {
		return fmt.Errorf("gedition genesis: predecessorR must be empty or %q, got %q", GenesisPredecessorEmpty, g.PredecessorR)
	}
	if !isLowerHex64(g.FormatGMarkerDigest) {
		return fmt.Errorf("gedition genesis: formatGMarkerDigest must be 64-char lowercase hex")
	}
	return nil
}

// CanonicalJSON validates and canonically encodes g.
func (g GenesisReceipt) CanonicalJSON() ([]byte, error) {
	if err := g.Validate(); err != nil {
		return nil, err
	}
	return json.Marshal(g)
}

// EncodeGenesisReceipt validates and canonically encodes g.
func EncodeGenesisReceipt(g GenesisReceipt) ([]byte, error) { return g.CanonicalJSON() }

// DecodeGenesisReceipt strictly decodes and validates a GenesisReceipt.
func DecodeGenesisReceipt(raw []byte) (*GenesisReceipt, error) {
	var g GenesisReceipt
	if err := decodeStrictJSON(raw, &g); err != nil {
		return nil, err
	}
	if err := g.Validate(); err != nil {
		return nil, err
	}
	return &g, nil
}
