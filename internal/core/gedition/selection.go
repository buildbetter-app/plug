package gedition

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/model"
)

// SelectionRecord is the durable cross-store activation record governing
// physical switches into Format G. Only State == SelectionStateSelected grants
// permission to acquire a writable lease on NewTargetID.
type SelectionRecord struct {
	SwitchID       string         `json:"switchId"`
	State          string         `json:"state"`
	OldTargetID    string         `json:"oldTargetId"`
	NewTargetID    string         `json:"newTargetId"`
	OriginStoreID  string         `json:"originStoreId"`
	Head           model.Revision `json:"head"`
	PolicyDigest   string         `json:"policyDigest"`
	ManifestDigest string         `json:"manifestDigest"`
	UpdatedAt      time.Time      `json:"updatedAt"`
}

// Validate checks every field and state invariant of a SelectionRecord.
func (s SelectionRecord) Validate() error {
	if s.SwitchID == "" {
		return fmt.Errorf("gedition selection: switchId is required")
	}
	switch s.State {
	case SelectionStatePrepared, SelectionStateOldFenced, SelectionStateSelected:
	default:
		return fmt.Errorf("gedition selection: invalid state %q", s.State)
	}
	if s.OldTargetID == "" {
		return fmt.Errorf("gedition selection: oldTargetId is required")
	}
	if s.NewTargetID == "" {
		return fmt.Errorf("gedition selection: newTargetId is required")
	}
	if s.OldTargetID == s.NewTargetID {
		return fmt.Errorf("gedition selection: oldTargetId and newTargetId must differ")
	}
	if s.OriginStoreID == "" {
		return fmt.Errorf("gedition selection: originStoreId is required")
	}
	if s.Head == "" {
		return fmt.Errorf("gedition selection: head is required")
	}
	if err := s.Head.Validate(); err != nil {
		return fmt.Errorf("gedition selection: invalid head: %w", err)
	}
	if !isLowerHex64(s.PolicyDigest) {
		return fmt.Errorf("gedition selection: policyDigest must be 64-char lowercase hex")
	}
	if !isLowerHex64(s.ManifestDigest) {
		return fmt.Errorf("gedition selection: manifestDigest must be 64-char lowercase hex")
	}
	if s.UpdatedAt.IsZero() {
		return fmt.Errorf("gedition selection: updatedAt is required")
	}
	return nil
}

// AllowsWritableLease reports whether the selection record authorizes acquiring
// a writable lease on NewTargetID.
func (s SelectionRecord) AllowsWritableLease() bool {
	return s.State == SelectionStateSelected
}

// CanonicalJSON validates and canonically encodes s with UTC UpdatedAt.
func (s SelectionRecord) CanonicalJSON() ([]byte, error) {
	if err := s.Validate(); err != nil {
		return nil, err
	}
	s.UpdatedAt = s.UpdatedAt.UTC()
	return json.Marshal(s)
}

// Digest returns the lowercase hex SHA-256 of s's canonical JSON encoding.
func (s SelectionRecord) Digest() (string, error) {
	raw, err := s.CanonicalJSON()
	if err != nil {
		return "", err
	}
	return sha256Hex(raw), nil
}

// EncodeSelectionRecord validates and canonically encodes a SelectionRecord.
func EncodeSelectionRecord(rec SelectionRecord) ([]byte, error) { return rec.CanonicalJSON() }

// DecodeSelectionRecord strictly decodes and validates a SelectionRecord.
func DecodeSelectionRecord(raw []byte) (*SelectionRecord, error) {
	var rec SelectionRecord
	if err := decodeStrictJSON(raw, &rec); err != nil {
		return nil, err
	}
	if err := rec.Validate(); err != nil {
		return nil, err
	}
	rec.UpdatedAt = rec.UpdatedAt.UTC()
	return &rec, nil
}

// WriteSelectionFile atomically writes and fsyncs rec to path, including
// syncing the containing directory after rename.
func WriteSelectionFile(path string, rec SelectionRecord) error {
	if path == "" {
		return fmt.Errorf("gedition selection: file path is required")
	}
	raw, err := rec.CanonicalJSON()
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("gedition selection: ensure parent dir: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".selection-*.tmp")
	if err != nil {
		return fmt.Errorf("gedition selection: create temp file: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("gedition selection: chmod temp file: %w", err)
	}
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("gedition selection: write temp file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("gedition selection: sync temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("gedition selection: close temp file: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("gedition selection: atomic rename: %w", err)
	}
	cleanup = false
	parent, err := os.Open(dir)
	if err != nil {
		return fmt.Errorf("gedition selection: open parent dir for sync: %w", err)
	}
	syncErr := parent.Sync()
	closeErr := parent.Close()
	if syncErr != nil {
		return fmt.Errorf("gedition selection: sync parent dir: %w", syncErr)
	}
	if closeErr != nil {
		return fmt.Errorf("gedition selection: close parent dir: %w", closeErr)
	}
	return nil
}

// ReadSelectionFile reads and strictly validates a durable SelectionRecord file.
func ReadSelectionFile(path string) (*SelectionRecord, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("gedition selection: read %q: %w", path, err)
	}
	return DecodeSelectionRecord(raw)
}
