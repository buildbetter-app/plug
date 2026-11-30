package dumpformat

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"

	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// NativeWorkflowCheckpoint is the exact durable provider image captured at a
// pinned native head. Payload uses encoding/json's canonical base64 encoding
// for the provider's JSON checkpoint bytes.
type NativeWorkflowCheckpoint struct {
	Key        string `json:"key"`
	Generation uint64 `json:"generation"`
	Payload    []byte `json:"payload"`
}

// EncodeNativeWorkflowCheckpoint returns the canonical member bytes.
func EncodeNativeWorkflowCheckpoint(checkpoint driver.Checkpoint) ([]byte, error) {
	if checkpoint.Generation == 0 || len(checkpoint.Payload) == 0 || !json.Valid(checkpoint.Payload) {
		return nil, fmt.Errorf("invalid workflow checkpoint")
	}
	if err := ValidateNativeWorkflowCheckpointPayload(checkpoint.Generation, checkpoint.Payload); err != nil {
		return nil, err
	}
	value := NativeWorkflowCheckpoint{Key: driver.SourcePlaneWorkflowNamespaceV1, Generation: checkpoint.Generation, Payload: append([]byte(nil), checkpoint.Payload...)}
	data, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

// DecodeNativeWorkflowCheckpoint validates the complete checkpoint envelope
// and returns detached payload bytes.
func DecodeNativeWorkflowCheckpoint(raw []byte) (NativeWorkflowCheckpoint, error) {
	var value NativeWorkflowCheckpoint
	check := json.NewDecoder(bytes.NewReader(raw))
	check.UseNumber()
	if err := checkValue(check, 0); err != nil {
		return NativeWorkflowCheckpoint{}, fmt.Errorf("invalid workflow checkpoint: %w", err)
	}
	if _, err := check.Token(); err != io.EOF {
		if err == nil {
			return NativeWorkflowCheckpoint{}, fmt.Errorf("invalid workflow checkpoint: trailing JSON data")
		}
		return NativeWorkflowCheckpoint{}, fmt.Errorf("invalid workflow checkpoint: %w", err)
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&value); err != nil {
		return NativeWorkflowCheckpoint{}, fmt.Errorf("invalid workflow checkpoint: %w", err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); err == nil {
		return NativeWorkflowCheckpoint{}, fmt.Errorf("invalid workflow checkpoint: trailing JSON data")
	} else if err != io.EOF {
		return NativeWorkflowCheckpoint{}, fmt.Errorf("invalid workflow checkpoint: %w", err)
	}
	if value.Key != driver.SourcePlaneWorkflowNamespaceV1 || value.Generation == 0 || len(value.Payload) == 0 || !json.Valid(value.Payload) {
		return NativeWorkflowCheckpoint{}, fmt.Errorf("invalid workflow checkpoint key")
	}
	if err := ValidateNativeWorkflowCheckpointPayload(value.Generation, value.Payload); err != nil {
		return NativeWorkflowCheckpoint{}, err
	}
	value.Payload = append([]byte(nil), value.Payload...)
	return value, nil
}

// ValidateNativeWorkflowCheckpointPayload validates the complete provider
// envelope, including its immutable source-origin binding and logical-image
// digest, before a restore transaction can stage it.
func ValidateNativeWorkflowCheckpointPayload(generation uint64, payload []byte) error {
	_, err := NativeWorkflowCheckpointOrigin(generation, payload)
	return err
}

// NativeWorkflowCheckpointOrigin validates the envelope and returns its
// optional immutable provider origin.
func NativeWorkflowCheckpointOrigin(generation uint64, payload []byte) (*driver.SourcePlaneOriginBindingV1, error) {
	if generation == 0 || len(payload) == 0 || !json.Valid(payload) {
		return nil, fmt.Errorf("invalid workflow checkpoint payload")
	}
	check := json.NewDecoder(bytes.NewReader(payload))
	check.UseNumber()
	if err := checkValue(check, 0); err != nil {
		return nil, fmt.Errorf("invalid workflow checkpoint payload: %w", err)
	}
	if _, err := check.Token(); err != io.EOF {
		return nil, fmt.Errorf("invalid workflow checkpoint payload: trailing JSON data")
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(payload, &fields); err != nil || fields == nil {
		return nil, fmt.Errorf("invalid workflow checkpoint envelope")
	}
	if originRaw, present := fields["sourceOrigin"]; !present {
		return nil, validateOrdinaryWorkflowCheckpoint(fields)
	} else if bytes.Equal(bytes.TrimSpace(originRaw), []byte("null")) {
		return nil, fmt.Errorf("invalid workflow checkpoint source origin")
	}
	origin, revision, logical, err := driver.ReadSourcePlaneCheckpointEnvelope(driver.Checkpoint{Generation: generation, Payload: payload})
	if err != nil {
		return nil, fmt.Errorf("invalid workflow checkpoint envelope: %w", err)
	}
	if origin.Version != driver.SourcePlaneOriginVersionV1 || origin.Namespace != driver.SourcePlaneWorkflowNamespaceV1 || origin.InitialGeneration != 1 || origin.InitialGeneration > generation || origin.Lifetime.Validate() != nil || driver.ValidateCheckpointKey(string(origin.StoreID)) != nil || driver.ValidateCheckpointKey(origin.Incarnation) != nil {
		return nil, fmt.Errorf("invalid workflow checkpoint source origin")
	}
	for _, digest := range []string{origin.JointPlanDigest, origin.RequestHash, origin.LogicalImageSHA256} {
		decoded, decodeErr := hex.DecodeString(digest)
		if decodeErr != nil || len(decoded) != sha256.Size || hex.EncodeToString(decoded) != digest {
			return nil, fmt.Errorf("invalid workflow checkpoint source digest")
		}
	}
	if revision == 0 || len(logical) == 0 {
		return nil, fmt.Errorf("invalid workflow checkpoint logical image")
	}
	if generation == origin.InitialGeneration {
		sum := sha256.Sum256(logical)
		if revision != 1 || hex.EncodeToString(sum[:]) != origin.LogicalImageSHA256 {
			return nil, fmt.Errorf("workflow checkpoint initial logical image differs")
		}
	}
	return &origin, nil
}

func validateOrdinaryWorkflowCheckpoint(fields map[string]json.RawMessage) error {
	if len(fields) != 1 {
		return fmt.Errorf("invalid ordinary workflow checkpoint envelope")
	}
	rawValues, ok := fields["values"]
	if !ok || len(rawValues) == 0 || bytes.Equal(bytes.TrimSpace(rawValues), []byte("null")) {
		return fmt.Errorf("invalid ordinary workflow checkpoint values")
	}
	var values map[string]json.RawMessage
	if err := json.Unmarshal(rawValues, &values); err != nil || values == nil {
		return fmt.Errorf("invalid ordinary workflow checkpoint values")
	}
	for key, rawValue := range values {
		if err := driver.ValidateCheckpointKey(key); err != nil {
			return err
		}
		var value struct {
			Revision uint64          `json:"revision"`
			Payload  json.RawMessage `json:"value"`
		}
		decoder := json.NewDecoder(bytes.NewReader(rawValue))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&value); err != nil {
			return fmt.Errorf("invalid ordinary workflow checkpoint value %q", key)
		}
		if value.Revision == 0 && len(value.Payload) != 0 {
			return fmt.Errorf("ordinary workflow checkpoint value %q has a zero revision", key)
		}
	}
	return nil
}
