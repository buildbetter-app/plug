package dumpformat

import (
	"bytes"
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
	value.Payload = append([]byte(nil), value.Payload...)
	return value, nil
}
