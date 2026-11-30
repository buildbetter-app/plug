package dumpformat

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

func TestNativeWorkflowCheckpointRoundTripPreservesGenerationAndBytes(t *testing.T) {
	want := driver.Checkpoint{Generation: 17, Payload: nativeWorkflowCheckpointPayload(t, "store-1", "inc-1")}
	raw, err := EncodeNativeWorkflowCheckpoint(want)
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecodeNativeWorkflowCheckpoint(raw)
	if err != nil {
		t.Fatal(err)
	}
	if got.Key != driver.SourcePlaneWorkflowNamespaceV1 || got.Generation != want.Generation || !bytes.Equal(got.Payload, want.Payload) {
		t.Fatalf("checkpoint changed: got=%+v", got)
	}
}

func TestNativeWorkflowCheckpointOrdinaryRoundTripWithoutSourceOrigin(t *testing.T) {
	want := driver.Checkpoint{Generation: 17, Payload: []byte(`{"values":{"workflow/state":{"revision":17,"value":{"items":{}}}}}`)}
	raw, err := EncodeNativeWorkflowCheckpoint(want)
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecodeNativeWorkflowCheckpoint(raw)
	if err != nil {
		t.Fatal(err)
	}
	if got.Generation != want.Generation || !bytes.Equal(got.Payload, want.Payload) {
		t.Fatalf("ordinary checkpoint changed: got=%+v", got)
	}
}

func TestNativeWorkflowCheckpointRejectsMalformedEnvelope(t *testing.T) {
	for _, raw := range []string{
		`{"key":"plugin/workflow/default/durable","generation":0,"payload":"e30="}`,
		`{"key":"plugin/workflow/default/durable","generation":1,"payload":""}`,
		`{"key":"plugin/workflow/default/durable","generation":1,"payload":"e30=","extra":true}`,
		`{"key":"plugin/workflow/default/durable","generation":1,"payload":"!!!"}`,
		`{"key":"plugin/workflow/default/durable","generation":1,"payload":"e30="}{}`,
	} {
		if _, err := DecodeNativeWorkflowCheckpoint([]byte(raw)); err == nil {
			t.Fatalf("malformed checkpoint accepted: %s", raw)
		}
	}
	valid := nativeWorkflowCheckpointPayload(t, "store-1", "inc-1")
	var envelope map[string]any
	if err := json.Unmarshal(valid, &envelope); err != nil {
		t.Fatal(err)
	}
	origin := envelope["sourceOrigin"].(map[string]any)
	delete(origin, "requestHash")
	tamperedPayload, _ := json.Marshal(envelope)
	tampered, _ := json.Marshal(NativeWorkflowCheckpoint{Key: driver.SourcePlaneWorkflowNamespaceV1, Generation: 17, Payload: tamperedPayload})
	if _, err := DecodeNativeWorkflowCheckpoint(tampered); err == nil {
		t.Fatal("checkpoint with incomplete sourceOrigin accepted")
	}
	origin["requestHash"] = "not-a-digest"
	tamperedPayload, _ = json.Marshal(envelope)
	tampered, _ = json.Marshal(NativeWorkflowCheckpoint{Key: driver.SourcePlaneWorkflowNamespaceV1, Generation: 17, Payload: tamperedPayload})
	if _, err := DecodeNativeWorkflowCheckpoint(tampered); err == nil {
		t.Fatal("checkpoint with malformed sourceOrigin digest accepted")
	}
	for name, mutate := range map[string]func(map[string]any){
		"source-store":         func(origin map[string]any) { origin["storeId"] = "" },
		"original-incarnation": func(origin map[string]any) { origin["incarnation"] = "" },
		"origin-schema":        func(origin map[string]any) { origin["version"] = "wrong" },
		"request-hash":         func(origin map[string]any) { origin["requestHash"] = strings.Repeat("c", 64) },
		"namespace":            func(origin map[string]any) { origin["namespace"] = "plugin/other/default/durable" },
		"logical-image-digest": func(origin map[string]any) { origin["logicalImageSHA256"] = strings.Repeat("d", 64) },
	} {
		t.Run(name, func(t *testing.T) {
			generation := uint64(17)
			valid := nativeWorkflowCheckpointPayload(t, "store-1", "inc-1")
			if name == "logical-image-digest" {
				generation = 1
				valid = nativeWorkflowCheckpointPayloadAt(t, "store-1", "inc-1", 1)
			}
			var value map[string]any
			if err := json.Unmarshal(valid, &value); err != nil {
				t.Fatal(err)
			}
			mutate(value["sourceOrigin"].(map[string]any))
			tamperedPayload, err := json.Marshal(value)
			if err != nil {
				t.Fatal(err)
			}
			tampered, err := json.Marshal(NativeWorkflowCheckpoint{Key: driver.SourcePlaneWorkflowNamespaceV1, Generation: generation, Payload: tamperedPayload})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := DecodeNativeWorkflowCheckpoint(tampered); err == nil {
				t.Fatal("tampered sourceOrigin accepted")
			}
		})
	}
	var validEnvelope map[string]any
	if err := json.Unmarshal(valid, &validEnvelope); err != nil {
		t.Fatal(err)
	}
	validOrigin := validEnvelope["sourceOrigin"].(map[string]any)
	for name, payload := range map[string]map[string]any{
		"missing-values":         {"sourceOrigin": validOrigin},
		"missing-workflow-state": {"values": map[string]any{}, "sourceOrigin": validOrigin},
		"null-source-origin":     {"values": map[string]any{}, "sourceOrigin": nil},
		"empty-source-origin":    {"values": map[string]any{}, "sourceOrigin": map[string]any{}},
	} {
		t.Run(name, func(t *testing.T) {
			data, err := json.Marshal(payload)
			if err != nil {
				t.Fatal(err)
			}
			outer, err := json.Marshal(NativeWorkflowCheckpoint{Key: driver.SourcePlaneWorkflowNamespaceV1, Generation: 17, Payload: data})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := DecodeNativeWorkflowCheckpoint(outer); err == nil {
				t.Fatal("malformed checkpoint payload accepted")
			}
		})
	}
}

func nativeWorkflowCheckpointPayload(t *testing.T, store, incarnation string) []byte {
	return nativeWorkflowCheckpointPayloadAt(t, store, incarnation, 17)
}

func nativeWorkflowCheckpointPayloadAt(t *testing.T, store, incarnation string, revision uint64) []byte {
	t.Helper()
	logical := []byte(`{"runs":{},"items":{},"receipts":{},"source":{}}`)
	sum := sha256.Sum256(logical)
	payload, err := json.Marshal(map[string]any{
		"values": map[string]any{"workflow/state": map[string]any{"revision": revision, "value": json.RawMessage(logical)}},
		"sourceOrigin": map[string]any{
			"version": driver.SourcePlaneOriginVersionV1, "jointPlanDigest": strings.Repeat("a", 64), "requestHash": strings.Repeat("b", 64),
			"storeId": store, "incarnation": incarnation, "namespace": driver.SourcePlaneWorkflowNamespaceV1, "initialGeneration": 1,
			"logicalImageSHA256": hex.EncodeToString(sum[:]), "lifetime": string(driver.CheckpointLifetimeRestart),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return payload
}
