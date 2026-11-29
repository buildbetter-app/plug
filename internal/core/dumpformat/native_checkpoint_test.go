package dumpformat

import (
	"bytes"
	"testing"

	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

func TestNativeWorkflowCheckpointRoundTripPreservesGenerationAndBytes(t *testing.T) {
	want := driver.Checkpoint{Generation: 17, Payload: []byte(`{"values":{"workflow/state":{"revision":17,"value":{"items":{}}}}}`)}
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
}
