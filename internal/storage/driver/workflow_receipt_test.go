package driver

import (
	"fmt"
	"strings"
	"testing"
)

func TestReceiptProofCoversOnlyUnchangedWorkflowProjection(t *testing.T) {
	image := func(generation uint64) Checkpoint {
		return Checkpoint{Generation: generation, Payload: []byte(fmt.Sprintf(`{"values":{"workflow/state":{"revision":%d,"value":{"runs":{"r":{"owner":"ann","itemIds":["n"]}},"items":{"n":{"type":"work","status":"open","fields":{"review":"needed"},"project":"work","links":[{"to":"A","properties":{"role":"home"}}]}},"source":{"route":"existing"},"receipts":{"r":{"key":"r"}},"audit":[{"event":"receipt-%d"}]}}},"sourceOrigin":{"version":"original"}}`, generation, generation))}
	}
	old, next := image(11), image(12)
	if !WorkflowReceiptOnly(old, next) {
		t.Fatal("receipt and audit with identical graph sections should preserve scope")
	}
	for _, tc := range []struct{ name, from, to string }{
		{"member", "[\"n\"]", "[\"m\"]"}, {"owner", `"ann"`, `"bob"`}, {"partition", `"project":"work"`, `"project":"other"`},
		{"status", `"open"`, `"claimed"`}, {"field", `"needed"`, `"done"`}, {"edge", `"to":"A"`, `"to":"B"`}, {"property", `"home"`, `"guest"`},
		{"route", `"existing"`, `"replaced"`}, {"origin", `"original"`, `"other"`}, {"skipped logical revision", `"revision":12`, `"revision":10`},
		{"unknown section", `"audit":`, `"extra":[],"audit":`}, {"duplicate items", `"items":`, `"items":{},"items":`}, {"malformed receipt", `"key":"r"`, `"key":[]`}, {"malformed audit", `"event":"receipt-12"`, `"at":"invalid"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			change := next
			change.Payload = []byte(strings.Replace(string(next.Payload), tc.from, tc.to, 1))
			if WorkflowReceiptOnly(old, change) {
				t.Fatalf("accepted %s as receipt-only", tc.name)
			}
		})
	}
	if WorkflowReceiptOnly(Checkpoint{}, next) {
		t.Fatal("receipt bridged an unobserved physical generation")
	}
}
