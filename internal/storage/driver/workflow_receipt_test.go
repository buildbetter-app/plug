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

func TestReceiptProofPreservesOrdinaryNamespace(t *testing.T) {
	const sibling = `"other":{"revision":1,"value":{"label":"pinned"}}`
	const tombstone = `"removed":{"revision":2}`
	image := func(generation uint64, entries ...string) Checkpoint {
		return Checkpoint{Generation: generation, Payload: []byte(`{"values":{` + strings.Join(entries, ",") + `}}`)}
	}
	state := func(revision int, items, receipts string) string {
		return fmt.Sprintf(`"workflow/state":{"revision":%d,"value":{"runs":{},"receipts":%s,%s}}`, revision, receipts, items)
	}
	const newReceipt = `{"k":{"key":"k"}}`
	old := image(6, sibling, tombstone, state(3, `"Items":{}`, `{}`))
	next := image(7, state(4, `"items":{}`, newReceipt), tombstone, sibling)
	for _, tc := range []struct {
		name      string
		old, next Checkpoint
		want      bool
	}{
		{"historical spelling and unchanged siblings", old, next, true},
		{"absent state starts at zero", image(6, sibling), image(7, sibling, state(1, `"items":{}`, newReceipt)), true},
		{"absent state skipped revision", image(6, sibling), image(7, sibling, state(2, `"items":{}`, newReceipt)), false},
		{"deleted state retains revision", image(6, sibling, `"workflow/state":{"revision":3}`), image(7, sibling, state(4, `"items":{}`, newReceipt)), true},
		{"deleted state restarted at zero", image(6, sibling, `"workflow/state":{"revision":3}`), image(7, sibling, state(1, `"items":{}`, newReceipt)), false},
		{"prior mixed-case duplicates", image(6, sibling, tombstone, state(3, `"items":null,"Items":{}`, `{}`)), next, false},
		{"new mixed-case duplicates", old, image(7, sibling, tombstone, state(4, `"ITEMS":{},"items":{}`, newReceipt)), false},
		{"other sections stay case sensitive", old, image(7, sibling, tombstone, state(4, `"items":{},"Audit":[]`, newReceipt)), false},
		{"workflow value must be an object", image(6, sibling, `"workflow/state":{"revision":3,"value":null}`), image(7, sibling, state(4, `"items":{}`, newReceipt)), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := WorkflowReceiptOnly(tc.old, tc.next); got != tc.want {
				t.Fatalf("receipt proof = %v, want %v", got, tc.want)
			}
		})
	}
	for _, tc := range []struct{ name, entry string }{
		{"changed value", `"other":{"revision":1,"value":{"label":"changed"}}`},
		{"changed revision", `"other":{"revision":2,"value":{"label":"pinned"}}`},
		{"tombstoned sibling", `"other":{"revision":1}`},
		{"extra entry", sibling + `,"extra":{"revision":1}`},
		{"invalid key", sibling + `," ":{"revision":1}`},
		{"duplicate key", sibling + "," + sibling},
		{"duplicate revision", `"other":{"revision":1,"revision":1,"value":{"label":"pinned"}}`},
		{"unknown sibling field", `"other":{"revision":1,"value":{"label":"pinned"},"extra":1}`},
		{"future revision", `"other":{"revision":8,"value":{"label":"pinned"}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			change := image(7, state(4, `"items":{}`, newReceipt), tombstone, tc.entry)
			if WorkflowReceiptOnly(old, change) {
				t.Fatal("invalid or changed sibling advanced the receipt proof")
			}
		})
	}
	if WorkflowReceiptOnly(old, image(7, tombstone, state(4, `"items":{}`, newReceipt))) {
		t.Fatal("removed sibling advanced the receipt proof")
	}

	// Source admission certifies a single workflow value at a nonzero revision.
	source := func(cp Checkpoint) Checkpoint {
		cp.Payload = []byte(strings.TrimSuffix(string(cp.Payload), "}") + `,"sourceOrigin":{"version":"original"}}`)
		return cp
	}
	for _, tc := range []struct {
		name      string
		old, next Checkpoint
	}{
		{"source-bound sibling", old, next},
		{"source-bound absent state", image(6), image(7, state(1, `"items":{}`, newReceipt))},
		{"source-bound deleted state", image(6, `"workflow/state":{"revision":3}`), image(7, state(4, `"items":{}`, newReceipt))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if WorkflowReceiptOnly(source(tc.old), source(tc.next)) {
				t.Fatal("invalid source-bound envelope advanced the receipt proof")
			}
		})
	}
}
