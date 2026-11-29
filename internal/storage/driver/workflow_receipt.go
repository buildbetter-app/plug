package driver

import (
	"bytes"
	"encoding/json"

	"github.com/buildbetter-app/plugs/internal/core/checkpointmeta"
	"github.com/buildbetter-app/plugs/internal/core/model"
)

// WorkflowReceiptOnly proves that a workflow checkpoint CAS preserves every
// input used by the scope projector. Read only borrowed sections of the two
// envelopes. In particular, never decode the immutable source record list.
func WorkflowReceiptOnly(old, next Checkpoint) bool {
	if next.Generation == 0 || next.Generation-1 != old.Generation {
		return false
	}
	before, ok := workflowReceiptSections(old)
	if !ok {
		return false
	}
	after, ok := workflowReceiptSections(next)
	if !ok || after.revision == 0 || after.revision-1 != before.revision ||
		!bytes.Equal(before.origin, after.origin) || !bytes.Equal(before.source, after.source) ||
		!bytes.Equal(before.runs, after.runs) || !bytes.Equal(before.items, after.items) {
		return false
	}
	if bytes.Equal(before.receipts, after.receipts) && bytes.Equal(before.audit, after.audit) {
		return false
	}
	// Use the same wire types as the workflow owner and the cold scanner.
	var receipts map[string]checkpointmeta.WorkflowReceipt
	var audit []checkpointmeta.WorkflowAudit
	return json.Unmarshal(after.receipts, &receipts) == nil && (after.audit == nil || json.Unmarshal(after.audit, &audit) == nil)
}

type workflowSections struct {
	revision                                     uint64
	origin, source, runs, items, receipts, audit []byte
}

func workflowReceiptSections(cp Checkpoint) (s workflowSections, ok bool) {
	if cp.Generation == 0 {
		return s, len(cp.Payload) == 0
	}
	if uint64(len(cp.Payload)) > SourcePlaneCheckpointEnvelopeBytes() || !json.Valid(cp.Payload) {
		return s, false
	}
	fields := func(raw []byte, allowed ...string) (map[string][]byte, bool) {
		values := make(map[string][]byte, len(allowed))
		err := model.VisitJSONObject(raw, func(name string, value []byte) error {
			for _, key := range allowed {
				if name == key && values[key] == nil {
					values[key] = value
					return nil
				}
			}
			return ErrUnsupported
		})
		return values, err == nil
	}
	envelope, ok := fields(cp.Payload, "values", "sourceOrigin")
	if !ok {
		return s, false
	}
	s.origin = envelope["sourceOrigin"]
	values, ok := fields(envelope["values"], "workflow/state")
	if !ok {
		return s, false
	}
	entry, ok := fields(values["workflow/state"], "revision", "value")
	if !ok || json.Unmarshal(entry["revision"], &s.revision) != nil || s.revision == 0 || s.revision > cp.Generation {
		return s, false
	}
	body, ok := fields(entry["value"], "runs", "items", "source", "receipts", "audit")
	if !ok || body["runs"] == nil || body["items"] == nil || body["receipts"] == nil {
		return s, false
	}
	_, _, limit, _ := SourcePlaneReverseImageLimits()
	for _, key := range []string{"runs", "items", "receipts", "audit"} {
		if uint64(len(body[key])) > limit {
			return s, false
		}
	}
	// Absent state and empty collections both project an empty graph.
	collection := func(v []byte) []byte {
		if bytes.Equal(v, []byte("{}")) || bytes.Equal(v, []byte("null")) {
			return nil
		}
		return v
	}
	s.source, s.runs, s.items = body["source"], collection(body["runs"]), collection(body["items"])
	s.receipts, s.audit = body["receipts"], body["audit"]
	return s, true
}
