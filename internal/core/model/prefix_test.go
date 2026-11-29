package model

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestPrefixDecisionChecksIdentityAndReceipt(t *testing.T) {
	d := PrefixDecision{Prefix: "ABC-", ResolverID: "plugin", Source: "trusted", PolicyDigest: strings.Repeat("a", 64), Counter: "26"}
	id := "ABC-000000001a"
	r := OpResult{Ref: Ref{ID: id}, PrefixDecision: &d}
	header := map[string]PrefixDecision{id: d}
	if err := ValidateAllocationReceipt(header, []OpResult{r}); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"abc-000000001a", "ABC-000000001A", "ABC-1a"} {
		if d.ValidateID(bad) == nil {
			t.Fatal(bad)
		}
	}
	wrong := d
	wrong.ResolverID = "uninstalled-policy"
	for name, receipt := range map[string][]OpResult{"missing": {}, "duplicate": {r, r}, "wrong": {{Ref: Ref{ID: id}, PrefixDecision: &wrong}}} {
		if err := ValidateAllocationReceipt(header, receipt); err == nil {
			t.Fatalf("accepted %s", name)
		}
	}
	for _, reserved := range []string{"global-default", "parent-counter"} {
		for _, role := range []string{"source", "resolver"} {
			t.Run(reserved+"_"+role, func(t *testing.T) {
				decision := d
				if role == "source" {
					decision.Source = reserved
				} else {
					decision.ResolverID = reserved
				}
				result := OpResult{Ref: Ref{ID: id}, PrefixDecision: &decision}
				// Construct stored bytes without using the validating result encoder.
				type storedResult OpResult
				data, err := json.Marshal(storedResult(result))
				if err != nil {
					t.Fatal(err)
				}
				var decoded OpResult
				if err := json.Unmarshal(data, &decoded); err == nil {
					t.Fatal("decoded a receipt with conflicting resolver identities")
				}
				if ValidateAllocationReceipt(map[string]PrefixDecision{id: decision}, []OpResult{result}) == nil {
					t.Fatal("accepted a conflicting resolver in both allocation and receipt")
				}
			})
		}
	}
	var supplied Op
	if json.Unmarshal([]byte(`{"kind":"create","type":"ordinary","fields":{},"prefixDecision":{}}`), &supplied) == nil {
		t.Fatal("accepted caller-supplied decision")
	}
	if ValidNodePrefix("") || ValidNodePrefix("9-") || ValidNodePrefix("a/b-") || !ValidNodePrefix("prj-") || !ValidNodePrefix("ABC-") {
		t.Fatal("invalid prefix grammar")
	}
}

// Before identity migration even a keyed write has no allocation metadata.
// Keep the original encoding and reject this field on unrelated history.
func TestLegacyKeyedChangesetBytesExcludeAllocationReceiptDigest(t *testing.T) {
	const legacy = `{"revision":3,"branch":0,"incarnation":"ledger","kind":"write","time":"2026-11-29T00:00:00Z","principal":{"kind":"user","id":"operator"},"chain":[],"idempotencyKey":"old","changes":[]}`
	var cs Changeset
	if err := json.Unmarshal([]byte(legacy), &cs); err != nil {
		t.Fatal(err)
	}
	got, err := json.Marshal(cs)
	if err != nil || string(got) != legacy {
		t.Fatalf("legacy bytes: %s %v", got, err)
	}
	cs.AllocationReceiptDigest = strings.Repeat("a", 64)
	if _, err := json.Marshal(cs); err == nil {
		t.Fatal("accepted a receipt digest on a write without allocations")
	}
}
