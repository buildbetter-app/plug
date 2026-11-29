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
	var supplied Op
	if json.Unmarshal([]byte(`{"kind":"create","type":"ordinary","fields":{},"prefixDecision":{}}`), &supplied) == nil {
		t.Fatal("accepted caller-supplied decision")
	}
	if ValidNodePrefix("") || ValidNodePrefix("9-") || ValidNodePrefix("a/b-") || !ValidNodePrefix("prj-") || !ValidNodePrefix("ABC-") {
		t.Fatal("invalid prefix grammar")
	}
}
