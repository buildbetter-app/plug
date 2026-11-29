package model

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestNodeReferenceUnionAndSlugGrammar(t *testing.T) {
	for _, raw := range []string{`{}`, `null`, `{"slug":null}`, `{"id":""}`, `{"ID":"a"}`, `{"slug":"X"}`, `{"id":"a","slug":"a"}`, `{"id":"a","\u0069d":"b"}`} {
		r := NodeRefByID("unchanged")
		if err := json.Unmarshal([]byte(raw), &r); err == nil || r.Value() != "unchanged" {
			t.Fatalf("invalid input %s changed reference or succeeded", raw)
		}
	}
	for _, r := range []NodeRef{NodeRefByID("Mixed-01"), NodeRefBySlug("a--b")} {
		raw, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		var decoded NodeRef
		if err := json.Unmarshal(raw, &decoded); err != nil || decoded.Value() != r.Value() || decoded.IsID() != r.IsID() {
			t.Fatalf("round trip %s: %v", raw, err)
		}
	}
	if ValidateSlug(strings.Repeat("a", 64)) != nil || ValidateSlug(strings.Repeat("a", 65)) == nil {
		t.Fatal("slug byte limit")
	}
}

func TestFlatNodeURIWithEncodedSlashSuggestsSlug(t *testing.T) {
	const id = "workflow:item/ab12"
	if err := NodeRefByID(id).Validate(); err != nil {
		t.Fatalf("exact ID: %v", err)
	}
	for _, raw := range []string{
		"plug:///workflow:item%2Fab12",
		"plug://plug.example.com/workflow:item%2fab12?rev=7",
		"https://plug.example.com/workflow:item%2Fab12",
	} {
		_, err := ParseNodeURI(raw)
		var refusal *Error
		if !errors.As(err, &refusal) || refusal.Data.Code != CodeUnsupported || refusal.Data.Retryable ||
			!strings.Contains(refusal.Data.Hint, "slug") || !strings.Contains(err.Error(), refusal.Data.Hint) ||
			strings.Contains(err.Error(), "ab12") || len(refusal.Data.Details) != 0 {
			t.Errorf("%s: %+v", raw, err)
		}
	}
}

func TestNodeURIFlatRoundTripAndStrictParsing(t *testing.T) {
	for _, raw := range []string{"plug:///payments", "plug://plug.example.com/OLD-01?rev=0", "https://plug.example.com/a%3Fb?rev=1000000000000000000000000000"} {
		u, err := ParseNodeURI(raw)
		if err != nil {
			t.Fatal(err)
		}
		if u.String() != raw && u.HTTPS() != raw {
			t.Fatalf("lost spelling of %q", raw)
		}
	}
	for _, raw := range []string{"https:///x", "plug://LOCAL.EXAMPLE/a", "plug://localhost/a", "plug://127.0.0.1/a", "plug://x.example:443/a", "plug://u@x.example/a", "plug:///a%2Fb", "plug:///%2e", "plug:///..", "plug:///a/b", "plug:///%61", "plug:///a?rev=01", "plug:///a?rev=1&rev=2", "plug:///a?rev=1e3", "plug:///a?", "plug:///a#", "plug:///" + "unescaped space"} {
		if _, err := ParseNodeURI(raw); err == nil {
			t.Errorf("accepted %q", raw)
		}
	}
}

func TestRetiredNodeDestinationUsesOnlyLedgerAddresses(t *testing.T) {
	const authority = "plug.example.com"
	for _, tc := range []struct {
		id, uri string
		ok      bool
	}{
		{"node-1", "plug://plug.example.com/node-1", true},
		{"legacy/7", "plug:///current-name", true},
		{"node-1", "plug:///other-node", false},
		{"legacy/7", "plug://other.example/current-name", false},
		{"legacy/7", "plug:///current-name?rev=7", false},
		{"legacy/7", "plug:///legacy%2F7", false},
		{"legacy/7", "", false},
	} {
		if _, ok := RetiredNodeDestination(tc.id, tc.uri, authority); ok != tc.ok {
			t.Errorf("destination %q for %q: accepted=%t", tc.uri, tc.id, ok)
		}
	}
}
