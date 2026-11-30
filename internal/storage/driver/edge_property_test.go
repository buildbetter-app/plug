package driver

import (
	"bytes"
	"encoding/base64"
	"testing"

	"github.com/buildbetter-app/plugs/internal/core/model"
)

func TestValidateEdgePropertyRefRejectsMalformedKeysetCursors(t *testing.T) {
	for _, ref := range []model.Ref{
		{},
		{ID: ""},
		{ID: " spaced"},
		{ID: "spaced "},
		{ID: "member", Branch: model.Natural64(1)},
	} {
		if err := ValidateEdgePropertyRef(ref); err == nil {
			t.Fatalf("accepted malformed property cursor %+v", ref)
		}
	}
	if err := ValidateEdgePropertyRef(model.RefByID("member", model.Natural64(0))); err != nil {
		t.Fatalf("rejected canonical property cursor: %v", err)
	}
}

func TestScopeReadyPositionPreservesBinaryOrderAndRejectsInvalidFrames(t *testing.T) {
	member := "member"
	key := bytes.Repeat([]byte{0xff, 0}, (MaxScopeReadyPositionBytes-len(member))/2)
	position := ScopeReadyPosition{OrderKey: key, MemberID: member}
	token, err := position.Token()
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParseScopeReadyPosition(token)
	if err != nil || got.MemberID != member || !bytes.Equal(got.OrderKey, key) {
		t.Fatalf("keyset round trip: %+v, %v", got, err)
	}
	for _, raw := range [][]byte{
		{0, 0, 'i', 'd'},    // Empty order.
		{0, 3, 'a', 'b'},    // Truncated order.
		{0, 2, 'a', 'b'},    // Empty member.
		{0, 1, 0, ' ', 'i'}, // Noncanonical member.
		append([]byte{0, 1, 0}, bytes.Repeat([]byte{'i'}, MaxScopeReadyPositionBytes)...),
	} {
		if _, err := ParseScopeReadyPosition(base64.RawURLEncoding.EncodeToString(raw)); err == nil {
			t.Fatal("accepted malformed scope ready keyset")
		}
	}
	if _, err := ParseScopeReadyPosition(token + "\n"); err == nil {
		t.Fatal("accepted noncanonical base64 keyset")
	}
}

func TestScopeReadyBuildOwnsKeysAndLeaseDeadlines(t *testing.T) {
	until := "2026-11-30T00:00:00.000000000Z"
	key := []byte{1, 2, 3}
	source := EdgePropertyBuild{ScopeReady: []ScopeReadyProjection{{Entries: []ScopeReadyEntry{
		{ID: "ready", OrderKey: key}, {ID: "leased", LeaseUntil: &until},
	}}}}
	clone, err := source.Clone()
	if err != nil {
		t.Fatal(err)
	}
	key[0] = 9
	until = "changed"
	entries := clone.ScopeReady[0].Entries
	if entries[0].OrderKey[0] != 1 || entries[1].LeaseUntil == nil || *entries[1].LeaseUntil == until {
		t.Fatal("the staged ready projection retained caller-owned data")
	}
}
