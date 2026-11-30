package sourceprovenance

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"testing"
)

func TestDigestUsesOnlyImmutableSourceMember(t *testing.T) {
	logical := []byte(`{"source":{"schema":"workflow/source-state/1"},"runs":{},"items":{},"receipts":{}}`)
	wantSum := sha256.Sum256([]byte(`{"schema":"workflow/source-state/1"}`))
	want := hex.EncodeToString(wantSum[:])
	got, err := Digest(context.Background(), logical)
	if err != nil || got != want {
		t.Fatalf("digest=%q err=%v want=%q", got, err, want)
	}
	if verified, err := Verify(context.Background(), logical, want); err != nil || verified != want {
		t.Fatalf("verify=%q err=%v", verified, err)
	}
}

func TestVerifyRefusesChangedOrigin(t *testing.T) {
	logical := []byte(`{"source":{"schema":"workflow/source-state/1"},"runs":{},"items":{},"receipts":{}}`)
	_, err := Verify(context.Background(), logical, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	var mismatch ErrDigestMismatch
	if !errors.As(err, &mismatch) || mismatch.Expected == "" || mismatch.Actual == "" {
		t.Fatalf("err=%v mismatch=%+v", err, mismatch)
	}
}

func TestDigestRejectsUnknownSection(t *testing.T) {
	logical := []byte(`{"source":{},"runs":{},"items":{},"receipts":{},"extra":{}}`)
	if _, err := Digest(context.Background(), logical); err == nil {
		t.Fatal("unknown section was accepted")
	}
}

func provenanceImage(origin, items string) []byte {
	return []byte(`{"source":{"schema":"workflow/source-state/1","binding":"` + origin + `"},"runs":{},"items":` + items + `,"receipts":{}}`)
}

func TestVerifyRefusesTamperedCheckpointOriginBinding(t *testing.T) {
	initial := provenanceImage("origin-a", `{}`)
	expected, err := SourceOriginDigest(context.Background(), initial)
	if err != nil {
		t.Fatal(err)
	}
	tampered := provenanceImage("origin-b", `{}`)
	if _, err := VerifySourceOrigin(context.Background(), tampered, expected); !errors.As(err, new(ErrDigestMismatch)) {
		t.Fatalf("tampered origin/binding was accepted: %v", err)
	}
}

func TestGenerationAdvancedCurrentImageRetainsOriginDigest(t *testing.T) {
	initial := provenanceImage("origin-a", `{"workflow:item/1":{"title":"before"}}`)
	expected, err := SourceOriginDigest(context.Background(), initial)
	if err != nil {
		t.Fatal(err)
	}
	advanced := provenanceImage("origin-a", `{"workflow:item/1":{"title":"after"}}`)
	if _, err := VerifySourceOrigin(context.Background(), advanced, expected); err != nil {
		t.Fatalf("valid generation advance was refused: %v", err)
	}
	tampered := provenanceImage("origin-tampered", `{"workflow:item/1":{"title":"after"}}`)
	if _, err := VerifySourceOrigin(context.Background(), tampered, expected); !errors.As(err, new(ErrDigestMismatch)) {
		t.Fatalf("tampered immutable source after generation advance was accepted: %v", err)
	}
}

func TestInitialImageDigestDriftRefusesRecovery(t *testing.T) {
	initial := provenanceImage("origin-a", `{}`)
	expected, err := SourceOriginDigest(context.Background(), initial)
	if err != nil {
		t.Fatal(err)
	}
	drifted := provenanceImage("origin-a-drift", `{}`)
	if _, err := VerifySourceOrigin(context.Background(), drifted, expected); !errors.As(err, new(ErrDigestMismatch)) {
		t.Fatalf("initial image drift was accepted: %v", err)
	}
}
