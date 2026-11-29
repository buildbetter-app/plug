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
