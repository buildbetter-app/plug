package publication

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestCredentialKeyIsStableOpaqueAndDomainSeparated(t *testing.T) {
	const token = "plg_k_0123456789abcdef-test-bearer"
	key := CredentialKey(token)
	if key != CredentialKey(token) {
		t.Fatal("CredentialKey is not deterministic")
	}
	const prefix = "credential:"
	digest, ok := strings.CutPrefix(string(key), prefix)
	if !ok || len(digest) != 2*sha256.Size {
		t.Fatalf("key %q is not %s plus a SHA-256 hex digest", key, prefix)
	}
	if _, err := hex.DecodeString(digest); err != nil {
		t.Fatalf("key digest is not hex: %v", err)
	}
	if strings.Contains(string(key), token) {
		t.Fatal("the key contains the bearer")
	}
	if CredentialKey(token+"x") == key || CredentialKey("") == key {
		t.Fatal("distinct bearers share a key")
	}
	plain := sha256.Sum256([]byte(token))
	if digest == hex.EncodeToString(plain[:]) {
		t.Fatal("the key is the bare SHA-256 of the bearer, not domain separated")
	}
	separated := sha256.Sum256([]byte("plug.v1.credential-key\x00" + token))
	if digest != hex.EncodeToString(separated[:]) {
		t.Fatal("the key derivation changed")
	}
}

func TestContextBindings(t *testing.T) {
	ctx := context.Background()
	var nilCtx context.Context
	if KeysFrom(nilCtx) != nil || ConnectionFrom(nilCtx) != "" || RequestFrom(nilCtx) != "" || TicketFrom(nilCtx) != nil {
		t.Fatal("a nil context carries bindings")
	}
	if len(KeysFrom(ctx)) != 0 || ConnectionFrom(ctx) != "" || RequestFrom(ctx) != "" || TicketFrom(ctx) != nil {
		t.Fatal("an empty context carries bindings")
	}
	if WithKeys(ctx) != ctx {
		t.Fatal("WithKeys without keys wrapped the context")
	}
	first := WithKeys(ctx, "credential:a", "credential:b", "credential:a", "")
	if got := KeysFrom(first); !sameKeys(got, []Key{"credential:a", "credential:b"}) {
		t.Fatalf("keys = %v, want deduplicated non-empty keys in order", got)
	}
	second := WithKeys(first, "credential:b", "credential:c")
	if got := KeysFrom(second); !sameKeys(got, []Key{"credential:a", "credential:b", "credential:c"}) {
		t.Fatalf("accumulated keys = %v", got)
	}
	if got := KeysFrom(first); !sameKeys(got, []Key{"credential:a", "credential:b"}) {
		t.Fatalf("parent keys changed to %v", got)
	}
	keys := KeysFrom(second)
	keys[0] = "credential:changed"
	if got := KeysFrom(second)[0]; got != "credential:a" {
		t.Fatalf("KeysFrom returned a shared slice: %q", got)
	}

	bound := WithRequest(WithConnection(second, "conn-1"), "request-1")
	if ConnectionFrom(bound) != "conn-1" || RequestFrom(bound) != "request-1" || len(KeysFrom(bound)) != 3 {
		t.Fatal("connection, request or keys lost")
	}
	if TicketFrom(WithTicket(ctx, nil)) != nil {
		t.Fatal("a nil ticket binding returned a ticket")
	}

	nonce := NewNonce()
	if len(nonce) != 32 {
		t.Fatalf("nonce %q is not 128 bits of hex", nonce)
	}
	if _, err := hex.DecodeString(nonce); err != nil {
		t.Fatalf("nonce is not hex: %v", err)
	}
	if NewNonce() == nonce {
		t.Fatal("two nonces are equal")
	}
}

func TestReasonMapsFenceErrorsToStableCodes(t *testing.T) {
	stopped := &StoppedError{Record: stopRecord("credential:x", "stop-x", 1)}
	cases := []struct {
		err  error
		want string
	}{
		{nil, ""},
		{ErrStopped, "stopped"},
		{stopped, "stopped"},
		{fmt.Errorf("commit: %w", stopped), "stopped"},
		{ErrNotServing, "not_serving"},
		{ErrLatched, "latched"},
		{ErrCancelled, "cancelled"},
		{fmt.Errorf("admit: %w", ErrCancelled), "cancelled"},
		{ErrDeadline, "deadline"},
		{ErrCapacity, "capacity"},
		{fmt.Errorf("stage: %w", ErrCapacity), "capacity"},
		{ErrExpired, "expired"},
		{ErrInvalid, "invalid"},
		{errors.New("unrelated"), "error"},
	}
	for _, tc := range cases {
		if got := Reason(tc.err); got != tc.want {
			t.Fatalf("Reason(%v) = %q, want %q", tc.err, got, tc.want)
		}
	}
	if !errors.Is(stopped, ErrStopped) {
		t.Fatal("StoppedError does not match ErrStopped")
	}
	if message := stopped.Error(); !strings.Contains(message, "credential:x") || !strings.Contains(message, "stop-x") {
		t.Fatalf("StoppedError message %q omits the key or stop", message)
	}
}

func TestConfigDefaultsAreTheK2OrdinaryLane(t *testing.T) {
	f := newTestFence(t, Config{})
	config := f.Config()
	if config.AdmissionBudget != 25*time.Millisecond || config.PublicationBudget != 250*time.Millisecond ||
		config.FrameLifetime != 5*time.Second || config.MaxSlots != 1024 || config.MaxPayloadBytes != 64<<20 ||
		config.MaxFrameBytes != 1<<20 || config.MaxPerConnection != 8 || config.Clock == nil {
		t.Fatalf("defaults = %+v", config)
	}
}

func TestConfigRejectsInvalidBounds(t *testing.T) {
	cases := map[string]Config{
		"negative admission budget":   {AdmissionBudget: -1},
		"negative publication budget": {PublicationBudget: -1},
		"negative frame lifetime":     {FrameLifetime: -1},
		"negative slots":              {MaxSlots: -1},
		"negative payload":            {MaxPayloadBytes: -1},
		"negative frame bytes":        {MaxFrameBytes: -1},
		"negative per connection":     {MaxPerConnection: -1},
		"frame larger than the lane":  {MaxPayloadBytes: 10, MaxFrameBytes: 11},
	}
	for name, config := range cases {
		if f, err := New(config); !errors.Is(err, ErrInvalid) || f != nil {
			t.Fatalf("%s: New = %v, %v; want ErrInvalid", name, f, err)
		}
	}
}
