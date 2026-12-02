package publication

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
)

// Key identifies one stoppable lifetime, such as a bearer credential or a
// session. It is stable and non-secret; it never contains bearer material.
type Key string

const credentialKeyDomain = "plug.v1.credential-key\x00"

// CredentialKey derives the stop key of a bearer credential with a
// domain-separated SHA-256. The same bearer always maps to the same key, and
// the key reveals nothing usable about the bearer.
func CredentialKey(token string) Key {
	sum := sha256.Sum256([]byte(credentialKeyDomain + token))
	return Key("credential:" + hex.EncodeToString(sum[:]))
}

type contextKey int

const (
	keysContext contextKey = iota
	connectionContext
	ticketContext
	requestContext
)

// WithKeys binds the stop keys of an admitted request to ctx. Only trusted
// transport and composition code calls it; RPC parameters never select keys.
// Keys accumulate: a writer may add the keys its own proof depends on.
func WithKeys(ctx context.Context, keys ...Key) context.Context {
	if len(keys) == 0 {
		return ctx
	}
	prior := KeysFrom(ctx)
	merged := make([]Key, 0, len(prior)+len(keys))
	seen := map[Key]bool{}
	for _, key := range append(prior, keys...) {
		if key == "" || seen[key] {
			continue
		}
		seen[key] = true
		merged = append(merged, key)
	}
	return context.WithValue(ctx, keysContext, merged)
}

// KeysFrom returns a copy of the stop keys bound to ctx.
func KeysFrom(ctx context.Context) []Key {
	if ctx == nil {
		return nil
	}
	keys, _ := ctx.Value(keysContext).([]Key)
	return append([]Key(nil), keys...)
}

// WithConnection binds the physical connection nonce that frames of this
// request must be delivered on.
func WithConnection(ctx context.Context, connection string) context.Context {
	return context.WithValue(ctx, connectionContext, connection)
}

// ConnectionFrom returns the bound connection nonce, if any.
func ConnectionFrom(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	value, _ := ctx.Value(connectionContext).(string)
	return value
}

// WithRequest binds the logical request or stream identity used to bind a
// frame and to attribute store and floor events in the evidence trace.
func WithRequest(ctx context.Context, request string) context.Context {
	return context.WithValue(ctx, requestContext, request)
}

// RequestFrom returns the bound logical request identity, if any.
func RequestFrom(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	value, _ := ctx.Value(requestContext).(string)
	return value
}

// WithTicket binds an active commit ticket. A fenced store commit made with
// this context joins the held ticket instead of acquiring the fence again.
func WithTicket(ctx context.Context, ticket *CommitTicket) context.Context {
	return context.WithValue(ctx, ticketContext, ticket)
}

// TicketFrom returns the ticket bound by WithTicket, if any.
func TicketFrom(ctx context.Context) *CommitTicket {
	if ctx == nil {
		return nil
	}
	ticket, _ := ctx.Value(ticketContext).(*CommitTicket)
	return ticket
}

// NewNonce returns a random 128-bit hex identifier for connections and
// streams.
func NewNonce() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("publication: random source unavailable: " + err.Error())
	}
	return hex.EncodeToString(b[:])
}
