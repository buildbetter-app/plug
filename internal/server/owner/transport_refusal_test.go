package owner

import (
	"crypto/sha256"
	"net/http"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/publication"
)

// TestTransportRefusalEndsTheSession: a credential revoked at its provider
// while it has only unattached watches (one halted, one polling) loses its
// session at the transport's definitive refusal of its next request: both
// watches close with the reason unauthenticated.
func TestTransportRefusalEndsTheSession(t *testing.T) {
	f, ring := newLifetimeFixture(t, lifetimeOptions{credentials: true})
	reader := ring.issue(t, watchUser, time.Now().Add(time.Hour))
	key := publication.CredentialKey(reader)
	unattachedWatches(f, reader)
	ring.mu.Lock()
	issued := ring.keys[sha256.Sum256([]byte(reader))]
	ring.mu.Unlock()
	if !f.keys.Revoke(issued.ID) {
		t.Fatal("the key was not revoked")
	}
	mark := f.recorder.Mark()
	reply := f.call(reader, "bead.ready", map[string]any{"limit": 5}, "")
	if reply.status != http.StatusUnauthorized || reply.Error == nil || reply.Error.Data.Code != "unauthenticated" {
		t.Fatalf("a request of the revoked credential: HTTP %d %s; want 401 unauthenticated", reply.status, reply.raw)
	}
	waitClosed(t, f, key, "revoked credential")
	oneSessionEnd(t, f, mark, key, "unauthenticated", "revoked credential")
}
