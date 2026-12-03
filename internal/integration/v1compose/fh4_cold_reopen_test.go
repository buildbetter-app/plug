package v1compose_test

import (
	"strings"
	"testing"

	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/internal/server/v1compose"
)

// FH4-cold-reopen: on a profile I host the author creates and publishes a
// brief; the owner term closes, the listener, store and lease are closed, the
// same store is reopened (its protected principal registry, issuers and owner
// journal are read back from it), and the builder rebinds the same
// configuration (Host.Reopen) into the next term. The authority floor service
// is outside the store and stays up across the reopen, like the PostgreSQL
// server; the rebound host reuses the same floor client. The earlier writes
// replay with byte-identical result bytes, with the same credential and with
// a freshly issued credential of the same principal, and nothing durable
// changes.
func TestFH4ColdReopen(t *testing.T) {
	forEachEngine(t, func(t *testing.T, e engine) {
		h := newHost(t, e, "FH4-cold-reopen", hostOptions{profile: v1compose.ProfileI})
		createParams := map[string]any{"type": "brief", "fields": map[string]any{"approved_text": true}}
		created := h.fhCall("brief-create", "author", "bead.create", createParams, fhKey("fh4/brief"))
		brief := fhRequireImage(t, "brief-create", h.fhCommit("brief-create", created, 1).Results[0], "brief", "draft")
		publishParams := map[string]any{"id": idObject(brief), "action": "publish"}
		published := h.fhCall("brief-publish", "author", service.NodeTransitionMethod, publishParams, fhKey("fh4/publish"))
		fhRequireImage(t, "brief-publish", h.fhCommit("brief-publish", published, 1).Results[0], "brief", "published")
		h.fhReplay("publish-replay-warm", "author", service.NodeTransitionMethod, publishParams, fhKey("fh4/publish"), published)

		h.fhReopen("cold-reopen")

		h.fhReplay("publish-replay-cold", "author", service.NodeTransitionMethod, publishParams, fhKey("fh4/publish"), published)
		h.fhReplay("create-replay-cold", "author", "bead.create", createParams, fhKey("fh4/brief"), created)
		// Idempotency is per actor: a freshly issued credential of the same
		// principal replays the same receipts.
		h.issue(h.ids["author"])
		h.fhReplay("publish-replay-fresh-credential", "author", service.NodeTransitionMethod, publishParams, fhKey("fh4/publish"), published)
		h.requireNoViolations()
	})
}

// fhReopen closes the owner term and every host handle, reopens the same
// store with a new lease, and has the builder rebind the same configuration
// (Host.Reopen) into the next term. Store identity, incarnation, head, graph
// rows and protected records must be unchanged; only the owner journal
// records the close and the next start.
func (h *host) fhReopen(step string) {
	h.t.Helper()
	before := h.digest()
	meta := h.meta()
	previous := h.app
	if _, err := previous.Close(h.ctx); err != nil {
		h.t.Fatal(err)
	}
	term := h.term
	epoch := h.lease.Epoch()
	h.shutdown()
	h.open()
	reopened, err := previous.Reopen(h.ctx, h.store, h.lease)
	if err != nil {
		h.t.Fatal(err)
	}
	h.app = reopened
	if h.base, err = reopened.Serve(); err != nil {
		h.t.Fatal(err)
	}
	h.ev.host(strings.TrimPrefix(h.base, "http://"), h.meta())
	h.start()
	after := h.digest()
	if got := h.meta(); got.StoreID != meta.StoreID || got.Incarnation != meta.Incarnation || got.Head != meta.Head {
		h.t.Fatalf("%s: cold reopen changed store identity or head: %+v -> %+v", step, meta, got)
	}
	if after.Graph != before.Graph || after.Protected != before.Protected || after.Other != before.Other || h.term != term+1 || h.lease.Epoch() <= epoch {
		h.t.Fatalf("%s: cold reopen changed durable state or did not advance: %+v -> %+v, term %d -> %d, epoch %d -> %d",
			step, before, after, term, h.term, epoch, h.lease.Epoch())
	}
	h.ev.readback(step, "cold reopen through Host.Reopen", map[string]any{"termBefore": term, "termAfter": h.term,
		"leaseEpochBefore": epoch, "leaseEpochAfter": h.lease.Epoch(), "digestBefore": before, "digestAfter": after, "profile": reopened.Profile()})
}
