package v1vertical_test

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/buildbetter-app/plugs/internal/integration/v1host"
)

// h3Title is the title of the H3 replay subject.
const h3Title = "replay subject"

// runH3ColdReopenReplay is cell H3-cold-reopen-replay. The sponsored Agent
// creates one bead with idempotency key K through the public route (one
// write: head +1, one receipt, one record). Resending the exact request
// bytes replays: the response is the original bytes plus the top-level
// replay marker and nothing is written. K with a changed payload is
// refused idempotency_key_reused with no write. After a cold reopen (new
// store handle, lease, composition, key ring and re-issued credentials for
// the same principals) the store digest is unchanged, the exact bytes sent
// with the re-issued Agent credential replay again with no write, and the
// pre-reopen credential is refused. The owner reads the bead back through
// bead.get. Finally the cell checks its own wire.jsonl replay lines.
func runH3ColdReopenReplay(t *testing.T, c *v1host.Cell, rec *v1host.Recorder, e v1host.Engine) {
	ctx, cancel := context.WithTimeout(context.Background(), cellTimeout)
	defer cancel()
	c.Declare("open", "create", "replay", "reuse-changed", "cold-reopen", "replay-after-reopen", "stale-credential", "bead-get", "wire-evidence")
	var s session
	var e1 v1host.Exchange
	var subject string
	var stale *v1host.Credential

	c.Step("open", func(t *testing.T) {
		s = openHost(ctx, t, c, rec, e, v1host.HostConfig{})
		d := s.digest(t, "open", "after")
		if d.Head != 1 || d.Changesets != 1 || d.Receipts != 0 || d.Records != 1 {
			t.Fatalf("seeded store: head %d changesets %d receipts %d records %d; want 1, 1, 0, 1", d.Head, d.Changesets, d.Receipts, d.Records)
		}
	})

	c.Step("create", func(t *testing.T) {
		x, commit := s.write(t, "create", s.h.Credential(v1host.RoleWorker), "bead.create",
			map[string]any{"type": "issue", "fields": map[string]any{"title": h3Title}},
			v1host.WriteDelta{Head: 1, Receipts: 1, Records: 1})
		if x.Replayed || len(commit.Results) != 1 || commit.Results[0].Ref.ID == "" {
			t.Fatalf("bead.create: replayed %t, %d results", x.Replayed, len(commit.Results))
		}
		var record beadRecord
		if err := json.Unmarshal(commit.Results[0].Record, &record); err != nil {
			t.Fatalf("bead.create record: %v", err)
		}
		if record.ID != commit.Results[0].Ref.ID || record.Type != "issue" || record.Fields["title"] != h3Title {
			t.Fatalf("bead.create record: id match %t type %q title %v", record.ID == commit.Results[0].Ref.ID, record.Type, record.Fields["title"])
		}
		e1, subject = x, commit.Results[0].Ref.ID
		c.Note("h3-subject", map[string]any{"id": subject, "revision": commit.Revision, "request_sha256": sha256Hex(e1.Request), "response_sha256": sha256Hex(e1.Response)})
	})

	c.Step("replay", func(t *testing.T) {
		before := s.digest(t, "replay", "before")
		x := s.resend("replay", s.h.Credential(v1host.RoleWorker), e1)
		v1host.RequireReplay(t, "replay", e1, x, before, s.digest(t, "replay", "after"))
	})

	c.Step("reuse-changed", func(t *testing.T) {
		// The same key with a changed payload: a typed refusal, no write.
		x := s.zero(t, "reuse-changed", s.h.Credential(v1host.RoleWorker), "bead.create",
			map[string]any{"type": "issue", "fields": map[string]any{"title": "changed"}}, s.keyed("create"))
		v1host.RequireErrorCode(t, x, http.StatusOK, "idempotency_key_reused")
		if x.Replayed {
			t.Fatal("the refusal is marked replayed")
		}
	})

	c.Step("cold-reopen", func(t *testing.T) {
		stale = s.h.Credential(v1host.RoleWorker)
		previous := map[string]*v1host.Credential{}
		for _, spec := range s.h.Principals() {
			previous[spec.Role] = s.h.Credential(spec.Role)
		}
		store, epoch := s.h.Store(), s.h.LeaseStatus().Epoch
		dc := s.digest(t, "cold-reopen", "before")
		s.h.Reopen(t)
		d := s.digest(t, "cold-reopen", "after")
		v1host.RequireZeroWrite(t, "cold-reopen", dc, d)
		if d.Digest != dc.Digest || d.Head != dc.Head {
			t.Fatal("the cold reopen changed the store digest")
		}
		if s.h.Generation() != 1 || s.h.Store() == store || s.h.LeaseStatus().Epoch <= epoch {
			t.Fatalf("not a cold reopen: generation %d, new store handle %t, lease epoch %d after %d",
				s.h.Generation(), s.h.Store() != store, s.h.LeaseStatus().Epoch, epoch)
		}
		for r, old := range previous {
			now := s.h.Credential(r)
			if now == old || now.SHA256 == old.SHA256 || !samePrincipal(now.Principal, old.Principal) {
				t.Fatalf("role %s was not re-issued for the same principal", r)
			}
		}
	})

	c.Step("replay-after-reopen", func(t *testing.T) {
		worker := s.h.Credential(v1host.RoleWorker)
		before := s.digest(t, "replay-after-reopen", "before")
		x := s.resend("replay-after-reopen", worker, e1)
		v1host.RequireReplay(t, "replay-after-reopen", e1, x, before, s.digest(t, "replay-after-reopen", "after"))
		if x.CredentialSHA256 != worker.SHA256 || x.CredentialSHA256 == e1.CredentialSHA256 {
			t.Fatal("the replay after the reopen did not carry the re-issued worker credential")
		}
	})

	c.Step("stale-credential", func(t *testing.T) {
		// The pre-reopen key belongs to the closed key ring: refused at the
		// transport, no write.
		before := s.digest(t, "stale-credential", "before")
		x := s.resend("stale-credential", stale, e1)
		v1host.RequireZeroWrite(t, "stale-credential", before, s.digest(t, "stale-credential", "after"))
		v1host.RequireErrorCode(t, x, http.StatusUnauthorized, "unauthenticated")
	})

	c.Step("bead-get", func(t *testing.T) {
		x := s.zero(t, "bead-get", s.h.Credential(v1host.RoleOwner), "bead.get", map[string]any{"id": map[string]any{"id": subject}}, s.project())
		v1host.RequireOK(t, x)
		var got beadGetResult
		decodeResult(t, x, &got)
		b := got.Bead
		if b.ID != subject || b.Type != "issue" || b.Status != "todo" || b.Fields["title"] != h3Title || b.Project != v1host.DefaultProject {
			t.Fatalf("bead.get: id match %t type %q status %q title %v project %q", b.ID == subject, b.Type, b.Status, b.Fields["title"], b.Project)
		}
	})

	c.Step("wire-evidence", func(t *testing.T) {
		if n := checkReplayEvidence(t, rec, c.ID()); n != 2 {
			t.Fatalf("wire.jsonl holds %d replays of cell %s, want 2", n, c.ID())
		}
	})
}
