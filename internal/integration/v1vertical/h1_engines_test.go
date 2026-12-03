package v1vertical_test

import (
	"context"
	"net/http"
	"testing"

	"github.com/buildbetter-app/plugs/internal/integration/v1host"
	"github.com/buildbetter-app/plugs/internal/server/authzrpc"
)

// runH1Engines is cell H1-engines. On a fresh store of the engine it opens
// the stock fixed CP7 host, which seeds the protected configuration (the
// default ontology source and an exact owner todo->done lifecycle policy)
// in one changeset. It checks the seeded store by labelled readback and
// the recorded engine identity, reads through the public route with and
// without a credential (every read a zero write), closes the host, reads
// the closed store back, cold-reopens it without a re-seed and reads
// again through the public route.
func runH1Engines(t *testing.T, c *v1host.Cell, rec *v1host.Recorder, e v1host.Engine) {
	ctx, cancel := context.WithTimeout(context.Background(), cellTimeout)
	defer cancel()
	c.Declare("open-seed", "engine-identity", "hello", "ready-owner", "ready-anonymous", "close", "reopen")
	cfg := v1host.HostConfig{
		InstallLifecycle: true,
		Lifecycle: []authzrpc.LifecycleGrant{
			v1host.CloseGrant(v1host.DefaultProject, role(t, v1host.RoleOwner), "issue", "todo", "done"),
		},
	}
	var s session
	var d0 v1host.StoreDigest

	c.Step("open-seed", func(t *testing.T) {
		s = openHost(ctx, t, c, rec, e, cfg)
		d0 = s.digest(t, "open-seed", "after")
		// One seeding changeset by system:v1-configuration: the ontology
		// source and the lifecycle policy, no receipt.
		if d0.Head != 1 || d0.Changesets != 1 || d0.Receipts != 0 || d0.Records != 2 || d0.HistoryFloor != 0 {
			t.Fatalf("seeded store: head %d changesets %d receipts %d records %d floor %d; want 1, 1, 0, 2, 0",
				d0.Head, d0.Changesets, d0.Receipts, d0.Records, d0.HistoryFloor)
		}
		ns := s.h.Namespace()
		if d0.StoreID != ns.StoreID || d0.Incarnation != ns.Incarnation || ns.InstallationID != v1host.DefaultInstallationID {
			t.Fatalf("the host namespace %s/%s/%s is not the seeded store %s/%s", ns.StoreID, ns.Incarnation, ns.InstallationID, d0.StoreID, d0.Incarnation)
		}
		checkInventory(t, e.Name, d0)
		var tables []map[string]any
		for _, table := range d0.Tables {
			tables = append(tables, map[string]any{"name": table.Name, "rows": table.Rows, "volatile": table.Volatile != ""})
		}
		c.Note("h1-inventory", map[string]any{"engine": e.Name, "tables": tables})
	})

	c.Step("engine-identity", func(t *testing.T) {
		// OpenHost recorded the identity of the cell's engine location in
		// engines.jsonl; it must be this run's location and fixture, and
		// equal a fresh readback of the identity.
		var mine []engineRecord
		for _, line := range readJSONL[engineRecord](t, rec, v1host.EnginesFile) {
			if line.Cell == c.ID() {
				mine = append(mine, line)
			}
		}
		if len(mine) != 1 {
			t.Fatalf("engines.jsonl holds %d identities of cell %s, want 1", len(mine), c.ID())
		}
		checkEngineIdentity(t, e, mine[0].EngineIdentity)
		now, err := e.Identity(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if !jsonEqual(t, now, mine[0].EngineIdentity) {
			t.Fatal("the recorded engine identity differs from a fresh readback")
		}
	})

	c.Step("hello", func(t *testing.T) {
		params := map[string]any{"protocolVersion": "1", "clientVersion": "v1host"}
		// The transport admits only authenticated requests once a provider
		// is installed, server.hello included.
		anonymous := s.zero(t, "hello.anonymous", nil, "server.hello", params, v1host.Meta{})
		v1host.RequireErrorCode(t, anonymous, http.StatusUnauthorized, "unauthenticated")
		x := s.zero(t, "hello.owner", s.h.Credential(v1host.RoleOwner), "server.hello", params, v1host.Meta{})
		v1host.RequireOK(t, x)
		var hello helloResult
		decodeResult(t, x, &hello)
		if hello.AuthMode != "authenticated" || hello.Incarnation != d0.Incarnation || hello.DefaultProject != v1host.DefaultProject || hello.MethodsHash == "" {
			t.Fatalf("server.hello: authMode %q incarnation match %t defaultProject %q", hello.AuthMode, hello.Incarnation == d0.Incarnation, hello.DefaultProject)
		}
	})

	c.Step("ready-owner", func(t *testing.T) {
		x := s.zero(t, "ready-owner", s.h.Credential(v1host.RoleOwner), "bead.ready", map[string]any{"limit": 10}, s.project())
		if page := requireEmptyReady(t, x, d0.Head); page.AsOf.Incarnation != "" && page.AsOf.Incarnation != d0.Incarnation {
			t.Fatal("bead.ready answered from another incarnation")
		}
	})

	c.Step("ready-anonymous", func(t *testing.T) {
		x := s.zero(t, "ready-anonymous", nil, "bead.ready", map[string]any{"limit": 10}, s.project())
		v1host.RequireErrorCode(t, x, http.StatusUnauthorized, "unauthenticated")
	})

	c.Step("close", func(t *testing.T) {
		if err := s.h.Close(); err != nil {
			t.Fatal(err)
		}
		if s.h.Store() != nil || s.h.Lease() != nil || s.h.Client() != nil {
			t.Fatal("Close left the host open")
		}
		// The closed store, read back through a separate read-only
		// connection, is the seeded store: every read above was a zero
		// write.
		d1 := s.digest(t, "close", "closed")
		v1host.RequireZeroWrite(t, "close", d0, d1)
		if d1.Digest != d0.Digest || d1.Head != 1 {
			t.Fatalf("closed store: head %d, digest equal %t", d1.Head, d1.Digest == d0.Digest)
		}
	})

	c.Step("reopen", func(t *testing.T) {
		// Cold reopen: a new store handle and lease, no re-seed.
		s.h.Reopen(t)
		if s.h.Generation() != 1 {
			t.Fatalf("generation %d after one reopen", s.h.Generation())
		}
		d2 := s.digest(t, "reopen", "after")
		v1host.RequireZeroWrite(t, "reopen", d0, d2)
		if d2.Digest != d0.Digest || d2.Head != 1 {
			t.Fatalf("reopened store: head %d, digest equal %t", d2.Head, d2.Digest == d0.Digest)
		}
		x := s.zero(t, "reopen.ready-owner", s.h.Credential(v1host.RoleOwner), "bead.ready", map[string]any{"limit": 10}, s.project())
		requireEmptyReady(t, x, d0.Head)
		if err := s.h.Close(); err != nil {
			t.Fatal(err)
		}
		v1host.RequireZeroWrite(t, "reopen.closed", d0, s.digest(t, "reopen", "closed"))
	})
}
