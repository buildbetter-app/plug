package v1attest_test

import (
	"bytes"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// TestHarnessHelpers checks the pure harness helpers the cells rely on:
// credential redaction (and its false-positive guard), lock-set merging in
// driver order with update winning, the digest table diff and the value
// framing of the digest encoding.
func TestHarnessHelpers(t *testing.T) {
	t.Run("redaction", func(t *testing.T) {
		secret := "plg_k_0123456789abcdef0123456789abcdef_" + strings.Repeat("A", 43)
		for _, raw := range []string{
			`{"token":"opaque-value"}`, `{"Authorization":"Bearer x"}`, `{"dsn":"anything"}`,
			"dial postgres://postgres@127.0.0.1:5432/db?sslmode=disable failed", "key " + secret,
			"Authorization: Bearer " + strings.Repeat("Z", 24),
		} {
			redacted := redactText(raw)
			if redacted == raw || strings.Contains(redacted, "opaque-value") || strings.Contains(redacted, secret) || strings.Contains(redacted, "127.0.0.1:5432") || strings.Contains(redacted, strings.Repeat("Z", 24)) {
				t.Errorf("not redacted: %q -> %q", raw, redacted)
			}
		}
		for _, raw := range []string{
			"the key secret is never recorded", "bearer never recorded", `{"auth":"bearer-header"}`, `{"principal":"user:user:reviewer"}`,
		} {
			if redacted := redactText(raw); redacted != raw {
				t.Errorf("false positive: %q -> %q", raw, redacted)
			}
		}
	})
	t.Run("merge-locks", func(t *testing.T) {
		gate := nodeRef("review-1")
		sentinel, err := driver.NewBeadSentinel("review-1")
		check(t, err)
		merged, err := mergeLocks(
			driver.LockRequest{Key: driver.LockKey{Kind: driver.LockSentinel, Sentinel: sentinel}, Mode: driver.LockUpdate},
			factLock(t, "gate/b", driver.LockShare),
			factLock(t, "gate/a", driver.LockShare),
			factLock(t, "gate/a", driver.LockUpdate),
			factLock(t, "gate/b", driver.LockShare),
			driver.LockRequest{Key: driver.LockKey{Kind: driver.LockRecord, Ref: &gate}, Mode: driver.LockShare},
		)
		check(t, err)
		want := []string{"share 0:id:review-1:0", "update 1:gate/a", "share 1:gate/b", "update 2:bead/review-1"}
		if got := describeLocks(merged); !reflect.DeepEqual(got, want) {
			t.Fatalf("merged locks %v, want %v", got, want)
		}
	})
	t.Run("changed-tables", func(t *testing.T) {
		before := storeDigest{Tables: map[string]tableDigest{"a": {Rows: 1, SHA256: "x"}, "b": {Rows: 1, SHA256: "y"}, "c": {Rows: 0, SHA256: "z"}}}
		after := storeDigest{Tables: map[string]tableDigest{"a": {Rows: 1, SHA256: "x"}, "b": {Rows: 2, SHA256: "w"}, "d": {Rows: 0, SHA256: "z"}}}
		if got := changedTables(before, after); !reflect.DeepEqual(got, []string{"b", "c", "d"}) {
			t.Fatalf("changed tables %v", got)
		}
		if got := changedTables(before, before); len(got) != 0 {
			t.Fatalf("identical digests report %v", got)
		}
	})
	t.Run("value-framing", func(t *testing.T) {
		row := func(values ...any) string {
			parts := make([]string, len(values))
			for i, v := range values {
				parts[i] = encodeValue(v)
			}
			return strings.Join(parts, ";")
		}
		distinct := []string{
			row("a;s0:", ""), row("a", ";s0:"), row([]byte("a")), row("a"), row(int64(1)), row("1"), row(nil), row(""),
			row(true), row(time.Unix(0, 0).UTC()),
		}
		seen := map[string]int{}
		for i, encoded := range distinct {
			if j, dup := seen[encoded]; dup {
				t.Fatalf("rows %d and %d encode identically: %q", j, i, encoded)
			}
			seen[encoded] = i
		}
	})
}

// TestAT0Harness is the scaffolding self-test every later cell relies on.
// On each engine it proves, through the public route and labelled readback:
//   - a public bead.get of the seeded review node returns pending;
//   - the complete logical store digest is unchanged around that read,
//     around a rolled-back WriteTx over the writer's key families, and
//     across one lease renewal interval;
//   - the labelled checkpoint fixture writer leaves head unchanged and
//     changes only the checkpoints table;
//   - a cold reopen on the same DSN leaves the digest equal, and the rebuilt
//     host serves the same read with a freshly issued key.
//
// Any unstable table turns the cell RED with an unconfirmed cause.
func TestAT0Harness(t *testing.T) {
	engines(t, func(t *testing.T, e engine) {
		rec := newRecorder(t, e.name)
		rec.cell(t, "AT0-harness", "bead.get over loopback HTTP JSON-RPC; labelled store readback and fixture writers", func(t *testing.T) {
			h := newHost(t, e, rec, "AT0-harness", hostConfig{})
			seeded := h.digest(t, "seeded")
			if seeded.Head != 5 || seeded.Changesets != 5 {
				t.Fatalf("seeded fixture: want head 5 and 5 changesets (ontology + two release/review pairs), got head %d and %d changesets", seeded.Head, seeded.Changesets)
			}
			if _, err := h.eventsDiagnostic(t, "events-after-seed"); err != nil {
				t.Errorf("events-after-seed: the engine events reader cannot read the seeded log: %s", redactText(err.Error()))
			}

			// 1. Public read of the review gate node; zero write around it.
			view, _ := h.beadGet(t, "get-review", reviewer(), "review-1")
			if view.ID != "review-1" || view.Type != "review" || view.Project != project || view.Status != "pending" {
				t.Fatalf("get-review: want review-1 review/%s pending, got %+v", project, view)
			}
			afterRead := h.digest(t, "after-get-review")
			h.assertZeroWrite(t, "get-review", "a durable write on the guarded read path", seeded, afterRead)

			// 2. A rolled-back WriteTx over the writer's key families.
			h.rolledBackProbe(t, "rolled-back-probe", "review-1")
			afterProbe := h.digest(t, "after-rolled-back-probe")
			h.assertZeroWrite(t, "rolled-back-probe", "rollback publishing staged state", afterRead, afterProbe)
			if e.name == "postgres" {
				h.rec.readback(t, h.cell, "rolled-back-probe", "PostgreSQL lock placeholder rows (physical, excluded from the logical digest)", object{
					"locks_before": afterRead.Physical["locks"], "locks_after": afterProbe.Physical["locks"],
					"physical_changed": physicalChanged(afterRead, afterProbe),
				})
			}

			// 3. One lease renewal interval with the host idle.
			h.waitRenewal(t, "lease-renewal")
			afterRenewal := h.digest(t, "after-lease-renewal")
			h.assertZeroWrite(t, "lease-renewal", "lease liveness bookkeeping outside the excluded lease tables", afterProbe, afterRenewal)

			// 4. The labelled checkpoint fixture writer changes only checkpoints.
			key := "v1attest-fixture/harness/" + frame("AT0-harness", e.name)
			payload := []byte(`{"kind":"v1attest.harness.probe","body":{"cell":"AT0-harness"}}`)
			published := h.writeCheckpoints(t, "checkpoint-fixture", checkpointFixture{
				Label: "AT0 harness probe record", Update: []string{key},
				Stage: func(current map[string]driver.Checkpoint, _ time.Time) (map[string][]byte, error) {
					if current[key].Generation != 0 {
						t.Errorf("checkpoint-fixture: probe key already exists at generation %d", current[key].Generation)
					}
					return map[string][]byte{key: payload}, nil
				},
			})
			afterCheckpoint := h.digest(t, "after-checkpoint-fixture")
			h.assertCheckpointOnly(t, "checkpoint-fixture", "a graph publication by CommitNoop", afterRenewal, afterCheckpoint, false)
			if cp := h.loadCheckpoint(t, "checkpoint-fixture", key); cp.Generation != 1 || !bytes.Equal(cp.Payload, payload) || published[key].Generation != 1 {
				t.Fatalf("checkpoint-fixture: readback generation %d payload %q, published generation %d", cp.Generation, cp.Payload, published[key].Generation)
			}

			// 5. Cold reopen on the same DSN.
			beforeClose, afterReopen := h.coldReopen(t, "cold-reopen")
			h.assertZeroWrite(t, "cold-reopen", "open-time migration or lease bookkeeping outside the excluded lease tables", beforeClose, afterReopen)
			if beforeClose.Logical != afterCheckpoint.Logical {
				t.Fatalf("cold-reopen: the store changed between the checkpoint fixture and close; cause unconfirmed; background host activity suspected")
			}
			if _, err := h.eventsDiagnostic(t, "events-after-reopen"); err != nil {
				t.Errorf("events-after-reopen: the engine events reader cannot read the reopened log: %s", redactText(err.Error()))
			}

			// 6. The rebuilt host serves the same read with a fresh key.
			again, _ := h.beadGet(t, "get-review-after-reopen", reviewer(), "review-1")
			if again != view {
				t.Fatalf("get-review-after-reopen: want %+v, got %+v", view, again)
			}
			final := h.digest(t, "after-get-review-after-reopen")
			h.assertZeroWrite(t, "get-review-after-reopen", "a durable write on the guarded read path", afterReopen, final)
			h.rec.readback(t, h.cell, "summary", "AT0 harness outcome", object{
				"engine": e.name, "head": final.Head, "changesets": final.Changesets, "receipts": final.Receipts,
				"checkpoints": final.Checkpoints, "tables": len(final.Tables), "excluded": final.Excluded,
				"review": object{"id": view.ID, "status": view.Status, "revision": view.Revision},
				"reader": principalKey(reviewer()), "binds": h.binds,
			})
		})
	})
}
