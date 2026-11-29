package sourceactivation

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/buildbetter-app/plugs/internal/core/checkpointmeta"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/storage/conformance"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// ReceiptCoverage exercises the checkpoint writer, joined graph writer and
// point-reader contract against the same disposable store.
func ReceiptCoverage(t *testing.T, store driver.Store, lease driver.ActiveLease) func(driver.Store) {
	t.Helper()
	ctx := t.Context()
	const ns = driver.SourcePlaneWorkflowNamespaceV1
	cp := store.(driver.CheckpointStore)
	meta, err := store.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	admin := model.PrincipalRef{Kind: "user", ID: "fixture"}
	digest := strings.Repeat("a", 64)
	owners := checkpointmeta.CoreOwners()
	contributors := map[string]uint64{ns: 0}
	var installs uint64
	install := func(generation uint64) (model.Revision, string) {
		t.Helper()
		m, err := store.Meta(ctx)
		if err != nil {
			t.Fatal(err)
		}
		installs++
		publication := fmt.Sprintf("%064x", installs)
		contributors[ns] = generation
		build := driver.EdgePropertyBuild{Base: driver.CoreSnapshotExpectation{StoreID: m.StoreID, Incarnation: m.Incarnation, Head: m.Head}, ProviderGenerations: contributors, Metadata: &owners, OntologyDigest: digest, PublicationDigest: publication}
		writer := propertyFixtureStore{store, func(w driver.EdgePropertyIndexWriter) error { return w.StageEdgePropertyIndex(ctx, build) }}
		ref := model.RefByID(fmt.Sprintf("ontology/v%d", installs), "0")
		result, err := conformance.Seed(ctx, writer, lease, driver.ChangesetHeader{}, []conformance.FixtureChange{{Kind: "ontology", Ref: ref, Op: model.OpCreate, Body: []byte(`{}`)}})
		if err != nil {
			t.Fatal(err)
		}
		return result.Revision, publication
	}
	epoch, publication := install(0)
	certificate := func(s driver.Store, at *model.Revision) (driver.EdgePropertyCertificate, error) {
		r, err := s.Read(ctx, driver.View{Incarnation: meta.Incarnation, At: at})
		if err != nil {
			return driver.EdgePropertyCertificate{}, err
		}
		defer r.Close()
		return r.(driver.EdgePropertyDefinitionReader).EdgePropertyDefinitions(ctx, digest)
	}
	verify := func(s driver.Store, installed, observed uint64) map[string]uint64 {
		t.Helper()
		c, err := certificate(s, nil)
		actual, ok := c.ObservedInventory[ns]
		base, hasBase := c.ProviderGenerations[ns]
		if err != nil || !ok || !hasBase || c.Generation != epoch || c.PublicationDigest != publication || actual != observed || base != installed {
			t.Fatalf("scope proof at %s, want installed %d observed %d: %+v, %v", epoch, installed, observed, c, err)
		}
		return c.ObservedInventory
	}
	image := func(g uint64, items string) []byte {
		return []byte(fmt.Sprintf(`{"values":{"workflow/state":{"revision":%d,"value":{"runs":{},"items":%s,"receipts":{"request":{"key":"request"}},"audit":[{"event":"receipt-%d"}]}}}}`, g, items, g))
	}
	save := func(ctx context.Context, key string, expected uint64, raw []byte) error {
		_, err := cp.SaveCheckpoint(ctx, lease, key, expected, raw)
		return err
	}
	checked := driver.WithWorkflowReceiptCheck(ctx)
	noop := func(inventory map[string]uint64, mutation *driver.CheckpointMutation) error {
		tx, err := store.Write(ctx, lease)
		if err != nil {
			return err
		}
		defer tx.Close()
		defer tx.Rollback(ctx)
		if _, err = tx.Lock(ctx, nil); err != nil {
			return err
		}
		if _, err = tx.Head(ctx); err != nil {
			return err
		}
		if inventory != nil {
			if err = tx.(driver.CheckpointInventoryGuardTx).ExpectCheckpointInventory(ctx, inventory); err != nil {
				return err
			}
		}
		if mutation != nil {
			if err = mutation.Stage(ctx, tx.(driver.CheckpointWriteTx)); err != nil {
				return err
			}
		}
		_, err = tx.(driver.NoopCommitter).CommitNoop(ctx, driver.ChangesetHeader{Incarnation: meta.Incarnation, Kind: model.ChangesetWrite, Principal: admin})
		return err
	}
	old := verify(store, 0, 0)
	if err := save(checked, ns, 0, image(1, "{}")); err != nil {
		t.Fatal(err)
	}
	fresh := verify(store, 0, 1)
	if err := noop(old, nil); !errors.Is(err, driver.ErrCheckpointConflict) {
		t.Fatalf("stale authorization across first receipt: %v", err)
	}
	if err := noop(fresh, &driver.CheckpointMutation{Key: ns, Expected: 1, Payload: image(2, "{}"), CheckWorkflowReceipts: true}); err != nil {
		t.Fatal(err)
	}
	verify(store, 0, 2)
	// Carry the receipt-only proof through a subsequent ordinary graph writer
	// publication before reopening the store. This is the cold-start boundary
	// that used to require a manual coverage refresh.
	if _, err := conformance.Seed(ctx, propertyFixtureStore{store}, lease, driver.ChangesetHeader{Principal: admin}, conformance.FixtureChange{
		Kind: "bead", Ref: model.RefByID("member", model.Natural64(0)), Op: model.OpCreate, Body: []byte(`{"status":"open"}`),
	}); err != nil {
		t.Fatal(err)
	}
	verify(store, 0, 2)
	// A genuine provider change wins the CAS after a receipt was prepared.
	// Even a subsequent valid receipt cannot bridge that missing proof.
	member := `{"node":{"fields":{"flag":true},"links":[{"to":"team"}]}}`
	stale := driver.CheckpointMutation{Key: ns, Expected: 2, Payload: image(3, "{}"), CheckWorkflowReceipts: true}
	if err := save(checked, ns, 2, image(3, member)); err != nil {
		t.Fatal(err)
	}
	if err := noop(nil, &stale); !errors.Is(err, driver.ErrCheckpointConflict) {
		t.Fatalf("stale receipt overwrote provider change: %v", err)
	}
	if err := save(checked, ns, 3, image(4, member)); err != nil {
		t.Fatal(err)
	}
	if _, err := certificate(store, nil); !errors.Is(err, driver.ErrCheckpointConflict) {
		t.Fatalf("provider change retained scope coverage: %v", err)
	}
	previous := epoch
	epoch, publication = install(4)
	verify(store, 4, 4)
	if err := save(checked, ns, 4, image(5, member)); err != nil {
		t.Fatal(err)
	}
	verify(store, 4, 5)
	if _, err := certificate(store, &previous); !errors.Is(err, driver.ErrCheckpointConflict) {
		t.Fatalf("new installation extended previous proof: %v", err)
	}
	// Saving identical projected sections through an uncertified writer leaves
	// a gap.
	if err := save(ctx, ns, 5, image(6, member)); err != nil {
		t.Fatal(err)
	}
	if err := save(checked, ns, 6, image(7, member)); err != nil {
		t.Fatal(err)
	}
	if _, err := certificate(store, nil); !errors.Is(err, driver.ErrCheckpointConflict) {
		t.Fatalf("unchecked write bridged: %v", err)
	}
	epoch, publication = install(7)
	if err := save(checked, ns, 7, image(8, member)); err != nil {
		t.Fatal(err)
	}
	verify(store, 7, 8)
	const other = "plugin/workflow/replacement/durable"
	if err := save(checked, other, 0, image(1, member)); err != nil {
		t.Fatal(err)
	}
	if _, err := certificate(store, nil); !errors.Is(err, driver.ErrCheckpointConflict) {
		t.Fatalf("unadmitted namespace retained coverage: %v", err)
	}
	contributors[other] = 1
	epoch, publication = install(8)
	if err := save(checked, ns, 8, image(9, member)); err != nil {
		t.Fatal(err)
	}
	verify(store, 8, 9)
	return func(s driver.Store) { verify(s, 8, 9) }
}
