package converterroundtrip

import (
	"bytes"
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/buildbetter-app/plugs/internal/core/dumpformat"
	"github.com/buildbetter-app/plugs/internal/core/restore"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

func TestP31JoinedSourceRecoveryDirectAndNativeRestoredAllDrivers(t *testing.T) {
	for _, engine := range []string{"memory", "sqlite", "postgres"} {
		t.Run(engine, func(t *testing.T) {
			ctx := dumpformat.WithNativeDeltaBudget(context.Background(), dumpformat.NewNativeDeltaBudget(0))
			ledger := newJoinedOriginalLedger(t)
			store, initial, _ := openIdentityTarget(t, engine)
			if err := initial.Release(ctx); err != nil {
				t.Fatal(err)
			}
			op, lease, release, err := HoldRestoreLease(ctx, store, "p31-joined")
			if err != nil {
				t.Fatal(err)
			}
			defer release()
			profile := joinedPhysicalProfile(t, ctx, ledger, store, lease)
			ledger.assertTraversals(t, 0, 1, true)
			report, err := RestoreNativeCaptureCollectionImportWithLease(op, ledger.binding, ledger.sources(), store, lease, profile)
			if err != nil {
				t.Fatal(err)
			}
			originDigest := report.SourceOriginSHA256()
			if err := report.Close(); err != nil {
				t.Fatal(err)
			}
			ledger.assertTraversals(t, 0, 2, true)
			check := func(label string, current driver.Store) {
				t.Helper()
				bound, recovered, found, err := RecoverBoundSourceImport(driver.WithRetainedSourceRead(ctx), current)
				defer func() {
					if err := recovered.Close(); err != nil {
						t.Errorf("%s close recovered collection: %v", label, err)
					}
				}()
				if err != nil || !found || !reflect.DeepEqual(bound, profile) {
					t.Fatalf("%s retained source binding: found=%t err=%v", label, found, err)
				}
				if originDigest == "" || recovered.SourceOriginSHA256() != originDigest || recovered.Archive == nil || recovered.Archive.SHA256() != profile.ArchiveDigest {
					t.Fatalf("%s changed the admitted archive or source origin", label)
				}
			}
			check("direct", store)
			nativeBytes, manifest, err := restore.Dump(ctx, store, "head")
			if err != nil {
				t.Fatal(err)
			}
			target, targetLease, targetReopen := openIdentityTarget(t, engine)
			restoreNativeHeadForTest(t, ctx, target, targetLease, nativeBytes, manifest)
			for i := 0; i < 2; i++ {
				target, targetLease = targetReopen()
			}
			check("native-restored", target)
			tampered := tamperNativeEvidenceRootForTest(t, nativeBytes)
			tamperedArchive, err := dumpformat.Read(bytes.NewReader(tampered))
			if err != nil {
				t.Fatal(err)
			}
			badTarget, badLease, _ := openIdentityTarget(t, engine)
			restoreNativeHeadForTest(t, ctx, badTarget, badLease, tampered, tamperedArchive.Manifest())
			_, recovered, _, err := RecoverBoundSourceImport(driver.WithRetainedSourceRead(ctx), badTarget)
			if closeErr := recovered.Close(); closeErr != nil {
				t.Errorf("close tampered recovery report: %v", closeErr)
			}
			if !errors.Is(err, driver.ErrConflict) {
				t.Fatalf("tampered native evidence did not refuse with a binding conflict: %v", err)
			}
		})
	}
}
