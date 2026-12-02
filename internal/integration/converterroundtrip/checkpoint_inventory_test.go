package converterroundtrip

import (
	"context"
	"errors"
	"reflect"
	"sort"
	"testing"

	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

func TestCheckpointInventoryPinsCompleteSetAcrossThreeStores(t *testing.T) {
	for _, engine := range []string{"memory", "sqlite", "postgres"} {
		t.Run(engine, func(t *testing.T) {
			ctx := context.Background()
			store, lease, _ := openIdentityTarget(t, engine)
			writer := store.(driver.CheckpointStore)
			for _, key := range []string{"inventory/z", "inventory/a"} {
				if _, err := writer.SaveCheckpoint(ctx, lease, key, 0, []byte(`{"version":1}`)); err != nil {
					t.Fatal(err)
				}
			}
			meta, err := store.Meta(ctx)
			if err != nil {
				t.Fatal(err)
			}
			pinned, err := store.(driver.CheckpointInventoryStore).ReadCheckpointInventory(ctx, driver.View{Incarnation: meta.Incarnation})
			if err != nil {
				t.Fatal(err)
			}
			defer pinned.Close()
			keys, err := pinned.CheckpointKeys()
			if err != nil || !reflect.DeepEqual(keys, []string{"inventory/a", "inventory/z"}) {
				t.Fatal("incomplete key inventory", keys, err)
			}
			keys[0] = "changed caller copy"
			for _, key := range []string{"inventory/a", "inventory/later"} {
				expected := uint64(0)
				if key == "inventory/a" {
					expected = 1
				}
				if _, err := writer.SaveCheckpoint(ctx, lease, key, expected, []byte(`{"version":2}`)); err != nil {
					t.Fatal(err)
				}
			}
			keys, err = pinned.CheckpointKeys()
			if err != nil || !reflect.DeepEqual(keys, []string{"inventory/a", "inventory/z"}) {
				t.Fatal("key inventory mixed store generations", keys, err)
			}
			cp, err := pinned.SourcePlaneCheckpoint("inventory/a")
			if err != nil || cp.Generation != 1 || string(cp.Payload) != `{"version":1}` {
				t.Fatal("checkpoint mixed store generations", cp, err)
			}
			cp.Payload[0] = '!'
			cp, err = pinned.SourcePlaneCheckpoint("inventory/a")
			if err != nil || string(cp.Payload) != `{"version":1}` {
				t.Fatal("caller mutated pinned checkpoint", cp, err)
			}
			if _, err := pinned.SourcePlaneCheckpoint("inventory/later"); !errors.Is(err, driver.ErrUnsupported) {
				t.Fatal("later namespace leaked into pinned snapshot", err)
			}
			if err := pinned.Close(); err != nil {
				t.Fatal(err)
			}
			if _, err := pinned.CheckpointKeys(); !errors.Is(err, driver.ErrTxClosed) {
				t.Fatal("closed inventory remained readable", err)
			}
			latest, err := store.(driver.CheckpointInventoryStore).ReadCheckpointInventory(ctx, driver.View{Incarnation: meta.Incarnation})
			if err != nil {
				t.Fatal(err)
			}
			defer latest.Close()
			keys, err = latest.CheckpointKeys()
			if err != nil || !sort.StringsAreSorted(keys) || len(keys) != 3 {
				t.Fatal("fresh inventory omitted new namespace", keys, err)
			}
		})
	}
}
