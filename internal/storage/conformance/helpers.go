package conformance

import (
	"context"
	"sort"
	"testing"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// DurableSQLTables lists the permanent application tables expected in an ordinary
// SQLite or PostgreSQL fixture. Check this inventory independently of the driver
// DDL. SQLite's active_lease and PostgreSQL's lease and locks are coordination
// state. SQLite's optional streamed-restore format has an additional blob_chunks
// table, created only by a restore that writes a chunked blob, so an ordinary
// SQLite fixture lacks it. The PostgreSQL schema always creates its two chunk
// tables, stream_blobs and blob_chunks, whatever the store holds.
func DurableSQLTables(t testing.TB, engine string) []string {
	t.Helper()
	tables := []string{
		"meta", "records", "versions", "blobs", "changesets", "checkpoints", "core_sessions", "allocator_states",
		"hierarchy_index_coverage", "hierarchy_source_current", "hierarchy_source_history",
		"graph_link_index_coverage", "graph_link_source_current", "graph_link_current",
		"graph_link_source_history", "graph_link_history",
		"edge_property_epochs", "edge_property_endpoints", "edge_property_facts",
		"scope_ready_scopes", "scope_ready_epochs", "scope_ready_live_order",
	}
	switch engine {
	case "sqlite":
		return append(tables, "objects", "key_history", "replays")
	case "postgres":
		return append(tables, "states", "receipts", "stream_blobs", "blob_chunks")
	default:
		t.Fatalf("unsupported SQL fixture engine %q", engine)
		return nil
	}
}

func ref(id string) driver.Ref { return model.RefByID(id, model.Natural64(0)) }
func recordLock(id string) driver.LockKey {
	value := ref(id)
	return driver.LockKey{Kind: driver.LockRecord, Ref: &value}
}
func update(keys ...driver.LockKey) []driver.LockRequest {
	sort.Slice(keys, func(i, j int) bool {
		a, _ := driver.EncodeLockKey(keys[i])
		b, _ := driver.EncodeLockKey(keys[j])
		return a < b
	})
	result := make([]driver.LockRequest, len(keys))
	for i, key := range keys {
		result[i] = driver.LockRequest{Key: key, Mode: driver.LockUpdate}
	}
	return result
}
func lockKeys(requests []driver.LockRequest) []driver.LockKey {
	keys := make([]driver.LockKey, len(requests))
	for i, r := range requests {
		keys[i] = r.Key
	}
	return keys
}
func header(meta driver.Meta, requests []driver.LockRequest, changes ...model.ChangeRecord) driver.ChangesetHeader {
	return driver.ChangesetHeader{Incarnation: meta.Incarnation, Kind: model.ChangesetWrite, Principal: model.PrincipalRef{Kind: "system", ID: "conformance"}, LockKeys: lockKeys(requests), Changes: changes}
}
func begin(t *testing.T, ctx context.Context, s driver.Store, lease driver.ActiveLease, requests []driver.LockRequest) driver.WriteTx {
	t.Helper()
	tx, err := s.Write(ctx, lease)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tx.Close() })
	if _, err = tx.Lock(ctx, requests); err != nil {
		t.Fatal(err)
	}
	return tx
}
func read(t *testing.T, ctx context.Context, s driver.Store, meta driver.Meta, at *model.Revision) driver.Reader {
	t.Helper()
	r, err := s.Read(ctx, driver.View{Incarnation: meta.Incarnation, At: at})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Close() })
	return r
}
func put(t *testing.T, ctx context.Context, s driver.Store, lease driver.ActiveLease, meta driver.Meta, id, body string) model.Changeset {
	t.Helper()
	requests := update(recordLock(id))
	tx := begin(t, ctx, s, lease, requests)
	states, err := tx.Observe(ctx, lockKeys(requests))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Head(ctx); err != nil {
		t.Fatal(err)
	}
	if err = tx.Put(ctx, driver.Record{Ref: ref(id), Kind: "test", Body: []byte(body)}); err != nil {
		t.Fatal(err)
	}
	entry, err := tx.Commit(ctx, header(meta, requests, model.ChangeRecord{Ref: ref(id), Op: model.OpPatch, FromRevision: states[0].Revision, ChangedPaths: []string{"/value"}}))
	if err != nil {
		t.Fatal(err)
	}
	return entry
}
