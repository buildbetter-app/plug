package sqlite

import (
	"context"
	"database/sql"
	"path/filepath"
	"strings"
	"testing"

	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

func TestScopeReadyIndexesUpgradeOnce(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "scope-ready.db")
	open := func() *Store {
		t.Helper()
		value, err := (Driver{}).Open(ctx, driver.Config{DSN: path})
		if err != nil {
			t.Fatal(err)
		}
		return value.(*Store)
	}

	first := open()
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	raw, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	_, err = raw.ExecContext(ctx, `
DROP INDEX scope_ready_live_group;
DROP INDEX scope_ready_live_member;
CREATE INDEX scope_ready_live_group
 ON scope_ready_live_order(incarnation,generation,scope_key,default_excluded,member_type,member_id,order_key)
 WHERE order_key IS NOT NULL;
CREATE INDEX scope_ready_live_member
 ON scope_ready_live_order(incarnation,generation,member_id,scope_key);`)
	if closeErr := raw.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	if err != nil {
		t.Fatal(err)
	}

	upgraded := open()
	want := map[string]string{
		"scope_ready_live_group":  "on scope_ready_live_order(incarnation,generation,scope_key,default_excluded,member_type,order_key)",
		"scope_ready_live_member": "on scope_ready_live_order(incarnation,generation,scope_key,member_id,order_key,member_type,default_excluded)",
	}
	before := make(map[string]int64, len(want))
	for name, shape := range want {
		definition, rootpage := sqliteScopeReadyIndex(t, upgraded, name)
		if !strings.Contains(normalizeSQLiteIndex(definition), shape) {
			t.Fatalf("%s retained old definition: %s", name, definition)
		}
		before[name] = rootpage
	}
	var schemaBefore int64
	if err := upgraded.db.QueryRow(`PRAGMA schema_version`).Scan(&schemaBefore); err != nil {
		t.Fatal(err)
	}
	if err := upgraded.Close(); err != nil {
		t.Fatal(err)
	}

	reopened := open()
	defer reopened.Close()
	var schemaAfter int64
	if err := reopened.db.QueryRow(`PRAGMA schema_version`).Scan(&schemaAfter); err != nil {
		t.Fatal(err)
	}
	if schemaAfter != schemaBefore {
		t.Fatalf("already-upgraded reopen changed SQLite schema version: before=%d after=%d", schemaBefore, schemaAfter)
	}
	for name := range want {
		_, rootpage := sqliteScopeReadyIndex(t, reopened, name)
		if rootpage != before[name] {
			t.Fatalf("%s was rebuilt on an already-upgraded reopen: before=%d after=%d", name, before[name], rootpage)
		}
	}
}

func sqliteScopeReadyIndex(t *testing.T, store *Store, name string) (string, int64) {
	t.Helper()
	var definition string
	var rootpage int64
	if err := store.db.QueryRow(`SELECT sql,rootpage FROM sqlite_master WHERE type='index' AND name=?`, name).Scan(&definition, &rootpage); err != nil {
		t.Fatal(err)
	}
	return definition, rootpage
}

func normalizeSQLiteIndex(definition string) string {
	return strings.Join(strings.Fields(strings.ToLower(definition)), " ")
}
