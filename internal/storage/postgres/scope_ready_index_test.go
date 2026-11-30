package postgres

import (
	"context"
	"strings"
	"testing"
)

func TestScopeReadyIndexesUpgradeOnce(t *testing.T) {
	ctx := context.Background()
	dsn := freshDSN(t)
	first := openTest(t, dsn)
	old := `
DROP INDEX plug_postgres.scope_ready_live_group;
DROP INDEX plug_postgres.scope_ready_live_member;
CREATE INDEX scope_ready_live_group
 ON plug_postgres.scope_ready_live_order(incarnation,generation,scope_key,default_excluded,member_type,member_id,order_key)
 WHERE order_key IS NOT NULL;
CREATE INDEX scope_ready_live_member
 ON plug_postgres.scope_ready_live_order(incarnation,generation,member_id,scope_key);`
	if _, err := first.db.ExecContext(ctx, old); err != nil {
		t.Fatal(err)
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	upgraded := openTest(t, dsn)
	for _, spec := range scopeReadyIndexSpecs {
		var definition string
		if err := upgraded.db.QueryRowContext(ctx, `SELECT indexdef FROM pg_indexes WHERE schemaname='plug_postgres' AND indexname=$1`, spec.name).Scan(&definition); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(normalizeIndexDefinition(definition), spec.shape) {
			t.Fatalf("%s retained old shape: %s", spec.name, definition)
		}
	}
	before := scopeReadyIndexOIDs(t, upgraded)
	if err := upgraded.Close(); err != nil {
		t.Fatal(err)
	}
	reopened := openTest(t, dsn)
	after := scopeReadyIndexOIDs(t, reopened)
	for _, spec := range scopeReadyIndexSpecs {
		if before[spec.name] != after[spec.name] {
			t.Fatalf("%s was rebuilt on an already-upgraded reopen: before=%d after=%d", spec.name, before[spec.name], after[spec.name])
		}
	}
}

func scopeReadyIndexOIDs(t *testing.T, s *Store) map[string]uint32 {
	t.Helper()
	ctx := context.Background()
	oids := make(map[string]uint32, len(scopeReadyIndexSpecs))
	for _, spec := range scopeReadyIndexSpecs {
		var oid uint32
		if err := s.db.QueryRowContext(ctx, `SELECT c.oid FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='plug_postgres' AND c.relname=$1`, spec.name).Scan(&oid); err != nil {
			t.Fatal(err)
		}
		oids[spec.name] = oid
	}
	return oids
}
