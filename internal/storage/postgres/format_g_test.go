package postgres

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"net/url"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/gedition"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

func dsnForRole(t *testing.T, baseDSN, role string) string {
	t.Helper()
	u, err := url.Parse(baseDSN)
	if err != nil {
		t.Fatal(err)
	}
	u.User = url.User(role)
	return u.String()
}

func createTestRole(t *testing.T, adminDSN, role string) {
	t.Helper()
	admin, err := sql.Open("pgx", adminDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	qRole := quotePGIdent(role)
	if _, err := admin.ExecContext(context.Background(), `CREATE ROLE `+qRole+` LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE`); err != nil {
		t.Fatalf("create role %s: %v", role, err)
	}
	t.Cleanup(func() {
		db, err := sql.Open("pgx", testDSN)
		if err != nil {
			return
		}
		defer db.Close()
		_, _ = db.ExecContext(context.Background(), `DROP ROLE IF EXISTS `+qRole)
	})
}

func TestPostgresFormatGOptionsAndSchemaRouting(t *testing.T) {
	ctx := context.Background()
	dsn := freshDSN(t)

	// Invalid options must fail with driver.ErrUnsupported.
	for _, opts := range []map[string]any{
		{"unknown": "x"},
		{gedition.OptionFormatEdition: "I"},
		{gedition.OptionFormatEdition: 2},
		{gedition.OptionPostgresSchema: "evil; DROP TABLE meta;"},
		{gedition.OptionFormatEdition: gedition.EditionG, gedition.OptionPostgresSchema: "plug_postgres"},
	} {
		if s, err := Open(ctx, driver.Config{DSN: dsn, Options: opts}); err == nil {
			_ = s.Close()
			t.Fatalf("expected ErrUnsupported for opts %+v", opts)
		} else if !errors.Is(err, driver.ErrUnsupported) {
			t.Fatalf("expected ErrUnsupported for opts %+v, got %v", opts, err)
		}
	}

	// Open with format_edition=G -> routes to plug_postgres_g2 (schema_version=2).
	s, err := Open(ctx, driver.Config{
		DSN:     dsn,
		Options: map[string]any{gedition.OptionFormatEdition: gedition.EditionG},
	})
	if err != nil {
		t.Fatalf("open format G postgres: %v", err)
	}
	if s.Schema() != gedition.PostgresSchemaG || s.FormatEdition() != gedition.EditionG {
		t.Fatalf("unexpected schema=%q edition=%q", s.Schema(), s.FormatEdition())
	}
	meta, err := s.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if meta.SchemaVersion != formatGSchemaVersion {
		t.Fatalf("schema version = %d, want %d", meta.SchemaVersion, formatGSchemaVersion)
	}
	lease, err := s.Lease(ctx, "pg-g", driver.LeaseTTL)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := s.Write(ctx, lease)
	if err != nil {
		t.Fatal(err)
	}
	ref := model.RefByID("cfg/pg", model.Natural64(0))
	if _, err := tx.Lock(ctx, []driver.LockRequest{{Key: driver.LockKey{Kind: driver.LockRecord, Ref: &ref}, Mode: driver.LockUpdate}}); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Head(ctx); err != nil {
		t.Fatal(err)
	}
	if err := tx.Put(ctx, driver.Record{Ref: ref, Kind: "config", Body: []byte(`{"pg":true}`)}); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Commit(ctx, driver.ChangesetHeader{
		Branch:      model.Natural64(0),
		Incarnation: meta.Incarnation,
		Kind:        model.ChangesetWrite,
		Time:        time.Now().UTC(),
		Principal:   model.PrincipalRef{Kind: "system", ID: "system:test"},
		Changes:     []model.ChangeRecord{{Ref: ref, Op: model.OpCreate, FromRevision: model.Natural64(0)}},
		LockKeys:    []driver.LockKey{{Kind: driver.LockRecord, Ref: &ref}},
	}); err != nil {
		t.Fatal(err)
	}
	_ = lease.Release(ctx)
	_ = s.Close()

	// Reopen with empty Options -> auto-detects plug_postgres_g2 cleanly!
	reopened, err := Open(ctx, driver.Config{DSN: dsn})
	if err != nil {
		t.Fatalf("reopen format G postgres with empty options: %v", err)
	}
	defer reopened.Close()
	if reopened.Schema() != gedition.PostgresSchemaG {
		t.Fatalf("expected auto-detected schema %q, got %q", gedition.PostgresSchemaG, reopened.Schema())
	}
	r, err := reopened.Read(ctx, driver.View{Incarnation: meta.Incarnation})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	rows, err := r.Get(ctx, []model.Ref{ref})
	if err != nil || len(rows) != 1 || !bytes.Equal(rows[0].Body, []byte(`{"pg":true}`)) {
		t.Fatalf("unexpected readback rows=%+v err=%v", rows, err)
	}
}

func TestPostgresFormatGRestrictedRoleAndOldBinaryFence(t *testing.T) {
	ctx := context.Background()
	targetAdminDSN := freshDSN(t)
	id, err := identity()
	if err != nil {
		t.Fatal(err)
	}
	oldRole := "plug_old_" + id[:12]
	runtimeRole := "plug_rt_" + id[:12]
	createTestRole(t, targetAdminDSN, oldRole)
	createTestRole(t, targetAdminDSN, runtimeRole)

	if err := PrepareFormatGSchema(ctx, targetAdminDSN, runtimeRole); err != nil {
		t.Fatalf("PrepareFormatGSchema: %v", err)
	}
	if err := DenyRoleConnect(ctx, targetAdminDSN, oldRole); err != nil {
		t.Fatalf("DenyRoleConnect: %v", err)
	}

	oldDSN := dsnForRole(t, targetAdminDSN, oldRole)
	runtimeDSN := dsnForRole(t, targetAdminDSN, runtimeRole)

	// 1. Old binary with its old role MUST fail closed (CONNECT denied).
	if s, err := OpenStrictPreG(ctx, driver.Config{DSN: oldDSN}); err == nil {
		_ = s.Close()
		t.Fatal("expected pre-G binary with old role to fail closed")
	}

	// 2. Old binary with the limited new runtime role MUST fail closed
	// (hardcoded CREATE SCHEMA IF NOT EXISTS plug_postgres denied, zero DDL rights!).
	if s, err := OpenStrictPreG(ctx, driver.Config{DSN: runtimeDSN}); err == nil {
		_ = s.Close()
		t.Fatal("expected pre-G binary with restricted runtime role to fail closed")
	}

	// Verify legacy schema plug_postgres was NEVER created.
	adminDB, err := sql.Open("pgx", targetAdminDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer adminDB.Close()
	var legacyExists bool
	if err := adminDB.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM information_schema.schemata WHERE schema_name='plug_postgres')`).Scan(&legacyExists); err != nil {
		t.Fatal(err)
	}
	if legacyExists {
		t.Fatal("legacy plug_postgres schema should not exist after rejected pre-G opens")
	}

	// 3. New G-aware runtime role MUST open cleanly WITHOUT CREATE privilege
	// (both with explicit format_edition=G AND with empty Options auto-detect),
	// acquire lease, write, read, and checkpoint!
	for _, opts := range []map[string]any{
		{gedition.OptionFormatEdition: gedition.EditionG},
		nil,
	} {
		rt, err := Open(ctx, driver.Config{DSN: runtimeDSN, Options: opts})
		if err != nil {
			t.Fatalf("restricted runtime role open (opts=%+v) failed: %v", opts, err)
		}
		if rt.Schema() != gedition.PostgresSchemaG {
			_ = rt.Close()
			t.Fatalf("restricted role schema = %q, want %q", rt.Schema(), gedition.PostgresSchemaG)
		}
		meta, err := rt.Meta(ctx)
		if err != nil {
			_ = rt.Close()
			t.Fatal(err)
		}
		lease, err := rt.Lease(ctx, "restricted-rt", driver.LeaseTTL)
		if err != nil {
			_ = rt.Close()
			t.Fatalf("restricted runtime role lease failed: %v", err)
		}
		tx, err := rt.Write(ctx, lease)
		if err != nil {
			_ = lease.Release(ctx)
			_ = rt.Close()
			t.Fatal(err)
		}
		ref := model.RefByID("cfg/rt-"+string(meta.Head), model.Natural64(0))
		if _, err := tx.Lock(ctx, []driver.LockRequest{{Key: driver.LockKey{Kind: driver.LockRecord, Ref: &ref}, Mode: driver.LockUpdate}}); err != nil {
			_ = tx.Close()
			_ = lease.Release(ctx)
			_ = rt.Close()
			t.Fatal(err)
		}
		if _, err := tx.Head(ctx); err != nil {
			_ = tx.Close()
			_ = lease.Release(ctx)
			_ = rt.Close()
			t.Fatal(err)
		}
		if err := tx.Put(ctx, driver.Record{Ref: ref, Kind: "config", Body: []byte(`{"role":"restricted"}`)}); err != nil {
			_ = tx.Close()
			_ = lease.Release(ctx)
			_ = rt.Close()
			t.Fatal(err)
		}
		if _, err := tx.Commit(ctx, driver.ChangesetHeader{
			Branch:      model.Natural64(0),
			Incarnation: meta.Incarnation,
			Kind:        model.ChangesetWrite,
			Time:        time.Now().UTC(),
			Principal:   model.PrincipalRef{Kind: "system", ID: "system:test"},
			Changes:     []model.ChangeRecord{{Ref: ref, Op: model.OpCreate, FromRevision: model.Natural64(0)}},
			LockKeys:    []driver.LockKey{{Kind: driver.LockRecord, Ref: &ref}},
		}); err != nil {
			_ = tx.Close()
			_ = lease.Release(ctx)
			_ = rt.Close()
			t.Fatalf("restricted runtime role commit failed: %v", err)
		}
		_ = lease.Release(ctx)
		_ = rt.Close()
	}

	// Verify restricted runtime role CANNOT run DDL (CREATE TABLE) in plug_postgres_g2 or database.
	rtDB, err := sql.Open("pgx", runtimeDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer rtDB.Close()
	if _, err := rtDB.ExecContext(ctx, `CREATE TABLE plug_postgres_g2.forbidden_ddl(x int)`); err == nil {
		t.Fatal("restricted runtime role unexpectedly succeeded at CREATE TABLE")
	}
}

func TestPostgresSelectionCASAndLeaseFencing(t *testing.T) {
	ctx := context.Background()
	dsn := freshDSN(t)
	s, err := Open(ctx, driver.Config{
		DSN:     dsn,
		Options: map[string]any{gedition.OptionFormatEdition: gedition.EditionG},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	meta, err := s.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	hex64 := "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	rec := gedition.SelectionRecord{
		SwitchID:       "pg-sw-1",
		State:          gedition.SelectionStatePrepared,
		OldTargetID:    "old-pg",
		NewTargetID:    "new-pg",
		OriginStoreID:  string(meta.StoreID),
		Head:           model.Natural64(1),
		PolicyDigest:   hex64,
		ManifestDigest: hex64,
		UpdatedAt:      time.Now().UTC(),
	}

	if err := s.PutSelectionPrepared(ctx, rec); err != nil {
		t.Fatalf("PutSelectionPrepared: %v", err)
	}
	// Duplicate prepared insert must fail with conflict.
	if err := s.PutSelectionPrepared(ctx, rec); !errors.Is(err, driver.ErrConflict) {
		t.Fatalf("expected ErrConflict on duplicate prepared, got %v", err)
	}
	// Lease MUST be refused while prepared.
	if l, err := s.Lease(ctx, "rt", driver.LeaseTTL); err == nil {
		_ = l.Release(ctx)
		t.Fatal("expected lease refusal in prepared state")
	} else if !errors.As(err, &driver.ErrFenced{}) {
		t.Fatalf("expected ErrFenced, got %v", err)
	}
	// Skipping directly prepared -> selected MUST be refused.
	skip := rec
	skip.State = gedition.SelectionStateSelected
	if err := s.AdvanceSelection(ctx, gedition.SelectionStatePrepared, skip); err == nil {
		t.Fatal("expected illegal prepared -> selected transition to fail")
	}

	// Valid CAS: prepared -> old_fenced.
	fenced := rec
	fenced.State = gedition.SelectionStateOldFenced
	if err := s.AdvanceSelection(ctx, gedition.SelectionStatePrepared, fenced); err != nil {
		t.Fatalf("AdvanceSelection prepared->old_fenced: %v", err)
	}
	// Lease MUST still be refused in old_fenced!
	if l, err := s.Lease(ctx, "rt", driver.LeaseTTL); err == nil {
		_ = l.Release(ctx)
		t.Fatal("expected lease refusal in old_fenced state")
	} else if !errors.As(err, &driver.ErrFenced{}) {
		t.Fatalf("expected ErrFenced, got %v", err)
	}

	// Valid CAS: old_fenced -> selected.
	selected := rec
	selected.State = gedition.SelectionStateSelected
	if err := s.AdvanceSelection(ctx, gedition.SelectionStateOldFenced, selected); err != nil {
		t.Fatalf("AdvanceSelection old_fenced->selected: %v", err)
	}
	got, found, err := s.ReadSelection(ctx)
	if err != nil || !found || !got.AllowsWritableLease() {
		t.Fatalf("unexpected ReadSelection got=%+v found=%t err=%v", got, found, err)
	}
	// Lease MUST now succeed!
	lease, err := s.Lease(ctx, "rt", driver.LeaseTTL)
	if err != nil {
		t.Fatalf("expected lease grant after selected, got %v", err)
	}
	_ = lease.Release(ctx)
}

func TestPostgresCopyPhysicalToFormatG(t *testing.T) {
	ctx := context.Background()
	srcDSN := freshDSN(t)
	dstDSN := freshDSN(t)

	src, err := Open(ctx, driver.Config{DSN: srcDSN})
	if err != nil {
		t.Fatal(err)
	}
	srcMeta, err := src.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	lease, err := src.Lease(ctx, "src-pg", driver.LeaseTTL)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := src.Write(ctx, lease)
	if err != nil {
		t.Fatal(err)
	}
	ref := model.RefByID("cfg/pgcopy", model.Natural64(0))
	if _, err := tx.Lock(ctx, []driver.LockRequest{{Key: driver.LockKey{Kind: driver.LockRecord, Ref: &ref}, Mode: driver.LockUpdate}}); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Head(ctx); err != nil {
		t.Fatal(err)
	}
	if err := tx.Put(ctx, driver.Record{Ref: ref, Kind: "config", Body: []byte(`{"copied":"pg"}`)}); err != nil {
		t.Fatal(err)
	}
	blobHash, err := tx.PutBlob(ctx, []byte("pg-blob"))
	if err != nil {
		t.Fatal(err)
	}
	reqHash := "2222222222222222222222222222222222222222222222222222222222222222"
	if _, err := tx.Commit(ctx, driver.ChangesetHeader{
		Branch:         model.Natural64(0),
		Incarnation:    srcMeta.Incarnation,
		Kind:           model.ChangesetWrite,
		Time:           time.Now().UTC(),
		Principal:      model.PrincipalRef{Kind: "user", ID: "user:bob"},
		IdempotencyKey: "pg-k1",
		Method:         "bead.create",
		RequestHash:    reqHash,
		Response:       model.Commit{Results: []model.OpResult{{Ref: ref, Revision: model.Natural64(1)}}, Warnings: []model.Warning{}},
		Changes:        []model.ChangeRecord{{Ref: ref, Op: model.OpCreate, FromRevision: model.Natural64(0)}},
		LockKeys:       []driver.LockKey{{Kind: driver.LockRecord, Ref: &ref}},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := src.SaveCheckpoint(ctx, lease, "ns/pg", 0, []byte(`{"gen":1}`)); err != nil {
		t.Fatal(err)
	}
	_ = lease.Release(ctx)
	_ = src.Close()

	report, err := CopyPhysicalToFormatG(ctx, srcDSN, dstDSN)
	if err != nil {
		t.Fatalf("CopyPhysicalToFormatG: %v", err)
	}
	if report.SourceSchemaVersion != 1 || report.TargetSchemaVersion != formatGSchemaVersion {
		t.Fatalf("unexpected schema versions src=%d dst=%d", report.SourceSchemaVersion, report.TargetSchemaVersion)
	}
	if len(report.Replays) != 1 || report.Replays[0].RequestHash != reqHash {
		t.Fatalf("expected 1 retained replay, got %+v", report.Replays)
	}

	dst, err := Open(ctx, driver.Config{DSN: dstDSN})
	if err != nil {
		t.Fatal(err)
	}
	defer dst.Close()
	if dst.Schema() != gedition.PostgresSchemaG {
		t.Fatalf("target schema = %q, want %q", dst.Schema(), gedition.PostgresSchemaG)
	}
	dstMeta, err := dst.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if dstMeta.StoreID != srcMeta.StoreID || dstMeta.Incarnation != srcMeta.Incarnation || dstMeta.Head.String() != "1" {
		t.Fatalf("unexpected target meta: %+v", dstMeta)
	}
	r, err := dst.Read(ctx, driver.View{Incarnation: dstMeta.Incarnation})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	rows, err := r.Get(ctx, []model.Ref{ref})
	if err != nil || len(rows) != 1 || !bytes.Equal(rows[0].Body, []byte(`{"copied":"pg"}`)) {
		t.Fatalf("unexpected target record: %+v err=%v", rows, err)
	}
	b, err := r.Blob(ctx, blobHash)
	if err != nil || string(b) != "pg-blob" {
		t.Fatalf("unexpected target blob: %q err=%v", b, err)
	}
	cp, err := dst.LoadCheckpoint(ctx, "ns/pg")
	if err != nil || cp.Generation != 1 || string(cp.Payload) != `{"gen":1}` {
		t.Fatalf("unexpected target checkpoint: %+v err=%v", cp, err)
	}
}
