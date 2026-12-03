package gswitch

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"

	"github.com/buildbetter-app/plugs/internal/core/gedition"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/buildbetter-app/plugs/internal/storage/postgres"
)

const pgTestImage = "postgres@sha256:2d2b8998d31037bf721cfdf764d76ba74171b4fab3431b7f72c27c56ddbdf9e3"

var pgTestDSN string

func pgDocker(args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "docker", append([]string{"--host=unix:///var/run/docker.sock"}, args...)...)
	for _, v := range os.Environ() {
		if !strings.HasPrefix(v, "DOCKER_HOST=") && !strings.HasPrefix(v, "DOCKER_CONTEXT=") && !strings.HasPrefix(v, "DOCKER_TLS=") && !strings.HasPrefix(v, "DOCKER_TLS_VERIFY=") && !strings.HasPrefix(v, "DOCKER_CERT_PATH=") {
			cmd.Env = append(cmd.Env, v)
		}
	}
	return cmd.CombinedOutput()
}

func pgRandomID() (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

func TestMain(m *testing.M) {
	code := func() int {
		id, err := pgRandomID()
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		name := "plug-gswitch-pg-test-" + id
		out, err := pgDocker("run", "-d", "--rm", "--label", "plug.test.run="+os.Getenv("PLUG_TEST_CONTAINER_LABEL"), "--name", name, "-e", "POSTGRES_HOST_AUTH_METHOD=trust", "-e", "POSTGRES_DB=plug_test", "-p", "127.0.0.1::5432", pgTestImage)
		if err != nil {
			fmt.Fprintf(os.Stderr, "real PostgreSQL start failed: %v %s\n", err, out)
			return 1
		}
		defer func() {
			if out, err := pgDocker("rm", "-f", "-v", name); err != nil {
				fmt.Fprintf(os.Stderr, "owned PostgreSQL cleanup failed: %v %s\n", err, out)
			}
		}()
		out, err = pgDocker("port", name, "5432/tcp")
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		addr := strings.TrimSpace(string(out))
		host, _, err := net.SplitHostPort(addr)
		if err != nil || host != "127.0.0.1" {
			fmt.Fprintln(os.Stderr, "test engine must bind loopback")
			return 1
		}
		pgTestDSN = "postgres://postgres@" + addr + "/plug_test?sslmode=disable"
		db, err := sql.Open("pgx", pgTestDSN)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		defer db.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		for {
			if err = db.PingContext(ctx); err == nil {
				break
			}
			if ctx.Err() != nil {
				fmt.Fprintln(os.Stderr, "test PostgreSQL never became ready")
				return 1
			}
			time.Sleep(30 * time.Millisecond)
		}
		return m.Run()
	}()
	os.Exit(code)
}

func pgFreshDSN(t *testing.T) string {
	t.Helper()
	admin, err := sql.Open("pgx", pgTestDSN)
	if err != nil {
		t.Fatal(err)
	}
	id, err := pgRandomID()
	if err != nil {
		_ = admin.Close()
		t.Fatal(err)
	}
	name := "plug_gswitch_pg_" + id
	if _, err := admin.ExecContext(context.Background(), `CREATE DATABASE "`+name+`"`); err != nil {
		_ = admin.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = admin.ExecContext(context.Background(), `DROP DATABASE IF EXISTS "`+name+`" WITH (FORCE)`)
		_ = admin.Close()
	})
	u, err := url.Parse(pgTestDSN)
	if err != nil {
		t.Fatal(err)
	}
	u.Path = "/" + name
	return u.String()
}

func pgDSNForRole(t *testing.T, baseDSN, role string) string {
	t.Helper()
	u, err := url.Parse(baseDSN)
	if err != nil {
		t.Fatal(err)
	}
	u.User = url.User(role)
	return u.String()
}

func pgCreateRole(t *testing.T, adminDSN, role string) {
	t.Helper()
	admin, err := sql.Open("pgx", adminDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	qRole := `"` + strings.ReplaceAll(role, `"`, `""`) + `"`
	if _, err := admin.ExecContext(context.Background(), `CREATE ROLE `+qRole+` LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE`); err != nil {
		t.Fatalf("create role %s: %v", role, err)
	}
	t.Cleanup(func() {
		db, err := sql.Open("pgx", pgTestDSN)
		if err != nil {
			return
		}
		defer db.Close()
		_, _ = db.ExecContext(context.Background(), `DROP ROLE IF EXISTS `+qRole)
	})
}

func TestPostgresGenesisWithRestrictedRuntimeRole(t *testing.T) {
	ctx := context.Background()
	adminDSN := pgFreshDSN(t)
	runtimeRole := "plug_g_gen_runtime"
	pgCreateRole(t, adminDSN, runtimeRole)

	if err := postgres.PrepareFormatGSchema(ctx, adminDSN, runtimeRole); err != nil {
		t.Fatalf("PrepareFormatGSchema: %v", err)
	}

	runtimeDSN := pgDSNForRole(t, adminDSN, runtimeRole)
	st, err := postgres.Open(ctx, driver.Config{
		DSN:     runtimeDSN,
		Options: map[string]any{gedition.OptionFormatEdition: gedition.EditionG},
	})
	if err != nil {
		t.Fatalf("open Format G via restricted runtime role: %v", err)
	}
	lease, err := st.Lease(ctx, "pg-genesis", driver.LeaseTTL)
	if err != nil {
		t.Fatalf("lease via restricted role: %v", err)
	}
	receipt, marker, err := Genesis(ctx, st, lease, GenesisRequest{
		Preset:     PresetBeads,
		RequestKey: "pg-gen-001",
		Time:       time.Now().UTC(),
	})
	_ = lease.Release(ctx)
	if err != nil {
		_ = st.Close()
		t.Fatalf("Postgres Genesis: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	// Old binary fails closed under restricted runtime role (cannot CREATE legacy plug_postgres).
	if old, err := postgres.OpenStrictPreG(ctx, driver.Config{DSN: runtimeDSN}); err == nil {
		_ = old.Close()
		t.Fatal("expected OpenStrictPreG to fail closed under restricted runtime role")
	}

	// Cold reopen via restricted role with empty options auto-detects plug_postgres_g2 and verifies cleanly.
	reopened, err := postgres.Open(ctx, driver.Config{DSN: runtimeDSN})
	if err != nil {
		t.Fatalf("cold reopen via restricted role: %v", err)
	}
	defer reopened.Close()
	rep, err := VerifySwitchTarget(ctx, reopened)
	if err != nil {
		t.Fatalf("VerifySwitchTarget Postgres genesis: %v", err)
	}
	if rep.Marker.EnvelopeDigest != marker.EnvelopeDigest || rep.Genesis.GenesisDigest != receipt.GenesisDigest {
		t.Fatalf("Postgres genesis cold verify mismatch")
	}
}

func TestPostgresStagedSwitchRestrictedRoleFencingReplayAndTamper(t *testing.T) {
	ctx := context.Background()
	srcDSN := pgFreshDSN(t)
	dstAdminDSN := pgFreshDSN(t)

	oldRole := "plug_g_switch_old_role"
	runtimeRole := "plug_g_switch_runtime_role"
	pgCreateRole(t, dstAdminDSN, oldRole)
	pgCreateRole(t, dstAdminDSN, runtimeRole)

	// Seed source pre-G PostgreSQL store with 1,040 live rows + 1 finalized receipt
	// so 1,001 changed + 40 unchanged = 1,041 entries split into 2 bounded sections.
	srcStore, err := postgres.Open(ctx, driver.Config{DSN: srcDSN})
	if err != nil {
		t.Fatalf("open source postgres: %v", err)
	}
	srcMeta0, err := srcStore.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	srcLease, err := srcStore.Lease(ctx, "pg-seed", driver.LeaseTTL)
	if err != nil {
		t.Fatal(err)
	}

	const totalSeed = 1040
	const batchSize = 200
	var receiptHeader driver.ChangesetHeader
	var receiptCommit model.Changeset
	for start := 0; start < totalSeed; start += batchSize {
		end := start + batchSize
		if end > totalSeed {
			end = totalSeed
		}
		tx, err := srcStore.Write(ctx, srcLease)
		if err != nil {
			t.Fatal(err)
		}
		locks := make([]driver.LockRequest, 0, end-start)
		lockKeys := make([]driver.LockKey, 0, end-start)
		changes := make([]model.ChangeRecord, 0, end-start)
		recs := make([]driver.Record, 0, end-start)
		for i := start; i < end; i++ {
			id := fmt.Sprintf("pgrec-%06d", i)
			ref := model.RefByID(id, model.Natural64(0))
			lk := driver.LockKey{Kind: driver.LockRecord, Ref: &ref}
			locks = append(locks, driver.LockRequest{Key: lk, Mode: driver.LockUpdate})
			lockKeys = append(lockKeys, lk)
			recs = append(recs, driver.Record{
				Ref:  ref,
				Kind: "item",
				Body: []byte(fmt.Sprintf(`{"id":%q,"type":"issue","fields":{"status":"open","title":"pg item %06d"}}`, id, i)),
			})
			changes = append(changes, model.ChangeRecord{Ref: ref, Op: model.OpCreate, FromRevision: model.Natural64(0)})
		}
		if _, err := tx.Lock(ctx, locks); err != nil {
			_ = tx.Close()
			t.Fatal(err)
		}
		if _, err := tx.Head(ctx); err != nil {
			_ = tx.Close()
			t.Fatal(err)
		}
		for _, rec := range recs {
			if err := tx.Put(ctx, rec); err != nil {
				_ = tx.Close()
				t.Fatal(err)
			}
		}
		h := driver.ChangesetHeader{
			Branch:      model.Natural64(0),
			Incarnation: srcMeta0.Incarnation,
			Kind:        model.ChangesetWrite,
			Time:        time.Now().UTC(),
			Principal:   model.PrincipalRef{Kind: "user", ID: "alice"},
			Changes:     changes,
			LockKeys:    lockKeys,
		}
		if end == totalSeed {
			h.Method = "bead.create"
			h.IdempotencyKey = "pg-idem-001"
			h.RequestHash = sha256Hex([]byte("pg-seed-request"))
		}
		c, err := tx.Commit(ctx, h)
		_ = tx.Close()
		if err != nil {
			t.Fatal(err)
		}
		receiptHeader = h
		receiptCommit = c
	}
	_ = srcLease.Release(ctx)
	srcMeta, err := srcStore.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := srcStore.Close(); err != nil {
		t.Fatal(err)
	}

	// Build 1,001 changed rows (1,000 rewrites + 1 create) + 10 unchanged rows.
	rewrites := make([]RowRewrite, 0, 1001)
	for i := 0; i < 1000; i++ {
		id := fmt.Sprintf("pgrec-%06d", i)
		rewrites = append(rewrites, RowRewrite{
			Ref:          model.RefByID(id, model.Natural64(0)),
			Kind:         "item",
			AfterBody:    []byte(fmt.Sprintf(`{"id":%q,"type":"issue","fields":{"status":"open","title":"pg migrated %06d"}}`, id, i)),
			TouchedPaths: []string{"fields.title"},
			EffectType:   "rewrite",
			Events:       []gedition.PrivateEventDescriptor{{DescriptorOrdinal: 0, Family: "switch", Version: 1, EventType: "record.rewritten", Payload: json.RawMessage(`{"engine":"pg"}`)}},
		})
	}
	rewrites = append(rewrites, RowRewrite{
		Ref:          model.RefByID("pgrec-created-at-g", model.Natural64(0)),
		Kind:         "item",
		AfterBody:    []byte(`{"id":"pgrec-created-at-g","type":"issue","fields":{"status":"open","title":"pg created at G"}}`),
		TouchedPaths: []string{"*"},
		EffectType:   "create",
	})

	runtimeDSN := pgDSNForRole(t, dstAdminDSN, runtimeRole)
	oldRoleDstDSN := pgDSNForRole(t, dstAdminDSN, oldRole)

	// Phase 1: PreparePostgresSwitch -> state=prepared.
	prep, err := PreparePostgresSwitch(ctx, PostgresSwitchRequest{
		SourceDSN:        srcDSN,
		TargetAdminDSN:   dstAdminDSN,
		TargetRuntimeDSN: runtimeDSN,
		RuntimeRole:      runtimeRole,
		OldRole:          oldRole,
		SwitchRequest: SwitchRequest{
			SwitchID:        "sw-pg-1001",
			AllowPreRSource: true,
			RowRewrites:     rewrites,
			MethodAliases:   map[string]string{"bead.create": "node.create"},
			Time:            time.Now().UTC(),
		},
	})
	if err != nil {
		t.Fatalf("PreparePostgresSwitch: %v", err)
	}
	if prep.ChangedRows != 1001 || prep.UnchangedRows != 40 || prep.SectionCount != 2 {
		t.Fatalf("unexpected prepared counts: changed=%d unchanged=%d sections=%d", prep.ChangedRows, prep.UnchangedRows, prep.SectionCount)
	}

	// Writable Lease MUST be refused during "prepared" via restricted runtime role!
	checkLeaseRefused := func(phase string) {
		t.Helper()
		st, err := postgres.Open(ctx, driver.Config{
			DSN:     runtimeDSN,
			Options: map[string]any{gedition.OptionFormatEdition: gedition.EditionG},
		})
		if err != nil {
			t.Fatalf("open runtime during %s: %v", phase, err)
		}
		defer st.Close()
		if l, err := st.Lease(ctx, "pg-early", driver.LeaseTTL); err == nil {
			_ = l.Release(ctx)
			t.Fatalf("expected ErrFenced during %s", phase)
		} else {
			var fenced driver.ErrFenced
			if !errors.As(err, &fenced) {
				t.Fatalf("expected ErrFenced during %s, got %v", phase, err)
			}
		}
	}
	checkLeaseRefused("prepared")

	// Phase 2: FenceOldPostgresSwitch -> denies CONNECT to oldRole & advances to old_fenced.
	if err := FenceOldPostgresSwitch(ctx, prep, nil); err != nil {
		t.Fatalf("FenceOldPostgresSwitch: %v", err)
	}
	if prep.Selection.State != gedition.SelectionStateOldFenced {
		t.Fatalf("state = %q, want old_fenced", prep.Selection.State)
	}
	checkLeaseRefused("old_fenced")

	// Verify old binary fails closed under BOTH oldRole (CONNECT denied) AND restricted runtimeRole (no CREATE/legacy schema)!
	if old, err := postgres.OpenStrictPreG(ctx, driver.Config{DSN: oldRoleDstDSN}); err == nil {
		_ = old.Close()
		t.Fatal("expected OpenStrictPreG to fail closed for fenced oldRole")
	}
	if old, err := postgres.OpenStrictPreG(ctx, driver.Config{DSN: runtimeDSN}); err == nil {
		_ = old.Close()
		t.Fatal("expected OpenStrictPreG to fail closed for restricted runtimeRole")
	}

	// Phase 3: SelectPostgresSwitch -> cold verifies via restricted runtimeRole & advances to selected.
	res, err := SelectPostgresSwitch(ctx, prep)
	if err != nil {
		t.Fatalf("SelectPostgresSwitch: %v", err)
	}
	if res.Selection.State != gedition.SelectionStateSelected || !res.Verify.VerifiedPreG || !res.Verify.VerifiedAtG {
		t.Fatalf("unexpected switch result: state=%q verify=%+v", res.Selection.State, res.Verify)
	}

	// Cold open via restricted DML-only runtimeRole (with empty Options -> auto-detects plug_postgres_g2!).
	rtStore, err := postgres.Open(ctx, driver.Config{DSN: runtimeDSN})
	if err != nil {
		t.Fatalf("cold open via restricted runtimeRole: %v", err)
	}
	defer rtStore.Close()
	if rtStore.Schema() != gedition.PostgresSchemaG {
		t.Fatalf("schema = %q, want %q", rtStore.Schema(), gedition.PostgresSchemaG)
	}

	metaG, err := rtStore.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// Verify pre-G, at-G, unchanged version preservation, and dual-key replay alias via restricted role!
	preRev := srcMeta.Head
	preR, err := rtStore.Read(ctx, driver.View{Incarnation: metaG.Incarnation, At: &preRev})
	if err != nil {
		t.Fatal(err)
	}
	preRows, err := preR.Get(ctx, []model.Ref{model.RefByID("pgrec-000000", model.Natural64(0))})
	_ = preR.Close()
	if err != nil || len(preRows) != 1 || !strings.Contains(string(preRows[0].Body), `"pg item 000000"`) {
		t.Fatalf("pre-G readback failed: %+v err=%v", preRows, err)
	}

	atGR, err := rtStore.Read(ctx, driver.View{Incarnation: metaG.Incarnation, At: &res.TargetRevision})
	if err != nil {
		t.Fatal(err)
	}
	hit, err := ResolveReplayAlias(ctx, atGR, ReplayLookupRequest{
		StoreID:      string(metaG.StoreID),
		Principal:    receiptHeader.Principal,
		Method:       "node.create",
		LegacyMethod: "bead.create",
		Key:          receiptHeader.IdempotencyKey,
		RequestHash:  receiptHeader.RequestHash,
		Now:          time.Now().UTC(),
	})
	_ = atGR.Close()
	if err != nil || hit == nil || hit.Source != "dual_key_alias" || hit.OriginRevision != receiptCommit.Revision {
		t.Fatalf("Postgres dual-key replay alias failed: hit=%+v err=%v", hit, err)
	}

	// Post-G write via restricted runtimeRole succeeds!
	rtLease, err := rtStore.Lease(ctx, "pg-post-g", driver.LeaseTTL)
	if err != nil {
		t.Fatalf("post-G lease via restricted role: %v", err)
	}
	tx, err := rtStore.Write(ctx, rtLease)
	if err != nil {
		t.Fatal(err)
	}
	ref0 := model.RefByID("pgrec-000000", model.Natural64(0))
	if _, err := tx.Lock(ctx, []driver.LockRequest{{Key: driver.LockKey{Kind: driver.LockRecord, Ref: &ref0}, Mode: driver.LockUpdate}}); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Head(ctx); err != nil {
		t.Fatal(err)
	}
	if err := tx.Put(ctx, driver.Record{
		Ref:  ref0,
		Kind: "item",
		Body: []byte(`{"id":"pgrec-000000","type":"issue","fields":{"status":"closed","title":"pg post-G update"}}`),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Commit(ctx, driver.ChangesetHeader{
		Branch:      model.Natural64(0),
		Incarnation: metaG.Incarnation,
		Kind:        model.ChangesetWrite,
		Time:        time.Now().UTC(),
		Principal:   model.PrincipalRef{Kind: "user", ID: "alice"},
		Changes:     []model.ChangeRecord{{Ref: ref0, Op: model.OpPatch, FromRevision: res.TargetRevision}},
		LockKeys:    []driver.LockKey{{Kind: driver.LockRecord, Ref: &ref0}},
	}); err != nil {
		_ = tx.Close()
		_ = rtLease.Release(ctx)
		t.Fatalf("post-G commit via restricted role: %v", err)
	}
	_ = tx.Close()
	_ = rtLease.Release(ctx)

	if _, err := VerifySwitchTarget(ctx, rtStore); err != nil {
		t.Fatalf("VerifySwitchTarget after Postgres G+1: %v", err)
	}

	// Tamper with a materialized section chunk in plug_postgres_g2 -> VerifySwitchTarget MUST fail closed!
	adminDB, err := sql.Open("pgx", dstAdminDSN)
	if err != nil {
		t.Fatal(err)
	}
	secRef := gedition.SectionRef(res.Manifest.Sections[0].SectionID())
	secKey, err := driver.EncodeLockKey(driver.LockKey{Kind: driver.LockRecord, Ref: &secRef})
	if err != nil {
		_ = adminDB.Close()
		t.Fatal(err)
	}
	resUpd, err := adminDB.ExecContext(ctx, `UPDATE plug_postgres_g2.records SET body = $2 WHERE key = $1`, secKey, []byte(`{"corrupt":true}`))
	if err != nil {
		_ = adminDB.Close()
		t.Fatal(err)
	}
	if n, _ := resUpd.RowsAffected(); n != 1 {
		_ = adminDB.Close()
		t.Fatalf("expected 1 tampered section row in records, got %d", n)
	}
	if _, err := adminDB.ExecContext(ctx, `UPDATE plug_postgres_g2.versions SET value = $2 WHERE key = $1`, secKey, []byte(`{"corrupt":true}`)); err != nil {
		_ = adminDB.Close()
		t.Fatal(err)
	}
	_ = adminDB.Close()

	if _, err := VerifySwitchTarget(ctx, rtStore); !errors.Is(err, ErrManifestInvalid) {
		t.Fatalf("expected ErrManifestInvalid on tampered Postgres section, got %v", err)
	}
}
