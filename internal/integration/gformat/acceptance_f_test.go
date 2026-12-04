package gformat_test

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/cli"
	"github.com/buildbetter-app/plugs/internal/core/authz"
	"github.com/buildbetter-app/plugs/internal/core/dumpformat"
	"github.com/buildbetter-app/plugs/internal/core/gedition"
	"github.com/buildbetter-app/plugs/internal/core/gswitch"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/ontology/edition2"
	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/internal/plugins/authnapikey"
	"github.com/buildbetter-app/plugs/internal/plugins/authzfixed"
	"github.com/buildbetter-app/plugs/internal/server/authzrpc"
	"github.com/buildbetter-app/plugs/internal/server/composition"
	"github.com/buildbetter-app/plugs/internal/server/transport/httpjson"
	"github.com/buildbetter-app/plugs/internal/storage/conformance"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/buildbetter-app/plugs/internal/storage/postgres"
	"github.com/buildbetter-app/plugs/internal/storage/sqlite"
)

func sqliteSchemaVersion(t *testing.T, dbPath string) int {
	t.Helper()
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("sql.Open sqlite %s: %v", dbPath, err)
	}
	defer db.Close()
	var ver int
	if err := db.QueryRow(`SELECT schema_version FROM meta WHERE singleton = 1`).Scan(&ver); err != nil {
		t.Fatalf("read sqlite meta.schema_version: %v", err)
	}
	return ver
}

type sqliteLeaseRow struct {
	present bool
	epoch   string
	token   string
	holder  string
	expires int64
}

func sqliteActiveLease(t *testing.T, dbPath string) sqliteLeaseRow {
	t.Helper()
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("sql.Open sqlite %s: %v", dbPath, err)
	}
	defer db.Close()
	var r sqliteLeaseRow
	err = db.QueryRow(`SELECT epoch, token, holder, expires FROM active_lease WHERE singleton = 1`).Scan(&r.epoch, &r.token, &r.holder, &r.expires)
	if errors.Is(err, sql.ErrNoRows) {
		return sqliteLeaseRow{}
	}
	if err != nil {
		t.Fatalf("read sqlite active_lease: %v", err)
	}
	r.present = true
	return r
}

func pgSchemaExists(t *testing.T, ctx context.Context, adminDSN, schema string) bool {
	t.Helper()
	db, err := sql.Open("pgx", adminDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var exists bool
	if err := db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM information_schema.schemata WHERE schema_name = $1)`, schema).Scan(&exists); err != nil {
		t.Fatalf("query information_schema.schemata: %v", err)
	}
	return exists
}

func pgSchemaHeadAndCount(t *testing.T, ctx context.Context, adminDSN, schema string) (head string, rows int) {
	t.Helper()
	db, err := sql.Open("pgx", adminDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.QueryRowContext(ctx, `SELECT head FROM `+schema+`.meta WHERE singleton`).Scan(&head); err != nil {
		t.Fatalf("read %s.meta: %v", schema, err)
	}
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+schema+`.records`).Scan(&rows); err != nil {
		t.Fatalf("count %s.records: %v", schema, err)
	}
	return head, rows
}

func copyFile(t *testing.T, src, dst string) {
	t.Helper()
	raw, err := os.ReadFile(src)
	if err != nil {
		t.Fatalf("read %s: %v", src, err)
	}
	if err := os.WriteFile(dst, raw, 0o600); err != nil {
		t.Fatalf("write %s: %v", dst, err)
	}
}

func TestAcceptanceF1_OfflineGenesisAndOpenLocalPreflight(t *testing.T) {
	minimalPath := repoPath(t, "engdocs/design/plug/spec/minimal-document.json")

	eachEngine(t, func(t *testing.T, eng engineKind) {
		ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
		defer cancel()

		// 1. cli.Init with --preset beads on empty target.
		presetDSN := newPreGTarget(t, eng, "f1-preset")
		receipt1, err := cli.Init(ctx, cli.InitConfig{
			Preset:     gswitch.PresetBeads,
			RequestKey: "f1-preset-req-" + string(eng),
			Storage:    cli.StorageConfig{Driver: string(eng), DSN: presetDSN},
		})
		if err != nil {
			t.Fatalf("cli.Init --preset beads on %s: %v", eng, err)
		}
		if receipt1.PredecessorR != gedition.GenesisPredecessorEmpty || receipt1.Preset != gswitch.PresetBeads {
			t.Fatalf("unexpected GenesisReceipt: %+v", receipt1)
		}

		// Verify physical schema version / Postgres schema isolation!
		var beforeRepeatSHA string
		var beforeRepeatHead string
		var beforeRepeatCount int
		if eng == engineSQLite {
			if ver := sqliteSchemaVersion(t, presetDSN); ver != 5 {
				t.Fatalf("SQLite genesis meta.schema_version = %d, want 5", ver)
			}
			beforeRepeatSHA = fileSHA256(t, presetDSN)
		} else {
			if !pgSchemaExists(t, ctx, presetDSN, gedition.PostgresSchemaG) {
				t.Fatalf("expected PostgreSQL schema %s to exist after cli.Init", gedition.PostgresSchemaG)
			}
			if pgSchemaExists(t, ctx, presetDSN, "plug_postgres") {
				t.Fatalf("expected legacy plug_postgres schema NOT to be created by Format-G cli.Init")
			}
			beforeRepeatHead, beforeRepeatCount = pgSchemaHeadAndCount(t, ctx, presetDSN, gedition.PostgresSchemaG)
		}

		// 2. Idempotent repeat with matching RequestKey returns exact GenesisReceipt with ZERO writes!
		receiptRepeat, err := cli.Init(ctx, cli.InitConfig{
			Preset:     gswitch.PresetBeads,
			RequestKey: "f1-preset-req-" + string(eng),
			Storage:    cli.StorageConfig{Driver: string(eng), DSN: presetDSN},
		})
		if err != nil {
			t.Fatalf("idempotent cli.Init repeat on %s: %v", eng, err)
		}
		if receiptRepeat.GenesisDigest != receipt1.GenesisDigest || receiptRepeat.FormatGMarkerDigest != receipt1.FormatGMarkerDigest {
			t.Fatalf("idempotent repeat receipt mismatch: got %+v want %+v", receiptRepeat, receipt1)
		}
		if eng == engineSQLite {
			if afterSHA := fileSHA256(t, presetDSN); afterSHA != beforeRepeatSHA {
				t.Fatalf("idempotent cli.Init repeat mutated SQLite file: before=%s after=%s", beforeRepeatSHA, afterSHA)
			}
		} else {
			h, c := pgSchemaHeadAndCount(t, ctx, presetDSN, gedition.PostgresSchemaG)
			if h != beforeRepeatHead || c != beforeRepeatCount {
				t.Fatalf("idempotent cli.Init repeat mutated Postgres store: before=(%s,%d) after=(%s,%d)", beforeRepeatHead, beforeRepeatCount, h, c)
			}
		}

		// 3. Populated target refusal (both mismatched repeat on genesis target AND populated pre-G target) with ZERO mutations!
		if _, err := cli.Init(ctx, cli.InitConfig{
			Preset:     gswitch.PresetBeads,
			RequestKey: "f1-different-request-key",
			Storage:    cli.StorageConfig{Driver: string(eng), DSN: presetDSN},
		}); err == nil {
			t.Fatalf("expected populated genesis target refusal on mismatched RequestKey")
		}
		if eng == engineSQLite {
			if afterSHA := fileSHA256(t, presetDSN); afterSHA != beforeRepeatSHA {
				t.Fatalf("refused cli.Init mutated SQLite genesis file")
			}
		} else {
			h, c := pgSchemaHeadAndCount(t, ctx, presetDSN, gedition.PostgresSchemaG)
			if h != beforeRepeatHead || c != beforeRepeatCount {
				t.Fatalf("refused cli.Init mutated Postgres genesis store")
			}
		}

		popDSN := newPreGTarget(t, eng, "f1-populated-pre")
		{
			st := openRawStore(t, ctx, eng, popDSN, false)
			ls, err := st.Lease(ctx, "pop-seed", driver.LeaseTTL)
			if err != nil {
				_ = st.Close()
				t.Fatal(err)
			}
			if _, err := conformance.Seed(ctx, st, ls, driver.ChangesetHeader{
				Time:      time.Now().UTC(),
				Principal: model.PrincipalRef{Kind: "anonymous", ID: "anonymous"},
			}, []conformance.FixtureChange{
				{Ref: model.RefByID("existing-1", "0"), Kind: "bead", Op: model.OpCreate, Body: []byte(`{"id":"existing-1","type":"issue","project":"local","fields":{"status":"todo","title":"Already Here"}}`)},
			}); err != nil {
				_ = ls.Release(ctx)
				_ = st.Close()
				t.Fatal(err)
			}
			_ = ls.Release(ctx)
			_ = st.Close()
		}
		var popBeforeSHA string
		var popBeforeHead string
		var popBeforeCount int
		if eng == engineSQLite {
			popBeforeSHA = fileSHA256(t, popDSN)
		} else {
			popBeforeHead, popBeforeCount = pgSchemaHeadAndCount(t, ctx, popDSN, "plug_postgres")
		}
		if _, err := cli.Init(ctx, cli.InitConfig{
			Preset:     gswitch.PresetBeads,
			RequestKey: "f1-refuse-populated",
			Storage:    cli.StorageConfig{Driver: string(eng), DSN: popDSN},
		}); err == nil {
			t.Fatalf("expected cli.Init to refuse populated pre-G store on %s", eng)
		}
		if eng == engineSQLite {
			if afterSHA := fileSHA256(t, popDSN); afterSHA != popBeforeSHA {
				t.Fatalf("refused cli.Init mutated populated pre-G SQLite file")
			}
		} else {
			h, c := pgSchemaHeadAndCount(t, ctx, popDSN, "plug_postgres")
			if h != popBeforeHead || c != popBeforeCount {
				t.Fatalf("refused cli.Init mutated populated pre-G Postgres store")
			}
		}

		// 4. cli.Init with --ontology-file PATH on empty target.
		fileDSN := newPreGTarget(t, eng, "f1-ontfile")
		fileReceipt, err := cli.Init(ctx, cli.InitConfig{
			OntologyFile: minimalPath,
			RequestKey:   "f1-ontfile-req-" + string(eng),
			Storage:      cli.StorageConfig{Driver: string(eng), DSN: fileDSN},
		})
		if err != nil {
			t.Fatalf("cli.Init --ontology-file on %s: %v", eng, err)
		}
		if fileReceipt.PredecessorR != gedition.GenesisPredecessorEmpty || fileReceipt.Preset != "" {
			t.Fatalf("unexpected ontology-file GenesisReceipt: %+v", fileReceipt)
		}
		if eng == engineSQLite {
			if ver := sqliteSchemaVersion(t, fileDSN); ver != 5 {
				t.Fatalf("SQLite ontology-file meta.schema_version = %d, want 5", ver)
			}
		} else if !pgSchemaExists(t, ctx, fileDSN, gedition.PostgresSchemaG) {
			t.Fatalf("Postgres ontology-file missing %s schema", gedition.PostgresSchemaG)
		}

		// 5. cli.OpenLocal preflight refusal on Format-G SQLite target BEFORE acquiring any writer lease!
		if eng == engineSQLite {
			leaseBefore := sqliteActiveLease(t, presetDSN)
			local, err := cli.OpenLocal(ctx, cli.LocalConfig{
				Project: "local",
				Agent:   "preflight-agent",
				Storage: cli.StorageConfig{Driver: "sqlite", DSN: presetDSN},
				Factory: func(ctx context.Context, cfg cli.StorageConfig) (driver.Store, func() error, error) {
					st, err := (sqlite.Driver{}).Open(ctx, driver.Config{DSN: cfg.DSN})
					if err != nil {
						return nil, nil, err
					}
					return st, st.Close, nil
				},
			})
			if err == nil {
				_ = local.Close()
				t.Fatal("expected cli.OpenLocal to refuse Format-G SQLite store")
			}
			var mErr *model.Error
			if !errors.As(err, &mErr) || mErr.Data.Code != model.CodeUnsupported || !strings.Contains(mErr.Data.Hint, "--server") {
				t.Fatalf("expected CodeUnsupported with --server hint from cli.OpenLocal, got %v", err)
			}
			leaseAfter := sqliteActiveLease(t, presetDSN)
			if leaseAfter != leaseBefore {
				t.Fatalf("cli.OpenLocal mutated active_lease before refusing Format-G store: before=%+v after=%+v", leaseBefore, leaseAfter)
			}
		}

		// 6. composition.Open serves the genesis store cleanly across cold reopen!
		srv1 := openComposedRuntime(t, ctx, eng, presetDSN, true, func(c *composition.Config) {
			c.OntologyPreset = gswitch.PresetBeads
		})
		assertStrictGWithoutI(t, ctx, srv1)
		if !srv1.rt.Edition().Genesis {
			t.Fatalf("expected Edition().Genesis == true")
		}
		nodeID := commitFirstID(t, srv1.mustCall(ctx, "bead.create", map[string]any{
			"type":   "issue",
			"fields": map[string]any{"title": "Genesis Cold Reopen Item"},
			"_meta":  map[string]any{"project": "local", "idempotencyKey": idempotencyKey("f1-gen-create")},
		}))
		srv1.Close()

		srv2 := openComposedRuntime(t, ctx, eng, presetDSN, true, func(c *composition.Config) {
			c.OntologyPreset = gswitch.PresetBeads
		})
		assertStrictGWithoutI(t, ctx, srv2)
		got := beadOf(t, srv2.mustCall(ctx, "bead.get", map[string]any{"id": map[string]any{"id": nodeID}}))
		if got["fields"].(map[string]any)["title"] != "Genesis Cold Reopen Item" {
			t.Fatalf("cold reopen lost genesis node: %+v", got)
		}
		srv2.Close()
	})
}

func commitBeadBatchWithSentinels(
	t *testing.T,
	ctx context.Context,
	store driver.Store,
	lease driver.ActiveLease,
	header driver.ChangesetHeader,
	recs []driver.Record,
) model.Changeset {
	t.Helper()
	tx, err := store.Write(ctx, lease)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Close()
	keys := make([]driver.LockKey, 0, len(recs)*2)
	sentinels := make([]driver.Sentinel, 0, len(recs))
	for _, rec := range recs {
		refCopy := rec.Ref
		keys = append(keys, driver.LockKey{Kind: driver.LockRecord, Ref: &refCopy})
		if rec.Kind == "bead" && rec.Ref.IsID() {
			sent, err := driver.NewBeadSentinel(rec.Ref.ID)
			if err != nil {
				t.Fatal(err)
			}
			keys = append(keys, driver.LockKey{Kind: driver.LockSentinel, Sentinel: sent})
			sentinels = append(sentinels, sent)
		}
	}
	keys = sortLockKeys(t, keys)
	reqs := make([]driver.LockRequest, len(keys))
	for i, k := range keys {
		reqs[i] = driver.LockRequest{Key: k, Mode: driver.LockUpdate}
	}
	if _, err := tx.Lock(ctx, reqs); err != nil {
		t.Fatalf("lock bead batch: %v", err)
	}
	if _, err := tx.Head(ctx); err != nil {
		t.Fatal(err)
	}
	for _, rec := range recs {
		if err := tx.Put(ctx, rec); err != nil {
			t.Fatal(err)
		}
	}
	if len(sentinels) > 0 {
		if err := tx.BumpSentinels(ctx, sentinels); err != nil {
			t.Fatalf("bump bead sentinels: %v", err)
		}
	}
	header.LockKeys = keys
	cs, err := tx.Commit(ctx, header)
	if err != nil {
		t.Fatalf("commit bead batch: %v", err)
	}
	return cs
}

func seedF2PreGWithReceipt(t *testing.T, ctx context.Context, eng engineKind, dsn string, principal model.PrincipalRef) (beadID string, rev1, rev2 model.Revision, reqHash, idemKey string) {
	t.Helper()
	store := openRawStore(t, ctx, eng, dsn, false)
	defer store.Close()
	lease, err := store.Lease(ctx, "f2-seed", driver.LeaseTTL)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Release(ctx)
	meta0, err := store.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}

	beadID = "f2-bead-001"
	ref := model.RefByID(beadID, model.Natural64(0))
	now := time.Date(2026, 11, 1, 10, 0, 0, 0, time.UTC)

	// Revision 1: create bead with finalized retained idempotency receipt.
	idemKey = idempotencyKey("f2-pre-g-receipt")
	reqHash = sha256Hex([]byte("f2-pre-g-create-request"))
	body1 := []byte(`{"id":"f2-bead-001","type":"issue","project":"local","fields":{"status":"todo","title":"Pre-G Original Title","description":"v1"}}`)
	cs1 := commitBeadBatchWithSentinels(t, ctx, store, lease, driver.ChangesetHeader{
		Branch:         model.Natural64(0),
		Incarnation:    meta0.Incarnation,
		Kind:           model.ChangesetWrite,
		Time:           now,
		Principal:      principal,
		Method:         "bead.create",
		IdempotencyKey: idemKey,
		RequestHash:    reqHash,
		Response:       model.Commit{Results: []model.OpResult{{Ref: ref, Revision: model.Natural64(1)}}, Warnings: []model.Warning{}},
		Changes:        []model.ChangeRecord{{Ref: ref, Op: model.OpCreate, FromRevision: model.Natural64(0)}},
	}, []driver.Record{{Ref: ref, Kind: "bead", Body: body1}})
	rev1 = cs1.Revision

	// Revision 2: update bead description so pre-G history has multiple revisions.
	body2 := []byte(`{"id":"f2-bead-001","type":"issue","project":"local","fields":{"status":"todo","title":"Pre-G Updated Title","description":"v2"}}`)
	cs2 := commitBeadBatchWithSentinels(t, ctx, store, lease, driver.ChangesetHeader{
		Branch:      model.Natural64(0),
		Incarnation: meta0.Incarnation,
		Kind:        model.ChangesetWrite,
		Time:        now.Add(time.Minute),
		Principal:   principal,
		Changes:     []model.ChangeRecord{{Ref: ref, Op: model.OpPatch, FromRevision: rev1, ChangedPaths: []string{"/fields/title", "/fields/description"}}},
	}, []driver.Record{{Ref: ref, Kind: "bead", Body: body2}})
	rev2 = cs2.Revision
	return beadID, rev1, rev2, reqHash, idemKey
}

func verifyHistoryReplayDumpRestoreAndTamper(
	t *testing.T,
	ctx context.Context,
	eng engineKind,
	targetDSN string,
	gRev model.Revision,
	beadID string,
	preRev1, preRev2 model.Revision,
	receiptPrincipal model.PrincipalRef,
	reqHash, idemKey string,
	swRes *gswitch.SwitchResult,
) {
	t.Helper()

	// 1. Cold reopen via stock composition.Open -> write post-G update (At > G) -> close -> cold reopen AGAIN!
	srv1 := openComposedRuntime(t, ctx, eng, targetDSN, true, nil)
	assertStrictGWithoutI(t, ctx, srv1)
	updRaw := srv1.mustCall(ctx, "bead.update", map[string]any{
		"id":     map[string]any{"id": beadID},
		"fields": map[string]any{"description": "v3-post-g"},
		"_meta":  map[string]any{"project": "local", "idempotencyKey": idempotencyKey("f2-post-g-upd-" + string(eng)), "return": "full"},
	})
	postGRev := commitRevision(t, updRaw)
	srv1.Close()

	srv2 := openComposedRuntime(t, ctx, eng, targetDSN, true, nil)
	defer srv2.Close()
	assertStrictGWithoutI(t, ctx, srv2)

	// 2. Verify pre-G (At < G), at-G (At == G), and post-G (At > G) history.get / history.diff / history.query / event.list!
	getAt := func(rev model.Revision) map[string]any {
		raw := srv2.mustCall(ctx, "history.get", map[string]any{
			"ref":  map[string]any{"id": beadID},
			"asOf": map[string]any{"revision": rev},
		})
		rec := decodeMap(t, raw)["body"].(map[string]any)
		return rec["fields"].(map[string]any)
	}
	if f := getAt(preRev1); f["title"] != "Pre-G Original Title" {
		t.Fatalf("At < G (rev1) history.get mismatch: %+v", f)
	}
	if f := getAt(preRev2); f["title"] != "Pre-G Updated Title" {
		t.Fatalf("At < G (rev2) history.get mismatch: %+v", f)
	}
	if f := getAt(gRev); f["title"] != "Pre-G Updated Title" || f["description"] != "v2" {
		t.Fatalf("At == G history.get mismatch: %+v", f)
	}
	if f := getAt(postGRev); f["description"] != "v3-post-g" {
		t.Fatalf("At > G history.get mismatch: %+v", f)
	}

	diffRes := decodeMap(t, srv2.mustCall(ctx, "history.diff", map[string]any{
		"ref":          map[string]any{"id": beadID},
		"fromRevision": preRev1,
		"toRevision":   postGRev,
	}))
	if paths, ok := diffRes["changedPaths"].([]any); !ok || len(paths) == 0 {
		t.Fatalf("history.diff across PreG->PostG returned no changedPaths: %+v", diffRes)
	}

	hqPre := decodeMap(t, srv2.mustCall(ctx, "history.query", map[string]any{
		"asOf":  map[string]any{"revision": preRev2},
		"_meta": map[string]any{"project": "local"},
	}))
	hqPost := decodeMap(t, srv2.mustCall(ctx, "history.query", map[string]any{
		"asOf":  map[string]any{"revision": postGRev},
		"_meta": map[string]any{"project": "local"},
	}))
	if len(hqPre["items"].([]any)) == 0 || len(hqPost["items"].([]any)) == 0 {
		t.Fatalf("history.query across G returned empty: pre=%+v post=%+v", hqPre, hqPost)
	}

	evPage := decodeMap(t, srv2.mustCall(ctx, "event.list", map[string]any{
		"filter": map[string]any{},
		"limit":  200,
	}))
	if len(evPage["events"].([]any)) < 3 {
		t.Fatalf("event.list across pre-G -> at-G -> post-G expected >= 3 events, got %+v", evPage)
	}

	// 3. Dual-key receipt replay across G: exact hit reauthorized under current caller,
	// refusal on mismatched request hash, refusal on unauthorized caller!
	meta, err := srv2.rt.Store.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := srv2.rt.Store.Read(ctx, driver.View{Incarnation: meta.Incarnation, At: &meta.Head})
	if err != nil {
		t.Fatal(err)
	}
	reauthCalled := false
	hit, err := gswitch.ResolveReplayAlias(ctx, reader, gswitch.ReplayLookupRequest{
		StoreID:      string(meta.StoreID),
		Principal:    receiptPrincipal,
		Method:       "node.create",
		LegacyMethod: "bead.create",
		Key:          idemKey,
		RequestHash:  reqHash,
		Now:          time.Now().UTC(),
		Authorize: func(context.Context) error {
			reauthCalled = true
			return nil
		},
	})
	if err != nil || hit == nil || !reauthCalled {
		_ = reader.Close()
		t.Fatalf("dual-key replay hit failed: hit=%+v reauth=%t err=%v", hit, reauthCalled, err)
	}
	// Mismatched requestHash MUST refuse!
	if _, err := gswitch.ResolveReplayAlias(ctx, reader, gswitch.ReplayLookupRequest{
		StoreID:      string(meta.StoreID),
		Principal:    receiptPrincipal,
		Method:       "node.create",
		LegacyMethod: "bead.create",
		Key:          idemKey,
		RequestHash:  sha256Hex([]byte("different-payload")),
		Now:          time.Now().UTC(),
	}); !errors.Is(err, gswitch.ErrReplayConflict) {
		_ = reader.Close()
		t.Fatalf("expected ErrReplayConflict on mismatched requestHash, got %v", err)
	}
	// Unauthorized caller MUST refuse!
	if _, err := gswitch.ResolveReplayAlias(ctx, reader, gswitch.ReplayLookupRequest{
		StoreID:      string(meta.StoreID),
		Principal:    receiptPrincipal,
		Method:       "node.create",
		LegacyMethod: "bead.create",
		Key:          idemKey,
		RequestHash:  reqHash,
		Now:          time.Now().UTC(),
		Authorize:    func(context.Context) error { return errors.New("denied-by-current-policy") },
	}); !errors.Is(err, gswitch.ErrReplayUnauthorized) {
		_ = reader.Close()
		t.Fatalf("expected ErrReplayUnauthorized on denied caller, got %v", err)
	}
	_ = reader.Close()

	// 4. admin.dump -> admin.restore full round-trip on BOTH engines, preserving
	// Format-G marker, manifest, sections, dual-key aliases, and cold reopen serving!
	archiveBytes, archive := dumpViaRPC(t, ctx, srv2, "head")
	srv2.Close()

	// 4a. Corrupt / missing / reordered G section rejection during admin.restore!
	tamperCases := []struct {
		name   string
		mutate func([][]byte) [][]byte
	}{
		{
			name: "corrupt_section_body",
			mutate: func(lines [][]byte) [][]byte {
				out := make([][]byte, len(lines))
				copy(out, lines)
				for i, line := range out {
					if bytes.Contains(line, []byte(gedition.SectionIDPrefix)) {
						var rec map[string]json.RawMessage
						if err := json.Unmarshal(line, &rec); err == nil {
							rec["body"] = json.RawMessage(`{"corrupt":true}`)
							out[i], _ = json.Marshal(rec)
							break
						}
					}
				}
				return out
			},
		},
		{
			name: "missing_section_record",
			mutate: func(lines [][]byte) [][]byte {
				out := make([][]byte, 0, len(lines))
				for _, line := range lines {
					if bytes.Contains(line, []byte(gedition.SectionIDPrefix)) {
						continue
					}
					out = append(out, line)
				}
				return out
			},
		},
		{
			name: "reordered_or_duplicated_manifest_sections",
			mutate: func(lines [][]byte) [][]byte {
				out := make([][]byte, len(lines))
				copy(out, lines)
				for i, line := range out {
					if bytes.Contains(line, []byte(`"`+gedition.ManifestID+`"`)) {
						var rec struct {
							Kind     string          `json:"kind"`
							Ref      model.Ref       `json:"ref"`
							Revision uint64          `json:"revision"`
							Body     json.RawMessage `json:"body"`
						}
						if err := json.Unmarshal(line, &rec); err == nil {
							mf, err := gedition.DecodeSwitchManifest(rec.Body)
							if err == nil && len(mf.Sections) > 0 {
								if len(mf.Sections) > 1 {
									mf.Sections[0], mf.Sections[1] = mf.Sections[1], mf.Sections[0]
								} else {
									// Duplicate single section descriptor with swapped bounds/order to trigger manifest mismatch.
									dup := mf.Sections[0]
									dup.FirstKey, dup.LastKey = dup.LastKey, dup.FirstKey
									mf.Sections = append(mf.Sections, dup)
								}
								rec.Body, _ = json.Marshal(mf)
								out[i], _ = json.Marshal(rec)
								break
							}
						}
					}
				}
				return out
			},
		},
	}
	for _, tc := range tamperCases {
		t.Run("restore_rejects_"+tc.name, func(t *testing.T) {
			tampered := tamperArchiveRecords(t, archiveBytes, tc.mutate)
			if _, err := dumpformat.Validate(bytes.NewReader(tampered)); err == nil {
				// If Validate didn't already reject, drive admin.restore on an empty Format-G target and require refusal + zero mutations!
				badTargetDSN := newPreGTarget(t, eng, "f2-bad-restore-"+tc.name)
				badSrv := openComposedRuntime(t, ctx, eng, badTargetDSN, true, nil)
				badArch, rErr := dumpformat.Read(bytes.NewReader(tampered))
				if rErr == nil {
					if restErr := restoreViaRPC(t, ctx, badSrv, tampered, badArch, "head"); restErr == nil {
						t.Fatalf("admin.restore unexpectedly accepted %s", tc.name)
					}
				}
				m, _ := badSrv.rt.Store.Meta(ctx)
				badSrv.Close()
				if !m.Head.IsZero() {
					t.Fatalf("%s mutated empty target head to %s", tc.name, m.Head)
				}
			}
		})
	}

	// 4b. Clean admin.restore onto brand-new Format-G target + cold reopen via stock composition.Open!
	restoredDSN := newPreGTarget(t, eng, "f2-restored-g")
	{
		// Open empty Format-G target for admin.restore RPC.
		dstSrv := openComposedRuntime(t, ctx, eng, restoredDSN, true, nil)
		if err := restoreViaRPC(t, ctx, dstSrv, archiveBytes, archive, "head"); err != nil {
			t.Fatalf("admin.restore Format-G archive on %s: %v", eng, err)
		}
		dstSrv.Close()
	}

	// Cold reopen restored Format-G target via stock composition.Open!
	coldRestored := openComposedRuntime(t, ctx, eng, restoredDSN, true, nil)
	assertStrictGWithoutI(t, ctx, coldRestored)
	if coldRestored.rt.Edition().EnvelopeDigest != swRes.Marker.EnvelopeDigest {
		t.Fatalf("restored EnvelopeDigest=%q != original %q", coldRestored.rt.Edition().EnvelopeDigest, swRes.Marker.EnvelopeDigest)
	}
	// Verify bead image, manifest/sections, and dual-key replay alias all survived restore!
	gotRestored := beadOf(t, coldRestored.mustCall(ctx, "bead.get", map[string]any{"id": map[string]any{"id": beadID}}))
	if gotRestored["fields"].(map[string]any)["description"] != "v3-post-g" {
		t.Fatalf("restored bead mismatch: %+v", gotRestored)
	}
	// Verify post-restore write works cleanly!
	postRestoreID := commitFirstID(t, coldRestored.mustCall(ctx, "bead.create", map[string]any{
		"type":   "issue",
		"fields": map[string]any{"title": "Created After Restore"},
		"_meta":  map[string]any{"project": "local", "idempotencyKey": idempotencyKey("f2-after-restore-" + string(eng))},
	}))
	if postRestoreID == "" {
		t.Fatal("expected non-empty ID after restore")
	}
	mR, err := coldRestored.rt.Store.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	rR, err := coldRestored.rt.Store.Read(ctx, driver.View{Incarnation: mR.Incarnation, At: &mR.Head})
	if err != nil {
		t.Fatal(err)
	}
	manifestR, _, _, err := gswitch.ReadMaterializedSections(ctx, rR)
	if err != nil || manifestR.SwitchID != swRes.SwitchID {
		_ = rR.Close()
		t.Fatalf("restored Format-G sections invalid: manifest=%+v err=%v", manifestR, err)
	}
	aliasHit, err := gswitch.ResolveReplayAlias(ctx, rR, gswitch.ReplayLookupRequest{
		StoreID:      string(mR.StoreID),
		Principal:    receiptPrincipal,
		Method:       "node.create",
		LegacyMethod: "bead.create",
		Key:          idemKey,
		RequestHash:  reqHash,
		Now:          time.Now().UTC(),
	})
	_ = rR.Close()
	if err != nil || aliasHit == nil || aliasHit.Source != "dual_key_alias" {
		t.Fatalf("restored dual-key replay alias failed: hit=%+v err=%v", aliasHit, err)
	}
	coldRestored.Close()
}

func TestAcceptanceF2_AnonymousAndAuthenticatedSQLiteSwitch(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()

	// Part A: Anonymous SQLite phased switch (prepared -> old_fenced -> selected),
	// isolated .plug-locks, schema_version=5, OpenStrictPreG identical SHA-256,
	// VerifySwitchTarget corrupt/missing/reordered rejection, cold reopen, history, replay, dump/restore!
	t.Run("anonymous_sqlite", func(t *testing.T) {
		dir := t.TempDir()
		srcPath := filepath.Join(dir, "pre.db")
		targetPath := filepath.Join(dir, "private", "target-g.db")
		principal := model.PrincipalRef{Kind: "user", ID: "user:alice"}

		beadID, rev1, rev2, reqHash, idemKey := seedF2PreGWithReceipt(t, ctx, engineSQLite, srcPath, principal)

		// Phase 1: PrepareSQLiteSwitch -> SelectionStatePrepared, writable lease MUST be refused!
		prep, err := gswitch.PrepareSQLiteSwitch(ctx, gswitch.SQLiteSwitchRequest{
			SourcePath: srcPath,
			TargetPath: targetPath,
			SwitchRequest: gswitch.SwitchRequest{
				SwitchID:        "f2-anon-sqlite",
				AllowPreRSource: true,
				MethodAliases:   map[string]string{"bead.create": "node.create"},
				Time:            time.Now().UTC(),
			},
		})
		if err != nil {
			t.Fatalf("PrepareSQLiteSwitch: %v", err)
		}
		if prep.Selection.State != gedition.SelectionStatePrepared {
			t.Fatalf("expected prepared state, got %q", prep.Selection.State)
		}
		// Private .plug-locks isolated from source AND writable lease refused during prepared!
		{
			st, err := (sqlite.Driver{}).Open(ctx, driver.Config{DSN: targetPath, Options: composition.FormatGOptions()})
			if err != nil {
				t.Fatal(err)
			}
			if sqStore, ok := st.(*sqlite.Store); ok {
				if sqStore.LockDir() == srcPath+".plug-locks" {
					_ = st.Close()
					t.Fatalf("target SQLite reused source lock dir %s", sqStore.LockDir())
				}
				if _, err := os.Stat(sqStore.LockDir()); err != nil {
					_ = st.Close()
					t.Fatalf("expected private lock root dir at %s: %v", sqStore.LockDir(), err)
				}
			}
			if ls, err := st.Lease(ctx, "early", driver.LeaseTTL); err == nil {
				_ = ls.Release(ctx)
				_ = st.Close()
				t.Fatal("expected ErrFenced on target SQLite during prepared state")
			}
			_ = st.Close()
		}

		// Phase 2: FenceOldSQLiteSwitch -> SelectionStateOldFenced!
		if err := gswitch.FenceOldSQLiteSwitch(ctx, prep, nil); err != nil {
			t.Fatalf("FenceOldSQLiteSwitch: %v", err)
		}
		if prep.Selection.State != gedition.SelectionStateOldFenced {
			t.Fatalf("expected old_fenced state, got %q", prep.Selection.State)
		}

		// Phase 3: SelectSQLiteSwitch -> SelectionStateSelected + cold verification!
		swRes, err := gswitch.SelectSQLiteSwitch(ctx, prep)
		if err != nil {
			t.Fatalf("SelectSQLiteSwitch: %v", err)
		}
		if swRes.Selection.State != gedition.SelectionStateSelected || !swRes.Verify.VerifiedPreG || !swRes.Verify.VerifiedAtG {
			t.Fatalf("unexpected SelectSQLiteSwitch result: %+v", swRes)
		}
		if ver := sqliteSchemaVersion(t, targetPath); ver != 5 {
			t.Fatalf("switched SQLite schema_version = %d, want 5", ver)
		}

		// Old-binary denial proof: sqlite.OpenStrictPreG fails closed with IDENTICAL file SHA-256!
		shaBefore := fileSHA256(t, targetPath)
		if old, err := sqlite.OpenStrictPreG(ctx, driver.Config{DSN: targetPath}); err == nil {
			_ = old.Close()
			t.Fatal("expected sqlite.OpenStrictPreG to fail closed on schema_version=5 Format-G DB")
		}
		if shaAfter := fileSHA256(t, targetPath); shaAfter != shaBefore {
			t.Fatalf("sqlite.OpenStrictPreG mutated Format-G DB: before=%s after=%s", shaBefore, shaAfter)
		}

		// Direct gswitch.VerifySwitchTarget tamper checks (corrupt, missing, reordered sections) on cloned DB copies!
		secRef := gedition.SectionRef(swRes.Manifest.Sections[0].SectionID())
		secKey, err := driver.EncodeLockKey(driver.LockKey{Kind: driver.LockRecord, Ref: &secRef})
		if err != nil {
			t.Fatal(err)
		}
		mfRef := gedition.ManifestRef()
		mfKey, err := driver.EncodeLockKey(driver.LockKey{Kind: driver.LockRecord, Ref: &mfRef})
		if err != nil {
			t.Fatal(err)
		}
		runSQLiteVerifyTamper := func(name string, tamper func(db *sql.DB)) {
			t.Helper()
			cloneDir := t.TempDir()
			clonePath := filepath.Join(cloneDir, name+".db")
			copyFile(t, targetPath, clonePath)
			copyFile(t, swRes.SelectionPath, sqlite.SelectionFilePath(clonePath))
			db, err := sql.Open("sqlite", clonePath)
			if err != nil {
				t.Fatal(err)
			}
			tamper(db)
			_ = db.Close()
			st, err := (sqlite.Driver{}).Open(ctx, driver.Config{DSN: clonePath, Options: composition.FormatGOptions()})
			if err != nil {
				t.Fatal(err)
			}
			defer st.Close()
			if _, err := gswitch.VerifySwitchTarget(ctx, st); err == nil {
				t.Fatalf("VerifySwitchTarget unexpectedly passed on %s", name)
			}
		}
		runSQLiteVerifyTamper("corrupt_section", func(db *sql.DB) {
			var blob []byte
			if err := db.QueryRow(`SELECT data FROM records WHERE key = ?`, secKey).Scan(&blob); err != nil {
				t.Fatal(err)
			}
			var rec driver.Record
			if err := json.Unmarshal(blob, &rec); err != nil {
				t.Fatal(err)
			}
			rec.Body = []byte(`{"corrupt":true}`)
			updated, _ := json.Marshal(rec)
			if _, err := db.Exec(`UPDATE records SET data = ? WHERE key = ?`, updated, secKey); err != nil {
				t.Fatal(err)
			}
			var verBlob []byte
			if err := db.QueryRow(`SELECT data FROM versions WHERE key = ? ORDER BY rev DESC LIMIT 1`, secKey).Scan(&verBlob); err == nil {
				var ver driver.Version
				if json.Unmarshal(verBlob, &ver) == nil {
					ver.Body = rec.Body
					if verUpdated, err := json.Marshal(ver); err == nil {
						_, _ = db.Exec(`UPDATE versions SET data = ? WHERE key = ?`, verUpdated, secKey)
					}
				}
			}
		})
		runSQLiteVerifyTamper("missing_section", func(db *sql.DB) {
			if _, err := db.Exec(`DELETE FROM records WHERE key = ?`, secKey); err != nil {
				t.Fatal(err)
			}
			if _, err := db.Exec(`DELETE FROM versions WHERE key = ?`, secKey); err != nil {
				t.Fatal(err)
			}
		})
		runSQLiteVerifyTamper("reordered_manifest", func(db *sql.DB) {
			var blob []byte
			if err := db.QueryRow(`SELECT data FROM records WHERE key = ?`, mfKey).Scan(&blob); err != nil {
				t.Fatal(err)
			}
			var rec driver.Record
			if err := json.Unmarshal(blob, &rec); err != nil {
				t.Fatal(err)
			}
			mf, err := gedition.DecodeSwitchManifest(rec.Body)
			if err != nil {
				t.Fatal(err)
			}
			dup := mf.Sections[0]
			dup.FirstKey, dup.LastKey = dup.LastKey, dup.FirstKey
			mf.Sections = append(mf.Sections, dup)
			rec.Body, _ = json.Marshal(mf)
			updated, _ := json.Marshal(rec)
			if _, err := db.Exec(`UPDATE records SET data = ? WHERE key = ?`, updated, mfKey); err != nil {
				t.Fatal(err)
			}
			var verBlob []byte
			if err := db.QueryRow(`SELECT data FROM versions WHERE key = ? ORDER BY rev DESC LIMIT 1`, mfKey).Scan(&verBlob); err == nil {
				var ver driver.Version
				if json.Unmarshal(verBlob, &ver) == nil {
					ver.Body = rec.Body
					if verUpdated, err := json.Marshal(ver); err == nil {
						_, _ = db.Exec(`UPDATE versions SET data = ? WHERE key = ?`, verUpdated, mfKey)
					}
				}
			}
		})

		verifyHistoryReplayDumpRestoreAndTamper(t, ctx, engineSQLite, targetPath, swRes.TargetRevision, beadID, rev1, rev2, principal, reqHash, idemKey, swRes)
	})

	// Part B: Authenticated SQLite Switch preserving configured authorizer, policy, disclosure, and old replays!
	t.Run("authenticated_sqlite", func(t *testing.T) {
		dir := t.TempDir()
		srcPath := filepath.Join(dir, "auth-pre.db")
		targetPath := filepath.Join(dir, "auth-g.db")
		authProject := "f2-auth-proj"
		policyRef := model.RefByID("lifecycle-policy/f2-auth", model.Natural64(0))
		alice := model.PrincipalRef{Kind: "user", ID: "user:alice"}
		outsider := model.PrincipalRef{Kind: "user", ID: "user:outsider"}

		// Seed pre-G SQLite store with ontology + lifecycle_policy + an alice bead + finalized alice receipt.
		var reqHash, idemKey string
		var authNS authz.Namespace
		beadID := "f2-auth-bead"
		{
			st := openRawStore(t, ctx, engineSQLite, srcPath, false)
			ls, err := st.Lease(ctx, "seed-auth-f2", driver.LeaseTTL)
			if err != nil {
				_ = st.Close()
				t.Fatal(err)
			}
			meta0, _ := st.Meta(ctx)
			authNS = authz.Namespace{StoreID: string(meta0.StoreID), Incarnation: meta0.Incarnation, InstallationID: "f2-fixed", Authority: model.RefByID("authority", model.Natural64(0))}
			defBody, _ := service.MarshalOntologySource(service.OntologySource{Base: ontology.DefaultDocument()})
			policyBody, err := json.Marshal(authzrpc.LifecyclePolicy{
				Namespace: authNS,
				Grants: []authzrpc.LifecycleGrant{
					{Principal: alice, Project: model.RefByID(authProject, model.Natural64(0)), Type: "issue", FromStatus: "todo", ToStatus: "done", Actions: []authz.Action{authz.Modify, authz.Transition}, Effect: authz.Allow},
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := conformance.Seed(ctx, st, ls, driver.ChangesetHeader{
				Time:      time.Now().UTC(),
				Principal: model.PrincipalRef{Kind: "system", ID: "system:f2-auth"},
			}, []conformance.FixtureChange{
				{Ref: model.RefByID("ontology", model.Natural64(0)), Kind: "ontology", Op: model.OpCreate, Body: defBody},
				{Ref: policyRef, Kind: "lifecycle_policy", Op: model.OpCreate, Body: policyBody},
			}); err != nil {
				_ = ls.Release(ctx)
				_ = st.Close()
				t.Fatal(err)
			}
			ref := model.RefByID(beadID, model.Natural64(0))
			idemKey = idempotencyKey("f2-auth-alice-replay")
			reqHash = sha256Hex([]byte("f2-auth-alice-create"))
			commitBeadBatchWithSentinels(t, ctx, st, ls, driver.ChangesetHeader{
				Branch:         model.Natural64(0),
				Incarnation:    meta0.Incarnation,
				Kind:           model.ChangesetWrite,
				Time:           time.Now().UTC(),
				Principal:      alice,
				Method:         "bead.create",
				IdempotencyKey: idemKey,
				RequestHash:    reqHash,
				Response:       model.Commit{Results: []model.OpResult{{Ref: ref, Revision: model.Natural64(2)}}, Warnings: []model.Warning{}},
				Changes:        []model.ChangeRecord{{Ref: ref, Op: model.OpCreate, FromRevision: model.Natural64(0)}},
			}, []driver.Record{{
				Ref:  ref,
				Kind: "bead",
				Body: []byte(`{"id":"f2-auth-bead","type":"issue","project":"` + authProject + `","fields":{"status":"todo","title":"Alice Private Issue"}}`),
			}})
			_ = ls.Release(ctx)
			_ = st.Close()
		}

		swRes, err := gswitch.SwitchSQLiteRToG(ctx, gswitch.SQLiteSwitchRequest{
			SourcePath: srcPath,
			TargetPath: targetPath,
			SwitchRequest: gswitch.SwitchRequest{
				SwitchID:        "f2-auth-sqlite",
				AllowPreRSource: true,
				MethodAliases:   map[string]string{"bead.create": "node.create"},
				Time:            time.Now().UTC(),
			},
		})
		if err != nil {
			t.Fatalf("SwitchSQLiteRToG authenticated: %v", err)
		}

		// Cold open switched authenticated SQLite store under authzrpc + authzfixed!
		openAuthHost := func() (driver.Store, driver.ActiveLease, *httptest.Server, *authnapikey.Provider, *authzrpc.Composition) {
			st := openRawStore(t, ctx, engineSQLite, targetPath, true)
			ls, err := st.Lease(ctx, "f2-auth-host", driver.LeaseTTL)
			if err != nil {
				_ = st.Close()
				t.Fatal(err)
			}
			envG, err := edition2.CompileSealedEnvelopeG(swRes.Marker.EnvelopeJSON)
			if err != nil {
				t.Fatal(err)
			}
			snapG, _ := ontology.CompileEdition2G(envG)
			facts, err := authzrpc.NewMutableFacts(authzfixed.Facts{
				Namespace: authNS,
				Projects:  []authzfixed.Project{{Ref: model.RefByID(authProject, model.Natural64(0)), Name: authProject, InstallationID: "f2-fixed", Active: true}},
				Grants:    []authz.Grant{{Subject: authz.SubjectRef{Kind: "user", ID: alice.ID}, Scope: authz.Scope{Kind: authz.ProjectScope, Ref: model.RefByID(authProject, model.Natural64(0))}, Role: "involved"}},
			})
			if err != nil {
				t.Fatal(err)
			}
			keys := authnapikey.New(authnapikey.Config{AuthorizationInstalled: func() bool { return true }})
			app, err := authzrpc.New(ctx, authzrpc.Config{
				Store:           st,
				Lease:           ls,
				Provider:        keys,
				Facts:           facts,
				Namespace:       authNS,
				DefaultProject:  authProject,
				Hierarchy:       true,
				Ontology:        service.NewOntology(snapG.Effective),
				LifecyclePolicy: &authzrpc.LifecyclePolicyConfig{Ref: policyRef},
			})
			if err != nil {
				t.Fatalf("authzrpc.New: %v", err)
			}
			return st, ls, httptest.NewServer(app.Handler), keys, app
		}

		st, ls, api, keys, _ := openAuthHost()
		callAuth := func(by model.PrincipalRef, method string, params map[string]any) rpcEnvelope {
			issued, err := keys.Issue(by, time.Now().Add(time.Hour))
			if err != nil {
				t.Fatal(err)
			}
			raw, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
			req, _ := http.NewRequestWithContext(ctx, http.MethodPost, api.URL+httpjson.Path, bytes.NewReader(raw))
			req.Header.Set("Plug-RPC", "1")
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Authorization", "Bearer "+issued.Token)
			resp, err := api.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			b, _ := io.ReadAll(resp.Body)
			var env rpcEnvelope
			if err := json.Unmarshal(b, &env); err != nil {
				t.Fatalf("decode auth response for %s (status %d): %v body=%s", method, resp.StatusCode, err, b)
			}
			return env
		}

		// Alice reads her pre-G bead; non-disclosing fixed policy denies agent reads and ungranted writes/closes!
		if env := callAuth(alice, "bead.get", map[string]any{"id": map[string]any{"id": beadID}}); env.Error != nil {
			t.Fatalf("alice bead.get failed: %+v", env.Error)
		}
		outsiderAgent := model.PrincipalRef{
			Kind:    "agent",
			ID:      "agent:outsider-worker",
			Sponsor: &outsider,
			Caveats: map[string]any{"actions": []string{"modify"}, "projects": []model.Ref{model.RefByID(authProject, model.Natural64(0))}},
		}
		aliceAgent := model.PrincipalRef{
			Kind:    "agent",
			ID:      "agent:alice-worker",
			Sponsor: &alice,
			Caveats: map[string]any{"actions": []string{"modify"}, "projects": []model.Ref{model.RefByID(authProject, model.Natural64(0))}},
		}
		// Fixed policy F denies bead.get to agents without disclosing bead contents.
		if env := callAuth(outsiderAgent, "bead.get", map[string]any{"id": map[string]any{"id": beadID}}); env.Error == nil || (env.Error.Data.Code != "forbidden" && env.Error.Data.Code != "not_found") {
			t.Fatalf("outsiderAgent must not disclose alice bead, got %+v", env)
		}
		// Outsider-sponsored agent cannot modify project bead (sponsor lacks involved grant).
		if env := callAuth(outsiderAgent, "bead.update", map[string]any{
			"id":     map[string]any{"id": beadID},
			"fields": map[string]any{"description": "unauthorized"},
			"_meta":  map[string]any{"project": authProject, "idempotencyKey": idempotencyKey("f2-auth-outsider-upd")},
		}); env.Error == nil || env.Error.Data.Code != "forbidden" {
			t.Fatalf("outsiderAgent bead.update must be forbidden, got %+v", env)
		}
		// Outsider user cannot close via alice's preserved lifecycle_policy.
		if env := callAuth(outsider, "bead.close", map[string]any{
			"id":    map[string]any{"id": beadID},
			"_meta": map[string]any{"project": authProject, "idempotencyKey": idempotencyKey("f2-auth-outsider-close")},
		}); env.Error == nil || env.Error.Data.Code != "forbidden" {
			t.Fatalf("outsider user bead.close must be forbidden, got %+v", env)
		}
		// Alice-sponsored agent CAN update, and Alice CAN close via preserved lifecycle_policy (with omitted targetStatus).
		if env := callAuth(aliceAgent, "bead.update", map[string]any{
			"id":     map[string]any{"id": beadID},
			"fields": map[string]any{"description": "authorized-update-after-g"},
			"_meta":  map[string]any{"project": authProject, "idempotencyKey": idempotencyKey("f2-auth-alice-upd")},
		}); env.Error != nil {
			t.Fatalf("aliceAgent bead.update failed: %+v", env.Error)
		}
		if env := callAuth(alice, "bead.close", map[string]any{
			"id":           map[string]any{"id": beadID},
			"targetStatus": "done",
			"_meta":        map[string]any{"project": authProject, "idempotencyKey": idempotencyKey("f2-auth-alice-close-eq")},
		}); env.Error == nil || env.Error.Data.Code != "forbidden" {
			t.Fatalf("alice explicit targetStatus bead.close must be forbidden under fixed policy F, got %+v", env)
		}
		if env := callAuth(alice, "bead.close", map[string]any{
			"id":    map[string]any{"id": beadID},
			"_meta": map[string]any{"project": authProject, "idempotencyKey": idempotencyKey("f2-auth-alice-close-ok")},
		}); env.Error != nil {
			t.Fatalf("alice bead.close failed: %+v", env.Error)
		}
		// Retained pre-G replay alias reauthorizes under Alice and fails closed for outsider!
		m, _ := st.Meta(ctx)
		r, _ := st.Read(ctx, driver.View{Incarnation: m.Incarnation, At: &m.Head})
		if hit, err := gswitch.ResolveReplayAlias(ctx, r, gswitch.ReplayLookupRequest{
			StoreID: string(m.StoreID), Principal: alice, Method: "node.create", LegacyMethod: "bead.create",
			Key: idemKey, RequestHash: reqHash, Now: time.Now().UTC(),
			Authorize: func(context.Context) error { return nil },
		}); err != nil || hit == nil {
			_ = r.Close()
			t.Fatalf("alice retained replay failed: hit=%+v err=%v", hit, err)
		}
		if hit, err := gswitch.ResolveReplayAlias(ctx, r, gswitch.ReplayLookupRequest{
			StoreID: string(m.StoreID), Principal: outsider, Method: "node.create", LegacyMethod: "bead.create",
			Key: idemKey, RequestHash: reqHash, Now: time.Now().UTC(),
		}); err != nil || hit != nil {
			_ = r.Close()
			t.Fatalf("outsider must not hit alice replay alias: hit=%+v err=%v", hit, err)
		}
		_ = r.Close()
		api.Close()
		_ = ls.Release(ctx)
		_ = st.Close()
	})
}

func TestAcceptanceF2_Postgres17SwitchFencingColdReopenAndRecovery(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
	defer cancel()

	srcDSN := pgFreshDSN(t)
	dstAdminDSN := pgFreshDSN(t)
	oldRole := "f2_pg_old_" + randomHex(4)
	runtimeRole := "f2_pg_rt_" + randomHex(4)
	pgCreateRole(t, dstAdminDSN, oldRole)
	pgCreateRole(t, dstAdminDSN, runtimeRole)
	pgGrantLegacyRole(t, dstAdminDSN, oldRole)

	principal := model.PrincipalRef{Kind: "user", ID: "user:pg-alice"}
	beadID, rev1, rev2, reqHash, idemKey := seedF2PreGWithReceipt(t, ctx, enginePostgres, srcDSN, principal)

	runtimeDSN := pgDSNForRole(t, dstAdminDSN, runtimeRole)
	oldRoleDstDSN := pgDSNForRole(t, dstAdminDSN, oldRole)

	// Phase 1: PreparePostgresSwitch -> plug_postgres_g2 + restricted DML-only runtimeRole + installation_selection=prepared!
	prep, err := gswitch.PreparePostgresSwitch(ctx, gswitch.PostgresSwitchRequest{
		SourceDSN:        srcDSN,
		TargetAdminDSN:   dstAdminDSN,
		TargetRuntimeDSN: runtimeDSN,
		RuntimeRole:      runtimeRole,
		OldRole:          oldRole,
		SwitchRequest: gswitch.SwitchRequest{
			SwitchID:        "f2-pg-phased",
			AllowPreRSource: true,
			MethodAliases:   map[string]string{"bead.create": "node.create"},
			Time:            time.Now().UTC(),
		},
	})
	if err != nil {
		t.Fatalf("PreparePostgresSwitch: %v", err)
	}
	if prep.Selection.State != gedition.SelectionStatePrepared {
		t.Fatalf("expected prepared state, got %q", prep.Selection.State)
	}
	// Verify runtimeRole has ZERO CREATE privilege on plug_postgres_g2 and ZERO access to plug_postgres!
	{
		rtDB, err := sql.Open("pgx", runtimeDSN)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := rtDB.ExecContext(ctx, `CREATE TABLE plug_postgres_g2.forbidden_ddl(id int)`); err == nil {
			_ = rtDB.Close()
			t.Fatal("restricted runtimeRole unexpectedly had CREATE privilege on plug_postgres_g2")
		}
		if _, err := rtDB.ExecContext(ctx, `CREATE SCHEMA IF NOT EXISTS plug_postgres`); err == nil {
			_ = rtDB.Close()
			t.Fatal("restricted runtimeRole unexpectedly had CREATE privilege for legacy plug_postgres")
		}
		_ = rtDB.Close()
	}

	// Phase 2: FenceOldPostgresSwitch -> revokes CONNECT from oldRole & CAS updates installation_selection -> old_fenced!
	if err := gswitch.FenceOldPostgresSwitch(ctx, prep, nil); err != nil {
		t.Fatalf("FenceOldPostgresSwitch: %v", err)
	}
	if prep.Selection.State != gedition.SelectionStateOldFenced {
		t.Fatalf("expected old_fenced state, got %q", prep.Selection.State)
	}

	// Phase 3: SelectPostgresSwitch -> cold verifies via restricted runtimeRole & CAS updates installation_selection -> selected!
	swRes, err := gswitch.SelectPostgresSwitch(ctx, prep)
	if err != nil {
		t.Fatalf("SelectPostgresSwitch: %v", err)
	}
	if swRes.Selection.State != gedition.SelectionStateSelected || !swRes.Verify.VerifiedPreG || !swRes.Verify.VerifiedAtG {
		t.Fatalf("unexpected SelectPostgresSwitch result: %+v", swRes)
	}

	// Old-binary denial proof: postgres.OpenStrictPreG fails closed for BOTH fenced oldRole AND restricted runtimeRole with ZERO mutations!
	headBefore, rowsBefore := pgSchemaHeadAndCount(t, ctx, dstAdminDSN, gedition.PostgresSchemaG)
	if old, err := postgres.OpenStrictPreG(ctx, driver.Config{DSN: oldRoleDstDSN}); err == nil {
		_ = old.Close()
		t.Fatal("expected postgres.OpenStrictPreG to fail closed for fenced oldRole")
	}
	if old, err := postgres.OpenStrictPreG(ctx, driver.Config{DSN: runtimeDSN}); err == nil {
		_ = old.Close()
		t.Fatal("expected postgres.OpenStrictPreG to fail closed for restricted runtimeRole")
	}
	headAfter, rowsAfter := pgSchemaHeadAndCount(t, ctx, dstAdminDSN, gedition.PostgresSchemaG)
	if headAfter != headBefore || rowsAfter != rowsBefore || pgSchemaExists(t, ctx, dstAdminDSN, "plug_postgres") {
		t.Fatalf("postgres.OpenStrictPreG mutated target DB: before=(%s,%d) after=(%s,%d)", headBefore, rowsBefore, headAfter, rowsAfter)
	}

	// Direct gswitch.VerifySwitchTarget tamper checks on Postgres (corrupt section, missing section, reordered manifest) inside temporary copy!
	runPGVerifyTamper := func(name string, tamper func(db *sql.DB, sw *gswitch.SwitchResult)) {
		t.Helper()
		tamperAdminDSN := pgFreshDSN(t)
		tamperRT := "f2_pg_tamper_" + randomHex(4)
		tamperOld := "f2_pg_told_" + randomHex(4)
		pgCreateRole(t, tamperAdminDSN, tamperRT)
		pgCreateRole(t, tamperAdminDSN, tamperOld)
		tRes, err := gswitch.SwitchPostgresRToG(ctx, gswitch.PostgresSwitchRequest{
			SourceDSN:        srcDSN,
			TargetAdminDSN:   tamperAdminDSN,
			TargetRuntimeDSN: pgDSNForRole(t, tamperAdminDSN, tamperRT),
			RuntimeRole:      tamperRT,
			OldRole:          tamperOld,
			SwitchRequest: gswitch.SwitchRequest{
				SwitchID:        "f2-pg-tamper-" + name,
				AllowPreRSource: true,
				Time:            time.Now().UTC(),
			},
		})
		if err != nil {
			t.Fatalf("setup tamper PG %s: %v", name, err)
		}
		db, err := sql.Open("pgx", tamperAdminDSN)
		if err != nil {
			t.Fatal(err)
		}
		tamper(db, tRes)
		_ = db.Close()
		st, err := postgres.Open(ctx, driver.Config{DSN: tamperAdminDSN, Options: composition.FormatGOptions()})
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()
		if _, err := gswitch.VerifySwitchTarget(ctx, st); err == nil {
			t.Fatalf("VerifySwitchTarget unexpectedly passed on Postgres %s", name)
		}
	}
	runPGVerifyTamper("corrupt_section", func(db *sql.DB, sw *gswitch.SwitchResult) {
		secRef := gedition.SectionRef(sw.Manifest.Sections[0].SectionID())
		secKey, err := driver.EncodeLockKey(driver.LockKey{Kind: driver.LockRecord, Ref: &secRef})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.ExecContext(ctx, `UPDATE plug_postgres_g2.records SET body = $2 WHERE key = $1`, secKey, []byte(`{"corrupt":true}`)); err != nil {
			t.Fatal(err)
		}
		if _, err := db.ExecContext(ctx, `UPDATE plug_postgres_g2.versions SET value = $2 WHERE key = $1`, secKey, []byte(`{"corrupt":true}`)); err != nil {
			t.Fatal(err)
		}
	})
	runPGVerifyTamper("missing_section", func(db *sql.DB, sw *gswitch.SwitchResult) {
		secRef := gedition.SectionRef(sw.Manifest.Sections[0].SectionID())
		secKey, err := driver.EncodeLockKey(driver.LockKey{Kind: driver.LockRecord, Ref: &secRef})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.ExecContext(ctx, `DELETE FROM plug_postgres_g2.records WHERE key = $1`, secKey); err != nil {
			t.Fatal(err)
		}
		if _, err := db.ExecContext(ctx, `DELETE FROM plug_postgres_g2.versions WHERE key = $1`, secKey); err != nil {
			t.Fatal(err)
		}
	})
	runPGVerifyTamper("reordered_manifest", func(db *sql.DB, sw *gswitch.SwitchResult) {
		mfRef := gedition.ManifestRef()
		mfKey, err := driver.EncodeLockKey(driver.LockKey{Kind: driver.LockRecord, Ref: &mfRef})
		if err != nil {
			t.Fatal(err)
		}
		var raw []byte
		if err := db.QueryRowContext(ctx, `SELECT body FROM plug_postgres_g2.records WHERE key = $1`, mfKey).Scan(&raw); err != nil {
			t.Fatal(err)
		}
		mf, err := gedition.DecodeSwitchManifest(raw)
		if err != nil {
			t.Fatal(err)
		}
		dup := mf.Sections[0]
		dup.FirstKey, dup.LastKey = dup.LastKey, dup.FirstKey
		mf.Sections = append(mf.Sections, dup)
		updated, _ := json.Marshal(mf)
		if _, err := db.ExecContext(ctx, `UPDATE plug_postgres_g2.records SET body = $2 WHERE key = $1`, mfKey, updated); err != nil {
			t.Fatal(err)
		}
		if _, err := db.ExecContext(ctx, `UPDATE plug_postgres_g2.versions SET value = $2 WHERE key = $1`, mfKey, updated); err != nil {
			t.Fatal(err)
		}
	})

	// Cold reopen via stock composition.Open using the restricted DML-only runtimeRole DSN,
	// verify history (At<G, At==G, At>G), event.list, dual-key replay, tamper rejection, and dump/restore!
	verifyHistoryReplayDumpRestoreAndTamper(t, ctx, enginePostgres, runtimeDSN, swRes.TargetRevision, beadID, rev1, rev2, principal, reqHash, idemKey, swRes)
}

func TestAcceptanceF2_LargeBoundedSectionMaterializedSwitch(t *testing.T) {
	const totalRows = 1100 // > 1,024 SectionMaxRows -> forces >= 2 bounded sections!
	const batchSize = 220

	eachEngine(t, func(t *testing.T, eng engineKind) {
		ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
		defer cancel()

		srcDSN := newPreGTarget(t, eng, "f2-large-src")
		store := openRawStore(t, ctx, eng, srcDSN, false)
		meta0, err := store.Meta(ctx)
		if err != nil {
			_ = store.Close()
			t.Fatal(err)
		}
		lease, err := store.Lease(ctx, "seed-large", driver.LeaseTTL)
		if err != nil {
			_ = store.Close()
			t.Fatal(err)
		}

		for start := 0; start < totalRows; start += batchSize {
			end := start + batchSize
			if end > totalRows {
				end = totalRows
			}
			changes := make([]model.ChangeRecord, 0, end-start)
			recs := make([]driver.Record, 0, end-start)
			for i := start; i < end; i++ {
				id := fmt.Sprintf("large-%06d", i)
				ref := model.RefByID(id, model.Natural64(0))
				recs = append(recs, driver.Record{
					Ref:  ref,
					Kind: "bead",
					Body: []byte(fmt.Sprintf(`{"id":%q,"type":"issue","project":"local","fields":{"status":"todo","title":"Large Item %06d"}}`, id, i)),
				})
				changes = append(changes, model.ChangeRecord{Ref: ref, Op: model.OpCreate, FromRevision: model.Natural64(0)})
			}
			commitBeadBatchWithSentinels(t, ctx, store, lease, driver.ChangesetHeader{
				Branch:      model.Natural64(0),
				Incarnation: meta0.Incarnation,
				Kind:        model.ChangesetWrite,
				Time:        time.Now().UTC(),
				Principal:   model.PrincipalRef{Kind: "anonymous", ID: "anonymous"},
				Changes:     changes,
			}, recs)
		}
		_ = lease.Release(ctx)
		if err := store.Close(); err != nil {
			t.Fatal(err)
		}

		// Build 1,050 changed rows (> 1,001 and > 1,024 SectionMaxRows) + 50 unchanged rows!
		const changedCount = 1050
		rewrites := make([]gswitch.RowRewrite, 0, changedCount)
		for i := 0; i < changedCount; i++ {
			id := fmt.Sprintf("large-%06d", i)
			rewrites = append(rewrites, gswitch.RowRewrite{
				Ref:          model.RefByID(id, model.Natural64(0)),
				Kind:         "bead",
				AfterBody:    []byte(fmt.Sprintf(`{"id":%q,"type":"issue","project":"local","fields":{"status":"todo","title":"Migrated Large %06d"}}`, id, i)),
				TouchedPaths: []string{"fields.title"},
				EffectType:   "rewrite",
				Events: []gedition.PrivateEventDescriptor{
					{DescriptorOrdinal: 0, Family: "switch", Version: 1, EventType: "record.rewritten"},
				},
			})
		}

		sw := switchStoreToG(t, ctx, eng, srcDSN, gswitch.SwitchRequest{
			SwitchID:        "f2-large-bounded-" + string(eng),
			AllowPreRSource: true,
			RowRewrites:     rewrites,
			Time:            time.Now().UTC(),
		})
		if sw.result.ChangedRows != changedCount || sw.result.UnchangedRows != totalRows-changedCount {
			t.Fatalf("unexpected row counts on %s: changed=%d unchanged=%d", eng, sw.result.ChangedRows, sw.result.UnchangedRows)
		}
		if sw.result.SectionCount < 2 {
			t.Fatalf("expected >= 2 bounded sections for %d changed rows on %s, got %d", changedCount, eng, sw.result.SectionCount)
		}
		for i, desc := range sw.result.Manifest.Sections {
			if desc.RowCount <= 0 || desc.RowCount > gedition.SectionMaxRows {
				t.Fatalf("section %d on %s violated row bound [1,%d]: %d", i, eng, gedition.SectionMaxRows, desc.RowCount)
			}
		}

		// Cold reopen via stock composition.Open and read both a rewritten row and an unchanged row!
		srv := openComposedRuntime(t, ctx, eng, sw.targetDSN, true, nil)
		assertStrictGWithoutI(t, ctx, srv)
		rewritten := beadOf(t, srv.mustCall(ctx, "bead.get", map[string]any{"id": map[string]any{"id": "large-000000"}}))
		if rewritten["fields"].(map[string]any)["title"] != "Migrated Large 000000" {
			t.Fatalf("rewritten row mismatch on %s: %+v", eng, rewritten)
		}
		unchanged := beadOf(t, srv.mustCall(ctx, "bead.get", map[string]any{"id": map[string]any{"id": "large-001099"}}))
		if unchanged["fields"].(map[string]any)["title"] != "Large Item 001099" {
			t.Fatalf("unchanged row mismatch on %s: %+v", eng, unchanged)
		}
		srv.Close()
	})
}
