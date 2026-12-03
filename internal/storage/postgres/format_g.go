package postgres

import (
	"context"
	"database/sql"
	sqldriver "database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/gedition"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/jackc/pgx/v5/stdlib"
)

const (
	defaultPostgresSchema = "plug_postgres"
	formatGSchemaVersion  = 2
)

const installationSelectionDDL = `
CREATE TABLE IF NOT EXISTS plug_postgres.installation_selection (
 singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
 switch_id text NOT NULL,
 state text NOT NULL CHECK (state IN ('prepared','old_fenced','selected')),
 payload bytea NOT NULL,
 updated_at timestamptz NOT NULL
);
`

func formatGSchemaDDL() string {
	return strings.Replace(schemaDDL, "CHECK (schema_version = 1)", "CHECK (schema_version = 2)", 1) + installationSelectionDDL
}

func validatePostgresSchema(schema string) error {
	switch schema {
	case defaultPostgresSchema, gedition.PostgresSchemaG:
		return nil
	default:
		return fmt.Errorf("%w: postgres unsupported schema %q", driver.ErrUnsupported, schema)
	}
}

func parsePostgresOptions(opts map[string]any) (schema string, explicit bool, err error) {
	if len(opts) == 0 {
		return defaultPostgresSchema, false, nil
	}
	var wantG bool
	var wantSchema string
	for k, v := range opts {
		raw, ok := v.(string)
		if !ok {
			return "", false, fmt.Errorf("%w: postgres option %q must be a string", driver.ErrUnsupported, k)
		}
		switch k {
		case gedition.OptionFormatEdition:
			if raw != gedition.EditionG {
				return "", false, fmt.Errorf("%w: postgres unsupported %s %q", driver.ErrUnsupported, k, raw)
			}
			wantG = true
		case gedition.OptionPostgresSchema:
			if err := validatePostgresSchema(raw); err != nil {
				return "", false, err
			}
			wantSchema = raw
		default:
			return "", false, fmt.Errorf("%w: postgres unsupported option %q", driver.ErrUnsupported, k)
		}
	}
	if wantG && wantSchema != "" && wantSchema != gedition.PostgresSchemaG {
		return "", false, fmt.Errorf("%w: postgres format_edition=%s requires schema %s, got %s", driver.ErrUnsupported, gedition.EditionG, gedition.PostgresSchemaG, wantSchema)
	}
	if wantG || wantSchema == gedition.PostgresSchemaG {
		return gedition.PostgresSchemaG, true, nil
	}
	return wantSchema, true, nil
}

func rewriteSchemaSQL(query, schema string) string {
	if schema == "" || schema == defaultPostgresSchema {
		return query
	}
	q := strings.ReplaceAll(query, defaultPostgresSchema+".", schema+".")
	q = strings.ReplaceAll(q, "CREATE SCHEMA IF NOT EXISTS "+defaultPostgresSchema, "CREATE SCHEMA IF NOT EXISTS "+schema)
	q = strings.ReplaceAll(q, "schemaname='"+defaultPostgresSchema+"'", "schemaname='"+schema+"'")
	return q
}

func detectPostgresSchema(ctx context.Context, connector sqldriver.Connector) (string, error) {
	probeDB := sql.OpenDB(connector)
	defer probeDB.Close()
	probeDB.SetMaxOpenConns(1)

	g2Exists, err := probeMetaExists(ctx, probeDB, gedition.PostgresSchemaG)
	if err != nil {
		return "", err
	}
	legacyExists, err := probeMetaExists(ctx, probeDB, defaultPostgresSchema)
	if err != nil {
		return "", err
	}
	if g2Exists && !legacyExists {
		return gedition.PostgresSchemaG, nil
	}
	return defaultPostgresSchema, nil
}

func probeMetaExists(ctx context.Context, db *sql.DB, schema string) (bool, error) {
	if err := validatePostgresSchema(schema); err != nil {
		return false, err
	}
	var ok bool
	err := db.QueryRowContext(ctx, `SELECT true FROM `+schema+`.meta WHERE singleton`).Scan(&ok)
	if err == nil {
		return true, nil
	}
	if errors.Is(err, sql.ErrNoRows) {
		return true, nil
	}
	code := sqlState(err)
	// 42P01 = undefined_table, 3F000 = invalid_schema_name, 42501 = insufficient_privilege
	if code == "42P01" || code == "3F000" || code == "42501" {
		return false, nil
	}
	return false, err
}

func (s *Store) isFormatGInitialized(ctx context.Context) (bool, error) {
	var metaOK, leaseOK bool
	err1 := s.db.QueryRowContext(ctx, `SELECT true FROM plug_postgres.meta WHERE singleton`).Scan(&metaOK)
	if err1 != nil {
		code := sqlState(err1)
		if errors.Is(err1, sql.ErrNoRows) || code == "42P01" || code == "3F000" {
			return false, nil
		}
		return false, err1
	}
	err2 := s.db.QueryRowContext(ctx, `SELECT true FROM plug_postgres.lease WHERE singleton`).Scan(&leaseOK)
	if err2 != nil {
		code := sqlState(err2)
		if errors.Is(err2, sql.ErrNoRows) || code == "42P01" || code == "3F000" {
			return false, nil
		}
		return false, err2
	}
	if !metaOK || !leaseOK {
		return false, nil
	}
	m, err := readMeta(ctx, s.db, "")
	if err != nil {
		return false, err
	}
	if m.SchemaVersion != formatGSchemaVersion {
		return false, fmt.Errorf("%w: postgres Format-G schema version %d, want %d", driver.ErrUnsupported, m.SchemaVersion, formatGSchemaVersion)
	}
	return true, nil
}

// Schema returns the PostgreSQL schema targeted by this Store.
func (s *Store) Schema() string {
	if s.schema == "" {
		return defaultPostgresSchema
	}
	return s.schema
}

// FormatEdition returns gedition.EditionG when targeting plug_postgres_g2, and
// gedition.EditionPreG when targeting legacy plug_postgres.
func (s *Store) FormatEdition() string {
	if s.schema == gedition.PostgresSchemaG {
		return gedition.EditionG
	}
	return gedition.EditionPreG
}

// OpenStrictPreG simulates the exact pre-G PostgreSQL binary startup path:
// refuses any Config.Options and executes hardcoded CREATE SCHEMA IF NOT EXISTS
// plug_postgres DDL against the legacy schema. Under a prepared Format-G DB,
// this fails closed both for old roles (CONNECT denied) and for the restricted
// DML-only runtime role (no CREATE / no plug_postgres access).
func OpenStrictPreG(ctx context.Context, cfg driver.Config) (*Store, error) {
	if cfg.DSN == "" || len(cfg.Options) != 0 {
		return nil, fmt.Errorf("%w: pre-G postgres requires DSN and no options", driver.ErrUnsupported)
	}
	connector, err := stdlib.GetDefaultDriver().(sqldriver.DriverContext).OpenConnector(cfg.DSN)
	if err != nil {
		return nil, fmt.Errorf("postgres: invalid connection configuration")
	}
	return openWithSchema(ctx, connector, defaultPostgresSchema)
}

func validPGIdent(ident string) bool {
	if ident == "" || len(ident) > 63 {
		return false
	}
	for i := 0; i < len(ident); i++ {
		c := ident[i]
		isLetter := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'
		isDigit := c >= '0' && c <= '9'
		if i == 0 && !isLetter {
			return false
		}
		if !isLetter && !isDigit && c != '-' {
			return false
		}
	}
	return true
}

func quotePGIdent(ident string) string {
	return `"` + strings.ReplaceAll(ident, `"`, `""`) + `"`
}

// PrepareFormatGSchema prepares plug_postgres_g2 (schema_version = 2, including
// installation_selection) using adminDSN, revokes PUBLIC privileges on the
// database, public schema, and plug schemas, and grants runtimeRole ONLY
// CONNECT on the database, USAGE on plug_postgres_g2, DML (SELECT, INSERT,
// UPDATE, DELETE) on tables in plug_postgres_g2, and EXECUTE on functions in
// plug_postgres_g2 — with NO CREATE privilege and NO access to plug_postgres.
func PrepareFormatGSchema(ctx context.Context, adminDSN, runtimeRole string) error {
	if adminDSN == "" {
		return fmt.Errorf("postgres prepare format G: adminDSN is required")
	}
	if runtimeRole != "" && !validPGIdent(runtimeRole) {
		return fmt.Errorf("postgres prepare format G: invalid runtime role identifier %q", runtimeRole)
	}
	store, err := Open(ctx, driver.Config{
		DSN:     adminDSN,
		Options: map[string]any{gedition.OptionFormatEdition: gedition.EditionG},
	})
	if err != nil {
		return fmt.Errorf("postgres prepare format G: initialize schema: %w", err)
	}
	if err := store.Close(); err != nil {
		return err
	}

	adminDB, err := sql.Open("pgx", adminDSN)
	if err != nil {
		return fmt.Errorf("postgres prepare format G: open admin connection: %w", err)
	}
	defer adminDB.Close()

	tx, err := adminDB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var dbName string
	if err := tx.QueryRowContext(ctx, `SELECT current_database()`).Scan(&dbName); err != nil {
		return fmt.Errorf("postgres prepare format G: read database name: %w", err)
	}
	qDB := quotePGIdent(dbName)
	qG2 := quotePGIdent(gedition.PostgresSchemaG)

	revokes := []string{
		`REVOKE ALL ON DATABASE ` + qDB + ` FROM PUBLIC`,
		`REVOKE ALL ON SCHEMA public FROM PUBLIC`,
		`REVOKE ALL ON SCHEMA ` + qG2 + ` FROM PUBLIC`,
		`REVOKE ALL ON ALL TABLES IN SCHEMA ` + qG2 + ` FROM PUBLIC`,
		`REVOKE ALL ON ALL FUNCTIONS IN SCHEMA ` + qG2 + ` FROM PUBLIC`,
	}
	for _, stmt := range revokes {
		if _, err := tx.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("postgres prepare format G (%s): %w", stmt, err)
		}
	}

	var hasLegacy bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM information_schema.schemata WHERE schema_name = $1)`, defaultPostgresSchema).Scan(&hasLegacy); err != nil {
		return err
	}
	if hasLegacy {
		qLeg := quotePGIdent(defaultPostgresSchema)
		for _, stmt := range []string{
			`REVOKE ALL ON SCHEMA ` + qLeg + ` FROM PUBLIC`,
			`REVOKE ALL ON ALL TABLES IN SCHEMA ` + qLeg + ` FROM PUBLIC`,
			`REVOKE ALL ON ALL FUNCTIONS IN SCHEMA ` + qLeg + ` FROM PUBLIC`,
		} {
			if _, err := tx.ExecContext(ctx, stmt); err != nil {
				return fmt.Errorf("postgres prepare format G (%s): %w", stmt, err)
			}
		}
	}

	if runtimeRole != "" {
		qRole := quotePGIdent(runtimeRole)
		stmts := []string{
			`REVOKE ALL ON DATABASE ` + qDB + ` FROM ` + qRole,
			`REVOKE ALL ON SCHEMA public FROM ` + qRole,
			`REVOKE ALL ON SCHEMA ` + qG2 + ` FROM ` + qRole,
			`GRANT CONNECT ON DATABASE ` + qDB + ` TO ` + qRole,
			`GRANT USAGE ON SCHEMA ` + qG2 + ` TO ` + qRole,
			`GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA ` + qG2 + ` TO ` + qRole,
			`GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA ` + qG2 + ` TO ` + qRole,
		}
		if hasLegacy {
			qLeg := quotePGIdent(defaultPostgresSchema)
			stmts = append(stmts,
				`REVOKE ALL ON SCHEMA `+qLeg+` FROM `+qRole,
				`REVOKE ALL ON ALL TABLES IN SCHEMA `+qLeg+` FROM `+qRole,
				`REVOKE ALL ON ALL FUNCTIONS IN SCHEMA `+qLeg+` FROM `+qRole,
			)
		}
		for _, stmt := range stmts {
			if _, err := tx.ExecContext(ctx, stmt); err != nil {
				return fmt.Errorf("postgres prepare format G (%s): %w", stmt, err)
			}
		}
	}
	return tx.Commit()
}

// DenyRoleConnect revokes CONNECT and schema privileges for oldRole on the
// target database and terminates active sessions held by oldRole on that DB.
func DenyRoleConnect(ctx context.Context, adminDSN, oldRole string) error {
	if adminDSN == "" || !validPGIdent(oldRole) {
		return fmt.Errorf("postgres deny role connect: valid adminDSN and role identifier are required")
	}
	adminDB, err := sql.Open("pgx", adminDSN)
	if err != nil {
		return err
	}
	defer adminDB.Close()

	var dbName string
	if err := adminDB.QueryRowContext(ctx, `SELECT current_database()`).Scan(&dbName); err != nil {
		return err
	}
	qDB := quotePGIdent(dbName)
	qRole := quotePGIdent(oldRole)
	qG2 := quotePGIdent(gedition.PostgresSchemaG)

	if _, err := adminDB.ExecContext(ctx, `REVOKE ALL ON DATABASE `+qDB+` FROM `+qRole); err != nil {
		return err
	}
	if _, err := adminDB.ExecContext(ctx, `REVOKE ALL ON SCHEMA public FROM `+qRole); err != nil {
		return err
	}
	var hasG2 bool
	if err := adminDB.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM information_schema.schemata WHERE schema_name = $1)`, gedition.PostgresSchemaG).Scan(&hasG2); err == nil && hasG2 {
		_, _ = adminDB.ExecContext(ctx, `REVOKE ALL ON SCHEMA `+qG2+` FROM `+qRole)
		_, _ = adminDB.ExecContext(ctx, `REVOKE ALL ON ALL TABLES IN SCHEMA `+qG2+` FROM `+qRole)
	}
	var hasLeg bool
	if err := adminDB.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM information_schema.schemata WHERE schema_name = $1)`, defaultPostgresSchema).Scan(&hasLeg); err == nil && hasLeg {
		qLeg := quotePGIdent(defaultPostgresSchema)
		_, _ = adminDB.ExecContext(ctx, `REVOKE ALL ON SCHEMA `+qLeg+` FROM `+qRole)
		_, _ = adminDB.ExecContext(ctx, `REVOKE ALL ON ALL TABLES IN SCHEMA `+qLeg+` FROM `+qRole)
	}
	// Terminate any existing sessions owned by oldRole on this database.
	_, err = adminDB.ExecContext(ctx, `SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = current_database() AND usename = $1 AND pid <> pg_backend_pid()`, oldRole)
	return err
}

// ReadSelection reads the durable CAS-protected installation selection record
// from plug_postgres_g2.installation_selection. Returns (nil, false, nil) when
// no selection row exists.
func (s *Store) ReadSelection(ctx context.Context) (*gedition.SelectionRecord, bool, error) {
	if err := s.check(ctx); err != nil {
		return nil, false, err
	}
	if s.schema != gedition.PostgresSchemaG {
		return nil, false, fmt.Errorf("%w: installation selection requires Format-G schema", driver.ErrUnsupported)
	}
	var payload []byte
	err := s.db.QueryRowContext(ctx, `SELECT payload FROM plug_postgres.installation_selection WHERE singleton`).Scan(&payload)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	rec, err := gedition.DecodeSelectionRecord(payload)
	if err != nil {
		return nil, true, err
	}
	return rec, true, nil
}

// PutSelectionPrepared inserts the initial "prepared" SelectionRecord into
// plug_postgres_g2.installation_selection if none exists.
func (s *Store) PutSelectionPrepared(ctx context.Context, rec gedition.SelectionRecord) error {
	if err := s.check(ctx); err != nil {
		return err
	}
	if s.schema != gedition.PostgresSchemaG {
		return fmt.Errorf("%w: installation selection requires Format-G schema", driver.ErrUnsupported)
	}
	if rec.State != gedition.SelectionStatePrepared {
		return fmt.Errorf("postgres selection: initial state must be %q, got %q", gedition.SelectionStatePrepared, rec.State)
	}
	raw, err := gedition.EncodeSelectionRecord(rec)
	if err != nil {
		return err
	}
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO plug_postgres.installation_selection(singleton, switch_id, state, payload, updated_at) VALUES (true, $1, $2, $3, $4) ON CONFLICT (singleton) DO NOTHING`,
		rec.SwitchID, rec.State, raw, rec.UpdatedAt.UTC(),
	)
	if err != nil {
		return err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected != 1 {
		return fmt.Errorf("%w: installation selection record already exists", driver.ErrConflict)
	}
	return nil
}

// AdvanceSelection performs a strict CAS state transition on
// plug_postgres_g2.installation_selection, permitting only
// prepared -> old_fenced and old_fenced -> selected for the same switch_id.
func (s *Store) AdvanceSelection(ctx context.Context, expectedState string, next gedition.SelectionRecord) error {
	if err := s.check(ctx); err != nil {
		return err
	}
	if s.schema != gedition.PostgresSchemaG {
		return fmt.Errorf("%w: installation selection requires Format-G schema", driver.ErrUnsupported)
	}
	validTransition := (expectedState == gedition.SelectionStatePrepared && next.State == gedition.SelectionStateOldFenced) ||
		(expectedState == gedition.SelectionStateOldFenced && next.State == gedition.SelectionStateSelected)
	if !validTransition {
		return fmt.Errorf("postgres selection: illegal state transition %q -> %q", expectedState, next.State)
	}
	raw, err := gedition.EncodeSelectionRecord(next)
	if err != nil {
		return err
	}
	res, err := s.db.ExecContext(ctx,
		`UPDATE plug_postgres.installation_selection SET state=$1, payload=$2, updated_at=$3 WHERE singleton AND switch_id=$4 AND state=$5`,
		next.State, raw, next.UpdatedAt.UTC(), next.SwitchID, expectedState,
	)
	if err != nil {
		return err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected != 1 {
		return fmt.Errorf("%w: installation selection CAS mismatch for switch %q expected state %q", driver.ErrConflict, next.SwitchID, expectedState)
	}
	return nil
}

// RetainedReplay captures one durable receipt row copied from a predecessor
// PostgreSQL store so the Format-G switch can seal dual-key replay aliases.
type RetainedReplay struct {
	Scope       []byte
	Revision    model.Revision
	ExpiresAt   time.Time
	RequestHash string
	Response    []byte
	Changeset   []byte
	Finalized   bool
	Pending     bool
}

// PhysicalCopyReport summarizes a quiesced PostgreSQL physical copy from legacy
// plug_postgres into target plug_postgres_g2.
type PhysicalCopyReport struct {
	SourceMeta          driver.Meta
	TargetMeta          driver.Meta
	SourceSchemaVersion driver.SchemaVersion
	TargetSchemaVersion driver.SchemaVersion
	Replays             []RetainedReplay
}

// CopyPhysicalToFormatG copies all retained state from a quiesced source
// PostgreSQL database (plug_postgres) into a prepared empty Format-G target
// database (plug_postgres_g2) in a single target transaction, without mutating
// the source database.
func CopyPhysicalToFormatG(ctx context.Context, sourceDSN, targetAdminDSN string) (*PhysicalCopyReport, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if sourceDSN == "" || targetAdminDSN == "" {
		return nil, fmt.Errorf("postgres physical copy: sourceDSN and targetAdminDSN are required")
	}
	srcDB, err := sql.Open("pgx", sourceDSN)
	if err != nil {
		return nil, fmt.Errorf("postgres physical copy: open source: %w", err)
	}
	defer srcDB.Close()

	srcTx, err := srcDB.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return nil, fmt.Errorf("postgres physical copy: begin source read tx: %w", err)
	}
	defer srcTx.Rollback()

	srcMeta, err := readMeta(ctx, srcTx, "")
	if err != nil {
		return nil, fmt.Errorf("postgres physical copy: read source meta: %w", err)
	}

	// Ensure target Format-G schema exists.
	dstStore, err := Open(ctx, driver.Config{
		DSN:     targetAdminDSN,
		Options: map[string]any{gedition.OptionFormatEdition: gedition.EditionG},
	})
	if err != nil {
		return nil, fmt.Errorf("postgres physical copy: open target format G: %w", err)
	}
	defer dstStore.Close()

	dstTx, err := dstStore.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("postgres physical copy: begin target tx: %w", err)
	}
	defer dstTx.Rollback()

	// Refuse a non-empty target.
	var occupied bool
	if err := dstTx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM plug_postgres.records) OR EXISTS(SELECT 1 FROM plug_postgres.versions) OR EXISTS(SELECT 1 FROM plug_postgres.changesets) OR EXISTS(SELECT 1 FROM plug_postgres.receipts)`).Scan(&occupied); err != nil {
		return nil, fmt.Errorf("postgres physical copy: check target empty: %w", err)
	}
	if occupied {
		return nil, fmt.Errorf("%w: Format-G target database is not empty", driver.ErrRestoreTargetNotEmpty)
	}

	// Copy metadata (preserving store_id, incarnation, head, history_floor with schema_version=2)
	// and keep lease reset at epoch 0 so no predecessor lease transfers.
	if _, err := dstTx.ExecContext(ctx,
		`UPDATE plug_postgres.meta SET store_id=$1, incarnation=$2, schema_version=$3, head=$4::numeric, history_floor=$5::numeric WHERE singleton`,
		string(srcMeta.StoreID), srcMeta.Incarnation, formatGSchemaVersion, srcMeta.Head.String(), srcMeta.HistoryFloor.String(),
	); err != nil {
		return nil, fmt.Errorf("postgres physical copy: update target meta: %w", err)
	}
	if _, err := dstTx.ExecContext(ctx, `UPDATE plug_postgres.lease SET epoch=0, owner='', holder='', expires='epoch' WHERE singleton`); err != nil {
		return nil, fmt.Errorf("postgres physical copy: reset target lease: %w", err)
	}

	if err := copyPGTable(ctx, srcTx, dstTx,
		`SELECT key FROM plug_postgres.locks ORDER BY key`,
		`INSERT INTO plug_postgres.locks(key) VALUES ($1) ON CONFLICT DO NOTHING`, 1); err != nil {
		return nil, fmt.Errorf("postgres physical copy locks: %w", err)
	}
	if err := copyPGTable(ctx, srcTx, dstTx,
		`SELECT key, ref, kind, revision::text, body, deleted, version_count::text FROM plug_postgres.records ORDER BY key`,
		`INSERT INTO plug_postgres.records(key, ref, kind, revision, body, deleted, version_count) VALUES ($1,$2,$3,$4::numeric,$5,$6,$7::numeric)`, 7); err != nil {
		return nil, fmt.Errorf("postgres physical copy records: %w", err)
	}
	if err := copyPGTable(ctx, srcTx, dstTx,
		`SELECT key, revision::text, is_base, value, query_fields::text FROM plug_postgres.versions ORDER BY key, revision`,
		`INSERT INTO plug_postgres.versions(key, revision, is_base, value, query_fields) VALUES ($1,$2::numeric,$3,$4,$5::jsonb)`, 5); err != nil {
		return nil, fmt.Errorf("postgres physical copy versions: %w", err)
	}
	if err := copyPGTable(ctx, srcTx, dstTx,
		`SELECT key, revision::text, value FROM plug_postgres.states ORDER BY key, revision`,
		`INSERT INTO plug_postgres.states(key, revision, value) VALUES ($1,$2::numeric,$3)`, 3); err != nil {
		return nil, fmt.Errorf("postgres physical copy states: %w", err)
	}
	if err := copyPGTable(ctx, srcTx, dstTx,
		`SELECT hash, revision::text, value FROM plug_postgres.blobs ORDER BY hash`,
		`INSERT INTO plug_postgres.blobs(hash, revision, value) VALUES ($1,$2::numeric,$3)`, 3); err != nil {
		return nil, fmt.Errorf("postgres physical copy blobs: %w", err)
	}
	if err := copyPGTable(ctx, srcTx, dstTx,
		`SELECT hash, revision::text, size FROM plug_postgres.stream_blobs ORDER BY hash`,
		`INSERT INTO plug_postgres.stream_blobs(hash, revision, size) VALUES ($1,$2::numeric,$3)`, 3); err != nil {
		return nil, fmt.Errorf("postgres physical copy stream_blobs: %w", err)
	}
	if err := copyPGTable(ctx, srcTx, dstTx,
		`SELECT hash, ordinal, value FROM plug_postgres.blob_chunks ORDER BY hash, ordinal`,
		`INSERT INTO plug_postgres.blob_chunks(hash, ordinal, value) VALUES ($1,$2,$3)`, 3); err != nil {
		return nil, fmt.Errorf("postgres physical copy blob_chunks: %w", err)
	}
	if err := copyPGTable(ctx, srcTx, dstTx,
		`SELECT revision::text, value FROM plug_postgres.changesets ORDER BY revision`,
		`INSERT INTO plug_postgres.changesets(revision, value) VALUES ($1::numeric,$2)`, 2); err != nil {
		return nil, fmt.Errorf("postgres physical copy changesets: %w", err)
	}

	// Copy receipts and capture retained replay metadata for Format-G dual-key aliases.
	var retainedReplays []RetainedReplay
	rRows, err := srcTx.QueryContext(ctx, `SELECT scope, revision::text, expires, value, finalized, post FROM plug_postgres.receipts ORDER BY scope`)
	if err != nil {
		return nil, fmt.Errorf("postgres physical copy read receipts: %w", err)
	}
	for rRows.Next() {
		var scope, value, post []byte
		var revText string
		var expires time.Time
		var finalized bool
		if err := rRows.Scan(&scope, &revText, &expires, &value, &finalized, &post); err != nil {
			_ = rRows.Close()
			return nil, fmt.Errorf("postgres physical copy scan receipt: %w", err)
		}
		if _, err := dstTx.ExecContext(ctx,
			`INSERT INTO plug_postgres.receipts(scope, revision, expires, value, finalized, post) VALUES ($1,$2::numeric,$3,$4,$5,$6)`,
			scope, revText, expires, value, finalized, post,
		); err != nil {
			_ = rRows.Close()
			return nil, fmt.Errorf("postgres physical copy insert receipt: %w", err)
		}
		revNum, err := parseCounter(revText)
		if err != nil {
			_ = rRows.Close()
			return nil, fmt.Errorf("postgres physical copy receipt revision: %w", err)
		}
		rec, err := decodeReceipt(value)
		if err != nil {
			_ = rRows.Close()
			return nil, fmt.Errorf("postgres physical copy decode receipt: %w", err)
		}
		respBytes, err := json.Marshal(rec.Commit)
		if err != nil {
			_ = rRows.Close()
			return nil, err
		}
		var csBytes []byte
		if rec.Changeset.Kind != "" {
			csBytes, err = json.Marshal(rec.Changeset)
			if err != nil {
				_ = rRows.Close()
				return nil, err
			}
		}
		retainedReplays = append(retainedReplays, RetainedReplay{
			Scope:       append([]byte(nil), scope...),
			Revision:    model.Natural64(revNum),
			ExpiresAt:   expires.UTC(),
			RequestHash: rec.RequestHash,
			Response:    respBytes,
			Changeset:   csBytes,
			Finalized:   finalized,
			Pending:     rec.ResponsePending,
		})
	}
	if err := rRows.Err(); err != nil {
		_ = rRows.Close()
		return nil, err
	}
	if err := rRows.Close(); err != nil {
		return nil, err
	}

	if err := copyPGTable(ctx, srcTx, dstTx,
		`SELECT key, generation::text, payload FROM plug_postgres.checkpoints ORDER BY key`,
		`INSERT INTO plug_postgres.checkpoints(key, generation, payload) VALUES ($1,$2::numeric,$3)`, 3); err != nil {
		return nil, fmt.Errorf("postgres physical copy checkpoints: %w", err)
	}
	if err := copyPGTable(ctx, srcTx, dstTx,
		`SELECT id, token_digest, principal_kind, principal_id, expires_at, revoked FROM plug_postgres.core_sessions ORDER BY id`,
		`INSERT INTO plug_postgres.core_sessions(id, token_digest, principal_kind, principal_id, expires_at, revoked) VALUES ($1,$2,$3,$4,$5,$6)`, 6); err != nil {
		return nil, fmt.Errorf("postgres physical copy core_sessions: %w", err)
	}
	if err := copyPGTable(ctx, srcTx, dstTx,
		`SELECT prefix, data FROM plug_postgres.allocator_states ORDER BY prefix`,
		`INSERT INTO plug_postgres.allocator_states(prefix, data) VALUES ($1,$2)`, 2); err != nil {
		return nil, fmt.Errorf("postgres physical copy allocator_states: %w", err)
	}

	indexTables := []struct {
		name string
		sel  string
		ins  string
		cols int
	}{
		{"hierarchy_index_coverage", `SELECT incarnation, branch::text, format, built_from::text, certified_through::text, state FROM plug_postgres.hierarchy_index_coverage`, `INSERT INTO plug_postgres.hierarchy_index_coverage(incarnation, branch, format, built_from, certified_through, state) VALUES ($1,$2::numeric,$3,$4::numeric,$5::numeric,$6)`, 6},
		{"hierarchy_source_current", `SELECT incarnation, branch::text, child_key, parent_key, ref, kind, revision::text, body FROM plug_postgres.hierarchy_source_current`, `INSERT INTO plug_postgres.hierarchy_source_current(incarnation, branch, child_key, parent_key, ref, kind, revision, body) VALUES ($1,$2::numeric,$3,$4,$5,$6,$7::numeric,$8)`, 8},
		{"hierarchy_source_history", `SELECT incarnation, branch::text, child_key, parent_key, start_revision::text, end_revision::text, ref, kind, revision::text, body FROM plug_postgres.hierarchy_source_history`, `INSERT INTO plug_postgres.hierarchy_source_history(incarnation, branch, child_key, parent_key, start_revision, end_revision, ref, kind, revision, body) VALUES ($1,$2::numeric,$3,$4,$5::numeric,$6::numeric,$7,$8,$9::numeric,$10)`, 10},
		{"graph_link_index_coverage", `SELECT incarnation, branch::text, format, built_from::text, certified_through::text, state FROM plug_postgres.graph_link_index_coverage`, `INSERT INTO plug_postgres.graph_link_index_coverage(incarnation, branch, format, built_from, certified_through, state) VALUES ($1,$2::numeric,$3,$4::numeric,$5::numeric,$6)`, 6},
		{"graph_link_source_current", `SELECT incarnation, branch::text, source_key, ref, kind, revision::text, body FROM plug_postgres.graph_link_source_current`, `INSERT INTO plug_postgres.graph_link_source_current(incarnation, branch, source_key, ref, kind, revision, body) VALUES ($1,$2::numeric,$3,$4,$5,$6::numeric,$7)`, 7},
		{"graph_link_current", `SELECT incarnation, branch::text, source_key, link_kind, target_key FROM plug_postgres.graph_link_current`, `INSERT INTO plug_postgres.graph_link_current(incarnation, branch, source_key, link_kind, target_key) VALUES ($1,$2::numeric,$3,$4,$5)`, 5},
		{"graph_link_source_history", `SELECT incarnation, branch::text, source_key, start_revision::text, end_revision::text, ref, kind, revision::text, body FROM plug_postgres.graph_link_source_history`, `INSERT INTO plug_postgres.graph_link_source_history(incarnation, branch, source_key, start_revision, end_revision, ref, kind, revision, body) VALUES ($1,$2::numeric,$3,$4::numeric,$5::numeric,$6,$7,$8::numeric,$9)`, 9},
		{"graph_link_history", `SELECT incarnation, branch::text, source_key, start_revision::text, link_kind, target_key FROM plug_postgres.graph_link_history`, `INSERT INTO plug_postgres.graph_link_history(incarnation, branch, source_key, start_revision, link_kind, target_key) VALUES ($1,$2::numeric,$3,$4::numeric,$5,$6)`, 6},
		{"edge_property_epochs", `SELECT incarnation, generation::text, through_revision::text, relation_through::text, ontology_digest, definitions_digest, publication_digest, catalog, providers FROM plug_postgres.edge_property_epochs`, `INSERT INTO plug_postgres.edge_property_epochs(incarnation, generation, through_revision, relation_through, ontology_digest, definitions_digest, publication_digest, catalog, providers) VALUES ($1,$2::numeric,$3::numeric,$4::numeric,$5,$6,$7,$8,$9)`, 9},
		{"edge_property_endpoints", `SELECT incarnation, generation::text, anchor_key, admission FROM plug_postgres.edge_property_endpoints`, `INSERT INTO plug_postgres.edge_property_endpoints(incarnation, generation, anchor_key, admission) VALUES ($1,$2::numeric,$3,$4)`, 4},
		{"edge_property_facts", `SELECT incarnation, generation::text, namespace, anchor_key, start_revision::text, end_revision::text, bucket_hash, bucket, source_id, target_id FROM plug_postgres.edge_property_facts`, `INSERT INTO plug_postgres.edge_property_facts(incarnation, generation, namespace, anchor_key, start_revision, end_revision, bucket_hash, bucket, source_id, target_id) VALUES ($1,$2::numeric,$3,$4,$5::numeric,$6::numeric,$7,$8,$9,$10)`, 10},
		{"scope_ready_scopes", `SELECT incarnation, generation::text, scope_key, member_count, max_depth FROM plug_postgres.scope_ready_scopes`, `INSERT INTO plug_postgres.scope_ready_scopes(incarnation, generation, scope_key, member_count, max_depth) VALUES ($1,$2::numeric,$3,$4,$5)`, 5},
		{"scope_ready_epochs", `SELECT incarnation, generation::text, source_id, closure_through::text, rank_through::text FROM plug_postgres.scope_ready_epochs`, `INSERT INTO plug_postgres.scope_ready_epochs(incarnation, generation, source_id, closure_through, rank_through) VALUES ($1,$2::numeric,$3,$4::numeric,$5::numeric)`, 5},
		{"scope_ready_live_order", `SELECT incarnation, generation::text, scope_key, order_key, member_id, member_type, default_excluded, dynamic, lease_until FROM plug_postgres.scope_ready_live_order`, `INSERT INTO plug_postgres.scope_ready_live_order(incarnation, generation, scope_key, order_key, member_id, member_type, default_excluded, dynamic, lease_until) VALUES ($1,$2::numeric,$3,$4,$5,$6,$7,$8,$9)`, 9},
	}
	for _, tbl := range indexTables {
		var exists bool
		if err := srcTx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM information_schema.tables WHERE table_schema = $1 AND table_name = $2)`, defaultPostgresSchema, tbl.name).Scan(&exists); err != nil {
			return nil, err
		}
		if !exists {
			continue
		}
		if err := copyPGTable(ctx, srcTx, dstTx, tbl.sel, tbl.ins, tbl.cols); err != nil {
			return nil, fmt.Errorf("postgres physical copy %s: %w", tbl.name, err)
		}
	}

	if err := dstTx.Commit(); err != nil {
		return nil, fmt.Errorf("postgres physical copy commit: %w", err)
	}
	targetMeta, err := dstStore.Meta(ctx)
	if err != nil {
		return nil, err
	}
	return &PhysicalCopyReport{
		SourceMeta:          srcMeta,
		TargetMeta:          targetMeta,
		SourceSchemaVersion: srcMeta.SchemaVersion,
		TargetSchemaVersion: targetMeta.SchemaVersion,
		Replays:             retainedReplays,
	}, nil
}

func copyPGTable(ctx context.Context, src, dst *sql.Tx, selSQL, insSQL string, cols int) error {
	rows, err := src.QueryContext(ctx, selSQL)
	if err != nil {
		return err
	}
	defer rows.Close()
	vals := make([]any, cols)
	ptrs := make([]any, cols)
	for i := range vals {
		ptrs[i] = &vals[i]
	}
	for rows.Next() {
		if err := rows.Scan(ptrs...); err != nil {
			return err
		}
		if _, err := dst.ExecContext(ctx, insSQL, vals...); err != nil {
			return err
		}
	}
	return rows.Err()
}

// FormatGSwitchRecord represents one materialized live or tombstone record
// written at the Format-G switch revision G.
type FormatGSwitchRecord struct {
	Record  driver.Record
	Deleted bool
}

// MaterializeFormatGSwitch atomically writes all Format-G switch records as
// full base versions, updates live records and states, writes one compact
// control changeset, and advances meta.head from expectedHead to expectedHead+1
// on a private Format-G (plug_postgres_g2) database prior to selection.
func (s *Store) MaterializeFormatGSwitch(
	ctx context.Context,
	expectedHead model.Revision,
	rows []FormatGSwitchRecord,
	controlChangeset model.Changeset,
) (model.Changeset, error) {
	if err := s.check(ctx); err != nil {
		return model.Changeset{}, err
	}
	if s.schema != gedition.PostgresSchemaG {
		return model.Changeset{}, fmt.Errorf("%w: Format-G switch materialization requires %s schema", driver.ErrUnsupported, gedition.PostgresSchemaG)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return model.Changeset{}, err
	}
	defer tx.Rollback()

	m, err := readMeta(ctx, tx, " FOR UPDATE")
	if err != nil {
		return model.Changeset{}, err
	}
	if m.Head.String() != expectedHead.String() {
		return model.Changeset{}, fmt.Errorf("%w: Format-G switch expected head %s, observed %s", driver.ErrConflict, expectedHead, m.Head)
	}
	headNum, err := m.Head.Uint64()
	if err != nil || headNum == math.MaxUint64 {
		return model.Changeset{}, fmt.Errorf("postgres: revision space exhausted")
	}
	nextRev := model.Natural64(headNum + 1)

	cs := controlChangeset
	cs.Branch = model.Natural64(0)
	cs.Revision = nextRev
	cs.Incarnation = m.Incarnation
	if cs.Kind == "" {
		cs.Kind = model.ChangesetMigration
	}
	if cs.Time.IsZero() {
		cs.Time = time.Now().UTC()
	}
	if cs.Chain == nil {
		cs.Chain = []string{}
	}
	if cs.Changes == nil {
		cs.Changes = []model.ChangeRecord{}
	}

	keys := make([][]byte, 0, publicationBatchRows)
	refs := make([][]byte, 0, publicationBatchRows)
	kinds := make([]string, 0, publicationBatchRows)
	bodies := make([][]byte, 0, publicationBatchRows)
	deleted := make([]bool, 0, publicationBatchRows)
	versions := make([][]byte, 0, publicationBatchRows)
	queryFields := make([]string, 0, publicationBatchRows)
	stateVals := make([][]byte, 0, publicationBatchRows)

	flush := func() error {
		if len(keys) == 0 {
			return nil
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO plug_postgres.records (key,ref,kind,revision,body,deleted,version_count)
		 SELECT key,ref,kind,$4::numeric(20,0),body,deleted,1::numeric(20,0)
		 FROM unnest($1::bytea[],$2::bytea[],$3::text[],$5::bytea[],$6::boolean[]) AS r(key,ref,kind,body,deleted)
		 ON CONFLICT (key) DO UPDATE SET revision=EXCLUDED.revision,body=EXCLUDED.body,deleted=EXCLUDED.deleted,version_count=plug_postgres.records.version_count+1`,
			keys, refs, kinds, nextRev.String(), bodies, deleted); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO plug_postgres.versions (key,revision,is_base,value,query_fields)
		 SELECT key,$2::numeric(20,0),true,value,query_fields::jsonb
		 FROM unnest($1::bytea[],$3::bytea[],$4::text[]) AS v(key,value,query_fields)`,
			keys, nextRev.String(), versions, queryFields); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO plug_postgres.states (key,revision,value)
		 SELECT key,$2::numeric(20,0),value
		 FROM unnest($1::bytea[],$3::bytea[]) AS st(key,value)
		 ON CONFLICT (key,revision) DO UPDATE SET value=EXCLUDED.value`,
			keys, nextRev.String(), stateVals); err != nil {
			return err
		}
		keys, refs, kinds, bodies = keys[:0], refs[:0], kinds[:0], bodies[:0]
		deleted, versions, queryFields, stateVals = deleted[:0], versions[:0], queryFields[:0], stateVals[:0]
		return nil
	}

	for _, row := range rows {
		rec := row.Record
		if rec.Ref.IsID() && rec.Ref.Branch.IsZero() {
			rec.Ref.Branch = model.Natural64(0)
		}
		id, err := recordKey(rec.Ref)
		if err != nil {
			return model.Changeset{}, err
		}
		refBytes, err := encode(rec.Ref)
		if err != nil {
			return model.Changeset{}, err
		}
		var bodyBytes []byte
		ver := driver.Version{
			Ref:       rec.Ref,
			Revision:  nextRev,
			Base:      true,
			CreatedAt: cs.Time,
			Principal: cs.Principal,
			Deleted:   row.Deleted,
		}
		if !row.Deleted {
			bodyBytes = append([]byte(nil), rec.Body...)
			ver.Body = bodyBytes
		}
		verBytes, err := encode(ver)
		if err != nil {
			return model.Changeset{}, err
		}
		qf, err := historicalQueryFields(verBytes)
		if err != nil {
			return model.Changeset{}, err
		}
		refCopy := rec.Ref
		stBytes, err := encode(driver.LockState{
			Key:      driver.LockKey{Kind: driver.LockRecord, Ref: &refCopy},
			Revision: nextRev,
			Present:  !row.Deleted,
		})
		if err != nil {
			return model.Changeset{}, err
		}
		keys = append(keys, []byte(id))
		refs = append(refs, refBytes)
		kinds = append(kinds, rec.Kind)
		bodies = append(bodies, bodyBytes)
		deleted = append(deleted, row.Deleted)
		versions = append(versions, verBytes)
		queryFields = append(queryFields, qf)
		stateVals = append(stateVals, stBytes)
		if len(keys) == publicationBatchRows {
			if err := flush(); err != nil {
				return model.Changeset{}, err
			}
		}
	}
	if err := flush(); err != nil {
		return model.Changeset{}, err
	}

	targetMeta := m
	targetMeta.Head = nextRev
	if err := (&transaction{reader: &reader{meta: m}}).publishAllocatorJournal(ctx, tx, targetMeta, false); err != nil {
		return model.Changeset{}, fmt.Errorf("postgres materialize G allocator journal: %w", err)
	}

	csBytes, err := encode(cs)
	if err != nil {
		return model.Changeset{}, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO plug_postgres.changesets(revision,value) VALUES ($1::numeric,$2)`, nextRev.String(), csBytes); err != nil {
		return model.Changeset{}, err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE plug_postgres.meta SET head=$1::numeric WHERE singleton`, nextRev.String()); err != nil {
		return model.Changeset{}, err
	}
	if err := tx.Commit(); err != nil {
		return model.Changeset{}, err
	}
	return cs, nil
}
