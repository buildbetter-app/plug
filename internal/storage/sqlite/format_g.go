package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/gedition"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

func supportedSchemaVersion(v driver.SchemaVersion) bool {
	return v == schemaVersion || v == streamSchemaVersion || v == formatGSchemaVersion
}

func parseSQLiteOptions(opts map[string]any) (formatG bool, err error) {
	for k, v := range opts {
		raw, ok := v.(string)
		if !ok {
			return false, fmt.Errorf("%w: sqlite option %q must be a string", driver.ErrUnsupported, k)
		}
		if k != gedition.OptionFormatEdition || raw != gedition.EditionG {
			return false, fmt.Errorf("%w: sqlite unsupported option %q=%q", driver.ErrUnsupported, k, raw)
		}
		formatG = true
	}
	return formatG, nil
}

func ensureFormatGBlobSchema(ctx context.Context, c *sql.Conn) error {
	var hasStreamSize bool
	if err := c.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM pragma_table_info('blobs') WHERE name='stream_size')`).Scan(&hasStreamSize); err != nil {
		return err
	}
	if !hasStreamSize {
		if _, err := c.ExecContext(ctx, `ALTER TABLE blobs ADD COLUMN stream_size INTEGER CHECK(stream_size >= 0)`); err != nil {
			return err
		}
	}
	if _, err := c.ExecContext(ctx, formatGBlobChunkSchema); err != nil {
		return err
	}
	return nil
}

// SelectionFilePath returns the canonical durable Format-G selection file path
// associated with a SQLite database file path.
func SelectionFilePath(dbPath string) string {
	return dbPath + ".plug-selection"
}

// Path returns the resolved canonical filesystem path of this SQLite store.
func (s *Store) Path() string { return s.path }

// LockDir returns the canonical per-store lock directory path of this store.
func (s *Store) LockDir() string { return s.lockDir }

// FormatEdition returns gedition.EditionG for Format-G stores (schema_version 5)
// and gedition.EditionPreG for pre-G stores (schema_version 3 or 4).
func (s *Store) FormatEdition(ctx context.Context) (string, error) {
	m, err := s.Meta(ctx)
	if err != nil {
		return "", err
	}
	if m.SchemaVersion == formatGSchemaVersion {
		return gedition.EditionG, nil
	}
	return gedition.EditionPreG, nil
}

func (s *Store) checkSelectionForLease() error {
	selPath := SelectionFilePath(s.path)
	if _, err := os.Stat(selPath); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return fmt.Errorf("%w: inspect format G selection record: %v", driver.ErrFenced{}, err)
	}
	rec, err := gedition.ReadSelectionFile(selPath)
	if err != nil {
		return fmt.Errorf("%w: invalid format G selection record: %v", driver.ErrFenced{}, err)
	}
	if !rec.AllowsWritableLease() {
		return fmt.Errorf("%w: format G target selection state is %q, requires %q", driver.ErrFenced{}, rec.State, gedition.SelectionStateSelected)
	}
	return nil
}

// OpenStrictPreG simulates the exact pre-G SQLite binary startup contract:
// options are refused, and any existing database with a schema_version outside
// {3, 4} fails closed with driver.ErrUnsupported and ZERO mutations to the
// database file (checked read-only before any write or WAL pragma runs).
func OpenStrictPreG(ctx context.Context, cfg driver.Config) (driver.Store, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(cfg.Options) != 0 || cfg.DSN == "" || cfg.DSN == ":memory:" || strings.ContainsRune(cfg.DSN, '\x00') {
		return nil, fmt.Errorf("%w: pre-G sqlite requires a file DSN and no options", driver.ErrUnsupported)
	}
	path := cfg.DSN
	if strings.HasPrefix(path, "file:") {
		u, err := url.Parse(path)
		if err != nil || u.Host != "" || u.RawQuery != "" || u.Fragment != "" {
			return nil, fmt.Errorf("%w: pre-G sqlite accepts local file URIs without parameters", driver.ErrUnsupported)
		}
		path = u.Path
		if path == "" {
			path = u.Opaque
		}
	}
	if path == "" || path == ":memory:" {
		return nil, driver.ErrUnsupported
	}
	absPath, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	if info, statErr := os.Stat(absPath); statErr == nil && info.Size() > 0 {
		resolved, err := filepath.EvalSymlinks(absPath)
		if err != nil {
			return nil, err
		}
		roURL := url.URL{Scheme: "file", Path: resolved}
		roDB, err := sql.Open("sqlite", roURL.String()+"?mode=ro&_pragma=query_only(1)")
		if err != nil {
			return nil, err
		}
		var hasMeta bool
		var version int
		checkErr := roDB.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='meta')`).Scan(&hasMeta)
		if checkErr == nil && hasMeta {
			checkErr = roDB.QueryRowContext(ctx, `SELECT schema_version FROM meta WHERE singleton=1`).Scan(&version)
		}
		_ = roDB.Close()
		if checkErr != nil {
			return nil, checkErr
		}
		if hasMeta && version != schemaVersion && version != streamSchemaVersion {
			return nil, fmt.Errorf("%w: pre-G sqlite rejects schema version %d", driver.ErrUnsupported, version)
		}
	}
	return (Driver{}).Open(ctx, cfg)
}

// RetainedReplay captures one durable replay receipt copied from a predecessor
// SQLite store so the Format-G switch can seal dual-key replay aliases.
type RetainedReplay struct {
	Scope       []byte
	CreatedAt   time.Time
	ExpiresAt   time.Time
	Revision    model.Revision
	RequestHash string
	Response    []byte
	Changeset   []byte
	Finalized   bool
	Pending     bool
}

// PhysicalCopyReport summarizes a quiesced SQLite physical copy into a private
// Format-G (schema_version = 5) target database.
type PhysicalCopyReport struct {
	SourcePath          string
	TargetPath          string
	TargetLockDir       string
	SourceMeta          driver.Meta
	TargetMeta          driver.Meta
	SourceSchemaVersion driver.SchemaVersion
	TargetSchemaVersion driver.SchemaVersion
	Replays             []RetainedReplay
}

// CopyPhysicalToFormatG copies all retained state from a quiesced source SQLite
// store into a brand-new private Format-G (schema_version = 5) target database
// with its own canonical lock directory, without mutating the source database.
func CopyPhysicalToFormatG(ctx context.Context, sourcePath, targetPath string) (*PhysicalCopyReport, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if sourcePath == "" || targetPath == "" {
		return nil, fmt.Errorf("sqlite physical copy: source and target paths are required")
	}
	absSrc, err := filepath.Abs(sourcePath)
	if err != nil {
		return nil, err
	}
	absSrc, err = filepath.EvalSymlinks(absSrc)
	if err != nil {
		return nil, fmt.Errorf("sqlite physical copy: resolve source: %w", err)
	}
	absDst, err := filepath.Abs(targetPath)
	if err != nil {
		return nil, err
	}
	if absSrc == absDst {
		return nil, fmt.Errorf("sqlite physical copy: target path must differ from source path")
	}
	if _, err := os.Stat(absDst); err == nil {
		return nil, fmt.Errorf("sqlite physical copy: target path %q already exists", absDst)
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(absDst), 0o700); err != nil {
		return nil, fmt.Errorf("sqlite physical copy: create target dir: %w", err)
	}

	// Open source strictly read-only so zero writes touch the quiesced source.
	srcURL := url.URL{Scheme: "file", Path: absSrc}
	srcDB, err := sql.Open("sqlite", srcURL.String()+"?mode=ro&_pragma=query_only(1)")
	if err != nil {
		return nil, fmt.Errorf("sqlite physical copy: open source: %w", err)
	}
	defer srcDB.Close()

	srcTx, err := srcDB.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, fmt.Errorf("sqlite physical copy: begin source read tx: %w", err)
	}
	defer srcTx.Rollback()

	srcMeta, err := readMeta(ctx, srcTx)
	if err != nil {
		return nil, fmt.Errorf("sqlite physical copy: read source meta: %w", err)
	}

	// Initialize brand-new target database at Format G (schema_version = 5).
	dstRaw, err := (Driver{}).Open(ctx, driver.Config{
		DSN:     absDst,
		Options: map[string]any{gedition.OptionFormatEdition: gedition.EditionG},
	})
	if err != nil {
		return nil, fmt.Errorf("sqlite physical copy: initialize target format G db: %w", err)
	}
	dstStore := dstRaw.(*Store)
	defer dstStore.Close()

	if dstStore.LockDir() == absSrc+".plug-locks" {
		return nil, fmt.Errorf("sqlite physical copy: target lock directory must be isolated from source")
	}

	var retainedReplays []RetainedReplay
	err = dstStore.immediate(ctx, nil, func(c *sql.Conn) error {
		// Preserve durable store identity, incarnation, head, and floor while
		// stamping schema_version = 5. Active lease stays cleared at epoch 0.
		if _, err := c.ExecContext(ctx,
			`UPDATE meta SET store_id=?, incarnation=?, schema_version=?, head=?, history_floor=? WHERE singleton=1`,
			string(srcMeta.StoreID), srcMeta.Incarnation, formatGSchemaVersion,
			revKey(mustUint(srcMeta.Head)), revKey(mustUint(srcMeta.HistoryFloor)),
		); err != nil {
			return fmt.Errorf("update target meta: %w", err)
		}
		if _, err := c.ExecContext(ctx, `UPDATE active_lease SET epoch=?, token='', holder='', expires=0 WHERE singleton=1`, revKey(0)); err != nil {
			return fmt.Errorf("reset target lease: %w", err)
		}

		// Copy objects.
		if err := copySQLiteTable(ctx, srcTx, c,
			`SELECT key, kind, query_order, query_kind_order FROM objects ORDER BY key`,
			`INSERT INTO objects(key, kind, query_order, query_kind_order) VALUES(?,?,?,?)`, 4); err != nil {
			return fmt.Errorf("copy objects: %w", err)
		}
		// Copy records.
		if err := copySQLiteTable(ctx, srcTx, c,
			`SELECT key, data FROM records ORDER BY key`,
			`INSERT INTO records(key, data) VALUES(?,?)`, 2); err != nil {
			return fmt.Errorf("copy records: %w", err)
		}
		// Copy versions.
		if err := copySQLiteTable(ctx, srcTx, c,
			`SELECT key, rev, base, data, query_fields FROM versions ORDER BY key, rev`,
			`INSERT INTO versions(key, rev, base, data, query_fields) VALUES(?,?,?,?,?)`, 5); err != nil {
			return fmt.Errorf("copy versions: %w", err)
		}
		// Copy key_history.
		if err := copySQLiteTable(ctx, srcTx, c,
			`SELECT key, rev, data FROM key_history ORDER BY key, rev`,
			`INSERT INTO key_history(key, rev, data) VALUES(?,?,?)`, 3); err != nil {
			return fmt.Errorf("copy key_history: %w", err)
		}
		// Copy blobs (source v3 lacks stream_size; v4/v5 carry it).
		var srcHasStreamSize bool
		if err := srcTx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM pragma_table_info('blobs') WHERE name='stream_size')`).Scan(&srcHasStreamSize); err != nil {
			return err
		}
		if srcHasStreamSize {
			if err := copySQLiteTable(ctx, srcTx, c,
				`SELECT hash, rev, data, stream_size FROM blobs ORDER BY hash`,
				`INSERT INTO blobs(hash, rev, data, stream_size) VALUES(?,?,?,?)`, 4); err != nil {
				return fmt.Errorf("copy blobs: %w", err)
			}
			var srcHasChunks bool
			if err := srcTx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='blob_chunks')`).Scan(&srcHasChunks); err != nil {
				return err
			}
			if srcHasChunks {
				if err := copySQLiteTable(ctx, srcTx, c,
					`SELECT hash, ordinal, data FROM blob_chunks ORDER BY hash, ordinal`,
					`INSERT INTO blob_chunks(hash, ordinal, data) VALUES(?,?,?)`, 3); err != nil {
					return fmt.Errorf("copy blob_chunks: %w", err)
				}
			}
		} else {
			if err := copySQLiteTable(ctx, srcTx, c,
				`SELECT hash, rev, data, NULL FROM blobs ORDER BY hash`,
				`INSERT INTO blobs(hash, rev, data, stream_size) VALUES(?,?,?,?)`, 4); err != nil {
				return fmt.Errorf("copy blobs: %w", err)
			}
		}
		// Copy changesets.
		if err := copySQLiteTable(ctx, srcTx, c,
			`SELECT rev, data FROM changesets ORDER BY rev`,
			`INSERT INTO changesets(rev, data) VALUES(?,?)`, 2); err != nil {
			return fmt.Errorf("copy changesets: %w", err)
		}
		// Copy replays and capture them for Format-G dual-key alias sealing.
		replayRows, err := srcTx.QueryContext(ctx, `SELECT scope, created, rev, request_hash, response, changeset, finalized, post, pending FROM replays ORDER BY scope`)
		if err != nil {
			return fmt.Errorf("read replays: %w", err)
		}
		for replayRows.Next() {
			var scope, revText, reqHash string
			var created int64
			var response, changeset, post []byte
			var finalized, pending int
			if err := replayRows.Scan(&scope, &created, &revText, &reqHash, &response, &changeset, &finalized, &post, &pending); err != nil {
				_ = replayRows.Close()
				return fmt.Errorf("scan replay: %w", err)
			}
			if _, err := c.ExecContext(ctx,
				`INSERT INTO replays(scope, created, rev, request_hash, response, changeset, finalized, post, pending) VALUES(?,?,?,?,?,?,?,?,?)`,
				scope, created, revText, reqHash, response, changeset, finalized, post, pending,
			); err != nil {
				_ = replayRows.Close()
				return fmt.Errorf("insert replay: %w", err)
			}
			rev, err := parseRev(revText)
			if err != nil {
				_ = replayRows.Close()
				return fmt.Errorf("parse replay revision: %w", err)
			}
			createdAt := time.Unix(0, created).UTC()
			retainedReplays = append(retainedReplays, RetainedReplay{
				Scope:       []byte(scope),
				CreatedAt:   createdAt,
				ExpiresAt:   createdAt.Add(driver.IdempotencyWindow),
				Revision:    rev,
				RequestHash: reqHash,
				Response:    append([]byte(nil), response...),
				Changeset:   append([]byte(nil), changeset...),
				Finalized:   finalized != 0,
				Pending:     pending != 0,
			})
		}
		if err := replayRows.Err(); err != nil {
			_ = replayRows.Close()
			return fmt.Errorf("iterate replays: %w", err)
		}
		if err := replayRows.Close(); err != nil {
			return err
		}
		// Copy checkpoints, core_sessions, allocator_states.
		if err := copySQLiteTable(ctx, srcTx, c,
			`SELECT key, generation, payload FROM checkpoints ORDER BY key`,
			`INSERT INTO checkpoints(key, generation, payload) VALUES(?,?,?)`, 3); err != nil {
			return fmt.Errorf("copy checkpoints: %w", err)
		}
		if err := copySQLiteTable(ctx, srcTx, c,
			`SELECT id, token_digest, principal_kind, principal_id, expires_at, revoked FROM core_sessions ORDER BY id`,
			`INSERT INTO core_sessions(id, token_digest, principal_kind, principal_id, expires_at, revoked) VALUES(?,?,?,?,?,?)`, 6); err != nil {
			return fmt.Errorf("copy core_sessions: %w", err)
		}
		if err := copySQLiteTable(ctx, srcTx, c,
			`SELECT prefix, data FROM allocator_states ORDER BY prefix`,
			`INSERT INTO allocator_states(prefix, data) VALUES(?,?)`, 2); err != nil {
			return fmt.Errorf("copy allocator_states: %w", err)
		}
		// Copy optional index/projection tables in FK-safe order.
		optionalTables := []struct {
			name string
			sel  string
			ins  string
			cols int
		}{
			{"hierarchy_index_coverage", `SELECT incarnation, branch, format, built_from, certified_through, state FROM hierarchy_index_coverage`, `INSERT INTO hierarchy_index_coverage(incarnation, branch, format, built_from, certified_through, state) VALUES(?,?,?,?,?,?)`, 6},
			{"hierarchy_source_current", `SELECT incarnation, branch, child_key, parent_key, ref, kind, revision, body FROM hierarchy_source_current`, `INSERT INTO hierarchy_source_current(incarnation, branch, child_key, parent_key, ref, kind, revision, body) VALUES(?,?,?,?,?,?,?,?)`, 8},
			{"hierarchy_source_history", `SELECT incarnation, branch, child_key, parent_key, start_revision, end_revision, ref, kind, revision, body FROM hierarchy_source_history`, `INSERT INTO hierarchy_source_history(incarnation, branch, child_key, parent_key, start_revision, end_revision, ref, kind, revision, body) VALUES(?,?,?,?,?,?,?,?,?,?)`, 10},
			{"graph_link_index_coverage", `SELECT incarnation, branch, format, built_from, certified_through, state FROM graph_link_index_coverage`, `INSERT INTO graph_link_index_coverage(incarnation, branch, format, built_from, certified_through, state) VALUES(?,?,?,?,?,?)`, 6},
			{"graph_link_source_current", `SELECT incarnation, branch, source_key, ref, kind, revision, body FROM graph_link_source_current`, `INSERT INTO graph_link_source_current(incarnation, branch, source_key, ref, kind, revision, body) VALUES(?,?,?,?,?,?,?)`, 7},
			{"graph_link_current", `SELECT incarnation, branch, source_key, link_kind, target_key FROM graph_link_current`, `INSERT INTO graph_link_current(incarnation, branch, source_key, link_kind, target_key) VALUES(?,?,?,?,?)`, 5},
			{"graph_link_source_history", `SELECT incarnation, branch, source_key, start_revision, end_revision, ref, kind, revision, body FROM graph_link_source_history`, `INSERT INTO graph_link_source_history(incarnation, branch, source_key, start_revision, end_revision, ref, kind, revision, body) VALUES(?,?,?,?,?,?,?,?,?)`, 9},
			{"graph_link_history", `SELECT incarnation, branch, source_key, start_revision, link_kind, target_key FROM graph_link_history`, `INSERT INTO graph_link_history(incarnation, branch, source_key, start_revision, link_kind, target_key) VALUES(?,?,?,?,?,?)`, 6},
			{"edge_property_epochs", `SELECT incarnation, generation, through_revision, relation_through, ontology_digest, definitions_digest, publication_digest, catalog, providers FROM edge_property_epochs`, `INSERT INTO edge_property_epochs(incarnation, generation, through_revision, relation_through, ontology_digest, definitions_digest, publication_digest, catalog, providers) VALUES(?,?,?,?,?,?,?,?,?)`, 9},
			{"edge_property_endpoints", `SELECT incarnation, generation, anchor_key, admission FROM edge_property_endpoints`, `INSERT INTO edge_property_endpoints(incarnation, generation, anchor_key, admission) VALUES(?,?,?,?)`, 4},
			{"edge_property_facts", `SELECT incarnation, generation, namespace, anchor_key, start_revision, end_revision, bucket_hash, bucket, source_id, target_id FROM edge_property_facts`, `INSERT INTO edge_property_facts(incarnation, generation, namespace, anchor_key, start_revision, end_revision, bucket_hash, bucket, source_id, target_id) VALUES(?,?,?,?,?,?,?,?,?,?)`, 10},
			{"scope_ready_scopes", `SELECT incarnation, generation, scope_key, member_count, max_depth FROM scope_ready_scopes`, `INSERT INTO scope_ready_scopes(incarnation, generation, scope_key, member_count, max_depth) VALUES(?,?,?,?,?)`, 5},
			{"scope_ready_epochs", `SELECT incarnation, generation, source_id, closure_through, rank_through FROM scope_ready_epochs`, `INSERT INTO scope_ready_epochs(incarnation, generation, source_id, closure_through, rank_through) VALUES(?,?,?,?,?)`, 5},
			{"scope_ready_live_order", `SELECT incarnation, generation, scope_key, order_key, member_id, member_type, default_excluded, dynamic, lease_until FROM scope_ready_live_order`, `INSERT INTO scope_ready_live_order(incarnation, generation, scope_key, order_key, member_id, member_type, default_excluded, dynamic, lease_until) VALUES(?,?,?,?,?,?,?,?,?)`, 9},
		}
		for _, tbl := range optionalTables {
			var exists bool
			if err := srcTx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name=?)`, tbl.name).Scan(&exists); err != nil {
				return err
			}
			if !exists {
				continue
			}
			if err := copySQLiteTable(ctx, srcTx, c, tbl.sel, tbl.ins, tbl.cols); err != nil {
				return fmt.Errorf("copy %s: %w", tbl.name, err)
			}
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("sqlite physical copy: %w", err)
	}

	targetMeta, err := dstStore.Meta(ctx)
	if err != nil {
		return nil, err
	}
	return &PhysicalCopyReport{
		SourcePath:          absSrc,
		TargetPath:          dstStore.Path(),
		TargetLockDir:       dstStore.LockDir(),
		SourceMeta:          srcMeta,
		TargetMeta:          targetMeta,
		SourceSchemaVersion: srcMeta.SchemaVersion,
		TargetSchemaVersion: targetMeta.SchemaVersion,
		Replays:             retainedReplays,
	}, nil
}

func copySQLiteTable(ctx context.Context, src *sql.Tx, dst *sql.Conn, selSQL, insSQL string, cols int) error {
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
// full base versions, updates live records and key_history, writes one compact
// control changeset, rebuilds query ranks, and advances meta.head from
// expectedHead to expectedHead+1 on a private Format-G (schema_version=5) DB.
func (s *Store) MaterializeFormatGSwitch(
	ctx context.Context,
	expectedHead model.Revision,
	rows []FormatGSwitchRecord,
	controlChangeset model.Changeset,
) (model.Changeset, error) {
	if err := s.check(ctx); err != nil {
		return model.Changeset{}, err
	}
	var published model.Changeset
	err := s.immediate(ctx, nil, func(c *sql.Conn) error {
		m, err := readMeta(ctx, c)
		if err != nil {
			return err
		}
		if m.SchemaVersion != formatGSchemaVersion {
			return fmt.Errorf("%w: Format-G switch materialization requires schema_version=%d, got %d", driver.ErrUnsupported, formatGSchemaVersion, m.SchemaVersion)
		}
		if m.Head.String() != expectedHead.String() {
			return fmt.Errorf("%w: Format-G switch expected head %s, observed %s", driver.ErrConflict, expectedHead, m.Head)
		}
		headNum, err := m.Head.Uint64()
		if err != nil || headNum == math.MaxUint64 {
			return fmt.Errorf("sqlite: revision space exhausted")
		}
		nextRev := model.Natural64(headNum + 1)
		nextRevText := revKey(headNum + 1)

		cs := controlChangeset
		cs.Branch = model.Natural64(0)
		cs.Revision = nextRev
		cs.Incarnation = m.Incarnation
		if cs.Kind == "" {
			cs.Kind = model.ChangesetMigration
		}
		if cs.Time.IsZero() {
			cs.Time = s.now().UTC()
		}
		if cs.Chain == nil {
			cs.Chain = []string{}
		}
		if cs.Changes == nil {
			cs.Changes = []model.ChangeRecord{}
		}

		// Prepare statements once so 50,001-row switches run in a single fast pass.
		stmtUpsertRec, err := c.PrepareContext(ctx, `INSERT INTO records(key,data) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET data=excluded.data`)
		if err != nil {
			return err
		}
		defer stmtUpsertRec.Close()
		stmtDelRec, err := c.PrepareContext(ctx, `DELETE FROM records WHERE key=?`)
		if err != nil {
			return err
		}
		defer stmtDelRec.Close()
		stmtObj, err := c.PrepareContext(ctx, `INSERT OR IGNORE INTO objects(key,kind) VALUES(?,?)`)
		if err != nil {
			return err
		}
		defer stmtObj.Close()
		stmtVer, err := c.PrepareContext(ctx, `INSERT INTO versions(key,rev,base,data,query_fields) VALUES(?,?,1,?,?)`)
		if err != nil {
			return err
		}
		defer stmtVer.Close()
		stmtHist, err := c.PrepareContext(ctx, `INSERT INTO key_history(key,rev,data) VALUES(?,?,?) ON CONFLICT(key,rev) DO UPDATE SET data=excluded.data`)
		if err != nil {
			return err
		}
		defer stmtHist.Close()

		for _, row := range rows {
			rec := row.Record
			if rec.Ref.IsID() && rec.Ref.Branch.IsZero() {
				rec.Ref.Branch = model.Natural64(0)
			}
			rec.Revision = nextRev
			id, err := recordKey(rec.Ref)
			if err != nil {
				return err
			}
			if row.Deleted {
				if _, err := stmtDelRec.ExecContext(ctx, id); err != nil {
					return err
				}
			} else {
				recJSON, err := json.Marshal(rec)
				if err != nil {
					return err
				}
				if _, err := stmtUpsertRec.ExecContext(ctx, id, recJSON); err != nil {
					return err
				}
			}
			if _, err := stmtObj.ExecContext(ctx, id, rec.Kind); err != nil {
				return err
			}
			ver := driver.Version{
				Ref:       rec.Ref,
				Revision:  nextRev,
				Base:      true,
				CreatedAt: cs.Time,
				Principal: cs.Principal,
				Deleted:   row.Deleted,
			}
			if !row.Deleted {
				ver.Body = append([]byte(nil), rec.Body...)
			}
			verJSON, err := json.Marshal(ver)
			if err != nil {
				return err
			}
			qf, err := historicalQueryFields(verJSON, false)
			if err != nil {
				return err
			}
			if _, err := stmtVer.ExecContext(ctx, id, nextRevText, verJSON, string(qf)); err != nil {
				return err
			}
			refCopy := rec.Ref
			lockState := driver.LockState{
				Key:      driver.LockKey{Kind: driver.LockRecord, Ref: &refCopy},
				Revision: nextRev,
				Present:  !row.Deleted,
			}
			stateJSON, err := json.Marshal(lockState)
			if err != nil {
				return err
			}
			if _, err := stmtHist.ExecContext(ctx, id, nextRevText, stateJSON); err != nil {
				return err
			}
		}

		if err := rebuildQueryOrder(ctx, c); err != nil {
			return err
		}
		targetMeta := m
		targetMeta.Head = nextRev
		if err := (&transaction{reader: &reader{meta: m}}).publishAllocatorJournal(ctx, c, targetMeta, false); err != nil {
			return err
		}
		csJSON, err := json.Marshal(cs)
		if err != nil {
			return err
		}
		if _, err := c.ExecContext(ctx, `INSERT INTO changesets(rev,data) VALUES(?,?)`, nextRevText, csJSON); err != nil {
			return err
		}
		if _, err := c.ExecContext(ctx, `UPDATE meta SET head=? WHERE singleton=1`, nextRevText); err != nil {
			return err
		}
		published = cs
		return nil
	})
	if err != nil {
		return model.Changeset{}, err
	}
	return published, nil
}
