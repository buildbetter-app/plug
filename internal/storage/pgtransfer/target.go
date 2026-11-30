package pgtransfer

import (
	"context"
	"database/sql"
	sqldriver "database/sql/driver"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"

	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/buildbetter-app/plugs/internal/storage/postgres"
)

const (
	defaultBatchRows  = 1000
	defaultBatchBytes = 8 << 20
	// maxParams stays below PostgreSQL's 65535 bind parameter limit.
	maxParams = 60000
	// defaultFenceTimeout bounds how long the import retries to fence a target
	// that another session briefly holds.
	defaultFenceTimeout = 15 * time.Second
	// defaultProvisionTimeout bounds the stock driver's schema initialization,
	// which waits on the migration lock, so a target another session is
	// migrating or importing into is reported busy instead of waited on forever.
	defaultProvisionTimeout = 2 * time.Minute
	// importLockWait bounds every lock wait the import makes once it holds the
	// fence; nothing else may touch the target then, so a longer wait means a
	// foreign session and the transfer is rolled back as busy.
	importLockWait = 30 * time.Second
	// migrationLock is the stock driver's database-local migration lock key
	// (postgres/store.go, Store.initialize). Every stock Open takes it before it
	// runs a schema statement, so holding it excludes stock DDL and backfill.
	migrationLock = "58193481276901"
)

// targetDataTables are every PostgreSQL table that holds Plug data. The target
// must hold no row in any of them. meta and lease are checked separately, and
// locks holds only placeholders the stock driver recreates on demand.
var targetDataTables = []string{
	"records", "versions", "states", "blobs", "changesets", "receipts", "checkpoints", "core_sessions",
	"allocator_states", "hierarchy_index_coverage", "hierarchy_source_current", "hierarchy_source_history",
	"graph_link_index_coverage", "graph_link_source_current", "graph_link_current", "graph_link_source_history",
	"graph_link_history", "edge_property_epochs", "edge_property_endpoints", "edge_property_facts",
}

// ownedRelations are the only relations the stock driver's schema statements
// create in plug_postgres. Anything else in that schema is unexpected.
var ownedRelations = func() map[string]bool {
	owned := map[string]bool{"meta": true, "lease": true, "locks": true}
	for _, table := range targetDataTables {
		owned[table] = true
	}
	return owned
}()

type queryer interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}

func sqlState(err error) string {
	var state interface{ SQLState() string }
	if errors.As(err, &state) {
		return state.SQLState()
	}
	return ""
}

// The target connection reports whether COMMIT reached the driver, which is the
// line between a refusal that is certain and an outcome that is unknown. This
// mirrors the stock PostgreSQL driver's own commit accounting.
type commitEntryKey struct{}

type entryConnector struct{ sqldriver.Connector }

func (c entryConnector) Connect(ctx context.Context) (sqldriver.Conn, error) {
	conn, err := c.Connector.Connect(ctx)
	if err != nil {
		return nil, err
	}
	return &entryConn{Conn: conn.(*stdlib.Conn)}, nil
}

type entryConn struct{ *stdlib.Conn }

func (c *entryConn) BeginTx(ctx context.Context, opts sqldriver.TxOptions) (sqldriver.Tx, error) {
	tx, err := c.Conn.BeginTx(ctx, opts)
	if err != nil {
		return nil, err
	}
	if entered, ok := ctx.Value(commitEntryKey{}).(*bool); ok {
		return entryTx{Tx: tx, entered: entered}, nil
	}
	return tx, nil
}

type entryTx struct {
	sqldriver.Tx
	entered *bool
}

func (tx entryTx) Commit() error {
	*tx.entered = true
	return tx.Tx.Commit()
}

// classifyCommit decides whether a failed COMMIT left the target unchanged, and
// errs toward "unknown": a wrongly unknown outcome costs one verify run, while a
// wrongly certain one could hide a published transfer. The server reports 40003
// (statement completion unknown) and 08007 (transaction resolution unknown) when
// it cannot say, and every class 08 connection exception, class 57 operator
// intervention (administrator shutdown, crash shutdown, cannot connect now),
// class 58 system error and class XX internal error leaves the outcome open, as
// does any error the server marked FATAL or PANIC and a code that is not a
// well-formed SQLSTATE. A failure after COMMIT reached the driver that carries no
// SQLSTATE is unknown too. Every other SQLSTATE (a serialization failure or a
// constraint violation, say), a cancellation before COMMIT was sent, a finished
// transaction, a commit pgx itself rolled back and a request that was never
// written are certain refusals.
func classifyCommit(err error, entered bool) (definite bool) {
	if state := sqlState(err); state != "" {
		return !commitOutcomeOpen(err, state)
	}
	return !entered || errors.Is(err, sql.ErrTxDone) || errors.Is(err, pgx.ErrTxCommitRollback) || pgconn.SafeToRetry(err)
}

func commitOutcomeOpen(err error, state string) bool {
	if !validSQLState(state) || state == "40003" {
		return true
	}
	switch state[:2] {
	case "08", "57", "58", "XX":
		return true
	}
	var server *pgconn.PgError
	if errors.As(err, &server) {
		for _, severity := range []string{server.Severity, server.SeverityUnlocalized} {
			if s := strings.ToUpper(severity); s == "FATAL" || s == "PANIC" {
				return true
			}
		}
	}
	return false
}

func openTargetDB(dsn string) (*sql.DB, error) {
	if dsn == "" {
		return nil, fmt.Errorf("pgtransfer: a PostgreSQL connection string is required")
	}
	// Parse errors can echo parts of the string; report none of them.
	if _, err := pgconn.ParseConfig(dsn); err != nil {
		return nil, fmt.Errorf("pgtransfer: invalid PostgreSQL connection string")
	}
	connector, err := stdlib.GetDefaultDriver().(sqldriver.DriverContext).OpenConnector(dsn)
	if err != nil {
		return nil, fmt.Errorf("pgtransfer: invalid PostgreSQL connection string")
	}
	db := sql.OpenDB(entryConnector{Connector: connector})
	db.SetMaxOpenConns(4)
	return db, nil
}

func qualified(table string) string { return "plug_postgres." + qi(table) }

// inspectCatalog reads, without locking or writing, what the target database
// holds. It refuses a database with a table the Plug driver does not own, and a
// Plug schema with a relation, trigger or rule its schema statements never
// create. It returns the owned tables that already exist. Views and sequences
// outside the Plug schema, such as an extension's, are ignored.
func inspectCatalog(ctx context.Context, q queryer) (map[string]bool, error) {
	var schema, name string
	err := q.QueryRowContext(ctx, `SELECT n.nspname, c.relname FROM pg_class AS c JOIN pg_namespace AS n ON n.oid=c.relnamespace
 WHERE c.relkind IN ('r','p') AND n.nspname NOT IN ('pg_catalog','information_schema','plug_postgres')
 AND n.nspname NOT LIKE 'pg\_toast%' AND n.nspname NOT LIKE 'pg\_temp\_%' ORDER BY 1, 2 LIMIT 1`).Scan(&schema, &name)
	if err == nil {
		return nil, wrapKind(ErrTargetUnexpected, "table %s.%s is not a Plug object; transfer into a dedicated, empty database", schema, name)
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return nil, safeErr("inspect target catalog", err)
	}
	rows, err := q.QueryContext(ctx, `SELECT c.relname, c.relkind::text FROM pg_class AS c JOIN pg_namespace AS n ON n.oid=c.relnamespace
 WHERE n.nspname='plug_postgres' AND c.relkind IN ('r','p','v','m','f','S') ORDER BY 1`)
	if err != nil {
		return nil, safeErr("inspect target schema", err)
	}
	existing := map[string]bool{}
	for rows.Next() {
		var kind string
		if err = rows.Scan(&name, &kind); err != nil {
			_ = rows.Close()
			return nil, safeErr("inspect target schema", err)
		}
		if kind != "r" || !ownedRelations[name] {
			_ = rows.Close()
			return nil, wrapKind(ErrTargetUnexpected, "relation plug_postgres.%s (kind %s) is not created by the Plug schema", name, kind)
		}
		existing[name] = true
	}
	if err = rows.Err(); err != nil {
		_ = rows.Close()
		return nil, safeErr("inspect target schema", err)
	}
	if err = rows.Close(); err != nil {
		return nil, safeErr("inspect target schema", err)
	}
	err = q.QueryRowContext(ctx, `SELECT t.tgname FROM pg_trigger AS t JOIN pg_class AS c ON c.oid=t.tgrelid JOIN pg_namespace AS n ON n.oid=c.relnamespace
 WHERE n.nspname='plug_postgres' AND NOT t.tgisinternal ORDER BY 1 LIMIT 1`).Scan(&name)
	if err == nil {
		return nil, wrapKind(ErrTargetUnexpected, "trigger %q on a Plug table", name)
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return nil, safeErr("inspect target triggers", err)
	}
	err = q.QueryRowContext(ctx, `SELECT r.rulename FROM pg_rewrite AS r JOIN pg_class AS c ON c.oid=r.ev_class JOIN pg_namespace AS n ON n.oid=c.relnamespace
 WHERE n.nspname='plug_postgres' AND r.rulename <> '_RETURN' ORDER BY 1 LIMIT 1`).Scan(&name)
	if err == nil {
		return nil, wrapKind(ErrTargetUnexpected, "rule %q on a Plug table", name)
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return nil, safeErr("inspect target rules", err)
	}
	return existing, nil
}

// checkEmpty proves every owned data table that exists holds no row and that
// the store row, if present, has a zero head and history floor.
func checkEmpty(ctx context.Context, q queryer, existing map[string]bool) error {
	for _, table := range targetDataTables {
		if !existing[table] {
			continue
		}
		var occupied bool
		if err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM `+qualified(table)+`)`).Scan(&occupied); err != nil {
			return safeErr("inspect target table "+table, err)
		}
		if occupied {
			return wrapKind(ErrTargetNotEmpty, "table %s holds rows", table)
		}
	}
	if existing["meta"] {
		var head, floor string
		err := q.QueryRowContext(ctx, `SELECT head::text, history_floor::text FROM plug_postgres.meta WHERE singleton`).Scan(&head, &floor)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return safeErr("inspect target store row", err)
		}
		if err == nil && (head != "0" || floor != "0") {
			return wrapKind(ErrTargetNotEmpty, "store head is %s and history floor is %s", head, floor)
		}
	}
	return nil
}

// openStock opens the target with the stock driver, as a cold start does, bounded
// so a migration lock another session holds is reported busy instead of waited on
// without end. The context only bounds the initialization; the returned store does
// not depend on it.
func openStock(ctx context.Context, dsn, phase string) (*postgres.Store, error) {
	openCtx, cancel := context.WithTimeout(ctx, defaultProvisionTimeout)
	defer cancel()
	store, err := postgres.Open(openCtx, driver.Config{DSN: dsn})
	if err != nil {
		// Only this function's own bound means "busy": a connect timeout the DSN
		// asked for also wraps a deadline error, and is a connection failure.
		if ctx.Err() == nil && openCtx.Err() != nil {
			return nil, wrapKind(ErrTargetBusy, "%s did not finish within %s; another session may hold the migration lock", phase, defaultProvisionTimeout)
		}
		return nil, safeErr(phase, err)
	}
	return store, nil
}

// provisionTarget makes sure the target has the Plug schema, without running any
// stock DDL or backfill against an occupied, leased or unexpected database.
//
// It first inspects the catalog, every existing owned table and the lease,
// read-only, while holding the stock migration lock so that no stock Open runs
// schema statements beside it, and only then lets the stock driver initialize the
// schema, exactly as a cold server start does, on a database proven to hold no
// Plug data and no live lease. The inspection, the stock Open and the import are
// separate transactions: the migration lock serializes this tool's own
// invocations and every stock Open with one another, and the import re-proves
// emptiness under its own locks, but nothing here can stop an unrelated session
// from writing between the steps or from running DDL that does not take the
// migration lock. The target must be a dedicated, isolated database from before
// this step, or one an earlier isolated run already provisioned (a rollback or a
// cancellation leaves the schema in place), so the import meets no schema
// statement.
func provisionTarget(ctx context.Context, dsn string, fence time.Duration) error {
	if fence <= 0 {
		fence = defaultFenceTimeout
	}
	db, err := openTargetDB(dsn)
	if err != nil {
		return err
	}
	err = inspectProvisioning(ctx, db, fence)
	_ = db.Close()
	if err != nil {
		return err
	}
	store, err := openStock(ctx, dsn, "initialize target schema")
	if err != nil {
		return err
	}
	if err = store.Close(); err != nil {
		return safeErr("close the initializing driver", err)
	}
	return nil
}

// inspectProvisioning retries the pre-Open inspection while the migration lock or
// a table is busy, up to fence, then reports the target busy.
func inspectProvisioning(ctx context.Context, db *sql.DB, fence time.Duration) error {
	deadline := time.Now().Add(fence)
	for {
		err := inspectOnce(ctx, db, lockWait(deadline))
		if !errors.Is(err, errBusy) {
			return err
		}
		if ctx.Err() != nil {
			return safeErr("inspect the target", ctx.Err())
		}
		if time.Now().After(deadline) {
			return wrapKind(ErrTargetBusy, "another session held the migration lock or a target table for more than %s; stop every other session on the target and retry", fence)
		}
		select {
		case <-ctx.Done():
			return safeErr("inspect the target", ctx.Err())
		case <-time.After(50 * time.Millisecond):
		}
	}
}

func inspectOnce(ctx context.Context, db *sql.DB, wait time.Duration) error {
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted, ReadOnly: true})
	if err != nil {
		return safeErr("begin the target inspection", err)
	}
	defer tx.Rollback()
	if err = takeMigrationLock(ctx, tx, wait); err != nil {
		return err
	}
	existing, err := inspectCatalog(ctx, tx)
	if err == nil {
		err = checkEmpty(ctx, tx, existing)
	}
	if err == nil && existing["lease"] {
		err = checkLeaseIdle(ctx, tx)
	}
	if lockBusy(err) {
		return errBusy
	}
	return err
}

// checkLeaseIdle refuses a target whose lease row is held and unexpired. It
// reads without locking: the import re-checks under its own row lock.
func checkLeaseIdle(ctx context.Context, q queryer) error {
	var epoch, owner string
	var live bool
	err := q.QueryRowContext(ctx, `SELECT epoch::text, owner, expires > clock_timestamp() FROM plug_postgres.lease WHERE singleton`).Scan(&epoch, &owner, &live)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return safeErr("inspect target lease", err)
	}
	return leaseHeld(epoch, owner, live)
}

func leaseHeld(epoch, owner string, live bool) error {
	if owner != "" && live {
		return wrapKind(ErrTargetNotEmpty, "a server holds the lease at epoch %s", epoch)
	}
	return nil
}

var errBusy = errors.New("pgtransfer: fence is busy")

// busyState reports a SQLSTATE that means "another session is in the way": 55P03
// (lock not available, including a lock_timeout expiry) and 40P01 (deadlock
// detected, which rolled this transaction back and so is safe to retry).
func busyState(state string) bool { return state == "55P03" || state == "40P01" }

func lockBusy(err error) bool {
	return err != nil && (busyState(sqlState(err)) || busyState(safeState(err)))
}

// fenceErr reduces a failure while fencing: contention is errBusy, anything else
// is a safe diagnostic.
func fenceErr(phase string, err error) error {
	if lockBusy(err) {
		return errBusy
	}
	return safeErr(phase, err)
}

// publishErr reduces a failure while publishing under the fence. Once the fence
// is held nothing else may touch the target, so a lock that stays unavailable for
// importLockWait, or a deadlock, means a foreign session: the transfer is rolled
// back and reported busy.
func publishErr(phase string, err error) error {
	if lockBusy(err) {
		return wrapKind(ErrTargetBusy, "a lock on the target was not available while trying to %s; the transfer was rolled back, stop every other session on the target and retry", phase)
	}
	return safeErr(phase, err)
}

// lockWait is the per-statement lock wait for one fencing attempt: what is left of
// the fence budget, never under 100 ms and never over 10 s.
func lockWait(deadline time.Time) time.Duration {
	wait := time.Until(deadline)
	if wait < 100*time.Millisecond {
		wait = 100 * time.Millisecond
	}
	if wait > 10*time.Second {
		wait = 10 * time.Second
	}
	return wait
}

// setLockTimeout bounds every lock wait the rest of the transaction makes, so no
// acquisition, including the ordinary SELECT and INSERT that NOWAIT does not
// cover, can wait without end behind another session's DDL.
func setLockTimeout(ctx context.Context, tx *sql.Tx, wait time.Duration) error {
	ms := wait.Milliseconds()
	if ms < 100 {
		ms = 100
	}
	_, err := tx.ExecContext(ctx, "SET LOCAL lock_timeout = "+strconv.FormatInt(ms, 10))
	return err
}

// takeMigrationLock bounds lock waits, then takes the stock driver's migration
// lock without waiting, for the life of the transaction. It is the first
// statement of every transaction that reads or writes the target, before any
// table lock, so it can never be part of a lock cycle: a stock Open that holds it
// is running schema statements and the caller backs off with errBusy, and a stock
// Open that wants it waits here without touching any table.
func takeMigrationLock(ctx context.Context, tx *sql.Tx, wait time.Duration) error {
	if err := setLockTimeout(ctx, tx, wait); err != nil {
		return fenceErr("bound the target lock wait", err)
	}
	var got bool
	if err := tx.QueryRowContext(ctx, `SELECT pg_try_advisory_xact_lock(`+migrationLock+`)`).Scan(&got); err != nil {
		return fenceErr("take the migration lock", err)
	}
	if !got {
		return errBusy
	}
	return nil
}

// fenceTarget makes this transaction the only writer, then proves the target
// empty. It first takes the migration lock, so no stock Open can run schema
// statements against the tables it is about to touch, then every other
// acquisition is NOWAIT, so no order against a live server can deadlock: a
// session that holds anything out of order makes the attempt fail at once with
// errBusy and the caller rolls back and retries. Statements NOWAIT does not
// cover, such as the reads that prove emptiness, wait at most the lock timeout
// set here and then also fail busy. The order is the driver's canonical one: the
// Head row, the checkpoint gate (with core_sessions and receipts), then the lease
// row, held exclusively through COMMIT. The lease epoch it returns is read from
// that locked row. A target with any Plug data, a nonzero head or floor, or a
// held lease is refused before anything is written.
func fenceTarget(ctx context.Context, tx *sql.Tx, wait time.Duration) (uint64, error) {
	if err := takeMigrationLock(ctx, tx, wait); err != nil {
		return 0, err
	}
	var head, floor string
	err := tx.QueryRowContext(ctx, `SELECT head::text, history_floor::text FROM plug_postgres.meta WHERE singleton FOR UPDATE NOWAIT`).Scan(&head, &floor)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, fmt.Errorf("pgtransfer: the target has no store row; it was not initialized")
	}
	if err != nil {
		return 0, fenceErr("lock the target head", err)
	}
	// SHARE on checkpoints excludes every checkpoint writer, including a first
	// insert of an unseen key, before emptiness is read. core_sessions and
	// receipts are locked in the same statement for the same reason.
	if _, err = tx.ExecContext(ctx, `LOCK TABLE plug_postgres.checkpoints, plug_postgres.core_sessions, plug_postgres.receipts IN SHARE MODE NOWAIT`); err != nil {
		return 0, fenceErr("fence the target tables", err)
	}
	var epoch, owner string
	var live bool
	err = tx.QueryRowContext(ctx, `SELECT epoch::text, owner, expires > clock_timestamp() FROM plug_postgres.lease WHERE singleton FOR UPDATE NOWAIT`).Scan(&epoch, &owner, &live)
	if err != nil {
		return 0, fenceErr("lock the target lease", err)
	}
	if head != "0" || floor != "0" {
		return 0, wrapKind(ErrTargetNotEmpty, "store head is %s and history floor is %s", head, floor)
	}
	if err = leaseHeld(epoch, owner, live); err != nil {
		return 0, err
	}
	existing, err := inspectCatalog(ctx, tx)
	if err != nil {
		if lockBusy(err) {
			return 0, errBusy
		}
		return 0, err
	}
	for name := range ownedRelations {
		if !existing[name] {
			return 0, fmt.Errorf("pgtransfer: target relation %s is missing; the schema was not initialized", name)
		}
	}
	if err = checkEmpty(ctx, tx, existing); err != nil {
		if lockBusy(err) {
			return 0, errBusy
		}
		return 0, err
	}
	n, err := strconv.ParseUint(epoch, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("pgtransfer: target lease epoch %q: %w", epoch, err)
	}
	// The fence is held. Publishing waits at most importLockWait on any lock.
	if err = setLockTimeout(ctx, tx, importLockWait); err != nil {
		return 0, fenceErr("bound the import lock wait", err)
	}
	return n, nil
}

// beginFenced opens the import transaction and fences the target, retrying a
// busy fence from scratch (rollback, back off, begin again) until timeout. The
// returned transaction holds the migration lock, the Head row, the checkpoint
// gate and the lease row.
func beginFenced(ctx context.Context, db *sql.DB, timeout time.Duration, entered *bool) (*sql.Tx, uint64, error) {
	if timeout <= 0 {
		timeout = defaultFenceTimeout
	}
	deadline := time.Now().Add(timeout)
	txCtx := context.WithValue(ctx, commitEntryKey{}, entered)
	for {
		tx, err := db.BeginTx(txCtx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
		if err != nil {
			return nil, 0, safeErr("begin the target transaction", err)
		}
		epoch, err := fenceTarget(ctx, tx, lockWait(deadline))
		if err == nil {
			return tx, epoch, nil
		}
		_ = tx.Rollback()
		if !errors.Is(err, errBusy) {
			return nil, 0, err
		}
		if ctx.Err() != nil {
			return nil, 0, safeErr("fence the target", ctx.Err())
		}
		if time.Now().After(deadline) {
			return nil, 0, wrapKind(ErrTargetBusy, "another session held the migration lock, the Head row, a checkpoint gate, the lease or a target table for more than %s; stop every writer on the target and retry", timeout)
		}
		select {
		case <-ctx.Done():
			return nil, 0, safeErr("fence the target", ctx.Err())
		case <-time.After(50 * time.Millisecond):
		}
	}
}

// AssertTargetEmpty initializes the target schema if needed, then proves it
// holds no Plug data and no live lease, without writing any. It returns an error
// satisfying errors.Is(err, ErrTargetNotEmpty) when it does. An occupied, leased
// or unexpected database is refused before any schema statement runs.
func AssertTargetEmpty(ctx context.Context, dsn string) error {
	if err := provisionTarget(ctx, dsn, 0); err != nil {
		return err
	}
	db, err := openTargetDB(dsn)
	if err != nil {
		return err
	}
	defer db.Close()
	var entered bool
	tx, _, err := beginFenced(ctx, db, 0, &entered)
	if err != nil {
		return err
	}
	return tx.Rollback()
}

func insertArg(c colSpec, v cell) (any, error) {
	if v.null {
		return nil, nil
	}
	switch c.kind {
	case kBytes:
		if v.b == nil {
			return []byte{}, nil
		}
		return v.b, nil
	case kText, kNum, kJSON:
		return string(v.b), nil
	case kBool:
		return len(v.b) == 1 && v.b[0] == '1', nil
	case kTime:
		us, err := strconv.ParseInt(string(v.b), 10, 64)
		if err != nil {
			return nil, err
		}
		return time.UnixMicro(us).UTC(), nil
	}
	return nil, fmt.Errorf("column %s has an unknown kind", c.name)
}

// inserter publishes canonical rows in bounded multi-row INSERT statements. A
// row that would push the pending bytes over the bound first flushes what is
// already pending, so a batch exceeds the bound only by one whole oversized row.
type inserter struct {
	tx       *sql.Tx
	p        plane
	rowsMax  int
	bytesMax int
	pending  []row
	bytes    int
	total    uint64
	after    func(total uint64)
}

func newInserter(tx *sql.Tx, p plane, rows, bytes int, after func(uint64)) *inserter {
	if rows <= 0 {
		rows = defaultBatchRows
	}
	if bytes <= 0 {
		bytes = defaultBatchBytes
	}
	if per := maxParams / len(p.cols); rows > per {
		rows = per
	}
	return &inserter{tx: tx, p: p, rowsMax: rows, bytesMax: bytes, after: after}
}

func (in *inserter) add(ctx context.Context, r row) error {
	size := r.size()
	if len(in.pending) > 0 && in.bytes+size > in.bytesMax {
		if err := in.flush(ctx); err != nil {
			return err
		}
	}
	in.pending = append(in.pending, r)
	in.bytes += size
	if len(in.pending) >= in.rowsMax || in.bytes >= in.bytesMax {
		return in.flush(ctx)
	}
	return nil
}

func (in *inserter) flush(ctx context.Context) error {
	if len(in.pending) == 0 {
		return nil
	}
	var sb strings.Builder
	sb.WriteString("INSERT INTO " + qualified(in.p.dst) + " (")
	for i, c := range in.p.cols {
		if i > 0 {
			sb.WriteByte(',')
		}
		sb.WriteString(qi(c.name))
	}
	sb.WriteString(") VALUES ")
	args := make([]any, 0, len(in.pending)*len(in.p.cols))
	n := 0
	for i, r := range in.pending {
		if i > 0 {
			sb.WriteByte(',')
		}
		sb.WriteByte('(')
		for j, c := range in.p.cols {
			if j > 0 {
				sb.WriteByte(',')
			}
			n++
			sb.WriteString("$" + strconv.Itoa(n))
			if c.kind == kJSON {
				sb.WriteString("::jsonb")
			}
			arg, err := insertArg(c, r[j])
			if err != nil {
				return fmt.Errorf("pgtransfer: plane %s column %s: %w", in.p.name, c.name, err)
			}
			args = append(args, arg)
		}
		sb.WriteByte(')')
	}
	if _, err := in.tx.ExecContext(ctx, sb.String(), args...); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return publishErr("publish plane "+in.p.name, err)
	}
	in.total += uint64(len(in.pending))
	// Release the rows and their bytes before the next batch accumulates.
	for i := range in.pending {
		in.pending[i] = nil
	}
	in.pending = in.pending[:0]
	in.bytes = 0
	if in.after != nil {
		in.after(in.total)
	}
	return nil
}

func targetSelect(p plane) string {
	exprs := make([]string, len(p.cols))
	for i, c := range p.cols {
		exprs[i] = qi(c.name)
		if c.kind == kNum || c.kind == kJSON {
			exprs[i] += "::text"
		}
	}
	return "SELECT " + strings.Join(exprs, ", ") + " FROM " + qualified(p.dst)
}

// streamTarget reads every row of p from PostgreSQL as canonical rows.
func streamTarget(ctx context.Context, q queryer, p plane, emit func(row) error) error {
	rows, err := q.QueryContext(ctx, targetSelect(p))
	if err != nil {
		return safeErr("read plane "+p.name+" from the target", err)
	}
	defer rows.Close()
	convert := genericConvert(p.cols)
	raw := make([]any, len(p.cols))
	dest := make([]any, len(p.cols))
	for i := range raw {
		dest[i] = &raw[i]
	}
	for rows.Next() {
		if err = ctx.Err(); err != nil {
			return err
		}
		for i := range raw {
			raw[i] = nil
		}
		if err = rows.Scan(dest...); err != nil {
			return safeErr("scan plane "+p.name+" from the target", err)
		}
		converted, err := convert(append([]any(nil), raw...))
		if err != nil {
			return fmt.Errorf("pgtransfer: plane %s target row: %w", p.name, err)
		}
		if err = emit(converted); err != nil {
			return err
		}
	}
	if err = rows.Err(); err != nil {
		return safeErr("read plane "+p.name+" from the target", err)
	}
	return nil
}
