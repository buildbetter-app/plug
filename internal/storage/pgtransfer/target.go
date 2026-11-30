package pgtransfer

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	// Registers the "pgx" database/sql driver.
	_ "github.com/jackc/pgx/v5/stdlib"

	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/buildbetter-app/plugs/internal/storage/postgres"
)

const (
	defaultBatchRows  = 1000
	defaultBatchBytes = 8 << 20
	// maxParams stays below PostgreSQL's 65535 bind parameter limit.
	maxParams = 60000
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

func openTargetDB(dsn string) (*sql.DB, error) {
	if dsn == "" {
		return nil, fmt.Errorf("pgtransfer: a PostgreSQL connection string is required")
	}
	if _, err := pgconn.ParseConfig(dsn); err != nil {
		// pgx parse errors can echo parts of the string; report none of them.
		return nil, fmt.Errorf("pgtransfer: invalid PostgreSQL connection string")
	}
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		return nil, fmt.Errorf("pgtransfer: cannot open the PostgreSQL target %s", RedactDSN(dsn))
	}
	db.SetMaxOpenConns(4)
	return db, nil
}

// ensureSchema initializes the target with the stock driver, exactly as a cold
// server start would, then closes it. It creates the schema and the singleton
// meta and lease rows, and writes no Plug data.
func ensureSchema(ctx context.Context, dsn string) error {
	store, err := postgres.Open(ctx, driver.Config{DSN: dsn})
	if err != nil {
		return fmt.Errorf("pgtransfer: the stock driver cannot initialize the target %s: %w", RedactDSN(dsn), err)
	}
	return store.Close()
}

func qualified(table string) string { return "plug_postgres." + qi(table) }

// fenceTarget makes this transaction the only writer, then proves the target
// empty. Locks follow the driver's canonical order: Head, then the checkpoints
// table gate, then every other table. A target with any Plug data, a nonzero
// head or floor, or a held lease is refused before anything is written. It
// returns the target's current lease epoch.
func fenceTarget(ctx context.Context, tx *sql.Tx) (uint64, error) {
	var head, floor string
	err := tx.QueryRowContext(ctx, `SELECT head::text, history_floor::text FROM plug_postgres.meta WHERE singleton FOR UPDATE`).Scan(&head, &floor)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, fmt.Errorf("pgtransfer: the target has no store row; it was not initialized")
	}
	if err != nil {
		return 0, fmt.Errorf("pgtransfer: cannot lock the target head: %w", err)
	}
	// SHARE on checkpoints excludes every checkpoint writer, including a first
	// insert of an unseen key, before emptiness is read. core_sessions and
	// receipts are locked in the same statement for the same reason.
	if _, err = tx.ExecContext(ctx, `LOCK TABLE plug_postgres.checkpoints, plug_postgres.core_sessions, plug_postgres.receipts IN SHARE MODE`); err != nil {
		return 0, fmt.Errorf("pgtransfer: cannot fence the target: %w", err)
	}
	if head != "0" || floor != "0" {
		return 0, wrapKind(ErrTargetNotEmpty, "store head is %s and history floor is %s", head, floor)
	}
	var epoch, owner string
	var live bool
	if err = tx.QueryRowContext(ctx, `SELECT epoch::text, owner, expires > clock_timestamp() FROM plug_postgres.lease WHERE singleton`).Scan(&epoch, &owner, &live); err != nil {
		return 0, fmt.Errorf("pgtransfer: cannot read the target lease: %w", err)
	}
	if owner != "" && live {
		return 0, wrapKind(ErrTargetNotEmpty, "a server holds the lease at epoch %s", epoch)
	}
	for _, table := range targetDataTables {
		var occupied bool
		if err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM `+qualified(table)+`)`).Scan(&occupied); err != nil {
			return 0, fmt.Errorf("pgtransfer: cannot inspect target table %s: %w", table, err)
		}
		if occupied {
			return 0, wrapKind(ErrTargetNotEmpty, "table %s holds rows", table)
		}
	}
	n, err := strconv.ParseUint(epoch, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("pgtransfer: target lease epoch %q: %w", epoch, err)
	}
	return n, nil
}

// AssertTargetEmpty initializes the target schema with the stock driver and
// proves it holds no Plug data, without writing any. It returns an error
// satisfying errors.Is(err, ErrTargetNotEmpty) when it does.
func AssertTargetEmpty(ctx context.Context, dsn string) error {
	if err := ensureSchema(ctx, dsn); err != nil {
		return err
	}
	db, err := openTargetDB(dsn)
	if err != nil {
		return err
	}
	defer db.Close()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	_, err = fenceTarget(ctx, tx)
	return err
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

// inserter publishes canonical rows in bounded multi-row INSERT statements.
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
	in.pending = append(in.pending, r)
	in.bytes += r.size()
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
		return fmt.Errorf("pgtransfer: cannot publish plane %s: %w", in.p.name, err)
	}
	in.total += uint64(len(in.pending))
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
		return fmt.Errorf("pgtransfer: cannot read plane %s from PostgreSQL: %w", p.name, err)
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
			return fmt.Errorf("pgtransfer: plane %s scan: %w", p.name, err)
		}
		converted, err := convert(append([]any(nil), raw...))
		if err != nil {
			return fmt.Errorf("pgtransfer: plane %s target row: %w", p.name, err)
		}
		if err = emit(converted); err != nil {
			return err
		}
	}
	return rows.Err()
}
