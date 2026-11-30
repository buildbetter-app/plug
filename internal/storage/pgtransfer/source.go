package pgtransfer

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"time"

	// Importing the stock driver registers the "sqlite" database/sql driver and
	// the plug_child_* SQL functions that expression indexes in a Plug store
	// reference. No stock store is ever opened: that would migrate and write.
	_ "github.com/buildbetter-app/plugs/internal/storage/sqlite"
)

// supportedSchemaVersion is the only SQLite schema this tool reads. Older
// stores must be opened once by the stock driver to migrate; a streamed scratch
// restore (schema 4) is not a production store.
const supportedSchemaVersion = 3

type fileState struct {
	size int64
	mod  time.Time
	sha  string
}

// statFile returns the state of path, with its SHA-256 when hash is set.
func statFile(path string, hash bool) (fileState, bool, error) {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return fileState{}, false, nil
	}
	if err != nil {
		return fileState{}, false, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return fileState{}, false, err
	}
	state := fileState{size: info.Size(), mod: info.ModTime()}
	if hash {
		h := sha256.New()
		if _, err = io.CopyBuffer(h, f, make([]byte, 1<<20)); err != nil {
			return fileState{}, false, err
		}
		state.sha = hex.EncodeToString(h.Sum(nil))
	}
	return state, true, nil
}

// source is a frozen SQLite store opened read-only. All reads share one SQLite
// read transaction, so they see one consistent snapshot even if a writer
// appends to the write-ahead log while the transfer runs.
type source struct {
	path    string
	db      *sql.DB
	tx      *sql.Tx
	receipt SourceReceipt
	main    fileState
	wal     fileState
	hasWAL  bool
	// tables maps every present SQLite table to its column names.
	tables map[string][]string
	head   uint64
	floor  uint64
	// leaseEpoch is the source lease epoch carried so the target's never regresses.
	leaseEpoch uint64
}

func openSource(ctx context.Context, path string, allowLive bool, now time.Time) (*source, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	info, err := os.Stat(abs)
	if err != nil {
		return nil, fmt.Errorf("pgtransfer: cannot stat the SQLite source: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, wrapKind(ErrUnsupportedSource, "%s is not a regular file", filepath.Base(abs))
	}
	s := &source{path: abs}
	if s.main, _, err = statFile(abs, true); err != nil {
		return nil, fmt.Errorf("pgtransfer: cannot hash the SQLite source: %w", err)
	}
	if s.wal, s.hasWAL, err = statFile(abs+"-wal", true); err != nil {
		return nil, fmt.Errorf("pgtransfer: cannot hash the SQLite write-ahead log: %w", err)
	}
	// mode=ro opens the engine read-only and query_only refuses any write.
	u := url.URL{Scheme: "file", Path: abs}
	dsn := u.String() + "?mode=ro&_pragma=query_only(1)&_pragma=busy_timeout(5000)"
	s.db, err = sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("pgtransfer: cannot open the SQLite source: %w", err)
	}
	s.db.SetMaxOpenConns(1)
	if s.tx, err = s.db.BeginTx(ctx, nil); err != nil {
		_ = s.db.Close()
		return nil, fmt.Errorf("pgtransfer: cannot begin the SQLite read transaction: %w", err)
	}
	if err = s.inspect(ctx, allowLive, now); err != nil {
		s.close()
		return nil, err
	}
	return s, nil
}

func (s *source) close() {
	if s.tx != nil {
		_ = s.tx.Rollback()
	}
	if s.db != nil {
		_ = s.db.Close()
	}
}

// unchanged reports whether the source files still have their opening size and
// modification time. A frozen snapshot never changes; a changing one is refused.
func (s *source) unchanged() error {
	main, _, err := statFile(s.path, false)
	if err != nil {
		return err
	}
	if main.size != s.main.size || !main.mod.Equal(s.main.mod) {
		return wrapKind(ErrSourceChanged, "database file")
	}
	wal, ok, err := statFile(s.path+"-wal", false)
	if err != nil {
		return err
	}
	switch {
	case s.hasWAL && (!ok || wal.size != s.wal.size || !wal.mod.Equal(s.wal.mod)):
		return wrapKind(ErrSourceChanged, "write-ahead log")
	case !s.hasWAL && ok && wal.size != 0:
		return wrapKind(ErrSourceChanged, "write-ahead log appeared")
	}
	return nil
}

func (s *source) columns(ctx context.Context, table string) ([]string, error) {
	rows, err := s.tx.QueryContext(ctx, `SELECT name FROM pragma_table_info(?)`, table)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var names []string
	for rows.Next() {
		var name string
		if err = rows.Scan(&name); err != nil {
			return nil, err
		}
		names = append(names, name)
	}
	return names, rows.Err()
}

func sameSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	x, y := append([]string(nil), a...), append([]string(nil), b...)
	sort.Strings(x)
	sort.Strings(y)
	for i := range x {
		if x[i] != y[i] {
			return false
		}
	}
	return true
}

func (s *source) count(ctx context.Context, query string) (int64, error) {
	var n int64
	if err := s.tx.QueryRowContext(ctx, query).Scan(&n); err != nil {
		return 0, err
	}
	return n, nil
}

// inspect proves the source is a store this tool can transfer without loss.
func (s *source) inspect(ctx context.Context, allowLive bool, now time.Time) error {
	rows, err := s.tx.QueryContext(ctx, `SELECT name, type FROM sqlite_master WHERE name NOT LIKE 'sqlite\_%' ESCAPE '\' ORDER BY type, name`)
	if err != nil {
		return fmt.Errorf("pgtransfer: cannot read the SQLite catalog: %w", err)
	}
	var tableNames []string
	for rows.Next() {
		var name, kind string
		if err = rows.Scan(&name, &kind); err != nil {
			_ = rows.Close()
			return err
		}
		switch kind {
		case "table":
			tableNames = append(tableNames, name)
		case "view", "trigger":
			_ = rows.Close()
			return wrapKind(ErrUnsupportedSource, "%s %q has unknown semantics", kind, name)
		}
	}
	if err = rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	if err = rows.Close(); err != nil {
		return err
	}
	s.tables = make(map[string][]string, len(tableNames))
	for _, name := range tableNames {
		cols, err := s.columns(ctx, name)
		if err != nil {
			return fmt.Errorf("pgtransfer: cannot read columns of %q: %w", name, err)
		}
		s.tables[name] = cols
	}
	var ignored []string
	for _, name := range tableNames {
		want, mapped := sqliteTables[name]
		if mapped {
			if !sameSet(s.tables[name], want) {
				return wrapKind(ErrUnsupportedSource, "table %q has columns %v, want %v", name, s.tables[name], want)
			}
			continue
		}
		var occupied bool
		if err := s.tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM `+qi(name)+`)`).Scan(&occupied); err != nil {
			return fmt.Errorf("pgtransfer: cannot inspect table %q: %w", name, err)
		}
		if occupied {
			return wrapKind(ErrUnmappedTable, "table %q", name)
		}
		ignored = append(ignored, name)
	}
	for _, name := range requiredTables {
		if _, ok := s.tables[name]; !ok {
			return wrapKind(ErrUnsupportedSource, "required table %q is missing", name)
		}
	}
	s.receipt = SourceReceipt{Path: s.path, Bytes: s.main.size, SHA256: s.main.sha, IgnoredEmptyTables: ignored}
	if s.hasWAL {
		s.receipt.WALBytes, s.receipt.WALSHA256 = s.wal.size, s.wal.sha
	}
	if err = s.readMeta(ctx); err != nil {
		return err
	}
	if err = s.readLease(ctx, allowLive, now); err != nil {
		return err
	}
	return s.checkIntegrity(ctx)
}

func (s *source) readMeta(ctx context.Context) error {
	var storeID, incarnation, head, floor string
	var version int64
	err := s.tx.QueryRowContext(ctx, `SELECT store_id, incarnation, schema_version, head, history_floor FROM meta WHERE singleton=1`).Scan(&storeID, &incarnation, &version, &head, &floor)
	if errors.Is(err, sql.ErrNoRows) {
		return wrapKind(ErrUnsupportedSource, "meta has no store row")
	}
	if err != nil {
		return fmt.Errorf("pgtransfer: cannot read the SQLite store identity: %w", err)
	}
	if version != supportedSchemaVersion {
		return wrapKind(ErrUnsupportedSource, "SQLite schema version %d; open it once with the stock driver to migrate, schema %d is required", version, supportedSchemaVersion)
	}
	if s.head, err = strconv.ParseUint(head, 10, 64); err != nil {
		return inconsistent("head %q: %v", head, err)
	}
	if s.floor, err = strconv.ParseUint(floor, 10, 64); err != nil {
		return inconsistent("history floor %q: %v", floor, err)
	}
	if s.floor > s.head {
		return inconsistent("history floor %d exceeds head %d", s.floor, s.head)
	}
	s.receipt.SchemaVersion = version
	s.receipt.StoreID, s.receipt.Incarnation = storeID, incarnation
	s.receipt.Head, s.receipt.HistoryFloor = strconv.FormatUint(s.head, 10), strconv.FormatUint(s.floor, 10)
	return nil
}

func (s *source) readLease(ctx context.Context, allowLive bool, now time.Time) error {
	s.receipt.LeaseEpoch = "0"
	if _, ok := s.tables["active_lease"]; !ok {
		return nil
	}
	var epoch, token string
	var expires int64
	err := s.tx.QueryRowContext(ctx, `SELECT epoch, token, expires FROM active_lease WHERE singleton=1`).Scan(&epoch, &token, &expires)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("pgtransfer: cannot read the SQLite lease: %w", err)
	}
	if s.leaseEpoch, err = strconv.ParseUint(epoch, 10, 64); err != nil {
		return inconsistent("lease epoch %q: %v", epoch, err)
	}
	s.receipt.LeaseEpoch = strconv.FormatUint(s.leaseEpoch, 10)
	if token != "" && now.UnixNano() < expires && !allowLive {
		return wrapKind(ErrSourceLive, "epoch %d expires in the future; stop the server and copy a frozen snapshot", s.leaseEpoch)
	}
	return nil
}

// checkIntegrity proves the relations the conversion depends on, before any
// target write: every record and version belongs to an object, every object has
// versions, and no revision exceeds the head.
func (s *source) checkIntegrity(ctx context.Context) error {
	checks := []struct{ what, query string }{
		{"a live record without an object", `SELECT COUNT(*) FROM records AS r WHERE NOT EXISTS (SELECT 1 FROM objects AS o WHERE o.key=r.key)`},
		{"a version without an object", `SELECT COUNT(*) FROM versions AS v WHERE NOT EXISTS (SELECT 1 FROM objects AS o WHERE o.key=v.key)`},
		{"an object without versions", `SELECT COUNT(*) FROM objects AS o WHERE NOT EXISTS (SELECT 1 FROM versions AS v WHERE v.key=o.key)`},
	}
	for _, c := range checks {
		n, err := s.count(ctx, c.query)
		if err != nil {
			return fmt.Errorf("pgtransfer: integrity check failed: %w", err)
		}
		if n != 0 {
			return inconsistent("%d rows hold %s", n, c.what)
		}
	}
	for _, table := range []string{"versions", "key_history", "blobs", "changesets", "replays"} {
		var newest sql.NullString
		if err := s.tx.QueryRowContext(ctx, `SELECT MAX(rev) FROM `+qi(table)).Scan(&newest); err != nil {
			return fmt.Errorf("pgtransfer: integrity check failed: %w", err)
		}
		if newest.Valid {
			n, err := strconv.ParseUint(newest.String, 10, 64)
			if err != nil || n > s.head {
				return inconsistent("%s holds revision %q beyond head %d", table, newest.String, s.head)
			}
		}
	}
	return nil
}

// present reports whether every table a plane reads exists in the source.
func (s *source) present(p plane) bool {
	for _, t := range p.srcTables {
		if _, ok := s.tables[t]; !ok {
			return false
		}
	}
	return true
}

// stream converts every source row of p into canonical rows. An absent optional
// plane has none. emit must not retain the row slice's backing arrays beyond the
// call only when it copies; rows own their bytes, so retention is safe.
func (s *source) stream(ctx context.Context, p plane, emit func(row) error) error {
	if !s.present(p) {
		if p.optional {
			return nil
		}
		return wrapKind(ErrUnsupportedSource, "required table for plane %q is missing", p.name)
	}
	rows, err := s.tx.QueryContext(ctx, p.srcSQL)
	if err != nil {
		return fmt.Errorf("pgtransfer: cannot read plane %s from SQLite: %w", p.name, err)
	}
	defer rows.Close()
	width, err := rows.Columns()
	if err != nil {
		return err
	}
	raw := make([]any, len(width))
	dest := make([]any, len(width))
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
		converted, err := p.convert(append([]any(nil), raw...))
		if err != nil {
			return fmt.Errorf("pgtransfer: plane %s: %w", p.name, err)
		}
		if err = emit(converted); err != nil {
			return err
		}
	}
	return rows.Err()
}
