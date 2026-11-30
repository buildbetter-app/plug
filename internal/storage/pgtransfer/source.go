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

// Two SQLite schemas are read. Schema 3 is the ordinary store. Schema 4 is the
// same store after a native restore wrote a blob in chunks (see streamedColumns);
// the stock driver opens both. Older stores must be opened once by the stock
// driver to migrate.
const supportedSchemaVersion = 3

// fileState is one observation of a file: its identity, size, modification
// time and full SHA-256. An absent file is a distinct state from an empty one.
type fileState struct {
	present bool
	size    int64
	mod     time.Time
	dev     uint64
	ino     uint64
	sha     string
}

func (f fileState) id() string {
	if !f.present {
		return ""
	}
	return fmt.Sprintf("%x:%x", f.dev, f.ino)
}

func sameFile(a, b fileState) bool {
	return a.present == b.present && a.size == b.size && a.dev == b.dev && a.ino == b.ino && a.mod.Equal(b.mod) && a.sha == b.sha
}

// captureFile observes path once: identity from the open descriptor and, when
// hash is set, the whole file's SHA-256, checking ctx between chunks. A missing
// file is reported as absent, not as an error.
func captureFile(ctx context.Context, path string, hash bool) (fileState, error) {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return fileState{}, nil
	}
	if err != nil {
		return fileState{}, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return fileState{}, err
	}
	state := fileState{present: true, size: info.Size(), mod: info.ModTime()}
	state.dev, state.ino = fileIdentity(info)
	if !hash {
		return state, nil
	}
	h := sha256.New()
	buf := make([]byte, 1<<20)
	for {
		if err = ctx.Err(); err != nil {
			return fileState{}, err
		}
		n, readErr := f.Read(buf)
		if n > 0 {
			h.Write(buf[:n])
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			return fileState{}, readErr
		}
	}
	state.sha = hex.EncodeToString(h.Sum(nil))
	return state, nil
}

// source is a frozen SQLite store opened read-only. All reads share one read
// transaction, so they see one consistent snapshot even if a writer appends to
// the write-ahead log while the transfer runs. The database file and its log
// are hashed in full before the connection opens and again after the last read.
type source struct {
	path    string
	db      *sql.DB
	tx      *sql.Tx
	receipt SourceReceipt
	main    fileState
	wal     fileState
	// tables maps every present SQLite table to its column names.
	tables map[string][]string
	// schema is meta.schema_version: 3, or 4 when blobs may be chunked.
	schema int64
	head   uint64
	floor  uint64
	// leaseEpoch is the source lease epoch carried so the target's never regresses.
	leaseEpoch uint64
}

// canonicalSource makes path absolute and resolves every symbolic link in it,
// including the final name. SQLite's VFS does the same to the whole database
// pathname and derives its -wal, -shm and -journal names from the result, so this
// is the one physical file the engine reads and the one whose log must be hashed.
func canonicalSource(path string) (string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(abs)
}

func openSource(ctx context.Context, path string, allowLive bool, now time.Time) (*source, error) {
	// Resolve the whole path first. Hashing, the SQLite open, the log hash and the
	// post-read stability proof all bind this one canonical name, so a source that
	// is a symbolic link cannot show the engine one log and the hash another.
	abs, err := canonicalSource(path)
	if err != nil {
		return nil, fmt.Errorf("pgtransfer: cannot resolve the SQLite source path: %w", err)
	}
	info, err := os.Stat(abs)
	if err != nil {
		return nil, fmt.Errorf("pgtransfer: cannot stat the SQLite source: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, wrapKind(ErrUnsupportedSource, "%s is not a regular file", filepath.Base(abs))
	}
	s := &source{path: abs}
	if s.main, err = captureFile(ctx, abs, true); err != nil {
		return nil, fmt.Errorf("pgtransfer: cannot hash the SQLite source: %w", err)
	}
	if !s.main.present {
		return nil, wrapKind(ErrUnsupportedSource, "%s disappeared", filepath.Base(abs))
	}
	if s.wal, err = captureFile(ctx, abs+"-wal", true); err != nil {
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

// verifyStable proves the source is the same bytes it was before the read: the
// database file and the log, with identical identity, size, modification time
// and full SHA-256. A log that was absent may appear empty, because SQLite
// creates a zero-length log when it opens a log-mode database read-only; that
// is recorded in the receipt. Any other change is refused. Call it after the
// last read of a pass.
func (s *source) verifyStable(ctx context.Context) error {
	main, err := captureFile(ctx, s.path, true)
	if err != nil {
		return fmt.Errorf("pgtransfer: cannot re-hash the SQLite source: %w", err)
	}
	if !sameFile(main, s.main) {
		return wrapKind(ErrSourceChanged, "the database file differs after the read (identity, size, modification time or SHA-256)")
	}
	wal, err := captureFile(ctx, s.path+"-wal", true)
	if err != nil {
		return fmt.Errorf("pgtransfer: cannot re-hash the SQLite write-ahead log: %w", err)
	}
	switch {
	case s.wal.present && !sameFile(wal, s.wal):
		return wrapKind(ErrSourceChanged, "the write-ahead log differs after the read (identity, size, modification time or SHA-256)")
	case !s.wal.present && wal.present && wal.size != 0:
		return wrapKind(ErrSourceChanged, "a write-ahead log with content appeared during the read")
	case !s.wal.present && wal.present:
		s.receipt.WALCreatedEmpty = true
	}
	s.receipt.StableAfterRead = true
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
	if s.schema, err = s.schemaVersion(ctx); err != nil {
		return err
	}
	var ignored []string
	for _, name := range tableNames {
		want, mapped := expectedColumns(name, s.schema)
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
	if s.schema == streamSchemaVersion {
		if _, ok := s.tables["blob_chunks"]; !ok {
			return wrapKind(ErrUnsupportedSource, "a schema %d store has no blob_chunks table", s.schema)
		}
	}
	if err = s.checkReadyFamily(); err != nil {
		return err
	}
	s.receipt = SourceReceipt{Path: s.path, Bytes: s.main.size, SHA256: s.main.sha, FileID: s.main.id(), IgnoredEmptyTables: ignored}
	if s.wal.present {
		s.receipt.WALPresent = true
		s.receipt.WALBytes, s.receipt.WALSHA256, s.receipt.WALFileID = s.wal.size, s.wal.sha, s.wal.id()
	}
	if err = s.readMeta(ctx); err != nil {
		return err
	}
	if err = s.readLease(ctx, allowLive, now); err != nil {
		return err
	}
	return s.checkIntegrity(ctx)
}

// readyFamily is the scope-ready projection: three tables that the stock driver
// creates together and writes together.
var readyFamily = []string{"scope_ready_epochs", "scope_ready_scopes", "scope_ready_live_order"}

// checkReadyFamily admits the projection whole or not at all. A store from before
// the projection has none of the tables, and the planes of a store that has them
// are copied. A store with only some of them is neither: the planes of the absent
// tables are read as empty, so a transfer would drop whatever the missing tables
// held, and the stock driver would never have left a store that way.
func (s *source) checkReadyFamily() error {
	var present, missing []string
	for _, name := range readyFamily {
		if _, ok := s.tables[name]; ok {
			present = append(present, name)
		} else {
			missing = append(missing, name)
		}
	}
	if len(present) == 0 || len(missing) == 0 {
		return nil
	}
	return wrapKind(ErrUnsupportedSource, "the scope-ready projection has %v but not %v; its tables are all present or all absent", present, missing)
}

// unsupportedSchema is the refusal of a SQLite schema version this tool does not read.
func unsupportedSchema(version int64) error {
	return wrapKind(ErrUnsupportedSource, "SQLite schema version %d; open it once with the stock driver to migrate, schema %d or %d is required", version, supportedSchemaVersion, streamSchemaVersion)
}

// schemaVersion reads meta.schema_version before the tables are judged, because
// schema 4 changes the expected columns of blobs, and refuses a version this tool
// does not read before any table is looked at, so a store of another schema is
// never reported as holding an unmapped table. A store with no readable meta row
// is judged against schema 3 and refused by the checks that follow.
func (s *source) schemaVersion(ctx context.Context) (int64, error) {
	if _, ok := s.tables["meta"]; !ok {
		return supportedSchemaVersion, nil
	}
	var version int64
	err := s.tx.QueryRowContext(ctx, `SELECT schema_version FROM meta WHERE singleton=1`).Scan(&version)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return supportedSchemaVersion, nil
	case err != nil:
		return 0, wrapKind(ErrUnsupportedSource, "the store's schema version cannot be read")
	}
	if version != supportedSchemaVersion && version != streamSchemaVersion {
		return 0, unsupportedSchema(version)
	}
	return version, nil
}

// expectedColumns is the column set this tool maps for a SQLite table at a
// schema version, and false if the tool maps no such table at that version.
func expectedColumns(name string, version int64) ([]string, bool) {
	if version == streamSchemaVersion {
		if cols, ok := streamedColumns[name]; ok {
			return cols, true
		}
	}
	cols, ok := sqliteTables[name]
	return cols, ok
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
	if version != supportedSchemaVersion && version != streamSchemaVersion {
		return unsupportedSchema(version)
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
	// The ready projection hangs off its edge-property epoch and its scope: the
	// target enforces that with foreign keys, and SQLite does not unless a driver
	// turns them on. Refuse an orphan here, before any target write, as a source
	// fault rather than a constraint failure in the middle of the import.
	for _, c := range []struct{ child, parent, what, on string }{
		{"scope_ready_epochs", "edge_property_epochs", "a ready epoch without its edge-property epoch", "p.incarnation=c.incarnation AND p.generation=c.generation"},
		{"scope_ready_scopes", "edge_property_epochs", "a ready scope without its edge-property epoch", "p.incarnation=c.incarnation AND p.generation=c.generation"},
		{"scope_ready_live_order", "scope_ready_scopes", "a ready order row without its scope", "p.incarnation=c.incarnation AND p.generation=c.generation AND p.scope_key=c.scope_key"},
	} {
		if _, ok := s.tables[c.child]; !ok {
			continue
		}
		query := `SELECT COUNT(*) FROM ` + qi(c.child) + ` AS c`
		if _, ok := s.tables[c.parent]; ok {
			query += ` WHERE NOT EXISTS (SELECT 1 FROM ` + qi(c.parent) + ` AS p WHERE ` + c.on + `)`
		}
		n, err := s.count(ctx, query)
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
	if p.streamedOnly && s.schema != streamSchemaVersion {
		return nil
	}
	if !s.present(p) {
		if p.optional {
			return nil
		}
		return wrapKind(ErrUnsupportedSource, "required table for plane %q is missing", p.name)
	}
	query := p.srcSQL
	if p.srcSQLStreamed != "" && s.schema == streamSchemaVersion {
		query = p.srcSQLStreamed
	}
	var observe func(raw []any, r row) error
	var finish func() error
	if p.audit != nil {
		var err error
		if observe, finish, err = p.audit(ctx, s); err != nil {
			return err
		}
	}
	rows, err := s.tx.QueryContext(ctx, query)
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
		values := append([]any(nil), raw...)
		converted, err := p.convert(values)
		if err != nil {
			return fmt.Errorf("pgtransfer: plane %s: %w", p.name, err)
		}
		if observe != nil {
			if err = observe(values, converted); err != nil {
				return fmt.Errorf("pgtransfer: plane %s: %w", p.name, err)
			}
		}
		if err = emit(converted); err != nil {
			return err
		}
	}
	if err = rows.Err(); err != nil {
		return err
	}
	if finish != nil {
		if err = finish(); err != nil {
			return fmt.Errorf("pgtransfer: plane %s: %w", p.name, err)
		}
	}
	return nil
}
