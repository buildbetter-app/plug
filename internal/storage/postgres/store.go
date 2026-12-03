// Package postgres implements the storage contract using PostgreSQL transactions
// and MVCC. One database contains one store; engine handles never leave here.
package postgres

import (
	"context"
	"crypto/rand"
	"database/sql"
	sqldriver "database/sql/driver"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/gedition"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/jackc/pgx/v5/stdlib"
)

// Store owns a connection pool and its readers, transactions and active leases.
// Independent Open calls share only the durable state in the DSN's database.
type Store struct {
	db       *sql.DB
	schema   string
	lockConn *sql.Conn
	// renewConn is reserved from the pool so lease heartbeats cannot wait for
	// request transactions to return a general-purpose connection.
	renewConn *sql.Conn
	renewMu   sync.Mutex
	lockMu    sync.Mutex
	mu        sync.Mutex
	closed    bool
	resources map[interface{ Close() error }]struct{}
	leases    map[*activeLease]struct{}
}

// Persistent reports that PostgreSQL checkpoint bytes survive Store.Close and
// a subsequent open of the same database.
func (*Store) Persistent() bool { return true }

// SupportsRestore advertises the only restore mode this store can publish
// through its existing lease-fenced transaction path. Full-history injection
// requires a separately qualified offline-history port.
func (*Store) SupportsRestore(mode driver.RestoreMode) bool {
	return mode == driver.RestoreModeCurrentImage
}

// Open opens a real database and initializes either legacy schema plug_postgres
// (version 1) or Format-G schema plug_postgres_g2 (version 2). When an existing
// Format-G schema is already initialized, Open skips all DDL so restricted
// DML-only runtime roles open and serve cleanly.
func Open(ctx context.Context, cfg driver.Config) (*Store, error) {
	if cfg.DSN == "" {
		return nil, fmt.Errorf("%w: postgres requires DSN", driver.ErrUnsupported)
	}
	schema, explicit, err := parsePostgresOptions(cfg.Options)
	if err != nil {
		return nil, err
	}
	connector, err := stdlib.GetDefaultDriver().(sqldriver.DriverContext).OpenConnector(cfg.DSN)
	if err != nil {
		return nil, fmt.Errorf("postgres: invalid connection configuration")
	}
	if !explicit {
		detected, err := detectPostgresSchema(ctx, connector)
		if err != nil {
			return nil, err
		}
		schema = detected
	}
	return openWithSchema(ctx, connector, schema)
}

func openWithSchema(ctx context.Context, connector sqldriver.Connector, schema string) (*Store, error) {
	if err := validatePostgresSchema(schema); err != nil {
		return nil, err
	}
	db := sql.OpenDB(commitEntryConnector{Connector: connector, schema: schema})
	db.SetMaxOpenConns(96)
	db.SetMaxIdleConns(16)
	lockConn, err := db.Conn(ctx)
	if err != nil {
		_ = db.Close()
		return nil, err
	}
	renewConn, err := db.Conn(ctx)
	if err != nil {
		_ = lockConn.Close()
		_ = db.Close()
		return nil, err
	}
	s := &Store{db: db, schema: schema, lockConn: lockConn, renewConn: renewConn, resources: make(map[interface{ Close() error }]struct{}), leases: make(map[*activeLease]struct{})}
	if err := s.initialize(ctx); err != nil {
		_ = renewConn.Close()
		_ = lockConn.Close()
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

func identity() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

func (s *Store) initialize(ctx context.Context) error {
	if s.schema == gedition.PostgresSchemaG {
		if ready, err := s.isFormatGInitialized(ctx); err != nil {
			return err
		} else if ready {
			return nil
		}
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// A database-local migration lock serializes concurrent first Open calls.
	if _, err = tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock(58193481276901)"); err != nil {
		return err
	}
	if err = upgradeScopeReadyIndexes(ctx, tx, s.schema); err != nil {
		return err
	}
	ddl := schemaDDL
	metaVersion := uint64(1)
	if s.schema == gedition.PostgresSchemaG {
		ddl = formatGSchemaDDL()
		metaVersion = formatGSchemaVersion
	}
	if _, err = tx.ExecContext(ctx, ddl); err != nil {
		return err
	}
	if err = ensureHistoricalQueryFields(ctx, tx); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, childIDSchema); err != nil {
		return err
	}
	id, err := identity()
	if err != nil {
		return err
	}
	incarnation, err := identity()
	if err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO plug_postgres.meta VALUES (true,$1,$2,$3,0,0) ON CONFLICT DO NOTHING`, id, incarnation, metaVersion); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO plug_postgres.lease VALUES (true,0,'','','epoch') ON CONFLICT DO NOTHING`); err != nil {
		return err
	}
	return tx.Commit()
}

type scopeReadyIndexSpec struct {
	name  string
	shape string
}

var scopeReadyIndexSpecs = []scopeReadyIndexSpec{
	{
		name:  "scope_ready_live_group",
		shape: "on plug_postgres.scope_ready_live_order using btree (incarnation, generation, scope_key, default_excluded, member_type) where (order_key is not null)",
	},
	{
		name:  "scope_ready_live_member",
		shape: "on plug_postgres.scope_ready_live_order using btree (incarnation, generation, scope_key, member_id) include (order_key, member_type, default_excluded) where (order_key is not null)",
	},
}

func upgradeScopeReadyIndexes(ctx context.Context, tx *sql.Tx, schema string) error {
	for _, spec := range scopeReadyIndexSpecs {
		var definition string
		err := tx.QueryRowContext(ctx, `SELECT indexdef FROM pg_indexes WHERE schemaname='plug_postgres' AND indexname=$1`, spec.name).Scan(&definition)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return err
		}
		wantShape := spec.shape
		if schema != "" && schema != defaultPostgresSchema {
			wantShape = strings.ReplaceAll(wantShape, defaultPostgresSchema+".", schema+".")
		}
		if strings.Contains(normalizeIndexDefinition(definition), wantShape) {
			continue
		}
		if _, err := tx.ExecContext(ctx, `DROP INDEX IF EXISTS plug_postgres.`+spec.name); err != nil {
			return err
		}
	}
	return nil
}

func normalizeIndexDefinition(definition string) string {
	return strings.Join(strings.Fields(strings.ToLower(definition)), " ")
}

type querier interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}

func readMeta(ctx context.Context, q querier, suffix string) (driver.Meta, error) {
	var m driver.Meta
	var head, floor string
	var schema uint64
	err := q.QueryRowContext(ctx, `SELECT store_id,incarnation,schema_version,head::text,history_floor::text FROM plug_postgres.meta WHERE singleton`+suffix).Scan(&m.StoreID, &m.Incarnation, &schema, &head, &floor)
	if err != nil {
		return m, err
	}
	h, err := parseCounter(head)
	if err != nil {
		return m, err
	}
	f, err := parseCounter(floor)
	if err != nil {
		return m, err
	}
	m.SchemaVersion, m.Head, m.HistoryFloor, m.State = driver.SchemaVersion(schema), model.Natural64(h), model.Natural64(f), "ready"
	return m, nil
}

func parseCounter(s string) (uint64, error) {
	n, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("postgres: counter outside uint64 domain: %w", err)
	}
	return n, nil
}
func decimal(n uint64) string { return strconv.FormatUint(n, 10) }

func (s *Store) check(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return driver.ErrTxClosed
	}
	return nil
}

// renewConnLocked returns the reserved heartbeat connection while renewMu is
// held. A cancelled PostgreSQL query can poison an *sql.Conn; callers must
// discard that handle before the next heartbeat rather than retaining it.
func (s *Store) renewConnLocked(ctx context.Context) (*sql.Conn, error) {
	if s.renewConn != nil {
		return s.renewConn, nil
	}
	s.mu.Lock()
	closed := s.closed
	s.mu.Unlock()
	if closed {
		return nil, driver.ErrTxClosed
	}
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	closed = s.closed
	if !closed {
		s.renewConn = conn
	}
	s.mu.Unlock()
	if closed {
		_ = conn.Close()
		return nil, driver.ErrTxClosed
	}
	return conn, nil
}

// discardRenewConnLocked removes a failed reserved heartbeat connection while
// renewMu is held. The next heartbeat reacquires a fresh reserved handle.
func (s *Store) discardRenewConnLocked(conn *sql.Conn) {
	if s.renewConn != conn {
		return
	}
	s.renewConn = nil
	_ = conn.Close()
}

// ensureLockKeys uses the connection reserved for lock-row preparation. Lock
// acquisition itself holds one pooled writer connection; using the general
// pool here would deadlock when all writers reach this boundary together.
func (s *Store) ensureLockKeys(ctx context.Context, ids []string) error {
	s.lockMu.Lock()
	defer s.lockMu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.lockConn == nil {
		return driver.ErrTxClosed
	}
	if len(ids) != 0 {
		keys := make([][]byte, len(ids))
		for i, id := range ids {
			keys[i] = []byte(id)
		}
		if _, err := s.lockConn.ExecContext(ctx, `INSERT INTO plug_postgres.locks (key)
		 SELECT key FROM unnest($1::bytea[]) AS pending(key) ORDER BY key ON CONFLICT DO NOTHING`, keys); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return err
		}
	}
	return nil
}
func (s *Store) track(r interface{ Close() error }) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return driver.ErrTxClosed
	}
	s.resources[r] = struct{}{}
	return nil
}
func (s *Store) untrack(r interface{ Close() error }) {
	s.mu.Lock()
	delete(s.resources, r)
	s.mu.Unlock()
}

func (s *Store) Meta(ctx context.Context) (driver.Meta, error) {
	if err := s.check(ctx); err != nil {
		return driver.Meta{}, err
	}
	return readMeta(ctx, s.db, "")
}
func (s *Store) Migrate(ctx context.Context, to driver.SchemaVersion) (driver.MigrationReport, error) {
	m, err := s.Meta(ctx)
	if err != nil {
		return driver.MigrationReport{}, err
	}
	if to != m.SchemaVersion {
		return driver.MigrationReport{}, fmt.Errorf("%w: postgres schema version %d", driver.ErrUnsupported, to)
	}
	return driver.MigrationReport{From: to, To: to, Applied: []string{}, Warnings: []string{}}, nil
}
func (s *Store) Health(ctx context.Context) (driver.StoreHealth, error) {
	m, err := s.Meta(ctx)
	if err != nil {
		return driver.StoreHealth{}, err
	}
	var epoch, owner string
	var active bool
	if err = s.db.QueryRowContext(ctx, `SELECT epoch::text,owner,expires>clock_timestamp() FROM plug_postgres.lease WHERE singleton`).Scan(&epoch, &owner, &active); err != nil {
		return driver.StoreHealth{}, err
	}
	e, err := parseCounter(epoch)
	if err != nil {
		return driver.StoreHealth{}, err
	}
	role := "standby"
	s.mu.Lock()
	for l := range s.leases {
		if l.owner == owner && active && !l.ended() {
			role = "active"
		}
	}
	s.mu.Unlock()
	return driver.StoreHealth{Driver: "postgres", Role: role, LeaseEpoch: e, Head: m.Head, Incarnation: m.Incarnation, AuthorizationChain: []string{}}, nil
}

func (s *Store) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	resources := make([]interface{ Close() error }, 0, len(s.resources))
	for r := range s.resources {
		resources = append(resources, r)
	}
	leases := make([]*activeLease, 0, len(s.leases))
	for l := range s.leases {
		leases = append(leases, l)
	}
	s.mu.Unlock()
	var errs []error
	// Roll back transactions before releasing the epoch, then close the pool.
	for _, r := range resources {
		errs = append(errs, r.Close())
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, l := range leases {
		errs = append(errs, l.Release(ctx))
	}
	s.lockMu.Lock()
	if s.lockConn != nil {
		errs = append(errs, s.lockConn.Close())
		s.lockConn = nil
	}
	s.lockMu.Unlock()
	s.renewMu.Lock()
	if s.renewConn != nil {
		errs = append(errs, s.renewConn.Close())
		s.renewConn = nil
	}
	s.renewMu.Unlock()
	errs = append(errs, s.db.Close())
	return errors.Join(errs...)
}
