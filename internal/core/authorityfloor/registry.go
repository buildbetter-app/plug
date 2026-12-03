package authorityfloor

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	_ "modernc.org/sqlite"
)

// Registry limits and defaults.
const (
	// MaxFieldBytes bounds every identifier, digest and nonce field.
	MaxFieldBytes = 512
	// DefaultBusyTimeout bounds a wait for the registry file's write lock
	// held by another process.
	DefaultBusyTimeout = 5 * time.Second
	// nonceBytes is the size of a registry-generated read nonce.
	nonceBytes = 16
	// minNonceChars and maxNonceChars bound a caller-supplied hex nonce.
	minNonceChars = 16
	maxNonceChars = 128
)

// Plug store layout markers. The registry file must stay outside every Plug
// store directory so that a store restore or backup can never roll it back.
const (
	storeDirName    = ".plug"
	storeFileName   = "plug.db"
	storeLockSuffix = ".plug-locks"
)

var errInsideStore = errors.New("authority floor: the registry file must live outside every Plug store directory")

// RegistryConfig is the trusted configuration of one registry process.
type RegistryConfig struct {
	// Path is the registry's own SQLite file. A missing parent directory is
	// created 0700 and a missing file 0600; an existing file must not be
	// accessible to group or others. It must not live inside a Plug store
	// directory: no ".plug" path component, no Plug store file or lock
	// directory next to it, and nothing under StoreDirs.
	Path string
	// Signer signs every result. Its registry identity and public key are
	// bound into the file on first open; a later open with another identity
	// or key is refused.
	Signer Signer
	// StoreDirs lists Plug store directories the registry file must stay
	// outside of, in addition to the built-in layout checks.
	StoreDirs []string
	// BusyTimeout bounds a wait for the write lock held by another process.
	// Zero uses DefaultBusyTimeout.
	BusyTimeout time.Duration
}

// Registry is the durable external term and floor registry (Authority §5).
// It keeps every installation's term history, its ordered floor journal and
// the exact signed result of every idempotent operation in its own SQLite
// file (WAL, synchronous FULL). Each operation is one serializable
// transaction (BEGIN IMMEDIATE for mutations).
type Registry struct {
	db     *sql.DB
	signer Signer
	path   string
}

var _ API = (*Registry)(nil)

// Verifier returns the verifier that pins this signer's identity and public
// key.
func (s Signer) Verifier() Verifier {
	if !s.valid() {
		return Verifier{}
	}
	public, _ := s.Key.Public().(ed25519.PublicKey)
	return Verifier{Registry: s.Registry, Key: append(ed25519.PublicKey(nil), public...)}
}

// OpenRegistry opens or creates the registry file.
func OpenRegistry(ctx context.Context, config RegistryConfig) (*Registry, error) {
	if !config.Signer.valid() || !validField(config.Signer.Registry) {
		return nil, errors.New("authority floor: a registry identity and an Ed25519 signing key are required")
	}
	if !bytes.Equal(ed25519.NewKeyFromSeed(config.Signer.Key.Seed()), config.Signer.Key) {
		return nil, errors.New("authority floor: the signing key's public half does not match its seed")
	}
	path, err := prepareRegistryFile(config.Path, config.StoreDirs)
	if err != nil {
		return nil, err
	}
	busy := config.BusyTimeout
	if busy <= 0 {
		busy = DefaultBusyTimeout
	}
	// WAL is set by initialize after it has checked the file is a registry,
	// so a foreign database is refused unmodified.
	dsn := (&url.URL{Scheme: "file", Path: path}).String() + fmt.Sprintf(
		"?_pragma=busy_timeout(%d)&_pragma=synchronous(FULL)&_pragma=foreign_keys(1)&_txlock=immediate",
		busy.Milliseconds())
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	// One connection serializes this process's operations without busy
	// waiting; BEGIN IMMEDIATE and busy_timeout serialize other processes.
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	signer := Signer{Registry: config.Signer.Registry, Key: append(ed25519.PrivateKey(nil), config.Signer.Key...)}
	registry := &Registry{db: db, signer: signer, path: path}
	if err := registry.initialize(ctx); err != nil {
		_ = db.Close()
		return nil, err
	}
	return registry, nil
}

// Close closes the registry file.
func (r *Registry) Close() error { return r.db.Close() }

// Path returns the resolved registry file path.
func (r *Registry) Path() string { return r.path }

// Verifier returns the verifier pinning this registry's identity and key.
func (r *Registry) Verifier() Verifier { return r.signer.Verifier() }

const registrySchema = `
CREATE TABLE authority_floor_meta(
	singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
	version TEXT NOT NULL,
	registry TEXT NOT NULL,
	public_key TEXT NOT NULL
) STRICT;
CREATE TABLE installations(
	installation TEXT PRIMARY KEY,
	lineage TEXT NOT NULL,
	latest_term INTEGER NOT NULL CHECK(latest_term >= 0),
	chain TEXT NOT NULL
) STRICT;
CREATE TABLE terms(
	installation TEXT NOT NULL REFERENCES installations(installation),
	term INTEGER NOT NULL CHECK(term >= 1),
	lineage TEXT NOT NULL,
	incarnation TEXT NOT NULL,
	owner TEXT NOT NULL,
	status TEXT NOT NULL CHECK(status IN ('open', 'closed')),
	sequence INTEGER NOT NULL CHECK(sequence >= 0),
	open_operation TEXT NOT NULL,
	close_operation TEXT NOT NULL DEFAULT '',
	PRIMARY KEY(installation, term)
) STRICT;
CREATE UNIQUE INDEX terms_one_open ON terms(installation) WHERE status = 'open';
CREATE TABLE entries(
	installation TEXT NOT NULL,
	position INTEGER NOT NULL CHECK(position >= 1),
	term INTEGER NOT NULL,
	sequence INTEGER NOT NULL CHECK(sequence >= 1),
	stop_id TEXT NOT NULL,
	stop_key TEXT NOT NULL,
	lifetime TEXT NOT NULL,
	receipt TEXT NOT NULL,
	previous TEXT NOT NULL,
	chain TEXT NOT NULL,
	result BLOB NOT NULL,
	PRIMARY KEY(installation, position),
	UNIQUE(installation, term, sequence),
	UNIQUE(installation, stop_key),
	UNIQUE(installation, stop_id),
	FOREIGN KEY(installation, term) REFERENCES terms(installation, term)
) STRICT;
CREATE TABLE operations(
	installation TEXT NOT NULL REFERENCES installations(installation),
	operation TEXT NOT NULL,
	kind TEXT NOT NULL CHECK(kind IN ('open', 'append', 'close')),
	request TEXT NOT NULL,
	result BLOB NOT NULL,
	PRIMARY KEY(installation, operation)
) STRICT;
`

const countTables = `SELECT COUNT(*), COALESCE(SUM(name = 'authority_floor_meta'), 0) FROM sqlite_master WHERE type = 'table'`

var errForeignFile = errors.New("authority floor: the file is not an authority floor registry")

// initialize creates the schema in a new file, or checks that an existing
// file is a registry of this identity and key. A database that is not a
// registry is refused before anything (including its journal mode) changes.
func (r *Registry) initialize(ctx context.Context) error {
	var tables, metas int
	if err := r.db.QueryRowContext(ctx, countTables).Scan(&tables, &metas); err != nil {
		return err
	}
	if tables > 0 && metas == 0 {
		return errForeignFile
	}
	var mode string
	if err := r.db.QueryRowContext(ctx, `PRAGMA journal_mode=WAL`).Scan(&mode); err != nil {
		return err
	}
	if !strings.EqualFold(mode, "wal") {
		return fmt.Errorf("authority floor: the registry file requires WAL mode, got %q", mode)
	}
	public := hex.EncodeToString(r.signer.Verifier().Key)
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	// Count again under the write lock: another process may have created
	// the schema meanwhile.
	if err := tx.QueryRowContext(ctx, countTables).Scan(&tables, &metas); err != nil {
		return err
	}
	switch {
	case tables == 0:
		if _, err := tx.ExecContext(ctx, registrySchema); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO authority_floor_meta(singleton, version, registry, public_key) VALUES(1, ?, ?, ?)`,
			Version, r.signer.Registry, public); err != nil {
			return err
		}
	case metas == 0:
		return errForeignFile
	default:
		var version, registry, key string
		if err := tx.QueryRowContext(ctx, `SELECT version, registry, public_key FROM authority_floor_meta WHERE singleton = 1`).Scan(&version, &registry, &key); err != nil {
			return err
		}
		if version != Version {
			return fmt.Errorf("authority floor: registry file version %q is not %q", version, Version)
		}
		if registry != r.signer.Registry || key != public {
			return errors.New("authority floor: the registry file is bound to another registry identity or signing key")
		}
	}
	return tx.Commit()
}

// ---- operations ----

// OpenTerm opens the installation's next term. The first open binds the
// installation to its lineage. It refuses ErrForeign for another lineage,
// ErrTermOpen while the latest term is open and ErrConflict when Predecessor
// is not the latest term. A replay of the same operation returns the stored
// signed receipt; the same operation ID with another request refuses
// ErrConflict.
func (r *Registry) OpenTerm(ctx context.Context, request OpenRequest) (TermReceipt, error) {
	var receipt TermReceipt
	if err := decodeStored(r.openTerm(ctx, request))(&receipt); err != nil {
		return TermReceipt{}, err
	}
	return receipt, nil
}

// AppendStop appends one floor entry to the open term. It refuses ErrForeign
// unless the entry is for the open term and the request comes from its
// owner, ErrRollback for a used sequence with different content (an exact
// duplicate returns the original signed receipt), ErrSkipped for a gap and
// ErrConflict for a wrong predecessor or chain digest or a key or stop ID
// already in the floor.
func (r *Registry) AppendStop(ctx context.Context, request AppendRequest) (AppendReceipt, error) {
	var receipt AppendReceipt
	if err := decodeStored(r.appendStop(ctx, request))(&receipt); err != nil {
		return AppendReceipt{}, err
	}
	return receipt, nil
}

// CloseTerm seals the open term. Sequence, Chain, Root and the complete
// Entries list must equal the registry's state exactly (ErrConflict
// otherwise); the term and owner must be the open term's (ErrForeign). A
// replay of the same operation returns the original seal.
func (r *Registry) CloseTerm(ctx context.Context, request CloseRequest) (TermReceipt, error) {
	var receipt TermReceipt
	if err := decodeStored(r.closeTerm(ctx, request))(&receipt); err != nil {
		return TermReceipt{}, err
	}
	return receipt, nil
}

// ReadCurrent returns a signed current read with a fresh registry nonce.
func (r *Registry) ReadCurrent(ctx context.Context, installation string) (State, error) {
	return r.ReadCurrentNonce(ctx, installation, "")
}

// ReadCurrentNonce returns a signed current read bound to the caller's hex
// nonce (16 to 128 hex digits), so the caller can reject a replayed earlier
// read. An empty nonce asks the registry for a fresh random one.
func (r *Registry) ReadCurrentNonce(ctx context.Context, installation, nonce string) (State, error) {
	var state State
	if err := decodeStored(r.readCurrent(ctx, installation, nonce))(&state); err != nil {
		return State{}, err
	}
	return state, nil
}

func decodeStored(raw []byte, err error) func(any) error {
	return func(into any) error {
		if err != nil {
			return err
		}
		if err := json.Unmarshal(raw, into); err != nil {
			return fmt.Errorf("%w: stored result: %v", ErrUnavailable, err)
		}
		return nil
	}
}

func (r *Registry) openTerm(ctx context.Context, request OpenRequest) ([]byte, error) {
	if err := request.validate(); err != nil {
		return nil, err
	}
	digest := openDigest(request)
	return r.transact(ctx, func(tx *sql.Tx) ([]byte, error) {
		if result, found, err := replayOperation(ctx, tx, request.Installation, request.OperationID, KindOpen, digest); err != nil || found {
			return result, err
		}
		installation, found, err := loadInstallation(ctx, tx, request.Installation)
		if err != nil {
			return nil, err
		}
		if !found {
			installation = installationRow{lineage: request.Lineage, chain: Genesis(request.Installation, request.Lineage)}
			if _, err := tx.ExecContext(ctx, `INSERT INTO installations(installation, lineage, latest_term, chain) VALUES(?, ?, 0, ?)`,
				request.Installation, installation.lineage, installation.chain); err != nil {
				return nil, err
			}
		} else if installation.lineage != request.Lineage {
			return nil, fmt.Errorf("%w: the installation is bound to another lineage", ErrForeign)
		}
		if installation.latest > 0 {
			latest, err := loadTerm(ctx, tx, request.Installation, installation.latest)
			if err != nil {
				return nil, err
			}
			if latest.status == StatusOpen {
				return nil, ErrTermOpen
			}
		}
		if request.Predecessor != installation.latest {
			return nil, fmt.Errorf("%w: predecessor %d is not the latest term %d", ErrConflict, request.Predecessor, installation.latest)
		}
		entries, err := loadEntries(ctx, tx, request.Installation)
		if err != nil {
			return nil, err
		}
		term := installation.latest + 1
		receipt := r.signer.SignTerm(TermReceipt{
			Installation: request.Installation, Lineage: request.Lineage, Incarnation: request.Incarnation, Owner: request.Owner,
			Term: term, Status: StatusOpen, Operation: request.OperationID, Sequence: 0,
			Chain: installation.chain, Root: FloorRoot(request.Installation, entries), Entries: len(entries),
		})
		result, err := json.Marshal(receipt)
		if err != nil {
			return nil, err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO terms(installation, term, lineage, incarnation, owner, status, sequence, open_operation)
			VALUES(?, ?, ?, ?, ?, 'open', 0, ?)`,
			request.Installation, int64(term), request.Lineage, request.Incarnation, request.Owner, request.OperationID); err != nil {
			return nil, err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE installations SET latest_term = ? WHERE installation = ?`, int64(term), request.Installation); err != nil {
			return nil, err
		}
		if err := storeOperation(ctx, tx, request.Installation, request.OperationID, KindOpen, digest, result); err != nil {
			return nil, err
		}
		return result, nil
	})
}

func (r *Registry) appendStop(ctx context.Context, request AppendRequest) ([]byte, error) {
	if err := request.validate(); err != nil {
		return nil, err
	}
	digest := appendDigest(request)
	return r.transact(ctx, func(tx *sql.Tx) ([]byte, error) {
		if result, found, err := replayOperation(ctx, tx, request.Installation, request.OperationID, KindAppend, digest); err != nil || found {
			return result, err
		}
		installation, found, err := loadInstallation(ctx, tx, request.Installation)
		if err != nil {
			return nil, err
		}
		if !found || installation.latest == 0 {
			return nil, fmt.Errorf("%w: the installation has no open term", ErrForeign)
		}
		term, err := loadTerm(ctx, tx, request.Installation, installation.latest)
		if err != nil {
			return nil, err
		}
		entry := request.Entry
		if term.status != StatusOpen || entry.Term != term.term || request.Owner != term.owner {
			return nil, fmt.Errorf("%w: the append is not for the open term and its owner", ErrForeign)
		}
		if entry.Sequence <= term.sequence {
			stored, result, found, err := loadEntryAt(ctx, tx, request.Installation, entry.Term, entry.Sequence)
			if err != nil {
				return nil, err
			}
			if found && stored == entry {
				// Identical duplicate: the original signed receipt.
				return result, nil
			}
			return nil, ErrRollback
		}
		if entry.Sequence != term.sequence+1 {
			return nil, ErrSkipped
		}
		if entry.Previous != installation.chain {
			return nil, fmt.Errorf("%w: the predecessor digest is not the current chain", ErrConflict)
		}
		if entry.Chain != ChainDigest(request.Installation, entry) {
			return nil, fmt.Errorf("%w: the chain digest does not match the entry", ErrConflict)
		}
		entries, err := loadEntries(ctx, tx, request.Installation)
		if err != nil {
			return nil, err
		}
		for _, existing := range entries {
			if existing.Key == entry.Key || existing.StopID == entry.StopID {
				return nil, fmt.Errorf("%w: the key or stop is already in the floor", ErrConflict)
			}
		}
		entries = append(entries, entry)
		receipt := r.signer.SignAppend(AppendReceipt{
			Installation: request.Installation, Owner: request.Owner, Operation: request.OperationID,
			Entry: entry, Root: FloorRoot(request.Installation, entries),
		})
		result, err := json.Marshal(receipt)
		if err != nil {
			return nil, err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO entries(installation, position, term, sequence, stop_id, stop_key, lifetime, receipt, previous, chain, result)
			VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			request.Installation, int64(len(entries)), int64(entry.Term), int64(entry.Sequence), entry.StopID, entry.Key, entry.Lifetime,
			entry.Receipt, entry.Previous, entry.Chain, result); err != nil {
			return nil, err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE terms SET sequence = ? WHERE installation = ? AND term = ?`,
			int64(entry.Sequence), request.Installation, int64(term.term)); err != nil {
			return nil, err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE installations SET chain = ? WHERE installation = ?`, entry.Chain, request.Installation); err != nil {
			return nil, err
		}
		if err := storeOperation(ctx, tx, request.Installation, request.OperationID, KindAppend, digest, result); err != nil {
			return nil, err
		}
		return result, nil
	})
}

func (r *Registry) closeTerm(ctx context.Context, request CloseRequest) ([]byte, error) {
	if err := request.validate(); err != nil {
		return nil, err
	}
	digest := closeDigest(request)
	return r.transact(ctx, func(tx *sql.Tx) ([]byte, error) {
		if result, found, err := replayOperation(ctx, tx, request.Installation, request.OperationID, KindClose, digest); err != nil || found {
			return result, err
		}
		installation, found, err := loadInstallation(ctx, tx, request.Installation)
		if err != nil {
			return nil, err
		}
		if !found || installation.latest == 0 {
			return nil, fmt.Errorf("%w: the installation has no open term", ErrForeign)
		}
		term, err := loadTerm(ctx, tx, request.Installation, installation.latest)
		if err != nil {
			return nil, err
		}
		if term.status != StatusOpen || request.Term != term.term || request.Owner != term.owner {
			return nil, fmt.Errorf("%w: the close is not for the open term and its owner", ErrForeign)
		}
		entries, err := loadEntries(ctx, tx, request.Installation)
		if err != nil {
			return nil, err
		}
		root := FloorRoot(request.Installation, entries)
		if request.Sequence != term.sequence || request.Chain != installation.chain || request.Root != root || !sameEntries(request.Entries, entries) {
			return nil, fmt.Errorf("%w: the close does not bind the exact final sequence, chain, root and entries", ErrConflict)
		}
		receipt := r.signer.SignTerm(TermReceipt{
			Installation: request.Installation, Lineage: term.lineage, Incarnation: term.incarnation, Owner: term.owner,
			Term: term.term, Status: StatusClosed, Operation: request.OperationID, Sequence: term.sequence,
			Chain: installation.chain, Root: root, Entries: len(entries),
		})
		result, err := json.Marshal(receipt)
		if err != nil {
			return nil, err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE terms SET status = 'closed', close_operation = ? WHERE installation = ? AND term = ?`,
			request.OperationID, request.Installation, int64(term.term)); err != nil {
			return nil, err
		}
		if err := storeOperation(ctx, tx, request.Installation, request.OperationID, KindClose, digest, result); err != nil {
			return nil, err
		}
		return result, nil
	})
}

func (r *Registry) readCurrent(ctx context.Context, installation, nonce string) ([]byte, error) {
	if !validField(installation) {
		return nil, fmt.Errorf("%w: installation", ErrInvalid)
	}
	if nonce == "" {
		fresh, err := newNonce()
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrUnavailable, err)
		}
		nonce = fresh
	} else if !validNonce(nonce) {
		return nil, fmt.Errorf("%w: nonce", ErrInvalid)
	}
	tx, err := r.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	defer func() { _ = tx.Rollback() }()
	state := State{Installation: installation, Entries: []FloorEntry{}, Nonce: nonce}
	row, found, err := loadInstallation(ctx, tx, installation)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	if found && row.latest > 0 {
		term, err := loadTerm(ctx, tx, installation, row.latest)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrUnavailable, err)
		}
		entries, err := loadEntries(ctx, tx, installation)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrUnavailable, err)
		}
		operation := term.openOperation
		if term.status == StatusClosed {
			operation = term.closeOperation
		}
		state.Current = TermReceipt{
			Installation: installation, Lineage: term.lineage, Incarnation: term.incarnation, Owner: term.owner,
			Term: term.term, Status: term.status, Operation: operation, Sequence: term.sequence,
			Chain: row.chain, Root: FloorRoot(installation, entries), Entries: len(entries),
		}
		state.Entries = entries
	}
	result, err := json.Marshal(r.signer.SignState(state))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	return result, nil
}

// transact runs fn in one BEGIN IMMEDIATE transaction and commits it.
// Refusals pass through unchanged; any other failure is reported as
// ErrUnavailable because the outcome is unknown to the caller.
func (r *Registry) transact(ctx context.Context, fn func(*sql.Tx) ([]byte, error)) ([]byte, error) {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	result, err := fn(tx)
	if err != nil {
		_ = tx.Rollback()
		if refusal(err) {
			return nil, err
		}
		return nil, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	return result, nil
}

// refusal reports whether err is a typed refusal of the request.
func refusal(err error) bool {
	for _, sentinel := range []error{ErrTermOpen, ErrForeign, ErrRollback, ErrSkipped, ErrConflict, ErrInvalid, ErrUnauthenticated} {
		if errors.Is(err, sentinel) {
			return true
		}
	}
	return false
}

// ---- rows ----

type installationRow struct {
	lineage string
	latest  uint64
	chain   string
}

type termRow struct {
	term           uint64
	lineage        string
	incarnation    string
	owner          string
	status         string
	sequence       uint64
	openOperation  string
	closeOperation string
}

func loadInstallation(ctx context.Context, tx *sql.Tx, installation string) (installationRow, bool, error) {
	var row installationRow
	var latest int64
	err := tx.QueryRowContext(ctx, `SELECT lineage, latest_term, chain FROM installations WHERE installation = ?`, installation).
		Scan(&row.lineage, &latest, &row.chain)
	if errors.Is(err, sql.ErrNoRows) {
		return installationRow{}, false, nil
	}
	if err != nil {
		return installationRow{}, false, err
	}
	row.latest = uint64(latest)
	return row, true, nil
}

func loadTerm(ctx context.Context, tx *sql.Tx, installation string, term uint64) (termRow, error) {
	var row termRow
	var number, sequence int64
	err := tx.QueryRowContext(ctx, `SELECT term, lineage, incarnation, owner, status, sequence, open_operation, close_operation
		FROM terms WHERE installation = ? AND term = ?`, installation, int64(term)).
		Scan(&number, &row.lineage, &row.incarnation, &row.owner, &row.status, &sequence, &row.openOperation, &row.closeOperation)
	if err != nil {
		return termRow{}, fmt.Errorf("authority floor: load term %d: %w", term, err)
	}
	row.term, row.sequence = uint64(number), uint64(sequence)
	return row, nil
}

const entryColumns = `term, sequence, stop_id, stop_key, lifetime, receipt, previous, chain`

type scanner interface{ Scan(...any) error }

func scanEntry(row scanner, extra ...any) (FloorEntry, error) {
	var entry FloorEntry
	var term, sequence int64
	targets := append([]any{&term, &sequence, &entry.StopID, &entry.Key, &entry.Lifetime, &entry.Receipt, &entry.Previous, &entry.Chain}, extra...)
	if err := row.Scan(targets...); err != nil {
		return FloorEntry{}, err
	}
	entry.Term, entry.Sequence = uint64(term), uint64(sequence)
	return entry, nil
}

// loadEntries returns the complete floor in journal order.
func loadEntries(ctx context.Context, tx *sql.Tx, installation string) ([]FloorEntry, error) {
	rows, err := tx.QueryContext(ctx, `SELECT `+entryColumns+` FROM entries WHERE installation = ? ORDER BY position`, installation)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	entries := []FloorEntry{}
	for rows.Next() {
		entry, err := scanEntry(rows)
		if err != nil {
			return nil, err
		}
		entries = append(entries, entry)
	}
	return entries, rows.Err()
}

func loadEntryAt(ctx context.Context, tx *sql.Tx, installation string, term, sequence uint64) (FloorEntry, []byte, bool, error) {
	var result []byte
	entry, err := scanEntry(tx.QueryRowContext(ctx, `SELECT `+entryColumns+`, result FROM entries WHERE installation = ? AND term = ? AND sequence = ?`,
		installation, int64(term), int64(sequence)), &result)
	if errors.Is(err, sql.ErrNoRows) {
		return FloorEntry{}, nil, false, nil
	}
	if err != nil {
		return FloorEntry{}, nil, false, err
	}
	return entry, result, true, nil
}

// replayOperation returns the stored result of an operation ID with the
// same canonical request, or ErrConflict for the same ID with another
// request.
func replayOperation(ctx context.Context, tx *sql.Tx, installation, operation, kind, digest string) ([]byte, bool, error) {
	var storedKind, storedDigest string
	var result []byte
	err := tx.QueryRowContext(ctx, `SELECT kind, request, result FROM operations WHERE installation = ? AND operation = ?`, installation, operation).
		Scan(&storedKind, &storedDigest, &result)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	if storedKind != kind || storedDigest != digest {
		return nil, false, fmt.Errorf("%w: the operation ID was used for another request", ErrConflict)
	}
	return result, true, nil
}

func storeOperation(ctx context.Context, tx *sql.Tx, installation, operation, kind, digest string, result []byte) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO operations(installation, operation, kind, request, result) VALUES(?, ?, ?, ?, ?)`,
		installation, operation, kind, digest, result)
	return err
}

func sameEntries(a, b []FloorEntry) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// ---- validation and canonical request digests ----

// ValidField reports whether value satisfies the registry's rule for every
// identifier, key, lifetime and digest field: non-empty UTF-8 of at most
// MaxFieldBytes bytes without control characters. An owner checks the fields
// of a stop with it before any local commit, so an entry the registry must
// refuse never reaches the owner's outbox.
func ValidField(value string) bool { return validField(value) }

// ValidateEntry applies the registry's AppendStop entry rules to entry. The
// error wraps ErrInvalid; the registry refuses exactly these entries.
func ValidateEntry(entry FloorEntry) error { return validEntry(entry) }

// validField accepts a non-empty bounded UTF-8 string without control
// characters.
func validField(value string) bool {
	if value == "" || len(value) > MaxFieldBytes || !utf8.ValidString(value) {
		return false
	}
	for _, r := range value {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

func validNonce(nonce string) bool {
	if len(nonce) < minNonceChars || len(nonce) > maxNonceChars {
		return false
	}
	for _, c := range nonce {
		if !strings.ContainsRune("0123456789abcdefABCDEF", c) {
			return false
		}
	}
	return true
}

func newNonce() (string, error) {
	var raw [nonceBytes]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw[:]), nil
}

func invalid(what string) error { return fmt.Errorf("%w: %s", ErrInvalid, what) }

func (request OpenRequest) validate() error {
	switch {
	case !validField(request.OperationID):
		return invalid("operation ID")
	case !validField(request.Installation):
		return invalid("installation")
	case !validField(request.Lineage):
		return invalid("lineage")
	case !validField(request.Incarnation):
		return invalid("incarnation")
	case !validField(request.Owner):
		return invalid("owner")
	case request.Predecessor >= math.MaxInt64:
		return invalid("predecessor")
	}
	return nil
}

func validEntry(entry FloorEntry) error {
	switch {
	case entry.Term == 0 || entry.Term > math.MaxInt64:
		return invalid("entry term")
	case entry.Sequence == 0 || entry.Sequence > math.MaxInt64:
		return invalid("entry sequence")
	case !validField(entry.StopID):
		return invalid("entry stop ID")
	case !validField(entry.Key):
		return invalid("entry key")
	case !validField(entry.Lifetime):
		return invalid("entry lifetime")
	case !validField(entry.Receipt):
		return invalid("entry receipt digest")
	case !validField(entry.Previous):
		return invalid("entry predecessor digest")
	case !validField(entry.Chain):
		return invalid("entry chain digest")
	}
	return nil
}

func (request AppendRequest) validate() error {
	switch {
	case !validField(request.OperationID):
		return invalid("operation ID")
	case !validField(request.Installation):
		return invalid("installation")
	case !validField(request.Owner):
		return invalid("owner")
	}
	return validEntry(request.Entry)
}

func (request CloseRequest) validate() error {
	switch {
	case !validField(request.OperationID):
		return invalid("operation ID")
	case !validField(request.Installation):
		return invalid("installation")
	case !validField(request.Owner):
		return invalid("owner")
	case request.Term == 0 || request.Term > math.MaxInt64:
		return invalid("term")
	case request.Sequence > math.MaxInt64:
		return invalid("sequence")
	case !validField(request.Chain):
		return invalid("chain digest")
	case !validField(request.Root):
		return invalid("root digest")
	}
	for _, entry := range request.Entries {
		if err := validEntry(entry); err != nil {
			return err
		}
	}
	return nil
}

func (e *encoder) entry(entry FloorEntry) {
	e.num(entry.Term)
	e.num(entry.Sequence)
	e.str(entry.StopID)
	e.str(entry.Key)
	e.str(entry.Lifetime)
	e.str(entry.Receipt)
	e.str(entry.Previous)
	e.str(entry.Chain)
}

// openDigest, appendDigest and closeDigest are the canonical request digests
// that make an operation ID idempotent.
func openDigest(request OpenRequest) string {
	e := newEncoder("request.open")
	e.str(request.OperationID)
	e.str(request.Installation)
	e.str(request.Lineage)
	e.str(request.Incarnation)
	e.str(request.Owner)
	e.num(request.Predecessor)
	return e.sum()
}

func appendDigest(request AppendRequest) string {
	e := newEncoder("request.append")
	e.str(request.OperationID)
	e.str(request.Installation)
	e.str(request.Owner)
	e.entry(request.Entry)
	return e.sum()
}

func closeDigest(request CloseRequest) string {
	e := newEncoder("request.close")
	e.str(request.OperationID)
	e.str(request.Installation)
	e.str(request.Owner)
	e.num(request.Term)
	e.num(request.Sequence)
	e.str(request.Chain)
	e.str(request.Root)
	e.num(uint64(len(request.Entries)))
	for _, entry := range request.Entries {
		e.entry(entry)
	}
	return e.sum()
}

// ---- file placement ----

// prepareRegistryFile resolves the registry path, refuses a location inside
// a Plug store, and creates the parent directory (0700) and file (0600).
func prepareRegistryFile(path string, storeDirs []string) (string, error) {
	if path == "" {
		return "", errors.New("authority floor: a registry file path is required")
	}
	absolute, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	if filepath.Base(absolute) == storeFileName {
		return "", errInsideStore
	}
	if err := outsideStores(absolute, storeDirs); err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(absolute), 0o700); err != nil {
		return "", err
	}
	dir, err := filepath.EvalSymlinks(filepath.Dir(absolute))
	if err != nil {
		return "", err
	}
	info, err := os.Stat(dir)
	if err != nil {
		return "", err
	}
	if info.Mode().Perm()&0o022 != 0 {
		return "", fmt.Errorf("authority floor: the registry directory %s must not be writable by group or others", dir)
	}
	resolved := filepath.Join(dir, filepath.Base(absolute))
	if err := outsideStores(resolved, storeDirs); err != nil {
		return "", err
	}
	if err := createPrivateFile(resolved); err != nil {
		return "", err
	}
	if info, err = os.Lstat(resolved); err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("authority floor: the registry file %s is not a regular file", resolved)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return "", fmt.Errorf("authority floor: the registry file %s must not be accessible to group or others", resolved)
	}
	return resolved, nil
}

// createPrivateFile creates a missing file 0600 and makes its directory entry
// durable. An existing path is left for the caller to check.
func createPrivateFile(path string) error {
	file, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, fs.ErrExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	return syncDir(filepath.Dir(path))
}

func syncDir(dir string) error {
	handle, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer func() { _ = handle.Close() }()
	return handle.Sync()
}

// outsideStores refuses a registry path inside a Plug store directory.
func outsideStores(path string, storeDirs []string) error {
	for _, part := range strings.Split(filepath.ToSlash(path), "/") {
		if part == storeDirName {
			return errInsideStore
		}
	}
	if siblings, err := os.ReadDir(filepath.Dir(path)); err == nil {
		for _, sibling := range siblings {
			name := sibling.Name()
			if name == storeDirName || name == storeFileName || strings.HasSuffix(name, storeLockSuffix) {
				return errInsideStore
			}
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	for _, store := range storeDirs {
		if store == "" {
			continue
		}
		root, err := filepath.Abs(store)
		if err != nil {
			return err
		}
		if real, err := filepath.EvalSymlinks(root); err == nil {
			root = real
		}
		rel, err := filepath.Rel(root, path)
		if err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return errInsideStore
		}
	}
	return nil
}
