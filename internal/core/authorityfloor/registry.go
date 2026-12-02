// Package authorityfloor contains the small independent authority registry
// used by the provisional I owner. It deliberately has no dependency on the
// Plug store, lease or graph packages. The registry is durable in its own
// SQLite file and exposes a narrow signed HTTP interface for owner processes.
package authorityfloor

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite"
)

var (
	ErrTermOpen    = errors.New("authority floor term already open")
	ErrForeignTerm = errors.New("authority floor term is foreign")
	ErrRollback    = errors.New("authority floor update rolls back committed state")
	ErrSkipped     = errors.New("authority floor update skips a sequence")
	ErrConflict    = errors.New("authority floor operation conflicts with a prior operation")
	ErrInvalid     = errors.New("authority floor request is invalid")
	ErrUnavailable = errors.New("authority floor registry is unavailable")
	ErrNotFound    = errors.New("authority floor record was not found")
)

const (
	TermOpen   = "open"
	TermClosed = "closed"
	TermPath   = "/v1/term/open"
	ClosePath  = "/v1/term/close"
	FloorPath  = "/v1/floor/advance"
	StatePath  = "/v1/state"
)

// OpenRequest binds an owner term to the independent installation identity.
// OperationID is immutable and makes a lost response replayable.
type OpenRequest struct {
	OperationID  string `json:"operationId"`
	Installation string `json:"installation"`
	Lineage      string `json:"lineage"`
	Incarnation  string `json:"incarnation"`
	Owner        string `json:"owner"`
}

// Term is the signed state returned by the registry. Number zero means that
// no term has ever been opened.
type Term struct {
	Installation string `json:"installation"`
	Lineage      string `json:"lineage"`
	Incarnation  string `json:"incarnation"`
	Owner        string `json:"owner"`
	Number       uint64 `json:"term"`
	Status       string `json:"status"`
	Sequence     uint64 `json:"sequence"`
	Digest       string `json:"digest"`
	Signature    string `json:"signature"`
}

// FloorEntry is the canonical externally visible denial entry. The registry
// stores no bearer or credential material.
type FloorEntry struct {
	StopID   string `json:"stopId"`
	Key      string `json:"key"`
	Lifetime string `json:"lifetime"`
	Digest   string `json:"digest"`
}

// FloorRequest advances one contiguous sequence in the open term.
type FloorRequest struct {
	OperationID string       `json:"operationId"`
	Term        uint64       `json:"term"`
	Sequence    uint64       `json:"sequence"`
	Previous    string       `json:"previous"`
	Entries     []FloorEntry `json:"entries"`
	Digest      string       `json:"digest"`
}

// CloseRequest seals the current open term at its exact floor state.
type CloseRequest struct {
	OperationID string       `json:"operationId"`
	Term        uint64       `json:"term"`
	Sequence    uint64       `json:"sequence"`
	Digest      string       `json:"digest"`
	Entries     []FloorEntry `json:"entries"`
}

// State is a fresh consistent registry read.
type State struct {
	Term    Term         `json:"term"`
	Entries []FloorEntry `json:"entries"`
}

// API is the authority interface consumed by the owner and stop writer. Both
// Registry and Client implement it, which keeps unit tests independent of the
// transport while integration tests use the real loopback server.
type API interface {
	OpenTerm(context.Context, OpenRequest) (Term, error)
	CloseTerm(context.Context, CloseRequest) (Term, error)
	AdvanceFloor(context.Context, FloorRequest) (Term, error)
	ReadCurrent(context.Context) (State, error)
}

type operation struct {
	Kind  string
	Hash  string
	Reply []byte
}

// Registry is the independent durable registry. Its database file must not be
// inside the Plug store directory or its rollback boundary.
type Registry struct {
	db  *sql.DB
	key []byte
	mu  sync.Mutex
}

// Open creates or opens a registry file and initializes its schema. The file
// is created with owner-only permissions when it does not exist.
func Open(path string, trustKey []byte) (*Registry, error) {
	if path == "" || len(trustKey) < 16 {
		return nil, ErrInvalid
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("authority floor mkdir: %w", err)
	}
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil && !errors.Is(err, os.ErrExist) {
			return nil, fmt.Errorf("authority floor create: %w", err)
		}
		if file != nil {
			_ = file.Close()
		}
	}
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)")
	if err != nil {
		return nil, fmt.Errorf("authority floor sqlite: %w", err)
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	r := &Registry{db: db, key: append([]byte(nil), trustKey...)}
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS registry_state (
		id INTEGER PRIMARY KEY CHECK (id=1), installation TEXT NOT NULL DEFAULT '',
		lineage TEXT NOT NULL DEFAULT '', incarnation TEXT NOT NULL DEFAULT '',
		owner TEXT NOT NULL DEFAULT '', term INTEGER NOT NULL DEFAULT 0,
		status TEXT NOT NULL DEFAULT 'closed', sequence INTEGER NOT NULL DEFAULT 0,
		digest TEXT NOT NULL DEFAULT '', signature TEXT NOT NULL DEFAULT '',
		entries BLOB NOT NULL DEFAULT '[]'
	)`); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("authority floor schema: %w", err)
	}
	if _, err := db.Exec(`INSERT OR IGNORE INTO registry_state(id) VALUES (1)`); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("authority floor state: %w", err)
	}
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS registry_ops (
		operation_id TEXT PRIMARY KEY, kind TEXT NOT NULL, request_hash TEXT NOT NULL, reply BLOB NOT NULL
	)`); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("authority floor operations: %w", err)
	}
	return r, nil
}

func (r *Registry) Close() error {
	if r == nil || r.db == nil {
		return nil
	}
	return r.db.Close()
}

func (r *Registry) OpenTerm(ctx context.Context, req OpenRequest) (Term, error) {
	if err := validateOpen(req); err != nil {
		return Term{}, err
	}
	return r.mutate(ctx, "open", req.OperationID, req, func(tx *sql.Tx, current stateRow) (Term, error) {
		if current.Status == TermOpen {
			return Term{}, ErrTermOpen
		}
		next := current.Term + 1
		term := Term{Installation: req.Installation, Lineage: req.Lineage, Incarnation: req.Incarnation, Owner: req.Owner, Number: next, Status: TermOpen, Digest: current.Digest}
		term.Signature = r.sign(term)
		if _, err := tx.ExecContext(ctx, `UPDATE registry_state SET installation=?,lineage=?,incarnation=?,owner=?,term=?,status=?,sequence=0,digest=?,signature=?,entries='[]' WHERE id=1`, req.Installation, req.Lineage, req.Incarnation, req.Owner, next, TermOpen, term.Digest, term.Signature); err != nil {
			return Term{}, err
		}
		return term, nil
	})
}

func (r *Registry) CloseTerm(ctx context.Context, req CloseRequest) (Term, error) {
	if err := validateClose(req); err != nil {
		return Term{}, err
	}
	return r.mutate(ctx, "close", req.OperationID, req, func(tx *sql.Tx, current stateRow) (Term, error) {
		if current.Status != TermOpen || current.Term != req.Term {
			return Term{}, ErrForeignTerm
		}
		if current.Sequence != req.Sequence || current.Digest != req.Digest {
			return Term{}, ErrConflict
		}
		entries, err := decodeEntries(current.Entries)
		if err != nil || !sameEntries(entries, req.Entries) {
			return Term{}, ErrConflict
		}
		term := current.term()
		term.Status = TermClosed
		term.Signature = r.sign(term)
		if _, err := tx.ExecContext(ctx, `UPDATE registry_state SET status=?,signature=? WHERE id=1`, TermClosed, term.Signature); err != nil {
			return Term{}, err
		}
		return term, nil
	})
}

func (r *Registry) AdvanceFloor(ctx context.Context, req FloorRequest) (Term, error) {
	if err := validateFloor(req); err != nil {
		return Term{}, err
	}
	return r.mutate(ctx, "floor", req.OperationID, req, func(tx *sql.Tx, current stateRow) (Term, error) {
		if current.Status != TermOpen || current.Term != req.Term {
			return Term{}, ErrForeignTerm
		}
		if req.Sequence <= current.Sequence {
			return Term{}, ErrRollback
		}
		if req.Sequence != current.Sequence+1 {
			return Term{}, ErrSkipped
		}
		if req.Previous != current.Digest {
			return Term{}, ErrConflict
		}
		want := floorDigest(current.Digest, req.Sequence, req.Entries)
		if req.Digest != want {
			return Term{}, ErrConflict
		}
		encoded, _ := json.Marshal(req.Entries)
		term := current.term()
		term.Sequence, term.Digest = req.Sequence, req.Digest
		term.Signature = r.sign(term)
		if _, err := tx.ExecContext(ctx, `UPDATE registry_state SET sequence=?,digest=?,signature=?,entries=? WHERE id=1`, req.Sequence, req.Digest, term.Signature, encoded); err != nil {
			return Term{}, err
		}
		return term, nil
	})
}

func (r *Registry) ReadCurrent(ctx context.Context) (State, error) {
	if r == nil || r.db == nil {
		return State{}, ErrUnavailable
	}
	row, err := r.readState(ctx)
	if err != nil {
		return State{}, err
	}
	entries, err := decodeEntries(row.Entries)
	if err != nil {
		return State{}, err
	}
	return State{Term: row.term(), Entries: entries}, nil
}

type stateRow struct {
	Installation, Lineage, Incarnation, Owner, Status, Digest, Signature string
	Term, Sequence                                                       uint64
	Entries                                                              []byte
}

func (s stateRow) term() Term {
	return Term{Installation: s.Installation, Lineage: s.Lineage, Incarnation: s.Incarnation, Owner: s.Owner, Number: s.Term, Status: s.Status, Sequence: s.Sequence, Digest: s.Digest, Signature: s.Signature}
}

func (r *Registry) readState(ctx context.Context) (stateRow, error) {
	var row stateRow
	err := r.db.QueryRowContext(ctx, `SELECT installation,lineage,incarnation,owner,term,status,sequence,digest,signature,entries FROM registry_state WHERE id=1`).Scan(&row.Installation, &row.Lineage, &row.Incarnation, &row.Owner, &row.Term, &row.Status, &row.Sequence, &row.Digest, &row.Signature, &row.Entries)
	if err != nil {
		return stateRow{}, fmt.Errorf("authority floor state read: %w", err)
	}
	return row, nil
}

func (r *Registry) mutate(ctx context.Context, kind, operationID string, request any, apply func(*sql.Tx, stateRow) (Term, error)) (Term, error) {
	if r == nil || r.db == nil {
		return Term{}, ErrUnavailable
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	hash := requestHash(request)
	tx, err := r.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil {
		return Term{}, fmt.Errorf("authority floor begin: %w", err)
	}
	defer tx.Rollback()
	var prior operation
	err = tx.QueryRowContext(ctx, `SELECT kind,request_hash,reply FROM registry_ops WHERE operation_id=?`, operationID).Scan(&prior.Kind, &prior.Hash, &prior.Reply)
	if err == nil {
		if prior.Kind != kind || prior.Hash != hash {
			return Term{}, ErrConflict
		}
		var term Term
		if json.Unmarshal(prior.Reply, &term) != nil {
			return Term{}, ErrConflict
		}
		return term, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return Term{}, fmt.Errorf("authority floor operation lookup: %w", err)
	}
	var current stateRow
	err = tx.QueryRowContext(ctx, `SELECT installation,lineage,incarnation,owner,term,status,sequence,digest,signature,entries FROM registry_state WHERE id=1`).Scan(&current.Installation, &current.Lineage, &current.Incarnation, &current.Owner, &current.Term, &current.Status, &current.Sequence, &current.Digest, &current.Signature, &current.Entries)
	if err != nil {
		return Term{}, fmt.Errorf("authority floor state transaction: %w", err)
	}
	term, err := apply(tx, current)
	if err != nil {
		return Term{}, err
	}
	reply, _ := json.Marshal(term)
	if _, err := tx.ExecContext(ctx, `INSERT INTO registry_ops(operation_id,kind,request_hash,reply) VALUES(?,?,?,?)`, operationID, kind, hash, reply); err != nil {
		return Term{}, fmt.Errorf("authority floor operation save: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return Term{}, fmt.Errorf("authority floor commit: %w", err)
	}
	return term, nil
}

func requestHash(value any) string {
	data, _ := json.Marshal(value)
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func (r *Registry) sign(term Term) string {
	term.Signature = ""
	data, _ := json.Marshal(term)
	mac := hmac.New(sha256.New, r.key)
	_, _ = mac.Write(data)
	return hex.EncodeToString(mac.Sum(nil))
}

func floorDigest(previous string, sequence uint64, entries []FloorEntry) string {
	data, _ := json.Marshal(struct {
		Previous string       `json:"previous"`
		Sequence uint64       `json:"sequence"`
		Entries  []FloorEntry `json:"entries"`
	}{previous, sequence, entries})
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func decodeEntries(raw []byte) ([]FloorEntry, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	var entries []FloorEntry
	if err := json.Unmarshal(raw, &entries); err != nil {
		return nil, err
	}
	return entries, nil
}

func sameEntries(a, b []FloorEntry) bool {
	left, _ := json.Marshal(a)
	right, _ := json.Marshal(b)
	return hmac.Equal(left, right)
}

func validateOpen(req OpenRequest) error {
	if req.OperationID == "" || req.Installation == "" || req.Lineage == "" || req.Incarnation == "" || req.Owner == "" || strings.TrimSpace(req.OperationID) != req.OperationID {
		return ErrInvalid
	}
	return nil
}

func validateClose(req CloseRequest) error {
	if req.OperationID == "" || req.Term == 0 || req.Digest == "" || req.Entries == nil {
		return ErrInvalid
	}
	return nil
}

func validateFloor(req FloorRequest) error {
	if req.OperationID == "" || req.Term == 0 || req.Sequence == 0 || req.Previous == "" || req.Digest == "" || len(req.Entries) != 1 {
		return ErrInvalid
	}
	entry := req.Entries[0]
	if entry.StopID == "" || entry.Key == "" || entry.Lifetime == "" || entry.Digest == "" {
		return ErrInvalid
	}
	return nil
}

// HTTPServer is a loopback-only registry process boundary.
type HTTPServer struct {
	server   *http.Server
	listener net.Listener
	registry *Registry
}

func (r *Registry) Listen(ctx context.Context, address string) (*HTTPServer, error) {
	if r == nil {
		return nil, ErrUnavailable
	}
	host, _, err := net.SplitHostPort(address)
	if err != nil || (host != "127.0.0.1" && host != "::1" && host != "localhost") {
		return nil, ErrInvalid
	}
	listener, err := (&net.ListenConfig{}).Listen(ctx, "tcp", address)
	if err != nil {
		return nil, err
	}
	server := &http.Server{Handler: r.handler(), ReadHeaderTimeout: 2 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second}
	return &HTTPServer{server: server, listener: listener, registry: r}, nil
}

func (s *HTTPServer) Addr() net.Addr                     { return s.listener.Addr() }
func (s *HTTPServer) Serve() error                       { return s.server.Serve(s.listener) }
func (s *HTTPServer) Close() error                       { return s.server.Close() }
func (s *HTTPServer) Shutdown(ctx context.Context) error { return s.server.Shutdown(ctx) }

func (r *Registry) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc(TermPath, r.handleOpen)
	mux.HandleFunc(ClosePath, r.handleClose)
	mux.HandleFunc(FloorPath, r.handleFloor)
	mux.HandleFunc(StatePath, r.handleState)
	return mux
}

func (r *Registry) handleOpen(w http.ResponseWriter, req *http.Request) {
	var body OpenRequest
	if !decodeRequest(w, req, &body) {
		return
	}
	term, err := r.OpenTerm(req.Context(), body)
	writeReply(w, term, err)
}
func (r *Registry) handleClose(w http.ResponseWriter, req *http.Request) {
	var body CloseRequest
	if !decodeRequest(w, req, &body) {
		return
	}
	term, err := r.CloseTerm(req.Context(), body)
	writeReply(w, term, err)
}
func (r *Registry) handleFloor(w http.ResponseWriter, req *http.Request) {
	var body FloorRequest
	if !decodeRequest(w, req, &body) {
		return
	}
	term, err := r.AdvanceFloor(req.Context(), body)
	writeReply(w, term, err)
}
func (r *Registry) handleState(w http.ResponseWriter, req *http.Request) {
	if req.Method != http.MethodGet {
		http.Error(w, "method", http.StatusMethodNotAllowed)
		return
	}
	state, err := r.ReadCurrent(req.Context())
	if err != nil {
		writeReply(w, state, err)
		return
	}
	writeJSON(w, http.StatusOK, state)
}

func decodeRequest(w http.ResponseWriter, req *http.Request, target any) bool {
	if req.Method != http.MethodPost || req.URL.RawQuery != "" {
		http.Error(w, "method", http.StatusMethodNotAllowed)
		return false
	}
	defer req.Body.Close()
	if err := json.NewDecoder(req.Body).Decode(target); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return false
	}
	return true
}

func writeReply(w http.ResponseWriter, value any, err error) {
	if err != nil {
		status := http.StatusConflict
		if errors.Is(err, ErrUnavailable) {
			status = http.StatusServiceUnavailable
		}
		if errors.Is(err, ErrInvalid) {
			status = http.StatusBadRequest
		}
		http.Error(w, err.Error(), status)
		return
	}
	writeJSON(w, http.StatusOK, value)
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

// Client is the signed loopback transport to a Registry.
type Client struct {
	Endpoint string
	Key      []byte
	HTTP     *http.Client
}

func (c Client) call(ctx context.Context, method, path string, request, response any) error {
	if c.Endpoint == "" || len(c.Key) < 16 {
		return ErrUnavailable
	}
	data, _ := json.Marshal(request)
	mac := hmac.New(sha256.New, c.Key)
	_, _ = mac.Write(data)
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(c.Endpoint, "/")+path, strings.NewReader(string(data)))
	if err != nil {
		return ErrUnavailable
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Authority-Signature", hex.EncodeToString(mac.Sum(nil)))
	httpClient := c.HTTP
	if httpClient == nil {
		httpClient = http.DefaultClient
	}
	res, err := httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	defer res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return classifyRemote(res.StatusCode)
	}
	if err := json.NewDecoder(res.Body).Decode(response); err != nil {
		return fmt.Errorf("%w: malformed response", ErrUnavailable)
	}
	return nil
}

func (c Client) OpenTerm(ctx context.Context, req OpenRequest) (Term, error) {
	var out Term
	err := c.call(ctx, http.MethodPost, TermPath, req, &out)
	return out, err
}
func (c Client) CloseTerm(ctx context.Context, req CloseRequest) (Term, error) {
	var out Term
	err := c.call(ctx, http.MethodPost, ClosePath, req, &out)
	return out, err
}
func (c Client) AdvanceFloor(ctx context.Context, req FloorRequest) (Term, error) {
	var out Term
	err := c.call(ctx, http.MethodPost, FloorPath, req, &out)
	return out, err
}
func (c Client) ReadCurrent(ctx context.Context) (State, error) {
	var out State
	err := c.call(ctx, http.MethodGet, StatePath, struct{}{}, &out)
	return out, err
}

func classifyRemote(status int) error {
	switch status {
	case http.StatusConflict:
		return ErrConflict
	case http.StatusBadRequest:
		return ErrInvalid
	default:
		return ErrUnavailable
	}
}

func (r *Registry) AppendStop(ctx context.Context, term uint64, operationID string, entry FloorEntry) (Term, error) {
	state, err := r.ReadCurrent(ctx)
	if err != nil {
		return Term{}, err
	}
	return r.AdvanceFloor(ctx, FloorRequest{OperationID: operationID, Term: term, Sequence: state.Term.Sequence + 1, Previous: state.Term.Digest, Entries: []FloorEntry{entry}, Digest: floorDigest(state.Term.Digest, state.Term.Sequence+1, []FloorEntry{entry})})
}

func (c Client) AppendStop(ctx context.Context, term uint64, operationID string, entry FloorEntry) (Term, error) {
	state, err := c.ReadCurrent(ctx)
	if err != nil {
		return Term{}, err
	}
	req := FloorRequest{OperationID: operationID, Term: term, Sequence: state.Term.Sequence + 1, Previous: state.Term.Digest, Entries: []FloorEntry{entry}}
	req.Digest = floorDigest(req.Previous, req.Sequence, req.Entries)
	return c.AdvanceFloor(ctx, req)
}

func (r *Registry) URL() *url.URL { return nil }
