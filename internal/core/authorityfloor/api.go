// Package authorityfloor is the provisional V1 external term and floor
// registry (Authority §5, Storage M3) and its owner client. The registry is a
// separate durable service with its own SQLite file and process boundary; it
// has no dependency on the Plug store, lease or graph packages.
//
// Trust binding (V1 fixture profile): the registry signs every result with an
// Ed25519 key whose public half the owner pins; every mutation is
// authenticated with an HMAC-SHA256 installation capability key. Both keys
// are fixture-only and never derived from the Plug store.
package authorityfloor

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"sort"
	"strconv"
)

// Version is the canonical encoding domain for every digest and signature.
const Version = "plug.v1.authority-floor.1"

const (
	StatusOpen   = "open"
	StatusClosed = "closed"
)

var (
	// ErrTermOpen refuses OpenTerm while another term of the installation is
	// open (second dispatcher).
	ErrTermOpen = errors.New("authority floor: a term is already open for the installation")
	// ErrForeign refuses a request for a different lineage, owner or term.
	ErrForeign = errors.New("authority floor: foreign installation, lineage, owner or term")
	// ErrRollback refuses an append at or below the current sequence that
	// does not exactly match the stored entry.
	ErrRollback = errors.New("authority floor: update rolls back committed floor state")
	// ErrSkipped refuses an append that skips a sequence.
	ErrSkipped = errors.New("authority floor: update skips a sequence")
	// ErrConflict refuses a predecessor, digest, key or operation mismatch.
	ErrConflict = errors.New("authority floor: request conflicts with committed state")
	// ErrInvalid refuses a malformed request.
	ErrInvalid = errors.New("authority floor: invalid request")
	// ErrUnauthenticated refuses a request without a valid capability MAC.
	ErrUnauthenticated = errors.New("authority floor: unauthenticated request")
	// ErrSignature reports a result whose registry signature does not verify.
	ErrSignature = errors.New("authority floor: registry signature does not verify")
	// ErrUnavailable reports that the registry could not be reached or did
	// not return a verifiable result. The outcome of a mutation is unknown.
	ErrUnavailable = errors.New("authority floor: registry unavailable")
)

// FloorEntry is one canonical keyed denial in the ordered journal. Its
// payload excludes secrets: Key is a non-secret stop key and Receipt is the
// digest of the durable local stop receipt.
type FloorEntry struct {
	Term     uint64 `json:"term"`
	Sequence uint64 `json:"sequence"`
	StopID   string `json:"stopId"`
	Key      string `json:"key"`
	Lifetime string `json:"lifetime"`
	Receipt  string `json:"receipt"`
	// Previous is the journal chain digest before this entry and Chain the
	// digest after it. (Term, Sequence) is the never-reused position.
	Previous string `json:"previous"`
	Chain    string `json:"chain"`
}

// OpenRequest opens the next term for an installation. OperationID makes a
// lost response replayable; Predecessor is the expected last term number
// (zero for the first term).
type OpenRequest struct {
	OperationID  string `json:"operationId"`
	Installation string `json:"installation"`
	Lineage      string `json:"lineage"`
	Incarnation  string `json:"incarnation"`
	Owner        string `json:"owner"`
	Predecessor  uint64 `json:"predecessor"`
}

// TermReceipt is the signed term state returned by OpenTerm and CloseTerm
// and embedded in State.
type TermReceipt struct {
	Registry     string `json:"registry"`
	Installation string `json:"installation"`
	Lineage      string `json:"lineage"`
	Incarnation  string `json:"incarnation"`
	Owner        string `json:"owner"`
	Term         uint64 `json:"term"`
	Status       string `json:"status"`
	Operation    string `json:"operation"`
	// Sequence is the last appended sequence within Term.
	Sequence uint64 `json:"sequence"`
	// Chain is the journal chain digest after the last entry of any term.
	Chain string `json:"chain"`
	// Root is the keyed snapshot root of the complete floor, including the
	// floor carried from earlier terms.
	Root      string `json:"root"`
	Entries   int    `json:"entries"`
	Signature string `json:"signature"`
}

// AppendRequest advances the floor by exactly one entry in the open term.
// The client computes Entry.Chain with ChainDigest.
type AppendRequest struct {
	OperationID  string     `json:"operationId"`
	Installation string     `json:"installation"`
	Owner        string     `json:"owner"`
	Entry        FloorEntry `json:"entry"`
}

// AppendReceipt is the signed result of AppendStop.
type AppendReceipt struct {
	Registry     string     `json:"registry"`
	Installation string     `json:"installation"`
	Owner        string     `json:"owner"`
	Operation    string     `json:"operation"`
	Entry        FloorEntry `json:"entry"`
	Root         string     `json:"root"`
	Signature    string     `json:"signature"`
}

// CloseRequest seals the open term at its exact final journal state: the
// term's last Sequence, the journal Chain digest after the last entry of any
// term, the floor Root and the number of floor Entries, each exactly as the
// seal (TermReceipt) binds them. The floor includes the entries carried from
// earlier terms. The request carries no entries, so its size does not grow
// with the floor: the registry checks every value against the entries it
// already holds. A caller derives Chain with JournalChain over its own
// complete floor, so the digest commits to every field of every entry in
// journal order.
type CloseRequest struct {
	OperationID  string `json:"operationId"`
	Installation string `json:"installation"`
	Owner        string `json:"owner"`
	Term         uint64 `json:"term"`
	Sequence     uint64 `json:"sequence"`
	Chain        string `json:"chain"`
	Root         string `json:"root"`
	Entries      int    `json:"entries"`
}

// State is a fresh signed read of an installation: its latest term (open or
// closed; Term zero when none was opened) and its complete floor in journal
// order.
type State struct {
	Registry     string       `json:"registry"`
	Installation string       `json:"installation"`
	Current      TermReceipt  `json:"current"`
	Entries      []FloorEntry `json:"entries"`
	Nonce        string       `json:"nonce"`
	Signature    string       `json:"signature"`
}

// API is the owner-facing registry interface. Client implements it over the
// loopback HTTP boundary; Registry implements it in the registry process.
type API interface {
	OpenTerm(context.Context, OpenRequest) (TermReceipt, error)
	AppendStop(context.Context, AppendRequest) (AppendReceipt, error)
	CloseTerm(context.Context, CloseRequest) (TermReceipt, error)
	ReadCurrent(ctx context.Context, installation string) (State, error)
}

// ---- canonical encoding ----

// encoder writes a versioned, length-framed, domain-separated encoding.
type encoder struct{ buf []byte }

func newEncoder(domain string) *encoder {
	e := &encoder{}
	e.str(Version)
	e.str(domain)
	return e
}

func (e *encoder) str(value string) {
	var n [4]byte
	binary.BigEndian.PutUint32(n[:], uint32(len(value)))
	e.buf = append(e.buf, n[:]...)
	e.buf = append(e.buf, value...)
}

func (e *encoder) num(value uint64) { e.str(strconv.FormatUint(value, 10)) }

func (e *encoder) sum() string {
	digest := sha256.Sum256(e.buf)
	return hex.EncodeToString(digest[:])
}

// Genesis is the journal chain digest of an installation before its first
// entry.
func Genesis(installation, lineage string) string {
	e := newEncoder("genesis")
	e.str(installation)
	e.str(lineage)
	return e.sum()
}

// ChainDigest returns the journal chain digest after entry, binding its
// position, identity, key, lifetime, receipt digest and predecessor.
func ChainDigest(installation string, entry FloorEntry) string {
	e := newEncoder("entry")
	e.str(installation)
	e.num(entry.Term)
	e.num(entry.Sequence)
	e.str(entry.StopID)
	e.str(entry.Key)
	e.str(entry.Lifetime)
	e.str(entry.Receipt)
	e.str(entry.Previous)
	return e.sum()
}

// JournalChain returns the journal chain digest after entries and reports
// whether they form one chain from the genesis of installation and lineage:
// each entry's Previous is the digest before it and its Chain is its
// ChainDigest. It returns false at the first entry that breaks the chain. A
// digest it returns commits to every field of every entry, in journal order.
func JournalChain(installation, lineage string, entries []FloorEntry) (string, bool) {
	chain := Genesis(installation, lineage)
	for _, entry := range entries {
		if entry.Previous != chain || ChainDigest(installation, entry) != entry.Chain {
			return "", false
		}
		chain = entry.Chain
	}
	return chain, true
}

// FloorRoot returns the keyed snapshot root of a complete floor. Entries are
// ordered by key, so the root is independent of journal order. Keys are
// unique in a valid floor; the (term, sequence, chain) tiebreak only keeps
// the root deterministic for a malformed floor that repeats a key.
func FloorRoot(installation string, entries []FloorEntry) string {
	sorted := append([]FloorEntry(nil), entries...)
	sort.Slice(sorted, func(i, j int) bool {
		a, b := sorted[i], sorted[j]
		switch {
		case a.Key != b.Key:
			return a.Key < b.Key
		case a.Term != b.Term:
			return a.Term < b.Term
		case a.Sequence != b.Sequence:
			return a.Sequence < b.Sequence
		default:
			return a.Chain < b.Chain
		}
	})
	e := newEncoder("root")
	e.str(installation)
	e.num(uint64(len(sorted)))
	for _, entry := range sorted {
		e.str(entry.Key)
		e.str(entry.StopID)
		e.str(entry.Lifetime)
		e.num(entry.Term)
		e.num(entry.Sequence)
		e.str(entry.Chain)
	}
	return e.sum()
}

func termBytes(receipt TermReceipt) []byte {
	e := newEncoder("term")
	e.str(receipt.Registry)
	e.str(receipt.Installation)
	e.str(receipt.Lineage)
	e.str(receipt.Incarnation)
	e.str(receipt.Owner)
	e.num(receipt.Term)
	e.str(receipt.Status)
	e.str(receipt.Operation)
	e.num(receipt.Sequence)
	e.str(receipt.Chain)
	e.str(receipt.Root)
	e.num(uint64(receipt.Entries))
	return e.buf
}

func appendBytes(receipt AppendReceipt) []byte {
	e := newEncoder("append")
	e.str(receipt.Registry)
	e.str(receipt.Installation)
	e.str(receipt.Owner)
	e.str(receipt.Operation)
	e.num(receipt.Entry.Term)
	e.num(receipt.Entry.Sequence)
	e.str(receipt.Entry.StopID)
	e.str(receipt.Entry.Key)
	e.str(receipt.Entry.Lifetime)
	e.str(receipt.Entry.Receipt)
	e.str(receipt.Entry.Previous)
	e.str(receipt.Entry.Chain)
	e.str(receipt.Root)
	return e.buf
}

func stateBytes(state State) []byte {
	e := newEncoder("state")
	e.str(state.Registry)
	e.str(state.Installation)
	e.buf = append(e.buf, termBytes(state.Current)...)
	e.num(uint64(len(state.Entries)))
	for _, entry := range state.Entries {
		e.str(entry.Chain)
	}
	e.str(state.Nonce)
	return e.buf
}
