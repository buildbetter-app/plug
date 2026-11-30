package pgtransfer

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

// ReceiptFormat names the receipt schema.
const ReceiptFormat = "plug.pg-transfer.receipt/v2"

// Receipt statuses. They say exactly what is known about the target.
const (
	// StatusTransferred: the import committed; it is not (yet) verified.
	StatusTransferred = "transferred"
	// StatusVerified: every plane digest matched and every stock readback passed.
	StatusVerified = "verified"
	// StatusVerifyFailed: verification ran and found a difference.
	StatusVerifyFailed = "verify-failed"
	// StatusCommittedUnverified: the import committed, then verification failed
	// or could not finish. The target holds the transferred data.
	StatusCommittedUnverified = "committed-unverified"
)

// Exclusion records a SQLite or PostgreSQL object that is intentionally not
// carried as rows, with the reason.
type Exclusion struct {
	Table  string `json:"table"`
	Reason string `json:"reason"`
}

// PlaneReceipt is one logical plane. A digest is the order-independent multiset
// digest of the plane's canonical rows; see accumulator.
type PlaneReceipt struct {
	Plane        string   `json:"plane"`
	SourceTables []string `json:"sourceTables"`
	TargetTable  string   `json:"targetTable"`
	SourceRows   uint64   `json:"sourceRows"`
	SourceDigest string   `json:"sourceDigest"`
	TargetRows   *uint64  `json:"targetRows,omitempty"`
	TargetDigest string   `json:"targetDigest,omitempty"`
}

// SourceReceipt identifies the frozen SQLite snapshot by identity and content.
// The WAL fields distinguish a missing log from a present empty one. The digests
// are of the whole files before the read; StableAfterRead says the same digests
// and identities were observed again after the last read.
type SourceReceipt struct {
	Path               string   `json:"path"`
	Bytes              int64    `json:"bytes"`
	SHA256             string   `json:"sha256"`
	FileID             string   `json:"fileId,omitempty"`
	WALPresent         bool     `json:"walPresent"`
	WALBytes           int64    `json:"walBytes,omitempty"`
	WALSHA256          string   `json:"walSha256,omitempty"`
	WALFileID          string   `json:"walFileId,omitempty"`
	WALCreatedEmpty    bool     `json:"walCreatedEmpty,omitempty"`
	StableAfterRead    bool     `json:"stableAfterRead"`
	SchemaVersion      int64    `json:"schemaVersion"`
	StoreID            string   `json:"storeId"`
	Incarnation        string   `json:"incarnation"`
	Head               string   `json:"head"`
	HistoryFloor       string   `json:"historyFloor"`
	LeaseEpoch         string   `json:"leaseEpoch"`
	IgnoredEmptyTables []string `json:"ignoredEmptyTables,omitempty"`
}

// TargetReceipt identifies the PostgreSQL target without any credential. The
// endpoint is host, port and database only.
type TargetReceipt struct {
	Endpoint      string `json:"endpoint"`
	ServerVersion string `json:"serverVersion,omitempty"`
	StoreID       string `json:"storeId,omitempty"`
	Incarnation   string `json:"incarnation,omitempty"`
	Head          string `json:"head,omitempty"`
	HistoryFloor  string `json:"historyFloor,omitempty"`
	LeaseEpoch    string `json:"leaseEpoch,omitempty"`
}

// APIReceipt counts what the stock PostgreSQL driver and the stock migration
// verifier read back after a cold reopen. Counts are of items compared equal to
// the SQLite source; the capped fields say where a bound limited the proof.
type APIReceipt struct {
	LeaseEpochBefore uint64 `json:"leaseEpochBefore"`
	LeaseEpoch       uint64 `json:"leaseEpoch"`
	// LeaseRenewals counts the heartbeats that kept the verification lease alive
	// while the pass ran. LeaseReleased is true only when the stock release
	// succeeded and the lease row was then read back unheld; LeaseReleaseError
	// names the failure otherwise.
	LeaseRenewals     uint64 `json:"leaseRenewals"`
	LeaseReleased     bool   `json:"leaseReleased"`
	LeaseReleaseError string `json:"leaseReleaseError,omitempty"`
	Records           int    `json:"records"`
	AbsentRecords     int    `json:"absentRecords"`
	Changesets        int    `json:"changesets"`
	Blobs             int    `json:"blobs"`
	BlobRevisionGates int    `json:"blobRevisionGates"`
	// StreamedBlobs counts the chunked blobs (a subset of Blobs) streamed through the
	// stock reader, each equal to its source chunks, its size and its hash.
	StreamedBlobs    int `json:"streamedBlobs"`
	Checkpoints      int `json:"checkpoints"`
	KeyStates        int `json:"keyStates"`
	HistoricalProbes int `json:"historicalProbes"`
	// ProbesCapped is true when the historical sample hit its byte bound.
	ProbesCapped bool `json:"probesCapped,omitempty"`
	// PANMarkerRevision is the authenticated migration revision, 0 when the
	// store carries no marker. PANAuthenticated is true when the stock identity
	// verifier accepted the marker against its independent migration receipt and
	// the sealed name reservations.
	PANMarkerRevision uint64 `json:"panMarkerRevision"`
	PANAuthenticated  bool   `json:"panAuthenticated"`
	// The newest edge-property epoch at head is read through two stock reads and
	// each outcome is compared with what the source's own epoch says. Definition
	// coverage needs the epoch to run through head; relation coverage also needs
	// its relation interval to reach head, which stock SQLite does not always keep
	// current. PropertyDefinitions and PropertyCoverage count reads that succeeded
	// as the source says they must; PropertyRefused counts reads that both the
	// source's epoch and the stock target refused.
	PropertyDefinitions int    `json:"propertyDefinitions"`
	PropertyCoverage    int    `json:"propertyCoverage"`
	PropertyRefused     int    `json:"propertyRefused"`
	CoreSessions        int    `json:"coreSessions"`
	AllocatorSnapshot   bool   `json:"allocatorSnapshot"`
	AllocatorStateRows  uint64 `json:"allocatorStateRows"`
	// Receipt breakdown, by the state the source row was in.
	Receipts          int   `json:"receipts"`
	ReceiptStride     int64 `json:"receiptStride"`
	ReceiptsPending   int   `json:"receiptsPending"`
	ReceiptsFinalized int   `json:"receiptsFinalized"`
	ReceiptsNoop      int   `json:"receiptsNoop"`
	ReceiptsExpired   int   `json:"receiptsExpired"`
}

// TransferPhase preserves what the transfer pass observed, so a combined
// receipt shows the evidence of both passes.
type TransferPhase struct {
	StartedAt  time.Time      `json:"startedAt"`
	FinishedAt time.Time      `json:"finishedAt"`
	Source     SourceReceipt  `json:"source"`
	Planes     []PlaneReceipt `json:"planes"`
}

// Receipt is the structured transfer and verification record. It never holds a
// DSN, password or any other credential.
type Receipt struct {
	Format     string         `json:"format"`
	Operation  string         `json:"operation"`
	Status     string         `json:"status"`
	StartedAt  time.Time      `json:"startedAt"`
	FinishedAt time.Time      `json:"finishedAt"`
	Source     SourceReceipt  `json:"source"`
	Target     TargetReceipt  `json:"target"`
	Planes     []PlaneReceipt `json:"planes"`
	Exclusions []Exclusion    `json:"exclusions"`
	// Committed is true when this run committed the import. A run that only
	// verifies leaves it false and reports the target as it found it.
	Committed bool `json:"committed"`
	// Verified is true only when every plane digest matched and every stock
	// driver readback passed.
	Verified bool           `json:"verified"`
	API      *APIReceipt    `json:"api,omitempty"`
	Transfer *TransferPhase `json:"transfer,omitempty"`
}

// RedactDSN reduces a PostgreSQL connection string to host, port and database.
// User names, passwords, options and every other parameter are dropped.
func RedactDSN(dsn string) string {
	cfg, err := pgconn.ParseConfig(dsn)
	if err != nil {
		return "postgres://<invalid connection string>"
	}
	return "postgres://" + net.JoinHostPort(cfg.Host, strconv.Itoa(int(cfg.Port))) + "/" + cfg.Database
}

// WriteReceiptTo writes the receipt as indented JSON to w.
func WriteReceiptTo(w io.Writer, receipt *Receipt) error {
	raw, err := json.MarshalIndent(receipt, "", "  ")
	if err != nil {
		return err
	}
	_, err = w.Write(append(raw, '\n'))
	return err
}

// resolvedPath makes path absolute and resolves symbolic links in its directory,
// which must exist. The final name is not resolved, so a path that does not exist
// yet still has a comparable form.
func resolvedPath(path string) (string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	dir, err := filepath.EvalSymlinks(filepath.Dir(abs))
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, filepath.Base(abs)), nil
}

// CheckReceiptPath refuses a receipt destination that could damage the source
// or an earlier receipt. Call it before any database work. The destination must
// not exist (it is created exclusively), and must not be, or resolve to, the
// SQLite database or its -wal, -shm or -journal companions, directly, through a
// symbolic link, or through a symbolic link in its directory. An empty path
// means standard output and is always safe.
func CheckReceiptPath(receipt, sqlitePath string) error {
	if receipt == "" {
		return nil
	}
	dest, err := resolvedPath(receipt)
	if err != nil {
		return wrapKind(ErrReceiptPath, "the receipt directory is not usable: %v", err)
	}
	if dir, derr := os.Stat(filepath.Dir(dest)); derr != nil || !dir.IsDir() {
		return wrapKind(ErrReceiptPath, "the receipt directory is not a directory")
	}
	base, err := resolvedPath(sqlitePath)
	if err != nil {
		return wrapKind(ErrReceiptPath, "the SQLite source directory is not usable: %v", err)
	}
	// The database is opened under its fully resolved name, and SQLite derives its
	// -wal, -shm and -journal names from that name, not from a symbolic link that
	// points at it. Protect both spellings: the one supplied and the canonical one.
	bases := []string{base}
	if canonical, cerr := canonicalSource(sqlitePath); cerr == nil && canonical != base {
		bases = append(bases, canonical)
	}
	for _, name := range bases {
		for _, suffix := range []string{"", "-wal", "-shm", "-journal"} {
			protected := name + suffix
			if dest == protected {
				return wrapKind(ErrReceiptPath, "the receipt path is the SQLite source%s", suffix)
			}
			if protectedInfo, perr := os.Stat(protected); perr == nil {
				if destInfo, derr := os.Stat(dest); derr == nil && os.SameFile(destInfo, protectedInfo) {
					return wrapKind(ErrReceiptPath, "the receipt path aliases the SQLite source%s", suffix)
				}
			}
		}
	}
	if _, err = os.Lstat(dest); err == nil {
		return wrapKind(ErrReceiptPath, "%s already exists; receipts are never overwritten", filepath.Base(dest))
	} else if !errors.Is(err, os.ErrNotExist) {
		return wrapKind(ErrReceiptPath, "the receipt path cannot be inspected: %v", err)
	}
	return nil
}

// WriteReceipt creates the receipt exclusively with owner-only permission. It
// never replaces an existing file or follows a symbolic link at the final name:
// the create fails if anything is already there. A failed write removes the file
// it created.
func WriteReceipt(path string, receipt *Receipt) error {
	raw, err := json.MarshalIndent(receipt, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return wrapKind(ErrReceiptPath, "%s already exists; receipts are never overwritten", filepath.Base(path))
		}
		return fmt.Errorf("pgtransfer: cannot create the receipt: %w", err)
	}
	_, err = f.Write(raw)
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		_ = os.Remove(path)
		return fmt.Errorf("pgtransfer: cannot write the receipt: %w", err)
	}
	return nil
}
