package pgtransfer

import (
	"encoding/json"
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
const ReceiptFormat = "plug.pg-transfer.receipt/v1"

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

// SourceReceipt identifies the frozen SQLite snapshot. WAL fields are zero when
// no write-ahead log accompanies the database file.
type SourceReceipt struct {
	Path               string   `json:"path"`
	Bytes              int64    `json:"bytes"`
	SHA256             string   `json:"sha256"`
	WALBytes           int64    `json:"walBytes,omitempty"`
	WALSHA256          string   `json:"walSha256,omitempty"`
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

// APIReceipt counts what the stock PostgreSQL driver read back after a cold
// reopen. Every count is of items compared equal to the SQLite source.
type APIReceipt struct {
	LeaseEpoch         uint64 `json:"leaseEpoch"`
	Records            int    `json:"records"`
	AbsentRecords      int    `json:"absentRecords"`
	Changesets         int    `json:"changesets"`
	Blobs              int    `json:"blobs"`
	BlobRevisionGates  int    `json:"blobRevisionGates"`
	Checkpoints        int    `json:"checkpoints"`
	Receipts           int    `json:"receipts"`
	KeyStates          int    `json:"keyStates"`
	HistoricalProbes   int    `json:"historicalProbes"`
	AllocatorStateRows uint64 `json:"allocatorStateRows"`
}

// Receipt is the structured transfer and verification record. It never holds a
// DSN, password or any other credential.
type Receipt struct {
	Format     string         `json:"format"`
	Operation  string         `json:"operation"`
	StartedAt  time.Time      `json:"startedAt"`
	FinishedAt time.Time      `json:"finishedAt"`
	Source     SourceReceipt  `json:"source"`
	Target     TargetReceipt  `json:"target"`
	Planes     []PlaneReceipt `json:"planes"`
	Exclusions []Exclusion    `json:"exclusions"`
	// Verified is true only when every plane digest matched and every stock
	// driver readback passed.
	Verified bool        `json:"verified"`
	API      *APIReceipt `json:"api,omitempty"`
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

// WriteReceipt writes the receipt as indented JSON with owner-only permission,
// through a temporary file so a reader never sees a partial receipt.
func WriteReceipt(path string, receipt *Receipt) error {
	raw, err := json.MarshalIndent(receipt, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".pg-transfer-receipt-*")
	if err != nil {
		return fmt.Errorf("pgtransfer: cannot create receipt: %w", err)
	}
	name := tmp.Name()
	if _, err = tmp.Write(raw); err == nil {
		err = tmp.Chmod(0o600)
	}
	if err == nil {
		err = tmp.Sync()
	}
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Rename(name, path)
	}
	if err != nil {
		_ = os.Remove(name)
		return fmt.Errorf("pgtransfer: cannot write receipt: %w", err)
	}
	return nil
}
