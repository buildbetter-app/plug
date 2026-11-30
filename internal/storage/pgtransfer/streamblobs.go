package pgtransfer

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"strconv"

	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// streamSchemaVersion is the SQLite schema a native restore writes when it keeps
// a blob in chunks. Both the SQLite and PostgreSQL drivers cut a chunked blob into
// pieces of exactly this many bytes, the last one shorter, and number them from 0.
const (
	streamSchemaVersion = 4
	chunkBytes          = 1 << 20
)

// The chunked-blob planes' canonical columns, which are also the PostgreSQL
// stream_blobs and blob_chunks column lists.
var (
	streamBlobCols = []colSpec{{"hash", kText, false}, {"revision", kNum, false}, {"size", kNum, false}}
	blobChunkCols  = []colSpec{{"hash", kText, false}, {"ordinal", kNum, false}, {"value", kBytes, false}}
)

// emptyBlobHash is the identity of a zero-length blob, which has no chunks.
var emptyBlobHash = hex.EncodeToString(func() []byte { sum := sha256.Sum256(nil); return sum[:] }())

// convertStreamBlob maps a chunked blob's metadata row, read as hash, revision,
// stream_size, typeof(data) and length(data). A chunked blob keeps its bytes only
// in blob_chunks and its data column is exactly an empty BLOB, as a native restore
// writes it; the row is projected without data, so any other value would drop
// inline bytes silently and is refused here. The identity of a blob is the
// lowercase hexadecimal SHA-256 of its bytes, and the audit of its chunks compares
// against it, so anything else is refused too.
func convertStreamBlob(raw []any) (row, error) {
	if len(raw) != len(streamBlobCols)+2 {
		return nil, fmt.Errorf("scanned %d columns, want %d", len(raw), len(streamBlobCols)+2)
	}
	r, err := genericConvert(streamBlobCols)(raw[:len(streamBlobCols)])
	if err != nil {
		return nil, err
	}
	kind, err := rawBytes(raw[len(streamBlobCols)])
	if err != nil {
		return nil, fmt.Errorf("column data: %w", err)
	}
	size, err := rawUint(raw[len(streamBlobCols)+1])
	if string(kind) != "blob" || err != nil || size != 0 {
		return nil, inconsistent("streamed blob %q has inline data (a %s of %v bytes); a chunked blob's data must be an empty BLOB", r[0].b, kind, raw[len(streamBlobCols)+1])
	}
	if !validBlobHash(string(r[0].b)) {
		return nil, inconsistent("streamed blob %q does not carry a SHA-256 identity", r[0].b)
	}
	if _, err = strconv.ParseInt(string(r[2].b), 10, 64); err != nil {
		return nil, inconsistent("streamed blob %q has size %q beyond 63 bits", r[0].b, r[2].b)
	}
	return r, nil
}

func validBlobHash(h string) bool {
	if len(h) != sha256.Size*2 {
		return false
	}
	for i := 0; i < len(h); i++ {
		if c := h[i]; (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// chunkAudit proves, one row at a time, that the chunk rows of every chunked blob
// are exactly that blob: ordinals contiguous from 0, every chunk full-size but the
// last, the sizes summing to the blob's stream_size and the bytes hashing to its
// identity. It applies the check the stock restore applies when it writes the
// chunks, so a source that fails it could not have been written by the stock
// driver and would not read back through it.
//
// Its state is the one blob being read: the chunks arrive ordered by blob and then
// ordinal, so no map of the ledger's blobs is kept however many there are. That
// every blob appears once, in strictly increasing order, is itself checked, which
// is what makes "the chunks of one blob are together" a fact rather than an
// assumption. The blobs that have no chunk rows, and the chunk rows of no chunked
// blob, are found by the three queries in auditBlobChunks.
type chunkAudit struct {
	last   string
	hash   string
	size   uint64
	next   uint64
	total  uint64
	digest hash.Hash
	active bool
}

func newChunkAudit() *chunkAudit { return &chunkAudit{} }

// observe checks one chunk of the blob with the given stream_size.
func (a *chunkAudit) observe(blob string, size, ordinal uint64, data []byte) error {
	if !a.active || blob != a.hash {
		if err := a.close(); err != nil {
			return err
		}
		if a.last != "" && blob <= a.last {
			return inconsistent("the chunks of blob %q are not in blob order or not together (after %q)", blob, a.last)
		}
		a.hash, a.size, a.next, a.total, a.digest, a.active = blob, size, 0, 0, sha256.New(), true
	} else if size != a.size {
		return inconsistent("blob %q has two stream_size values, %d and %d", blob, a.size, size)
	}
	if ordinal != a.next {
		return inconsistent("blob %q has chunk %d where chunk %d belongs", blob, ordinal, a.next)
	}
	if a.total >= a.size {
		return inconsistent("blob %q has chunk %d beyond its stream_size %d", blob, ordinal, a.size)
	}
	if want := min(uint64(chunkBytes), a.size-a.total); uint64(len(data)) != want {
		return inconsistent("blob %q chunk %d holds %d bytes, want %d", blob, ordinal, len(data), want)
	}
	_, _ = a.digest.Write(data)
	a.total += uint64(len(data))
	a.next++
	return nil
}

// close ends the blob being read, if any, and checks its total and identity.
func (a *chunkAudit) close() error {
	if !a.active {
		return nil
	}
	a.active = false
	a.last = a.hash
	if a.total != a.size {
		return inconsistent("blob %q has %d bytes in its chunks, stream_size is %d", a.hash, a.total, a.size)
	}
	if got := hex.EncodeToString(a.digest.Sum(nil)); got != a.hash {
		return inconsistent("the chunks of blob %q hash to %s", a.hash, got)
	}
	return nil
}

// finish ends the last blob.
func (a *chunkAudit) finish() error { return a.close() }

// blobChunksSQL reads every chunk in blob and ordinal order, which is the primary
// key's own order, so SQLite streams it without a sort that could hold the chunk
// bytes. The blob's stream_size rides on each row, from a keyed lookup, so the audit
// needs no inventory of the ledger's chunked blobs. A chunk of no chunked blob has
// a NULL size here, and is refused by the audit.
const blobChunksSQL = `SELECT c.hash, c.ordinal, c.data,
 (SELECT b.stream_size FROM blobs AS b WHERE b.hash = c.hash AND b.stream_size IS NOT NULL)
 FROM blob_chunks AS c ORDER BY c.hash, c.ordinal`

// convertBlobChunk maps a chunk row, read as hash, ordinal, data and the blob's
// stream_size. The size is for the audit alone and is not part of the canonical row.
func convertBlobChunk(raw []any) (row, error) {
	if len(raw) != len(blobChunkCols)+1 {
		return nil, fmt.Errorf("scanned %d columns, want %d", len(raw), len(blobChunkCols)+1)
	}
	return genericConvert(blobChunkCols)(raw[:len(blobChunkCols)])
}

// The audit's whole-ledger questions, each answered by one query that returns at
// most one row and retains nothing: a chunk of no chunked blob, a blob of positive
// size with no chunk, and an empty chunked blob that does not have the empty
// identity. A zero-length chunked blob has no chunks, so these three are what the
// ordered chunk scan cannot see.
var chunkAuditQueries = []struct {
	query, what string
	args        []any
}{
	{query: `SELECT c.hash FROM blob_chunks AS c WHERE NOT EXISTS (
 SELECT 1 FROM blobs AS b WHERE b.hash = c.hash AND b.stream_size IS NOT NULL) LIMIT 1`,
		what: "blob_chunks holds chunks of %q, which is not a chunked blob"},
	{query: `SELECT b.hash FROM blobs AS b WHERE b.stream_size > 0 AND NOT EXISTS (
 SELECT 1 FROM blob_chunks AS c WHERE c.hash = b.hash) LIMIT 1`,
		what: "chunked blob %q has no chunk rows, but its stream_size is positive"},
	{query: `SELECT b.hash FROM blobs AS b WHERE b.stream_size = 0 AND b.hash <> ? LIMIT 1`, args: []any{emptyBlobHash},
		what: "zero-length chunked blob %q does not have the empty identity"},
}

// auditBlobChunks is the plane hook for blob_chunks. It first answers the three
// whole-ledger questions, each to completion before the chunk query opens, so that
// query is the only statement open while it streams; then it audits the chunks as
// they stream, in memory that does not depend on how many blobs there are.
func auditBlobChunks(ctx context.Context, s *source) (func([]any, row) error, func() error, error) {
	for _, check := range chunkAuditQueries {
		var blob string
		err := s.tx.QueryRowContext(ctx, check.query, check.args...).Scan(&blob)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			continue
		case err != nil:
			return nil, nil, fmt.Errorf("pgtransfer: cannot audit the chunked blobs: %w", err)
		}
		return nil, nil, inconsistent(check.what, blob)
	}
	audit := newChunkAudit()
	observe := func(raw []any, r row) error {
		size, err := rawUint(raw[len(blobChunkCols)])
		if err != nil {
			return inconsistent("the chunked blob of chunk %q has no valid stream_size: %v", r[0].b, err)
		}
		ordinal, err := parseUnsigned(r[1].b)
		if err != nil {
			return inconsistent("chunk ordinal %q: %v", r[1].b, err)
		}
		return audit.observe(string(r[0].b), size, ordinal, r[2].b)
	}
	return observe, audit.finish, nil
}

// streamedBlob proves one chunked blob through the stock PostgreSQL reader,
// without holding it whole: the reader's stream, chunk by chunk, must equal the
// SQLite chunks, end exactly there, have the blob's recorded size and hash to its
// identity.
func (c *apiCheck) streamedBlob(ctx context.Context, blob string, size int64) error {
	opener, ok := c.reader.(driver.BlobStreamReader)
	if !ok {
		return mismatch("the stock reader cannot stream chunked blob %s", blob)
	}
	stream, got, err := opener.OpenBlob(ctx, driver.Hash(blob))
	if err != nil {
		return safeErr("stock driver OpenBlob", err)
	}
	defer stream.Close()
	if got != size {
		return mismatch("chunked blob %s is %d bytes through the stock driver, %d in the source", blob, got, size)
	}
	rows, err := c.src.tx.QueryContext(ctx, `SELECT data FROM blob_chunks WHERE hash=? ORDER BY ordinal`, blob)
	if err != nil {
		return err
	}
	defer rows.Close()
	digest := sha256.New()
	for rows.Next() {
		var want []byte
		if err = rows.Scan(&want); err != nil {
			return err
		}
		have := make([]byte, len(want))
		if _, err = io.ReadFull(stream, have); err != nil {
			if ctx.Err() != nil {
				return safeErr("stock driver blob stream", ctx.Err())
			}
			return mismatch("chunked blob %s ends early through the stock driver", blob)
		}
		if !bytes.Equal(have, want) {
			return mismatch("chunked blob %s differs through the stock driver", blob)
		}
		_, _ = digest.Write(have)
	}
	if err = rows.Err(); err != nil {
		return err
	}
	var extra [1]byte
	if n, err := stream.Read(extra[:]); n != 0 || !errors.Is(err, io.EOF) {
		return mismatch("chunked blob %s continues past its source chunks through the stock driver", blob)
	}
	if hex.EncodeToString(digest.Sum(nil)) != blob {
		return mismatch("chunked blob %s does not hash to its identity through the stock driver", blob)
	}
	c.out.StreamedBlobs++
	return nil
}

// nextStreamedBlob returns the first chunked blob of a schema 4 source after the
// given identity, in identity order, and false when there is none. The readback
// walks the chunked blobs one keyed step at a time, each query complete before the
// blob's own chunk query opens, so what it holds is one blob's identity and size
// however many chunked blobs the source has.
func (c *apiCheck) nextStreamedBlob(ctx context.Context, after string) (blob string, size int64, found bool, err error) {
	err = c.src.tx.QueryRowContext(ctx, `SELECT hash, stream_size FROM blobs WHERE stream_size IS NOT NULL AND hash > ? ORDER BY hash LIMIT 1`, after).Scan(&blob, &size)
	if errors.Is(err, sql.ErrNoRows) {
		return "", 0, false, nil
	}
	if err != nil {
		return "", 0, false, err
	}
	return blob, size, true, nil
}
