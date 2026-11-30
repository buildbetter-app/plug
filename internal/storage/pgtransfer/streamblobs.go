package pgtransfer

import (
	"bytes"
	"context"
	"crypto/sha256"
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

// chunkAudit proves, one row at a time and in constant memory, that the chunk
// rows of every chunked blob are exactly that blob: ordinals contiguous from 0,
// every chunk full-size but the last, the sizes summing to the blob's stream_size
// and the bytes hashing to its identity. It applies the check the stock restore
// applies when it writes the chunks, so a source that fails it could not have
// been written by the stock driver and would not read back through it.
type chunkAudit struct {
	sizes  map[string]uint64
	seen   map[string]bool
	hash   string
	size   uint64
	next   uint64
	total  uint64
	digest hash.Hash
	active bool
}

// newChunkAudit takes the stream_size of every chunked blob, by identity.
func newChunkAudit(sizes map[string]uint64) *chunkAudit {
	return &chunkAudit{sizes: sizes, seen: make(map[string]bool, len(sizes))}
}

// observe checks one chunk. Chunks must arrive ordered by blob, then ordinal.
func (a *chunkAudit) observe(blob string, ordinal uint64, data []byte) error {
	if !a.active || blob != a.hash {
		if err := a.close(); err != nil {
			return err
		}
		size, chunked := a.sizes[blob]
		switch {
		case !chunked:
			return inconsistent("blob_chunks holds chunks of %q, which is not a chunked blob", blob)
		case a.seen[blob]:
			return inconsistent("the chunks of blob %q are not contiguous", blob)
		}
		a.hash, a.size, a.next, a.total, a.digest, a.active = blob, size, 0, 0, sha256.New(), true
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
	a.seen[a.hash] = true
	if a.total != a.size {
		return inconsistent("blob %q has %d bytes in its chunks, stream_size is %d", a.hash, a.total, a.size)
	}
	if got := hex.EncodeToString(a.digest.Sum(nil)); got != a.hash {
		return inconsistent("the chunks of blob %q hash to %s", a.hash, got)
	}
	return nil
}

// finish ends the last blob and checks that every chunked blob had its chunks. A
// zero-length chunked blob legitimately has none.
func (a *chunkAudit) finish() error {
	if err := a.close(); err != nil {
		return err
	}
	for blob, size := range a.sizes {
		if a.seen[blob] {
			continue
		}
		if size != 0 || blob != emptyBlobHash {
			return inconsistent("chunked blob %q has no chunk rows, but stream_size is %d", blob, size)
		}
	}
	return nil
}

// auditBlobChunks is the plane hook for blob_chunks: it reads the chunked blobs'
// sizes first, so the chunk query is the only statement open while it streams.
func auditBlobChunks(ctx context.Context, s *source) (func(row) error, func() error, error) {
	rows, err := s.tx.QueryContext(ctx, `SELECT hash, stream_size FROM blobs WHERE stream_size IS NOT NULL`)
	if err != nil {
		return nil, nil, fmt.Errorf("pgtransfer: cannot read the chunked blobs: %w", err)
	}
	sizes := map[string]uint64{}
	for rows.Next() {
		var blob string
		var size int64
		if err = rows.Scan(&blob, &size); err != nil {
			_ = rows.Close()
			return nil, nil, err
		}
		if size < 0 {
			_ = rows.Close()
			return nil, nil, inconsistent("chunked blob %q has a negative stream_size", blob)
		}
		sizes[blob] = uint64(size)
	}
	if err = rows.Err(); err != nil {
		_ = rows.Close()
		return nil, nil, err
	}
	if err = rows.Close(); err != nil {
		return nil, nil, err
	}
	audit := newChunkAudit(sizes)
	observe := func(r row) error {
		ordinal, err := parseUnsigned(r[1].b)
		if err != nil {
			return inconsistent("chunk ordinal %q: %v", r[1].b, err)
		}
		return audit.observe(string(r[0].b), ordinal, r[2].b)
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

// streamedBlobSizes lists the chunked blobs of a schema 4 source for the stock
// readback, which must not run its own queries while the blobs scan is open.
func (c *apiCheck) streamedBlobSizes(ctx context.Context) ([]struct {
	hash string
	size int64
}, error) {
	rows, err := c.src.tx.QueryContext(ctx, `SELECT hash, stream_size FROM blobs WHERE stream_size IS NOT NULL ORDER BY hash`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []struct {
		hash string
		size int64
	}
	for rows.Next() {
		var item struct {
			hash string
			size int64
		}
		if err = rows.Scan(&item.hash, &item.size); err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}
