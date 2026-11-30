package pgtransfer

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"reflect"
	"sort"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/buildbetter-app/plugs/internal/storage/postgres"
)

// ---- Fixtures ---------------------------------------------------------------

// testBlob is a blob with its real identity: the lowercase hexadecimal SHA-256
// of its bytes, which is what both drivers key a blob by.
type testBlob struct {
	hash string
	data []byte
	rev  uint64
}

func newTestBlob(rev uint64, size int, seed byte) testBlob {
	data := make([]byte, size)
	for i := range data {
		data[i] = byte(i*131) ^ byte(i>>8) ^ seed
	}
	sum := sha256.Sum256(data)
	return testBlob{hash: hex.EncodeToString(sum[:]), data: data, rev: rev}
}

// blobChunkTable is the table a native restore adds to SQLite, verbatim.
const blobChunkTable = `CREATE TABLE blob_chunks (
 hash TEXT NOT NULL REFERENCES blobs(hash), ordinal INTEGER NOT NULL CHECK(ordinal >= 0),
 data BLOB NOT NULL CHECK(length(data) BETWEEN 1 AND 1048576),
 PRIMARY KEY(hash, ordinal)
) WITHOUT ROWID`

func execSQLite(t *testing.T, path, query string, args ...any) {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(path))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err = db.Exec(query, args...); err != nil {
		t.Fatalf("%s: %v", query, err)
	}
}

// upgradeToStreamed turns a closed schema 3 fixture into the schema 4 store a
// native restore leaves behind when it writes a blob in chunks: a stream_size
// column on blobs, the blob_chunks table and the new schema version. A chunked
// blob keeps an empty data column and its bytes in 1 MiB chunks, the last shorter.
func upgradeToStreamed(t *testing.T, path string, inline, chunked []testBlob) {
	t.Helper()
	execSQLite(t, path, `ALTER TABLE blobs ADD COLUMN stream_size INTEGER CHECK(stream_size >= 0)`)
	execSQLite(t, path, blobChunkTable)
	execSQLite(t, path, `UPDATE meta SET schema_version=4 WHERE singleton=1`)
	for _, b := range inline {
		execSQLite(t, path, `INSERT INTO blobs(hash,rev,data) VALUES(?,?,?)`, b.hash, fmt.Sprintf("%020d", b.rev), b.data)
	}
	for _, b := range chunked {
		execSQLite(t, path, `INSERT INTO blobs(hash,rev,data,stream_size) VALUES(?,?,X'',?)`, b.hash, fmt.Sprintf("%020d", b.rev), len(b.data))
		for ordinal := 0; ordinal*chunkBytes < len(b.data); ordinal++ {
			end := min((ordinal+1)*chunkBytes, len(b.data))
			execSQLite(t, path, `INSERT INTO blob_chunks(hash,ordinal,data) VALUES(?,?,?)`, b.hash, ordinal, b.data[ordinal*chunkBytes:end])
		}
	}
}

// flipped returns a copy of data with its first byte changed.
func flipped(data []byte) []byte {
	out := bytes.Clone(data)
	out[0] ^= 0xff
	return out
}

func planeRows(t *testing.T, ctx context.Context, src *source, name string) (uint64, error) {
	t.Helper()
	for _, p := range planes() {
		if p.name == name {
			acc := newAccumulator(name)
			err := src.stream(ctx, p, func(r row) error { acc.add(r); return nil })
			return acc.count, err
		}
	}
	t.Fatalf("no plane %q", name)
	return 0, nil
}

// ---- The chunk audit (no PostgreSQL needed) --------------------------------

// The audit keeps one blob's state and nothing else, so it needs the chunks to
// arrive ordered by blob and ordinal, which blobChunksSQL guarantees. The blobs that
// have no chunk rows, and the chunk rows of no chunked blob, are the SQL-level
// refusals in TestSchemaFourRefusesAnyStoreThatIsNotExactlyWhatARestoreWrites.
func TestChunkAuditAcceptsAWholeBlobAndRefusesEveryBreak(t *testing.T) {
	big := newTestBlob(1, chunkBytes+10, 1)
	small := newTestBlob(1, 50, 4)
	lo, hi := big, small
	if lo.hash > hi.hash {
		lo, hi = hi, lo
	}
	chunk := func(b testBlob, n int) []byte {
		start := n * chunkBytes
		return b.data[start:min(start+chunkBytes, len(b.data))]
	}
	size := func(b testBlob) uint64 { return uint64(len(b.data)) }
	// feedAll presents every chunk of a blob, in order.
	feedAll := func(a *chunkAudit, b testBlob) error {
		var err error
		for n := 0; n*chunkBytes < len(b.data); n++ {
			err = errors.Join(err, a.observe(b.hash, size(b), uint64(n), chunk(b, n)))
		}
		return err
	}
	for name, tc := range map[string]struct {
		feed func(a *chunkAudit) error
		ok   bool
	}{
		"two whole blobs in blob order, one of them multi-chunk": {ok: true, feed: func(a *chunkAudit) error {
			return errors.Join(feedAll(a, lo), feedAll(a, hi))
		}},
		"no chunk at all": {ok: true, feed: func(a *chunkAudit) error { return nil }},
		"a missing chunk": {feed: func(a *chunkAudit) error {
			return errors.Join(a.observe(big.hash, size(big), 0, chunk(big, 0)), a.observe(big.hash, size(big), 2, chunk(big, 1)))
		}},
		"a blob that does not start at ordinal 0": {feed: func(a *chunkAudit) error {
			return a.observe(big.hash, size(big), 1, chunk(big, 1))
		}},
		"a short first chunk": {feed: func(a *chunkAudit) error {
			return errors.Join(a.observe(big.hash, size(big), 0, chunk(big, 0)[:chunkBytes-1]), a.observe(big.hash, size(big), 1, chunk(big, 1)))
		}},
		"a chunk past the blob's size": {feed: func(a *chunkAudit) error {
			return errors.Join(feedAll(a, big), a.observe(big.hash, size(big), 2, []byte{1}))
		}},
		"chunks that stop short of the size": {feed: func(a *chunkAudit) error {
			return a.observe(big.hash, size(big), 0, chunk(big, 0))
		}},
		"a changed byte": {feed: func(a *chunkAudit) error {
			return errors.Join(a.observe(big.hash, size(big), 0, flipped(chunk(big, 0))), a.observe(big.hash, size(big), 1, chunk(big, 1)))
		}},
		"a changed byte in a second blob": {feed: func(a *chunkAudit) error {
			return errors.Join(feedAll(a, lo), a.observe(hi.hash, size(hi), 0, flipped(chunk(hi, 0))))
		}},
		"chunks of a blob that return after another blob's": {feed: func(a *chunkAudit) error {
			return errors.Join(feedAll(a, lo), feedAll(a, hi), a.observe(lo.hash, size(lo), 0, chunk(lo, 0)))
		}},
		"blobs that are not in blob order": {feed: func(a *chunkAudit) error {
			return errors.Join(feedAll(a, hi), feedAll(a, lo))
		}},
		"the same blob with two sizes": {feed: func(a *chunkAudit) error {
			return errors.Join(a.observe(big.hash, size(big), 0, chunk(big, 0)), a.observe(big.hash, size(big)+1, 1, chunk(big, 1)))
		}},
	} {
		t.Run(name, func(t *testing.T) {
			a := newChunkAudit()
			err := tc.feed(a)
			if err == nil {
				err = a.finish()
			}
			if tc.ok {
				if err != nil {
					t.Fatalf("a valid sequence was refused: %v", err)
				}
				return
			}
			if !errors.Is(err, ErrSourceInconsistent) {
				t.Fatalf("a broken sequence was accepted or refused with the wrong kind: %v", err)
			}
		})
	}
}

// The audit's state must not grow with the number of blobs: it holds no map, slice
// or other collection, and thousands of blobs pass through a single instance.
func TestChunkAuditStateIsOneBlobWhateverTheLedgerSize(t *testing.T) {
	typ := reflect.TypeOf(chunkAudit{})
	for i := 0; i < typ.NumField(); i++ {
		switch typ.Field(i).Type.Kind() {
		case reflect.Map, reflect.Slice, reflect.Array, reflect.Chan, reflect.Func:
			t.Fatalf("chunkAudit.%s is a collection: the audit must keep one blob's state only", typ.Field(i).Name)
		}
	}
	blobs := make([]testBlob, 0, 5000)
	for i := 0; i < cap(blobs); i++ {
		blobs = append(blobs, newTestBlob(1, 20+i%50, byte(i)))
		blobs[i].data = append(blobs[i].data, byte(i>>8), byte(i))
		sum := sha256.Sum256(blobs[i].data)
		blobs[i].hash = hex.EncodeToString(sum[:])
	}
	sort.Slice(blobs, func(i, j int) bool { return blobs[i].hash < blobs[j].hash })
	a := newChunkAudit()
	for _, b := range blobs {
		if err := a.observe(b.hash, uint64(len(b.data)), 0, b.data); err != nil {
			t.Fatal(err)
		}
	}
	if err := a.finish(); err != nil {
		t.Fatalf("%d valid blobs through one audit: %v", len(blobs), err)
	}
}

// A publication gate proves visibility at a revision from a blob's metadata and a
// bounded probe, never by loading the blob: the stock reader's whole-blob read
// allocates the blob's full size, which would defeat a live-size bound on a large
// chunked blob. These readers refuse the whole-blob read outright.
type gateReader struct {
	driver.Reader
	t    *testing.T
	open func(driver.Hash) (io.ReadCloser, int64, error)
}

func (g gateReader) Blob(context.Context, driver.Hash) ([]byte, error) {
	g.t.Fatal("a publication gate loaded a whole blob")
	return nil, nil
}

func (g gateReader) OpenBlob(_ context.Context, h driver.Hash) (io.ReadCloser, int64, error) {
	return g.open(h)
}

// zeroStream is a stream of a declared (possibly enormous) length that counts what is
// read from it and what is closed.
type zeroStream struct {
	read   int64
	closed bool
	err    error
}

func (s *zeroStream) Read(p []byte) (int, error) {
	if s.err != nil {
		return 0, s.err
	}
	clear(p)
	s.read += int64(len(p))
	return len(p), nil
}

func (s *zeroStream) Close() error { s.closed = true; return nil }

func TestBlobGatesProbeWithoutLoadingTheBlob(t *testing.T) {
	ctx := context.Background()
	const hash = "00000000000000000000000000000000000000000000000000000000000000aa"
	opening := func(stream *zeroStream, size int64, err error) gateReader {
		return gateReader{t: t, open: func(driver.Hash) (io.ReadCloser, int64, error) {
			if err != nil {
				return nil, 0, err
			}
			return stream, size, nil
		}}
	}
	// Readable at its revision: a terabyte-long blob costs at most the probe, and
	// the stream is closed.
	for _, size := range []int64{0, 1, gateProbeBytes - 1, gateProbeBytes, gateProbeBytes + 1, 1 << 40} {
		stream := &zeroStream{}
		if err := gateReadableAt(ctx, opening(stream, size, nil), hash, 7, size); err != nil {
			t.Fatalf("size %d: %v", size, err)
		}
		if stream.read > gateProbeBytes || stream.read != min(size, gateProbeBytes) || !stream.closed {
			t.Fatalf("size %d: read %d bytes (probe bound %d), closed=%v", size, stream.read, gateProbeBytes, stream.closed)
		}
	}
	for name, reader := range map[string]gateReader{
		"not found at its revision":       opening(nil, 0, driver.ErrNotFound),
		"a size the source does not hold": opening(&zeroStream{}, 11, nil),
		"a stream that fails":             opening(&zeroStream{err: io.ErrUnexpectedEOF}, 10, nil),
	} {
		if err := gateReadableAt(ctx, reader, hash, 7, 10); !errors.Is(err, ErrParityMismatch) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	// Absent before its revision: not found passes, and anything else, a visible blob
	// included, is a mismatch; a visible blob is closed unread.
	if err := gateAbsentBefore(ctx, opening(nil, 0, driver.ErrNotFound), hash, 7); err != nil {
		t.Fatalf("an absent blob: %v", err)
	}
	visible := &zeroStream{}
	if err := gateAbsentBefore(ctx, opening(visible, 1<<40, nil), hash, 7); !errors.Is(err, ErrParityMismatch) || !visible.closed || visible.read != 0 {
		t.Fatalf("a blob visible before its revision: err=%v closed=%v read=%d", err, visible.closed, visible.read)
	}
	if err := gateAbsentBefore(ctx, opening(nil, 0, errors.New("storage fault")), hash, 7); !errors.Is(err, ErrParityMismatch) {
		t.Fatalf("a failed lookup is not proof of absence: %v", err)
	}
	// A reader that cannot open a blob without loading it cannot be gated.
	plain := struct{ driver.Reader }{}
	if err := gateReadableAt(ctx, plain, hash, 7, 1); !errors.Is(err, ErrParityMismatch) {
		t.Fatalf("a reader without OpenBlob: %v", err)
	}
	if err := gateAbsentBefore(ctx, plain, hash, 7); !errors.Is(err, ErrParityMismatch) {
		t.Fatalf("a reader without OpenBlob: %v", err)
	}
}

// The stream_blobs plane reads hash, revision, stream_size, typeof(data) and
// length(data) of a chunked blob.
func TestStreamBlobMetadataMustCarryASHA256IdentityAndNoInlineData(t *testing.T) {
	hash := newTestBlob(1, 5, 1).hash
	good := []any{hash, int64(3), int64(5), "blob", int64(0)}
	if _, err := convertStreamBlob(good); err != nil {
		t.Fatal(err)
	}
	for name, raw := range map[string][]any{
		"a short identity":                 {"abc", int64(3), int64(5), "blob", int64(0)},
		"an upper-case digest":             {"ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789", int64(3), int64(5), "blob", int64(0)},
		"a non-hex digest":                 {"zz" + hash[2:], int64(3), int64(5), "blob", int64(0)},
		"one byte of inline data":          {hash, int64(3), int64(5), "blob", int64(1)},
		"an empty TEXT value, not a BLOB":  {hash, int64(3), int64(5), "text", int64(0)},
		"a NULL data value":                {hash, int64(3), int64(5), "null", nil},
		"an integer value in data":         {hash, int64(3), int64(5), "integer", int64(1)},
		"a data length that is not a size": {hash, int64(3), int64(5), "blob", "x"},
	} {
		if _, err := convertStreamBlob(raw); !errors.Is(err, ErrSourceInconsistent) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	// A row from a query that did not select the data check is not a row at all.
	if _, err := convertStreamBlob(good[:3]); err == nil || errors.Is(err, ErrSourceInconsistent) {
		t.Fatalf("a short row must be a conversion fault, got %v", err)
	}
}

// ---- Batching a row larger than the batch bound (no PostgreSQL needed) -----

// A single row that alone exceeds the byte bound is sent whole, by itself: the
// rows pending before it are flushed first, and the rows after it start a new
// batch. Nothing errors and nothing loops.
func TestInserterSendsAnOversizedRowAloneAndKeepsTheRestInBounds(t *testing.T) {
	cols := blobChunkCols
	in := newInserter(nil, plane{name: "blobs", dst: "blobs", cols: cols}, 1000, 1024, nil)
	var batches []int
	in.exec = func(_ context.Context, _ string, args ...any) (sql.Result, error) {
		batches = append(batches, len(args)/len(cols))
		return nil, nil
	}
	ctx := context.Background()
	for i, size := range []int{100, 20000, 100, 100} {
		if err := in.add(ctx, row{textCell("h"), numCell(uint64(i)), bytesCell(make([]byte, size))}); err != nil {
			t.Fatal(err)
		}
	}
	if err := in.flush(ctx); err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(batches) != "[1 1 2]" || in.total != 4 {
		t.Fatalf("statements carried %v rows (total %d), want [1 1 2] and 4", batches, in.total)
	}
}

// ---- The schema 4 source (no PostgreSQL needed) -----------------------------

func TestSchemaFourStoreSplitsInlineAndChunkedBlobs(t *testing.T) {
	ctx := testContext(t)
	path := emptyFixture(t)
	inline := []testBlob{newTestBlob(0, 10, 2), newTestBlob(0, 20000, 3)}
	chunked := []testBlob{newTestBlob(0, chunkBytes+1234, 4), newTestBlob(0, 0, 5)}
	upgradeToStreamed(t, path, inline, chunked)
	src, err := openSource(ctx, path, false, time.Now())
	if err != nil {
		t.Fatalf("a schema 4 store was refused: %v", err)
	}
	defer src.close()
	if src.receipt.SchemaVersion != 4 {
		t.Fatalf("schema version %d", src.receipt.SchemaVersion)
	}
	for name, want := range map[string]uint64{"blobs": 2, "stream_blobs": 2, "blob_chunks": 2} {
		if got, err := planeRows(t, ctx, src, name); err != nil || got != want {
			t.Fatalf("plane %s: %d rows, err=%v, want %d", name, got, err, want)
		}
	}

	// A schema 3 store reads these two planes as empty, whatever tables it has.
	plain, err := openSource(ctx, emptyFixture(t), false, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	defer plain.close()
	for _, name := range []string{"stream_blobs", "blob_chunks"} {
		if got, err := planeRows(t, ctx, plain, name); err != nil || got != 0 {
			t.Fatalf("schema 3 plane %s: %d rows, err=%v", name, got, err)
		}
	}
}

func TestSchemaFourRefusesAnyStoreThatIsNotExactlyWhatARestoreWrites(t *testing.T) {
	ctx := testContext(t)
	inline := newTestBlob(0, 10, 2)
	chunked := newTestBlob(0, chunkBytes+1234, 4)
	build := func(t *testing.T) string {
		t.Helper()
		path := emptyFixture(t)
		upgradeToStreamed(t, path, []testBlob{inline}, []testBlob{chunked})
		return path
	}
	// The source opens, because its structure is right. Its bytes are judged when
	// the chunk plane is read, and refused as inconsistent, never copied.
	for name, mutate := range map[string]func(t *testing.T, path string){
		"a changed byte": func(t *testing.T, path string) {
			execSQLite(t, path, `UPDATE blob_chunks SET data=? WHERE hash=? AND ordinal=1`, flipped(chunked.data[chunkBytes:]), chunked.hash)
		},
		"a missing chunk": func(t *testing.T, path string) {
			execSQLite(t, path, `DELETE FROM blob_chunks WHERE hash=? AND ordinal=1`, chunked.hash)
		},
		"all chunks missing": func(t *testing.T, path string) {
			execSQLite(t, path, `DELETE FROM blob_chunks WHERE hash=?`, chunked.hash)
		},
		"a short chunk": func(t *testing.T, path string) {
			execSQLite(t, path, `UPDATE blob_chunks SET data=? WHERE hash=? AND ordinal=0`, chunked.data[:chunkBytes-1], chunked.hash)
		},
		"a stream_size that does not match the chunks": func(t *testing.T, path string) {
			execSQLite(t, path, `UPDATE blobs SET stream_size=stream_size+1 WHERE hash=?`, chunked.hash)
		},
		"a chunk of an inline blob": func(t *testing.T, path string) {
			execSQLite(t, path, `INSERT INTO blob_chunks(hash,ordinal,data) VALUES(?,0,X'aa')`, inline.hash)
		},
		"a chunk of no blob at all": func(t *testing.T, path string) {
			execSQLite(t, path, `INSERT INTO blob_chunks(hash,ordinal,data) VALUES(?,0,X'aa')`, newTestBlob(0, 77, 9).hash)
		},
		"a zero-length chunked blob under a foreign identity": func(t *testing.T, path string) {
			execSQLite(t, path, `INSERT INTO blobs(hash,rev,data,stream_size) VALUES(?,?,X'',0)`, newTestBlob(0, 77, 9).hash, fmt.Sprintf("%020d", 0))
		},
		"a chunk row of a zero-length chunked blob": func(t *testing.T, path string) {
			execSQLite(t, path, `INSERT INTO blobs(hash,rev,data,stream_size) VALUES(?,?,X'',0)`, emptyBlobHash, fmt.Sprintf("%020d", 0))
			execSQLite(t, path, `INSERT INTO blob_chunks(hash,ordinal,data) VALUES(?,0,X'aa')`, emptyBlobHash)
		},
	} {
		t.Run(name, func(t *testing.T) {
			path := build(t)
			mutate(t, path)
			src, err := openSource(ctx, path, false, time.Now())
			if err != nil {
				t.Fatalf("the structure is valid, the source must open: %v", err)
			}
			defer src.close()
			if _, err = planeRows(t, ctx, src, "blob_chunks"); !errors.Is(err, ErrSourceInconsistent) {
				t.Fatalf("a corrupt chunked blob was read: %v", err)
			}
		})
	}
	t.Run("a schema 4 store with no blob_chunks table", func(t *testing.T) {
		path := build(t)
		execSQLite(t, path, `DROP TABLE blob_chunks`)
		if _, err := openSource(ctx, path, false, time.Now()); !errors.Is(err, ErrUnsupportedSource) {
			t.Fatalf("missing chunk table: %v", err)
		}
	})
	// The version is judged before any table, so a store of a schema this tool does
	// not read is refused as such even when it holds rows in tables only another
	// schema maps (blob_chunks here) or in a table no schema maps at all.
	for _, version := range []int{2, 5, 99} {
		t.Run(fmt.Sprintf("schema %d with chunk rows and an occupied unmapped table", version), func(t *testing.T) {
			path := build(t)
			execSQLite(t, path, fmt.Sprintf(`UPDATE meta SET schema_version=%d WHERE singleton=1`, version))
			execSQLite(t, path, `CREATE TABLE surprise (x TEXT)`)
			execSQLite(t, path, `INSERT INTO surprise(x) VALUES ('data')`)
			if _, err := openSource(ctx, path, false, time.Now()); !errors.Is(err, ErrUnsupportedSource) || errors.Is(err, ErrUnmappedTable) {
				t.Fatalf("schema %d: %v", version, err)
			}
		})
	}
	t.Run("a schema 3 store holding chunk rows", func(t *testing.T) {
		path := emptyFixture(t)
		execSQLite(t, path, blobChunkTable)
		// An empty unmapped table is ignored, as ever.
		src, err := openSource(ctx, path, false, time.Now())
		if err != nil {
			t.Fatalf("an empty blob_chunks table in a schema 3 store: %v", err)
		}
		src.close()
		execSQLite(t, path, `INSERT INTO blobs(hash,rev,data) VALUES(?,?,X'aa')`, inline.hash, fmt.Sprintf("%020d", 0))
		execSQLite(t, path, `INSERT INTO blob_chunks(hash,ordinal,data) VALUES(?,0,X'aa')`, inline.hash)
		if _, err = openSource(ctx, path, false, time.Now()); !errors.Is(err, ErrUnmappedTable) {
			t.Fatalf("chunk rows that no schema 3 plane carries: %v", err)
		}
	})
}

// A chunked blob keeps its bytes only in blob_chunks, and its data column is the
// empty BLOB a native restore writes. The chunked row is projected without data,
// so inline bytes beside chunks would be dropped without a trace; the source is
// refused instead, however valid its chunks are.
func TestSchemaFourRefusesAChunkedBlobCarryingInlineData(t *testing.T) {
	ctx := testContext(t)
	chunked := newTestBlob(0, chunkBytes+1234, 4)
	for name, statement := range map[string]string{
		"extra inline bytes":                      `UPDATE blobs SET data=X'aa' WHERE hash=?`,
		"the chunked blob's own bytes inline too": `UPDATE blobs SET data=zeroblob(8) WHERE hash=?`,
		"an empty TEXT value instead of a BLOB":   `UPDATE blobs SET data='' WHERE hash=?`,
	} {
		t.Run(name, func(t *testing.T) {
			path := emptyFixture(t)
			upgradeToStreamed(t, path, nil, []testBlob{chunked})
			src, err := openSource(ctx, path, false, time.Now())
			if err != nil {
				t.Fatal(err)
			}
			if _, err = planeRows(t, ctx, src, "stream_blobs"); err != nil {
				t.Fatalf("an untouched chunked blob was refused: %v", err)
			}
			src.close()
			execSQLite(t, path, statement, chunked.hash)
			src, err = openSource(ctx, path, false, time.Now())
			if err != nil {
				t.Fatalf("the structure is valid, the source must open: %v", err)
			}
			defer src.close()
			if _, err = planeRows(t, ctx, src, "stream_blobs"); !errors.Is(err, ErrSourceInconsistent) {
				t.Fatalf("a chunked blob with inline data was read: %v", err)
			}
		})
	}
}

func TestEveryChunkedBlobTableIsMappedAndOwned(t *testing.T) {
	for _, name := range []string{"stream_blobs", "blob_chunks"} {
		if !ownedRelations[name] {
			t.Fatalf("the stock schema creates %s, but the target inspection would refuse it as unexpected", name)
		}
	}
	for _, p := range planes() {
		if (p.name == "stream_blobs" || p.name == "blob_chunks") && (!p.streamedOnly || p.dst != p.name) {
			t.Fatalf("plane %+v must be a schema 4 plane written to the table of its own name", p.name)
		}
	}
}

// ---- Real PostgreSQL --------------------------------------------------------

// A freshly provisioned schema, which now holds the two chunk tables, is admitted;
// a row in either makes the target occupied.
func TestProvisionedChunkTablesAreAdmittedAndCountAsData(t *testing.T) {
	ctx := testContext(t)
	dsn := freshTarget(t)
	db := provisioned(t, ctx, dsn)
	for _, name := range []string{"stream_blobs", "blob_chunks"} {
		if !relationExists(t, ctx, db, "plug_postgres."+name) {
			t.Fatalf("the stock schema no longer creates %s", name)
		}
	}
	if err := AssertTargetEmpty(ctx, dsn); err != nil {
		t.Fatalf("a freshly provisioned schema was refused: %v", err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO plug_postgres.stream_blobs(hash, revision, size) VALUES ($1, 1, 0)`, newTestBlob(0, 0, 1).hash); err != nil {
		t.Fatal(safeErr("occupy the target", err))
	}
	if _, err := Transfer(ctx, Options{SQLitePath: emptyFixture(t), PostgresDSN: dsn}); !errors.Is(err, ErrTargetNotEmpty) {
		t.Fatalf("transfer into a target with a chunked blob: %v", err)
	}
	if err := AssertTargetEmpty(ctx, dsn); !errors.Is(err, ErrTargetNotEmpty) {
		t.Fatalf("assert empty with a chunked blob: %v", err)
	}
}

// Inline blobs, including one larger than the batch bound, and chunked blobs,
// including a multi-chunk one and a zero-length one, transfer byte for byte, are
// proved equal through the stock reader, and keep their publication revisions.
func TestTransferChunkedAndOversizedInlineBlobs(t *testing.T) {
	ctx := testContext(t)
	dsn := freshTarget(t)
	fx := buildMultiRevisionStore(t, ctx)
	inline := []testBlob{newTestBlob(3, 40, 6), newTestBlob(4, 20000, 7)}
	chunked := []testBlob{newTestBlob(5, chunkBytes+1234, 8), newTestBlob(6, 0, 9)}
	// The fixture already publishes some inline blobs of its own.
	existing := int(sqliteCount(t, fx.path, `SELECT COUNT(*) FROM blobs`))
	upgradeToStreamed(t, fx.path, inline, chunked)
	// BatchBytes is far below the 20000-byte inline blob and the 1 MiB chunk, so each
	// is an oversized single-row batch; BatchRows splits the rest.
	receipt, err := TransferAndVerify(ctx, Options{SQLitePath: fx.path, PostgresDSN: dsn, BatchRows: 2, BatchBytes: 4096})
	if err != nil {
		t.Fatalf("transfer and verify: %v", err)
	}
	if !receipt.Verified || receipt.Source.SchemaVersion != 4 || !receipt.Source.StableAfterRead {
		t.Fatalf("receipt=%+v", receipt.Source)
	}
	for name, rows := range map[string]uint64{"blobs": uint64(existing + len(inline)), "stream_blobs": 2, "blob_chunks": 2} {
		got := planeByName(t, receipt, name)
		if got.SourceRows != rows || got.TargetRows == nil || *got.TargetRows != rows || got.SourceDigest != got.TargetDigest {
			t.Fatalf("plane %s=%+v, want %d rows with equal digests", name, got, rows)
		}
	}
	// Every blob, chunked ones included, passes its publication gate: absent just
	// before its revision, present, of the source's size and readable at it.
	if api := receipt.API; api == nil || api.Blobs != existing+len(inline)+len(chunked) || api.StreamedBlobs != len(chunked) || api.BlobRevisionGates != api.Blobs {
		t.Fatalf("stock readbacks=%+v", receipt.API)
	}

	// The stock driver reads every blob back, with no legacy row for a chunked one.
	store, err := postgres.Open(ctx, driver.Config{DSN: dsn})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	meta, err := store.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := store.Read(ctx, driver.View{Incarnation: meta.Incarnation})
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	for _, b := range append(append([]testBlob{}, inline...), chunked...) {
		got, err := reader.Blob(ctx, driver.Hash(b.hash))
		if err != nil || !bytes.Equal(got, b.data) {
			t.Fatalf("blob %s through the stock driver: %d bytes, err=%v, want %d", b.hash, len(got), err, len(b.data))
		}
	}
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(safeErr("open the target", err))
	}
	defer db.Close()
	var legacy int
	if err = db.QueryRowContext(ctx, `SELECT count(*) FROM plug_postgres.blobs WHERE hash=$1 OR hash=$2`, chunked[0].hash, chunked[1].hash).Scan(&legacy); err != nil || legacy != 0 {
		t.Fatalf("a chunked blob also has a legacy row: count=%d err=%v", legacy, err)
	}
	rows, err := db.QueryContext(ctx, `SELECT octet_length(value) FROM plug_postgres.blob_chunks WHERE hash=$1 ORDER BY ordinal`, chunked[0].hash)
	if err != nil {
		t.Fatal(safeErr("read the chunks", err))
	}
	defer rows.Close()
	var sizes []int
	for rows.Next() {
		var n int
		if err = rows.Scan(&n); err != nil {
			t.Fatal(err)
		}
		sizes = append(sizes, n)
	}
	if fmt.Sprint(sizes) != fmt.Sprint([]int{chunkBytes, 1234}) {
		t.Fatalf("chunk sizes in the target=%v", sizes)
	}
}

// Verification fails, on the exact plane, when any part of a chunked blob in the
// target drifts, and passes again once it is restored.
func TestVerifyDetectsChunkedBlobCorruption(t *testing.T) {
	ctx := testContext(t)
	dsn := freshTarget(t)
	fx := buildMultiRevisionStore(t, ctx)
	chunked := newTestBlob(5, chunkBytes+1234, 8)
	upgradeToStreamed(t, fx.path, nil, []testBlob{chunked})
	options := Options{SQLitePath: fx.path, PostgresDSN: dsn}
	if _, err := TransferAndVerify(ctx, options); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(safeErr("open the target", err))
	}
	defer db.Close()
	exec := func(statement string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, statement, args...); err != nil {
			t.Fatal(safeErr("change the target", err))
		}
	}
	const (
		flip   = `UPDATE plug_postgres.blob_chunks SET value=set_byte(value, 0, get_byte(value, 0) # 255) WHERE hash=$1 AND ordinal=1`
		grow   = `UPDATE plug_postgres.stream_blobs SET size=size+1 WHERE hash=$1`
		shrink = `UPDATE plug_postgres.stream_blobs SET size=size-1 WHERE hash=$1`
	)
	// Each case drifts the target one way, must fail on the plane it touched, and is
	// then put back so the next case starts from a target that verifies.
	for _, tc := range []struct {
		name, plane string
		change      func()
		repair      func()
	}{
		{"a changed byte in a chunk", "blob_chunks", func() { exec(flip, chunked.hash) }, func() { exec(flip, chunked.hash) }},
		{"a recorded size too large", "stream_blobs", func() { exec(grow, chunked.hash) }, func() { exec(shrink, chunked.hash) }},
		{"a recorded size too small", "stream_blobs", func() { exec(shrink, chunked.hash) }, func() { exec(grow, chunked.hash) }},
		{"a missing chunk", "blob_chunks",
			func() { exec(`DELETE FROM plug_postgres.blob_chunks WHERE hash=$1 AND ordinal=1`, chunked.hash) },
			func() {
				exec(`INSERT INTO plug_postgres.blob_chunks(hash, ordinal, value) VALUES ($1, 1, $2)`, chunked.hash, chunked.data[chunkBytes:])
			}},
		{"an extra chunk", "blob_chunks",
			func() {
				exec(`INSERT INTO plug_postgres.blob_chunks(hash, ordinal, value) VALUES ($1, 2, '\x01'::bytea)`, chunked.hash)
			},
			func() { exec(`DELETE FROM plug_postgres.blob_chunks WHERE hash=$1 AND ordinal=2`, chunked.hash) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.change()
			receipt, err := Verify(ctx, options)
			if !errors.Is(err, ErrParityMismatch) || receipt == nil || receipt.Verified {
				t.Fatalf("drifted target: receipt=%+v err=%v", receipt, err)
			}
			if plane := planeByName(t, receipt, tc.plane); plane.SourceDigest == plane.TargetDigest {
				t.Fatalf("the drifted plane %s kept its digest: %+v", tc.plane, plane)
			}
			tc.repair()
			if _, err = Verify(ctx, options); err != nil {
				t.Fatalf("the repaired target does not verify: %v", err)
			}
		})
	}
}

// A chunk that does not match its blob in the source is refused before the
// import commits, and the target is left empty.
func TestTransferRefusesACorruptSourceChunkAndLeavesTheTargetEmpty(t *testing.T) {
	ctx := testContext(t)
	dsn := freshTarget(t)
	fx := buildMultiRevisionStore(t, ctx)
	chunked := newTestBlob(5, chunkBytes+1234, 8)
	upgradeToStreamed(t, fx.path, nil, []testBlob{chunked})
	execSQLite(t, fx.path, `UPDATE blob_chunks SET data=? WHERE hash=? AND ordinal=1`, flipped(chunked.data[chunkBytes:]), chunked.hash)
	if _, err := Transfer(ctx, Options{SQLitePath: fx.path, PostgresDSN: dsn}); !errors.Is(err, ErrSourceInconsistent) {
		t.Fatalf("a corrupt chunk was transferred: %v", err)
	}
	if err := AssertTargetEmpty(ctx, dsn); err != nil {
		t.Fatalf("the refused transfer left data behind: %v", err)
	}
}

// A chunked blob whose data column holds bytes, though every chunk is valid, would
// have those bytes dropped without a trace. The transfer refuses it and commits
// nothing, and a verification of a target made from the clean source refuses the
// same source once it carries the bytes, instead of reporting parity.
func TestTransferAndVerifyRefuseAChunkedBlobCarryingInlineData(t *testing.T) {
	ctx := testContext(t)
	dsn := freshTarget(t)
	fx := buildMultiRevisionStore(t, ctx)
	chunked := newTestBlob(5, chunkBytes+1234, 8)
	upgradeToStreamed(t, fx.path, nil, []testBlob{chunked})
	// Refused before anything is published.
	execSQLite(t, fx.path, `UPDATE blobs SET data=X'aa' WHERE hash=?`, chunked.hash)
	if _, err := Transfer(ctx, Options{SQLitePath: fx.path, PostgresDSN: dsn}); !errors.Is(err, ErrSourceInconsistent) {
		t.Fatalf("a chunked blob with inline data was transferred: %v", err)
	}
	if err := AssertTargetEmpty(ctx, dsn); err != nil {
		t.Fatalf("the refused transfer left data behind: %v", err)
	}
	// The clean source transfers and verifies; the same source with the bytes added
	// back is then refused by Verify as inconsistent, not as a parity mismatch.
	execSQLite(t, fx.path, `UPDATE blobs SET data=X'' WHERE hash=?`, chunked.hash)
	options := Options{SQLitePath: fx.path, PostgresDSN: dsn}
	if _, err := TransferAndVerify(ctx, options); err != nil {
		t.Fatalf("the clean chunked source: %v", err)
	}
	execSQLite(t, fx.path, `UPDATE blobs SET data=X'aa' WHERE hash=?`, chunked.hash)
	receipt, err := Verify(ctx, options)
	if !errors.Is(err, ErrSourceInconsistent) || errors.Is(err, ErrParityMismatch) || (receipt != nil && receipt.Verified) {
		t.Fatalf("verify of a chunked blob with inline data: receipt=%+v err=%v", receipt, err)
	}
}

// Many chunked blobs, more than the publication-gate bound, are audited, copied,
// read back and gated one at a time: every chunk row is audited in blob order, the
// stock readback walks them by key, and the gates take their bounded sample.
func TestManyChunkedBlobsAreAuditedAndReadBackOneAtATime(t *testing.T) {
	ctx := testContext(t)
	dsn := freshTarget(t)
	fx := buildMultiRevisionStore(t, ctx)
	const count = 3 * apiBlobGates
	chunked := make([]testBlob, 0, count)
	for i := 0; i < count; i++ {
		// Each blob is distinct, one chunk long, and published at a retained revision.
		blob := newTestBlob(uint64(3+i%4), 300+i, byte(i))
		blob.data = append(blob.data, byte(i), byte(i>>8), 'z')
		sum := sha256.Sum256(blob.data)
		blob.hash = hex.EncodeToString(sum[:])
		chunked = append(chunked, blob)
	}
	existing := int(sqliteCount(t, fx.path, `SELECT COUNT(*) FROM blobs`))
	upgradeToStreamed(t, fx.path, nil, chunked)
	receipt, err := TransferAndVerify(ctx, Options{SQLitePath: fx.path, PostgresDSN: dsn, BatchRows: 7, BatchBytes: 4096})
	if err != nil {
		t.Fatalf("transfer and verify: %v", err)
	}
	for name, rows := range map[string]uint64{"stream_blobs": count, "blob_chunks": count} {
		got := planeByName(t, receipt, name)
		if got.SourceRows != rows || got.TargetRows == nil || *got.TargetRows != rows || got.SourceDigest != got.TargetDigest {
			t.Fatalf("plane %s=%+v, want %d rows with equal digests", name, got, rows)
		}
	}
	if api := receipt.API; api == nil || api.StreamedBlobs != count || api.Blobs != existing+count || api.BlobRevisionGates != apiBlobGates {
		t.Fatalf("stock readbacks=%+v, want %d chunked blobs read back and %d gates", receipt.API, count, apiBlobGates)
	}
}
