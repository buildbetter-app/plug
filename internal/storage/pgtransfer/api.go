package pgtransfer

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"reflect"
	"sort"
	"strconv"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/scopemigration"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/buildbetter-app/plugs/internal/storage/postgres"
	"github.com/buildbetter-app/plugs/internal/storage/sourceindex"
)

const (
	apiBatch      = 200
	apiBatchBytes = 16 << 20
	apiPageSize   = 100
	apiStateLimit = 500
	apiTombstones = 1000
	apiBlobGates  = 16
	// apiProbeBytes bounds the decoded historical versions held at once.
	apiProbeBytes   = 32 << 20
	apiReceiptLimit = 20000
	apiSessionLimit = 5000
)

// apiCheck reads the target back through the stock PostgreSQL driver and the
// stock migration verifier and compares the result with rows decoded straight
// from SQLite. These decodes do not share the plane converters, so a conversion
// error cannot make both sides agree.
type apiCheck struct {
	src    *source
	store  *postgres.Store
	lease  driver.ActiveLease
	reader driver.Reader
	meta   driver.Meta
	now    time.Time
	limit  int
	out    APIReceipt
	// epoch runs the stock migration identity verifier. It is a field only so a
	// test can inject the failures the stock reader and store return; production
	// leaves it nil and the verifier runs against store and reader.
	epoch func(context.Context) (*scopemigration.Commitment, error)
}

func scanAny(rows *sql.Rows, n int) ([]any, error) {
	raw := make([]any, n)
	dest := make([]any, n)
	for i := range raw {
		dest[i] = &raw[i]
	}
	if err := rows.Scan(dest...); err != nil {
		return nil, err
	}
	return raw, nil
}

func (c *apiCheck) readerAt(ctx context.Context, revision uint64) (driver.Reader, error) {
	at := model.Natural64(revision)
	return c.store.Read(ctx, driver.View{Incarnation: c.meta.Incarnation, At: &at})
}

func (c *apiCheck) cursor(revision model.Revision) *driver.Cursor {
	return &driver.Cursor{Incarnation: c.meta.Incarnation, Revision: revision, Index: model.Natural64(0), OntologyRevision: model.Natural64(0)}
}

func (c *apiCheck) hasTable(name string) bool {
	_, ok := c.src.tables[name]
	return ok
}

// paddedRevision is SQLite's fixed-width revision text, for range filters.
func paddedRevision(n uint64) string { return fmt.Sprintf("%020d", n) }

// releaseLease releases the verification lease once and proves the result: the
// stock Release must not fail, and the lease row, read on a fresh connection,
// must be unheld (no owner, no holder, expiry reset) at exactly the epoch the
// raw snapshot saw plus one. Stock Release forgets the lease even when its SQL
// fails, so an unreported failure would leave the lease held until it expired.
func (c *apiCheck) releaseLease(dsn string, pin targetPin, released *bool) error {
	if *released {
		return nil
	}
	*released = true
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	err := c.releaseAndProve(ctx, dsn, pin)
	if err != nil {
		// The receipt names the failure, so an unreleased lease is explicit.
		c.out.LeaseReleaseError = err.Error()
	}
	return err
}

func (c *apiCheck) releaseAndProve(ctx context.Context, dsn string, pin targetPin) error {
	if err := c.lease.Release(ctx); err != nil {
		return safeErr("release the verification lease", err)
	}
	db, err := openTargetDB(dsn)
	if err != nil {
		return err
	}
	defer db.Close()
	var epoch, owner, holder string
	var reset bool
	if err = db.QueryRowContext(ctx, `SELECT epoch::text, owner, holder, expires = 'epoch'::timestamptz FROM plug_postgres.lease WHERE singleton`).Scan(&epoch, &owner, &holder, &reset); err != nil {
		return safeErr("read the released lease", err)
	}
	want := strconv.FormatUint(pin.leaseEpoch+1, 10)
	if epoch != want || owner != "" || holder != "" || !reset {
		return mismatch("after release the lease row is epoch %s with owner set=%t holder set=%t expiry reset=%t, want unheld epoch %s", epoch, owner != "", holder != "", reset, want)
	}
	c.out.LeaseReleased = true
	return nil
}

// verifyAPI reopens the target cold with the stock driver and reads it back. The
// verification lease is renewed in the background for the whole pass, because a
// pass over a large ledger can outlast the lease lifetime; a lease that cannot be
// kept cancels the pass and fails it with ErrLeaseLost.
func verifyAPI(ctx context.Context, src *source, opts Options, pin targetPin) (out *APIReceipt, err error) {
	store, err := openStock(ctx, opts.PostgresDSN, "reopen the target with the stock driver")
	if err != nil {
		return &APIReceipt{}, err
	}
	defer store.Close()
	c := &apiCheck{src: src, store: store, now: opts.now(), limit: opts.probeLimit()}
	out = &c.out
	c.out.LeaseEpochBefore = pin.leaseEpoch
	if c.meta, err = store.Meta(ctx); err != nil {
		return out, safeErr("read the stock driver identity", err)
	}
	if string(c.meta.StoreID) != src.receipt.StoreID || c.meta.Incarnation != src.receipt.Incarnation ||
		c.meta.Head.String() != src.receipt.Head || c.meta.HistoryFloor.String() != src.receipt.HistoryFloor {
		return out, mismatch("stock driver identity %s/%s head %s floor %s differs from the source", c.meta.StoreID, c.meta.Incarnation, c.meta.Head, c.meta.HistoryFloor)
	}
	if string(c.meta.StoreID) != pin.storeID || c.meta.Incarnation != pin.incarnation || c.meta.Head.String() != pin.head || c.meta.HistoryFloor.String() != pin.floor {
		return out, mismatch("the target changed between the raw snapshot and the cold reopen")
	}
	if c.lease, err = store.Lease(ctx, "pg-transfer-verify", verifyLeaseTTL); err != nil {
		return out, fmt.Errorf("pgtransfer: a cold stock driver cannot acquire a lease: %w", safeErr("acquire a lease", err))
	}
	// steps is cancelled, with ErrLeaseLost as its cause, if the lease is lost.
	steps, cancelSteps := context.WithCancelCause(ctx)
	keeper := startLeaseKeeper(steps, c.lease, verifyLeaseRenewEvery, cancelSteps)
	released := false
	// settle stops the heartbeat and reports a lost lease. It is idempotent, and
	// it always runs before Release so no renewal is in flight when the lease ends.
	settle := func() error {
		renewals, lost := keeper.stop()
		c.out.LeaseRenewals = renewals
		return lost
	}
	defer func() {
		// Error paths still release, and a failed release is never swallowed: it is
		// joined with whatever failed first.
		lost := settle()
		cancelSteps(nil)
		if lost != nil && !errors.Is(err, ErrLeaseLost) {
			err = joinErrors(err, lost)
		}
		err = joinErrors(err, c.releaseLease(opts.PostgresDSN, pin, &released))
	}()
	c.out.LeaseEpoch = c.lease.Epoch()
	if c.out.LeaseEpoch != pin.leaseEpoch+1 {
		return out, mismatch("the verification lease took epoch %d, want exactly %d", c.out.LeaseEpoch, pin.leaseEpoch+1)
	}
	if c.reader, err = store.Read(steps, driver.View{Incarnation: c.meta.Incarnation}); err != nil {
		return out, safeErr("open a stock reader", err)
	}
	defer c.reader.Close()
	for _, step := range []func(context.Context) error{
		c.identity, c.records, c.tombstones, c.changesets, c.blobs, c.blobGates, c.checkpoints, c.receipts,
		c.sessions, c.allocators, c.coverage, c.states, c.probes,
	} {
		if err = step(steps); err != nil {
			return out, err
		}
	}
	if err = settle(); err != nil {
		return out, err
	}
	if err = c.releaseLease(opts.PostgresDSN, pin, &released); err != nil {
		return out, err
	}
	return out, nil
}

func sameBody(a, b []byte) bool { return bytes.Equal(a, b) }

// identity authenticates a PAN migration marker, when the store carries one,
// with the stock identity verifier: the marker against its independent migration
// changeset receipt, retained history, and the sealed ID and slug reservations.
// The source and the target must agree on whether a marker exists.
func (c *apiCheck) identity(ctx context.Context) error {
	markerRef := model.RefByID(scopemigration.MarkerID, model.Natural64(0))
	markerKey, err := recordIdentity(markerRef)
	if err != nil {
		return err
	}
	var present bool
	if err = c.src.tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM records WHERE key=?)`, markerKey).Scan(&present); err != nil {
		return err
	}
	epoch := c.epoch
	if epoch == nil {
		epoch = func(ctx context.Context) (*scopemigration.Commitment, error) {
			return scopemigration.IdentityEpoch(ctx, c.store, c.reader)
		}
	}
	commitment, err := epoch(ctx)
	if err != nil {
		// The stock verifier returns raw errors from its reader and store, which can
		// carry a connection's user, host or configuration. Keep none of their text.
		return mismatch("the stock migration verifier rejects the target: %v", safeErr("stock migration verifier", err))
	}
	switch {
	case present && commitment == nil, !present && commitment != nil:
		return mismatch("the source and the stock verifier disagree on the migration marker")
	case commitment != nil:
		c.out.PANMarkerRevision, c.out.PANAuthenticated = commitment.Revision, true
	}
	return nil
}

// records compares every live record with the stock driver's current read. A
// batch is bounded by record count and by body bytes.
func (c *apiCheck) records(ctx context.Context) error {
	rows, err := c.src.tx.QueryContext(ctx, `SELECT key, data FROM records ORDER BY key`)
	if err != nil {
		return err
	}
	defer rows.Close()
	want := map[string]driver.Record{}
	var refs []driver.Ref
	batchBytes := 0
	flush := func() error {
		if len(refs) == 0 {
			return nil
		}
		got, err := c.reader.Get(ctx, refs)
		if err != nil {
			return safeErr("stock driver Get", err)
		}
		if len(got) != len(refs) {
			return mismatch("stock driver returned %d of %d live records", len(got), len(refs))
		}
		for _, g := range got {
			id, err := recordIdentity(g.Ref)
			if err != nil {
				return err
			}
			w, ok := want[id]
			if !ok || g.Kind != w.Kind || g.Revision.String() != w.Revision.String() || !sameBody(g.Body, w.Body) {
				return mismatch("record %q differs through the stock driver", id)
			}
			c.out.Records++
		}
		want, refs, batchBytes = map[string]driver.Record{}, refs[:0], 0
		return nil
	}
	for rows.Next() {
		raw, err := scanAny(rows, 2)
		if err != nil {
			return err
		}
		key, err := rawBytes(raw[0])
		if err != nil {
			return err
		}
		data, err := rawBytes(raw[1])
		if err != nil {
			return err
		}
		var record driver.Record
		if err = json.Unmarshal(data, &record); err != nil {
			return inconsistent("record %q does not decode: %v", key, err)
		}
		id, err := recordIdentity(record.Ref)
		if err != nil || id != string(key) {
			return inconsistent("record %q does not match its reference identity", key)
		}
		if len(refs) > 0 && batchBytes+len(data) > apiBatchBytes {
			if err = flush(); err != nil {
				return err
			}
		}
		want[id] = record
		refs = append(refs, record.Ref)
		batchBytes += len(data)
		if len(refs) == apiBatch {
			if err = flush(); err != nil {
				return err
			}
		}
	}
	if err = rows.Err(); err != nil {
		return err
	}
	return flush()
}

// tombstones proves deleted records stay absent from the current read. It
// checks up to apiTombstones of them.
func (c *apiCheck) tombstones(ctx context.Context) error {
	rows, err := c.src.tx.QueryContext(ctx, `SELECT (SELECT v.data FROM versions AS v WHERE v.key=o.key ORDER BY v.rev DESC LIMIT 1)
 FROM objects AS o WHERE NOT EXISTS (SELECT 1 FROM records AS r WHERE r.key=o.key) ORDER BY o.key LIMIT `+strconv.Itoa(apiTombstones))
	if err != nil {
		return err
	}
	var refs []driver.Ref
	for rows.Next() {
		raw, err := scanAny(rows, 1)
		if err != nil {
			_ = rows.Close()
			return err
		}
		data, err := rawBytes(raw[0])
		if err != nil {
			_ = rows.Close()
			return err
		}
		var version driver.Version
		if err = json.Unmarshal(data, &version); err != nil {
			_ = rows.Close()
			return inconsistent("deleted record version does not decode: %v", err)
		}
		refs = append(refs, version.Ref)
	}
	if err = rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	if err = rows.Close(); err != nil {
		return err
	}
	for start := 0; start < len(refs); start += apiBatch {
		end := min(start+apiBatch, len(refs))
		got, err := c.reader.Get(ctx, refs[start:end])
		if err != nil {
			return safeErr("stock driver Get", err)
		}
		if len(got) != 0 {
			return mismatch("a deleted record is readable through the stock driver")
		}
	}
	c.out.AbsentRecords = len(refs)
	return nil
}

// changesets pages the stock driver's changelog from the history floor and
// compares each page entry with the SQLite row at the same position.
func (c *apiCheck) changesets(ctx context.Context) error {
	floor, err := c.meta.HistoryFloor.Uint64()
	if err != nil {
		return err
	}
	rows, err := c.src.tx.QueryContext(ctx, `SELECT rev, data FROM changesets WHERE rev > ? ORDER BY rev`, paddedRevision(floor))
	if err != nil {
		return err
	}
	defer rows.Close()
	var cursor *driver.Cursor
	if floor > 0 {
		cursor = c.cursor(model.Natural64(floor))
	}
	var page []model.Changeset
	pos, exhausted := 0, false
	next := func() (*model.Changeset, error) {
		if pos >= len(page) {
			if exhausted {
				return nil, nil
			}
			var err error
			if page, err = c.reader.Changesets(ctx, cursor, apiPageSize); err != nil {
				return nil, safeErr("stock driver Changesets", err)
			}
			pos = 0
			if len(page) == 0 {
				exhausted = true
				return nil, nil
			}
			cursor = c.cursor(page[len(page)-1].Revision)
		}
		got := page[pos]
		pos++
		return &got, nil
	}
	for rows.Next() {
		raw, err := scanAny(rows, 2)
		if err != nil {
			return err
		}
		data, err := rawBytes(raw[1])
		if err != nil {
			return err
		}
		var want model.Changeset
		if err = json.Unmarshal(data, &want); err != nil {
			return inconsistent("changeset does not decode: %v", err)
		}
		got, err := next()
		if err != nil {
			return err
		}
		if got == nil {
			return mismatch("the stock driver is missing changeset %s", want.Revision)
		}
		wantJSON, err := json.Marshal(want)
		if err != nil {
			return err
		}
		gotJSON, err := json.Marshal(*got)
		if err != nil {
			return err
		}
		if !bytes.Equal(wantJSON, gotJSON) {
			return mismatch("changeset %s differs through the stock driver", want.Revision)
		}
		c.out.Changesets++
	}
	if err = rows.Err(); err != nil {
		return err
	}
	extra, err := next()
	if err != nil {
		return err
	}
	if extra != nil {
		return mismatch("the stock driver holds an extra changeset %s", extra.Revision)
	}
	return nil
}

// blobs compares every blob's bytes through the stock driver at head. An inline
// blob is read whole. A chunked blob (schema 4: a non-NULL stream_size and its
// bytes in blob_chunks) is streamed and compared chunk by chunk without being
// held whole, and must also have the recorded size and hash to its identity.
func (c *apiCheck) blobs(ctx context.Context) error {
	query := `SELECT hash, data FROM blobs ORDER BY hash`
	if c.src.schema == streamSchemaVersion {
		query = `SELECT hash, data FROM blobs WHERE stream_size IS NULL ORDER BY hash`
	}
	rows, err := c.src.tx.QueryContext(ctx, query)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		raw, err := scanAny(rows, 2)
		if err != nil {
			return err
		}
		hash, err := rawBytes(raw[0])
		if err != nil {
			return err
		}
		data, err := rawBytes(raw[1])
		if err != nil {
			return err
		}
		got, err := c.reader.Blob(ctx, driver.Hash(hash))
		if err != nil {
			return safeErr("stock driver Blob", err)
		}
		if !bytes.Equal(got, data) {
			return mismatch("blob %s differs through the stock driver", hash)
		}
		c.out.Blobs++
	}
	if err = rows.Err(); err != nil {
		return err
	}
	if c.src.schema != streamSchemaVersion {
		return nil
	}
	// The chunked blobs are walked one keyed step at a time, in identity order, so
	// the readback holds one blob's identity and size however many there are.
	for after := ""; ; {
		blob, size, found, err := c.nextStreamedBlob(ctx, after)
		if err != nil {
			return err
		}
		if !found {
			return nil
		}
		if err = c.streamedBlob(ctx, blob, size); err != nil {
			return err
		}
		c.out.Blobs++
		after = blob
	}
}

// gateProbeBytes bounds what a publication gate reads of a blob: the gate proves
// visibility at a revision, not content, which the head readback has compared in
// full.
const gateProbeBytes = 4096

// gateAbsentBefore proves a blob is not visible through a reader just before its
// publication revision. It asks only for the blob's metadata (OpenBlob), so
// nothing of the blob is read, and a blob that is visible is closed unread.
func gateAbsentBefore(ctx context.Context, r driver.Reader, hash string, rev uint64) error {
	opener, ok := r.(driver.BlobStreamReader)
	if !ok {
		return mismatch("the stock reader cannot open blob %s without loading it", hash)
	}
	stream, _, err := opener.OpenBlob(ctx, driver.Hash(hash))
	if err == nil {
		_ = stream.Close()
	}
	if !errors.Is(err, driver.ErrNotFound) {
		return mismatch("blob %s is visible before its publication revision %d", hash, rev)
	}
	return nil
}

// gateReadableAt proves a blob is visible at its publication revision with the
// size the source holds, and readable: it opens the blob and reads at most
// gateProbeBytes of it, never the whole blob, so a gate on a very large blob costs
// no more memory than one on an empty one. The size is what the source records for
// the blob, whether it is inline or chunked.
func gateReadableAt(ctx context.Context, r driver.Reader, hash string, rev uint64, size int64) error {
	opener, ok := r.(driver.BlobStreamReader)
	if !ok {
		return mismatch("the stock reader cannot open blob %s without loading it", hash)
	}
	stream, got, err := opener.OpenBlob(ctx, driver.Hash(hash))
	if err != nil {
		return mismatch("blob %s is not readable at its publication revision %d", hash, rev)
	}
	defer stream.Close()
	if got != size {
		return mismatch("blob %s is %d bytes at its publication revision %d, %d in the source", hash, got, rev, size)
	}
	probe := make([]byte, min(size, gateProbeBytes))
	if _, err = io.ReadFull(stream, probe); err != nil {
		return mismatch("blob %s is not readable at its publication revision %d", hash, rev)
	}
	return nil
}

// blobGates proves a blob keeps its original publication revision: absent in a
// snapshot just before it, present at it. Only blobs whose previous revision is
// still retained are candidates, and the bound applies after that filter. Inline
// and chunked blobs alike are gated by metadata and a bounded probe, so a sampled
// blob never costs memory in proportion to its size.
func (c *apiCheck) blobGates(ctx context.Context) error {
	floor, err := c.meta.HistoryFloor.Uint64()
	if err != nil {
		return err
	}
	if floor == math.MaxUint64 {
		return nil
	}
	sizeOf := `length(data)`
	if c.src.schema == streamSchemaVersion {
		sizeOf = `COALESCE(stream_size, length(data))`
	}
	rows, err := c.src.tx.QueryContext(ctx, `SELECT hash, rev, `+sizeOf+` FROM blobs WHERE rev > ? ORDER BY rev, hash LIMIT `+strconv.Itoa(apiBlobGates), paddedRevision(floor))
	if err != nil {
		return err
	}
	type gate struct {
		hash string
		rev  uint64
		size int64
	}
	var gates []gate
	for rows.Next() {
		raw, err := scanAny(rows, 3)
		if err != nil {
			_ = rows.Close()
			return err
		}
		hash, err := rawBytes(raw[0])
		if err != nil {
			_ = rows.Close()
			return err
		}
		rev, err := rawUint(raw[1])
		if err != nil {
			_ = rows.Close()
			return err
		}
		size, err := rawUint(raw[2])
		if err != nil || size > math.MaxInt64 {
			_ = rows.Close()
			return inconsistent("blob %q has no valid size", hash)
		}
		gates = append(gates, gate{string(hash), rev, int64(size)})
	}
	if err = rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	if err = rows.Close(); err != nil {
		return err
	}
	for _, g := range gates {
		before, err := c.readerAt(ctx, g.rev-1)
		if err != nil {
			return safeErr("open a reader before the blob revision", err)
		}
		beforeErr := gateAbsentBefore(ctx, before, g.hash, g.rev)
		_ = before.Close()
		if beforeErr != nil {
			return beforeErr
		}
		at, err := c.readerAt(ctx, g.rev)
		if err != nil {
			return safeErr("open a reader at the blob revision", err)
		}
		atErr := gateReadableAt(ctx, at, g.hash, g.rev, g.size)
		_ = at.Close()
		if atErr != nil {
			return atErr
		}
		c.out.BlobRevisionGates++
	}
	return nil
}

func (c *apiCheck) checkpoints(ctx context.Context) error {
	rows, err := c.src.tx.QueryContext(ctx, `SELECT key, generation, payload FROM checkpoints ORDER BY key`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		raw, err := scanAny(rows, 3)
		if err != nil {
			return err
		}
		key, err := rawBytes(raw[0])
		if err != nil {
			return err
		}
		generation, err := rawUint(raw[1])
		if err != nil {
			return err
		}
		var payload []byte
		if raw[2] != nil {
			if payload, err = rawBytes(raw[2]); err != nil {
				return err
			}
		}
		got, err := c.store.LoadCheckpoint(ctx, string(key))
		if err != nil {
			return safeErr("stock driver LoadCheckpoint", err)
		}
		if got.Generation != generation || !bytes.Equal(got.Payload, payload) {
			return mismatch("checkpoint %q differs through the stock driver", key)
		}
		c.out.Checkpoints++
	}
	return rows.Err()
}

// receipts reads every receipt state back through the stock driver: initially
// final, pending, finalized later with its post outcome, no-op and expired. It
// compares the full commit payload, the private attempt identity, the request
// hash and the changeset. A finalized or initially final receipt is also run
// through the stock idempotent FinalizeResponse, which proves its stored post
// outcome without changing anything; a pending one is never finalized. Rows in
// the last minute of the window are skipped, since the two clocks differ. When
// there are more than apiReceiptLimit rows, a fixed stride samples them and the
// receipt records the stride.
func (c *apiCheck) receipts(ctx context.Context) error {
	total, err := c.src.count(ctx, `SELECT COUNT(*) FROM replays`)
	if err != nil {
		return err
	}
	stride := (total + apiReceiptLimit - 1) / apiReceiptLimit
	if stride < 1 {
		stride = 1
	}
	c.out.ReceiptStride = stride
	rows, err := c.src.tx.QueryContext(ctx, `SELECT scope, created, rev, request_hash, response, changeset, finalized, post, pending FROM replays WHERE rowid % ? = 0 ORDER BY rowid`, stride)
	if err != nil {
		return err
	}
	defer rows.Close()
	window := int64(driver.IdempotencyWindow)
	now := c.now.UnixNano()
	margin := int64(time.Minute)
	for rows.Next() {
		raw, err := scanAny(rows, 9)
		if err != nil {
			return err
		}
		scope, err := rawBytes(raw[0])
		if err != nil {
			return err
		}
		created, ok := raw[1].(int64)
		if !ok {
			return inconsistent("receipt creation time is %T", raw[1])
		}
		rev, err := rawUint(raw[2])
		if err != nil {
			return err
		}
		hash, err := rawBytes(raw[3])
		if err != nil {
			return err
		}
		response, err := rawBytes(raw[4])
		if err != nil {
			return err
		}
		finalized, err := rawBool(raw[6])
		if err != nil {
			return err
		}
		pending, err := rawBool(raw[8])
		if err != nil {
			return err
		}
		var parts [4]string
		if err = json.Unmarshal(scope, &parts); err != nil {
			return inconsistent("receipt scope does not decode: %v", err)
		}
		// A creation time near the top of int64 would overflow the window sum.
		unexpiring := created > math.MaxInt64-window
		var expires int64
		if !unexpiring {
			expires = created + window
			if expires > now-margin && expires < now+margin {
				continue
			}
		}
		got, err := c.reader.IdempotencyByKey(ctx, parts[0], parts[1], parts[2], parts[3])
		if err != nil {
			return safeErr("stock driver IdempotencyByKey", err)
		}
		if !unexpiring && expires <= now {
			if got != nil {
				return mismatch("an expired receipt is still served through the stock driver")
			}
			c.out.ReceiptsExpired++
			continue
		}
		if got == nil {
			return mismatch("receipt %q is missing through the stock driver", scope)
		}
		var decoded receiptResponse
		if err = json.Unmarshal(response, &decoded); err != nil {
			return inconsistent("receipt response does not decode: %v", err)
		}
		wantCommit, err := json.Marshal(decoded.Commit)
		if err != nil {
			return err
		}
		gotCommit, err := json.Marshal(got.Commit)
		if err != nil {
			return err
		}
		if n, err := got.Commit.Revision.Uint64(); err != nil || n != rev || got.RequestHash != string(hash) || got.ResponsePending != pending ||
			got.AttemptID != decoded.AttemptID || !bytes.Equal(wantCommit, gotCommit) {
			return mismatch("receipt %q differs through the stock driver", scope)
		}
		var entry []byte
		if raw[5] != nil {
			if entry, err = rawBytes(raw[5]); err != nil {
				return err
			}
		}
		noop := true
		if len(entry) > 0 {
			var want model.Changeset
			if err = json.Unmarshal(entry, &want); err != nil {
				return inconsistent("receipt changeset does not decode: %v", err)
			}
			if want.Kind != "" {
				noop = false
				wantJSON, err := json.Marshal(want)
				if err != nil {
					return err
				}
				gotJSON, err := json.Marshal(got.Changeset)
				if err != nil {
					return err
				}
				if !bytes.Equal(wantJSON, gotJSON) {
					return mismatch("receipt %q changeset differs through the stock driver", scope)
				}
			}
		}
		if noop && got.Changeset.Kind != "" {
			return mismatch("no-op receipt %q carries a changeset through the stock driver", scope)
		}
		if pending {
			c.out.ReceiptsPending++
		} else {
			var warnings []model.Warning
			if finalized && raw[7] != nil {
				post, err := rawBytes(raw[7])
				if err != nil {
					return err
				}
				if err = json.Unmarshal(post, &warnings); err != nil {
					return inconsistent("receipt post outcome does not decode: %v", err)
				}
				c.out.ReceiptsFinalized++
			}
			// Idempotent: it succeeds only if the stored post outcome is exactly
			// these warnings, and it writes nothing.
			if err = c.store.FinalizeResponse(ctx, c.lease, parts[0], parts[1], parts[2], parts[3], got.Commit.Revision, warnings); err != nil {
				return mismatch("stock FinalizeResponse refuses a stored receipt outcome: %v", safeErr("finalize check", err))
			}
		}
		if noop {
			c.out.ReceiptsNoop++
		}
		c.out.Receipts++
	}
	return rows.Err()
}

// sessions looks every session up through the stock driver: the 32-byte digest,
// principal, microsecond expiry and revocation. It checks up to apiSessionLimit.
func (c *apiCheck) sessions(ctx context.Context) error {
	if !c.hasTable("core_sessions") {
		return nil
	}
	rows, err := c.src.tx.QueryContext(ctx, `SELECT id, token_digest, principal_kind, principal_id, expires_at, revoked FROM core_sessions ORDER BY id LIMIT `+strconv.Itoa(apiSessionLimit))
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		raw, err := scanAny(rows, 6)
		if err != nil {
			return err
		}
		id, err := rawBytes(raw[0])
		if err != nil {
			return err
		}
		digest, err := rawBytes(raw[1])
		if err != nil {
			return err
		}
		kind, err := rawBytes(raw[2])
		if err != nil {
			return err
		}
		principal, err := rawBytes(raw[3])
		if err != nil {
			return err
		}
		nanos, ok := raw[4].(int64)
		if !ok {
			return inconsistent("session expiry is %T", raw[4])
		}
		revoked, err := rawBool(raw[5])
		if err != nil {
			return err
		}
		got, err := c.store.LookupCoreSession(ctx, string(id))
		if err != nil {
			return safeErr("stock driver LookupCoreSession", err)
		}
		if len(got.TokenDigest) != 32 || !bytes.Equal(got.TokenDigest, digest) || got.Principal.Kind != string(kind) || got.Principal.ID != string(principal) ||
			got.ExpiresAt.UnixMicro() != nanos/1000 || got.Revoked != revoked {
			return mismatch("session %q differs through the stock driver", id)
		}
		c.out.CoreSessions++
	}
	return rows.Err()
}

// allocators proves the allocator state is usable: the stock reader must build
// its allocator snapshot (which validates every live row and the journal chain
// at head), and the stock inventory must hold exactly the live rows the source
// holds.
func (c *apiCheck) allocators(ctx context.Context) error {
	snapshotter, ok := c.reader.(driver.AllocatorSnapshotReader)
	if !ok {
		return mismatch("the stock reader does not expose an allocator snapshot")
	}
	if _, err := snapshotter.AllocatorSnapshot(ctx); err != nil {
		return mismatch("the stock allocator snapshot is not usable: %v", safeErr("allocator snapshot", err))
	}
	c.out.AllocatorSnapshot = true
	var live int64
	if c.hasTable("allocator_states") {
		var err error
		if live, err = c.src.count(ctx, `SELECT COUNT(*) FROM allocator_states WHERE prefix NOT LIKE 'allocator-snapshot/%'`); err != nil {
			return err
		}
	}
	if inventory, ok := c.reader.(driver.AllocatorInventoryReader); ok {
		held, err := inventory.AllocatorInventory(ctx)
		if err != nil {
			return mismatch("the stock allocator inventory is not usable: %v", safeErr("allocator inventory", err))
		}
		if int64(len(held.Projects)+len(held.Parents)) != live {
			return mismatch("the stock allocator inventory holds %d rows, the source %d", len(held.Projects)+len(held.Parents), live)
		}
	}
	for _, p := range planes() {
		if p.name == "allocator_states" {
			acc := newAccumulator(p.name)
			if err := c.src.stream(ctx, p, func(r row) error { acc.add(r); return nil }); err != nil {
				return err
			}
			c.out.AllocatorStateRows = acc.count
		}
	}
	return nil
}

// coverage compares the stock edge-property coverage reads of the target with the
// same stock reads of the source.
//
// The epoch is the newest one of this incarnation at or below head, the choice
// the stock reader makes. Stock SQLite records two intervals on it: through_revision,
// how far its installed definitions are current, and relation_through, how far its
// relation membership is. A commit advances the first even when a deleted bead, a
// changed endpoint admission or an already stale relation interval leaves the
// second behind, so "definitions current at head" and "relations current at head"
// are different, both valid, states, and a provider inventory that moved since the
// epoch was built makes either read refuse. The stock reader decides which of these
// holds, so both stock reads run on both stores: the source through the stock
// source-index code on its read-only snapshot (the code its own reader calls, with
// no write path), the target through the stock PostgreSQL reader. The two outcomes
// must be the same: both succeed with the same certificate, or both refuse.
// A read only one side refuses is a mismatch; a read both refuse is counted.
func (c *apiCheck) coverage(ctx context.Context) error {
	if !c.hasTable("edge_property_epochs") {
		return nil
	}
	head, err := c.meta.Head.Uint64()
	if err != nil {
		return err
	}
	var generation, ontology string
	err = c.src.tx.QueryRowContext(ctx, `SELECT generation, ontology_digest FROM edge_property_epochs WHERE incarnation=? AND generation<=? ORDER BY generation DESC LIMIT 1`,
		c.meta.Incarnation, paddedRevision(head)).Scan(&generation, &ontology)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	// The stock readers refuse with ErrUnsupported when no epoch certifies head and
	// with ErrCheckpointConflict when the provider inventory they observe is not the
	// one the epoch recorded; both are answers about the data, not failures.
	refusal := func(err error) bool { return refusalReason(err) != "" }
	// A source from before the scope-ready projection has none of its tables, and
	// the stock driver would create them empty when it opened the store. This pass
	// is read-only, so it reads the missing ready epoch as absent, which is the
	// answer that opened store gives. A family with only some of its tables is
	// refused when the source is inspected, so none present means all absent.
	sourceCtx := ctx
	if !c.hasTable("scope_ready_epochs") {
		sourceCtx = sourceindex.WithoutReadyProjection(ctx)
	}
	read := func(name string, requireRelations bool, fetch func(context.Context, string) (driver.EdgePropertyCertificate, error), counter *int) error {
		wanted, wantErr := sourceindex.SQLite.PropertyCoverage(sourceCtx, c.src.tx, c.meta, head, ontology, requireRelations)
		if wantErr != nil && !refusal(wantErr) {
			return fmt.Errorf("pgtransfer: the stock source %s read failed: %w", name, wantErr)
		}
		got, gotErr := fetch(ctx, ontology)
		if gotErr != nil && !refusal(gotErr) {
			return safeErr("edge-property "+name, gotErr)
		}
		switch {
		case wantErr != nil && gotErr != nil:
			// Both refuse. They must refuse for the same reason: an epoch that is
			// stale on one side and a provider inventory that moved on the other are
			// different facts that happen to give the same answer.
			if a, b := refusalReason(wantErr), refusalReason(gotErr); a != b {
				return mismatch("the stock %s read refuses the newest epoch (generation %s) for different reasons: the source because %s, the target because %s", name, generation, a, b)
			}
			c.out.PropertyRefused++
			return nil
		case wantErr != nil:
			return mismatch("the stock %s read accepts the newest epoch (generation %s) on the target, which the source refuses at head %d", name, generation, head)
		case gotErr != nil:
			return mismatch("the stock %s read refuses the newest epoch (generation %s) on the target, which the source accepts at head %d", name, generation, head)
		case !sameCertificate(wanted, got):
			return mismatch("the stock %s certificate of the target differs from the source's (generation %s)", name, got.Generation)
		}
		*counter++
		return nil
	}
	definitions, ok := c.reader.(driver.EdgePropertyDefinitionReader)
	if !ok {
		return mismatch("the stock reader does not expose edge-property definition coverage")
	}
	coverage, ok := c.reader.(driver.EdgePropertyIndexReader)
	if !ok {
		return mismatch("the stock reader does not expose edge-property coverage")
	}
	if err = read("definition", false, definitions.EdgePropertyDefinitions, &c.out.PropertyDefinitions); err != nil {
		return err
	}
	return read("relation coverage", true, coverage.EdgePropertyCoverage, &c.out.PropertyCoverage)
}

// refusalReason names why a stock edge-property read refused, or "" if the error
// is not a refusal: ErrUnsupported when no epoch certifies the revision, and
// ErrCheckpointConflict when the provider inventory observed is not the one the
// epoch recorded.
func refusalReason(err error) string {
	switch {
	case errors.Is(err, driver.ErrUnsupported):
		return "no epoch certifies head"
	case errors.Is(err, driver.ErrCheckpointConflict):
		return "the provider inventory moved"
	}
	return ""
}

// sameCertificate compares two coverage certificates field by field, including
// the provider generations and the observed inventory.
func sameCertificate(a, b driver.EdgePropertyCertificate) bool {
	return a.StoreID == b.StoreID && a.Incarnation == b.Incarnation && a.Revision.String() == b.Revision.String() && a.Generation.String() == b.Generation.String() &&
		a.OntologyDigest == b.OntologyDigest && a.DefinitionsDigest == b.DefinitionsDigest && a.PublicationDigest == b.PublicationDigest &&
		maps.Equal(a.ProviderGenerations, b.ProviderGenerations) && maps.Equal(a.ObservedInventory, b.ObservedInventory) && reflect.DeepEqual(a.Metadata, b.Metadata)
}

// stateSample decodes the newest key states a query selects.
func (c *apiCheck) stateSample(ctx context.Context, query string) ([]driver.LockState, error) {
	rows, err := c.src.tx.QueryContext(ctx, query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var states []driver.LockState
	for rows.Next() {
		raw, err := scanAny(rows, 1)
		if err != nil {
			return nil, err
		}
		data, err := rawBytes(raw[0])
		if err != nil {
			return nil, err
		}
		var state driver.LockState
		if err = json.Unmarshal(data, &state); err != nil {
			return nil, inconsistent("key state does not decode: %v", err)
		}
		states = append(states, state)
	}
	return states, rows.Err()
}

// states compares the stock driver's Observe with the newest SQLite state of
// the first keys in order and of keys that hold a derived row, so record,
// sentinel, read-fact and derived keys are all exercised.
func (c *apiCheck) states(ctx context.Context) error {
	const newest = ` AND k.rev=(SELECT MAX(h.rev) FROM key_history AS h WHERE h.key=k.key)`
	first, err := c.stateSample(ctx, `SELECT k.data FROM key_history AS k WHERE 1=1`+newest+` ORDER BY k.key LIMIT `+strconv.Itoa(apiStateLimit))
	if err != nil {
		return err
	}
	derived, err := c.stateSample(ctx, `SELECT k.data FROM key_history AS k WHERE instr(k.data, '"Derived":{') > 0`+newest+` ORDER BY k.key LIMIT `+strconv.Itoa(apiStateLimit))
	if err != nil {
		return err
	}
	byKey := map[string]driver.LockState{}
	for _, state := range append(first, derived...) {
		id, err := driver.EncodeLockKey(state.Key)
		if err != nil {
			return inconsistent("key state has an invalid key: %v", err)
		}
		byKey[id] = state
	}
	ids := make([]string, 0, len(byKey))
	for id := range byKey {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	if len(ids) == 0 {
		return nil
	}
	keys := make([]driver.LockKey, len(ids))
	for i, id := range ids {
		keys[i] = byKey[id].Key
	}
	got, err := c.reader.Observe(ctx, keys)
	if err != nil {
		return safeErr("stock driver Observe", err)
	}
	if len(got) != len(ids) {
		return mismatch("stock driver observed %d of %d key states", len(got), len(ids))
	}
	for i, id := range ids {
		want, g := byKey[id], got[i]
		if g.Present != want.Present || g.Revision.String() != want.Revision.String() {
			return mismatch("key state %q differs through the stock driver", id)
		}
		if want.Derived != nil && (g.Derived == nil || !bytes.Equal(g.Derived.Value, want.Derived.Value)) {
			return mismatch("derived row %q differs through the stock driver", id)
		}
	}
	c.out.KeyStates = len(got)
	return nil
}

// probes reads back a deterministic sample of historical versions: each probe
// reads its record at the version's own revision and expects that version's
// body, or absence for a tombstone. Only versions at or above the history floor
// are candidates, selected before the sample bound applies, and the decoded
// versions held at once stay under apiProbeBytes.
func (c *apiCheck) probes(ctx context.Context) error {
	floor, err := c.meta.HistoryFloor.Uint64()
	if err != nil {
		return err
	}
	total, err := c.src.count(ctx, `SELECT COUNT(*) FROM versions WHERE rev >= '`+paddedRevision(floor)+`'`)
	if err != nil {
		return err
	}
	limit := int64(c.limit)
	stride := total / limit
	if stride < 1 {
		stride = 1
	}
	rows, err := c.src.tx.QueryContext(ctx, `SELECT rev, data FROM versions WHERE rev >= ? AND rowid % ? = 0 ORDER BY rev LIMIT ?`, paddedRevision(floor), stride, limit)
	if err != nil {
		return err
	}
	type probe struct {
		rev     uint64
		version driver.Version
	}
	var probes []probe
	held := 0
	for rows.Next() {
		raw, err := scanAny(rows, 2)
		if err != nil {
			_ = rows.Close()
			return err
		}
		rev, err := rawUint(raw[0])
		if err != nil {
			_ = rows.Close()
			return err
		}
		data, err := rawBytes(raw[1])
		if err != nil {
			_ = rows.Close()
			return err
		}
		if held+len(data) > apiProbeBytes && len(probes) > 0 {
			c.out.ProbesCapped = true
			break
		}
		var version driver.Version
		if err = json.Unmarshal(data, &version); err != nil {
			_ = rows.Close()
			return inconsistent("version does not decode: %v", err)
		}
		held += len(data)
		probes = append(probes, probe{rev, version})
	}
	if err = rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	if err = rows.Close(); err != nil {
		return err
	}
	var reader driver.Reader
	var readerRev uint64
	defer func() {
		if reader != nil {
			_ = reader.Close()
		}
	}()
	for _, p := range probes {
		if reader == nil || readerRev != p.rev {
			if reader != nil {
				_ = reader.Close()
				reader = nil
			}
			if reader, err = c.readerAt(ctx, p.rev); err != nil {
				return safeErr(fmt.Sprintf("open a stock reader at revision %d", p.rev), err)
			}
			readerRev = p.rev
		}
		got, err := reader.Get(ctx, []driver.Ref{p.version.Ref})
		if err != nil {
			return safeErr("stock driver historical Get", err)
		}
		if p.version.Deleted {
			if len(got) != 0 {
				return mismatch("record %q is readable at its deletion revision %d", p.version.Ref.ID, p.rev)
			}
		} else {
			want, err := versionBody(p.version)
			if err != nil {
				return inconsistent("version body: %v", err)
			}
			if len(got) != 1 || !sameBody(got[0].Body, want) || got[0].Revision.String() != strconv.FormatUint(p.rev, 10) {
				return mismatch("record %q differs at revision %d through the stock driver", p.version.Ref.ID, p.rev)
			}
		}
		c.out.HistoricalProbes++
	}
	return nil
}
