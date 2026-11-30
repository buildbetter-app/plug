package pgtransfer

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/buildbetter-app/plugs/internal/storage/postgres"
)

const (
	apiBatch      = 200
	apiPageSize   = 100
	apiStateLimit = 500
	apiTombstones = 1000
	apiBlobGates  = 16
)

// apiCheck reads the target back through the stock PostgreSQL driver and
// compares the result with rows decoded straight from SQLite. These decodes do
// not share the plane converters, so a conversion error cannot make both sides
// agree.
type apiCheck struct {
	src    *source
	store  *postgres.Store
	reader driver.Reader
	meta   driver.Meta
	now    time.Time
	limit  int
	out    APIReceipt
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

// verifyAPI reopens the target cold with the stock driver and reads it back.
func verifyAPI(ctx context.Context, src *source, opts Options) (*APIReceipt, error) {
	store, err := postgres.Open(ctx, driver.Config{DSN: opts.PostgresDSN})
	if err != nil {
		return nil, fmt.Errorf("pgtransfer: the stock driver cannot reopen the target %s: %w", RedactDSN(opts.PostgresDSN), err)
	}
	defer store.Close()
	c := &apiCheck{src: src, store: store, now: opts.now(), limit: opts.probeLimit()}
	if c.meta, err = store.Meta(ctx); err != nil {
		return &c.out, err
	}
	if string(c.meta.StoreID) != src.receipt.StoreID || c.meta.Incarnation != src.receipt.Incarnation ||
		c.meta.Head.String() != src.receipt.Head || c.meta.HistoryFloor.String() != src.receipt.HistoryFloor {
		return &c.out, mismatch("stock driver identity %s/%s head %s floor %s differs from the source", c.meta.StoreID, c.meta.Incarnation, c.meta.Head, c.meta.HistoryFloor)
	}
	lease, err := store.Lease(ctx, "pg-transfer-verify", 30*time.Second)
	if err != nil {
		return &c.out, fmt.Errorf("pgtransfer: a cold stock driver cannot acquire a lease: %w", err)
	}
	defer func() {
		release, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = lease.Release(release)
	}()
	c.out.LeaseEpoch = lease.Epoch()
	if c.out.LeaseEpoch <= src.leaseEpoch {
		return &c.out, mismatch("lease epoch %d did not advance past the source epoch %d", c.out.LeaseEpoch, src.leaseEpoch)
	}
	if c.reader, err = store.Read(ctx, driver.View{Incarnation: c.meta.Incarnation}); err != nil {
		return &c.out, err
	}
	defer c.reader.Close()
	for _, step := range []func(context.Context) error{
		c.records, c.tombstones, c.changesets, c.blobs, c.blobGates, c.checkpoints, c.receipts, c.states, c.probes,
	} {
		if err = step(ctx); err != nil {
			return &c.out, err
		}
	}
	for _, p := range planes() {
		if p.name == "allocator_states" {
			acc := newAccumulator(p.name)
			if err = src.stream(ctx, p, func(r row) error { acc.add(r); return nil }); err != nil {
				return &c.out, err
			}
			c.out.AllocatorStateRows = acc.count
		}
	}
	return &c.out, nil
}

func sameBody(a, b []byte) bool { return bytes.Equal(a, b) }

// records compares every live record with the stock driver's current read.
func (c *apiCheck) records(ctx context.Context) error {
	rows, err := c.src.tx.QueryContext(ctx, `SELECT key, data FROM records ORDER BY key`)
	if err != nil {
		return err
	}
	defer rows.Close()
	want := map[string]driver.Record{}
	var refs []driver.Ref
	flush := func() error {
		if len(refs) == 0 {
			return nil
		}
		got, err := c.reader.Get(ctx, refs)
		if err != nil {
			return fmt.Errorf("pgtransfer: stock driver Get: %w", err)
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
		want, refs = map[string]driver.Record{}, refs[:0]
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
		want[id] = record
		refs = append(refs, record.Ref)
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

// tombstones proves deleted records stay absent from the current read.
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
			return fmt.Errorf("pgtransfer: stock driver Get: %w", err)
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
	rows, err := c.src.tx.QueryContext(ctx, `SELECT rev, data FROM changesets WHERE rev > ? ORDER BY rev`, fmt.Sprintf("%020d", floor))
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
				return nil, fmt.Errorf("pgtransfer: stock driver Changesets: %w", err)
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

// blobs compares every blob's bytes through the stock driver at head.
func (c *apiCheck) blobs(ctx context.Context) error {
	rows, err := c.src.tx.QueryContext(ctx, `SELECT hash, data FROM blobs ORDER BY hash`)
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
			return fmt.Errorf("pgtransfer: stock driver Blob %s: %w", hash, err)
		}
		if !bytes.Equal(got, data) {
			return mismatch("blob %s differs through the stock driver", hash)
		}
		c.out.Blobs++
	}
	return rows.Err()
}

// blobGates proves a blob keeps its original publication revision: absent in a
// snapshot just before it, present at it.
func (c *apiCheck) blobGates(ctx context.Context) error {
	floor, err := c.meta.HistoryFloor.Uint64()
	if err != nil {
		return err
	}
	rows, err := c.src.tx.QueryContext(ctx, `SELECT hash, rev FROM blobs ORDER BY rev, hash LIMIT `+strconv.Itoa(apiBlobGates))
	if err != nil {
		return err
	}
	type gate struct {
		hash string
		rev  uint64
	}
	var gates []gate
	for rows.Next() {
		raw, err := scanAny(rows, 2)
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
		gates = append(gates, gate{string(hash), rev})
	}
	if err = rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	if err = rows.Close(); err != nil {
		return err
	}
	for _, g := range gates {
		if g.rev < 1 || g.rev-1 < floor {
			continue
		}
		before, err := c.readerAt(ctx, g.rev-1)
		if err != nil {
			return err
		}
		_, blobErr := before.Blob(ctx, driver.Hash(g.hash))
		_ = before.Close()
		if !errors.Is(blobErr, driver.ErrNotFound) {
			return mismatch("blob %s is visible before its publication revision %d (%v)", g.hash, g.rev, blobErr)
		}
		at, err := c.readerAt(ctx, g.rev)
		if err != nil {
			return err
		}
		_, blobErr = at.Blob(ctx, driver.Hash(g.hash))
		_ = at.Close()
		if blobErr != nil {
			return mismatch("blob %s is not readable at its publication revision %d: %v", g.hash, g.rev, blobErr)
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
			return fmt.Errorf("pgtransfer: stock driver LoadCheckpoint: %w", err)
		}
		if got.Generation != generation || !bytes.Equal(got.Payload, payload) {
			return mismatch("checkpoint %q differs through the stock driver", key)
		}
		c.out.Checkpoints++
	}
	return rows.Err()
}

// receipts compares every receipt still inside its idempotency window. Rows in
// the last minute of the window are skipped, since the two clocks differ.
func (c *apiCheck) receipts(ctx context.Context) error {
	cutoff := c.now.Add(-driver.IdempotencyWindow + time.Minute).UnixNano()
	rows, err := c.src.tx.QueryContext(ctx, `SELECT scope, rev, request_hash, changeset, pending FROM replays WHERE created > ? ORDER BY scope`, cutoff)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		raw, err := scanAny(rows, 5)
		if err != nil {
			return err
		}
		scope, err := rawBytes(raw[0])
		if err != nil {
			return err
		}
		rev, err := rawUint(raw[1])
		if err != nil {
			return err
		}
		hash, err := rawBytes(raw[2])
		if err != nil {
			return err
		}
		pending, err := rawBool(raw[4])
		if err != nil {
			return err
		}
		var parts [4]string
		if err = json.Unmarshal(scope, &parts); err != nil {
			return inconsistent("receipt scope does not decode: %v", err)
		}
		got, err := c.reader.IdempotencyByKey(ctx, parts[0], parts[1], parts[2], parts[3])
		if err != nil {
			return fmt.Errorf("pgtransfer: stock driver IdempotencyByKey: %w", err)
		}
		if got == nil {
			return mismatch("receipt %q is missing through the stock driver", scope)
		}
		if n, err := got.Commit.Revision.Uint64(); err != nil || n != rev || got.RequestHash != string(hash) || got.ResponsePending != pending {
			return mismatch("receipt %q differs through the stock driver", scope)
		}
		if raw[3] != nil {
			entry, err := rawBytes(raw[3])
			if err != nil {
				return err
			}
			if len(entry) > 0 {
				var want model.Changeset
				if err = json.Unmarshal(entry, &want); err != nil {
					return inconsistent("receipt changeset does not decode: %v", err)
				}
				if want.Kind != "" && got.Changeset.Revision.String() != want.Revision.String() {
					return mismatch("receipt %q changeset differs through the stock driver", scope)
				}
			}
		}
		c.out.Receipts++
	}
	return rows.Err()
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
		return fmt.Errorf("pgtransfer: stock driver Observe: %w", err)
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
// body, or absence for a tombstone.
func (c *apiCheck) probes(ctx context.Context) error {
	floor, err := c.meta.HistoryFloor.Uint64()
	if err != nil {
		return err
	}
	total, err := c.src.count(ctx, `SELECT COUNT(*) FROM versions`)
	if err != nil {
		return err
	}
	limit := int64(c.limit)
	stride := total / limit
	if stride < 1 {
		stride = 1
	}
	rows, err := c.src.tx.QueryContext(ctx, `SELECT rev, data FROM versions WHERE rowid % ? = 0 ORDER BY rev LIMIT ?`, stride, limit)
	if err != nil {
		return err
	}
	type probe struct {
		rev     uint64
		version driver.Version
	}
	var probes []probe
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
		var version driver.Version
		if err = json.Unmarshal(data, &version); err != nil {
			_ = rows.Close()
			return inconsistent("version does not decode: %v", err)
		}
		if rev >= floor {
			probes = append(probes, probe{rev, version})
		}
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
				return fmt.Errorf("pgtransfer: stock driver cannot read at revision %d: %w", p.rev, err)
			}
			readerRev = p.rev
		}
		got, err := reader.Get(ctx, []driver.Ref{p.version.Ref})
		if err != nil {
			return fmt.Errorf("pgtransfer: stock driver historical Get: %w", err)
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
