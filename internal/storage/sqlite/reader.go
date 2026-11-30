package sqlite

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

type reader struct {
	allocatorImage *driver.AllocatorSnapshot
	mu             sync.Mutex
	store          *Store
	tx             *sql.Tx
	meta           driver.Meta
	at             uint64
	closed         bool
	owner          *transaction
	legacyBlobs    map[*legacyBlob]struct{}
}

func (s *Store) Read(ctx context.Context, v driver.View) (driver.Reader, error) {
	if err := s.check(ctx); err != nil {
		return nil, err
	}
	if err := branchZero(v.Branch); err != nil {
		return nil, err
	}
	r := &reader{store: s}
	if err := r.pin(ctx, v); err != nil {
		return nil, err
	}
	if err := s.track(r); err != nil {
		_ = r.tx.Rollback()
		return nil, err
	}
	return r, nil
}
func (r *reader) pin(ctx context.Context, v driver.View) error {
	tx, err := r.store.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return err
	}
	m, err := readMeta(ctx, tx) // First SELECT pins the SQLite WAL snapshot.
	if err != nil {
		_ = tx.Rollback()
		return err
	}
	if v.Incarnation != m.Incarnation {
		_ = tx.Rollback()
		return driver.ErrIncarnationChanged{From: v.Incarnation, To: m.Incarnation}
	}
	head, _ := m.Head.Uint64()
	at := head
	requested := m.Head
	if v.At != nil {
		requested = *v.At
		at, err = requested.Uint64()
	}
	if err == nil {
		floor, _ := m.HistoryFloor.Uint64()
		if at < floor {
			err = driver.ErrTruncated{Floor: m.HistoryFloor}
		}
		if at > head {
			err = driver.ErrFutureRevision{Requested: requested, Head: m.Head}
		}
	}
	if err != nil {
		_ = tx.Rollback()
		return err
	}
	if r.tx != nil {
		_ = r.closeLegacyBlobs()
		_ = r.tx.Rollback()
	}
	r.tx = tx
	r.meta = m
	r.at = at
	return nil
}
func (r *reader) Snapshot() driver.View {
	r.mu.Lock()
	defer r.mu.Unlock()
	at := model.Natural64(r.at)
	return driver.View{At: &at, Incarnation: r.meta.Incarnation, Branch: model.Natural64(0)}
}
func (r *reader) check(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if r.owner != nil {
		if err := r.store.fence(ctx, r.store.db, r.owner.lease); err != nil {
			return err
		}
	}
	if r.closed {
		return driver.ErrTxClosed
	}
	return r.store.check(ctx)
}
func (r *reader) Close() error {
	if r.owner != nil {
		return r.owner.Rollback(context.Background())
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return nil
	}
	r.closed = true
	err := errors.Join(r.closeLegacyBlobs(), r.tx.Rollback())
	r.tx = nil
	r.store.untrack(r)
	if errors.Is(err, sql.ErrTxDone) {
		return nil
	}
	return err
}
func copyRecord(v driver.Record) driver.Record { v.Body = bytes.Clone(v.Body); return v }
func copyKey(k driver.LockKey) driver.LockKey {
	if k.Ref != nil {
		v := *k.Ref
		k.Ref = &v
	}
	if k.Derived != nil {
		v := *k.Derived
		k.Derived = &v
	}
	return k
}
func (r *reader) Get(ctx context.Context, refs []driver.Ref) ([]driver.Record, error) {
	driver.ReportReadWork(ctx, driver.ReadGetCalls, 1)
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.check(ctx); err != nil {
		return nil, err
	}
	result := make([]driver.Record, 0, len(refs))
	for _, ref := range refs {
		id, err := recordKey(ref)
		if err != nil {
			return nil, err
		}
		record, found, err := r.recordAt(ctx, id)
		if err != nil {
			return nil, err
		}
		if found {
			result = append(result, record)
		}
	}
	return result, nil
}
func (r *reader) recordAt(ctx context.Context, id string) (driver.Record, bool, error) {
	if r.owner != nil {
		if v, ok := r.owner.records[id]; ok {
			if v == nil {
				return driver.Record{}, false, nil
			}
			driver.ReportReadPayload(ctx, v.Body)
			return copyRecord(*v), true, nil
		}
	}
	var data []byte
	if r.at == mustUint(r.meta.Head) {
		err := r.tx.QueryRowContext(ctx, `SELECT data FROM records WHERE key=?`, id).Scan(&data)
		if errors.Is(err, sql.ErrNoRows) {
			return driver.Record{}, false, nil
		}
		var record driver.Record
		if err == nil {
			err = json.Unmarshal(data, &record)
		}
		if err == nil {
			driver.ReportReadPayload(ctx, record.Body)
		}
		return record, err == nil, err
	}
	// Locate the last version and preceding base, then replay at most 31
	// forward patches. Tombstones reset the body before a recreation patch.
	var lastRev string
	var lastData []byte
	err := r.tx.QueryRowContext(ctx, `SELECT rev,data FROM versions WHERE key=? AND rev<=? ORDER BY rev DESC LIMIT 1`, id, revKey(r.at)).Scan(&lastRev, &lastData)
	if errors.Is(err, sql.ErrNoRows) {
		return driver.Record{}, false, nil
	}
	if err != nil {
		return driver.Record{}, false, err
	}
	var last driver.Version
	if err = json.Unmarshal(lastData, &last); err != nil {
		return driver.Record{}, false, err
	}
	if last.Deleted {
		return driver.Record{}, false, nil
	}
	var first string
	err = r.tx.QueryRowContext(ctx, `SELECT rev FROM versions WHERE key=? AND rev<=? AND base=1 ORDER BY rev DESC LIMIT 1`, id, lastRev).Scan(&first)
	if err != nil {
		return driver.Record{}, false, err
	}
	rows, err := r.tx.QueryContext(ctx, `SELECT data FROM versions WHERE key=? AND rev>=? AND rev<=? ORDER BY rev`, id, first, lastRev)
	if err != nil {
		return driver.Record{}, false, err
	}
	defer rows.Close()
	var body []byte
	for rows.Next() {
		var data []byte
		var v driver.Version
		if err = rows.Scan(&data); err != nil {
			return driver.Record{}, false, err
		}
		if err = json.Unmarshal(data, &v); err != nil {
			return driver.Record{}, false, err
		}
		if v.Deleted {
			body = nil
			continue
		}
		if v.Base {
			body = bytes.Clone(v.Body)
			continue
		}
		var patches []struct {
			Op, Path string
			Value    json.RawMessage
		}
		if err = json.Unmarshal(v.Patch, &patches); err != nil {
			return driver.Record{}, false, err
		}
		if len(patches) != 1 || patches[0].Op != "replace" || patches[0].Path != "" {
			return driver.Record{}, false, fmt.Errorf("sqlite: invalid forward patch")
		}
		body = bytes.Clone(patches[0].Value)
	}
	if err = rows.Err(); err != nil {
		return driver.Record{}, false, err
	}
	var kind string
	if err = r.tx.QueryRowContext(ctx, `SELECT kind FROM objects WHERE key=?`, id).Scan(&kind); err != nil {
		return driver.Record{}, false, err
	}
	driver.ReportReadPayload(ctx, body)
	return driver.Record{Ref: last.Ref, Kind: kind, Revision: last.Revision, Body: body}, true, nil
}
func mustUint(v model.Natural) uint64 { n, _ := v.Uint64(); return n }
func (r *reader) Observe(ctx context.Context, keys []driver.LockKey) ([]driver.LockState, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.check(ctx); err != nil {
		return nil, err
	}
	if err := driver.ValidateLockKeys(keys); err != nil {
		return nil, err
	}
	result := make([]driver.LockState, 0, len(keys))
	for _, key := range keys {
		if key.Kind == driver.LockRecord {
			if _, err := recordKey(*key.Ref); err != nil {
				return nil, err
			}
		}
		state, err := r.observe(ctx, key)
		if err != nil {
			return nil, err
		}
		result = append(result, state)
	}
	return result, nil
}
func (r *reader) observe(ctx context.Context, key driver.LockKey) (driver.LockState, error) {
	state := driver.LockState{Key: copyKey(key), Revision: model.Natural64(0)}
	var data []byte
	err := r.tx.QueryRowContext(ctx, `SELECT data FROM key_history WHERE key=? AND rev<=? ORDER BY rev DESC LIMIT 1`, keyID(key), revKey(r.at)).Scan(&data)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return state, err
	}
	if err == nil {
		if err = json.Unmarshal(data, &state); err != nil {
			return state, err
		}
	}
	if key.Kind == driver.LockRecord {
		v, found, err := r.recordAt(ctx, keyID(key))
		if err != nil {
			return state, err
		}
		state.Present = found
		if found {
			state.Record = &v
		}
	}
	if r.owner != nil {
		if v, ok := r.owner.derived[keyID(key)]; ok {
			state.Present = v.Present
			state.Derived = nil
			if v.Derived != nil {
				value := *v.Derived
				value.Value = bytes.Clone(value.Value)
				state.Derived = &value
			}
		}
	}
	return state, nil
}
func pageLimit(n int) (int, error) {
	if n < 0 || n > 10000 {
		return 0, fmt.Errorf("sqlite: limit must be in [0,10000]")
	}
	if n == 0 {
		n = 100
	}
	return n, nil
}
func (r *reader) cursor(c *driver.Cursor, method, digest string) (uint64, error) {
	if c == nil {
		return 0, nil
	}
	if c.Incarnation != r.meta.Incarnation {
		return 0, driver.ErrIncarnationChanged{From: c.Incarnation, To: r.meta.Incarnation}
	}
	if c.Method != method || c.FilterDigest != digest || c.PrincipalDigest != "" || c.OntologyRevision.Validate() != nil || !c.OntologyRevision.IsZero() {
		return 0, fmt.Errorf("sqlite: cursor binding mismatch")
	}
	revision, err := c.Revision.Uint64()
	if err != nil {
		return 0, err
	}
	if revision != r.at {
		return 0, fmt.Errorf("sqlite: cursor snapshot mismatch")
	}
	return c.Index.Uint64()
}

// queryCursor validates the stateless query cursor and returns its opaque
// last-key marker. Index is retained as a result marker for native restore;
// it never positions a query. A nonzero legacy offset with no After marker is
// refused rather than translated through OFFSET.
func (r *reader) queryCursor(ctx context.Context, c *driver.Cursor, digest string, filter map[string]any, kind any, hasKind, currentHead, rankByKind bool) (string, uint64, error) {
	if c == nil {
		return "", 0, nil
	}
	if c.Incarnation != r.meta.Incarnation {
		return "", 0, driver.ErrIncarnationChanged{From: c.Incarnation, To: r.meta.Incarnation}
	}
	if c.Method != "query" || c.PrincipalDigest != "" || c.OntologyRevision.Validate() != nil || !c.OntologyRevision.IsZero() {
		return "", 0, fmt.Errorf("sqlite: cursor binding mismatch")
	}
	revision, err := c.Revision.Uint64()
	if err != nil {
		return "", 0, err
	}
	if revision != r.at {
		return "", 0, fmt.Errorf("sqlite: cursor snapshot mismatch")
	}
	if c.FilterDigest != digest {
		return "", 0, fmt.Errorf("sqlite: cursor binding mismatch")
	}
	if err := c.Index.Validate(); err != nil {
		return "", 0, err
	}
	// Staged and non-keyset current-head readers retain the predecessor's
	// ordinal cursor. Historical cursors are handled separately.
	if !currentHead {
		index, err := r.cursor(c, "query", digest)
		return "", index, err
	}
	if c.After == "" {
		if !c.Index.IsZero() {
			return "", 0, fmt.Errorf("sqlite: cursor binding mismatch")
		}
		return "", 0, nil
	}
	var rank, kindRank int64
	var data []byte
	existsArgs := []any{c.After}
	existsWhere := "o.key=?"
	from := "objects AS o"
	if currentHead {
		from += " JOIN records AS r ON r.key=o.key"
	}
	if hasKind {
		existsWhere += " AND o.kind=?"
		existsArgs = append(existsArgs, kind)
	}
	selectColumns := "o.query_order,o.query_kind_order"
	if currentHead {
		selectColumns += ",r.data"
	}
	row := r.tx.QueryRowContext(ctx, `SELECT `+selectColumns+` FROM `+from+` WHERE `+existsWhere, existsArgs...)
	var scanErr error
	if currentHead {
		scanErr = row.Scan(&rank, &kindRank, &data)
	} else {
		scanErr = row.Scan(&rank, &kindRank)
	}
	if scanErr != nil {
		if errors.Is(scanErr, sql.ErrNoRows) && r.owner != nil {
			if staged, ok := r.owner.records[c.After]; ok && staged != nil && (!hasKind || staged.Kind == kind) {
				if ok, matchErr := matches(*staged, filter); matchErr != nil || !ok {
					if matchErr != nil {
						return "", 0, matchErr
					}
					return "", 0, fmt.Errorf("sqlite: cursor binding mismatch")
				}
				index, indexErr := c.Index.Uint64()
				if indexErr != nil || index == 0 {
					return "", 0, fmt.Errorf("sqlite: cursor binding mismatch")
				}
				return c.After, index, nil
			}
		}
		if errors.Is(scanErr, sql.ErrNoRows) {
			return "", 0, fmt.Errorf("sqlite: cursor binding mismatch")
		}
		return "", 0, scanErr
	}
	if currentHead {
		var record driver.Record
		if err := json.Unmarshal(data, &record); err != nil {
			return "", 0, err
		}
		// Cursor validation materializes the anchor row inside the pinned
		// snapshot; account for that actual work just like page rows.
		driver.ReportReadWork(ctx, driver.ReadSelectorKeys, 1)
		driver.ReportReadPayload(ctx, record.Body)
		if ok, err := matches(record, filter); err != nil || !ok {
			if err != nil {
				return "", 0, err
			}
			return "", 0, fmt.Errorf("sqlite: cursor binding mismatch")
		}
	}
	if currentHead {
		wantRank := uint64(rank)
		if rankByKind {
			wantRank = uint64(kindRank)
		}
		index, err := c.Index.Uint64()
		if err != nil || index == 0 || rank <= 0 || rankByKind && kindRank <= 0 || index != wantRank {
			return "", 0, fmt.Errorf("sqlite: cursor binding mismatch")
		}
		return c.After, index, nil
	}
	index, err := c.Index.Uint64()
	if err != nil || index == 0 {
		return "", 0, fmt.Errorf("sqlite: cursor binding mismatch")
	}
	return c.After, index, nil
}
func (r *reader) nextCursor(method, digest string, index uint64) *driver.Cursor {
	return &driver.Cursor{Method: method, FilterDigest: digest, Incarnation: r.meta.Incarnation, Revision: model.Natural64(r.at), Index: model.Natural64(index)}
}
func (r *reader) nextQueryCursor(digest string, index uint64, after string) *driver.Cursor {
	cursor := r.nextCursor("query", digest, index)
	cursor.After = after
	return cursor
}
func (r *reader) Query(ctx context.Context, q driver.Query) (driver.Page[driver.Record], error) {
	driver.ReportReadWork(ctx, driver.ReadQueryCalls, 1)
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.check(ctx); err != nil {
		return driver.Page[driver.Record]{}, err
	}
	if q.AsOf != nil {
		at, err := q.AsOf.Uint64()
		if err != nil {
			return driver.Page[driver.Record]{}, err
		}
		if at != r.at {
			return driver.Page[driver.Record]{}, fmt.Errorf("sqlite: query as-of differs from reader")
		}
	}
	for field, want := range q.Filter {
		switch field {
		case "kind", "id", "key", "type", "project", "status":
		default:
			return driver.Page[driver.Record]{}, fmt.Errorf("%w: sqlite filter %s", driver.ErrUnsupported, field)
		}
		if _, ok := want.(string); !ok {
			return driver.Page[driver.Record]{}, fmt.Errorf("sqlite: equality filters require strings")
		}
	}
	encoded, err := json.Marshal(q.Filter)
	if err != nil {
		return driver.Page[driver.Record]{}, err
	}
	hash := sha256.Sum256(encoded)
	digest := hex.EncodeToString(hash[:])
	limit, err := pageLimit(q.Limit)
	if err != nil {
		return driver.Page[driver.Record]{}, err
	}
	// Current records already contain complete post-images. Nil and kind-only
	// current-head queries can therefore select and decode a bounded keyset page
	// directly. Staged overlays and other current-head filters retain
	// the reference reconstruction below so their existing semantics remain
	// unchanged.
	kind, hasKind := q.Filter["kind"]
	// The bounded keyset path is intentionally limited to the nil and kind
	// filters. Other current-head filters retain the predecessor's exact
	// materialization semantics until their own indexed projections land.
	currentHead := r.owner == nil && r.at == mustUint(r.meta.Head) && (len(q.Filter) == 0 || len(q.Filter) == 1 && hasKind)
	kindRank := currentHead && len(q.Filter) == 1 && hasKind
	if currentHead {
		after, _, err := r.queryCursor(ctx, q.Cursor, digest, q.Filter, kind, hasKind, true, kindRank)
		if err != nil {
			return driver.Page[driver.Record]{}, err
		}
		return r.queryHead(ctx, q.Filter, kind, hasKind, kindRank, digest, after, limit)
	}
	if r.owner == nil && r.at < mustUint(r.meta.Head) {
		after, index, err := r.historicalQueryCursor(ctx, q.Cursor, digest, q.Filter)
		if err != nil {
			return driver.Page[driver.Record]{}, err
		}
		return r.queryHistorical(ctx, q.Filter, digest, after, index, limit)
	}
	_, start, err := r.queryCursor(ctx, q.Cursor, digest, q.Filter, kind, hasKind, false, false)
	if err != nil {
		return driver.Page[driver.Record]{}, err
	}
	items := make([]driver.Record, 0, limit+1)
	appendCandidate := func(id string) error {
		record, found, err := r.recordAt(ctx, id)
		if err != nil || !found {
			return err
		}
		match, err := matches(record, q.Filter)
		if err != nil {
			return err
		}
		if match {
			items = append(items, record)
		}
		return nil
	}
	if r.owner != nil {
		ids := make(map[string]bool)
		rows, queryErr := r.tx.QueryContext(ctx, `SELECT key FROM objects ORDER BY key`)
		if queryErr != nil {
			return driver.Page[driver.Record]{}, queryErr
		}
		for rows.Next() {
			var id string
			if queryErr = rows.Scan(&id); queryErr != nil {
				break
			}
			driver.ReportReadWork(ctx, driver.ReadSelectorKeys, 1)
			ids[id] = true
		}
		if queryErr == nil {
			queryErr = rows.Err()
		}
		_ = rows.Close()
		if queryErr != nil {
			return driver.Page[driver.Record]{}, queryErr
		}
		for id := range r.owner.records {
			ids[id] = true
		}
		ordered := make([]string, 0, len(ids))
		for id := range ids {
			ordered = append(ordered, id)
		}
		sort.Strings(ordered)
		for _, id := range ordered {
			if err := appendCandidate(id); err != nil {
				return driver.Page[driver.Record]{}, err
			}
		}
	} else {
		rows, queryErr := r.tx.QueryContext(ctx, `SELECT key FROM objects ORDER BY key`)
		if queryErr != nil {
			return driver.Page[driver.Record]{}, queryErr
		}
		for rows.Next() {
			var id string
			if queryErr = rows.Scan(&id); queryErr != nil {
				break
			}
			driver.ReportReadWork(ctx, driver.ReadSelectorKeys, 1)
			if queryErr = appendCandidate(id); queryErr != nil {
				break
			}
		}
		if queryErr == nil {
			queryErr = rows.Err()
		}
		_ = rows.Close()
		if queryErr != nil {
			return driver.Page[driver.Record]{}, queryErr
		}
	}
	if start > uint64(len(items)) {
		return driver.Page[driver.Record]{}, fmt.Errorf("sqlite: cursor index exceeds page")
	}
	end := min(start+uint64(limit), uint64(len(items)))
	page := driver.Page[driver.Record]{Items: items[start:end], AsOf: model.Natural64(r.at)}
	if end < uint64(len(items)) {
		page.NextCursor = r.nextCursor("query", digest, end)
	}
	driver.ReportReadWork(ctx, driver.ReadQueryReturned, int64(len(page.Items)))
	return page, nil
}

// VisitNativeHeadRecords keeps a single admitted row in transit. SQLite can
// obtain length(BLOB) from the record header with no overflow-page reads.
func (r *reader) VisitNativeHeadRecords(ctx context.Context, maxBytes int, visit func(driver.Record) error) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.check(ctx); err != nil {
		return err
	}
	if r.owner != nil || r.at != mustUint(r.meta.Head) {
		return fmt.Errorf("%w: native head scan requires the pinned current image", driver.ErrUnsupported)
	}
	rows, err := r.tx.QueryContext(ctx, `SELECT length(r.data), CASE WHEN length(r.data)<=? THEN r.data END
		FROM objects AS o JOIN records AS r ON o.key=r.key ORDER BY o.key`, maxBytes)
	if err != nil {
		return err
	}
	defer rows.Close()
	for index := uint64(0); rows.Next(); index++ {
		var raw []byte
		var size uint64
		if err := rows.Scan(&size, &raw); err != nil {
			return err
		}
		if size > uint64(maxBytes) {
			return reverseMetadataLimit("storage_row_bytes", size, uint64(maxBytes), "records/native.ndjson", "$", index)
		}
		var record driver.Record
		if err := json.Unmarshal(raw, &record); err != nil {
			return err
		}
		if err := visit(record); err != nil {
			return err
		}
	}
	return rows.Err()
}

func (r *reader) GetNativeHeadRecords(ctx context.Context, refs []driver.Ref) ([]driver.Record, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.check(ctx); err != nil {
		return nil, err
	}
	if r.owner != nil || r.at != mustUint(r.meta.Head) {
		return nil, fmt.Errorf("%w: native head lookup requires the pinned current image", driver.ErrUnsupported)
	}
	var records []driver.Record
	total := 0
	bodyLimit, totalLimit := reverseMetadataBounds(ctx)
	storageLimit := bodyLimit*4/3 + (1 << 20)
	for index, ref := range refs {
		key, err := recordKey(ref)
		if err != nil {
			return nil, err
		}
		var raw []byte
		var size uint64
		err = r.tx.QueryRowContext(ctx,
			`SELECT length(data), CASE WHEN length(data)<=? THEN data END FROM records WHERE key=?`,
			storageLimit, key).Scan(&size, &raw)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if size > uint64(storageLimit) {
			return nil, reverseMetadataLimit("storage_row_bytes", size, uint64(storageLimit), "records/native.ndjson", "$", uint64(index))
		}
		var record driver.Record
		if err := json.Unmarshal(raw, &record); err != nil {
			return nil, err
		}
		total += len(record.Body)
		if total > totalLimit {
			return nil, reverseMetadataLimit("retained_metadata_bytes", uint64(total), uint64(totalLimit), "records/native.ndjson", "$.body", uint64(index))
		}
		if err := checkReverseMetadata(ctx, record.Ref, record.Kind, record.Body, 0); err != nil {
			return nil, driver.LocateReverseJSONLimit(err, "records/native.ndjson", "$.body", uint64(index))
		}
		records = append(records, record)
	}
	return records, nil
}

var _ driver.NativeHeadRecordReader = (*reader)(nil)

// queryHead reads one current nil/kind page plus a lookahead row. After is the
// opaque last returned key, and the SQL predicate/order uses the primary key
// or the covering (kind,key) index. Index is emitted only as a marker for
// cursor validation and native restore; it never positions a query.
func (r *reader) queryHead(ctx context.Context, filter map[string]any, kind any, hasKind, rankByKind bool, digest, after string, limit int) (driver.Page[driver.Record], error) {
	empty := driver.Page[driver.Record]{}

	from := ` FROM objects AS o JOIN records AS r ON o.key=r.key`
	rankColumn := "o.query_order"
	if rankByKind {
		rankColumn = "o.query_kind_order"
	}
	where := []string{"o.key>?"}
	baseArgs := make([]any, 0, 4)
	baseArgs = append(baseArgs, after)
	if hasKind {
		where = append(where, "o.kind=?")
		baseArgs = append(baseArgs, kind)
	}
	// Ref identity is stored in the current JSON image. These two predicates
	// keep exact id/key filters indexed by the keyset scan while body fields
	// remain checked by the existing Go matcher below (Body is opaque bytes).
	if want, ok := filter["id"]; ok {
		where = append(where, `json_extract(r.data,'$.Ref.ID')=?`)
		baseArgs = append(baseArgs, want)
	}
	if want, ok := filter["key"]; ok {
		where = append(where, `json_extract(r.data,'$.Ref.Key')=?`)
		baseArgs = append(baseArgs, want)
	}
	items := make([]driver.Record, 0, limit+1)
	ranks := make([]uint64, 0, limit+1)
	keys := make([]string, 0, limit+1)
	scanAfter := after
	for len(items) <= limit {
		args := make([]any, 0, len(baseArgs)+1)
		args = append(args, scanAfter)
		if len(baseArgs) > 1 {
			args = append(args, baseArgs[1:]...)
		}
		args = append(args, limit+1)
		rows, err := r.tx.QueryContext(ctx, `SELECT `+rankColumn+`,o.key,r.data`+from+` WHERE `+strings.Join(where, " AND ")+` ORDER BY o.key LIMIT ?`, args...)
		if err != nil {
			return empty, err
		}
		scanned := 0
		for rows.Next() {
			var rank int64
			var key string
			var data []byte
			var record driver.Record
			if err = rows.Scan(&rank, &key, &data); err != nil {
				_ = rows.Close()
				return empty, err
			}
			scanned++
			scanAfter = key
			if rank <= 0 {
				_ = rows.Close()
				return empty, fmt.Errorf("sqlite: invalid query order rank")
			}
			if err = json.Unmarshal(data, &record); err != nil {
				_ = rows.Close()
				return empty, err
			}
			// Head read-work describes rows actually materialized by this page,
			// including a lookahead or a discarded predicate candidate.
			driver.ReportReadWork(ctx, driver.ReadSelectorKeys, 1)
			driver.ReportReadPayload(ctx, record.Body)
			match, matchErr := matches(record, filter)
			if matchErr != nil {
				_ = rows.Close()
				return empty, matchErr
			}
			if match {
				items = append(items, record)
				ranks = append(ranks, uint64(rank))
				keys = append(keys, key)
			}
			if len(items) > limit {
				break
			}
		}
		if err == nil {
			err = rows.Err()
		}
		closeErr := rows.Close()
		if err != nil {
			return empty, err
		}
		if closeErr != nil {
			return empty, closeErr
		}
		if len(items) > limit || scanned < limit+1 {
			break
		}
	}
	page := driver.Page[driver.Record]{Items: items, AsOf: model.Natural64(r.at)}
	if len(items) > limit {
		page.Items = items[:limit]
		page.NextCursor = r.nextQueryCursor(digest, ranks[limit-1], keys[limit-1])
	}
	driver.ReportReadWork(ctx, driver.ReadQueryReturned, int64(len(page.Items)))
	return page, nil
}

func matches(r driver.Record, filter map[string]any) (bool, error) {
	for field, want := range filter {
		var got any
		switch field {
		case "kind":
			got = r.Kind
		case "id":
			got = r.Ref.ID
		case "key":
			got = r.Ref.Key
		default:
			var body map[string]any
			if err := json.Unmarshal(r.Body, &body); err != nil {
				return false, err
			}
			got = body[field]
		}
		if !reflect.DeepEqual(got, want) {
			return false, nil
		}
	}
	return true, nil
}

// RetainedImageDigest hashes the bytes stored for every version and changeset
// at or before this pinned head. Framing includes table, row identity and length
// so different record boundaries cannot produce the same input.
func (r *reader) RetainedImageDigest(ctx context.Context) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.check(ctx); err != nil {
		return "", err
	}
	h := sha256.New()
	frame := func(b []byte) {
		var n [8]byte
		binary.BigEndian.PutUint64(n[:], uint64(len(b)))
		h.Write(n[:])
		h.Write(b)
	}
	for _, section := range []struct{ name, query string }{
		{"changesets", "SELECT '',rev,data FROM changesets WHERE rev<=? ORDER BY rev"},
		{"versions", "SELECT key,rev,data FROM versions WHERE rev<=? ORDER BY key,rev"},
	} {
		frame([]byte(section.name))
		rows, err := r.tx.QueryContext(ctx, section.query, revKey(r.at))
		if err != nil {
			return "", err
		}
		for rows.Next() {
			var key, rev string
			var raw []byte
			if err := rows.Scan(&key, &rev, &raw); err != nil {
				rows.Close()
				return "", err
			}
			frame([]byte(key))
			frame([]byte(rev))
			frame(raw)
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return "", err
		}
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// VisitRetainedVersionRefs enumerates the physical object lifetimes visible at
// this revision, including deleted records. Migration rehearsal uses this
// independent inventory to reconcile record history with the changeset log.
func (r *reader) VisitRetainedVersionRefs(ctx context.Context, visit func(model.Ref, string) error) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.check(ctx); err != nil {
		return err
	}
	rows, err := r.tx.QueryContext(ctx, `SELECT first.key,o.kind,json_extract(CAST(v.data AS TEXT),'$.Ref')
		FROM (SELECT key,MIN(rev) AS rev FROM versions WHERE rev<=? GROUP BY key) first
		JOIN versions v ON v.key=first.key AND v.rev=first.rev LEFT JOIN objects o ON o.key=first.key ORDER BY first.key`, revKey(r.at))
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var key, kind string
		var raw []byte
		if err := rows.Scan(&key, &kind, &raw); err != nil {
			return err
		}
		var ref model.Ref
		if err := json.Unmarshal(raw, &ref); err != nil {
			return err
		}
		encoded, err := recordKey(ref)
		if err != nil || key != encoded || kind == "" {
			return fmt.Errorf("invalid version inventory key %q", key)
		}
		if err := visit(ref, kind); err != nil {
			return err
		}
	}
	return rows.Err()
}

func (r *reader) VisitNativeVersions(ctx context.Context, ref driver.Ref, latest bool, maxBytes int, visit func(driver.Version) error) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.check(ctx); err != nil {
		return err
	}
	id, err := recordKey(ref)
	if err != nil {
		return err
	}
	query := `SELECT length(data), CASE WHEN length(data)<=? THEN data END FROM versions WHERE key=? AND rev<=? ORDER BY rev`
	if latest {
		query += " DESC LIMIT 1"
	}
	rows, err := r.tx.QueryContext(ctx, query, maxBytes, id, revKey(r.at))
	if err != nil {
		return err
	}
	defer rows.Close()
	for index := uint64(0); rows.Next(); index++ {
		var size uint64
		var raw []byte
		var version driver.Version
		if err := rows.Scan(&size, &raw); err != nil {
			return err
		}
		if size > uint64(maxBytes) {
			return reverseMetadataLimit("storage_row_bytes", size, uint64(maxBytes), "versions.ndjson", "$", index)
		}
		if err := json.Unmarshal(raw, &version); err != nil {
			return err
		}
		if err := visit(version); err != nil {
			return err
		}
	}
	return rows.Err()
}

func (r *reader) Versions(ctx context.Context, ref driver.Ref, req driver.PageReq) (driver.Page[driver.Version], error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.check(ctx); err != nil {
		return driver.Page[driver.Version]{}, err
	}
	id, err := recordKey(ref)
	if err != nil {
		return driver.Page[driver.Version]{}, err
	}
	start, err := r.cursor(req.Cursor, "versions", id)
	if err != nil {
		return driver.Page[driver.Version]{}, err
	}
	limit, err := pageLimit(req.Limit)
	if err != nil {
		return driver.Page[driver.Version]{}, err
	}
	var count uint64
	if err = r.tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM versions WHERE key=? AND rev<=?`, id, revKey(r.at)).Scan(&count); err != nil {
		return driver.Page[driver.Version]{}, err
	}
	if start > count {
		return driver.Page[driver.Version]{}, fmt.Errorf("sqlite: version cursor out of range")
	}
	rows, err := r.tx.QueryContext(ctx, `SELECT data FROM versions WHERE key=? AND rev<=? ORDER BY rev LIMIT ? OFFSET ?`, id, revKey(r.at), limit, int64(start))
	if err != nil {
		return driver.Page[driver.Version]{}, err
	}
	defer rows.Close()
	page := driver.Page[driver.Version]{Items: make([]driver.Version, 0), AsOf: model.Natural64(r.at)}
	for rows.Next() {
		var data []byte
		var v driver.Version
		if err = rows.Scan(&data); err == nil {
			err = json.Unmarshal(data, &v)
		}
		if err != nil {
			return driver.Page[driver.Version]{}, err
		}
		page.Items = append(page.Items, v)
	}
	if err = rows.Err(); err != nil {
		return driver.Page[driver.Version]{}, err
	}
	end := start + uint64(len(page.Items))
	if end < count {
		page.NextCursor = r.nextCursor("versions", id, end)
	}
	return page, nil
}
func (r *reader) Changesets(ctx context.Context, after *driver.Cursor, limit int) ([]model.Changeset, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.check(ctx); err != nil {
		return nil, err
	}
	n, err := pageLimit(limit)
	if err != nil {
		return nil, err
	}
	var at uint64
	if after != nil {
		if after.Incarnation != r.meta.Incarnation {
			return nil, driver.ErrIncarnationChanged{From: after.Incarnation, To: r.meta.Incarnation}
		}
		if after.Index.Validate() != nil || !after.Index.IsZero() || after.Method != "" && after.Method != "changesets" || after.FilterDigest != "" || after.PrincipalDigest != "" || after.OntologyRevision.Validate() != nil || !after.OntologyRevision.IsZero() {
			return nil, fmt.Errorf("sqlite: changeset cursor binding mismatch")
		}
		at, err = after.Revision.Uint64()
		if err != nil {
			return nil, err
		}
	}
	if at < mustUint(r.meta.HistoryFloor) {
		return nil, driver.ErrTruncated{Floor: r.meta.HistoryFloor}
	}
	if at > r.at {
		return nil, fmt.Errorf("sqlite: changeset cursor exceeds snapshot")
	}
	rows, err := r.tx.QueryContext(ctx, `SELECT data FROM changesets WHERE rev>? AND rev<=? ORDER BY rev LIMIT ?`, revKey(at), revKey(r.at), n)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make([]model.Changeset, 0)
	for rows.Next() {
		var data []byte
		var entry model.Changeset
		if err = rows.Scan(&data); err == nil {
			err = json.Unmarshal(data, &entry)
		}
		if err != nil {
			return nil, err
		}
		result = append(result, entry)
	}
	return result, rows.Err()
}
func scopeKey(principal, agent, method, key string) string {
	return string(driver.ReceiptScopeKey(principal, agent, method, key))
}

func (r *reader) IdempotencyByKey(ctx context.Context, principal, agent, method, key string) (*driver.IdempotencyRecord, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.check(ctx); err != nil {
		return nil, err
	}
	value, err := r.store.readReplay(ctx, r.tx, scopeKey(principal, agent, method, key))
	if err != nil || value == nil {
		return nil, err
	}
	if mustUint(value.Commit.Revision) > r.at {
		return nil, nil
	}
	return &value.IdempotencyRecord, nil
}
func (r *reader) ChangesetByKey(ctx context.Context, principal, agent, method, key string) (*model.Changeset, error) {
	v, err := r.IdempotencyByKey(ctx, principal, agent, method, key)
	if v == nil || err != nil || v.Changeset.Kind == "" {
		return nil, err
	}
	return &v.Changeset, nil
}

type storedReplay struct {
	driver.IdempotencyRecord
	finalized bool
	post      []byte
}

func (s *Store) readReplay(ctx context.Context, q queryer, scope string) (*storedReplay, error) {
	var data, entry, post []byte
	var request string
	var created int64
	var finalized bool
	var pending bool
	err := q.QueryRowContext(ctx, `SELECT created,request_hash,response,changeset,finalized,post,pending FROM replays WHERE scope=?`, scope).Scan(&created, &request, &data, &entry, &finalized, &post, &pending)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !s.now().Before(time.Unix(0, created).Add(driver.IdempotencyWindow)) {
		return nil, nil
	}
	value := &storedReplay{IdempotencyRecord: driver.IdempotencyRecord{RequestHash: request, ResponsePending: pending}, finalized: finalized, post: post}
	var response receiptResponse
	if err = json.Unmarshal(data, &response); err != nil {
		return nil, err
	}
	value.Commit, value.AttemptID = response.Commit, response.AttemptID
	if len(entry) > 0 {
		if err = json.Unmarshal(entry, &value.Changeset); err != nil {
			return nil, err
		}
	}
	return value, nil
}

func (r *reader) VisitRetainedAllocationReceipts(ctx context.Context, after model.Revision, visit func(string, driver.IdempotencyRecord) error) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.check(ctx); err != nil {
		return err
	}
	start, err := after.Uint64()
	if err != nil {
		return err
	}
	rows, err := r.tx.QueryContext(ctx, `SELECT scope,request_hash,rev,response,changeset FROM replays WHERE rev>? AND rev<=? AND created>?`, revKey(start), revKey(r.at), r.store.now().Add(-driver.IdempotencyWindow).UnixNano())
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var revision, requestHash string
		var scope, response, changeset []byte
		if err := rows.Scan(&scope, &requestHash, &revision, &response, &changeset); err != nil {
			return err
		}
		var body receiptResponse
		if err := json.Unmarshal(response, &body); err != nil {
			return err
		}
		n, err := body.Commit.Revision.Uint64()
		if err != nil || revKey(n) != revision {
			return fmt.Errorf("invalid stored receipt revision")
		}
		entry := driver.IdempotencyRecord{Commit: body.Commit, RequestHash: requestHash, AttemptID: body.AttemptID}
		if len(changeset) > 0 {
			if err := json.Unmarshal(changeset, &entry.Changeset); err != nil {
				return err
			}
		}
		if err := visit(driver.ReceiptDigest(scope, requestHash, body.AttemptID), entry); err != nil {
			return err
		}
	}
	return rows.Err()
}
