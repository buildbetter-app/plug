package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/buildbetter-app/plugs/internal/storage/historystream"
)

func applyPatch(raw []byte) ([]byte, error) {
	var ops []struct {
		Op    string          `json:"op"`
		Path  string          `json:"path"`
		Value json.RawMessage `json:"value"`
	}
	if err := decode(raw, &ops); err != nil {
		return nil, err
	}
	if len(ops) != 1 || ops[0].Op != "replace" || ops[0].Path != "" || !json.Valid(ops[0].Value) {
		return nil, fmt.Errorf("postgres: invalid stored forward patch")
	}
	return ops[0].Value, nil
}

func (r *reader) cursor(c *driver.Cursor, method, filter string) (uint64, error) {
	if c == nil {
		return 0, nil
	}
	if c.Incarnation != r.meta.Incarnation {
		return 0, driver.ErrIncarnationChanged{From: c.Incarnation, To: r.meta.Incarnation}
	}
	if c.Method != method || c.FilterDigest != filter || c.PrincipalDigest != "" || c.OntologyRevision.Validate() != nil || !c.OntologyRevision.IsZero() {
		return 0, fmt.Errorf("postgres: cursor binding mismatch")
	}
	at, err := c.Revision.Uint64()
	if err != nil {
		return 0, err
	}
	if at != r.at {
		return 0, fmt.Errorf("postgres: cursor snapshot mismatch")
	}
	return c.Index.Uint64()
}

// queryAfter binds the opaque keyset marker to the query snapshot and filter.
// The key is encoded rather than exposed directly so clients cannot infer a
// storage identity from the cursor's public representation. The checksum is a
// corruption/tampering marker; the existing digest, incarnation and snapshot
// checks remain the authoritative cursor bindings.
const queryAfterPrefix = "pgq1."

func encodeQueryAfter(key, filter string, at, index uint64) string {
	data := []byte(key + "\x00" + filter + "\x00" + decimal(at) + "\x00" + decimal(index))
	hash := sha256.Sum256(data)
	return queryAfterPrefix + base64.RawURLEncoding.EncodeToString([]byte(key)) + "." + hex.EncodeToString(hash[:])
}

func decodeQueryAfter(value, filter string, at, index uint64) (string, error) {
	if !strings.HasPrefix(value, queryAfterPrefix) {
		return "", fmt.Errorf("postgres: cursor binding mismatch")
	}
	parts := strings.Split(value[len(queryAfterPrefix):], ".")
	if len(parts) != 2 || parts[0] == "" || len(parts[1]) != sha256.Size*2 {
		return "", fmt.Errorf("postgres: cursor binding mismatch")
	}
	key, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil || len(key) == 0 {
		return "", fmt.Errorf("postgres: cursor binding mismatch")
	}
	hash := sha256.Sum256([]byte(string(key) + "\x00" + filter + "\x00" + decimal(at) + "\x00" + decimal(index)))
	got, err := hex.DecodeString(parts[1])
	if err != nil || len(got) != len(hash) || string(got) != string(hash[:]) {
		return "", fmt.Errorf("postgres: cursor binding mismatch")
	}
	return string(key), nil
}

// queryCursor preserves the predecessor ordinal cursor for staged and
// non-keyset current queries. Head and historical keyset pages use After; a nonzero Index without it
// is an old offset cursor and is refused rather than translated through an
// OFFSET query.
func (r *reader) queryCursor(c *driver.Cursor, filter string, currentHead bool) (string, uint64, error) {
	if c == nil {
		return "", 0, nil
	}
	if c.Incarnation != r.meta.Incarnation {
		return "", 0, driver.ErrIncarnationChanged{From: c.Incarnation, To: r.meta.Incarnation}
	}
	if c.Method != "query" || c.FilterDigest != filter || c.PrincipalDigest != "" || c.OntologyRevision.Validate() != nil || !c.OntologyRevision.IsZero() {
		return "", 0, fmt.Errorf("postgres: cursor binding mismatch")
	}
	revision, err := c.Revision.Uint64()
	if err != nil {
		return "", 0, err
	}
	if revision != r.at {
		return "", 0, fmt.Errorf("postgres: cursor snapshot mismatch")
	}
	if err := c.Index.Validate(); err != nil {
		return "", 0, err
	}
	if !currentHead {
		index, err := r.cursor(c, "query", filter)
		return "", index, err
	}
	if c.After == "" {
		if !c.Index.IsZero() {
			return "", 0, fmt.Errorf("postgres: cursor binding mismatch")
		}
		return "", 0, nil
	}
	// Index remains a contiguous progress marker for callers that guard against
	// a non-advancing page. It never positions the SQL query; After does that.
	index, err := c.Index.Uint64()
	if err != nil || index == 0 {
		return "", 0, fmt.Errorf("postgres: cursor binding mismatch")
	}
	after, err := decodeQueryAfter(c.After, filter, r.at, index)
	if err != nil {
		return "", 0, err
	}
	return after, index, nil
}

func (r *reader) nextQueryCursor(filter, key string, index uint64) *driver.Cursor {
	return &driver.Cursor{
		Incarnation:  r.meta.Incarnation,
		Revision:     model.Natural64(r.at),
		Index:        model.Natural64(index),
		After:        encodeQueryAfter(key, filter, r.at, index),
		Method:       "query",
		FilterDigest: filter,
	}
}
func (r *reader) next(method, filter string, index uint64) *driver.Cursor {
	return &driver.Cursor{Incarnation: r.meta.Incarnation, Revision: model.Natural64(r.at), Index: model.Natural64(index), Method: method, FilterDigest: filter}
}

func matches(record driver.Record, filter map[string]any) (bool, error) {
	var body map[string]json.RawMessage
	for field, want := range filter {
		var got string
		switch field {
		case "kind":
			got = record.Kind
		case "id":
			got = record.Ref.ID
		case "key":
			got = record.Ref.Key
		default:
			if body == nil {
				if err := decode(record.Body, &body); err != nil {
					return false, err
				}
			}
			raw, exists := body[field]
			if !exists {
				return false, nil
			}
			// Non-string body values do not equal string equality filters.
			if err := decode(raw, &got); err != nil {
				return false, nil
			}
		}
		if got != want.(string) {
			return false, nil
		}
	}
	return true, nil
}

func (r *reader) Query(ctx context.Context, q driver.Query) (driver.Page[driver.Record], error) {
	driver.ReportReadWork(ctx, driver.ReadQueryCalls, 1)
	r.mu.Lock()
	defer r.mu.Unlock()
	empty := driver.Page[driver.Record]{}
	if err := r.check(ctx); err != nil {
		return empty, err
	}
	if q.AsOf != nil {
		n, err := q.AsOf.Uint64()
		if err != nil {
			return empty, err
		}
		if n != r.at {
			return empty, fmt.Errorf("postgres: query as-of differs from snapshot")
		}
	}
	for field, value := range q.Filter {
		switch field {
		case "kind", "id", "key", "type", "project", "status":
		default:
			return empty, fmt.Errorf("%w: postgres query filter %q", driver.ErrUnsupported, field)
		}
		if _, ok := value.(string); !ok {
			return empty, fmt.Errorf("postgres: equality filter %q requires string", field)
		}
	}
	filter, err := digest(q.Filter)
	if err != nil {
		return empty, err
	}
	limit, err := limitValue(q.Limit)
	if err != nil {
		return empty, err
	}
	kind, hasKind := q.Filter["kind"]
	head, err := r.meta.Head.Uint64()
	if err != nil {
		return empty, err
	}
	// Only an ordinary read pinned at its current head can use the keyset
	// projection. Staged transactions and other current-head filters retain
	// the predecessor's reconstruction and ordinal cursor path. Historical
	// queries have a separate bounded selector below.
	currentHead := r.writer == nil && r.at == head && (len(q.Filter) == 0 || len(q.Filter) == 1 && hasKind)
	if currentHead {
		after, index, err := r.queryCursor(q.Cursor, filter, true)
		if err != nil {
			return empty, err
		}
		return r.queryHead(ctx, kind, hasKind, filter, after, index, limit)
	}
	if r.writer == nil && r.at < head {
		after, index, err := r.historicalQueryCursor(ctx, q.Cursor, filter, q.Filter)
		if err != nil {
			return empty, err
		}
		return r.queryHistorical(ctx, q.Filter, filter, after, index, limit)
	}
	_, start, err := r.queryCursor(q.Cursor, filter, false)
	if err != nil {
		return empty, err
	}
	rows, err := r.sql.QueryContext(ctx, `SELECT key,ref FROM plug_postgres.records ORDER BY key`)
	if err != nil {
		return empty, err
	}
	refs := make(map[string]driver.Ref)
	for rows.Next() {
		var key, raw []byte
		if err = rows.Scan(&key, &raw); err != nil {
			_ = rows.Close()
			return empty, err
		}
		var ref driver.Ref
		if err = decode(raw, &ref); err != nil {
			_ = rows.Close()
			return empty, err
		}
		driver.ReportReadWork(ctx, driver.ReadSelectorKeys, 1)
		refs[string(key)] = ref
	}
	err = rows.Err()
	_ = rows.Close()
	if err != nil {
		return empty, err
	}
	if r.writer != nil {
		for key, record := range r.writer.records {
			if record == nil {
				delete(refs, key)
			} else {
				refs[key] = record.Ref
			}
		}
	}
	keys := make([]string, 0, len(refs))
	for key := range refs {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	// Reuse the reader's call-local batch reconstruction in the same key
	// order. Per-key calls repeat SQL for every row on every query page;
	// get already preserves historical content, tombstones and staged writes.
	ordered := make([]driver.Ref, len(keys))
	for i, key := range keys {
		ordered[i] = refs[key]
	}
	values, err := r.get(ctx, ordered)
	if err != nil {
		return empty, err
	}
	items := make([]driver.Record, 0)
	for _, value := range values {
		match, err := matches(value, q.Filter)
		if err != nil {
			return empty, err
		}
		if match {
			items = append(items, value)
		}
	}
	if start > uint64(len(items)) {
		return empty, fmt.Errorf("postgres: query cursor index beyond results")
	}
	end := start + uint64(limit)
	if end > uint64(len(items)) {
		end = uint64(len(items))
	}
	page := driver.Page[driver.Record]{Items: items[start:end], AsOf: model.Natural64(r.at)}
	if end < uint64(len(items)) {
		page.NextCursor = r.next("query", filter, end)
	}
	driver.ReportReadWork(ctx, driver.ReadQueryReturned, int64(len(page.Items)))
	return page, nil
}

// queryHead reads a bounded current-head page. Live partial indexes make both
// the unfiltered and kind-filtered key order available without a temporary
// sort, and the cursor's keyset predicate keeps continuation work independent
// of the corpus size.
func (r *reader) queryHead(ctx context.Context, kind any, hasKind bool, filter, after string, index uint64, limit int) (driver.Page[driver.Record], error) {
	page := driver.Page[driver.Record]{AsOf: model.Natural64(r.at)}
	where := []string{"NOT deleted", "key > $1"}
	args := []any{[]byte(after)}
	if hasKind {
		where = append(where, fmt.Sprintf("kind = $%d", len(args)+1))
		args = append(args, kind)
	}
	limitPos := len(args) + 1
	args = append(args, limit+1)
	query := `SELECT key,ref,kind,revision::text,body FROM plug_postgres.records WHERE ` + strings.Join(where, " AND ") + fmt.Sprintf(" ORDER BY key LIMIT $%d", limitPos)
	rows, err := r.sql.QueryContext(ctx, query, args...)
	if err != nil {
		return driver.Page[driver.Record]{}, err
	}
	defer rows.Close()
	items := make([]driver.Record, 0, limit+1)
	keys := make([]string, 0, limit+1)
	for rows.Next() {
		var rawKey, rawRef, body []byte
		var revision string
		var record driver.Record
		if err := rows.Scan(&rawKey, &rawRef, &record.Kind, &revision, &body); err != nil {
			return driver.Page[driver.Record]{}, err
		}
		driver.ReportReadWork(ctx, driver.ReadSelectorKeys, 1)
		driver.ReportReadPayload(ctx, body)
		if err := decode(rawRef, &record.Ref); err != nil {
			return driver.Page[driver.Record]{}, err
		}
		n, err := parseCounter(revision)
		if err != nil {
			return driver.Page[driver.Record]{}, err
		}
		record.Revision = model.Natural64(n)
		record.Body = bytes.Clone(body)
		items = append(items, record)
		keys = append(keys, string(rawKey))
		if len(items) > limit {
			break
		}
	}
	if err := rows.Err(); err != nil {
		return driver.Page[driver.Record]{}, err
	}
	if len(items) > limit {
		page.Items = items[:limit]
		page.NextCursor = r.nextQueryCursor(filter, keys[limit-1], index+uint64(limit))
	} else {
		page.Items = items
	}
	driver.ReportReadWork(ctx, driver.ReadQueryReturned, int64(len(page.Items)))
	return page, nil
}

func (r *reader) VisitNativeHeadRecords(ctx context.Context, maxBytes int, visit func(driver.Record) error) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.check(ctx); err != nil {
		return err
	}
	if r.writer != nil || r.at != mustRevision(r.meta.Head) {
		return driver.ErrUnsupported
	}
	rows, err := r.sql.QueryContext(ctx, `SELECT ref,kind,revision::text,octet_length(body),
		CASE WHEN octet_length(body)<=$1 THEN body END
		FROM plug_postgres.records WHERE NOT deleted ORDER BY key`, maxBytes)
	if err != nil {
		return err
	}
	defer rows.Close()
	for index := uint64(0); rows.Next(); index++ {
		var rawRef []byte
		var revision string
		var length uint64
		var record driver.Record
		if err := rows.Scan(&rawRef, &record.Kind, &revision, &length, &record.Body); err != nil {
			return err
		}
		if length > uint64(maxBytes) {
			err := &driver.ReverseJSONLimitError{Resource: "storage_row_bytes", Measured: length, Limit: uint64(maxBytes)}
			return driver.LocateReverseJSONLimit(err, "records/native.ndjson", "$", index)
		}
		if err := decode(rawRef, &record.Ref); err != nil {
			return err
		}
		n, err := parseCounter(revision)
		if err != nil {
			return err
		}
		record.Revision = model.Natural64(n)
		if err := visit(record); err != nil {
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
	key, err := recordKey(ref)
	if err != nil {
		return err
	}
	query := `SELECT octet_length(value), CASE WHEN octet_length(value)<=$3 THEN value END
		FROM plug_postgres.versions WHERE key=$1 AND revision<=$2 ORDER BY revision`
	if latest {
		query += " DESC LIMIT 1"
	}
	rows, err := r.sql.QueryContext(ctx, query, []byte(key), decimal(r.at), maxBytes)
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
			err := &driver.ReverseJSONLimitError{Resource: "storage_row_bytes", Measured: size, Limit: uint64(maxBytes)}
			return driver.LocateReverseJSONLimit(err, "versions.ndjson", "$", index)
		}
		if err := decode(raw, &version); err != nil {
			return err
		}
		if err := visit(version); err != nil {
			return err
		}
	}
	return rows.Err()
}

// RetainedImageDigest seals all raw history bytes through this pinned revision.
func (r *reader) RetainedImageDigest(ctx context.Context) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.check(ctx); err != nil {
		return "", err
	}
	return historystream.RetainedImageDigest(ctx, r.sql, decimal(r.at),
		`SELECT ''::bytea,lpad(revision::text,20,'0'),value FROM plug_postgres.changesets WHERE revision<=$1 ORDER BY revision`,
		`SELECT key,lpad(revision::text,20,'0'),value FROM plug_postgres.versions WHERE revision<=$1 ORDER BY key,revision`)
}

// VisitRetainedVersionRefs inventories physical record identities, including
// those deleted before this snapshot. The first surviving version supplies
// the reference and records retains the immutable kind even after deletion.
func (r *reader) VisitRetainedVersionRefs(ctx context.Context, visit func(model.Ref, string) error) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.check(ctx); err != nil {
		return err
	}
	rows, err := r.sql.QueryContext(ctx, `SELECT v.key,r.kind,v.value
		FROM (SELECT DISTINCT ON (key) key,value FROM plug_postgres.versions
			WHERE revision<=$1 ORDER BY key,revision) v
		LEFT JOIN plug_postgres.records r ON r.key=v.key ORDER BY v.key`, decimal(r.at))
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var key, kind string
		var raw sql.RawBytes
		if err := rows.Scan(&key, &kind, &raw); err != nil {
			return err
		}
		// PostgreSQL JSON operators can reject escaped NULs in otherwise
		// valid Go identities. Decode only the reference in the stored envelope.
		var version struct{ Ref model.Ref }
		if err := json.Unmarshal(raw, &version); err != nil {
			return err
		}
		encoded, err := recordKey(version.Ref)
		if err != nil || key != encoded || kind == "" {
			return fmt.Errorf("postgres: invalid retained version inventory key %q", key)
		}
		if err := visit(version.Ref, kind); err != nil {
			return err
		}
	}
	return rows.Err()
}

func (r *reader) Versions(ctx context.Context, ref driver.Ref, p driver.PageReq) (driver.Page[driver.Version], error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	empty := driver.Page[driver.Version]{}
	if err := r.check(ctx); err != nil {
		return empty, err
	}
	key, err := recordKey(ref)
	if err != nil {
		return empty, err
	}
	start, err := r.cursor(p.Cursor, "versions", key)
	if err != nil {
		return empty, err
	}
	limit, err := limitValue(p.Limit)
	if err != nil {
		return empty, err
	}
	var count int64
	if err = r.sql.QueryRowContext(ctx, `SELECT count(*) FROM plug_postgres.versions WHERE key=$1 AND revision<=$2`, []byte(key), decimal(r.at)).Scan(&count); err != nil {
		return empty, err
	}
	if start > uint64(count) {
		return empty, fmt.Errorf("postgres: version cursor index beyond results")
	}
	rows, err := r.sql.QueryContext(ctx, `SELECT value FROM plug_postgres.versions WHERE key=$1 AND revision<=$2 ORDER BY revision LIMIT $3 OFFSET $4`, []byte(key), decimal(r.at), limit, int64(start))
	if err != nil {
		return empty, err
	}
	defer rows.Close()
	page := driver.Page[driver.Version]{Items: []driver.Version{}, AsOf: model.Natural64(r.at)}
	for rows.Next() {
		var raw []byte
		var value driver.Version
		if err = rows.Scan(&raw); err == nil {
			err = decode(raw, &value)
		}
		if err != nil {
			return empty, err
		}
		page.Items = append(page.Items, value)
	}
	if err = rows.Err(); err != nil {
		return empty, err
	}
	end := start + uint64(len(page.Items))
	if end < uint64(count) {
		page.NextCursor = r.next("versions", key, end)
	}
	return page, nil
}

func (r *reader) Changesets(ctx context.Context, c *driver.Cursor, limit int) ([]model.Changeset, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.check(ctx); err != nil {
		return nil, err
	}
	max, err := limitValue(limit)
	if err != nil {
		return nil, err
	}
	var after uint64
	if c != nil {
		if c.Incarnation != r.meta.Incarnation {
			return nil, driver.ErrIncarnationChanged{From: c.Incarnation, To: r.meta.Incarnation}
		}
		if c.Index.Validate() != nil || !c.Index.IsZero() || (c.Method != "" && c.Method != "changesets") || c.FilterDigest != "" || c.PrincipalDigest != "" || c.OntologyRevision.Validate() != nil || !c.OntologyRevision.IsZero() {
			return nil, fmt.Errorf("postgres: invalid changeset cursor binding")
		}
		after, err = c.Revision.Uint64()
		if err != nil {
			return nil, err
		}
	}
	floor, err := r.meta.HistoryFloor.Uint64()
	if err != nil {
		return nil, err
	}
	if after < floor {
		return nil, driver.ErrTruncated{Floor: r.meta.HistoryFloor}
	}
	if after > r.at {
		return nil, fmt.Errorf("postgres: changeset cursor beyond snapshot")
	}
	rows, err := r.sql.QueryContext(ctx, `SELECT value FROM plug_postgres.changesets WHERE revision>$1 AND revision<=$2 ORDER BY revision LIMIT $3`, decimal(after), decimal(r.at), max)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := []model.Changeset{}
	for rows.Next() {
		var raw []byte
		var value model.Changeset
		if err = rows.Scan(&raw); err == nil {
			err = decode(raw, &value)
		}
		if err != nil {
			return nil, err
		}
		result = append(result, value)
	}
	return result, rows.Err()
}

func lookupReceipt(ctx context.Context, q querier, scope []byte, at uint64, retainExpired bool) (*driver.IdempotencyRecord, error) {
	var raw []byte
	err := q.QueryRowContext(ctx, `SELECT value FROM plug_postgres.receipts
		WHERE scope=$1 AND revision<=$2 AND ($3 OR expires>clock_timestamp())`, scope, decimal(at), retainExpired).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	value, err := decodeReceipt(raw)
	return &value, err
}
func (r *reader) IdempotencyByKey(ctx context.Context, principal, agent, method, key string) (*driver.IdempotencyRecord, error) {
	return r.readReceipt(ctx, principal, agent, method, key, false)
}

func (r *reader) ReadSourceRecoveryReceipt(ctx context.Context, principal, agent, method, key string) (*driver.IdempotencyRecord, error) {
	return r.readReceipt(ctx, principal, agent, method, key, driver.RetainSourceImportReceipt(ctx, method))
}

func (r *reader) NativeImportReceiptTime(ctx context.Context, principal, agent, key, requestHash string) (time.Time, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.check(ctx); err != nil {
		return time.Time{}, err
	}
	scope, err := scopeKey(principal, agent, "offline.restore.import", key)
	if err != nil {
		return time.Time{}, err
	}
	// The receipt is read as bytes, one bounded piece at a time, and only its
	// attribution fields are kept. PostgreSQL's json operators de-escape every
	// string they lex, so a receipt carrying \u0000 anywhere (a changed record's
	// text can) failed the whole query with SQLSTATE 22P05 whatever field was asked
	// for; jsonb cannot hold that escape at all. The stored value is an exact byte
	// string, and Go reads it faithfully.
	var revision string
	var size int64
	err = r.sql.QueryRowContext(ctx, `SELECT revision::text, octet_length(value)::bigint FROM plug_postgres.receipts
		WHERE scope=$1 AND revision<=$2`, scope, decimal(r.at)).Scan(&revision, &size)
	if errors.Is(err, sql.ErrNoRows) {
		return time.Time{}, nil
	}
	if err != nil {
		return time.Time{}, err
	}
	head, err := readReceiptHead(&receiptValueStream{ctx: ctx, q: r.sql, scope: scope, size: size})
	if err != nil {
		return time.Time{}, err
	}
	if revision == "0" || head.requestHash != requestHash || !head.pendingSeen || head.pending || head.kind != string(model.ChangesetRestore) ||
		head.incarnation != r.meta.Incarnation || head.key != key || head.changesetRevision != revision || head.commitRevision != revision {
		return time.Time{}, driver.ErrConflict
	}
	when, err := time.Parse(time.RFC3339Nano, head.stamp)
	if err != nil || when.IsZero() {
		return time.Time{}, driver.ErrConflict
	}
	return when, nil
}

// receiptHead is the part of a stored receipt that attributes a native import:
// nothing else of the response or the changeset is retained.
type receiptHead struct {
	requestHash, kind, incarnation, key, changesetRevision, commitRevision, stamp string
	pending, pendingSeen                                                          bool
}

// readReceiptHead walks a receipt's JSON as tokens and keeps only the fields of
// receiptHead, skipping every other value without decoding it, so memory does not
// grow with the response or the changeset's per-record lists.
func readReceiptHead(source io.Reader) (receiptHead, error) {
	var head receiptHead
	dec := json.NewDecoder(source)
	dec.UseNumber()
	err := readJSONObject(dec, func(name string) error {
		switch name {
		case "RequestHash":
			return readJSONScalar(dec, &head.requestHash, false)
		case "ResponsePending":
			return readJSONBool(dec, &head.pending, &head.pendingSeen)
		case "Changeset":
			return readJSONFields(dec, map[string]jsonField{"kind": {&head.kind, false}, "incarnation": {&head.incarnation, false},
				"idempotencyKey": {&head.key, false}, "revision": {&head.changesetRevision, true}, "time": {&head.stamp, false}})
		case "Commit":
			return readJSONFields(dec, map[string]jsonField{"revision": {&head.commitRevision, true}})
		}
		return skipJSONValue(dec)
	})
	if err != nil {
		return head, err
	}
	// The receipt is one JSON value and nothing else. PostgreSQL's json cast refused
	// any non-whitespace after the root object, and so must this reader: only
	// whitespace may follow, which the decoder skips on its way to the end of input.
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return head, errors.New("postgres: a stored receipt has data after its root object")
	}
	return head, nil
}

// readJSONObject calls field for each member of the object that starts at the
// decoder's next token, after the member's name has been read; field must consume
// exactly the member's value.
func readJSONObject(dec *json.Decoder, field func(name string) error) error {
	if open, err := dec.Token(); err != nil || open != json.Delim('{') {
		return jsonShapeError(err, "an object")
	}
	for dec.More() {
		name, err := dec.Token()
		text, ok := name.(string)
		if err != nil || !ok {
			return jsonShapeError(err, "a member name")
		}
		if err = field(text); err != nil {
			return err
		}
	}
	if closing, err := dec.Token(); err != nil || closing != json.Delim('}') {
		return jsonShapeError(err, "the end of an object")
	}
	return nil
}

// jsonField is a member kept as text. A revision is a JSON number or a decimal
// string; every other member the driver writes is a string, and is read as one.
type jsonField struct {
	into   *string
	number bool
}

// readJSONFields keeps the named scalar members of the object at the decoder.
func readJSONFields(dec *json.Decoder, want map[string]jsonField) error {
	return readJSONObject(dec, func(name string) error {
		if field, ok := want[name]; ok {
			return readJSONScalar(dec, field.into, field.number)
		}
		return skipJSONValue(dec)
	})
}

// readJSONScalar reads a string, or a number too when allowed, as its text. Null,
// a boolean, an object and an array are errors: none of them is a value to keep.
func readJSONScalar(dec *json.Decoder, into *string, number bool) error {
	token, err := dec.Token()
	switch value := token.(type) {
	case string:
		*into = value
	case json.Number:
		if !number {
			return jsonShapeError(err, "a string")
		}
		*into = value.String()
	default:
		if number {
			return jsonShapeError(err, "a string or a number")
		}
		return jsonShapeError(err, "a string")
	}
	return err
}

// readJSONBool reads a literal true or false. Null decodes into a Go bool without
// error and would pass as false, so the token is checked, not decoded.
func readJSONBool(dec *json.Decoder, into, seen *bool) error {
	token, err := dec.Token()
	value, ok := token.(bool)
	if !ok {
		return jsonShapeError(err, "a boolean")
	}
	*into, *seen = value, true
	return err
}

// skipJSONValue consumes one value of any depth without keeping it.
func skipJSONValue(dec *json.Decoder) error {
	token, err := dec.Token()
	if err != nil {
		return err
	}
	if delim, ok := token.(json.Delim); ok && (delim == '{' || delim == '[') {
		for depth := 1; depth > 0; {
			if token, err = dec.Token(); err != nil {
				return err
			}
			if delim, ok = token.(json.Delim); ok {
				switch delim {
				case '{', '[':
					depth++
				case '}', ']':
					depth--
				}
			}
		}
	}
	return nil
}

func jsonShapeError(err error, want string) error {
	if err != nil {
		return err
	}
	return fmt.Errorf("postgres: a stored receipt does not have %s where one is required", want)
}

// receiptValueStream reads a stored receipt's bytes in pieces of at most
// blobChunkBytes, so no query returns, and no reader holds, the whole value.
type receiptValueStream struct {
	ctx     context.Context
	q       querier
	scope   []byte
	size    int64
	offset  int64
	pending []byte
}

func (s *receiptValueStream) Read(dst []byte) (int, error) {
	if len(dst) == 0 {
		return 0, nil
	}
	if len(s.pending) == 0 {
		if s.offset >= s.size {
			return 0, io.EOF
		}
		want := min(s.size-s.offset, blobChunkBytes)
		var piece []byte
		err := s.q.QueryRowContext(s.ctx, `SELECT substring(value FROM $2 FOR $3) FROM plug_postgres.receipts WHERE scope=$1`,
			s.scope, s.offset+1, want).Scan(&piece)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return 0, io.ErrUnexpectedEOF
			}
			return 0, err
		}
		if int64(len(piece)) != want {
			return 0, io.ErrUnexpectedEOF
		}
		s.pending = piece
	}
	n := copy(dst, s.pending)
	s.offset += int64(n)
	s.pending = s.pending[n:]
	return n, nil
}

func (r *reader) readReceipt(ctx context.Context, principal, agent, method, key string, retainExpired bool) (*driver.IdempotencyRecord, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.check(ctx); err != nil {
		return nil, err
	}
	scope, err := scopeKey(principal, agent, method, key)
	if err != nil {
		return nil, err
	}
	return lookupReceipt(ctx, r.sql, scope, r.at, retainExpired)
}
func (r *reader) ChangesetByKey(ctx context.Context, principal, agent, method, key string) (*model.Changeset, error) {
	value, err := r.IdempotencyByKey(ctx, principal, agent, method, key)
	if err != nil || value == nil || value.Changeset.Kind == "" {
		return nil, err
	}
	return &value.Changeset, nil
}
