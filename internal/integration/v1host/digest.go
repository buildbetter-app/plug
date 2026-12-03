package v1host

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"
	"hash"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TableDigest is the readback hash of one table. Volatile names the reason a
// table is hashed and reported but kept out of StoreDigest.Digest; it is
// empty for compared tables.
type TableDigest struct {
	Name     string `json:"name"`
	Rows     int    `json:"rows"`
	SHA256   string `json:"sha256"`
	Volatile string `json:"volatile,omitempty"`
}

// StoreDigest is a labelled readback of a whole store, read in one snapshot
// through a separate read-only connection. Digest covers every non-volatile
// table of the dynamic inventory, so tables added later are covered
// automatically. Records counts live records, Receipts counts idempotency
// receipts (ordinary and no-op) and Changesets counts committed changesets.
type StoreDigest struct {
	Engine       string        `json:"engine"`
	StoreID      string        `json:"store_id"`
	Incarnation  string        `json:"incarnation"`
	Head         uint64        `json:"head"`
	HistoryFloor uint64        `json:"history_floor"`
	Records      int           `json:"records"`
	Receipts     int           `json:"receipts"`
	Changesets   int           `json:"changesets"`
	Digest       string        `json:"digest"`
	Tables       []TableDigest `json:"tables"`
}

// VolatileTables returns, per engine, the tables whose rows change without
// any graph write, with the reason. They are hashed and reported but kept
// out of the comparison digest. The map is fresh on every call.
func VolatileTables(engine string) map[string]string {
	switch engine {
	case EngineSQLite:
		return map[string]string{
			"active_lease": "storage lease: epoch, token and expiry change on Lease, Renew and Release, never by a graph write",
		}
	case EnginePostgres:
		return map[string]string{
			"plug_postgres.lease": "storage lease: epoch, owner and expiry change on Lease, Renew and Release, never by a graph write",
			"plug_postgres.locks": "lock-row materialization: ensureLockKeys commits rows on the reserved lock connection outside the write transaction, so a refused or rolled-back write may add rows",
		}
	}
	return map[string]string{}
}

// engineQueries holds the per-engine readback SQL. Table names are quoted
// identifiers from the live inventory.
type engineQueries struct {
	beginOptions *sql.TxOptions
	inventory    string
	meta         string
	records      string
	receipts     string
	changesets   string
}

func queriesFor(engine string) (engineQueries, error) {
	switch engine {
	case EngineSQLite:
		// The readback connection is query_only; a deferred read transaction
		// pins one WAL snapshot at its first read.
		return engineQueries{
			beginOptions: &sql.TxOptions{ReadOnly: true},
			inventory:    `SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite\_%' ESCAPE '\' ORDER BY name`,
			meta:         `SELECT store_id, incarnation, head, history_floor FROM meta WHERE singleton = 1`,
			records:      `SELECT count(*) FROM records`,
			receipts:     `SELECT count(*) FROM replays`,
			changesets:   `SELECT count(*) FROM changesets`,
		}, nil
	case EnginePostgres:
		return engineQueries{
			beginOptions: &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead},
			inventory: `SELECT table_schema || '.' || table_name FROM information_schema.tables
 WHERE table_type = 'BASE TABLE' AND table_schema NOT IN ('pg_catalog', 'information_schema')
   AND table_schema NOT LIKE 'pg\_temp\_%' AND table_schema NOT LIKE 'pg\_toast%'
 ORDER BY 1`,
			meta:       `SELECT store_id, incarnation, head::text, history_floor::text FROM plug_postgres.meta WHERE singleton`,
			records:    `SELECT count(*) FROM plug_postgres.records WHERE NOT deleted`,
			receipts:   `SELECT count(*) FROM plug_postgres.receipts`,
			changesets: `SELECT count(*) FROM plug_postgres.changesets`,
		}, nil
	}
	return engineQueries{}, fmt.Errorf("v1host: unknown engine %q", engine)
}

// ReadDigest reads the complete store digest through db, which must be a
// separate read-only connection (Engine.OpenReadback), in one snapshot:
// SQLite reads in one deferred read transaction on a query_only
// connection, PostgreSQL in one REPEATABLE READ READ ONLY transaction.
func ReadDigest(ctx context.Context, db *sql.DB, engine string) (StoreDigest, error) {
	q, err := queriesFor(engine)
	if err != nil {
		return StoreDigest{}, err
	}
	tx, err := db.BeginTx(ctx, q.beginOptions)
	if err != nil {
		return StoreDigest{}, fmt.Errorf("v1host: begin readback: %w", err)
	}
	defer tx.Rollback()
	out := StoreDigest{Engine: engine}
	var head, floor string
	if err := tx.QueryRowContext(ctx, q.meta).Scan(&out.StoreID, &out.Incarnation, &head, &floor); err != nil {
		return StoreDigest{}, fmt.Errorf("v1host: read store meta (is the store initialized?): %w", err)
	}
	if out.Head, err = strconv.ParseUint(head, 10, 64); err != nil {
		return StoreDigest{}, fmt.Errorf("v1host: store head %q: %w", head, err)
	}
	if out.HistoryFloor, err = strconv.ParseUint(floor, 10, 64); err != nil {
		return StoreDigest{}, fmt.Errorf("v1host: store history floor %q: %w", floor, err)
	}
	for _, c := range []struct {
		query string
		into  *int
	}{{q.records, &out.Records}, {q.receipts, &out.Receipts}, {q.changesets, &out.Changesets}} {
		if err := tx.QueryRowContext(ctx, c.query).Scan(c.into); err != nil {
			return StoreDigest{}, fmt.Errorf("v1host: readback count: %w", err)
		}
	}
	names, err := queryStrings(ctx, tx, q.inventory)
	if err != nil {
		return StoreDigest{}, fmt.Errorf("v1host: table inventory: %w", err)
	}
	volatile := VolatileTables(engine)
	total := sha256.New()
	for _, name := range names {
		table, err := hashTable(ctx, tx, name)
		if err != nil {
			return StoreDigest{}, err
		}
		table.Volatile = volatile[name]
		out.Tables = append(out.Tables, table)
		if table.Volatile == "" {
			fmt.Fprintf(total, "%d:%s %d %s\n", len(name), name, table.Rows, table.SHA256)
		}
	}
	if err := tx.Commit(); err != nil {
		return StoreDigest{}, fmt.Errorf("v1host: end readback: %w", err)
	}
	out.Digest = hex.EncodeToString(total.Sum(nil))
	return out, nil
}

func queryStrings(ctx context.Context, tx *sql.Tx, query string) ([]string, error) {
	rows, err := tx.QueryContext(ctx, query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// quoteIdent quotes a (possibly schema-qualified) identifier.
func quoteIdent(name string) string {
	parts := strings.Split(name, ".")
	for i, p := range parts {
		parts[i] = `"` + strings.ReplaceAll(p, `"`, `""`) + `"`
	}
	return strings.Join(parts, ".")
}

// hashTable hashes the table name, its column names and the sorted exact
// encodings of every row, so the hash is independent of physical order.
func hashTable(ctx context.Context, tx *sql.Tx, name string) (TableDigest, error) {
	rows, err := tx.QueryContext(ctx, `SELECT * FROM `+quoteIdent(name))
	if err != nil {
		return TableDigest{}, fmt.Errorf("v1host: read table %s: %w", name, err)
	}
	defer rows.Close()
	columns, err := rows.Columns()
	if err != nil {
		return TableDigest{}, err
	}
	var encoded [][]byte
	values := make([]any, len(columns))
	targets := make([]any, len(columns))
	for i := range values {
		targets[i] = &values[i]
	}
	for rows.Next() {
		clear(values)
		if err := rows.Scan(targets...); err != nil {
			return TableDigest{}, fmt.Errorf("v1host: scan table %s: %w", name, err)
		}
		var row bytes.Buffer
		for _, v := range values {
			encodeValue(&row, v)
		}
		encoded = append(encoded, row.Bytes())
	}
	if err := rows.Err(); err != nil {
		return TableDigest{}, fmt.Errorf("v1host: read table %s: %w", name, err)
	}
	slices.SortFunc(encoded, bytes.Compare)
	h := sha256.New()
	writeField(h, "table", []byte(name))
	writeField(h, "columns", []byte(strings.Join(columns, "\x1f")))
	for _, row := range encoded {
		writeField(h, "row", row)
	}
	return TableDigest{Name: name, Rows: len(encoded), SHA256: hex.EncodeToString(h.Sum(nil))}, nil
}

func writeField(h hash.Hash, tag string, payload []byte) {
	fmt.Fprintf(h, "%s %d\n", tag, len(payload))
	h.Write(payload)
	h.Write([]byte{'\n'})
}

// encodeValue writes one scanned column value as a type tag, a length and
// the exact payload. Unlike JSON it keeps invalid UTF-8, the difference
// between NULL, empty text and empty bytes, and the scanned Go type.
func encodeValue(buf *bytes.Buffer, v any) {
	var tag byte
	var payload []byte
	switch x := v.(type) {
	case nil:
		tag = 'n'
	case []byte:
		tag, payload = 'x', x
	case string:
		tag, payload = 's', []byte(x)
	case int64:
		tag, payload = 'i', strconv.AppendInt(nil, x, 10)
	case float64:
		tag, payload = 'f', strconv.AppendFloat(nil, x, 'g', -1, 64)
	case bool:
		tag, payload = 'b', strconv.AppendBool(nil, x)
	case time.Time:
		tag, payload = 't', []byte(x.UTC().Format(time.RFC3339Nano))
	default:
		tag, payload = '?', fmt.Appendf(nil, "%T:%v", x, x)
	}
	buf.WriteByte(tag)
	buf.WriteString(strconv.Itoa(len(payload)))
	buf.WriteByte(':')
	buf.Write(payload)
}

// Table returns the named table digest.
func (d StoreDigest) Table(name string) (TableDigest, bool) {
	for _, t := range d.Tables {
		if t.Name == name {
			return t, true
		}
	}
	return TableDigest{}, false
}

// Changed lists, sorted, every table whose row count or hash differs
// between d and o, volatile tables included, plus tables present in only
// one inventory (prefixed "+" when only in o, "-" when only in d).
func (d StoreDigest) Changed(o StoreDigest) []string {
	before := map[string]TableDigest{}
	for _, t := range d.Tables {
		before[t.Name] = t
	}
	after := map[string]TableDigest{}
	for _, t := range o.Tables {
		after[t.Name] = t
	}
	var out []string
	for name, b := range before {
		a, ok := after[name]
		switch {
		case !ok:
			out = append(out, "-"+name)
		case a.Rows != b.Rows || a.SHA256 != b.SHA256:
			out = append(out, name)
		}
	}
	for name := range after {
		if _, ok := before[name]; !ok {
			out = append(out, "+"+name)
		}
	}
	slices.Sort(out)
	return out
}

// splitChanged separates Changed into durable and volatile table names.
func splitChanged(before, after StoreDigest) (durable, volatile []string) {
	reasons := VolatileTables(after.Engine)
	for _, name := range before.Changed(after) {
		if _, ok := reasons[strings.TrimLeft(name, "+-")]; ok {
			volatile = append(volatile, name)
		} else {
			durable = append(durable, name)
		}
	}
	return durable, volatile
}

// WriteDelta is the expected effect of one public write: head advance (and
// the same number of new changesets), new receipts and new live records.
type WriteDelta struct {
	Head     int `json:"head"`
	Receipts int `json:"receipts"`
	Records  int `json:"records"`
}

func sameStore(before, after StoreDigest) []string {
	var p []string
	if before.Engine != after.Engine {
		p = append(p, fmt.Sprintf("engine %q became %q", before.Engine, after.Engine))
	}
	if before.StoreID != after.StoreID || before.Incarnation != after.Incarnation {
		p = append(p, "store identity or incarnation changed")
	}
	if before.HistoryFloor != after.HistoryFloor {
		p = append(p, fmt.Sprintf("history floor moved %d -> %d", before.HistoryFloor, after.HistoryFloor))
	}
	if !slices.Equal(tableNames(before), tableNames(after)) {
		p = append(p, fmt.Sprintf("table inventory changed: %v -> %v", tableNames(before), tableNames(after)))
	}
	return p
}

func tableNames(d StoreDigest) []string {
	names := make([]string, 0, len(d.Tables))
	for _, t := range d.Tables {
		names = append(names, t.Name)
	}
	slices.Sort(names)
	return names
}

// ZeroWriteProblems explains why after is not a zero-write successor of
// before: any change of head, counters, inventory or durable digest.
// Volatile table changes are allowed.
func ZeroWriteProblems(before, after StoreDigest) []string {
	p := sameStore(before, after)
	if before.Head != after.Head {
		p = append(p, fmt.Sprintf("head moved %d -> %d", before.Head, after.Head))
	}
	if before.Records != after.Records {
		p = append(p, fmt.Sprintf("live records %d -> %d", before.Records, after.Records))
	}
	if before.Receipts != after.Receipts {
		p = append(p, fmt.Sprintf("receipts %d -> %d", before.Receipts, after.Receipts))
	}
	if before.Changesets != after.Changesets {
		p = append(p, fmt.Sprintf("changesets %d -> %d", before.Changesets, after.Changesets))
	}
	if before.Digest != after.Digest {
		durable, _ := splitChanged(before, after)
		p = append(p, fmt.Sprintf("durable digest changed in %v", durable))
	}
	return p
}

// WriteProblems explains why after is not the result of exactly want
// applied to before. Every head step must add one changeset; the durable
// digest must change if and only if want is non-zero.
func WriteProblems(before, after StoreDigest, want WriteDelta) []string {
	p := sameStore(before, after)
	if want.Head < 0 {
		return append(p, fmt.Sprintf("invalid expectation: head delta %d", want.Head))
	}
	if after.Head < before.Head || after.Head-before.Head != uint64(want.Head) {
		p = append(p, fmt.Sprintf("head %d -> %d, want +%d", before.Head, after.Head, want.Head))
	}
	if got := after.Changesets - before.Changesets; got != want.Head {
		p = append(p, fmt.Sprintf("changesets %+d, want %+d (one per head step)", got, want.Head))
	}
	if got := after.Receipts - before.Receipts; got != want.Receipts {
		p = append(p, fmt.Sprintf("receipts %+d, want %+d", got, want.Receipts))
	}
	if got := after.Records - before.Records; got != want.Records {
		p = append(p, fmt.Sprintf("live records %+d, want %+d", got, want.Records))
	}
	switch moved := before.Digest != after.Digest; {
	case want != (WriteDelta{}) && !moved:
		p = append(p, "durable digest did not change")
	case want == (WriteDelta{}) && moved:
		durable, _ := splitChanged(before, after)
		p = append(p, fmt.Sprintf("durable digest changed in %v for an expected zero write", durable))
	}
	return p
}

// RequireZeroWrite fails t (fatally) unless after is a zero-write
// successor of before. Changed volatile tables are logged.
func RequireZeroWrite(t testing.TB, step string, before, after StoreDigest) {
	t.Helper()
	if p := ZeroWriteProblems(before, after); len(p) != 0 {
		t.Fatalf("%s: zero-write violated on %s: %s", step, after.Engine, strings.Join(p, "; "))
	}
	if _, volatile := splitChanged(before, after); len(volatile) != 0 {
		t.Logf("%s: zero write on %s; volatile tables changed (excluded from the digest): %v", step, after.Engine, volatile)
	}
}

// RequireWrite fails t (fatally) unless after is before plus exactly want.
func RequireWrite(t testing.TB, step string, before, after StoreDigest, want WriteDelta) {
	t.Helper()
	if p := WriteProblems(before, after, want); len(p) != 0 {
		t.Fatalf("%s: write %+v violated on %s: %s", step, want, after.Engine, strings.Join(p, "; "))
	}
}

// ReplayProblems explains why replay is not a byte-identical replay of
// original: the store must not change, both responses must carry results
// with the same status, only the replay may carry the top-level
// _meta.replayed marker, and the result bytes must be equal. When the
// JSON-RPC ids are equal the replay must be exactly the original bytes with
// the marker appended before the final brace. The raw response bytes are
// decoded here, independently of any parsed Exchange fields. An error
// response is named with its error.data.code, retryable flag and trace ID
// (and, for a time-limit refusal, why the client did not resend it), and
// the byte comparisons, meaningless against an error, are skipped.
func ReplayProblems(original, replay Exchange, before, after StoreDigest) []string {
	var p []string
	for _, z := range ZeroWriteProblems(before, after) {
		p = append(p, "zero-write: "+z)
	}
	if original.HTTPStatus != replay.HTTPStatus {
		p = append(p, fmt.Sprintf("HTTP status %d, original %d", replay.HTTPStatus, original.HTTPStatus))
	}
	o, oerr := decodeEnvelope(original.Response)
	r, rerr := decodeEnvelope(replay.Response)
	if oerr != nil || rerr != nil {
		return append(p, fmt.Sprintf("undecodable response: original %v, replay %v", oerr, rerr))
	}
	if o.Error != nil || r.Error != nil {
		for _, side := range []struct {
			name string
			env  envelope
			x    Exchange
		}{{"original", o, original}, {"replay", r, replay}} {
			if side.env.Error != nil {
				p = append(p, fmt.Sprintf("the %s is an error response, not a result: %s", side.name, envelopeErrorFacts(side.env, side.x)))
			}
		}
		return p
	}
	if len(o.Result) == 0 || len(r.Result) == 0 {
		p = append(p, "a response has no result member")
	}
	if o.replayed() {
		p = append(p, "the original response is itself marked replayed")
	}
	if !r.replayed() {
		p = append(p, `the replay lacks the top-level "_meta":{"replayed":true}`)
	}
	if !bytes.Equal(o.Result, r.Result) {
		p = append(p, "result bytes differ")
	}
	if bytes.Equal(o.ID, r.ID) {
		if want, ok := withReplayMarker(original.Response); !ok || !bytes.Equal(replay.Response, want) {
			p = append(p, "replay bytes are not the original bytes plus the replay marker")
		}
	}
	return p
}

// RequireReplay fails t (fatally) unless replay is a byte-identical,
// zero-write replay of original.
func RequireReplay(t testing.TB, step string, original, replay Exchange, before, after StoreDigest) {
	t.Helper()
	if p := ReplayProblems(original, replay, before, after); len(p) != 0 {
		t.Fatalf("%s: replay violated on %s: %s", step, after.Engine, strings.Join(p, "; "))
	}
}
