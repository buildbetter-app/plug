package v1attest_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"
	"net/url"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
)

// tableDigest is one table's contribution to a store digest. Rows are hashed
// in SQL order by every column, each value type-tagged and length-framed.
type tableDigest struct {
	Rows    int      `json:"rows"`
	Columns []string `json:"columns"`
	SHA256  string   `json:"sha256"`
}

// storeDigest is a complete labelled readback of one engine's durable store,
// taken through a separate read-only connection in one read transaction.
// Tables are enumerated from the engine catalog, never from a fixed list.
// Logical covers every table except the lease liveness tables and the
// PostgreSQL lock placeholder table; that exclusion set is asserted exactly.
// Physical records the PostgreSQL lock placeholder table separately: a
// refused or rolled-back attempt may leave placeholder rows there, so it is
// observed but is not the zero-write criterion.
type storeDigest struct {
	Engine      string                 `json:"engine"`
	Head        uint64                 `json:"head"`
	Logical     string                 `json:"logical"`
	Tables      map[string]tableDigest `json:"tables"`
	Excluded    []string               `json:"excluded"`
	Physical    map[string]tableDigest `json:"physical"`
	Receipts    int                    `json:"receipts"`
	Changesets  int                    `json:"changesets"`
	Checkpoints int                    `json:"checkpoints"`
}

// expectedExclusions is the complete set of tables left out of the logical
// digest: lease liveness (renewed by heartbeats) and, on PostgreSQL, the lock
// placeholder rows that Lock inserts on a separate autocommit connection.
func expectedExclusions(engineName string) []string {
	if engineName == "postgres" {
		return []string{"lease", "locks"}
	}
	return []string{"active_lease"}
}

// physicalTables are excluded tables still hashed as the physical digest.
// Lease tables carry lease ownership material and are never hashed.
func physicalTables(engineName string) []string {
	if engineName == "postgres" {
		return []string{"locks"}
	}
	return nil
}

func receiptTable(engineName string) string {
	if engineName == "postgres" {
		return "receipts"
	}
	return "replays"
}

func quoteIdent(name string) string { return `"` + strings.ReplaceAll(name, `"`, `""`) + `"` }

// readStoreDigest is labelled readback: a fresh read-only connection (SQLite
// mode=ro with query_only; PostgreSQL REPEATABLE READ READ ONLY), one read
// transaction, every table of the engine catalog ordered by all columns.
func readStoreDigest(ctx context.Context, e engine) (storeDigest, error) {
	dsn := e.dsn
	if e.name == "sqlite" {
		dsn = (&url.URL{Scheme: "file", Path: e.path, RawQuery: "mode=ro&_pragma=busy_timeout(10000)&_pragma=query_only(1)"}).String()
	}
	db, err := sql.Open(e.sqlDriver, dsn)
	if err != nil {
		return storeDigest{}, err
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	options := &sql.TxOptions{ReadOnly: true}
	if e.name == "postgres" {
		options.Isolation = sql.LevelRepeatableRead
	}
	tx, err := db.BeginTx(ctx, options)
	if err != nil {
		return storeDigest{}, err
	}
	defer tx.Rollback()
	catalog := `SELECT name FROM sqlite_master WHERE type='table' ORDER BY name`
	qualify := quoteIdent
	headQuery := `SELECT head FROM meta WHERE singleton=1`
	if e.name == "postgres" {
		catalog = `SELECT table_name FROM information_schema.tables WHERE table_schema='plug_postgres' AND table_type='BASE TABLE' ORDER BY table_name`
		qualify = func(name string) string { return "plug_postgres." + quoteIdent(name) }
		headQuery = `SELECT head::text FROM plug_postgres.meta WHERE singleton`
	}
	if e.name == "postgres" {
		// The store owns exactly one schema; a table anywhere else would escape
		// the digest, so its absence is asserted rather than assumed.
		var schemas string
		if err := tx.QueryRowContext(ctx, `SELECT coalesce(string_agg(DISTINCT table_schema, ',' ORDER BY table_schema), '') FROM information_schema.tables WHERE table_schema NOT IN ('pg_catalog', 'information_schema') AND table_schema NOT LIKE 'pg\_%'`).Scan(&schemas); err != nil {
			return storeDigest{}, fmt.Errorf("schema census: %w", err)
		}
		if schemas != "plug_postgres" {
			return storeDigest{}, fmt.Errorf("tables outside plug_postgres: schemas %q", schemas)
		}
	}
	rows, err := tx.QueryContext(ctx, catalog)
	if err != nil {
		return storeDigest{}, err
	}
	var names []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			_ = rows.Close()
			return storeDigest{}, err
		}
		names = append(names, name)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return storeDigest{}, err
	}
	_ = rows.Close()
	excluded, physical := map[string]bool{}, map[string]bool{}
	for _, name := range expectedExclusions(e.name) {
		excluded[name] = true
	}
	for _, name := range physicalTables(e.name) {
		physical[name] = true
	}
	out := storeDigest{Engine: e.name, Tables: map[string]tableDigest{}, Physical: map[string]tableDigest{}}
	for _, name := range names {
		if excluded[name] {
			out.Excluded = append(out.Excluded, name)
			if physical[name] {
				d, err := hashTable(ctx, tx, qualify(name), e.name)
				if err != nil {
					return storeDigest{}, fmt.Errorf("physical table %s: %w", name, err)
				}
				out.Physical[name] = d
			}
			continue
		}
		d, err := hashTable(ctx, tx, qualify(name), e.name)
		if err != nil {
			return storeDigest{}, fmt.Errorf("table %s: %w", name, err)
		}
		out.Tables[name] = d
	}
	sort.Strings(out.Excluded)
	if want := expectedExclusions(e.name); !reflect.DeepEqual(out.Excluded, want) {
		return storeDigest{}, fmt.Errorf("excluded table set is %v, want exactly %v", out.Excluded, want)
	}
	var head string
	if err := tx.QueryRowContext(ctx, headQuery).Scan(&head); err != nil {
		return storeDigest{}, fmt.Errorf("read head: %w", err)
	}
	if out.Head, err = strconv.ParseUint(strings.TrimSpace(head), 10, 64); err != nil {
		return storeDigest{}, fmt.Errorf("parse head: %w", err)
	}
	for name, count := range map[string]*int{receiptTable(e.name): &out.Receipts, "changesets": &out.Changesets, "checkpoints": &out.Checkpoints} {
		d, ok := out.Tables[name]
		if !ok {
			return storeDigest{}, fmt.Errorf("expected table %s is missing from the engine catalog", name)
		}
		*count = d.Rows
	}
	total := sha256.New()
	for _, name := range sortedKeys(out.Tables) {
		d := out.Tables[name]
		fmt.Fprintf(total, "table %d:%s\ncolumns %d:%s\nrows %d\nsha256 %s\n", len(name), name, len(d.Columns), strings.Join(d.Columns, "\x1f"), d.Rows, d.SHA256)
	}
	out.Logical = hex.EncodeToString(total.Sum(nil))
	return out, tx.Commit()
}

// unorderable PostgreSQL column types have no btree ordering; they are
// ordered by their text form instead.
func unorderable(databaseType string) bool {
	switch strings.ToUpper(databaseType) {
	case "JSON", "XML", "POINT", "LINE", "LSEG", "BOX", "PATH", "POLYGON", "CIRCLE":
		return true
	}
	return false
}

func hashTable(ctx context.Context, tx *sql.Tx, qualified, engineName string) (tableDigest, error) {
	probe, err := tx.QueryContext(ctx, "SELECT * FROM "+qualified+" LIMIT 0")
	if err != nil {
		return tableDigest{}, err
	}
	columns, err := probe.Columns()
	if err != nil {
		_ = probe.Close()
		return tableDigest{}, err
	}
	types, err := probe.ColumnTypes()
	_ = probe.Close()
	if err != nil {
		return tableDigest{}, err
	}
	order := make([]string, len(columns))
	for i, column := range columns {
		order[i] = quoteIdent(column)
		if engineName == "postgres" && unorderable(types[i].DatabaseTypeName()) {
			order[i] += "::text"
		}
	}
	query := "SELECT * FROM " + qualified
	if len(order) != 0 {
		query += " ORDER BY " + strings.Join(order, ", ")
	}
	rows, err := tx.QueryContext(ctx, query)
	if err != nil {
		return tableDigest{}, err
	}
	defer rows.Close()
	h := sha256.New()
	count := 0
	for rows.Next() {
		values := make([]any, len(columns))
		pointers := make([]any, len(columns))
		for i := range values {
			pointers[i] = &values[i]
		}
		if err := rows.Scan(pointers...); err != nil {
			return tableDigest{}, err
		}
		parts := make([]string, len(values))
		for i, v := range values {
			parts[i] = encodeValue(v)
		}
		fmt.Fprintf(h, "%s\n", strings.Join(parts, ";"))
		count++
	}
	if err := rows.Err(); err != nil {
		return tableDigest{}, err
	}
	return tableDigest{Rows: count, Columns: columns, SHA256: hex.EncodeToString(h.Sum(nil))}, nil
}

// encodeValue is a type-tagged, length-framed encoding of one scanned value.
func encodeValue(v any) string {
	switch x := v.(type) {
	case nil:
		return "n"
	case []byte:
		return "b" + strconv.Itoa(len(x)) + ":" + hex.EncodeToString(x)
	case string:
		return "s" + strconv.Itoa(len(x)) + ":" + x
	case int64:
		return "i:" + strconv.FormatInt(x, 10)
	case float64:
		return "f:" + strconv.FormatFloat(x, 'g', -1, 64)
	case bool:
		return "t:" + strconv.FormatBool(x)
	case time.Time:
		return "d:" + x.UTC().Format(time.RFC3339Nano)
	default:
		s := fmt.Sprintf("%T:%v", x, x)
		return "o" + strconv.Itoa(len(s)) + ":" + s
	}
}

// changedTables lists every included table whose digest differs, including
// tables present on one side only.
func changedTables(before, after storeDigest) []string {
	changed := []string{}
	for name, d := range before.Tables {
		if other, ok := after.Tables[name]; !ok || other.SHA256 != d.SHA256 || other.Rows != d.Rows || !reflect.DeepEqual(other.Columns, d.Columns) {
			changed = append(changed, name)
		}
	}
	for name := range after.Tables {
		if _, ok := before.Tables[name]; !ok {
			changed = append(changed, name)
		}
	}
	sort.Strings(changed)
	return changed
}

func physicalChanged(before, after storeDigest) []string {
	changed := []string{}
	for _, name := range physicalTables(before.Engine) {
		if !reflect.DeepEqual(before.Physical[name], after.Physical[name]) {
			changed = append(changed, name)
		}
	}
	return changed
}

// digest takes one complete store digest and records it in digests.jsonl.
func (h *host) digest(t testing.TB, step string) storeDigest {
	t.Helper()
	d, err := readStoreDigest(h.ctx, h.e)
	if err != nil {
		t.Fatalf("%s: store digest: %s", step, redactText(err.Error()))
	}
	h.rec.append(t, "digests.jsonl", object{
		"utc": utcNow(), "engine": h.e.name, "cell": h.cell, "step": step,
		"label":  "labelled readback: complete store digest over a separate read-only connection",
		"digest": d,
	})
	return d
}

func (h *host) assertion(t testing.TB, step, kind string, ok bool, before, after storeDigest, extra object) {
	t.Helper()
	data := object{
		"assertion": kind, "ok": ok,
		"head_before": before.Head, "head_after": after.Head,
		"logical_before": before.Logical, "logical_after": after.Logical,
		"changed_tables": changedTables(before, after), "physical_changed": physicalChanged(before, after),
		"receipts_before": before.Receipts, "receipts_after": after.Receipts,
		"changesets_before": before.Changesets, "changesets_after": after.Changesets,
	}
	for k, v := range extra {
		data[k] = v
	}
	h.rec.readback(t, h.cell, step, kind+" assertion over the complete logical store digest", data)
}

// assertZeroWrite requires an identical logical digest and head. Any change
// is reported with the changed tables and an unconfirmed cause.
func (h *host) assertZeroWrite(t testing.TB, step, suspect string, before, after storeDigest) {
	t.Helper()
	changed := changedTables(before, after)
	ok := before.Logical == after.Logical && before.Head == after.Head && len(changed) == 0
	h.assertion(t, step, "zero-write", ok, before, after, nil)
	if !ok {
		t.Fatalf("%s: logical store digest changed (head %d -> %d, changed tables %v); cause unconfirmed; %s suspected", step, before.Head, after.Head, changed, suspect)
	}
}

// assertCheckpointOnly requires an unchanged head and a change confined to
// the checkpoints table, plus the receipt table when the write was keyed.
func (h *host) assertCheckpointOnly(t testing.TB, step, suspect string, before, after storeDigest, receipt bool) {
	t.Helper()
	want := []string{"checkpoints"}
	if receipt {
		want = append(want, receiptTable(h.e.name))
		sort.Strings(want)
	}
	changed := changedTables(before, after)
	ok := before.Head == after.Head && reflect.DeepEqual(changed, want)
	if receipt {
		ok = ok && after.Receipts == before.Receipts+1
	}
	h.assertion(t, step, "checkpoint-only", ok, before, after, object{"want_changed": want})
	if !ok {
		t.Fatalf("%s: want head unchanged and only %v changed; head %d -> %d, changed %v; cause unconfirmed; %s suspected", step, want, before.Head, after.Head, changed, suspect)
	}
}

// assertOneCommit requires exactly one new changeset at head+1, and exactly
// one new receipt when the write was keyed.
func (h *host) assertOneCommit(t testing.TB, step, suspect string, before, after storeDigest, receipt bool) {
	t.Helper()
	receipts := 0
	if receipt {
		receipts = 1
	}
	ok := after.Head == before.Head+1 && after.Changesets == before.Changesets+1 && after.Receipts == before.Receipts+receipts
	h.assertion(t, step, "one-commit", ok, before, after, object{"want_receipts_delta": receipts})
	if !ok {
		t.Fatalf("%s: want one commit (head %d -> %d, changesets %d -> %d, receipts %d -> %d); cause unconfirmed; %s suspected",
			step, before.Head, after.Head, before.Changesets, after.Changesets, before.Receipts, after.Receipts, suspect)
	}
}

// assertReplayBytes requires that replay returned the original result bytes
// exactly, flagged replayed, inside the dispatcher's replay envelope.
func (h *host) assertReplayBytes(t testing.TB, step string, original, replay rpcResult) {
	t.Helper()
	originalEnvelope := []byte(`{"jsonrpc":"2.0","id":` + string(original.ID) + `,"result":` + string(original.Result) + `}`)
	replayEnvelope := []byte(`{"jsonrpc":"2.0","id":` + string(replay.ID) + `,"result":` + string(original.Result) + `,"_meta":{"replayed":true}}`)
	ok := original.Error == nil && replay.Error == nil && len(original.Result) != 0 && !original.Replayed && replay.Replayed &&
		bytes.Equal(original.Result, replay.Result) && bytes.Equal(original.Response, originalEnvelope) && bytes.Equal(replay.Response, replayEnvelope)
	h.rec.readback(t, h.cell, step, "byte-identical replay assertion on the public wire", object{
		"ok": ok, "original_result_sha256": sha256Hex(original.Result), "replay_result_sha256": sha256Hex(replay.Result),
		"original_response_sha256": sha256Hex(original.Response), "replay_response_sha256": sha256Hex(replay.Response),
		"replayed": replay.Replayed,
	})
	if !ok {
		t.Fatalf("%s: replay is not byte-identical: original=%s replay=%s", step, redactText(string(original.Response)), redactText(string(replay.Response)))
	}
}
