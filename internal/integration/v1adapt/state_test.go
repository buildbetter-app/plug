package v1adapt_test

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"reflect"
	"sort"
	"strings"

	"github.com/buildbetter-app/plugs/internal/core/authz"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/pipeline"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

type receiptScope struct {
	Principal, Method, Key string
}

func (s receiptScope) String() string { return s.Principal + "|" + s.Method + "|" + s.Key }

// durableState is the portable zero-write oracle (the b04 shape extended to
// every record kind, the checkpoint plane and an SQL digest): store meta,
// every record and version, the complete changeset log, all derived tables,
// lock-predicate generations, tracked checkpoints and receipts, plus a
// diagnostic SHA-256 over every persisted SQL table except the lease tables.
type durableState struct {
	Meta         driver.Meta
	Records      []driver.Record
	Versions     map[string][]driver.Version
	Changesets   []model.Changeset
	Derived      map[driver.DerivedTable][]driver.DerivedRow
	Observations []driver.LockState
	Checkpoints  map[string]driver.Checkpoint
	Receipts     map[string]*driver.IdempotencyRecord
	SQL          sqlDigest
}

// sqlDigest is diagnostic readback over the persisted tables. Lease tables
// are excluded because their epochs and expiries change on renewal and
// reopen; they hold no graph, receipt or checkpoint state.
type sqlDigest struct {
	Overall     string            `json:"overall"`
	Tables      map[string]string `json:"tables"`
	Rows        map[string]int    `json:"rows"`
	Checkpoints map[string]string `json:"checkpoint_generations"`
}

var leaseTables = map[string]map[string]bool{
	"sqlite":   {"active_lease": true},
	"postgres": {"lease": true, "locks": true},
}

func (f *fixture) state() durableState {
	f.t.Helper()
	f.renew()
	s := durableState{Meta: f.meta(), Versions: map[string][]driver.Version{}, Derived: map[driver.DerivedTable][]driver.DerivedRow{},
		Checkpoints: map[string]driver.Checkpoint{}, Receipts: map[string]*driver.IdempotencyRecord{}}
	r, err := f.store.Read(f.ctx, driver.View{Incarnation: s.Meta.Incarnation, At: &s.Meta.Head})
	if err != nil {
		f.t.Fatal(err)
	}
	defer r.Close()
	page, err := r.Query(f.ctx, driver.Query{Limit: 1000})
	if err != nil || page.NextCursor != nil {
		f.t.Fatalf("complete record query: next=%v err=%v", page.NextCursor, err)
	}
	s.Records = page.Items
	sort.Slice(s.Records, func(i, j int) bool {
		if s.Records[i].Kind != s.Records[j].Kind {
			return s.Records[i].Kind < s.Records[j].Kind
		}
		return s.Records[i].Ref.ID < s.Records[j].Ref.ID
	})
	locks := map[string]driver.LockKey{}
	addLock := func(key driver.LockKey) {
		encoded, err := driver.EncodeLockKey(key)
		if err != nil {
			f.t.Fatal(err)
		}
		locks[encoded] = key
	}
	for _, key := range []driver.LockKey{driver.GraphBlockingSentinelLock, driver.OntologySentinelLock, driver.PluginsSentinelLock} {
		addLock(key)
	}
	for _, dependency := range []authz.Dependency{authz.ACLDependency(f.facts.Namespace), authz.ContextDependency(f.facts.Namespace)} {
		fact, err := driver.NewReadFact(dependency.Key)
		if err != nil {
			f.t.Fatal(err)
		}
		addLock(driver.LockKey{Kind: driver.LockReadFact, Fact: fact})
	}
	checkpoints, ok := f.store.(driver.CheckpointStore)
	if !ok {
		f.t.Fatal("store must expose the checkpoint plane")
	}
	sawSource, sawPolicy, policyRows := false, false, 0
	for _, row := range s.Records {
		rowRef := row.Ref
		addLock(driver.LockKey{Kind: driver.LockRecord, Ref: &rowRef})
		versions, err := r.Versions(f.ctx, row.Ref, driver.PageReq{Limit: 1000})
		if err != nil || versions.NextCursor != nil {
			f.t.Fatalf("complete versions for %s: %v", row.Ref.ID, err)
		}
		s.Versions[row.Kind+"/"+row.Ref.ID] = versions.Items
		switch row.Kind {
		case "ontology":
			sawSource = row.Ref.ID == ontologySource.ID && string(row.Body) == string(f.sourceBody)
		case "lifecycle_policy":
			policyRows++
			sawPolicy = row.Ref.ID == lifecyclePolicy.ID && string(row.Body) == string(f.policyBody)
		case "bead":
			for _, sentinel := range []func(string) (driver.Sentinel, error){driver.NewBeadSentinel, driver.NewClosureSentinel} {
				key, err := sentinel(row.Ref.ID)
				if err != nil {
					f.t.Fatal(err)
				}
				addLock(driver.LockKey{Kind: driver.LockSentinel, Sentinel: key})
			}
			doc, err := pipeline.DecodeDocument(row.Body)
			if err != nil {
				f.t.Fatalf("decode stored bead %s: %v", row.Ref.ID, err)
			}
			ready, err := driver.NewReadySentinel(doc.Project, doc.Type)
			if err != nil {
				f.t.Fatal(err)
			}
			addLock(driver.LockKey{Kind: driver.LockSentinel, Sentinel: ready})
			lease := leaseOverlayKey(row.Ref.ID)
			f.tracked[lease] = true
		}
	}
	// The stock fixture seeds one lifecycle policy record to keep the
	// v1ordinary store shape; the full host (profile I) stores none.
	policyOK := policyRows == 1 && sawPolicy
	if f.policyBody == nil {
		policyOK = policyRows == 0
	}
	if !sawSource || !policyOK {
		f.t.Fatal("protected ontology source or lifecycle policy is missing or changed")
	}
	s.Changesets, err = r.Changesets(f.ctx, nil, 1000)
	if err != nil || len(s.Changesets) >= 1000 {
		f.t.Fatalf("complete changeset log: %v rows=%d", err, len(s.Changesets))
	}
	for _, table := range []driver.DerivedTable{driver.DerivedReadyState, driver.DerivedAncestorClosure, driver.DerivedCutClosure, driver.DerivedAttribute, driver.DerivedSortKey, driver.DerivedReferenceIndex, driver.DerivedGrant, driver.DerivedOntology, driver.DerivedPlugins} {
		rows, err := r.DerivedRows(f.ctx, table, "")
		if err != nil {
			f.t.Fatal(err)
		}
		s.Derived[table] = rows
		for _, row := range rows {
			key := driver.DerivedRowKey{Table: table, Key: row.Key}
			addLock(driver.LockKey{Kind: driver.LockDerived, Derived: &key})
		}
	}
	encoded := sortedKeys(locks)
	keys := make([]driver.LockKey, 0, len(encoded))
	for _, key := range encoded {
		keys = append(keys, locks[key])
	}
	s.Observations, err = r.Observe(f.ctx, keys)
	if err != nil || len(s.Observations) != len(keys) {
		f.t.Fatalf("complete lock observations: %v", err)
	}
	for key := range f.tracked {
		cp, err := checkpoints.LoadCheckpoint(f.ctx, key)
		if err != nil {
			f.t.Fatal(err)
		}
		s.Checkpoints[key] = cp
	}
	for scope := range f.queries {
		entry, err := r.IdempotencyByKey(f.ctx, scope.Principal, "", scope.Method, scope.Key)
		if err != nil {
			f.t.Fatal(err)
		}
		s.Receipts[scope.String()] = entry
	}
	s.SQL = f.sqlState()
	return s
}

// leaseOverlayKey is the production claim-lease overlay checkpoint key.
func leaseOverlayKey(id string) string {
	sum := sha256.Sum256([]byte("plug/lease/" + id))
	return "plug/lease/" + hex.EncodeToString(sum[:])
}

// sqlState hashes every persisted table except the lease tables inside one
// read-only transaction. It is diagnostic readback, never an assertion input
// for expected values.
func (f *fixture) sqlState() sqlDigest {
	f.t.Helper()
	options := &sql.TxOptions{ReadOnly: true}
	if f.engine.name == "postgres" {
		options.Isolation = sql.LevelRepeatableRead
	}
	tx, err := f.diag.BeginTx(f.ctx, options)
	if err != nil {
		f.t.Fatal("diagnostic SQL transaction:", err)
	}
	defer tx.Rollback()
	var list string
	switch f.engine.name {
	case "sqlite":
		list = "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite\\_%' ESCAPE '\\' ORDER BY name"
	default:
		list = "SELECT table_name FROM information_schema.tables WHERE table_schema = 'plug_postgres' AND table_type = 'BASE TABLE' ORDER BY table_name"
	}
	names := []string{}
	rows, err := tx.QueryContext(f.ctx, list)
	if err != nil {
		f.t.Fatal(err)
	}
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			f.t.Fatal(err)
		}
		if !leaseTables[f.engine.name][name] {
			names = append(names, name)
		}
	}
	if err := rows.Close(); err != nil {
		f.t.Fatal(err)
	}
	if len(names) == 0 {
		f.t.Fatal("diagnostic SQL digest found no tables")
	}
	d := sqlDigest{Tables: map[string]string{}, Rows: map[string]int{}, Checkpoints: map[string]string{}}
	overall := sha256.New()
	for _, name := range names {
		query := `SELECT * FROM "` + name + `"`
		if f.engine.name == "postgres" {
			query = `SELECT * FROM plug_postgres."` + name + `"`
		}
		lines := f.tableLines(tx, query)
		table := sha256.New()
		for _, line := range lines {
			table.Write([]byte(line))
			table.Write([]byte{'\n'})
		}
		d.Tables[name] = hex.EncodeToString(table.Sum(nil))
		d.Rows[name] = len(lines)
		fmt.Fprintf(overall, "%s %s %d\n", name, d.Tables[name], len(lines))
	}
	d.Overall = hex.EncodeToString(overall.Sum(nil))
	checkpointQuery := "SELECT key, generation FROM checkpoints"
	if f.engine.name == "postgres" {
		checkpointQuery = "SELECT key, generation::text FROM plug_postgres.checkpoints"
	}
	rows, err = tx.QueryContext(f.ctx, checkpointQuery)
	if err != nil {
		f.t.Fatal(err)
	}
	for rows.Next() {
		var key []byte
		var generation string
		if err := rows.Scan(&key, &generation); err != nil {
			f.t.Fatal(err)
		}
		d.Checkpoints[string(key)] = generation
	}
	if err := rows.Close(); err != nil {
		f.t.Fatal(err)
	}
	return d
}

// tableLines returns every row of one table as canonical JSON lines, sorted,
// so the digest is independent of physical row order.
func (f *fixture) tableLines(tx *sql.Tx, query string) []string {
	f.t.Helper()
	rows, err := tx.QueryContext(f.ctx, query)
	if err != nil {
		f.t.Fatal(err)
	}
	defer rows.Close()
	columns, err := rows.Columns()
	if err != nil {
		f.t.Fatal(err)
	}
	lines := []string{}
	for rows.Next() {
		values := make([]any, len(columns))
		dest := make([]any, len(columns))
		for i := range values {
			dest[i] = &values[i]
		}
		if err := rows.Scan(dest...); err != nil {
			f.t.Fatal(err)
		}
		row := make(map[string]any, len(columns))
		for i, column := range columns {
			row[column] = values[i]
		}
		raw, err := json.Marshal(row)
		if err != nil {
			f.t.Fatal(err)
		}
		lines = append(lines, string(raw))
	}
	if err := rows.Err(); err != nil {
		f.t.Fatal(err)
	}
	sort.Strings(lines)
	return lines
}

// oracleDigest is the SHA-256 of the canonical JSON of the driver-level
// oracle, recorded per step.
func (s durableState) oracleDigest() string {
	copyState := s
	copyState.SQL = sqlDigest{}
	raw, err := json.Marshal(copyState)
	if err != nil {
		return "unencodable: " + err.Error()
	}
	return sha256Hex(raw)
}

// sameState requires two states to be identical and reports which parts
// differ.
func (f *fixture) sameState(step string, before, after durableState) {
	f.t.Helper()
	diffs := stateDiffs(before, after)
	if len(diffs) != 0 {
		f.t.Fatalf("%s changed durable state: %s", step, strings.Join(diffs, "; "))
	}
}

func stateDiffs(before, after durableState) []string {
	diffs := []string{}
	add := func(name string, a, b any) {
		if !reflect.DeepEqual(a, b) {
			diffs = append(diffs, name)
		}
	}
	add("meta", before.Meta, after.Meta)
	add("records", before.Records, after.Records)
	add("versions", before.Versions, after.Versions)
	add("changesets", before.Changesets, after.Changesets)
	add("derived", before.Derived, after.Derived)
	add("observations", before.Observations, after.Observations)
	add("checkpoints", before.Checkpoints, after.Checkpoints)
	add("receipts", before.Receipts, after.Receipts)
	if before.SQL.Overall != after.SQL.Overall {
		changed := []string{}
		for _, name := range sortedKeys(after.SQL.Tables) {
			if before.SQL.Tables[name] != after.SQL.Tables[name] {
				changed = append(changed, name)
			}
		}
		for _, name := range sortedKeys(before.SQL.Tables) {
			if _, ok := after.SQL.Tables[name]; !ok {
				changed = append(changed, name)
			}
		}
		diffs = append(diffs, "sql tables "+strings.Join(changed, ","))
	}
	return diffs
}

func (f *fixture) recordDigests(step, phase string, before, after durableState) {
	f.record("digests.jsonl", object{"cell": f.cell, "engine": f.engine.name, "host": f.hostName, "step": step, "phase": phase,
		"before":  object{"head": before.Meta.Head, "oracle_sha256": before.oracleDigest(), "sql_sha256": before.SQL.Overall, "sql_rows": before.SQL.Rows},
		"after":   object{"head": after.Meta.Head, "oracle_sha256": after.oracleDigest(), "sql_sha256": after.SQL.Overall, "sql_rows": after.SQL.Rows},
		"changed": stateDiffs(before, after)})
}

// recordsOfType returns the stored bead rows of one node type (readback).
func (s durableState) recordsOfType(typ string) []driver.Record {
	out := []driver.Record{}
	for _, row := range s.Records {
		if row.Kind != "bead" {
			continue
		}
		var head struct {
			Type string `json:"type"`
		}
		if json.Unmarshal(row.Body, &head) == nil && head.Type == typ {
			out = append(out, row)
		}
	}
	return out
}

func (s durableState) record(id string) (driver.Record, bool) {
	for _, row := range s.Records {
		if row.Kind == "bead" && row.Ref.ID == id {
			return row, true
		}
	}
	return driver.Record{}, false
}

// newCheckpoints returns the checkpoint keys present after but not before.
func newCheckpoints(before, after durableState) []string {
	out := []string{}
	for _, key := range sortedKeys(after.SQL.Checkpoints) {
		if _, ok := before.SQL.Checkpoints[key]; !ok {
			out = append(out, key)
		}
	}
	return out
}
