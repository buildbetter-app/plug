package sourceindex

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/recordimage"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// A full generation records every member of a certified ordinary scope,
// including rows which can enter Ready after a later status change. The
// publication and all subsequent rank updates share the graph writer's Head
// transaction. An older installation without these rows cannot extend them.
func (d Dialect) publishScopeReady(ctx context.Context, tx SQL, incarnation string, at uint64, build *driver.EdgePropertyBuild) error {
	if build.ReadySource.ID == "" {
		if len(build.ScopeReady) != 0 {
			return driver.ErrUnsupported
		}
		return nil
	}
	if err := driver.ValidateEdgePropertyRef(build.ReadySource); err != nil {
		return err
	}
	rev := d.revision(at)
	if err := d.insertRows(ctx, tx, "scope_ready_epochs", []string{"incarnation", "generation", "source_id", "closure_through", "rank_through"}, [][]any{{incarnation, rev, build.ReadySource.ID, rev, rev}}); err != nil {
		return err
	}
	columns := []string{"incarnation", "generation", "scope_key", "member_id", "order_key", "member_type", "default_excluded", "dynamic", "lease_until"}
	for _, scope := range build.ScopeReady {
		scopeKey := scopeReadyKey(scope.ScopeReadyKey)
		if scope.Members != len(scope.Entries) {
			return fmt.Errorf("%w: incomplete ready projection", driver.ErrUnsupported)
		}
		if err := d.insertRows(ctx, tx, "scope_ready_scopes", []string{"incarnation", "generation", "scope_key", "member_count", "max_depth"}, [][]any{{incarnation, rev, scopeKey, scope.Members, scope.Depth}}); err != nil {
			return err
		}
		rows := make([][]any, 0, publicationRows)
		for _, entry := range scope.Entries {
			rows = append(rows, []any{incarnation, rev, scopeKey, []byte(entry.ID), nullableScopeOrder(entry.OrderKey), []byte(entry.Type), scopeFlag(entry.DefaultExcluded), 0, entry.LeaseUntil})
			if len(rows) == cap(rows) {
				if err := d.insertRows(ctx, tx, "scope_ready_live_order", columns, rows); err != nil {
					return err
				}
				rows = rows[:0]
			}
		}
		if err := d.insertRows(ctx, tx, "scope_ready_live_order", columns, rows); err != nil {
			return err
		}
	}
	return nil
}

func nullableScopeOrder(value []byte) any {
	if len(value) == 0 {
		return nil
	}
	return value
}

func scopeFlag(value bool) int {
	if value {
		return 1
	}
	return 0
}

// The protected source is loaded at most once per transaction, and only if
// the admission state or rank of an existing ordinary member needs it.
func (d Dialect) readyOntology(ctx context.Context, tx SQL, e propertyEpoch) (ontology.Snapshot, error) {
	ref := model.RefByID(e.ReadySourceID, "0")
	var record driver.Record
	var err error
	if d == Postgres {
		record.Ref = ref
		var rev string
		err = tx.QueryRowContext(ctx, "SELECT kind,CAST(revision AS TEXT),body FROM plug_postgres.records WHERE key=$1 AND NOT deleted", d.key(key(ref))).Scan(&record.Kind, &rev, &record.Body)
		record.Revision = model.Revision(rev)
	} else {
		var data []byte
		err = tx.QueryRowContext(ctx, "SELECT data FROM records WHERE key=?", key(ref)).Scan(&data)
		if err == nil {
			err = json.Unmarshal(data, &record)
		}
	}
	if errors.Is(err, sql.ErrNoRows) {
		return ontology.Snapshot{}, driver.ErrUnsupported
	}
	if err != nil {
		return ontology.Snapshot{}, err
	}
	return CompileReadyOntology(record, ref, model.Natural64(e.Generation), e.Ontology)
}

// CompileReadyOntology authenticates the protected source generation before an
// ordinary write can continue its closure or ordered membership projection.
// Provider changes can republish coverage without rewriting the source.
func CompileReadyOntology(record driver.Record, ref model.Ref, generation model.Revision, digest string) (ontology.Snapshot, error) {
	order, err := record.Revision.Compare(generation)
	if ref.ID == "" || !ref.Branch.IsZero() || generation.IsZero() || record.Kind != "ontology" || record.Ref.ID != ref.ID ||
		!record.Ref.Branch.IsZero() || record.Revision.IsZero() || err != nil || order > 0 {
		return ontology.Snapshot{}, driver.ErrUnsupported
	}
	source, err := ontology.DecodeSource(record.Body)
	if err != nil {
		return ontology.Snapshot{}, err
	}
	snapshot, problems := source.Candidate(record.Revision)
	if len(problems) != 0 || snapshot.Digest() != digest {
		return ontology.Snapshot{}, driver.ErrUnsupported
	}
	return snapshot, nil
}

func (d Dialect) advanceReady(ctx context.Context, tx SQL, incarnation string, head, at uint64, e propertyEpoch, records map[string]*driver.Record, sources []driver.EdgePropertySource, snapshot func() (ontology.Snapshot, error)) error {
	for _, source := range sources {
		if HasScopeRelations(source) {
			return nil
		}
	}
	if e.RankThrough == head {
		for _, r := range records {
			if r != nil && r.Kind == "bead" {
				if err := d.updateReadyMember(ctx, tx, incarnation, at, e, *r, snapshot); err != nil {
					return err
				}
			}
		}
		e.RankThrough = at
	}
	b := bindings{d: d}
	set := "closure_through=" + b.add(d.revision(at)) + ",rank_through=" + b.add(d.revision(e.RankThrough))
	where := "incarnation=" + b.add(incarnation) + " AND generation=" + b.add(d.revision(e.Generation))
	_, err := tx.ExecContext(ctx, "UPDATE "+d.table("scope_ready_epochs")+" SET "+set+" WHERE "+where, b.args...)
	return err
}

func changesScopeEdges(records map[string]*driver.Record, identities map[string]driver.Record) bool {
	for id, r := range records {
		if identities[id].Kind == "edge" || r != nil && r.Kind == "edge" {
			return true
		}
	}
	return false
}

// ReconcileEndpoint compares an ordinary write with its protected admission
// state. A migrated node omits the old project member, so the sealed overlay
// can only be reused while its topology and protected source remain current.
func ReconcileEndpoint(token string, s driver.EdgePropertySource, record driver.Record, revision model.Revision, snapshot func() (ontology.Snapshot, error)) (driver.EdgePropertySource, bool) {
	current := EndpointKey(s)
	if token == "" || current == "" {
		return s, false
	}
	if token == current {
		return s, true
	}
	var prior endpointAdmission
	if snapshot == nil || json.Unmarshal([]byte(token), &prior) != nil || prior.State.Type != s.Endpoint.Type ||
		prior.State.Archived != s.Endpoint.Archived || prior.State.Status == "" || prior.Relations && !HasScopeRelations(s) {
		return s, false
	}
	compiled, err := snapshot()
	if err != nil || compiled.Digest() == "" || compiled.MigrationRevision().IsZero() {
		return s, false
	}
	if s.Project != prior.Project {
		if s.Project != "" || prior.Project == "" ||
			s.Namespace != "" || record.Kind != "bead" || record.Ref.ID != s.Source.ID || record.Ref.ID != s.Anchor.ID ||
			!record.Ref.Branch.IsZero() || !s.Source.Branch.IsZero() || !s.Anchor.Branch.IsZero() {
			return s, false
		}
		doc, err := decodeReadyDocument(record)
		if err != nil || doc.Project != "" || doc.Name == "" || doc.Type != s.Endpoint.Type ||
			doc.Status != s.Endpoint.Status || doc.Archived != s.Endpoint.Archived || doc.CheckNodeRevision(revision) != nil {
			return s, false
		}
		s.Project = prior.Project
	}
	if prior.State.Status != s.Endpoint.Status {
		doc := compiled.Effective(s.Project).Document()
		typ, hasType := doc.Types[s.Endpoint.Type]
		workflow, hasWorkflow := doc.Workflows[typ.Workflow]
		status, hasStatus := doc.Statuses[s.Endpoint.Status]
		if !hasType || !hasWorkflow || !hasStatus || !slices.Contains(workflow.Statuses, s.Endpoint.Status) ||
			!s.Endpoint.Archived && (typ.Archived || workflow.Archived || status.Archived) {
			return s, false
		}
		// Target activity depends on its own workflow and on the scope type
		// selected by the incoming relation, potentially in another overlay.
		for _, scope := range doc.ScopeTypes {
			if !scope.Archived && scope.NodeType == s.Endpoint.Type {
				return s, false
			}
		}
	}
	return s, true
}

// Only rows for this member in already-certified scopes may be updated.
// For example, a hierarchy-dependent member becomes dynamic until its
// dependency is removed. The read side checks this flag before paging.
func (d Dialect) updateReadyMember(ctx context.Context, tx SQL, incarnation string, at uint64, e propertyEpoch, record driver.Record, snapshot func() (ontology.Snapshot, error)) error {
	b := bindings{d: d}
	where := "incarnation=" + b.add(incarnation) + " AND generation=" + b.add(d.revision(e.Generation)) + " AND member_id=" + b.add([]byte(record.Ref.ID))
	table := d.table("scope_ready_live_order")
	rows, err := tx.QueryContext(ctx, "SELECT scope_key FROM "+table+" WHERE "+where, b.args...)
	if err != nil {
		return err
	}
	var keys []driver.ScopeReadyKey
	for rows.Next() {
		var raw []byte
		var scope driver.ScopeReadyKey
		if err := rows.Scan(&raw); err != nil {
			rows.Close()
			return err
		}
		if err := json.Unmarshal(raw, &scope); err != nil {
			rows.Close()
			return err
		}
		keys = append(keys, scope)
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if err := rows.Err(); err != nil || len(keys) == 0 {
		return err
	}
	compiled, err := snapshot()
	if err != nil {
		return err
	}
	doc, err := decodeReadyDocument(record)
	if err != nil {
		return err
	}
	input := doc.ReadyInputs(model.Natural64(at))
	for _, scope := range keys {
		entry, ok := input.ScopeReadyEntry(compiled.Effective(scope.Overlay))
		u := bindings{d: d}
		set := "order_key=" + u.add(nullableScopeOrder(entry.OrderKey)) + ",lease_until=" + u.add(entry.LeaseUntil) + ",dynamic=" + u.add(scopeFlag(!ok)) + ",member_type=" + u.add([]byte(entry.Type)) + ",default_excluded=" + u.add(scopeFlag(entry.DefaultExcluded))
		where := "incarnation=" + u.add(incarnation) + " AND generation=" + u.add(d.revision(e.Generation)) + " AND scope_key=" + u.add(scopeReadyKey(scope)) + " AND member_id=" + u.add([]byte(record.Ref.ID))
		if _, err := tx.ExecContext(ctx, "UPDATE "+table+" SET "+set+" WHERE "+where, u.args...); err != nil {
			return err
		}
	}
	return nil
}

func decodeReadyDocument(record driver.Record) (recordimage.Document, error) {
	var doc recordimage.Document
	decoder := json.NewDecoder(bytes.NewReader(record.Body))
	decoder.UseNumber()
	if err := decoder.Decode(&doc); err != nil {
		return doc, err
	}
	if doc.ID != record.Ref.ID || doc.Type == "" || doc.Fields == nil {
		return doc, fmt.Errorf("%w: invalid projected member", driver.ErrUnsupported)
	}
	if err := doc.ReadNodeCore(record.Body); err != nil {
		return doc, err
	}
	if err := doc.ValidateLifecycleTimes(); err != nil {
		return doc, err
	}
	for _, comment := range doc.Comments {
		if err := comment.Validate(); err != nil {
			return doc, err
		}
	}
	return doc, nil
}
