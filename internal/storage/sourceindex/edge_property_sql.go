package sourceindex

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

type propertyEpoch struct {
	observed                             map[string]uint64
	Generation, Through, RelationThrough uint64
	Ontology, Definitions, Publication   string
	Catalog                              driver.EdgePropertyCatalog
	Sources                              driver.CheckpointSources
}

func (d Dialect) propertyEpoch(ctx context.Context, sqlTx SQL, inc string, at uint64) (propertyEpoch, bool, error) {
	var e propertyEpoch
	var gen, end, relEnd string
	var catalog, providers []byte
	b := bindings{d: d}
	where := " WHERE incarnation=" + b.add(inc) + " AND generation<=" + b.add(d.revision(at))
	err := sqlTx.QueryRowContext(ctx, "SELECT CAST(generation AS TEXT),CAST(through_revision AS TEXT),CAST(relation_through AS TEXT),ontology_digest,definitions_digest,publication_digest,catalog,providers FROM "+d.table("edge_property_epochs")+where+" ORDER BY generation DESC LIMIT 1", b.args...).Scan(&gen, &end, &relEnd, &e.Ontology, &e.Definitions, &e.Publication, &catalog, &providers)
	if errors.Is(err, sql.ErrNoRows) {
		return e, false, nil
	}
	if err != nil {
		return e, false, err
	}
	if e.Generation, err = strconv.ParseUint(gen, 10, 64); err != nil {
		return e, false, err
	}
	if e.Through, err = strconv.ParseUint(end, 10, 64); err != nil {
		return e, false, err
	}
	if e.RelationThrough, err = strconv.ParseUint(relEnd, 10, 64); err != nil {
		return e, false, err
	}
	dec := json.NewDecoder(bytes.NewReader(catalog))
	dec.UseNumber()
	if err = dec.Decode(&e.Catalog); err != nil {
		return e, false, err
	}
	// Older epochs encoded the complete inventory as an unpartitioned map.
	// Those epochs retain exact-generation reads until explicitly rebuilt.
	if len(providers) > 0 && providers[0] == '[' {
		var source []driver.CheckpointSources
		if err := json.Unmarshal(providers, &source); err != nil || len(source) != 1 || source[0].Metadata == nil {
			return e, false, driver.ErrUnsupported
		}
		e.Sources = source[0]
	} else if err := json.Unmarshal(providers, &e.Sources.Contributors); err != nil {
		return e, false, err
	}
	digest, err := e.Catalog.Digest()
	if err != nil || digest != e.Definitions || !digestOK(e.Ontology) || e.Publication != "" && !digestOK(e.Publication) {
		return e, false, fmt.Errorf("%w: invalid persisted edge index definition", driver.ErrUnsupported)
	}
	return e, true, nil
}

func (d Dialect) propertyProviders(ctx context.Context, q SQL) (map[string]uint64, error) {
	rows, err := q.QueryContext(ctx, "SELECT key,CAST(generation AS TEXT) FROM "+d.table("checkpoints"))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]uint64{}
	for rows.Next() {
		var ns, gen string
		if err := rows.Scan(&ns, &gen); err != nil {
			return nil, err
		}
		v, err := strconv.ParseUint(gen, 10, 64)
		if err != nil {
			return nil, err
		}
		out[ns] = v
	}
	return out, rows.Err()
}

// FencePropertyInventory also authenticates absence: the table lock excludes
// a checkpoint writer introducing an unlisted namespace before publication.
func (d Dialect) FencePropertyInventory(ctx context.Context, tx SQL, expected map[string]uint64) error {
	if d == Postgres {
		if _, err := tx.ExecContext(ctx, "LOCK TABLE plug_postgres.checkpoints IN SHARE MODE"); err != nil {
			return err
		}
	}
	gens, err := d.propertyProviders(ctx, tx)
	if err != nil {
		return err
	}
	return CheckGenerations(expected, gens)
}

func (d Dialect) readPropertyEpoch(ctx context.Context, tx SQL, meta driver.Meta, at uint64, digest string) (propertyEpoch, error) {
	e, ok, err := d.propertyEpoch(ctx, tx, meta.Incarnation, at)
	if err != nil {
		return e, err
	}
	if !ok || e.Through < at || e.Ontology != digest {
		return e, fmt.Errorf("%w: no matching edge index certificate", driver.ErrUnsupported)
	}
	gens, err := d.propertyProviders(ctx, tx)
	if err != nil {
		return e, err
	}
	if err := d.checkPropertySources(ctx, tx, e.Sources, gens, nil, false); err != nil {
		return e, err
	}
	for key, v := range e.Sources.Contributors {
		gens[key] = v
	}
	e.observed = gens
	return e, nil
}

func (d Dialect) PropertyCoverage(ctx context.Context, tx SQL, meta driver.Meta, at uint64, digest string, requireRelations bool) (driver.EdgePropertyCertificate, error) {
	e, err := d.readPropertyEpoch(ctx, tx, meta, at, digest)
	if err != nil {
		return driver.EdgePropertyCertificate{}, err
	}
	if requireRelations && at > e.RelationThrough {
		return driver.EdgePropertyCertificate{}, driver.ErrUnsupported
	}
	return e.certificate(meta, at), nil
}

func (e propertyEpoch) certificate(meta driver.Meta, at uint64) driver.EdgePropertyCertificate {
	return driver.EdgePropertyCertificate{ObservedInventory: e.observed, PublicationDigest: e.Publication, StoreID: meta.StoreID, Incarnation: meta.Incarnation, Revision: model.Natural64(at), Generation: model.Natural64(e.Generation), OntologyDigest: e.Ontology, DefinitionsDigest: e.Definitions, ProviderGenerations: e.Sources.Contributors, Metadata: e.Sources.Metadata}
}

// PropertyInstallation reads the exact persisted epoch, even when its current
// coverage interval or provider inputs have expired. No data lookup uses it.
func (d Dialect) PropertyInstallation(ctx context.Context, tx SQL, meta driver.Meta, at uint64, digest string, generation model.Revision) (driver.EdgePropertyCertificate, error) {
	g, err := generation.Uint64()
	if err != nil || g == 0 || g > at {
		return driver.EdgePropertyCertificate{}, driver.ErrUnsupported
	}
	e, ok, err := d.propertyEpoch(ctx, tx, meta.Incarnation, g)
	if err != nil {
		return driver.EdgePropertyCertificate{}, err
	}
	if !ok || e.Generation != g || e.Ontology != digest || e.Publication == "" {
		return driver.EdgePropertyCertificate{}, driver.ErrUnsupported
	}
	return e.certificate(meta, at), nil
}

func (d Dialect) LookupProperty(ctx context.Context, tx SQL, meta driver.Meta, at uint64, q driver.EdgePropertyQuery) ([]driver.EdgePropertyMatch, bool, error) {
	e, err := d.readPropertyEpoch(ctx, tx, meta, at, q.OntologyDigest)
	if err != nil {
		return nil, false, err
	}
	if q.Relation != "" && at > e.RelationThrough {
		return nil, false, driver.ErrUnsupported
	}
	k, err := QueryBucket(e.Catalog, q)
	if err != nil {
		return nil, false, err
	}
	hash := sha256.Sum256([]byte(k))
	b := bindings{d: d}
	where := "incarnation=" + b.add(meta.Incarnation) + " AND generation=" + b.add(d.revision(e.Generation)) + " AND bucket_hash=" + b.add(hash[:]) + " AND bucket=" + b.add([]byte(k)) + " AND start_revision<=" + b.add(d.revision(at)) + " AND (end_revision IS NULL OR end_revision>" + b.add(d.revision(at)) + ")"
	if q.Source != nil {
		where += " AND source_id=" + b.add([]byte(q.Source.ID))
	}
	if q.SourceAfter != nil {
		if err := propertyRef(*q.SourceAfter); err != nil {
			return nil, false, err
		}
		where += " AND source_id>" + b.add([]byte(q.SourceAfter.ID))
	}
	if q.Target != nil {
		where += " AND target_id=" + b.add([]byte(q.Target.ID))
	}
	limit := b.add(q.Limit + 1)
	rows, err := tx.QueryContext(ctx, "SELECT DISTINCT source_id,target_id FROM "+d.table("edge_property_facts")+" WHERE "+where+" ORDER BY source_id,target_id LIMIT "+limit, b.args...)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	var out []driver.EdgePropertyMatch
	for rows.Next() {
		var s, t string
		if err := rows.Scan(&s, &t); err != nil {
			return nil, false, err
		}
		if len(out) == q.Limit {
			return out, true, nil
		}
		out = append(out, driver.EdgePropertyMatch{Source: model.RefByID(s, model.Natural64(0)), Target: model.RefByID(t, model.Natural64(0))})
	}
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	return out, false, nil
}

// Executed after record publication inside the same commit. Compare the
// complete supplied anchor inventory against actual durable final images.
func (d Dialect) verifyPropertyBuild(ctx context.Context, tx SQL, build *driver.EdgePropertyBuild) error {
	query := "SELECT r.key,r.data FROM records r JOIN objects o ON o.key=r.key WHERE o.kind IN ('bead','edge')"
	if d == Postgres {
		query = "SELECT key,body FROM plug_postgres.records WHERE kind IN ('bead','edge') AND NOT deleted"
	}
	rows, err := tx.QueryContext(ctx, query)
	if err != nil {
		return err
	}
	defer rows.Close()
	pending := OrdinaryBuild(build)
	for rows.Next() {
		var id string
		var raw []byte
		if err := rows.Scan(&id, &raw); err != nil {
			return err
		}
		if d == SQLite {
			var r driver.Record
			if err := json.Unmarshal(raw, &r); err != nil {
				return err
			}
			raw = r.Body
		}
		if err := VerifyImage(pending, id, raw); err != nil {
			return err
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if len(pending) != 0 {
		return fmt.Errorf("%w: edge index build contains nonexistent anchors", driver.ErrUnsupported)
	}
	return nil
}

// PublishProperties runs once per graph publication under the Head fence.
// A generation's through_revision advances only after all affected rows have
// been replaced, so an older binary cannot inadvertently extend coverage.
func (d Dialect) PublishProperties(ctx context.Context, tx SQL, meta driver.Meta, at uint64, stage *PropertyStage, records map[string]*driver.Record, identities map[string]driver.Record, decls map[string]Declaration, writes map[string]driver.Checkpoint) error {
	head, err := meta.Head.Uint64()
	if err != nil {
		return err
	}
	build := stage.Build
	if build == nil {
		var found int
		b := bindings{d: d}
		err := tx.QueryRowContext(ctx, "SELECT 1 FROM "+d.table("edge_property_epochs")+" WHERE incarnation="+b.add(meta.Incarnation)+" LIMIT 1", b.args...).Scan(&found)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
	}
	e, ok, err := d.propertyEpoch(ctx, tx, meta.Incarnation, head)
	if err != nil {
		return err
	}
	var sources []driver.EdgePropertySource
	if build != nil {
		if err := build.Base.Check(meta); err != nil {
			return err
		}
		if err := d.verifyPropertyBuild(ctx, tx, build); err != nil {
			return err
		}
		// PostgreSQL Head serializes graph commits, while checkpoint-only
		// saves can insert an entirely new namespace. Fence that inventory
		// through commit; the other SQL backend already holds BEGIN IMMEDIATE.
		if d == Postgres {
			if _, err := tx.ExecContext(ctx, "LOCK TABLE plug_postgres.checkpoints IN SHARE MODE"); err != nil {
				return err
			}
		}
		gens, err := d.propertyProviders(ctx, tx)
		if err != nil {
			return err
		}
		for ns, w := range writes {
			gens[ns] = w.Generation
		}
		sourcesByOwner := driver.CheckpointSources{Contributors: build.ProviderGenerations, Metadata: build.Metadata}
		if err := CheckGenerations(sourcesByOwner.Complete(), gens); err != nil {
			return err
		}
		if err := d.checkPropertySources(ctx, tx, sourcesByOwner, gens, writes, true); err != nil {
			return err
		}
		defs, err := build.Catalog.Digest()
		if err != nil {
			return err
		}
		e = propertyEpoch{Generation: at, Through: at, RelationThrough: at, Ontology: build.OntologyDigest, Definitions: defs, Publication: build.PublicationDigest, Catalog: build.Catalog, Sources: sourcesByOwner}
		catalog, err := json.Marshal(e.Catalog)
		if err != nil {
			return err
		}
		var wire any = e.Sources.Contributors
		if e.Sources.Metadata != nil {
			wire = []driver.CheckpointSources{e.Sources}
		}
		providers, err := json.Marshal(wire)
		if err != nil {
			return err
		}
		if err = d.insertRows(ctx, tx, "edge_property_epochs", []string{"incarnation", "generation", "through_revision", "relation_through", "ontology_digest", "definitions_digest", "publication_digest", "catalog", "providers"}, [][]any{{meta.Incarnation, d.revision(at), d.revision(at), d.revision(at), e.Ontology, defs, e.Publication, catalog, providers}}); err != nil {
			return err
		}
		if err := d.publishScopeReady(ctx, tx, meta.Incarnation, at, build.ScopeReady); err != nil {
			return err
		}
		sources = build.Sources
		if HasRelationIndexes(e.Catalog) {
			var states [][]any
			for _, s := range sources {
				if token := EndpointKey(s); s.Namespace == "" && token != "" {
					states = append(states, []any{meta.Incarnation, d.revision(at), []byte(key(s.Anchor)), []byte(token)})
				}
			}
			if err := d.insertRows(ctx, tx, "edge_property_endpoints", []string{"incarnation", "generation", "anchor_key", "admission"}, states); err != nil {
				return err
			}
		}
	} else if ok {
		if e.Through != head {
			return fmt.Errorf("%w: gapped edge property coverage", driver.ErrUnsupported)
		}
		relationReady := e.RelationThrough == head
		for id, r := range records {
			if r == nil && identities[id].Kind == "bead" && HasRelationIndexes(e.Catalog) {
				relationReady = false
			}
			b := bindings{d: d}
			end := b.add(d.revision(at))
			where := "incarnation=" + b.add(meta.Incarnation) + " AND generation=" + b.add(d.revision(e.Generation)) + " AND namespace=" + b.add([]byte{}) + " AND anchor_key=" + b.add([]byte(id)) + " AND end_revision IS NULL"
			if _, err = tx.ExecContext(ctx, "UPDATE "+d.table("edge_property_facts")+" SET end_revision="+end+" WHERE "+where, b.args...); err != nil {
				return err
			}
			if r == nil || r.Kind != "bead" && r.Kind != "edge" {
				continue
			}
			s, err := stage.ChangeSource(*r, decls[id])
			if err != nil {
				return err
			}
			if relationReady && r.Kind == "bead" && HasRelationIndexes(e.Catalog) {
				check := bindings{d: d}
				where := "incarnation=" + check.add(meta.Incarnation) + " AND generation=" + check.add(d.revision(e.Generation)) + " AND anchor_key=" + check.add([]byte(id))
				var token string
				err := tx.QueryRowContext(ctx, "SELECT admission FROM "+d.table("edge_property_endpoints")+" WHERE "+where, check.args...).Scan(&token)
				if err != nil && !errors.Is(err, sql.ErrNoRows) {
					return err
				}
				if err != nil || token != EndpointKey(s) {
					relationReady = false
				}
			}
			sources = append(sources, s)
		}
		b := bindings{d: d}
		end := b.add(d.revision(at))
		if relationReady {
			e.RelationThrough = at
		}
		relEnd := b.add(d.revision(e.RelationThrough))
		where := "incarnation=" + b.add(meta.Incarnation) + " AND generation=" + b.add(d.revision(e.Generation))
		if _, err = tx.ExecContext(ctx, "UPDATE "+d.table("edge_property_epochs")+" SET through_revision="+end+",relation_through="+relEnd+" WHERE "+where, b.args...); err != nil {
			return err
		}
	} else {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	columns := []string{"incarnation", "generation", "namespace", "anchor_key", "start_revision", "bucket_hash", "bucket", "source_id", "target_id"}
	var batch [][]any
	for _, s := range sources {
		facts, err := SourceFacts(e.Catalog, s)
		if err != nil {
			return err
		}
		for f := range facts {
			h := sha256.Sum256([]byte(f.Bucket))
			batch = append(batch, []any{meta.Incarnation, d.revision(e.Generation), []byte(s.Namespace), []byte(key(s.Anchor)), d.revision(at), h[:], []byte(f.Bucket), []byte(f.Source), []byte(f.Target)})
			if len(batch) == 100 {
				if err := d.insertRows(ctx, tx, "edge_property_facts", columns, batch); err != nil {
					return err
				}
				batch = batch[:0]
			}
		}
	}
	return d.insertRows(ctx, tx, "edge_property_facts", columns, batch)
}

// Read a payload only after its namespace matches an admitted metadata owner.
// Pin the generation in the same SQL statement for READ COMMITTED writers.
func (d Dialect) checkPropertySources(ctx context.Context, tx SQL, s driver.CheckpointSources, gens map[string]uint64, writes map[string]driver.Checkpoint, all bool) error {
	return CheckCheckpointSources(s, gens, all, func(key string, gen uint64) ([]byte, error) {
		if staged, ok := writes[key]; ok {
			if staged.Generation != gen {
				return nil, driver.ErrCheckpointConflict
			}
			return staged.Payload, nil
		}
		b := bindings{d: d}
		where := "key=" + b.add(d.key(key)) + " AND generation=" + b.add(d.revision(gen)) + " AND length(payload)<=" + b.add(driver.SourcePlaneMaxPlanBytes)
		var raw []byte
		err := tx.QueryRowContext(ctx, "SELECT payload FROM "+d.table("checkpoints")+" WHERE "+where, b.args...).Scan(&raw)
		if errors.Is(err, sql.ErrNoRows) {
			return nil, driver.ErrCheckpointConflict
		}
		return raw, err
	})
}

func scopeReadyKey(key driver.ScopeReadyKey) []byte {
	raw, _ := json.Marshal(key)
	return raw
}

func (d Dialect) publishScopeReady(ctx context.Context, tx SQL, incarnation string, at uint64, scopes []driver.ScopeReadyProjection) error {
	const chunk = 100
	columns := []string{"incarnation", "generation", "scope_key", "rank", "member_id", "member_type", "default_excluded"}
	for _, scope := range scopes {
		key := scopeReadyKey(scope.ScopeReadyKey)
		if err := d.insertRows(ctx, tx, "scope_ready_scopes", []string{"incarnation", "generation", "scope_key", "member_count", "max_depth"}, [][]any{{incarnation, d.revision(at), key, scope.Members, scope.Depth}}); err != nil {
			return err
		}
		rows := make([][]any, 0, chunk)
		for i, entry := range scope.Entries {
			excluded := 0
			if entry.DefaultExcluded {
				excluded = 1
			}
			rows = append(rows, []any{incarnation, d.revision(at), key, i + 1, []byte(entry.ID), []byte(entry.Type), excluded})
			if len(rows) == chunk {
				if err := d.insertRows(ctx, tx, "scope_ready_order", columns, rows); err != nil {
					return err
				}
				rows = rows[:0]
			}
		}
		if err := d.insertRows(ctx, tx, "scope_ready_order", columns, rows); err != nil {
			return err
		}
	}
	return nil
}

// The rank range uses the scope's primary key. SQL counts operate on the
// same certified rows without returning the selected issue IDs or bodies.
func (d Dialect) SelectScopeReady(ctx context.Context, tx SQL, meta driver.Meta, at uint64, q driver.ScopeReadyQuery) (driver.ScopeReadyPage, error) {
	var out driver.ScopeReadyPage
	if !digestOK(q.PublicationDigest) || q.After < 0 || q.Limit < 1 || q.Limit > 1000 {
		return out, driver.ErrUnsupported
	}
	e, err := d.readPropertyEpoch(ctx, tx, meta, at, q.OntologyDigest)
	if err != nil {
		return out, err
	}
	if e.Generation != at || e.Publication != q.PublicationDigest || e.RelationThrough < at {
		return out, driver.ErrUnsupported
	}
	b := bindings{d: d}
	prefix := "incarnation=" + b.add(meta.Incarnation) + " AND generation=" + b.add(d.revision(at)) + " AND scope_key=" + b.add(scopeReadyKey(q.Key))
	var members, depth int
	err = tx.QueryRowContext(ctx, "SELECT member_count,max_depth FROM "+d.table("scope_ready_scopes")+" WHERE "+prefix, b.args...).Scan(&members, &depth)
	if errors.Is(err, sql.ErrNoRows) {
		return out, driver.ErrUnsupported
	}
	if err != nil {
		return out, err
	}
	if members > q.MaxCandidates || members > q.MaxWork || depth > q.MaxDepth {
		return out, driver.ErrDescendantFilterLimit{Limit: min(q.MaxCandidates, q.MaxWork)}
	}
	where := prefix
	if len(q.Types) == 0 {
		where += " AND default_excluded=0"
	} else {
		where += " AND member_type IN (" + d.scopeReadyFilter(&b, q.Types) + ")"
	}
	for _, refs := range [][]string{q.Resources, q.Allowed} {
		if len(refs) != 0 {
			where += " AND member_id IN (" + d.scopeReadyFilter(&b, refs) + ")"
		}
	}
	order := d.table("scope_ready_order")
	if q.Grouped {
		rows, err := tx.QueryContext(ctx, "SELECT member_type,COUNT(*) FROM "+order+" WHERE "+where+" GROUP BY member_type", b.args...)
		if err != nil {
			return out, err
		}
		defer rows.Close()
		out.Groups = map[string]int{}
		for rows.Next() {
			var typ string
			var count int
			if err := rows.Scan(&typ, &count); err != nil {
				return driver.ScopeReadyPage{}, err
			}
			out.Groups[typ] = count
		}
		return out, rows.Err()
	}
	where += " AND rank>" + b.add(q.After)
	rows, err := tx.QueryContext(ctx, "SELECT rank,member_id FROM "+order+" WHERE "+where+" ORDER BY rank LIMIT "+b.add(q.Limit+1), b.args...)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		var rank int64
		var id string
		if err := rows.Scan(&rank, &id); err != nil {
			return driver.ScopeReadyPage{}, err
		}
		if len(out.IDs) == q.Limit {
			out.More = true
			break
		}
		out.LastRank = rank
		out.IDs = append(out.IDs, id)
	}
	return out, rows.Err()
}

func (d Dialect) scopeReadyFilter(b *bindings, values []string) string {
	if len(values) <= 32 {
		params := make([]string, 0, len(values))
		for _, value := range values {
			params = append(params, b.add([]byte(value)))
		}
		return strings.Join(params, ",")
	}
	raw, _ := json.Marshal(values)
	arg := b.add(string(raw))
	if d == Postgres {
		return "SELECT convert_to(value, 'UTF8') FROM jsonb_array_elements_text(CAST(" + arg + " AS jsonb))"
	}
	return "SELECT CAST(value AS BLOB) FROM json_each(" + arg + ")"
}
