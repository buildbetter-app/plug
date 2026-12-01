package sourceindex

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

type propertyEpoch struct {
	observed                             map[string]uint64
	receiptProgress                      *ReceiptProgress
	closureThrough                       uint64
	Generation, Through, RelationThrough uint64
	ClosureThrough, RankThrough          uint64
	ReadySourceID                        string
	Ontology, Definitions, Publication   string
	Catalog                              driver.EdgePropertyCatalog
	Sources                              driver.CheckpointSources
}

func (d Dialect) propertyEpoch(ctx context.Context, sqlTx SQL, inc string, at uint64) (propertyEpoch, bool, error) {
	var e propertyEpoch
	var gen, end, relEnd, closureEnd, rankEnd string
	var catalog, providers []byte
	b := bindings{d: d}
	// Legacy epochs certify their install revision only. Both reads and
	// subsequent writes must see the same persisted current intervals.
	query := "SELECT CAST(e.generation AS TEXT),CAST(e.through_revision AS TEXT),CAST(e.relation_through AS TEXT)," +
		"e.ontology_digest,e.definitions_digest,e.publication_digest,e.catalog,e.providers," +
		"CAST(COALESCE(s.closure_through,e.generation) AS TEXT),COALESCE(CAST(s.rank_through AS TEXT),'0'),COALESCE(s.source_id,'') " +
		"FROM " + d.table("edge_property_epochs") + " e LEFT JOIN " + d.readyEpochs(ctx) + " s " +
		"ON s.incarnation=e.incarnation AND s.generation=e.generation WHERE e.incarnation=" + b.add(inc) +
		" AND e.generation<=" + b.add(d.revision(at)) + " ORDER BY e.generation DESC LIMIT 1"
	err := sqlTx.QueryRowContext(ctx, query, b.args...).Scan(&gen, &end, &relEnd, &e.Ontology, &e.Definitions, &e.Publication, &catalog, &providers, &closureEnd, &rankEnd, &e.ReadySourceID)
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
	if e.ClosureThrough, err = strconv.ParseUint(closureEnd, 10, 64); err != nil {
		return e, false, err
	}
	if e.RankThrough, err = strconv.ParseUint(rankEnd, 10, 64); err != nil {
		return e, false, err
	}
	if e.ClosureThrough < e.Generation || e.ClosureThrough > e.Through || e.RankThrough > e.ClosureThrough {
		return e, false, fmt.Errorf("%w: invalid persisted scope index interval", driver.ErrUnsupported)
	}
	dec := json.NewDecoder(bytes.NewReader(catalog))
	dec.UseNumber()
	if err = dec.Decode(&e.Catalog); err != nil {
		return e, false, err
	}
	// Older epochs encoded the complete inventory as an unpartitioned map.
	// Those epochs retain exact-generation reads until explicitly rebuilt.
	if len(providers) > 0 && providers[0] == '[' {
		var source []propertyProviderState
		if err := json.Unmarshal(providers, &source); err != nil || len(source) != 1 || source[0].Metadata == nil && source[0].ClosureThrough == 0 {
			return e, false, driver.ErrUnsupported
		}
		e.Sources, e.receiptProgress = source[0].CheckpointSources, source[0].ReceiptProgress
		e.closureThrough = source[0].ClosureThrough
	} else if err := json.Unmarshal(providers, &e.Sources.Contributors); err != nil {
		return e, false, err
	}
	digest, err := e.Catalog.Digest()
	if err != nil || digest != e.Definitions || !digestOK(e.Ontology) || e.Publication != "" && !digestOK(e.Publication) ||
		e.closureThrough != 0 && (e.closureThrough < e.Generation || e.closureThrough > e.Through) {
		return e, false, fmt.Errorf("%w: invalid persisted edge index definition", driver.ErrUnsupported)
	}
	return e, true, nil
}

// CurrentCheckpointGenerations reads head and the complete physical
// checkpoint inventory in one statement snapshot, including an empty inventory.
func (d Dialect) CurrentCheckpointGenerations(ctx context.Context, q SQL) (driver.Meta, map[string]uint64, error) {
	var meta driver.Meta
	query := "SELECT m.store_id,m.incarnation,m.schema_version,CAST(m.head AS TEXT),CAST(m.history_floor AS TEXT),c.key,CAST(c.generation AS TEXT)" +
		" FROM " + d.table("meta") + " m LEFT JOIN " + d.table("checkpoints") + " c ON TRUE WHERE m.singleton"
	rows, err := q.QueryContext(ctx, query)
	if err != nil {
		return meta, nil, err
	}
	defer rows.Close()
	generations := map[string]uint64{}
	for rows.Next() {
		var key, generation sql.NullString
		var head, floor string
		if err := rows.Scan(&meta.StoreID, &meta.Incarnation, &meta.SchemaVersion, &head, &floor, &key, &generation); err != nil {
			return driver.Meta{}, nil, err
		}
		h, headErr := strconv.ParseUint(head, 10, 64)
		f, floorErr := strconv.ParseUint(floor, 10, 64)
		if headErr != nil || floorErr != nil || f > h {
			return driver.Meta{}, nil, driver.ErrUnsupported
		}
		meta.Head, meta.HistoryFloor, meta.State = model.Natural64(h), model.Natural64(f), "ready"
		if !key.Valid && !generation.Valid {
			continue
		}
		g, err := strconv.ParseUint(generation.String, 10, 64)
		if !key.Valid || driver.ValidateCheckpointKey(key.String) != nil || err != nil || g == 0 {
			return driver.Meta{}, nil, driver.ErrCheckpointConflict
		}
		generations[key.String] = g
	}
	if err := rows.Err(); err != nil {
		return driver.Meta{}, nil, err
	}
	if meta.State != "ready" {
		return driver.Meta{}, nil, driver.ErrUnsupported
	}
	return meta, generations, nil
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

// LockPropertyInventory takes the PostgreSQL checkpoint inventory gate in
// SHARE mode through transaction end. Every checkpoint writer takes at least
// ROW EXCLUSIVE on the same table, so SHARE excludes any concurrent insertion
// of an unlisted namespace and any generation change. A caller must acquire
// the gate before it locks any record row: the driver's canonical order is
// checkpoint key advisory locks, then this table gate, then record rows. The
// other SQL backend already serializes writers with BEGIN IMMEDIATE.
func (d Dialect) LockPropertyInventory(ctx context.Context, tx SQL) error {
	if d != Postgres {
		return nil
	}
	_, err := tx.ExecContext(ctx, "LOCK TABLE plug_postgres.checkpoints IN SHARE MODE")
	return err
}

// FencePropertyInventory also authenticates absence: the table lock excludes
// a checkpoint writer introducing an unlisted namespace before publication.
func (d Dialect) FencePropertyInventory(ctx context.Context, tx SQL, expected map[string]uint64) error {
	if err := d.LockPropertyInventory(ctx, tx); err != nil {
		return err
	}
	gens, err := d.propertyProviders(ctx, tx)
	if err != nil {
		return err
	}
	return CheckGenerations(expected, gens)
}

// PropertyEpochCache belongs to one immutable SQL read snapshot. The reader
// serializes access and clears it before closing or replacing the transaction.
type PropertyEpochCache struct {
	epoch      *propertyEpoch
	readyTable string
	done       <-chan struct{}
}

func NewPropertyEpochCache(ctx context.Context) *PropertyEpochCache {
	return &PropertyEpochCache{done: ctx.Done()}
}

func (c *PropertyEpochCache) Clear() {
	if c != nil {
		c.epoch = nil
	}
}

func (c *PropertyEpochCache) read(ctx context.Context, d Dialect, tx SQL, meta driver.Meta, at uint64, digest string) (propertyEpoch, error) {
	if err := ctx.Err(); err != nil {
		return propertyEpoch{}, err
	}
	if c == nil {
		return d.readPropertyEpoch(ctx, tx, meta, at, digest)
	}
	select {
	case <-c.done:
		return propertyEpoch{}, sql.ErrTxDone
	default:
	}
	// Legacy SQLite reads can opt out of the ready epoch table.
	readyTable := d.readyEpochs(ctx)
	if c.epoch != nil && c.epoch.Ontology == digest && c.readyTable == readyTable {
		return *c.epoch, nil
	}
	e, err := d.readPropertyEpoch(ctx, tx, meta, at, digest)
	if err == nil {
		c.epoch, c.readyTable = &e, readyTable
	}
	return e, err
}

func (d Dialect) readPropertyEpoch(ctx context.Context, tx SQL, meta driver.Meta, at uint64, digest string) (propertyEpoch, error) {
	driver.ReportReadWork(ctx, driver.ReadEdgePropertyEpochs, 1)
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
	observedSources := e.Sources
	if p := e.receiptProgress; p != nil {
		if !p.Covers(e.certificate(meta, at)) {
			return e, driver.ErrCheckpointConflict
		}
		observedSources.Contributors = maps.Clone(e.Sources.Contributors)
		observedSources.Contributors[p.Namespace] = p.Through
	}
	if err := d.checkPropertySources(ctx, tx, observedSources, gens, nil, false); err != nil {
		return e, err
	}
	for key := range e.Sources.Contributors {
		if _, present := gens[key]; !present {
			gens[key] = 0
		}
	}
	e.observed = gens
	return e, nil
}

func (d Dialect) PropertyCoverage(ctx context.Context, tx SQL, meta driver.Meta, at uint64, digest string, requireRelations bool) (driver.EdgePropertyCertificate, error) {
	return (*PropertyEpochCache)(nil).PropertyCoverage(ctx, d, tx, meta, at, digest, requireRelations)
}

func (c *PropertyEpochCache) PropertyCoverage(ctx context.Context, d Dialect, tx SQL, meta driver.Meta, at uint64, digest string, requireRelations bool) (driver.EdgePropertyCertificate, error) {
	e, err := c.read(ctx, d, tx, meta, at, digest)
	if err != nil {
		return driver.EdgePropertyCertificate{}, err
	}
	if requireRelations && at > e.RelationThrough {
		return driver.EdgePropertyCertificate{}, driver.ErrUnsupported
	}
	cert := e.certificate(meta, at)
	if requireRelations {
		cert = e.coverageCertificate(meta, at)
	}
	if c != nil {
		// A caller can retain and edit the certificate after the reader
		// unlocks. Its maps and catalog policy must stay detached.
		cert.ObservedInventory = maps.Clone(cert.ObservedInventory)
		cert.ProviderGenerations = maps.Clone(cert.ProviderGenerations)
		cert.Metadata = cert.Metadata.Clone()
		cert.EndpointStatus = cert.EndpointStatus.Clone()
	}
	return cert, nil
}

func (e propertyEpoch) certificate(meta driver.Meta, at uint64) driver.EdgePropertyCertificate {
	return driver.EdgePropertyCertificate{ClosureThrough: model.Natural64(e.ClosureThrough), ObservedInventory: e.observed, PublicationDigest: e.Publication, StoreID: meta.StoreID, Incarnation: meta.Incarnation, Revision: model.Natural64(at), Generation: model.Natural64(e.Generation), OntologyDigest: e.Ontology, DefinitionsDigest: e.Definitions, ProviderGenerations: e.Sources.Contributors, Metadata: e.Sources.Metadata}
}

func (e propertyEpoch) coverageCertificate(meta driver.Meta, at uint64) driver.EdgePropertyCertificate {
	c := e.certificate(meta, at)
	if e.closureThrough >= at && e.closureThrough != 0 {
		c.ClosureThrough = c.Revision
		c.EndpointStatus = e.Catalog.EndpointStatus
	}
	if e.receiptProgress == nil || !e.receiptProgress.Covers(c) {
		return c
	}
	c.ProviderGenerations = maps.Clone(c.ProviderGenerations)
	c.ProviderGenerations[e.receiptProgress.Namespace] = e.receiptProgress.Through
	c.ReceiptProgress = &driver.EdgePropertyReceiptProgress{
		StoreID: e.receiptProgress.StoreID, Incarnation: e.receiptProgress.Incarnation,
		PublicationDigest: e.receiptProgress.Publication, Installation: e.receiptProgress.Installation,
		Namespace: e.receiptProgress.Namespace, Base: e.receiptProgress.Base, Through: e.receiptProgress.Through,
	}
	return c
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
	return (*PropertyEpochCache)(nil).LookupProperty(ctx, d, tx, meta, at, q)
}

func (c *PropertyEpochCache) LookupProperty(ctx context.Context, d Dialect, tx SQL, meta driver.Meta, at uint64, q driver.EdgePropertyQuery) ([]driver.EdgePropertyMatch, bool, error) {
	e, err := c.read(ctx, d, tx, meta, at, q.OntologyDigest)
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

// readMarker observes the final marker and any tombstone inside the graph
// commit transaction.
func (d Dialect) readMarker(ctx context.Context, tx SQL) (marker driver.Record, tombstoned bool, err error) {
	markerKey := key(model.RefByID(model.ScopeMigrationMarkerID, "0"))
	if d == Postgres {
		err = tx.QueryRowContext(ctx, "SELECT kind,revision::text,deleted FROM plug_postgres.records WHERE key=$1", d.key(markerKey)).
			Scan(&marker.Kind, &marker.Revision, &tombstoned)
		if errors.Is(err, sql.ErrNoRows) {
			err = nil
		}
		return
	}
	var raw []byte
	err = tx.QueryRowContext(ctx, "SELECT data FROM records WHERE key=?", markerKey).Scan(&raw)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		// SQLite removes the live row. Objects retain the kind, and versions
		// also capture a marker staged and deleted before its first publication.
		err = tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM objects WHERE key=? UNION ALL SELECT 1 FROM versions WHERE key=?)", markerKey, markerKey).Scan(&tombstoned)
	case err == nil:
		err = json.Unmarshal(raw, &marker)
	}
	return
}

// Compare the complete supplied anchor inventory against durable final images.
func (d Dialect) verifyPropertyBuild(ctx context.Context, tx SQL, build *driver.EdgePropertyBuild, cutover model.Revision) error {
	query := "SELECT r.key,r.data FROM records r JOIN objects o ON o.key=r.key WHERE o.kind IN ('bead','edge')"
	if d == Postgres {
		query = "SELECT key,body,kind,CASE WHEN kind='edge' THEN ref END,CASE WHEN kind='edge' THEN revision::text END FROM plug_postgres.records WHERE kind IN ('bead','edge') AND NOT deleted"
	}
	rows, err := tx.QueryContext(ctx, query)
	if err != nil {
		return err
	}
	defer rows.Close()
	pending := OrdinaryBuild(build)
	for rows.Next() {
		var id string
		var row driver.Record
		if d == SQLite {
			var raw []byte
			if err := rows.Scan(&id, &raw); err != nil {
				return err
			}
			if err := json.Unmarshal(raw, &row); err != nil {
				return err
			}
		} else {
			var ref []byte
			var revision sql.NullString
			if err := rows.Scan(&id, &row.Body, &row.Kind, &ref, &revision); err != nil {
				return err
			}
			if row.Kind == "edge" {
				if err := json.Unmarshal(ref, &row.Ref); err != nil {
					return err
				}
				row.Revision = model.Revision(revision.String)
			}
		}
		if err := VerifyImage(pending, id, row, cutover); err != nil {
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
	marker, tombstoned, err := d.readMarker(ctx, tx)
	if err != nil {
		return err
	}
	cutover, err := PropertyCutover(marker, tombstoned, build != nil)
	if err != nil {
		return err
	}
	if tombstoned || !cutover.IsZero() {
		for id, after := range records {
			// Both SQL writers retain the reference and immutable kind on deletes.
			if err := CheckImportedSourceEdgeMutation(identities[id], after); err != nil {
				return err
			}
		}
	}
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
		if err := d.verifyPropertyBuild(ctx, tx, build, cutover); err != nil {
			return err
		}
		// PostgreSQL Head serializes graph commits, while checkpoint-only
		// saves can insert an entirely new namespace. Fence that inventory
		// through commit. The PostgreSQL writer already took this gate before
		// staging record rows, so this acquisition is a same-transaction no-op
		// that keeps direct callers fenced.
		if err := d.LockPropertyInventory(ctx, tx); err != nil {
			return err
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
		if build.MaintainClosure {
			e.closureThrough = at
		}
		catalog, err := json.Marshal(e.Catalog)
		if err != nil {
			return err
		}
		providers, err := e.encodeProviders()
		if err != nil {
			return err
		}
		if err = d.insertRows(ctx, tx, "edge_property_epochs", []string{"incarnation", "generation", "through_revision", "relation_through", "ontology_digest", "definitions_digest", "publication_digest", "catalog", "providers"}, [][]any{{meta.Incarnation, d.revision(at), d.revision(at), d.revision(at), e.Ontology, defs, e.Publication, catalog, providers}}); err != nil {
			return err
		}
		if err := d.publishScopeReady(ctx, tx, meta.Incarnation, at, build); err != nil {
			return err
		}
		sources = build.Sources
		if HasRelationIndexes(e.Catalog) || build.ReadySource.ID != "" || e.closureThrough != 0 {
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
		// Only the protected builder can establish the topology and its source
		// overlay bindings. An ordinary write may continue an unbroken interval.
		var admissionSnapshot func() (ontology.Snapshot, error)
		sourceKey := key(model.RefByID(e.ReadySourceID, "0"))
		if _, replaced := records[sourceKey]; e.ReadySourceID != "" && !replaced && e.ClosureThrough == head && !changesScopeEdges(records, identities) {
			admissionSnapshot = sync.OnceValues(func() (ontology.Snapshot, error) { return d.readyOntology(ctx, tx, e) })
		}
		relationReady := e.RelationThrough == head
		closureReady := e.closureThrough != 0 && e.closureThrough == head
		for id, r := range records {
			if identities[id].Kind == "edge" || r != nil && r.Kind == "edge" || r == nil && identities[id].Kind == "bead" {
				closureReady = false
			}
		}
		overlayReady := closureReady
		for id, r := range records {
			if r == nil && identities[id].Kind == "bead" && (HasRelationIndexes(e.Catalog) || e.ReadySourceID != "") {
				relationReady = false
			}
			b := bindings{d: d}
			end := b.add(d.revision(at))
			where := "incarnation=" + b.add(meta.Incarnation) + " AND generation=" + b.add(d.revision(e.Generation)) + " AND namespace=" + b.add([]byte{}) + " AND anchor_key=" + b.add([]byte(id)) + " AND end_revision IS NULL"
			if _, err = tx.ExecContext(ctx, "UPDATE "+d.table("edge_property_facts")+" SET end_revision="+end+" WHERE "+where, b.args...); err != nil {
				return err
			}
			if r == nil || r.Kind != "bead" && r.Kind != "edge" || IsImportedSourceEdge(*r) {
				continue
			}
			s, err := stage.ChangeSource(*r, decls[id])
			if err != nil {
				return err
			}
			if r.Kind == "bead" && (HasRelationIndexes(e.Catalog) || e.ReadySourceID != "" || closureReady) {
				check := bindings{d: d}
				where := "incarnation=" + check.add(meta.Incarnation) + " AND generation=" + check.add(d.revision(e.Generation)) + " AND anchor_key=" + check.add([]byte(id))
				var token string
				err := tx.QueryRowContext(ctx, "SELECT admission FROM "+d.table("edge_property_endpoints")+" WHERE "+where, check.args...).Scan(&token)
				if err != nil && !errors.Is(err, sql.ErrNoRows) {
					return err
				}
				if err != nil {
					relationReady = false
					closureReady = false
				} else {
					// Either mechanism's own check may accept the change: the pure
					// status-class policy of a maintained closure, or the reconcile
					// against the protected ontology of a ready source.
					compatible := EndpointUnchanged(token, &s, e.Catalog.EndpointStatus, overlayReady)
					if !compatible {
						s, compatible = ReconcileEndpoint(token, s, *r, model.Natural64(at), admissionSnapshot)
					}
					if !compatible {
						relationReady = false
						closureReady = false
					}
				}
			}
			sources = append(sources, s)
		}
		b := bindings{d: d}
		end := b.add(d.revision(at))
		if relationReady {
			e.RelationThrough = at
			if admissionSnapshot != nil {
				if err := d.advanceReady(ctx, tx, meta.Incarnation, head, at, e, records, sources, admissionSnapshot); err != nil {
					return err
				}
			}
		}
		relEnd := b.add(d.revision(e.RelationThrough))
		query := "UPDATE " + d.table("edge_property_epochs") + " SET through_revision=" + end + ",relation_through=" + relEnd
		if closureReady {
			e.closureThrough = at
			providers, marshalErr := e.encodeProviders()
			if marshalErr != nil {
				return marshalErr
			}
			query += ",providers=" + b.add(providers)
		}
		where := "incarnation=" + b.add(meta.Incarnation) + " AND generation=" + b.add(d.revision(e.Generation))
		if _, err = tx.ExecContext(ctx, query+" WHERE "+where, b.args...); err != nil {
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
		if err == nil {
			driver.ReportCheckpointPayload(ctx, key)
		}
		return raw, err
	})
}

// ReceiptProgress is separate from the immutable installation inputs. Older
// binaries ignore it and continue to require exact contributor generations.
type propertyProviderState struct {
	driver.CheckpointSources
	ReceiptProgress *ReceiptProgress `json:"receiptProgress,omitempty"`
	ClosureThrough  uint64           `json:"closureThrough,omitempty"`
}

func (e propertyEpoch) encodeProviders() ([]byte, error) {
	if e.Sources.Metadata == nil && e.closureThrough == 0 {
		return json.Marshal(e.Sources.Contributors)
	}
	return json.Marshal([]propertyProviderState{{CheckpointSources: e.Sources, ReceiptProgress: e.receiptProgress, ClosureThrough: e.closureThrough}})
}

// VerifyReceiptPublication runs inside the checkpoint CAS under the same Head
// fence as an epoch installation. A gap leaves the old proof untouched.
func (d Dialect) VerifyReceiptPublication(ctx context.Context, tx SQL, meta driver.Meta, key string, before *driver.Checkpoint, next driver.Checkpoint) error {
	head, err := meta.Head.Uint64()
	if err != nil {
		return err
	}
	e, ok, err := d.propertyEpoch(ctx, tx, meta.Incarnation, head)
	if err != nil || !ok || e.Publication == "" || e.Sources.Metadata == nil {
		return err
	}
	expected, contributor := e.Sources.Contributors[key]
	if !contributor || key != driver.SourcePlaneWorkflowNamespaceV1 {
		return nil
	}
	cert := e.certificate(meta, head)
	if p := e.receiptProgress; p != nil {
		if !p.Covers(cert) {
			return nil
		}
		expected = p.Through
	}
	if next.Generation == 0 || expected != next.Generation-1 {
		return nil
	}
	if before == nil {
		before = &driver.Checkpoint{Generation: expected}
		if expected != 0 {
			b := bindings{d: d}
			where := " WHERE key=" + b.add(d.key(key)) + " AND generation=" + b.add(d.revision(expected))
			err := tx.QueryRowContext(ctx, "SELECT payload FROM "+d.table("checkpoints")+where, b.args...).Scan(&before.Payload)
			if err == nil {
				driver.ReportCheckpointPayload(ctx, key)
			}
			if errors.Is(err, sql.ErrNoRows) {
				return driver.ErrCheckpointConflict
			}
			if err != nil {
				return err
			}
		}
	}
	progress := AdvanceReceipt(cert, e.receiptProgress, *before, next)
	if progress == nil {
		return nil
	}
	e.receiptProgress = progress
	providers, err := e.encodeProviders()
	if err != nil {
		return err
	}
	b := bindings{d: d}
	query := "UPDATE " + d.table("edge_property_epochs") + " SET providers=" + b.add(providers) + " WHERE incarnation=" + b.add(meta.Incarnation) + " AND generation=" + b.add(d.revision(e.Generation)) + " AND publication_digest=" + b.add(e.Publication)
	result, err := tx.ExecContext(ctx, query, b.args...)
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err == nil && n != 1 {
		return driver.ErrCheckpointConflict
	}
	return err
}

func scopeReadyKey(key driver.ScopeReadyKey) []byte {
	raw, _ := json.Marshal(key)
	return raw
}

// EXPLAIN is opt-in request instrumentation. It uses the same connection,
// snapshot, statement and parameters as the read it observes.
func (d Dialect) queryScopeReady(ctx context.Context, tx SQL, q driver.ScopeReadyQuery, statement string, args ...any) (*sql.Rows, error) {
	if observe := driver.ScopeReadyPlanObserver(ctx); observe != nil {
		plan := driver.ScopeReadyPlan{Engine: "sqlite", Grouped: q.Grouped, Continuation: q.After != nil}
		if d == Postgres {
			plan.Engine = "postgres"
			var raw string
			if err := tx.QueryRowContext(ctx, "EXPLAIN (FORMAT JSON) "+statement, args...).Scan(&raw); err != nil {
				return nil, err
			}
			plan.Steps = []string{raw}
		} else {
			rows, err := tx.QueryContext(ctx, "EXPLAIN QUERY PLAN "+statement, args...)
			if err != nil {
				return nil, err
			}
			for rows.Next() {
				var id, parent, unused int
				var detail string
				if err := rows.Scan(&id, &parent, &unused, &detail); err != nil {
					rows.Close()
					return nil, err
				}
				plan.Steps = append(plan.Steps, detail)
			}
			if err := rows.Close(); err != nil {
				return nil, err
			}
			if err := rows.Err(); err != nil {
				return nil, err
			}
		}
		observe(plan)
	}
	return tx.QueryContext(ctx, statement, args...)
}

// SelectScopeReady runs directly over the live certified order projection.
// The projection generation is allowed to lag ordinary Head revisions when
// its rank interval was advanced atomically by the writer. Dynamic rows are
// deliberately rejected so callers fall back to the bounded domain path.
func (d Dialect) SelectScopeReady(ctx context.Context, tx SQL, meta driver.Meta, at uint64, q driver.ScopeReadyQuery) (driver.ScopeReadyPage, error) {
	var out driver.ScopeReadyPage
	now := driver.ScopeReadyTimeKey(q.Now)
	if now == "" || !digestOK(q.PublicationDigest) || q.Limit < 1 || q.Limit > 1000 {
		return out, driver.ErrUnsupported
	}
	if q.After != nil && !q.After.Valid() {
		return out, driver.ErrUnsupported
	}
	e, err := d.readPropertyEpoch(ctx, tx, meta, at, q.OntologyDigest)
	if err != nil {
		return out, err
	}
	if e.Publication != q.PublicationDigest || e.RankThrough != at || e.ClosureThrough < at || e.RelationThrough < at {
		return out, driver.ErrUnsupported
	}
	b := bindings{d: d}
	prefix := "incarnation=" + b.add(meta.Incarnation) + " AND generation=" + b.add(d.revision(e.Generation)) + " AND scope_key=" + b.add(scopeReadyKey(q.Key))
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
	live := d.table("scope_ready_live_order")
	dynamic := "SELECT 1 FROM " + live + " WHERE " + prefix + " AND dynamic<>0 LIMIT 1"
	var marker int
	if err := tx.QueryRowContext(ctx, dynamic, b.args...).Scan(&marker); err == nil {
		return out, driver.ErrUnsupported
	} else if !errors.Is(err, sql.ErrNoRows) {
		return out, err
	}
	// At the durable deadline a heartbeat may still hold the member. The
	// domain reader resolves it against the current overlay. Keep the page
	// and count parameter numbering independent of this point lookup.
	leaseBindings := bindings{d: d, args: append([]any(nil), b.args...)}
	expired := "SELECT 1 FROM " + live + " WHERE " + prefix + " AND lease_until<=" + leaseBindings.add(now) + " LIMIT 1"
	if err := tx.QueryRowContext(ctx, expired, leaseBindings.args...).Scan(&marker); err == nil {
		return out, driver.ErrUnsupported
	} else if !errors.Is(err, sql.ErrNoRows) {
		return out, err
	}
	// An empty intersection is conclusive only after the scope-wide readiness checks.
	ids := scopeReadyMembers(q.Resources, q.Allowed)
	if ids != nil && len(ids) == 0 {
		if q.Grouped {
			out.Groups = map[string]int{}
		}
		return out, nil
	}
	statement, args := d.scopeReadyStatement(meta.Incarnation, e.Generation, q, ids)
	rows, err := d.queryScopeReady(ctx, tx, q, statement, args...)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	if q.Grouped {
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
	for rows.Next() {
		var orderKey []byte
		var id string
		if err := rows.Scan(&orderKey, &id); err != nil {
			return driver.ScopeReadyPage{}, err
		}
		if len(out.IDs) == q.Limit {
			out.More = true
			break
		}
		out.IDs = append(out.IDs, id)
		out.Last = &driver.ScopeReadyPosition{OrderKey: append([]byte(nil), orderKey...), MemberID: id}
	}
	return out, rows.Err()
}

// Empty resource filters are unrestricted. An absent authority filter means
// project-wide access, while an explicitly empty one grants no member.
func scopeReadyMembers(resources, allowed []string) []string {
	finite, other := allowed, resources
	if len(resources) > 0 && (allowed == nil || len(resources) < len(allowed)) {
		finite, other = resources, allowed
	}
	if finite == nil {
		return nil
	}
	// Index the smaller restriction and keep malformed bytes out of SQLite's
	// JSON input. Replacing them with U+FFFD could grant a different member.
	matches := make(map[string]bool, len(finite))
	for _, id := range finite {
		if utf8.ValidString(id) && strings.IndexByte(id, 0) < 0 {
			matches[id] = len(other) == 0
		}
	}
	for _, id := range other {
		if _, ok := matches[id]; ok {
			matches[id] = true
		}
	}
	ids := make([]string, 0, len(matches))
	for _, id := range finite {
		if matches[id] {
			ids = append(ids, id)
			delete(matches, id)
		}
	}
	return ids
}

// Each small, finite visibility set bounds the number of point probes and the
// size of the SQL sort or aggregate. Large sets keep the scope-ordered path.
const maxScopeReadyPointProbes = 2048

func (d Dialect) scopeReadyStatement(incarnation string, generation uint64, q driver.ScopeReadyQuery, ids []string) (string, []any) {
	b := bindings{d: d}
	live := d.table("scope_ready_live_order")
	from := live
	point := len(ids) > 0 && len(ids) <= maxScopeReadyPointProbes
	var grantParam string
	if len(ids) != 0 {
		if d == Postgres {
			// pgx's bytea[] encoder treats each []byte as one scalar ID.
			members := make([][]byte, len(ids))
			for i, id := range ids {
				members[i] = []byte(id)
			}
			grantParam = b.add(members) + "::bytea[]"
		} else {
			raw, _ := json.Marshal(ids)
			grantParam = b.add(string(raw))
		}
	}
	identity := "incarnation=" + b.add(incarnation) + " AND generation=" + b.add(d.revision(generation)) + " AND scope_key=" + b.add(scopeReadyKey(q.Key))
	var conditions []string
	switch {
	case point && d == Postgres:
		// LIMIT 1 preserves the unique parameterized lookup even for generic
		// plans. Test rank and eligibility outside it so neither the page nor
		// group index can turn a point probe into a scope range scan.
		from = "unnest(" + grantParam + ") AS grants(id) CROSS JOIN LATERAL (" +
			"SELECT order_key,member_id,member_type,default_excluded FROM " + live +
			" WHERE " + identity + " AND member_id=grants.id AND order_key IS NOT NULL LIMIT 1) AS candidate"
	case point:
		// CROSS JOIN fixes the JSON input as the outer loop.
		from = "json_each(" + grantParam + ") AS grants CROSS JOIN " + live + " INDEXED BY scope_ready_live_member"
		conditions = append(conditions, identity, "member_id=CAST(grants.value AS BLOB)")
	default:
		if d == SQLite {
			if q.Grouped {
				from += " INDEXED BY scope_ready_live_group"
			} else {
				from += " INDEXED BY scope_ready_live_page"
			}
		}
		if len(ids) != 0 {
			// The grant binding precedes the scope bindings in both the
			// SQLite parameter list and the statement.
			if d == SQLite {
				conditions = append(conditions, "+member_id IN (SELECT CAST(value AS BLOB) FROM json_each("+grantParam+"))")
			} else {
				conditions = append(conditions, "member_id=ANY("+grantParam+")")
			}
		}
		conditions = append(conditions, identity)
	}
	conditions = append(conditions, "order_key IS NOT NULL")
	if len(q.Types) == 0 {
		conditions = append(conditions, "default_excluded=0")
	} else {
		conditions = append(conditions, "member_type IN ("+d.scopeReadyFilter(&b, q.Types)+")")
	}
	if !q.Grouped && q.After != nil {
		conditions = append(conditions, "(order_key,member_id)>("+b.add(q.After.OrderKey)+","+b.add([]byte(q.After.MemberID))+")")
	}
	source := from + " WHERE " + strings.Join(conditions, " AND ")
	if q.Grouped {
		return "SELECT member_type,COUNT(*) FROM " + source + " GROUP BY member_type", b.args
	}
	statement := "SELECT order_key,member_id FROM " + source + " ORDER BY order_key,member_id LIMIT " + b.add(q.Limit+1)
	return statement, b.args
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
