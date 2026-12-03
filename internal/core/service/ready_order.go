package service

import (
	"cmp"
	"context"
	"sort"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/pipeline"
	"github.com/buildbetter-app/plugs/internal/core/port"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

const (
	readyRecentWindow = 48 * time.Hour
	readyOrderMaxLag  = time.Minute
	readyOrderPrefix  = "ready/"
)

// readyRules binds every project visited by a ready graph (including blockers
// outside the selected project) to its content reader. Static hosts capture
// the current resolver once, so a concurrent Refresh cannot split a response.
type readySourceVersion struct {
	id       string
	revision model.Revision
}
type readyRules struct {
	sources  map[string]readySourceVersion
	ontology *Ontology
	err      error
}

func (s *Service) readyRules(ctx context.Context, reader ontologyRecordReader, o *Ontology) *readyRules {
	o.mu.RLock()
	fallback := o.resolve
	bound := &Ontology{now: o.now, permissionObserver: o.permissionObserver, permissionConfigured: o.permissionConfigured}
	o.mu.RUnlock()
	rules := &readyRules{ontology: bound}
	locate := s.workflowOntologySource
	if locate == nil {
		locate = s.historicalOntology
	}

	if locate != nil {
		rules.sources = make(map[string]readySourceVersion)
	}
	projects := map[string]ontology.Effective{}
	bound.resolve = func(project string) ontology.Effective {
		if effective, ok := projects[project]; ok {
			return effective
		}
		var effective ontology.Effective
		if rules.err != nil {
			return effective
		}
		if locate == nil {
			effective = fallback(project)
			projects[project] = effective
			return effective
		}
		var row *driver.Record
		row, rules.err = readOntologySource(ctx, reader, locate, project)
		if rules.err != nil {
			return effective
		}
		if row != nil {
			var snapshot ontology.Snapshot
			snapshot, rules.err = s.compiledOntology(ctx, reader, row)
			if rules.err != nil {
				return effective
			}
			effective = snapshot.Effective(project)
			rules.sources[project] = readySourceVersion{id: row.Ref.ID, revision: row.Revision}
		} else {
			// The native receiver installs its locator before the first source row.
			// It can serve the historical built-in rules while the store is empty.
			at := reader.Snapshot().At
			effective = fallback(project)
			if at == nil || !at.IsZero() || !effective.LegacyContract() {
				rules.err = failure("unsupported", "ready ontology source is unavailable at the content revision")
				return ontology.Effective{}
			}
		}
		projects[project] = effective
		return effective
	}
	return rules
}

func (rules *readyRules) selectProject(project string, filter *Filter) (ontology.Effective, error) {
	effective := rules.ontology.effective(project)
	if rules.err != nil {
		return ontology.Effective{}, rules.err
	}
	return effective, checkLegacyFilter(effective, filter)
}

// The tracked reader records each source lookup in the claim's existing
// commit guard. A racing protected edit makes the Writer retry.
func (s *Service) bindClaimOntology(ctx context.Context, r port.SnapshotReader, configured port.Ontology) (port.Ontology, error) {
	o, ok := configured.(*Ontology)
	if !ok {
		return configured, nil
	}
	return s.readyRules(ctx, r, o), nil
}

func (rules *readyRules) Normalize(ctx context.Context, p port.ProposedChange, r port.SnapshotReader) ([]port.Patch, error) {
	patches, err := rules.ontology.Normalize(ctx, p, r)
	if rules.err != nil {
		return nil, rules.err
	}
	return patches, err
}

func (rules *readyRules) Validate(ctx context.Context, p port.ProposedChange, r port.SnapshotReader) error {
	err := rules.ontology.Validate(ctx, p, r)
	if rules.err != nil {
		return rules.err
	}
	return err
}

func (rules *readyRules) EdgeOntology(project string) ontology.Effective {
	return rules.ontology.EdgeOntology(project)
}

func (rules *readyRules) ReadySortKey(doc pipeline.Document, at time.Time) (int, int, bool, error) {
	bucket, rank, known, err := rules.ontology.ReadySortKey(doc, at)
	if rules.err != nil {
		return 0, 0, false, rules.err
	}
	return bucket, rank, known, err
}

// The consumer uses the pipeline-owned persisted shape and codec. Semantic
// bucket/rank classification and P74 freshness remain B01's responsibility.
type readyOrderKey struct {
	pipeline.ReadySortKey
	declared   ontology.ReadyTuple
	sourceRank int // used by the historical queue rotation and cursor commitments
}

// ReadySortKey supplies the pipeline-owned rank producer with the pure B01
// bucket/rank rule. Unknown legacy creation time remains unknown; membership
// and persistence are the caller's responsibility. The supplied instant is
// the producer's existing clock, never an independent wall-clock read.
func ReadySortKey(doc pipeline.Document, at time.Time) (bucket int, rank int, known bool, err error) {
	if at.IsZero() {
		return 0, 0, false, failure("internal_error", "ready order requires a rank clock")
	}
	createdAt, known := doc.CreationTime()
	if !known {
		return 0, 0, false, nil
	}
	p, problems := ontology.HistoricalReadyRank(doc.Fields)
	if err := violationsError(problems); err != nil {
		return 0, 0, false, err
	}
	key := liveReadyOrderKey(createdAt, at, p, model.Natural64(0))
	return key.Bucket, key.Rank, true, nil
}

// ReadySortKey also exposes the pure rule through the existing ontology
// adapter. Pipeline can consume this optional capability without importing
// service and creating a package cycle.
func (o *Ontology) ReadySortKey(doc pipeline.Document, at time.Time) (bucket int, rank int, known bool, err error) {
	if !o.effective(doc.Project).LegacyContract() {
		// A marked ontology can order by any scalar tuple. The old integer cache
		// cannot represent this order; the pinned source row supplies the tuple.
		return 0, 0, false, nil
	}
	return ReadySortKey(doc, at)
}

func liveReadyOrderKey(createdAt, at time.Time, priority int, revision model.Revision) readyOrderKey {
	key := readyOrderKey{ReadySortKey: pipeline.ReadySortKey{CreatedAt: createdAt, RankedAt: at, Revision: revision}, sourceRank: priority}
	// The reference CASE uses >=: a bead exactly 48 hours old is recent.
	if createdAt.Before(at.Add(-readyRecentWindow)) {
		key.Bucket, key.Rank = 1, 999
	} else {
		key.Rank = priority
	}
	return key
}

// readyOrderKeys reads the same pinned snapshot as the complete graph. Missing
// or outdated projections are repaired in the answer from real creation time;
// this read never publishes a derived changeset or invents a creation instant.
func readyOrderKeys(ctx context.Context, r driver.Reader, graph map[string]storedBead, now time.Time, effective ontology.Effective) (map[string]readyOrderKey, error) {
	stored, err := loadReadySortKeys(ctx, r, effective)
	if err != nil {
		return nil, err
	}
	return readyOrderKeysFromStored(graph, now, effective, stored)
}

func loadReadySortKeys(ctx context.Context, r driver.Reader, effective ontology.Effective) (map[string]pipeline.ReadySortKey, error) {
	stored := map[string]pipeline.ReadySortKey{}
	if !effective.LegacyContract() {
		return stored, nil
	}
	rows, err := r.DerivedRows(ctx, driver.DerivedSortKey, readyOrderPrefix)
	if err != nil {
		return nil, mapped(err)
	}
	for _, row := range rows {
		id, key, err := pipeline.DecodeReadySortKey(row)
		if err != nil || (key.Bucket != 0 && key.Bucket != 1) {
			return nil, failure("internal_error", "invalid persisted ready order")
		}
		if _, exists := stored[id]; exists {
			return nil, failure("internal_error", "duplicate persisted ready order")
		}
		stored[id] = key
	}
	return stored, nil
}

func readyOrderKeysFromStored(graph map[string]storedBead, now time.Time, effective ontology.Effective, stored map[string]pipeline.ReadySortKey) (map[string]readyOrderKey, error) {
	keys := make(map[string]readyOrderKey, len(graph))
	for id, row := range graph {
		createdAt, known := row.doc.CreationTime()
		if !known {
			return nil, &model.Error{Message: "ready order requires persisted creation time", Data: model.ErrorData{Code: "internal_error", Details: map[string]any{"reason": "ready_creation_time_unavailable"}}}
		}
		if !effective.LegacyContract() {
			var tuple ontology.ReadyTuple
			var problems []ontology.Violation
			if effective.Edition2Mode() {
				cat := effective.Edition2G()
				t := cat.Types[row.doc.Type]
				var order = resolveGQueueOrder(cat, cat.Queues["ready"], nil, row.doc.Type)
				if t.ReadyOrder == nil && cat.Workflows[t.Workflow].ReadyOrder == nil && cat.Queues["ready"].Order == nil {
					tuple, problems = effective.ReadyTuple(row.doc.Type, id, row.doc.Fields, createdAt)
				} else {
					tuple, problems = effective.GOrderTuple(order, row.doc.Type, id, row.doc.Fields, createdAt, now)
				}
			} else {
				tuple, problems = effective.ReadyTuple(row.doc.Type, id, row.doc.Fields, createdAt)
			}
			if len(problems) != 0 {
				return nil, failure("internal_error", "invalid persisted ready order field")
			}
			keys[id] = readyOrderKey{ReadySortKey: pipeline.ReadySortKey{CreatedAt: createdAt}, declared: tuple}
			continue
		}
		p, problems := ontology.HistoricalReadyRank(row.doc.Fields)
		err := violationsError(problems)
		if err != nil {
			return nil, err
		}
		key, exists := stored[id]
		if exists && key.CreatedAt.Equal(createdAt) && key.Revision.String() == row.record.Revision.String() && !key.RankedAt.After(now) && now.Sub(key.RankedAt) <= readyOrderMaxLag {
			// Freshness alone cannot bless a corrupt bucket/rank pair. Validate
			// it at the stored clock before permitting P74's bounded lag.
			expected := liveReadyOrderKey(createdAt, key.RankedAt, p, row.record.Revision)
			if key.Bucket != expected.Bucket || key.Rank != expected.Rank {
				return nil, failure("internal_error", "persisted ready order disagrees with its source")
			}
			keys[id] = readyOrderKey{ReadySortKey: key, sourceRank: p}
			continue
		}
		keys[id] = liveReadyOrderKey(createdAt, now, p, row.record.Revision)
	}
	return keys, nil
}

func compareReadyPosition(a, b readyOrderKey) int {
	if a.declared != nil && b.declared != nil {
		return a.declared.Compare(b.declared)
	}
	if a.declared != nil {
		return 1
	}
	if b.declared != nil {
		return -1
	}
	if n := cmp.Compare(a.Bucket, b.Bucket); n != 0 {
		return n
	}
	if n := cmp.Compare(a.Rank, b.Rank); n != 0 {
		return n
	}
	return a.CreatedAt.Compare(b.CreatedAt)
}

func sortReadyIDs(ids []string, keys map[string]readyOrderKey) {
	sort.Slice(ids, func(i, j int) bool {
		if n := compareReadyPosition(keys[ids[i]], keys[ids[j]]); n != 0 {
			return n < 0
		}
		return ids[i] < ids[j]
	})
}
