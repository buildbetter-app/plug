package viewops

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/gedition"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/ontology/edition2"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// The bound is an integer/time arithmetic limit, not a policy on useful ages.
const maxStaleDays = 106751 // largest whole-day duration representable by time.Duration

func validateStale(filter *StaleFilter) error {
	if filter == nil {
		return nil
	}
	if filter.Days < 1 || filter.Days > maxStaleDays {
		return failure("invalid_params", "stale.days must be a positive supported integer")
	}
	if filter.Status != nil && *filter.Status != strings.TrimSpace(*filter.Status) {
		return failure("invalid_params", "stale.status must be an exact trimmed status")
	}
	return nil
}

func (s *Service) staleCutoff(filter *StaleFilter, cursor *Cursor) (*time.Time, error) {
	if filter == nil {
		return nil, nil
	}
	if cursor != nil {
		cutoff := cursor.StaleCutoff.UTC()
		return &cutoff, nil
	}
	now := time.Now().UTC()
	if s.cfg.Now != nil {
		now = s.cfg.Now().UTC()
	}
	if now.IsZero() {
		return nil, failure("invalid_params", "stale selection requires a nonzero server clock")
	}
	cutoff := now.AddDate(0, 0, -filter.Days)
	return &cutoff, nil
}

// staleCandidates receives only currently authorized ordinary candidates.
// Each version and ontology source is read from the same pinned content reader
// as the row. It neither creates a transaction nor consults process-local
// ontology, lease expiry, body fields or a reconstructed final-image time.
func (s *Service) staleCandidates(ctx context.Context, reader driver.Reader, contracts viewContracts, candidates []stored, filter StaleFilter, cutoff time.Time) ([]stored, error) {
	byProject := map[string]ontology.Effective{}
	var formatGChecked bool
	var formatGSnap *ontology.Snapshot
	selected := make([]stored, 0, len(candidates))
	for _, row := range candidates {
		effective, ok := byProject[row.doc.Project]
		if !ok {
			var err error
			effective, err = s.staleOntology(ctx, reader, contracts, row.doc.Project, &formatGChecked, &formatGSnap)
			if err != nil {
				return nil, mapped(err)
			}
			byProject[row.doc.Project] = effective
		}
		status, ok := row.doc.Fields["status"].(string)
		if !ok || status == "" {
			return nil, failure("invalid_params", "persisted bead has no status for stale selection")
		}
		if effective.Edition2Mode() {
			if _, known := effective.Status(status); !known {
				continue
			}
			if filter.Status != nil {
				if status != *filter.Status {
					continue
				}
			} else if !effective.GIsActiveStaleStatus(row.doc.Type, status) {
				continue
			}
		} else {
			category, known := effective.Category(status)
			if !known {
				continue
			}
			// A present status is an exact status selector. In particular, a
			// present empty string is not the same as omission and therefore
			// cannot fall back to the default active categories.
			if filter.Status != nil {
				if status != *filter.Status {
					continue
				}
			} else if !category.ReadyEligible() && !category.Started() {
				continue
			}
		}
		updated, err := latestPersistedUpdate(ctx, reader, row.record)
		if err != nil {
			return nil, err
		}
		if updated.Before(cutoff) {
			selected = append(selected, row)
		}
	}
	return selected, nil
}

func (s *Service) staleOntology(ctx context.Context, reader driver.Reader, contracts viewContracts, project string, formatGChecked *bool, formatGSnap **ontology.Snapshot) (ontology.Effective, error) {
	if s.cfg.StaleOntologySource != nil {
		return contracts.Require(s.cfg.StaleOntologySource, project)
	}
	if s.cfg.OntologySource != nil {
		return contracts.schema(project)
	}
	if effective, ok := s.cfg.StaleDefaultOntology.ImmutableDefault(); ok {
		return effective, nil
	}
	// Format-G stores pin their effective Edition-2 envelope inside the durable
	// Format-G marker read from this exact same pinned snapshot reader.
	if !*formatGChecked {
		*formatGChecked = true
		marker, found, err := gedition.ReadMarkerGOnly(ctx, reader)
		if err != nil {
			return ontology.Effective{}, failure("invalid_params", "invalid Format-G marker for stale selection")
		}
		if found {
			env, err := edition2.CompileSealedEnvelopeG(marker.EnvelopeJSON)
			if err != nil {
				return ontology.Effective{}, failure("invalid_params", "invalid Format-G ontology envelope for stale selection")
			}
			snap, problems := ontology.CompileEdition2G(env)
			if len(problems) != 0 {
				return ontology.Effective{}, failure("invalid_params", "Format-G ontology envelope failed compilation for stale selection")
			}
			*formatGSnap = &snap
		}
	}
	if *formatGSnap != nil {
		return (*formatGSnap).Effective(project).ForRuntime(), nil
	}
	return ontology.Effective{}, failure("invalid_params", "stale selection requires a pinned ontology source after ontology refresh")
}

func latestPersistedUpdate(ctx context.Context, reader driver.Reader, record driver.Record) (time.Time, error) {
	var cursor *driver.Cursor
	var latest *driver.Version
	for {
		page, err := reader.Versions(ctx, record.Ref, driver.PageReq{Cursor: cursor, Limit: 1000})
		if err != nil {
			return time.Time{}, mapped(err)
		}
		if reader.Snapshot().At == nil || !sameRevision(page.AsOf, *reader.Snapshot().At) {
			return time.Time{}, failure("invalid_params", "stale version page differs from the pinned snapshot")
		}
		for i := range page.Items {
			version := page.Items[i]
			latest = &version
		}
		if page.NextCursor == nil {
			break
		}
		if len(page.Items) == 0 {
			return time.Time{}, failure("invalid_params", "stale version pagination did not advance")
		}
		cursor = page.NextCursor
	}
	if latest == nil || latest.Deleted || latest.CreatedAt.IsZero() || !sameRevision(latest.Revision, record.Revision) {
		return time.Time{}, failure("invalid_params", fmt.Sprintf("stale update time is unavailable for record %q", record.Ref.ID))
	}
	return latest.CreatedAt.UTC(), nil
}
