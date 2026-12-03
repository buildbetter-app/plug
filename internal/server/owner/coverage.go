package owner

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// ErrUnclassifiedCoverage fails start, before anything is published, when the
// store's edge-property coverage cannot be classified: an ontology source that
// does not decode, a source that records coverage but does not compile, a
// scope policy that cannot be verified, or an epoch that cannot be read.
var ErrUnclassifiedCoverage = errors.New("owner: cannot classify the store's edge-property coverage")

// Coverage kinds of a covered ontology source.
const (
	// CoverageInstalled: the source records installed coverage
	// (coverageRevision).
	CoverageInstalled = "installed"
	// CoverageRequired: the source records no coverage, but its compiled
	// snapshot requires storage coverage.
	CoverageRequired = "required"
)

// CoveredSource is one stored ontology source that installed, or requires,
// edge-property storage coverage.
type CoveredSource struct {
	// ID and Revision identify the ontology source record on the pinned
	// reader.
	ID       string         `json:"id"`
	Revision model.Revision `json:"revision"`
	// Digest is the source's compiled candidate digest at Revision. The
	// source's edge-property epoch is keyed by it: the installation check
	// (service.CompileStoredOntology with scopecoverage) and the scope policy
	// (scopemigration) compile the same candidate and look the epoch up by
	// its digest.
	Digest string `json:"digest"`
	// Coverage is CoverageInstalled or CoverageRequired.
	Coverage string `json:"coverage"`
	// CoverageRevision is the installed coverage revision the source records
	// (nil for CoverageRequired).
	CoverageRevision *model.Revision `json:"coverageRevision,omitempty"`
}

// String names the source, its coverage and its epoch digest for refusals and
// evidence.
func (s CoveredSource) String() string {
	coverage := "coverage " + s.Coverage
	if s.CoverageRevision != nil {
		coverage += " at revision " + s.CoverageRevision.String()
	}
	return fmt.Sprintf("ontology source %q at revision %s (%s, digest %s)", s.ID, s.Revision, coverage, s.Digest)
}

// coveredPageLimit is the page size of the ontology source scan.
const coveredPageLimit = 1000

// CoveredOntologySources classifies every stored ontology source on the
// pinned reader the way the presence side's stepup.RefuseCoveredStore does: it
// queries kind "ontology" page by page and decodes each source with
// service.DecodeOntologySource. A source is covered when it records installed
// coverage (CoverageRevision), or when it compiles without problems
// (Source.Candidate at its record revision) and its snapshot requires storage
// coverage. It returns the covered sources in query order.
//
// It fails closed with ErrUnclassifiedCoverage when a source does not decode,
// when a source records coverage but does not compile (stepup refuses such a
// store as covered), or when the query fails.
//
// The owner's start guard uses it before the journal publishes anything. It is
// exported so the presence side can share one classifier instead of keeping
// its own copy: a store is covered exactly when the result is non-empty.
func CoveredOntologySources(ctx context.Context, reader driver.Reader) ([]CoveredSource, error) {
	return coveredOntologySources(ctx, reader, coveredPageLimit)
}

func coveredOntologySources(ctx context.Context, reader driver.Reader, limit int) ([]CoveredSource, error) {
	if nilValue(reader) {
		return nil, fmt.Errorf("%w: no pinned reader", ErrUnclassifiedCoverage)
	}
	var covered []CoveredSource
	var cursor *driver.Cursor
	for {
		page, err := reader.Query(ctx, driver.Query{Filter: map[string]any{"kind": "ontology"}, Cursor: cursor, Limit: limit})
		if err != nil {
			return nil, fmt.Errorf("%w: ontology source query: %w", ErrUnclassifiedCoverage, err)
		}
		for _, record := range page.Items {
			source, err := service.DecodeOntologySource(record.Body)
			if err != nil {
				return nil, fmt.Errorf("%w: ontology source %q at revision %s does not decode: %w", ErrUnclassifiedCoverage, record.Ref.ID, record.Revision, err)
			}
			snapshot, problems := source.Candidate(record.Revision)
			required := len(problems) == 0 && snapshot.RequiresStorageCoverage()
			if source.CoverageRevision == nil && !required {
				continue
			}
			if len(problems) != 0 {
				text := make([]string, 0, len(problems))
				for _, problem := range problems {
					text = append(text, problem.Path+": "+problem.Message)
				}
				return nil, fmt.Errorf("%w: ontology source %q at revision %s records coverage at revision %s but does not compile: %s",
					ErrUnclassifiedCoverage, record.Ref.ID, record.Revision, *source.CoverageRevision, strings.Join(text, "; "))
			}
			entry := CoveredSource{ID: record.Ref.ID, Revision: record.Revision, Digest: snapshot.Digest(), Coverage: CoverageRequired}
			if source.CoverageRevision != nil {
				revision := *source.CoverageRevision
				entry.Coverage, entry.CoverageRevision = CoverageInstalled, &revision
			}
			covered = append(covered, entry)
		}
		if page.NextCursor == nil {
			return covered, nil
		}
		cursor = page.NextCursor
	}
}

// coversDigest reports whether digest is the epoch key of a covered source.
func coversDigest(covered []CoveredSource, digest string) bool {
	for _, source := range covered {
		if source.Digest == digest {
			return true
		}
	}
	return false
}
