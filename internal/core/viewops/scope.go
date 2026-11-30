package viewops

import (
	"context"
	"errors"
	"strings"

	coreevents "github.com/buildbetter-app/plugs/internal/core/events"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

func viewScope(requested *coreevents.ScopeSelector, project string, terms []queryTerm) (*coreevents.ScopeSelector, []queryTerm, error) {
	var selected *coreevents.ScopeSelector
	if requested != nil {
		copy := *requested
		selected = &copy
	}
	remaining := terms[:0]
	for _, term := range terms {
		if term.key != "scope" {
			if term.key == "project" {
				project = term.value
			}
			remaining = append(remaining, term)
			continue
		}
		typ, id, ok := strings.Cut(term.value, "/")
		if !ok {
			return nil, nil, failure("invalid_params", "view scope query requires scope=<type>/<id>")
		}
		query := coreevents.ScopeSelector{Type: typ, ID: id}
		if selected != nil && *selected != query {
			return nil, nil, failure("invalid_params", "view query conflicts with _meta.scope")
		}
		selected = &query
	}
	if selected != nil {
		if project != "" {
			return nil, nil, failure("invalid_params", "typed view scope cannot be combined with project selection")
		}
		if err := selected.Validate(); err != nil {
			return nil, nil, err
		}
	}
	return selected, remaining, nil
}

// Parse with the legacy grammar first so a scope token only changes the
// result of parsing once the current ledger has authenticated cutover.
func (s *Service) parseScopeQuery(ctx context.Context, by model.PrincipalRef, query string) ([]queryTerm, error) {
	terms, legacyErr := parseQuery(query)
	var typed *model.Error
	if !errors.As(legacyErr, &typed) || typed.Data.Code != "unknown_field" || typed.Data.Hint != "view query field is not supported: scope" {
		return terms, legacyErr
	}
	_, reader, err := s.reader(ctx, by, nil)
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	epoch, err := s.identityVerifier.Epoch(ctx, reader)
	if err != nil {
		return nil, mapped(err)
	}
	if epoch == nil {
		return nil, legacyErr
	}
	return parseLabelQuery(query, true)
}

func (s *Service) requireScope(ctx context.Context, reader driver.Reader) error {
	epoch, err := s.identityVerifier.Epoch(ctx, reader)
	if err != nil {
		return mapped(err)
	}
	if epoch == nil {
		return failure("invalid_params", "typed view scope requires a migrated snapshot")
	}
	return nil
}

func (s *Service) scopeRows(ctx context.Context, by model.PrincipalRef, reader driver.Reader, selector *coreevents.ScopeSelector) ([]stored, string, error) {
	if selector == nil {
		rows, err := scan(ctx, reader)
		return rows, "", err
	}
	epoch, err := s.identityVerifier.Epoch(ctx, reader)
	if err != nil {
		return nil, "", mapped(err)
	}
	if s.cfg.ScopeView == nil {
		return nil, "", failure("unsupported", "typed view scope membership is unavailable")
	}
	_, current, err := s.reader(ctx, by, nil)
	if err != nil {
		return nil, "", err
	}
	defer current.Close()
	if current.Snapshot().Incarnation != reader.Snapshot().Incarnation {
		return nil, "", failure("cursor_invalid", "view scope incarnation changed")
	}
	if !sameRevision(*current.Snapshot().At, *reader.Snapshot().At) {
		if err := s.requireScope(ctx, current); err != nil {
			return nil, "", err
		}
	}
	result, err := s.cfg.ScopeView(ctx, by, reader, current, *selector, TypeSummaryCandidateCap)
	if err != nil {
		return nil, "", mapped(err)
	}
	commitment, err := result.Commitment.Digest()
	if err != nil {
		return nil, "", err
	}
	records := result.Records
	if len(records) > TypeSummaryCandidateCap {
		return nil, "", failure("scope_too_large", "typed view scope exceeds the candidate bound")
	}
	seen := make(map[string]bool, len(records))
	rows := make([]stored, 0, len(records))
	for _, record := range records {
		order, err := record.Revision.Compare(*reader.Snapshot().At)
		if err != nil || order > 0 || record.Ref.Validate() != nil || !record.Ref.IsID() || !record.Ref.Branch.IsZero() ||
			record.Kind != "bead" || seen[record.Ref.ID] {
			return nil, "", failure("internal_error", "invalid scoped view member record")
		}
		doc, err := decodeDocument(record.Body)
		if err != nil || doc.ID != record.Ref.ID || epoch != nil && doc.Name == "" {
			return nil, "", failure("internal_error", "invalid scoped view member image")
		}
		seen[record.Ref.ID] = true
		rows = append(rows, stored{record: record, doc: doc})
	}
	return rows, commitment, nil
}
