package service

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/pipeline"
	"github.com/buildbetter-app/plugs/internal/core/scopecoverage"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// ScopeSelector is the domain form of a typed scope address. Relation is
// explicit because an edge kind alone never grants membership semantics.
type ScopeSelector struct {
	Type     string `json:"type"`
	ID       string `json:"id"`
	Relation string `json:"relation"`
	Nested   bool   `json:"nested,omitempty"`
}

// ScopeBudget bounds candidate materialization and dependency expansion. A
// zero budget selects the conservative certified defaults.
type ScopeBudget struct {
	MaxCandidates int `json:"maxCandidates,omitempty"`
	MaxDepth      int `json:"maxDepth,omitempty"`
	MaxWork       int `json:"maxWork,omitempty"`
}

const (
	defaultScopeCandidates = 100000
	defaultScopeDepth      = 64
	defaultScopeWork       = 1000000
)

func (s ScopeSelector) Validate() error {
	if s.Type == "" || s.ID == "" || s.Relation == "" {
		return failure("invalid_params", "typed scope requires type, id and relation")
	}
	ref := model.RefByID(s.ID, model.Natural64(0))
	if err := ref.Validate(); err != nil || !ref.IsID() || ref.ID != s.ID || !ref.Branch.IsZero() {
		return failure("invalid_params", "typed scope ID must be a branch-zero node ID")
	}
	return nil
}

func (b ScopeBudget) normalized() (ScopeBudget, error) {
	if b.MaxCandidates == 0 {
		b.MaxCandidates = defaultScopeCandidates
	}
	if b.MaxDepth == 0 {
		b.MaxDepth = defaultScopeDepth
	}
	if b.MaxWork == 0 {
		b.MaxWork = defaultScopeWork
	}
	if b.MaxCandidates < 1 || b.MaxCandidates > defaultScopeCandidates || b.MaxDepth < 1 || b.MaxDepth > defaultScopeDepth || b.MaxWork < 1 || b.MaxWork > defaultScopeWork {
		return ScopeBudget{}, failure("scope_too_large", "typed scope read budget is outside the certified bounds")
	}
	return b, nil
}

type scopeSelection struct {
	Rows       map[string]storedBead
	Commitment string
}

// scopeSource compiles the protected ontology from the same reader that will
// supply membership rows. It intentionally refuses when a source or coverage
// certificate is unavailable instead of treating an empty index as no members.
func (s *Service) scopeSource(ctx context.Context, r driver.Reader, project string) (driver.Record, ontology.Snapshot, error) {
	locate := s.workflowOntologySource
	if locate == nil {
		locate = s.historicalOntology
	}
	if locate == nil {
		return driver.Record{}, ontology.Snapshot{}, failure("unsupported", "typed scope reads require an installed ontology source")
	}
	row, err := readOntologySource(ctx, r, locate, project)
	if err != nil {
		return driver.Record{}, ontology.Snapshot{}, err
	}
	if row == nil {
		return driver.Record{}, ontology.Snapshot{}, failure("unsupported", "typed scope reads require a protected ontology source")
	}
	snapshot, err := s.compiledOntology(ctx, r, row)
	if err != nil {
		return driver.Record{}, ontology.Snapshot{}, err
	}
	return *row, snapshot, nil
}

func scopeTarget(ctx context.Context, r driver.Reader, s ScopeSelector, effective ontology.Effective, decoder func(driver.Record) (pipelineDocument, error)) (driver.Record, pipelineDocument, error) {
	rows, err := r.Get(ctx, []model.Ref{model.RefByID(s.ID, model.Natural64(0))})
	if err != nil {
		return driver.Record{}, pipelineDocument{}, mapped(err)
	}
	if len(rows) != 1 || rows[0].Kind != "bead" || rows[0].Ref.ID != s.ID {
		return driver.Record{}, pipelineDocument{}, failure("not_found", "typed scope node was not found")
	}
	doc, err := decoder(rows[0])
	if err != nil {
		return driver.Record{}, pipelineDocument{}, err
	}
	scopeType, ok := effective.ScopeType(s.Type)
	status, statusOK := doc.Fields["status"].(string)
	if !ok || !statusOK || !effective.AdmitsScopeNode(scopeType, doc.Type, status) {
		return driver.Record{}, pipelineDocument{}, failure("not_found", "typed scope node is not active")
	}
	return rows[0], doc, nil
}

// pipelineDocument keeps the scope helper independent of the concrete decoder
// used by current versus historical reads.
type pipelineDocument = pipeline.Document

func (s *Service) selectScope(ctx context.Context, r driver.Reader, project string, selector *ScopeSelector, budget ScopeBudget, historical bool) (scopeSelection, error) {
	if selector == nil {
		return scopeSelection{}, nil
	}
	if err := selector.Validate(); err != nil {
		return scopeSelection{}, err
	}
	budget, err := budget.normalized()
	if err != nil {
		return scopeSelection{}, err
	}
	source, snapshot, err := s.scopeSource(ctx, r, project)
	if err != nil {
		return scopeSelection{}, err
	}
	effective := snapshot.Effective(project)
	relation, ok := effective.ScopeRelation(selector.Relation)
	if !ok {
		return scopeSelection{}, failure("invalid_params", "typed scope relation is not declared")
	}
	decoder := s.beadReadDecoder(ctx, r, historical)
	if _, _, err := scopeTarget(ctx, r, *selector, effective, func(record driver.Record) (pipelineDocument, error) {
		return decoder(record)
	}); err != nil {
		return scopeSelection{}, err
	}

	ids := make([]string, 0)
	if selector.Nested {
		image, err := scopecoverage.ReadClosure(ctx, r, source, snapshot, project)
		if errors.Is(err, driver.ErrUnsupported) {
			return scopeSelection{}, failure("unsupported", "nested scope closure coverage is unavailable")
		}
		if err != nil {
			return scopeSelection{}, err
		}
		for _, row := range image.Rows {
			if row.Relation != selector.Relation || row.Ancestor != selector.ID {
				continue
			}
			if len(ids) >= budget.MaxCandidates {
				return scopeSelection{}, failure("scope_too_large", "typed scope candidate budget exceeded")
			}
			ids = append(ids, row.Member)
		}
	} else {
		index, ok := scopeIndex(relation)
		if !ok {
			return scopeSelection{}, failure("unsupported", "typed scope requires a certified declared property index")
		}
		indexed, ok := r.(driver.EdgePropertyIndexReader)
		if !ok {
			return scopeSelection{}, failure("unsupported", "typed scope property index reader is unavailable")
		}
		target := model.RefByID(selector.ID, model.Natural64(0))
		var after *model.Ref
		seen := map[string]bool{}
		for {
			remaining := budget.MaxCandidates - len(ids)
			if remaining <= 0 {
				return scopeSelection{}, failure("scope_too_large", "typed scope candidate budget exceeded")
			}
			limit := min(remaining, driver.SourceLinkMaxLimit)
			matches, more, err := indexed.LookupEdgeProperty(ctx, driver.EdgePropertyQuery{OntologyDigest: snapshot.Digest(), Project: snapshot.EffectiveOverlay(project), Kind: relation.EdgeKind, Relation: selector.Relation, Index: index.Name, Target: &target, SourceAfter: after, Limit: limit})
			if err != nil {
				return scopeSelection{}, err
			}
			for _, match := range matches {
				if match.Source.ID == "" || seen[match.Source.ID] {
					continue
				}
				ids = append(ids, match.Source.ID)
				seen[match.Source.ID] = true
				next := match.Source
				after = &next
			}
			if !more {
				break
			}
			if after == nil {
				return scopeSelection{}, failure("internal_error", "property index page did not advance")
			}
		}
	}
	if len(ids) == 0 {
		return scopeSelection{Rows: map[string]storedBead{}, Commitment: scopeCommitment(*selector, snapshot, nil)}, nil
	}
	slices.Sort(ids)
	refs := make([]model.Ref, len(ids))
	for i, id := range ids {
		refs[i] = model.RefByID(id, model.Natural64(0))
	}
	rows, err := r.Get(ctx, refs)
	if err != nil {
		return scopeSelection{}, mapped(err)
	}
	byID := make(map[string]driver.Record, len(rows))
	for _, row := range rows {
		if row.Kind != "bead" || row.Ref.Branch.IsZero() == false {
			return scopeSelection{}, failure("internal_error", "scope index returned a non-bead candidate")
		}
		byID[row.Ref.ID] = row
	}
	graph := make(map[string]storedBead, len(ids))
	for _, id := range ids {
		row, ok := byID[id]
		if !ok {
			return scopeSelection{}, failure("internal_error", "scope index returned a missing candidate")
		}
		doc, err := decoder(row)
		if err != nil {
			return scopeSelection{}, err
		}
		graph[id] = storedBead{record: row, doc: doc}
	}
	return scopeSelection{Rows: graph, Commitment: scopeCommitment(*selector, snapshot, ids)}, nil
}

func scopeIndex(relation ontology.ScopeRelation) (ontology.EdgePropertyIndex, bool) {
	var fallback ontology.EdgePropertyIndex
	for _, index := range relation.Indexes {
		if index.Name == "membership-by-source" {
			return index, true
		}
		if fallback.Name == "" && index.Name != "" {
			fallback = index
		}
	}
	return fallback, fallback.Name != ""
}

func scopeCommitment(selector ScopeSelector, snapshot ontology.Snapshot, ids []string) string {
	ids = append([]string(nil), ids...)
	slices.Sort(ids)
	value := struct {
		Selector ScopeSelector `json:"selector"`
		Ontology string        `json:"ontology"`
		IDs      []string      `json:"ids,omitempty"`
	}{selector, snapshot.Digest(), ids}
	raw, _ := json.Marshal(value)
	sum := sha256.Sum256(raw)
	return "scope:v1:" + hex.EncodeToString(sum[:])
}

// expandScopeDependencies fetches only the blocker and parent facts needed to
// evaluate readiness. It is deliberately bounded and never falls back to a
// whole-graph scan after certified membership has selected the candidates.
func (s *Service) expandScopeDependencies(ctx context.Context, r driver.Reader, graph map[string]storedBead, budget ScopeBudget, historical bool) (map[string]storedBead, error) {
	var err error
	if budget, err = budget.normalized(); err != nil {
		return nil, err
	}
	if len(graph) == 0 {
		return graph, nil
	}
	decoder := s.beadReadDecoder(ctx, r, historical)
	seen := maps.Clone(graph)
	queue := make([]string, 0, len(graph))
	for id := range graph {
		queue = append(queue, id)
	}
	for depth := 0; len(queue) > 0; depth++ {
		if depth >= budget.MaxDepth {
			return nil, failure("scope_too_large", "typed scope dependency depth exceeded")
		}
		refs := make([]model.Ref, 0)
		requested := map[string]bool{}
		for _, id := range queue {
			row := seen[id]
			if row.doc.Parent != nil {
				if _, ok := seen[row.doc.Parent.ID]; !ok && !requested[row.doc.Parent.ID] {
					refs = append(refs, *row.doc.Parent)
					requested[row.doc.Parent.ID] = true
				}
			}
			for _, link := range row.doc.Links {
				switch link.Kind {
				case "blocks", "conditional-blocks", "waits-for":
					if link.TargetKind != model.LinkTargetExternal && link.To.IsID() && link.To.Branch.IsZero() {
						if _, ok := seen[link.To.ID]; !ok && !requested[link.To.ID] {
							refs = append(refs, link.To)
							requested[link.To.ID] = true
						}
					}
				}
			}
		}
		if len(refs) == 0 {
			break
		}
		if len(seen)+len(refs) > budget.MaxWork {
			return nil, failure("scope_too_large", "typed scope dependency work exceeded")
		}
		rows, err := r.Get(ctx, refs)
		if err != nil {
			return nil, mapped(err)
		}
		next := make([]string, 0, len(rows))
		for _, record := range rows {
			if record.Kind != "bead" || !record.Ref.IsID() || !record.Ref.Branch.IsZero() {
				return nil, failure("internal_error", "scope dependency returned an invalid bead")
			}
			if _, ok := seen[record.Ref.ID]; ok {
				continue
			}
			doc, err := decoder(record)
			if err != nil {
				return nil, err
			}
			seen[record.Ref.ID] = storedBead{record: record, doc: doc}
			next = append(next, record.Ref.ID)
		}
		queue = next
	}
	return seen, nil
}

func (s ScopeSelector) String() string {
	return fmt.Sprintf("%s/%s@%s", s.Type, s.ID, s.Relation)
}
