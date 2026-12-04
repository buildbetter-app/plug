package ontologyops

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"sort"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/scopemigration"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

func (s *Service) Get(ctx context.Context, by model.PrincipalRef, project string) (Result, error) {
	return s.Describe(ctx, by, project, "")
}

func (s *Service) Describe(ctx context.Context, by model.PrincipalRef, project, typ string) (Result, error) {
	_, r, err := s.reader(ctx, by, nil)
	if err != nil {
		return Result{}, err
	}
	defer r.Close()
	src, project, err := s.scopedSource(ctx, by, r, project)
	if err != nil {
		return Result{}, err
	}
	problems := src.problems
	if problems == nil {
		problems = []Problem{}
	}
	result := Result{Revision: src.guard.Revision, Problems: problems, Drifted: len(src.problems) != 0}
	if len(src.problems) != 0 {
		return result, nil
	}
	if src.edition2Env != nil {
		raw, err := edition2EffectiveJSON(src.edition2Env.EffectiveForScope(project), typ)
		if err != nil {
			return Result{}, err
		}
		result.EnvelopeJSON = raw
	} else {
		doc := src.compiled.Effective(project).Document()
		if typ != "" {
			t, exists := doc.Types[typ]
			if !exists || t.Archived {
				return Result{}, failure("not_found", "ontology type is unknown or archived")
			}
			w := doc.Workflows[t.Workflow]
			statuses := map[string]ontology.Status{}
			for _, key := range w.Statuses {
				statuses[key] = doc.Statuses[key]
			}
			doc = ontology.Document{Types: map[string]ontology.Type{typ: t}, Workflows: map[string]ontology.Workflow{t.Workflow: w}, Statuses: statuses}
		}
		result.Document = &doc
	}
	checked, err := s.integrity(ctx, by, r, src, project)
	if err != nil {
		return Result{}, err
	}
	result.Problems, result.Drifted = checked.Problems, checked.Drifted
	return result, nil
}

func (s *Service) Schema(ctx context.Context, by model.PrincipalRef, project, typ, status string) (map[string]any, error) {
	if project == "" && model.ScopeFromContext(ctx) == nil {
		return nil, failure("project_required", "schema requires a project")
	}
	_, r, err := s.reader(ctx, by, nil)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	src, project, err := s.scopedSource(ctx, by, r, project)
	if err != nil {
		return nil, err
	}
	if err = src.valid(); err != nil {
		return nil, err
	}
	if src.edition2Env != nil {
		schema, err := edition2Schema(src.edition2Env.EffectiveForScope(project), typ, status)
		if err != nil {
			return nil, err
		}
		if err := s.recheckScope(ctx, by, r, src); err != nil {
			return nil, err
		}
		return schema, nil
	}
	schema, violations := src.compiled.Effective(project).ForRuntime().Schema(typ, status)
	if len(violations) != 0 {
		return nil, failure("not_found", "ontology type or status is unknown or archived")
	}
	if err := s.recheckScope(ctx, by, r, src); err != nil {
		return nil, err
	}
	return schema, nil
}

func (s *Service) Check(ctx context.Context, by model.PrincipalRef, project string) (CheckResult, error) {
	_, r, err := s.reader(ctx, by, nil)
	if err != nil {
		return CheckResult{}, err
	}
	defer r.Close()
	src, project, err := s.scopedSource(ctx, by, r, project)
	if err != nil {
		return CheckResult{}, err
	}
	return s.integrity(ctx, by, r, src, project)
}

func (s *Service) integrity(ctx context.Context, by model.PrincipalRef, r driver.Reader, src source, project string) (CheckResult, error) {
	problems := src.problems
	if problems == nil {
		problems = []Problem{}
	}
	result := CheckResult{Problems: problems}
	var problemRefs []model.ResourceRef
	var problemOverlay string // used only for a single member and a scalar authorizer
	if len(src.problems) == 0 {
		var catalog rowCatalog
		var err error
		if src.policy != nil {
			catalog = rowCatalog{policy: src.policy, selector: model.ScopeFromContext(ctx), members: map[string]string{}, documents: map[string]ontology.Document{}, snapshot: src.compiled}
		} else {
			catalog, err = s.rowCatalog(ctx, r, src.compiled)
			if err != nil {
				return CheckResult{}, err
			}
		}
		rows, err := readRows(ctx, r, src.compiled, catalog, nil)
		if err != nil {
			return CheckResult{}, err
		}
		for _, row := range rows {
			if src.policy == nil && project != "" && row.State.Project != project {
				continue
			}
			member := model.ResourceRef{Kind: "bead", Ref: model.Ref{ID: row.State.ID}}
			if err := s.authorize(ctx, by, member.Ref, member.Kind, row.State.Project); err != nil {
				if src.policy != nil {
					err = memberReadError(err)
				}
				return CheckResult{}, err
			}
			ref, err := s.cfg.Source(row.State.Project)
			if err != nil || !sameRef(ref, src.guard.Ref) {
				return CheckResult{}, failure("invalid_params", "integrity check requires one authoritative ontology source")
			}
			eff := src.compiled.Effective(row.State.Project).ForStoredRevision(row.Revision)
			if eff.Edition2Mode() {
				e2Problems := checkEdition2Row(eff.Edition2G(), row.State)
				if len(e2Problems) != 0 {
					problemRefs = append(problemRefs, member)
					problemOverlay = row.State.Project
					result.Problems = append(result.Problems, e2Problems...)
				}
			} else {
				checked := ontology.Check(eff, &row.State, &row.State, model.FieldSet{"type"}, "ontology.check", ontology.GuardFacts{})
				if len(checked.Violations) != 0 {
					problemRefs = append(problemRefs, member)
					problemOverlay = row.State.Project
				}
				for _, violation := range checked.Violations {
					result.Problems = append(result.Problems, Problem{Path: fmt.Sprintf("beads.%s.%s", row.State.ID, violation.Field), Code: string(violation.Code), Message: violation.Message})
				}
			}
		}
	}
	sort.Slice(result.Problems, func(i, j int) bool {
		if result.Problems[i].Path != result.Problems[j].Path {
			return result.Problems[i].Path < result.Problems[j].Path
		}
		return result.Problems[i].Message < result.Problems[j].Message
	})
	result.OK = len(result.Problems) == 0
	result.Drifted = !result.OK
	if err := s.recheckScope(ctx, by, r, src); err != nil {
		return CheckResult{}, err
	}
	if src.policy != nil && s.cfg.AuthorizeRead != nil {
		if err := s.authorizeFindings(ctx, by, problemRefs, problemOverlay); err != nil {
			return CheckResult{}, err
		}
	}
	if target := model.ScopeFromContext(ctx); src.policy != nil && target != nil && len(problemRefs) != 0 && s.cfg.AuthorizeDisclosure != nil {
		problemRefs = append(problemRefs, model.ResourceRef{Kind: "bead", Ref: model.RefByID(target.ID, "0")})
	}
	if err := s.authorizeDisclosure(ctx, by, problemRefs); err != nil {
		return CheckResult{}, err
	}
	return result, nil
}

// The graph and provider fence cannot detect an off-graph grant change. Check
// every member whose identity the completed response would disclose at return.
func (s *Service) authorizeFindings(ctx context.Context, by model.PrincipalRef, refs []model.ResourceRef, singleOverlay string) error {
	if len(refs) == 0 {
		return nil
	}
	if s.cfg.AuthorizeReadBatch == nil {
		if len(refs) != 1 {
			return failure("authz_unavailable", "ontology report requires current batch read authorization")
		}
		return memberReadError(s.cfg.AuthorizeRead(ctx, by, refs[0], singleOverlay))
	}
	decisions, err := s.cfg.AuthorizeReadBatch(ctx, by, refs)
	if err != nil {
		return memberReadError(err)
	}
	if len(decisions) != len(refs) {
		return failure("authz_unavailable", "ontology report requires a complete authorization decision")
	}
	for _, allow := range decisions {
		if !allow {
			return failure("not_found", "ontology report is unavailable")
		}
	}
	return nil
}

// Callback diagnostics can themselves identify a member whose read was denied.
func memberReadError(err error) error {
	if err == nil {
		return nil
	}
	var decision *model.Error
	if errors.As(mapped(err), &decision) {
		code := decision.Data.Code
		if code == "forbidden" {
			code = "not_found"
		}
		return &model.Error{
			Data:         model.ErrorData{Code: code, Retryable: decision.Data.Retryable, Hint: "ontology report is unavailable"},
			NotRetryable: decision.NotRetryable,
		}
	}
	return failure("authz_unavailable", "ontology report authorization is unavailable")
}

// Diff uses the driver's historical reconstruction and current permissions.
// One root replacement is a complete valid JSON Patch, including removals.
// The patch is definition metadata. It does not include the source record ref
// or the rows governed by either revision.
func (s *Service) Diff(ctx context.Context, by model.PrincipalRef, project string, from, to model.Revision) (DiffResult, error) {
	meta, a, err := s.reader(ctx, by, &from)
	if err != nil {
		return DiffResult{}, err
	}
	defer a.Close()
	_, b, err := s.reader(ctx, by, &to)
	if err != nil {
		return DiffResult{}, err
	}
	defer b.Close()
	if meta.Incarnation != b.Snapshot().Incarnation {
		return DiffResult{}, failure("not_found", "ontology revisions belong to different incarnations")
	}
	var current driver.Reader
	var selected source
	if model.ScopeFromContext(ctx) != nil {
		_, current, err = s.reader(ctx, by, nil)
		if err != nil {
			return DiffResult{}, err
		}
		defer current.Close()
		selected, project, err = s.scopedSource(ctx, by, current, project)
		if err != nil {
			return DiffResult{}, err
		}
	}
	left, err := s.source(ctx, by, a, project)
	if err != nil {
		return DiffResult{}, err
	}
	right, err := s.source(ctx, by, b, project)
	if err != nil {
		return DiffResult{}, err
	}
	if left.valid() != nil || right.valid() != nil || !sameRef(left.guard.Ref, right.guard.Ref) {
		return DiffResult{}, failure("invalid_params", "historical sources are incompatible or do not compile")
	}
	if left.edition2Env != nil && right.edition2Env != nil {
		xraw, err := left.edition2Env.EffectiveForScope(project).CanonicalJSON()
		if err != nil {
			return DiffResult{}, err
		}
		yraw, err := right.edition2Env.EffectiveForScope(project).CanonicalJSON()
		if err != nil {
			return DiffResult{}, err
		}
		if current != nil {
			if !sameRef(selected.guard.Ref, left.guard.Ref) {
				return DiffResult{}, failure("not_found", "ontology history is unavailable")
			}
			if err := s.recheckScope(ctx, by, current, selected); err != nil {
				return DiffResult{}, err
			}
		}
		result := DiffResult{FromRevision: from, ToRevision: to, Patch: []Patch{}}
		if string(xraw) != string(yraw) {
			result.Patch = append(result.Patch, Patch{Op: "replace", Path: "", EnvelopeJSON: json.RawMessage(yraw)})
		}
		return result, nil
	}
	x, y := left.compiled.Effective(project).Document(), right.compiled.Effective(project).Document()
	if current != nil {
		if !sameRef(selected.guard.Ref, left.guard.Ref) {
			return DiffResult{}, failure("not_found", "ontology history is unavailable")
		}
		if err := s.recheckScope(ctx, by, current, selected); err != nil {
			return DiffResult{}, err
		}
	}
	xraw, _ := json.Marshal(x)
	yraw, _ := json.Marshal(y)
	result := DiffResult{FromRevision: from, ToRevision: to, Patch: []Patch{}}
	if string(xraw) != string(yraw) {
		result.Patch = append(result.Patch, Patch{Op: "replace", Path: "", Value: &y})
	}
	return result, nil
}

// History projects real changesets onto the protected source changes. It does
// not expose unrelated row changes or internal event descriptors. Continuation
// uses the canonical integer `after`, equal to the last returned revision.
func (s *Service) History(ctx context.Context, by model.PrincipalRef, project string, after model.Revision, limit int) (HistoryResult, error) {
	if limit == 0 {
		limit = 100
	}
	if limit < 1 || limit > 1000 {
		return HistoryResult{}, failure("invalid_params", "history limit must be between 1 and 1000")
	}
	_, r, err := s.reader(ctx, by, nil)
	if err != nil {
		return HistoryResult{}, err
	}
	defer r.Close()
	src, project, err := s.scopedSource(ctx, by, r, project)
	if err != nil {
		return HistoryResult{}, err
	}
	if err := s.authorizeSource(ctx, by, src); err != nil {
		return HistoryResult{}, err
	}
	a, aerr := after.Uint64()
	h, herr := r.Snapshot().At.Uint64()
	if aerr != nil || herr != nil || a > h {
		return HistoryResult{}, failure("cursor_invalid", "after is beyond the stored history")
	}
	result := HistoryResult{Revisions: []model.Changeset{}}
	disclosed := []model.ResourceRef{{Kind: "ontology", Ref: src.guard.Ref}}
	actorRef := func(ref model.Ref) (bool, error) {
		resource := model.ResourceRef{Kind: "bead", Ref: ref}
		err := s.authorizeDisclosure(ctx, by, []model.ResourceRef{resource})
		if isCode(err, "not_found") {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		disclosed = append(disclosed, resource)
		return true, nil
	}
	cursor := &driver.Cursor{Incarnation: r.Snapshot().Incarnation, Revision: after, Method: "changesets"}
	authorizedVersions := map[string]bool{src.guard.Revision.String(): true}
	for len(result.Revisions) < limit {
		entries, err := r.Changesets(ctx, cursor, 1000)
		if err != nil {
			return HistoryResult{}, mapped(err)
		}
		for _, entry := range entries {
			changes := []model.ChangeRecord{}
			for _, change := range entry.Changes {
				if sameRef(change.Ref, src.guard.Ref) {
					changes = append(changes, change)
				}
			}
			if len(changes) != 0 {
				if s.cfg.AuthorizeRead != nil {
					// A removed overlay can still occur in changed paths. Check
					// both actual source images under current permissions.
					for _, change := range changes {
						for _, at := range []model.Revision{change.FromRevision, entry.Revision} {
							if at.IsZero() || authorizedVersions[at.String()] {
								continue
							}
							if err := s.authorizeSourceVersion(ctx, by, project, r.Snapshot().Incarnation, src.guard.Ref, at); err != nil {
								return HistoryResult{}, err
							}
							authorizedVersions[at.String()] = true
						}
					}
				}
				entry.Changes, entry.Events = changes, nil
				if s.cfg.AuthorizeDisclosure != nil {
					// Allocation fields describe the whole changeset and can
					// identify nodes or their scopes outside this projection.
					entry.Allocations, entry.ProviderAllocation, entry.AllocationReceiptDigest = nil, nil, ""
					entry.Principal, _, err = entry.Principal.ProjectNodeRefs(actorRef)
					if err != nil {
						return HistoryResult{}, err
					}
				}
				if entry.Chain == nil {
					entry.Chain = []string{}
				}
				result.Revisions = append(result.Revisions, entry)
				if len(result.Revisions) == limit {
					break
				}
			}
			cursor.Revision = entry.Revision
		}
		if len(entries) < 1000 {
			break
		}
	}
	if len(result.Revisions) != 0 {
		if err := s.authorizeDisclosure(ctx, by, disclosed); err != nil {
			return HistoryResult{}, err
		}
	}
	if err := s.recheckScope(ctx, by, r, src); err != nil {
		return HistoryResult{}, err
	}
	return result, nil
}

func (s *Service) authorizeSourceVersion(ctx context.Context, by model.PrincipalRef, project, incarnation string, ref model.Ref, at model.Revision) error {
	_, r, err := s.reader(ctx, by, &at)
	if err != nil {
		return err
	}
	defer r.Close()
	if r.Snapshot().Incarnation != incarnation {
		return failure("incarnation_changed", "ontology history belongs to a different store incarnation")
	}
	src, err := s.source(ctx, by, r, project)
	if err != nil {
		return err
	}
	if !sameRef(src.guard.Ref, ref) {
		return failure("invalid_params", "historical ontology source locator changed")
	}
	return s.authorizeSource(ctx, by, src)
}

func (s *Service) scopedSource(ctx context.Context, by model.PrincipalRef, r driver.Reader, project string) (source, string, error) {
	target := model.ScopeFromContext(ctx)
	if target == nil {
		src, err := s.source(ctx, by, r, project)
		return src, project, err
	}
	store, ok := s.store.(driver.Store)
	if !ok || s.cfg.ResolveScope == nil {
		return source{}, "", failure("authz_unavailable", "scoped ontology reader is unavailable")
	}
	overlay, err := s.cfg.ResolveScope(ctx, by, r, *target)
	if err != nil {
		if s.cfg.AuthorizeDisclosure != nil {
			err = memberReadError(err)
		}
		return source{}, "", err
	}
	view, err := scopemigration.PolicyAt(ctx, store, r)
	if err != nil {
		return source{}, "", mapped(err)
	}
	if view == nil {
		return source{}, "", failure(model.CodeUnsupported, "the typed scope contract requires a published migration")
	}
	ref, rev := view.Source()
	expected, err := s.cfg.Source(overlay)
	if err != nil {
		return source{}, "", err
	}
	if !sameRef(expected, ref) {
		return source{}, "", failure(model.CodeUnsupported, "scope and ontology locator identify different protected sources")
	}
	if err := s.authorize(ctx, by, ref, "ontology", overlay); err != nil {
		return source{}, "", err
	}
	document, err := view.SourceDocument()
	if err != nil {
		return source{}, "", mapped(err)
	}
	return source{
		policy: view, document: document, compiled: view.Ontology, problems: []Problem{},
		guard: SourceGuard{Ref: ref, Revision: rev, Digest: view.Ontology.Digest()},
	}, overlay, nil
}

// A grant or membership may change during the integrity scan. Recheck
// target access and compare both mutable planes before exposing that report.
func (s *Service) recheckScope(ctx context.Context, by model.PrincipalRef, content driver.Reader, src source) error {
	if src.policy == nil {
		return nil
	}
	_, current, err := s.reader(ctx, by, nil)
	if err != nil {
		return err
	}
	defer current.Close()
	a, b := content.Snapshot(), current.Snapshot()
	if a.Incarnation != b.Incarnation || a.At == nil || b.At == nil || *a.At != *b.At {
		return failure("stale_snapshot", "scope membership or authorization changed during the ontology read")
	}
	now, _, err := s.scopedSource(ctx, by, current, "")
	if err != nil {
		return err
	}
	if now.policy == nil || !maps.Equal(src.policy.Inventory(), now.policy.Inventory()) || now.guard != src.guard {
		return failure("stale_snapshot", "scope policy or provider inventory changed during the ontology read")
	}
	return nil
}
