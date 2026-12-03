package service

import (
	"context"
	"sort"
	"strings"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	workflowplugin "github.com/buildbetter-app/plugs/plugins/workflow"
)

// GateListRequest asks for exact installed gate nodes. Limit zero is unlimited.
// Check callers exclude templates before the limit and select AwaitType after it.
type GateListRequest struct {
	Project          string
	Scope            *ScopeSelector
	ScopeBudget      ScopeBudget
	Agent            string
	All              bool
	ExcludeTemplates bool
	Limit            int64
	AwaitType        string
}

type GateVisibility func(context.Context, driver.Reader, *Bead) (bool, error)

func (s *Service) GateList(ctx context.Context, by model.PrincipalRef, req GateListRequest) (BeadPage, error) {
	read, closeRead := s.nodeRelationAccess(ctx, by)
	defer closeRead()
	if read == nil {
		return s.GateListWithFilter(ctx, by, req, nil)
	}
	return s.GateListWithFilter(ctx, by, req, func(ctx context.Context, reader driver.Reader, bead *Bead) (bool, error) {
		ref := model.RefByID(bead.ID, "0")
		var allowed bool
		var err error
		if req.Scope != nil && bead.Kind == "workflow.item" {
			// The pinned listing already proved membership and ownership.
			allowed, err = s.readScopedWorkflowPoint(ctx, by, reader, req.Project, bead.Project, ref, false, nil)
		} else {
			allowed, err = read(bead.Project, ref)
		}
		if err != nil || !allowed {
			return false, err
		}
		return true, bead.projectNodeRelations(read)
	})
}

// GateListWithFilter keeps visibility and query selection before the native
// limit. It never uses ordinary pageOptions, whose default and cap differ.
func (s *Service) GateListWithFilter(ctx context.Context, by model.PrincipalRef, req GateListRequest, visible GateVisibility) (BeadPage, error) {
	if s == nil || s.store == nil {
		return BeadPage{}, failure("unsupported", "gate listing requires a query source")
	}
	if model.ScopeFromContext(ctx) == nil && strings.TrimSpace(req.Project) == "" {
		return BeadPage{}, failure("project_required", "supply a project")
	}
	if req.Limit < 0 {
		return BeadPage{}, failure("invalid_params", "gate limit must not be negative")
	}
	r, err := s.reader(ctx, by, nil)
	if err != nil {
		return BeadPage{}, err
	}
	defer r.Close()
	view := r.Snapshot()
	if view.At == nil {
		return BeadPage{}, failure("internal_error", "gate reader has no snapshot revision")
	}
	page := BeadPage{Items: []Bead{}, AsOf: AsOf{Revision: *view.At, Incarnation: view.Incarnation}}
	scopeCommitment := ""
	var scoped map[string]storedBead
	var members map[string]bool
	if req.Scope != nil {
		if err := s.AuthorizeScopeAt(ctx, by, r, *req.Scope.Model()); err != nil {
			return BeadPage{}, err
		}
		selected, err := s.selectScope(ctx, r, req.Project, req.Scope, req.ScopeBudget, false)
		if err != nil {
			return BeadPage{}, err
		}
		scoped, members = selected.Rows, selected.MemberIDs
		scopeCommitment = selected.Commitment
	}
	type candidate struct {
		bead     Bead
		rank     int
		declared ontology.ReadyTuple
	}
	effective := s.ontology.effective(req.Project)
	candidates := map[string]candidate{}
	accept := func(bead Bead) error {
		if bead.Type != ontology.GateType || req.Scope == nil && bead.Project != req.Project {
			return nil
		}
		var closed string
		if effective.Edition2Mode() {
			if res, err := effective.GResolveMethod(bead.Type, "bead.close", nil); err == nil {
				closed = res.Target
			}
		} else {
			closed, _ = effective.SlotStatus(bead.Type, ontology.Close)
		}
		isClosed := closed != "" && bead.Status == closed
		if bead.Kind == "workflow.item" {
			isClosed = bead.Status == "closed"
		}
		if !req.All && isClosed {
			return nil
		}
		if req.ExcludeTemplates {
			st := ontology.BeadState{Type: bead.Type, Status: bead.Status, Fields: bead.Fields}
			if effective.LegacyContract() {
				// The Beads list projected a boolean flag on provider rows. A missing
				// or non-boolean flag was not an exclusion.
				if excluded, _ := ontology.IsTemplate(st); excluded {
					return nil
				}
			} else if !effective.ReadyFieldsPass(st) {
				return nil
			}
		}
		if visible != nil {
			allowed, err := visible(ctx, r, &bead)
			if err != nil {
				return err
			}
			if !allowed {
				return nil
			}
		}
		selected := candidate{bead: bead}
		var violations []ontology.Violation
		if effective.LegacyContract() {
			selected.rank, violations = ontology.HistoricalReadyRank(bead.Fields)
		} else {
			selected.declared, violations = effective.ReadyTuple(bead.Type, bead.ID, bead.Fields, bead.CreatedAt)
		}
		if len(violations) != 0 {
			return violationsError(violations)
		}
		candidates[bead.ID] = selected
		return nil
	}
	decode := s.beadReadDecoder(ctx, r, false)
	var cursor *driver.Cursor
	for {
		if scoped != nil {
			for _, row := range scoped {
				bead, err := beadValue(row)
				if err != nil {
					return BeadPage{}, err
				}
				if err := accept(bead); err != nil {
					return BeadPage{}, err
				}
			}
			break
		}
		rows, err := r.Query(ctx, driver.Query{Filter: map[string]any{"kind": "bead"}, Limit: 1000, Cursor: cursor})
		if err != nil {
			return BeadPage{}, mapped(err)
		}
		for _, row := range rows.Items {
			// A row without an issue is absent, not a failed query.
			if row.Kind != "bead" || len(row.Body) == 0 {
				continue
			}
			doc, err := decode(row)
			if err != nil || doc.ID != row.Ref.ID || !row.Ref.Branch.IsZero() {
				return BeadPage{}, failure("internal_error", "invalid persisted gate query row")
			}
			bead, err := beadValue(storedBead{row, doc})
			if err != nil {
				return BeadPage{}, err
			}
			if err := accept(bead); err != nil {
				return BeadPage{}, err
			}
		}
		if rows.NextCursor == nil {
			break
		}
		if len(rows.Items) == 0 {
			return BeadPage{}, failure("internal_error", "gate query did not advance")
		}
		cursor = rows.NextCursor
	}
	if provider := s.workflowProvider(); provider != nil {
		meta := workflowMeta(by, "gate.list", req.Project, req.Agent)
		var items []workflowplugin.ItemView
		if members == nil {
			items, err = provider.ListItems(ctx, by, req.Project, meta)
		} else {
			image, pinErr := provider.PinScopeReady(ctx)
			if pinErr != nil {
				return BeadPage{}, pinErr
			}
			covered, coverErr := s.scopeCoversWorkflow(ctx, r, req.Project, image.Head, image.Namespace)
			if coverErr != nil {
				return BeadPage{}, coverErr
			}
			if !covered {
				return BeadPage{}, failure("cursor_invalid", "workflow gate source changed while listing; repeat the read")
			}
			items, err = image.ListItemsForScope(ctx, by, meta, members)
		}
		if err != nil {
			return BeadPage{}, err
		}
		for _, item := range items {
			if err := accept(workflowBead(item)); err != nil {
				return BeadPage{}, err
			}
		}
		// As in the combined ready reader, refuse a mixed ordinary head if
		// it moved while reading the provider's single checkpoint image.
		current, err := s.store.Meta(ctx)
		if err != nil {
			return BeadPage{}, mapped(err)
		}
		if current.Incarnation != view.Incarnation || current.Head.String() != view.At.String() {
			return BeadPage{}, failure("cursor_invalid", "gate source changed while listing; repeat the read")
		}
	}
	// The native Querier's default order is priority ASC, created_at DESC,
	// id ASC. Merge both complete planes before cutting the selected bound;
	// a higher-ranked workflow gate must be able to displace a durable gate.
	ordered := make([]candidate, 0, len(candidates))
	for _, item := range candidates {
		ordered = append(ordered, item)
	}
	sort.Slice(ordered, func(i, j int) bool {
		a, b := ordered[i], ordered[j]
		if a.declared != nil {
			return a.declared.Compare(b.declared) < 0
		}
		if a.rank != b.rank {
			return a.rank < b.rank
		}
		if !a.bead.CreatedAt.Equal(b.bead.CreatedAt) {
			return a.bead.CreatedAt.After(b.bead.CreatedAt)
		}
		return a.bead.ID < b.bead.ID
	})
	visibleRun := workflowRunProjection(ctx, s.nodeReportAccess(ctx, by, r))
	for i, item := range ordered {
		if req.Limit > 0 && int64(i) >= req.Limit {
			break
		}
		bead := item.bead
		awaitType, _ := bead.Fields["await_type"].(string)
		if req.AwaitType == "" || req.AwaitType == "all" || req.AwaitType == awaitType || req.AwaitType == "gh" && strings.HasPrefix(awaitType, "gh:") {
			bead.WorkflowRunID, err = visibleRun(bead.WorkflowRunID)
			if err != nil {
				return BeadPage{}, err
			}
			if req.Scope != nil {
				bead.Project = ""
			}
			page.Items = append(page.Items, bead)
		}
	}
	page.ScopeCommitment = scopeCommitment
	return page, s.admit(ctx, by)
}
