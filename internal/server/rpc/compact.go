package rpc

import (
	"context"
	"encoding/json"
	"errors"
	"strings"

	"github.com/buildbetter-app/plugs/internal/api/wire"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/port"
	"github.com/buildbetter-app/plugs/internal/core/service"
)

// CompactionService binds only implemented capabilities. Generic historical
// body replacement and protected-record restore are deliberately absent.
type CompactionService interface {
	CompactWithOutcome(context.Context, model.PrincipalRef, service.CompactionRequest, model.WriteMeta) (port.WriteOutcome, error)
	RevertCompactionWithOutcome(context.Context, model.PrincipalRef, service.CompactionRevertRequest, model.WriteMeta) (port.WriteOutcome, error)
}

func dispatchCompaction(ctx context.Context, svc CompactionService, c Call) (any, error) {
	if err := requireAdminCaller(ctx, c.Principal); err != nil {
		return nil, err
	}
	switch c.Method {
	case "admin.compact":
		var p struct {
			BeforeRevision *model.Revision `json:"beforeRevision"`
			AfterID        *string         `json:"afterId"`
			DryRun         bool            `json:"dryRun"`
			Meta           wire.Meta       `json:"_meta"`
		}
		if err := wire.DecodeInto(c.Params, &p); err != nil {
			return nil, invalidCompactionParams(err)
		}
		out, err := svc.CompactWithOutcome(ctx, c.Principal, service.CompactionRequest{BeforeRevision: p.BeforeRevision, AfterID: p.AfterID, Scope: typedScope(c.Meta.Scope), DryRun: p.DryRun}, writeMeta(c))
		return writeOutcome(out), err
	case "history.revert":
		var p struct {
			Ref           model.Ref            `json:"ref"`
			BaseRevision  model.Revision       `json:"baseRevision"`
			Expect        []model.Precondition `json:"expect"`
			HumanPresence map[string]any       `json:"humanPresence"`
			Meta          wire.Meta            `json:"_meta"`
		}
		if err := wire.DecodeInto(c.Params, &p); err != nil {
			return nil, invalidCompactionParams(err)
		}
		out, err := svc.RevertCompactionWithOutcome(ctx, c.Principal, service.CompactionRevertRequest{Ref: p.Ref, BaseRevision: p.BaseRevision, Expect: p.Expect, HumanPresence: p.HumanPresence}, writeMeta(c))
		return writeOutcome(out), err
	}
	return nil, &model.Error{Data: model.ErrorData{Code: "method_not_found"}}
}

func invalidCompactionParams(err error) error {
	return &model.Error{Data: model.ErrorData{Code: "invalid_params", Hint: err.Error()}}
}

func (s *Server) projectCompactionError(ctx context.Context, call Call, cause error, mapped *wire.Error) *wire.Error {
	details := mapped.Data.Details
	mapped.Data.Hint, mapped.Data.Details, mapped.Data.TraceID = "", nil, ""
	id, _ := details["id"].(string)
	tier := details["tier"]
	// The service knows which row it selected even if the underlying error
	// has a different ID or carries no public details (for example forbidden).
	var selected interface{ CompactionSelection() (string, int) }
	if errors.As(cause, &selected) {
		var level int
		id, level = selected.CompactionSelection()
		tier = level
	}
	if id == "" {
		return mapped
	}
	ref := model.RefByID(id, "0")
	visible, _ := s.projectCommitResults(ctx, call, []model.OpResult{{Ref: ref}}, false)
	if len(visible) != 1 || visible[0].Ref != ref {
		// Even a refusal code or retry flag can distinguish a hidden candidate
		// from an empty selection. Match the empty-selection response.
		return s.registry.catalog.NewError("compaction_unavailable", "", nil)
	}
	code := mapped.Data.Code
	if code == "forbidden" || strings.HasPrefix(code, "authz_") || code == "idempotency_key_reused" {
		return mapped
	}
	safe := map[string]any{"id": id}
	if level, ok := compactionNatural(tier); ok && (level == "1" || level == "2") {
		safe["tier"] = level
	}
	if code == "busy" {
		if revision, ok := compactionNatural(details["committedRevision"]); ok {
			safe["committedRevision"] = revision
			if key, ok := details["idempotencyKey"].(string); ok && key == call.Meta.IdempotencyKey {
				safe["idempotencyKey"] = key
			}
			if pending, ok := details["responsePending"].(bool); ok {
				safe["responsePending"] = pending
			}
		}
	}
	mapped.Data.Details = safe
	return mapped
}

func compactionNatural(value any) (model.Natural, bool) {
	var number model.Natural
	raw, err := json.Marshal(value)
	if err != nil || json.Unmarshal(raw, &number) != nil {
		return "", false
	}
	return number, true
}
