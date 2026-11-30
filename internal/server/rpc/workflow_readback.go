package rpc

import (
	"context"
	"encoding/json"
	"slices"

	"github.com/buildbetter-app/plugs/internal/api/wire"
	"github.com/buildbetter-app/plugs/internal/core/model"
	workflowplugin "github.com/buildbetter-app/plugs/plugins/workflow"
)

type workflowReadbackService interface {
	WithWorkflowReadback(context.Context, model.PrincipalRef, string, string, func(func(model.Ref) bool)) bool
}

// scopedWorkflowResult keeps the private provider partition available to the
// current-policy projection after dispatch.
type scopedWorkflowResult struct {
	result  any
	project string
}

type workflowReadbackItem struct {
	workflowplugin.ItemView
	RunID *string `json:"runId,omitempty"`
}

type workflowInvokeReadback struct {
	Plane string                  `json:"plane"`
	Run   *workflowplugin.RunView `json:"run,omitempty"`
	Items []workflowReadbackItem  `json:"items"`
}

type workflowDemoteReadback struct {
	Run  *workflowplugin.RunView `json:"run,omitempty"`
	Item *workflowReadbackItem   `json:"item,omitempty"`
}

func isWorkflowReadback(method string) bool {
	switch method {
	case "x.workflow.invoke", "x.workflow.run.promote", "x.workflow.run.demote":
		return true
	}
	return false
}

// workflowReadback runs only after successful execution. A failed projection,
// including an unavailable policy or an invalid retained projection, returns
// a schema-valid success with the potentially protected fields omitted.
func (s *Server) workflowReadback(ctx context.Context, by model.PrincipalRef, desc wire.MethodDesc, meta wire.Meta, params json.RawMessage, result any) (encoded []byte) {
	project := meta.Project
	var fallback any = struct{}{}
	if desc.Name == "x.workflow.invoke" {
		var input struct{ Project, Mode string }
		// The input has already passed the selected catalog's validation.
		_ = json.Unmarshal(params, &input)
		project = input.Project
		fallback = workflowInvokeReadback{Plane: input.Mode, Items: []workflowReadbackItem{}}
	}
	scoped, typed := result.(scopedWorkflowResult)
	if typed {
		project, result = scoped.project, scoped.result
	}
	encoded, _ = json.Marshal(fallback)
	defer func() { _ = recover() }() // A read adapter panic cannot undo publication.
	policy, ok := s.registry.nodeReferences.(workflowReadbackService)
	if !ok || meta.DryRun {
		return encoded
	}
	var output any
	if !policy.WithWorkflowReadback(ctx, by, project, meta.Agent, func(read func(model.Ref) bool) {
		output = projectWorkflowReadback(result, read)
	}) || output == nil {
		return encoded
	}
	projected, err := json.Marshal(output)
	if typed {
		projected, err = redactScopedWorkflowResult(output)
	}
	if err == nil && s.registry.catalog.ValidateResult(desc, projected) == nil {
		encoded = projected
	}
	return encoded
}

// Marshal only the provider objects through RawMessage maps. The public
// envelopes retain their field order and nested values keep their exact bytes.
func redactScopedWorkflowResult(result any) ([]byte, error) {
	redact := func(value any) (json.RawMessage, error) {
		raw, err := json.Marshal(value)
		if err != nil {
			return nil, err
		}
		var object map[string]json.RawMessage
		if err := json.Unmarshal(raw, &object); err != nil || object == nil {
			return nil, err
		}
		delete(object, "project")
		return json.Marshal(object)
	}
	switch v := result.(type) {
	case workflowInvokeReadback:
		out := struct {
			Plane string            `json:"plane"`
			Run   json.RawMessage   `json:"run,omitempty"`
			Items []json.RawMessage `json:"items"`
		}{Plane: v.Plane, Items: make([]json.RawMessage, 0, len(v.Items))}
		var err error
		if out.Run, err = redact(v.Run); err != nil {
			return nil, err
		}
		for _, item := range v.Items {
			raw, err := redact(item)
			if err != nil {
				return nil, err
			}
			out.Items = append(out.Items, raw)
		}
		return json.Marshal(out)
	case workflowDemoteReadback:
		run, err := redact(v.Run)
		if err != nil {
			return nil, err
		}
		item, err := redact(v.Item)
		if err != nil {
			return nil, err
		}
		return json.Marshal(struct {
			Run  json.RawMessage `json:"run,omitempty"`
			Item json.RawMessage `json:"item,omitempty"`
		}{run, item})
	default:
		return json.Marshal(result)
	}
}

func projectWorkflowReadback(result any, read func(model.Ref) bool) any {
	decisions := map[string]bool{}
	readID := func(id string) bool {
		if allowed, checked := decisions[id]; checked {
			return allowed
		}
		allowed := id != "" && read(model.RefByID(id, model.Natural64(0)))
		decisions[id] = allowed
		return allowed
	}
	readRef := func(ref model.Ref) bool { return ref.IsID() && ref.Branch.IsZero() && readID(ref.ID) }
	actorRead := func(ref model.Ref) (bool, error) { return readRef(ref), nil }
	projectItem := func(item workflowplugin.ItemView) (*workflowReadbackItem, error) {
		if item.Claim != nil {
			claim := *item.Claim
			actor, _, err := claim.Principal.ProjectNodeRefs(actorRead)
			if err != nil {
				return nil, err
			}
			claim.Principal, item.Claim = actor, &claim
		}
		item.Comments = slices.Clone(item.Comments)
		for i, comment := range item.Comments {
			actor, _, err := comment.Principal.ProjectNodeRefs(actorRead)
			if err != nil {
				return nil, err
			}
			item.Comments[i].Principal = actor
		}
		if item.Parent != nil && !readRef(*item.Parent) {
			item.Parent = nil
		}
		links := make([]workflowplugin.RelationView, 0, len(item.Links))
		for _, link := range item.Links {
			if !link.External && readID(link.From) && readRef(link.To) {
				links = append(links, link)
			}
		}
		item.Links = links
		// These aggregates derive from the full graph, including hidden edges.
		item.ChildCounter, item.Blocked = 0, false
		return &workflowReadbackItem{ItemView: item}, nil
	}
	readRun := func(run *workflowplugin.RunView, item workflowplugin.ItemView) bool {
		return run != nil && run.ID == item.RunID && readID(run.ID)
	}
	switch v := result.(type) {
	case workflowplugin.InvokeResult:
		out := workflowInvokeReadback{Plane: v.Plane, Items: make([]workflowReadbackItem, 0, len(v.Items))}
		for _, item := range v.Items {
			if !readID(item.ID) {
				continue
			}
			projected, err := projectItem(item)
			if err != nil {
				return nil
			}
			if readRun(v.Run, item) {
				out.Run = v.Run
				projected.RunID = &item.RunID
			} else if v.Plane == "permanent" {
				projected.RunID = &item.RunID
			}
			out.Items = append(out.Items, *projected)
		}
		return out
	case workflowplugin.PromoteResult:
		// Promotion retires the source and clears moved relations in its
		// retained receipt. The surviving target has a current read policy.
		out := struct {
			Target *model.Ref `json:"target,omitempty"`
		}{}
		if readRef(v.Target) {
			out.Target = &v.Target
		}
		return out
	case workflowplugin.DemoteResult:
		out := workflowDemoteReadback{}
		if readID(v.Item.ID) {
			item, err := projectItem(v.Item)
			if err != nil {
				return nil
			}
			if readRun(&v.Run, v.Item) {
				out.Run = &v.Run
				item.RunID = &v.Item.RunID
			}
			out.Item = item
		}
		return out
	}
	return nil
}
