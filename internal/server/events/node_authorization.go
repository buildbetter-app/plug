package events

import (
	"context"
	"errors"
	"maps"
	"strings"

	core "github.com/buildbetter-app/plugs/internal/core/events"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// NodeAuthorization intersects a marked ledger's event policy with the point
// policy. Each event gets one current snapshot, including when an already
// queued event is checked again immediately before delivery.
type NodeAuthorization struct {
	Policy interface {
		core.Authorization
		core.ResourceAuthorization
	}
	Restricted func() bool
	Store      driver.Store
	ReadNode   func(context.Context, model.PrincipalRef, driver.Reader, model.Ref) error
}

func (a NodeAuthorization) Read(ctx context.Context, by model.PrincipalRef, event model.DurableEvent) (core.Visibility, error) {
	visible, err := a.Policy.Read(ctx, by, event)
	if err != nil || !visible.Readable && !visible.PreviouslyVisible {
		return visible, err
	}
	owner, bead := strings.CutPrefix(event.Resource, "bead/")
	edge := core.IsStandaloneEdge(event)
	if !bead && !edge {
		if a.Restricted == nil || a.Restricted() {
			return core.Visibility{}, nil
		}
		return visible, nil
	}
	current, err := a.openCurrent(ctx)
	if err != nil {
		return core.Visibility{}, err
	}
	defer current.Close()
	decisions := map[string]bool{}
	read := func(id string) (bool, error) {
		if id == "" {
			return false, nil
		}
		if allowed, found := decisions[id]; found {
			return allowed, nil
		}
		allowed, err := a.canRead(ctx, by, current, model.RefByID(id, model.Natural64(0)))
		decisions[id] = allowed
		return allowed, err
	}
	if bead {
		if allowed, err := read(owner); err != nil || !allowed {
			return core.Visibility{}, err
		}
	}
	// The independent policy may request a visibility-lost marker. Its
	// resource name is also a disclosure and must pass the current point check.
	if !visible.Readable {
		if edge {
			return core.Visibility{}, nil
		}
		return visible, nil
	}
	if edge {
		// The relation's properties, provenance and changed paths are one
		// disclosure. The reader also requires the full event-policy images.
		if visible.Redacted || visible.Before == nil && visible.After == nil {
			return core.Visibility{}, nil
		}
		for _, image := range []map[string]any{visible.Before, visible.After} {
			if image == nil {
				continue
			}
			for _, end := range []string{"source", "target"} {
				if allowed, err := read(endpointID(image[end])); err != nil || !allowed {
					return core.Visibility{}, err
				}
			}
		}
		return visible, nil
	}
	if event.Details != nil {
		// Bind both notice endpoints to this decision, even when the earlier
		// individual resource checks observed a different policy snapshot.
		if allowed, err := read(event.Details.BlockerAfter.Ref.ID); err != nil || !allowed {
			return core.Visibility{}, err
		}
	}
	for _, side := range []*map[string]any{&visible.Before, &visible.After} {
		masked, changed, err := projectNodeRelations(*side, read)
		if err != nil {
			return core.Visibility{}, err
		}
		*side = masked
		visible.Redacted = visible.Redacted || changed
	}
	return visible, nil
}

func (a NodeAuthorization) ReadResource(ctx context.Context, by model.PrincipalRef, resource model.AuditResource) (core.ResourceVisibility, error) {
	visible, err := a.Policy.ReadResource(ctx, by, resource)
	if err != nil || !visible.Readable || visible.Redacted || resource.Kind != "bead" {
		return visible, err
	}
	current, err := a.openCurrent(ctx)
	if err != nil {
		return core.ResourceVisibility{}, err
	}
	defer current.Close()
	allowed, err := a.canRead(ctx, by, current, resource.Ref)
	return core.ResourceVisibility{Readable: allowed}, err
}

func (a NodeAuthorization) openCurrent(ctx context.Context) (driver.Reader, error) {
	meta, err := a.Store.Meta(ctx)
	if err != nil {
		return nil, err
	}
	return a.Store.Read(ctx, driver.View{Incarnation: meta.Incarnation})
}

func (a NodeAuthorization) canRead(ctx context.Context, by model.PrincipalRef, current driver.Reader, ref model.Ref) (bool, error) {
	if a.ReadNode == nil {
		return false, core.ErrResourceAuthorization
	}
	err := a.ReadNode(ctx, by, current, ref)
	var denied *model.Error
	if errors.As(err, &denied) && (denied.Data.Code == "forbidden" || denied.Data.Code == "not_found") {
		return false, nil
	}
	return err == nil, err
}

func endpointID(value any) string {
	ref, _ := value.(map[string]any)
	id, _ := ref["id"].(string)
	return id
}

// A projected event still belongs to the independent policy. Copy the outer
// map and relation list before removing anything so a later reader can see
// the complete event when its own permissions allow it.
func projectNodeRelations(body map[string]any, read func(string) (bool, error)) (map[string]any, bool, error) {
	parent, metadata := body["parent"], body["parentMetadata"]
	raw, hasLinks := body["links"]
	if parent == nil && metadata == nil && !hasLinks {
		return body, false, nil
	}
	projected := maps.Clone(body)
	changed := false
	if parent != nil || metadata != nil {
		allowed, err := read(endpointID(parent))
		if err != nil {
			return nil, false, err
		}
		if !allowed {
			if parent != nil {
				projected["parent"] = map[string]any{"exists": true}
			}
			delete(projected, "parentMetadata")
			changed = true
		}
	}
	links, valid := raw.([]any)
	if hasLinks && !valid {
		delete(projected, "links")
		changed = true
	}
	var kept []any
	for _, item := range links {
		link, _ := item.(map[string]any)
		id := endpointID(link["to"])
		if id != "" && link["targetKind"] == string(model.LinkTargetExternal) {
			kept = append(kept, item)
			continue
		}
		allowed, err := read(id)
		if err != nil {
			return nil, false, err
		}
		if allowed {
			kept = append(kept, item)
		}
	}
	if len(kept) != len(links) {
		if len(kept) == 0 {
			delete(projected, "links")
		} else {
			projected["links"] = kept
		}
		changed = true
	}
	return projected, changed, nil
}
