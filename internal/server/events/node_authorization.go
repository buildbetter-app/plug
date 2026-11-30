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
// policy. Each event uses a current snapshot. A pull page also validates
// that these snapshots still belong to the same generation at release.
type NodeAuthorization struct {
	Policy interface {
		core.Authorization
		core.ResourceAuthorization
	}
	ReadPolicyGeneration core.ReadPolicyGeneration
	Restricted           func() bool
	Store                driver.Store
	ReadNode             func(context.Context, model.PrincipalRef, driver.Reader, model.Ref) error
}

type pageAuthority struct {
	incarnation      string
	head             model.Revision
	leaseEpoch       uint64
	policyGeneration uint64
}

func (a NodeAuthorization) pageAuthority(ctx context.Context) (pageAuthority, error) {
	if a.Store == nil {
		return pageAuthority{}, core.ErrResourceAuthorization
	}
	health, err := a.Store.Health(ctx)
	if err != nil {
		return pageAuthority{}, err
	}
	if err := ctx.Err(); err != nil {
		return pageAuthority{}, err
	}
	if health.Role != "active" || health.Incarnation == "" || health.Head.Validate() != nil {
		return pageAuthority{}, pageAuthorityChanged()
	}
	generation, err := a.ReadPolicyGeneration.Current(ctx)
	if err != nil {
		return pageAuthority{}, err
	}
	return pageAuthority{
		incarnation: health.Incarnation, head: health.Head,
		leaseEpoch: health.LeaseEpoch, policyGeneration: generation,
	}, nil
}

// BindDeliveryAuthority captures a marked reader's ledger and host policy
// generations. Validate after the last disclosure decision and before handing
// data or a cursor to the caller. Unmarked readers return a nil validator.
func BindDeliveryAuthority(ctx context.Context, policy core.Authorization) (func() error, error) {
	authority, marked := policy.(interface {
		pageAuthority(context.Context) (pageAuthority, error)
	})
	if !marked {
		return nil, nil
	}
	start, err := authority.pageAuthority(ctx)
	if err != nil {
		return nil, err
	}
	return func() error {
		end, err := authority.pageAuthority(ctx)
		if err != nil {
			return err
		}
		if end != start {
			return pageAuthorityChanged()
		}
		return nil
	}, nil
}

func pageAuthorityChanged() error {
	return &model.Error{Data: model.ErrorData{Code: "authz_unavailable", Retryable: true, Hint: "retry the request with current event page authority"}}
}

func (a NodeAuthorization) Read(ctx context.Context, by model.PrincipalRef, event model.DurableEvent) (core.Visibility, error) {
	// The event policy receives mutable details. Keep the committed identities
	// it will disclose so the final point check uses the original pins.
	var noticeIDs []string
	if event.Type == model.EventDependencyConditionUnmet {
		details := event.Details
		if details == nil {
			return core.Visibility{}, core.ErrNoticeUnavailable
		}
		noticeIDs = []string{details.Dependent.Ref.ID, details.BlockerAfter.Ref.ID, details.Ontology.Ref.ID}
		if details.Ontology.Project != nil {
			noticeIDs = append(noticeIDs, details.Ontology.Project.ID)
		}
	}
	visible, err := a.Policy.Read(ctx, by, event)
	if err != nil {
		return core.Visibility{}, eventPolicyFailure(ctx, err)
	}
	if !visible.Readable && !visible.PreviouslyVisible {
		return visible, nil
	}
	owner, bead := strings.CutPrefix(event.Resource, "bead/")
	edge := core.IsStandaloneEdge(event)
	restrictedCaller := by.Kind == "agent" || by.Sponsor != nil || len(by.Caveats) != 0
	if !bead && !edge && (restrictedCaller || a.Restricted == nil || a.Restricted()) {
		return core.Visibility{}, nil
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
		if edge || len(noticeIDs) != 0 {
			return core.Visibility{}, nil
		}
		return visible, nil
	}
	readRef := func(ref model.Ref) (bool, error) { return read(ref.ID) }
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
	}
	// The earlier per-resource checks can observe different revisions. All
	// notice pins must also be readable together on this delivery's reader.
	for _, id := range noticeIDs {
		if allowed, err := read(id); err != nil || !allowed {
			return core.Visibility{}, err
		}
	}
	// ProjectEvent applies these decisions to the original committed actor.
	// A policy may edit its detached event or return its own narrower set.
	// Neither can add an ID or re-expose one removed at enqueue.
	actorRefs := map[string]bool{}
	_, _, err = event.Principal.ProjectNodeRefs(func(ref model.Ref) (bool, error) {
		if visible.ActorRefs != nil && !visible.ActorRefs[ref.ID] {
			return false, nil
		}
		allowed, err := readRef(ref)
		if allowed {
			actorRefs[ref.ID] = true
		}
		return allowed, err
	})
	if err != nil {
		return core.Visibility{}, err
	}
	visible.ActorRefs = actorRefs
	if edge {
		return visible, nil
	}
	kind, _, _ := strings.Cut(event.Resource, "/")
	for _, side := range []*map[string]any{&visible.Before, &visible.After} {
		if bead {
			masked, changed, err := projectNodeRelations(*side, read)
			if err != nil {
				return core.Visibility{}, err
			}
			*side = masked
			visible.Redacted = visible.Redacted || changed
		}
		masked, changed, err := model.ProjectRecordActors(*side, kind, readRef)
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
	if err != nil {
		return core.ResourceVisibility{}, eventPolicyFailure(ctx, err)
	}
	if !visible.Readable || visible.Redacted {
		return visible, nil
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
	if err != nil {
		return false, eventPolicyFailure(ctx, err)
	}
	return true, nil
}

// The event scan selects the resources. Policy errors can contain IDs or
// private facts about them, even when the page itself is withheld.
func eventPolicyFailure(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if errors.Is(err, core.ErrResourceAuthorization) {
		return core.ErrResourceAuthorization
	}
	if errors.Is(err, core.ErrNoticeUnavailable) {
		return core.ErrNoticeUnavailable
	}
	return &model.Error{Data: model.ErrorData{Code: "authz_unavailable", Retryable: true}}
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
