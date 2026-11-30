package model

import (
	"encoding/json"
	"errors"
	"maps"
	"slices"
)

// ProjectNodeRefs filters node-valued caveats on a detached actor for display.
// The original principal remains the authority for every policy decision.
func (p PrincipalRef) ProjectNodeRefs(read func(Ref) (bool, error)) (PrincipalRef, bool, error) {
	if len(p.Caveats) == 0 && p.Sponsor == nil {
		return p, false, nil
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return PrincipalRef{}, false, err
	}
	var actor map[string]any
	if err := decodeJSON(raw, &actor); err != nil {
		return PrincipalRef{}, false, err
	}
	projected, changed, err := projectActor(actor, read)
	if err != nil || !changed {
		return p, false, err
	}
	raw, err = json.Marshal(projected)
	if err != nil {
		return PrincipalRef{}, false, err
	}
	var result PrincipalRef
	err = json.Unmarshal(raw, &result)
	return result, true, err
}

// ProjectRecordActors visits only the typed actor members of a decoded
// stored image. Metadata, user fields and imported author text are opaque.
func ProjectRecordActors(image map[string]any, kind string, read func(Ref) (bool, error)) (map[string]any, bool, error) {
	var paths [][]string
	switch kind {
	case "bead":
		paths = [][]string{{"createdBy"}, {"comments", "principal"}, {"lease", "principal"}}
	case "workflow_item":
		paths = [][]string{{"comments", "principal"}, {"claim", "principal"}}
	case "memory":
		paths = [][]string{{"sourceOverlay", "principal"}}
	}
	result := image
	changed := false
	for _, path := range paths {
		projected, masked, err := projectActorPath(result, path, read)
		if err != nil {
			return nil, false, err
		}
		if masked {
			result, changed = projected.(map[string]any), true
		}
	}
	return result, changed, nil
}

func projectActorPath(value any, path []string, read func(Ref) (bool, error)) (any, bool, error) {
	if value == nil {
		return value, false, nil
	}
	if items, ok := value.([]any); ok && len(path) != 0 {
		projected := items
		changed := false
		for i, item := range items {
			result, masked, err := projectActorPath(item, path, read)
			if err != nil {
				return nil, false, err
			}
			if masked {
				if !changed {
					projected, changed = slices.Clone(items), true
				}
				projected[i] = result
			}
		}
		return projected, changed, nil
	}
	object, ok := value.(map[string]any)
	if !ok {
		return nil, false, errors.New("invalid record actor image")
	}
	if len(path) == 0 {
		return projectActor(object, read)
	}
	key := path[0]
	child, changed, err := projectActorPath(object[key], path[1:], read)
	if err != nil || !changed {
		return object, false, err
	}
	projected := maps.Clone(object)
	projected[key] = child
	return projected, true, nil
}

func projectActor(actor map[string]any, read func(Ref) (bool, error)) (map[string]any, bool, error) {
	projected := actor
	changed := false
	if raw := actor["sponsor"]; raw != nil {
		sponsor, ok := raw.(map[string]any)
		if !ok {
			return nil, false, errors.New("invalid record actor sponsor")
		}
		value, masked, err := projectActor(sponsor, read)
		if err != nil {
			return nil, false, err
		}
		if masked {
			projected, changed = maps.Clone(actor), true
			projected["sponsor"] = value
		}
	}
	if actor["caveats"] == nil {
		return projected, changed, nil
	}
	caveats, ok := actor["caveats"].(map[string]any)
	if !ok {
		return nil, false, errors.New("invalid record actor caveats")
	}
	var filtered map[string]any
	for _, key := range []string{"refs", "projects", "scopes"} {
		raw, found := caveats[key]
		if !found {
			continue
		}
		items, ok := raw.([]any)
		kept := make([]any, 0, len(items))
		for _, item := range items {
			var ref Ref
			data, err := json.Marshal(item)
			if err != nil || json.Unmarshal(data, &ref) != nil || !ref.IsID() || ref.ID == "" || !ref.Branch.IsZero() {
				continue
			}
			allowed, err := read(ref)
			if err != nil {
				return nil, false, err
			}
			if allowed {
				kept = append(kept, item)
			}
		}
		if !ok || len(kept) != len(items) {
			if filtered == nil {
				filtered = maps.Clone(caveats)
			}
			filtered[key] = kept
		}
	}
	if filtered != nil {
		if !changed {
			projected = maps.Clone(actor)
		}
		projected["caveats"], changed = filtered, true
	}
	return projected, changed, nil
}
