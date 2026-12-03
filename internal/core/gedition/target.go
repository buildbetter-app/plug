package gedition

import (
	"encoding/json"
	"fmt"

	"github.com/buildbetter-app/plugs/internal/core/model"
)

// ManagementTarget is the strict v2 ontology management target:
// exactly {"kind":"base"} or {"kind":"scope","scope":{"type":...,"id":...}}.
// Missing type/ID, slug members, unknown fields, and mixed arms are refused.
type ManagementTarget struct {
	Kind  string               `json:"kind"`
	Scope *model.ScopeSelector `json:"scope,omitempty"`
}

// BaseTarget returns the explicit base management target.
func BaseTarget() ManagementTarget { return ManagementTarget{Kind: TargetKindBase} }

// ScopeTarget returns a typed scope management target.
func ScopeTarget(sel model.ScopeSelector) ManagementTarget {
	copySel := sel
	return ManagementTarget{Kind: TargetKindScope, Scope: &copySel}
}

// Validate checks ManagementTarget invariants.
func (t ManagementTarget) Validate() error {
	switch t.Kind {
	case TargetKindBase:
		if t.Scope != nil {
			return fmt.Errorf("gedition target: base target must not carry scope")
		}
		return nil
	case TargetKindScope:
		if t.Scope == nil {
			return fmt.Errorf("gedition target: scope target requires scope")
		}
		if err := t.Scope.Validate(); err != nil {
			return fmt.Errorf("gedition target: %w", err)
		}
		return nil
	default:
		return fmt.Errorf("gedition target: kind must be %q or %q, got %q", TargetKindBase, TargetKindScope, t.Kind)
	}
}

// CanonicalKey returns "" for base or CanonicalScopeKey(*t.Scope) for scope.
func (t ManagementTarget) CanonicalKey() string {
	if t.Kind == TargetKindScope && t.Scope != nil {
		return CanonicalScopeKey(*t.Scope)
	}
	return ""
}

// MarshalJSON validates and encodes t in canonical closed form.
func (t ManagementTarget) MarshalJSON() ([]byte, error) {
	if err := t.Validate(); err != nil {
		return nil, err
	}
	if t.Kind == TargetKindBase {
		return json.Marshal(struct {
			Kind string `json:"kind"`
		}{Kind: TargetKindBase})
	}
	return json.Marshal(struct {
		Kind  string              `json:"kind"`
		Scope model.ScopeSelector `json:"scope"`
	}{Kind: TargetKindScope, Scope: *t.Scope})
}

// UnmarshalJSON strictly decodes a ManagementTarget, refusing duplicate keys,
// case-mismatched keys, unknown fields, null arms, slug members, missing
// type/id, and mixed base/scope arms.
func (t *ManagementTarget) UnmarshalJSON(data []byte) error {
	top, err := decodeStrictObjectMap(data)
	if err != nil {
		return fmt.Errorf("gedition target: %w", err)
	}
	for key := range top {
		if key != "kind" && key != "scope" {
			return fmt.Errorf("gedition target: unknown member %q", key)
		}
	}
	rawKind, ok := top["kind"]
	if !ok {
		return fmt.Errorf("gedition target: missing required member \"kind\"")
	}
	var kind string
	if err := json.Unmarshal(rawKind, &kind); err != nil || string(rawKind) == "null" {
		return fmt.Errorf("gedition target: kind must be a string")
	}
	rawScope, hasScope := top["scope"]
	switch kind {
	case TargetKindBase:
		if hasScope {
			return fmt.Errorf("gedition target: base target must not include member \"scope\"")
		}
		*t = ManagementTarget{Kind: TargetKindBase}
		return nil
	case TargetKindScope:
		if !hasScope {
			return fmt.Errorf("gedition target: scope target requires member \"scope\"")
		}
		scopeMap, err := decodeStrictObjectMap(rawScope)
		if err != nil {
			return fmt.Errorf("gedition target: scope must be an object: %w", err)
		}
		for key := range scopeMap {
			switch key {
			case "type", "id":
			case "slug":
				return fmt.Errorf("gedition target: scope member \"slug\" is not permitted on management targets")
			default:
				return fmt.Errorf("gedition target: unknown scope member %q", key)
			}
		}
		rawType, hasType := scopeMap["type"]
		rawID, hasID := scopeMap["id"]
		if !hasType || !hasID {
			return fmt.Errorf("gedition target: scope requires both \"type\" and \"id\"")
		}
		var sel model.ScopeSelector
		if err := json.Unmarshal(rawType, &sel.Type); err != nil || string(rawType) == "null" {
			return fmt.Errorf("gedition target: scope.type must be a string")
		}
		if err := json.Unmarshal(rawID, &sel.ID); err != nil || string(rawID) == "null" {
			return fmt.Errorf("gedition target: scope.id must be a string")
		}
		if err := sel.Validate(); err != nil {
			return fmt.Errorf("gedition target: %w", err)
		}
		*t = ManagementTarget{Kind: TargetKindScope, Scope: &sel}
		return nil
	default:
		return fmt.Errorf("gedition target: kind must be %q or %q, got %q", TargetKindBase, TargetKindScope, kind)
	}
}

// DecodeManagementTarget strictly decodes and validates a ManagementTarget.
func DecodeManagementTarget(data []byte) (ManagementTarget, error) {
	var target ManagementTarget
	if err := json.Unmarshal(data, &target); err != nil {
		return ManagementTarget{}, err
	}
	if err := target.Validate(); err != nil {
		return ManagementTarget{}, err
	}
	return target, nil
}
