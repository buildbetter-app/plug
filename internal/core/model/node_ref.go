package model

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
)

const MaxSlugBytes = 64
const SlugPattern = "^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$"

var explicitSlug = regexp.MustCompile(SlugPattern)

func ValidateSlug(value string) error {
	if len(value) > MaxSlugBytes || !explicitSlug.MatchString(value) {
		return fmt.Errorf("slug must match %s and be at most %d bytes", SlugPattern, MaxSlugBytes)
	}
	return nil
}

// CanonicalizeSlug converts a display name into the default plugin's slug stem.
func CanonicalizeSlug(name string) (string, error) {
	var out strings.Builder
	separator := false
	for i := 0; i < len(name); i++ {
		c := name[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9') {
			separator = out.Len() > 0
			continue
		}
		if separator {
			out.WriteByte('-')
			separator = false
		}
		out.WriteByte(c)
		if out.Len() > MaxSlugBytes {
			return "", fmt.Errorf("derived slug exceeds %d bytes", MaxSlugBytes)
		}
	}
	slug := out.String()
	return slug, ValidateSlug(slug)
}

// NodeRef is an exact ID or an exact slug. Scalar adapters have a separate
// ID-first resolver. Neither arm of this union falls back to the other.
type NodeRef struct {
	ID   *string `json:"id,omitempty"`
	Slug *string `json:"slug,omitempty"`
}

func NodeRefByID(id string) NodeRef     { return NodeRef{ID: &id} }
func NodeRefBySlug(slug string) NodeRef { return NodeRef{Slug: &slug} }

func (r NodeRef) Validate() error {
	if (r.ID == nil) == (r.Slug == nil) {
		return fmt.Errorf("node reference requires exactly one of id or slug")
	}
	if r.Slug != nil {
		return ValidateSlug(*r.Slug)
	}
	if *r.ID == "" {
		return fmt.Errorf("node reference id is empty")
	}
	return nil
}

func (r NodeRef) IsID() bool { return r.ID != nil }

func (r NodeRef) Value() string {
	if r.ID != nil {
		return *r.ID
	}
	if r.Slug != nil {
		return *r.Slug
	}
	return ""
}

func (r NodeRef) MarshalJSON() ([]byte, error) {
	if err := r.Validate(); err != nil {
		return nil, err
	}
	type wire NodeRef
	return json.Marshal(wire(r))
}

func (r *NodeRef) UnmarshalJSON(raw []byte) error {
	var ref NodeRef
	if !json.Valid(raw) {
		return fmt.Errorf("invalid node reference JSON")
	}
	err := VisitJSONObject(raw, func(key string, raw []byte) error {
		if ref.ID != nil || ref.Slug != nil {
			return fmt.Errorf("node reference requires exactly one member")
		}
		var value string
		if err := json.Unmarshal(raw, &value); err != nil {
			return err
		}
		switch key {
		case "id":
			ref = NodeRefByID(value)
		case "slug":
			ref = NodeRefBySlug(value)
		default:
			return fmt.Errorf("unknown node reference member %q", key)
		}
		return nil
	})
	if err != nil {
		return err
	}
	if err := ref.Validate(); err != nil {
		return err
	}
	*r = ref
	return nil
}
