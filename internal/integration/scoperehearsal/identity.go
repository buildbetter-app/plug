package scoperehearsal

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/scopemigration"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// Storage versions are full bases, tombstones or a single root replacement.
func physicalSlug(v driver.Version) (string, error) {
	if v.Deleted {
		return "", nil
	}
	body := v.Body
	if !v.Base {
		var patch []struct {
			Op    string
			Path  *string
			Value json.RawMessage
		}
		if err := json.Unmarshal(v.Patch, &patch); err != nil {
			return "", err
		}
		if len(patch) != 1 || patch[0].Op != "replace" || patch[0].Path == nil || *patch[0].Path != "" {
			return "", fmt.Errorf("invalid root replacement")
		}
		body = patch[0].Value
	}
	var fields struct {
		Slug *string `json:"slug"`
	}
	if err := json.Unmarshal(body, &fields); err != nil {
		return "", err
	}
	if fields.Slug == nil {
		return "", nil
	}
	return *fields.Slug, model.ValidateSlug(*fields.Slug)
}

// identityFacts seals the lifetime of each spelling, including keys that are
// present only in the retained version catalog or in a terminal provider route.
// All IDs are registered before examining any slug.
func identityFacts(image retainedImage, input scopemigration.Input, cfg scopemigration.Config, p scopemigration.Plan) ([]driver.NameFact, error) {
	r := model.Natural64(p.Revision)
	names := map[string]driver.NameReservation{}
	addID := func(id string, from model.Revision) {
		if _, ok := names[id]; !ok && id != "" {
			names[id] = driver.NameReservation{Kind: driver.NameID, ID: id, From: from}
		}
	}
	for id, rev := range image.first {
		addID(id, rev)
	}
	for _, id := range input.ReservedKeys {
		addID(id, r)
	}
	for _, v := range input.ProviderItems {
		addID(v.ID, r)
	}
	for _, v := range input.ProviderNodes {
		addID(v.ID, r)
	}
	addID(scopemigration.MarkerID, r)
	for _, v := range p.Changes {
		addID(v.ID, r)
	}
	for _, target := range cfg.Targets {
		addID(target.ID, r)
	}
	set := func(id, slug string, at model.Revision) error {
		owner, ok := names[id]
		if !ok {
			return fmt.Errorf("slug owner %q missing from retained inventory", id)
		}
		if owner.CurrentSlug == slug {
			return nil
		}
		if owner.CurrentSlug != "" {
			old := names[owner.CurrentSlug]
			old.Retired = at
			names[owner.CurrentSlug] = old
		}
		if slug != "" {
			if _, ok := names[slug]; ok {
				return fmt.Errorf("spelling %q already reserved", slug)
			}
			if err := model.ValidateSlug(slug); err != nil {
				return err
			}
			names[slug] = driver.NameReservation{Kind: driver.NameSlug, ID: id, From: at}
		}
		owner.CurrentSlug = slug
		names[id] = owner
		return nil
	}
	for _, v := range image.slugs {
		if err := set(v.id, v.slug, v.revision); err != nil {
			return nil, err
		}
	}
	for _, v := range cfg.Targets {
		if err := set(v.ID, v.Slug, r); err != nil {
			return nil, err
		}
	}
	facts := make([]driver.NameFact, 0, len(names))
	for _, name := range slices.Sorted(maps.Keys(names)) {
		facts = append(facts, driver.NameFact{Spelling: name, Claim: names[name]})
	}
	return facts, nil
}

func identityDigest(facts []driver.NameFact) (string, error) {
	b, err := json.Marshal(facts)
	if err != nil {
		return "", err
	}
	return hashBytes(b), nil
}

func verifyIdentity(ctx context.Context, r driver.Reader, expected string) error {
	rows, err := r.DerivedRows(ctx, driver.DerivedReferenceIndex, driver.NameRegistryPrefix)
	if err != nil {
		return err
	}
	facts := make([]driver.NameFact, 0, len(rows))
	for _, row := range rows {
		name, claim, err := driver.DecodeNameReservation(row)
		if err != nil {
			return err
		}
		facts = append(facts, driver.NameFact{Spelling: name, Claim: claim})
	}
	slices.SortFunc(facts, func(a, b driver.NameFact) int { return cmp.Compare(a.Spelling, b.Spelling) })
	got, err := identityDigest(facts)
	if err != nil {
		return err
	}
	if got != expected {
		return fmt.Errorf("reopened ID and slug reservations differ from the sealed migration")
	}
	return nil
}
