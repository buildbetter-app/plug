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

// identityFacts seals the lifetime of each spelling, including keys that are
// present only in the retained version catalog or in a terminal provider route.
// All IDs are registered before examining any slug.
func identityFacts(first map[string]model.Revision, input scopemigration.Input, cfg scopemigration.Config, p scopemigration.Plan) ([]driver.NameFact, error) {
	r := model.Natural64(p.Revision)
	names := map[string]driver.NameReservation{}
	addID := func(id string, from model.Revision) {
		if _, ok := names[id]; !ok && id != "" {
			names[id] = driver.NameReservation{Kind: driver.NameID, ID: id, From: from}
		}
	}
	for id, rev := range first {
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
	versions := slices.Clone(input.Versions)
	slices.SortFunc(versions, func(a, b scopemigration.Version) int {
		return cmp.Or(cmp.Compare(a.ID, b.ID), cmp.Compare(a.Revision, b.Revision))
	})
	for _, v := range versions {
		var body struct {
			Slug string `json:"slug"`
		}
		if !v.Deleted {
			if err := json.Unmarshal(v.Body, &body); err != nil {
				return nil, err
			}
		}
		if err := set(v.ID, body.Slug, model.Natural64(v.Revision)); err != nil {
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
