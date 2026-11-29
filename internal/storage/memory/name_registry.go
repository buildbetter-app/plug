package memory

import (
	"context"
	"sort"
	"strings"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

func nameReservation(s *state, at uint64, spelling string, records map[string]*driver.Record, staged map[string]driver.LockState) (driver.NameReservation, error) {
	if spelling == "" {
		return driver.NameReservation{}, nil
	}
	ref := model.RefByID(spelling, model.Natural64(0))
	id, err := recordKey(ref)
	if err != nil {
		return driver.NameReservation{}, err
	}
	var first *model.Revision
	if versions := s.versions[id]; len(versions) > 0 {
		n, err := versions[0].Revision.Uint64()
		if err != nil {
			return driver.NameReservation{}, err
		}
		if n <= at {
			first = &versions[0].Revision
		}
	}
	rev := model.Natural64(at)
	if _, found := records[id]; found && first == nil {
		r := model.Natural64(at + 1)
		first = &r
	}
	key := keyID(driver.NameRegistryLock(spelling))
	found := false
	later := false
	state, ok := staged[key]
	if ok {
		found = true
		rev = model.Natural64(at + 1)
	} else {
		h := s.keyHistory[key]
		i := sort.Search(len(h), func(i int) bool { n, _ := h[i].Revision.Uint64(); return n > at })
		found = len(h) > 0
		if i > 0 {
			state = h[i-1]
		} else if len(h) > 0 {
			later = true
			state = h[0]
		}
	}
	if found && (!state.Present || state.Derived == nil || state.Key.Kind != driver.LockDerived || state.Key.Derived == nil || *state.Key.Derived != driver.NameRegistryKey(spelling)) {
		return driver.NameReservation{}, driver.ErrUnsupported
	}
	c, err := driver.VisibleName(spelling, state.Derived, first, rev)
	if later {
		c.CurrentSlug = ""
	}
	return c, err
}
func (r *reader) NameReservation(ctx context.Context, name string) (driver.NameReservation, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if err := r.check(ctx); err != nil {
		return driver.NameReservation{}, err
	}
	return nameReservation(r.state, r.at, name, nil, nil)
}
func (t *transaction) NameReservation(ctx context.Context, name string) (driver.NameReservation, error) {
	t.store.mu.Lock()
	defer t.store.mu.Unlock()
	if err := t.check(ctx); err != nil {
		return driver.NameReservation{}, err
	}
	at, err := t.base.meta.Head.Uint64()
	if err != nil {
		return driver.NameReservation{}, err
	}
	return nameReservation(t.base, at, name, t.records, t.derived)
}

func (t *transaction) validateNamePublication(s *state, h driver.ChangesetHeader, head uint64, revision model.Revision) error {
	installed := func() (bool, error) {
		keys := s.derivedKeys[driver.DerivedReferenceIndex]
		i := sort.SearchStrings(keys, driver.NameRegistryPrefix)
		return i < len(keys) && strings.HasPrefix(keys[i], driver.NameRegistryPrefix), nil
	}
	previous := func(name string) (driver.NameReservation, error) { return nameReservation(s, head, name, nil, nil) }
	live := func(key string) (bool, error) { _, ok := s.records[key]; return ok, nil }
	return driver.ValidateNamePublication(h, revision, t.records, t.allocated, t.derived, t.checkpointWrites, installed, previous, live)
}
