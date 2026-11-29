package sourceactivation

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"sync"
	"testing"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/storage/conformance"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// NodeNames exercises the driver's actual lock, publication, historical reader
// and rollback paths. SQL callers repeat the final checks on a reopened store.
func NodeNames(t *testing.T, store driver.Store, lease driver.ActiveLease) func(driver.Store) {
	t.Helper()
	ctx := context.Background()
	meta, err := store.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	legacy := model.RefByID("legacy-1", "0")
	seed := func(id string, op model.OpKind) error {
		_, err := conformance.Seed(ctx, store, lease, driver.ChangesetHeader{}, []conformance.FixtureChange{{Ref: model.RefByID(id, "0"), Kind: "test", Body: []byte("{}"), Op: op}})
		return err
	}
	for _, op := range []model.OpKind{model.OpCreate, model.OpDelete} {
		if err := seed(legacy.ID, op); err != nil {
			t.Fatal(err)
		}
	}
	write := func(id, old, slug string, op model.OpKind, rollback bool) (model.Revision, error) {
		tx, err := store.Write(ctx, lease)
		if err != nil {
			return "", err
		}
		defer tx.Close()
		keys := driver.NodeIdentityLocks(id, old, slug)
		ref := model.RefByID(id, "0")
		sent, err := driver.NewBeadSentinel(id)
		if err != nil {
			return "", err
		}
		keys = append(keys, driver.LockKey{Kind: driver.LockSentinel, Sentinel: sent}, driver.GraphBlockingSentinelLock)
		slices.SortFunc(keys, func(a, b driver.LockKey) int {
			x, _ := driver.EncodeLockKey(a)
			y, _ := driver.EncodeLockKey(b)
			return cmp.Compare(x, y)
		})
		var locks driver.LockSet
		for _, k := range keys {
			locks = append(locks, driver.LockRequest{Key: k, Mode: driver.LockUpdate})
		}
		states, err := tx.Lock(ctx, locks)
		if err != nil {
			return "", err
		}
		var from model.Revision
		for _, s := range states {
			if s.Key.Kind == driver.LockRecord && s.Key.Ref.ID == id {
				from = s.Revision
			}
		}
		if _, err = tx.Head(ctx); err != nil {
			return "", err
		}
		if err = driver.StageNodeIdentity(ctx, tx, id, old, slug, op == model.OpCreate); err != nil {
			return "", err
		}
		if op == model.OpDelete {
			err = tx.Delete(ctx, ref)
		} else {
			body := map[string]any{"id": id, "type": "ticket", "slug": nil}
			if slug != "" {
				body["slug"] = slug
			}
			b, _ := json.Marshal(body)
			err = tx.(driver.GraphSourceWriter).PutGraphRecord(ctx, driver.Record{Ref: ref, Kind: "bead", Body: b}, nil, nil)
		}
		if err != nil {
			return "", err
		}
		if err = tx.BumpSentinels(ctx, []driver.Sentinel{sent, driver.SentinelGraphBlocking}); err != nil {
			return "", err
		}
		if rollback {
			return "", tx.Rollback(ctx)
		}
		entry, err := tx.Commit(ctx, driver.ChangesetHeader{Incarnation: meta.Incarnation, Kind: model.ChangesetWrite, Principal: model.PrincipalRef{Kind: "system", ID: "registry-test"}, LockKeys: keys, Changes: []model.ChangeRecord{{Op: op, Ref: ref, FromRevision: from}}})
		return entry.Revision, err
	}
	check := func(s driver.Store, rev model.Revision, name string, kind driver.NameKind, id string, retired bool) {
		t.Helper()
		r, err := s.Read(ctx, driver.View{Incarnation: meta.Incarnation, At: &rev})
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		c, err := r.(driver.NameRegistryReader).NameReservation(ctx, name)
		if err != nil || c.Kind != kind || c.ID != id || !c.Retired.IsZero() != retired {
			t.Fatalf("lookup %q at %s: %+v, %v", name, rev, c, err)
		}
	}
	created, err := write("ticket-1", "", "", model.OpCreate, false)
	if err != nil {
		t.Fatal(err)
	}
	assigned, err := write("ticket-1", "", "first-name", model.OpPatch, false)
	if err != nil {
		t.Fatal(err)
	}
	renamed, err := write("ticket-1", "first-name", "next-name", model.OpPatch, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := write("ticket-1", "next-name", "rolled-back", model.OpPatch, true); err != nil {
		t.Fatal(err)
	}
	cleared, err := write("ticket-1", "next-name", "", model.OpPatch, false)
	if err != nil {
		t.Fatal(err)
	}
	_, err = write("ticket-1", "", "final-name", model.OpPatch, false)
	if err != nil {
		t.Fatal(err)
	}
	deleted, err := write("ticket-1", "final-name", "", model.OpDelete, false)
	if err != nil {
		t.Fatal(err)
	}

	for _, name := range []string{"ticket-1", legacy.ID, "first-name", "next-name", "final-name"} {
		if _, err := write("other", "", name, model.OpCreate, false); !errors.Is(err, driver.ErrConflict) {
			t.Fatalf("reserved spelling %q accepted as slug: %v", name, err)
		}
		if _, err := write(name, "", "", model.OpCreate, false); !errors.Is(err, driver.ErrConflict) {
			t.Fatalf("reserved spelling %q accepted as ID: %v", name, err)
		}
		if name != "ticket-1" {
			if err := seed(name, model.OpCreate); !errors.Is(err, driver.ErrConflict) {
				t.Fatalf("raw reuse of %q: %v", name, err)
			}
		}
	}
	// A low-level derived writer cannot erase the tombstone or rewrite its owner.
	for _, erase := range []bool{false, true} {
		tx, err := store.Write(ctx, lease)
		if err != nil {
			t.Fatal(err)
		}
		key := driver.NameRegistryLock("first-name")
		_, err = tx.Lock(ctx, driver.LockSet{{Key: key, Mode: driver.LockUpdate}})
		if err == nil {
			_, err = tx.Head(ctx)
		}
		if err != nil {
			tx.Close()
			t.Fatal(err)
		}
		row := driver.DerivedRow{Key: key.Derived.Key, Value: []byte(`{"kind":"slug","id":"racer-1","from":3}`)}
		if erase {
			err = tx.PutDerived(ctx, driver.DerivedReferenceIndex, []driver.DerivedRow{row}, nil)
		} else {
			err = tx.PutDerived(ctx, driver.DerivedReferenceIndex, nil, []driver.DerivedRow{row})
		}
		if err == nil {
			_, err = tx.Commit(ctx, driver.ChangesetHeader{Incarnation: meta.Incarnation, Kind: model.ChangesetWrite, Principal: model.PrincipalRef{Kind: "system", ID: "registry-test"}, LockKeys: []driver.LockKey{key}})
		}
		tx.Close()
		if err == nil {
			t.Fatal("forged or deleted spelling published")
		}
	}
	if meta, err := store.Meta(ctx); err != nil || meta.Head != deleted {
		t.Fatalf("failed collision consumed a revision: %+v, %v", meta, err)
	}
	type contender struct{ id, slug string }
	race := func(left, right contender) string {
		t.Helper()
		start := make(chan struct{})
		type result struct {
			id  string
			err error
		}
		results := make(chan result, 2)
		var group sync.WaitGroup
		for _, c := range []contender{left, right} {
			group.Add(1)
			go func() {
				defer group.Done()
				<-start
				_, err := write(c.id, "", c.slug, model.OpCreate, false)
				results <- result{c.id, err}
			}()
		}
		close(start)
		group.Wait()
		close(results)
		var winner string
		for res := range results {
			if errors.Is(res.err, driver.ErrConflict) {
				continue
			}
			if res.err != nil || winner != "" {
				t.Fatalf("unexpected race result %+v, previous winner %q", res, winner)
			}
			winner = res.id
		}
		if winner == "" {
			t.Fatal("neither contender published")
		}
		return winner
	}
	winner := race(contender{"racer-1", "race-name"}, contender{"racer-2", "race-name"})
	cross := race(contender{"contested-name", ""}, contender{"racer-3", "contested-name"})
	last, err := store.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	verify := func(s driver.Store) {
		check(s, created, "first-name", driver.NameFree, "", false)
		check(s, assigned, "first-name", driver.NameSlug, "ticket-1", false)
		check(s, renamed, "first-name", driver.NameSlug, "ticket-1", true)
		check(s, renamed, "next-name", driver.NameSlug, "ticket-1", false)
		check(s, cleared, "next-name", driver.NameSlug, "ticket-1", true)
		check(s, deleted, "final-name", driver.NameSlug, "ticket-1", true)
		check(s, deleted, "rolled-back", driver.NameFree, "", false)
		check(s, deleted, legacy.ID, driver.NameID, legacy.ID, false)
		check(s, last.Head, "race-name", driver.NameSlug, winner, false)
		kind := driver.NameSlug
		if cross == "contested-name" {
			kind = driver.NameID
		}
		check(s, last.Head, "contested-name", kind, cross, false)
	}
	verify(store)
	return verify
}
