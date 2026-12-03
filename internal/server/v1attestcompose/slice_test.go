package v1attestcompose

import (
	"reflect"
	"slices"
	"testing"

	"github.com/buildbetter-app/plugs/internal/core/authz"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/server/authzrpc"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

func encodedKeys(t *testing.T, keys []driver.LockKey) []string {
	t.Helper()
	out := make([]string, 0, len(keys))
	for _, key := range keys {
		value, err := driver.EncodeLockKey(key)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, value)
	}
	return out
}

func TestSliceOnBothEngines(t *testing.T) {
	onBothEngines(t, func(t *testing.T, open storeOpener) {
		store := open(t)
		lease := unitLease(t, store)
		seedUnitNodes(t, store, lease)
		facts := unitAuthorityFacts(t, store)
		ns := facts.Namespace
		snapshot := planningSnapshot(t, store)
		t.Cleanup(func() { _ = snapshot.Close() })
		gate, missing := unitRef(unitGateBead), unitRef("absent-node-1")
		aclFact := driver.ReadFact(authz.ACLDependency(ns).Key)
		contextFact := driver.ReadFact(authz.ContextDependency(ns).Key)

		t.Run("recording_snapshot", func(t *testing.T) {
			ctx := t.Context()
			rec := newRecordingSnapshot(snapshot)
			refs := []model.Ref{gate, missing}
			rows, err := rec.Get(ctx, refs)
			if err != nil {
				t.Fatal(err)
			}
			direct, err := snapshot.Get(ctx, refs)
			if err != nil || !reflect.DeepEqual(rows, direct) {
				t.Fatalf("Get through the recorder %#v differs from the snapshot %#v (%v)", rows, direct, err)
			}
			observed := []driver.LockKey{{Kind: driver.LockReadFact, Fact: aclFact}, driver.PluginsSentinelLock}
			states, err := rec.Observe(ctx, observed)
			if err != nil {
				t.Fatal(err)
			}
			directStates, err := snapshot.Observe(ctx, observed)
			if err != nil || !reflect.DeepEqual(states, directStates) {
				t.Fatalf("Observe through the recorder %#v differs from the snapshot %#v (%v)", states, directStates, err)
			}
			// Repeated reads record each key once.
			if _, err := rec.Observe(ctx, observed); err != nil {
				t.Fatal(err)
			}
			if _, err := rec.Get(ctx, []model.Ref{model.RefByID(unitGateBead, "")}); err != nil {
				t.Fatal(err)
			}
			keys, err := rec.Keys()
			if err != nil {
				t.Fatal(err)
			}
			if err := driver.ValidateLockKeys(keys); err != nil {
				t.Fatalf("recorded keys are not a sorted, duplicate-free set: %v", err)
			}
			want := encodedKeys(t, []driver.LockKey{
				{Kind: driver.LockRecord, Ref: &missing}, {Kind: driver.LockRecord, Ref: &gate},
				{Kind: driver.LockReadFact, Fact: aclFact}, driver.PluginsSentinelLock,
			})
			slices.Sort(want)
			if got := encodedKeys(t, keys); !slices.Equal(got, want) {
				t.Fatalf("recorded keys %v, want %v", got, want)
			}
			// The keys handed out are copies.
			for i := range keys {
				if keys[i].Ref != nil {
					keys[i].Ref.ID = "changed-by-caller"
				}
			}
			again, err := rec.Keys()
			if err != nil || !slices.Equal(encodedKeys(t, again), want) {
				t.Fatalf("a caller's change reached the recorder: %v %v", again, err)
			}
			// An invalid key poisons the fence instead of being dropped.
			bad := newRecordingSnapshot(snapshot)
			_, _ = bad.Observe(ctx, []driver.LockKey{{Kind: "not-a-kind"}})
			if keys, err := bad.Keys(); err == nil {
				t.Fatalf("an invalid observed key produced the fence %v", keys)
			}
		})

		t.Run("attest_slice", func(t *testing.T) {
			ctx := t.Context()
			caller, err := authzrpc.DefaultCallerSource(model.Natural64(1))(ctx, unitApprover())
			if err != nil {
				t.Fatal(err)
			}
			s := &attestSlice{snapshot: newRecordingSnapshot(snapshot), facts: facts, expected: caller}
			if s.Namespace() != ns {
				t.Fatalf("namespace %#v, want %#v", s.Namespace(), ns)
			}

			// Record joins sentinels and read facts by observing them and
			// reads record dependencies by branch-zero ID.
			for _, dep := range []authz.Dependency{
				{Kind: "sentinel", Key: "ontology"}, authz.ContextDependency(ns), {Kind: "record", Key: unitGateBead},
			} {
				if err := s.Record(ctx, dep); err != nil {
					t.Fatalf("Record(%#v): %v", dep, err)
				}
			}
			for _, dep := range []authz.Dependency{
				{Kind: "record", Key: "a/b"}, {Kind: "record", Key: "a b"}, {Kind: "record", Key: ""},
				{Kind: "grant", Key: "x"}, {Kind: "sentinel", Key: ""}, {Kind: "read_fact", Key: " padded"},
			} {
				if err := s.Record(ctx, dep); err == nil {
					t.Errorf("Record(%#v) was admitted", dep)
				}
			}
			keys, err := s.snapshot.Keys()
			if err != nil {
				t.Fatal(err)
			}
			want := encodedKeys(t, []driver.LockKey{
				{Kind: driver.LockRecord, Ref: &gate}, {Kind: driver.LockReadFact, Fact: contextFact}, driver.OntologySentinelLock,
			})
			slices.Sort(want)
			if got := encodedKeys(t, keys); !slices.Equal(got, want) {
				t.Fatalf("recorded dependencies %v, want %v", got, want)
			}
			if err := (&attestSlice{}).Record(ctx, authz.ContextDependency(ns)); err == nil {
				t.Error("a slice without a snapshot recorded a dependency")
			}

			// CheckContext admits exactly the bound caller.
			if ok, err := s.CheckContext(ctx, caller); err != nil || !ok {
				t.Fatalf("the bound caller was refused: %t %v", ok, err)
			}
			for name, edit := range map[string]func(*authz.Caller){
				"verification": func(c *authz.Caller) { c.VerificationID += "-other" },
				"epoch":        func(c *authz.Caller) { c.CapturedEpoch = model.Natural64(2) },
				"principal":    func(c *authz.Caller) { c.Principal = unitCI() },
				"caveats":      func(c *authz.Caller) { c.Principal.Caveats = map[string]any{"refs": []model.Ref{gate}} },
			} {
				other := caller
				edit(&other)
				if ok, err := s.CheckContext(ctx, other); err != nil || ok {
					t.Errorf("a caller with another %s was admitted: %t %v", name, ok, err)
				}
			}
			var none *attestSlice
			if _, err := none.CheckContext(ctx, caller); err == nil {
				t.Error("a nil slice checked a context")
			}
			// Typed caveat refs and their decoded JSON form are one principal.
			typed := unitApprover()
			typed.Caveats = map[string]any{"refs": []model.Ref{gate}}
			decoded := unitApprover()
			decoded.Caveats = map[string]any{"refs": []any{map[string]any{"id": unitGateBead, "branch": 0}}}
			if !samePrincipal(typed, decoded) || samePrincipal(typed, unitApprover()) || samePrincipal(unitAuthor(), model.PrincipalRef{Kind: "agent", ID: "agent:v1-author"}) {
				t.Fatal("principal comparison is not by normalized JSON value")
			}

			// Grants, groups, teams and projects come from the loaded facts.
			subject := authz.SubjectRef{Kind: "user", ID: unitApprover().ID}
			if ok, err := s.HasGrant(ctx, subject, authz.Scope{Kind: authz.ProjectScope, Ref: unitRef(unitProject)}, "involved"); err != nil || !ok {
				t.Fatalf("the approver's project grant was not found: %t %v", ok, err)
			}
			for name, query := range map[string]struct {
				subject authz.SubjectRef
				scope   authz.Scope
				role    string
			}{
				"node scope":    {subject, authz.Scope{Kind: authz.NodeScope, Ref: unitRef(unitProject)}, "involved"},
				"another role":  {subject, authz.Scope{Kind: authz.ProjectScope, Ref: unitRef(unitProject)}, "admin"},
				"another scope": {subject, authz.Scope{Kind: authz.ProjectScope, Ref: unitRef(unitOtherProject)}, "involved"},
				"another user":  {authz.SubjectRef{Kind: "user", ID: "user:v1-other"}, authz.Scope{Kind: authz.ProjectScope, Ref: unitRef(unitProject)}, "involved"},
			} {
				if ok, err := s.HasGrant(ctx, query.subject, query.scope, query.role); err != nil || ok {
					t.Errorf("HasGrant for %s = %t %v, want false", name, ok, err)
				}
			}
			if groups, err := s.Groups(ctx, subject); err != nil || !reflect.DeepEqual(groups, []model.Ref{unitRef("team-active"), unitRef("team-retired")}) {
				t.Fatalf("groups %#v %v, want both teams", groups, err)
			}
			if groups, err := s.Groups(ctx, authz.SubjectRef{Kind: "user", ID: "user:v1-other"}); err != nil || groups == nil || len(groups) != 0 {
				t.Fatalf("groups of a user without teams %#v %v, want an empty list", groups, err)
			}
			for ref, want := range map[string]bool{"team-active": true, "team-retired": false, "team-unknown": false} {
				if got, err := s.TeamActive(ctx, unitRef(ref)); err != nil || got != want {
					t.Errorf("TeamActive(%s) = %t %v, want %t", ref, got, err, want)
				}
			}
			for ref, want := range map[string]bool{unitProject: true, unitOtherProject: true, unitDormantProject: false, unitUnknownProject: false} {
				if got, err := s.ProjectActive(ctx, unitRef(ref)); err != nil || got != want {
					t.Errorf("ProjectActive(%s) = %t %v, want %t", ref, got, err, want)
				}
			}
			for _, c := range []struct {
				node string
				want authz.ProjectBinding
			}{
				{unitGateBead, authz.ProjectBinding{Name: unitProject, Ref: unitRef(unitProject), Found: true}},
				{unitLooseBead, authz.ProjectBinding{Name: unitUnknownProject}},
				{unitProjectlessBead, authz.ProjectBinding{}},
				{"absent-node-1", authz.ProjectBinding{}},
			} {
				if got, err := s.ProjectForBead(ctx, unitRef(c.node)); err != nil || !reflect.DeepEqual(got, c.want) {
					t.Errorf("ProjectForBead(%s) = %#v %v, want %#v", c.node, got, err, c.want)
				}
			}
			for name, want := range map[string]bool{unitProject: true, unitOtherProject: true, unitDormantProject: false, unitUnknownProject: false, "": false, " " + unitProject: false} {
				ref, usable := s.registryProject(name)
				if usable != want {
					t.Errorf("registryProject(%q) usable=%t, want %t", name, usable, want)
				}
				if usable && ref.ID != name {
					t.Errorf("registryProject(%q) = %#v", name, ref)
				}
			}
		})
	})
}

func TestRecordingSnapshotIsSafeForConcurrentRecording(t *testing.T) {
	rec := newRecordingSnapshot(nil)
	done := make(chan struct{})
	for i := 0; i < 8; i++ {
		go func() {
			defer func() { done <- struct{}{} }()
			for j := 0; j < 100; j++ {
				rec.record(driver.PluginsSentinelLock)
				rec.record(driver.OntologySentinelLock)
			}
		}()
	}
	for i := 0; i < 8; i++ {
		<-done
	}
	keys, err := rec.Keys()
	if err != nil || len(keys) != 2 {
		t.Fatalf("concurrent recording kept %v %v, want the two sentinels once", keys, err)
	}
}
