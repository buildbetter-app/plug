package v1attestcompose

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/gateattest"
	"github.com/buildbetter-app/plugs/internal/core/gatestate"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

func unitGateRef() model.Ref    { return model.RefByID("0000000002", model.Natural64(0)) }
func unitSubjectRef() model.Ref { return model.RefByID("0000000001", model.Natural64(0)) }

// unitSealedInstance is a sealed deploy gate of one release, shaped like
// the instance the ordinary leaf seals at release create.
func unitSealedInstance() gatestate.Instance {
	owner := model.PrincipalRef{Kind: "user", ID: "user:v1-owner"}
	author := model.PrincipalRef{Kind: "agent", ID: "agent:v1-author", Sponsor: &owner}
	return gatestate.Instance{
		Gate: unitGateRef(), Subject: unitSubjectRef(), Action: "deploy", Policy: "deploy_review",
		PolicyDigest: V1DeployReviewDigest, Epoch: 1, WorkloadCommitment: strings.Repeat("ab", 32),
		Duties:           []gatestate.Duty{{Name: "guarded_subject_author", Actor: author, Sponsor: &owner, SponsorPresent: true}},
		WorkloadInputs:   map[string]any{"artifact_digest": "sha256:" + strings.Repeat("cd", 32)},
		StatementClasses: []gatestate.StatementClass{{Statement: "approve", Issuer: "people_idp"}, {Statement: "ci_fail", Issuer: "build_issuer"}, {Statement: "ci_pass", Issuer: "build_issuer"}},
		CreationRevision: model.Natural64(1),
	}
}

// fixtureHeader is the header of a labelled fixture write that publishes
// only checkpoints.
func fixtureHeader(t *testing.T, store driver.Store, locks []driver.LockRequest) driver.ChangesetHeader {
	t.Helper()
	meta, err := store.Meta(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	keys := make([]driver.LockKey, 0, len(locks))
	for _, lock := range locks {
		keys = append(keys, lock.Key)
	}
	return driver.ChangesetHeader{
		Incarnation: meta.Incarnation, Kind: model.ChangesetWrite, Time: time.Now().UTC(),
		Principal: model.PrincipalRef{Kind: "system", ID: "v1attestcompose-unit-fixture"}, LockKeys: keys,
	}
}

// sealInstanceFixture stages one sealed instance and its subject index with
// the ordinary leaf's own gatestate.StageCreation in a labelled fixture
// transaction, as the release create commit does.
func sealInstanceFixture(t *testing.T, store driver.Store, lease driver.ActiveLease, instance gatestate.Instance) {
	t.Helper()
	ctx := context.Background()
	locks, err := gatestate.CreationLockRequests(instance.Subject, []model.Ref{instance.Gate})
	if err != nil {
		t.Fatal(err)
	}
	header := fixtureHeader(t, store, locks)
	tx, err := store.Write(ctx, lease)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Close()
	defer tx.Rollback(context.Background())
	if _, err := tx.Lock(ctx, locks); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Head(ctx); err != nil {
		t.Fatal(err)
	}
	checkpoints, ok := store.(driver.CheckpointStore)
	if !ok {
		t.Fatal("the store has no checkpoint plane")
	}
	if err := gatestate.StageCreation(ctx, tx, checkpoints, []gatestate.Instance{instance}); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.(driver.NoopCommitter).CommitNoop(ctx, header); err != nil {
		t.Fatal("publish the sealed instance fixture:", err)
	}
}

// errTripwire refuses a store-level call made while a write transaction
// opened through a tripwireStore is open.
var errTripwire = errors.New("v1attestcompose tripwire: store-level call while a write transaction is open")

// tripwireStore wraps a real store. Every store-level call (Meta, Migrate,
// Lease, Health, Read, Write, Close, LoadCheckpoint, SaveCheckpoint) made
// while a transaction it opened is still open is recorded as a violation
// and refused with errTripwire, before it reaches the real store. A
// transaction is open from a successful Write until a successful commit or
// its first Rollback or Close; a failed commit leaves it open.
type tripwireStore struct {
	inner driver.Store

	mu         sync.Mutex
	open       int
	violations []string
}

var (
	_ driver.Store           = (*tripwireStore)(nil)
	_ driver.CheckpointStore = (*tripwireStore)(nil)
)

func (s *tripwireStore) enter(op string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.open > 0 {
		s.violations = append(s.violations, op)
		return fmt.Errorf("%w: %s", errTripwire, op)
	}
	return nil
}

func (s *tripwireStore) recorded() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.violations)
}

func (s *tripwireStore) Meta(ctx context.Context) (driver.Meta, error) {
	if err := s.enter("Meta"); err != nil {
		return driver.Meta{}, err
	}
	return s.inner.Meta(ctx)
}

func (s *tripwireStore) Migrate(ctx context.Context, version driver.SchemaVersion) (driver.MigrationReport, error) {
	if err := s.enter("Migrate"); err != nil {
		return driver.MigrationReport{}, err
	}
	return s.inner.Migrate(ctx, version)
}

func (s *tripwireStore) Lease(ctx context.Context, holder string, ttl time.Duration) (driver.ActiveLease, error) {
	if err := s.enter("Lease"); err != nil {
		return nil, err
	}
	return s.inner.Lease(ctx, holder, ttl)
}

func (s *tripwireStore) Health(ctx context.Context) (driver.StoreHealth, error) {
	if err := s.enter("Health"); err != nil {
		return driver.StoreHealth{}, err
	}
	return s.inner.Health(ctx)
}

func (s *tripwireStore) Read(ctx context.Context, view driver.View) (driver.Reader, error) {
	if err := s.enter("Read"); err != nil {
		return nil, err
	}
	return s.inner.Read(ctx, view)
}

func (s *tripwireStore) Write(ctx context.Context, lease driver.ActiveLease) (driver.WriteTx, error) {
	if err := s.enter("Write"); err != nil {
		return nil, err
	}
	tx, err := s.inner.Write(ctx, lease)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	s.open++
	s.mu.Unlock()
	return &tripwireTx{WriteTx: tx, store: s}, nil
}

func (s *tripwireStore) Close() error {
	if err := s.enter("Close"); err != nil {
		return err
	}
	return s.inner.Close()
}

func (s *tripwireStore) LoadCheckpoint(ctx context.Context, key string) (driver.Checkpoint, error) {
	if err := s.enter("LoadCheckpoint"); err != nil {
		return driver.Checkpoint{}, err
	}
	return s.inner.(driver.CheckpointStore).LoadCheckpoint(ctx, key)
}

func (s *tripwireStore) SaveCheckpoint(ctx context.Context, lease driver.ActiveLease, key string, expected uint64, payload []byte) (driver.Checkpoint, error) {
	if err := s.enter("SaveCheckpoint"); err != nil {
		return driver.Checkpoint{}, err
	}
	return s.inner.(driver.CheckpointStore).SaveCheckpoint(ctx, lease, key, expected, payload)
}

// tripwireGuard is one ExpectCheckpoint call a transaction received.
type tripwireGuard struct {
	Key        string
	Generation uint64
}

// tripwireTx forwards to the real transaction and records the guards it
// stages; its terminal calls close the store's open window.
type tripwireTx struct {
	driver.WriteTx
	store  *tripwireStore
	ended  bool
	guards []tripwireGuard
}

func (t *tripwireTx) end() {
	t.store.mu.Lock()
	defer t.store.mu.Unlock()
	if !t.ended {
		t.ended = true
		t.store.open--
	}
}

func (t *tripwireTx) ExpectCheckpoint(ctx context.Context, key string, generation uint64) error {
	t.guards = append(t.guards, tripwireGuard{Key: key, Generation: generation})
	guard, ok := t.WriteTx.(driver.CheckpointGuardTx)
	if !ok {
		return driver.ErrUnsupported
	}
	return guard.ExpectCheckpoint(ctx, key, generation)
}

func (t *tripwireTx) StageCheckpoint(ctx context.Context, key string, expected uint64, payload []byte) error {
	stager, ok := t.WriteTx.(driver.CheckpointWriteTx)
	if !ok {
		return driver.ErrUnsupported
	}
	return stager.StageCheckpoint(ctx, key, expected, payload)
}

func (t *tripwireTx) CommitNoop(ctx context.Context, header driver.ChangesetHeader) (model.Commit, error) {
	committer, ok := t.WriteTx.(driver.NoopCommitter)
	if !ok {
		return model.Commit{}, driver.ErrUnsupported
	}
	commit, err := committer.CommitNoop(ctx, header)
	if err == nil {
		t.end()
	}
	return commit, err
}

func (t *tripwireTx) Commit(ctx context.Context, header driver.ChangesetHeader) (model.Changeset, error) {
	changeset, err := t.WriteTx.Commit(ctx, header)
	if err == nil {
		t.end()
	}
	return changeset, err
}

func (t *tripwireTx) Rollback(ctx context.Context) error {
	err := t.WriteTx.Rollback(ctx)
	t.end()
	return err
}

func (t *tripwireTx) Close() error {
	err := t.WriteTx.Close()
	t.end()
	return err
}

// plainStore offers the store surface without the checkpoint plane.
type plainStore struct{ driver.Store }

func TestNewInstancesRefusesAStoreWithoutTheCheckpointPlane(t *testing.T) {
	store := openUnitSQLite(t)
	if _, err := NewInstances(plainStore{store}); !errors.Is(err, driver.ErrUnsupported) {
		t.Fatalf("a store without checkpoints = %v, want driver.ErrUnsupported", err)
	}
	if _, err := NewInstances(nil); err == nil {
		t.Fatal("a nil store was admitted")
	}
	var typed *tripwireStore
	if _, err := NewInstances(typed); err == nil {
		t.Fatal("a typed nil store was admitted")
	}
	instances, err := NewInstances(store)
	if err != nil || instances == nil {
		t.Fatalf("a checkpoint store was refused: %v", err)
	}
}

func TestInstancesOnBothEngines(t *testing.T) {
	onBothEngines(t, func(t *testing.T, open storeOpener) {
		store := open(t)
		lease := unitLease(t, store)
		instance := unitSealedInstance()
		sealInstanceFixture(t, store, lease, instance)
		instanceKey, err := gatestate.InstanceKey(instance.Gate)
		if err != nil {
			t.Fatal(err)
		}
		subjectKey, err := gatestate.SubjectKey(instance.Subject)
		if err != nil {
			t.Fatal(err)
		}
		instances, err := NewInstances(store)
		if err != nil {
			t.Fatal(err)
		}

		t.Run("lock_requests", func(t *testing.T) {
			wantInstance, err := gateattest.FactLock(instanceKey, driver.LockShare)
			if err != nil {
				t.Fatal(err)
			}
			wantSubject, err := gateattest.FactLock(subjectKey, driver.LockShare)
			if err != nil {
				t.Fatal(err)
			}
			// A branchless ref and an explicit branch-0 ref name the same keys.
			for _, branch := range []model.Natural{model.Natural64(0), ""} {
				got, err := instances.LockRequests(model.RefByID(instance.Gate.ID, branch))
				if err != nil || !reflect.DeepEqual(got, []driver.LockRequest{wantInstance}) {
					t.Fatalf("instance locks (branch %q) = %#v %v, want one share lock %#v", branch, got, err, wantInstance)
				}
				got, err = instances.SubjectLockRequests(model.RefByID(instance.Subject.ID, branch))
				if err != nil || !reflect.DeepEqual(got, []driver.LockRequest{wantSubject}) {
					t.Fatalf("subject locks (branch %q) = %#v %v, want one share lock %#v", branch, got, err, wantSubject)
				}
			}
			for _, bad := range []model.Ref{model.RefByKey("gate-key"), model.RefByID("0000000002", model.Natural64(1)), model.RefByID("", model.Natural64(0))} {
				if _, err := instances.LockRequests(bad); err == nil {
					t.Errorf("instance lock for ref %#v was planned", bad)
				}
				if _, err := instances.SubjectLockRequests(bad); err == nil {
					t.Errorf("subject lock for ref %#v was planned", bad)
				}
			}
		})

		t.Run("planning_reads", func(t *testing.T) {
			ctx := t.Context()
			want, err := gatestate.CanonicalBytes(instance)
			if err != nil {
				t.Fatal(err)
			}
			for _, gate := range []model.Ref{instance.Gate, model.RefByID(instance.Gate.ID, "")} {
				got, generation, found, err := instances.Instance(ctx, gate)
				if err != nil || !found || generation != 1 {
					t.Fatalf("Instance(%#v) = generation %d found %t err %v, want generation 1", gate, generation, found, err)
				}
				if bytes, err := gatestate.CanonicalBytes(got); err != nil || string(bytes) != string(want) {
					t.Fatalf("Instance returned %s %v, want the sealed %s", bytes, err, want)
				}
			}
			got, generation, found, err := instances.Instance(ctx, model.RefByID("0000000099", model.Natural64(0)))
			if err != nil || found || generation != 0 || !reflect.DeepEqual(got, gatestate.Instance{}) {
				t.Fatalf("an unknown gate = %#v %d %t %v, want (zero, 0, false, nil)", got, generation, found, err)
			}
			if _, _, _, err := instances.Instance(ctx, model.RefByKey("gate-key")); err == nil {
				t.Fatal("a key ref was read as a gate")
			}
			for _, subject := range []model.Ref{instance.Subject, model.RefByID(instance.Subject.ID, "")} {
				binding, found, err := instances.ForSubject(ctx, subject, "deploy")
				if err != nil || !found || binding.Gate.ID != instance.Gate.ID || !binding.Gate.Branch.IsZero() || !binding.Gate.IsID() || binding.Epoch != 1 || binding.Generation != 1 {
					t.Fatalf("ForSubject(%#v, deploy) = %#v %t %v, want the gate at epoch 1, generation 1", subject, binding, found, err)
				}
			}
			for _, miss := range []struct {
				subject model.Ref
				action  string
			}{{instance.Subject, "publish"}, {instance.Subject, ""}, {model.RefByID("0000000098", model.Natural64(0)), "deploy"}} {
				binding, found, err := instances.ForSubject(ctx, miss.subject, miss.action)
				if err != nil || found || binding != (gateattest.SubjectGate{}) {
					t.Fatalf("ForSubject(%s, %q) = %#v %t %v, want not found", miss.subject.ID, miss.action, binding, found, err)
				}
			}
		})

		t.Run("recheck_reads_nothing_inside_the_transaction", func(t *testing.T) {
			ctx := t.Context()
			wrapper := &tripwireStore{inner: store}
			tracked, err := NewInstances(wrapper)
			if err != nil {
				t.Fatal(err)
			}
			// Planning: store reads before any write transaction are allowed.
			_, instanceGeneration, found, err := tracked.Instance(ctx, instance.Gate)
			if err != nil || !found {
				t.Fatalf("planning read of the instance: %t %v", found, err)
			}
			binding, found, err := tracked.ForSubject(ctx, instance.Subject, "deploy")
			if err != nil || !found {
				t.Fatalf("planning read of the subject index: %t %v", found, err)
			}
			instanceLocks, err := tracked.LockRequests(instance.Gate)
			if err != nil {
				t.Fatal(err)
			}
			subjectLocks, err := tracked.SubjectLockRequests(instance.Subject)
			if err != nil {
				t.Fatal(err)
			}
			locks, err := gatestate.MergeLocks(instanceLocks, subjectLocks)
			if err != nil {
				t.Fatal(err)
			}
			header := fixtureHeader(t, store, locks)
			if got := wrapper.recorded(); len(got) != 0 {
				t.Fatalf("planning outside a transaction recorded violations %v", got)
			}

			tx, err := wrapper.Write(ctx, lease)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Close()
			defer tx.Rollback(context.Background())
			if _, err := tx.Lock(ctx, locks); err != nil {
				t.Fatal(err)
			}
			if _, err := tx.Head(ctx); err != nil {
				t.Fatal(err)
			}
			if err := tracked.Recheck(ctx, tx, instance.Gate, instanceGeneration); err != nil {
				t.Fatalf("Recheck inside the transaction: %v", err)
			}
			if err := tracked.RecheckSubject(ctx, tx, instance.Subject, binding.Generation); err != nil {
				t.Fatalf("RecheckSubject inside the transaction: %v", err)
			}
			if err := tracked.Recheck(ctx, tx, instance.Gate, 0); err == nil {
				t.Fatal("a zero-generation recheck was staged")
			}
			if err := tracked.RecheckSubject(ctx, tx, instance.Subject, 0); err == nil {
				t.Fatal("a zero-generation subject recheck was staged")
			}
			if err := tracked.Recheck(ctx, nil, instance.Gate, instanceGeneration); err == nil {
				t.Fatal("a recheck without a transaction was admitted")
			}
			if got := wrapper.recorded(); len(got) != 0 {
				t.Fatalf("the rechecks made store-level calls inside the transaction: %v", got)
			}
			// Positive control: the planning reads, made inside the open
			// transaction, are caught and refused by the tripwire.
			if _, _, _, err := tracked.Instance(ctx, instance.Gate); !errors.Is(err, errTripwire) {
				t.Fatalf("a planning read inside the transaction = %v, want the tripwire", err)
			}
			if _, _, err := tracked.ForSubject(ctx, instance.Subject, "deploy"); !errors.Is(err, errTripwire) {
				t.Fatalf("a subject read inside the transaction = %v, want the tripwire", err)
			}
			if _, err := tx.(driver.NoopCommitter).CommitNoop(ctx, header); err != nil {
				t.Fatalf("commit the unchanged rechecks: %v", err)
			}
			if got, want := wrapper.recorded(), []string{"LoadCheckpoint", "LoadCheckpoint"}; !slices.Equal(got, want) {
				t.Fatalf("violations %v, want exactly the two positive controls %v", got, want)
			}
			wantGuards := []tripwireGuard{{Key: instanceKey, Generation: 1}, {Key: subjectKey, Generation: 1}}
			if got := tx.(*tripwireTx).guards; !reflect.DeepEqual(got, wantGuards) {
				t.Fatalf("staged guards %#v, want exactly %#v", got, wantGuards)
			}
		})

		t.Run("recheck_refuses_a_changed_generation", func(t *testing.T) {
			ctx := t.Context()
			checkpoints := store.(driver.CheckpointStore)
			const marker = "v1attestcompose-unit/marker"
			for _, c := range []struct {
				name    string
				key     string
				recheck func(*Instances, driver.WriteTx, uint64) error
				plan    func(*Instances) (uint64, error)
			}{
				{
					name: "instance", key: instanceKey,
					recheck: func(s *Instances, tx driver.WriteTx, generation uint64) error {
						return s.Recheck(ctx, tx, instance.Gate, generation)
					},
					plan: func(s *Instances) (uint64, error) {
						_, generation, _, err := s.Instance(ctx, instance.Gate)
						return generation, err
					},
				},
				{
					name: "subject_index", key: subjectKey,
					recheck: func(s *Instances, tx driver.WriteTx, generation uint64) error {
						return s.RecheckSubject(ctx, tx, instance.Subject, generation)
					},
					plan: func(s *Instances) (uint64, error) {
						binding, _, err := s.ForSubject(ctx, instance.Subject, "deploy")
						return binding.Generation, err
					},
				},
			} {
				t.Run(c.name, func(t *testing.T) {
					wrapper := &tripwireStore{inner: store}
					tracked, err := NewInstances(wrapper)
					if err != nil {
						t.Fatal(err)
					}
					stale, err := c.plan(tracked)
					if err != nil || stale != 1 {
						t.Fatalf("planned generation %d %v, want 1", stale, err)
					}
					// Labelled fixture write: move the key to generation 2
					// after the plan. Sealed state never changes in the
					// product; this stands for any change between the plan
					// and the commit.
					current, err := checkpoints.LoadCheckpoint(ctx, c.key)
					if err != nil || current.Generation != 1 {
						t.Fatalf("fixture read of %s: %d %v", c.name, current.Generation, err)
					}
					if moved, err := checkpoints.SaveCheckpoint(ctx, lease, c.key, 1, current.Payload); err != nil || moved.Generation != 2 {
						t.Fatalf("fixture move of %s to generation 2: %d %v", c.name, moved.Generation, err)
					}
					instanceLocks, err := tracked.LockRequests(instance.Gate)
					if err != nil {
						t.Fatal(err)
					}
					subjectLocks, err := tracked.SubjectLockRequests(instance.Subject)
					if err != nil {
						t.Fatal(err)
					}
					locks, err := gatestate.MergeLocks(instanceLocks, subjectLocks)
					if err != nil {
						t.Fatal(err)
					}
					attempt := func(generation uint64) error {
						// The header reads the store, so it is built before
						// the transaction opens.
						header := fixtureHeader(t, store, locks)
						tx, err := wrapper.Write(ctx, lease)
						if err != nil {
							return err
						}
						defer tx.Close()
						defer tx.Rollback(context.Background())
						if _, err := tx.Lock(ctx, locks); err != nil {
							return err
						}
						if _, err := tx.Head(ctx); err != nil {
							return err
						}
						// The marker publishes only if the whole commit does.
						if err := tx.(driver.CheckpointWriteTx).StageCheckpoint(ctx, marker+"-"+c.name, 0, []byte(`{"marker":true}`)); err != nil {
							return err
						}
						if err := c.recheck(tracked, tx, generation); err != nil {
							return err
						}
						_, err = tx.(driver.NoopCommitter).CommitNoop(ctx, header)
						return err
					}
					if err := attempt(stale); !errors.Is(err, driver.ErrCheckpointConflict) {
						t.Fatalf("a recheck at the stale generation = %v, want driver.ErrCheckpointConflict", err)
					}
					if got, err := checkpoints.LoadCheckpoint(ctx, marker+"-"+c.name); err != nil || got.Generation != 0 {
						t.Fatalf("the refused commit published its marker: generation %d %v", got.Generation, err)
					}
					fresh, err := c.plan(tracked)
					if err != nil || fresh != 2 {
						t.Fatalf("a fresh plan saw generation %d %v, want 2", fresh, err)
					}
					if err := attempt(fresh); err != nil {
						t.Fatalf("a recheck at the fresh generation: %v", err)
					}
					if got, err := checkpoints.LoadCheckpoint(ctx, marker+"-"+c.name); err != nil || got.Generation != 1 {
						t.Fatalf("the admitted commit did not publish its marker: generation %d %v", got.Generation, err)
					}
					if got := wrapper.recorded(); len(got) != 0 {
						t.Fatalf("store-level calls inside the transactions: %v", got)
					}
				})
			}
		})
	})
}
