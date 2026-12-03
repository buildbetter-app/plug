package gateattest

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"sync"
	"testing"

	"github.com/buildbetter-app/plugs/internal/api/wire"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// fencedStore is a labelled test wrapper around the fixture's audit store:
// its store-level Write, or its transactions' Lock, Commit or CommitNoop,
// fails with driver.ErrFenced, as a lost or taken-over active lease makes a
// driver do. Every other call passes through to the audited store.
type fencedStore struct {
	*auditStore
	at     string
	fenced driver.ErrFenced
}

func (s *fencedStore) Write(ctx context.Context, lease driver.ActiveLease) (driver.WriteTx, error) {
	if s.at == "Write" {
		return nil, s.fenced
	}
	tx, err := s.auditStore.Write(ctx, lease)
	if err != nil {
		return nil, err
	}
	return &fencedTx{auditTx: tx.(*auditTx), at: s.at, fenced: s.fenced}, nil
}

// fencedTx is one audited transaction of a fencedStore.
type fencedTx struct {
	*auditTx
	at     string
	fenced driver.ErrFenced
}

func (t *fencedTx) Lock(ctx context.Context, requests []driver.LockRequest) ([]driver.LockState, error) {
	if t.at == "Lock" {
		t.record("Lock")
		return nil, t.fenced
	}
	return t.auditTx.Lock(ctx, requests)
}

func (t *fencedTx) Commit(ctx context.Context, header driver.ChangesetHeader) (model.Changeset, error) {
	if t.at == "Commit" {
		t.committing("Commit", header)
		return model.Changeset{}, t.fenced
	}
	return t.auditTx.Commit(ctx, header)
}

func (t *fencedTx) CommitNoop(ctx context.Context, header driver.ChangesetHeader) (model.Commit, error) {
	if t.at == "CommitNoop" {
		t.committing("CommitNoop", header)
		return model.Commit{}, t.fenced
	}
	return t.auditTx.CommitNoop(ctx, header)
}

// lostLease is a labelled test wrapper around the host's active lease whose
// Lost channel the test closes; every other call reaches the real lease.
type lostLease struct {
	driver.ActiveLease
	lost chan struct{}
	once sync.Once
}

func newLostLease(lease driver.ActiveLease) *lostLease {
	return &lostLease{ActiveLease: lease, lost: make(chan struct{})}
}

func (l *lostLease) Lost() <-chan struct{} { return l.lost }

func (l *lostLease) lose() { l.once.Do(func() { close(l.lost) }) }

// writerOver is a writer over store and lease with the fixture's ports.
func (f *writerFixture) writerOver(t *testing.T, store driver.Store, lease driver.ActiveLease) *Writer {
	t.Helper()
	w, err := NewWriter(store, lease, Ports{
		Principals: f.principals, Presence: f.presence, Authority: f.authority, Fence: f.fence,
		Instances: f.instances, Policies: f.policies, GateNode: f.node, Storage: f.storage, Clock: f.clock.Now,
	})
	if err != nil {
		t.Fatal(err)
	}
	return w
}

// track adds actor's receipt scope under key to the store image; call it
// before the image a refusal is compared against.
func (f *writerFixture) track(actor model.PrincipalRef, key string) string {
	principalKey, _ := ActorKey(actor)
	f.scopes[principalKey+" "+key] = [2]string{principalKey, key}
	return key
}

// attestThrough runs one call through w; track its scope first.
func (f *writerFixture) attestThrough(t *testing.T, w *Writer, actor model.PrincipalRef, a attestArgs, key string) error {
	t.Helper()
	_, err := w.Attest(f.h.ctx, actor, f.request(t, a, key))
	return err
}

// requireLeaseNotHeld requires err to be a typed lease_not_held that the
// dispatcher's catalog maps to a valid, retryable lease_not_held envelope
// with exactly details.
func requireLeaseNotHeld(t *testing.T, catalog *wire.Catalog, label string, err error, details map[string]any) {
	t.Helper()
	var failure *model.Error
	if !errors.As(err, &failure) || failure.Data.Code != codeLeaseNotHeld || !failure.Data.Retryable || failure.NotRetryable {
		t.Fatalf("%s: %v, want a typed retryable lease_not_held", label, err)
	}
	mapped := catalog.MapError(err)
	if mapped.Code != -32021 || mapped.Data.Code != string(codeLeaseNotHeld) || !mapped.Data.Retryable || !reflect.DeepEqual(mapped.Data.Details, details) {
		t.Fatalf("%s: the catalog maps it to %d %+v", label, mapped.Code, mapped.Data)
	}
	if err := catalog.ValidateError(mapped); err != nil {
		t.Fatalf("%s: the mapped envelope does not validate: %v", label, err)
	}
}

// TestWriterAttestLeaseNotHeld proves that a lost or taken-over active lease
// reaches the wire as lease_not_held, retryable, and never as a raw driver
// error the dispatcher would sanitize to a non-retryable internal_error, and
// that nothing is published:
//   - Write, Lock, CommitNoop (a pending observation) and Commit (a
//     decision) failing with driver.ErrFenced map to lease_not_held whose
//     details are the fenced epochs; a refused commit aborts its fence
//     ticket and leaves the presence proof unconsumed;
//   - a lease lost before the call refuses before any planning read, and
//     one lost while planning refuses before any write transaction opens.
func TestWriterAttestLeaseNotHeld(t *testing.T) {
	catalog, err := wire.DefaultCatalog()
	if err != nil {
		t.Fatal(err)
	}
	forEngines(t, func(t *testing.T, h *testHost) {
		f := newWriterFixture(t, h)
		fenced := driver.ErrFenced{ExpectedEpoch: h.lease.Epoch(), ObservedEpoch: h.lease.Epoch() + 1}
		epochs := map[string]any{"expectedEpoch": fenced.ExpectedEpoch, "observedEpoch": fenced.ObservedEpoch}
		ciPass := attestArgs{gate: "review-1", statement: StatementCIPass}

		for _, c := range []struct {
			at      string
			opened  int
			commits []string
			ticket  []string
		}{
			{at: "Write"},
			{at: "Lock", opened: 1},
			{at: "CommitNoop", opened: 1, commits: []string{"CommitNoop"}, ticket: []string{"begin", "aborted"}},
		} {
			w := f.writerOver(t, &fencedStore{auditStore: f.audit, at: c.at, fenced: fenced}, h.lease)
			key := f.track(testCI, testKey("lease/fenced-"+c.at))
			before, mark, tickets := f.image(t), f.audit.mark(), f.fence.count()
			err := f.attestThrough(t, w, testCI, ciPass, key)
			requireLeaseNotHeld(t, catalog, "fenced "+c.at, err, epochs)
			txs := f.audit.since(mark)
			if len(txs) != c.opened || len(txs) == 1 && !slices.Equal(txs[0].committed(), c.commits) {
				t.Errorf("fenced %s opened %d transactions, want %d with commits %v", c.at, len(txs), c.opened, c.commits)
			}
			if got := f.fence.count() - tickets; got != min(len(c.ticket), 1) || got == 1 && !slices.Equal(f.fence.ticket(f.fence.count()), c.ticket) {
				t.Errorf("fenced %s began %d fence tickets, want the events %v", c.at, got, c.ticket)
			}
			f.assertUnchanged(t, before, "a commit fenced at "+c.at)
		}

		// service:ci's pending ci_pass, then a decision fenced at Commit.
		f.mustAttest(t, testCI, ciPass, testKey("lease/ci-pending"))
		w := f.writerOver(t, &fencedStore{auditStore: f.audit, at: "Commit", fenced: fenced}, h.lease)
		key := f.track(testReviewer, testKey("lease/fenced-Commit"))
		challenge := f.challenge(testReviewer, StatementApprove, key)
		before, tickets := f.image(t), f.fence.count()
		err := f.attestThrough(t, w, testReviewer, attestArgs{gate: "review-1", statement: StatementApprove, challenge: challenge}, key)
		requireLeaseNotHeld(t, catalog, "fenced Commit", err, epochs)
		if got := f.fence.count() - tickets; got != 1 || !slices.Equal(f.fence.ticket(f.fence.count()), []string{"begin", "aborted"}) {
			t.Errorf("fenced Commit began %d fence tickets: %v", got, f.fence.ticket(f.fence.count()))
		}
		f.assertUnchanged(t, before, "a decision fenced at Commit")

		// A lease lost before the call: nothing is read for planning.
		lost := newLostLease(h.lease)
		lost.lose()
		w = f.writerOver(t, f.audit, lost)
		key = f.track(testReviewer2, testKey("lease/lost-before"))
		challenge = f.challenge(testReviewer2, StatementApprove, key)
		before, mark, tickets := f.image(t), f.audit.mark(), f.fence.count()
		asked, passes := f.authority.asked(), f.principals.passes("user:reviewer2")
		err = f.attestThrough(t, w, testReviewer2, attestArgs{gate: "review-1", statement: StatementApprove, challenge: challenge}, key)
		requireLeaseNotHeld(t, catalog, "a lease lost before the call", err, nil)
		if f.authority.asked() != asked || f.principals.passes("user:reviewer2") != passes || len(f.audit.since(mark)) != 0 || f.fence.count() != tickets {
			t.Error("a call on a lost lease planned, opened a write transaction or began a fence ticket")
		}
		f.assertUnchanged(t, before, "a call on a lost lease")

		// A lease lost while planning: no write transaction opens.
		lost = newLostLease(h.lease)
		w = f.writerOver(t, f.audit, lost)
		f.principals.arm("user:reviewer2", lost.lose)
		key = f.track(testReviewer2, testKey("lease/lost-planning"))
		challenge = f.challenge(testReviewer2, StatementApprove, key)
		before, mark, tickets = f.image(t), f.audit.mark(), f.fence.count()
		err = f.attestThrough(t, w, testReviewer2, attestArgs{gate: "review-1", statement: StatementApprove, challenge: challenge}, key)
		requireLeaseNotHeld(t, catalog, "a lease lost while planning", err, nil)
		if f.principals.passes("user:reviewer2") != passes+1 || len(f.audit.since(mark)) != 0 || f.fence.count() != tickets {
			t.Error("a lease lost while planning did not refuse after one planning pass and before the write transaction")
		}
		f.assertUnchanged(t, before, "a call whose lease was lost while planning")

		// The held lease still settles the gate.
		if _, err := f.approve(t, testReviewer2, "review-1", testKey("lease/held")); err != nil {
			t.Fatalf("the held lease: %v", err)
		}
	})
}

// TestWriterAttestMapsDriverErrors pins the mapping of a raw driver error
// left over at the end of a call: an uncertain publication and a typed
// refusal pass through unchanged, a driver error with a closed catalog
// mapping becomes a typed *model.Error with the mapping's details and its
// code's retryable flag, and any other error passes through.
func TestWriterAttestMapsDriverErrors(t *testing.T) {
	if mapDriverError(nil) != nil {
		t.Error("nil mapped to an error")
	}
	uncertain := fmt.Errorf("commit: %w", errors.Join(driver.ErrIndeterminate{IdempotencyKey: "k"}, driver.ErrFenced{ExpectedEpoch: 1, ObservedEpoch: 2}))
	if got := mapDriverError(uncertain); got != uncertain {
		t.Errorf("an uncertain publication mapped to %v", got)
	}
	refusal := RefuseObligation(ObligationConsumed)
	if joined := errors.Join(refusal, driver.ErrFenced{}); !errors.Is(mapDriverError(joined), joined) {
		t.Errorf("a typed refusal joined with a fenced lease was replaced")
	}
	other := errors.New("other")
	if got := mapDriverError(other); got != other {
		t.Errorf("an unmapped error became %v", got)
	}
	for _, c := range []struct {
		err       error
		code      model.ErrorCode
		retryable bool
		details   map[string]any
	}{
		{fmt.Errorf("write: %w", driver.ErrFenced{ExpectedEpoch: 3, ObservedEpoch: 4}), "lease_not_held", true,
			map[string]any{"expectedEpoch": uint64(3), "observedEpoch": uint64(4)}},
		{fmt.Errorf("read: %w", driver.ErrIncarnationChanged{From: "a", To: "b"}), "incarnation_changed", false,
			map[string]any{"fromIncarnation": "a", "toIncarnation": "b"}},
	} {
		var failure *model.Error
		if !errors.As(mapDriverError(c.err), &failure) || failure.Data.Code != c.code || failure.Data.Retryable != c.retryable ||
			failure.NotRetryable || !reflect.DeepEqual(failure.Data.Details, c.details) {
			t.Errorf("%v mapped to %+v, want %s retryable=%t %v", c.err, failure, c.code, c.retryable, c.details)
		}
	}
}
