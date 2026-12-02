package driver

import (
	"context"
	"maps"

	"github.com/buildbetter-app/plugs/internal/core/model"
)

// CoreSnapshotExpectation binds a checkpoint-only publication to one complete
// core graph snapshot, including predicate reads such as waits-for children.
// The head check never advances the core graph or creates a durable receipt.
type CoreSnapshotExpectation struct {
	StoreID     StoreID
	Incarnation string
	Head        model.Revision
}

func (e CoreSnapshotExpectation) Check(meta Meta) error {
	if err := e.Head.Validate(); err != nil {
		return err
	}
	if e.StoreID == "" || e.Incarnation == "" || e.StoreID != meta.StoreID || e.Incarnation != meta.Incarnation || e.Head.String() != meta.Head.String() {
		return ErrCheckpointConflict
	}
	return nil
}

// HeadGuardedCheckpointStore atomically checks the observed core snapshot,
// namespace generation and live lease before publishing unversioned state.
// A changed graph or namespace returns ErrCheckpointConflict, publishing
// nothing. The CheckpointStore uncertain-publication contract also applies.
type HeadGuardedCheckpointStore interface {
	SaveCheckpointAtHead(context.Context, ActiveLease, string, uint64, []byte, CoreSnapshotExpectation) (Checkpoint, error)
}

// CheckpointExpectation binds a host-owned read to the exact store namespace.
// It fences a graph write without publishing or advancing the checkpoint.
type CheckpointExpectation struct {
	StoreID     StoreID
	Incarnation string
	Key         string
	Expected    uint64
}

// RecordRevisionExpectation binds a decision to one branch-zero record. Zero
// requires a never-published key. A tombstone has a nonzero revision and fails.
type RecordRevisionExpectation struct {
	ID       string
	Revision model.Revision
}

func (e RecordRevisionExpectation) LockKey() LockKey {
	ref := model.RefByID(e.ID, model.Natural64(0))
	return LockKey{Kind: LockRecord, Ref: &ref}
}

func (e RecordRevisionExpectation) Check(state LockState) error {
	if state.Key.Kind != LockRecord || state.Key.Ref == nil || state.Key.Ref.ID != e.ID || !state.Key.Ref.Branch.IsZero() ||
		state.Present == e.Revision.IsZero() || state.Revision.String() != e.Revision.String() {
		return ErrCheckpointConflict
	}
	return nil
}

// WorkflowItemAdmission is an opaque host-issued observation obtained before
// the native workflow provider allocates IDs. Only its originating namespace
// adapter can use it to prepare a checkpoint mutation.
type WorkflowItemAdmission interface{ Migrated() bool }

// CheckpointMutation is prepared by a trusted host namespace adapter. It is
// data only: plugins never receive the transaction that publishes it.
type CheckpointMutation struct {
	CheckWorkflowReceipts bool `json:"-"`
	// AllocationMarker fences the authenticated migration revision or its absence.
	// A concurrent write to any other record can advance the graph independently.
	AllocationMarker *RecordRevisionExpectation
	// AllocationOntology fences the protected source whose declarations admit
	// marked workflow issuance and field changes.
	AllocationOntology *RecordRevisionExpectation
	ProviderIDs        []string
	StoreID            StoreID
	Incarnation        string
	Key                string
	Expected           uint64
	Payload            []byte
}

// CheckpointWriteTx publishes an unversioned checkpoint CAS in the same
// transaction as the ordinary changeset. Any failure rolls back both planes.
// StageCheckpoint copies the input and rejects conflicting duplicate stages.
type CheckpointWriteTx interface {
	StageCheckpoint(context.Context, string, uint64, []byte) error
}

// CheckpointInventoryGuardTx fences the entire physical namespace set at
// final publication, including concurrent insertions of previously unseen keys.
// A zero generation denotes an explicitly observed absence.
type CheckpointInventoryGuardTx interface {
	ExpectCheckpointInventory(context.Context, map[string]uint64) error
}

type workflowAuthorizationHeadKey struct{}

// BindWorkflowAuthorizationHead joins checkpoint publication and successive
// authorization decisions to the same graph observation.
func BindWorkflowAuthorizationHead(ctx context.Context, head CoreSnapshotExpectation) (context.Context, error) {
	if previous, ok := ctx.Value(workflowAuthorizationHeadKey{}).(CoreSnapshotExpectation); ok {
		if previous != head {
			return ctx, ErrCheckpointConflict
		}
		return ctx, nil
	}
	return context.WithValue(ctx, workflowAuthorizationHeadKey{}, head), nil
}

type workflowScopeFenceKey struct{}

type workflowScopeFence struct {
	head      CoreSnapshotExpectation
	inventory map[string]uint64
}

type workflowScopeAuthorityKey struct{}

// WithWorkflowScopeAuthority fences off-ledger authority independently of
// a Writer attempt's tracked graph and checkpoint reads. The callback executes
// inside the storage publication boundary and must not reenter the store.
//
// Callbacks compose: binding a callback on a context that already carries one
// runs the earlier (outer) callback first and the new (inner) callback only
// if the outer one succeeds. An inner binding therefore cannot hide an outer
// publication fence, such as a host's commit admission check bound at request
// entry. A nil callback leaves the context unchanged.
func WithWorkflowScopeAuthority(ctx context.Context, validate func(context.Context) error) context.Context {
	if validate == nil {
		return ctx
	}
	if outer, _ := ctx.Value(workflowScopeAuthorityKey{}).(func(context.Context) error); outer != nil {
		inner := validate
		validate = func(ctx context.Context) error {
			if err := outer(ctx); err != nil {
				return err
			}
			return inner(ctx)
		}
	}
	return context.WithValue(ctx, workflowScopeAuthorityKey{}, validate)
}

// BindWorkflowScopeFence carries the host's scope observation into either
// graph or provider publication. The caller owns the policy generation check.
func BindWorkflowScopeFence(ctx context.Context, head CoreSnapshotExpectation, inventory map[string]uint64, validate func(context.Context) error) (context.Context, error) {
	ctx, err := BindWorkflowAuthorizationHead(ctx, head)
	if err != nil {
		return ctx, err
	}
	if prior, ok := ctx.Value(workflowScopeFenceKey{}).(workflowScopeFence); ok && !maps.Equal(prior.inventory, inventory) {
		return ctx, ErrCheckpointConflict
	}
	ctx = context.WithValue(ctx, workflowScopeFenceKey{}, workflowScopeFence{head, maps.Clone(inventory)})
	return WithWorkflowScopeAuthority(ctx, validate), nil
}

// WorkflowScopeInventory checks the expected head and supplies a detached
// inventory for a head-guarded checkpoint CAS that does not use a WriteTx.
func WorkflowScopeInventory(ctx context.Context, head CoreSnapshotExpectation) (map[string]uint64, error) {
	fence, ok := ctx.Value(workflowScopeFenceKey{}).(workflowScopeFence)
	if !ok {
		return nil, nil
	}
	if head != fence.head {
		return nil, ErrCheckpointConflict
	}
	return maps.Clone(fence.inventory), nil
}

// CheckWorkflowScopeFence is called while the transaction holds the graph head.
func CheckWorkflowScopeFence(ctx context.Context, tx WriteTx, head model.Revision) error {
	fence, ok := ctx.Value(workflowScopeFenceKey{}).(workflowScopeFence)
	if !ok {
		return nil
	}
	if tx.Snapshot().Incarnation != fence.head.Incarnation || head != fence.head.Head {
		return ErrCheckpointConflict
	}
	guard, ok := tx.(CheckpointInventoryGuardTx)
	if !ok {
		return ErrUnsupported
	}
	if err := guard.ExpectCheckpointInventory(ctx, fence.inventory); err != nil {
		return err
	}
	return nil
}

// ValidateWorkflowScopeAuthority rechecks host generation immediately before
// the publication call, with graph head and inventory already fenced.
func ValidateWorkflowScopeAuthority(ctx context.Context) error {
	validate, _ := ctx.Value(workflowScopeAuthorityKey{}).(func(context.Context) error)
	if validate == nil {
		return nil
	}
	return validate(ctx)
}

type workflowReceiptCheckKey struct{}

// WithWorkflowReceiptCheck requests comparison of the complete checkpoint
// transition at its physical CAS. The request alone never extends coverage.
func WithWorkflowReceiptCheck(ctx context.Context) context.Context {
	return context.WithValue(ctx, workflowReceiptCheckKey{}, true)
}
func WorkflowReceiptCheckRequested(ctx context.Context, namespace string) bool {
	return namespace == SourcePlaneWorkflowNamespaceV1 && ctx.Value(workflowReceiptCheckKey{}) == true
}

// Stage carries the owner request into the same checkpoint and graph publication.
func (m CheckpointMutation) Stage(ctx context.Context, tx CheckpointWriteTx) error {
	if m.CheckWorkflowReceipts {
		ctx = WithWorkflowReceiptCheck(ctx)
	}
	return tx.StageCheckpoint(ctx, m.Key, m.Expected, m.Payload)
}

type workflowRetirementPublicationKey struct{}

type workflowRetirementPublication struct {
	seal, payloadDigest string
	expected            uint64
}

// WithWorkflowRetirementPublication reserves an internal event-scan seal for
// the trusted host publisher after it has authorized the complete retirement.
func WithWorkflowRetirementPublication(ctx context.Context, seal string, mutation CheckpointMutation) context.Context {
	return context.WithValue(ctx, workflowRetirementPublicationKey{}, workflowRetirementPublication{
		seal: seal, expected: mutation.Expected, payloadDigest: model.CanonicalDigest(mutation.Payload),
	})
}

// ValidateWorkflowRetirementPublication prevents a caller from suppressing
// events by copying a seal into an ordinary changeset header.
func ValidateWorkflowRetirementPublication(ctx context.Context, header ChangesetHeader, stage Checkpoint, coverage *EdgePropertyBuild) error {
	if !model.HasWorkflowMembershipRetirementSeal(header.Chain) {
		return nil
	}
	proof, ok := ctx.Value(workflowRetirementPublicationKey{}).(workflowRetirementPublication)
	if !ok || len(header.Chain) != 1 || header.Chain[0] != proof.seal ||
		header.Kind != model.ChangesetWrite || header.Principal.Kind != "plugin" || header.Principal.ID != "workflow" ||
		len(header.Changes) == 0 || header.Events != nil || stage.Generation == 0 || stage.Generation-1 != proof.expected ||
		coverage == nil || !coverage.MaintainClosure || coverage.ProviderGenerations[SourcePlaneWorkflowNamespaceV1] != stage.Generation ||
		model.CanonicalDigest(stage.Payload) != proof.payloadDigest {
		return ErrUnsupported
	}
	return nil
}
