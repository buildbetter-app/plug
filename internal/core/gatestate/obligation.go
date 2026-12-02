package gatestate

import (
	"context"
	"errors"
	"fmt"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// ObligationErrorCode is the wire code of an obligated action whose sealed
// successful decision is missing, unverifiable or already consumed. The
// model and wire error catalogs are closed; the design names this "the
// existing precondition refusal". ObligationReason classifies it in details.
const (
	ObligationErrorCode model.ErrorCode = "precondition_failed"
	ObligationReason                    = "obligation_unsatisfied"
)

// TxReader is the read capability shared by a pinned driver snapshot and the
// Writer's tracked transaction reader (port.SnapshotReader). Reads through it
// join the caller's read set, including observed absence.
type TxReader interface {
	Get(context.Context, []model.Ref) ([]driver.Record, error)
	Observe(context.Context, []driver.LockKey) ([]driver.LockState, error)
}

// ObligationRequest is trusted context assembled by the typed action writer
// (node.transition) for an action whose compiled definition declares an
// obligation. Every member is host-derived from the installed ontology, the
// stored subject and the authenticated binding; none is RPC input.
type ObligationRequest struct {
	Subject      model.Ref          `json:"subject"`
	SubjectType  string             `json:"subjectType"`
	Action       string             `json:"action"`
	Policy       string             `json:"policy"`
	PolicyDigest string             `json:"policyDigest"`
	Relation     string             `json:"relation,omitempty"`
	Self         bool               `json:"self,omitempty"`
	FromStatus   string             `json:"fromStatus"`
	ToStatus     string             `json:"toStatus"`
	Actor        model.PrincipalRef `json:"actor"`
	// SubjectRevision is the stored subject revision the action was planned on.
	SubjectRevision model.Revision `json:"subjectRevision"`
}

func (r ObligationRequest) Validate() error {
	if err := branchZeroID(r.Subject); err != nil {
		return fmt.Errorf("obligation subject %w", err)
	}
	for name, value := range map[string]string{"subjectType": r.SubjectType, "action": r.Action, "policy": r.Policy, "policyDigest": r.PolicyDigest, "fromStatus": r.FromStatus, "toStatus": r.ToStatus} {
		if value == "" {
			return fmt.Errorf("obligation %s is required", name)
		}
	}
	if r.Self == (r.Relation != "") {
		return errors.New("obligation gate must be exactly self or one relation")
	}
	if r.Actor.Validate() != nil {
		return errors.New("obligation actor is required")
	}
	if r.SubjectRevision.Validate() != nil || r.SubjectRevision.IsZero() {
		return errors.New("obligation subject revision is required")
	}
	return nil
}

// ObligationReceipt names the exact sealed decision a hook verified and the
// checkpoint key it consumed. It is advisory in V1: the writer does not
// persist it or bind it into the action's idempotency receipt (deferred to
// B0). The durable application record is the consumption checkpoint the hook
// stages under its fixed (subject, action, gate, epoch) key, atomically with
// the action's commit; that record must bind the tuple and the sealed
// workload commitment. The decision and consumption keys belong to the
// attestation track.
type ObligationReceipt struct {
	Instance       Instance `json:"instance"`
	DecisionKey    string   `json:"decisionKey"`
	ConsumptionKey string   `json:"consumptionKey"`
}

// ObligationHook is called by node.transition for an action with an
// obligation. The driver needs one sorted lock set acquired before Head, so
// the hook runs in two phases inside the action's single write:
//
//  1. PlanObligation runs before the write transaction. It reads the pinned
//     graph snapshot the writer planned on (TxReader) and the checkpoint
//     plane, verifies the sealed successful decision for exactly (subject,
//     action, gate, epoch) and the sealed workload, notes the generation of
//     every checkpoint key it relied on, and returns every read-fact lock
//     request it needs: share for keys it only reads (the instance and
//     decision) and update for keys it replaces (the consumption mark).
//  2. ConsumeObligation runs in the same driver.WriteTx after the writer
//     acquired the union of its own and the planned locks and Head. It never
//     reads through the store (LoadCheckpoint, NewReader(store)) or any other
//     pool connection: on PostgreSQL that asks the connection pool for
//     another connection while the writer holds the store-wide write lock,
//     and under pool pressure every writer stalls until the write budget
//     expires. Instead it fences every checkpoint key it relied on with
//     ExpectCheckpoint (Recheck) at the generation PlanObligation observed
//     (sealed instance and decision records are immutable once written) and
//     stages its single consumption with a generation-zero StageCheckpoint.
//     Only the transaction's own graph reads (driver.WriteTx is a
//     driver.Reader) are allowed. The driver enforces every expectation
//     atomically at Commit; a changed generation publishes nothing and the
//     writer retries the action as stale. Checkpoint writes need no
//     ChangeRecord; they publish atomically with the writer's commit.
//
// Any error refuses the action with zero writes. A hook never commits, rolls
// back, locks again or writes graph records.
type ObligationHook interface {
	PlanObligation(context.Context, TxReader, ObligationRequest) ([]driver.LockRequest, error)
	ConsumeObligation(context.Context, driver.WriteTx, ObligationRequest) (ObligationReceipt, error)
}

// RefuseObligations is the default hook: no sealed decision route is
// installed, so every obligated action refuses with the typed precondition
// refusal and writes nothing. The integrated host replaces it with the
// attestation track's decision consumer.
type RefuseObligations struct{}

func (RefuseObligations) PlanObligation(context.Context, TxReader, ObligationRequest) ([]driver.LockRequest, error) {
	return nil, ObligationUnsatisfied("no sealed gate decision route is installed")
}

func (RefuseObligations) ConsumeObligation(context.Context, driver.WriteTx, ObligationRequest) (ObligationReceipt, error) {
	return ObligationReceipt{}, ObligationUnsatisfied("no sealed gate decision route is installed")
}

// ObligationUnsatisfied is the typed refusal shared by the default hook and
// the integrated decision consumer. The hint is safe to disclose; it never
// names a hidden gate, workload value or duty actor.
func ObligationUnsatisfied(hint string) error {
	return &model.Error{
		Message:      "obligated action requires a sealed successful gate decision",
		Data:         model.ErrorData{Code: ObligationErrorCode, Hint: hint, Details: map[string]any{"reason": ObligationReason}},
		NotRetryable: true,
	}
}

// IsObligationUnsatisfied reports the typed obligation refusal.
func IsObligationUnsatisfied(err error) bool {
	var failure *model.Error
	if !errors.As(err, &failure) || failure == nil || failure.Data.Code != ObligationErrorCode {
		return false
	}
	reason, _ := failure.Data.Details["reason"].(string)
	return reason == ObligationReason
}
