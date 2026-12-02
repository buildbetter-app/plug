package gatestate

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// ConsumptionRecord names the immutable record of one successful application
// of an obligated action. There is at most one per (subject, action, gate,
// epoch); its deterministic ref makes a second application observe presence.
const ConsumptionRecord RecordKind = "gate.consumption"

// ObligationCode is the typed public error code for an obligated action whose
// sealed successful decision is missing, unverifiable or already consumed.
const ObligationCode = "obligation_unsatisfied"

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
	if err := r.Subject.Validate(); err != nil || !r.Subject.IsID() || !r.Subject.Branch.IsZero() {
		return errors.New("obligation subject must be a branch-zero ID")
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

// ObligationReceipt names the exact sealed decision a hook verified and
// consumed. The writer binds it into the action's receipt.
type ObligationReceipt struct {
	Instance    Instance  `json:"instance"`
	Decision    model.Ref `json:"decision"`
	Consumption model.Ref `json:"consumption"`
}

// ObligationHook is called by node.transition for an action with an
// obligation. The driver requires one sorted lock set acquired before Head
// and refuses undeclared writes, so the hook runs in two phases:
//
//  1. PlanObligation reads only the pinned snapshot the writer planned on and
//     returns every record lock key it will read or write (for example the
//     instance, decision and consumption keys).
//  2. ConsumeObligation runs inside the same write transaction after the
//     writer acquired the union of its own and the planned keys and Head. It
//     must verify, under those locks, the sealed successful decision for
//     exactly (subject, action, gate, epoch) and the sealed workload, then
//     stage its single consumption through tx.
//
// Any error refuses the action with zero writes. A hook never commits,
// rolls back or acquires further locks.
type ObligationHook interface {
	PlanObligation(context.Context, TxReader, ObligationRequest) ([]driver.LockKey, error)
	ConsumeObligation(context.Context, driver.WriteTx, ObligationRequest) (ObligationReceipt, error)
}

// RefuseObligations is the default hook: no sealed decision route is
// installed, so every obligated action refuses with a typed error and writes
// nothing. The integrated host replaces it with the gate decision consumer.
type RefuseObligations struct{}

func (RefuseObligations) PlanObligation(context.Context, TxReader, ObligationRequest) ([]driver.LockKey, error) {
	return nil, ObligationUnsatisfied("no sealed gate decision route is installed")
}

func (RefuseObligations) ConsumeObligation(context.Context, driver.WriteTx, ObligationRequest) (ObligationReceipt, error) {
	return ObligationReceipt{}, ObligationUnsatisfied("no sealed gate decision route is installed")
}

// ObligationUnsatisfied is the typed refusal shared by the default hook and
// the integrated decision consumer.
func ObligationUnsatisfied(message string) error {
	return &model.Error{Message: message, Data: model.ErrorData{Code: ObligationCode}}
}

// ConsumptionRef derives the one consumption key for an obligated action
// instance. The ID contains a slash, so it never collides with a node ID.
func ConsumptionRef(subject model.Ref, action string, gate model.Ref, epoch uint64) (model.Ref, error) {
	if err := subject.Validate(); err != nil || !subject.IsID() || action == "" {
		return model.Ref{}, errors.New("invalid consumption identity")
	}
	if err := gate.Validate(); err != nil || !gate.IsID() || epoch == 0 {
		return model.Ref{}, errors.New("invalid consumption identity")
	}
	if !subject.Branch.IsZero() || !gate.Branch.IsZero() {
		return model.Ref{}, errors.New("invalid consumption identity")
	}
	input := fmt.Sprintf("gate-consumption\x00%s\x00%d\x00%s\x00%s", gate.ID, epoch, subject.ID, action)
	sum := sha256.Sum256([]byte(input))
	return model.RefByID("gate-consumption/"+hex.EncodeToString(sum[:]), model.Natural64(0)), nil
}

func ConsumptionLock(subject model.Ref, action string, gate model.Ref, epoch uint64) (driver.LockKey, error) {
	ref, err := ConsumptionRef(subject, action, gate, epoch)
	if err != nil {
		return driver.LockKey{}, err
	}
	return driver.LockKey{Kind: driver.LockRecord, Ref: &ref}, nil
}
