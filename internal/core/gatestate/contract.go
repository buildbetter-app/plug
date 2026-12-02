// Package gatestate defines the provisional durable contract shared by the
// generalized ontology gate writer and the later attestation leaf.
package gatestate

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

type RecordKind string

const (
	InstanceRecord    RecordKind = "gate.instance"
	ObservationRecord RecordKind = "gate.observation"
	DecisionRecord    RecordKind = "gate.decision"
)

// State names the review workflow states. Lifecycle state lives on the
// generated review node, never on Instance.
type State string

const (
	Pending  State = "pending"
	Accepted State = "accepted"
	Declined State = "declined"
)

// Duty is sealed when a guarded subject is created. SponsorPresent preserves
// explicit sponsor absence.
type Duty struct {
	Name           string              `json:"name"`
	Actor          model.PrincipalRef  `json:"actor"`
	Sponsor        *model.PrincipalRef `json:"sponsor,omitempty"`
	SponsorPresent bool                `json:"sponsorPresent"`
}

// StatementClass is a policy-admitted statement and issuer pair sealed with
// the instance so later writers cannot broaden policy input.
type StatementClass struct {
	Statement string `json:"statement"`
	Issuer    string `json:"issuer"`
}

// Instance contains only sealed fields for one guarded subject/action
// instance. Observations and decisions are separate immutable records.
type Instance struct {
	Gate               model.Ref        `json:"gate"`
	Subject            model.Ref        `json:"subject"`
	Action             string           `json:"action"`
	Policy             string           `json:"policy"`
	PolicyDigest       string           `json:"policyDigest"`
	Epoch              uint64           `json:"epoch"`
	WorkloadCommitment string           `json:"workloadCommitment"`
	Duties             []Duty           `json:"duties"`
	WorkloadInputs     map[string]any   `json:"workloadInputs,omitempty"`
	StatementClasses   []StatementClass `json:"statementClasses,omitempty"`
	CreationRevision   model.Revision   `json:"creationRevision"`
}

func (i Instance) Validate() error {
	if err := i.Gate.Validate(); err != nil {
		return fmt.Errorf("gate: %w", err)
	}
	if err := i.Subject.Validate(); err != nil {
		return fmt.Errorf("subject: %w", err)
	}
	if !i.Gate.IsID() || !i.Subject.IsID() || !i.Gate.Branch.IsZero() || !i.Subject.Branch.IsZero() {
		return fmt.Errorf("gate and subject must be branch-zero IDs")
	}
	for name, value := range map[string]string{"action": i.Action, "policy": i.Policy, "policyDigest": i.PolicyDigest, "workloadCommitment": i.WorkloadCommitment} {
		if strings.TrimSpace(value) == "" {
			return fmt.Errorf("%s is required", name)
		}
	}
	if i.Epoch == 0 {
		return fmt.Errorf("epoch must be positive")
	}
	if i.CreationRevision.Validate() != nil {
		return fmt.Errorf("creation revision is required")
	}
	classes := map[string]bool{}
	for _, class := range i.StatementClasses {
		if class.Statement == "" || class.Issuer == "" {
			return fmt.Errorf("invalid statement class")
		}
		key := class.Statement + "\x00" + class.Issuer
		if classes[key] {
			return fmt.Errorf("duplicate statement class")
		}
		classes[key] = true
	}
	for _, duty := range i.Duties {
		if duty.Name == "" || duty.Actor.Validate() != nil {
			return fmt.Errorf("invalid duty")
		}
		if duty.SponsorPresent != (duty.Sponsor != nil) {
			return fmt.Errorf("duty sponsor presence mismatch")
		}
	}
	return nil
}

func CanonicalBytes(i Instance) ([]byte, error) {
	if err := i.Validate(); err != nil {
		return nil, err
	}
	return json.Marshal(i)
}

func Decode(data []byte) (Instance, error) {
	var i Instance
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&i); err != nil {
		return Instance{}, err
	}
	var extra any
	if err := dec.Decode(&extra); err == nil {
		return Instance{}, fmt.Errorf("gate instance has trailing JSON")
	}
	if err := i.Validate(); err != nil {
		return Instance{}, err
	}
	return i, nil
}

func PolicyDigest(policy []byte) string {
	sum := sha256.Sum256(policy)
	return hex.EncodeToString(sum[:])
}

func InstanceLock(ref model.Ref) (driver.LockKey, error) {
	if err := ref.Validate(); err != nil || !ref.IsID() {
		return driver.LockKey{}, fmt.Errorf("instance ref must be an ID")
	}
	return driver.LockKey{Kind: driver.LockRecord, Ref: &ref}, nil
}

func derivedID(prefix string, gate model.Ref, epoch uint64, actor *model.PrincipalRef, statement string) string {
	actorKey := ""
	if actor != nil {
		actorKey = actor.Kind + "\x00" + actor.ID
	}
	input := fmt.Sprintf("%s\x00%s\x00%d\x00%s\x00%s\x00self", prefix, gate.ID, epoch, actorKey, statement)
	sum := sha256.Sum256([]byte(input))
	return prefix + "/" + hex.EncodeToString(sum[:])
}

func ObservationRef(gate model.Ref, epoch uint64, actor model.PrincipalRef, statement string) (model.Ref, error) {
	if err := gate.Validate(); err != nil || !gate.IsID() || epoch == 0 || statement == "" || actor.Validate() != nil {
		return model.Ref{}, fmt.Errorf("invalid observation identity")
	}
	return model.RefByID(derivedID("gate-observation", gate, epoch, &actor, statement), model.Natural64(0)), nil
}

func DecisionRef(gate model.Ref, epoch uint64) (model.Ref, error) {
	if err := gate.Validate(); err != nil || !gate.IsID() || epoch == 0 {
		return model.Ref{}, fmt.Errorf("invalid decision identity")
	}
	return model.RefByID(derivedID("gate-decision", gate, epoch, nil, ""), model.Natural64(0)), nil
}

func ObservationLock(gate model.Ref, epoch uint64, actor model.PrincipalRef, statement string) (driver.LockKey, error) {
	ref, err := ObservationRef(gate, epoch, actor, statement)
	if err != nil {
		return driver.LockKey{}, err
	}
	return driver.LockKey{Kind: driver.LockRecord, Ref: &ref}, nil
}

func DecisionLock(gate model.Ref, epoch uint64) (driver.LockKey, error) {
	ref, err := DecisionRef(gate, epoch)
	if err != nil {
		return driver.LockKey{}, err
	}
	return driver.LockKey{Kind: driver.LockRecord, Ref: &ref}, nil
}

// LockKeys returns the instance and decision absence keys. Observation keys
// are derived separately after resolving one actor and statement class.
func LockKeys(instance Instance) ([]driver.LockKey, error) {
	instanceKey, err := InstanceLock(instance.Gate)
	if err != nil {
		return nil, err
	}
	decisionKey, err := DecisionLock(instance.Gate, instance.Epoch)
	if err != nil {
		return nil, err
	}
	return []driver.LockKey{instanceKey, decisionKey}, nil
}

type PinnedReader interface {
	ReadGateInstance(context.Context, driver.Reader, model.Ref) (Instance, bool, error)
	ReadGateInstanceForSubject(context.Context, driver.Reader, model.Ref) (Instance, bool, error)
}

func ReadForGate(ctx context.Context, reader PinnedReader, snapshot driver.Reader, gate model.Ref) (Instance, bool, error) {
	if reader == nil || snapshot == nil {
		return Instance{}, false, fmt.Errorf("nil pinned gate reader")
	}
	return reader.ReadGateInstance(ctx, snapshot, gate)
}

func ReadForSubject(ctx context.Context, reader PinnedReader, snapshot driver.Reader, subject model.Ref) (Instance, bool, error) {
	if reader == nil || snapshot == nil {
		return Instance{}, false, fmt.Errorf("nil pinned gate reader")
	}
	return reader.ReadGateInstanceForSubject(ctx, snapshot, subject)
}
