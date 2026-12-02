// Package gatestate defines the provisional durable contract shared by the
// generalized ontology gate writer and the attestation track.
//
// The sealed gate Instance lives in the store's checkpoint plane under the
// host-owned key namespace "gate/". It never advances the graph head or
// appears in changesets, history, events or ordinary node reads, and no
// ordinary writer can stage it. The generated review node and its protected
// review_gate edge stay ordinary graph records with canonical events; the
// review node's workflow status is the gate's visible lifecycle state.
// Observation, decision and consumption records belong to the attestation
// track (internal/core/gateattest) in the same checkpoint plane.
package gatestate

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/buildbetter-app/plugs/internal/core/model"
)

// RecordKind names a sealed payload kind in the gate checkpoint namespace.
type RecordKind string

const (
	// InstanceRecord is the sealed gate instance stored at InstanceKey.
	InstanceRecord RecordKind = "gate.instance"
	// SubjectIndexRecord maps a guarded subject to its sealed gates and is
	// stored at SubjectKey.
	SubjectIndexRecord RecordKind = "gate.subject"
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
// instance. It is written once, in the subject's creation transaction, and
// never changes; a new epoch is a new protected publication.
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
	if !i.Gate.IsID() || !i.Subject.IsID() || !i.Gate.Branch.IsZero() || !i.Subject.Branch.IsZero() || i.Gate.ID == "" || i.Subject.ID == "" {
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
	if i.CreationRevision.Validate() != nil || i.CreationRevision.IsZero() {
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

// CanonicalBytes is the canonical JSON of a valid instance.
func CanonicalBytes(i Instance) ([]byte, error) {
	if err := i.Validate(); err != nil {
		return nil, err
	}
	return json.Marshal(i)
}

// Decode strictly decodes one canonical instance. Workload numbers stay
// json.Number, so the decoded instance keeps the exact sealed text.
func Decode(data []byte) (Instance, error) {
	var i Instance
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	dec.UseNumber()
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

// PolicyDigest is the lowercase hex SHA-256 of a canonical policy definition.
func PolicyDigest(policy []byte) string {
	sum := sha256.Sum256(policy)
	return hex.EncodeToString(sum[:])
}
