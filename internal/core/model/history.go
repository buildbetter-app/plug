package model

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"
)

// Scope migration records are immutable, revision-bound history identities.
const (
	ScopeMigrationClass     = "projects-as-nodes/v1"
	ScopeMigrationMarkerID  = "migration/" + ScopeMigrationClass
	ScopeMigrationMappingID = ScopeMigrationMarkerID + "/mapping"
)

// ProviderAllocation binds the newly issued opaque IDs to the exact checkpoint
// published at this revision. No provider body or private item ID enters history.
type ProviderAllocation struct {
	Namespace        string  `json:"namespace"`
	Generation       Natural `json:"generation"`
	CheckpointDigest string  `json:"checkpointDigest"`
	IDsDigest        string  `json:"idsDigest"`
	Count            int     `json:"count"`
}

func CanonicalDigest(raw []byte) string {
	h := sha256.Sum256(raw)
	return hex.EncodeToString(h[:])
}

const WorkflowMembershipRetirementPrefix = "plug/workflow/membership-retirement/1/"

func HasWorkflowMembershipRetirementSeal(chain []string) bool {
	return slices.ContainsFunc(chain, func(value string) bool {
		return strings.HasPrefix(value, WorkflowMembershipRetirementPrefix)
	})
}

// WorkflowMembershipRetirementSeal binds the host's internal change plan to
// the ordered archive images. Native history retains the seal in Chain.
func WorkflowMembershipRetirementSeal(changes []ChangeRecord, archives []string) (string, error) {
	raw, err := json.Marshal(struct {
		Changes  []ChangeRecord
		Archives []string
	}{changes, archives})
	if err != nil {
		return "", err
	}
	return WorkflowMembershipRetirementPrefix + CanonicalDigest(raw), nil
}

func lowercaseHex(s string, width int) bool {
	return len(s) == width && strings.Trim(s, "0123456789abcdef") == ""
}

func (a ProviderAllocation) Validate() error {
	n, err := a.Generation.Uint64()
	parts := strings.Split(a.Namespace, "/")
	if len(parts) != 4 || parts[0] != "plugin" || parts[1] != "workflow" || parts[2] == "" || parts[3] != "durable" {
		return fmt.Errorf("invalid workflow allocation namespace")
	}
	if err != nil || n == 0 || a.Namespace == "" || len(a.Namespace) > 512 || a.Count < 1 || a.Count > 1000 || !lowercaseHex(a.CheckpointDigest, 64) || !lowercaseHex(a.IDsDigest, 64) {
		return fmt.Errorf("invalid provider allocation")
	}
	return nil
}

// Seal is copied into each permanent spelling row. This binds its checkpoint
// generation and payload even after the unversioned checkpoint is replaced.
func (a ProviderAllocation) Seal() string {
	raw, _ := json.Marshal(a)
	return CanonicalDigest(raw)
}

func ProviderIDsDigest(ids []string) (string, error) {
	if len(ids) == 0 || len(ids) > 1000 {
		return "", fmt.Errorf("invalid provider allocation count")
	}
	sorted := slices.Sorted(slices.Values(ids))
	for i, id := range sorted {
		suffix, ok := strings.CutPrefix(id, "workflow:item/")
		if !ok || !lowercaseHex(suffix, 32) || i > 0 && id == sorted[i-1] {
			return "", fmt.Errorf("invalid or duplicate workflow item allocation")
		}
	}
	raw, err := json.Marshal(sorted)
	if err != nil {
		return "", err
	}
	return CanonicalDigest(raw), nil
}

type ChangesetKind string

const (
	ChangesetWrite     ChangesetKind = "write"
	ChangesetDerived   ChangesetKind = "derived"
	ChangesetRevert    ChangesetKind = "revert"
	ChangesetMigration ChangesetKind = "migration"
	ChangesetRedact    ChangesetKind = "redact"
	ChangesetRestore   ChangesetKind = "restore"
)

type Changeset struct {
	ProviderAllocation *ProviderAllocation       `json:"providerAllocation,omitempty"`
	Allocations        map[string]PrefixDecision `json:"allocations,omitempty"`
	Revision           Revision                  `json:"revision"`
	Branch             Branch                    `json:"branch"`
	Incarnation        string                    `json:"incarnation"`
	Kind               ChangesetKind             `json:"kind"`
	Time               time.Time                 `json:"time"`
	Principal          PrincipalRef              `json:"principal"`
	Chain              []string                  `json:"chain" wire:"nullable"`
	IdempotencyKey     string                    `json:"idempotencyKey,omitempty"`
	Mutators           []string                  `json:"mutators,omitempty"`
	Changes            []ChangeRecord            `json:"changes" wire:"nullable"`
	// Events is a complete ordered event plan, atomically stored with this row.
	// Nil means a legacy row: event indexes remain ChangeRecord indexes.
	Events []EventDescriptor `json:"events,omitempty"`
	// AllocationReceiptDigest identifies the issuing G4 receipt even if its
	// embedded changeset disappears. Only keyed allocation writes carry it.
	AllocationReceiptDigest string `json:"allocationReceiptDigest,omitempty"`
}
type ChangeRecord struct {
	Ref          Ref      `json:"ref"`
	Op           OpKind   `json:"op"`
	FromRevision Revision `json:"fromRevision"`
	ChangedPaths []string `json:"changedPaths" wire:"nullable"`
}
