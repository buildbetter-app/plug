// Package checkpointmeta contains the closed codecs of checkpoint owners that
// persist subscription positions, leases and delivery receipts.
package checkpointmeta

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/events"
	"github.com/buildbetter-app/plugs/internal/core/model"
)

type LeaseOverlay struct {
	Principal     model.PrincipalRef `json:"principal"`
	Agent         string             `json:"agent,omitempty"`
	ExpiresAt     time.Time          `json:"expiresAt"`
	TtlMs         model.Natural      `json:"ttlMs"`
	Epoch         model.Natural      `json:"epoch"`
	LastHeartbeat time.Time          `json:"lastHeartbeat"`
}

type HeartbeatReceipt struct {
	ID string `json:"id"`
	// Only a heartbeat originally submitted by slug can replay that retired
	// spelling. Older receipts remain valid for their exact immutable ID.
	Slug           string    `json:"slug,omitempty"`
	Incarnation    string    `json:"incarnation,omitempty"`
	RequestHash    string    `json:"requestHash"`
	LeaseExpiresAt time.Time `json:"leaseExpiresAt"`
	// State makes receipt publication a durable two-phase operation. A
	// reserved receipt owns the idempotency key while its overlay is being
	// published; only the published state may be returned as a replay.
	// An empty state is the pre-reservation format and remains final for
	// receipts written by an earlier host.
	State string `json:"state,omitempty"`
	// The exact overlay and durable claim boundary are reserved with the
	// response, so a retry after a crash cannot pick a new heartbeat time or
	// apply an old reservation to a later claim.
	Overlay        *LeaseOverlay `json:"overlay,omitempty"`
	ClaimExpiresAt time.Time     `json:"claimExpiresAt,omitempty"`
}

const (
	HeartbeatReserved  = "reserved"
	HeartbeatPublished = "published"
)

func DecodeLeaseOverlay(payload []byte) (LeaseOverlay, bool, error) {
	if len(payload) == 0 {
		return LeaseOverlay{}, false, nil
	}
	var value LeaseOverlay
	if err := json.Unmarshal(payload, &value); err != nil {
		return LeaseOverlay{}, false, fmt.Errorf("invalid lease overlay: %w", err)
	}
	if value.ExpiresAt.IsZero() || value.LastHeartbeat.IsZero() || value.TtlMs == "" || value.Epoch == "" {
		return LeaseOverlay{}, false, errors.New("invalid lease overlay fields")
	}
	return value, true, nil
}

type PostDeadLetter struct {
	Incarnation string         `json:"incarnation"`
	Revision    model.Revision `json:"revision"`
	Binding     string         `json:"binding"`
	FailedAt    time.Time      `json:"failedAt"`
	Reason      string         `json:"reason"`
}

// PostDeadLetterKey is deterministic and bounds the storage key even when a
// configured binding ID is long. Each committed invocation has its own entry,
// so concurrent failures and later successes cannot overwrite earlier ones.
func PostDeadLetterKey(incarnation string, revision model.Revision, binding string) string {
	data, _ := json.Marshal([]string{incarnation, revision.String(), binding})
	digest := sha256.Sum256(data)
	return "post-dead-letter:" + hex.EncodeToString(digest[:])
}

// Owner versions the key grammar and the corresponding relation-free payload
// codec together. Unknown owners cannot authorize any namespace.
type Owner string

const (
	Events    Owner = "events/subscription/1"
	Lease     Owner = "core/lease/1"
	Heartbeat Owner = "core/heartbeat/1"
	Post      Owner = "core/post-dead-letter/1"
)

type Contract struct {
	Owners   []Owner           `json:"owners"`
	Observed map[string]uint64 `json:"observed"`
}

func CoreOwners() Contract {
	return Contract{Owners: []Owner{Events, Lease, Heartbeat, Post}, Observed: map[string]uint64{}}
}
func (c *Contract) Clone() *Contract {
	if c == nil {
		return nil
	}
	return &Contract{Owners: slices.Clone(c.Owners), Observed: maps.Clone(c.Observed)}
}
func (c *Contract) Equal(d *Contract) bool {
	if c == nil || d == nil {
		return c == d
	}
	return slices.Equal(c.Owners, d.Owners) && maps.Equal(c.Observed, d.Observed)
}
func hashSuffix(key, prefix string) bool {
	suffix, ok := strings.CutPrefix(key, prefix)
	return ok && lowerHash(suffix)
}
func lowerHash(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'f' || r >= '0' && r <= '9') {
			return false
		}
	}
	return true
}
func (c *Contract) Owner(key string) (Owner, bool) {
	if c == nil {
		return "", false
	}
	for _, owner := range c.Owners {
		switch owner {
		case Events:
			binding, ok := strings.CutPrefix(key, "events:")
			if ok && binding != "" && strings.TrimSpace(binding) == binding && !strings.ContainsRune(binding, '\x00') {
				return owner, true
			}
		case Lease:
			if hashSuffix(key, "plug/lease/") {
				return owner, true
			}
		case Heartbeat:
			if hashSuffix(key, "plug/heartbeat/") {
				return owner, true
			}
		case Post:
			if hashSuffix(key, "post-dead-letter:") {
				return owner, true
			}
		}
	}
	return "", false
}

// Validate decodes bytes from the same pinned observation as their key and
// generation. The caller must first obtain this owner from Contract.Owner.
func (owner Owner) Validate(key string, payload []byte) error {
	strict := func(dst any) error {
		d := json.NewDecoder(bytes.NewReader(payload))
		d.DisallowUnknownFields()
		if err := d.Decode(dst); err != nil {
			return err
		}
		if err := d.Decode(new(any)); err != io.EOF {
			return errors.New("trailing metadata checkpoint")
		}
		return nil
	}
	switch owner {
	case Events:
		_, err := events.DecodeCheckpoint(strings.TrimPrefix(key, "events:"), payload)
		return err
	case Lease:
		var lease LeaseOverlay
		if err := strict(&lease); err != nil {
			return err
		}
		if _, present, err := DecodeLeaseOverlay(payload); err != nil || !present || lease.Principal.Validate() != nil {
			return errors.New("invalid lease metadata")
		}
	case Heartbeat:
		var receipt HeartbeatReceipt
		if err := strict(&receipt); err != nil {
			return err
		}
		if (receipt.Slug == "") != (receipt.Incarnation == "") || receipt.Slug != "" && model.ValidateSlug(receipt.Slug) != nil {
			return errors.New("invalid heartbeat node address")
		}
		if receipt.ID == "" || !lowerHash(receipt.RequestHash) || receipt.LeaseExpiresAt.IsZero() || receipt.State != "" && receipt.State != HeartbeatReserved && receipt.State != HeartbeatPublished {
			return errors.New("invalid heartbeat metadata")
		}
	case Post:
		var entry PostDeadLetter
		if err := strict(&entry); err != nil {
			return err
		}
		if entry.Incarnation == "" || entry.Revision.IsZero() || entry.Binding == "" || entry.FailedAt.IsZero() || entry.Reason != "post_subscriber_failed" || PostDeadLetterKey(entry.Incarnation, entry.Revision, entry.Binding) != key {
			return errors.New("invalid post dead letter")
		}
	default:
		return errors.New("unknown checkpoint owner")
	}
	return nil
}

// WorkflowReceipt is the workflow checkpoint owner's persisted replay record.
type WorkflowReceipt struct {
	Principal     string          `json:"principal"`
	PrincipalHash string          `json:"principalHash"`
	Agent         string          `json:"agent,omitempty"`
	Project       string          `json:"project"`
	Plugin        string          `json:"plugin"`
	Instance      string          `json:"instance"`
	Incarnation   string          `json:"incarnation"`
	Method        string          `json:"method"`
	Key           string          `json:"key"`
	Digest        string          `json:"digest"`
	RunID         string          `json:"runId,omitempty"`
	ItemID        string          `json:"itemId,omitempty"`
	Terminal      bool            `json:"terminal,omitempty"`
	ExpiresAt     time.Time       `json:"expiresAt"`
	Result        json.RawMessage `json:"result"`
	// CloseScope is the authorized membership of the item that completed the run.
	CloseScope *model.ScopeSelector `json:"closeScope,omitempty"`
}

// WorkflowAudit is the durable, identity-only lifecycle ledger. It carries no
// title, field, comment, claim, or run body, so ephemeral deletion remains
// outside permanent bead history while P45 deletion/GC provenance survives.
type WorkflowAudit struct {
	Event         string    `json:"event"`
	At            time.Time `json:"at"`
	Principal     string    `json:"principal"`
	PrincipalHash string    `json:"principalHash"`
	Agent         string    `json:"agent,omitempty"`
	Project       string    `json:"project"`
	Plugin        string    `json:"plugin"`
	Instance      string    `json:"instance"`
	Incarnation   string    `json:"incarnation"`
	Method        string    `json:"method"`
	Key           string    `json:"key"`
	Digest        string    `json:"digest"`
	RunID         string    `json:"runId,omitempty"`
	ItemID        string    `json:"itemId,omitempty"`
}
