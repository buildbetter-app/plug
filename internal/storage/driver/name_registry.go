package driver

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/buildbetter-app/plugs/internal/core/model"
)

// NameRegistryPrefix is reserved within DerivedReferenceIndex. A spelling
// has just one owner for the lifetime of the ledger. The portable final row
// contains enough information to resolve a slug throughout retained history.
const NameRegistryPrefix = "identity/v1/name/"

type NameKind string

const (
	NameFree NameKind = ""
	NameID   NameKind = "id"
	NameSlug NameKind = "slug"
)

type NameReservation struct {
	Kind         NameKind       `json:"kind"`
	ID           string         `json:"id"`
	From         model.Revision `json:"from"`
	Retired      model.Revision `json:"retired,omitempty"`
	CurrentSlug  string         `json:"currentSlug,omitempty"`
	ProviderSeal string         `json:"providerSeal,omitempty"`
	Native       bool           `json:"-"`
}

type NameRegistryReader interface {
	NameReservation(context.Context, string) (NameReservation, error)
}

// ValidNodeSlug uses the same grammar as the wire model.
func ValidNodeSlug(value string) bool { return model.ValidateSlug(value) == nil }

func NameRegistryKey(spelling string) DerivedRowKey {
	var suffix string
	// Legacy native IDs can exceed a SQL index entry when expanded as base64.
	// The stored claim retains the exact spelling and verifies the digest.
	if len(spelling) > 256 {
		h := sha256.Sum256([]byte(spelling))
		suffix = "." + hex.EncodeToString(h[:])
	} else {
		suffix = base64.RawURLEncoding.EncodeToString([]byte(spelling))
	}
	return DerivedRowKey{Table: DerivedReferenceIndex, Key: NameRegistryPrefix + suffix}
}

func NameRegistryLock(spelling string) LockKey {
	k := NameRegistryKey(spelling)
	return LockKey{Kind: LockDerived, Derived: &k}
}

// Both record and spelling locks participate in legacy-ID/slug races. Callers
// merge these into the complete ordered lock set before acquiring Head.
func NodeIdentityLocks(id, oldSlug, newSlug string) []LockKey {
	keys := map[string]LockKey{}
	for _, name := range []string{id, oldSlug, newSlug} {
		if name == "" {
			continue
		}
		ref := model.RefByID(name, model.Natural64(0))
		for _, lk := range []LockKey{{Kind: LockRecord, Ref: &ref}, NameRegistryLock(name)} {
			k, _ := EncodeLockKey(lk)
			keys[k] = lk
		}
	}
	result := make([]LockKey, 0, len(keys))
	for _, key := range keys {
		result = append(result, key)
	}
	slices.SortFunc(result, func(a, b LockKey) int {
		x, _ := EncodeLockKey(a)
		y, _ := EncodeLockKey(b)
		return strings.Compare(x, y)
	})
	return result
}

func DecodeNameReservation(row DerivedRow) (string, NameReservation, error) {
	var zero NameReservation
	key, ok := strings.CutPrefix(row.Key, NameRegistryPrefix)
	if !ok || key == "" || row.Index != nil {
		return "", zero, fmt.Errorf("%w: invalid registry spelling", ErrUnsupported)
	}
	var c NameReservation
	members := map[string]any{"kind": &c.Kind, "id": &c.ID, "from": &c.From, "retired": &c.Retired, "currentSlug": &c.CurrentSlug, "providerSeal": &c.ProviderSeal}
	if err := model.DecodeLinkMembers(row.Value, members); err != nil {
		return "", zero, err
	}
	for _, required := range []string{"kind", "id", "from"} {
		if _, missing := members[required]; missing {
			return "", zero, ErrUnsupported
		}
	}
	name := c.ID
	if !strings.HasPrefix(key, ".") {
		raw, err := base64.RawURLEncoding.Strict().DecodeString(key)
		if err != nil {
			return "", zero, err
		}
		name = string(raw)
	}
	if name == "" || NameRegistryKey(name).Key != row.Key {
		return "", zero, ErrUnsupported
	}
	from, err := c.From.Uint64()
	if err != nil || c.From == "" || c.ID == "" {
		return "", zero, fmt.Errorf("%w: invalid registry identity", ErrUnsupported)
	}
	if c.ProviderSeal != "" && (c.Kind != NameID || c.CurrentSlug != "" || len(c.ProviderSeal) != 64 || strings.Trim(c.ProviderSeal, "0123456789abcdef") != "") {
		return "", zero, ErrUnsupported
	}
	switch c.Kind {
	case NameID:
		if name != c.ID || c.Retired != "" || c.CurrentSlug != "" && (!ValidNodeSlug(c.CurrentSlug) || c.CurrentSlug == c.ID) {
			return "", zero, ErrUnsupported
		}
	case NameSlug:
		if !ValidNodeSlug(name) || name == c.ID || c.CurrentSlug != "" {
			return "", zero, ErrUnsupported
		}
		if c.Retired != "" {
			end, err := c.Retired.Uint64()
			if err != nil || end <= from {
				return "", zero, ErrUnsupported
			}
		}
	default:
		return "", zero, ErrUnsupported
	}
	return name, c, nil
}

func reservationRow(name string, c NameReservation) (DerivedRow, error) {
	raw, err := json.Marshal(c)
	if err != nil {
		return DerivedRow{}, err
	}
	row := DerivedRow{Key: NameRegistryKey(name).Key, Value: raw}
	_, _, err = DecodeNameReservation(row)
	return row, err
}

// VisibleName selects an immutable spelling fact at the requested point. A
// staged transaction passes its proposed publication revision for staged facts.
func VisibleName(spelling string, row *DerivedRow, nativeFrom *model.Revision, at model.Revision) (NameReservation, error) {
	if row != nil {
		key, c, err := DecodeNameReservation(*row)
		if err != nil {
			return NameReservation{}, err
		}
		if key != spelling || (c.Kind == NameSlug || c.ProviderSeal != "") && nativeFrom != nil {
			return NameReservation{}, fmt.Errorf("%w: conflicting name registry and record catalog", ErrConflict)
		}
		n, err := at.Uint64()
		if err != nil {
			return NameReservation{}, err
		}
		from, _ := c.From.Uint64()
		if from <= n {
			if c.Retired != "" {
				retired, _ := c.Retired.Uint64()
				if retired > n {
					c.Retired = ""
				}
			}
			c.Native = nativeFrom != nil
			return c, nil
		}
	}
	if nativeFrom != nil {
		return NameReservation{Kind: NameID, ID: spelling, From: *nativeFrom, Native: true}, nil
	}
	return NameReservation{}, nil
}

// StageNodeIdentity stages one node's ID and slug together. The caller holds
// the complete NodeIdentityLocks and Head, and publishes the node mutation in
// the same transaction. An empty slug means the API's nullable value.
func StageNodeIdentity(ctx context.Context, tx WriteTx, id, oldSlug, newSlug string, create bool) error {
	reader, ok := tx.(NameRegistryReader)
	if !ok {
		return ErrUnsupported
	}
	if id == "" || oldSlug != "" && !ValidNodeSlug(oldSlug) || newSlug != "" && !ValidNodeSlug(newSlug) || newSlug == id || create && oldSlug != "" {
		return fmt.Errorf("%w: invalid node identity", ErrConflict)
	}
	head, err := tx.Head(ctx)
	if err != nil {
		return err
	}
	n, err := head.Uint64()
	if err != nil || n == ^uint64(0) {
		return ErrUnsupported
	}
	next := model.Natural64(n + 1)
	c, err := reader.NameReservation(ctx, id)
	if err != nil {
		return err
	}
	if create {
		if c.Kind != NameFree {
			return fmt.Errorf("%w: ID already reserved", ErrConflict)
		}
		c = NameReservation{Kind: NameID, ID: id, From: next}
	} else if c.Kind != NameID || c.ID != id || c.CurrentSlug != oldSlug {
		return fmt.Errorf("%w: stale node identity", ErrConflict)
	}
	rows := make([]DerivedRow, 0, 3)
	add := func(name string, claim NameReservation) error {
		r, err := reservationRow(name, claim)
		if err == nil {
			rows = append(rows, r)
		}
		return err
	}
	if oldSlug != "" {
		old, err := reader.NameReservation(ctx, oldSlug)
		if err != nil {
			return err
		}
		if old.Kind != NameSlug || old.ID != id || !old.Retired.IsZero() {
			return fmt.Errorf("%w: former slug is not live for this node", ErrConflict)
		}
		if oldSlug != newSlug {
			old.Retired = next
			if err := add(oldSlug, old); err != nil {
				return err
			}
		}
	}
	if newSlug != "" && newSlug != oldSlug {
		prior, err := reader.NameReservation(ctx, newSlug)
		if err != nil {
			return err
		}
		if prior.Kind != NameFree {
			return fmt.Errorf("%w: slug already reserved", ErrConflict)
		}
		if err := add(newSlug, NameReservation{Kind: NameSlug, ID: id, From: next}); err != nil {
			return err
		}
	}
	if !create && oldSlug == newSlug {
		return nil
	}
	c.CurrentSlug = newSlug
	if err := add(id, c); err != nil {
		return err
	}
	return tx.PutDerived(ctx, DerivedReferenceIndex, nil, rows)
}

// NameFact is a permanent spelling and its lifetime. Cold migration stages the
// sorted inventory in one transaction, including spellings with no live body.
type NameFact struct {
	Spelling string          `json:"spelling"`
	Claim    NameReservation `json:"claim"`
}

func StageNameFacts(ctx context.Context, tx WriteTx, facts []NameFact) error {
	if len(facts) == 0 {
		return nil
	}
	rows := make([]DerivedRow, 0, len(facts))
	for i, f := range facts {
		if i > 0 && facts[i-1].Spelling >= f.Spelling {
			return fmt.Errorf("%w: unsorted or duplicate spelling", ErrConflict)
		}
		row, err := reservationRow(f.Spelling, f.Claim)
		if err != nil {
			return err
		}
		rows = append(rows, row)
	}
	return tx.PutDerived(ctx, DerivedReferenceIndex, nil, rows)
}

func isNameState(state LockState) bool {
	k := state.Key.Derived
	return k != nil && k.Table == DerivedReferenceIndex && strings.HasPrefix(k.Key, NameRegistryPrefix)
}

// ValidateNamePublication runs under the physical head fence. It checks the
// staged result against the committed snapshot, including writes from legacy
// allocators and callers that use the raw record/derived storage ports.
func ValidateNamePublication(h ChangesetHeader, revision model.Revision, records map[string]*Record, allocated map[string]bool, derived map[string]LockState, checkpoints map[string]Checkpoint, installed func() (bool, error), previous func(string) (NameReservation, error), live func(string) (bool, error)) error {
	changes := map[string]NameReservation{}
	for _, state := range derived {
		if !isNameState(state) {
			continue
		}
		if !state.Present || state.Derived == nil || state.Derived.Key != state.Key.Derived.Key {
			return fmt.Errorf("%w: permanent name reservation cannot be removed", ErrConflict)
		}
		spelling, c, err := DecodeNameReservation(*state.Derived)
		if err != nil {
			return err
		}
		changes[spelling] = c
	}
	var issued []string
	if a := h.ProviderAllocation; a != nil {
		cp, ok := checkpoints[a.Namespace]
		if !ok || a.Validate() != nil || h.Kind != model.ChangesetWrite || model.Natural64(cp.Generation) != a.Generation || model.CanonicalDigest(cp.Payload) != a.CheckpointDigest {
			return fmt.Errorf("%w: provider allocation lacks its exact staged checkpoint", ErrConflict)
		}
		active, err := installed()
		if err != nil {
			return err
		}
		if !active {
			return ErrConflict
		}
	}
	if len(changes) == 0 && h.ProviderAllocation == nil {
		if len(records)+len(allocated) == 0 {
			return nil
		}
		active, err := installed()
		if err != nil || !active {
			return err
		}
	}
	cache := map[string]NameReservation{}
	before := func(name string) (NameReservation, error) {
		if c, ok := cache[name]; ok {
			return c, nil
		}
		c, err := previous(name)
		if err == nil {
			cache[name] = c
		}
		return c, err
	}
	after := func(name string) (NameReservation, error) {
		if c, ok := changes[name]; ok {
			return c, nil
		}
		return before(name)
	}
	conflict := func(name string) error {
		return fmt.Errorf("%w: inconsistent permanent name reservation %q", ErrConflict, name)
	}
	historical := h.Kind == model.ChangesetMigration || h.Kind == model.ChangesetRestore
	for name, c := range changes {
		old, err := before(name)
		if err != nil {
			return err
		}
		if old.ProviderSeal != "" || c.ProviderSeal != "" {
			if old.Kind != NameFree || c.Kind != NameID || c.From != revision || h.ProviderAllocation == nil || c.ProviderSeal != h.ProviderAllocation.Seal() {
				return conflict(name)
			}
			ref := model.RefByID(name, model.Natural64(0))
			k, _ := EncodeLockKey(LockKey{Kind: LockRecord, Ref: &ref})
			_, physical := records[k]
			_, ordinary := h.Allocations[name]
			if physical || ordinary || allocated[k] {
				return conflict(name)
			}
			issued = append(issued, name)
			continue
		}
		from, _ := c.From.Compare(revision)
		end, _ := c.Retired.Compare(revision)
		if from > 0 || end > 0 || old.Kind != NameFree && (c.Kind != old.Kind || c.ID != old.ID || c.From.String() != old.From.String() || old.Retired != "" && c.Retired != old.Retired) {
			return conflict(name)
		}
		if !historical && (old.Kind == NameFree && from != 0 || c.Retired != old.Retired && c.Retired != revision) {
			return conflict(name)
		}
		if c.Kind == NameSlug {
			id, err := after(c.ID)
			if err != nil {
				return err
			}
			if id.Kind != NameID || (id.CurrentSlug == name) != (c.Retired == "") {
				return conflict(name)
			}
			if cmp, _ := id.From.Compare(c.From); cmp > 0 {
				return conflict(name)
			}
			if !historical && old.Kind == NameFree && c.Retired != "" {
				return conflict(name)
			}
		} else {
			for _, slug := range []string{old.CurrentSlug, c.CurrentSlug} {
				if slug == "" {
					continue
				}
				s, err := after(slug)
				if err != nil {
					return err
				}
				if s.Kind != NameSlug || s.ID != name || (slug == c.CurrentSlug) != (s.Retired == "") {
					return conflict(slug)
				}
			}
			// A slug's reverse pointer changes only with its owner's node write.
			if !historical && (old.Kind == NameFree || c.CurrentSlug != old.CurrentSlug) {
				ref := model.RefByID(name, model.Natural64(0))
				k, _ := EncodeLockKey(LockKey{Kind: LockRecord, Ref: &ref})
				if _, ok := records[k]; !ok {
					// A create followed by delete can return an ID in the same
					// batch without ever publishing a live record. The changeset
					// and response must attest to that exact allocation.
					d, recorded := h.Allocations[name]
					if old.Kind != NameFree || c.CurrentSlug != "" || !recorded || d.ValidateID(name) != nil ||
						model.ValidateAllocationReceipt(h.Allocations, h.Response.Results) != nil {
						return conflict(name)
					}
				}
			}
		}
	}
	if a := h.ProviderAllocation; a != nil {
		digest, err := model.ProviderIDsDigest(issued)
		if err != nil || len(issued) != a.Count || digest != a.IDsDigest || !workflowCheckpointIssued(checkpoints[a.Namespace], issued) {
			return fmt.Errorf("%w: provider allocation differs from permanent names", ErrConflict)
		}
	}
	creates := map[string]bool{}
	for _, change := range h.Changes {
		if change.Op == model.OpCreate && change.Ref.IsID() {
			creates[change.Ref.ID] = true
		}
	}
	for _, lk := range h.LockKeys {
		if lk.Kind != LockRecord || !lk.Ref.IsID() {
			continue
		}
		name := lk.Ref.ID
		k, _ := EncodeLockKey(lk)
		row, changed := records[k]
		if !changed && !allocated[k] {
			continue
		}
		old, err := before(name)
		if err != nil {
			return err
		}
		c, err := after(name)
		if err != nil {
			return err
		}
		if c.Kind == NameSlug || old.Kind != NameFree && (allocated[k] || (creates[name] && !historical)) {
			return conflict(name)
		}
		if !changed {
			if c.Kind != NameID {
				return conflict(name)
			}
			continue
		}
		if row != nil && old.Kind == NameID {
			ok, err := live(k)
			if err != nil {
				return err
			}
			if !ok {
				return conflict(name)
			}
		}
		if row == nil {
			if c.CurrentSlug != "" {
				return conflict(name)
			}
		} else if row.Kind == "bead" {
			var body struct {
				Slug *string `json:"slug"`
			}
			if err := json.Unmarshal(row.Body, &body); err != nil {
				return err
			}
			slug := ""
			if body.Slug != nil {
				slug = *body.Slug
				if !ValidNodeSlug(slug) {
					return conflict(name)
				}
			}
			if slug != c.CurrentSlug || old.Kind == NameFree && c.Kind != NameID {
				return conflict(name)
			}
		}
	}
	return nil
}

// ProviderIdentityLocks covers both physical and permanent spelling ownership.
func ProviderIdentityLocks(ids []string, additional ...LockKey) []LockKey {
	keys := slices.Clone(additional)
	for _, id := range ids {
		keys = append(keys, NodeIdentityLocks(id, "", "")...)
	}
	slices.SortFunc(keys, func(a, b LockKey) int {
		x, _ := EncodeLockKey(a)
		y, _ := EncodeLockKey(b)
		return strings.Compare(x, y)
	})
	return keys
}

// StageProviderIdentities runs after all spelling locks and Head are held. It
// never stages an ordinary node, even if the item retired within this request.
func StageProviderIdentities(ctx context.Context, tx WriteTx, m CheckpointMutation, head model.Revision) (*model.ProviderAllocation, error) {
	if len(m.ProviderIDs) == 0 {
		return nil, nil
	}
	digest, err := model.ProviderIDsDigest(m.ProviderIDs)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrConflict, err)
	}
	n, err := head.Uint64()
	if err != nil || n == ^uint64(0) || m.Expected == ^uint64(0) {
		return nil, ErrUnsupported
	}
	a := &model.ProviderAllocation{Namespace: m.Key, Generation: model.Natural64(m.Expected + 1), CheckpointDigest: model.CanonicalDigest(m.Payload), IDsDigest: digest, Count: len(m.ProviderIDs)}
	r, ok := tx.(NameRegistryReader)
	if !ok {
		return nil, ErrUnsupported
	}
	seal := a.Seal()
	var facts []NameFact
	for _, id := range slices.Sorted(slices.Values(m.ProviderIDs)) {
		prior, err := r.NameReservation(ctx, id)
		if err != nil {
			return nil, err
		}
		if prior.Kind != NameFree {
			return nil, fmt.Errorf("%w: provider spelling already reserved", ErrConflict)
		}
		facts = append(facts, NameFact{Spelling: id, Claim: NameReservation{Kind: NameID, ID: id, From: model.Natural64(n + 1), ProviderSeal: seal}})
	}
	return a, StageNameFacts(ctx, tx, facts)
}

// Validate the issuing run or an immediately terminal demotion against the
// final staged bytes. A hash of arbitrary checkpoint bytes cannot issue IDs.
func workflowCheckpointIssued(cp Checkpoint, ids []string) bool {
	type run struct {
		ID      string
		ItemIDs []string
	}
	type item struct{ ID, RunID string }
	type receipt struct {
		Method, RunID, ItemID string
		Terminal              bool
		Result                struct{ Item item }
	}
	var envelope struct {
		Values map[string]struct {
			Revision uint64
			Value    struct {
				Runs     map[string]run
				Items    map[string]item
				Receipts map[string]receipt
			}
		}
	}
	if json.Unmarshal(cp.Payload, &envelope) != nil {
		return false
	}
	state := envelope.Values["workflow/state"]
	if state.Revision == 0 {
		return false
	}
	live := state.Value.Items[ids[0]]
	if live.ID == ids[0] && live.RunID != "" {
		r := state.Value.Runs[live.RunID]
		if r.ID != live.RunID || !slices.Equal(slices.Sorted(slices.Values(r.ItemIDs)), slices.Sorted(slices.Values(ids))) {
			return false
		}
		for _, id := range ids {
			i := state.Value.Items[id]
			if i.ID != id || i.RunID != r.ID {
				return false
			}
		}
		return true
	}
	if len(ids) != 1 {
		return false
	}
	for _, r := range state.Value.Receipts {
		_, hasRun := state.Value.Runs[r.RunID]
		_, hasItem := state.Value.Items[ids[0]]
		if !hasRun && !hasItem && r.Terminal && r.Method == "x.workflow.run.demote" && r.ItemID == ids[0] && r.RunID != "" && r.Result.Item.ID == ids[0] && r.Result.Item.RunID == r.RunID {
			return true
		}
	}
	return false
}
