package pipeline

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"maps"
	"math"
	"slices"
	"strconv"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/port"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// The host authenticates the migration receipt and selected ontology on this
// attempt's tracked snapshot. A nil context preserves historical allocation.
type CreationContextSource func(context.Context, port.SnapshotReader, model.PrincipalRef, model.CreateOp) (*CreateContext, error)

type CreationScope struct {
	Type, ID, Name, Relation string
	Fields, Properties       map[string]any
}

type CreateContext struct {
	Type, Name, Workflow, OntologyDigest, GlobalPrefix, ExpectedResolverID string
	Fields                                                                 map[string]any
	Principal                                                              model.PrincipalRef
	Scopes                                                                 []CreationScope
}

type PrefixResolver interface {
	ResolvePrefix(context.Context, CreateContext) (model.PrefixDecision, error)
}

func WithCreationIdentity(source CreationContextSource, resolver PrefixResolver) Option {
	return func(c *config) { c.creationContext, c.prefixResolver = source, resolver }
}

func (w *Writer) creationPolicy(ctx context.Context, p *prepared, by model.PrincipalRef, op *model.CreateOp) (*CreateContext, error) {
	if w.cfg.creationContext == nil {
		active, err := p.nodeIdentityEnabled(ctx, w)
		if err != nil {
			return nil, err
		}
		if active {
			return nil, failure(model.CodeUnsupported, "verified node creation policy unavailable")
		}
		return nil, nil
	}
	proposal, err := clone(*op)
	if err != nil {
		return nil, err
	}
	resolved, err := w.cfg.creationContext(ctx, p.snapshot, by, proposal)
	if err != nil {
		return nil, err
	}
	active := resolved != nil
	if p.cachedIdentityEpoch != nil && *p.cachedIdentityEpoch != active {
		return nil, failure(model.CodeUnsupported, "inconsistent node identity epoch")
	}
	p.cachedIdentityEpoch = &active
	if !active {
		return nil, nil
	}
	if resolved.Type != op.Type || resolved.Principal.Kind != by.Kind || resolved.Principal.ID != by.ID || resolved.Name == "" || resolved.GlobalPrefix != "" && !model.ValidNodePrefix(resolved.GlobalPrefix) {
		return nil, failure(model.CodeUnsupported, "invalid authenticated create proposal")
	}
	trusted := *resolved
	trusted.Principal = by
	return &trusted, nil
}

func (w *Writer) decidePrefix(ctx context.Context, c CreateContext, parent *model.Ref) (model.PrefixDecision, error) {
	d := model.PrefixDecision{Prefix: c.GlobalPrefix, ResolverID: "global-default", Source: "global-default", PolicyDigest: c.OntologyDigest}
	if err := d.ValidatePolicy(); err != nil {
		return d, failure(model.CodeUnsupported, err.Error())
	}
	if parent != nil {
		return model.PrefixDecision{ResolverID: "parent-counter", Source: "parent-counter", PolicyDigest: c.OntologyDigest, Parent: parent.ID}, nil
	}
	if c.ExpectedResolverID == "global-default" {
		return d, nil
	}
	if w.cfg.prefixResolver != nil {
		detached, err := clone(c)
		if err != nil {
			return d, err
		}
		decision, err := invoke(ctx, 2*time.Second, func(ctx context.Context) (model.PrefixDecision, error) {
			return w.cfg.prefixResolver.ResolvePrefix(ctx, detached)
		})
		if err != nil {
			return d, err
		}
		if decision != (model.PrefixDecision{}) {
			if decision.Source == "global-default" || decision.Source == "parent-counter" || decision.Counter != "" || decision.Parent != "" || decision.ValidatePolicy() != nil {
				return d, failure(model.CodeUnsupported, "invalid trusted prefix decision")
			}
			d = decision
		}
	}
	if expected := c.ExpectedResolverID; expected != "" && expected != d.ResolverID {
		return d, failure(model.CodeUnsupported, "required creation prefix resolver unavailable")
	}
	return d, nil
}

const identityCounterPrefix = "identity/v1/counter/"

func identityCounterKey(prefix string) driver.LockKey {
	return driver.LockKey{Kind: driver.LockDerived, Derived: &driver.DerivedRowKey{Table: driver.DerivedReferenceIndex, Key: identityCounterPrefix + prefix}}
}

func (p *prepared) identityOccupied(ctx context.Context, id string) (bool, error) {
	if _, exists := p.allocations[id]; exists {
		return true, nil
	}
	// Caller-reserved external IDs and compacted/tombstoned record keys
	// remain occupied independently of slug registry membership.
	occupied, err := p.allocatorOccupied(ctx, id)
	if err != nil || occupied {
		return occupied, err
	}
	for _, pending := range p.writes {
		if pending.doc.Slug != nil && *pending.doc.Slug == id {
			return true, nil
		}
	}
	reader, ok := p.snapshot.reader.(driver.NameRegistryReader)
	if !ok {
		return false, driver.ErrUnsupported
	}
	res, err := reader.NameReservation(ctx, id)
	return res.Kind != driver.NameFree, err
}

func (p *prepared) nextNodeID(ctx context.Context, d *model.PrefixDecision, slug json.RawMessage) (string, error) {
	var requestedSlug *string
	if len(slug) > 0 {
		if err := json.Unmarshal(slug, &requestedSlug); err != nil || requestedSlug != nil && !driver.ValidNodeSlug(*requestedSlug) {
			return "", failure("invalid_params", "invalid requested node slug")
		}
	}
	counter, exists := p.identityCounters[d.Prefix]
	if !exists {
		states, err := p.snapshot.observe(ctx, []driver.LockKey{identityCounterKey(d.Prefix)})
		if err != nil {
			return "", err
		}
		state := states[0]
		if state.Present {
			if state.Derived == nil || len(state.Derived.Value) != 8 || binary.BigEndian.Uint64(state.Derived.Value) == 0 {
				return "", failure(model.CodeUnsupported, "invalid node allocator continuation")
			}
			counter = binary.BigEndian.Uint64(state.Derived.Value)
		}
	}
	for counter < math.MaxUint64 {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		counter++
		id := fmt.Sprintf("%s%010x", d.Prefix, counter)
		if requestedSlug != nil && id == *requestedSlug {
			continue
		}
		taken, err := p.identityOccupied(ctx, id)
		if err != nil {
			return "", err
		}
		if taken {
			continue
		}
		if p.identityCounters == nil {
			p.identityCounters = map[string]uint64{}
		}
		p.identityCounters[d.Prefix] = counter
		d.Counter = strconv.FormatUint(counter, 10)
		return id, nil
	}
	return "", failure(model.CodeUnsupported, "node ID counter exhausted")
}

func (p *prepared) recordAllocation(id string, d model.PrefixDecision) error {
	if err := d.ValidateID(id); err != nil {
		return err
	}
	if p.allocations == nil {
		p.allocations = map[string]model.PrefixDecision{}
	}
	p.allocations[id] = d
	return nil
}

func (p *prepared) counterLocks() []driver.LockKey {
	var locks []driver.LockKey
	for prefix := range p.identityCounters {
		locks = append(locks, identityCounterKey(prefix))
	}
	return locks
}

func (p *prepared) publishCounters(ctx context.Context, tx driver.WriteTx) error {
	if len(p.identityCounters) == 0 {
		return nil
	}
	rows := make([]driver.DerivedRow, 0, len(p.identityCounters))
	for _, prefix := range slices.Sorted(maps.Keys(p.identityCounters)) {
		rows = append(rows, driver.DerivedRow{Key: identityCounterPrefix + prefix, Value: binary.BigEndian.AppendUint64(nil, p.identityCounters[prefix])})
	}
	return tx.PutDerived(ctx, driver.DerivedReferenceIndex, nil, rows)
}

func copyPrefixDecisions(dst, src []port.Change) {
	for i, change := range src {
		if change.Op.Create != nil && change.Op.Create.PrefixDecision != nil {
			value := *change.Op.Create.PrefixDecision
			dst[i].Op.Create.PrefixDecision = &value
		}
	}
}

// WithCreationRevision supplies the immutable cutover revision for auditing
// old receipts against their original creation contract. It never selects a
// prefix or re-evaluates current field or membership requirements.
func WithCreationRevision(source func(context.Context, port.SnapshotReader) (model.Revision, error)) Option {
	return func(c *config) { c.creationRevision = source }
}

// WithUnmarkedCreationReplay binds receipt checks to an exclusive lease that
// observed an absent migration marker. Publication still tracks the marker.
func WithUnmarkedCreationReplay() Option {
	return func(c *config) { c.unmarkedReplay = true }
}

func (w *Writer) checkCreationReplay(ctx context.Context, reader driver.Reader, entry *driver.IdempotencyRecord, cs model.ChangeSet, meta model.WriteMeta) error {
	if err := model.ValidateAllocationReceipt(entry.Changeset.Allocations, entry.Commit.Results); err != nil {
		return failure("internal_error", err.Error())
	}
	if w.cfg.creationRevision == nil || memoryMethod(meta.Method) {
		return nil
	}
	epochKnown := w.cfg.unmarkedReplay
	var required bool
	source, _ := ctx.Value(sourceOperationsKey{}).(sourceOperations)
	for index, op := range cs.Ops {
		if op.Create == nil {
			continue
		}
		if index >= len(entry.Commit.Results) {
			return failure("internal_error", "incomplete node creation receipt")
		}
		result := entry.Commit.Results[index]
		if source.kind != nil {
			if kind := source.kind(result.Ref); kind != "" && kind != "bead" {
				continue
			}
		}
		if !epochKnown {
			r := &snapshotReader{reader: reader, reads: &readSet{states: map[string]driver.LockState{}}}
			cutover, err := w.cfg.creationRevision(ctx, r)
			if err != nil {
				return err
			}
			after, err := entry.Changeset.Revision.Compare(cutover)
			if err != nil {
				return err
			}
			required = !cutover.IsZero() && after > 0
			epochKnown = true
		}
		if (result.PrefixDecision != nil) != required {
			return failure("internal_error", "node creation receipt differs from its recorded epoch")
		}
	}
	return nil
}

// Historical imports can retain a child high-water mark beyond every
// surviving dotted ID. Carry it forward without routing through a project.
func (p *prepared) inheritedChildCounter(ctx context.Context, parent string) (uint64, error) {
	if p.inheritedChildCounters == nil {
		reader, ok := p.snapshot.reader.(driver.AllocatorInventoryReader)
		if !ok {
			return 0, driver.ErrUnsupported
		}
		inventory, err := reader.AllocatorInventory(ctx)
		if err != nil {
			return 0, err
		}
		p.inheritedChildCounters = map[string]uint64{}
		for _, profile := range inventory.Projects {
			for id, n := range profile.Children {
				p.inheritedChildCounters[id] = max(p.inheritedChildCounters[id], n)
			}
		}
	}
	return p.inheritedChildCounters[parent], nil
}
