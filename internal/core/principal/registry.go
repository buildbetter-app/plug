package principal

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// RegistryConfig is trusted composition-root state. Store and Lease are
// borrowed; the registry holds no per-request or package-level state.
type RegistryConfig struct {
	Installation string
	Store        driver.Store
	Lease        driver.ActiveLease
	// Now is the host clock; nil uses time.Now.
	Now func() time.Time
	// Gate optionally admits each protected commit through the owner fence.
	Gate CommitGate
}

// Registry is the checkpoint-backed protected principal-binding registry.
// Its mutating methods are trusted offline host operations, not public
// methods.
type Registry struct {
	installation string
	store        driver.Store
	checkpoints  driver.CheckpointStore
	lease        driver.ActiveLease
	now          func() time.Time
	gate         CommitGate
	// admission is a write-through, generation-monotonic copy of protected
	// checkpoints this registry loaded or published. Only the admission
	// resolver reads it; every protected writer rechecks durable state.
	admissionMu sync.RWMutex
	admission   map[string]admissionEntry
	// fence counts forgets per key; a load that started before a forget
	// never installs its result.
	fence map[string]uint64
}

// admissionTTL bounds how long the admission copy serves an entry before
// re-reading it, which bounds staleness from writers outside this registry.
const admissionTTL = time.Second

type admissionEntry struct {
	cp     driver.Checkpoint
	loaded time.Time
}

var _ Lookup = (*Registry)(nil)

// NewRegistry binds a registry to one store, lease and installation.
func NewRegistry(config RegistryConfig) (*Registry, error) {
	if !validName(config.Installation) || config.Store == nil || config.Lease == nil {
		return nil, fmt.Errorf("principal: installation, store and lease are required")
	}
	checkpoints, ok := config.Store.(driver.CheckpointStore)
	if !ok {
		return nil, fmt.Errorf("principal: the store has no checkpoint plane: %w", driver.ErrUnsupported)
	}
	now := config.Now
	if now == nil {
		now = time.Now
	}
	return &Registry{installation: config.Installation, store: config.Store, checkpoints: checkpoints, lease: config.Lease, now: now, gate: config.Gate,
		admission: map[string]admissionEntry{}, fence: map[string]uint64{}}, nil
}

// AdmissionResolver resolves authenticated credentials for the admission
// path, which runs under a fixed short deadline. It serves protected
// checkpoints from this registry's write-through copy and loads misses from
// the store. Writes through this registry publish into the copy only after
// a successful commit, and an uncertain commit evicts the affected keys.
// Protected writers never use it: Begin, Complete, Consume and Recheck read
// durable checkpoints under their own locks and commit guards.
type AdmissionResolver struct{ registry *Registry }

// AdmissionResolver returns the admission-path resolver.
func (r *Registry) AdmissionResolver() AdmissionResolver { return AdmissionResolver{registry: r} }

// Resolve implements the binding-aware provider's resolver.
func (a AdmissionResolver) Resolve(ctx context.Context, verified Verified, now time.Time) (Caller, error) {
	r := a.registry
	if r == nil {
		return Caller{}, fmt.Errorf("principal: admission resolver is not bound")
	}
	records, _, err := Load(ctx, admissionStore{r}, r.installation, verified)
	if err != nil {
		return Caller{}, err
	}
	return Evaluate(r.installation, verified, records, now), nil
}

// admissionStore adapts the write-through copy to driver.CheckpointStore for
// Load; it never saves.
type admissionStore struct{ r *Registry }

func (s admissionStore) LoadCheckpoint(ctx context.Context, key string) (driver.Checkpoint, error) {
	s.r.admissionMu.RLock()
	entry, ok := s.r.admission[key]
	epoch := s.r.fence[key]
	s.r.admissionMu.RUnlock()
	if ok && time.Since(entry.loaded) < admissionTTL {
		return entry.cp, nil
	}
	cp, err := s.r.checkpoints.LoadCheckpoint(ctx, key)
	if err != nil {
		return driver.Checkpoint{}, err
	}
	s.r.rememberLoaded(key, cp, epoch)
	return cp, nil
}

func (s admissionStore) SaveCheckpoint(context.Context, driver.ActiveLease, string, uint64, []byte) (driver.Checkpoint, error) {
	return driver.Checkpoint{}, fmt.Errorf("principal: the admission copy is read-only: %w", driver.ErrUnsupported)
}

// remember installs a checkpoint published by this registry. Generations
// only grow, so an older entry never replaces a newer one.
func (r *Registry) remember(key string, cp driver.Checkpoint) {
	r.admissionMu.Lock()
	defer r.admissionMu.Unlock()
	r.install(key, cp)
}

// rememberLoaded installs a checkpoint read from the store unless a forget
// for key happened after the read began.
func (r *Registry) rememberLoaded(key string, cp driver.Checkpoint, epoch uint64) {
	r.admissionMu.Lock()
	defer r.admissionMu.Unlock()
	if r.fence[key] != epoch {
		return
	}
	r.install(key, cp)
}

func (r *Registry) install(key string, cp driver.Checkpoint) {
	if existing, ok := r.admission[key]; ok && existing.cp.Generation > cp.Generation {
		return
	}
	r.admission[key] = admissionEntry{cp: driver.Checkpoint{Generation: cp.Generation, Payload: append([]byte(nil), cp.Payload...)}, loaded: time.Now()}
}

// forget evicts keys after an uncertain commit and fences out loads that
// began before the eviction.
func (r *Registry) forget(keys []string) {
	r.admissionMu.Lock()
	defer r.admissionMu.Unlock()
	for _, key := range keys {
		delete(r.admission, key)
		r.fence[key]++
	}
}

// Uses reports whether the registry is bound to exactly this store and lease.
func (r *Registry) Uses(store driver.Store, lease driver.ActiveLease) bool {
	return r.store == store && r.lease == lease
}

// Installation returns the installation the registry serves.
func (r *Registry) Installation() string { return r.installation }

// Now samples the registry clock.
func (r *Registry) Now() time.Time { return r.now() }

// Resolve implements Lookup.
func (r *Registry) Resolve(ctx context.Context, verified Verified, now time.Time) (Caller, error) {
	records, _, err := Load(ctx, r.checkpoints, r.installation, verified)
	if err != nil {
		return Caller{}, err
	}
	return Evaluate(r.installation, verified, records, now), nil
}

// LockRequests implements Lookup.
func (r *Registry) LockRequests(caller Caller) ([]driver.LockRequest, error) {
	if caller.Installation != r.installation {
		return nil, fmt.Errorf("principal: caller is from another installation")
	}
	return CallerLockRequests(caller)
}

// Recheck implements Lookup. The caller's share locks must already be held
// by tx. It reloads the four protected facts, requires the same principal and
// generations, and stages commit-time guards on all of them.
func (r *Registry) Recheck(ctx context.Context, tx driver.WriteTx, caller Caller, now time.Time) (Caller, error) {
	guarder, ok := tx.(driver.CheckpointGuardTx)
	if !ok {
		return Caller{}, fmt.Errorf("principal: transaction cannot guard checkpoints: %w", driver.ErrUnsupported)
	}
	verified := Verified{Issuer: caller.Issuer, CredentialID: caller.CredentialID, Subject: caller.Subject, Kind: caller.Kind}
	records, gens, err := Load(ctx, r.checkpoints, r.installation, verified)
	if err != nil {
		return Caller{}, err
	}
	current := Evaluate(r.installation, verified, records, now)
	if !current.Active {
		return current, &InactiveError{Reason: current.Reason}
	}
	if !refEqual(current.Principal, caller.Principal) || !actorEqual(current.Actor, caller.Actor) ||
		current.CredentialGeneration != caller.CredentialGeneration || current.BindingGeneration != caller.BindingGeneration ||
		current.IssuerGeneration != caller.IssuerGeneration || current.NodeGeneration != caller.NodeGeneration ||
		current.SponsorGeneration != caller.SponsorGeneration {
		current.Active = false
		current.Reason = ReasonMismatched
		return current, &InactiveError{Reason: ReasonMismatched}
	}
	for _, key := range CallerKeys(current) {
		if err := guarder.ExpectCheckpoint(ctx, key, gens[key]); err != nil {
			return Caller{}, err
		}
	}
	return current, nil
}

// Load returns the protected records and generations of a verified
// credential for labelled readback and diagnostics.
func (r *Registry) Load(ctx context.Context, verified Verified) (Records, Generations, error) {
	return Load(ctx, r.checkpoints, r.installation, verified)
}

func (r *Registry) write(ctx context.Context, update, guard []string, stage func(current map[string]driver.Checkpoint, now time.Time) (map[string][]byte, error)) error {
	published, err := RunProtectedWrite(ctx, r.store, r.lease, r.now, ProtectedWrite{
		Principal: HostCapability,
		Update:    update,
		Guard:     guard,
		Gate:      r.gate,
		Stage: func(_ context.Context, current map[string]driver.Checkpoint, now time.Time) (map[string][]byte, error) {
			return stage(current, now)
		},
	})
	if err != nil {
		var uncertain driver.ErrIndeterminate
		if errors.As(err, &uncertain) {
			r.forget(update)
		}
		return err
	}
	for key, cp := range published {
		r.remember(key, cp)
	}
	return nil
}

func decodeCurrent[T any](cp driver.Checkpoint, kind string) (*T, error) {
	if cp.Generation == 0 {
		return nil, nil
	}
	var v T
	if err := DecodeAs(cp.Payload, kind, &v); err != nil {
		return nil, err
	}
	return &v, nil
}

// PutIssuer installs or replaces a trusted issuer entry. The generation
// advances on every change.
func (r *Registry) PutIssuer(ctx context.Context, issuer Issuer) (Issuer, error) {
	issuer.Installation = r.installation
	if !validName(issuer.Name) || !validName(issuer.Audience) || !issuer.Status.valid() || len(issuer.Kinds) == 0 {
		return Issuer{}, fmt.Errorf("principal: invalid issuer entry")
	}
	for kind, typ := range issuer.Kinds {
		if !kind.Valid() || !validName(typ) {
			return Issuer{}, fmt.Errorf("principal: invalid issuer kind mapping")
		}
	}
	if key, err := base64.StdEncoding.DecodeString(issuer.PublicKey); err != nil || len(key) != ed25519.PublicKeySize {
		return Issuer{}, fmt.Errorf("principal: issuer verification key must be Ed25519")
	}
	key := IssuerKey(r.installation, issuer.Name)
	var out Issuer
	err := r.write(ctx, []string{key}, nil, func(current map[string]driver.Checkpoint, _ time.Time) (map[string][]byte, error) {
		prior, err := decodeCurrent[Issuer](current[key], IssuerRecordKind)
		if err != nil {
			return nil, err
		}
		issuer.Generation = 1
		if prior != nil {
			issuer.Generation = prior.Generation + 1
		}
		out = issuer
		payload, err := EncodePayload(issuer)
		return map[string][]byte{key: payload}, err
	})
	return out, err
}

// PutNode installs or updates a protected principal node. A node's type is
// immutable once set, and nodes are never deleted.
func (r *Registry) PutNode(ctx context.Context, node Node) (Node, error) {
	node.Installation = r.installation
	if !node.Ref.IsID() || node.Ref.ID == "" || !node.Ref.Branch.IsZero() || !validName(node.Type) || !node.Status.valid() {
		return Node{}, fmt.Errorf("principal: invalid principal node")
	}
	for _, team := range node.MemberOf {
		if !team.IsID() || team.ID == "" {
			return Node{}, fmt.Errorf("principal: invalid membership")
		}
	}
	key := NodeKey(r.installation, node.Ref)
	var out Node
	err := r.write(ctx, []string{key}, nil, func(current map[string]driver.Checkpoint, _ time.Time) (map[string][]byte, error) {
		prior, err := decodeCurrent[Node](current[key], NodeRecordKind)
		if err != nil {
			return nil, err
		}
		node.Generation = 1
		if prior != nil {
			if prior.Type != node.Type {
				return nil, fmt.Errorf("principal: a principal node cannot be retyped")
			}
			node.Generation = prior.Generation + 1
		}
		out = node
		payload, err := EncodePayload(node)
		return map[string][]byte{key: payload}, err
	})
	return out, err
}

// SetNodeStatus changes a principal node's activity.
func (r *Registry) SetNodeStatus(ctx context.Context, node model.Ref, status Status) (Node, error) {
	if !status.valid() {
		return Node{}, fmt.Errorf("principal: invalid status")
	}
	key := NodeKey(r.installation, node)
	var out Node
	err := r.write(ctx, []string{key}, nil, func(current map[string]driver.Checkpoint, _ time.Time) (map[string][]byte, error) {
		existing, err := decodeCurrent[Node](current[key], NodeRecordKind)
		if err != nil {
			return nil, err
		}
		if existing == nil {
			return nil, fmt.Errorf("principal: node is not registered")
		}
		existing.Status = status
		existing.Generation++
		out = *existing
		payload, err := EncodePayload(*existing)
		return map[string][]byte{key: payload}, err
	})
	return out, err
}

// Bind adds principal as an active target of (issuer, subject, kind). A
// second distinct active target makes the binding ambiguous, which supplies
// zero authority until all but one target are retired. A retired target is
// never reactivated.
func (r *Registry) Bind(ctx context.Context, issuer, subject string, kind Kind, principal model.Ref) (Binding, error) {
	return r.updateBinding(ctx, issuer, subject, kind, func(b *Binding) error {
		if !principal.IsID() || principal.ID == "" || !principal.Branch.IsZero() {
			return fmt.Errorf("principal: binding target must be a branch-zero node")
		}
		for i := range b.Targets {
			if refEqual(b.Targets[i].Principal, principal) {
				if b.Targets[i].Status == StatusRetired {
					return fmt.Errorf("principal: a retired binding target cannot be reactivated")
				}
				return fmt.Errorf("principal: target is already bound")
			}
		}
		b.Targets = append(b.Targets, Target{Principal: principal, Status: StatusActive})
		return nil
	})
}

// RetireTarget permanently retires one target of a binding.
func (r *Registry) RetireTarget(ctx context.Context, issuer, subject string, kind Kind, principal model.Ref) (Binding, error) {
	return r.updateBinding(ctx, issuer, subject, kind, func(b *Binding) error {
		for i := range b.Targets {
			if refEqual(b.Targets[i].Principal, principal) {
				b.Targets[i].Status = StatusRetired
				return nil
			}
		}
		return fmt.Errorf("principal: target is not bound")
	})
}

func (r *Registry) updateBinding(ctx context.Context, issuer, subject string, kind Kind, mutate func(*Binding) error) (Binding, error) {
	if !validName(issuer) || !validName(subject) || !kind.Valid() {
		return Binding{}, fmt.Errorf("principal: invalid binding tuple")
	}
	key := BindingKey(r.installation, issuer, subject, kind)
	var out Binding
	err := r.write(ctx, []string{key}, nil, func(current map[string]driver.Checkpoint, _ time.Time) (map[string][]byte, error) {
		prior, err := decodeCurrent[Binding](current[key], BindingRecordKind)
		if err != nil {
			return nil, err
		}
		b := Binding{Installation: r.installation, Issuer: issuer, Subject: subject, Kind: kind}
		if prior != nil {
			b = *prior
		}
		if err := mutate(&b); err != nil {
			return nil, err
		}
		b.Generation++
		out = b
		payload, err := EncodePayload(b)
		return map[string][]byte{key: payload}, err
	})
	return out, err
}

// RecordCredential persists an issuer-signed credential binding. The host
// verifies the issuer signature and kind mapping, and that the binding
// currently resolves to exactly the credential's principal and actor.
func (r *Registry) RecordCredential(ctx context.Context, cred Credential) (Credential, error) {
	cred.Installation = r.installation
	if !validName(cred.Issuer) || !validName(cred.ID) || !validName(cred.Subject) || !cred.Kind.Valid() ||
		!validName(cred.Audience) || cred.Generation == 0 || !cred.ExpiresAt.After(cred.IssuedAt) || cred.Status != StatusActive {
		return Credential{}, fmt.Errorf("principal: invalid credential binding")
	}
	if cred.SponsorPresent != (cred.Sponsor != nil) {
		return Credential{}, fmt.Errorf("principal: sponsor presence mismatch")
	}
	verified := Verified{Issuer: cred.Issuer, CredentialID: cred.ID, Subject: cred.Subject, Kind: cred.Kind, ExpiresAt: cred.ExpiresAt}
	principal := cred.Principal
	keys := RecordKeys(r.installation, verified, &principal)
	issuerKey, credKey, bindingKey, nodeKey := keys[0], keys[1], keys[2], keys[3]
	guards := []string{issuerKey, bindingKey, nodeKey}
	sponsorKey := ""
	if cred.Sponsor != nil {
		if ref, ok := SponsorNodeRef(*cred.Sponsor); ok {
			sponsorKey = NodeKey(r.installation, ref)
			guards = append(guards, sponsorKey)
		}
	}
	var out Credential
	err := r.write(ctx, []string{credKey}, guards, func(current map[string]driver.Checkpoint, now time.Time) (map[string][]byte, error) {
		if current[credKey].Generation != 0 {
			return nil, fmt.Errorf("principal: credential identity is already bound")
		}
		issuer, err := decodeCurrent[Issuer](current[issuerKey], IssuerRecordKind)
		if err != nil {
			return nil, err
		}
		binding, err := decodeCurrent[Binding](current[bindingKey], BindingRecordKind)
		if err != nil {
			return nil, err
		}
		node, err := decodeCurrent[Node](current[nodeKey], NodeRecordKind)
		if err != nil {
			return nil, err
		}
		var sponsor *Node
		if sponsorKey != "" {
			if sponsor, err = decodeCurrent[Node](current[sponsorKey], NodeRecordKind); err != nil {
				return nil, err
			}
		}
		caller := Evaluate(r.installation, verified, Records{Issuer: issuer, Credential: &cred, Binding: binding, Node: node, SponsorNode: sponsor}, now)
		if !caller.Active {
			return nil, fmt.Errorf("principal: credential does not resolve to an active principal (%s)", caller.Reason)
		}
		out = cred
		payload, err := EncodePayload(cred)
		return map[string][]byte{credKey: payload}, err
	})
	return out, err
}

// RevokeCredential permanently retires a credential binding.
func (r *Registry) RevokeCredential(ctx context.Context, issuer, credentialID string) (Credential, error) {
	key := CredentialKey(r.installation, issuer, credentialID)
	var out Credential
	err := r.write(ctx, []string{key}, nil, func(current map[string]driver.Checkpoint, _ time.Time) (map[string][]byte, error) {
		cred, err := decodeCurrent[Credential](current[key], CredentialRecordKind)
		if err != nil {
			return nil, err
		}
		if cred == nil {
			return nil, fmt.Errorf("principal: credential is not bound")
		}
		cred.Status = StatusRetired
		out = *cred
		payload, err := EncodePayload(*cred)
		return map[string][]byte{key: payload}, err
	})
	return out, err
}
