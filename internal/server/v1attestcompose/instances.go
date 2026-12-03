package v1attestcompose

import (
	"context"
	"errors"
	"fmt"
	"reflect"

	"github.com/buildbetter-app/plugs/internal/core/gateattest"
	"github.com/buildbetter-app/plugs/internal/core/gatestate"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// Instances serves the attest Instances port from the ordinary leaf's
// sealed gate state in the checkpoint plane. The sealed instance of a gate
// and the subject-to-gate index are written once, in the guarded subject's
// creation commit, and never change.
//
// Only Instance and ForSubject read, through the store, and only before a
// write transaction. Recheck and RecheckSubject run inside the transaction
// and read nothing: each stages one commit-time guard (ExpectCheckpoint) at
// the generation the planning read saw, so a changed key makes the commit
// publish nothing with driver.ErrCheckpointConflict.
type Instances struct {
	reader *gatestate.Reader
}

var _ gateattest.Instances = (*Instances)(nil)

// NewInstances reads sealed gate state from store, which must offer the
// checkpoint plane.
func NewInstances(store driver.Store) (*Instances, error) {
	if nilDependency(store) {
		return nil, errors.New("v1attestcompose: the instances adapter needs a store")
	}
	reader, err := gatestate.NewReader(store)
	if err != nil {
		return nil, fmt.Errorf("v1attestcompose: %w", err)
	}
	return &Instances{reader: reader}, nil
}

// LockRequests returns the share read-fact lock on gate's sealed instance.
func (s *Instances) LockRequests(gate model.Ref) ([]driver.LockRequest, error) {
	return shareFactLock(gatestate.InstanceKey(gate))
}

// Instance reads gate's sealed instance before any write transaction, with
// its checkpoint generation. An absent instance is (zero, 0, false, nil).
func (s *Instances) Instance(ctx context.Context, gate model.Ref) (gatestate.Instance, uint64, bool, error) {
	if s == nil || s.reader == nil {
		return gatestate.Instance{}, 0, false, errors.New("v1attestcompose: the instances adapter is not constructed")
	}
	instance, observed, found, err := s.reader.Instance(ctx, gate)
	if err != nil || !found {
		return gatestate.Instance{}, 0, false, err
	}
	return instance, observed.Generation, true, nil
}

// Recheck stages, inside tx and without a read, the guard that gate's
// sealed instance is still at generation.
func (s *Instances) Recheck(ctx context.Context, tx driver.WriteTx, gate model.Ref, generation uint64) error {
	key, err := gatestate.InstanceKey(gate)
	if err != nil {
		return err
	}
	return recheckGeneration(ctx, tx, key, generation)
}

// ForSubject resolves, before any write transaction, the sealed gate and
// epoch of one subject action through the subject index, with the index's
// checkpoint generation. No index, or no gate for action, is not found.
func (s *Instances) ForSubject(ctx context.Context, subject model.Ref, action string) (gateattest.SubjectGate, bool, error) {
	if s == nil || s.reader == nil {
		return gateattest.SubjectGate{}, false, errors.New("v1attestcompose: the instances adapter is not constructed")
	}
	index, observed, found, err := s.reader.Subject(ctx, subject)
	if err != nil || !found {
		return gateattest.SubjectGate{}, false, err
	}
	binding, ok := index.Binding(action)
	if !ok {
		return gateattest.SubjectGate{}, false, nil
	}
	return gateattest.SubjectGate{Gate: binding.Gate, Epoch: binding.Epoch, Generation: observed.Generation}, true, nil
}

// SubjectLockRequests returns the share read-fact lock on subject's index.
func (s *Instances) SubjectLockRequests(subject model.Ref) ([]driver.LockRequest, error) {
	return shareFactLock(gatestate.SubjectKey(subject))
}

// RecheckSubject stages, inside tx and without a read, the guard that
// subject's index is still at generation.
func (s *Instances) RecheckSubject(ctx context.Context, tx driver.WriteTx, subject model.Ref, generation uint64) error {
	key, err := gatestate.SubjectKey(subject)
	if err != nil {
		return err
	}
	return recheckGeneration(ctx, tx, key, generation)
}

// shareFactLock is the one share read-fact lock a dependent reader holds on
// a sealed key, as gatestate.FactLock builds it.
func shareFactLock(key string, err error) ([]driver.LockRequest, error) {
	if err != nil {
		return nil, err
	}
	lock, err := gatestate.FactLock(key, driver.LockShare)
	if err != nil {
		return nil, err
	}
	return []driver.LockRequest{lock}, nil
}

// recheckGeneration fences one planned observation with gatestate.Recheck,
// which only calls the transaction's ExpectCheckpoint. The callers always
// pass the generation of a present key, so zero is refused.
func recheckGeneration(ctx context.Context, tx driver.WriteTx, key string, generation uint64) error {
	if generation == 0 {
		return fmt.Errorf("v1attestcompose: a recheck needs the generation of a present sealed key, not zero (%s)", key)
	}
	return gatestate.Recheck(ctx, tx, gatestate.Observation{Key: key, Generation: generation})
}

// nilDependency reports whether a required dependency is missing, including
// a typed nil pointer, map, slice, channel or function behind an interface.
func nilDependency(value any) bool {
	if value == nil {
		return true
	}
	v := reflect.ValueOf(value)
	switch v.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return v.IsNil()
	}
	return false
}
