package gatestate

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// KeyPrefix is the host-owned checkpoint key namespace for sealed gate state.
// The attestation track derives its observation, decision and consumption
// keys under the same prefix.
const KeyPrefix = "gate/"

// InstanceKey is the checkpoint key of the sealed instance of one gate.
func InstanceKey(gate model.Ref) (string, error) {
	if err := branchZeroID(gate); err != nil {
		return "", fmt.Errorf("gate: %w", err)
	}
	return KeyPrefix + "instance/" + Frame(gate.ID, gate.Branch.String()), nil
}

// SubjectKey is the checkpoint key of the subject-to-gate index.
func SubjectKey(subject model.Ref) (string, error) {
	if err := branchZeroID(subject); err != nil {
		return "", fmt.Errorf("subject: %w", err)
	}
	return KeyPrefix + "subject/" + Frame(subject.ID, subject.Branch.String()), nil
}

// ProtectedNamespace reports whether key belongs to the host-owned gate
// namespace. No ordinary writer stages such a key.
func ProtectedNamespace(key string) bool {
	return strings.HasPrefix(key, KeyPrefix) && len(key) > len(KeyPrefix)
}

// Frame hashes length-framed components into a fixed-width key segment, so
// distinct tuples never share a key.
func Frame(parts ...string) string {
	h := sha256.New()
	for _, part := range parts {
		fmt.Fprintf(h, "%d:%s;", len(part), part)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func branchZeroID(ref model.Ref) error {
	if err := ref.Validate(); err != nil {
		return err
	}
	if !ref.IsID() || ref.ID == "" || !ref.Branch.IsZero() {
		return errors.New("must be a branch-zero ID")
	}
	return nil
}

// FactLock returns the read-fact lock request that serializes access to one
// gate checkpoint key. Writers that replace a key take LockUpdate; writers
// that only depend on it take LockShare and fence it with Recheck.
func FactLock(key string, mode driver.LockMode) (driver.LockRequest, error) {
	if !ProtectedNamespace(key) {
		return driver.LockRequest{}, fmt.Errorf("gatestate: key outside the gate namespace")
	}
	fact, err := driver.NewReadFact(key)
	if err != nil {
		return driver.LockRequest{}, err
	}
	return driver.LockRequest{Key: driver.LockKey{Kind: driver.LockReadFact, Fact: fact}, Mode: mode}, nil
}

// MergeLocks joins lock sets into one sorted, duplicate-free set in driver
// order. A key requested in both share and update mode is acquired for update.
func MergeLocks(sets ...[]driver.LockRequest) ([]driver.LockRequest, error) {
	byKey := map[string]driver.LockRequest{}
	for _, set := range sets {
		for _, request := range set {
			encoded, err := driver.EncodeLockKey(request.Key)
			if err != nil {
				return nil, err
			}
			if existing, ok := byKey[encoded]; ok && (existing.Mode == driver.LockUpdate || request.Mode == driver.LockShare) {
				continue
			}
			byKey[encoded] = request
		}
	}
	keys := make([]string, 0, len(byKey))
	for key := range byKey {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	out := make([]driver.LockRequest, 0, len(keys))
	for _, key := range keys {
		out = append(out, byKey[key])
	}
	if err := driver.ValidateLockSet(out); err != nil {
		return nil, err
	}
	return out, nil
}

// Binding is one sealed gate of a guarded subject.
type Binding struct {
	Action string    `json:"action"`
	Gate   model.Ref `json:"gate"`
	Epoch  uint64    `json:"epoch"`
}

// SubjectIndex lists every sealed gate of one guarded subject, sorted by
// action. It is written once, with the instances, in the creation commit.
type SubjectIndex struct {
	Subject  model.Ref `json:"subject"`
	Bindings []Binding `json:"bindings"`
}

func (x SubjectIndex) Validate() error {
	if err := branchZeroID(x.Subject); err != nil {
		return fmt.Errorf("subject: %w", err)
	}
	if len(x.Bindings) == 0 {
		return errors.New("subject index has no gate")
	}
	for i, binding := range x.Bindings {
		if binding.Action == "" || binding.Epoch == 0 || branchZeroID(binding.Gate) != nil {
			return errors.New("invalid subject gate binding")
		}
		if i > 0 && x.Bindings[i-1].Action >= binding.Action {
			return errors.New("subject gate bindings must be sorted by unique action")
		}
	}
	return nil
}

// Binding returns the sealed gate for one action.
func (x SubjectIndex) Binding(action string) (Binding, bool) {
	for _, binding := range x.Bindings {
		if binding.Action == action {
			return binding, true
		}
	}
	return Binding{}, false
}

type instancePayload struct {
	Kind     RecordKind `json:"kind"`
	Instance Instance   `json:"instance"`
}

type subjectPayload struct {
	Kind  RecordKind   `json:"kind"`
	Index SubjectIndex `json:"index"`
}

// EncodeInstance is the checkpoint payload of a sealed instance.
func EncodeInstance(i Instance) ([]byte, error) {
	if err := i.Validate(); err != nil {
		return nil, err
	}
	return json.Marshal(instancePayload{Kind: InstanceRecord, Instance: i})
}

// DecodeInstance strictly decodes a checkpoint payload of InstanceRecord kind.
func DecodeInstance(payload []byte) (Instance, error) {
	var value instancePayload
	if err := strictJSON(payload, &value); err != nil {
		return Instance{}, err
	}
	if value.Kind != InstanceRecord {
		return Instance{}, fmt.Errorf("gatestate: payload is not a gate instance")
	}
	if err := value.Instance.Validate(); err != nil {
		return Instance{}, err
	}
	return value.Instance, nil
}

// EncodeSubjectIndex is the checkpoint payload of a subject index.
func EncodeSubjectIndex(x SubjectIndex) ([]byte, error) {
	if err := x.Validate(); err != nil {
		return nil, err
	}
	return json.Marshal(subjectPayload{Kind: SubjectIndexRecord, Index: x})
}

// DecodeSubjectIndex strictly decodes a checkpoint payload of
// SubjectIndexRecord kind.
func DecodeSubjectIndex(payload []byte) (SubjectIndex, error) {
	var value subjectPayload
	if err := strictJSON(payload, &value); err != nil {
		return SubjectIndex{}, err
	}
	if value.Kind != SubjectIndexRecord {
		return SubjectIndex{}, fmt.Errorf("gatestate: payload is not a subject index")
	}
	if err := value.Index.Validate(); err != nil {
		return SubjectIndex{}, err
	}
	return value.Index, nil
}

// strictJSON decodes one closed payload. Numbers in open members (the sealed
// WorkloadInputs) stay json.Number, so a decoded instance re-encodes the exact
// sealed text and its workload commitment can be recomputed.
func strictJSON(payload []byte, out any) error {
	dec := json.NewDecoder(bytes.NewReader(payload))
	dec.DisallowUnknownFields()
	dec.UseNumber()
	if err := dec.Decode(out); err != nil {
		return err
	}
	if dec.More() {
		return errors.New("gatestate: trailing JSON")
	}
	return nil
}

// Observation is one checkpoint generation a reader saw. Generation zero is
// an observed absence. A writer that depends on it holds the key's read-fact
// lock and fences it with Recheck inside its transaction.
type Observation struct {
	Key        string `json:"key"`
	Generation uint64 `json:"generation"`
}

// Reader loads sealed gate state from the checkpoint plane. Checkpoints are
// unversioned: a load returns the latest committed generation, never a value
// pinned to an older graph snapshot. The instance is immutable once written,
// so callers resolve the subject or gate node in their graph snapshot first
// and then read its sealed instance.
type Reader struct {
	checkpoints driver.CheckpointStore
}

// NewReader requires the driver checkpoint capability.
func NewReader(store any) (*Reader, error) {
	checkpoints, ok := store.(driver.CheckpointStore)
	if !ok || checkpoints == nil {
		return nil, fmt.Errorf("gatestate: sealed gate state needs checkpoints: %w", driver.ErrUnsupported)
	}
	return &Reader{checkpoints: checkpoints}, nil
}

// Instance loads the sealed instance of one gate.
func (r *Reader) Instance(ctx context.Context, gate model.Ref) (Instance, Observation, bool, error) {
	key, err := InstanceKey(gate)
	if err != nil {
		return Instance{}, Observation{}, false, err
	}
	cp, err := r.checkpoints.LoadCheckpoint(ctx, key)
	if err != nil {
		return Instance{}, Observation{}, false, err
	}
	observed := Observation{Key: key, Generation: cp.Generation}
	if cp.Generation == 0 {
		return Instance{}, observed, false, nil
	}
	instance, err := DecodeInstance(cp.Payload)
	if err != nil {
		return Instance{}, observed, false, err
	}
	if instance.Gate.ID != gate.ID {
		return Instance{}, observed, false, errors.New("gatestate: instance key holds another gate")
	}
	return instance, observed, true, nil
}

// Subject loads the subject-to-gate index of one guarded subject.
func (r *Reader) Subject(ctx context.Context, subject model.Ref) (SubjectIndex, Observation, bool, error) {
	key, err := SubjectKey(subject)
	if err != nil {
		return SubjectIndex{}, Observation{}, false, err
	}
	cp, err := r.checkpoints.LoadCheckpoint(ctx, key)
	if err != nil {
		return SubjectIndex{}, Observation{}, false, err
	}
	observed := Observation{Key: key, Generation: cp.Generation}
	if cp.Generation == 0 {
		return SubjectIndex{}, observed, false, nil
	}
	index, err := DecodeSubjectIndex(cp.Payload)
	if err != nil {
		return SubjectIndex{}, observed, false, err
	}
	if index.Subject.ID != subject.ID {
		return SubjectIndex{}, observed, false, errors.New("gatestate: subject key holds another subject")
	}
	return index, observed, true, nil
}

// InstanceForSubject resolves the sealed instance of one subject action
// through the subject index. It returns both observations so a writer can
// fence them.
func (r *Reader) InstanceForSubject(ctx context.Context, subject model.Ref, action string) (Instance, []Observation, bool, error) {
	index, indexObserved, found, err := r.Subject(ctx, subject)
	if err != nil || !found {
		return Instance{}, []Observation{indexObserved}, false, err
	}
	binding, ok := index.Binding(action)
	if !ok {
		return Instance{}, []Observation{indexObserved}, false, nil
	}
	instance, instanceObserved, found, err := r.Instance(ctx, binding.Gate)
	observations := []Observation{indexObserved, instanceObserved}
	if err != nil {
		return Instance{}, observations, false, err
	}
	if !found {
		return Instance{}, observations, false, errors.New("gatestate: subject index names a missing instance")
	}
	if instance.Subject.ID != subject.ID || instance.Action != action || instance.Epoch != binding.Epoch {
		return Instance{}, observations, false, errors.New("gatestate: subject index and instance disagree")
	}
	return instance, observations, true, nil
}

// Recheck fences every observation inside a write transaction. Commit
// publishes nothing if a generation changed (driver.ErrCheckpointConflict).
// The caller must already hold each key's read-fact lock.
func Recheck(ctx context.Context, tx driver.WriteTx, observations ...Observation) error {
	guard, ok := tx.(driver.CheckpointGuardTx)
	if !ok {
		return fmt.Errorf("gatestate: transaction lacks checkpoint guards: %w", driver.ErrUnsupported)
	}
	for _, observed := range observations {
		if !ProtectedNamespace(observed.Key) {
			return fmt.Errorf("gatestate: observation outside the gate namespace")
		}
		if err := guard.ExpectCheckpoint(ctx, observed.Key, observed.Generation); err != nil {
			return err
		}
	}
	return nil
}

// CreationLockRequests returns the update read-fact locks the creating
// writer joins to its single lock set for one guarded subject and its gates.
func CreationLockRequests(subject model.Ref, gates []model.Ref) ([]driver.LockRequest, error) {
	key, err := SubjectKey(subject)
	if err != nil {
		return nil, err
	}
	lock, err := FactLock(key, driver.LockUpdate)
	if err != nil {
		return nil, err
	}
	locks := []driver.LockRequest{lock}
	for _, gate := range gates {
		key, err := InstanceKey(gate)
		if err != nil {
			return nil, err
		}
		lock, err := FactLock(key, driver.LockUpdate)
		if err != nil {
			return nil, err
		}
		locks = append(locks, lock)
	}
	return MergeLocks(locks)
}

// StageCreation stages the sealed instances of one newly created guarded
// subject and its subject index inside the creating write transaction. The
// caller holds the CreationLockRequests locks and has taken Head. Every key
// must still be absent: each is staged by a generation-zero StageCheckpoint,
// whose expectation the driver enforces atomically with the graph commit, so
// a concurrent or repeated creation publishes nothing (Commit fails with
// driver.ErrCheckpointConflict, which the Writer retries as stale).
//
// StageCreation never reads the store. checkpoints only proves the checkpoint
// capability: inside the write transaction a store read (LoadCheckpoint) asks
// the connection pool for another connection while the writer holds the
// store-wide write lock, so under pool pressure every writer would stall
// until the write budget expired.
func StageCreation(ctx context.Context, tx driver.WriteTx, checkpoints driver.CheckpointStore, instances []Instance) error {
	stager, ok := tx.(driver.CheckpointWriteTx)
	if !ok || checkpoints == nil {
		return fmt.Errorf("gatestate: transaction lacks checkpoint staging: %w", driver.ErrUnsupported)
	}
	if len(instances) == 0 {
		return errors.New("gatestate: no sealed instance to stage")
	}
	subject := instances[0].Subject
	index := SubjectIndex{Subject: subject}
	payloads := map[string][]byte{}
	for _, instance := range instances {
		if instance.Subject.ID != subject.ID || instance.Epoch != 1 {
			return errors.New("gatestate: creation stages epoch 1 instances of one subject")
		}
		key, err := InstanceKey(instance.Gate)
		if err != nil {
			return err
		}
		if _, duplicate := payloads[key]; duplicate {
			return errors.New("gatestate: duplicate sealed gate")
		}
		payload, err := EncodeInstance(instance)
		if err != nil {
			return err
		}
		payloads[key] = payload
		index.Bindings = append(index.Bindings, Binding{Action: instance.Action, Gate: instance.Gate, Epoch: instance.Epoch})
	}
	sort.Slice(index.Bindings, func(i, j int) bool { return index.Bindings[i].Action < index.Bindings[j].Action })
	subjectKey, err := SubjectKey(subject)
	if err != nil {
		return err
	}
	payload, err := EncodeSubjectIndex(index)
	if err != nil {
		return err
	}
	payloads[subjectKey] = payload
	keys := make([]string, 0, len(payloads))
	for key := range payloads {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		if err := stager.StageCheckpoint(ctx, key, 0, payloads[key]); err != nil {
			return err
		}
	}
	return nil
}
