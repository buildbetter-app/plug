package gateattest

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// KeyPrefix is the host-owned checkpoint namespace of sealed gate state. The
// ordinary track keeps the sealed instance and subject index under it; this
// track owns the tally, observation, exclusive-group, decision and
// consumption families below. No ordinary node writer stages these keys.
const KeyPrefix = "gate/"

// Key families of the attestation track.
const (
	tallyFamily       = KeyPrefix + "tally/"
	observationFamily = KeyPrefix + "observation/"
	groupFamily       = KeyPrefix + "group/"
	decisionFamily    = KeyPrefix + "decision/"
	consumptionFamily = KeyPrefix + "consumption/"
)

// ArmSelf is the only V1 attribution arm: the attesting principal itself.
const ArmSelf = "self"

// Record limits. MaxTallyEntries caps the observations of one gate epoch;
// MaxRecordBytes caps one encoded checkpoint payload. A tally that would
// exceed either is refused by the writer (precondition_failed, tally_full).
const (
	MaxTallyEntries = 1024
	MaxRecordBytes  = 1 << 20
	// MaxEvidence bounds the evidence references of one observation.
	MaxEvidence           = 16
	maxEvidenceKindBytes  = 64
	maxOpaqueBytes        = 512
	maxPrincipalChainSize = 8
)

// RecordKind names the payload kind of one gate checkpoint record.
type RecordKind string

const (
	ObservationRecord RecordKind = "gate.observation"
	TallyRecord       RecordKind = "gate.tally"
	GroupRecord       RecordKind = "gate.group"
	DecisionRecord    RecordKind = "gate.decision"
	ConsumptionRecord RecordKind = "gate.consumption"
)

var (
	// ErrInvalidKey refuses key input that cannot name a gate record.
	ErrInvalidKey = errors.New("gateattest: invalid gate key input")
	// ErrInvalidRecord refuses a record that fails validation or a payload
	// that is not the canonical encoding of a valid record of its kind.
	ErrInvalidRecord = errors.New("gateattest: invalid gate record")
	// ErrRecordTooLarge refuses a payload over MaxRecordBytes.
	ErrRecordTooLarge = errors.New("gateattest: gate record exceeds the size limit")
)

// Frame hashes length-framed components into a fixed-width key segment: the
// lowercase hex SHA-256 over "<len>:<part>;" for every part, so distinct
// tuples never share a key. It is the same function as the ordinary track's
// gatestate.Frame, so both tracks derive keys alike.
func Frame(parts ...string) string {
	h := sha256.New()
	for _, part := range parts {
		fmt.Fprintf(h, "%d:%s;", len(part), part)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// TallyKey names the tally of one gate epoch. Its read fact is the epoch
// lock every submission of the epoch takes for update.
func TallyKey(gate model.Ref, epoch uint64) (string, error) {
	if err := keyGateEpoch(gate, epoch); err != nil {
		return "", err
	}
	return tallyFamily + Frame(gate.ID, gate.Branch.String(), formatEpoch(epoch)), nil
}

// ObservationKey names the one observation an actor may record for a
// statement in a gate epoch under the self attribution arm. actorKey is the
// ActorKey spelling "kind:id".
func ObservationKey(gate model.Ref, epoch uint64, actorKey, statement string) (string, error) {
	if err := keyGateEpoch(gate, epoch); err != nil {
		return "", err
	}
	if !validActorKey(actorKey) {
		return "", fmt.Errorf("%w: actor key %q is not kind:id", ErrInvalidKey, actorKey)
	}
	if !validKey(statement) {
		return "", fmt.Errorf("%w: statement %q is not a valid key", ErrInvalidKey, statement)
	}
	return observationFamily + Frame(gate.ID, gate.Branch.String(), formatEpoch(epoch), actorKey, statement, ArmSelf), nil
}

// GroupKey names an actor's claim on one exclusive statement group in a gate
// epoch; it holds the statement the actor attested in that group.
func GroupKey(gate model.Ref, epoch uint64, actorKey, group string) (string, error) {
	if err := keyGateEpoch(gate, epoch); err != nil {
		return "", err
	}
	if !validActorKey(actorKey) {
		return "", fmt.Errorf("%w: actor key %q is not kind:id", ErrInvalidKey, actorKey)
	}
	if !validKey(group) {
		return "", fmt.Errorf("%w: group %q is not a valid key", ErrInvalidKey, group)
	}
	return groupFamily + Frame(gate.ID, gate.Branch.String(), formatEpoch(epoch), actorKey, group), nil
}

// DecisionKey names the single sealed decision of one gate epoch.
func DecisionKey(gate model.Ref, epoch uint64) (string, error) {
	if err := keyGateEpoch(gate, epoch); err != nil {
		return "", err
	}
	return decisionFamily + Frame(gate.ID, gate.Branch.String(), formatEpoch(epoch)), nil
}

// ConsumptionKey names the single consumption of a gate epoch's decision by
// one obligated subject action.
func ConsumptionKey(subject model.Ref, action string, gate model.Ref, epoch uint64) (string, error) {
	if err := branchZeroNode(subject); err != nil {
		return "", fmt.Errorf("%w: subject %v", ErrInvalidKey, err)
	}
	if !validKey(action) {
		return "", fmt.Errorf("%w: action %q is not a valid key", ErrInvalidKey, action)
	}
	if err := keyGateEpoch(gate, epoch); err != nil {
		return "", err
	}
	return consumptionFamily + Frame(subject.ID, subject.Branch.String(), action, gate.ID, gate.Branch.String(), formatEpoch(epoch)), nil
}

// KindOfKey classifies a key of one of this track's families.
func KindOfKey(key string) (RecordKind, bool) {
	for family, kind := range map[string]RecordKind{
		tallyFamily: TallyRecord, observationFamily: ObservationRecord, groupFamily: GroupRecord,
		decisionFamily: DecisionRecord, consumptionFamily: ConsumptionRecord,
	} {
		if rest, ok := strings.CutPrefix(key, family); ok && isDigest(rest) {
			return kind, true
		}
	}
	return "", false
}

// ProtectedKey reports whether key is a canonical checkpoint key in the
// host-owned gate namespace.
func ProtectedKey(key string) bool {
	return strings.HasPrefix(key, KeyPrefix) && len(key) > len(KeyPrefix) && driver.ValidateCheckpointKey(key) == nil &&
		utf8.ValidString(key) && !strings.ContainsFunc(key, unicode.IsControl)
}

func keyGateEpoch(gate model.Ref, epoch uint64) error {
	if err := branchZeroNode(gate); err != nil {
		return fmt.Errorf("%w: gate %v", ErrInvalidKey, err)
	}
	if epoch == 0 {
		return fmt.Errorf("%w: epoch must be positive", ErrInvalidKey)
	}
	return nil
}

func formatEpoch(epoch uint64) string { return strconv.FormatUint(epoch, 10) }

// branchZeroNode requires a valid branch-zero ID ref with a bounded opaque ID.
func branchZeroNode(ref model.Ref) error {
	if err := ref.Validate(); err != nil {
		return err
	}
	if !ref.IsID() || !ref.Branch.IsZero() || !validText(ref.ID) {
		return errors.New("must be a branch-zero node ID")
	}
	return nil
}

// FactLock returns the read-fact lock request that serializes one gate key.
// The read fact is the key itself. A writer that replaces the key takes
// driver.LockUpdate; one that only depends on it takes driver.LockShare and
// guards it at commit. Skip-locked acquisition is refused: every gate key a
// writer names must be held.
func FactLock(key string, mode driver.LockMode) (driver.LockRequest, error) {
	if !ProtectedKey(key) {
		return driver.LockRequest{}, fmt.Errorf("%w: lock key %q is outside the gate namespace", ErrInvalidKey, key)
	}
	if mode != driver.LockShare && mode != driver.LockUpdate {
		return driver.LockRequest{}, fmt.Errorf("%w: lock mode %q is not share or update", ErrInvalidKey, mode)
	}
	fact, err := driver.NewReadFact(key)
	if err != nil {
		return driver.LockRequest{}, fmt.Errorf("%w: %v", ErrInvalidKey, err)
	}
	return driver.LockRequest{Key: driver.LockKey{Kind: driver.LockReadFact, Fact: fact}, Mode: mode}, nil
}

// FactKey returns the gate key a read-fact lock request names.
func FactKey(request driver.LockRequest) (string, bool) {
	if request.Key.Kind != driver.LockReadFact || !ProtectedKey(string(request.Key.Fact)) {
		return "", false
	}
	return string(request.Key.Fact), true
}

// MergeLocks joins lock sets into the one sorted, duplicate-free set a
// driver acquires: driver order (record < read fact < sentinel < derived,
// then the encoded key bytewise), and the strongest requested mode per key,
// so a key requested for share and for update is acquired for update.
// Skip-locked requests are refused because an omitted key would let a
// writer proceed without it. The result passes driver.ValidateLockSet.
func MergeLocks(sets ...[]driver.LockRequest) ([]driver.LockRequest, error) {
	byKey := map[string]driver.LockRequest{}
	for _, set := range sets {
		for _, request := range set {
			if request.Mode != driver.LockShare && request.Mode != driver.LockUpdate {
				return nil, fmt.Errorf("%w: lock mode %q is not share or update", ErrInvalidKey, request.Mode)
			}
			encoded, err := driver.EncodeLockKey(request.Key)
			if err != nil {
				return nil, fmt.Errorf("%w: %v", ErrInvalidKey, err)
			}
			if existing, ok := byKey[encoded]; ok && existing.Mode == driver.LockUpdate {
				continue
			}
			byKey[encoded] = request
		}
	}
	out := make([]driver.LockRequest, 0, len(byKey))
	for _, encoded := range sortedKeys(byKey) {
		out = append(out, byKey[encoded])
	}
	if err := driver.ValidateLockSet(out); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidKey, err)
	}
	return out, nil
}

// LockKeysOf returns the keys of an acquired lock set in order, the exact
// declaration a commit header carries.
func LockKeysOf(set []driver.LockRequest) []driver.LockKey {
	out := make([]driver.LockKey, len(set))
	for i, request := range set {
		out[i] = request.Key
	}
	return out
}

// Evidence is one evidence reference of an observation: a statement-declared
// kind and the lowercase hex SHA-256 of the evidence bytes, never the bytes.
type Evidence struct {
	Kind   string `json:"kind"`
	Digest string `json:"digest"`
}

// Validate checks one evidence reference.
func (e Evidence) Validate() error {
	if !validKey(e.Kind) || len(e.Kind) > maxEvidenceKindBytes {
		return fmt.Errorf("evidence kind %q is not a valid key of at most %d bytes", e.Kind, maxEvidenceKindBytes)
	}
	if !isDigest(e.Digest) {
		return fmt.Errorf("evidence digest is not 64 lowercase hex characters")
	}
	return nil
}

func validateEvidence(evidence []Evidence) error {
	if len(evidence) > MaxEvidence {
		return fmt.Errorf("%d evidence references; the limit is %d", len(evidence), MaxEvidence)
	}
	for i, e := range evidence {
		if err := e.Validate(); err != nil {
			return err
		}
		if i > 0 && evidence[i-1].Kind >= e.Kind {
			return errors.New("evidence references must be sorted by unique kind")
		}
	}
	return nil
}

// ReceiptRef names the receipt scope of the call that wrote a record: the
// method, the store's receipt principal key and the idempotency key.
type ReceiptRef struct {
	Method         string `json:"method"`
	PrincipalKey   string `json:"principalKey"`
	IdempotencyKey string `json:"idempotencyKey"`
}

// Validate checks a receipt reference.
func (r ReceiptRef) Validate() error {
	if !validText(r.Method) {
		return fmt.Errorf("receipt method %q is not valid", r.Method)
	}
	if !validActorKey(r.PrincipalKey) {
		return fmt.Errorf("receipt principal key %q is not kind:id", r.PrincipalKey)
	}
	if !validOpaque(r.IdempotencyKey, maxOpaqueBytes) {
		return errors.New("receipt idempotency key is empty, too long or not plain text")
	}
	return nil
}

// Observation is one immutable submitted statement, published at checkpoint
// generation zero under its ObservationKey. Leaves and Adverse are the
// eligibility recorded at submission; it is never recomputed. Presence is
// the consumed presence receipt when a counted leaf required it. No bearer
// material is ever stored.
type Observation struct {
	Gate               model.Ref        `json:"gate"`
	Epoch              uint64           `json:"epoch"`
	Statement          string           `json:"statement"`
	Arm                string           `json:"arm"`
	ActorKey           string           `json:"actorKey"`
	Identity           Identity         `json:"identity"`
	Leaves             []Counted        `json:"leaves"`
	Adverse            bool             `json:"adverse"`
	Policy             string           `json:"policy"`
	PolicyDigest       string           `json:"policyDigest"`
	WorkloadCommitment string           `json:"workloadCommitment"`
	RequestHash        string           `json:"requestHash"`
	Evidence           []Evidence       `json:"evidence"`
	Presence           *PresenceReceipt `json:"presence,omitempty"`
	SubmittedAt        time.Time        `json:"submittedAt"`
	Receipt            ReceiptRef       `json:"receipt"`
}

// Key derives the observation's checkpoint key.
func (o Observation) Key() (string, error) {
	return ObservationKey(o.Gate, o.Epoch, o.ActorKey, o.Statement)
}

// Validate checks every rule of an observation record.
func (o Observation) Validate() error {
	if _, err := o.Key(); err != nil {
		return recordErr(ObservationRecord, "%v", err)
	}
	if o.Arm != ArmSelf {
		return recordErr(ObservationRecord, "arm %q is not %q", o.Arm, ArmSelf)
	}
	if err := o.Identity.Validate(); err != nil {
		return recordErr(ObservationRecord, "identity: %v", err)
	}
	if key, _ := ActorKey(o.Identity.Actor); key != o.ActorKey {
		return recordErr(ObservationRecord, "actor key %q does not name the identity's actor", o.ActorKey)
	}
	if err := validateCounted(o.Leaves); err != nil {
		return recordErr(ObservationRecord, "%v", err)
	}
	if err := validateBinding(o.Policy, o.PolicyDigest, o.WorkloadCommitment); err != nil {
		return recordErr(ObservationRecord, "%v", err)
	}
	if !isDigest(o.RequestHash) {
		return recordErr(ObservationRecord, "request hash is not 64 lowercase hex characters")
	}
	if err := validateEvidence(o.Evidence); err != nil {
		return recordErr(ObservationRecord, "%v", err)
	}
	if o.Presence != nil {
		if err := o.Presence.Validate(); err != nil {
			return recordErr(ObservationRecord, "presence: %v", err)
		}
	}
	if o.SubmittedAt.IsZero() {
		return recordErr(ObservationRecord, "submittedAt is required")
	}
	if err := o.Receipt.Validate(); err != nil {
		return recordErr(ObservationRecord, "%v", err)
	}
	if o.Receipt.PrincipalKey != o.ActorKey {
		return recordErr(ObservationRecord, "receipt principal key %q is not the attesting actor", o.Receipt.PrincipalKey)
	}
	return nil
}

func (o Observation) normalized() Observation {
	o.Gate = normalizeRef(o.Gate)
	o.Identity = o.Identity.normalized()
	o.Leaves = nonNil(o.Leaves)
	o.Evidence = nonNil(o.Evidence)
	if o.Presence != nil {
		p := o.Presence.normalized()
		o.Presence = &p
	}
	o.SubmittedAt = o.SubmittedAt.UTC()
	return o
}

// EncodeObservation returns the canonical checkpoint payload of o.
func EncodeObservation(o Observation) ([]byte, error) {
	n := o.normalized()
	if err := n.Validate(); err != nil {
		return nil, err
	}
	return encodeRecord(ObservationRecord, n)
}

// DecodeObservation strictly decodes a canonical observation payload.
func DecodeObservation(payload []byte) (Observation, error) {
	return decodeCanonical(payload, ObservationRecord, EncodeObservation, Observation.normalized)
}

// TallyEntry is one admitted observation as the epoch tally indexes it: the
// observation key, statement, actor, identity (for liveness rechecks of
// earlier contributors) and the eligibility recorded at submission.
type TallyEntry struct {
	Key       string    `json:"key"`
	Statement string    `json:"statement"`
	ActorKey  string    `json:"actorKey"`
	Identity  Identity  `json:"identity"`
	Leaves    []Counted `json:"leaves"`
	Adverse   bool      `json:"adverse"`
}

// EntryOf indexes an observation in its epoch tally.
func EntryOf(o Observation) (TallyEntry, error) {
	key, err := o.Key()
	if err != nil {
		return TallyEntry{}, err
	}
	return TallyEntry{Key: key, Statement: o.Statement, ActorKey: o.ActorKey, Identity: o.Identity,
		Leaves: slices.Clone(o.Leaves), Adverse: o.Adverse}, nil
}

// Tallied is the entry as the evaluator sees it at one evaluation.
func (e TallyEntry) Tallied(live bool) Tallied {
	return Tallied{Key: e.Key, Statement: e.Statement, Leaves: slices.Clone(e.Leaves), Live: live}
}

func (e TallyEntry) validate(gate model.Ref, epoch uint64) error {
	key, err := ObservationKey(gate, epoch, e.ActorKey, e.Statement)
	if err != nil {
		return err
	}
	if e.Key != key {
		return fmt.Errorf("entry key %q is not the observation key of (%s, %s)", e.Key, e.ActorKey, e.Statement)
	}
	if err := e.Identity.Validate(); err != nil {
		return fmt.Errorf("entry %q identity: %v", e.Key, err)
	}
	if actorKey, _ := ActorKey(e.Identity.Actor); actorKey != e.ActorKey {
		return fmt.Errorf("entry %q actor key does not name its identity's actor", e.Key)
	}
	return validateCounted(e.Leaves)
}

func (e TallyEntry) normalized() TallyEntry {
	e.Identity = e.Identity.normalized()
	e.Leaves = nonNil(e.Leaves)
	return e
}

func validateEntries(gate model.Ref, epoch uint64, entries []TallyEntry) error {
	if len(entries) > MaxTallyEntries {
		return fmt.Errorf("%d entries; the limit is %d", len(entries), MaxTallyEntries)
	}
	seen := make(map[string]bool, len(entries))
	for _, e := range entries {
		if err := e.validate(gate, epoch); err != nil {
			return err
		}
		if seen[e.Key] {
			return fmt.Errorf("entry %q repeats", e.Key)
		}
		seen[e.Key] = true
	}
	return nil
}

// Tally is the index of one gate epoch's observations, compare-and-set once
// per admitted observation. Its read fact is the epoch lock. Settled is set
// with DecisionKey in the commit that seals the epoch's decision.
type Tally struct {
	Gate               model.Ref    `json:"gate"`
	Epoch              uint64       `json:"epoch"`
	Policy             string       `json:"policy"`
	PolicyDigest       string       `json:"policyDigest"`
	WorkloadCommitment string       `json:"workloadCommitment"`
	Entries            []TallyEntry `json:"entries"`
	Settled            bool         `json:"settled"`
	DecisionKey        string       `json:"decisionKey,omitempty"`
}

// Key derives the tally's checkpoint key.
func (t Tally) Key() (string, error) { return TallyKey(t.Gate, t.Epoch) }

// Full reports whether the tally holds MaxTallyEntries entries.
func (t Tally) Full() bool { return len(t.Entries) >= MaxTallyEntries }

// Validate checks every rule of a tally record.
func (t Tally) Validate() error {
	if _, err := t.Key(); err != nil {
		return recordErr(TallyRecord, "%v", err)
	}
	if err := validateBinding(t.Policy, t.PolicyDigest, t.WorkloadCommitment); err != nil {
		return recordErr(TallyRecord, "%v", err)
	}
	if err := validateEntries(t.Gate, t.Epoch, t.Entries); err != nil {
		return recordErr(TallyRecord, "%v", err)
	}
	if !t.Settled {
		if t.DecisionKey != "" {
			return recordErr(TallyRecord, "an unsettled tally names no decision")
		}
		return nil
	}
	decision, _ := DecisionKey(t.Gate, t.Epoch)
	if t.DecisionKey != decision {
		return recordErr(TallyRecord, "a settled tally names its epoch's decision key")
	}
	if len(t.Entries) == 0 {
		return recordErr(TallyRecord, "a settled tally has at least one entry")
	}
	return nil
}

func (t Tally) normalized() Tally {
	t.Gate = normalizeRef(t.Gate)
	entries := make([]TallyEntry, len(t.Entries))
	for i, e := range t.Entries {
		entries[i] = e.normalized()
	}
	t.Entries = entries
	return t
}

// EncodeTally returns the canonical checkpoint payload of t.
func EncodeTally(t Tally) ([]byte, error) {
	n := t.normalized()
	if err := n.Validate(); err != nil {
		return nil, err
	}
	return encodeRecord(TallyRecord, n)
}

// DecodeTally strictly decodes a canonical tally payload.
func DecodeTally(payload []byte) (Tally, error) {
	return decodeCanonical(payload, TallyRecord, EncodeTally, Tally.normalized)
}

// Group is an actor's immutable claim on one exclusive statement group in a
// gate epoch, naming the statement it attested and that observation.
type Group struct {
	Gate           model.Ref `json:"gate"`
	Epoch          uint64    `json:"epoch"`
	ActorKey       string    `json:"actorKey"`
	Group          string    `json:"group"`
	Statement      string    `json:"statement"`
	ObservationKey string    `json:"observationKey"`
}

// Key derives the group claim's checkpoint key.
func (g Group) Key() (string, error) { return GroupKey(g.Gate, g.Epoch, g.ActorKey, g.Group) }

// Validate checks every rule of a group record.
func (g Group) Validate() error {
	if _, err := g.Key(); err != nil {
		return recordErr(GroupRecord, "%v", err)
	}
	observation, err := ObservationKey(g.Gate, g.Epoch, g.ActorKey, g.Statement)
	if err != nil {
		return recordErr(GroupRecord, "%v", err)
	}
	if g.ObservationKey != observation {
		return recordErr(GroupRecord, "observation key is not the actor's observation of the statement")
	}
	return nil
}

func (g Group) normalized() Group {
	g.Gate = normalizeRef(g.Gate)
	return g
}

// EncodeGroup returns the canonical checkpoint payload of g.
func EncodeGroup(g Group) ([]byte, error) {
	n := g.normalized()
	if err := n.Validate(); err != nil {
		return nil, err
	}
	return encodeRecord(GroupRecord, n)
}

// DecodeGroup strictly decodes a canonical group payload.
func DecodeGroup(payload []byte) (Group, error) {
	return decodeCanonical(payload, GroupRecord, EncodeGroup, Group.normalized)
}

// DecisionObservation is one tally entry as the sealed decision counted it.
// Live records whether its positive contribution was live at settlement;
// adverse contributions count whether or not they are live.
type DecisionObservation struct {
	TallyEntry
	Live bool `json:"live"`
}

// DecisionExclusion records one policy exclusion and the duty keys it
// compared at settlement, sorted.
type DecisionExclusion struct {
	Duty string       `json:"duty"`
	Key  ExclusionKey `json:"key"`
	Keys []string     `json:"keys"`
}

// Decision is the immutable sealed outcome of one gate epoch, published at
// generation zero in the same commit that moves the gate node. Action is the
// guarded subject action the decision authorizes or refuses; GateAction is
// the gate workflow action that moved the node from FromStatus to ToStatus
// at Revision. Observations and Leaves are the evaluation inputs and counts.
type Decision struct {
	Gate               model.Ref             `json:"gate"`
	Subject            model.Ref             `json:"subject"`
	Action             string                `json:"action"`
	Policy             string                `json:"policy"`
	PolicyDigest       string                `json:"policyDigest"`
	WorkloadCommitment string                `json:"workloadCommitment"`
	Epoch              uint64                `json:"epoch"`
	Outcome            Outcome               `json:"outcome"`
	GateAction         string                `json:"gateAction"`
	FromStatus         string                `json:"fromStatus"`
	ToStatus           string                `json:"toStatus"`
	Revision           model.Revision        `json:"revision"`
	DecidedAt          time.Time             `json:"decidedAt"`
	Observations       []DecisionObservation `json:"observations"`
	Leaves             []LeafResult          `json:"leaves"`
	Exclusions         []DecisionExclusion   `json:"exclusions"`
	Receipt            ReceiptRef            `json:"receipt"`
}

// Key derives the decision's checkpoint key.
func (d Decision) Key() (string, error) { return DecisionKey(d.Gate, d.Epoch) }

// Validate checks every rule of a decision record.
func (d Decision) Validate() error {
	if _, err := d.Key(); err != nil {
		return recordErr(DecisionRecord, "%v", err)
	}
	if err := branchZeroNode(d.Subject); err != nil {
		return recordErr(DecisionRecord, "subject %v", err)
	}
	for name, value := range map[string]string{"action": d.Action, "gateAction": d.GateAction, "fromStatus": d.FromStatus, "toStatus": d.ToStatus} {
		if !validKey(value) {
			return recordErr(DecisionRecord, "%s %q is not a valid key", name, value)
		}
	}
	if err := validateBinding(d.Policy, d.PolicyDigest, d.WorkloadCommitment); err != nil {
		return recordErr(DecisionRecord, "%v", err)
	}
	if d.Outcome != OutcomeSuccess && d.Outcome != OutcomeFailure {
		return recordErr(DecisionRecord, "outcome %q is not success or failure", d.Outcome)
	}
	if d.Revision.Validate() != nil || d.Revision.IsZero() {
		return recordErr(DecisionRecord, "revision must be a positive committed revision")
	}
	if d.DecidedAt.IsZero() {
		return recordErr(DecisionRecord, "decidedAt is required")
	}
	if len(d.Observations) == 0 {
		return recordErr(DecisionRecord, "a decision counts at least one observation")
	}
	entries := make([]TallyEntry, len(d.Observations))
	for i, o := range d.Observations {
		entries[i] = o.TallyEntry
	}
	if err := validateEntries(d.Gate, d.Epoch, entries); err != nil {
		return recordErr(DecisionRecord, "%v", err)
	}
	if err := validateLeafResults(d.Leaves); err != nil {
		return recordErr(DecisionRecord, "%v", err)
	}
	if err := validateExclusions(d.Exclusions); err != nil {
		return recordErr(DecisionRecord, "%v", err)
	}
	if err := d.Receipt.Validate(); err != nil {
		return recordErr(DecisionRecord, "%v", err)
	}
	return nil
}

func validateLeafResults(leaves []LeafResult) error {
	if len(leaves) == 0 || len(leaves) > MaxLeaves {
		return fmt.Errorf("a decision records between 1 and %d leaves", MaxLeaves)
	}
	seen := map[string]bool{}
	for _, l := range leaves {
		if !validKey(l.ID) || seen[l.ID] {
			return fmt.Errorf("leaf id %q is invalid or repeats", l.ID)
		}
		seen[l.ID] = true
		if l.Min < 1 || l.Min > MaxLeafMin {
			return fmt.Errorf("leaf %q min %d is outside 1..%d", l.ID, l.Min, MaxLeafMin)
		}
		if err := sortedActorKeys(l.Keys); err != nil {
			return fmt.Errorf("leaf %q keys: %v", l.ID, err)
		}
		if l.Count != len(l.Keys) || l.Satisfied != (l.Count >= l.Min) {
			return fmt.Errorf("leaf %q count or satisfaction disagrees with its keys", l.ID)
		}
	}
	return nil
}

func validateExclusions(exclusions []DecisionExclusion) error {
	seen := map[string]bool{}
	for _, x := range exclusions {
		if !validKey(x.Duty) || !x.Key.Valid() {
			return fmt.Errorf("exclusion {%q, %q} is invalid", x.Duty, x.Key)
		}
		pair := x.Duty + "\x00" + string(x.Key)
		if seen[pair] {
			return fmt.Errorf("exclusion {%q, %q} repeats", x.Duty, x.Key)
		}
		seen[pair] = true
		if err := sortedActorKeys(x.Keys); err != nil {
			return fmt.Errorf("exclusion {%q, %q} keys: %v", x.Duty, x.Key, err)
		}
	}
	return nil
}

func (d Decision) normalized() Decision {
	d.Gate = normalizeRef(d.Gate)
	d.Subject = normalizeRef(d.Subject)
	d.DecidedAt = d.DecidedAt.UTC()
	observations := make([]DecisionObservation, len(d.Observations))
	for i, o := range d.Observations {
		observations[i] = DecisionObservation{TallyEntry: o.TallyEntry.normalized(), Live: o.Live}
	}
	d.Observations = observations
	leaves := make([]LeafResult, len(d.Leaves))
	for i, l := range d.Leaves {
		l.Keys = nonNil(l.Keys)
		leaves[i] = l
	}
	d.Leaves = leaves
	exclusions := make([]DecisionExclusion, len(d.Exclusions))
	for i, x := range d.Exclusions {
		x.Keys = nonNil(x.Keys)
		exclusions[i] = x
	}
	d.Exclusions = exclusions
	return d
}

// EncodeDecision returns the canonical checkpoint payload of d.
func EncodeDecision(d Decision) ([]byte, error) {
	n := d.normalized()
	if err := n.Validate(); err != nil {
		return nil, err
	}
	return encodeRecord(DecisionRecord, n)
}

// DecodeDecision strictly decodes a canonical decision payload.
func DecodeDecision(payload []byte) (Decision, error) {
	return decodeCanonical(payload, DecisionRecord, EncodeDecision, Decision.normalized)
}

// Consumption is the immutable single use of a gate epoch's successful
// decision by one obligated subject action, published at generation zero.
// Actor is the action's actor without caveats.
type Consumption struct {
	Subject            model.Ref          `json:"subject"`
	Action             string             `json:"action"`
	Gate               model.Ref          `json:"gate"`
	Epoch              uint64             `json:"epoch"`
	DecisionKey        string             `json:"decisionKey"`
	WorkloadCommitment string             `json:"workloadCommitment"`
	ConsumedAt         time.Time          `json:"consumedAt"`
	Method             string             `json:"method"`
	Actor              model.PrincipalRef `json:"actor"`
}

// Key derives the consumption's checkpoint key.
func (c Consumption) Key() (string, error) {
	return ConsumptionKey(c.Subject, c.Action, c.Gate, c.Epoch)
}

// Validate checks every rule of a consumption record.
func (c Consumption) Validate() error {
	if _, err := c.Key(); err != nil {
		return recordErr(ConsumptionRecord, "%v", err)
	}
	decision, _ := DecisionKey(c.Gate, c.Epoch)
	if c.DecisionKey != decision {
		return recordErr(ConsumptionRecord, "decision key is not the gate epoch's decision")
	}
	if !validText(c.WorkloadCommitment) {
		return recordErr(ConsumptionRecord, "workload commitment is required")
	}
	if c.ConsumedAt.IsZero() {
		return recordErr(ConsumptionRecord, "consumedAt is required")
	}
	if !validText(c.Method) {
		return recordErr(ConsumptionRecord, "method %q is not valid", c.Method)
	}
	if err := validatePersistedPrincipal(c.Actor); err != nil {
		return recordErr(ConsumptionRecord, "actor: %v", err)
	}
	return nil
}

func (c Consumption) normalized() Consumption {
	c.Subject = normalizeRef(c.Subject)
	c.Gate = normalizeRef(c.Gate)
	c.ConsumedAt = c.ConsumedAt.UTC()
	return c
}

// EncodeConsumption returns the canonical checkpoint payload of c.
func EncodeConsumption(c Consumption) ([]byte, error) {
	n := c.normalized()
	if err := n.Validate(); err != nil {
		return nil, err
	}
	return encodeRecord(ConsumptionRecord, n)
}

// DecodeConsumption strictly decodes a canonical consumption payload.
func DecodeConsumption(payload []byte) (Consumption, error) {
	return decodeCanonical(payload, ConsumptionRecord, EncodeConsumption, Consumption.normalized)
}

// KindOf returns the record kind of a payload envelope without decoding
// its body.
func KindOf(payload []byte) (RecordKind, error) {
	var env envelope
	if len(payload) == 0 || len(payload) > MaxRecordBytes {
		return "", fmt.Errorf("%w: payload is empty or over %d bytes", ErrInvalidRecord, MaxRecordBytes)
	}
	if err := strictJSON(payload, &env); err != nil {
		return "", fmt.Errorf("%w: envelope: %v", ErrInvalidRecord, err)
	}
	switch env.Kind {
	case ObservationRecord, TallyRecord, GroupRecord, DecisionRecord, ConsumptionRecord:
		return env.Kind, nil
	}
	return "", fmt.Errorf("%w: unknown record kind %q", ErrInvalidRecord, env.Kind)
}

// PersistedPrincipal returns p without caveats at every level of its sponsor
// chain, the form records store. Caveats are authorization context, not
// identity. It refuses an invalid principal or a chain deeper than eight.
func PersistedPrincipal(p model.PrincipalRef) (model.PrincipalRef, error) {
	if err := p.Validate(); err != nil {
		return model.PrincipalRef{}, err
	}
	var chain []model.PrincipalRef
	for current := &p; current != nil; current = current.Sponsor {
		if len(chain) == maxPrincipalChainSize {
			return model.PrincipalRef{}, fmt.Errorf("principal sponsor chain is deeper than %d", maxPrincipalChainSize)
		}
		chain = append(chain, model.PrincipalRef{Kind: current.Kind, ID: current.ID})
	}
	out := chain[len(chain)-1]
	for i := len(chain) - 2; i >= 0; i-- {
		sponsor := out
		out = chain[i]
		out.Sponsor = &sponsor
	}
	return out, nil
}

func validatePersistedPrincipal(p model.PrincipalRef) error {
	if err := p.Validate(); err != nil {
		return err
	}
	depth := 0
	for current := &p; current != nil; current = current.Sponsor {
		depth++
		if depth > maxPrincipalChainSize {
			return fmt.Errorf("sponsor chain is deeper than %d", maxPrincipalChainSize)
		}
		if len(current.Caveats) != 0 {
			return errors.New("a persisted principal carries no caveats")
		}
		if _, ok := ActorKey(*current); !ok {
			return fmt.Errorf("principal %s:%q has no actor key", current.Kind, current.ID)
		}
	}
	return nil
}

func validateCounted(leaves []Counted) error {
	if len(leaves) == 0 || len(leaves) > MaxLeaves {
		return fmt.Errorf("an admitted observation counts between 1 and %d leaves", MaxLeaves)
	}
	seen := map[string]bool{}
	for _, c := range leaves {
		if !validKey(c.Leaf) || seen[c.Leaf] {
			return fmt.Errorf("counted leaf %q is invalid or repeats", c.Leaf)
		}
		seen[c.Leaf] = true
		if !validActorKey(c.CountKey) {
			return fmt.Errorf("counted key %q is not kind:id", c.CountKey)
		}
	}
	return nil
}

func validateBinding(policy, digest, workload string) error {
	if !validKey(policy) {
		return fmt.Errorf("policy %q is not a valid key", policy)
	}
	if !isDigest(digest) {
		return errors.New("policy digest is not 64 lowercase hex characters")
	}
	if !validText(workload) {
		return errors.New("workload commitment is required")
	}
	return nil
}

func sortedActorKeys(keys []string) error {
	for i, key := range keys {
		if !validActorKey(key) {
			return fmt.Errorf("%q is not kind:id", key)
		}
		if i > 0 && keys[i-1] >= key {
			return errors.New("keys must be sorted and unique")
		}
	}
	return nil
}

// envelope is the checkpoint payload of every gate record.
type envelope struct {
	Kind RecordKind      `json:"kind"`
	Body json.RawMessage `json:"body"`
}

func recordErr(kind RecordKind, format string, args ...any) error {
	return fmt.Errorf("%w: %s: %s", ErrInvalidRecord, kind, fmt.Sprintf(format, args...))
}

// encodeRecord wraps a normalized, validated body in its envelope. It
// refuses an oversize payload and any bearer-shaped text, so no credential
// can be persisted by mistake.
func encodeRecord(kind RecordKind, body any) ([]byte, error) {
	raw, err := json.Marshal(body)
	if err != nil {
		return nil, recordErr(kind, "%v", err)
	}
	payload, err := json.Marshal(envelope{Kind: kind, Body: raw})
	if err != nil {
		return nil, recordErr(kind, "%v", err)
	}
	if len(payload) > MaxRecordBytes {
		return nil, fmt.Errorf("%w: %s is %d bytes; the limit is %d", ErrRecordTooLarge, kind, len(payload), MaxRecordBytes)
	}
	if bearerShaped(payload) {
		return nil, recordErr(kind, "a member carries bearer-shaped material")
	}
	return payload, nil
}

// decodeRecord strictly decodes the envelope and the body of kind: closed
// objects at every level, one document to EOF, at most MaxRecordBytes.
func decodeRecord(payload []byte, kind RecordKind, body any) error {
	if len(payload) == 0 {
		return recordErr(kind, "payload is empty")
	}
	if len(payload) > MaxRecordBytes {
		return fmt.Errorf("%w: %s payload is %d bytes; the limit is %d", ErrRecordTooLarge, kind, len(payload), MaxRecordBytes)
	}
	if !utf8.Valid(payload) {
		return recordErr(kind, "payload is not valid UTF-8")
	}
	var env envelope
	if err := strictJSON(payload, &env); err != nil {
		return recordErr(kind, "envelope: %v", err)
	}
	if env.Kind != kind {
		return recordErr(kind, "payload kind is %q", env.Kind)
	}
	if len(env.Body) == 0 {
		return recordErr(kind, "payload has no body")
	}
	if err := strictJSON(env.Body, body); err != nil {
		return recordErr(kind, "body: %v", err)
	}
	return nil
}

// decodeCanonical strictly decodes a payload of kind, re-encodes the record
// and requires the exact input bytes, so a payload with duplicate,
// case-variant or reordered members, other spacing, number spellings, ref
// forms or time offsets is refused. It returns the normalized record.
func decodeCanonical[T any](payload []byte, kind RecordKind, encode func(T) ([]byte, error), normalize func(T) T) (T, error) {
	var value, zero T
	if err := decodeRecord(payload, kind, &value); err != nil {
		return zero, err
	}
	canonical, err := encode(value)
	if err != nil {
		return zero, err
	}
	if !bytes.Equal(canonical, payload) {
		return zero, recordErr(kind, "payload is not the canonical encoding of its record")
	}
	return normalize(value), nil
}

func strictJSON(data []byte, out any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(out); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return errors.New("trailing data after the JSON document")
	}
	return nil
}

// bearerShaped reports API-key tokens or bearer credentials in an encoded
// payload. Records hold identifiers and digests only.
func bearerShaped(payload []byte) bool {
	lower := bytes.ToLower(payload)
	return bytes.Contains(lower, []byte("plg_k_")) || bytes.Contains(lower, []byte("bearer "))
}

func normalizeRef(r model.Ref) model.Ref {
	if r.IsID() && r.Branch.IsZero() {
		return model.RefByID(r.ID, model.Natural64(0))
	}
	return r
}

func nonNil[T any](values []T) []T {
	if values == nil {
		return []T{}
	}
	return values
}

// isDigest reports a lowercase hex SHA-256.
func isDigest(s string) bool {
	if len(s) != sha256.Size*2 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !(s[i] >= '0' && s[i] <= '9' || s[i] >= 'a' && s[i] <= 'f') {
			return false
		}
	}
	return true
}

// validActorKey reports the ActorKey spelling "kind:id" of a valid
// principal kind and an ID ActorKey accepts.
func validActorKey(s string) bool {
	kind, id, ok := strings.Cut(s, ":")
	if !ok {
		return false
	}
	key, valid := ActorKey(model.PrincipalRef{Kind: kind, ID: id})
	return valid && key == s
}

// validOpaque is nonempty bounded UTF-8 text without control characters or
// surrounding space.
func validOpaque(s string, max int) bool {
	return s != "" && len(s) <= max && utf8.ValidString(s) && strings.TrimSpace(s) == s &&
		!strings.ContainsFunc(s, unicode.IsControl)
}
