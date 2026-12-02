package gateattest

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// Golden keys were computed outside Go with Python's hashlib over the same
// length framing ("<bytes>:<part>;" per part), so they pin the derivation
// independently of this package. frameInstanceReview1 is the suffix the
// ordinary track's gatestate.InstanceKey derives for review-1.
const (
	frameEmpty           = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	frameInstanceReview1 = "ffc62ba3b7c1c25579f285d72cb553d8f27902b7d5227c5c12856040d673b76a"
	frameUTF8            = "1f5de7029d061d4674f88fd0060db59f77a96209b35f4921b4c47716b8897094"
	frameABC             = "edff684daf2c727c92e3aed18740d3b1711579f5ff4022bd43fa2f464c007b53"
	frameABC2            = "22820a03ed72f5350ea9d789a4f9ccc0cbc8de62184482344db0576f1b14a106"
	goldenTally          = "gate/tally/a66841b8eba93d7047096180e1ef1d6a0d188c76dd9be12b0548b4422de92ea2"
	goldenTallyEpoch2    = "gate/tally/910ced0fe5f58ea543594c1c55c3fec6b50b8cbda39df5352e9d1afc20ef798d"
	goldenDecision       = "gate/decision/a66841b8eba93d7047096180e1ef1d6a0d188c76dd9be12b0548b4422de92ea2"
	goldenObservation    = "gate/observation/16250009f2f32d8befa98e8c47fd5f5da7fc43a914008d9446974ac9f9baeb2e"
	goldenObservationBot = "gate/observation/773d852a8608831179f7bfb4e0016084048c122df7ca51d752b4dce9a614673e"
	goldenGroup          = "gate/group/a690b58d382dc8524548329f3f6eb60b133f7c72b395a3d2f8e60042d8040534"
	goldenConsumption    = "gate/consumption/8c792bc69665450ec52220855169fe1ec2cdfe36e832108026e7cd7720cd5db0"
)

func nodeRef(id string) model.Ref { return model.RefByID(id, model.Natural64(0)) }

func at0() time.Time { return time.Date(2026, 12, 2, 21, 0, 0, 0, time.UTC) }

// keyMust returns a helper that unwraps a key derivation or fails t.
func keyMust(t *testing.T) func(string, error) string {
	return func(key string, err error) string {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
}

func TestRecordsKeyGolden(t *testing.T) {
	gate := nodeRef("review-1")
	for name, tc := range map[string]struct {
		got  func() (string, error)
		want string
	}{
		"tally":             {func() (string, error) { return TallyKey(gate, 1) }, goldenTally},
		"tally epoch 2":     {func() (string, error) { return TallyKey(gate, 2) }, goldenTallyEpoch2},
		"decision":          {func() (string, error) { return DecisionKey(gate, 1) }, goldenDecision},
		"observation":       {func() (string, error) { return ObservationKey(gate, 1, "user:reviewer", "approve") }, goldenObservation},
		"observation agent": {func() (string, error) { return ObservationKey(nodeRef("review-s"), 1, "agent:author-bot", "approve") }, goldenObservationBot},
		"group":             {func() (string, error) { return GroupKey(gate, 1, "service:ci", "ci_result") }, goldenGroup},
		"consumption":       {func() (string, error) { return ConsumptionKey(nodeRef("release-1"), "deploy", gate, 1) }, goldenConsumption},
		// A ref without an explicit branch names the same node.
		"tally branchless": {func() (string, error) { return TallyKey(model.RefByID("review-1", ""), 1) }, goldenTally},
		"consumption branchless": {func() (string, error) {
			return ConsumptionKey(model.RefByID("release-1", ""), "deploy", model.RefByID("review-1", ""), 1)
		}, goldenConsumption},
	} {
		if got := keyMust(t)(tc.got()); got != tc.want {
			t.Errorf("%s = %s, want %s", name, got, tc.want)
		}
	}
	for name, tc := range map[string]struct {
		parts []string
		want  string
	}{
		"empty tuple":         {nil, frameEmpty},
		"ordinary instance":   {[]string{"review-1", "0"}, frameInstanceReview1},
		"byte length framing": {[]string{"é"}, frameUTF8},
		"ab|c":                {[]string{"ab", "c"}, frameABC},
		"a|bc":                {[]string{"a", "bc"}, frameABC2},
	} {
		if got := Frame(tc.parts...); got != tc.want {
			t.Errorf("Frame(%s) = %s, want %s", name, got, tc.want)
		}
	}
}

func TestRecordsKeyProperties(t *testing.T) {
	gate := nodeRef("review-1")
	mustKey := keyMust(t)
	keys := map[string]RecordKind{
		mustKey(TallyKey(gate, 1)):                                                  TallyRecord,
		mustKey(DecisionKey(gate, 1)):                                               DecisionRecord,
		mustKey(ObservationKey(gate, 1, "user:reviewer", "approve")):                ObservationRecord,
		mustKey(ObservationKey(gate, 1, "user:reviewer", "ci_pass")):                ObservationRecord,
		mustKey(ObservationKey(gate, 1, "user:reviewer2", "approve")):               ObservationRecord,
		mustKey(ObservationKey(gate, 2, "user:reviewer", "approve")):                ObservationRecord,
		mustKey(ObservationKey(nodeRef("review-2"), 1, "user:reviewer", "approve")): ObservationRecord,
		mustKey(GroupKey(gate, 1, "service:ci", "ci_result")):                       GroupRecord,
		mustKey(GroupKey(gate, 1, "service:ci2", "ci_result")):                      GroupRecord,
		mustKey(ConsumptionKey(nodeRef("release-1"), "deploy", gate, 1)):            ConsumptionRecord,
		mustKey(ConsumptionKey(nodeRef("release-1"), "rollback", gate, 1)):          ConsumptionRecord,
	}
	if len(keys) != 11 {
		t.Fatalf("distinct tuples share a key: %d distinct keys of 11", len(keys))
	}
	for key, kind := range keys {
		if !ProtectedKey(key) || !strings.HasPrefix(key, KeyPrefix) || driver.ValidateCheckpointKey(key) != nil {
			t.Errorf("%s is not a protected checkpoint key", key)
		}
		if got, ok := KindOfKey(key); !ok || got != kind {
			t.Errorf("KindOfKey(%s) = %s, %v; want %s", key, got, ok, kind)
		}
		if _, err := driver.NewReadFact(key); err != nil {
			t.Errorf("%s is not a read fact: %v", key, err)
		}
	}
	for _, key := range []string{"gate/", "gate/instance/" + frameInstanceReview1, "gate/tally/xyz", "gate/tally/" + strings.ToUpper(frameEmpty), "principal/node/" + frameEmpty, ""} {
		if kind, ok := KindOfKey(key); ok {
			t.Errorf("KindOfKey(%q) = %s, want none", key, kind)
		}
	}
	if !ProtectedKey("gate/instance/"+frameInstanceReview1) || ProtectedKey("gate/") || ProtectedKey("presence/challenge/x") || ProtectedKey(" gate/x") || ProtectedKey("gate/x\x00") {
		t.Error("ProtectedKey misclassifies the gate namespace")
	}
}

func TestRecordsKeyRefusals(t *testing.T) {
	gate := nodeRef("review-1")
	for name, derive := range map[string]func() (string, error){
		"key ref gate":           func() (string, error) { return TallyKey(model.RefByKey("review-1"), 1) },
		"branch 1":               func() (string, error) { return TallyKey(model.RefByID("review-1", "1"), 1) },
		"empty id":               func() (string, error) { return DecisionKey(model.RefByID("", ""), 1) },
		"control id":             func() (string, error) { return DecisionKey(nodeRef("review\n1"), 1) },
		"zero epoch":             func() (string, error) { return TallyKey(gate, 0) },
		"bare actor id":          func() (string, error) { return ObservationKey(gate, 1, "reviewer", "approve") },
		"unknown actor kind":     func() (string, error) { return ObservationKey(gate, 1, "robot:r", "approve") },
		"empty actor id":         func() (string, error) { return ObservationKey(gate, 1, "user:", "approve") },
		"invalid statement":      func() (string, error) { return ObservationKey(gate, 1, "user:reviewer", "app rove") },
		"empty statement":        func() (string, error) { return ObservationKey(gate, 1, "user:reviewer", "") },
		"invalid group":          func() (string, error) { return GroupKey(gate, 1, "service:ci", "ci.result") },
		"group zero epoch":       func() (string, error) { return GroupKey(gate, 0, "service:ci", "ci_result") },
		"key ref subject":        func() (string, error) { return ConsumptionKey(model.RefByKey("release-1"), "deploy", gate, 1) },
		"invalid action":         func() (string, error) { return ConsumptionKey(nodeRef("release-1"), "de ploy", gate, 1) },
		"consumption zero epoch": func() (string, error) { return ConsumptionKey(nodeRef("release-1"), "deploy", gate, 0) },
	} {
		if key, err := derive(); !errors.Is(err, ErrInvalidKey) || key != "" {
			t.Errorf("%s: %q, %v; want ErrInvalidKey", name, key, err)
		}
	}
}

func TestRecordsFactLock(t *testing.T) {
	key := goldenTally
	for _, mode := range []driver.LockMode{driver.LockShare, driver.LockUpdate} {
		lock, err := FactLock(key, mode)
		if err != nil {
			t.Fatal(err)
		}
		want := driver.LockRequest{Key: driver.LockKey{Kind: driver.LockReadFact, Fact: driver.ReadFact(key)}, Mode: mode}
		if !reflect.DeepEqual(lock, want) {
			t.Errorf("FactLock(%s) = %+v", mode, lock)
		}
		if got, ok := FactKey(lock); !ok || got != key {
			t.Errorf("FactKey = %q, %v", got, ok)
		}
	}
	for name, tc := range map[string]struct {
		key  string
		mode driver.LockMode
	}{
		"presence key":   {"presence/challenge/" + frameEmpty, driver.LockUpdate},
		"bare prefix":    {"gate/", driver.LockShare},
		"empty key":      {"", driver.LockShare},
		"spaced key":     {goldenTally + " ", driver.LockShare},
		"skip locked":    {key, driver.LockSkipLocked},
		"unknown mode":   {key, "exclusive"},
		"control in key": {"gate/x\ny", driver.LockShare},
	} {
		if _, err := FactLock(tc.key, tc.mode); !errors.Is(err, ErrInvalidKey) {
			t.Errorf("%s: %v, want ErrInvalidKey", name, err)
		}
	}
	gateRef := nodeRef("review-1")
	if _, ok := FactKey(driver.LockRequest{Key: driver.LockKey{Kind: driver.LockRecord, Ref: &gateRef}, Mode: driver.LockUpdate}); ok {
		t.Error("FactKey accepted a record lock")
	}
	if _, ok := FactKey(driver.LockRequest{Key: driver.LockKey{Kind: driver.LockReadFact, Fact: "principal/node/x"}, Mode: driver.LockShare}); ok {
		t.Error("FactKey accepted a read fact outside the gate namespace")
	}
}

func TestRecordsLockMerge(t *testing.T) {
	gateRef := nodeRef("review-1")
	record := driver.LockRequest{Key: driver.LockKey{Kind: driver.LockRecord, Ref: &gateRef}, Mode: driver.LockUpdate}
	bead, err := driver.NewBeadSentinel("review-1")
	if err != nil {
		t.Fatal(err)
	}
	beadSentinel := driver.LockRequest{Key: driver.LockKey{Kind: driver.LockSentinel, Sentinel: bead}, Mode: driver.LockUpdate}
	blocking := driver.LockRequest{Key: driver.GraphBlockingSentinelLock, Mode: driver.LockUpdate}
	derived := driver.LockRequest{Key: driver.LockKey{Kind: driver.LockDerived, Derived: &driver.DerivedRowKey{Table: driver.DerivedSortKey, Key: "ready/review-1"}}, Mode: driver.LockUpdate}
	fact := func(key string, mode driver.LockMode) driver.LockRequest {
		lock, err := FactLock(key, mode)
		if err != nil {
			t.Fatal(err)
		}
		return lock
	}
	principalFact := driver.LockRequest{Key: driver.LockKey{Kind: driver.LockReadFact, Fact: "principal/node/" + frameEmpty}, Mode: driver.LockShare}
	want := []driver.LockRequest{
		record,
		fact(goldenDecision, driver.LockUpdate),
		fact(goldenObservation, driver.LockUpdate),
		fact(goldenTally, driver.LockUpdate),
		principalFact,
		beadSentinel,
		blocking,
		derived,
	}
	orders := [][][]driver.LockRequest{
		{{derived, blocking, beadSentinel}, {fact(goldenTally, driver.LockShare)}, {record, principalFact}, {fact(goldenTally, driver.LockUpdate), fact(goldenObservation, driver.LockUpdate)}, {fact(goldenDecision, driver.LockUpdate)}},
		{{fact(goldenTally, driver.LockUpdate)}, {fact(goldenTally, driver.LockShare), fact(goldenDecision, driver.LockShare)}, {fact(goldenDecision, driver.LockUpdate), principalFact, principalFact}, {fact(goldenObservation, driver.LockUpdate), record, record}, {blocking, derived, beadSentinel}},
	}
	for i, sets := range orders {
		got, err := MergeLocks(sets...)
		if err != nil {
			t.Fatalf("order %d: %v", i, err)
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("order %d merged to\n%v\nwant\n%v", i, describe(got), describe(want))
		}
		if err := driver.ValidateLockSet(got); err != nil {
			t.Errorf("order %d: merged set is not a driver lock set: %v", i, err)
		}
		if err := driver.ValidateLockKeys(LockKeysOf(got)); err != nil || len(LockKeysOf(got)) != len(got) {
			t.Errorf("order %d: header keys: %v", i, err)
		}
	}
	// Share stays share when no set asks for update.
	got, err := MergeLocks([]driver.LockRequest{fact(goldenTally, driver.LockShare)}, []driver.LockRequest{fact(goldenTally, driver.LockShare)})
	if err != nil || len(got) != 1 || got[0].Mode != driver.LockShare {
		t.Errorf("share merge = %v, %v", describe(got), err)
	}
	empty, err := MergeLocks()
	if err != nil || empty == nil || len(empty) != 0 {
		t.Errorf("empty merge = %#v, %v", empty, err)
	}
	for name, request := range map[string]driver.LockRequest{
		"skip locked":  {Key: fact(goldenTally, driver.LockShare).Key, Mode: driver.LockSkipLocked},
		"unknown mode": {Key: fact(goldenTally, driver.LockShare).Key, Mode: "exclusive"},
		"empty fact":   {Key: driver.LockKey{Kind: driver.LockReadFact}, Mode: driver.LockShare},
		"two forms":    {Key: driver.LockKey{Kind: driver.LockReadFact, Fact: "gate/x", Ref: &gateRef}, Mode: driver.LockShare},
		"unknown kind": {Key: driver.LockKey{Kind: "row"}, Mode: driver.LockShare},
		"bad sentinel": {Key: driver.LockKey{Kind: driver.LockSentinel, Sentinel: "ready-set"}, Mode: driver.LockUpdate},
	} {
		if _, err := MergeLocks([]driver.LockRequest{record}, []driver.LockRequest{request}); !errors.Is(err, ErrInvalidKey) {
			t.Errorf("%s: %v, want ErrInvalidKey", name, err)
		}
	}
}

func describe(set []driver.LockRequest) []string {
	out := make([]string, 0, len(set))
	for _, request := range set {
		key, err := driver.EncodeLockKey(request.Key)
		if err != nil {
			key = "<invalid>"
		}
		out = append(out, string(request.Mode)+" "+key)
	}
	return out
}

// Sample records. Every sample is valid and already in normalized form, so
// a round trip returns it unchanged.

func reviewerIdentity() Identity {
	return Identity{Installation: InstallationProduction, Issuer: IssuerPeople, Subject: "people|reviewer", Kind: "user",
		Principal: nodeRef("principal-reviewer"), PrincipalType: PrincipalTypeHuman, Actor: user("reviewer"),
		CredentialID: "cred-reviewer-1", CredentialGeneration: 3, BindingGeneration: 2, IssuerGeneration: 1, NodeGeneration: 4,
		ExpiresAt: time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC)}
}

func ciIdentity(id string) Identity {
	return Identity{Installation: InstallationProduction, Issuer: IssuerBuild, Subject: "build|" + id, Kind: "service",
		Principal: nodeRef("principal-" + id), PrincipalType: PrincipalTypeCIVerifier, Actor: model.PrincipalRef{Kind: "service", ID: id},
		CredentialID: "cred-" + id, CredentialGeneration: 1, BindingGeneration: 1, IssuerGeneration: 1, NodeGeneration: 1}
}

func agentIdentity() Identity {
	sponsor := user("reviewer")
	return Identity{Installation: InstallationProduction, Issuer: IssuerPeople, Subject: "people|author-bot", Kind: "agent",
		Principal: nodeRef("principal-author-bot"), PrincipalType: "agent", Actor: agent("author-bot"), Sponsor: &sponsor, SponsorPresent: true,
		CredentialID: "cred-author-bot", CredentialGeneration: 1, BindingGeneration: 1, IssuerGeneration: 1, NodeGeneration: 1, SponsorGeneration: 4,
		SessionGeneration: 2, ExpiresAt: time.Date(2026, 12, 2, 22, 0, 0, 0, time.UTC)}
}

func digestOf(s string) string { return sha256Hex([]byte(s)) }

func sampleObservation() Observation {
	return Observation{Gate: nodeRef("review-1"), Epoch: 1, Statement: StatementApprove, Arm: ArmSelf, ActorKey: "user:reviewer",
		Identity: reviewerIdentity(), Leaves: []Counted{{Leaf: LeafHumanApproval, CountKey: "user:reviewer"}},
		Policy: DeployReviewPolicy, PolicyDigest: deployReviewDigest, WorkloadCommitment: digestOf("workload release-1"),
		RequestHash: digestOf("request P1"), Evidence: []Evidence{},
		Presence: &PresenceReceipt{ChallengeKey: "presence/challenge/" + digestOf("challenge C1"), BindingDigest: digestOf("binding C1"),
			Verifier: "webauthn", ConfirmedAt: at0().Add(-time.Minute), ConsumedAt: at0(), UserPresent: true, UserVerified: true},
		SubmittedAt: at0(), Receipt: ReceiptRef{Method: "gate.attest", PrincipalKey: "user:reviewer", IdempotencyKey: "0123456789abcdef0123456789abcdef"}}
}

func ciObservation(id, statement string) Observation {
	leaf, adverse := LeafVerification, false
	if statement == StatementCIFail {
		leaf, adverse = LeafVeto, true
	}
	return Observation{Gate: nodeRef("review-1"), Epoch: 1, Statement: statement, Arm: ArmSelf, ActorKey: "service:" + id,
		Identity: ciIdentity(id), Leaves: []Counted{{Leaf: leaf, CountKey: "service:" + id}}, Adverse: adverse,
		Policy: DeployReviewPolicy, PolicyDigest: deployReviewDigest, WorkloadCommitment: digestOf("workload release-1"),
		RequestHash: digestOf("request " + id), Evidence: []Evidence{{Kind: "build_log", Digest: digestOf("log")}, {Kind: "sbom", Digest: digestOf("sbom")}},
		SubmittedAt: at0().Add(time.Minute), Receipt: ReceiptRef{Method: "gate.attest", PrincipalKey: "service:" + id, IdempotencyKey: "fedcba9876543210fedcba9876543210"}}
}

func entryOf(t *testing.T, o Observation) TallyEntry {
	t.Helper()
	e, err := EntryOf(o)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func sampleTally(t *testing.T) Tally {
	return Tally{Gate: nodeRef("review-1"), Epoch: 1, Policy: DeployReviewPolicy, PolicyDigest: deployReviewDigest,
		WorkloadCommitment: digestOf("workload release-1"),
		Entries:            []TallyEntry{entryOf(t, sampleObservation()), entryOf(t, ciObservation("ci", StatementCIPass))}}
}

func sampleGroup() Group {
	return Group{Gate: nodeRef("review-1"), Epoch: 1, ActorKey: "service:ci", Group: GroupCIResult, Statement: StatementCIPass,
		ObservationKey: "gate/observation/" + Frame("review-1", "0", "1", "service:ci", "ci_pass", "self")}
}

func sampleDecision(t *testing.T) Decision {
	return Decision{Gate: nodeRef("review-1"), Subject: nodeRef("release-1"), Action: "deploy", Policy: DeployReviewPolicy,
		PolicyDigest: deployReviewDigest, WorkloadCommitment: digestOf("workload release-1"), Epoch: 1, Outcome: OutcomeSuccess,
		GateAction: ActionAuthorizeRelease, FromStatus: StatusPending, ToStatus: StatusAccepted, Revision: model.Natural64(7), DecidedAt: at0().Add(time.Minute),
		Observations: []DecisionObservation{{TallyEntry: entryOf(t, sampleObservation()), Live: true}, {TallyEntry: entryOf(t, ciObservation("ci", StatementCIPass)), Live: true}},
		Leaves: []LeafResult{
			{ID: LeafHumanApproval, Min: 1, Count: 1, Satisfied: true, Keys: []string{"user:reviewer"}},
			{ID: LeafVerification, Min: 1, Count: 1, Satisfied: true, Keys: []string{"service:ci"}},
			{ID: LeafVeto, Min: 1, Count: 0, Satisfied: false, Keys: []string{}},
		},
		Exclusions: []DecisionExclusion{{Duty: DutySubjectAuthor, Key: ExcludePerson, Keys: []string{"user:author"}}},
		Receipt:    ReceiptRef{Method: "gate.attest", PrincipalKey: "service:ci", IdempotencyKey: "fedcba9876543210fedcba9876543210"}}
}

func sampleConsumption() Consumption {
	sponsor := user("reviewer")
	return Consumption{Subject: nodeRef("release-1"), Action: "deploy", Gate: nodeRef("review-1"), Epoch: 1, DecisionKey: goldenDecision,
		WorkloadCommitment: digestOf("workload release-1"), ConsumedAt: at0().Add(2 * time.Minute), Method: "node.transition",
		Actor: model.PrincipalRef{Kind: "agent", ID: "deployer", Sponsor: &sponsor}}
}

// codec binds one record kind's encoder and decoder for table tests.
type codec struct {
	kind   RecordKind
	sample func(t *testing.T) any
	encode func(any) ([]byte, error)
	decode func([]byte) (any, error)
}

func codecs() []codec {
	return []codec{
		{ObservationRecord, func(*testing.T) any { return sampleObservation() },
			func(v any) ([]byte, error) { return EncodeObservation(v.(Observation)) },
			func(b []byte) (any, error) { return DecodeObservation(b) }},
		{TallyRecord, func(t *testing.T) any { return sampleTally(t) },
			func(v any) ([]byte, error) { return EncodeTally(v.(Tally)) },
			func(b []byte) (any, error) { return DecodeTally(b) }},
		{GroupRecord, func(*testing.T) any { return sampleGroup() },
			func(v any) ([]byte, error) { return EncodeGroup(v.(Group)) },
			func(b []byte) (any, error) { return DecodeGroup(b) }},
		{DecisionRecord, func(t *testing.T) any { return sampleDecision(t) },
			func(v any) ([]byte, error) { return EncodeDecision(v.(Decision)) },
			func(b []byte) (any, error) { return DecodeDecision(b) }},
		{ConsumptionRecord, func(*testing.T) any { return sampleConsumption() },
			func(v any) ([]byte, error) { return EncodeConsumption(v.(Consumption)) },
			func(b []byte) (any, error) { return DecodeConsumption(b) }},
	}
}

// goldenGroupPayload is the exact canonical payload of sampleGroup: the
// envelope {kind, body}, members in declaration order, refs with an
// explicit branch, no spacing.
const goldenGroupPayload = `{"kind":"gate.group","body":{"gate":{"id":"review-1","branch":0},"epoch":1,"actorKey":"service:ci","group":"ci_result","statement":"ci_pass","observationKey":"gate/observation/a502164890d9cd0c5663fa6b94e29c475187af67a8985ae3215f7af99b82e08f"}}`

// bodyMembers lists, in order, the members of each record body, the closed
// shape the strict decoder admits.
func bodyMembers() map[RecordKind][]string {
	return map[RecordKind][]string{
		ObservationRecord: {"gate", "epoch", "statement", "arm", "actorKey", "identity", "leaves", "adverse", "policy", "policyDigest",
			"workloadCommitment", "requestHash", "evidence", "presence", "submittedAt", "receipt"},
		TallyRecord: {"gate", "epoch", "policy", "policyDigest", "workloadCommitment", "entries", "settled"},
		GroupRecord: {"gate", "epoch", "actorKey", "group", "statement", "observationKey"},
		DecisionRecord: {"gate", "subject", "action", "policy", "policyDigest", "workloadCommitment", "epoch", "outcome", "gateAction",
			"fromStatus", "toStatus", "revision", "decidedAt", "observations", "leaves", "exclusions", "receipt"},
		ConsumptionRecord: {"subject", "action", "gate", "epoch", "decisionKey", "workloadCommitment", "consumedAt", "method", "actor"},
	}
}

func TestRecordsRoundTrip(t *testing.T) {
	members := bodyMembers()
	for _, c := range codecs() {
		sample := c.sample(t)
		payload, err := c.encode(sample)
		if err != nil {
			t.Fatalf("%s: encode: %v", c.kind, err)
		}
		decoded, err := c.decode(payload)
		if err != nil {
			t.Fatalf("%s: decode: %v", c.kind, err)
		}
		if !reflect.DeepEqual(decoded, sample) {
			t.Errorf("%s: round trip changed the record\n got %+v\nwant %+v", c.kind, decoded, sample)
		}
		again, err := c.encode(decoded)
		if err != nil || !bytes.Equal(again, payload) {
			t.Errorf("%s: re-encoding is not byte-stable: %v", c.kind, err)
		}
		if kind, err := KindOf(payload); err != nil || kind != c.kind {
			t.Errorf("%s: KindOf = %s, %v", c.kind, kind, err)
		}
		if got := memberOrder(t, payload); !reflect.DeepEqual(got, members[c.kind]) {
			t.Errorf("%s: body members %v, want %v", c.kind, got, members[c.kind])
		}
		// Each decoder refuses every other kind's payload.
		for _, other := range codecs() {
			if other.kind == c.kind {
				continue
			}
			if _, err := other.decode(payload); !errors.Is(err, ErrInvalidRecord) {
				t.Errorf("decoding a %s payload as %s: %v", c.kind, other.kind, err)
			}
		}
	}
	payload, err := EncodeGroup(sampleGroup())
	if err != nil {
		t.Fatal(err)
	}
	if string(payload) != goldenGroupPayload {
		t.Errorf("group payload\n got %s\nwant %s", payload, goldenGroupPayload)
	}
}

// memberOrder returns the body's member names in wire order.
func memberOrder(t *testing.T, payload []byte) []string {
	t.Helper()
	var env struct {
		Body json.RawMessage `json:"body"`
	}
	if err := json.Unmarshal(payload, &env); err != nil {
		t.Fatal(err)
	}
	var names []string
	if err := model.VisitJSONObject(env.Body, func(name string, _ []byte) error {
		names = append(names, name)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return names
}

func TestRecordsNormalizeOnEncode(t *testing.T) {
	// Branchless refs, non-UTC times and nil lists are encoded canonically;
	// decoding returns the normalized record.
	o := sampleObservation()
	o.Gate = model.RefByID("review-1", "")
	o.Identity.Principal = model.RefByID("principal-reviewer", "")
	o.SubmittedAt = at0().In(time.FixedZone("plus1", 3600))
	o.Evidence = nil
	payload, err := EncodeObservation(o)
	if err != nil {
		t.Fatal(err)
	}
	canonical, _ := EncodeObservation(sampleObservation())
	if !bytes.Equal(payload, canonical) {
		t.Errorf("normalized encoding differs:\n%s\n%s", payload, canonical)
	}
	for _, want := range []string{`"gate":{"id":"review-1","branch":0}`, `"submittedAt":"2026-12-02T21:00:00Z"`, `"evidence":[]`} {
		if !strings.Contains(string(payload), want) {
			t.Errorf("payload lacks %s", want)
		}
	}
	d := sampleDecision(t)
	d.Leaves[2].Keys = nil
	d.Exclusions[0].Keys = []string{"user:author"}
	payload, err = EncodeDecision(d)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(payload), `"keys":[]`) {
		t.Errorf("an empty key list is not encoded as []: %s", payload)
	}
	// A settled tally and an observation without presence round-trip too.
	settled := sampleTally(t)
	settled.Settled, settled.DecisionKey = true, goldenDecision
	if payload, err := EncodeTally(settled); err != nil {
		t.Error(err)
	} else if got, err := DecodeTally(payload); err != nil || !reflect.DeepEqual(got, settled) {
		t.Errorf("settled tally round trip: %v", err)
	}
	pass := ciObservation("ci", StatementCIPass)
	if payload, err := EncodeObservation(pass); err != nil || strings.Contains(string(payload), `"presence"`) {
		t.Errorf("an observation without presence: %s, %v", payload, err)
	} else if got, err := DecodeObservation(payload); err != nil || !reflect.DeepEqual(got, pass) {
		t.Errorf("observation without presence round trip: %v", err)
	}
	bot := sampleObservation()
	bot.Gate, bot.ActorKey, bot.Identity = nodeRef("review-s"), "agent:author-bot", agentIdentity()
	bot.Leaves = []Counted{{Leaf: LeafHumanApproval, CountKey: "agent:author-bot"}}
	bot.Receipt.PrincipalKey = "agent:author-bot"
	if payload, err := EncodeObservation(bot); err != nil {
		t.Error(err)
	} else if got, err := DecodeObservation(payload); err != nil || !reflect.DeepEqual(got, bot) {
		t.Errorf("sponsored identity round trip: %v", err)
	} else if key, _ := got.Key(); key != goldenObservationBot {
		t.Errorf("sponsored observation key %s", key)
	}
}

func TestRecordsDecodeRefusals(t *testing.T) {
	group, err := EncodeGroup(sampleGroup())
	if err != nil {
		t.Fatal(err)
	}
	observation, err := EncodeObservation(sampleObservation())
	if err != nil {
		t.Fatal(err)
	}
	bare := sampleObservation()
	bare.Presence = nil
	withoutPresence, err := EncodeObservation(bare)
	if err != nil {
		t.Fatal(err)
	}
	replace := func(payload []byte, old, new string) []byte {
		t.Helper()
		if !bytes.Contains(payload, []byte(old)) {
			t.Fatalf("payload lacks %s", old)
		}
		return bytes.Replace(payload, []byte(old), []byte(new), 1)
	}
	var indented bytes.Buffer
	if err := json.Indent(&indented, group, "", "  "); err != nil {
		t.Fatal(err)
	}
	type refusal struct {
		payload []byte
		decode  func([]byte) error
		tooBig  bool
	}
	decodeGroup := func(b []byte) error { _, err := DecodeGroup(b); return err }
	decodeObservation := func(b []byte) error { _, err := DecodeObservation(b); return err }
	for name, tc := range map[string]refusal{
		"empty":                    {[]byte{}, decodeGroup, false},
		"not json":                 {[]byte("gate.group"), decodeGroup, false},
		"json null":                {[]byte("null"), decodeGroup, false},
		"array":                    {[]byte("[]"), decodeGroup, false},
		"wrong kind":               {replace(group, `"kind":"gate.group"`, `"kind":"gate.tally"`), decodeGroup, false},
		"unknown kind":             {replace(group, `"kind":"gate.group"`, `"kind":"gate.other"`), decodeGroup, false},
		"unknown envelope member":  {replace(group, `"kind":"gate.group",`, `"kind":"gate.group","version":1,`), decodeGroup, false},
		"unknown body member":      {replace(group, `"body":{`, `"body":{"weight":1,`), decodeGroup, false},
		"missing body":             {[]byte(`{"kind":"gate.group"}`), decodeGroup, false},
		"null body":                {[]byte(`{"kind":"gate.group","body":null}`), decodeGroup, false},
		"trailing document":        {append(append([]byte{}, group...), []byte("{}")...), decodeGroup, false},
		"trailing space":           {append(append([]byte{}, group...), ' '), decodeGroup, false},
		"leading space":            {append([]byte(" "), group...), decodeGroup, false},
		"indented":                 {indented.Bytes(), decodeGroup, false},
		"duplicate member":         {replace(group, `"group":"ci_result"`, `"group":"ci_result","group":"ci_result"`), decodeGroup, false},
		"duplicate kind":           {replace(group, `"kind":"gate.group"`, `"kind":"gate.group","kind":"gate.group"`), decodeGroup, false},
		"case-variant member":      {replace(group, `"statement":`, `"Statement":`), decodeGroup, false},
		"reordered members":        {replace(group, `"group":"ci_result","statement":"ci_pass"`, `"statement":"ci_pass","group":"ci_result"`), decodeGroup, false},
		"escaped equal string":     {replace(group, `"ci_pass"`, `"ci_p`+"\\u0061"+`ss"`), decodeGroup, false},
		"branchless ref":           {replace(group, `{"id":"review-1","branch":0}`, `{"id":"review-1"}`), decodeGroup, false},
		"branch 0.0":               {replace(group, `"branch":0`, `"branch":0.0`), decodeGroup, false},
		"epoch 1.0":                {replace(group, `"epoch":1`, `"epoch":1.0`), decodeGroup, false},
		"epoch string":             {replace(group, `"epoch":1`, `"epoch":"1"`), decodeGroup, false},
		"epoch zero":               {replace(group, `"epoch":1`, `"epoch":0`), decodeGroup, false},
		"epoch negative":           {replace(group, `"epoch":1`, `"epoch":-1`), decodeGroup, false},
		"null statement":           {replace(group, `"statement":"ci_pass"`, `"statement":null`), decodeGroup, false},
		"observation key mismatch": {replace(group, `"statement":"ci_pass"`, `"statement":"ci_fail"`), decodeGroup, false},
		"invalid utf-8":            {replace(group, `"ci_result"`, "\"ci_\xffresult\""), decodeGroup, false},
		"oversize":                 {append(append([]byte{}, group...), bytes.Repeat([]byte(" "), MaxRecordBytes)...), decodeGroup, true},
		"time with offset":         {replace(observation, `"submittedAt":"2026-12-02T21:00:00Z"`, `"submittedAt":"2026-12-02T22:00:00+01:00"`), decodeObservation, false},
		"time with zero fraction":  {replace(observation, `"submittedAt":"2026-12-02T21:00:00Z"`, `"submittedAt":"2026-12-02T21:00:00.000Z"`), decodeObservation, false},
		"null evidence":            {replace(observation, `"evidence":[]`, `"evidence":null`), decodeObservation, false},
		"null presence":            {replace(withoutPresence, `"submittedAt"`, `"presence":null,"submittedAt"`), decodeObservation, false},
		"unknown identity member":  {replace(observation, `"identity":{`, `"identity":{"session":"s-1",`), decodeObservation, false},
		"unknown actor member":     {replace(observation, `"actor":{"kind":"user","id":"reviewer"}`, `"actor":{"kind":"user","id":"reviewer","role":"x"}`), decodeObservation, false},
		"actor with caveats":       {replace(observation, `"actor":{"kind":"user","id":"reviewer"}`, `"actor":{"kind":"user","id":"reviewer","caveats":{"scope":"read"}}`), decodeObservation, false},
		"bearer credential id":     {replace(observation, `"credentialId":"cred-reviewer-1"`, `"credentialId":"plg_k_0123456789abcdef0123456789abcdef"`), decodeObservation, false},
		"bearer subject":           {replace(observation, `"subject":"people|reviewer"`, `"subject":"Bearer abcdefghijklmnop"`), decodeObservation, false},
		"presence without user":    {replace(observation, `"userPresent":true`, `"userPresent":false`), decodeObservation, false},
		"uppercase request hash":   {replace(observation, digestOf("request P1"), strings.ToUpper(digestOf("request P1"))), decodeObservation, false},
	} {
		err := tc.decode(tc.payload)
		want := ErrInvalidRecord
		if tc.tooBig {
			want = ErrRecordTooLarge
		}
		if !errors.Is(err, want) {
			t.Errorf("%s: %v, want %v", name, err, want)
		}
	}
	if _, err := KindOf([]byte(`{"kind":"gate.other","body":{}}`)); !errors.Is(err, ErrInvalidRecord) {
		t.Errorf("KindOf accepted an unknown kind: %v", err)
	}
	if _, err := KindOf([]byte(`{"kind":"gate.group","body":{},"x":1}`)); !errors.Is(err, ErrInvalidRecord) {
		t.Errorf("KindOf accepted an unknown envelope member: %v", err)
	}
}

func TestRecordsValidation(t *testing.T) {
	type invalid struct {
		encode func() error
	}
	observation := func(mutate func(*Observation)) invalid {
		return invalid{func() error {
			o := sampleObservation()
			mutate(&o)
			_, err := EncodeObservation(o)
			return err
		}}
	}
	tally := func(mutate func(*Tally)) invalid {
		return invalid{func() error {
			x := sampleTally(t)
			mutate(&x)
			_, err := EncodeTally(x)
			return err
		}}
	}
	group := func(mutate func(*Group)) invalid {
		return invalid{func() error {
			g := sampleGroup()
			mutate(&g)
			_, err := EncodeGroup(g)
			return err
		}}
	}
	decision := func(mutate func(*Decision)) invalid {
		return invalid{func() error {
			d := sampleDecision(t)
			mutate(&d)
			_, err := EncodeDecision(d)
			return err
		}}
	}
	consumption := func(mutate func(*Consumption)) invalid {
		return invalid{func() error {
			c := sampleConsumption()
			mutate(&c)
			_, err := EncodeConsumption(c)
			return err
		}}
	}
	sponsor := user("reviewer")
	for name, tc := range map[string]invalid{
		"observation key ref gate":          observation(func(o *Observation) { o.Gate = model.RefByKey("review-1") }),
		"observation branch 1":              observation(func(o *Observation) { o.Gate = model.RefByID("review-1", "1") }),
		"observation zero epoch":            observation(func(o *Observation) { o.Epoch = 0 }),
		"observation invalid statement":     observation(func(o *Observation) { o.Statement = "app rove" }),
		"observation relation arm":          observation(func(o *Observation) { o.Arm = "relation" }),
		"observation actor key mismatch":    observation(func(o *Observation) { o.ActorKey = "user:other"; o.Receipt.PrincipalKey = "user:other" }),
		"observation identity installation": observation(func(o *Observation) { o.Identity.Installation = "" }),
		"observation identity sponsored actor": observation(func(o *Observation) {
			o.Identity.Actor = model.PrincipalRef{Kind: "user", ID: "reviewer", Sponsor: &sponsor}
		}),
		"observation identity caveats":      observation(func(o *Observation) { o.Identity.Actor.Caveats = map[string]any{"scope": "read"} }),
		"observation identity kind":         observation(func(o *Observation) { o.Identity.Kind = "agent" }),
		"observation identity sponsor flag": observation(func(o *Observation) { o.Identity.SponsorPresent = true }),
		"observation identity generation":   observation(func(o *Observation) { o.Identity.CredentialGeneration = 0 }),
		"observation identity principal":    observation(func(o *Observation) { o.Identity.Principal = model.RefByKey("principal-reviewer") }),
		"observation identity type":         observation(func(o *Observation) { o.Identity.PrincipalType = "hu man" }),
		"observation no leaves":             observation(func(o *Observation) { o.Leaves = nil }),
		"observation repeated leaf": observation(func(o *Observation) {
			o.Leaves = append(o.Leaves, Counted{Leaf: LeafHumanApproval, CountKey: "user:reviewer"})
		}),
		"observation count key":         observation(func(o *Observation) { o.Leaves[0].CountKey = "reviewer" }),
		"observation policy":            observation(func(o *Observation) { o.Policy = "deploy review" }),
		"observation policy digest":     observation(func(o *Observation) { o.PolicyDigest = strings.ToUpper(deployReviewDigest) }),
		"observation workload":          observation(func(o *Observation) { o.WorkloadCommitment = "" }),
		"observation request hash":      observation(func(o *Observation) { o.RequestHash = "abc" }),
		"observation evidence unsorted": observation(func(o *Observation) { o.Evidence = []Evidence{{"sbom", digestOf("a")}, {"build_log", digestOf("b")}} }),
		"observation evidence repeated": observation(func(o *Observation) { o.Evidence = []Evidence{{"sbom", digestOf("a")}, {"sbom", digestOf("b")}} }),
		"observation evidence digest":   observation(func(o *Observation) { o.Evidence = []Evidence{{"sbom", "00"}} }),
		"observation evidence kind":     observation(func(o *Observation) { o.Evidence = []Evidence{{strings.Repeat("k", 65), digestOf("a")}} }),
		"observation evidence count": observation(func(o *Observation) {
			o.Evidence = nil
			for i := range MaxEvidence + 1 {
				o.Evidence = append(o.Evidence, Evidence{fmt.Sprintf("kind_%02d", i), digestOf("x")})
			}
		}),
		"observation presence absent user": observation(func(o *Observation) { o.Presence.UserPresent = false }),
		"observation presence order":       observation(func(o *Observation) { o.Presence.ConsumedAt = o.Presence.ConfirmedAt.Add(-time.Second) }),
		"observation presence digest":      observation(func(o *Observation) { o.Presence.BindingDigest = "x" }),
		"observation presence key":         observation(func(o *Observation) { o.Presence.ChallengeKey = "" }),
		"observation submittedAt":          observation(func(o *Observation) { o.SubmittedAt = time.Time{} }),
		"observation receipt principal":    observation(func(o *Observation) { o.Receipt.PrincipalKey = "service:ci" }),
		"observation receipt key":          observation(func(o *Observation) { o.Receipt.IdempotencyKey = "" }),
		"observation receipt key length":   observation(func(o *Observation) { o.Receipt.IdempotencyKey = strings.Repeat("k", 513) }),
		"observation receipt method":       observation(func(o *Observation) { o.Receipt.Method = "" }),

		"tally entry key":         tally(func(x *Tally) { x.Entries[0].Key = goldenObservationBot }),
		"tally entry actor":       tally(func(x *Tally) { x.Entries[1].Identity = ciIdentity("ci2") }),
		"tally repeated entry":    tally(func(x *Tally) { x.Entries = append(x.Entries, x.Entries[0]) }),
		"tally entry no leaves":   tally(func(x *Tally) { x.Entries[0].Leaves = []Counted{} }),
		"tally settled no key":    tally(func(x *Tally) { x.Settled = true }),
		"tally settled wrong key": tally(func(x *Tally) { x.Settled, x.DecisionKey = true, goldenTally }),
		"tally unsettled key":     tally(func(x *Tally) { x.DecisionKey = goldenDecision }),
		"tally settled empty":     tally(func(x *Tally) { x.Settled, x.DecisionKey, x.Entries = true, goldenDecision, nil }),
		"tally policy digest":     tally(func(x *Tally) { x.PolicyDigest = "" }),

		"group observation key": group(func(g *Group) { g.ObservationKey = goldenObservation }),
		"group invalid group":   group(func(g *Group) { g.Group = "ci result" }),
		"group actor key":       group(func(g *Group) { g.ActorKey = "ci" }),

		"decision pending":            decision(func(d *Decision) { d.Outcome = OutcomePending }),
		"decision revision zero":      decision(func(d *Decision) { d.Revision = model.Natural64(0) }),
		"decision revision unset":     decision(func(d *Decision) { d.Revision = "" }),
		"decision decidedAt":          decision(func(d *Decision) { d.DecidedAt = time.Time{} }),
		"decision no observations":    decision(func(d *Decision) { d.Observations = nil }),
		"decision observation key":    decision(func(d *Decision) { d.Observations[0].Key = goldenGroup }),
		"decision leaf count":         decision(func(d *Decision) { d.Leaves[0].Count = 2 }),
		"decision leaf satisfied":     decision(func(d *Decision) { d.Leaves[2].Satisfied = true }),
		"decision leaf keys unsorted": decision(func(d *Decision) { d.Leaves[0].Keys = []string{"user:z", "user:a"}; d.Leaves[0].Count = 2 }),
		"decision leaf repeated":      decision(func(d *Decision) { d.Leaves[1].ID = LeafHumanApproval }),
		"decision leaf min":           decision(func(d *Decision) { d.Leaves[2].Min = 0 }),
		"decision no leaves":          decision(func(d *Decision) { d.Leaves = nil }),
		"decision exclusion key":      decision(func(d *Decision) { d.Exclusions[0].Key = "sponsor" }),
		"decision exclusion repeated": decision(func(d *Decision) { d.Exclusions = append(d.Exclusions, d.Exclusions[0]) }),
		"decision exclusion keys":     decision(func(d *Decision) { d.Exclusions[0].Keys = []string{"user:b", "user:a"} }),
		"decision subject branch":     decision(func(d *Decision) { d.Subject = model.RefByID("release-1", "1") }),
		"decision from status":        decision(func(d *Decision) { d.FromStatus = "" }),
		"decision gate action":        decision(func(d *Decision) { d.GateAction = "authorize release" }),
		"decision receipt":            decision(func(d *Decision) { d.Receipt.PrincipalKey = "" }),

		"consumption decision key":  consumption(func(c *Consumption) { c.DecisionKey = goldenTally }),
		"consumption other epoch":   consumption(func(c *Consumption) { c.Epoch = 2 }),
		"consumption actor caveats": consumption(func(c *Consumption) { c.Actor.Sponsor.Caveats = map[string]any{"scope": "deploy"} }),
		"consumption actor kind":    consumption(func(c *Consumption) { c.Actor.Kind = "robot" }),
		"consumption method":        consumption(func(c *Consumption) { c.Method = "" }),
		"consumption consumedAt":    consumption(func(c *Consumption) { c.ConsumedAt = time.Time{} }),
		"consumption workload":      consumption(func(c *Consumption) { c.WorkloadCommitment = "" }),
		"consumption action":        consumption(func(c *Consumption) { c.Action = "" }),
	} {
		if err := tc.encode(); !errors.Is(err, ErrInvalidRecord) {
			t.Errorf("%s: %v, want ErrInvalidRecord", name, err)
		}
	}
}

func TestRecordsTallyLimits(t *testing.T) {
	full := sampleTally(t)
	full.Entries = nil
	for i := range MaxTallyEntries {
		id := fmt.Sprintf("verifier-%04d", i)
		full.Entries = append(full.Entries, entryOf(t, ciObservation(id, StatementCIPass)))
	}
	if !full.Full() {
		t.Error("a tally of MaxTallyEntries entries is not full")
	}
	payload, err := EncodeTally(full)
	if err != nil {
		t.Fatalf("a full tally of realistic entries does not encode: %v", err)
	}
	if len(payload) > MaxRecordBytes {
		t.Fatalf("encoder admitted %d bytes", len(payload))
	}
	if got, err := DecodeTally(payload); err != nil || len(got.Entries) != MaxTallyEntries {
		t.Errorf("full tally round trip: %d entries, %v", len(got.Entries), err)
	}
	over := full
	over.Entries = append(append([]TallyEntry{}, full.Entries...), entryOf(t, ciObservation("verifier-extra", StatementCIPass)))
	if _, err := EncodeTally(over); !errors.Is(err, ErrInvalidRecord) {
		t.Errorf("MaxTallyEntries+1 entries: %v, want ErrInvalidRecord", err)
	}
	// Long identities fill the byte budget before the entry cap.
	wide := sampleTally(t)
	wide.Entries = nil
	for i := range MaxTallyEntries {
		o := ciObservation(fmt.Sprintf("v-%04d-%s", i, strings.Repeat("x", 100)), StatementCIPass)
		o.Identity.Subject = strings.Repeat("s", MaxKeyBytes)
		o.Identity.CredentialID = strings.Repeat("c", MaxKeyBytes)
		o.Identity.Installation = strings.Repeat("i", MaxKeyBytes)
		wide.Entries = append(wide.Entries, entryOf(t, o))
	}
	if _, err := EncodeTally(wide); !errors.Is(err, ErrRecordTooLarge) {
		t.Errorf("a tally over MaxRecordBytes: %v, want ErrRecordTooLarge", err)
	}
}

func TestRecordsEntryAndTallied(t *testing.T) {
	o := sampleObservation()
	e := entryOf(t, o)
	if e.Key != goldenObservation || e.Statement != StatementApprove || e.ActorKey != "user:reviewer" || !reflect.DeepEqual(e.Leaves, o.Leaves) {
		t.Errorf("EntryOf = %+v", e)
	}
	e.Leaves[0].CountKey = "user:changed"
	if o.Leaves[0].CountKey != "user:reviewer" {
		t.Error("EntryOf shares the observation's leaves")
	}
	tallied := entryOf(t, o).Tallied(false)
	if tallied.Key != goldenObservation || tallied.Statement != StatementApprove || tallied.Live || len(tallied.Leaves) != 1 {
		t.Errorf("Tallied = %+v", tallied)
	}
	bad := o
	bad.Epoch = 0
	if _, err := EntryOf(bad); !errors.Is(err, ErrInvalidKey) {
		t.Errorf("EntryOf of an invalid observation: %v", err)
	}
	// A settled tally's decision record counts the tally entries.
	result, err := Evaluate(DeployReview(), []Tallied{entryOf(t, o).Tallied(true), entryOf(t, ciObservation("ci", StatementCIPass)).Tallied(true)})
	if err != nil || result.Outcome != OutcomeSuccess {
		t.Fatalf("tally entries do not evaluate: %s, %v", result.Outcome, err)
	}
	if !reflect.DeepEqual(result.Leaves, sampleDecision(t).Leaves) {
		t.Errorf("evaluated leaves %+v differ from the sample decision's", result.Leaves)
	}
}

func TestRecordsPersistedPrincipal(t *testing.T) {
	sponsor := model.PrincipalRef{Kind: "user", ID: "reviewer", Caveats: map[string]any{"scope": "all"}}
	actor := model.PrincipalRef{Kind: "agent", ID: "deployer", Sponsor: &sponsor, Caveats: map[string]any{"scope": "deploy"}}
	got, err := PersistedPrincipal(actor)
	if err != nil {
		t.Fatal(err)
	}
	wantSponsor := user("reviewer")
	if want := (model.PrincipalRef{Kind: "agent", ID: "deployer", Sponsor: &wantSponsor}); !reflect.DeepEqual(got, want) {
		t.Errorf("PersistedPrincipal = %+v", got)
	}
	if actor.Caveats == nil || sponsor.Caveats == nil {
		t.Error("PersistedPrincipal changed its input")
	}
	if err := validatePersistedPrincipal(got); err != nil {
		t.Error(err)
	}
	deep := model.PrincipalRef{Kind: "user", ID: "root"}
	for i := range maxPrincipalChainSize {
		sponsor := deep
		deep = model.PrincipalRef{Kind: "agent", ID: fmt.Sprintf("a%d", i), Sponsor: &sponsor}
	}
	if _, err := PersistedPrincipal(deep); err == nil {
		t.Error("PersistedPrincipal accepted a chain deeper than eight")
	}
	if _, err := PersistedPrincipal(model.PrincipalRef{Kind: "robot", ID: "r"}); err == nil {
		t.Error("PersistedPrincipal accepted an unknown kind")
	}
	cyclic := model.PrincipalRef{Kind: "agent", ID: "a"}
	cyclic.Sponsor = &cyclic
	if _, err := PersistedPrincipal(cyclic); err == nil {
		t.Error("PersistedPrincipal accepted a cyclic sponsor chain")
	}
}
