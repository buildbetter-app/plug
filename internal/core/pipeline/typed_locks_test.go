package pipeline

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/buildbetter-app/plugs/internal/core/gatestate"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/buildbetter-app/plugs/internal/storage/memory"
)

// The sealed creation keys and every planned obligation lock join the one
// transaction lock set: share requests as shared guards, update requests as
// updates, and a key requested both ways is acquired for update.
func TestTypedLocksJoinTheSingleLockSetByMode(t *testing.T) {
	ctx := context.Background()
	store := memory.New()
	meta, err := store.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := store.Read(ctx, driver.View{Incarnation: meta.Incarnation})
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	p := &prepared{snapshot: &snapshotReader{reader: reader, reads: &readSet{states: map[string]driver.LockState{}}}}
	subject, gate := model.Ref{ID: "pl-subject"}, model.Ref{ID: "pl-gate"}
	p.seals = []gateSeal{{subject: subject, gate: gate}}
	decision, err := gatestate.FactLock(gatestate.KeyPrefix+"test/decision", driver.LockShare)
	if err != nil {
		t.Fatal(err)
	}
	consumed, err := gatestate.FactLock(gatestate.KeyPrefix+"test/consumed", driver.LockUpdate)
	if err != nil {
		t.Fatal(err)
	}
	alsoShared := consumed
	alsoShared.Mode = driver.LockShare
	p.obligationLocks = []driver.LockRequest{decision, consumed, alsoShared}
	share, update, err := p.typedLocks()
	if err != nil {
		t.Fatal(err)
	}
	locks, err := p.snapshot.locks(nil, nil, share, update)
	if err != nil {
		t.Fatal(err)
	}
	modes := map[string]driver.LockMode{}
	for _, lock := range locks {
		modes[string(lock.Key.Fact)] = lock.Mode
	}
	subjectKey, _ := gatestate.SubjectKey(subject)
	instanceKey, _ := gatestate.InstanceKey(gate)
	want := map[string]driver.LockMode{
		subjectKey:                            driver.LockUpdate,
		instanceKey:                           driver.LockUpdate,
		gatestate.KeyPrefix + "test/decision": driver.LockShare,
		gatestate.KeyPrefix + "test/consumed": driver.LockUpdate,
	}
	if len(locks) != len(want) {
		t.Fatalf("locks = %#v", locks)
	}
	for key, mode := range want {
		if modes[key] != mode {
			t.Fatalf("lock %s mode = %q, want %q (all %#v)", key, modes[key], mode, modes)
		}
	}
	p.obligationLocks = []driver.LockRequest{{Key: decision.Key, Mode: driver.LockSkipLocked}}
	if _, _, err := p.typedLocks(); err == nil {
		t.Fatal("skip-locked typed lock admitted")
	}
}

func TestGateNameIsBoundedOnARuneBoundary(t *testing.T) {
	if name := gateName("review_gate", "deploy", "pl-1"); name != "review_gate deploy gate for pl-1" {
		t.Fatalf("name = %q", name)
	}
	// The 200-byte bound falls inside the first two-byte rune; the name is
	// cut before it.
	long := gateName("review_gate", "deploy", strings.Repeat("x", 171)+"\u00e9\u00e9")
	if len(long) != gateNameLimit-1 || !utf8.ValidString(long) {
		t.Fatalf("bounded name = %d bytes, valid %v", len(long), utf8.ValidString(long))
	}
}

func TestRequestHashOmitsAnEmptyTypedAction(t *testing.T) {
	cs := model.ChangeSet{Ops: []model.Op{{Kind: model.OpPatch, Patch: &model.PatchOp{Kind: model.OpPatch, Target: model.Ref{ID: "pl-1"}, Fields: map[string]any{}}}}}
	meta := model.WriteMeta{Method: "bead.update", Project: "p", Return: "full"}
	plain, err := requestHash(cs, meta)
	if err != nil {
		t.Fatal(err)
	}
	// The pre-V1 encoding, spelled out: an empty action adds no member.
	legacy, err := requestHashWithoutAction(cs, meta)
	if err != nil || plain != legacy {
		t.Fatalf("empty action changed the request hash: %s %s %v", plain, legacy, err)
	}
	meta.Method, meta.Action = TypedActionMethod, "deploy"
	deploy, _ := requestHash(cs, meta)
	meta.Action = "publish"
	publish, _ := requestHash(cs, meta)
	if deploy == publish {
		t.Fatal("typed action is not part of the request identity")
	}
}

// requestHashWithoutAction is the request identity encoding before the typed
// action member existed.
func requestHashWithoutAction(cs model.ChangeSet, meta model.WriteMeta) (string, error) {
	data, err := json.Marshal(struct {
		ChangeSet               model.ChangeSet
		Method, Project, Return string
		ClaimNextIdentity       string `json:",omitempty"`
		ScopeCommitment         string `json:",omitempty"`
		CompactionAfterID       string `json:",omitempty"`
		DryRun                  bool
		TargetStatus            *string              `json:",omitempty"`
		Scope                   *model.ScopeSelector `json:",omitempty"`
	}{cs, meta.Method, meta.Project, meta.Return, meta.ClaimNextIdentity, meta.ScopeCommitment, meta.CompactionAfterID, meta.DryRun, meta.TargetStatus, meta.Scope})
	if err != nil {
		return "", err
	}
	hash := sha256.Sum256(data)
	return hex.EncodeToString(hash[:]), nil
}
