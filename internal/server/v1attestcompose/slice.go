package v1attestcompose

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"sort"
	"strings"
	"sync"

	"github.com/buildbetter-app/plugs/internal/core/authz"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/pipeline"
	"github.com/buildbetter-app/plugs/internal/plugins/authzfixed"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// recordingSnapshot passes Get and Observe through to the writer's pinned
// planning snapshot and records the lock key of everything an attest
// decision read: each observed key as given, and each record a Get reads
// (present or not) as a record key. The recorded keys become the decision's
// fence, which the writer observes, share-locks and requires unchanged
// under its locks.
//
// It offers only Get and Observe (authzrpc.Snapshot): a facts source or
// chain component that needs any other read fails loudly instead of
// reading something the fence would not cover.
type recordingSnapshot struct {
	snapshot driver.Reader

	mu   sync.Mutex
	keys map[string]driver.LockKey
	err  error
}

func newRecordingSnapshot(snapshot driver.Reader) *recordingSnapshot {
	return &recordingSnapshot{snapshot: snapshot, keys: map[string]driver.LockKey{}}
}

// Get records a record key for every ref, then reads them.
func (r *recordingSnapshot) Get(ctx context.Context, refs []model.Ref) ([]driver.Record, error) {
	for _, ref := range refs {
		r.record(driver.LockKey{Kind: driver.LockRecord, Ref: &ref})
	}
	return r.snapshot.Get(ctx, refs)
}

// Observe records every key as given, then observes them.
func (r *recordingSnapshot) Observe(ctx context.Context, keys []driver.LockKey) ([]driver.LockState, error) {
	for _, key := range keys {
		r.record(key)
	}
	return r.snapshot.Observe(ctx, keys)
}

func (r *recordingSnapshot) record(key driver.LockKey) {
	encoded, err := driver.EncodeLockKey(key)
	r.mu.Lock()
	defer r.mu.Unlock()
	if err != nil {
		if r.err == nil {
			r.err = fmt.Errorf("v1attestcompose: an authority read used an invalid lock key: %w", err)
		}
		return
	}
	if _, seen := r.keys[encoded]; !seen {
		r.keys[encoded] = cloneLockKey(key)
	}
}

// Keys returns the recorded keys sorted in driver lock order without
// duplicates, or the first invalid key's error.
func (r *recordingSnapshot) Keys() ([]driver.LockKey, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.err != nil {
		return nil, r.err
	}
	encoded := make([]string, 0, len(r.keys))
	for key := range r.keys {
		encoded = append(encoded, key)
	}
	sort.Strings(encoded)
	out := make([]driver.LockKey, 0, len(encoded))
	for _, key := range encoded {
		out = append(out, cloneLockKey(r.keys[key]))
	}
	if err := driver.ValidateLockKeys(out); err != nil {
		return nil, fmt.Errorf("v1attestcompose: the authority fence is not a valid lock key set: %w", err)
	}
	return out, nil
}

func cloneLockKey(key driver.LockKey) driver.LockKey {
	if key.Ref != nil {
		ref := *key.Ref
		key.Ref = &ref
	}
	if key.Derived != nil {
		derived := *key.Derived
		key.Derived = &derived
	}
	return key
}

// attestSlice is the authz.Slice of one attest decision: the authority
// facts the host's FactsSource loaded on the recording snapshot and the
// caller the host's CallerSource bound. It behaves exactly like the
// authzrpc checker's own slice on an unmarked authority (no scope
// policy), which is the only authority the attest adapter accepts.
type attestSlice struct {
	snapshot *recordingSnapshot
	facts    authzfixed.Facts
	expected authz.Caller
}

var _ authz.Slice = (*attestSlice)(nil)

func (s *attestSlice) Namespace() authz.Namespace { return s.facts.Namespace }

// Record joins one dependency to the snapshot's fence before a fact is
// used: sentinels and read facts are observed, and a record dependency
// reads the record by its branch-zero ID.
func (s *attestSlice) Record(ctx context.Context, dep authz.Dependency) error {
	if s == nil || s.snapshot == nil {
		return errors.New("v1attestcompose: the authorization snapshot is unavailable")
	}
	switch dep.Kind {
	case "sentinel":
		value, err := driver.NewSentinel(dep.Key)
		if err != nil {
			return err
		}
		_, err = s.snapshot.Observe(ctx, []driver.LockKey{{Kind: driver.LockSentinel, Sentinel: value}})
		return err
	case "read_fact":
		value, err := driver.NewReadFact(dep.Key)
		if err != nil {
			return err
		}
		_, err = s.snapshot.Observe(ctx, []driver.LockKey{{Kind: driver.LockReadFact, Fact: value}})
		return err
	case "record":
		// Grant, team and project tuples are host-owned facts; only bead
		// IDs are read from the snapshot, so a slash or whitespace key is
		// not a record this slice reads.
		if dep.Key == "" || strings.Contains(dep.Key, "/") || strings.ContainsAny(dep.Key, " \t\r\n") {
			return fmt.Errorf("v1attestcompose: unsupported authorization record dependency %q", dep.Key)
		}
		_, err := s.snapshot.Get(ctx, []model.Ref{model.RefByID(dep.Key, model.Natural64(0))})
		return err
	}
	return fmt.Errorf("v1attestcompose: unsupported authorization dependency %q", dep.Kind)
}

// CheckContext admits exactly the caller the host's caller source bound
// for this decision: the same principal, verification and captured epoch.
func (s *attestSlice) CheckContext(_ context.Context, caller authz.Caller) (bool, error) {
	if s == nil {
		return false, errors.New("v1attestcompose: the authorization slice is nil")
	}
	return samePrincipal(s.expected.Principal, caller.Principal) &&
		s.expected.VerificationID == caller.VerificationID &&
		s.expected.CapturedEpoch.String() == caller.CapturedEpoch.String(), nil
}

// HasGrant matches a grant tuple exactly. An unmarked authority has no
// node scopes, so a node-scope grant never holds.
func (s *attestSlice) HasGrant(_ context.Context, subject authz.SubjectRef, scope authz.Scope, role string) (bool, error) {
	if scope.Kind == authz.NodeScope {
		return false, nil
	}
	for _, grant := range s.facts.Grants {
		if grant.Subject == subject && grant.Scope.Kind == scope.Kind && grant.Scope.Ref.ID == scope.Ref.ID && grant.Role == role {
			return true, nil
		}
	}
	return false, nil
}

// Groups lists every team the subject is a member of, active or not.
func (s *attestSlice) Groups(_ context.Context, subject authz.SubjectRef) ([]model.Ref, error) {
	groups := make([]model.Ref, 0)
	for _, grant := range s.facts.Grants {
		if grant.Subject == subject && grant.Scope.Kind == authz.TeamScope && grant.Role == "member" {
			groups = append(groups, grant.Scope.Ref)
		}
	}
	return groups, nil
}

func (s *attestSlice) TeamActive(_ context.Context, ref model.Ref) (bool, error) {
	for _, team := range s.facts.Teams {
		if team.Ref.ID == ref.ID {
			return team.Active, nil
		}
	}
	return false, nil
}

func (s *attestSlice) ProjectActive(_ context.Context, ref model.Ref) (bool, error) {
	for _, project := range s.facts.Projects {
		if project.Ref.ID == ref.ID {
			return project.Active, nil
		}
	}
	return false, nil
}

// ProjectForBead reads the stored bead and binds its project name through
// the registry. A name with no registry binding is an explicit miss; no
// project reference is invented from a name.
func (s *attestSlice) ProjectForBead(ctx context.Context, ref model.Ref) (authz.ProjectBinding, error) {
	rows, err := s.snapshot.Get(ctx, []model.Ref{ref})
	if err != nil {
		return authz.ProjectBinding{}, err
	}
	if len(rows) == 0 || rows[0].Kind != "bead" {
		return authz.ProjectBinding{}, nil
	}
	doc, err := pipeline.DecodeDocument(rows[0].Body)
	if err != nil {
		return authz.ProjectBinding{}, err
	}
	if doc.Project == "" {
		return authz.ProjectBinding{}, nil
	}
	for _, project := range s.facts.Projects {
		if project.Name == doc.Project {
			return authz.ProjectBinding{Name: project.Name, Ref: project.Ref, Found: true}, nil
		}
	}
	return authz.ProjectBinding{Name: doc.Project, Found: false}, nil
}

// registryProject resolves a gate's stored project name through the
// registry of the loaded facts, exactly as the checker's typed decisions
// do: only a valid name, the first registry entry with that name, usable
// only while it is active. A typed decision never invents a project scope.
func (s *attestSlice) registryProject(name string) (model.Ref, bool) {
	if authz.ValidID(name) {
		for _, project := range s.facts.Projects {
			if project.Name == name {
				return project.Ref, project.Active
			}
		}
	}
	return model.Ref{}, false
}

// samePrincipal compares two principals by their normalized JSON values,
// as the authzrpc checker does: caveats may hold typed refs on one side
// and decoded JSON objects on the other.
func samePrincipal(a, b model.PrincipalRef) bool {
	x, err := json.Marshal(a)
	if err != nil {
		return false
	}
	y, err := json.Marshal(b)
	if err != nil {
		return false
	}
	var left, right model.PrincipalRef
	if json.Unmarshal(x, &left) != nil || json.Unmarshal(y, &right) != nil {
		return false
	}
	return reflect.DeepEqual(left, right)
}
