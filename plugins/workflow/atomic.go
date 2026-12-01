package workflow

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/buildbetter-app/plugs/pluginapi"
)

// PreparedState carries an unpublished provider image. Only a trusted host
// namespace adapter can turn it into an ordinary writer transaction participant.
// No driver or transaction handle is passed to plugin code.
type PreparedState struct {
	checkWorkflowReceipts bool
	admission             driver.WorkflowItemAdmission
	issued                []string
	state                 pluginapi.DurableState
	key                   string
	value                 json.RawMessage
	expect                pluginapi.Revision
	head                  *driver.CoreSnapshotExpectation
	fieldChanges          []ontology.UnversionedFieldChange
}

// CoreSnapshot is the complete ordinary observation consumed while staging.
// A coordinated writer must join it to the same transaction as Checkpoint.
func (s PreparedState) CoreSnapshot() (driver.CoreSnapshotExpectation, bool) {
	if s.head == nil {
		return driver.CoreSnapshotExpectation{}, false
	}
	return *s.head, true
}

// Forward the historical JSON image with its process-local validation input.
type preparedFieldImage struct {
	json.RawMessage
	changes []ontology.UnversionedFieldChange
}

func (i preparedFieldImage) WorkflowFieldChanges() []ontology.UnversionedFieldChange {
	return i.changes
}

func (s PreparedState) Checkpoint(ctx context.Context) (driver.CheckpointMutation, error) {
	image := preparedFieldImage{s.value, s.fieldChanges}
	if len(s.issued) > 0 {
		if adapter, ok := s.state.(interface {
			PrepareWorkflowItems(context.Context, string, any, pluginapi.Revision, []string, driver.WorkflowItemAdmission) (driver.CheckpointMutation, error)
		}); ok {
			return adapter.PrepareWorkflowItems(ctx, s.key, image, s.expect, s.issued, s.admission)
		}
		return driver.CheckpointMutation{}, driver.ErrUnsupported
	}
	adapter, ok := s.state.(interface {
		PrepareCheckpoint(context.Context, string, any, pluginapi.Revision) (driver.CheckpointMutation, error)
	})
	if !ok {
		return driver.CheckpointMutation{}, driver.ErrUnsupported
	}
	m, err := adapter.PrepareCheckpoint(ctx, s.key, image, s.expect)
	if err != nil {
		return driver.CheckpointMutation{}, err
	}
	m.CheckWorkflowReceipts = s.checkWorkflowReceipts
	return m, nil
}

type stagedState struct {
	fieldChanges          []ontology.UnversionedFieldChange
	checkWorkflowReceipts bool
	admission             driver.WorkflowItemAdmission
	issued                []string
	base                  pluginapi.DurableState
	key                   string
	value                 json.RawMessage
	expect, revision      pluginapi.Revision
	written               bool
	loaded                bool
	head                  *driver.CoreSnapshotExpectation
	namespace             *driver.CheckpointExpectation
	observed              *persisted
	loadFull              func(context.Context) (json.RawMessage, error)
}

// A staged decision uses the virtual image after prior ordered operations,
// while its publication guard still binds the one original namespace image.
// This method performs no base-state read, including under a held writer Head.
func (s *stagedState) PrepareCheckpointExpectation(ctx context.Context, key string, expect pluginapi.Revision) (driver.CheckpointExpectation, error) {
	if err := ctx.Err(); err != nil {
		return driver.CheckpointExpectation{}, err
	}
	if s.namespace == nil {
		return driver.CheckpointExpectation{}, driver.ErrUnsupported
	}
	if !s.loaded || key != s.key || expect != s.revision {
		return driver.CheckpointExpectation{}, driver.ErrCheckpointConflict
	}
	return *s.namespace, nil
}

func (s *stagedState) WorkflowFieldPublication() bool {
	p, ok := s.base.(interface{ WorkflowFieldPublication() bool })
	return ok && p.WorkflowFieldPublication()
}

func (s *stagedState) Persistent() bool {
	marker, ok := s.base.(interface{ Persistent() bool })
	return ok && marker.Persistent()
}

func (s *stagedState) SourceRuntimeBinding() (driver.SourcePlaneProviderCommitV1, error) {
	if bound, ok := s.base.(interface {
		SourceRuntimeBinding() (driver.SourcePlaneProviderCommitV1, error)
	}); ok {
		return bound.SourceRuntimeBinding()
	}
	return driver.SourcePlaneProviderCommitV1{}, driver.ErrUnsupported
}

func (s *stagedState) PutAtHead(ctx context.Context, key string, value any, expect pluginapi.Revision, head driver.CoreSnapshotExpectation) (pluginapi.Revision, error) {
	if s.head != nil && *s.head != head {
		return "", driver.ErrCheckpointConflict
	}
	if err := head.Head.Validate(); err != nil {
		return "", err
	}
	if head.StoreID == "" || head.Incarnation == "" {
		return "", driver.ErrCheckpointConflict
	}
	revision, err := s.Put(ctx, key, value, expect)
	if err == nil {
		copy := head
		s.head = &copy
	}
	return revision, err
}
func (s *stagedState) ensureFull(ctx context.Context) error {
	if s.loadFull == nil {
		return nil
	}
	value, err := s.loadFull(ctx)
	if err != nil {
		return err
	}
	s.value, s.loadFull, s.observed = value, nil, nil
	return nil
}

func (s *stagedState) Read(ctx context.Context, key string, dst any) (bool, pluginapi.Revision, error) {
	if !s.written && !s.loaded {
		return s.base.Read(ctx, key, dst)
	}
	if key != s.key {
		return s.base.Read(ctx, key, dst)
	}
	if err := s.ensureFull(ctx); err != nil {
		return false, "", err
	}
	if len(s.value) == 0 {
		return false, s.revision, nil
	}
	err := json.Unmarshal(s.value, dst)
	return err == nil, s.revision, err
}
func (s *stagedState) Get(ctx context.Context, key string, dst any) (bool, error) {
	found, _, err := s.Read(ctx, key, dst)
	return found, err
}
func (s *stagedState) Revision(ctx context.Context, key string) (pluginapi.Revision, error) {
	if (s.written || s.loaded) && s.key == key {
		return s.revision, nil
	}
	return s.base.Revision(ctx, key)
}
func (s *stagedState) PutWorkflowItems(ctx context.Context, key string, value any, expect pluginapi.Revision, ids []string, admission driver.WorkflowItemAdmission) (pluginapi.Revision, error) {
	if len(s.issued) != 0 {
		return "", driver.ErrUnsupported
	}
	rev, err := s.Put(ctx, key, value, expect)
	if err == nil {
		s.admission = admission
		s.issued = append(s.issued, ids...)
	}
	return rev, err
}
func (s *stagedState) Put(ctx context.Context, key string, value any, expect pluginapi.Revision) (pluginapi.Revision, error) {
	if key == s.key {
		if err := s.ensureFull(ctx); err != nil {
			return "", err
		}
	}
	current, err := s.Revision(ctx, key)
	if err != nil {
		return "", err
	}
	if current != expect {
		return "", driver.ErrCheckpointConflict
	}
	if s.written && s.key != key {
		return "", fmt.Errorf("workflow move spans more than one provider key")
	}
	number, err := expect.Uint64()
	if err != nil || number == ^uint64(0) {
		return "", fmt.Errorf("workflow generation exhausted")
	}
	data, err := json.Marshal(value)
	if err != nil {
		return "", err
	}
	if !s.written {
		s.expect = expect
	}
	// A staged cleanup can precede an item change. Every workflow namespace CAS is
	// eligible for receipt-only coverage progress: graph-changing images fail the
	// structural proof closed, while receipt-only images advance the verified
	// progress marker atomically. The storage adapter verifies the complete
	// old-to-final transition at the single CAS.
	s.checkWorkflowReceipts = s.checkWorkflowReceipts || key == stateKey || driver.WorkflowReceiptCheckRequested(ctx, driver.SourcePlaneWorkflowNamespaceV1)
	if image, ok := value.(persisted); ok {
		s.fieldChanges = append(s.fieldChanges, image.fieldChanges...)
	}
	s.key, s.value, s.revision, s.written = key, data, pluginapi.Natural64(number+1), true
	s.observed = nil
	return s.revision, nil
}
func (s *stagedState) Delete(context.Context, string, pluginapi.Revision) error {
	return driver.ErrUnsupported
}
func (s *stagedState) List(context.Context, string, int) ([]pluginapi.DurableEntry, error) {
	return nil, driver.ErrUnsupported
}
func (p *Provider) staged() (*Provider, *stagedState) {
	state := &stagedState{base: p.state}
	return &Provider{state: state, now: p.now, persistent: p.persistent, plugin: p.plugin, instance: p.instance, incarnation: p.incarnation, source: p.source, userContentGuard: p.userContentGuard, legacyItemAdmission: p.legacyItemAdmission, edgeValidatorSource: p.edgeValidatorSource}, state
}
func (s *stagedState) prepared() PreparedState {
	var head *driver.CoreSnapshotExpectation
	if s.head != nil {
		copy := *s.head
		head = &copy
	}
	return PreparedState{admission: s.admission, fieldChanges: s.fieldChanges, checkWorkflowReceipts: s.checkWorkflowReceipts, issued: append([]string(nil), s.issued...), state: s.base, key: s.key, value: append(json.RawMessage(nil), s.value...), expect: s.expect, head: head}
}

// PrepareSourceOperations applies ordered active operations to a detached
// image. A trusted service can interleave these methods with ordinary proposal
// work, then stage Checkpoint in its real writer transaction. Any refusal or
// cancellation discards the entire image. It never publishes the base state.
func (p *Provider) PrepareSourceOperations(ctx context.Context, apply func(*Provider) error) (PreparedState, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.source == nil || apply == nil {
		return PreparedState{}, driver.ErrUnsupported
	}
	if err := ctx.Err(); err != nil {
		return PreparedState{}, err
	}
	staged, state := p.staged()
	if _, ok := p.state.(sourceRuntimeCheckpointReader); !ok {
		return PreparedState{}, driver.ErrUnsupported
	}
	image, err := p.readCachedPinnedImage(ctx, nil)
	if err != nil {
		return PreparedState{}, err
	}
	state.key, state.value, state.revision, state.loaded = stateKey, image.logical, image.revision, true
	state.head, state.namespace, state.observed = &image.head, &image.namespace, &image.state
	if image.logical == nil {
		state.loadFull = func(ctx context.Context) (json.RawMessage, error) {
			logical, revision, head, namespace, err := p.readPinnedCheckpoint(ctx)
			if err != nil {
				return nil, err
			}
			if revision != image.revision || namespace != image.namespace || head != image.head {
				return nil, driver.ErrCheckpointConflict
			}
			return logical, nil
		}
	}
	if err := apply(staged); err != nil {
		return PreparedState{}, err
	}
	if err := ctx.Err(); err != nil {
		return PreparedState{}, err
	}
	if !state.written {
		// Ordinary-only guarded decisions and active replay still consumed
		// this core image, even though no provider checkpoint needs staging.
		copy := *state.head
		return PreparedState{head: &copy}, nil
	}
	p.clearCloseCache()
	return state.prepared(), nil
}

func (s PreparedState) Empty() bool { return s.state == nil }

// PromoteAtomic holds the provider's mutation fence until the trusted writer
// has atomically published the ordinary target and this prepared checkpoint.
// On any refusal, the entire prepared image is discarded.
func (p *Provider) PromoteAtomic(ctx context.Context, by model.PrincipalRef, req PromoteRequest, meta model.WriteMeta, publish func(ItemView, PromoteResult, PreparedState) error) (PromoteResult, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	staged, state := p.staged()
	value, _, err := staged.load(ctx)
	if err != nil {
		return PromoteResult{}, err
	}
	var replay PromoteResult
	if ok, err := staged.checkReplay(ctx, value, by, meta, req, &replay); err != nil {
		return PromoteResult{}, err
	} else if ok {
		return replay, nil
	}
	item, ok := value.Items[req.Item.ID]
	if !ok {
		return PromoteResult{}, fail("not_found", "workflow item was not found")
	}
	if err := staged.authorized(item, by, meta); err != nil {
		return PromoteResult{}, err
	}
	result, err := staged.Promote(ctx, by, req, meta)
	if err != nil {
		return PromoteResult{}, err
	}
	if publish == nil {
		return PromoteResult{}, driver.ErrUnsupported
	}
	// Migration carries the stored explicit flag. Ready/Get views additionally
	// derive blockers from relationships, which must never become sticky data.
	if err := publish(itemViewAt(item, p.now()), result, state.prepared()); err != nil {
		return PromoteResult{}, err
	}
	p.clearCloseCache()
	return result, nil
}

// DemoteAtomic obtains the durable source through the trusted service, never
// from the caller projection. Replay identity remains the original request.
func (p *Provider) DemoteAtomic(ctx context.Context, by model.PrincipalRef, req DemoteRequest, meta model.WriteMeta, hydrate func() (DemoteRequest, error), publish func(DemoteResult, PreparedState) error) (DemoteResult, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	staged, state := p.staged()
	value, _, err := staged.load(ctx)
	if err != nil {
		return DemoteResult{}, err
	}
	var replay DemoteResult
	if ok, err := staged.checkReplay(ctx, value, by, meta, req, &replay); err != nil {
		return DemoteResult{}, err
	} else if ok {
		return replay, nil
	}
	if hydrate == nil || publish == nil {
		return DemoteResult{}, driver.ErrUnsupported
	}
	image, err := hydrate()
	if err != nil {
		return DemoteResult{}, err
	}
	result, err := staged.Demote(ctx, by, image, meta)
	if err != nil {
		return DemoteResult{}, err
	}
	// Replace the internal hydrated-image digest with the public request digest.
	value, revision, err := staged.load(ctx)
	if err != nil {
		return DemoteResult{}, err
	}
	if _, err := staged.storeReceipt(value, by, meta, req, result, result.Run.ID, result.Item.ID); err != nil {
		return DemoteResult{}, err
	}
	if err := staged.save(ctx, value, revision); err != nil {
		return DemoteResult{}, err
	}
	if image.Status == "closed" {
		// A one-item completed source is already a completed checklist. Erase
		// its operational body before either plane is published, retaining only
		// terminal replay identity under the original public request digest.
		closeMeta := meta
		closeMeta.Method = "bead.close"
		if _, err := staged.Close(ctx, by, model.RefByID(result.Item.ID, model.Natural64(0)), "", closeMeta); err != nil {
			return DemoteResult{}, err
		}
		value, _, err = staged.load(ctx)
		if err != nil {
			return DemoteResult{}, err
		}
		// Terminal receipts intentionally omit payload fields. Decode into a
		// fresh value so JSON omission cannot retain the hydrated live image.
		var terminal DemoteResult
		if ok, err := staged.checkReplay(ctx, value, by, meta, req, &terminal); err != nil {
			return DemoteResult{}, err
		} else if !ok {
			return DemoteResult{}, fmt.Errorf("completed demotion lost its terminal receipt")
		}
		result = terminal
	}
	if err := publish(result, state.prepared()); err != nil {
		return DemoteResult{}, err
	}
	p.clearCloseCache()
	return result, nil
}
