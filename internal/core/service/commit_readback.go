package service

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"

	coreevents "github.com/buildbetter-app/plugs/internal/core/events"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/pipeline"
	"github.com/buildbetter-app/plugs/internal/core/recordimage"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// ProjectCommitResults uses a fresh authority snapshot to release parts of a
// response or retained receipt. A failed proof affects disclosure only.
func (s *Service) ProjectCommitResults(ctx context.Context, by model.PrincipalRef, results []model.OpResult, memoryWrite bool) ([]model.OpResult, bool) {
	var visible []model.OpResult
	var complete bool
	valid := s.withReadbackAuthority(ctx, by, func(current driver.Reader) {
		visible, complete = s.projectCommitResults(ctx, by, current, results, memoryWrite)
	})
	if !valid {
		return nil, false
	}
	return visible, complete
}

// Sample only after publication. Replays and fresh writes use the same current
// authority, independent of the authority that admitted the original write.
func (s *Service) withReadbackAuthority(ctx context.Context, by model.PrincipalRef, project func(driver.Reader)) bool {
	start, err := s.readbackPolicyGeneration(ctx)
	if err != nil {
		return false
	}
	current, err := s.reader(ctx, by, nil)
	if err != nil {
		return false
	}
	snapshot := current.Snapshot()
	func() {
		defer func() { err = current.Close() }()
		project(current)
	}()
	if err != nil {
		return false
	}
	meta, err := s.store.Meta(ctx)
	if err != nil || snapshot.At == nil || meta.Incarnation != snapshot.Incarnation || meta.Head != *snapshot.At {
		return false
	}
	end, err := s.readbackPolicyGeneration(ctx)
	return err == nil && start == end && ctx.Err() == nil && s.checkActiveLease() == nil
}

// Direct services may be embedded without the composition root. Preserve the
// legacy immutable authority on an unmarked ledger, while refusing to release
// a marked response until its host supplies a generation source.
func (s *Service) readbackPolicyGeneration(ctx context.Context) (uint64, error) {
	if s.readPolicyGeneration != nil {
		return s.readPolicyGeneration.Current(ctx)
	}
	marked, err := s.nodeIdentityEnabled(ctx)
	if err != nil {
		return 0, err
	}
	if marked {
		return 0, failure("authz_unavailable", "read policy generation is unavailable")
	}
	return coreevents.StaticReadPolicyGeneration(ctx)
}

func (s *Service) projectCommitResults(ctx context.Context, by model.PrincipalRef, current driver.Reader, results []model.OpResult, memoryWrite bool) ([]model.OpResult, bool) {
	visible := make([]model.OpResult, 0, len(results))
	nodes := map[string]bool{}
	canReadNode := func(ref model.Ref) bool {
		if !ref.IsID() || ref.ID == "" || !ref.Branch.IsZero() {
			return false
		}
		if allowed, seen := nodes[ref.ID]; seen {
			return allowed
		}
		allowed := s.authorizeNodeReference(ctx, by, current, ref) == nil
		if allowed && workflowRef(ref) {
			allowed = s.resolveProviderNode(ctx, by, current, ref, false) == nil
		}
		nodes[ref.ID] = allowed
		return allowed
	}
	complete := true
	for _, result := range results {
		projected, keep, unchanged := s.projectCommitResult(ctx, by, current, result, memoryWrite, canReadNode)
		if keep {
			visible = append(visible, projected)
		}
		complete = complete && keep && unchanged
	}
	return visible, complete
}

func (s *Service) projectCommitResult(ctx context.Context, by model.PrincipalRef, current driver.Reader, result model.OpResult, memoryWrite bool, canReadNode func(model.Ref) bool) (model.OpResult, bool, bool) {
	ref := result.Ref
	if !ref.IsID() || ref.ID == "" || !ref.Branch.IsZero() {
		return model.OpResult{}, false, false
	}
	rows, err := current.Get(ctx, []model.Ref{ref})
	if err != nil || len(rows) > 1 || len(rows) == 1 && !sameResolvedRef(rows[0].Ref, ref) {
		return model.OpResult{}, false, false
	}
	providerItem := len(rows) == 0 && workflowRef(ref)
	kind := "bead"
	if len(rows) == 1 {
		kind = rows[0].Kind
	} else if memoryWrite || !providerItem {
		// An absent row could be a deleted bead or a prospective dry-run ID.
		// Only the permanent native ID reservation identifies the former.
		names, ok := current.(driver.NameRegistryReader)
		if !ok || memoryWrite {
			return model.OpResult{}, false, false
		}
		claim, err := names.NameReservation(ctx, ref.ID)
		if err != nil || claim.Kind != driver.NameID || !claim.Native || claim.ID != ref.ID {
			return model.OpResult{}, false, false
		}
	}
	switch kind {
	case "memory":
		if !s.readCommitMemory(ctx, by, current, rows[0], result) {
			return model.OpResult{}, false, false
		}
		if len(result.Record) != 0 {
			var image map[string]json.RawMessage
			if json.Unmarshal(result.Record, &image) != nil {
				result.Record = nil
				return result, true, false
			}
			changed, err := projectCommitActors(image, kind, canReadNode)
			if err != nil {
				result.Record = nil
				return result, true, false
			}
			if changed {
				result.Record, _ = json.Marshal(image)
				return result, true, false
			}
		}
	case "edge":
		readEdge := func(raw []byte) bool {
			edge, err := recordimage.DecodeEdge(raw)
			return err == nil && edge.StorageID() == ref.ID && canReadNode(model.RefByID(edge.Source.ID, "0")) && canReadNode(model.RefByID(edge.Target.ID, "0"))
		}
		if !readEdge(rows[0].Body) || len(result.Record) != 0 && !readEdge(result.Record) {
			return model.OpResult{}, false, false
		}
		// Both endpoints authorize the edge and its relation-scoped provenance.
	case "bead":
		if memoryWrite || !canReadNode(ref) {
			return model.OpResult{}, false, false
		}
		if providerItem {
			// A readable item held in the provider checkpoint has an ItemView
			// receipt. An ordinary row can have unrelated extension fields.
			kind = "workflow_item"
		}
		projected, complete := projectCommitBead(result, kind, canReadNode)
		if d := projected.PrefixDecision; d != nil && d.Parent != "" && !canReadNode(model.RefByID(d.Parent, "0")) {
			projected.PrefixDecision = nil
			complete = false
		}
		return projected, true, complete
	default:
		// Protected rows (for example ontology and instance config) have no
		// bead or memory point grant. Their IDs are protected too.
		return model.OpResult{}, false, false
	}
	return result, true, true
}

func (s *Service) readCommitMemory(ctx context.Context, by model.PrincipalRef, current driver.Reader, row driver.Record, result model.OpResult) bool {
	memory, eligible, err := readPublicMemory(ctx, current, row)
	if err != nil || !eligible {
		return false
	}
	allowed, err := s.authorizeMemory(ctx, by, memory)
	if err != nil || !allowed {
		return false
	}
	if len(result.Record) == 0 || bytes.Equal(row.Body, result.Record) {
		return true
	}
	// A receipt can carry older content under a content-sensitive policy.
	row.Body, row.Revision = result.Record, result.Revision
	memory, err = decodeMemoryRecord(row)
	if err != nil {
		return false
	}
	allowed, err = s.authorizeMemory(ctx, by, memory)
	return err == nil && allowed
}

func projectCommitBead(result model.OpResult, kind string, canRead func(model.Ref) bool) (model.OpResult, bool) {
	complete, parentVisible, linksVisible := true, false, false
	if len(result.Record) > 0 {
		var image map[string]json.RawMessage
		var id string
		if json.Unmarshal(result.Record, &image) != nil || json.Unmarshal(image["id"], &id) != nil || id != result.Ref.ID {
			result.Record, complete = nil, false
		} else {
			parentVisible, linksVisible = projectCommitRelations(image, result.Ref.ID, canRead)
			runHidden := false
			if raw, present := image["runId"]; kind == "workflow_item" && present {
				var id string
				if json.Unmarshal(raw, &id) != nil || id == "" || !canRead(model.RefByID(id, "0")) {
					delete(image, "runId")
					runHidden = true
				}
			}
			actorsChanged, err := projectCommitActors(image, kind, canRead)
			if err != nil {
				result.Record, complete = nil, false
			} else if actorsChanged || runHidden || !parentVisible || !linksVisible {
				// This map owns its raw fields and contains JSON values only.
				result.Record, _ = json.Marshal(image)
				complete = false
			}
		}
	}
	setBy := make(map[string]string, len(result.SetBy))
	for path, setter := range result.SetBy {
		switch {
		case strings.HasPrefix(path, "link:"):
			_, id, _, ok := pipeline.ParseLinkPath(path)
			if !ok || !canRead(model.RefByID(id, "0")) {
				complete = false
				continue
			}
		case path == "parent" || path == "parentMetadata":
			if !parentVisible {
				complete = false
				continue
			}
		case path == "links":
			if !linksVisible {
				complete = false
				continue
			}
		}
		setBy[path] = setter
	}
	result.SetBy = setBy
	return result, complete
}

// Decode only actor-bearing members. Unrelated fields retain their raw JSON
// representation in the returned record, including arbitrary-precision values.
func projectCommitActors(image map[string]json.RawMessage, kind string, read func(model.Ref) bool) (bool, error) {
	var keys []string
	switch kind {
	case "bead":
		keys = []string{"createdBy", "comments", "lease"}
	case "workflow_item":
		keys = []string{"claim", "comments"}
	case "memory":
		keys = []string{"sourceOverlay"}
	}
	actors := map[string]any{}
	for _, key := range keys {
		if raw, found := image[key]; found {
			value, err := decodeJSONValue(raw)
			if err != nil {
				return false, err
			}
			actors[key] = value
		}
	}
	projected, changed, err := model.ProjectRecordActors(actors, kind, func(ref model.Ref) (bool, error) { return read(ref), nil })
	if err != nil || !changed {
		return false, err
	}
	for key, value := range projected {
		image[key], err = json.Marshal(value)
		if err != nil {
			return false, err
		}
	}
	return true, nil
}

func projectCommitRelations(image map[string]json.RawMessage, owner string, canRead func(model.Ref) bool) (parentVisible, linksVisible bool) {
	readRef := func(raw json.RawMessage) bool {
		var ref model.Ref
		return json.Unmarshal(raw, &ref) == nil && canRead(ref)
	}
	parent, hasParent := image["parent"]
	_, hasParentMetadata := image["parentMetadata"]
	parentVisible = !hasParent && !hasParentMetadata || hasParent && readRef(parent)
	if !parentVisible {
		delete(image, "parent")
		delete(image, "parentMetadata")
	}
	linksVisible = true
	if raw, hasLinks := image["links"]; hasLinks {
		var links []json.RawMessage
		if json.Unmarshal(raw, &links) != nil || links == nil {
			delete(image, "links")
			delete(image, "blocked")
			delete(image, "childCounter")
			return parentVisible, false
		}
		kept := make([]json.RawMessage, 0, len(links))
		for _, raw := range links {
			var link struct {
				From       string
				To         model.Ref
				TargetKind model.LinkTargetKind
			}
			if json.Unmarshal(raw, &link) != nil || !link.To.IsID() || link.To.ID == "" || !link.To.Branch.IsZero() ||
				link.From != "" && link.From != owner && !canRead(model.RefByID(link.From, "0")) ||
				link.TargetKind != model.LinkTargetExternal && !canRead(link.To) {
				linksVisible = false
				continue
			}
			kept = append(kept, raw)
		}
		if !linksVisible && len(kept) == 0 {
			delete(image, "links")
		} else if !linksVisible {
			image["links"], _ = json.Marshal(kept)
		}
	}
	if !parentVisible || !linksVisible {
		delete(image, "blocked")
		delete(image, "childCounter")
	}
	return parentVisible, linksVisible
}
