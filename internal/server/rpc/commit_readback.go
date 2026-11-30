package rpc

import (
	"context"
	"encoding/json"

	"github.com/buildbetter-app/plugs/internal/api/wire"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/service"
)

type commitShape uint8

const (
	plainCommit commitShape = iota + 1
	gateCommit
)

func commitResultShape(raw json.RawMessage) commitShape {
	var schema struct {
		Ref   string `json:"$ref"`
		OneOf []json.RawMessage
	}
	if json.Unmarshal(raw, &schema) != nil {
		return 0
	}
	switch schema.Ref {
	case "#/components/schemas/Commit", "#/components/schemas/WriteResponse", "#/components/schemas/ClaimResult":
		return plainCommit
	case "#/components/schemas/GateResult":
		return gateCommit
	}
	for _, arm := range schema.OneOf {
		if shape := commitResultShape(arm); shape != 0 {
			return shape
		}
	}
	return 0
}

func (s *Server) pointLimitedCommitRead(by model.PrincipalRef) (limited bool) {
	if by.Kind == "agent" || by.Sponsor != nil || len(by.Caveats) != 0 {
		return true
	}
	limited = true
	defer func() { _ = recover() }()
	if policy, known := s.registry.nodeReferences.(interface{ ReadPolicyInstalled() bool }); known {
		limited = policy.ReadPolicyInstalled()
	}
	return limited
}

// withholdCommitDiagnostics removes what a refused write may say about rows the
// caller cannot read: a handler's hint and details can name an inaccessible row
// whatever spelling the request used, and its trace identifier is replaced by the
// dispatcher's own.
//
// The one exception is an authorized slug_retired. Its code is minted in exactly
// one place, Service.retiredSlug, and only after the caller was authorized to
// read the node that owns the slug, so its details are the authorized immutable
// ID and that node's current flat URI, which the caller may know. The wire schema
// requires details.id for this code, so wiping the details would make the
// refusal fail its own schema and be reported as internal_error. Only the two
// members the schema defines survive, and only as non-empty strings; a free-form
// member a handler added is dropped, and a refusal with no usable ID keeps no
// details, fails the schema and is reported as internal_error rather than as a
// refusal that could carry anything else.
//
// private marks a request that reached a node through a write-only address.
// nodeError has already turned its retirement into a generic not_found, so no
// retirement detail is ever kept for it, whatever the code says.
func withholdCommitDiagnostics(mapped *wire.Error, private bool) {
	var kept map[string]any
	if !private && mapped.Data.Code == string(model.CodeSlugRetired) {
		kept = retiredSlugDetails(mapped.Data.Details)
	}
	mapped.Data.Hint, mapped.Data.Details, mapped.Data.TraceID = "", kept, ""
}

// retiredSlugDetails copies the schema-defined members of a slug_retired refusal
// into a new map, so a handler's own map is never shared or mutated. It returns
// nil when the required immutable ID is absent.
func retiredSlugDetails(details map[string]any) map[string]any {
	id, _ := details["id"].(string)
	if id == "" {
		return nil
	}
	kept := map[string]any{"id": id}
	if uri, _ := details["canonicalURI"].(string); uri != "" {
		kept["canonicalURI"] = uri
	}
	return kept
}

type commitResultProjector interface {
	ProjectCommitResults(context.Context, model.PrincipalRef, []model.OpResult, bool) ([]model.OpResult, bool)
}

// Work on detached wire values so the projection applies to every binding,
// including independently composed handlers and replayed receipt results.
// Only an explicitly requested compaction preview can return nil, when
// revealing that a private candidate was selected would disclose its existence.
func (s *Server) projectCommitResponse(ctx context.Context, call Call, shape commitShape, raw []byte, replayed bool) []byte {
	var envelope, commit map[string]json.RawMessage
	if json.Unmarshal(raw, &envelope) != nil || envelope == nil {
		return raw // claimNext may return null
	}
	commit = envelope
	if shape == gateCommit {
		commit = nil
		if json.Unmarshal(envelope["commit"], &commit) != nil || commit == nil {
			return raw
		}
	}
	var results []model.OpResult
	if json.Unmarshal(commit["results"], &results) != nil {
		results = nil
	}
	memory := call.Method == "memory.save" || call.Method == "memory.delete"
	visible, complete := s.projectCommitResults(ctx, call, results, memory)
	if call.Method == "admin.compact" && !replayed && len(visible) != len(results) {
		var selection struct{ DryRun bool }
		_ = json.Unmarshal(call.Params, &selection)
		if call.Meta.DryRun || selection.DryRun {
			return nil
		}
	}
	_, wouldCommit := commit["wouldCommit"]
	if (call.Meta.DryRun || wouldCommit) && !complete {
		visible = nil
		delete(commit, "wouldCommit")
	}
	// Warnings and violations have no per-resource provenance. Keep no
	// free-form diagnostics, counts or codes when an affected row may be hidden.
	if complete && len(visible) != 0 {
		commit["warnings"] = projectedCommitWarnings(commit["warnings"])
	} else {
		commit["warnings"] = json.RawMessage(`[]`)
	}
	delete(commit, "violations")
	commit["results"] = json.RawMessage(`[]`)
	if len(visible) != 0 {
		if encoded, err := json.Marshal(visible); err == nil {
			commit["results"] = encoded
		} else {
			visible = nil
			commit["warnings"] = json.RawMessage(`[]`)
			delete(commit, "wouldCommit")
		}
	}
	if len(visible) == 0 {
		delete(commit, "leaseExpiresAt")
		delete(commit, "leaseTtlMs")
		if shape == gateCommit {
			envelope["state"], envelope["approvals"] = json.RawMessage(`""`), json.RawMessage(`0`)
		}
	}
	if shape == gateCommit {
		envelope["commit"], _ = json.Marshal(commit)
	}
	// All values are either original JSON tokens or encoded typed values.
	encoded, _ := json.Marshal(envelope)
	return encoded
}

func (s *Server) projectCommitResults(ctx context.Context, call Call, results []model.OpResult, memoryWrite bool) (visible []model.OpResult, complete bool) {
	defer func() { _ = recover() }()
	if p, ok := s.registry.nodeReferences.(commitResultProjector); ok {
		// A preflight provider lookup may be pinned before the write.
		ctx = service.WithNodeReferenceCaller(ctx, call.Meta.Project, call.Meta.Agent)
		return p.ProjectCommitResults(ctx, call.Principal, results, memoryWrite)
	}
	return nil, false
}

func projectedCommitWarnings(raw json.RawMessage) json.RawMessage {
	var warnings []model.Warning
	_ = json.Unmarshal(raw, &warnings)
	visible := make([]model.Warning, 0, len(warnings))
	for _, warning := range warnings {
		switch warning.Code {
		case "ontology_drifted":
			warning.Message = "record differs from the active ontology"
		case "subscriber_skipped":
			warning.Message = "fail-open pre subscriber skipped"
		case "post_subscriber_failed":
			warning.Message = "post subscriber failed after commit"
		case "visibility_lost":
			warning.Message = "visibility changed"
		default:
			continue
		}
		warning.Details = nil
		visible = append(visible, warning)
	}
	encoded, _ := json.Marshal(visible)
	return encoded
}
