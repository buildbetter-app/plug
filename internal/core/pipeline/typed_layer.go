package pipeline

import (
	"strings"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology/edition2"
)

// TypedActionMethod is the provisional generalized-ontology typed action
// route. It is the only method whose trusted lowering context carries
// WriteMeta.Action, and it lowers to exactly one patch of an existing node.
const TypedActionMethod = "node.transition"

// generatedKeyPrefix starts every private create key of a host-generated
// operation. No caller create key may begin with it while a layer is
// installed, so caller operations can never name or imitate one.
const generatedKeyPrefix = "\x00"

// edition2Layer is implemented by the installed ontology (service.Ontology)
// when a provisional generalized-ontology extension layer is attached.
type edition2Layer interface {
	Edition2(project string) *edition2.Catalog
}

// typedLayer returns the extension layer of one effective project, or nil.
// Without a layer every generalized-ontology rule below is inert and the
// Writer keeps its prior behavior byte for byte.
func (w *Writer) typedLayer(project string) *edition2.Catalog {
	source, ok := w.cfg.ontology.(edition2Layer)
	if !ok || source == nil {
		return nil
	}
	return source.Edition2(project)
}

// admitTypedAction keeps the typed action context exclusive to its route:
// node.transition requires an action and nothing else may carry one.
func admitTypedAction(meta model.WriteMeta) error {
	if meta.Action != "" && meta.Method != TypedActionMethod {
		return failure("invalid_params", "typed action context is only valid for node.transition")
	}
	if meta.Method == TypedActionMethod && meta.Action == "" {
		return failure("invalid_params", "node.transition requires a typed action")
	}
	return nil
}

// admitTypedOperations runs on the detached caller change set before its
// request hash. node.transition lowers to one patch of an existing node, and
// generated operation keys are reserved while a layer is installed.
func (w *Writer) admitTypedOperations(cs model.ChangeSet, meta model.WriteMeta) error {
	if meta.Method == TypedActionMethod && (len(cs.Ops) != 1 || cs.Ops[0].Kind != model.OpPatch || cs.Ops[0].Patch == nil) {
		return failure("invalid_params", "node.transition lowers to exactly one patch operation")
	}
	for _, op := range cs.Ops {
		if op.Kind != model.OpCreate || op.Create == nil || !strings.HasPrefix(op.Create.Key, generatedKeyPrefix) {
			continue
		}
		if w.typedLayer(createProject(op.Create, meta)) != nil {
			return failure("invalid_params", "create keys beginning with NUL are reserved for generated operations")
		}
	}
	return nil
}

func createProject(c *model.CreateOp, meta model.WriteMeta) string {
	if c.Project != "" {
		return c.Project
	}
	return meta.Project
}

// layerGateType reports whether typ is the generated gate type of an
// obligation relation. Only the host creates such nodes.
func layerGateType(layer *edition2.Catalog, typ string) bool {
	if layer == nil {
		return false
	}
	for key := range layer.Types {
		for _, action := range layer.ObligatedActions(key) {
			if action.Obligation.Gate.Relation != "" && action.Obligation.GateType == typ {
				return true
			}
		}
	}
	return false
}

// protectedRefusal is the typed refusal of an ordinary operation that would
// create, change or remove host-owned gate state. The classification lives in
// details because the pipeline message never reaches the wire.
func protectedRefusal(reason, message string) error {
	return &model.Error{Message: message, Data: model.ErrorData{Code: "protected_record", Details: map[string]any{"reason": reason}}}
}

// callerProtection classifies one caller operation before it can write. It
// runs where the operation kind and the target node's stored type are known
// and returns nil when the operation is admitted. Generated operations never
// pass through it. node.transition reaches gate nodes only through the
// ontology's typed dispatch, which owns the settlement-only action refusal.
func (p *prepared) callerProtection(layer *edition2.Catalog, method string, op model.Op, current *pending) error {
	if layer == nil {
		return nil
	}
	if op.Kind == model.OpCreate {
		if op.Create != nil && layerGateType(layer, op.Create.Type) {
			return protectedRefusal("generated_gate", "gate nodes are generated with their guarded subject")
		}
		return nil
	}
	if current == nil {
		return nil
	}
	if method != TypedActionMethod && layerGateType(layer, current.doc.Type) {
		return protectedRefusal("protected_gate", "generated gate nodes change only through their protected writer")
	}
	switch op.Kind {
	case model.OpLink, model.OpUnlink:
		if op.Link != nil && layer.ProtectedRelation(op.Link.LinkKind) {
			return protectedRefusal("protected_relation", "protected relations are written only with their generated gate")
		}
	case model.OpDelete:
		// A protected relation restricts deletion of its source. A subject
		// created earlier in this batch acquires its relation with its gate.
		if p.guardedSubjects[current.ref.ID] {
			return protectedRefusal("protected_relation", "a guarded subject cannot be deleted")
		}
		for _, link := range current.doc.Links {
			if layer.ProtectedRelation(link.Kind) {
				return protectedRefusal("protected_relation", "a node holding a protected relation cannot be deleted")
			}
		}
	}
	return nil
}

// protectedEndpoint classifies a caller link or unlink between a source and
// an endpoint it already reaches through a protected relation, whatever kind
// the caller names. That pair is host-owned gate state (the subject's
// generated gate edge): the stored-link conflict, a missing link of the
// requested kind and any change of the pair are refused only after
// authorization, so an unauthorized caller cannot learn that the endpoint is
// the source's gate. It runs after the endpoint is resolved and its target
// kind normalized.
func protectedEndpoint(layer *edition2.Catalog, current *pending, to model.Ref, targetKind model.LinkTargetKind) error {
	if layer == nil || current == nil {
		return nil
	}
	for _, link := range current.doc.Links {
		storedTargetKind, err := link.TargetKind.Normalized()
		if err != nil || storedTargetKind != targetKind || link.To.ID != to.ID {
			continue
		}
		if layer.ProtectedRelation(link.Kind) {
			return protectedRefusal("protected_relation", "protected relations change only with their generated gate")
		}
	}
	return nil
}

// deferredRefusal is the state-dependent refusal preparation parks until
// AuthorizeBefore admits the operations prepared so far: a typed protection
// refusal first, otherwise a lease refusal. An unauthorized caller therefore
// only ever learns the authorization decision.
func (p *prepared) deferredRefusal() error {
	if p.protection != nil {
		return p.protection
	}
	return p.leaseRefusal
}
