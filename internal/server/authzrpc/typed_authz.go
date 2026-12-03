package authzrpc

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"

	"github.com/buildbetter-app/plugs/internal/core/authz"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology/edition2"
	"github.com/buildbetter-app/plugs/internal/core/pipeline"
	"github.com/buildbetter-app/plugs/internal/core/port"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// Typed authorization for the provisional generalized-ontology V1 harness.
//
// A proposal that creates a node of a type owned by the installed edition-2
// extension layer, and every node.transition, is authorized only by explicit
// typed Create and Transition decisions on the typed chain (the base chain
// with the fixed CP7 component, followed by the separately installed rule
// sets; see InstallRuleSet). Such proposals never reach the fixed CP7,
// lifecycle, scoped-create or hierarchy routes, and no other proposal changes
// route or chain. The checker derives every typed
// context from the installed layer, the Writer's images and the tracked
// snapshot; nothing is taken from request input.

// typedTransitionMethod is the typed action route.
const typedTransitionMethod = "node.transition"

// typedMixedHint refuses a proposal that combines an owned-type create with
// anything other than owned-type creates and links between those new nodes
// (the host's generated gate edge).
const typedMixedHint = "mixed typed and ordinary creates are unsupported"

// typedCreateDenied and typedTransitionDenied are the only refusals a typed
// route returns once it depends on stored state or authority facts and until
// the explicit permit decision admits the caller. A missing permit, any other
// non-Allow decision (a failed caveat included), a stored node that is not an
// owned node, an inactive or unregistered project and an unreadable stored
// image all refuse with exactly this hint, so a caller without the permit,
// caveated or not, learns nothing about the node, its type or the project
// registry (the stock CP7 and hierarchy routes are equally uniform). Distinct
// hints remain only for refusals that depend on the request alone, and for
// stored-state refusals of a caller the permit already admitted.
const (
	typedCreateDenied     = "typed create is not permitted"
	typedTransitionDenied = "typed transition is not permitted"
)

type typedRoute uint8

const (
	typedNone typedRoute = iota
	typedCreates
	typedTransition
)

// typedLayers resolves the installed extension layer of an effective project
// once per authorization call.
type typedLayers struct {
	checker *Checker
	byName  map[string]*edition2.Catalog
}

func (l *typedLayers) layer(project string) *edition2.Catalog {
	if l == nil || l.checker == nil || l.checker.ontology == nil {
		return nil
	}
	if layer, ok := l.byName[project]; ok {
		return layer
	}
	layer := l.checker.ontology.Edition2(project)
	if l.byName == nil {
		l.byName = map[string]*edition2.Catalog{}
	}
	l.byName[project] = layer
	return layer
}

// owns reports whether the layer of the effective project governs typ.
func (l *typedLayers) owns(project, typ string) bool {
	_, ok := l.layer(project).Type(typ)
	return ok
}

// authorizeTyped runs before every other authorization route. It reports
// handled=false only for a proposal that is neither node.transition nor an
// owned-type create, so every existing route keeps its exact behavior.
func (c *Checker) authorizeTyped(ctx context.Context, stage port.AuthorizationStage, proposal port.ProposedChange, reader port.SnapshotReader) (bool, error) {
	if proposal.Meta.Method != typedTransitionMethod && proposal.Meta.Action != "" {
		return true, forbidden("a typed action requires node.transition")
	}
	layers := &typedLayers{checker: c}
	switch typedRouteFor(proposal, layers) {
	case typedTransition:
		return true, c.authorizeTypedTransition(ctx, stage, proposal, reader, layers)
	case typedCreates:
		return true, c.authorizeTypedCreates(ctx, stage, proposal, reader, layers)
	default:
		return false, nil
	}
}

// typedRouteFor classifies a proposal. node.transition is always typed. Any
// other proposal is a typed create when one of its bead creates names, or
// proposes an image of, a type the installed layer owns. Without an
// installed layer nothing is decoded and nothing changes route.
func typedRouteFor(proposal port.ProposedChange, layers *typedLayers) typedRoute {
	if proposal.Meta.Method == typedTransitionMethod {
		return typedTransition
	}
	for _, change := range proposal.Changes {
		if change.Resource.Kind != "bead" || change.Op.Kind != model.OpCreate || change.Op.Create == nil {
			continue
		}
		project := typedCreateProject(proposal.Meta, change.Op.Create)
		if layers.layer(project) == nil {
			continue
		}
		if layers.owns(project, change.Op.Create.Type) {
			return typedCreates
		}
		if typ, ok := typedImageType(change.After); ok && layers.owns(project, typ) {
			return typedCreates
		}
	}
	return typedNone
}

// typedCreated is one node an owned-type create proposal introduces.
type typedCreated struct {
	ref     model.Ref
	typ     string
	project string
	links   []string
}

// authorizeTypedCreates requires one explicit Create decision per created
// owned node, for its exact type and registry project. The proposal may hold
// only owned-type creates and links between the nodes it creates. Replay
// re-checks Create for every created node in the stored results against the
// current node and current authority: a receipt is never a grant.
func (c *Checker) authorizeTypedCreates(ctx context.Context, stage port.AuthorizationStage, proposal port.ProposedChange, reader port.SnapshotReader, layers *typedLayers) error {
	if !typedStage(stage) {
		return forbidden("unsupported typed authorization stage")
	}
	if proposal.Meta.Method != "bead.create" && proposal.Meta.Method != "tx.apply" {
		return forbidden("unsupported typed create method")
	}
	if len(proposal.Changes) == 0 || len(proposal.Changes) > 1000 {
		return forbidden("invalid typed create composition")
	}
	if proposal.Meta.Scope != nil || len(proposal.Expect) != 0 {
		return forbidden("typed creates support no scope selector or expectations")
	}
	replay := stage == port.AuthorizeReplay
	created := map[string]*typedCreated{}
	order := make([]string, 0, len(proposal.Changes))
	aliases := map[string]string{}
	for _, change := range proposal.Changes {
		if change.Op.Kind != model.OpCreate {
			continue
		}
		ref, create := change.Resource.Ref, change.Op.Create
		if change.Resource.Kind != "bead" || create == nil || !typedNodeRef(ref) {
			return forbidden("invalid typed create target")
		}
		project := typedCreateProject(proposal.Meta, create)
		if !layers.owns(project, create.Type) {
			return forbidden(typedMixedHint)
		}
		if created[ref.ID] != nil || create.Key != "" && aliases[create.Key] != "" {
			return forbidden("invalid typed create composition")
		}
		if create.Parent != nil || create.Membership != nil {
			return forbidden("typed creates cannot assign a parent or scope membership")
		}
		node := &typedCreated{ref: ref, typ: create.Type}
		if !replay {
			if typedImagePresent(change.Before) {
				return forbidden("typed create requires a new node")
			}
			image, err := typedCreateImage(change.After, ref, create.Type)
			if err != nil {
				return err
			}
			if image.project != project {
				return forbidden("typed create project differs from its operation")
			}
			node.project, node.links = image.project, image.links
		}
		created[ref.ID] = node
		order = append(order, ref.ID)
		if create.Key != "" {
			aliases[create.Key] = ref.ID
		}
	}
	for _, change := range proposal.Changes {
		if change.Op.Kind == model.OpCreate {
			continue
		}
		source := created[change.Resource.Ref.ID]
		if change.Resource.Kind != "bead" || source == nil || change.Op.Kind != model.OpLink || change.Op.Link == nil {
			return forbidden(typedMixedHint)
		}
		if !replay && typedImagePresent(change.Before) {
			return forbidden("typed create requires a new node")
		}
		target, ok := typedLinkTarget(change.Op.Link, aliases)
		if !ok || created[target] == nil || target == source.ref.ID {
			return forbidden(typedMixedHint)
		}
	}
	// Every link a new node carries joins two nodes of this same proposal, so
	// no existing node gains an edge from a typed create permit.
	for _, id := range order {
		for _, target := range created[id].links {
			if created[target] == nil || target == id {
				return forbidden(typedMixedHint)
			}
		}
	}
	if reader == nil {
		return typedUnavailable()
	}
	caller, err := c.callerFor(ctx, proposal.Principal)
	if err != nil {
		return authzError(err)
	}
	s, err := c.load(ctx, typedReader(reader), caller)
	if err != nil {
		return typedUnavailable()
	}
	if s.scopes != nil {
		return forbidden("typed authorization requires an unmarked authority")
	}
	refs := make([]model.Ref, len(order))
	for i, id := range order {
		refs[i] = created[id].ref
	}
	// Absence before publication and presence on replay are tracked reads.
	rows, err := s.snapshot.Get(ctx, refs)
	if err != nil {
		return typedUnavailable()
	}
	if replay {
		if err := typedReplayNodes(rows, order, created, layers, proposal.Meta.Project); err != nil {
			return err
		}
	}
	requests := make([]authz.CheckRequest, 0, len(order))
	for _, id := range order {
		node := created[id]
		project, ok := s.typedProject(node.project)
		if !ok {
			return forbidden(typedCreateDenied)
		}
		requests = append(requests, authz.CheckRequest{
			Caller: caller, Action: authz.Create, Resource: authz.Resource{Kind: authz.Bead, Ref: node.ref}, Method: proposal.Meta.Method,
			Typed: authz.TypedContext{Type: node.typ, Project: project},
		})
	}
	if err := c.checkTyped(ctx, s, requests, typedCreateDenied); err != nil {
		return err
	}
	// Only a caller the permit admitted learns that an identifier is taken.
	if !replay && len(rows) != 0 {
		return forbidden("typed create requires a new node")
	}
	return nil
}

// typedReplayNodes binds every created node of a replayed receipt to its
// current stored image. The current type must still be the created owned
// type; the current project is the scope of the re-checked Create. A missing,
// retyped or unreadable node refuses exactly like a missing permit.
func typedReplayNodes(rows []driver.Record, order []string, created map[string]*typedCreated, layers *typedLayers, requestProject string) error {
	current := make(map[string]driver.Record, len(rows))
	for _, row := range rows {
		if created[row.Ref.ID] == nil {
			return typedUnavailable()
		}
		if _, duplicate := current[row.Ref.ID]; duplicate {
			return typedUnavailable()
		}
		current[row.Ref.ID] = row
	}
	for _, id := range order {
		node := created[id]
		row, ok := current[id]
		if !ok || row.Kind != "bead" {
			return forbidden(typedCreateDenied)
		}
		doc, err := pipeline.DecodeDocument(row.Body)
		if err != nil || doc.ID != id || doc.Type != node.typ || !layers.owns(typedLayerProject(doc.Project, requestProject), doc.Type) {
			return forbidden(typedCreateDenied)
		}
		node.project = doc.Project
	}
	return nil
}

// authorizeTypedTransition requires one explicit Transition decision for the
// stored owned node, its registry project and the declared action, with the
// stored status as source and the action default as target. Before and after
// mutation the stored image must be the Before image and only the status may
// change, to exactly that target. Replay re-checks the decision against the
// current node and current authority.
func (c *Checker) authorizeTypedTransition(ctx context.Context, stage port.AuthorizationStage, proposal port.ProposedChange, reader port.SnapshotReader, layers *typedLayers) error {
	if !typedStage(stage) {
		return forbidden("unsupported typed authorization stage")
	}
	const shape = "node.transition requires exactly one node"
	if len(proposal.Changes) != 1 {
		return forbidden(shape)
	}
	change := proposal.Changes[0]
	ref := change.Resource.Ref
	if change.Resource.Kind != "bead" || !typedNodeRef(ref) {
		return forbidden(shape)
	}
	patch := change.Op.Patch
	if change.Op.Kind != model.OpPatch || patch == nil || len(patch.Fields) != 0 || patch.Name != "" || len(patch.Slug) != 0 ||
		!patch.Target.IsID() || patch.Target.ID != ref.ID {
		return forbidden("node.transition requires one empty patch of its node")
	}
	action := proposal.Meta.Action
	if !authz.ValidID(action) {
		return forbidden("node.transition requires a typed action")
	}
	if proposal.Meta.TargetStatus != nil || proposal.Meta.GateAction != "" || proposal.Meta.Scope != nil {
		return forbidden("node.transition carries only its typed action")
	}
	// An expectation discloses the pre-image only of the node this exact
	// Transition decision admits.
	for _, expect := range proposal.Expect {
		if !typedNodeRef(expect.Ref) || expect.Ref.ID != ref.ID {
			return forbidden("node.transition expectations must target the transitioned node")
		}
	}
	if reader == nil {
		return typedUnavailable()
	}
	caller, err := c.callerFor(ctx, proposal.Principal)
	if err != nil {
		return authzError(err)
	}
	s, err := c.load(ctx, typedReader(reader), caller)
	if err != nil {
		return typedUnavailable()
	}
	if s.scopes != nil {
		return forbidden("typed authorization requires an unmarked authority")
	}
	// From the stored read until the permit decision every refusal is the
	// uniform denial: a missing, unreadable or ordinary node and an inactive
	// or unregistered project look exactly like a missing permit.
	rows, err := s.snapshot.Get(ctx, []model.Ref{ref})
	if err != nil {
		return typedUnavailable()
	}
	if len(rows) != 1 || rows[0].Kind != "bead" || rows[0].Ref.ID != ref.ID {
		return forbidden(typedTransitionDenied)
	}
	stored, err := pipeline.DecodeDocument(rows[0].Body)
	if err != nil || stored.ID != ref.ID {
		return forbidden(typedTransitionDenied)
	}
	layer := layers.layer(typedLayerProject(stored.Project, proposal.Meta.Project))
	if _, owned := layer.Type(stored.Type); !owned {
		return forbidden(typedTransitionDenied)
	}
	project, ok := s.typedProject(stored.Project)
	if !ok {
		return forbidden(typedTransitionDenied)
	}
	from, _ := stored.Fields["status"].(string)
	to := ""
	if declared, ok := layer.Action(stored.Type, action); ok {
		to = declared.Default
	}
	if err := c.checkTyped(ctx, s, []authz.CheckRequest{{
		Caller: caller, Action: authz.Transition, Resource: authz.Resource{Kind: authz.Bead, Ref: ref}, Method: typedTransitionMethod,
		Typed: authz.TypedContext{Type: stored.Type, Project: project, Action: action, FromStatus: from, ToStatus: to},
	}}, typedTransitionDenied); err != nil {
		return err
	}
	// Only a caller the permit admitted reaches the image checks.
	if stage != port.AuthorizeReplay {
		return validateTypedTransitionImages(rows[0], change, to)
	}
	return nil
}

// typedPermissionMembers are the permission-bearing node members.
var typedPermissionMembers = []string{"project", "parent", "owner", "assignee", "type", "labels", "restricted"}

// validateTypedTransitionImages binds a typed transition to the stored node:
// Before is the stored image, no permission-bearing or other member changes,
// the status changes only to the authorized action target, and only the
// request or core set any path (no deputy mutation).
func validateTypedTransitionImages(row driver.Record, change port.Change, target string) error {
	if !typedImagePresent(change.Before) || !typedImagePresent(change.After) {
		return forbidden("node.transition requires its stored and proposed images")
	}
	actual, err := recordImage(row, row.Body)
	if err != nil {
		return forbidden("invalid stored node image")
	}
	before, err := recordImage(row, change.Before)
	if err != nil {
		return forbidden("invalid stored node image")
	}
	if !reflect.DeepEqual(actual.Body, before.Body) {
		return forbidden("stored node image changed during authorization")
	}
	after, err := recordImage(row, change.After)
	if err != nil {
		return forbidden("invalid proposed node image")
	}
	for _, key := range typedPermissionMembers {
		old, had := before.Body[key]
		next, has := after.Body[key]
		if had != has || !reflect.DeepEqual(old, next) {
			return forbidden("permission-bearing reassignment is unsupported: " + key)
		}
	}
	beforeFields, beforeOK := before.Body["fields"].(map[string]any)
	afterFields, afterOK := after.Body["fields"].(map[string]any)
	if !beforeOK || !afterOK {
		return forbidden("invalid typed transition fields")
	}
	if !reflect.DeepEqual(typedWithout(before.Body, "fields", "status"), typedWithout(after.Body, "fields", "status")) ||
		!reflect.DeepEqual(typedWithout(beforeFields, "status"), typedWithout(afterFields, "status")) {
		return forbidden("node.transition may change only the node status")
	}
	for _, status := range [][2]any{{before.Body["status"], after.Body["status"]}, {beforeFields["status"], afterFields["status"]}} {
		if reflect.DeepEqual(status[0], status[1]) {
			continue
		}
		if next, ok := status[1].(string); !ok || target == "" || next != target {
			return forbidden("node.transition status differs from the authorized action target")
		}
	}
	for _, setter := range change.SetBy {
		if setter != "request" && setter != "core" {
			return forbidden("typed transition deputy mutation is unsupported")
		}
	}
	return nil
}

// checkTyped evaluates typed requests on the typed chain. Any decision other
// than Allow refuses the whole proposal with the route's uniform denial. The
// decision's reasons are never the hint: the chain runs only after the stored
// state checks passed, so a reason such as a failed caveat
// (invalid_context_or_caveat) would tell a caveated caller which nodes are
// owned nodes in active projects and which project names are active.
func (c *Checker) checkTyped(ctx context.Context, s *slice, requests []authz.CheckRequest, denied string) error {
	decisions, err := c.typedChain().Check(ctx, s, requests)
	if err != nil {
		return authzError(err)
	}
	if len(decisions) != len(requests) {
		return typedUnavailable()
	}
	for _, decision := range decisions {
		if decision.Effect != authz.Allow {
			return forbidden(denied)
		}
	}
	return nil
}

// typedProject resolves a node's stored project name through the immutable
// registry of the loaded authority facts. A typed decision never invents a
// project scope: an unknown or inactive project denies, and the caller
// refuses it with the same uniform denial as a missing permit, so the
// project registry cannot be enumerated.
func (s *slice) typedProject(name string) (model.Ref, bool) {
	if s != nil && s.scopes == nil && authz.ValidID(name) {
		for _, project := range s.facts.Projects {
			if project.Name == name {
				return project.Ref, project.Active
			}
		}
	}
	return model.Ref{}, false
}

// typedCreateMembers are the only members an unmarked owned-type create image
// may carry: no parent, labels, ownership, assignment, restriction, comments,
// attachments, metadata, lease or lifecycle stamps.
var typedCreateMembers = map[string]bool{"id": true, "type": true, "project": true, "fields": true, "createdAt": true, "links": true}

type typedImage struct {
	project string
	links   []string
}

func typedCreateImage(raw json.RawMessage, ref model.Ref, typ string) (typedImage, error) {
	if !typedImagePresent(raw) {
		return typedImage{}, forbidden("typed create requires its proposed image")
	}
	seen := map[string]bool{}
	unsupported := false
	if err := model.VisitJSONObject(raw, func(name string, _ []byte) error {
		if seen[name] {
			return errors.New("repeated create image member")
		}
		seen[name] = true
		unsupported = unsupported || !typedCreateMembers[name]
		return nil
	}); err != nil {
		return typedImage{}, forbidden("invalid typed create image")
	}
	if unsupported {
		return typedImage{}, forbidden("unsupported typed create assignment")
	}
	doc, err := pipeline.DecodeDocument(raw)
	if err != nil || doc.ID != ref.ID || doc.Type != typ || doc.Parent != nil || len(doc.Labels) != 0 {
		return typedImage{}, forbidden("invalid typed create image")
	}
	image := typedImage{project: doc.Project}
	for _, link := range doc.Links {
		kind, err := link.TargetKind.Normalized()
		if err != nil || kind != "" || !typedNodeRef(link.To) {
			return typedImage{}, forbidden(typedMixedHint)
		}
		image.links = append(image.links, link.To.ID)
	}
	return image, nil
}

// typedLinkTarget resolves a local link target: an ID or the key of a create
// in the same proposal.
func typedLinkTarget(link *model.LinkOp, aliases map[string]string) (string, bool) {
	kind, err := link.TargetKind.Normalized()
	if err != nil || kind != "" {
		return "", false
	}
	if link.To.IsID() {
		return link.To.ID, typedNodeRef(link.To)
	}
	id, ok := aliases[link.To.Key]
	return id, ok && link.To.Validate() == nil
}

// typedCreateProject is the Writer's create project: the operation's
// project, else the request project.
func typedCreateProject(meta model.WriteMeta, create *model.CreateOp) string {
	if create.Project != "" {
		return create.Project
	}
	return meta.Project
}

// typedLayerProject selects the effective catalog: the node's document
// project, else the request project, else the default.
func typedLayerProject(document, request string) string {
	if document != "" {
		return document
	}
	return request
}

func typedImageType(raw json.RawMessage) (string, bool) {
	if !typedImagePresent(raw) {
		return "", false
	}
	var image struct {
		Type string `json:"type"`
	}
	if err := json.Unmarshal(raw, &image); err != nil {
		return "", false
	}
	return image.Type, image.Type != ""
}

// typedImagePresent treats a missing image and the explicit JSON null of a
// detached proposal alike.
func typedImagePresent(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	return len(trimmed) != 0 && !bytes.Equal(trimmed, []byte("null"))
}

func typedNodeRef(ref model.Ref) bool {
	return authz.CanonicalRef(ref) == nil && !strings.Contains(ref.ID, "/")
}

func typedStage(stage port.AuthorizationStage) bool {
	return stage == port.AuthorizeBefore || stage == port.AuthorizeAfter || stage == port.AuthorizeReplay
}

func typedWithout(body map[string]any, keys ...string) map[string]any {
	out := make(map[string]any, len(body))
	for key, value := range body {
		out[key] = value
	}
	for _, key := range keys {
		delete(out, key)
	}
	return out
}

// typedReader memoizes identical successful point reads within one typed
// authorization call, exactly as the hierarchy lifecycle route does. The chain
// observes the same context, ACL, plugins and ontology dependencies for every
// typed request; without the memo a batch of typed decisions would exhaust the
// Writer's bounded event-context snapshot. Every first read, including a miss,
// still joins the tracked commit guard, and nothing outlives the call.
func typedReader(reader port.SnapshotReader) port.SnapshotReader {
	return &hierarchyLifecycleSnapshot{SnapshotReader: reader, reads: map[string][]byte{}}
}

func typedUnavailable() error {
	return &model.Error{Message: "typed authorization source unavailable", Data: model.ErrorData{Code: "authz_unavailable", Retryable: true}}
}
