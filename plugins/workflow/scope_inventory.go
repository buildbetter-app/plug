package workflow

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// ScopeReadyTime supplies the same lease clock as the combined Ready snapshot.
func (p *Provider) ScopeReadyTime() time.Time { return p.now().UTC() }

// CheckScopeNamespace binds an installed provider to the physical namespace
// authenticated by a scope publication. The reader checks its generation in
// the same SQL transaction as the projected membership and ordered rows.
func (p *Provider) CheckScopeNamespace(ctx context.Context, leaseLost <-chan struct{}, storeID driver.StoreID, incarnation, namespace string) error {
	host, ok := p.state.(interface {
		CheckWorkflowNamespace(context.Context, <-chan struct{}, driver.StoreID, string, string) error
	})
	if !ok || leaseLost == nil || p.incarnation != incarnation || namespace != "plugin/"+p.plugin+"/"+p.instance+"/durable" {
		return driver.ErrUnsupported
	}
	return host.CheckWorkflowNamespace(ctx, leaseLost, storeID, incarnation, namespace)
}

// ScopeSourceAdmission comes from the verified import receipt and retained
// archive. A digest obtained from the checkpoint being scanned is not proof.
type ScopeSourceAdmission struct {
	Binding      driver.SourcePlaneProviderCommitV1
	Plan         driver.SourcePlaneImportBindingV1
	OriginSHA256 string
}

type ScopeProviderItem struct {
	ID, Type, Project, Name, Status string
	Generation                      uint64
}

type ScopeSourceRoute struct {
	Source               driver.SourceEntityKey
	TargetKind, TargetID string
	Present              bool
	Route                driver.SourcePlaneRouteV1
	SelectedTargetID     string
}

// ScopeCheckpointInventory contains no principal grants, claims or raw source
// records. Only Items represent present provider-backed nodes. Routes also
// retain physical keys whose active or ordinary targets have disappeared.
type ScopeCheckpointInventory struct {
	Head                                          driver.CoreSnapshotExpectation
	Namespace                                     driver.CheckpointExpectation
	Revision                                      uint64
	CheckpointSHA256, LogicalSHA256, OriginSHA256 string
	PlanDigest, RequestHash                       string
	Items                                         []ScopeProviderItem
	Routes                                        []ScopeSourceRoute
	Partitions                                    []string
	Relations                                     []RelationView
	InventorySHA256                               string `json:",omitempty"`
	// Only cutover scans collect receipt fingerprints.
	LegacyNullReceipts []string `json:"-"`
	// A successful scan or generation-fenced rebind issues this seal.
	// Serialized projections do not retain it.
	verifiedDigest string
	// Indexed by immutable provider ID. CheckpointSHA256 binds the complete
	// original field images, while the
	// exported inventory keeps its historical serialization and digest.
	fields map[string]string
}

func (inv ScopeCheckpointInventory) FieldImage(id string) json.RawMessage {
	raw := inv.fields[id]
	if raw == "" {
		return nil
	}
	return json.RawMessage(raw)
}

func invalidInventory(reason string) error {
	return driver.ErrRestoreBindingMismatch{Field: "scope.workflow." + reason}
}

// ScanScopeCheckpoint is a cold, read-only operation. The caller owns the
// joint reader and authenticates the store ID from the store used to open it.
// All durable lookup and the workflow namespace use that same observation.
func ScanScopeCheckpoint(ctx context.Context, snapshot driver.SourcePlaneSnapshot, head driver.CoreSnapshotExpectation, admission *ScopeSourceAdmission) (ScopeCheckpointInventory, error) {
	return scanScopeCheckpoint(ctx, snapshot, head, admission, false)
}

// ScanScopeCutoverCheckpoint also seals the legacy terminal queue receipts
// on the same checkpoint that supplies the migration's source inventory.
func ScanScopeCutoverCheckpoint(ctx context.Context, snapshot driver.SourcePlaneSnapshot, head driver.CoreSnapshotExpectation, admission *ScopeSourceAdmission) (ScopeCheckpointInventory, error) {
	return scanScopeCheckpoint(ctx, snapshot, head, admission, true)
}

func scanScopeCheckpoint(ctx context.Context, snapshot driver.SourcePlaneSnapshot, head driver.CoreSnapshotExpectation, admission *ScopeSourceAdmission, cutover bool) (ScopeCheckpointInventory, error) {
	var empty ScopeCheckpointInventory
	if err := ctx.Err(); err != nil {
		return empty, err
	}
	if snapshot == nil || head.StoreID == "" || head.Incarnation == "" || head.Head.Validate() != nil {
		return empty, driver.ErrCheckpointConflict
	}
	view := snapshot.Snapshot()
	if view.At == nil || !view.Branch.IsZero() || view.Incarnation != head.Incarnation || view.At.String() != head.Head.String() {
		return empty, driver.ErrCheckpointConflict
	}
	const namespace = driver.SourcePlaneWorkflowNamespaceV1
	cp, err := scopeNamespaceCheckpoint(snapshot, namespace)
	if err != nil {
		return empty, err
	}
	out := ScopeCheckpointInventory{Head: head, Namespace: driver.CheckpointExpectation{StoreID: head.StoreID, Incarnation: head.Incarnation, Key: namespace, Expected: cp.Generation}, CheckpointSHA256: sourceImageHash(cp.Payload)}
	plan, err := verifyScopeAdmission(ctx, snapshot, head, admission)
	if err != nil {
		return empty, err
	}
	var logical json.RawMessage
	switch {
	case admission != nil:
		origin, rev, raw, err := driver.ReadSourcePlaneCheckpointEnvelope(cp)
		if err != nil {
			return empty, err
		}
		if origin != admission.Binding.Origin || cp.Generation < origin.InitialGeneration || rev > cp.Generation {
			return empty, invalidInventory("envelopeOrigin")
		}
		if cp.Generation == origin.InitialGeneration {
			if err := driver.ValidateSourcePlaneInitialCheckpoint(cp, admission.Binding); err != nil {
				return empty, err
			}
		}
		out.Revision, logical = rev, raw
		out.PlanDigest, out.RequestHash = origin.JointPlanDigest, origin.RequestHash
	case cp.Generation == 0:
		if len(cp.Payload) != 0 {
			return empty, driver.ErrCheckpointConflict
		}
	default:
		out.Revision, logical, err = ordinaryScopeEnvelope(cp)
		if err != nil {
			return empty, err
		}
	}
	out.LogicalSHA256 = sourceImageHash(logical)
	state, origin, err := scopeLogicalState(ctx, logical)
	if err != nil {
		return empty, err
	}
	if admission == nil && origin != "" || admission != nil && (origin == "" || origin != admission.OriginSHA256) {
		return empty, invalidInventory("immutableOrigin")
	}
	out.OriginSHA256 = origin
	if cutover {
		for key, receipt := range state.Receipts {
			proof, err := legacyNullReceiptDigest(key, receipt)
			if err != nil {
				return empty, err
			}
			if proof != "" {
				out.LegacyNullReceipts = append(out.LegacyNullReceipts, proof)
			}
		}
		slices.Sort(out.LegacyNullReceipts)
	}
	if err := out.collectScopeGraph(ctx, snapshot, state, plan); err != nil {
		return empty, err
	}
	if err := out.seal(); err != nil {
		return empty, err
	}
	if err := ctx.Err(); err != nil {
		return empty, err
	}
	return out, nil
}

func (inv *ScopeCheckpointInventory) seal() error {
	inv.InventorySHA256 = ""
	encoded, err := json.Marshal(inv)
	if err != nil {
		return err
	}
	inv.InventorySHA256 = sourceImageHash(encoded)
	inv.verifiedDigest = inv.InventorySHA256
	return nil
}

func (inv ScopeCheckpointInventory) detached() ScopeCheckpointInventory {
	inv.Items = slices.Clone(inv.Items)
	inv.Routes = slices.Clone(inv.Routes)
	inv.Partitions = slices.Clone(inv.Partitions)
	inv.Relations = slices.Clone(inv.Relations)
	for i := range inv.Relations {
		relation := &inv.Relations[i]
		relation.Properties = relation.Properties.Clone()
		if relation.Metadata != nil {
			metadata := relation.Metadata.Clone()
			relation.Metadata = &metadata
		}
	}
	inv.LegacyNullReceipts = slices.Clone(inv.LegacyNullReceipts)
	inv.fields = maps.Clone(inv.fields)
	return inv
}

// CacheScopeCheckpointInventory detaches a bounded scan result for retention.
func CacheScopeCheckpointInventory(inv ScopeCheckpointInventory) (ScopeCheckpointInventory, bool) {
	if inv.verifiedDigest == "" || inv.InventorySHA256 != inv.verifiedDigest {
		return ScopeCheckpointInventory{}, false
	}
	if len(inv.Items)+len(inv.Routes)+len(inv.Relations)+len(inv.Partitions)+len(inv.LegacyNullReceipts) > closeCacheItems {
		return ScopeCheckpointInventory{}, false
	}
	encoded, err := json.Marshal(inv)
	if err != nil {
		return ScopeCheckpointInventory{}, false
	}
	size := len(encoded)
	for id, fields := range inv.fields {
		size += len(id) + len(fields)
		if size > closeCacheBytes {
			return ScopeCheckpointInventory{}, false
		}
	}
	if size > closeCacheBytes {
		return ScopeCheckpointInventory{}, false
	}
	return inv.detached(), true
}

// RebindCachedScopeInventory uses a caller-authenticated checkpoint generation
// and commit binding. Durable presence belongs to the projected graph, so it
// is checked again before computing the same seal as the cold scan.
func RebindCachedScopeInventory(ctx context.Context, inv ScopeCheckpointInventory, r driver.Reader, head driver.CoreSnapshotExpectation, namespace driver.CheckpointExpectation) (ScopeCheckpointInventory, error) {
	if err := ctx.Err(); err != nil {
		return ScopeCheckpointInventory{}, err
	}
	view := r.Snapshot()
	if view.At == nil || *view.At != head.Head || !view.Branch.IsZero() || view.Incarnation != head.Incarnation ||
		head.StoreID != inv.Head.StoreID || head.Incarnation != inv.Head.Incarnation || inv.Namespace != namespace {
		return ScopeCheckpointInventory{}, driver.ErrCheckpointConflict
	}
	if err := inv.verifyContents(); err != nil {
		return ScopeCheckpointInventory{}, err
	}
	out := inv.detached()
	out.Head = head
	if err := out.refreshDurablePresence(ctx, r); err != nil {
		return ScopeCheckpointInventory{}, err
	}
	if err := out.seal(); err != nil {
		return ScopeCheckpointInventory{}, err
	}
	return out, ctx.Err()
}

// VerifySnapshot checks both the provenance of the decoded inventory and its
// binding to the caller's immutable joint graph/checkpoint observation.
func (inv ScopeCheckpointInventory) VerifySnapshot(snapshot driver.CheckpointInventory, head driver.CoreSnapshotExpectation) error {
	if snapshot == nil || inv.Head != head || inv.verifiedDigest == "" || inv.InventorySHA256 != inv.verifiedDigest {
		return invalidInventory("inventorySeal")
	}
	view := snapshot.Snapshot()
	if view.At == nil || *view.At != head.Head || !view.Branch.IsZero() || view.Incarnation != head.Incarnation ||
		inv.Namespace.StoreID != head.StoreID || inv.Namespace.Incarnation != head.Incarnation || inv.Namespace.Key != driver.SourcePlaneWorkflowNamespaceV1 {
		return driver.ErrCheckpointConflict
	}
	cp, err := scopeNamespaceCheckpoint(snapshot, inv.Namespace.Key)
	if err != nil {
		return err
	}
	if cp.Generation != inv.Namespace.Expected || sourceImageHash(cp.Payload) != inv.CheckpointSHA256 {
		return driver.ErrCheckpointConflict
	}
	return inv.verifyContents()
}

func (inv ScopeCheckpointInventory) verifyContents() error {
	if inv.verifiedDigest == "" || inv.InventorySHA256 != inv.verifiedDigest {
		return invalidInventory("inventorySeal")
	}
	inv.InventorySHA256 = ""
	encoded, err := json.Marshal(inv)
	if err != nil {
		return err
	}
	if sourceImageHash(encoded) != inv.verifiedDigest {
		return invalidInventory("inventoryContents")
	}
	return nil
}

// Requested-key readers return generation zero for an absent namespace.
// Complete inventory readers list only present keys and reject a lookup of
// any other key. Only their pinned, exhaustive key list can prove absence.
func scopeNamespaceCheckpoint(snapshot driver.SourcePlaneSnapshot, namespace string) (driver.Checkpoint, error) {
	checkpoint, err := snapshot.SourcePlaneCheckpoint(namespace)
	if !errors.Is(err, driver.ErrUnsupported) {
		return checkpoint, err
	}
	inventory, ok := snapshot.(driver.CheckpointInventory)
	if !ok {
		return driver.Checkpoint{}, err
	}
	keys, listErr := inventory.CheckpointKeys()
	if listErr != nil {
		return driver.Checkpoint{}, listErr
	}
	if slices.Contains(keys, namespace) {
		return driver.Checkpoint{}, err
	}
	return driver.Checkpoint{}, nil
}

func verifyScopeAdmission(ctx context.Context, r driver.Reader, head driver.CoreSnapshotExpectation, a *ScopeSourceAdmission) (*driver.SourcePlanePlanV1, error) {
	ref := model.RefByID(driver.SourcePlaneCommitRecordID, model.Natural64(0))
	rows, err := driver.GetNativeHeadRecords(ctx, r, []model.Ref{ref})
	if err != nil {
		return nil, err
	}
	if a == nil && len(rows) == 0 {
		return nil, nil
	}
	if a == nil || len(rows) != 1 || rows[0].Kind != "instance_config" || rows[0].Ref.ID != ref.ID || !rows[0].Ref.Branch.IsZero() {
		return nil, invalidInventory("commitRecord")
	}
	var binding driver.SourcePlaneCommitBindingV1
	if err := json.Unmarshal(rows[0].Body, &binding); err != nil {
		return nil, err
	}
	origin := a.Binding.Origin
	order, err := binding.Revision.Compare(head.Head)
	if err != nil || order > 0 {
		return nil, invalidInventory("commitRevision")
	}
	if binding.Version != driver.SourcePlaneCommitVersionV1 || binding.StoreID != head.StoreID || binding.Incarnation != head.Incarnation ||
		binding.Revision.String() != rows[0].Revision.String() || len(binding.Providers) != 1 || binding.Providers[0] != a.Binding ||
		binding.JointPlanDigest != a.Plan.JointPlanDigest || binding.RequestHash == "" {
		return nil, invalidInventory("commitBinding")
	}
	provider := a.Binding.Provider
	wantOrigin := driver.SourcePlaneOriginBindingV1{
		Version: driver.SourcePlaneOriginVersionV1, JointPlanDigest: binding.JointPlanDigest, RequestHash: binding.RequestHash,
		StoreID: head.StoreID, Incarnation: head.Incarnation, Namespace: driver.SourcePlaneWorkflowNamespaceV1,
		InitialGeneration: 1, LogicalImageSHA256: provider.LogicalImageSHA256, Lifetime: provider.Lifetime,
	}
	if origin != wantOrigin {
		return nil, invalidInventory("boundOrigin")
	}
	plan, err := a.Plan.Plan()
	if err != nil {
		return nil, err
	}
	if len(plan.Providers) != 1 || plan.Providers[0] != provider || provider.Schema != SourceStateSchema || provider.Namespace != origin.Namespace ||
		provider.Alias != Alias || provider.Instance != "default" || provider.Codec != "workflow/json/1" || provider.OriginAdapter != "beads-workflow-origins/1" {
		return nil, invalidInventory("planProvider")
	}
	return &plan, nil
}

// ValidateOrdinaryRestoreCheckpoint admits a present ordinary checkpoint
// using the runtime's typed decoder and compiled edge rules. Return the
// membership checked against the restored spelling registry.
func ValidateOrdinaryRestoreCheckpoint(ctx context.Context, cp driver.Checkpoint, validate EdgeValidator) ([]ScopeProviderItem, error) {
	revision, logical, err := ordinaryScopeEnvelope(cp)
	if err != nil {
		return nil, err
	}
	if revision == 0 || len(logical) == 0 {
		return nil, invalidInventory("missingWorkflowState")
	}
	value, err := decodePinnedWorkflowState(logical)
	if err != nil {
		return nil, err
	}
	if value.Source != nil {
		return nil, invalidInventory("unboundSource")
	}
	if err := validateCheckpointEdges(ctx, value.Items, validate); err != nil {
		return nil, err
	}
	if _, err := checkpointRelations(ctx, value.Items, false); err != nil {
		return nil, err
	}
	return checkpointActiveItems(ctx, value, nil)
}

// An ordinary namespace has no source-origin member. Traverse the physical
// envelope before decoding, so duplicate namespace keys cannot hide state.
func ordinaryScopeEnvelope(cp driver.Checkpoint) (uint64, json.RawMessage, error) {
	if uint64(len(cp.Payload)) > driver.SourcePlaneCheckpointEnvelopeBytes() || !json.Valid(cp.Payload) {
		return 0, nil, invalidInventory("envelope")
	}
	var revision uint64
	var logical json.RawMessage
	valuesSeen := false
	err := model.VisitJSONObject(cp.Payload, func(name string, values []byte) error {
		if name != "values" || valuesSeen {
			return invalidInventory("envelopeMembers")
		}
		valuesSeen = true
		seen := map[string]bool{}
		return model.VisitJSONObject(values, func(key string, entry []byte) error {
			if seen[key] || driver.ValidateCheckpointKey(key) != nil {
				return invalidInventory("namespaceKey")
			}
			seen[key] = true
			var rev uint64
			var value []byte
			hasRevision := false
			err := model.VisitJSONObject(entry, func(field string, raw []byte) error {
				switch {
				case field == "revision" && !hasRevision:
					hasRevision = true
					return json.Unmarshal(raw, &rev)
				case field == "value" && value == nil:
					value = raw
				default:
					return invalidInventory("namespaceEntry")
				}
				return nil
			})
			if err != nil {
				return err
			}
			if !hasRevision || rev == 0 || rev > cp.Generation {
				return invalidInventory("namespaceRevision")
			}
			if key == stateKey {
				revision, logical = rev, value
			}
			return nil
		})
	})
	if err != nil {
		return 0, nil, err
	}
	if !valuesSeen {
		return 0, nil, invalidInventory("namespaceValues")
	}
	return revision, logical, nil
}

// Walk the top-level image, borrowing the immutable source section only to
// hash its original bytes. Do not decode or clone its physical record list.
func scopeLogicalState(ctx context.Context, logical []byte) (persisted, string, error) {
	var value persisted
	if len(logical) == 0 {
		return value, "", nil
	}
	var origin string
	_, _, mutableLimit, _ := driver.SourcePlaneReverseImageLimits()
	seen := map[string]bool{}
	err := model.VisitJSONObject(logical, func(key string, raw []byte) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if strings.EqualFold(key, "items") {
			key = "items"
		}
		if seen[key] {
			return invalidInventory("logicalMembers")
		}
		seen[key] = true
		if key != "source" && uint64(len(raw)) > mutableLimit {
			return driver.SourcePlaneCheckpointSizeError(uint64(len(raw)), mutableLimit, 0)
		}
		switch key {
		case "source":
			origin = sourceImageHash(raw)
		case "runs":
			if bytes.Equal(raw, []byte("null")) {
				return nil
			}
			value.Runs = map[string]runState{}
			return model.VisitJSONObject(raw, func(id string, row []byte) error {
				if _, exists := value.Runs[id]; exists {
					return invalidInventory("duplicateRun")
				}
				var run runState
				if err := json.Unmarshal(row, &run); err != nil {
					return err
				}
				value.Runs[id] = run
				return nil
			})
		case "items":
			return (&checkpointItemSection{dst: &value.Items}).UnmarshalJSON(raw)
		case "receipts":
			return json.Unmarshal(raw, &value.Receipts)
		case "audit":
			return json.Unmarshal(raw, &value.Audit)
		default:
			return invalidInventory("logicalMembers")
		}
		return nil
	})
	if err != nil {
		return persisted{}, "", err
	}
	if !seen["items"] || !seen["runs"] || !seen["receipts"] {
		return persisted{}, "", invalidInventory("logicalSections")
	}
	return value, origin, nil
}

func (out *ScopeCheckpointInventory) collectScopeGraph(ctx context.Context, r driver.Reader, value persisted, plan *driver.SourcePlanePlanV1) error {
	var byID map[string]driver.SourcePlaneEntityV1
	partitions := map[string]bool{}
	if plan != nil {
		byID = map[string]driver.SourcePlaneEntityV1{}
		if err := verifyAdmittedRuns(ctx, value, *plan); err != nil {
			return err
		}
		for _, entity := range plan.Entities {
			byID[entity.TargetID] = entity
			partitions[entity.Source.Project] = true
		}
		for _, origin := range plan.Origins {
			if origin.Project != "" {
				partitions[origin.Project] = true
			}
		}
	}
	items, err := checkpointActiveItems(ctx, value, byID)
	if err != nil {
		return err
	}
	// CheckpointSHA256 binds the complete original field image of every admitted
	// item, so the cold scan keeps each one beside the exported inventory.
	for _, item := range items {
		fields, err := json.Marshal(value.Items[item.ID].Fields)
		if err != nil {
			return err
		}
		if out.fields == nil {
			out.fields = map[string]string{}
		}
		out.fields[item.ID] = string(fields)
	}
	out.Items = items
	relations, err := checkpointRelations(ctx, value.Items, true)
	if err != nil {
		return err
	}
	out.Relations = relations
	if plan != nil {
		for _, e := range plan.Entities {
			out.Routes = append(out.Routes, ScopeSourceRoute{Source: e.Source, TargetKind: e.TargetKind, TargetID: e.TargetID, Route: e.Route})
		}
	}
	for project := range partitions {
		out.Partitions = append(out.Partitions, project)
	}
	sort.Strings(out.Partitions)
	return out.refreshDurablePresence(ctx, r)
}

func (out *ScopeCheckpointInventory) refreshDurablePresence(ctx context.Context, r driver.Reader) error {
	active := make(map[string]bool, len(out.Items))
	for _, item := range out.Items {
		active[item.ID] = true
	}
	durable := map[string]bool{}
	for _, route := range out.Routes {
		if route.TargetKind == "bead" {
			durable[route.TargetID] = false
		}
	}
	for _, relation := range out.Relations {
		if !workflowTarget(model.Ref{ID: relation.From}) {
			durable[relation.From] = false
		}
		if !workflowTarget(relation.To) {
			durable[relation.To.ID] = false
		}
	}
	if err := scopeDurablePresence(ctx, r, durable); err != nil {
		return err
	}
	for _, relation := range out.Relations {
		if !workflowTarget(model.Ref{ID: relation.From}) && !durable[relation.From] || !workflowTarget(relation.To) && !durable[relation.To.ID] {
			return invalidInventory("danglingRelation")
		}
	}
	for i := range out.Routes {
		route := &out.Routes[i]
		route.Present = active[route.TargetID] || durable[route.TargetID]
		route.SelectedTargetID = ""
		if active[route.Route.ActiveTargetID] {
			route.SelectedTargetID = route.Route.ActiveTargetID
		} else if durable[route.Route.DurableTargetID] {
			route.SelectedTargetID = route.Route.DurableTargetID
		}
	}
	return nil
}

func checkpointActiveItems(ctx context.Context, value persisted, byID map[string]driver.SourcePlaneEntityV1) ([]ScopeProviderItem, error) {
	// Members remain present even when closed until their run retires.
	members := map[string]string{}
	for id, run := range value.Runs {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if id != run.ID || !strings.HasPrefix(id, "workflow:run/") || run.State != "active" || len(run.ItemIDs) == 0 || run.Project == "" || run.Owner.Project != run.Project || run.Owner.Principal == "" {
			return nil, invalidInventory("run")
		}
		for _, itemID := range run.ItemIDs {
			item, ok := value.Items[itemID]
			if !ok || members[itemID] != "" || item.RunID != id || item.Project != run.Project || item.Owner != run.Owner {
				return nil, invalidInventory("runMembers")
			}
			members[itemID] = id
		}
	}
	var items []ScopeProviderItem
	for id, item := range value.Items {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if id != item.ID || !workflowTarget(model.Ref{ID: id}) || members[id] == "" || strings.TrimSpace(item.Type) == "" || strings.TrimSpace(item.Title) == "" || (item.Status != "open" && item.Status != "closed" && (item.Status != "claimed" || item.Claim == nil)) {
			return nil, invalidInventory("item")
		}
		if byID != nil {
			e, ok := byID[id]
			if !ok || e.TargetKind != "workflow:item" || item.Project != e.Source.Project || item.Label != e.Source.ID {
				return nil, invalidInventory("itemSource")
			}
		}
		items = append(items, ScopeProviderItem{ID: id, Type: item.Type, Project: item.Project, Name: item.Title, Status: item.Status, Generation: item.Generation})
	}
	sort.Slice(items, func(i, j int) bool { return items[i].ID < items[j].ID })
	return items, nil
}

// Source run ownership and the physical member-to-run mapping came from the
// admitted plan. Closing or retiring members can shrink a run; it cannot
// move a still-present item to another run or change the imported owner.
func verifyAdmittedRuns(ctx context.Context, state persisted, plan driver.SourcePlanePlanV1) error {
	principals := make(map[string]model.PrincipalRef)
	for _, declaration := range plan.Principals {
		if declaration.UnverifiedOriginOnly {
			continue
		}
		var principal model.PrincipalRef
		if err := json.Unmarshal(declaration.PrincipalJSON, &principal); err != nil {
			return err
		}
		principals[declaration.Key] = principal
	}
	runForSource := make(map[driver.SourceEntityKey]string)
	for _, declared := range plan.Runs {
		if err := ctx.Err(); err != nil {
			return err
		}
		run, present := state.Runs[declared.TargetID]
		if !present {
			continue
		}
		principal := principals[declared.PrincipalKey]
		key, err := driver.PrincipalKey(principal)
		want := ownerState{Principal: key, Agent: effectiveAgent(principal, model.WriteMeta{}), Project: declared.Project}
		if err != nil || run.Owner != want || run.Project != declared.Project {
			return invalidInventory("sourceRunOwner")
		}
		for _, member := range declared.Members {
			runForSource[member] = declared.TargetID
		}
	}
	for _, entity := range plan.Entities {
		if item, present := state.Items[entity.TargetID]; present && item.RunID != runForSource[entity.Source] {
			return invalidInventory("sourceRunMembership")
		}
	}
	return nil
}

// A scope migration inventories durable endpoints and requires a unique index
// entry for each relation. Ordinary runtime checkpoints can retain parallel
// property-free links and references to absent ordinary nodes.
func checkpointRelations(ctx context.Context, items map[string]itemState, scopeInventory bool) ([]RelationView, error) {
	type occurrence struct {
		edge    relationState
		out, in bool
	}
	edges := map[string]occurrence{}
	var parents []relationState
	for id, item := range items {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		parentRepresented := false
		for side, links := range [][]relationState{item.Links, item.Inbound} {
			for _, link := range links {
				if link.From == link.To.ID || side == 0 && link.From != id || side == 1 && link.To.ID != id {
					return nil, invalidInventory("relationOwner")
				}
				if err := validateRelation(RelationSpec{To: link.To, Kind: link.Kind, Properties: link.Properties, Metadata: link.Metadata}); err != nil {
					return nil, err
				}
				k := relationKey(link)
				fact := edges[k]
				if side == 0 {
					if fact.out && (scopeInventory || len(link.Properties) != 0) {
						return nil, invalidInventory("duplicateOutgoing")
					}
					fact.out = true
					if link.Kind == "parent-child" && sameRef(&link.To, item.Parent) {
						parentRepresented = true
					}
				} else {
					if fact.in && (scopeInventory || len(link.Properties) != 0) {
						return nil, invalidInventory("duplicateIncoming")
					}
					fact.in = true
				}
				fact.edge = link
				edges[k] = fact
			}
		}
		if item.Parent != nil && !parentRepresented {
			if err := validateRef(*item.Parent); err != nil {
				return nil, err
			}
			if id == item.Parent.ID {
				return nil, invalidInventory("selfParent")
			}
			link := relationState{From: id, To: *item.Parent, Kind: "parent-child"}
			// Parent is its own canonical field; it has no inbound index.
			parents = append(parents, link)
		}
	}
	for _, fact := range edges {
		if fact.out != workflowTarget(model.Ref{ID: fact.edge.From}) || fact.in != workflowTarget(fact.edge.To) {
			return nil, invalidInventory("relationMirror")
		}
	}
	for _, parent := range parents {
		edges[relationKey(parent)] = occurrence{edge: parent}
	}
	keys := make([]string, 0, len(edges))
	for k, fact := range edges {
		for _, id := range []string{fact.edge.From, fact.edge.To.ID} {
			if workflowTarget(model.Ref{ID: id}) {
				if _, ok := items[id]; !ok {
					return nil, invalidInventory("missingWorkflowEndpoint")
				}
			}
		}
		keys = append(keys, k)
	}
	if !scopeInventory {
		return nil, nil
	}
	sort.Strings(keys)
	var relations []RelationView
	for _, k := range keys {
		relations = append(relations, relationView(edges[k].edge))
	}
	return relations, nil
}

func scopeDurablePresence(ctx context.Context, r driver.Reader, ids map[string]bool) error {
	names := make([]string, 0, len(ids))
	for id := range ids {
		names = append(names, id)
	}
	sort.Strings(names)
	const batchSize = 128
	for start := 0; start < len(names); start += batchSize {
		if err := ctx.Err(); err != nil {
			return err
		}
		batch := names[start:min(start+batchSize, len(names))]
		refs := make([]model.Ref, len(batch))
		for i, id := range batch {
			refs[i] = model.Ref{ID: id}
		}
		rows, err := driver.GetNativeHeadRecords(ctx, r, refs)
		if err != nil {
			return err
		}
		for _, row := range rows {
			if _, ok := slices.BinarySearch(batch, row.Ref.ID); !ok || ids[row.Ref.ID] || !row.Ref.Branch.IsZero() || row.Kind != "bead" {
				return invalidInventory("durableTarget")
			}
			ids[row.Ref.ID] = true
		}
	}
	return nil
}
