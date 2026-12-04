package ontology

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/buildbetter-app/plugs/internal/core/ontology/edition2"
)

// Edition1Provenance supplies trusted predecessor metadata when lowering an
// edition-1 Document or Snapshot into Edition 2 (Format G without Profile I).
type Edition1Provenance struct {
	SourceEdition        string
	FieldEpoch           string
	SourceSnapshotDigest string
	LegacyGateIndicators bool
}

// LowerToEdition2 lowers a validated edition-1 Document (U0, U1, D, N, or P)
// into a compiled Format-G *edition2.Catalog with trusted compatibility
// bindings. It expands scope_types.active.status_categories into exact literal
// status_in arrays for this document's effective workflows (skipping archived
// statuses and preserving empty sets).
func LowerToEdition2(doc Document, provenance Edition1Provenance) (*edition2.Catalog, error) {
	if err := validateProvenance(provenance); err != nil {
		return nil, err
	}
	snap, problems := Compile(doc, nil, nil)
	if len(problems) != 0 {
		return nil, fmt.Errorf("edition-1 source compile failed: %v", problems)
	}
	effectiveDoc := snap.base.document
	raw, compat, err := lowerEffectiveDocument(effectiveDoc, provenance, snap.Digest())
	if err != nil {
		return nil, err
	}
	return edition2.CompileGWithCompatibility(raw, compat)
}

// LowerSnapshotToEdition2 lowers an entire compiled edition-1 Snapshot (base
// plus every overlay) into a compiled Format-G *edition2.Envelope. Every
// effective overlay's scope_types expand status_categories against that
// overlay's actual target workflow (even when statuses or workflows are
// renamed or empty).
func LowerSnapshotToEdition2(snap Snapshot, provenance Edition1Provenance) (*edition2.Envelope, error) {
	if provenance.FieldEpoch == "" {
		if snap.MigrationRevision() != "" {
			provenance.FieldEpoch = "marked"
		} else {
			provenance.FieldEpoch = "unmarked"
		}
	}
	if err := validateProvenance(provenance); err != nil {
		return nil, err
	}
	if provenance.SourceSnapshotDigest == "" {
		provenance.SourceSnapshotDigest = snap.Digest()
	}
	baseRaw, baseCompat, err := lowerEffectiveDocument(snap.base.document, provenance, provenance.SourceSnapshotDigest)
	if err != nil {
		return nil, fmt.Errorf("lower base: %w", err)
	}
	envDoc := map[string]any{
		"format": edition2.Format,
		"base":   json.RawMessage(baseRaw),
	}
	envCompat := &edition2.EnvelopeCompatibility{
		Base:                 baseCompat,
		SourceSnapshotDigest: provenance.SourceSnapshotDigest,
	}
	overlayKeys := keys(snap.projects)
	if len(overlayKeys) > 0 {
		overlaysRaw := make(map[string]json.RawMessage, len(overlayKeys))
		envCompat.Overlays = make(map[string]*edition2.Compatibility, len(overlayKeys))
		for _, key := range overlayKeys {
			ovRaw, ovCompat, err := lowerEffectiveDocument(snap.projects[key].document, provenance, provenance.SourceSnapshotDigest)
			if err != nil {
				return nil, fmt.Errorf("lower overlay %q: %w", key, err)
			}
			// Remove base-only allocator from overlay patch (overlays inherit
			// base allocator automatically).
			patchRaw, err := stripOverlayBaseOnly(ovRaw)
			if err != nil {
				return nil, fmt.Errorf("prepare overlay %q patch: %w", key, err)
			}
			overlaysRaw[key] = patchRaw
			envCompat.Overlays[key] = ovCompat
		}
		envDoc["overlays"] = overlaysRaw
	}
	encoded, err := json.Marshal(envDoc)
	if err != nil {
		return nil, fmt.Errorf("encode lowered envelope: %w", err)
	}
	return edition2.CompileEnvelopeGWithCompatibility(encoded, envCompat)
}

func validateProvenance(p Edition1Provenance) error {
	switch p.SourceEdition {
	case "U0", "U1", "D", "N", "P":
	default:
		return fmt.Errorf("unsupported edition-1 source_edition %q", p.SourceEdition)
	}
	switch p.FieldEpoch {
	case "unmarked", "marked":
	default:
		return fmt.Errorf("unsupported edition-1 field_epoch %q", p.FieldEpoch)
	}
	return nil
}

func stripOverlayBaseOnly(raw []byte) (json.RawMessage, error) {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil {
		return nil, err
	}
	delete(obj, "allocator")
	encoded, err := json.Marshal(obj)
	if err != nil {
		return nil, err
	}
	return json.RawMessage(encoded), nil
}

func lowerEffectiveDocument(doc Document, provenance Edition1Provenance, snapshotDigest string) ([]byte, *edition2.Compatibility, error) {
	sourceBytes, err := json.Marshal(doc)
	if err != nil {
		return nil, nil, err
	}
	compat := &edition2.Compatibility{
		SourceEdition:        provenance.SourceEdition,
		FieldEpoch:           provenance.FieldEpoch,
		SourceDigest:         canonicalSHA256(sourceBytes),
		SourceSnapshotDigest: snapshotDigest,
		LegacyGateIndicators: provenance.LegacyGateIndicators,
		Statuses:             make(map[string]edition2.StatusProvenance, len(doc.Statuses)),
		Workflows:            make(map[string]edition2.LegacyWorkflow, len(doc.Workflows)),
		Types:                make(map[string]edition2.LegacyType, len(doc.Types)),
	}
	if len(doc.GateKinds) > 0 {
		compat.GateKinds = make(map[string]edition2.LegacyGateKind, len(doc.GateKinds))
		for _, gk := range keys(doc.GateKinds) {
			g := doc.GateKinds[gk]
			var params map[string]any
			if len(g.Params) > 0 {
				rawParams, pErr := json.Marshal(g.Params)
				if pErr != nil {
					return nil, nil, pErr
				}
				dec := json.NewDecoder(bytes.NewReader(rawParams))
				dec.UseNumber()
				if pErr := dec.Decode(&params); pErr != nil {
					return nil, nil, pErr
				}
			}
			compat.GateKinds[gk] = edition2.LegacyGateKind{
				Resolver:  g.Resolver,
				Count:     g.Count,
				Timeout:   g.Timeout,
				OnTimeout: g.OnTimeout,
				Params:    params,
				Archived:  g.Archived,
			}
		}
	}

	out := map[string]any{
		"format": edition2.Format,
	}

	if doc.Allocator != nil {
		out["allocator"] = map[string]any{
			"default_prefix":  doc.Allocator.DefaultPrefix,
			"id_shape":        doc.Allocator.IDShape,
			"id_min_length":   doc.Allocator.IDMinLength,
			"prefix_resolver": doc.Allocator.PrefixResolver,
		}
	}

	statuses := make(map[string]any, len(doc.Statuses))
	for _, sk := range keys(doc.Statuses) {
		s := doc.Statuses[sk]
		entry := map[string]any{"name": s.Name}
		if s.Archived {
			entry["archived"] = true
		}
		statuses[sk] = entry
		compat.Statuses[sk] = edition2.StatusProvenance{
			Category: string(s.Category),
			Outcome:  string(s.Outcome),
		}
	}
	out["statuses"] = statuses

	guards := map[string]any{}
	workflows := make(map[string]any, len(doc.Workflows))
	for _, wk := range keys(doc.Workflows) {
		w := doc.Workflows[wk]
		sets := lowerStockSets(w.Statuses, doc.Statuses)
		wfObj := map[string]any{
			"statuses":   w.Statuses,
			"initial":    w.Initial,
			"state_sets": sets,
		}
		if w.Archived {
			wfObj["archived"] = true
		}
		if len(w.ReadyOrder) > 0 {
			wfObj["ready_order"] = lowerSortFields(w.ReadyOrder)
		}
		compat.Workflows[wk] = edition2.LegacyWorkflow{
			Methods:    lowerStockMethods(w),
			ReadyOrder: lowerSortFields(w.ReadyOrder),
		}

		if len(w.Slots) > 0 {
			actions := make(map[string]any, len(w.Slots))
			for _, slot := range keys(w.Slots) {
				to := w.Slots[slot]
				from := w.Statuses
				targets := []string{to}
				switch slot {
				case Claim:
					if len(sets["ready"]) > 0 {
						from = sets["ready"]
					}
				case Close:
					targets = filterStatuses(sets["success"], func(s string) bool { return !doc.Statuses[s].Archived })
				case Reopen:
					targets = filterStatuses(sets["ready"], func(s string) bool { return !doc.Statuses[s].Archived })
				case Cancel, Fail, Defer:
				default:
					return nil, nil, fmt.Errorf("workflows.%s.slots.%s: unsupported slot", wk, slot)
				}
				actObj := map[string]any{
					"default": to,
					"targets": targets,
					"from":    from,
				}
				if effects := lowerSlotEffects(slot); len(effects) > 0 {
					actObj["effects"] = effects
				}
				actions[string(slot)] = actObj
			}
			wfObj["actions"] = actions
		}

		if len(w.Transitions) > 0 {
			tgList := make([]any, 0, len(w.Transitions))
			for i, rule := range w.Transitions {
				rObj := map[string]any{"to": rule.To}
				if len(rule.From) > 0 {
					rObj["from"] = rule.From
				}
				if len(rule.Guards) > 0 {
					guardIDs := make([]string, 0, len(rule.Guards))
					for j, g := range rule.Guards {
						id := fmt.Sprintf("rule_%s_%d_%d", wk, i, j)
						pred, err := lowerGuard(g)
						if err != nil {
							return nil, nil, fmt.Errorf("workflows.%s.transitions[%d].guards[%d]: %w", wk, i, j, err)
						}
						guards[id] = pred
						guardIDs = append(guardIDs, id)
					}
					rObj["guards"] = guardIDs
				}
				tgList = append(tgList, rObj)
			}
			wfObj["target_guards"] = tgList
		}
		workflows[wk] = wfObj
	}
	out["workflows"] = workflows
	if len(guards) > 0 {
		out["guards"] = guards
	}

	typesMap := make(map[string]any, len(doc.Types))
	for _, tk := range keys(doc.Types) {
		t := doc.Types[tk]
		tObj := map[string]any{
			"name":     t.Name,
			"workflow": t.Workflow,
		}
		if t.Archived {
			tObj["archived"] = true
		}
		if len(t.Fields) > 0 {
			fMap := make(map[string]any, len(t.Fields))
			for _, fk := range keys(t.Fields) {
				fMap[fk] = lowerField(t.Fields[fk])
			}
			tObj["fields"] = fMap
		}
		if len(t.ReadyOrder) > 0 {
			tObj["ready_order"] = lowerSortFields(t.ReadyOrder)
		}
		typesMap[tk] = tObj
		var readyElig *bool
		if t.ReadyEligible != nil {
			v := *t.ReadyEligible
			readyElig = &v
		}
		compat.Types[tk] = edition2.LegacyType{
			ReadyEligible: readyElig,
			ReadyOrder:    lowerSortFields(t.ReadyOrder),
		}
	}
	out["types"] = typesMap

	if len(doc.EdgeKinds) > 0 {
		ekMap := make(map[string]any, len(doc.EdgeKinds))
		for _, ek := range keys(doc.EdgeKinds) {
			edge := doc.EdgeKinds[ek]
			name := edge.Name
			if name == "" {
				name = ek
			}
			eObj := map[string]any{"name": name}
			if edge.Archived {
				eObj["archived"] = true
			}
			if len(edge.Properties) > 0 {
				pMap := make(map[string]any, len(edge.Properties))
				for _, pk := range keys(edge.Properties) {
					pMap[pk] = lowerField(edge.Properties[pk])
				}
				eObj["properties"] = pMap
			}
			if len(edge.Indexes) > 0 {
				eObj["indexes"] = lowerEdgeIndexes(edge.Indexes)
			}
			ekMap[ek] = eObj
		}
		out["edge_kinds"] = ekMap
	}

	if len(doc.ScopeTypes) > 0 {
		stMap := make(map[string]any, len(doc.ScopeTypes))
		compat.ScopeCategoryProvenance = make(map[string][]string, len(doc.ScopeTypes))
		for _, sk := range keys(doc.ScopeTypes) {
			st := doc.ScopeTypes[sk]
			statusIn := []string{}
			if targetType, ok := doc.Types[st.NodeType]; ok {
				if targetWf, ok := doc.Workflows[targetType.Workflow]; ok {
					for _, statusKey := range targetWf.Statuses {
						s := doc.Statuses[statusKey]
						if !s.Archived && slices.Contains(st.Active.StatusCategories, s.Category) {
							statusIn = append(statusIn, statusKey)
						}
					}
				}
			}
			stObj := map[string]any{
				"node_type": st.NodeType,
				"active":    map[string]any{"status_in": statusIn},
			}
			if st.Archived {
				stObj["archived"] = true
			}
			stMap[sk] = stObj
			cats := make([]string, len(st.Active.StatusCategories))
			for i, c := range st.Active.StatusCategories {
				cats[i] = string(c)
			}
			compat.ScopeCategoryProvenance[sk] = cats
		}
		out["scope_types"] = stMap
	}

	if len(doc.ScopeRelations) > 0 {
		srMap := make(map[string]any, len(doc.ScopeRelations))
		for _, rk := range keys(doc.ScopeRelations) {
			sr := doc.ScopeRelations[rk]
			activeCard := map[string]any{"min": sr.Membership.Active.Min}
			if sr.Membership.Active.Max != nil {
				activeCard["max"] = *sr.Membership.Active.Max
			}
			overlay := map[string]any{"mode": sr.Membership.Overlay.Mode}
			if sr.Membership.Overlay.Property != "" {
				overlay["property"] = sr.Membership.Overlay.Property
				overlay["equals"] = sr.Membership.Overlay.Equals
			}
			memObj := map[string]any{
				"active":  activeCard,
				"overlay": overlay,
			}
			if sr.Membership.AllowNestedScopes {
				memObj["allow_nested_scopes"] = true
			}
			if len(sr.Membership.Predicates) > 0 {
				preds := make([]any, len(sr.Membership.Predicates))
				for i, p := range sr.Membership.Predicates {
					pObj := map[string]any{
						"property": p.Property,
						"equals":   p.Equals,
						"min":      p.Min,
					}
					if p.Max != nil {
						pObj["max"] = *p.Max
					}
					preds[i] = pObj
				}
				memObj["predicates"] = preds
			}
			srObj := map[string]any{
				"edge_kind":          sr.EdgeKind,
				"directed":           sr.Directed,
				"source_types":       sr.SourceTypes,
				"target_scope_types": sr.TargetScopeTypes,
				"membership":         memObj,
			}
			if sr.Archived {
				srObj["archived"] = true
			}
			if len(sr.Indexes) > 0 {
				srObj["indexes"] = lowerEdgeIndexes(sr.Indexes)
			}
			srMap[rk] = srObj
		}
		out["scope_relations"] = srMap
	}

	raw, err := json.Marshal(out)
	if err != nil {
		return nil, nil, err
	}
	return raw, compat, nil
}

func lowerField(f Field) map[string]any {
	m := map[string]any{"type": f.Type}
	if len(f.Values) > 0 {
		m["values"] = f.Values
	}
	if f.Required {
		m["required"] = true
	}
	if f.Default != nil {
		m["default"] = f.Default
	}
	if f.Minimum != nil {
		m["minimum"] = *f.Minimum
	}
	if f.Maximum != nil {
		m["maximum"] = *f.Maximum
	}
	if f.Owner != "" {
		m["owner"] = f.Owner
	}
	return m
}

func lowerEdgeIndexes(indexes []EdgePropertyIndex) []any {
	out := make([]any, len(indexes))
	for i, idx := range indexes {
		m := map[string]any{"name": idx.Name}
		if len(idx.Key) > 0 {
			m["key"] = idx.Key
		}
		if len(idx.Predicate) > 0 {
			m["predicate"] = idx.Predicate
		}
		if len(idx.Include) > 0 {
			m["include"] = idx.Include
		}
		if idx.Property != "" {
			m["property"] = idx.Property
		}
		out[i] = m
	}
	return out
}

func lowerSortFields(fields []SortField) []edition2.SortField {
	if len(fields) == 0 {
		return nil
	}
	out := make([]edition2.SortField, len(fields))
	for i, sf := range fields {
		out[i] = edition2.SortField{Field: sf.Field, Direction: sf.Direction}
	}
	return out
}

func lowerGuard(g Guard) (map[string]any, error) {
	switch g.Kind {
	case NotTemplate:
		return map[string]any{"op": string(edition2.OpNotTemplate)}, nil
	case NoOpenChildren:
		return map[string]any{"op": string(edition2.OpNoOpenChildren)}, nil
	case NoOpenBlockers:
		return map[string]any{"op": string(edition2.OpNoOpenBlockers)}, nil
	case Permission:
		return map[string]any{"op": string(edition2.OpPermission)}, nil
	case FieldEquals:
		return map[string]any{
			"op":    string(edition2.OpFieldEquals),
			"path":  g.Field,
			"value": g.Value,
		}, nil
	case FieldsRequired:
		if len(g.Fields) == 1 {
			return map[string]any{"op": string(edition2.OpFieldPresent), "path": "fields." + g.Fields[0]}, nil
		}
		args := make([]any, len(g.Fields))
		for i, f := range g.Fields {
			args[i] = map[string]any{"op": string(edition2.OpFieldPresent), "path": "fields." + f}
		}
		return map[string]any{"op": string(edition2.OpAllOf), "args": args}, nil
	case EvidenceRequired:
		return map[string]any{"op": string(edition2.OpEvidence), "kinds": g.Kinds}, nil
	case GatesResolved:
		kinds := make([]string, len(g.Kinds))
		for i, k := range g.Kinds {
			kinds[i] = "gate_" + k
		}
		return map[string]any{"op": string(edition2.OpEvidence), "kinds": kinds}, nil
	default:
		return nil, fmt.Errorf("unsupported guard kind %q", g.Kind)
	}
}

func filterStatuses(list []string, accept func(string) bool) []string {
	out := []string{}
	for _, s := range list {
		if accept(s) {
			out = append(out, s)
		}
	}
	return out
}

func lowerStockSets(statusKeys []string, statuses map[string]Status) map[string][]string {
	return map[string][]string{
		"ready":    filterStatuses(statusKeys, func(k string) bool { return statuses[k].Category.ReadyEligible() }),
		"started":  filterStatuses(statusKeys, func(k string) bool { return statuses[k].Category.Started() }),
		"terminal": filterStatuses(statusKeys, func(k string) bool { return statuses[k].Category.Terminal() }),
		"success":  filterStatuses(statusKeys, func(k string) bool { return statuses[k].Category.Completed() && statuses[k].Outcome == Success }),
		"failure":  filterStatuses(statusKeys, func(k string) bool { return statuses[k].Category == Completed && statuses[k].Outcome == Failure }),
		"backlog":  filterStatuses(statusKeys, func(k string) bool { return statuses[k].Category.Backlog() }),
		"create":   filterStatuses(statusKeys, func(k string) bool { return !statuses[k].Archived && !statuses[k].Category.Terminal() }),
	}
}

func lowerSlotEffects(slot Slot) []edition2.Effect {
	switch slot {
	case Claim:
		return []edition2.Effect{
			{Op: edition2.EffectStampStart, When: edition2.WhenChanged},
			{Op: edition2.EffectClearClose, When: edition2.WhenChanged},
			{Op: edition2.EffectAcquireLease, When: edition2.WhenChanged},
		}
	case Close:
		return []edition2.Effect{
			{Op: edition2.EffectRecordFirstReason, When: edition2.WhenFirstSuccess},
			{Op: edition2.EffectAppendCloseComment, When: edition2.WhenNewReason},
			{Op: edition2.EffectStampClose, When: edition2.WhenFirstSuccess},
			{Op: edition2.EffectReleaseLease, When: edition2.WhenAdmitted},
		}
	case Fail, Cancel:
		return []edition2.Effect{
			{Op: edition2.EffectStampClose, When: edition2.WhenChanged},
			{Op: edition2.EffectReleaseLease, When: edition2.WhenAdmitted},
		}
	case Reopen, Defer:
		return []edition2.Effect{
			{Op: edition2.EffectClearReason, When: edition2.WhenChanged},
			{Op: edition2.EffectClearClose, When: edition2.WhenChanged},
			{Op: edition2.EffectReleaseLease, When: edition2.WhenAdmitted},
		}
	default:
		return nil
	}
}

func lowerStockMethods(w Workflow) map[string]edition2.MethodBinding {
	ordinary := func(slot Slot) edition2.MethodBinding {
		return edition2.MethodBinding{
			Action:    string(slot),
			Selector:  edition2.MethodSelectorDefaultOnly,
			SameState: edition2.SameStateRefuse,
			Blockers:  edition2.BlockersDirect,
			Children:  edition2.ChildrenDurable,
		}
	}
	methods := map[string]edition2.MethodBinding{
		"bead.create": {
			Action:    "",
			Selector:  edition2.MethodSelectorExactCreate,
			SameState: edition2.SameStateInitial,
			Blockers:  edition2.BlockersDirect,
			Children:  edition2.ChildrenDurable,
		},
	}
	for slot := range w.Slots {
		methods[methodForSlot(slot)] = ordinary(slot)
	}
	if _, ok := w.Slots[Claim]; ok {
		claim := ordinary(Claim)
		claim.Blockers = edition2.BlockersDirectAndReadyAncestors
		claim.SameState = edition2.SameStateSameHolderAdapter
		methods["bead.claim"] = claim
		methods["bead.claimNext"] = claim
	}
	if _, ok := w.Slots[Close]; ok {
		cl := ordinary(Close)
		cl.Selector = edition2.MethodSelectorExactAction
		cl.SameState = edition2.SameStateGuardedSettlement
		cl.Children = edition2.ChildrenDurableAndProvider
		methods["bead.close"] = cl
	}
	if _, ok := w.Slots[Reopen]; ok {
		reopen := ordinary(Reopen)
		reopen.Selector = edition2.MethodSelectorExactAction
		methods["bead.reopen"] = reopen
		methods["bead.release"] = ordinary(Reopen)
	}
	return methods
}

// ReconstructEdition1Document reconstructs the canonical edition-1 Document
// from a lowered Format-G *edition2.Catalog using its Compatibility provenance.
func ReconstructEdition1Document(cat *edition2.Catalog) (Document, error) {
	if cat == nil || cat.Compatibility == nil {
		return Document{}, fmt.Errorf("cannot reconstruct edition-1 document without compatibility provenance")
	}
	compat := cat.Compatibility
	out := Document{
		Statuses:  make(map[string]Status, len(cat.Statuses)),
		Workflows: make(map[string]Workflow, len(cat.Workflows)),
		Types:     make(map[string]Type, len(cat.Types)),
	}
	if cat.Allocator != nil {
		alloc := &Allocator{
			IDShape:        cat.Allocator.IDShape,
			IDMinLength:    cat.Allocator.IDMinLength,
			PrefixResolver: cat.Allocator.PrefixResolver,
		}
		if cat.Allocator.DefaultPrefix != nil {
			p := *cat.Allocator.DefaultPrefix
			alloc.DefaultPrefix = &p
		}
		out.Allocator = alloc
	}
	for sk, s := range cat.Statuses {
		prov, ok := compat.Statuses[sk]
		if !ok {
			return Document{}, fmt.Errorf("missing status provenance for %q", sk)
		}
		out.Statuses[sk] = Status{
			Name:     s.Name,
			Category: Category(prov.Category),
			Outcome:  Outcome(prov.Outcome),
			Archived: s.Archived,
		}
	}
	for tk, t := range cat.Types {
		lt := compat.Types[tk]
		typ := Type{
			Name:          t.Name,
			Workflow:      t.Workflow,
			Archived:      t.Archived,
			ReadyEligible: lt.ReadyEligible,
		}
		if len(lt.ReadyOrder) > 0 {
			typ.ReadyOrder = make([]SortField, len(lt.ReadyOrder))
			for i, sf := range lt.ReadyOrder {
				typ.ReadyOrder[i] = SortField{Field: sf.Field, Direction: sf.Direction}
			}
		}
		if len(t.Fields) > 0 {
			typ.Fields = make(map[string]Field, len(t.Fields))
			for fk, f := range t.Fields {
				ef := Field{
					Type:     string(f.Kind),
					Values:   slices.Clone(f.Values),
					Required: f.Required,
					Minimum:  f.Minimum,
					Maximum:  f.Maximum,
					Owner:    f.Owner,
				}
				if len(f.Default) != 0 {
					dec := json.NewDecoder(bytes.NewReader(f.Default))
					dec.UseNumber()
					var v any
					if err := dec.Decode(&v); err != nil {
						return Document{}, err
					}
					ef.Default = v
				}
				typ.Fields[fk] = ef
			}
		}
		out.Types[tk] = typ
	}
	for wk, w := range cat.Workflows {
		lw := compat.Workflows[wk]
		wf := Workflow{
			Statuses: slices.Clone(w.Statuses),
			Initial:  w.Initial,
			Archived: w.Archived,
			Slots:    make(map[Slot]string, len(w.Actions)),
		}
		if len(lw.ReadyOrder) > 0 {
			wf.ReadyOrder = make([]SortField, len(lw.ReadyOrder))
			for i, sf := range lw.ReadyOrder {
				wf.ReadyOrder[i] = SortField{Field: sf.Field, Direction: sf.Direction}
			}
		}
		for ak, a := range w.Actions {
			wf.Slots[Slot(ak)] = a.Default
		}
		for _, tg := range w.TargetGuards {
			rule := Rule{From: slices.Clone(tg.From), To: tg.To}
			for _, id := range tg.Guards {
				p := cat.Guards[id]
				g, err := reconstructGuard(p)
				if err != nil {
					return Document{}, err
				}
				rule.Guards = append(rule.Guards, g)
			}
			wf.Transitions = append(wf.Transitions, rule)
		}
		out.Workflows[wk] = wf
	}
	if len(cat.ScopeTypes) > 0 {
		out.ScopeTypes = make(map[string]ScopeType, len(cat.ScopeTypes))
		for sk, st := range cat.ScopeTypes {
			cats := compat.ScopeCategoryProvenance[sk]
			sc := make([]Category, len(cats))
			for i, c := range cats {
				sc[i] = Category(c)
			}
			out.ScopeTypes[sk] = ScopeType{
				NodeType: st.NodeType,
				Active:   ScopeActivity{StatusCategories: sc},
				Archived: st.Archived,
			}
		}
	}
	if len(compat.GateKinds) > 0 {
		out.GateKinds = make(map[string]GateKind, len(compat.GateKinds))
		for gk, g := range compat.GateKinds {
			out.GateKinds[gk] = GateKind{
				Resolver:  g.Resolver,
				Count:     g.Count,
				Timeout:   g.Timeout,
				OnTimeout: g.OnTimeout,
				Params:    g.Params,
				Archived:  g.Archived,
			}
		}
	}
	return out, nil
}

func reconstructGuard(p edition2.Predicate) (Guard, error) {
	switch p.Op {
	case edition2.OpNotTemplate:
		return Guard{Kind: NotTemplate}, nil
	case edition2.OpNoOpenChildren:
		return Guard{Kind: NoOpenChildren}, nil
	case edition2.OpNoOpenBlockers:
		return Guard{Kind: NoOpenBlockers}, nil
	case edition2.OpPermission:
		return Guard{Kind: Permission}, nil
	case edition2.OpFieldEquals:
		dec := json.NewDecoder(bytes.NewReader(p.Value))
		dec.UseNumber()
		var v any
		if err := dec.Decode(&v); err != nil {
			return Guard{}, err
		}
		return Guard{Kind: FieldEquals, Field: p.Path, Value: v}, nil
	case edition2.OpFieldPresent:
		return Guard{Kind: FieldsRequired, Fields: []string{strings.TrimPrefix(p.Path, "fields.")}}, nil
	case edition2.OpAllOf:
		fields := make([]string, len(p.Args))
		for i, a := range p.Args {
			if a.Op != edition2.OpFieldPresent {
				return Guard{}, fmt.Errorf("cannot reconstruct non-fields_required all_of guard")
			}
			fields[i] = strings.TrimPrefix(a.Path, "fields.")
		}
		return Guard{Kind: FieldsRequired, Fields: fields}, nil
	case edition2.OpEvidence:
		allGate := len(p.Kinds) > 0
		for _, k := range p.Kinds {
			if !strings.HasPrefix(k, "gate_") {
				allGate = false
				break
			}
		}
		if allGate {
			kinds := make([]string, len(p.Kinds))
			for i, k := range p.Kinds {
				kinds[i] = strings.TrimPrefix(k, "gate_")
			}
			return Guard{Kind: GatesResolved, Kinds: kinds}, nil
		}
		return Guard{Kind: EvidenceRequired, Kinds: slices.Clone(p.Kinds)}, nil
	default:
		return Guard{}, fmt.Errorf("cannot reconstruct edition-1 guard from op %q", p.Op)
	}
}

func canonicalSHA256(raw []byte) string {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return ""
	}
	canon, err := json.Marshal(v)
	if err != nil {
		return ""
	}
	return hashHex(canon)
}

var _ = maps.Keys[map[string]any]
