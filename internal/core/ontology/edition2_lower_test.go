package ontology

import (
	"bytes"
	"encoding/json"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology/edition2"
)

func canonicalBytes(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var norm any
	if err := dec.Decode(&norm); err != nil {
		t.Fatal(err)
	}
	out, err := json.Marshal(norm)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func guardOpToKind(op edition2.PredicateOp) GuardKind {
	switch op {
	case edition2.OpNotTemplate:
		return NotTemplate
	case edition2.OpNoOpenChildren:
		return NoOpenChildren
	case edition2.OpNoOpenBlockers:
		return NoOpenBlockers
	case edition2.OpPermission:
		return Permission
	case edition2.OpFieldEquals:
		return FieldEquals
	default:
		return GuardKind(op)
	}
}

func guardViolationKinds(violations []Violation) []GuardKind {
	var list []GuardKind
	for _, v := range violations {
		if v.Guard != "" {
			list = append(list, v.Guard)
		}
	}
	return list
}

func decisionGuardKinds(dec edition2.TransitionDecision) []GuardKind {
	if len(dec.FailedGuards) == 0 {
		return nil
	}
	list := make([]GuardKind, len(dec.FailedGuards))
	for i, f := range dec.FailedGuards {
		list[i] = guardOpToKind(f.Op)
	}
	return list
}

func TestEdition2StockLoweringFullMatrixParity(t *testing.T) {
	stocks := []struct {
		name          string
		sourceEdition string
		epoch         string
		sourceDigest  string
		constructor   func() Document
	}{
		{"legacy", "U0", "unmarked", "fa73e2abc7099ecd81b7132791b3e67222ff10adc2666618666abba3a45266e1", LegacyDefaultDocument},
		{"default", "U1", "unmarked", "b80838cbc7d5beaabfba4ecdd9fd8faab0c09acece15629c508d5798e0b60fab", DefaultDocument},
		{"marked", "D", "marked", "4bc9bbcdc9fd0e287e79349f25b3f607cac27c957ed8dc74bfe010871dd57f30", DeclaredDefaultDocument},
	}

	for _, tc := range stocks {
		t.Run(tc.name, func(t *testing.T) {
			source := tc.constructor()
			snap, problems := Compile(source, nil, nil)
			if len(problems) != 0 {
				t.Fatal(problems)
			}
			if snap.Digest() != tc.sourceDigest {
				t.Fatalf("source digest = %s, want %s", snap.Digest(), tc.sourceDigest)
			}
			rev := model.Revision("1")
			var marker *model.Revision
			if tc.epoch == "marked" {
				marker = &rev
			}
			snap, problems = snap.AtSourceRevision(rev, marker)
			if len(problems) != 0 {
				t.Fatal(problems)
			}
			e := snap.Effective("").ForRuntime()

			cat, err := LowerToEdition2(source, Edition1Provenance{
				SourceEdition:        tc.sourceEdition,
				FieldEpoch:           tc.epoch,
				SourceSnapshotDigest: snap.Digest(),
			})
			if err != nil {
				t.Fatalf("LowerToEdition2: %v", err)
			}

			// Canonical round-trip reconstruction must preserve authored edition-1 document.
			reconstructed, err := ReconstructEdition1Document(cat)
			if err != nil {
				t.Fatalf("ReconstructEdition1Document: %v", err)
			}
			if !bytes.Equal(canonicalBytes(t, reconstructed), canonicalBytes(t, source)) {
				t.Fatalf("reconstructed document drifted:\n got: %s\nwant: %s", canonicalBytes(t, reconstructed), canonicalBytes(t, source))
			}

			// Structural counts match design specification.
			if len(cat.Statuses) != 6 || len(cat.Workflows) != 1 || len(cat.Types) != 1 ||
				len(cat.Guards) != 12 || len(cat.Workflows["issue"].TargetGuards) != 6 ||
				len(cat.Workflows["issue"].Actions) != 6 || len(cat.Workflows["issue"].StateSets) != 7 ||
				len(cat.Compatibility.Workflows["issue"].Methods) != 9 {
				t.Fatalf("unexpected lowered counts: statuses=%d wf=%d types=%d guards=%d tg=%d actions=%d sets=%d methods=%d",
					len(cat.Statuses), len(cat.Workflows), len(cat.Types), len(cat.Guards),
					len(cat.Workflows["issue"].TargetGuards), len(cat.Workflows["issue"].Actions),
					len(cat.Workflows["issue"].StateSets), len(cat.Compatibility.Workflows["issue"].Methods))
			}

			states := source.Workflows["issue"].Statuses
			compareStockDecisions(t, e, cat, states)
			compareStockStrictSlots(t, e, cat, states)
			compareStockEffectPlans(t, cat)
		})
	}
}

func compareStockDecisions(t *testing.T, e Effective, cat *edition2.Catalog, states []string) {
	t.Helper()
	typ := "issue"
	requests := []*string{nil}
	for _, s := range append(slices.Clone(states), "unknown", "") {
		st := s
		requests = append(requests, &st)
	}
	methods := map[string]Slot{
		"bead.claim": Claim, "bead.claimNext": Claim, "bead.close": Close, "bead.reopen": Reopen,
		"bead.fail": Fail, "bead.cancel": Cancel, "bead.defer": Defer, "bead.release": Reopen, "bead.create": "",
	}
	type acceptedRoute struct {
		method  string
		request *string
		target  string
	}
	var accepted []acceptedRoute
	selectorCells := 0
	for _, method := range keys(methods) {
		for _, requested := range requests {
			var to string
			var ok bool
			switch method {
			case "bead.create":
				to, ok = e.CreateStatus(typ, requested)
			case "bead.release":
				if requested == nil {
					to, ok = e.LifecycleStatus(typ, Reopen, nil)
				}
			default:
				to, ok = e.LifecycleStatus(typ, methods[method], requested)
			}
			res, err := cat.ResolveMethod(typ, method, requested)
			allowed := err == nil
			if allowed != ok || (ok && res.Target != to) {
				t.Fatalf("selector %s %v: edition2=(%q,%v) edition1=(%q,%v)", method, requested, res.Target, allowed, to, ok)
			}
			selectorCells++
			if ok {
				accepted = append(accepted, acceptedRoute{method, requested, to})
			}
		}
	}
	if selectorCells != 81 || len(accepted) != 14 {
		t.Fatalf("selector cells=%d accepted=%d, want 81/14", selectorCells, len(accepted))
	}
	if _, err := cat.ResolveMethod("unknown", "bead.close", nil); err == nil {
		t.Fatal("accepted unknown type")
	}
	if _, err := cat.ResolveMethod(typ, "bead.update", nil); err == nil {
		t.Fatal("accepted unbound method bead.update")
	}

	yes, no := true, false
	triBools := []*bool{nil, &no, &yes}
	templates := []struct {
		fields    map[string]any
		projected bool
	}{
		{nil, false},
		{map[string]any{"template": false}, false},
		{map[string]any{"template": true}, false},
		{nil, true},
	}

	cells, passes, refusals := 0, 0, 0
	for _, route := range accepted {
		fromStates := states
		if route.method == "bead.create" {
			fromStates = []string{""}
		}
		for _, from := range fromStates {
			for _, tmpl := range templates {
				before := BeadState{ID: "test", Type: typ, Status: from, Fields: tmpl.fields, Template: tmpl.projected}
				after := before
				after.Status = route.target
				for _, authz := range []bool{false, true} {
					for _, perm := range triBools {
						for _, blockers := range triBools {
							for _, children := range triBools {
								f1 := GuardFacts{
									AuthzInstalled: authz,
									Permission:     perm,
									NoOpenBlockers: blockers,
									NoOpenChildren: children,
									TargetStatus:   route.request,
								}
								var v1 []Violation
								switch {
								case route.method == "bead.create":
									v1 = Validate(e, nil, &after, route.method, f1)
								case route.method == "bead.close" && from == route.target:
									v1 = ValidateCloseSettlement(e, &before, &after, f1)
								case route.method == "bead.release":
									v1 = Validate(e, &before, &after, "bead.reopen", f1)
								default:
									v1 = Validate(e, &before, &after, route.method, f1)
								}
								row := edition2.Row{
									ID:                "test",
									Type:              typ,
									Status:            from,
									ProjectedTemplate: tmpl.projected,
									Fields:            tmpl.fields,
								}
								f2 := &edition2.Facts{
									Authz:          authz,
									Permission:     perm,
									NoOpenBlockers: blockers,
									NoOpenChildren: children,
								}
								dec, err := cat.ValidateTransitionG(typ, route.method, from, route.target, row, f2, true)
								if err != nil {
									t.Fatalf("ValidateTransitionG error %s %q->%q: %v", route.method, from, route.target, err)
								}
								if dec.Allowed != (len(v1) == 0) || !slices.Equal(decisionGuardKinds(dec), guardViolationKinds(v1)) {
									t.Fatalf("mismatch %s %q->%q tmpl=%v/%v authz=%v perm=%v blk=%v ch=%v: e2=%v/%v e1=%v",
										route.method, from, route.target, tmpl.fields, tmpl.projected, authz, perm, blockers, children,
										dec.Allowed, decisionGuardKinds(dec), v1)
								}
								cells++
								if dec.Allowed {
									passes++
								} else {
									refusals++
								}
							}
						}
					}
				}
			}
		}
	}
	if cells != 13824 || passes == 0 || refusals == 0 {
		t.Fatalf("decision cells=%d passes=%d refusals=%d, want 13824 with both pass/refuse", cells, passes, refusals)
	}
	t.Logf("selector=%d accepted=%d decisions=%d permit=%d refuse=%d mismatches=0", selectorCells, len(accepted), cells, passes, refusals)
}

func compareStockStrictSlots(t *testing.T, e Effective, cat *edition2.Catalog, states []string) {
	t.Helper()
	cells := 0
	for _, from := range states {
		for _, slot := range []Slot{Claim, Close, Reopen, Fail, Cancel, Defer} {
			for n := 0; n < 16; n++ {
				template, blockers, children, permission := n&1 != 0, n&2 != 0, n&4 != 0, n&8 != 0
				fields := map[string]any{"template": template}
				row1 := BeadState{ID: "test", Type: "issue", Status: from, Fields: fields, Template: template}
				facts1 := GuardFacts{AuthzInstalled: true, NoOpenBlockers: &blockers, NoOpenChildren: &children, Permission: &permission}
				next, violations := Transition(e, row1, slot, facts1)

				method := methodForSlot(slot)
				res, err := cat.ResolveMethod("issue", method, nil)
				if err != nil {
					t.Fatalf("ResolveMethod(%s): %v", method, err)
				}
				row2 := edition2.Row{ID: "test", Type: "issue", Status: from, ProjectedTemplate: template, Fields: fields}
				facts2 := &edition2.Facts{Authz: true, NoOpenBlockers: &blockers, NoOpenChildren: &children, Permission: &permission}
				dec, err := cat.ValidateTransitionG("issue", method, from, res.Target, row2, facts2, false)
				if err != nil {
					t.Fatalf("ValidateTransitionG strict slot %s: %v", slot, err)
				}
				if dec.Allowed != (len(violations) == 0) || (dec.Allowed && next.Status != res.Target) {
					t.Fatalf("strict slot %s from %s mask %d: e1=%s/%v e2=%s/%v", slot, from, n, next.Status, violations, res.Target, dec.Allowed)
				}
				cells++
			}
		}
	}
	if cells != 576 {
		t.Fatalf("strict slot cells = %d, want 576", cells)
	}
	t.Logf("strict slot cells=%d mismatches=0", cells)
}

func compareStockEffectPlans(t *testing.T, cat *edition2.Catalog) {
	t.Helper()
	cells := 0
	plan := func(method, from, to string, newReason bool) []string {
		t.Helper()
		cells++
		ops, err := cat.PlanEffectOps("issue", method, from, to, newReason)
		if err != nil {
			t.Fatalf("PlanEffectOps(%s, %s->%s): %v", method, from, to, err)
		}
		return ops
	}
	expect := func(got, want []string) {
		t.Helper()
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("effects = %#v, want %#v", got, want)
		}
	}
	expect(plan("bead.create", "", "in_progress", false), nil)
	expect(plan("bead.claim", "todo", "in_progress", false), []string{"stamp_start", "clear_close", "acquire_lease"})
	expect(plan("bead.claimNext", "todo", "in_progress", false), []string{"stamp_start", "clear_close", "acquire_lease"})
	expect(plan("bead.claim", "in_progress", "in_progress", false), nil)
	expect(plan("bead.close", "todo", "done", true), []string{"record_first_reason", "append_close_comment", "stamp_close", "release_lease"})
	expect(plan("bead.close", "done", "done", true), []string{"append_close_comment", "release_lease"})
	expect(plan("bead.close", "done", "done", false), []string{"release_lease"})
	expect(plan("bead.close", "todo", "done", false), []string{"record_first_reason", "stamp_close", "release_lease"})
	expect(plan("bead.close", "failed", "done", true), []string{"record_first_reason", "append_close_comment", "stamp_close", "release_lease"})
	for method, target := range map[string]string{"bead.reopen": "todo", "bead.release": "todo", "bead.defer": "backlog"} {
		expect(plan(method, "done", target, false), []string{"clear_reason", "clear_close", "release_lease"})
	}
	for method, target := range map[string]string{"bead.fail": "failed", "bead.cancel": "canceled"} {
		expect(plan(method, "todo", target, false), []string{"stamp_close", "release_lease"})
	}
	if cells != 14 {
		t.Fatalf("effect-plan cells = %d, want 14", cells)
	}
	t.Logf("effect-plan cells=%d mismatches=0", cells)
}

func TestEdition2SnapshotLoweringAndRenamedScopeExpansion(t *testing.T) {
	base := DefaultDocument()
	base.ScopeTypes = map[string]ScopeType{
		"catalog": {NodeType: "issue", Active: ScopeActivity{StatusCategories: []Category{Unstarted}}},
	}
	overlay := DefaultDocument()
	renames := map[string]string{}
	for k := range overlay.Statuses {
		renames[k] = "renamed_" + k
	}
	for k, s := range maps.Clone(overlay.Statuses) {
		delete(overlay.Statuses, k)
		overlay.Statuses[renames[k]] = s
	}
	w := overlay.Workflows["issue"]
	for i, k := range w.Statuses {
		w.Statuses[i] = renames[k]
	}
	w.Initial = renames[w.Initial]
	for slot, k := range w.Slots {
		w.Slots[slot] = renames[k]
	}
	for i, r := range w.Transitions {
		for j, k := range r.From {
			r.From[j] = renames[k]
		}
		w.Transitions[i].To = renames[r.To]
	}
	overlay.Workflows["issue"] = w

	snap, problems := Compile(base, map[string]Document{"renamed": overlay}, nil)
	if len(problems) != 0 {
		t.Fatal(problems)
	}
	env, err := LowerSnapshotToEdition2(snap, Edition1Provenance{
		SourceEdition: "U1",
		FieldEpoch:    "unmarked",
	})
	if err != nil {
		t.Fatalf("LowerSnapshotToEdition2: %v", err)
	}

	selectorCells := 0
	for _, overlayKey := range []string{"", "renamed"} {
		e1 := snap.Effective(overlayKey)
		c2 := env.EffectiveForScope(overlayKey)
		from := base.ScopeTypes["catalog"]
		for k := range e1.Document().Statuses {
			got := c2.ActiveScope("catalog", "issue", k)
			want := e1.AdmitsScopeNode(from, "issue", k)
			if got != want {
				t.Fatalf("overlay=%q status=%q: edition2=%v edition1=%v", overlayKey, k, got, want)
			}
			selectorCells++
		}
		st := c2.ScopeTypes["catalog"]
		if len(st.Active.StatusIn) != 1 || st.Active.StatusIn[0] != c2.Workflows["issue"].Initial {
			t.Fatalf("overlay=%q expanded status_in=%v, want [%s]", overlayKey, st.Active.StatusIn, c2.Workflows["issue"].Initial)
		}
	}
	if selectorCells != 18 {
		t.Fatalf("selectorCells = %d, want 18", selectorCells)
	}

	// Empty expansion when category matches no active status in target workflow.
	emptyDoc := DefaultDocument()
	emptyDoc.ScopeTypes = map[string]ScopeType{
		"empty_cat": {NodeType: "issue", Active: ScopeActivity{StatusCategories: []Category{Triage}}},
	}
	emptyCat, err := LowerToEdition2(emptyDoc, Edition1Provenance{SourceEdition: "U1", FieldEpoch: "unmarked"})
	if err != nil {
		t.Fatalf("LowerToEdition2 empty category expansion: %v", err)
	}
	if got := emptyCat.ScopeTypes["empty_cat"].Active.StatusIn; got == nil || len(got) != 0 {
		t.Fatalf("expected non-nil empty status_in slice, got %#v", got)
	}
	if emptyCat.ActiveScope("empty_cat", "issue", "todo") {
		t.Fatal("empty status_in scope must admit no status")
	}

	// Attach lowered envelope to Snapshot via WithEdition2G and verify isolation.
	if snap.Effective("").Edition2Mode() || snap.Edition2Envelope() != nil {
		t.Fatal("pre-G snapshot unexpectedly reported Edition2Mode")
	}
	gSnap, problems := snap.WithEdition2G(env)
	if len(problems) != 0 {
		t.Fatalf("WithEdition2G: %v", problems)
	}
	if !gSnap.Effective("").Edition2Mode() || gSnap.Edition2Envelope() != env {
		t.Fatal("G snapshot missing Edition2Mode or envelope")
	}
	if gSnap.Effective("renamed").Edition2G() != env.EffectiveForScope("renamed") {
		t.Fatal("G snapshot overlay did not route to renamed Edition2G catalog")
	}
	if gSnap.Effective("").Edition2() != nil {
		t.Fatal("G snapshot must not populate V1 provisional Extension2 layer")
	}
}

func TestBeadsPresetAndCompileEdition2G(t *testing.T) {
	raw := BeadsPresetDocument()
	if len(raw) == 0 {
		t.Fatal("empty BeadsPresetDocument")
	}
	raw[0] = 'X'
	if BeadsPresetDocument()[0] != '{' {
		t.Fatal("BeadsPresetDocument returned shared slice")
	}

	cat, err := BeadsPresetCatalog()
	if err != nil {
		t.Fatalf("BeadsPresetCatalog: %v", err)
	}
	if !cat.FormatGMode || cat.Compatibility != nil {
		t.Fatalf("Beads preset must be pure Format-G without compatibility: %+v", cat)
	}
	if _, ok := cat.Types["issue"]; !ok {
		t.Fatal("Beads preset missing issue type")
	}
	if _, ok := cat.Queues["ready"]; !ok {
		t.Fatal("Beads preset missing ready queue")
	}

	// Dispatch a claim transition on the pure Beads preset catalog.
	facts := &edition2.Facts{
		Authz:     false,
		Satisfied: map[string]edition2.Truth{"blocks": edition2.True},
	}
	res, err := cat.DispatchG("issue", "claim", nil, edition2.Row{
		Status: "todo",
		Fields: map[string]any{"title": "Genesis task"},
	}, facts)
	if err != nil {
		t.Fatalf("Beads preset DispatchG claim: %v", err)
	}
	if res.Target != "in_progress" || len(res.Effects) != 3 {
		t.Fatalf("unexpected claim dispatch: %+v", res)
	}

	// Wrap preset in an envelope and build a pure genesis Snapshot via CompileEdition2G.
	envRaw := `{"format":"plug.ontology/2","base":` + string(BeadsPresetDocument()) + `}`
	env, err := edition2.CompileEnvelopeG([]byte(envRaw))
	if err != nil {
		t.Fatalf("CompileEnvelopeG(preset): %v", err)
	}
	snap, problems := CompileEdition2G(env)
	if len(problems) != 0 {
		t.Fatalf("CompileEdition2G: %v", problems)
	}
	if !snap.Effective("").Edition2Mode() || snap.Effective("").Edition2G().CompilationDigest != cat.CompilationDigest {
		t.Fatal("CompileEdition2G snapshot mismatch")
	}

	// Combining V1 provisional layer with WithEdition2G must refuse.
	v1Layer, err := edition2.V1ExtensionCatalog()
	if err != nil {
		t.Fatal(err)
	}
	v1Doc, err := MergeEdition2Projection(DefaultDocument(), v1Layer)
	if err != nil {
		t.Fatal(err)
	}
	v1Snap, problems := Compile(v1Doc, nil, nil)
	if len(problems) != 0 {
		t.Fatal(problems)
	}
	v1Snap, problems = v1Snap.WithEdition2(v1Layer)
	if len(problems) != 0 {
		t.Fatal(problems)
	}
	if _, problems := v1Snap.WithEdition2G(env); len(problems) == 0 {
		t.Fatal("WithEdition2G accepted snapshot that already carries V1 provisional layer")
	}
	// Reject non-G catalog inside envelope.
	badEnv := &edition2.Envelope{Format: edition2.Format, Base: v1Layer}
	if _, problems := CompileEdition2G(badEnv); len(problems) == 0 {
		t.Fatal("CompileEdition2G accepted V1 catalog")
	}
	// Reject invalid provenance in LowerToEdition2.
	if _, err := LowerToEdition2(DefaultDocument(), Edition1Provenance{SourceEdition: "U1", FieldEpoch: ""}); err == nil || !strings.Contains(err.Error(), "field_epoch") {
		t.Fatalf("expected field_epoch error, got %v", err)
	}
}
