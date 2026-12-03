package ontology_test

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"slices"
	"testing"

	"github.com/buildbetter-app/plugs/internal/core/dumpformat"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/ontology/edition2"
)

const nativeFixturePath = "../dumpformat/testdata/producer-0f44-reprocody.tar"
const nativeFixtureSHA256 = "fe136810685c5d7c438ea7ebc3b868caf130ace167be24f671816ef69f9889c8"

func loadNativeFixture(t *testing.T) dumpformat.NativeStatusOntology {
	t.Helper()
	raw, err := os.ReadFile(nativeFixturePath)
	if err != nil {
		t.Fatalf("read native fixture %s: %v", nativeFixturePath, err)
	}
	sum := sha256.Sum256(raw)
	if got := hex.EncodeToString(sum[:]); got != nativeFixtureSHA256 {
		t.Fatalf("native fixture sha256 = %s, want %s", got, nativeFixtureSHA256)
	}
	archive, err := dumpformat.ReadFile(nativeFixturePath)
	if err != nil {
		t.Fatalf("parse native fixture: %v", err)
	}
	nativeSource, ok := archive.NativeStatusOntology()
	if !ok {
		t.Fatal("native fixture missing status category contract")
	}
	return nativeSource
}

func TestNativeBeadsCatalogLoweringAndTransitionParity(t *testing.T) {
	nativeSource := loadNativeFixture(t)
	reprocody, ok := nativeSource.Overlays["reprocody"]
	if !ok {
		t.Fatal("native fixture missing reprocody overlay")
	}

	// Dynamically identify the extra native WIP status (neither in_progress nor
	// blocked) from the pinned fixture without hardcoding native identifiers.
	var customWIP string
	for _, key := range reprocody.Workflows["issue"].Statuses {
		st := reprocody.Statuses[key]
		if st.Category == ontology.WIP && key != "in_progress" && key != "blocked" {
			customWIP = key
			break
		}
	}
	if customWIP == "" {
		t.Fatal("expected additional native WIP status in reprocody fixture")
	}

	src := ontology.Source{
		Base:     nativeSource.Base,
		Overlays: map[string]ontology.Document{"reprocody": reprocody},
	}
	snap, problems := src.Compile(model.Natural64(7))
	if len(problems) != 0 {
		t.Fatalf("compile native source: %v", problems)
	}
	env, err := ontology.LowerSnapshotToEdition2(snap, ontology.Edition1Provenance{
		SourceEdition: "N",
		FieldEpoch:    "unmarked",
	})
	if err != nil {
		t.Fatalf("LowerSnapshotToEdition2(native): %v", err)
	}

	e1 := snap.Effective("reprocody").ForRuntime()
	c2 := env.EffectiveForScope("reprocody")

	// Native catalog retains exact 10 statuses, done-as-success, and absent fail/cancel.
	if !slices.Equal(c2.Workflows["issue"].Statuses, reprocody.Workflows["issue"].Statuses) || len(c2.Workflows["issue"].Statuses) != 10 {
		t.Fatalf("native status list drifted: %v", c2.Workflows["issue"].Statuses)
	}
	if !slices.Contains(c2.Workflows["issue"].StateSets["terminal"], "done") ||
		!slices.Contains(c2.Workflows["issue"].StateSets["success"], "done") ||
		len(c2.Workflows["issue"].StateSets["failure"]) != 0 {
		t.Fatalf("native done/failure sets drifted: %+v", c2.Workflows["issue"].StateSets)
	}
	for _, unavailable := range []string{"bead.fail", "bead.cancel"} {
		if _, err := c2.ResolveMethod("issue", unavailable, nil); err == nil {
			t.Fatalf("native catalog unexpectedly resolved %s", unavailable)
		}
	}

	// Compare every native decision cell across claim/close/reopen/defer/create.
	type checkCase struct {
		method     string
		from, to   string
		explicit   bool
		settlement bool
		template   bool
		blockers   *bool
		children   *bool
		authz      bool
		perm       *bool
	}
	yes, no := true, false
	checks := []checkCase{
		{method: "bead.close", from: "todo", to: "done", explicit: true, blockers: &yes, children: &yes},
		{method: "bead.close", from: "todo", to: "done", explicit: true, blockers: &yes, children: &no},
		{method: "bead.close", from: "done", to: "done", explicit: true, settlement: true, blockers: &yes, children: &yes},
		{method: "bead.close", from: "done", to: "done", explicit: true, settlement: true, blockers: &no, children: &yes},
		{method: "bead.reopen", from: "done", to: "todo", explicit: true},
		{method: "bead.reopen", from: "done", to: "open", explicit: true},
		{method: "bead.create", from: "", to: "open", explicit: false},
		{method: "bead.create", from: "", to: customWIP, explicit: true, blockers: &yes},
		{method: "bead.create", from: "", to: customWIP, explicit: true, blockers: &no},
		{method: "bead.create", from: "", to: customWIP, explicit: true, blockers: &yes, template: true},
		{method: "bead.create", from: "", to: customWIP, explicit: true, blockers: &yes, authz: true, perm: &no},
		{method: "bead.create", from: "", to: customWIP, explicit: true, blockers: &yes, authz: true, perm: nil},
		{method: "bead.create", from: "", to: "done", explicit: true},
		{method: "bead.claim", from: "open", to: "in_progress", blockers: &yes},
		{method: "bead.claim", from: "todo", to: "in_progress", blockers: &yes},
		{method: "bead.claim", from: "blocked", to: "in_progress", blockers: &yes},
		{method: "bead.claim", from: "open", to: "in_progress", blockers: &no},
		{method: "bead.defer", from: "open", to: "deferred"},
	}
	for i, tc := range checks {
		var reqTarget *string
		if tc.explicit {
			tgt := tc.to
			reqTarget = &tgt
		}
		// Target selection must agree between edition 1 and edition 2.
		var ok1 bool
		var to1 string
		switch tc.method {
		case "bead.create":
			to1, ok1 = e1.CreateStatus("issue", reqTarget)
		default:
			slot, _ := ontology.SlotForMethod(tc.method)
			to1, ok1 = e1.LifecycleStatus("issue", slot, reqTarget)
		}
		res2, err2 := c2.ResolveMethod("issue", tc.method, reqTarget)
		if (err2 == nil) != ok1 || (ok1 && res2.Target != to1) {
			t.Fatalf("case %d (%s %s->%s): selector mismatch e1=(%q,%v) e2=(%q,%v)", i, tc.method, tc.from, tc.to, to1, ok1, res2.Target, err2 == nil)
		}
		if !ok1 {
			continue
		}

		fields := map[string]any{}
		if tc.template {
			fields["template"] = true
		}
		before := ontology.BeadState{ID: "subj", Type: "issue", Status: tc.from, Fields: fields, Template: tc.template}
		after := before
		after.Status = tc.to
		f1 := ontology.GuardFacts{
			TargetStatus:   reqTarget,
			NoOpenBlockers: tc.blockers,
			NoOpenChildren: tc.children,
			AuthzInstalled: tc.authz,
			Permission:     tc.perm,
		}
		var v1 []ontology.Violation
		switch {
		case tc.method == "bead.create":
			v1 = ontology.Validate(e1, nil, &after, tc.method, f1)
		case tc.settlement:
			v1 = ontology.ValidateCloseSettlement(e1, &before, &after, f1)
		default:
			v1 = ontology.Validate(e1, &before, &after, tc.method, f1)
		}

		dec2, err := c2.ValidateTransitionG("issue", tc.method, tc.from, tc.to,
			edition2.Row{ID: "subj", Type: "issue", Status: tc.from, Fields: fields, ProjectedTemplate: tc.template},
			&edition2.Facts{Authz: tc.authz, Permission: tc.perm, NoOpenBlockers: tc.blockers, NoOpenChildren: tc.children},
			tc.settlement,
		)
		if err != nil {
			t.Fatalf("case %d ValidateTransitionG error: %v", i, err)
		}
		if dec2.Allowed != (len(v1) == 0) {
			t.Fatalf("case %d (%s %s->%s): decision mismatch e1=%v e2=%+v", i, tc.method, tc.from, tc.to, v1, dec2)
		}
	}
}

func TestArchivedExitAndMultiRuleOverlayParity(t *testing.T) {
	// Mirrors the synthetic archived-status and dual-rule close overlay from
	// beads-transition-oracle.go.txt lines 451-492.
	base := ontology.DefaultDocument()
	base.Statuses["retired"] = ontology.Status{Name: "Retired", Category: ontology.Unstarted}
	bw := base.Workflows["issue"]
	bw.Statuses = append(bw.Statuses, "retired")
	base.Workflows["issue"] = bw

	doc := ontology.DefaultDocument()
	doc.Statuses["retired"] = ontology.Status{Name: "Retired", Category: ontology.Unstarted, Archived: true}
	doc.Statuses["settled"] = ontology.Status{Name: "Settled", Category: ontology.Completed, Outcome: ontology.Success}
	w := doc.Workflows["issue"]
	w.Statuses = append(w.Statuses, "retired", "settled")
	w.Transitions[0].From = nil // Legacy claim still requires a ready category.
	w.Transitions = append(w.Transitions,
		ontology.Rule{To: "settled", Guards: []ontology.Guard{{Kind: ontology.NoOpenChildren}}},
		ontology.Rule{From: []string{"todo"}, To: "settled", Guards: []ontology.Guard{{Kind: ontology.NoOpenBlockers}, {Kind: ontology.Permission}}},
	)
	doc.Workflows["issue"] = w

	snap, problems := (ontology.Source{Base: base, Overlays: map[string]ontology.Document{"parity": doc}}).Compile(model.Natural64(7))
	if len(problems) != 0 {
		t.Fatalf("compile overlay: %v", problems)
	}
	env, err := ontology.LowerSnapshotToEdition2(snap, ontology.Edition1Provenance{
		SourceEdition: "P",
		FieldEpoch:    "unmarked",
	})
	if err != nil {
		t.Fatalf("LowerSnapshotToEdition2(overlay): %v", err)
	}
	e1 := snap.Effective("parity").ForRuntime()
	c2 := env.EffectiveForScope("parity")

	yes, no := true, false
	cases := []struct {
		method   string
		from, to string
		explicit bool
		blockers *bool
		children *bool
		authz    bool
		perm     *bool
		wantOK   bool
	}{
		{"bead.close", "todo", "settled", true, &yes, &yes, true, &yes, true},
		{"bead.close", "todo", "settled", true, &yes, &yes, true, &no, false},
		{"bead.close", "todo", "settled", true, &no, &yes, false, nil, false},
		{"bead.close", "todo", "settled", true, &yes, &no, false, nil, false},
		{"bead.close", "retired", "settled", true, &no, &yes, false, nil, true}, // retired only hits broad rule!
		{"bead.close", "retired", "done", false, &yes, &yes, false, nil, true},
		{"bead.reopen", "retired", "todo", false, &yes, &yes, false, nil, true},
		{"bead.defer", "retired", "backlog", false, &yes, &yes, false, nil, true},
		{"bead.create", "", "retired", true, &yes, &yes, false, nil, false}, // archived create target refused
		{"bead.claim", "todo", "in_progress", false, &yes, &yes, false, nil, true},
		{"bead.claim", "retired", "in_progress", false, &yes, &yes, false, nil, true}, // archived ready-category exit
		{"bead.claim", "backlog", "in_progress", false, &yes, &yes, false, nil, false},
		{"bead.claim", "done", "in_progress", false, &yes, &yes, false, nil, false},
	}

	for i, tc := range cases {
		var reqTarget *string
		if tc.explicit {
			tgt := tc.to
			reqTarget = &tgt
		}
		var ok1 bool
		if tc.method == "bead.create" {
			_, ok1 = e1.CreateStatus("issue", reqTarget)
		} else {
			slot, _ := ontology.SlotForMethod(tc.method)
			_, ok1 = e1.LifecycleStatus("issue", slot, reqTarget)
		}
		_, err2 := c2.ResolveMethod("issue", tc.method, reqTarget)
		if (err2 == nil) != ok1 {
			t.Fatalf("case %d (%s %s->%s): selector mismatch e1=%v e2=%v", i, tc.method, tc.from, tc.to, ok1, err2 == nil)
		}
		if !ok1 {
			if tc.wantOK {
				t.Fatalf("case %d expected allow but selector refused", i)
			}
			continue
		}

		before := ontology.BeadState{ID: "subj", Type: "issue", Status: tc.from}
		after := before
		after.Status = tc.to
		f1 := ontology.GuardFacts{TargetStatus: reqTarget, NoOpenBlockers: tc.blockers, NoOpenChildren: tc.children, AuthzInstalled: tc.authz, Permission: tc.perm}
		var v1 []ontology.Violation
		if tc.method == "bead.create" {
			v1 = ontology.Validate(e1, nil, &after, tc.method, f1)
		} else {
			v1 = ontology.Validate(e1, &before, &after, tc.method, f1)
		}
		dec2, err := c2.ValidateTransitionG("issue", tc.method, tc.from, tc.to,
			edition2.Row{ID: "subj", Type: "issue", Status: tc.from},
			&edition2.Facts{Authz: tc.authz, Permission: tc.perm, NoOpenBlockers: tc.blockers, NoOpenChildren: tc.children},
			false,
		)
		if err != nil {
			t.Fatalf("case %d ValidateTransitionG error: %v", i, err)
		}
		if dec2.Allowed != (len(v1) == 0) || dec2.Allowed != tc.wantOK {
			t.Fatalf("case %d (%s %s->%s): want=%v e1=%v e2=%+v", i, tc.method, tc.from, tc.to, tc.wantOK, v1, dec2)
		}
	}
}

func TestGatesResolvedMissingObservationAndSparseTemplateParity(t *testing.T) {
	doc := ontology.DefaultDocument()
	w := doc.Workflows["issue"]
	w.Transitions[0].Guards = append(w.Transitions[0].Guards, ontology.Guard{Kind: ontology.GatesResolved, Kinds: []string{"deploy"}})
	doc.Workflows["issue"] = w
	doc.GateKinds = map[string]ontology.GateKind{"deploy": {Resolver: "manual"}}

	cat, err := ontology.LowerToEdition2(doc, ontology.Edition1Provenance{
		SourceEdition:        "U1",
		FieldEpoch:           "unmarked",
		LegacyGateIndicators: true,
	})
	if err != nil {
		t.Fatalf("LowerToEdition2(gate): %v", err)
	}
	if !cat.Compatibility.LegacyGateIndicators {
		t.Fatal("expected LegacyGateIndicators opt-in preserved")
	}
	// Missing gate observation MUST refuse fail-closed with MissingObservation=true.
	yes := true
	dec, err := cat.ValidateTransitionG("issue", "bead.claim", "todo", "in_progress",
		edition2.Row{ID: "subj", Type: "issue", Status: "todo"},
		&edition2.Facts{NoOpenBlockers: &yes},
		false,
	)
	if err != nil {
		t.Fatalf("ValidateTransitionG: %v", err)
	}
	if dec.Allowed || !dec.MissingObservation {
		t.Fatalf("expected missing-observation refusal on GatesResolved, got %+v", dec)
	}

	// Sparse template field parity (missing -> pass, null -> fail, wrong type -> fail).
	markedCat, err := ontology.LowerToEdition2(ontology.DeclaredDefaultDocument(), ontology.Edition1Provenance{
		SourceEdition: "D",
		FieldEpoch:    "marked",
	})
	if err != nil {
		t.Fatalf("LowerToEdition2(marked): %v", err)
	}
	for _, tc := range []struct {
		name   string
		fields map[string]any
		want   bool
	}{
		{"missing", map[string]any{}, true},
		{"null", map[string]any{"template": nil}, false},
		{"wrong type", map[string]any{"template": "false"}, false},
	} {
		dec, err := markedCat.ValidateTransitionG("issue", "bead.claim", "todo", "in_progress",
			edition2.Row{ID: "subj", Type: "issue", Status: "todo", Fields: tc.fields},
			&edition2.Facts{NoOpenBlockers: &yes},
			false,
		)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if dec.Allowed != tc.want {
			t.Fatalf("%s template claim: got %v, want %v", tc.name, dec.Allowed, tc.want)
		}
	}
}
