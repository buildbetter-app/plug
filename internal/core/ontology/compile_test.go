package ontology

import (
	"bytes"
	"encoding/json"
	"math"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/model"
)

func compileForTest(t *testing.T, doc Document, plugins PluginCatalog) Effective {
	t.Helper()
	snapshot, problems := Compile(doc, nil, plugins)
	if len(problems) != 0 {
		t.Fatal(problems)
	}
	return snapshot.Effective("")
}

func TestCompileRejectsInvalidRules(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*Document)
	}{
		{"category", func(d *Document) { s := d.Statuses["todo"]; s.Category = "unknown-category"; d.Statuses["todo"] = s }},
		{"outcome on nonterminal", func(d *Document) { s := d.Statuses["todo"]; s.Outcome = Success; d.Statuses["todo"] = s }},
		{"unknown outcome", func(d *Document) { s := d.Statuses["done"]; s.Outcome = "unknown"; d.Statuses["done"] = s }},
		{"wrong close outcome", func(d *Document) { d.Workflows["issue"].Slots[Close] = "failed" }},
		{"unknown slot", func(d *Document) { d.Workflows["issue"].Slots[Slot("finish")] = "done" }},
		{"missing claim", func(d *Document) { delete(d.Workflows["issue"].Slots, Claim) }},
		{"missing close", func(d *Document) { delete(d.Workflows["issue"].Slots, Close) }},
		{"foreign initial", func(d *Document) { w := d.Workflows["issue"]; w.Initial = "elsewhere"; d.Workflows["issue"] = w }},
		{"unknown transition target", func(d *Document) { d.Workflows["issue"].Transitions[0].To = "elsewhere" }},
		{"unknown transition source", func(d *Document) { d.Workflows["issue"].Transitions[0].From = []string{"elsewhere"} }},
		{"unknown guard", func(d *Document) { d.Workflows["issue"].Transitions[0].Guards = []Guard{{Kind: "expression"}} }},
		{"guard parameters", func(d *Document) {
			d.Workflows["issue"].Transitions[0].Guards = []Guard{{Kind: Permission, Fields: []string{"title"}}}
		}},
		{"missing guard kinds", func(d *Document) { d.Workflows["issue"].Transitions[0].Guards = []Guard{{Kind: EvidenceRequired}} }},
		{"unknown guard field", func(d *Document) {
			d.Workflows["issue"].Transitions[0].Guards = []Guard{{Kind: FieldsRequired, Fields: []string{"unknown"}}}
		}},
		{"unknown field type", func(d *Document) { d.Types["issue"].Fields["custom"] = Field{Type: "expression"} }},
		{"invalid default", func(d *Document) { d.Types["issue"].Fields["count"] = Field{Type: "integer", Default: 0.5} }},
		{"invalid JSON default", func(d *Document) { d.Types["issue"].Fields["count"] = Field{Type: "number", Default: math.NaN()} }},
		{"enum duplicate", func(d *Document) {
			d.Types["issue"].Fields["severity"] = Field{Type: "enum", Values: []string{"high", "high"}}
		}},
		{"numeric bounds reversed", func(d *Document) {
			d.Types["issue"].Fields["rank"] = Field{Type: "integer", Minimum: int64ptr(4), Maximum: int64ptr(1)}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc := DefaultDocument()
			tc.edit(&doc)
			snapshot, problems := Compile(doc, nil, nil)
			if len(problems) == 0 || snapshot.Digest() != "" {
				t.Fatalf("invalid compilation was usable: %+v", problems)
			}
		})
	}
}

func TestCompileValidatesDeclaredEdgePropertyIndexes(t *testing.T) {
	doc := DefaultDocument()
	doc.EdgeKinds = map[string]EdgeKind{
		"scope": {
			Name: "scope",
			Properties: map[string]Field{
				"home": {Type: "boolean"},
			},
			Indexes: []EdgePropertyIndex{{Name: "scope_home", Property: "home"}},
		},
	}
	snapshot, problems := Compile(doc, nil, nil)
	if len(problems) != 0 {
		t.Fatal(problems)
	}
	declared, ok := snapshot.Effective("").EdgeKind("scope")
	if !ok || declared.Indexes[0].Property != "home" {
		t.Fatalf("edge declaration was not compiled: %+v", declared)
	}

	for _, edit := range []func(*Document){
		func(d *Document) {
			d.EdgeKinds["scope"] = EdgeKind{Properties: map[string]Field{"Upper": {Type: "boolean"}}}
		},
		func(d *Document) {
			d.EdgeKinds["scope"] = EdgeKind{Properties: map[string]Field{strings.Repeat("a", 65): {Type: "string"}}}
		},
		func(d *Document) { d.EdgeKinds["scope"] = EdgeKind{Name: "other"} },
		func(d *Document) {
			d.EdgeKinds["scope"] = EdgeKind{Properties: map[string]Field{"home": {Type: "bogus"}}}
		},
		func(d *Document) {
			d.EdgeKinds["scope"] = EdgeKind{Properties: map[string]Field{"home": {Type: "boolean"}}, Indexes: []EdgePropertyIndex{{Name: "scope_home", Property: "missing"}}}
		},
	} {
		candidate := doc
		candidate.EdgeKinds = map[string]EdgeKind{"scope": doc.EdgeKinds["scope"]}
		edit(&candidate)
		if _, problems := Compile(candidate, nil, nil); len(problems) == 0 {
			t.Fatalf("accepted invalid edge declaration: %+v", candidate.EdgeKinds)
		}
	}
}

func TestCompileAcceptsCoveringEdgePropertyEndpoints(t *testing.T) {
	doc := DefaultDocument()
	doc.EdgeKinds = map[string]EdgeKind{"delivery": {Properties: map[string]Field{"label": {Type: "string"}}, Indexes: []EdgePropertyIndex{
		{Name: "outgoing", Property: "label", Key: []string{"source_ref"}, Include: []string{"target_ref"}},
		{Name: "incoming", Predicate: map[string]any{"properties.label": "done"}, Key: []string{"target_ref"}, Include: []string{"source_ref"}},
	}}}
	if _, problems := Compile(doc, nil, nil); len(problems) != 0 {
		t.Fatal(problems)
	}
}

func TestCompileRefusesUnsupportedEdgeDefaultsOwnershipAndIndexShapes(t *testing.T) {
	for _, tc := range []struct {
		name  string
		field Field
		index EdgePropertyIndex
	}{
		{"default", Field{Type: "boolean", Default: false}, EdgePropertyIndex{Name: "by_flag", Property: "flag"}},
		{"owner", Field{Type: "boolean", Owner: "publisher"}, EdgePropertyIndex{Name: "by_flag", Property: "flag"}},
		{"unfiltered", Field{Type: "boolean"}, EdgePropertyIndex{Name: "by_flag", Key: []string{"source_ref"}}},
		{"same_endpoint", Field{Type: "boolean"}, EdgePropertyIndex{Name: "by_flag", Property: "flag", Include: []string{"source_ref"}}},
		{"node_field", Field{Type: "boolean"}, EdgePropertyIndex{Name: "by_flag", Property: "flag", Key: []string{"fields.title"}}},
		{"noncanonical_predicate", Field{Type: "number"}, EdgePropertyIndex{Name: "by_flag", Predicate: map[string]any{"properties.flag": json.Number("1.0")}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc := DefaultDocument()
			doc.EdgeKinds = map[string]EdgeKind{"relation": {Properties: map[string]Field{"flag": tc.field}, Indexes: []EdgePropertyIndex{tc.index}}}
			if _, problems := Compile(doc, nil, PluginCatalog{"publisher": true}); len(problems) == 0 {
				t.Fatal("accepted edge declaration that cannot be enforced")
			}
		})
	}
}

func TestDecodeRejectsUnknownAndAmbiguousConfiguration(t *testing.T) {
	for _, input := range []string{
		`null`, `[]`, `{}`, // the empty object decodes as an overlay, tested below
		`{"priorities":[0,1]}`, `{"dependency_types":{}}`, `{"templates":{}}`, `{"roles":{}}`,
		`{"Statuses":{}}`, `{"statuses":{},"statuses":{}}`,
		`{"statuses":{"a":{"name":"A","category":"unstarted","category":"completed"}}}`,
		`{"statuses":{"a":{"name":null,"category":"unstarted"}}}`,
		`{"types":{"issue":{"name":"Issue","workflow":"issue","permissions":{}}}}`,
		`{"workflows":{"issue":{"slots":{"close":"done"},"transitions":[{"to":"done","guards":[{"kind":"permission","condition":true}]}]}}}`,
		`{"statuses":null}`, `{"statuses":{}} {}`, `{"statuses":{"a":null}}`,
		`{"types":{"issue":{"workflow":"issue","fields":{"x":{"type":"string","default":null}}}}}`,
	} {
		_, err := Decode([]byte(input))
		if input == `{}` {
			if err != nil {
				t.Fatal(err)
			}
			continue
		}
		if err == nil {
			t.Errorf("accepted %s", input)
		}
	}
	data, err := json.Marshal(DefaultDocument())
	if err != nil {
		t.Fatal(err)
	}
	doc, err := Decode(data)
	if err != nil {
		t.Fatal(err)
	}
	compileForTest(t, doc, nil)
}

func TestOverlayIsolationArchiveAndNoKeyReuse(t *testing.T) {
	base := DefaultDocument()
	base.Statuses["retired"] = Status{Name: "Retired", Category: Triage}
	base.Types["retired"] = Type{Name: "Old", Workflow: "issue", Archived: true}
	overlays := map[string]Document{
		"a": {Statuses: map[string]Status{"retired": {Archived: true}}},
		"b": {Types: map[string]Type{"issue": {Name: "B", Workflow: "issue"}}},
	}
	s, problems := Compile(base, overlays, nil)
	if len(problems) != 0 {
		t.Fatal(problems)
	}
	if status, _ := s.Effective("a").Status("retired"); !status.Archived || status.Category != Triage {
		t.Fatalf("archive changed definition: %+v", status)
	}
	if status, _ := s.Effective("b").Status("retired"); status.Archived {
		t.Fatal("archive leaked between projects")
	}
	if status, _ := s.Effective("unknown").Status("retired"); status.Archived {
		t.Fatal("archive leaked into base")
	}
	if len(s.Effective("b").document.Types["issue"].Fields) != 0 {
		t.Fatal("overlay kept base fields")
	}
	for _, overlay := range []Document{
		{Statuses: map[string]Status{"new": {Archived: true}}},
		{Types: map[string]Type{"retired": {Name: "Reused", Workflow: "issue"}}},
		{Statuses: map[string]Status{"todo": {Archived: true}}}, // active slot still targets it
		{Types: map[string]Type{"issue": {Name: "partial replacement"}}},
	} {
		if _, problems := Compile(base, map[string]Document{"a": overlay}, nil); len(problems) == 0 {
			t.Fatalf("accepted invalid overlay: %+v", overlay)
		}
	}
}

func TestCompiledSnapshotDoesNotAliasInputsOrDescriptions(t *testing.T) {
	doc := DefaultDocument()
	doc.Types["issue"].Fields["tags"] = Field{Type: "strings", Default: []string{"original"}}
	s, problems := Compile(doc, nil, nil)
	if len(problems) != 0 {
		t.Fatal(problems)
	}
	digest := s.Digest()
	delete(doc.Statuses, "todo")
	doc.Types["issue"].Fields["tags"].Default.([]string)[0] = "changed"
	description := s.Effective("").Document()
	description.Types["issue"].Fields["tags"].Default.([]any)[0] = "changed again"
	state, violations := Defaults(s.Effective(""), BeadState{Type: "issue"})
	if len(violations) != 0 {
		t.Fatal(violations)
	}
	if !reflect.DeepEqual(state.Fields["tags"], []any{"original"}) || s.Digest() != digest {
		t.Fatalf("snapshot mutated: %+v", state)
	}
	state.Fields["tags"].([]any)[0] = "changed default"
	state, _ = Defaults(s.Effective(""), BeadState{Type: "issue"})
	if !reflect.DeepEqual(state.Fields["tags"], []any{"original"}) {
		t.Fatal("default output aliases snapshot")
	}
}

func TestNonReadyTypeDoesNotRequireClaim(t *testing.T) {
	doc := DefaultDocument()
	typ := doc.Types["issue"]
	typ.ReadyEligible = boolFact(false)
	doc.Types["issue"] = typ
	delete(doc.Workflows["issue"].Slots, Claim)
	w := doc.Workflows["issue"]
	w.Initial = ""
	doc.Workflows["issue"] = w
	e := compileForTest(t, doc, nil)
	initial, ok := e.InitialStatus("issue")
	if !ok || e.ReadyEligible("issue", initial) {
		t.Fatal("non-ready type became ready")
	}
	if _, ok := e.SlotStatus("issue", Claim); ok {
		t.Fatal("absent claim slot resolved")
	}
}

func TestCompilationProblemsAreDeterministicallyOrdered(t *testing.T) {
	base := DefaultDocument()
	first := map[string]Document{"z": {Types: map[string]Type{"bad": {Workflow: "missing"}}}, "a": {Statuses: map[string]Status{"new": {Archived: true}}}}
	second := map[string]Document{"a": first["a"], "z": first["z"]}
	_, a := Compile(base, first, nil)
	_, b := Compile(base, second, nil)
	if len(a) == 0 || !reflect.DeepEqual(a, b) {
		t.Fatalf("nondeterministic problems: %+v %+v", a, b)
	}
	if !strings.HasPrefix(a[0].Path, "projects.a") {
		t.Fatal(a)
	}
}

func TestDeclaredBehaviorCompilerChecksEffectiveFieldPaths(t *testing.T) {
	base := DeclaredDefaultDocument()
	accepted := base.Types["issue"]
	delete(accepted.Fields, "template")
	if _, problems := Compile(DeclaredDefaultDocument(), map[string]Document{"p": {Types: map[string]Type{"issue": accepted}}}, nil); len(problems) == 0 {
		t.Fatal("overlay removed a referenced guard field")
	}
	for _, tc := range []struct {
		name string
		edit func(*Document)
	}{
		{"unknown sort field", func(d *Document) { d.Workflows["issue"].ReadyOrder[0].Field = "fields.unknown" }},
		{"list sort field", func(d *Document) { d.Workflows["issue"].ReadyOrder[0].Field = "fields.labels" }},
		{"no direction", func(d *Document) { d.Workflows["issue"].ReadyOrder[0].Direction = "" }},
		{"duplicate path", func(d *Document) { d.Workflows["issue"].ReadyOrder[0].Field = "id" }},
		{"guard value type", func(d *Document) { d.Workflows["issue"].Transitions[0].Guards[0].Value = "false" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := DeclaredDefaultDocument()
			tc.edit(&d)
			if _, problems := Compile(d, nil, nil); len(problems) == 0 {
				t.Fatal("invalid behavior compiled")
			}
		})
	}
}

func TestMarkedTypeMayOmitOrderingAndGuards(t *testing.T) {
	doc := DefaultDocument()
	typ := doc.Types["issue"]
	typ.Fields = map[string]Field{"priority": {Type: "string"}, "template": {Type: "string"}}
	doc.Types["issue"] = typ
	wf := doc.Workflows["issue"]
	for i := range wf.Transitions {
		wf.Transitions[i].Guards = nil
	}
	doc.Workflows["issue"] = wf
	snap, problems := Compile(doc, nil, nil)
	if len(problems) != 0 {
		t.Fatal(problems)
	}
	rev := model.Natural64(1)
	snap, problems = snap.AtSourceRevision(rev, &rev)
	if len(problems) != 0 {
		t.Fatal(problems)
	}
	e := snap.Effective("").ForRuntime()
	row, vs := Defaults(e, BeadState{Type: "issue", Fields: map[string]any{"priority": "display", "template": "example"}})
	if len(vs) != 0 {
		t.Fatal(vs)
	}
	if vs = Validate(e, nil, &row, "bead.create", GuardFacts{}); len(vs) != 0 {
		t.Fatal(vs)
	}
	if _, vs := Transition(e, row, Claim, GuardFacts{}); len(vs) != 0 || !e.ReadyFieldsPass(row) {
		t.Fatalf("omitted guard influenced claim or eligibility: %+v", vs)
	}
	older, _ := e.ReadyTuple("issue", "z", row.Fields, time.Unix(0, 0))
	newerA, _ := e.ReadyTuple("issue", "a", row.Fields, time.Unix(1, 0))
	newerB, _ := e.ReadyTuple("issue", "b", row.Fields, time.Unix(1, 0))
	if older.Compare(newerA) >= 0 || newerA.Compare(newerB) >= 0 {
		t.Fatal("missing ready_order must use createdAt, ID")
	}
}

func TestDeclaredReadyOrderComparesScalarsWithoutRounding(t *testing.T) {
	doc := DeclaredDefaultDocument()
	typ := doc.Types["issue"]
	typ.Fields["rank"] = Field{Type: "number"}
	typ.Fields["label"] = Field{Type: "string"}
	typ.ReadyOrder = []SortField{{"fields.rank", "asc"}, {"fields.label", "desc"}}
	doc.Types["issue"] = typ
	snapshot, problems := Compile(doc, nil, nil)
	if len(problems) != 0 {
		t.Fatal(problems)
	}
	rev := model.Natural64(4)
	snapshot, problems = snapshot.AtSourceRevision(rev, &rev)
	if len(problems) != 0 {
		t.Fatal(problems)
	}
	effective := snapshot.Effective("")
	key := func(n, label string) ReadyTuple {
		t.Helper()
		fields := map[string]any{"rank": json.Number(n), "label": label}
		tuple, violations := effective.ReadyTuple("issue", "same", fields, time.Unix(0, 0))
		if len(violations) != 0 {
			t.Fatal(violations)
		}
		return tuple
	}
	for _, pair := range [][2]string{{"-1e1000000000", "-1"}, {"-0.03", "-0.002"}, {"-1e-1000000000", "0"}, {"9007199254740992", "9007199254740993"}, {"1e999999999", "1e1000000000"}} {
		if key(pair[0], "x").Compare(key(pair[1], "x")) >= 0 {
			t.Fatal("numeric order", pair)
		}
	}
	if key("1.00", "abc").Compare(key("10e-1", "abc")) != 0 {
		t.Fatal("equal decimal spellings must compare equally")
	}
	if key("1", "ab").Compare(key("1", "a")) >= 0 || key("1", "é").Compare(key("1", "z")) >= 0 {
		t.Fatal("descending string order must compare the original UTF-8 strings")
	}
}

func TestReadyStorageKeyMatchesTupleComparison(t *testing.T) {
	distantExponent := strings.Repeat("9", 90)
	var scalars []sortValue
	for _, number := range []string{"-1e" + distantExponent, "-1.201", "-1.2", "-1e-" + distantExponent, "-0", "0e20", "1e-" + distantExponent, "1.2", "1.200", "1.201", "9007199254740993", "1e" + distantExponent} {
		scalars = append(scalars, sortValue{kind: "number", number: decimalOf(number)})
	}
	for _, str := range []string{"", "\x00", "\x00\x00", "\x00a", "a", "a\x00", "aa", "é"} {
		scalars = append(scalars, sortValue{kind: "text", text: str})
	}
	scalars = append(scalars,
		sortValue{kind: "boolean"}, sortValue{kind: "boolean", text: "true"},
		sortValue{kind: "time", instant: time.Time{}},
		sortValue{kind: "time", instant: time.Unix(-1, 999999999)},
		sortValue{kind: "time", instant: time.Unix(0, 0)},
		sortValue{kind: "time", instant: time.Unix(0, 1)},
		sortValue{kind: "time", instant: time.Unix(0, 1).In(time.FixedZone("local", -7*3600))},
		sortValue{kind: "time", instant: time.Date(9999, 12, 31, 0, 0, 0, 0, time.UTC)},
		sortValue{kind: "number", missing: true}, sortValue{kind: "text", missing: true},
	)
	tuples := []ReadyTuple{nil}
	for _, scalar := range scalars {
		for _, descending := range []bool{false, true} {
			scalar.desc = descending
			// A following field can reverse a tie but cannot break prefix
			// ordering inside the previous field's value.
			tuples = append(tuples, ReadyTuple{scalar}, ReadyTuple{scalar, {kind: "text", text: "a"}}, ReadyTuple{scalar, {kind: "text", text: "z"}})
		}
	}
	keys := make([][]byte, len(tuples))
	for i := range tuples {
		keys[i] = tuples[i].StorageKey()
	}
	for i, a := range tuples {
		for j, b := range tuples {
			if got, want := bytes.Compare(keys[i], keys[j]), a.Compare(b); got != want {
				t.Fatalf("byte order for %v and %v = %d, tuple order = %d", a, b, got, want)
			}
		}
	}
}

func TestMigrationMarkerRequiresExplicitFieldGuard(t *testing.T) {
	base := DefaultDocument()
	snap, problems := Compile(base, nil, nil)
	if len(problems) != 0 {
		t.Fatal(problems)
	}
	rev := model.Natural64(1)
	if _, problems = snap.AtSourceRevision(rev, nil); len(problems) != 0 {
		t.Fatal("pre-cutover source refused", problems)
	}
	_, problems = snap.AtSourceRevision(rev, &rev)
	if len(problems) == 0 || !strings.Contains(problems[0].Path, ".guards[") || !strings.Contains(problems[0].Message, "field_equals") {
		t.Fatal("marked legacy guard needs a specific refusal", problems)
	}
}

func TestGlobalAllocatorPolicyHasOneNamespaceAndRequiresMarkedSource(t *testing.T) {
	policy, err := Decode([]byte(`{"allocator":{"default_prefix":null,"id_shape":"hex-counter","id_min_length":10,"prefix_resolver":"global-default"}}`))
	if err != nil || policy.Allocator.DefaultPrefix != nil {
		t.Fatal(policy, err)
	}
	base := DeclaredDefaultDocument()
	base.Allocator = policy.Allocator
	observed := model.Natural64(7)
	source := Source{Base: base}
	if _, problems := source.Candidate(observed); len(problems) == 0 {
		t.Fatal("unmarked allocator accepted")
	}
	source.MigrationRevision = &observed
	snap, problems := source.Candidate(observed)
	if len(problems) != 0 {
		t.Fatal(problems)
	}
	prefix := "ACCT-"
	base.Allocator.DefaultPrefix = &prefix
	next, problems := source.Candidate(observed)
	if len(problems) != 0 || next.Digest() == snap.Digest() {
		t.Fatalf("allocator not bound into ontology digest: %v", problems)
	}
	if _, problems := Compile(base, map[string]Document{"team": policy}, nil); len(problems) == 0 {
		t.Fatal("accepted per-scope allocator policy")
	}
	for _, bad := range []string{"", "bad", "a/b-"} {
		base.Allocator.DefaultPrefix = &bad
		if _, problems := Compile(base, nil, nil); len(problems) == 0 {
			t.Errorf("accepted prefix %q", bad)
		}
	}
}
