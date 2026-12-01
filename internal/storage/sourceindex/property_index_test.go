package sourceindex

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

func TestVerifyImageExcludesOnlyPreCutoverImportedSourceEdges(t *testing.T) {
	row := driver.Record{Ref: model.RefByID("source/edge/imported", "0"), Kind: "edge", Revision: "7", Body: []byte(`{"from":"one","to":"two","type":"blocks"}`)}
	id := key(row.Ref)
	stage := PropertyStage{Sources: map[string]driver.EdgePropertySource{
		id: {Anchor: row.Ref, Source: row.Ref, BodyDigest: driver.EdgePropertyBodyDigest(row.Body)},
	}}
	if _, err := stage.ChangeSource(row, Declaration{}); !errors.Is(err, driver.ErrUnsupported) {
		t.Fatalf("indexed staged provenance mirror: %v", err)
	}
	if err := VerifyImage(nil, id, row, "8"); err != nil {
		t.Fatalf("pre-cutover mirror required an index anchor: %v", err)
	}
	digest := driver.EdgePropertyBodyDigest(row.Body)
	if err := VerifyImage(map[string]string{id: digest}, id, row, "8"); !errors.Is(err, driver.ErrUnsupported) {
		t.Fatalf("indexed provenance mirror: %v", err)
	}
	for _, revision := range []model.Revision{"0", "7.0", "8", "9"} {
		row.Revision = revision
		if err := VerifyImage(nil, id, row, "8"); !errors.Is(err, driver.ErrUnsupported) {
			t.Fatalf("invalid provenance revision %s: %v", revision, err)
		}
	}
	row.Ref = model.RefByID("ordinary-edge", "0")
	if err := VerifyImage(nil, key(row.Ref), row, "8"); !errors.Is(err, driver.ErrUnsupported) {
		t.Fatalf("omitted standalone edge: %v", err)
	}
}

func TestCompileReadyOntologyBindsDigestAndGeneration(t *testing.T) {
	ref := model.RefByID("ontology/ready", "0")
	source := ontology.Source{Base: ontology.DefaultDocument()}
	raw, err := json.Marshal(source)
	if err != nil {
		t.Fatal(err)
	}
	revision := model.Natural64(3)
	snapshot, problems := source.Candidate(revision)
	if len(problems) != 0 {
		t.Fatal(problems)
	}
	for _, tc := range []struct {
		name       string
		generation model.Revision
		digest     string
		want       error
	}{
		{"older matching source", "4", snapshot.Digest(), nil},
		{"source newer than generation", "2", snapshot.Digest(), driver.ErrUnsupported},
		{"digest mismatch", "4", strings.Repeat("f", 64), driver.ErrUnsupported},
	} {
		t.Run(tc.name, func(t *testing.T) {
			row := driver.Record{Ref: ref, Kind: "ontology", Revision: revision, Body: raw}
			got, err := CompileReadyOntology(row, ref, tc.generation, tc.digest)
			if !errors.Is(err, tc.want) || err == nil && got.Digest() != snapshot.Digest() {
				t.Fatalf("compile protected source: digest=%q err=%v, want %v", got.Digest(), err, tc.want)
			}
		})
	}
}

func TestPropertyIndexKeyUsesCanonicalPredicateBytes(t *testing.T) {
	index := ontology.EdgePropertyIndex{Name: "scope_home", Property: "home"}
	link := driver.SourceLink{Kind: "scope", To: model.RefByID("project", model.Natural64(1)), Properties: model.LinkProperties{"home": json.RawMessage("true")}}
	key, found, err := PropertyIndexKey("scope", index, link)
	if err != nil || !found {
		t.Fatalf("property index key: found=%v err=%v", found, err)
	}
	want := []byte("scope\x00scope_home\x00properties.home\x00true")
	if !bytes.Equal(key, want) {
		t.Fatalf("key=%q want %q", key, want)
	}
	link.Properties = nil
	if key, found, err := PropertyIndexKey("scope", index, link); err != nil || found || key != nil {
		t.Fatalf("missing predicate: key=%q found=%v err=%v", key, found, err)
	}
}

func TestPropertyIndexKeyEvaluatesTypedPredicates(t *testing.T) {
	index := ontology.EdgePropertyIndex{Name: "scope_home", Key: []string{"source_ref"}, Predicate: map[string]any{"properties.home": true}, Include: []string{"target_ref"}}
	link := driver.SourceLink{Kind: "scope", To: model.RefByID("project", model.Natural64(1)), Properties: model.LinkProperties{"home": json.RawMessage("true")}}
	if _, found, err := PropertyIndexKey("scope", index, link); err != nil || !found {
		t.Fatalf("matching predicate: found=%v err=%v", found, err)
	}
	link.Properties["home"] = json.RawMessage("false")
	if _, found, err := PropertyIndexKey("scope", index, link); err != nil || found {
		t.Fatalf("nonmatching predicate: found=%v err=%v", found, err)
	}
}

func TestOverlayRemovesReplacedPropertyIndexRows(t *testing.T) {
	index := ontology.EdgePropertyIndex{Name: "scope_home", Property: "home"}
	link := driver.SourceLink{Kind: "scope", To: model.RefByID("project", model.Natural64(1)), Properties: model.LinkProperties{"home": json.RawMessage("true")}}
	key, found, err := PropertyIndexKey("scope", index, link)
	if err != nil || !found {
		t.Fatal(err)
	}
	overlay := Overlay{}
	overlay.SetPropertyIndexes(map[string][]ontology.EdgePropertyIndex{"scope": {index}})
	overlay.Replace("source", &Declaration{Links: []driver.SourceLink{link}})
	if got := overlay.PropertySources("scope", index.Name, string(key)); len(got) != 1 || got[0] != "source" {
		t.Fatalf("property rows=%v", got)
	}
	overlay.Replace("source", nil)
	if got := overlay.PropertySources("scope", index.Name, string(key)); len(got) != 0 {
		t.Fatalf("stale property rows=%v", got)
	}
}

func TestPropertyIndexKeyRejectsNonCanonicalPredicate(t *testing.T) {
	index := ontology.EdgePropertyIndex{Name: "scope_home", Property: "home"}
	link := driver.SourceLink{Kind: "scope", To: model.RefByID("project", model.Natural64(1)), Properties: model.LinkProperties{"home": json.RawMessage(`{"b":2,"a":1}`)}}
	if _, _, err := PropertyIndexKey("scope", index, link); err == nil {
		t.Fatal("accepted noncanonical predicate")
	}
}

func TestOverlayPropertyIndexUpdatesAndRemovesSources(t *testing.T) {
	index := ontology.EdgePropertyIndex{Name: "scope_home", Property: "home"}
	target := model.RefByID("project", model.Natural64(1))
	link := driver.SourceLink{Kind: "scope", To: target, Properties: model.LinkProperties{"home": json.RawMessage("true")}, Indexes: []ontology.EdgePropertyIndex{index}}
	key, found, err := PropertyIndexKey(link.Kind, index, link)
	if err != nil || !found {
		t.Fatalf("property index key: found=%v err=%v", found, err)
	}
	overlay := Overlay{}
	overlay.Replace("source", &Declaration{Graph: true, Links: []driver.SourceLink{link}})
	if got := overlay.PropertySources("scope", index.Name, string(key)); len(got) != 1 || got[0] != "source" {
		t.Fatalf("property sources after insert: %v", got)
	}
	overlay.Replace("source", nil)
	if got := overlay.PropertySources("scope", index.Name, string(key)); len(got) != 0 {
		t.Fatalf("property sources retained after removal: %v", got)
	}
}

func TestOverlayOwnsIndexDefinitionsAcrossReplacement(t *testing.T) {
	idx := ontology.EdgePropertyIndex{Name: "roles", Key: []string{"source_ref"}, Include: []string{"target_ref"}, Predicate: map[string]any{"properties.role": []any{"lead"}}}
	link := driver.SourceLink{Kind: "membership", To: model.RefByID("node", model.Natural64(0)), Properties: model.LinkProperties{"role": json.RawMessage(`["lead"]`)}}
	want, ok, err := PropertyIndexKey(link.Kind, idx, link)
	if err != nil || !ok {
		t.Fatal(err)
	}
	overlay := Overlay{}
	overlay.SetPropertyIndexes(map[string][]ontology.EdgePropertyIndex{link.Kind: {idx}})
	decl := Declaration{Links: []driver.SourceLink{link}}
	overlay.Replace("source", &decl)
	idx.Predicate["properties.role"].([]any)[0] = "changed"
	idx.Key[0], idx.Include[0] = "changed", "changed"
	link.Properties["role"][2] = 'x'
	stored := overlay.Declarations["source"].Links[0]
	if stored.Indexes[0].Key[0] != "source_ref" || stored.Indexes[0].Include[0] != "target_ref" || stored.Indexes[0].Predicate["properties.role"].([]any)[0] != "lead" || string(stored.Properties["role"]) != `["lead"]` {
		t.Fatalf("staged index aliases caller state: %+v", stored)
	}
	overlay.SetPropertyIndexes(nil)
	other := link.Clone()
	other.Indexes = []ontology.EdgePropertyIndex{{Name: "new", Property: "role"}}
	overlay.Replace("other", &Declaration{Links: []driver.SourceLink{other}})
	overlay.Replace("source", nil)
	if got := overlay.PropertySources(link.Kind, idx.Name, string(want)); len(got) != 0 {
		t.Fatalf("replacing the kind's declarations left a stale source: %v", got)
	}
}

func TestIndexRejectsAlternateDecimalEncodings(t *testing.T) {
	idx := ontology.EdgePropertyIndex{Name: "score", Predicate: map[string]any{"properties.score": json.Number("1")}}
	link := driver.SourceLink{Kind: "ranked", Properties: model.LinkProperties{"score": json.RawMessage("1")}}
	if _, found, err := PropertyIndexKey(link.Kind, idx, link); !found || err != nil {
		t.Fatalf("canonical numeric equality: found=%t err=%v", found, err)
	}
	for _, raw := range []string{"1.0", "1e0"} {
		link.Properties["score"] = json.RawMessage(raw)
		if _, _, err := PropertyIndexKey(link.Kind, idx, link); err == nil {
			t.Fatalf("alternate encoding %s accepted by index", raw)
		}
	}
}

func TestIndexEqualityPreservesNumbersAcrossCodecAndGoTypes(t *testing.T) {
	const number = "9007199254740993"
	link := driver.SourceLink{Kind: "ranked"}
	if err := json.Unmarshal([]byte(`{"weight":`+number+`}`), &link.Properties); err != nil {
		t.Fatal(err)
	}
	var want []byte
	for _, n := range []any{int64(9007199254740993), json.Number(number)} {
		index := ontology.EdgePropertyIndex{Name: "rank", Predicate: map[string]any{"properties.weight": n}}
		got, found, err := PropertyIndexKey(link.Kind, index, link)
		if !found || err != nil || (want != nil && !bytes.Equal(want, got)) {
			t.Fatalf("bad equality key for %T: %q found=%v err=%v", n, got, found, err)
		}
		want = got
	}
	if !bytes.HasSuffix(want, []byte(number)) {
		t.Fatalf("index rounded the integer: %q", want)
	}
}

func TestReconcileEndpointUsesProtectedOverlay(t *testing.T) {
	doc := ontology.DeclaredDefaultDocument()
	doc.Types["collection"] = doc.Types["issue"]
	doc.ScopeTypes = map[string]ontology.ScopeType{"collection": {
		NodeType: "collection", Active: ontology.ScopeActivity{StatusCategories: []ontology.Category{ontology.Unstarted}},
	}}
	migration := model.Natural64(2)
	snapshot, problems := (ontology.Source{Base: doc, MigrationRevision: &migration}).Candidate(migration)
	if len(problems) != 0 {
		t.Fatal(problems)
	}
	compiled := func() (ontology.Snapshot, error) { return snapshot, nil }
	rev := model.Natural64(5)
	ref := model.RefByID("member", "0")
	for _, tc := range []struct {
		name, typ, status, declared, bodyProject string
		bodyRevision                             model.Revision
		dropLinks, legacy, want                  bool
	}{
		{name: "neutral", typ: "issue", status: "todo", bodyRevision: rev, want: true},
		{name: "ordinary status", typ: "issue", status: "in_progress", bodyRevision: rev, want: true},
		{name: "target status", typ: "collection", status: "done", bodyRevision: rev},
		{name: "unknown status", typ: "issue", status: "absent", bodyRevision: rev},
		{name: "stale body", typ: "issue", status: "todo", bodyRevision: migration},
		{name: "conflicting declaration", typ: "issue", status: "todo", declared: "other", bodyRevision: rev},
		{name: "legacy project member", typ: "issue", status: "todo", bodyProject: "sealed", bodyRevision: rev},
		{name: "missing prior relations", typ: "issue", status: "todo", dropLinks: true, bodyRevision: rev},
		{name: "prior epoch", typ: "issue", status: "in_progress", legacy: true, bodyRevision: rev},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := driver.EdgePropertySource{Anchor: ref, Source: ref, Project: "sealed", Endpoint: &driver.EdgePropertyEndpoint{Type: tc.typ, Status: "todo"}}
			if tc.dropLinks {
				before.Links = []driver.SourceLink{{Relation: "placement"}}
			}
			after := driver.EdgePropertySource{Anchor: ref, Source: ref, Project: tc.declared, Endpoint: &driver.EdgePropertyEndpoint{Type: tc.typ, Status: tc.status}}
			body := map[string]any{"id": ref.ID, "type": tc.typ, "name": "Member", "status": tc.status, "fields": map[string]any{}, "revision": tc.bodyRevision}
			if tc.bodyProject != "" {
				body["project"] = tc.bodyProject
			}
			data, err := json.Marshal(body)
			if err != nil {
				t.Fatal(err)
			}
			lookup := compiled
			if tc.legacy {
				lookup = nil
			}
			got, ok := ReconcileEndpoint(EndpointKey(before), after, driver.Record{Kind: "bead", Ref: ref, Body: data}, rev, lookup)
			if ok != tc.want || ok && got.Project != "sealed" {
				t.Fatalf("admission %t project %q, wanted admission %t", ok, got.Project, tc.want)
			}
		})
	}
}

func TestScopeReadyMemberRestrictions(t *testing.T) {
	const invalid = "task-\xff"
	const replacement = "task-\ufffd"
	for _, tc := range []struct {
		name                     string
		resources, allowed, want []string
	}{
		{"unrestricted", nil, nil, nil},
		{"empty resources", []string{}, nil, nil},
		{"empty grant", nil, []string{}, []string{}},
		{"empty grant with resources", []string{"a"}, []string{}, []string{}},
		{"resources only", []string{"a", "a", "b"}, nil, []string{"a", "b"}},
		{"grants only", nil, []string{"a", "a", "b"}, []string{"a", "b"}},
		{"grants and empty resources", []string{}, []string{"b"}, []string{"b"}},
		{"smaller resource set", []string{"a", "b"}, []string{"b", "c", "b"}, []string{"b"}},
		{"smaller grant set", []string{"a", "b", "b"}, []string{"b", "c"}, []string{"b"}},
		{"disjoint", []string{"a"}, []string{"b"}, []string{}},
		{"invalid resources only", []string{invalid, "a\x00b"}, nil, []string{}},
		{"invalid grants only", nil, []string{invalid, "a\x00b"}, []string{}},
		{"invalid resource is distinct", []string{invalid}, []string{replacement}, []string{}},
		{"invalid grant is distinct", []string{replacement}, []string{invalid}, []string{}},
		{"valid replacement character", []string{invalid, replacement}, []string{replacement, replacement}, []string{replacement}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := scopeReadyMembers(tc.resources, tc.allowed)
			if (got == nil) != (tc.want == nil) || !slices.Equal(got, tc.want) {
				t.Fatalf("member restrictions gave %#v, want %#v", got, tc.want)
			}
		})
	}
}

// A SQLite store from before the scope-ready projection has no ready epoch table.
// A read-only caller reads its missing ready row as absent instead of creating the
// table, and only a SQLite read is changed by it.
func TestReadyEpochsReadsAnAbsentProjectionAsEmpty(t *testing.T) {
	ctx := context.Background()
	if got := SQLite.readyEpochs(ctx); got != "scope_ready_epochs" {
		t.Fatalf("SQLite relation = %q", got)
	}
	absent := WithoutReadyProjection(ctx)
	got := SQLite.readyEpochs(absent)
	if !strings.HasPrefix(got, "(SELECT NULL AS incarnation,") || !strings.HasSuffix(got, "WHERE 0)") {
		t.Fatalf("absent SQLite relation = %q", got)
	}
	for _, column := range []string{"incarnation", "generation", "source_id", "closure_through", "rank_through"} {
		if !strings.Contains(got, "NULL AS "+column) {
			t.Fatalf("absent relation lacks column %s: %q", column, got)
		}
	}
	if got := Postgres.readyEpochs(absent); got != "plug_postgres.scope_ready_epochs" {
		t.Fatalf("PostgreSQL relation changed: %q", got)
	}
}

func TestPropertyEpochCacheClearsAndRejectsAnEndedSnapshot(t *testing.T) {
	lifetime, cancel := context.WithCancel(t.Context())
	defer cancel()
	cache := NewPropertyEpochCache(lifetime)
	cache.epoch = &propertyEpoch{Ontology: "ontology-digest", Generation: 7}
	cache.readyTable = SQLite.readyEpochs(t.Context())
	epoch, err := cache.read(t.Context(), SQLite, nil, driver.Meta{}, 7, "ontology-digest")
	if err != nil || epoch.Generation != 7 {
		t.Fatalf("pinned epoch: %+v err=%v", epoch, err)
	}
	cancel()
	if _, err := cache.read(t.Context(), SQLite, nil, driver.Meta{}, 7, "ontology-digest"); !errors.Is(err, sql.ErrTxDone) {
		t.Fatalf("ended snapshot returned a cached epoch: %v", err)
	}
	cache.Clear()
	if cache.epoch != nil {
		t.Fatal("clearing the reader retained its epoch")
	}
}
