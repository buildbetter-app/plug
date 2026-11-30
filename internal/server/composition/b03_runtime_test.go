package composition

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	coreevents "github.com/buildbetter-app/plugs/internal/core/events"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/pipeline"
	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/internal/core/viewops"
	"github.com/buildbetter-app/plugs/internal/plugins/authnapikey"
	"github.com/buildbetter-app/plugs/internal/server/authn"
	"github.com/buildbetter-app/plugs/internal/server/rpc"
	"github.com/buildbetter-app/plugs/internal/server/transport/inprocess"
	"github.com/buildbetter-app/plugs/internal/storage/conformance"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/buildbetter-app/plugs/internal/storage/memory"
)

var configuredOntologyRef = model.Ref{ID: "ontology/b03-runtime"}

func seedConfiguredStore(t *testing.T, kind string, body []byte) *memory.Store {
	t.Helper()
	store := memory.New()
	lease, err := store.Lease(context.Background(), "b03-runtime-seed", driver.LeaseTTL)
	if err != nil {
		t.Fatal(err)
	}
	if kind != "" {
		_, err = conformance.Seed(context.Background(), store, lease, driver.ChangesetHeader{
			Principal: model.PrincipalRef{Kind: "system", ID: "b03-runtime-seed"},
			Time:      time.Date(2026, 11, 3, 0, 0, 0, 0, time.UTC),
		}, []conformance.FixtureChange{{Ref: configuredOntologyRef, Kind: kind, Op: model.OpCreate, Body: body}})
		if err != nil {
			_ = lease.Release(context.Background())
			_ = store.Close()
			t.Fatal(err)
		}
	}
	if err := lease.Release(context.Background()); err != nil {
		_ = store.Close()
		t.Fatal(err)
	}
	return store
}

func configuredSourceBody(t *testing.T) []byte {
	t.Helper()
	body, err := service.MarshalOntologySource(service.OntologySource{Base: ontology.DefaultDocument()})
	if err != nil {
		t.Fatal(err)
	}
	return body
}

func uncompilableSourceBody(t *testing.T) []byte {
	t.Helper()
	doc := ontology.DefaultDocument()
	typ := doc.Types["issue"]
	typ.Fields["expression"] = ontology.Field{Type: "expression"}
	doc.Types["issue"] = typ
	body, err := service.MarshalOntologySource(service.OntologySource{Base: doc})
	if err != nil {
		t.Fatal(err)
	}
	return body
}

func runtimeJSONCall(t *testing.T, transport *inprocess.Transport, method string, params map[string]any, project, key string) json.RawMessage {
	t.Helper()
	if params == nil {
		params = map[string]any{}
	}
	params["_meta"] = map[string]any{"project": project, "idempotencyKey": key}
	raw, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": key, "method": method, "params": params})
	if err != nil {
		t.Fatal(err)
	}
	response, err := transport.RoundTrip(context.Background(), raw)
	if err != nil {
		t.Fatalf("%s transport: %v", method, err)
	}
	var envelope struct {
		Result json.RawMessage `json:"result"`
		Error  *struct {
			Data struct {
				Code string `json:"code"`
				Hint string `json:"hint"`
			} `json:"data"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(response, &envelope); err != nil {
		t.Fatalf("%s response: %s: %v", method, response, err)
	}
	if envelope.Error != nil {
		t.Fatalf("%s refused: %s (%s; hint=%s)", method, envelope.Error.Data.Code, envelope.Error.Message, envelope.Error.Data.Hint)
	}
	return envelope.Result
}

func runtimeEventListContains(t *testing.T, transport *inprocess.Transport, project, eventType, resource string) bool {
	t.Helper()
	var cursor string
	for i := 0; i < 8; i++ {
		params := map[string]any{"filter": map[string]any{"events": []string{eventType}}, "limit": 100}
		if cursor != "" {
			params["after"] = cursor
		}
		raw := runtimeJSONCall(t, transport, "event.list", params, project, fmt.Sprintf("%032x", 0x70+i))
		var page struct {
			Events []json.RawMessage `json:"events"`
			Cursor string            `json:"cursor"`
		}
		if err := json.Unmarshal(raw, &page); err != nil {
			t.Fatal(err)
		}
		for _, event := range page.Events {
			if strings.Contains(string(event), eventType) && strings.Contains(string(event), resource) {
				return true
			}
		}
		if page.Cursor == "" || page.Cursor == cursor {
			return false
		}
		cursor = page.Cursor
	}
	return false
}

func TestConfiguredHistoricalReadsUseTheOntologyAtTheRequestedRevision(t *testing.T) {
	ctx := context.Background()
	store := memory.New()
	t.Cleanup(func() { _ = store.Close() })
	lease, err := store.Lease(ctx, "historical-ontology", driver.LeaseTTL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = lease.Release(ctx) })
	seed := func(changes ...conformance.FixtureChange) model.Revision {
		t.Helper()
		change, err := conformance.Seed(ctx, store, lease, driver.ChangesetHeader{}, changes)
		if err != nil {
			t.Fatal(err)
		}
		return change.Revision
	}
	marker := model.Natural64(2)
	catalog := func(op model.OpKind, kind string, migrated bool) conformance.FixtureChange {
		t.Helper()
		source := service.OntologySource{Base: ontology.LegacyDefaultDocument()}
		if migrated {
			source.Base, source.MigrationRevision = ontology.DeclaredDefaultDocument(), &marker
		}
		source.Base.Types["issue"].Fields["estimate"] = ontology.Field{Type: kind}
		source.Base.EdgeKinds = map[string]ontology.EdgeKind{"relates-to": {Name: "relates-to", Properties: map[string]ontology.Field{
			"weight": {Type: kind},
		}}}
		source.Base.EdgeKinds["blocks"] = ontology.EdgeKind{Name: "blocks", Properties: map[string]ontology.Field{"weight": {Type: "boolean"}}}
		body, err := service.MarshalOntologySource(source)
		if err != nil {
			t.Fatal(err)
		}
		return conformance.FixtureChange{Kind: "ontology", Ref: configuredOntologyRef, Body: body, Op: op}
	}
	item, target := model.Ref{ID: "item"}, model.Ref{ID: "target"}
	row := func(op model.OpKind, ref model.Ref, value json.RawMessage) conformance.FixtureChange {
		t.Helper()
		graph := &conformance.FixtureGraphSource{}
		doc := pipeline.Document{Project: "b03-runtime", ID: ref.ID, Type: "issue", Fields: map[string]any{"status": "todo", "priority": 2}}
		if value != nil {
			doc.Fields["estimate"] = value
			properties := model.LinkProperties{"weight": value}
			doc.Links = []pipeline.Link{{Kind: "relates-to", To: target, Properties: properties}}
			graph.Links = []driver.SourceLink{{Kind: "relates-to", To: target, Properties: properties}}
		}
		body, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		return conformance.FixtureChange{Kind: "bead", Ref: ref, Body: body, Graph: graph, Op: op}
	}
	// Reconstruct a trusted historical ledger. The later source is installed
	// only after the numeric field and typed edge have both been removed.
	numeric := json.RawMessage("7")
	legacy := seed(catalog(model.OpCreate, "integer", false), row(model.OpCreate, item, numeric), row(model.OpCreate, target, nil))
	marked := seed(catalog(model.OpPatch, "integer", true), row(model.OpPatch, item, numeric))
	// The selected bead still belongs to its earlier integer catalog when
	// history.get pins a later revision at which only its catalog changed.
	newerCatalog := seed(catalog(model.OpPatch, "string", true))
	// This damaged version has a value the future schema would accept.
	damaged := seed(catalog(model.OpPatch, "integer", true), row(model.OpPatch, item, json.RawMessage(`"wrong while numeric"`)))
	// The bead fields are valid at this revision. Only the edge violates its schema.
	properties := model.LinkProperties{"weight": json.RawMessage(`"heavy"`)}
	edgeOnly, err := json.Marshal(pipeline.Document{ID: item.ID, Type: "issue", Project: "b03-runtime",
		Fields: map[string]any{"status": "todo", "priority": 2},
		Links:  []pipeline.Link{{Kind: "blocks", To: target, Properties: properties}},
	})
	if err != nil {
		t.Fatal(err)
	}
	badEdge := conformance.FixtureChange{Kind: "bead", Ref: item, Body: edgeOnly, Op: model.OpPatch,
		Graph: &conformance.FixtureGraphSource{Links: []driver.SourceLink{{Kind: "blocks", To: target, Properties: properties}}},
	}
	damagedEdge := seed(badEdge)
	malformedTitle := row(model.OpPatch, item, nil)
	malformedTitle.Body = []byte(`{"id":"item","type":"issue","project":"b03-runtime","fields":{"status":"todo","title":false}}`)
	damagedTitle := seed(malformedTitle)
	removed := seed(row(model.OpPatch, item, nil))
	seed(catalog(model.OpPatch, "string", true))
	current := seed(row(model.OpPatch, item, json.RawMessage(`"seven"`)))
	if err := lease.Release(ctx); err != nil {
		t.Fatal(err)
	}
	runtime, err := Open(ctx, Config{
		Driver: "memory", Project: "b03-runtime", Address: DefaultAddress,
		StoreFactory: func(context.Context, string, driver.Config) (driver.Store, error) { return store, nil },
		Ontology:     &OntologyConfig{Source: service.StaticOntologySource(configuredOntologyRef)},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = runtime.Close(ctx) })
	transport := inprocess.New(runtime.RPC)
	type bead struct {
		ID     string
		Fields struct{ Estimate json.RawMessage }
		Links  []struct{ Properties model.LinkProperties }
	}
	for _, tc := range []struct {
		at   model.Revision
		want string
	}{{legacy, "7"}, {marked, "7"}, {removed, ""}, {current, `"seven"`}} {
		t.Run("revision="+tc.at.String(), func(t *testing.T) {
			at := map[string]any{"revision": tc.at}
			get := runtimeJSONCall(t, transport, "bead.get", map[string]any{"id": item, "asOf": at}, "b03-runtime", "000000000000000000000000000000a1")
			var point struct{ Bead bead }
			if err := json.Unmarshal(get, &point); err != nil {
				t.Fatal(err)
			}
			definition := map[string]any{"filter": map[string]any{"resources": []string{item.ID}}}
			view := runtimeJSONCall(t, transport, "view.run", map[string]any{"asOf": at, "definition": definition}, "b03-runtime", "000000000000000000000000000000a3")
			var visible struct{ Items []bead }
			if err := json.Unmarshal(view, &visible); err != nil || len(visible.Items) != 1 || visible.Items[0].ID != item.ID || string(visible.Items[0].Fields.Estimate) != tc.want {
				t.Fatalf("view.run = %s, %v", view, err)
			}
			history := runtimeJSONCall(t, transport, "history.query", map[string]any{"asOf": at, "filter": map[string]any{"resources": []string{item.ID}}}, "b03-runtime", "000000000000000000000000000000a2")
			var page struct{ Items []bead }
			if err := json.Unmarshal(history, &page); err != nil || len(page.Items) != 1 {
				t.Fatalf("history.query = %s, %v", history, err)
			}
			version := runtimeJSONCall(t, transport, "history.get", map[string]any{"asOf": at, "ref": item}, "b03-runtime", "000000000000000000000000000000a4")
			var historical struct{ Body bead }
			if err := json.Unmarshal(version, &historical); err != nil {
				t.Fatal(err)
			}
			for _, got := range []bead{point.Bead, page.Items[0], historical.Body} {
				if got.ID != item.ID || string(got.Fields.Estimate) != tc.want {
					t.Fatalf("wrong historical bead: %+v", got)
				}
				if tc.want == "" && len(got.Links) != 0 || tc.want != "" && (len(got.Links) != 1 || string(got.Links[0].Properties["weight"]) != tc.want) {
					t.Fatalf("wrong historical edge: %+v", got.Links)
				}
			}
		})
	}
	t.Run("unchanged-version-crosses-a-catalog-change", func(t *testing.T) {
		raw := runtimeJSONCall(t, transport, "history.get", map[string]any{"ref": item, "asOf": map[string]any{"revision": newerCatalog}}, "b03-runtime", "000000000000000000000000000000a6")
		var got struct {
			Revision model.Revision
			Body     bead
		}
		if err := json.Unmarshal(raw, &got); err != nil || got.Revision != marked || string(got.Body.Fields.Estimate) != "7" || len(got.Body.Links) != 1 || string(got.Body.Links[0].Properties["weight"]) != "7" {
			t.Fatalf("history.get = %s, error=%v", raw, err)
		}
	})
	badAt := map[string]any{"revision": damaged}
	runtimeRefusal(t, transport, "bead.get", map[string]any{"id": item, "asOf": badAt}, "internal_error")
	runtimeRefusal(t, transport, "history.query", map[string]any{"asOf": badAt}, "internal_error")
	t.Run("history-validates-each-image", func(t *testing.T) {
		runtimeRefusal(t, transport, "history.get", map[string]any{"ref": item, "asOf": map[string]any{"revision": damagedEdge}}, "internal_error")
		for _, pair := range [][2]model.Revision{{marked, damagedEdge}, {damagedEdge, current}} {
			runtimeRefusal(t, transport, "history.diff", map[string]any{"ref": item, "fromRevision": pair[0], "toRevision": pair[1]}, "internal_error")
		}
		diff := runtimeJSONCall(t, transport, "history.diff", map[string]any{"ref": item, "fromRevision": marked, "toRevision": current}, "b03-runtime", "000000000000000000000000000000a5")
		var out service.HistoryDiff
		if err := json.Unmarshal(diff, &out); err != nil || len(out.Patch) == 0 {
			t.Fatalf("cross-schema diff: %s error=%v", diff, err)
		}
	})
	t.Run("events-validate-both-image-pins", func(t *testing.T) {
		// Use the release composition's materializer and the real historical
		// rows. Both public log formats must obey the same image contract.
		storeMeta, err := runtime.Store.Meta(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, descriptor := range []bool{false, true} {
			for _, pair := range [][2]model.Revision{{marked, current}, {marked, damagedEdge}, {damagedEdge, current}} {
				set := model.Changeset{Incarnation: storeMeta.Incarnation, Revision: pair[1], Kind: model.ChangesetWrite,
					Principal: model.PrincipalRef{Kind: "system", ID: "test"}, Changes: []model.ChangeRecord{{Ref: item, Op: model.OpLink, FromRevision: pair[0], ChangedPaths: []string{"/links"}}}}
				if descriptor {
					set.Events = []model.EventDescriptor{{Index: "0", ChangeIndex: "0", Type: model.EventBeadLinked, Resource: model.AuditResource{Kind: "bead", Ref: item},
						Provenance: model.EventProvenance{Method: "bead.link", Chain: []string{}, SetBy: map[string]string{"links": "request"}, Cause: model.EventCause{Root: "fixture", Chain: []string{}}}}}
				}
				event, err := runtime.Dispatcher.Reader.Materializer.Materialize(ctx, set, 0)
				if pair[0] == damagedEdge || pair[1] == damagedEdge {
					var typed *model.Error
					if !errors.As(err, &typed) || typed.Data.Code != "internal_error" || event.Before != nil || event.After != nil {
						t.Fatalf("bad event pins %v descriptor=%v: %+v %v", pair, descriptor, event, err)
					}
					continue
				}
				if err != nil || event.Before == nil || event.After == nil {
					t.Fatalf("valid event pins %v descriptor=%v: %+v %v", pair, descriptor, event, err)
				}
				weight := func(image map[string]any) any {
					return image["links"].([]any)[0].(map[string]any)["properties"].(map[string]any)["weight"]
				}
				if weight(event.Before) != json.Number("7") || weight(event.After) != "seven" {
					t.Fatalf("raw historical weights: %v %v", event.Before, event.After)
				}
			}
		}
	})
	// Historical content uses its original schema. Request vocabulary comes
	// from the serving API, which has already retired the numeric selector.
	runtimeRefusal(t, transport, "history.query", map[string]any{"asOf": map[string]any{"revision": legacy}, "filter": map[string]any{"priority": 2}}, "invalid_params")
	runtimeRefusal(t, transport, "view.run", map[string]any{
		"asOf": map[string]any{"revision": damagedTitle}, "countOnly": true,
		"definition": map[string]any{"filter": map[string]any{"query": "title=search"}},
	}, "internal_error")
	// Exercise both historical and current reads through normal RPC dispatch.
	// A narrow projection, an exact count and an aggregate all consume the image.
	if _, err := conformance.Seed(ctx, runtime.Store, runtime.Lease, driver.ChangesetHeader{}, []conformance.FixtureChange{badEdge}); err != nil {
		t.Fatal(err)
	}
	for _, at := range []model.Revision{damagedEdge, ""} {
		for _, mode := range []string{"page", "count", "group"} {
			t.Run("typed-edge/"+at.String()+"/"+mode, func(t *testing.T) {
				def := map[string]any{"filter": map[string]any{"resources": []string{item.ID}}, "fields": []string{}}
				params := map[string]any{"definition": def}
				if at != "" {
					params["asOf"] = map[string]any{"revision": at}
				}
				switch mode {
				case "count":
					params["countOnly"] = true
				case "group":
					def["groupBy"] = []string{"type"}
				}
				runtimeRefusal(t, transport, "view.run", params, "internal_error")
			})
		}
	}

	t.Run("shadowed-links-on-public-read-and-write", func(t *testing.T) {
		shadowed := row(model.OpPatch, item, nil)
		shadowed.Body = []byte(`{"id":"item","type":"issue","project":"b03-runtime","fields":{"status":"todo","priority":2},"links":[{"kind":"blocks","to":{"id":"target"},"properties":{"weight":true}}],"links":[]}`)
		set, err := conformance.Seed(ctx, runtime.Store, runtime.Lease, driver.ChangesetHeader{}, []conformance.FixtureChange{shadowed})
		if err != nil {
			t.Fatal(err)
		}
		at := map[string]any{"revision": set.Revision}
		runtimeRefusal(t, transport, "bead.get", map[string]any{"id": item}, "internal_error")
		runtimeRefusal(t, transport, "history.get", map[string]any{"ref": item, "asOf": at}, "internal_error")
		runtimeRefusal(t, transport, "history.diff", map[string]any{"ref": item, "fromRevision": current, "toRevision": set.Revision}, "internal_error")
		runtimeRefusal(t, transport, "view.run", map[string]any{"definition": map[string]any{"filter": map[string]any{"resources": []string{item.ID}}}, "asOf": at}, "internal_error")
		runtimeRefusal(t, transport, "bead.update", map[string]any{"id": item, "fields": map[string]any{"title": "unrelated change"}}, "invalid_params")
		after, err := runtime.Store.Meta(ctx)
		if err != nil || after.Head != set.Revision {
			t.Fatalf("rejected update changed head: %+v %v", after, err)
		}
	})

}

func TestConfiguredOntologyRuntimeLoadsCatalogAndAuditsLifecycle(t *testing.T) {
	body := configuredSourceBody(t)
	store := seedConfiguredStore(t, "ontology", body)
	config := Config{
		Driver:  "memory",
		Project: "b03-runtime",
		Address: DefaultAddress,
		StoreFactory: func(context.Context, string, driver.Config) (driver.Store, error) {
			return store, nil
		},
		Ontology: &OntologyConfig{Source: service.StaticOntologySource(configuredOntologyRef)},
	}
	runtime, err := Open(context.Background(), config)
	if err != nil {
		_ = store.Close()
		t.Fatal(err)
	}
	defer func() {
		if err := runtime.Close(context.Background()); err != nil {
			t.Error(err)
		}
	}()

	transport := inprocess.New(runtime.RPC)
	discovery := runtimeJSONCall(t, transport, "rpc.discover", nil, config.Project, "00000000000000000000000000000001")
	var catalog struct {
		Methods []struct {
			Name string `json:"name"`
		} `json:"methods"`
	}
	if err := json.Unmarshal(discovery, &catalog); err != nil {
		t.Fatal(err)
	}
	found := map[string]bool{}
	for _, method := range catalog.Methods {
		found[method.Name] = true
	}
	for _, method := range []string{"ontology.get", "ontology.plan", "ontology.apply", "event.list"} {
		if !found[method] {
			t.Fatalf("configured runtime discovery omitted %s", method)
		}
	}

	got := runtimeJSONCall(t, transport, "ontology.get", nil, config.Project, "00000000000000000000000000000002")
	var ontologyResult struct {
		Revision model.Revision     `json:"revision"`
		Document *ontology.Document `json:"document"`
	}
	if err := json.Unmarshal(got, &ontologyResult); err != nil || ontologyResult.Document == nil || ontologyResult.Revision != "1" {
		t.Fatalf("configured ontology.get=%s err=%v", got, err)
	}

	created := runtimeJSONCall(t, transport, "bead.create", map[string]any{
		"type": "issue", "fields": map[string]any{"title": "B03 configured blocker"},
	}, config.Project, "00000000000000000000000000000003")
	var blockerCommit model.Commit
	if err := json.Unmarshal(created, &blockerCommit); err != nil || len(blockerCommit.Results) != 1 {
		t.Fatalf("blocker create=%s err=%v", created, err)
	}
	blocker := blockerCommit.Results[0].Ref
	dependentRaw := runtimeJSONCall(t, transport, "bead.create", map[string]any{
		"type": "issue", "fields": map[string]any{"title": "B03 configured dependent"},
	}, config.Project, "00000000000000000000000000000004")
	var dependentCommit model.Commit
	if err := json.Unmarshal(dependentRaw, &dependentCommit); err != nil || len(dependentCommit.Results) != 1 {
		t.Fatalf("dependent create=%s err=%v", dependentRaw, err)
	}
	dependent := dependentCommit.Results[0].Ref
	runtimeJSONCall(t, transport, "bead.link", map[string]any{"from": dependent, "to": blocker, "kind": "conditional-blocks"}, config.Project, "00000000000000000000000000000005")
	runtimeJSONCall(t, transport, "bead.close", map[string]any{"id": blocker, "reason": "configured audit"}, config.Project, "00000000000000000000000000000006")

	meta, err := runtime.Store.Meta(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	at := meta.Head
	reader, err := runtime.Store.Read(context.Background(), driver.View{Incarnation: meta.Incarnation, At: &at})
	if err != nil {
		t.Fatal(err)
	}
	sets, err := reader.Changesets(context.Background(), nil, 100)
	_ = reader.Close()
	if err != nil || len(sets) == 0 {
		t.Fatalf("changesets=%v err=%v", sets, err)
	}
	last := sets[len(sets)-1]
	if len(last.Events) < 2 {
		t.Fatalf("configured lifecycle changeset has no complete audit event plan: %+v", last)
	}
	var pinned bool
	installed, err := service.DecodeOntologySource(body)
	if err != nil {
		t.Fatal(err)
	}
	compiled, problems := ontology.Compile(installed.Base, installed.Overlays, installed.Plugins)
	if len(problems) != 0 {
		t.Fatalf("runtime source did not compile in test: %+v", problems)
	}
	for _, event := range last.Events {
		if event.Type != model.EventDependencyConditionUnmet || event.Details == nil {
			continue
		}
		pin := event.Details.Ontology
		if pin.Ref.ID == configuredOntologyRef.ID && pin.Ref.Branch.String() == configuredOntologyRef.Branch.String() && pin.Revision == "1" && pin.Digest == compiled.Digest() {
			pinned = true
		}
	}
	if !pinned {
		t.Fatalf("conditional lifecycle event lost installed ontology pin: %+v", last.Events)
	}

	if !runtimeEventListContains(t, transport, config.Project, string(model.EventDependencyConditionUnmet), configuredOntologyRef.ID) {
		t.Fatalf("event.list omitted the persisted pinned audit event")
	}
}

func TestConfiguredOntologyStartupRefusesInvalidSourceAndClosesStore(t *testing.T) {
	indexed := ontology.DefaultDocument()
	indexed.EdgeKinds = map[string]ontology.EdgeKind{
		"review": {Properties: map[string]ontology.Field{"verified": {Type: "boolean"}}, Indexes: []ontology.EdgePropertyIndex{{Name: "verification", Property: "verified"}}},
	}
	indexedBody, err := service.MarshalOntologySource(service.OntologySource{Base: indexed})
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name      string
		kind      string
		body      []byte
		wantError string
	}{
		{name: "missing", wantError: "source is absent"},
		{name: "wrong-kind", kind: "config", body: configuredSourceBody(t), wantError: "wrong kind"},
		{name: "malformed", kind: "ontology", body: []byte(`{"base":{},"unsupported":true}`), wantError: "decode installed ontology source"},
		{name: "uncertified-edge-property-index", kind: "ontology", body: indexedBody, wantError: "durable edge property index coverage is unavailable"},
		{name: "valid-json-uncompilable", kind: "ontology", body: uncompilableSourceBody(t), wantError: "compile installed ontology source"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.name == "valid-json-uncompilable" {
				source, err := service.DecodeOntologySource(tc.body)
				if err != nil {
					t.Fatalf("semantic refusal fixture failed decoding: %v", err)
				}
				if _, problems := ontology.Compile(source.Base, source.Overlays, source.Plugins); len(problems) == 0 {
					t.Fatal("semantic refusal fixture unexpectedly compiled")
				}
			}
			store := seedConfiguredStore(t, tc.kind, tc.body)
			_, err := Open(context.Background(), Config{
				Driver: "memory", Project: "b03-runtime", Address: DefaultAddress,
				StoreFactory: func(context.Context, string, driver.Config) (driver.Store, error) { return store, nil },
				Ontology:     &OntologyConfig{Source: service.StaticOntologySource(configuredOntologyRef)},
			})
			if err == nil {
				_ = store.Close()
				t.Fatal("invalid configured ontology source admitted startup")
			}
			if !strings.Contains(err.Error(), tc.wantError) {
				t.Fatalf("startup refused through the wrong boundary: %v; want %s", err, tc.wantError)
			}
			if _, metaErr := store.Meta(context.Background()); metaErr == nil {
				t.Fatalf("startup refusal did not close store for %s: %v", tc.name, err)
			}
		})
	}
}

func TestConfiguredOntologyRejectsUnprotectedLocator(t *testing.T) {
	store := seedConfiguredStore(t, "ontology", configuredSourceBody(t))
	_, err := Open(context.Background(), Config{
		Driver: "memory", Project: "b03-runtime", Address: DefaultAddress,
		StoreFactory: func(context.Context, string, driver.Config) (driver.Store, error) { return store, nil },
		Ontology:     &OntologyConfig{Source: service.StaticOntologySource(model.Ref{ID: "bead/not-ontology"})},
	})
	if err == nil || !strings.Contains(err.Error(), "protected branch-zero ontology") {
		_ = store.Close()
		t.Fatalf("unprotected locator error=%v", err)
	}
}

func openConfiguredRuntime(t *testing.T, configure func(*Config)) *Runtime {
	t.Helper()
	store := seedConfiguredStore(t, "ontology", configuredSourceBody(t))
	config := Config{
		Driver: "memory", Project: "b03-runtime", Address: DefaultAddress,
		StoreFactory: func(context.Context, string, driver.Config) (driver.Store, error) { return store, nil },
		Ontology:     &OntologyConfig{Source: service.StaticOntologySource(configuredOntologyRef)},
	}
	configure(&config)
	runtime, err := Open(context.Background(), config)
	if err != nil {
		_ = store.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := runtime.Close(context.Background()); err != nil {
			t.Error(err)
		}
	})
	return runtime
}

func runtimeRefusal(t *testing.T, transport *inprocess.Transport, method string, params map[string]any, want string) {
	t.Helper()
	params["_meta"] = map[string]any{"project": "b03-runtime", "idempotencyKey": "000000000000000000000000000000ff"}
	request, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
	if err != nil {
		t.Fatal(err)
	}
	response, err := transport.RoundTrip(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	var envelope struct {
		Error *struct {
			Data struct {
				Code string `json:"code"`
			} `json:"data"`
		} `json:"error"`
	}
	if err := json.Unmarshal(response, &envelope); err != nil || envelope.Error == nil || envelope.Error.Data.Code != want {
		t.Fatalf("%s refusal=%s err=%v want=%s", method, response, err, want)
	}
}

func TestConfiguredEventReaderDoesNotAdvertiseMissingAuthorization(t *testing.T) {
	runtime := openConfiguredRuntime(t, func(config *Config) {
		config.AuthorizeRead = func(context.Context, model.PrincipalRef, model.ResourceRef, string) error {
			return &model.Error{Data: model.ErrorData{Code: "forbidden"}}
		}
	})
	runtimeRefusal(t, inprocess.New(runtime.RPC), "event.list", map[string]any{"filter": map[string]any{}, "limit": 100}, "method_not_found")
}

// This port is a trusted test policy, not a claim of native/AZ9 authorization.
type configuredEventPolicy struct {
	denyOrdinary    bool
	denyResource    string
	ordinaryReads   int
	deniedResources int
}

func (p *configuredEventPolicy) Read(_ context.Context, _ model.PrincipalRef, event model.DurableEvent) (coreevents.Visibility, error) {
	if event.Type != model.EventDependencyConditionUnmet {
		p.ordinaryReads++
		if p.denyOrdinary {
			return coreevents.Visibility{}, nil
		}
	}
	return coreevents.Visibility{Readable: true, Before: event.Before, After: event.After}, nil
}

func (p *configuredEventPolicy) ReadResource(_ context.Context, _ model.PrincipalRef, resource model.AuditResource) (coreevents.ResourceVisibility, error) {
	if resource.Ref.ID == p.denyResource {
		p.deniedResources++
		return coreevents.ResourceVisibility{}, nil
	}
	return coreevents.ResourceVisibility{Readable: true}, nil
}

func TestConfiguredEventReaderHonorsOrdinaryAndConditionResourceDenial(t *testing.T) {
	policy := &configuredEventPolicy{}
	runtime := openConfiguredRuntime(t, func(config *Config) {
		config.EventAuthorization = policy
		config.NodeReadAccess = func(context.Context, model.PrincipalRef, driver.Reader, model.Ref) error {
			return errors.New("unmarked events must use the independent event policy")
		}
		config.Ontology.AuthorizeRead = func(context.Context, model.PrincipalRef, model.ResourceRef, string) error { return nil }
	})
	transport := inprocess.New(runtime.RPC)
	create := func(key, title string) model.Ref {
		raw := runtimeJSONCall(t, transport, "bead.create", map[string]any{"type": "issue", "fields": map[string]any{"title": title}}, "b03-runtime", key)
		var commit model.Commit
		if err := json.Unmarshal(raw, &commit); err != nil || len(commit.Results) != 1 {
			t.Fatalf("create=%s err=%v", raw, err)
		}
		return commit.Results[0].Ref
	}
	blocker := create("000000000000000000000000000000d1", "policy blocker")
	dependent := create("000000000000000000000000000000d2", "policy dependent")
	runtimeJSONCall(t, transport, "bead.link", map[string]any{"from": dependent, "to": blocker, "kind": "conditional-blocks"}, "b03-runtime", "000000000000000000000000000000d3")
	runtimeJSONCall(t, transport, "bead.close", map[string]any{"id": blocker}, "b03-runtime", "000000000000000000000000000000d4")

	policy.denyOrdinary = true
	if runtimeEventListContains(t, transport, "b03-runtime", string(model.EventBeadCreated), blocker.ID) || policy.ordinaryReads == 0 {
		t.Fatal("event.list leaked an ordinary event or bypassed its current read policy")
	}
	policy.denyOrdinary = false
	if !runtimeEventListContains(t, transport, "b03-runtime", string(model.EventBeadCreated), blocker.ID) {
		t.Fatal("current read permission did not reveal the existing ordinary event")
	}

	policy.denyResource = configuredOntologyRef.ID
	if runtimeEventListContains(t, transport, "b03-runtime", string(model.EventDependencyConditionUnmet), dependent.ID) || policy.deniedResources == 0 {
		t.Fatal("event.list leaked a condition notice or bypassed referenced-resource authorization")
	}
	policy.denyResource = ""
	if !runtimeEventListContains(t, transport, "b03-runtime", string(model.EventDependencyConditionUnmet), dependent.ID) {
		t.Fatal("current resource authorization did not reveal the pinned existing notice")
	}
}

type configuredAdmittedDispatcher struct {
	t       *testing.T
	runtime *Runtime
	token   string
}

func (d configuredAdmittedDispatcher) Dispatch(ctx context.Context, request []byte) []byte {
	identity, err := d.runtime.Authenticator.Admit(ctx, d.token)
	if err != nil {
		d.t.Fatalf("configured authenticator refused test credential: %v", err)
	}
	return d.runtime.RPC.Dispatch(rpc.WithPrincipal(ctx, identity.Principal()), request)
}

func configuredAuthenticatedTransport(t *testing.T, runtime *Runtime, keys *authnapikey.Provider) *inprocess.Transport {
	t.Helper()
	issued, err := keys.Issue(model.PrincipalRef{Kind: "user", ID: "user:b03-reader"}, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	return inprocess.New(configuredAdmittedDispatcher{t: t, runtime: runtime, token: issued.Token})
}

func TestConfiguredOntologyInstalledAuthorityRequiresReadAdapterAndDisablesApply(t *testing.T) {
	t.Run("missing-current-read", func(t *testing.T) {
		store := seedConfiguredStore(t, "ontology", configuredSourceBody(t))
		_, err := Open(context.Background(), Config{
			Driver: "memory", Project: "b03-runtime", Address: DefaultAddress,
			StoreFactory: func(context.Context, string, driver.Config) (driver.Store, error) { return store, nil },
			Ontology:     &OntologyConfig{Source: service.StaticOntologySource(configuredOntologyRef)},
			Auth:         authn.Config{AuthorizationInstalled: func() bool { return true }},
		})
		if err == nil || !strings.Contains(err.Error(), "requires a current read authorizer") {
			_ = store.Close()
			t.Fatalf("missing installed authority error=%v", err)
		}
		if _, err := store.Meta(context.Background()); err == nil {
			t.Fatal("authority startup refusal did not close store")
		}
	})
	t.Run("installed-read-only", func(t *testing.T) {
		installed := func() bool { return true }
		keys := authnapikey.New(authnapikey.Config{AuthorizationInstalled: installed})
		runtime := openConfiguredRuntime(t, func(config *Config) {
			config.AuthMode = "authenticated"
			config.Auth = authn.Config{Provider: keys, AuthorizationInstalled: installed}
			config.Ontology.AuthorizeRead = func(context.Context, model.PrincipalRef, model.ResourceRef, string) error {
				return &model.Error{Data: model.ErrorData{Code: "forbidden"}}
			}
		})
		transport := configuredAuthenticatedTransport(t, runtime, keys)
		runtimeRefusal(t, transport, "ontology.get", map[string]any{}, "forbidden")
		runtimeRefusal(t, transport, "ontology.apply", map[string]any{}, "method_not_found")
		runtimeRefusal(t, transport, "event.list", map[string]any{"filter": map[string]any{}, "limit": 100}, "method_not_found")
	})
	t.Run("later-installed-authority", func(t *testing.T) {
		installed := false
		current := func() bool { return installed }
		keys := authnapikey.New(authnapikey.Config{AuthorizationInstalled: current})
		runtime := openConfiguredRuntime(t, func(config *Config) {
			config.AuthMode = "authenticated"
			config.Auth = authn.Config{Provider: keys, AuthorizationInstalled: current}
		})
		transport := configuredAuthenticatedTransport(t, runtime, keys)
		runtimeJSONCall(t, transport, "ontology.get", nil, "b03-runtime", "000000000000000000000000000000e1")
		runtimeRefusal(t, transport, "ontology.apply", map[string]any{}, "method_not_found")
		// Commit an actual ordinary event before changing the installed marker.
		runtimeJSONCall(t, transport, "bead.create", map[string]any{"type": "issue", "fields": map[string]any{"title": "before policy install"}}, "b03-runtime", "000000000000000000000000000000e2")
		installed = true
		runtimeRefusal(t, transport, "ontology.get", map[string]any{}, "forbidden")
		runtimeRefusal(t, transport, "event.list", map[string]any{"filter": map[string]any{}, "limit": 100}, "authz_postfilter_cap")
	})
}

func TestConfiguredBlockerExplanationAuthorizesBeforeEvaluatingStoredTargets(t *testing.T) {
	ctx := context.Background()
	doc := ontology.LegacyDefaultDocument()
	doc.EdgeKinds = map[string]ontology.EdgeKind{"blocks": {Properties: map[string]ontology.Field{"weight": {Type: "boolean"}}}}
	source, err := service.MarshalOntologySource(service.OntologySource{Base: doc})
	if err != nil {
		t.Fatal(err)
	}
	store := seedConfiguredStore(t, "ontology", source)
	waiter, spawner, hidden := model.Ref{ID: "waiter"}, model.Ref{ID: "spawner"}, model.Ref{ID: "concealed"}
	visible := false
	hiddenOntologyReads := 0
	locate := func(project string) (model.Ref, error) {
		if project == "private" {
			hiddenOntologyReads++
		}
		return configuredOntologyRef, nil
	}
	host, err := Open(ctx, Config{
		Driver: "memory", Project: "b03-runtime", Address: DefaultAddress,
		StoreFactory:          func(context.Context, string, driver.Config) (driver.Store, error) { return store, nil },
		Ontology:              &OntologyConfig{Source: service.StaticOntologySource(configuredOntologyRef)},
		ViewReader:            compositionViews{"items": {Filter: &viewops.Filter{}}},
		DirectBlockerOntology: locate,
		AuthorizeRead: func(_ context.Context, _ model.PrincipalRef, row model.ResourceRef, project string) error {
			if row.Ref.ID == "remote" || row.Ref.ID == "missing" {
				return fmt.Errorf("unexpected target authorization for %q", row.Ref.ID)
			}
			if row.Ref.ID == hidden.ID {
				if project != "private" {
					return fmt.Errorf("wrong authorization project %q", project)
				}
				if !visible {
					return &model.Error{Data: model.ErrorData{Code: "forbidden"}}
				}
			}
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = host.Close(ctx) })
	seed := func(op model.OpKind, ref model.Ref, project, status string, parent *model.Ref, links ...pipeline.Link) {
		t.Helper()
		body, err := json.Marshal(pipeline.Document{ID: ref.ID, Type: "issue", Project: project, Parent: parent, Fields: map[string]any{"status": status}, Links: links})
		if err != nil {
			t.Fatal(err)
		}
		graph := &conformance.FixtureGraphSource{Parent: parent}
		for _, link := range links {
			if link.TargetKind != model.LinkTargetExternal {
				graph.Links = append(graph.Links, driver.SourceLink{Kind: link.Kind, To: link.To, Properties: link.Properties})
			}
		}
		if _, err := conformance.Seed(ctx, host.Store, host.Lease, driver.ChangesetHeader{}, []conformance.FixtureChange{{Kind: "bead", Ref: ref, Op: op, Body: body, Graph: graph}}); err != nil {
			t.Fatal(err)
		}
	}
	await := func(ref model.Ref) pipeline.Link {
		return pipeline.Link{Kind: "waits-for", To: ref, Metadata: &model.LinkMetadata{Gate: "all-children"}}
	}
	corrupt := pipeline.Link{Kind: "blocks", To: waiter, Properties: model.LinkProperties{"weight": json.RawMessage(`"private-value"`)}}
	seed(model.OpCreate, spawner, "b03-runtime", "todo", nil)
	seed(model.OpCreate, hidden, "private", "todo", nil, corrupt)
	seed(model.OpCreate, model.Ref{ID: "remote"}, "local-collision", "todo", nil, corrupt)
	seed(model.OpCreate, waiter, "b03-runtime", "todo", nil, await(spawner), await(hidden), pipeline.Link{Kind: "blocks", To: hidden},
		pipeline.Link{Kind: "blocks", To: model.Ref{ID: "missing"}}, pipeline.Link{Kind: "blocks", To: model.Ref{ID: "remote"}, TargetKind: model.LinkTargetExternal})
	transport := inprocess.New(host.RPC)
	params := func() map[string]any { return map[string]any{"viewId": "items", "itemId": waiter.ID} }
	check := func(want viewops.DirectBlockerState) {
		t.Helper()
		raw := runtimeJSONCall(t, transport, "view.explain", params(), "b03-runtime", "000000000000000000000000000000bf")
		var got viewops.ExplainResult
		if err := json.Unmarshal(raw, &got); err != nil || got.DirectBlockers == nil || got.DirectBlockers.HiddenCount != 2 || got.HiddenBlockers != 2 || len(got.DirectBlockers.Edges) != 3 {
			t.Fatalf("hidden explanation %s, %v", raw, err)
		}
		expected := map[string]viewops.DirectBlockerState{spawner.ID: want, "missing": viewops.DirectBlockerUnknown, "remote": viewops.DirectBlockerUnknown}
		for _, edge := range got.DirectBlockers.Edges {
			if state, ok := expected[edge.Blocker.ID]; !ok || state != edge.State {
				t.Fatalf("unexpected visible edge %+v in %s", edge, raw)
			}
			delete(expected, edge.Blocker.ID)
		}
		if len(expected) != 0 || strings.Contains(string(raw), hidden.ID) || strings.Contains(string(raw), "private") {
			t.Fatalf("concealed target disclosed in %s", raw)
		}
	}
	check(viewops.DirectBlockerSatisfied)
	if hiddenOntologyReads != 0 {
		t.Fatalf("looked up the ontology of an unrelated concealed target %d times", hiddenOntologyReads)
	}

	// Once this row is also a direct child of a readable spawner, its status
	// participates in that aggregate. Its unrelated malformed edge remains private.
	seed(model.OpPatch, hidden, "private", "todo", &spawner)
	check(viewops.DirectBlockerUnsatisfied)
	for _, tc := range []struct {
		status string
		want   viewops.DirectBlockerState
	}{
		{"todo", viewops.DirectBlockerUnsatisfied}, {"done", viewops.DirectBlockerSatisfied}, {"unknown-status", viewops.DirectBlockerUnknown},
	} {
		seed(model.OpPatch, hidden, "private", tc.status, &spawner, corrupt)
		check(tc.want)
	}
	if hiddenOntologyReads == 0 {
		t.Fatal("the child aggregate skipped the child's project ontology")
	}

	// The trusted evaluator and a view granted access both reject this image.
	meta, err := store.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := store.Read(ctx, driver.View{Incarnation: meta.Incarnation})
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	_, err = service.ReadDirectBlockers(ctx, reader, service.DirectBlockerRequest{Dependent: waiter, Ontology: locate})
	var invalid *model.Error
	if !errors.As(err, &invalid) || invalid.Data.Code != "internal_error" {
		t.Fatalf("trusted evaluator accepted corrupt image: %v", err)
	}
	visible = true
	runtimeRefusal(t, transport, "view.explain", params(), "internal_error")
	// Last-member-wins decoding could mistake a concealed child for a nonmember
	// and turn an incomplete all-children predicate into a satisfied verdict.
	for name, route := range map[string]string{
		"duplicate-kind":        `"links":[{"kind":"parent-child","kind":"relates-to","to":{"id":"spawner"}}]`,
		"case-folded-kind":      `"links":[{"Kind":"parent-child","to":{"id":"spawner"}}]`,
		"duplicate-target-kind": `"links":[{"kind":"parent-child","targetKind":"local","targetKind":"external","to":{"id":"spawner"}}]`,
		"duplicate-parent-id":   `"parent":{"id":"spawner","id":"another"}`,
		"duplicate-links":       `"links":[{"kind":"parent-child","to":{"id":"spawner"}}],"links":[]`,
	} {
		t.Run(name, func(t *testing.T) {
			body := []byte(`{"id":"concealed","type":"issue","project":"private","fields":{"status":"todo"},` + route + `}`)
			_, err := conformance.Seed(ctx, store, host.Lease, driver.ChangesetHeader{}, []conformance.FixtureChange{{
				Ref: hidden, Kind: "bead", Op: model.OpPatch, Body: body, Graph: &conformance.FixtureGraphSource{},
			}})
			if err != nil {
				t.Fatal(err)
			}
			visible = false
			check(viewops.DirectBlockerUnknown)
			visible = true
			runtimeRefusal(t, transport, "view.explain", params(), "internal_error")
		})
	}

}
