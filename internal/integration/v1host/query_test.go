package v1host

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/server/authzrpc"
)

// Unit tests of the query helpers, the views extension and the watch
// placeholder. The parsers run on observed wire samples; the helpers'
// request bytes and error paths run against a scripted loopback stub; the
// views extension and every helper run against live SQLite hosts. None of
// these is an acceptance cell: they write evidence under t.TempDir and
// claim nothing about PostgreSQL (the v1vertical cells do).

// observedSamples are exact response envelopes of public exchanges on the
// stock fixed CP7 host (authzrpc.New over loopback HTTP), copied verbatim
// from this leaf's go-test evidence. Keys name the source:
//
//   - "a63/<step>": attempt 63, run local-v1-integ-20261202T223904Z-s5-scratch:
//     a SQLite host with MountViews and an added defect type; the worker
//     created the issues q-alpha and q-beta and the defect q-gamma.
//   - "a57/H1-ready-owner": attempt 57, run local-v1-integ-20261202T221743Z-s4-done,
//     v1-vertical/sqlite/wire.jsonl (cell H1-engines).
//   - "a3/id<n>": planning attempt 3, run local-v1-integ-plan-spike-20261202T200720Z:
//     id4, id6 and id8 are on a host after the protected typed-scope migration
//     (scoperehearsal.MigrateFixture), the only host that serves bead.ready
//     groupByType; id100 and id102 are on the unmarked host with a views
//     extension, before the migration.
var observedSamples = map[string]string{
	"a57/H1-ready-owner":  `{"jsonrpc":"2.0","id":"H1-engines/ready-owner","result":{"asOf":{"revision":1,"incarnation":"6e282bf20484f4bc4f69b502c99afefd"},"items":[]}}`,
	"a63/q4-page1":        `{"jsonrpc":"2.0","id":"q4-page1","result":{"asOf":{"revision":4,"incarnation":"394ff8b5fb044a77d3ed9394958363c1"},"items":[{"createdAt":"2026-12-02T22:39:06.360866856Z","fields":{"priority":2,"status":"todo","template":false,"title":"q-alpha"},"id":"pl-dfd63261d5783108da040d974e19f3b4","metadata":{},"project":"v1-project","revision":2,"status":"todo","type":"issue"},{"createdAt":"2026-12-02T22:39:06.372535754Z","fields":{"priority":2,"status":"todo","template":false,"title":"q-beta"},"id":"pl-b3ecb733963d67e7802fd21139101e24","metadata":{},"project":"v1-project","revision":3,"status":"todo","type":"issue"}],"nextCursor":"eyJ2ZXJzaW9uIjo0LCJtZXRob2QiOiJiZWFkLnJlYWR5IiwicHJpbmNpcGFsIjoiYjc2NzczOTg1MDU4MzJiMTQ5MTZkMmMwMGRhYzk2MmQxMmIwM2FhMjEwZWIzZmYyNWNjNzc5NTA5YWVjYWUzZiIsInNjb3BlIjoiY2M0YTRkNDZiYWRjODExNTkyMWU2ODRmNmFjODU2ZDAwNDFiNDk4MGQxZDViNzNlN2Y2ZjYyNThkYmVmMmU5YyIsIm9udG9sb2d5IjoxLCJpbmNhcm5hdGlvbiI6IjM5NGZmOGI1ZmIwNDRhNzdkM2VkOTM5NDk1ODM2M2MxIiwib2Zmc2V0IjoyLCJhc09mIjp7InJldmlzaW9uIjo0LCJpbmNhcm5hdGlvbiI6IjM5NGZmOGI1ZmIwNDRhNzdkM2VkOTM5NDk1ODM2M2MxIn0sImF1dGhvcml6YXRpb25SZXZpc2lvbiI6MCwiYXV0aG9yaXphdGlvbkJvdW5kIjp0cnVlLCJyZWFkeU1lbWJlcnNoaXAiOiJ2Mjo4NDU0YjdmNDE4ZWU3ZmYzZTVjYTc0ZmVjNzY0OTFiNGE4N2M4YjJmYzVkZTYzYWM3Yzk1YTA2Y2UzMWFmOGIxIn0.z_aCDHqTJs1gW3oMHTRAzJ9OMHIgwjNzmfBFvtSJT4c"}}`,
	"a63/q4-page2":        `{"jsonrpc":"2.0","id":"q4-page2","result":{"asOf":{"revision":4,"incarnation":"394ff8b5fb044a77d3ed9394958363c1"},"items":[{"createdAt":"2026-12-02T22:39:06.387440076Z","fields":{"priority":2,"status":"todo","template":false,"title":"q-gamma"},"id":"pl-1de6ec1ec3753970975f6185f3a6493f","metadata":{},"project":"v1-project","revision":4,"status":"todo","type":"defect"}]}}`,
	"a63/q6-count":        `{"jsonrpc":"2.0","id":"q6-count","result":{"asOf":{"revision":4,"incarnation":"394ff8b5fb044a77d3ed9394958363c1"},"count":3,"items":[]}}`,
	"a63/q6-grouped":      `{"jsonrpc":"2.0","id":"q6-grouped","error":{"code":-32602,"message":"invalid params","data":{"code":"invalid_params","retryable":false,"hint":"unknown parameter \"groupByType\"","traceId":"c51b88bd67a3dca1c9b980badd0e0a65"}}}`,
	"a63/q6-view":         `{"jsonrpc":"2.0","id":"q6-view","result":{"asOf":{"incarnation":"394ff8b5fb044a77d3ed9394958363c1","revision":4},"groups":[{"count":1,"items":[],"key":"defect"},{"count":2,"items":[],"key":"issue"}],"items":[]}}`,
	"a63/q5-claim":        `{"jsonrpc":"2.0","id":"q5-claim","result":{"leaseExpiresAt":"2026-12-02T22:44:06.418899479Z","leaseTtlMs":300000,"results":[{"ref":{"id":"pl-dfd63261d5783108da040d974e19f3b4","branch":0},"revision":5,"record":{"id":"pl-dfd63261d5783108da040d974e19f3b4","type":"issue","project":"v1-project","fields":{"priority":2,"status":"in_progress","template":false,"title":"q-alpha"},"lease":{"principal":{"kind":"agent","id":"agent:v1-worker","sponsor":{"kind":"user","id":"user:v1-owner"}},"expiresAt":"2026-12-02T22:44:06.418899479Z","ttlMs":300000,"epoch":1},"createdAt":"2026-12-02T22:39:06.360866856Z","startedAt":"2026-12-02T22:39:06.418899479Z"},"setBy":{"fields.status":"request","lease":"request","startedAt":"core"}}],"revision":5,"warnings":[]}}`,
	"a63/q5-claim-replay": `{"jsonrpc":"2.0","id":"q5-claim","result":{"leaseExpiresAt":"2026-12-02T22:44:06.418899479Z","leaseTtlMs":300000,"results":[{"ref":{"id":"pl-dfd63261d5783108da040d974e19f3b4","branch":0},"revision":5,"record":{"id":"pl-dfd63261d5783108da040d974e19f3b4","type":"issue","project":"v1-project","fields":{"priority":2,"status":"in_progress","template":false,"title":"q-alpha"},"lease":{"principal":{"kind":"agent","id":"agent:v1-worker","sponsor":{"kind":"user","id":"user:v1-owner"}},"expiresAt":"2026-12-02T22:44:06.418899479Z","ttlMs":300000,"epoch":1},"createdAt":"2026-12-02T22:39:06.360866856Z","startedAt":"2026-12-02T22:39:06.418899479Z"},"setBy":{"fields.status":"request","lease":"request","startedAt":"core"}}],"revision":5,"warnings":[]},"_meta":{"replayed":true}}`,
	"a63/q5-null":         `{"jsonrpc":"2.0","id":"q5-null","result":null}`,
	"a63/q5-null-replay":  `{"jsonrpc":"2.0","id":"q5-null","result":null,"_meta":{"replayed":true}}`,
	"a63/q5-owner":        `{"jsonrpc":"2.0","id":"q5-owner","error":{"code":-32004,"message":"forbidden","data":{"code":"forbidden","retryable":false,"hint":"workflow project is not authorized","traceId":"64abfbe5378f64cef20d14128c24fa00"}}}`,
	"a3/id4":              `{"jsonrpc":"2.0","id":4,"result":{"asOf":{"revision":4,"incarnation":"29b75939743514302fc150ecb28bc90d"},"items":[{"createdAt":"2026-12-02T20:07:21.720738677Z","fields":{"priority":2,"status":"todo","template":false},"id":"pl-27df0c221ff97e5be4b617556755a3ea","metadata":{},"name":"pre-alpha","revision":4,"slug":null,"status":"todo","type":"issue"},{"createdAt":"2026-12-02T20:07:21.770868494Z","fields":{"priority":2,"status":"todo","template":false},"id":"pl-3533ff688f1be180395c3474e0f177b3","metadata":{},"name":"pre-beta","revision":4,"slug":null,"status":"todo","type":"issue"}]}}`,
	"a3/id6":              `{"jsonrpc":"2.0","id":6,"result":{"asOf":{"revision":4,"incarnation":"29b75939743514302fc150ecb28bc90d"},"count":2,"groups":{"issue":2},"items":[]}}`,
	"a3/id8":              `{"jsonrpc":"2.0","id":8,"result":{"results":[],"revision":5,"warnings":[]}}`,
	"a3/id100":            `{"jsonrpc":"2.0","id":100,"result":{"asOf":{"incarnation":"29b75939743514302fc150ecb28bc90d","revision":3},"groups":[{"count":2,"items":[],"key":"issue"}],"items":[]}}`,
	"a3/id102":            `{"jsonrpc":"2.0","id":102,"result":{"asOf":{"revision":3,"incarnation":"29b75939743514302fc150ecb28bc90d"},"count":2,"items":[]}}`,
}

// Bead IDs and the incarnation of the attempt 63 samples.
const (
	sampleAlpha       = "pl-dfd63261d5783108da040d974e19f3b4"
	sampleBeta        = "pl-b3ecb733963d67e7802fd21139101e24"
	sampleGamma       = "pl-1de6ec1ec3753970975f6185f3a6493f"
	sampleIncarnation = "394ff8b5fb044a77d3ed9394958363c1"
)

// observed decodes an observed sample the way the client decodes a
// response (Exchange.decode).
func observed(t *testing.T, key string) Exchange {
	t.Helper()
	raw, ok := observedSamples[key]
	if !ok {
		t.Fatalf("no observed sample %s", key)
	}
	x := Exchange{Step: key, HTTPStatus: http.StatusOK, Response: []byte(raw)}
	x.decode()
	if x.DecodeError != "" {
		t.Fatalf("%s: %s", key, x.DecodeError)
	}
	return x
}

// oracleResult decodes a sample's result with encoding/json alone, an
// oracle independent of the parsers under test.
func oracleResult(t *testing.T, key string) map[string]any {
	t.Helper()
	var env struct {
		Result map[string]any `json:"result"`
	}
	if err := json.Unmarshal([]byte(observedSamples[key]), &env); err != nil {
		t.Fatalf("%s: %v", key, err)
	}
	return env.Result
}

func mustParse[T any](t *testing.T, parse func(json.RawMessage) (T, error), x Exchange) T {
	t.Helper()
	v, err := parse(x.Result)
	if err != nil {
		t.Fatalf("%s: %v", x.Step, err)
	}
	return v
}

func TestObservedSamplesAreWellFormed(t *testing.T) {
	for key, raw := range observedSamples {
		if !json.Valid([]byte(raw)) {
			t.Errorf("%s is not valid JSON", key)
		}
		if rec := NewRedactor().Redact([]byte(raw)); rec.Changed() {
			t.Errorf("%s holds credential-shaped material: %v", key, rec.Rules)
		}
	}
}

func TestParseObservedReadyPages(t *testing.T) {
	empty := mustParse(t, ParseReadyPage, observed(t, "a57/H1-ready-owner"))
	if len(empty.Items) != 0 || empty.NextCursor != "" || empty.AsOf != (AsOf{Revision: 1, Incarnation: "6e282bf20484f4bc4f69b502c99afefd"}) {
		t.Fatalf("empty page: %+v", empty)
	}

	x1 := observed(t, "a63/q4-page1")
	page1 := mustParse(t, ParseReadyPage, x1)
	cursor, _ := oracleResult(t, "a63/q4-page1")["nextCursor"].(string)
	if cursor == "" || page1.NextCursor != cursor {
		t.Fatalf("page 1 cursor %q, oracle %q", page1.NextCursor, cursor)
	}
	if !slices.Equal(page1.IDs(), []string{sampleAlpha, sampleBeta}) || page1.AsOf != (AsOf{Revision: 4, Incarnation: sampleIncarnation}) {
		t.Fatalf("page 1: %v at %+v", page1.IDs(), page1.AsOf)
	}
	for i, want := range []ReadyItem{
		{ID: sampleAlpha, Type: "issue", Status: "todo", Project: DefaultProject, Revision: 2},
		{ID: sampleBeta, Type: "issue", Status: "todo", Project: DefaultProject, Revision: 3},
	} {
		got := page1.Items[i]
		if !bytes.Contains(x1.Response, got.Raw) || !json.Valid(got.Raw) {
			t.Fatalf("item %d raw bytes are not the wire bytes", i)
		}
		got.Raw = nil
		if !jsonEqualValues(got, want) {
			t.Fatalf("item %d: %+v, want %+v", i, got, want)
		}
	}

	page2 := mustParse(t, ParseReadyPage, observed(t, "a63/q4-page2"))
	if !slices.Equal(page2.IDs(), []string{sampleGamma}) || page2.NextCursor != "" || page2.Items[0].Type != "defect" || page2.Items[0].Revision != 4 {
		t.Fatalf("page 2: %+v", page2)
	}

	// A typed-scope page: migrated beads carry a name and no project.
	typed := mustParse(t, ParseReadyPage, observed(t, "a3/id4"))
	if len(typed.Items) != 2 || typed.Items[0].Name != "pre-alpha" || typed.Items[1].Name != "pre-beta" ||
		typed.Items[0].Project != "" || typed.Items[0].Status != "todo" || typed.AsOf.Revision != 4 || typed.NextCursor != "" {
		t.Fatalf("typed-scope page: %+v", typed)
	}
}

func jsonEqualValues(a, b any) bool {
	x, errA := json.Marshal(a)
	y, errB := json.Marshal(b)
	return errA == nil && errB == nil && bytes.Equal(x, y)
}

func TestParseObservedCounts(t *testing.T) {
	total := mustParse(t, ParseReadyCount, observed(t, "a63/q6-count"))
	if total.Count != 3 || total.Groups != nil || total.AsOf != (AsOf{Revision: 4, Incarnation: sampleIncarnation}) {
		t.Fatalf("count: %+v", total)
	}
	if unmarked := mustParse(t, ParseReadyCount, observed(t, "a3/id102")); unmarked.Count != 2 || unmarked.Groups != nil {
		t.Fatalf("unmarked count: %+v", unmarked)
	}

	// Groups as an object: bead.ready groupByType on the typed-scope host.
	grouped := mustParse(t, ParseReadyCount, observed(t, "a3/id6"))
	if grouped.Count != 2 || grouped.Groups == nil || !slices.Equal(grouped.Groups.Keys, []string{"issue"}) ||
		grouped.Groups.Counts["issue"] != 2 || grouped.Groups.Total() != grouped.Count || grouped.AsOf.Revision != 4 {
		t.Fatalf("grouped count: %+v groups %+v", grouped, grouped.Groups)
	}

	// Groups as an array: the view.run type summary.
	summary := mustParse(t, ParseViewSummary, observed(t, "a63/q6-view"))
	if !slices.Equal(summary.Groups.Keys, []string{"defect", "issue"}) || summary.Groups.Counts["defect"] != 1 ||
		summary.Groups.Counts["issue"] != 2 || summary.Groups.Total() != 3 || summary.AsOf != (AsOf{Revision: 4, Incarnation: sampleIncarnation}) {
		t.Fatalf("view summary: %+v", summary)
	}

	// The same counts in both wire forms parse to the same groups.
	objectForm, err := ParseGroups(json.RawMessage(mustMember(t, observed(t, "a3/id6").Result, "groups")))
	if err != nil {
		t.Fatal(err)
	}
	arrayForm, err := ParseGroups(json.RawMessage(mustMember(t, observed(t, "a3/id100").Result, "groups")))
	if err != nil {
		t.Fatal(err)
	}
	if !jsonEqualValues(objectForm, arrayForm) || objectForm.Counts["issue"] != 2 {
		t.Fatalf("object form %+v, array form %+v", objectForm, arrayForm)
	}

	// Each result parser accepts only its own form.
	if _, err := ParseReadyCount(observed(t, "a63/q6-view").Result); err == nil {
		t.Fatal("ParseReadyCount accepted a view summary")
	}
	if _, err := ParseViewSummary(observed(t, "a3/id6").Result); err == nil {
		t.Fatal("ParseViewSummary accepted a bead.ready grouped count")
	}
	if _, err := ParseReadyPage(observed(t, "a63/q6-count").Result); err == nil {
		t.Fatal("ParseReadyPage accepted a countOnly result")
	}
}

func mustMember(t *testing.T, raw json.RawMessage, name string) []byte {
	t.Helper()
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	v, ok := m[name]
	if !ok {
		t.Fatalf("no member %s", name)
	}
	return v
}

func TestParseObservedClaims(t *testing.T) {
	x := observed(t, "a63/q5-claim")
	claim := mustParse(t, ParseClaim, x)
	worker := DefaultPrincipals()[1].Principal
	const expires = "2026-12-02T22:44:06.418899479Z"
	if claim.Null || claim.Revision != 5 || claim.Warnings != 0 || claim.LeaseExpiresAt != expires || claim.LeaseTTLMs != 300000 ||
		!slices.Equal(claim.IDs(), []string{sampleAlpha}) {
		t.Fatalf("claim: %+v", claim)
	}
	item := claim.Results[0]
	if item.Revision != 5 || item.Type != "issue" || item.Project != DefaultProject || item.Status != "in_progress" ||
		!bytes.Contains(x.Response, item.Record) || item.Lease == nil {
		t.Fatalf("claimed item: %+v", item)
	}
	if !samePrincipal(item.Lease.Principal, worker) || item.Lease.ExpiresAt != expires || item.Lease.TTLMs != 300000 || item.Lease.Epoch != 1 {
		t.Fatalf("claim lease %+v, want the worker %+v", item.Lease, worker)
	}

	if null := mustParse(t, ParseClaim, observed(t, "a63/q5-null")); !null.Null || len(null.Results) != 0 {
		t.Fatalf("null claim: %+v", null)
	}
	// The typed-scope host's claim that claimed nothing: a commit with no
	// result and no lease members (planning finding F3), not the null.
	empty := mustParse(t, ParseClaim, observed(t, "a3/id8"))
	if empty.Null || empty.Revision != 5 || len(empty.Results) != 0 || empty.LeaseExpiresAt != "" || empty.LeaseTTLMs != 0 {
		t.Fatalf("empty claim commit: %+v", empty)
	}
}

func TestObservedReplayMarker(t *testing.T) {
	for _, c := range []struct{ original, replay string }{
		{"a63/q5-claim", "a63/q5-claim-replay"},
		{"a63/q5-null", "a63/q5-null-replay"},
	} {
		o, r := observed(t, c.original), observed(t, c.replay)
		if o.Replayed || !r.Replayed {
			t.Fatalf("%s: replayed %t, %s: replayed %t", c.original, o.Replayed, c.replay, r.Replayed)
		}
		if want, ok := withReplayMarker(o.Response); !ok || !bytes.Equal(want, r.Response) {
			t.Fatalf("%s is not %s plus the top-level replay marker", c.replay, c.original)
		}
		// The byte-level replay oracle on observed bytes (no store here:
		// equal empty digests stand for the readback).
		if p := ReplayProblems(o, r, StoreDigest{}, StoreDigest{}); len(p) != 0 {
			t.Fatalf("%s: %v", c.replay, p)
		}
		oc, rc := mustParse(t, ParseClaim, o), mustParse(t, ParseClaim, r)
		if !jsonEqualValues(oc, rc) {
			t.Fatalf("%s parses differently from its replay", c.original)
		}
	}
	// _meta inside result is never the replay marker.
	x := Exchange{HTTPStatus: http.StatusOK, Response: []byte(`{"jsonrpc":"2.0","id":1,"result":{"_meta":{"replayed":true}}}`)}
	x.decode()
	if x.Replayed {
		t.Fatal("a _meta member inside result read as the replay marker")
	}
}

func TestParseRefusesWrongShapes(t *testing.T) {
	asOf := `"asOf":{"revision":1}`
	for _, c := range []struct {
		name  string
		parse func(json.RawMessage) error
		raw   string
		want  string
	}{
		{"page with count", parsePageErr, `{` + asOf + `,"items":[],"count":0}`, `unexpected member "count"`},
		{"page without items", parsePageErr, `{` + asOf + `}`, `lacks the member "items"`},
		{"page without asOf", parsePageErr, `{"items":[]}`, `lacks the member "asOf"`},
		{"page null items", parsePageErr, `{` + asOf + `,"items":null}`, "items is not an array"},
		{"page empty cursor", parsePageErr, `{` + asOf + `,"items":[],"nextCursor":""}`, "nextCursor is empty"},
		{"page repeated bead", parsePageErr, `{` + asOf + `,"items":[{"id":"a","type":"issue","revision":1},{"id":"a","type":"issue","revision":1}]}`, "repeats"},
		{"page bead without type", parsePageErr, `{` + asOf + `,"items":[{"id":"a","revision":1}]}`, `lacks the member "type"`},
		{"page negative revision", parsePageErr, `{"asOf":{"revision":-1},"items":[]}`, "asOf.revision"},
		{"page string revision", parsePageErr, `{"asOf":{"revision":"1"},"items":[]}`, "asOf.revision"},
		{"page repeated member", parsePageErr, `{` + asOf + `,"items":[],"items":[]}`, `member "items" repeats`},
		{"page trailing data", parsePageErr, `{` + asOf + `,"items":[]} {}`, "data after the JSON object"},
		{"page array", parsePageErr, `[]`, "not a JSON object"},
		{"page null", parsePageErr, `null`, "not a JSON object"},
		{"count fraction", parseCountErr, `{` + asOf + `,"count":2.5,"items":[]}`, "count is not a nonnegative integer"},
		{"count with items", parseCountErr, `{` + asOf + `,"count":1,"items":[{"id":"a"}]}`, "items has 1 entries"},
		{"count array groups", parseCountErr, `{` + asOf + `,"count":1,"groups":[{"key":"issue","count":1,"items":[]}],"items":[]}`, "object form"},
		{"count null groups", parseCountErr, `{` + asOf + `,"count":1,"groups":null,"items":[]}`, "object form"},
		{"count negative group", parseCountErr, `{` + asOf + `,"count":1,"groups":{"issue":-1},"items":[]}`, "group issue"},
		{"count empty group key", parseCountErr, `{` + asOf + `,"count":1,"groups":{"":1},"items":[]}`, "empty key"},
		{"count repeated group", parseCountErr, `{` + asOf + `,"count":2,"groups":{"issue":1,"issue":1},"items":[]}`, "repeats"},
		{"summary object groups", parseSummaryErr, `{` + asOf + `,"groups":{"issue":1},"items":[]}`, "array form"},
		{"summary elided group", parseSummaryErr, `{` + asOf + `,"groups":[{"key":"issue","count":1,"items":[],"elided":{"count":1,"reason":"output_budget","continueWith":{"method":"view.run","params":{}}}}],"items":[]}`, "elided"},
		{"summary group items", parseSummaryErr, `{` + asOf + `,"groups":[{"key":"issue","count":1,"items":[{"id":"a"}]}],"items":[]}`, "items has 1 entries"},
		{"summary cursor", parseSummaryErr, `{` + asOf + `,"items":[],"nextCursor":"c"}`, `unexpected member "nextCursor"`},
		{"summary count", parseSummaryErr, `{` + asOf + `,"items":[],"count":1}`, `unexpected member "count"`},
		{"summary repeated key", parseSummaryErr, `{` + asOf + `,"groups":[{"key":"issue","count":1,"items":[]},{"key":"issue","count":1,"items":[]}],"items":[]}`, "repeats"},
		{"summary items", parseSummaryErr, `{` + asOf + `,"items":[{"id":"a"}]}`, "items has 1 entries"},
		{"summary group without key", parseSummaryErr, `{` + asOf + `,"groups":[{"count":1,"items":[]}],"items":[]}`, `lacks the member "key"`},
		{"groups scalar", parseGroupsErr, `3`, "neither an object nor an array"},
		{"groups repeated key", parseGroupsErr, `{"a":1,"a":2}`, "repeats"},
		{"groups without items", parseGroupsErr, `[{"key":"a","count":1}]`, `lacks the member "items"`},
		{"claim one lease member", parseClaimErr, `{"revision":2,"results":[],"warnings":[],"leaseTtlMs":1}`, "only one of"},
		{"claim unknown member", parseClaimErr, `{"revision":2,"results":[],"warnings":[],"wouldCommit":true}`, `unexpected member "wouldCommit"`},
		{"claim null results", parseClaimErr, `{"revision":2,"results":null,"warnings":[]}`, "results is not an array"},
		{"claim ref without id", parseClaimErr, `{"revision":2,"results":[{"ref":{"branch":0},"revision":2}],"warnings":[]}`, `lacks the member "id"`},
		{"claim record of another bead", parseClaimErr, `{"revision":2,"results":[{"ref":{"id":"a"},"revision":2,"record":{"id":"b","type":"issue"}}],"warnings":[]}`, "is not the result ref"},
	} {
		err := c.parse(json.RawMessage(c.raw))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: error %v, want one containing %q", c.name, err, c.want)
		}
	}
	if c, err := ParseClaim(json.RawMessage(" null ")); err != nil || !c.Null {
		t.Fatalf("a spaced null: %+v %v", c, err)
	}
}

func parsePageErr(raw json.RawMessage) error    { _, err := ParseReadyPage(raw); return err }
func parseCountErr(raw json.RawMessage) error   { _, err := ParseReadyCount(raw); return err }
func parseSummaryErr(raw json.RawMessage) error { _, err := ParseViewSummary(raw); return err }
func parseGroupsErr(raw json.RawMessage) error  { _, err := ParseGroups(raw); return err }
func parseClaimErr(raw json.RawMessage) error   { _, err := ParseClaim(raw); return err }

// scriptStub is a loopback JSON-RPC stand-in that answers each request with
// the next scripted response and keeps the request bytes. It is not the
// Plug server: it checks the helpers' exact request bytes and their error
// paths; the SQLite tests below run the real host.
type scriptStub struct {
	*httptest.Server
	mu       sync.Mutex
	script   []scripted
	requests [][]byte
}

type scripted struct {
	status int
	body   string
}

func newScriptStub(t *testing.T) *scriptStub {
	t.Helper()
	s := &scriptStub{}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		s.mu.Lock()
		defer s.mu.Unlock()
		s.requests = append(s.requests, body)
		if len(s.script) == 0 {
			http.Error(w, "unscripted request", http.StatusTeapot)
			return
		}
		next := s.script[0]
		s.script = s.script[1:]
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(next.status)
		_, _ = io.WriteString(w, next.body)
	}))
	t.Cleanup(s.Close)
	return s
}

// answer scripts the next responses: observed sample keys (HTTP 200), or
// literal bodies prefixed with "status:<code>:".
func (s *scriptStub) answer(t *testing.T, responses ...string) {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range responses {
		if raw, ok := observedSamples[r]; ok {
			s.script = append(s.script, scripted{http.StatusOK, raw})
			continue
		}
		var status int
		var body string
		if _, err := fmt.Sscanf(r, "status:%d:", &status); err != nil {
			t.Fatalf("script entry %q is neither a sample nor a status body", r)
		}
		_, body, _ = strings.Cut(strings.TrimPrefix(r, "status:"), ":")
		s.script = append(s.script, scripted{status, body})
	}
}

func (s *scriptStub) lastRequest() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.requests) == 0 {
		return ""
	}
	return string(s.requests[len(s.requests)-1])
}

func TestQueryHelpersRequestsAndResults(t *testing.T) {
	ctx := context.Background()
	rec := newTestRecorder(t, "unit")
	stub := newScriptStub(t)
	c := mustClient(t, rec, stub.URL)
	owner := mustCredential(t, RoleOwner, DefaultPrincipals()[0].Principal, fakeToken(1))
	worker := mustCredential(t, RoleWorker, DefaultPrincipals()[1].Principal, fakeToken(2))
	project := Meta{Project: DefaultProject}
	scope := Meta{Scope: &model.ScopeSelector{Type: "collection", ID: "v1-scope"}}
	request := func(id, method, params string) string {
		return `{"jsonrpc":"2.0","id":"` + id + `","method":"` + method + `","params":` + params + `}`
	}
	expect := func(step, want string) {
		t.Helper()
		if got := stub.lastRequest(); got != want {
			t.Fatalf("%s request:\n got %s\nwant %s", step, got, want)
		}
	}

	stub.answer(t, "a63/q4-page1", "a63/q4-page2")
	page1, _, err := Q4Page(ctx, c, nil, "q4", owner, project, 2, "")
	if err != nil {
		t.Fatal(err)
	}
	expect("q4", request("q4", "bead.ready", `{"_meta":{"project":"v1-project"},"limit":2}`))
	page2, _, err := Q4Page(ctx, c, nil, "q4-next", owner, project, 2, page1.NextCursor)
	if err != nil || !slices.Equal(page2.IDs(), []string{sampleGamma}) {
		t.Fatalf("page 2: %v %v", page2.IDs(), err)
	}
	expect("q4-next", request("q4-next", "bead.ready", `{"_meta":{"project":"v1-project"},"cursor":"`+page1.NextCursor+`","limit":2}`))

	stub.answer(t, "a63/q6-count", "a3/id6", "a63/q6-view")
	if n, _, err := Q6Count(ctx, c, nil, "q6-count", owner, project); err != nil || n.Count != 3 {
		t.Fatalf("Q6Count: %+v %v", n, err)
	}
	expect("q6-count", request("q6-count", "bead.ready", `{"_meta":{"project":"v1-project"},"countOnly":true}`))
	if g, _, err := Q6Grouped(ctx, c, nil, "q6-grouped", owner, scope); err != nil || g.Groups.Counts["issue"] != 2 {
		t.Fatalf("Q6Grouped: %+v %v", g, err)
	}
	expect("q6-grouped", request("q6-grouped", "bead.ready", `{"_meta":{"scope":{"type":"collection","id":"v1-scope"}},"countOnly":true,"groupByType":true}`))
	if s, _, err := Q6ViewSummary(ctx, c, nil, "q6-view", owner, project, ViewFilter{Types: []string{"issue", "defect"}}); err != nil || s.Groups.Total() != 3 {
		t.Fatalf("Q6ViewSummary: %+v %v", s, err)
	}
	expect("q6-view", request("q6-view", "view.run", `{"_meta":{"project":"v1-project"},"definition":{"filter":{"types":["issue","defect"]},"fields":[],"groupBy":["type"]}}`))

	stub.answer(t, "a63/q5-claim", "a63/q5-null", "a63/q5-claim")
	claimed, _, err := Q5ClaimNext(ctx, c, nil, "q5", worker, project, []string{sampleAlpha})
	if err != nil || !slices.Equal(claimed.IDs(), []string{sampleAlpha}) {
		t.Fatalf("Q5ClaimNext: %+v %v", claimed, err)
	}
	expect("q5", request("q5", "bead.claimNext", `{"_meta":{"project":"v1-project","idempotencyKey":"`+Key("q5")+`","return":"full"},"filter":{"resources":["`+sampleAlpha+`"]}}`))
	if null, _, err := Q5ClaimNext(ctx, c, nil, "q5-null", worker, project, nil); err != nil || !null.Null {
		t.Fatalf("Q5ClaimNext null: %+v %v", null, err)
	}
	expect("q5-null", request("q5-null", "bead.claimNext", `{"_meta":{"project":"v1-project","idempotencyKey":"`+Key("q5-null")+`","return":"full"}}`))
	// A caller's key and return shape are kept.
	if _, _, err := Q5ClaimNext(ctx, c, nil, "q5-own-key", worker, Meta{Project: DefaultProject, IdempotencyKey: Key("own"), Return: "minimal"}, nil); err != nil {
		t.Fatal(err)
	}
	expect("q5-own-key", request("q5-own-key", "bead.claimNext", `{"_meta":{"project":"v1-project","idempotencyKey":"`+Key("own")+`","return":"minimal"}}`))

	// Refusals, wrong shapes and transport failures are QueryErrors with the
	// exchange.
	malformedGroups := `status:200:{"jsonrpc":"2.0","id":"x","result":{"asOf":{"revision":4},"count":3,"groups":{"issue":2},"items":[]}}`
	stub.answer(t, "a63/q6-grouped", "a63/q5-owner", "a63/q6-count", "a3/id6", malformedGroups, "status:500:not json")
	for _, tc := range []struct {
		call         func() (Exchange, error)
		status       int
		code, reason string
	}{
		{func() (Exchange, error) {
			_, x, err := Q6Grouped(ctx, c, nil, "refused-grouped", owner, project)
			return x, err
		}, 200, "invalid_params", "want a result"},
		{func() (Exchange, error) {
			_, x, err := Q5ClaimNext(ctx, c, nil, "refused-claim", owner, project, []string{sampleBeta})
			return x, err
		}, 200, "forbidden", "want a result"},
		{func() (Exchange, error) {
			_, x, err := Q4Page(ctx, c, nil, "count-as-page", owner, project, 0, "")
			return x, err
		}, 200, "", `unexpected member "count"`},
		{func() (Exchange, error) {
			_, x, err := Q6Count(ctx, c, nil, "groups-in-count", owner, project)
			return x, err
		}, 200, "", "has groups"},
		{func() (Exchange, error) {
			_, x, err := Q6Grouped(ctx, c, nil, "groups-sum", owner, scope)
			return x, err
		}, 200, "", "add up to 2, the count is 3"},
		{func() (Exchange, error) {
			_, x, err := Q4Page(ctx, c, nil, "http-500", owner, project, 0, "")
			return x, err
		}, 500, "", "HTTP status 500"},
	} {
		x, err := tc.call()
		var q *QueryError
		if !errors.As(err, &q) || q.Code != tc.code || RefusalCode(err) != tc.code || q.HTTPStatus != tc.status || q.Seq != x.Seq || x.Seq == 0 ||
			!strings.Contains(err.Error(), tc.reason) {
			t.Fatalf("%s: %v (exchange %v), want status %d code %q containing %q", x.Step, err, x, tc.status, tc.code, tc.reason)
		}
	}
	if _, x, err := Q4Page(ctx, nil, nil, "no-client", owner, project, 0, ""); err == nil || x.Seq != 0 || !strings.Contains(err.Error(), "no client") {
		t.Fatalf("a nil client: %v", err)
	}
}

func TestQ4PagesWalk(t *testing.T) {
	ctx := context.Background()
	rec := newTestRecorder(t, "unit")
	stub := newScriptStub(t)
	c := mustClient(t, rec, stub.URL)
	owner := mustCredential(t, RoleOwner, DefaultPrincipals()[0].Principal, fakeToken(1))
	meta := Meta{Project: DefaultProject}

	stub.answer(t, "a63/q4-page1", "a63/q4-page2")
	pages, xs, err := Q4Pages(ctx, c, nil, "walk", owner, meta, 2, 5)
	if err != nil || len(pages) != 2 || len(xs) != 2 || xs[0].Step != "walk.page1" || xs[1].Step != "walk.page2" {
		t.Fatalf("walk: %d pages, %d exchanges, %v", len(pages), len(xs), err)
	}
	if !strings.Contains(string(xs[1].Request), `"cursor":"`+pages[0].NextCursor+`"`) {
		t.Fatal("the second page did not send the first page's cursor")
	}
	if all := append(pages[0].IDs(), pages[1].IDs()...); !slices.Equal(all, []string{sampleAlpha, sampleBeta, sampleGamma}) {
		t.Fatalf("walk union %v", all)
	}

	// Synthetic controls derived from the observed pages: a bead repeated
	// across pages, a repeated cursor, and a walk that does not end.
	cursor, _ := oracleResult(t, "a63/q4-page1")["nextCursor"].(string)
	page2WithCursor := strings.Replace(observedSamples["a63/q4-page2"], `"items":[`, `"nextCursor":"`+cursor+`","items":[`, 1)
	for _, tc := range []struct {
		name     string
		script   []string
		maxPages int
		want     string
	}{
		{"repeated bead", []string{"a63/q4-page1", "a63/q4-page1"}, 5, "was already on page 1"},
		{"repeated cursor", []string{"a63/q4-page1", "status:200:" + page2WithCursor}, 5, "repeats an earlier cursor"},
		{"endless", []string{"a63/q4-page1"}, 1, "did not end within 1 pages"},
	} {
		stub.answer(t, tc.script...)
		_, xs, err := Q4Pages(ctx, c, nil, "walk-"+strings.ReplaceAll(tc.name, " ", "-"), owner, meta, 2, tc.maxPages)
		if err == nil || !strings.Contains(err.Error(), tc.want) || len(xs) != len(tc.script) {
			t.Fatalf("%s: %d exchanges, %v; want %q", tc.name, len(xs), err, tc.want)
		}
	}
}

// defectSource is the default ontology plus a defect type, a copy of the
// issue type with another name, so type summaries have two groups.
func defectSource() ontology.Source {
	doc := ontology.DefaultDocument()
	defect := ontology.DefaultDocument().Types["issue"]
	defect.Name = "Defect"
	doc.Types["defect"] = defect
	return ontology.Source{Base: doc}
}

// viewsProbe runs after the views extension on the same composition: it
// records the registry's methods, tries a second views extension on the
// same registry (refused, duplicate) and records the methods again.
type viewsProbe struct {
	key            []byte
	before, after  []string
	duplicateError error
}

func (p *viewsProbe) BindHost(ctx context.Context, b *authzrpc.HostBinding) error {
	p.before = registryNames(b)
	p.duplicateError = NewViewsExtension(p.key).BindHost(ctx, b)
	p.after = registryNames(b)
	return nil
}

func registryNames(b *authzrpc.HostBinding) []string {
	var names []string
	for _, d := range b.Registry.Descriptors() {
		names = append(names, d.Name)
	}
	return names
}

func countOf(list []string, name string) int {
	n := 0
	for _, v := range list {
		if v == name {
			n++
		}
	}
	return n
}

// TestViewsExtensionBindsOnce checks on SQLite hosts that MountViews binds
// view.run and view.explain into the composition registry exactly once, a
// second views extension on that registry is refused as a duplicate without
// changing it, an instance binds only once, a short cursor key is refused,
// and a host without MountViews does not serve view.run.
func TestViewsExtensionBindsOnce(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	rec := newTestRecorder(t, "unit")
	key := bytes.Repeat([]byte("k"), 32)

	probe := &viewsProbe{key: key}
	h := OpenHost(t, newSQLiteEngine(t), rec, nil, HostConfig{MountViews: true,
		Extensions: func(context.Context, BindContext) ([]authzrpc.HostExtension, error) {
			return []authzrpc.HostExtension{probe}, nil
		}})
	for _, name := range ViewMethods() {
		if countOf(probe.before, name) != 1 {
			t.Fatalf("%s bound %d times: %v", name, countOf(probe.before, name), probe.before)
		}
	}
	if probe.duplicateError == nil || !strings.Contains(probe.duplicateError.Error(), "duplicate handler: view.run") || !slices.Equal(probe.before, probe.after) {
		t.Fatalf("second views extension: %v; registry %v -> %v", probe.duplicateError, probe.before, probe.after)
	}
	owner := h.Credential(RoleOwner)
	x := h.Client().Call(ctx, nil, "methods", owner, "rpc.methods", map[string]any{}, Meta{})
	var methods struct {
		Methods []string `json:"methods"`
	}
	if err := json.Unmarshal(RequireOK(t, x), &methods); err != nil {
		t.Fatal(err)
	}
	// Discovery is filtered per principal (checker.Visible): the User owner
	// sees the read methods, the views included, but not bead.claimNext.
	for _, name := range append(ViewMethods(), "bead.ready") {
		if !slices.Contains(methods.Methods, name) {
			t.Fatalf("rpc.methods lacks %s: %v", name, methods.Methods)
		}
	}
	// view.explain dispatches to the bound view service: without a saved
	// view reader its typed refusal is not_found.
	RequireErrorCode(t, h.Client().Call(ctx, nil, "explain", owner, "view.explain", map[string]any{"viewId": "missing", "itemId": sampleAlpha}, Meta{Project: h.Project()}), http.StatusOK, "not_found")
	notes := readJSONLines(t, filepath.Join(rec.Dir(), NotesFile))
	if bind := lastNote(notes, "host-bind"); bind["views_mounted"] != true || bind["extensions"] != float64(2) {
		t.Fatalf("host-bind note: %v", bind)
	}

	// A host without MountViews does not serve view.run.
	plain := OpenHost(t, newSQLiteEngine(t), rec, nil, HostConfig{})
	RequireErrorCode(t, plain.Client().Call(ctx, nil, "unbound-view", plain.Credential(RoleOwner), "view.run",
		map[string]any{"definition": map[string]any{"filter": map[string]any{}, "fields": []string{}, "groupBy": []string{"type"}}}, Meta{Project: plain.Project()}),
		http.StatusOK, "method_not_found")

	// One instance binds once.
	reused := NewViewsExtension(key)
	_, err := NewHost(ctx, newSQLiteEngine(t), rec, nil, HostConfig{Extensions: func(context.Context, BindContext) ([]authzrpc.HostExtension, error) {
		return []authzrpc.HostExtension{reused, reused}, nil
	}})
	if err == nil || !strings.Contains(err.Error(), "already bound once") || !reused.Bound() {
		t.Fatalf("a reused instance: %v (bound %t)", err, reused.Bound())
	}
	// MountViews and another views extension collide.
	_, err = NewHost(ctx, newSQLiteEngine(t), rec, nil, HostConfig{MountViews: true, Extensions: func(_ context.Context, b BindContext) ([]authzrpc.HostExtension, error) {
		return []authzrpc.HostExtension{NewViewsExtension(b.CursorKey)}, nil
	}})
	if err == nil || !strings.Contains(err.Error(), "duplicate handler: view.run") {
		t.Fatalf("a second views extension on one host: %v", err)
	}
	// A short cursor key is refused.
	short := NewViewsExtension([]byte("short"))
	_, err = NewHost(ctx, newSQLiteEngine(t), rec, nil, HostConfig{Extensions: func(context.Context, BindContext) ([]authzrpc.HostExtension, error) {
		return []authzrpc.HostExtension{short}, nil
	}})
	if err == nil || !strings.Contains(err.Error(), "at least 32 bytes") || short.Bound() {
		t.Fatalf("a short cursor key: %v", err)
	}
	// An incomplete binding is refused, and the refused instance stays used.
	incomplete := NewViewsExtension(key)
	if err := incomplete.BindHost(ctx, nil); err == nil || !strings.Contains(err.Error(), "needs the composition") {
		t.Fatalf("a nil binding: %v", err)
	}
	if err := incomplete.BindHost(ctx, &authzrpc.HostBinding{}); err == nil || !strings.Contains(err.Error(), "already bound once") {
		t.Fatalf("a second bind of a refused instance: %v", err)
	}
}

func lastNote(notes []map[string]any, kind string) map[string]any {
	for i := len(notes) - 1; i >= 0; i-- {
		if notes[i]["kind"] == kind {
			v, _ := notes[i]["value"].(map[string]any)
			return v
		}
	}
	return nil
}

// TestViewsSmokeSQLite is the S5 smoke test on a SQLite host with
// MountViews and a defect type: the worker creates two issues and a defect
// through the public route; the owner's view.run type summary answers
// {issue:2, defect:1}; and every helper runs live: the Q4 walk, the Q6
// count, the Q6 grouped refusal of the unmarked host, the Q5 claim, the Q5
// null and their byte-identical replays. Reads and refusals are zero
// writes. The summary still answers after a Rebind and a Reopen (fresh
// views extensions), and the watch is not mounted.
func TestViewsSmokeSQLite(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	rec := newTestRecorder(t, "views-smoke")
	h := OpenHost(t, newSQLiteEngine(t), rec, nil, HostConfig{MountViews: true, Source: defectSource()})
	owner, worker, verifier := h.Credential(RoleOwner), h.Credential(RoleWorker), h.Credential(RoleVerifier)
	meta := Meta{Project: h.Project()}
	zero := func(step string, call func()) {
		t.Helper()
		before := h.Digest(t, step, "before")
		call()
		RequireZeroWrite(t, step, before, h.Digest(t, step, "after"))
	}
	write := func(step string, want WriteDelta, call func() Exchange) Exchange {
		t.Helper()
		before := h.Digest(t, step, "before")
		x := call()
		RequireOK(t, x)
		RequireWrite(t, step, before, h.Digest(t, step, "after"), want)
		return x
	}

	ids := map[string]string{}
	for _, b := range []struct{ typ, title string }{{"issue", "q-alpha"}, {"issue", "q-beta"}, {"defect", "q-gamma"}} {
		step := "create-" + b.title
		x := write(step, WriteDelta{Head: 1, Receipts: 1, Records: 1}, func() Exchange {
			return h.Client().Call(ctx, nil, step, worker, "bead.create", map[string]any{"type": b.typ, "fields": map[string]any{"title": b.title}},
				Meta{Project: h.Project(), IdempotencyKey: Key("views-smoke/" + step), Return: "full"})
		})
		var commit struct {
			Results []struct {
				Ref struct {
					ID string `json:"id"`
				} `json:"ref"`
			} `json:"results"`
		}
		if err := x.DecodeResult(&commit); err != nil || len(commit.Results) != 1 || commit.Results[0].Ref.ID == "" {
			t.Fatalf("%s: %v", step, err)
		}
		ids[b.title] = commit.Results[0].Ref.ID
	}
	alpha, beta, gamma := ids["q-alpha"], ids["q-beta"], ids["q-gamma"]
	both := ViewFilter{Types: []string{"issue", "defect"}}
	wantSummary := map[string]int{"issue": 2, "defect": 1}

	// The done-when: the owner's view.run grouped summary.
	var summary ViewSummary
	var err error
	zero("q6-view", func() { summary, _, err = Q6ViewSummary(ctx, h.Client(), nil, "q6-view", owner, meta, both) })
	if err != nil || !maps(summary.Groups.Counts, wantSummary) || summary.AsOf.Revision != 4 {
		t.Fatalf("owner summary: %+v %v", summary, err)
	}
	// The Service gets the same CP7 Read postfilter as bead.ready: no row.
	zero("q6-view-service", func() { summary, _, err = Q6ViewSummary(ctx, h.Client(), nil, "q6-view-service", verifier, meta, both) })
	if err != nil || len(summary.Groups.Counts) != 0 {
		t.Fatalf("service summary: %+v %v", summary, err)
	}

	var pages []ReadyPage
	zero("q4", func() { pages, _, err = Q4Pages(ctx, h.Client(), nil, "q4", owner, meta, 2, 3) })
	if err != nil || len(pages) != 2 || pages[0].NextCursor == "" || !slices.Equal(append(pages[0].IDs(), pages[1].IDs()...), []string{alpha, beta, gamma}) {
		t.Fatalf("Q4 walk: %d pages, %v", len(pages), err)
	}
	var total ReadyCount
	zero("q6-count", func() { total, _, err = Q6Count(ctx, h.Client(), nil, "q6-count", owner, meta) })
	if err != nil || total.Count != 3 {
		t.Fatalf("Q6 count: %+v %v", total, err)
	}
	var refused Exchange
	zero("q6-grouped", func() { _, refused, err = Q6Grouped(ctx, h.Client(), nil, "q6-grouped", owner, meta) })
	if RefusalCode(err) != "invalid_params" || refused.Error == nil || !strings.Contains(refused.Error.Data.Hint, "groupByType") {
		t.Fatalf("Q6 grouped on the unmarked host: %v", err)
	}

	var claimX, nullX Exchange
	var claimed, null Claim
	claimX = write("q5-claim", WriteDelta{Head: 1, Receipts: 1}, func() Exchange {
		claimed, claimX, err = Q5ClaimNext(ctx, h.Client(), nil, "q5-claim", worker, meta, []string{alpha})
		return claimX
	})
	if err != nil || !slices.Equal(claimed.IDs(), []string{alpha}) || claimed.Results[0].Status != "in_progress" ||
		claimed.Results[0].Lease == nil || !samePrincipal(claimed.Results[0].Lease.Principal, worker.Principal) {
		t.Fatalf("Q5 claim: %+v %v", claimed, err)
	}
	nullX = write("q5-null", WriteDelta{Head: 1, Receipts: 1}, func() Exchange {
		null, nullX, err = Q5ClaimNext(ctx, h.Client(), nil, "q5-null", worker, meta, []string{alpha})
		return nullX
	})
	if err != nil || !null.Null {
		t.Fatalf("Q5 null: %+v %v", null, err)
	}
	for _, original := range []Exchange{nullX, claimX} {
		before := h.Digest(t, original.Step+"-replay", "before")
		replay := h.Client().Resend(ctx, nil, original.Step+"-replay", worker, original)
		RequireReplay(t, original.Step+"-replay", original, replay, before, h.Digest(t, original.Step+"-replay", "after"))
		again, err := ParseClaim(replay.Result)
		if err != nil || again.Null != (original.Step == "q5-null") {
			t.Fatalf("%s replay: %+v %v", original.Step, again, err)
		}
	}
	zero("q6-count-after", func() { total, _, err = Q6Count(ctx, h.Client(), nil, "q6-count-after", owner, meta) })
	if err != nil || total.Count != 2 {
		t.Fatalf("Q6 count after the claim: %+v %v", total, err)
	}

	if _, err := h.Watch(); !errors.Is(err, ErrWatchNotMounted) {
		t.Fatalf("Watch: %v", err)
	}
	if _, err := h.OpenWatch(ctx, "watch", owner, nil); !errors.Is(err, ErrWatchNotMounted) {
		t.Fatalf("OpenWatch: %v", err)
	}

	// Fresh views extensions on every bind: the summary answers after a
	// Rebind and a cold Reopen (not readiness-aware: the claimed bead counts).
	h.Rebind(t)
	if s, _, err := Q6ViewSummary(ctx, h.Client(), nil, "q6-view-rebind", owner, meta, both); err != nil || !maps(s.Groups.Counts, wantSummary) {
		t.Fatalf("summary after Rebind: %+v %v", s, err)
	}
	h.Reopen(t)
	if s, _, err := Q6ViewSummary(ctx, h.Client(), nil, "q6-view-reopen", h.Credential(RoleOwner), meta, both); err != nil || !maps(s.Groups.Counts, wantSummary) {
		t.Fatalf("summary after Reopen: %+v %v", s, err)
	}
	notes := readJSONLines(t, filepath.Join(rec.Dir(), NotesFile))
	binds := 0
	for _, n := range notes {
		if n["kind"] == "host-bind" {
			binds++
			if v, _ := n["value"].(map[string]any); v["views_mounted"] != true || v["extensions"] != float64(1) {
				t.Fatalf("host-bind note %v", v)
			}
		}
	}
	if binds != 3 {
		t.Fatalf("%d host-bind notes, want 3", binds)
	}
	if config := lastNote(notes, "host-config"); !slices.Contains(anyStrings(config["hooks"]), "mount-views") {
		t.Fatalf("host-config hooks %v", config["hooks"])
	}
	if matches, _ := filepath.Glob(filepath.Join(rec.Dir(), WatchFile)); len(matches) != 0 {
		t.Fatal("a watch file was written without a mounted watch")
	}
}

func maps(got, want map[string]int) bool {
	if len(got) != len(want) {
		return false
	}
	for k, v := range want {
		if got[k] != v {
			return false
		}
	}
	return true
}

func anyStrings(v any) []string {
	list, _ := v.([]any)
	var out []string
	for _, s := range list {
		if str, ok := s.(string); ok {
			out = append(out, str)
		}
	}
	return out
}

// scriptedWatch is a unit stand-in for the fence's watch transport (not a
// cell): it hands out a stream of fixed frames and keeps each request.
type scriptedWatch struct {
	mu       sync.Mutex
	frames   [][]byte
	openErr  error
	requests []WatchRequest
	closes   int
}

func (w *scriptedWatch) Open(_ context.Context, req WatchRequest) (WatchStream, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.requests = append(w.requests, req)
	if w.openErr != nil {
		return nil, w.openErr
	}
	return &scriptedStream{w: w, frames: slices.Clone(w.frames)}, nil
}

type scriptedStream struct {
	w      *scriptedWatch
	frames [][]byte
	seq    uint64
}

func (s *scriptedStream) Next(ctx context.Context) (WatchFrame, error) {
	if err := ctx.Err(); err != nil {
		return WatchFrame{}, err
	}
	if len(s.frames) == 0 {
		return WatchFrame{}, io.EOF
	}
	s.seq++
	f := WatchFrame{Seq: s.seq, Bytes: s.frames[0]}
	s.frames = s.frames[1:]
	return f, nil
}

func (s *scriptedStream) Close() error {
	s.w.mu.Lock()
	defer s.w.mu.Unlock()
	s.w.closes++
	return nil
}

// TestOpenWatchRecordsFrames checks the watch hook with a scripted mount:
// the transport receives the host's cell, the step, the credential and the
// parameters; every frame is recorded in watch.jsonl with the SHA-256 of
// its original bytes, and a frame carrying a credential is redacted and
// logged; the open and the close are noted; a refused open is noted with
// its error.
func TestOpenWatchRecordsFrames(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	rec := newTestRecorder(t, "unit")
	transport := &scriptedWatch{}
	h := OpenHost(t, newSQLiteEngine(t), rec, nil, HostConfig{
		Watch: func(_ context.Context, _ BindContext, _ *authzrpc.Composition, handler http.Handler) (WatchTransport, http.Handler, error) {
			return transport, handler, nil
		}})
	owner := h.Credential(RoleOwner)
	plain := []byte(`{"seq":1,"event":"bead.created"}`)
	secret := append(append([]byte(`{"seq":2,"echo":"`), owner.token.value...), `"}`...)
	transport.frames = [][]byte{plain, secret}

	params := map[string]any{"filter": map[string]any{"types": []string{"issue"}}}
	stream, err := h.OpenWatch(ctx, "watch", owner, params)
	if err != nil {
		t.Fatal(err)
	}
	var got [][]byte
	for {
		f, err := stream.Next(ctx)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, f.Bytes)
	}
	if err := stream.Close(); err != nil {
		t.Fatal(err)
	}
	if err := stream.Close(); err != nil || transport.closes != 1 {
		t.Fatalf("a second Close: %v (%d transport closes)", err, transport.closes)
	}
	if len(got) != 2 || !bytes.Equal(got[1], secret) {
		t.Fatal("the stream did not return the transport's exact frames")
	}
	req := transport.requests[0]
	if req.Cell != nil || req.Step != "watch" || req.Credential != owner || !jsonEqualValues(req.Params, params) {
		t.Fatalf("watch request %+v", req)
	}

	lines := readJSONLines(t, filepath.Join(rec.Dir(), WatchFile))
	if len(lines) != 2 {
		t.Fatalf("%d watch lines, want 2", len(lines))
	}
	for i, frame := range [][]byte{plain, secret} {
		line := lines[i]
		shown := decodeB64(t, line["frame_bytes"])
		if line["frame_seq"] != float64(i+1) || line["frame_sha256"] != sha256Hex(frame) || line["step"] != "watch" || line["role"] != RoleOwner ||
			line["redacted"] != (i == 1) || bytes.Contains(shown, []byte(owner.token.value)) {
			t.Fatalf("watch line %d: %v", i, line)
		}
		if i == 1 && !bytes.Contains(shown, []byte(Redacted)) {
			t.Fatalf("frame 2 shows %s", shown)
		}
	}
	redactions := readJSONLines(t, filepath.Join(rec.Dir(), RedactionsFile))
	found := false
	for _, r := range redactions {
		if r["field"] == "watch-frame" && r["original_sha256"] == sha256Hex(secret) && r["step"] == "watch" {
			found = true
		}
	}
	if !found {
		t.Fatal("no redaction entry for the credential-bearing frame")
	}
	notes := readJSONLines(t, filepath.Join(rec.Dir(), NotesFile))
	open, closed := lastNote(notes, "watch-open"), lastNote(notes, "watch-close")
	if open["step"] != "watch" || open["role"] != RoleOwner || open["credential_sha256"] != owner.SHA256 || open["params_sha256"] == nil ||
		closed["frames"] != float64(2) || closed["error"] != nil {
		t.Fatalf("watch notes: open %v, close %v", open, closed)
	}

	// A refused open is returned and noted.
	transport.openErr = errors.New("watch refused")
	if _, err := h.OpenWatch(ctx, "refused-watch", owner, nil); err == nil || err.Error() != "watch refused" {
		t.Fatalf("a refused open: %v", err)
	}
	notes = readJSONLines(t, filepath.Join(rec.Dir(), NotesFile))
	if refused := lastNote(notes, "watch-open"); refused["step"] != "refused-watch" || refused["error"] != "watch refused" {
		t.Fatalf("refused open note %v", refused)
	}
	// Once the host closes, nothing is mounted.
	if err := h.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := h.OpenWatch(ctx, "closed", owner, nil); !errors.Is(err, ErrWatchNotMounted) {
		t.Fatalf("OpenWatch on a closed host: %v", err)
	}
}
