package pipeline

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/port"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

type identityResolver func(context.Context, CreateContext) (model.PrefixDecision, error)

func (fn identityResolver) ResolvePrefix(ctx context.Context, c CreateContext) (model.PrefixDecision, error) {
	return fn(ctx, c)
}

func markedIdentity(_ context.Context, _ port.SnapshotReader, by model.PrincipalRef, op model.CreateOp) (*CreateContext, error) {
	return &CreateContext{Type: op.Type, Name: op.Name, Fields: op.Fields, Principal: by, Workflow: "issue-flow", OntologyDigest: strings.Repeat("a", 64)}, nil
}

func namedOp(key string) model.Op {
	return model.Op{Kind: model.OpCreate, Create: &model.CreateOp{Type: "issue", Key: key, Name: "An item", Fields: map[string]any{"status": "todo"}}}
}

func TestCreationDecisionsPrecedeMintAndReplayWithoutHook(t *testing.T) {
	h := setup(t)
	var calls atomic.Int32
	hook := identityResolver(func(_ context.Context, c CreateContext) (model.PrefixDecision, error) {
		calls.Add(1)
		if c.Type != "issue" || c.Principal.ID != by.ID || c.Workflow != "issue-flow" || c.Name != "An item" || c.Fields["status"] != "todo" {
			return model.PrefixDecision{}, errors.New("incorrect proposed identity context")
		}
		c.Fields["status"] = "invalid"
		return model.PrefixDecision{Prefix: "TK-", ResolverID: "custom-hook", Source: "trusted", PolicyDigest: strings.Repeat("b", 64)}, nil
	})
	writer := h.writer(WithCreationIdentity(markedIdentity, hook))
	a, b, c := namedOp("a"), namedOp("b"), namedOp("c")
	ref := model.Ref{Key: "a"}
	b.Create.Parent = &ref
	req := model.ChangeSet{Ops: []model.Op{a, b, c}}
	m := meta(841)
	m.Return = "minimal"
	first, err := writer.Apply(t.Context(), by, req, m)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"TK-0000000001", "TK-0000000001.1", "TK-0000000002"}
	for i, result := range first.Results {
		if result.Ref.ID != want[i] || result.PrefixDecision == nil || result.PrefixDecision.ValidateID(want[i]) != nil || len(result.Record) != 0 {
			t.Fatalf("result %d: %+v", i, result)
		}
	}
	if calls.Load() != 2 {
		t.Fatalf("hook calls %d", calls.Load())
	}
	reader := h.read(t)
	header, err := reader.Changesets(t.Context(), nil, 2)
	if err != nil || len(header) != 1 || model.ValidateAllocationReceipt(header[0].Allocations, first.Results) != nil {
		t.Fatalf("creation evidence: %v %+v", err, header)
	}
	refused := identityResolver(func(context.Context, CreateContext) (model.PrefixDecision, error) {
		t.Error("replayed create invoked new hook")
		return model.PrefixDecision{}, errors.New("changed policy")
	})
	restarted := h.writer(WithCreationIdentity(markedIdentity, refused))
	replay, err := restarted.ApplyWithOutcome(t.Context(), by, req, m)
	if err != nil || !replay.Replayed || !reflect.DeepEqual(replay.Commit, first) {
		t.Fatalf("replay: %+v %v", replay, err)
	}
}

func TestNilPrefixSkipsExplicitActiveAndRetiredSlugsAndRollsBack(t *testing.T) {
	h := setup(t)
	writer := h.writer(WithCreationIdentity(markedIdentity, nil), WithIdentityEpoch(func(context.Context, port.SnapshotReader) (bool, error) { return true, nil }))
	create := namedOp("a")
	create.Create.Slug = json.RawMessage(`"0000000001"`)
	first, err := writer.Apply(t.Context(), by, model.ChangeSet{Ops: []model.Op{create}}, meta(843))
	if err != nil {
		t.Fatal(err)
	}
	if r := first.Results[0]; r.Ref.ID != "0000000002" || r.PrefixDecision.Source != "global-default" {
		t.Fatalf("first result %+v", r)
	}
	wantSlug := model.Op{Kind: model.OpPatch, Patch: &model.PatchOp{Target: first.Results[0].Ref, Fields: map[string]any{}, Slug: json.RawMessage(`"0000000003"`)}}
	empty := wantSlug
	empty.Patch = &model.PatchOp{Target: first.Results[0].Ref, Fields: map[string]any{}, Slug: json.RawMessage("null")}
	for i, op := range []model.Op{wantSlug, empty} {
		if _, err = writer.Apply(t.Context(), by, model.ChangeSet{Ops: []model.Op{op}}, meta(844+i)); err != nil {
			t.Fatal(err)
		}
	}
	fail := h.writer(WithCreationIdentity(markedIdentity, nil), WithOntology(testOntology{reject: true}))
	if _, err = fail.Apply(t.Context(), by, model.ChangeSet{Ops: []model.Op{namedOp("rejected")}}, meta(846)); err == nil {
		t.Fatal("expected refused write")
	}
	r, err := writer.Apply(t.Context(), by, model.ChangeSet{Ops: []model.Op{namedOp("b")}}, meta(847))
	if err != nil || r.Results[0].Ref.ID != "0000000004" {
		t.Fatalf("next result %+v %v", r, err)
	}
}

func TestNodeAllocatorWidensAndRefusesPolicyMismatch(t *testing.T) {
	h := setup(t)
	ctx := t.Context()
	key := identityCounterKey("")
	tx, err := h.store.Write(ctx, h.lease)
	if err != nil {
		t.Fatal(err)
	}
	keys := []driver.LockKey{key}
	if _, err := tx.Lock(ctx, driver.LockSet{{Key: key, Mode: driver.LockUpdate}}); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Head(ctx); err != nil {
		t.Fatal(err)
	}
	if err := tx.PutDerived(ctx, driver.DerivedReferenceIndex, nil, []driver.DerivedRow{{Key: key.Derived.Key, Value: binary.BigEndian.AppendUint64(nil, 0xffffffffff)}}); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Commit(ctx, driver.ChangesetHeader{Kind: model.ChangesetDerived, Incarnation: "pipeline-test", Principal: by, LockKeys: keys, Changes: []model.ChangeRecord{}}); err != nil {
		t.Fatal(err)
	}
	source := func(ctx context.Context, r port.SnapshotReader, p model.PrincipalRef, op model.CreateOp) (*CreateContext, error) {
		c, err := markedIdentity(ctx, r, p, op)
		c.ExpectedResolverID = "required"
		return c, err
	}
	w := h.writer(WithCreationIdentity(source, nil))
	req := model.ChangeSet{Ops: []model.Op{namedOp("x")}}
	if _, err := w.Apply(ctx, by, req, meta(848)); err == nil {
		t.Fatal("missing required resolver accepted")
	}
	w = h.writer(WithCreationIdentity(markedIdentity, nil))
	result, err := w.Apply(ctx, by, req, meta(848))
	if err != nil || result.Results[0].Ref.ID != "10000000000" {
		t.Fatalf("widened %+v %v", result, err)
	}
}

func TestTransientAndConcurrentNodeAllocationsNeverReuseIDs(t *testing.T) {
	h := setup(t)
	writer := h.writer(WithCreationIdentity(markedIdentity, nil))
	req := model.ChangeSet{Ops: []model.Op{namedOp("z"), {Kind: model.OpDelete, Delete: &model.DeleteOp{Target: model.Ref{Key: "z"}}}}}
	r, err := writer.Apply(t.Context(), by, req, meta(850))
	if err != nil || len(r.Results) != 2 || r.Results[0].Ref.ID != "0000000001" {
		t.Fatalf("transient %+v %v", r, err)
	}
	header, err := h.read(t).Changesets(t.Context(), nil, 10)
	if err != nil || len(header) != 1 || len(header[0].Changes) != 0 || len(header[0].Allocations) != 1 {
		t.Fatalf("transient log %+v %v", header, err)
	}
	rdr := h.read(t).(driver.NameRegistryReader)
	name, err := rdr.NameReservation(t.Context(), r.Results[0].Ref.ID)
	if err != nil || name.Kind != driver.NameID {
		t.Fatalf("transient reservation %+v %v", name, err)
	}
	type observed struct {
		id  string
		err error
	}
	done := make(chan observed, 2)
	for i := range 2 {
		go func(i int) {
			c, err := writer.Apply(t.Context(), by, model.ChangeSet{Ops: []model.Op{namedOp("n")}}, meta(851+i))
			var id string
			if err == nil {
				id = c.Results[0].Ref.ID
			}
			done <- observed{id, err}
		}(i)
	}
	got := map[string]bool{}
	for range 2 {
		v := <-done
		if v.err != nil {
			t.Fatal(v.err)
		}
		got[v.id] = true
	}
	if !got["0000000002"] || !got["0000000003"] {
		t.Fatalf("concurrent allocations %v", got)
	}
}

func TestUnmarkedCreatePreservesOldAllocatorAndReceipt(t *testing.T) {
	h := setup(t)
	w := h.writer(WithCreationIdentity(func(context.Context, port.SnapshotReader, model.PrincipalRef, model.CreateOp) (*CreateContext, error) {
		return nil, nil
	}, identityResolver(func(context.Context, CreateContext) (model.PrefixDecision, error) {
		t.Error("pre-migration hook invoked")
		return model.PrefixDecision{}, nil
	})))
	r, err := w.Apply(t.Context(), by, model.ChangeSet{Ops: []model.Op{create("z")}}, meta(853))
	if err != nil || r.Results[0].Ref.ID != "pl-1" || r.Results[0].PrefixDecision != nil {
		t.Fatalf("legacy result %+v %v", r, err)
	}
	rows, err := h.read(t).Changesets(t.Context(), nil, 10)
	if err != nil || len(rows) != 1 || rows[0].Allocations != nil {
		t.Fatalf("legacy history %+v %v", rows, err)
	}
}

func TestExplicitGlobalDefaultBypassesHostPrefixHook(t *testing.T) {
	h := setup(t)
	source := func(ctx context.Context, r port.SnapshotReader, by model.PrincipalRef, op model.CreateOp) (*CreateContext, error) {
		c, err := markedIdentity(ctx, r, by, op)
		c.ExpectedResolverID = "global-default"
		c.GlobalPrefix = "BASE-"
		return c, err
	}
	var called atomic.Int32
	hook := identityResolver(func(context.Context, CreateContext) (model.PrefixDecision, error) {
		called.Add(1)
		return model.PrefixDecision{}, errors.New("unexpected prefix callback")
	})
	w := h.writer(WithCreationIdentity(source, hook))
	req := model.ChangeSet{Ops: []model.Op{namedOp("first")}}
	result, err := w.Apply(t.Context(), by, req, meta(859))
	if err != nil {
		t.Fatal(err)
	}
	created := result.Results[0]
	if called.Load() != 0 || created.Ref.ID != "BASE-0000000001" || created.PrefixDecision == nil || created.PrefixDecision.Source != "global-default" {
		t.Fatalf("explicit global decision %+v, hook calls %d", created, called.Load())
	}
}

func TestPrefixHookCannotMintWithBuiltInResolverIdentity(t *testing.T) {
	for _, reserved := range []string{"global-default", "parent-counter"} {
		t.Run(reserved, func(t *testing.T) {
			h := setup(t)
			hook := identityResolver(func(_ context.Context, c CreateContext) (model.PrefixDecision, error) {
				return model.PrefixDecision{Prefix: "TEST-", Source: "custom", ResolverID: reserved, PolicyDigest: c.OntologyDigest}, nil
			})
			req := model.ChangeSet{Ops: []model.Op{namedOp("node")}}
			writer := h.writer(WithCreationIdentity(markedIdentity, hook))
			_, err := writer.Apply(t.Context(), by, req, meta(881))
			var refusal *model.Error
			if !errors.As(err, &refusal) || refusal.Data.Code != model.CodeUnsupported {
				t.Fatalf("spoofed resolver identity returned %v", err)
			}
			fresh := h.writer(WithCreationIdentity(markedIdentity, nil))
			got, err := fresh.Apply(t.Context(), by, req, meta(881))
			if err != nil || got.Results[0].Ref.ID != "0000000001" {
				t.Fatalf("refused hook consumed the key or the first ID: %+v, %v", got, err)
			}
		})
	}
}

func TestScopeMembershipCannotCreateOrConsumeAnIDBeforeMigration(t *testing.T) {
	h := setup(t)
	w := h.writer()
	scoped := namedOp("blocked")
	scoped.Create.Name = ""
	scoped.Create.Membership = &model.CreateMembership{Target: &model.ScopeSelector{Type: "group", ID: "target"}, Relation: "assigned"}
	before, err := h.store.Meta(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	_, err = w.Apply(t.Context(), by, model.ChangeSet{Ops: []model.Op{scoped}}, meta(851))
	var rejected *model.Error
	if !errors.As(err, &rejected) || rejected.Data.Code != model.CodeUnsupported {
		t.Fatalf("pre-migration scoped create: %v", err)
	}
	after, err := h.store.Meta(t.Context())
	if err != nil || after.Head != before.Head {
		t.Fatalf("legacy store changed: %+v %v", after, err)
	}
	ordinary := namedOp("allowed")
	ordinary.Create.Name = ""
	if _, err := w.Apply(t.Context(), by, model.ChangeSet{Ops: []model.Op{ordinary}}, meta(852)); err != nil {
		t.Fatalf("legacy creation: %v", err)
	}
}

func TestMarkedChildPersistsInheritedAndOwnLabels(t *testing.T) {
	for _, tc := range []struct {
		name       string
		parent     any
		child      any
		wantField  string
		wantLabels []string
	}{
		{"string lists", []string{"shared", "parent"}, []any{"shared", "own", "", "own"}, `["own","parent","shared"]`, []string{"own", "parent", "shared"}},
		{"custom child object", []string{"parent"}, map[string]any{"color": "blue"}, `{"color":"blue"}`, nil},
		{"mixed child list", []string{"parent"}, []any{"own", 42}, `["own",42]`, nil},
		{"custom parent object", map[string]any{"color": "blue"}, []string{"own"}, `["own"]`, []string{"own"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := setup(t)
			w := h.writer(WithCreationIdentity(markedIdentity, nil))
			parent := namedOp("parent")
			parent.Create.Fields["labels"] = tc.parent
			created := apply(t, w, model.ChangeSet{Ops: []model.Op{parent}}, meta(882))
			parentRef := created.Results[0].Ref
			child := namedOp("child")
			child.Create.Parent = &parentRef
			child.Create.Fields["labels"] = tc.child
			created = apply(t, w, model.ChangeSet{Ops: []model.Op{child}}, meta(883))
			rows, err := h.read(t).Get(t.Context(), []model.Ref{created.Results[0].Ref})
			if err != nil || len(rows) != 1 {
				t.Fatalf("read committed child: %+v, %v", rows, err)
			}
			body := rows[0].Body
			var envelope struct {
				Fields map[string]json.RawMessage
				Labels json.RawMessage
				Name   string
			}
			if err := json.Unmarshal(body, &envelope); err != nil {
				t.Fatal(err)
			}
			if envelope.Name == "" || envelope.Labels != nil || string(envelope.Fields["labels"]) != tc.wantField {
				t.Fatalf("marked child body = %s, want fields.labels = %s and no top-level labels", body, tc.wantField)
			}
			doc, err := DecodeDocument(body)
			if err != nil || !reflect.DeepEqual(doc.Labels, tc.wantLabels) {
				t.Fatalf("child labels = %#v, want %#v (err=%v)", doc.Labels, tc.wantLabels, err)
			}
		})
	}
}

func TestDecodeNamedNodeLabelsKeepCanonicalBody(t *testing.T) {
	for _, tc := range []struct {
		name, fields string
		want         []string
	}{
		{"string list", `{"labels":["alpha","beta"]}`, []string{"alpha", "beta"}},
		{"empty list", `{"labels":[]}`, nil},
		{"mixed list", `{"labels":["alpha",42]}`, nil},
		{"custom field", `{"labels":{"color":"blue"}}`, nil},
		{"null field", `{"labels":null}`, nil},
		{"absent field", `{}`, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := []byte(`{"id":"fixture","type":"issue","name":"Named item","slug":null,"status":"todo","revision":1,"fields":` + tc.fields + `}`)
			doc, err := DecodeDocument(raw)
			if err != nil || !reflect.DeepEqual(doc.Labels, tc.want) || doc.Fields["status"] != "todo" {
				t.Fatalf("decoded named node: labels=%#v, fields=%v, err=%v", doc.Labels, doc.Fields, err)
			}
			doc.Fields["title"] = doc.Name
			body, err := doc.Body()
			if err != nil {
				t.Fatal(err)
			}
			var envelope map[string]json.RawMessage
			if err := json.Unmarshal(body, &envelope); err != nil {
				t.Fatal(err)
			}
			if _, present := envelope["labels"]; present || string(envelope["fields"]) != tc.fields {
				t.Fatalf("read projections leaked into the persisted image: %s", body)
			}
		})
	}

	raw := []byte(`{"id":"fixture","type":"issue","name":"Named item","fields":{"labels":["alpha"]}}`)
	labels := []string{"alpha"}
	doc := Document{ID: "fixture", Type: "issue", Name: "Named item", Fields: map[string]any{"labels": labels}}
	if err := doc.ReadNodeCore(raw); err != nil || !reflect.DeepEqual(doc.Labels, labels) {
		t.Fatalf("typed labels=%v, err=%v", doc.Labels, err)
	}
	doc.Labels[0] = "changed"
	if labels[0] != "alpha" {
		t.Fatal("projected labels alias the underlying typed field")
	}
}
