package events

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	core "github.com/buildbetter-app/plugs/internal/core/events"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// The policy test adapter checks current source existence through real store
// reads; configured denial/redaction exercises the host authorization contract.
type auditAuthorization struct {
	core.AllowAll
	store         ReadStore
	deny, redact  string
	primaryRedact bool
	fail          error
	resources     []string
}

func (a *auditAuthorization) ReadResource(ctx context.Context, _ model.PrincipalRef, resource model.AuditResource) (core.ResourceVisibility, error) {
	key := resource.Kind + "/" + resource.Ref.ID
	a.resources = append(a.resources, key)
	if a.fail != nil {
		return core.ResourceVisibility{}, a.fail
	}
	meta, err := a.store.Meta(ctx)
	if err != nil {
		return core.ResourceVisibility{}, err
	}
	r, err := a.store.Read(ctx, driver.View{Incarnation: meta.Incarnation})
	if err != nil {
		return core.ResourceVisibility{}, err
	}
	defer r.Close()
	rows, err := r.Get(ctx, []driver.Ref{resource.Ref})
	if errors.Is(err, driver.ErrNotFound) {
		return core.ResourceVisibility{}, nil
	}
	if err != nil {
		return core.ResourceVisibility{}, err
	}
	return core.ResourceVisibility{Readable: len(rows) == 1 && rows[0].Kind == resource.Kind && key != a.deny, Redacted: key == a.redact}, nil
}

func (a *auditAuthorization) Read(ctx context.Context, principal model.PrincipalRef, event model.DurableEvent) (core.Visibility, error) {
	if event.Type == model.EventDependencyConditionUnmet && a.primaryRedact {
		return core.Visibility{Readable: true, PreviouslyVisible: true, Redacted: true}, nil
	}
	return a.AllowAll.Read(ctx, principal, event)
}

func TestPersistedNoticesRequireAllCurrentSourcesWithoutDisclosure(t *testing.T) {
	for _, action := range []string{"deny", "redact"} {
		for _, resource := range []string{"bead/pl-blocker", "bead/pl-dependent-a", "bead/pl-dependent-b", "ontology/pl-ontology", "project/pl-project"} {
			t.Run(action+"/"+resource, func(t *testing.T) {
				f, _ := auditImages(t)
				store := &readerTracker{ReadStore: f.store}
				policy := &auditAuthorization{store: store}
				if action == "deny" {
					policy.deny = resource
				} else {
					policy.redact = resource
				}
				f.reader.Authorization = policy
				page, err := f.service.List(f.ctx, auditRequest(t, f, "event.list"))
				want := 2
				if strings.Contains(resource, "dependent-") {
					want = 3
				}
				if err != nil || len(page.Events) != want {
					t.Fatalf("masked notice page=%+v %v", page, err)
				}
				for _, event := range page.Events {
					if event.Control != nil {
						t.Fatal("hidden notice disclosed itself through a marker")
					}
					if event.Durable.Details != nil && event.Durable.Resource == resource {
						t.Fatal("hidden dependent details escaped masking")
					}
				}
				binding, _ := BindingFor("event.list", request().Filter, request().Principal, request().Ontology, request().PolicyVersion)
				position, err := f.service.Cursors.Decode(page.Cursor, binding)
				if err != nil || position.Index.String() != "3" {
					t.Fatalf("masked logical scan did not progress: %+v %v", position, err)
				}
				if store.opened == 0 || store.opened != store.closed {
					t.Fatalf("policy readers opened=%d closed=%d", store.opened, store.closed)
				}
			})
		}
	}
	f, _ := auditImages(t)
	policy := &auditAuthorization{store: f.store}
	f.reader.Authorization = policy
	if _, err := f.service.List(f.ctx, auditRequest(t, f, "event.list")); err != nil {
		t.Fatal(err)
	}
	want := []string{"bead/pl-blocker", "bead/pl-dependent-a", "ontology/pl-ontology", "project/pl-project", "bead/pl-blocker", "bead/pl-dependent-b", "ontology/pl-ontology", "project/pl-project"}
	if !reflect.DeepEqual(policy.resources, want) {
		t.Fatalf("actual protection reads=%v want %v", policy.resources, want)
	}
	policy.primaryRedact = true
	page, err := f.service.List(f.ctx, auditRequest(t, f, "event.list"))
	if err != nil || len(page.Events) != 2 {
		t.Fatalf("primary audit redaction leaked: %+v %v", page, err)
	}
}

type failingEventPolicy struct {
	core.AllowAll
	err error
}

func (p failingEventPolicy) Read(context.Context, model.PrincipalRef, model.DurableEvent) (core.Visibility, error) {
	return core.Visibility{}, p.err
}

// sanitizedUnavailable reports whether err is the generic retryable
// authz_unavailable that a marked host's event policy failures are reduced to: no
// hint, trace identifier or details, and none of the private strings in its text.
// The reduction builds a new error, so the injected failure's identity is gone by
// design and is never what a test should compare.
func sanitizedUnavailable(err error, private ...string) bool {
	var refused *model.Error
	if !errors.As(err, &refused) || refused.Data.Code != "authz_unavailable" || !refused.Data.Retryable ||
		refused.Data.Hint != "" || refused.Data.TraceID != "" || len(refused.Data.Details) != 0 {
		return false
	}
	for _, text := range private {
		if strings.Contains(err.Error(), text) {
			return false
		}
	}
	return true
}

func TestMarkedEventPolicyErrorsOmitPrivateResourceDiagnostics(t *testing.T) {
	for _, source := range []string{"point", "event", "notice"} {
		t.Run(source, func(t *testing.T) {
			f, _ := auditImages(t)
			const hidden = "private-endpoint"
			injected := &model.Error{Message: hidden, Data: model.ErrorData{
				Code: "authz_unavailable", Hint: hidden, TraceID: hidden, Details: map[string]any{"id": hidden},
			}}
			a := NodeAuthorization{Store: f.store, Policy: core.AllowAll{}, ReadPolicyGeneration: core.StaticReadPolicyGeneration,
				ReadNode: func(context.Context, model.PrincipalRef, driver.Reader, model.Ref) error { return nil },
			}
			switch source {
			case "point":
				a.ReadNode = func(context.Context, model.PrincipalRef, driver.Reader, model.Ref) error { return injected }
			case "event":
				a.Policy = failingEventPolicy{err: injected}
			case "notice":
				a.Policy = &auditAuthorization{store: f.store, fail: injected}
			}
			f.reader.Authorization = a
			page, err := f.service.List(f.ctx, auditRequest(t, f, "event.list"))
			var refused *model.Error
			if !errors.As(err, &refused) || refused.Data.Code != "authz_unavailable" || !refused.Data.Retryable ||
				refused.Data.Hint != "" || refused.Data.TraceID != "" || len(refused.Data.Details) != 0 || strings.Contains(err.Error(), hidden) ||
				len(page.Events) != 0 || page.Cursor != "" {
				t.Fatalf("private policy failure escaped: page=%+v error=%+v", page, err)
			}
		})
	}
}

func TestPersistedNoticeAuthorizationUnavailableRefusesPageAndCheckpoint(t *testing.T) {
	for _, failure := range []string{"missing capability", "policy unavailable"} {
		t.Run(failure, func(t *testing.T) {
			f, _ := auditImages(t)
			want := core.ErrResourceAuthorization
			f.reader.Authorization = authorizationFunc(core.AllowAll{}.Read)
			if failure == "policy unavailable" {
				want = errors.New("current policy unavailable")
				f.reader.Authorization = &auditAuthorization{store: f.store, fail: want}
			}
			page, err := f.service.List(f.ctx, auditRequest(t, f, "event.list"))
			if !errors.Is(err, want) || len(page.Events) != 0 || page.Cursor != "" {
				t.Fatalf("authorization failure became a partial page: %+v %v", page, err)
			}
			calls := 0
			b := core.Binding{ID: "audit-auth-unavailable", Class: core.Listener, Principal: request().Principal, Handler: handlerFunc(func(context.Context, core.Delivery) error { calls++; return nil })}
			cp := f.checkpoints(t)
			if _, err := cp.Save(f.ctx, b.ID, 0, core.State{Position: auditStart(f), Class: b.Class}); err != nil {
				t.Fatal(err)
			}
			if _, err := f.dispatcher(t).Step(f.ctx, b); !errors.Is(err, want) {
				t.Fatalf("unavailable authorization became delivery success: %v", err)
			}
			state, generation, err := cp.Load(f.ctx, b.ID)
			if err != nil || calls != 0 || generation != 1 || !reflect.DeepEqual(state.Position, auditStart(f)) {
				t.Fatalf("unavailable authorization advanced delivery: %+v %d calls=%d %v", state, generation, calls, err)
			}
		})
	}
}

func TestMarkedConditionNoticeRequiresCurrentPointAccessToProtectedPins(t *testing.T) {
	f, _ := auditImages(t)
	policy := &auditAuthorization{store: f.store}
	for _, method := range []string{"event.list", "event.subscribe"} {
		t.Run(method, func(t *testing.T) {
			page := f.service.List
			if method == "event.subscribe" {
				page = f.service.Poll
			}
			req := auditRequest(t, f, method)
			f.reader.Authorization = policy // Unmarked hosts use the event policy alone.
			legacy, err := page(f.ctx, req)
			if err != nil || !reflect.DeepEqual(eventOrdinals(legacy.Events), []string{"2:0", "2:1", "2:2", "2:3"}) {
				t.Fatalf("unmarked notices: %+v %v", legacy, err)
			}
			var pin string
			var refusal error
			var generation eventTestGeneration
			f.reader.Authorization = NodeAuthorization{
				Store: f.store, Policy: policy, ReadPolicyGeneration: generation.current,
				ReadNode: func(_ context.Context, _ model.PrincipalRef, _ driver.Reader, ref model.Ref) error {
					if ref.ID == pin {
						return refusal
					}
					return nil
				},
			}
			granted, err := page(f.ctx, req)
			if err != nil || !reflect.DeepEqual(granted, legacy) {
				t.Fatalf("full point grants changed the page: %+v %v", granted, err)
			}
			for _, pinID := range []string{"pl-ontology", "pl-project"} {
				pin = pinID
				for _, code := range []model.ErrorCode{"forbidden", "not_found"} {
					refusal = &model.Error{Data: model.ErrorData{Code: code}}
					generation++
					masked, err := page(f.ctx, req)
					ordinary := []model.Event{legacy.Events[0], legacy.Events[3]}
					if err != nil || masked.Cursor != legacy.Cursor || !reflect.DeepEqual(masked.Events, ordinary) {
						t.Fatalf("%s %s left notice details or changed ordinary events: %+v %v", pin, code, masked, err)
					}
				}
				// The point policy's own diagnostics can name the protected pin. The
				// marked event path reduces them to a generic retryable refusal.
				refusal = &model.Error{Message: pin, Data: model.ErrorData{Code: "authz_unavailable", Hint: pin, TraceID: pin, Details: map[string]any{"id": pin}}}
				generation++
				failed, err := page(f.ctx, req)
				if !sanitizedUnavailable(err, pin) || len(failed.Events) != 0 || failed.Cursor != "" {
					t.Fatalf("unavailable %s authority published a partial page or leaked its diagnostics: %+v %v", pin, failed, err)
				}
			}
		})
	}
}

func TestMarkedConditionNoticeRechecksAllPinsOnOneReader(t *testing.T) {
	f, set := auditImages(t)
	notice, err := f.reader.Materializer.Materialize(f.ctx, set, 1)
	if err != nil {
		t.Fatal(err)
	}
	by := request().Principal
	for _, project := range []bool{true, false} {
		details := *notice.Details
		if !project {
			details.Ontology.Project = nil
		}
		notice.Details = &details
		ids := []string{details.Dependent.Ref.ID, details.BlockerAfter.Ref.ID, details.Ontology.Ref.ID}
		if project {
			ids = append(ids, details.Ontology.Project.ID)
		}
		// A queued notice may have passed every preliminary current-resource
		// check. Revoke one grant before the joint delivery decision.
		for _, revoked := range append([]string{""}, ids...) {
			var checked []string
			var pinned driver.Reader
			var deny string
			point := NodeAuthorization{Store: f.store, Policy: core.AllowAll{}, ReadNode: func(_ context.Context, caller model.PrincipalRef, current driver.Reader, ref model.Ref) error {
				if pinned != nil && current != pinned || current.Snapshot().At == nil || caller.ID != by.ID {
					t.Fatalf("point checks used different principals or snapshots: %s %+v", caller.ID, current.Snapshot())
				}
				pinned = current
				checked = append(checked, ref.ID)
				if ref.ID == deny {
					return &model.Error{Data: model.ErrorData{Code: "forbidden"}}
				}
				return nil
			}}
			desc := set.Events[1]
			desc.Details = &details
			resources, err := desc.RequiredResources()
			if err != nil {
				t.Fatal(err)
			}
			for _, resource := range resources {
				pinned, checked = nil, nil
				visible, err := point.ReadResource(f.ctx, by, resource)
				if err != nil || !visible.Readable || !reflect.DeepEqual(checked, []string{resource.Ref.ID}) {
					t.Fatalf("resource %s omitted its point decision: %+v %v %v", resource.Kind, visible, checked, err)
				}
			}
			pinned, checked, deny = nil, nil, revoked
			result, err := point.Read(f.ctx, by, notice)
			if err != nil || result.Readable != (revoked == "") || result.PreviouslyVisible {
				t.Fatalf("joint notice with revoked %q: %+v %v", revoked, result, err)
			}
			if revoked == "" && !reflect.DeepEqual(checked, ids) {
				t.Fatalf("joint decision checked %v, want %v", checked, ids)
			}
		}
	}
}

func TestMissingPersistedNoticePinsSuppressWithoutSkippingOrdinaryEvents(t *testing.T) {
	plan := auditPlan("2")
	plan[1].Details.Ontology.Ref = auditRef("pl-unavailable")
	f, _ := auditImagesWithPlan(t, plan)
	page, err := f.service.List(f.ctx, auditRequest(t, f, "event.list"))
	if err != nil || !reflect.DeepEqual(eventOrdinals(page.Events), []string{"2:0", "2:2", "2:3"}) {
		t.Fatalf("absent retained source suppressed the wrong events: %+v %v", page, err)
	}
	raw, err := json.Marshal(page)
	if err != nil || strings.Contains(string(raw), "pl-unavailable") || strings.Contains(string(raw), "pl-dependent-a") {
		t.Fatalf("suppressed source or dependent disclosed: %s %v", raw, err)
	}
}

func TestPersistedNoticePolicyHidesDeletedCurrentSource(t *testing.T) {
	f, _ := auditImages(t)
	f.commit(t, time.Time{}, change{id: "pl-project", kind: "project", op: model.OpDelete})
	store := &readerTracker{ReadStore: f.store}
	f.reader.Authorization = &auditAuthorization{store: store}
	page, err := f.reader.Read(f.ctx, core.ReadRequest{After: auditStart(f), Principal: request().Principal, Limit: 1000, Changesets: 1})
	if err != nil || !reflect.DeepEqual(eventOrdinals(page.Events()), []string{"2:0", "2:3"}) || page.Position.Index.String() != "3" {
		t.Fatalf("deleted current protection source leaked pinned notice: %+v %v", page, err)
	}
	if store.opened != store.closed {
		t.Fatalf("policy readers opened=%d closed=%d", store.opened, store.closed)
	}
}

func TestReadableOwnerMasksHiddenRelationProvenanceInListAndWatch(t *testing.T) {
	// These are the Writer's committed spellings. The basic history materializer
	// instead stores the pointer, without its initial slash, in SetBy.
	paths := []struct {
		changed, setBy string
		readable       bool
	}{
		{"/links", "links", true},
		{"/links/has/concealed~1~0id", "link:3:has13:concealed/~id", false},
		{"/links/has/shown~1a/properties/public", "link:3:has7:shown/a10:properties6:public", true},
		{"/links/has/concealed~1~0id/properties/rank", "link:3:has13:concealed/~id10:properties4:rank", false},
		{"/links/has/removed", "link:3:has7:removed", true},
		{"/links/has/shown~1a/properties/private", "link:3:has7:shown/a10:properties7:private", false},
		{"/links/has/shown~1a", "link:3:has7:shown/a", true},
		{"/links/has/shown~1a/properties/partial", "link:3:has7:shown/a10:properties7:partial", false},
		{"/links/has/arrival", "link:3:has7:arrival", true},
		{"/fields/title", "fields.title", true},
	}
	body := func(title, sideTarget string) map[string]any {
		link := func(id string, props map[string]any) any {
			return map[string]any{"kind": "has", "to": map[string]any{"id": id}, "properties": props}
		}
		return map[string]any{"fields": map[string]any{"title": title}, "links": []any{
			link("concealed/~id", map[string]any{"rank": title}),
			link("shown/a", map[string]any{"public": title, "private": title, "partial": title}),
			link(sideTarget, map[string]any{"rank": nil}),
		}}
	}
	for _, history := range []string{"descriptor", "legacy"} {
		t.Run(history, func(t *testing.T) {
			f := newFixture(t)
			f.commit(t, time.Time{}, change{id: "owner", kind: "bead", op: model.OpCreate, fields: body("old", "removed")})
			update := change{id: "owner", kind: "bead", op: model.OpLink, fields: body("new", "arrival")}
			allOwners, visibleOwners := map[string]string{}, map[string]string{}
			var visibleChanges []string
			for _, path := range paths {
				update.paths = append(update.paths, path.changed)
				key, owner := path.setBy, "author"
				if history == "legacy" {
					key, owner = strings.TrimPrefix(path.changed, "/"), "request"
				}
				allOwners[key] = owner
				if path.readable {
					visibleChanges = append(visibleChanges, path.changed)
					visibleOwners[key] = owner
				}
			}
			var set model.Changeset
			if history == "descriptor" {
				p := model.EventProvenance{Method: "bead.link", SetBy: allOwners, Cause: model.EventCause{Root: "links", Chain: []string{}}, Chain: []string{}}
				set = commitAudit(t, f, []model.EventDescriptor{{Type: model.EventBeadLinked, Resource: model.AuditResource{Kind: "bead", Ref: auditRef("owner")}, Provenance: p}}, update)
			} else {
				set = f.commit(t, time.Time{}, update)
			}
			original, err := f.reader.Materializer.Materialize(f.ctx, set, 0)
			if err != nil {
				t.Fatal(err)
			}
			for _, method := range []struct {
				name string
				read func(context.Context, Request) (Page, error)
			}{{"event.list", f.service.List}, {"event.subscribe", f.service.Poll}} {
				t.Run(method.name, func(t *testing.T) {
					req := request()
					req.Filter = core.Filter{Types: []string{string(model.EventBeadLinked)}}
					read := func() Page {
						t.Helper()
						page, err := method.read(f.ctx, req)
						if err != nil || len(page.Events) != 1 || page.Events[0].Durable == nil {
							t.Fatalf("owner event: %+v, %v", page, err)
						}
						return page
					}
					marshal := func(event model.Event) string {
						t.Helper()
						buf, err := json.Marshal(event)
						if err != nil {
							t.Fatal(err)
						}
						return string(buf)
					}
					f.reader.Authorization = core.AllowAll{}
					full := read()
					expected := original
					expected.EventPosition = model.EventPosition{Incarnation: f.incarnation, Revision: set.Revision, Index: model.Natural64(0), Cursor: full.Cursor}
					originalWire := marshal(model.Event{Category: model.EventDurable, Durable: &expected})
					if got := marshal(full.Events[0]); got != originalWire {
						t.Fatalf("public event differs from committed wire: %s", got)
					}
					for _, redacted := range []bool{false, true} {
						f.reader.Authorization = authorizationFunc(func(_ context.Context, _ model.PrincipalRef, e model.DurableEvent) (core.Visibility, error) {
							for _, image := range []map[string]any{e.Before, e.After} {
								if image == nil {
									continue
								}
								links := image["links"].([]any)
								kept := links[:0]
								for _, v := range links {
									link := v.(map[string]any)
									if link["to"].(map[string]any)["id"] == "concealed/~id" {
										continue
									}
									props := link["properties"].(map[string]any)
									delete(props, "private")
									if props["partial"] == "new" {
										delete(props, "partial")
									}
									kept = append(kept, v)
								}
								image["links"] = kept
							}
							return core.Visibility{Readable: true, Before: e.Before, After: e.After, Redacted: redacted}, nil
						})
						masked := read()
						event := masked.Events[0].Durable
						if event.Resource != "bead/owner" || event.Cursor != full.Cursor || masked.Cursor != full.Cursor ||
							!reflect.DeepEqual(event.Changed, visibleChanges) || !reflect.DeepEqual(event.SetBy, visibleOwners) {
							t.Fatalf("redacted=%t event=%+v", redacted, event)
						}
						wire := marshal(masked.Events[0])
						for _, hidden := range []string{"concealed", "private"} {
							if strings.Contains(wire, hidden) {
								t.Fatalf("redacted=%t disclosed %q in %s", redacted, hidden, wire)
							}
						}
					}
					f.reader.Authorization = core.AllowAll{}
					if got := marshal(read().Events[0]); got != originalWire {
						t.Fatalf("masked read changed subsequent public event: %s", got)
					}
				})
			}
		})
	}
}

func TestPointPolicyMasksBothEventImagesAndRetainsIndependentDenials(t *testing.T) {
	f := newFixture(t)
	body := func(value string) map[string]any {
		return map[string]any{
			"parent":         map[string]any{"id": "concealed"},
			"parentMetadata": map[string]any{"nativeExtensions": map[string]any{"beads.thread_id": "99"}},
			"links": []any{
				map[string]any{"kind": "blocks", "to": map[string]any{"id": "concealed"}, "properties": map[string]any{"secret": value}},
				map[string]any{"kind": "blocks", "to": map[string]any{"id": "shown"}, "properties": map[string]any{"public": value}},
				map[string]any{"kind": "relates-to", "to": map[string]any{"id": "opaque-external"}, "targetKind": "external"},
			},
		}
	}
	f.commit(t, time.Time{}, change{id: "owner", kind: "bead", op: model.OpCreate, fields: body("before")})
	const hidden = "/links/blocks/concealed/properties/secret"
	const public = "/links/blocks/shown/properties/public"
	f.commit(t, time.Time{}, change{id: "owner", kind: "bead", op: model.OpLink, fields: body("after"), paths: []string{hidden, public, "/parentMetadata"}})
	deny := "concealed"
	unavailable := errors.New("point policy unavailable")
	var generation eventTestGeneration
	point := NodeAuthorization{
		Store: f.store, Policy: core.AllowAll{}, ReadPolicyGeneration: generation.current,
		ReadNode: func(_ context.Context, by model.PrincipalRef, current driver.Reader, ref model.Ref) error {
			if by.ID != "reader" || current.Snapshot().At == nil || current.Snapshot().At.String() != "2" || ref.ID == "opaque-external" {
				t.Fatalf("unexpected current point check: %s %+v %+v", by.ID, current.Snapshot(), ref)
			}
			if deny == "unavailable" {
				return unavailable
			}
			if ref.ID == deny {
				return &model.Error{Data: model.ErrorData{Code: "forbidden"}}
			}
			return nil
		},
	}
	f.reader.Authorization = point
	req := request()
	req.Filter = core.Filter{Types: []string{string(model.EventBeadLinked)}}
	page, err := f.service.List(f.ctx, req)
	if err != nil || len(page.Events) != 1 || page.Events[0].Durable == nil {
		t.Fatalf("list: %+v %v", page, err)
	}
	e := page.Events[0].Durable
	for _, side := range []map[string]any{e.Before, e.After} {
		parent := side["parent"].(map[string]any)
		if len(side["links"].([]any)) != 2 || len(parent) != 1 || parent["exists"] != true {
			t.Fatalf("wrong node projection: %+v", side)
		}
	}
	raw, err := json.Marshal(e)
	if err != nil || strings.Contains(string(raw), "concealed") || strings.Contains(string(raw), "secret") ||
		strings.Contains(string(raw), "parentMetadata") || strings.Contains(string(raw), "thread_id") ||
		!reflect.DeepEqual(e.Changed, []string{public}) || !reflect.DeepEqual(e.SetBy, map[string]string{strings.TrimPrefix(public, "/"): "request"}) {
		t.Fatalf("projection lost visible provenance or disclosed a hidden endpoint: %s %v", raw, err)
	}
	deny = "owner"
	generation++
	if page, err := f.service.List(f.ctx, req); err != nil || len(page.Events) != 0 {
		t.Fatalf("denied owner returned: %+v %v", page, err)
	}
	deny = "unavailable"
	generation++
	if page, err := f.service.List(f.ctx, req); !sanitizedUnavailable(err, unavailable.Error()) || page.Cursor != "" || len(page.Events) != 0 {
		t.Fatalf("unavailable point policy published a page or leaked its diagnostics: %+v %v", page, err)
	}
	// Even an unavailable point policy must never override an independent denial.
	point.Policy = denyOrdinaryEvent{}
	generation++
	f.reader.Authorization = point
	if page, err := f.service.List(f.ctx, req); err != nil || len(page.Events) != 0 {
		t.Fatalf("independent denial did not suppress the event: %+v %v", page, err)
	}
	deny = "owner"
	point.Policy = denyOrdinaryEvent{previouslyVisible: true}
	generation++
	f.reader.Authorization = point
	req.Filter = core.Filter{}
	if page, err := f.service.List(f.ctx, req); err != nil || len(page.Events) != 0 {
		t.Fatalf("independent visibility marker named a point-denied owner: %+v %v", page, err)
	}
}

type denyOrdinaryEvent struct {
	core.AllowAll
	previouslyVisible bool
}

func (p denyOrdinaryEvent) Read(context.Context, model.PrincipalRef, model.DurableEvent) (core.Visibility, error) {
	return core.Visibility{PreviouslyVisible: p.previouslyVisible}, nil
}

func TestSourceAnchoredEdgeEventRequiresBothCurrentEndpoints(t *testing.T) {
	f := newFixture(t)
	edge := model.DurableEvent{
		Type: "edge.created", Resource: "bead/member",
		Changed: []string{"/links/assigned/team/properties/secret"}, SetBy: map[string]string{"link:8:assigned4:team": "private-plugin"},
		After: map[string]any{"source": map[string]any{"type": "issue", "id": "member"}, "target": map[string]any{"type": "team", "id": "team"},
			"relation": "assigned", "properties": map[string]any{"secret": "private"}, "sourceName": "private-source", "provider": "private-provider"},
	}
	for _, denied := range []string{"member", "team", ""} {
		var seen []string
		point := NodeAuthorization{Store: f.store, Policy: core.AllowAll{}, ReadNode: func(_ context.Context, _ model.PrincipalRef, _ driver.Reader, ref model.Ref) error {
			seen = append(seen, ref.ID)
			if ref.ID == denied {
				return &model.Error{Data: model.ErrorData{Code: "not_found"}}
			}
			return nil
		}}
		visible, err := point.Read(f.ctx, request().Principal, edge)
		if err != nil {
			t.Fatal(err)
		}
		if denied != "" {
			if visible.Readable || visible.PreviouslyVisible || visible.Before != nil || visible.After != nil {
				t.Fatalf("edge with denied %s disclosed metadata: %+v", denied, visible)
			}
		} else if !visible.Readable || !reflect.DeepEqual(visible.After, edge.After) || !reflect.DeepEqual(seen, []string{"member", "team"}) {
			t.Fatalf("complete edge: %+v, checks %v", visible, seen)
		}
	}
}

func TestMarkedRestrictedEventReaderSuppressesUnprojectableRecords(t *testing.T) {
	f := newFixture(t)
	restricted := false
	point := NodeAuthorization{Store: f.store, Policy: core.AllowAll{}, Restricted: func() bool { return restricted }}
	for _, resource := range []string{"memory/m", "ontology/source", "scope-mapping/move"} {
		event := model.DurableEvent{Resource: resource, After: map[string]any{"retained": "content"}}
		restricted = false
		allowed, err := point.Read(f.ctx, request().Principal, event)
		if err != nil || !allowed.Readable || !reflect.DeepEqual(allowed.After, event.After) {
			t.Fatalf("whole-ledger event: %+v %v", allowed, err)
		}
		scoped, err := point.Read(f.ctx, model.PrincipalRef{Kind: "agent", ID: "limited"}, event)
		if err != nil || scoped.Readable || scoped.PreviouslyVisible || scoped.After != nil {
			t.Fatalf("scoped caller received protected event: %+v %v", scoped, err)
		}
		restricted = true
		denied, err := point.Read(f.ctx, request().Principal, event)
		if err != nil || denied.Readable || denied.PreviouslyVisible || denied.After != nil || denied.Before != nil {
			t.Fatalf("restricted record event: %+v %v", denied, err)
		}
	}
	point.Policy = denyOrdinaryEvent{previouslyVisible: true}
	edge := model.DurableEvent{Type: model.EventEdgeCreated, Resource: "edge/membership"}
	marker, err := point.Read(f.ctx, request().Principal, edge)
	if err != nil || marker.Readable || marker.PreviouslyVisible {
		t.Fatalf("denied edge returned a visibility marker: %+v %v", marker, err)
	}
}
