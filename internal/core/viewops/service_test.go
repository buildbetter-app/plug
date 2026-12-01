package viewops

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"testing"

	coreevents "github.com/buildbetter-app/plugs/internal/core/events"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/pipeline"
	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/internal/storage/conformance"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/buildbetter-app/plugs/internal/storage/memory"
)

type testLease struct{ lost chan struct{} }

func (l *testLease) Epoch() uint64                 { return 1 }
func (l *testLease) Renew(context.Context) error   { return nil }
func (l *testLease) Lost() <-chan struct{}         { return l.lost }
func (l *testLease) Release(context.Context) error { return nil }

type syntheticStore struct {
	rows       []driver.Record
	meta       driver.Meta
	lastReader *syntheticReader
}

type savedViewMap map[string]Definition

func (m savedViewMap) GetView(_ context.Context, _ model.PrincipalRef, id string) (Definition, error) {
	definition, ok := m[id]
	if !ok {
		return Definition{}, &model.Error{Data: model.ErrorData{Code: "not_found", Hint: "saved view is absent"}}
	}
	return definition, nil
}

type readinessFunc func(context.Context, driver.Reader, []model.Ref) (map[string]ReadinessState, error)

func (fn readinessFunc) Pending(ctx context.Context, reader driver.Reader, refs []model.Ref) (map[string]ReadinessState, error) {
	return fn(ctx, reader, refs)
}

type projectionStatusFunc func(context.Context, string) (coreevents.ProjectionStatus, error)

func (fn projectionStatusFunc) Status(ctx context.Context, binding string) (coreevents.ProjectionStatus, error) {
	return fn(ctx, binding)
}

func (s *syntheticStore) Meta(context.Context) (driver.Meta, error) { return s.meta, nil }
func (s *syntheticStore) Read(_ context.Context, view driver.View) (driver.Reader, error) {
	if view.Incarnation != s.meta.Incarnation {
		return nil, driver.ErrIncarnationChanged{From: view.Incarnation, To: s.meta.Incarnation}
	}
	r := &syntheticReader{rows: s.rows, snapshot: driver.View{At: ptr(model.Natural64(1)), Incarnation: s.meta.Incarnation}}
	s.lastReader = r
	return r, nil
}

func ptr(v model.Natural) *model.Natural { return &v }

type syntheticReader struct {
	rows     []driver.Record
	snapshot driver.View
}

func (r *syntheticReader) Snapshot() driver.View { return r.snapshot }
func (r *syntheticReader) Get(ctx context.Context, refs []driver.Ref) ([]driver.Record, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	wanted := make(map[string]struct{}, len(refs))
	for _, ref := range refs {
		if ref.IsID() && ref.Branch.IsZero() {
			wanted[ref.ID] = struct{}{}
		}
	}
	rows := make([]driver.Record, 0, len(wanted))
	for _, row := range r.rows {
		if _, ok := wanted[row.Ref.ID]; ok {
			rows = append(rows, row)
		}
	}
	return rows, nil
}
func (r *syntheticReader) Blob(context.Context, driver.Hash) ([]byte, error) {
	return nil, errors.New("synthetic Blob is not used")
}
func (r *syntheticReader) Observe(ctx context.Context, keys []driver.LockKey) ([]driver.LockState, error) {
	states := make([]driver.LockState, len(keys))
	for i, key := range keys {
		if key.Kind != driver.LockRecord || key.Ref == nil {
			return nil, errors.New("unsupported synthetic lock")
		}
		rows, err := r.Get(ctx, []model.Ref{*key.Ref})
		if err != nil {
			return nil, err
		}
		states[i].Key = key
		if len(rows) != 0 {
			states[i].Present, states[i].Revision, states[i].Record = true, rows[0].Revision, &rows[0]
		}
	}
	return states, nil
}
func (r *syntheticReader) DerivedRows(context.Context, driver.DerivedTable, string) ([]driver.DerivedRow, error) {
	return nil, errors.New("synthetic DerivedRows is not used")
}
func (r *syntheticReader) Query(_ context.Context, q driver.Query) (driver.Page[driver.Record], error) {
	start := uint64(0)
	if q.Cursor != nil {
		var err error
		start, err = q.Cursor.Index.Uint64()
		if err != nil {
			return driver.Page[driver.Record]{}, err
		}
	}
	if start > uint64(len(r.rows)) {
		return driver.Page[driver.Record]{}, errors.New("synthetic cursor out of range")
	}
	limit := q.Limit
	if limit == 0 {
		limit = 1000
	}
	end := start + uint64(limit)
	if end > uint64(len(r.rows)) {
		end = uint64(len(r.rows))
	}
	page := driver.Page[driver.Record]{Items: append([]driver.Record(nil), r.rows[start:end]...), AsOf: *r.snapshot.At}
	if end < uint64(len(r.rows)) {
		page.NextCursor = &driver.Cursor{Incarnation: r.snapshot.Incarnation, Revision: *r.snapshot.At, Index: model.Natural64(end), Method: "query"}
	}
	return page, nil
}
func (r *syntheticReader) Versions(context.Context, driver.Ref, driver.PageReq) (driver.Page[driver.Version], error) {
	return driver.Page[driver.Version]{}, errors.New("synthetic Versions is not used")
}
func (r *syntheticReader) Changesets(context.Context, *driver.Cursor, int) ([]model.Changeset, error) {
	return nil, errors.New("synthetic Changesets is not used")
}
func (r *syntheticReader) ChangesetByKey(context.Context, string, string, string, string) (*model.Changeset, error) {
	return nil, errors.New("synthetic ChangesetByKey is not used")
}
func (r *syntheticReader) IdempotencyByKey(context.Context, string, string, string, string) (*driver.IdempotencyRecord, error) {
	return nil, errors.New("synthetic IdempotencyByKey is not used")
}
func (r *syntheticReader) Close() error { return nil }

func TestRunRefusesAfterAuthorizationCandidateCap(t *testing.T) {
	rows := make([]driver.Record, 0, OrdinaryCandidateCap+1)
	bodyFor := func(id string) []byte {
		body, _ := json.Marshal(pipeline.Document{ID: id, Type: "issue", Fields: map[string]any{"status": "open"}})
		return body
	}
	for i := 0; i <= OrdinaryCandidateCap; i++ {
		id := fmt.Sprintf("issue-%05d", i)
		rows = append(rows, driver.Record{Ref: model.RefByID(id, model.Natural64(0)), Kind: "bead", Revision: model.Natural64(1), Body: bodyFor(id)})
	}
	store := &syntheticStore{rows: rows, meta: driver.Meta{StoreID: "store", Incarnation: "inc", Head: model.Natural64(1)}}
	svc, err := New(store, &testLease{lost: make(chan struct{})}, Config{})
	if err != nil {
		t.Fatal(err)
	}
	_, err = svc.Run(context.Background(), model.PrincipalRef{Kind: "anonymous", ID: "anonymous"}, RunRequest{Definition: &Definition{Filter: &Filter{}}})
	var typed *model.Error
	if !errors.As(err, &typed) || typed.Data.Code != "scope_too_large" {
		t.Fatalf("got %T %v, want scope_too_large", err, err)
	}
}

func TestRunCountsUnreadableBlockersWithoutLeakingRows(t *testing.T) {
	blocker := model.RefByID("blocker", model.Natural64(0))
	dependent := model.RefByID("dependent", model.Natural64(0))
	body := func(doc pipeline.Document) []byte {
		raw, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	store := &syntheticStore{
		rows: []driver.Record{
			{Ref: blocker, Kind: "bead", Revision: model.Natural64(1), Body: body(pipeline.Document{ID: blocker.ID, Type: "issue", Project: "p", Fields: map[string]any{"status": "open"}})},
			{Ref: dependent, Kind: "bead", Revision: model.Natural64(1), Body: body(pipeline.Document{ID: dependent.ID, Type: "issue", Project: "p", Fields: map[string]any{"status": "open"}, Links: []pipeline.Link{{To: blocker, Kind: "blocks"}}})},
		},
		meta: driver.Meta{StoreID: "store", Incarnation: "inc", Head: model.Natural64(1)},
	}
	svc, err := New(store, &testLease{lost: make(chan struct{})}, Config{
		AuthorizeRead: func(_ context.Context, _ model.PrincipalRef, resource model.ResourceRef, _ string) error {
			if resource.Ref.ID == blocker.ID {
				return &model.Error{Data: model.ErrorData{Code: "forbidden", Hint: "hidden blocker"}}
			}
			return nil
		},
		OntologyRevision: model.Natural64(1),
	})
	if err != nil {
		t.Fatal(err)
	}
	result, err := svc.Run(context.Background(), model.PrincipalRef{Kind: "anonymous", ID: "anonymous"}, RunRequest{
		Definition: &Definition{Filter: &Filter{Types: []string{"issue"}}, Fields: []string{"id"}},
		Project:    "p",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Items) != 1 || result.Items[0].ID != dependent.ID || result.Items[0].HiddenBlockers != 1 {
		t.Fatalf("unexpected authorized dependent result: %+v", result)
	}
}

func explainDocument(t *testing.T, id, project string, links ...pipeline.Link) []byte {
	t.Helper()
	body, err := json.Marshal(pipeline.Document{ID: id, Type: "issue", Project: project, Fields: map[string]any{"status": "open"}, Links: links})
	if err != nil {
		t.Fatal(err)
	}
	return body
}

func explainService(t *testing.T, store *syntheticStore, source DirectBlockerSource, authorize AuthorizeRead) *Service {
	t.Helper()
	svc, err := New(store, &testLease{lost: make(chan struct{})}, Config{
		Views:            savedViewMap{"issues": {Filter: &Filter{Types: []string{"issue"}}}},
		AuthorizeRead:    authorize,
		DirectBlockers:   source,
		OntologyRevision: model.Natural64(1),
	})
	if err != nil {
		t.Fatal(err)
	}
	return svc
}

func TestExplainDirectBlockersOptionalProjectionAndPinnedReader(t *testing.T) {
	dependent := model.RefByID("dependent", model.Natural64(0))
	store := &syntheticStore{
		rows: []driver.Record{{Ref: dependent, Kind: "bead", Revision: model.Natural64(1), Body: explainDocument(t, dependent.ID, "dependent-project")}},
		meta: driver.Meta{StoreID: "store", Incarnation: "inc", Head: model.Natural64(1)},
	}
	var gotReader driver.Reader
	var gotDependent model.Ref
	var gotLimit int
	svc := explainService(t, store, func(_ context.Context, reader driver.Reader, ref model.Ref, limit int, _ DirectBlockerVisibility) (DirectBlockerVerdict, error) {
		gotReader, gotDependent, gotLimit = reader, ref, limit
		return DirectBlockerVerdict{Edges: []DirectBlockerEdge{}}, nil
	}, nil)
	result, err := svc.Explain(context.Background(), model.PrincipalRef{Kind: "user", ID: "reader"}, ExplainRequest{ViewID: "issues", ItemID: dependent.ID})
	if err != nil {
		t.Fatal(err)
	}
	if result.DirectBlockers == nil || result.DirectBlockers.Edges == nil || result.DirectBlockers.HiddenCount != 0 {
		t.Fatalf("configured empty direct blocker result=%+v", result.DirectBlockers)
	}
	if gotReader != store.lastReader || gotDependent != dependent || gotLimit != DirectBlockerExplainLimit {
		t.Fatalf("source did not receive the pinned reader/dependent/limit: reader=%p want=%p dependent=%+v limit=%d", gotReader, store.lastReader, gotDependent, gotLimit)
	}
	raw, err := json.Marshal(result.DirectBlockers)
	if err != nil || string(raw) != `{"edges":[],"hiddenCount":0}` {
		t.Fatalf("explicit empty wire result=%s err=%v", raw, err)
	}

	withoutSource := explainService(t, store, nil, nil)
	result, err = withoutSource.Explain(context.Background(), model.PrincipalRef{Kind: "user", ID: "reader"}, ExplainRequest{ViewID: "issues", ItemID: dependent.ID})
	if err != nil {
		t.Fatal(err)
	}
	if result.DirectBlockers != nil {
		t.Fatalf("unconfigured source must be omitted: %+v", result.DirectBlockers)
	}
}

func TestExplainDirectBlockersUsesCurrentTargetProjectAndRedactsDeniedEdges(t *testing.T) {
	dependent := model.RefByID("dependent", model.Natural64(0))
	visible := model.RefByID("visible", model.Natural64(0))
	hidden := model.RefByID("hidden", model.Natural64(0))
	missing := model.RefByID("missing", model.Natural64(0))
	unresolved := model.RefByKey("unresolved")
	store := &syntheticStore{
		rows: []driver.Record{
			{Ref: dependent, Kind: "bead", Revision: model.Natural64(1), Body: explainDocument(t, dependent.ID, "dependent-project")},
			{Ref: visible, Kind: "bead", Revision: model.Natural64(1), Body: explainDocument(t, visible.ID, "target-project")},
			{Ref: hidden, Kind: "bead", Revision: model.Natural64(1), Body: explainDocument(t, hidden.ID, "target-project")},
		},
		meta: driver.Meta{StoreID: "store", Incarnation: "inc", Head: model.Natural64(1)},
	}
	var checkedProjects []string
	svc := explainService(t, store, func(_ context.Context, _ driver.Reader, _ model.Ref, _ int, _ DirectBlockerVisibility) (DirectBlockerVerdict, error) {
		return DirectBlockerVerdict{Edges: []DirectBlockerEdge{
			{Blocker: visible, Kind: "blocks", State: DirectBlockerSatisfied},
			{Blocker: hidden, Kind: "blocks", State: DirectBlockerUnsatisfied},
			{Blocker: missing, Kind: "blocks", State: DirectBlockerUnknown, Reason: "missing"},
			{Blocker: unresolved, Kind: "blocks", State: DirectBlockerUnknown, Reason: "unresolved"},
		}}, nil
	}, nil)
	// The source above is intentionally independent of authorization and does
	// not consult the dependent's project. The consumer must authorize each
	// readable target with its stored project.
	svc.cfg.AuthorizeRead = func(_ context.Context, _ model.PrincipalRef, resource model.ResourceRef, project string) error {
		if resource.Ref.ID == visible.ID || resource.Ref.ID == hidden.ID {
			checkedProjects = append(checkedProjects, project)
			if project != "target-project" {
				return fmt.Errorf("target authorization used %q", project)
			}
		}
		if resource.Ref.ID == hidden.ID {
			return &model.Error{Data: model.ErrorData{Code: "forbidden", Hint: "hidden blocker"}}
		}
		return nil
	}
	result, err := svc.Explain(context.Background(), model.PrincipalRef{Kind: "user", ID: "reader"}, ExplainRequest{ViewID: "issues", ItemID: dependent.ID})
	if err != nil {
		t.Fatal(err)
	}
	if len(checkedProjects) != 2 || checkedProjects[0] != "target-project" || checkedProjects[1] != "target-project" {
		t.Fatalf("target authorization projects=%v", checkedProjects)
	}
	if result.DirectBlockers == nil || result.DirectBlockers.HiddenCount != 1 || result.HiddenBlockers != 1 {
		t.Fatalf("redaction counts=%+v hidden=%d", result.DirectBlockers, result.HiddenBlockers)
	}
	if len(result.DirectBlockers.Edges) != 3 || result.DirectBlockers.Edges[0].Blocker.ID != visible.ID || result.DirectBlockers.Edges[1].Blocker.ID != missing.ID || result.DirectBlockers.Edges[2].Blocker.IsID() {
		t.Fatalf("projected edges=%+v", result.DirectBlockers.Edges)
	}
	if result.DirectBlockers.Edges[1].State != DirectBlockerUnknown || result.DirectBlockers.Edges[2].State != DirectBlockerUnknown {
		t.Fatalf("unknown edges were not preserved=%+v", result.DirectBlockers.Edges)
	}
}

func TestExplainDirectBlockersRefusesOverflowAndMapsCancellationWithoutPartial(t *testing.T) {
	dependent := model.RefByID("dependent", model.Natural64(0))
	store := &syntheticStore{
		rows: []driver.Record{{Ref: dependent, Kind: "bead", Revision: model.Natural64(1), Body: explainDocument(t, dependent.ID, "project")}},
		meta: driver.Meta{StoreID: "store", Incarnation: "inc", Head: model.Natural64(1)},
	}
	mode := "overflow"
	svc := explainService(t, store, func(context.Context, driver.Reader, model.Ref, int, DirectBlockerVisibility) (DirectBlockerVerdict, error) {
		if mode == "cancel" {
			return DirectBlockerVerdict{}, context.Canceled
		}
		edges := make([]DirectBlockerEdge, DirectBlockerExplainLimit+1)
		for i := range edges {
			edges[i] = DirectBlockerEdge{Blocker: model.RefByID(fmt.Sprintf("b-%d", i), model.Natural64(0)), Kind: "blocks", State: DirectBlockerUnknown}
		}
		return DirectBlockerVerdict{Edges: edges}, nil
	}, nil)
	result, err := svc.Explain(context.Background(), model.PrincipalRef{Kind: "user", ID: "reader"}, ExplainRequest{ViewID: "issues", ItemID: dependent.ID})
	if err == nil || result.ViewID != "" || result.DirectBlockers != nil || result.Reasons != nil {
		t.Fatalf("overflow result=%+v err=%v", result, err)
	}
	var typed *model.Error
	if !errors.As(err, &typed) || typed.Data.Code != "closure_too_large" {
		t.Fatalf("overflow err=%T %v", err, err)
	}
	mode = "cancel"
	result, err = svc.Explain(context.Background(), model.PrincipalRef{Kind: "user", ID: "reader"}, ExplainRequest{ViewID: "issues", ItemID: dependent.ID})
	if err == nil || result.ViewID != "" || result.DirectBlockers != nil || result.Reasons != nil || !errors.As(err, &typed) || typed.Data.Code != "busy" {
		t.Fatalf("cancellation result=%+v err=%T %v", result, err, err)
	}
}

func TestParseQueryRefusesSymbolicAndAlias(t *testing.T) {
	_, err := parseQuery("id=a&&type=issue")
	var typed *model.Error
	if !errors.As(err, &typed) || typed.Data.Code != "invalid_params" {
		t.Fatalf("got %T %v, want invalid_params", err, err)
	}
}

func TestWatchBindingCompilesExactResourceCheckpoint(t *testing.T) {
	store := &syntheticStore{meta: driver.Meta{StoreID: "store", Incarnation: "inc"}}
	svc, err := New(store, &testLease{lost: make(chan struct{})}, Config{
		Views:            savedViewMap{"one": {Filter: &Filter{Resources: []string{"bead-one"}}}},
		OntologyRevision: model.Natural64(7),
		PolicyVersion:    "policy-3",
	})
	if err != nil {
		t.Fatal(err)
	}
	binding, err := svc.WatchBinding(context.Background(), model.PrincipalRef{Kind: "user", ID: "reader"}, "one")
	if err != nil {
		t.Fatal(err)
	}
	if binding.Ontology.String() != "7" || binding.PolicyVersion != "policy-3" || binding.Incarnation != "inc" {
		t.Fatalf("checkpoint generations=%+v", binding)
	}
	if len(binding.Filter.Resources) != 1 || binding.Filter.Resources[0] != "bead/bead-one" {
		t.Fatalf("compiled event filter=%+v", binding.Filter)
	}
}

func TestWatchBindingCompilesBeadTypeMembershipSeparatelyFromEventTypes(t *testing.T) {
	store := &syntheticStore{meta: driver.Meta{StoreID: "store", Incarnation: "inc"}}
	svc, err := New(store, &testLease{lost: make(chan struct{})}, Config{
		Views:            savedViewMap{"issues": {Filter: &Filter{Types: []string{"issue"}}}},
		OntologyRevision: model.Natural64(1),
	})
	if err != nil {
		t.Fatal(err)
	}
	binding, err := svc.WatchBinding(context.Background(), model.PrincipalRef{Kind: "user", ID: "reader"}, "issues")
	if err != nil {
		t.Fatal(err)
	}
	if len(binding.Filter.BeadTypes) != 1 || binding.Filter.BeadTypes[0] != "issue" || len(binding.Filter.Types) != 0 {
		t.Fatalf("bead type membership=%+v", binding.Filter)
	}
}

// A marked host whose saved-view reader has no verifiable read-policy generation
// cannot open a resumable watch. The refusal is retryable, carries the exact
// hint and no details, and does not change how any other refusal is flagged.
func TestWatchBindingRefusalForMissingReadPolicyGenerationIsRetryable(t *testing.T) {
	store := &syntheticStore{meta: driver.Meta{StoreID: "store", Incarnation: "inc"}}
	svc, err := New(store, &testLease{lost: make(chan struct{})}, Config{
		Views:                            savedViewMap{"one": {Filter: &Filter{Resources: []string{"bead-one"}}}},
		OntologyRevision:                 model.Natural64(1),
		RequireWatchReadPolicyGeneration: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	binding, err := svc.WatchBinding(context.Background(), model.PrincipalRef{Kind: "user", ID: "reader"}, "one")
	var denial *model.Error
	if !errors.As(err, &denial) || denial.Data.Code != "authz_unavailable" || !denial.Data.Retryable ||
		denial.Data.Hint != "read policy generation is unavailable" || len(denial.Data.Details) != 0 || binding.Incarnation != "" || len(binding.Filter.Resources) != 0 {
		t.Fatalf("watch binding without a read policy generation: binding=%+v err=%v", binding, err)
	}
	// An ordinary invalid_params refusal stays non-retryable.
	plain, err := New(store, &testLease{lost: make(chan struct{})}, Config{Views: savedViewMap{}, OntologyRevision: model.Natural64(1)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = plain.WatchBinding(context.Background(), model.PrincipalRef{Kind: "user", ID: "reader"}, " "); !errors.As(err, &denial) || denial.Data.Code != "invalid_params" || denial.Data.Retryable {
		t.Fatalf("an ordinary refusal changed its retryable flag: %v", err)
	}
}

func TestWatchBindingRefusesUnrepresentableMembershipShapes(t *testing.T) {
	store := &syntheticStore{meta: driver.Meta{StoreID: "store", Incarnation: "inc"}}
	views := savedViewMap{
		"query": {Filter: &Filter{Query: "status=open"}},
		"group": {Filter: &Filter{}, GroupBy: []string{"type"}},
	}
	svc, err := New(store, &testLease{lost: make(chan struct{})}, Config{Views: views, OntologyRevision: model.Natural64(1)})
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"query", "group"} {
		t.Run(id, func(t *testing.T) {
			_, err := svc.WatchBinding(context.Background(), model.PrincipalRef{Kind: "user", ID: "reader"}, id)
			var typed *model.Error
			if !errors.As(err, &typed) || typed.Data.Code != "invalid_params" {
				t.Fatalf("watch binding error=%T %v", err, err)
			}
		})
	}
	var _ coreevents.ViewResolver = svc
}

func TestRunConsumesPinnedReadinessAndProjectionStatus(t *testing.T) {
	ref := model.RefByID("pending", model.Natural64(0))
	body, err := json.Marshal(pipeline.Document{ID: ref.ID, Type: "issue", Project: "p", Fields: map[string]any{"status": "open"}})
	if err != nil {
		t.Fatal(err)
	}
	store := &syntheticStore{
		rows: []driver.Record{{Ref: ref, Kind: "bead", Revision: model.Natural64(1), Body: body}},
		meta: driver.Meta{StoreID: "store", Incarnation: "inc", Head: model.Natural64(1)},
	}
	projection := coreevents.ProjectionStatus{
		Binding:  "core",
		Position: coreevents.Position{Incarnation: "inc", Revision: "1"},
		Stalled:  true,
		Failure:  &coreevents.Failure{Reason: "projection_failed", Attempts: 2},
	}
	var gotRefs []model.Ref
	svc, err := New(store, &testLease{lost: make(chan struct{})}, Config{
		AuthorizeRead: func(context.Context, model.PrincipalRef, model.ResourceRef, string) error { return nil },
		Readiness: readinessFunc(func(_ context.Context, reader driver.Reader, refs []model.Ref) (map[string]ReadinessState, error) {
			if reader.Snapshot().At == nil || len(refs) != 1 || refs[0].ID != ref.ID {
				return nil, fmt.Errorf("readiness did not receive the pinned candidate snapshot")
			}
			gotRefs = append([]model.Ref(nil), refs...)
			return map[string]ReadinessState{ref.ID: {Pending: true}, "outside": {Pending: true}}, nil
		}),
		ProjectionStatus: projectionStatusFunc(func(_ context.Context, binding string) (coreevents.ProjectionStatus, error) {
			if binding != "core" {
				return coreevents.ProjectionStatus{}, fmt.Errorf("unexpected projection binding %q", binding)
			}
			return projection, nil
		}),
		ProjectionBinding: "core",
		OntologyRevision:  model.Natural64(1),
	})
	if err != nil {
		t.Fatal(err)
	}
	result, err := svc.Run(context.Background(), model.PrincipalRef{Kind: "user", ID: "reader"}, RunRequest{
		Definition: &Definition{Filter: &Filter{Types: []string{"issue"}}, Fields: []string{"id"}},
		Project:    "p",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(gotRefs) != 1 || gotRefs[0].ID != ref.ID || len(result.Items) != 1 || !result.Items[0].ReadinessPending {
		t.Fatalf("pinned readiness result=%+v refs=%+v", result.Items, gotRefs)
	}
	if result.Projection == nil || !result.Projection.Stalled || result.Projection.Failure == nil || result.Projection.Resume == nil || result.Projection.Resume.Position.Revision.String() != "1" {
		t.Fatalf("projection status result=%+v", result.Projection)
	}
	result.Projection.Failure.Reason = "mutated-result"
	if projection.Failure.Reason != "projection_failed" {
		t.Fatalf("projection status was not copied: %+v", projection)
	}
}

func TestCountOnlyFailsClosedOnAuthorizationAndFinalAdmission(t *testing.T) {
	by := model.PrincipalRef{Kind: "user", ID: "reader"}
	for _, code := range []model.ErrorCode{"forbidden", "not_found", "busy", "internal_error", "canceled", "lease_lost"} {
		t.Run(string(code), func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			lease := &testLease{lost: make(chan struct{})}
			store := &syntheticStore{
				rows: []driver.Record{{Ref: model.RefByID("candidate", model.Natural64(0)), Kind: "bead", Revision: model.Natural64(1), Body: explainDocument(t, "candidate", "p")}},
				meta: driver.Meta{StoreID: "store", Incarnation: "inc", Head: model.Natural64(1)},
			}
			svc, err := New(store, lease, Config{AuthorizeRead: func(context.Context, model.PrincipalRef, model.ResourceRef, string) error {
				switch code {
				case "canceled":
					cancel()
					return nil
				case "lease_lost":
					close(lease.lost)
					return nil
				default:
					return &model.Error{Data: model.ErrorData{Code: code}}
				}
			}})
			if err != nil {
				t.Fatal(err)
			}
			result, err := svc.Run(ctx, by, RunRequest{CountOnly: true, Definition: &Definition{Filter: &Filter{}}})
			if code == "forbidden" || code == "not_found" {
				if err != nil || result.Count == nil || *result.Count != 0 {
					t.Fatalf("denied candidate must contribute zero: result=%+v err=%v", result, err)
				}
				return
			}
			want := code
			if code == "canceled" || code == "lease_lost" {
				want = "busy"
			}
			var typed *model.Error
			if !errors.As(err, &typed) || typed.Data.Code != want || result.Count != nil {
				t.Fatalf("count escaped failed authorization/admission: result=%+v err=%v", result, err)
			}
		})
	}
}

func TestCountOnlyKeepsProjectionWithoutPayloadDependencies(t *testing.T) {
	dependent, blocker := model.RefByID("dependent", model.Natural64(0)), model.RefByID("blocker", model.Natural64(0))
	store := &syntheticStore{
		rows: []driver.Record{
			{Ref: dependent, Kind: "bead", Revision: model.Natural64(1), Body: explainDocument(t, dependent.ID, "p", pipeline.Link{To: blocker, Kind: "blocks"})},
			{Ref: blocker, Kind: "bead", Revision: model.Natural64(1), Body: explainDocument(t, blocker.ID, "p")},
		},
		meta: driver.Meta{StoreID: "store", Incarnation: "inc", Head: model.Natural64(1)},
	}
	svc, err := New(store, &testLease{lost: make(chan struct{})}, Config{
		AuthorizeRead: func(_ context.Context, _ model.PrincipalRef, resource model.ResourceRef, _ string) error {
			if resource.Ref.ID != dependent.ID {
				t.Fatal("count-only authorized a payload-only blocker target")
			}
			return nil
		},
		Readiness: readinessFunc(func(context.Context, driver.Reader, []model.Ref) (map[string]ReadinessState, error) {
			t.Fatal("count-only requested item readiness")
			return nil, nil
		}),
		ProjectionStatus: projectionStatusFunc(func(context.Context, string) (coreevents.ProjectionStatus, error) {
			return coreevents.ProjectionStatus{Binding: "core", Position: coreevents.Position{Incarnation: "inc", Revision: model.Natural64(1)}}, nil
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	result, err := svc.Run(context.Background(), model.PrincipalRef{Kind: "user", ID: "reader"}, RunRequest{
		CountOnly: true, Definition: &Definition{Filter: &Filter{Resources: []string{dependent.ID}}},
	})
	if err != nil || result.Count == nil || *result.Count != 1 || result.Items == nil || len(result.Items) != 0 || len(result.Groups) != 0 || result.NextCursor != nil || result.Projection == nil || result.Projection.Binding != "core" {
		t.Fatalf("count projection=%+v err=%v", result, err)
	}
}

func TestCountBatchAuthorizationIsCompleteAndFailsClosed(t *testing.T) {
	for _, tc := range []struct {
		name      string
		decisions []bool
		want      int
		code      model.ErrorCode
	}{
		{"allowed", []bool{true}, 1, ""},
		{"denied", []bool{false}, 0, ""},
		{"missing", []bool{}, 0, "authz_unavailable"},
		{"extra", []bool{true, true}, 0, "authz_unavailable"},
		{"error", nil, 0, "busy"},
		{"canceled", []bool{true}, 0, "busy"},
		{"lease_lost", []bool{true}, 0, "busy"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			lease := &testLease{lost: make(chan struct{})}
			store := &syntheticStore{
				rows: []driver.Record{{Ref: model.RefByID("candidate", model.Natural64(0)), Kind: "bead", Revision: model.Natural64(1), Body: explainDocument(t, "candidate", "p")}},
				meta: driver.Meta{StoreID: "store", Incarnation: "inc", Head: model.Natural64(1)},
			}
			pointCalls, batchCalls := 0, 0
			svc, err := New(store, lease, Config{
				AuthorizeRead: func(context.Context, model.PrincipalRef, model.ResourceRef, string) error { pointCalls++; return nil },
				AuthorizeReadBatch: func(_ context.Context, _ model.PrincipalRef, refs []model.ResourceRef) ([]bool, error) {
					batchCalls++
					if len(refs) != 1 || refs[0].Kind != "bead" || refs[0].Ref.ID != "candidate" {
						t.Fatalf("batch changed candidate membership: %+v", refs)
					}
					switch tc.name {
					case "error":
						return nil, failure("busy", "unavailable authority")
					case "canceled":
						cancel()
					case "lease_lost":
						close(lease.lost)
					}
					return tc.decisions, nil
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			req := RunRequest{CountOnly: true, Definition: &Definition{Filter: &Filter{Resources: []string{"candidate"}}}}
			by := model.PrincipalRef{Kind: "user", ID: "reader"}
			result, err := svc.Run(ctx, by, req)
			if pointCalls != 0 || batchCalls != 1 {
				t.Fatalf("count authorization calls: point=%d batch=%d", pointCalls, batchCalls)
			}
			if tc.code != "" {
				var typed *model.Error
				if !errors.As(err, &typed) || typed.Data.Code != tc.code || result.Count != nil {
					t.Fatalf("batch count escaped failure: result=%+v err=%v", result, err)
				}
				return
			}
			if err != nil || result.Count == nil || *result.Count != tc.want {
				t.Fatalf("batch count=%+v err=%v want=%d", result, err, tc.want)
			}
			req.CountOnly = false
			page, err := svc.Run(ctx, by, req)
			if err != nil || page.Count != nil || len(page.Items) != 1 || pointCalls != 1 || batchCalls != 1 {
				t.Fatalf("ordinary path changed: result=%+v err=%v point=%d batch=%d", page, err, pointCalls, batchCalls)
			}
		})
	}
}

func TestTypeSummaryUsesBatchAuthorizationWithoutPointReads(t *testing.T) {
	rows := []driver.Record{
		{Ref: model.RefByID("allowed", model.Natural64(0)), Kind: "bead", Revision: model.Natural64(1), Body: explainDocument(t, "allowed", "p")},
		{Ref: model.RefByID("denied", model.Natural64(0)), Kind: "bead", Revision: model.Natural64(1), Body: explainDocument(t, "denied", "p")},
	}
	pointCalls, batchCalls := 0, 0
	svc, err := New(&syntheticStore{rows: rows, meta: driver.Meta{StoreID: "store", Incarnation: "inc", Head: model.Natural64(1)}}, &testLease{lost: make(chan struct{})}, Config{
		AuthorizeRead: func(_ context.Context, _ model.PrincipalRef, ref model.ResourceRef, _ string) error {
			pointCalls++
			if ref.Ref.ID == "denied" {
				return &model.Error{Data: model.ErrorData{Code: "not_found"}}
			}
			return nil
		},
		AuthorizeReadBatch: func(_ context.Context, _ model.PrincipalRef, refs []model.ResourceRef) ([]bool, error) {
			batchCalls++
			if len(refs) != 2 || refs[0].Ref.ID != "allowed" || refs[1].Ref.ID != "denied" {
				t.Fatalf("summary changed batch membership: %+v", refs)
			}
			return []bool{true, false}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	result, err := svc.Run(context.Background(), model.PrincipalRef{Kind: "user", ID: "reader"}, RunRequest{
		Definition: &Definition{Filter: &Filter{}, Fields: []string{}, GroupBy: []string{"type"}},
	})
	if err != nil || batchCalls != 1 || pointCalls != 0 {
		t.Fatalf("summary authorization calls: result=%+v err=%v batch=%d point=%d", result, err, batchCalls, pointCalls)
	}
	if len(result.Items) != 0 || len(result.Groups) != 1 || result.Groups[0].Key != "issue" || result.Groups[0].Count != 1 || len(result.Groups[0].Items) != 0 {
		t.Fatalf("summary membership=%+v", result)
	}

	// A nonempty Fields value is an ordinary grouped view, not the explicit
	// fields=[] type-summary exception. It must retain per-row authorization
	// and render the allowed item while keeping the batch adapter unused.
	pointCalls, batchCalls = 0, 0
	ordinary, err := svc.Run(context.Background(), model.PrincipalRef{Kind: "user", ID: "reader"}, RunRequest{
		Definition: &Definition{Filter: &Filter{}, Fields: []string{"id"}, GroupBy: []string{"type"}},
	})
	if err != nil || pointCalls != 2 || batchCalls != 0 {
		t.Fatalf("ordinary-fields authorization calls: result=%+v err=%v point=%d batch=%d", ordinary, err, pointCalls, batchCalls)
	}
	if len(ordinary.Groups) != 1 || ordinary.Groups[0].Key != "issue" || ordinary.Groups[0].Count != 1 || len(ordinary.Groups[0].Items) != 1 || ordinary.Groups[0].Items[0].ID != "allowed" {
		t.Fatalf("ordinary-fields membership=%+v", ordinary)
	}
}

func TestTypeSummaryFencesBatchAuthorizationBeforePublish(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(context.CancelFunc, *testLease)
	}{
		{name: "canceled", setup: func(cancel context.CancelFunc, _ *testLease) { cancel() }},
		{name: "lease_lost", setup: func(_ context.CancelFunc, lease *testLease) { close(lease.lost) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			lease := &testLease{lost: make(chan struct{})}
			svc, err := New(&syntheticStore{
				rows: []driver.Record{{Ref: model.RefByID("candidate", model.Natural64(0)), Kind: "bead", Revision: model.Natural64(1), Body: explainDocument(t, "candidate", "p")}},
				meta: driver.Meta{StoreID: "store", Incarnation: "inc", Head: model.Natural64(1)},
			}, lease, Config{
				AuthorizeRead: func(context.Context, model.PrincipalRef, model.ResourceRef, string) error { return nil },
				AuthorizeReadBatch: func(_ context.Context, _ model.PrincipalRef, refs []model.ResourceRef) ([]bool, error) {
					if len(refs) != 1 || refs[0].Kind != "bead" || refs[0].Ref.ID != "candidate" {
						t.Fatalf("summary changed batch membership: %+v", refs)
					}
					// Return a complete decision, then invalidate the request. The
					// final summary admission must reject publication.
					tc.setup(cancel, lease)
					return []bool{true}, nil
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			result, err := svc.Run(ctx, model.PrincipalRef{Kind: "user", ID: "reader"}, RunRequest{
				Definition: &Definition{Filter: &Filter{}, Fields: []string{}, GroupBy: []string{"type"}},
			})
			var typed *model.Error
			if !errors.As(err, &typed) || typed.Data.Code != "busy" || result.Groups != nil || result.Items != nil {
				t.Fatalf("summary escaped final admission: result=%+v err=%v", result, err)
			}
		})
	}
}

type epicIndexedReader struct {
	driver.Reader
	children               []driver.Record
	more                   bool
	indexErr, getErr       error
	queries, lookups, gets int
	parents, requested     []model.Ref
	limit                  int
}

func (r *epicIndexedReader) HierarchyChildren(_ context.Context, parents []model.Ref, limit int) ([]driver.Record, bool, error) {
	r.lookups++
	r.parents, r.limit = append([]model.Ref(nil), parents...), limit
	return r.children, r.more, r.indexErr
}

func (r *epicIndexedReader) Get(ctx context.Context, refs []model.Ref) ([]driver.Record, error) {
	r.gets++
	r.requested = append(r.requested, refs...)
	if r.getErr != nil {
		return nil, r.getErr
	}
	return r.Reader.Get(ctx, refs)
}

func (r *epicIndexedReader) Query(ctx context.Context, query driver.Query) (driver.Page[driver.Record], error) {
	r.queries++
	return r.Reader.Query(ctx, query)
}

func epicSourceRecord(t *testing.T, id string, parent *model.Ref) driver.Record {
	t.Helper()
	body, err := json.Marshal(pipeline.Document{ID: id, Type: "issue", Project: "project-" + id, Parent: parent, Fields: map[string]any{"status": "todo"}})
	if err != nil {
		t.Fatal(err)
	}
	return driver.Record{Ref: model.RefByID(id, model.Natural64(0)), Kind: "bead", Revision: model.Natural64(3), Body: body}
}

func TestEpicProgressRowsSelectOnlyPinnedParentAndChildren(t *testing.T) {
	parent := epicSourceRecord(t, "epic", nil)
	child := epicSourceRecord(t, "child", &parent.Ref)
	base := &syntheticReader{
		rows:     []driver.Record{parent, child, {Ref: model.RefByID("unrelated", model.Natural64(0)), Kind: "bead", Body: []byte(`not a bead document`)}},
		snapshot: driver.View{At: ptr(model.Natural64(3)), Incarnation: "pinned-incarnation"},
	}
	r := &epicIndexedReader{Reader: base, children: []driver.Record{child}}
	rows, err := epicProgressRows(context.Background(), r, parent.Ref)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 || rows[0].record.Ref != parent.Ref || rows[1].record.Ref != child.Ref || !reflect.DeepEqual(rows[1].record, child) {
		t.Fatalf("selected scope changed source images: %+v", rows)
	}
	if r.queries != 0 || r.lookups != 1 || r.gets != 1 || !reflect.DeepEqual(r.parents, []model.Ref{parent.Ref}) || !reflect.DeepEqual(r.requested, []model.Ref{parent.Ref}) || r.limit != driver.HierarchyMaxLimit {
		t.Fatalf("scope read was not bounded: queries=%d lookups=%d gets=%d parents=%v getRefs=%v limit=%d", r.queries, r.lookups, r.gets, r.parents, r.requested, r.limit)
	}
	if r.Snapshot().At.String() != "3" || r.Snapshot().Incarnation != "pinned-incarnation" {
		t.Fatalf("indexed read changed the content snapshot: %+v", r.Snapshot())
	}
}

func TestEpicProgressRowsPreserveCompleteScanFallback(t *testing.T) {
	parent := epicSourceRecord(t, "epic", nil)
	child := epicSourceRecord(t, "child", &parent.Ref)
	unrelated := epicSourceRecord(t, "unrelated", nil)
	base := &syntheticReader{rows: []driver.Record{parent, child, unrelated}, snapshot: driver.View{At: ptr(model.Natural64(3)), Incarnation: "inc"}}
	want, err := scan(context.Background(), base)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		err  error
		more bool
	}{
		{name: "unbuilt", err: driver.ErrUnsupported},
		{name: "before-coverage", err: fmt.Errorf("not covered: %w", driver.ErrUnsupported)},
		{name: "more-children-than-one-page", more: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := &epicIndexedReader{Reader: base, children: []driver.Record{child}, indexErr: tc.err, more: tc.more}
			rows, err := epicProgressRows(context.Background(), r, parent.Ref)
			if err != nil || !reflect.DeepEqual(rows, want) {
				t.Fatalf("fallback changed complete scan: rows=%+v err=%v want=%+v", rows, err, want)
			}
			if r.lookups != 1 || r.queries != 1 || r.gets != 0 {
				t.Fatalf("fallback performed unexpected work: lookups=%d queries=%d gets=%d", r.lookups, r.queries, r.gets)
			}
		})
	}
	// The optional interface may also be completely absent on legacy readers.
	rows, err := epicProgressRows(context.Background(), base, parent.Ref)
	if err != nil || !reflect.DeepEqual(rows, want) {
		t.Fatalf("reader without index changed scan: rows=%+v err=%v", rows, err)
	}
}

func TestEpicProgressRowsMapIndexedAndParentErrorsWithoutScanning(t *testing.T) {
	parent := epicSourceRecord(t, "epic", nil)
	base := &syntheticReader{rows: []driver.Record{parent}, snapshot: driver.View{At: ptr(model.Natural64(3)), Incarnation: "inc"}}
	for _, cause := range []error{context.Canceled, context.DeadlineExceeded, driver.ErrIncarnationChanged{From: "old", To: "inc"}, driver.ErrTruncated{Floor: model.Natural64(2)}, errors.New("source lookup failed")} {
		for _, onGet := range []bool{false, true} {
			t.Run(fmt.Sprintf("%T/parent-get=%t", cause, onGet), func(t *testing.T) {
				r := &epicIndexedReader{Reader: base}
				if onGet {
					r.getErr = cause
				} else {
					r.indexErr = cause
				}
				rows, err := epicProgressRows(context.Background(), r, parent.Ref)
				if rows != nil || !reflect.DeepEqual(err, mapped(cause)) || r.queries != 0 {
					t.Fatalf("indexed error changed mapping or scanned: rows=%+v err=%v want=%v queries=%d", rows, err, mapped(cause), r.queries)
				}
			})
		}
	}
}

func TestViewScanRefusesUnresolvedStoredLinks(t *testing.T) {
	for _, kind := range []string{"parent-child", "related"} {
		for name, target := range map[string]string{
			"key":            `{"key":"parent"}`,
			"empty ID":       `{"id":""}`,
			"nonzero branch": `{"id":"parent","branch":1}`,
		} {
			t.Run(kind+"/"+name, func(t *testing.T) {
				record := epicSourceRecord(t, "child", nil)
				record.Body = []byte(`{"id":"child","type":"issue","fields":{},"links":[{"kind":"` + kind + `","to":` + target + `}]}`)
				r := &syntheticReader{rows: []driver.Record{record}, snapshot: driver.View{At: ptr(model.Natural64(3)), Incarnation: "inc"}}
				rows, err := scan(context.Background(), r)
				var typed *model.Error
				if rows != nil || !errors.As(err, &typed) || typed.Data.Code != "internal_error" || typed.Data.Hint != "invalid persisted bead document" {
					t.Fatalf("view scan rows=%v error=%v", rows, err)
				}
			})
		}
	}
}

func TestEpicProgressRowsRejectInvalidIndexedImages(t *testing.T) {
	parent := epicSourceRecord(t, "epic", nil)
	child := epicSourceRecord(t, "child", &parent.Ref)
	wrongParent := model.RefByID("another-parent", model.Natural64(0))
	badParent := model.RefByID("epic", model.Natural64(1))
	wrongKind, wrongID, badIdentity := child, child, child
	wrongKind.Kind = "ontology"
	wrongID.Body = epicSourceRecord(t, "another-child", &parent.Ref).Body
	badIdentity.Ref = model.RefByKey("unresolved")
	malformed := child
	malformed.Body = []byte(`{"id":"child"}`)
	base := &syntheticReader{rows: []driver.Record{parent}, snapshot: driver.View{At: ptr(model.Natural64(3)), Incarnation: "inc"}}
	for _, tc := range []struct {
		name    string
		records []driver.Record
		hint    string
	}{
		{name: "wrong-kind", records: []driver.Record{wrongKind}, hint: "invalid persisted bead identity"},
		{name: "unresolved-identity", records: []driver.Record{badIdentity}, hint: "invalid persisted bead identity"},
		{name: "wrong-body-id", records: []driver.Record{wrongID}, hint: "invalid persisted bead document"},
		{name: "malformed-body", records: []driver.Record{malformed}, hint: "invalid persisted bead document"},
		{name: "invalid-parent-ref", records: []driver.Record{epicSourceRecord(t, "child", &badParent)}, hint: "invalid persisted parent reference"},
		{name: "root-is-not-child", records: []driver.Record{epicSourceRecord(t, "child", nil)}, hint: "invalid persisted direct-child graph"},
		{name: "wrong-parent", records: []driver.Record{epicSourceRecord(t, "child", &wrongParent)}, hint: "invalid persisted direct-child graph"},
		{name: "self-child", records: []driver.Record{epicSourceRecord(t, "epic", &parent.Ref)}, hint: "invalid persisted direct-child graph"},
		{name: "duplicate-child", records: []driver.Record{child, child}, hint: "invalid persisted direct-child graph"},
		{name: "exceeds-index-bound", records: make([]driver.Record, driver.HierarchyMaxLimit+1), hint: "invalid persisted direct-child graph"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := &epicIndexedReader{Reader: base, children: tc.records}
			rows, err := epicProgressRows(context.Background(), r, parent.Ref)
			var typed *model.Error
			if rows != nil || !errors.As(err, &typed) || typed.Data.Code != "internal_error" || typed.Data.Hint != tc.hint || r.queries != 0 {
				t.Fatalf("invalid source did not fail closed: rows=%+v err=%v queries=%d", rows, err, r.queries)
			}
		})
	}
}

func TestViewsCheckVisibleBlockersAndEpicChildrenAgainstPinnedSchema(t *testing.T) {
	ctx := context.Background()
	store := memory.New()
	t.Cleanup(func() { _ = store.Close() })
	lease, err := store.Lease(ctx, "views", driver.LeaseTTL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = lease.Release(ctx) })
	catalog := ontology.LegacyDefaultDocument()
	catalog.EdgeKinds = map[string]ontology.EdgeKind{"blocks": {Name: "blocks", Properties: map[string]ontology.Field{"weight": {Type: "boolean"}}}}
	source, err := service.MarshalOntologySource(service.OntologySource{Base: catalog})
	if err != nil {
		t.Fatal(err)
	}
	parent, child, sourceRef := model.Ref{ID: "epic"}, model.Ref{ID: "child"}, model.Ref{ID: "ontology/views"}
	weight := model.LinkProperties{"weight": json.RawMessage(`"heavy"`)}
	childBody, err := json.Marshal(pipeline.Document{ID: child.ID, Type: "issue", Project: "child-project", Parent: &parent,
		Fields: map[string]any{"status": "todo"}, Links: []pipeline.Link{{Kind: "blocks", To: parent, Properties: weight}}})
	if err != nil {
		t.Fatal(err)
	}
	_, err = conformance.Seed(ctx, store, lease, driver.ChangesetHeader{}, []conformance.FixtureChange{
		{Kind: "ontology", Ref: sourceRef, Body: source, Op: model.OpCreate},
		{Kind: "bead", Ref: parent, Body: explainDocument(t, parent.ID, "parent-project", pipeline.Link{Kind: "blocks", To: child}), Op: model.OpCreate,
			Graph: &conformance.FixtureGraphSource{Links: []driver.SourceLink{{Kind: "blocks", To: child}}}},
		{Kind: "bead", Ref: child, Body: childBody, Op: model.OpCreate,
			Graph: &conformance.FixtureGraphSource{Parent: &parent, Links: []driver.SourceLink{{Kind: "blocks", To: parent, Properties: weight}}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	by := model.PrincipalRef{Kind: "user", ID: "reader"}
	for _, hidden := range []bool{false, true} {
		t.Run(fmt.Sprintf("hidden=%t", hidden), func(t *testing.T) {
			locate := func(project string) (model.Ref, error) {
				if hidden && project == "child-project" {
					t.Fatal("read the schema of a denied row")
				}
				return sourceRef, nil
			}
			cfg := Config{
				Views:          savedViewMap{"items": {Filter: &Filter{}}},
				OntologySource: locate,
				AuthorizeRead: func(_ context.Context, _ model.PrincipalRef, r model.ResourceRef, _ string) error {
					if hidden && r.Ref.ID == child.ID {
						return failure("forbidden", "hidden")
					}
					return nil
				},
				EpicProgress: &EpicProgressConfig{OntologySource: locate,
					ValidateAuthority: func(context.Context, model.PrincipalRef, string) error { return nil },
					AuthorizeScope: func(_ context.Context, _ model.PrincipalRef, _ driver.Reader, _ model.Ref, children []model.Ref) (EpicProgressAuthority, error) {
						return EpicProgressAuthority{Visible: children, Hidden: model.Natural64(0), PolicyBinding: "policy"}, nil
					},
				},
			}
			view, err := New(store, lease, cfg)
			if err != nil {
				t.Fatal(err)
			}
			requireInvalid := func(t *testing.T, err error) {
				t.Helper()
				var typed *model.Error
				if !errors.As(err, &typed) || typed.Data.Code != "internal_error" {
					t.Fatalf("got %v, want invalid stored image", err)
				}
			}
			for _, id := range []string{parent.ID, child.ID} {
				result, err := view.Explain(ctx, by, ExplainRequest{ViewID: "items", ItemID: id})
				switch {
				case !hidden:
					requireInvalid(t, err)
				case id == child.ID:
					if !isDenied(err) {
						t.Fatalf("hidden point read: %v", err)
					}
				case err != nil || result.HiddenBlockers != 1:
					t.Fatalf("hidden blocker: %+v, %v", result, err)
				}
			}
			view.cfg.DirectBlockers = func(context.Context, driver.Reader, model.Ref, int, DirectBlockerVisibility) (DirectBlockerVerdict, error) {
				return DirectBlockerVerdict{Edges: []DirectBlockerEdge{{Blocker: child, Kind: "blocks", State: DirectBlockerUnsatisfied}}}, nil
			}
			explain, err := view.Explain(ctx, by, ExplainRequest{ViewID: "items", ItemID: parent.ID})
			if !hidden {
				requireInvalid(t, err)
			} else if err != nil || explain.HiddenBlockers != 1 || explain.DirectBlockers == nil || len(explain.DirectBlockers.Edges) != 0 {
				t.Fatalf("visible direct blockers: %+v, %v", explain, err)
			}
			progress, err := view.Run(ctx, by, RunRequest{Definition: &Definition{Filter: &Filter{Query: "parent=epic"}, Fields: []string{}, GroupBy: []string{EpicProgressGrouping}}})
			if !hidden {
				requireInvalid(t, err)
			} else if err != nil || len(progress.Groups) != 1 || progress.Groups[0].Count != 0 || progress.Groups[0].Elided == nil || progress.Groups[0].Elided.Count != 1 {
				t.Fatalf("epic progress with a hidden child: %+v, %v", progress, err)
			}
		})
	}
}

func TestViewHierarchyChecksAllParentRepresentations(t *testing.T) {
	for name, envelope := range map[string]string{
		"slash":       `"parent":{"id":"parent/child"}`,
		"space":       `"links":[{"kind":"parent-child","to":{"id":" trailing-space "}}]`,
		"duplicate":   `"links":[{"kind":"parent-child","to":{"id":"parent"}},{"kind":"parent-child","to":{"id":"parent"}}]`,
		"conflicting": `"parent":{"id":"parent"},"links":[{"kind":"parent-child","to":{"id":"other"}}]`,
	} {
		t.Run(name, func(t *testing.T) {
			child := epicSourceRecord(t, "child", nil)
			child.Body = []byte(`{"id":"child","type":"issue","fields":{},` + envelope + `}`)
			parent := epicSourceRecord(t, "parent", nil)
			base := &syntheticReader{rows: []driver.Record{parent, child}, snapshot: driver.View{At: ptr(model.Natural64(3)), Incarnation: "inc"}}
			if rows, err := scan(context.Background(), base); err == nil || rows != nil {
				t.Fatalf("scan accepted invalid hierarchy: %+v, %v", rows, err)
			}
			indexed := &epicIndexedReader{Reader: base, children: []driver.Record{child}}
			var typed *model.Error
			if rows, err := epicProgressRows(context.Background(), indexed, parent.Ref); rows != nil || !errors.As(err, &typed) || typed.Data.Hint != "invalid persisted parent reference" {
				t.Fatalf("indexed view accepted invalid hierarchy: %+v, %v", rows, err)
			}
		})
	}
}

func TestViewNativeBootstrapUsesDefaultOnlyBeforeInstall(t *testing.T) {
	ctx := context.Background()
	store := memory.New()
	t.Cleanup(func() { _ = store.Close() })
	lease, err := store.Lease(ctx, "view-bootstrap", driver.LeaseTTL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = lease.Release(ctx) })
	ref, source := model.Ref{ID: "row"}, model.Ref{ID: "ontology/bootstrap"}
	seed := func(change conformance.FixtureChange) {
		t.Helper()
		if _, err := conformance.Seed(ctx, store, lease, driver.ChangesetHeader{}, []conformance.FixtureChange{change}); err != nil {
			t.Fatal(err)
		}
	}
	seed(conformance.FixtureChange{Ref: ref, Kind: "bead", Body: explainDocument(t, ref.ID, "p", pipeline.Link{
		Kind: "blocks", To: model.Ref{ID: "other"}, Properties: model.LinkProperties{"free": json.RawMessage(`"historical"`)},
	}), Op: model.OpCreate})
	runtime := service.NewOntology(nil)
	cfg := Config{OntologySource: service.StaticOntologySource(source), BootstrapOntology: runtime}
	check := func(cfg Config, want model.ErrorCode) {
		t.Helper()
		v, err := New(store, lease, cfg)
		if err != nil {
			t.Fatal(err)
		}
		got, err := v.Run(ctx, model.PrincipalRef{Kind: "user", ID: "reader"}, RunRequest{Definition: &Definition{Filter: &Filter{}}, CountOnly: true})
		if want == "" {
			if err != nil || got.Count == nil || *got.Count != 1 {
				t.Fatalf("default catalog view = %+v, %v", got, err)
			}
		} else {
			var typed *model.Error
			if !errors.As(err, &typed) || typed.Data.Code != want || got.Count != nil {
				t.Fatalf("view = %+v, %v, want %s", got, err, want)
			}
		}
	}
	check(Config{}, "")
	check(Config{OntologySource: cfg.OntologySource}, "invalid_params")
	check(cfg, "")
	seed(conformance.FixtureChange{Ref: source, Kind: "ontology", Body: []byte(`{"unexpected":true}`), Op: model.OpCreate})
	check(cfg, "invalid_params")
	snapshot, problems := ontology.Compile(ontology.LegacyDefaultDocument(), nil, nil)
	if len(problems) != 0 {
		t.Fatal(problems)
	}
	runtime.Refresh(snapshot)
	seed(conformance.FixtureChange{Ref: source, Kind: "ontology", Op: model.OpDelete})
	check(cfg, "invalid_params")
}

func TestTypedScopeCompilesAndDoesNotActivateOnLegacyView(t *testing.T) {
	scope := coreevents.ScopeSelector{Type: "workspace", ID: "team/1"}
	terms, err := parseLabelQuery("scope=workspace/team/1 AND type=issue", true)
	if err != nil {
		t.Fatal(err)
	}
	selected, terms, err := viewScope(&scope, "", terms)
	if err != nil || selected == nil || *selected != scope || len(terms) != 1 || terms[0].key != "type" {
		t.Fatalf("compiled membership = %+v, %+v, %v", selected, terms, err)
	}
	if _, _, err := viewScope(&scope, "legacy", nil); err == nil {
		t.Fatal("mixed project and typed scope accepted")
	}
	ctx := context.Background()
	by := model.PrincipalRef{Kind: "user", ID: "reader"}
	store := &syntheticStore{meta: driver.Meta{Incarnation: "scope-view", Head: model.Natural64(1)}}
	def := Definition{Filter: &Filter{Query: "scope=workspace/team/1"}}
	svc, err := New(store, &testLease{lost: make(chan struct{})}, Config{
		Views: savedViewMap{"scoped": def},
		ScopeView: func(context.Context, model.PrincipalRef, driver.Reader, driver.Reader, coreevents.ScopeSelector, int) (ScopeViewResult, error) {
			t.Fatal("unmarked reader entered typed membership")
			return ScopeViewResult{}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	var typed *model.Error
	for _, query := range []string{
		"scope=workspace/team/1",
		"scope=workspace/team/1 OR type=issue",
		"scope=workspace/id AND",
	} {
		_, err = svc.Run(ctx, by, RunRequest{Definition: &Definition{Filter: &Filter{Query: query}}})
		if !errors.As(err, &typed) || typed.Data.Code != "unknown_field" || typed.Data.Hint != "view query field is not supported: scope" {
			t.Fatalf("unmarked scope query %q = %v", query, err)
		}
	}
	_, err = svc.WatchBinding(ctx, by, "scoped")
	if !errors.As(err, &typed) || typed.Data.Code != "unknown_field" {
		t.Fatalf("unmarked scope watch = %v", err)
	}
}
