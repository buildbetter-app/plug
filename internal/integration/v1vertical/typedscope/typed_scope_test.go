package typedscope_test

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/scopemigration"
	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/internal/integration/scoperehearsal"
	"github.com/buildbetter-app/plugs/internal/integration/v1host"
	"github.com/buildbetter-app/plugs/internal/server/authzrpc"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// Diagnostic H2T-q6-typed-scope: the literal Q6 shape, bead.ready
// {"countOnly":true,"groupByType":true}, is served only by a host whose
// store carries a verified typed scope. It is a diagnostic beside the brief
// cell H2-fixed-reads (decision D1), recorded in its own suite.
const (
	suite       = "v1-typedscope"
	cellID      = "H2T-q6-typed-scope"
	cellTimeout = 4 * time.Minute
	// route must not read as a credential to the redactor.
	route = "POST /rpc/v1 over loopback httptest into the stock fixed CP7 host (authzrpc.New with Hierarchy, " +
		"authnapikey API keys), before and after a protected typed-scope migration (scoperehearsal.MigrateFixture)"
)

// The typed scope of the migration: the host project v1-project becomes the
// collection v1-scope, with primary membership edges of kind assignment in
// the relation affiliation for every issue and defect.
const (
	scopeRelation = "affiliation"
	scopeEdgeKind = "assignment"
	scopeType     = "collection"
	scopeID       = "v1-scope"
	scopeIndex    = "affiliation-members"
)

// workload is the H2 workload: two issues and one defect.
func workload() []struct{ name, typ, title string } {
	return []struct{ name, typ, title string }{
		{"alpha", "issue", "q-alpha"},
		{"beta", "issue", "q-beta"},
		{"gamma", "defect", "q-gamma"},
	}
}

// defectSource is H2's protected source: the default ontology document plus
// the type defect, a copy of issue named "Defect".
func defectSource() service.OntologySource {
	doc := ontology.DefaultDocument()
	defect := ontology.DefaultDocument().Types["issue"]
	defect.Name = "Defect"
	doc.Types["defect"] = defect
	return service.OntologySource{Base: doc}
}

// candidateSource is the migration target: the declared default document
// with the same defect type, a collection type that is never ready, the
// collection scope type, and the affiliation relation whose primary
// assignment edge selects one collection per issue or defect, with its
// certified membership index.
func candidateSource() service.OntologySource {
	doc := ontology.DeclaredDefaultDocument()
	defect := doc.Types["issue"]
	defect.Name = "Defect"
	doc.Types["defect"] = defect
	collection := doc.Types["issue"]
	collection.Name = "Collection"
	never := false
	collection.ReadyEligible = &never
	doc.Types[scopeType] = collection
	doc.ScopeTypes = map[string]ontology.ScopeType{scopeType: {NodeType: scopeType, Active: ontology.ScopeActivity{StatusCategories: []ontology.Category{ontology.Unstarted}}}}
	doc.EdgeKinds = map[string]ontology.EdgeKind{scopeEdgeKind: {Properties: map[string]ontology.Field{"primary": {Type: "boolean", Required: true}}}}
	one := 1
	doc.ScopeRelations = map[string]ontology.ScopeRelation{scopeRelation: {
		Directed: true, EdgeKind: scopeEdgeKind, SourceTypes: []string{"issue", "defect"}, TargetScopeTypes: []string{scopeType},
		// The certified membership index: selected by target, returning
		// sources, over active primary edges (ontology.ScopeMembershipIndex).
		Indexes: []ontology.EdgePropertyIndex{{Name: scopeIndex, Key: []string{"target_ref"}, Include: []string{"source_ref"},
			Predicate: map[string]any{"active": true, "properties.primary": true}}},
		Membership: ontology.ScopeMembership{
			Predicates: []ontology.ScopePredicate{{Property: "primary", Equals: true, Min: 1, Max: &one}},
			Overlay:    ontology.ScopeOverlay{Mode: ontology.ScopeOverlayFromPredicate, Property: "primary", Equals: true},
		},
	}}
	return service.OntologySource{Base: doc}
}

// TestTypedScope records H2T on both engines in suite v1-typedscope.
func TestTypedScope(t *testing.T) {
	v1host.Engines(t, func(t *testing.T, e v1host.Engine) {
		rec := v1host.NewRecorder(t, suite, e, cellID)
		rec.Cell(cellID, route, func(t *testing.T, c *v1host.Cell) {
			runTypedScope(t, c, rec, e.Fresh(t))
		})
		status, reason, _ := rec.Status(cellID)
		t.Logf("%s %s: %s %s", rec.Engine(), cellID, status, reason)
	})
}

// runTypedScope is H2T. The sponsored Agent creates H2's workload through
// the public route on the unmarked host, where the literal Q6 shape is
// refused invalid_params. The host closes, and protected host maintenance
// (not a public call, recorded as a protected-maintenance note between two
// labelled readback digests) migrates the store with
// scoperehearsal.MigrateFixture, the production typed-scope planner and
// commit fences: v1-project becomes the collection v1-scope. The host
// reopens cold with the protected source bound for typed scope reads
// (authzrpc.Config.HistoricalOntology). The owner's literal Q6 with
// _meta.scope then answers the complete grouped counts {issue:2, defect:1},
// the Q4 page reaches the three beads, and every _meta.project read is
// refused scope_selector_removed. Every read and refusal is a zero write.
func runTypedScope(t *testing.T, c *v1host.Cell, rec *v1host.Recorder, e v1host.Engine) {
	ctx, cancel := context.WithTimeout(context.Background(), cellTimeout)
	defer cancel()
	c.Declare("open", "workload", "grouped-unmarked", "close", "migrate", "reopen", "grouped-scope", "page-scope", "project-refused")
	var h *v1host.Host
	ids := map[string]string{}
	var created []string
	var migrated v1host.StoreDigest
	scoped := v1host.Meta{Scope: &model.ScopeSelector{Type: scopeType, ID: scopeID}}
	project := v1host.Meta{Project: v1host.DefaultProject}
	zero := func(t *testing.T, label string, run func()) {
		t.Helper()
		before := h.Digest(t, label, "before")
		run()
		v1host.RequireZeroWrite(t, label, before, h.Digest(t, label, "after"))
	}

	c.Step("open", func(t *testing.T) {
		var err error
		if h, err = v1host.NewHost(ctx, e, rec, c, v1host.HostConfig{Source: defectSource()}); err != nil {
			t.Fatalf("open the host on %s: %v", e, err)
		}
		cellT := c.T()
		cellT.Cleanup(func() {
			if err := h.Close(); err != nil {
				cellT.Errorf("close the host on %s: %v", e, err)
			}
		})
		d := h.Digest(t, "open", "after")
		if d.Head != 1 || d.Changesets != 1 || d.Receipts != 0 || d.Records != 1 {
			t.Fatalf("seeded store: head %d changesets %d receipts %d records %d; want 1, 1, 0, 1", d.Head, d.Changesets, d.Receipts, d.Records)
		}
	})

	c.Step("workload", func(t *testing.T) {
		worker := h.Credential(v1host.RoleWorker)
		for _, b := range workload() {
			label := "workload." + b.name
			before := h.Digest(t, label, "before")
			x := h.Client().Call(ctx, c, label, worker, "bead.create", map[string]any{"type": b.typ, "fields": map[string]any{"title": b.title}},
				v1host.Meta{Project: v1host.DefaultProject, IdempotencyKey: v1host.Key(c.ID() + "/" + label), Return: "full"})
			v1host.RequireOK(t, x)
			v1host.RequireWrite(t, label, before, h.Digest(t, label, "after"), v1host.WriteDelta{Head: 1, Receipts: 1, Records: 1})
			var commit struct {
				Results []struct {
					Ref struct {
						ID string `json:"id"`
					} `json:"ref"`
				} `json:"results"`
			}
			if err := x.DecodeResult(&commit); err != nil || len(commit.Results) != 1 || commit.Results[0].Ref.ID == "" {
				t.Fatalf("%s: %v", label, err)
			}
			ids[b.name] = commit.Results[0].Ref.ID
			created = append(created, commit.Results[0].Ref.ID)
		}
		c.Note("h2t-workload", map[string]any{"ids": ids, "order": created})
	})

	c.Step("grouped-unmarked", func(t *testing.T) {
		var x v1host.Exchange
		var err error
		zero(t, "grouped-unmarked", func() {
			_, x, err = v1host.Q6Grouped(ctx, h.Client(), c, "grouped-unmarked", h.Credential(v1host.RoleOwner), project)
		})
		if v1host.RefusalCode(err) != "invalid_params" || x.Error == nil || !strings.Contains(x.Error.Data.Hint, "groupByType") {
			t.Fatalf("groupByType on the unmarked host: %v; want invalid_params naming groupByType", err)
		}
	})

	c.Step("close", func(t *testing.T) {
		before := h.Digest(t, "close", "before")
		if err := h.Close(); err != nil {
			t.Fatal(err)
		}
		v1host.RequireZeroWrite(t, "close", before, h.Digest(t, "close", "closed"))
	})

	c.Step("migrate", func(t *testing.T) {
		// Protected host maintenance on the closed host's store: not a
		// public call. The migration runs on its own store handle and lease
		// and is bracketed by labelled readback digests.
		before := h.Digest(t, "migrate", "before")
		seal, err := migrate(ctx, e, candidateSource())
		if err != nil {
			t.Fatalf("protected typed-scope migration: %s", scrubbed(e, err))
		}
		migrated = h.Digest(t, "migrate", "after")
		if migrated.Head != before.Head+1 || migrated.Changesets != before.Changesets+1 || seal.Revision != migrated.Head {
			t.Fatalf("the migration moved head %d -> %d and changesets %d -> %d, sealed at revision %d; want one changeset",
				before.Head, migrated.Head, before.Changesets, migrated.Changesets, seal.Revision)
		}
		c.Note("protected-maintenance", map[string]any{
			"operation":              "scoperehearsal.MigrateFixture",
			"principal":              v1host.ConfigurationPrincipal(),
			"source":                 v1host.DefaultSourceID,
			"relation":               scopeRelation,
			"edge_kind":              scopeEdgeKind,
			"index":                  scopeIndex,
			"target":                 map[string]string{v1host.DefaultProject: scopeType + ":" + scopeID},
			"class":                  seal.Class,
			"revision":               seal.Revision,
			"plan_digest":            seal.PlanDigest,
			"mapping_digest":         seal.MappingDigest,
			"edges_digest":           seal.EdgesDigest,
			"target_ontology_digest": seal.TargetOntologyDigest,
			"head":                   []uint64{before.Head, migrated.Head},
			"records":                []int{before.Records, migrated.Records},
			"receipts":               []int{before.Receipts, migrated.Receipts},
			"changed_tables":         before.Changed(migrated),
		})
	})

	c.Step("reopen", func(t *testing.T) {
		// Cold reopen with the protected source bound for typed scope reads.
		source := h.SourceRef()
		h.Reopen(t, func(cfg *v1host.HostConfig) {
			cfg.Configure = func(config *authzrpc.Config) error {
				config.HistoricalOntology = service.StaticOntologySource(source)
				return nil
			}
		})
		v1host.RequireZeroWrite(t, "reopen", migrated, h.Digest(t, "reopen", "after"))
	})

	c.Step("grouped-scope", func(t *testing.T) {
		var count v1host.ReadyCount
		var err error
		zero(t, "grouped-scope", func() {
			count, _, err = v1host.Q6Grouped(ctx, h.Client(), c, "grouped-scope", h.Credential(v1host.RoleOwner), scoped)
		})
		want := map[string]int{"issue": 2, "defect": 1}
		if err != nil || count.Count != 3 || count.Groups == nil || !sameCounts(count.Groups.Counts, want) || count.AsOf.Revision != migrated.Head {
			t.Fatalf("the literal Q6 with _meta.scope: %+v %v; want count 3, groups %v at revision %d", count, err, want, migrated.Head)
		}
		c.Note("h2t-grouped", map[string]any{"count": count.Count, "groups": count.Groups.Counts, "keys": count.Groups.Keys, "revision": count.AsOf.Revision})
	})

	c.Step("page-scope", func(t *testing.T) {
		var page v1host.ReadyPage
		var err error
		zero(t, "page-scope", func() {
			page, _, err = v1host.Q4Page(ctx, h.Client(), c, "page-scope", h.Credential(v1host.RoleOwner), scoped, 10, "")
		})
		got, want := page.IDs(), slices.Clone(created)
		slices.Sort(got)
		slices.Sort(want)
		if err != nil || !slices.Equal(got, want) || page.NextCursor != "" {
			t.Fatalf("the Q4 page with _meta.scope: %v %v; want the workload %v", page.IDs(), err, created)
		}
		names := map[string]string{}
		for _, item := range page.Items {
			names[item.ID] = item.Name
		}
		c.Note("h2t-page", map[string]any{"order": page.IDs(), "names": names, "revision": page.AsOf.Revision})
	})

	c.Step("project-refused", func(t *testing.T) {
		owner := h.Credential(v1host.RoleOwner)
		hints := map[string]string{}
		zero(t, "project-refused", func() {
			x := h.Client().Call(ctx, c, "project-refused.ready", owner, "bead.ready", map[string]any{"limit": 10}, project)
			hints["bead.ready"] = v1host.RequireErrorCode(t, x, http.StatusOK, "scope_selector_removed").Data.Hint
			_, x, err := v1host.Q6Grouped(ctx, h.Client(), c, "project-refused.grouped", owner, project)
			if v1host.RefusalCode(err) != "scope_selector_removed" {
				t.Fatalf("the literal Q6 with _meta.project on the typed-scope host: %v; want scope_selector_removed", err)
			}
			hints["bead.ready groupByType"] = x.Error.Data.Hint
		})
		c.Note("h2t-project-refused", hints)
	})
}

// migrate runs scoperehearsal.MigrateFixture on its own store handle and
// lease (renewed in the background), mapping the host project to the
// collection scope, then releases the lease and closes the store.
func migrate(ctx context.Context, e v1host.Engine, candidate service.OntologySource) (scopemigration.Commitment, error) {
	body, err := json.Marshal(candidate)
	if err != nil {
		return scopemigration.Commitment{}, err
	}
	store, err := e.Open(ctx)
	if err != nil {
		return scopemigration.Commitment{}, err
	}
	defer store.Close()
	lease, err := store.Lease(ctx, "v1-typedscope-maintenance", driver.LeaseTTL)
	if err != nil {
		return scopemigration.Commitment{}, err
	}
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		ticker := time.NewTicker(driver.LeaseRenewEvery)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				_ = lease.Renew(ctx)
			}
		}
	}()
	seal, err := scoperehearsal.MigrateFixture(ctx, store, lease, v1host.DefaultSourceID, body, scopemigration.Config{
		Time: time.Now().UTC(), Principal: v1host.ConfigurationPrincipal(),
		Relation: scopeRelation, EdgeKind: scopeEdgeKind, TargetType: scopeType, SourceTypes: []string{"issue", "defect"},
		Properties: model.LinkProperties{"primary": json.RawMessage("true")},
		Targets:    map[string]scopemigration.Target{v1host.DefaultProject: {ID: scopeID}},
	})
	close(stop)
	wg.Wait()
	releaseCtx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if releaseErr := lease.Release(releaseCtx); err == nil && releaseErr != nil {
		err = releaseErr
	}
	return seal, err
}

// scrubbed is the text of err with the engine's DSN material removed.
func scrubbed(e v1host.Engine, err error) string {
	text := err.Error()
	for _, secret := range e.Secrets() {
		if len(secret) != 0 {
			text = strings.ReplaceAll(text, string(secret), "<redacted-dsn>")
		}
	}
	return text
}

// sameCounts reports whether got holds exactly the keys and counts of want.
func sameCounts(got, want map[string]int) bool {
	if len(got) != len(want) {
		return false
	}
	for k, v := range want {
		if n, ok := got[k]; !ok || n != v {
			return false
		}
	}
	return true
}
