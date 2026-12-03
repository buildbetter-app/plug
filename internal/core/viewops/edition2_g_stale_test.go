package viewops

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/pipeline"
	"github.com/buildbetter-app/plugs/internal/storage/conformance"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/buildbetter-app/plugs/internal/storage/memory"
)

func TestEdition2GStaleViewOmittedEmptyAndExact(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 8, 1, 12, 0, 0, 0, time.UTC)
	oldTime := now.AddDate(0, 0, -20)
	freshTime := now.AddDate(0, 0, -2)

	// Build a pure Format-G catalog with renamed statuses and state_sets ready/started/terminal.
	envJSON := `{
		"format": "plug.ontology/2",
		"base": {
			"format": "plug.ontology/2",
			"statuses": {
				"queued": {"name": "Queued"},
				"working": {"name": "Working"},
				"finished": {"name": "Finished"}
			},
			"workflows": {
				"job": {
					"statuses": ["queued", "working", "finished"],
					"initial": "queued",
					"state_sets": {
						"ready": ["queued"],
						"started": ["working"],
						"terminal": ["finished"]
					}
				}
			},
			"types": {
				"job": {"name": "Job", "workflow": "job", "fields": {"title": {"type": "string"}}}
			}
		}
	}`
	store := memory.New()
	lease, err := store.Lease(ctx, "viewops-g-stale", 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	mkBody := func(id, status string) json.RawMessage {
		raw, err := json.Marshal(pipeline.Document{
			ID: id, Project: "local", Type: "job", CreatedAt: &oldTime,
			Fields: map[string]any{"title": id, "status": status},
		})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	if _, err := conformance.Seed(ctx, store, lease, driver.ChangesetHeader{Time: oldTime}, []conformance.FixtureChange{
		{Ref: model.RefByID("ontology/g", "0"), Kind: "ontology", Op: model.OpCreate, Body: json.RawMessage(envJSON)},
		{Ref: model.RefByID("job-queued", "0"), Kind: "bead", Op: model.OpCreate, Body: mkBody("job-queued", "queued")},
		{Ref: model.RefByID("job-working", "0"), Kind: "bead", Op: model.OpCreate, Body: mkBody("job-working", "working")},
		{Ref: model.RefByID("job-finished", "0"), Kind: "bead", Op: model.OpCreate, Body: mkBody("job-finished", "finished")},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := conformance.Seed(ctx, store, lease, driver.ChangesetHeader{Time: freshTime}, []conformance.FixtureChange{
		{Ref: model.RefByID("job-fresh", "0"), Kind: "bead", Op: model.OpCreate, Body: mkBody("job-fresh", "queued")},
	}); err != nil {
		t.Fatal(err)
	}

	meta, err := store.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := store.Read(ctx, driver.View{Incarnation: meta.Incarnation, At: &meta.Head})
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()

	// Seed viewops Service with real OntologySource pointing to stored Format-G ontology/g.
	svc := &Service{cfg: Config{
		Now:            func() time.Time { return now },
		OntologySource: func(string) (model.Ref, error) { return model.RefByID("ontology/g", "0"), nil },
	}}
	var all []stored
	page, err := reader.Query(ctx, driver.Query{Filter: map[string]any{"kind": "bead"}, Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	for _, rec := range page.Items {
		doc, err := pipeline.DecodeDocument(rec.Body)
		if err != nil {
			t.Fatal(err)
		}
		all = append(all, stored{record: rec, doc: doc})
	}
	cutoff := now.AddDate(0, 0, -10)
	contracts := svc.contracts(ctx, reader, nil)

	// 1. Omitted status -> ready + started (job-queued, job-working; NOT job-finished or job-fresh).
	omitted, err := svc.staleCandidates(ctx, reader, contracts, all, StaleFilter{Days: 10}, cutoff)
	if err != nil {
		t.Fatalf("omitted stale: %v", err)
	}
	if len(omitted) != 2 {
		t.Fatalf("omitted stale expected 2 rows (queued+working), got %d", len(omitted))
	}

	// 2. Explicit empty status "" -> matches NONE!
	empty := ""
	none, err := svc.staleCandidates(ctx, reader, contracts, all, StaleFilter{Days: 10, Status: &empty}, cutoff)
	if err != nil {
		t.Fatalf("empty status stale: %v", err)
	}
	if len(none) != 0 {
		t.Fatalf("explicit empty stale status expected 0 rows, got %d", len(none))
	}

	// 3. Exact status "finished" -> matches ONLY job-finished!
	exact := "finished"
	gotExact, err := svc.staleCandidates(ctx, reader, contracts, all, StaleFilter{Days: 10, Status: &exact}, cutoff)
	if err != nil {
		t.Fatalf("exact status stale: %v", err)
	}
	if len(gotExact) != 1 || gotExact[0].doc.ID != "job-finished" {
		t.Fatalf("exact status stale expected [job-finished], got %+v", gotExact)
	}
}
