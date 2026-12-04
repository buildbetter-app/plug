package service

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/pipeline"
	"github.com/buildbetter-app/plugs/internal/storage/conformance"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

func TestEdition2GUpdateNormalizesOnlyExplicitNullableFields(t *testing.T) {
	f := newPureGFixture(t, `{
		"format": "plug.ontology/2",
		"statuses": {"active": {"name": "Active"}},
		"workflows": {"record": {"statuses": ["active"], "initial": "active"}},
		"types": {"record": {"name": "Record", "workflow": "record", "fields": {
			"title": {"type": "string"},
			"tags": {"type": "strings", "nullable": true, "null_normalization": "empty_list"},
			"note": {"type": "string"}
		}}}
	}`)

	ctx := context.Background()
	now := time.Date(2026, 7, 1, 10, 0, 0, 0, time.UTC)
	doc, err := json.Marshal(pipeline.Document{
		ID:        "g-null-normalization",
		Project:   "local",
		Type:      "record",
		CreatedAt: &now,
		Fields: map[string]any{
			"status": "active",
			"title":  "Seeded",
			"tags":   nil,
			"note":   "before",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conformance.Seed(ctx, f.store, f.lease, driver.ChangesetHeader{
		Time:      now,
		Principal: model.PrincipalRef{Kind: "anonymous", ID: "anonymous"},
	}, []conformance.FixtureChange{{
		Ref:  model.RefByID("g-null-normalization", model.Natural64(0)),
		Kind: "bead",
		Op:   model.OpCreate,
		Body: doc,
	}}); err != nil {
		t.Fatal(err)
	}

	ref := model.RefByID("g-null-normalization", model.Natural64(0))
	if _, err := f.svc.UpdateWithOutcome(ctx, anonymous, UpdateRequest{
		ID:     ref,
		Fields: map[string]any{"note": "after"},
	}, meta(t)); err != nil {
		t.Fatalf("unrelated update: %v", err)
	}
	got, err := f.svc.Get(ctx, anonymous, GetRequest{ID: ref})
	if err != nil {
		t.Fatal(err)
	}
	if tags, present := got.Bead.Fields["tags"]; !present || tags != nil {
		t.Fatalf("unrelated update rewrote persisted explicit null tags: present=%v value=%#v", present, tags)
	}

	if _, err := f.svc.UpdateWithOutcome(ctx, anonymous, UpdateRequest{
		ID:     ref,
		Fields: map[string]any{"tags": nil},
	}, meta(t)); err != nil {
		t.Fatalf("explicit nullable update: %v", err)
	}
	got, err = f.svc.Get(ctx, anonymous, GetRequest{ID: ref})
	if err != nil {
		t.Fatal(err)
	}
	if tags, ok := got.Bead.Fields["tags"].([]any); !ok || len(tags) != 0 {
		t.Fatalf("explicit null update was not normalized to empty list: %#v", got.Bead.Fields["tags"])
	}
}
