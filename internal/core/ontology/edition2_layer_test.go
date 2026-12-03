package ontology

import (
	"testing"

	"github.com/buildbetter-app/plugs/internal/core/ontology/edition2"
)

// v1Layer mirrors the committed V1 extension document's structure. The
// compiler package owns decoding; this test pins only the projection rules.
func v1Layer() *edition2.Catalog {
	return &edition2.Catalog{
		Format: edition2.Format,
		Statuses: map[string]edition2.Status{
			"draft": {Key: "draft", Name: "Draft"}, "published": {Key: "published", Name: "Published"},
			"staged": {Key: "staged", Name: "Staged"}, "shipped": {Key: "shipped", Name: "Shipped"},
			"pending": {Key: "pending", Name: "Pending"}, "accepted": {Key: "accepted", Name: "Accepted"}, "declined": {Key: "declined", Name: "Declined"},
		},
		Workflows: map[string]edition2.Workflow{
			"editorial": {Key: "editorial", Statuses: []string{"draft", "published"}, Initial: "draft", Actions: map[string]edition2.Action{
				"publish": {Key: "publish", Workflow: "editorial", From: []string{"draft"}, Targets: []string{"published"}, Default: "published", Guards: []string{"brief_text_approved"}}}},
			"shipment": {Key: "shipment", Statuses: []string{"staged", "shipped"}, Initial: "staged", Actions: map[string]edition2.Action{
				"deploy": {Key: "deploy", Workflow: "shipment", From: []string{"staged"}, Targets: []string{"shipped"}, Default: "shipped",
					Obligation: &edition2.Obligation{Policy: "deploy_review", Gate: edition2.GateBinding{Relation: "review_gate"}, WorkloadFields: []string{"artifact_digest"}, GateType: "review"}}}},
			"assessment": {Key: "assessment", Statuses: []string{"pending", "accepted", "declined"}, Initial: "pending", Actions: map[string]edition2.Action{
				"authorize_release": {Key: "authorize_release", Workflow: "assessment", From: []string{"pending"}, Targets: []string{"accepted"}, Default: "accepted"},
				"reject_release":    {Key: "reject_release", Workflow: "assessment", From: []string{"pending"}, Targets: []string{"declined"}, Default: "declined"}}},
		},
		Types: map[string]edition2.Type{
			"brief":   {Key: "brief", Name: "Brief", Workflow: "editorial", Fields: map[string]edition2.Field{"approved_text": {Key: "approved_text", Kind: edition2.KindBoolean, Write: edition2.WriteOrdinary}}},
			"release": {Key: "release", Name: "Release", Workflow: "shipment", Fields: map[string]edition2.Field{"artifact_digest": {Key: "artifact_digest", Kind: edition2.KindString, Required: true, Write: edition2.WriteCreateOnly}}},
			"review":  {Key: "review", Name: "Review", Workflow: "assessment", AttestationPolicy: "deploy_review"},
		},
		Policies: map[string]edition2.Policy{"deploy_review": {Key: "deploy_review", OnSuccess: "authorize_release", OnFailure: "reject_release", Disclosure: "visible_summary"}},
	}
}

func TestEdition2ProjectionCompilesAndAttaches(t *testing.T) {
	layer := v1Layer()
	doc, err := MergeEdition2Projection(DefaultDocument(), layer)
	if err != nil {
		t.Fatal(err)
	}
	if doc.Statuses["declined"].Outcome != Failure || doc.Statuses["accepted"].Outcome != Success || doc.Statuses["draft"].Category != Unstarted {
		t.Fatalf("projected statuses %#v", doc.Statuses)
	}
	if doc.Types["review"].Fields[Edition2CoreNameField].Type != "string" || doc.Types["brief"].Fields["approved_text"].Type != "boolean" {
		t.Fatalf("projected fields %#v", doc.Types)
	}
	if doc.Workflows["assessment"].Slots[Fail] != "declined" || doc.Workflows["editorial"].Slots[Close] != "published" {
		t.Fatalf("projected slots %#v", doc.Workflows)
	}
	snapshot, problems := Compile(doc, nil, nil)
	if len(problems) != 0 {
		t.Fatalf("edition-1 compile problems: %#v", problems)
	}
	layered, problems := snapshot.WithEdition2(layer)
	if len(problems) != 0 {
		t.Fatalf("attach problems: %#v", problems)
	}
	effective := layered.Effective("any-project")
	if effective.Edition2() != layer || !effective.Edition2Owns("brief") || effective.Edition2Owns("issue") {
		t.Fatal("layer not attached")
	}
	if !effective.ForRuntime().Edition2Owns("release") {
		t.Fatal("layer lost by the runtime contract view")
	}
	if snapshot.Effective("").Edition2() != nil {
		t.Fatal("attach mutated the original snapshot")
	}
	if _, err := MergeEdition2Projection(doc, layer); err == nil {
		t.Fatal("colliding projection admitted")
	}
	drift := v1Layer()
	flow := drift.Workflows["editorial"]
	flow.Statuses = []string{"published", "draft"}
	drift.Workflows["editorial"] = flow
	if _, problems := snapshot.WithEdition2(drift); len(problems) == 0 {
		t.Fatal("drifted layer admitted")
	}
}
