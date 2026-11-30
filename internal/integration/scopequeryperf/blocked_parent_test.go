package scopequeryperf_test

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/recordimage"
	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/plugins/workflow"
)

// Publish a link-only retained body and its inverse link index in the same
// changeset as the certificate. A current Link write also fills in Parent.
func (f *fixture) publishRetainedLink(t *testing.T, from, kind, to string) {
	t.Helper()
	record := f.current(t, ref(from))
	var doc recordimage.Document
	if err := json.Unmarshal(record.Body, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Parent != nil || len(doc.Links) != 0 {
		t.Fatalf("%s already has hierarchy or dependency facts", from)
	}
	head, err := storeMeta(t, f.store).Head.Uint64()
	if err != nil {
		t.Fatal(err)
	}
	doc.Revision = model.Natural64(head + 1)
	doc.Links = []recordimage.Link{{Kind: kind, To: ref(to)}}
	record.Body, err = doc.Body()
	if err != nil {
		t.Fatal(err)
	}
	if !f.publish(t, &record, lockedCheck{}).committed {
		t.Fatalf("%s link from %s to %s did not commit", kind, from, to)
	}
}

func TestScopedBlockedRetainedParents(t *testing.T) {
	for _, engine := range []string{"sqlite", "postgres"} {
		t.Run(engine, func(t *testing.T) {
			f, workflowID := openFixtureWithWorkflowMember(t, engine, 8, false)
			ctx := t.Context()
			scope := &service.ScopeSelector{Type: "collection", ID: "one-leaf"}
			child, grandchild, waiter := idFor("one", 1), idFor("one", 2), idFor("one", 3)
			parent, blocker := idFor("many", 1), idFor("many", 2)
			spawner, spawned := idFor("many", 3), idFor("many", 4)
			f.publishRetainedLink(t, parent, "blocks", blocker)
			f.publishRetainedLink(t, child, "parent-child", parent)
			f.publishRetainedLink(t, grandchild, "parent-child", child)
			f.publishRetainedLink(t, waiter, "waits-for", spawner)

			blocked := func(scope *service.ScopeSelector, filter *service.Filter, want ...string) []service.BlockedBead {
				t.Helper()
				route, err := f.service.ScopeProject(ctx, scope.ID)
				if err != nil {
					t.Fatal(err)
				}
				page, err := f.service.Blocked(ctx, actor, service.ReadyRequest{Project: route, Scope: scope, Filter: filter})
				if err != nil || page.Next != nil || page.WorkflowSnapshot == nil || page.ScopeCommitment == "" {
					t.Fatalf("scoped blocked page %+v, error %v", page, err)
				}
				if len(page.Items) != len(want) {
					t.Fatalf("blocked items %+v, want %v", page.Items, want)
				}
				for i, item := range page.Items {
					if item.Bead.ID != want[i] || !item.Bead.Blocked || item.BlockedByCount != 1 {
						t.Fatalf("blocked item %d = %+v, want %s with one reason", i, item, want[i])
					}
				}
				return page.Items
			}
			items := blocked(scope, nil, child, grandchild)
			for _, item := range []service.BlockedBead{items[0], blocked(scope, &service.Filter{Parent: parent}, child)[0]} {
				if !item.Bead.ParentHidden || item.Bead.Parent != "" || len(item.Bead.Links) != 0 ||
					item.HiddenBlockers != 1 || len(item.BlockedBy) != 0 {
					t.Fatalf("outside ordinary parent must count as a hidden reason: %+v", item)
				}
			}
			for _, item := range []service.BlockedBead{items[1], blocked(scope, &service.Filter{Parent: child}, grandchild)[0]} {
				if item.Bead.ParentHidden || item.Bead.Parent != child || len(item.Bead.Links) != 1 ||
					item.Bead.Links[0].To.ID != child || item.Bead.Links[0].Kind != "parent-child" ||
					item.HiddenBlockers != 0 || len(item.BlockedBy) != 1 || item.BlockedBy[0].ID != child {
					t.Fatalf("inherited reason must identify the selected parent: %+v", item)
				}
			}

			// The spawner and its only open child are both outside the selected
			// membership. Only the inverse legacy link can discover the child.
			f.publishRetainedLink(t, spawned, "parent-child", spawner)
			item := blocked(scope, nil, child, grandchild, waiter)[2]
			if item.HiddenBlockers != 1 || len(item.BlockedBy) != 0 || len(item.Bead.Links) != 0 {
				t.Fatalf("waiter exposed its outside spawner: %+v", item)
			}

			// The migrated ordinary example and workflow item belong to the
			// original collection. Their link-only hierarchy crosses both
			// storage planes before reaching the hidden, blocked parent.
			original := &service.ScopeSelector{Type: "collection", ID: "original-collection"}
			provider := f.stockWorkflow(t)
			linkParent := func(from, to, key string) {
				t.Helper()
				_, err := provider.Link(ctx, actor, workflow.LinkRequest{From: ref(from), To: ref(to), Kind: "parent-child"},
					model.WriteMeta{Method: "bead.link", Project: project, IdempotencyKey: key})
				if err != nil {
					t.Fatal(err)
				}
			}
			linkParent(workflowID, parent, "bef00000000000000000000000000002")
			linkParent("legacy-example", workflowID, "bef00000000000000000000000000003")
			f.publish(t, nil, lockedCheck{})
			workflowChild := blocked(original, &service.Filter{Resources: []string{workflowID}}, workflowID)[0]
			if !workflowChild.Bead.ParentHidden || workflowChild.Bead.Parent != "" || len(workflowChild.Bead.Links) != 0 ||
				workflowChild.HiddenBlockers != 1 || len(workflowChild.BlockedBy) != 0 {
				t.Fatalf("outside parent of a selected workflow child: %+v", workflowChild)
			}
			ordinaryChild := blocked(original, &service.Filter{Parent: workflowID}, "legacy-example")[0]
			if ordinaryChild.Bead.Parent != workflowID || ordinaryChild.Bead.ParentHidden || ordinaryChild.HiddenBlockers != 0 ||
				len(ordinaryChild.BlockedBy) != 1 || ordinaryChild.BlockedBy[0].ID != workflowID {
				t.Fatalf("selected workflow parent of an ordinary child: %+v", ordinaryChild)
			}

			// A second parent in a newly certified checkpoint must conflict
			// with the grandchild's ordinary retained parent.
			linkParent(grandchild, workflowID, "bef00000000000000000000000000004")
			f.publish(t, nil, lockedCheck{})
			page, err := f.service.Blocked(ctx, actor, service.ReadyRequest{Project: scope.ID, Scope: scope})
			var refused *model.Error
			if len(page.Items) != 0 || !errors.As(err, &refused) || refused.Data.Code != model.CodeUnsupported ||
				!strings.Contains(refused.Data.Hint, "conflicting scoped parent") {
				t.Fatalf("conflicting core and workflow parents: page=%+v, error=%v", page, err)
			}
		})
	}
}
