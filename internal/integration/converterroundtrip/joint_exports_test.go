package converterroundtrip

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/plugins/authnapikey"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// Test exports let the external composition controls use the same strictly
// admitted archive and explicit plan without adding product fixture APIs.
func JointFixtureForTest(t *testing.T) []byte                    { return jointSourceFixture(t) }
func JointFixtureWithoutDependenciesForTest(t *testing.T) []byte { return jointSourceArchive(t, false) }
func NativeHistoryFixtureForTest(t *testing.T) []byte            { return mergedNativeHistory(t) }
func NativeTableHistoryFixtureForTest(t *testing.T) []byte       { return mergedNativeTableFixture(t) }
func NativeHistoryPlanForTest(t *testing.T, data []byte, store driver.Store, lease driver.ActiveLease) driver.SourcePlanePlanV1 {
	return nativeHistoryPlan(t, data, store, lease)
}
func JointProfileForTest(t *testing.T, data []byte, store driver.Store, lease driver.ActiveLease, owner model.PrincipalRef) driver.RestoreImportProfile {
	return jointOwnedProfile(t, data, jointProfile(t, data, store, lease), owner)
}
func JointPostgresDSNForTest(t *testing.T) string { return identityPostgresDSN(t) }
func JointHTTPForTest(t *testing.T, handler http.Handler, method string, key int, params map[string]any) []byte {
	return sourceHTTPTokenCall(t, handler, "", method, key, params, "").Result
}
func JointAuthenticatedGetForTest(t *testing.T, handler http.Handler, keys *authnapikey.Provider, actor model.PrincipalRef, ref model.Ref, wantCode string) []byte {
	t.Helper()
	return sourceHTTPCall(t, handler, keys, actor, "bead.get", 0, map[string]any{"id": ref}, wantCode).Result
}
func JointAssertSourceCommentForTest(t *testing.T, result []byte, p driver.RestoreImportProfile, report Report) {
	assertSourceCommentAttribution(t, result, p, report)
}

// JointSnapshotForNativeRestoreTest leaves one active item with an imported
// comment and one completed singleton whose alias is the next child of demo-8.
func JointSnapshotForNativeRestoreTest(t *testing.T) (driver.Store, driver.RestoreImportProfile, Report) {
	t.Helper()
	ctx := context.Background()
	store, lease, _ := openIdentityTarget(t, "sqlite")
	data := jointAllocatorFixture(t, []string{"demo-8.1"})
	profile, plan := jointUnboundProfileWithPlan(t, data, store, lease, func(plan *driver.SourcePlanePlanV1) {
		for i := range plan.Entities {
			e := &plan.Entities[i]
			if e.Source.ID != "demo-8.1" {
				continue
			}
			run := plan.Runs[0]
			run.Key, run.TargetID, run.Members = "terminal", "workflow:run/terminal", []driver.SourceEntityKey{e.Source}
			e.RunKey, e.TargetID = run.Key, "workflow:item/terminal"
			e.Route.ActiveTargetID, e.Route.DurableTargetID = e.TargetID, ""
			plan.Runs = append(plan.Runs, run)
		}
	})
	owner := model.PrincipalRef{Kind: "user", ID: "user:snapshot-import-owner"}
	profile.Admission.Actor = owner
	principal, err := json.Marshal(owner)
	if err != nil {
		t.Fatal(err)
	}
	plan.Principals[0].PrincipalJSON = principal
	profile, err = BindSourceImport(ctx, bytes.NewReader(data), profile, plan)
	if err != nil {
		t.Fatal(err)
	}
	report, err := RestoreImportWithLease(ctx, bytes.NewReader(data), store, lease, profile)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = report.Close() })
	_, server := sourcePublicService(t, store, lease, profile, report, &sourcePublicPolicy{})
	sourcePublicCall(t, server, owner, "bead.update", 901, map[string]any{"id": model.RefByID("demo-7", model.Natural64(0)), "fields": map[string]any{"title": "current snapshot item"}}, "")
	sourcePublicCall(t, server, owner, "bead.close", 902, map[string]any{"id": model.RefByID("demo-8.1", model.Natural64(0))}, "")
	return store, profile, report
}
