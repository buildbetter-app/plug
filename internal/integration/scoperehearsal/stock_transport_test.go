package scoperehearsal

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/api/wire"
	"github.com/buildbetter-app/plugs/internal/cli"
	"github.com/buildbetter-app/plugs/internal/client"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/ontologyops"
	"github.com/buildbetter-app/plugs/internal/core/pipeline"
	"github.com/buildbetter-app/plugs/internal/core/recordimage"
	"github.com/buildbetter-app/plugs/internal/core/scopeclosure"
	"github.com/buildbetter-app/plugs/internal/core/scopecoverage"
	"github.com/buildbetter-app/plugs/internal/core/scopemigration"
	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/internal/plugins/authnapikey"
	"github.com/buildbetter-app/plugs/internal/server/authn"
	"github.com/buildbetter-app/plugs/internal/server/collab"
	"github.com/buildbetter-app/plugs/internal/server/composition"
	"github.com/buildbetter-app/plugs/internal/server/pluginhost"
	"github.com/buildbetter-app/plugs/internal/server/rpc"
	"github.com/buildbetter-app/plugs/internal/server/transport/inprocess"
	"github.com/buildbetter-app/plugs/internal/server/watch"
	"github.com/buildbetter-app/plugs/internal/storage/conformance"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/buildbetter-app/plugs/plugins/workflow"
)

func TestStockServerRefusesTransportConfigurationBeforeOpeningLedger(t *testing.T) {
	binary := filepath.Join(os.Getenv("TEST_SRCDIR"), os.Getenv("TEST_WORKSPACE"), os.Getenv("PLUG_BINARY"))
	for _, tc := range []struct{ name, config, reason string }{
		{"certificate", "tls.cert_file: server.pem", "unsupported config key \"tls.cert_file\""},
		{"private_key", "tls.key_file: server.key", "unsupported config key \"tls.key_file\""},
		{"tls_section", "tls:\n  cert_file: server.pem\n  key_file: server.key", "unsupported config section \"tls\""},
		{"oidc_settings", "auth:\n  mode: authenticated\n  oidc_file: provider.json", "unsupported config key \"auth.oidc_file\""},
		{"authenticated_mode", "auth.mode: authenticated", "requires an authentication provider"},
		{"non_loopback", "auth.mode: anonymous", "anonymous server must bind a loopback address"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			configDir := filepath.Join(dir, ".plug")
			if err := os.Mkdir(configDir, 0700); err != nil {
				t.Fatal(err)
			}
			db := filepath.Join(dir, "ledger.db")
			config := "driver: sqlite\ndsn: " + db + "\nlisten: 192.0.2.1:0\nauthority: plug.example.test\n" + tc.config + "\n"
			if err := os.WriteFile(filepath.Join(configDir, "config.yaml"), []byte(config), 0600); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, binary, "server")
			cmd.Dir = dir
			output, err := cmd.CombinedOutput()
			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.ExitCode() != 2 || !strings.Contains(string(output), tc.reason) {
				t.Fatalf("stock config admission: %s (exit %v), want %s", output, err, tc.reason)
			}
			if _, err := os.Stat(db); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("database touched during config refusal: %v", err)
			}
		})
	}
}

// Slice 6 keeps the installed certificate usable across ordinary, workflow,
// and receipt-only writes, including a cold SQLite reopen.
func TestStockColdStartAfterMarkedWritesKeepsCurrentScopeCoverage(t *testing.T) {
	ctx := t.Context()
	path, proof, _ := migratedShadow(t, 1, func(source *ontology.Source) {
		wf := source.Base.Workflows["issue"]
		wf.Transitions = []ontology.Rule{{From: []string{"todo"}, To: "done", Guards: []ontology.Guard{{Kind: ontology.NoOpenChildren}, {Kind: ontology.NoOpenBlockers}, {Kind: ontology.Permission}}}}
		source.Base.Workflows["issue"] = wf
		relation := source.Base.ScopeRelations["assigned"]
		relation.SourceTypes = append(relation.SourceTypes, "team")
		relation.Membership.Active.Min = 0
		relation.Membership.Predicates[0].Min = 0
		relation.Membership.AllowNestedScopes = true
		relation.Membership.Overlay = ontology.ScopeOverlay{Mode: ontology.ScopeOverlayAllAgree}
		source.Base.ScopeRelations["assigned"] = relation
		kind := source.Base.EdgeKinds["attachment"]
		kind.Indexes = []ontology.EdgePropertyIndex{{Name: "primary", Property: "primary"}}
		source.Base.EdgeKinds["attachment"] = kind
	})
	member := model.RefByID("task-1", model.Natural64(0))
	allowed := model.PrincipalRef{Kind: "user", ID: "user:fixture"}
	var committed model.Revision
	hasNestedMember := func(row scopeclosure.Row) bool {
		return row.Relation == "assigned" && row.Ancestor == "scope-old" && row.Member == "task-1" && row.Depth == 2
	}
	func() {
		store := openSQLite(t, path)
		defer store.Close()
		lease, err := store.Lease(ctx, "marked-restart", driver.LeaseTTL)
		if err != nil {
			t.Fatal(err)
		}
		defer lease.Release(ctx)
		installed := identityOntology(t, store)
		var svc *service.Service
		admission := func(ctx context.Context) (*workflow.ScopeSourceAdmission, error) {
			return svc.ScopeSourceAdmission(ctx)
		}
		opts := append(service.NodeIdentityOptions(store, nil), pipeline.WithOntology(installed),
			pipeline.WithCoverageRefresh(func(ctx context.Context, base driver.CoreSnapshotExpectation, changes []driver.Record, mutation *driver.CheckpointMutation) (*scopecoverage.Publication, error) {
				return scopemigration.PrepareCoverageRefresh(ctx, store, base, changes, mutation, admission)
			}),
		)
		writer := pipeline.New(store, lease, opts...)
		cp, err := driver.RequireWorkflowCheckpointStore(store, lease)
		if err != nil {
			t.Fatal(err)
		}
		state, err := pluginhost.NewWorkflowRuntimeState(cp, lease)
		if err != nil {
			t.Fatal(err)
		}
		provider, err := workflow.New(state)
		if err != nil {
			t.Fatal(err)
		}
		provider.WithIdentity(workflow.Alias, "default", proof.Commitment.Pins.Incarnation)
		svc = service.New(store, lease, writer, service.WithOntology(installed), service.WithWorkflow(provider))
		principal := allowed
		meta := model.WriteMeta{Project: "Current", IdempotencyKey: strings.Repeat("a", 32)}
		checkClosure := func(r driver.Reader, published model.Revision, generation uint64, membership func(scopeclosure.Row) bool) {
			t.Helper()
			at := *r.Snapshot().At
			source, err := r.Get(ctx, []model.Ref{model.RefByID("ontology/test", model.Natural64(0))})
			if err != nil || len(source) != 1 {
				t.Fatalf("ontology source at %s: %v", at, err)
			}
			authored, err := service.DecodeOntologySource(source[0].Body)
			if err != nil {
				t.Fatal(err)
			}
			compiled, problems := service.CompileStoredOntology(ctx, r, source[0], authored)
			if len(problems) != 0 {
				t.Fatalf("CompileStoredOntology at %s: %+v", at, problems)
			}
			image, err := scopecoverage.ReadClosure(ctx, r, source[0], compiled, "")
			if err != nil || image.Binding.WorkflowGeneration != generation || image.Binding.Revision != published ||
				!slices.ContainsFunc(image.Rows, membership) {
				t.Fatalf("current closure at %s from publication %s: %+v, %v", at, published, image, err)
			}
		}
		// Exercise the original cutover before publishing the nested fixture.
		cutover := model.Natural64(proof.Commitment.Revision)
		initial, err := cp.LoadCheckpoint(ctx, driver.SourcePlaneWorkflowNamespaceV1)
		if err != nil {
			t.Fatal(err)
		}
		firstReceipt := model.WriteMeta{Method: "bead.claimNext", Project: meta.Project, IdempotencyKey: strings.Repeat("2", 32)}
		if _, found, replayed, err := provider.ClaimNext(ctx, principal, meta.Project, []string{"issue"}, firstReceipt); err != nil || found || replayed {
			t.Fatalf("receipt-only write at cutover: found=%v replayed=%v err=%v", found, replayed, err)
		}
		withReceipt, err := cp.LoadCheckpoint(ctx, driver.SourcePlaneWorkflowNamespaceV1)
		if err != nil || !driver.WorkflowReceiptOnly(initial, withReceipt) {
			t.Fatalf("initial workflow advance was not receipt-only: %v", err)
		}
		firstEdit := model.WriteMeta{Method: "bead.update", Project: meta.Project, IdempotencyKey: strings.Repeat("3", 32)}
		titleEdit, err := svc.Update(ctx, principal, service.UpdateRequest{ID: member, Fields: map[string]any{"title": "First edit after cutover"}}, firstEdit)
		if err != nil || titleEdit.Revision != model.Natural64(proof.Commitment.Revision+1) {
			t.Fatalf("first edit after cutover: %+v, %v", titleEdit, err)
		}
		func() {
			r, err := store.Read(ctx, driver.View{Incarnation: proof.Commitment.Pins.Incarnation})
			if err != nil {
				t.Fatal(err)
			}
			defer r.Close()
			checkClosure(r, cutover, initial.Generation, func(row scopeclosure.Row) bool {
				return row.Relation == "assigned" && row.Ancestor == "scope-now" && row.Member == member.ID && row.Depth == 1
			})
		}()

		publishNestedRestartScope(t, store, lease)
		created, err := svc.Create(ctx, principal, service.CreateRequest{Type: "team", Name: "Restart fixture"}, meta)
		if err != nil || len(created.Results) != 1 {
			t.Fatalf("ordinary write: %+v, %v", created, err)
		}
		before, err := cp.LoadCheckpoint(ctx, driver.SourcePlaneWorkflowNamespaceV1)
		if err != nil {
			t.Fatal(err)
		}
		func() {
			r, err := store.Read(ctx, driver.View{Incarnation: proof.Commitment.Pins.Incarnation})
			if err != nil {
				t.Fatal(err)
			}
			defer r.Close()
			if *r.Snapshot().At != created.Revision {
				t.Fatalf("ordinary endpoint create head: %s, want %s", *r.Snapshot().At, created.Revision)
			}
			checkClosure(r, created.Revision, before.Generation, hasNestedMember)
		}()
		closeHead := driver.CoreSnapshotExpectation{
			StoreID: driver.StoreID(proof.Commitment.Pins.StoreID), Incarnation: proof.Commitment.Pins.Incarnation, Head: created.Revision,
		}
		_, _, observed, err := provider.OrdinaryCloseSnapshotAt(ctx, principal, []string{member.ID}, meta, closeHead)
		if err != nil || observed.Key != driver.SourcePlaneWorkflowNamespaceV1 || observed.Expected != before.Generation {
			t.Fatalf("host-backed ordinary close observation: %+v, %v", observed, err)
		}
		checkWorkflowPublication := func(before driver.Checkpoint, from *model.Ref, linked bool) driver.Checkpoint {
			t.Helper()
			after, err := cp.LoadCheckpoint(ctx, driver.SourcePlaneWorkflowNamespaceV1)
			if err != nil || after.Generation != before.Generation+1 {
				t.Fatalf("workflow generation %d -> %d: %v", before.Generation, after.Generation, err)
			}
			r, err := store.Read(ctx, driver.View{Incarnation: proof.Commitment.Pins.Incarnation})
			if err != nil {
				t.Fatal(err)
			}
			defer r.Close()
			index := r.(driver.EdgePropertyIndexReader)
			digest := proof.Commitment.Pins.OntologyDigest
			cert, err := index.EdgePropertyCoverage(ctx, digest)
			if err != nil || cert.Generation != *r.Snapshot().At || cert.ProviderGenerations[driver.SourcePlaneWorkflowNamespaceV1] != after.Generation {
				t.Fatalf("workflow publication missing current property certificate: %+v, %v", cert, err)
			}
			if from != nil {
				matches, more, err := index.LookupEdgeProperty(ctx, driver.EdgePropertyQuery{
					OntologyDigest: digest, Kind: "attachment", Index: "primary", Source: from,
					Properties: model.LinkProperties{"primary": json.RawMessage("true")}, Limit: 1,
				})
				want := 0
				if linked {
					want = 1
				}
				if err != nil || more || len(matches) != want || linked && matches[0].Target.ID != member.ID {
					t.Fatalf("workflow link needs fresh index facts: %+v, more=%v, %v", matches, more, err)
				}
			}
			checkClosure(r, cert.Generation, after.Generation, hasNestedMember)
			return after
		}
		meta.Method, meta.IdempotencyKey = "x.workflow.invoke", strings.Repeat("b", 32)
		req := workflow.InvokeRequest{Mode: "ephemeral", Template: "restart", Project: meta.Project, Checklist: []workflow.ChecklistItem{{Label: "one", Title: "Workflow task", Type: "team"}}}
		issued, err := provider.Invoke(ctx, principal, req, meta)
		if err != nil || len(issued.Items) != 1 {
			t.Fatalf("workflow write: %+v, %v", issued, err)
		}
		after := checkWorkflowPublication(before, nil, false)
		itemRef := model.RefByID(issued.Items[0].ID, model.Natural64(0))
		updateMeta := model.WriteMeta{Method: "bead.update", Project: meta.Project, IdempotencyKey: strings.Repeat("e", 32)}
		if _, err := provider.Update(ctx, principal, itemRef, map[string]any{"title": "Workflow task edited"}, updateMeta); err != nil {
			t.Fatalf("workflow update: %v", err)
		}
		after = checkWorkflowPublication(after, nil, false)
		linkMeta := model.WriteMeta{Method: "bead.link", Project: meta.Project, IdempotencyKey: strings.Repeat("f", 32)}
		link := workflow.LinkRequest{From: itemRef, To: member, Kind: "attachment", Properties: model.LinkProperties{"primary": []byte("true")}}
		if _, err := provider.Link(ctx, principal, link, linkMeta); err != nil {
			t.Fatalf("workflow link: %v", err)
		}
		after = checkWorkflowPublication(after, &itemRef, true)
		unlinkMeta := model.WriteMeta{Method: "bead.unlink", Project: meta.Project, IdempotencyKey: strings.Repeat("1", 32)}
		unlink := link
		unlink.Properties = nil
		if _, err := provider.Unlink(ctx, principal, unlink, unlinkMeta); err != nil {
			t.Fatalf("workflow unlink: %v", err)
		}
		beforeReceipt := checkWorkflowPublication(after, &itemRef, false)
		// Exercise the receipt-only CAS before a member edit through the same
		// service writer that owns ordinary publication.
		receiptHead, err := store.Meta(ctx)
		if err != nil {
			t.Fatal(err)
		}
		emptyMeta := model.WriteMeta{Method: "bead.claimNext", Project: meta.Project, IdempotencyKey: strings.Repeat("c", 32)}
		if _, found, replayed, err := provider.ClaimNext(ctx, principal, meta.Project, []string{"issue"}, emptyMeta); err != nil || found || replayed {
			t.Fatalf("receipt-only workflow write: found=%v err=%v", found, err)
		}
		afterReceipt, err := cp.LoadCheckpoint(ctx, driver.SourcePlaneWorkflowNamespaceV1)
		if err != nil || !driver.WorkflowReceiptOnly(beforeReceipt, afterReceipt) {
			t.Fatalf("claimNext did not publish only a receipt: %v", err)
		}
		if info, err := store.Meta(ctx); err != nil || info.Head != receiptHead.Head {
			t.Fatalf("receipt-only write advanced graph head: %+v, %v", info, err)
		}
		editMeta := model.WriteMeta{Method: "bead.update", Project: meta.Project, IdempotencyKey: strings.Repeat("d", 32)}
		edit, err := svc.Update(ctx, principal, service.UpdateRequest{ID: member, Fields: map[string]any{"title": "Restart fixture edited"}}, editMeta)
		if err != nil {
			t.Fatalf("member edit after receipt-only write: %v", err)
		}
		info, err := store.Meta(ctx)
		if err != nil || info.Head != edit.Revision || info.Head == receiptHead.Head {
			t.Fatalf("missing graph publication after member edit: %v, %v", info.Head, err)
		}
		probe := &checkpointPayloadReads{}
		measured := driver.WithReadWorkObserver(ctx, probe)
		closeHead.Head = info.Head
		if _, _, _, err := provider.OrdinaryCloseSnapshotAt(measured, principal, []string{member.ID}, meta, closeHead); err != nil || probe.Load() == 0 {
			t.Fatalf("prime close cache from generation %d: reads=%d err=%v", afterReceipt.Generation, probe.Load(), err)
		}
		probe.Store(0)
		closeMeta := model.WriteMeta{Project: meta.Project, IdempotencyKey: strings.Repeat("4", 32)}
		closed, err := svc.Close(measured, principal, service.CloseRequest{ID: member}, closeMeta)
		if err != nil || closed.Revision == info.Head || probe.Load() != 0 {
			t.Fatalf("warm ordinary close: revision=%s payload reads=%d err=%v", closed.Revision, probe.Load(), err)
		}
		committed = closed.Revision
		r, err := store.Read(ctx, driver.View{Incarnation: info.Incarnation})
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		if *r.Snapshot().At != committed {
			t.Fatalf("warm close head=%s want %s", *r.Snapshot().At, committed)
		}
		checkClosure(r, receiptHead.Head, beforeReceipt.Generation, hasNestedMember)
		checkClosedStatus(t, ctx, r, member, "done")
	}()
	reopened := openSQLite(t, path)
	defer reopened.Close()
	meta, err := reopened.Meta(ctx)
	if err != nil || meta.Head != committed || meta.Incarnation != proof.Commitment.Pins.Incarnation {
		t.Fatalf("cold reopen changed ledger: %+v, %v", meta, err)
	}
	reader, err := reopened.Read(ctx, driver.View{Incarnation: meta.Incarnation, At: &meta.Head})
	if err != nil {
		t.Fatal(err)
	}
	rows, err := reader.Get(ctx, []model.Ref{model.RefByID("ontology/test", model.Natural64(0))})
	if err != nil || len(rows) != 1 {
		reader.Close()
		t.Fatalf("reopened ontology source: %+v, %v", rows, err)
	}
	source, err := service.DecodeOntologySource(rows[0].Body)
	if err != nil {
		reader.Close()
		t.Fatal(err)
	}
	compiled, problems := service.CompileStoredOntology(ctx, reader, rows[0], source)
	if len(problems) != 0 {
		reader.Close()
		t.Fatalf("cold CompileStoredOntology problems: %+v", problems)
	}
	image, err := scopecoverage.ReadClosure(ctx, reader, rows[0], compiled, "")
	if err != nil || !slices.ContainsFunc(image.Rows, hasNestedMember) {
		reader.Close()
		t.Fatalf("missing nested scope after cold start: %+v, %v", image, err)
	}
	bounded, err := scopecoverage.ReadClosureBounded(ctx, reader, rows[0], compiled, "", "assigned", "scope-old", scopeclosure.DefaultLimits())
	if err != nil || bounded.Binding != image.Binding || !slices.ContainsFunc(bounded.Rows, hasNestedMember) {
		reader.Close()
		t.Fatalf("missing bounded nested scope after cold start: %+v, %v", bounded, err)
	}
	if err := reader.Close(); err != nil {
		t.Fatal(err)
	}

	keys := authnapikey.New(authnapikey.Config{})
	denied := model.PrincipalRef{Kind: "user", ID: "user:denied"}
	allowedKey, err := keys.Issue(allowed, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	deniedKey, err := keys.Issue(denied, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	var deniedAtHead atomic.Bool
	runtime, err := composition.Open(ctx, composition.Config{
		Driver: "sqlite", DSN: path, Project: "Current", Authority: "plug.example.test", AuthMode: "authenticated",
		Auth: authn.Config{Provider: keys}, Ontology: &composition.OntologyConfig{Source: service.StaticOntologySource(model.RefByID("ontology/test", model.Natural64(0)))},
		NodeReadAccess: func(_ context.Context, caller model.PrincipalRef, current driver.Reader, ref model.Ref) error {
			if at := current.Snapshot().At; at != nil && *at == committed && ref.ID == member.ID {
				if caller.Kind == allowed.Kind && caller.ID == allowed.ID {
					return nil
				}
				if caller.Kind == denied.Kind && caller.ID == denied.ID {
					deniedAtHead.Store(true)
				}
			}
			return &model.Error{Data: model.ErrorData{Code: "forbidden"}}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer runtime.Close(context.Background())
	rpcServer := httptest.NewServer(runtime.HTTPHandler)
	defer rpcServer.Close()
	allowedTransport, err := client.NewHTTP(client.HTTPConfig{Server: rpcServer.URL, Token: allowedKey.Token})
	if err != nil {
		t.Fatal(err)
	}
	defer allowedTransport.Close()
	allowedClient, err := client.New(allowedTransport, "", "cold-allowed")
	if err != nil {
		t.Fatal(err)
	}
	if reply, err := allowedClient.Call(ctx, "bead.get", map[string]any{"id": model.NodeRefByID(member.ID)}, ""); err != nil || !bytes.Contains(reply.JSON, []byte("Restart fixture edited")) {
		t.Fatalf("allowed reopened point read: %s %v", reply.JSON, err)
	}
	deniedTransport, err := client.NewHTTP(client.HTTPConfig{Server: rpcServer.URL, Token: deniedKey.Token})
	if err != nil {
		t.Fatal(err)
	}
	defer deniedTransport.Close()
	deniedClient, err := client.New(deniedTransport, "", "cold-denied")
	if err != nil {
		t.Fatal(err)
	}
	reply, err := deniedClient.Call(ctx, "bead.get", map[string]any{"id": model.NodeRefByID(member.ID)}, "")
	var denial *wire.Error
	if !errors.As(err, &denial) || denial.Data.Code != "not_found" || len(reply.JSON) != 0 || !deniedAtHead.Load() {
		t.Fatalf("denied reopened point read: checked at head=%v reply=%s err=%v", deniedAtHead.Load(), reply.JSON, err)
	}
}

type checkpointPayloadReads struct{ atomic.Int64 }

func (p *checkpointPayloadReads) ObserveReadWork(kind driver.ReadWorkKind, n int64) {
	if kind == driver.ReadWorkflowCheckpointPayloads {
		p.Add(n)
	}
}

func checkClosedStatus(t *testing.T, ctx context.Context, r driver.Reader, member model.Ref, want string) {
	t.Helper()
	rows, err := r.Get(ctx, []model.Ref{member})
	if err != nil || len(rows) != 1 {
		t.Fatalf("closed member: %v, %v", rows, err)
	}
	doc, err := pipeline.DecodeDocument(rows[0].Body)
	if err != nil || doc.Status != want {
		t.Fatalf("closed member status: %q, %v", doc.Status, err)
	}
}

func publishNestedRestartScope(t *testing.T, store driver.Store, lease driver.ActiveLease) {
	t.Helper()
	ctx := t.Context()
	meta, err := store.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	n, err := meta.Head.Uint64()
	if err != nil {
		t.Fatal(err)
	}
	row := driver.Record{Kind: "edge", Ref: model.RefByID("edge/nested-restart", model.Natural64(0)), Body: testJSON(t, scopemigration.Edge{
		Kind: "attachment", Relation: "assigned", Revision: n + 1,
		Source:     scopemigration.NodeRef{ID: "scope-now", Type: "team"},
		Target:     scopemigration.NodeRef{ID: "scope-old", Type: "team"},
		Properties: model.LinkProperties{"primary": json.RawMessage("true")},
	})}
	base := driver.CoreSnapshotExpectation{StoreID: meta.StoreID, Incarnation: meta.Incarnation, Head: meta.Head}
	publication, err := scopemigration.PrepareCoverageRefresh(ctx, store, base, []driver.Record{row}, nil, nil)
	if err != nil || publication == nil {
		t.Fatalf("prepare nested scope refresh: %v", err)
	}
	keys := driver.ProviderIdentityLocks(nil, append(publication.Locks(), driver.LockKey{Kind: driver.LockRecord, Ref: &row.Ref})...)
	requests := make(driver.LockSet, len(keys))
	for i, key := range keys {
		requests[i] = driver.LockRequest{Key: key, Mode: driver.LockUpdate}
	}
	tx, err := store.Write(ctx, lease)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Close()
	if _, err := tx.Lock(ctx, requests); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Head(ctx); err != nil {
		t.Fatal(err)
	}
	if err := tx.Put(ctx, row); err != nil {
		t.Fatal(err)
	}
	if err := publication.Stage(ctx, tx); err != nil {
		t.Fatal(err)
	}
	if err := tx.BumpSentinels(ctx, []driver.Sentinel{driver.SentinelOntology, driver.SentinelGraphBlocking}); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Commit(ctx, driver.ChangesetHeader{
		Incarnation: meta.Incarnation, Kind: model.ChangesetWrite, Principal: model.PrincipalRef{Kind: "system", ID: "scope-fixture"}, LockKeys: keys,
		Changes: []model.ChangeRecord{{Ref: row.Ref, Op: model.OpCreate, FromRevision: model.Natural64(0)}},
	}); err != nil {
		t.Fatal(err)
	}
}

func TestAuthenticatedNodeReadsHideRevokedRelationEndpoints(t *testing.T) {
	ctx := t.Context()
	const authority = "plug.example.test"
	const parentID, ordinaryID, visibleID, deletedID = "private-parent", "private-neighbor", "visible-neighbor", "retained-owner"
	keys := authnapikey.New(authnapikey.Config{})
	by := model.PrincipalRef{Kind: "user", ID: "user:viewer"}
	child := model.RefByID("task-1", "0")
	var before, at model.Revision
	path, proof, _ := migratedShadowWithSeed(t, 1, func(store driver.Store, lease driver.ActiveLease) (int, uint64) {
		ids := []string{parentID, ordinaryID, visibleID, deletedID}
		creates := make([]model.Op, 0, len(ids))
		for _, id := range ids {
			creates = append(creates, model.Op{Kind: model.OpCreate, Create: &model.CreateOp{Type: "issue", Project: "Current", Fields: map[string]any{"title": id}}})
		}
		writer := pipeline.New(store, lease, pipeline.WithOntology(service.NewOntology(nil)), pipeline.WithIDGenerator(func() (string, error) {
			if len(ids) == 0 {
				return "", fmt.Errorf("unexpected fixture ID allocation")
			}
			id := ids[0]
			ids = ids[1:]
			return id, nil
		}))
		write := func(key string, ops ...model.Op) model.Revision {
			t.Helper()
			commit, err := writer.Apply(ctx, by, model.ChangeSet{Ops: ops}, model.WriteMeta{Method: "tx.apply", Project: "Current", IdempotencyKey: strings.Repeat(key, 32)})
			if err != nil {
				t.Fatal(err)
			}
			return commit.Revision
		}
		edge := func(kind, target, note string) model.Op {
			return model.Op{Kind: model.OpLink, Link: &model.LinkOp{From: child, To: model.RefByID(target, "0"), LinkKind: kind, Properties: model.LinkProperties{"note": testJSON(t, note)}}}
		}
		before = write("1", creates...)
		at = write("2", edge("parent-child", parentID, "private parent"), edge("related", ordinaryID, "private ordinary"), edge("related", visibleID, "visible relation"))
		write("3", model.Op{Kind: model.OpPatch, Patch: &model.PatchOp{Target: child, Fields: map[string]any{"title": "Updated child"}}},
			model.Op{Kind: model.OpDelete, Delete: &model.DeleteOp{Target: model.RefByID(deletedID, "0")}})
		return 3, 3
	})
	token, err := keys.Issue(by, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	var revoked atomic.Bool
	runtime, err := composition.Open(ctx, composition.Config{
		Driver: "sqlite", DSN: path, Project: "Current", Authority: authority, AuthMode: "authenticated",
		Auth: authn.Config{Provider: keys}, Ontology: &composition.OntologyConfig{Source: service.StaticOntologySource(model.RefByID("ontology/test", "0"))},
		NodeReadAccess: func(_ context.Context, caller model.PrincipalRef, current driver.Reader, ref model.Ref) error {
			head := current.Snapshot().At
			if head == nil || *head != model.Natural64(proof.Commitment.Revision) {
				t.Errorf("authorized %s against revision %v, want current revision %d", ref.ID, head, proof.Commitment.Revision)
			}
			if caller.Kind != by.Kind || caller.ID != by.ID || revoked.Load() && (ref.ID == parentID || ref.ID == ordinaryID || ref.ID == deletedID) {
				return &model.Error{Data: model.ErrorData{Code: "forbidden"}}
			}
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer runtime.Close(context.Background())
	// CLI and raw calls use the authenticated JSON-RPC transport on loopback.
	// The node request exercises the existing DNS-bound HTTPS handler in process.
	rpcServer := httptest.NewServer(runtime.HTTPHandler)
	defer rpcServer.Close()
	transport, err := client.NewHTTP(client.HTTPConfig{Server: rpcServer.URL, Token: token.Token})
	if err != nil {
		t.Fatal(err)
	}
	defer transport.Close()
	core, err := client.NewScoped(transport, model.ScopeSelector{Type: "group", ID: "scope-now"}, "cli-test")
	if err != nil {
		t.Fatal(err)
	}
	verify := func(raw []byte, historical, limited bool) {
		t.Helper()
		var out struct {
			Bead struct {
				ID, Name string
				Fields   struct{ Title string }
				Parent   any
				Links    []struct {
					To         model.Ref
					Properties map[string]string
				}
			}
		}
		if err := json.Unmarshal(raw, &out); err != nil || out.Bead.ID != child.ID {
			t.Fatalf("node data: %s %v", raw, err)
		}
		if historical && (out.Bead.Fields.Title != child.ID || out.Bead.Name != "") ||
			!historical && out.Bead.Name != "Updated child" {
			t.Fatalf("selected content: %s", raw)
		}
		want := map[string]string{visibleID: "visible relation"}
		if limited {
			if !reflect.DeepEqual(out.Bead.Parent, map[string]any{"exists": true}) {
				t.Fatalf("denied parent: %s", raw)
			}
			for _, secret := range []string{parentID, ordinaryID, "private parent", "private ordinary"} {
				if bytes.Contains(raw, []byte(secret)) {
					t.Fatalf("hidden endpoint in %s", raw)
				}
			}
		} else {
			if out.Bead.Parent != parentID {
				t.Fatalf("permitted parent: %s", raw)
			}
			want[parentID], want[ordinaryID] = "private parent", "private ordinary"
		}
		got := map[string]string{}
		for _, link := range out.Bead.Links {
			got[link.To.ID] = link.Properties["note"]
		}
		if !reflect.DeepEqual(got, want) || len(out.Bead.Links) != len(want) {
			t.Fatalf("projected links: %s", raw)
		}
	}
	for _, limited := range []bool{false, true} {
		revoked.Store(limited)
		// The retained owner existed at both selected revisions, after the
		// protected ontology was installed, and was deleted before migration.
		deleted := model.NodeRefByID(deletedID)
		for _, request := range []struct {
			method string
			params map[string]any
		}{
			{"bead.get", map[string]any{"id": deleted, "asOf": map[string]any{"revision": before}}},
			{"history.get", map[string]any{"ref": deleted, "asOf": map[string]any{"revision": before}}},
			{"history.diff", map[string]any{"ref": deleted, "fromRevision": before, "toRevision": at}},
		} {
			reply, err := core.Call(ctx, request.method, request.params, "")
			if limited {
				var denial *wire.Error
				if !errors.As(err, &denial) || denial.Data.Code != "not_found" || len(reply.JSON) != 0 {
					t.Fatalf("%s returned denied retained owner: %s, %v", request.method, reply.JSON, err)
				}
			} else {
				if err != nil {
					t.Fatalf("%s failed to read authorized retained owner: %v", request.method, err)
				}
				if request.method == "history.diff" {
					var got struct {
						Patch        []json.RawMessage
						ChangedPaths []string
					}
					if err := json.Unmarshal(reply.JSON, &got); err != nil || got.Patch == nil || len(got.Patch) != 0 || got.ChangedPaths == nil || len(got.ChangedPaths) != 0 {
						t.Fatalf("unchanged retained version: %s, %v", reply.JSON, err)
					}
				} else if !bytes.Contains(reply.JSON, []byte(deleted.Value())) {
					t.Fatalf("%s returned wrong retained owner: %s", request.method, reply.JSON)
				}
			}
		}
		if limited {
			for _, request := range []struct {
				method string
				params map[string]any
			}{
				{"bead.get", map[string]any{"id": model.NodeRefByID(ordinaryID)}},
				{"bead.get", map[string]any{"id": model.NodeRefByID(ordinaryID), "asOf": map[string]any{"revision": at}}},
				{"history.get", map[string]any{"ref": model.NodeRefByID(ordinaryID), "asOf": map[string]any{"revision": at}}},
				{"history.diff", map[string]any{"ref": model.NodeRefByID(ordinaryID), "fromRevision": before, "toRevision": at}},
			} {
				reply, err := core.Call(ctx, request.method, request.params, "")
				var denied *wire.Error
				if !errors.As(err, &denied) || denied.Data.Code != "not_found" || len(reply.JSON) != 0 {
					t.Fatalf("%s denied owner by canonical ID: %+v, %v", request.method, reply, err)
				}
			}
		}
		for _, history := range []struct {
			method string
			params map[string]any
		}{
			{"history.get", map[string]any{"ref": model.NodeRefByID(child.ID), "asOf": map[string]any{"revision": at}}},
			{"history.diff", map[string]any{"ref": model.NodeRefByID(child.ID), "fromRevision": before, "toRevision": at}},
			{"history.get", map[string]any{"ref": model.NodeRefByID(child.ID), "asOf": map[string]any{"revision": proof.Commitment.Revision}}},
			{"history.diff", map[string]any{"ref": model.NodeRefByID(child.ID), "fromRevision": before, "toRevision": proof.Commitment.Revision}},
		} {
			reply, err := core.Call(ctx, history.method, history.params, "")
			if err != nil {
				var problem *wire.Error
				if errors.As(err, &problem) {
					t.Fatalf("%s: %+v", history.method, problem.Data)
				}
				t.Fatalf("%s: %v", history.method, err)
			}
			if !bytes.Contains(reply.JSON, []byte("visible relation")) {
				t.Fatalf("readable history relation missing: %s", reply.JSON)
			}
			for _, token := range []string{"private parent", "private ordinary", parentID, ordinaryID} {
				if bytes.Contains(reply.JSON, []byte(token)) == limited {
					t.Fatalf("unexpected %s disclosure: %s", history.method, reply.JSON)
				}
			}
			if limited && !bytes.Contains(reply.JSON, []byte(`"exists":true`)) && !(history.method == "history.diff" && bytes.Contains(reply.JSON, []byte(`"/parent/exists"`))) {
				t.Fatalf("missing existence-only parent: %s", reply.JSON)
			}
		}
		for _, historical := range []bool{false, true} {
			params := map[string]any{"id": model.NodeRefByID(child.ID)}
			args := []string{"get", child.ID}
			url := "https://" + authority + "/" + child.ID
			if historical {
				params["asOf"] = map[string]any{"revision": at}
				args = append(args, "--as-of", at.String())
				url += "?rev=" + at.String()
			}
			reply, err := core.Call(ctx, "bead.get", params, "")
			if err != nil {
				t.Fatal(err)
			}
			verify(reply.JSON, historical, limited)
			var output bytes.Buffer
			session := cli.Session{Client: core, Out: &output, Err: io.Discard, JSON: true}
			if err := session.Run(ctx, args); err != nil {
				t.Fatal(err)
			}
			verify(output.Bytes(), historical, limited)
			req := httptest.NewRequestWithContext(ctx, http.MethodGet, url, nil)
			req.Header.Set("Accept", "application/vnd.plug.node+json")
			req.Header.Set("Plug-RPC", "1")
			req.Header.Set("Authorization", "Bearer "+token.Token)
			replyHTTP := httptest.NewRecorder()
			if !runtime.ServeNodeHTTP(replyHTTP, req) || replyHTTP.Code != http.StatusOK {
				t.Fatalf("node response: %d %s", replyHTTP.Code, replyHTTP.Body.Bytes())
			}
			verify(replyHTTP.Body.Bytes(), historical, limited)
		}
	}
}

func TestLocalCLIMarkedLedgerRequiresConfiguredServer(t *testing.T) {
	ctx := t.Context()
	path, proof, _ := migratedShadow(t, 1)
	local, err := cli.OpenLocal(ctx, cli.LocalConfig{Factory: cli.SQLiteFactory, Storage: cli.StorageConfig{Driver: "sqlite", DSN: path}})
	var refusal *model.Error
	if local != nil || !errors.As(err, &refusal) || refusal.Data.Code != model.CodeUnsupported || !strings.Contains(refusal.Data.Hint, "--server") {
		t.Fatalf("local policy admission: %v, %v", local, err)
	}
	// The real CLI must refuse before it can dispatch a read and release its lease.
	t.Setenv("PLUG_SERVER", "")
	t.Chdir(t.TempDir())
	if err := os.Mkdir(".plug", 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(".plug/config.yaml", []byte("driver: sqlite\npath: "+path+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	var out, diagnostic bytes.Buffer
	if code := cli.Execute(ctx, []string{"--json", "get", "task-1"}, nil, &out, &diagnostic); code != 1 || out.Len() != 0 || !strings.Contains(diagnostic.String(), "--server") || strings.Contains(diagnostic.String(), "task-1") {
		t.Fatalf("exit=%d stdout=%q stderr=%q", code, out.Bytes(), diagnostic.Bytes())
	}
	store := openSQLite(t, path)
	defer store.Close()
	lease, err := store.Lease(ctx, "after-local-policy-refusal", driver.LeaseTTL)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Release(ctx)
	meta, err := store.Meta(ctx)
	if err != nil || meta.Head != model.Natural64(proof.Commitment.Revision) {
		t.Fatalf("local read advanced the ledger: %+v, %v", meta, err)
	}
}

func TestMarkedPresenceWithoutConfiguredNodePolicyRefuses(t *testing.T) {
	ctx := t.Context()
	path, _, _ := migratedShadow(t, 1)
	store := openSQLite(t, path)
	defer store.Close()
	lease, err := store.Lease(ctx, "presence-without-node-policy", driver.LeaseTTL)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Release(ctx)
	o := identityOntology(t, store)
	domain := service.New(store, lease, pipeline.New(store, lease, pipeline.WithOntology(o)), service.WithOntology(o))
	sessions, err := collab.New(ctx, collab.Config{Service: domain, Lease: lease, AuthorizationInstalled: func() bool { return false }})
	if err != nil {
		t.Fatal(err)
	}
	defer sessions.Close()
	caller := collab.Caller{Principal: model.PrincipalRef{Kind: "user", ID: "user:viewer"}}
	rows, err := sessions.List(ctx, caller, "Current")
	var denied *model.Error
	if !errors.As(err, &denied) || denied.Data.Code != "authz_unavailable" || rows != nil {
		t.Fatalf("marked embedded service without an authority: rows=%v, err=%v", rows, err)
	}
}

func TestMarkedPresenceUsesCurrentResourceAndScopeGrantsThroughDelivery(t *testing.T) {
	ctx := t.Context()
	by := model.PrincipalRef{Kind: "user", ID: "user:viewer"}
	path, _, _ := migratedShadowWithSeed(t, 1, func(store driver.Store, lease driver.ActiveLease) (int, uint64) {
		o := service.NewOntology(nil)
		s := service.New(store, lease, pipeline.New(store, lease, pipeline.WithOntology(o)), service.WithOntology(o))
		_, err := s.Claim(ctx, by, service.ClaimRequest{ID: model.RefByID("task-1", "0")}, model.WriteMeta{Project: "Current", IdempotencyKey: strings.Repeat("5", 32)})
		if err != nil {
			t.Fatal(err)
		}
		return 0, 1
	})
	keys := authnapikey.New(authnapikey.Config{})
	token, err := keys.Issue(by, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	// Generation 1 revokes the node. Generation 2 also revokes its scope.
	var grantGeneration atomic.Uint64
	scope := model.ScopeSelector{Type: "group", ID: "scope-now"}
	runtime, err := composition.Open(ctx, composition.Config{
		Driver: "sqlite", DSN: path, Project: "Current", DefaultScope: &scope, Authority: "plug.example.test",
		AuthMode: "authenticated", Auth: authn.Config{Provider: keys},
		Ontology:             &composition.OntologyConfig{Source: service.StaticOntologySource(model.RefByID("ontology/test", "0"))},
		ReadPolicyGeneration: func(context.Context) (uint64, error) { return grantGeneration.Load(), nil },
		NodeReadAccess: func(_ context.Context, caller model.PrincipalRef, _ driver.Reader, ref model.Ref) error {
			generation := grantGeneration.Load()
			if caller.Kind != by.Kind || caller.ID != by.ID || ref.ID == "task-1" && generation >= 1 || ref.ID == scope.ID && generation >= 2 {
				return &model.Error{Data: model.ErrorData{Code: "forbidden"}}
			}
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer runtime.Close(context.Background())
	host := httptest.NewServer(runtime.HTTPHandler)
	defer host.Close()
	transport, err := client.NewHTTP(client.HTTPConfig{Server: host.URL, Token: token.Token})
	if err != nil {
		t.Fatal(err)
	}
	defer transport.Close()
	const agent = "presence-test"
	core, err := client.NewScoped(transport, scope, agent)
	if err != nil {
		t.Fatal(err)
	}
	call := func(method string, params map[string]any) []byte {
		t.Helper()
		reply, err := core.Call(ctx, method, params, "")
		if err != nil {
			t.Fatalf("%s: %v", method, err)
		}
		return reply.JSON
	}
	wantDenied := func(c *client.Client, method string, params map[string]any, code string) {
		t.Helper()
		reply, err := c.Call(ctx, method, params, "")
		var denial *wire.Error
		if !errors.As(err, &denial) || denial.Data.Code != code || len(reply.JSON) != 0 || strings.Contains(err.Error(), "task-1") {
			t.Fatalf("%s: got %s, %v; want %s", method, reply.JSON, err, code)
		}
	}
	t.Setenv("PLUG_TOKEN", token.Token)
	discover := func(allowed bool) {
		t.Helper()
		result, err := core.ServerHello(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var out, diagnostic bytes.Buffer
		if code := cli.Execute(ctx, []string{"--server", host.URL, "--json", "hello"}, nil, &out, &diagnostic); code != 0 {
			t.Fatalf("CLI discovery: %s", diagnostic.Bytes())
		}
		for _, raw := range [][]byte{result.JSON, out.Bytes()} {
			var hello struct {
				DefaultScope   *model.ScopeSelector
				DefaultProject string
			}
			if err := json.Unmarshal(raw, &hello); err != nil || hello.DefaultProject != "" || allowed && !reflect.DeepEqual(hello.DefaultScope, &scope) || !allowed && (hello.DefaultScope != nil || bytes.Contains(raw, []byte(scope.ID))) {
				t.Fatalf("default scope (allowed=%v): %s, %v", allowed, raw, err)
			}
		}
	}
	discover(true)
	var session struct{ SessionID string }
	if err := json.Unmarshal(call("session.open", map[string]any{}), &session); err != nil || session.SessionID == "" {
		t.Fatalf("open: %+v, %v", session, err)
	}
	const resource = "bead/task-1"
	set := map[string]any{"sessionId": session.SessionID, "focus": resource, "workingOn": []string{resource}}
	rows := func(raw []byte, allowed bool) {
		t.Helper()
		var result struct {
			Presence []struct {
				SessionID, Focus string
				WorkingOn        []string
			}
		}
		if err := json.Unmarshal(raw, &result); err != nil || len(result.Presence) != 1 || result.Presence[0].SessionID != session.SessionID {
			t.Fatalf("presence rows: %s, %v", raw, err)
		}
		row := result.Presence[0]
		if allowed && (row.Focus != resource || !reflect.DeepEqual(row.WorkingOn, []string{resource})) || !allowed && (row.Focus != "" || len(row.WorkingOn) != 0 || bytes.Contains(raw, []byte("task-1"))) {
			t.Fatalf("focus and claim (allowed=%v): %s", allowed, raw)
		}
	}
	call("presence.set", set)
	query := map[string]any{}
	rows(call("presence.list", query), true)
	other, err := client.NewScoped(transport, model.ScopeSelector{Type: "group", ID: "scope-former"}, agent)
	if err != nil {
		t.Fatal(err)
	}
	wantDenied(other, "presence.set", set, "not_found")
	// This is the same detached collaboration lifetime used by watchhttp.
	lifetime, err := runtime.Sessions.SessionContext(ctx, collab.Caller{Principal: by, Agent: agent}, session.SessionID)
	if err != nil {
		t.Fatal(err)
	}
	request := watch.Request{Method: watch.MethodPresenceWatch, Scope: scope, Principal: by, Agent: agent, SessionID: session.SessionID, Ontology: "1"}
	sub, err := runtime.Watches.Open(lifetime, request)
	if err != nil {
		t.Fatal(err)
	}
	defer sub.Close()
	before := sub.Cursor()
	grantGeneration.Store(1)
	frame, err := sub.Next(ctx)
	if err != nil || frame.Kind != watch.FrameReset || frame.Reason != "visibility_changed" || frame.Cursor == before || frame.FromCursor != "" || len(frame.Events) != 0 {
		t.Fatalf("queued readable presence after revocation: %+v, %v", frame, err)
	}
	after, err := runtime.Watches.Open(lifetime, request)
	if err != nil {
		t.Fatal(err)
	}
	defer after.Close()
	if frame.Cursor != after.Cursor() {
		t.Fatal("reset fingerprint differs from a fresh viewer-filtered snapshot")
	}
	rows(call("presence.list", query), false)
	wantDenied(core, "presence.set", set, "not_found")
	wantDenied(core, "presence.set", map[string]any{"sessionId": session.SessionID, "focus": "", "workingOn": []string{resource}}, "forbidden")
	grantGeneration.Store(2)
	discover(false)
	wantDenied(core, "presence.list", query, "not_found")
	if frame, err := after.Next(ctx); err == nil || frame.Cursor != "" {
		t.Fatalf("scope-revoked delivery: %+v, %v", frame, err)
	}
}

type presenceRevocationPolicy struct {
	armed, hidden *atomic.Bool
}

func (p presenceRevocationPolicy) AdmitPresence(context.Context, model.PrincipalRef, string) (bool, error) {
	return true, nil
}

func (p presenceRevocationPolicy) CanRead(_ context.Context, _ model.PrincipalRef, bead service.Bead) (bool, error) {
	if bead.ID == "task-1" && p.armed.Swap(false) {
		p.hidden.Store(true)
	}
	return true, nil
}

func TestStockMarkedTypedPresence(t *testing.T) {
	ctx := t.Context()
	path, proof, _ := migratedShadow(t, 1)
	scope := model.ScopeSelector{Type: "group", ID: "scope-now"}
	var hideTask, revokeDuringList atomic.Bool
	installed := func() bool { return true }
	keys := authnapikey.New(authnapikey.Config{AuthorizationInstalled: installed})
	sponsor := model.PrincipalRef{Kind: "user", ID: "user:presence-sponsor"}
	agent := model.PrincipalRef{Kind: "agent", ID: "agent:presence-agent", Sponsor: &sponsor}
	token, err := keys.Issue(agent, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	rt, err := composition.Open(ctx, composition.Config{
		Driver: "sqlite", DSN: path, DefaultScope: &scope, Project: "Current",
		AuthMode: "authenticated", Auth: authn.Config{Provider: keys, AuthorizationInstalled: installed},
		Ontology: &composition.OntologyConfig{
			Source: service.StaticOntologySource(model.RefByID("ontology/test", "0")),
			AuthorizeRead: func(context.Context, model.PrincipalRef, model.ResourceRef, string) error {
				return nil
			},
		},
		PresencePolicy: presenceRevocationPolicy{armed: &revokeDuringList, hidden: &hideTask},
		NodeReadAccess: func(_ context.Context, by model.PrincipalRef, _ driver.Reader, ref model.Ref) error {
			if by.Kind != agent.Kind || by.ID != agent.ID || by.Sponsor == nil || by.Sponsor.ID != sponsor.ID ||
				ref.ID == "task-1" && hideTask.Load() {
				return &model.Error{Data: model.ErrorData{Code: "forbidden"}}
			}
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close(context.Background())
	host := httptest.NewServer(rt.HTTPHandler)
	defer host.Close()
	transport, err := client.NewHTTP(client.HTTPConfig{Server: host.URL, Token: token.Token})
	if err != nil {
		t.Fatal(err)
	}
	defer transport.Close()
	implicit, err := client.New(transport, "", "typed-presence")
	if err != nil {
		t.Fatal(err)
	}
	selected, err := client.NewScoped(transport, scope, "typed-presence")
	if err != nil {
		t.Fatal(err)
	}
	call := func(method string, params map[string]any, target *client.Client) []byte {
		t.Helper()
		reply, err := target.Call(ctx, method, params, "")
		if err != nil {
			t.Fatalf("%s: %v", method, err)
		}
		return reply.JSON
	}
	if _, err := selected.Call(ctx, "bead.update", map[string]any{"id": model.NodeRefByID("task-1"), "fields": map[string]any{"title": "post-cutover graph commit"}}, strings.Repeat("c", 32)); err != nil {
		t.Fatalf("post-cutover write: %v", err)
	}
	var hello struct{ DefaultScope model.ScopeSelector }
	if err := json.Unmarshal(call("server.hello", nil, implicit), &hello); err != nil || hello.DefaultScope != scope {
		t.Fatalf("typed default: %+v, %v", hello, err)
	}
	var session struct {
		SessionID string
		Principal model.PrincipalRef
	}
	if err := json.Unmarshal(call("session.open", nil, implicit), &session); err != nil ||
		session.SessionID == "" || session.Principal.ID != agent.ID || session.Principal.Sponsor == nil ||
		session.Principal.Sponsor.ID != sponsor.ID {
		t.Fatalf("open scoped session: %+v, %v", session, err)
	}
	call("presence.set", map[string]any{"sessionId": session.SessionID, "focus": "bead/task-1"}, selected)
	read := func(wantFocus string) {
		t.Helper()
		var result struct {
			Scope    model.ScopeSelector
			Presence []struct{ SessionID, Focus string }
		}
		raw := call("presence.list", nil, selected)
		if err := json.Unmarshal(raw, &result); err != nil || result.Scope != scope ||
			len(result.Presence) != 1 || result.Presence[0].SessionID != session.SessionID || result.Presence[0].Focus != wantFocus {
			t.Fatalf("scoped presence: %s (%v)", raw, err)
		}
	}
	read("bead/task-1")
	revokeDuringList.Store(true)
	_, err = selected.Call(ctx, "presence.list", nil, "")
	var refusal *wire.Error
	if !errors.As(err, &refusal) || refusal.Data.Code != "busy" || !hideTask.Load() || revokeDuringList.Load() {
		t.Fatalf("in-flight member revocation: %v", err)
	}
	hideTask.Store(false)

	openWatch := func(meta map[string]any, from, wantCode string) string {
		t.Helper()
		params := map[string]any{"sessionId": session.SessionID, "from": from, "_meta": meta}
		raw := testJSON(t, map[string]any{"jsonrpc": "2.0", "id": "watch", "method": "presence.watch", "params": params})
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, host.URL+"/rpc/v1", bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Authorization", "Bearer "+token.Token)
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Plug-RPC", "1")
		request.Header.Set("Plug-Session", session.SessionID)
		response, err := host.Client().Do(request)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		body, err := io.ReadAll(response.Body)
		if err != nil {
			t.Fatal(err)
		}
		if response.StatusCode != http.StatusOK {
			t.Fatalf("presence.watch HTTP %d: %s", response.StatusCode, body)
		}
		var reply struct {
			Result struct{ SubscriptionID string }
			Error  *wire.Error
		}
		if err := json.Unmarshal(body, &reply); err != nil {
			t.Fatalf("presence.watch: %s (%v)", body, err)
		}
		if wantCode != "" {
			if reply.Error == nil || reply.Error.Data.Code != wantCode || reply.Result.SubscriptionID != "" {
				t.Fatalf("presence.watch wanted %s: %s", wantCode, body)
			}
			return ""
		}
		if reply.Error != nil || reply.Result.SubscriptionID == "" {
			t.Fatalf("presence.watch: %s", body)
		}
		return reply.Result.SubscriptionID
	}

	watchCtx, cancelWatch := context.WithTimeout(ctx, 5*time.Second)
	defer cancelWatch()
	defaultWatch, err := rt.Watches.AttachSession(watchCtx, openWatch(map[string]any{"agent": "typed-presence"}, "", ""), session.SessionID, session.Principal)
	if err != nil {
		t.Fatal(err)
	}
	defer defaultWatch.Close()
	initial, err := defaultWatch.Next(watchCtx)
	if err != nil || initial.Cursor == "" {
		t.Fatalf("default scope snapshot: %+v, %v", initial, err)
	}
	otherType := model.ScopeSelector{Type: "other", ID: scope.ID}
	openWatch(map[string]any{"agent": "typed-presence", "scope": otherType}, initial.Cursor, "cursor_invalid")
	explicitWatch, err := rt.Watches.AttachSession(watchCtx, openWatch(map[string]any{"agent": "typed-presence", "scope": scope}, initial.Cursor, ""), session.SessionID, session.Principal)
	if err != nil {
		t.Fatal(err)
	}
	defer explicitWatch.Close()
	snapshot, err := explicitWatch.Next(watchCtx)
	if err != nil || snapshot.Cursor != initial.Cursor {
		t.Fatalf("explicit scope resumed snapshot: %+v, %v", snapshot, err)
	}
	hideTask.Store(true)
	delta, err := explicitWatch.Next(watchCtx)
	if err != nil || delta.Kind != "delta" || delta.Cursor == initial.Cursor {
		t.Fatalf("explicit scope poll: %+v, %v", delta, err)
	}
	read("")
	if v, err := rt.Store.Meta(ctx); err != nil || v.Head <= model.Natural64(proof.Commitment.Revision) {
		t.Fatalf("post-cutover head not advanced: %+v, %v", v, err)
	}
}

func markClaimable(source *ontology.Source) {
	issue := source.Base.Workflows["issue"]
	issue.Transitions = []ontology.Rule{{
		From: []string{"todo"}, To: "in_progress",
		Guards: []ontology.Guard{{Kind: ontology.NoOpenBlockers}, {Kind: ontology.Permission}},
	}}
	source.Base.Workflows["issue"] = issue
}

type cliCreateTransport struct {
	client.Transport
	ambiguous     bool
	ontologyReads int
	createReply   func([]byte) ([]byte, error)
}

func (tr *cliCreateTransport) RoundTrip(ctx context.Context, request []byte) ([]byte, error) {
	var call struct{ Method string }
	if err := json.Unmarshal(request, &call); err != nil {
		return nil, err
	}
	reply, err := tr.Transport.RoundTrip(ctx, request)
	if err == nil && call.Method == "bead.create" && tr.createReply != nil {
		return tr.createReply(reply)
	}
	if call.Method != "ontology.get" {
		return reply, err
	}
	tr.ontologyReads++
	if err != nil || !tr.ambiguous {
		return reply, err
	}
	// The real compiler rejects duplicate source/target pairs. Exercise the
	// CLI's ambiguity guard at the response boundary using a real scoped read.
	var envelope map[string]json.RawMessage
	if err := json.Unmarshal(reply, &envelope); err != nil {
		return nil, err
	}
	var result map[string]json.RawMessage
	if err := json.Unmarshal(envelope["result"], &result); err != nil {
		return nil, err
	}
	doc, err := ontology.Decode(result["document"])
	if err != nil {
		return nil, err
	}
	doc.ScopeRelations["alternate"] = doc.ScopeRelations["assigned"]
	if result["document"], err = json.Marshal(doc); err != nil {
		return nil, err
	}
	if envelope["result"], err = json.Marshal(result); err != nil {
		return nil, err
	}
	return json.Marshal(envelope)
}

func TestStockCLIScopedCreateMembership(t *testing.T) {
	for _, tc := range []struct {
		name, refusal string
	}{
		{name: "automatic"},
		{name: "ambiguous", refusal: "alternate, assigned"},
		{name: "required property", refusal: "required properties (primary)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			path, _, _ := migratedShadow(t, 1, func(source *ontology.Source) {
				flow := source.Base.Workflows["issue"]
				flow.Transitions = []ontology.Rule{{From: []string{flow.Initial}, To: flow.Slots[ontology.Close]}}
				source.Base.Workflows["issue"] = flow
				if tc.name == "required property" {
					relation := source.Base.ScopeRelations["assigned"]
					relation.Membership.Predicates = nil
					relation.Membership.Overlay = ontology.ScopeOverlay{Mode: ontology.ScopeOverlayAllAgree}
					for i := range relation.Indexes {
						relation.Indexes[i].Predicate = map[string]any{"active": true}
					}
					source.Base.ScopeRelations["assigned"] = relation
				}
			})
			scope := model.ScopeSelector{Type: "group", ID: "scope-now"}
			rt, err := composition.Open(ctx, composition.Config{
				Driver: "sqlite", DSN: path, DefaultScope: &scope,
				Ontology: &composition.OntologyConfig{Source: service.StaticOntologySource(model.RefByID("ontology/test", "0"))},
			})
			if err != nil {
				t.Fatal(err)
			}
			defer rt.Close(context.Background())
			transport := &cliCreateTransport{Transport: inprocess.New(rt.RPC), ambiguous: tc.name == "ambiguous"}
			scoped, err := client.NewScoped(transport, scope, "scope-cli")
			if err != nil {
				t.Fatal(err)
			}
			var output bytes.Buffer
			session := cli.Session{Client: scoped, Out: &output, Err: io.Discard, JSON: true}
			run := func(args ...string) {
				t.Helper()
				output.Reset()
				if err := session.Run(ctx, args); err != nil {
					t.Fatalf("%v: %v", args, err)
				}
			}
			get := func(id string) service.GetResult {
				t.Helper()
				run("get", id)
				var got service.GetResult
				if err := json.Unmarshal(output.Bytes(), &got); err != nil || got.Bead.ID != id {
					t.Fatalf("get %s: %s (%v)", id, output.Bytes(), err)
				}
				return got
			}
			meta := func() driver.Meta {
				t.Helper()
				got, err := rt.Store.Meta(ctx)
				if err != nil {
					t.Fatal(err)
				}
				return got
			}
			start := meta().Head
			err = session.Run(ctx, []string{"create", "--title", "CLI scoped item", "--fields", `{"labels":["cli-test"]}`})
			if transport.ontologyReads != 1 {
				t.Fatalf("automatic membership made %d ontology reads", transport.ontologyReads)
			}
			if tc.refusal != "" {
				if err == nil || !strings.Contains(err.Error(), tc.refusal) || !strings.Contains(err.Error(), "--membership JSON") || meta().Head != start || session.LastID != "" || output.Len() != 0 {
					t.Fatalf("expected pre-write refusal %q, got %v and %s", tc.refusal, err, output.Bytes())
				}
			} else {
				id := session.LastID
				if err != nil || id == "" {
					t.Fatalf("automatic create: %s (%v)", output.Bytes(), err)
				}
				got := get(id)
				if got.Bead.Name != "CLI scoped item" || !slices.Equal(got.Bead.Labels, []string{"cli-test"}) {
					t.Fatalf("automatic create readback: %+v", got.Bead)
				}
				// Scope memberships are stored as standalone edges.
				want := recordimage.Edge{Relation: "assigned", Source: recordimage.NodeRef{Type: "issue", ID: id}, Target: recordimage.NodeRef{Type: "team", ID: scope.ID}}
				reader, err := rt.Store.Read(ctx, driver.View{Incarnation: meta().Incarnation})
				if err != nil {
					t.Fatal(err)
				}
				rows, err := reader.Get(ctx, []model.Ref{model.RefByID(want.StorageID(), "0")})
				if closeErr := reader.Close(); err != nil || closeErr != nil || len(rows) != 1 {
					t.Fatalf("automatic membership edge: %v (read: %v, close: %v)", rows, err, closeErr)
				}
				edge, err := recordimage.DecodeEdge(rows[0].Body)
				if err != nil || edge.Kind != "attachment" || edge.Relation != want.Relation || edge.Source != want.Source || edge.Target != want.Target || string(edge.Properties["primary"]) != "true" {
					t.Fatalf("automatic membership edge: %s (%v)", rows[0].Body, err)
				}
				run("update", id, "--title", "Renamed")
				run("comment", id, "--body", "Scoped comment")
				run("close", id)
				got = get(id)
				if got.Bead.Name != "Renamed" || got.Bead.Status != "done" || len(got.Comments) != 1 || got.Comments[0].Body != "Scoped comment" {
					t.Fatalf("lifecycle readback: %+v", got)
				}
			}

			membership := `{"relation":"assigned","properties":{"primary":true}}`
			if tc.name == "ambiguous" {
				membership = `{"target":{"type":"group","id":"scope-now"},"relation":"assigned","properties":{"primary":true}}`
			}
			before := meta().Head
			run("create", "--name", "Explicit membership item", "--membership", membership)
			if meta().Head == before || transport.ontologyReads != 1 || get(session.LastID).Bead.Name != "Explicit membership item" {
				t.Fatalf("explicit create did not commit without an ontology read: %s", output.Bytes())
			}
		})
	}
}

func TestStockCLIScopedCreateReplaysAfterLostResponseAndOntologyEdit(t *testing.T) {
	t.Run("transport", func(t *testing.T) {
		testStockCLIScopedCreateRetry(t, nil)
	})
	t.Run("indeterminate busy", func(t *testing.T) {
		testStockCLIScopedCreateRetry(t, map[string]any{"outcome": "unknown"})
	})
}

func testStockCLIScopedCreateRetry(t *testing.T, busyDetails map[string]any) {
	t.Helper()
	ctx := t.Context()
	const typ = "tracked"
	path, _, base := migratedShadow(t, 1, func(source *ontology.Source) {
		// Legacy fixture members keep their original relation. Only the new
		// type initially requires the optional flag on its membership edge.
		source.Base.Types[typ] = ontology.Type{Name: "Tracked item", Workflow: "issue"}
		edge := source.Base.EdgeKinds["attachment"]
		edge.Properties["flag"] = ontology.Field{Type: "boolean"}
		source.Base.EdgeKinds["attachment"] = edge
		relation := source.Base.ScopeRelations["assigned"]
		relation.SourceTypes = []string{typ}
		relation.Indexes = nil
		relation.Membership.Predicates = append(slices.Clone(relation.Membership.Predicates), ontology.ScopePredicate{Property: "flag", Equals: true, Min: 1})
		source.Base.ScopeRelations[typ] = relation
	})
	scope := model.ScopeSelector{Type: "group", ID: "scope-now"}
	locator := service.StaticOntologySource(model.RefByID("ontology/test", "0"))
	rt, err := composition.Open(ctx, composition.Config{
		Driver: "sqlite", DSN: path, DefaultScope: &scope,
		Ontology: &composition.OntologyConfig{Source: locator},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close(context.Background())
	admission := rt.Service.ScopeSourceAdmission
	coverage := ontologyops.NewCoverageBuilder(rt.Store, admission)
	editor, err := ontologyops.New(rt.Store, rt.Lease, ontologyops.Config{
		Source: locator, ScopeAdmission: admission, ValidatingPre: ontologyops.NoValidatingPre(),
		Coverage: coverage, ProtectedApplier: pipeline.New(rt.Store, rt.Lease, pipeline.WithProtectedCoverage(coverage)),
	})
	if err != nil {
		t.Fatal(err)
	}

	var original []byte
	var editedAt model.Revision
	var replays int
	transport := &cliCreateTransport{Transport: inprocess.New(rt.RPC)}
	catalog, err := wire.NodeCatalog()
	if err != nil {
		t.Fatal(err)
	}
	busyReply := func(reply []byte, details map[string]any) ([]byte, error) {
		var response struct{ ID json.RawMessage }
		if err := json.Unmarshal(reply, &response); err != nil {
			t.Fatal(err)
		}
		refusal := catalog.NewError("busy", "", details)
		if err := catalog.ValidateError(refusal); err != nil {
			t.Fatal(err)
		}
		return json.Marshal(map[string]any{"jsonrpc": "2.0", "id": response.ID, "error": refusal})
	}
	transport.createReply = func(reply []byte) ([]byte, error) {
		var response struct {
			Result json.RawMessage
			Error  *wire.Error
			Meta   struct{ Replayed bool } `json:"_meta"`
		}
		if err := json.Unmarshal(reply, &response); err != nil {
			t.Fatal(err)
		}
		if response.Error != nil && len(original) != 0 {
			return reply, nil
		}
		if response.Error != nil || len(response.Result) == 0 {
			t.Fatalf("expected committed create result: %s", reply)
		}
		decoded, err := wire.DecodeJSON(response.Result)
		if err != nil {
			t.Fatal(err)
		}
		result := testJSON(t, decoded)
		if len(original) != 0 {
			if !response.Meta.Replayed || !bytes.Equal(result, original) {
				t.Fatalf("expected the original replay: %s", reply)
			}
			replays++
			return reply, nil
		}
		original = result

		// Relax the positive predicate after the commit, before the CLI
		// receives a response. The committed edge remains valid.
		relation := base.ScopeRelations[typ]
		for i, predicate := range relation.Membership.Predicates {
			if predicate.Property == "flag" {
				relation.Membership.Predicates[i].Min = 0
			}
		}
		base.ScopeRelations[typ] = relation
		by := model.PrincipalRef{Kind: "anonymous", ID: "anonymous"}
		plan, err := editor.Plan(ctx, by, ontologyops.PlanRequest{Document: testJSON(t, base)})
		if err != nil || !plan.Changes.Ready {
			t.Fatalf("plan predicate change: %+v, %v", plan, err)
		}
		applied, err := editor.Apply(ctx, by, ontologyops.ApplyRequest{PlanDigest: plan.PlanDigest}, model.WriteMeta{IdempotencyKey: strings.Repeat("e", 32)})
		if err != nil {
			t.Fatal(err)
		}
		editedAt = applied.Commit.Revision
		if busyDetails != nil {
			return busyReply(reply, busyDetails)
		}
		return nil, io.ErrUnexpectedEOF
	}
	newSession := func(out, diagnostic io.Writer) *cli.Session {
		t.Helper()
		scoped, err := client.NewScoped(transport, scope, "create-retry")
		if err != nil {
			t.Fatal(err)
		}
		return &cli.Session{Client: scoped, Out: out, Err: diagnostic, JSON: true}
	}

	key := strings.Repeat("a", 32)
	args := []string{"create", "--type", typ, "--title", "Lost create", "--idempotency-key", key}
	line := string(testJSON(t, args)) + "\n"
	var out, diagnostic bytes.Buffer
	session := newSession(&out, &diagnostic)
	if err := session.RunInput(ctx, strings.NewReader(line+line)); err != nil {
		t.Fatalf("same-session retry: %v", err)
	}
	const wantMembership = `{"properties":{"flag":true,"primary":true},"relation":"tracked"}`
	wantDiagnostic := "write idempotency key: " + key + "\nwrite create membership: " + wantMembership + "\n"
	if !strings.Contains(diagnostic.String(), wantDiagnostic) || !bytes.Equal(bytes.TrimSpace(out.Bytes()), original) || transport.ontologyReads != 1 || replays != 1 {
		t.Fatalf("session retry output=%s diagnostic=%s ontology reads=%d replays=%d", out.Bytes(), diagnostic.Bytes(), transport.ontologyReads, replays)
	}
	_, printed, _ := strings.Cut(diagnostic.String(), "write create membership: ")
	membership, _, _ := strings.Cut(printed, "\n")

	// A fresh session without the printed JSON infers a different request.
	out.Reset()
	diagnostic.Reset()
	fresh := newSession(&out, &diagnostic)
	err = fresh.Run(ctx, args)
	var refusal *wire.Error
	if !errors.As(err, &refusal) || refusal.Data.Code != "idempotency_key_reused" || !strings.Contains(diagnostic.String(), `write create membership: {"properties":{"primary":true},"relation":"tracked"}`) {
		t.Fatalf("fresh inference after edit: %v, %s", err, diagnostic.Bytes())
	}
	// Explicit recovery wins even over the fresh session's cached inference.
	if err := fresh.Run(ctx, append(args, "--membership", membership)); err != nil || !bytes.Equal(bytes.TrimSpace(out.Bytes()), original) || transport.ontologyReads != 2 || replays != 2 {
		t.Fatalf("explicit retry: %v, output=%s ontology reads=%d replays=%d", err, out.Bytes(), transport.ontologyReads, replays)
	}
	if busyDetails != nil {
		// A fresh inference for the used key is refused server-side. Return
		// plain busy on the wire and check the second argv is never sent.
		calls := 0
		transport.createReply = func(reply []byte) ([]byte, error) {
			calls++
			return busyReply(reply, nil)
		}
		out.Reset()
		diagnostic.Reset()
		err := newSession(&out, &diagnostic).RunInput(ctx, strings.NewReader(line+line))
		var plainBusy *wire.Error
		if !errors.As(err, &plainBusy) || plainBusy.Data.Code != "busy" || len(plainBusy.Data.Details) != 0 ||
			!strings.HasPrefix(err.Error(), "session line 1: ") || calls != 1 || out.Len() != 0 {
			t.Fatalf("plain busy: err=%v, calls=%d, output=%s", err, calls, out.Bytes())
		}
	}
	meta, err := rt.Store.Meta(ctx)
	if err != nil || meta.Head != editedAt {
		t.Fatalf("retry advanced the ontology edit head %s: %+v (%v)", editedAt, meta, err)
	}
}

func TestStockMigratedLabelsAndViewTitles(t *testing.T) {
	ctx := t.Context()
	const id, title, slug, lastID = "zz-task", "Alpha task", "alpha-task", "zzz-task"
	// Age migrated versions for stale paging before updating the slug.
	cutoverTime := time.Now().UTC().AddDate(0, 0, -2)
	path, proof, _ := migratedShadowAt(t, 1, func(store driver.Store, lease driver.ActiveLease) (int, uint64) {
		ids := []string{id, lastID}
		writer := pipeline.New(store, lease, pipeline.WithOntology(service.NewOntology(nil)), pipeline.WithIDGenerator(func() (string, error) {
			if len(ids) == 0 {
				return "", fmt.Errorf("unexpected fixture ID allocation")
			}
			next := ids[0]
			ids = ids[1:]
			return next, nil
		}))
		by := model.PrincipalRef{Kind: "user", ID: "fixture"}
		var ops []model.Op
		for _, name := range []string{title, "Zulu task"} {
			ops = append(ops, model.Op{Kind: model.OpCreate, Create: &model.CreateOp{
				Type: "issue", Project: "Current", Fields: map[string]any{"title": name, "labels": []string{"alpha"}},
			}})
		}
		if _, err := writer.Apply(ctx, by, model.ChangeSet{Ops: ops}, model.WriteMeta{Method: "tx.apply", IdempotencyKey: strings.Repeat("1", 32)}); err != nil {
			t.Fatal(err)
		}
		return 2, 1
	}, false, cutoverTime, markClaimable)
	scope := model.ScopeSelector{Type: "group", ID: "scope-now"}
	signingKey := []byte(strings.Repeat("k", 32))
	rt, err := composition.Open(ctx, composition.Config{
		Driver: "sqlite", DSN: path, DefaultScope: &scope, CursorKey: signingKey,
		Ontology: &composition.OntologyConfig{Source: service.StaticOntologySource(model.RefByID("ontology/test", "0"))},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close(context.Background())
	host := httptest.NewServer(rt.HTTPHandler)
	defer host.Close()
	transport, err := client.NewHTTP(client.HTTPConfig{Server: host.URL})
	if err != nil {
		t.Fatal(err)
	}
	defer transport.Close()
	selected, err := client.NewScoped(transport, scope, "migrated-labels")
	if err != nil {
		t.Fatal(err)
	}
	call := func(t *testing.T, method string, params map[string]any, key string, out any) {
		t.Helper()
		result, err := selected.Call(ctx, method, params, key)
		if err != nil {
			t.Fatalf("%s: %v", method, err)
		}
		if out != nil {
			if err := json.Unmarshal(result.JSON, out); err != nil {
				t.Fatalf("%s: %s (%v)", method, result.JSON, err)
			}
		}
	}

	t.Run("history cursor", func(t *testing.T) {
		const method = "history.query"
		revision := model.Natural64(proof.Commitment.Revision)
		params := map[string]any{
			"asOf":   map[string]any{"revision": revision},
			"filter": map[string]any{"types": []string{"issue"}, "excludeLabels": []string{"stable"}},
			"limit":  1,
		}
		checkPage := func(p service.BeadPage, want string) {
			t.Helper()
			if len(p.Items) != 1 || p.Items[0].ID != want || p.AsOf.Revision != revision {
				t.Fatalf("expected only %s at revision %s, got %+v", want, revision, p)
			}
		}
		var first service.BeadPage
		call(t, method, params, "", &first)
		checkPage(first, id)

		// Before hydration task-1 passed the exclusion and occupied offset 0.
		// Recreate its signed version-1 continuation at offset 1 with the
		// same request, snapshot and unfiltered scope commitment.
		encoded, _, ok := strings.Cut(first.NextCursor, ".")
		if !ok {
			t.Fatalf("missing signed continuation: %q", first.NextCursor)
		}
		body, err := base64.RawURLEncoding.DecodeString(encoded)
		if err != nil {
			t.Fatal(err)
		}
		var payload map[string]json.RawMessage
		if err := json.Unmarshal(body, &payload); err != nil {
			t.Fatal(err)
		}
		if string(payload["version"]) != "3" || string(payload["offset"]) != "1" || len(payload["scopeCommitment"]) == 0 {
			t.Fatalf("unexpected signed scoped history position: %s", body)
		}
		payload["version"] = json.RawMessage(`1`)
		body = testJSON(t, payload)
		mac := hmac.New(sha256.New, signingKey)
		_, _ = mac.Write(body)
		params["cursor"] = base64.RawURLEncoding.EncodeToString(body) + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
		_, err = selected.Call(ctx, method, params, "")
		var remote *wire.Error
		if !errors.As(err, &remote) || remote.Data.Code != "cursor_invalid" {
			t.Fatalf("pre-fix history cursor: got %v, want cursor_invalid", err)
		}

		params["cursor"] = first.NextCursor
		var last service.BeadPage
		call(t, method, params, "", &last)
		checkPage(last, lastID)
		if last.NextCursor != "" || last.AsOf != first.AsOf {
			t.Fatalf("expected final page at %+v, got %+v", first.AsOf, last)
		}
	})

	viewResources := []string{"task-1", id}
	for _, tc := range []struct {
		name           string
		grouped, stale bool
	}{
		{"ordinary", false, false},
		{"grouped", true, false},
		{"stale", false, true},
		{"grouped stale", true, true},
	} {
		t.Run("cursor/"+tc.name, func(t *testing.T) {
			definition := map[string]any{
				"filter": map[string]any{"types": []string{"issue"}, "resources": viewResources},
				"fields": []string{"id"}, "sort": []string{"title"}, "budgetTokens": 1,
			}
			if tc.grouped {
				definition["groupBy"] = []string{"type"}
			}
			type page struct {
				Items      []service.Bead
				Groups     []struct{ Items []service.Bead }
				NextCursor string
				AsOf       json.RawMessage
			}
			checkItem := func(p page, want string) {
				t.Helper()
				items := p.Items
				if tc.grouped {
					if len(p.Groups) != 1 || len(items) != 0 {
						t.Fatalf("expected one group and no top-level items: %+v", p)
					}
					items = p.Groups[0].Items
				}
				if len(items) != 1 || items[0].ID != want {
					t.Fatalf("page items = %+v, want %s", items, want)
				}
			}
			params := map[string]any{"definition": definition}
			if tc.stale {
				params["stale"] = map[string]any{"days": 1}
			}
			var first page
			call(t, "view.run", params, "", &first)
			checkItem(first, id)

			// The old evaluator emitted task-1 first. Recreate its version-1
			// cursor with the retained key and the fresh cursor's request bindings.
			parts := strings.Split(first.NextCursor, ".")
			if len(parts) != 3 || parts[0] != "v1" {
				t.Fatalf("missing or malformed continuation: %q", first.NextCursor)
			}
			body, err := base64.RawURLEncoding.DecodeString(parts[1])
			if err != nil {
				t.Fatal(err)
			}
			var payload map[string]json.RawMessage
			if err := json.Unmarshal(body, &payload); err != nil {
				t.Fatal(err)
			}
			payload["version"] = json.RawMessage(`1`)
			if tc.stale {
				resume := sha256.Sum256([]byte("task-1"))
				payload["staleResume"] = testJSON(t, fmt.Sprintf("%x", resume))
			}
			body = testJSON(t, payload)
			mac := hmac.New(sha256.New, signingKey)
			_, _ = mac.Write(body)
			params["cursor"] = "v1." + base64.RawURLEncoding.EncodeToString(body) + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
			_, err = selected.Call(ctx, "view.run", params, "")
			var remote *wire.Error
			if !errors.As(err, &remote) || remote.Data.Code != "cursor_invalid" {
				t.Fatalf("pre-fix cursor: got %v, want cursor_invalid", err)
			}

			var second page
			params["cursor"] = first.NextCursor
			call(t, "view.run", params, "", &second)
			checkItem(second, "task-1")
			if second.NextCursor != "" || !bytes.Equal(first.AsOf, second.AsOf) {
				t.Fatalf("expected final page at %s, got %+v", first.AsOf, second)
			}
		})
	}

	// The label comes from migration. Supply an explicit slug through the
	// ordinary marked writer so the projection exercises both identities.
	call(t, "tx.apply", map[string]any{"changeSet": map[string]any{"ops": []any{
		map[string]any{"kind": "patch", "target": model.NodeRefByID(id), "slug": slug},
	}}}, strings.Repeat("2", 32), nil)

	var got service.GetResult
	call(t, "bead.get", map[string]any{"id": model.NodeRefByID(id)}, "", &got)
	if got.Bead.ID != id || got.Bead.Name != title || !slices.Equal(got.Bead.Labels, []string{"alpha"}) {
		t.Fatalf("migrated bead.get: %+v", got.Bead)
	}
	for _, tc := range []struct {
		field, id string
		labels    []string
	}{
		{"labels", id, []string{"alpha"}},
		{"excludeLabels", "task-1", []string{"stable", "urgent"}},
	} {
		t.Run("ready/"+tc.field, func(t *testing.T) {
			var page struct{ Items []service.Bead }
			filter := map[string]any{"types": []string{"issue"}, "resources": viewResources, tc.field: []string{"alpha"}}
			call(t, "bead.ready", map[string]any{"filter": filter}, "", &page)
			if len(page.Items) != 1 || page.Items[0].ID != tc.id || !slices.Equal(page.Items[0].Labels, tc.labels) {
				t.Fatalf("migrated bead.ready %s: %+v", tc.field, page.Items)
			}
		})
	}

	run := func(t *testing.T, definition map[string]any) []service.Bead {
		t.Helper()
		var page struct{ Items []service.Bead }
		call(t, "view.run", map[string]any{"definition": definition}, "", &page)
		return page.Items
	}
	for _, tc := range []struct {
		name        string
		fields      []string
		hasIdentity bool
		hasLabels   bool
		hasTitle    bool
	}{
		{"default", nil, true, true, true},
		{"fields", []string{"status", "labels", "fields", "metadata"}, false, true, true},
		{"title", []string{"fields.title"}, false, false, true},
		{"identity", []string{"id", "type", "name", "slug"}, true, false, false},
		{"narrow", []string{"id", "type"}, false, false, false},
		{"empty", []string{}, false, false, false},
	} {
		t.Run("projection/"+tc.name, func(t *testing.T) {
			definition := map[string]any{"filter": map[string]any{"resources": []string{id}}}
			if tc.fields != nil {
				definition["fields"] = tc.fields
			}
			items := run(t, definition)
			if len(items) != 1 || items[0].ID != id {
				t.Fatalf("view.run matched %+v", items)
			}
			item := items[0]
			if tc.hasIdentity {
				if item.Name != title || item.Slug == nil || *item.Slug != slug {
					t.Fatalf("view identity: %+v", item)
				}
			} else if item.Name != "" || item.Slug != nil {
				t.Fatalf("unexpected view identity: %+v", item)
			}
			var labels []string
			if tc.hasLabels {
				labels = []string{"alpha"}
			}
			if !reflect.DeepEqual(item.Labels, labels) {
				t.Fatalf("view labels = %#v, want %#v", item.Labels, labels)
			}
			if tc.hasTitle {
				if item.Fields["title"] != title || (tc.name == "title" && len(item.Fields) != 1) {
					t.Fatalf("view title projection: %+v", item.Fields)
				}
			} else if item.Fields != nil {
				t.Fatalf("unexpected view fields: %+v", item.Fields)
			}
		})
	}
	for _, tc := range []struct {
		name  string
		query string
		sort  []string
		want  []string
	}{
		{"title", "title=Alpha", nil, []string{id}},
		{"label", "label=alpha", nil, []string{id}},
		{"sort asc", "", []string{"title"}, []string{id, "task-1"}},
		{"sort desc", "", []string{"-title"}, []string{"task-1", id}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			filter := map[string]any{"types": []string{"issue"}, "resources": viewResources}
			definition := map[string]any{"filter": filter}
			if tc.query != "" {
				filter["query"] = tc.query
			}
			if tc.sort != nil {
				definition["sort"] = tc.sort
			}
			items := run(t, definition)
			ids := make([]string, len(items))
			for i, item := range items {
				ids[i] = item.ID
			}
			if !slices.Equal(ids, tc.want) {
				t.Fatalf("view.run returned %v, want %v", ids, tc.want)
			}
		})
	}
}

func TestStockMarkedScopeHandlersShareAuthority(t *testing.T) {
	ctx := t.Context()
	// Every replayed image must have an ontology at its own revision.
	path, proof, _ := migratedShadowWithHistory(t, 1, nil, true, markClaimable)
	scope := model.ScopeSelector{Type: "group", ID: "scope-now"}
	rt, err := composition.Open(ctx, composition.Config{
		Driver: "sqlite", DSN: path, DefaultScope: &scope,
		Ontology: &composition.OntologyConfig{Source: service.StaticOntologySource(model.RefByID("ontology/test", "0"))},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close(context.Background())
	host := httptest.NewServer(rt.HTTPHandler)
	defer host.Close()
	transport, err := client.NewHTTP(client.HTTPConfig{Server: host.URL})
	if err != nil {
		t.Fatal(err)
	}
	defer transport.Close()
	selected, err := client.NewScoped(transport, scope, "scope-rehearsal")
	if err != nil {
		t.Fatal(err)
	}
	call := func(method string, params map[string]any, key string) []byte {
		t.Helper()
		result, err := selected.Call(ctx, method, params, key)
		if err != nil {
			t.Fatalf("%s: %v", method, err)
		}
		return result.JSON
	}
	if schema := call("ontology.schema", map[string]any{"type": "issue"}, ""); !bytes.Contains(schema, []byte("properties")) {
		t.Fatalf("scope ontology schema: %s", schema)
	}
	ready := call("bead.ready", map[string]any{"countOnly": true, "groupByType": true}, "")
	var counted struct {
		Count  *int
		Groups map[string]int
	}
	if err := json.Unmarshal(ready, &counted); err != nil || counted.Count == nil || *counted.Count != 1 || counted.Groups["issue"] != 1 {
		t.Fatalf("typed ready count: %s (%v)", ready, err)
	}
	// Execute an ordinary transaction after the publication boundary.
	commit := call("tx.apply", map[string]any{"changeSet": map[string]any{"ops": []any{
		map[string]any{"kind": "patch", "target": model.NodeRefByID("task-1"), "name": "Scoped task edit"},
	}}}, strings.Repeat("8", 32))
	var applied struct{ Revision model.Revision }
	if err := json.Unmarshal(commit, &applied); err != nil || applied.Revision == model.Natural64(proof.Commitment.Revision) {
		t.Fatalf("scoped transaction: %s (%v)", commit, err)
	}
	for _, at := range []model.Revision{model.Natural64(proof.Commitment.Revision - 1), applied.Revision} {
		history := call("history.query", map[string]any{"asOf": map[string]any{"revision": at}}, "")
		if !bytes.Contains(history, []byte("task-1")) || bytes.Contains(history, []byte("gone-1")) {
			t.Fatalf("history scope at %s: %s", at, history)
		}
	}
	view := call("view.run", map[string]any{"definition": map[string]any{"filter": map[string]any{"types": []string{"issue"}}}}, "")
	if !bytes.Contains(view, []byte("task-1")) || bytes.Contains(view, []byte("gone-1")) {
		t.Fatalf("view scope: %s", view)
	}
	var replayedEvents bytes.Buffer
	_, err = selected.WalkEvents(ctx, map[string]any{"events": []string{"bead.updated"}}, "", 100, func(page client.EventPage) error {
		for _, event := range page.Events {
			replayedEvents.Write(event)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("event.list: %+v", err)
	}
	if !bytes.Contains(replayedEvents.Bytes(), []byte("Scoped task edit")) || bytes.Contains(replayedEvents.Bytes(), []byte("gone-1")) {
		t.Fatalf("event scope: %s", replayedEvents.Bytes())
	}
	var live struct {
		SessionID string
		Principal model.PrincipalRef
	}
	if err := json.Unmarshal(call("session.open", nil, ""), &live); err != nil || live.SessionID == "" {
		t.Fatalf("open session: %+v, %v", live, err)
	}
	params := map[string]any{"id": model.NodeRefByID("task-1"), "_meta": map[string]any{"agent": "scope-rehearsal"}}
	raw := testJSON(t, map[string]any{"jsonrpc": "2.0", "id": "watch", "method": "bead.watch", "params": params})
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, host.URL+"/rpc/v1", bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Plug-RPC", "1")
	request.Header.Set("Plug-Session", live.SessionID)
	response, err := host.Client().Do(request)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(response.Body)
	response.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	var opened struct {
		Result struct{ SubscriptionID string }
	}
	if err := json.Unmarshal(body, &opened); err != nil || opened.Result.SubscriptionID == "" {
		t.Fatalf("defaulted bead watch: %s, %v", body, err)
	}
	watchCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	subscription, err := rt.Watches.AttachSession(watchCtx, opened.Result.SubscriptionID, live.SessionID, live.Principal)
	if err != nil {
		t.Fatal(err)
	}
	defer subscription.Close()
	if frame, err := subscription.Next(watchCtx); err != nil || frame.Cursor == "" {
		t.Fatalf("scoped initial watch: %+v, %v", frame, err)
	}
	key := strings.Repeat("9", 32)
	filter := map[string]any{"filter": map[string]any{"resources": []string{"task-1"}}}
	claim := call("bead.claimNext", filter, key)
	var claimed model.Commit
	if err := json.Unmarshal(claim, &claimed); err != nil || len(claimed.Results) != 1 ||
		claimed.Results[0].Ref.ID != "task-1" || claimed.LeaseExpiresAt == nil || claimed.LeaseTtlMs == nil {
		t.Fatalf("scoped queue claim: %s (%v)", claim, err)
	}
	replay, err := selected.Call(ctx, "bead.claimNext", filter, key)
	if err != nil || !replay.Replayed || !bytes.Equal(claim, replay.JSON) {
		t.Fatalf("scoped queue receipt: first %s, replay %+v (%v)", claim, replay, err)
	}
}

func TestStockTypedReadersAndClaimRequireScopeNodeRead(t *testing.T) {
	ctx := rpc.WithPrincipal(t.Context(), model.PrincipalRef{Kind: "user", ID: "user:scope-denial"})
	path, _, _ := migratedShadow(t, 1)
	scope := model.ScopeSelector{Type: "group", ID: "scope-now"}
	rt, err := composition.Open(ctx, composition.Config{
		Driver: "sqlite", DSN: path, DefaultScope: &scope,
		Ontology:   &composition.OntologyConfig{Source: service.StaticOntologySource(model.RefByID("ontology/test", "0"))},
		Compaction: &service.CompactionConfig{ThresholdDays: map[int]int{1: 30}},
		NodeReadAccess: func(_ context.Context, _ model.PrincipalRef, _ driver.Reader, ref model.Ref) error {
			if ref.ID == scope.ID {
				return &model.Error{Data: model.ErrorData{Code: "forbidden"}}
			}
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close(context.Background())
	c, err := client.NewScoped(inprocess.New(rt.RPC), scope, "scope-denial")
	if err != nil {
		t.Fatal(err)
	}
	// A member remains readable by point ID even while its scope node is denied.
	if reply, err := c.Call(ctx, "bead.get", map[string]any{"id": model.NodeRefByID("task-1")}, ""); err != nil ||
		!bytes.Contains(reply.JSON, []byte("task-1")) {
		t.Fatalf("readable member control: %s, %v", reply.JSON, err)
	}
	for _, test := range []struct {
		method string
		params map[string]any
		key    string
	}{
		{method: "bead.blocked"},
		{method: "bead.cycles"},
		{method: "gate.list"},
		{method: "admin.compact", params: map[string]any{"dryRun": true}, key: strings.Repeat("1", 32)},
		{method: "agent.brief"},
		{method: "bead.claimNext", key: strings.Repeat("2", 32)},
	} {
		t.Run(test.method, func(t *testing.T) {
			callCtx := ctx
			if test.method == "admin.compact" {
				// Use the admitted local admin route so the call reaches the
				// scope check. The other calls exercise a User principal.
				callCtx = t.Context()
			}
			reply, err := c.Call(callCtx, test.method, test.params, test.key)
			var refusal *wire.Error
			if !errors.As(err, &refusal) || refusal.Data.Code != "not_found" || len(reply.JSON) != 0 {
				t.Fatalf("scope-node denial: result=%s err=%v", reply.JSON, err)
			}
		})
	}
}

func TestStockTypedClaimNextFencesScopeGrantChanges(t *testing.T) {
	path, _, _ := migratedShadow(t, 1, markClaimable)
	scope := model.ScopeSelector{Type: "group", ID: "scope-now"}
	ctx := model.WithScope(t.Context(), scope)
	by := model.PrincipalRef{Kind: "user", ID: "user:scope-fence"}
	var generation atomic.Uint64
	var deny, revokeDuringDecision atomic.Bool
	rt, err := composition.Open(ctx, composition.Config{
		Driver: "sqlite", DSN: path, DefaultScope: &scope,
		Ontology:             &composition.OntologyConfig{Source: service.StaticOntologySource(model.RefByID("ontology/test", "0"))},
		ReadPolicyGeneration: func(context.Context) (uint64, error) { return generation.Load(), nil },
		NodeReadAccess: func(_ context.Context, _ model.PrincipalRef, _ driver.Reader, ref model.Ref) error {
			if ref.ID == scope.ID {
				if deny.Load() {
					return &model.Error{Data: model.ErrorData{Code: "forbidden"}}
				}
				if revokeDuringDecision.Swap(false) {
					deny.Store(true)
					generation.Add(1)
				}
			}
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close(context.Background())
	before, err := rt.Store.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	selector := service.ScopeFromSelector(&scope)
	page, err := rt.Service.ClaimNextReadyPage(ctx, by, service.ReadyRequest{Project: "Current", Scope: selector})
	if err != nil || len(page.Items) != 1 || page.Items[0].ID != "task-1" || page.ScopeCommitment == "" {
		t.Fatalf("ready control: %+v, %v", page, err)
	}
	revokeDuringDecision.Store(true)
	_, err = rt.Service.ClaimWithOutcome(ctx, by, service.ClaimRequest{
		ID: model.RefByID("task-1", "0"), Scope: selector, ScopeCommitment: page.ScopeCommitment,
	}, model.WriteMeta{Method: "bead.claimNext", Scope: &scope, Project: "Current", IdempotencyKey: strings.Repeat("4", 32)})
	var refusal *model.Error
	if !errors.As(err, &refusal) || refusal.Data.Code != "write_conflict" || revokeDuringDecision.Load() {
		t.Fatalf("scope grant changed during candidate decision: %v", err)
	}

	deny.Store(false)
	skipWorkflow := false
	filter := &service.Filter{Resources: []string{"no-such-item"}, IncludeEphemeral: &skipWorkflow}
	page, err = rt.Service.ClaimNextReadyPage(ctx, by, service.ReadyRequest{Project: "Current", Scope: selector, Filter: filter})
	if err != nil || len(page.Items) != 0 || page.ScopeCommitment == "" {
		t.Fatalf("empty ready control: %+v, %v", page, err)
	}
	deny.Store(true)
	generation.Add(1)
	probed := false
	_, err = rt.Service.CommitClaimNextEmpty(ctx, by, service.ClaimNextRequest{Project: "Current", Scope: selector, Filter: filter},
		model.WriteMeta{Scope: &scope, ScopeCommitment: page.ScopeCommitment, IdempotencyKey: strings.Repeat("5", 32)},
		func(context.Context, driver.Reader) (bool, error) { probed = true; return false, nil })
	if !errors.As(err, &refusal) || refusal.Data.Code != "not_found" || probed {
		t.Fatalf("terminal queue published after scope revocation: %v, probe=%t", err, probed)
	}
	after, err := rt.Store.Meta(ctx)
	if err != nil || after.Head != before.Head {
		t.Fatalf("revoked queue altered the graph: %+v, %v", after, err)
	}
}

func TestStockTypedClaimNextFencesLedgerScopeGrant(t *testing.T) {
	path, _, _ := migratedShadow(t, 1, markClaimable)
	scope := model.ScopeSelector{Type: "group", ID: "scope-now"}
	ctx := model.WithScope(t.Context(), scope)
	by := model.PrincipalRef{Kind: "user", ID: "user:ledger-scope-fence"}
	grant := model.RefByID("config/scope-read-grant", "0")
	var runtime *composition.Runtime
	var withdraw atomic.Bool
	var revocation model.Revision
	rt, err := composition.Open(ctx, composition.Config{
		Driver: "sqlite", DSN: path, DefaultScope: &scope,
		Ontology:             &composition.OntologyConfig{Source: service.StaticOntologySource(model.RefByID("ontology/test", "0"))},
		ReadPolicyGeneration: func(context.Context) (uint64, error) { return 0, nil },
		NodeReadAccess: func(ctx context.Context, _ model.PrincipalRef, r driver.Reader, ref model.Ref) error {
			if ref.ID != scope.ID {
				return nil
			}
			rows, err := r.Get(ctx, []model.Ref{grant})
			if err != nil {
				return err
			}
			if len(rows) != 1 || string(rows[0].Body) != `{"granted":true}` {
				return &model.Error{Data: model.ErrorData{Code: "forbidden"}}
			}
			if withdraw.Swap(false) {
				// Commit the withdrawal after reading the grant on the
				// decision snapshot. The off-ledger generation stays fixed.
				entry, err := conformance.Seed(ctx, runtime.Store, runtime.Lease, driver.ChangesetHeader{}, []conformance.FixtureChange{{
					Ref: grant, Kind: "config", Op: model.OpPatch, Body: []byte(`{"granted":false}`),
				}})
				if err != nil {
					return err
				}
				revocation = entry.Revision
			}
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	runtime = rt
	defer rt.Close(context.Background())
	_, err = conformance.Seed(ctx, rt.Store, rt.Lease, driver.ChangesetHeader{}, []conformance.FixtureChange{{
		Ref: grant, Kind: "config", Op: model.OpCreate, Body: []byte(`{"granted":true}`),
	}})
	if err != nil {
		t.Fatal(err)
	}
	selector := service.ScopeFromSelector(&scope)
	page, err := rt.Service.ClaimNextReadyPage(ctx, by, service.ReadyRequest{Project: "Current", Scope: selector})
	if err != nil || len(page.Items) != 1 || page.Items[0].ID != "task-1" || page.ScopeCommitment == "" {
		t.Fatalf("ready control: %+v, %v", page, err)
	}
	withdraw.Store(true)
	_, err = rt.Service.ClaimWithOutcome(ctx, by, service.ClaimRequest{
		ID: model.RefByID("task-1", "0"), Scope: selector, ScopeCommitment: page.ScopeCommitment,
	}, model.WriteMeta{Method: "bead.claimNext", Scope: &scope, Project: "Current", IdempotencyKey: strings.Repeat("6", 32)})
	var refusal *model.Error
	if !errors.As(err, &refusal) || refusal.Data.Code != "not_found" || revocation.IsZero() {
		t.Fatalf("claim after ledger-backed scope withdrawal: %v, revision=%s", err, revocation)
	}
	after, err := rt.Store.Meta(ctx)
	if err != nil || after.Head != revocation {
		t.Fatalf("claim advanced the graph beyond the grant withdrawal: %+v, %v", after, err)
	}
}

type coverageInventoryReads struct {
	driver.Store
	full, metadata, history int
	cutover, preCutover     model.Revision
	changeMeta              func(driver.Meta) driver.Meta
	removedMarker           bool
	changeMapping           func(*driver.Record)
}

func (s *coverageInventoryReads) Meta(ctx context.Context) (driver.Meta, error) {
	meta, err := s.Store.Meta(ctx)
	if err == nil && s.changeMeta != nil {
		meta = s.changeMeta(meta)
	}
	return meta, err
}

func (s *coverageInventoryReads) Read(ctx context.Context, view driver.View) (driver.Reader, error) {
	if view.At != nil && (*view.At == s.cutover || *view.At == s.preCutover) {
		s.history++
	}
	reader, err := s.Store.Read(ctx, view)
	if err == nil && s.removedMarker {
		return removedCoverageMarker{reader}, nil
	}
	if err == nil && s.changeMapping != nil {
		return coverageMappingReader{
			Reader: reader, EdgePropertyInstallReader: reader.(driver.EdgePropertyInstallReader),
			EdgePropertyIndexReader: reader.(driver.EdgePropertyIndexReader), change: s.changeMapping,
		}, nil
	}
	return reader, err
}

type coverageMappingReader struct {
	driver.Reader
	driver.EdgePropertyInstallReader
	driver.EdgePropertyIndexReader
	change func(*driver.Record)
}

func (r coverageMappingReader) Get(ctx context.Context, refs []model.Ref) ([]driver.Record, error) {
	rows, err := r.Reader.Get(ctx, refs)
	for i := range rows {
		if rows[i].Ref.ID == scopemigration.MappingID {
			r.change(&rows[i])
		}
	}
	return rows, err
}

type removedCoverageMarker struct{ driver.Reader }

func (r removedCoverageMarker) Observe(ctx context.Context, keys []driver.LockKey) ([]driver.LockState, error) {
	states, err := r.Reader.Observe(ctx, keys)
	for i := range states {
		if ref := states[i].Key.Ref; ref != nil && ref.ID == scopemigration.MarkerID {
			states[i].Present = false
		}
	}
	return states, err
}

func (s *coverageInventoryReads) ReadCheckpointInventory(ctx context.Context, view driver.View) (driver.CheckpointInventory, error) {
	s.full++
	return s.Store.(driver.CheckpointInventoryStore).ReadCheckpointInventory(ctx, view)
}

func (s *coverageInventoryReads) ReadCheckpointInventoryMetadata(ctx context.Context, view driver.View) (driver.CheckpointInventory, error) {
	s.metadata++
	return s.Store.(driver.CheckpointInventoryMetadataStore).ReadCheckpointInventoryMetadata(ctx, view)
}

func TestMarkedOrdinaryWritesReuseVerifiedCoverageInventory(t *testing.T) {
	ctx := t.Context()
	// Teams inherit the issue workflow. Enable a close transition that
	// changes scope target eligibility and therefore refreshes coverage.
	path, proof, _ := migratedShadow(t, 1, func(source *ontology.Source) {
		wf := source.Base.Workflows["issue"]
		wf.Transitions = []ontology.Rule{{
			From: []string{"todo"}, To: "done",
			Guards: []ontology.Guard{{Kind: ontology.NoOpenChildren}, {Kind: ontology.NoOpenBlockers}},
		}}
		source.Base.Workflows["issue"] = wf
	})
	store := openSQLite(t, path)
	defer store.Close()
	lease, err := store.Lease(ctx, "coverage-cache", driver.LeaseTTL)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Release(ctx)
	provider, err := pluginhost.NewStockWorkflow(store, lease, proof.Commitment.Pins.Incarnation)
	if err != nil || provider == nil {
		t.Fatalf("open workflow: %v", err)
	}
	installed := identityOntology(t, store)
	counted := &coverageInventoryReads{
		Store: store, cutover: model.Natural64(proof.Commitment.Revision), preCutover: model.Natural64(proof.Commitment.Pins.Head),
	}
	cache := scopemigration.NewCoverageRefreshCache()
	var refreshed int
	var lastDigest string
	opts := append(service.NodeIdentityOptions(store, nil), pipeline.WithOntology(installed),
		pipeline.WithCoverageRefresh(func(ctx context.Context, base driver.CoreSnapshotExpectation, changes []driver.Record, mutation *driver.CheckpointMutation) (*scopecoverage.Publication, error) {
			warm, err := scopemigration.PrepareCoverageRefreshWithCache(ctx, counted, base, changes, mutation, nil, cache)
			if err != nil || warm == nil {
				return warm, err
			}
			cold, err := scopemigration.PrepareCoverageRefresh(ctx, store, base, changes, mutation, nil)
			if err != nil {
				t.Fatal(err)
			}
			if cold == nil {
				t.Fatal("cold refresh omitted publication")
			}
			// PublicationDigest hashes the complete certificate including
			// ProviderDigest from the projected head, base.Head + 1.
			got, _ := warm.Digest()
			want, _ := cold.Digest()
			if got != want || got == lastDigest {
				t.Fatalf("warm certificate=%s cold=%s previous=%s", got, want, lastDigest)
			}
			lastDigest = got
			refreshed++
			return warm, nil
		}),
	)
	svc := service.New(store, lease, pipeline.New(store, lease, opts...), service.WithOntology(installed), service.WithWorkflow(provider))
	by := model.PrincipalRef{Kind: "user", ID: "user:fixture"}
	writeMeta := func(n int) model.WriteMeta {
		return model.WriteMeta{Project: "Current", IdempotencyKey: fmt.Sprintf("%032x", n)}
	}
	create := func(key int) (model.Commit, error) {
		return svc.Create(ctx, by, service.CreateRequest{Type: "team", Name: fmt.Sprintf("Cache fixture %d", key)}, writeMeta(key))
	}
	first, err := create(1)
	if err != nil || len(first.Results) != 1 || counted.full != 1 || counted.metadata != 1 || refreshed != 1 {
		t.Fatalf("initial create: %+v full=%d metadata=%d refreshes=%d err=%v", first, counted.full, counted.metadata, refreshed, err)
	}
	coldHistory := counted.history
	if coldHistory == 0 {
		t.Fatal("first refresh never authenticated the cutover")
	}
	if _, err := create(2); err != nil || counted.full != 1 || counted.metadata != 2 || refreshed != 2 {
		t.Fatalf("warm create: full=%d metadata=%d refreshes=%d err=%v", counted.full, counted.metadata, refreshed, err)
	}
	if _, err := svc.Update(ctx, by, service.UpdateRequest{ID: first.Results[0].Ref, Name: "Renamed cache fixture"}, writeMeta(3)); err != nil || counted.full != 1 {
		t.Fatalf("ordinary update: full=%d err=%v", counted.full, err)
	}
	beforeClose, beforeMetadata := refreshed, counted.metadata
	closed, err := svc.Close(ctx, by, service.CloseRequest{ID: first.Results[0].Ref}, writeMeta(4))
	if err != nil || len(closed.Results) != 1 || counted.full != 1 || counted.metadata != beforeMetadata+1 || refreshed != beforeClose+1 {
		t.Fatalf("ordinary close: %+v full=%d metadata=%d refreshes=%d (before %d) err=%v", closed, counted.full, counted.metadata, refreshed, beforeClose, err)
	}
	if counted.history != coldHistory {
		t.Fatalf("warm creates and close reopened historical snapshots: cold=%d now=%d", coldHistory, counted.history)
	}
	checkpoints := store.(driver.CheckpointStore)
	readCheckpoint := func() driver.Checkpoint {
		t.Helper()
		checkpoint, err := checkpoints.LoadCheckpoint(ctx, driver.SourcePlaneWorkflowNamespaceV1)
		if err != nil {
			t.Fatal(err)
		}
		return checkpoint
	}
	previousCheckpoint := readCheckpoint()
	claim := writeMeta(5)
	claim.Method = "bead.claimNext"
	if _, found, replay, err := provider.ClaimNext(ctx, by, "Current", []string{"issue"}, claim); err != nil || found || replay {
		t.Fatalf("advance checkpoint generation: found=%v replay=%v err=%v", found, replay, err)
	}
	advanced := readCheckpoint()
	if meta, err := store.Meta(ctx); err != nil || meta.Head != closed.Revision || !driver.WorkflowReceiptOnly(previousCheckpoint, advanced) {
		t.Fatalf("claimNext did not advance only the checkpoint: old generation=%d new=%d head=%s err=%v", previousCheckpoint.Generation, advanced.Generation, meta.Head, err)
	}
	if _, err := create(6); err != nil || counted.full != 2 {
		t.Fatalf("changed generation did not take the full inventory path: full=%d err=%v", counted.full, err)
	}
	current, err := store.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	currentBase := driver.CoreSnapshotExpectation{StoreID: current.StoreID, Incarnation: current.Incarnation, Head: current.Head}
	reader, err := store.Read(ctx, driver.View{Incarnation: current.Incarnation, At: &current.Head})
	if err != nil {
		t.Fatal(err)
	}
	records, err := reader.Get(ctx, []model.Ref{first.Results[0].Ref})
	if err := errors.Join(err, reader.Close()); err != nil || len(records) != 1 {
		t.Fatalf("read closed team: %v, %v", records, err)
	}
	refresh := func(changes []driver.Record) (*scopecoverage.Publication, error) {
		return scopemigration.PrepareCoverageRefreshWithCache(ctx, counted, currentBase, changes, nil, nil, cache)
	}
	for range 2 {
		if pub, err := refresh(records); err != nil || pub != nil || counted.history != coldHistory || counted.full != 2 {
			t.Fatalf("endpoint-preserving refresh reread the archive: history=%d full=%d publication=%v err=%v", counted.history, counted.full, pub != nil, err)
		}
	}
	mappingReads := 0
	counted.changeMapping = func(row *driver.Record) {
		mappingReads++
		row.Body = []byte(`{}`)
	}
	if pub, err := refresh(records); pub != nil || err == nil || !strings.Contains(err.Error(), "sealed mapping differs") ||
		mappingReads != 1 || counted.history != coldHistory || counted.full != 2 {
		t.Fatalf("endpoint-preserving refresh accepted a tampered mapping: history=%d full=%d mapping=%d publication=%v err=%v",
			counted.history, counted.full, mappingReads, pub != nil, err)
	}
	counted.changeMapping = nil
	counted.changeMeta = func(meta driver.Meta) driver.Meta {
		meta.HistoryFloor = counted.cutover
		return meta
	}
	var truncated driver.ErrTruncated
	if _, err := refresh(nil); !errors.As(err, &truncated) || truncated.Floor != counted.cutover {
		t.Fatalf("cached cutover accepted truncated history: %v", err)
	}
	counted.changeMeta = func(meta driver.Meta) driver.Meta {
		meta.Incarnation = "changed-incarnation"
		return meta
	}
	var changed driver.ErrIncarnationChanged
	if _, err := refresh(nil); !errors.As(err, &changed) {
		t.Fatalf("cached cutover accepted changed incarnation: %v", err)
	}
	counted.changeMeta = nil
	counted.removedMarker = true
	if _, err := refresh(nil); err == nil || !strings.Contains(err.Error(), "migration marker was removed") {
		t.Fatalf("cached cutover accepted removed marker: %v", err)
	}
	counted.removedMarker = false
	if counted.history != coldHistory {
		t.Fatalf("warm identity refusals reopened archived history: cold=%d now=%d", coldHistory, counted.history)
	}
	cache.Clear()
	if pub, err := refresh(nil); err != nil || pub == nil || counted.history <= coldHistory || counted.full != 3 {
		t.Fatalf("clear did not reauthenticate the cutover: history=%d full=%d publication=%v err=%v", counted.history, counted.full, pub != nil, err)
	}
	reopenedHistory := counted.history
	if pub, err := refresh(nil); err != nil || pub == nil || counted.history != reopenedHistory || counted.full != 3 {
		t.Fatalf("refilled archive was not reused: history=%d full=%d publication=%v err=%v", counted.history, counted.full, pub != nil, err)
	}
	if _, err := checkpoints.SaveCheckpoint(ctx, lease, "plugin/unexpected/default/durable", 0, []byte("unexpected")); err != nil {
		t.Fatal(err)
	}
	before, err := store.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// The service's creation policy also checks installed coverage and can
	// reject the unknown key before reaching the refresh builder.
	base := driver.CoreSnapshotExpectation{StoreID: before.StoreID, Incarnation: before.Incarnation, Head: before.Head}
	beforeMetadata = counted.metadata
	rejected, err := scopemigration.PrepareCoverageRefreshWithCache(ctx, counted, base, nil, nil, nil, cache)
	if rejected != nil || !errors.Is(err, driver.ErrUnsupported) || counted.full != 4 || counted.metadata != beforeMetadata+1 {
		t.Fatalf("unknown key did not force full inventory refusal: full=%d metadata=%d err=%v", counted.full, counted.metadata, err)
	}
	_, err = create(7)
	after, metaErr := store.Meta(ctx)
	if err == nil || metaErr != nil || before.Head != after.Head {
		t.Fatalf("creation with an unknown checkpoint: head=%s -> %s err=%v meta=%v", before.Head, after.Head, err, metaErr)
	}
}
