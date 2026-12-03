package v1ordinary_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/gatestate"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/pipeline"
	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// heldPoolReaders leaves exactly the two general PostgreSQL pool connections
// one write attempt needs (its pinned reader and its write transaction): the
// store opens 96 connections and reserves two (lock and lease renewal).
const heldPoolReaders = 92

// TestGuardedCreateNeedsNoExtraPoolConnection is an engine-level regression
// (labelled diagnostic, not a public-wire cell): on PostgreSQL a write holds
// the store-wide meta row lock from Head to Commit, so nothing inside the
// transaction may ask the pool for another connection. With every other
// general connection held by a pinned reader, an ordinary issue create and a
// guarded release create (which stages its sealed gate state) both commit
// within the Writer's 2 s budget. Each create runs once; a refusal reports its
// code and elapsed time.
func TestGuardedCreateNeedsNoExtraPoolConnection(t *testing.T) {
	e := openEngine(t, "postgres")
	ctx := context.Background()
	store, err := e.driver.Open(ctx, driver.Config{DSN: e.dsn})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	lease, err := store.Lease(ctx, "v1-ordinary-pool-regression", driver.LeaseTTL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = lease.Release(context.Background()) })
	spec := installedHost(t)
	writer := pipeline.New(store, lease, pipeline.WithOntology(service.NewOntology(spec.Snapshot.Effective)))
	meta, err := store.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	held := make([]driver.Reader, 0, heldPoolReaders)
	t.Cleanup(func() {
		for _, r := range held {
			_ = r.Close()
		}
	})
	for len(held) < heldPoolReaders {
		r, err := store.Read(ctx, driver.View{Incarnation: meta.Incarnation})
		if err != nil {
			t.Fatalf("hold pooled reader %d: %v", len(held), err)
		}
		held = append(held, r)
	}
	for i, typ := range []string{"issue", typeRelease} {
		fields := map[string]any{"title": "pool regression " + typ}
		if typ == typeRelease {
			fields["artifact_digest"] = artifactDigest("pool-regression")
		}
		cs := model.ChangeSet{Ops: []model.Op{{Kind: model.OpCreate, Create: &model.CreateOp{Kind: model.OpCreate, Type: typ, Fields: fields}}}}
		if err := lease.Renew(ctx); err != nil {
			t.Fatal(err)
		}
		started := time.Now()
		outcome, err := writer.ApplyWithOutcome(ctx, author, cs, model.WriteMeta{Method: "bead.create", Project: project, IdempotencyKey: key(fmt.Sprintf("pool-regression/%d", i)), Return: "full"})
		elapsed := time.Since(started)
		if err != nil {
			t.Fatalf("%s create with %d pooled readers held refused after %s: %v", typ, heldPoolReaders, elapsed, err)
		}
		t.Logf("%s create with %d pooled readers held committed at %s in %s", typ, heldPoolReaders, outcome.Commit.Revision, elapsed)
		if typ != typeRelease {
			continue
		}
		// Readback (labelled): the sealed subject index was published once.
		subjectKey, err := gatestate.SubjectKey(nodeRef(outcome.Commit.Results[0].Ref.ID))
		if err != nil {
			t.Fatal(err)
		}
		checkpoint, err := store.(driver.CheckpointStore).LoadCheckpoint(ctx, subjectKey)
		if err != nil || checkpoint.Generation != 1 {
			t.Fatalf("sealed subject index generation %d: %v", checkpoint.Generation, err)
		}
	}
}
