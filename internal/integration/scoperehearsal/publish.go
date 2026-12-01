package scoperehearsal

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/pipeline"
	"github.com/buildbetter-app/plugs/internal/core/scopecoverage"
	"github.com/buildbetter-app/plugs/internal/core/scopemigration"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

type openShadow func(context.Context) (driver.Store, error)

func rehearse(ctx context.Context, open openShadow, spec specification) (report, scopemigration.Plan, error) {
	var out report
	var plan scopemigration.Plan
	out.Timings = make(map[string]time.Duration)
	store, err := open(ctx)
	if err != nil {
		return out, plan, err
	}
	job, err := makePlan(ctx, store, spec, out.Timings)
	if err == nil {
		start := time.Now()
		err = commitShadow(ctx, store, job)
		out.Timings["commit"] = time.Since(start)
	}
	closeErr := store.Close()
	if err != nil {
		return out, plan, err
	}
	if closeErr != nil {
		return out, plan, closeErr
	}
	start := time.Now()
	store, err = open(ctx)
	if err != nil {
		return out, plan, err
	}
	out.Timings["reopen"] = time.Since(start)
	start = time.Now()
	err = verifyShadow(ctx, store, job)
	closeErr = store.Close()
	if err != nil {
		return out, plan, err
	}
	if closeErr != nil {
		return out, plan, closeErr
	}
	out.Timings["verify"] = time.Since(start)
	out.Commitment = job.plan.Commitment
	out.Memberships = len(job.plan.Edges)
	out.Scopes = len(job.plan.Mapping)
	out.RetainedHistorySHA256 = job.plan.Pins.ArchiveDigest
	return out, job.plan, nil
}

// MigrateFixture seals a disposable integration store using the same planner
// and commit fences as the offline rehearsal. The caller owns its active lease.
func MigrateFixture(ctx context.Context, store driver.Store, lease driver.ActiveLease, ontologyID string, candidate json.RawMessage, membership scopemigration.Config) (scopemigration.Commitment, error) {
	job, err := makePlan(ctx, store, specification{OntologyID: ontologyID, Candidate: candidate, Membership: membership}, make(map[string]time.Duration))
	if err != nil {
		return scopemigration.Commitment{}, err
	}
	if err := commitPrepared(ctx, store, lease, job); err != nil {
		return scopemigration.Commitment{}, err
	}
	return job.plan.Commitment, nil
}

// The command opens a fresh, private shadow. Use the same driver lease,
// head and checkpoint fences that protect ordinary publication.
func commitShadow(ctx context.Context, store driver.Store, job prepared) error {
	lease, err := store.Lease(ctx, "scope-rehearsal", driver.LeaseTTL)
	if err != nil {
		return err
	}
	defer lease.Release(context.Background())
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		t := time.NewTicker(driver.LeaseRenewEvery)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if err := lease.Renew(ctx); err != nil {
					cancel()
					return
				}
			}
		}
	}()
	defer func() { cancel(); <-done }()
	return commitPrepared(ctx, store, lease, job)
}

func commitPrepared(ctx context.Context, store driver.Store, lease driver.ActiveLease, job prepared) error {
	tx, err := store.Write(ctx, lease)
	if err != nil {
		return err
	}
	defer tx.Close()
	header := driver.ChangesetHeader{Incarnation: job.plan.Pins.Incarnation, Kind: model.ChangesetMigration, Time: job.cfg.Time, Principal: job.cfg.Principal, Chain: job.batch.ReceiptChain}
	locks := make(map[string]driver.LockKey)
	add := func(key driver.LockKey) error {
		s, err := driver.EncodeLockKey(key)
		if err == nil {
			locks[s] = key
		}
		return err
	}
	// The plan creates every mapping target as an ordinary hierarchy root.
	// Source indexes and the scope closure do not publish its ancestor self row.
	var rootRows []driver.DerivedRow
	for _, binding := range job.plan.Mapping {
		id := binding.Target.ID
		self, err := pipeline.AncestorRow(id, id, 0)
		if err != nil {
			return err
		}
		if err := add(driver.LockKey{Kind: driver.LockDerived, Derived: &driver.DerivedRowKey{Table: driver.DerivedAncestorClosure, Key: self.Key}}); err != nil {
			return err
		}
		sentinel, err := driver.NewClosureSentinel(id)
		if err != nil {
			return err
		}
		if err := add(driver.LockKey{Kind: driver.LockSentinel, Sentinel: sentinel}); err != nil {
			return err
		}
		rootRows = append(rootRows, self)
	}
	for _, fact := range job.identities {
		if err := add(driver.NameRegistryLock(fact.Spelling)); err != nil {
			return err
		}
	}
	for _, lk := range job.publication.Locks() {
		if err := add(lk); err != nil {
			return err
		}
	}
	for _, change := range job.batch.Changes {
		ref := model.RefByID(change.ID, "0")
		if err := add(driver.LockKey{Kind: driver.LockRecord, Ref: &ref}); err != nil {
			return err
		}
		if change.Kind == "bead" {
			s, err := driver.NewBeadSentinel(change.ID)
			if err != nil {
				return err
			}
			if err := add(driver.LockKey{Kind: driver.LockSentinel, Sentinel: s}); err != nil {
				return err
			}
		}
	}
	var sentinels []driver.Sentinel
	var requests driver.LockSet
	for _, k := range slices.Sorted(maps.Keys(locks)) {
		lk := locks[k]
		requests = append(requests, driver.LockRequest{Key: lk, Mode: driver.LockUpdate})
		header.LockKeys = append(header.LockKeys, lk)
		if lk.Kind == driver.LockSentinel {
			sentinels = append(sentinels, lk.Sentinel)
		}
	}
	states, err := tx.Lock(ctx, requests)
	if err != nil {
		return err
	}
	from := map[string]model.Revision{}
	for _, state := range states {
		if state.Key.Kind == driver.LockRecord {
			from[state.Key.Ref.ID] = state.Revision
		}
	}
	head, err := tx.Head(ctx)
	if err != nil {
		return err
	}
	if head.String() != model.Natural64(job.plan.Pins.Head).String() || tx.Snapshot().Incarnation != job.plan.Pins.Incarnation {
		return fmt.Errorf("migration source head changed before publication")
	}
	digest, err := scopemigration.IdentityDigest(job.identities)
	if err != nil {
		return err
	}
	if digest != job.plan.Pins.IndexRoots["identity"] {
		return fmt.Errorf("name reservations changed after planning")
	}
	if err := driver.StageNameFacts(ctx, tx, job.identities); err != nil {
		return err
	}
	for _, change := range job.batch.Changes {
		ref := model.RefByID(change.ID, "0")
		if from[change.ID].String() != model.Natural64(change.FromRevision).String() {
			return fmt.Errorf("revision changed before publishing %q", change.ID)
		}
		current, err := tx.Get(ctx, []model.Ref{ref})
		if err != nil {
			return err
		}
		if change.Before == nil && len(current) != 0 || change.Before != nil && (len(current) != 1 || current[0].Kind != change.Kind || !bytes.Equal(current[0].Body, change.Before)) {
			return fmt.Errorf("image changed before publishing %q", change.ID)
		}
		row := driver.Record{Kind: change.Kind, Ref: ref, Body: change.After}
		if err := pipeline.PutSourceRecord(ctx, tx, row); err != nil {
			return fmt.Errorf("stage %s/%s: %w", change.Kind, change.ID, err)
		}
		op := model.OpPatch
		if change.Before == nil {
			op = model.OpCreate
		}
		header.Changes = append(header.Changes, model.ChangeRecord{Ref: ref, Op: op, FromRevision: model.Natural64(change.FromRevision), ChangedPaths: []string{"*"}})
	}
	for _, binding := range job.plan.Mapping {
		if err := checkRootClosure(ctx, tx, binding.Target.ID, false); err != nil {
			return err
		}
	}
	if err := tx.PutDerived(ctx, driver.DerivedAncestorClosure, nil, rootRows); err != nil {
		return err
	}
	if err := job.publication.Stage(ctx, tx); err != nil {
		return fmt.Errorf("stage certified indexes: %w", err)
	}
	if err := tx.BumpSentinels(ctx, sentinels); err != nil {
		return err
	}
	entry, err := tx.Commit(ctx, header)
	if err != nil {
		return err
	}
	if entry.Revision.String() != model.Natural64(job.plan.Revision).String() {
		return fmt.Errorf("unexpected migration revision %s", entry.Revision)
	}
	return nil
}

func verifyShadow(ctx context.Context, store driver.Store, job prepared) error {
	meta, err := store.Meta(ctx)
	if err != nil {
		return err
	}
	plan := job.plan
	if string(meta.StoreID) != plan.Pins.StoreID || meta.Incarnation != plan.Pins.Incarnation || meta.Head.String() != model.Natural64(plan.Revision).String() {
		return fmt.Errorf("reopened shadow identity differs from the sealed plan")
	}
	pre := model.Natural64(plan.Pins.Head)
	old, err := store.Read(ctx, driver.View{At: &pre, Incarnation: meta.Incarnation})
	if err != nil {
		return err
	}
	origin, err := capture(ctx, store, old, meta.HistoryFloor)
	closeErr := old.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if origin.history != plan.Pins.ArchiveDigest {
		return fmt.Errorf("retained version or changeset bytes changed")
	}
	capable, ok := store.(driver.CheckpointInventoryStore)
	if !ok {
		return driver.ErrUnsupported
	}
	current, err := capable.ReadCheckpointInventory(driver.WithRetainedSourceRead(ctx), driver.View{At: &meta.Head, Incarnation: meta.Incarnation})
	if err != nil {
		return err
	}
	defer current.Close()
	if err := scopemigration.VerifyIdentity(ctx, current, plan.Pins.IndexRoots["identity"]); err != nil {
		return err
	}
	var edges [][]byte
	var marker, mapping []byte
	for _, c := range job.batch.Changes {
		rs, err := current.Get(ctx, []model.Ref{model.RefByID(c.ID, "0")})
		if err != nil {
			return err
		}
		if len(rs) != 1 || rs[0].Kind != c.Kind || rs[0].Revision.String() != meta.Head.String() || !bytes.Equal(rs[0].Body, c.After) {
			return fmt.Errorf("reopened %s/%s differs from sealed migration", c.Kind, c.ID)
		}
		switch {
		case c.ID == scopemigration.MarkerID:
			marker = rs[0].Body
		case c.ID == scopemigration.MappingID:
			mapping = rs[0].Body
		case c.Kind == "edge":
			edges = append(edges, rs[0].Body)
		}
	}
	replay, err := scopemigration.Open(plan.Commitment, marker, mapping, edges)
	if err != nil {
		return err
	}
	bindings := map[string]scopemigration.NodeRef{}
	for _, mapping := range plan.Mapping {
		if err := checkRootClosure(ctx, current, mapping.Target.ID, true); err != nil {
			return err
		}
		bindings[mapping.SourceName] = mapping.Target
	}
	for _, v := range origin.input.Versions {
		if v.Deleted {
			continue
		}
		doc, err := pipeline.DecodeDocument(v.Body)
		if err != nil {
			return err
		}
		observed := max(plan.Pins.HistoryFloor, v.Revision)
		got, err := replay.ScopesAt(observed, scopemigration.NodeRef{ID: v.ID, Type: doc.Type}, v.Body, nil)
		if err != nil {
			return fmt.Errorf("historical scope %q at %d: %w", v.ID, observed, err)
		}
		if doc.Project != "" && (len(got) != 1 || got[0] != bindings[doc.Project]) || doc.Project == "" && len(got) != 0 {
			return fmt.Errorf("historical scope mismatch for %q at %d", v.ID, observed)
		}
	}
	for _, e := range plan.Edges {
		got, err := replay.ScopesAt(plan.Revision, e.Source, nil, nil)
		if err != nil || len(got) != 1 || got[0] != e.Target {
			return fmt.Errorf("reopened scope mismatch for %q at %d", e.Source.ID, plan.Revision)
		}
	}
	cert, err := scopecoverage.Read(ctx, current, job.source, job.target)
	if err != nil {
		return err
	}
	if cert.PublicationDigest != plan.Pins.IndexRoots["coverage"] {
		return fmt.Errorf("reopened index root differs from the sealed migration")
	}
	for overlay := range cert.ClosureDigests {
		if _, err := scopecoverage.ReadClosure(ctx, current, job.source, job.target, overlay); err != nil {
			return err
		}
	}
	provider, generations, err := scanProvider(ctx, store, current, driver.CoreSnapshotExpectation{StoreID: meta.StoreID, Incarnation: meta.Incarnation, Head: meta.Head})
	if err != nil {
		return err
	}
	if !maps.Equal(cert.ProviderGenerations, generations.Contributors) {
		return fmt.Errorf("reopened provider generations differ from the certified publication")
	}
	// The inventory digest includes the reader head, which advances at R.
	// Check the underlying checkpoint and immutable origin across that boundary.
	for _, pin := range plan.Pins.Providers {
		if pin.Namespace != provider.Namespace.Key || pin.Generation != provider.Namespace.Expected || pin.CheckpointDigest != provider.CheckpointSHA256 || pin.LogicalDigest != provider.LogicalSHA256 || pin.OriginDigest != provider.OriginSHA256 || !slices.Equal(pin.LegacyNullReceipts, provider.LegacyNullReceipts) {
			return fmt.Errorf("reopened workflow checkpoint differs from the sealed source")
		}
	}
	_, _, err = scopemigration.ReadPinnedOverlayBindings(ctx, store, current, job.target, provider)
	return err
}

func checkRootClosure(ctx context.Context, r driver.Reader, id string, published bool) error {
	prefix, err := pipeline.AncestorPrefix(id)
	if err != nil {
		return err
	}
	rows, err := r.DerivedRows(ctx, driver.DerivedAncestorClosure, prefix)
	if err != nil {
		return err
	}
	if !published {
		if len(rows) != 0 {
			return fmt.Errorf("new root %q already has ancestor rows", id)
		}
		return nil
	}
	if len(rows) == 1 {
		descendant, ancestor, depth, err := pipeline.DecodeAncestorRow(rows[0])
		if err == nil && descendant == id && ancestor == id && depth == 0 {
			return nil
		}
	}
	return fmt.Errorf("reopened root %q has invalid ancestor rows", id)
}
