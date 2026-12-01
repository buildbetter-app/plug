package scoperehearsal

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/ontologyops"
	"github.com/buildbetter-app/plugs/internal/core/pipeline"
	"github.com/buildbetter-app/plugs/internal/core/recordimage"
	"github.com/buildbetter-app/plugs/internal/core/scopecoverage"
	"github.com/buildbetter-app/plugs/internal/core/scopemigration"
	"github.com/buildbetter-app/plugs/internal/core/scopeprojection"
	"github.com/buildbetter-app/plugs/internal/integration/converterroundtrip"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/buildbetter-app/plugs/plugins/workflow"
)

type prepared struct {
	plan        scopemigration.Plan
	identities  []driver.NameFact
	batch       scopemigration.Changeset
	cfg         scopemigration.Config
	source      driver.Record
	target      ontology.Snapshot
	publication *scopecoverage.Publication
}

func hashBytes(raw []byte) string {
	h := sha256.Sum256(raw)
	return hex.EncodeToString(h[:])
}

func makePlan(ctx context.Context, store driver.Store, spec specification, timings map[string]time.Duration) (prepared, error) {
	var job prepared
	meta, err := store.Meta(ctx)
	if err != nil {
		return job, err
	}
	base := driver.CoreSnapshotExpectation{StoreID: meta.StoreID, Incarnation: meta.Incarnation, Head: meta.Head}
	capable, ok := store.(driver.CheckpointInventoryStore)
	if !ok {
		return job, driver.ErrUnsupported
	}
	inventory, err := capable.ReadCheckpointInventory(driver.WithRetainedSourceRead(ctx), driver.View{At: &meta.Head, Incarnation: meta.Incarnation})
	if err != nil {
		return job, err
	}
	defer inventory.Close()
	start := time.Now()
	image, err := capture(ctx, store, inventory, meta.HistoryFloor)
	if err != nil {
		return job, err
	}
	timings["retained_history"] = time.Since(start)
	start = time.Now()
	provider, generations, err := scanProvider(ctx, store, inventory, base)
	if err != nil {
		return job, err
	}
	timings["provider"] = time.Since(start)

	ref := model.RefByID(spec.OntologyID, "0")
	key, err := driver.EncodeLockKey(driver.LockKey{Kind: driver.LockRecord, Ref: &ref})
	if err != nil {
		return job, err
	}
	installed := image.records[key]
	if installed.Kind != "ontology" {
		return job, fmt.Errorf("missing protected ontology %q in source backup", ref.ID)
	}
	head, err := meta.Head.Uint64()
	if err != nil || head == ^uint64(0) {
		return job, fmt.Errorf("invalid source head")
	}
	r := model.Natural64(head + 1)
	target, err := ontology.DecodeSource(spec.Candidate)
	if err != nil {
		return job, err
	}
	if target.MigrationRevision == nil {
		target.MigrationRevision = &r
	}
	target.CoverageRevision = &r
	targetBytes, err := json.Marshal(target)
	if err != nil {
		return job, err
	}
	snap, issues := target.Candidate(r)
	if len(issues) > 0 {
		return job, fmt.Errorf("target ontology %s: %s", issues[0].Path, issues[0].Message)
	}
	floor, _ := meta.HistoryFloor.Uint64()
	sourceRevision, _ := installed.Revision.Uint64()
	input := image.input
	input.SourceOntologyBody = installed.Body
	input.Pins = scopemigration.Pins{
		StoreID: string(meta.StoreID), Incarnation: meta.Incarnation, Head: head, HistoryFloor: floor, ArchiveDigest: image.history,
		SourceOntologyID: installed.Ref.ID, SourceOntologyDigest: hashBytes(installed.Body), OntologyRevision: sourceRevision, OntologyDigest: snap.Digest(),
	}
	if err := addProvider(&input, provider, image.records); err != nil {
		return job, err
	}
	cfg := spec.Membership
	cfg.TargetOntologyBody = targetBytes
	start = time.Now()
	preliminary, err := scopemigration.Build(input, cfg, snap)
	if err != nil {
		return job, err
	}
	timings["plan"] = time.Since(start)
	start = time.Now()
	final := maps.Clone(image.records)
	sourceContexts := map[string]string{}
	targetContexts := map[string]string{}
	for _, m := range preliminary.Mapping {
		targetContexts[m.Target.ID] = m.SourceName
	}
	for _, e := range preliminary.Edges {
		sourceContexts[e.Source.ID] = e.SourceName
	}
	for _, c := range preliminary.Changes {
		id := model.RefByID(c.ID, "0")
		k, err := driver.EncodeLockKey(driver.LockKey{Kind: driver.LockRecord, Ref: &id})
		if err != nil {
			return job, err
		}
		final[k] = driver.Record{Kind: c.Kind, Ref: id, Revision: r, Body: c.After}
	}
	graphRecords := make([]driver.Record, 0, len(final))
	for _, row := range final {
		if row.Kind == "bead" || row.Kind == "edge" && !recordimage.IsImportedSourceEdgeID(row.Ref.ID) {
			graphRecords = append(graphRecords, row)
		}
	}
	graph, err := scopeprojection.CollectWithBindings(snap, graphRecords, provider, sourceContexts, targetContexts)
	if err != nil {
		return job, err
	}
	source := driver.Record{Kind: "ontology", Ref: ref, Revision: r, Body: targetBytes}
	pub, err := scopecoverage.BuildContext(ctx, scopecoverage.Input{
		Base: base, Source: source, Snapshot: snap, Nodes: graph.Nodes, Edges: graph.Edges, Sources: graph.Sources, ReadyNodes: graph.ReadyNodes, ProviderGenerations: generations.Contributors, Metadata: generations.Metadata,
		WorkflowNamespace: provider.Namespace.Key, ProviderDigest: provider.InventorySHA256,
	})
	if err != nil {
		return job, err
	}
	root, err := pub.Digest()
	if err != nil {
		return job, err
	}
	identities, err := identityFacts(image, input, cfg, preliminary)
	if err != nil {
		return job, err
	}
	identityRoot, err := scopemigration.IdentityDigest(identities)
	if err != nil {
		return job, err
	}
	input.Pins.IndexRoots = map[string]string{"coverage": root, "identity": identityRoot}
	timings["index_build"] = time.Since(start)
	plan, err := scopemigration.Build(input, cfg, snap)
	if err != nil {
		return job, err
	}
	changes, err := scopemigration.Stage(plan, input, cfg, snap, "")
	if err != nil {
		return job, err
	}
	return prepared{plan: plan, identities: identities, batch: changes, cfg: cfg, source: source, target: snap, publication: pub}, nil
}

func scanProvider(ctx context.Context, store driver.Store, inventory driver.CheckpointInventory, head driver.CoreSnapshotExpectation) (_ workflow.ScopeCheckpointInventory, _ driver.CheckpointSources, err error) {
	var empty workflow.ScopeCheckpointInventory
	// The import receipt remains provenance after ordinary replay expires.
	retained := driver.WithRetainedSourceRead(ctx)
	profile, report, bound, err := converterroundtrip.RecoverBoundSourceImport(retained, store)
	if err != nil {
		return empty, driver.CheckpointSources{}, err
	}
	var admission *workflow.ScopeSourceAdmission
	if bound {
		defer func() {
			if closeErr := report.Close(); closeErr != nil {
				err = errors.Join(err, closeErr)
			}
			if report.Archive != nil {
				report.Archive.ReleaseNativeDecoded()
			}
		}()
		if profile.SourcePlanes == nil || report.SourcePlanes == nil || len(report.SourcePlanes.Providers) != 1 {
			return empty, driver.CheckpointSources{}, fmt.Errorf("incomplete installed source binding")
		}
		admission = &workflow.ScopeSourceAdmission{Binding: report.SourcePlanes.Providers[0], Plan: *profile.SourcePlanes, OriginSHA256: report.SourceOriginSHA256()}
	}
	provider, err := workflow.ScanScopeCutoverCheckpoint(retained, inventory, head, admission)
	if err != nil {
		return empty, driver.CheckpointSources{}, err
	}
	generations, err := ontologyops.CheckpointSources(ctx, inventory, provider.Namespace)
	return provider, generations, err
}

func addProvider(input *scopemigration.Input, p workflow.ScopeCheckpointInventory, records map[string]driver.Record) error {
	if p.Namespace.Expected == 0 {
		return nil
	}
	ns := p.Namespace.Key
	binding := p.PlanDigest
	if binding == "" {
		binding = ns
	}
	input.Pins.Providers = []scopemigration.ProviderPin{{Namespace: ns, Generation: p.Namespace.Expected, Binding: binding, CheckpointDigest: p.CheckpointSHA256, LogicalDigest: p.LogicalSHA256, OriginDigest: p.OriginSHA256, InventoryDigest: p.InventorySHA256, LegacyNullReceipts: p.LegacyNullReceipts}}
	for _, name := range p.Partitions {
		input.SourcePartitions = append(input.SourcePartitions, scopemigration.SourcePartition{Provider: ns, Name: name})
	}
	items := map[string]workflow.ScopeProviderItem{}
	for _, n := range p.Items {
		items[n.ID] = n
	}
	routed := map[string]bool{}
	for _, route := range p.Routes {
		item := scopemigration.ProviderItem{Provider: ns, Plane: route.Source.Plane, SourceID: route.Source.ID, SourceName: route.Source.Project, ID: route.TargetID, Live: route.Present}
		if n, ok := items[route.TargetID]; ok {
			item.Type, item.Status, item.ScopeName = n.Type, n.Status, n.Project
			routed[n.ID] = true
		} else if route.Present {
			ref := model.RefByID(route.TargetID, "0")
			key, err := driver.EncodeLockKey(driver.LockKey{Kind: driver.LockRecord, Ref: &ref})
			if err != nil {
				return err
			}
			row := records[key]
			if row.Kind != "bead" {
				return fmt.Errorf("provider route expects missing durable node %q", route.TargetID)
			}
			doc, err := pipeline.DecodeDocument(row.Body)
			if err != nil {
				return err
			}
			item.Type, item.Durable, item.ScopeName = doc.Type, true, doc.Project
			item.Status, _ = doc.Fields["status"].(string)
		}
		input.ProviderItems = append(input.ProviderItems, item)
	}
	for _, n := range p.Items {
		if !routed[n.ID] {
			input.ProviderNodes = append(input.ProviderNodes, scopemigration.ProviderNode{Provider: ns, ID: n.ID, Type: n.Type, ScopeName: n.Project, Status: n.Status})
		}
	}
	return nil
}
