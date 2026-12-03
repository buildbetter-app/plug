package v1fence_test

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"sort"
	"strings"
	"testing"

	"github.com/buildbetter-app/plugs/internal/core/authorityfloor"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/ontologyops"
	"github.com/buildbetter-app/plugs/internal/core/pipeline"
	"github.com/buildbetter-app/plugs/internal/core/publication"
	"github.com/buildbetter-app/plugs/internal/core/scopemigration"
	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/internal/server/owner"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	workflowplugin "github.com/buildbetter-app/plugs/plugins/workflow"
)

const coveredCell = "covered-start-refusal"

// journalKey is the owner journal's checkpoint key for this installation.
const journalKey = "plug.v1.owner/" + installation

// coverageSetupActor is the system fixture principal that plans and applies
// the covered ontology through the production ontology operations service.
// It is the fixture identity that seeds the stock ontology source, used for
// setup only: it never reaches the owner, a wire route or a protected writer.
var coverageSetupActor = model.PrincipalRef{Kind: "system", ID: "v1fence-ontology-fixture"}

// coveredInstall is the covered ontology publication built in setup: the
// applied revision, the coverage revision the plan and the stored source
// record, and the compiled digests the installed epoch is keyed by.
type coveredInstall struct {
	Applied          model.Revision `json:"applied"`
	PlannedCoverage  model.Revision `json:"plannedCoverageRevision"`
	StoredCoverage   model.Revision `json:"storedCoverageRevision"`
	CoverageDigest   string         `json:"planCoverageDigest"`
	OntologyDigest   string         `json:"verifiedOntologyDigest"`
	CandidateDigest  string         `json:"candidateDigest"`
	RequiresCoverage bool           `json:"requiresStorageCoverage"`
}

// installCoverage is setup on the raw store before the owner is composed: it
// plans and applies the stock document plus one scope type through the
// production ontology operations service, with the protected coverage
// builder and the canonical Writer, as the compose leaf's C5 cell does. The
// publication installs a real edge-property epoch and leaves no scope
// identity seal. It requires the plan's coverage revision to equal the applied
// commit and the stored source to verify with it.
func installCoverage(h *host) coveredInstall {
	h.t.Helper()
	builder := ontologyops.NewCoverageBuilder(h.raw, func(context.Context) (*workflowplugin.ScopeSourceAdmission, error) { return nil, nil })
	writer := pipeline.New(h.raw, h.lease, pipeline.WithProtectedCoverage(builder))
	svc, err := ontologyops.New(h.raw, h.lease, ontologyops.Config{
		Source: service.StaticOntologySource(sourceRef), ValidatingPre: ontologyops.NoValidatingPre(),
		ProtectedApplier: writer, Coverage: builder,
	})
	if err != nil {
		h.t.Fatal(err)
	}
	doc := ontology.DefaultDocument()
	doc.ScopeTypes = map[string]ontology.ScopeType{"team": {NodeType: "issue", Active: ontology.ScopeActivity{StatusCategories: []ontology.Category{ontology.Unstarted}}}}
	raw, err := json.Marshal(doc)
	if err != nil {
		h.t.Fatal(err)
	}
	plan, err := svc.Plan(h.ctx, coverageSetupActor, ontologyops.PlanRequest{Document: raw})
	if err != nil {
		h.t.Fatalf("setup plan: %v", err)
	}
	if !plan.Changes.Ready || plan.Changes.Document.CoverageRevision == nil || plan.Changes.CoverageDigest == "" {
		h.t.Fatalf("setup plan is not a certified coverage plan: ready %v, coverageRevision %v, coverageDigest %q",
			plan.Changes.Ready, plan.Changes.Document.CoverageRevision, plan.Changes.CoverageDigest)
	}
	applied, err := svc.Apply(h.ctx, coverageSetupActor, ontologyops.ApplyRequest{PlanDigest: plan.PlanDigest}, model.WriteMeta{IdempotencyKey: idem("covered-setup-apply")})
	if err != nil {
		h.t.Fatalf("setup apply: %v", err)
	}
	if *plan.Changes.Document.CoverageRevision != applied.Commit.Revision {
		h.t.Fatalf("setup: planned coverage revision %v differs from the applied commit %v", *plan.Changes.Document.CoverageRevision, applied.Commit.Revision)
	}
	reader := h.rawReader()
	defer reader.Close()
	rows, err := reader.Get(h.ctx, []model.Ref{{ID: sourceRef.ID}})
	if err != nil || len(rows) != 1 {
		h.t.Fatalf("setup: ontology source readback: %d rows, %v", len(rows), err)
	}
	source, err := service.DecodeOntologySource(rows[0].Body)
	if err != nil {
		h.t.Fatal(err)
	}
	if rows[0].Revision != applied.Commit.Revision || source.CoverageRevision == nil || *source.CoverageRevision != applied.Commit.Revision {
		h.t.Fatalf("setup: stored source at %v with coverage revision %v, want %v", rows[0].Revision, source.CoverageRevision, applied.Commit.Revision)
	}
	verified, problems := service.CompileStoredOntology(h.ctx, reader, rows[0], source)
	if len(problems) != 0 {
		h.t.Fatalf("setup: the stored covered ontology does not verify: %+v", problems)
	}
	candidate, problems := source.Candidate(rows[0].Revision)
	if len(problems) != 0 {
		h.t.Fatalf("setup: the stored covered ontology does not compile as a candidate: %+v", problems)
	}
	return coveredInstall{Applied: applied.Commit.Revision, PlannedCoverage: *plan.Changes.Document.CoverageRevision,
		StoredCoverage: *source.CoverageRevision, CoverageDigest: plan.Changes.CoverageDigest, OntologyDigest: verified.Digest(),
		CandidateDigest: candidate.Digest(), RequiresCoverage: verified.RequiresStorageCoverage()}
}

// rawReader pins a reader of the raw store at its head (readback outside the
// counting wrapper, so it is never traced as an owner store call).
func (h *host) rawReader() driver.Reader {
	h.t.Helper()
	reader, err := h.raw.Read(h.ctx, driver.View{Incarnation: h.meta().Incarnation})
	if err != nil {
		h.t.Fatal(err)
	}
	return reader
}

// classify runs the owner's exported covered-source classifier on a raw
// reader (labelled readback).
func (h *host) classify() []owner.CoveredSource {
	h.t.Helper()
	reader := h.rawReader()
	defer reader.Close()
	covered, err := owner.CoveredOntologySources(h.ctx, reader)
	if err != nil {
		h.t.Fatalf("classification readback: %v", err)
	}
	return covered
}

// scopeSeal reads the store's scope identity seal through the production
// lookup the scope policy uses (labelled readback; nil before a scope
// migration publishes one).
func (h *host) scopeSeal() *scopemigration.Commitment {
	h.t.Helper()
	reader := h.rawReader()
	defer reader.Close()
	seal, err := scopemigration.IdentityEpoch(h.ctx, h.raw, reader)
	if err != nil {
		h.t.Fatalf("scope identity seal readback: %v", err)
	}
	return seal
}

// epochRead is one readback of the installed epoch through the engine's
// definition and coverage readers at the current head.
type epochRead struct {
	Head        string         `json:"head"`
	Definitions map[string]any `json:"definitions,omitempty"`
	Coverage    map[string]any `json:"coverage,omitempty"`
	DefErr      string         `json:"definitionsError,omitempty"`
	CovErr      string         `json:"coverageError,omitempty"`
}

func (h *host) readEpoch(digest string) epochRead {
	h.t.Helper()
	reader := h.rawReader()
	defer reader.Close()
	out := epochRead{Head: reader.Snapshot().At.String()}
	definitions, ok := reader.(driver.EdgePropertyDefinitionReader)
	if !ok {
		h.t.Fatalf("%T has no edge-property definition reader", reader)
	}
	index, ok := reader.(driver.EdgePropertyIndexReader)
	if !ok {
		h.t.Fatalf("%T has no edge-property index reader", reader)
	}
	if cert, err := definitions.EdgePropertyDefinitions(h.ctx, digest); err != nil {
		out.DefErr = err.Error()
	} else {
		out.Definitions = epochIdentity(cert)
	}
	if cert, err := index.EdgePropertyCoverage(h.ctx, digest); err != nil {
		out.CovErr = err.Error()
	} else {
		out.Coverage = epochIdentity(cert)
	}
	return out
}

// epochIdentity is the immutable, non-secret identity of an epoch
// certificate; the observed inventory is summarized by its key set.
func epochIdentity(cert driver.EdgePropertyCertificate) map[string]any {
	keys := make([]string, 0, len(cert.ObservedInventory))
	for key := range cert.ObservedInventory {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	_, owned := cert.Metadata.Owner(journalKey)
	return map[string]any{
		"publicationDigest": cert.PublicationDigest, "storeId": string(cert.StoreID), "incarnation": cert.Incarnation,
		"generation": cert.Generation.String(), "ontologyDigest": cert.OntologyDigest, "definitionsDigest": cert.DefinitionsDigest,
		"observedInventoryKeys": keys, "metadataOwnsJournalKey": owned,
	}
}

// sameEpoch compares the immutable epoch identity of two successful reads.
func sameEpoch(a, b epochRead) bool {
	if a.Head != b.Head || a.DefErr != "" || a.CovErr != "" || b.DefErr != "" || b.CovErr != "" {
		return false
	}
	for _, field := range []string{"publicationDigest", "generation", "ontologyDigest", "definitionsDigest", "metadataOwnsJournalKey"} {
		if a.Definitions[field] != b.Definitions[field] || a.Coverage[field] != b.Coverage[field] {
			return false
		}
	}
	return true
}

// checkpoints reads the head and every checkpoint key's generation through
// the raw store (labelled readback).
func (h *host) checkpoints() (driver.Meta, map[string]uint64) {
	h.t.Helper()
	meta, generations, err := h.raw.(fullStore).CurrentCheckpointGenerations(h.ctx)
	if err != nil {
		h.t.Fatal(err)
	}
	return meta, generations
}

// freshEngine returns a further disposable target of the named engine for a
// control store. engines(t) builds one target of each engine; the other one
// stays unused and is removed at cleanup.
func freshEngine(t *testing.T, name string) engine {
	t.Helper()
	for _, e := range engines(t) {
		if e.name == name {
			return e
		}
	}
	t.Fatalf("no %s engine", name)
	return engine{}
}

// startWindow splits the events a Start traced into its checkpoint ownership
// decisions and fails on any store write, floor call, term open or fence
// event among them.
func startWindow(t *testing.T, events []publication.Event) []publication.Event {
	t.Helper()
	var ownership []publication.Event
	for _, event := range events {
		switch {
		case event.Source == owner.SourceOwner && event.Kind == owner.EventCheckpointOwnership:
			ownership = append(ownership, event)
		case event.Source == publication.SourceStore && writeKinds[event.Kind]:
			t.Fatalf("store write %q during the refused start", event.Kind)
		case event.Source == publication.SourceFloor:
			t.Fatalf("floor call %q during the refused start", event.Kind)
		case event.Source == publication.SourceFence:
			t.Fatalf("fence event %q during the refused start", event.Kind)
		case event.Source == owner.SourceOwner && event.Kind == owner.EventTermOpen:
			t.Fatalf("registry term open during the refused start: %+v", event)
		}
	}
	return ownership
}

// TestCoveredStoreStartRefusal: a bare fence owner composed on a store whose
// protected ontology installed a real edge-property epoch (setup: production
// ontology Plan and Apply of a scope-type ontology, which leaves no scope
// identity seal) refuses Start with owner.ErrUnownedCheckpoint before
// anything is published. The ownership trace names the refused source and
// its installed coverage; no journal key, registry term, graph change, fence
// transition or engine write follows; the epoch stays readable with the same
// identity; the public routes stay closed. Control: an uncovered store of the
// same engine starts normally.
func TestCoveredStoreStartRefusal(t *testing.T) {
	forEachEngine(t, func(t *testing.T, e engine) {
		ev := newEvidence(t, coveredCell, e.name)
		recorder := &publication.Recorder{}
		floor := startRegistry(t, installation, e.storeDir())
		var install coveredInstall
		h := newHost(t, e, floor, recorder, hostOptions{prepare: func(h *host) { install = installCoverage(h) }})
		calls := &journal{}
		ev.attach(recorder, calls)
		ev.write("setup-coverage", map[string]any{
			"label":   "setup (not under test): production ontologyops Plan and Apply on the raw store with the system fixture principal, before the owner is composed",
			"actor":   coverageSetupActor,
			"install": install,
		})
		if install.OntologyDigest != install.CandidateDigest || !install.RequiresCoverage || install.StoredCoverage != install.Applied {
			t.Fatalf("setup did not install verified coverage: %+v", install)
		}

		// Labelled readback before Start: the classifier, the installed
		// epoch, the checkpoint plane and the external registry.
		covered := h.classify()
		if len(covered) != 1 || covered[0].ID != sourceRef.ID || covered[0].Coverage != owner.CoverageInstalled ||
			covered[0].CoverageRevision == nil || *covered[0].CoverageRevision != install.Applied || covered[0].Digest != install.OntologyDigest {
			t.Fatalf("classification readback = %+v, want %s installed at %s with digest %s", covered, sourceRef.ID, install.Applied, install.OntologyDigest)
		}
		// The store has no scope identity seal, so its scope policy is nil:
		// the case the pre-fix guard let through as no_scope_policy.
		if seal := h.scopeSeal(); seal != nil {
			t.Fatalf("the covered store has a scope identity seal: %+v", seal)
		}
		ev.write("classification", map[string]any{"label": "readback: owner.CoveredOntologySources and the scope identity seal on the raw store before Start",
			"covered": covered, "scopeIdentitySeal": nil})
		epochBefore := h.readEpoch(install.OntologyDigest)
		if epochBefore.DefErr != "" || epochBefore.CovErr != "" {
			t.Fatalf("installed epoch unreadable before Start: %+v", epochBefore)
		}
		if owned, _ := epochBefore.Definitions["metadataOwnsJournalKey"].(bool); owned {
			t.Fatalf("the installed epoch already owns the journal key: %+v", epochBefore)
		}
		metaBefore, checkpointsBefore := h.checkpoints()
		if _, ok := checkpointsBefore[journalKey]; ok {
			t.Fatal("the journal key exists before Start")
		}
		if state := readFloor(t, floor); state.Current.Term != 0 || len(state.Entries) != 0 {
			t.Fatalf("registry before Start = %+v", state.Current)
		}

		// The refused Start, twice: the owner stays closed and the refusal
		// does not change.
		h.renew()
		var startErrs []string
		var refusals []publication.Event
		var samples []map[string]engineSample
		for attempt := 1; attempt <= 2; attempt++ {
			sampleBefore := h.probe.sample(t)
			mark := len(recorder.Events())
			_, err := h.owner.Start(h.ctx)
			window := recorder.Events()[mark:]
			sampleAfter := h.probe.sample(t)
			if !errors.Is(err, owner.ErrUnownedCheckpoint) {
				t.Fatalf("start %d on a covered store: %v; want owner.ErrUnownedCheckpoint", attempt, err)
			}
			ownership := startWindow(t, window)
			if len(ownership) != 1 || ownership[0].Method != owner.OwnershipRefused || ownership[0].Digest != install.OntologyDigest ||
				ownership[0].Stream != journalKey || ownership[0].Error != err.Error() {
				t.Fatalf("start %d ownership trace = %+v", attempt, ownership)
			}
			for _, detail := range []string{`"` + sourceRef.ID + `"`, "coverage installed at revision " + install.Applied.String(), "does not own " + journalKey} {
				if !strings.Contains(ownership[0].Error, detail) {
					t.Fatalf("start %d refusal %q does not name %q", attempt, ownership[0].Error, detail)
				}
			}
			if same, diff := h.probe.sameWrites(sampleBefore, sampleAfter); !same {
				t.Fatalf("start %d wrote to the engine: %s", attempt, diff)
			}
			startErrs = append(startErrs, err.Error())
			refusals = append(refusals, ownership[0])
			samples = append(samples, map[string]engineSample{"before": sampleBefore, "after": sampleAfter})
		}

		// Nothing was published: no journal key or other checkpoint change,
		// the same head, no registry term, the epoch intact.
		metaAfter, checkpointsAfter := h.checkpoints()
		if _, ok := checkpointsAfter[journalKey]; ok {
			t.Fatal("the refused start published the journal key")
		}
		if generation, payload := h.journalCheckpoint(); generation != 0 || len(payload) != 0 {
			t.Fatalf("journal checkpoint after the refused start: generation %d", generation)
		}
		if !maps.Equal(checkpointsBefore, checkpointsAfter) {
			t.Fatalf("checkpoint generations changed: %v -> %v", checkpointsBefore, checkpointsAfter)
		}
		if metaAfter.Head != metaBefore.Head || metaAfter.Incarnation != metaBefore.Incarnation {
			t.Fatalf("graph head moved: %s -> %s", metaBefore.Head, metaAfter.Head)
		}
		floorAfter := readFloor(t, floor)
		if floorAfter.Current.Term != 0 || len(floorAfter.Entries) != 0 {
			t.Fatalf("registry after the refused start = %+v", floorAfter.Current)
		}
		if _, open := h.owner.Term(); open || h.owner.Fence().Serving() {
			t.Fatal("the owner serves after the refused start")
		}
		epochAfter := h.readEpoch(install.OntologyDigest)
		if !sameEpoch(epochBefore, epochAfter) {
			t.Fatalf("the epoch changed across the refused start: %+v -> %+v", epochBefore, epochAfter)
		}

		// On the wire: dispatch is refused as not started and health answers
		// that the owner does not serve.
		c := h.conn(calls)
		reader := h.issue(readerUser)
		refusedCall(t, c.call(reader, "reader", "bead.ready", map[string]any{"limit": 10}, map[string]any{"project": project}), http.StatusServiceUnavailable, "lease_not_held")
		hp := readHealth(t, c)
		if hp.Serving || hp.Phase != string(publication.PhaseNew) || hp.Term != 0 {
			t.Fatalf("health after the refused start = %+v", hp)
		}
		if _, generations := h.checkpoints(); !maps.Equal(checkpointsBefore, generations) {
			t.Fatalf("checkpoint generations changed after the wire calls: %v", generations)
		}
		ev.write("start-refusal", map[string]any{
			"label":             "readback: owner Start on the covered store (twice), trace, store and registry",
			"startErrors":       startErrs,
			"ownershipTrace":    refusals,
			"headBefore":        metaBefore.Head.String(),
			"headAfter":         metaAfter.Head.String(),
			"checkpointsBefore": checkpointsBefore,
			"checkpointsAfter":  checkpointsAfter,
			"engineSamples":     samples,
			"registryAfter":     floorAfter.Current,
			"epochBefore":       epochBefore,
			"epochAfter":        epochAfter,
			"health":            hp,
		})

		// Control: a fresh uncovered store of the same engine starts
		// normally and serves.
		ce := freshEngine(t, e.name)
		controlRecorder := &publication.Recorder{}
		controlFloor := startRegistry(t, installation, ce.storeDir())
		ch := newHost(t, ce, controlFloor, controlRecorder, hostOptions{})
		if covered := ch.classify(); len(covered) != 0 {
			t.Fatalf("control store classified as covered: %+v", covered)
		}
		term := ch.start()
		if term.Term != 1 || term.Status != authorityfloor.StatusOpen {
			t.Fatalf("control term = %+v", term)
		}
		var controlOwnership []string
		for _, event := range controlRecorder.Events() {
			if event.Source == owner.SourceOwner && event.Kind == owner.EventCheckpointOwnership {
				controlOwnership = append(controlOwnership, event.Method)
			}
		}
		if len(controlOwnership) != 1 || controlOwnership[0] != owner.OwnershipNoScopePolicy {
			t.Fatalf("control ownership trace = %v", controlOwnership)
		}
		// The same checkpoint readback that found no journal key on the
		// covered store finds the key the control start published.
		_, controlCheckpoints := ch.checkpoints()
		if generation, _ := ch.journalCheckpoint(); generation == 0 || controlCheckpoints[journalKey] != generation {
			t.Fatalf("control: journal key generation %d, checkpoint readback %v", generation, controlCheckpoints)
		}
		cc := ch.conn(calls)
		controlReader := ch.issue(readerUser)
		ch.renew()
		served := cc.call(controlReader, "control-reader", "bead.ready", map[string]any{"limit": 10}, map[string]any{"project": project})
		if served.Status != http.StatusOK || served.Reply.Error != nil {
			t.Fatalf("control dispatch: %s", describe(served))
		}
		if hc := readHealth(t, cc); !hc.Serving || hc.Term != 1 {
			t.Fatalf("control health = %+v", hc)
		}
		closed, err := ch.owner.Close(context.Background())
		if err != nil || closed.Status != authorityfloor.StatusClosed {
			t.Fatalf("control close: %+v, %v", closed, err)
		}
		ev.write("control", map[string]any{
			"label":          "control: a fresh uncovered store of the same engine starts, serves and closes",
			"term":           term,
			"ownershipTrace": controlOwnership,
			"checkpoints":    controlCheckpoints,
			"close":          closed,
			"trace":          controlRecorder.Events(),
		})
		ev.note("covered store: real edge-property epoch installed in setup by production ontologyops Plan and Apply (system fixture principal), no scope identity seal; owner Start refused twice with ErrUnownedCheckpoint before any publication")
	})
}
