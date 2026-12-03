package v1compose_test

import (
	"context"
	"encoding/json"
	"errors"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/ontologyops"
	"github.com/buildbetter-app/plugs/internal/core/pipeline"
	"github.com/buildbetter-app/plugs/internal/core/presence"
	"github.com/buildbetter-app/plugs/internal/core/principal"
	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/internal/plugins/authnapikey"
	"github.com/buildbetter-app/plugs/internal/server/authzrpc"
	"github.com/buildbetter-app/plugs/internal/server/owner"
	"github.com/buildbetter-app/plugs/internal/server/stepup"
	"github.com/buildbetter-app/plugs/internal/server/v1compose"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	workflowplugin "github.com/buildbetter-app/plugs/plugins/workflow"
)

const (
	c5Cell           = "C5-covered-refusal"
	c5DiagnosticCell = "C5-covered-refusal-diagnostic"
)

// c5Actor is the fixture principal that plans and applies the covered
// ontology through the production ontology operations service. It is the
// actor of an ontology publication, not a protected principal write.
var c5Actor = model.PrincipalRef{Kind: "system", ID: "v1-compose-coverage-fixture"}

// c5Coverage is the installed edge-property epoch built through production
// code: the applied ontology publication, its recorded coverage revision and
// the compiled snapshot digest the epoch is keyed by.
type c5Coverage struct {
	Applied          model.Revision `json:"applied"`
	PlannedCoverage  model.Revision `json:"plannedCoverageRevision"`
	StoredCoverage   model.Revision `json:"storedCoverageRevision"`
	CoverageDigest   string         `json:"planCoverageDigest"`
	OntologyDigest   string         `json:"ontologyDigest"`
	CandidateDigest  string         `json:"candidateDigest"`
	RequiresCoverage bool           `json:"requiresStorageCoverage"`
}

// c5EpochRead is one labelled readback of the installed epoch through the
// engine's edge-property readers (definitions and coverage).
type c5EpochRead struct {
	Head        string         `json:"head"`
	Definitions map[string]any `json:"definitions,omitempty"`
	Coverage    map[string]any `json:"coverage,omitempty"`
	DefErr      string         `json:"definitionsError,omitempty"`
	CovErr      string         `json:"coverageError,omitempty"`
	defErr      error
	covErr      error
}

// C5-covered-refusal: on a store whose protected ontology installed a real
// edge-property epoch (planned and applied through the production ontology
// operations service with the protected coverage builder), composing the V1
// owner host refuses with stepup.ErrCoveredStore before any component exists:
// no store write transaction, no checkpoint (principal, presence, owner
// journal), no graph change, no fence or floor event and no external term.
// The epoch stays readable afterwards. A separate covered store records, as a
// labelled diagnostic, what the bare fence owner's own start guard does.
func TestC5CoveredRefusal(t *testing.T) {
	forEachEngine(t, func(t *testing.T, e engine) {
		h := newBareHost(t, e, c5Cell, hostOptions{})
		// C5 is a construction-time refusal: v1compose.New refuses before any
		// listener exists, so no public-wire step is possible. The proof is
		// the builder's typed error plus labelled readback.
		h.ev.proof = "builder refusal (no wire step is possible: v1compose.New refuses before any listener exists); proof is the typed error plus labelled store digests, checkpoint keys, fence/owner/floor trace, floor term and instrumented store-call readback"
		// Control (labelled readback on the raw store): the seeded stock
		// ontology alone is not covered, so the refusal below is caused by
		// the covered ontology publication, not by the fixture seed.
		if err := stepup.RefuseCoveredStore(h.ctx, h.raw); err != nil {
			t.Fatalf("control: the uncovered seeded store was classified as covered: %v", err)
		}
		h.ev.readback("control-uncovered", "stepup.RefuseCoveredStore on the seeded store before coverage", map[string]any{"refused": false})
		cov := h.c5InstallCoverage("install-coverage")
		if err := stepup.RefuseCoveredStore(h.ctx, h.raw); !errors.Is(err, stepup.ErrCoveredStore) {
			t.Fatalf("control: the covered store is not classified as covered: %v", err)
		}

		// The epoch is installed and readable before the refusal.
		pre := h.c5ReadEpoch(cov.OntologyDigest)
		if pre.defErr != nil || pre.covErr != nil {
			t.Fatalf("installed epoch unreadable before the refusal: definitions %v, coverage %v", pre.defErr, pre.covErr)
		}
		h.ev.readback("epoch-before", "edge-property epoch before composition", pre)

		before := h.digest()
		if _, ok := h.c5CheckpointKeys()[journalKey]; ok {
			t.Fatal("the owner journal key exists before composition")
		}
		if keys := h.protectedKeys(); len(keys) != 0 {
			t.Fatalf("protected checkpoints exist before composition: %v", keys)
		}
		floorBefore := h.c5FloorTerm("floor-before")
		calls, txs := h.store.mark()
		mark := h.record.Mark()

		// The refusal: the production builder on the covered store.
		app, err := v1compose.New(h.ctx, h.config())
		if !errors.Is(err, stepup.ErrCoveredStore) {
			t.Fatalf("v1compose.New on a covered store: host %v, err %v; want stepup.ErrCoveredStore", app != nil, err)
		}
		if app != nil {
			t.Fatal("v1compose.New returned a host together with the refusal")
		}
		h.ev.readback("refusal", "v1compose.New result", map[string]any{"error": err.Error(), "isErrCoveredStore": true})

		// Nothing was written: graph, protected, journal and other checkpoints
		// and the head are unchanged; no owner journal or protected key exists.
		h.conserve("refusal", before)
		if _, ok := h.c5CheckpointKeys()[journalKey]; ok {
			t.Fatal("the refusal published the owner journal key")
		}
		if keys := h.protectedKeys(); len(keys) != 0 {
			t.Fatalf("the refusal published protected checkpoints: %v", keys)
		}
		// No fence, owner or floor event was recorded.
		if events := h.record.Since(mark); len(events) != 0 {
			t.Fatalf("the refusal recorded %d fence/owner/floor events: %+v", len(events), events)
		}
		// The external floor registry opened no term.
		if floorAfter := h.c5FloorTerm("floor-after"); floorAfter != floorBefore || floorAfter != 0 {
			t.Fatalf("the refusal changed the external floor term: %d -> %d", floorBefore, floorAfter)
		}
		// The instrumented store saw only the refusal's own reads: no write
		// transaction and no store-level write call.
		got, violations, done := h.store.since(calls, txs)
		ops := map[string]int{}
		for _, call := range got {
			ops[call.Op]++
			if call.Op != "Meta" && call.Op != "Read" {
				t.Fatalf("the refusal made a non-read store call %q", call.Op)
			}
		}
		if ops["Read"] == 0 {
			t.Fatal("the refusal did not read the ontology source through the host store")
		}
		if len(violations) != 0 || len(done) != 0 || h.store.openCount() != 0 {
			t.Fatalf("the refusal opened write transactions: violations %+v, transactions %+v, open %d", violations, done, h.store.openCount())
		}
		h.ev.readback("refusal-store", "instrumented store calls during the refusal", map[string]any{"callsByOp": ops, "transactions": len(done)})

		// The bind-time guard alone also refuses the real covered store: the
		// stock fixed composition with only the step-up extension fails in
		// BindHost with stepup.ErrCoveredStore and writes nothing. Both checks
		// classify coverage from the protected ontology source record.
		bindBefore := h.digest()
		bindCalls, bindTxs := h.store.mark()
		bindErr := h.c5BindHostOnly()
		if !errors.Is(bindErr, stepup.ErrCoveredStore) {
			t.Fatalf("authzrpc.New with only the step-up extension on a covered store: %v; want stepup.ErrCoveredStore", bindErr)
		}
		h.conserve("bindhost-refusal", bindBefore)
		if _, bindViolations, bindDone := h.store.since(bindCalls, bindTxs); len(bindViolations) != 0 || len(bindDone) != 0 {
			t.Fatalf("the bind-time refusal opened write transactions: %+v %+v", bindViolations, bindDone)
		}
		h.ev.readback("bindhost-refusal", "authzrpc.New with only the step-up extension", map[string]any{"error": bindErr.Error(), "isErrCoveredStore": true})

		// The coverage is intact after the refusal.
		post := h.c5ReadEpoch(cov.OntologyDigest)
		if post.defErr != nil || post.covErr != nil {
			t.Fatalf("installed epoch unreadable after the refusal: definitions %v, coverage %v", post.defErr, post.covErr)
		}
		if !c5SameEpoch(pre, post) {
			t.Fatalf("the epoch changed across the refusal: %+v -> %+v", pre, post)
		}
		h.ev.readback("epoch-after", "edge-property epoch after the refusal", post)

		if log := h.store.log(); len(log.Violations) != 0 || len(log.Transactions) != 0 {
			t.Fatalf("store log: violations %+v, transactions %+v", log.Violations, log.Transactions)
		}
		h.ev.write("c5-summary.json", map[string]any{"coverage": cov, "digest": before, "floorTerm": floorBefore, "refusal": err.Error()})

		// Labelled diagnostic on a separate covered store: the bare fence
		// owner's own start guard. Not part of the PASS criteria above.
		c5Diagnostic(t, e)
	})
}

// c5BindHostOnly composes the stock fixed host with only the step-up
// extension (its principal registry and presence service on the same
// instrumented store and lease) and returns the construction error.
func (h *host) c5BindHostOnly() error {
	h.t.Helper()
	registry, err := principal.NewRegistry(principal.RegistryConfig{Installation: installation, Store: h.store, Lease: h.lease, Now: h.clock.now})
	if err != nil {
		return err
	}
	svc, err := presence.NewService(presence.ServiceConfig{Installation: installation, Store: h.store, Lease: h.lease,
		RelyingParty: presence.RelyingParty{ID: rpID, Origins: []string{confirmOrigin}}, Operators: h.operator.Trust(),
		Registry: registry, Methods: []string{"gate.attest"}, HumanTypes: []string{"human"}, Now: h.clock.now})
	if err != nil {
		return err
	}
	ext, err := stepup.New(stepup.Config{Service: svc, Registry: registry})
	if err != nil {
		return err
	}
	facts, err := authzrpc.NewMutableFacts(h.facts)
	if err != nil {
		return err
	}
	_, err = authzrpc.New(h.ctx, authzrpc.Config{Store: h.store, Lease: h.lease, Facts: facts, Namespace: h.facts.Namespace,
		Provider:   authnapikey.New(authnapikey.Config{AuthorizationInstalled: func() bool { return true }, Now: h.clock.now}),
		Extensions: []authzrpc.HostExtension{ext}})
	return err
}

// c5InstallCoverage plans and applies, on the raw store before any host
// component exists, an ontology revision with a scope type through the
// production ontology operations service with the protected coverage builder
// and writer. It requires that the plan recorded a coverage revision equal to
// the applied commit revision and that the stored source carries it.
func (h *host) c5InstallCoverage(step string) c5Coverage {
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
	plan, err := svc.Plan(h.ctx, c5Actor, ontologyops.PlanRequest{Document: raw})
	if err != nil {
		h.t.Fatalf("%s: plan: %v", step, err)
	}
	if !plan.Changes.Ready || plan.Changes.Document.CoverageRevision == nil || plan.Changes.CoverageDigest == "" {
		h.t.Fatalf("%s: plan is not a certified coverage plan: ready %v, coverageRevision %v, coverageDigest %q",
			step, plan.Changes.Ready, plan.Changes.Document.CoverageRevision, plan.Changes.CoverageDigest)
	}
	applied, err := svc.Apply(h.ctx, c5Actor, ontologyops.ApplyRequest{PlanDigest: plan.PlanDigest}, model.WriteMeta{IdempotencyKey: strings.Repeat("c", 32)})
	if err != nil {
		h.t.Fatalf("%s: apply: %v", step, err)
	}
	if *plan.Changes.Document.CoverageRevision != applied.Commit.Revision {
		h.t.Fatalf("%s: planned coverage revision %v differs from the applied commit %v", step, *plan.Changes.Document.CoverageRevision, applied.Commit.Revision)
	}
	reader, record, source := h.c5Source()
	defer reader.Close()
	if record.Revision != applied.Commit.Revision || source.CoverageRevision == nil || *source.CoverageRevision != applied.Commit.Revision {
		h.t.Fatalf("%s: stored source at %v with coverage revision %v, want %v", step, record.Revision, source.CoverageRevision, applied.Commit.Revision)
	}
	snapshot, problems := service.CompileStoredOntology(h.ctx, reader, record, source)
	if len(problems) != 0 {
		h.t.Fatalf("%s: the stored covered ontology does not verify: %+v", step, problems)
	}
	// The uncertified candidate compile (what stepup.RefuseCoveredStore
	// classifies) is recorded beside the verified stored compile.
	candidate, candidateProblems := source.Candidate(record.Revision)
	if len(candidateProblems) != 0 {
		h.t.Fatalf("%s: the stored covered ontology does not compile as a candidate: %+v", step, candidateProblems)
	}
	cov := c5Coverage{Applied: applied.Commit.Revision, CandidateDigest: candidate.Digest(), PlannedCoverage: *plan.Changes.Document.CoverageRevision,
		StoredCoverage: *source.CoverageRevision, CoverageDigest: plan.Changes.CoverageDigest,
		OntologyDigest: snapshot.Digest(), RequiresCoverage: snapshot.RequiresStorageCoverage()}
	h.ev.readback(step, "covered ontology publication (production plan and apply)", cov)
	return cov
}

// c5Source reads the stored ontology source on the raw store (labelled
// readback outside the instrumented wrapper). The caller closes the reader.
func (h *host) c5Source() (driver.Reader, driver.Record, service.OntologySource) {
	h.t.Helper()
	m := h.meta()
	reader, err := h.raw.Read(h.ctx, driver.View{Incarnation: m.Incarnation})
	if err != nil {
		h.t.Fatal(err)
	}
	rows, err := reader.Get(h.ctx, []model.Ref{{ID: sourceRef.ID}})
	if err != nil || len(rows) != 1 {
		_ = reader.Close()
		h.t.Fatalf("ontology source readback: %d rows, %v", len(rows), err)
	}
	source, err := service.DecodeOntologySource(rows[0].Body)
	if err != nil {
		_ = reader.Close()
		h.t.Fatal(err)
	}
	return reader, rows[0], source
}

// c5ReadEpoch reads the installed edge-property epoch for digest through the
// engine's definition and coverage readers on the raw store at the current
// head (labelled readback). Reader errors are returned, not fatal, so the
// diagnostic can classify them.
func (h *host) c5ReadEpoch(digest string) c5EpochRead {
	h.t.Helper()
	m := h.meta()
	reader, err := h.raw.Read(h.ctx, driver.View{Incarnation: m.Incarnation})
	if err != nil {
		h.t.Fatal(err)
	}
	defer reader.Close()
	out := c5EpochRead{Head: m.Head.String()}
	definitions, ok := reader.(driver.EdgePropertyDefinitionReader)
	if !ok {
		h.t.Fatalf("%T has no edge-property definition reader", reader)
	}
	index, ok := reader.(driver.EdgePropertyIndexReader)
	if !ok {
		h.t.Fatalf("%T has no edge-property index reader", reader)
	}
	if cert, err := definitions.EdgePropertyDefinitions(h.ctx, digest); err != nil {
		out.defErr, out.DefErr = err, err.Error()
	} else {
		out.Definitions = c5Certificate(cert)
	}
	if cert, err := index.EdgePropertyCoverage(h.ctx, digest); err != nil {
		out.covErr, out.CovErr = err, err.Error()
	} else {
		out.Coverage = c5Certificate(cert)
	}
	return out
}

// c5Certificate is the immutable, non-secret identity of an epoch
// certificate (the observed inventory is summarized by its key set).
func c5Certificate(cert driver.EdgePropertyCertificate) map[string]any {
	keys := make([]string, 0, len(cert.ObservedInventory))
	for key := range cert.ObservedInventory {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	out := map[string]any{
		"publicationDigest": cert.PublicationDigest, "storeId": cert.StoreID, "incarnation": cert.Incarnation,
		"generation": cert.Generation.String(), "ontologyDigest": cert.OntologyDigest, "definitionsDigest": cert.DefinitionsDigest,
		"providerGenerations": cert.ProviderGenerations, "observedInventoryKeys": keys,
	}
	if cert.Metadata != nil {
		_, journalOwned := cert.Metadata.Owner(journalKey)
		out["metadataOwnsJournalKey"] = journalOwned
	}
	return out
}

// c5SameEpoch compares the immutable epoch identity of two reads.
func c5SameEpoch(a, b c5EpochRead) bool {
	if a.Head != b.Head {
		return false
	}
	for _, field := range []string{"publicationDigest", "generation", "ontologyDigest", "definitionsDigest"} {
		if a.Definitions[field] != b.Definitions[field] || a.Coverage[field] != b.Coverage[field] {
			return false
		}
	}
	return true
}

// c5CheckpointKeys lists every checkpoint key with its generation (labelled
// readback through the separate read-only handle).
func (h *host) c5CheckpointKeys() map[string]string {
	h.t.Helper()
	db := h.sqlHandle()
	defer db.Close()
	out := map[string]string{}
	for key, line := range h.checkpointLines(db) {
		out[key] = strings.SplitN(line, "|", 3)[1]
	}
	return out
}

// c5FloorTerm reads the external floor registry's current term for the
// installation through a verifying client with no tracer, so the read is not
// recorded as an owner event.
func (h *host) c5FloorTerm(step string) uint64 {
	h.t.Helper()
	state, err := h.floor.client(h.t, nil).ReadCurrent(h.ctx, installation)
	if err != nil {
		h.t.Fatalf("%s: floor read: %v", step, err)
	}
	h.ev.readback(step, "external floor registry current term", map[string]any{"term": state.Current.Term, "status": state.Current.Status, "entries": len(state.Entries)})
	return state.Current.Term
}

// c5Diagnostic composes ONLY the fence owner (owner.New on the stock fixed
// composition, no step-up extension, no principal or presence component) on
// a second, separately covered store of the same engine and calls Start. It
// records whether Start refuses with owner.ErrUnownedCheckpoint and, if it
// does not, whether the edge-property readers now fail after the journal
// publication. It is a labelled diagnostic: it fails the cell only for a
// harness problem or a tripwire violation, never for the guard's outcome.
func c5Diagnostic(t *testing.T, main engine) {
	t.Helper()
	var e engine
	for _, candidate := range engines(t) {
		if candidate.name == main.name {
			e = candidate
		}
	}
	d := newBareHost(t, e, c5DiagnosticCell, hostOptions{})
	d.ev.proof = "diagnostic (not a PASS criterion): the summary status means the diagnostic ran cleanly; the guard verdict is in c5-diagnostic.json"
	cov := d.c5InstallCoverage("diagnostic/install-coverage")
	pre := d.c5ReadEpoch(cov.OntologyDigest)
	if pre.defErr != nil || pre.covErr != nil {
		t.Fatalf("diagnostic: installed epoch unreadable before start: definitions %v, coverage %v", pre.defErr, pre.covErr)
	}
	facts, err := authzrpc.NewMutableFacts(d.facts)
	if err != nil {
		t.Fatal(err)
	}
	before := d.digest()
	calls, txs := d.store.mark()
	mark := d.record.Mark()
	o, err := owner.New(d.ctx, owner.Config{
		Host: authzrpc.Config{
			Store: d.store, Lease: d.lease, Provider: authnapikey.New(authnapikey.Config{AuthorizationInstalled: func() bool { return true }, Now: d.clock.now}),
			Facts: facts, Namespace: d.facts.Namespace, DefaultProject: project, Hierarchy: true,
			Audit: service.NewTrackedOntologyAudit(service.StaticOntologySource(sourceRef)),
		},
		Registry: d.floor.client(t, d.record), Verifier: d.floor.verifier(),
		Binding: owner.Binding{Installation: installation, Owner: ownerID},
		Tracer:  d.record, FloorTimeout: 5 * time.Second, Clock: d.clock.now,
	})
	if err != nil {
		t.Fatalf("diagnostic: owner.New on the covered store: %v", err)
	}
	afterNew := d.digest()
	if err := d.lease.Renew(d.ctx); err != nil {
		t.Fatal(err)
	}
	_, startErr := o.Start(d.ctx)
	afterStart := d.digest()
	_, journalPublished := d.c5CheckpointKeys()[journalKey]
	ownership := []string{}
	for _, event := range d.eventsOf(mark, owner.EventCheckpointOwnership, "") {
		ownership = append(ownership, event.Method)
	}
	post := d.c5ReadEpoch(cov.OntologyDigest)
	_, newViolations, newTxs := d.store.since(calls, txs)
	result := map[string]any{
		"label":                    "diagnostic (not a PASS criterion): bare fence owner start on a covered store",
		"startError":               c5ErrorString(startErr),
		"startRefusedUnowned":      errors.Is(startErr, owner.ErrUnownedCheckpoint),
		"ownershipTrace":           ownership,
		"ownerNewChangedState":     afterNew != before,
		"startChangedGraph":        afterStart.Graph != afterNew.Graph || afterStart.Head != afterNew.Head,
		"startChangedJournal":      afterStart.Journal != afterNew.Journal,
		"startChangedOther":        afterStart.Other != afterNew.Other,
		"journalKeyPublished":      journalPublished,
		"epochBefore":              pre,
		"epochAfter":               post,
		"definitionsConflictAfter": errors.Is(post.defErr, driver.ErrCheckpointConflict),
		"coverageConflictAfter":    errors.Is(post.covErr, driver.ErrCheckpointConflict),
		"storeTransactions":        len(newTxs),
		"storeViolations":          len(newViolations),
	}
	switch {
	case errors.Is(startErr, owner.ErrUnownedCheckpoint) && afterStart == before:
		t.Logf("DIAGNOSTIC %s: the fence owner's own start guard refused the covered store with owner.ErrUnownedCheckpoint and wrote nothing", e.name)
		result["verdict"] = "guard-refused-clean"
	case errors.Is(startErr, owner.ErrUnownedCheckpoint):
		t.Logf("DIAGNOSTIC %s: the start guard refused with owner.ErrUnownedCheckpoint but durable state changed: %+v -> %+v", e.name, before, afterStart)
		result["verdict"] = "guard-refused-state-changed"
	case startErr != nil:
		t.Logf("DIAGNOSTIC %s: start failed for another reason: %v", e.name, startErr)
		result["verdict"] = "start-failed-other"
	default:
		t.Logf("DIAGNOSTIC GAP %s: the fence owner started on a covered store (ownership trace %v, journal key published %v); epoch definitions error %q, coverage error %q",
			e.name, ownership, journalPublished, post.DefErr, post.CovErr)
		result["verdict"] = "guard-gap-started"
		// The installed epoch's definitions certificate, read before Start,
		// shows whether the guard's own ownership branch would have refused
		// had it been reached (the trace records which branch it took).
		if owns, ok := pre.Definitions["metadataOwnsJournalKey"].(bool); ok {
			result["epochMetadataOwnsJournalKeyBeforeStart"] = owns
		}
		if _, err := o.Close(d.ctx); err != nil {
			t.Logf("DIAGNOSTIC %s: owner close after the gap start: %v", e.name, err)
			result["closeError"] = err.Error()
		}
	}
	d.ev.readback("diagnostic", "bare fence owner start on a covered store", result)
	d.ev.write("c5-diagnostic.json", result)
	if log := d.store.log(); len(log.Violations) != 0 {
		t.Fatalf("diagnostic store: store-level calls inside write transactions: %+v", log.Violations)
	}
}

func c5ErrorString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
