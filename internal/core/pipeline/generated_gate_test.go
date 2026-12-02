package pipeline_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"sync"
	"testing"

	"github.com/buildbetter-app/plugs/internal/core/gatestate"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/ontology/edition2"
	"github.com/buildbetter-app/plugs/internal/core/pipeline"
	"github.com/buildbetter-app/plugs/internal/core/port"
	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/buildbetter-app/plugs/internal/storage/memory"
	"github.com/buildbetter-app/plugs/internal/storage/sqlite"
)

const typedProject = "v1-project"

var (
	typedAuthor   = model.PrincipalRef{Kind: "agent", ID: "agent:v1-author", Sponsor: &model.PrincipalRef{Kind: "user", ID: "user:v1-owner"}}
	typedOutsider = model.PrincipalRef{Kind: "agent", ID: "agent:v1-outsider", Sponsor: &model.PrincipalRef{Kind: "user", ID: "user:v1-outsider"}}
)

// typedLayer hand-builds the compiled V1 extension catalog (brief, release,
// review; the protected review_gate relation; policy deploy_review with a
// non-empty digest) until the edition-2 compiler is merged. Every owned type
// also declares the core name field so the test does not depend on whether
// the edition-1 projection adds it.
func typedLayer(t testing.TB) *edition2.Catalog {
	t.Helper()
	title := edition2.Field{Key: "title", Kind: edition2.KindString, Write: edition2.WriteOrdinary}
	policy := edition2.Policy{
		Key: "deploy_review",
		Statements: map[string]edition2.Statement{
			"approve": {Key: "approve", Issuers: []string{"people_idp"}, Installations: []string{"production"}, EvidenceKinds: []string{}, Visibility: "private_audit"},
			"ci_pass": {Key: "ci_pass", Issuers: []string{"build_issuer"}, Installations: []string{"production"}, EvidenceKinds: []string{}, Visibility: "private_audit", ExclusiveGroup: "ci_result"},
			"ci_fail": {Key: "ci_fail", Issuers: []string{"build_issuer"}, Installations: []string{"production"}, EvidenceKinds: []string{}, Visibility: "private_audit", ExclusiveGroup: "ci_result"},
		},
		Success: edition2.Rule{AllOf: []edition2.Leaf{
			{ID: "human_approval", Min: 1, Statement: "approve", Eligible: edition2.Eligibility{PrincipalTypes: []string{"human"}}, CollapseVia: "self", Exclude: []edition2.Exclusion{{Duty: "guarded_subject_author", Key: "person_or_issuing_user_sponsor"}}, RequirePresence: true},
			{ID: "verification", Min: 1, Statement: "ci_pass", Eligible: edition2.Eligibility{PrincipalTypes: []string{"ci_verifier"}}, CollapseVia: "self"},
		}},
		Failure:    &edition2.Rule{Leaf: &edition2.Leaf{ID: "veto", Min: 1, Statement: "ci_fail", Eligible: edition2.Eligibility{PrincipalTypes: []string{"ci_verifier"}}, CollapseVia: "self"}},
		OnSuccess:  "authorize_release",
		OnFailure:  "reject_release",
		Disclosure: "visible_summary",
	}
	canonical, err := json.Marshal(policy)
	if err != nil {
		t.Fatal(err)
	}
	policy.Canonical, policy.Digest = canonical, gatestate.PolicyDigest(canonical)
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
			"brief": {Key: "brief", Name: "Brief", Workflow: "editorial", Fields: map[string]edition2.Field{
				"approved_text": {Key: "approved_text", Kind: edition2.KindBoolean, Write: edition2.WriteOrdinary}, "title": title}},
			"release": {Key: "release", Name: "Release", Workflow: "shipment", Fields: map[string]edition2.Field{
				"artifact_digest": {Key: "artifact_digest", Kind: edition2.KindString, Required: true, Write: edition2.WriteCreateOnly}, "title": title}},
			"review": {Key: "review", Name: "Review", Workflow: "assessment", AttestationPolicy: "deploy_review", Fields: map[string]edition2.Field{"title": title}},
		},
		Guards: map[string]edition2.Predicate{
			"brief_text_approved": {Op: edition2.OpFieldEquals, Path: "fields.approved_text", Value: json.RawMessage(`true`)},
		},
		EdgeKinds: map[string]edition2.EdgeKind{
			"review_gate": {Key: "review_gate", Name: "Review gate", SourceTypes: []string{"release"}, TargetTypes: []string{"review"}, TargetArms: []string{"local"}, OnDelete: "restrict", Protected: true},
		},
		Policies: map[string]edition2.Policy{"deploy_review": policy},
		Digest:   "hand-built-v1-layer",
	}
}

// typedOntology installs the catalog exactly as the V1 host does: the
// edition-1 projection merged into the stock Beads document, compiled, with
// the layer attached.
func typedOntology(t testing.TB, layer *edition2.Catalog) *service.Ontology {
	t.Helper()
	doc, err := ontology.MergeEdition2Projection(ontology.DefaultDocument(), layer)
	if err != nil {
		t.Fatal(err)
	}
	snapshot, problems := ontology.Compile(doc, nil, nil)
	if len(problems) != 0 {
		t.Fatalf("compile problems: %#v", problems)
	}
	snapshot, problems = snapshot.WithEdition2(layer)
	if len(problems) != 0 {
		t.Fatalf("attach problems: %#v", problems)
	}
	return service.NewOntology(snapshot.Effective)
}

type typedHost struct {
	t      *testing.T
	ctx    context.Context
	store  driver.Store
	lease  driver.ActiveLease
	layer  *edition2.Catalog
	rules  *service.Ontology
	writer *pipeline.Writer
}

func openTypedHost(t *testing.T, engine string) *typedHost {
	t.Helper()
	ctx := context.Background()
	var store driver.Store
	switch engine {
	case "memory":
		store = memory.New()
	case "sqlite":
		opened, err := (sqlite.Driver{}).Open(ctx, driver.Config{DSN: filepath.Join(t.TempDir(), "typed.db")})
		if err != nil {
			t.Fatal(err)
		}
		store = opened
	default:
		t.Fatalf("unknown engine %s", engine)
	}
	t.Cleanup(func() { _ = store.Close() })
	lease, err := store.Lease(ctx, "typed-gate-test", driver.LeaseTTL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = lease.Release(context.Background()) })
	layer := typedLayer(t)
	rules := typedOntology(t, layer)
	h := &typedHost{t: t, ctx: ctx, store: store, lease: lease, layer: layer, rules: rules}
	h.writer = h.newWriter(rules)
	return h
}

func (h *typedHost) newWriter(rules port.Ontology, options ...pipeline.Option) *pipeline.Writer {
	return pipeline.New(h.store, h.lease, append([]pipeline.Option{pipeline.WithOntology(rules)}, options...)...)
}

func typedEngines(t *testing.T, run func(*testing.T, *typedHost)) {
	for _, engine := range []string{"memory", "sqlite"} {
		t.Run(engine, func(t *testing.T) { run(t, openTypedHost(t, engine)) })
	}
}

func typedKey(n int) string { return fmt.Sprintf("%032x", n) }

func typedMeta(method, key string) model.WriteMeta {
	return model.WriteMeta{Method: method, Project: typedProject, IdempotencyKey: key, Return: "full"}
}

func (h *typedHost) applyWith(ctx context.Context, w *pipeline.Writer, by model.PrincipalRef, meta model.WriteMeta, cs model.ChangeSet) (port.WriteOutcome, error) {
	if err := h.lease.Renew(h.ctx); err != nil {
		h.t.Fatal(err)
	}
	return w.ApplyWithOutcome(ctx, by, cs, meta)
}

func (h *typedHost) apply(by model.PrincipalRef, method, key string, ops ...model.Op) (port.WriteOutcome, error) {
	return h.applyWith(h.ctx, h.writer, by, typedMeta(method, key), model.ChangeSet{Ops: ops})
}

func (h *typedHost) commit(by model.PrincipalRef, method, key string, ops ...model.Op) model.Commit {
	h.t.Helper()
	outcome, err := h.apply(by, method, key, ops...)
	if err != nil {
		h.t.Fatalf("%s: %v", method, err)
	}
	if outcome.Replayed {
		h.t.Fatalf("%s replayed on first write", method)
	}
	return outcome.Commit
}

type typedState struct {
	Head        model.Revision
	Changesets  int
	Checkpoints map[string]uint64
}

// read runs one pinned read at the current head (labelled readback).
func (h *typedHost) read(use func(driver.Reader)) {
	h.t.Helper()
	meta, err := h.store.Meta(h.ctx)
	if err != nil {
		h.t.Fatal(err)
	}
	reader, err := h.store.Read(h.ctx, driver.View{Incarnation: meta.Incarnation})
	if err != nil {
		h.t.Fatal(err)
	}
	defer reader.Close()
	use(reader)
}

func (h *typedHost) changesets() []model.Changeset {
	h.t.Helper()
	var changesets []model.Changeset
	h.read(func(reader driver.Reader) {
		var err error
		if changesets, err = reader.Changesets(h.ctx, nil, 1000); err != nil {
			h.t.Fatal(err)
		}
	})
	return changesets
}

func (h *typedHost) state() typedState {
	h.t.Helper()
	meta, err := h.store.Meta(h.ctx)
	if err != nil {
		h.t.Fatal(err)
	}
	changesets := h.changesets()
	_, generations, err := h.store.(driver.CheckpointGenerationObserver).CurrentCheckpointGenerations(h.ctx)
	if err != nil {
		h.t.Fatal(err)
	}
	return typedState{Head: meta.Head, Changesets: len(changesets), Checkpoints: generations}
}

func (h *typedHost) changeset(revision model.Revision) model.Changeset {
	h.t.Helper()
	for _, changeset := range h.changesets() {
		if changeset.Revision.String() == revision.String() {
			return changeset
		}
	}
	h.t.Fatalf("no changeset at %s", revision)
	return model.Changeset{}
}

func (h *typedHost) record(ref model.Ref) driver.Record {
	h.t.Helper()
	var record driver.Record
	h.read(func(reader driver.Reader) {
		rows, err := reader.Get(h.ctx, []model.Ref{ref})
		if err != nil || len(rows) != 1 {
			h.t.Fatalf("read %s: %d rows %v", ref.ID, len(rows), err)
		}
		record = rows[0]
	})
	return record
}

func (h *typedHost) doc(ref model.Ref) pipeline.Document {
	h.t.Helper()
	doc, err := pipeline.DecodeDocument(h.record(ref).Body)
	if err != nil {
		h.t.Fatal(err)
	}
	return doc
}

func (h *typedHost) receipt(by model.PrincipalRef, method, key string) *driver.IdempotencyRecord {
	h.t.Helper()
	principal, err := driver.PrincipalKey(by)
	if err != nil {
		h.t.Fatal(err)
	}
	var receipt *driver.IdempotencyRecord
	h.read(func(reader driver.Reader) {
		if receipt, err = reader.IdempotencyByKey(h.ctx, principal, "", method, key); err != nil {
			h.t.Fatal(err)
		}
	})
	return receipt
}

// refuse requires the typed refusal and proves zero writes: head, history,
// every checkpoint generation and the request's receipt (absent for a fresh
// key, the original for a reused one) are unchanged.
func (h *typedHost) refuse(w *pipeline.Writer, by model.PrincipalRef, meta model.WriteMeta, cs model.ChangeSet, code model.ErrorCode, reason string) {
	h.t.Helper()
	before, receipt := h.state(), canonicalJSON(h.t, h.receipt(by, meta.Method, meta.IdempotencyKey))
	_, err := h.applyWith(h.ctx, w, by, meta, cs)
	var typed *model.Error
	if !errors.As(err, &typed) || typed.Data.Code != code {
		h.t.Fatalf("refusal = %v, want %s", err, code)
	}
	if reason != "" && typed.Data.Details["reason"] != reason {
		h.t.Fatalf("refusal details = %#v, want reason %s", typed.Data.Details, reason)
	}
	if after := h.state(); !reflect.DeepEqual(before, after) {
		h.t.Fatalf("refusal wrote: %#v -> %#v", before, after)
	}
	if after := canonicalJSON(h.t, h.receipt(by, meta.Method, meta.IdempotencyKey)); !bytes.Equal(receipt, after) {
		h.t.Fatalf("refusal changed the receipt: %s -> %s", receipt, after)
	}
}

func createOp(typ, key string, fields map[string]any) model.Op {
	return model.Op{Kind: model.OpCreate, Create: &model.CreateOp{Kind: model.OpCreate, Key: key, Type: typ, Fields: fields}}
}

func createRelease(key, digest string) model.Op {
	return createOp("release", key, map[string]any{"artifact_digest": digest, "title": "release " + digest})
}

func patchOp(target model.Ref, fields map[string]any) model.Op {
	return model.Op{Kind: model.OpPatch, Patch: &model.PatchOp{Kind: model.OpPatch, Target: target, Fields: fields}}
}

func linkOp(kind model.OpKind, from, to model.Ref, linkKind string) model.Op {
	return model.Op{Kind: kind, Link: &model.LinkOp{Kind: kind, From: from, To: to, LinkKind: linkKind}}
}

func canonicalJSON(t testing.TB, value any) []byte {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// guardedRelease creates one release and returns it with its generated gate.
func (h *typedHost) guardedRelease(key, digest string) (model.Commit, model.Ref, model.Ref) {
	h.t.Helper()
	commit := h.commit(typedAuthor, "bead.create", key, createRelease("", digest))
	if len(commit.Results) != 1 {
		h.t.Fatalf("results = %d, want one per caller operation", len(commit.Results))
	}
	subject := commit.Results[0].Ref
	links := h.doc(subject).Links
	if len(links) != 1 || links[0].Kind != "review_gate" {
		h.t.Fatalf("subject links = %#v", links)
	}
	return commit, subject, model.Ref{ID: links[0].To.ID}
}

func expectedInstance(layer *edition2.Catalog, subject, gate model.Ref, digest string, revision model.Revision) gatestate.Instance {
	return gatestate.Instance{
		Gate:         model.Ref{ID: gate.ID},
		Subject:      model.Ref{ID: subject.ID},
		Action:       "deploy",
		Policy:       "deploy_review",
		PolicyDigest: layer.Policies["deploy_review"].Digest,
		Epoch:        1,
		Duties: []gatestate.Duty{{
			Name: "guarded_subject_author", Actor: model.PrincipalRef{Kind: "agent", ID: "agent:v1-author"},
			Sponsor: &model.PrincipalRef{Kind: "user", ID: "user:v1-owner"}, SponsorPresent: true,
		}},
		WorkloadInputs: map[string]any{"artifact_digest": digest},
		StatementClasses: []gatestate.StatementClass{
			{Statement: "approve", Issuer: "people_idp"}, {Statement: "ci_fail", Issuer: "build_issuer"}, {Statement: "ci_pass", Issuer: "build_issuer"},
		},
		CreationRevision: revision,
	}
}

// workloadCommitment spells the documented canonical JSON literally, so the
// Writer's encoding is pinned byte for byte.
func workloadCommitment(subject, gate model.Ref, policyDigest, digest string) string {
	text := fmt.Sprintf(`{"subject":{"id":%q},"action":"deploy","gate":{"id":%q},"policy":"deploy_review","policyDigest":%q,"epoch":1,`+
		`"duties":[{"name":"guarded_subject_author","actor":{"kind":"agent","id":"agent:v1-author"},"sponsor":{"kind":"user","id":"user:v1-owner"},"sponsorPresent":true}],`+
		`"workload":{"artifact_digest":%q}}`, subject.ID, gate.ID, policyDigest, digest)
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:])
}

func TestGuardedCreateGeneratesOneSealedGate(t *testing.T) {
	typedEngines(t, func(t *testing.T, h *typedHost) {
		before := h.state()
		commit, subject, gate := h.guardedRelease(typedKey(1), "sha256:release-one")
		after := h.state()
		if after.Changesets != before.Changesets+1 || commit.Revision.String() != after.Head.String() {
			t.Fatalf("guarded create was not one commit: %#v -> %#v at %s", before, after, commit.Revision)
		}
		if setter := commit.Results[0].SetBy["links"]; setter != pipeline.GeneratedGateSetter {
			t.Fatalf("subject link setter = %q", setter)
		}
		subjectDoc, gateDoc := h.doc(subject), h.doc(gate)
		if subjectDoc.Type != "release" || subjectDoc.Fields["status"] != "staged" || subjectDoc.Fields["artifact_digest"] != "sha256:release-one" {
			t.Fatalf("subject = %#v", subjectDoc)
		}
		if gateDoc.Type != "review" || gateDoc.Project != typedProject || gateDoc.Fields["status"] != "pending" || len(gateDoc.Links) != 0 {
			t.Fatalf("gate = %#v", gateDoc)
		}
		if name := gateDoc.Fields["title"]; name != "review_gate deploy gate for "+subject.ID {
			t.Fatalf("gate name = %v", name)
		}
		changeset := h.changeset(commit.Revision)
		if len(changeset.Changes) != 2 {
			t.Fatalf("changes = %#v", changeset.Changes)
		}
		for _, change := range changeset.Changes {
			if change.Op != model.OpCreate || change.Ref.ID != subject.ID && change.Ref.ID != gate.ID {
				t.Fatalf("change = %#v", change)
			}
		}
		receipt := h.receipt(typedAuthor, "bead.create", typedKey(1))
		if receipt == nil || len(receipt.Commit.Results) != 1 || !bytes.Equal(canonicalJSON(t, receipt.Commit), canonicalJSON(t, commit)) {
			t.Fatalf("receipt = %#v", receipt)
		}
		reader, err := gatestate.NewReader(h.store)
		if err != nil {
			t.Fatal(err)
		}
		instance, observations, found, err := reader.InstanceForSubject(h.ctx, subject, "deploy")
		if err != nil || !found || len(observations) != 2 {
			t.Fatalf("sealed instance: found=%v observations=%v err=%v", found, observations, err)
		}
		want := expectedInstance(h.layer, subject, gate, "sha256:release-one", commit.Revision)
		want.WorkloadCommitment = workloadCommitment(subject, gate, want.PolicyDigest, "sha256:release-one")
		if !bytes.Equal(canonicalJSON(t, instance), canonicalJSON(t, want)) {
			t.Fatalf("instance\n got %s\nwant %s", canonicalJSON(t, instance), canonicalJSON(t, want))
		}
		if recomputed, err := pipeline.SealedWorkloadCommitment(instance); err != nil || recomputed != instance.WorkloadCommitment {
			t.Fatalf("commitment recomputation = %s, %v", recomputed, err)
		}
		index, _, found, err := reader.Subject(h.ctx, subject)
		if err != nil || !found || len(index.Bindings) != 1 || index.Bindings[0].Gate.ID != gate.ID || index.Bindings[0].Action != "deploy" || index.Bindings[0].Epoch != 1 {
			t.Fatalf("subject index = %#v %v %v", index, found, err)
		}
		if len(after.Checkpoints) != len(before.Checkpoints)+2 {
			t.Fatalf("checkpoints %v -> %v", before.Checkpoints, after.Checkpoints)
		}

		// Same key, same payload: the stored response, byte for byte, with
		// nothing staged again.
		replayed, err := h.apply(typedAuthor, "bead.create", typedKey(1), createRelease("", "sha256:release-one"))
		if err != nil || !replayed.Replayed || !bytes.Equal(canonicalJSON(t, replayed.Commit), canonicalJSON(t, commit)) {
			t.Fatalf("replay = %#v %v", replayed, err)
		}
		if again := h.state(); !reflect.DeepEqual(after, again) {
			t.Fatalf("replay wrote: %#v -> %#v", after, again)
		}
		h.refuse(h.writer, typedAuthor, typedMeta("bead.create", typedKey(1)), model.ChangeSet{Ops: []model.Op{createRelease("", "sha256:other")}}, "idempotency_key_reused", "")
	})
}

func TestGuardedCreateInBatchGeneratesItsGate(t *testing.T) {
	typedEngines(t, func(t *testing.T, h *typedHost) {
		before := h.state()
		commit := h.commit(typedAuthor, "tx.apply", typedKey(2),
			createOp("issue", "i", map[string]any{"title": "plain issue"}),
			createRelease("r", "sha256:batch"),
			linkOp(model.OpLink, model.RefByKey("r"), model.RefByKey("i"), "related"))
		if len(commit.Results) != 3 {
			t.Fatalf("results = %d, want one per caller operation", len(commit.Results))
		}
		issue, subject := commit.Results[0].Ref, commit.Results[1].Ref
		if commit.Results[2].Ref.ID != subject.ID {
			t.Fatalf("link result = %#v", commit.Results[2])
		}
		if len(h.doc(issue).Links) != 0 {
			t.Fatal("unguarded issue acquired a gate")
		}
		links := h.doc(subject).Links
		var gate model.Ref
		kinds := map[string]bool{}
		for _, link := range links {
			kinds[link.Kind] = true
			if link.Kind == "review_gate" {
				gate = model.Ref{ID: link.To.ID}
			}
		}
		if len(links) != 2 || !kinds["related"] || gate.ID == "" {
			t.Fatalf("subject links = %#v", links)
		}
		if h.doc(gate).Type != "review" {
			t.Fatal("generated gate is not a review")
		}
		reader, _ := gatestate.NewReader(h.store)
		instance, _, found, err := reader.InstanceForSubject(h.ctx, subject, "deploy")
		if err != nil || !found || instance.Gate.ID != gate.ID || instance.CreationRevision.String() != commit.Revision.String() {
			t.Fatalf("instance = %#v %v %v", instance, found, err)
		}
		if after := h.state(); after.Changesets != before.Changesets+1 || len(h.changeset(commit.Revision).Changes) != 3 {
			t.Fatalf("batch was not one commit of three records: %#v", after)
		}
	})
}

func TestGuardedCreateDryRunStagesNothing(t *testing.T) {
	typedEngines(t, func(t *testing.T, h *typedHost) {
		before := h.state()
		meta := typedMeta("bead.create", typedKey(3))
		meta.DryRun = true
		outcome, err := h.applyWith(h.ctx, h.writer, typedAuthor, meta, model.ChangeSet{Ops: []model.Op{createRelease("", "sha256:dry")}})
		if err != nil || !outcome.Commit.WouldCommit || len(outcome.Commit.Results) != 1 {
			t.Fatalf("dry run = %#v %v", outcome, err)
		}
		if after := h.state(); !reflect.DeepEqual(before, after) {
			t.Fatalf("dry run wrote: %#v -> %#v", before, after)
		}
	})
}

func TestGuardedCreateSameKeyConcurrencyReturnsOneInstance(t *testing.T) {
	typedEngines(t, func(t *testing.T, h *typedHost) {
		before := h.state()
		const callers = 4
		outcomes := make([]port.WriteOutcome, callers)
		failures := make([]error, callers)
		var wg sync.WaitGroup
		for i := range callers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				outcomes[i], failures[i] = h.writer.ApplyWithOutcome(h.ctx, typedAuthor, model.ChangeSet{Ops: []model.Op{createRelease("", "sha256:concurrent")}}, typedMeta("bead.create", typedKey(4)))
			}()
		}
		wg.Wait()
		first := canonicalJSON(t, outcomes[0].Commit)
		for i := range callers {
			if failures[i] != nil || !bytes.Equal(canonicalJSON(t, outcomes[i].Commit), first) {
				t.Fatalf("caller %d: %v %s", i, failures[i], canonicalJSON(t, outcomes[i].Commit))
			}
		}
		after := h.state()
		if after.Changesets != before.Changesets+1 || len(after.Checkpoints) != len(before.Checkpoints)+2 {
			t.Fatalf("concurrent retries wrote %#v -> %#v", before, after)
		}
		subject := outcomes[0].Commit.Results[0].Ref
		reader, _ := gatestate.NewReader(h.store)
		instance, _, found, err := reader.InstanceForSubject(h.ctx, subject, "deploy")
		if err != nil || !found || instance.Gate.ID != h.doc(subject).Links[0].To.ID {
			t.Fatalf("instance = %#v %v %v", instance, found, err)
		}
	})
}

func TestCallerOperationsCannotTouchGeneratedGateState(t *testing.T) {
	typedEngines(t, func(t *testing.T, h *typedHost) {
		_, subject, gate := h.guardedRelease(typedKey(10), "sha256:protected")
		issue := h.commit(typedAuthor, "bead.create", typedKey(11), createOp("issue", "", map[string]any{"title": "neighbor"})).Results[0].Ref
		n := 100
		refuse := func(method string, code model.ErrorCode, reason string, ops ...model.Op) {
			t.Helper()
			n++
			h.refuse(h.writer, typedAuthor, typedMeta(method, typedKey(n)), model.ChangeSet{Ops: ops}, code, reason)
		}
		// A caller can never create a gate node, alone or in a batch.
		refuse("bead.create", "protected_record", "generated_gate", createOp("review", "", map[string]any{"title": "injected"}))
		refuse("tx.apply", "protected_record", "generated_gate", createRelease("r", "sha256:batch"), createOp("review", "g", map[string]any{}),
			linkOp(model.OpLink, model.RefByKey("r"), model.RefByKey("g"), "review_gate"))
		// The protected relation is never written by a caller.
		refuse("tx.apply", "protected_record", "protected_relation", linkOp(model.OpLink, issue, gate, "review_gate"))
		refuse("tx.apply", "protected_record", "protected_relation", linkOp(model.OpLink, subject, issue, "review_gate"))
		refuse("tx.apply", "protected_record", "protected_relation", linkOp(model.OpUnlink, subject, gate, "review_gate"))
		// Any ordinary operation on the gate node refuses.
		refuse("bead.update", "protected_record", "protected_gate", patchOp(gate, map[string]any{"title": "retitled"}))
		refuse("bead.close", "protected_record", "protected_gate", patchOp(gate, map[string]any{}))
		refuse("tx.apply", "protected_record", "protected_gate", model.Op{Kind: model.OpDelete, Delete: &model.DeleteOp{Kind: model.OpDelete, Target: gate}})
		refuse("tx.apply", "protected_record", "protected_gate", model.Op{Kind: model.OpComment, Comment: &model.CommentOp{Kind: model.OpComment, Target: gate, Body: "note"}})
		refuse("tx.apply", "protected_record", "protected_gate", model.Op{Kind: model.OpSetMeta, SetMeta: &model.SetMetaOp{Kind: model.OpSetMeta, Target: gate, Key: "note", Value: json.RawMessage(`1`)}})
		refuse("tx.apply", "protected_record", "protected_gate", linkOp(model.OpLink, gate, issue, "related"))
		// The protected relation restricts deletion of its source, including a
		// subject created earlier in the same batch.
		refuse("tx.apply", "protected_record", "protected_relation", model.Op{Kind: model.OpDelete, Delete: &model.DeleteOp{Kind: model.OpDelete, Target: subject}})
		refuse("tx.apply", "protected_record", "protected_relation", createRelease("r", "sha256:transient"), model.Op{Kind: model.OpDelete, Delete: &model.DeleteOp{Kind: model.OpDelete, Target: model.RefByKey("r")}})
		// Generated keys are reserved; private aliases are unreachable.
		refuse("tx.apply", "invalid_params", "", createOp("issue", "\x00gate/0/deploy", map[string]any{"title": "imitation"}))
		refuse("tx.apply", "invalid_params", "", createRelease("", "sha256:alias"), linkOp(model.OpLink, issue, model.RefByKey("\x00gate/0/deploy"), "related"))
		// The gate and its binding are unchanged by every attempt.
		if links := h.doc(subject).Links; len(links) != 1 || links[0].To.ID != gate.ID {
			t.Fatalf("subject links = %#v", links)
		}
	})
}

func TestTypedActionContextIsExclusiveToTransition(t *testing.T) {
	typedEngines(t, func(t *testing.T, h *typedHost) {
		issue := h.commit(typedAuthor, "bead.create", typedKey(20), createOp("issue", "", map[string]any{"title": "plain"})).Results[0].Ref
		meta := typedMeta("bead.update", typedKey(21))
		meta.Action = "deploy"
		h.refuse(h.writer, typedAuthor, meta, model.ChangeSet{Ops: []model.Op{patchOp(issue, map[string]any{"title": "x"})}}, "invalid_params", "")
		h.refuse(h.writer, typedAuthor, typedMeta(pipeline.TypedActionMethod, typedKey(22)), model.ChangeSet{Ops: []model.Op{patchOp(issue, map[string]any{})}}, "invalid_params", "")
		two := typedMeta(pipeline.TypedActionMethod, typedKey(23))
		two.Action = "deploy"
		h.refuse(h.writer, typedAuthor, two, model.ChangeSet{Ops: []model.Op{patchOp(issue, map[string]any{}), patchOp(issue, map[string]any{})}}, "invalid_params", "")
	})
}

// outsiderDenied refuses one principal at every stage. An unauthorized caller
// must only ever learn the authorization decision.
type outsiderDenied struct {
	mu      sync.Mutex
	changes map[port.AuthorizationStage][]port.Change
}

func (a *outsiderDenied) Authorize(_ context.Context, stage port.AuthorizationStage, proposal port.ProposedChange, _ port.SnapshotReader) error {
	if proposal.Principal.ID == typedOutsider.ID {
		return &model.Error{Message: "authorization denied", Data: model.ErrorData{Code: "forbidden"}}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.changes[stage] = append([]port.Change(nil), proposal.Changes...)
	return nil
}

func TestProtectionsFollowAuthorization(t *testing.T) {
	typedEngines(t, func(t *testing.T, h *typedHost) {
		authorizer := &outsiderDenied{changes: map[port.AuthorizationStage][]port.Change{}}
		w := h.newWriter(h.rules, pipeline.WithAuthorizer(authorizer))
		h.refuse(w, typedOutsider, typedMeta("bead.create", typedKey(30)), model.ChangeSet{Ops: []model.Op{createOp("review", "", map[string]any{})}}, "forbidden", "")
		h.refuse(w, typedAuthor, typedMeta("bead.create", typedKey(31)), model.ChangeSet{Ops: []model.Op{createOp("review", "", map[string]any{})}}, "protected_record", "generated_gate")
		h.refuse(w, typedOutsider, typedMeta("bead.create", typedKey(32)), model.ChangeSet{Ops: []model.Op{createRelease("", "sha256:outsider")}}, "forbidden", "")

		// The authorizer sees the generated gate operations, so a caller needs
		// authority for the gate type too; the public result stays one.
		outcome, err := h.applyWith(h.ctx, w, typedAuthor, typedMeta("bead.create", typedKey(33)), model.ChangeSet{Ops: []model.Op{createRelease("", "sha256:authorized")}})
		if err != nil || len(outcome.Commit.Results) != 1 {
			t.Fatalf("authorized create = %#v %v", outcome, err)
		}
		for _, stage := range []port.AuthorizationStage{port.AuthorizeBefore, port.AuthorizeAfter} {
			changes := authorizer.changes[stage]
			if len(changes) != 3 || changes[0].Op.Kind != model.OpCreate || changes[1].Op.Kind != model.OpCreate || changes[1].Op.Create.Type != "review" ||
				changes[2].Op.Kind != model.OpLink || changes[2].Op.Link.LinkKind != "review_gate" || changes[2].Resource.Ref.ID != outcome.Commit.Results[0].Ref.ID {
				t.Fatalf("%s proposal = %#v", stage, changes)
			}
			if changes[1].SetBy["fields.title"] != pipeline.GeneratedGateSetter || changes[0].SetBy["fields.artifact_digest"] != "request" {
				t.Fatalf("%s setters = %#v / %#v", stage, changes[0].SetBy, changes[1].SetBy)
			}
		}
	})
}

// A caller link or unlink between a guarded subject and its generated gate
// is refused protected_relation only after authorization, whatever link kind
// it names. An unauthorized caller gets exactly the authorization refusal it
// gets for an ordinary endpoint, never the stored-link conflict or missing
// link that would reveal the gate.
func TestGateEndpointIsHiddenUntilAuthorized(t *testing.T) {
	typedEngines(t, func(t *testing.T, h *typedHost) {
		_, subject, gate := h.guardedRelease(typedKey(80), "sha256:endpoint")
		issue := h.commit(typedAuthor, "bead.create", typedKey(81), createOp("issue", "", map[string]any{"title": "neighbor"})).Results[0].Ref
		w := h.newWriter(h.rules, pipeline.WithAuthorizer(&outsiderDenied{changes: map[port.AuthorizationStage][]port.Change{}}))
		n := 820
		refuse := func(by model.PrincipalRef, method string, op model.Op, code model.ErrorCode, reason string) {
			t.Helper()
			n++
			h.refuse(w, by, typedMeta(method, typedKey(n)), model.ChangeSet{Ops: []model.Op{op}}, code, reason)
		}
		for _, kind := range []string{"blocks", "related", "review_gate"} {
			for _, op := range []struct {
				kind   model.OpKind
				method string
			}{{model.OpLink, "bead.link"}, {model.OpUnlink, "bead.unlink"}} {
				refuse(typedOutsider, op.method, linkOp(op.kind, subject, gate, kind), "forbidden", "")
				refuse(typedOutsider, op.method, linkOp(op.kind, subject, issue, kind), "forbidden", "")
				refuse(typedAuthor, op.method, linkOp(op.kind, subject, gate, kind), "protected_record", "protected_relation")
			}
		}
		if links := h.doc(subject).Links; len(links) != 1 || links[0].Kind != "review_gate" || links[0].To.ID != gate.ID {
			t.Fatalf("subject links = %#v", links)
		}
	})
}

func transitionMeta(key, action string) model.WriteMeta {
	meta := typedMeta(pipeline.TypedActionMethod, key)
	meta.Action = action
	return meta
}

func TestObligatedTransitionRefusesWithoutDecision(t *testing.T) {
	typedEngines(t, func(t *testing.T, h *typedHost) {
		_, subject, _ := h.guardedRelease(typedKey(40), "sha256:undecided")
		cs := model.ChangeSet{Ops: []model.Op{patchOp(subject, map[string]any{})}}
		h.refuse(h.writer, typedAuthor, transitionMeta(typedKey(41), "deploy"), cs, gatestate.ObligationErrorCode, gatestate.ObligationReason)
		dry := transitionMeta(typedKey(42), "deploy")
		dry.DryRun = true
		h.refuse(h.writer, typedAuthor, dry, cs, gatestate.ObligationErrorCode, gatestate.ObligationReason)
		if status := h.doc(subject).Fields["status"]; status != "staged" {
			t.Fatalf("subject status = %v", status)
		}
	})
}

// dispatchOntology stands in, in this unit test only, for the ontology
// track's typed dispatch: node.transition moves the stored subject to the
// declared action's default target, and nothing else may change. Every other
// method uses the installed service ontology unchanged.
type dispatchOntology struct{ *service.Ontology }

func (o dispatchOntology) target(proposal port.ProposedChange) (port.Change, string, error) {
	if len(proposal.Changes) != 1 {
		return port.Change{}, "", errors.New("one change expected")
	}
	change := proposal.Changes[0]
	stored, err := pipeline.DecodeDocument(change.Before)
	if err != nil {
		return port.Change{}, "", err
	}
	action, ok := o.Edition2(stored.Project).Action(stored.Type, proposal.Meta.Action)
	if !ok || !action.Admits(fmt.Sprint(stored.Fields["status"])) {
		return port.Change{}, "", errors.New("undeclared action or source")
	}
	return change, action.Default, nil
}

func (o dispatchOntology) Normalize(ctx context.Context, proposal port.ProposedChange, reader port.SnapshotReader) ([]port.Patch, error) {
	if proposal.Meta.Method != pipeline.TypedActionMethod {
		return o.Ontology.Normalize(ctx, proposal, reader)
	}
	change, target, err := o.target(proposal)
	if err != nil {
		return nil, err
	}
	raw, _ := json.Marshal(target)
	return []port.Patch{{Resource: change.Resource, Paths: map[string]json.RawMessage{"fields.status": raw}}}, nil
}

func (o dispatchOntology) Validate(ctx context.Context, proposal port.ProposedChange, reader port.SnapshotReader) error {
	if proposal.Meta.Method != pipeline.TypedActionMethod {
		return o.Ontology.Validate(ctx, proposal, reader)
	}
	change, target, err := o.target(proposal)
	if err != nil {
		return err
	}
	before, err := pipeline.DecodeDocument(change.Before)
	if err != nil {
		return err
	}
	after, err := pipeline.DecodeDocument(change.After)
	if err != nil {
		return err
	}
	if after.Fields["status"] != target {
		return errors.New("transition did not enter the action target")
	}
	after.Fields["status"] = before.Fields["status"]
	if !reflect.DeepEqual(before, after) {
		return errors.New("transition changed more than its status")
	}
	return nil
}

// consumingHook plans a share lock and an update lock and stages one
// checkpoint at consumption.
type consumingHook struct {
	share, consumed  string
	plans, consumes  int
	refuseAfterStage bool
	request          gatestate.ObligationRequest
}

func (h *consumingHook) PlanObligation(_ context.Context, _ gatestate.TxReader, request gatestate.ObligationRequest) ([]driver.LockRequest, error) {
	h.plans++
	h.request = request
	share, err := gatestate.FactLock(h.share, driver.LockShare)
	if err != nil {
		return nil, err
	}
	update, err := gatestate.FactLock(h.consumed, driver.LockUpdate)
	if err != nil {
		return nil, err
	}
	return []driver.LockRequest{share, update}, nil
}

func (h *consumingHook) ConsumeObligation(ctx context.Context, tx driver.WriteTx, request gatestate.ObligationRequest) (gatestate.ObligationReceipt, error) {
	h.consumes++
	if err := gatestate.Recheck(ctx, tx, gatestate.Observation{Key: h.share, Generation: 0}); err != nil {
		return gatestate.ObligationReceipt{}, err
	}
	stager, ok := tx.(driver.CheckpointWriteTx)
	if !ok {
		return gatestate.ObligationReceipt{}, driver.ErrUnsupported
	}
	if err := stager.StageCheckpoint(ctx, h.consumed, 0, []byte(`{"consumed":true}`)); err != nil {
		return gatestate.ObligationReceipt{}, err
	}
	if h.refuseAfterStage {
		return gatestate.ObligationReceipt{}, gatestate.ObligationUnsatisfied("test refusal after staging")
	}
	return gatestate.ObligationReceipt{ConsumptionKey: h.consumed}, nil
}

func TestObligationPlanAndConsumeShareOneCommit(t *testing.T) {
	typedEngines(t, func(t *testing.T, h *typedHost) {
		_, subject, _ := h.guardedRelease(typedKey(50), "sha256:decided")
		stored := h.record(subject)
		hook := &consumingHook{share: gatestate.KeyPrefix + "test/decision/" + gatestate.Frame(subject.ID), consumed: gatestate.KeyPrefix + "test/consumed/" + gatestate.Frame(subject.ID)}
		w := h.newWriter(dispatchOntology{h.rules})
		cs := model.ChangeSet{Ops: []model.Op{patchOp(subject, map[string]any{})}}

		// A consumption staged and then refused is rolled back with the graph
		// change: nothing publishes.
		hook.refuseAfterStage = true
		before := h.state()
		_, err := h.applyWith(pipeline.WithObligationHook(h.ctx, hook), w, typedAuthor, transitionMeta(typedKey(51), "deploy"), cs)
		if !gatestate.IsObligationUnsatisfied(err) || hook.plans != 1 || hook.consumes != 1 {
			t.Fatalf("refused consumption = %v plans=%d consumes=%d", err, hook.plans, hook.consumes)
		}
		if after := h.state(); !reflect.DeepEqual(before, after) {
			t.Fatalf("refused consumption wrote: %#v -> %#v", before, after)
		}

		hook.refuseAfterStage, hook.plans, hook.consumes = false, 0, 0
		outcome, err := h.applyWith(pipeline.WithObligationHook(h.ctx, hook), w, typedAuthor, transitionMeta(typedKey(52), "deploy"), cs)
		if err != nil || hook.plans != 1 || hook.consumes != 1 {
			t.Fatalf("transition = %v plans=%d consumes=%d", err, hook.plans, hook.consumes)
		}
		after := h.state()
		if after.Changesets != before.Changesets+1 || outcome.Commit.Revision.String() != after.Head.String() || after.Checkpoints[hook.consumed] != 1 || len(after.Checkpoints) != len(before.Checkpoints)+1 {
			t.Fatalf("plan and consumption did not publish with one commit: %#v -> %#v", before, after)
		}
		if status := h.doc(subject).Fields["status"]; status != "shipped" {
			t.Fatalf("subject status = %v", status)
		}
		want := gatestate.ObligationRequest{
			Subject: model.Ref{ID: subject.ID}, SubjectType: "release", Action: "deploy", Policy: "deploy_review",
			PolicyDigest: h.layer.Policies["deploy_review"].Digest, Relation: "review_gate", FromStatus: "staged", ToStatus: "shipped",
			Actor: typedAuthor, SubjectRevision: stored.Revision,
		}
		if !bytes.Equal(canonicalJSON(t, hook.request), canonicalJSON(t, want)) {
			t.Fatalf("obligation request\n got %s\nwant %s", canonicalJSON(t, hook.request), canonicalJSON(t, want))
		}

		// A replay returns the stored receipt and consumes nothing again.
		replayed, err := h.applyWith(pipeline.WithObligationHook(h.ctx, hook), w, typedAuthor, transitionMeta(typedKey(52), "deploy"), cs)
		if err != nil || !replayed.Replayed || hook.plans != 1 || hook.consumes != 1 || !bytes.Equal(canonicalJSON(t, replayed.Commit), canonicalJSON(t, outcome.Commit)) {
			t.Fatalf("replay = %#v %v plans=%d consumes=%d", replayed, err, hook.plans, hook.consumes)
		}
		// The same key under another action is a different request.
		h.refuse(w, typedAuthor, transitionMeta(typedKey(52), "publish"), cs, "idempotency_key_reused", "")
	})
}

func TestTwoGuardedCreatesSealOneGateEach(t *testing.T) {
	typedEngines(t, func(t *testing.T, h *typedHost) {
		before := h.state()
		commit := h.commit(typedAuthor, "tx.apply", typedKey(60), createRelease("a", "sha256:first"), createRelease("b", "sha256:second"))
		if len(commit.Results) != 2 {
			t.Fatalf("results = %d", len(commit.Results))
		}
		reader, _ := gatestate.NewReader(h.store)
		gates := map[string]bool{}
		for i, digest := range []string{"sha256:first", "sha256:second"} {
			subject := commit.Results[i].Ref
			links := h.doc(subject).Links
			if len(links) != 1 || links[0].Kind != "review_gate" {
				t.Fatalf("subject %d links = %#v", i, links)
			}
			gate := model.Ref{ID: links[0].To.ID}
			gates[gate.ID] = true
			instance, _, found, err := reader.InstanceForSubject(h.ctx, subject, "deploy")
			if err != nil || !found || instance.Gate.ID != gate.ID || instance.WorkloadInputs["artifact_digest"] != digest {
				t.Fatalf("subject %d instance = %#v %v %v", i, instance, found, err)
			}
			if name := h.doc(gate).Fields["title"]; name != "review_gate deploy gate for "+subject.ID {
				t.Fatalf("gate %d name = %v", i, name)
			}
		}
		after := h.state()
		if len(gates) != 2 || after.Changesets != before.Changesets+1 || len(after.Checkpoints) != len(before.Checkpoints)+4 || len(h.changeset(commit.Revision).Changes) != 4 {
			t.Fatalf("two guarded creates: gates %v, %#v -> %#v", gates, before, after)
		}
	})
}

// Without an attached layer nothing changes: NUL-prefixed keys and the
// relation kind are ordinary caller input and no gate is generated.
func TestNoLayerKeepsOrdinaryBehavior(t *testing.T) {
	typedEngines(t, func(t *testing.T, h *typedHost) {
		w := h.newWriter(service.NewOntology(nil))
		before := h.state()
		outcome, err := h.applyWith(h.ctx, w, typedAuthor, typedMeta("tx.apply", typedKey(70)), model.ChangeSet{Ops: []model.Op{
			createOp("issue", "\x00gate/0/deploy", map[string]any{"title": "first"}),
			createOp("issue", "second", map[string]any{"title": "second"}),
			linkOp(model.OpLink, model.RefByKey("\x00gate/0/deploy"), model.RefByKey("second"), "review_gate"),
		}})
		if err != nil || len(outcome.Commit.Results) != 3 {
			t.Fatalf("plain batch = %#v %v", outcome, err)
		}
		if setter := outcome.Commit.Results[2].SetBy["links"]; setter != "request" {
			t.Fatalf("link setter = %q", setter)
		}
		after := h.state()
		if after.Changesets != before.Changesets+1 || !reflect.DeepEqual(before.Checkpoints, after.Checkpoints) || len(h.changeset(outcome.Commit.Revision).Changes) != 2 {
			t.Fatalf("plain batch wrote %#v -> %#v", before, after)
		}
	})
}
