package v1ordinary_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"reflect"
	"sort"
	"sync"

	"github.com/buildbetter-app/plugs/internal/core/gatestate"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology/edition2"
	"github.com/buildbetter-app/plugs/internal/core/pipeline"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// Fixture-authored V1 values. The keys come from the embedded extension
// document; every expected value below is written here, never read back from
// the compiler, pipeline or evaluator under test.
const (
	typeBrief   = edition2.V1BriefType
	typeRelease = edition2.V1ReleaseType
	typeReview  = edition2.V1ReviewType
)

// Reviewed digests of the embedded V1 extension document. They equal the
// edition2 golden values (v1CatalogDigest and v1PolicyDigest in
// internal/core/ontology/edition2/compile_test.go) and are copied here, not
// read from the compiler: re-pin them deliberately whenever the document or
// the compiler's canonical form changes.
const (
	v1ExtensionLayerDigest     = "4bd53219b91b93869e076a66e9dd23dd0f466c7004130c282c2a62397d365b81"
	v1DeployReviewPolicyDigest = "b9a6bd743228fa512367b18411112dc4ee2ea00575ddb1705a0d707624dbdf33"
)

// expectedStatementClasses is every (statement, issuer) of deploy_review,
// sorted.
var expectedStatementClasses = []gatestate.StatementClass{
	{Statement: "approve", Issuer: "people_idp"},
	{Statement: "ci_fail", Issuer: "build_issuer"},
	{Statement: "ci_pass", Issuer: "build_issuer"},
}

func nodeRef(id string) model.Ref { return model.RefByID(id, model.Natural64(0)) }

// transition is the node.transition params of the binding design.
func transition(id, action string) object { return object{"id": idRef(id), "action": action} }

// artifactDigest is a fixture-authored create-only workload value.
func artifactDigest(label string) string {
	return "sha256:" + sha256Hex([]byte("v1-ordinary artifact "+label))
}

// gateName is the host-derived canonical name of the generated gate:
// "<relation> <action> gate for <subject id>".
func gateName(subject string) string { return "review_gate deploy gate for " + subject }

func releaseFields(digest string, extra object) object {
	fields := object{"artifact_digest": digest}
	for k, v := range extra {
		fields[k] = v
	}
	return object{"type": typeRelease, "fields": fields}
}

// guarded is one committed guarded create: the subject and its generated gate.
type guarded struct {
	Subject, Gate string
	Digest        string
	Reply         reply
	Commit        model.Commit
	Change        model.Changeset
}

// createRelease performs one guarded create by the author through the public
// bead.create route and checks the committed shape.
func (f *fixture) createRelease(step, digest, k string) guarded {
	f.t.Helper()
	r := f.step(call{step: step, by: author, method: "bead.create", params: releaseFields(digest, nil), key: k}, want{outcome: writes, anyEvents: true})
	return f.guardedCreate(r, digest, f.lastAfter)
}

// guardedCreate checks a fresh guarded create commit: exactly one public
// result (the subject; generated ops are private), and a changeset holding
// exactly the subject and one generated review record, with canonical
// create events (and at most one link event) for those two records only.
func (f *fixture) guardedCreate(r reply, digest string, after durableState) guarded {
	f.t.Helper()
	c := f.commitOf(r, 1)
	subject := c.Results[0].Ref.ID
	var change model.Changeset
	for _, cs := range after.Changesets {
		if cs.Revision == c.Revision {
			change = cs
		}
	}
	if change.Revision != c.Revision {
		f.t.Fatalf("%s: no changeset at revision %s", r.step, c.Revision)
	}
	ids := map[string]bool{}
	for _, ch := range change.Changes {
		ids[ch.Ref.ID] = true
	}
	gate := ""
	for id := range ids {
		if id != subject {
			gate = id
		}
	}
	if len(ids) != 2 || !ids[subject] || gate == "" {
		f.t.Fatalf("%s: guarded create changeset must hold exactly the subject and one gate record, got %d records", r.step, len(ids))
	}
	subjectRow, ok1 := after.record(subject)
	gateRow, ok2 := after.record(gate)
	if !ok1 || !ok2 {
		f.t.Fatalf("%s: guarded create records are missing", r.step)
	}
	subjectDoc, err := pipeline.DecodeDocument(subjectRow.Body)
	if err != nil {
		f.t.Fatal(err)
	}
	gateDoc, err := pipeline.DecodeDocument(gateRow.Body)
	if err != nil {
		f.t.Fatal(err)
	}
	if subjectDoc.Type != typeRelease || subjectDoc.Project != project || subjectDoc.Fields["artifact_digest"] != digest || subjectDoc.Fields["status"] != "staged" {
		f.t.Fatalf("%s: subject image differs: type=%s project=%s status=%v", r.step, subjectDoc.Type, subjectDoc.Project, subjectDoc.Fields["status"])
	}
	if gateDoc.Type != typeReview || gateDoc.Project != project || gateDoc.Fields["status"] != "pending" || gateDoc.Fields["title"] != gateName(subject) {
		f.t.Fatalf("%s: generated gate image differs: type=%s project=%s status=%v title=%v", r.step, gateDoc.Type, gateDoc.Project, gateDoc.Fields["status"], gateDoc.Fields["title"])
	}
	links := []string{}
	for _, link := range subjectDoc.Links {
		links = append(links, link.Kind+">"+link.To.ID)
	}
	if !reflect.DeepEqual(links, []string{"review_gate>" + gate}) {
		f.t.Fatalf("%s: subject links %v, want exactly review_gate to the generated gate", r.step, links)
	}
	created, linked := map[string]int{}, 0
	for _, event := range change.Events {
		switch event.Type {
		case model.EventBeadCreated:
			created[event.Resource.Ref.ID]++
		case model.EventBeadLinked:
			linked++
			if event.Resource.Ref.ID != subject {
				f.t.Fatalf("%s: link event on %s", r.step, event.Resource.Ref.ID)
			}
		default:
			f.t.Fatalf("%s: unexpected guarded create event %s", r.step, event.Type)
		}
	}
	if len(created) != 2 || created[subject] != 1 || created[gate] != 1 || linked > 1 {
		f.t.Fatalf("%s: guarded create events created=%v linked=%d", r.step, created, linked)
	}
	return guarded{Subject: subject, Gate: gate, Digest: digest, Reply: r, Commit: c, Change: change}
}

// requireNewGateKeys requires that the latest step added exactly the sealed
// instance and subject index checkpoint keys of g (diagnostic SQL readback):
// no presence, ceremony or other checkpoint key.
func (f *fixture) requireNewGateKeys(step string, g guarded, before, after durableState) {
	f.t.Helper()
	instanceKey, err := gatestate.InstanceKey(nodeRef(g.Gate))
	if err != nil {
		f.t.Fatal(err)
	}
	subjectKey, err := gatestate.SubjectKey(nodeRef(g.Subject))
	if err != nil {
		f.t.Fatal(err)
	}
	want := []string{instanceKey, subjectKey}
	sort.Strings(want)
	got := newCheckpoints(before, after)
	f.record("readback.jsonl", object{"cell": f.cell, "engine": f.engine.name, "step": step, "label": "diagnostic: checkpoint keys added by the guarded create (SQL)", "keys": got})
	if !reflect.DeepEqual(got, want) {
		f.t.Fatalf("%s: guarded create added checkpoint keys %v, want exactly the instance and subject index %v", step, got, want)
	}
	f.tracked[instanceKey], f.tracked[subjectKey] = true, true
}

// sealedInstance reads the sealed gate state of g through gatestate.Reader
// (labelled readback of the checkpoint plane) and checks every sealed member
// against fixture-authored values.
func (f *fixture) sealedInstance(step string, g guarded) gatestate.Instance {
	f.t.Helper()
	reader, err := gatestate.NewReader(f.store)
	if err != nil {
		f.t.Fatal(err)
	}
	instance, observations, found, err := reader.InstanceForSubject(f.ctx, nodeRef(g.Subject), edition2.V1DeployAction)
	if err != nil || !found {
		f.t.Fatalf("%s: sealed instance for the subject: found=%v err=%v", step, found, err)
	}
	index, _, found, err := reader.Subject(f.ctx, nodeRef(g.Subject))
	if err != nil || !found {
		f.t.Fatalf("%s: subject index: found=%v err=%v", step, found, err)
	}
	direct, _, found, err := reader.Instance(f.ctx, nodeRef(g.Gate))
	if err != nil || !found || !reflect.DeepEqual(direct, instance) {
		f.t.Fatalf("%s: instance by gate differs from instance by subject: found=%v err=%v", step, found, err)
	}
	instanceKey, _ := gatestate.InstanceKey(nodeRef(g.Gate))
	checkpoints := f.store.(driver.CheckpointStore)
	raw, err := checkpoints.LoadCheckpoint(f.ctx, instanceKey)
	if err != nil {
		f.t.Fatal(err)
	}
	f.record("readback.jsonl", object{"cell": f.cell, "engine": f.engine.name, "step": step,
		"label":    "readback: sealed gate instance and subject index (checkpoint plane, gatestate.Reader)",
		"instance": instance, "subject_index": index, "observations": observations, "instance_payload_sha256": sha256Hex(raw.Payload)})

	if instance.Subject.ID != g.Subject || !instance.Subject.Branch.IsZero() || instance.Gate.ID != g.Gate || !instance.Gate.Branch.IsZero() {
		f.t.Fatalf("%s: instance binds subject %s and gate %s", step, instance.Subject.ID, instance.Gate.ID)
	}
	if instance.Action != "deploy" || instance.Policy != "deploy_review" || instance.Epoch != 1 {
		f.t.Fatalf("%s: instance action=%q policy=%q epoch=%d", step, instance.Action, instance.Policy, instance.Epoch)
	}
	if instance.CreationRevision.String() != g.Commit.Revision.String() {
		f.t.Fatalf("%s: creation revision %s, want the create commit %s", step, instance.CreationRevision, g.Commit.Revision)
	}
	// The sealed policy digest must be the reviewed deploy_review digest of
	// the V1 document (a fixture constant) and, as a consistency check, the
	// digest of the layer installed on this host.
	if instance.PolicyDigest != v1DeployReviewPolicyDigest {
		f.t.Fatalf("%s: policy digest %q, want the reviewed deploy_review digest %s", step, instance.PolicyDigest, v1DeployReviewPolicyDigest)
	}
	if policy, ok := f.spec.Layer.Policy("deploy_review"); !ok || policy.Digest != instance.PolicyDigest {
		f.t.Fatalf("%s: the installed layer's deploy_review digest differs from the sealed %s", step, instance.PolicyDigest)
	}
	if len(instance.Duties) != 1 {
		f.t.Fatalf("%s: instance has %d duties, want one", step, len(instance.Duties))
	}
	duty := instance.Duties[0]
	sponsor := model.PrincipalRef{Kind: "user", ID: owner.ID}
	actorOK := duty.Actor.Kind == "agent" && duty.Actor.ID == author.ID && len(duty.Actor.Caveats) == 0 &&
		(duty.Actor.Sponsor == nil || reflect.DeepEqual(*duty.Actor.Sponsor, sponsor))
	if duty.Name != "guarded_subject_author" || !actorOK || duty.Sponsor == nil || !reflect.DeepEqual(*duty.Sponsor, sponsor) || !duty.SponsorPresent {
		f.t.Fatalf("%s: duty %+v, want guarded_subject_author by agent:v1-author sponsored by user:v1-owner", step, duty)
	}
	if !reflect.DeepEqual(instance.WorkloadInputs, map[string]any{"artifact_digest": g.Digest}) {
		f.t.Fatalf("%s: workload inputs %v, want the sealed artifact digest", step, instance.WorkloadInputs)
	}
	if !reflect.DeepEqual(instance.StatementClasses, expectedStatementClasses) {
		f.t.Fatalf("%s: statement classes %+v, want %+v", step, instance.StatementClasses, expectedStatementClasses)
	}
	canonical, commitment := workloadCommitment(instance)
	if instance.WorkloadCommitment != commitment {
		f.t.Fatalf("%s: workload commitment %s, want sha256(%s) = %s", step, instance.WorkloadCommitment, canonical, commitment)
	}
	if len(index.Bindings) != 1 || index.Subject.ID != g.Subject || index.Bindings[0].Action != "deploy" || index.Bindings[0].Gate.ID != g.Gate || index.Bindings[0].Epoch != 1 {
		f.t.Fatalf("%s: subject index %+v, want one deploy binding to the gate at epoch 1", step, index)
	}
	// Zero consumed ceremonies: the sealed payload decodes strictly as an
	// instance and names no presence or ceremony member.
	for _, word := range []string{"ceremon", "presence", "consum"} {
		if bytes.Contains(bytes.ToLower(raw.Payload), []byte(word)) {
			f.t.Fatalf("%s: sealed instance payload names %q", step, word)
		}
	}
	return instance
}

// workloadCommitment is the binding design's formula, written independently
// here: lowercase hex SHA-256 of the canonical JSON of {subject, action,
// gate, policy, policyDigest, epoch, duties, workload}. The members are the
// instance's sealed values after sealedInstance verified each against its
// fixture-authored expectation (the policy digest against the reviewed
// constant), so only the formula is under test.
func workloadCommitment(i gatestate.Instance) (string, string) {
	canonical, err := json.Marshal(struct {
		Subject      model.Ref        `json:"subject"`
		Action       string           `json:"action"`
		Gate         model.Ref        `json:"gate"`
		Policy       string           `json:"policy"`
		PolicyDigest string           `json:"policyDigest"`
		Epoch        uint64           `json:"epoch"`
		Duties       []gatestate.Duty `json:"duties"`
		Workload     map[string]any   `json:"workload"`
	}{i.Subject, i.Action, i.Gate, i.Policy, i.PolicyDigest, i.Epoch, i.Duties, i.WorkloadInputs})
	if err != nil {
		return err.Error(), ""
	}
	sum := sha256.Sum256(canonical)
	return string(canonical), hex.EncodeToString(sum[:])
}

// publicGate reads the subject and its gate through bead.get as the reader
// and checks the public projection: the subject's single review_gate link to
// the gate, and the gate's type, pending status, project and host name.
func (f *fixture) publicGate(step string, g guarded) {
	f.t.Helper()
	subject := f.getBead(step+"-subject", reader, g.Subject)
	if subject["type"] != typeRelease || subject["status"] != "staged" {
		f.t.Fatalf("%s: public subject type=%v status=%v", step, subject["type"], subject["status"])
	}
	fields, _ := subject["fields"].(map[string]any)
	if fields["artifact_digest"] != g.Digest {
		f.t.Fatalf("%s: public subject artifact_digest=%v", step, fields["artifact_digest"])
	}
	links, _ := subject["links"].([]any)
	if len(links) != 1 {
		f.t.Fatalf("%s: public subject has %d links, want one review_gate link", step, len(links))
	}
	link, _ := links[0].(map[string]any)
	to, _ := link["to"].(map[string]any)
	if link["kind"] != "review_gate" || to["id"] != g.Gate {
		f.t.Fatalf("%s: public subject link %v, want review_gate to %s", step, link, g.Gate)
	}
	gate := f.getBead(step+"-gate", reader, g.Gate)
	gateFields, _ := gate["fields"].(map[string]any)
	if gate["type"] != typeReview || gate["status"] != "pending" || gate["project"] != project || gateFields["title"] != gateName(g.Subject) {
		f.t.Fatalf("%s: public gate type=%v status=%v project=%v title=%v", step, gate["type"], gate["status"], gate["project"], gateFields["title"])
	}
}

// concurrentSameKey sends n identical requests (same principal, payload and
// idempotency key) at once behind a start barrier. No request is ever
// retried (evidence rule: a RED is never hidden behind a rerun): every
// response is recorded, and any refusal, including an authorization budget
// expiry, fails the step with its code, trace ID and elapsed time. It
// requires one fresh commit, n-1 replays, identical result bytes and exactly
// one published changeset.
func (f *fixture) concurrentSameKey(c call, n int) []reply {
	f.t.Helper()
	f.steps++
	failedBefore, done := f.t.Failed(), false
	fresh := 0
	var before, after durableState
	defer func() {
		// The verdict is this step's own (see step).
		verdict := "PASS"
		if !done || !failedBefore && f.t.Failed() {
			verdict = "RED"
			f.redSteps = append(f.redSteps, c.step)
		}
		f.record("steps.jsonl", object{"cell": f.cell, "engine": f.engine.name, "host": f.hostName, "step": c.step, "method": c.method,
			"principal": c.by, "kind": "concurrent-same-key", "requests": n, "fresh": fresh, "replayed": n - fresh, "retries": "none (evidence rule)",
			"head_before": before.Meta.Head, "head_after": after.Meta.Head, "changesets": newChangesets(before, after), "verdict": verdict})
	}()
	f.track(c.by, c.method, c.key)
	before = f.state()
	type prepared struct {
		body  []byte
		token string
		req   call
	}
	requests := make([]prepared, n)
	for i := range requests {
		req := c
		req.step = c.step + "-" + string(rune('a'+i))
		body, token := f.encode(req)
		requests[i] = prepared{body: body, token: token, req: req}
	}
	replies := make([]reply, n)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range requests {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			replies[i] = f.exchange(requests[i].req, requests[i].body, requests[i].token)
		}(i)
	}
	f.renew()
	close(start)
	wg.Wait()
	for i := range replies {
		f.log(requests[i].req, replies[i], requests[i].token, 0)
	}
	for i := range replies {
		f.checkEnvelope(&replies[i])
		if replies[i].code != "" {
			trace := ""
			if replies[i].err != nil {
				trace = replies[i].err.Data.TraceID
			}
			f.t.Fatalf("%s: concurrent request refused %s (traceId %s, elapsed %s); no retry by evidence rule, cause unconfirmed",
				requests[i].req.step, replies[i].code, trace, replies[i].elapsed())
		}
	}
	after = f.state()
	f.lastBefore, f.lastAfter = before, after
	f.recordDigests(c.step, "concurrent-same-key", before, after)
	for i, r := range replies {
		if r.code != "" || len(r.result()) == 0 || r.isNull() {
			f.t.Fatalf("%s: concurrent request %d refused %s", c.step, i, r.code)
		}
		if !r.replayed {
			fresh++
		}
		if !bytes.Equal(r.result(), replies[0].result()) {
			f.t.Fatalf("%s: concurrent same-key results differ", c.step)
		}
	}
	head, err := before.Meta.Head.Uint64()
	if err != nil {
		f.t.Fatal(err)
	}
	if fresh != 1 || after.Meta.Head != model.Natural64(head+1) || len(after.Changesets) != len(before.Changesets)+1 {
		f.t.Fatalf("%s: %d fresh commits, head %s -> %s; want one commit at head+1", c.step, fresh, before.Meta.Head, after.Meta.Head)
	}
	change := after.Changesets[len(after.Changesets)-1]
	if !reflect.DeepEqual(change.Principal, c.by) || change.IdempotencyKey != c.key {
		f.t.Fatalf("%s: concurrent commit principal/key differ", c.step)
	}
	done = true
	return replies
}
