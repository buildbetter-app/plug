package v1vertical_test

// Shared helpers of the brief 80 gate.attest cells (V-ATTEST-decision,
// V-ATTEST-replay-cold, V-REFUSE-attest, V-ATTEST-deploy, V-ATTEST-veto,
// V-STOP-orderings-protected and V-REL-receipt-watch) on the full Profile I
// host of vc_fullhost_test.go:
//
//   - vcRelease: the author's guarded release create and its generated
//     review gate, with the exact digest delta and the create's changeset;
//   - vcSealed and vcRequireSealed: the gate's sealed instance (labelled
//     readback through the checkpoint plane) and its expected values;
//   - vcAttestParams, vcWithPresence, vcAttestKey, vcAttestCall,
//     vcAttestWrite and vcAttestRefused: gate.attest over the public route;
//   - vcBindingFor, vcStepUp, vcStepUpBegin and vcStepUpComplete: the human
//     presence proof of one exact gate.attest request through
//     auth.stepUp.begin, the role's virtual authenticator and
//     auth.stepUp.complete;
//   - vcChallenge, vcGateRecords, vcRequireProofConsumed and vcReceipt:
//     labelled readback of the presence challenge, the attestation records
//     and the idempotency receipts;
//   - vcRequireCheckpointOnly, vcRequireReceiptOnly and vcRefused: the store
//     digest rules of protected checkpoint writes, pending observations and
//     typed refusals.
//
// Every readback reads the harness's raw store handle (v1host.Host.Store),
// never the store the full host writes through, so it adds no event to the
// fixture trace. Helpers that write check the full store digest before and
// after themselves; vcAttestCall and vcRefused say so where the caller does.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/gateattest"
	"github.com/buildbetter-app/plugs/internal/core/gatestate"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology/edition2"
	"github.com/buildbetter-app/plugs/internal/core/pipeline"
	"github.com/buildbetter-app/plugs/internal/core/presence"
	"github.com/buildbetter-app/plugs/internal/core/principal"
	"github.com/buildbetter-app/plugs/internal/integration/v1host"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/gowebpki/jcs"
)

// Expected values of the sealed deploy gate every V1 release create
// generates: the edition-2 deploy_review policy of the V1 extension
// document, its reviewed digest (the fixture constant of v1compose FH1 and
// v1ordinary O4) and the only V1 epoch.
const (
	vcDeployReviewPolicy        = gateattest.DeployReviewPolicy
	vcDeployReviewDigest        = "b9a6bd743228fa512367b18411112dc4ee2ea00575ddb1705a0d707624dbdf33"
	vcSealedEpoch        uint64 = 1
)

// vcStatementClasses are the sealed (statement, issuer) pairs of
// deploy_review, sorted as the pipeline seals them.
func vcStatementClasses() []gatestate.StatementClass {
	return []gatestate.StatementClass{
		{Statement: gateattest.StatementApprove, Issuer: gateattest.IssuerPeople},
		{Statement: gateattest.StatementCIFail, Issuer: gateattest.IssuerBuild},
		{Statement: gateattest.StatementCIPass, Issuer: gateattest.IssuerBuild},
	}
}

// Public step-up routes of the presence leaf, and the verifier a confirmed
// assurance names.
const (
	vcMethodStepUpBegin    = "auth.stepUp.begin"
	vcMethodStepUpComplete = "auth.stepUp.complete"
	vcVerifierWebAuthn     = "webauthn"
)

// vcAnyDetail, given as the reason or class of vcRefused, leaves that
// details member unchecked.
const vcAnyDetail = "*"

// ---------------------------------------------------------------------------
// Store digest rules

// vcCheckpointTable is the store's checkpoint-plane table on engine, as the
// v1host digest inventory names it (SQLite main schema, PostgreSQL schema
// plug_postgres). Presence challenges and authenticators, the principal
// registry, the owner journal and every gate record live there.
func vcCheckpointTable(engine string) string {
	switch engine {
	case v1host.EngineSQLite:
		return "checkpoints"
	case v1host.EnginePostgres:
		return "plug_postgres.checkpoints"
	}
	return ""
}

// vcReceiptTable is the idempotency receipt table on engine: the table v1host
// counts as StoreDigest.Receipts.
func vcReceiptTable(engine string) string {
	switch engine {
	case v1host.EngineSQLite:
		return "replays"
	case v1host.EnginePostgres:
		return "plug_postgres.receipts"
	}
	return ""
}

// vcDurableChanged lists, sorted, the tables whose rows differ between before
// and after, without the tables v1host.VolatileTables names (an added or
// dropped table keeps its "+" or "-" prefix).
func vcDurableChanged(before, after v1host.StoreDigest) []string {
	volatile := v1host.VolatileTables(after.Engine)
	var out []string
	for _, name := range before.Changed(after) {
		if _, ok := volatile[strings.TrimLeft(name, "+-")]; !ok {
			out = append(out, name)
		}
	}
	return out
}

// vcSameStore lists every change of store identity, history floor or table
// inventory between before and after.
func vcSameStore(before, after v1host.StoreDigest) []string {
	var p []string
	if before.Engine != after.Engine || before.StoreID != after.StoreID || before.Incarnation != after.Incarnation {
		p = append(p, "the store identity or incarnation changed")
	}
	if before.HistoryFloor != after.HistoryFloor {
		p = append(p, fmt.Sprintf("history floor %d -> %d", before.HistoryFloor, after.HistoryFloor))
	}
	names := func(d v1host.StoreDigest) []string {
		out := make([]string, 0, len(d.Tables))
		for _, table := range d.Tables {
			out = append(out, table.Name)
		}
		slices.Sort(out)
		return out
	}
	if !slices.Equal(names(before), names(after)) {
		p = append(p, "the table inventory changed")
	}
	return p
}

// vcRowsAdded is the row count change of table between before and after.
func vcRowsAdded(before, after v1host.StoreDigest, table string) int {
	b, _ := before.Table(table)
	a, _ := after.Table(table)
	return a.Rows - b.Rows
}

// vcRequireCheckpointOnly fails t (fatally) unless after is before plus one
// protected checkpoint-plane write and nothing else: the same store, history
// floor and table inventory; head, changesets, receipts and live records
// unchanged; the durable digest moved; and the checkpoint table
// (vcCheckpointTable) is the only durable table that changed. Only the
// volatile lease and lock tables may also change. This is every keyless
// protected CommitNoop: auth.stepUp.begin and auth.stepUp.complete
// (principal.RunProtectedWrite behind the owner's commit gate), presence
// enrollment and the principal registry writes. v1host.RequireZeroWrite and
// v1host.RequireWrite with a zero WriteDelta both refuse such a write,
// because the checkpoint table is durable. It returns the checkpoint rows the
// write added: begin adds the challenge; complete updates the challenge and
// the authenticator in place.
func vcRequireCheckpointOnly(t testing.TB, step string, before, after v1host.StoreDigest) int {
	t.Helper()
	table := vcCheckpointTable(after.Engine)
	if table == "" {
		t.Fatalf("%s: no checkpoint table is known for engine %q", step, after.Engine)
	}
	p := vcSameStore(before, after)
	if before.Head != after.Head || before.Changesets != after.Changesets {
		p = append(p, fmt.Sprintf("head %d -> %d and changesets %d -> %d", before.Head, after.Head, before.Changesets, after.Changesets))
	}
	if before.Receipts != after.Receipts || before.Records != after.Records {
		p = append(p, fmt.Sprintf("receipts %d -> %d and live records %d -> %d", before.Receipts, after.Receipts, before.Records, after.Records))
	}
	if before.Digest == after.Digest {
		p = append(p, "the durable digest did not change: nothing was written")
	}
	if changed := vcDurableChanged(before, after); !slices.Equal(changed, []string{table}) {
		p = append(p, fmt.Sprintf("durable tables changed %v, want only [%s]", changed, table))
	}
	if len(p) != 0 {
		t.Fatalf("%s: checkpoint-only write violated on %s: %s", step, after.Engine, strings.Join(p, "; "))
	}
	return vcRowsAdded(before, after, table)
}

// vcRequireReceiptOnly fails t (fatally) unless after is before plus one keyed
// no-op commit: v1host.RequireWrite with WriteDelta{Receipts: 1} (head and
// changesets unchanged, one new receipt, no new live record), and exactly the
// checkpoint and receipt tables changed among the durable ones. This is a
// pending gate.attest observation: the writer's CommitNoop publishes the
// observation and the tally (with the exclusive-group claim of a CI statement,
// or the consumed presence challenge of an approval) in the checkpoint plane,
// and saves the receipt with the unchanged head as its revision (gateattest
// Writer.stage; the sqlite and postgres CommitNoop).
func vcRequireReceiptOnly(t testing.TB, step string, before, after v1host.StoreDigest) {
	t.Helper()
	v1host.RequireWrite(t, step, before, after, v1host.WriteDelta{Receipts: 1})
	want := []string{vcCheckpointTable(after.Engine), vcReceiptTable(after.Engine)}
	slices.Sort(want)
	if changed := vcDurableChanged(before, after); !slices.Equal(changed, want) {
		t.Fatalf("%s: receipt-only write on %s changed the durable tables %v, want exactly %v", step, after.Engine, changed, want)
	}
}

// vcRefused fails t (fatally) unless x is the typed refusal: HTTP status, the
// error.data.code code, retryable false, no result member, no replay marker,
// and details.reason and details.class (v1host.Exchange.Error.Data.Details)
// equal to reason and class, where "" requires the member to be absent and
// vcAnyDetail leaves it unchecked. JSON-RPC refusals answer HTTP 200; a
// transport refusal (a stopped, retired or revoked credential) answers HTTP
// 401 unauthenticated. It records the refusal as a note. It takes no digest:
// wrap the call in s.zeroAround, or use vcAttestRefused, for the zero write.
func vcRefused(t *testing.T, s session, label string, x v1host.Exchange, status int, code, reason, class string) {
	t.Helper()
	p := v1host.OutcomeProblems(x, status, code)
	var details map[string]any
	hint := ""
	if x.Error != nil {
		details, hint = x.Error.Data.Details, x.Error.Data.Hint
		if x.Error.Data.Retryable {
			p = append(p, "the refusal is retryable")
		}
	}
	if len(x.Result) != 0 {
		p = append(p, "the refusal carries a result member")
	}
	if x.Replayed {
		p = append(p, "the refusal carries the replay marker")
	}
	for _, member := range []struct{ name, want string }{{"reason", reason}, {"class", class}} {
		got, present := details[member.name]
		switch {
		case member.want == vcAnyDetail:
		case member.want == "" && present:
			p = append(p, fmt.Sprintf("details.%s is %v, want none", member.name, got))
		case member.want != "" && got != member.want:
			p = append(p, fmt.Sprintf("details.%s is %v, want %s", member.name, got, member.want))
		}
	}
	s.c.Note("typed-refusal", map[string]any{"step": label, "method": x.Method, "seq": x.Seq, "httpStatus": x.HTTPStatus,
		"code": x.ErrorCode, "details": details, "hint": hint})
	if len(p) != 0 {
		t.Fatalf("%s: %s (seq %d) is not the refusal HTTP %d %s {reason %q, class %q}: %s (got HTTP %d %q, details %v, hint %q)",
			label, x.Method, x.Seq, status, code, reason, class, strings.Join(p, "; "), x.HTTPStatus, x.ErrorCode, details, hint)
	}
}

// ---------------------------------------------------------------------------
// Labelled readback through the checkpoint plane and the receipt scope

// vcCheckpointReader is the read half of the checkpoint plane
// (driver.CheckpointStore without SaveCheckpoint), so a readback can never
// write through it.
type vcCheckpointReader interface {
	LoadCheckpoint(context.Context, string) (driver.Checkpoint, error)
}

// vcLoadCheckpoint loads key from the checkpoint plane of the harness's raw
// store handle. Generation 0 with no payload is an absent key.
func vcLoadCheckpoint(t *testing.T, s session, label, key string) driver.Checkpoint {
	t.Helper()
	plane, ok := s.h.Store().(vcCheckpointReader)
	if !ok {
		t.Fatalf("%s: the host's store %T has no checkpoint plane (or the host is closed)", label, s.h.Store())
	}
	cp, err := plane.LoadCheckpoint(s.ctx, key)
	if err != nil {
		t.Fatalf("%s: checkpoint readback of %s: %v", label, key, err)
	}
	return cp
}

// vcReceipt reads the idempotency receipt of (by, method, key) through a
// snapshot of the harness's raw store at its head: the receipt scope the
// writers replay from (driver.PrincipalKey of by, no agent label). A miss is
// nil, so a cell can also prove that a refused or held request left no
// receipt. A hit holds the final or pending response and, for a write that
// advanced the head, its changeset with the event plan. It records a
// labelled readback note.
func vcReceipt(t *testing.T, s session, label string, by model.PrincipalRef, method, key string) *driver.IdempotencyRecord {
	t.Helper()
	store := s.h.Store()
	if store == nil {
		t.Fatalf("%s: the host is closed", label)
	}
	meta, err := store.Meta(s.ctx)
	if err != nil {
		t.Fatalf("%s: store meta: %v", label, err)
	}
	principalKey, err := driver.PrincipalKey(by)
	if err != nil {
		t.Fatalf("%s: receipt principal: %v", label, err)
	}
	reader, err := store.Read(s.ctx, driver.View{Incarnation: meta.Incarnation, At: &meta.Head})
	if err != nil {
		t.Fatalf("%s: open a readback snapshot: %v", label, err)
	}
	defer reader.Close()
	record, err := reader.IdempotencyByKey(s.ctx, principalKey, "", method, key)
	if err != nil {
		t.Fatalf("%s: receipt readback: %v", label, err)
	}
	note := map[string]any{"step": label, "source": v1host.SourceReadback, "principalKey": principalKey, "method": method,
		"idempotencyKey": key, "head": meta.Head, "found": record != nil}
	if record != nil {
		changes := make([]string, 0, len(record.Changeset.Changes))
		for _, change := range record.Changeset.Changes {
			changes = append(changes, string(change.Op)+" "+change.Ref.ID)
		}
		events := make([]string, 0, len(record.Changeset.Events))
		for _, event := range record.Changeset.Events {
			events = append(events, string(event.Type)+" "+event.Resource.Ref.ID)
		}
		note["revision"], note["requestHash"], note["pending"] = record.Commit.Revision, record.RequestHash, record.ResponsePending
		note["changes"], note["events"], note["results"] = changes, events, len(record.Commit.Results)
	}
	s.c.Note("receipt-readback", note)
	return record
}

// ---------------------------------------------------------------------------
// The guarded release and its sealed gate

// vcReleased is one guarded release create by the author: the release (the
// guarded subject), its generated review gate, the create's commit revision,
// the sealed artifact digest, the create's idempotency key, and the create
// and gate-read exchanges.
type vcReleased struct {
	Subject  string          `json:"subject"`
	Gate     string          `json:"gate"`
	Revision uint64          `json:"revision"`
	Digest   string          `json:"artifactDigest"`
	Key      string          `json:"idempotencyKey"`
	X        v1host.Exchange `json:"-"`
	GateX    v1host.Exchange `json:"-"`
}

// vcArtifactDigest is the artifact_digest of one digest byte: "sha256:" and
// the byte's two lowercase hex digits 32 times.
func vcArtifactDigest(b byte) string {
	return "sha256:" + strings.Repeat(fmt.Sprintf("%02x", b), 32)
}

// vcGateTitle is the host-derived title of the review gate generated for
// subject: "<relation> <action> gate for <subject>".
func vcGateTitle(subject string) string {
	return edition2.V1ReviewRelation + " " + edition2.V1DeployAction + " gate for " + subject
}

// vcRelease is the author's guarded release create through vcWrite (step
// label, key s.keyed(label)): bead.create {type: release, fields:
// {artifact_digest: vcArtifactDigest(digestByte)}} with the exact delta
// WriteDelta{Head: 1, Receipts: 1, Records: 2}, one changeset holding the
// subject and its generated review gate. It then requires:
//
//   - one fresh result: the release staged in v1-project with the artifact
//     digest and exactly one link, the protected review_gate edge to its gate
//     (pipeline.DecodeDocument of the result record);
//   - exactly two new checkpoint rows, the sealed instance and the subject
//     index: no presence or ceremony record;
//   - the create's receipt (vcReceipt): final, at the commit revision, by the
//     author, its changeset changing exactly the subject and the gate;
//   - the reviewer's public bead.get of the gate: type review, status
//     pending, the host-derived title, in v1-project, a zero write.
func vcRelease(t *testing.T, s session, fx *vcFullHost, label string, digestByte byte) vcReleased {
	t.Helper()
	author, reviewer := fx.Host.Credential(vcRoleAuthor), fx.Host.Credential(vcRoleReviewer)
	digest := vcArtifactDigest(digestByte)
	outer := s.digest(t, label, "release-outer-before")
	x, commit := vcWrite(t, s, label, author, "bead.create",
		map[string]any{"type": edition2.V1ReleaseType, "fields": map[string]any{edition2.V1WorkloadField: digest}},
		v1host.WriteDelta{Head: 1, Receipts: 1, Records: 2})
	after := s.digest(t, label, "release-outer-after")
	if x.Replayed || len(commit.Results) != 1 || commit.Results[0].Ref.ID == "" {
		t.Fatalf("%s: replayed %t with %d results, want one fresh result", label, x.Replayed, len(commit.Results))
	}
	subject := commit.Results[0].Ref.ID
	doc, err := pipeline.DecodeDocument(commit.Results[0].Record)
	if err != nil {
		t.Fatalf("%s: decode the release record: %v", label, err)
	}
	if doc.ID != subject || doc.Type != edition2.V1ReleaseType || doc.Project != vcProject || doc.Fields["status"] != "staged" ||
		doc.Fields[edition2.V1WorkloadField] != digest {
		t.Fatalf("%s: release image id match %t type %q project %q status %v digest match %t", label,
			doc.ID == subject, doc.Type, doc.Project, doc.Fields["status"], doc.Fields[edition2.V1WorkloadField] == digest)
	}
	gate := ""
	for _, link := range doc.Links {
		if link.Kind == edition2.V1ReviewRelation {
			gate = link.To.ID
		}
	}
	if gate == "" || gate == subject || len(doc.Links) != 1 {
		t.Fatalf("%s: release links %+v, want exactly the protected %s edge to its gate", label, doc.Links, edition2.V1ReviewRelation)
	}
	if added := vcRowsAdded(outer, after, vcCheckpointTable(after.Engine)); added != 2 {
		t.Fatalf("%s: the create added %d checkpoint rows, want 2 (the sealed instance and the subject index)", label, added)
	}
	key := s.keyed(label).IdempotencyKey
	receipt := vcReceipt(t, s, label+"/receipt", author.Principal, "bead.create", key)
	if receipt == nil || receipt.ResponsePending || !vcRevisionIs(receipt.Commit.Revision, commit.Revision) ||
		!vcRevisionIs(receipt.Changeset.Revision, commit.Revision) ||
		receipt.Changeset.Principal.Kind != author.Principal.Kind || receipt.Changeset.Principal.ID != author.Principal.ID {
		t.Fatalf("%s: the create's receipt is not a final receipt by the author at revision %d", label, commit.Revision)
	}
	changed := map[string]bool{}
	for _, change := range receipt.Changeset.Changes {
		changed[change.Ref.ID] = true
	}
	if len(changed) != 2 || !changed[subject] || !changed[gate] {
		t.Fatalf("%s: the create's changeset changes %v, want exactly the subject %s and its gate %s", label,
			slices.Sorted(maps.Keys(changed)), subject, gate)
	}
	var gx v1host.Exchange
	s.zeroAround(t, label+"/gate-get", func() {
		gx = vcSend(t, s, label+"/gate-get", func(step string) v1host.Exchange {
			return s.call(step, reviewer, "bead.get", map[string]any{"id": map[string]any{"id": gate}}, s.project())
		})
	})
	v1host.RequireOK(t, gx)
	var got beadGetResult
	decodeResult(t, gx, &got)
	b := got.Bead
	if b.ID != gate || b.Type != edition2.V1ReviewType || b.Status != gateattest.StatusPending || b.Project != vcProject || b.Fields["title"] != vcGateTitle(subject) {
		t.Fatalf("%s: public gate id match %t type %q status %q project %q title %v", label, b.ID == gate, b.Type, b.Status, b.Project, b.Fields["title"])
	}
	// The review_gate edge as stored: the subject's public image (a zero
	// write) holds exactly one link, review_gate to the generated gate,
	// read back from the store, not echoed from the create's response.
	var sx v1host.Exchange
	s.zeroAround(t, label+"/subject-get", func() {
		sx = vcSend(t, s, label+"/subject-get", func(step string) v1host.Exchange {
			return s.call(step, reviewer, "bead.get", map[string]any{"id": map[string]any{"id": subject}}, s.project())
		})
	})
	v1host.RequireOK(t, sx)
	var image struct {
		Bead map[string]any `json:"bead"`
	}
	decodeResult(t, sx, &image)
	fields, _ := image.Bead["fields"].(map[string]any)
	links, _ := image.Bead["links"].([]any)
	if image.Bead["id"] != subject || image.Bead["type"] != edition2.V1ReleaseType || image.Bead["status"] != "staged" ||
		fields[edition2.V1WorkloadField] != digest || len(links) != 1 {
		t.Fatalf("%s: public subject id match %t type %v status %v digest match %t with %d links, want one review_gate link", label,
			image.Bead["id"] == subject, image.Bead["type"], image.Bead["status"], fields[edition2.V1WorkloadField] == digest, len(links))
	}
	link, _ := links[0].(map[string]any)
	to, _ := link["to"].(map[string]any)
	if link["kind"] != edition2.V1ReviewRelation || to["id"] != gate {
		t.Fatalf("%s: the stored subject link is %v, want %s to %s", label, link, edition2.V1ReviewRelation, gate)
	}
	rel := vcReleased{Subject: subject, Gate: gate, Revision: commit.Revision, Digest: digest, Key: key, X: x, GateX: gx}
	s.c.Note("attest-release", rel)
	s.c.Note("attest-release-subject-readback", map[string]any{"step": label + "/subject-get", "source": "public bead.get (zero write)", "subject": subject, "links": links})
	return rel
}

// vcSealed is the labelled readback of gate's sealed gatestate.Instance
// through the checkpoint plane (gatestate.InstanceKey, LoadCheckpoint on the
// harness's raw store, gatestate.DecodeInstance), recorded as a note. It
// requires the immutable instance at generation 1, a payload that names no
// presence, ceremony or consumption member, and the subject index of the
// instance's subject (gatestate.SubjectKey) at generation 1 with exactly one
// binding: the instance's action to this gate at its epoch. Check the sealed
// values with vcRequireSealed.
func vcSealed(t *testing.T, s session, label, gate string) gatestate.Instance {
	t.Helper()
	key, err := gatestate.InstanceKey(v1host.NodeRef(gate))
	if err != nil {
		t.Fatalf("%s: instance key: %v", label, err)
	}
	cp := vcLoadCheckpoint(t, s, label, key)
	if cp.Generation != 1 {
		t.Fatalf("%s: sealed instance of gate %s at generation %d, want 1 (written once, at creation)", label, gate, cp.Generation)
	}
	instance, err := gatestate.DecodeInstance(cp.Payload)
	if err != nil {
		t.Fatalf("%s: decode the sealed instance: %v", label, err)
	}
	if instance.Gate.ID != gate || !instance.Gate.Branch.IsZero() || !instance.Subject.Branch.IsZero() {
		t.Fatalf("%s: the instance at %s seals gate %s", label, key, instance.Gate.ID)
	}
	for _, word := range []string{"ceremon", "presence", "consum"} {
		if bytes.Contains(bytes.ToLower(cp.Payload), []byte(word)) {
			t.Fatalf("%s: the sealed instance payload names %q", label, word)
		}
	}
	subjectKey, err := gatestate.SubjectKey(v1host.NodeRef(instance.Subject.ID))
	if err != nil {
		t.Fatalf("%s: subject key: %v", label, err)
	}
	scp := vcLoadCheckpoint(t, s, label, subjectKey)
	index, err := gatestate.DecodeSubjectIndex(scp.Payload)
	if err != nil {
		t.Fatalf("%s: decode the subject index (generation %d): %v", label, scp.Generation, err)
	}
	binding, ok := index.Binding(instance.Action)
	if scp.Generation != 1 || index.Subject.ID != instance.Subject.ID || len(index.Bindings) != 1 || !ok ||
		binding.Gate.ID != gate || binding.Epoch != instance.Epoch {
		t.Fatalf("%s: subject index %+v at generation %d, want one %s binding to gate %s at epoch %d", label, index, scp.Generation,
			instance.Action, gate, instance.Epoch)
	}
	s.c.Note("attest-sealed-readback", map[string]any{"step": label, "source": v1host.SourceReadback, "key": key,
		"generation": cp.Generation, "payloadSHA256": vcSHA256(cp.Payload), "instance": instance,
		"subjectKey": subjectKey, "subjectGeneration": scp.Generation, "subjectIndex": index})
	return instance
}

// vcRequireSealed requires the sealed instance of rel's generated gate: the
// gate and subject of rel; action deploy; policy vcDeployReviewPolicy at
// vcDeployReviewDigest, which is also the installed layer's deploy_review
// digest; epoch vcSealedEpoch; created by rel's commit; the workload input
// artifact_digest of rel; the workload commitment recomputed from the sealed
// members (pipeline.SealedWorkloadCommitment); exactly one creator duty,
// guarded_subject_author by the authenticated author with no sponsor; and the
// sealed statement classes (vcStatementClasses).
func vcRequireSealed(t *testing.T, fx *vcFullHost, label string, sealed gatestate.Instance, rel vcReleased) {
	t.Helper()
	author := fx.Host.Principal(vcRoleAuthor)
	var p []string
	if sealed.Gate.ID != rel.Gate || sealed.Subject.ID != rel.Subject {
		p = append(p, fmt.Sprintf("gate %s and subject %s, want %s and %s", sealed.Gate.ID, sealed.Subject.ID, rel.Gate, rel.Subject))
	}
	if sealed.Action != edition2.V1DeployAction || sealed.Policy != vcDeployReviewPolicy || sealed.PolicyDigest != vcDeployReviewDigest || sealed.Epoch != vcSealedEpoch {
		p = append(p, fmt.Sprintf("action %q policy %q digest %s epoch %d", sealed.Action, sealed.Policy, sealed.PolicyDigest, sealed.Epoch))
	}
	if app := fx.App(); app == nil {
		p = append(p, "no full host is bound")
	} else if policy, ok := app.Layer().Layer.Policy(vcDeployReviewPolicy); !ok || policy.Digest != sealed.PolicyDigest {
		p = append(p, "the installed layer's deploy_review digest is not the sealed one")
	}
	if !vcRevisionIs(sealed.CreationRevision, rel.Revision) {
		p = append(p, fmt.Sprintf("created at %s, the release committed at %d", sealed.CreationRevision, rel.Revision))
	}
	if !jsonEqual(t, sealed.WorkloadInputs, map[string]any{edition2.V1WorkloadField: rel.Digest}) {
		p = append(p, fmt.Sprintf("workload inputs %v", sealed.WorkloadInputs))
	}
	if commitment, err := pipeline.SealedWorkloadCommitment(sealed); err != nil || commitment != sealed.WorkloadCommitment {
		p = append(p, fmt.Sprintf("workload commitment %s does not recompute (%v)", sealed.WorkloadCommitment, err))
	}
	duty := gatestate.Duty{Name: gateattest.DutySubjectAuthor, Actor: model.PrincipalRef{Kind: author.Kind, ID: author.ID}}
	if len(sealed.Duties) != 1 || !jsonEqual(t, sealed.Duties[0], duty) {
		p = append(p, fmt.Sprintf("duties %+v, want only %s by %s:%s without a sponsor", sealed.Duties, duty.Name, author.Kind, author.ID))
	}
	if !slices.Equal(sealed.StatementClasses, vcStatementClasses()) {
		p = append(p, fmt.Sprintf("statement classes %+v", sealed.StatementClasses))
	}
	if len(p) != 0 {
		t.Fatalf("%s: sealed gate of release %s: %s", label, rel.Subject, strings.Join(p, "; "))
	}
}

// ---------------------------------------------------------------------------
// gate.attest requests

// vcAttestParams is the params of one gate.attest request as the method
// expects them (gateattest.ParseRequest and the catalog schema): the gate as
// the branch-zero ID ref {"id": gate}, the epoch as a JSON integer, the
// statement, and evidence only when given. It never holds humanPresence or
// _meta, so it is exactly what a step-up binds as operation.params and what
// the request hash digests.
func vcAttestParams(gate string, epoch uint64, statement string, evidence ...gateattest.Evidence) map[string]any {
	params := map[string]any{"ref": map[string]any{"id": gate}, "epoch": epoch, "statement": statement}
	if len(evidence) != 0 {
		params["evidence"] = evidence
	}
	return params
}

// vcWithPresence returns a copy of params carrying the humanPresence carrier
// {mode: verified_operation, challengeId} of one confirmed step-up.
func vcWithPresence(params map[string]any, challengeID string) map[string]any {
	out := maps.Clone(params)
	out["humanPresence"] = map[string]any{"mode": gateattest.PresenceModeVerifiedOperation, "challengeId": challengeID}
	return out
}

// vcAttestKey is the idempotency key of the gate.attest call labelled label:
// the key s.keyed(label) and vcWrite use (v1host.Key of "<cell>/<label>", 64
// hex digits, valid for the dispatcher, the writer and the presence
// binding). A replay, and the step-up that binds the call, use this same key.
func vcAttestKey(s session, label string) string { return s.keyed(label).IdempotencyKey }

// vcAttestTarget is the typed view of gate.attest params the helpers check
// results against.
type vcAttestTarget struct {
	Ref struct {
		ID string `json:"id"`
	} `json:"ref"`
	Epoch         uint64          `json:"epoch"`
	Statement     string          `json:"statement"`
	HumanPresence json.RawMessage `json:"humanPresence"`
}

// carriesPresence reports whether the params carry a humanPresence carrier.
func (a vcAttestTarget) carriesPresence() bool {
	return len(a.HumanPresence) != 0 && string(a.HumanPresence) != "null"
}

// vcAttestOf reads the gate, epoch, statement and carrier of params.
func vcAttestOf(t *testing.T, params map[string]any) vcAttestTarget {
	t.Helper()
	raw, err := json.Marshal(params)
	if err != nil {
		t.Fatalf("encode gate.attest params: %v", err)
	}
	var target vcAttestTarget
	if err := json.Unmarshal(raw, &target); err != nil || target.Ref.ID == "" || target.Epoch == 0 || target.Statement == "" {
		t.Fatalf("gate.attest params do not name a gate, an epoch and a statement (%v)", err)
	}
	return target
}

// vcActorKey is the counted actor key of p under self collapse
// (gateattest.ActorKey: "kind:id", for example "user:user:v1-reviewer").
func vcActorKey(t testing.TB, p model.PrincipalRef) string {
	t.Helper()
	key, ok := gateattest.ActorKey(p)
	if !ok {
		t.Fatalf("principal %s:%s has no actor key", p.Kind, p.ID)
	}
	return key
}

// vcRevisionIs reports whether the revision r is n.
func vcRevisionIs(r model.Revision, n uint64) bool {
	got, err := r.Uint64()
	return err == nil && got == n
}

// vcAttestCall sends one gate.attest as cred with _meta {project,
// idempotencyKey: key} (no return or dryRun member), retrying a transient
// unavailability under the same key (the host client's classified resend, which requires each transient
// attempt to be a zero write), and decodes a successful result strictly
// (gateattest.DecodeResult: gate, epoch, revision, status, the caller's
// observation {statement, key, leaves, presence, submittedAt} and, when the
// call settled the epoch, the decision). A refusal returns the zero result
// with the exchange. It checks no digest: the caller holds the digests
// around it (vcAttestWrite for an admitted write, vcAttestRefused or
// s.zeroAround with vcRefused for a refusal, s.resend with
// v1host.RequireReplay for a byte-exact replay).
func vcAttestCall(t *testing.T, s session, label string, cred *v1host.Credential, params map[string]any, key string) (gateattest.AttestResult, v1host.Exchange) {
	t.Helper()
	meta := v1host.Meta{Project: s.h.Project(), IdempotencyKey: key}
	x := vcSend(t, s, label, func(step string) v1host.Exchange {
		return s.call(step, cred, gateattest.Method, params, meta)
	})
	if x.HTTPStatus != http.StatusOK || x.Error != nil || len(x.Result) == 0 {
		return gateattest.AttestResult{}, x
	}
	result, err := gateattest.DecodeResult(x.Result)
	if err != nil {
		t.Fatalf("%s: gate.attest result (seq %d): %v", label, x.Seq, err)
	}
	return result, x
}

// vcAttestWrite sends one admitted gate.attest (vcAttestCall) as cred between
// two digests and requires its exact write and result:
//
//   - a pending observation (terminal false) is a receipt-only no-op commit
//     (vcRequireReceiptOnly) answered with status pending, no decision and
//     the unchanged head as its revision;
//   - a settling one (terminal true) is one changeset at head+1 with one
//     receipt and no new live record (WriteDelta{Head: 1, Receipts: 1}: the
//     gate node's status patch with its bead.updated event, and the decision,
//     tally and observation in the checkpoint plane), answered with accepted
//     and authorize_release on success or declined and reject_release on
//     failure, the decision's key, and the new head as both revisions.
//
// Either way the result names the requested gate, epoch and statement, the
// caller's observation key (gateattest.ObservationKey of the caller's actor
// key) and whether a presence proof was consumed (the params carry
// humanPresence). A replayed answer fails: replay with s.resend and
// v1host.RequireReplay.
func vcAttestWrite(t *testing.T, s session, label string, cred *v1host.Credential, params map[string]any, key string, terminal bool) (gateattest.AttestResult, v1host.Exchange) {
	t.Helper()
	target := vcAttestOf(t, params)
	gate := v1host.NodeRef(target.Ref.ID)
	observationKey, err := gateattest.ObservationKey(gate, target.Epoch, vcActorKey(t, cred.Principal), target.Statement)
	if err != nil {
		t.Fatalf("%s: observation key: %v", label, err)
	}
	decisionKey, err := gateattest.DecisionKey(gate, target.Epoch)
	if err != nil {
		t.Fatalf("%s: decision key: %v", label, err)
	}
	before := s.digest(t, label, "before")
	r, x := vcAttestCall(t, s, label, cred, params, key)
	v1host.RequireOK(t, x)
	after := s.digest(t, label, "after")
	if x.Replayed {
		t.Fatalf("%s: gate.attest answered with a replay, want a fresh write", label)
	}
	var p []string
	if terminal {
		v1host.RequireWrite(t, label, before, after, v1host.WriteDelta{Head: 1, Receipts: 1})
		d := r.Decision
		accepted := d != nil && d.Outcome == gateattest.OutcomeSuccess && d.Action == gateattest.ActionAuthorizeRelease && r.Status == gateattest.StatusAccepted
		declined := d != nil && d.Outcome == gateattest.OutcomeFailure && d.Action == gateattest.ActionRejectRelease && r.Status == gateattest.StatusDeclined
		switch {
		case d == nil:
			p = append(p, fmt.Sprintf("status %s without a decision", r.Status))
		case !accepted && !declined:
			p = append(p, fmt.Sprintf("decision %s by %s with gate status %s", d.Outcome, d.Action, r.Status))
		case d.Key != decisionKey || !vcRevisionIs(d.Revision, after.Head):
			p = append(p, fmt.Sprintf("decision key match %t at revision %s, head %d", d.Key == decisionKey, d.Revision, after.Head))
		}
	} else {
		vcRequireReceiptOnly(t, label, before, after)
		if r.Decision != nil || r.Status != gateattest.StatusPending {
			p = append(p, fmt.Sprintf("status %s with a decision %t, want a pending observation", r.Status, r.Decision != nil))
		}
	}
	if !vcRevisionIs(r.Revision, after.Head) {
		p = append(p, fmt.Sprintf("result revision %s, store head %d", r.Revision, after.Head))
	}
	if r.Gate.ID != gate.ID || r.Epoch != target.Epoch || r.Observation.Statement != target.Statement {
		p = append(p, fmt.Sprintf("result names gate %s epoch %d statement %s", r.Gate.ID, r.Epoch, r.Observation.Statement))
	}
	if r.Observation.Key != observationKey || r.Observation.Presence != target.carriesPresence() {
		p = append(p, fmt.Sprintf("observation key match %t, presence %t with a carrier %t", r.Observation.Key == observationKey,
			r.Observation.Presence, target.carriesPresence()))
	}
	s.c.Note("attest-write", map[string]any{"step": label, "role": cred.Role, "statement": target.Statement, "terminal": terminal,
		"status": r.Status, "revision": r.Revision, "observation": r.Observation, "decision": r.Decision,
		"requestSHA256": vcSHA256(x.Request), "responseSHA256": vcSHA256(x.Response)})
	if len(p) != 0 {
		t.Fatalf("%s: gate.attest %s as %s: %s", label, target.Statement, cred.Role, strings.Join(p, "; "))
	}
	return r, x
}

// vcAttestRefused sends one gate.attest (vcAttestCall) as cred between two
// digests and requires the typed refusal (vcRefused) and a zero write: no
// receipt, no checkpoint, head unchanged (on PostgreSQL only the volatile
// lock rows may change).
func vcAttestRefused(t *testing.T, s session, label string, cred *v1host.Credential, params map[string]any, key string, status int, code, reason, class string) v1host.Exchange {
	t.Helper()
	var x v1host.Exchange
	s.zeroAround(t, label, func() {
		_, x = vcAttestCall(t, s, label, cred, params, key)
		vcRefused(t, s, label, x, status, code, reason, class)
	})
	return x
}

// ---------------------------------------------------------------------------
// The human presence proof of one gate.attest request

// vcGateBinding is the gate context a step-up binds: the gate ID (bound as
// the branch-zero ref {"id": ID}), the epoch, the statement, the sealed
// policy digest and the sealed workload commitment.
type vcGateBinding struct {
	ID             string `json:"id"`
	Epoch          uint64 `json:"epoch"`
	Statement      string `json:"statement"`
	PolicyDigest   string `json:"policyDigest"`
	WorkloadDigest string `json:"workloadDigest"`
}

// vcBinding is everything one auth.stepUp.begin binds: the protected
// operation (the method, the params without humanPresence and _meta, and the
// idempotency key), an optional scope, and the gate context (left out with
// OmitGate). vcBindingFor builds the exact binding gate.attest will want for
// one request. A refusal cell edits the copy it gets (another Gate.ID,
// Gate.Epoch, Gate.Statement, Params, Key, a Scope, or OmitGate) and runs the
// same vcStepUp code path; the mismatch then surfaces only when gate.attest
// consumes the proof.
type vcBinding struct {
	Method   string         `json:"method"`
	Params   map[string]any `json:"params"`
	Key      string         `json:"idempotencyKey"`
	Scope    string         `json:"scope,omitempty"`
	Gate     vcGateBinding  `json:"gate"`
	OmitGate bool           `json:"omitGate,omitempty"`
}

// vcCloneParams deep-copies params through JSON, keeping every number's
// spelling (json.Number), so an edited copy never aliases the original.
func vcCloneParams(t *testing.T, params map[string]any) map[string]any {
	t.Helper()
	raw, err := json.Marshal(params)
	if err != nil {
		t.Fatalf("encode params: %v", err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var out map[string]any
	if err := dec.Decode(&out); err != nil || out == nil {
		t.Fatalf("copy params: %v", err)
	}
	return out
}

// vcBindingFor is the exact presence binding gate.attest wants for the
// request (params, key) on the gate sealed as sealed: what the writer builds
// as its presence request. That is method gate.attest, params without
// humanPresence and _meta (a deep copy), the call's idempotency key, and the
// gate context of the request's gate, epoch and statement with the sealed
// policy digest and workload commitment. params must name sealed's gate.
func vcBindingFor(t *testing.T, sealed gatestate.Instance, params map[string]any, key string) vcBinding {
	t.Helper()
	target := vcAttestOf(t, params)
	if target.Ref.ID != sealed.Gate.ID {
		t.Fatalf("the gate.attest params name gate %s, the sealed instance gate %s", target.Ref.ID, sealed.Gate.ID)
	}
	bound := vcCloneParams(t, params)
	delete(bound, "humanPresence")
	delete(bound, "_meta")
	return vcBinding{Method: gateattest.Method, Params: bound, Key: key, Gate: vcGateBinding{
		ID: target.Ref.ID, Epoch: target.Epoch, Statement: target.Statement,
		PolicyDigest: sealed.PolicyDigest, WorkloadDigest: sealed.WorkloadCommitment,
	}}
}

// vcBeginParams is the auth.stepUp.begin params of b: {operation: {method,
// params, idempotencyKey}, scope (only when set), gate: {ref: {id}, epoch,
// statement, policyDigest, workloadDigest} (unless OmitGate)}.
func vcBeginParams(b vcBinding) map[string]any {
	params := map[string]any{"operation": map[string]any{"method": b.Method, "params": b.Params, "idempotencyKey": b.Key}}
	if b.Scope != "" {
		params["scope"] = b.Scope
	}
	if !b.OmitGate {
		params["gate"] = map[string]any{"ref": map[string]any{"id": b.Gate.ID}, "epoch": b.Gate.Epoch, "statement": b.Gate.Statement,
			"policyDigest": b.Gate.PolicyDigest, "workloadDigest": b.Gate.WorkloadDigest}
	}
	return params
}

// vcRequestDigests recomputes, independently of the presence package, the
// request digests a step-up binds: the lowercase hex SHA-256 of the RFC 8785
// canonical JSON of the params without humanPresence and _meta, and of the
// expect member (JSON null when absent).
func vcRequestDigests(t testing.TB, params map[string]any) (paramsDigest, expectDigest string) {
	t.Helper()
	members := map[string]any{}
	for name, value := range params {
		if name != "humanPresence" && name != "_meta" {
			members[name] = value
		}
	}
	expect, ok := params["expect"]
	if !ok {
		expect = nil
	}
	digest := func(v any) string {
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatalf("encode for the request digest: %v", err)
		}
		canonical, err := jcs.Transform(raw)
		if err != nil {
			t.Fatalf("canonicalize for the request digest: %v", err)
		}
		sum := sha256.Sum256(canonical)
		return hex.EncodeToString(sum[:])
	}
	return digest(members), digest(expect)
}

// vcHex64 reports 64 lowercase hex digits.
func vcHex64(s string) bool {
	if len(s) != 64 || strings.ToLower(s) != s {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

// vcSameGate reports whether a bound gate context is exactly b's: absent when
// b omits it, otherwise the branch-zero gate ref, epoch, statement and both
// digests.
func vcSameGate(g *presence.GateBinding, b vcBinding) bool {
	if b.OmitGate {
		return g == nil
	}
	return g != nil && g.Ref.IsID() && g.Ref.ID == b.Gate.ID && g.Ref.Branch.IsZero() && g.Epoch == b.Gate.Epoch &&
		g.Statement == b.Gate.Statement && g.PolicyDigest == b.Gate.PolicyDigest && g.WorkloadDigest == b.Gate.WorkloadDigest
}

// vcDecodeStrict decodes the result of x into v with closed objects: an
// unknown member or trailing data fails t, so a helper notices a changed wire
// shape.
func vcDecodeStrict(t *testing.T, x v1host.Exchange, v any) {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(x.Result))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil || dec.More() {
		t.Fatalf("%s %s (seq %d): strict decode of the result: %v", x.Method, x.Step, x.Seq, err)
	}
}

// vcCredentialOf returns role's issued credential record when cred carries
// the fixture's current bearer for role. A cell that reissued the role's
// credential (fx.Reissue) but sends the host's earlier one gets false.
func (fx *vcFullHost) vcCredentialOf(role string, cred *v1host.Credential) (principal.Credential, bool) {
	fx.mu.Lock()
	defer fx.mu.Unlock()
	id := fx.ids[role]
	if id == nil || cred == nil || id.token == "" || vcSHA256([]byte(id.token)) != cred.SHA256 {
		return principal.Credential{}, false
	}
	return id.credential, true
}

// vcBindingIdentity lists how a challenge binding differs from the host-bound
// actor of role's credential cred: the actor and person, the installation, no
// session, positive generations and, when cred is the fixture's current
// credential of role (vcCredentialOf), its issuer, subject, credential ID and
// credential generation (otherwise only the people_idp issuer).
func (fx *vcFullHost) vcBindingIdentity(role string, cred *v1host.Credential, b presence.Binding) []string {
	var p []string
	if !samePrincipal(b.Actor, cred.Principal) {
		p = append(p, fmt.Sprintf("binding actor %s:%s, want %s:%s", b.Actor.Kind, b.Actor.ID, cred.Principal.Kind, cred.Principal.ID))
	}
	if node := fx.Node(role); !b.Person.IsID() || b.Person.ID != node.ID || !b.Person.Branch.IsZero() {
		p = append(p, fmt.Sprintf("binding person %s, want %s", b.Person.ID, node.ID))
	}
	if b.Installation != vcInstallation || b.Session != "" || b.SessionGeneration != 0 {
		p = append(p, fmt.Sprintf("binding installation %q with a session %t", b.Installation, b.Session != "" || b.SessionGeneration != 0))
	}
	if b.CredentialGeneration == 0 || b.BindingGeneration == 0 || b.IssuerGeneration == 0 {
		p = append(p, "a binding generation is zero")
	}
	if record, ok := fx.vcCredentialOf(role, cred); ok {
		if b.Issuer != record.Issuer || b.Subject != record.Subject || b.CredentialID != record.ID || b.CredentialGeneration != record.Generation {
			p = append(p, fmt.Sprintf("binding credential %s/%s generation %d, want %s/%s generation %d", b.Issuer, b.CredentialID,
				b.CredentialGeneration, record.Issuer, record.ID, record.Generation))
		}
	} else if b.Issuer != gateattest.IssuerPeople {
		p = append(p, fmt.Sprintf("binding issuer %q, want %s", b.Issuer, gateattest.IssuerPeople))
	}
	return p
}

// vcBoundRequest is the binding auth.stepUp.begin echoes: the method, the
// params and expect digests, the idempotency key, the scope and the gate
// context.
type vcBoundRequest struct {
	Method         string                `json:"method"`
	ParamsDigest   string                `json:"paramsDigest"`
	ExpectDigest   string                `json:"expectDigest"`
	IdempotencyKey string                `json:"idempotencyKey"`
	Scope          string                `json:"scope,omitempty"`
	Gate           *presence.GateBinding `json:"gate,omitempty"`
}

// vcBegun is the decoded auth.stepUp.begin result.
type vcBegun struct {
	ChallengeID   string                  `json:"challengeId"`
	IssuedAt      time.Time               `json:"issuedAt"`
	ExpiresAt     time.Time               `json:"expiresAt"`
	PublicKey     presence.RequestOptions `json:"publicKey"`
	Binding       vcBoundRequest          `json:"binding"`
	BindingDigest string                  `json:"bindingDigest"`
}

// vcConfirmed is the decoded auth.stepUp.complete result.
type vcConfirmed struct {
	ChallengeID string    `json:"challengeId"`
	State       string    `json:"state"`
	ConfirmedAt time.Time `json:"confirmedAt"`
	Assurance   struct {
		Verifier     string `json:"verifier"`
		CredentialID string `json:"credentialId"`
		SignCount    uint32 `json:"signCount"`
		UserPresent  bool   `json:"userPresent"`
		UserVerified bool   `json:"userVerified"`
		RPID         string `json:"rpId"`
		Origin       string `json:"origin"`
	} `json:"assurance"`
}

// vcProof is one confirmed human presence proof: the challenge ID, the role
// that proved it, the binding it was begun with, the decoded begin and
// complete results, and their exchanges.
type vcProof struct {
	ChallengeID string          `json:"challengeId"`
	Role        string          `json:"role"`
	Binding     vcBinding       `json:"binding"`
	Begun       vcBegun         `json:"begun"`
	Confirmed   vcConfirmed     `json:"confirmed"`
	BeginX      v1host.Exchange `json:"-"`
	CompleteX   v1host.Exchange `json:"-"`
}

// vcStepUp is the human presence proof of one exact gate.attest request:
// vcStepUpBegin with b as role's host credential, then vcStepUpComplete with
// role's enrolled virtual authenticator (steps label/begin and
// label/complete), each a checkpoint-only write it checks itself. b is
// vcBindingFor of the request for an admissible proof; a refusal cell passes
// an edited copy through this same code path.
func vcStepUp(t *testing.T, s session, fx *vcFullHost, label, role string, b vcBinding) vcProof {
	t.Helper()
	begun, bx := vcStepUpBegin(t, s, fx, label+"/begin", role, b)
	done, cx := vcStepUpComplete(t, s, fx, label+"/complete", role, begun)
	return vcProof{ChallengeID: begun.ChallengeID, Role: role, Binding: b, Begun: begun, Confirmed: done, BeginX: bx, CompleteX: cx}
}

// vcStepUpBegin runs auth.stepUp.begin as role's host credential with
// vcBeginParams(b) and no _meta, between two digests (a transient
// unavailability is resent by the host client under the v1host rules). It requires:
//
//   - a checkpoint-only write that adds exactly the pending challenge row
//     (vcRequireCheckpointOnly);
//   - a result echoing exactly b: the method, the idempotency key, the scope,
//     the params and expect digests (vcRequestDigests), the gate context, a
//     64-hex binding digest, WebAuthn request options of this relying party
//     offering role's enrolled credential with user verification required,
//     and a lifetime of at most presence.MaxLifetime;
//   - the challenge readback (vcChallenge): pending at generation 1 with no
//     assurance and nothing consumed, bound to the same request, this store
//     and incarnation and role's host-bound actor (vcBindingIdentity), its
//     stored binding digesting to the echoed binding digest.
func vcStepUpBegin(t *testing.T, s session, fx *vcFullHost, label, role string, b vcBinding) (vcBegun, v1host.Exchange) {
	t.Helper()
	cred, auth := fx.Host.Credential(role), fx.Authenticator(role)
	if auth == nil {
		t.Fatalf("%s: role %s has no enrolled virtual authenticator", label, role)
	}
	before := s.digest(t, label, "before")
	x := vcSend(t, s, label, func(step string) v1host.Exchange {
		return s.call(step, cred, vcMethodStepUpBegin, vcBeginParams(b), v1host.Meta{})
	})
	v1host.RequireOK(t, x)
	after := s.digest(t, label, "after")
	if added := vcRequireCheckpointOnly(t, label, before, after); added != 1 {
		t.Fatalf("%s: %s added %d checkpoint rows, want 1 (the pending challenge)", label, vcMethodStepUpBegin, added)
	}
	var begun vcBegun
	vcDecodeStrict(t, x, &begun)
	paramsDigest, expectDigest := vcRequestDigests(t, b.Params)
	bound := begun.Binding
	var p []string
	if !presence.ValidChallengeID(begun.ChallengeID) {
		p = append(p, "the challenge ID is not a valid handle")
	}
	if bound.Method != b.Method || bound.IdempotencyKey != b.Key || bound.Scope != b.Scope {
		p = append(p, fmt.Sprintf("bound method %q, key match %t, scope %q", bound.Method, bound.IdempotencyKey == b.Key, bound.Scope))
	}
	if bound.ParamsDigest != paramsDigest || bound.ExpectDigest != expectDigest {
		p = append(p, "the bound params or expect digest is not the digest of the requested params")
	}
	if !vcSameGate(bound.Gate, b) {
		p = append(p, fmt.Sprintf("bound gate %+v, want %+v (left out %t)", bound.Gate, b.Gate, b.OmitGate))
	}
	if !vcHex64(begun.BindingDigest) {
		p = append(p, "the binding digest is not 64 lowercase hex digits")
	}
	options := begun.PublicKey
	offered := slices.ContainsFunc(options.AllowCredentials, func(c presence.AllowedCredential) bool {
		return c.Type == "public-key" && c.ID == auth.CredentialID()
	})
	if options.RPID != vcRPID || options.UserVerification != "required" || options.Challenge == "" || options.Timeout <= 0 || !offered {
		p = append(p, fmt.Sprintf("request options rpId %q, userVerification %q, timeout %d, offering %s's credential %t",
			options.RPID, options.UserVerification, options.Timeout, role, offered))
	}
	if !begun.ExpiresAt.After(begun.IssuedAt) || begun.ExpiresAt.Sub(begun.IssuedAt) > presence.MaxLifetime {
		p = append(p, fmt.Sprintf("lifetime %s, want positive and at most %s", begun.ExpiresAt.Sub(begun.IssuedAt), presence.MaxLifetime))
	}
	read := vcChallenge(t, s, label+"/readback", begun.ChallengeID)
	c := read.Challenge
	digest, err := c.Binding.Digest()
	switch {
	case read.Generation != 1 || c.State != presence.StatePending || c.Assurance != nil || c.Consumption != nil:
		p = append(p, fmt.Sprintf("challenge at generation %d in state %s, want pending at generation 1", read.Generation, c.State))
	case err != nil || digest != begun.BindingDigest || c.BindingDigest != begun.BindingDigest:
		p = append(p, "the stored binding does not digest to the echoed binding digest")
	}
	if c.Binding.Method != bound.Method || c.Binding.ParamsDigest != bound.ParamsDigest || c.Binding.ExpectDigest != bound.ExpectDigest ||
		c.Binding.IdempotencyKey != bound.IdempotencyKey || c.Binding.Scope != bound.Scope || !vcSameGate(c.Binding.Gate, b) {
		p = append(p, "the stored binding differs from the echoed binding")
	}
	if c.Binding.Store != after.StoreID || c.Binding.Incarnation != after.Incarnation {
		p = append(p, "the challenge binds another store or incarnation")
	}
	if !c.IssuedAt.Equal(begun.IssuedAt) || !c.ExpiresAt.Equal(begun.ExpiresAt) || !slices.Contains(c.AllowCredentials, auth.CredentialID()) {
		p = append(p, "the stored issue window or allowed credentials differ from the result")
	}
	p = append(p, fx.vcBindingIdentity(role, cred, c.Binding)...)
	s.c.Note("presence-stepup-begin", map[string]any{"step": label, "role": role, "binding": b, "begun": begun})
	if len(p) != 0 {
		t.Fatalf("%s: %s as %s: %s", label, vcMethodStepUpBegin, role, strings.Join(p, "; "))
	}
	return begun, x
}

// vcStepUpComplete answers begun's WebAuthn request options with role's
// enrolled virtual authenticator (the ordinary assertion ceremony) and runs
// auth.stepUp.complete {challengeId, credential} as role's host credential
// with no _meta, between two digests (a transient unavailability is retried
// with the same assertion). It requires a checkpoint-only write that adds no
// row (the challenge and the authenticator's signature counter are updated in
// place); the confirmed result for this challenge inside its issue window,
// with a webauthn assurance of role's enrolled credential at the
// authenticator's counter, user presence and verification, this relying
// party and origin; and the challenge readback confirmed at generation 2,
// with that assurance sealed, the binding digest unchanged and nothing
// consumed.
func vcStepUpComplete(t *testing.T, s session, fx *vcFullHost, label, role string, begun vcBegun) (vcConfirmed, v1host.Exchange) {
	t.Helper()
	cred, auth := fx.Host.Credential(role), fx.Authenticator(role)
	if auth == nil {
		t.Fatalf("%s: role %s has no enrolled virtual authenticator", label, role)
	}
	assertion, err := auth.Assert(begun.PublicKey)
	if err != nil {
		t.Fatalf("%s: the virtual authenticator of %s declined the ceremony: %v", label, role, err)
	}
	before := s.digest(t, label, "before")
	x := vcSend(t, s, label, func(step string) v1host.Exchange {
		return s.call(step, cred, vcMethodStepUpComplete, map[string]any{"challengeId": begun.ChallengeID, "credential": assertion}, v1host.Meta{})
	})
	v1host.RequireOK(t, x)
	after := s.digest(t, label, "after")
	if added := vcRequireCheckpointOnly(t, label, before, after); added != 0 {
		t.Fatalf("%s: %s added %d checkpoint rows, want 0 (updates in place)", label, vcMethodStepUpComplete, added)
	}
	var done vcConfirmed
	vcDecodeStrict(t, x, &done)
	a := done.Assurance
	var p []string
	if done.ChallengeID != begun.ChallengeID || done.State != string(presence.StateConfirmed) ||
		done.ConfirmedAt.Before(begun.IssuedAt) || !done.ConfirmedAt.Before(begun.ExpiresAt) {
		p = append(p, fmt.Sprintf("challenge match %t, state %q, confirmed inside the issue window %t", done.ChallengeID == begun.ChallengeID,
			done.State, !done.ConfirmedAt.Before(begun.IssuedAt) && done.ConfirmedAt.Before(begun.ExpiresAt)))
	}
	if a.Verifier != vcVerifierWebAuthn || a.CredentialID != auth.CredentialID() || a.SignCount != auth.Counter() ||
		!a.UserPresent || !a.UserVerified || a.RPID != vcRPID || a.Origin != vcOrigin {
		p = append(p, fmt.Sprintf("assurance %+v, want webauthn of %s's credential at counter %d with presence and verification on %s %s",
			a, role, auth.Counter(), vcRPID, vcOrigin))
	}
	read := vcChallenge(t, s, label+"/readback", begun.ChallengeID)
	c := read.Challenge
	switch {
	case read.Generation != 2 || c.State != presence.StateConfirmed || c.Consumption != nil || c.Assurance == nil:
		p = append(p, fmt.Sprintf("challenge at generation %d in state %s, want confirmed at generation 2", read.Generation, c.State))
	case !c.Assurance.ConfirmedAt.Equal(done.ConfirmedAt) || c.Assurance.Verifier != a.Verifier || c.Assurance.CredentialID != a.CredentialID ||
		c.Assurance.SignCount != a.SignCount || c.Assurance.UserPresent != a.UserPresent || c.Assurance.UserVerified != a.UserVerified ||
		c.Assurance.RPID != a.RPID || c.Assurance.Origin != a.Origin || c.Assurance.AssertionDigest == "" || c.Assurance.ClientDataDigest == "":
		p = append(p, "the sealed assurance differs from the confirmed result")
	case c.BindingDigest != begun.BindingDigest:
		p = append(p, "the confirmation changed the challenge's binding digest")
	}
	s.c.Note("presence-stepup-complete", map[string]any{"step": label, "role": role, "challengeKey": read.Key, "confirmed": done})
	if len(p) != 0 {
		t.Fatalf("%s: %s as %s: %s", label, vcMethodStepUpComplete, role, strings.Join(p, "; "))
	}
	return done, x
}

// vcChallengeRead is one labelled readback of a presence challenge record:
// its protected key, its checkpoint generation (1 pending, 2 confirmed, 3
// consumed) and the record (state, binding with the bound credential,
// assurance and consumption mark).
type vcChallengeRead struct {
	Key        string             `json:"key"`
	Generation uint64             `json:"generation"`
	Challenge  presence.Challenge `json:"challenge"`
}

// vcChallenge is the labelled readback of the presence challenge challengeID
// through the checkpoint plane: presence.ChallengeKey (a digest that never
// reveals the handle), LoadCheckpoint on the harness's raw store, and the
// presence record envelope decoded as presence.ChallengeRecordKind
// (principal.DecodeAs, as presence.Service.Challenge does). An absent record
// fails t. It records the readback as a note.
func vcChallenge(t *testing.T, s session, label, challengeID string) vcChallengeRead {
	t.Helper()
	if !presence.ValidChallengeID(challengeID) {
		t.Fatalf("%s: %q is not a challenge handle", label, challengeID)
	}
	key := presence.ChallengeKey(challengeID)
	cp := vcLoadCheckpoint(t, s, label, key)
	if cp.Generation == 0 {
		t.Fatalf("%s: no presence challenge record at %s", label, key)
	}
	var challenge presence.Challenge
	if err := principal.DecodeAs(cp.Payload, presence.ChallengeRecordKind, &challenge); err != nil {
		t.Fatalf("%s: decode the challenge record at generation %d: %v", label, cp.Generation, err)
	}
	if challenge.ID != challengeID {
		t.Fatalf("%s: the record at %s holds another challenge", label, key)
	}
	read := vcChallengeRead{Key: key, Generation: cp.Generation, Challenge: challenge}
	s.c.Note("presence-challenge-readback", map[string]any{"step": label, "source": v1host.SourceReadback, "key": key,
		"generation": cp.Generation, "state": challenge.State, "payloadSHA256": vcSHA256(cp.Payload), "challenge": challenge})
	return read
}

// ---------------------------------------------------------------------------
// The attestation records of one gate epoch

// vcStored is one decoded gate checkpoint of a labelled readback: its key,
// its generation (0: the key is absent) and its value.
type vcStored[T any] struct {
	Key        string `json:"key"`
	Generation uint64 `json:"generation"`
	Value      T      `json:"value"`
}

// Present reports whether the key holds a record.
func (r vcStored[T]) Present() bool { return r.Generation != 0 }

// MarshalJSON records an absent record as its key and generation zero only:
// the zero value of a record kind is not a valid record (its refs are
// empty), so it is never encoded into evidence.
func (r vcStored[T]) MarshalJSON() ([]byte, error) {
	if !r.Present() {
		return json.Marshal(struct {
			Key        string `json:"key"`
			Generation uint64 `json:"generation"`
			Present    bool   `json:"present"`
		}{Key: r.Key})
	}
	return json.Marshal(struct {
		Key        string `json:"key"`
		Generation uint64 `json:"generation"`
		Present    bool   `json:"present"`
		Value      T      `json:"value"`
	}{Key: r.Key, Generation: r.Generation, Present: true, Value: r.Value})
}

// vcGateRecord loads key and, when present, decodes it strictly with decode
// (the gateattest codecs refuse a payload that is not the canonical encoding
// of a valid record of their kind).
func vcGateRecord[T any](t *testing.T, s session, label, key string, decode func([]byte) (T, error)) vcStored[T] {
	t.Helper()
	cp := vcLoadCheckpoint(t, s, label, key)
	out := vcStored[T]{Key: key, Generation: cp.Generation}
	if cp.Generation == 0 {
		return out
	}
	value, err := decode(cp.Payload)
	if err != nil {
		t.Fatalf("%s: gate record %s at generation %d: %v", label, key, cp.Generation, err)
	}
	out.Value = value
	return out
}

// vcGateRecordSet is the labelled readback of one gate epoch's attestation
// records through the checkpoint plane: the tally (the epoch state, one
// generation per admitted observation), every observation the tally lists in
// submission order, the exclusive-group (ci_result) claims of the tally's
// actors, the sealed decision, and the decision's consumption by the
// subject's guarded action.
type vcGateRecordSet struct {
	Gate         string                             `json:"gate"`
	Subject      string                             `json:"subject"`
	Action       string                             `json:"action"`
	Epoch        uint64                             `json:"epoch"`
	Tally        vcStored[gateattest.Tally]         `json:"tally"`
	Observations []vcStored[gateattest.Observation] `json:"observations"`
	Groups       []vcStored[gateattest.Group]       `json:"groups"`
	Decision     vcStored[gateattest.Decision]      `json:"decision"`
	Consumption  vcStored[gateattest.Consumption]   `json:"consumption"`
}

// Observation returns the recorded observation of actorKey for statement.
func (r vcGateRecordSet) Observation(actorKey, statement string) (gateattest.Observation, bool) {
	for _, o := range r.Observations {
		if o.Present() && o.Value.ActorKey == actorKey && o.Value.Statement == statement {
			return o.Value, true
		}
	}
	return gateattest.Observation{}, false
}

// CountedKeys returns, sorted and distinct, the counted keys the recorded
// observations count toward leaf: the keys recorded at submission. The
// decision's leaf results (DecisionLeaf) count only live positive ones.
func (r vcGateRecordSet) CountedKeys(leaf string) []string {
	var keys []string
	for _, o := range r.Observations {
		for _, counted := range o.Value.Leaves {
			if counted.Leaf == leaf && !slices.Contains(keys, counted.CountKey) {
				keys = append(keys, counted.CountKey)
			}
		}
	}
	slices.Sort(keys)
	return keys
}

// DecisionLeaf returns the sealed decision's evaluated count of leaf.
func (r vcGateRecordSet) DecisionLeaf(leaf string) (gateattest.LeafResult, bool) {
	if !r.Decision.Present() {
		return gateattest.LeafResult{}, false
	}
	for _, result := range r.Decision.Value.Leaves {
		if result.ID == leaf {
			return result, true
		}
	}
	return gateattest.LeafResult{}, false
}

// vcGateRecords is the labelled readback of the attestation records of
// sealed's gate at epoch through the checkpoint plane, with the
// gateattest key functions (TallyKey, ObservationKey, GroupKey, DecisionKey,
// ConsumptionKey) and codecs (DecodeTally, DecodeObservation, DecodeGroup,
// DecodeDecision, DecodeConsumption). It records the set as a note and
// requires it to be consistent:
//
//   - the tally binds the sealed policy, digest and workload commitment, its
//     generation is its entry count, and each entry's key is the observation
//     key of its actor and statement;
//   - each listed observation is present at generation 1 (immutable) and
//     records its entry's actor, statement, leaves and adversity under the
//     sealed policy digest and workload commitment;
//   - each group claim names its actor's observation of the claimed
//     statement;
//   - a decision is present at generation 1 only with a settled tally that
//     names it, binds the sealed gate, subject, action, policy and workload,
//     and holds exactly the tally's entries in order; without a decision the
//     tally is unsettled;
//   - a consumption names the decision, the subject's action, the gate,
//     epoch and workload commitment.
//
// A cell asserts the counts, keys, outcome, consumed proof and consumption it
// expects on the returned set.
func vcGateRecords(t *testing.T, s session, label string, sealed gatestate.Instance, epoch uint64) vcGateRecordSet {
	t.Helper()
	gate, subject := v1host.NodeRef(sealed.Gate.ID), v1host.NodeRef(sealed.Subject.ID)
	key := func(k string, err error) string {
		t.Helper()
		if err != nil {
			t.Fatalf("%s: gate record key: %v", label, err)
		}
		return k
	}
	r := vcGateRecordSet{Gate: gate.ID, Subject: subject.ID, Action: sealed.Action, Epoch: epoch}
	r.Tally = vcGateRecord(t, s, label, key(gateattest.TallyKey(gate, epoch)), gateattest.DecodeTally)
	r.Decision = vcGateRecord(t, s, label, key(gateattest.DecisionKey(gate, epoch)), gateattest.DecodeDecision)
	r.Consumption = vcGateRecord(t, s, label, key(gateattest.ConsumptionKey(subject, sealed.Action, gate, epoch)), gateattest.DecodeConsumption)
	var p []string
	var entries []gateattest.TallyEntry
	if r.Tally.Present() {
		tally := r.Tally.Value
		entries = tally.Entries
		if tally.Gate.ID != gate.ID || tally.Epoch != epoch || tally.Policy != sealed.Policy || tally.PolicyDigest != sealed.PolicyDigest ||
			tally.WorkloadCommitment != sealed.WorkloadCommitment {
			p = append(p, "the tally binds another gate, epoch, policy or workload")
		}
		if r.Tally.Generation != uint64(len(entries)) {
			p = append(p, fmt.Sprintf("tally generation %d with %d entries", r.Tally.Generation, len(entries)))
		}
	}
	var actors []string
	for _, entry := range entries {
		if want := key(gateattest.ObservationKey(gate, epoch, entry.ActorKey, entry.Statement)); entry.Key != want {
			p = append(p, fmt.Sprintf("tally entry of %s %s has key %s, want %s", entry.ActorKey, entry.Statement, entry.Key, want))
		}
		o := vcGateRecord(t, s, label, entry.Key, gateattest.DecodeObservation)
		obs := o.Value
		switch {
		case o.Generation != 1:
			p = append(p, fmt.Sprintf("observation %s at generation %d, want 1", entry.Key, o.Generation))
		case obs.ActorKey != entry.ActorKey || obs.Statement != entry.Statement || obs.Adverse != entry.Adverse || !slices.Equal(obs.Leaves, entry.Leaves):
			p = append(p, fmt.Sprintf("observation %s differs from its tally entry", entry.Key))
		case obs.Gate.ID != gate.ID || obs.Epoch != epoch || obs.PolicyDigest != sealed.PolicyDigest || obs.WorkloadCommitment != sealed.WorkloadCommitment:
			p = append(p, fmt.Sprintf("observation %s binds another gate, epoch, policy or workload", entry.Key))
		}
		r.Observations = append(r.Observations, o)
		if !slices.Contains(actors, entry.ActorKey) {
			actors = append(actors, entry.ActorKey)
		}
	}
	for _, actor := range actors {
		g := vcGateRecord(t, s, label, key(gateattest.GroupKey(gate, epoch, actor, gateattest.GroupCIResult)), gateattest.DecodeGroup)
		if !g.Present() {
			continue
		}
		claim := g.Value
		claimed := ""
		for _, entry := range entries {
			if entry.ActorKey == actor && entry.Statement == claim.Statement {
				claimed = entry.Key
			}
		}
		if g.Generation != 1 || claim.ActorKey != actor || claim.Group != gateattest.GroupCIResult || claimed == "" || claim.ObservationKey != claimed {
			p = append(p, fmt.Sprintf("group claim of %s at generation %d does not name its observation of %s", actor, g.Generation, claim.Statement))
		}
		r.Groups = append(r.Groups, g)
	}
	switch {
	case r.Decision.Present():
		d := r.Decision.Value
		if r.Decision.Generation != 1 || !r.Tally.Present() || !r.Tally.Value.Settled || r.Tally.Value.DecisionKey != r.Decision.Key {
			p = append(p, fmt.Sprintf("decision at generation %d without a settled tally naming it", r.Decision.Generation))
		}
		if d.Gate.ID != gate.ID || d.Subject.ID != subject.ID || d.Action != sealed.Action || d.Policy != sealed.Policy ||
			d.PolicyDigest != sealed.PolicyDigest || d.WorkloadCommitment != sealed.WorkloadCommitment || d.Epoch != epoch {
			p = append(p, "the decision binds another gate, subject, action, policy, workload or epoch")
		}
		if len(d.Observations) != len(entries) {
			p = append(p, fmt.Sprintf("the decision holds %d observations, the tally %d", len(d.Observations), len(entries)))
		} else {
			for i, observation := range d.Observations {
				if observation.Key != entries[i].Key {
					p = append(p, fmt.Sprintf("decision observation %d is %s, tally entry %s", i, observation.Key, entries[i].Key))
				}
			}
		}
	case r.Tally.Present() && (r.Tally.Value.Settled || r.Tally.Value.DecisionKey != ""):
		p = append(p, "the tally is settled without a decision record")
	}
	if r.Consumption.Present() {
		c := r.Consumption.Value
		if r.Consumption.Generation != 1 || !r.Decision.Present() || c.DecisionKey != r.Decision.Key || c.Subject.ID != subject.ID ||
			c.Action != sealed.Action || c.Gate.ID != gate.ID || c.Epoch != epoch || c.WorkloadCommitment != sealed.WorkloadCommitment {
			p = append(p, fmt.Sprintf("consumption at generation %d does not consume this epoch's decision", r.Consumption.Generation))
		}
	}
	s.c.Note("attest-records-readback", map[string]any{"step": label, "source": v1host.SourceReadback, "records": r})
	if len(p) != 0 {
		t.Fatalf("%s: attestation records of gate %s epoch %d: %s", label, gate.ID, epoch, strings.Join(p, "; "))
	}
	return r
}

// vcRequireProofConsumed requires the exact single use of proof by the
// observation obs it admitted (obs from vcGateRecords, ch from vcChallenge,
// both read after the attest):
//
//   - the challenge record at generation 3, consumed by gate.attest under its
//     own binding digest (the begin's), no earlier than its confirmation and
//     before its expiry, with the confirmed assurance unchanged;
//   - the observation's presence receipt, the assurance in the receipt,
//     naming that challenge by its protected key (presence.ChallengeKey,
//     never the handle), with the binding digest, the verifier, the
//     confirmation and consumption instants of the challenge record, and user
//     presence and verification;
//   - the observation recording the bound gate, epoch and statement, the
//     gate.attest receipt scope of its own actor under the bound idempotency
//     key, and the request hash of the bound params (gateattest.RequestHash,
//     which ignores humanPresence and _meta).
func vcRequireProofConsumed(t *testing.T, label string, obs gateattest.Observation, ch vcChallengeRead, proof vcProof) {
	t.Helper()
	var p []string
	c := ch.Challenge
	if ch.Key != presence.ChallengeKey(proof.ChallengeID) || c.ID != proof.ChallengeID {
		p = append(p, "the challenge readback is not the proof's challenge")
	}
	switch {
	case ch.Generation != 3 || c.State != presence.StateConsumed || c.Consumption == nil || c.Assurance == nil:
		p = append(p, fmt.Sprintf("challenge at generation %d in state %s, want consumed at generation 3", ch.Generation, c.State))
	default:
		mark, assurance := c.Consumption, c.Assurance
		if mark.Method != gateattest.Method || mark.BindingDigest != c.BindingDigest || c.BindingDigest != proof.Begun.BindingDigest {
			p = append(p, fmt.Sprintf("consumed by %q under binding match %t", mark.Method, mark.BindingDigest == proof.Begun.BindingDigest))
		}
		if mark.ConsumedAt.Before(assurance.ConfirmedAt) || !mark.ConsumedAt.Before(c.ExpiresAt) {
			p = append(p, "consumed outside its confirmation and expiry")
		}
		if !assurance.ConfirmedAt.Equal(proof.Confirmed.ConfirmedAt) || assurance.CredentialID != proof.Confirmed.Assurance.CredentialID ||
			assurance.SignCount != proof.Confirmed.Assurance.SignCount {
			p = append(p, "the assurance changed after the confirmation")
		}
		switch receipt := obs.Presence; {
		case receipt == nil:
			p = append(p, "the observation carries no presence receipt")
		case receipt.ChallengeKey != ch.Key || receipt.BindingDigest != c.BindingDigest || receipt.Verifier != assurance.Verifier ||
			!receipt.ConfirmedAt.Equal(assurance.ConfirmedAt) || !receipt.ConsumedAt.Equal(mark.ConsumedAt) ||
			!receipt.UserPresent || receipt.UserPresent != assurance.UserPresent || receipt.UserVerified != assurance.UserVerified:
			p = append(p, fmt.Sprintf("presence receipt %+v does not describe the consumed challenge", *receipt))
		}
	}
	raw, err := json.Marshal(proof.Binding.Params)
	if err != nil {
		t.Fatalf("%s: encode the bound params: %v", label, err)
	}
	hash, err := gateattest.RequestHash(raw)
	if err != nil {
		t.Fatalf("%s: request hash of the bound params: %v", label, err)
	}
	if obs.Gate.ID != proof.Binding.Gate.ID || obs.Epoch != proof.Binding.Gate.Epoch || obs.Statement != proof.Binding.Gate.Statement {
		p = append(p, fmt.Sprintf("observation of gate %s epoch %d statement %s", obs.Gate.ID, obs.Epoch, obs.Statement))
	}
	if obs.Receipt.Method != gateattest.Method || obs.Receipt.PrincipalKey != obs.ActorKey || obs.Receipt.IdempotencyKey != proof.Binding.Key || obs.RequestHash != hash {
		p = append(p, fmt.Sprintf("observation receipt %s/%s key match %t, request hash match %t", obs.Receipt.Method, obs.Receipt.PrincipalKey,
			obs.Receipt.IdempotencyKey == proof.Binding.Key, obs.RequestHash == hash))
	}
	if len(p) != 0 {
		t.Fatalf("%s: proof consumption: %s", label, strings.Join(p, "; "))
	}
}
