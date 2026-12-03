package v1vertical_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/buildbetter-app/plugs/internal/core/gateattest"
	"github.com/buildbetter-app/plugs/internal/core/gatestate"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/publication"
	"github.com/buildbetter-app/plugs/internal/integration/v1host"
	"github.com/buildbetter-app/plugs/internal/server/owner"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// vcReceiptWatchDigestByte is the artifact digest byte of the cell's release
// (vcArtifactDigest): 0x18, for clause C18.
const vcReceiptWatchDigestByte byte = 0x18

// vcReceiptWatchTraceFile is the cell's request trace evidence: one line per
// gate.attest request with every fixture trace event of the request (owner
// dispatch, store calls, fence decisions and the release of its response).
const vcReceiptWatchTraceFile = "receipt-watch-requests.jsonl"

// vcRelAttestReceipt is the gate.attest write receipt of V-REL-q4-q5-q6
// (brief 80 item 7, clause C18): CI's gate.attest ci_pass on rel's sealed
// epoch is a pending observation, a receipt-only no-op commit
// (vcRequireReceiptOnly). Its request trace is the owner's pre-COMMIT check
// (commit_checked), the attest Fence port's commit gate (commit_begin and
// committed, method gate.attest, exactly CI's stop key), then the release of
// its response (stage, admit, write_begin, write_end) with no store write in
// the window. The receipt and the epoch's records read back through the
// receipt scope and the checkpoint plane. The commit_begin and committed
// shape is the attest Fence adapter's (COMPOSITION.md section 6).
func vcRelAttestReceipt(t *testing.T, fx *vcFullHost, s session, rec *v1host.Recorder, c *v1host.Cell, rel vcReleased, sealed gatestate.Instance) (v1host.Exchange, vcWindow) {
	t.Helper()
	var attestW vcWindow
	ci := fx.Host.Credential(vcRoleCI)
	ciKey := fx.StopKey(vcRoleCI)
	actor := vcActorKey(t, ci.Principal)
	params := vcAttestParams(rel.Gate, sealed.Epoch, gateattest.StatementCIPass)
	key := vcAttestKey(s, "attest")
	raw, err := json.Marshal(params)
	if err != nil {
		t.Fatal(err)
	}
	hash, err := gateattest.RequestHash(raw)
	if err != nil {
		t.Fatalf("attest: request hash of the params: %v", err)
	}
	outer := s.digest(t, "attest", "outer-before")
	mark := fx.trace.Mark()
	// A pending observation: the edition-2 deploy_review policy settles
	// only with an approval and a ci_pass (all_of), so ci_pass alone is
	// a receipt-only CommitNoop at the unchanged head (writer.go:1121-1128).
	r, x := vcAttestWrite(t, s, "attest", ci, params, key, false)
	after := s.digest(t, "attest", "outer-after")
	var p []string
	if !vcRevisionIs(r.Revision, rel.Revision) {
		p = append(p, fmt.Sprintf("answered at revision %s, the release committed at %d", r.Revision, rel.Revision))
	}
	// ci_pass by a ci_verifier counts toward the verification leaf only
	// (edition-2 deploy_review; result leaves, writer.go:1075-1078).
	if !slices.Equal(r.Observation.Leaves, []string{gateattest.LeafVerification}) {
		p = append(p, fmt.Sprintf("observation leaves %v, want [%s]", r.Observation.Leaves, gateattest.LeafVerification))
	}
	// The observation and the tally at generation zero, and CI's
	// ci_result claim; the decision key is only guarded
	// (writer.stageRecords, writer.go:1148-1185).
	if added := vcRowsAdded(outer, after, vcCheckpointTable(after.Engine)); added != 3 {
		p = append(p, fmt.Sprintf("%d checkpoint rows added, want 3 (the observation, the epoch tally and the ci_result claim)", added))
	}
	if len(p) != 0 {
		t.Fatalf("attest: gate.attest ci_pass as CI: %s", strings.Join(p, "; "))
	}

	// The write receipt is released through the owner fence; the window
	// from its stage to its write_end holds no store write and no floor
	// call (releaseWindow fails the step otherwise).
	attestW = fx.releasedExchange(t, rec, c, "attest", mark, x)
	tr := vcReceiptWatchRequest(t, fx, rec, c, "attest", mark, attestW, gateattest.Method, ciKey)
	vcReceiptWatchFencedCommit(t, "attest", tr, ciKey)

	// Labelled readback through the checkpoint plane and the receipt scope.
	records := vcGateRecords(t, s, "attest/records", sealed, sealed.Epoch)
	vcReceiptWatchRecords(t, fx, "attest/records", records, r, ci, actor, key, hash)
	vcReceiptWatchReceipt(t, "attest/receipt", vcReceipt(t, s, "attest/receipt", ci.Principal, gateattest.Method, key), rel, x, hash)
	c.Note("v-rel-receipt-attest", map[string]any{"gate": rel.Gate, "epoch": sealed.Epoch, "statement": gateattest.StatementCIPass,
		"status": r.Status, "revision": r.Revision, "observationKey": r.Observation.Key, "leaves": r.Observation.Leaves,
		"requestHash": hash, "responseSHA256": attestW.Digest, "stream": tr.Stream, "fence": tr.Fence, "storeWrites": tr.Writes,
		"admitWaitNanos": attestW.AdmitWait})
	return x, attestW
}

// vcRelAttestReplay resends the exact bytes of the gate.attest receipt: the
// original result with the replay marker, no store write, and in the
// replay's request no lock, write transaction or commit, only the release.
func vcRelAttestReplay(t *testing.T, fx *vcFullHost, s session, rec *v1host.Recorder, c *v1host.Cell, attestX v1host.Exchange) vcWindow {
	t.Helper()
	var replayW vcWindow
	ci := fx.Host.Credential(vcRoleCI)
	before := s.digest(t, "attest-replay", "before")
	mark := fx.trace.Mark()
	x := vcRetry(t, s, "attest-replay", func(step string) v1host.Exchange { return s.resend(step, ci, attestX) })
	v1host.RequireReplay(t, "attest-replay", attestX, x, before, s.digest(t, "attest-replay", "after"))
	replayW = fx.releasedExchange(t, rec, c, "attest-replay", mark, x)
	// A replay reauthorizes on a snapshot and returns the receipt's bytes:
	// no lock, no write transaction, no commit (writer.go:236-262), so its
	// request makes store reads only and the fence only releases it.
	requireReadOnly(t, "attest-replay", replayW)
	tr := vcReceiptWatchRequest(t, fx, rec, c, "attest-replay", mark, replayW, gateattest.Method, fx.StopKey(vcRoleCI))
	release := []string{publication.EventStage, publication.EventAdmit, publication.EventWriteBegin, publication.EventWriteEnd}
	if !slices.Equal(tr.Fence, release) || len(tr.Writes) != 0 {
		t.Fatalf("attest-replay: fence events %s and store writes %v, want only %s and none", strings.Join(tr.Fence, ","), tr.Writes, strings.Join(release, ","))
	}
	c.Note("v-rel-receipt-replay", map[string]any{"original": attestX.Seq, "replay": x.Seq, "responseSHA256": replayW.Digest,
		"stream": tr.Stream, "fence": tr.Fence, "requestStoreKinds": replayW.Request})
	return replayW
}

// vcReceiptWatchEvent is the part of one durable watch event the cell reads
// (model.DurableEvent's wire form, model/events.go:615-624): its category,
// type, resource ("bead/<id>", internal/server/events/audit.go:37) and the
// revision of its changeset.
type vcReceiptWatchEvent struct {
	Category string         `json:"category"`
	Type     string         `json:"type"`
	Resource string         `json:"resource"`
	Revision model.Revision `json:"revision"`
}

// vcReceiptWatchFrame is one owner watch frame decoded for a watch.delta
// (internal/server/watch/types.go:204-254; model.WatchDeltaDetails).
type vcReceiptWatchFrame struct {
	SubscriptionID string `json:"subscriptionId"`
	Cursor         string `json:"cursor"`
	Events         []struct {
		Category string `json:"category"`
		Type     string `json:"type"`
		Details  struct {
			SubscriptionID string                `json:"subscriptionId"`
			FromCursor     string                `json:"fromCursor"`
			ToCursor       string                `json:"toCursor"`
			Events         []vcReceiptWatchEvent `json:"events"`
		} `json:"details"`
	} `json:"events"`
}

// vcDeltaExactCreate requires that frame is the delta of one create on the
// snapshot's subscription: exactly one control event, a watch.delta whose
// details name the subscription and run from the snapshot cursor to the
// frame's cursor (internal/server/watch/types.go), carrying exactly one
// durable bead.created of id at revision. It returns the events as
// "<type> <resource>".
func vcDeltaExactCreate(t *testing.T, step string, frame v1host.WatchFrame, snapshot vcFrameDoc, id string, revision uint64) []string {
	t.Helper()
	var doc vcReceiptWatchFrame
	if err := json.Unmarshal(frame.Bytes, &doc); err != nil {
		t.Fatalf("%s: undecodable watch frame %d: %v", step, frame.Seq, err)
	}
	if doc.SubscriptionID != snapshot.SubscriptionID || len(doc.Events) != 1 {
		t.Fatalf("%s: the frame after the create carries %d events (subscription match %t), want one watch.delta",
			step, len(doc.Events), doc.SubscriptionID == snapshot.SubscriptionID)
	}
	delta := doc.Events[0]
	d := delta.Details
	if delta.Type != string(model.EventWatchDelta) || delta.Category != string(model.EventControl) || d.SubscriptionID != snapshot.SubscriptionID ||
		d.FromCursor != snapshot.Cursor || d.ToCursor == "" || d.ToCursor != doc.Cursor {
		t.Fatalf("%s: control event %s (%s) on the subscription %t from the snapshot cursor %t to the frame cursor %t, want the create's watch.delta",
			step, delta.Type, delta.Category, d.SubscriptionID == snapshot.SubscriptionID, d.FromCursor == snapshot.Cursor, d.ToCursor != "" && d.ToCursor == doc.Cursor)
	}
	got := make([]string, 0, len(d.Events))
	for _, event := range d.Events {
		got = append(got, event.Type+" "+event.Resource)
	}
	if len(d.Events) != 1 || d.Events[0].Category != string(model.EventDurable) || d.Events[0].Type != string(model.EventBeadCreated) ||
		d.Events[0].Resource != "bead/"+id || !vcRevisionIs(d.Events[0].Revision, revision) {
		t.Fatalf("%s: the delta carries %v, want exactly one durable bead.created of bead/%s at revision %d", step, got, id, revision)
	}
	return got
}

// vcReceiptWatchTrace is the trace of one released RPC request: every
// fixture trace event whose Stream is the request identity the owner bound
// with publication.WithRequest (owner/release.go serveRPC; the Stream of its
// response's stage event), in report order: the owner's dispatch, the store
// calls vcCountingStore attributes to it, the fence's commit decisions and
// the release of its response.
type vcReceiptWatchTrace struct {
	Step   string              `json:"step"`
	Stream string              `json:"stream"`
	Method string              `json:"method"`
	Order  []string            `json:"order"`
	Fence  []string            `json:"fence"`
	Writes []string            `json:"storeWrites"`
	Events []publication.Event `json:"events"`
}

// vcReceiptWatchRequest collects the trace of the request whose response
// window is w (fx.releasedExchange after mark), records it in
// vcReceiptWatchTraceFile, and requires exactly one owner dispatch of it: an
// RPC dispatch of method bound to exactly the caller's stop key key.
func vcReceiptWatchRequest(t *testing.T, fx *vcFullHost, rec *v1host.Recorder, c *v1host.Cell, step string, mark uint64, w vcWindow, method string, key publication.Key) vcReceiptWatchTrace {
	t.Helper()
	if w.Stream == "" || w.Route != owner.RouteRPC {
		t.Fatalf("%s: the release window names no RPC request (route %q)", step, w.Route)
	}
	tr := vcReceiptWatchTrace{Step: step, Stream: w.Stream}
	var dispatches []publication.Event
	for _, event := range fx.trace.Since(mark) {
		if event.Stream != w.Stream {
			continue
		}
		tr.Events = append(tr.Events, event)
		tr.Order = append(tr.Order, event.Source+":"+event.Kind)
		switch {
		case event.Source == publication.SourceFence:
			tr.Fence = append(tr.Fence, event.Kind)
		case event.Source == publication.SourceStore && vcWriteKinds[event.Kind]:
			tr.Writes = append(tr.Writes, event.Kind)
		case event.Source == owner.SourceOwner && event.Kind == owner.EventDispatch:
			dispatches = append(dispatches, event)
			tr.Method = event.Method
		}
	}
	rec.Append(vcReceiptWatchTraceFile, map[string]any{"cell": c.ID(), "request": tr})
	if len(dispatches) != 1 || dispatches[0].Route != owner.RouteRPC || dispatches[0].Method != method || !slices.Equal(dispatches[0].Keys, []publication.Key{key}) {
		t.Fatalf("%s: request %s holds %d owner dispatches (method %q), want one %s dispatch bound to exactly the caller's stop key",
			step, w.Stream, len(dispatches), tr.Method, method)
	}
	return tr
}

// vcReceiptWatchFencedCommit requires the fence decisions of one admitted
// gate.attest write in its request trace tr:
//
//   - the fence events are exactly commit_checked, commit_begin, committed,
//     stage, admit, write_begin and write_end: the owner's ordinary
//     pre-COMMIT check (publication.Fence.CheckCommit, which serveRPC binds
//     with driver.WithWorkflowScopeAuthority; at the fence fixes, f48a0e4e3,
//     through owner.checkCommit) runs first, then the attest Fence port's
//     commit gate takes the exclusive side inside the same native boundary
//     (BeginCommit, publication/fence.go:385-414) and reports the confirmed
//     publication (CommitTicket.Committed, fence.go:533-590), and only then
//     is the response staged, admitted and written (owner releaseFrame);
//   - commit_checked carries exactly key (publication.KeysFrom of the
//     request, commit.go:28-66); commit_begin and committed carry method
//     gate.attest and exactly key, the Fence adapter's CommitIntent
//     (COMPOSITION.md section 6; adapter-dependent); the response is RPC
//     frame 1 bound to exactly key; one positive owner term decided the
//     check, the commit and the admission;
//   - the request opened its write transaction, and every store write it
//     made precedes its commit check: nothing is written after the commit,
//     and (releaseWindow) nothing at all inside the release window.
func vcReceiptWatchFencedCommit(t *testing.T, step string, tr vcReceiptWatchTrace, key publication.Key) {
	t.Helper()
	want := []string{publication.EventCommitChecked, publication.EventCommitBegin, publication.EventCommitted,
		publication.EventStage, publication.EventAdmit, publication.EventWriteBegin, publication.EventWriteEnd}
	keys := []publication.Key{key}
	var p []string
	if !slices.Equal(tr.Fence, want) {
		p = append(p, fmt.Sprintf("fence events %s, want %s", strings.Join(tr.Fence, ","), strings.Join(want, ",")))
	}
	checked, opened := false, 0
	terms := map[string]uint64{}
	for _, event := range tr.Events {
		switch event.Source {
		case publication.SourceFence:
			switch event.Kind {
			case publication.EventCommitChecked:
				checked = true
				terms[event.Kind] = event.Term
				if !slices.Equal(event.Keys, keys) {
					p = append(p, fmt.Sprintf("commit_checked carries %d keys, want exactly the caller's stop key", len(event.Keys)))
				}
			case publication.EventCommitBegin, publication.EventCommitted:
				terms[event.Kind] = event.Term
				if event.Method != gateattest.Method || !slices.Equal(event.Keys, keys) {
					p = append(p, fmt.Sprintf("%s names method %q with %d keys, want %s with exactly the caller's stop key", event.Kind, event.Method,
						len(event.Keys), gateattest.Method))
				}
			case publication.EventStage:
				if event.Route != owner.RouteRPC || event.Sequence != 1 || !slices.Equal(event.Keys, keys) {
					p = append(p, fmt.Sprintf("the response is %s frame %d with %d keys, want RPC frame 1 bound to exactly the caller's stop key",
						event.Route, event.Sequence, len(event.Keys)))
				}
			case publication.EventAdmit:
				terms[event.Kind] = event.Term
			}
		case publication.SourceStore:
			if !vcWriteKinds[event.Kind] {
				continue
			}
			if event.Kind == vcStoreWriteOpen {
				opened++
			}
			if checked {
				p = append(p, fmt.Sprintf("store write %s after the commit check", event.Kind))
			}
		}
	}
	if opened == 0 {
		p = append(p, "the request opened no write transaction")
	}
	term := terms[publication.EventCommitChecked]
	for _, kind := range []string{publication.EventCommitChecked, publication.EventCommitBegin, publication.EventCommitted, publication.EventAdmit} {
		if got, ok := terms[kind]; !ok || got == 0 || got != term {
			p = append(p, fmt.Sprintf("%s in owner term %d, the commit check in term %d", kind, got, term))
		}
	}
	if len(p) != 0 {
		t.Fatalf("%s: gate.attest request %s was not a fenced protected commit released through the owner fence (order %s): %s",
			step, tr.Stream, strings.Join(tr.Order, ","), strings.Join(p, "; "))
	}
}

// vcReceiptWatchRecords requires the epoch's records after CI's pending
// ci_pass r (records from vcGateRecords, which already checked their mutual
// consistency):
//
//   - the tally at generation 1 holds exactly CI's entry, unsettled, keyed by
//     the result's observation key, not adverse, counting toward
//     verification under CI's own actor key (edition-2 deploy_review:
//     ci_pass by a ci_verifier, collapse self; evaluate.go admitLeaf);
//   - the observation carries no presence receipt, the receipt reference of
//     this call (gate.attest, CI's principal key, the call's idempotency
//     key), the request hash of the params, the result's submission instant
//     and CI's resolved identity: installation production, issuer
//     build_issuer, principal type ci_verifier, CI's bare actor and registry
//     node, and the credential the fixture issued (the Principals adapter
//     maps principal.Caller field by field, COMPOSITION.md section 6);
//   - CI's ci_result exclusive-group claim exists, and there is no decision
//     and no consumption.
func vcReceiptWatchRecords(t *testing.T, fx *vcFullHost, step string, records vcGateRecordSet, r gateattest.AttestResult, ci *v1host.Credential, actor, key, hash string) {
	t.Helper()
	var p []string
	tally := records.Tally
	if !tally.Present() || tally.Generation != 1 || len(tally.Value.Entries) != 1 || tally.Value.Settled || tally.Value.DecisionKey != "" {
		p = append(p, fmt.Sprintf("tally at generation %d with %d entries (settled %t), want one unsettled entry at generation 1",
			tally.Generation, len(tally.Value.Entries), tally.Value.Settled))
	} else if entry := tally.Value.Entries[0]; entry.Key != r.Observation.Key || entry.ActorKey != actor || entry.Statement != gateattest.StatementCIPass ||
		entry.Adverse || !slices.Equal(entry.Leaves, []gateattest.Counted{{Leaf: gateattest.LeafVerification, CountKey: actor}}) {
		p = append(p, fmt.Sprintf("tally entry key match %t, actor %s, statement %s, adverse %t, leaves %v", entry.Key == r.Observation.Key,
			entry.ActorKey, entry.Statement, entry.Adverse, entry.Leaves))
	}
	obs, found := records.Observation(actor, gateattest.StatementCIPass)
	if !found || len(records.Observations) != 1 {
		p = append(p, fmt.Sprintf("%d observations, CI's ci_pass found %t", len(records.Observations), found))
	} else {
		receipt := gateattest.ReceiptRef{Method: gateattest.Method, PrincipalKey: actor, IdempotencyKey: key}
		if obs.Presence != nil || obs.Receipt != receipt || obs.RequestHash != hash || !obs.SubmittedAt.Equal(r.Observation.SubmittedAt) {
			p = append(p, fmt.Sprintf("observation presence %t, receipt %s/%s key match %t, request hash match %t, submitted at %s (result %s)",
				obs.Presence != nil, obs.Receipt.Method, obs.Receipt.PrincipalKey, obs.Receipt.IdempotencyKey == key, obs.RequestHash == hash,
				obs.SubmittedAt, r.Observation.SubmittedAt))
		}
		id, credential, node := obs.Identity, fx.CredentialRecord(vcRoleCI), fx.Node(vcRoleCI)
		if id.Installation != vcInstallation || id.Issuer != gateattest.IssuerBuild || id.PrincipalType != gateattest.PrincipalTypeCIVerifier ||
			!samePrincipal(id.Actor, model.PrincipalRef{Kind: ci.Principal.Kind, ID: ci.Principal.ID}) || id.Principal.ID != node.ID ||
			id.CredentialID != credential.ID || id.SponsorPresent {
			p = append(p, fmt.Sprintf("observation identity installation %q issuer %q type %q actor %s:%s node match %t credential match %t sponsor %t",
				id.Installation, id.Issuer, id.PrincipalType, id.Actor.Kind, id.Actor.ID, id.Principal.ID == node.ID, id.CredentialID == credential.ID,
				id.SponsorPresent))
		}
	}
	if len(records.Groups) != 1 || records.Groups[0].Value.Statement != gateattest.StatementCIPass {
		p = append(p, fmt.Sprintf("%d exclusive-group claims, want CI's %s claim of %s", len(records.Groups), gateattest.GroupCIResult, gateattest.StatementCIPass))
	}
	if records.Decision.Present() || records.Consumption.Present() {
		p = append(p, fmt.Sprintf("decision present %t, consumption present %t, want neither on a pending epoch", records.Decision.Present(), records.Consumption.Present()))
	}
	if len(p) != 0 {
		t.Fatalf("%s: records of the pending ci_pass: %s", step, strings.Join(p, "; "))
	}
}

// vcReceiptWatchReceipt requires the receipt of CI's ci_pass in CI's receipt
// scope (receipt from vcReceipt): final, saved by the no-op commit at the
// release create's unchanged head, under the request hash of the params,
// holding the one result of the gate with exactly the result bytes x
// carried, and no changeset (CommitNoop publishes no change and no event:
// sqlite metadata.go:123-185 saves the receipt without a changeset; postgres
// commit.go:666-729 saves an empty one).
func vcReceiptWatchReceipt(t *testing.T, step string, receipt *driver.IdempotencyRecord, rel vcReleased, x v1host.Exchange, hash string) {
	t.Helper()
	if receipt == nil {
		t.Fatalf("%s: no gate.attest receipt in CI's receipt scope", step)
	}
	var p []string
	if receipt.ResponsePending || receipt.RequestHash != hash || !vcRevisionIs(receipt.Commit.Revision, rel.Revision) {
		p = append(p, fmt.Sprintf("pending %t, request hash match %t, revision %s (the release committed at %d)", receipt.ResponsePending,
			receipt.RequestHash == hash, receipt.Commit.Revision, rel.Revision))
	}
	if len(receipt.Commit.Results) != 1 {
		p = append(p, fmt.Sprintf("%d results, want the gate's one", len(receipt.Commit.Results)))
	} else if result := receipt.Commit.Results[0]; result.Ref.ID != rel.Gate || !vcRevisionIs(result.Revision, rel.Revision) || !bytes.Equal(result.Record, x.Result) {
		p = append(p, fmt.Sprintf("result of gate match %t at revision %s, record equals the released result bytes %t", result.Ref.ID == rel.Gate,
			result.Revision, bytes.Equal(result.Record, x.Result)))
	}
	if len(receipt.Changeset.Changes) != 0 || len(receipt.Changeset.Events) != 0 {
		p = append(p, fmt.Sprintf("the receipt's changeset holds %d changes and %d events, want none", len(receipt.Changeset.Changes), len(receipt.Changeset.Events)))
	}
	if len(p) != 0 {
		t.Fatalf("%s: the gate.attest receipt: %s", step, strings.Join(p, "; "))
	}
}

// vcReceiptWatchLines counts the lines of the evidence file that belong to
// cell.
func vcReceiptWatchLines(t *testing.T, rec *v1host.Recorder, file, cell string) int {
	t.Helper()
	n := 0
	for _, l := range readJSONL[map[string]json.RawMessage](t, rec, file) {
		var id string
		if json.Unmarshal(l["cell"], &id) == nil && id == cell {
			n++
		}
	}
	return n
}
