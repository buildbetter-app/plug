package v1vertical_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/buildbetter-app/plugs/internal/core/gateattest"
	"github.com/buildbetter-app/plugs/internal/core/gatestate"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/ontology/edition2"
	"github.com/buildbetter-app/plugs/internal/integration/v1host"
	"github.com/buildbetter-app/plugs/internal/server/v1compose"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// vcRunAttestReplayCold is cell V-ATTEST-replay-cold (brief 80 item 2;
// clause C09: replay after response loss and a cold reopen). On its own
// fresh store the cell first reaches a decision itself: the author's guarded
// release (vcRelease), the reviewer's step-up bound to the exact approve
// request (vcStepUp), the reviewer's approve with humanPresence (a pending
// observation: receipt and checkpoints only) and CI's ci_pass (accepted at
// head+1). Then:
//
//   - replay: the reviewer's and CI's exact request bytes (same JSON-RPC id,
//     key, payload and credential) are resent as if both responses were
//     lost. The writer reads the caller's receipt before it plans anything
//     and, after reauthorizing the caller exactly as a fresh call, answers
//     the stored result bytes with nothing locked, consumed or written
//     (internal/core/gateattest/writer.go:196-208 attempt, :242-262 replay,
//     :264-273 receiptResult); the handler passes Replayed through
//     (internal/server/authzrpc/attest_extension.go:103-118) and the
//     dispatcher appends ,"_meta":{"replayed":true} before the final brace
//     (internal/server/rpc/server.go:558-561, :596-607). Each replay is
//     therefore the original response plus the marker, with no store write
//     (v1host.RequireReplay). The reviewer's replay is still the pending
//     answer although the gate is accepted: the receipt is read before any
//     epoch check.
//   - cold-reopen: fx.Host.Reopen closes the owner term at the floor
//     registry, the listener, the store and the lease, reopens the same
//     store (and with it the protected principal registry) and composes
//     again: a new v1compose host, a new gate.attest extension from
//     vcAttestComposer (vc_fullhost_test.go:361-446, the composer at :380 on
//     every bind) and owner term T+1. The reopen writes only the owner
//     journal, one checkpoint key updated in place by two keyless
//     CommitNoops (internal/server/owner/owner.go:358-422 Close then
//     :263-353 Start; journal.go:276-378 mutate; the same at f48a0e4e3,
//     where Close first runs a floor pass that has no pending stop to
//     append), so it is a checkpoint-only change with no new row, and the
//     zero-write digests of every later replay are taken after it. The
//     fixture keeps every role's credential across the reopen
//     (vc_fullhost_test.go:511-537, ReissueOnReopen off).
//   - replay-cold: both exact requests replay byte for byte again with the
//     kept credentials, with no write, and equal the replays before the
//     reopen: receipts are durable store rows (the 24 h receipt window).
//   - replay-fresh-credential: a credential freshly issued to the same
//     principal by its real issuer (fx.Reissue; one new registry credential
//     checkpoint, internal/core/principal/registry.go:424-477 through
//     internal/server/principalauthn/issuer.go:177-194) replays the same
//     bytes: the receipt scope is the principal (driver.PrincipalKey,
//     internal/storage/driver/keys.go:62-69), never the credential.
//   - other-actor: the second reviewer, who holds the approve permit
//     (vcPermits), sends the reviewer's exact bytes. Its own receipt scope
//     holds nothing under the key, so the call runs fresh (writer.go:200-208)
//     and the ordered refusals stop at the settled epoch (a decision record
//     exists) before admission or presence (writer.go:386-483 plan, the
//     epoch refusals at :428 before admitCaller at :443 and Presence.Plan
//     at :472; epochRefusal :698-716): precondition_failed {reason:
//     epoch_settled} with no class (errors.go:135-162), no replay marker,
//     no result member, no byte of the original result or its observation
//     key, no receipt in its scope, and no write. The reviewer's consumed
//     challenge in the carrier is never read.
//   - readback: after the reopen the sealed instance, the decision, both
//     observations, the settled tally, CI's exclusive-group claim, the
//     absent deploy consumption, the consumed presence challenge and both
//     receipts equal the readback taken before the replays and the reopen,
//     and the public bead.get shows the gate accepted at the decision
//     revision and the release still staged at its creation revision.
//
// Every replay and the refusal are also released through the owner fence
// with no store write or floor call inside the release window, and their
// requests made store reads only (the counting store's trace,
// vcOptions.CountStore; vc_cells_test.go releaseWindow and
// requireReadOnly).
//
// Adapter dependence (internal/server/v1attestcompose, brief 70). The cell
// is NOT_RUN with vcAttestMissing while vcAttestComposer is nil. The
// expectations below follow COMPOSITION.md section 6 and the attest map
// (/tmp/v1vc-notes/attest.md sections 1.5, 2.3, 3 and 4):
//
//   - the replays succeed only if the Principals adapter resolves the kept
//     and the re-issued credential to an active caller whose actor is the
//     transport principal (writer.go:274-294) and the Authority adapter
//     permits the reviewer's approve and CI's ci_pass on the review gate
//     (writer.go:308-344);
//   - the other actor's epoch_settled needs the Authority adapter to permit
//     the second reviewer's approve; a deny would answer forbidden
//     {attest_permit} or not_found instead;
//   - the decision readback (leaf ids, minimums, counted keys, both
//     observations live) needs the Policies adapter to serve the edition-2
//     deploy_review at the sealed digest vcDeployReviewDigest, and the
//     Principals adapter's Live to keep the reviewer's contribution live;
//   - the consumed proof (vcRequireProofConsumed) needs the Presence
//     adapter's receipt mapping, and the accepted gate in bead.get needs the
//     GateNode port (gateattest.RecordGateNode) to settle the generated
//     review gate;
//   - a cold reopen needs the composer to return a fresh, unbound
//     gate.attest extension on every call (attest_extension.go:52-61), and
//     the reopen's "owner journal only, no new row" expects the composer and
//     its adapters to write nothing when they bind;
//   - the read-only replay and refusal requests expect the adapters to only
//     read in the writer's replay and planning paths.
func vcRunAttestReplayCold(t *testing.T, c *v1host.Cell, rec *v1host.Recorder, e v1host.Engine) {
	ctx, cancel := context.WithTimeout(context.Background(), cellTimeout)
	defer cancel()
	c.Declare("open", "release", "stepup", "approve", "ci-pass", "decision", "replay", "cold-reopen", "replay-cold",
		"replay-fresh-credential", "other-actor", "readback", "evidence")
	var (
		fx          *vcFullHost
		s           session
		rel         vcReleased
		sealed      gatestate.Instance
		proof       vcProof
		approve, ci vcReplayColdOriginal
		decided     vcReplayColdReadback
		warm        = map[string]v1host.Exchange{}
	)

	c.Step("open", func(t *testing.T) {
		fx, s = openVCFullHost(ctx, t, c, rec, e, vcOptions{Attest: true, CountStore: true})
		d := s.digest(t, "open", "after")
		if d.Head != 1 || d.Receipts != 0 || d.Records != 1 {
			t.Fatalf("opened full host store: head %d receipts %d records %d; want 1, 0, 1 (the seeded V1 ontology source)", d.Head, d.Receipts, d.Records)
		}
		app := fx.App()
		if app.Profile() != v1compose.ProfileI || app.Layer().Layer.Digest != v1compose.V1ExtensionLayerDigest || !app.Fence().Serving() {
			t.Fatalf("full host: profile %q layer %s serving %t", app.Profile(), app.Layer().Layer.Digest, app.Fence().Serving())
		}
		if _, counted := app.Store().(*vcCountingStore); !counted {
			t.Fatalf("the full host writes through %T, want the counting store", app.Store())
		}
		c.Note("attest-replay-open", map[string]any{"head": d.Head, "records": d.Records, "receipts": d.Receipts,
			"profile": app.Profile(), "layerDigest": app.Layer().Layer.Digest})
	})

	c.Step("release", func(t *testing.T) {
		rel = vcRelease(t, s, fx, "release", 0x09)
		sealed = vcSealed(t, s, "release/sealed", rel.Gate)
		vcRequireSealed(t, fx, "release/sealed", sealed, rel)
	})

	c.Step("stepup", func(t *testing.T) {
		params := vcAttestParams(rel.Gate, vcSealedEpoch, gateattest.StatementApprove)
		key := vcAttestKey(s, "approve")
		proof = vcStepUp(t, s, fx, "stepup", vcRoleReviewer, vcBindingFor(t, sealed, params, key))
		approve = vcReplayColdOriginal{Role: vcRoleReviewer, Params: vcWithPresence(params, proof.ChallengeID), Key: key}
	})

	c.Step("approve", func(t *testing.T) {
		approve.Result, approve.X = vcAttestWrite(t, s, "approve", fx.Host.Credential(vcRoleReviewer), approve.Params, approve.Key, false)
		if o := approve.Result.Observation; !slices.Equal(o.Leaves, []string{gateattest.LeafHumanApproval}) || !o.Presence {
			t.Fatalf("approve: observation leaves %v with presence %t, want [%s] with the consumed proof", o.Leaves, o.Presence, gateattest.LeafHumanApproval)
		}
	})

	c.Step("ci-pass", func(t *testing.T) {
		ci = vcReplayColdOriginal{Role: vcRoleCI, Params: vcAttestParams(rel.Gate, vcSealedEpoch, gateattest.StatementCIPass), Key: vcAttestKey(s, "ci-pass")}
		ci.Result, ci.X = vcAttestWrite(t, s, "ci-pass", fx.Host.Credential(vcRoleCI), ci.Params, ci.Key, true)
		r, d := ci.Result, ci.Result.Decision
		if r.Status != gateattest.StatusAccepted || d == nil || d.Outcome != gateattest.OutcomeSuccess || d.Action != gateattest.ActionAuthorizeRelease ||
			r.Observation.Presence || !slices.Equal(r.Observation.Leaves, []string{gateattest.LeafVerification}) {
			t.Fatalf("ci-pass: status %s with decision %+v, observation leaves %v presence %t; want accepted by success/%s counting [%s] without a proof",
				r.Status, d, r.Observation.Leaves, r.Observation.Presence, gateattest.ActionAuthorizeRelease, gateattest.LeafVerification)
		}
	})

	c.Step("decision", func(t *testing.T) {
		decided = vcReplayColdRead(t, s, fx, "decision", rel, proof, approve, ci)
		c.Note("attest-replay-decision", map[string]any{"gate": rel.Gate, "decisionKey": decided.Records.Decision.Key,
			"decisionRevision": ci.Result.Revision, "approveObservation": approve.Result.Observation.Key, "ciObservation": ci.Result.Observation.Key})
	})

	c.Step("replay", func(t *testing.T) {
		// The responses are lost: each caller resends its exact request with
		// the credential it used. The reviewer's answer is still the pending
		// one although the gate is accepted.
		for _, o := range []vcReplayColdOriginal{approve, ci} {
			label := "replay/" + o.Role
			x := vcReplayColdResend(t, s, fx, rec, label, fx.Host.Credential(o.Role), o)
			if x.CredentialSHA256 != o.X.CredentialSHA256 {
				t.Fatalf("%s: the replay did not carry the original call's credential", label)
			}
			warm[o.Role] = x
		}
	})

	c.Step("cold-reopen", func(t *testing.T) {
		binds := func() int {
			fx.mu.Lock()
			defer fx.mu.Unlock()
			return fx.binds
		}
		prior := fx.App()
		term, open := prior.Owner().Term()
		if !open {
			t.Fatal("cold-reopen: the owner term is not open before the reopen")
		}
		store, epoch, generation, bound := fx.Host.Store(), fx.Host.LeaseStatus().Epoch, fx.Host.Generation(), binds()
		kept := map[string]string{}
		for _, role := range vcRoles() {
			kept[role] = fx.Host.Credential(role).SHA256
		}
		before := s.digest(t, "cold-reopen", "before")
		fx.Host.Reopen(t)
		after := s.digest(t, "cold-reopen", "after")
		// Only the owner journal moved: one checkpoint key, updated in place.
		added := vcRequireCheckpointOnly(t, "cold-reopen", before, after)
		app := fx.App()
		next, reopened := app.Owner().Term()
		var p []string
		if added != 0 {
			p = append(p, fmt.Sprintf("the reopen added %d checkpoint rows, want 0 (the owner journal is updated in place)", added))
		}
		if fx.Host.Generation() != generation+1 || fx.Host.Store() == store || fx.Host.LeaseStatus().Epoch <= epoch {
			p = append(p, fmt.Sprintf("not a cold reopen: generation %d after %d, new store handle %t, lease epoch %d after %d",
				fx.Host.Generation(), generation, fx.Host.Store() != store, fx.Host.LeaseStatus().Epoch, epoch))
		}
		if app == prior || binds() != bound+1 {
			p = append(p, fmt.Sprintf("the full host was not composed again (new host %t, binds %d after %d)", app != prior, binds(), bound))
		}
		if !reopened || next.Term != term.Term+1 || next.Lineage != term.Lineage || next.Installation != vcInstallation || next.Owner != vcOwnerID {
			p = append(p, fmt.Sprintf("owner term %d (open %t) of %s/%s after term %d, want term %d of %s/%s on the same lineage",
				next.Term, reopened, next.Installation, next.Owner, term.Term, term.Term+1, vcInstallation, vcOwnerID))
		}
		if _, counted := app.Store().(*vcCountingStore); !counted {
			p = append(p, fmt.Sprintf("the reopened full host writes through %T, want the counting store", app.Store()))
		}
		for _, role := range vcRoles() {
			if got := fx.Host.Credential(role); got.SHA256 != kept[role] || !samePrincipal(got.Principal, fx.Host.Principal(role)) {
				p = append(p, fmt.Sprintf("role %s does not hold its pre-reopen credential", role))
			}
		}
		c.Note("attest-replay-cold-reopen", map[string]any{"generation": fx.Host.Generation(), "termBefore": term.Term, "termAfter": next.Term,
			"leaseEpochBefore": epoch, "leaseEpochAfter": fx.Host.LeaseStatus().Epoch, "binds": binds(), "checkpointRowsAdded": added,
			"changedTables": vcDurableChanged(before, after), "digestBefore": before.Digest, "digestAfter": after.Digest, "head": after.Head})
		if len(p) != 0 {
			t.Fatalf("cold-reopen: %s", strings.Join(p, "; "))
		}
	})

	c.Step("replay-cold", func(t *testing.T) {
		// The digests of these replays are taken after the reopen, which
		// itself wrote the owner journal.
		for _, o := range []vcReplayColdOriginal{approve, ci} {
			label := "replay-cold/" + o.Role
			x := vcReplayColdResend(t, s, fx, rec, label, fx.Host.Credential(o.Role), o)
			if x.CredentialSHA256 != o.X.CredentialSHA256 {
				t.Fatalf("%s: the replay did not carry the credential kept across the reopen", label)
			}
			if w, ok := warm[o.Role]; !ok || !bytes.Equal(x.Response, w.Response) {
				t.Fatalf("%s: the replay after the cold reopen differs from the replay before it", label)
			}
		}
	})

	c.Step("replay-fresh-credential", func(t *testing.T) {
		for _, o := range []vcReplayColdOriginal{approve, ci} {
			label := "replay-fresh-credential/" + o.Role
			kept, prior := fx.Host.Credential(o.Role), fx.CredentialRecord(o.Role)
			before := s.digest(t, label+"/reissue", "before")
			fresh, err := fx.Reissue(s.ctx, rec, o.Role, fx.clock.now().Add(v1host.CredentialLifetime))
			if err != nil {
				t.Fatalf("%s: re-issue a credential of %s through its issuer: %v", label, o.Role, err)
			}
			after := s.digest(t, label+"/reissue", "after")
			if added := vcRequireCheckpointOnly(t, label+"/reissue", before, after); added != 1 {
				t.Fatalf("%s: the re-issue added %d checkpoint rows, want 1 (the new credential record)", label, added)
			}
			record := fx.CredentialRecord(o.Role)
			if fresh.SHA256 == kept.SHA256 || fresh.SHA256 == o.X.CredentialSHA256 || !samePrincipal(fresh.Principal, kept.Principal) ||
				record.ID == prior.ID || record.Issuer != prior.Issuer || record.Subject != prior.Subject {
				t.Fatalf("%s: not a fresh credential of the same principal (new bearer %t, same principal %t, new credential %t, same issuer and subject %t)",
					label, fresh.SHA256 != kept.SHA256, samePrincipal(fresh.Principal, kept.Principal), record.ID != prior.ID,
					record.Issuer == prior.Issuer && record.Subject == prior.Subject)
			}
			x := vcReplayColdResend(t, s, fx, rec, label, fresh, o)
			if x.CredentialSHA256 != fresh.SHA256 {
				t.Fatalf("%s: the replay did not carry the re-issued credential", label)
			}
			c.Note("attest-replay-fresh-credential", map[string]any{"step": label, "role": o.Role, "issuer": record.Issuer,
				"credentialGeneration": record.Generation, "freshCredentialSHA256": fresh.SHA256, "originalCredentialSHA256": o.X.CredentialSHA256})
		}
	})

	c.Step("other-actor", func(t *testing.T) {
		const label = "other-actor"
		other := fx.Host.Credential(vcRoleReviewer2)
		if samePrincipal(other.Principal, approve.X.Principal) {
			t.Fatalf("%s: the second reviewer is the reviewer", label)
		}
		if vcReceipt(t, s, label+"/receipt-before", other.Principal, gateattest.Method, approve.Key) != nil {
			t.Fatalf("%s: the second reviewer already holds a receipt under the reviewer's key", label)
		}
		mark := fx.Trace().Mark()
		var x v1host.Exchange
		s.zeroAround(t, label, func() {
			x = vcSend(t, s, label, func(step string) v1host.Exchange { return s.resend(step, other, approve.X) })
			vcRefused(t, s, label, x, http.StatusOK, string(gateattest.CodePreconditionFailed), string(gateattest.ReasonEpochSettled), "")
		})
		if !bytes.Equal(x.Request, approve.X.Request) {
			t.Fatalf("%s: the request is not the reviewer's exact bytes", label)
		}
		for _, leak := range []struct {
			what string
			data []byte
		}{{"the original result", approve.X.Result}, {"the reviewer's observation key", []byte(approve.Result.Observation.Key)}} {
			if bytes.Contains(x.Response, leak.data) {
				t.Fatalf("%s: the refusal discloses %s", label, leak.what)
			}
		}
		requireReadOnly(t, label, fx.releasedExchange(t, rec, c, label, mark, x))
		if vcReceipt(t, s, label+"/receipt-after", other.Principal, gateattest.Method, approve.Key) != nil {
			t.Fatalf("%s: the refusal left a receipt in the second reviewer's scope", label)
		}
		vcReplayColdReceipt(t, s, label+"/reviewer-receipt", approve.X.Principal, approve)
	})

	c.Step("readback", func(t *testing.T) {
		after := vcReplayColdRead(t, s, fx, "readback", rel, proof, approve, ci)
		var changed []string
		for _, part := range []struct {
			name          string
			before, after any
		}{
			{"sealed instance", decided.Sealed, after.Sealed},
			{"attestation records", decided.Records, after.Records},
			{"presence challenge", decided.Challenge, after.Challenge},
			{"reviewer's receipt", decided.Approve, after.Approve},
			{"CI's receipt", decided.CI, after.CI},
		} {
			// Structural equality: a receipt of a pending observation holds a
			// zero changeset, which has no JSON encoding.
			if !reflect.DeepEqual(part.before, part.after) {
				changed = append(changed, part.name)
			}
		}
		if len(changed) != 0 {
			t.Fatalf("readback: since the decision readback the replays and the cold reopen changed the %s", strings.Join(changed, ", "))
		}
		reviewer := fx.Host.Credential(vcRoleReviewer)
		var gateX, releaseX v1host.Exchange
		s.zeroAround(t, "readback/public", func() {
			gateX = vcSend(t, s, "readback/gate-get", func(step string) v1host.Exchange {
				return s.call(step, reviewer, "bead.get", map[string]any{"id": map[string]any{"id": rel.Gate}}, s.project())
			})
			releaseX = vcSend(t, s, "readback/release-get", func(step string) v1host.Exchange {
				return s.call(step, reviewer, "bead.get", map[string]any{"id": map[string]any{"id": rel.Subject}}, s.project())
			})
		})
		v1host.RequireOK(t, gateX)
		v1host.RequireOK(t, releaseX)
		var gate, release beadGetResult
		decodeResult(t, gateX, &gate)
		decodeResult(t, releaseX, &release)
		g, r := gate.Bead, release.Bead
		if g.ID != rel.Gate || g.Type != edition2.V1ReviewType || g.Status != gateattest.StatusAccepted || g.Project != vcProject ||
			g.Fields["title"] != vcGateTitle(rel.Subject) || !vcRevisionIs(ci.Result.Revision, g.Revision) {
			t.Fatalf("readback: public gate id match %t type %q status %q project %q title %v revision %d; want the review gate accepted at %s",
				g.ID == rel.Gate, g.Type, g.Status, g.Project, g.Fields["title"], g.Revision, ci.Result.Revision)
		}
		if r.ID != rel.Subject || r.Type != edition2.V1ReleaseType || r.Status != "staged" || r.Project != vcProject || r.Revision != rel.Revision {
			t.Fatalf("readback: public release id match %t type %q status %q project %q revision %d; want the release still staged at %d",
				r.ID == rel.Subject, r.Type, r.Status, r.Project, r.Revision, rel.Revision)
		}
		c.Note("attest-replay-readback", map[string]any{"gateStatus": g.Status, "gateRevision": g.Revision, "releaseStatus": r.Status,
			"releaseRevision": r.Revision, "decisionGeneration": after.Records.Decision.Generation, "tallyGeneration": after.Records.Tally.Generation,
			"challengeGeneration": after.Challenge.Generation, "consumptionPresent": after.Records.Consumption.Present()})
	})

	c.Step("evidence", func(t *testing.T) {
		if got := checkReplayEvidence(t, rec, c.ID()); got != 6 {
			t.Fatalf("wire.jsonl holds %d replays for %s, want 6 (two before the reopen, two after it, two with re-issued credentials)", got, c.ID())
		}
		windows := 0
		for _, l := range readJSONL[map[string]json.RawMessage](t, rec, vcTraceWindowsFile) {
			var cell string
			if json.Unmarshal(l["cell"], &cell) == nil && cell == c.ID() {
				windows++
			}
		}
		if windows != 7 {
			t.Fatalf("%d trace windows recorded for %s, want 7 (six replays and the other actor's refusal)", windows, c.ID())
		}
	})
}

// vcReplayColdOriginal is one original gate.attest call of
// V-ATTEST-replay-cold: the role that sent it, its params as sent (with the
// humanPresence carrier of an approve), its idempotency key, its decoded
// result and the exchange whose exact request bytes every replay resends.
type vcReplayColdOriginal struct {
	Role   string
	Params map[string]any
	Key    string
	Result gateattest.AttestResult
	X      v1host.Exchange
}

// vcReplayColdReadback is the labelled readback V-ATTEST-replay-cold
// compares across the replays and the cold reopen: the sealed instance, the
// gate epoch's attestation records, the reviewer's consumed presence
// challenge, and the reviewer's and CI's receipts.
type vcReplayColdReadback struct {
	Sealed    gatestate.Instance        `json:"sealed"`
	Records   vcGateRecordSet           `json:"records"`
	Challenge vcChallengeRead           `json:"challenge"`
	Approve   *driver.IdempotencyRecord `json:"approveReceipt"`
	CI        *driver.IdempotencyRecord `json:"ciReceipt"`
}

// vcReplayColdResend resends the exact request bytes of o (s.resend: the same
// JSON-RPC id, key and payload) as cred between two digests, retrying a
// transient unavailability (the host client's classified resend, each transient attempt a zero write),
// and requires a byte-identical zero-write replay (v1host.RequireReplay: the
// original response with ,"_meta":{"replayed":true} before the final brace,
// equal result bytes, no store change). The replayed result decodes to
// exactly the original result. The response was released through the owner
// fence with no store write or floor call in its release window, and the
// request made store reads only. It records a note and returns the replay.
func vcReplayColdResend(t *testing.T, s session, fx *vcFullHost, rec *v1host.Recorder, label string, cred *v1host.Credential, o vcReplayColdOriginal) v1host.Exchange {
	t.Helper()
	mark := fx.Trace().Mark()
	before := s.digest(t, label, "before")
	x := vcSend(t, s, label, func(step string) v1host.Exchange { return s.resend(step, cred, o.X) })
	after := s.digest(t, label, "after")
	v1host.RequireReplay(t, label, o.X, x, before, after)
	got, err := gateattest.DecodeResult(x.Result)
	if err != nil {
		t.Fatalf("%s: replayed gate.attest result (seq %d): %v", label, x.Seq, err)
	}
	if !jsonEqual(t, got, o.Result) {
		t.Fatalf("%s: the replayed result %+v is not the original result %+v", label, got, o.Result)
	}
	requireReadOnly(t, label, fx.releasedExchange(t, rec, s.c, label, mark, x))
	s.c.Note("attest-replay", map[string]any{"step": label, "role": o.Role, "statement": o.Result.Observation.Statement,
		"status": got.Status, "revision": got.Revision, "head": after.Head, "originalSeq": o.X.Seq, "replaySeq": x.Seq,
		"credentialSHA256": x.CredentialSHA256, "resultSHA256": vcSHA256(x.Result), "originalResponseSHA256": vcSHA256(o.X.Response),
		"replayResponseSHA256": vcSHA256(x.Response)})
	return x
}

// vcReplayColdRequestHash is the receipt request hash of params
// (gateattest.RequestHash: humanPresence and _meta are not part of it).
func vcReplayColdRequestHash(t *testing.T, label string, params map[string]any) string {
	t.Helper()
	raw, err := json.Marshal(params)
	if err != nil {
		t.Fatalf("%s: encode the request params: %v", label, err)
	}
	hash, err := gateattest.RequestHash(raw)
	if err != nil {
		t.Fatalf("%s: request hash: %v", label, err)
	}
	return hash
}

// vcReplayColdReceipt is the labelled readback of o's idempotency receipt in
// by's receipt scope (vcReceipt). It requires the final receipt of exactly
// o's request: the request hash of o's params, the commit at o's result
// revision holding one result for the gate whose record is o's exact result
// bytes (what every replay answers, writer.go:1090-1095 and :264-273), and
// either the decision commit by by patching only the gate (o settled the
// epoch) or no log entry at all (o was a pending observation, a CommitNoop
// receipt; internal/storage/driver/driver.go:547-564).
func vcReplayColdReceipt(t *testing.T, s session, label string, by model.PrincipalRef, o vcReplayColdOriginal) *driver.IdempotencyRecord {
	t.Helper()
	hash := vcReplayColdRequestHash(t, label, o.Params)
	r := vcReceipt(t, s, label, by, gateattest.Method, o.Key)
	if r == nil {
		t.Fatalf("%s: no %s receipt of %s:%s under the original key", label, gateattest.Method, by.Kind, by.ID)
	}
	var p []string
	if r.ResponsePending || r.RequestHash != hash {
		p = append(p, fmt.Sprintf("pending %t, request hash match %t", r.ResponsePending, r.RequestHash == hash))
	}
	switch commit := r.Commit; {
	case commit.Revision.String() != o.Result.Revision.String() || len(commit.Results) != 1:
		p = append(p, fmt.Sprintf("commit at %s with %d results, want one result at %s", commit.Revision, len(commit.Results), o.Result.Revision))
	case commit.Results[0].Ref.ID != o.Result.Gate.ID || !bytes.Equal(commit.Results[0].Record, o.X.Result):
		p = append(p, "the receipt's result is not the original result bytes for the gate")
	}
	cs := r.Changeset
	if d := o.Result.Decision; d != nil {
		if cs.Kind != model.ChangesetWrite || cs.Revision.String() != d.Revision.String() || cs.Principal.Kind != by.Kind || cs.Principal.ID != by.ID ||
			len(cs.Changes) != 1 || cs.Changes[0].Ref.ID != o.Result.Gate.ID || cs.Changes[0].Op != model.OpPatch {
			p = append(p, fmt.Sprintf("changeset %q at %s by %s:%s with %d changes, want the decision commit by %s:%s patching only the gate",
				cs.Kind, cs.Revision, cs.Principal.Kind, cs.Principal.ID, len(cs.Changes), by.Kind, by.ID))
		}
	} else if cs.Kind != "" || len(cs.Changes) != 0 {
		p = append(p, fmt.Sprintf("changeset %q with %d changes, want no log entry (a no-op receipt)", cs.Kind, len(cs.Changes)))
	}
	if len(p) != 0 {
		t.Fatalf("%s: %s receipt of %s:%s: %s", label, gateattest.Method, by.Kind, by.ID, strings.Join(p, "; "))
	}
	return r
}

// vcReplayColdRead is the labelled readback of V-ATTEST-replay-cold's decided
// gate through the checkpoint plane and the receipt scopes. It requires the
// sealed instance of rel (vcSealed, vcRequireSealed) and the terminal
// decision the cell reached:
//
//   - the settled tally of exactly two observations at generation 2: the
//     reviewer's approve then CI's ci_pass, under the observation keys the
//     original results name, counting human_approval and verification under
//     their own actor keys (self collapse), submitted at the instants the
//     results report; CI's carries no presence and its own receipt and
//     request hash;
//   - CI's exclusive-group claim (ci_result, ci_pass) and no other;
//   - the decision at generation 1 under the key the CI result names:
//     success by authorize_release, pending to accepted at the CI result's
//     revision and instant, settled by CI's receipt, both observations live,
//     human_approval and verification satisfied by one key each, veto
//     unsatisfied;
//   - no deploy consumption: the decision is unused;
//   - the reviewer's challenge consumed once by that approve
//     (vcRequireProofConsumed);
//   - both receipts (vcReplayColdReceipt).
//
// The leaf ids and minimums are the edition-2 deploy_review's
// (/tmp/v1vc-notes/attest.md section 4), served by the attest Policies
// adapter at the sealed digest.
func vcReplayColdRead(t *testing.T, s session, fx *vcFullHost, label string, rel vcReleased, proof vcProof, approve, ci vcReplayColdOriginal) vcReplayColdReadback {
	t.Helper()
	sealed := vcSealed(t, s, label+"/sealed", rel.Gate)
	vcRequireSealed(t, fx, label+"/sealed", sealed, rel)
	reviewer, verifier := fx.Host.Principal(approve.Role), fx.Host.Principal(ci.Role)
	reviewerKey, ciKey := vcActorKey(t, reviewer), vcActorKey(t, verifier)
	r := vcGateRecords(t, s, label+"/records", sealed, vcSealedEpoch)
	var p []string
	if !r.Tally.Present() || r.Tally.Generation != 2 || !r.Tally.Value.Settled {
		p = append(p, fmt.Sprintf("tally at generation %d (settled %t), want the settled tally of both observations at generation 2",
			r.Tally.Generation, r.Tally.Present() && r.Tally.Value.Settled))
	}
	obsApprove, haveApprove := r.Observation(reviewerKey, gateattest.StatementApprove)
	obsCI, haveCI := r.Observation(ciKey, gateattest.StatementCIPass)
	switch {
	case len(r.Observations) != 2 || !haveApprove || !haveCI:
		p = append(p, fmt.Sprintf("%d observations (the reviewer's approve %t, CI's ci_pass %t), want exactly those two",
			len(r.Observations), haveApprove, haveCI))
	case r.Observations[0].Key != approve.Result.Observation.Key || r.Observations[1].Key != ci.Result.Observation.Key:
		p = append(p, "the recorded observations are not, in submission order, the observations the original results name")
	}
	if haveApprove && (!slices.Equal(obsApprove.Leaves, []gateattest.Counted{{Leaf: gateattest.LeafHumanApproval, CountKey: reviewerKey}}) ||
		obsApprove.Adverse || !obsApprove.SubmittedAt.Equal(approve.Result.Observation.SubmittedAt)) {
		p = append(p, fmt.Sprintf("the reviewer's observation counts %v (adverse %t) submitted at %s, want human_approval under %s at %s",
			obsApprove.Leaves, obsApprove.Adverse, obsApprove.SubmittedAt, reviewerKey, approve.Result.Observation.SubmittedAt))
	}
	ciReceipt := gateattest.ReceiptRef{Method: gateattest.Method, PrincipalKey: ciKey, IdempotencyKey: ci.Key}
	if haveCI && (!slices.Equal(obsCI.Leaves, []gateattest.Counted{{Leaf: gateattest.LeafVerification, CountKey: ciKey}}) ||
		obsCI.Adverse || obsCI.Presence != nil || obsCI.Receipt != ciReceipt || obsCI.RequestHash != vcReplayColdRequestHash(t, label, ci.Params) ||
		!obsCI.SubmittedAt.Equal(ci.Result.Observation.SubmittedAt)) {
		p = append(p, fmt.Sprintf("CI's observation counts %v (adverse %t, presence %t) under receipt %+v submitted at %s, want verification under %s by its own ci_pass call",
			obsCI.Leaves, obsCI.Adverse, obsCI.Presence != nil, obsCI.Receipt, obsCI.SubmittedAt, ciKey))
	}
	if len(r.Groups) != 1 || r.Groups[0].Value.ActorKey != ciKey || r.Groups[0].Value.Statement != gateattest.StatementCIPass {
		p = append(p, fmt.Sprintf("%d exclusive-group claims, want only CI's %s claim of %s", len(r.Groups), gateattest.GroupCIResult, gateattest.StatementCIPass))
	}
	switch d, rd := r.Decision.Value, ci.Result.Decision; {
	case !r.Decision.Present() || rd == nil:
		p = append(p, "no sealed decision")
	default:
		if r.Decision.Key != rd.Key || d.Outcome != gateattest.OutcomeSuccess || d.GateAction != gateattest.ActionAuthorizeRelease ||
			d.FromStatus != gateattest.StatusPending || d.ToStatus != gateattest.StatusAccepted || d.Revision.String() != rd.Revision.String() ||
			!d.DecidedAt.Equal(rd.DecidedAt) || d.Receipt != ciReceipt {
			p = append(p, fmt.Sprintf("decision %s by %s (%s to %s) at %s, receipt %+v; want the success the CI result names at %s",
				d.Outcome, d.GateAction, d.FromStatus, d.ToStatus, d.Revision, d.Receipt, rd.Revision))
		}
		if len(d.Observations) != 2 || !d.Observations[0].Live || !d.Observations[1].Live {
			p = append(p, fmt.Sprintf("the decision counts %d observations, want both live", len(d.Observations)))
		}
		for _, want := range []gateattest.LeafResult{
			{ID: gateattest.LeafHumanApproval, Min: 1, Count: 1, Satisfied: true, Keys: []string{reviewerKey}},
			{ID: gateattest.LeafVerification, Min: 1, Count: 1, Satisfied: true, Keys: []string{ciKey}},
			{ID: gateattest.LeafVeto, Min: 1, Count: 0, Satisfied: false, Keys: []string{}},
		} {
			if got, ok := r.DecisionLeaf(want.ID); !ok || !jsonEqual(t, got, want) {
				p = append(p, fmt.Sprintf("decision leaf %s is %+v (present %t), want %+v", want.ID, got, ok, want))
			}
		}
	}
	if r.Consumption.Present() {
		p = append(p, "the decision is consumed, but no deploy ran in this cell")
	}
	if len(p) != 0 {
		t.Fatalf("%s: decision readback of gate %s: %s", label, rel.Gate, strings.Join(p, "; "))
	}
	ch := vcChallenge(t, s, label+"/challenge", proof.ChallengeID)
	vcRequireProofConsumed(t, label+"/proof", obsApprove, ch, proof)
	return vcReplayColdReadback{
		Sealed: sealed, Records: r, Challenge: ch,
		Approve: vcReplayColdReceipt(t, s, label+"/receipt-"+approve.Role, reviewer, approve),
		CI:      vcReplayColdReceipt(t, s, label+"/receipt-"+ci.Role, verifier, ci),
	}
}
