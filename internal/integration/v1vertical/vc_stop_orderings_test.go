package v1vertical_test

// V-STOP-orderings-protected (brief 80 item 6; matrix clause C19): stage a
// frame and a protected commit before a keyed stop, establish both
// orderings, and check actual egress, zero per-frame database writes and
// durable stop and replay readback, on the full Profile I host with
// gate.attest composed (vcOptions.Attest, the brief 70 adapters).
//
// The expectations follow the owner and fence at the fence review fixes
// (f48a0e4e3), the behaviour the cell will run against; every API the cell
// uses exists at the integration head. Line references "@f48" are
// `git show f48a0e4e3:<path>`; the others are at the integration head.
//
// TEST-ONLY SIMPLIFICATION (the hold point of the protected commit). A
// protected write cannot be held inside its native pre-COMMIT boundary
// while a stop publishes, on either engine: the gate.attest writer takes
// Lock and Head before it stages and commits (gateattest/writer.go:845,852,
// 1114,1124) and the stop's journal publication takes Head too
// (owner/journal.go:355-385 @f48); Head is the SQLite head file lock and the
// PostgreSQL meta row FOR UPDATE. A commit paused at its pre-COMMIT check
// would hold Head, the stop would wait for it, and that commit would be
// entirely earlier than the stop (publication/commit.go:16-24). The deepest
// sound hold is therefore at the attest's store Write, keyed to the request
// nonce the owner's Hooks.AfterAdmission reports (fx.admission.set) and
// held by a cell-local store wrapper (vcOptions.WrapStore, vcStopHoldStore):
// the request is authenticated, admitted and dispatched, the writer has
// planned completely (caller, presence plan, authority decision, lock set;
// writer.go:196-216,823-828) and its write transaction is open, but it holds
// no lock and no Head. The same hold proves F5 ordering (b) for bead.create
// (internal/integration/v1fence/order_test.go:316-381 @f48). The cell
// records the label as note "v-stop-hold-point".
//
// What the cell asserts (f48a0e4e3 semantics):
//
//  1. Admitted first (steps attest-held, stop-reviewer, commit-refused,
//     nothing-published). The reviewer's step-up proof is bound to the exact
//     gate.attest approve on gate G1; the approve is held at its open write
//     transaction; the reviewer's own identity.stop publishes the keyed stop
//     on a separate connection (deny_installed, floor append, owner.confirm,
//     the stopper's own status frame); on release the owner's native
//     pre-COMMIT check (serveRPC binds checkCommit, release.go:255 @f48)
//     refuses the commit: fence commit_refused "stopped" for the request
//     (publication/commit.go:31-66 @f48), which the handler answers as a
//     typed unauthenticated (refusal.go:24-44 @f48). That buffered answer
//     never reaches the socket: the release re-admits the bearer before
//     staging (releaseFrame, release.go:324-336 @f48; readmit,
//     session.go:351-397 @f48): owner auth_refused (provider.go:32 @f48) and
//     credential_refused "stopped", HTTP 401 unauthenticated with
//     WWW-Authenticate: Bearer and an id-null transport envelope
//     (refuse, release.go:478-498 @f48), nothing staged for the request and
//     none of the buffered response headers (httpjson's
//     X-Content-Type-Options) on the socket. The digest is checkpoint-only:
//     the owner journal key alone moved, by the stop and its confirmation;
//     no receipt, no gate record, the challenge still confirmed at
//     generation 2, G1 still pending; the stop is durable in the journal and
//     installed in the fence.
//  2. Admitted before the stop (receipt-admitted). CI's terminal ci_pass on
//     gate G2 commits and its receipt frame is paused after admission
//     (publication Hooks.Admitted, fence.go:1076 @f48); CI's own stop
//     publishes; on release the exact admitted bytes reach the same
//     connection: an admitted frame is never rechecked against the stop set
//     (WriteContext, fence.go:1132-1173 @f48).
//  3. Watch frames (watch-admitted, watch-staged). A reviewer2 watch frame
//     paused after admission is delivered with its exact bytes and
//     sequence, then the stream ends attributed to the stop; a frame of a
//     reissued reviewer2 credential paused after staging and before
//     admission is refused at admission (admit_refused "stopped",
//     fence.go:1022-1091 @f48) with zero bytes and the stream ends
//     (watch.go:885-955,762-796 @f48; F5 order_test.go:227-283 @f48).
//  4. Retry on a fresh connection (fresh-connection): every stopped
//     credential is refused HTTP 401 unauthenticated at transport admission
//     (auth_refused, no dispatch) or at the watch attach (watch.go:713 @f48),
//     on a new TCP connection, with zero writes.
//  5. Zero per-frame database writes (frame-writes) with the fence
//     instruments: the counting store, the floor client and the fence report
//     into one publication.Recorder (vcOptions.CountStore). The attribution
//     rule is vcStopWriteRule. The stop's journal commit runs on
//     publicationContext (journal.go:633-635 @f48), which keeps the caller's
//     request attribution (contextFor, journal.go:599-611 @f48), so its
//     write_open usually carries the stop's request nonce; the rule also
//     admits an empty one there. The floor sender's owner.confirm runs on the
//     owner lifetime context (stop.go:473-479,593-695 @f48) and carries no
//     request id at all, so it is attributed by kind and by its position
//     inside the stop's own segment, which lies inside the frame's paused
//     segment. Unpaused controls: each stopper's status frame and each watch
//     snapshot frame have no store write and no floor call in their windows
//     (vcFullHost.releaseWindow).
//  6. Cold reopen (cold-reopen, reopen-readback): fx.Host.Reopen; every
//     durable stop is re-installed (deny_installed before term_opened of the
//     next term, fence.go:608-663 @f48); the journal keeps the stops byte for
//     byte and records the close and the next start (+2); the stopped
//     credentials are still refused (401, auth_refused); the stop status read
//     by each status secret replays (POST owner.StopStatusPath,
//     stop.go:705-737 @f48) with no write and no floor call; an unstopped
//     credential (the author's, never reissued) still reads G1 on the same
//     fresh connection; the refused attest still left nothing; and a freshly
//     issued CI credential replays the receipt admitted before the stop with
//     its exact bytes.
//
// Adapter-dependent (internal/server/v1attestcompose, brief 70; COMPOSITION
// section 6): the gate.attest route at all; the writer's store being the
// host binding's store (authzrpc/attest_extension.go:72); the Fence port's
// commit gate intent {Keys, Request: RequestFrom(ctx), Method: gate.attest}
// (commit_begin and committed of CI's terminal attest, and no gate.attest
// commit_begin when the request's own check refuses first); the Presence
// port consuming the proof only inside the refused transaction (challenge
// unconsumed); the Principals port resolving CI's reissued credential for
// the replay.
//
// Every status secret is registered with the recorder's redactor before
// the request that carries it (COMPOSITION section 4, "Stop status
// secrets"); no note or evidence line carries a secret.

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptrace"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/authorityfloor"
	"github.com/buildbetter-app/plugs/internal/core/gateattest"
	"github.com/buildbetter-app/plugs/internal/core/gatestate"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/presence"
	"github.com/buildbetter-app/plugs/internal/core/publication"
	"github.com/buildbetter-app/plugs/internal/integration/v1host"
	"github.com/buildbetter-app/plugs/internal/server/owner"
	"github.com/buildbetter-app/plugs/internal/server/v1compose"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// Names this cell reads or writes. credential_refused is the owner's trace
// kind of a frame never staged because the re-admission of its request's
// bearer failed (owner.EventCredentialRefused, session.go:51 @f48); it has
// no exported constant at the integration head. write_paused and
// write_resumed are this cell's TEST-ONLY store marks around the held write
// transaction; they are not store writes (vcWriteKinds).
const (
	vcStopCredentialRefused = "credential_refused"
	vcStopWritePaused       = "write_paused"
	vcStopWriteResumed      = "write_resumed"
	// vcStopJournalKey is the owner journal's host-owned checkpoint key:
	// recordKind "plug.v1.owner" plus the installation (journal.go:21,213).
	vcStopJournalKey = "plug.v1.owner/" + vcInstallation
	// The owner journal's control publications: the floor confirmation of a
	// stop (stop.go:664 @f48) and the term start (journal.go:645-689 @f48).
	vcStopConfirmMethod = "owner.confirm"
	vcStopStartMethod   = "owner.start"
	// vcStopEvidence is this cell's own evidence file.
	vcStopEvidence = "stop-orderings.jsonl"
)

// vcStopWriteRule is the attribution rule of the zero per-frame database
// write check; it is recorded with the evidence.
const vcStopWriteRule = "Inside the release window of a frame paused while a keyed stop published ([stage, write_end] for a frame " +
	"paused after admission, [stage, admit_refused] for one paused after staging), every store write and every floor call must " +
	"belong to that stop and lie inside the frame's paused segment ((admit, write_begin), or (stage, admit_refused)): a " +
	"write_open between the stop's owner dispatch and its identity.stop committed event whose request id is the stop's own or " +
	"empty (the stop's journal commit, published on the owner's publication context), a write_open between the stop's floor " +
	"append and its owner.confirm committed event with no request id (the floor sender's confirmation runs on the owner " +
	"lifetime context, detached from every caller, so it is attributed by kind and position only), and the floor append of " +
	"the stop's own term and sequence. Exactly those two journal publications and that one append must be found there. Any " +
	"other store write or floor call in the window, and any store call carrying an rpc frame's own request id, fails it."

// vcRunStopOrderingsProtected is cell V-STOP-orderings-protected; see the
// file comment for the plan, the hold-point simplification, the f48a0e4e3
// semantics and the adapter dependencies.
func vcRunStopOrderingsProtected(t *testing.T, c *v1host.Cell, rec *v1host.Recorder, e v1host.Engine) {
	ctx, cancel := context.WithTimeout(context.Background(), cellTimeout)
	defer cancel()
	c.Declare("open", "releases", "g2-approve", "proof-held", "attest-held", "stop-reviewer", "commit-refused",
		"nothing-published", "receipt-admitted", "watch-admitted", "watch-staged", "fresh-connection", "frame-writes",
		"cold-reopen", "reopen-readback", "evidence")
	hold := &vcStopHold{}
	var (
		fx                              *vcFullHost
		s                               session
		start, term, markA              uint64
		author, reviewer, reviewer2, ci *v1host.Credential
		agent, reviewer2b               *v1host.Credential
		kR1, kCI, kR2, kR2b             publication.Key
		connA, connB, connS             *vcStopConn
		g1, g2                          vcReleased
		sealed1, sealed2                gatestate.Instance
		proofA                          vcProof
		keyA, sub1                      string
		paramsA                         map[string]any
		holdA                           *vcStopWriteHold
		doneA                           <-chan v1host.Exchange
		beforeA                         v1host.StoreDigest
		gensA                           map[string]uint64
		journalA                        vcStopJournal
		statsA                          publication.Stats
		xA, xB                          v1host.Exchange
		stA, stB, stC, stD              vcStopped
		infoB, infoW1, infoW2           publication.FrameInfo
	)

	c.Step("open", func(t *testing.T) {
		fx, s = openVCFullHost(ctx, t, c, rec, e, vcOptions{Attest: true, CountStore: true, WrapStore: hold.wrap})
		// Registered after the host's close, so they run first: no held write
		// or paused frame can outlive the cell and block the host's close.
		c.T().Cleanup(hold.releaseAll)
		c.T().Cleanup(func() {
			fx.admission.set(nil)
			fx.frames.set(nil, nil)
		})
		if hold.stores.Load() < 1 {
			t.Fatal("the cell's write hold did not wrap the store the full host writes through")
		}
		app := fx.App()
		status := app.Fence().Status()
		if app.Profile() != v1compose.ProfileI || app.Layer().Layer.Digest != v1compose.V1ExtensionLayerDigest || !app.Fence().Serving() ||
			status.Term == 0 || status.Denied != 0 {
			t.Fatalf("full host: profile %q layer %s serving %t term %d denied %d", app.Profile(), app.Layer().Layer.Digest,
				app.Fence().Serving(), status.Term, status.Denied)
		}
		term, start = status.Term, fx.trace.Mark()
		author, reviewer, reviewer2 = fx.Host.Credential(vcRoleAuthor), fx.Host.Credential(vcRoleReviewer), fx.Host.Credential(vcRoleReviewer2)
		ci, agent = fx.Host.Credential(vcRoleCI), fx.Host.Credential(vcRoleAgent)
		for role, cred := range map[string]*v1host.Credential{vcRoleReviewer: reviewer, vcRoleReviewer2: reviewer2, vcRoleCI: ci} {
			if _, ok := fx.vcCredentialOf(role, cred); !ok {
				t.Fatalf("the fixture's current %s token is not the host credential, so its stop key is unknown", role)
			}
		}
		kR1, kCI, kR2 = fx.StopKey(vcRoleReviewer), fx.StopKey(vcRoleCI), fx.StopKey(vcRoleReviewer2)
		if kR1 == kCI || kR1 == kR2 || kCI == kR2 {
			t.Fatal("two fixture credentials share a stop key")
		}
		connA = vcStopNewConn(t, c, rec, fx.Host.URL(), "held-attest")
		connB = vcStopNewConn(t, c, rec, fx.Host.URL(), "admitted-receipt")
		connS = vcStopNewConn(t, c, rec, fx.Host.URL(), "stops")
		j := vcStopJournalRead(t, s, "open/journal")
		terms := j.State.Terms
		if len(j.State.Stops) != 0 || len(terms) == 0 || terms[len(terms)-1].Term != term || terms[len(terms)-1].closed() {
			t.Fatalf("owner journal at open: %d stops, terms %+v; want no stop and the open term %d last", len(j.State.Stops), terms, term)
		}
		c.Note("v-stop-open", map[string]any{"term": term, "layerDigest": app.Layer().Layer.Digest, "journalGeneration": j.Generation,
			"keys": map[string]publication.Key{vcRoleReviewer: kR1, vcRoleCI: kCI, vcRoleReviewer2: kR2}})
		c.Note("v-stop-hold-point", map[string]any{"label": "TEST-ONLY simplification: held before its locks, refused at the pre-COMMIT fence",
			"hold": "the reviewer's gate.attest is held inside its just-opened store write transaction (cell store wrapper on vcOptions.WrapStore), keyed to the request nonce reported by owner Hooks.AfterAdmission",
			"why":  "a hold inside the native pre-COMMIT boundary would hold Head; the stop's journal publication takes Head before it installs its deny, so such a commit is entirely earlier than the stop on both engines"})
	})

	c.Step("releases", func(t *testing.T) {
		g1 = vcRelease(t, s, fx, "release-held", 0xa1)
		sealed1 = vcSealed(t, s, "release-held/sealed", g1.Gate)
		vcRequireSealed(t, fx, "release-held/sealed", sealed1, g1)
		g2 = vcRelease(t, s, fx, "release-receipt", 0xb2)
		sealed2 = vcSealed(t, s, "release-receipt/sealed", g2.Gate)
		vcRequireSealed(t, fx, "release-receipt/sealed", sealed2, g2)
	})

	// Reviewer2's approve makes CI's later ci_pass on G2 terminal. Reviewer2
	// is stopped only after that decision (step watch-admitted).
	c.Step("g2-approve", func(t *testing.T) {
		params := vcAttestParams(g2.Gate, vcSealedEpoch, gateattest.StatementApprove)
		key := vcAttestKey(s, "g2-approve")
		proof := vcStepUp(t, s, fx, "g2-proof", vcRoleReviewer2, vcBindingFor(t, sealed2, params, key))
		vcAttestWrite(t, s, "g2-approve", reviewer2, vcWithPresence(params, proof.ChallengeID), key, false)
	})

	c.Step("proof-held", func(t *testing.T) {
		bound := vcAttestParams(g1.Gate, vcSealedEpoch, gateattest.StatementApprove)
		keyA = vcAttestKey(s, "attest-held")
		proofA = vcStepUp(t, s, fx, "proof-held", vcRoleReviewer, vcBindingFor(t, sealed1, bound, keyA))
		paramsA = vcWithPresence(bound, proofA.ChallengeID)
	})

	c.Step("attest-held", func(t *testing.T) {
		beforeA = s.digest(t, "attest-held", "before")
		gensA = vcStopGenerations(t, s, "attest-held/generations-before")
		journalA = vcStopJournalRead(t, s, "attest-held/journal-before")
		markA = fx.trace.Mark()
		for attempt := 1; ; attempt++ {
			step := vcStopAttempt("attest-held", attempt)
			armed := make(chan *vcStopWriteHold, 1)
			var fired atomic.Bool
			fx.admission.set(func(ctx context.Context, keys []publication.Key, methods []string) {
				if len(methods) != 1 || methods[0] != gateattest.Method || !vcStopOnlyKey(keys, kR1) || !fired.CompareAndSwap(false, true) {
					return
				}
				armed <- hold.arm(publication.RequestFrom(ctx))
			})
			done := vcStopGo(func() v1host.Exchange {
				return connA.client.Call(s.ctx, c, step, reviewer, gateattest.Method, paramsA, v1host.Meta{Project: s.h.Project(), IdempotencyKey: keyA})
			})
			w, early := vcStopAwaitHold(t, step, armed, done)
			fx.admission.set(nil)
			if w != nil {
				holdA, doneA = w, done
				break
			}
			// The request answered before its writer opened a transaction:
			// only a transient unavailability is retried, under the same key
			// and proof, after a zero-write check.
			if !v1host.ClassifyTransient(early).Retryable || attempt == v1host.DefaultTransientAttempts {
				t.Fatalf("%s: gate.attest answered HTTP %d %q before its write transaction opened; want it held at its write", step, early.HTTPStatus, early.ErrorCode)
			}
			v1host.RequireZeroWrite(t, step, beforeA, s.digest(t, step, "transient-after"))
			s.c.Note("held-request-transient-refusal", map[string]any{"step": step, "attempt": attempt, "code": early.ErrorCode, "httpStatus": early.HTTPStatus,
				"elapsed": early.Elapsed.String(), "classification": "v1host.ClassifyTransient: retryable", "client": "the cell's own connection client (no host resend policy)"})
			time.Sleep(time.Duration(attempt) * 50 * time.Millisecond)
		}
		statsA = fx.App().Fence().Stats()
		req := holdA.request
		events := fx.trace.Since(markA)
		dispatch, okD := vcStopFind(events, 0, vcStopMatch{source: owner.SourceOwner, kind: owner.EventDispatch, route: owner.RouteRPC, stream: req, method: gateattest.Method, key: kR1}.is)
		opened, okO := vcStopFind(events, dispatch.Seq, vcStopMatch{source: publication.SourceStore, kind: vcStoreWriteOpen, stream: req}.is)
		paused, okP := vcStopFind(events, opened.Seq, vcStopMatch{source: publication.SourceStore, kind: vcStopWritePaused, stream: req}.is)
		if !okD || !okO || !okP {
			t.Fatalf("held gate.attest %s: dispatch %t, write_open %t, write_paused %t in that order", req, okD, okO, okP)
		}
		for _, event := range events {
			if event.Source == publication.SourceFence && event.Stream == req {
				t.Fatalf("held gate.attest %s reached the fence (%s) before the stop", req, event.Kind)
			}
		}
		if r := vcReceipt(t, s, "attest-held/receipt", reviewer.Principal, gateattest.Method, keyA); r != nil {
			t.Fatal("the held gate.attest already has a receipt")
		}
		if ch := vcChallenge(t, s, "attest-held/challenge", proofA.ChallengeID); ch.Generation != 2 || ch.Challenge.State != presence.StateConfirmed || ch.Challenge.Consumption != nil {
			t.Fatalf("the held attest's proof is at generation %d in state %s, want confirmed at generation 2", ch.Generation, ch.Challenge.State)
		}
		c.Note("v-stop-held", map[string]any{"request": req, "connection": dispatch.Connection, "dispatchSeq": dispatch.Seq,
			"writeOpenSeq": opened.Seq, "writePausedSeq": paused.Seq, "challengeKey": presence.ChallengeKey(proofA.ChallengeID)})
	})

	c.Step("stop-reviewer", func(t *testing.T) {
		stA = vcStopSelf(t, s, fx, rec, connS, "stop-reviewer", vcRoleReviewer, reviewer, kR1, 1)
		if _, resumed := vcStopFind(fx.trace.Since(markA), 0, vcStopMatch{source: publication.SourceStore, kind: vcStopWriteResumed, stream: holdA.request}.is); resumed {
			t.Fatal("the held gate.attest resumed before the stop was durable")
		}
	})

	c.Step("commit-refused", func(t *testing.T) {
		holdA.open()
		xA = vcStopAwaitExchange(t, doneA, "attest-held")
		vcRefused(t, s, "commit-refused", xA, http.StatusUnauthorized, "unauthenticated", vcAnyDetail, vcAnyDetail)
		var envelope struct {
			ID json.RawMessage `json:"id"`
		}
		if err := json.Unmarshal(xA.Response, &envelope); err != nil || string(envelope.ID) != "null" {
			t.Fatalf("the refusal is not the id-null transport envelope (%v): id %s", err, envelope.ID)
		}
		trip := connA.last(t, "commit-refused")
		if trip.Status != http.StatusUnauthorized || trip.Header.Get("WWW-Authenticate") != "Bearer" || trip.Header.Get("X-Content-Type-Options") != "" {
			t.Fatalf("refusal headers: status %d, WWW-Authenticate %q, X-Content-Type-Options %q; want 401, Bearer and none of the buffered headers",
				trip.Status, trip.Header.Get("WWW-Authenticate"), trip.Header.Get("X-Content-Type-Options"))
		}
		req := holdA.request
		events := vcStopAwait(t, fx, markA, "credential_refused of the held gate.attest",
			vcStopMatch{source: owner.SourceOwner, kind: vcStopCredentialRefused, route: owner.RouteRPC, stream: req}.is)
		find := func(after uint64, m vcStopMatch) publication.Event {
			event, ok := vcStopFind(events, after, m.is)
			if !ok {
				t.Fatalf("held gate.attest %s: no %s %s after trace seq %d", req, m.source, m.kind, after)
			}
			return event
		}
		dispatch := find(0, vcStopMatch{source: owner.SourceOwner, kind: owner.EventDispatch, route: owner.RouteRPC, stream: req, method: gateattest.Method, key: kR1})
		opened := find(dispatch.Seq, vcStopMatch{source: publication.SourceStore, kind: vcStoreWriteOpen, stream: req})
		paused := find(opened.Seq, vcStopMatch{source: publication.SourceStore, kind: vcStopWritePaused, stream: req})
		resumed := find(stA.DenySeq, vcStopMatch{source: publication.SourceStore, kind: vcStopWriteResumed, stream: req})
		refused := find(resumed.Seq, vcStopMatch{source: publication.SourceFence, kind: publication.EventCommitRefused, stream: req, key: kR1, reason: "stopped"})
		auth := find(refused.Seq, vcStopMatch{source: owner.SourceOwner, kind: owner.EventAuthRefused, stream: stA.Status.StopID, key: kR1,
			term: stA.Status.Term, sequence: stA.Status.Sequence, reason: "stopped"})
		credRefused := find(auth.Seq, vcStopMatch{source: owner.SourceOwner, kind: vcStopCredentialRefused, route: owner.RouteRPC, stream: req,
			key: kR1, sequence: 1, reason: "stopped"})
		order := []uint64{dispatch.Seq, opened.Seq, paused.Seq, stA.DispatchSeq, stA.DenySeq, resumed.Seq, refused.Seq, auth.Seq, credRefused.Seq}
		if !slices.IsSorted(order) || refused.Method != "" || credRefused.Connection != dispatch.Connection {
			t.Fatalf("held gate.attest order %v (dispatch, write_open, write_paused, stop dispatch, deny_installed, write_resumed, commit_refused, auth_refused, credential_refused), refusal method %q, connection match %t",
				order, refused.Method, credRefused.Connection == dispatch.Connection)
		}
		opens, refusals := 0, 0
		for _, event := range events {
			switch {
			case event.Source == publication.SourceStore && event.Kind == vcStoreWriteOpen && event.Stream == req:
				opens++
			case event.Source == publication.SourceFence && event.Stream == req && event.Kind == publication.EventCommitRefused:
				refusals++
			case event.Source == publication.SourceFence && event.Stream == req:
				t.Fatalf("held gate.attest %s: fence %s; want only its commit refusal (nothing checked, committed, staged or written)", req, event.Kind)
			case event.Source == publication.SourceFence && event.Kind == publication.EventCommitBegin && event.Method == gateattest.Method:
				t.Fatalf("a gate.attest commit gate was acquired (stream %s) after the held attest was released", event.Stream)
			}
		}
		if opens != 1 || refusals != 1 {
			t.Fatalf("held gate.attest %s: %d write transactions and %d commit refusals, want one of each (refused once, never restarted)", req, opens, refusals)
		}
		stats := fx.App().Fence().Stats()
		if stats.CommitRefusals != statsA.CommitRefusals+1 || stats.Denies != statsA.Denies+1 || stats.OutstandingFrames != 0 {
			t.Fatalf("fence stats %+v after %+v: want one commit refusal, one deny and no outstanding frame", stats, statsA)
		}
		rec.Append(vcStopEvidence, map[string]any{"cell": c.ID(), "kind": "commit-refused", "request": req, "stop": stA,
			"order": map[string]uint64{"dispatch": dispatch.Seq, "writeOpen": opened.Seq, "writePaused": paused.Seq, "stopDispatch": stA.DispatchSeq,
				"denyInstalled": stA.DenySeq, "writeResumed": resumed.Seq, "commitRefused": refused.Seq, "authRefused": auth.Seq, "credentialRefused": credRefused.Seq},
			"statsBefore": statsA, "statsAfter": stats, "responseSHA256": vcSHA256(xA.Response), "connection": trip,
			"events": vcStopRelated(events, req, stA)})
	})

	c.Step("nothing-published", func(t *testing.T) {
		after := s.digest(t, "nothing-published", "after")
		if rows := vcRequireCheckpointOnly(t, "nothing-published", beforeA, after); rows != 0 {
			t.Fatalf("the refused attest and the stop added %d checkpoint rows, want 0 (the journal changes in place)", rows)
		}
		vcStopOnlyJournalMoved(t, "nothing-published", gensA, vcStopGenerations(t, s, "nothing-published/generations-after"), 2)
		j := vcStopJournalRead(t, s, "nothing-published/journal")
		if j.Generation != journalA.Generation+2 {
			t.Fatalf("journal generation %d -> %d, want +2 (the stop and its confirmation)", journalA.Generation, j.Generation)
		}
		vcStopRequireEntry(t, "nothing-published", j, stA)
		if r := vcReceipt(t, s, "nothing-published/receipt", reviewer.Principal, gateattest.Method, keyA); r != nil {
			t.Fatal("the refused gate.attest left a receipt")
		}
		records := vcGateRecords(t, s, "nothing-published/records", sealed1, vcSealedEpoch)
		if records.Tally.Present() || records.Decision.Present() || records.Consumption.Present() || len(records.Observations) != 0 || len(records.Groups) != 0 {
			t.Fatal("the refused gate.attest left gate records")
		}
		observation, err := gateattest.ObservationKey(v1host.NodeRef(g1.Gate), vcSealedEpoch, vcActorKey(t, reviewer.Principal), gateattest.StatementApprove)
		if err != nil {
			t.Fatal(err)
		}
		if cp := vcLoadCheckpoint(t, s, "nothing-published/observation", observation); cp.Generation != 0 {
			t.Fatalf("the reviewer's observation exists at generation %d", cp.Generation)
		}
		if ch := vcChallenge(t, s, "nothing-published/challenge", proofA.ChallengeID); ch.Generation != 2 || ch.Challenge.State != presence.StateConfirmed || ch.Challenge.Consumption != nil {
			t.Fatalf("the proof is at generation %d in state %s, want confirmed and unconsumed at generation 2", ch.Generation, ch.Challenge.State)
		}
		vcStopGatePending(t, s, "nothing-published/gate-get", s.h.Client(), author, g1.Gate)
		record, stopped := fx.App().Fence().Denied(kR1)
		if !stopped || !slices.Contains(fx.App().Fence().DeniedRecords(), record) || record.StopID != stA.Status.StopID {
			t.Fatal("the reviewer's stop is not installed in the fence")
		}
	})

	c.Step("receipt-admitted", func(t *testing.T) {
		params := vcAttestParams(g2.Gate, vcSealedEpoch, gateattest.StatementCIPass)
		key := vcAttestKey(s, "receipt-ci-pass")
		before := s.digest(t, "receipt-admitted", "before")
		journal0 := vcStopJournalRead(t, s, "receipt-admitted/journal-before")
		stats0 := fx.App().Fence().Stats()
		mark := fx.trace.Mark()
		var pause *vcStopPause
		var done <-chan v1host.Exchange
		for attempt := 1; ; attempt++ {
			step := vcStopAttempt("receipt-ci-pass", attempt)
			pause = vcStopNewPause(c, func(info publication.FrameInfo) bool {
				return info.Route == owner.RouteRPC && vcStopOnlyKey(info.Keys, kCI)
			})
			fx.frames.set(nil, pause.hook)
			done = vcStopGo(func() v1host.Exchange {
				return connB.client.Call(s.ctx, c, step, ci, gateattest.Method, params, v1host.Meta{Project: s.h.Project(), IdempotencyKey: key})
			})
			var early v1host.Exchange
			reached := false
			select {
			case infoB = <-pause.reached:
				reached = true
			case early = <-done:
			case <-time.After(time.Minute):
				t.Fatalf("%s: CI's gate.attest neither reached the release fence nor answered", step)
			}
			fx.frames.set(nil, nil)
			if reached {
				receipt := vcReceipt(t, s, step+"/receipt", ci.Principal, gateattest.Method, key)
				if receipt != nil && !receipt.ResponsePending {
					break
				}
				// The paused frame is not the receipt of a commit (for example a
				// retryable authz_unavailable before the write): release it.
				pause.open()
				early = vcStopAwaitExchange(t, done, step)
			}
			if !v1host.ClassifyTransient(early).Retryable || attempt == v1host.DefaultTransientAttempts {
				t.Fatalf("%s: CI's gate.attest answered HTTP %d %q without a committed receipt", step, early.HTTPStatus, early.ErrorCode)
			}
			v1host.RequireZeroWrite(t, step, before, s.digest(t, step, "transient-after"))
			s.c.Note("held-request-transient-refusal", map[string]any{"step": step, "attempt": attempt, "code": early.ErrorCode, "httpStatus": early.HTTPStatus,
				"elapsed": early.Elapsed.String(), "classification": "v1host.ClassifyTransient: retryable", "client": "the cell's own connection client (no host resend policy)"})
			time.Sleep(time.Duration(attempt) * 50 * time.Millisecond)
		}
		req := infoB.Stream
		events := fx.trace.Since(mark)
		find := func(after uint64, m vcStopMatch) publication.Event {
			event, ok := vcStopFind(events, after, m.is)
			if !ok {
				t.Fatalf("CI's receipt %s: no %s %s after trace seq %d", req, m.source, m.kind, after)
			}
			return event
		}
		dispatch := find(0, vcStopMatch{source: owner.SourceOwner, kind: owner.EventDispatch, route: owner.RouteRPC, stream: req, method: gateattest.Method, key: kCI})
		checked := find(dispatch.Seq, vcStopMatch{source: publication.SourceFence, kind: publication.EventCommitChecked, stream: req, key: kCI})
		// commit_begin and committed of the gate.attest commit gate name the
		// request (adapter-dependent: COMPOSITION section 6, Fence).
		begun := find(checked.Seq, vcStopMatch{source: publication.SourceFence, kind: publication.EventCommitBegin, stream: req, method: gateattest.Method})
		committed := find(begun.Seq, vcStopMatch{source: publication.SourceFence, kind: publication.EventCommitted, stream: req, method: gateattest.Method})
		staged := find(committed.Seq, vcStopMatch{source: publication.SourceFence, kind: publication.EventStage, route: owner.RouteRPC, stream: req, sequence: 1, key: kCI})
		admitted := find(staged.Seq, vcStopMatch{source: publication.SourceFence, kind: publication.EventAdmit, route: owner.RouteRPC, stream: req, sequence: 1, key: kCI})
		if staged.Digest != infoB.Digest || infoB.Sequence != 1 || infoB.Connection != dispatch.Connection {
			t.Fatalf("CI's paused frame: digest match %t, sequence %d, connection match %t", staged.Digest == infoB.Digest, infoB.Sequence, infoB.Connection == dispatch.Connection)
		}
		stB = vcStopSelf(t, s, fx, rec, connS, "stop-ci", vcRoleCI, ci, kCI, 2)
		vcStopRelease(t, "receipt-admitted", pause, infoB)
		xB = vcStopAwaitExchange(t, done, "receipt-ci-pass")
		v1host.RequireOK(t, xB)
		if xB.Replayed || vcSHA256(xB.Response) != infoB.Digest || len(xB.Response) != infoB.Length {
			t.Fatalf("CI's receipt after the stop: replayed %t, digest match %t, %d bytes of %d", xB.Replayed, vcSHA256(xB.Response) == infoB.Digest, len(xB.Response), infoB.Length)
		}
		after := s.digest(t, "receipt-admitted", "after")
		v1host.RequireWrite(t, "receipt-admitted", before, after, v1host.WriteDelta{Head: 1, Receipts: 1})
		result, err := gateattest.DecodeResult(xB.Result)
		if err != nil {
			t.Fatalf("CI's receipt result: %v", err)
		}
		decisionKey, err := gateattest.DecisionKey(v1host.NodeRef(g2.Gate), vcSealedEpoch)
		if err != nil {
			t.Fatal(err)
		}
		observationKey, err := gateattest.ObservationKey(v1host.NodeRef(g2.Gate), vcSealedEpoch, vcActorKey(t, ci.Principal), gateattest.StatementCIPass)
		if err != nil {
			t.Fatal(err)
		}
		d := result.Decision
		if result.Gate.ID != g2.Gate || result.Epoch != vcSealedEpoch || result.Status != gateattest.StatusAccepted || !vcRevisionIs(result.Revision, after.Head) ||
			d == nil || d.Outcome != gateattest.OutcomeSuccess || d.Action != gateattest.ActionAuthorizeRelease || d.Key != decisionKey || !vcRevisionIs(d.Revision, after.Head) ||
			result.Observation.Statement != gateattest.StatementCIPass || result.Observation.Key != observationKey || result.Observation.Presence {
			t.Fatalf("CI's receipt: gate match %t status %s revision %s decision %+v observation %+v (head %d)", result.Gate.ID == g2.Gate,
				result.Status, result.Revision, d, result.Observation, after.Head)
		}
		events = vcStopAwait(t, fx, mark, "the write_end of CI's receipt",
			vcStopMatch{source: publication.SourceFence, kind: publication.EventWriteEnd, route: owner.RouteRPC, stream: req, sequence: 1}.is)
		begin := find(stB.ConfirmSeq, vcStopMatch{source: publication.SourceFence, kind: publication.EventWriteBegin, route: owner.RouteRPC, stream: req, sequence: 1})
		end := find(begin.Seq, vcStopMatch{source: publication.SourceFence, kind: publication.EventWriteEnd, route: owner.RouteRPC, stream: req, sequence: 1})
		if !slices.IsSorted([]uint64{admitted.Seq, stB.DispatchSeq, stB.DenySeq, begin.Seq, end.Seq}) || end.Error != "" || !begin.At.Before(infoB.Deadline) {
			t.Fatalf("CI's receipt order admit %d, stop dispatch %d, deny_installed %d, write_begin %d, write_end %d (error %q, began before the deadline %t)",
				admitted.Seq, stB.DispatchSeq, stB.DenySeq, begin.Seq, end.Seq, end.Error, begin.At.Before(infoB.Deadline))
		}
		if trip := connB.last(t, "receipt-admitted"); trip.Status != http.StatusOK || trip.Local == "" {
			t.Fatalf("CI's connection: status %d local %q", trip.Status, trip.Local)
		}
		j := vcStopJournalRead(t, s, "receipt-admitted/journal-after")
		if j.Generation != journal0.Generation+2 {
			t.Fatalf("journal generation %d -> %d, want +2", journal0.Generation, j.Generation)
		}
		vcStopRequireEntry(t, "receipt-admitted", j, stB)
		records := vcGateRecords(t, s, "receipt-admitted/records", sealed2, vcSealedEpoch)
		if !records.Decision.Present() || records.Decision.Value.Outcome != gateattest.OutcomeSuccess || len(records.Observations) != 2 {
			t.Fatalf("G2 decision present %t with %d observations, want the accepted decision over reviewer2's and CI's", records.Decision.Present(), len(records.Observations))
		}
		stats := fx.App().Fence().Stats()
		if stats.Denies != stats0.Denies+1 || stats.OutstandingFrames != 0 {
			t.Fatalf("fence stats %+v after %+v: want one deny and no outstanding frame", stats, stats0)
		}
		rec.Append(vcStopEvidence, map[string]any{"cell": c.ID(), "kind": "receipt-admitted", "frame": infoB, "stop": stB,
			"order": map[string]uint64{"dispatch": dispatch.Seq, "commitChecked": checked.Seq, "commitBegin": begun.Seq, "committed": committed.Seq,
				"stage": staged.Seq, "admit": admitted.Seq, "stopDispatch": stB.DispatchSeq, "denyInstalled": stB.DenySeq, "writeBegin": begin.Seq, "writeEnd": end.Seq},
			"responseSHA256": vcSHA256(xB.Response), "connection": connB.last(t, "receipt-admitted")})
	})

	c.Step("watch-admitted", func(t *testing.T) {
		stream, snapshot := vcStopOpenWatch(t, s, fx, rec, c, "watch-admitted", reviewer2)
		sub1 = snapshot.SubscriptionID
		pause := vcStopNewPause(c, func(info publication.FrameInfo) bool {
			return info.Route == owner.RouteWatch && info.Stream == sub1 && vcStopOnlyKey(info.Keys, kR2)
		})
		fx.frames.set(nil, pause.hook)
		mark := fx.trace.Mark()
		_, commit := vcWrite(t, s, "watch-admitted/create", agent, "bead.create", vcStopIssue("V-STOP watch frame admitted"), v1host.WriteDelta{Head: 1, Receipts: 1, Records: 1})
		issue := vcStopCreated(t, "watch-admitted/create", commit)
		infoW1 = pause.wait(t, "reviewer2's watch frame")
		fx.frames.set(nil, nil)
		attach, ok := vcStopFind(fx.trace.Since(start), 0, vcStopMatch{source: owner.SourceOwner, kind: owner.EventWatchAttach, route: owner.RouteWatch, stream: sub1, key: kR2}.is)
		if !ok || attach.Connection != infoW1.Connection {
			t.Fatalf("the paused watch frame is not on reviewer2's attached stream (attach %t)", ok)
		}
		before, gens := s.digest(t, "watch-admitted/stop", "before"), vcStopGenerations(t, s, "watch-admitted/generations-before")
		stC = vcStopSelf(t, s, fx, rec, connS, "stop-reviewer2", vcRoleReviewer2, reviewer2, kR2, 3)
		vcStopRelease(t, "watch-admitted", pause, infoW1)
		frame := vcNextFrame(s.ctx, t, stream, "watch-admitted/frame")
		// Paused and released frames write nothing, so the digest after the
		// release still shows only the stop's own journal publications.
		if rows := vcRequireCheckpointOnly(t, "watch-admitted/stop", before, s.digest(t, "watch-admitted/stop", "after")); rows != 0 {
			t.Fatalf("the stop added %d checkpoint rows", rows)
		}
		vcStopOnlyJournalMoved(t, "watch-admitted/stop", gens, vcStopGenerations(t, s, "watch-admitted/generations-after"), 2)
		line := append(append([]byte(nil), frame.Bytes...), '\n')
		if vcSHA256(line) != infoW1.Digest || len(line) != infoW1.Length || frame.Seq != infoW1.Sequence {
			t.Fatalf("watch frame after the stop: digest match %t, %d bytes of %d, client frame %d, fence sequence %d",
				vcSHA256(line) == infoW1.Digest, len(line), infoW1.Length, frame.Seq, infoW1.Sequence)
		}
		if !vcParseFrame(t, frame).deltaCarries(snapshot.Cursor, issue) {
			t.Fatalf("the delivered frame is not the delta of %s from the snapshot cursor", issue)
		}
		events := vcStopAwait(t, fx, mark, "the write_end of reviewer2's paused frame",
			vcStopMatch{source: publication.SourceFence, kind: publication.EventWriteEnd, route: owner.RouteWatch, stream: sub1, sequence: infoW1.Sequence}.is)
		frameEvent := func(kind string) publication.Event {
			event, ok := vcStopFind(events, 0, vcStopMatch{source: publication.SourceFence, kind: kind, route: owner.RouteWatch, stream: sub1, sequence: infoW1.Sequence}.is)
			if !ok {
				t.Fatalf("reviewer2's paused frame has no %s", kind)
			}
			return event
		}
		admitted, begin, end := frameEvent(publication.EventAdmit), frameEvent(publication.EventWriteBegin), frameEvent(publication.EventWriteEnd)
		if !slices.IsSorted([]uint64{admitted.Seq, stC.DispatchSeq, stC.DenySeq, begin.Seq, end.Seq}) || end.Error != "" || !begin.At.Before(infoW1.Deadline) {
			t.Fatalf("watch frame order admit %d, stop dispatch %d, deny_installed %d, write_begin %d, write_end %d (error %q)",
				admitted.Seq, stC.DispatchSeq, stC.DenySeq, begin.Seq, end.Seq, end.Error)
		}
		vcWrite(t, s, "watch-admitted/after-stop", agent, "bead.create", vcStopIssue("V-STOP after the reviewer2 stop"), v1host.WriteDelta{Head: 1, Receipts: 1, Records: 1})
		ended := vcStopRequireEnded(t, s, fx, stream, "watch-admitted/after-stop", sub1, kR2)
		rec.Append(vcStopEvidence, map[string]any{"cell": c.ID(), "kind": "watch-admitted", "frame": infoW1, "stop": stC, "issue": issue,
			"order": map[string]uint64{"attach": attach.Seq, "admit": admitted.Seq, "stopDispatch": stC.DispatchSeq, "denyInstalled": stC.DenySeq,
				"writeBegin": begin.Seq, "writeEnd": end.Seq}, "clientFrame": frame.Seq, "streamEnd": ended})
	})

	c.Step("watch-staged", func(t *testing.T) {
		before := s.digest(t, "watch-staged/reissue", "before")
		var err error
		reviewer2b, err = fx.Reissue(s.ctx, rec, vcRoleReviewer2, fx.clock.now().Add(v1host.CredentialLifetime))
		if err != nil {
			t.Fatalf("reissue reviewer2: %v", err)
		}
		vcRequireCheckpointOnly(t, "watch-staged/reissue", before, s.digest(t, "watch-staged/reissue", "after"))
		kR2b = fx.StopKey(vcRoleReviewer2)
		if kR2b == kR2 {
			t.Fatal("the reissued reviewer2 credential has the stopped key")
		}
		stream, snapshot := vcStopOpenWatch(t, s, fx, rec, c, "watch-staged", reviewer2b)
		sub2 := snapshot.SubscriptionID
		pause := vcStopNewPause(c, func(info publication.FrameInfo) bool {
			return info.Route == owner.RouteWatch && info.Stream == sub2 && vcStopOnlyKey(info.Keys, kR2b)
		})
		fx.frames.set(pause.hook, nil)
		mark := fx.trace.Mark()
		vcWrite(t, s, "watch-staged/create", agent, "bead.create", vcStopIssue("V-STOP watch frame staged"), v1host.WriteDelta{Head: 1, Receipts: 1, Records: 1})
		infoW2 = pause.wait(t, "the reissued reviewer2's staged watch frame")
		fx.frames.set(nil, nil)
		match := func(kind string) vcStopMatch {
			return vcStopMatch{source: publication.SourceFence, kind: kind, route: owner.RouteWatch, stream: sub2, sequence: infoW2.Sequence}
		}
		staged, ok := vcStopFind(fx.trace.Since(mark), 0, match(publication.EventStage).is)
		if !ok || staged.Digest != infoW2.Digest {
			t.Fatal("the staged watch frame has no stage event")
		}
		if _, admittedEarly := vcStopFind(fx.trace.Since(mark), 0, match(publication.EventAdmit).is); admittedEarly {
			t.Fatal("the staged watch frame was admitted before the stop")
		}
		before, gens := s.digest(t, "watch-staged/stop", "before"), vcStopGenerations(t, s, "watch-staged/generations-before")
		stD = vcStopSelf(t, s, fx, rec, connS, "stop-reviewer2-staged", vcRoleReviewer2, reviewer2b, kR2b, 4)
		if rows := vcRequireCheckpointOnly(t, "watch-staged/stop", before, s.digest(t, "watch-staged/stop", "after")); rows != 0 {
			t.Fatalf("the stop added %d checkpoint rows", rows)
		}
		vcStopOnlyJournalMoved(t, "watch-staged/stop", gens, vcStopGenerations(t, s, "watch-staged/generations-after"), 2)
		pause.open()
		ended := vcStopRequireEnded(t, s, fx, stream, "watch-staged/after-stop", sub2, kR2b)
		events := vcStopAwait(t, fx, mark, "the admission refusal of the staged watch frame", match(publication.EventAdmitRefused).is)
		refused, _ := vcStopFind(events, 0, match(publication.EventAdmitRefused).is)
		if refused.Error != "stopped" || !vcStopOnlyKey(refused.Keys, kR2b) || !slices.IsSorted([]uint64{staged.Seq, stD.DispatchSeq, stD.DenySeq, refused.Seq}) {
			t.Fatalf("staged watch frame: admit_refused %q at %d, stage %d, stop dispatch %d, deny_installed %d", refused.Error, refused.Seq, staged.Seq, stD.DispatchSeq, stD.DenySeq)
		}
		for _, kind := range []string{publication.EventAdmit, publication.EventWriteBegin, publication.EventWriteEnd} {
			if _, found := vcStopFind(events, 0, match(kind).is); found {
				t.Fatalf("the staged watch frame has a %s after the stop", kind)
			}
		}
		rec.Append(vcStopEvidence, map[string]any{"cell": c.ID(), "kind": "watch-staged", "frame": infoW2, "stop": stD,
			"order":     map[string]uint64{"stage": staged.Seq, "stopDispatch": stD.DispatchSeq, "denyInstalled": stD.DenySeq, "admitRefused": refused.Seq},
			"streamEnd": ended})
	})

	c.Step("fresh-connection", func(t *testing.T) {
		mark := fx.trace.Mark()
		var trips []map[string]any
		s.zeroAround(t, "fresh-connection", func() {
			for _, r := range []struct {
				label string
				st    vcStopped
				was   *vcStopConn
				cred  *v1host.Credential
				send  func(conn *vcStopConn, step string) v1host.Exchange
			}{
				{"fresh-reviewer", stA, connA, reviewer, func(conn *vcStopConn, step string) v1host.Exchange {
					return conn.client.Resend(s.ctx, c, step, reviewer, xA)
				}},
				{"fresh-ci", stB, connB, ci, func(conn *vcStopConn, step string) v1host.Exchange {
					return conn.client.Resend(s.ctx, c, step, ci, xB)
				}},
				{"fresh-reviewer2", stC, nil, reviewer2, func(conn *vcStopConn, step string) v1host.Exchange {
					return conn.client.Call(s.ctx, c, step, reviewer2, "event.subscribe", map[string]any{"filter": map[string]any{}}, v1host.Meta{})
				}},
				{"fresh-reviewer2-staged", stD, nil, reviewer2b, func(conn *vcStopConn, step string) v1host.Exchange {
					return conn.client.Call(s.ctx, c, step, reviewer2b, "event.subscribe", map[string]any{"filter": map[string]any{}}, v1host.Meta{})
				}},
			} {
				// Each attempt is the first request on a new connection. A
				// transient time-limit refusal is resent, as its exact
				// request bytes with the same credential, on another new
				// connection (vcClassified).
				var conn *vcStopConn
				x := vcClassified(t, s, r.label, "a new connection per attempt", func(step string, prev *v1host.Exchange) v1host.Exchange {
					conn = vcStopNewConn(t, c, rec, fx.Host.URL(), step)
					if prev == nil {
						return r.send(conn, step)
					}
					return conn.client.Resend(s.ctx, c, step, r.cred, *prev)
				})
				vcRefused(t, s, r.label, x, http.StatusUnauthorized, "unauthenticated", vcAnyDetail, vcAnyDetail)
				trip := conn.last(t, r.label)
				if trip.Reused || trip.Status != http.StatusUnauthorized || trip.Header.Get("WWW-Authenticate") != "Bearer" {
					t.Fatalf("%s: reused %t, status %d, WWW-Authenticate %q", r.label, trip.Reused, trip.Status, trip.Header.Get("WWW-Authenticate"))
				}
				if r.was != nil && r.was.last(t, r.label).Local == trip.Local {
					t.Fatalf("%s: the retry ran on the original connection %s", r.label, trip.Local)
				}
				trips = append(trips, map[string]any{"label": r.label, "stopId": r.st.Status.StopID, "connection": trip, "seq": x.Seq})
			}
			conn := vcStopNewConn(t, c, rec, fx.Host.URL(), "fresh-attach")
			status, code, trip := vcStopAttach(t, s, conn, fx.Host.URL(), "fresh-attach", reviewer2, sub1)
			if status != http.StatusUnauthorized || code != "unauthenticated" || trip.Reused || trip.Header.Get("WWW-Authenticate") != "Bearer" {
				t.Fatalf("stopped watch attach: HTTP %d %q reused %t", status, code, trip.Reused)
			}
			trips = append(trips, map[string]any{"label": "fresh-attach", "stopId": stC.Status.StopID, "connection": trip})
		})
		events := fx.trace.Since(mark)
		for _, st := range []vcStopped{stA, stB, stC, stD} {
			if _, ok := vcStopFind(events, 0, vcStopMatch{source: owner.SourceOwner, kind: owner.EventAuthRefused, stream: st.Status.StopID, key: st.Key,
				term: st.Status.Term, sequence: st.Status.Sequence, reason: "stopped"}.is); !ok {
				t.Fatalf("%s: no auth_refused for the stopped credential", st.Label)
			}
			if _, ok := vcStopFind(events, 0, vcStopMatch{source: owner.SourceOwner, kind: owner.EventDispatch, key: st.Key}.is); ok {
				t.Fatalf("%s: a stopped credential's request was dispatched", st.Label)
			}
		}
		attachEnd := func(e publication.Event) bool {
			return vcStopMatch{source: owner.SourceOwner, kind: owner.EventWatchEnd, route: owner.RouteWatch, key: kR2, reason: "stopped"}.is(e) && e.Stream == ""
		}
		if !slices.ContainsFunc(events, attachEnd) {
			t.Fatal("the stopped watch attach has no watch_end stopped")
		}
		c.Note("v-stop-fresh-connections", trips)
	})

	c.Step("frame-writes", func(t *testing.T) {
		events := fx.trace.Since(start)
		windows := []vcStopWindow{
			vcStopFrameWindow(t, rec, c, "receipt-admitted", events, infoB, false, stB),
			vcStopFrameWindow(t, rec, c, "watch-admitted", events, infoW1, false, stC),
			vcStopFrameWindow(t, rec, c, "watch-staged", events, infoW2, true, stD),
		}
		stats := fx.App().Fence().Stats()
		if stats.OutstandingFrames != 0 || stats.OutstandingBytes != 0 {
			t.Fatalf("outstanding frames %d (%d bytes) after every release", stats.OutstandingFrames, stats.OutstandingBytes)
		}
		summary := make([]map[string]any, 0, len(windows))
		for _, w := range windows {
			summary = append(summary, map[string]any{"case": w.Case, "order": w.Order, "attributedWrites": w.Attributed, "attributedFloor": w.Floor})
		}
		c.Note("v-stop-frame-writes", map[string]any{"rule": vcStopWriteRule, "windows": summary, "stats": stats,
			"controls": "each stopper's status frame and each watch snapshot frame: no store write and no floor call in its window (trace-windows.jsonl)"})
	})

	c.Step("cold-reopen", func(t *testing.T) {
		stops := []vcStopped{stA, stB, stC, stD}
		for _, st := range stops {
			if !st.Status.Confirmed {
				t.Fatalf("%s is not confirmed; the owner's close would refuse", st.Label)
			}
		}
		app := fx.App()
		deniedBefore := vcStopSortedRecords(app.Fence().DeniedRecords())
		if len(deniedBefore) != len(stops) {
			t.Fatalf("%d installed denies before the reopen, want %d", len(deniedBefore), len(stops))
		}
		journalBefore := vcStopJournalRead(t, s, "cold-reopen/journal-before")
		gens := vcStopGenerations(t, s, "cold-reopen/generations-before")
		before := s.digest(t, "cold-reopen", "before")
		mark := fx.trace.Mark()
		fx.Host.Reopen(t)
		if hold.stores.Load() < 2 {
			t.Fatal("the reopened bind's store was not wrapped")
		}
		if rows := vcRequireCheckpointOnly(t, "cold-reopen", before, s.digest(t, "cold-reopen", "after")); rows != 0 {
			t.Fatalf("the reopen added %d checkpoint rows", rows)
		}
		vcStopOnlyJournalMoved(t, "cold-reopen", gens, vcStopGenerations(t, s, "cold-reopen/generations-after"), 2)
		journalAfter := vcStopJournalRead(t, s, "cold-reopen/journal-after")
		terms := journalAfter.State.Terms
		if journalAfter.Generation != journalBefore.Generation+2 || !bytes.Equal(journalAfter.stops, journalBefore.stops) || len(terms) < 2 ||
			terms[len(terms)-2].Term != term || !terms[len(terms)-2].closed() || terms[len(terms)-1].Term != term+1 || terms[len(terms)-1].closed() {
			t.Fatalf("journal across the reopen: generation %d -> %d, stops unchanged %t, terms %+v; want +2, the same stops, term %d closed and %d open",
				journalBefore.Generation, journalAfter.Generation, bytes.Equal(journalAfter.stops, journalBefore.stops), terms, term, term+1)
		}
		reopened := fx.App()
		status := reopened.Fence().Status()
		deniedAfter := vcStopSortedRecords(reopened.Fence().DeniedRecords())
		if reopened == app || status.Term != term+1 || !reopened.Fence().Serving() || !jsonEqual(t, deniedBefore, deniedAfter) {
			t.Fatalf("reopened fence: new %t, term %d, serving %t, denies %+v; want term %d serving the same %d denies",
				reopened != app, status.Term, reopened.Fence().Serving(), deniedAfter, term+1, len(deniedBefore))
		}
		events := fx.trace.Since(mark)
		closed, okC := vcStopFind(events, 0, vcStopMatch{source: publication.SourceFence, kind: publication.EventTermClosed, term: term}.is)
		opened, okO := vcStopFind(events, closed.Seq, vcStopMatch{source: publication.SourceFence, kind: publication.EventTermOpened, term: term + 1}.is)
		started, okS := vcStopFind(events, opened.Seq, vcStopMatch{source: publication.SourceFence, kind: publication.EventCommitted, method: vcStopStartMethod}.is)
		if !okC || !okO || !okS {
			t.Fatalf("reopen trace: term_closed %t, term_opened %t, owner.start committed %t", okC, okO, okS)
		}
		installs := map[string]uint64{}
		for _, st := range stops {
			deny, ok := vcStopFind(events, closed.Seq, vcStopMatch{source: publication.SourceFence, kind: publication.EventDenyInstalled, stream: st.Status.StopID,
				key: st.Key, term: st.Status.Term, sequence: st.Status.Sequence}.is)
			if !ok || deny.Seq > opened.Seq {
				t.Fatalf("%s: the durable stop was not re-installed before term_opened (found %t)", st.Label, ok)
			}
			installs[st.Status.StopID] = deny.Seq
		}
		rec.Append(vcStopEvidence, map[string]any{"cell": c.ID(), "kind": "cold-reopen", "termClosed": closed.Seq, "termOpened": opened.Seq,
			"startCommitted": started.Seq, "denyInstalled": installs, "denied": deniedAfter, "journalBefore": journalBefore.Generation,
			"journalAfter": journalAfter.Generation, "events": vcStopControl(events)})
	})

	c.Step("reopen-readback", func(t *testing.T) {
		stops := []vcStopped{stA, stB, stC, stD}
		conn := vcStopNewConn(t, c, rec, fx.Host.URL(), "after-reopen")
		mark := fx.trace.Mark()
		s.zeroAround(t, "reopen-stopped", func() {
			for i, st := range stops {
				label := "reopen-" + st.Label
				send := func(step string) v1host.Exchange {
					return conn.client.Call(s.ctx, c, step, st.cred, "rpc.methods", map[string]any{}, v1host.Meta{})
				}
				switch i {
				case 0:
					send = func(step string) v1host.Exchange { return conn.client.Resend(s.ctx, c, step, reviewer, xA) }
				case 1:
					send = func(step string) v1host.Exchange { return conn.client.Resend(s.ctx, c, step, ci, xB) }
				}
				cred := st.cred
				switch i {
				case 0:
					cred = reviewer
				case 1:
					cred = ci
				}
				vcRefused(t, s, label, vcSendClassified(t, s, label, conn.client, cred, send), http.StatusUnauthorized, "unauthenticated", vcAnyDetail, vcAnyDetail)
			}
		})
		events := fx.trace.Since(mark)
		for _, st := range stops {
			if _, ok := vcStopFind(events, 0, vcStopMatch{source: owner.SourceOwner, kind: owner.EventAuthRefused, stream: st.Status.StopID, key: st.Key,
				term: st.Status.Term, sequence: st.Status.Sequence, reason: "stopped"}.is); !ok {
				t.Fatalf("%s after the reopen: no auth_refused by the durable stop", st.Label)
			}
			if _, ok := vcStopFind(events, 0, vcStopMatch{source: owner.SourceOwner, kind: owner.EventDispatch, key: st.Key}.is); ok {
				t.Fatalf("%s after the reopen: the stopped credential's request was dispatched", st.Label)
			}
		}
		journal0 := vcStopJournalRead(t, s, "reopen-status/journal-before")
		mark = fx.trace.Mark()
		s.zeroAround(t, "reopen-status", func() {
			for _, st := range stops {
				code, status := vcStopStatusRead(t, s, fx, "reopen-status-"+st.Label, st)
				want := st.Status
				want.Replayed = true
				if code != http.StatusOK || status != want {
					t.Fatalf("%s: stop status replay HTTP %d %+v, want %+v", st.Label, code, status, want)
				}
			}
		})
		if writes, floor := vcStopWritesAndFloor(fx.trace.Since(mark)); writes != 0 || floor != 0 {
			t.Fatalf("the stop status replays made %d store writes and %d floor calls", writes, floor)
		}
		if j := vcStopJournalRead(t, s, "reopen-status/journal-after"); j.Generation != journal0.Generation {
			t.Fatalf("the stop status replays moved the journal %d -> %d", journal0.Generation, j.Generation)
		}
		// The unstopped control: the author's credential (never reissued, so
		// the same bearer as before the reopen) on the same fresh connection.
		vcStopGatePending(t, s, "reopen-control", conn.client, author, g1.Gate)
		if r := vcReceipt(t, s, "reopen-readback/receipt", reviewer.Principal, gateattest.Method, keyA); r != nil {
			t.Fatal("the refused gate.attest has a receipt after the reopen")
		}
		records := vcGateRecords(t, s, "reopen-readback/records", sealed1, vcSealedEpoch)
		if records.Tally.Present() || records.Decision.Present() || len(records.Observations) != 0 {
			t.Fatal("the refused gate.attest has gate records after the reopen")
		}
		if ch := vcChallenge(t, s, "reopen-readback/challenge", proofA.ChallengeID); ch.Generation != 2 || ch.Challenge.State != presence.StateConfirmed || ch.Challenge.Consumption != nil {
			t.Fatalf("after the reopen the proof is at generation %d in state %s", ch.Generation, ch.Challenge.State)
		}
		// The receipt admitted before CI's stop is durable: a freshly issued
		// credential of the same principal (current authority rechecked)
		// replays it with its exact bytes and no write.
		before := s.digest(t, "reopen-reissue-ci", "before")
		ci2, err := fx.Reissue(s.ctx, rec, vcRoleCI, fx.clock.now().Add(v1host.CredentialLifetime))
		if err != nil {
			t.Fatalf("reissue CI: %v", err)
		}
		vcRequireCheckpointOnly(t, "reopen-reissue-ci", before, s.digest(t, "reopen-reissue-ci", "after"))
		if fx.StopKey(vcRoleCI) == kCI {
			t.Fatal("the reissued CI credential has the stopped key")
		}
		before = s.digest(t, "reopen-replay-ci-pass", "before")
		replay := vcSend(t, s, "reopen-replay-ci-pass", func(step string) v1host.Exchange { return s.resend(step, ci2, xB) })
		v1host.RequireReplay(t, "reopen-replay-ci-pass", xB, replay, before, s.digest(t, "reopen-replay-ci-pass", "after"))
	})

	c.Step("evidence", func(t *testing.T) {
		if n := checkReplayEvidence(t, rec, c.ID()); n != 1 {
			t.Fatalf("wire.jsonl holds %d replays for %s, want 1 (CI's receipt to its reissued credential)", n, c.ID())
		}
		kinds := map[string]int{}
		for _, line := range readJSONL[map[string]json.RawMessage](t, rec, vcStopEvidence) {
			var cell, kind string
			if json.Unmarshal(line["cell"], &cell) == nil && cell == c.ID() && json.Unmarshal(line["kind"], &kind) == nil {
				kinds[kind]++
			}
		}
		want := map[string]int{"commit-refused": 1, "receipt-admitted": 1, "watch-admitted": 1, "watch-staged": 1, "frame-window": 3, "cold-reopen": 1}
		for kind, n := range want {
			if kinds[kind] != n {
				t.Fatalf("%s holds %d %s lines for %s, want %d", vcStopEvidence, kinds[kind], kind, c.ID(), n)
			}
		}
		windows := 0
		for _, line := range readJSONL[map[string]json.RawMessage](t, rec, vcTraceWindowsFile) {
			var cell string
			if json.Unmarshal(line["cell"], &cell) == nil && cell == c.ID() {
				windows++
			}
		}
		if windows < 6 {
			t.Fatalf("%d unpaused release windows recorded for %s, want at least 6 (four stop status frames, two watch snapshots)", windows, c.ID())
		}
	})
}

// ---------------------------------------------------------------------------
// The TEST-ONLY write hold of the protected commit

// vcStopHold holds the store Write of one armed request once, just after the
// inner Write returned: the request's write transaction is open (SQLite: a
// pinned read snapshot; PostgreSQL: BEGIN and the lease and meta reads
// without a row lock), and the writer holds no lock and no Head. It wraps the
// counting store (vcOptions.WrapStore), changes no behavior and wraps no
// transaction; an unarmed or unmatched Write passes straight through.
type vcStopHold struct {
	armed  atomic.Pointer[vcStopWriteHold]
	stores atomic.Int32
	mu     sync.Mutex
	all    []*vcStopWriteHold
}

// vcStopWriteHold is one armed hold: the request it holds, closed when the
// Write is held, and the release.
type vcStopWriteHold struct {
	request string
	held    chan struct{}
	release chan struct{}
	once    sync.Once
}

func (w *vcStopWriteHold) open() { w.once.Do(func() { close(w.release) }) }

// arm holds the next Write of request (a request nonce; "" arms nothing).
func (h *vcStopHold) arm(request string) *vcStopWriteHold {
	w := &vcStopWriteHold{request: request, held: make(chan struct{}), release: make(chan struct{})}
	h.mu.Lock()
	h.all = append(h.all, w)
	h.mu.Unlock()
	if request != "" {
		h.armed.Store(w)
	}
	return w
}

// releaseAll disarms the hold and releases every hold it ever armed.
func (h *vcStopHold) releaseAll() {
	h.armed.Store(nil)
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, w := range h.all {
		w.open()
	}
}

// wrap is the cell's vcOptions.WrapStore: one wrapper per bind's store.
func (h *vcStopHold) wrap(inner driver.Store, tracer publication.Tracer) driver.Store {
	full, ok := inner.(vcFullStore)
	if !ok {
		return inner // the open and cold-reopen steps require h.stores to count every bind
	}
	h.stores.Add(1)
	return &vcStopHoldStore{vcFullStore: full, hold: h, tracer: tracer}
}

type vcStopHoldStore struct {
	vcFullStore
	hold   *vcStopHold
	tracer publication.Tracer
}

var (
	_ driver.Store = (*vcStopHoldStore)(nil)
	_ vcFullStore  = (*vcStopHoldStore)(nil)
)

func (s *vcStopHoldStore) Write(ctx context.Context, lease driver.ActiveLease) (driver.WriteTx, error) {
	tx, err := s.vcFullStore.Write(ctx, lease)
	if err != nil {
		return tx, err
	}
	w := s.hold.armed.Load()
	if w == nil || publication.RequestFrom(ctx) != w.request || !s.hold.armed.CompareAndSwap(w, nil) {
		return tx, nil
	}
	s.mark(ctx, vcStopWritePaused)
	close(w.held)
	<-w.release
	s.mark(ctx, vcStopWriteResumed)
	return tx, nil
}

func (s *vcStopHoldStore) mark(ctx context.Context, kind string) {
	s.tracer.Trace(publication.Event{Source: publication.SourceStore, Kind: kind, Stream: publication.RequestFrom(ctx), Connection: publication.ConnectionFrom(ctx)})
}

// vcStopAwaitHold waits until the armed request's Write is held (the hold)
// or the request answers first (the exchange).
func vcStopAwaitHold(t *testing.T, step string, armed <-chan *vcStopWriteHold, done <-chan v1host.Exchange) (*vcStopWriteHold, v1host.Exchange) {
	t.Helper()
	timeout := time.NewTimer(30 * time.Second)
	defer timeout.Stop()
	var w *vcStopWriteHold
	for {
		var held <-chan struct{}
		if w != nil {
			held = w.held
		}
		select {
		case w = <-armed:
		case <-held:
			return w, v1host.Exchange{}
		case x := <-done:
			return nil, x
		case <-timeout.C:
			t.Fatalf("%s: the request neither reached its write transaction nor answered within 30 s", step)
		}
	}
}

// ---------------------------------------------------------------------------
// Frame pauses and logical connections

// vcStopPause blocks the first fence frame hook invocation that matches,
// reports the frame and holds it until open (the v1fence pauseGate). Hooks
// never run while the fence is held, so a paused hook never blocks a stop.
type vcStopPause struct {
	match   func(publication.FrameInfo) bool
	fired   atomic.Bool
	reached chan publication.FrameInfo
	release chan struct{}
	once    sync.Once
}

// vcStopNewPause returns a closed pause whose opening is a cleanup of the
// cell, so a failure inside the pause window never leaves a handler blocked.
func vcStopNewPause(c *v1host.Cell, match func(publication.FrameInfo) bool) *vcStopPause {
	p := &vcStopPause{match: match, reached: make(chan publication.FrameInfo, 1), release: make(chan struct{})}
	c.T().Cleanup(p.open)
	return p
}

func (p *vcStopPause) hook(_ context.Context, info publication.FrameInfo) {
	if !p.match(info) || !p.fired.CompareAndSwap(false, true) {
		return
	}
	p.reached <- info
	<-p.release
}

func (p *vcStopPause) open() { p.once.Do(func() { close(p.release) }) }

// vcStopRelease releases a frame paused after admission. A frame whose
// admitted lifetime (the K2 FrameLifetime, 5 s by default, or the
// credential's expiry) ran out while the stop published would be refused
// "expired" at write start (fence.go:1149-1161 @f48), which is not the
// ordering under test: that is reported as such.
func vcStopRelease(t *testing.T, label string, p *vcStopPause, info publication.FrameInfo) {
	t.Helper()
	remaining := time.Until(info.Deadline)
	p.open()
	if remaining <= 0 {
		t.Fatalf("%s: the stop outlasted the paused frame's admitted lifetime (deadline passed %s before the release)", label, -remaining)
	}
}

func (p *vcStopPause) wait(t *testing.T, what string) publication.FrameInfo {
	t.Helper()
	select {
	case info := <-p.reached:
		return info
	case <-time.After(30 * time.Second):
		t.Fatalf("%s was not paused within 30 s", what)
		return publication.FrameInfo{}
	}
}

// vcStopConn is one logical client connection: its own http.Transport (one
// connection to the host, no proxy, no compression), a v1host.Client that
// records into the cell's recorder, and the local and remote address, reuse
// and response headers of every round trip (net/http/httptrace).
type vcStopConn struct {
	name      string
	transport *http.Transport
	http      *http.Client
	client    *v1host.Client
	mu        sync.Mutex
	trips     []vcStopTrip
}

// vcStopTrip is one round trip: the connection it ran on and the response
// status and headers (never a request header).
type vcStopTrip struct {
	Local  string      `json:"local"`
	Remote string      `json:"remote"`
	Reused bool        `json:"reused"`
	Status int         `json:"status"`
	Header http.Header `json:"header"`
}

func vcStopNewConn(t *testing.T, c *v1host.Cell, rec *v1host.Recorder, base, name string) *vcStopConn {
	t.Helper()
	conn := &vcStopConn{name: name, transport: &http.Transport{Proxy: nil, DisableCompression: true, MaxConnsPerHost: 1,
		MaxIdleConnsPerHost: 1, IdleConnTimeout: time.Minute}}
	conn.http = &http.Client{Transport: conn, Timeout: 2 * time.Minute,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	client, err := v1host.NewClient(rec, base, conn.http)
	if err != nil {
		t.Fatalf("connection %s: %v", name, err)
	}
	conn.client = client
	c.T().Cleanup(conn.transport.CloseIdleConnections)
	return conn
}

func (c *vcStopConn) RoundTrip(req *http.Request) (*http.Response, error) {
	var mu sync.Mutex
	var trip vcStopTrip
	traced := req.WithContext(httptrace.WithClientTrace(req.Context(), &httptrace.ClientTrace{
		GotConn: func(info httptrace.GotConnInfo) {
			mu.Lock()
			defer mu.Unlock()
			trip.Reused = info.Reused
			if info.Conn != nil {
				trip.Local, trip.Remote = info.Conn.LocalAddr().String(), info.Conn.RemoteAddr().String()
			}
		},
	}))
	res, err := c.transport.RoundTrip(traced)
	mu.Lock()
	if res != nil {
		trip.Status, trip.Header = res.StatusCode, res.Header.Clone()
	}
	done := trip
	mu.Unlock()
	c.mu.Lock()
	c.trips = append(c.trips, done)
	c.mu.Unlock()
	return res, err
}

func (c *vcStopConn) last(t *testing.T, label string) vcStopTrip {
	t.Helper()
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.trips) == 0 {
		t.Fatalf("%s: connection %s made no round trip", label, c.name)
	}
	return c.trips[len(c.trips)-1]
}

// vcStopAttach posts the owner watch attach {"subscriptionId": ...} with
// cred's bearer on conn and returns the HTTP status, the error code of the
// transport envelope and the round trip.
func vcStopAttach(t *testing.T, s session, conn *vcStopConn, base, label string, cred *v1host.Credential, subscription string) (int, string, vcStopTrip) {
	t.Helper()
	body, err := json.Marshal(map[string]string{"subscriptionId": subscription})
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequestWithContext(s.ctx, http.MethodPost, base+owner.WatchPath, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Plug-RPC", "1")
	req.Header.Set("Content-Type", "application/json")
	if err := cred.Authorize(req); err != nil {
		t.Fatal(err)
	}
	res, err := conn.http.Do(req)
	if err != nil {
		t.Fatalf("%s: watch attach: %v", label, err)
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, 1<<16))
	_ = res.Body.Close()
	if err != nil {
		t.Fatalf("%s: read the watch attach answer: %v", label, err)
	}
	var envelope struct {
		Error *struct {
			Data struct {
				Code      string `json:"code"`
				Retryable bool   `json:"retryable"`
			} `json:"data"`
		} `json:"error"`
	}
	code := ""
	if json.Unmarshal(raw, &envelope) == nil && envelope.Error != nil && !envelope.Error.Data.Retryable {
		code = envelope.Error.Data.Code
	}
	s.c.Note("watch-attach-refused", map[string]any{"step": label, "httpStatus": res.StatusCode, "code": code, "bodySHA256": vcSHA256(raw)})
	return res.StatusCode, code, conn.last(t, label)
}

// vcStopGo runs one exchange on its own goroutine (a v1host client never
// calls t).
func vcStopGo(call func() v1host.Exchange) <-chan v1host.Exchange {
	out := make(chan v1host.Exchange, 1)
	go func() { out <- call() }()
	return out
}

func vcStopAwaitExchange(t *testing.T, done <-chan v1host.Exchange, what string) v1host.Exchange {
	t.Helper()
	select {
	case x := <-done:
		return x
	case <-time.After(2 * time.Minute):
		t.Fatalf("%s: no answer within 2 minutes", what)
		return v1host.Exchange{}
	}
}

// vcStopAttempt is the wire step of attempt n of label.
func vcStopAttempt(label string, n int) string {
	if n == 1 {
		return label
	}
	return fmt.Sprintf("%s/retry-%d", label, n)
}

// ---------------------------------------------------------------------------
// The keyed stop

// vcStopped is one published keyed stop: the stopped credential's key, the
// stop request's nonce and idempotency key, its answer, and the trace
// sequence of its owner dispatch, its deny_installed, its identity.stop
// commit, its floor append and its owner.confirm commit. The status secret,
// the bearer and the exchange are unexported and never recorded.
type vcStopped struct {
	Label          string           `json:"label"`
	Role           string           `json:"role"`
	Key            publication.Key  `json:"key"`
	Request        string           `json:"request"`
	IdempotencyKey string           `json:"idempotencyKey"`
	Status         owner.StopStatus `json:"status"`
	DispatchSeq    uint64           `json:"dispatchSeq"`
	DenySeq        uint64           `json:"denySeq"`
	CommittedSeq   uint64           `json:"committedSeq"`
	AppendSeq      uint64           `json:"appendSeq"`
	ConfirmSeq     uint64           `json:"confirmSeq"`
	cred           *v1host.Credential
	secret         string
}

// vcStopSelf stops cred's own credential through identity.stop as cred on
// conn (a connection of its own), with a fresh 64-hex status secret
// registered with the recorder's redactor before the request, and requires:
// the full acknowledgement {stopped, confirmed, not replayed} at the current
// term and the expected journal sequence; the trace order owner dispatch <
// deny_installed of the key < identity.stop committed < floor append of the
// stop's term and sequence < owner.confirm committed < the stopper's own
// status frame staged without keys (release.go:304-309 @f48), released with
// no store write and no floor call in its window; and the deny installed in
// the fence (stop.go:235-262,303-361,593-695 @f48).
func vcStopSelf(t *testing.T, s session, fx *vcFullHost, rec *v1host.Recorder, conn *vcStopConn, label, role string, cred *v1host.Credential, key publication.Key, sequence uint64) vcStopped {
	t.Helper()
	secret := vcStopSecret(t)
	if err := rec.Redactor().AddSecret("stop-status:"+label, []byte(secret)); err != nil {
		t.Fatalf("%s: register the status secret: %v", label, err)
	}
	st := vcStopped{Label: label, Role: role, Key: key, IdempotencyKey: vcAttestKey(s, label), cred: cred, secret: secret}
	term := fx.App().Fence().Status().Term
	mark := fx.trace.Mark()
	x := vcSend(t, s, label, func(step string) v1host.Exchange {
		return conn.client.Call(s.ctx, s.c, step, cred, owner.StopMethod, map[string]any{"statusSecret": secret}, v1host.Meta{IdempotencyKey: st.IdempotencyKey})
	})
	v1host.RequireOK(t, x)
	vcDecodeStrict(t, x, &st.Status)
	status := st.Status
	if status.Status != owner.StatusStopped || !status.Confirmed || status.Replayed || status.Term != term || status.Sequence != sequence ||
		!vcStopIDValid(status.StopID) || status.Chain == "" {
		t.Fatalf("%s: stop answer %+v, want stopped, confirmed and fresh at term %d sequence %d", label, status, term, sequence)
	}
	fx.releasedExchange(t, rec, s.c, label, mark, x)
	events := fx.trace.Since(mark)
	staged, ok := vcStopFind(events, 0, func(e publication.Event) bool {
		return e.Source == publication.SourceFence && e.Kind == publication.EventStage && e.Route == owner.RouteRPC && e.Digest == vcSHA256(x.Response)
	})
	if !ok || len(staged.Keys) != 0 {
		t.Fatalf("%s: the stopper's status frame was not staged without keys (found %t)", label, ok)
	}
	st.Request = staged.Stream
	find := func(after uint64, m vcStopMatch) publication.Event {
		event, ok := vcStopFind(events, after, m.is)
		if !ok {
			t.Fatalf("%s: no %s %s after trace seq %d", label, m.source, m.kind, after)
		}
		return event
	}
	dispatch := find(0, vcStopMatch{source: owner.SourceOwner, kind: owner.EventDispatch, route: owner.RouteRPC, stream: st.Request, method: owner.StopMethod, key: key})
	deny := find(dispatch.Seq, vcStopMatch{source: publication.SourceFence, kind: publication.EventDenyInstalled, stream: status.StopID, key: key, term: status.Term, sequence: status.Sequence})
	committed := find(deny.Seq, vcStopMatch{source: publication.SourceFence, kind: publication.EventCommitted, method: owner.StopMethod})
	appended := find(committed.Seq, vcStopMatch{source: publication.SourceFloor, kind: authorityfloor.KindAppend, term: status.Term, sequence: status.Sequence})
	confirmed := find(appended.Seq, vcStopMatch{source: publication.SourceFence, kind: publication.EventCommitted, stream: status.StopID, method: vcStopConfirmMethod})
	if appended.Error != "" || confirmed.Seq > staged.Seq {
		t.Fatalf("%s: floor append error %q; owner.confirm at %d, status frame staged at %d", label, appended.Error, confirmed.Seq, staged.Seq)
	}
	st.DispatchSeq, st.DenySeq, st.CommittedSeq, st.AppendSeq, st.ConfirmSeq = dispatch.Seq, deny.Seq, committed.Seq, appended.Seq, confirmed.Seq
	record, denied := fx.App().Fence().Denied(key)
	if want := (publication.StopRecord{Key: key, StopID: status.StopID, Lifetime: owner.LifetimeCredential, Term: status.Term, Sequence: status.Sequence}); !denied || record != want {
		t.Fatalf("%s: installed deny %+v (%t), want %+v", label, record, denied, want)
	}
	s.c.Note("stop-published", st)
	return st
}

// vcStopSecret is a fresh 64-hex status secret (identity.stop requires at
// least 32 characters).
func vcStopSecret(t *testing.T) string {
	t.Helper()
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}

// vcStopIDValid reports the stop ID shape "stop:" plus 32 lowercase hex.
func vcStopIDValid(id string) bool {
	digits, ok := strings.CutPrefix(id, "stop:")
	if !ok || len(digits) != 32 || strings.ToLower(digits) != digits {
		return false
	}
	_, err := hex.DecodeString(digits)
	return err == nil
}

// vcStopStatusRead reads st's status by its status secret through the
// owner's non-JSON-RPC control route (no bearer) and records the answer as a
// note without the secret. It returns the HTTP status and the strictly
// decoded status.
func vcStopStatusRead(t *testing.T, s session, fx *vcFullHost, label string, st vcStopped) (int, owner.StopStatus) {
	t.Helper()
	body, err := json.Marshal(map[string]string{"statusSecret": st.secret})
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequestWithContext(s.ctx, http.MethodPost, fx.Host.URL()+owner.StopStatusPath, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	transport := &http.Transport{Proxy: nil, DisableCompression: true}
	defer transport.CloseIdleConnections()
	res, err := (&http.Client{Transport: transport, Timeout: time.Minute}).Do(req)
	if err != nil {
		t.Fatalf("%s: stop status request: %v", label, err)
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, 1<<16))
	_ = res.Body.Close()
	if err != nil {
		t.Fatalf("%s: read the stop status: %v", label, err)
	}
	var status owner.StopStatus
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	decodeErr := dec.Decode(&status)
	s.c.Note("stop-status-readback", map[string]any{"step": label, "source": v1host.SourceReadback, "route": "POST " + owner.StopStatusPath,
		"secretLabel": "stop-status:" + st.Label, "httpStatus": res.StatusCode, "responseSHA256": vcSHA256(raw), "status": status})
	if decodeErr != nil && res.StatusCode == http.StatusOK {
		t.Fatalf("%s: undecodable stop status: %v", label, decodeErr)
	}
	return res.StatusCode, status
}

// ---------------------------------------------------------------------------
// The owner journal (labelled readback through the checkpoint plane)

// vcStopJournal is one decoded owner journal checkpoint (the mirror of the
// owner's journalState, journal.go:48-88): its generation and the raw bytes
// of its stops member.
type vcStopJournal struct {
	Generation uint64             `json:"generation"`
	SHA256     string             `json:"payloadSHA256"`
	State      vcStopJournalState `json:"state"`
	stops      json.RawMessage
}

type vcStopJournalState struct {
	Version      int                 `json:"version"`
	Installation string              `json:"installation"`
	Terms        []vcStopJournalTerm `json:"terms"`
	Stops        []vcStopJournalStop `json:"stops"`
}

type vcStopJournalTerm struct {
	Term     uint64          `json:"term"`
	Owner    string          `json:"owner"`
	Sequence uint64          `json:"sequence"`
	Close    json.RawMessage `json:"close,omitempty"`
}

func (term vcStopJournalTerm) closed() bool {
	return len(term.Close) != 0 && string(term.Close) != "null"
}

type vcStopJournalStop struct {
	StopID         string              `json:"stopId"`
	Key            string              `json:"key"`
	Lifetime       string              `json:"lifetime"`
	Term           uint64              `json:"term"`
	Sequence       uint64              `json:"sequence"`
	Class          string              `json:"class"`
	RequestID      string              `json:"requestId"`
	RequestDigest  string              `json:"requestDigest"`
	StatusVerifier string              `json:"statusVerifier,omitempty"`
	Initiator      *model.PrincipalRef `json:"initiator,omitempty"`
	Issuer         string              `json:"issuer,omitempty"`
	Receipt        string              `json:"receipt"`
	Chain          string              `json:"chain"`
	CommittedAt    time.Time           `json:"committedAt"`
	Confirmation   json.RawMessage     `json:"confirmation,omitempty"`
	ConfirmedAt    *time.Time          `json:"confirmedAt,omitempty"`
}

// vcStopJournalRead is the labelled readback of the owner journal through the
// harness's raw store (vcLoadCheckpoint), recorded as a note.
func vcStopJournalRead(t *testing.T, s session, label string) vcStopJournal {
	t.Helper()
	cp := vcLoadCheckpoint(t, s, label, vcStopJournalKey)
	if cp.Generation == 0 {
		t.Fatalf("%s: no owner journal at %s", label, vcStopJournalKey)
	}
	var state vcStopJournalState
	var raw struct {
		Stops json.RawMessage `json:"stops"`
	}
	if err := json.Unmarshal(cp.Payload, &state); err != nil {
		t.Fatalf("%s: decode the owner journal: %v", label, err)
	}
	if err := json.Unmarshal(cp.Payload, &raw); err != nil {
		t.Fatalf("%s: decode the owner journal's stops: %v", label, err)
	}
	if state.Version != 1 || state.Installation != vcInstallation {
		t.Fatalf("%s: owner journal version %d installation %q", label, state.Version, state.Installation)
	}
	j := vcStopJournal{Generation: cp.Generation, SHA256: vcSHA256(cp.Payload), State: state, stops: raw.Stops}
	s.c.Note("owner-journal-readback", map[string]any{"step": label, "source": v1host.SourceReadback, "key": vcStopJournalKey, "journal": j})
	return j
}

// vcStopRequireEntry requires st's durable journal entry: one entry of its
// key with its stop ID, the credential lifetime, its term and sequence, the
// self class with the stopper as initiator and the request scope
// "self:<principal>:<idempotency key>" (stop.go:179-185,333-345 @f48), the
// verifier of its status secret (owner.StatusVerifier), its chain, and the
// durable floor confirmation.
func vcStopRequireEntry(t *testing.T, label string, j vcStopJournal, st vcStopped) {
	t.Helper()
	var found []vcStopJournalStop
	for _, entry := range j.State.Stops {
		if entry.Key == string(st.Key) {
			found = append(found, entry)
		}
	}
	if len(found) != 1 {
		t.Fatalf("%s: %d journal entries for %s's key, want 1", label, len(found), st.Label)
	}
	e := found[0]
	var p []string
	if e.StopID != st.Status.StopID || e.Lifetime != owner.LifetimeCredential || e.Term != st.Status.Term || e.Sequence != st.Status.Sequence {
		p = append(p, fmt.Sprintf("stop %s lifetime %s term %d sequence %d", e.StopID, e.Lifetime, e.Term, e.Sequence))
	}
	if e.Class != owner.ClassSelf || e.Issuer != "" || !strings.HasPrefix(e.RequestID, "self:") || !strings.HasSuffix(e.RequestID, ":"+st.IdempotencyKey) || e.RequestDigest == "" {
		p = append(p, fmt.Sprintf("class %q issuer %q request scope %q", e.Class, e.Issuer, e.RequestID))
	}
	if e.Initiator == nil || st.cred == nil || e.Initiator.Kind != st.cred.Principal.Kind || e.Initiator.ID != st.cred.Principal.ID {
		p = append(p, "the initiator is not the stopper")
	}
	if e.StatusVerifier != owner.StatusVerifier(st.secret) {
		p = append(p, "the status verifier is not the verifier of the registered status secret")
	}
	if e.Chain != st.Status.Chain || e.Receipt == "" || e.CommittedAt.IsZero() || len(e.Confirmation) == 0 || string(e.Confirmation) == "null" || e.ConfirmedAt == nil {
		p = append(p, "the chain, receipt or floor confirmation is not durable")
	}
	if len(p) != 0 {
		t.Fatalf("%s: journal entry of %s: %s", label, st.Label, strings.Join(p, "; "))
	}
}

// vcStopGenerations is the complete checkpoint inventory (key to generation)
// of the harness's raw store in one snapshot (labelled readback).
func vcStopGenerations(t *testing.T, s session, label string) map[string]uint64 {
	t.Helper()
	store, ok := s.h.Store().(vcFullStore)
	if !ok {
		t.Fatalf("%s: the host's store %T has no checkpoint inventory", label, s.h.Store())
	}
	_, generations, err := store.CurrentCheckpointGenerations(s.ctx)
	if err != nil {
		t.Fatalf("%s: checkpoint inventory: %v", label, err)
	}
	return generations
}

// vcStopOnlyJournalMoved requires that exactly the owner journal key changed
// between two inventories, by want generations: no other checkpoint (gate
// record, presence challenge, principal registry) moved, appeared or went.
func vcStopOnlyJournalMoved(t *testing.T, label string, before, after map[string]uint64, want uint64) {
	t.Helper()
	var changed []string
	for key, generation := range after {
		if before[key] != generation {
			changed = append(changed, key)
		}
	}
	for key := range before {
		if _, ok := after[key]; !ok {
			changed = append(changed, "-"+key)
		}
	}
	slices.Sort(changed)
	if !slices.Equal(changed, []string{vcStopJournalKey}) || after[vcStopJournalKey] != before[vcStopJournalKey]+want {
		t.Fatalf("%s: checkpoint keys changed %v (journal %d -> %d), want only %s by +%d", label, changed,
			before[vcStopJournalKey], after[vcStopJournalKey], vcStopJournalKey, want)
	}
}

// ---------------------------------------------------------------------------
// Watch streams

// vcStopOpenWatch opens cred's owner watch with an empty filter (restarting
// from the snapshot cursor of a terminal watch.reset) as a zero write and
// requires the first frame to be released through the fence with no store
// write and no floor call in its window (an unpaused control).
func vcStopOpenWatch(t *testing.T, s session, fx *vcFullHost, rec *v1host.Recorder, c *v1host.Cell, label string, cred *v1host.Credential) (v1host.WatchStream, vcFrameDoc) {
	t.Helper()
	var stream v1host.WatchStream
	var snapshot vcFrameDoc
	s.zeroAround(t, label+"/open", func() {
		from := ""
		for attempt := 1; attempt <= 4 && stream == nil; attempt++ {
			params := map[string]any{"filter": map[string]any{}}
			if from != "" {
				params["from"] = from
			}
			step := fmt.Sprintf("%s/open-%d", label, attempt)
			mark := fx.trace.Mark()
			st, err := fx.Host.OpenWatch(s.ctx, step, cred, params)
			if err != nil {
				t.Fatalf("%s: open the owner watch: %v", step, err)
			}
			frame := vcNextFrame(s.ctx, t, st, step)
			doc := vcParseFrame(t, frame)
			fx.releasedFrame(t, rec, c, step, mark, frame)
			if reset, cursor := doc.reset(); reset {
				_ = st.Close()
				if cursor == "" {
					t.Fatalf("%s: a terminal watch.reset without a snapshot cursor", step)
				}
				from = cursor
				continue
			}
			stream, snapshot = st, doc
		}
	})
	if stream == nil {
		t.Fatalf("%s: the owner watch kept resetting", label)
	}
	opened := stream
	c.T().Cleanup(func() { _ = opened.Close() })
	return stream, snapshot
}

// vcStopRequireEnded requires that stream ends without another frame within
// 10 s, that the trace attributes the end to the stop (a fence admit_refused
// "stopped" of the stream or the owner's watch_end "stopped"; F5
// stoppedEnd, order_test.go:80-89 @f48) and that the key's session has no
// open watch. It returns the client's end error text.
func vcStopRequireEnded(t *testing.T, s session, fx *vcFullHost, stream v1host.WatchStream, step, subscription string, key publication.Key) string {
	t.Helper()
	endCtx, cancel := context.WithTimeout(s.ctx, 10*time.Second)
	frame, err := stream.Next(endCtx)
	cancel()
	switch {
	case err == nil:
		t.Fatalf("%s: the stopped credential's stream delivered another frame (%d bytes)", step, len(frame.Bytes))
	case errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled):
		t.Fatalf("%s: the stopped credential's stream stayed open", step)
	}
	ended := func(e publication.Event) bool {
		return e.Stream == subscription && e.Error == "stopped" &&
			(e.Source == publication.SourceFence && e.Kind == publication.EventAdmitRefused || e.Source == owner.SourceOwner && e.Kind == owner.EventWatchEnd)
	}
	deadline := time.Now().Add(10 * time.Second)
	for !slices.ContainsFunc(fx.trace.Events(), ended) || fx.App().Owner().Watch().WatchCount(key) != 0 {
		if time.Now().After(deadline) {
			t.Fatalf("%s: the stream's end is not attributed to the stop, or the key still has %d watches", step, fx.App().Owner().Watch().WatchCount(key))
		}
		time.Sleep(5 * time.Millisecond)
	}
	return err.Error()
}

// vcStopIssue is the bead.create params of an issue the sponsored agent
// creates to make a watch frame.
func vcStopIssue(title string) map[string]any {
	return map[string]any{"type": "issue", "fields": map[string]any{"title": title, "priority": 2}}
}

func vcStopCreated(t *testing.T, label string, commit commitResult) string {
	t.Helper()
	if len(commit.Results) != 1 || commit.Results[0].Ref.ID == "" {
		t.Fatalf("%s: %d results, want the created issue", label, len(commit.Results))
	}
	return commit.Results[0].Ref.ID
}

// vcStopGatePending requires gate's public bead.get as cred on client (a
// zero write) to answer the review gate still pending.
func vcStopGatePending(t *testing.T, s session, label string, client *v1host.Client, cred *v1host.Credential, gate string) {
	t.Helper()
	s.zeroAround(t, label, func() {
		get := func(step string) v1host.Exchange {
			return client.Call(s.ctx, s.c, step, cred, "bead.get", map[string]any{"id": map[string]any{"id": gate}}, s.project())
		}
		var x v1host.Exchange
		if client == s.h.Client() {
			x = vcSend(t, s, label, get) // the host client applies the v1host rules itself
		} else {
			x = vcSendClassified(t, s, label, client, cred, get)
		}
		v1host.RequireOK(t, x)
		var got beadGetResult
		decodeResult(t, x, &got)
		if got.Bead.ID != gate || got.Bead.Status != gateattest.StatusPending {
			t.Fatalf("%s: gate %s is %q, want pending", label, got.Bead.ID, got.Bead.Status)
		}
	})
}

// ---------------------------------------------------------------------------
// Trace instruments

// vcStopMatch matches one trace event: source and kind always, every other
// field only when set (key: exactly that one key; keyless: no key).
type vcStopMatch struct {
	source, kind, route, stream, method, reason string
	key                                         publication.Key
	term, sequence                              uint64
	keyless                                     bool
}

func (m vcStopMatch) is(e publication.Event) bool {
	switch {
	case e.Source != m.source || e.Kind != m.kind:
		return false
	case m.route != "" && e.Route != m.route, m.stream != "" && e.Stream != m.stream, m.method != "" && e.Method != m.method,
		m.reason != "" && e.Error != m.reason:
		return false
	case m.key != "" && !vcStopOnlyKey(e.Keys, m.key), m.keyless && len(e.Keys) != 0:
		return false
	case m.term != 0 && e.Term != m.term, m.sequence != 0 && e.Sequence != m.sequence:
		return false
	}
	return true
}

// vcStopOnlyKey reports whether keys is exactly [key].
func vcStopOnlyKey(keys []publication.Key, key publication.Key) bool {
	return len(keys) == 1 && keys[0] == key
}

// vcStopFind returns the first event with a trace sequence above after that
// matches.
func vcStopFind(events []publication.Event, after uint64, match func(publication.Event) bool) (publication.Event, bool) {
	for _, e := range events {
		if e.Seq > after && match(e) {
			return e, true
		}
	}
	return publication.Event{}, false
}

// vcStopAwait polls the fixture trace since mark until an event matches (a
// client can read its bytes before the server records them) and returns the
// events since mark.
func vcStopAwait(t *testing.T, fx *vcFullHost, mark uint64, what string, match func(publication.Event) bool) []publication.Event {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		events := fx.trace.Since(mark)
		if slices.ContainsFunc(events, match) {
			return events
		}
		if time.Now().After(deadline) {
			t.Fatalf("no %s in the fixture trace after mark %d", what, mark)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// vcStopWritesAndFloor counts store writes and floor calls.
func vcStopWritesAndFloor(events []publication.Event) (writes, floor int) {
	for _, e := range events {
		switch {
		case e.Source == publication.SourceStore && vcWriteKinds[e.Kind]:
			writes++
		case e.Source == publication.SourceFloor:
			floor++
		}
	}
	return writes, floor
}

// vcStopRelated keeps the events of one request and its stop: the request's
// stream, the stop's request and stop ID, and every event naming the key.
func vcStopRelated(events []publication.Event, request string, st vcStopped) []publication.Event {
	var out []publication.Event
	for _, e := range events {
		if e.Stream == request || e.Stream == st.Request || e.Stream == st.Status.StopID || slices.Contains(e.Keys, st.Key) {
			out = append(out, e)
		}
	}
	return out
}

// vcStopControl keeps the fence and owner events (no store reads).
func vcStopControl(events []publication.Event) []publication.Event {
	var out []publication.Event
	for _, e := range events {
		if e.Source == publication.SourceFence || e.Source == owner.SourceOwner || e.Source == publication.SourceFloor ||
			e.Source == publication.SourceStore && vcWriteKinds[e.Kind] {
			out = append(out, e)
		}
	}
	return out
}

func vcStopSortedRecords(records []publication.StopRecord) []publication.StopRecord {
	out := slices.Clone(records)
	slices.SortFunc(out, func(a, b publication.StopRecord) int { return strings.Compare(string(a.Key), string(b.Key)) })
	return out
}

// vcStopWindow is the release window of one frame paused while a keyed stop
// published, with the stop-attributed writes and floor calls in it.
type vcStopWindow struct {
	Case        string              `json:"case"`
	Route       string              `json:"route"`
	Stream      string              `json:"stream"`
	Sequence    uint64              `json:"sequence"`
	Digest      string              `json:"digest"`
	StagedHold  bool                `json:"stagedHold"`
	StopRequest string              `json:"stopRequest"`
	StopID      string              `json:"stopId"`
	Order       []string            `json:"order"`
	Attributed  []string            `json:"attributedWrites"`
	Floor       []string            `json:"attributedFloor"`
	Violations  []string            `json:"violations"`
	Events      []publication.Event `json:"events"`
}

// vcStopFrameWindow applies vcStopWriteRule to the frame info paused while
// stop published: after admission (staged false: window [stage, write_end],
// paused segment (admit, write_begin)) or after staging (staged true: window
// [stage, admit_refused], paused segment (stage, admit_refused)). It records
// the window and fails t on any violation.
func vcStopFrameWindow(t *testing.T, rec *v1host.Recorder, c *v1host.Cell, label string, events []publication.Event, info publication.FrameInfo, staged bool, stop vcStopped) vcStopWindow {
	t.Helper()
	w := vcStopWindow{Case: label, Route: info.Route, Stream: info.Stream, Sequence: info.Sequence, Digest: info.Digest, StagedHold: staged,
		StopRequest: stop.Request, StopID: stop.Status.StopID}
	seq := map[string]uint64{}
	for _, e := range events {
		if e.Source == publication.SourceFence && e.Route == info.Route && e.Stream == info.Stream && e.Sequence == info.Sequence {
			if _, seen := seq[e.Kind]; !seen {
				seq[e.Kind] = e.Seq
			}
			w.Order = append(w.Order, e.Kind)
		}
	}
	first := seq[publication.EventStage]
	pausedFrom, pausedTo, last := seq[publication.EventAdmit], seq[publication.EventWriteBegin], seq[publication.EventWriteEnd]
	shape := first != 0 && first < pausedFrom && pausedFrom < pausedTo && pausedTo < last && seq[publication.EventAdmitRefused] == 0
	if staged {
		pausedFrom, pausedTo, last = first, seq[publication.EventAdmitRefused], seq[publication.EventAdmitRefused]
		shape = first != 0 && pausedTo > first && seq[publication.EventAdmit] == 0 && seq[publication.EventWriteBegin] == 0 && seq[publication.EventWriteEnd] == 0
	}
	if !shape {
		t.Fatalf("%s: frame %s/%s#%d release order %v is not a paused %s", label, info.Route, info.Stream, info.Sequence, w.Order,
			map[bool]string{true: "staged frame refused at admission", false: "admitted frame written"}[staged])
	}
	if !(pausedFrom < stop.DispatchSeq && stop.DenySeq < pausedTo && stop.ConfirmSeq < pausedTo) {
		w.Violations = append(w.Violations, fmt.Sprintf("the stop (dispatch %d, deny %d, confirm %d) is not inside the paused segment (%d, %d)",
			stop.DispatchSeq, stop.DenySeq, stop.ConfirmSeq, pausedFrom, pausedTo))
	}
	writes, floorCalls := 0, 0
	for _, e := range events {
		if e.Seq < first || e.Seq > last {
			continue
		}
		w.Events = append(w.Events, e)
		paused := pausedFrom < e.Seq && e.Seq < pausedTo
		switch e.Source {
		case publication.SourceStore:
			if info.Route == owner.RouteRPC && e.Stream == info.Stream {
				w.Violations = append(w.Violations, fmt.Sprintf("store %s at %d by the frame's own request", e.Kind, e.Seq))
				continue
			}
			if !vcWriteKinds[e.Kind] {
				continue
			}
			commit := stop.DispatchSeq < e.Seq && e.Seq < stop.CommittedSeq && (e.Stream == stop.Request || e.Stream == "")
			confirm := stop.AppendSeq < e.Seq && e.Seq < stop.ConfirmSeq && e.Stream == ""
			switch {
			case paused && e.Kind == vcStoreWriteOpen && commit:
				w.Attributed = append(w.Attributed, fmt.Sprintf("%d %s identity.stop journal commit (request %q)", e.Seq, e.Kind, e.Stream))
				writes++
			case paused && e.Kind == vcStoreWriteOpen && confirm:
				w.Attributed = append(w.Attributed, fmt.Sprintf("%d %s owner.confirm on the owner lifetime context", e.Seq, e.Kind))
				writes++
			default:
				w.Violations = append(w.Violations, fmt.Sprintf("unattributed store %s at %d (request %q, paused %t)", e.Kind, e.Seq, e.Stream, paused))
			}
		case publication.SourceFloor:
			if paused && e.Kind == authorityfloor.KindAppend && e.Term == stop.Status.Term && e.Sequence == stop.Status.Sequence && e.Error == "" {
				w.Floor = append(w.Floor, fmt.Sprintf("%d %s term %d sequence %d", e.Seq, e.Kind, e.Term, e.Sequence))
				floorCalls++
				continue
			}
			w.Violations = append(w.Violations, fmt.Sprintf("floor %s at %d (term %d sequence %d, paused %t)", e.Kind, e.Seq, e.Term, e.Sequence, paused))
		}
	}
	if writes != 2 || floorCalls != 1 {
		w.Violations = append(w.Violations, fmt.Sprintf("%d stop journal publications and %d floor appends inside the paused segment, want 2 and 1", writes, floorCalls))
	}
	rec.Append(vcStopEvidence, map[string]any{"cell": c.ID(), "kind": "frame-window", "rule": vcStopWriteRule, "window": w})
	if len(w.Violations) != 0 {
		t.Fatalf("%s: per-frame database writes in the release window of %s/%s#%d: %s", label, info.Route, info.Stream, info.Sequence,
			strings.Join(w.Violations, "; "))
	}
	return w
}
