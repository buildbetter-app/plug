package v1vertical_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/gateattest"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/integration/v1host"
	"github.com/buildbetter-app/plugs/internal/server/v1compose"
)

// vcRunRelQ4Q5Q6 is cell V-REL-q4-q5-q6 (brief 80 item 7; clauses C12 and
// C18). On the full Profile I host, with the real CP7 rule set and the
// explicit V1 permits, every response and one watch frame are released
// through the owner's publication fence, and each release window holds no
// store write (the v1fence store instrument feeds the same trace as the
// fence):
//
//   - discovery shows the real authority: a User may read and run views, an
//     Agent with a User sponsor may claim;
//   - the reviewer (a User) opens the owner watch; the agent's create of b
//     arrives as one watch.delta frame from the snapshot cursor;
//   - Q4 pages [a, b, c] one item per page in priority order to the User;
//     the Agent reads nothing;
//   - Q6: the countOnly total is 3; after the author's brief, the view.run
//     type summary (the harness views extension mounted through the host's
//     extension seam) is {issue: 3, brief: 1};
//   - Q5: the Agent claims a, a User's claim is refused forbidden with no
//     write, the same selector then returns the durable null, and both
//     replay with the exact bytes and no write;
//   - the write receipt of gate.attest: CI's ci_pass on a fresh release's
//     gate is released through the fence after the attest Fence port's
//     commit gate, and its exact bytes replay (vcRelAttestReceipt,
//     vcRelAttestReplay);
//   - every RPC dispatch of the cell was released through the fence.
//
// The host is the full Profile I host with the real attest adapters
// (matrix revision 2: V cells run with them).
func vcRunRelQ4Q5Q6(t *testing.T, c *v1host.Cell, rec *v1host.Recorder, e v1host.Engine) {
	ctx, cancel := context.WithTimeout(context.Background(), cellTimeout)
	defer cancel()
	c.Declare("open", "discovery", "watch-open", "create", "q4", "q6-count", "brief-create", "q6-view", "q5-claim", "claim-forbidden", "q5-null",
		"attest-receipt", "replays", "all-released", "evidence")
	var (
		fx              *vcFullHost
		s               session
		start           uint64
		wireStart       int
		head            uint64
		a, b, cIssue    string
		claimX, nullX   v1host.Exchange
		stream          v1host.WatchStream
		snapshot        vcFrameDoc
		reviewer, agent *v1host.Credential
		attestX         v1host.Exchange
		attestW         vcWindow
		replayW         vcWindow
	)

	c.Step("open", func(t *testing.T) {
		fx, s = openVCFullHost(ctx, t, c, rec, e, vcOptions{Attest: true, CountStore: true})
		start, wireStart = fx.trace.Mark(), wireSeqNow(t, rec)
		reviewer, agent = fx.Host.Credential(vcRoleReviewer), fx.Host.Credential(vcRoleAgent)
		d := s.digest(t, "open", "after")
		if d.Head != 1 || d.Receipts != 0 || d.Records != 1 {
			t.Fatalf("opened full host store: head %d receipts %d records %d; want 1, 0, 1 (the seeded V1 ontology source)", d.Head, d.Receipts, d.Records)
		}
		app := fx.App()
		if app.Profile() != v1compose.ProfileI || app.Layer().Layer.Digest != v1compose.V1ExtensionLayerDigest || !app.Fence().Serving() {
			t.Fatalf("full host: profile %q layer %s serving %t", app.Profile(), app.Layer().Layer.Digest, app.Fence().Serving())
		}
		head = d.Head
		c.Note("v-rel-open", map[string]any{"head": d.Head, "changesets": d.Changesets, "records": d.Records, "receipts": d.Receipts,
			"profile": app.Profile(), "layerDigest": app.Layer().Layer.Digest})
	})

	c.Step("discovery", func(t *testing.T) {
		user := vcMethods(t, s, "discovery-reviewer", vcRoleReviewer)
		for _, m := range []string{"bead.ready", "bead.get", "view.run", "event.subscribe", "auth.stepUp.begin"} {
			if !slices.Contains(user, m) {
				t.Fatalf("the reviewer's methods lack %s: %v", m, user)
			}
		}
		if slices.Contains(user, "bead.claimNext") {
			t.Fatalf("a User is offered bead.claimNext: %v", user)
		}
		worker := vcMethods(t, s, "discovery-agent", vcRoleAgent)
		if !slices.Contains(worker, "bead.claimNext") {
			t.Fatalf("the sponsored Agent is not offered bead.claimNext: %v", worker)
		}
		c.Note("v-rel-discovery", map[string]any{"reviewer": user, "agent": worker})
	})

	c.Step("watch-open", func(t *testing.T) {
		s.zeroAround(t, "watch-open", func() {
			from := ""
			for attempt := 1; attempt <= 4 && stream == nil; attempt++ {
				params := map[string]any{"filter": map[string]any{}}
				if from != "" {
					params["from"] = from
				}
				mark := fx.trace.Mark()
				st, err := fx.Host.OpenWatch(ctx, fmt.Sprintf("watch-open-%d", attempt), reviewer, params)
				if err != nil {
					t.Fatalf("open the owner watch (attempt %d): %v", attempt, err)
				}
				frame := vcNextFrame(ctx, t, st, "watch-open")
				doc := vcParseFrame(t, frame)
				fx.releasedFrame(t, rec, c, fmt.Sprintf("watch-open-%d", attempt), mark, frame)
				if reset, cursor := doc.reset(); reset {
					_ = st.Close()
					if cursor == "" {
						t.Fatalf("a terminal watch.reset without a snapshot cursor: %s", frame.Bytes)
					}
					from = cursor
					continue
				}
				stream, snapshot = st, doc
			}
			if stream == nil {
				t.Fatal("the owner watch kept resetting")
			}
		})
		c.Note("v-rel-watch", map[string]any{"subscriptionId": snapshot.SubscriptionID, "cursor": snapshot.Cursor})
	})

	create := func(t *testing.T, label, title string, priority int) (string, v1host.Exchange) {
		t.Helper()
		mark := fx.trace.Mark()
		x, commit := vcWrite(t, s, label, agent, "bead.create", map[string]any{"type": "issue", "fields": map[string]any{"title": title, "priority": priority}},
			v1host.WriteDelta{Head: 1, Receipts: 1, Records: 1})
		if len(commit.Results) != 1 || commit.Results[0].Ref.ID == "" {
			t.Fatalf("%s: %d results", label, len(commit.Results))
		}
		fx.releasedExchange(t, rec, c, label, mark, x)
		head = commit.Revision
		return commit.Results[0].Ref.ID, x
	}

	c.Step("create", func(t *testing.T) {
		mark := fx.trace.Mark()
		b, _ = create(t, "create-b", "V-REL corpus b", 1)
		// Reading the frame, its release and the stream's close write
		// nothing durable.
		s.zeroAround(t, "create-b/delta", func() {
			frame := vcNextFrame(ctx, t, stream, "create-b/delta")
			events := vcDeltaExactCreate(t, "create-b/delta", frame, snapshot, b, head)
			fx.releasedFrame(t, rec, c, "create-b/delta", mark, frame)
			_ = stream.Close()
			c.Note("v-rel-delta", map[string]any{"subscriptionId": snapshot.SubscriptionID, "from": snapshot.Cursor, "events": events,
				"frameSHA256": vcSHA256(frame.Bytes)})
		})
		a, _ = create(t, "create-a", "V-REL corpus a", 0)
		cIssue, _ = create(t, "create-c", "V-REL corpus c", 2)
	})

	c.Step("q4", func(t *testing.T) {
		s.zeroAround(t, "q4", func() {
			var got []string
			cursor := ""
			for page := 1; page <= 4; page++ {
				mark := fx.trace.Mark()
				step := fmt.Sprintf("q4-page-%d", page)
				p, x := vcQ4Page(t, s, step, reviewer, 1, cursor)
				requireReadOnly(t, step, fx.releasedExchange(t, rec, c, step, mark, x))
				if p.AsOf.Revision != head {
					t.Fatalf("%s: asOf revision %d, head %d", step, p.AsOf.Revision, head)
				}
				ids := p.IDs()
				if len(ids) > 1 || (len(ids) == 0 && p.NextCursor != "") {
					t.Fatalf("%s: %d items with cursor %q", step, len(ids), p.NextCursor)
				}
				got = append(got, ids...)
				if p.NextCursor == "" {
					break
				}
				cursor = p.NextCursor
			}
			if !slices.Equal(got, []string{a, b, cIssue}) {
				t.Fatalf("Q4 pages %v, want [a b c] = %v", got, []string{a, b, cIssue})
			}
			mark := fx.trace.Mark()
			p, x := vcQ4Page(t, s, "q4-agent", agent, 10, "")
			requireReadOnly(t, "q4-agent", fx.releasedExchange(t, rec, c, "q4-agent", mark, x))
			if len(p.IDs()) != 0 {
				t.Fatalf("the Agent's ready page holds %v", p.IDs())
			}
		})
	})

	c.Step("q6-count", func(t *testing.T) {
		s.zeroAround(t, "q6-count", func() {
			mark := fx.trace.Mark()
			var count v1host.ReadyCount
			var qerr error
			x := vcSend(t, s, "q6-count", func(step string) v1host.Exchange {
				var x v1host.Exchange
				count, x, qerr = v1host.Q6Count(s.ctx, s.h.Client(), s.c, step, reviewer, s.project())
				return x
			})
			if qerr != nil {
				t.Fatalf("Q6 count: %v", qerr)
			}
			requireReadOnly(t, "q6-count", fx.releasedExchange(t, rec, c, "q6-count", mark, x))
			if count.Count != 3 || count.Groups != nil || count.AsOf.Revision != head {
				t.Fatalf("Q6 count %d groups %v at %d, want 3 at %d", count.Count, count.Groups, count.AsOf.Revision, head)
			}
		})
	})

	c.Step("brief-create", func(t *testing.T) {
		// A second type for the grouped count: the author's brief.
		mark := fx.trace.Mark()
		x, commit := vcWrite(t, s, "brief-create", fx.Host.Credential(vcRoleAuthor), "bead.create",
			map[string]any{"type": "brief", "fields": map[string]any{"approved_text": true}}, v1host.WriteDelta{Head: 1, Receipts: 1, Records: 1})
		if len(commit.Results) != 1 || commit.Results[0].Ref.ID == "" {
			t.Fatalf("brief-create: %d results", len(commit.Results))
		}
		fx.releasedExchange(t, rec, c, "brief-create", mark, x)
		head = commit.Revision
	})

	c.Step("q6-view", func(t *testing.T) {
		s.zeroAround(t, "q6-view", func() {
			mark := fx.trace.Mark()
			var summary v1host.ViewSummary
			var qerr error
			x := vcSend(t, s, "q6-view", func(step string) v1host.Exchange {
				var x v1host.Exchange
				summary, x, qerr = v1host.Q6ViewSummary(s.ctx, s.h.Client(), s.c, step, reviewer, s.project(), v1host.ViewFilter{Types: []string{"issue", "brief"}})
				return x
			})
			if qerr != nil {
				t.Fatalf("Q6 view.run type summary: %v", qerr)
			}
			requireReadOnly(t, "q6-view", fx.releasedExchange(t, rec, c, "q6-view", mark, x))
			if !sameCounts(summary.Groups.Counts, map[string]int{"issue": 3, "brief": 1}) || summary.AsOf.Revision != head {
				t.Fatalf("Q6 type summary %v at %d, want {issue:3, brief:1} at %d", summary.Groups.Counts, summary.AsOf.Revision, head)
			}
			c.Note("v-rel-q6-view", map[string]any{"definition": viewDefinition(t, x), "groups": summary.Groups.Counts})
		})
	})

	c.Step("q5-claim", func(t *testing.T) {
		mark := fx.trace.Mark()
		var claim v1host.Claim
		after := s.writeAround(t, "q5-claim", v1host.WriteDelta{Head: 1, Receipts: 1}, func() v1host.Exchange {
			claimX = vcClaim(t, s, "q5-claim", agent, a, &claim)
			return claimX
		})
		fx.releasedExchange(t, rec, c, "q5-claim", mark, claimX)
		if claim.Null || !slices.Equal(claim.IDs(), []string{a}) || claim.Revision != after.Head || len(claim.Results) != 1 {
			t.Fatalf("Q5 claim: null %t ids %v revision %d head %d", claim.Null, claim.IDs(), claim.Revision, after.Head)
		}
		item := claim.Results[0]
		if item.Status != "in_progress" || item.Lease == nil || !samePrincipal(item.Lease.Principal, fx.Host.Principal(vcRoleAgent)) {
			t.Fatalf("Q5 claimed item: status %q lease %+v", item.Status, item.Lease)
		}
		head = after.Head
	})

	c.Step("claim-forbidden", func(t *testing.T) {
		s.zeroAround(t, "claim-forbidden", func() {
			mark := fx.trace.Mark()
			var claim v1host.Claim
			x := vcClaim(t, s, "claim-forbidden", reviewer, b, &claim)
			v1host.RequireErrorCode(t, x, http.StatusOK, "forbidden")
			fx.releasedExchange(t, rec, c, "claim-forbidden", mark, x)
		})
	})

	c.Step("q5-null", func(t *testing.T) {
		mark := fx.trace.Mark()
		var claim v1host.Claim
		after := s.writeAround(t, "q5-null", v1host.WriteDelta{Head: 1, Receipts: 1}, func() v1host.Exchange {
			nullX = vcClaim(t, s, "q5-null", agent, a, &claim)
			return nullX
		})
		fx.releasedExchange(t, rec, c, "q5-null", mark, nullX)
		if !claim.Null || after.Head != head+1 {
			t.Fatalf("Q5 null: null %t, head %d after %d", claim.Null, after.Head, head)
		}
		head = after.Head
	})

	c.Step("attest-receipt", func(t *testing.T) {
		rel := vcRelease(t, s, fx, "release", vcReceiptWatchDigestByte)
		sealed := vcSealed(t, s, "release/sealed", rel.Gate)
		vcRequireSealed(t, fx, "release/sealed", sealed, rel)
		attestX, attestW = vcRelAttestReceipt(t, fx, s, rec, c, rel, sealed)
	})

	c.Step("replays", func(t *testing.T) {
		for _, r := range []struct {
			label    string
			original v1host.Exchange
		}{{"replay-claim", claimX}, {"replay-null", nullX}} {
			before := s.digest(t, r.label, "before")
			x := vcSend(t, s, r.label, func(step string) v1host.Exchange { return s.resend(step, agent, r.original) })
			v1host.RequireReplay(t, r.label, r.original, x, before, s.digest(t, r.label, "after"))
		}
		replayW = vcRelAttestReplay(t, fx, s, rec, c, attestX)
	})

	c.Step("all-released", func(t *testing.T) {
		n := fx.allReleased(t, rec, c, "all-released", start, wireStart)
		stats := fx.App().Fence().Stats()
		c.Note("v-rel-fence", map[string]any{"dispatches": n, "stats": stats})
	})

	c.Step("evidence", func(t *testing.T) {
		if got := checkReplayEvidence(t, rec, c.ID()); got != 3 {
			t.Fatalf("wire.jsonl holds %d replays for %s, want 3 (the claim, the null and the gate.attest receipt)", got, c.ID())
		}
		if got := vcReceiptWatchLines(t, rec, vcReceiptWatchTraceFile, c.ID()); got != 2 {
			t.Fatalf("%d gate.attest request traces recorded for %s, want 2 (the receipt and its replay)", got, c.ID())
		}
		// The released digests are the hashes of the exact response bytes the
		// wire evidence records.
		for _, w := range []vcWindow{attestW, replayW} {
			l := wireLine(t, rec, w.WireSeq)
			if l.Cell != c.ID() || l.Method != gateattest.Method || l.HTTPStatus != http.StatusOK || l.ResponseSHA256 != w.Digest || l.Replayed != (w.Step == "attest-replay") {
				t.Fatalf("%s: wire.jsonl exchange %d is %s %s HTTP %d replayed %t with response digest match %t", w.Step, w.WireSeq, l.Cell, l.Method,
					l.HTTPStatus, l.Replayed, l.ResponseSHA256 == w.Digest)
			}
		}
		windows := 0
		for _, l := range readJSONL[map[string]json.RawMessage](t, rec, vcTraceWindowsFile) {
			var cell string
			if json.Unmarshal(l["cell"], &cell) == nil && cell == c.ID() {
				windows++
			}
		}
		if windows < 14 {
			t.Fatalf("%d trace windows recorded for %s", windows, c.ID())
		}
	})
}

// vcMethods sends rpc.methods with role's credential as a zero write
// (session.methods, with a transient unavailability retried through
// the host client's classified resend) and returns the listed methods.
func vcMethods(t *testing.T, s session, label, role string) []string {
	t.Helper()
	before := s.digest(t, label, "before")
	x := vcSend(t, s, label, func(step string) v1host.Exchange {
		return s.call(step, s.h.Credential(role), "rpc.methods", map[string]any{}, v1host.Meta{})
	})
	v1host.RequireZeroWrite(t, label, before, s.digest(t, label, "after"))
	v1host.RequireOK(t, x)
	var got struct {
		Methods     []string `json:"methods"`
		MethodsHash string   `json:"methodsHash"`
	}
	decodeResult(t, x, &got)
	if len(got.Methods) == 0 || got.MethodsHash == "" {
		t.Fatalf("%s: %d methods, hash %t", label, len(got.Methods), got.MethodsHash != "")
	}
	return got.Methods
}

// vcWrite sends one keyed write between two digests (a transient
// unavailability is retried under the same idempotency key), requires a
// result and exactly want, and returns the exchange and its decoded commit.
func vcWrite(t *testing.T, s session, label string, cred *v1host.Credential, method string, params map[string]any, want v1host.WriteDelta) (v1host.Exchange, commitResult) {
	t.Helper()
	before := s.digest(t, label, "before")
	meta := s.keyed(label)
	x := vcSend(t, s, label, func(step string) v1host.Exchange { return s.call(step, cred, method, params, meta) })
	v1host.RequireOK(t, x)
	after := s.digest(t, label, "after")
	v1host.RequireWrite(t, label, before, after, want)
	var commit commitResult
	decodeResult(t, x, &commit)
	if commit.Revision != after.Head {
		t.Fatalf("%s: commit revision %d, store head %d", label, commit.Revision, after.Head)
	}
	return x, commit
}

// vcQ4Page reads one Q4 page (retrying a transient unavailability).
func vcQ4Page(t *testing.T, s session, label string, cred *v1host.Credential, limit int, cursor string) (v1host.ReadyPage, v1host.Exchange) {
	t.Helper()
	var page v1host.ReadyPage
	var qerr error
	x := vcSend(t, s, label, func(step string) v1host.Exchange {
		var x v1host.Exchange
		page, x, qerr = v1host.Q4Page(s.ctx, s.h.Client(), s.c, step, cred, s.project(), limit, cursor)
		return x
	})
	if qerr != nil {
		t.Fatalf("%s: %v", label, qerr)
	}
	return page, x
}

// vcClaim sends one Q5 claim of resource with a key of the step (retrying
// a transient unavailability) and decodes a successful result into claim.
// A refusal is returned for exact assertion.
func vcClaim(t *testing.T, s session, label string, cred *v1host.Credential, resource string, claim *v1host.Claim) v1host.Exchange {
	t.Helper()
	return vcSend(t, s, label, func(step string) v1host.Exchange {
		got, x, err := v1host.Q5ClaimNext(s.ctx, s.h.Client(), s.c, step, cred, s.project(), []string{resource})
		if err == nil {
			*claim = got
		}
		return x
	})
}

// vcFrameDoc is one owner watch frame.
type vcFrameDoc struct {
	SubscriptionID string `json:"subscriptionId"`
	Cursor         string `json:"cursor"`
	Events         []struct {
		Type     string         `json:"type"`
		Category string         `json:"category"`
		Details  map[string]any `json:"details"`
	} `json:"events"`
}

func vcParseFrame(t *testing.T, frame v1host.WatchFrame) vcFrameDoc {
	t.Helper()
	var doc vcFrameDoc
	if err := json.Unmarshal(frame.Bytes, &doc); err != nil || doc.SubscriptionID == "" {
		t.Fatalf("undecodable watch frame %d: %v", frame.Seq, err)
	}
	return doc
}

// reset reports a terminal watch.reset and its snapshot cursor.
func (d vcFrameDoc) reset() (bool, string) {
	for _, event := range d.Events {
		if event.Type == "watch.reset" {
			cursor, _ := event.Details["snapshotCursor"].(string)
			return true, cursor
		}
	}
	return false, ""
}

// deltaCarries reports a watch.delta from cursor from whose events carry
// the creation of id.
func (d vcFrameDoc) deltaCarries(from, id string) bool {
	for _, event := range d.Events {
		if event.Type != "watch.delta" {
			continue
		}
		if fromCursor, _ := event.Details["fromCursor"].(string); fromCursor != from {
			return false
		}
		encoded, err := json.Marshal(event.Details["events"])
		return err == nil && strings.Contains(string(encoded), id) && strings.Contains(string(encoded), string(model.EventBeadCreated))
	}
	return false
}

// vcNextFrame reads the next frame of a watch stream within 30 seconds.
func vcNextFrame(ctx context.Context, t *testing.T, st v1host.WatchStream, step string) v1host.WatchFrame {
	t.Helper()
	frameCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	frame, err := st.Next(frameCtx)
	if err != nil {
		t.Fatalf("%s: no watch frame: %v", step, err)
	}
	return frame
}
