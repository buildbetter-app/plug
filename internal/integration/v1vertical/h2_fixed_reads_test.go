package v1vertical_test

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/internal/integration/v1host"
)

// h2Bead is one bead of the H2 workload.
type h2Bead struct{ name, typ, title string }

// h2Workload is the H2 workload: two issues and one defect, created in this
// order by the sponsored Agent through the public route. The ready order is
// priority, then creation time, then id, so it is also the ready order.
func h2Workload() []h2Bead {
	return []h2Bead{
		{"alpha", "issue", "q-alpha"},
		{"beta", "issue", "q-beta"},
		{"gamma", "defect", "q-gamma"},
	}
}

// h2Types is the view filter of the Q6 type summary: both workload types.
func h2Types() v1host.ViewFilter { return v1host.ViewFilter{Types: []string{"issue", "defect"}} }

// h2Summary is the complete type summary of the workload. The view.run
// summary is not readiness-aware, so it holds before and after the claim.
func h2Summary() map[string]int { return map[string]int{"issue": 2, "defect": 1} }

// defectSource is the default ontology document plus the type defect, a
// copy of issue named "Defect", so the type summary has two groups.
func defectSource() service.OntologySource {
	doc := ontology.DefaultDocument()
	defect := ontology.DefaultDocument().Types["issue"]
	defect.Name = "Defect"
	doc.Types["defect"] = defect
	return service.OntologySource{Base: doc}
}

// runH2FixedReads is cell H2-fixed-reads, the V0 B14 fixed-route pattern:
// the default ontology plus a defect type, no lifecycle policy, and the CP7
// view.run summary mounted (HostConfig.MountViews). The sponsored Agent
// creates two issues and a defect through the public route (one write
// each). Discovery is per principal. The owner reads the Q4 page in two
// pages, and a User with no grant reads the same beads (CP7 Read is
// principal-kind User). The Q6 count and the Q6 view.run type summary
// answer {issue:2, defect:1}; the literal bead.ready groupByType shape is
// refused invalid_params on this unmarked host. At the same revision the
// Service and both Agents (the worker, whose User sponsor holds the grant,
// and the outsider) read the Q6 type summary, the Q6 count and a Q4 page
// and get HTTP 200 with no group, a count of 0 and an empty page: real read
// authority filters every non-User, so a permit-all read path (the view.run
// read callbacks included) fails this cell on both engines. The Agent's Q5
// claim takes the first bead with a lease the server derives from the
// authenticated key (one write, no new record); the User owner and the
// outsider Agent, whose sponsor has no grant, are refused forbidden with no
// write. After the claim the ready reads drop the claimed bead and the
// summary does not, and the non-Users, the claim holder included, still
// read nothing. The next Q5 claim of the same bead is the cataloged JSON
// null with a terminal receipt (one write, no change). Resending the exact
// bytes of the null and of the claim replays each byte for byte with no
// write. Every read and refusal is a zero write.
func runH2FixedReads(t *testing.T, c *v1host.Cell, rec *v1host.Recorder, e v1host.Engine) {
	ctx, cancel := context.WithTimeout(context.Background(), cellTimeout)
	defer cancel()
	c.Declare("open", "create", "discovery", "q4-owner", "q4-reader", "q6-count", "q6-view", "q6-grouped-refused", "q6-nonuser",
		"q5-claim", "claim-forbidden", "after-claim", "q5-null", "replay-null", "replay-claim", "wire-evidence")
	var s session
	ids := map[string]string{} // workload name -> bead ID
	var created []string       // bead IDs in creation order
	var workloadHead, claimHead uint64
	var claimX, nullX v1host.Exchange
	var claimed v1host.Claim

	c.Step("open", func(t *testing.T) {
		s = openHost(ctx, t, c, rec, e, v1host.HostConfig{Source: defectSource(), MountViews: true})
		d := s.digest(t, "open", "after")
		// One seeding changeset: the ontology source only (no lifecycle
		// policy), no receipt.
		if d.Head != 1 || d.Changesets != 1 || d.Receipts != 0 || d.Records != 1 || d.HistoryFloor != 0 {
			t.Fatalf("seeded store: head %d changesets %d receipts %d records %d floor %d; want 1, 1, 0, 1, 0",
				d.Head, d.Changesets, d.Receipts, d.Records, d.HistoryFloor)
		}
	})

	c.Step("create", func(t *testing.T) {
		worker := s.h.Credential(v1host.RoleWorker)
		for _, b := range h2Workload() {
			label := "create." + b.name
			x, commit := s.write(t, label, worker, "bead.create",
				map[string]any{"type": b.typ, "fields": map[string]any{"title": b.title}},
				v1host.WriteDelta{Head: 1, Receipts: 1, Records: 1})
			if x.Replayed || len(commit.Results) != 1 || commit.Results[0].Ref.ID == "" {
				t.Fatalf("%s: replayed %t, %d results", label, x.Replayed, len(commit.Results))
			}
			id := commit.Results[0].Ref.ID
			var record beadRecord
			if err := json.Unmarshal(commit.Results[0].Record, &record); err != nil {
				t.Fatalf("%s record: %v", label, err)
			}
			if record.ID != id || record.Type != b.typ || record.Project != v1host.DefaultProject || record.Fields["title"] != b.title || record.Fields["status"] != "todo" {
				t.Fatalf("%s record: id match %t type %q project %q title %v status %v",
					label, record.ID == id, record.Type, record.Project, record.Fields["title"], record.Fields["status"])
			}
			if _, dup := ids[b.name]; dup || slices.Contains(created, id) {
				t.Fatalf("%s: bead %s is not new", label, id)
			}
			ids[b.name] = id
			created = append(created, id)
		}
		workloadHead = s.digest(t, "create", "after").Head
		if workloadHead != 4 {
			t.Fatalf("head after the workload is %d, want 4", workloadHead)
		}
		c.Note("h2-workload", map[string]any{"ids": ids, "order": created, "head": workloadHead})
	})

	c.Step("discovery", func(t *testing.T) {
		// Discovery is filtered per principal (CP7 checker.Visible): the User
		// owner sees the reads and the views but no claim, and without a
		// lifecycle policy no close; the sponsored Agent sees bead.claimNext
		// and none of the User reads.
		owner := s.methods(t, "discovery.owner", v1host.RoleOwner)
		worker := s.methods(t, "discovery.worker", v1host.RoleWorker)
		for _, m := range []string{"bead.ready", "bead.get", "view.run", "view.explain"} {
			if !slices.Contains(owner, m) {
				t.Fatalf("the owner's rpc.methods lacks %s", m)
			}
		}
		for _, m := range []string{"bead.claimNext", "bead.close"} {
			if slices.Contains(owner, m) {
				t.Fatalf("the owner's rpc.methods lists %s", m)
			}
		}
		if !slices.Contains(worker, "bead.claimNext") {
			t.Fatal("the worker's rpc.methods lacks bead.claimNext")
		}
		for _, m := range []string{"bead.ready", "view.run"} {
			if slices.Contains(worker, m) {
				t.Fatalf("the worker's rpc.methods lists %s", m)
			}
		}
		c.Note("h2-discovery", map[string]any{"owner": owner, "worker": worker})
	})

	c.Step("q4-owner", func(t *testing.T) {
		var pages []v1host.ReadyPage
		var err error
		s.zeroAround(t, "q4-owner", func() {
			pages, _, err = v1host.Q4Pages(ctx, s.h.Client(), s.c, "q4-owner", s.h.Credential(v1host.RoleOwner), s.project(), 2, 3)
		})
		if err != nil {
			t.Fatalf("Q4 walk: %v", err)
		}
		if len(pages) != 2 || len(pages[0].Items) != 2 || pages[0].NextCursor == "" || len(pages[1].Items) != 1 || pages[1].NextCursor != "" {
			t.Fatalf("Q4 walk: %d pages; want 2 items with a cursor, then 1 item without", len(pages))
		}
		union := append(pages[0].IDs(), pages[1].IDs()...)
		if !slices.Equal(union, created) {
			t.Fatalf("Q4 pages %v, want the workload in creation order %v", union, created)
		}
		for i, page := range pages {
			if page.AsOf.Revision != workloadHead {
				t.Fatalf("Q4 page %d answered at revision %d, want %d", i+1, page.AsOf.Revision, workloadHead)
			}
		}
		requireReadyTypes(t, append(pages[0].Items, pages[1].Items...), ids)
	})

	c.Step("q4-reader", func(t *testing.T) {
		// A User with no grant: CP7 Read is principal-kind User.
		var page v1host.ReadyPage
		var err error
		s.zeroAround(t, "q4-reader", func() {
			page, _, err = v1host.Q4Page(ctx, s.h.Client(), s.c, "q4-reader", s.h.Credential(v1host.RoleReader), s.project(), 10, "")
		})
		if err != nil {
			t.Fatalf("reader Q4: %v", err)
		}
		if !slices.Equal(page.IDs(), created) || page.NextCursor != "" || page.AsOf.Revision != workloadHead {
			t.Fatalf("reader Q4: %v (cursor %t) at revision %d; want %v at %d", page.IDs(), page.NextCursor != "", page.AsOf.Revision, created, workloadHead)
		}
		requireReadyTypes(t, page.Items, ids)
	})

	c.Step("q6-count", func(t *testing.T) {
		var count v1host.ReadyCount
		var err error
		s.zeroAround(t, "q6-count", func() {
			count, _, err = v1host.Q6Count(ctx, s.h.Client(), s.c, "q6-count", s.h.Credential(v1host.RoleOwner), s.project())
		})
		if err != nil || count.Count != 3 || count.AsOf.Revision != workloadHead {
			t.Fatalf("Q6 count: %+v %v; want 3 at revision %d", count, err, workloadHead)
		}
	})

	c.Step("q6-view", func(t *testing.T) {
		var summary v1host.ViewSummary
		var x v1host.Exchange
		var err error
		s.zeroAround(t, "q6-view", func() {
			summary, x, err = v1host.Q6ViewSummary(ctx, s.h.Client(), s.c, "q6-view", s.h.Credential(v1host.RoleOwner), s.project(), h2Types())
		})
		if err != nil || !sameCounts(summary.Groups.Counts, h2Summary()) || summary.AsOf.Revision != workloadHead {
			t.Fatalf("Q6 view.run summary: %+v %v; want %v at revision %d", summary, err, h2Summary(), workloadHead)
		}
		c.Note("h2-q6-view", map[string]any{"definition": viewDefinition(t, x), "groups": summary.Groups.Counts, "keys": summary.Groups.Keys, "request_sha256": sha256Hex(x.Request)})
	})

	c.Step("q6-grouped-refused", func(t *testing.T) {
		// The literal Q6 shape needs a migrated typed scope (decision D1);
		// this unmarked host refuses it as a typed invalid_params.
		var x v1host.Exchange
		var err error
		s.zeroAround(t, "q6-grouped-refused", func() {
			_, x, err = v1host.Q6Grouped(ctx, s.h.Client(), s.c, "q6-grouped-refused", s.h.Credential(v1host.RoleOwner), s.project())
		})
		if v1host.RefusalCode(err) != "invalid_params" || x.HTTPStatus != http.StatusOK || x.Error == nil || !strings.Contains(x.Error.Data.Hint, "groupByType") {
			t.Fatalf("bead.ready groupByType on the unmarked host: %v; want invalid_params naming groupByType", err)
		}
	})

	c.Step("q6-nonuser", func(t *testing.T) {
		// The Q6 type summary, the Q6 count and a Q4 page by the Service and
		// both Agents at the owner's revision. CP7 Read filters non-Users
		// rather than refusing them, so each read answers HTTP 200 with
		// nothing visible; the owner's reads above saw the whole workload.
		var seen map[string]any
		s.zeroAround(t, "q6-nonuser", func() {
			seen = requireNonUserReads(ctx, t, s, "q6-nonuser", workloadHead)
		})
		c.Note("h2-q6-nonuser", seen)
	})

	c.Step("q5-claim", func(t *testing.T) {
		worker := s.h.Credential(v1host.RoleWorker)
		var err error
		after := s.writeAround(t, "q5-claim", v1host.WriteDelta{Head: 1, Receipts: 1}, func() v1host.Exchange {
			claimed, claimX, err = v1host.Q5ClaimNext(ctx, s.h.Client(), s.c, "q5-claim", worker, s.project(), []string{ids["alpha"]})
			return claimX
		})
		if err != nil || claimed.Null || claimX.Replayed {
			t.Fatalf("Q5 claim: %v (null %t, replayed %t)", err, claimed.Null, claimX.Replayed)
		}
		claimHead = after.Head
		if !slices.Equal(claimed.IDs(), []string{ids["alpha"]}) || claimed.Revision != claimHead || claimed.Warnings != 0 {
			t.Fatalf("Q5 claim: %v at revision %d with %d warnings; want [%s] at %d", claimed.IDs(), claimed.Revision, claimed.Warnings, ids["alpha"], claimHead)
		}
		item := claimed.Results[0]
		if item.Revision != claimHead || item.Type != "issue" || item.Project != v1host.DefaultProject || item.Status != "in_progress" {
			t.Fatalf("Q5 claimed item: revision %d type %q project %q status %q", item.Revision, item.Type, item.Project, item.Status)
		}
		// The lease principal is the authenticated Agent with its User
		// sponsor; the request names no principal.
		want := s.h.Principal(v1host.RoleWorker)
		lease := item.Lease
		if lease == nil || !samePrincipal(lease.Principal, want) || lease.Principal.Kind != "agent" ||
			lease.Principal.Sponsor == nil || !samePrincipal(*lease.Principal.Sponsor, s.h.Principal(v1host.RoleOwner)) {
			t.Fatalf("Q5 claim lease: %+v; want principal %s:%s sponsored by the owner", lease, want.Kind, want.ID)
		}
		if lease.TTLMs == 0 || lease.TTLMs != claimed.LeaseTTLMs || lease.ExpiresAt == "" || claimed.LeaseExpiresAt == "" || lease.Epoch == 0 {
			t.Fatalf("Q5 claim lease timing: ttl %d (result %d), expires %t (result %t), epoch %d",
				lease.TTLMs, claimed.LeaseTTLMs, lease.ExpiresAt != "", claimed.LeaseExpiresAt != "", lease.Epoch)
		}
		params := requestParams(t, claimX)
		if !slices.Equal(sortedKeys(params), []string{"_meta", "filter"}) {
			t.Fatalf("the claim request carries %v; want only filter and _meta", sortedKeys(params))
		}
		var meta map[string]json.RawMessage
		if err := json.Unmarshal(params["_meta"], &meta); err != nil || !slices.Equal(sortedKeys(meta), []string{"idempotencyKey", "project", "return"}) {
			t.Fatalf("the claim request _meta carries %v (%v); want idempotencyKey, project and return", sortedKeys(meta), err)
		}
		c.Note("h2-claim", map[string]any{
			"id": item.ID, "revision": claimed.Revision, "status": item.Status, "lease_principal": lease.Principal,
			"lease_ttl_ms": lease.TTLMs, "lease_epoch": lease.Epoch, "lease_expires_equal": lease.ExpiresAt == claimed.LeaseExpiresAt,
			"request_sha256": sha256Hex(claimX.Request), "response_sha256": sha256Hex(claimX.Response),
		})
	})

	c.Step("claim-forbidden", func(t *testing.T) {
		// Claim is an Agent action with a granted User sponsor: the User
		// owner and the outsider Agent (its sponsor has no grant) are refused
		// before any write.
		hints := map[string]string{}
		for _, r := range []string{v1host.RoleOwner, v1host.RoleOutsider} {
			label := "claim-forbidden." + r
			var x v1host.Exchange
			var err error
			s.zeroAround(t, label, func() {
				_, x, err = v1host.Q5ClaimNext(ctx, s.h.Client(), s.c, label, s.h.Credential(r), s.project(), []string{ids["beta"]})
			})
			if v1host.RefusalCode(err) != "forbidden" || x.HTTPStatus != http.StatusOK || x.Error == nil {
				t.Fatalf("%s claimNext: %v; want forbidden", r, err)
			}
			hints[r] = x.Error.Data.Hint
		}
		c.Note("h2-claim-refusals", hints)
	})

	c.Step("after-claim", func(t *testing.T) {
		owner := s.h.Credential(v1host.RoleOwner)
		s.zeroAround(t, "after-claim", func() {
			page, _, err := v1host.Q4Page(ctx, s.h.Client(), s.c, "after-claim.q4", owner, s.project(), 10, "")
			want := []string{ids["beta"], ids["gamma"]}
			if err != nil || !slices.Equal(page.IDs(), want) || page.NextCursor != "" || page.AsOf.Revision != claimHead {
				t.Fatalf("Q4 after the claim: %v %v at revision %d; want %v at %d", page.IDs(), err, page.AsOf.Revision, want, claimHead)
			}
			count, _, err := v1host.Q6Count(ctx, s.h.Client(), s.c, "after-claim.q6-count", owner, s.project())
			if err != nil || count.Count != 2 || count.AsOf.Revision != claimHead {
				t.Fatalf("Q6 count after the claim: %+v %v; want 2 at revision %d", count, err, claimHead)
			}
			summary, _, err := v1host.Q6ViewSummary(ctx, s.h.Client(), s.c, "after-claim.q6-view", owner, s.project(), h2Types())
			if err != nil || !sameCounts(summary.Groups.Counts, h2Summary()) || summary.AsOf.Revision != claimHead {
				t.Fatalf("Q6 summary after the claim: %+v %v; want %v at revision %d", summary, err, h2Summary(), claimHead)
			}
		})
		// The non-Users, the worker that now holds the claim lease included,
		// still read nothing at the claim revision.
		var seen map[string]any
		s.zeroAround(t, "after-claim.nonuser", func() {
			seen = requireNonUserReads(ctx, t, s, "after-claim.nonuser", claimHead)
		})
		c.Note("h2-after-claim-nonuser", seen)
	})

	c.Step("q5-null", func(t *testing.T) {
		var null v1host.Claim
		var err error
		after := s.writeAround(t, "q5-null", v1host.WriteDelta{Head: 1, Receipts: 1}, func() v1host.Exchange {
			null, nullX, err = v1host.Q5ClaimNext(ctx, s.h.Client(), s.c, "q5-null", s.h.Credential(v1host.RoleWorker), s.project(), []string{ids["alpha"]})
			return nullX
		})
		if err != nil || !null.Null || nullX.Replayed {
			t.Fatalf("Q5 null: %+v %v (replayed %t); want the JSON null", null, err, nullX.Replayed)
		}
		if after.Head != claimHead+1 {
			t.Fatalf("the terminal receipt landed at head %d, want %d", after.Head, claimHead+1)
		}
		c.Note("h2-null", map[string]any{"head": after.Head, "request_sha256": sha256Hex(nullX.Request), "response_sha256": sha256Hex(nullX.Response)})
	})

	c.Step("replay-null", func(t *testing.T) {
		x := s.replay(t, "replay-null", nullX)
		again, err := v1host.ParseClaim(x.Result)
		if err != nil || !again.Null {
			t.Fatalf("the null replay: %+v %v", again, err)
		}
	})

	c.Step("replay-claim", func(t *testing.T) {
		x := s.replay(t, "replay-claim", claimX)
		again, err := v1host.ParseClaim(x.Result)
		if err != nil || again.Null || !slices.Equal(again.IDs(), claimed.IDs()) || again.Revision != claimed.Revision {
			t.Fatalf("the claim replay: %+v %v", again, err)
		}
	})

	c.Step("wire-evidence", func(t *testing.T) {
		if n := checkReplayEvidence(t, rec, c.ID()); n != 2 {
			t.Fatalf("wire.jsonl holds %d replays of cell %s, want 2", n, c.ID())
		}
	})
}

// h2NonUsers are the H2 callers that are not Users: the Service, the Agent
// whose User sponsor holds the project grant, and the Agent whose sponsor
// holds none.
func h2NonUsers() []string {
	return []string{v1host.RoleVerifier, v1host.RoleWorker, v1host.RoleOutsider}
}

// requireNonUserReads sends, for each H2 non-User, the Q6 view.run type
// summary of the workload types, the Q6 bead.ready count and a Q4 page of
// up to 10 beads, labelled <label>.<role>.<read>. Each must answer HTTP 200
// with a well-formed result at revision: no group, a count of 0, and an
// empty page without a cursor. It returns the observed outcomes for the
// cell's notes.
func requireNonUserReads(ctx context.Context, t *testing.T, s session, label string, revision uint64) map[string]any {
	t.Helper()
	seen := map[string]any{"revision": revision}
	for _, r := range h2NonUsers() {
		cred := s.h.Credential(r)
		kind := cred.Principal.Kind
		if kind == "user" {
			t.Fatalf("role %s is a User; the non-User reads need a Service or an Agent", r)
		}
		summary, sx, err := v1host.Q6ViewSummary(ctx, s.h.Client(), s.c, label+"."+r+".q6-view", cred, s.project(), h2Types())
		if err != nil || sx.HTTPStatus != http.StatusOK || len(summary.Groups.Keys) != 0 || len(summary.Groups.Counts) != 0 || summary.AsOf.Revision != revision {
			t.Fatalf("%s (%s) view.run type summary: groups %v at revision %d (%v); want HTTP 200 with no group at revision %d",
				r, kind, summary.Groups.Counts, summary.AsOf.Revision, err, revision)
		}
		count, cx, err := v1host.Q6Count(ctx, s.h.Client(), s.c, label+"."+r+".q6-count", cred, s.project())
		if err != nil || cx.HTTPStatus != http.StatusOK || count.Count != 0 || count.Groups != nil || count.AsOf.Revision != revision {
			t.Fatalf("%s (%s) bead.ready countOnly: %d at revision %d (%v); want HTTP 200 with 0 at revision %d",
				r, kind, count.Count, count.AsOf.Revision, err, revision)
		}
		page, px, err := v1host.Q4Page(ctx, s.h.Client(), s.c, label+"."+r+".q4", cred, s.project(), 10, "")
		if err != nil || px.HTTPStatus != http.StatusOK || len(page.Items) != 0 || page.NextCursor != "" || page.AsOf.Revision != revision {
			t.Fatalf("%s (%s) bead.ready page: %v (cursor %t) at revision %d (%v); want HTTP 200 with no bead at revision %d",
				r, kind, page.IDs(), page.NextCursor != "", page.AsOf.Revision, err, revision)
		}
		seen[r] = map[string]any{"kind": kind, "view_groups": len(summary.Groups.Keys), "count": count.Count, "page_items": len(page.Items),
			"view_sha256": sha256Hex(sx.Response), "count_sha256": sha256Hex(cx.Response), "page_sha256": sha256Hex(px.Response)}
	}
	return seen
}

// methods sends rpc.methods with role's credential as a zero write and
// returns the listed methods.
func (s session) methods(t *testing.T, label, role string) []string {
	t.Helper()
	x := s.zero(t, label, s.h.Credential(role), "rpc.methods", map[string]any{}, v1host.Meta{})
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

// replay resends the exact request bytes of original with the worker's
// credential between two digests and requires a byte-identical zero-write
// replay.
func (s session) replay(t *testing.T, label string, original v1host.Exchange) v1host.Exchange {
	t.Helper()
	before := s.digest(t, label, "before")
	x := s.resend(label, s.h.Credential(v1host.RoleWorker), original)
	v1host.RequireReplay(t, label, original, x, before, s.digest(t, label, "after"))
	return x
}

// requireReadyTypes requires every ready item to carry the type of its
// workload bead.
func requireReadyTypes(t *testing.T, items []v1host.ReadyItem, ids map[string]string) {
	t.Helper()
	types := map[string]string{}
	for _, b := range h2Workload() {
		types[ids[b.name]] = b.typ
	}
	for _, item := range items {
		if want, ok := types[item.ID]; !ok || item.Type != want || item.Project != v1host.DefaultProject {
			t.Fatalf("ready item %s: type %q project %q; want a workload bead of type %q", item.ID, item.Type, item.Project, want)
		}
	}
}

// requestParams decodes the params members of the exact request bytes.
func requestParams(t *testing.T, x v1host.Exchange) map[string]json.RawMessage {
	t.Helper()
	var r struct {
		Params map[string]json.RawMessage `json:"params"`
	}
	if err := json.Unmarshal(x.Request, &r); err != nil {
		t.Fatalf("%s %s: decode the request: %v", x.Method, x.Step, err)
	}
	return r.Params
}

// viewDefinition returns the view definition of a view.run request, as
// sent.
func viewDefinition(t *testing.T, x v1host.Exchange) json.RawMessage {
	t.Helper()
	return requestParams(t, x)["definition"]
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

// sameCounts reports whether got holds exactly the keys and counts of want.
func sameCounts(got, want map[string]int) bool {
	if len(got) != len(want) {
		return false
	}
	for k, v := range want {
		if n, ok := got[k]; !ok || n != v {
			return false
		}
	}
	return true
}
