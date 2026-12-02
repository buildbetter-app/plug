package v1presence_test

import (
	"bytes"
	"encoding/json"
	"strconv"
	"strings"
	"testing"

	"github.com/buildbetter-app/plugs/internal/core/presence"
	"github.com/buildbetter-app/plugs/internal/core/principal"
)

// secrets lists byte strings that identify protected records: handles,
// nonces, record keys, credential identifiers and enrolled public keys.
func (h *host) protectedMarkers(extra ...string) [][]byte {
	h.t.Helper()
	markers := [][]byte{[]byte("principal/"), []byte("presence/"), []byte("presence.challenge"), []byte("principal.credential")}
	for _, id := range h.ids {
		markers = append(markers, []byte(id.credential.ID), []byte(id.credential.Signature))
		if id.authenticator != nil {
			markers = append(markers, []byte(id.authenticator.CredentialID()), []byte(id.authenticator.PublicKeyPKIX()))
		}
	}
	for key := range h.protectedKeys() {
		markers = append(markers, []byte(key))
	}
	for _, s := range extra {
		markers = append(markers, []byte(s))
	}
	return markers
}

func (h *host) noDisclosure(step string, data []byte, markers [][]byte) {
	h.t.Helper()
	for _, m := range markers {
		if len(m) != 0 && bytes.Contains(data, m) {
			h.t.Fatalf("%s: ordinary response discloses protected material %q", step, m)
		}
	}
}

// refusedOrdinary requires a typed refusal with no result. The exact code is
// recorded; it must be one of the closed refusal codes an ordinary route
// returns for an unaddressable or protected target.
func (h *host) refusedOrdinary(step string, r reply) {
	h.t.Helper()
	if r.Error == nil || len(r.Result) != 0 {
		h.t.Fatalf("%s: ordinary route accepted a protected target: HTTP %d %s", step, r.Status, r.Response)
	}
	switch r.Error.Data.Code {
	case "not_found", "invalid_params", "protected_record", "forbidden", "precondition_failed":
	default:
		h.t.Fatalf("%s: unexpected refusal code %q: %s", step, r.Error.Data.Code, r.Response)
	}
}

// P6-disclosure: ordinary reads, history and events do not disclose protected
// record contents, and ordinary writes cannot create or modify them.
func TestP6Disclosure(t *testing.T) {
	engines(t, func(t *testing.T, e engine) {
		h := newHost(t, e, "P6-disclosure")
		baseline := h.digest()
		// Every protected write so far (registry, issuance, enrollment) left
		// the graph plane as seeded: one ontology fixture changeset.
		if baseline.Head != "1" {
			t.Fatalf("protected registry writes moved the graph head to %s", baseline.Head)
		}
		begun := h.confirmed("confirm", "alice", attestOperation("p6"), gateBinding("p6"))
		pending, r := h.begin("begin-pending", "bob", attestOperation("p6-bob"), nil)
		h.ok("begin-pending", r)
		afterCeremony := h.graphUnchanged("ceremonies", baseline)
		markers := h.protectedMarkers(begun.ChallengeID, pending.ChallengeID, begun.PublicKey.Challenge, pending.PublicKey.Challenge)
		keys := h.protectedKeys()
		if len(keys) == 0 {
			t.Fatal("no protected records were written")
		}
		h.ev.readback("protected-inventory", "protected checkpoint keys and generations", keys)

		// Labelled SQL readback: no protected key in any graph-plane table.
		h.noGraphFootprint("graph-footprint")

		// Ordinary reads, as the human owner and as the agent.
		head, err := strconv.Atoi(afterCeremony.Head)
		if err != nil {
			t.Fatal(err)
		}
		reads := []struct {
			step   string
			who    string
			method string
			params map[string]any
		}{
			{"bead-ready", "alice", "bead.ready", map[string]any{"limit": 1000}},
			{"gate-list", "alice", "gate.list", map[string]any{"all": true}},
			{"history-query", "alice", "history.query", map[string]any{"asOf": map[string]any{"revision": head}, "limit": 1000}},
			{"bead-ready-agent", "worker", "bead.ready", map[string]any{"limit": 1000}},
		}
		for _, read := range reads {
			before := h.digest()
			r := h.call(read.step, read.who, read.method, read.params)
			h.noDisclosure(read.step, r.Response, markers)
			h.conserve(read.step, before)
		}
		// Direct addressing of protected records through ordinary reads.
		challengeKey := presence.ChallengeKey(begun.ChallengeID)
		credentialKey := principal.CredentialKey(installation, peopleIssuer, h.ids["alice"].credential.ID)
		for i, target := range []map[string]any{
			{"key": challengeKey}, {"key": credentialKey}, {"id": challengeKey}, {"id": begun.ChallengeID}, {"id": "hum-alice"},
		} {
			step := "bead-get-protected-" + strconv.Itoa(i)
			before := h.digest()
			r := h.call(step, "alice", "bead.get", map[string]any{"id": target})
			h.refusedOrdinary(step, r)
			h.noDisclosure(step, r.Response, markers)
			h.conserve(step, before)
			step = "history-get-protected-" + strconv.Itoa(i)
			r = h.call(step, "alice", "history.get", map[string]any{"ref": target, "asOf": map[string]any{"revision": head}})
			h.refusedOrdinary(step, r)
			h.noDisclosure(step, r.Response, markers)
			h.conserve(step, before)
		}
		// The fixed host binds neither event.list nor bead.list; the protected
		// plane produces no changeset or event for any reader to scan.
		before := h.digest()
		r = h.call("event-list", "alice", "event.list", map[string]any{"filter": map[string]any{"events": []string{"bead.created"}}, "limit": 10})
		h.refusedCode("event-list", r, "method_not_found")
		h.conserve("event-list", before)
		r = h.call("bead-list", "alice", "bead.list", map[string]any{"limit": 10})
		h.refusedCode("bead-list", r, "method_not_found")
		h.noDisclosure("bead-list", r.Response, markers)
		h.conserve("bead-list", before)

		// Ordinary writes: the authorized agent can write ordinary records
		// (control), and cannot create or modify protected ones.
		before = h.digest()
		created := h.call("ordinary-create", "worker", "bead.create", map[string]any{"type": "issue", "fields": map[string]any{"title": "ordinary control"},
			"_meta": map[string]any{"project": project, "idempotencyKey": idemKey("p6-create")}})
		h.ok("ordinary-create", created)
		after := h.digest()
		if after.Protected != before.Protected || after.Graph == before.Graph {
			t.Fatalf("ordinary create: protected %s->%s graph %s->%s", before.Protected, after.Protected, before.Graph, after.Graph)
		}
		h.noDisclosure("ordinary-create", created.Response, markers)
		h.noGraphFootprint("graph-footprint-after-create")
		writes := []struct {
			step   string
			method string
			params map[string]any
		}{
			{"update-challenge-key", "bead.update", map[string]any{"id": map[string]any{"key": challengeKey}, "fields": map[string]any{"title": "x"}}},
			{"update-credential-key", "bead.update", map[string]any{"id": map[string]any{"key": credentialKey}, "fields": map[string]any{"status": "retired"}}},
			{"update-challenge-id", "bead.update", map[string]any{"id": map[string]any{"id": challengeKey}, "fields": map[string]any{"title": "x"}}},
			{"update-principal-node", "bead.update", map[string]any{"id": map[string]any{"id": "hum-alice"}, "fields": map[string]any{"employment": "former"}}},
			{"create-under-protected-parent", "bead.create", map[string]any{"type": "issue", "fields": map[string]any{"title": "x"}, "parent": map[string]any{"key": challengeKey}}},
			{"tx-apply-protected", "tx.apply", map[string]any{"changeSet": map[string]any{"ops": []any{
				map[string]any{"kind": "patch", "target": map[string]any{"key": credentialKey}, "fields": map[string]any{"status": "active"}}}}}},
			{"tx-apply-protected-id", "tx.apply", map[string]any{"changeSet": map[string]any{"ops": []any{
				map[string]any{"kind": "patch", "target": map[string]any{"id": challengeKey}, "fields": map[string]any{"state": "confirmed"}}}}}},
		}
		for i, w := range writes {
			w.params["_meta"] = map[string]any{"project": project, "idempotencyKey": idemKey("p6-write-" + strconv.Itoa(i))}
			before := h.digest()
			r := h.call(w.step, "worker", w.method, w.params)
			h.refusedOrdinary(w.step, r)
			h.noDisclosure(w.step, r.Response, markers)
			h.conserve(w.step, before)
		}
		// The protected records are untouched and the ceremony still works.
		if got := h.protectedKeys(); !equalStringMaps(got, keys) {
			t.Fatalf("protected inventory changed: %v -> %v", keys, got)
		}
		h.requireState("protected-challenge-intact", begun.ChallengeID, presence.StateConfirmed)
		h.ok("pending-still-completes", h.complete("pending-still-completes", "bob", pending.ChallengeID, h.assert("bob", pending.PublicKey)))
	})
}

func equalStringMaps(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

// noGraphFootprint is labelled SQL readback: no graph-plane row (records,
// versions, changesets, lock-state history, receipts) names a protected key.
func (h *host) noGraphFootprint(step string) {
	h.t.Helper()
	db := h.sqlHandle()
	defer db.Close()
	tables := sqliteGraphTables
	if h.e.name == "postgres" {
		tables = postgresGraphTables
	}
	counts := map[string]int{}
	for _, table := range tables {
		rows, err := db.QueryContext(h.ctx, "SELECT * FROM "+table)
		if err != nil {
			h.t.Fatal(err)
		}
		lines, err := rowLines(rows)
		if err != nil {
			h.t.Fatal(err)
		}
		counts[table] = len(lines)
		for _, line := range lines {
			for _, marker := range []string{"principal/", "presence/"} {
				if strings.Contains(line, marker) || strings.Contains(line, hexOf(marker)) {
					h.t.Fatalf("%s: graph table %s holds a protected key", step, table)
				}
			}
		}
	}
	raw, _ := json.Marshal(counts)
	h.ev.readback(step, "graph-plane row counts with no protected key", json.RawMessage(raw))
}

func hexOf(s string) string {
	const digits = "0123456789abcdef"
	out := make([]byte, 0, len(s)*2)
	for i := 0; i < len(s); i++ {
		out = append(out, digits[s[i]>>4], digits[s[i]&0x0f])
	}
	return string(out)
}
