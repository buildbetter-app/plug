package v1vertical_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/integration/v1host"
)

// h4FixtureURL is the connection URL the H4 write carries in a bead field.
// It names no reachable database. H4 registers it as a literal secret, so
// evidence must show the placeholder wherever it occurs.
const h4FixtureURL = "postgres://fixture-user:fixture-pass@127.0.0.1:9/fixture"

// h4FixtureLabel is the literal-secret label of h4FixtureURL.
const h4FixtureLabel = "h4:fixture-url"

// h4Roles are the roles whose issued credentials H4 checks: a User, an
// Agent with a User sponsor and a Service principal.
func h4Roles() []string { return []string{v1host.RoleOwner, v1host.RoleWorker, v1host.RoleVerifier} }

// runH4Redaction is cell H4-redaction. The host issues API keys for a
// User, a sponsored Agent and a Service; each token is a registered literal
// secret and evidence names credentials only by role, principal and token
// SHA-256. Through the public route it then sends: two plain reads (the
// Service outcome is recorded); a refused read carrying the owner token in
// a request member; a write whose bead field holds a connection URL, its
// bead.get readback and a read of it by the owner and the Service; and a
// request with a well-formed but unissued API key. Each read or refusal is
// a zero write. Finally it scans every evidence file of the engine (and the
// PostgreSQL fixture file) for secrets, and checks every H4 redaction entry
// against the in-memory originals.
func runH4Redaction(t *testing.T, c *v1host.Cell, rec *v1host.Recorder, e v1host.Engine) {
	ctx, cancel := context.WithTimeout(context.Background(), cellTimeout)
	defer cancel()
	// Step and role names avoid "bearer" followed by a space: the
	// redactor's bearer rule would redact the next word in evidence text.
	c.Declare("credentials", "read-outcomes", "token-param", "connection-url", "service-read", "unissued-key", "secret-scan", "redaction-hashes")
	var s session
	var fake *v1host.Credential
	var subject string
	var subjectRevision uint64
	// sent holds every exchange of the cell in order: the transient
	// refusals a call was resent after (Exchange.Refused) are exchanges with
	// wire lines of their own, checked like the rest.
	var sent []v1host.Exchange
	keep := func(x v1host.Exchange) v1host.Exchange {
		sent = append(sent, x.Refused...)
		sent = append(sent, x)
		return x
	}

	c.Step("credentials", func(t *testing.T) {
		if err := rec.Redactor().AddSecret(h4FixtureLabel, []byte(h4FixtureURL)); err != nil {
			t.Fatal(err)
		}
		fake = newFakeBearer(t)
		rec.AddCredential(fake)
		s = openHost(ctx, t, c, rec, e, v1host.HostConfig{})
		for _, r := range h4Roles() {
			cred := s.h.Credential(r)
			if cred.Role != r || !samePrincipal(cred.Principal, role(t, r)) || len(cred.SHA256) != 64 {
				t.Fatalf("the %s credential is not bound to its default principal", r)
			}
			requireLiteral(t, rec, "credential:"+r, cred.TokenParam(), cred.SHA256)
		}
		requireLiteral(t, rec, "credential:"+fake.Role, fake.TokenParam(), fake.SHA256)
		requireLiteral(t, rec, h4FixtureLabel, h4FixtureURL, sha256Hex([]byte(h4FixtureURL)))
		checkBindCredentials(t, rec, c.ID(), s)
	})

	c.Step("read-outcomes", func(t *testing.T) {
		owner := keep(s.zero(t, "read-outcomes.owner", s.h.Credential(v1host.RoleOwner), "bead.ready", map[string]any{"limit": 1}, s.project()))
		requireEmptyReady(t, owner, 1)
		verifier := keep(s.zero(t, "read-outcomes.verifier", s.h.Credential(v1host.RoleVerifier), "bead.ready", map[string]any{"limit": 1}, s.project()))
		c.Note("h4-verifier-read", map[string]any{"http_status": verifier.HTTPStatus, "error_code": verifier.ErrorCode, "result": len(verifier.Result) != 0})
		// The authenticated Service is admitted and its read is answered:
		// bead.ready postfilters by CP7 Read (principal-kind User only), so
		// it gets an empty page rather than a refusal. Observed on both
		// engines (attempt 49); step service-read shows the filter with a
		// bead in the store.
		requireEmptyReady(t, verifier, 1)
	})

	c.Step("token-param", func(t *testing.T) {
		owner := s.h.Credential(v1host.RoleOwner)
		x := keep(s.zero(t, "token-param", owner, "bead.ready", map[string]any{"limit": 1, "token": owner.TokenParam()}, s.project()))
		v1host.RequireErrorCode(t, x, http.StatusOK, "invalid_params")
		if !strings.Contains(x.Error.Data.Hint, `"token"`) {
			t.Fatalf("the refusal hint %q does not name the token parameter", x.Error.Data.Hint)
		}
		quoted, err := json.Marshal(owner.TokenParam())
		if err != nil {
			t.Fatal(err)
		}
		token := quoted[1 : len(quoted)-1]
		if !bytes.Contains(x.Request, append([]byte(`"token":`), quoted...)) {
			t.Fatal("the in-memory request does not carry the owner token")
		}
		echoed := bytes.Contains(x.Response, token)
		w := wireLine(t, rec, x.Seq)
		if !w.RequestRedacted || w.RequestSHA256 != sha256Hex(x.Request) || bytes.Contains(w.RequestBytes, token) ||
			!bytes.Contains(w.RequestBytes, []byte(`"token":"`+v1host.Redacted+`"`)) {
			t.Fatal("the wire.jsonl request is not the redacted owner request")
		}
		if w.ResponseRedacted != echoed || bytes.Contains(w.ResponseBytes, token) {
			t.Fatalf("the wire.jsonl response: redacted %t, token echoed by the server %t", w.ResponseRedacted, echoed)
		}
		r := redactionOf(t, rec, c.ID(), x.Seq, "request")
		if r.OriginalSHA256 != sha256Hex(x.Request) || r.RedactedSHA256 != sha256Hex(w.RequestBytes) || !hasMatch(r, "field:token", owner.SHA256) {
			t.Fatalf("redactions.jsonl entry of the token request: rules %v", r.Rules)
		}
		c.Note("h4-token-refusal", map[string]any{"error_code": x.ErrorCode, "token_echoed": echoed, "rules": r.Rules})
	})

	c.Step("connection-url", func(t *testing.T) {
		x, commit := s.write(t, "connection-url.create", s.h.Credential(v1host.RoleWorker), "bead.create",
			map[string]any{"type": "issue", "fields": map[string]any{"title": "redaction control", "description": h4FixtureURL}},
			v1host.WriteDelta{Head: 1, Receipts: 1, Records: 1})
		keep(x)
		if len(commit.Results) != 1 || commit.Results[0].Ref.ID == "" {
			t.Fatalf("bead.create: %d results", len(commit.Results))
		}
		subject, subjectRevision = commit.Results[0].Ref.ID, commit.Revision
		requireURLRedacted(t, rec, c.ID(), x, "request")
		requireURLRedacted(t, rec, c.ID(), x, "response")
		get := keep(s.zero(t, "connection-url.get", s.h.Credential(v1host.RoleOwner), "bead.get", map[string]any{"id": map[string]any{"id": subject}}, s.project()))
		v1host.RequireOK(t, get)
		var got beadGetResult
		decodeResult(t, get, &got)
		if got.Bead.ID != subject || got.Bead.Fields["description"] != h4FixtureURL || got.Bead.Fields["title"] != "redaction control" {
			t.Fatal("bead.get does not return the stored connection URL field")
		}
		requireURLRedacted(t, rec, c.ID(), get, "response")
	})

	c.Step("service-read", func(t *testing.T) {
		// With one bead in the store, the owner (User) reads it and the
		// Service reads an empty page at the same revision: CP7 Read
		// filters the Service, it does not refuse it.
		owner := keep(s.zero(t, "service-read.owner", s.h.Credential(v1host.RoleOwner), "bead.ready", map[string]any{"limit": 10}, s.project()))
		v1host.RequireOK(t, owner)
		var page readyPage
		decodeResult(t, owner, &page)
		var items []beadRecord
		for _, raw := range page.Items {
			var b beadRecord
			if err := json.Unmarshal(raw, &b); err != nil {
				t.Fatal(err)
			}
			items = append(items, b)
		}
		if len(items) != 1 || items[0].ID != subject || page.AsOf.Revision != subjectRevision || page.NextCursor != "" {
			t.Fatalf("owner bead.ready: %d items, subject first %t, revision %d (want %d)", len(items), len(items) > 0 && items[0].ID == subject, page.AsOf.Revision, subjectRevision)
		}
		verifier := keep(s.zero(t, "service-read.verifier", s.h.Credential(v1host.RoleVerifier), "bead.ready", map[string]any{"limit": 10}, s.project()))
		requireEmptyReady(t, verifier, subjectRevision)
		c.Note("h4-service-read", map[string]any{"owner_items": len(items), "verifier_items": 0, "revision": subjectRevision})
	})

	c.Step("unissued-key", func(t *testing.T) {
		x := keep(s.zero(t, "unissued-key", fake, "bead.ready", map[string]any{"limit": 1}, s.project()))
		v1host.RequireErrorCode(t, x, http.StatusUnauthorized, "unauthenticated")
		if w := wireLine(t, rec, x.Seq); w.Role != fake.Role || w.Principal != nil || w.CredentialSHA256 != fake.SHA256 || w.HTTPStatus != http.StatusUnauthorized {
			t.Fatalf("wire.jsonl unissued-key line: role %q principal %t status %d", w.Role, w.Principal != nil, w.HTTPStatus)
		}
	})

	c.Step("secret-scan", func(t *testing.T) {
		summary := rec.ScanSecrets(t)
		if len(summary.Hits) != 0 {
			t.Fatalf("the evidence secret scan found %d hits", len(summary.Hits))
		}
		root := os.Getenv(v1host.OutputsEnv)
		var files []string
		for _, name := range summary.Files {
			if !filepath.IsAbs(name) {
				name = filepath.Join(root, name)
			}
			files = append(files, name)
		}
		want := []string{v1host.CellsFile, v1host.WireFile, v1host.DigestsFile, v1host.RedactionsFile, v1host.EnginesFile, v1host.HostsFile, v1host.NotesFile}
		for i, name := range want {
			want[i] = filepath.Join(rec.Dir(), name)
		}
		if e.Name == v1host.EnginePostgres {
			want = append(want, v1host.ProcessPostgres().EvidencePath(root))
		}
		for _, path := range want {
			if !slices.Contains(files, path) {
				t.Fatalf("the secret scan did not read %s", filepath.Base(path))
			}
		}
		// Five issued tokens, the fake bearer, the fixture URL, the cursor
		// key and the DSN material of the cell's fresh location, at least.
		if least := 8 + len(e.Secrets()); summary.Literals < least {
			t.Fatalf("the scan checked %d registered literals, want at least %d", summary.Literals, least)
		}
		views := strictScan(t, files)
		if t.Failed() {
			t.FailNow()
		}
		c.Note("h4-secret-scan", map[string]any{
			"files": len(files), "bytes": summary.Bytes, "views": summary.Views, "literals": summary.Literals,
			"hits": len(summary.Hits), "strict_views": views, "strict_needles": len(evidenceNeedles()) + 1,
		})
	})

	c.Step("redaction-hashes", func(t *testing.T) {
		wire := map[int]wireRecord{}
		for _, l := range readJSONL[wireRecord](t, rec, v1host.WireFile) {
			if l.Cell == c.ID() {
				wire[l.Seq] = l
			}
		}
		if len(wire) != len(sent) {
			t.Fatalf("wire.jsonl holds %d exchanges of %s, the cell sent %d", len(wire), c.ID(), len(sent))
		}
		logged := map[string]redactionRecord{}
		for _, r := range readJSONL[redactionRecord](t, rec, v1host.RedactionsFile) {
			if r.Cell != c.ID() {
				continue
			}
			key := fmt.Sprintf("%d/%s", r.Seq, r.Field)
			if _, dup := logged[key]; dup {
				t.Fatalf("redactions.jsonl logs exchange %s twice", key)
			}
			logged[key] = r
		}
		checked := 0
		for _, x := range sent {
			w, ok := wire[x.Seq]
			if !ok {
				t.Fatalf("exchange %d (%s) is missing from wire.jsonl", x.Seq, x.Step)
			}
			for _, field := range []string{"request", "response"} {
				original, shown, shownSHA := x.Request, w.RequestBytes, w.RequestSHA256
				if field == "response" {
					original, shown, shownSHA = x.Response, w.ResponseBytes, w.ResponseSHA256
				}
				if shownSHA != sha256Hex(original) {
					t.Fatalf("exchange %d %s: the wire.jsonl SHA-256 is not that of the in-memory original", x.Seq, field)
				}
				again := rec.Redactor().Redact(original)
				r, has := logged[fmt.Sprintf("%d/%s", x.Seq, field)]
				if again.Changed() != has {
					t.Fatalf("exchange %d %s: redaction logged %t, re-redaction changes the bytes %t", x.Seq, field, has, again.Changed())
				}
				if !has {
					if !bytes.Equal(shown, original) {
						t.Fatalf("exchange %d %s: unredacted evidence differs from the original", x.Seq, field)
					}
					continue
				}
				if r.Step != x.Step || r.OriginalSHA256 != sha256Hex(original) || r.OriginalSHA256 != again.OriginalSHA256 ||
					r.RedactedSHA256 != again.RedactedSHA256 || r.RedactedSHA256 != sha256Hex(shown) || !slices.Equal(r.Rules, again.Rules) ||
					len(r.Matches) != len(again.Matches) {
					t.Fatalf("exchange %d %s: the redactions.jsonl entry does not reproduce from the in-memory original", x.Seq, field)
				}
				for i, m := range r.Matches {
					if m.Rule != again.Matches[i].Rule || m.OriginalSHA256 != again.Matches[i].OriginalSHA256 {
						t.Fatalf("exchange %d %s: match %d does not reproduce", x.Seq, field, i)
					}
				}
				checked++
			}
		}
		if checked != len(logged) {
			t.Fatalf("%d redactions.jsonl entries of %s, %d match an exchange of the cell", len(logged), c.ID(), checked)
		}
		for _, want := range []struct{ step, field, rule string }{
			{"token-param", "request", "field:token"},
			{"connection-url.create", "request", "literal:" + h4FixtureLabel},
			{"connection-url.create", "response", "literal:" + h4FixtureLabel},
			{"connection-url.get", "response", "literal:" + h4FixtureLabel},
			{"service-read.owner", "response", "literal:" + h4FixtureLabel},
		} {
			if !slices.ContainsFunc(slices.Collect(maps.Values(logged)), func(r redactionRecord) bool {
				return r.Step == want.step && r.Field == want.field && slices.Contains(r.Rules, want.rule)
			}) {
				t.Fatalf("redactions.jsonl lacks the %s %s redaction by %s", want.step, want.field, want.rule)
			}
		}
		c.Note("h4-redactions", map[string]any{"exchanges": len(sent), "entries": len(logged), "checked": checked})
	})
}

// newFakeBearer returns a credential with a well-formed Plug API key
// (plg_k_<32 hex>_<43 base64url>) that no issuer issued: a random key ID
// and secret. It has no principal.
func newFakeBearer(t *testing.T) *v1host.Credential {
	t.Helper()
	var id [16]byte
	var secret [32]byte
	if _, err := rand.Read(id[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := rand.Read(secret[:]); err != nil {
		t.Fatal(err)
	}
	c, err := v1host.NewCredential("unissued", model.PrincipalRef{}, "plg_k_"+hex.EncodeToString(id[:])+"_"+base64.RawURLEncoding.EncodeToString(secret[:]))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// requireLiteral requires that value is a registered literal secret of the
// recorder under label: redacting it inside a probe document replaces it
// whole by the literal rule, and the match hashes to sha.
func requireLiteral(t *testing.T, rec *v1host.Recorder, label string, value any, sha string) {
	t.Helper()
	probe, err := json.Marshal(map[string]any{"probe": value})
	if err != nil {
		t.Fatal(err)
	}
	red := rec.Redactor().Redact(probe)
	if string(red.Redacted) != `{"probe":"`+v1host.Redacted+`"}` || len(red.Matches) != 1 || red.Matches[0].Rule != "literal:"+label || red.Matches[0].OriginalSHA256 != sha {
		t.Fatalf("%s is not a registered literal secret (rules %v)", label, red.Rules)
	}
}

// checkBindCredentials requires that the cell's host-bind note names each
// issued credential only by role, principal and token SHA-256, with the
// hashes of the host's current credentials.
func checkBindCredentials(t *testing.T, rec *v1host.Recorder, cell string, s session) {
	t.Helper()
	var binds []noteRecord
	for _, n := range readJSONL[noteRecord](t, rec, v1host.NotesFile) {
		if n.Cell == cell && n.Kind == "host-bind" {
			binds = append(binds, n)
		}
	}
	if len(binds) != 1 {
		t.Fatalf("notes.jsonl holds %d host-bind notes of %s, want 1", len(binds), cell)
	}
	var note struct {
		Credentials []map[string]json.RawMessage `json:"credentials"`
	}
	if err := json.Unmarshal(binds[0].Value, &note); err != nil {
		t.Fatal(err)
	}
	if len(note.Credentials) != len(s.h.Principals()) {
		t.Fatalf("the host-bind note names %d credentials for %d principals", len(note.Credentials), len(s.h.Principals()))
	}
	for _, entry := range note.Credentials {
		var keys []string
		for k := range entry {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		var r, sha string
		if !slices.Equal(keys, []string{"credential_sha256", "principal", "role"}) ||
			json.Unmarshal(entry["role"], &r) != nil || json.Unmarshal(entry["credential_sha256"], &sha) != nil {
			t.Fatalf("a host-bind credential carries members %v, want role, principal and credential_sha256", keys)
		}
		if sha != s.h.Credential(r).SHA256 {
			t.Fatalf("the host-bind note hashes the %s credential differently", r)
		}
	}
}

// redactionOf returns the redactions.jsonl entry of one field of exchange
// seq of cell.
func redactionOf(t *testing.T, rec *v1host.Recorder, cell string, seq int, field string) redactionRecord {
	t.Helper()
	for _, r := range readJSONL[redactionRecord](t, rec, v1host.RedactionsFile) {
		if r.Cell == cell && r.Seq == seq && r.Field == field {
			return r
		}
	}
	t.Fatalf("redactions.jsonl has no %s entry for exchange %d", field, seq)
	return redactionRecord{}
}

func hasMatch(r redactionRecord, rule, sha string) bool {
	return slices.ContainsFunc(r.Matches, func(m redactionMatch) bool { return m.Rule == rule && m.OriginalSHA256 == sha })
}

// requireURLRedacted requires that one field of x holds the fixture URL in
// memory and that its wire.jsonl evidence shows the placeholder in its
// place (the description member), with no part of the URL left, and a
// redactions.jsonl entry by the URL's literal rule hashing the original.
func requireURLRedacted(t *testing.T, rec *v1host.Recorder, cell string, x v1host.Exchange, field string) {
	t.Helper()
	w := wireLine(t, rec, x.Seq)
	original, shown, redacted := x.Request, w.RequestBytes, w.RequestRedacted
	if field == "response" {
		original, shown, redacted = x.Response, w.ResponseBytes, w.ResponseRedacted
	}
	if !bytes.Contains(original, []byte(`"description":"`+h4FixtureURL+`"`)) {
		t.Fatalf("exchange %d %s: the in-memory %s does not hold the exact connection URL", x.Seq, x.Step, field)
	}
	if !redacted || !bytes.Contains(shown, []byte(`"description":"`+v1host.Redacted+`"`)) {
		t.Fatalf("exchange %d %s: the wire.jsonl %s does not show the placeholder for the URL", x.Seq, x.Step, field)
	}
	for _, part := range []string{"postgres:", "fixture-user", "fixture-pass", "127.0.0.1:9/"} {
		if bytes.Contains(shown, []byte(part)) {
			t.Fatalf("exchange %d %s: the wire.jsonl %s keeps part of the URL", x.Seq, x.Step, field)
		}
	}
	r := redactionOf(t, rec, cell, x.Seq, field)
	if r.OriginalSHA256 != sha256Hex(original) || r.RedactedSHA256 != sha256Hex(shown) || !hasMatch(r, "literal:"+h4FixtureLabel, sha256Hex([]byte(h4FixtureURL))) {
		t.Fatalf("exchange %d %s: the redactions.jsonl %s entry does not hash the original (rules %v)", x.Seq, x.Step, field, r.Rules)
	}
}
