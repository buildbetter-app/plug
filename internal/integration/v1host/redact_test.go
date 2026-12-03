package v1host

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

// Unit tests of the redactor on synthetic bytes. They are not acceptance
// cells.

func ruleCounts(x Redaction) map[string]int {
	out := map[string]int{}
	for _, m := range x.Matches {
		out[m.Rule]++
	}
	return out
}

func requireRedaction(t *testing.T, x Redaction, original []byte) {
	t.Helper()
	if x.OriginalSHA256 != sha256Hex(original) || x.RedactedSHA256 != sha256Hex(x.Redacted) {
		t.Fatalf("redaction hashes do not hash the original and the redacted bytes")
	}
	if x.Changed() != (len(x.Matches) != 0) || x.Changed() != (len(x.Rules) != 0) {
		t.Fatalf("Changed, Matches and Rules disagree: %+v", x)
	}
	for _, rule := range x.Rules {
		if !slices.ContainsFunc(x.Matches, func(m RedactionMatch) bool { return m.Rule == rule }) {
			t.Fatalf("rule %s has no match", rule)
		}
	}
}

func TestRedactCredentialFields(t *testing.T) {
	r := NewRedactor()
	defaults := DefaultCredentialFields()
	for _, want := range []string{"bearer", "clientSecret", "statusSecret", "token", "authorization", "dsn", "password", "seed"} {
		if !slices.Contains(defaults, want) {
			t.Fatalf("default credential fields lack %s: %v", want, defaults)
		}
	}
	defaults[0] = "changed"
	if DefaultCredentialFields()[0] == "changed" {
		t.Fatal("DefaultCredentialFields shares its slice")
	}
	for _, name := range DefaultCredentialFields() {
		for _, spelled := range []string{name, strings.ToUpper(name)} {
			value := `s3cr\"et\\-` + spelled
			doc := []byte(`{"keep":"visible","` + spelled + `" : "` + value + `","n":1}`)
			x := r.Redact(doc)
			want := `{"keep":"visible","` + spelled + `" : "<redacted>","n":1}`
			if string(x.Redacted) != want {
				t.Fatalf("field %s:\n got %s\nwant %s", spelled, x.Redacted, want)
			}
			requireRedaction(t, x, doc)
			if len(x.Matches) != 1 || x.Matches[0].Rule != "field:"+spelled || x.Matches[0].OriginalSHA256 != sha256Hex([]byte(value)) {
				t.Fatalf("field %s matches: %+v", spelled, x.Matches)
			}
			if !json.Valid(x.Redacted) {
				t.Fatalf("redacting %s broke the JSON document", spelled)
			}
		}
	}
	nested := []byte(`{"auth":{"clientSecret":"a","bearer":"b"},"list":[{"password":"c"}]}`)
	x := r.Redact(nested)
	if string(x.Redacted) != `{"auth":{"clientSecret":"<redacted>","bearer":"<redacted>"},"list":[{"password":"<redacted>"}]}` {
		t.Fatalf("nested members: %s", x.Redacted)
	}
	if got := x.Rules; !slices.Equal(got, []string{"field:clientSecret", "field:bearer", "field:password"}) {
		t.Fatalf("rules in first-fired order: %v", got)
	}
	// Other names, other value types and the placeholder stay as they are.
	for _, doc := range []string{
		`{"tokens":"a"}`, `{"token_id":"a"}`, `{"secretary":"a"}`, `{"credential_sha256":"abc"}`,
		`{"token":null}`, `{"token":12}`, `{"note":"token"}`, `{"token":"<redacted>"}`, `{"hint":"unknown parameter \"token\""}`,
	} {
		if x := r.Redact([]byte(doc)); x.Changed() || string(x.Redacted) != doc {
			t.Fatalf("%s changed to %s", doc, x.Redacted)
		}
	}
}

// TestRedactCredentialSuffixes checks the suffix rule: any member name that
// ends in secret, token or password (any case, after letters, digits, "_"
// and "-") is a credential member, so the identity.stop statusSecret and its
// other spellings are redacted without being listed; names that only contain
// those words, and values that are not strings, stay as they are.
func TestRedactCredentialSuffixes(t *testing.T) {
	r := NewRedactor()
	if got := CredentialFieldSuffixes(); !slices.Equal(got, []string{"secret", "token", "password"}) {
		t.Fatalf("credential field suffixes: %v", got)
	}
	suffixes := CredentialFieldSuffixes()
	suffixes[0] = "changed"
	if CredentialFieldSuffixes()[0] == "changed" {
		t.Fatal("CredentialFieldSuffixes shares its slice")
	}
	statusSecret := strings.Repeat("0f", 32) // the 64-hex shape of a status secret
	for _, name := range []string{
		"statusSecret", "status_secret", "StatusSecret", "STATUS-SECRET", "stopSecret", "webhookSecret",
		"sessionToken", "x_refresh_token", "csrfToken", "adminPassword", "NEW_PASSWORD",
	} {
		doc := []byte(`{"keep":"visible","` + name + `":"` + statusSecret + `","n":1}`)
		x := r.Redact(doc)
		if want := `{"keep":"visible","` + name + `":"<redacted>","n":1}`; string(x.Redacted) != want {
			t.Fatalf("member %s:\n got %s\nwant %s", name, x.Redacted, want)
		}
		requireRedaction(t, x, doc)
		if len(x.Matches) != 1 || x.Matches[0].Rule != "field:"+name || x.Matches[0].OriginalSHA256 != sha256Hex([]byte(statusSecret)) {
			t.Fatalf("member %s matches: %+v", name, x.Matches)
		}
	}
	for _, doc := range []string{
		`{"secretRef":"a"}`, `{"tokenType":"Bearer"}`, `{"tokens":"a"}`, `{"passwords":"a"}`, `{"passwordPolicy":"a"}`,
		`{"statusSecretSha256":"abc"}`, `{"status secret":"a"}`, `{"x.token":"a"}`,
		`{"statusSecret":null}`, `{"statusSecret":7}`, `{"statusSecret":{"nested":1}}`, `{"note":"statusSecret"}`,
		`{"hint":"unknown parameter \"statusSecret\""}`, `{"statusSecret":"<redacted>"}`,
	} {
		if x := r.Redact([]byte(doc)); x.Changed() || string(x.Redacted) != doc {
			t.Fatalf("%s changed to %s", doc, x.Redacted)
		}
	}
	// The suffix rule stays in force after AddField recompiles the rule.
	if err := r.AddField("sessionCookie"); err != nil {
		t.Fatal(err)
	}
	if x := r.Redact([]byte(`{"stopSecret":"a","sessionCookie":"b"}`)); string(x.Redacted) != `{"stopSecret":"<redacted>","sessionCookie":"<redacted>"}` {
		t.Fatalf("after AddField: %s", x.Redacted)
	}
}

func TestRedactAddField(t *testing.T) {
	r := NewRedactor()
	doc := []byte(`{"sessionCookie":"abc","SESSIONCOOKIE":"def"}`)
	if r.Redact(doc).Changed() {
		t.Fatal("an unlisted field was redacted")
	}
	if err := r.AddField("sessionCookie"); err != nil {
		t.Fatal(err)
	}
	if err := r.AddField("SessionCookie"); err != nil {
		t.Fatal(err)
	}
	if got := r.Fields(); len(got) != len(DefaultCredentialFields())+1 || got[len(got)-1] != "sessionCookie" {
		t.Fatalf("fields after AddField: %v", got)
	}
	x := r.Redact(doc)
	if string(x.Redacted) != `{"sessionCookie":"<redacted>","SESSIONCOOKIE":"<redacted>"}` || !slices.Equal(x.Rules, []string{"field:sessionCookie", "field:SESSIONCOOKIE"}) {
		t.Fatalf("added field: %s %v", x.Redacted, x.Rules)
	}
	requireRedaction(t, x, doc)
	for _, bad := range []string{"", "1abc", "a b", `a"b`, "a.b", "a|b"} {
		if r.AddField(bad) == nil {
			t.Fatalf("field name %q accepted", bad)
		}
	}
	if NewRedactor().Redact(doc).Changed() {
		t.Fatal("redactors share their field list")
	}
}

func TestRedactConnectionURLs(t *testing.T) {
	r := NewRedactor()
	for _, c := range []struct{ in, want string }{
		{`{"description":"postgres://fixture-user:fixture-pass@127.0.0.1:9/fixture"}`, `{"description":"<redacted>"}`},
		{`{"d":"see postgresql://u@h:1/db?sslmode=disable\u0026application_name=x now"}`, `{"d":"see <redacted> now"}`},
		{`{"d":"dial \"postgres://u@h/db\" failed"}`, `{"d":"dial \"<redacted>\" failed"}`},
		{`{"d":"POSTGRES:\/\/u@h\/db"}`, `{"d":"<redacted>"}`},
		{"dial sqlite://x.db and mysql://root@db/x then FILE:///tmp/a.db?mode=rw\n", "dial <redacted> and <redacted> then <redacted>\n"},
		{`{"d":"no url: postgres:/x or http://127.0.0.1:1/rpc/v1"}`, `{"d":"no url: postgres:/x or http://127.0.0.1:1/rpc/v1"}`},
	} {
		x := r.Redact([]byte(c.in))
		if string(x.Redacted) != c.want {
			t.Fatalf("%s:\n got %s\nwant %s", c.in, x.Redacted, c.want)
		}
		requireRedaction(t, x, []byte(c.in))
		for _, m := range x.Matches {
			if m.Rule != "url" {
				t.Fatalf("%s: unexpected rule %s", c.in, m.Rule)
			}
		}
		if json.Valid([]byte(c.in)) && !json.Valid(x.Redacted) {
			t.Fatalf("redacting %s broke the JSON document", c.in)
		}
	}
	in := []byte(`a postgres://u@h/db b`)
	if x := r.Redact(in); len(x.Matches) != 1 || x.Matches[0].OriginalSHA256 != sha256Hex([]byte("postgres://u@h/db")) {
		t.Fatalf("a URL match must hash the exact URL: %+v", x.Matches)
	}
}

func TestRedactLiteralSecrets(t *testing.T) {
	r := NewRedactor()
	dsn := "postgres://postgres@127.0.0.1:5/plug_test?sslmode=disable&application_name=v1host-admin"
	token := fakeToken(1)
	path := "/tmp/TestUnit/001/v1host-0123456789ab.db"
	for label, value := range map[string]string{"dsn:admin": dsn, "credential:owner": token, "dsn:sqlite": path} {
		if err := r.AddSecret(label, []byte(value)); err != nil {
			t.Fatal(err)
		}
	}
	// Go's JSON encoder writes "&" as \u0026; the escaped spelling is a
	// registered variant too.
	doc, err := json.Marshal(map[string]string{"error": "dial " + dsn + " failed", "copy": "x" + token + "y", "path": path + " twice " + path})
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(doc, []byte(dsn)) {
		t.Fatal("the test document does not exercise the escaped spelling")
	}
	x := r.Redact(doc)
	requireRedaction(t, x, doc)
	for _, leak := range []string{dsn, `application_name=v1host-admin`, token, token[6:38], path} {
		if bytes.Contains(x.Redacted, []byte(leak)) {
			t.Fatalf("literal not redacted: %s", x.Redacted)
		}
	}
	if got := ruleCounts(x); got["literal:dsn:admin"] != 1 || got["literal:credential:owner"] != 1 || got["literal:dsn:sqlite"] != 2 || len(got) != 3 {
		t.Fatalf("literal matches: %v", got)
	}
	if string(x.Redacted) != `{"copy":"x<redacted>y","error":"dial <redacted> failed","path":"<redacted> twice <redacted>"}` {
		t.Fatalf("literal redaction: %s", x.Redacted)
	}
	raw := []byte("Authorization: Bearer " + token + " from " + dsn)
	if x := r.Redact(raw); string(x.Redacted) != "Authorization: Bearer <redacted> from <redacted>" || !slices.Equal(x.Rules, []string{"literal:dsn:admin", "literal:credential:owner"}) {
		t.Fatalf("raw text: %s %v", x.Redacted, x.Rules)
	}

	// The longest spelling goes first, so a secret holding another one is
	// removed whole.
	nested := NewRedactor()
	for label, value := range map[string]string{"short": "abcdef", "long": "abcdef-ghijkl"} {
		if err := nested.AddSecret(label, []byte(value)); err != nil {
			t.Fatal(err)
		}
	}
	if x := nested.Redact([]byte("<abcdef-ghijkl|abcdef>")); string(x.Redacted) != "<<redacted>|<redacted>>" || ruleCounts(x)["literal:long"] != 1 || ruleCounts(x)["literal:short"] != 1 {
		t.Fatalf("nested literals: %s %v", x.Redacted, x.Rules)
	}

	count := r.secretCount()
	if err := r.AddSecret("dsn:again", []byte(dsn)); err != nil || r.secretCount() != count {
		t.Fatalf("a re-registered value was added again: %v", err)
	}
	if x := r.Redact([]byte(dsn)); !slices.Equal(x.Rules, []string{"literal:dsn:admin"}) {
		t.Fatalf("a re-registered value lost its first label: %v", x.Rules)
	}
	for _, bad := range []struct{ label, value string }{{"", "abc"}, {"two words", "abc"}, {"ok", ""}, {"-lead", "abc"}, {token, token}} {
		if r.AddSecret(bad.label, []byte(bad.value)) == nil {
			t.Fatalf("secret %q accepted", bad.label)
		}
	}
}

func TestRedactAPIKeysAndBearer(t *testing.T) {
	r := NewRedactor()
	unregistered := fakeToken(7)
	truncated := "plg_k_" + strings.Repeat("a", 32) + "_"
	in := []byte("Authorization: Bearer abc.DEF-123_x~+/= and key " + unregistered + " and " + truncated + " end; bearer\tzz9")
	x := r.Redact(in)
	if string(x.Redacted) != "Authorization: Bearer <redacted> and key <redacted> and <redacted> end; bearer\t<redacted>" {
		t.Fatalf("api key and bearer: %s", x.Redacted)
	}
	requireRedaction(t, x, in)
	if got := ruleCounts(x); got["api-key"] != 2 || got["bearer"] != 2 || len(got) != 2 {
		t.Fatalf("rules: %v", got)
	}
	for _, m := range x.Matches {
		if m.Rule == "bearer" && m.OriginalSHA256 != sha256Hex([]byte("abc.DEF-123_x~+/=")) && m.OriginalSHA256 != sha256Hex([]byte("zz9")) {
			t.Fatal("a bearer match must hash the credential only")
		}
	}
	if x := r.Redact([]byte(`{"tokenType":"Bearer","seen":"Bearer <redacted>"}`)); x.Changed() {
		t.Fatalf("a scheme word without a credential was redacted: %s", x.Redacted)
	}
}

func TestRedactIsIdempotentAndPure(t *testing.T) {
	r := NewRedactor()
	if err := r.AddSecret("unit:literal", []byte("literal-secret-value")); err != nil {
		t.Fatal(err)
	}
	original := []byte(`{"token":"t","d":"postgres://u@h/db","x":"literal-secret-value","k":"` + fakeToken(8) + `","h":"Bearer q"}`)
	keep := bytes.Clone(original)
	once := r.Redact(original)
	if !bytes.Equal(original, keep) {
		t.Fatal("Redact modified its input")
	}
	twice := r.Redact(once.Redacted)
	if twice.Changed() || !bytes.Equal(twice.Redacted, once.Redacted) {
		t.Fatalf("redacting redacted bytes changed them: %s -> %s", once.Redacted, twice.Redacted)
	}
	if got := ruleCounts(once); got["field:token"] != 1 || got["url"] != 1 || got["literal:unit:literal"] != 1 || got["api-key"] != 1 || got["bearer"] != 1 {
		t.Fatalf("every rule should fire once: %v", got)
	}
	clean := []byte(`{"jsonrpc":"2.0","id":"H1/ready","result":{"items":[]}}`)
	if x := r.Redact(clean); x.Changed() || !bytes.Equal(x.Redacted, clean) || x.OriginalSHA256 != x.RedactedSHA256 {
		t.Fatalf("clean bytes changed: %+v", x)
	}
}
