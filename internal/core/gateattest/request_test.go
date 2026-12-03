package gateattest

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/model"
)

const requestKey = "0123456789abcdef0123456789abcdef"

func TestRequestHash(t *testing.T) {
	// The canonical form is written out by hand: RFC 8785 orders members by
	// UTF-16 code units and drops insignificant space.
	canonical := `{"method":"gate.attest","params":{"epoch":1,"ref":{"id":"review-1"},"statement":"ci_pass"}}`
	sum := sha256.Sum256([]byte(canonical))
	golden := hex.EncodeToString(sum[:])
	same := []string{
		`{"ref":{"id":"review-1"},"epoch":1,"statement":"ci_pass"}`,
		"{ \"statement\" : \"ci_pass\",\n \"epoch\" : 1, \"ref\" : { \"id\" : \"review-1\" } }",
		`{"ref":{"id":"review-1"},"epoch":1,"statement":"ci_pass","_meta":{"idempotencyKey":"` + requestKey + `"}}`,
		`{"ref":{"id":"review-1"},"epoch":1,"statement":"ci_pass","humanPresence":{"mode":"verified_operation","challengeId":"c1"}}`,
		`{"ref":{"id":"review-1"},"epoch":1,"statement":"ci_pass","humanPresence":{"mode":"verified_operation","challengeId":"c2"},"_meta":{"dryRun":false}}`,
		`{"ref":{"id":"review-1"},"epoch":1,"statement":"ci_` + "\\" + "u0070" + `ass"}`,
	}
	for _, params := range same {
		hash, err := RequestHash(json.RawMessage(params))
		if err != nil || hash != golden {
			t.Errorf("%s: %s %v, want %s", params, hash, err, golden)
		}
	}
	different := []string{
		`{"ref":{"id":"review-1"},"epoch":2,"statement":"ci_pass"}`,
		`{"ref":{"id":"review-2"},"epoch":1,"statement":"ci_pass"}`,
		`{"ref":{"id":"review-1"},"epoch":1,"statement":"ci_fail"}`,
		`{"ref":{"id":"review-1","branch":0},"epoch":1,"statement":"ci_pass"}`,
		`{"ref":{"id":"review-1"},"epoch":1,"statement":"ci_pass","evidence":[]}`,
		`{"ref":{"id":"review-1"},"epoch":1,"statement":"ci_pass","expect":[{"ref":{"id":"review-1"},"revision":3}]}`,
	}
	for _, params := range different {
		hash, err := RequestHash(json.RawMessage(params))
		if err != nil || hash == golden || len(hash) != 64 {
			t.Errorf("%s: %s %v must differ from %s", params, hash, err, golden)
		}
	}
	for _, params := range []string{``, `null`, `[]`, `{"a":1,"a":2}`, `{"a":{"b":1,"b":1}}`, `{"a":1} x`, "{\"a\":\"\xff\"}"} {
		if _, err := RequestHash(json.RawMessage(params)); err == nil {
			t.Errorf("%q hashed", params)
		}
	}
}

func TestParseRequest(t *testing.T) {
	digest := Frame("evidence")
	full := `{"ref":{"id":"review-1"},"epoch":1,"statement":"approve","evidence":[{"kind":"log","digest":"` + digest + `"}],` +
		`"expect":[{"ref":{"id":"release-1"},"revision":7}],"humanPresence":{"mode":"verified_operation","challengeId":"c1"},` +
		`"_meta":{"idempotencyKey":"` + requestKey + `","dryRun":false}}`
	req, err := ParseRequest(json.RawMessage(full), requestKey)
	if err != nil {
		t.Fatal(err)
	}
	revision := model.Natural64(7)
	if !sameRef(req.Gate, testNode("review-1")) || req.Epoch != 1 || req.Statement != StatementApprove ||
		!reflect.DeepEqual(req.Evidence, []Evidence{{Kind: "log", Digest: digest}}) || len(req.Expect) != 1 ||
		!sameRef(req.Expect[0].Ref, testNode("release-1")) || req.Expect[0].Revision.String() != revision.String() ||
		*req.Presence != (Carrier{Mode: PresenceModeVerifiedOperation, ChallengeID: "c1"}) || req.DryRun || req.IdempotencyKey != requestKey ||
		string(req.Params) != full {
		t.Fatalf("parsed %+v", req)
	}
	if dry, err := ParseRequest(json.RawMessage(`{"ref":{"id":"g"},"epoch":1,"statement":"s","_meta":{"dryRun":true}}`), requestKey); err != nil || !dry.DryRun {
		t.Fatalf("dry run %+v %v", dry, err)
	}
	base := `"ref":{"id":"g"},"epoch":1,"statement":"s"`
	for name, params := range map[string]string{
		"not an object":         `[1]`,
		"null":                  `null`,
		"duplicate member":      `{` + base + `,"statement":"t"}`,
		"duplicate nested":      `{"ref":{"id":"g","id":"h"},"epoch":1,"statement":"s"}`,
		"unknown member":        `{` + base + `,"extra":1}`,
		"missing ref":           `{"epoch":1,"statement":"s"}`,
		"missing epoch":         `{"ref":{"id":"g"},"statement":"s"}`,
		"missing statement":     `{"ref":{"id":"g"},"epoch":1}`,
		"null ref":              `{"ref":null,"epoch":1,"statement":"s"}`,
		"ref with two arms":     `{"ref":{"id":"g","key":"k"},"epoch":1,"statement":"s"}`,
		"epoch zero":            `{"ref":{"id":"g"},"epoch":0,"statement":"s"}`,
		"epoch negative":        `{"ref":{"id":"g"},"epoch":-1,"statement":"s"}`,
		"epoch fraction":        `{"ref":{"id":"g"},"epoch":1.5,"statement":"s"}`,
		"epoch decimal one":     `{"ref":{"id":"g"},"epoch":1.0,"statement":"s"}`,
		"epoch exponent":        `{"ref":{"id":"g"},"epoch":1e0,"statement":"s"}`,
		"epoch string":          `{"ref":{"id":"g"},"epoch":"1","statement":"s"}`,
		"epoch beyond 2^53":     `{"ref":{"id":"g"},"epoch":9007199254740992,"statement":"s"}`,
		"statement number":      `{"ref":{"id":"g"},"epoch":1,"statement":1}`,
		"statement null":        `{"ref":{"id":"g"},"epoch":1,"statement":null}`,
		"evidence null":         `{` + base + `,"evidence":null}`,
		"evidence object":       `{` + base + `,"evidence":{}}`,
		"evidence extra member": `{` + base + `,"evidence":[{"kind":"a","digest":"b","size":1}]}`,
		"expect null":           `{` + base + `,"expect":null}`,
		"expect two arms":       `{` + base + `,"expect":[{"ref":{"id":"g"},"revision":1,"field":"f","hash":"h"}]}`,
		"expect huge revision":  `{` + base + `,"expect":[{"ref":{"id":"g"},"revision":9007199254740992}]}`,
		"presence extra member": `{` + base + `,"humanPresence":{"mode":"verified_operation","challengeId":"c","proof":"x"}}`,
		"presence null":         `{` + base + `,"humanPresence":null}`,
		"meta not an object":    `{` + base + `,"_meta":[]}`,
		"meta dry run string":   `{` + base + `,"_meta":{"dryRun":"yes"}}`,
		"meta other key":        `{` + base + `,"_meta":{"idempotencyKey":"another"}}`,
		"trailing data":         `{` + base + `} {}`,
		"invalid UTF-8":         "{\"ref\":{\"id\":\"g\"},\"epoch\":1,\"statement\":\"\xff\"}",
		"oversize":              `{` + base + `,"evidence":[` + strings.Repeat(`{"kind":"a","digest":"b"},`, 4000) + `{"kind":"a","digest":"b"}]}`,
	} {
		if _, err := ParseRequest(json.RawMessage(params), requestKey); err == nil {
			t.Errorf("%s: parsed", name)
		}
	}
}

// TestCheckCall covers the writer's request shape checks, which run before
// any read and write nothing.
func TestCheckCall(t *testing.T) {
	by := model.PrincipalRef{Kind: "service", ID: "ci"}
	parse := func(params string) Request {
		req, err := ParseRequest(json.RawMessage(params), requestKey)
		if err != nil {
			t.Fatalf("%s: %v", params, err)
		}
		return req
	}
	good := parse(`{"ref":{"id":"review-1"},"epoch":1,"statement":"ci_pass","evidence":[{"kind":"z","digest":"` + Frame("z") + `"},{"kind":"a","digest":"` + Frame("a") + `"}]}`)
	c, err := checkCall(by, good)
	if err != nil {
		t.Fatal(err)
	}
	if c.principalKey != "service:ci" || c.gate.Branch.String() != "0" || len(c.hash) != 64 ||
		!reflect.DeepEqual(c.evidence, []Evidence{{Kind: "a", Digest: Frame("a")}, {Kind: "z", Digest: Frame("z")}}) {
		t.Fatalf("checked call %+v", c)
	}
	for name, test := range map[string]struct {
		by   model.PrincipalRef
		req  Request
		code model.ErrorCode
	}{
		"anonymous":              {model.PrincipalRef{Kind: "anonymous", ID: "x"}, good, CodeUnauthenticated},
		"no principal":           {model.PrincipalRef{}, good, CodeUnauthenticated},
		"branch gate":            {by, parse(`{"ref":{"id":"review-1","branch":2},"epoch":1,"statement":"ci_pass"}`), CodeInvalidParams},
		"key gate":               {by, parse(`{"ref":{"key":"review"},"epoch":1,"statement":"ci_pass"}`), CodeInvalidParams},
		"statement grammar":      {by, parse(`{"ref":{"id":"review-1"},"epoch":1,"statement":"two words"}`), CodeInvalidParams},
		"duplicate evidence":     {by, parse(`{"ref":{"id":"review-1"},"epoch":1,"statement":"s","evidence":[{"kind":"a","digest":"` + Frame("a") + `"},{"kind":"a","digest":"` + Frame("b") + `"}]}`), CodeInvalidParams},
		"evidence digest":        {by, parse(`{"ref":{"id":"review-1"},"epoch":1,"statement":"s","evidence":[{"kind":"a","digest":"ABC"}]}`), CodeInvalidParams},
		"presence mode":          {by, parse(`{"ref":{"id":"review-1"},"epoch":1,"statement":"s","humanPresence":{"mode":"webauthn","challengeId":"c"}}`), CodeInvalidParams},
		"presence handle":        {by, parse(`{"ref":{"id":"review-1"},"epoch":1,"statement":"s","humanPresence":{"mode":"verified_operation","challengeId":""}}`), CodeInvalidParams},
		"dry run":                {by, parse(`{"ref":{"id":"review-1"},"epoch":1,"statement":"s","_meta":{"dryRun":true}}`), CodeInvalidParams},
		"hash expectation":       {by, parse(`{"ref":{"id":"review-1"},"epoch":1,"statement":"s","expect":[{"ref":{"id":"review-1"},"field":"title","hash":"h"}]}`), CodeInvalidParams},
		"branch expectation":     {by, parse(`{"ref":{"id":"review-1"},"epoch":1,"statement":"s","expect":[{"ref":{"id":"review-1","branch":1},"revision":2}]}`), CodeInvalidParams},
		"typed request mismatch": {by, func() Request { r := good; r.Statement = "ci_fail"; return r }(), CodeInvalidParams},
		"params missing":         {by, func() Request { r := good; r.Params = nil; return r }(), CodeInvalidParams},
		"weak key":               {by, func() Request { r := good; r.IdempotencyKey = "abc"; return r }(), CodeInvalidParams},
		"uuid v1 key":            {by, func() Request { r := good; r.IdempotencyKey = "6ba7b810-9dad-11d1-80b4-00c04fd430c8"; return r }(), CodeInvalidParams},
	} {
		_, err := checkCall(test.by, test.req)
		if r, ok := RefusalOf(err); !ok || r.Code != test.code {
			t.Errorf("%s: %v, want %s", name, err, test.code)
		}
	}
	for _, key := range []string{requestKey, "01ARZ3NDEKTSV4RRFFQ69G5FAV", "123e4567-e89b-42d3-a456-426614174000", "AAAAAAAAAAAAAAAAAAAAAA"} {
		if !ValidIdempotencyKey(key) {
			t.Errorf("key %q refused", key)
		}
	}
}

func TestResultCodec(t *testing.T) {
	now := time.Date(2026, 12, 2, 23, 0, 0, 0, time.FixedZone("x", 3600))
	observationKey, _ := ObservationKey(testNode("review-1"), 1, "user:reviewer", StatementApprove)
	decisionKey, _ := DecisionKey(testNode("review-1"), 1)
	r := AttestResult{Gate: model.RefByID("review-1", model.Natural64(0)), Epoch: 1, Revision: model.Natural64(8), Status: StatusAccepted,
		Observation: ResultObservation{Statement: StatementApprove, Key: observationKey, Leaves: []string{LeafHumanApproval}, Presence: true, SubmittedAt: now},
		Decision:    &ResultDecision{Outcome: OutcomeSuccess, Action: ActionAuthorizeRelease, Key: decisionKey, Revision: model.Natural64(8), DecidedAt: now}}
	raw, err := EncodeResult(r)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"gate":{"id":"review-1"},"epoch":1,"revision":8,"status":"accepted","observation":{"statement":"approve","key":"` + observationKey +
		`","leaves":["human_approval"],"presence":true,"submittedAt":"2026-12-02T22:00:00Z"},"decision":{"outcome":"success","action":"authorize_release","key":"` +
		decisionKey + `","revision":8,"decidedAt":"2026-12-02T22:00:00Z"}}`
	if string(raw) != want {
		t.Fatalf("result bytes\n got %s\nwant %s", raw, want)
	}
	back, err := DecodeResult(raw)
	if err != nil {
		t.Fatal(err)
	}
	again, err := EncodeResult(back)
	if err != nil || string(again) != want {
		t.Fatalf("round trip %s %v", again, err)
	}
	pending := r
	pending.Decision, pending.Observation.Leaves, pending.Status = nil, nil, StatusPending
	if raw, err := EncodeResult(pending); err != nil || !strings.Contains(string(raw), `"leaves":[]`) || strings.Contains(string(raw), "decision") {
		t.Fatalf("pending result %s %v", raw, err)
	}
	for name, mutate := range map[string]func(*AttestResult){
		"no epoch":        func(r *AttestResult) { r.Epoch = 0 },
		"bad status":      func(r *AttestResult) { r.Status = "" },
		"foreign key":     func(r *AttestResult) { r.Observation.Key = "presence/x" },
		"pending outcome": func(r *AttestResult) { d := *r.Decision; d.Outcome = OutcomePending; r.Decision = &d },
		"zero decision":   func(r *AttestResult) { d := *r.Decision; d.Revision = model.Natural64(0); r.Decision = &d },
	} {
		bad := r
		mutate(&bad)
		if _, err := EncodeResult(bad); err == nil {
			t.Errorf("%s: encoded", name)
		}
	}
	if _, err := DecodeResult([]byte(strings.Replace(want, `"epoch":1`, `"epoch":1,"extra":true`, 1))); err == nil {
		t.Error("unknown member decoded")
	}
}
