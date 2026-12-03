package gateattest

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/gatestate"
	"github.com/buildbetter-app/plugs/internal/core/model"
)

func user(id string) model.PrincipalRef  { return model.PrincipalRef{Kind: "user", ID: id} }
func agent(id string) model.PrincipalRef { return model.PrincipalRef{Kind: "agent", ID: id} }

// humanFacts is a current employee from people_idp at production.
func humanFacts(id string) Facts {
	return Facts{Actor: user(id), Installation: InstallationProduction, Issuer: IssuerPeople, PrincipalType: PrincipalTypeHuman,
		Fields: map[string]Scalar{FieldEmployment: StringScalar(EmploymentCurrent)}}
}

// verifierFacts is a release-team ci_verifier from build_issuer. Its
// membership ref omits the branch to prove refs compare canonically.
func verifierFacts(id string) Facts {
	return Facts{Actor: model.PrincipalRef{Kind: "service", ID: id}, Installation: InstallationProduction, Issuer: IssuerBuild,
		PrincipalType: PrincipalTypeCIVerifier, MemberOf: []model.Ref{model.RefByID(ReleaseTeamID, "")}}
}

func authoredBy(actor model.PrincipalRef, sponsor *model.PrincipalRef) []gatestate.Duty {
	return []gatestate.Duty{{Name: DutySubjectAuthor, Actor: actor, Sponsor: sponsor, SponsorPresent: sponsor != nil}}
}

func ptr(p model.PrincipalRef) *model.PrincipalRef { return &p }

func admitted(t *testing.T, p Policy, statement string, f Facts, duties []gatestate.Duty, presence bool) Admission {
	t.Helper()
	a, err := Admit(p, statement, f, duties, presence)
	if err != nil {
		t.Fatal(err)
	}
	if !a.Admitted() {
		t.Fatalf("%s by %s:%s not admitted: %+v (refusal %+v)", statement, f.Actor.Kind, f.Actor.ID, a, a.Refusal)
	}
	return a
}

func observe(key string, a Admission, live bool) Tallied {
	return Tallied{Key: key, Statement: a.Statement, Leaves: a.Leaves, Live: live}
}

func policyFrom(t *testing.T, mutate func(map[string]any)) Policy {
	t.Helper()
	d := deployDoc(t)
	mutate(d)
	p, err := DecodePolicy(encode(t, d))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestAdmitDeployReview(t *testing.T) {
	p := DeployReview()
	duties := authoredBy(user("author"), nil)
	for _, tc := range []struct {
		statement string
		facts     Facts
		presence  bool
		want      Admission
	}{
		{StatementApprove, humanFacts("reviewer"), true,
			Admission{Statement: StatementApprove, Leaves: []Counted{{Leaf: LeafHumanApproval, CountKey: "user:reviewer"}}, RequiresPresence: true}},
		{StatementCIPass, verifierFacts("ci"), false,
			Admission{Statement: StatementCIPass, Leaves: []Counted{{Leaf: LeafVerification, CountKey: "service:ci"}}}},
		{StatementCIPass, verifierFacts("ci"), true,
			Admission{Statement: StatementCIPass, Leaves: []Counted{{Leaf: LeafVerification, CountKey: "service:ci"}}}},
		{StatementCIFail, verifierFacts("ci"), false,
			Admission{Statement: StatementCIFail, Leaves: []Counted{{Leaf: LeafVeto, CountKey: "service:ci"}}, Adverse: true}},
	} {
		got := admitted(t, p, tc.statement, tc.facts, duties, tc.presence)
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s presence=%v: %+v, want %+v", tc.statement, tc.presence, got, tc.want)
		}
	}

	// A presence leaf without a proof is admitted pending presence only.
	a, err := Admit(p, StatementApprove, humanFacts("reviewer"), duties, false)
	if err != nil {
		t.Fatal(err)
	}
	if !a.NeedsPresence || !a.RequiresPresence || a.Refusal != nil || a.Admitted() || len(a.Leaves) != 1 {
		t.Errorf("approve without presence = %+v", a)
	}
}

func TestAdmitExclusions(t *testing.T) {
	p := DeployReview()
	refused := func(name string, f Facts, duties []gatestate.Duty, want Class) {
		t.Helper()
		a, err := Admit(p, StatementApprove, f, duties, true)
		if err != nil {
			t.Fatal(err)
		}
		if a.Admitted() || a.Refusal == nil || a.Refusal.Class != want || a.Refusal.Leaf != LeafHumanApproval || a.Leaves != nil || a.NeedsPresence || a.RequiresPresence {
			t.Errorf("%s: %+v (refusal %+v), want class %s", name, a, a.Refusal, want)
		}
	}
	refused("author approves own subject", humanFacts("author"), authoredBy(user("author"), nil), ClassExcluded)
	refused("sponsor of the authoring agent approves", humanFacts("alice"), authoredBy(agent("bot"), ptr(user("alice"))), ClassExcluded)
	admitted(t, p, StatementApprove, humanFacts("alice"), authoredBy(agent("bot"), ptr(user("bob"))), true)
	admitted(t, p, StatementApprove, humanFacts("bob"), authoredBy(user("author"), nil), true)

	// Key actor compares only the raw duty actor, so the sponsor may count.
	actorOnly := policyFrom(t, func(d map[string]any) { exclusion(d)["key"] = "actor" })
	if a, _ := Admit(actorOnly, StatementApprove, humanFacts("alice"), authoredBy(agent("bot"), ptr(user("alice"))), true); !a.Admitted() {
		t.Errorf("actor-key exclusion refused the sponsor: %+v", a.Refusal)
	}
	if a, _ := Admit(actorOnly, StatementApprove, humanFacts("author"), authoredBy(user("author"), nil), true); a.Refusal == nil || a.Refusal.Class != ClassExcluded {
		t.Errorf("actor-key exclusion admitted the author: %+v", a)
	}

	// The comparison ignores the submitter's own sponsor and caveats.
	withCaveats := humanFacts("author")
	withCaveats.Actor.Caveats = map[string]any{"scope": "read"}
	refused("author with caveats", withCaveats, authoredBy(user("author"), nil), ClassExcluded)
}

func TestAdmitClasses(t *testing.T) {
	p := DeployReview()
	duties := authoredBy(user("author"), nil)
	relation := policyFrom(t, func(d map[string]any) {
		leaf(d, 0)["collapse_via"] = map[string]any{"relation": "sponsored_by", "terminal_type": "human", "max_depth": json.Number("2")}
	})
	extra := policyFrom(t, func(d map[string]any) {
		at(d, "statements")["comment"] = map[string]any{"issuers": []any{"people_idp"}, "installations": []any{"production"}, "evidence_kinds": []any{}, "visibility": "participants"}
	})
	for name, tc := range map[string]struct {
		policy    Policy
		statement string
		facts     Facts
		duties    []gatestate.Duty
		class     Class
		leaf      string
	}{
		"issuer":                       {p, StatementApprove, with(humanFacts("r"), func(f *Facts) { f.Issuer = IssuerBuild }), duties, ClassIssuer, ""},
		"issuer before installation":   {p, StatementApprove, with(humanFacts("r"), func(f *Facts) { f.Issuer = "corp_idp"; f.Installation = "staging" }), duties, ClassIssuer, ""},
		"installation":                 {p, StatementApprove, with(humanFacts("r"), func(f *Facts) { f.Installation = "staging" }), duties, ClassInstallation, ""},
		"principal type":               {p, StatementApprove, with(humanFacts("r"), func(f *Facts) { f.PrincipalType = "contractor" }), duties, ClassPrincipalType, LeafHumanApproval},
		"type before field":            {p, StatementApprove, with(humanFacts("r"), func(f *Facts) { f.PrincipalType = "contractor"; f.Fields = nil }), duties, ClassPrincipalType, LeafHumanApproval},
		"former employee":              {p, StatementApprove, with(humanFacts("r"), func(f *Facts) { f.Fields[FieldEmployment] = StringScalar("former") }), duties, ClassField, LeafHumanApproval},
		"missing field":                {p, StatementApprove, with(humanFacts("r"), func(f *Facts) { f.Fields = nil }), duties, ClassField, LeafHumanApproval},
		"field of another type":        {p, StatementApprove, with(humanFacts("r"), func(f *Facts) { f.Fields = map[string]Scalar{FieldEmployment: BoolScalar(true)} }), duties, ClassField, LeafHumanApproval},
		"field before exclusion":       {p, StatementApprove, with(humanFacts("author"), func(f *Facts) { f.Fields = nil }), duties, ClassField, LeafHumanApproval},
		"no membership":                {p, StatementCIPass, with(verifierFacts("ci"), func(f *Facts) { f.MemberOf = nil }), duties, ClassMembership, LeafVerification},
		"other team":                   {p, StatementCIPass, with(verifierFacts("ci"), func(f *Facts) { f.MemberOf = []model.Ref{model.RefByID("0000000002", "0")} }), duties, ClassMembership, LeafVerification},
		"team on another branch":       {p, StatementCIPass, with(verifierFacts("ci"), func(f *Facts) { f.MemberOf = []model.Ref{model.RefByID(ReleaseTeamID, "1")} }), duties, ClassMembership, LeafVerification},
		"team key ref":                 {p, StatementCIPass, with(verifierFacts("ci"), func(f *Facts) { f.MemberOf = []model.Ref{model.RefByKey(ReleaseTeamID)} }), duties, ClassMembership, LeafVerification},
		"untrusted issuer for ci":      {p, StatementCIFail, with(verifierFacts("ci"), func(f *Facts) { f.Issuer = IssuerPeople }), duties, ClassIssuer, ""},
		"human cannot veto":            {p, StatementCIFail, with(humanFacts("r"), func(f *Facts) { f.Issuer = IssuerBuild }), duties, ClassPrincipalType, LeafVeto},
		"no duties":                    {p, StatementApprove, humanFacts("r"), nil, ClassDutyUnknown, LeafHumanApproval},
		"repeated duty":                {p, StatementApprove, humanFacts("r"), append(authoredBy(user("a"), nil), authoredBy(user("b"), nil)...), ClassDutyUnknown, LeafHumanApproval},
		"agent author without sponsor": {p, StatementApprove, humanFacts("r"), authoredBy(agent("bot"), nil), ClassDutyUnknown, LeafHumanApproval},
		"agent author with service sponsor": {p, StatementApprove, humanFacts("r"),
			authoredBy(agent("bot"), ptr(model.PrincipalRef{Kind: "service", ID: "deployer"})), ClassDutyUnknown, LeafHumanApproval},
		"service author":           {p, StatementApprove, humanFacts("r"), authoredBy(model.PrincipalRef{Kind: "service", ID: "ci"}, nil), ClassDutyUnknown, LeafHumanApproval},
		"user author with sponsor": {p, StatementApprove, humanFacts("r"), authoredBy(user("a"), ptr(user("b"))), ClassDutyUnknown, LeafHumanApproval},
		"inconsistent sponsor presence": {p, StatementApprove, humanFacts("r"),
			[]gatestate.Duty{{Name: DutySubjectAuthor, Actor: user("a"), SponsorPresent: true}}, ClassDutyUnknown, LeafHumanApproval},
		"relation collapse":   {relation, StatementApprove, humanFacts("r"), duties, ClassCollapseUnsupported, LeafHumanApproval},
		"uncounted statement": {extra, "comment", humanFacts("r"), duties, ClassStatementClass, ""},
	} {
		a, err := Admit(tc.policy, tc.statement, tc.facts, tc.duties, true)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if a.Admitted() || a.Refusal == nil || a.Refusal.Class != tc.class || a.Refusal.Leaf != tc.leaf || a.Leaves != nil || a.Adverse || a.NeedsPresence || a.RequiresPresence {
			t.Errorf("%s: %+v (refusal %+v), want class %s at leaf %q", name, a, a.Refusal, tc.class, tc.leaf)
		}
	}
}

func TestAdmitReportsFurthestLeaf(t *testing.T) {
	contractor := map[string]any{"id": "contractor_approval", "min": json.Number("1"), "statement": "approve",
		"eligible": map[string]any{"principal_types": []any{"contractor"}}, "collapse_via": "self", "require_presence": true}
	after := policyFrom(t, func(d map[string]any) { addLeaf(d, contractor) })
	before := policyFrom(t, func(d map[string]any) {
		success := at(d, "success")
		success["all_of"] = append([]any{contractor}, success["all_of"].([]any)...)
	})
	for name, p := range map[string]Policy{"contractor leaf last": after, "contractor leaf first": before} {
		a, _ := Admit(p, StatementApprove, humanFacts("author"), authoredBy(user("author"), nil), true)
		if a.Refusal == nil || a.Refusal.Class != ClassExcluded || a.Refusal.Leaf != LeafHumanApproval {
			t.Errorf("%s: refusal %+v, want excluded at human_approval", name, a.Refusal)
		}
		// A contractor is counted by its own leaf only.
		f := humanFacts("carol")
		f.PrincipalType = "contractor"
		got := admitted(t, p, StatementApprove, f, authoredBy(user("author"), nil), true)
		if !reflect.DeepEqual(got.Leaves, []Counted{{Leaf: "contractor_approval", CountKey: "user:carol"}}) {
			t.Errorf("%s: contractor leaves %+v", name, got.Leaves)
		}
	}
	// Equal stages keep the first leaf in declaration order.
	a, _ := Admit(before, StatementApprove, with(humanFacts("r"), func(f *Facts) { f.PrincipalType = "robot" }), authoredBy(user("author"), nil), true)
	if a.Refusal == nil || a.Refusal.Class != ClassPrincipalType || a.Refusal.Leaf != "contractor_approval" {
		t.Errorf("tie: refusal %+v", a.Refusal)
	}

	// One statement counted by two leaves records both.
	both := policyFrom(t, func(d map[string]any) {
		addLeaf(d, map[string]any{"id": "any_human", "min": json.Number("1"), "statement": "approve",
			"eligible": map[string]any{"principal_types": []any{"human"}}, "collapse_via": "self", "require_presence": true})
	})
	got := admitted(t, both, StatementApprove, humanFacts("reviewer"), authoredBy(user("author"), nil), true)
	want := []Counted{{Leaf: LeafHumanApproval, CountKey: "user:reviewer"}, {Leaf: "any_human", CountKey: "user:reviewer"}}
	if !reflect.DeepEqual(got.Leaves, want) {
		t.Errorf("two-leaf statement = %+v", got.Leaves)
	}
	// The author still counts for the leaf without the exclusion.
	got = admitted(t, both, StatementApprove, humanFacts("author"), authoredBy(user("author"), nil), true)
	if !reflect.DeepEqual(got.Leaves, []Counted{{Leaf: "any_human", CountKey: "user:author"}}) {
		t.Errorf("author on the two-leaf statement = %+v", got.Leaves)
	}
}

func with(f Facts, mutate func(*Facts)) Facts {
	mutate(&f)
	return f
}

func TestAdmitErrors(t *testing.T) {
	p := DeployReview()
	duties := authoredBy(user("author"), nil)
	if _, err := Admit(p, "deploy", humanFacts("r"), duties, true); !errors.Is(err, ErrUnknownStatement) {
		t.Errorf("unknown statement: %v", err)
	}
	for name, actor := range map[string]model.PrincipalRef{
		"empty id":     {Kind: "user"},
		"unknown kind": {Kind: "robot", ID: "r"},
		"control id":   {Kind: "user", ID: "r\n"},
	} {
		f := humanFacts("r")
		f.Actor = actor
		if _, err := Admit(p, StatementApprove, f, duties, true); err == nil {
			t.Errorf("%s: admitted an invalid actor", name)
		}
	}
	if _, err := Admit(Policy{}, StatementApprove, humanFacts("r"), duties, true); err == nil {
		t.Error("admitted against an invalid policy")
	}
	if _, err := Evaluate(Policy{}, nil); err == nil {
		t.Error("evaluated an invalid policy")
	}
}

func TestDutyKeys(t *testing.T) {
	service := model.PrincipalRef{Kind: "service", ID: "deployer"}
	for name, tc := range map[string]struct {
		duties []gatestate.Duty
		duty   string
		key    ExclusionKey
		want   []string
		ok     bool
	}{
		"user actor":                  {authoredBy(user("a"), nil), DutySubjectAuthor, ExcludeActor, []string{"user:a"}, true},
		"user person":                 {authoredBy(user("a"), nil), DutySubjectAuthor, ExcludePerson, []string{"user:a"}, true},
		"agent actor":                 {authoredBy(agent("x"), ptr(user("s"))), DutySubjectAuthor, ExcludeActor, []string{"agent:x"}, true},
		"agent person":                {authoredBy(agent("x"), ptr(user("s"))), DutySubjectAuthor, ExcludePerson, []string{"agent:x", "user:s"}, true},
		"agent without sponsor":       {authoredBy(agent("x"), nil), DutySubjectAuthor, ExcludePerson, nil, false},
		"agent without sponsor actor": {authoredBy(agent("x"), nil), DutySubjectAuthor, ExcludeActor, []string{"agent:x"}, true},
		"agent with service sponsor":  {authoredBy(agent("x"), &service), DutySubjectAuthor, ExcludePerson, nil, false},
		"user with sponsor":           {authoredBy(user("a"), ptr(user("b"))), DutySubjectAuthor, ExcludePerson, nil, false},
		"service author":              {authoredBy(service, nil), DutySubjectAuthor, ExcludePerson, nil, false},
		"unknown duty":                {authoredBy(user("a"), nil), "release_manager", ExcludeActor, nil, false},
		"repeated duty":               {append(authoredBy(user("a"), nil), authoredBy(user("a"), nil)...), DutySubjectAuthor, ExcludeActor, nil, false},
		"invalid actor":               {authoredBy(model.PrincipalRef{Kind: "robot", ID: "r"}, nil), DutySubjectAuthor, ExcludeActor, nil, false},
		"sponsor presence mismatch":   {[]gatestate.Duty{{Name: DutySubjectAuthor, Actor: user("a"), Sponsor: ptr(user("b"))}}, DutySubjectAuthor, ExcludeActor, nil, false},
		"unknown key":                 {authoredBy(user("a"), nil), DutySubjectAuthor, "sponsor", nil, false},
	} {
		got, ok := DutyKeys(tc.duties, tc.duty, tc.key)
		if ok != tc.ok || !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: %v, %v; want %v, %v", name, got, ok, tc.want, tc.ok)
		}
	}
	if key, ok := PersonKey(agent("x"), ptr(user("s"))); !ok || key != "user:s" {
		t.Errorf("PersonKey(agent sponsored by user) = %q, %v", key, ok)
	}
	if key, ok := ActorKey(model.PrincipalRef{Kind: "agent", ID: "x", Sponsor: ptr(user("s"))}); !ok || key != "agent:x" {
		t.Errorf("ActorKey ignores the sponsor: %q, %v", key, ok)
	}
}

func TestEvaluateDeployReview(t *testing.T) {
	p := DeployReview()
	duties := authoredBy(user("author"), nil)
	approve := observe("o-approve", admitted(t, p, StatementApprove, humanFacts("reviewer"), duties, true), true)
	pass := observe("o-pass", admitted(t, p, StatementCIPass, verifierFacts("ci"), duties, false), true)
	fail := observe("o-fail", admitted(t, p, StatementCIFail, verifierFacts("ci2"), duties, false), true)
	for name, tc := range map[string]struct {
		observations []Tallied
		want         Outcome
	}{
		"approve and pass":       {[]Tallied{approve, pass}, OutcomeSuccess},
		"approve only":           {[]Tallied{approve}, OutcomePending},
		"pass only":              {[]Tallied{pass}, OutcomePending},
		"nothing":                {nil, OutcomePending},
		"veto wins over success": {[]Tallied{approve, pass, fail}, OutcomeFailure},
		"veto alone":             {[]Tallied{fail}, OutcomeFailure},
		"veto while pending":     {[]Tallied{approve, fail}, OutcomeFailure},
	} {
		got, err := Evaluate(p, tc.observations)
		if err != nil || got.Outcome != tc.want {
			t.Errorf("%s: %s, %v; want %s", name, got.Outcome, err, tc.want)
		}
	}
	got, err := Evaluate(p, []Tallied{approve, pass})
	if err != nil {
		t.Fatal(err)
	}
	want := Result{Outcome: OutcomeSuccess, Leaves: []LeafResult{
		{ID: LeafHumanApproval, Min: 1, Count: 1, Satisfied: true, Keys: []string{"user:reviewer"}},
		{ID: LeafVerification, Min: 1, Count: 1, Satisfied: true, Keys: []string{"service:ci"}},
		{ID: LeafVeto, Min: 1, Count: 0, Satisfied: false, Keys: []string{}},
	}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("result = %+v\nwant %+v", got, want)
	}
	raw, _ := json.Marshal(got.Leaves[2])
	if string(raw) != `{"id":"veto","min":1,"count":0,"satisfied":false,"keys":[]}` {
		t.Errorf("empty leaf encodes as %s", raw)
	}
}

func TestEvaluateDistinctKeys(t *testing.T) {
	fragment, err := DecodeFragment([]byte(designPolicyBlock))
	if err != nil {
		t.Fatal(err)
	}
	design := fragment.Policies[DeployReviewPolicy]
	duties := authoredBy(user("author"), nil)
	alice := admitted(t, design, StatementApprove, humanFacts("alice"), duties, true)
	bob := admitted(t, design, StatementApprove, humanFacts("bob"), duties, true)
	pass := observe("o-pass", admitted(t, design, StatementCIPass, verifierFacts("ci"), duties, false), true)

	// Two observations with one counted key count once.
	got, err := Evaluate(design, []Tallied{observe("o-alice", alice, true), observe("o-alice-again", alice, true), pass})
	if err != nil {
		t.Fatal(err)
	}
	if got.Outcome != OutcomePending || got.Leaves[0].Count != 1 || !reflect.DeepEqual(got.Leaves[0].Keys, []string{"user:alice"}) {
		t.Errorf("duplicate key: %+v", got)
	}
	got, err = Evaluate(design, []Tallied{observe("o-bob", bob, true), observe("o-alice", alice, true), pass})
	if err != nil {
		t.Fatal(err)
	}
	if got.Outcome != OutcomeSuccess || !reflect.DeepEqual(got.Leaves[0].Keys, []string{"user:alice", "user:bob"}) {
		t.Errorf("two distinct humans: %+v", got)
	}
}

func TestEvaluateLiveness(t *testing.T) {
	p := DeployReview()
	duties := authoredBy(user("author"), nil)
	approve := admitted(t, p, StatementApprove, humanFacts("reviewer"), duties, true)
	pass := admitted(t, p, StatementCIPass, verifierFacts("ci"), duties, false)
	fail := admitted(t, p, StatementCIFail, verifierFacts("ci2"), duties, false)
	for name, tc := range map[string]struct {
		observations []Tallied
		want         Outcome
		counts       []int
	}{
		"lapsed approval is not counted": {[]Tallied{observe("a", approve, false), observe("p", pass, true)}, OutcomePending, []int{0, 1, 0}},
		"lapsed pass is not counted":     {[]Tallied{observe("a", approve, true), observe("p", pass, false)}, OutcomePending, []int{1, 0, 0}},
		"lapsed veto stays":              {[]Tallied{observe("f", fail, false)}, OutcomeFailure, []int{0, 0, 1}},
		"lapsed veto beats live success": {[]Tallied{observe("a", approve, true), observe("p", pass, true), observe("f", fail, false)}, OutcomeFailure, []int{1, 1, 1}},
	} {
		got, err := Evaluate(p, tc.observations)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		counts := []int{got.Leaves[0].Count, got.Leaves[1].Count, got.Leaves[2].Count}
		if got.Outcome != tc.want || !reflect.DeepEqual(counts, tc.counts) {
			t.Errorf("%s: %s %v; want %s %v", name, got.Outcome, counts, tc.want, tc.counts)
		}
	}
}

func TestEvaluateCombinators(t *testing.T) {
	anyOf := policyFrom(t, func(d map[string]any) { d["success"] = map[string]any{"any_of": at(d, "success")["all_of"]} })
	nested := policyFrom(t, func(d map[string]any) {
		leaves := at(d, "success")["all_of"].([]any)
		second := map[string]any{"id": "second_approval", "min": json.Number("1"), "statement": "approve",
			"eligible": map[string]any{"principal_types": []any{"contractor"}}, "collapse_via": "self", "require_presence": true}
		d["success"] = map[string]any{"all_of": []any{map[string]any{"any_of": []any{leaves[0], second}}, leaves[1]}}
	})
	duties := authoredBy(user("author"), nil)
	approve := observe("a", admitted(t, anyOf, StatementApprove, humanFacts("reviewer"), duties, true), true)
	pass := observe("p", admitted(t, anyOf, StatementCIPass, verifierFacts("ci"), duties, false), true)
	for name, tc := range map[string]struct {
		policy       Policy
		observations []Tallied
		want         Outcome
	}{
		"any_of with approve":    {anyOf, []Tallied{approve}, OutcomeSuccess},
		"any_of with pass":       {anyOf, []Tallied{pass}, OutcomeSuccess},
		"any_of empty":           {anyOf, nil, OutcomePending},
		"nested needs both arms": {nested, []Tallied{approve}, OutcomePending},
		"nested satisfied":       {nested, []Tallied{approve, pass}, OutcomeSuccess},
	} {
		got, err := Evaluate(tc.policy, tc.observations)
		if err != nil || got.Outcome != tc.want {
			t.Errorf("%s: %s, %v; want %s", name, got.Outcome, err, tc.want)
		}
	}
	contractor := humanFacts("carol")
	contractor.PrincipalType = "contractor"
	viaContractor := observe("c", admitted(t, nested, StatementApprove, contractor, duties, true), true)
	if got, err := Evaluate(nested, []Tallied{viaContractor, pass}); err != nil || got.Outcome != OutcomeSuccess {
		t.Errorf("nested any_of through the second arm: %s, %v", got.Outcome, err)
	}
}

func TestEvaluateDistinctDuties(t *testing.T) {
	p := policyFrom(t, func(d map[string]any) {
		at(d, "statements")["review"] = map[string]any{"issuers": []any{"people_idp"}, "installations": []any{"production"}, "evidence_kinds": []any{}, "visibility": "private_audit"}
		addLeaf(d, map[string]any{"id": "code_review", "min": json.Number("1"), "statement": "review",
			"eligible": map[string]any{"principal_types": []any{"human"}}, "collapse_via": "self", "require_presence": false})
		d["distinct_duties"] = []any{[]any{"human_approval", "code_review"}}
	})
	duties := authoredBy(user("author"), nil)
	aliceApprove := observe("aa", admitted(t, p, StatementApprove, humanFacts("alice"), duties, true), true)
	aliceReview := observe("ar", admitted(t, p, "review", humanFacts("alice"), duties, false), true)
	bobReview := observe("br", admitted(t, p, "review", humanFacts("bob"), duties, false), true)
	pass := observe("p", admitted(t, p, StatementCIPass, verifierFacts("ci"), duties, false), true)

	if _, err := Evaluate(p, []Tallied{aliceApprove, aliceReview, pass}); !errors.Is(err, ErrSharedDomain) {
		t.Errorf("one human for both duties: %v, want ErrSharedDomain", err)
	}
	if got, err := Evaluate(p, []Tallied{aliceApprove, aliceReview}); err != nil || got.Outcome != OutcomePending {
		t.Errorf("shared key while the tree cannot hold: %s, %v; want pending", got.Outcome, err)
	}
	if got, err := Evaluate(p, []Tallied{aliceApprove, bobReview, pass}); err != nil || got.Outcome != OutcomeSuccess {
		t.Errorf("distinct humans: %s, %v", got.Outcome, err)
	}

	// A group spanning the failure tree constrains the veto as well.
	spanning := policyFrom(t, func(d map[string]any) { d["distinct_duties"] = []any{[]any{"verification", "veto"}} })
	shared := []Tallied{
		{Key: "p", Statement: StatementCIPass, Leaves: []Counted{{Leaf: LeafVerification, CountKey: "service:ci"}}, Live: true},
		{Key: "f", Statement: StatementCIFail, Leaves: []Counted{{Leaf: LeafVeto, CountKey: "service:ci"}}, Live: true},
	}
	if _, err := Evaluate(spanning, shared); !errors.Is(err, ErrSharedDomain) {
		t.Errorf("veto sharing a key with a positive: %v, want ErrSharedDomain", err)
	}
	// Without a group the same tally is an ordinary veto.
	if got, err := Evaluate(DeployReview(), shared); err != nil || got.Outcome != OutcomeFailure {
		t.Errorf("ungrouped: %s, %v", got.Outcome, err)
	}
	// A success-only group never blocks a veto.
	vetoed := append([]Tallied{aliceApprove, aliceReview, pass}, Tallied{Key: "f", Statement: StatementCIFail, Leaves: []Counted{{Leaf: LeafVeto, CountKey: "service:ci2"}}, Live: true})
	if got, err := Evaluate(p, vetoed); err != nil || got.Outcome != OutcomeFailure {
		t.Errorf("veto with a shared success domain: %s, %v; want failure", got.Outcome, err)
	}
}

func TestEvaluateInvalidTally(t *testing.T) {
	p := DeployReview()
	approve := Counted{Leaf: LeafHumanApproval, CountKey: "user:r"}
	for name, observations := range map[string][]Tallied{
		"empty key":            {{Statement: StatementApprove, Leaves: []Counted{approve}, Live: true}},
		"repeated key":         {{Key: "o", Statement: StatementApprove, Leaves: []Counted{approve}}, {Key: "o", Statement: StatementApprove}},
		"undeclared statement": {{Key: "o", Statement: "deploy"}},
		"unknown leaf":         {{Key: "o", Statement: StatementApprove, Leaves: []Counted{{Leaf: "other", CountKey: "user:r"}}}},
		"statement mismatch":   {{Key: "o", Statement: StatementCIPass, Leaves: []Counted{approve}}},
		"empty count key":      {{Key: "o", Statement: StatementApprove, Leaves: []Counted{{Leaf: LeafHumanApproval}}}},
		"repeated leaf":        {{Key: "o", Statement: StatementApprove, Leaves: []Counted{approve, approve}}},
	} {
		if _, err := Evaluate(p, observations); !errors.Is(err, ErrInvalidTally) {
			t.Errorf("%s: %v, want ErrInvalidTally", name, err)
		}
	}
	// A recorded observation that counts toward no leaf contributes nothing.
	if got, err := Evaluate(p, []Tallied{{Key: "o", Statement: StatementApprove, Live: true}}); err != nil || got.Outcome != OutcomePending {
		t.Errorf("non-counting observation: %s, %v", got.Outcome, err)
	}
}

func TestEvaluateDeterministic(t *testing.T) {
	p := DeployReview()
	duties := authoredBy(user("author"), nil)
	observations := []Tallied{
		observe("o1", admitted(t, p, StatementApprove, humanFacts("zed"), duties, true), true),
		observe("o2", admitted(t, p, StatementApprove, humanFacts("amy"), duties, true), true),
		observe("o3", admitted(t, p, StatementCIPass, verifierFacts("ci"), duties, false), true),
	}
	want, err := Evaluate(p, observations)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(want.Leaves[0].Keys, []string{"user:amy", "user:zed"}) {
		t.Errorf("keys are not sorted: %v", want.Leaves[0].Keys)
	}
	for _, order := range [][]int{{0, 2, 1}, {1, 0, 2}, {1, 2, 0}, {2, 0, 1}, {2, 1, 0}} {
		permuted := []Tallied{observations[order[0]], observations[order[1]], observations[order[2]]}
		got, err := Evaluate(p, permuted)
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("order %v: %+v, %v; want %+v", order, got, err, want)
		}
	}
}

// AT1-evaluator is the pure evidence cell of the attestation track: literal
// vectors over the strict policy decoder, submission admission and the
// epoch evaluator. Each vector carries its inputs, the expected value
// written in this file and a run that computes the actual value with the
// package; a vector passes only when both encode to the same JSON. When
// TEST_UNDECLARED_OUTPUTS_DIR is set, TestAT1 writes every vector to
// v1-attest/pure/vectors.jsonl and the cell status to
// v1-attest/pure/cells.json: NOT_RUN while it runs, then PASS only if every
// planned vector of all 13 groups ran and passed, RED otherwise.
const at1Cell = "AT1-evaluator"

func at1Groups() []string {
	return []string{
		"success",
		"insufficient count",
		"veto precedence",
		"veto alone",
		"exclusion by actor",
		"exclusion by sponsor",
		"non-sponsor admitted",
		"distinct keys under the min-2 design policy",
		"presence-required leaf",
		"lapsed positive not counted",
		"lapsed veto stays sticky",
		"ineligibility classes",
		"decoder refusals",
	}
}

type at1Vector struct {
	ID          string
	Group       int
	Name        string
	Description string
	Inputs      any
	Expected    any
	Run         func() (any, error)
}

// factsView is the evidence form of admission facts; fields are written
// "<scalar kind>:<value>".
type factsView struct {
	Actor         string            `json:"actor"`
	Caveats       map[string]any    `json:"caveats,omitempty"`
	Installation  string            `json:"installation"`
	Issuer        string            `json:"issuer"`
	PrincipalType string            `json:"principalType"`
	Fields        map[string]string `json:"fields"`
	MemberOf      []model.Ref       `json:"memberOf"`
}

func viewFacts(f Facts) factsView {
	fields := map[string]string{}
	for name, value := range f.Fields {
		fields[name] = string(value.Kind) + ":" + value.Value
	}
	return factsView{Actor: f.Actor.Kind + ":" + f.Actor.ID, Caveats: f.Actor.Caveats, Installation: f.Installation, Issuer: f.Issuer,
		PrincipalType: f.PrincipalType, Fields: fields, MemberOf: nonNil(f.MemberOf)}
}

// at1Submission is one submission: the observation key the evaluator sees,
// the statement, the submitter's facts, whether a presence proof was
// supplied and whether the contribution is live at evaluation.
type at1Submission struct {
	Key       string    `json:"key"`
	Statement string    `json:"statement"`
	Facts     factsView `json:"facts"`
	Presence  bool      `json:"presence"`
	Live      bool      `json:"live"`
	facts     Facts
}

func submission(key, statement string, f Facts, presence, live bool) at1Submission {
	return at1Submission{Key: key, Statement: statement, Facts: viewFacts(f), Presence: presence, Live: live, facts: f}
}

type refusalView struct {
	Class Class  `json:"class"`
	Leaf  string `json:"leaf"`
}

type admissionView struct {
	Statement        string       `json:"statement"`
	Admitted         bool         `json:"admitted"`
	Leaves           []Counted    `json:"leaves"`
	Adverse          bool         `json:"adverse"`
	RequiresPresence bool         `json:"requiresPresence"`
	NeedsPresence    bool         `json:"needsPresence"`
	Refusal          *refusalView `json:"refusal"`
}

func viewAdmission(a Admission) admissionView {
	v := admissionView{Statement: a.Statement, Admitted: a.Admitted(), Leaves: nonNil(a.Leaves), Adverse: a.Adverse,
		RequiresPresence: a.RequiresPresence, NeedsPresence: a.NeedsPresence}
	if a.Refusal != nil {
		v.Refusal = &refusalView{Class: a.Refusal.Class, Leaf: a.Refusal.Leaf}
	}
	return v
}

func countedView(statement string, adverse, requiresPresence bool, leaves ...Counted) admissionView {
	return admissionView{Statement: statement, Admitted: true, Leaves: leaves, Adverse: adverse, RequiresPresence: requiresPresence}
}

func refusedView(statement string, class Class, leaf string) admissionView {
	return admissionView{Statement: statement, Leaves: []Counted{}, Refusal: &refusalView{Class: class, Leaf: leaf}}
}

type evaluationView struct {
	Outcome Outcome      `json:"outcome"`
	Leaves  []LeafResult `json:"leaves"`
}

type tallyView struct {
	Admissions []admissionView `json:"admissions"`
	Evaluation evaluationView  `json:"evaluation"`
}

type at1PolicyRef struct {
	Name    string `json:"name"`
	Variant string `json:"variant"`
	Digest  string `json:"digest"`
}

type evaluationInputs struct {
	Policy      at1PolicyRef     `json:"policy"`
	Duties      []gatestate.Duty `json:"duties"`
	Submissions []at1Submission  `json:"submissions"`
}

type admissionInputs struct {
	Policy     at1PolicyRef     `json:"policy"`
	Duties     []gatestate.Duty `json:"duties"`
	Submission at1Submission    `json:"submission"`
}

type decoderInputs struct {
	Decoder        string `json:"decoder"`
	Mutation       string `json:"mutation"`
	DocumentSHA256 string `json:"documentSha256"`
	Document       string `json:"document"`
}

// decodeView is a decoder outcome: a typed refusal (code and JSON pointer)
// or an acceptance with the canonical digest or a summary.
type decodeView struct {
	Accepted bool           `json:"accepted"`
	Code     DefinitionCode `json:"code,omitempty"`
	Path     *string        `json:"path,omitempty"`
	Digest   string         `json:"digest,omitempty"`
	Summary  map[string]any `json:"summary,omitempty"`
}

func leafResult(id string, min int, keys ...string) LeafResult {
	keys = nonNil(keys)
	return LeafResult{ID: id, Min: min, Count: len(keys), Satisfied: len(keys) >= min, Keys: keys}
}

// runTally admits every submission in order, tallies the admitted ones and
// evaluates the tally.
func runTally(p Policy, duties []gatestate.Duty, submissions []at1Submission) (any, error) {
	view := tallyView{Admissions: []admissionView{}}
	var tallied []Tallied
	for _, s := range submissions {
		a, err := Admit(p, s.Statement, s.facts, duties, s.Presence)
		if err != nil {
			return nil, err
		}
		view.Admissions = append(view.Admissions, viewAdmission(a))
		if a.Admitted() {
			tallied = append(tallied, Tallied{Key: s.Key, Statement: a.Statement, Leaves: a.Leaves, Live: s.Live})
		}
	}
	result, err := Evaluate(p, tallied)
	if err != nil {
		return nil, err
	}
	view.Evaluation = evaluationView{Outcome: result.Outcome, Leaves: result.Leaves}
	return view, nil
}

func runDecode(doc []byte) (any, error) {
	p, err := DecodePolicy(doc)
	var definition *DefinitionError
	if errors.As(err, &definition) {
		path := definition.Path
		return decodeView{Code: definition.Code, Path: &path}, nil
	}
	if err != nil {
		return nil, err
	}
	digest, err := p.Digest()
	if err != nil {
		return nil, err
	}
	return decodeView{Accepted: true, Digest: digest}, nil
}

func refusedDecode(code DefinitionCode, path string) decodeView {
	return decodeView{Code: code, Path: &path}
}

func at1Vectors(t *testing.T) []at1Vector {
	t.Helper()
	v1 := DeployReview()
	v1Digest, err := v1.Digest()
	if err != nil {
		t.Fatal(err)
	}
	v1Ref := at1PolicyRef{Name: DeployReviewPolicy, Variant: "V1 deploy_review: the design example with human_approval.min 1", Digest: v1Digest}
	fragment, err := DecodeFragment([]byte(designPolicyBlock))
	if err != nil {
		t.Fatal(err)
	}
	design := fragment.Policies[DeployReviewPolicy]
	designDigest, err := design.Digest()
	if err != nil {
		t.Fatal(err)
	}
	designRef := at1PolicyRef{Name: DeployReviewPolicy, Variant: "design deploy-policy-example: human_approval.min 2", Digest: designDigest}
	actorKey := policyFrom(t, func(d map[string]any) { exclusion(d)["key"] = "actor" })
	actorKeyDigest, _ := actorKey.Digest()
	actorKeyRef := at1PolicyRef{Name: DeployReviewPolicy, Variant: "V1 deploy_review with exclusion key actor", Digest: actorKeyDigest}
	relation := policyFrom(t, func(d map[string]any) {
		leaf(d, 0)["collapse_via"] = map[string]any{"relation": "sponsored_by", "terminal_type": "human", "max_depth": json.Number("2")}
	})
	relationDigest, _ := relation.Digest()
	relationRef := at1PolicyRef{Name: DeployReviewPolicy, Variant: "V1 deploy_review with relation collapse on human_approval", Digest: relationDigest}
	extra := policyFrom(t, func(d map[string]any) {
		at(d, "statements")["comment"] = map[string]any{"issuers": []any{"people_idp"}, "installations": []any{"production"}, "evidence_kinds": []any{}, "visibility": "participants"}
	})
	extraDigest, _ := extra.Digest()
	extraRef := at1PolicyRef{Name: DeployReviewPolicy, Variant: "V1 deploy_review plus a statement no leaf counts", Digest: extraDigest}

	author := authoredBy(user("author"), nil)
	botSponsoredByReviewer := authoredBy(agent("author-bot"), ptr(user("reviewer")))
	botSponsoredByOther := authoredBy(agent("author-bot"), ptr(user("other")))

	approve := func(key, id string, presence, live bool) at1Submission {
		return submission(key, StatementApprove, humanFacts(id), presence, live)
	}
	pass := func(key, id string, live bool) at1Submission {
		return submission(key, StatementCIPass, verifierFacts(id), false, live)
	}
	fail := func(key, id string, live bool) at1Submission {
		return submission(key, StatementCIFail, verifierFacts(id), false, live)
	}
	approved := func(id string) admissionView {
		return countedView(StatementApprove, false, true, Counted{Leaf: LeafHumanApproval, CountKey: "user:" + id})
	}
	passed := func(id string) admissionView {
		return countedView(StatementCIPass, false, false, Counted{Leaf: LeafVerification, CountKey: "service:" + id})
	}
	failed := func(id string) admissionView {
		return countedView(StatementCIFail, true, false, Counted{Leaf: LeafVeto, CountKey: "service:" + id})
	}
	evaluation := func(id string, group int, name, description string, p Policy, ref at1PolicyRef, duties []gatestate.Duty,
		submissions []at1Submission, admissions []admissionView, outcome Outcome, leaves ...LeafResult) at1Vector {
		return at1Vector{ID: id, Group: group, Name: name, Description: description,
			Inputs:   evaluationInputs{Policy: ref, Duties: nonNil(duties), Submissions: submissions},
			Expected: tallyView{Admissions: admissions, Evaluation: evaluationView{Outcome: outcome, Leaves: leaves}},
			Run:      func() (any, error) { return runTally(p, duties, submissions) }}
	}
	admission := func(id string, group int, name, description string, p Policy, ref at1PolicyRef, duties []gatestate.Duty,
		s at1Submission, want admissionView) at1Vector {
		return at1Vector{ID: id, Group: group, Name: name, Description: description,
			Inputs:   admissionInputs{Policy: ref, Duties: nonNil(duties), Submission: s},
			Expected: want,
			Run: func() (any, error) {
				a, err := Admit(p, s.Statement, s.facts, duties, s.Presence)
				if err != nil {
					return nil, err
				}
				return viewAdmission(a), nil
			}}
	}
	decoder := func(id, name, description, mutation string, doc []byte, want decodeView) at1Vector {
		return at1Vector{ID: id, Group: 13, Name: name, Description: description,
			Inputs:   decoderInputs{Decoder: "DecodePolicy", Mutation: mutation, DocumentSHA256: sha256Hex(doc), Document: string(doc)},
			Expected: want,
			Run:      func() (any, error) { return runDecode(doc) }}
	}
	doc := func(mutate func(map[string]any)) []byte {
		d := deployDoc(t)
		mutate(d)
		return encode(t, d)
	}
	replace := func(old, new string) []byte {
		if !strings.Contains(DeployReviewJSON, old) {
			t.Fatalf("DeployReviewJSON lacks %q", old)
		}
		return []byte(strings.Replace(DeployReviewJSON, old, new, 1))
	}
	contractor := with(humanFacts("contractor"), func(f *Facts) { f.PrincipalType = "contractor" })
	former := with(humanFacts("former"), func(f *Facts) { f.Fields = map[string]Scalar{FieldEmployment: StringScalar("former")} })
	outsideTeam := with(verifierFacts("ci-outside"), func(f *Facts) { f.MemberOf = nil })
	wrongIssuer := with(humanFacts("reviewer"), func(f *Facts) { f.Issuer = IssuerBuild })
	staging := with(humanFacts("reviewer"), func(f *Facts) { f.Installation = "staging" })
	authorWithCaveats := with(humanFacts("author"), func(f *Facts) { f.Actor.Caveats = map[string]any{"scope": "review"} })

	v1All := func(approval, verification, veto []string) []LeafResult {
		return []LeafResult{leafResult(LeafHumanApproval, 1, approval...), leafResult(LeafVerification, 1, verification...), leafResult(LeafVeto, 1, veto...)}
	}
	designAll := func(approval, verification, veto []string) []LeafResult {
		return []LeafResult{leafResult(LeafHumanApproval, 2, approval...), leafResult(LeafVerification, 1, verification...), leafResult(LeafVeto, 1, veto...)}
	}
	none := []string(nil)
	reviewer, ci, ci2 := []string{"user:reviewer"}, []string{"service:ci"}, []string{"service:ci2"}

	vectors := []at1Vector{
		// 1. success
		evaluation("01.1", 1, "approve-and-ci-pass", "a present, current, non-author human approves and a release-team ci_verifier passes: success",
			v1, v1Ref, author, []at1Submission{approve("o-approve", "reviewer", true, true), pass("o-pass", "ci", true)},
			[]admissionView{approved("reviewer"), passed("ci")}, OutcomeSuccess, v1All(reviewer, ci, none)...),
		evaluation("01.2", 1, "ci-pass-then-approve", "the same two observations in the other order settle identically",
			v1, v1Ref, author, []at1Submission{pass("o-pass", "ci", true), approve("o-approve", "reviewer", true, true)},
			[]admissionView{passed("ci"), approved("reviewer")}, OutcomeSuccess, v1All(reviewer, ci, none)...),

		// 2. insufficient count
		evaluation("02.1", 2, "approve-only", "an approval without a ci_pass leaves verification unsatisfied: pending",
			v1, v1Ref, author, []at1Submission{approve("o-approve", "reviewer", true, true)},
			[]admissionView{approved("reviewer")}, OutcomePending, v1All(reviewer, none, none)...),
		evaluation("02.2", 2, "ci-pass-only", "a ci_pass without an approval leaves human_approval unsatisfied: pending",
			v1, v1Ref, author, []at1Submission{pass("o-pass", "ci", true)},
			[]admissionView{passed("ci")}, OutcomePending, v1All(none, ci, none)...),
		evaluation("02.3", 2, "no-observations", "an epoch without observations is pending with zero counts",
			v1, v1Ref, author, nil, []admissionView{}, OutcomePending, v1All(none, none, none)...),

		// 3. veto precedence
		evaluation("03.1", 3, "veto-beats-success", "an eligible ci_fail settles failure even though the success tree holds: failure wins",
			v1, v1Ref, author, []at1Submission{approve("o-approve", "reviewer", true, true), pass("o-pass", "ci", true), fail("o-fail", "ci2", true)},
			[]admissionView{approved("reviewer"), passed("ci"), failed("ci2")}, OutcomeFailure, v1All(reviewer, ci, ci2)...),
		evaluation("03.2", 3, "veto-while-pending", "an eligible ci_fail on a pending epoch settles failure",
			v1, v1Ref, author, []at1Submission{approve("o-approve", "reviewer", true, true), fail("o-fail", "ci2", true)},
			[]admissionView{approved("reviewer"), failed("ci2")}, OutcomeFailure, v1All(reviewer, none, ci2)...),

		// 4. veto alone
		evaluation("04.1", 4, "ci-fail-alone", "one eligible ci_fail and nothing else settles failure",
			v1, v1Ref, author, []at1Submission{fail("o-fail", "ci", true)},
			[]admissionView{failed("ci")}, OutcomeFailure, v1All(none, none, ci)...),

		// 5. exclusion by actor
		admission("05.1", 5, "author-approves-own-subject", "the guarded subject's author approves: excluded by the raw duty actor",
			v1, v1Ref, author, approve("o-author", "author", true, true), refusedView(StatementApprove, ClassExcluded, LeafHumanApproval)),
		admission("05.2", 5, "actor-key-policy-excludes-author", "under exclusion key actor the author is still excluded",
			actorKey, actorKeyRef, author, approve("o-author", "author", true, true), refusedView(StatementApprove, ClassExcluded, LeafHumanApproval)),
		admission("05.3", 5, "author-with-caveats", "caveats on the author's principal never change its counted key: still excluded",
			v1, v1Ref, author, submission("o-author", StatementApprove, authorWithCaveats, true, true), refusedView(StatementApprove, ClassExcluded, LeafHumanApproval)),

		// 6. exclusion by sponsor
		admission("06.1", 6, "sponsor-of-authoring-agent", "the subject was authored by an agent sponsored by user:reviewer; user:reviewer approves: excluded by the person key",
			v1, v1Ref, botSponsoredByReviewer, approve("o-approve", "reviewer", true, true), refusedView(StatementApprove, ClassExcluded, LeafHumanApproval)),
		evaluation("06.2", 6, "excluded-sponsor-does-not-count", "the sponsor's excluded approval is not tallied, so a ci_pass alone stays pending",
			v1, v1Ref, botSponsoredByReviewer, []at1Submission{approve("o-approve", "reviewer", true, true), pass("o-pass", "ci", true)},
			[]admissionView{refusedView(StatementApprove, ClassExcluded, LeafHumanApproval), passed("ci")}, OutcomePending, v1All(none, ci, none)...),

		// 7. non-sponsor admitted
		admission("07.1", 7, "non-sponsor-approves", "the authoring agent is sponsored by user:other; user:reviewer approves: admitted",
			v1, v1Ref, botSponsoredByOther, approve("o-approve", "reviewer", true, true), approved("reviewer")),
		evaluation("07.2", 7, "non-sponsor-settles", "the non-sponsor's approval and a ci_pass settle success",
			v1, v1Ref, botSponsoredByOther, []at1Submission{approve("o-approve", "reviewer", true, true), pass("o-pass", "ci", true)},
			[]admissionView{approved("reviewer"), passed("ci")}, OutcomeSuccess, v1All(reviewer, ci, none)...),
		admission("07.3", 7, "actor-key-policy-admits-sponsor", "under exclusion key actor only the raw duty actor is excluded, so the agent's sponsor is admitted",
			actorKey, actorKeyRef, botSponsoredByReviewer, approve("o-approve", "reviewer", true, true), approved("reviewer")),

		// 8. distinct keys under the design min-2 policy
		evaluation("08.1", 8, "same-key-counts-once", "two observations with one counted key count once against min 2: pending",
			design, designRef, author, []at1Submission{approve("o-alice", "alice", true, true), approve("o-alice-2", "alice", true, true), pass("o-pass", "ci", true)},
			[]admissionView{approved("alice"), approved("alice"), passed("ci")}, OutcomePending, designAll([]string{"user:alice"}, ci, none)...),
		evaluation("08.2", 8, "two-distinct-humans", "two distinct present humans and a ci_pass satisfy min 2: success",
			design, designRef, author, []at1Submission{approve("o-bob", "bob", true, true), approve("o-alice", "alice", true, true), pass("o-pass", "ci", true)},
			[]admissionView{approved("bob"), approved("alice"), passed("ci")}, OutcomeSuccess, designAll([]string{"user:alice", "user:bob"}, ci, none)...),
		evaluation("08.3", 8, "two-humans-without-ci", "two distinct humans without a ci_pass: pending",
			design, designRef, author, []at1Submission{approve("o-alice", "alice", true, true), approve("o-bob", "bob", true, true)},
			[]admissionView{approved("alice"), approved("bob")}, OutcomePending, designAll([]string{"user:alice", "user:bob"}, none, none)...),

		// 9. presence-required leaf
		admission("09.1", 9, "approve-without-presence", "human_approval requires presence; without a proof the submission needs presence and is not admitted",
			v1, v1Ref, author, approve("o-approve", "reviewer", false, true),
			admissionView{Statement: StatementApprove, Leaves: []Counted{{Leaf: LeafHumanApproval, CountKey: "user:reviewer"}}, RequiresPresence: true, NeedsPresence: true}),
		admission("09.2", 9, "approve-with-presence", "with a presence proof the same submission is admitted",
			v1, v1Ref, author, approve("o-approve", "reviewer", true, true), approved("reviewer")),
		admission("09.3", 9, "ci-pass-with-presence", "a presence proof on a statement no presence leaf counts is superfluous: requiresPresence false",
			v1, v1Ref, author, submission("o-pass", StatementCIPass, verifierFacts("ci"), true, true), passed("ci")),
		evaluation("09.4", 9, "unproven-approve-not-tallied", "an approval that still needs presence is not tallied: pending",
			v1, v1Ref, author, []at1Submission{approve("o-approve", "reviewer", false, true), pass("o-pass", "ci", true)},
			[]admissionView{{Statement: StatementApprove, Leaves: []Counted{{Leaf: LeafHumanApproval, CountKey: "user:reviewer"}}, RequiresPresence: true, NeedsPresence: true}, passed("ci")},
			OutcomePending, v1All(none, ci, none)...),

		// 10. lapsed positive not counted
		evaluation("10.1", 10, "lapsed-approval", "the approver lapsed before settlement: its positive contribution is not counted",
			v1, v1Ref, author, []at1Submission{approve("o-approve", "reviewer", true, false), pass("o-pass", "ci", true)},
			[]admissionView{approved("reviewer"), passed("ci")}, OutcomePending, v1All(none, ci, none)...),
		evaluation("10.2", 10, "lapsed-ci-pass", "the ci verifier lapsed before settlement: its pass is not counted",
			v1, v1Ref, author, []at1Submission{approve("o-approve", "reviewer", true, true), pass("o-pass", "ci", false)},
			[]admissionView{approved("reviewer"), passed("ci")}, OutcomePending, v1All(reviewer, none, none)...),

		// 11. lapsed veto stays sticky
		evaluation("11.1", 11, "lapsed-veto-alone", "a recorded eligible veto counts after its contributor lapsed: failure",
			v1, v1Ref, author, []at1Submission{fail("o-fail", "ci", false)},
			[]admissionView{failed("ci")}, OutcomeFailure, v1All(none, none, ci)...),
		evaluation("11.2", 11, "lapsed-veto-beats-live-success", "a lapsed veto still beats a live success tree: failure",
			v1, v1Ref, author, []at1Submission{approve("o-approve", "reviewer", true, true), pass("o-pass", "ci", true), fail("o-fail", "ci2", false)},
			[]admissionView{approved("reviewer"), passed("ci"), failed("ci2")}, OutcomeFailure, v1All(reviewer, ci, ci2)...),

		// 12. ineligibility classes
		admission("12.1", 12, "class-principal_type", "a contractor is not a human principal type",
			v1, v1Ref, author, submission("o-1", StatementApprove, contractor, true, true), refusedView(StatementApprove, ClassPrincipalType, LeafHumanApproval)),
		admission("12.2", 12, "class-field", "a former employee fails the protected employment field",
			v1, v1Ref, author, submission("o-2", StatementApprove, former, true, true), refusedView(StatementApprove, ClassField, LeafHumanApproval)),
		admission("12.3", 12, "class-membership", "a ci_verifier outside the release team fails member_of",
			v1, v1Ref, author, submission("o-3", StatementCIPass, outsideTeam, false, true), refusedView(StatementCIPass, ClassMembership, LeafVerification)),
		admission("12.4", 12, "class-issuer", "approve is admitted only from people_idp",
			v1, v1Ref, author, submission("o-4", StatementApprove, wrongIssuer, true, true), refusedView(StatementApprove, ClassIssuer, "")),
		admission("12.5", 12, "class-installation", "approve is admitted only at installation production",
			v1, v1Ref, author, submission("o-5", StatementApprove, staging, true, true), refusedView(StatementApprove, ClassInstallation, "")),
		admission("12.6", 12, "class-duty_unknown", "the exclusion names a duty the sealed instance lacks: the leaf cannot count anyone",
			v1, v1Ref, nil, approve("o-6", "reviewer", true, true), refusedView(StatementApprove, ClassDutyUnknown, LeafHumanApproval)),
		admission("12.7", 12, "class-collapse_unsupported", "relation collapse decodes but V1 counts only self",
			relation, relationRef, author, approve("o-7", "reviewer", true, true), refusedView(StatementApprove, ClassCollapseUnsupported, LeafHumanApproval)),
		admission("12.8", 12, "class-statement_class", "a declared statement that no leaf counts",
			extra, extraRef, author, submission("o-8", "comment", humanFacts("reviewer"), true, true), refusedView("comment", ClassStatementClass, "")),

		// 13. decoder refusals (with the acceptances they refine)
		decoder("13.01", "accepts-v1-deploy-review", "DeployReviewJSON decodes to the pinned canonical digest", "none",
			[]byte(DeployReviewJSON), decodeView{Accepted: true, Digest: deployReviewDigest}),
		{ID: "13.02", Group: 13, Name: "accepts-design-policy-block", Description: "the design's deploy-policy-example block decodes as an ontology fragment",
			Inputs:   decoderInputs{Decoder: "DecodeFragment", Mutation: "none", DocumentSHA256: sha256Hex([]byte(designPolicyBlock)), Document: designPolicyBlock},
			Expected: decodeView{Accepted: true, Summary: map[string]any{"policies": []string{"deploy_review"}, "mins": map[string]int{"human_approval": 2, "verification": 1, "veto": 1}}},
			Run: func() (any, error) {
				f, err := DecodeFragment([]byte(designPolicyBlock))
				if err != nil {
					return nil, err
				}
				mins := map[string]int{}
				for _, pl := range f.Policies[DeployReviewPolicy].Leaves() {
					mins[pl.Leaf.ID] = pl.Leaf.Min
				}
				return decodeView{Accepted: true, Summary: map[string]any{"policies": sortedKeys(f.Policies), "mins": mins}}, nil
			}},
		{ID: "13.03", Group: 13, Name: "accepts-design-obligation-block", Description: "the design's deploy-obligation-example block decodes and links with the policy block",
			Inputs: decoderInputs{Decoder: "DecodeFragment+Merge+Link", Mutation: "none", DocumentSHA256: sha256Hex([]byte(designObligationBlock)), Document: designObligationBlock},
			Expected: decodeView{Accepted: true, Summary: map[string]any{"types": []string{"release", "review"}, "workflows": []string{"assessment", "shipment"}, "edgeKinds": []string{"review_gate"},
				"bindings": []string{"release.deploy requires deploy_review settled by review over review_gate binding [artifact_digest]"}}},
			Run: func() (any, error) {
				obligation, err := DecodeFragment([]byte(designObligationBlock))
				if err != nil {
					return nil, err
				}
				policy, err := DecodeFragment([]byte(designPolicyBlock))
				if err != nil {
					return nil, err
				}
				merged, err := obligation.Merge(policy)
				if err != nil {
					return nil, err
				}
				bindings, err := merged.Link()
				if err != nil {
					return nil, err
				}
				described := []string{}
				for _, b := range bindings {
					described = append(described, fmt.Sprintf("%s.%s requires %s settled by %s over %s binding %v", b.SubjectType, b.Action, b.Policy, b.GateType, b.Relation, b.WorkloadFields))
				}
				return decodeView{Accepted: true, Summary: map[string]any{"types": sortedKeys(obligation.Types), "workflows": sortedKeys(obligation.Workflows),
					"edgeKinds": sortedKeys(obligation.EdgeKinds), "bindings": described}}, nil
			}},
		decoder("13.04", "duplicate-member", "a member repeated after unescaping is refused", "statements.approve.visibility repeated",
			replace(`"visibility": "private_audit"}`, `"visibility": "private_audit", "visibility": "participants"}`),
			refusedDecode(CodeDuplicate, "/statements/approve/visibility")),
		decoder("13.05", "unknown-member", "objects are closed at every level", "success.all_of[0].weight added",
			doc(func(d map[string]any) { leaf(d, 0)["weight"] = json.Number("1") }), refusedDecode(CodeUnknownMember, "/success/all_of/0/weight")),
		decoder("13.06", "trailing-data", "exactly one JSON document to EOF", "a second document {} appended",
			[]byte(DeployReviewJSON+"{}"), refusedDecode(CodeTrailing, "")),
		decoder("13.07", "unknown-statement", "a leaf must name a declared statement", "success.all_of[0].statement = deploy",
			doc(func(d map[string]any) { leaf(d, 0)["statement"] = "deploy" }), refusedDecode(CodeReference, "/success/all_of/0/statement")),
		decoder("13.08", "min-zero", "a leaf counts at least one key", "success.all_of[0].min = 0",
			doc(func(d map[string]any) { leaf(d, 0)["min"] = json.Number("0") }), refusedDecode(CodeValue, "/success/all_of/0/min")),
		decoder("13.09", "thirty-three-leaves", "at most 32 leaves across both trees", "success = any_of 32 approve leaves, plus the failure leaf",
			doc(func(d map[string]any) { d["success"] = map[string]any{"any_of": approveLeaves(MaxLeaves)} }), refusedDecode(CodeLimit, "/failure")),
		decoder("13.10", "tree-depth-nine", "trees are at most 8 levels deep", "human_approval wrapped in 8 nested all_of",
			doc(func(d map[string]any) {
				var n any = leaf(d, 0)
				for range MaxTreeDepth {
					n = map[string]any{"all_of": []any{n}}
				}
				d["success"] = n
			}), refusedDecode(CodeLimit, "/success"+strings.Repeat("/all_of/0", MaxTreeDepth))),
		decoder("13.11", "mixed-presence", "one statement class may not mix require_presence across leaves with overlapping principal types", "a second approve leaf over {contractor, human} without presence",
			doc(func(d map[string]any) {
				addLeaf(d, map[string]any{"id": "second_human", "min": json.Number("1"), "statement": "approve",
					"eligible": map[string]any{"principal_types": []any{"contractor", "human"}}, "collapse_via": "self", "require_presence": false})
			}), refusedDecode(CodeConflict, "/success/all_of/2/require_presence")),
		decoder("13.12", "failure-timeout-without-action", "a failure timeout names the action it fires", "timeout {after_ns, disposition failure}",
			doc(func(d map[string]any) {
				d["timeout"] = map[string]any{"after_ns": json.Number("3600000000000"), "disposition": "failure"}
			}), refusedDecode(CodeMissingMember, "/timeout/action")),
		decoder("13.13", "escalate-timeout-with-action", "only a failure timeout names an action", "timeout {after_ns, disposition escalate, action reject_release}",
			doc(func(d map[string]any) {
				d["timeout"] = map[string]any{"after_ns": json.Number("3600000000000"), "disposition": "escalate", "action": "reject_release"}
			}), refusedDecode(CodeConflict, "/timeout/action")),
		decoder("13.14", "bad-exclusion-key", "an exclusion key is actor or person_or_issuing_user_sponsor", "exclude[0].key = sponsor",
			doc(func(d map[string]any) { exclusion(d)["key"] = "sponsor" }), refusedDecode(CodeValue, "/success/all_of/0/exclude/0/key")),
		decoder("13.15", "bad-disclosure", "disclosure is one of the three profiles", "disclosure = public",
			doc(func(d map[string]any) { d["disclosure"] = "public" }), refusedDecode(CodeValue, "/disclosure")),
	}
	return vectors
}

// at1Evidence writes the pure cell's evidence when an outputs directory is
// configured; it always tracks the per-vector results.
type at1Evidence struct {
	dir     string
	started string
	results map[string]string
	groups  map[int][]string
}

func newAT1Evidence(t *testing.T) *at1Evidence {
	t.Helper()
	e := &at1Evidence{started: time.Now().UTC().Format(time.RFC3339Nano), results: map[string]string{}, groups: map[int][]string{}}
	outputs := os.Getenv("TEST_UNDECLARED_OUTPUTS_DIR")
	if outputs == "" {
		t.Log("TEST_UNDECLARED_OUTPUTS_DIR is unset: the AT1 vectors run without writing evidence")
		return e
	}
	if !filepath.IsAbs(outputs) {
		t.Fatal("TEST_UNDECLARED_OUTPUTS_DIR must name an absolute evidence directory")
	}
	e.dir = filepath.Join(outputs, "v1-attest", "pure")
	if err := os.MkdirAll(e.dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(e.dir, "vectors.jsonl"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	e.writeCells(t, map[string]any{"status": "NOT_RUN", "reason": "TestAT1 started; the status is final only when it ends"})
	return e
}

func (e *at1Evidence) record(t *testing.T, v at1Vector, actual any, status, detail string) {
	t.Helper()
	e.results[v.ID] = status
	e.groups[v.Group] = append(e.groups[v.Group], v.ID)
	if e.dir == "" {
		return
	}
	line := map[string]any{"cell": at1Cell, "engine": "pure", "vector": v.ID, "group": v.Group, "groupName": at1Groups()[v.Group-1],
		"name": v.Name, "description": v.Description, "inputs": v.Inputs, "expected": v.Expected, "actual": actual,
		"status": status, "utc": time.Now().UTC().Format(time.RFC3339Nano)}
	if detail != "" {
		line["detail"] = detail
	}
	raw, err := json.Marshal(line)
	if err != nil {
		t.Fatalf("vector %s does not encode: %v", v.ID, err)
	}
	h, err := os.OpenFile(filepath.Join(e.dir, "vectors.jsonl"), os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_, err = h.Write(append(raw, '\n'))
	if closeErr := h.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		t.Fatal(err)
	}
}

// finish computes the literal cell status: PASS only when every planned
// vector ran and passed, every group has a vector and the test did not fail.
func (e *at1Evidence) finish(t *testing.T, planned []at1Vector) {
	status, reason := "PASS", ""
	pass, red := 0, 0
	for _, result := range e.results {
		if result == "PASS" {
			pass++
		} else {
			red++
		}
	}
	groups := []map[string]any{}
	for i, name := range at1Groups() {
		ids := e.groups[i+1]
		sort.Strings(ids)
		groupStatus := "PASS"
		if len(ids) == 0 {
			groupStatus = "NOT_RUN"
		}
		for _, id := range ids {
			if e.results[id] != "PASS" {
				groupStatus = "RED"
			}
		}
		groups = append(groups, map[string]any{"group": i + 1, "name": name, "vectors": ids, "status": groupStatus})
		if groupStatus != "PASS" && reason == "" {
			status, reason = "RED", fmt.Sprintf("group %d (%s) is %s", i+1, name, groupStatus)
		}
	}
	switch {
	case len(e.results) != len(planned):
		status, reason = "RED", fmt.Sprintf("%d of %d planned vectors ran", len(e.results), len(planned))
	case red != 0:
		status, reason = "RED", fmt.Sprintf("%d vectors are RED; see vectors.jsonl and go-test.log", red)
	case t.Failed():
		status, reason = "RED", "TestAT1 failed; see go-test.log"
	}
	t.Logf("%s: %s (%d vectors, %d PASS, %d RED) %s", at1Cell, status, len(planned), pass, red, reason)
	if e.dir == "" {
		return
	}
	report := map[string]any{
		"cell": at1Cell, "engine": "pure", "status": status, "test": "TestAT1",
		"route":     "pure in-process calls of gateattest.DecodePolicy, DecodeFragment, Merge, Link, Admit and Evaluate; no store, no network, no clock",
		"proof":     "each vectors.jsonl line holds the vector's inputs, the expected value written in evaluate_test.go and the actual value the package computed; a vector passes only when both encode to identical JSON",
		"utc_start": e.started, "utc_end": time.Now().UTC().Format(time.RFC3339Nano),
		"vectors": map[string]any{"planned": len(planned), "executed": len(e.results), "pass": pass, "red": red},
		"groups":  groups,
		"policy":  map[string]any{"name": DeployReviewPolicy, "digest": deployReviewDigest},
	}
	if reason != "" {
		report["reason"] = reason
	}
	raw, err := os.ReadFile(filepath.Join(e.dir, "vectors.jsonl"))
	if err != nil {
		t.Error(err)
		return
	}
	report["evidence"] = map[string]any{"vectors.jsonl": map[string]any{"sha256": sha256Hex(raw), "bytes": len(raw), "lines": bytes.Count(raw, []byte("\n"))}}
	e.writeCells(t, report)
}

func (e *at1Evidence) writeCells(t *testing.T, report map[string]any) {
	t.Helper()
	if _, ok := report["cell"]; !ok {
		report["cell"], report["engine"], report["test"] = at1Cell, "pure", "TestAT1"
	}
	raw, err := json.Marshal(report)
	if err != nil {
		t.Error(err)
		return
	}
	if err := os.WriteFile(filepath.Join(e.dir, "cells.json"), append(raw, '\n'), 0o600); err != nil {
		t.Error(err)
	}
}

func TestAT1(t *testing.T) {
	evidence := newAT1Evidence(t)
	vectors := at1Vectors(t)
	t.Cleanup(func() { evidence.finish(t, vectors) })
	seen := map[string]bool{}
	for _, v := range vectors {
		if seen[v.ID] || v.Group < 1 || v.Group > len(at1Groups()) {
			t.Fatalf("vector %s repeats or names group %d", v.ID, v.Group)
		}
		seen[v.ID] = true
		t.Run(v.ID+"-"+v.Name, func(t *testing.T) {
			actual, err := v.Run()
			if err != nil {
				evidence.record(t, v, nil, "RED", "run error: "+err.Error())
				t.Fatalf("%s %s: %v", v.ID, v.Name, err)
			}
			want, wantErr := json.Marshal(v.Expected)
			got, gotErr := json.Marshal(actual)
			if wantErr != nil || gotErr != nil {
				evidence.record(t, v, nil, "RED", fmt.Sprintf("encoding: %v, %v", wantErr, gotErr))
				t.Fatalf("%s: expected or actual does not encode: %v, %v", v.ID, wantErr, gotErr)
			}
			if !bytes.Equal(want, got) {
				evidence.record(t, v, actual, "RED", "actual differs from expected")
				t.Errorf("%s %s:\n got %s\nwant %s", v.ID, v.Name, got, want)
				return
			}
			evidence.record(t, v, actual, "PASS", "")
		})
	}
}
