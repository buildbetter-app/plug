package gateattest

import (
	"encoding/json"
	"errors"
	"reflect"
	"testing"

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
