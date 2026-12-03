package v1adapt_test

import "testing"

// TestAD3Obligation: on the V1 full host (profile I built by
// v1compose.New with V1.Attest set to v1attestcompose.Attestation.Attest,
// no glue), node.transition deploy of a release needs the exact successful
// decision of its sealed gate and consumes it once.
//
//   - deploy is refused before any decision (obligation_unsatisfied,
//     decision_missing), and again after the approval alone;
//   - gate.attest refusals on the wire: approve without a proof
//     (human_presence_required), the approver's ci_pass (forbidden,
//     attest_permit), the CI service's approve (not_found);
//   - the approver begins a step-up bound to the exact approval and the
//     sealed gate, the virtual authenticator answers, complete confirms,
//     and the approval with that proof and a _meta.deadlineMs of 2^53+1
//     records a pending observation (a no-op commit) and replays its bytes;
//   - the CI service's ci_pass with its real build_issuer credential
//     settles the gate in one commit (accepted, decision success);
//   - deploy then succeeds in one commit that stages exactly the
//     consumption record; a second deploy is refused on the wire
//     (equal_transition), its own key replays, and a labelled direct call of
//     the obligation hook is refused as consumed;
//   - the stored decision and consumption read back exactly, and the
//     owner's fence admitted the two attest commits with the caller's
//     credential key and nothing for the refusals and the replay.
//
// Routes: every gate.attest, step-up and node.transition call is
// public-wire; the sealed instance, the records and the fence trace are
// labelled readback; the assertion is local; the second consumption by the
// hook is direct-hook.
func TestAD3Obligation(t *testing.T) { runCellOn(t, cellAD3, newFullFixture, testAD3Obligation) }

var _ = registerCell(cellAD3, "public-wire gate.attest, auth.stepUp.begin/complete, node.transition and bead.get on the V1 full host "+
	"(v1compose.New profile I, V1.Attest = v1attestcompose.Attestation.Attest); labelled readback of the sealed instance, the stored decision "+
	"and consumption and the owner's fence trace; local virtual authenticator assertion; one labelled direct-hook call for the second consumption. "+
	"Also corroborates AD2 rows 1 (approve-without-proof passes the authority, refused for presence), 7 (approver-ci-pass forbidden), "+
	"8 (ci-approve not_found) and 2 (ci-pass accepted) on the wire")

func testAD3Obligation(f *fixture) {
	f.obligationFlow("ad3")
}
