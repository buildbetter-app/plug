package edition2

import (
	_ "embed"
)

//go:embed testdata/v1_extension.json
var v1Extension []byte

// V1ExtensionDocument returns an owned copy of the provisional V1 extension
// document: brief (editorial: draft to published by a guarded publish),
// release (shipment: staged to shipped by deploy, obligated by deploy_review
// through the protected review_gate relation, with the create-only workload
// field artifact_digest), the generated gate type review (assessment:
// pending to accepted or declined) and the attestation policy deploy_review.
// The installed V1 host layers it over the stock edition-1 Beads catalog for
// these types only; issue keeps the stock edition-1 runtime.
func V1ExtensionDocument() []byte { return append([]byte(nil), v1Extension...) }

// V1 type, action, relation and policy keys of the extension document.
const (
	V1BriefType        = "brief"
	V1ReleaseType      = "release"
	V1ReviewType       = "review"
	V1PublishAction    = "publish"
	V1DeployAction     = "deploy"
	V1AuthorizeAction  = "authorize_release"
	V1RejectAction     = "reject_release"
	V1ReviewRelation   = "review_gate"
	V1DeployPolicy     = "deploy_review"
	V1WorkloadField    = "artifact_digest"
	V1BriefGuardField  = "approved_text"
	V1AuthorDuty       = "guarded_subject_author"
	V1HumanIssuer      = "people_idp"
	V1BuildIssuer      = "build_issuer"
	V1ApproveStatement = "approve"
	V1PassStatement    = "ci_pass"
	V1FailStatement    = "ci_fail"
)
