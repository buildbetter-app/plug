//go:build v1ordinary_full

package v1ordinary_test

import (
	"testing"

	"github.com/buildbetter-app/plugs/internal/core/authz"
	"github.com/buildbetter-app/plugs/internal/core/ontology"
	"github.com/buildbetter-app/plugs/internal/core/ontology/edition2"
	"github.com/buildbetter-app/plugs/internal/plugins/authzpermits"
	"github.com/buildbetter-app/plugs/internal/server/authzrpc"
)

// fullBuild reports whether the V1 extension cells are compiled. See
// README.md for the v1ordinary_full build tag.
const fullBuild = true

// Principals named only by the permit tuples. No cell authenticates them;
// they prove the installed set is exact and finite.
var (
	approver = authzpermits.Principal{Kind: "user", ID: "user:v1-approver"}
	ciIssuer = authzpermits.Principal{Kind: "service", ID: "service:v1-ci"}
)

// installedHost is the V1 extension host of the binding design (section 1
// and 8): the edition-2 V1 extension layer compiled from the embedded
// document, attached over the stock edition-1 catalog merged with its
// structural projection, and the V1 ordinary host extension carrying exactly
// the section-6 permit tuples. The protected ontology source holds the
// merged edition-1 document; the edition-2 document is host-configured.
func installedHost(t *testing.T) hostSpec {
	t.Helper()
	layer, err := edition2.Compile(edition2.V1ExtensionDocument())
	if err != nil {
		t.Fatalf("compile the V1 extension document: %v", err)
	}
	document, err := ontology.MergeEdition2Projection(ontology.DefaultDocument(), layer)
	if err != nil {
		t.Fatalf("merge the edition-2 projection: %v", err)
	}
	snapshot, problems := ontology.Compile(document, nil, nil)
	if len(problems) != 0 {
		t.Fatalf("compile the merged edition-1 catalog: %+v", problems)
	}
	snapshot, problems = snapshot.WithEdition2(layer)
	if len(problems) != 0 {
		t.Fatalf("attach the edition-2 layer: %+v", problems)
	}
	return hostSpec{
		Name: "v1-extension", Document: document, Snapshot: snapshot, Layer: layer,
		Extensions: func() []authzrpc.HostExtension {
			return []authzrpc.HostExtension{&authzrpc.V1OrdinaryExtension{Permits: v1Permits()}}
		},
	}
}

// v1Permits are the binding design's section-6 tuples, fixture-authored:
// the author may create brief, release and review and dispatch brief/publish
// and release/deploy in v1-project; the approver and the CI service hold the
// attest tuples the presence leaf consumes. Nothing else is granted.
func v1Permits() []authzpermits.Tuple {
	scope := ref(project)
	by := authzpermits.Principal{Kind: author.Kind, ID: author.ID, Sponsor: &authzpermits.Principal{Kind: owner.Kind, ID: owner.ID}}
	return []authzpermits.Tuple{
		{Principal: by, Action: authz.Create, Type: edition2.V1BriefType, Project: scope},
		{Principal: by, Action: authz.Create, Type: edition2.V1ReleaseType, Project: scope},
		{Principal: by, Action: authz.Create, Type: edition2.V1ReviewType, Project: scope},
		{Principal: by, Action: authz.Transition, Type: edition2.V1BriefType, Project: scope, TransitionAction: edition2.V1PublishAction},
		{Principal: by, Action: authz.Transition, Type: edition2.V1ReleaseType, Project: scope, TransitionAction: edition2.V1DeployAction},
		{Principal: approver, Action: authz.Attest, Type: edition2.V1ReviewType, Project: scope, Statement: edition2.V1ApproveStatement, Issuer: edition2.V1HumanIssuer},
		{Principal: ciIssuer, Action: authz.Attest, Type: edition2.V1ReviewType, Project: scope, Statement: edition2.V1PassStatement, Issuer: edition2.V1BuildIssuer},
		{Principal: ciIssuer, Action: authz.Attest, Type: edition2.V1ReviewType, Project: scope, Statement: edition2.V1FailStatement, Issuer: edition2.V1BuildIssuer},
	}
}
