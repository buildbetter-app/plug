//go:build !v1ordinary_full

package v1ordinary_test

import (
	"testing"

	"github.com/buildbetter-app/plugs/internal/core/ontology"
)

// fullBuild reports whether the V1 extension cells are compiled. See
// README.md for the v1ordinary_full build tag.
const fullBuild = false

// installedHost is the composition every cell runs on in the default build:
// the stock fixed CP7 host (authzrpc.New, API keys, MutableFacts, the
// User-close lifecycle policy and Hierarchy) over the stock edition-1
// catalog, with no host extension. O2 and O6 run here until the route,
// ontology, pipeline, authz and compiler tracks are merged; the
// v1ordinary_full build runs them unchanged on the V1 extension host.
func installedHost(t *testing.T) hostSpec {
	t.Helper()
	document := ontology.DefaultDocument()
	snapshot, problems := ontology.Compile(document, nil, nil)
	if len(problems) != 0 {
		t.Fatalf("compile the stock catalog: %+v", problems)
	}
	return hostSpec{Name: "cp7-stock", Document: document, Snapshot: snapshot}
}
