package v1vertical_test

import (
	"os"
	"testing"

	"github.com/buildbetter-app/plugs/internal/integration/v1host"
)

// Both engines are mandatory. TestMain starts exactly one labelled,
// auto-removed disposable PostgreSQL container named
// plug-swarm-v1-vertical-<nonce>, records its identity in
// postgres-<name>.json and removes it by exact name. A missing
// PLUG_TEST_CONTAINER_LABEL fails the package before any container starts;
// no skip, substitute or external database turns that into a pass.
func TestMain(m *testing.M) { os.Exit(v1host.RunWithPostgres(m, "plug-swarm-v1-vertical-")) }
