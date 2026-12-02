package b14pg_test

import (
	"os"
	"testing"

	"github.com/buildbetter-app/plugs/internal/integration/ontologyv0pg/b14pg/pgfixture"
)

type fixtureIdentity = pgfixture.Identity

func TestMain(m *testing.M) {
	os.Exit(pgfixture.Run(m, "plug-swarm-b14-fixed-policy-"))
}

func fixtureDSN(t *testing.T) (string, string) {
	t.Helper()
	return pgfixture.Database(t, "b14_fixed_policy_")
}

func attestFixture(t *testing.T, dsn, database string) fixtureIdentity {
	t.Helper()
	return pgfixture.Attest(t, dsn, database)
}
