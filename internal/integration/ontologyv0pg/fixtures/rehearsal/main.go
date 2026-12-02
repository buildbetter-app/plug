//go:build v0pg_rehearsal

// The scope-rehearsal command opens SQLite backups. This fixture entry point
// invokes the same planner and publication code on the attested PostgreSQL
// database prepared by the recorder.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"os"

	"github.com/buildbetter-app/plugs/internal/core/scopemigration"
	"github.com/buildbetter-app/plugs/internal/integration/scoperehearsal"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/buildbetter-app/plugs/internal/storage/postgres"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run() error {
	ctx := context.Background()
	dsn := os.Getenv("V0_FIXTURE_DB")
	database, err := url.Parse(dsn)
	if err != nil || database.Scheme != "postgres" || database.Hostname() != "127.0.0.1" ||
		database.Port() == "" || database.Port() == "55433" || database.Port() == "7788" ||
		database.Path != "/v0_r" || database.User == nil || database.User.Username() != "postgres" ||
		database.RawQuery != "sslmode=disable" {
		return fmt.Errorf("expected an isolated loopback predecessor fixture")
	}
	var input struct {
		OntologyID string                `json:"ontologyId"`
		Candidate  json.RawMessage       `json:"candidate"`
		Membership scopemigration.Config `json:"membership"`
	}
	decoder := json.NewDecoder(os.Stdin)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil {
		return err
	}
	store, err := postgres.Open(ctx, driver.Config{DSN: dsn})
	if err != nil {
		return err
	}
	defer store.Close()
	lease, err := store.Lease(ctx, "v0pg-predecessor-rehearsal", driver.LeaseTTL)
	if err != nil {
		return err
	}
	defer lease.Release(ctx)
	seal, err := scoperehearsal.MigrateFixture(ctx, store, lease, input.OntologyID, input.Candidate, input.Membership)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(seal)
}
