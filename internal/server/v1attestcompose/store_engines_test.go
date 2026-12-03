package v1attestcompose

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/buildbetter-app/plugs/internal/storage/postgres"
	"github.com/buildbetter-app/plugs/internal/storage/sqlite"
)

// The store-backed unit tests of this package run every case on both
// engines: a fresh file SQLite store, and a fresh database in a disposable
// PostgreSQL container that one top-level test starts, labels with this
// run's PLUG_TEST_CONTAINER_LABEL and removes by its exact name when it
// ends. There is no TestMain, so each top-level store test owns its own
// container. A missing PostgreSQL engine fails the test; nothing skips it.

// unitPostgresImage is the digest-pinned fixture image the integration
// packages use. The live ledger runs the same image, so a fixture is
// identified only by this run's label, its exact owned name and its mapped
// loopback port, and it is removed by that exact name.
const unitPostgresImage = "postgres@sha256:2d2b8998d31037bf721cfdf764d76ba74171b4fab3431b7f72c27c56ddbdf9e3"

// liveLedgerPort is the live ledger's PostgreSQL port; a fixture never uses it.
const liveLedgerPort = "55433"

// storeOpener opens one fresh store on one engine and closes it at cleanup.
type storeOpener func(t *testing.T) driver.Store

// onBothEngines runs body on SQLite and then on PostgreSQL.
func onBothEngines(t *testing.T, body func(t *testing.T, open storeOpener)) {
	t.Helper()
	t.Run("sqlite", func(t *testing.T) { body(t, openUnitSQLite) })
	t.Run("postgres", func(t *testing.T) { body(t, ownedUnitPostgres(t)) })
}

func openUnitSQLite(t *testing.T) driver.Store {
	t.Helper()
	store, err := (sqlite.Driver{}).Open(context.Background(), driver.Config{DSN: filepath.Join(t.TempDir(), "v1attestcompose.db")})
	if err != nil {
		t.Fatal("open SQLite store:", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return store
}

// unitFixtureIdentity is the non-secret identity of one owned PostgreSQL
// fixture. The DSN is recorded only as its SHA-256.
type unitFixtureIdentity struct {
	Test              string `json:"test"`
	Container         string `json:"container"`
	RunLabel          string `json:"run_label"`
	Image             string `json:"image"`
	Address           string `json:"address,omitempty"`
	Version           string `json:"version,omitempty"`
	StartedUTC        string `json:"started_utc"`
	RemovedUTC        string `json:"removed_utc,omitempty"`
	Removed           bool   `json:"removed"`
	AbsentAfterRemove bool   `json:"absent_after_remove"`
}

// ownedUnitPostgres starts one labelled PostgreSQL container for the
// calling test and returns an opener that creates a fresh database per
// store. The container is removed by its exact name at cleanup, after the
// stores it served are closed.
func ownedUnitPostgres(t *testing.T) storeOpener {
	t.Helper()
	label := os.Getenv("PLUG_TEST_CONTAINER_LABEL")
	if label == "" {
		t.Fatal("the PostgreSQL engine is mandatory and needs the run label PLUG_TEST_CONTAINER_LABEL")
	}
	identity := unitFixtureIdentity{
		Test: t.Name(), Container: "plug-v1-adapt-unit-" + unitNonce(), RunLabel: label, Image: unitPostgresImage,
		StartedUTC: time.Now().UTC().Format(time.RFC3339Nano),
	}
	writeIdentity := func() {
		outputs := os.Getenv("TEST_UNDECLARED_OUTPUTS_DIR")
		if !filepath.IsAbs(outputs) {
			return
		}
		data, err := json.MarshalIndent(identity, "", "  ")
		if err == nil {
			err = os.WriteFile(filepath.Join(outputs, "postgres-"+identity.Container+".json"), append(data, '\n'), 0o600)
		}
		if err != nil {
			t.Errorf("record the PostgreSQL fixture identity: %v", err)
		}
	}
	writeIdentity()
	name := identity.Container
	t.Cleanup(func() {
		_, removeErr := unitDocker("rm", "-f", "-v", name)
		_, inspectErr := unitDocker("container", "inspect", "--format", "{{.Name}}", name)
		identity.Removed, identity.AbsentAfterRemove = removeErr == nil, inspectErr != nil
		identity.RemovedUTC = time.Now().UTC().Format(time.RFC3339Nano)
		writeIdentity()
		if removeErr != nil || !identity.AbsentAfterRemove {
			t.Errorf("owned PostgreSQL %s was not removed cleanly: %v", name, removeErr)
		}
	})
	if out, err := unitDocker("run", "-d", "--rm", "--label", "plug.test.run="+label, "--name", name,
		"-e", "POSTGRES_HOST_AUTH_METHOD=trust", "-e", "POSTGRES_DB=plug_test", "-p", "127.0.0.1::5432", unitPostgresImage); err != nil {
		t.Fatalf("start the disposable PostgreSQL: %v %s", err, strings.TrimSpace(string(out)))
	}
	out, err := unitDocker("port", name, "5432/tcp")
	if err != nil {
		t.Fatal("resolve the disposable PostgreSQL port:", err)
	}
	address := strings.TrimSpace(strings.Split(string(out), "\n")[0])
	host, port, err := net.SplitHostPort(address)
	if err != nil || host != "127.0.0.1" || port == liveLedgerPort {
		t.Fatalf("the disposable PostgreSQL must bind a loopback port other than %s, got %q", liveLedgerPort, address)
	}
	identity.Address = address
	admin := "postgres://postgres@" + address + "/plug_test?sslmode=disable"
	db, err := sql.Open("pgx", admin)
	if err != nil {
		t.Fatal("open the PostgreSQL admin connection")
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	for db.PingContext(ctx) != nil {
		select {
		case <-ctx.Done():
			t.Fatal("the disposable PostgreSQL did not become ready")
		case <-time.After(100 * time.Millisecond):
		}
	}
	if err := db.QueryRowContext(ctx, "SELECT version()").Scan(&identity.Version); err != nil {
		t.Fatal("read the PostgreSQL version:", err)
	}
	writeIdentity()
	t.Logf("PostgreSQL fixture container=%s run_label=%s address=%s version=%q", name, label, address, identity.Version)
	return func(t *testing.T) driver.Store {
		t.Helper()
		database := "v1_adapt_unit_" + unitNonce()
		if _, err := db.ExecContext(context.Background(), `CREATE DATABASE "`+database+`"`); err != nil {
			t.Fatal("create an owned PostgreSQL database:", withoutDSN(err, admin))
		}
		dsn, err := url.Parse(admin)
		if err != nil {
			t.Fatal("parse the fixture address")
		}
		dsn.Path = "/" + database
		store, err := (postgres.Driver{}).Open(context.Background(), driver.Config{DSN: dsn.String()})
		if err != nil {
			t.Fatal("open a PostgreSQL store:", withoutDSN(err, dsn.String()))
		}
		t.Cleanup(func() { _ = store.Close() })
		return store
	}
}

// unitDocker runs one Docker CLI command against the fixed local daemon
// socket, dropping host, context and TLS overrides from the environment.
func unitDocker(args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "docker", append([]string{"--host=unix:///var/run/docker.sock"}, args...)...)
	for _, entry := range os.Environ() {
		key, _, _ := strings.Cut(entry, "=")
		switch key {
		case "DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_TLS", "DOCKER_TLS_VERIFY", "DOCKER_CERT_PATH":
		default:
			cmd.Env = append(cmd.Env, entry)
		}
	}
	return cmd.CombinedOutput()
}

// withoutDSN is an error's text with a DSN replaced, so no connection
// string reaches a log.
func withoutDSN(err error, dsn string) string {
	return strings.ReplaceAll(err.Error(), dsn, "<dsn>")
}

func unitNonce() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b[:])
}

// unitLease takes the store's lease and renews it in the background until
// cleanup, so a slow shared host cannot expire it mid-test. Renewal stops
// quietly once the lease is lost or released.
func unitLease(t *testing.T, store driver.Store) driver.ActiveLease {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	lease, err := store.Lease(ctx, "v1attestcompose-unit", driver.LeaseTTL)
	if err != nil {
		t.Fatal("acquire the store lease:", err)
	}
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(driver.LeaseRenewEvery)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-lease.Lost():
				return
			case <-ticker.C:
				renew, cancel := context.WithTimeout(context.Background(), driver.LeaseRenewEvery)
				err := lease.Renew(renew)
				cancel()
				if err != nil {
					return
				}
			}
		}
	}()
	t.Cleanup(func() {
		close(stop)
		<-done
		_ = lease.Release(context.Background())
	})
	return lease
}
