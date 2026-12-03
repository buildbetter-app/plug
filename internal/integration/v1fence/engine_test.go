package v1fence_test

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/authorityfloor"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/buildbetter-app/plugs/internal/storage/postgres"
	"github.com/buildbetter-app/plugs/internal/storage/sqlite"
)

const postgresImage = "postgres@sha256:2d2b8998d31037bf721cfdf764d76ba74171b4fab3431b7f72c27c56ddbdf9e3"

// registryProcessEnv switches a re-executed test binary into the external
// registry process (its own OS process and SQLite file).
const registryProcessEnv = "PLUG_V1FENCE_REGISTRY_PROCESS"

var (
	postgresDSN       string
	postgresContainer string
)

func nonce() string {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b[:])
}

func docker(args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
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

// Both engines are mandatory. No external database, skip or substitute store
// can turn a missing PostgreSQL engine into an acceptance pass.
func TestMain(m *testing.M) {
	if os.Getenv(registryProcessEnv) == "1" {
		exitWithParent()
		os.Exit(authorityfloor.Main(os.Args[1:], os.Getenv))
	}
	if os.Getenv(reaperEnv) == "1" {
		os.Exit(runReaper())
	}
	os.Exit(runWithPostgres(m))
}

func runWithPostgres(m *testing.M) (code int) {
	label := os.Getenv("PLUG_TEST_CONTAINER_LABEL")
	if label == "" {
		fmt.Fprintln(os.Stderr, "PLUG_TEST_CONTAINER_LABEL is required so the disposable PostgreSQL container is attributable")
		return 1
	}
	name := containerPrefix + nonce()
	// Autovacuum is off so no background worker assigns transaction IDs: the
	// TEST-ONLY exact transaction-ID boundary (engineProbe.xidMark) must see
	// only the transactions the tests themselves start.
	out, err := docker("run", "-d", "--rm", "--label", "plug.test.run="+label, "--name", name,
		"-e", "POSTGRES_HOST_AUTH_METHOD=trust", "-e", "POSTGRES_DB=plug_test",
		"-p", "127.0.0.1::5432", postgresImage, "-c", "autovacuum=off")
	if err != nil {
		fmt.Fprintf(os.Stderr, "start disposable PostgreSQL: %v %s\n", err, out)
		return 1
	}
	postgresContainer = name
	fmt.Printf("Disposable PostgreSQL container: %s (label plug.test.run=%s)\n", name, label)
	// The reaper removes the container if this process ends without running
	// the deferred removal below (for example a go test timeout panic).
	stopReaper, reaperErr := startReaper(name, label)
	defer func() {
		if out, err := docker("rm", "-f", "-v", name); err != nil {
			fmt.Fprintf(os.Stderr, "remove owned PostgreSQL %s: %v %s\n", name, err, out)
			code = 1
		} else {
			fmt.Printf("Removed disposable PostgreSQL container: %s\n", name)
		}
		if stopReaper != nil {
			stopReaper()
		}
	}()
	if reaperErr != nil {
		fmt.Fprintf(os.Stderr, "start the container reaper: %v\n", reaperErr)
		return 1
	}
	out, err = docker("port", name, "5432/tcp")
	if err != nil {
		fmt.Fprintf(os.Stderr, "inspect disposable PostgreSQL port: %v %s\n", err, out)
		return 1
	}
	address := strings.TrimSpace(strings.SplitN(string(out), "\n", 2)[0])
	host, port, err := net.SplitHostPort(address)
	if err != nil || host != "127.0.0.1" {
		fmt.Fprintf(os.Stderr, "disposable PostgreSQL must bind loopback, got %q\n", address)
		return 1
	}
	if port == "55433" {
		fmt.Fprintln(os.Stderr, "disposable PostgreSQL received the live ledger port; refusing")
		return 1
	}
	postgresDSN = "postgres://postgres@" + address + "/plug_test?sslmode=disable&connect_timeout=2"
	db, err := sql.Open("pgx", postgresDSN)
	if err != nil {
		fmt.Fprintf(os.Stderr, "open disposable PostgreSQL: %v\n", err)
		return 1
	}
	defer db.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	for db.PingContext(ctx) != nil {
		select {
		case <-ctx.Done():
			fmt.Fprintln(os.Stderr, "disposable PostgreSQL did not become ready")
			return 1
		case <-time.After(50 * time.Millisecond):
		}
	}
	var version, database string
	if err := db.QueryRowContext(ctx, "SELECT version(), current_database()").Scan(&version, &database); err != nil || database != "plug_test" {
		fmt.Fprintf(os.Stderr, "identify disposable PostgreSQL: %v %q\n", err, database)
		return 1
	}
	var autovacuum string
	if err := db.QueryRowContext(ctx, "SHOW autovacuum").Scan(&autovacuum); err != nil || autovacuum != "off" {
		fmt.Fprintf(os.Stderr, "disposable PostgreSQL must run with autovacuum off: %v %q\n", err, autovacuum)
		return 1
	}
	fmt.Printf("Real engine: %s\nImage: %s\nAutovacuum: %s\n", version, postgresImage, autovacuum)
	return m.Run()
}

// engine is one disposable store target.
type engine struct {
	name      string
	sqlDriver string
	dsn       string
	open      func(context.Context) (driver.Store, error)
}

// storeDir is the directory holding the SQLite store files; empty for
// PostgreSQL. The registry file must stay outside it.
func (e engine) storeDir() string {
	if e.name != "sqlite" {
		return ""
	}
	return filepath.Dir(e.dsn)
}

// engines returns fresh disposable SQLite and PostgreSQL targets for one
// test. The PostgreSQL database is dropped at cleanup after the store closes.
func engines(t *testing.T) []engine {
	t.Helper()
	path := filepath.Join(t.TempDir(), "store", "v1fence.db")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	admin, err := sql.Open("pgx", postgresDSN)
	if err != nil {
		t.Fatal(err)
	}
	database := "v1fence_" + nonce()
	if _, err := admin.Exec(`CREATE DATABASE "` + database + `"`); err != nil {
		_ = admin.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_, _ = admin.ExecContext(ctx, `DROP DATABASE "`+database+`" WITH (FORCE)`)
		_ = admin.Close()
	})
	dsn, err := url.Parse(postgresDSN)
	if err != nil {
		t.Fatal(err)
	}
	dsn.Path = "/" + database
	pgDSN := dsn.String()
	return []engine{
		{name: "sqlite", sqlDriver: "sqlite", dsn: path, open: func(ctx context.Context) (driver.Store, error) {
			return (sqlite.Driver{}).Open(ctx, driver.Config{DSN: path})
		}},
		{name: "postgres", sqlDriver: "pgx", dsn: pgDSN, open: func(ctx context.Context) (driver.Store, error) {
			return (postgres.Driver{}).Open(ctx, driver.Config{DSN: pgDSN})
		}},
	}
}

// forEachEngine runs fn as one subtest per engine.
func forEachEngine(t *testing.T, fn func(*testing.T, engine)) {
	t.Helper()
	for _, e := range engines(t) {
		e := e
		t.Run(e.name, func(t *testing.T) { fn(t, e) })
	}
}
