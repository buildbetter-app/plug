package v1ordinary_test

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

	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/buildbetter-app/plugs/internal/storage/postgres"
	"github.com/buildbetter-app/plugs/internal/storage/sqlite"
)

// postgresImage pins the disposable PostgreSQL image used by the V0 g1/b14
// fixtures.
const postgresImage = "postgres@sha256:2d2b8998d31037bf721cfdf764d76ba74171b4fab3431b7f72c27c56ddbdf9e3"

// liveLedgerPort is the loopback port of the live ledger PostgreSQL. It uses
// the same image, so a fixture that maps to it is refused outright.
const liveLedgerPort = "55433"

// containerPrefix names this package's disposable PostgreSQL. TestMain adds a
// random suffix and removes exactly that name on exit.
const containerPrefix = "plug-v1-ordinary-cells-"

// pgIdentity identifies the disposable PostgreSQL fixture positively. It
// never carries a DSN or credential.
type pgIdentity struct {
	Image            string `json:"image"`
	ContainerName    string `json:"container_name"`
	ContainerID      string `json:"container_id"`
	Address          string `json:"mapped_address"`
	RunLabel         string `json:"run_label"`
	Version          string `json:"version,omitempty"`
	SystemIdentifier string `json:"system_identifier,omitempty"`
	Database         string `json:"current_database,omitempty"`
}

// Process-wide fixture facts, written once by TestMain before any test runs.
var (
	postgresDSN  string
	postgresHost pgIdentity
	evidenceRoot string
)

// engineNames is the mandatory two-engine matrix. No skip or substitute store
// can turn a missing engine into a pass.
var engineNames = []string{"sqlite", "postgres"}

func nonce() string {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b[:])
}

// docker runs the local Docker CLI against the local socket only. The
// environment drops every remote-daemon selector.
func docker(args ...string) ([]byte, error) {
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

// TestMain owns one labelled disposable PostgreSQL container for the whole
// test binary and aggregates the per-engine cells files after the run.
func TestMain(m *testing.M) { os.Exit(runMain(m)) }

func runMain(m *testing.M) int {
	// Keep the process away from any operator ledger configuration.
	for _, name := range []string{"PLUG_SERVER", "PLUG_TOKEN", "PLUG_LEDGER_SCOPE"} {
		_ = os.Unsetenv(name)
	}
	root, cleanup, err := openEvidenceRoot()
	if err != nil {
		fmt.Fprintln(os.Stderr, "v1ordinary evidence:", err)
		return 1
	}
	defer cleanup()
	evidenceRoot = root
	code, startErr := runWithPostgres(m)
	if startErr != nil {
		fmt.Fprintln(os.Stderr, "v1ordinary:", startErr)
		if err := writeNotRunCells(root, "disposable PostgreSQL fixture unavailable: "+startErr.Error()); err != nil {
			fmt.Fprintln(os.Stderr, "v1ordinary cells:", err)
		}
		return 1
	}
	if err := aggregateCells(root); err != nil {
		fmt.Fprintln(os.Stderr, "v1ordinary cells:", err)
		return 1
	}
	return code
}

// openEvidenceRoot returns TEST_UNDECLARED_OUTPUTS_DIR/v1-ordinary. A plain
// `go test` without the variable writes to a private temporary directory that
// is removed on exit; a relative value is refused.
func openEvidenceRoot() (string, func(), error) {
	base := os.Getenv("TEST_UNDECLARED_OUTPUTS_DIR")
	cleanup := func() {}
	if base == "" {
		dir, err := os.MkdirTemp("", "v1ordinary-evidence-")
		if err != nil {
			return "", nil, err
		}
		base, cleanup = dir, func() { _ = os.RemoveAll(dir) }
		fmt.Fprintln(os.Stderr, "v1ordinary: TEST_UNDECLARED_OUTPUTS_DIR is unset; evidence is temporary")
	} else if !filepath.IsAbs(base) {
		return "", nil, fmt.Errorf("TEST_UNDECLARED_OUTPUTS_DIR must be absolute")
	}
	root := filepath.Join(base, "v1-ordinary")
	if err := os.MkdirAll(root, 0o700); err != nil {
		cleanup()
		return "", nil, err
	}
	return root, cleanup, nil
}

func runWithPostgres(m *testing.M) (code int, startErr error) {
	label := os.Getenv("PLUG_TEST_CONTAINER_LABEL")
	if label == "" {
		return 1, fmt.Errorf("disposable PostgreSQL requires PLUG_TEST_CONTAINER_LABEL")
	}
	name := containerPrefix + nonce()
	out, err := docker("run", "-d", "--rm", "--label", "plug.test.run="+label, "--name", name,
		"-e", "POSTGRES_HOST_AUTH_METHOD=trust", "-e", "POSTGRES_DB=plug_test",
		"-p", "127.0.0.1::5432", postgresImage)
	// Remove exactly the owned name, also when the start itself failed after
	// creating the container.
	defer func() {
		if out, err := docker("rm", "-f", "-v", name); err != nil && !strings.Contains(string(out), "No such container") {
			fmt.Fprintf(os.Stderr, "remove owned PostgreSQL %s: %v\n", name, err)
			code = 1
		}
	}()
	if err != nil {
		return 1, fmt.Errorf("start disposable PostgreSQL: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	id := strings.TrimSpace(lines[len(lines)-1])
	if decoded, err := hex.DecodeString(id); err != nil || len(decoded) != 32 {
		return 1, fmt.Errorf("missing disposable PostgreSQL container ID")
	}
	out, err = docker("port", name, "5432/tcp")
	if err != nil {
		return 1, fmt.Errorf("resolve disposable PostgreSQL port: %v", err)
	}
	address := strings.TrimSpace(strings.Split(strings.TrimSpace(string(out)), "\n")[0])
	host, port, err := net.SplitHostPort(address)
	if err != nil || host != "127.0.0.1" || port == "" || port == liveLedgerPort {
		return 1, fmt.Errorf("disposable PostgreSQL must use an allocated loopback port other than the live ledger port")
	}
	postgresHost = pgIdentity{Image: postgresImage, ContainerName: name, ContainerID: id, Address: address, RunLabel: label}
	postgresDSN = "postgres://postgres@" + address + "/plug_test?sslmode=disable"
	db, err := sql.Open("pgx", postgresDSN)
	if err != nil {
		return 1, fmt.Errorf("open disposable PostgreSQL: %v", err)
	}
	defer db.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	for db.PingContext(ctx) != nil {
		select {
		case <-ctx.Done():
			return 1, fmt.Errorf("disposable PostgreSQL did not become ready")
		case <-time.After(50 * time.Millisecond):
		}
	}
	var version string
	if err := db.QueryRowContext(ctx, "SELECT version()").Scan(&version); err != nil {
		return 1, fmt.Errorf("read disposable PostgreSQL version: %v", err)
	}
	postgresHost.Version = version
	fmt.Printf("Real engine: %s\nImage: %s\nContainer: %s\n", version, postgresImage, name)
	// Tests run with a private HOME; the container cleanup above keeps the
	// caller's environment.
	home := os.Getenv("HOME")
	private, err := os.MkdirTemp("", "v1ordinary-home-")
	if err != nil {
		return 1, err
	}
	defer os.RemoveAll(private)
	_ = os.Setenv("HOME", private)
	defer os.Setenv("HOME", home)
	return m.Run(), nil
}

// engine is one disposable store location. The DSN is never logged or
// recorded.
type engine struct {
	name      string
	driver    driver.Driver
	dsn       string
	sqlDriver string
	path      string
	database  string
}

// openEngine creates a fresh store location for one subtest: a SQLite file in
// t.TempDir(), or a new PostgreSQL database created over the admin
// connection. The database is dropped after the fixture closes its store
// (cleanups run last-in first-out).
func openEngine(t *testing.T, name string) engine {
	t.Helper()
	switch name {
	case "sqlite":
		path := filepath.Join(t.TempDir(), "v1-ordinary.db")
		return engine{name: name, driver: sqlite.Driver{}, dsn: path, sqlDriver: "sqlite", path: path}
	case "postgres":
		admin, err := sql.Open("pgx", postgresDSN)
		if err != nil {
			t.Fatal(err)
		}
		database := "v1_ordinary_" + nonce()
		if _, err := admin.Exec(`CREATE DATABASE "` + database + `"`); err != nil {
			_ = admin.Close()
			t.Fatal("create owned database:", err)
		}
		t.Cleanup(func() {
			defer admin.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			if _, err := admin.ExecContext(ctx, `DROP DATABASE "`+database+`" WITH (FORCE)`); err != nil {
				t.Error("drop owned database:", err)
			}
		})
		dsn, err := url.Parse(postgresDSN)
		if err != nil {
			t.Fatal(err)
		}
		dsn.Path = "/" + database
		return engine{name: name, driver: postgres.Driver{}, dsn: dsn.String(), sqlDriver: "pgx", database: database}
	default:
		t.Fatalf("unknown engine %q", name)
		return engine{}
	}
}

// attestPostgres reads the fixture identity of one owned database.
func attestPostgres(t *testing.T, e engine) pgIdentity {
	t.Helper()
	conn, err := sql.Open("pgx", e.dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	identity := postgresHost
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := conn.QueryRowContext(ctx, "SELECT version(), system_identifier::text, current_database() FROM pg_control_system()").
		Scan(&identity.Version, &identity.SystemIdentifier, &identity.Database); err != nil {
		t.Fatal("read PostgreSQL fixture identity:", err)
	}
	if identity.Version == "" || identity.SystemIdentifier == "" || identity.Database != e.database {
		t.Fatalf("unexpected PostgreSQL fixture identity for %s", e.database)
	}
	return identity
}
