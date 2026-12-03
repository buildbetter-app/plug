package v1attest_test

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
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

// postgresImage is the digest-pinned fixture image shared with the other
// integration packages. The live ledger runs the same image, so nothing here
// ever selects a container by image or by filter: the fixture is identified
// positively by this run's label, its exact owned name and its mapped
// loopback port, and it is removed by that exact name.
const postgresImage = "postgres@sha256:2d2b8998d31037bf721cfdf764d76ba74171b4fab3431b7f72c27c56ddbdf9e3"

// containerPrefix is the package-specific prefix of the owned fixture name.
const containerPrefix = "plug-swarm-v1-attest-"

// postgresDSN is the admin DSN of the disposable fixture. It is never logged
// or written to evidence; postgres-fixture.json records its SHA-256 only.
var postgresDSN string

// fixtureIdentity is the non-secret identity of the disposable PostgreSQL
// fixture, written to <outputs>/v1-attest/postgres-fixture.json and stdout.
type fixtureIdentity struct {
	Container         string `json:"container"`
	Address           string `json:"address,omitempty"`
	Version           string `json:"version,omitempty"`
	RunLabel          string `json:"run_label"`
	Image             string `json:"image"`
	DSNSHA256         string `json:"dsn_sha256,omitempty"`
	StartedUTC        string `json:"started_utc"`
	RemovedUTC        string `json:"removed_utc,omitempty"`
	Removed           bool   `json:"removed"`
	AbsentAfterRemove bool   `json:"absent_after_remove"`
	Note              string `json:"note"`
}

func nonce() string {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b[:])
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// docker runs one Docker CLI command against the local daemon socket. Host,
// context and TLS overrides from the environment are dropped so the command
// cannot be pointed at another daemon.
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

// Both engines are mandatory. A missing PostgreSQL engine fails the package;
// no skip, substitute or external database turns it into a pass.
func TestMain(m *testing.M) { os.Exit(runWithPostgres(m)) }

func runWithPostgres(m *testing.M) (code int) {
	// No test in this package may reach a live ledger through a client
	// environment, even by accident.
	for _, name := range []string{"PLUG_SERVER", "PLUG_TOKEN", "PLUG_LEDGER_SCOPE"} {
		_ = os.Unsetenv(name)
	}
	label := os.Getenv("PLUG_TEST_CONTAINER_LABEL")
	if label == "" {
		fmt.Fprintln(os.Stderr, "disposable PostgreSQL requires the run label PLUG_TEST_CONTAINER_LABEL")
		return 1
	}
	outputs := os.Getenv("TEST_UNDECLARED_OUTPUTS_DIR")
	if !filepath.IsAbs(outputs) {
		fmt.Fprintln(os.Stderr, "TEST_UNDECLARED_OUTPUTS_DIR must name an absolute evidence directory")
		return 1
	}
	evidence := filepath.Join(outputs, "v1-attest")
	if err := os.MkdirAll(evidence, 0o700); err != nil {
		fmt.Fprintln(os.Stderr, "create evidence directory:", err)
		return 1
	}
	name := containerPrefix + nonce()
	identity := fixtureIdentity{
		Container: name, RunLabel: label, Image: postgresImage,
		StartedUTC: time.Now().UTC().Format(time.RFC3339Nano),
		Note:       "non-secret fixture identity; the DSN is recorded only as its SHA-256",
	}
	writeIdentity := func() error {
		data, err := json.MarshalIndent(identity, "", "  ")
		if err == nil {
			err = os.WriteFile(filepath.Join(evidence, "postgres-fixture.json"), append(data, '\n'), 0o600)
		}
		return err
	}
	// Record the owned name before the container exists, so a killed run
	// still leaves the exact name to remove.
	if err := writeIdentity(); err != nil {
		fmt.Fprintln(os.Stderr, "write postgres-fixture.json:", err)
		return 1
	}
	fmt.Printf("v1-attest PostgreSQL fixture container=%s run_label=%s image=%s\n", name, label, postgresImage)
	defer func() {
		// Remove only the owned container, by its exact name, then confirm
		// that exact name no longer resolves.
		_, removeErr := docker("rm", "-f", "-v", name)
		identity.Removed = removeErr == nil
		_, inspectErr := docker("container", "inspect", "--format", "{{.Name}}", name)
		identity.AbsentAfterRemove = inspectErr != nil
		identity.RemovedUTC = time.Now().UTC().Format(time.RFC3339Nano)
		if err := writeIdentity(); err != nil {
			fmt.Fprintln(os.Stderr, "write postgres-fixture.json:", err)
			code = 1
		}
		fmt.Printf("v1-attest PostgreSQL fixture container=%s removed=%t absent_after_remove=%t\n", name, identity.Removed, identity.AbsentAfterRemove)
		if removeErr != nil || !identity.AbsentAfterRemove {
			fmt.Fprintf(os.Stderr, "owned PostgreSQL %s was not removed cleanly: %v\n", name, removeErr)
			code = 1
		}
	}()
	if out, err := docker("run", "-d", "--rm", "--label", "plug.test.run="+label, "--name", name,
		"-e", "POSTGRES_HOST_AUTH_METHOD=trust", "-e", "POSTGRES_DB=plug_test",
		"-p", "127.0.0.1::5432", postgresImage); err != nil {
		fmt.Fprintf(os.Stderr, "start disposable PostgreSQL: %v %s\n", err, strings.TrimSpace(string(out)))
		return 1
	}
	out, err := docker("port", name, "5432/tcp")
	if err != nil {
		fmt.Fprintln(os.Stderr, "resolve disposable PostgreSQL port:", err)
		return 1
	}
	address := strings.TrimSpace(strings.Split(string(out), "\n")[0])
	host, _, err := net.SplitHostPort(address)
	if err != nil || host != "127.0.0.1" {
		fmt.Fprintln(os.Stderr, "disposable PostgreSQL must bind loopback")
		return 1
	}
	identity.Address = address
	postgresDSN = "postgres://postgres@" + address + "/plug_test?sslmode=disable"
	identity.DSNSHA256 = sha256Hex([]byte(postgresDSN))
	db, err := sql.Open("pgx", postgresDSN)
	if err != nil {
		fmt.Fprintln(os.Stderr, "open disposable PostgreSQL:", err)
		return 1
	}
	defer db.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	for db.PingContext(ctx) != nil {
		select {
		case <-ctx.Done():
			fmt.Fprintln(os.Stderr, "disposable PostgreSQL did not become ready")
			return 1
		case <-time.After(100 * time.Millisecond):
		}
	}
	var version string
	if err := db.QueryRowContext(ctx, "SELECT version()").Scan(&version); err != nil {
		fmt.Fprintln(os.Stderr, "read disposable PostgreSQL version:", err)
		return 1
	}
	identity.Version = version
	if err := writeIdentity(); err != nil {
		fmt.Fprintln(os.Stderr, "write postgres-fixture.json:", err)
		return 1
	}
	fmt.Printf("Real engine: %s\nv1-attest PostgreSQL fixture address=%s dsn_sha256=%s\n", version, address, identity.DSNSHA256)
	return m.Run()
}

// engine is one disposable store location. SQLite gets a fresh file per test;
// PostgreSQL gets a fresh owned database per test, dropped on cleanup.
type engine struct {
	name      string // "sqlite" or "postgres"
	sqlDriver string // database/sql driver for the labelled read-only readback
	dsn       string // store DSN; never logged or written to evidence
	path      string // SQLite database file (sqlite only)
	database  string // owned PostgreSQL database (postgres only)
	driver    driver.Driver
}

// engines runs one test body on both mandatory engines, in order.
func engines(t *testing.T, run func(*testing.T, engine)) {
	t.Helper()
	for _, name := range []string{"sqlite", "postgres"} {
		t.Run(name, func(t *testing.T) {
			if name == "sqlite" {
				path := filepath.Join(t.TempDir(), "v1-attest.db")
				run(t, engine{name: name, sqlDriver: "sqlite", dsn: path, path: path, driver: sqlite.Driver{}})
				return
			}
			if postgresDSN == "" {
				t.Fatal("disposable PostgreSQL is mandatory and was not started")
			}
			admin, err := sql.Open("pgx", postgresDSN)
			if err != nil {
				t.Fatal("open PostgreSQL admin connection:", redactText(err.Error()))
			}
			database := "v1_attest_" + nonce()
			if _, err := admin.Exec(`CREATE DATABASE "` + database + `"`); err != nil {
				_ = admin.Close()
				t.Fatal("create owned database:", redactText(err.Error()))
			}
			t.Cleanup(func() {
				ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
				defer cancel()
				if _, err := admin.ExecContext(ctx, `DROP DATABASE "`+database+`" WITH (FORCE)`); err != nil {
					t.Error("drop owned database:", redactText(err.Error()))
				}
				_ = admin.Close()
			})
			dsn, err := url.Parse(postgresDSN)
			if err != nil {
				t.Fatal("parse fixture DSN")
			}
			dsn.Path = "/" + database
			run(t, engine{name: name, sqlDriver: "pgx", dsn: dsn.String(), database: database, driver: postgres.Driver{}})
		})
	}
}
