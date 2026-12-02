package v1presence_test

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

const postgresImage = "postgres@sha256:2d2b8998d31037bf721cfdf764d76ba74171b4fab3431b7f72c27c56ddbdf9e3"

// fixture records the disposable PostgreSQL container this test binary owns.
var fixture struct {
	dsn       string
	container string
	address   string
	runLabel  string
	version   string
}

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
func TestMain(m *testing.M) { os.Exit(runWithPostgres(m)) }

func runWithPostgres(m *testing.M) (code int) {
	label := os.Getenv("PLUG_TEST_CONTAINER_LABEL")
	if label == "" || strings.ContainsAny(label, " \t\r\n") {
		fmt.Fprintln(os.Stderr, "PLUG_TEST_CONTAINER_LABEL is required to own a labelled disposable PostgreSQL fixture")
		return 1
	}
	name := "plug-swarm-v1-presence-" + nonce()
	out, err := docker("run", "-d", "--rm", "--label", "plug.test.run="+label, "--name", name,
		"-e", "POSTGRES_HOST_AUTH_METHOD=trust", "-e", "POSTGRES_DB=plug_test",
		"-p", "127.0.0.1::5432", postgresImage)
	if err != nil {
		fmt.Fprintf(os.Stderr, "start disposable PostgreSQL: %v %s\n", err, out)
		return 1
	}
	fmt.Printf("Owned PostgreSQL fixture container: %s (label plug.test.run=%s)\n", name, label)
	defer func() {
		if out, err := docker("rm", "-f", "-v", name); err != nil {
			fmt.Fprintf(os.Stderr, "remove owned PostgreSQL %s: %v %s\n", name, err, out)
			code = 1
		} else {
			fmt.Printf("Removed owned PostgreSQL fixture container: %s\n", name)
		}
	}()
	out, err = docker("port", name, "5432/tcp")
	if err != nil {
		fmt.Fprintln(os.Stderr, "resolve disposable PostgreSQL port:", err)
		return 1
	}
	address := strings.TrimSpace(strings.Split(string(out), "\n")[0])
	host, port, err := net.SplitHostPort(address)
	if err != nil || host != "127.0.0.1" || port == "" || port == "55433" {
		fmt.Fprintln(os.Stderr, "disposable PostgreSQL must bind an ephemeral loopback port")
		return 1
	}
	fixture.dsn = "postgres://postgres@" + address + "/plug_test?sslmode=disable"
	fixture.container, fixture.address, fixture.runLabel = name, address, label
	db, err := sql.Open("pgx", fixture.dsn)
	if err != nil {
		fmt.Fprintln(os.Stderr, "open disposable PostgreSQL:", err)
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
	if err := db.QueryRowContext(ctx, "SELECT version()").Scan(&fixture.version); err != nil {
		fmt.Fprintln(os.Stderr, "read disposable PostgreSQL version:", err)
		return 1
	}
	fmt.Printf("Real engine: %s\nImage: %s\n", fixture.version, postgresImage)
	return m.Run()
}

type engine struct {
	name, sqlDriver, dsn string
	driver               driver.Driver
	// path is the SQLite database file; empty for PostgreSQL.
	path string
}

// engines runs one cell body on a disposable file SQLite store and on a
// fresh database in the owned disposable PostgreSQL container.
func engines(t *testing.T, run func(*testing.T, engine)) {
	t.Helper()
	for _, name := range []string{"sqlite", "postgres"} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "v1presence.db")
			e := engine{name: name, sqlDriver: "sqlite", dsn: path, driver: sqlite.Driver{}, path: path}
			if name == "postgres" {
				admin, err := sql.Open("pgx", fixture.dsn)
				if err != nil {
					t.Fatal(err)
				}
				database := "v1_presence_" + nonce()
				if _, err := admin.Exec(`CREATE DATABASE "` + database + `"`); err != nil {
					_ = admin.Close()
					t.Fatal(err)
				}
				t.Cleanup(func() {
					ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
					defer cancel()
					if _, err := admin.ExecContext(ctx, `DROP DATABASE "`+database+`" WITH (FORCE)`); err != nil {
						t.Error("drop owned database:", err)
					}
					_ = admin.Close()
				})
				dsn, err := url.Parse(fixture.dsn)
				if err != nil {
					t.Fatal(err)
				}
				dsn.Path = "/" + database
				e = engine{name: name, sqlDriver: "pgx", dsn: dsn.String(), driver: postgres.Driver{}}
			}
			run(t, e)
		})
	}
}
