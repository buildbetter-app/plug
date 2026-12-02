package v1vertical_test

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

// postgresImage is the digest-pinned fixture image shared with the other
// integration packages. Containers are identified positively by this run's
// label and owned name; nothing here selects containers by image or filter.
const postgresImage = "postgres@sha256:2d2b8998d31037bf721cfdf764d76ba74171b4fab3431b7f72c27c56ddbdf9e3"

var postgresDSN string

// postgresIdentity is the non-secret fixture identity recorded in evidence.
var postgresIdentity struct {
	Container, Address, Version, RunLabel string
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

// Both engines are mandatory. A missing PostgreSQL engine fails the package;
// no skip, substitute or external database turns it into a pass.
func TestMain(m *testing.M) { os.Exit(runWithPostgres(m)) }

func runWithPostgres(m *testing.M) (code int) {
	label := os.Getenv("PLUG_TEST_CONTAINER_LABEL")
	if label == "" {
		fmt.Fprintln(os.Stderr, "disposable PostgreSQL requires the wrapper run label PLUG_TEST_CONTAINER_LABEL")
		return 1
	}
	name := "plug-swarm-v1-vertical-" + nonce()
	out, err := docker("run", "-d", "--rm", "--label", "plug.test.run="+label, "--name", name,
		"-e", "POSTGRES_HOST_AUTH_METHOD=trust", "-e", "POSTGRES_DB=plug_test",
		"-p", "127.0.0.1::5432", postgresImage)
	if err != nil {
		fmt.Fprintf(os.Stderr, "start disposable PostgreSQL: %v\n", err)
		return 1
	}
	defer func() {
		if _, err := docker("rm", "-f", "-v", name); err != nil {
			fmt.Fprintf(os.Stderr, "remove owned PostgreSQL %s: %v\n", name, err)
			code = 1
		}
	}()
	out, err = docker("port", name, "5432/tcp")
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
	postgresDSN = "postgres://postgres@" + address + "/plug_test?sslmode=disable"
	db, err := sql.Open("pgx", postgresDSN)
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
	var version string
	if err := db.QueryRowContext(ctx, "SELECT version()").Scan(&version); err != nil {
		fmt.Fprintln(os.Stderr, "read disposable PostgreSQL version:", err)
		return 1
	}
	postgresIdentity.Container, postgresIdentity.Address, postgresIdentity.Version, postgresIdentity.RunLabel = name, address, version, label
	fmt.Printf("Real engine: %s\nImage: %s\n", version, postgresImage)
	return m.Run()
}

// engine is one disposable store location. The PostgreSQL arm receives a
// fresh database per test so engines never share state between cells.
type engine struct {
	name, sqlDriver, dsn string
	driver               driver.Driver
}

func engines(t *testing.T, run func(*testing.T, engine)) {
	t.Helper()
	for _, name := range []string{"sqlite", "postgres"} {
		t.Run(name, func(t *testing.T) {
			e := engine{name: name, sqlDriver: "sqlite", dsn: filepath.Join(t.TempDir(), "v1-vertical.db"), driver: sqlite.Driver{}}
			if name == "postgres" {
				admin, err := sql.Open("pgx", postgresDSN)
				if err != nil {
					t.Fatal(err)
				}
				database := "v1_vertical_" + nonce()
				if _, err := admin.Exec(`CREATE DATABASE "` + database + `"`); err != nil {
					_ = admin.Close()
					t.Fatal(err)
				}
				t.Cleanup(func() {
					ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
					defer cancel()
					if _, err := admin.ExecContext(ctx, `DROP DATABASE "`+database+`" WITH (FORCE)`); err != nil {
						t.Error("drop owned database:", err)
					}
					_ = admin.Close()
				})
				dsn, err := url.Parse(postgresDSN)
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
