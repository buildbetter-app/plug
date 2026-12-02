package b14pg_test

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
	"strings"
	"testing"
	"time"
)

const postgresImage = "postgres@sha256:2d2b8998d31037bf721cfdf764d76ba74171b4fab3431b7f72c27c56ddbdf9e3"

type fixtureIdentity struct {
	Image            string `json:"image"`
	ContainerName    string `json:"container_name"`
	ContainerID      string `json:"container_id"`
	Version          string `json:"version"`
	SystemIdentifier string `json:"system_identifier"`
	Database         string `json:"current_database"`
	Address          string `json:"mapped_address"`
	RunLabel         string `json:"run_label"`
}

var postgresDSN string
var postgresHost fixtureIdentity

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

func TestMain(m *testing.M) { os.Exit(runWithPostgres(m)) }

func runWithPostgres(m *testing.M) (code int) {
	label := os.Getenv("PLUG_TEST_CONTAINER_LABEL")
	if label == "" {
		fmt.Fprintln(os.Stderr, "disposable PostgreSQL requires a wrapper run label")
		return 1
	}
	name := "plug-swarm-b14-fixed-policy-" + nonce()
	out, err := docker("run", "-d", "--rm", "--label", "plug.test.run="+label, "--name", name,
		"-e", "POSTGRES_HOST_AUTH_METHOD=trust", "-e", "POSTGRES_DB=plug_test",
		"-p", "127.0.0.1::5432", postgresImage)
	if err != nil {
		fmt.Fprintf(os.Stderr, "start disposable PostgreSQL: %v %s\n", err, out)
		return 1
	}
	defer func() {
		if out, err := docker("rm", "-f", "-v", name); err != nil {
			fmt.Fprintf(os.Stderr, "remove owned PostgreSQL: %v %s\n", err, out)
			code = 1
		}
	}()
	id := strings.TrimSpace(string(out))
	if decoded, err := hex.DecodeString(id); err != nil || len(decoded) != 32 {
		fmt.Fprintln(os.Stderr, "missing disposable PostgreSQL container ID")
		return 1
	}
	out, err = docker("port", name, "5432/tcp")
	if err != nil {
		fmt.Fprintln(os.Stderr, "resolve disposable PostgreSQL port:", err)
		return 1
	}
	address := strings.TrimSpace(string(out))
	host, port, err := net.SplitHostPort(address)
	if err != nil || host != "127.0.0.1" || port == "" || port == "55433" {
		fmt.Fprintln(os.Stderr, "disposable PostgreSQL must use an allocated loopback port")
		return 1
	}
	postgresHost = fixtureIdentity{Image: postgresImage, ContainerName: name, ContainerID: id, Address: address, RunLabel: label}
	postgresDSN = "postgres://postgres@" + address + "/plug_test?sslmode=disable"
	db, err := sql.Open("pgx", postgresDSN)
	if err != nil {
		fmt.Fprintln(os.Stderr, "open disposable PostgreSQL:", err)
		return 1
	}
	defer db.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	for db.PingContext(ctx) != nil {
		select {
		case <-ctx.Done():
			fmt.Fprintln(os.Stderr, "disposable PostgreSQL did not become ready")
			return 1
		case <-time.After(30 * time.Millisecond):
		}
	}
	var version string
	if err := db.QueryRowContext(ctx, "SELECT version()").Scan(&version); err != nil {
		fmt.Fprintln(os.Stderr, "read disposable PostgreSQL version:", err)
		return 1
	}
	fmt.Printf("Real engine: %s\nImage: %s\n", version, postgresImage)
	return m.Run()
}

func fixtureDSN(t *testing.T) (dsn string, database string) {
	t.Helper()
	admin, err := sql.Open("pgx", postgresDSN)
	if err != nil {
		t.Fatal(err)
	}
	database = "b14_fixed_policy_" + nonce()
	if _, err := admin.Exec(`CREATE DATABASE "` + database + `"`); err != nil {
		_ = admin.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		defer admin.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if _, err := admin.ExecContext(ctx, `DROP DATABASE "`+database+`" WITH (FORCE)`); err != nil {
			t.Error("drop owned database:", err)
		}
	})
	parsed, err := url.Parse(postgresDSN)
	if err != nil {
		t.Fatal(err)
	}
	parsed.Path = "/" + database
	return parsed.String(), database
}

func attestFixture(t *testing.T, dsn, database string) fixtureIdentity {
	t.Helper()
	conn, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	identity := postgresHost
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := conn.QueryRowContext(ctx, "SELECT version(), system_identifier::text, current_database() FROM pg_control_system()").
		Scan(&identity.Version, &identity.SystemIdentifier, &identity.Database); err != nil {
		t.Fatal("read PostgreSQL fixture identity:", err)
	}
	if identity.Version == "" || identity.SystemIdentifier == "" || identity.Database != database {
		t.Fatalf("unexpected PostgreSQL fixture identity: %+v", identity)
	}
	return identity
}
