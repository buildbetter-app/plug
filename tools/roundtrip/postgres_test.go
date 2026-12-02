package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPostgresDestinationOverridesRefuseBeforeConnection(t *testing.T) {
	for _, dsn := range []string{
		"postgres://example.invalid/plug_roundtrip_public",
		"postgres://127.0.0.1/production",
		"postgres://127.0.0.1/plug_roundtrip_public?host=example.invalid",
		"postgres://127.0.0.1/plug_roundtrip_public?service=external",
	} {
		if store, err := openDisposablePostgres(context.Background(), dsn); err == nil || store != nil {
			t.Fatal("unsafe target accepted")
		}
	}
}

func TestPublicPostgresPartialSnapshotImport(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	root, err := os.MkdirTemp("/tmp", "plug-roundtrip-postgres-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(root)
	name := "plug-swarm-i6-publictool-" + hash([]byte(root))[:16]
	docker := func(args ...string) ([]byte, error) {
		return exec.CommandContext(ctx, "docker", append([]string{"--host=unix:///var/run/docker.sock"}, args...)...).CombinedOutput()
	}
	const image = "postgres@sha256:2d2b8998d31037bf721cfdf764d76ba74171b4fab3431b7f72c27c56ddbdf9e3"
	if out, err := docker("run", "-d", "--rm", "--label", "plug.test.run="+os.Getenv("PLUG_TEST_CONTAINER_LABEL"), "--name", name, "-e", "POSTGRES_HOST_AUTH_METHOD=trust", "-p", "127.0.0.1::5432", image); err != nil {
		t.Fatalf("owned PostgreSQL: %v %s", err, out)
	}
	t.Cleanup(func() {
		cleanup, stop := context.WithTimeout(context.Background(), 30*time.Second)
		defer stop()
		if out, err := exec.CommandContext(cleanup, "docker", "--host=unix:///var/run/docker.sock", "rm", "-f", "-v", name).CombinedOutput(); err != nil {
			t.Errorf("owned PostgreSQL cleanup: %v %s", err, out)
		}
	})
	port, err := docker("port", name, "5432/tcp")
	if err != nil {
		t.Fatal(err)
	}
	address := strings.TrimSpace(string(port))
	if host, _, err := net.SplitHostPort(address); err != nil || host != "127.0.0.1" {
		t.Fatal("PostgreSQL is not loopback")
	}
	base := "postgres://postgres@" + address + "/"
	db, err := sql.Open("pgx", base+"postgres?sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for db.PingContext(ctx) != nil {
		if ctx.Err() != nil {
			t.Fatal("owned PostgreSQL did not become ready")
		}
		time.Sleep(20 * time.Millisecond)
	}
	for _, mode := range []string{"partial", "snapshot"} {
		t.Run(mode, func(t *testing.T) {
			database := "plug_roundtrip_" + mode
			if _, err := db.ExecContext(ctx, "CREATE DATABASE "+database); err != nil {
				t.Fatal(err)
			}
			result := run([]string{"--input", "../../internal/integration/offlinehistory/testdata/dolt-source-partial.tar", "--output-dir", filepath.Join(root, mode), "--history-mode", mode, "--engine", "postgres", "--postgres-dsn", base + database + "?sslmode=disable"})
			if result.Status != "PASS" || result.Stage != "complete" || result.Claims != 1 || result.Writes != 1 || result.HistoryFloor != "1" || result.RestoredIncarnation == "" || result.SourceHistoryComplete || len(result.SourceHistoryGaps) != 2 {
				t.Fatalf("public PostgreSQL boundary: %+v", result)
			}
			encoded, _ := json.Marshal(result)
			t.Logf("PUBLIC_CONVERTER_OUTCOME %s", encoded)
		})
	}
	for _, test := range publicProducerCases() {
		t.Run("producer-"+test.name, func(t *testing.T) {
			database := "plug_roundtrip_producer_" + strings.ReplaceAll(test.name, "-", "_")
			if _, err := db.ExecContext(ctx, "CREATE DATABASE "+database); err != nil {
				t.Fatal(err)
			}
			args := []string{"--input", "../../internal/integration/converterroundtrip/testdata/" + test.file, "--output-dir", filepath.Join(root, "producer-"+test.name), "--engine", "postgres", "--postgres-dsn", base + database + "?sslmode=disable"}
			if test.mode != "" {
				args = append(args, "--history-mode", test.mode)
			}
			assertPublicProducerOutcome(t, test, run(args))
		})
	}
}
