package converterroundtrip

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/buildbetter-app/plugs/internal/storage/postgres"
)

// These full-archive preservation controls explicitly request the pinned --all
// form. Default filtering and omission reports have separate joint controls.
func openImportTarget(t *testing.T, kind string) (driver.Store, driver.ActiveLease, func()) {
	t.Helper()
	if kind != "postgres" {
		return openTarget(t, kind)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	docker := func(args ...string) ([]byte, error) {
		cmd := exec.CommandContext(ctx, "docker", append([]string{"--host=unix:///var/run/docker.sock"}, args...)...)
		for _, entry := range os.Environ() {
			if !strings.HasPrefix(entry, "DOCKER_HOST=") && !strings.HasPrefix(entry, "DOCKER_CONTEXT=") && !strings.HasPrefix(entry, "DOCKER_TLS=") && !strings.HasPrefix(entry, "DOCKER_TLS_VERIFY=") && !strings.HasPrefix(entry, "DOCKER_CERT_PATH=") {
				cmd.Env = append(cmd.Env, entry)
			}
		}
		return cmd.CombinedOutput()
	}
	name := "plug-swarm-import-" + digestBytes([]byte(t.TempDir()))[:16]
	const image = "postgres@sha256:2d2b8998d31037bf721cfdf764d76ba74171b4fab3431b7f72c27c56ddbdf9e3"
	if out, err := docker("run", "-d", "--rm", "--label", "plug.test.run="+os.Getenv("PLUG_TEST_CONTAINER_LABEL"), "--name", name, "-e", "POSTGRES_HOST_AUTH_METHOD=trust", "-e", "POSTGRES_DB=plug_import", "-p", "127.0.0.1::5432", image); err != nil {
		t.Fatalf("real PostgreSQL start failed: %v %s", err, out)
	}
	t.Cleanup(func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cleanupCancel()
		if out, err := exec.CommandContext(cleanupCtx, "docker", "--host=unix:///var/run/docker.sock", "rm", "-f", "-v", name).CombinedOutput(); err != nil {
			t.Errorf("owned PostgreSQL cleanup failed: %v %s", err, out)
		}
	})
	address, err := docker("port", name, "5432/tcp")
	if err != nil {
		t.Fatal(err)
	}
	addr := strings.TrimSpace(string(address))
	if host, _, err := net.SplitHostPort(addr); err != nil || host != "127.0.0.1" {
		t.Fatal("test PostgreSQL must bind loopback")
	}
	dsn := "postgres://postgres@" + addr + "/plug_import?sslmode=disable"
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for {
		if err := db.PingContext(ctx); err == nil {
			break
		}
		if ctx.Err() != nil {
			t.Fatal("real PostgreSQL did not become ready")
		}
		time.Sleep(20 * time.Millisecond)
	}
	store, err := postgres.Open(ctx, driver.Config{DSN: dsn})
	if err != nil {
		t.Fatal(err)
	}
	lease, err := store.Lease(ctx, "converter-import-postgres", driver.LeaseTTL)
	if err != nil {
		store.Close()
		t.Fatal(err)
	}
	return store, lease, func() { _ = lease.Release(context.Background()); _ = store.Close() }
}

func importStoreState(t *testing.T, store driver.Store) struct {
	Meta    driver.Meta
	Records []driver.Record
} {
	t.Helper()
	ctx := context.Background()
	meta, err := store.Meta(ctx)
	if err != nil {
		t.Fatal(err)
	}
	r, err := store.Read(ctx, driver.View{Incarnation: meta.Incarnation})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	rows, err := r.Query(ctx, driver.Query{Limit: 1000})
	if err != nil || rows.NextCursor != nil {
		t.Fatalf("test census incomplete: %v", err)
	}
	return struct {
		Meta    driver.Meta
		Records []driver.Record
	}{meta, rows.Items}
}

func decodeImportJSON(data []byte, value any) error {
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	if err := d.Decode(value); err != nil {
		return err
	}
	var extra any
	if err := d.Decode(&extra); err != io.EOF {
		return errors.New("trailing JSON data")
	}
	return nil
}

func sameImportJSON(a, b any) bool {
	left, leftErr := json.Marshal(a)
	right, rightErr := json.Marshal(b)
	return leftErr == nil && rightErr == nil && bytes.Equal(left, right)
}
