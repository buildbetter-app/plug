package cp7latency_test

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/port"
	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/internal/core/viewops"
)

// Only the stock CP7 fixture's pinned Docker start receives extra PostgreSQL
// flags. The fixture still owns the database, DSN and cleanup.
const planDocker = `#!/bin/bash
set -eu
if [[ "$1" == --host=unix:///var/run/docker.sock && "${2:-}" == run ]]; then
    [[ "$#" == 13 && "$5" == --label && "$6" == "plug.test.run=$PLUG_TEST_CONTAINER_LABEL" &&
       "$7" == --name && "$8" == plug-swarm-cp7-latency-* &&
       "${12}" == 127.0.0.1::5432 && "${13}" == "$V0PG_PLAN_IMAGE" ]]
    "$V0PG_PLAN_DOCKER" "$@" -c shared_preload_libraries=auto_explain \
        -c auto_explain.log_min_duration=0 -c auto_explain.log_analyze=on \
        -c auto_explain.log_buffers=on -c auto_explain.log_timing=off \
        -c auto_explain.log_format=json
    if ! address=$("$V0PG_PLAN_DOCKER" "$1" port "$8" 5432/tcp) || [[ ! "$address" =~ ^127\.0\.0\.1:[0-9]+$ || "$address" == 127.0.0.1:55433 ]]; then
        "$V0PG_PLAN_DOCKER" "$1" rm -f -v "$8"
        exit 1
    fi
    printf '%s\n' "$8" > "$V0PG_PLAN_CONTAINER"
    exit
fi
exec "$V0PG_PLAN_DOCKER" "$@"
`

func TestCP7PostgresProductPlans(t *testing.T) {
	checkDeclaration(t)
	realDocker, err := exec.LookPath("docker")
	if err != nil {
		t.Fatal(err)
	}
	if os.Getenv("PLUG_TEST_CONTAINER_LABEL") == "" {
		t.Fatal("missing test container run label")
	}
	output := os.Getenv("TEST_UNDECLARED_OUTPUTS_DIR")
	if output == "" {
		t.Fatal("missing test artifact directory")
	}
	shim := t.TempDir()
	if err := os.WriteFile(filepath.Join(shim, "docker"), []byte(planDocker), 0700); err != nil {
		t.Fatal(err)
	}
	containerFile := filepath.Join(shim, "container")
	t.Setenv("PATH", shim+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("V0PG_PLAN_DOCKER", realDocker)
	t.Setenv("V0PG_PLAN_IMAGE", postgresImage)
	t.Setenv("V0PG_PLAN_CONTAINER", containerFile)

	f := newFixture(t, "postgres", 1000)
	data, err := os.ReadFile(containerFile)
	if err != nil {
		t.Fatal(err)
	}
	container := strings.TrimSpace(string(data))
	out, err := docker("exec", container, "psql", "-XAt", "-h", "127.0.0.1", "-U", "postgres", "-d", "postgres", "-c",
		"SELECT version(), current_database(), system_identifier FROM pg_control_system()")
	if err != nil {
		t.Fatalf("PostgreSQL plan fixture identity: %v: %s", err, out)
	}
	t.Logf("CP7_PLAN_FIXTURE container=%s identity=%s workload_sha256=%x corpus_sha256=%s", container, strings.TrimSpace(string(out)), sha256.Sum256(workload), f.corpusHash)

	for _, divisor := range []int{1, 100, 1000} {
		t.Run(fmt.Sprintf("divisor%d", divisor), func(t *testing.T) {
			ctx := context.Background()
			t.Run("Q4Ready", func(t *testing.T) {
				var page service.BeadPage
				captureProductPlans(t, container, output, fmt.Sprintf("Q4Ready-%d", divisor), func() {
					page, err = f.app.Service.Ready(ctx, f.user(divisor), service.ReadyRequest{Project: projectName, Limit: pageSize})
				})
				if err != nil {
					t.Fatal(err)
				}
				f.checkPage(t, page, divisor)
			})
			t.Run("Q5ClaimNext", func(t *testing.T) {
				caller := f.agent(divisor, divisor != 1)
				meta := model.WriteMeta{Method: "bead.claimNext", Project: projectName, Return: "full", IdempotencyKey: requestKey("Q5ClaimNext", divisor, "plan", 0)}
				var outcome *port.WriteOutcome
				captureProductPlans(t, container, output, fmt.Sprintf("Q5ClaimNext-%d", divisor), func() {
					outcome, err = f.app.Service.ClaimNextWithOutcome(ctx, caller, service.ClaimNextRequest{Project: projectName}, meta)
				})
				if err != nil {
					t.Fatal(err)
				}
				f.checkClaim(t, caller, outcome, meta, divisor)
				f.resetClaim(t, outcome.Commit.Results[0].Ref)
			})
			t.Run("Q6GroupedCount", func(t *testing.T) {
				var grouped viewops.Result
				captureProductPlans(t, container, output, fmt.Sprintf("Q6GroupedCount-%d", divisor), func() {
					grouped, err = f.views.Run(ctx, f.user(divisor), groupedRequest())
				})
				if err != nil {
					t.Fatal(err)
				}
				f.checkGrouped(t, grouped, divisor)
			})
		})
	}
}

var connectionURL = regexp.MustCompile(`(?i)\b(?:postgres(?:ql)?|sqlite|mysql)://[^\s]+`)

func captureProductPlans(t *testing.T, container, output, name string, call func()) {
	t.Helper()
	marker := func(message string) {
		t.Helper()
		query := fmt.Sprintf("DO $$ BEGIN RAISE LOG '%s'; END $$", message)
		out, err := docker("exec", container, "psql", "-XAt", "-h", "127.0.0.1", "-U", "postgres", "-d", "postgres", "-c", query)
		if err != nil {
			t.Fatalf("PostgreSQL log marker %s: %v: %s", message, err, out)
		}
	}
	begin, end := "V0PG_CP7_PLAN_BEGIN "+name, "V0PG_CP7_PLAN_END "+name
	since := time.Now().UTC().Format(time.RFC3339Nano)
	marker(begin)
	defer func() {
		marker(end)
		log, err := docker("logs", "--since", since, container)
		if err != nil {
			t.Fatalf("PostgreSQL plan log: %v: %s", err, log)
		}
		_, tail, foundBegin := strings.Cut(string(log), "LOG:  "+begin+"\n")
		plans, _, foundEnd := strings.Cut(tail, "LOG:  "+end+"\n")
		if !foundBegin || !foundEnd {
			t.Fatal("PostgreSQL did not log both product-call markers")
		}
		if err := os.WriteFile(filepath.Join(output, name+".log"), []byte(connectionURL.ReplaceAllString(plans, "<fixture-dsn:redacted>")), 0600); err != nil {
			t.Fatal(err)
		}
		count := strings.Count(plans, `"Query Text":`)
		if count == 0 || !strings.Contains(plans, `"Actual Loops":`) {
			t.Fatal("PostgreSQL did not record executed statement plans")
		}
		t.Logf("CP7_PRODUCT_SQL_PLANS diagnostic=%s statements=%d", name, count)
	}()
	call()
}
