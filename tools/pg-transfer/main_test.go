package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/buildbetter-app/plugs/internal/storage/pgtransfer"
)

func noEnv(string) string { return "" }

func TestUsageErrorsExitTwoWithoutTouchingAnything(t *testing.T) {
	for name, args := range map[string][]string{
		"no command":      {},
		"unknown command": {"migrate"},
		"missing sqlite":  {"transfer", "--postgres-dsn", "postgres://h/d"},
		"missing dsn":     {"transfer", "--sqlite", "plug.db"},
		"negative batch":  {"transfer", "--sqlite", "plug.db", "--postgres-dsn", "postgres://h/d", "--batch-rows", "-1"},
		"skip on verify":  {"verify", "--sqlite", "plug.db", "--postgres-dsn", "postgres://h/d", "--skip-verify"},
		"stray argument":  {"verify", "--sqlite", "plug.db", "--postgres-dsn", "postgres://h/d", "extra"},
		"unknown flag":    {"verify", "--sqlite", "plug.db", "--no-such-flag"},
	} {
		t.Run(name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			if code := run(context.Background(), args, noEnv, &stdout, &stderr); code != exitUsage {
				t.Fatalf("exit=%d stderr=%q", code, stderr.String())
			}
			if stdout.Len() != 0 {
				t.Fatalf("a usage error wrote to standard output: %q", stdout.String())
			}
		})
	}
}

func TestHelpExitsZero(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run(context.Background(), []string{"help"}, noEnv, &stdout, &stderr); code != exitOK || !strings.Contains(stdout.String(), "usage: pg-transfer") {
		t.Fatalf("exit=%d stdout=%q", code, stdout.String())
	}
}

// The connection string comes from the environment and never reaches output.
func TestFailureOutputNeverCarriesTheCredential(t *testing.T) {
	password := strings.Repeat("q", 16) + "-synthetic"
	dsn := "postgres://plug:" + password + "@db.invalid:5432/plugdb"
	env := func(key string) string {
		if key == dsnEnv {
			return dsn
		}
		return ""
	}
	var stdout, stderr bytes.Buffer
	code := run(context.Background(), []string{"verify", "--sqlite", "/nonexistent/plug.db"}, env, &stdout, &stderr)
	if code != exitFailure {
		t.Fatalf("exit=%d stderr=%q", code, stderr.String())
	}
	for _, out := range []string{stdout.String(), stderr.String()} {
		if strings.Contains(out, password) || strings.Contains(out, dsn) {
			t.Fatalf("output carries the credential: %q", out)
		}
	}
}

func TestScrubRemovesTheWholeStringAndThePassword(t *testing.T) {
	password := strings.Repeat("z", 12) + "-synthetic"
	dsn := "postgres://plug:" + password + "@h:5432/d"
	got := scrub(fmt.Sprintf("dial %s failed; password %s rejected", dsn, password), secretsOf(dsn))
	if strings.Contains(got, password) || strings.Contains(got, dsn) {
		t.Fatalf("scrubbed text=%q", got)
	}
}

func TestExitCodesFollowTheTypedFailure(t *testing.T) {
	for _, tc := range []struct {
		err  error
		code int
	}{
		{nil, exitOK},
		{errors.New("other"), exitFailure},
		{context.Canceled, exitInterrupted},
		{fmt.Errorf("wrapped: %w", pgtransfer.ErrTargetNotEmpty), exitNotEmpty},
		{fmt.Errorf("wrapped: %w", pgtransfer.ErrParityMismatch), exitMismatch},
		{fmt.Errorf("wrapped: %w", pgtransfer.ErrUnsupportedSource), exitSource},
		{fmt.Errorf("wrapped: %w", pgtransfer.ErrUnmappedTable), exitSource},
		{fmt.Errorf("wrapped: %w", pgtransfer.ErrSourceInconsistent), exitSource},
		{fmt.Errorf("wrapped: %w", pgtransfer.ErrSourceLive), exitSource},
		{fmt.Errorf("wrapped: %w", pgtransfer.ErrSourceChanged), exitSource},
		{fmt.Errorf("wrapped: %w", pgtransfer.ErrCommitIndeterminate), exitIndeterminate},
	} {
		if got := exitCode(tc.err); got != tc.code {
			t.Fatalf("exitCode(%v)=%d, want %d", tc.err, got, tc.code)
		}
	}
}
