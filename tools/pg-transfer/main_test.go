package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/buildbetter-app/plugs/internal/storage/driver"
	"github.com/buildbetter-app/plugs/internal/storage/pgtransfer"
	sqlitestore "github.com/buildbetter-app/plugs/internal/storage/sqlite"
)

func noEnv(string) string { return "" }

// emptySQLite creates a closed, empty Plug SQLite store with the stock driver.
func emptySQLite(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "plug.db")
	store, err := sqlitestore.Driver{}.Open(context.Background(), driver.Config{DSN: path})
	if err != nil {
		t.Fatal(err)
	}
	if err = store.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestUsageErrorsExitTwoWithoutTouchingAnything(t *testing.T) {
	for name, args := range map[string][]string{
		"no command":                     {},
		"unknown command":                {"migrate"},
		"missing sqlite":                 {"transfer", "--postgres-dsn", "postgres://h/d"},
		"missing dsn":                    {"transfer", "--sqlite", "plug.db"},
		"negative batch":                 {"transfer", "--sqlite", "plug.db", "--postgres-dsn", "postgres://h/d", "--batch-rows", "-1"},
		"skip on verify":                 {"verify", "--sqlite", "plug.db", "--postgres-dsn", "postgres://h/d", "--skip-verify"},
		"stray argument":                 {"verify", "--sqlite", "plug.db", "--postgres-dsn", "postgres://h/d", "extra"},
		"unknown flag":                   {"verify", "--sqlite", "plug.db", "--no-such-flag"},
		"provision with a source":        {"provision", "--sqlite", "plug.db", "--postgres-dsn", "postgres://h/d"},
		"provision with a receipt":       {"provision", "--receipt", "r.json", "--postgres-dsn", "postgres://h/d"},
		"provision with a transfer flag": {"provision", "--require-provisioned", "--postgres-dsn", "postgres://h/d"},
		"provision without a dsn":        {"provision"},
		"verify requiring provisioning":  {"verify", "--sqlite", "plug.db", "--postgres-dsn", "postgres://h/d", "--require-provisioned"},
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
	if !strings.Contains(stdout.String(), dsnEnv) {
		t.Fatal("the usage text does not name the environment variable that carries the connection string")
	}
}

// Parser diagnostics, unknown commands and stray arguments must never echo a
// token that may be a connection string.
func TestMalformedArgumentsAreNeverEchoed(t *testing.T) {
	password := strings.Repeat("m", 12) + "-synthetic"
	token := "postgres://plug_user:" + password + "@db.invalid:5432/plugdb"
	for name, args := range map[string][]string{
		"a connection string as a numeric value": {"verify", "--sqlite", "plug.db", "--batch-rows", token},
		"a connection string as a flag name":     {"verify", "--sqlite", "plug.db", "-" + token},
		"a connection string as the command":     {token},
		"a connection string as an argument":     {"verify", "--sqlite", "plug.db", token},
		"a connection string as a bool value":    {"verify", "--sqlite", "plug.db", "--skip-verify=" + token},
	} {
		t.Run(name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := run(context.Background(), args, func(string) string { return token }, &stdout, &stderr)
			if code != exitUsage {
				t.Fatalf("exit=%d stderr=%q", code, stderr.String())
			}
			for _, out := range []string{stdout.String(), stderr.String()} {
				if strings.Contains(out, password) || strings.Contains(out, "plug_user") || strings.Contains(out, "db.invalid") {
					t.Fatalf("output echoes the token: %q", out)
				}
			}
		})
	}
}

// A receipt that names the database, its log or an earlier receipt is refused
// before any database work, and the source bytes never change.
func TestUnsafeReceiptPathIsRefusedBeforeAnyDatabaseWork(t *testing.T) {
	path := emptySQLite(t)
	wal := path + "-wal"
	if err := os.WriteFile(wal, []byte("write-ahead log bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
	earlier := filepath.Join(filepath.Dir(path), "earlier.json")
	if err := os.WriteFile(earlier, []byte(`{"earlier":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	before := map[string][]byte{}
	for _, name := range []string{path, wal, earlier} {
		raw, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		before[name] = raw
	}
	env := func(key string) string {
		if key == dsnEnv {
			return "postgres://127.0.0.1:1/plugdb?sslmode=disable&connect_timeout=2"
		}
		return ""
	}
	for _, destination := range []string{path, wal, path + "-shm", earlier} {
		var stdout, stderr bytes.Buffer
		code := run(context.Background(), []string{"verify", "--sqlite", path, "--receipt", destination}, env, &stdout, &stderr)
		if code != exitUsage {
			t.Fatalf("receipt %q: exit=%d stderr=%q", filepath.Base(destination), code, stderr.String())
		}
		if strings.Contains(stderr.String(), "could not connect") || strings.Contains(stderr.String(), "failed:") {
			t.Fatalf("the refusal came after database work: %q", stderr.String())
		}
	}
	for name, want := range before {
		got, err := os.ReadFile(name)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("%s changed (%v)", filepath.Base(name), err)
		}
	}
	if _, err := os.Stat(path + "-shm"); err == nil {
		t.Fatal("a refused receipt created a file beside the database")
	}
}

// A real failed connection, with synthetic credentials, must not leak them.
func TestFailedConnectionOutputNeverCarriesTheCredential(t *testing.T) {
	password := strings.Repeat("q", 16) + "-synthetic"
	user := "plug_user_synthetic"
	dsn := "postgres://" + user + ":" + password + "@127.0.0.1:1/plugdb?sslmode=disable&connect_timeout=2"
	env := func(key string) string {
		if key == dsnEnv {
			return dsn
		}
		return ""
	}
	path := emptySQLite(t)
	for _, command := range []string{"verify", "transfer"} {
		var stdout, stderr bytes.Buffer
		code := run(context.Background(), []string{command, "--sqlite", path}, env, &stdout, &stderr)
		if code != exitFailure {
			t.Fatalf("%s: exit=%d stderr=%q", command, code, stderr.String())
		}
		for _, out := range []string{stdout.String(), stderr.String()} {
			for _, secret := range []string{password, user, dsn} {
				if strings.Contains(out, secret) {
					t.Fatalf("%s: output carries %q: %s", command, secret, out)
				}
			}
		}
		if command == "transfer" && !strings.Contains(stderr.String(), "committed=false") {
			t.Fatalf("a failed transfer does not say it committed nothing: %q", stderr.String())
		}
	}
}

// provision never reads a SQLite store, and its failures carry no credential.
func TestProvisionFailureNeverCarriesTheCredential(t *testing.T) {
	password := strings.Repeat("p", 16) + "-synthetic"
	user := "plug_user_synthetic"
	dsn := "postgres://" + user + ":" + password + "@127.0.0.1:1/plugdb?sslmode=disable&connect_timeout=2"
	env := func(key string) string {
		if key == dsnEnv {
			return dsn
		}
		return ""
	}
	var stdout, stderr bytes.Buffer
	if code := run(context.Background(), []string{"provision"}, env, &stdout, &stderr); code != exitFailure {
		t.Fatalf("exit=%d stderr=%q", code, stderr.String())
	}
	for _, out := range []string{stdout.String(), stderr.String()} {
		for _, secret := range []string{password, user, dsn} {
			if strings.Contains(out, secret) {
				t.Fatalf("output carries %q: %s", secret, out)
			}
		}
	}
	if !strings.Contains(stderr.String(), "provisioned=false") {
		t.Fatalf("a failed provision does not say so: %q", stderr.String())
	}
}

func TestFlagDSNIsAcceptedWithAWarning(t *testing.T) {
	path := emptySQLite(t)
	var stdout, stderr bytes.Buffer
	run(context.Background(), []string{"verify", "--sqlite", path, "--postgres-dsn", "postgres://127.0.0.1:1/plugdb?connect_timeout=2"}, noEnv, &stdout, &stderr)
	if !strings.Contains(stderr.String(), "visible in process listings") {
		t.Fatalf("no warning for an argv connection string: %q", stderr.String())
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
		{fmt.Errorf("wrapped: %w", pgtransfer.ErrTargetUnexpected), exitNotEmpty},
		{fmt.Errorf("wrapped: %w", pgtransfer.ErrTargetNotProvisioned), exitNotEmpty},
		{fmt.Errorf("wrapped: %w", pgtransfer.ErrTargetBusy), exitBusy},
		{fmt.Errorf("wrapped: %w", pgtransfer.ErrParityMismatch), exitMismatch},
		{fmt.Errorf("wrapped: %w", pgtransfer.ErrUnsupportedSource), exitSource},
		{fmt.Errorf("wrapped: %w", pgtransfer.ErrUnmappedTable), exitSource},
		{fmt.Errorf("wrapped: %w", pgtransfer.ErrSourceInconsistent), exitSource},
		{fmt.Errorf("wrapped: %w", pgtransfer.ErrSourceLive), exitSource},
		{fmt.Errorf("wrapped: %w", pgtransfer.ErrSourceChanged), exitSource},
		{fmt.Errorf("wrapped: %w", pgtransfer.ErrReceiptPath), exitUsage},
		{fmt.Errorf("wrapped: %w", pgtransfer.ErrCommitIndeterminate), exitIndeterminate},
		{fmt.Errorf("wrapped: %w", pgtransfer.ErrCommittedUnverified), exitCommitted},
		{fmt.Errorf("wrapped: %w", pgtransfer.ErrLeaseLost), exitFailure},
		{errors.Join(pgtransfer.ErrCommittedUnverified, pgtransfer.ErrParityMismatch), exitCommitted},
	} {
		if got := exitCode(tc.err); got != tc.code {
			t.Fatalf("exitCode(%v)=%d, want %d", tc.err, got, tc.code)
		}
	}
}

func TestStatusNamesWhatIsKnownAboutTheTarget(t *testing.T) {
	if got := status("transfer", nil, pgtransfer.ErrCommitIndeterminate); !strings.Contains(got, "committed=unknown") {
		t.Fatalf("indeterminate status=%q", got)
	}
	committed := &pgtransfer.Receipt{Committed: true}
	if got := status("transfer", committed, pgtransfer.ErrParityMismatch); !strings.Contains(got, "committed=true verified=false") {
		t.Fatalf("committed-unverified status=%q", got)
	}
	if got := status("transfer", nil, pgtransfer.ErrTargetNotEmpty); !strings.Contains(got, "committed=false") || !strings.Contains(got, "committed no Plug data") ||
		!strings.Contains(got, "schema may already have been initialized") || strings.Contains(got, "was not changed") || strings.Contains(got, "unchanged") {
		t.Fatalf("refusal status=%q", got)
	}
}
