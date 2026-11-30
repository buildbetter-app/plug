// Command pg-transfer moves a frozen Plug SQLite store into an empty PostgreSQL
// store as one atomic, lossless logical transfer, and verifies the result plane
// by plane and through a cold reopen with the stock PostgreSQL driver.
//
//	PLUG_POSTGRES_DSN=... pg-transfer provision
//	PLUG_POSTGRES_DSN=... pg-transfer transfer --sqlite plug.db --receipt receipt.json
//	PLUG_POSTGRES_DSN=... pg-transfer verify   --sqlite plug.db --receipt receipt.json
//
// The PostgreSQL connection string must come from the PLUG_POSTGRES_DSN
// environment variable for a cutover, so a password never appears in a process
// listing or shell history. The --postgres-dsn flag exists for local rehearsal
// only and prints a warning. The connection string is never written to a
// receipt, a log line or an error message, and flag-parser diagnostics are
// replaced by fixed text so a malformed argument is never echoed.
//
// The receipt path must not exist; it is created exclusively, and it is refused
// before any database work if it names the SQLite database, its -wal, -shm or
// -journal file (under the name supplied and under the fully resolved name SQLite
// opens, if --sqlite is itself a link), or a link to one.
//
// The target must be a dedicated, isolated PostgreSQL database. Its schema is
// created by the stock driver in a transaction of its own, before the import, so
// a run that is refused or rolled back commits no Plug data but can leave that
// schema and its identity rows behind; the import itself is one transaction.
// "provision" creates the schema, in an isolated step ahead of the window, and
// proves the target holds no Plug data and no live lease; "transfer
// --require-provisioned" then imports into it with no schema statement at all,
// and refuses a database that has no Plug schema. A schema that is complete is
// never opened by the stock driver, and one that is only partly there is refused
// untouched.
//
// Exit codes: 0 success; 1 failure; 2 usage or unsafe receipt path; 3 target
// not empty, holds unexpected objects or is not provisioned as required; 4 target does not match the source;
// 5 source refused; 6 commit outcome unknown (run verify); 7 the target is
// committed but not verified (run verify); 8 target busy (stop its writers,
// retry); 130 interrupted.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/buildbetter-app/plugs/internal/storage/pgtransfer"
)

const (
	exitOK            = 0
	exitFailure       = 1
	exitUsage         = 2
	exitNotEmpty      = 3
	exitMismatch      = 4
	exitSource        = 5
	exitIndeterminate = 6
	exitCommitted     = 7
	exitBusy          = 8
	exitInterrupted   = 130
	dsnEnv            = "PLUG_POSTGRES_DSN"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Getenv, os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

type settings struct {
	sqlite     string
	dsn        string
	receipt    string
	allowLive  bool
	batchRows  int
	batchBytes int
	probes     int
	skipVerify bool
	// requireProvisioned forbids transfer to create the Plug schema.
	requireProvisioned bool
}

func usage(w io.Writer) {
	fmt.Fprint(w, `usage: pg-transfer <command> [flags]

commands:
  provision  create the Plug schema in an empty PostgreSQL database and prove it
             holds no Plug data; needs no --sqlite and takes no other flag
  transfer   copy a frozen SQLite store into an empty PostgreSQL store, then verify it
  verify     prove a PostgreSQL store equals a frozen SQLite store

the PostgreSQL connection string is read from the `+dsnEnv+` environment variable.

flags:
  --sqlite PATH              frozen SQLite snapshot, opened read-only (required)
  --receipt PATH             create the JSON receipt here; it must not exist
                             (default: standard output)
  --allow-live-source-lease  accept a snapshot whose lease row still looks held
  --batch-rows N             rows per INSERT statement (default 1000)
  --batch-bytes N            bytes per INSERT statement (default 8388608)
  --probes N                 historical readbacks for verify (default 512)
  --skip-verify              transfer only: skip the verification pass
  --require-provisioned      transfer only: refuse a database with no Plug schema, so
                             the transfer runs no schema statement (see provision)
  --postgres-dsn DSN         rehearsal only: the string is visible in process listings
`)
}

func run(ctx context.Context, args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr)
		return exitUsage
	}
	command, rest := args[0], args[1:]
	switch command {
	case "help", "-h", "--help":
		usage(stdout)
		return exitOK
	case "transfer", "verify", "provision":
	default:
		// The token is never echoed: it may be a connection string.
		fmt.Fprintln(stderr, "pg-transfer: unknown command")
		usage(stderr)
		return exitUsage
	}
	var s settings
	fs := flag.NewFlagSet(command, flag.ContinueOnError)
	// The parser's own diagnostics echo the offending token, which may be a
	// connection string. Discard them and report fixed text instead.
	fs.SetOutput(io.Discard)
	fs.Usage = func() {}
	fs.StringVar(&s.sqlite, "sqlite", "", "")
	fs.StringVar(&s.dsn, "postgres-dsn", "", "")
	fs.StringVar(&s.receipt, "receipt", "", "")
	fs.BoolVar(&s.allowLive, "allow-live-source-lease", false, "")
	fs.IntVar(&s.batchRows, "batch-rows", 0, "")
	fs.IntVar(&s.batchBytes, "batch-bytes", 0, "")
	fs.IntVar(&s.probes, "probes", 0, "")
	fs.BoolVar(&s.skipVerify, "skip-verify", false, "")
	fs.BoolVar(&s.requireProvisioned, "require-provisioned", false, "")
	if err := fs.Parse(rest); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			usage(stdout)
			return exitOK
		}
		fmt.Fprintln(stderr, "pg-transfer: invalid command line")
		usage(stderr)
		return exitUsage
	}
	flagDSN := s.dsn != ""
	if s.dsn == "" {
		s.dsn = getenv(dsnEnv)
	}
	invalid := s.dsn == "" || fs.NArg() != 0 || s.batchRows < 0 || s.batchBytes < 0 || s.probes < 0
	switch command {
	case "provision":
		// Provisioning reads no SQLite store and writes no receipt.
		invalid = invalid || s.sqlite != "" || s.receipt != "" || s.allowLive || s.batchRows != 0 || s.batchBytes != 0 || s.probes != 0 || s.skipVerify || s.requireProvisioned
	case "verify":
		invalid = invalid || s.sqlite == "" || s.skipVerify || s.requireProvisioned
	default:
		invalid = invalid || s.sqlite == ""
	}
	if invalid {
		fmt.Fprintln(stderr, "pg-transfer: a PostgreSQL connection string in "+dsnEnv+" is required, and --sqlite for transfer and verify")
		usage(stderr)
		return exitUsage
	}
	if flagDSN {
		fmt.Fprintln(stderr, "pg-transfer: warning: --postgres-dsn is visible in process listings; use "+dsnEnv+" for a cutover")
	}
	secrets := secretsOf(s.dsn)
	if command == "provision" {
		err := pgtransfer.AssertTargetEmpty(ctx, s.dsn)
		if err != nil {
			fmt.Fprintln(stderr, "pg-transfer: provisioned=false; no Plug data was written (a database with no Plug schema may now have one)")
			fmt.Fprintf(stderr, "pg-transfer: provision failed: %s\n", scrub(err.Error(), secrets))
			return exitCode(err)
		}
		fmt.Fprintln(stderr, "pg-transfer: provisioned=true; the target schema is complete and holds no Plug data and no live lease")
		return exitOK
	}
	// Refuse an unsafe receipt destination before any database work.
	if err := pgtransfer.CheckReceiptPath(s.receipt, s.sqlite); err != nil {
		fmt.Fprintf(stderr, "pg-transfer: %s\n", scrub(err.Error(), secrets))
		return exitUsage
	}
	opts := pgtransfer.Options{
		SQLitePath: s.sqlite, PostgresDSN: s.dsn, AllowLiveSourceLease: s.allowLive,
		BatchRows: s.batchRows, BatchBytes: s.batchBytes, ProbeLimit: s.probes, RequireProvisioned: s.requireProvisioned,
	}
	var receipt *pgtransfer.Receipt
	var err error
	switch {
	case command == "verify":
		receipt, err = pgtransfer.Verify(ctx, opts)
	case s.skipVerify:
		receipt, err = pgtransfer.Transfer(ctx, opts)
	default:
		receipt, err = pgtransfer.TransferAndVerify(ctx, opts)
	}
	code := exitCode(err)
	if receipt != nil {
		if werr := writeReceipt(s.receipt, receipt, stdout); werr != nil {
			fmt.Fprintf(stderr, "pg-transfer: %s\n", scrub(werr.Error(), secrets))
			if code == exitOK {
				code = exitFailure
			}
		}
	}
	fmt.Fprintln(stderr, "pg-transfer: "+status(command, receipt, err))
	if err != nil {
		fmt.Fprintf(stderr, "pg-transfer: %s failed: %s\n", command, scrub(err.Error(), secrets))
	}
	return code
}

// status says exactly what is known about the target, so no failure code is
// mistaken for "the target is untouched".
func status(command string, receipt *pgtransfer.Receipt, err error) string {
	switch {
	case errors.Is(err, pgtransfer.ErrCommitIndeterminate):
		return "committed=unknown verified=false; run verify before any retry"
	case receipt != nil && receipt.Committed && !receipt.Verified:
		return "committed=true verified=false; the target holds the transferred data, run verify"
	case receipt != nil:
		return fmt.Sprintf("committed=%t verified=%t status=%s", receipt.Committed, receipt.Verified, receipt.Status)
	case command == "transfer" && err != nil:
		return "committed=false; this run committed no Plug data (a fresh target's schema may already have been initialized by a separate, earlier step)"
	}
	return "verified=false"
}

func writeReceipt(path string, receipt *pgtransfer.Receipt, stdout io.Writer) error {
	if path == "" {
		return pgtransfer.WriteReceiptTo(stdout, receipt)
	}
	return pgtransfer.WriteReceipt(path, receipt)
}

// exitCode maps a typed failure to the documented process exit status.
func exitCode(err error) int {
	switch {
	case err == nil:
		return exitOK
	case errors.Is(err, pgtransfer.ErrCommittedUnverified):
		return exitCommitted
	case errors.Is(err, context.Canceled):
		return exitInterrupted
	case errors.Is(err, pgtransfer.ErrReceiptPath):
		return exitUsage
	case errors.Is(err, pgtransfer.ErrTargetNotEmpty), errors.Is(err, pgtransfer.ErrTargetUnexpected), errors.Is(err, pgtransfer.ErrTargetNotProvisioned):
		return exitNotEmpty
	case errors.Is(err, pgtransfer.ErrTargetBusy):
		return exitBusy
	case errors.Is(err, pgtransfer.ErrParityMismatch):
		return exitMismatch
	case errors.Is(err, pgtransfer.ErrUnsupportedSource), errors.Is(err, pgtransfer.ErrUnmappedTable),
		errors.Is(err, pgtransfer.ErrSourceInconsistent), errors.Is(err, pgtransfer.ErrSourceLive), errors.Is(err, pgtransfer.ErrSourceChanged):
		return exitSource
	case errors.Is(err, pgtransfer.ErrCommitIndeterminate):
		return exitIndeterminate
	}
	return exitFailure
}

// secretsOf lists the strings that must never reach a log line: the whole
// connection string and the password inside it.
func secretsOf(dsn string) []string {
	secrets := []string{dsn}
	if cfg, err := pgconn.ParseConfig(dsn); err == nil && cfg.Password != "" {
		secrets = append(secrets, cfg.Password)
	}
	return secrets
}

func scrub(text string, secrets []string) string {
	for _, secret := range secrets {
		if secret != "" {
			text = strings.ReplaceAll(text, secret, "<redacted>")
		}
	}
	return text
}
