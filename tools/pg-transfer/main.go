// Command pg-transfer moves a frozen Plug SQLite store into an empty PostgreSQL
// store as one atomic, lossless logical transfer, and verifies the result plane
// by plane and through a cold reopen with the stock PostgreSQL driver.
//
//	pg-transfer transfer --sqlite plug.db --receipt receipt.json
//	pg-transfer verify   --sqlite plug.db --receipt receipt.json
//
// The PostgreSQL connection string comes from --postgres-dsn or, preferably,
// the PLUG_POSTGRES_DSN environment variable, so a password never appears in a
// process listing. It is never written to a receipt, a log line or an error.
//
// Exit codes: 0 success; 1 failure; 2 usage; 3 target not empty; 4 target does
// not match the source; 5 source refused; 6 commit outcome unknown (run verify);
// 130 interrupted.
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
}

func usage(w io.Writer) {
	fmt.Fprint(w, `usage: pg-transfer <command> [flags]

commands:
  transfer   copy a frozen SQLite store into an empty PostgreSQL store, then verify it
  verify     prove a PostgreSQL store equals a frozen SQLite store

flags:
  --sqlite PATH              frozen SQLite snapshot, opened read-only (required)
  --postgres-dsn DSN         PostgreSQL connection string; prefer the `+dsnEnv+` variable
  --receipt PATH             write the JSON receipt here (default: standard output)
  --allow-live-source-lease  accept a snapshot whose lease row still looks held
  --batch-rows N             rows per INSERT statement (default 1000)
  --batch-bytes N            bytes per INSERT statement (default 8388608)
  --probes N                 historical readbacks for verify (default 512)
  --skip-verify              transfer only: skip the verification pass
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
	case "transfer", "verify":
	default:
		fmt.Fprintf(stderr, "pg-transfer: unknown command %q\n", command)
		usage(stderr)
		return exitUsage
	}
	var s settings
	fs := flag.NewFlagSet(command, flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&s.sqlite, "sqlite", "", "")
	fs.StringVar(&s.dsn, "postgres-dsn", "", "")
	fs.StringVar(&s.receipt, "receipt", "", "")
	fs.BoolVar(&s.allowLive, "allow-live-source-lease", false, "")
	fs.IntVar(&s.batchRows, "batch-rows", 0, "")
	fs.IntVar(&s.batchBytes, "batch-bytes", 0, "")
	fs.IntVar(&s.probes, "probes", 0, "")
	fs.BoolVar(&s.skipVerify, "skip-verify", false, "")
	if err := fs.Parse(rest); err != nil {
		return exitUsage
	}
	if s.dsn == "" {
		s.dsn = getenv(dsnEnv)
	}
	if s.sqlite == "" || s.dsn == "" || fs.NArg() != 0 || s.batchRows < 0 || s.batchBytes < 0 || s.probes < 0 || (s.skipVerify && command != "transfer") {
		fmt.Fprintln(stderr, "pg-transfer: --sqlite and a PostgreSQL connection string (--postgres-dsn or "+dsnEnv+") are required")
		usage(stderr)
		return exitUsage
	}
	opts := pgtransfer.Options{
		SQLitePath: s.sqlite, PostgresDSN: s.dsn, AllowLiveSourceLease: s.allowLive,
		BatchRows: s.batchRows, BatchBytes: s.batchBytes, ProbeLimit: s.probes,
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
	secrets := secretsOf(s.dsn)
	if receipt != nil {
		if werr := writeReceipt(s.receipt, receipt, stdout); werr != nil {
			fmt.Fprintf(stderr, "pg-transfer: %s\n", scrub(werr.Error(), secrets))
			if err == nil {
				return exitFailure
			}
		}
	}
	if err != nil {
		fmt.Fprintf(stderr, "pg-transfer: %s failed: %s\n", command, scrub(err.Error(), secrets))
		return exitCode(err)
	}
	fmt.Fprintf(stderr, "pg-transfer: %s finished; verified=%t planes=%d\n", command, receipt.Verified, len(receipt.Planes))
	return exitOK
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
	case errors.Is(err, context.Canceled):
		return exitInterrupted
	case errors.Is(err, pgtransfer.ErrTargetNotEmpty):
		return exitNotEmpty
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
