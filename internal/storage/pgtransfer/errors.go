// Package pgtransfer moves a frozen Plug SQLite store into an empty PostgreSQL
// store as one atomic, lossless logical transfer, and verifies every logical
// plane independently afterwards. It reads the source strictly read-only and
// publishes the target in a single fenced PostgreSQL transaction.
package pgtransfer

import (
	"context"
	"errors"
	"fmt"
	"net"

	"github.com/jackc/pgx/v5/pgconn"
)

var (
	// ErrTargetNotEmpty reports a PostgreSQL target that already holds Plug
	// data, including a lone checkpoint row, a nonzero head or a held lease.
	// Nothing is written before it is returned.
	ErrTargetNotEmpty = errors.New("pgtransfer: target PostgreSQL store is not empty")
	// ErrTargetUnexpected reports a target database that holds objects the Plug
	// driver does not own: an unrelated table, or a relation or trigger inside
	// its schema that its schema statements never create.
	ErrTargetUnexpected = errors.New("pgtransfer: target PostgreSQL database holds unexpected objects")
	// ErrTargetNotProvisioned reports a target whose Plug schema is not exactly
	// complete, so the import cannot go straight to its fence: a schema that is
	// only partly initialized (refused untouched, no schema statement runs against
	// it), or, when Options.RequireProvisioned is set, a database with no Plug
	// schema at all.
	ErrTargetNotProvisioned = errors.New("pgtransfer: target PostgreSQL schema is not provisioned")
	// ErrTargetBusy reports that another session holds the Head row, the
	// checkpoint gate or the lease row, so the import could not fence the target
	// within its bound. Stop every writer on the target and retry.
	ErrTargetBusy = errors.New("pgtransfer: target PostgreSQL store is in use by another session")
	// ErrUnsupportedSource reports a SQLite file this tool refuses to read: an
	// unexpected schema version, a missing core table, an unexpected column set,
	// a view or a trigger.
	ErrUnsupportedSource = errors.New("pgtransfer: unsupported SQLite source")
	// ErrUnmappedTable reports a non-empty SQLite table with no PostgreSQL
	// mapping. The transfer fails closed instead of dropping its rows.
	ErrUnmappedTable = errors.New("pgtransfer: non-empty SQLite table has no PostgreSQL mapping")
	// ErrSourceInconsistent reports data that cannot be converted faithfully.
	ErrSourceInconsistent = errors.New("pgtransfer: SQLite source is internally inconsistent")
	// ErrSourceLive reports a SQLite source whose lease is still held.
	ErrSourceLive = errors.New("pgtransfer: SQLite source lease is still live")
	// ErrSourceChanged reports a source whose bytes or identity changed, or that
	// differs between the transfer pass and the verification pass.
	ErrSourceChanged = errors.New("pgtransfer: SQLite source changed during the transfer")
	// ErrParityMismatch reports a target that does not match its source.
	ErrParityMismatch = errors.New("pgtransfer: target does not match the source")
	// ErrCommitIndeterminate reports a COMMIT whose outcome is unknown. Run
	// Verify: the target is either still empty or completely published.
	ErrCommitIndeterminate = errors.New("pgtransfer: target commit outcome is unknown")
	// ErrCommittedUnverified reports that the import committed but a later step
	// failed. The target holds the transferred data; run Verify.
	ErrCommittedUnverified = errors.New("pgtransfer: the target is committed but not verified")
	// ErrReceiptPath reports a receipt destination that is unsafe to write.
	ErrReceiptPath = errors.New("pgtransfer: unsafe receipt destination")
	// ErrLeaseLost reports that the verification lease could not be renewed or
	// was taken from the verifier, so exclusive ownership of the target for the
	// whole pass is no longer proven.
	ErrLeaseLost = errors.New("pgtransfer: the verification lease was lost")
)

type detailError struct {
	kind   error
	detail string
}

func (e *detailError) Error() string { return e.kind.Error() + ": " + e.detail }
func (e *detailError) Unwrap() error { return e.kind }

func wrapKind(kind error, format string, args ...any) error {
	return &detailError{kind: kind, detail: fmt.Sprintf(format, args...)}
}

// committedError marks a failure after a successful COMMIT.
type committedError struct{ cause error }

func (e *committedError) Error() string {
	return ErrCommittedUnverified.Error() + ": " + e.cause.Error()
}
func (e *committedError) Unwrap() []error { return []error{ErrCommittedUnverified, e.cause} }

// SafeError is a connection or SQL failure reduced to fields that cannot carry
// a credential: the phase that failed, the SQLSTATE if the server reported one,
// and a fixed message chosen from the failure class. The original error is not
// retained, so no wrapped configuration, user name, password, host or server
// text is reachable through Error, Unwrap or formatting. A context error is
// preserved as the only cause.
type SafeError struct {
	Phase    string
	SQLState string
	Message  string
	ctx      error
}

func (e *SafeError) Error() string {
	text := "pgtransfer: " + e.Phase + ": " + e.Message
	if e.SQLState != "" {
		text += " (SQLSTATE " + e.SQLState + ")"
	}
	return text
}

// Unwrap exposes only context.Canceled or context.DeadlineExceeded.
func (e *SafeError) Unwrap() error { return e.ctx }

// sqlStateClass names a SQLSTATE class without any server-supplied text.
var sqlStateClass = map[string]string{
	"08": "connection failure", "0A": "feature not supported", "22": "invalid data", "23": "constraint violation",
	"25": "invalid transaction state", "28": "authentication failure", "2B": "dependent privilege descriptors still exist",
	"3D": "database does not exist", "3F": "schema does not exist", "40": "transaction rolled back", "42": "access rule or syntax violation",
	"53": "insufficient resources", "54": "program limit exceeded", "55": "object not in the required state",
	"57": "operator intervention", "58": "system error", "XX": "internal error",
}

// validSQLState reports whether s has the shape of a SQLSTATE: five characters,
// each a digit or an upper-case ASCII letter. A peer-supplied code that does not
// is free text in disguise and is never preserved.
func validSQLState(s string) bool {
	if len(s) != 5 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'A' || c > 'Z') {
			return false
		}
	}
	return true
}

// safeState returns the SQLSTATE a SafeError preserved, or "".
func safeState(err error) string {
	var safe *SafeError
	if errors.As(err, &safe) {
		return safe.SQLState
	}
	return ""
}

// safeErr reduces any error from the PostgreSQL side to a SafeError.
func safeErr(phase string, err error) error {
	if err == nil {
		return nil
	}
	var cause error
	switch {
	case errors.Is(err, context.Canceled):
		cause = context.Canceled
	case errors.Is(err, context.DeadlineExceeded):
		cause = context.DeadlineExceeded
	}
	// Only a well-formed SQLSTATE is kept; anything else the peer sent is dropped.
	reported := sqlState(err)
	state := ""
	if validSQLState(reported) {
		state = reported
	}
	message := "request failed"
	switch {
	case state != "":
		message = "database error"
		if class, ok := sqlStateClass[state[:2]]; ok {
			message = class
		}
	case reported != "":
		message = "database error"
	case cause != nil:
		message = "cancelled"
	default:
		var connect *pgconn.ConnectError
		var network net.Error
		switch {
		case errors.As(err, &connect):
			message = "could not connect"
		case pgconn.Timeout(err):
			message = "timed out"
		case errors.As(err, &network):
			message = "network error"
		}
	}
	return &SafeError{Phase: phase, SQLState: state, Message: message, ctx: cause}
}
