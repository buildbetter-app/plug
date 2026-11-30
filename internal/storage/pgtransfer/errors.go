// Package pgtransfer moves a frozen Plug SQLite store into an empty PostgreSQL
// store as one atomic, lossless logical transfer, and verifies every logical
// plane independently afterwards. It reads the source strictly read-only and
// publishes the target in a single fenced PostgreSQL transaction.
package pgtransfer

import (
	"errors"
	"fmt"
)

var (
	// ErrTargetNotEmpty reports a PostgreSQL target that already holds Plug
	// data, including a lone checkpoint row, a nonzero head or a held lease.
	// Nothing is written before it is returned.
	ErrTargetNotEmpty = errors.New("pgtransfer: target PostgreSQL store is not empty")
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
	// ErrSourceChanged reports a source file that changed while it was read.
	ErrSourceChanged = errors.New("pgtransfer: SQLite source changed during the transfer")
	// ErrParityMismatch reports a target that does not match its source.
	ErrParityMismatch = errors.New("pgtransfer: target does not match the source")
	// ErrCommitIndeterminate reports a COMMIT whose outcome is unknown. Run
	// Verify: the target is either still empty or completely published.
	ErrCommitIndeterminate = errors.New("pgtransfer: target commit outcome is unknown")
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
