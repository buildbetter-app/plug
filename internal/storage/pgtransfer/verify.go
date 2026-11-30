package pgtransfer

import (
	"context"
	"database/sql"
	"strconv"
	"strings"
)

func mismatch(format string, args ...any) error {
	return wrapKind(ErrParityMismatch, format, args...)
}

// targetPin is the target identity observed in the raw snapshot. The cold
// stock-driver pass must find exactly the same store, and the lease epoch it
// started from fixes the exact transition the verification lease must cause.
type targetPin struct {
	storeID     string
	incarnation string
	head        string
	floor       string
	leaseEpoch  uint64
}

// Verify independently proves the target equals the frozen SQLite source.
//
// First it streams every plane from both engines, converts each row to its
// canonical form and compares the plane row counts and multiset digests, in a
// read-only REPEATABLE READ snapshot of the target, and pins the target identity.
// Then it reopens the target cold through the stock PostgreSQL driver, acquires a
// fresh lease, reads the store back through the public driver API and the stock
// migration verifier against rows decoded straight from SQLite, releases the
// lease, and proves the release left the lease row unheld at exactly epoch+1.
// Last it re-hashes the source files: their identity and SHA-256 must equal what
// was observed before the first read.
//
// Verify holds the tool's run guard for the whole pass, so it cannot overlap
// another command of this tool on the same target. Run it with every other writer
// to the target stopped. Reopening through the stock driver runs its idempotent
// schema statements under the migration lock, so this step needs the privileges
// and the isolation a cold server start needs, and the verification lease advances
// the target lease epoch by one, as any cold start does; no Plug data is written.
func Verify(ctx context.Context, opts Options) (*Receipt, error) {
	return verify(ctx, opts, false)
}

// verify is Verify. guarded says the caller already holds the run guard for the
// whole command.
func verify(ctx context.Context, opts Options, guarded bool) (*Receipt, error) {
	started := opts.now()
	src, err := openSource(ctx, opts.SQLitePath, true, started)
	if err != nil {
		return nil, err
	}
	defer src.close()
	// Two overlapping verifications would race on the exact lease epoch each pins,
	// and one could fail with a parity mismatch although every row matches. The run
	// guard keeps them, and an import, apart.
	release, err := holdTarget(ctx, opts, guarded)
	if err != nil {
		return nil, err
	}
	defer release()
	receipt := &Receipt{Format: ReceiptFormat, Operation: "verify", Status: StatusVerifyFailed, StartedAt: started.UTC(), Source: src.receipt, Exclusions: exclusions}
	receipt.Target = TargetReceipt{Endpoint: RedactDSN(opts.PostgresDSN)}
	mismatched, pin, err := verifyPlanes(ctx, src, opts, receipt)
	if err != nil {
		return receipt, err
	}
	if len(mismatched) != 0 {
		receipt.FinishedAt = opts.now().UTC()
		return receipt, mismatch("planes %s differ", strings.Join(mismatched, ", "))
	}
	api, err := verifyAPI(ctx, src, opts, pin)
	receipt.API = api
	if err != nil {
		receipt.FinishedAt = opts.now().UTC()
		return receipt, err
	}
	// Last: the source must still be, byte for byte, what it was before the
	// first read of this pass.
	if err = src.verifyStable(ctx); err != nil {
		receipt.FinishedAt = opts.now().UTC()
		return receipt, err
	}
	receipt.Source = src.receipt
	receipt.FinishedAt = opts.now().UTC()
	receipt.Verified, receipt.Status = true, StatusVerified
	return receipt, nil
}

// verifyPlanes compares every plane's digest in a read-only snapshot of the
// target, then pins its identity. It closes the target handle before returning,
// so the stock driver's schema statements never wait on it.
func verifyPlanes(ctx context.Context, src *source, opts Options, receipt *Receipt) ([]string, targetPin, error) {
	var pin targetPin
	db, err := openTargetDB(opts.PostgresDSN)
	if err != nil {
		return nil, pin, err
	}
	defer db.Close()
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return nil, pin, safeErr("begin the target snapshot", err)
	}
	defer tx.Rollback()
	var mismatched []string
	for _, p := range planes() {
		srcAcc, dstAcc := newAccumulator(p.name), newAccumulator(p.name)
		if err = src.stream(ctx, p, func(r row) error { srcAcc.add(r); return nil }); err != nil {
			return nil, pin, err
		}
		if err = streamTarget(ctx, tx, p, func(r row) error { dstAcc.add(r); return nil }); err != nil {
			return nil, pin, err
		}
		pr := planeReceipt(p, srcAcc)
		targetRows := dstAcc.count
		pr.TargetRows, pr.TargetDigest = &targetRows, dstAcc.digest()
		if pr.TargetDigest != pr.SourceDigest || targetRows != srcAcc.count {
			mismatched = append(mismatched, p.name)
		}
		receipt.Planes = append(receipt.Planes, pr)
	}
	var version, epoch, owner, holder string
	var released bool
	if err = tx.QueryRowContext(ctx, `SELECT store_id, incarnation, head::text, history_floor::text FROM plug_postgres.meta WHERE singleton`).Scan(&pin.storeID, &pin.incarnation, &pin.head, &pin.floor); err != nil {
		return nil, pin, safeErr("read the target identity", err)
	}
	if err = tx.QueryRowContext(ctx, `SELECT epoch::text, owner, holder, expires = 'epoch'::timestamptz FROM plug_postgres.lease WHERE singleton`).Scan(&epoch, &owner, &holder, &released); err != nil {
		return nil, pin, safeErr("read the target lease", err)
	}
	if err = tx.QueryRowContext(ctx, `SELECT current_setting('server_version')`).Scan(&version); err != nil {
		return nil, pin, safeErr("read the server version", err)
	}
	receipt.Target.StoreID, receipt.Target.Incarnation, receipt.Target.Head, receipt.Target.HistoryFloor = pin.storeID, pin.incarnation, pin.head, pin.floor
	receipt.Target.LeaseEpoch, receipt.Target.ServerVersion = epoch, version
	n, err := strconv.ParseUint(epoch, 10, 64)
	if err != nil || n < src.leaseEpoch {
		mismatched = append(mismatched, "lease epoch")
	}
	pin.leaseEpoch = n
	if owner != "" || holder != "" || !released {
		mismatched = append(mismatched, "lease holder")
	}
	return mismatched, pin, nil
}
