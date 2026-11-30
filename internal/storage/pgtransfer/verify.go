package pgtransfer

import (
	"context"
	"database/sql"
	"fmt"
	"strconv"
	"strings"
)

func mismatch(format string, args ...any) error {
	return wrapKind(ErrParityMismatch, format, args...)
}

// Verify independently proves the target equals the frozen SQLite source.
//
// First it streams every plane from both engines, converts each row to its
// canonical form and compares the plane row counts and multiset digests, in a
// read-only REPEATABLE READ snapshot of the target. Then it reopens the target
// cold through the stock PostgreSQL driver, acquires a fresh lease, and reads
// back identity, current and historical records, changesets, blobs at their
// original revision, checkpoints, receipts and key states through the public
// driver API, comparing each with rows decoded directly from SQLite.
//
// Verify is safe to run repeatedly. Opening the stock driver runs its idempotent
// schema statements and a lease acquire advances the target lease epoch by one,
// as any cold server start does; no Plug data is written.
func Verify(ctx context.Context, opts Options) (*Receipt, error) {
	started := opts.now()
	src, err := openSource(ctx, opts.SQLitePath, true, started)
	if err != nil {
		return nil, err
	}
	defer src.close()
	receipt := &Receipt{Format: ReceiptFormat, Operation: "verify", StartedAt: started.UTC(), Source: src.receipt, Exclusions: exclusions}
	receipt.Target = TargetReceipt{Endpoint: RedactDSN(opts.PostgresDSN)}
	mismatched, err := verifyPlanes(ctx, src, opts, receipt)
	if err != nil {
		return receipt, err
	}
	if len(mismatched) != 0 {
		receipt.FinishedAt = opts.now().UTC()
		return receipt, mismatch("planes %s differ", strings.Join(mismatched, ", "))
	}
	if err = src.unchanged(); err != nil {
		return receipt, err
	}
	api, err := verifyAPI(ctx, src, opts)
	receipt.API = api
	receipt.FinishedAt = opts.now().UTC()
	if err != nil {
		return receipt, err
	}
	receipt.Verified = true
	return receipt, nil
}

// verifyPlanes compares every plane's digest in a read-only snapshot of the
// target, then reads its identity. It closes the target handle before
// returning, so the stock driver's schema statements never wait on it.
func verifyPlanes(ctx context.Context, src *source, opts Options, receipt *Receipt) ([]string, error) {
	db, err := openTargetDB(opts.PostgresDSN)
	if err != nil {
		return nil, err
	}
	defer db.Close()
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return nil, fmt.Errorf("pgtransfer: cannot begin the target snapshot: %w", err)
	}
	defer tx.Rollback()
	var mismatched []string
	for _, p := range planes() {
		srcAcc, dstAcc := newAccumulator(p.name), newAccumulator(p.name)
		if err = src.stream(ctx, p, func(r row) error { srcAcc.add(r); return nil }); err != nil {
			return nil, err
		}
		if err = streamTarget(ctx, tx, p, func(r row) error { dstAcc.add(r); return nil }); err != nil {
			return nil, err
		}
		pr := planeReceipt(p, srcAcc)
		targetRows := dstAcc.count
		pr.TargetRows, pr.TargetDigest = &targetRows, dstAcc.digest()
		if pr.TargetDigest != pr.SourceDigest || targetRows != srcAcc.count {
			mismatched = append(mismatched, p.name)
		}
		receipt.Planes = append(receipt.Planes, pr)
	}
	var storeID, incarnation, head, floor, version, epoch, owner string
	if err = tx.QueryRowContext(ctx, `SELECT store_id, incarnation, head::text, history_floor::text FROM plug_postgres.meta WHERE singleton`).Scan(&storeID, &incarnation, &head, &floor); err != nil {
		return nil, fmt.Errorf("pgtransfer: cannot read the target identity: %w", err)
	}
	if err = tx.QueryRowContext(ctx, `SELECT epoch::text, owner FROM plug_postgres.lease WHERE singleton`).Scan(&epoch, &owner); err != nil {
		return nil, fmt.Errorf("pgtransfer: cannot read the target lease: %w", err)
	}
	if err = tx.QueryRowContext(ctx, `SELECT current_setting('server_version')`).Scan(&version); err != nil {
		return nil, fmt.Errorf("pgtransfer: cannot read the server version: %w", err)
	}
	receipt.Target.StoreID, receipt.Target.Incarnation, receipt.Target.Head, receipt.Target.HistoryFloor = storeID, incarnation, head, floor
	receipt.Target.LeaseEpoch, receipt.Target.ServerVersion = epoch, version
	if n, err := strconv.ParseUint(epoch, 10, 64); err != nil || n < src.leaseEpoch {
		mismatched = append(mismatched, "lease epoch")
	}
	if owner != "" {
		mismatched = append(mismatched, "lease owner")
	}
	return mismatched, nil
}
