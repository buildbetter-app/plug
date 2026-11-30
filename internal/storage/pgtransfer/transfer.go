package pgtransfer

import (
	"context"
	"database/sql"
	"fmt"
	"strconv"
	"time"
)

// Options configure a transfer or a verification.
type Options struct {
	// SQLitePath is the frozen SQLite snapshot. It is opened read-only.
	SQLitePath string
	// PostgresDSN selects the target database. It is never written to a receipt,
	// a log line or an error message. Supply it through the environment, not the
	// command line, so it does not appear in a process listing.
	PostgresDSN string
	// AllowLiveSourceLease permits a source whose lease row still looks held.
	// Use it only for a snapshot taken while a server ran.
	AllowLiveSourceLease bool
	// BatchRows and BatchBytes bound one INSERT statement. Zero selects 1000 rows
	// and 8 MiB. A single larger row is still published whole.
	BatchRows  int
	BatchBytes int
	// FenceTimeout bounds how long the tool retries, from scratch, to inspect and
	// fence a target that another session briefly holds: the migration lock, the
	// Head row, the checkpoint gate, the lease row and any table lock the reads
	// that prove emptiness wait on. Zero selects 15 seconds. It does not bound
	// the stock driver's schema initialization (two minutes) or the publication
	// itself (each lock wait at most 30 seconds).
	FenceTimeout time.Duration
	// RequireProvisioned forbids Transfer to create the Plug schema. A target that
	// is already complete is imported into with no schema statement at all; a
	// database with no Plug schema is refused (ErrTargetNotProvisioned) untouched.
	// Provision the target first with AssertTargetEmpty, in an isolated step, and
	// the cutover is then free of DDL. Without it, a database that holds no Plug
	// relation at all is initialized by the stock driver; a partly initialized one
	// is always refused untouched, and a complete one never meets the stock driver.
	RequireProvisioned bool
	// OnBatch, if set, is called after each batch is sent to the transaction,
	// with the plane and the rows sent so far. It must not block.
	OnBatch func(plane string, rows uint64)
	// Now overrides the clock used to judge source lease and receipt expiry.
	Now func() time.Time
	// ProbeLimit bounds the historical readbacks of Verify. Zero selects 512.
	ProbeLimit int
}

func (o Options) now() time.Time {
	if o.Now != nil {
		return o.Now()
	}
	return time.Now()
}

func (o Options) probeLimit() int {
	if o.ProbeLimit > 0 {
		return o.ProbeLimit
	}
	return 512
}

func planeReceipt(p plane, acc *accumulator) PlaneReceipt {
	return PlaneReceipt{Plane: p.name, SourceTables: append([]string(nil), p.srcTables...), TargetTable: p.dst, SourceRows: acc.count, SourceDigest: acc.digest()}
}

// Transfer copies every logical plane of the frozen SQLite store into the empty
// PostgreSQL target inside one transaction. The target is first inspected
// read-only, under the stock migration lock: an occupied or leased database, or
// one with objects the Plug schema does not create, is refused before any schema
// statement runs. The stock driver then initializes the schema if it must, as a
// cold start does. That initialization commits on its own, before the import, so
// a fresh target keeps its schema and identity rows however the import ends. The
// import transaction then takes the migration lock, fences the Head row, the
// checkpoint gate and the lease row with NOWAIT locks held through COMMIT, bounds
// every other lock wait, proves the target empty, and publishes. Any failure,
// refusal or cancellation before COMMIT rolls back the import: no Plug data is
// committed. The returned receipt has Status "transferred" and holds source-side
// digests; call Verify, or TransferAndVerify, for the independent proof.
//
// The target must be a dedicated, isolated database: no other session may write
// to it, or run schema statements that do not take the stock migration lock, from
// before Transfer starts until verification finishes.
func Transfer(ctx context.Context, opts Options) (*Receipt, error) {
	return transfer(ctx, opts, false)
}

// holdTarget takes the run guard unless the caller already holds it for a whole
// command, and returns what releases it.
func holdTarget(ctx context.Context, opts Options, guarded bool) (func(), error) {
	if guarded {
		return func() {}, nil
	}
	guard, err := acquireTransferGuard(ctx, opts.PostgresDSN, opts.FenceTimeout)
	if err != nil {
		return nil, err
	}
	return guard.release, nil
}

// transfer is Transfer. guarded says the caller already holds the run guard for
// the whole command.
func transfer(ctx context.Context, opts Options, guarded bool) (*Receipt, error) {
	started := opts.now()
	src, err := openSource(ctx, opts.SQLitePath, opts.AllowLiveSourceLease, started)
	if err != nil {
		return nil, err
	}
	defer src.close()
	// From before the first inspection to the end of the command, no other command
	// of this tool may inspect, provision, import into or verify the same target.
	release, err := holdTarget(ctx, opts, guarded)
	if err != nil {
		return nil, err
	}
	defer release()
	if err = provisionTarget(ctx, opts.PostgresDSN, opts.FenceTimeout, opts.RequireProvisioned); err != nil {
		return nil, err
	}
	db, err := openTargetDB(opts.PostgresDSN)
	if err != nil {
		return nil, err
	}
	defer db.Close()
	var entered bool
	tx, targetEpoch, err := beginFenced(ctx, db, opts.FenceTimeout, &entered)
	if err != nil {
		return nil, err
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback()
		}
	}()
	var planesOut []PlaneReceipt
	var metaRow row
	for _, p := range planes() {
		acc := newAccumulator(p.name)
		var in *inserter
		if !p.scalar {
			p := p
			in = newInserter(tx, p, opts.BatchRows, opts.BatchBytes, func(total uint64) {
				if opts.OnBatch != nil {
					opts.OnBatch(p.name, total)
				}
			})
		}
		err = src.stream(ctx, p, func(r row) error {
			acc.add(r)
			if p.scalar {
				metaRow = r
				return nil
			}
			return in.add(ctx, r)
		})
		if err == nil && in != nil {
			err = in.flush(ctx)
		}
		if err != nil {
			return nil, err
		}
		planesOut = append(planesOut, planeReceipt(p, acc))
	}
	if err = applyIdentity(ctx, tx, metaRow, src.leaseEpoch, targetEpoch); err != nil {
		return nil, err
	}
	// A frozen snapshot never changes: re-hash it after the last read and refuse
	// to publish if a single byte, its identity or its log moved.
	if err = src.verifyStable(ctx); err != nil {
		return nil, err
	}
	if err = ctx.Err(); err != nil {
		return nil, safeErr("publish the transfer", err)
	}
	if err = tx.Commit(); err != nil {
		if classifyCommit(err, entered) {
			return nil, fmt.Errorf("pgtransfer: COMMIT was refused and the import transaction rolled back; no Plug data was committed (a fresh target's schema initialization is a separate, earlier step): %w", safeErr("commit the transfer", err))
		}
		return nil, wrapKind(ErrCommitIndeterminate, "run verify against %s before any retry", RedactDSN(opts.PostgresDSN))
	}
	committed = true
	finished := opts.now().UTC()
	receipt := &Receipt{
		Format: ReceiptFormat, Operation: "transfer", Status: StatusTransferred, Committed: true,
		StartedAt: started.UTC(), FinishedAt: finished, Source: src.receipt, Planes: planesOut, Exclusions: exclusions,
		Target: TargetReceipt{
			Endpoint: RedactDSN(opts.PostgresDSN), StoreID: src.receipt.StoreID, Incarnation: src.receipt.Incarnation,
			Head: src.receipt.Head, HistoryFloor: src.receipt.HistoryFloor,
		},
	}
	return receipt, nil
}

// applyIdentity gives the target the source's store identity, head and history
// floor, and sets the lease epoch to the larger of the source's and the target's
// own, read from the lease row this transaction holds locked, so no acquire or
// release can intervene and the epoch never regresses. The lease is left
// released, so a cold stock server acquires epoch+1 immediately.
func applyIdentity(ctx context.Context, tx *sql.Tx, meta row, sourceEpoch, lockedTargetEpoch uint64) error {
	if len(meta) != 4 {
		return inconsistent("the source has no store identity row")
	}
	result, err := tx.ExecContext(ctx, `UPDATE plug_postgres.meta SET store_id=$1, incarnation=$2, head=$3, history_floor=$4 WHERE singleton`,
		string(meta[0].b), string(meta[1].b), string(meta[2].b), string(meta[3].b))
	if err != nil {
		return publishErr("publish the store identity", err)
	}
	if n, err := result.RowsAffected(); err != nil || n != 1 {
		return fmt.Errorf("pgtransfer: store identity update affected %d rows (%v)", n, err)
	}
	epoch := sourceEpoch
	if lockedTargetEpoch > epoch {
		epoch = lockedTargetEpoch
	}
	result, err = tx.ExecContext(ctx, `UPDATE plug_postgres.lease SET epoch=$1, owner='', holder='', expires='epoch' WHERE singleton`, strconv.FormatUint(epoch, 10))
	if err != nil {
		return publishErr("clear the target lease", err)
	}
	if n, err := result.RowsAffected(); err != nil || n != 1 {
		return fmt.Errorf("pgtransfer: lease update affected %d rows (%v)", n, err)
	}
	return nil
}

// walContent normalizes the log for comparison across passes: a missing log and
// an empty one are the same, since SQLite may create an empty log on open.
func walContent(s SourceReceipt) (bytes int64, sha, id string) {
	if !s.WALPresent || s.WALBytes == 0 {
		return 0, "", ""
	}
	return s.WALBytes, s.WALSHA256, s.WALFileID
}

// bindPasses proves the verification pass read the same frozen source the
// transfer pass did: the same files by identity and SHA-256, the same store
// identity, and the same source-side row counts and digests for every plane.
func bindPasses(transfer, verify *Receipt) error {
	a, b := transfer.Source, verify.Source
	aw, as, ai := walContent(a)
	bw, bs, bi := walContent(b)
	if a.SHA256 != b.SHA256 || a.Bytes != b.Bytes || a.FileID != b.FileID || aw != bw || as != bs || ai != bi ||
		a.StoreID != b.StoreID || a.Incarnation != b.Incarnation || a.Head != b.Head || a.HistoryFloor != b.HistoryFloor {
		return wrapKind(ErrSourceChanged, "the verification pass read a different source than the transfer pass")
	}
	if len(transfer.Planes) != len(verify.Planes) {
		return wrapKind(ErrSourceChanged, "the two passes read %d and %d planes", len(transfer.Planes), len(verify.Planes))
	}
	for i, p := range transfer.Planes {
		q := verify.Planes[i]
		if p.Plane != q.Plane || p.SourceRows != q.SourceRows || p.SourceDigest != q.SourceDigest {
			return wrapKind(ErrSourceChanged, "plane %s differs between the transfer and verification passes", p.Plane)
		}
	}
	return nil
}

// TransferAndVerify runs Transfer, then the independent Verify, and returns one
// receipt covering both passes. If Transfer fails before COMMIT it returns no
// receipt. If anything fails after COMMIT, the error satisfies
// errors.Is(err, ErrCommittedUnverified), and the receipt, with Committed true
// and Status "committed-unverified", records what was done: the target holds the
// transferred data and needs Verify. The two passes are bound together: they
// must have read the same source files and produced the same source-side plane
// counts and digests. The run guard is taken once, before the first inspection of
// the target, and held until the verification ends, so no other command of this
// tool can provision, import into or verify the target in between.
func TransferAndVerify(ctx context.Context, opts Options) (*Receipt, error) {
	release, err := holdTarget(ctx, opts, false)
	if err != nil {
		return nil, err
	}
	defer release()
	transferred, err := transfer(ctx, opts, true)
	if err != nil {
		return nil, err
	}
	phase := &TransferPhase{StartedAt: transferred.StartedAt, FinishedAt: transferred.FinishedAt, Source: transferred.Source, Planes: transferred.Planes}
	combined, err := verify(ctx, opts, true)
	if combined == nil {
		copied := *transferred
		combined = &copied
	}
	if err == nil {
		err = bindPasses(transferred, combined)
	}
	combined.Operation = "transfer+verify"
	combined.StartedAt = transferred.StartedAt
	combined.Committed = true
	combined.Transfer = phase
	if err != nil {
		combined.Verified = false
		combined.Status = StatusCommittedUnverified
		return combined, &committedError{cause: err}
	}
	combined.Status = StatusVerified
	return combined, nil
}
