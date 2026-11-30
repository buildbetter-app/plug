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
	// a log line or an error message.
	PostgresDSN string
	// AllowLiveSourceLease permits a source whose lease row still looks held.
	// Use it only for a snapshot taken while a server ran.
	AllowLiveSourceLease bool
	// BatchRows and BatchBytes bound one INSERT statement. Zero selects 1000 rows
	// and 8 MiB. A single larger row is still published whole.
	BatchRows  int
	BatchBytes int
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
// PostgreSQL target inside one transaction. The transaction first fences every
// concurrent checkpoint, head and lease writer, then proves the target empty,
// then publishes. Any failure, refusal or cancellation rolls back and leaves the
// target exactly as it was. The returned receipt holds source-side digests; call
// Verify for the independent target-side proof.
func Transfer(ctx context.Context, opts Options) (*Receipt, error) {
	started := opts.now()
	src, err := openSource(ctx, opts.SQLitePath, opts.AllowLiveSourceLease, started)
	if err != nil {
		return nil, err
	}
	defer src.close()
	if err = ensureSchema(ctx, opts.PostgresDSN); err != nil {
		return nil, err
	}
	db, err := openTargetDB(opts.PostgresDSN)
	if err != nil {
		return nil, err
	}
	defer db.Close()
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return nil, fmt.Errorf("pgtransfer: cannot begin the target transaction: %w", err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback()
		}
	}()
	targetEpoch, err := fenceTarget(ctx, tx)
	if err != nil {
		return nil, err
	}
	receipt := &Receipt{Format: ReceiptFormat, Operation: "transfer", StartedAt: started.UTC(), Source: src.receipt, Exclusions: exclusions}
	receipt.Target = TargetReceipt{Endpoint: RedactDSN(opts.PostgresDSN)}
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
		receipt.Planes = append(receipt.Planes, planeReceipt(p, acc))
	}
	if err = applyIdentity(ctx, tx, metaRow, src.leaseEpoch, targetEpoch); err != nil {
		return nil, err
	}
	// A frozen snapshot never changes. Refuse to publish one that did.
	if err = src.unchanged(); err != nil {
		return nil, err
	}
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	if err = tx.Commit(); err != nil {
		if sqlState(err) != "" {
			return nil, fmt.Errorf("pgtransfer: the target refused the transfer and is unchanged: %w", err)
		}
		return nil, wrapKind(ErrCommitIndeterminate, "run verify against %s", RedactDSN(opts.PostgresDSN))
	}
	committed = true
	receipt.FinishedAt = opts.now().UTC()
	receipt.Target.StoreID, receipt.Target.Incarnation = src.receipt.StoreID, src.receipt.Incarnation
	receipt.Target.Head, receipt.Target.HistoryFloor = src.receipt.Head, src.receipt.HistoryFloor
	return receipt, nil
}

// applyIdentity gives the target the source's store identity, head and history
// floor, and advances the lease epoch so it never regresses. The lease is left
// released, so a cold stock server acquires epoch+1 immediately.
func applyIdentity(ctx context.Context, tx *sql.Tx, meta row, sourceEpoch, targetEpoch uint64) error {
	if len(meta) != 4 {
		return inconsistent("the source has no store identity row")
	}
	result, err := tx.ExecContext(ctx, `UPDATE plug_postgres.meta SET store_id=$1, incarnation=$2, head=$3, history_floor=$4 WHERE singleton`,
		string(meta[0].b), string(meta[1].b), string(meta[2].b), string(meta[3].b))
	if err != nil {
		return fmt.Errorf("pgtransfer: cannot publish the store identity: %w", err)
	}
	if n, err := result.RowsAffected(); err != nil || n != 1 {
		return fmt.Errorf("pgtransfer: store identity update affected %d rows (%v)", n, err)
	}
	epoch := sourceEpoch
	if targetEpoch > epoch {
		epoch = targetEpoch
	}
	result, err = tx.ExecContext(ctx, `UPDATE plug_postgres.lease SET epoch=$1, owner='', holder='', expires='epoch' WHERE singleton AND (owner='' OR expires<=clock_timestamp())`,
		strconv.FormatUint(epoch, 10))
	if err != nil {
		return fmt.Errorf("pgtransfer: cannot clear the target lease: %w", err)
	}
	if n, err := result.RowsAffected(); err != nil || n != 1 {
		return wrapKind(ErrTargetNotEmpty, "a server took the lease during the transfer")
	}
	return nil
}

// TransferAndVerify runs Transfer, then the independent Verify, and returns one
// receipt covering both.
func TransferAndVerify(ctx context.Context, opts Options) (*Receipt, error) {
	transferred, err := Transfer(ctx, opts)
	if err != nil {
		return nil, err
	}
	verified, err := Verify(ctx, opts)
	if err != nil {
		return verified, err
	}
	verified.Operation = "transfer+verify"
	verified.StartedAt = transferred.StartedAt
	return verified, nil
}
