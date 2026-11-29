package sourceindex

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"

	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// Native ID facts come from the immutable version keyspace, including deleted
// and imported records. Read only the first revision header, never the body.
func (d Dialect) NameReservation(ctx context.Context, sqlTx SQL, meta driver.Meta, at uint64, spelling string, records map[string]*driver.Record, staged map[string]driver.LockState) (driver.NameReservation, error) {
	var zero driver.NameReservation
	if spelling == "" {
		return zero, nil
	}
	ref := model.RefByID(spelling, model.Natural64(0))
	id, err := driver.EncodeLockKey(driver.LockKey{Kind: driver.LockRecord, Ref: &ref})
	if err != nil {
		return zero, err
	}
	var first *model.Revision
	b := bindings{d: d}
	column := "rev"
	if d == Postgres {
		column = "revision"
	}
	where := "key=" + b.add(d.key(id)) + " AND " + column + "<=" + b.add(d.revision(at))
	var rawRev string
	err = sqlTx.QueryRowContext(ctx, "SELECT CAST("+column+" AS TEXT) FROM "+d.table("versions")+" WHERE "+where+" ORDER BY "+column+" LIMIT 1", b.args...).Scan(&rawRev)
	if err == nil {
		value, err := strconv.ParseUint(rawRev, 10, 64)
		if err != nil {
			return zero, err
		}
		rev := model.Natural64(value)
		first = &rev
	} else if !errors.Is(err, sql.ErrNoRows) {
		return zero, err
	}
	head, err := meta.Head.Uint64()
	if err != nil {
		return zero, err
	}
	view := model.Natural64(at)
	if _, ok := records[id]; ok && first == nil {
		candidate := model.Natural64(head + 1)
		first = &candidate
	}
	encoded, err := driver.EncodeLockKey(driver.NameRegistryLock(spelling))
	if err != nil {
		return zero, err
	}
	found := false
	later := false
	var state driver.LockState
	if changed, ok := staged[encoded]; ok {
		found = true
		state = changed
		view = model.Natural64(head + 1)
	} else {
		b = bindings{d: d}
		table, col, val := "key_history", "rev", "data"
		if d == Postgres {
			table, col, val = "states", "revision", "value"
		}
		// A native snapshot restore can publish the complete portable interval
		// after its From revision. Prefer the actual historical reverse state,
		// and use the first later spelling fact only for such earlier queries.
		read := func(op, order string, cutoff uint64) error {
			b = bindings{d: d}
			where := "key=" + b.add(d.key(encoded)) + " AND " + col + op + b.add(d.revision(cutoff)) + " AND " + col + "<=" + b.add(d.revision(head))
			var raw []byte
			err := sqlTx.QueryRowContext(ctx, "SELECT "+val+" FROM "+d.table(table)+" WHERE "+where+" ORDER BY "+col+" "+order+" LIMIT 1", b.args...).Scan(&raw)
			if err == nil {
				err = json.Unmarshal(raw, &state)
			}
			return err
		}
		err = read("<=", "DESC", at)
		if errors.Is(err, sql.ErrNoRows) && at < head {
			err = read(">", "ASC", at)
			later = err == nil
		}
		found = err == nil
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return zero, err
		}
	}
	if found && (!state.Present || state.Derived == nil || state.Key.Kind != driver.LockDerived || state.Key.Derived == nil || *state.Key.Derived != driver.NameRegistryKey(spelling)) {
		return zero, fmt.Errorf("%w: invalid name registry state", driver.ErrUnsupported)
	}
	c, err := driver.VisibleName(spelling, state.Derived, first, view)
	// A reverse pointer in a later row is not evidence of the current slug
	// at this earlier revision. Forward slug facts carry the full interval.
	if later {
		c.CurrentSlug = ""
	}
	return c, err
}

func (d Dialect) ValidateNamePublication(ctx context.Context, db SQL, meta driver.Meta, h driver.ChangesetHeader, revision model.Revision, records map[string]*driver.Record, allocated map[string]bool, derived map[string]driver.LockState, checkpoints map[string]driver.Checkpoint) error {
	at, err := meta.Head.Uint64()
	if err != nil {
		return err
	}
	installed := func() (bool, error) {
		key := driver.DerivedRowKey{Table: driver.DerivedReferenceIndex, Key: driver.NameRegistryPrefix}
		lower, err := driver.EncodeLockKey(driver.LockKey{Kind: driver.LockDerived, Derived: &key})
		if err != nil {
			return false, err
		}
		// '/' is the last byte of the namespace. '0' is its exclusive upper bound.
		upper := lower[:len(lower)-1] + "0"
		table := "key_history"
		if d == Postgres {
			table = "states"
		}
		b := bindings{d: d}
		query := "SELECT EXISTS(SELECT 1 FROM " + d.table(table) + " WHERE key>=" + b.add(d.key(lower)) + " AND key<" + b.add(d.key(upper)) + ")"
		var yes bool
		err = db.QueryRowContext(ctx, query, b.args...).Scan(&yes)
		return yes, err
	}
	previous := func(name string) (driver.NameReservation, error) {
		return d.NameReservation(ctx, db, meta, at, name, nil, nil)
	}
	live := func(key string) (bool, error) {
		b := bindings{d: d}
		where := "key=" + b.add(d.key(key))
		if d == Postgres {
			where += " AND NOT deleted"
		}
		var yes bool
		err := db.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM "+d.table("records")+" WHERE "+where+")", b.args...).Scan(&yes)
		return yes, err
	}
	return driver.ValidateNamePublication(h, revision, records, allocated, derived, checkpoints, installed, previous, live)
}
