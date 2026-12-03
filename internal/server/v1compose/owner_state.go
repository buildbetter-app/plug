package v1compose

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/buildbetter-app/plugs/internal/core/publication"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// ErrOwnerTermOpen refuses profile N on a store whose owner journal records
// a term that was not closed: an owner may still be serving the store.
var ErrOwnerTermOpen = errors.New("v1compose: an owner term is open on the store; close it before composing profile N")

// ErrOwnerJournal refuses profile N on an owner journal this builder does not
// recognize (fail closed).
var ErrOwnerJournal = errors.New("v1compose: the owner journal is not readable by profile N")

// ownerJournalVersion and ownerJournalPrefix mirror the fence owner's
// journal checkpoint (internal/server/owner/journal.go). Profile N reads only
// the term and stop fields it needs, read only, and refuses any other
// version. An exported read-only journal view in the owner package would
// replace this mirror.
const (
	ownerJournalVersion = 1
	ownerJournalPrefix  = "plug.v1.owner/"
)

// ownerJournal is the subset of the owner's durable journal profile N
// needs: whether every recorded term was closed, and every durable keyed
// stop.
type ownerJournal struct {
	Version      int    `json:"version"`
	Installation string `json:"installation"`
	Terms        []struct {
		Term  uint64           `json:"term"`
		Close *json.RawMessage `json:"close"`
	} `json:"terms"`
	Stops []struct {
		StopID   string `json:"stopId"`
		Key      string `json:"key"`
		Lifetime string `json:"lifetime"`
		Term     uint64 `json:"term"`
		Sequence uint64 `json:"sequence"`
	} `json:"stops"`
}

// staticStops is a fixed keyed deny set loaded from the owner journal.
type staticStops map[publication.Key]publication.StopRecord

// Denied implements publication.StopSet.
func (s staticStops) Denied(key publication.Key) (publication.StopRecord, bool) {
	record, ok := s[key]
	return record, ok
}

// loadOwnerState reads the owner journal of installation from the store.
// It refuses when a recorded term is not closed or the journal is not
// readable, and returns every durable stop. A store that never had an owner
// has no journal and no stops.
func loadOwnerState(ctx context.Context, store driver.Store, installation string) (staticStops, error) {
	checkpoints, ok := store.(driver.CheckpointStore)
	if !ok {
		return nil, fmt.Errorf("%w: the store has no checkpoints", ErrOwnerJournal)
	}
	cp, err := checkpoints.LoadCheckpoint(ctx, ownerJournalPrefix+installation)
	if err != nil {
		return nil, err
	}
	stops := staticStops{}
	if cp.Generation == 0 {
		return stops, nil
	}
	var journal ownerJournal
	if err := json.Unmarshal(cp.Payload, &journal); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrOwnerJournal, err)
	}
	if journal.Version != ownerJournalVersion || journal.Installation != installation {
		return nil, fmt.Errorf("%w: version %d installation %q", ErrOwnerJournal, journal.Version, journal.Installation)
	}
	for _, term := range journal.Terms {
		if term.Close == nil {
			return nil, fmt.Errorf("%w (term %d)", ErrOwnerTermOpen, term.Term)
		}
	}
	for _, stop := range journal.Stops {
		record := publication.StopRecord{Key: publication.Key(stop.Key), StopID: stop.StopID, Lifetime: stop.Lifetime, Term: stop.Term, Sequence: stop.Sequence}
		if record.Key == "" || record.StopID == "" || record.Lifetime == "" || record.Term == 0 || record.Sequence == 0 {
			return nil, fmt.Errorf("%w: an incomplete stop record", ErrOwnerJournal)
		}
		stops[record.Key] = record
	}
	return stops, nil
}
