package owner

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/authorityfloor"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/publication"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// recordKind prefixes the owner journal's host-owned checkpoint key. No
// ordinary node writer stages checkpoint keys in this namespace.
const recordKind = "plug.v1.owner"

// journalVersion is the journal body schema version.
const journalVersion = 1

// ownerPrincipal is the host system identity for the owner's own bounded
// metadata path (term start, floor confirmation, term close). It has exactly
// that capability and is never used for a caller's write.
var ownerPrincipal = model.PrincipalRef{Kind: "system", ID: "plug-v1-owner"}

// journal is the owner's durable local term, stop, outbox and confirmation
// state, kept in one host-owned checkpoint of the Plug store. Every mutation
// is a native checkpoint CAS published under the owner's publication fence.
type journal struct {
	store        driver.Store
	lease        driver.ActiveLease
	installation string
	now          func() time.Time
	// fence is latched when a publication cannot be proven fenced.
	fence *publication.Fence
}

func newJournal(store driver.Store, lease driver.ActiveLease, installation string, now func() time.Time) *journal {
	return &journal{store: store, lease: lease, installation: installation, now: now}
}

// journalState is the decoded journal record.
type journalState struct {
	Version      int         `json:"version"`
	Installation string      `json:"installation"`
	Lineage      string      `json:"lineage"`
	Terms        []termEntry `json:"terms"`
	Stops        []stopEntry `json:"stops"`
}

type termEntry struct {
	Term        uint64                      `json:"term"`
	Owner       string                      `json:"owner"`
	Incarnation string                      `json:"incarnation"`
	Open        authorityfloor.TermReceipt  `json:"open"`
	StartedAt   time.Time                   `json:"startedAt"`
	Sequence    uint64                      `json:"sequence"`
	Close       *authorityfloor.TermReceipt `json:"close,omitempty"`
	ClosedAt    *time.Time                  `json:"closedAt,omitempty"`
}

// stopEntry is one durable keyed deny plus its outbox payload and, once
// confirmed, the verified signed floor receipt. Bearer material is never
// stored: Key is a one-way stop key and StatusVerifier is a digest.
type stopEntry struct {
	StopID         string                        `json:"stopId"`
	Key            string                        `json:"key"`
	Lifetime       string                        `json:"lifetime"`
	Term           uint64                        `json:"term"`
	Sequence       uint64                        `json:"sequence"`
	Class          string                        `json:"class"`
	RequestID      string                        `json:"requestId"`
	RequestDigest  string                        `json:"requestDigest"`
	StatusVerifier string                        `json:"statusVerifier,omitempty"`
	Initiator      *model.PrincipalRef           `json:"initiator,omitempty"`
	Issuer         string                        `json:"issuer,omitempty"`
	Receipt        string                        `json:"receipt"`
	Previous       string                        `json:"previous"`
	Chain          string                        `json:"chain"`
	CommittedAt    time.Time                     `json:"committedAt"`
	Confirmation   *authorityfloor.AppendReceipt `json:"confirmation,omitempty"`
	ConfirmedAt    *time.Time                    `json:"confirmedAt,omitempty"`
}

func (s stopEntry) floorEntry() authorityfloor.FloorEntry {
	return authorityfloor.FloorEntry{Term: s.Term, Sequence: s.Sequence, StopID: s.StopID, Key: s.Key, Lifetime: s.Lifetime, Receipt: s.Receipt, Previous: s.Previous, Chain: s.Chain}
}

func (s stopEntry) record() publication.StopRecord {
	return publication.StopRecord{Key: publication.Key(s.Key), StopID: s.StopID, Lifetime: s.Lifetime, Term: s.Term, Sequence: s.Sequence}
}

func (st journalState) hasTerm(term uint64) bool {
	for _, entry := range st.Terms {
		if entry.Term == term {
			return true
		}
	}
	return false
}

func (st *journalState) termEntry(term uint64) *termEntry {
	for i := range st.Terms {
		if st.Terms[i].Term == term {
			return &st.Terms[i]
		}
	}
	return nil
}

// latestTerm returns the highest recorded term, or nil.
func (st journalState) latestTerm() *termEntry {
	var latest *termEntry
	for i := range st.Terms {
		if latest == nil || st.Terms[i].Term > latest.Term {
			latest = &st.Terms[i]
		}
	}
	return latest
}

func (st journalState) termSequence(term uint64) uint64 {
	for _, entry := range st.Terms {
		if entry.Term == term {
			return entry.Sequence
		}
	}
	return 0
}

func (st journalState) stopRecords() []publication.StopRecord {
	out := make([]publication.StopRecord, 0, len(st.Stops))
	for _, stop := range st.Stops {
		out = append(out, stop.record())
	}
	return out
}

func (st journalState) floorEntries() []authorityfloor.FloorEntry {
	out := make([]authorityfloor.FloorEntry, 0, len(st.Stops))
	for _, stop := range st.Stops {
		out = append(out, stop.floorEntry())
	}
	return out
}

func (st journalState) pending() bool {
	for _, stop := range st.Stops {
		if stop.Confirmation == nil {
			return true
		}
	}
	return false
}

// chain returns the journal chain digest after the last local entry, or the
// installation genesis when no stop exists.
func (st journalState) chain(installation, lineage string) string {
	if len(st.Stops) == 0 {
		return authorityfloor.Genesis(installation, lineage)
	}
	return st.Stops[len(st.Stops)-1].Chain
}

func (st journalState) stopByKey(key string) (stopEntry, bool) {
	for _, stop := range st.Stops {
		if stop.Key == key {
			return stop, true
		}
	}
	return stopEntry{}, false
}

func (st journalState) stopByRequest(requestID string) (stopEntry, bool) {
	for _, stop := range st.Stops {
		if stop.RequestID == requestID {
			return stop, true
		}
	}
	return stopEntry{}, false
}

// matchFloor requires the verified external floor to equal the local journal
// exactly (same entries, order and chain). It is checked at start, when the
// previous term must be cleanly closed and every local stop confirmed.
func (st journalState) matchFloor(installation, lineage string, floor authorityfloor.State) error {
	if len(floor.Entries) != len(st.Stops) {
		return fmt.Errorf("%w: external floor has %d entries, local journal has %d", ErrContinuity, len(floor.Entries), len(st.Stops))
	}
	for i, stop := range st.Stops {
		if stop.Confirmation == nil {
			return fmt.Errorf("%w: local stop %s is unconfirmed at start", ErrContinuity, stop.StopID)
		}
		if floor.Entries[i] != stop.floorEntry() {
			return fmt.Errorf("%w: floor entry %d differs", ErrContinuity, i)
		}
	}
	if floor.Current.Term != 0 && floor.Current.Chain != st.chain(installation, lineage) {
		return fmt.Errorf("%w: chain digest differs", ErrContinuity)
	}
	return nil
}

// key is the host-owned checkpoint key of this installation's journal. The
// journal lives in the checkpoint plane: it never advances the graph head and
// never appears in changesets, history or events, so ordinary readers and
// event materialization are unaffected.
func (j *journal) key() string { return recordKind + "/" + j.installation }

func (j *journal) lock() (driver.LockRequest, error) {
	fact, err := driver.NewReadFact(j.key())
	if err != nil {
		return driver.LockRequest{}, err
	}
	return driver.LockRequest{Key: driver.LockKey{Kind: driver.LockReadFact, Fact: fact}, Mode: driver.LockUpdate}, nil
}

func (j *journal) checkpoints() (driver.CheckpointStore, error) {
	checkpoints, ok := j.store.(driver.CheckpointStore)
	if !ok {
		return nil, fmt.Errorf("owner: the journal needs a checkpoint store: %w", driver.ErrUnsupported)
	}
	return checkpoints, nil
}

func (j *journal) decode(cp driver.Checkpoint) (journalState, error) {
	if cp.Generation == 0 || len(cp.Payload) == 0 {
		return journalState{Version: journalVersion, Installation: j.installation}, nil
	}
	var state journalState
	if err := json.Unmarshal(cp.Payload, &state); err != nil {
		return journalState{}, fmt.Errorf("owner: journal checkpoint: %w", err)
	}
	if state.Version != journalVersion || state.Installation != j.installation {
		return journalState{}, fmt.Errorf("owner: journal checkpoint does not match installation %s", j.installation)
	}
	return state, nil
}

// load reads the committed journal. It opens no transaction.
func (j *journal) load(ctx context.Context) (journalState, error) {
	state, _, err := j.loadGeneration(ctx)
	return state, err
}

func (j *journal) loadGeneration(ctx context.Context) (journalState, uint64, error) {
	checkpoints, err := j.checkpoints()
	if err != nil {
		return journalState{}, 0, err
	}
	cp, err := checkpoints.LoadCheckpoint(ctx, j.key())
	if err != nil {
		return journalState{}, 0, err
	}
	state, err := j.decode(cp)
	return state, cp.Generation, err
}

// mutateAttempts bounds the optimistic CAS retries of one journal mutation.
const mutateAttempts = 8

// mutate applies change to the committed journal and publishes the result
// as a checkpoint CAS with CommitNoop, with a fresh commit gate (built from
// intent) bound as the native pre-COMMIT callback. It follows the V1 rule
// that a write transaction performs no store or pool read after Lock/Head:
// the journal is loaded (with its generation) before the transaction opens,
// change runs on that snapshot, and the transaction only locks, takes Head,
// stages the CAS at the loaded generation and commits. A CAS conflict (a
// concurrent journal writer) retries from the load within mutateAttempts.
// When change reports no change no transaction is opened at all.
func (j *journal) mutate(ctx context.Context, intent publication.CommitIntent, principal model.PrincipalRef, change func(*journalState, *publication.CommitGate) (bool, error)) (journalState, bool, error) {
	for attempt := 1; ; attempt++ {
		state, changed, err := j.mutateOnce(ctx, intent, principal, change)
		if errors.Is(err, driver.ErrCheckpointConflict) && attempt < mutateAttempts && ctx.Err() == nil {
			continue
		}
		return state, changed, err
	}
}

func (j *journal) mutateOnce(ctx context.Context, intent publication.CommitIntent, principal model.PrincipalRef, change func(*journalState, *publication.CommitGate) (bool, error)) (journalState, bool, error) {
	if j.fence == nil {
		return journalState{}, false, errors.New("owner: the journal has no publication fence")
	}
	ctx, release := publicationContext(ctx)
	defer release()
	checkpoints, err := j.checkpoints()
	if err != nil {
		return journalState{}, false, err
	}
	lock, err := j.lock()
	if err != nil {
		return journalState{}, false, err
	}
	meta, err := j.store.Meta(ctx)
	if err != nil {
		return journalState{}, false, err
	}
	// Read before the transaction: no pool read happens after Lock/Head.
	cp, err := checkpoints.LoadCheckpoint(ctx, j.key())
	if err != nil {
		return journalState{}, false, err
	}
	state, err := j.decode(cp)
	if err != nil {
		return journalState{}, false, err
	}
	gate := j.fence.Gate(intent)
	changed, err := change(&state, gate)
	if err != nil || !changed {
		return state, false, err
	}
	body, err := json.Marshal(state)
	if err != nil {
		return journalState{}, false, err
	}
	tx, err := j.store.Write(ctx, j.lease)
	if err != nil {
		return journalState{}, false, err
	}
	defer func() { _ = tx.Close() }()
	defer func() { _ = tx.Rollback(context.Background()) }()
	stager, okStage := tx.(driver.CheckpointWriteTx)
	committer, okCommit := tx.(driver.NoopCommitter)
	if !okStage || !okCommit {
		return journalState{}, false, fmt.Errorf("owner: transaction lacks checkpoint publication: %w", driver.ErrUnsupported)
	}
	states, err := tx.Lock(ctx, []driver.LockRequest{lock})
	if err != nil {
		return journalState{}, false, err
	}
	if len(states) != 1 {
		return journalState{}, false, errors.New("owner: journal lock was not acquired")
	}
	if _, err := tx.Head(ctx); err != nil {
		return journalState{}, false, err
	}
	// The CAS at the generation loaded before the transaction refuses a
	// concurrent publication with ErrCheckpointConflict at commit.
	if err := stager.StageCheckpoint(ctx, j.key(), cp.Generation, body); err != nil {
		return journalState{}, false, err
	}
	commitCtx := driver.WithWorkflowScopeAuthority(ctx, gate.Acquire)
	_, err = committer.CommitNoop(commitCtx, driver.ChangesetHeader{
		Incarnation: meta.Incarnation, Kind: model.ChangesetWrite, Time: j.now().UTC(),
		Principal: principal, LockKeys: []driver.LockKey{lock.Key},
	})
	switch {
	case err == nil && gate.Ticket() == nil:
		// The driver published without running the fenced pre-COMMIT
		// callback. The local fact view cannot be proven current: latch data
		// admission closed (fail closed) until the owner recovers.
		j.latch("journal publication bypassed the fence")
		return state, true, errors.New("owner: journal publication bypassed the fence")
	case err == nil:
		gate.Committed()
		return state, true, nil
	default:
		_, unknown := driver.Indeterminate(err)
		switch {
		case unknown && gate.Ticket() == nil:
			// The outcome is unknown and the fenced pre-COMMIT callback never
			// ran, so the publication may have committed outside the fence:
			// latch, as for a proven bypass.
			j.latch("journal publication outcome unknown outside the fence")
		case unknown:
			gate.Indeterminate("journal publication outcome unknown")
		default:
			gate.Aborted()
		}
		return journalState{}, false, err
	}
}

// latch closes data admission (fail closed) at once, until the owner
// recovers.
func (j *journal) latch(reason string) {
	j.fence.Latch(reason)
}

// publicationContext returns the context of one journal publication. It ends
// with ctx (cancellation and deadline) and keeps ctx's trace attribution
// (request and connection), but carries none of ctx's other values. The
// journal's commits are the owner's own control publications: they must not
// inherit a caller's keys, pre-COMMIT callbacks (which the storage driver may
// compose outer first) or workflow bindings. Otherwise the request's fence
// check would refuse the confirmation of a self-stop, whose key the stop has
// just denied.
func publicationContext(ctx context.Context) (context.Context, context.CancelFunc) {
	base := context.Background()
	var cancel context.CancelFunc
	if deadline, ok := ctx.Deadline(); ok {
		base, cancel = context.WithDeadline(base, deadline)
	} else {
		base, cancel = context.WithCancel(base)
	}
	stop := context.AfterFunc(ctx, cancel)
	if request := publication.RequestFrom(ctx); request != "" {
		base = publication.WithRequest(base, request)
	}
	if connection := publication.ConnectionFrom(ctx); connection != "" {
		base = publication.WithConnection(base, connection)
	}
	return base, func() {
		stop()
		cancel()
	}
}

// recordStart durably records the open term and, in the same fenced
// publication, installs the durable stops and opens admission.
func (j *journal) recordStart(ctx context.Context, fence *publication.Fence, lineage string, receipt authorityfloor.TermReceipt) error {
	_, changed, err := j.mutate(ctx, publication.CommitIntent{Control: true, Method: "owner.start", Request: receipt.Operation}, ownerPrincipal, func(state *journalState, gate *publication.CommitGate) (bool, error) {
		if state.Lineage == "" {
			state.Lineage = lineage
		}
		if existing := state.termEntry(receipt.Term); existing != nil {
			// Only an interrupted start of this exact open may find its own
			// record; any other record of this term number is a continuity
			// fault (for example a registry that reissued the number).
			if existing.Close != nil || existing.Open != receipt {
				return false, fmt.Errorf("%w: term %d is already recorded with another open", ErrContinuity, receipt.Term)
			}
			return false, nil
		}
		if latest := state.latestTerm(); latest != nil && (latest.Term >= receipt.Term || latest.Close == nil) {
			return false, fmt.Errorf("%w: term %d does not follow the recorded term %d", ErrContinuity, receipt.Term, latest.Term)
		}
		state.Terms = append(state.Terms, termEntry{Term: receipt.Term, Owner: receipt.Owner, Incarnation: receipt.Incarnation, Open: receipt, StartedAt: j.now().UTC()})
		if err := gate.Open(receipt.Term, state.stopRecords()); err != nil {
			return false, err
		}
		return true, nil
	})
	if err != nil {
		return err
	}
	if !changed {
		// The start record already exists (an interrupted start of this same
		// term): open the fence with a control publication over the durable
		// stops read back now.
		state, err := j.load(ctx)
		if err != nil {
			return err
		}
		ticket, err := fence.BeginCommit(ctx, publication.CommitIntent{Control: true, Method: "owner.start"})
		if err != nil {
			return err
		}
		if err := ticket.Open(receipt.Term, state.stopRecords()); err != nil {
			ticket.Aborted()
			return err
		}
		ticket.Committed()
	}
	return nil
}

// recordClose durably records the signed clean-close seal.
func (j *journal) recordClose(ctx context.Context, receipt authorityfloor.TermReceipt) error {
	_, _, err := j.mutate(ctx, publication.CommitIntent{Control: true, Method: "owner.close", Request: receipt.Operation}, ownerPrincipal, func(state *journalState, _ *publication.CommitGate) (bool, error) {
		term := state.termEntry(receipt.Term)
		if term == nil {
			return false, fmt.Errorf("%w: close for unknown term %d", ErrContinuity, receipt.Term)
		}
		if term.Close != nil {
			return false, nil
		}
		closed := receipt
		at := j.now().UTC()
		term.Close, term.ClosedAt = &closed, &at
		return true, nil
	})
	return err
}

// receiptDigest binds a local stop receipt without any bearer material.
func receiptDigest(installation string, stop stopEntry) string {
	h := sha256.New()
	for _, part := range []string{"plug.v1.owner.stop-receipt", installation, stop.StopID, stop.Key, stop.Lifetime,
		strconv.FormatUint(stop.Term, 10), strconv.FormatUint(stop.Sequence, 10), stop.Class, stop.RequestDigest} {
		_, _ = h.Write([]byte(part))
		_, _ = h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}
