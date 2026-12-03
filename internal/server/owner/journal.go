package owner

import (
	"bytes"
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

// defaultJournalBudget bounds one owner journal publication on the owner's
// own context, from its write transaction through COMMIT, and separately
// the resolution of an unknown outcome. A caller's deadline bounds neither.
const defaultJournalBudget = 5 * time.Second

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
	// budget overrides defaultJournalBudget when positive.
	budget time.Duration
}

// publicationBudget is the owner journal budget.
func (j *journal) publicationBudget() time.Duration {
	if j.budget > 0 {
		return j.budget
	}
	return defaultJournalBudget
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
//
// The caller's context bounds only the reads before the transaction and a
// final check that the caller is still waiting with budget left. The
// transaction itself (Write, Lock, Head, StageCheckpoint and CommitNoop)
// runs on the owner's own context (publicationContext), so a caller that
// cancels or passes its deadline cannot reach the native COMMIT and turn it
// into an unknown outcome. This matches SQLite, which commits under
// context.WithoutCancel. The fence wait inside the commit stays bounded by
// the publication budget and the caller's deadline (acquireWithin), where a
// refusal is a proven rollback before COMMIT.
//
// A COMMIT that may have entered with an unknown outcome latches admission
// (the gate's Indeterminate), and mutate then resolves the outcome on a
// fresh owner context (settle): a resolved commit returns as committed, a
// resolved rollback returns ErrNotPublished, and an outcome that cannot be
// decided returns the original error with admission still latched.
func (j *journal) mutate(ctx context.Context, intent publication.CommitIntent, principal model.PrincipalRef, change func(*journalState, *publication.CommitGate) (bool, error)) (journalState, bool, error) {
	return j.mutateHolding(ctx, nil, intent, principal, change)
}

// mutateHolding is mutate for a publisher that serializes with other
// journal publishers only around its write transaction. hold, when not nil,
// is acquired within ctx after the reads before each transaction and
// released when that publication, including the resolution of an unknown
// outcome, has ended. A read that stalls therefore never holds what hold
// serializes; a publication that commits between those reads and the
// transaction makes the checkpoint CAS conflict, which retries from a fresh
// read like any other conflict.
func (j *journal) mutateHolding(ctx context.Context, hold func(context.Context) (func(), error), intent publication.CommitIntent, principal model.PrincipalRef, change func(*journalState, *publication.CommitGate) (bool, error)) (journalState, bool, error) {
	for attempt := 1; ; attempt++ {
		state, changed, err := j.mutateOnce(ctx, hold, intent, principal, change)
		if errors.Is(err, driver.ErrCheckpointConflict) && attempt < mutateAttempts && ctx.Err() == nil {
			continue
		}
		return state, changed, err
	}
}

func (j *journal) mutateOnce(caller context.Context, hold func(context.Context) (func(), error), intent publication.CommitIntent, principal model.PrincipalRef, change func(*journalState, *publication.CommitGate) (bool, error)) (journalState, bool, error) {
	if j.fence == nil {
		return journalState{}, false, errors.New("owner: the journal has no publication fence")
	}
	checkpoints, err := j.checkpoints()
	if err != nil {
		return journalState{}, false, err
	}
	lock, err := j.lock()
	if err != nil {
		return journalState{}, false, err
	}
	// The reads before the transaction run for the caller and end with it.
	ctx, release := readContext(caller)
	defer release()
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
	if hold != nil {
		release, err := hold(caller)
		if err != nil {
			return journalState{}, false, err
		}
		defer release()
	}
	// The last use of the caller's context: it must still be waiting, with
	// budget left (checked on the caller itself; the read context ends after
	// it asynchronously). From here the publication runs on the owner's own
	// context to its native outcome.
	if err := waiting(caller); err != nil {
		return journalState{}, false, err
	}
	pub, cancel := publicationContext(caller, j.publicationBudget())
	defer cancel()
	tx, err := j.store.Write(pub, j.lease)
	if err != nil {
		return journalState{}, false, err
	}
	closeTx := func() {
		_ = tx.Rollback(context.Background())
		_ = tx.Close()
	}
	defer closeTx()
	stager, okStage := tx.(driver.CheckpointWriteTx)
	committer, okCommit := tx.(driver.NoopCommitter)
	if !okStage || !okCommit {
		return journalState{}, false, fmt.Errorf("owner: transaction lacks checkpoint publication: %w", driver.ErrUnsupported)
	}
	states, err := tx.Lock(pub, []driver.LockRequest{lock})
	if err != nil {
		return journalState{}, false, err
	}
	if len(states) != 1 {
		return journalState{}, false, errors.New("owner: journal lock was not acquired")
	}
	if _, err := tx.Head(pub); err != nil {
		return journalState{}, false, err
	}
	// The CAS at the generation loaded before the transaction refuses a
	// concurrent publication with ErrCheckpointConflict at commit.
	if err := stager.StageCheckpoint(pub, j.key(), cp.Generation, body); err != nil {
		return journalState{}, false, err
	}
	commitCtx := driver.WithWorkflowScopeAuthority(pub, acquireWithin(caller, gate))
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
			// The uncertain transaction is finished before its outcome is
			// resolved.
			closeTx()
			return j.settle(caller, intent, gate, cp.Generation, body, state, err)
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

// Journal outcome resolution, traced as EventJournalResolved (Source
// SourceOwner): Method and Stream are the publication's intent, Error is
// the outcome and Detail what decided it (or why it could not be decided).
const (
	EventJournalResolved = "journal_resolved"
	// ResolvedCommitted: the publication's exact write is the current
	// journal generation.
	ResolvedCommitted = "committed"
	// ResolvedNotCommitted: the publication can no longer commit and did
	// not.
	ResolvedNotCommitted = "not_committed"
	// ResolvedUnknown: the outcome could not be decided; admission stays
	// latched.
	ResolvedUnknown = "unknown"
)

// ErrNotPublished reports a journal publication whose unknown commit
// outcome the owner resolved as not committed: nothing of it was published
// and it can no longer commit, so the request can be retried. The error
// also carries a retryable busy refusal for the wire.
var ErrNotPublished = errors.New("owner: the journal publication did not commit")

func notPublished(method string) error {
	return fmt.Errorf("%w: %w", ErrNotPublished, &model.Error{
		Message: "publication did not commit",
		Data:    model.ErrorData{Code: "busy", Hint: method + " publication did not commit; retry", Retryable: true},
	})
}

// settle resolves a publication whose COMMIT may have entered with an
// unknown outcome after its gate latched admission. On a fresh owner
// context (never the caller's) it decides the outcome (resolve). When the
// outcome is decided and this publication's Indeterminate raised the latch,
// it reopens admission over the durable stops read back under the exclusive
// side (Fence.RecoverFrom at the latch epoch the gate set). The fence
// refuses that if another latch was raised since, and a latch that was
// already raised before this publication is left for its own recovery. A
// resolved commit returns as committed with the published state, a
// resolved rollback returns ErrNotPublished, and an undecided outcome
// returns cause with admission still latched.
func (j *journal) settle(caller context.Context, intent publication.CommitIntent, gate *publication.CommitGate, expected uint64, body []byte, state journalState, cause error) (journalState, bool, error) {
	ctx, cancel := publicationContext(caller, j.publicationBudget())
	defer cancel()
	outcome, detail := j.resolve(ctx, expected, body)
	j.trace(publication.Event{Source: SourceOwner, Kind: EventJournalResolved, Method: intent.Method, Stream: intent.Request, Error: outcome, Detail: detail})
	if outcome == ResolvedUnknown {
		return journalState{}, false, cause
	}
	if epoch, raised := gate.LatchEpoch(); raised {
		// A refusal leaves admission latched; the outcome stays decided.
		_ = j.fence.RecoverFrom(ctx, epoch, func(ctx context.Context) ([]publication.StopRecord, error) {
			current, err := j.load(ctx)
			if err != nil {
				return nil, err
			}
			return current.stopRecords(), nil
		})
	}
	if outcome == ResolvedCommitted {
		return state, true, nil
	}
	return journalState{}, false, notPublished(intent.Method)
}

// resolve decides the outcome of a checkpoint CAS of body at generation
// expected whose COMMIT may have entered. It first drains the journal's
// native lock (drain), so neither the uncertain transaction nor any other
// earlier holder can still commit, then loads the checkpoint and compares
// the generation and body with the staged write (driver.CheckpointStore):
//   - generation expected+1 with exactly body: committed;
//   - generation expected: the CAS never applied and can no longer apply;
//   - generation expected+1 with another body: another publication took
//     that generation, so this CAS can no longer apply;
//   - any later generation cannot identify this attempt: unknown.
//
// A drain or load failure is unknown. Recovery never guesses a rollback.
func (j *journal) resolve(ctx context.Context, expected uint64, body []byte) (string, string) {
	checkpoints, err := j.checkpoints()
	if err != nil {
		return ResolvedUnknown, err.Error()
	}
	if err := j.drain(ctx); err != nil {
		return ResolvedUnknown, "drain the journal lock: " + err.Error()
	}
	cp, err := checkpoints.LoadCheckpoint(ctx, j.key())
	if err != nil {
		return ResolvedUnknown, "load the journal: " + err.Error()
	}
	switch {
	case cp.Generation == expected+1 && bytes.Equal(cp.Payload, body):
		return ResolvedCommitted, fmt.Sprintf("generation %d holds the staged write", cp.Generation)
	case cp.Generation == expected:
		return ResolvedNotCommitted, fmt.Sprintf("generation %d is unchanged after the drain", cp.Generation)
	case cp.Generation == expected+1:
		return ResolvedNotCommitted, fmt.Sprintf("generation %d holds another publication", cp.Generation)
	default:
		return ResolvedUnknown, fmt.Sprintf("generation %d cannot identify a write staged at %d", cp.Generation, expected)
	}
}

// drain proves that no earlier transaction that held the journal's native
// lock can still commit. It opens a write transaction and takes the
// journal lock, which waits until every earlier holder, including a
// transaction whose COMMIT outcome is unknown, has ended natively (on
// PostgreSQL the lock is a row lock held to the backend's commit or
// rollback). It then rolls back without publishing and reads nothing after
// Lock.
func (j *journal) drain(ctx context.Context) error {
	lock, err := j.lock()
	if err != nil {
		return err
	}
	tx, err := j.store.Write(ctx, j.lease)
	if err != nil {
		return err
	}
	defer func() {
		_ = tx.Rollback(context.Background())
		_ = tx.Close()
	}()
	states, err := tx.Lock(ctx, []driver.LockRequest{lock})
	if err != nil {
		return err
	}
	if len(states) != 1 {
		return errors.New("owner: journal lock was not acquired")
	}
	return nil
}

// trace reports an owner event through the fence's tracer.
func (j *journal) trace(event publication.Event) {
	if tracer := j.fence.Config().Tracer; tracer != nil {
		tracer.Trace(event)
	}
}

// waiting returns the caller's context error once it has ended or its
// deadline has passed.
func waiting(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if deadline, ok := ctx.Deadline(); ok && !time.Now().Before(deadline) {
		return context.DeadlineExceeded
	}
	return nil
}

// acquireWithin is the gate's pre-COMMIT callback. The fence wait is bounded
// by the publication budget (BeginCommit) and further capped by the
// caller's deadline, as Storage K2 caps the stop budget; the caller's
// cancellation does not reach it. A refusal there is a proven rollback: the
// driver returns before COMMIT.
func acquireWithin(caller context.Context, gate *publication.CommitGate) func(context.Context) error {
	deadline, ok := caller.Deadline()
	if !ok {
		return gate.Acquire
	}
	return func(ctx context.Context) error {
		ctx, cancel := context.WithDeadline(ctx, deadline)
		defer cancel()
		return gate.Acquire(ctx)
	}
}

// contextFor returns a fresh context that carries ctx's trace attribution
// (request and connection) and none of its other values. The journal's
// commits are the owner's own control publications: they must not inherit a
// caller's keys, pre-COMMIT callbacks (which the storage driver may compose
// outer first) or workflow bindings. Otherwise the request's fence check
// would refuse the confirmation of a self-stop, whose key the stop has just
// denied.
func contextFor(ctx context.Context) context.Context {
	base := context.Background()
	if request := publication.RequestFrom(ctx); request != "" {
		base = publication.WithRequest(base, request)
	}
	if connection := publication.ConnectionFrom(ctx); connection != "" {
		base = publication.WithConnection(base, connection)
	}
	return base
}

// readContext returns the context of the reads before a journal
// publication: it carries ctx's trace attribution only (contextFor) and
// ends with ctx (cancellation and deadline).
func readContext(ctx context.Context) (context.Context, context.CancelFunc) {
	base := contextFor(ctx)
	var cancel context.CancelFunc
	if deadline, ok := ctx.Deadline(); ok {
		base, cancel = context.WithDeadline(base, deadline)
	} else {
		base, cancel = context.WithCancel(base)
	}
	stop := context.AfterFunc(ctx, cancel)
	return base, func() {
		stop()
		cancel()
	}
}

// publicationContext returns the owner's own context for one journal
// publication or outcome resolution: it carries ctx's trace attribution
// only (contextFor) and ends after budget, never with ctx. Neither the
// caller's cancellation nor its deadline reaches the transaction or its
// COMMIT.
func publicationContext(ctx context.Context, budget time.Duration) (context.Context, context.CancelFunc) {
	return context.WithTimeout(contextFor(ctx), budget)
}

// recordStart durably records the open term and, in the same fenced
// publication, installs the durable stops and opens admission. When the
// start record is durable but the fence is still new, it opens the fence
// with a control publication over the durable stops read back: a resumed
// start of this same term finds its own record, and a start publication
// whose unknown outcome was resolved as committed did not apply its staged
// open (Indeterminate drops it). Admission stays latched if a latch was not
// recovered.
func (j *journal) recordStart(ctx context.Context, fence *publication.Fence, lineage string, receipt authorityfloor.TermReceipt) error {
	_, _, err := j.mutate(ctx, publication.CommitIntent{Control: true, Method: "owner.start", Request: receipt.Operation}, ownerPrincipal, func(state *journalState, gate *publication.CommitGate) (bool, error) {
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
	if fence.Status().Phase == publication.PhaseNew {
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
