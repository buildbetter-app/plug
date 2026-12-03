// Package owner is the provisional generalized-ontology V1 I owner: a
// supervised wrapper around the fixed authzrpc composition (Authority §5,
// Storage K2/M3). It admits no dispatch until its external term is durably
// open, routes every protected response through the local publication fence,
// enforces keyed stops at authentication, commit and release, and keeps the
// local stop journal and its external floor confirmations in the Plug store.
//
// Composition (one host per engine):
//
//	o, err := owner.New(ctx, owner.Config{
//		Host:     authzrpc.Config{Store: s, Lease: l, Provider: p, Facts: f, Extensions: others},
//		Registry: floorClient, Verifier: floorVerifier,
//		Binding:  owner.Binding{Installation: "inst-1", Owner: "owner-a"},
//	})
//	term, err := o.Start(ctx)              // durable external term open first
//	srv := &http.Server{Handler: o.Handler(), ConnContext: o.ConnContext}
//	...
//	closed, err := o.Close(ctx)            // clean close binds the final floor
//
// Extensions receive the fence through authzrpc.HostBinding.Fence and bind a
// publication.CommitGate before their protected COMMIT.
package owner

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"reflect"
	"strconv"
	"sync"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/authorityfloor"
	"github.com/buildbetter-app/plugs/internal/core/publication"
	"github.com/buildbetter-app/plugs/internal/core/service"
	"github.com/buildbetter-app/plugs/internal/server/authn"
	"github.com/buildbetter-app/plugs/internal/server/authzrpc"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// Trace sources and kinds reported by the owner.
const (
	SourceOwner      = "owner"
	EventAuthRefused = "auth_refused"
	EventDispatch    = "dispatch"
	// EventRefusedNew refuses a new /rpc/v1 request or /watch/v1 stream while
	// the owner does not serve. Error is "latched" while data admission is
	// latched and "not_serving" while the term is not open; Route names the
	// route and Connection the physical connection nonce, when bound.
	EventRefusedNew = "dispatch_refused"
	EventTermOpen   = "registry_term_open"
	EventTermClose  = "registry_term_close"
	// EventIndeterminateLatched reports a /rpc/v1 result that carried an
	// unresolved indeterminate commit: the owner latched data admission and
	// answered with a typed control response instead of the result. Route
	// is "rpc", Connection the connection nonce, Stream the request nonce,
	// Method the call's method and Detail its idempotency key. The fence
	// reports the latch itself (publication.EventLatched) first, unless
	// admission was already latched.
	EventIndeterminateLatched = "indeterminate_latched"
)

var (
	// ErrNotStarted refuses operations that need an open term.
	ErrNotStarted = errors.New("owner: term is not open")
	// ErrContinuity refuses start or close when the local journal and the
	// external floor disagree; I stays closed until recovery.
	ErrContinuity = errors.New("owner: local journal and external floor disagree")
	// ErrFloorPending refuses a clean close while a stop is unconfirmed.
	ErrFloorPending = errors.New("owner: a stop is pending external floor confirmation")
	// ErrUnownedCheckpoint refuses start on a store whose ontology installed
	// or requires edge-property coverage when no installed epoch's checkpoint
	// metadata contract owns the owner journal key: the epoch's metadata does
	// not own it, a covered source has no installed epoch yet (its coverage
	// build would meet the unowned key), or the store's reader cannot read
	// the epoch definitions. Publishing an unowned checkpoint key there would
	// permanently break edge-property lookups, scope-ready selection and the
	// coverage builds; registering the owner is a B0 decision.
	ErrUnownedCheckpoint = errors.New("owner: the owner journal checkpoint key has no registered checkpoint owner on a store whose ontology installed or requires edge-property coverage; publishing it would break edge-property and scope-ready coverage (register the owner at B0 before starting I here)")
)

// Binding names the installation this owner serves. Installation and Owner
// are operator-pinned; Lineage defaults to the store's StoreID.
type Binding struct {
	Installation string
	Lineage      string
	Owner        string
}

// Hooks are trusted evidence callbacks. RPC callers cannot select them.
type Hooks struct {
	// AfterAdmission runs on the JSON-RPC route after authentication
	// admission (including the stop-set check) and request validation,
	// immediately before dispatch, outside every lock. keys are the stop
	// keys bound to the request and methods its JSON-RPC method names.
	AfterAdmission func(ctx context.Context, keys []publication.Key, methods []string)
	// Resolving (TEST-ONLY) runs when the owner has latched data admission
	// for a /rpc/v1 result that reports an unresolved indeterminate ordinary
	// commit and traced EventIndeterminateLatched, immediately before it
	// resolves the commit (drain, then reopen). ctx is the resolution's own
	// owner context: it carries the request's trace attribution
	// (publication.RequestFrom and ConnectionFrom) and no deadline; the
	// resolution budget starts when the hook returns. A test holds it to
	// observe the latched window. Production compositions leave it nil.
	Resolving func(ctx context.Context)
}

// Config is trusted composition-root state for one owner.
type Config struct {
	// Host is the fixed composition. New wraps Host.Provider with the stop
	// check, sets Host.Fence, appends the owner's identity.stop extension after
	// Host.Extensions and builds it. Host.Store and Host.Lease stay owned by
	// the caller.
	Host authzrpc.Config
	// Registry is the external term and floor registry (loopback client).
	Registry authorityfloor.API
	// Verifier checks every registry result with the operator-pinned key.
	Verifier authorityfloor.Verifier
	Binding  Binding
	// Fence bounds the local publication fence; zero values are K2 defaults.
	// Fence.Tracer is replaced by Tracer.
	Fence publication.Config
	// Tracer receives fence, store-side and floor events (optional).
	Tracer publication.Tracer
	// FloorTimeout bounds each external floor call of the floor sender, and
	// a stop request's wait for its floor confirmation.
	FloorTimeout time.Duration
	// DrainTimeout bounds the wait for admitted frames during Close.
	DrainTimeout time.Duration
	// Issuers are the trusted notice issuers by issuer ID, each with its
	// notice verification key and credential issuer namespace (fixture-only
	// in V1).
	Issuers map[string]IssuerConfig
	Hooks   Hooks
	// Clock is used for journal timestamps. Nil uses time.Now.
	Clock func() time.Time
}

// Owner is one supervised I owner instance.
type Owner struct {
	cfg      Config
	store    driver.Store
	lease    driver.ActiveLease
	fence    *publication.Fence
	comp     *authzrpc.Composition
	domain   *service.Service
	journal  *journal
	registry authorityfloor.API
	tracer   publication.Tracer

	// instance distinguishes this owner process instance: only it can resume
	// its own interrupted open (another instance with the same identity is
	// refused by the registry while the term is open).
	instance string

	mu      sync.Mutex
	term    authorityfloor.TermReceipt
	lineage string
	phase   string

	// send serializes the single floor sender (§5.4): each sender pass and
	// Recover hold it, each acquiring it within its own context. Request
	// paths never take it; they signal the sender and wait.
	send slot
	// life is the owner-lifetime context of the floor sender, sender its
	// single background sender, journalSlot the serialization of stop-path
	// journal publications, and credentials the admission provenance that
	// scopes issuer stops.
	life        lifetime
	sender      floorSender
	journalSlot slot
	credentials credentialIssuers
	// ordinary accounts for the latches of unresolved indeterminate ordinary
	// commits (resolve.go).
	ordinary ordinaryLatches

	public  http.Handler
	trusted http.Handler
}

// New builds the composition with the owner's fence, stop provider and
// extension. Dispatch is refused until Start opens the term.
func New(ctx context.Context, config Config) (*Owner, error) {
	if nilValue(config.Host.Store) || nilValue(config.Host.Lease) || nilValue(config.Host.Provider) || nilValue(config.Registry) {
		return nil, errors.New("owner: store, lease, provider and registry are required")
	}
	if config.Binding.Installation == "" || config.Binding.Owner == "" {
		return nil, errors.New("owner: installation and owner identity are required")
	}
	if config.Verifier.Registry == "" || len(config.Verifier.Key) != ed25519.PublicKeySize {
		return nil, errors.New("owner: a pinned registry verifier is required")
	}
	if config.FloorTimeout <= 0 {
		config.FloorTimeout = 2 * time.Second
	}
	if config.DrainTimeout <= 0 {
		config.DrainTimeout = 5 * time.Second
	}
	if config.Clock == nil {
		config.Clock = time.Now
	}
	issuers, err := copyIssuers(config.Issuers)
	if err != nil {
		return nil, err
	}
	config.Issuers = issuers
	// Every owner mounts a watch transport on its composition (the caller may
	// supply its own *Watch among the extensions).
	config.Host.Extensions = withOwnerWatch(config.Host)
	fenceConfig := config.Fence
	fenceConfig.Tracer = config.Tracer
	fence, err := publication.New(fenceConfig)
	if err != nil {
		return nil, err
	}
	o := &Owner{cfg: config, store: config.Host.Store, lease: config.Host.Lease, fence: fence, registry: config.Registry, tracer: config.Tracer, phase: "new", instance: publication.NewNonce()}
	// The owner-lifetime context exists from construction: the floor sender
	// runs on it, never on a request's context. Close ends it.
	_ = o.life.context()
	provider, err := NewStopProvider(config.Host.Provider, fence, config.Tracer)
	if err != nil {
		return nil, err
	}
	host := config.Host
	// After every admission, record the credential issuer the provider
	// reported under the bearer's stop key: issuer stops are scoped by it.
	// A plain provider reports no credential, so its keys belong to no
	// issuer namespace.
	host.Provider = authn.Guard(provider, authn.Guards{After: o.credentials.admitted})
	prior := host.HTTP.BeforeDispatch
	host.HTTP.BeforeDispatch = func(ctx context.Context, data []byte) context.Context {
		if prior != nil {
			if next := prior(ctx, data); next != nil {
				ctx = next
			}
		}
		return o.beforeDispatch(ctx, data)
	}
	host.Fence = fence
	host.Extensions = append(append([]authzrpc.HostExtension(nil), config.Host.Extensions...), stopExtension{owner: o})
	comp, err := authzrpc.New(ctx, host)
	if err != nil {
		return nil, err
	}
	o.comp = comp
	o.journal = newJournal(config.Host.Store, config.Host.Lease, config.Binding.Installation, config.Clock)
	o.journal.fence = fence
	o.public = o.newPublicHandler()
	o.trusted = o.newTrustedHandler()
	return o, nil
}

// Fence returns the owner's publication fence.
func (o *Owner) Fence() *publication.Fence { return o.fence }

// Composition returns the wrapped fixed composition.
func (o *Owner) Composition() *authzrpc.Composition { return o.comp }

// Handler serves the public routes: JSON-RPC, watch, health and the stop
// status control route.
func (o *Owner) Handler() http.Handler { return o.public }

// TrustedHandler serves host-only routes (issuer stop). Mount it only on a
// trusted listener.
func (o *Owner) TrustedHandler() http.Handler { return o.trusted }

// ConnContext binds a fresh connection nonce; install it as
// http.Server.ConnContext so frames are bound to their physical connection.
// Without it each request mints its own nonce and the per-connection lane
// bound applies per request (HTTPServer installs it).
func (o *Owner) ConnContext(ctx context.Context, _ net.Conn) context.Context {
	return publication.WithConnection(ctx, publication.NewNonce())
}

// HTTPServer returns an http.Server for the public routes with the owner's
// connection binding and bounded header, read and idle timeouts. Frame
// writes are bounded per frame by their admitted lifetime, so no absolute
// server write timeout cuts long watch streams.
func (o *Owner) HTTPServer() *http.Server {
	return &http.Server{
		Handler:           o.Handler(),
		ConnContext:       o.ConnContext,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
}

// Term returns the current signed term receipt and whether one is open.
func (o *Owner) Term() (authorityfloor.TermReceipt, bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.term, o.phase == "open"
}

func (o *Owner) trace(event publication.Event) {
	if o.tracer == nil {
		return
	}
	if event.Source == "" {
		event.Source = SourceOwner
	}
	o.tracer.Trace(event)
}

// Start opens the next external term, durably records the local start, loads
// the durable stops into the fence and opens dispatch, in that order. A
// second owner of the same installation is refused by the registry while a
// term is open (authorityfloor.ErrTermOpen) and stays closed.
func (o *Owner) Start(ctx context.Context) (authorityfloor.TermReceipt, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.phase == "open" {
		return o.term, nil
	}
	if o.phase != "new" {
		return authorityfloor.TermReceipt{}, ErrNotStarted
	}
	meta, err := o.store.Meta(ctx)
	if err != nil {
		return authorityfloor.TermReceipt{}, err
	}
	lineage := o.cfg.Binding.Lineage
	if lineage == "" {
		lineage = string(meta.StoreID)
	}
	if err := o.checkCheckpointOwnership(ctx, meta.Incarnation); err != nil {
		return authorityfloor.TermReceipt{}, err
	}
	local, err := o.journal.load(ctx)
	if err != nil {
		return authorityfloor.TermReceipt{}, err
	}
	if local.Lineage != "" && local.Lineage != lineage {
		return authorityfloor.TermReceipt{}, fmt.Errorf("%w: store lineage changed", ErrContinuity)
	}
	current, err := o.readFloor(ctx, lineage)
	if err != nil {
		return authorityfloor.TermReceipt{}, err
	}
	if err := local.matchFloor(o.cfg.Binding.Installation, lineage, current); err != nil {
		return authorityfloor.TermReceipt{}, err
	}
	// The registry's term history must agree with the local journal. A local
	// journal without a term (a store never started, or restored from before
	// its first start) counts as term 0. A registry behind the local term
	// (restored, recreated) is a continuity fault. A close the registry
	// sealed but the local journal lacks (a lost close response) is
	// reconciled only from the verified signed close. A registry term ahead
	// of the local term that is not open is a continuity fault: the local
	// store lost that term's writes (for example a restore from before it).
	// An open registry term goes on to the resume or ErrTermOpen path below.
	latest := local.latestTerm()
	var latestTerm uint64
	if latest != nil {
		latestTerm = latest.Term
	}
	switch registry := current.Current; {
	case registry.Term < latestTerm:
		return authorityfloor.TermReceipt{}, fmt.Errorf("%w: the registry's term %d is behind the local term %d", ErrContinuity, registry.Term, latestTerm)
	case latest != nil && registry.Term == latest.Term && registry.Status == authorityfloor.StatusClosed && latest.Close == nil:
		if registry.Sequence != latest.Sequence || registry.Chain != local.chain(o.cfg.Binding.Installation, lineage) ||
			registry.Root != authorityfloor.FloorRoot(o.cfg.Binding.Installation, local.floorEntries()) || registry.Entries != len(local.Stops) {
			return authorityfloor.TermReceipt{}, fmt.Errorf("%w: the registry's close of term %d does not bind the local final floor", ErrContinuity, registry.Term)
		}
		if err := o.journal.recordClose(ctx, registry); err != nil {
			return authorityfloor.TermReceipt{}, err
		}
	case registry.Term > latestTerm && registry.Status != authorityfloor.StatusOpen:
		return authorityfloor.TermReceipt{}, fmt.Errorf("%w: the registry's term %d is ahead of the local term %d", ErrContinuity, registry.Term, latestTerm)
	}
	predecessor := current.Current.Term
	request := authorityfloor.OpenRequest{
		Installation: o.cfg.Binding.Installation, Lineage: lineage, Incarnation: meta.Incarnation,
		Owner: o.cfg.Binding.Owner, Predecessor: predecessor,
	}
	if current.Current.Status == authorityfloor.StatusOpen {
		// Only an interrupted open of this exact owner instance and term
		// resumes (the identical operation replays its signed receipt): the
		// registry's open term carries this instance's open operation, and
		// the local journal either lacks the term (the start record never
		// landed) or holds it open under that same operation (the start
		// record landed but its publication reported an unknown outcome).
		// recordStart still refuses a record whose open receipt differs. Any
		// other open term is a live or unclean predecessor: the open below is
		// still sent so the registry's atomic check refuses it (ErrTermOpen).
		resume := request
		resume.Predecessor = predecessor - 1
		entry := local.termEntry(predecessor)
		resumable := entry == nil || entry.Close == nil && entry.Open.Operation == current.Current.Operation
		if current.Current.Owner == request.Owner && current.Current.Operation == o.openOperation(resume) && resumable {
			request = resume
		}
	}
	request.OperationID = o.openOperation(request)
	callCtx, cancel := context.WithTimeout(ctx, o.cfg.FloorTimeout)
	receipt, err := o.registry.OpenTerm(callCtx, request)
	cancel()
	o.trace(publication.Event{Kind: EventTermOpen, Term: receipt.Term, Stream: request.OperationID, Error: errorText(err)})
	if err != nil {
		return authorityfloor.TermReceipt{}, err
	}
	if err := o.cfg.Verifier.Term(receipt); err != nil {
		return authorityfloor.TermReceipt{}, err
	}
	if receipt.Status != authorityfloor.StatusOpen || receipt.Term != request.Predecessor+1 || receipt.Owner != request.Owner ||
		receipt.Installation != request.Installation || receipt.Lineage != lineage || receipt.Chain != current.Current.Chain && current.Current.Term != 0 {
		return authorityfloor.TermReceipt{}, fmt.Errorf("%w: open receipt does not match the request", ErrContinuity)
	}
	if err := o.journal.recordStart(ctx, o.fence, lineage, receipt); err != nil {
		return authorityfloor.TermReceipt{}, err
	}
	o.term, o.lineage, o.phase = receipt, lineage, "open"
	return receipt, nil
}

// Close stops admission, drains admitted frames, has the single floor sender
// confirm every pending stop (on the owner-lifetime context; ctx bounds only
// the wait), seals the term at the registry binding its final sequence, the
// journal chain digest over every floor entry, the floor root and the entry
// count (closeRequest), and records the close locally. Once the term is
// sealed it ends the owner-lifetime context and waits, within ctx, for the
// drained sender to stop: it never runs again, and no resume stays
// scheduled. A failed Close leaves the lifetime open for a retry, and the
// sender keeps resuming any unconfirmed stop with bounded backoff.
func (o *Owner) Close(ctx context.Context) (authorityfloor.TermReceipt, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.phase == "closed" {
		return o.term, nil
	}
	if o.phase != "open" && o.phase != "closing" {
		return authorityfloor.TermReceipt{}, ErrNotStarted
	}
	if o.phase == "open" {
		if err := o.fence.BeginClose(ctx); err != nil {
			return authorityfloor.TermReceipt{}, err
		}
		o.phase = "closing"
	}
	deadline := time.Now().Add(o.cfg.DrainTimeout)
	for o.fence.Stats().OutstandingFrames != 0 {
		if time.Now().After(deadline) {
			return authorityfloor.TermReceipt{}, errors.New("owner: admitted frames did not drain before close")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if err := o.flushFloor(ctx); err != nil {
		return authorityfloor.TermReceipt{}, err
	}
	local, err := o.journal.load(ctx)
	if err != nil {
		return authorityfloor.TermReceipt{}, err
	}
	if local.pending() {
		return authorityfloor.TermReceipt{}, ErrFloorPending
	}
	request, err := o.closeRequest(local)
	if err != nil {
		return authorityfloor.TermReceipt{}, err
	}
	callCtx, cancel := context.WithTimeout(ctx, o.cfg.FloorTimeout)
	receipt, err := o.registry.CloseTerm(callCtx, request)
	cancel()
	o.trace(publication.Event{Kind: EventTermClose, Term: request.Term, Sequence: request.Sequence, Stream: request.OperationID, Error: errorText(err)})
	if err != nil {
		return authorityfloor.TermReceipt{}, err
	}
	if err := o.cfg.Verifier.Term(receipt); err != nil {
		return authorityfloor.TermReceipt{}, err
	}
	if receipt.Status != authorityfloor.StatusClosed || receipt.Term != request.Term || receipt.Sequence != request.Sequence ||
		receipt.Chain != request.Chain || receipt.Root != request.Root || receipt.Entries != request.Entries {
		return authorityfloor.TermReceipt{}, fmt.Errorf("%w: close receipt does not bind the final floor", ErrContinuity)
	}
	if err := o.journal.recordClose(ctx, receipt); err != nil {
		return authorityfloor.TermReceipt{}, err
	}
	if err := o.fence.Close(ctx); err != nil {
		return authorityfloor.TermReceipt{}, err
	}
	if w := o.watchTransport(); w != nil {
		_ = w.Close()
	}
	// The sender drained above and admission is closed, so no stop can
	// commit or wait again: end the owner lifetime, which also ends any
	// scheduled resume, and let the sender stop (waiting within ctx; the
	// sealed close stands either way).
	o.life.end()
	o.awaitSenderStopped(ctx)
	o.term, o.phase = receipt, "closed"
	return receipt, nil
}

// closeRequest builds the clean close of the open term from the committed
// local journal. The request lists no floor entries, so it is the same size
// at any floor size; the registry checks each value against the floor it
// holds. It binds the term's final sequence, the floor root, the entry count
// and the journal chain digest, which it recomputes over every local entry
// from the lineage's genesis: the digest commits to every field of every
// entry in journal order, as listing the entries did. A local journal that
// is not one chain from genesis is a continuity fault and is never sent.
// The caller holds o.mu.
func (o *Owner) closeRequest(local journalState) (authorityfloor.CloseRequest, error) {
	entries := local.floorEntries()
	chain, ok := authorityfloor.JournalChain(o.cfg.Binding.Installation, o.lineage, entries)
	if !ok {
		return authorityfloor.CloseRequest{}, fmt.Errorf("%w: the local journal is not one chain from genesis", ErrContinuity)
	}
	request := authorityfloor.CloseRequest{
		Installation: o.cfg.Binding.Installation, Owner: o.cfg.Binding.Owner, Term: o.term.Term,
		Sequence: local.termSequence(o.term.Term), Chain: chain,
		Root: authorityfloor.FloorRoot(o.cfg.Binding.Installation, entries), Entries: len(entries),
	}
	request.OperationID = closeOperation(request)
	return request, nil
}

// Recover reopens data admission after an indeterminate publication (an
// owner journal publication, or an ordinary commit whose result reported an
// unknown outcome) or a floor continuity fault latched it. The operator
// calls it only after making sure no uncertain native ordinary transaction
// can still commit (for example the backend was terminated) and the floor
// was reconciled; an uncertain owner journal transaction is drained here.
//
// It holds the single floor sender from the journal read through the fence
// recovery (the same lock order as reconcile), so no floor append or
// confirmation lands between its reads. It acquires the sender within ctx:
// while a sender pass runs (each of its store steps is bounded, see
// senderStep), Recover returns ctx's error by ctx's deadline rather than
// waiting for the pass. It reads the fence's latch epoch
// first, drains the journal's native lock (so no journal publication can
// still commit), reads the durable journal back, and requires the verified
// external floor to agree with it (every floor entry equals the local stop
// at the same position; local entries beyond the floor are pending). The
// fence then reads the journal again under its exclusive side, checks the
// same agreement, and installs the durable stops before clearing the latch
// (the fence reports publication.EventLatchRecovered).
//
// A latch raised after the epoch read (an indeterminate commit, whose
// staged deny the first read may lack, or another fault) makes the fence
// refuse: Recover stays latched and returns publication.ErrLatched. Every
// continuity disagreement latches admission (fail closed) and returns
// ErrContinuity. Any other failure leaves the latch as it is. A recovered
// owner latches again on the next indeterminate publication.
func (o *Owner) Recover(ctx context.Context) error {
	o.mu.Lock()
	phase, lineage, term := o.phase, o.lineage, o.term
	o.mu.Unlock()
	if phase != "open" {
		return ErrNotStarted
	}
	if err := o.send.acquire(ctx); err != nil {
		return err
	}
	defer o.send.release()
	epoch := o.fence.LatchEpoch()
	if err := o.journal.drain(ctx); err != nil {
		return err
	}
	local, err := o.journal.load(ctx)
	if err != nil {
		return err
	}
	floor, err := o.readFloor(ctx, lineage)
	if err == nil {
		err = o.recoverable(term, local, floor)
	}
	if err != nil {
		return o.recoverFault(err)
	}
	return o.fence.RecoverFrom(ctx, epoch, func(ctx context.Context) ([]publication.StopRecord, error) {
		current, err := o.journal.load(ctx)
		if err != nil {
			return nil, err
		}
		if err := o.recoverable(term, current, floor); err != nil {
			return nil, o.recoverFault(err)
		}
		return current.stopRecords(), nil
	})
}

// recoverable reports whether the verified external floor agrees with the
// local journal for recovering term: the registry's open term is this
// owner's term, every floor entry equals the local stop at the same
// position, and every locally confirmed stop is on the floor.
func (o *Owner) recoverable(term authorityfloor.TermReceipt, local journalState, floor authorityfloor.State) error {
	if floor.Current.Term != term.Term || floor.Current.Status != authorityfloor.StatusOpen || floor.Current.Owner != o.cfg.Binding.Owner {
		return fmt.Errorf("%w: the registry's open term is not this owner's term", ErrContinuity)
	}
	if len(floor.Entries) > len(local.Stops) {
		return fmt.Errorf("%w: the floor has entries the local journal lacks", ErrContinuity)
	}
	confirmed := 0
	for _, stop := range local.Stops {
		if stop.Confirmation != nil {
			confirmed++
		}
	}
	if len(floor.Entries) < confirmed {
		return fmt.Errorf("%w: the floor lacks %d locally confirmed entries (registry rollback)", ErrContinuity, confirmed-len(floor.Entries))
	}
	for i, entry := range floor.Entries {
		if entry != local.Stops[i].floorEntry() {
			return fmt.Errorf("%w: floor entry %d differs from the local journal", ErrContinuity, i)
		}
	}
	return nil
}

// recoverFault latches admission closed when Recover found a continuity
// fault, so a recovery attempt never leaves admission open against a floor
// it refuses, and returns err.
func (o *Owner) recoverFault(err error) error {
	if errors.Is(err, ErrContinuity) {
		o.fence.Latch("recover: " + err.Error())
	}
	return err
}

// checkCheckpointOwnership refuses start, before the journal publishes
// anything, unless publishing the journal key leaves the store's
// edge-property coverage intact. On one pinned reader it classifies the
// stored ontology sources (CoveredOntologySources) and reads the scope
// policy, then checks the edge-property epoch of every covered source's
// digest and of the scope policy's ontology:
//
//   - An installed epoch whose checkpoint metadata does not own the journal
//     key is refused (ErrUnownedCheckpoint).
//   - A covered source without an installed epoch is refused: its coverage is
//     installed or required, so the coverage build would meet the unowned
//     key. A store with no scope identity seal (no policy) can still be
//     covered: an ontology publication with scope types installs an epoch
//     without one.
//   - A covered store whose reader cannot read epoch definitions is refused.
//   - With no covered source, a store without a policy, a policy without an
//     installed epoch and a reader without definitions start as before.
//
// A store that cannot be classified fails closed (ErrUnclassifiedCoverage).
// Each decision is traced as EventCheckpointOwnership with the outcome in
// Event.Method, the epoch digest in Event.Digest and, for a refusal or a
// failure, the source and reason in Event.Error.
func (o *Owner) checkCheckpointOwnership(ctx context.Context, incarnation string) error {
	if o.domain == nil {
		return errors.New("owner: the composition's domain service is not bound")
	}
	reader, err := o.store.Read(ctx, driver.View{Incarnation: incarnation})
	if err != nil {
		return err
	}
	defer reader.Close()
	covered, err := CoveredOntologySources(ctx, reader)
	if err != nil {
		return o.ownershipFailed("", err)
	}
	policy, err := o.domain.ScopePolicyAt(ctx, reader)
	if err != nil {
		return o.ownershipFailed("", fmt.Errorf("%w: %w", ErrUnclassifiedCoverage, err))
	}
	if len(covered) == 0 && policy == nil {
		o.traceOwnership(OwnershipNoScopePolicy, "", nil)
		return nil
	}
	definitions, ok := reader.(driver.EdgePropertyDefinitionReader)
	if !ok {
		if len(covered) != 0 {
			return o.refuseOwnership(covered[0].Digest, fmt.Errorf("%w: %s cannot be checked: the store's reader has no edge-property definition reader", ErrUnownedCheckpoint, covered[0]))
		}
		o.traceOwnership(OwnershipNoDefinitionReader, policy.Ontology.Digest(), nil)
		return nil
	}
	for _, source := range covered {
		if err := o.checkEpoch(ctx, definitions, source.Digest, &source); err != nil {
			return err
		}
	}
	if policy != nil && !coversDigest(covered, policy.Ontology.Digest()) {
		return o.checkEpoch(ctx, definitions, policy.Ontology.Digest(), nil)
	}
	return nil
}

// checkEpoch checks the installed edge-property epoch keyed by digest.
// source is the covered source the digest belongs to, or nil for the scope
// policy's ontology when no covered source shares its digest: then a missing
// epoch is the no_edge_property_epoch outcome, while a covered source without
// an epoch is refused.
func (o *Owner) checkEpoch(ctx context.Context, definitions driver.EdgePropertyDefinitionReader, digest string, source *CoveredSource) error {
	subject := "the scope policy's ontology (digest " + digest + ")"
	if source != nil {
		subject = source.String()
	}
	certificate, err := definitions.EdgePropertyDefinitions(ctx, digest)
	switch {
	case errors.Is(err, driver.ErrUnsupported) && source == nil:
		o.traceOwnership(OwnershipNoEpoch, digest, nil) // no edge-property epoch is installed for this ontology
		return nil
	case errors.Is(err, driver.ErrUnsupported):
		return o.refuseOwnership(digest, fmt.Errorf("%w: %s has no installed edge-property epoch; the coverage build it needs would meet the unowned journal key", ErrUnownedCheckpoint, subject))
	case err != nil:
		return o.ownershipFailed(digest, fmt.Errorf("%w: cannot read the installed edge-property epoch of %s: %w", ErrUnclassifiedCoverage, subject, err))
	}
	if _, owned := certificate.Metadata.Owner(o.journal.key()); owned {
		o.traceOwnership(OwnershipRegistered, digest, nil)
		return nil
	}
	return o.refuseOwnership(digest, fmt.Errorf("%w: the installed edge-property epoch of %s does not own %s", ErrUnownedCheckpoint, subject, o.journal.key()))
}

// Checkpoint ownership outcomes, traced as EventCheckpointOwnership with the
// outcome in Event.Method.
const (
	EventCheckpointOwnership    = "checkpoint_ownership"
	OwnershipNoScopePolicy      = "no_scope_policy"
	OwnershipNoDefinitionReader = "no_definition_reader"
	OwnershipNoEpoch            = "no_edge_property_epoch"
	OwnershipRegistered         = "registered"
	// OwnershipRefused is every refusal (ErrUnownedCheckpoint); Event.Error
	// names the source, its coverage (installed or required) and the reason.
	OwnershipRefused = "unowned_checkpoint_refused"
	// OwnershipUnclassified is a start that failed closed because the
	// coverage could not be classified (ErrUnclassifiedCoverage).
	OwnershipUnclassified = "coverage_unclassified"
)

func (o *Owner) traceOwnership(outcome, digest string, err error) {
	event := publication.Event{Kind: EventCheckpointOwnership, Method: outcome, Stream: o.journal.key(), Digest: digest}
	if err != nil {
		event.Error = err.Error()
	}
	o.trace(event)
}

// refuseOwnership traces and returns a refusal.
func (o *Owner) refuseOwnership(digest string, err error) error {
	o.traceOwnership(OwnershipRefused, digest, err)
	return err
}

// ownershipFailed traces and returns a classification failure.
func (o *Owner) ownershipFailed(digest string, err error) error {
	o.traceOwnership(OwnershipUnclassified, digest, err)
	return err
}

func (o *Owner) readFloor(ctx context.Context, lineage string) (authorityfloor.State, error) {
	callCtx, cancel := context.WithTimeout(ctx, o.cfg.FloorTimeout)
	state, err := o.registry.ReadCurrent(callCtx, o.cfg.Binding.Installation)
	cancel()
	if err != nil {
		return authorityfloor.State{}, err
	}
	if state.Installation != o.cfg.Binding.Installation {
		return authorityfloor.State{}, fmt.Errorf("%w: registry answered for another installation", ErrContinuity)
	}
	// Classify a foreign lineage before chain verification, which would
	// otherwise report it as a signature failure of the genesis link.
	if err := o.cfg.Verifier.Term(state.Current); err != nil {
		return authorityfloor.State{}, err
	}
	if state.Current.Term != 0 && state.Current.Lineage != lineage {
		return authorityfloor.State{}, fmt.Errorf("%w: registry lineage differs", ErrContinuity)
	}
	if err := o.cfg.Verifier.State(state, lineage); err != nil {
		return authorityfloor.State{}, err
	}
	return state, nil
}

// openOperation is stable for this owner instance and term, so a lost open
// response replays the identical operation, and differs between instances.
func (o *Owner) openOperation(request authorityfloor.OpenRequest) string {
	return operationID("open", request.Installation, request.Lineage, request.Incarnation, request.Owner, o.instance, strconv.FormatUint(request.Predecessor+1, 10))
}

func closeOperation(request authorityfloor.CloseRequest) string {
	return operationID("close", request.Installation, request.Owner, strconv.FormatUint(request.Term, 10), strconv.FormatUint(request.Sequence, 10), request.Chain)
}

func appendOperation(installation string, term, sequence uint64) string {
	return operationID("append", installation, strconv.FormatUint(term, 10), strconv.FormatUint(sequence, 10))
}

// operationID derives a stable operation identity so a lost response can be
// replayed with the identical request.
func operationID(kind string, parts ...string) string {
	h := sha256.New()
	_, _ = h.Write([]byte("plug.v1.owner.operation\x00" + kind))
	for _, part := range parts {
		_, _ = h.Write([]byte{0})
		_, _ = h.Write([]byte(part))
	}
	return kind + ":" + hex.EncodeToString(h.Sum(nil))[:40]
}

func errorText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func nilValue(value any) bool {
	if value == nil {
		return true
	}
	v := reflect.ValueOf(value)
	switch v.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return v.IsNil()
	default:
		return false
	}
}
