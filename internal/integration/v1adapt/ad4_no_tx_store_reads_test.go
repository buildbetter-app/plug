package v1adapt_test

import (
	"context"
	"errors"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/buildbetter-app/plugs/internal/core/gateattest"
	"github.com/buildbetter-app/plugs/internal/core/gatestate"
	"github.com/buildbetter-app/plugs/internal/core/model"
	"github.com/buildbetter-app/plugs/internal/core/principal"
	"github.com/buildbetter-app/plugs/internal/core/publication"
	"github.com/buildbetter-app/plugs/internal/server/v1attestcompose"
	"github.com/buildbetter-app/plugs/internal/storage/driver"
)

// TestAD4NoTxStoreReads: the V1 full host is composed on a strict
// instrumented driver.Store wrapper that refuses, and records as a
// violation, any store-level call made while one of its write transactions
// is open. Composition, the owner term start, provisioning, the whole AD3
// flow (the gate.attest writer through the adapters and the obligation
// consumption by node.transition deploy) and the controls all run under it.
//
//   - surface prerequisite: the wrapper forwards the real engine
//     transaction's methods (except the offline restore and history ones)
//     and exports exactly the real store's methods;
//   - every AD3 expectation holds on this host;
//   - positive controls, through the composer's Fence adapter
//     (v1attestcompose.NewFence over the owner's fence, as Composer.Ports
//     builds it for the writer) and the owner's commit check: a baseline
//     protected write commits; a store read after Lock/Head (phase head),
//     inside the pre-COMMIT callback (phase commit) and after Lock (phase
//     lock) are each refused once;
//   - the violation list is exactly the three controls; the approval's
//     no-op commit, the ci_pass commit and the deploy commit stage exactly
//     their attestation keys, each attributed to its owner request, with
//     its planning reads recorded before its Write.
func TestAD4NoTxStoreReads(t *testing.T) {
	runCellOn(t, cellAD4, newStrictFullFixture, testAD4NoTxStoreReads)
}

var _ = registerCell(cellAD4, "the AD3 flow (public-wire gate.attest, step-up, node.transition and bead.get) on the V1 full host composed on a strict "+
	"instrumented store wrapper; local surface prerequisite and tripwire controls through the composer's Fence adapter; labelled readback of the "+
	"wrapper's call and transaction log")

// Control fixture names. The control keys live in the host-owned
// principal/ namespace, so principal.RunProtectedWrite accepts them; no
// host path reads them.
const (
	controlMethod      = "v1adapt.control"
	controlKey         = "principal/v1adapt/control"
	controlBaselineKey = "principal/v1adapt/control-baseline"
	controlLockKey     = "principal/v1adapt/control-load-after-lock"
)

// protectedPhases is the only transaction shape of a protected write:
// open, Lock, Head, then the commit.
var protectedPhases = []string{"open", "lock", "head", "commit"}

// controlRecord is one tripwire control and its evidence.
type controlRecord struct {
	Name        string    `json:"name"`
	Step        string    `json:"step"`
	Request     string    `json:"request"`
	Seq         uint64    `json:"violationSeq,omitempty"`
	Op          string    `json:"op,omitempty"`
	Phase       string    `json:"phase,omitempty"`
	Error       string    `json:"error,omitempty"`
	Transaction txRecord  `json:"transaction"`
	Key         string    `json:"key"`
	Generation  uint64    `json:"generationAfter"`
	FenceEvents []string  `json:"fenceEvents"`
	Violation   storeCall `json:"violation"`
	Note        string    `json:"note"`
}

func testAD4NoTxStoreReads(f *fixture) {
	h := f.full
	if h == nil || h.wrapper == nil {
		f.t.Fatal("AD4 needs the full host on the strict wrapper")
	}
	var controls []controlRecord
	f.t.Cleanup(func() { f.writeStoreLog(controls) })

	// Surface prerequisite, before the flow: a throwaway wrapper around the
	// same raw store, so the host wrapper's log stays the host's.
	f.local("ad4-surface", routeLocal, func(c *check) {
		report := checkSurface(f.ctx, f.t, f.engine.name, f.store, f.lease)
		f.record("surface.jsonl", object{"cell": f.cell, "engine": f.engine.name, "report": report, "ok": report.ok()})
		c.note("surface", report)
		c.expect(report.ok(), "surface prerequisite: hidden transaction methods %v, store methods only on the real store %v, only on the wrapper %v",
			report.HiddenTxMethods, report.StoreOnlyReal, report.StoreOnlyWrap)
	})
	if f.t.Failed() {
		f.t.Fatal("surface prerequisite failed; the flow does not run")
	}

	f.labelPrefix = "flow:"
	// The flow's steps are named ad4-flow-<AD3 step>, so they never share a
	// name with this cell's own steps (ad4-surface, ad4-control-*,
	// ad4-assert).
	run := f.obligationFlow("ad4-flow")
	f.labelPrefix = "controls:"
	controls = f.ad4Controls()
	f.labelPrefix = ""
	h.phase("assert")

	f.local("ad4-assert", routeReadback, func(c *check) {
		log := h.wrapper.log()
		c.note("calls", len(log.Calls))
		c.note("calls_by_op", log.CallsByOp)
		c.note("transactions", len(log.Transactions))
		// 1. The violations are exactly the three controls, in order.
		matched := len(log.Violations) == len(controls) && len(controls) == 3
		c.expect(matched, "%d violations, the three controls account for %d: %+v", len(log.Violations), len(controls), log.Violations)
		for i, v := range log.Violations {
			if i >= len(controls) {
				break
			}
			want := controls[i]
			same := v.Seq == want.Seq && v.Op == want.Op && strings.HasPrefix(v.Label, "controls:") &&
				len(v.OpenPhases) == 1 && strings.HasSuffix(v.OpenPhases[0], ":"+want.Phase)
			matched = matched && same
			c.expect(same, "violation %d (%s seq %d label %s phases %v) is not the control %s (%s seq %d phase %s)", i, v.Op, v.Seq, v.Label, v.OpenPhases, want.Name, want.Op, want.Seq, want.Phase)
		}
		for _, v := range log.Violations {
			c.expect(strings.HasPrefix(v.Label, "controls:"), "violation outside the controls: %s %s in %s (open %v, stack %v)", v.Op, v.Key, v.Label, v.OpenPhases, v.Stack)
		}
		// 2. Every transaction outside the controls committed; the protected
		// and attestation writes have the protected shape.
		byLabel := map[string][]txRecord{}
		for _, tx := range log.Transactions {
			byLabel[tx.Label] = append(byLabel[tx.Label], tx)
			if strings.HasPrefix(tx.Label, "controls:") {
				continue
			}
			c.expect(tx.Outcome == "committed" && len(tx.Phases) >= 2 && tx.Phases[0] == "open" && tx.Phases[len(tx.Phases)-1] == "commit",
				"transaction %d (%s, request %q) outcome %s phases %v, want committed", tx.ID, tx.Label, tx.Request, tx.Outcome, tx.Phases)
		}
		// 3. The flow's transactions, step by step: only the writes open one.
		sorted := func(keys ...string) []string {
			out := append([]string(nil), keys...)
			sort.Strings(out)
			return out
		}
		instanceKey, subjectKey := gateKeys(f, run.release)
		writes := map[string]struct {
			commit string
			staged []string
		}{
			"create-release": {"commit", sorted(instanceKey, subjectKey)},
			"begin":          {"commit-noop", sorted(run.challengeKey)},
			"complete":       {"commit-noop", sorted(run.challengeKey, run.authenticatorKey)},
			"approve":        {"commit-noop", sorted(run.observationKey, run.tallyKey, run.challengeKey)},
			"ci-pass":        {"commit", sorted(run.ciObservationKey, run.groupKey, run.tallyKey, run.decisionKey)},
			"deploy":         {"commit", sorted(run.consumptionKey)},
		}
		accounted := map[string]bool{}
		for name, r := range run.replies {
			label := "flow:" + run.prefix + "-" + name
			accounted[label] = true
			txs := byLabel[label]
			want, isWrite := writes[name]
			if !isWrite {
				c.expect(len(txs) == 0, "step %s opened %d write transactions, want none", name, len(txs))
				continue
			}
			if len(txs) != 1 {
				c.expect(false, "step %s opened %d write transactions, want one", name, len(txs))
				continue
			}
			tx := txs[0]
			staged := sorted(tx.Staged...)
			c.expect(tx.Request == r.nonce && r.nonce != "", "step %s: transaction attributed to request %q, want the owner request %q", name, tx.Request, r.nonce)
			c.expect(tx.Commit == want.commit && slices.Equal(staged, want.staged) && len(tx.Staged) == len(want.staged),
				"step %s: %s staging %v, want %s staging exactly %v", name, tx.Commit, tx.Staged, want.commit, want.staged)
			// The pipeline writes (create, deploy) keep their own lock and
			// head order; the protected and attestation writes have the
			// protected shape.
			if name != "create-release" && name != "deploy" {
				c.expect(slices.Equal(tx.Phases, protectedPhases), "step %s: phases %v, want %v", name, tx.Phases, protectedPhases)
			}
			if name == "approve" || name == "ci-pass" || name == "deploy" {
				// The planning reads of the same request, before its Write.
				ops := map[string]int{}
				for _, call := range log.Calls {
					if call.Request == r.nonce && call.Seq < tx.WriteSeq {
						ops[call.Op]++
					}
				}
				c.note("planning_calls_"+name, ops)
				c.expect(ops["LoadCheckpoint"] > 0 && ops["Meta"] > 0 && ops["Read"] > 0 && ops["Write"] == 0,
					"step %s: planning calls before its Write %v, want LoadCheckpoint, Meta and Read", name, ops)
			}
		}
		for label, txs := range byLabel {
			if strings.HasPrefix(label, "flow:") && !accounted[label] {
				c.expect(false, "flow label %s opened %d transactions no step accounts for", label, len(txs))
			}
		}
		c.note("transactions_by_label", byLabel)
		if matched {
			// Every violation is one of the deliberate controls above.
			h.wrapper.acknowledge(len(controls))
		}
	})
}

// gateKeys returns the sealed instance and subject index keys of g.
func gateKeys(f *fixture, g guarded) (string, string) {
	f.t.Helper()
	instanceKey, err := gatestate.InstanceKey(nodeRef(g.Gate))
	if err != nil {
		f.t.Fatal(err)
	}
	subjectKey, err := gatestate.SubjectKey(nodeRef(g.Subject))
	if err != nil {
		f.t.Fatal(err)
	}
	return instanceKey, subjectKey
}

// adapterGate turns the composer's Fence adapter (v1attestcompose.NewFence
// over the owner's fence, as Composer.Ports builds it) into a
// principal.CommitGate for the controls: Begin with the control method, the
// ticket's Acquire as the commit's pre-COMMIT callback, and the three-way
// outcome map (nil Committed, driver.Indeterminate Indeterminate, anything
// else Aborted), as the gate.attest writer uses the port.
func adapterGate(fence *v1attestcompose.Fence) principal.CommitGate {
	return func(ctx context.Context) (context.Context, func(error), error) {
		ticket, err := fence.Begin(ctx, gateattest.FenceIntent{Method: controlMethod})
		if err != nil {
			return nil, nil, err
		}
		finish := func(commitErr error) {
			_, unknown := driver.Indeterminate(commitErr)
			switch {
			case commitErr == nil:
				ticket.Committed()
			case unknown:
				ticket.Indeterminate("v1adapt control: commit outcome unknown")
			default:
				ticket.Aborted()
			}
		}
		return driver.WithWorkflowScopeAuthority(ctx, ticket.Acquire), finish, nil
	}
}

// ad4Controls runs the tripwire controls on the host's wrapper. Each
// control has its own request identity and carries the owner's commit
// check as the outer pre-COMMIT callback, as the owner binds it for a
// public request:
//
//  0. baseline: the protected write commits (the refusals below are the
//     tripwire's, not the key's, the payload's or the gate's);
//  1. head: the Stage closure calls Store.Meta after Lock and Head (where
//     ConsumeObligation, Principals.Live and Presence.Consume run);
//  2. commit: a callback inside the pre-COMMIT window, after the owner's
//     check and the real Acquire, calls LoadCheckpoint;
//  3. lock: a local writer loads a checkpoint after Lock.
func (f *fixture) ad4Controls() []controlRecord {
	f.t.Helper()
	h := f.full
	adapter, err := v1attestcompose.NewFence(h.app.Fence())
	if err != nil {
		f.t.Fatal(err)
	}
	gate := adapterGate(adapter)
	payload := []byte(`{"control":"v1adapt"}`)
	stage := func(key string) func(context.Context, map[string]driver.Checkpoint, time.Time) (map[string][]byte, error) {
		return func(context.Context, map[string]driver.Checkpoint, time.Time) (map[string][]byte, error) {
			return map[string][]byte{key: payload}, nil
		}
	}
	requestCtx := func(request string) context.Context {
		return driver.WithWorkflowScopeAuthority(publication.WithRequest(f.ctx, request), h.app.Fence().CheckCommit)
	}
	var out []controlRecord
	single := func(c *check, rec *controlRecord, calls, txs int, op, phase string) {
		_, violations, done := h.wrapper.since(calls, txs)
		if len(violations) != 1 || len(done) != 1 {
			c.expect(false, "%d violations and %d transactions, want exactly one of each: %+v %+v", len(violations), len(done), violations, done)
			return
		}
		v, tx := violations[0], done[0]
		rec.Seq, rec.Op, rec.Phase, rec.Transaction, rec.Violation = v.Seq, v.Op, phase, tx, v
		c.expect(v.Op == op && len(v.OpenTx) == 1 && v.OpenTx[0] == tx.ID && len(v.OpenPhases) == 1 && strings.HasSuffix(v.OpenPhases[0], ":"+phase) &&
			v.SameRequest && v.Request == rec.Request,
			"violation %+v, want %s inside transaction %d in phase %s of request %s", v, op, tx.ID, phase, rec.Request)
		c.expect(tx.Outcome == "rolled-back", "transaction %+v was not rolled back", tx)
		c.expect(h.wrapper.openCount() == 0, "a write transaction is still open")
	}
	// control runs one control step; a control that provokes a violation
	// is returned for the final assertion, the baseline is not.
	control := func(step, name, request, key, note string, body func(c *check, rec *controlRecord)) {
		f.local(step, routeLocal, func(c *check) {
			rec := controlRecord{Name: name, Step: step, Request: request, Key: key, Note: note}
			before := f.state()
			mark := h.record.Mark()
			body(c, &rec)
			rec.Generation = f.loadCheckpoint(key).Generation
			for _, event := range h.record.Since(mark) {
				if event.Source == publication.SourceFence && event.Stream == request {
					rec.FenceEvents = append(rec.FenceEvents, event.Kind)
				}
			}
			if rec.FenceEvents == nil {
				rec.FenceEvents = []string{}
			}
			after := f.state()
			if key != controlBaselineKey {
				c.expect(len(stateDiffs(before, after)) == 0, "the refused control changed %v", stateDiffs(before, after))
				c.expect(rec.Generation == 0, "control key generation %d, want 0", rec.Generation)
			}
			c.note("control", rec)
			f.record("controls.jsonl", object{"cell": f.cell, "engine": f.engine.name, "control": rec})
			if key != controlBaselineKey {
				out = append(out, rec)
			}
		})
	}

	control("ad4-control-baseline", "baseline: the same protected write without a store call commits", "v1adapt-control-baseline", controlBaselineKey,
		"RunProtectedWrite through the wrapper with the composer's Fence adapter and the owner's CheckCommit", func(c *check, rec *controlRecord) {
			calls, txs := h.wrapper.mark()
			_, err := principal.RunProtectedWrite(requestCtx(rec.Request), h.wrapper, f.lease, time.Now, principal.ProtectedWrite{
				Principal: principal.HostCapability, Update: []string{controlBaselineKey}, Gate: gate, Stage: stage(controlBaselineKey),
			})
			c.expect(err == nil, "baseline write: %v", err)
			_, violations, done := h.wrapper.since(calls, txs)
			c.expect(len(violations) == 0 && len(done) == 1 && done[0].Outcome == "committed" && slices.Equal(done[0].Phases, protectedPhases),
				"baseline: violations %+v transactions %+v", violations, done)
			if len(done) == 1 {
				rec.Transaction = done[0]
			}
			rec.Generation = f.loadCheckpoint(controlBaselineKey).Generation
			c.expect(rec.Generation == 1, "baseline key generation %d, want 1", rec.Generation)
			events := eventKinds(h.fenceEvents(rec.Request))
			c.expect(slices.Equal(events, []string{publication.EventCommitChecked, publication.EventCommitBegin, publication.EventCommitted}),
				"baseline fence events %v, want commit_checked, commit_begin, committed", events)
		})

	control("ad4-control-head", "a Stage closure reads Store.Meta after Lock and Head", "v1adapt-control-head", controlKey,
		"the Stage closure calls the wrapper's Meta inside the open transaction", func(c *check, rec *controlRecord) {
			calls, txs := h.wrapper.mark()
			var stageErr error
			_, err := principal.RunProtectedWrite(requestCtx(rec.Request), h.wrapper, f.lease, time.Now, principal.ProtectedWrite{
				Principal: principal.HostCapability, Update: []string{controlKey}, Gate: gate,
				Stage: func(ctx context.Context, _ map[string]driver.Checkpoint, _ time.Time) (map[string][]byte, error) {
					if _, stageErr = h.wrapper.Meta(ctx); stageErr != nil {
						return nil, stageErr
					}
					return map[string][]byte{controlKey: payload}, nil
				},
			})
			rec.Error = errorText(err)
			c.expect(errors.Is(stageErr, errTripwire) && errors.Is(err, errTripwire), "Stage call error %v, write error %v; want both refused by the tripwire", stageErr, err)
			single(c, rec, calls, txs, "Meta", "head")
			c.expect(len(h.fenceEvents(rec.Request)) == 0, "the refused write reached the fence: %v", eventKinds(h.fenceEvents(rec.Request)))
		})

	control("ad4-control-commit", "a pre-COMMIT callback reads LoadCheckpoint inside the native commit", "v1adapt-control-commit", controlKey,
		"owner CheckCommit, then the adapter ticket's Acquire, then a callback that calls the wrapper's LoadCheckpoint", func(c *check, rec *controlRecord) {
			calls, txs := h.wrapper.mark()
			var probeErr error
			probed := false
			probeGate := func(ctx context.Context) (context.Context, func(error), error) {
				commitCtx, finish, err := gate(ctx)
				if err != nil {
					return nil, nil, err
				}
				return driver.WithWorkflowScopeAuthority(commitCtx, func(ctx context.Context) error {
					probed = true
					_, probeErr = h.wrapper.LoadCheckpoint(ctx, controlKey)
					return probeErr
				}), finish, nil
			}
			_, err := principal.RunProtectedWrite(requestCtx(rec.Request), h.wrapper, f.lease, time.Now, principal.ProtectedWrite{
				Principal: principal.HostCapability, Update: []string{controlKey}, Gate: probeGate, Stage: stage(controlKey),
			})
			rec.Error = errorText(err)
			c.expect(probed && errors.Is(probeErr, errTripwire) && errors.Is(err, errTripwire), "probe ran %t error %v, write error %v; want both refused by the tripwire", probed, probeErr, err)
			_, unknown := driver.Indeterminate(err)
			c.expect(!unknown, "the refused commit reported an unknown outcome: %v", err)
			single(c, rec, calls, txs, "LoadCheckpoint", "commit")
			c.expect(slices.Equal(rec.Transaction.Phases, []string{"open", "lock", "head", "commit", "commit-error"}), "phases %v", rec.Transaction.Phases)
			events := eventKinds(h.fenceEvents(rec.Request))
			c.expect(slices.Equal(events, []string{publication.EventCommitChecked, publication.EventCommitBegin, publication.EventAborted}),
				"fence events %v, want commit_checked, commit_begin, aborted", events)
			status := h.app.Fence().Status()
			c.expect(!status.Latched && h.app.Fence().Serving(), "the refused commit latched the fence (latched %t, serving %t)", status.Latched, h.app.Fence().Serving())
		})

	control("ad4-control-lock", "a local writer loads a checkpoint after Lock", "v1adapt-control-lock", controlLockKey,
		"local writer: Meta, Write, Lock (update fact lock), LoadCheckpoint (refused); it would then Head, stage and commit through the fence", func(c *check, rec *controlRecord) {
			calls, txs := h.wrapper.mark()
			err := loadAfterLock(requestCtx(rec.Request), h.wrapper, f.lease, gate, controlLockKey, payload)
			rec.Error = errorText(err)
			c.expect(errors.Is(err, errTripwire), "write error %v, want the tripwire refusal", err)
			single(c, rec, calls, txs, "LoadCheckpoint", "lock")
			c.expect(len(h.fenceEvents(rec.Request)) == 0, "the refused write reached the fence: %v", eventKinds(h.fenceEvents(rec.Request)))
		})

	return out
}

// loadAfterLock is the old reviewed writer shape kept as a control: it
// loads the checkpoint after Lock, inside the write transaction. Under the
// strict wrapper the load is refused and the write rolls back. Were it not
// refused, its commit would still go through the fence gate.
func loadAfterLock(ctx context.Context, store driver.Store, lease driver.ActiveLease, gate principal.CommitGate, key string, payload []byte) error {
	meta, err := store.Meta(ctx)
	if err != nil {
		return err
	}
	lock, err := principal.FactLock(key, driver.LockUpdate)
	if err != nil {
		return err
	}
	tx, err := store.Write(ctx, lease)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Close() }()
	defer func() { _ = tx.Rollback(context.Background()) }()
	if _, err := tx.Lock(ctx, []driver.LockRequest{lock}); err != nil {
		return err
	}
	checkpoints, ok := store.(driver.CheckpointStore)
	if !ok {
		return driver.ErrUnsupported
	}
	cp, err := checkpoints.LoadCheckpoint(ctx, key)
	if err != nil {
		return err
	}
	if _, err := tx.Head(ctx); err != nil {
		return err
	}
	stager, okStage := tx.(driver.CheckpointWriteTx)
	committer, okCommit := tx.(driver.NoopCommitter)
	if !okStage || !okCommit {
		return driver.ErrUnsupported
	}
	if err := stager.StageCheckpoint(ctx, key, cp.Generation, payload); err != nil {
		return err
	}
	commitCtx, finish, err := gate(ctx)
	if err != nil {
		return err
	}
	_, err = committer.CommitNoop(commitCtx, driver.ChangesetHeader{Incarnation: meta.Incarnation, Kind: model.ChangesetWrite, Time: time.Now().UTC(),
		Principal: principal.HostCapability, LockKeys: []driver.LockKey{lock.Key}})
	finish(err)
	return err
}

// writeStoreLog writes the wrapper's log (store.jsonl): every store-level
// call, every transaction, every violation and a summary. It runs at
// cleanup, so a RED attempt keeps the log up to its failure.
func (f *fixture) writeStoreLog(controls []controlRecord) {
	if f.full == nil || f.full.wrapper == nil {
		return
	}
	log := f.full.wrapper.log()
	for _, call := range log.Calls {
		_ = f.sink.append("store.jsonl", object{"cell": f.cell, "engine": f.engine.name, "kind": "call", "call": call})
	}
	for _, tx := range log.Transactions {
		_ = f.sink.append("store.jsonl", object{"cell": f.cell, "engine": f.engine.name, "kind": "transaction", "transaction": tx})
	}
	for _, v := range log.Violations {
		_ = f.sink.append("store.jsonl", object{"cell": f.cell, "engine": f.engine.name, "kind": "violation", "violation": v})
	}
	seqs := []uint64{}
	for _, control := range controls {
		seqs = append(seqs, control.Seq)
	}
	_ = f.sink.append("store.jsonl", object{"cell": f.cell, "engine": f.engine.name, "kind": "summary", "strict": log.Strict, "calls": len(log.Calls),
		"calls_by_op": log.CallsByOp, "transactions": len(log.Transactions), "violations": len(log.Violations),
		"control_violation_seqs": seqs, "acknowledged": log.Acknowledged})
}
