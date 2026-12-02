"""Synthetic authority discriminators. No deployed service or cryptography is exercised."""
from copy import deepcopy
from dataclasses import asdict, dataclass, replace
from hashlib import sha256
from itertools import product
from pathlib import Path
import json
import sys


def digest(*values):
    return sha256(json.dumps(values, separators=(",", ":")).encode()).hexdigest()


@dataclass(frozen=True)
class Stop:
    term: int
    seq: int
    key: str
    lifetime: int
    request: str
    previous: str

    @property
    def hash(self):
        return digest(self.term, self.seq, self.key, self.lifetime, self.request, self.previous)


@dataclass(frozen=True)
class FloorReceipt:
    entry: Stop
    published_hash: str

    @property
    def commitment(self):
        return digest("floor-append", self.entry.hash, self.published_hash)


@dataclass(frozen=True)
class Journal:
    term: int
    anchor: str
    entries: tuple = ()
    confirmed: int = 0
    receipts: tuple = ()

    def stop(self, key, request, lifetime=1):
        for entry in self.entries:
            if entry.request == request:
                if (key, lifetime) != (entry.key, entry.lifetime):
                    raise ValueError("conflicting request")
                return self, entry
        for entry in self.entries:
            if (key, lifetime) == (entry.key, entry.lifetime):
                return self, entry
        previous = self.entries[-1].hash if self.entries else self.anchor
        entry = Stop(self.term, len(self.entries) + 1, key, lifetime, request, previous)
        return replace(self, entries=self.entries + (entry,)), entry

    def confirm(self, receipt):
        if not isinstance(receipt, FloorReceipt):
            raise ValueError("missing external result")
        entry = receipt.entry
        if (entry not in self.entries or entry.seq > self.confirmed + 1
                or receipt.published_hash != entry.hash):
            raise ValueError("unmatched confirmation")
        if entry.seq <= self.confirmed:
            return self
        return replace(self, confirmed=entry.seq, receipts=self.receipts + (receipt,))

    def confirmed_receipt(self, entry):
        if entry not in self.entries or entry.seq > self.confirmed:
            raise ValueError("floor denial confirmation pending")
        return self.receipts[entry.seq - 1]

    def status(self, entry):
        assert entry in self.entries
        return "acknowledged" if entry.seq <= self.confirmed else "stop_effective_floor_pending"

    def active(self, key, lifetime=1):
        return all((entry.key, entry.lifetime) != (key, lifetime) for entry in self.entries)


@dataclass(frozen=True)
class StartProof:
    storage_anchor: str
    predecessor_egress_fenced: bool
    predecessor_writer_fenced: bool
    current_timeline_verified: bool
    local_source_includes_all_writes: bool

    def permits_restart(self, expected_anchor):
        return (self.storage_anchor == expected_anchor and self.predecessor_egress_fenced
                and self.predecessor_writer_fenced and self.current_timeline_verified
                and self.local_source_includes_all_writes)


@dataclass(frozen=True)
class Floor:
    term: int
    publisher: int
    anchor: str
    storage_anchor: str
    entries: tuple = ()
    open: bool = True
    fenced: bool = False
    close_seal: str = ""

    @property
    def chain(self):
        return self.entries[-1].hash if self.entries else self.anchor

    @property
    def entry_root(self):
        return digest(self.anchor, sorted((e.key, e.lifetime) for e in self.entries))

    def append(self, entry, publisher, reachable=True):
        if not reachable:
            raise TimeoutError("floor unavailable")
        if not self.open or self.publisher != publisher or self.term != entry.term:
            raise ValueError("stale publisher")
        if 0 < entry.seq <= len(self.entries):
            if self.entries[entry.seq - 1] == entry:
                return self, FloorReceipt(entry, entry.hash)
            raise ValueError("conflicting entry")
        if entry.seq != len(self.entries) + 1 or entry.previous != self.chain:
            raise ValueError("wrong sequence or predecessor")
        next_floor = replace(self, entries=self.entries + (entry,))
        return next_floor, FloorReceipt(entry, next_floor.chain)

    def coherent(self, journal):
        return (journal.term == self.term and journal.anchor == self.anchor
                and journal.confirmed <= len(self.entries)
                and self.entries == journal.entries[:len(self.entries)])

    def claim_repair(self, journal, proof):
        if not self.open or not proof.permits_restart(self.storage_anchor) or not self.coherent(journal):
            raise ValueError("unproved continuity")
        return replace(self, publisher=self.publisher + 1, fenced=True)

    def close(self, journal, final_seq, chain, entry_root, source_commitment):
        seal = digest(self.term, final_seq, chain, entry_root, source_commitment)
        if not self.open and seal == self.close_seal:
            return self
        if (not self.open or not self.fenced or not self.coherent(journal)
                or final_seq != len(self.entries)
                or final_seq != len(journal.entries) or final_seq != journal.confirmed
                or chain != self.chain or entry_root != self.entry_root):
            raise ValueError("unproved close")
        return replace(self, open=False, close_seal=seal)

    def permits_open_from_checkpoint(self, source_commitment):
        checkpoint = digest(self.term, len(self.entries), self.chain, self.entry_root, source_commitment)
        return not self.open and self.close_seal == checkpoint


@dataclass(frozen=True)
class LocalStart:
    term: int
    publisher: int
    registry_anchor: str
    storage_anchor: str

    def serves(self, floor):
        binding = (self.term, self.publisher, self.registry_anchor, self.storage_anchor)
        registered = (floor.term, floor.publisher, floor.anchor, floor.storage_anchor)
        return floor.open and not floor.fenced and binding == registered


@dataclass(frozen=True)
class Frame:
    key: str
    term: int
    admitted: bool = False

    def admit(self, journal):
        if self.term != journal.term or not journal.active(self.key):
            return None
        return replace(self, admitted=True)

    def drains(self, live_term):
        return self.admitted and self.term == live_term


def rejects(error, operation, *args, **kwargs):
    try:
        operation(*args, **kwargs)
    except error:
        return
    raise AssertionError(f"{operation.__name__} unexpectedly accepted")


def floor_cases():
    floor = Floor(1, 10, "adopted", "live-store")
    start = Journal(floor.term, floor.anchor)
    old_floor = floor
    local_start = LocalStart(1, 10, "adopted", "live-store")
    assert local_start.serves(floor)
    assert not local_start.serves(replace(floor, open=False))
    assert not replace(local_start, storage_anchor="copied-store").serves(floor)
    assert not replace(local_start, term=0).serves(floor)
    before = Frame("alice-session", floor.term)
    admitted = before.admit(start)
    assert admitted.drains(floor.term)

    # Before local commit, no denial and no queued append. After it, the release
    # and writer checks both use changed local facts even while the floor is old.
    assert before.admit(start) and start.active("alice-session") and not old_floor.entries
    local, first = start.stop("alice-session", "logout-1")
    assert before.admit(local) is None and not local.active("alice-session")
    assert admitted.drains(floor.term) and not admitted.drains(floor.term + 1)
    unrelated = Frame("bob-session", floor.term)
    assert unrelated.admit(local)
    assert local.status(first) == "stop_effective_floor_pending" and not floor.entries
    rejects(ValueError, local.confirm, first)
    rejects(ValueError, local.confirm, FloorReceipt(first, "wrong-digest"))

    # A second stop commits while the first append is down. The floor cannot
    # receive the later entry before the earlier one.
    rejects(TimeoutError, floor.append, first, 10, reachable=False)
    local, second = local.stop("alice-key", "issuer-2")
    assert not local.active("alice-key") and unrelated.admit(local)
    assert local.stop("alice-session", "logout-1") == (local, first)
    assert local.stop("alice-session", "another-authorized-logout") == (local, first)
    rejects(ValueError, local.stop, "alice-key", "logout-1")
    rejects(ValueError, floor.append, second, 10)

    # A dirty term plus matching old floor and fresh lease still proves nothing
    # about a backup. Both egress and write fencing are required even on live storage.
    proof = StartProof("live-store", True, True, True, True)
    assert old_floor.coherent(start)
    rejects(ValueError, old_floor.claim_repair, start, replace(proof, current_timeline_verified=False))
    rejects(ValueError, old_floor.claim_repair, start, replace(proof, local_source_includes_all_writes=False))
    rejects(ValueError, old_floor.claim_repair, local, replace(proof, predecessor_egress_fenced=False))
    rejects(ValueError, old_floor.claim_repair, local, replace(proof, predecessor_writer_fenced=False))

    # Floor append can be durable while acknowledgement is pending. An exact
    # retry reconciles the lost response and preserves the original identity.
    floor, receipt = floor.append(first, 10)
    assert local.status(first) == "stop_effective_floor_pending"
    assert not floor.coherent(start)
    assert floor.append(first, 10) == (floor, receipt)
    rejects(ValueError, floor.append, replace(first, key="other"), 10)
    rejects(ValueError, local.confirm, FloorReceipt(second, second.hash))
    assert floor.coherent(local)
    floor = floor.claim_repair(local, proof)
    assert not local_start.serves(floor)
    assert not replace(local_start, publisher=floor.publisher).serves(floor)
    rejects(ValueError, floor.append, second, 10)
    local = local.confirm(receipt)
    assert local.confirm(receipt) == local
    assert local.status(first) == "acknowledged"
    assert local.status(second) == "stop_effective_floor_pending"
    rejects(ValueError, floor.close, local, 1, floor.chain, floor.entry_root, "source-with-veto")

    floor, receipt = floor.append(second, floor.publisher)
    assert local.status(second) == "stop_effective_floor_pending"
    local = local.confirm(receipt)
    assert local.status(second) == "acknowledged" and local.confirm(receipt) == local
    rejects(ValueError, floor.close, local, 2, floor.chain, "old-root", "source-with-veto")
    closed = floor.close(local, 2, floor.chain, floor.entry_root, "source-with-veto")
    assert closed.close(local, 2, floor.chain, floor.entry_root, "source-with-veto") == closed
    assert closed.permits_open_from_checkpoint("source-with-veto")
    assert not closed.permits_open_from_checkpoint("older-source-without-veto")
    assert not old_floor.permits_open_from_checkpoint("older-source-without-veto")


@dataclass(frozen=True)
class IssuerChange:
    stream: tuple  # issuer, stream ID, installation
    seq: int
    previous: str
    key: str
    lifetime: int = 1
    signed_envelope: str = "fixture-signed-envelope"

    @property
    def hash(self):
        return digest(self.stream, self.seq, self.previous, self.key, self.lifetime,
                      self.signed_envelope)


@dataclass(frozen=True)
class IssuerPosition:
    term: int
    stream: tuple
    seq: int
    previous: str
    event_digest: str
    denial_commitment: str


@dataclass(frozen=True)
class IssuerPositionReceipt:
    position: IssuerPosition
    publisher: int
    signature: str

    @classmethod
    def issue(cls, position, publisher, registry_anchor):
        # Stand-in for a signature from the independently pinned registry.
        signature = digest("ConfirmIssuerPosition", registry_anchor, publisher, asdict(position))
        return cls(position, publisher, signature)


class IssuerPositionConflict(ValueError):
    pass


@dataclass(frozen=True)
class IssuanceRange:
    namespace: str
    streams: tuple
    window: int

    def key(self, issuance):
        return f"{self.streams[0][0]}/{self.namespace}/{issuance}"


@dataclass(frozen=True)
class ClosureWatermark:
    stream: tuple
    namespace: str
    baseline: tuple
    barrier: tuple
    predecessor: str
    after: int
    through: int
    signature: str = ""

    def signed(self, registry_anchor):
        # Stand-in for the installed issuer trust root and its closure promise.
        signature = digest("issuer-closure", registry_anchor, self.stream[0],
                           asdict(replace(self, signature="")))
        return replace(self, signature=signature)


@dataclass(frozen=True)
class ClosureReceipt:
    watermark: ClosureWatermark
    term: int
    publisher: int
    signature: str

    @classmethod
    def issue(cls, watermark, registry):
        return cls(watermark, registry.term, registry.publisher,
                   cls.commitment(watermark, registry.anchor, registry.term, registry.publisher))

    @staticmethod
    def commitment(watermark, anchor, term, publisher):
        return digest("ConfirmIssuerClosure", anchor, term, publisher, asdict(watermark))


@dataclass(frozen=True)
class IssuerRegistry(Floor):
    baselines: tuple = ()
    positions: tuple = ()
    closure_ranges: tuple = ()
    closures: tuple = ()

    def supports_range(self, issuance_range):
        if issuance_range not in self.closure_ranges or not issuance_range.streams:
            return False
        issuer, _, installation = issuance_range.streams[0]
        return (bool(issuance_range.namespace) and issuance_range.window > 0
                and len(set(issuance_range.streams)) == len(issuance_range.streams)
                and all((stream[0], stream[2]) == (issuer, installation)
                        and self.baseline(stream) is not None for stream in issuance_range.streams))

    def baseline(self, stream):
        return next(((seq, chain) for identity, seq, chain in self.baselines
                     if identity == stream), None)

    def closure_head(self, stream):
        return next((r for r in reversed(self.closures) if r.watermark.stream == stream), None)

    def check_closure(self, watermark, prefix, expiry):
        scope = prefix.issuance_range
        prior = prefix.closure
        if (scope is None or scope != expiry.issuance_range or not self.supports_range(scope)
                or prefix.stream not in scope.streams or watermark.stream != prefix.stream
                or watermark.namespace != scope.namespace
                or watermark.baseline != self.baseline(prefix.stream)
                or watermark != watermark.signed(self.anchor)
                or watermark.predecessor != (prior.signature if prior else "")
                or watermark.after != (prior.watermark.through if prior else 0)
                or not watermark.after < watermark.through <= expiry.issued_through
                or prefix.forked or prefix.window_hold > prefix.applied):
            raise ValueError("unproved issuer closure")
        baseline_seq, _ = watermark.baseline
        positions = tuple(r for r in self.positions if r.position.stream == prefix.stream)
        local_head = prefix.confirmed_head(watermark.baseline)
        if (watermark.barrier != local_head or positions != prefix.confirmations
                or local_head[0] != baseline_seq + len(positions)
                or prefix.applied < local_head[0]
                or (prefix.applied == local_head[0] and prefix.chain != local_head[1])):
            raise ValueError("closure requires the current contiguous confirmed head")

    def confirm_closure(self, prefix, expiry, publisher, *, reachable=True):
        if not reachable:
            raise TimeoutError("closure registry unavailable")
        if not self.open or self.publisher != publisher or prefix.pending_closure is None:
            raise ValueError("closure requires the current publisher and durable prepare")
        watermark = prefix.pending_closure
        for receipt in self.closures:
            if receipt.watermark == watermark:
                return self, receipt
        self.check_closure(watermark, prefix, expiry)
        if (self.closure_head(prefix.stream) != prefix.closure
                or prefix.contradicts(watermark)):
            raise IssuerPositionConflict("closure CAS or suffix conflict")
        receipt = ClosureReceipt.issue(watermark, self)
        return replace(self, closures=self.closures + (receipt,)), receipt

    def read_issuer_position(self, position, publisher, *, reachable=True):
        if not reachable:
            raise TimeoutError("issuer registry unavailable")
        if not self.open or self.publisher != publisher:
            raise ValueError("stale issuer publisher")
        if not any(stream == position.stream for stream, _, _ in self.baselines):
            raise ValueError("unregistered stream")
        for receipt in self.positions:
            committed = receipt.position
            if (committed.stream, committed.seq) == (position.stream, position.seq):
                if committed != replace(position, term=committed.term):
                    raise IssuerPositionConflict("conflicting issuer position")
                return receipt
        if position.term != self.term:
            raise ValueError("new issuer position requires the current term")
        return None

    def confirm_issuer_position(self, position, publisher, prepared, local, *, reachable=True):
        # ConfirmIssuerPosition CAS over a registered issuer/stream/installation.
        event, stop = next(((event, stop) for event, stop in prepared.received
                            if (event.stream, event.seq) == (position.stream, position.seq)),
                           (None, None))
        if (event is None or prepared.forked or local.anchor != self.anchor
                or position != prepared.prepare_position(event, local)):
            raise ValueError("position lacks matching durable local preparation")
        if (stop not in self.entries
                or position.denial_commitment != FloorReceipt(stop, stop.hash).commitment):
            raise ValueError("position lacks the actual independent floor denial")
        receipt = self.read_issuer_position(position, publisher, reachable=reachable)
        if receipt is not None:
            return self, receipt
        scope = next((scope for scope in self.closure_ranges if position.stream in scope.streams), None)
        if scope is not None and (prepared.issuance_range != scope or event.key != scope.key(event.lifetime)):
            raise ValueError("position is outside the installed normal-end namespace")
        closure = self.closure_head(position.stream)
        if closure is not None and event.lifetime <= closure.watermark.through:
            raise IssuerPositionConflict("event contradicts independent issuer closure")
        if prepared.pending_closure is not None:
            raise ValueError("reconcile prepared closure before confirming new positions")

        _, seq, chain = next(baseline for baseline in self.baselines
                             if baseline[0] == position.stream)
        for committed in self.positions:
            prior = committed.position
            if prior.stream == position.stream:
                seq, chain = prior.seq, prior.event_digest
        if position.seq != seq + 1:
            raise ValueError("issuer position is not next")
        if position.previous != chain:
            raise IssuerPositionConflict("issuer predecessor mismatch")
        receipt = IssuerPositionReceipt.issue(position, publisher, self.anchor)
        return replace(self, positions=self.positions + (receipt,)), receipt


@dataclass(frozen=True)
class IssuerPrefix:
    stream: tuple
    applied: int
    chain: str
    acknowledged: int
    received: tuple = ()
    forked: bool = False
    confirmations: tuple = ()
    issuance_range: IssuanceRange | None = None
    pending_closure: ClosureWatermark | None = None
    closure: ClosureReceipt | None = None
    window_hold: int = 0

    def confirmed_head(self, baseline):
        if not self.confirmations:
            return baseline
        position = self.confirmations[-1].position
        return position.seq, position.event_digest

    def contradicts(self, watermark):
        return any(event.seq > watermark.barrier[0] and event.lifetime <= watermark.through
                   for event, _ in self.received)

    def prepare_closure(self, watermark, expiry, registry):
        registry.check_closure(watermark, self, expiry)
        if self.pending_closure not in (None, watermark):
            raise ValueError("different closure already prepared")
        if self.contradicts(watermark):
            return replace(self, forked=True)
        return replace(self, pending_closure=watermark)

    def publish_closure(self, expiry, registry, publisher):
        try:
            registry, receipt = registry.confirm_closure(self, expiry, publisher)
        except IssuerPositionConflict:
            return replace(self, forked=True), registry, None
        return self, registry, receipt

    def install_closure(self, receipt, expiry, registry, publisher):
        if (not registry.open or registry.publisher != publisher
                or not isinstance(receipt, ClosureReceipt)
                or receipt != registry.closure_head(self.stream)
                or receipt.signature != ClosureReceipt.commitment(
                    receipt.watermark, registry.anchor, receipt.term, receipt.publisher)):
            raise ValueError("closure readback requires the current verified registry and publisher")
        if receipt == self.closure and self.pending_closure is None:
            return self
        if receipt.watermark != self.pending_closure:
            raise ValueError("closure does not match durable preparation")
        registry.check_closure(receipt.watermark, self, expiry)
        if self.contradicts(receipt.watermark):
            return replace(self, forked=True)
        return replace(self, closure=receipt, pending_closure=None)

    def resume_stream(self, registry, *, continuity_verified):
        # A replacement adapter keeps the same admitted logical stream. A new
        # stream identity would require a separately authenticated succession.
        baseline = registry.baseline(self.stream)
        positions = tuple(r for r in registry.positions if r.position.stream == self.stream)
        if (not continuity_verified or not registry.open or baseline is None
                or not registry.supports_range(self.issuance_range)
                or self.stream not in self.issuance_range.streams
                or self.closure != registry.closure_head(self.stream) or self.pending_closure is not None
                or self.confirmations != positions
                or (self.applied, self.chain) != self.confirmed_head(baseline)):
            raise ValueError("stream succession lacks current closure and prefix continuity")
        return deepcopy(self)

    def ingest(self, event, local, *, verified, expiry=None):
        if (not verified or event.stream != self.stream
                or not event.key.startswith(self.stream[0] + "/")):
            raise ValueError("unverified issuer change")
        for known, _ in self.received:
            if event.seq == known.seq:
                return (self if event == known else replace(self, forked=True)), local
        if event.seq <= self.applied:
            raise ValueError("change predates the verified baseline")

        if self.issuance_range is not None:
            scope = self.issuance_range
            if (expiry is None or expiry.issuance_range != scope or self.stream not in scope.streams
                    or not 0 < event.lifetime <= expiry.issued_through
                    or event.key != scope.key(event.lifetime)):
                raise ValueError("event is outside the admitted issuance range")
            if self.forked:
                return self, local
            if self.closure is not None and event.lifetime <= self.closure.watermark.through:
                return replace(self, forked=True), local
            if event.seq > self.acknowledged + scope.window:
                if self.pending_closure is not None and event.lifetime <= self.pending_closure.through:
                    return replace(self, forked=True), local
                return replace(self, window_hold=max(self.window_hold, event.seq)), local
            slot = expiry.slots.get((event.lifetime, "normal"))
            if slot is None or (not slot.unused and not any(
                    (stop.key, stop.lifetime, stop.hash) == (event.key, event.lifetime, slot.stop_receipt)
                    for stop in local.entries)):
                raise ValueError("issuer position lacks its reserved slot or exact stop")

        # Durably prepare the authenticated event and keyed-stop reference
        # together, even while issuer-prefix coverage is held.
        local, stop = local.stop(event.key, event.hash, event.lifetime)
        state = replace(self, received=self.received + ((event, stop),))
        for change, _ in sorted(state.received, key=lambda pair: pair[0].seq):
            if change.seq <= state.applied:
                continue
            if state.forked or change.seq != state.applied + 1:
                break
            if change.previous != state.chain:
                return replace(state, forked=True), local
            state = replace(state, applied=change.seq, chain=change.hash)
        return state, local

    def covered(self):
        return (not self.forked and self.window_hold <= self.applied
                and all(event.seq <= self.applied for event, _ in self.received))

    def prepare_position(self, event, local):
        stop = next((stop for known, stop in self.received if known == event), None)
        if stop is None or self.forked:
            raise ValueError("issuer event has no usable local preparation")
        denial = local.confirmed_receipt(stop)
        return IssuerPosition(local.term, event.stream, event.seq, event.previous,
                              event.hash, denial.commitment)

    def publish_position(self, event, local, registry, publisher, *, reachable=True):
        position = self.prepare_position(event, local)
        try:
            registry, receipt = registry.confirm_issuer_position(
                position, publisher, self, local, reachable=reachable)
        except IssuerPositionConflict:
            return replace(self, forked=True), registry, None
        return self, registry, receipt

    def confirm_position(self, event, local, receipt):
        position = self.prepare_position(event, local)
        if (not isinstance(receipt, IssuerPositionReceipt) or receipt.position != position
                or receipt != IssuerPositionReceipt.issue(position, receipt.publisher, local.anchor)
                or event.seq > self.applied):
            raise ValueError("issuer position confirmation does not match")
        if receipt in self.confirmations:
            return self
        if self.pending_closure is not None:
            raise ValueError("reconcile prepared closure before confirming new positions")
        confirmed = self.confirmations[-1].position.seq if self.confirmations else self.acknowledged
        if event.seq != confirmed + 1:
            raise ValueError("issuer confirmation is not next")
        return replace(self, confirmations=self.confirmations + (receipt,))

    def acknowledge(self, event, local):
        position = self.prepare_position(event, local)
        # Confirmations survive a proven clean turnover with their original term.
        confirmed = any(receipt.position == replace(position, term=receipt.position.term)
                        for receipt in self.confirmations)
        if event.seq > self.applied or event.seq > self.acknowledged + 1 or not confirmed:
            raise ValueError("issuer acknowledgement pending")
        if event.seq <= self.acknowledged:
            return self
        return replace(self, acknowledged=event.seq)

    def admit_frame(self, frame, local):
        return frame.admit(local) if self.covered() else None

    def exact_count(self, local, keys):
        return sum(local.active(key) for key in keys) if self.covered() else None


def issuer_prefix_cases():
    upstream = IssuerPrefix(("build", "revocations", "production"), 9, "signed-baseline", 9)
    unaffected = IssuerPrefix(("people", "revocations", "production"), 4, "people-baseline", 4)
    earlier = IssuerChange(upstream.stream, 10, upstream.chain, "build/earlier")
    later = IssuerChange(upstream.stream, 11, earlier.hash, "build/later")
    local = Journal(1, "adopted")
    floor = IssuerRegistry(1, 10, local.anchor, "live-store",
                           baselines=((upstream.stream, upstream.applied, upstream.chain),
                                      (unaffected.stream, unaffected.applied, unaffected.chain)))
    waiting_frame = Frame(earlier.key, local.term)
    people_frame = Frame("people/key", local.term)
    assert upstream.admit_frame(waiting_frame, local) and upstream.exact_count(local, [earlier.key]) == 1
    rejects(ValueError, upstream.ingest, later, local, verified=False)
    rejects(ValueError, upstream.ingest, replace(later, stream=unaffected.stream), local, verified=True)
    rejects(ValueError, upstream.ingest, replace(later, key="people/key"), local, verified=True)

    gap, local = upstream.ingest(later, local, verified=True)
    assert gap.applied == 9 and gap.chain == upstream.chain and not gap.covered()
    assert not local.active(later.key) and local.active(earlier.key)
    assert gap.exact_count(local, [earlier.key]) is None
    assert gap.exact_count(local, []) is None  # no exact negative through a gap
    assert gap.admit_frame(waiting_frame, local) is None
    assert unaffected.admit_frame(people_frame, local)
    assert unaffected.exact_count(local, ["people/key"]) == 1
    assert unaffected.exact_count(local, []) == 0
    assert gap.ingest(later, local, verified=True) == (gap, local)
    fork, unchanged = gap.ingest(replace(later, key="build/conflict"), local, verified=True)
    assert fork.forked and not fork.covered() and unchanged == local

    later_stop, = local.entries
    floor, receipt = floor.append(later_stop, floor.publisher)
    assert local.status(later_stop) == "stop_effective_floor_pending"
    local = local.confirm(receipt)
    rejects(ValueError, gap.acknowledge, later, local)  # local floor is ahead of issuer prefix

    rejects(ValueError, gap.publish_position, later, local, floor, floor.publisher)

    contiguous, local = gap.ingest(earlier, local, verified=True)
    assert contiguous.covered() and contiguous.applied == 11 and contiguous.chain == later.hash
    assert not local.active(earlier.key) and contiguous.admit_frame(waiting_frame, local) is None
    assert contiguous.exact_count(local, [earlier.key, later.key, "build/other"]) == 1
    assert unaffected.exact_count(local, ["people/key"]) == 1
    floor, receipt = floor.append(local.entries[-1], floor.publisher)
    rejects(ValueError, contiguous.acknowledge, earlier, local)  # durable confirmation still pending
    local = local.confirm(receipt)
    contiguous, floor, first_result = contiguous.publish_position(earlier, local, floor, floor.publisher)
    contiguous, floor, next_result = contiguous.publish_position(later, local, floor, floor.publisher)
    rejects(ValueError, contiguous.confirm_position, later, local, next_result)
    contiguous = contiguous.confirm_position(earlier, local, first_result)
    contiguous = contiguous.confirm_position(later, local, next_result)
    rejects(ValueError, contiguous.acknowledge, later, local)  # even with both results persisted
    acked = contiguous.acknowledge(earlier, local).acknowledge(later, local)
    assert acked.acknowledged == 11 and acked.acknowledge(later, local) is acked
    assert unaffected.acknowledged == 4 and unaffected.exact_count(local, ["people/key"]) == 1


def reused_issuer_denial_cases():
    upstream = IssuerPrefix(("build", "revocations", "fixture-installation"), 9, "signed-baseline", 9)
    first = IssuerChange(upstream.stream, 10, upstream.chain, "build/key", signed_envelope="signed-10")
    second = replace(first, seq=11, previous=first.hash, signed_envelope="signed-11")
    local = Journal(1, "adopted")
    registry = IssuerRegistry(1, 10, local.anchor, "live-store",
                              baselines=((upstream.stream, 9, upstream.chain),))
    local, stop = local.stop(first.key, "local-admin")
    registry, denial = registry.append(stop, registry.publisher)
    local = local.confirm(denial)
    blocked = Frame(first.key, local.term)

    durable, unchanged = upstream.ingest(first, local, verified=True)
    assert unchanged is local and durable.received == ((first, stop),)
    assert durable.ingest(first, local, verified=True) == (durable, local)
    assert stop.request == "local-admin" and stop.request != first.hash
    position = durable.prepare_position(first, local)
    assert position.denial_commitment == denial.commitment
    assert local.status(stop) == "acknowledged" and durable.acknowledged == 9
    rejects(ValueError, durable.acknowledge, first, local)
    rejects(ValueError, durable.confirm_position, first, local, denial)
    rejects(ValueError, durable.publish_position, first, local,
            replace(registry, entries=()), registry.publisher)
    rejects(ValueError, registry.confirm_issuer_position, position, registry.publisher, upstream, local)

    # Another real floor receipt, including another lifetime of this key, cannot substitute.
    other, other_stop = local.stop(first.key, "another-admin", first.lifetime + 1)
    other_registry, other_denial = registry.append(other_stop, registry.publisher)
    other = other.confirm(other_denial)
    rejects(ValueError, other_registry.confirm_issuer_position,
            replace(position, denial_commitment=other_denial.commitment),
            registry.publisher, durable, other)
    issuer, stream, installation = first.stream
    for bad in (
        replace(position, stream=(issuer, "other-stream", installation)),
        replace(position, stream=(issuer, stream, "other-installation")),
        replace(position, stream=("other-issuer", stream, installation)),
        replace(position, event_digest=second.hash),
        replace(position, term=registry.term + 1),
    ):
        rejects(ValueError, registry.confirm_issuer_position, bad, registry.publisher, durable, local)
    rejects(ValueError, durable.publish_position, first, local, registry, registry.publisher + 1)
    rejects(ValueError, durable.publish_position, first, local, replace(registry, open=False), registry.publisher)
    rejects(TimeoutError, durable.publish_position, first, local, registry, registry.publisher, reachable=False)
    assert durable.acknowledged == 9 and registry.positions == ()
    assert durable.admit_frame(blocked, local) is None and local.active(first.key, first.lifetime + 1)

    # The registry commits before the adapter loses its response. Reload only
    # the durable local image after the modeled adapter restart.
    _, registry, _ = durable.publish_position(first, local, registry, registry.publisher)
    assert len(registry.positions) == 1 and durable.acknowledged == 9
    restarted, local = deepcopy((durable, local))
    assert restarted.confirmations == () and restarted.admit_frame(blocked, local) is None
    proof = registry.read_issuer_position(position, registry.publisher)
    assert proof == registry.positions[0]
    rejects(IssuerPositionConflict, registry.read_issuer_position,
            replace(position, event_digest=second.hash), registry.publisher)
    repair = registry.claim_repair(local, StartProof("live-store", True, True, True, True))
    rejects(ValueError, repair.read_issuer_position, position, registry.publisher)
    assert repair.read_issuer_position(position, repair.publisher) == proof
    assert restarted.publish_position(first, local, registry, registry.publisher) == (restarted, registry, proof)
    rejects(ValueError, restarted.acknowledge, first, local)
    rejects(ValueError, restarted.confirm_position, first, local, replace(proof, signature="unverified"))
    rejects(ValueError, restarted.confirm_position, first, local,
            IssuerPositionReceipt.issue(position, registry.publisher, "other-registry"))
    confirmed = restarted.confirm_position(first, local, proof)
    assert confirmed.acknowledged == 9 and confirmed.confirm_position(first, local, proof) is confirmed
    ten = confirmed.acknowledge(first, local)
    assert ten.acknowledged == 10 and ten.acknowledge(first, local) is ten
    assert ten.ingest(first, local, verified=True) == (ten, local)

    # A divergent signed event at 10 holds at ingress, and the independent
    # registry detects the same fork from a separately prepared local view.
    fork = replace(first, signed_envelope="forked-10")
    held, unchanged = ten.ingest(fork, local, verified=True)
    assert held.forked and not held.covered() and unchanged is local
    rejects(ValueError, held.acknowledge, first, local)
    divergent, _ = upstream.ingest(fork, local, verified=True)
    held, same_registry, result = divergent.publish_position(fork, local, registry, registry.publisher)
    assert held.forked and not held.covered() and same_registry is registry and result is None
    wrong_parent = replace(second, previous="wrong-issuer-predecessor")
    held, unchanged = ten.ingest(wrong_parent, local, verified=True)
    assert held.forked and not held.covered() and unchanged is local
    wrong_baseline = replace(upstream, chain="wrong-baseline")
    wrong_first = replace(first, previous=wrong_baseline.chain)
    bad_prefix, _ = wrong_baseline.ingest(wrong_first, local, verified=True)
    at_baseline = replace(registry, positions=())
    held, same_registry, result = bad_prefix.publish_position(
        wrong_first, local, at_baseline, at_baseline.publisher)
    assert held.forked and not held.covered() and same_registry is at_baseline and result is None

    eleven_pending, unchanged = ten.ingest(second, local, verified=True)
    assert unchanged is local and eleven_pending.applied == 11 and eleven_pending.acknowledged == 10
    rejects(ValueError, eleven_pending.acknowledge, second, local)
    rejects(ValueError, eleven_pending.confirm_position, second, local, proof)
    eleven_pending, registry, next_proof = eleven_pending.publish_position(second, local, registry, registry.publisher)
    assert next_proof.position.denial_commitment == proof.position.denial_commitment
    assert next_proof.position.previous == proof.position.event_digest
    assert next_proof.position.event_digest == second.hash and next_proof != proof
    rejects(ValueError, eleven_pending.acknowledge, second, local)
    assert eleven_pending.admit_frame(blocked, local) is None
    eleven = eleven_pending.confirm_position(second, local, next_proof).acknowledge(second, local)
    assert eleven.acknowledged == 11 and eleven.acknowledge(second, local) is eleven
    assert eleven.ingest(second, local, verified=True) == (eleven, local)
    assert eleven.publish_position(second, local, registry, registry.publisher) == (eleven, registry, next_proof)
    assert eleven.confirmations == registry.positions == (proof, next_proof)
    assert [receipt.position.seq for receipt in registry.positions] == [10, 11]
    assert local.entries == registry.entries == (stop,) and local.receipts == (denial,)
    assert eleven.admit_frame(blocked, local) is None

    # The signed source checkpoint includes the confirmed issuer prefix. Its
    # successor retries acknowledgement with the original receipts and denials.
    source = digest(eleven.stream, eleven.applied, eleven.chain,
                    [r.signature for r in eleven.confirmations])
    sealed = replace(registry, fenced=True).close(local, 1, registry.chain, registry.entry_root, source)
    assert sealed.permits_open_from_checkpoint(source)
    assert not sealed.permits_open_from_checkpoint("missing-issuer-confirmation")
    successor = replace(registry, term=registry.term + 1, publisher=registry.publisher + 1)
    recovered_view = replace(local, term=successor.term)
    retry = eleven.prepare_position(second, recovered_view)
    assert retry.term != next_proof.position.term
    assert successor.read_issuer_position(retry, successor.publisher) == next_proof
    assert eleven.acknowledge(second, recovered_view) is eleven
    rejects(ValueError, successor.read_issuer_position, retry, registry.publisher)
    rejects(IssuerPositionConflict, successor.read_issuer_position,
            replace(retry, event_digest="different-event"), successor.publisher)


@dataclass(frozen=True)
class Domain:
    name: str
    versions: tuple = (0, 0, 0)
    certified: tuple = (0, 0, 0)
    build: int = 0
    cut: int = 0
    held: bool = False

    def change(self, partition, touched, graph_admin=True, may_weaken_denial=False):
        if self.name == "installation" and touched > 5_000 and not graph_admin:
            raise ValueError("broad cut requires a protected graph administrator")
        versions = list(self.versions)
        versions[partition] += 1
        versions = tuple(versions)
        held = self.held or may_weaken_denial
        if touched <= 5_000 and self.certified == self.versions:
            return replace(self, versions=versions, certified=versions, held=held)
        cut = self.cut + int(touched > 5_000)
        return replace(self, versions=versions, cut=cut, held=held)

    def publish(self, builder):
        expected = (self.name, self.build, self.cut, self.versions)
        actual = (builder.name, builder.identity, builder.cut, builder.covered)
        if actual != expected:
            return self
        return replace(self, certified=builder.covered)

    def evaluate(self, journal, credential):
        if not journal.active(credential):
            return "deny"
        if self.certified != self.versions or self.held:
            return "unavailable"
        return "allow"


@dataclass(frozen=True)
class Builder:
    name: str
    identity: int
    cut: int
    covered: tuple = (-1, -1, -1)

    def catch_up(self, domain, partition):
        covered = list(self.covered)
        covered[partition] = domain.versions[partition]
        return replace(self, covered=tuple(covered), cut=domain.cut)


def recertification_cases():
    journal = Journal(1, "adopted")
    work = Domain("work")
    unrelated = Domain("unrelated")
    journal, _ = journal.stop("alice-session", "logout")
    assert work.evaluate(journal, "alice-session") == "deny"
    assert work.evaluate(journal, "bob-session") == "allow"
    assert unrelated.evaluate(journal, "bob-session") == "allow"
    assert work == Domain("work")

    work = work.change(0, 5_000)
    assert work.certified == work.versions and work.cut == 0
    assert work.evaluate(journal, "bob-session") == "allow"

    work = work.change(1, 6_000)
    assert work.evaluate(journal, "bob-session") == "unavailable"
    assert unrelated.evaluate(journal, "bob-session") == "allow"
    builder = Builder("work", 0, work.cut).catch_up(work, 0).catch_up(work, 1)
    stale = builder.catch_up(work, 2)
    assert work.publish(stale).evaluate(journal, "bob-session") == "allow"
    work = work.change(2, 50_001)
    assert work.publish(stale) == work
    work = replace(work, build=1)
    assert work.publish(stale.catch_up(work, 2)) == work
    resumed = replace(builder, identity=work.build).catch_up(work, 2)
    assert resumed.covered[:2] == builder.covered[:2]
    prior_cut = work.cut
    work = work.change(0, 25)
    assert work.cut == prior_cut and work.publish(resumed) == work
    caught_up = resumed.catch_up(work, 0)
    assert caught_up.covered[1:] == resumed.covered[1:]
    assert work.publish(caught_up).evaluate(journal, "bob-session") == "allow"

    broad = Domain("installation")
    rejects(ValueError, broad.change, 1, 50_001, graph_admin=False)
    held = broad.change(1, 50_001, may_weaken_denial=True)
    builder = Builder("installation", 0, held.cut)
    for partition in range(3):
        builder = builder.catch_up(held, partition)
    certified = held.publish(builder)
    assert certified.certified == certified.versions
    assert certified.evaluate(journal, "bob-session") == "unavailable"


@dataclass(frozen=True)
class Credential:
    actor: str
    sponsor: str
    scopes: frozenset

    def renew(self, issuer_scopes):
        return replace(self, scopes=self.scopes & issuer_scopes)

    def permits(self, scope, active, group_members):
        return (scope in self.scopes and self.actor in active
                and self.sponsor in active and self.sponsor in group_members)


def identity_cases():
    first = Credential("agent", "alice", frozenset({"work"}))
    second = replace(first, sponsor="bob")
    active = {"agent", "alice", "bob"}
    assert len({first.actor, second.actor}) == 1
    assert len({first.sponsor, second.sponsor}) == 2
    assert first.permits("work", active, {"alice"})
    assert not second.permits("work", active, {"alice"})
    assert not first.permits("work", active - {"alice"}, {"alice"})
    renewed = first.renew({"work", "other"})
    assert renewed == first
    assert not renewed.permits("other", active, {"alice"})
    assert not first.renew(set()).permits("work", active, {"alice"})


def decision(positive, additional, admitted_veto, due, covered):
    if admitted_veto or due:
        return "failure"
    if not covered:
        return "unavailable"
    return "success" if positive and additional else "pending"


@dataclass(frozen=True)
class CompiledActionBinding:
    stable_id: str

    def application_key(self, subject, canonical_gate, epoch):
        # Every obligated action compiles the same one-shot rule.
        return (subject, self.stable_id, canonical_gate, epoch)


def compile_action_binding(action, stable_id):
    if "obligation" in action:
        return CompiledActionBinding(stable_id)
    return None


@dataclass(frozen=True)
class Obligation:
    subject: str
    action_binding: CompiledActionBinding
    scope: str
    gate: str
    epoch: int
    policy: str
    workload: str

    @property
    def application_key(self):
        return self.action_binding.application_key(self.subject, self.gate, self.epoch)


@dataclass(frozen=True)
class Decision:
    obligation: Obligation
    outcome: str
    observations: tuple

    @property
    def seal(self):
        # Stand-in for the commitment carried by a verified signed decision.
        return digest("decision", asdict(self))

    def permits(self, current, authorized):
        return authorized and self.obligation == current and self.outcome == "success"


def gate_cases():
    cases = 0
    for positive, additional, veto, due, covered in product((False, True), repeat=5):
        base = decision(positive, True, veto, due, covered)
        overlay = decision(positive, additional, veto, due, covered)
        assert overlay != "success" or base == "success"
        if veto or due:
            assert base == overlay == "failure"
        cases += 1

    binding = CompiledActionBinding("binding#1")
    obligation = Obligation("release#1", binding, "scope", "gate", 1, "policy", "artifact")
    accepted = Decision(obligation, "success", ("human:alice", "verifier:one"))
    assert accepted.permits(obligation, True)
    assert not accepted.permits(obligation, False)
    for field, value in (("epoch", 2), ("scope", "other"), ("gate", "other"),
                         ("workload", "next"), ("policy", "new"),
                         ("subject", "release#2"), ("action_binding", CompiledActionBinding("binding#2"))):
        assert not accepted.permits(replace(obligation, **{field: value}), True)
    assert accepted.observations == ("human:alice", "verifier:one")

    captured_paths = ((("actor", 1), ("membership", 1)), (("actor", 1), ("grant", 1)))

    def continuous(lifetimes):
        return any(all(lifetimes.get(key) == lifetime for key, lifetime in path)
                   for path in captured_paths)

    assert continuous({"actor": 1, "membership": 2, "grant": 1})
    assert not continuous({"actor": 1, "membership": 2, "grant": 2, "new_path": 1})
    assert not continuous({"actor": 2, "membership": 1, "grant": 1})
    assert decision(positive=False, additional=True, admitted_veto=True,
                    due=False, covered=False) == "failure"
    return cases


def session_cases(accepted, leaf):
    bound = accepted.obligation
    saved = replace(accepted)
    approver = accepted.observations[0].actor
    journal = Journal(1, "adopted")
    witness = PositiveWitness(f"session:{approver}:1", journal.term, 10,
                              (f"credential:{approver}", f"employment:{approver}"),
                              leaf.get("require_live_session", False))
    live = replace(witness, require_live_session=True)

    def can_act(local, vote, now=9):
        return live_positive(accepted, bound, local, "caller", vote, now)

    assert can_act(journal, live)
    assert can_act(journal, witness, now=10)
    assert not can_act(journal, live, now=10)
    # A proven clean handoff preserves the decision and durable source image.
    # Sessions issued in the predecessor term cannot be used in its successor.
    floor = Floor(journal.term, 10, journal.anchor, "same-store", fenced=True)
    source = digest(asdict(accepted), witness.sources)
    closed = floor.close(journal, 0, floor.chain, floor.entry_root, source)
    assert closed.permits_open_from_checkpoint(source)
    assert not closed.permits_open_from_checkpoint("older-checkpoint")
    reopened = Journal(journal.term + 1, closed.close_seal)
    assert can_act(reopened, witness) and not can_act(reopened, live)
    unrelated, _ = journal.stop("other-session", "unrelated-logout")
    assert can_act(unrelated, live)
    logged_out, logout = unrelated.stop(witness.session, "voter-logout")
    assert can_act(logged_out, witness) and not can_act(logged_out, live)
    rejects(ValueError, witness.mark_compromised, logged_out, verified=False)
    compromised, incident = witness.mark_compromised(logged_out, verified=True)
    assert incident.key != logout.key and incident.seq == logout.seq + 1
    assert witness.mark_compromised(compromised, verified=True) == (compromised, incident)
    assert compromised.active("caller") and compromised.active(f"session:{approver}:2")
    assert not can_act(compromised, witness)
    for key in witness.sources:
        stopped, _ = logged_out.stop(key, "verified-stop")
        assert not can_act(stopped, witness)
    assert accepted == saved


@dataclass(frozen=True)
class PositiveWitness:
    session: str | None
    issuing_term: int
    expires_at: int
    sources: tuple
    require_live_session: bool = False
    credential_expires_at: int | None = None

    @property
    def incident_key(self):
        return f"{self.session}:compromise"

    def mark_compromised(self, journal, *, verified):
        if not verified or self.session is None:
            raise ValueError("session and verified compromise required")
        return journal.stop(self.incident_key, "verified-compromise")

    def continuous(self, journal, now):
        return (all(journal.active(key) for key in self.sources)
                and (self.credential_expires_at is None or now < self.credential_expires_at)
                and (self.session is None or journal.active(self.incident_key))
                and (not self.require_live_session
                     or (self.session is not None and journal.term == self.issuing_term and now < self.expires_at
                         and journal.active(self.session))))


def live_positive(accepted, obligation, journal, actor_key, witness, now):
    return accepted.permits(obligation, journal.active(actor_key)) and witness.continuous(journal, now)


def fixture_object(value, required, optional=()):
    if not isinstance(value, dict) or not set(required) <= value.keys() <= set(required) | set(optional):
        raise ValueError(f"unexpected object members for {required}")
    return value


def compile_deploy_fixture(source):
    """Link the worked policy subset against the sealed context named in the design."""
    registry = {"people_idp": "human", "build_issuer": "ci_verifier"}
    actions = {"authorize_release", "reject_release"}
    policy = fixture_object(source, {"statements", "success", "failure", "on_success", "on_failure", "disclosure"})
    if not {policy["on_success"], policy["on_failure"]} <= actions or policy["disclosure"] != "visible_summary":
        raise ValueError("unbound action or disclosure")
    statements = policy["statements"]
    for statement in statements.values():
        fixture_object(statement, {"issuers", "installations", "evidence_kinds", "visibility"}, {"exclusive_group"})
        if not statement["issuers"] or not set(statement["issuers"]) <= registry.keys():
            raise ValueError("unbound issuer")
        if statement["installations"] != ["production"] or statement["visibility"] != "private_audit" or statement["evidence_kinds"]:
            raise ValueError("unbound statement profile")
    fixture_object(policy["success"], {"all_of"})
    leaves = {}
    for leaf in [*policy["success"]["all_of"], policy["failure"]]:
        fixture_object(leaf, {"id", "min", "statement", "eligible", "collapse_via"}, {"exclude", "require_presence", "require_live_session"})
        if leaf["id"] in leaves or type(leaf["min"]) is not int or leaf["min"] <= 0 or leaf["collapse_via"] != "self":
            raise ValueError("invalid leaf")
        eligible = fixture_object(leaf["eligible"], {"principal_types"}, {"protected_field", "member_of"})
        statement = statements.get(leaf["statement"])
        if not statement or set(eligible["principal_types"]) != {registry[i] for i in statement["issuers"]}:
            raise ValueError("unbound type or statement")
        if "member_of" in eligible:
            group = eligible["member_of"]
            if group != {"id": "0000000001", "branch": 0} or type(group["branch"]) is not int:
                raise ValueError("unbound group")
        if "protected_field" in eligible and eligible["protected_field"] != {"employment": "current"}:
            raise ValueError("unbound protected field/value")
        for duty in leaf.get("exclude", []):
            fixture_object(duty, {"duty", "key"})
            if duty["duty"] != "guarded_subject_author" or duty["key"] != "person_or_issuing_user_sponsor":
                raise ValueError("unbound author duty")
        for flag in ("require_presence", "require_live_session"):
            if type(leaf.get(flag, False)) is not bool:
                raise ValueError(f"invalid {flag} flag")
        leaves[leaf["id"]] = leaf
    return leaves


def check_workflow_linkage(workflow):
    """Check the worked subset, whose status declarations are all active."""
    fixture_object(workflow, {"statuses", "initial"}, {"actions"})

    def checked_states(states):
        if (not isinstance(states, list)
                or any(not isinstance(state, str) or not state for state in states)
                or len(set(states)) != len(states)):
            raise ValueError("invalid workflow state list")
        return set(states)

    declared = checked_states(workflow["statuses"])
    if not isinstance(workflow["initial"], str) or workflow["initial"] not in declared:
        raise ValueError("initial state must be declared")
    actions = workflow.get("actions", {})
    if not isinstance(actions, dict):
        raise ValueError("invalid workflow actions")
    for action in actions.values():
        fixture_object(action, {"targets", "default"}, {"from", "guards", "effects", "obligation"})
        targets = checked_states(action["targets"])
        if not targets <= declared:
            raise ValueError("target states must be declared")
        if not isinstance(action["default"], str) or action["default"] not in targets:
            raise ValueError("default destination must be a declared target")
        if not checked_states(action.get("from", [])) <= declared:
            raise ValueError("source states must be declared")


def link_deploy_obligation(fragment, policy):
    """Check the published cross-node deployment binding against its two workflows."""
    fixture_object(fragment, {"types", "workflows", "edge_kinds"})
    subject = fragment["types"]["release"]
    subject_flow = fragment["workflows"][subject["workflow"]]
    obligated = [action for action in subject_flow["actions"].values() if "obligation" in action]
    if len(obligated) != 1:
        raise ValueError("worked subject requires one obligated action")
    action, = obligated
    obligation = fixture_object(action["obligation"], {"policy", "gate", "workload_fields"})
    gate = fixture_object(obligation["gate"], {"relation"})
    relation = fragment["edge_kinds"].get(gate["relation"])
    if (gate["relation"] != "review_gate" or not relation or relation["source_types"] != ["release"]
            or relation["target_arms"] != ["local"] or relation["on_delete"] != "restrict"
            or relation["target_types"] != ["review"]):
        raise ValueError("unbound obligation relation")
    gate_type = fragment["types"][relation["target_types"][0]]
    if obligation["policy"] != "deploy_review" or gate_type.get("attestation_policy") != obligation["policy"]:
        raise ValueError("gate policy mismatch")
    fields = obligation["workload_fields"]
    artifact = subject.get("fields", {}).get("artifact_digest")
    if (fields != ["artifact_digest"] or artifact != {"type": "string", "required": True, "write": "create_only"}
            or artifact["required"] is not True):
        raise ValueError("unsealed workload")
    gate_flow = fragment["workflows"][gate_type["workflow"]]
    outcome_actions = gate_flow["actions"]
    for outcome in ("on_success", "on_failure"):
        linked = outcome_actions.get(policy[outcome])
        if not linked or "obligation" in linked:
            raise ValueError("unbound gate outcome")
    check_workflow_linkage(subject_flow)
    check_workflow_linkage(gate_flow)
    # The installed binding supplies this identity independently of the action name.
    binding = compile_action_binding(action, stable_id="shipment-binding#1")
    return subject["workflow"], gate_type["workflow"], binding


def fixture_json(text, name):
    return json.loads(text.split(f"<!-- {name} -->\n```json\n", 1)[1].split("\n```", 1)[0])


def obligation_fixture_cases(text, policy):
    fragment = fixture_json(text, "deploy-obligation-example")
    subject_workflow, gate_workflow, binding = link_deploy_obligation(fragment, policy)
    assert (subject_workflow, gate_workflow) == ("shipment", "assessment")
    action_name, = (name for name, action in fragment["workflows"][subject_workflow]["actions"].items()
                    if "obligation" in action)
    renamed = deepcopy(fragment)
    actions = renamed["workflows"][subject_workflow]["actions"]
    actions[f"{action_name}_renamed"] = actions.pop(action_name)
    _, _, renamed_binding = link_deploy_obligation(renamed, policy)
    assert binding == renamed_binding
    assert compile_action_binding({"from": ["staged"], "targets": ["shipped"], "default": "shipped"},
                                  stable_id="ordinary-binding") is None

    no_initial = deepcopy(fragment)
    del no_initial["workflows"][subject_workflow]["initial"]
    rejects(ValueError, link_deploy_obligation, no_initial, policy)
    bad_default = deepcopy(fragment)
    deploy = bad_default["workflows"][subject_workflow]["actions"][action_name]
    deploy["default"] = "undeclared"
    rejects(ValueError, link_deploy_obligation, bad_default, policy)
    deploy["default"] = "staged"
    rejects(ValueError, link_deploy_obligation, bad_default, policy)
    for reason in ("gate policy mismatch", "unsealed workload", "unbound obligation relation", "unbound gate outcome"):
        broken = deepcopy(fragment)
        if reason == "gate policy mismatch":
            broken["types"]["review"]["attestation_policy"] = "other"
        elif reason == "unsealed workload":
            broken["types"]["release"]["fields"]["artifact_digest"]["write"] = "ordinary"
        elif reason == "unbound obligation relation":
            broken["edge_kinds"]["review_gate"]["target_arms"] = ["external"]
        else:
            original = broken["workflows"]["assessment"]["actions"].pop(policy["on_success"])
            broken["workflows"]["shipment"]["actions"][policy["on_success"]] = original
        try:
            link_deploy_obligation(broken, policy)
        except ValueError as err:
            assert str(err) == reason
        else:
            raise AssertionError(f"invalid obligation accepted: {reason}")

    for field in ("type", "required", "write"):
        broken = deepcopy(fragment)
        del broken["types"]["release"]["fields"]["artifact_digest"][field]
        rejects(ValueError, link_deploy_obligation, broken, policy)
    broken = deepcopy(fragment)
    del broken["workflows"][subject_workflow]["actions"][action_name]["obligation"]["workload_fields"]
    rejects(ValueError, link_deploy_obligation, broken, policy)
    return binding, renamed_binding


@dataclass(frozen=True)
class CreatedRelease:
    request: tuple
    duty: tuple
    obligation: Obligation
    state: str = "pending"
    observations: tuple = ()
    ceremonies: int = 0

    def workload_for(self, artifact):
        bound = self.obligation
        return digest(bound.application_key, bound.scope, bound.policy, self.duty, artifact)


def create_release(author_credential, artifact, key, action_binding, *, prior=None,
                   subject_right=True, gate_right=True, proposed_gate=None):
    """Exercise one relation-bound create and its original receipt."""
    if not subject_right or not gate_right or proposed_gate is not None:
        raise ValueError("unauthorized create or caller-selected gate")
    if not isinstance(artifact, str) or not artifact:
        raise ValueError("required artifact digest")
    request = (author_credential.actor, "create", key, digest(artifact))
    if prior is not None:
        if prior.request != request:
            raise ValueError("conflicting replay")
        return prior
    obligation = Obligation("release#1", action_binding, "shipment-scope", "review#1",
                            1, "deploy_review", "")
    created = CreatedRelease(request, (author_credential.actor, author_credential.sponsor), obligation)
    return replace(created, obligation=replace(obligation, workload=created.workload_for(artifact)))


def require_target(obligation, bindings):
    owner = (obligation.subject, obligation.action_binding.stable_id)
    targets = [gate for source, gate in bindings if source == owner]
    owners = [source for source, gate in bindings if gate == obligation.gate]
    if targets != [obligation.gate] or owners != [owner]:
        raise ValueError("binding needs one exact target and one owner per gate epoch")


def creation_fixture_cases(author, artifact, binding):
    created = create_release(author, artifact, "req-1", binding)
    bound = created.obligation
    assert (bound.gate, bound.epoch, bound.policy) == ("review#1", 1, "deploy_review")
    assert (created.state, created.observations, created.ceremonies) == ("pending", (), 0)
    assert created.duty == (author.actor, author.sponsor)
    assert bound.workload == created.workload_for(artifact)
    later_credential = replace(author, sponsor="reviewer-b")
    assert create_release(later_credential, artifact, "req-1", binding, prior=created) is created
    rejects(ValueError, create_release, later_credential, "other", "req-1", binding, prior=created)
    rejects(ValueError, create_release, author, artifact, "req-1", binding,
            prior=created, gate_right=False)
    rejects(ValueError, create_release, author, None, "req-1", binding)
    rejects(ValueError, create_release, author, artifact, "req-1", binding, subject_right=False)
    rejects(ValueError, create_release, author, artifact, "req-1", binding, proposed_gate="review#2")
    owner = (bound.subject, bound.action_binding.stable_id)
    pair = (owner, bound.gate)
    require_target(bound, (pair,))
    wrong = (owner, "review#2")
    other_owner = (("release#2", bound.action_binding.stable_id), bound.gate)
    for bindings in ((), (wrong,), (pair, pair), (pair, wrong), (pair, other_owner)):
        rejects(ValueError, require_target, bound, bindings)
    assert not Decision(bound, created.state, ()).permits(bound, True)
    return created


def published_deploy_leaves(policy):
    leaves = compile_deploy_fixture(policy)
    statement = {"installations": ["production"], "evidence_kinds": [], "visibility": "private_audit"}
    ci_statement = dict(statement, issuers=["build_issuer"], exclusive_group="ci_result")
    if policy["statements"] != {
        "approve": dict(statement, issuers=["people_idp"]),
        "ci_pass": ci_statement,
        "ci_fail": ci_statement,
    }:
        raise ValueError("published issuer and statement bindings drifted")
    if (policy["on_success"], policy["on_failure"]) != ("authorize_release", "reject_release"):
        raise ValueError("published gate outcomes drifted")
    if [leaf["id"] for leaf in policy["success"]["all_of"]] != ["human_approval", "verification"]:
        raise ValueError("published success leaves drifted")
    if policy["failure"]["id"] != "veto":
        raise ValueError("published veto leaf drifted")

    human = {"principal_types": ["human"], "protected_field": {"employment": "current"}}
    ci = {"principal_types": ["ci_verifier"], "member_of": {"id": "0000000001", "branch": 0}}
    duty = [{"duty": "guarded_subject_author", "key": "person_or_issuing_user_sponsor"}]
    expected = {
        "human_approval": ("approve", 2, human, True, duty),
        "verification": ("ci_pass", 1, ci, False, []),
        "veto": ("ci_fail", 1, ci, False, []),
    }
    for name, leaf in leaves.items():
        actual = (leaf["statement"], leaf["min"], leaf["eligible"],
                  leaf.get("require_presence"), leaf.get("exclude", []))
        if actual != expected[name] or leaf.get("require_live_session", False):
            raise ValueError(f"published {name} constraints drifted")
    return leaves


def deploy_policy_mutation_cases(policy):
    cases = 0
    for path, substitute in (
        (("success", "all_of", 0, "exclude", 0, "duty"), "unbound_duty"),
        (("success", "all_of", 0, "id"), None),
        (("success", "all_of", 1, "id"), "unknown_leaf"),
        (("success", "all_of", 0, "statement"), "missing_statement"),
        (("success", "all_of", 0, "exclude"), [{"field": "authored_by"}]),
        (("success", "all_of", 0, "exclude", 0, "key"), "actor"),
        (("success", "all_of", 0, "exclude"), None),
        (("success", "all_of", 0, "require_presence"), None),
        (("success", "all_of", 0, "require_presence"), False),
        (("success", "all_of", 0, "eligible", "protected_field"), None),
        (("success", "all_of", 1, "eligible", "member_of"), None),
        (("failure", "eligible", "member_of"), None),
        (("success", "all_of", 1, "eligible", "principal_types"), None),
        (("failure", "require_presence"), None),
        (("success", "all_of", 1, "statement"), "ci_fail"),
        (("failure", "statement"), "ci_pass"),
        (("statements", "ci_pass", "issuers"), ["people_idp"]),
        (("statements", "ci_fail", "exclusive_group"), None),
        (("statements", "approve", "installations"), None),
    ):
        bad = deepcopy(policy)
        parent = bad
        for part in path[:-1]:
            parent = parent[part]
        if substitute is None:
            del parent[path[-1]]
        else:
            parent[path[-1]] = substitute
        rejects(ValueError, published_deploy_leaves, bad)
        cases += 1
    bad = deepcopy(policy)
    del bad["success"]["all_of"][1]["eligible"]["member_of"]
    del bad["failure"]["eligible"]["member_of"]
    rejects(ValueError, published_deploy_leaves, bad)
    return cases + 1


@dataclass(frozen=True)
class VerifiedObservation:
    actor: str
    kind: str
    issuer: str
    statement: str
    count_key: str
    installation: str = "production"
    employment: str = ""
    memberships: tuple = ()
    consumed_presence: bool = False
    payload_digest: str = "fixture-observation-payload"


@dataclass(frozen=True)
class ApplicationReceipt:
    application: tuple
    workload: str
    decision_seal: str
    actor: str
    request_key: str
    result: str


def apply_once(decision, target, actor, request_key, *, current, may_execute, ledger):
    """One serialized commit against the current binding and authoritative ledger."""
    if not decision.permits(target, may_execute):
        raise ValueError("current right and exact successful decision required")
    application = target.application_key
    for receipt in ledger:
        if (receipt.actor, receipt.request_key) == (actor, request_key):
            if (receipt.application, receipt.workload, receipt.decision_seal) != (
                    application, target.workload, decision.seal):
                raise ValueError("conflicting application replay")
            return ledger, receipt
    if target != current:
        raise ValueError("fresh application requires current binding")
    if any(receipt.application == application for receipt in ledger):
        raise ValueError("instance already consumed")
    effect = digest("effect", application, target.workload)
    receipt = ApplicationReceipt(application, target.workload, decision.seal, actor, request_key, effect)
    # The returned ledger publishes the effect result and its receipt together.
    return ledger + (receipt,), receipt


def replace_gate_binding(created, artifact, new_gate, *, approved):
    bound = created.obligation
    if not approved or new_gate == bound.gate:
        raise ValueError("replacement requires protected approval and a fresh gate")
    replacement = replace(created, obligation=replace(bound, gate=new_gate, epoch=1))
    return replace(replacement.obligation, workload=replacement.workload_for(artifact))


def consumption_cases(created, signed, artifact, renamed_binding):
    bound = created.obligation
    assert bound.application_key == (bound.subject, bound.action_binding.stable_id, bound.gate, 1)
    renamed = replace(bound, action_binding=renamed_binding)
    assert renamed == bound and signed.permits(renamed, True)
    altered = replace(bound, workload=created.workload_for("sha256:other-artifact"))
    assert not signed.permits(altered, True)
    other_workload_success = replace(signed, obligation=altered)
    assert other_workload_success.seal != signed.seal

    for winner, loser in (("deploy-1", "deploy-2"), ("deploy-2", "deploy-1")):
        # Both orderings of the two prepared requests recheck the same committed slot.
        ledger, receipt = apply_once(signed, renamed, "operator", winner, current=bound,
                                     may_execute=True, ledger=())
        assert (receipt.application, receipt.workload, receipt.decision_seal) == (
            bound.application_key, bound.workload, signed.seal)
        unchanged, replay = apply_once(signed, bound, "operator", winner, current=bound,
                                       may_execute=True, ledger=ledger)
        assert unchanged is ledger and replay is receipt
        rejects(ValueError, apply_once, signed, renamed, "operator", loser,
                current=bound, may_execute=True, ledger=ledger)
        rejects(ValueError, apply_once, signed, bound, "operator", winner,
                current=bound, may_execute=False, ledger=ledger)
        rejects(ValueError, apply_once, signed, altered, "operator", winner,
                current=bound, may_execute=True, ledger=ledger)
        rejects(ValueError, apply_once, other_workload_success, altered, "operator", winner,
                current=altered, may_execute=True, ledger=ledger)
        rejects(ValueError, apply_once, other_workload_success, altered, "operator", loser,
                current=altered, may_execute=True, ledger=ledger)
        assert ledger == (receipt,)

        rejects(ValueError, replace_gate_binding, created, artifact, "review#2", approved=False)
        new = replace_gate_binding(created, artifact, "review#2", approved=True)
        assert new.epoch == bound.epoch == 1 and new.workload != bound.workload
        assert new.application_key == (*bound.application_key[:2], "review#2", 1)
        rejects(ValueError, apply_once, signed, new, "operator", loser,
                current=new, may_execute=True, ledger=ledger)
        rejects(ValueError, apply_once, signed, bound, "operator", loser,
                current=new, may_execute=True, ledger=ledger)
        rejects(ValueError, apply_once, signed, bound, "operator", loser,
                current=new, may_execute=True, ledger=())
        pending = Decision(new, "pending", ())
        rejects(ValueError, apply_once, pending, new, "operator", loser,
                current=new, may_execute=True, ledger=ledger)
        fresh = Decision(new, "success", ("fresh:human-a", "fresh:human-b", "fresh:verifier"))
        rejects(ValueError, apply_once, fresh, new, "operator", winner,
                current=new, may_execute=True, ledger=ledger)
        ledger, new_receipt = apply_once(fresh, new, "operator", loser, current=new,
                                         may_execute=True, ledger=ledger)
        assert ledger == (receipt, new_receipt)
        assert (new_receipt.application, new_receipt.workload, new_receipt.decision_seal) == (
            new.application_key, new.workload, fresh.seal)
        assert new_receipt.result != receipt.result and fresh.seal != signed.seal
        unchanged, replay = apply_once(signed, bound, "operator", winner, current=new,
                                       may_execute=True, ledger=ledger)
        assert unchanged is ledger and replay is receipt
        rejects(ValueError, apply_once, signed, bound, "operator", winner,
                current=new, may_execute=False, ledger=ledger)


def eligible_vote(policy, leaf, vote, duty):
    statement = policy["statements"][leaf["statement"]]
    eligible = leaf["eligible"]
    group = eligible.get("member_of")
    protected = eligible.get("protected_field", {})
    return (
        vote.statement == leaf["statement"]
        and vote.issuer in statement["issuers"]
        and vote.installation in statement["installations"]
        and vote.kind in eligible["principal_types"]
        and ("employment" not in protected or vote.employment == protected["employment"])
        and (group is None or (group["id"], group["branch"]) in vote.memberships)
        and (not leaf.get("require_presence") or vote.consumed_presence)
        and (not leaf.get("exclude") or
             (duty is not None and vote.actor not in duty and vote.count_key not in duty))
    )


def deploy_fixture_cases(text):
    policy = fixture_json(text, "deploy-policy-example")["attestation_policies"]["deploy_review"]
    leaves = published_deploy_leaves(policy)
    binding, renamed_binding = obligation_fixture_cases(text, policy)
    mutations = deploy_policy_mutation_cases(policy)
    artifact = "sha256:fixture-artifact"
    author = Credential("agent-author", "human-author", frozenset({"shipment-scope"}))
    created = creation_fixture_cases(author, artifact, binding)
    duty = created.duty

    def keys(name, observations):
        return {vote.count_key for vote in observations if eligible_vote(policy, leaves[name], vote, duty)}

    def quorum(name, observations):
        return len(keys(name, observations)) >= leaves[name]["min"]

    def settle(*observations, admitted_veto=False):
        return decision(quorum("human_approval", observations), quorum("verification", observations),
                        admitted_veto or quorum("veto", observations), due=False, covered=True)

    def admit(state, target, vote):
        if target != state.obligation:
            raise ValueError("wrong gate epoch or obligation")
        statement = policy["statements"][vote.statement]
        group = statement.get("exclusive_group")
        # This state holds one gate epoch. Use the executing actor for the
        # group fence, independent of the per-leaf counted identity.
        for known, result in state.observations:
            if vote.actor != known.actor:
                continue
            if vote == known:
                return state, result
            if vote.statement == known.statement:
                raise ValueError("conflicting observation payload")
            known_group = policy["statements"][known.statement].get("exclusive_group")
            if group is not None and group == known_group:
                raise ValueError("conflicting exclusive-group statement")
        if state.state != "pending" or not any(eligible_vote(policy, leaf, vote, duty) for leaf in leaves.values()):
            raise ValueError("observation not admissible")
        result = settle(*(known for known, _ in state.observations), vote)
        return replace(state, state=result, observations=state.observations + ((vote, result),)), result

    a = VerifiedObservation("reviewer-a", "human", "people_idp", "approve", "reviewer-a",
                            employment="current", consumed_presence=True)
    b = replace(a, actor="reviewer-b", count_key="reviewer-b")
    ci = VerifiedObservation("ci-1", "ci_verifier", "build_issuer", "ci_pass", "ci-1",
                             memberships=(("0000000001", 0),))
    fail = replace(ci, actor="ci-2", count_key="ci-2", statement="ci_fail")
    assert not eligible_vote(policy, leaves["human_approval"], a, None)
    assert settle(a, b) == "pending" and settle(ci, a, a) == "pending"
    assert keys("human_approval", (a, a, b)) == {"reviewer-a", "reviewer-b"}
    for invalid in (
        replace(b, consumed_presence=False), replace(b, employment="former"),
        replace(b, issuer="build_issuer"), replace(b, installation="other"),
        replace(b, kind="ci_verifier"), replace(b, actor=author.actor),
        replace(b, actor=author.sponsor), replace(b, count_key=author.sponsor),
    ):
        assert settle(ci, a, invalid) == "pending"
    for invalid in (
        replace(ci, memberships=()), replace(ci, memberships=(("0000000001", 1),)),
        replace(ci, issuer="people_idp"), replace(ci, kind="human"),
        replace(ci, installation="other"),
    ):
        assert settle(a, b, invalid) == "pending"
        assert settle(a, b, ci, replace(invalid, statement="ci_fail")) == "success"
    assert not keys("verification", (fail,)) and not keys("veto", (ci,))
    outcome = settle(a, b, ci)
    assert outcome == "success" and settle(a, b, ci, fail) == "failure"
    admitted = quorum("veto", (fail,))
    assert settle(a, b, ci, replace(fail, memberships=()), admitted_veto=admitted) == "failure"

    bound = created.obligation
    pending, first_result = admit(created, bound, ci)
    assert pending.state == first_result == "pending" and pending.observations == ((ci, "pending"),)
    assert admit(pending, bound, ci) == (pending, first_result)
    for opposite in (replace(ci, statement="ci_fail"),
                     replace(ci, statement="ci_fail", count_key="different-count-key")):
        assert eligible_vote(policy, leaves["veto"], opposite, duty)
        rejects(ValueError, admit, pending, bound, opposite)
    rejects(ValueError, admit, pending, bound, replace(ci, payload_digest="changed-payload"))
    rejects(ValueError, admit, pending, bound, replace(fail, memberships=()))
    for other in (replace(bound, gate="review#2"), replace(bound, epoch=2)):
        rejects(ValueError, admit, pending, other, fail)
        fresh = replace(created, obligation=other)
        assert admit(fresh, other, replace(ci, statement="ci_fail"))[1] == "failure"
    assert pending.state == "pending" and pending.observations == ((ci, "pending"),)

    failed, veto_result = admit(pending, bound, fail)
    assert failed.state == veto_result == "failure"
    assert failed.observations == ((ci, "pending"), (fail, "failure"))
    assert admit(failed, bound, ci) == (failed, first_result)
    assert admit(failed, bound, fail) == (failed, veto_result)
    rejects(ValueError, admit, failed, bound, a)
    # A verifier sharing a counted key still has a distinct group identity.
    assert admit(pending, bound, replace(fail, count_key=ci.count_key))[1] == "failure"

    successful = created
    for vote in (a, b, ci):
        successful, result = admit(successful, bound, vote)
    assert successful.state == result == outcome == "success"
    released = Decision(bound, outcome, tuple(vote for vote, _ in successful.observations))
    assert released.permits(bound, True) and not released.permits(bound, False)
    consumption_cases(created, released, artifact, renamed_binding)
    session_cases(released, leaves["human_approval"])

    journal = Journal(1, "adopted")
    original_key = f"credential:{ci.actor}:1"
    verifier = PositiveWitness(None, journal.term, 0, (original_key,), credential_expires_at=20)
    assert live_positive(released, bound, journal, "caller", verifier, 19)
    assert journal.active(f"credential:{ci.actor}:2")
    for now in (20, 21):
        assert not live_positive(released, bound, journal, "caller", verifier, now)
    return mutations


@dataclass(frozen=True)
class ExpiryReservation:
    stop_receipt: str | None = None
    floor_confirmed: bool = False
    acknowledgement_pending: bool = False

    @property
    def unused(self):
        return (self.stop_receipt is None and not self.floor_confirmed
                and not self.acknowledgement_pending)


@dataclass(frozen=True)
class ExpiringSession:
    issuance: int
    expires_at: int
    normal: ExpiryReservation | None = ExpiryReservation()
    incident: ExpiryReservation | None = ExpiryReservation()
    namespace: str | None = None


@dataclass(frozen=True)
class ExpiryProof:
    now: int
    through: int
    clock_authenticated: bool
    cutoff_authenticated: bool
    # None means unknown. Each complete inventory lists (issuance, slot, duty).
    local_holds: frozenset | None
    independent_holds: frozenset | None
    witness_holds: frozenset | None


@dataclass(frozen=True)
class ExpiryState:
    capacity: int
    now: int = 0
    cutoff: int = 0
    issued_through: int = 0
    sessions: tuple = ()
    issuance_range: IssuanceRange | None = None

    @property
    def slots(self):
        return {(session.issuance, slot): reservation
                for session in self.sessions for slot in ("normal", "incident")
                if (reservation := getattr(session, slot)) is not None}

    def issue(self, expires_at, *, registry=None):
        scope = self.issuance_range
        if scope is not None and (registry is None or not registry.supports_range(scope)):
            raise ValueError("issuer closure capability is unproved")
        if expires_at <= self.now or len(self.slots) + 2 > self.capacity:
            raise ValueError("expiry or reservation capacity")
        session = ExpiringSession(self.issued_through + 1, expires_at,
                                  namespace=scope.namespace if scope else None)
        return replace(self, issued_through=session.issuance,
                       sessions=self.sessions + (session,)), session

    def admits(self, session, now, *, authenticated):
        row = next((row for row in self.sessions if row.issuance == session.issuance), None)
        return (authenticated and row is not None and row.expires_at == session.expires_at
                and row.namespace == session.namespace
                and self.now <= now < row.expires_at and row.issuance > self.cutoff
                and row.normal is not None and row.normal.unused)

    def incident_clear(self, issuance):
        incident = self.slots.get((issuance, "incident"))
        return incident is not None and incident.unused

    def stop(self, issuance, slot, receipt, *, verified):
        reservation = self.slots.get((issuance, slot))
        if not verified or not receipt or reservation is None:
            raise ValueError("stop requires verified authority and a retained slot")
        if reservation.stop_receipt == receipt:
            return self
        if not reservation.unused:
            raise ValueError("stop slot already populated")
        rows = tuple(replace(row, **{slot: ExpiryReservation(receipt)}) if row.issuance == issuance
                     else row for row in self.sessions)
        return replace(self, sessions=rows)

    def ingest(self, prefix, event, journal, *, verified):
        next_prefix, next_journal = prefix.ingest(event, journal, verified=verified, expiry=self)
        # Return both durable projections of the same synthetic owner commit.
        if len(next_prefix.received) == len(prefix.received):
            return self, next_prefix, next_journal
        _, stop = next_prefix.received[-1]
        return self.stop(event.lifetime, "normal", stop.hash, verified=True), next_prefix, next_journal

    def retirement_cutoff(self, prefixes, registry):
        scope = self.issuance_range
        if registry is None or not registry.supports_range(scope):
            return 0
        by_stream = {prefix.stream: prefix for prefix in prefixes}
        cutoffs = []
        for stream in scope.streams:
            prefix = by_stream.get(stream)
            receipt = registry.closure_head(stream)
            if (prefix is None or prefix.issuance_range != scope or not prefix.covered()
                    or prefix.pending_closure is not None or receipt is None or prefix.closure != receipt):
                return 0
            cutoffs.append(receipt.watermark.through)
        return min(cutoffs)

    def retire_unused(self, proof, *, prefixes=(), registry=None, journal=None):
        inventories = (proof.local_holds, proof.independent_holds, proof.witness_holds)
        if (not proof.clock_authenticated or not proof.cutoff_authenticated
                or proof.now < self.now or not self.cutoff <= proof.through <= self.issued_through
                or any(inventory is None for inventory in inventories)
                or any(row.issuance <= proof.through and proof.now < row.expires_at
                       for row in self.sessions)):
            raise ValueError("permanent expiry or complete retention unproved")
        blocked = {(issuance, slot) for inventory in inventories for issuance, slot, _ in inventory}
        remote = self.issuance_range is not None
        closed_through = self.retirement_cutoff(prefixes, registry) if remote else proof.through
        confirmed = ({(r.entry.key, r.entry.lifetime, r.entry.hash) for r in journal.receipts}
                     if journal is not None else set())
        if remote:
            blocked.update((event.lifetime, "normal") for prefix in prefixes for event, _ in prefix.received
                           if event.seq > prefix.acknowledged)
        retired = []
        for row in self.sessions:
            if row.issuance <= proof.through:
                releasable = {slot: None for slot in ("normal", "incident")
                              if (reservation := getattr(row, slot)) is not None and reservation.unused
                              and (row.issuance, slot) not in blocked}
                if remote and row.issuance > closed_through:
                    releasable.pop("normal", None)
                elif remote and row.normal is not None and (row.issuance, "normal") not in blocked:
                    exact = (self.issuance_range.key(row.issuance), row.issuance, row.normal.stop_receipt)
                    if exact in confirmed and not row.normal.acknowledgement_pending:
                        releasable["normal"] = None
                row = replace(row, **releasable)
            if row.normal is not None or row.incident is not None:
                retired.append(row)
        # This issuance cutoff establishes inadmissibility. Stop entries retain their own
        # floor confirmation, acknowledgement, tombstone and replay requirements.
        return replace(self, now=proof.now, cutoff=proof.through, sessions=tuple(retired))

    @property
    def checkpoint(self):
        # Stand-in for the independently verified current checkpoint on restart.
        return digest("expiry-state", asdict(self))

    def restart(self, verified_checkpoint):
        if self.checkpoint != verified_checkpoint:
            raise ValueError("restart differs from current expiry checkpoint")
        return deepcopy(self)


def natural_expiry_cases():
    state, voter = ExpiryState(capacity=4).issue(expires_at=1)
    state, interrupted = state.issue(expires_at=1)
    assert state.admits(voter, 0, authenticated=True)
    assert not state.admits(voter, 0, authenticated=False)
    state = state.stop(interrupted.issuance, "normal", "interrupted-append", verified=True)
    stale = state
    # The default witnesses can outlive the voter session and need its incident fact.
    actions = frozenset({(voter.issuance, "incident", "pending-action"),
                         (voter.issuance, "incident", "settled-but-unexecuted-action")})
    recovery = frozenset({(voter.issuance, "incident", "recovery")})
    audit = frozenset({(voter.issuance, "incident", "audit")})
    proof = ExpiryProof(now=1, through=interrupted.issuance, clock_authenticated=True,
                        cutoff_authenticated=True, local_holds=recovery, independent_holds=audit,
                        witness_holds=actions)
    for unproved in (replace(proof, now=0), replace(proof, through=proof.through + 1),
                     replace(proof, clock_authenticated=False), replace(proof, cutoff_authenticated=False),
                     replace(proof, local_holds=None), replace(proof, independent_holds=None),
                     replace(proof, witness_holds=None)):
        rejects(ValueError, state.retire_unused, unproved)
    for field in ("local_holds", "independent_holds", "witness_holds"):
        held = getattr(proof, field) | {(voter.issuance, "normal", "retained-reference")}
        assert (voter.issuance, "normal") in state.retire_unused(replace(proof, **{field: held})).slots

    pending_key = (interrupted.issuance, "normal")
    unconfirmed = state.slots[pending_key]
    ack_pending = replace(unconfirmed, floor_confirmed=True, acknowledgement_pending=True)
    ack_state = replace(state, sessions=(state.sessions[0], replace(state.sessions[1], normal=ack_pending)))
    assert ack_state.retire_unused(proof).slots[pending_key] == ack_pending

    state = state.retire_unused(proof)
    persistent_slots = {(voter.issuance, "incident"): ExpiryReservation(), pending_key: unconfirmed}
    assert state.slots == persistent_slots
    assert state.incident_clear(voter.issuance)
    assert not state.admits(voter, 1, authenticated=True)
    assert not state.admits(voter, 0, authenticated=True)
    rejects(ValueError, stale.restart, state.checkpoint)
    rejects(ValueError, state.retire_unused, replace(proof, now=0))
    rejects(ValueError, state.retire_unused, replace(proof, through=proof.through - 1))

    # Repeated issue/expiry cycles contain no stop operation.
    for instant in range(2, 26):
        full, fresh = state.issue(expires_at=instant)
        assert fresh.issuance == state.issued_through + 1 > state.cutoff
        assert len(full.slots) == full.capacity == 4
        assert full.admits(fresh, instant - 1, authenticated=True)
        rejects(ValueError, full.issue, instant + 1)
        proof = replace(proof, now=instant, through=fresh.issuance)
        state = full.retire_unused(proof)
        assert state.slots == persistent_slots
        restored = state.restart(state.checkpoint)
        assert restored.restart(state.checkpoint).retire_unused(proof) == state
        assert not restored.admits(fresh, instant, authenticated=True)
        assert not restored.admits(fresh, instant - 1, authenticated=True)
        assert not restored.admits(voter, 0, authenticated=True)
        state = restored

    rejects(ValueError, state.retire_unused, replace(proof, now=state.now - 1))
    no_holds = replace(proof, local_holds=frozenset(), independent_holds=frozenset(),
                       witness_holds=frozenset())
    for action in actions:
        assert state.retire_unused(replace(no_holds, witness_holds=frozenset({action}))).incident_clear(
            voter.issuance)
    for field, holds in (("local_holds", recovery), ("independent_holds", audit)):
        assert state.retire_unused(replace(no_holds, **{field: holds})).incident_clear(voter.issuance)
    assert state.retire_unused(no_holds).slots == {pending_key: unconfirmed}

    full, last = state.issue(expires_at=state.now + 1)
    assert len(full.slots) == full.capacity and full.incident_clear(voter.issuance)
    rejects(ValueError, full.stop, voter.issuance, "incident", "late-incident", verified=False)
    stopped = full.stop(voter.issuance, "incident", "late-incident", verified=True)
    assert stopped.stop(voter.issuance, "incident", "late-incident", verified=True) is stopped
    assert len(stopped.slots) == full.capacity and not stopped.incident_clear(voter.issuance)
    assert stopped.slots[(voter.issuance, "incident")].stop_receipt == "late-incident"
    expired = stopped.retire_unused(replace(no_holds, now=last.expires_at, through=last.issuance))
    assert expired.slots == {key: stopped.slots[key] for key in persistent_slots}
    assert expired.restart(expired.checkpoint) == expired
    return 24


def issuer_retirement_case(previously_denied):
    stream = ("build", "primary", "fixture-installation")
    secondary = ("build", "secondary", stream[2])
    scope = IssuanceRange("ci-normal-end", (stream, secondary), window=2)
    primary = IssuerPrefix(stream, 9, "signed-baseline", 9, issuance_range=scope)
    backup = IssuerPrefix(secondary, 4, "secondary-baseline", 4, issuance_range=scope)
    unaffected = IssuerPrefix(("people", "independent", stream[2]), 0, "people-baseline", 0)
    journal = Journal(1, "closure-fixture-registry")
    registry = IssuerRegistry(1, 10, journal.anchor, "live-store", closure_ranges=(scope,),
                              baselines=((stream, 9, primary.chain), (secondary, 4, backup.chain)))
    publisher = registry.publisher
    expiry = ExpiryState(capacity=5, issuance_range=scope)
    rejects(ValueError, expiry.issue, 1, registry=replace(registry, closure_ranges=()))
    expiry, expired = expiry.issue(1, registry=registry)
    expiry, live = expiry.issue(10, registry=registry)
    key = scope.key(expired.issuance)
    live_key = scope.key(live.issuance)
    assert expiry.admits(expired, 0, authenticated=True)
    assert not expiry.admits(replace(expired, namespace="wrong-namespace"), 0, authenticated=True)
    assert not expiry.admits(expired, 1, authenticated=True)
    first = IssuerChange(stream, 10, primary.chain, key, expired.issuance)

    if previously_denied:
        expiry, primary, journal = expiry.ingest(primary, first, journal, verified=True)
        registry, denial = registry.append(journal.entries[0], publisher)
        journal = journal.confirm(denial)
        primary, registry, position = primary.publish_position(first, journal, registry, publisher)
        primary = primary.confirm_position(first, journal, position).acknowledge(first, journal)

    incident_hold = frozenset({(expired.issuance, "incident", "surviving-witness")})
    proof = ExpiryProof(1, expired.issuance, True, True, frozenset(), frozenset(), incident_hold)
    stale_expiry = expiry
    expiry = expiry.retire_unused(proof, prefixes=(primary, backup), registry=registry, journal=journal)
    normal = (expired.issuance, "normal")
    assert expiry.slots[normal] == stale_expiry.slots[normal]
    assert expiry.slots[normal].unused is not previously_denied
    assert not expiry.admits(expired, 0, authenticated=True)
    rejects(ValueError, expiry.issue, 2, registry=registry)

    if not previously_denied:
        # A complete baseline can close an unused slot without manufacturing any stop or position.
        empty_registry = registry
        empty_prefixes = []
        for prefix in (primary, backup):
            baseline = empty_registry.baseline(prefix.stream)
            empty_seal = ClosureWatermark(prefix.stream, scope.namespace, baseline, baseline,
                                          "", 0, expired.issuance).signed(empty_registry.anchor)
            rejects(ValueError, replace(prefix, chain="wrong-local-baseline").prepare_closure,
                    empty_seal, expiry, empty_registry)
            ready = prefix.prepare_closure(empty_seal, expiry, empty_registry)
            empty_registry, empty_receipt = empty_registry.confirm_closure(ready, expiry, publisher)
            empty_prefixes.append(ready.install_closure(empty_receipt, expiry, empty_registry, publisher))
        freed = expiry.retire_unused(proof, prefixes=empty_prefixes, registry=empty_registry)
        assert normal not in freed.slots and freed.incident_clear(expired.issuance)
        assert journal.entries == empty_registry.entries == empty_registry.positions == ()

    event = IssuerChange(stream, primary.applied + 1, primary.chain, key, expired.issuance)
    beyond_window = replace(event, seq=event.seq + scope.window)
    stalled, blocked, unchanged = expiry.ingest(primary, beyond_window, journal, verified=True)
    assert stalled == expiry and unchanged == journal and not blocked.covered()
    assert blocked.received == primary.received and blocked.acknowledged == primary.acknowledged
    assert deepcopy(blocked) == blocked
    rejects(ValueError, stalled.issue, 2, registry=registry)
    rejects(ValueError, expiry.ingest, primary, replace(event, key=live_key), journal, verified=True)
    expiry, primary, journal = expiry.ingest(primary, event, journal, verified=True)
    stop, = journal.entries
    assert expiry.slots[normal].stop_receipt == stop.hash
    assert stop.request == (first.hash if previously_denied else event.hash)
    assert not journal.active(key, expired.issuance)
    if not previously_denied:
        rejects(TimeoutError, registry.append, stop, publisher, reachable=False)
        registry, denial = registry.append(stop, publisher)
        rejects(ValueError, primary.publish_position, event, journal, registry, publisher)
        journal = deepcopy(journal).confirm(registry.append(stop, publisher)[1])
    rejects(TimeoutError, primary.publish_position, event, journal, registry, publisher, reachable=False)
    _, committed, fresh = primary.publish_position(event, journal, registry, publisher)
    assert fresh.position.denial_commitment == denial.commitment
    assert fresh.position.event_digest == event.hash
    assert len(committed.positions) == (2 if previously_denied else 1)

    baseline = registry.baseline(stream)
    seal = ClosureWatermark(stream, scope.namespace, baseline, (event.seq, event.hash), "", 0,
                            expired.issuance).signed(registry.anchor)
    # Local applied position alone is insufficient, including after independent position commit.
    rejects(ValueError, primary.prepare_closure, seal, expiry, registry)
    restarted = deepcopy(primary)
    rejects(ValueError, restarted.prepare_closure, seal, expiry, committed)
    rejects(ValueError, restarted.acknowledge, event, journal)
    assert committed.read_issuer_position(restarted.prepare_position(event, journal), publisher) == fresh
    primary = restarted.confirm_position(event, journal, fresh).acknowledge(event, journal)
    registry = committed
    assert len(registry.entries) == 1
    assert primary.acknowledged == event.seq

    for changes in (
        {"barrier": (event.seq - 1, event.previous)}, {"barrier": (event.seq + 1, "gap")},
        {"barrier": (event.seq, "wrong-chain")}, {"baseline": (9, "wrong-baseline")},
        {"stream": secondary}, {"stream": ("build", "primary", "elsewhere")},
        {"stream": ("wrong-issuer", "primary", stream[2])}, {"namespace": "wrong-namespace"},
        {"predecessor": "wrong-predecessor"}, {"after": 1}, {"through": live.issuance + 1},
    ):
        invalid = replace(seal, **changes).signed(registry.anchor)
        rejects(ValueError, primary.prepare_closure, invalid, expiry, registry)
        assert expiry.retire_unused(proof, prefixes=(primary, backup), registry=registry,
                                   journal=journal).slots[normal] == expiry.slots[normal]
    rejects(ValueError, primary.prepare_closure, replace(seal, signature="forged"), expiry, registry)

    late = IssuerChange(stream, event.seq + 1, event.hash, key, expired.issuance)
    later = IssuerChange(stream, event.seq + 1, event.hash, live_key, live.issuance)
    _, buffered, _ = expiry.ingest(primary, replace(late, seq=late.seq + 1), journal, verified=True)
    assert not buffered.covered() and buffered.prepare_closure(seal, expiry, registry).forked

    prepared = primary.prepare_closure(seal, expiry, registry)
    rejects(TimeoutError, registry.confirm_closure, prepared, expiry, publisher, reachable=False)
    rejects(ValueError, registry.confirm_closure, prepared, expiry, publisher + 1)
    _, contradictory, _ = expiry.ingest(prepared, late, journal, verified=True)
    held, unchanged_registry, result = contradictory.publish_closure(expiry, registry, publisher)
    assert held.forked and unchanged_registry is registry and result is None

    # If a position wins the independent CAS, a previously signed barrier cannot close.
    race_expiry, race, race_journal = expiry.ingest(primary, later, journal, verified=True)
    race_registry, race_denial = registry.append(race_journal.entries[-1], publisher)
    race_journal = race_journal.confirm(race_denial)
    _, race_registry, _ = race.publish_position(later, race_journal, race_registry, publisher)
    rejects(ValueError, race_registry.confirm_closure, prepared, race_expiry, publisher)

    _, registry, receipt = prepared.publish_closure(expiry, registry, publisher)
    assert expiry.retire_unused(proof, prefixes=(prepared, backup), registry=registry,
                               journal=journal).slots[normal] == expiry.slots[normal]
    prepared = deepcopy(prepared)
    _, contradictory, unchanged = expiry.ingest(prepared, late, journal, verified=True)
    assert unchanged == journal
    held, unchanged_registry, result = contradictory.publish_position(late, journal, registry, publisher)
    assert held.forked and unchanged_registry is registry and result is None
    held = contradictory.install_closure(receipt, expiry, registry, publisher)
    assert held.forked and not held.covered() and held.closure is None
    assert held.acknowledged == event.seq and deepcopy(held) == held
    assert registry.confirm_closure(prepared, expiry, publisher) == (registry, receipt)
    rejects(ValueError, prepared.install_closure, replace(receipt, signature="forged"), expiry,
            registry, publisher)
    primary = prepared.install_closure(receipt, expiry, registry, publisher)
    assert expiry.retire_unused(proof, prefixes=(primary,), registry=registry,
                               journal=journal).slots[normal] == expiry.slots[normal]

    backup_baseline = registry.baseline(secondary)
    backup_seal = replace(seal, stream=secondary, baseline=backup_baseline, barrier=backup_baseline)
    backup = backup.prepare_closure(backup_seal.signed(registry.anchor), expiry, registry)
    registry, backup_receipt = registry.confirm_closure(backup, expiry, publisher)
    backup = backup.install_closure(backup_receipt, expiry, registry, publisher)
    prefixes = primary, backup

    for inventory in ("local_holds", "independent_holds", "witness_holds"):
        pinned = getattr(proof, inventory) | frozenset({(*normal, "retained-proof")})
        assert normal in expiry.retire_unused(replace(proof, **{inventory: pinned}),
                                             prefixes=prefixes, registry=registry, journal=journal).slots
    assert normal in expiry.retire_unused(proof, prefixes=prefixes, registry=registry).slots
    undelivered = replace(primary, acknowledged=event.seq - 1)
    assert normal in expiry.retire_unused(proof, prefixes=(undelivered, backup),
                                         registry=registry, journal=journal).slots
    freed = expiry.retire_unused(proof, prefixes=prefixes, registry=registry, journal=journal)
    assert normal not in freed.slots and freed.incident_clear(expired.issuance)
    incident = freed.stop(expired.issuance, "incident", "verified-late-compromise", verified=True)
    assert not incident.incident_clear(expired.issuance) and normal not in incident.slots
    assert len(freed.slots) == len(expiry.slots) - 1
    assert freed.retire_unused(proof, prefixes=prefixes, registry=registry, journal=journal) == freed
    rejects(ValueError, expiry.restart, freed.checkpoint)
    freed = freed.restart(freed.checkpoint)
    assert not freed.admits(expired, 0, authenticated=True)
    assert freed.admits(live, 1, authenticated=True)
    issued, fresh_lifetime = freed.issue(2, registry=registry)
    assert fresh_lifetime.issuance > live.issuance and len(issued.slots) == issued.capacity

    source = digest(freed.checkpoint, [asdict(p) for p in prefixes])
    closed = replace(registry, fenced=True).close(journal, journal.confirmed, registry.chain,
                                                  registry.entry_root, source)
    assert closed.permits_open_from_checkpoint(source)
    assert not closed.permits_open_from_checkpoint(digest(expiry.checkpoint, [asdict(prepared)]))
    successor = replace(registry, term=2, publisher=publisher + 1)
    primary, backup = deepcopy(prefixes)
    assert primary.install_closure(receipt, freed, successor, successor.publisher) == primary
    assert successor.confirm_closure(prepared, freed, successor.publisher) == (successor, receipt)
    rejects(ValueError, primary.install_closure, receipt, freed, successor, publisher)
    primary = primary.resume_stream(successor, continuity_verified=True)
    rejects(ValueError, primary.resume_stream, successor, continuity_verified=False)
    rejects(ValueError, replace(primary, closure=None).resume_stream, successor, continuity_verified=True)
    renamed = replace(primary, stream=("build", "unbound-replacement", stream[2]))
    rejects(ValueError, renamed.resume_stream, successor, continuity_verified=True)
    assert freed.retirement_cutoff((renamed, backup), successor) == 0

    rejects(ValueError, freed.ingest, primary, late, journal, verified=False)
    held_state, held, unchanged = freed.ingest(primary, late, journal, verified=True)
    assert held_state == freed and held.forked and not held.covered() and unchanged == journal
    assert held.closure == receipt and held.acknowledged == event.seq
    assert deepcopy(held).closure == receipt
    rejects(ValueError, held.acknowledge, late, journal)
    assert unaffected.exact_count(journal, ["people/key"]) == 1
    assert backup.exact_count(journal, [live_key]) == 1

    # A separate order on the healthy stream accepts the next live-lifetime event.
    later_expiry, buffered, journal = freed.ingest(prepared, later, journal, verified=True)
    registry, live_denial = registry.append(journal.entries[-1], publisher)
    journal = journal.confirm(live_denial)
    rejects(ValueError, buffered.publish_position, later, journal, registry, publisher)
    advancing = buffered.install_closure(receipt, later_expiry, registry, publisher)
    advancing, registry, result = advancing.publish_position(later, journal, registry, publisher)
    advancing = advancing.confirm_position(later, journal, result).acknowledge(later, journal)
    assert advancing.acknowledged == later.seq and advancing.covered()
    assert advancing.acknowledge(event, journal) == advancing
    assert registry.confirm_closure(prepared, expiry, publisher) == (registry, receipt)
    stale = replace(seal, predecessor=receipt.signature, after=expired.issuance, through=live.issuance)
    rejects(ValueError, advancing.prepare_closure, stale.signed(registry.anchor), later_expiry, registry)
    next_seal = replace(stale, barrier=(later.seq, later.hash)).signed(registry.anchor)
    next_pending = advancing.prepare_closure(next_seal, later_expiry, registry)
    _, registry, next_receipt = next_pending.publish_closure(later_expiry, registry, publisher)
    advancing = next_pending.install_closure(next_receipt, later_expiry, registry, publisher)
    assert advancing.closure.watermark.through > receipt.watermark.through
    assert registry.confirm_closure(prepared, expiry, publisher) == (registry, receipt)
    rejects(ValueError, primary.resume_stream, registry, continuity_verified=True)
    rejects(ValueError, advancing.prepare_closure, seal, later_expiry, registry)
    rejects(ValueError, later_expiry.retire_unused, replace(proof, through=live.issuance),
            prefixes=(advancing, backup), registry=registry, journal=journal)


def main():
    integrated_spec = Path(__file__).resolve().parents[1] / "generalized-ontology-and-principals.md"
    main_spec = Path(sys.argv[1]) if len(sys.argv) > 1 else integrated_spec
    mutations = deploy_fixture_cases(main_spec.read_text())
    print(f"PASS published deploy observations, sealed workload and author duty ({mutations} policy mutations)")
    print("PASS synthetic exclusive-group admission, same-actor refusal, distinct-verifier veto and exact replay")
    print("PASS synthetic host create/replay, exact obligation target, one-shot deploy and zero instance ceremonies")
    print("PASS synthetic consumed vote across session expiry, logout and clean turnover, CI credential expiry and verified stops")
    issuer_prefix_cases()
    print("PASS synthetic issuer gap, keyed denial, unaffected coverage and ordered full acknowledgement")
    reused_issuer_denial_cases()
    print("PASS synthetic reused denial, independent issuer positions 9 -> 10 -> 11, readback and fork hold")
    floor_cases()
    print("PASS synthetic local denial, ordered floor append/confirmation, outages, repair and exact clean close")
    recertification_cases()
    print("PASS synthetic unrelated logout, bounded recertification, superseded builder and sticky denial hold")
    identity_cases()
    print("PASS synthetic credential ceiling, sponsor and live group intersection")
    cases = gate_cases()
    print(f"PASS synthetic gate snapshot, continuity and {cases} release implication cases")

    print("PASS synthetic stable binding consumption, gate replacement and worked workflow linkage")
    cycles = natural_expiry_cases()
    print(f"PASS synthetic natural expiry ({cycles} cycles, zero churn stops, 4 reserved slots), "
          "pinned incident, interrupted outbox, verified clock and restart")
    for previously_denied in (False, True):
        issuer_retirement_case(previously_denied)
    print("PASS synthetic remote expiry, fresh issuer position, closure CAS/readback, "
          "reclamation and contradiction hold (unused and already denied)")


if __name__ == "__main__":
    main()
