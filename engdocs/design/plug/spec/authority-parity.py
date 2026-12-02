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


@dataclass(frozen=True)
class Journal:
    term: int
    anchor: str
    entries: tuple = ()
    confirmed: int = 0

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
        return replace(self, confirmed=max(self.confirmed, entry.seq))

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

    @property
    def hash(self):
        return digest(self.stream, self.seq, self.previous, self.key, self.lifetime)


@dataclass(frozen=True)
class IssuerPrefix:
    stream: tuple
    applied: int
    chain: str
    acknowledged: int
    received: tuple = ()
    forked: bool = False

    def ingest(self, event, local, *, verified):
        if (not verified or event.stream != self.stream
                or not event.key.startswith(self.stream[0] + "/")):
            raise ValueError("unverified issuer change")
        for known, _ in self.received:
            if event.seq == known.seq:
                return (self if event == known else replace(self, forked=True)), local
        if event.seq <= self.applied:
            raise ValueError("change predates the verified baseline")

        # Exact keyed denial can commit while issuer-prefix coverage is held.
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
        return not self.forked and all(event.seq <= self.applied for event, _ in self.received)

    def acknowledge(self, event, local):
        stop = next((stop for known, stop in self.received if known == event), None)
        if (stop is None or self.forked or event.seq > self.applied
                or event.seq > self.acknowledged + 1 or local.status(stop) != "acknowledged"):
            raise ValueError("issuer acknowledgement pending")
        return replace(self, acknowledged=max(self.acknowledged, event.seq))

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
    floor = Floor(1, 10, local.anchor, "live-store")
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

    contiguous, local = gap.ingest(earlier, local, verified=True)
    assert contiguous.covered() and contiguous.applied == 11 and contiguous.chain == later.hash
    assert not local.active(earlier.key) and contiguous.admit_frame(waiting_frame, local) is None
    assert contiguous.exact_count(local, [earlier.key, later.key, "build/other"]) == 1
    assert unaffected.exact_count(local, ["people/key"]) == 1
    floor, receipt = floor.append(local.entries[-1], floor.publisher)
    rejects(ValueError, contiguous.acknowledge, earlier, local)  # durable confirmation still pending
    local = local.confirm(receipt)
    rejects(ValueError, contiguous.acknowledge, later, local)  # upstream order still matters
    acked = contiguous.acknowledge(earlier, local).acknowledge(later, local)
    assert acked.acknowledged == 11 and acked.acknowledge(later, local) == acked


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
class Obligation:
    action_instance: str
    scope: str
    gate: str
    epoch: int
    policy: str
    workload: str


@dataclass(frozen=True)
class Decision:
    obligation: Obligation
    outcome: str
    observations: tuple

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

    obligation = Obligation("release#1", "scope", "gate", 1, "policy", "artifact")
    accepted = Decision(obligation, "success", ("human:alice", "verifier:one"))
    assert accepted.permits(obligation, True)
    assert not accepted.permits(obligation, False)
    for field, value in (("epoch", 2), ("scope", "other"), ("gate", "other"),
                         ("workload", "next"), ("policy", "new"),
                         ("action_instance", "release#2")):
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
    session: str
    issuing_term: int
    expires_at: int
    sources: tuple
    require_live_session: bool = False

    @property
    def incident_key(self):
        return f"{self.session}:compromise"

    def mark_compromised(self, journal, *, verified):
        if not verified:
            raise ValueError("unverified compromise")
        return journal.stop(self.incident_key, "verified-compromise")

    def continuous(self, journal, now):
        return (all(journal.active(key) for key in self.sources)
                and journal.active(self.incident_key)
                and (not self.require_live_session
                     or (journal.term == self.issuing_term and now < self.expires_at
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


def link_deploy_obligation(fragment, policy):
    """Check the published cross-node deployment binding against its two workflows."""
    fixture_object(fragment, {"types", "workflows", "edge_kinds"})
    subject = fragment["types"]["release"]
    subject_flow = fragment["workflows"][subject["workflow"]]
    action = subject_flow["actions"]["deploy"]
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
    outcome_actions = fragment["workflows"][gate_type["workflow"]]["actions"]
    for outcome in ("on_success", "on_failure"):
        linked = outcome_actions.get(policy[outcome])
        if not linked or "obligation" in linked:
            raise ValueError("unbound gate outcome")
    return subject["workflow"], gate_type["workflow"]


def fixture_json(text, name):
    return json.loads(text.split(f"<!-- {name} -->\n```json\n", 1)[1].split("\n```", 1)[0])


def obligation_fixture_cases(text, policy):
    fragment = fixture_json(text, "deploy-obligation-example")
    assert link_deploy_obligation(fragment, policy) == ("shipment", "assessment")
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
    del broken["workflows"]["shipment"]["actions"]["deploy"]["obligation"]["workload_fields"]
    rejects(ValueError, link_deploy_obligation, broken, policy)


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
        return digest(bound.action_instance, bound.scope, bound.gate, bound.epoch,
                      bound.policy, self.duty, artifact)


def create_release(author_credential, artifact, key, *, prior=None, subject_right=True,
                   gate_right=True, proposed_gate=None):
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
    obligation = Obligation("release#1/deploy", "shipment-scope", "review#1", 1, "deploy_review", "")
    created = CreatedRelease(request, (author_credential.actor, author_credential.sponsor), obligation)
    return replace(created, obligation=replace(obligation, workload=created.workload_for(artifact)))


def require_target(obligation, bindings):
    targets = [gate for action, gate in bindings if action == obligation.action_instance]
    owners = [action for action, gate in bindings if gate == obligation.gate]
    if targets != [obligation.gate] or owners != [obligation.action_instance]:
        raise ValueError("binding needs one exact target and one owner per gate epoch")


def creation_fixture_cases(author, artifact):
    created = create_release(author, artifact, "req-1")
    bound = created.obligation
    assert (bound.gate, bound.epoch, bound.policy) == ("review#1", 1, "deploy_review")
    assert (created.state, created.observations, created.ceremonies) == ("pending", (), 0)
    assert created.duty == (author.actor, author.sponsor)
    assert bound.workload == created.workload_for(artifact)
    later_credential = replace(author, sponsor="reviewer-b")
    assert create_release(later_credential, artifact, "req-1", prior=created) is created
    rejects(ValueError, create_release, later_credential, "other", "req-1", prior=created)
    rejects(ValueError, create_release, author, artifact, "req-1", prior=created, gate_right=False)
    rejects(ValueError, create_release, author, None, "req-1")
    rejects(ValueError, create_release, author, artifact, "req-1", subject_right=False)
    rejects(ValueError, create_release, author, artifact, "req-1", proposed_gate="review#2")
    pair = (bound.action_instance, bound.gate)
    require_target(bound, (pair,))
    wrong = (bound.action_instance, "review#2")
    other_owner = ("release#2/deploy", bound.gate)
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


def apply_once(decision, target, actor, request_key, *, may_execute, receipt=None):
    """Model one committed effect for this instance and its authorized replay."""
    if not decision.permits(target, may_execute):
        raise ValueError("current right and exact successful decision required")
    application = (target.action_instance, target.gate, target.epoch, target.workload)
    result = (actor, request_key, application)
    if receipt is None:
        return result
    if receipt != result:
        raise ValueError("instance already consumed")
    return receipt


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
    obligation_fixture_cases(text, policy)
    mutations = deploy_policy_mutation_cases(policy)
    artifact = "sha256:fixture-artifact"
    author = Credential("agent-author", "human-author", frozenset({"shipment-scope"}))
    created = creation_fixture_cases(author, artifact)
    duty = created.duty

    def keys(name, observations):
        return {vote.count_key for vote in observations if eligible_vote(policy, leaves[name], vote, duty)}

    def quorum(name, observations):
        return len(keys(name, observations)) >= leaves[name]["min"]

    def settle(*observations, admitted_veto=False):
        return decision(quorum("human_approval", observations), quorum("verification", observations),
                        admitted_veto or quorum("veto", observations), due=False, covered=True)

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
    released = Decision(bound, outcome, (a, b, ci))
    assert released.permits(bound, True) and not released.permits(bound, False)
    altered = replace(bound, workload=created.workload_for("sha256:other-artifact"))
    assert not released.permits(altered, True)
    receipt = apply_once(released, bound, "operator", "deploy-1", may_execute=True)
    assert apply_once(released, bound, "operator", "deploy-1", receipt=receipt, may_execute=True) is receipt
    rejects(ValueError, apply_once, released, bound, "operator", "deploy-2", receipt=receipt, may_execute=True)
    rejects(ValueError, apply_once, released, altered, "operator", "deploy-1", receipt=receipt, may_execute=True)
    rejects(ValueError, apply_once, released, bound, "operator", "deploy-1", may_execute=False, receipt=receipt)
    session_cases(released, leaves["human_approval"])
    return mutations


def main():
    integrated_spec = Path(__file__).resolve().parents[1] / "generalized-ontology-and-principals.md"
    main_spec = Path(sys.argv[1]) if len(sys.argv) > 1 else integrated_spec
    mutations = deploy_fixture_cases(main_spec.read_text())
    print(f"PASS published deploy observations, sealed workload and author duty ({mutations} policy mutations)")
    print("PASS synthetic host create/replay, exact obligation target, one-shot deploy and zero instance ceremonies")
    print("PASS synthetic consumed vote across expiry, logout and clean turnover, verified stops and sealed history")
    issuer_prefix_cases()
    print("PASS synthetic issuer gap, keyed denial, unaffected coverage and ordered full acknowledgement")
    floor_cases()
    print("PASS synthetic local denial, ordered floor append/confirmation, outages, repair and exact clean close")
    recertification_cases()
    print("PASS synthetic unrelated logout, bounded recertification, superseded builder and sticky denial hold")
    identity_cases()
    print("PASS synthetic credential ceiling, sponsor and live group intersection")
    cases = gate_cases()
    print(f"PASS synthetic gate snapshot, continuity and {cases} release implication cases")


if __name__ == "__main__":
    main()
