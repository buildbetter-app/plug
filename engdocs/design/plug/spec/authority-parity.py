"""Synthetic authority discriminators. No deployed service or cryptography is exercised."""
from dataclasses import dataclass, replace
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
    # A direct stop may invalidate a different actor's positive quorum at
    # protected action time. It does not erase historical evidence or a veto.
    journal = Journal(1, "adopted")
    assert live_positive(accepted, obligation, journal, "caller", "voter-old-session")
    unrelated, _ = journal.stop("other-session", "unrelated-logout")
    assert live_positive(accepted, obligation, unrelated, "caller", "voter-old-session")
    stopped, _ = unrelated.stop("voter-old-session", "voter-logout")
    assert stopped.active("caller") and stopped.active("voter-new-session")
    assert not live_positive(accepted, obligation, stopped, "caller", "voter-old-session")
    assert accepted.observations == ("human:alice", "verifier:one")
    assert decision(positive=False, additional=True, admitted_veto=True,
                    due=False, covered=False) == "failure"
    return cases


def live_positive(accepted, obligation, journal, actor_key, recorded_voter_key):
    return (accepted.permits(obligation, journal.active(actor_key))
            and journal.active(recorded_voter_key))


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
        fixture_object(leaf, {"id", "min", "statement", "eligible", "collapse_via"}, {"exclude", "require_presence"})
        if leaf["id"] in leaves or type(leaf["min"]) is not int or leaf["min"] <= 0 or leaf["collapse_via"] != "self":
            raise ValueError("invalid leaf")
        eligible = fixture_object(leaf["eligible"], {"principal_types"}, {"protected_field", "member_of"})
        statement = statements.get(leaf["statement"])
        if not statement or set(eligible["principal_types"]) != {registry[i] for i in statement["issuers"]}:
            raise ValueError("unbound type or statement")
        if "member_of" in eligible and eligible["member_of"] != {"id": "0000000001", "branch": 0}:
            raise ValueError("unbound group")
        if "protected_field" in eligible and eligible["protected_field"] != {"employment": "current"}:
            raise ValueError("unbound protected field/value")
        for duty in leaf.get("exclude", []):
            fixture_object(duty, {"duty", "key"})
            if duty["duty"] != "guarded_subject_author" or duty["key"] != "person_or_issuing_user_sponsor":
                raise ValueError("unbound author duty")
        if type(leaf.get("require_presence", False)) is not bool:
            raise ValueError("invalid presence flag")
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
    if (not relation or relation["source_types"] != ["release"]
            or relation["target_arms"] != ["local"] or relation["on_delete"] != "restrict"
            or len(relation["target_types"]) != 1):
        raise ValueError("unbound obligation relation")
    gate_type = fragment["types"][relation["target_types"][0]]
    if obligation["policy"] != "deploy_review" or gate_type.get("attestation_policy") != obligation["policy"]:
        raise ValueError("gate policy mismatch")
    fields = obligation["workload_fields"]
    if fields != ["artifact_digest"] or subject["fields"].get(fields[0], {}).get("write") != "protected":
        raise ValueError("unsealed workload")
    outcome_actions = fragment["workflows"][gate_type["workflow"]]["actions"]
    for outcome in ("on_success", "on_failure"):
        linked = outcome_actions.get(policy[outcome])
        if not linked or "obligation" in linked:
            raise ValueError("unbound gate outcome")
    return subject["workflow"], gate_type["workflow"]


def obligation_fixture_cases(text, policy):
    import json
    from copy import deepcopy

    source = text.split("<!-- deploy-obligation-example -->\n```json\n", 1)[1].split("\n```", 1)[0]
    fragment = json.loads(source)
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


def deploy_fixture_cases(main_spec):
    from copy import deepcopy
    source = main_spec.read_text().split("<!-- deploy-policy-example -->\n```json\n", 1)[1].split("\n```", 1)[0]
    policy = json.loads(source)["attestation_policies"]["deploy_review"]
    leaves = compile_deploy_fixture(policy)
    obligation_fixture_cases(main_spec.read_text(), policy)
    bad = deepcopy(policy)
    bad["success"]["all_of"][0]["exclude"][0]["duty"] = "unbound_duty"
    rejects(ValueError, compile_deploy_fixture, bad)
    bad = deepcopy(policy)
    del bad["success"]["all_of"][0]["id"]
    rejects(ValueError, compile_deploy_fixture, bad)
    bad = deepcopy(policy)
    bad["success"]["all_of"][0]["statement"] = "missing_statement"
    rejects(ValueError, compile_deploy_fixture, bad)
    bad = deepcopy(policy)
    bad["success"]["all_of"][0]["exclude"] = [{"field": "authored_by"}]
    rejects(ValueError, compile_deploy_fixture, bad)

    # Facts in this fixture are verified inputs for one sealed deployment epoch.
    author = "agent-author"
    authoring_sponsor = "human-author"

    def counts(leaf, actor, actor_type, presence, sealed_author, counted_key=None):
        if actor_type not in leaf["eligible"]["principal_types"]:
            return False
        if leaf.get("require_presence") and not presence:
            return False
        if leaf.get("exclude"):
            if sealed_author is None or actor in sealed_author or counted_key in sealed_author:
                return False
        return True

    duty = {author, authoring_sponsor}
    human = leaves["human_approval"]
    ci = leaves["verification"]
    assert counts(ci, "ci-1", "ci_verifier", False, duty)
    assert not counts(human, "ci-1", "ci_verifier", False, duty)
    assert not counts(human, "reviewer-a", "human", False, duty)
    assert not counts(human, author, "human", True, duty)
    assert not counts(human, authoring_sponsor, "human", True, duty)
    assert not counts(human, "other-credential", "human", True, duty, counted_key=authoring_sponsor)
    later_sponsor = "reviewer-b"
    assert counts(human, later_sponsor, "human", True, duty)
    assert not counts(human, "reviewer-a", "human", True, None)
    approvals = {p for p in [authoring_sponsor, "reviewer-a", "reviewer-a", "reviewer-b"] if counts(human, p, "human", True, duty)}
    assert len(approvals) == human["min"] == 2 and ci["min"] == 1
    veto = leaves["veto"]
    assert veto["statement"] == "ci_fail"
    assert counts(veto, "ci-1", "ci_verifier", False, duty)
    assert decision(positive=len(approvals) == 2, additional=True,
                    admitted_veto=False, due=False, covered=True) == "success"
    assert decision(positive=len(approvals) == 2, additional=True,
                    admitted_veto=True, due=False, covered=True) == "failure"


def main():
    integrated_spec = Path(__file__).resolve().parents[1] / "generalized-ontology-and-principals.md"
    main_spec = Path(sys.argv[1]) if len(sys.argv) > 1 else integrated_spec
    deploy_fixture_cases(main_spec)
    print("PASS published deploy policy, issuer links, leaf assurance and sealed author duty")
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
