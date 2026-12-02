"""Synthetic model of the authority amendment. Uses no service or external inputs."""
from dataclasses import dataclass, replace
from itertools import product


@dataclass(frozen=True)
class Authority:
    generation: int = 0
    certificate: int = 0
    floor: int = 0
    stopped: frozenset = frozenset()
    hold: bool = False

    def stop(self, key, may_weaken_denial=False):
        return replace(
            self,
            generation=self.generation + 1,
            floor=self.floor + 1,
            stopped=self.stopped | {key},
            hold=self.hold or may_weaken_denial,
        )

    def certify(self, source_generation):
        if source_generation != self.generation:
            return self
        return replace(self, certificate=source_generation)

    def evaluate(self, key, pinned_generation, floor):
        if floor != self.floor or pinned_generation != self.generation:
            return "unavailable"
        if key in self.stopped:
            return "deny"
        if self.certificate != self.generation or self.hold:
            return "unavailable"
        return "allow"


def authority_cases():
    ready = Authority()
    assert ready.evaluate("group", 0, 0) == "allow"
    stopped = ready.stop("group")
    assert stopped.stopped == {"group"}
    assert stopped.evaluate("group", 0, 1) == "unavailable"
    assert stopped.evaluate("group", 1, 1) == "deny"
    assert stopped.evaluate("unrelated", 1, 1) == "unavailable"
    stopped_again = stopped.stop("credential")
    assert stopped_again.certify(1) == stopped_again
    current = stopped_again.certify(2)
    assert current.evaluate("group", 2, 2) == "deny"
    assert current.evaluate("credential", 2, 2) == "deny"
    assert current.evaluate("unrelated", 2, 2) == "allow"
    assert ready.evaluate("group", 0, current.floor) == "unavailable"
    held = current.stop("restriction", may_weaken_denial=True).certify(3)
    assert held.evaluate("unrelated", 3, 3) == "unavailable"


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
    return cases


def main():
    authority_cases()
    print("PASS synthetic stop, stale certificate, recertification, hold and floor")
    identity_cases()
    print("PASS synthetic credential ceiling, sponsor and live group intersection")
    cases = gate_cases()
    print(f"PASS synthetic gate snapshot, continuity and {cases} release implication cases")


if __name__ == "__main__":
    main()
