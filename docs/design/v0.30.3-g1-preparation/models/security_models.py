#!/usr/bin/env python3
"""Finite abstract design models; no CyxiaOS implementation is executed.

All transitions are deliberately atomic sequential interleavings. No weak-memory,
hardware-isolation, persistence, real-time, fairness or native-code proof follows.
Small bounds reduce the design state space and are NOT DeploymentProfile values.
Only Python's standard library is required.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import platform
import sys
import time
from collections import Counter, deque
from dataclasses import asdict, dataclass, replace
from pathlib import Path
from typing import Any


def serial(value: Any) -> Any:
    if hasattr(value, "__dataclass_fields__"):
        return asdict(value)
    return value


def explore(model, mutant: str | None, state_limit: int) -> dict:
    """BFS to reachable-state closure, or first property violation/explicit limit."""
    initial = model.initial()
    parent = {initial: None}
    incoming = {}
    queue = deque([initial])
    events = Counter()
    coverage = set()
    edges = 0
    started = time.perf_counter()
    violation = None
    incomplete = False
    while queue and violation is None:
        before = queue.popleft()
        coverage.update(model.state_coverage(before))
        for event, after in model.successors(before, mutant):
            edges += 1
            events[event["action"] + ":" + event["result"]] += 1
            coverage.update(model.edge_coverage(before, event, after))
            errors = model.check(before, event, after)
            if errors:
                path = []
                cursor = before
                while parent[cursor] is not None:
                    predecessor = parent[cursor]
                    path.append({"before": serial(predecessor),
                                 "event": incoming[cursor], "after": serial(cursor)})
                    cursor = predecessor
                path.reverse()
                path.append({"before": serial(before), "event": event,
                             "after": serial(after)})
                violation = {"properties": errors, "transition_count": len(path),
                             "shortest_bfs_counterexample": path}
                break
            if after not in parent:
                if len(parent) >= state_limit:
                    incomplete = True
                    break
                parent[after] = before
                incoming[after] = event
                queue.append(after)
        if incomplete:
            break
    missing = sorted(set(model.required_coverage) - coverage)
    closed = not incomplete and not queue and violation is None
    good = closed and not missing and len(parent) > 1 and edges > 0
    return {
        "model": model.name,
        "mutation": mutant,
        "result": "COUNTEREXAMPLE" if violation else (
            "BOUNDED_STATE_SPACE_OK" if good else "INCOMPLETE_OR_COVERAGE_MISSING"),
        "reachable_states_discovered": len(parent),
        "transitions_checked": edges,
        "reachable_state_closure_completed": closed,
        "state_limit_reached": incomplete,
        "required_coverage": list(model.required_coverage),
        "coverage_observed": sorted(coverage),
        "coverage_missing": missing,
        "event_counts": dict(sorted(events.items())),
        "counterexample": violation,
        "elapsed_seconds_host_only": round(time.perf_counter() - started, 6),
    }


@dataclass(frozen=True)
class OffState:
    # 0=ATTACHED session1, 1=OFF committed, 2=DETACHED, 3=ATTACHED session2.
    stage: int = 0
    # Per-key phase: 0 unseen, 1 admitted, 2 terminal, 3 ACKed/retired marker.
    operations: tuple[int, ...] = (0, 0, 0, 0, 0)
    local_done: int = 0


class OffModel:
    name = "optional_source_gate"
    # Session-1 four message classes plus one fresh session-2 RULE_ONLY request.
    kinds = ("RULE_ONLY", "AI_ASSISTED", "AUTHORIZED_TRIAL", "FINDING", "RULE_ONLY")
    sessions = (1, 1, 1, 1, 2)
    roles = (2, 8, 11)
    required_coverage = tuple(
        ["on_admits_" + k for k in kinds[:4]]
        + ["off_rejects_" + k for k in kinds[:4]]
        + ["off_local_role" + str(r) for r in roles]
        + ["off_old_query", "off_old_ack", "detached_with_pending",
           "reattach_rejects_old_session", "reattach_accepts_fresh_session"]
    )
    mutants = ("flags_zero_bypasses_off", "off_deletes_old_obligations")
    bounds = {"scopes": 1, "sessions": 2, "optional_request_keys": 5,
              "local_roles": [2, 8, 11], "phase_values_per_key": 4}
    associated_test_ids = ["V303-ARCH-104"]

    def initial(self):
        return OffState()

    @staticmethod
    def open_session(state):
        return 1 if state.stage == 0 else (2 if state.stage == 3 else None)

    def successors(self, s, mutant):
        if s.stage == 0:
            operations = ((0,) * 5 if mutant == "off_deletes_old_obligations"
                          else s.operations)
            yield {"action": "commit_off", "result": "COMMITTED"}, replace(
                s, stage=1, operations=operations)
        if s.stage == 1:
            # Trusted environment assumption: optional execution references are
            # quiescent and fenced. Business obligations need not be terminal.
            yield {"action": "prove_optional_quiescence", "result": "DETACHED"}, replace(s, stage=2)
        if s.stage == 2:
            yield {"action": "authenticated_reattach", "result": "SESSION_2"}, replace(s, stage=3)
        for key, phase in enumerate(s.operations):
            event = {"action": "submit_optional", "key": key,
                     "kind": self.kinds[key], "trusted_session": self.sessions[key]}
            active = self.open_session(s)
            allowed = active is not None and self.sessions[key] == active
            if (mutant == "flags_zero_bypasses_off" and self.kinds[key] == "RULE_ONLY"
                    and active is None):
                allowed = True
            if not allowed:
                result = "OFF" if active is None else "STALE_SESSION"
                yield dict(event, result=result), s
            elif phase == 0:
                ops = list(s.operations); ops[key] = 1
                yield dict(event, result="ADMITTED"), replace(s, operations=tuple(ops))
            else:
                yield dict(event, result="STALE_KEY" if phase == 3 else "ORIGINAL_STATE"), s
            if phase:
                yield {"action": "query_old", "key": key, "result": "ORIGINAL_STATE"}, s
            if phase == 1:
                ops = list(s.operations); ops[key] = 2
                yield {"action": "complete_old", "key": key, "result": "TERMINAL"}, replace(s, operations=tuple(ops))
            if phase == 2:
                ops = list(s.operations); ops[key] = 3
                yield {"action": "ack_old", "key": key, "result": "ACKED"}, replace(s, operations=tuple(ops))
        for index, role in enumerate(self.roles):
            if not s.local_done & (1 << index):
                yield {"action": "local_work", "role": role, "result": "LEGAL_LOCAL_WORK"}, replace(
                    s, local_done=s.local_done | (1 << index))

    def check(self, before, event, after):
        errors = []
        if any(b and a < b for b, a in zip(before.operations, after.operations)):
            errors.append("old_obligation_phase_must_not_regress_or_disappear")
        if event["action"] == "submit_optional" and event["result"] == "ADMITTED":
            expected_session = self.open_session(before)
            if expected_session is None or event["trusted_session"] != expected_session:
                errors.append("optional_admission_requires_open_gate_and_current_trusted_session")
            if before.operations[event["key"]] != 0:
                errors.append("admission_is_at_most_once_per_key")
        if event["action"] in ("commit_off", "prove_optional_quiescence", "authenticated_reattach"):
            if after.operations != before.operations or after.local_done != before.local_done:
                errors.append("attachment_transition_cannot_reset_base_state")
        if after.local_done | before.local_done != after.local_done:
            errors.append("local_progress_must_not_be_erased")
        return errors

    def state_coverage(self, s):
        return {"detached_with_pending"} if s.stage == 2 and 1 in s.operations else set()

    def edge_coverage(self, s, e, after):
        cov = set()
        if e["action"] == "submit_optional":
            if s.stage == 0 and e["result"] == "ADMITTED": cov.add("on_admits_" + e["kind"])
            if s.stage in (1, 2) and e["result"] == "OFF": cov.add("off_rejects_" + e["kind"])
            if s.stage == 3 and e["result"] == "STALE_SESSION": cov.add("reattach_rejects_old_session")
            if s.stage == 3 and e["result"] == "ADMITTED": cov.add("reattach_accepts_fresh_session")
        if s.stage in (1, 2):
            if e["action"] == "local_work": cov.add("off_local_role" + str(e["role"]))
            if e["action"] == "query_old": cov.add("off_old_query")
            if e["action"] == "ack_old": cov.add("off_old_ack")
        return cov


@dataclass(frozen=True)
class EpochState:
    epochs: tuple[int, int] = (1, 1)
    live: tuple[bool, bool] = (True, True)
    placements: tuple[int, int] = (0, 0)
    attached: bool = True
    controller_epoch: int = 11
    authority_epoch: int = 7
    old_obligation: int = 1


class EpochModel:
    name = "independent_brain_epochs"
    maximum_epoch = 3
    brain_names = ("operator", "security")
    forbidden = ("tls_private_key_read", "raw_audit_ack", "capability_write",
                 "budget_write", "device_reset")
    bounds = {"brains": 2, "epochs_per_brain": [1, 2, 3], "placements": 2,
              "attachment_states": 2, "unchanged_controller_epoch": 11,
              "unchanged_authority_epoch": 7, "preserved_old_obligation": 1}
    associated_test_ids = ["V303-ARCH-102", "V303-ARCH-108"]
    required_coverage = tuple(
        [f"{name}_{event}" for name in brain_names for event in
         ("rebuilt", "migration", "current_message", "stale_message_rejected",
          "counter_exhausted", "cross_brain_claim_rejected", "off_message_rejected")]
        + [f"{name}_denied_{op}" for name in brain_names for op in
           ("tls_private_key_read", "raw_audit_ack", "capability_write",
            "budget_write", "device_reset")])
    mutants = ("rebuild_changes_controller", "migration_bumps_epoch",
               "accept_stale_message", "wrap_exhausted_epoch")

    def initial(self): return EpochState()

    def successors(self, s, mutant):
        yield {"action": "toggle_attachment", "result": "TOGGLED"}, replace(s, attached=not s.attached)
        for b, name in enumerate(self.brain_names):
            moved = list(s.placements); moved[b] ^= 1
            epochs = list(s.epochs)
            if mutant == "migration_bumps_epoch" and epochs[b] < self.maximum_epoch:
                epochs[b] += 1
            yield {"action": "migrate", "brain": b, "result": "MOVED"}, replace(
                s, placements=tuple(moved), epochs=tuple(epochs))
            if s.live[b]:
                live = list(s.live); live[b] = False
                yield {"action": "fence_brain", "brain": b, "result": "FENCED"}, replace(s, live=tuple(live))
            else:
                if s.epochs[b] == self.maximum_epoch and mutant != "wrap_exhausted_epoch":
                    yield {"action": "rebuild", "brain": b, "result": "COUNTER_EXHAUSTED"}, s
                else:
                    epochs = list(s.epochs)
                    epochs[b] = 1 if s.epochs[b] == self.maximum_epoch else s.epochs[b] + 1
                    live = list(s.live); live[b] = True
                    yield {"action": "rebuild", "brain": b, "result": "REBUILT"}, replace(
                        s, epochs=tuple(epochs), live=tuple(live),
                        controller_epoch=s.controller_epoch + (mutant == "rebuild_changes_controller"))
            for claimed_brain in (b, 1 - b):
                for message_epoch in range(1, self.maximum_epoch + 1):
                    event = {"action": "message", "brain": b, "claimed_brain": claimed_brain,
                             "message_epoch": message_epoch}
                    if claimed_brain != b: result = "WRONG_SOURCE"
                    elif not s.attached: result = "OFF"
                    elif not s.live[b]: result = "FENCED"
                    elif message_epoch != s.epochs[b] and not (
                            mutant == "accept_stale_message" and message_epoch < s.epochs[b]): result = "STALE"
                    else: result = "RECORDED_SUGGESTION_ONLY"
                    yield dict(event, result=result), s
            for operation in self.forbidden:
                yield {"action": "forbidden_operation", "brain": b,
                       "operation": operation, "result": "DENIED"}, s

    def check(self, before, event, after):
        errors = []
        if (after.controller_epoch, after.authority_epoch, after.old_obligation) != (11, 7, 1):
            errors.append("brain_or_attachment_lifecycle_cannot_change_base_authority_or_debt")
        if event["action"] == "rebuild" and event["result"] == "REBUILT":
            b = event["brain"]
            if before.live[b] or before.epochs[b] >= self.maximum_epoch:
                errors.append("rebuild_requires_fenced_instance_and_unexhausted_counter")
            expected = list(before.epochs); expected[b] += 1
            if after.epochs != tuple(expected): errors.append("only_rebuilt_brain_advances_once_without_wrap")
        elif after.epochs != before.epochs:
            errors.append("migration_attachment_and_messages_do_not_change_brain_epochs")
        if event["action"] == "message" and event["result"] == "RECORDED_SUGGESTION_ONLY":
            b = event["brain"]
            if (not before.attached or not before.live[b] or event["claimed_brain"] != b
                    or event["message_epoch"] != before.epochs[b]):
                errors.append("message_requires_actual_brain_current_epoch_and_open_gate")
        if event["action"] == "forbidden_operation" and event["result"] != "DENIED":
            errors.append("neither_brain_has_privileged_execution_authority")
        return errors

    def state_coverage(self, s): return set()

    def edge_coverage(self, s, e, after):
        cov = set()
        if "brain" not in e: return cov
        name = self.brain_names[e["brain"]]
        if e["action"] == "rebuild" and e["result"] == "REBUILT": cov.add(name + "_rebuilt")
        if e["action"] == "rebuild" and e["result"] == "COUNTER_EXHAUSTED": cov.add(name + "_counter_exhausted")
        if e["action"] == "migrate": cov.add(name + "_migration")
        if e["action"] == "message":
            result = e["result"]
            if result == "RECORDED_SUGGESTION_ONLY": cov.add(name + "_current_message")
            if result == "STALE" and e["message_epoch"] < s.epochs[e["brain"]]: cov.add(name + "_stale_message_rejected")
            if result == "WRONG_SOURCE": cov.add(name + "_cross_brain_claim_rejected")
            if result == "OFF": cov.add(name + "_off_message_rejected")
        if e["action"] == "forbidden_operation": cov.add(name + "_denied_" + e["operation"])
        return cov


@dataclass(frozen=True, order=True)
class Suggestion:
    stream: int
    seq: int
    digest: str
    terminal: bool = False
    references: int = 1
    consumed: bool = False


@dataclass(frozen=True)
class RetirementState:
    highwater: tuple[int, int] = (0, 0)
    slots: tuple[Suggestion, ...] = ()
    # Observer-only history used by the checker, NOT proposed runtime storage.
    seen: tuple[tuple[int, int, str], ...] = ()


class RetirementModel:
    name = "bounded_suggestion_retirement"
    maximum_seq = 2
    slot_capacity = 2
    bounds = {"authenticated_streams": 2, "valid_sequences_each": [1, 2],
              "digests": ["A", "B"], "shared_slots": 2,
              "references_each": [0, 1], "observer_only_history_max_keys": 4}
    associated_test_ids = ["V303-ARCH-103"]
    required_coverage = ("both_streams_accepted", "same_digest_original_state",
                         "different_digest_conflict", "retired_key_stale",
                         "skipped_lower_sequence_stale", "full_preserves_watermark",
                         "counter_exhaustion_rejected", "retirement_after_all_conditions",
                         "retirement_blocked_by_references", "local_rules_continue_when_full",
                         "local_rules_continue_when_exhausted")
    mutants = ("erase_watermark_on_retire", "ignore_retired_key_guard",
               "allow_conflicting_digest", "retire_with_live_references")

    def initial(self): return RetirementState()

    @staticmethod
    def find(s, stream, seq):
        return next((r for r in s.slots if r.stream == stream and r.seq == seq), None)

    @staticmethod
    def updated_slot(s, old, new):
        return replace(s, slots=tuple(sorted(new if r == old else r for r in s.slots)))

    def successors(self, s, mutant):
        for stream in (0, 1):
            for seq in (1, 2, 3):
                for digest in ("A", "B"):
                    event = {"action": "submit", "stream": stream, "seq": seq, "digest": digest}
                    existing = self.find(s, stream, seq)
                    if seq > self.maximum_seq:
                        yield dict(event, result="COUNTER_EXHAUSTED" if s.highwater[stream] == self.maximum_seq else "RANGE"), s
                    elif existing is not None:
                        result = ("ORIGINAL_STATE" if digest == existing.digest or mutant == "allow_conflicting_digest"
                                  else "CONFLICT")
                        yield dict(event, result=result), s
                    elif seq <= s.highwater[stream] and not (
                            mutant == "ignore_retired_key_guard"
                            and any(x[:2] == (stream, seq) for x in s.seen)):
                        yield dict(event, result="STALE"), s
                    elif len(s.slots) == self.slot_capacity:
                        yield dict(event, result="FULL"), s
                    else:
                        hw = list(s.highwater); hw[stream] = max(hw[stream], seq)
                        yield dict(event, result="ADMITTED"), replace(s, highwater=tuple(hw),
                            slots=tuple(sorted(s.slots + (Suggestion(stream, seq, digest),))),
                            seen=tuple(sorted(set(s.seen + ((stream, seq, digest),)))))
        for r in s.slots:
            key = {"stream": r.stream, "seq": r.seq}
            if not r.terminal:
                yield dict(key, action="finalize", result="TERMINAL"), self.updated_slot(s, r, replace(r, terminal=True))
            if r.references:
                yield dict(key, action="release_reference", result="RELEASED"), self.updated_slot(s, r, replace(r, references=0))
            if r.terminal and not r.consumed:
                yield dict(key, action="consume_evidence", result="CONSUMED"), self.updated_slot(s, r, replace(r, consumed=True))
            can_retire = r.terminal and r.consumed and (not r.references or mutant == "retire_with_live_references")
            if can_retire:
                hw = list(s.highwater)
                if mutant == "erase_watermark_on_retire": hw[r.stream] = 0
                yield dict(key, action="retire", result="RETIRED"), replace(
                    s, highwater=tuple(hw), slots=tuple(x for x in s.slots if x != r))
            else:
                yield dict(key, action="retire", result="NOT_READY"), s
        # This models availability, not scheduling fairness or execution latency.
        yield {"action": "local_rule", "result": "INDEPENDENT_LEGAL_STEP"}, s

    def check(self, before, event, after):
        errors = []
        if len(after.slots) > self.slot_capacity: errors.append("finite_slot_capacity")
        if any(a < b for b, a in zip(before.highwater, after.highwater)):
            errors.append("retirement_cannot_decrease_acceptance_watermark")
        if len({(r.stream, r.seq) for r in after.slots}) != len(after.slots):
            errors.append("one_record_per_complete_key")
        if any(not (1 <= r.seq <= after.highwater[r.stream] <= self.maximum_seq) for r in after.slots):
            errors.append("accepted_records_are_below_monotonic_bounded_watermark")
        if event["action"] == "submit":
            stream, seq, digest, result = event["stream"], event["seq"], event["digest"], event["result"]
            existing = self.find(before, stream, seq)
            if result == "ADMITTED":
                if seq <= before.highwater[stream] or any(x[:2] == (stream, seq) for x in before.seen):
                    errors.append("accepted_key_never_reenters_after_retirement")
                if existing or len(before.slots) >= self.slot_capacity:
                    errors.append("new_admission_requires_unique_key_and_real_slot")
            elif after != before:
                errors.append("rejection_or_duplicate_does_not_mutate_state")
            if existing:
                expected = "ORIGINAL_STATE" if digest == existing.digest else "CONFLICT"
                if result != expected: errors.append("same_key_digest_semantics")
            if result == "FULL" and after.highwater != before.highwater:
                errors.append("failed_reservation_cannot_advance_watermark")
        if event["action"] == "retire" and event["result"] == "RETIRED":
            old = self.find(before, event["stream"], event["seq"])
            if not old or not old.terminal or old.references or not old.consumed:
                errors.append("retirement_requires_terminal_zero_refs_consumed_evidence")
        if event["action"] != "submit" and after.seen != before.seen:
            errors.append("observer_history_preserved")
        return errors

    def state_coverage(self, s):
        return {"both_streams_accepted"} if all(h > 0 for h in s.highwater) else set()

    def edge_coverage(self, s, e, after):
        cov = set()
        if e["action"] == "submit":
            if e["result"] == "ORIGINAL_STATE": cov.add("same_digest_original_state")
            if e["result"] == "CONFLICT": cov.add("different_digest_conflict")
            if e["result"] == "STALE":
                was_seen = any(x[:2] == (e["stream"], e["seq"]) for x in s.seen)
                cov.add("retired_key_stale" if was_seen else "skipped_lower_sequence_stale")
            if e["result"] == "FULL": cov.add("full_preserves_watermark")
            if e["result"] == "COUNTER_EXHAUSTED": cov.add("counter_exhaustion_rejected")
        if e["action"] == "retire":
            if e["result"] == "RETIRED": cov.add("retirement_after_all_conditions")
            old = self.find(s, e["stream"], e["seq"])
            if e["result"] == "NOT_READY" and old.terminal and old.consumed and old.references:
                cov.add("retirement_blocked_by_references")
        if e["action"] == "local_rule":
            if len(s.slots) == self.slot_capacity: cov.add("local_rules_continue_when_full")
            if any(h == self.maximum_seq for h in s.highwater): cov.add("local_rules_continue_when_exhausted")
        return cov


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--state-limit", type=int, default=250000)
    parser.add_argument("--model", choices=("all", "off", "epochs", "retirement"), default="all")
    args = parser.parse_args()
    if args.state_limit < 2:
        parser.error("--state-limit must be at least 2")
    selected = {"off": OffModel, "epochs": EpochModel, "retirement": RetirementModel}
    suites = []
    for key, cls in selected.items():
        if args.model != "all" and args.model != key: continue
        model = cls()
        baseline = explore(model, None, args.state_limit)
        mutants = [explore(model, mutation, args.state_limit) for mutation in model.mutants]
        suites.append({"model": model.name, "associated_existing_test_ids": model.associated_test_ids,
                       "model_only_bounds_not_deployment_values": model.bounds,
                       "baseline": baseline, "guard_mutations": mutants,
                       "all_expected_checks_met": baseline["result"] == "BOUNDED_STATE_SPACE_OK"
                           and all(m["result"] == "COUNTEREXAMPLE" for m in mutants)})
    success = all(s["all_expected_checks_met"] for s in suites)
    report = {
        "artifact_kind": "supplemental_abstract_design_model_exercise",
        "design_version": "CyxiaOS-V0.30.3", "design_status": "Proposed",
        "formal_proof_class": None,
        "formal_MODEL_CHECK_status": "NOT_RUN",
        "native_runtime_status": "NOT_RUN", "g1_status": "NOT_READY",
        "scope": "Atomic finite-state interleavings of proposed design semantics; not native code execution.",
        "limitations": ["No weak-memory/linearizability refinement proof for implementation.",
                        "Trusted endpoint identity, permission checks and quiescence proof inputs are assumed.",
                        "No hardware, persistence, timing, scheduling fairness or unbounded-state theorem.",
                        "Forbidden-operation matrix is an abstract policy check, not a privilege-isolation test.",
                        "Mutations are deliberately broken abstract variants, not reported repository defects."],
        "python": sys.version, "host_platform": platform.platform(),
        "script_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        "state_limit_each_run": args.state_limit,
        "all_expected_checks_met": success,
        "models": suites,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"all_expected_checks_met": success,
                      "models": [{"model": s["model"],
                                  "states": s["baseline"]["reachable_states_discovered"],
                                  "edges": s["baseline"]["transitions_checked"],
                                  "mutants_caught": sum(m["result"] == "COUNTEREXAMPLE" for m in s["guard_mutations"]),
                                  "missing_coverage": s["baseline"]["coverage_missing"]} for s in suites]}, ensure_ascii=False))
    return 0 if success else 1


if __name__ == "__main__":
    raise SystemExit(main())
