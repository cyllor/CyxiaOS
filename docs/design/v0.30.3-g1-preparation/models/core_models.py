#!/usr/bin/env python3
"""Finite host-side exploration of proposed CyxiaOS V0.30.3 contracts.

This is a design aid, not a kernel test, formal MODEL_CHECK submission, or a G1
approval. No deployment capacity, ABI number, or wire encoding is assigned.
Run: python3 core_models.py --output core_model_results.json
"""
from __future__ import annotations

import argparse
from collections import deque
from dataclasses import asdict, dataclass, replace
import hashlib
import json
from pathlib import Path
import platform
from typing import Callable, Iterable


def canonical(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()


def sha(value: object) -> str:
    return hashlib.sha256(canonical(value)).hexdigest()


def trace_to(state, parents) -> list[dict]:
    trail = []
    while parents[state] is not None:
        previous, action = parents[state]
        trail.append({"action": action, "state": asdict(state)})
        state = previous
    trail.append({"action": "INITIAL", "state": asdict(state)})
    return list(reversed(trail))


def explore(initial, transitions: Callable, invariant: Callable,
            mutation: str | None = None, witnesses: dict | None = None,
            max_states: int = 50000, terminal_predicate: Callable | None = None) -> dict:
    """BFS over all reachable states, or stop at the first invariant violation.

    Every edge is checked, including self-loops and edges to already seen states.
    A limit hit is INCOMPLETE, never a safety pass. No depth cutoff is used.
    """
    parents = {initial: None}
    queue = deque([initial])
    edges = []
    predecessors = {initial: set()}
    selected = {}
    witnesses = witnesses or {}
    for code, predicate in witnesses.items():
        if predicate(initial):
            selected[code] = trace_to(initial, parents)
    initial_errors = invariant(initial, None, "INITIAL")
    if initial_errors:
        return {"status": "COUNTEREXAMPLE", "violations": initial_errors,
                "trace": trace_to(initial, parents), "reachable_states": 1,
                "examined_edges": 0, "closure_complete": False}
    while queue:
        previous = queue.popleft()
        for action, current in transitions(previous, mutation):
            edges.append([asdict(previous), action, asdict(current)])
            predecessors.setdefault(current, set()).add(previous)
            errors = invariant(current, previous, action)
            if errors:
                trace = trace_to(previous, parents)
                trace.append({"action": action, "state": asdict(current)})
                return {"status": "COUNTEREXAMPLE", "violations": errors,
                        "trace": trace, "reachable_states": len(parents),
                        "examined_edges": len(edges), "closure_complete": False,
                        "shortest_counterexample_edges": len(trace) - 1}
            if current not in parents:
                if len(parents) >= max_states:
                    return {"status": "INCOMPLETE", "reason": "state_limit",
                            "reachable_states": len(parents),
                            "examined_edges": len(edges), "closure_complete": False}
                parents[current] = (previous, action)
                queue.append(current)
                for code, predicate in witnesses.items():
                    if code not in selected and predicate(current):
                        selected[code] = trace_to(current, parents)
    states = sorted((asdict(s) for s in parents), key=lambda s: canonical(s))
    completion = None
    if terminal_predicate is not None:
        terminals = {s for s in parents if terminal_predicate(s)}
        can_finish = set(terminals)
        reverse_queue = deque(terminals)
        while reverse_queue:
            current = reverse_queue.popleft()
            for previous in predecessors.get(current, ()):
                if previous not in can_finish:
                    can_finish.add(previous)
                    reverse_queue.append(previous)
        blocked = [s for s in parents if s not in can_finish]
        completion = {
            "scope": "Existence of a path to a declared terminal from every reachable state; not scheduling fairness or bounded-time liveness.",
            "terminal_states": len(terminals),
            "states_with_terminal_path": len(can_finish),
            "states_without_terminal_path": len(blocked),
            "first_blocked_state_trace": trace_to(blocked[0], parents) if blocked else None,
        }
    return {"status": "NO_COUNTEREXAMPLE_IN_FINITE_MODEL",
            "reachable_states": len(parents), "examined_edges": len(edges),
            "closure_complete": True, "depth_cutoff": None,
            "reachable_state_set_sha256": sha(states),
            "explored_edges_sha256": sha(edges),
            "nonvacuity_witnesses": selected,
            "missing_witnesses": sorted(set(witnesses) - set(selected)),
            "terminal_path_check": completion}


@dataclass(frozen=True)
class TimerState:
    gate_open: bool = True
    timer_queued: bool = False
    timer_running: bool = False
    work_queued: bool = False
    work_running: bool = False
    close_ack: bool = False
    retired: bool = False


POST_ACTIONS = {"arm", "post_work", "callback_posts_work", "worker_rearms_timer"}


def timer_steps(s: TimerState, mutation: str | None) -> Iterable:
    if s.retired:
        return
    if s.gate_open and not s.timer_queued:
        yield "arm", replace(s, timer_queued=True)
    if s.gate_open and not s.work_queued:
        yield "post_work", replace(s, work_queued=True)
    if s.timer_queued and not s.timer_running:
        yield "timer_callback_starts", replace(s, timer_queued=False, timer_running=True)
    if s.work_queued and not s.work_running:
        yield "worker_starts", replace(s, work_queued=False, work_running=True)
    if s.timer_running and s.gate_open and not s.work_queued:
        yield "callback_posts_work", replace(s, work_queued=True)
    if s.work_running and not s.timer_queued and (s.gate_open or mutation == "omit_rearm_gate"):
        yield "worker_rearms_timer", replace(s, timer_queued=True)
    if s.timer_running:
        yield "timer_callback_finishes", replace(s, timer_running=False)
    if s.work_running:
        yield "worker_finishes", replace(s, work_running=False)
    if s.timer_queued:
        yield "cancel_queued_timer", replace(s, timer_queued=False)
    if s.work_queued:
        yield "cancel_queued_work", replace(s, work_queued=False)
    if s.gate_open:
        yield "close_producers", replace(s, gate_open=False)
    drained = not (s.timer_queued or s.timer_running or s.work_queued or s.work_running)
    if not s.gate_open and not s.close_ack and (drained or mutation == "omit_drain_guard"):
        yield "acknowledge_final_close", replace(s, close_ack=True)
    if s.close_ack:
        yield "retire_object", replace(s, retired=True)


def timer_invariants(s: TimerState, old, action: str) -> list[str]:
    errors = []
    references = sum([s.timer_queued, s.timer_running, s.work_queued, s.work_running])
    if old is not None and not old.gate_open and action in POST_ACTIONS:
        errors.append("TIMER_NO_NEW_PRODUCER_AFTER_CLOSE")
    if s.close_ack and (s.gate_open or references):
        errors.append("TIMER_CLOSE_ACK_REQUIRES_CLOSED_AND_DRAINED")
    if s.retired and (not s.close_ack or references or s.gate_open):
        errors.append("TIMER_RETIRED_OBJECT_HAS_NO_CALLBACK_OR_QUEUE_REFERENCES")
    return errors


@dataclass(frozen=True)
class DurableState:
    authority_open: bool = True
    prepared: bool = False
    receipt_reserved: bool = False
    admitted: bool = False
    rejected: bool = False
    bind_issued: bool = False
    bound_media: bool = False
    bound_confirmed: bool = False
    effect_invocations: int = 0
    committed_media: bool = False
    commit_confirmed: bool = False
    unknown: bool = False
    receipt_durable: bool = False
    protected_complete: bool = False
    retired: bool = False


def durable_steps(s: DurableState, mutation: str | None) -> Iterable:
    if s.authority_open:
        yield "revoke_new_admission", replace(s, authority_open=False)
    if s.retired or s.rejected:
        return
    if not s.prepared:
        yield "prepare_and_reserve_receipt", replace(s, prepared=True, receipt_reserved=True)
    if s.prepared and not s.admitted:
        if s.authority_open:
            yield "admit_under_authority_gate", replace(s, admitted=True)
        else:
            yield "reject_unadmitted", replace(s, prepared=False, receipt_reserved=False, rejected=True)
    if s.admitted:
        yield "duplicate_request_queries_original_key", s
    if s.admitted and not s.bind_issued:
        yield "submit_original_bound_record", replace(s, bind_issued=True)
    if s.bind_issued and not s.bound_media:
        yield "bound_becomes_durable", replace(s, bound_media=True)
    if s.bound_media and not s.bound_confirmed:
        yield "confirm_or_reconcile_bound", replace(s, bound_confirmed=True,
                                                       unknown=False if s.effect_invocations == 0 else s.unknown)
    effect_gate = s.bound_confirmed or (mutation == "omit_bound_guard" and s.admitted)
    if effect_gate and s.effect_invocations == 0 and not s.unknown:
        yield "submit_frozen_business_effect", replace(s, effect_invocations=1)
    if s.effect_invocations == 1 and not s.committed_media:
        yield "business_commit_becomes_durable", replace(s, committed_media=True)
    # No timeout is generated merely because an earlier BOUND was issued.
    # After its confirmation and before business submission there is no pending
    # wait to make UNKNOWN. Otherwise that artificial state would have no way
    # forward: BOUND is already known while UNKNOWN blocks new submission.
    waiting_for_bound = s.bind_issued and not s.bound_confirmed
    waiting_for_business_terminal = bool(s.effect_invocations) and not s.receipt_durable
    if (waiting_for_bound or waiting_for_business_terminal) and not s.unknown:
        yield "wait_timeout_report_unknown", replace(s, unknown=True)
    if s.committed_media and not s.receipt_durable and (not s.commit_confirmed or s.unknown):
        yield "verify_original_commit_chain", replace(s, commit_confirmed=True, unknown=False)
    if s.commit_confirmed and not s.unknown and not s.receipt_durable:
        yield "confirm_durable_terminal_receipt", replace(s, receipt_durable=True)
    if s.receipt_durable and not s.protected_complete:
        yield "complete_original_admission", replace(s, protected_complete=True)
    if s.protected_complete:
        yield "authorized_ack_and_contiguous_retire", replace(s, retired=True, receipt_reserved=False)
    if mutation == "retry_unknown_effect" and s.unknown and s.effect_invocations == 1:
        yield "retry_business_effect_after_timeout", replace(s, effect_invocations=2)


def durable_invariants(s: DurableState, old, action: str) -> list[str]:
    errors = []
    if old is not None and action == "admit_under_authority_gate" and not old.authority_open:
        errors.append("DURABLE_REVOKE_BLOCKS_NEW_ADMISSION")
    if s.effect_invocations and (not s.admitted or not s.bound_confirmed):
        errors.append("DURABLE_EFFECT_REQUIRES_ADMIT_AND_CONFIRMED_BOUND")
    if s.effect_invocations > 1:
        errors.append("DURABLE_ORIGINAL_KEY_HAS_AT_MOST_ONE_BUSINESS_SUBMISSION")
    if s.commit_confirmed and not s.committed_media:
        errors.append("DURABLE_CONFIRMATION_REQUIRES_COMMIT_EVIDENCE")
    if s.receipt_durable and (not s.commit_confirmed or s.unknown):
        errors.append("DURABLE_TERMINAL_RECEIPT_REQUIRES_PROVEN_RESULT")
    if s.protected_complete and not s.receipt_durable:
        errors.append("DURABLE_PUBLISH_REQUIRES_DURABLE_TERMINAL_RECEIPT")
    if s.admitted and not s.retired and not s.receipt_reserved:
        errors.append("DURABLE_UNRETIRED_ADMISSION_RETAINS_RECORD_CAPACITY")
    if s.retired and (not s.protected_complete or s.unknown):
        errors.append("DURABLE_UNKNOWN_CANNOT_RETIRE")
    if old is not None and old.admitted and not s.admitted:
        errors.append("DURABLE_REVOCATION_CANNOT_ERASE_EXISTING_OBLIGATION")
    return errors


@dataclass(frozen=True)
class RetirementState:
    dma_live: bool = True
    stop_proved: bool = False
    mapping_active: bool = True
    dma_cpu_reference: bool = True
    logical_data_reference: bool = True
    hardware_released: bool = False
    result_known: bool = False
    result_delivered: bool = False
    authorized_ack: bool = False
    source_record: bool = True
    recovery_reserved: bool = False
    recovery_record: bool = False
    identity_retired: bool = False


def retirement_steps(s: RetirementState, mutation: str | None) -> Iterable:
    if s.identity_retired:
        return
    if not s.stop_proved:
        yield "prove_actual_hardware_stop", replace(s, stop_proved=True, dma_live=False)
    if s.stop_proved and s.mapping_active:
        yield "confirm_mapping_invalidation", replace(s, mapping_active=False)
    if s.stop_proved and not s.mapping_active and s.dma_cpu_reference:
        yield "terminate_dma_cpu_reference", replace(s, dma_cpu_reference=False)
    if s.stop_proved and not s.mapping_active and not s.dma_cpu_reference and not s.hardware_released:
        yield "release_only_hardware_resources", replace(s, hardware_released=True)
    if not s.result_known:
        yield "verify_original_logical_result", replace(s, result_known=True)
    if s.result_known and s.logical_data_reference:
        yield "terminate_logical_data_reference", replace(s, logical_data_reference=False)
    if s.result_known and not s.result_delivered:
        yield "deliver_proven_result", replace(s, result_delivered=True)
    if s.result_delivered and not s.authorized_ack:
        yield "record_authorized_ack", replace(s, authorized_ack=True)
    if s.source_record and not s.recovery_reserved:
        yield "reserve_real_recovery_capacity", replace(s, recovery_reserved=True)
    if s.source_record and s.recovery_reserved:
        yield "atomic_record_transfer", replace(s, source_record=False, recovery_record=True)
    if s.hardware_released and s.result_known and s.authorized_ack and not s.logical_data_reference:
        yield "retire_final_request_identity", replace(s, source_record=False,
            recovery_record=False, recovery_reserved=False, identity_retired=True)
    if mutation == "retire_unknown_after_stop" and s.hardware_released and not s.result_known:
        yield "retire_identity_using_only_stop_proof", replace(s, source_record=False,
            recovery_record=False, recovery_reserved=False, identity_retired=True)
    if mutation == "free_before_record_transfer" and s.source_record:
        yield "free_source_without_replacement_record", replace(s, source_record=False)


def retirement_invariants(s: RetirementState, old, action: str) -> list[str]:
    errors = []
    if s.hardware_released and (s.dma_live or not s.stop_proved or s.mapping_active or s.dma_cpu_reference):
        errors.append("RETIRE_HARDWARE_REQUIRES_STOP_UNMAP_AND_REFERENCE_END")
    if not s.result_known and (not s.logical_data_reference or s.identity_retired):
        errors.append("RETIRE_UNKNOWN_RETAINS_LOGICAL_OBLIGATION")
    if not s.identity_retired and not (s.source_record or s.recovery_record):
        errors.append("RETIRE_UNFINISHED_IDENTITY_RETAINS_QUERYABLE_RECORD")
    if s.recovery_record and not s.recovery_reserved:
        errors.append("RETIRE_TRANSFER_REQUIRES_REAL_RESERVED_CAPACITY")
    if s.authorized_ack and (not s.result_known or not s.result_delivered):
        errors.append("RETIRE_ACK_IS_ONLY_DELIVERY_OF_PROVEN_RESULT")
    if s.identity_retired and (not s.hardware_released or not s.result_known or
                              not s.authorized_ack or s.logical_data_reference):
        errors.append("RETIRE_FINAL_IDENTITY_REQUIRES_ALL_OWNED_OBLIGATIONS_ENDED")
    return errors


def exercise(name, initial, steps, invariants, mutations, witnesses, terminal, metadata) -> dict:
    baseline = explore(initial, steps, invariants, witnesses=witnesses, terminal_predicate=terminal)
    negatives = []
    for mutation in mutations:
        result = explore(initial, steps, invariants, mutation=mutation)
        negatives.append({"mutation": mutation, "same_invariant_function": True, **result})
    successful = (baseline["closure_complete"] and baseline["reachable_states"] > 1
                  and baseline["examined_edges"] > 0 and not baseline["missing_witnesses"]
                  and baseline["terminal_path_check"]["states_without_terminal_path"] == 0
                  and all(r["status"] == "COUNTEREXAMPLE" for r in negatives))
    return {"model": name, **metadata, "baseline": baseline, "negative_controls": negatives,
            "host_exercise_succeeded": successful}


def run() -> dict:
    cases = []
    cases.append(exercise("timer_work_shutdown", TimerState(), timer_steps, timer_invariants,
        ["omit_rearm_gate", "omit_drain_guard"],
        {"timer_and_worker_running_together": lambda s: s.timer_running and s.work_running,
         "closed_with_existing_work_to_drain": lambda s: not s.gate_open and s.work_running,
         "retired_after_complete_drain": lambda s: s.retired},
        lambda s: s.retired,
        {"source_contracts": ["F09: V0.30.3 定时器最终关闭与回调依赖", "F08: 8.11A.12", "F02: 驱动续执行与必要工作供给"],
         "mapped_test_ids": ["CDCF-T02", "CDCF-T11", "V302-DB03", "V302-DB05"],
         "finite_domain": {"objects": 1, "timer_queue_slots": 1, "work_queue_slots": 1,
                           "running_timer_callbacks": 1, "running_workers": 1},
         "assumptions": ["Each transition is an atomic semantic event at a shared object gate.",
                         "Queue slots coalesce duplicate posts; currently running callbacks may have one future item queued.",
                         "Ending a callback also ends that modeled callback reference."],
         "not_modeled": ["ISA memory ordering, IRQ hardware, real locks, self-wait detection, CPU migration, fairness or deadline guarantees.",
                         "Generation replacement and upstream Linux API equivalence."]}))
    cases.append(exercise("durable_admit_bound_unknown", DurableState(), durable_steps, durable_invariants,
        ["omit_bound_guard", "retry_unknown_effect"],
        {"durable_bound_confirmation_lost": lambda s: s.bound_media and not s.bound_confirmed and s.unknown,
         "committed_effect_but_caller_unknown": lambda s: s.committed_media and s.unknown,
         "old_obligation_completed_after_revocation": lambda s: not s.authority_open and s.protected_complete,
         "retired_terminal_request": lambda s: s.retired,
         "revocation_rejected_before_admit": lambda s: s.rejected},
        lambda s: s.retired or s.rejected,
        {"source_contracts": ["F05: 9.6.1 ADMIT v3 / BOUND / COMPLETE", "F05: 9.14.1–9.14.2", "F12: 3.7"],
         "mapped_test_ids": ["SEC-F02", "SEC-F06", "SEC-F11", "J03", "V302-CP06", "CDCF-T17"],
         "finite_domain": {"request_keys": 1, "frozen_business_effects": 1,
                           "receipt_slots": 1, "submission_count_domain": [0, 1, 2]},
         "assumptions": ["One already valid durable ticket, one immutable prepared operation, and one original admission identity.",
                         "Media truth and received confirmations are separate; timeout changes knowledge only.",
                         "Commit evidence abstracts a valid original redo/COMMIT/FLUSH chain; it is not synthesized by timeout.",
                         "Post-admission work uses the original immutable operation; new authorization is not recreated.",
                         "The second submission count exists only to expose the retry mutation."],
         "not_modeled": ["Actual media byte layout, torn writes, multi-segment FSYNC, PARTIAL/NO_EFFECT, reboot reconstruction or complete crash consistency.",
                         "Cryptographic verification, capability lookup implementation, ACL publication concurrency and hardware persistence."]}))
    cases.append(exercise("layered_resource_and_record_retirement", RetirementState(), retirement_steps,
        retirement_invariants, ["retire_unknown_after_stop", "free_before_record_transfer"],
        {"hardware_released_while_result_unknown": lambda s: s.hardware_released and not s.result_known,
         "unknown_record_transferred_to_reserved_recovery_slot": lambda s: not s.result_known and s.recovery_record and not s.source_record,
         "final_identity_retired": lambda s: s.identity_retired},
        lambda s: s.identity_retired,
        {"source_contracts": ["F03: 9.1D", "F04: 分层回执", "F08: 8.11A.12", "F12: 3.7"],
         "mapped_test_ids": ["SEC-D04", "SEC-D05", "CDCF-T08", "CDCF-T12", "CDCF-T17"],
         "finite_domain": {"admitted_requests": 1, "hardware_resource_units": 1,
                           "source_record_slots": 1, "recovery_record_slots": 1,
                           "dma_cpu_references": 1, "logical_data_references": 1},
         "assumptions": ["Initially one accepted UNKNOWN operation, one real source record and separate DMA/logical references.",
                         "Stop, invalidation and logical-result evidence are independent trusted inputs to this abstract model.",
                         "Record transfer has an atomic ownership change after reserving a real replacement slot.",
                         "Final identity retirement here owns all represented layers; a narrower receipt-slot retirement requires its own ownership contract."],
         "not_modeled": ["Actual reliable-stop proof, IOMMU/TLB invalidation, concurrent readers during record transfer, audit encoding, watermark wrap or adversarial hardware.",
                         "Multi-request capacity, fairness and recovery performance."]}))
    return {"artifact": "CyxiaOS-V0.30.3 core contract design exploration",
            "artifact_status": "Proposed",
            "evidence_kind": "HOST_ABSTRACT_DESIGN_EXPLORATION",
            "formal_proof_class_claim": None,
            "formal_gates": {"G0": "REVIEW_PENDING", "G1": "NOT_READY"},
            "native_runtime_status": "NOT_RUN",
            "official_model_check_submission_status": "NOT_RUN",
            "python_version": platform.python_version(),
            "script_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
            "exploration_algorithm": "BFS, full reachable-state closure, no depth limit, all edges checked",
            "state_limit_per_run": 50000,
            "finite_bounds_are_deployment_values": False,
            "models": cases,
            "all_host_exercises_succeeded": all(c["host_exercise_succeeded"] for c in cases)}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    report = run()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"models": len(report["models"]),
                      "baseline_states": sum(m["baseline"]["reachable_states"] for m in report["models"]),
                      "baseline_edges": sum(m["baseline"]["examined_edges"] for m in report["models"]),
                      "negative_controls_detected": sum(n["status"] == "COUNTEREXAMPLE" for m in report["models"] for n in m["negative_controls"]),
                      "host_exercise_succeeded": report["all_host_exercises_succeeded"],
                      "native_runtime_status": "NOT_RUN"}, ensure_ascii=False))
    return 0 if report["all_host_exercises_succeeded"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
