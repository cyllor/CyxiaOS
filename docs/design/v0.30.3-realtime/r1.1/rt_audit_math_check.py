"""One finite scheduling calculation; not a kernel test or formal proof.

Run with Python 3. Only the sibling rt_audit_math_check.json is written.
All numbers are abstract time units, not measured CyxiaOS timing values.
"""

import json
from pathlib import Path


def fp_response(q, higher):
    """Constrained-deadline steady recurrence with J=B=E=IRQ=K=0."""
    w = q
    for _ in range(32):
        next_w = q + sum(((w + period - 1) // period) * budget
                         for budget, period in higher)
        if next_w == w:
            return w
        w = next_w
    raise AssertionError("This finite example did not converge")


old_bounds = {"H1": fp_response(4, []), "L": fp_response(3, [(4, 10)])}
new_bounds = {"H2": fp_response(4, []), "L": fp_response(3, [(4, 10)])}
assert old_bounds == {"H1": 4, "L": 7}
assert new_bounds == {"H2": 4, "L": 7}

# H1's contract exits at its completion; it has no later release.
# H2 is a distinct proposed contract with its first release at t=4.
# This trace ignores deadline enforcement only to expose the completion
# demanded by the fixed-priority order; an actual fence at t=8 would stop
# L without completing it on time, not make the transition feasible.
jobs = {
    "H1": {"release": 0, "remaining": 4, "deadline": 4, "priority": 3},
    "L": {"release": 0, "remaining": 3, "deadline": 8, "priority": 1},
    "H2": {"release": 4, "remaining": 4, "deadline": 8, "priority": 2},
}
trace = []
finish = {}
at_transition = None
at_deadline = None
for t in range(11):
    if t == 4:
        at_transition = {name: dict(job) for name, job in jobs.items()}
    if t == 8:
        at_deadline = {name: dict(job) for name, job in jobs.items()}
    ready = [name for name, job in jobs.items()
             if job["release"] <= t and job["remaining"] > 0]
    selected = max(ready, key=lambda name: jobs[name]["priority"])
    jobs[selected]["remaining"] -= 1
    if trace and trace[-1]["task"] == selected:
        trace[-1]["end"] = t + 1
    else:
        trace.append({"task": selected, "start": t, "end": t + 1})
    if jobs[selected]["remaining"] == 0:
        finish[selected] = t + 1

demand = at_transition["L"]["remaining"] + at_transition["H2"]["remaining"]
capacity = 8 - 4
assert demand == 7 and capacity == 4 and demand > capacity
assert at_deadline["L"]["remaining"] == 3
assert finish == {"H1": 4, "H2": 8, "L": 11}

result = {
    "evidence_label": "ABSTRACT_CALCULATION",
    "scope": "One hand-constructed finite task-set transition counterexample",
    "not_a_formal_verification_result": True,
    "not_an_os_or_performance_test": True,
    "product_test_status": "NOT_RUN",
    "units": "abstract integer time units, not platform timing values",
    "assumptions": {
        "release_jitter": 0,
        "blocking": 0,
        "stop_overrun": 0,
        "irq_and_scheduler_overhead": 0,
        "cpu_count": 1,
        "execution_model": "preemptive fixed priority, independent jobs",
    },
    "contracts": {
        "H1": {"Q": 4, "T": 10, "D": 4, "phase": 0},
        "L": {"Q": 3, "T": 20, "D": 8, "phase": 0},
        "H2": {"Q": 4, "T": 10, "D": 4, "phase": 4},
    },
    "old_steady_response_bounds": old_bounds,
    "new_steady_response_bounds": new_bounds,
    "both_steady_sets_satisfy_their_deadline_inequalities": True,
    "transition_snapshot_at_t4": at_transition,
    "demand_before_t8": demand,
    "capacity_in_half_open_window_4_8": capacity,
    "remaining_L_at_deadline_t8": at_deadline["L"]["remaining"],
    "hypothetical_trace_without_deadline_fence": trace,
    "hypothetical_completion_times_without_deadline_fence": finish,
    "r11_documented_common_quiescent_predicate_at_t4": False,
    "r11_predicate_reason": "Existing L is READY with 3 units remaining and original deadline 8",
    "rule_application_scope": "Arithmetic evaluation of the written condition; no admission implementation invoked",
    "conclusion": "COUNTEREXAMPLE_CONFIRMED; t=4 activation must be deferred or rejected",
}

output_path = Path(__file__).with_suffix(".json")
output_path.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
print(json.dumps({
    "evidence_label": result["evidence_label"],
    "old_L_bound": old_bounds["L"],
    "new_L_bound": new_bounds["L"],
    "transition_demand": demand,
    "transition_capacity": capacity,
    "product_test_status": result["product_test_status"],
    "output": str(output_path),
}, ensure_ascii=False))
