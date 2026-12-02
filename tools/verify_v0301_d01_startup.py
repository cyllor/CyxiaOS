#!/usr/bin/env python3
"""Read back startup and actual D01 completions from a disposable signed QEMU fixture."""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import select
import struct
import subprocess
from tempfile import TemporaryDirectory
import time

from build_v020_role_recovery_fixture import TEST_TRUST_ANCHOR
from check_elf import symbol
from run_qemu import Qmp
from transport import FrameDecoder
from v0199_budget_trace import (DECISION_DOMAIN_QUOTA, NATIVE_DECISION_TURN, SIGNED_EARLY_CAPACITY,
                               SIGNED_EARLY_TRACE_BYTES, SIGNED_FRAME_SPAN, SIGNED_HEADER,
                               SIGNED_MAGIC, SIGNED_ROW)
from v020_production_modes import rows
from v020_production_qemu import connect_qmp, sha, shutdown
from v020_task_vm_fixture import toolchain_bin
from verify_smp import require
from verify_v0301_multi_lock import MULTI_LOCK_CLOSED, MULTI_LOCK_TRACE, read_multi_lock, stopped_uart_tail
from verify_v020_role_recovery import (BUSINESS, BUSINESS_READY, CONTROL_READY, DECISION_MAGIC,
                                      PMU_PATCH, PROBE_OFFSET, ROLE_BYTES, ROLES, WINDOW_NS, dump, qemu_command,
                                      read_policy_lock, role_rows, verify_boot_policy)
from verify_v020_sec_f import clone_raw


STARTUP_FENCED = "V020_STARTUP state=SECURE_DEGRADED"
CONTROL_UNREADY = "V020_SIGNED_CONTROL_UNREADY"
LOCK_CLOSED = "V020_SIGNED_D01_LOCK_CLOSED "
FATAL = ("V020_SIGNED_RESIDENT_OVERRUN ",
         "V020_SIGNED_RESIDENT_FAULT ", "V020_SIGNED_ROLE_ISOLATED ",
         "V020_SIGNED_RESIDENT_DEADLINE ", "V020_SIGNED_RESIDENT_COORD_OVERRUN ",
         "V020_SIGNED_RESIDENT_EXIT ", "V020_SIGNED_RESIDENT_ROLE_FAULT ",
         "V020_SIGNED_RECOVERY_REPORT_LOSS ", STARTUP_FENCED)
REPORT_BYTES = 98
TARGET_ID = 0x100
WEIGHT = 2
POLICY_PATH_INIT = struct.Struct("<10Q")
PUBLISHER_PHASE_ROW = struct.Struct("<5Q")
PUBLISHER_PHASES = ("ingress", "resolve", "copyout")
GROUP_OBSERVATION = "group-observation"
GROUP_GRANTS_REJECTED = "V0301_GROUP_GRANTS_REJECTED"
MEDIA_RECONCILE = "V020_SEC_D_BOOT_RECONCILE"
TOTALS_ROW = struct.Struct("<7Q")
TOTAL_FIELDS = ("turns", "returns", "actual_max_ns", "grant_at_max_ns", "largest_grant_ns",
                "overruns", "last_finished_ns")


def decode_applied(control, boot, controller, plan, version):
    # Match the entire frozen header through result and action length in the
    # actual protected terminal owner. The completion clock follows it.
    header = struct.pack("<3Q4H4QiI", boot, controller, plan, 0, 1, 1, 0,
                         TARGET_ID, boot, boot, version, 0, 2)
    offset = control.find(header)
    require(offset >= 0 and control.find(header, offset + 1) == -1,
            f"expected one protected APPLIED receipt for plan {plan}")
    raw = control[offset:offset + REPORT_BYTES]
    require(len(raw) == REPORT_BYTES and raw[80:96] == bytes(16)
            and raw[96:] == struct.pack("<H", WEIGHT), "unexpected D01 action bytes")
    completed, = struct.unpack_from("<Q", raw, 72)
    require(completed >= plan * WINDOW_NS, "D01 completion predates the plan window")
    return raw, dict(boot_epoch=boot, controller_epoch=controller, plan_seq=plan,
                     plan_version=version, target_id=TARGET_ID, target_generation=boot,
                     executor_generation=boot, completed_ns=completed, weight=WEIGHT)


def budget_prefix(raw, generations, ordinary_start=None):
    """Summarize the physically complete prefix even when the trace has yet to seal."""
    require(len(raw) == SIGNED_EARLY_TRACE_BYTES, "unexpected dense budget trace extent")
    magic, version, count, wall, counter, before, *_ = SIGNED_HEADER.unpack_from(raw)
    sealed = count != 0
    require((sealed and (magic, version) == (SIGNED_MAGIC, 3) and count <= SIGNED_EARLY_CAPACITY)
            or (not sealed and magic in (0, SIGNED_MAGIC) and version in (0, 3)),
            "invalid dense budget trace header")
    start = SIGNED_HEADER.size + SIGNED_FRAME_SPAN.size
    limit = count if sealed else SIGNED_EARLY_CAPACITY
    prefix = list(SIGNED_ROW.iter_unpack(raw[start:start + limit * SIGNED_ROW.size]))
    decisions = {2: [], 8: []}
    decision_spent = {}
    decision_violations = []
    decision_unbound_rows = []
    complete = 0
    for end, tick, quota, deadline, scope, lower, actor, generation in prefix:
        slot = (scope >> 8) & 255
        eligible = ((slot == 0 and actor == generation == 0)
                    or (0 < slot <= len(ROLES) and ROLES[slot - 1] == actor and generation > 0))
        interval = 0 < lower < end and wall <= end and before <= lower and 0 <= tick - counter <= end - before
        credit = (quota == deadline == 0 if scope == 0 else quota > 0 and deadline > 0)
        if not (eligible and interval and credit):
            break
        actual = tick - counter
        ordinary = (0 < quota <= NATIVE_DECISION_TURN if ordinary_start is None
                    else 0 < ordinary_start <= wall)
        if actor not in decisions and (scope & 255) == 3:
            decision_violations.append(dict(row=complete, actor=actor, scope=scope,
                                            reason="Decision credit outside protected roles"))
        if actor in decisions:
            # D01's controller and Publisher consume the same prepaid domain
            # credit. Keep cold-start charges in the window when ordinary
            # execution opens; do not turn per-role maxima into a shared proof.
            window = wall // WINDOW_NS
            spent = decision_spent.get(window, 0)
            returns = scope >> 32
            bound_generation = generations.get(actor)
            if bound_generation is None:
                # A fenced startup may retain charged turns before publishing
                # any lifecycle identity rows. Their arithmetic can be checked,
                # while their role-generation binding is still unproven.
                decision_unbound_rows.append(dict(row=complete, actor=actor, generation=generation))
            if not ((scope & 255) == 3 and ((scope >> 16) & 0xffff) == 1
                    and (bound_generation is None or bound_generation == generation)
                    and 0 < quota <= DECISION_DOMAIN_QUOTA - spent
                    and actual <= quota <= (window + 1) * WINDOW_NS - wall
                    and wall < end <= deadline <= min((window + 1) * WINDOW_NS, wall + 50_000_000)
                    and (end - 1) // WINDOW_NS == window
                    and (not ordinary or (quota <= NATIVE_DECISION_TURN and returns <= 4
                                          and (returns == 0 or actual > 0)))):
                decision_violations.append(dict(row=complete, actor=actor, window=window,
                                                spent_ns=spent, actual_ns=actual, quota_ns=quota,
                                                scope=scope, finished_ns=end, deadline_ns=deadline))
            # Retain actual measured debit and raw evidence even when invalid.
            decision_spent[window] = spent + actual
            if ordinary:
                decisions[actor].append(dict(actual_ns=actual, quota_ns=quota, finished_ns=end,
                                             returns=returns))
        wall, counter, before = end, tick, lower
        complete += 1
    if sealed:
        require(complete == count, "malformed sealed budget trace")
    else:
        require(not any(map(any, prefix[complete + 1:])), "hole in native budget trace prefix")
    return dict(sealed=sealed, complete_rows=complete, ordinary_start_ns=ordinary_start,
                prefix_finished_ns=wall if complete else 0,
                decision_turns=decisions, decision_violations=decision_violations,
                decision_unbound_rows=decision_unbound_rows)


def read_decision_totals(raw):
    require(len(raw) == 2 * TOTALS_ROW.size, "unexpected ordinary Decision totals extent")
    return {role: dict(zip(TOTAL_FIELDS, fields, strict=True))
            for role, fields in zip((2, 8), TOTALS_ROW.iter_unpack(raw), strict=True)}


def read_publisher_phases(raw, trace, complete, ordinary_start):
    """Bind each cold Publisher phase to its own settled no-return Decision turn."""
    require(len(raw) == len(PUBLISHER_PHASES) * PUBLISHER_PHASE_ROW.size,
            "unexpected startup Publisher phase extent")
    evidence = []
    for index, entry in enumerate(PUBLISHER_PHASE_ROW.iter_unpack(raw)):
        if any(entry):
            require(len(evidence) == index, "hole in startup Publisher phases")
            evidence.append((PUBLISHER_PHASES[index], entry))
    if not evidence:
        return []
    require(ordinary_start is not None, "missing ordinary-start boundary for startup Publisher")
    scope_wanted = 3 | ((ROLES.index(8) + 1) << 8) | (1 << 16)
    start, previous_tick = SIGNED_HEADER.unpack_from(trace)[3:5]
    at = SIGNED_HEADER.size + SIGNED_FRAME_SPAN.size
    rows = SIGNED_ROW.iter_unpack(trace[at:at + complete * SIGNED_ROW.size])
    spent = {}
    matched = []
    for index, (end, tick, grant, deadline, scope, _, actor, generation) in enumerate(rows):
        if ordinary_start and start >= ordinary_start:
            break
        actual = tick - previous_tick
        window = start // WINDOW_NS
        if len(matched) < len(evidence) and actor == 8 and scope == scope_wanted:
            name, entry = evidence[len(matched)]
            if entry == (start, end, grant, actual, generation):
                require(0 < actual <= grant <= DECISION_DOMAIN_QUOTA - spent.get(window, 0)
                        and start < end <= deadline and (end - 1) // WINDOW_NS == window,
                        f"startup Publisher {name} exceeded its grant or deadline")
                matched.append(dict(phase=name, ledger_row=index, generation=generation,
                                    start_ns=start, end_ns=end, actual_ns=actual, grant_ns=grant))
        if scope & 255 == 3 and (scope >> 16) & 0xffff == 1:
            spent[window] = spent.get(window, 0) + actual
        start, previous_tick = end, tick
    require(len(matched) == len(evidence), "startup Publisher phase lacks an ordered Decision settlement")
    return matched


def verify_decision_totals(totals, completed_ns, trace=None):
    if completed_ns is None:
        require(not any(any(row.values()) for row in totals.values()), "ordinary Decision work before open")
        return
    # The physically complete prefix is shared by both CPU0 roles and all
    # other intervals; omitted settlements cannot occur inside that prefix.
    prefix_end = 0
    if trace is not None:
        prefix_end = max(trace.get("prefix_finished_ns", 0),
                         max((t["finished_ns"] for turns in trace["decision_turns"].values()
                              for t in turns), default=0))
    for role, row in totals.items():
        require(row["turns"] > 0 and 0 < row["returns"] <= 4 * row["turns"] and row["overruns"] == 0
                and 0 < row["actual_max_ns"] <= row["grant_at_max_ns"] <= row["largest_grant_ns"]
                <= NATIVE_DECISION_TURN and row["last_finished_ns"] > 0,
                f"invalid ordinary Decision lifetime totals for role {role}")
        if trace is not None:
            turns = trace["decision_turns"][role]
            observed_returns = sum(t["returns"] for t in turns)
            require(row["turns"] >= len(turns) and row["returns"] >= observed_returns
                    and all(row["actual_max_ns"] >= t["actual_ns"]
                            and row["largest_grant_ns"] >= t["quota_ns"]
                            and row["last_finished_ns"] >= t["finished_ns"] for t in turns),
                    f"ordinary Decision lifetime totals understate complete prefix for role {role}")
            remaining = row["turns"] - len(turns)
            require(row["returns"] - observed_returns <= 4 * remaining,
                    f"ordinary Decision lifetime totals exceed remaining return capacity for role {role}")
            if turns:
                # The native recorder updates grant_at_max only on a strictly
                # larger actual debit. max() retains the first tie in the prefix.
                peak = max(turns, key=lambda t: t["actual_ns"])
                if row["actual_max_ns"] == peak["actual_ns"]:
                    require(row["grant_at_max_ns"] == peak["quota_ns"],
                            f"ordinary Decision lifetime totals misbind peak grant for role {role}")
                if remaining == 0:
                    require(row["actual_max_ns"] == peak["actual_ns"]
                            and row["largest_grant_ns"] == max(t["quota_ns"] for t in turns)
                            and row["last_finished_ns"] == turns[-1]["finished_ns"],
                            f"ordinary Decision lifetime totals disagree with complete prefix for role {role}")
                elif remaining == 1 and row["actual_max_ns"] > peak["actual_ns"]:
                    # Only the sole unobserved turn can raise the actual peak;
                    # its grant and the observed grants determine the largest grant.
                    require(row["largest_grant_ns"] == max(row["grant_at_max_ns"],
                                                            max(t["quota_ns"] for t in turns)),
                            f"ordinary Decision lifetime totals invent a peak grant for role {role}")
            if remaining:
                require(row["last_finished_ns"] > prefix_end,
                        f"ordinary Decision lifetime totals lack later settlement for role {role}")
    require(totals[8]["last_finished_ns"] >= completed_ns, "Publisher totals predate the latest APPLIED")


def completed_single_plan(controller, publisher):
    # The one-plan roles expose eight words. Both set their final activity
    # flags after the replay checks; the Publisher saved the real query.
    return (controller[1] == 31 and publisher[1] == 63 and publisher[3] == 1 and publisher[4] == 4
            and controller[6] == publisher[6] > 0)


def verify_positive(lines, probes, control, lock, trace, rounds):
    require(not any(line.startswith((*FATAL, LOCK_CLOSED, CONTROL_UNREADY)) for line in lines),
            "control fenced or unready before readback")
    ready = rows(lines, CONTROL_READY)
    require(len(ready) == 1, "missing deterministic startup decision")
    boot, controller, initial = ready[0]
    require(boot > 0 and controller == 1 and initial > 0
            and rows(lines, BUSINESS_READY) == [(boot, 14, 0)]
            and lines.index(next(line for line in lines if line.startswith(CONTROL_READY + " ")))
            < lines.index(next(line for line in lines if line.startswith(BUSINESS_READY + " "))),
            "business did not open after the same-boot controller")
    opened = lines.index(next(line for line in lines if line.startswith(BUSINESS_READY + " ")))
    require(all(index > opened for index, line in enumerate(lines) if line.startswith(BUSINESS + " "))
            and any(min(values) > 0 for values in rows(lines, BUSINESS)),
            "missing business CPU progress or progress before business open")
    require(not trace["decision_violations"] and not trace.get("decision_unbound_rows"),
            "invalid or unbound shared D01 Decision budget prefix")
    require(lock["status"] == "WITHIN_LOCAL_LIMITS"
            and not lock["admission_closed"]
            and {sample["operation"] for sample in lock["samples"]} == {"replace", "copy"},
            "D01 policy lock unavailable or outside its limits")
    for role in (2, 8):
        p = probes[role]
        require(p[0] == DECISION_MAGIC | role and p[2] == boot and p[7] == 0,
                f"mismatched signed EL0 probe for role {role}")
        turns = trace["decision_turns"][role]
        require(any(t["returns"] > 0 and 0 < t["actual_ns"] <= t["quota_ns"] for t in turns)
                and all(t["actual_ns"] <= t["quota_ns"] <= NATIVE_DECISION_TURN for t in turns),
                f"missing or over-budget ordinary Decision work for role {role}")
    if rounds == 1 and completed_single_plan(probes[2], probes[8]):
        plans, decided = (probes[8][6],), (probes[2][6],)
    else:
        plans, decided = tuple(probes[8][8:8 + rounds]), tuple(probes[2][8:8 + rounds])
    require(len(plans) == rounds and plans == decided
            and initial <= plans[0] and tuple(sorted(set(plans))) == plans,
            "controller and publisher did not complete the same ordered plan keys")
    receipts = [decode_applied(control, boot, controller, plan, version)
                for version, plan in enumerate(plans, 1)]
    clocks = [receipt["completed_ns"] for _, receipt in receipts]
    require(sorted(set(clocks)) == clocks, "D01 completion clock did not advance")
    return receipts


def read_verified_prefix(lines, probes, control):
    ready = rows(lines, CONTROL_READY)
    if len(ready) != 1:
        return []
    boot, controller, initial = ready[0]
    decision, publisher = probes[2], probes[8]
    if not (boot > 0 and controller == 1 and initial > 0
            and decision[0] == DECISION_MAGIC | 2 and publisher[0] == DECISION_MAGIC | 8
            and decision[2] == publisher[2] == boot):
        return []
    receipts = []
    previous = initial - 1
    history = list(zip(decision[8:12], publisher[8:12], strict=True))
    for version, (a, b) in enumerate(history, 1):
        if not a or not b:
            # A fence may interrupt the replay checks before either role
            # writes its history slot. Only a genuine incomplete suffix may
            # use the protected current query; existing keys must agree.
            current = publisher[6]
            if (any(x or y for x, y in history[version:])
                    or publisher[4] != 4 or publisher[3] != version
                    or decision[6] != current or current <= previous
                    or a not in (0, current) or b not in (0, current)):
                return receipts
            a = b = current
            incomplete = True
        else:
            incomplete = False
        if a != b or a <= previous:
            return receipts
        try:
            receipt = decode_applied(control, boot, controller, a, version)
        except ValueError:
            return receipts
        if receipts and receipt[1]["completed_ns"] <= receipts[-1][1]["completed_ns"]:
            # Retain only the already verified prefix; never bridge a contradiction.
            return receipts
        receipts.append(receipt)
        previous = a
        if incomplete:
            return receipts
    return receipts


def verify_negative(lines, expectation):
    require(expectation in ("silent", "incomplete"), "unknown negative startup expectation")
    require(not rows(lines, CONTROL_READY) and not rows(lines, BUSINESS_READY)
            and not rows(lines, BUSINESS), "business or control opened with incomplete authority")
    banner = f"{STARTUP_FENCED} reason=signed_roles_fenced command=status"
    startup = [(index, line) for index, line in enumerate(lines) if line.startswith("V020_STARTUP ")]
    status = rows(lines, "V020_RESIDENT_STATUS")
    require(len(startup) == 1 and startup[0][1] == banner and status
            and all(online == 15 and unavailable == 0 for online, unavailable, _ in status)
            and all(index > startup[0][0] for index, line in enumerate(lines)
                    if line.startswith("V020_RESIDENT_STATUS ")),
            "missing or out-of-order read-only degraded status for the signed role fence")
    fault_name = "V020_SIGNED_RESIDENT_FAULT"
    fault = rows(lines, fault_name)
    unready = rows(lines, CONTROL_UNREADY)
    witness = [index for index, line in enumerate(lines) if line.startswith(fault_name + " ")]
    forbidden = tuple(prefix for prefix in FATAL if prefix not in (fault_name + " ", STARTUP_FENCED))
    consistent = (len(witness) == 1 and witness[0] < startup[0][0]
                  and not any(line.startswith((*forbidden, LOCK_CLOSED)) for line in lines))
    if expectation == "silent":
        unready_at = [index for index, line in enumerate(lines) if line.startswith(CONTROL_UNREADY + " ")]
        require(consistent and len(unready) == 1 and unready[0][0] > 0 and unready[0][1:] == (0, 0)
                and fault == [(6, 0, 0)] and unready_at[0] < witness[0],
                "missing or out-of-order silent-authorizer readiness refusal")
    else:
        require(consistent and fault == [(4, 0, 0)] and not unready,
                "unexpected incomplete-grant failure path")


def read_policy_path_init(raw):
    """Read the completed private startup transfer and busy attempt."""
    require(len(raw) == POLICY_PATH_INIT.size, "unexpected policy path initialization extent")
    if not any(raw):
        return None
    frequency, daif, *ticks = POLICY_PATH_INIT.unpack(raw)
    before, start, end, after, busy, busy_start, busy_end, busy_after = ticks
    require(frequency > 0 and daif & ~0x3c0 == 0
            and 0 < before <= start <= end <= after <= busy == busy_start == busy_end <= busy_after,
            "invalid policy path initialization sample")
    return dict(frequency_hz=frequency, entry_daif=daif, success_ticks=ticks[:4], busy_ticks=ticks[4:])


def optional_symbol(image, name):
    try:
        return symbol(image, name)
    except ValueError as error:
        if str(error) != f"missing symbol {name}":
            raise
        return None


def group_grant_inputs(image, catalog):
    assets = ((catalog / "group-grants.bin", 792), (catalog / "group-grants.sig", 64))
    present = [path.is_file() for path, _ in assets]
    if not any(present):
        return None
    require(all(present), "group grant wire and signature must be paired")
    hashes = {}
    for path, limit in assets:
        with path.open("rb") as source:
            data = source.read(limit + 1)
        has_expected_size = (72 <= len(data) <= limit and (len(data) - 24) % 48 == 0
                             if path.suffix == ".bin" else len(data) == limit)
        require(has_expected_size and image.count(data) == 1,
                f"{path.name} differs from the exact linked group input")
        hashes[path.name] = sha256(data).hexdigest()
    return hashes


def group_startup_evidence(lines, probes, grants, phases, lock, receipts):
    smp = rows(lines, "SMP_BOOT_OK")
    boot = rows(lines, "V020_SIGNED_RESIDENT_BOOT")
    reconcile = rows(lines, MEDIA_RECONCILE)
    reconcile_refused = rows(lines, MEDIA_RECONCILE + "_REFUSED")
    grant_refused = rows(lines, GROUP_GRANTS_REJECTED)
    ready = rows(lines, CONTROL_READY)
    unready = rows(lines, CONTROL_UNREADY)
    business = rows(lines, BUSINESS_READY)
    progress = rows(lines, BUSINESS)
    require(not (reconcile and reconcile_refused) and not (ready and unready),
            "contradictory signed group startup markers")
    valid_ready = (len(ready) == 1 and ready[0][0] > 0 and ready[0][1] == 1 and ready[0][2] > 0)
    valid_business = (valid_ready and business == [(ready[0][0], 14, 0)]
                      and lines.index(next(line for line in lines if line.startswith(CONTROL_READY + " ")))
                      < lines.index(next(line for line in lines if line.startswith(BUSINESS_READY + " "))))
    require(not business or valid_business, "business opened without preceding same-boot control")
    if progress:
        require(valid_business and max(i for i, line in enumerate(lines) if line.startswith(BUSINESS_READY + " "))
                < min(i for i, line in enumerate(lines) if line.startswith(BUSINESS + " ")),
                "business progress preceded authenticated open")

    return dict(
        formal_status="NOT_RUN",
        stages=dict(
            smp="PASSED" if smp == [(4, 15, 0)] else "NOT_OBSERVED",
            media_reconcile="RECONCILED" if reconcile else ("REFUSED" if reconcile_refused else "NOT_OBSERVED"),
            group_grant_inputs="EXACT_LINKED_PAIR" if grants else "ABSENT",
            group_grant_authentication="REFUSED" if grant_refused else "NO_DIRECT_WITNESS",
            publisher_startup="SETTLED" if len(phases) == len(PUBLISHER_PHASES)
            else ("PARTIAL" if phases else "NOT_OBSERVED"),
            controller="READY" if valid_ready else ("UNREADY" if unready else "NOT_OBSERVED"),
            business="PROGRESS" if progress else ("OPEN" if valid_business else "NOT_OBSERVED"),
            retained_applied_receipt="OBSERVED" if receipts else "NOT_OBSERVED",
            multi_lock=lock["status"],
        ),
        group_grant_sha256=grants, group_grant_refusals=grant_refused,
        media_reconcile=reconcile, media_reconcile_refusals=reconcile_refused,
        smp=smp, boot=boot, roles=rows(lines, "V020_SIGNED_RESIDENT_ROLE"),
        control_ready=ready, control_unready=unready, business_ready=business, business_progress=progress,
        publisher_replies=probes[8], status=rows(lines, "V020_RESIDENT_STATUS"),
        publisher_phases=len(phases), retained_applied_count=len(receipts), multi_lock_intervals=lock["interval_count"],
        multi_lock_max_acquired=lock["max_acquired_lock_count"],
    )


def capture(args, output, report):
    args.tls_server = None
    image = args.elf.read_bytes()
    backing = symbol(image, "V020_SIGNED_ROLE_BACKING")
    budget = symbol(image, "V020_SIGNED_CPU_BUDGET_TRACE")
    names = subprocess.check_output([toolchain_bin() / "llvm-nm", "-P", "--defined-only", args.elf],
                                    text=True).splitlines()
    owners = [line.split()[0] for line in names if "native6NATIVE" in line]
    require(len(owners) == 1, "missing protected native control owner")
    owner = symbol(image, owners[0])
    ordinary_start = optional_symbol(image, "V0301_SIGNED_ORDINARY_START_NS")
    decision_totals = optional_symbol(image, "V0301_SIGNED_DECISION_TOTALS")
    multi_lock = optional_symbol(image, MULTI_LOCK_TRACE)
    group_inputs = None
    if args.expect == GROUP_OBSERVATION:
        require(multi_lock is not None, "group observation requires the linked multi-lock interval")
        group_inputs = group_grant_inputs(image, args.catalog)
    init_paths = (("policy_path_init", "policy-path-init.bin",
                   optional_symbol(image, "V0301_SIGNED_POLICY_PATH_INIT")),
                  ("policy_mask_path_init", "policy-mask-path-init.bin",
                   optional_symbol(image, "V0301_SIGNED_POLICY_MASK_PATH_INIT")))
    publisher_phases = optional_symbol(image, "V0301_SIGNED_PUBLISHER_STARTUP_PHASES")
    publisher = backing["pa"] + ROLES.index(8) * ROLE_BYTES + PROBE_OFFSET
    controller = backing["pa"] + ROLES.index(2) * ROLE_BYTES + PROBE_OFFSET
    disk = output / "disk.raw"
    clone_raw(args.seed, disk)
    report["seed_sha256"] = sha(disk)
    report["elf_sha256"] = sha(args.elf)
    report["qemu_sha256"] = sha(args.qemu)
    expected_qemu = getattr(args, "qemu_sha256", None)
    if expected_qemu is not None:
        require(report["qemu_sha256"] == expected_qemu, "QEMU hash differs from the pinned binary")
    report["pmu_patch_sha256"] = sha(PMU_PATCH)
    lines, stream = [], bytearray()
    decoder = FrameDecoder()
    deadline = time.monotonic() + args.timeout
    with TemporaryDirectory(prefix="cyx-d01-qmp-") as temporary, (output / "stderr.txt").open("wb") as stderr:
        socket = Path(temporary) / "q"
        argv, _ = qemu_command(args, disk, socket)
        report["qemu_argv"] = argv
        child = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=stderr)
        connection = machine = None

        def receive(wait):
            if not select.select([child.stdout], [], [], wait)[0]:
                return True
            chunk = os.read(child.stdout.fileno(), 65536)
            stream.extend(chunk)
            require(len(stream) <= 1 << 20, "native UART trace exceeds its bound")
            lines.extend(frame.decode().rstrip() for frame in decoder.feed(chunk))
            return bool(chunk)

        try:
            connection = connect_qmp(child, str(socket), deadline)
            machine = Qmp(connection)
            require("QMP" in machine.receive(deadline), "missing QMP greeting")
            machine.execute("qmp_capabilities")
            lock_deadline = None
            probe_at = 0.0
            while time.monotonic() < deadline and receive(0.1):
                if args.expect == GROUP_OBSERVATION and any(line.startswith(STARTUP_FENCED) for line in lines):
                    if rows(lines, "V020_RESIDENT_STATUS"):
                        break
                    child.stdin.write(b"status\n")
                    child.stdin.flush()
                elif args.expect in ("applied", GROUP_OBSERVATION):
                    if args.expect == "applied" and any(line.startswith(FATAL) for line in lines):
                        break
                    closure = LOCK_CLOSED if args.expect == "applied" else MULTI_LOCK_CLOSED + " "
                    if lock_deadline is None and any(line.startswith(closure) for line in lines):
                        lock_deadline = time.monotonic() + 2
                    if lock_deadline is not None and time.monotonic() >= lock_deadline:
                        break
                    if not rows(lines, BUSINESS_READY) or time.monotonic() < probe_at:
                        continue
                    probe_at = time.monotonic() + 0.20
                    published = struct.unpack("<16Q", dump(machine, output / "publisher-preview.bin", publisher, 128))
                    decided = struct.unpack("<16Q", dump(machine, output / "controller-preview.bin", controller, 128))
                    roster_complete = len(rows(lines, "V020_SIGNED_RESIDENT_ROLE")) == len(ROLES)
                    queried_after_fence = lock_deadline is not None and published[4] == 4
                    rounds_done = (published[7 + args.rounds] and decided[7 + args.rounds]
                                   or args.rounds == 1 and completed_single_plan(decided, published))
                    rounds_done = rounds_done and rows(lines, BUSINESS)
                    if published[7] or decided[7] or (roster_complete and (queried_after_fence or rounds_done)):
                        break
                elif any(line.startswith(STARTUP_FENCED) for line in lines):
                    if rows(lines, "V020_RESIDENT_STATUS"):
                        break
                    child.stdin.write(b"status\n")
                    child.stdin.flush()
            machine.execute("stop")
            require(machine.execute("query-status")["status"] == "paused", "QEMU did not stop for readback")
            while select.select([child.stdout], [], [], 0)[0] and receive(0):
                pass
            probes = role_rows(machine, output, backing)
            report["el0"] = {role: probes[role] for role in (2, 8)}
            report["diagnostics"] = [line for line in lines if line.startswith(
                FATAL + (LOCK_CLOSED, "V020_SIGNED_SLOWEST_SVC_NS ", "V020_SIGNED_TURN_PHASE_NS ",
                         "V0301_SIGNED_SERVICE_PHASE ", "V0301_SIGNED_SNAPSHOT_PHASE ",
                         CONTROL_UNREADY + " "))]
            control = dump(machine, output / "control-owner.bin", owner["pa"], owner["size"])
            raw = dump(machine, output / "cpu0-budget-trace.bin", budget["pa"], budget["size"])
            for field, filename, policy_init in init_paths:
                if policy_init is not None:
                    require(policy_init["size"] == POLICY_PATH_INIT.size, "unexpected policy path initialization extent")
                    initial = dump(machine, output / filename, policy_init["pa"], policy_init["size"])
                    report[field] = read_policy_path_init(initial)
            report["policy_lock"] = read_policy_lock(args.elf, image, machine, output)
            if multi_lock is not None:
                report["group_multi_lock"] = read_multi_lock(image, names, multi_lock, machine, output, lines)
            role_events = rows(lines, "V020_SIGNED_RESIDENT_ROLE")
            start = None
            if ordinary_start is not None:
                require(ordinary_start["size"] == 8, "unexpected ordinary start extent")
                start, = struct.unpack("<Q", dump(machine, output / "ordinary-start.bin", ordinary_start["pa"], 8))
            report["budget"] = budget_prefix(raw, {actor: generation for _, actor, generation in role_events}, start)
            if publisher_phases is not None:
                require(publisher_phases["size"] == len(PUBLISHER_PHASES) * PUBLISHER_PHASE_ROW.size,
                        "unexpected startup Publisher phase extent")
                phase_raw = dump(machine, output / "publisher-startup-phases.bin",
                                 publisher_phases["pa"], publisher_phases["size"])
                report["publisher_startup_phases"] = read_publisher_phases(
                    phase_raw, raw, report["budget"]["complete_rows"], start)
            totals = None
            if decision_totals is not None:
                raw = dump(machine, output / "decision-totals.bin", decision_totals["pa"], decision_totals["size"])
                totals = read_decision_totals(raw)
                report["decision_totals"] = totals
            report["transport"] = dict(frames=decoder.frames, lost=decoder.loss, corrupt=decoder.corrupt)
            require(not decoder.loss and not decoder.corrupt, "lost or corrupt framed UART")
            if args.expect == GROUP_OBSERVATION:
                report["transport"]["trailing_partial_bytes"] = stopped_uart_tail(decoder)
            if args.expect in ("applied", GROUP_OBSERVATION):
                partial = read_verified_prefix(lines, probes, control)
                if partial:
                    policy = (args.catalog / "offline-config.bin").read_bytes()
                    report["boot_policy_sha256"] = verify_boot_policy(
                        disk, partial[0][1]["boot_epoch"], role_events, policy, lines)
                for raw, receipt in partial:
                    (output / f"d01-applied-{receipt['plan_version']}.bin").write_bytes(raw)
                report["observed_receipts"] = [receipt for _, receipt in partial]
                if args.expect == "applied" and totals is not None and partial:
                    verify_decision_totals(totals, partial[-1][1]["completed_ns"], report["budget"])
                    # A lifetime maximum does not replace prefix window accounting.
                    report["observed_budget_verified"] = (
                        not report["budget"]["decision_violations"]
                        and not report["budget"]["decision_unbound_rows"]
                        and all(report["budget"]["decision_turns"][role] for role in (2, 8)))
                    report["observed_budget_scope"] = "bounded_prefix_and_lifetime_maxima_only"
            if args.expect == "applied":
                receipts = verify_positive(lines, probes, control, report["policy_lock"], report["budget"], args.rounds)
                require(all(report[field] is not None for field, _, sym in init_paths if sym is not None),
                        "missing private policy-lock initialization in the signed fixture")
                if publisher_phases is not None:
                    require(len(report["publisher_startup_phases"]) == len(PUBLISHER_PHASES),
                            "incomplete first startup Publisher call in the signed fixture")
                require(report["observed_receipts"][:args.rounds] == [receipt for _, receipt in receipts],
                        "successful receipts differ from the durable readback")
                report["receipts"] = [receipt for _, receipt in receipts]
            elif args.expect == GROUP_OBSERVATION:
                report["group_startup"] = group_startup_evidence(
                    lines, probes, group_inputs, report.get("publisher_startup_phases", []),
                    report["group_multi_lock"], report["observed_receipts"],
                )
            else:
                verify_negative(lines, args.expect)
                require(start in (None, 0), "ordinary execution opened in the protected owner")
                if totals is not None:
                    verify_decision_totals(totals, None)
        finally:
            shutdown(child, machine)
            if connection is not None:
                connection.close()
            if machine is not None:
                (output / "qmp.jsonl").write_text("".join(json.dumps(row) + "\n" for row in machine.transcript),
                                                   encoding="utf-8")
            child.stdout.close()
            child.stdin.close()
            (output / "serial.bin").write_bytes(stream)
            (output / "serial.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("qemu", "elf", "catalog", "seed", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--expect", choices=("applied", "silent", "incomplete", GROUP_OBSERVATION), default="applied")
    parser.add_argument("--qemu-sha256", help="SHA-256 of the pinned per-vCPU PMU QEMU executable")
    parser.add_argument("--rounds", type=int, choices=range(1, 5), default=1)
    parser.add_argument("--timeout", type=int, default=90)
    args = parser.parse_args()
    report = {"expect": args.expect, "formal_status": "NOT_RUN", "status": "FAILED"}
    try:
        require(0 < args.timeout <= 300, "timeout must be in the range 1–300 seconds")
        require(args.expect != GROUP_OBSERVATION or args.qemu_sha256 is not None,
                "group observation requires --qemu-sha256")
        require((args.catalog / "offline-ed25519-pubkey.bin").read_bytes() == TEST_TRUST_ANCHOR,
                "ordinary deployment keys cannot be used in this disposable fixture")
        args.output = args.output.resolve()
        args.output.mkdir(mode=0o700)
    except (OSError, ValueError) as error:
        parser.exit(1, f"{error}\n")
    try:
        capture(args, args.output, report)
        report["status"] = "OBSERVED_GROUP_FIXTURE" if args.expect == GROUP_OBSERVATION else "VERIFIED_FIXTURE"
    except (OSError, ValueError, RuntimeError, subprocess.CalledProcessError) as error:
        report["error"] = str(error)
        parser.exit(1, f"{error}; see {args.output / 'summary.json'}\n")
    finally:
        (args.output / "summary.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(args.output / "summary.json")


if __name__ == "__main__":
    main()
