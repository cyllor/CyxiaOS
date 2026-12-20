"""Recompute fixed CPU0 accounting from stopped-guest counter intervals."""

import struct


CAPACITY = 4096
HEADER = struct.Struct("<6Q")
ROW = struct.Struct("<6Q")
TRACE_BYTES = ((HEADER.size + CAPACITY * ROW.size + 4095) // 4096) * 4096
MAGIC = 0x4359584255444731
WINDOW = 100_000_000
TOTAL_LIMIT = 70_000_000
CLASS_LIMITS = (30_000_000, 8_000_000, 7_500_000, 8_000_000, 8_000_000, 8_500_000)
COORDINATION, RECOVERY = 3, 4
KERNEL_COORDINATION_LIMIT = 2_000_000
ROLE_LIMITS = (30_000_000, 8_000_000, 4_000_000, 3_500_000, 4_000_000, 3_000_000, 4_500_000, 3_000_000)
ROLE_GRANTS = (
    (0, 1, 2_000_000), (1, 12, 2_000_000), (2, 1, 250_000), (2, 1, 250_000),
    (5, 0, 500_000), (3, 0, 500_000), (5, 0, 500_000), (3, 0, 500_000),
)
SIGNED_CAPACITY = 1024
SIGNED_EARLY_CAPACITY = 4096
SIGNED_HEADER = struct.Struct("<20Q")
SIGNED_FRAME_SPAN = struct.Struct("<2Q")
SIGNED_ROW = struct.Struct("<8Q")
SIGNED_TRACE_BYTES = ((SIGNED_HEADER.size + SIGNED_CAPACITY * SIGNED_ROW.size + 4095) // 4096) * 4096
SIGNED_EARLY_TRACE_BYTES = ((SIGNED_HEADER.size + SIGNED_EARLY_CAPACITY * SIGNED_ROW.size + 4095) // 4096) * 4096
SIGNED_MAGIC = 0x4359583253425544
SIGNED_ROLES = (6, 7, 2, 8, 9, 3, 10, 11)
CPU0_GENERAL = 0x80
CPU0_RT_SOFT = 0x81
CPU0_POOL_VERSIONS = (6, 7)
SIGNED_ROLE_LIMIT = 2_000_000
SEC_S_ROLE_LIMITS = CLASS_LIMITS[:2] + (SIGNED_ROLE_LIMIT,) * (len(SIGNED_ROLES) - 2)
SEC_S_ROLE_TURNS = (15, 4, 1, 1, 1, 1, 1, 1)
SIGNED_CONSOLE_QUOTA = 1_000_000
SIGNED_RECOVERY_QUOTA = CLASS_LIMITS[RECOVERY]
SIGNED_SUPERVISOR_AUDIT_QUOTA = 1_000_000
NATIVE_CONTROL_QUOTA = 250_000
NATIVE_DECISION_TURN = 400_000
DECISION_DOMAIN_QUOTA = 500_000
STARTUP_DECISION_DOMAIN_QUOTA = 1_500_000


def require(condition, message):
    if not condition:
        raise ValueError(message)


def valid_cpu0_handoff(version, epoch, scope, tid, generation, quota, deadline, actual):
    """Check a nested scheduler debit without interpreting it as role credit."""
    if not (epoch == generation > 0 and deadline == 0 and 0 < quota <= actual):
        return False
    if version in (4, 5):
        return scope == CPU0_GENERAL and tid == 0x104
    if version in CPU0_POOL_VERSIONS:
        return ((scope == CPU0_GENERAL and 0x101 <= tid <= 0x104)
                or (scope == CPU0_RT_SOFT and tid == 0x104))
    return False


def verify_trace(raw, summary, replacement_roles=None, recovery_slices=None, *, boot_accounting=None):
    """Replay scalar accounting and bind the optional boot-entry prefix."""
    require(len(raw) == TRACE_BYTES, "wrong stopped CPU0 trace size")
    magic, version, count, wall, counter, before = HEADER.unpack_from(raw)
    require(magic == MAGIC and version in (3, 4) and 0 < count <= CAPACITY, "unsealed CPU0 trace")
    require((version == 4) == (boot_accounting is not None), "missing or unexpected early boot accounting")
    boot_intervals, boot_end, boot_cpu_ns = boot_accounting or (0, 0, 0)
    if version == 4:
        require(0 < boot_intervals < count and wall < boot_end and boot_cpu_ns > 0,
                "invalid early boot accounting")
    require(before < wall and before // WINDOW == wall // WINDOW, "CPU0 sample straddles a window")
    end_offset = HEADER.size + count * ROW.size
    require(not any(raw[end_offset:]), "unexpected unused CPU0 trace bytes")

    result = _replay_intervals(
        ROW.iter_unpack(raw[HEADER.size:end_offset]), (wall, counter, before), summary,
        replacement_roles, recovery_slices, boot_accounting=boot_accounting,
    )
    if version == 4:
        result.update(early_boot_coordination_intervals=boot_intervals,
                      early_boot_coordination_cpu_ns=boot_cpu_ns)
    return result


def _replay_intervals(intervals, origin, summary, replacement_roles=None, recovery_slices=None,
                      *, boot_accounting=None, signed_roles=None, opening_recovery=None,
                      sec_s_load=False, native_d01=False, native_snapshot=False, supervisor_audit=False,
                      ordinary_start=None, signed_version=None, boot_epoch=None):
    thread_cpu_ns = {}
    scheduler_scope = None
    wall, counter, before = origin
    boot_intervals, boot_end, boot_cpu_ns = boot_accounting or (0, 0, 0)
    signed = signed_roles is not None
    opening_window, opening_cpu_ns = opening_recovery or (-1, 0)
    if sec_s_load:
        role_limits = SEC_S_ROLE_LIMITS
    elif signed:
        role_limits = (SIGNED_ROLE_LIMIT,) * len(ROLE_GRANTS)
    else:
        role_limits = ROLE_LIMITS
    start_wall, start_counter = wall, counter
    lifetime = [0] * len(CLASS_LIMITS)
    window = None
    spending = []
    role_spending = []
    role_returns = []
    role_turns = []
    role_returned_turns = []
    all_role_debits = [0] * len(ROLE_GRANTS)
    all_role_returns = [0] * len(ROLE_GRANTS)
    windows = []
    window_upper = 0
    kernel_coordination = 0
    kernel_coordination_upper = 0
    operations_seen = set()
    security_count = 0
    decision_spending = []
    crossing_gaps = 0
    peak = opening_cpu_ns
    grants = 0
    role_generations = [0] * len(ROLE_LIMITS)
    reloaded_spending = [0] * len(ROLE_LIMITS)
    reloaded_turns = [0] * len(ROLE_LIMITS)
    recovery_count = 0
    largest_recovery = 0

    def finish_window():
        if signed and window is not None:
            windows.append({
                "window": window, "upper_ns": window_upper, "class_cpu_ns": spending,
                "role_cpu_ns": role_spending, "role_returns": role_returns,
                "role_turns": role_turns, "role_returned_turns": role_returned_turns,
                "kernel_coordination_cpu_ns": kernel_coordination,
                "kernel_coordination_upper_ns": kernel_coordination_upper,
            })

    def enter(window_number):
        nonlocal window, spending, role_spending, role_returns, role_turns, role_returned_turns
        nonlocal window_upper
        nonlocal kernel_coordination, kernel_coordination_upper
        nonlocal operations_seen, security_count, decision_spending
        if window != window_number:
            finish_window()
            window = window_number
            spending = [0] * len(CLASS_LIMITS)
            spending[RECOVERY] = opening_cpu_ns if window == opening_window else 0
            window_upper = sum(spending)
            role_spending = [0] * len(role_limits)
            role_returns = [0] * len(role_limits)
            role_turns = [0] * len(role_limits)
            role_returned_turns = [0] * len(role_limits)
            kernel_coordination = 0
            kernel_coordination_upper = 0
            operations_seen = set()
            security_count = 0
            decision_spending = [0] * 16

    def check_credit(category, role, charge):
        require(sum(spending) + charge <= TOTAL_LIMIT
                and spending[category] + charge <= CLASS_LIMITS[category],
                "CPU0 class or total window limit exceeded")
        if role is not None:
            require(role_spending[role] + charge <= role_limits[role], "CPU0 role limit exceeded")
        elif category == COORDINATION:
            require(kernel_coordination + charge <= KERNEL_COORDINATION_LIMIT,
                    "EL1 coordination sublimit exceeded")

    for index, row in enumerate(intervals, 1):
        end, tick, quota, deadline, scope, lower, *identity = row
        actor_id, generation = identity if signed else (0, scope >> 32)
        returned = scope >> 32 if signed else 0
        require(end >= wall and tick >= counter, "regressed CPU0 counter or wall clock")
        require(before <= lower < end and lower // WINDOW == end // WINDOW,
                "CPU0 sample straddles a window")
        actual = tick - counter
        # The counter reads occurred within their wall brackets. Charge can
        # never exceed the distance from the earliest possible start to the
        # latest possible end, even if the PMU samples were near the bounds.
        require(actual <= end - before, "CPU0 execution exceeds wall-clock bounds")
        if index <= boot_intervals:
            require(scope == 0, "role grant during early boot")
            if index == boot_intervals:
                require((end, tick - start_counter) == (boot_end, boot_cpu_ns),
                        "early boot debit differs from UART accounting")
        start_window = wall // WINDOW
        last_window = max(wall, end - 1) // WINDOW
        enter(start_window)
        role = None
        if scope in (CPU0_GENERAL, CPU0_RT_SOFT):
            require(signed and any(all_role_returns)
                    and valid_cpu0_handoff(signed_version, boot_epoch, scope, actor_id, generation,
                                           quota, deadline, actual),
                    "invalid CPU0 scheduler handoff")
            # CPU0's signed RT root is pinned. Only an all-GENERAL
            # dispatch stream may change owners during this boot.
            require(scheduler_scope in (None, scope), "CPU0 changed scheduling class within one boot")
            scheduler_scope = scope
            thread_cpu_ns[actor_id] = thread_cpu_ns.get(actor_id, 0) + quota
            actual -= quota
            scope = quota = actor_id = generation = 0
        if scope == 0:
            require(quota == deadline == actor_id == generation == 0,
                    "coordination gap contains a role grant")
            category = COORDINATION
            check_credit(category, role, actual)
            window_upper = max(window_upper, sum(spending) + actual)
            kernel_coordination_upper = max(kernel_coordination_upper, kernel_coordination + actual)
            peak = max(peak, window_upper)
            if last_window != start_window:
                # Persist the debit exactly once, while bounding both
                # touched windows by the independently sampled delta.
                crossing_gaps += 1
                enter(last_window)
                check_credit(category, role, actual)
        else:
            category = (scope & 0xff) - 1
            actor = (scope >> 8) & 0xff
            domain = (scope >> 16) & 0xffff
            decision_limit = DECISION_DOMAIN_QUOTA
            require(0 <= category < len(CLASS_LIMITS) and actor <= len(role_limits),
                    "unknown CPU0 grant scope")
            require(0 < quota <= (start_window + 1) * WINDOW - wall
                    and deadline == min((start_window + 1) * WINDOW, wall + 50_000_000)
                    and end <= deadline and last_window == start_window and actual <= quota,
                    "CPU0 grant expiry, window, or measured quota overrun")
            if actor == 0:
                require(category in (COORDINATION, RECOVERY)
                        and generation == actor_id == returned == 0,
                        "invalid EL1 grant scope")
                expected = (2_000_000 if category == RECOVERY else
                            KERNEL_COORDINATION_LIMIT - kernel_coordination - 200_000)
                if signed:
                    expected = SIGNED_RECOVERY_QUOTA if category == RECOVERY else SIGNED_CONSOLE_QUOTA
                native_control = ((native_d01 or native_snapshot) and category == COORDINATION
                                  and quota == NATIVE_CONTROL_QUOTA)
                require(quota == expected or native_control, "incorrect EL1 prepayment")
                if category == RECOVERY:
                    recovery_count += 1
                    largest_recovery = max(largest_recovery, actual)
            else:
                role = actor - 1
                expected_class, expected_domain, expected_quota = ROLE_GRANTS[role]
                native_decision = native_d01 and expected_class == 2
                startup_decision = (native_decision and ordinary_start is not None
                                    and not 0 < ordinary_start <= wall)
                if startup_decision:
                    # Staged cold-start await reserves the remaining startup
                    # Decision-domain credit (owner-approved 1.5ms/100ms).
                    decision_limit = STARTUP_DECISION_DOMAIN_QUOTA
                    expected_quota = decision_limit - decision_spending[expected_domain]
                elif native_decision:
                    expected_quota = min(NATIVE_DECISION_TURN,
                                         DECISION_DOMAIN_QUOTA - decision_spending[expected_domain])
                if signed and supervisor_audit and SIGNED_ROLES[role] == 11:
                    expected_quota = SIGNED_SUPERVISOR_AUDIT_QUOTA
                if startup_decision:
                    # The staged cold-start await may reserve any prepayment up
                    # to the remaining 1.5ms startup domain credit; the shared
                    # check below still bounds the sum in the window.
                    require(category == expected_class
                            and 0 < quota <= STARTUP_DECISION_DOMAIN_QUOTA
                            - decision_spending[expected_domain]
                            and (domain == expected_domain or (sec_s_load and role == 0)),
                            "incorrect role grant class, domain, or quota")
                else:
                    require((category, quota) == (expected_class, expected_quota)
                            and (domain == expected_domain or (sec_s_load and role == 0)),
                            "incorrect role grant class, domain, or quota")
                if sec_s_load:
                    require(role_turns[role] < SEC_S_ROLE_TURNS[role],
                            "too many SEC-S grants for one role in a window")
                if signed:
                    require((role, actor_id, generation) == signed_roles[role],
                            "signed role identity differs from the durable role table")
                    return_limit = 4 if native_decision else (
                        1 if category == 2 else 32 if sec_s_load and role < 2 else 8)
                    require(returned <= return_limit
                            and (returned == 0 or actual > 0),
                            "invalid native EL0 return count")
                else:
                    require(1 <= generation <= 2
                            and role_generations[role] <= generation <= role_generations[role] + 1,
                            "skipped or regressed role generation")
                    role_generations[role] = generation
                    if generation == 2:
                        reloaded_spending[role] += actual
                        reloaded_turns[role] += 1
            check_credit(category, role, quota)
            if category in (0, 1, 2):
                require(1 <= domain <= 15, "invalid control-domain grant")
            else:
                require(domain == 0, "unexpected domain on CPU0 grant")
            if category == 0:
                require(quota <= 2_000_000 and domain not in operations_seen,
                        "duplicate or oversize operations grant")
                operations_seen.add(domain)
            elif category == 1:
                require(quota <= 2_000_000 and security_count < 4, "excess security reviews")
                security_count += 1
            elif category == 2:
                require(decision_spending[domain] + quota <= decision_limit,
                        "shared decision domain limit exceeded")
                decision_spending[domain] += actual
            grants += 1
        if role is not None:
            role_spending[role] += actual
            role_returns[role] += returned
            role_turns[role] += 1
            role_returned_turns[role] += bool(returned)
            all_role_debits[role] += actual
            all_role_returns[role] += returned
        elif category == COORDINATION:
            kernel_coordination += actual
            kernel_coordination_upper = max(kernel_coordination_upper, kernel_coordination)
        spending[category] += actual
        lifetime[category] += actual
        window_upper = max(window_upper, sum(spending))
        peak = max(peak, window_upper)
        wall, counter, before = end, tick, lower

    finish_window()
    elapsed, accounted, upper, gaps, begin_ns, end_ns, *classes = summary
    require((begin_ns, end_ns) == (start_wall, wall), "trace wall endpoints differ from summary")
    scheduler_ns = sum(thread_cpu_ns.values())
    require(0 < elapsed == accounted == counter - start_counter == sum(lifetime) + scheduler_ns
            and lifetime == classes and peak == upper and (signed or gaps == crossing_gaps),
            "trace does not conserve the reported CPU0 charges")
    if replacement_roles is not None:
        require(all(generation == 2 for generation in role_generations)
                and list(zip(reloaded_spending, reloaded_turns)) == replacement_roles,
                "trace replacement role charges differ from native evidence")
    if recovery_slices is not None:
        require((recovery_count, largest_recovery) == recovery_slices,
                "trace recovery slices differ from native evidence")
    result = {"budget_intervals_replayed": index, "budget_grants_replayed": grants,
              "budget_max_window_upper_ns": peak, "budget_accounting_replayed": True}
    if signed_version in (4, 5):
        require(thread_cpu_ns, "missing CPU0 GENERAL handoff")
        result["cpu0_general_cpu_ns"] = thread_cpu_ns[0x104]
    if signed_version in CPU0_POOL_VERSIONS:
        # Root admission does not imply that any business work ran before
        # this prefix sealed. Only observed debits enter these totals.
        result.update(cpu0_thread_cpu_ns=thread_cpu_ns,
                      cpu0_realtime_cpu_ns=scheduler_ns if scheduler_scope == CPU0_RT_SOFT else 0,
                      cpu0_general_cpu_ns=scheduler_ns if scheduler_scope == CPU0_GENERAL else 0)
    if signed:
        complete = [w["window"] for w in windows if start_wall // WINDOW < w["window"] < wall // WINDOW
                    and all(w["role_returns"])]
        require(any(right - left == 7 for left, right in zip(complete, complete[7:])),
                "fewer than eight consecutive complete windows with eight roles")
        result.update(budget_crossing_gaps=crossing_gaps, budget_role_returns=all_role_returns,
                      budget_role_cpu_ns=all_role_debits, budget_window_replay=windows,
                      budget_kernel_coordination_max_upper_ns=max(
                          w["kernel_coordination_upper_ns"] for w in windows),
                      budget_complete_eight_role_windows=complete)
    return result


def verify_signed_trace(raw, boot_epoch, roles, recovery, uart_budget, *,
                        media_budget=None, frame_budget=None, business_entropy_budget=None,
                        runtime_recovery=(), sec_s_load=False, trace_final=None,
                        native_d01=False, business_task_services=False, business_file_owner=False,
                        native_snapshot=False, supervisor_audit=False, ordinary_start=None):
    """Bind sealed CPU accounting to the durable role inventory and native UART."""
    trace_sizes = {1: (SIGNED_TRACE_BYTES, SIGNED_CAPACITY),
                   2: (SIGNED_EARLY_TRACE_BYTES, SIGNED_EARLY_CAPACITY),
                   3: (SIGNED_EARLY_TRACE_BYTES, SIGNED_EARLY_CAPACITY)}
    require(len(raw) in (SIGNED_TRACE_BYTES, SIGNED_EARLY_TRACE_BYTES),
            "wrong signed CPU0 trace size")
    (magic, version, count, wall, tick, before, epoch, phase_start, phase_end,
     end_wall, end_tick, charged, peak, idle, *classes) = SIGNED_HEADER.unpack_from(raw)
    # Keep the authenticated boot generation and wire version for each
    # nested debit. Normalize only the header geometry to v2/v3.
    signed_version = version
    pooled = signed_version in CPU0_POOL_VERSIONS
    if pooled or signed_version in (4, 5):
        require(business_entropy_budget is not None, "missing CPU0 business admission")
        version -= 4 if pooled else 2
    size, capacity = trace_sizes.get(version, (0, 0))
    require(magic == SIGNED_MAGIC and len(raw) == size and 0 < count < capacity,
            "unsealed signed CPU0 trace")
    require(epoch == boot_epoch > 0, "signed CPU0 trace differs from the durable BootEpoch")
    require([(index, actor) for index, actor, _ in roles] == list(enumerate(SIGNED_ROLES))
            and all(generation > 0 for _, _, generation in roles), "missing signed CPU0 role inventory")
    require(before < wall and before // WINDOW == wall // WINDOW, "CPU0 sample straddles a window")
    elapsed = end_tick - tick
    require((elapsed, charged, idle) in uart_budget, "trace endpoint differs from the UART CPU0 ledger")
    require(not sec_s_load or (version == 3 and trace_final is not None),
            "SEC-S load requires a terminal dense trace")
    if trace_final is not None:
        require(trace_final == (end_wall // WINDOW, count, elapsed),
                "trace endpoint differs from the terminal UART witness")
    require((version == 3) == (frame_budget is not None),
            "missing or unexpected FrameMeta Recovery settlement")
    rows_offset = SIGNED_HEADER.size
    frame_start = frame_end = 0
    if frame_budget is not None:
        frame_start, frame_end = SIGNED_FRAME_SPAN.unpack_from(raw, rows_offset)
        rows_offset += SIGNED_FRAME_SPAN.size
        require(frame_start == 1 and frame_start < frame_end < phase_start,
                "FrameMeta accounting does not precede policy and media")
    end_offset = rows_offset + count * SIGNED_ROW.size
    require(not any(raw[end_offset:]), "unexpected unused signed CPU0 trace bytes")
    intervals = list(SIGNED_ROW.iter_unpack(raw[rows_offset:end_offset]))
    replay = (elapsed, charged, peak, None, wall, end_wall, *classes)
    split_startup = 1 + len(SIGNED_ROLES)  # roster preflight and each package
    if version == 1:
        require(media_budget is None and business_entropy_budget is None
                and not runtime_recovery and len(recovery) in (2, 1 + split_startup)
                and phase_start <= wall // WINDOW
                and 0 < phase_end == recovery[0] <= SIGNED_RECOVERY_QUOTA,
                "invalid opening signed Recovery debit")
        current = tick
        debits = []
        for row in intervals:
            if row[4] == RECOVERY + 1:
                debits.append(row[1] - current)
            current = row[1]
        require(debits == list(recovery[1:]), "signed startup PMU debits differ from UART")
        return _replay_intervals(intervals, (wall, tick, before), replay,
                                 recovery_slices=(len(debits), max(debits)), signed_roles=roles,
                                 opening_recovery=(phase_start, phase_end),
                                 ordinary_start=ordinary_start)

    if native_d01 or native_snapshot or business_task_services or business_file_owner:
        require(business_entropy_budget is not None, "native backends require admitted business CPUs")
    expected_recovery_counts = ((3, 2 + split_startup) if business_entropy_budget is None
                                else (2 + split_startup + (4 if pooled else 3) + int(native_d01 or native_snapshot)
                                      + int(business_task_services) + int(business_file_owner),))
    require(media_budget is not None and len(recovery) in expected_recovery_counts
            and 0 < phase_start < phase_end < count,
            "missing signed media accounting span")
    media_rows = intervals[phase_start:phase_end]
    require(all(row[4] in (0, RECOVERY + 1) for row in intervals[:phase_end])
            and sum(row[4] == RECOVERY + 1 for row in intervals[:frame_start]) == int(version == 3)
            and sum(row[4] == RECOVERY + 1 for row in intervals[frame_end:phase_start])
            == (1 if version == 3 else 2)
            and media_rows[-1][4] == RECOVERY + 1, "invalid signed media scope")
    current = tick
    current_wall = wall
    media_recovery = []
    frame_recovery = []
    startup_recovery = []
    foreground_recovery = []
    foreground_ranges = []
    roles_entered = False
    for index, row in enumerate(intervals):
        roles_entered |= bool(row[4] & 0xff00)
        if row[4] == RECOVERY + 1:
            debits = startup_recovery
            if roles_entered:
                debits = foreground_recovery
                foreground_ranges.append((current_wall, row[0]))
            elif frame_start <= index < frame_end:
                debits = frame_recovery
            elif phase_start <= index < phase_end:
                debits = media_recovery
            debits.append(row[1] - current)
        current = row[1]
        current_wall = row[0]
    if frame_budget is not None:
        require(intervals[frame_end - 1][4] == RECOVERY + 1
                and all(0 <= used <= SIGNED_RECOVERY_QUOTA for used in frame_recovery)
                and frame_budget == (len(frame_recovery), sum(frame_recovery), SIGNED_RECOVERY_QUOTA)
                and sum(frame_recovery) > 0, "FrameMeta PMU debits differ from UART")
    startup_reports = startup_recovery
    if business_entropy_budget is not None:
        batches, used, quota = business_entropy_budget
        roster_end = 2 + split_startup
        business_start = roster_end + batches
        entropy = startup_recovery[roster_end:business_start]
        require(batches == len(entropy) > 0 and sum(entropy) == used > 0
                and quota == SIGNED_RECOVERY_QUOTA,
                "business entropy PMU debits differ from UART")
        startup_reports = startup_recovery[:roster_end] + startup_recovery[business_start:]
    require(startup_reports == list(recovery) and all(used >= 0 for used in media_recovery)
            and media_budget == (len(media_recovery), sum(media_recovery), SIGNED_RECOVERY_QUOTA)
            and sum(media_recovery) > 0, "signed media PMU debits differ from UART")
    pending = foreground_recovery
    start = 0
    runtime_ranges = []
    for count, used, quota in runtime_recovery:
        require(count > 0 and 0 < used <= count * quota == count * SIGNED_RECOVERY_QUOTA,
                "invalid signed runtime Recovery budget")
        require(len(pending) >= count and sum(pending[:count]) == used,
                "signed runtime Recovery PMU debits differ from UART")
        pending = pending[count:]
        runtime_ranges.append(foreground_ranges[start:start + count])
        start += count
    require(not pending, "missing signed runtime Recovery settlement")
    all_recovery = frame_recovery + media_recovery + startup_recovery + foreground_recovery
    result = _replay_intervals(
        intervals, (wall, tick, before), replay, signed_roles=roles,
        recovery_slices=(len(all_recovery), max(all_recovery)), sec_s_load=sec_s_load,
        native_d01=native_d01, native_snapshot=native_snapshot, supervisor_audit=supervisor_audit,
        ordinary_start=ordinary_start, signed_version=signed_version, boot_epoch=boot_epoch,
    )
    if frame_budget is not None:
        result.update(boot_frame_meta_recovery_batches=len(frame_recovery),
                      boot_frame_meta_recovery_cpu_ns=sum(frame_recovery),
                      boot_frame_meta_accounting_intervals=frame_end - frame_start)
    result.update(boot_media_recovery_batches=len(media_recovery),
                  boot_media_recovery_cpu_ns=sum(media_recovery),
                  boot_media_accounting_intervals=len(media_rows),
                  early_boot_recovery_cpu_ns=startup_recovery[0])
    if foreground_recovery:
        result.update(runtime_recovery_batches=len(foreground_recovery),
                      runtime_recovery_cpu_ns=sum(foreground_recovery),
                      runtime_recovery_ranges_ns=runtime_ranges)
    return result


def verify_sustained(raw, windows):
    """Cross-check the workload markers against the already replayed trace."""
    _, _, count, _, _, _ = HEADER.unpack_from(raw)
    trace = list(ROW.iter_unpack(raw[HEADER.size:HEADER.size + count * ROW.size]))
    require(len(windows) == 8, "wrong sustained window count")
    first_window = windows[0][0]
    previous_end = 0
    totals = [0] * len(ROLE_LIMITS)
    work_cpu_ns = []
    role_calls = []
    all_roles = (1 << len(ROLE_LIMITS)) - 1
    decision_roles = sum(1 << i for i, (category, _, _) in enumerate(ROLE_GRANTS) if category == 2)
    per_window = all_roles ^ decision_roles
    serviced_in_run = 0
    for index, (window, begin, end, serviced, refused, security_reads) in enumerate(windows):
        require(window == first_window + index and max(1, previous_end) <= begin < end < count,
                "nonconsecutive or overlapping sustained accounting windows")
        preceding = trace[begin - 1]
        preceding_wall = preceding[0]
        grants = [0] * len(ROLE_LIMITS)
        require(serviced & per_window == per_window and serviced & ~all_roles == 0
                and (refused, security_reads) == (3, 4),
                "incomplete sustained syscall or slot refusal evidence")
        serviced_in_run |= serviced
        role_calls.append(serviced)
        for row in trace[begin:end]:
            end_wall, _, _, _, scope, _ = row
            require(preceding_wall // WINDOW == (end_wall - 1) // WINDOW == window,
                    "sustained work fell outside its aligned window")
            if scope:
                actor = (scope >> 8) & 0xff
                require(1 <= actor <= len(grants) and scope >> 32 == 2,
                        "unexpected kernel or stale role grant during sustained work")
                grants[actor - 1] += 1
            preceding_wall = end_wall
        require(grants[:2] == [1, 4] and all(grants), "missing sustained role grant")
        work_cpu_ns.append(trace[end - 1][1] - preceding[1])
        totals = [total + actual for total, actual in zip(totals, grants)]
        previous_end = end
    require(serviced_in_run == all_roles, "missing sustained decision or publisher syscall")
    require(trace[-1][0] >= (first_window + len(windows)) * WINDOW,
            "sustained trace ends before the final window closes")
    return {"sustained_windows": len(windows), "sustained_role_grants": totals,
            "sustained_slot_refusals": 2 * len(windows), "sustained_work_cpu_ns": work_cpu_ns,
            "sustained_role_calls_mask_by_window": role_calls}
