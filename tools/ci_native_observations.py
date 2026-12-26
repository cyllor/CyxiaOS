"""Record timing inputs and failure witnesses. Never issue a guest verdict."""
import argparse
import json
import os
from pathlib import Path
import platform
import re

EVENT = re.compile(r'^([A-Z0-9_]+) a=(\d+) b=(\d+) c=(\d+)[ \r]*$', re.M)


def read(path):
    return path.read_text(errors='replace').strip() if path.is_file() else ''


def capacity(count, cpu_max):
    # Four TCG workers plus QEMU main and host/collection capacity.
    fields = cpu_max.split()
    if count < 6 or len(fields) != 2 or not fields[1].isdigit() or not int(fields[1]):
        return False
    return fields[0] == 'max' or (fields[0].isdigit() and int(fields[0]) >= 6 * int(fields[1]))


def host():
    cpus = sorted(os.sched_getaffinity(0))
    quota = read(Path('/sys/fs/cgroup/cpu.max'))
    release = platform.freedesktop_os_release()
    return dict(machine=platform.machine(), kernel=platform.release(), cpus=cpus,
                distribution=release.get('PRETTY_NAME'), cpu_max=quota,
                runner=os.environ.get('TIMING_ENVIRONMENT'), cpu_stat=read(Path('/sys/fs/cgroup/cpu.stat')),
                dedicated_eligible=platform.machine() == 'x86_64' and release.get('ID') == 'ubuntu'
                and release.get('VERSION_ID') == '24.04' and capacity(len(cpus), quota))


def realtime(text):
    result = dict(anchor_seen=False, rt_loss_watermark=0, overruns=[], rt_missed=[], rt_by_slot={})
    anchor = stopped = None
    samples = []
    for name, a, b, c in EVENT.findall(text):
        a, b, c = int(a), int(b), int(c)
        # Count only reported scheduler facts. A missed interval has no
        # dispatch or completion. A trace gap cannot reconstruct either.
        if name in ('RT_RELEASE', 'RT_MISSED', 'RT_COMPLETE', 'RT_STOP', 'RT_TRACE_LOST'):
            slot = result['rt_by_slot'].setdefault(str(a), dict(
                released=0, missed=0, completed=0, stopped=0, loss_watermark=0))
            if name == 'RT_RELEASE':
                slot['released'] += 1
            elif name == 'RT_MISSED':
                result['rt_missed'].append(dict(slot=a, first_nominal_ns=b, count=c))
                slot['missed'] += c
            elif name == 'RT_COMPLETE':
                slot['completed'] += 1
                slot.setdefault('first_completion_ns', b)
                slot['last_completion_ns'] = b
            elif name == 'RT_STOP':
                slot['stopped'] += 1
            else:
                slot['loss_watermark'] = max(slot['loss_watermark'], b)
        if name == 'V040_SIGNED_ROLE_LOAD':
            result['role_load'] = dict(mask=a, detached=b, boot_epoch=c)
        elif name == 'V0303_SIGNED_ATTACHMENT':
            result['attachment'] = dict(enabled=a, endpoint_mask=b, boot_epoch=c)
        elif name in ('V0302_SIGNED_SOURCE_DETACHED', 'V0302_SIGNED_SOURCE_REATTACHED'):
            # Expose the boot and generation only. The endpoint selector is
            # not an outcome or an authority to replay an old submission.
            result.setdefault('source_changes', []).append(dict(
                role=a, generation=b, boot_epoch=c >> 16, attached=name.endswith('_REATTACHED')))
        elif name == 'V020_SIGNED_RESIDENT_PROGRESS' and c >> 8:
            # Activity flags identify which roles saw an authorization
            # denial during this interval, without attributing an AI cause.
            result.setdefault('role_denials', []).append(dict(window=a, role_mask=(c >> 8) & 255))
        if name == 'RT_ANCHOR' and anchor is None:
            result['anchor_seen'] = True
            anchor = (a, b)
        elif name == 'RT_RELEASE' and anchor and a == anchor[0]:
            result.setdefault('first_release_delta_ns', b - anchor[1])
        elif name == 'RT_TRACE_LOST':
            result['rt_loss_watermark'] = max(result['rt_loss_watermark'], b)
        elif name == 'V020_SIGNED_RESIDENT_OVERRUN':
            result['overruns'].append(dict(actor=a, actual_ns=b, prepaid_ns=c, excess_ns=b-c))
        elif name == 'RT_STOP' and stopped is None:
            stopped = a
            result['stop'] = dict(slot=a, reason=b, used_ns=c)
        elif name == 'V020_SIGNED_BUSINESS_PROGRESS' and stopped == 2:
            samples.append((a, c))
    if len(samples) >= 2:
        result['post_stop'] = dict(samples=len(samples), first=samples[0], last=samples[-1],
                                   unchanged=[label for label, values in zip(('a', 'c'), zip(*samples))
                                              if len(set(values)) == 1])
    return result


def retired_general(samples, deadlines):
    """Join the scheduler overrun and the same slot's exit, never the RT stop.

    The live probe rows are asynchronous. Require agreement on the charged
    interval and match timer evidence by both slot and exact deadline.
    """
    failures = {}
    for sample in samples:
        reasons = sample.get('retire_reason') or []
        errors = sample.get('scheduler_budget_error') or []
        details = sample.get('general_budget_detail') or []
        for slot, (reason, err, info) in enumerate(zip(reasons, errors, details)):
            # settlement_finish.rs records 0x1000 | ScheduleError::Budget.
            if (slot not in (1, 3) or slot in failures or reason != 0x1006
                    or not (sample.get('retired_mask', 0) & (1 << slot))
                    or len(err) != 4 or len(info) != 8):
                continue
            reserved, actual, flags, finished = err
            if not (flags & 1 and actual > reserved > 0 and info[3] == actual):
                continue
            row = failures[slot] = dict(slot=slot, reason=hex(reason), flags=flags,
                                        first_observed_ms=sample.get('elapsed_ms'), finished_ns=finished,
                                        reserved_ns=reserved, actual_ns=actual, excess_ns=actual-reserved,
                                        wall_ns=info[0], exit_margin_ns=info[1], deadline_tick=info[2])
            matches = [d for d in deadlines if d['slot'] == slot and d['deadline_tick'] == info[2]]
            if len(matches) == 1:
                timer = matches[0]
                row['guest_deadline_to_vector_ns'] = timer.get('guest_deadline_to_vector_ns')
                row['timer_ambiguity'] = timer.get('ambiguity')
                if timer.get('ambiguity') == 0:
                    row['recalc_host_ns'] = timer.get('recalc_host_ns')
    return list(failures.values())


def reported_validator(run):
    """Expose existing run.json reports without replaying or endorsing them."""
    trace = run.get('verdict')
    trace = trace.get('trace_loss') if isinstance(trace, dict) else None
    # Validate shape only; the verifier retains responsibility for policy and
    # all verdicts. A missing or malformed report is not evidence of no loss.
    def uint(value):
        return type(value) is int and 0 <= value < 1 << 64

    keys = ('observed', 'lost', 'bound', 'reports', 'last_loss_position',
            'resyncs', 'resync_release_ns', 'tolerated')
    resync_keys = ('position', 'release_ns', 'lost')
    if (isinstance(trace, dict) and all(key in trace for key in keys)
            and all(type(trace[key]) is bool for key in ('observed', 'tolerated'))
            and all(uint(trace[key]) for key in ('lost', 'bound', 'reports'))
            and all(trace[key] is None or uint(trace[key])
                    for key in ('last_loss_position', 'resync_release_ns'))
            and isinstance(trace['resyncs'], list)
            and all(isinstance(row, dict) and all(uint(row.get(key)) for key in resync_keys)
                    for row in trace['resyncs'])):
        trace = {key: trace[key] for key in keys}
        trace['resyncs'] = [{key: row[key] for key in resync_keys} for row in trace['resyncs']]
    else:
        trace = None
    error = run.get('error')
    return dict(source='run.json', authoritative=False, replayed=False,
                trace_loss=trace,
                error=error if run.get('status') == 'FAIL'
                and isinstance(error, str) and error.strip() else None)


def detail(run):
    result = {k: run[k] for k in ('status', 'failure_class', 'timeout_seconds', 'kernel_sha256',
                                  'qemu_sha256', 'diagnostic_only', 'qemu_treatment_valid', 'qemu_thread_affinity') if k in run}
    diag = run.get('diagnostic') or {}
    if 'actual_ns' in diag and 'reserved_ns' in diag:
        result['excess_ns'] = max(0, diag['actual_ns'] - diag['reserved_ns'])
        result['settlement'] = {k: diag.get(k) for k in ('actual_ns', 'reserved_ns', 'vm_stage',
                                                          'vm_result', 'continued', 'settled')}
    reasons = {k: v.get('reason') for k, v in (run.get('terminal_observations') or {}).items()
               if isinstance(v, dict) and isinstance(v.get('reason'), int)}
    result['unfinished_exit_cpus'] = [k for k, v in reasons.items() if v & ~255 == 0x53440800]
    result['reported_validator'] = reported_validator(run)
    return result


def scheduling(path):
    delay, throttled = {}, []
    with path.open() as stream:
        for line in stream:
            sample = json.loads(line)
            for item in sample.get('threads', []):
                role = item.get('role', '')
                ns = (item.get('schedstat') or {}).get('run_delay_ns')
                if role.startswith('vcpu') and isinstance(ns, int):
                    delay[role] = max(delay.get(role, 0), ns)
            stat = (sample.get('cgroup_cpu_stat') or {}).get('text', '')
            match = re.search(r'^nr_throttled (\d+)$', stat, re.M)
            if match:
                throttled.append(int(match[1]))
    return dict(vcpu_max_cumulative_delay_ns=delay,
                throttled_delta=throttled[-1] - throttled[0] if len(throttled) >= 2 else None)


def summarize(roots):
    rows = {}
    for root in roots:
        for pattern in ('*/capture/run.json', '*/guest/run.json', 'extended-diagnostic/run.json'):
            for path in sorted(root.glob(pattern)):
                key = str(path.relative_to(root.parent))
                row = rows[key] = {}
                try:
                    run = json.loads(path.read_text())
                    row.update(detail(run))
                    if run.get('liveness_samples') and run.get('case') == 'budget':
                        timer = path.parent / 'qemu-trace-analysis.json'
                        deadlines = json.loads(timer.read_text())['deadlines'] if timer.is_file() else []
                        row['general_overruns'] = retired_general(run['liveness_samples'], deadlines)
                    if path.parent.name == 'capture':
                        row.update(realtime((path.parent / 'serial.txt').read_text(errors='replace')))
                    samples = path.parent / 'host-sched-samples.jsonl'
                    if samples.is_file():
                        row.update(scheduling(samples))
                except (ValueError, OSError, TypeError) as exc:
                    row['observation_error'] = str(exc)
    return dict(diagnostic_only=True, captures=rows)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('roots', nargs='*', type=Path)
    args = parser.parse_args()
    result = summarize(args.roots) if args.roots else host()
    args.output.parent.mkdir(exist_ok=True, parents=True)
    args.output.write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(result))
    if (not args.roots and result['runner'] == 'self-hosted'
            and not result['dedicated_eligible']):
        raise SystemExit('Dedicated timing runner requires Ubuntu 24.04 x86_64 and six available CPUs')


if __name__ == '__main__':
    main()
