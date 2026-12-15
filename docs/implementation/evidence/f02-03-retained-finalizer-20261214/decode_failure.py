#!/usr/bin/env python3
"""Read-only, exact-layout diagnostic; does not authorize or verify a PASS.

Layout binds to signed_budget_trace.rs dense V3 (22 header + 4096 x 8
words) and console_turn.rs V1. An unsealed prefix is intentionally retained.
Use the frequency from the locked QEMU CPU contract, not a host clock guess.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import struct

CLASSES = {0: 'gap', 1: 'Operations', 2: 'Security', 3: 'Decision',
           4: 'Coordination', 5: 'Recovery', 6: 'Optional'}
CONSOLE_FIELDS = ('magic', 'version', 'sequence_begin', 'active', 'ready_index',
                  'queued_before', 'queued_after', 'command_before', 'command_after',
                  'started_wall_ns', 'started_cpu_tick', 'encoded_wall_ns', 'encoded_cpu_tick',
                  'io_end_wall_ns', 'io_end_cpu_tick', 'settled_wall_ns', 'settled_cpu_tick',
                  'reserved_ns', 'deadline_ns', 'max_checkpoint_cpu_ns', 'max_checkpoint_stage',
                  'last_stage', 'checks', 'denied_checks', 'settled_actual_ns',
                  'last_checkpoint_wall_ns', 'last_checkpoint_cpu_tick', 'flags',
                  'max_rx_region_ns', 'max_tx_region_ns', 'max_encode_region_ns', 'sequence_end')
STAGES = {1: 'encode', 2: 'tx_status', 3: 'tx_data', 4: 'receive', 5: 'status_encode', 6: 'settle'}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('capture', type=Path)
    parser.add_argument('--cpu-frequency', type=int, required=True)
    parser.add_argument('--since-wall-ns', type=int, default=30_000_000_000)
    args = parser.parse_args()
    assert args.cpu_frequency > 0
    root = args.capture
    trace = root / 'failure-cpu0-budget-trace.bin'
    raw = trace.read_bytes()
    assert len(raw) >= 8 * (22 + 4096 * 8)
    header = struct.unpack_from('<22Q', raw)
    rows = []
    previous = None
    for ordinal in range(4096):
        row = struct.unpack_from('<8Q', raw, 8 * (22 + ordinal * 8))
        if not any(row):
            break
        wall, cpu, quota, deadline, scope, before, actor, generation = row
        assert wall > 0 and before <= wall and scope & 0xff in CLASSES
        assert previous is None or cpu >= previous
        delta = None if previous is None else (cpu - previous) * 1_000_000_000 // args.cpu_frequency
        rows.append(dict(ordinal=ordinal, wall_ns=wall, cpu_tick=cpu, delta_cpu_ns=delta,
                         reserved_ns=quota, deadline_ns=deadline, raw_scope=scope,
                         class_name=CLASSES[scope & 0xff], role_slot=(scope >> 8) & 0xff,
                         domain=(scope >> 16) & 0xffff, returned=scope >> 32,
                         actor=actor, generation=generation))
        previous = cpu
    recent = [row for row in rows if row['wall_ns'] >= args.since_wall_ns]
    recovery = [row for row in recent if row['class_name'] == 'Recovery']
    result = dict(authoritative=False, proof_class='READ_ONLY_FAILURE_DIAGNOSTIC',
                  trace_file=trace.name, trace_sha256=hashlib.sha256(raw).hexdigest(),
                  source_layout='signed_budget_trace.rs dense V3 22+4096*8 words',
                  cpu_frequency=args.cpu_frequency, prefix_rows=len(rows), header=list(header),
                  sealed_magic_present=header[0] == 0x4359583253425544,
                  since_wall_ns=args.since_wall_ns,
                  post_start_recovery_count=len(recovery),
                  post_start_recovery_max_cpu_ns=max((row['delta_cpu_ns'] or 0 for row in recovery), default=0),
                  post_start_recovery_rows=recovery,
                  overrun_rows=[row for row in rows if row['reserved_ns'] and row['delta_cpu_ns'] is not None
                                and row['delta_cpu_ns'] > row['reserved_ns']],
                  last_rows=rows[-12:])
    serial = (root / 'serial.bin').read_bytes()
    result['serial_budget_witnesses'] = [match.decode() for match in re.findall(
        rb'V020_SIGNED_RESIDENT_(?:OVERRUN|COORD_OVERRUN|DEADLINE) a=\d+ b=\d+ c=\d+', serial)]
    wait = root / 'failure-startup-wait-trace.bin'
    if wait.exists():
        raw_wait = wait.read_bytes()
        assert len(raw_wait) == 53 * 8
        words = struct.unpack('<53Q', raw_wait)
        def wait_row(row):
            names = ('deadline_ns', 'started_wall_ns', 'started_cpu_tick', 'started_irqs',
                     'armed_wall_ns', 'armed_cpu_tick', 'armed_irqs',
                     'masked_again_wall_ns', 'masked_again_cpu_tick', 'masked_again_irqs',
                     'timer_disabled_again_wall_ns', 'timer_disabled_again_cpu_tick', 'timer_disabled_again_irqs',
                     'ended_wall_ns', 'ended_cpu_tick', 'ended_irqs', 'fault', 'cpu_ticks',
                     'wfi_return_wall_ns', 'wfi_return_cpu_tick', 'wfi_return_irqs',
                     'quiescent_timer_disabled_wall_ns', 'quiescent_timer_disabled_cpu_tick', 'quiescent_timer_disabled_irqs')
            decoded = dict(zip(names, row))
            points = [('start', 1, 2), ('armed', 4, 5)]
            if row[18] != 0:
                points += [('wfi_return', 18, 19), ('quiescent_timer_disabled', 21, 22)]
            points += [('masked_again', 7, 8), ('timer_disabled_again', 10, 11), ('settled', 13, 14)]
            intervals = []
            for previous, current in zip(points, points[1:]):
                if row[current[2]] >= row[previous[2]] and row[previous[1]] and row[current[1]]:
                    intervals.append(dict(start=previous[0], end=current[0],
                        cpu_ns=(row[current[2]] - row[previous[2]]) * 1_000_000_000 // args.cpu_frequency,
                        wall_ns=row[current[1]] - row[previous[1]]))
            decoded['observed_intervals'] = intervals
            return decoded
        result['startup_wait'] = dict(authoritative=False, sha256=hashlib.sha256(raw_wait).hexdigest(),
            header=list(words[:5]), last=wait_row(words[5:29]), maximum=wait_row(words[29:]))
    console = root / 'failure-console-turn-observation.bin'
    if console.exists():
        raw = console.read_bytes()
        assert len(raw) == 256
        observation = dict(zip(CONSOLE_FIELDS, struct.unpack('<32Q', raw)))
        observation['authoritative'] = False
        observation['sha256'] = hashlib.sha256(raw).hexdigest()
        observation['consistent_copy'] = (observation['sequence_begin'] != 0 and
                                         observation['sequence_begin'] == observation['sequence_end'])
        observation['max_checkpoint_stage_name'] = STAGES.get(observation['max_checkpoint_stage'], 'absent')
        result['console_observation'] = observation
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    main()
