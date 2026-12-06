"""Alternate equal-load CDCF native and EVENT_IDX QEMU runs on the same checkout."""
import argparse
import json
import math
from pathlib import Path
import re

import cdcf_dpt as dpt
from cdcf_benchmark_source import fingerprint
import elf64
from verify_cdcf_devices import verify as verify_devices

ROOT = Path(__file__).resolve().parents[1]
SAMPLES = 64
BYTES = 256


def require(ok, message):
    if not ok:
        raise ValueError(message)


def rows(serial, prefix, pattern):
    records = [s for s in serial.splitlines() if s.startswith(prefix)]
    parsed = [re.fullmatch(pattern, s) for s in records]
    require(all(parsed), 'malformed benchmark record ' + prefix)
    return [tuple(map(int, m.groups())) for m in parsed]


def read_sample(serial, device):
    port = device.get("mode") == "port-rust-rng"
    descriptors = SAMPLES * (4 if port else 1)
    segment = 64 if port else BYTES
    header = rows(serial, 'CDCF_BENCH', r'CDCF_BENCH count=(\d+) bytes=(\d+) pmu=([01]) object=(\d+) dma=(\d+)')
    samples = rows(serial, 'CDCF_SAMPLE', r'CDCF_SAMPLE i=(\d+) ns=(\d+) cycles=(\d+)')
    copies = rows(serial, 'CDCF_COPIES', r'CDCF_COPIES bytes=(\d+)')
    require(len(copies) == 1 and copies[0][0] == SAMPLES * BYTES * (2 if port else 4),
            'payload copy counter differs from completed driver path')
    queue = rows(serial, 'CDCF_QUEUE', r'CDCF_QUEUE sent=(\d+) done=(\d+) bells=(\d+) errors=(\d+) pending=(\d+) inflight=(\d+)')
    require(len(header) == len(queue) == 1 and header[0][:2] == (SAMPLES, BYTES), 'benchmark workload mismatch')
    _, _, pmu, obj, dma = header[0]
    require(obj > 0 and dma > 0 and [s[0] for s in samples] == list(range(SAMPLES)), 'missing or reordered samples')
    require(all(ns > 0 and ((cycles > 0) if pmu else (cycles == 0)) for _, ns, cycles in samples),
            'invalid timer or PMU measurement')
    sent, done, bells, errors, private, inflight = queue[0]
    require(sent == done == descriptors and bells <= sent and errors == 0 and private == 0
            and inflight == (1 if port else 8),
            'unexpected completion, publication, error or private-chain count')
    require(device['status'] == 'PASS' and device['confirmed_cpus'] == 15 and device['confirmed_dma'] == 7,
            'terminal CPU or DMA confirmation missing')
    lengths = device['rng_backend_return_lengths']
    require(len(lengths) >= done and all(n == segment for n in lengths), 'device did not return the measured blocks')
    return dict(ns=[r[1] for r in samples], cycles=[r[2] for r in samples] if pmu else None,
                measured_bytes=BYTES * SAMPLES, object_bytes=obj, pinned_queue_bytes=dma,
                completed_reads=SAMPLES, completed_descriptors=done, published=sent, doorbells=bells, errors=errors,
                payload_copy_bytes=copies[0][0], final_inflight=inflight)


def build_inputs(directory, mode, toolchain, source):
    raw = (directory / 'kernel.elf').read_bytes()
    receipt = dpt.read_json(directory / 'receipt.json')
    dpt.verify_receipt(raw, ROOT, toolchain, receipt)
    config = receipt['configuration']
    require(config['linux_ring_compat_compiled'] == (mode == 'linux-event-idx') and
            config['port_rust_rng_compiled'] == (mode == 'port-rust-rng'),
            'incorrect kernel feature configuration')
    loads = [s for s in elf64.decode(raw)['segments'] if s['type'] == 1]
    stamp = dpt.readonly_stamp(raw, loads, 'CYXIA_CDCF_BENCH_V1', 32)
    require(stamp == source, 'benchmark kernel source differs from checkout')
    return receipt


def summarize(batches):
    samples = sorted(v for b in batches for v in b['ns'])
    cpu = [b['cycles'] for b in batches]
    require(all(v is not None for v in cpu) or all(v is None for v in cpu), 'mixed PMU availability')
    memory = {(b['object_bytes'], b['pinned_queue_bytes']) for b in batches}
    require(len(memory) == 1, 'runtime driver footprint changed within a mode')
    obj, dma = memory.pop()
    return dict(samples=len(samples), object_bytes=obj, pinned_dma_bytes=dma,
                latency_ns={f'p{p}': samples[math.ceil(p * len(samples) / 100) - 1] for p in (50, 95, 99)},
                bytes_per_second=sum(b['measured_bytes'] for b in batches) * 10**9 // sum(samples),
                guest_pmu_cycles_per_read=(sum(sum(v) for v in cpu) / len(samples)) if cpu[0] is not None else None,
                doorbells=sum(b['doorbells'] for b in batches),
                correct_reads=sum(b['completed_reads'] for b in batches),
                payload_copy_bytes=sum(b['payload_copy_bytes'] for b in batches),
                read_errors=sum(b['errors'] for b in batches),
                final_inflight_descriptors=[b['final_inflight'] for b in batches])


def compare(native, compat, output, qemu_sha256, rounds, mode='linux-event-idx'):
    require(rounds > 0, 'positive number of paired runs required')
    source = fingerprint(ROOT)
    compiler = dpt.compiler('rustc')
    require(mode in ('linux-event-idx', 'port-rust-rng'), 'unsupported comparison driver')
    builds = {'native': native, mode: compat}
    receipts = {mode: build_inputs(d, mode, compiler, source) for mode, d in builds.items()}
    left, right = receipts.values()
    require(left['build'] == right['build'] and left['configuration']['control_plane'] ==
            right['configuration']['control_plane'], 'unpaired source, toolchain or control plane')
    output.mkdir(parents=True, exist_ok=False)
    data = {m: [] for m in builds}
    report = dict(status='FAIL', formal_verdict=False, source_sha256=source.hex(), qemu_sha256=qemu_sha256,
                  elf_sha256={m: r['kernel_elf_sha256'] for m, r in receipts.items()},
                  control_plane=left['configuration']['control_plane'], vcpus=4, runs=[])
    try:
        for pair in range(rounds):
            order = list(builds) if pair % 2 == 0 else list(reversed(builds))
            for mode in order:
                name = f'{pair + 1:02d}-{mode}'
                run = output / name
                result = verify_devices(builds[mode] / 'kernel.elf', run, qemu_sha256, mode)
                require(result['status'] == 'PASS' and result['elf_sha256'] == report['elf_sha256'][mode],
                        'device verification failed for ' + name)
                serial = (run / 'terminal/serial.txt').read_text()
                batch = read_sample(serial, result)
                data[mode].append(batch)
                report['runs'].append(dict(path=name, mode=mode, raw=batch))
        report['results'] = {mode: summarize(batches) for mode, batches in data.items()}
        report['status'] = 'PASS'
    except (OSError, ValueError, RuntimeError, TimeoutError) as error:
        report['error'] = str(error)
    (output / 'summary.json').write_text(json.dumps(report, indent=2) + '\n')
    return report


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--native', type=Path, required=True)
    drivers = parser.add_mutually_exclusive_group(required=True)
    drivers.add_argument('--compat', type=Path, help='fixed source EVENT_IDX adapter')
    drivers.add_argument('--port', type=Path, help='fixed source Rust entropy port')
    parser.add_argument('--qemu-sha256', required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--rounds', type=int, default=2)
    args = parser.parse_args()
    result = compare(args.native, args.compat or args.port, args.output, args.qemu_sha256, args.rounds,
                     'linux-event-idx' if args.compat else 'port-rust-rng')
    print(result.get('error', result['status']))
    raise SystemExit(result['status'] != 'PASS')
