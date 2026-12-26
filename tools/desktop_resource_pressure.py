"""Check CPU rotation, process admission and teardown on a fresh ARM64 desktop guest."""
import argparse
import json
from pathlib import Path
import re
import time

from ci_chromium_desktop import Desktop, check, prepare


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def request(guest, command, pattern):
    """Match only new output. The shell prompt can precede a deferred result."""
    offset = len(guest.text)
    guest.command(command)
    deadline = time.monotonic() + 15
    while True:
        guest.poll()
        data = guest.text[offset:]
        match = re.search(pattern, data)
        if match:
            return data, match
        if (b'start failed:' in data or b'kill failed:' in data
                or b'error:' in data or time.monotonic() >= deadline):
            raise RuntimeError(f'{command}: {bytes(data[-250:])!r}')
        time.sleep(.005)


def snapshot(guest):
    data, _ = request(guest, 'ai system', rb'AI_SYSTEM_END')
    fields = {}
    for prefix in (b'AI_DOMAIN name=process ', b'OFD_OBJECTS '):
        row, = (line for line in data.splitlines() if line.startswith(prefix))
        fields.update({name.decode(): int(value)
                       for name, value in re.findall(rb'\b(\w+)=(\d+)\b', row)})
    return {key: fields[key] for key in ('grant_units', 'release_units', 'live',
                                        'references', 'retired', 'capacity')}


def sample(guest, pids):
    time.sleep(.4)
    data = guest.command('posix list')
    rows = {}
    for line in data.splitlines():
        if not line.startswith(b'EL0 UserStatus {'):
            continue
        values = {key.decode(): int(value) for key, value in re.findall(rb'(\w+): (\d+)', line)}
        if values['pid'] not in pids:
            continue
        require(values['pid'] not in rows, 'duplicate spinner status')
        require(b'state: Running,' in line, 'spinner stopped')
        rows[values['pid']] = {key: values[key] for key in ('ai_slices', 'preemptions', 'last_slice_ms')}
    return rows


def mixed(guest, result):
    """Keep two native CPU workers runnable during real offline input and scanout."""
    guest.exercise(result)
    result['before'] = snapshot(guest)
    pids = []
    for _ in range(2):
        _, match = request(guest, 'posix spawn spin', rb'EL0 pid=(\d+) started; memory')
        pids.append(int(match[1]))
    a = sample(guest, pids)
    result['contended'] = snapshot(guest)
    guest.exercise_menu(result)
    guest.exercise_omnibox(result)
    b = sample(guest, pids)
    result['samples'] = [a, b]
    for pid in pids:
        request(guest, f'posix kill {pid}', f'EL0 pid={pid} killed; pages reclaimed'.encode())
    result['after'] = snapshot(guest)
    guest.send(b'\x1d')
    guest.until(b'V5_STOP ', 30)
    _, events, *_ = check.decode(bytes(guest.raw))
    result['shutdown'] = [row for row in events if row[0] in ('PAGES', 'RETIRED', 'STOP')]
    require(result['shutdown'] and result['shutdown'][-1][:2] == ('STOP', 0), 'unclean guest stop')

    def granted(snapshot):
        return snapshot['grant_units'] - snapshot['release_units']

    require(granted(result['contended']) == granted(result['before']) + 16
            and granted(result['after']) == granted(result['before']), 'worker grant imbalance')
    check_progress(pids, a, b)


def check_progress(pids, a, b):
    require(len(set(pids)) == len(pids) and set(a) == set(b) == set(pids),
            'incomplete or duplicate process samples')
    for pid in pids:
        require(b[pid]['ai_slices'] > a[pid]['ai_slices']
                and b[pid]['preemptions'] > a[pid]['preemptions']
                and b[pid]['last_slice_ms'] == 1, f'contended dispatch for {pid}')


def exercise(guest, result):
    guest.until(b'cyxia:/> ', timeout=90)
    require(b'SHARED_MEMORY_RESERVED 32MiB BOOTSTRAP' in guest.text, 'shared memory size')
    live = []
    sequence = []

    def start():
        _, match = request(guest, 'posix spawn spin', rb'EL0 pid=(\d+) started; memory')
        pid = int(match[1])
        require(pid > (sequence[-1] if sequence else 0) and not 258 <= pid < 576,
                f'unexpected pid {pid}')
        sequence.append(pid)
        live.append(pid)

    def stop():
        pid = live.pop(0)
        request(guest, f'posix kill {pid}', f'EL0 pid={pid} killed; pages reclaimed'.encode())

    start()
    isolated = result['isolated'] = sample(guest, live)
    # Model 12290 grants an isolated CPU worker 4 ms before the session multiplier.
    require(isolated[live[0]]['last_slice_ms'] == 4 * 8, 'isolated CPU budget')
    for _ in range(3):
        start()
    a, b = sample(guest, live), sample(guest, live)
    result['samples'] = [a, b]
    check_progress(live, a, b)

    while len(live) < 40:
        start()
    request(guest, 'posix spawn spin', rb'EL0 start failed: Again\b')
    full = result['full'] = snapshot(guest)
    require(full['live'] == full['references'] == 120 and full['capacity'] == 1024
            and full['grant_units'] == 320 and full['release_units'] == 0, 'full accounting')
    request(guest, 'posix status', rb'free_pages: 2,')
    a, b = sample(guest, live), sample(guest, live)
    result['full_samples'] = [a, b]
    check_progress(live, a, b)
    stop()
    start()
    require(len(live) == 40 and sequence[-1] == 41, 'slot reuse after failed admission')
    # Cross the reserved PID/TID range with active peers. Keep using the same
    # 40 process slots, then verify the complete release of all 270 grants.
    while len(sequence) < 270:
        stop()
        start()
    while live:
        stop()
    result['launches'] = len(sequence)
    result['boundary'] = sequence[256:258]
    result['last_pid'] = sequence[-1]
    require(sequence[256:258] == [257, 576] and sequence[-1] == 588, 'PID transition')
    empty = result['drained'] = snapshot(guest)
    require(empty['live'] == empty['references'] == empty['retired'] == 0
            and empty['grant_units'] == empty['release_units'] == 270 * 8, 'leaked resources')
    request(guest, 'posix status', rb'free_pages: 322,')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--assets', required=True, type=Path)
    parser.add_argument('--catalog', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--kernel', type=Path)
    parser.add_argument('--hvf', action='store_true')
    parser.add_argument('--mixed', action='store_true', help='exercise desktop input during CPU contention')
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(status='FAIL', production_acceptance=False, mixed=args.mixed)
    try:
        assets = args.assets.resolve(strict=True)
        kernel = prepare(assets, args.catalog.resolve(strict=True), args.kernel, report, hvf=args.hvf)
        with Desktop(kernel, output, assets, hvf=args.hvf) as guest:
            if args.mixed:
                report['paints'] = []
                try:
                    mixed(guest, report)
                finally:
                    (output / 'qmp.json').write_text(json.dumps(guest.qmp.transcript))
            else:
                exercise(guest, report)
        require(guest.proc.returncode == 0, 'unclean QEMU shutdown')
        report['status'] = 'PASS'
    except Exception as exc:
        report['error'] = str(exc)
        raise
    finally:
        (output / 'result.json').write_text(json.dumps(report, indent=2) + '\n')


if __name__ == '__main__':
    main()
