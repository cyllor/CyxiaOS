"""Bounded visual probes for a dedicated CyxiaOS Fusion diagnostic VM.

No argument sends input unless --run-test-copy is explicitly supplied.
UI checkpoints alone never certify process cleanup or full case success.
"""
import argparse
import json
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import time

ROUNDS = {'D07': 1, 'R01': 30, 'R02': 10, 'S03': 50}
PLAN = Path(__file__).resolve().parents[1] / 'docs/implementation/fusion-browser-regression.md'


def cases():
    for line in PLAN.read_text(encoding='utf-8').splitlines():
        if line.startswith('| ') and line.split()[1][:1] in 'DRS' and line.split()[1][1:].isdigit():
            code, action, check = (s.strip() for s in line.strip('|').split('|'))
            yield dict(case=code, action=action, check=check, status='NOT_RUN',
                       visual_rounds=ROUNDS.get(code))


def frame(bmp):
    if len(bmp) < 54 or bmp[:2] != b'BM':
        raise ValueError('missing BMP')
    offset = struct.unpack_from('<I', bmp, 10)[0]
    width, height, planes, bits, compression = struct.unpack_from('<iiHHI', bmp, 18)
    if (width, abs(height), planes, bits, compression) != (1024, 768, 1, 24, 0):
        raise ValueError('requires 1024x768 RGB diagnostic view')
    if offset < 54 or len(bmp) < offset + width * 768 * 3:
        raise ValueError('truncated capture')

    def pixel(x, y):
        row = y if height < 0 else 767 - y
        i = offset + 3 * (row * width + x)
        return bmp[i:i + 3][::-1]

    def title(x, y):
        r, g, b = pixel(x, y)
        return 192 < r < 232 and 210 < g < 244 and b > 240

    state = 'max' if title(880, 51) else 'normal' if title(703, 133) else 'other'
    # A stale full-size backing can be clipped inside a restored window.
    # Its title bar moves before content is recentered.
    xs = [x for y in range(225, 500, 4) for x in range(240, 800, 4)
          for r, g, b in [pixel(x, y)] if r > 200 and g < 85 and b < 85]
    centered = xs and abs(sum(xs) / len(xs) - 512) <= 48
    return state, len(xs) if centered else 0


def validate(vm):
    vm = vm.resolve(strict=True)
    if vm.suffix != '.vmx' or not vm.is_relative_to(Path('/private/tmp')):
        raise ValueError('use a disposable Fusion copy under /private/tmp')
    if 'displayName = "CyxiaOS IPC diagnostic"' not in vm.read_text().splitlines():
        raise ValueError('unexpected test VM name')
    running = subprocess.check_output(['vmrun', '-T', 'fusion', 'list'], text=True, timeout=10)
    if str(vm) not in running.splitlines():
        raise ValueError('test copy is not running')
    return vm


class Probe:
    def __init__(self, vm, out, case):
        self.vm, self.out, self.case = vm, out, case
        self.round = 0
        self.start = time.monotonic()

    def log(self, **event):
        row = dict(case=self.case, cycle=self.round, seconds=round(time.monotonic()-self.start, 3),
                   **event)
        with (self.out / 'events.jsonl').open('a') as f:
            print(json.dumps(row), file=f)

    def mks(self, *args):
        subprocess.run(['vmcli', self.vm, 'MKS', *args], check=True, timeout=8,
                       stdout=subprocess.DEVNULL)

    def key(self, key, modifiers=0):
        self.mks('sendKeyEvent', str(key * 65536 + 7), str(modifiers))
        self.log(key=key, modifiers=modifiers)
        time.sleep(.17)

    def shot(self, name):
        path = self.out / f'{self.round:03}-{name}.png'
        self.mks('captureScreenshot', path)
        return path

    def check(self, target, name, timeout=10):
        started = time.monotonic()
        while True:
            png = self.shot(name)
            with tempfile.TemporaryDirectory() as tmp:
                bmp = Path(tmp) / 'frame.bmp'
                subprocess.run(['sips', '-s', 'format', 'bmp', png, '--out', bmp],
                               check=True, stdout=subprocess.DEVNULL, timeout=6)
                state, red = frame(bmp.read_bytes())
            elapsed = time.monotonic() - started
            self.log(step=name, expected=target, observed=state, red=red, elapsed=elapsed)
            if elapsed > timeout:
                raise TimeoutError(f'{name} expected {target}, got {state}, red={red}')
            if state == target and red > 15:
                return
            time.sleep(.35)

    def cycle(self):
        if shutil.disk_usage(self.out).free < 256 * 1024**2:
            raise OSError('insufficient space for evidence')
        if self.case == 'R02':
            self.key(61)
        self.check('normal', 'before', 30)
        for target, key in [('max', 58), ('normal', 59)]:
            self.key(key)
            self.key(60)
            self.key(64)
            self.check(target, target)
            if self.case != 'S03':
                time.sleep(2)
                self.check(target, target + '-settled', 3)
        if self.case == 'R02':
            self.key(26, 3)
            time.sleep(4)
            self.shot('close-review')

    def run(self, count):
        try:
            for self.round in range(1, count + 1):
                self.cycle()
                self.log(status='VISUAL_MATCH')
        except TimeoutError as error:
            self.log(status='CHECK_FAILED', detail=str(error))
            self.shot('failure')
            self.key(65)
            try:
                self.shot('f8')
            finally:
                self.key(65)
            return 1
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            self.log(status='BLOCKED', detail=str(error))
            return 2
        self.log(status='REVIEW_REQUIRED', completed=count, planned=ROUNDS[self.case])
        return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--run-test-copy', type=Path, metavar='VMX')
    parser.add_argument('--case', choices=ROUNDS, default='D07')
    parser.add_argument('--rounds', type=int)
    parser.add_argument('--out', type=Path)
    parser.add_argument('--build', help='test kernel SHA-256')
    args = parser.parse_args()
    if args.run_test_copy is None:
        print(json.dumps(list(cases()), ensure_ascii=False, indent=2))
        return 0
    n = args.rounds if args.rounds is not None else ROUNDS[args.case]
    if not 1 <= n <= ROUNDS[args.case] or not args.out:
        parser.error('provide a fresh --out and a valid bounded round count')
    if not args.build or len(args.build) != 64 or set(args.build) - set('0123456789abcdef'):
        parser.error('missing or invalid --build')
    vm = validate(args.run_test_copy)
    args.out.mkdir(parents=True, exist_ok=False)
    p = Probe(vm, args.out, args.case)
    p.log(vm=str(vm), declared_kernel=args.build, rounds=n, status='START')
    return p.run(n)


if __name__ == '__main__':
    raise SystemExit(main())
