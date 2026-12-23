#!/usr/bin/env python3
"""Open the COSMIC network applet popup on a full-session image and screenshot it.

This is a screenshot evidence helper for the nm-shim wired UI (no assertions on
text). It clicks the measured network applet (default x=969) and saves
popup.ppm; it does not press any Wi-Fi/airplane/system control.
"""
import argparse
import json
import sys
import time
from pathlib import Path

import os_cosmic_startup_probe as startup


def main():
    parser = argparse.ArgumentParser(add_help=False, allow_abbrev=False)
    parser.add_argument('--network-x', type=int, default=969)
    parser.add_argument('--network-y', type=int, default=18)
    parser.add_argument('--click-wired', action='store_true',
                        help='also click the wired row (790,80) and screenshot the result')
    args, remaining = parser.parse_known_args()
    sys.argv = [sys.argv[0], *remaining]
    if '--build' not in remaining or '--output' not in remaining:
        parser.error('--build and --output are required')
    if '--nm-shim' not in remaining:
        sys.argv.append('--nm-shim')

    def after(console, qmp, out):
        def pump(seconds):
            end = time.time() + seconds
            while time.time() < end:
                console.pump()
                time.sleep(.01)

        def cap(name):
            p = out / (name + '.ppm')
            qmp.execute('screendump', {'filename': str(p.resolve())})
            return p

        def move_rel(x, y):
            qmp.execute('input-send-event', {'events': [
                {'type': 'rel', 'data': {'axis': 'x', 'value': x}},
                {'type': 'rel', 'data': {'axis': 'y', 'value': y}}]})

        # gate.ppm was captured just before this callback (state at 45 s).
        move_rel(-4096, -4096)
        pump(.4)
        move_rel(args.network_x, args.network_y)
        pump(.6)
        cap('hover')
        for down in (True, False):
            qmp.execute('input-send-event', {'events': [
                {'type': 'btn', 'data': {'button': 'left', 'down': down}}]})
            pump(.15)
        pump(.6)
        popup = cap('popup')
        result = {'status': 'PASS', 'network_x': args.network_x,
                  'network_y': args.network_y, 'popup': str(popup),
                  'note': 'screenshot only; no text/behaviour assertion'}
        if args.click_wired:
            move_rel(790 - args.network_x, 80 - args.network_y)
            pump(.3)
            cap('wired-hover')
            for down in (True, False):
                qmp.execute('input-send-event', {'events': [
                    {'type': 'btn', 'data': {'button': 'left', 'down': down}}]})
                pump(.15)
            pump(.8)
            result['after_click'] = str(cap('after-wired-click'))
        return result

    startup.main(after_observation=after)
    result = json.loads((Path(remaining[remaining.index('--output') + 1])
                         / 'result.json').read_text())
    print(json.dumps(result.get('applet_diagnostic'), indent=2))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
