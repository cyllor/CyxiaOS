#!/usr/bin/env python3
"""L9 新二进制 exec 阻塞探针：每 60 秒试跑最小二进制与新 QEMU --version。
成功即写 marker 并退出；最多 40 轮。只读探测，不改动系统。"""
import json
import subprocess
import time
from pathlib import Path

T = "/Volumes/CyxiaOS-v0303-Cache/lane-9/t"
Q = str(Path.home() / "cyxia-native/qemu-exact-20261106/build/qemu-system-aarch64")
LOG = Path("/Volumes/CyxiaOS-v0303-Cache/lane-9/exec-probe.jsonl")
MARKER = Path("/Volumes/CyxiaOS-v0303-Cache/lane-9/exec-unblocked.marker")


def probe(cmd, timeout):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return {"rc": p.returncode, "out": p.stdout.strip()[:120], "err": p.stderr.strip()[:120]}
    except subprocess.TimeoutExpired:
        return {"timeout": True}
    except OSError as e:
        return {"oserror": str(e)}


for i in range(40):
    row = {"epoch": int(time.time()), "round": i}
    row["tiny"] = probe([T], 15)
    row["qemu_version"] = probe([Q, "--version"], 25)
    with LOG.open("a") as f:
        f.write(json.dumps(row) + "\n")
    if row["qemu_version"].get("rc") == 0:
        MARKER.write_text(json.dumps(row) + "\n")
        print("UNBLOCKED", json.dumps(row))
        break
    time.sleep(60)
else:
    print("STILL-BLOCKED after 40 rounds")