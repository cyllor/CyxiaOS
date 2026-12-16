#!/usr/bin/env python3
"""L9 exec 窗口探测（只探测，不启动 Guest）。
每 30 秒编译一个唯一最小程序并 exec（12 s 超时）；连续两轮成功即写
run3-launched.marker（窗口确认），由主代理启动固定运行 run3。最多 60 轮。
不修改判定器/阈值。
"""
import json
import subprocess
import time
from pathlib import Path

BASE = Path("/Volumes/CyxiaOS-v0303-Cache/lane-9")
WT = "/Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-f02-l9-rt-default"
OUT = BASE / "rt-default-head-20261216-run3"
LOG = BASE / "window-launcher.jsonl"
MARKER = BASE / "exec-window.marker"
QEMU = str(Path.home() / "cyxia-native/qemu-exact-20261106/build/qemu-system-aarch64")
QSRC = str(Path.home() / "cyxia-native/qemu-exact-20261106")

streak = 0
for i in range(60):
    src = BASE / f"win-{i}.c"
    exe = BASE / f"win-{i}"
    src.write_text(f"int main(void){{return {i % 250};}}\n")
    row = {"epoch": int(time.time()), "round": i}
    try:
        subprocess.run(["clang", "-o", str(exe), str(src)], check=True,
                       capture_output=True, timeout=60)
        t0 = time.time()
        p = subprocess.run([str(exe)], capture_output=True, timeout=12)
        row["exec"] = {"rc": p.returncode, "elapsed": round(time.time() - t0, 1)}
        streak = streak + 1 if p.returncode == i % 250 else 0
    except subprocess.TimeoutExpired:
        row["exec"] = {"timeout": True}
        streak = 0
    except OSError as e:
        row["exec"] = {"oserror": str(e)}
        streak = 0
    row["streak"] = streak
    with LOG.open("a") as f:
        f.write(json.dumps(row) + "\n")
    if streak >= 2:
        MARKER.write_text(json.dumps({"epoch": int(time.time()), "round": i,
                                      "out": str(OUT)}) + "\n")
        print("WINDOW-OPEN", json.dumps(row))
        break
    time.sleep(30)
else:
    print("NO-WINDOW after 60 rounds")