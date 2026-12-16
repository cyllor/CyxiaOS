#!/usr/bin/env python3
"""L9 组合就绪探针：AMFI exec 窗口 + 缓存卷读吞吐 + 并行构建数。
三项同时达标即写 run4-ready.marker，由主代理启动固定运行 run4。
- exec：唯一新二进制 12 s 内成功；
- 吞吐：缓存卷上新写 32 MiB 文件后冷读 > 15 MB/s；
- 并行：cargo/rustc 进程数 <= 3。
每 45 s 一轮，最多 30 轮。只读探测，不启动 Guest、不改判定器。
"""
import json
import subprocess
import time
from pathlib import Path

BASE = Path("/Volumes/CyxiaOS-v0303-Cache/lane-9")
LOG = BASE / "readiness-probe.jsonl"
MARKER = BASE / "run4-ready.marker"
DDFILE = BASE / "io-probe.bin"


def exec_ok(i):
    src = BASE / f"rd-{i}.c"
    exe = BASE / f"rd-{i}"
    src.write_text(f"int main(void){{return {i % 250};}}\n")
    try:
        subprocess.run(["clang", "-o", str(exe), str(src)], check=True,
                       capture_output=True, timeout=60)
        t0 = time.time()
        p = subprocess.run([str(exe)], capture_output=True, timeout=12)
        return p.returncode == i % 250, round(time.time() - t0, 1)
    except (subprocess.TimeoutExpired, OSError):
        return False, None


def throughput_mbps():
    try:
        with DDFILE.open("wb") as f:
            f.write(b"\xa5" * (32 * 1024 * 1024))
            f.flush()
        subprocess.run(["sync"], timeout=30)
        t0 = time.time()
        subprocess.run(["dd", f"if={DDFILE}", "of=/dev/null", "bs=1m"],
                       capture_output=True, timeout=60)
        dt = time.time() - t0
        return round(32 / dt, 1) if dt > 0 else 0.0
    except (OSError, subprocess.TimeoutExpired):
        return 0.0


def parallel_builds():
    try:
        out = subprocess.check_output(
            ["ps", "-Ao", "command"], text=True, timeout=20)
        return sum(1 for line in out.splitlines()
                   if ("cargo build" in line or "cargo test" in line
                       or "rustc --crate-name" in line) and "grep" not in line)
    except (OSError, subprocess.TimeoutExpired):
        return 99


for i in range(30):
    ok, el = exec_ok(i)
    mbps = throughput_mbps()
    par = parallel_builds()
    ready = ok and mbps > 15 and par <= 3
    row = {"epoch": int(time.time()), "round": i, "exec_ok": ok, "exec_s": el,
           "cache_mbps": mbps, "parallel_builds": par, "ready": ready}
    with LOG.open("a") as f:
        f.write(json.dumps(row) + "\n")
    if ready:
        MARKER.write_text(json.dumps(row) + "\n")
        print("READY", json.dumps(row))
        break
    time.sleep(45)
else:
    print("NOT-READY after 30 rounds")