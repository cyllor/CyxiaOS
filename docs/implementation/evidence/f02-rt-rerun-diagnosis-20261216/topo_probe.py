#!/usr/bin/env python3
"""Minimal MTTCG topology probe: boot QEMU paused (-S, no kernel), query-cpus-fast.

Isolates vCPU thread topology from guest execution. Usage:
  python3 topo_probe.py <qemu-binary> [thread=multi|thread=single]
"""
import json
import os
import selectors
import subprocess
import sys
import time

PC_BIOS = "/Users/robin/cyxia-native/qemu-exact-20261106/pc-bios"


def probe(binary, thread="multi"):
    cmd = [binary,
           "-machine", "virt-10.2,gic-version=2,secure=off,virtualization=off",
           "-cpu", "cortex-a53", "-smp", "4", "-m", "256M",
           "-accel", f"tcg,thread={thread}",
           "-display", "none", "-monitor", "none", "-nic", "none",
           "-S", "-qmp", "stdio", "-no-reboot", "-L", PC_BIOS]
    proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, bufsize=0)
    sel = selectors.DefaultSelector()
    sel.register(proc.stdout, selectors.EVENT_READ)
    buf = b""
    seq = 0
    cpus = None
    greeting = None
    deadline = time.monotonic() + 20

    def read_msg():
        nonlocal buf
        while time.monotonic() < deadline:
            if b"\n" in buf:
                line, buf = buf.split(b"\n", 1)
                if line.strip():
                    return json.loads(line)
                continue
            for _, _ in sel.select(timeout=0.5):
                chunk = os.read(proc.stdout.fileno(), 65536)
                if not chunk:
                    raise RuntimeError("QMP pipe closed: " + proc.stderr.read().decode(errors="replace"))
                buf += chunk
        raise TimeoutError("QMP read timeout")

    def execute(name, args=None):
        nonlocal seq
        seq += 1
        msg = {"execute": name, "id": seq}
        if args:
            msg["arguments"] = args
        proc.stdin.write((json.dumps(msg) + "\n").encode())
        proc.stdin.flush()
        while True:
            reply = read_msg()
            if reply.get("id") == seq:
                if "error" in reply:
                    raise RuntimeError(f"{name}: {reply['error']}")
                return reply.get("return")
            # events or greeting interleaved; keep reading

    try:
        greeting = read_msg()
        execute("qmp_capabilities")
        # vCPU threads are only created on first vm_start; prelaunch topology
        # is not discriminating. Mirror the verifier: run, then final stop.
        execute("cont")
        time.sleep(1.0)
        execute("stop")
        status = execute("query-status")
        cpus = execute("query-cpus-fast")
        execute("quit")
    finally:
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
    threads = [c["thread-id"] for c in cpus]
    indices = [c["cpu-index"] for c in cpus]
    return {"greeting": greeting.get("QMP", {}).get("version"),
            "status": status, "cpu_indices": indices, "thread_ids": threads,
            "distinct_threads": len(set(threads)), "exit": proc.returncode}


if __name__ == "__main__":
    binary = sys.argv[1]
    thread = sys.argv[2] if len(sys.argv) > 2 else "multi"
    print(json.dumps(probe(binary, thread), indent=1))
