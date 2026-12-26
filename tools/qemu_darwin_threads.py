"""Independent Darwin thread evidence for local diagnostic runs of QEMU 10.2.2.

util/oslib-posix.c:qemu_get_thread_id falls back to getpid() on Darwin.
Keep that QMP reply intact and bind libproc's actual TIDs by QEMU's named
MTTCG workers. This cannot establish Linux nice treatment or timing.
"""

import ctypes
import struct
import sys
import time

if __package__:
    from .elf64 import require
else:
    from elf64 import require


# Darwin sys/proc_info.h: use thread IDs, not PROC_PIDLISTTHREADS pointers.
PROC_PIDLISTTHREADIDS = 28
PROC_PIDTHREADID64INFO = 15
THREAD_INFO = struct.Struct("=QQ8xi20x64s")


def snapshot(pid):
    require(sys.platform == "darwin" and type(pid) is int and pid > 0, "expected Darwin QEMU PID")
    info = ctypes.CDLL("/usr/lib/libproc.dylib", use_errno=True).proc_pidinfo
    info.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_uint64, ctypes.c_void_p, ctypes.c_int]
    info.restype = ctypes.c_int
    ids = (ctypes.c_uint64 * 128)()
    size = info(pid, PROC_PIDLISTTHREADIDS, 0, ids, ctypes.sizeof(ids))
    require(0 < size < ctypes.sizeof(ids) and size % 8 == 0, "incomplete Darwin thread list")
    threads = []
    for tid in ids[:size // 8]:
        buf = ctypes.create_string_buffer(THREAD_INFO.size)
        require(info(pid, PROC_PIDTHREADID64INFO, tid, buf, len(buf)) == len(buf),
                "incomplete Darwin thread info")
        user, system, state, name = THREAD_INFO.unpack(buf)
        threads.append({"tid": tid, "name": name.split(b"\0", 1)[0].decode("utf-8"),
                        "run_state": state, "cpu_ns": user + system})
    return {"pid": pid, "monotonic_ns": time.monotonic_ns(), "threads": threads}


def verify(cpus, snapshots):
    """Require the same four named workers making CPU progress across the run."""
    require(isinstance(snapshots, list) and len(snapshots) == 2, "need two Darwin thread samples")
    pid = cpus[0]["thread-id"]
    require(all(cpu["thread-id"] == pid for cpu in cpus), "unexpected Darwin QMP PID")
    times, workers = [], []
    for sample in snapshots:
        require(isinstance(sample, dict) and type(sample.get("pid")) is int and sample["pid"] == pid
                and type(sample.get("monotonic_ns")) is int and sample["monotonic_ns"] > 0
                and isinstance(sample.get("threads"), list), "invalid Darwin thread snapshot")
        seen, roster = set(), {}
        for row in sample["threads"]:
            require(isinstance(row, dict) and type(row.get("tid")) is int and 0 < row["tid"] < 1 << 64
                    and row["tid"] not in seen and isinstance(row.get("name"), str)
                    and type(row.get("cpu_ns")) is int and row["cpu_ns"] >= 0,
                    "invalid or duplicate Darwin thread")
            seen.add(row["tid"])
            name = row["name"]
            if name.startswith("CPU "):
                require(name not in roster, "duplicate Darwin worker")
                roster[name] = row
        names = [f"CPU {i}/TCG" for i in range(4)]
        require(set(roster) == set(names), "missing or unexpected Darwin MTTCG workers")
        workers.append([roster[name] for name in names])
        times.append(sample["monotonic_ns"])
    require(times[1] > times[0] and all(after["tid"] == before["tid"]
            and after["cpu_ns"] > before["cpu_ns"] for before, after in zip(*workers)),
            "Darwin MTTCG workers changed or made no progress")
    return [row["tid"] for row in workers[0]]
