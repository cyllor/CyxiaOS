"""Bounded, diagnostic-only host scheduler samples for the rt-default lane.

Reads procfs/cgroupfs only.  It issues no QMP command, writes no guest state
and is never an input to check(), a threshold, a retry or a PASS/FAIL branch.
Missing data are recorded as unavailable, never as zero.  Host monotonic time
is not guest deadline time; one sample cannot be tied to one timer event.
"""
from pathlib import Path
import os
import re
import time

_VCPU_COMM = re.compile(r"^CPU ([0-3])/TCG$")


class HostSchedSamples:
    INTERVAL_NS = 200_000_000   # 5 Hz; 500 rows cover more than the 90 s window
    MAX_SAMPLES = 500
    READ_LIMIT = 4096

    def __init__(self, pid, *, proc_root=Path("/proc"), clock=time.monotonic_ns,
                 wall=time.time_ns, cgroup_root=Path("/sys/fs/cgroup")):
        self.pid = int(pid)
        self.proc_root = Path(proc_root)
        self.proc = self.proc_root / str(self.pid)
        self.cgroup_root = Path(cgroup_root)
        self.clock = clock
        self.wall = wall
        self.origin = clock()
        self.origin_wall_ns = wall()
        self.next_ns = self.origin
        self.samples = []
        self.limit_reached = False
        self.cgroup_text = self._read(self.proc / "cgroup")
        self.cpu_max = self._read(self._cgroup_file("cpu.max"))
        self.sched_schedstats = self._read(self.proc_root / "sys/kernel/sched_schedstats")
        self.nproc = os.cpu_count()

    @staticmethod
    def _read(path):
        try:
            with Path(path).open(encoding="utf-8", errors="replace") as stream:
                value = stream.read(HostSchedSamples.READ_LIMIT + 1)
            return {"text": value[:HostSchedSamples.READ_LIMIT],
                    "truncated": len(value) > HostSchedSamples.READ_LIMIT}
        except (OSError, UnicodeError) as error:
            return {"unavailable": type(error).__name__}

    def _cgroup_file(self, name):
        """Resolve the cgroup of this pid (v2, else the v1 cpu,cpuacct path)."""
        text = self.cgroup_text.get("text", "")
        for line in text.splitlines():
            fields = line.split(":", 2)
            if len(fields) != 3:
                continue
            if fields[0] == "0" and fields[1] == "":
                return self.cgroup_root / fields[2].strip("/") / name
            if name == "cpu.stat" and "cpu" in fields[1].split(","):
                return self.cgroup_root / ("cpu,cpuacct" + "/" + fields[2].strip("/")) / name
        return self.cgroup_root / name

    @staticmethod
    def _stat(record):
        if "text" not in record:
            return record
        text = record["text"]
        left, right = text.find("("), text.rfind(")")
        if left < 0 or right <= left:
            return {"unavailable": "malformed stat"}
        fields = text[right + 2:].split()
        if len(fields) < 37:
            return {"unavailable": "short stat"}
        try:
            return {"tid": int(text[:left]), "comm": text[left + 1:right],
                    "state": fields[0], "utime_ticks": int(fields[11]),
                    "stime_ticks": int(fields[12]), "nice": int(fields[16]),
                    "processor": int(fields[36])}
        except ValueError:
            return {"unavailable": "malformed stat"}

    @staticmethod
    def _schedstat(record):
        if "text" not in record:
            return record
        fields = record["text"].split()
        try:
            if len(fields) == 3:
                value = {"run_time_ns": int(fields[0]), "run_delay_ns": int(fields[1]),
                         "nr_runs": int(fields[2])}
                if fields == ["0", "0", "0"]:
                    # sched_info_on()==false also prints "0 0 0" (kernel stats.c).
                    value["all_zero_maybe_disabled"] = True
                return value
        except ValueError:
            pass
        return {"unavailable": "malformed schedstat"}

    def observe(self, *, phase="poll"):
        """One row at most per INTERVAL_NS; named boundaries are forced."""
        try:
            now = self.clock()
            if phase == "poll" and now < self.next_ns:
                return
            if len(self.samples) >= self.MAX_SAMPLES:
                self.limit_reached = True
                return
            self.next_ns = now + self.INTERVAL_NS
            started = self.clock()
            row = {"phase": phase, "elapsed_ns": now - self.origin,
                   "wall_ns": self.wall(), "threads": []}
            try:
                tids = sorted(int(x) for x in os.listdir(self.proc / "task"))
            except (OSError, ValueError) as error:
                tids = []
                row["task_directory"] = {"unavailable": type(error).__name__}
            for tid in tids:
                task = self.proc / "task" / str(tid)
                stat = self._stat(self._read(task / "stat"))
                schedstat = self._schedstat(self._read(task / "schedstat"))
                comm = stat.get("comm", "")
                role = ("main" if tid == self.pid else
                        "vcpu" + _VCPU_COMM.match(comm).group(1)
                        if comm and _VCPU_COMM.match(comm) else "other")
                row["threads"].append({"tid": tid, "role": role,
                                       "stat": stat, "schedstat": schedstat})
            row["cgroup_cpu_stat"] = self._read(self._cgroup_file("cpu.stat"))
            row["host_cpu_psi"] = self._read(self.proc_root / "pressure" / "cpu")
            row["sample_cost_ns"] = self.clock() - started
            self.samples.append(row)
        except Exception as error:      # a diagnostic must never change the outcome
            self.samples.append({"phase": phase, "sampler_error": type(error).__name__})

    def evidence(self):
        return {"scope": "diagnostic-only; not a guest deadline or verdict input",
                "interval_ns": self.INTERVAL_NS, "max_samples": self.MAX_SAMPLES,
                "limit_reached": self.limit_reached, "qemu_pid": self.pid,
                "origin_wall_ns": self.origin_wall_ns,
                "nproc": self.nproc, "cgroup_text": self.cgroup_text,
                "cpu_max": self.cpu_max, "sched_schedstats": self.sched_schedstats,
                "sample_count": len(self.samples),
                "total_sample_cost_ns": sum(row.get("sample_cost_ns", 0) for row in self.samples)}
