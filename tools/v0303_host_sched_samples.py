"""Bounded, diagnostic-only host scheduler samples for the rt-default lane.

Reads procfs/cgroupfs only.  It issues no QMP command, writes no guest state
and is never an input to check(), a threshold, a retry or a PASS/FAIL branch.
Missing data are recorded as unavailable, never as zero.  Host monotonic time
is not guest deadline time; one sample cannot be tied to one timer event.

Every thread keeps its ``role`` (``main``, ``vcpuN`` or ``other``) and adds the
provenance ``role_source``:

* ``pid`` - tid == qemu_pid (main).
* ``comm`` - the kernel name matches ``^CPU ([0-3])/TCG$``; QEMU exposes that
  name only with ``-name debug-threads=on``.
* ``comm-unmatched`` / ``comm-empty`` / ``comm-unavailable`` - ``other`` with
  no reliable vCPU name (a 15-byte truncated ``qemu-system-aar`` is not a vCPU
  label, and nothing is guessed from thread creation order).
* ``qmp-thread-id`` - a recorded row relabelled after sampling from the same
  capture's ``query-cpus-fast`` thread-id -> cpu-index reply (``role_inferred``
  true).  That is post-processing of the transcript only: no procfs read, no
  QMP command and no clock call.
"""
from pathlib import Path
import os
import re
import time

_VCPU_COMM = re.compile(r"^CPU ([0-3])/TCG$")
_CPU_INDICES = (0, 1, 2, 3)


def qmp_vcpu_thread_map(transcript):
    """Return the last recorded query-cpus-fast thread-id -> cpu-index map.

    Pure function over an already recorded QMP transcript; it issues no command.
    Returns None unless a reply is a complete, unambiguous aarch64 four-vCPU
    inventory (distinct positive thread ids, distinct 0..3 indices).
    """
    pending = None
    mapping = None
    for row in transcript:
        if not isinstance(row, dict):
            return None
        message = row.get("message")
        if not isinstance(message, dict):
            return None
        if row.get("direction") == "send":
            pending = message.get("execute")
        elif row.get("direction") == "receive" and "id" in message:
            if pending == "query-cpus-fast":
                value = message.get("return")
                if not isinstance(value, list) or len(value) != 4:
                    return None
                parsed = {}
                for cpu in value:
                    if not isinstance(cpu, dict):
                        return None
                    index, thread = cpu.get("cpu-index"), cpu.get("thread-id")
                    if (type(index) is not int or index not in _CPU_INDICES
                            or type(thread) is not int or thread <= 0
                            or cpu.get("target") != "aarch64"
                            or cpu.get("qom-type") != "cortex-a53-arm-cpu"
                            or index in parsed.values() or thread in parsed):
                        return None
                    parsed[thread] = index
                if set(parsed.values()) != set(_CPU_INDICES):
                    return None
                mapping = parsed
            pending = None
    return mapping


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
        self.qmp_vcpu_thread_map = None
        self.role_conflicts = []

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
                match = _VCPU_COMM.match(comm)
                if tid == self.pid:
                    role, role_source = "main", "pid"
                elif match:
                    role, role_source = "vcpu" + match.group(1), "comm"
                elif "comm" not in stat:
                    role, role_source = "other", "comm-unavailable"
                elif not comm:
                    role, role_source = "other", "comm-empty"
                else:
                    role, role_source = "other", "comm-unmatched"
                row["threads"].append({"tid": tid, "role": role,
                                       "role_source": role_source, "role_inferred": False,
                                       "stat": stat, "schedstat": schedstat})
            row["cgroup_cpu_stat"] = self._read(self._cgroup_file("cpu.stat"))
            row["host_cpu_psi"] = self._read(self.proc_root / "pressure" / "cpu")
            row["sample_cost_ns"] = self.clock() - started
            self.samples.append(row)
        except Exception as error:      # a diagnostic must never change the outcome
            self.samples.append({"phase": phase, "sampler_error": type(error).__name__})

    def annotate_vcpu_threads(self, thread_map):
        """Relabel recorded rows from the same capture's QMP thread-id map.

        Called after sampling stopped.  No procfs read, QMP command or clock
        call happens here; only in-memory rows are amended.  An incomplete or
        ambiguous map is rejected.  A thread whose comm already named a
        different vCPU is left unchanged and recorded in ``role_conflicts``
        instead of being silently overwritten.
        """
        if not isinstance(thread_map, dict) or len(thread_map) != 4:
            return False
        if set(thread_map.values()) != set(_CPU_INDICES):
            return False
        if any(type(tid) is not int or tid <= 0 or type(index) is not int
               for tid, index in thread_map.items()):
            return False
        self.qmp_vcpu_thread_map = dict(thread_map)
        conflicts = {}
        for row in self.samples:
            for thread in row.get("threads", []):
                index = thread_map.get(thread.get("tid"))
                if index is None:
                    continue
                expected = "vcpu%d" % index
                source = thread.get("role_source")
                if source == "pid":
                    conflicts[thread["tid"]] = {
                        "tid": thread["tid"], "observed_role": thread.get("role"),
                        "observed_source": source, "qmp_cpu_index": index}
                elif source == "comm":
                    if thread.get("role") == expected:
                        thread["qmp_cpu_index"] = index
                    else:
                        conflicts[thread["tid"]] = {
                            "tid": thread["tid"], "observed_role": thread.get("role"),
                            "observed_source": source, "qmp_cpu_index": index}
                elif source in ("comm-unmatched", "comm-empty", "comm-unavailable"):
                    thread["role"] = expected
                    thread["role_source"] = "qmp-thread-id"
                    thread["role_inferred"] = True
                    thread["qmp_cpu_index"] = index
        self.role_conflicts = [conflicts[tid] for tid in sorted(conflicts)]
        return True

    def evidence(self):
        role_sources = {}
        for row in self.samples:
            for thread in row.get("threads", []):
                source = thread.get("role_source", "absent")
                role_sources[source] = role_sources.get(source, 0) + 1
        return {"scope": "diagnostic-only; not a guest deadline or verdict input",
                "interval_ns": self.INTERVAL_NS, "max_samples": self.MAX_SAMPLES,
                "limit_reached": self.limit_reached, "qemu_pid": self.pid,
                "origin_wall_ns": self.origin_wall_ns,
                "nproc": self.nproc, "cgroup_text": self.cgroup_text,
                "cpu_max": self.cpu_max, "sched_schedstats": self.sched_schedstats,
                "sample_count": len(self.samples),
                "total_sample_cost_ns": sum(row.get("sample_cost_ns", 0) for row in self.samples),
                "role_policy": {
                    "main": "tid == qemu_pid",
                    "vcpu_comm": "^CPU ([0-3])/TCG$; observed only with QEMU "
                                 "-name debug-threads=on",
                    "other": "comm unmatched, empty or unavailable: no vCPU claim",
                    "role_inferred": "true only for a vCPU label obtained from the "
                                     "post-hoc QMP thread-id map",
                    "qmp_posthoc": "role_source=qmp-thread-id comes from this capture's "
                                   "query-cpus-fast thread-id->cpu-index reply and is "
                                   "applied after sampling stopped",
                },
                "role_source_counts": dict(sorted(role_sources.items())),
                "qmp_vcpu_thread_map": (
                    {"source": "query-cpus-fast (same capture, post-hoc)",
                     "thread_id_to_cpu_index": {
                         str(tid): index for tid, index in
                         sorted(self.qmp_vcpu_thread_map.items(), key=lambda item: item[1])}}
                    if self.qmp_vcpu_thread_map is not None else None),
                "role_conflicts": self.role_conflicts}
