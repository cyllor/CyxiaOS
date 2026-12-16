#!/usr/bin/env python3
"""F02 启动等待 2ms 跨宿主归因对照：离线只读重放（L7，2026-12-16）。

只读取已固定源码身份的既有证据 ZIP/JSON，用原 ledger 规则逐行重算：
  * 本地 r3（7bb6a02，pre-Ready 单段 2,054,725ns）；
  * 同源 tree 的 GitHub CI dynamic-epoll（post-Ready 累计超 1,234ns）；
  * 19f6 八份 post-Ready 末窗（Linux CI run 49366991981）；
  * 8b56105 三份启动等待观测（f02-rt-startup-wait-20261215）。
不启动 Guest、不重跑 CI、不修改生产源码/预算/判据，不写入任何既有证据目录。
重放成功只证明失败记录内部一致，不是正式 native verifier PASS（trace 未 sealed）。

用法：
  python3 tools/compare_f02_wait_attribution.py [--output-dir DIR] [--full-tsv]
默认只向 stdout 打印中文摘要；--output-dir 指定时才写 summary.json/manifest.json
及（--full-tsv）逐行 TSV。输出目录不得位于既有只读证据目录内。
"""
from __future__ import annotations

import argparse
import base64
import gzip
import hashlib
import io
import json
import struct
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from verify_v0303_realtime_default import decode_startup_wait  # noqa: E402
from transport import FrameDecoder  # noqa: E402

EVID = ROOT / "docs/implementation/evidence"
R3_ZIP = EVID / "f02-dynamic-vm-native-20261215/r3-analysis/records.zip"
CI_ZIP = EVID / "f02-dynamic-vm-native-20261215/ci-analysis/records.zip"
INTEGRATION_ZIP = EVID / "f02-dynamic-vm-native-20261215/integration-evidence.zip"
COORD_ZIP = EVID / "f02-native-ci-diagnosis-20261215/coordination/coordination-window-evidence.zip"
COORD_JSON = EVID / "f02-native-ci-diagnosis-20261215/coordination/coordination-window-analysis.json"
RT_WAIT_JSON = EVID / "f02-rt-startup-wait-20261215/captures.json"

WINDOW = 100_000_000
KERNEL_LIMIT = 2_000_000
CLASS_LIMIT = 8_000_000
TOTAL_LIMIT = 70_000_000
TRACE_BYTES = 266_240
HEADER_WORDS = 22
ROW_WORDS = 8
MAX_ROWS = 4096

CORE_COLS = ["index", "window", "actual_ns", "early_kernel_before_ns",
             "target_kernel_before_ns", "kernel_after_ns", "class_coordination_after_ns",
             "recovery_after_ns", "total_after_ns", "overrun", "crossed_window",
             "ordinary_closed", "early_overrun", "late_overrun", "lifetime_total_ns"]
EXT_COLS = ["start_wall_ns", "end_wall_ns", "start_cpu_tick", "end_cpu_tick",
            "wall_elapsed_ns", "quota_ns", "deadline_ns", "scope"]
CI_EXTRA_COLS = ["actor", "actor_generation"]
COORD_COLS = ["index", "kind", "start_wall_ns", "end_wall_ns", "wall_duration_ns",
              "actual_ns", "early_kernel_before_ns", "target_kernel_before_ns",
              "kernel_after_ns", "quota_ns", "deadline_wall_ns", "overrun", "crossed_window"]

CHECKS: list[tuple[str, bool]] = []


def check(name: str, condition: bool) -> None:
    CHECKS.append((name, bool(condition)))
    if not condition:
        raise ValueError(f"对照失败: {name}")


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class EvidenceZip:
    """只读 ZIP 成员读取；每个消费的成员都按证据清单核 SHA-256。"""

    def __init__(self, path: Path):
        self.path = path
        self.zip = zipfile.ZipFile(path)
        self.verified: dict[str, str] = {}

    def read(self, member: str, expected_sha256: str | None = None) -> bytes:
        data = self.zip.read(member)
        digest = sha256(data)
        if expected_sha256 is not None:
            check(f"SHA256 {self.path.name}:{member}", digest == expected_sha256)
        self.verified[member] = digest
        return data

    def read_gunzip(self, member: str, expected_sha256: str | None = None,
                    inner_sha256: str | None = None) -> bytes:
        data = gzip.decompress(self.read(member, expected_sha256))
        if inner_sha256 is not None:
            check(f"SHA256 {self.path.name}:{member}(解压)", sha256(data) == inner_sha256)
        return data


def parse_trace(data: bytes) -> tuple[list[int], list[tuple[int, ...]]]:
    check("trace 长度 266240", len(data) == TRACE_BYTES)
    words = struct.unpack(f"<{len(data) // 8}Q", data)
    header = list(words[:HEADER_WORDS])
    check("未 sealed 诊断前缀(magic/version/count=0)", header[0] == header[1] == header[2] == 0)
    slots = [words[HEADER_WORDS + i * ROW_WORDS:HEADER_WORDS + (i + 1) * ROW_WORDS]
             for i in range(MAX_ROWS)]
    used = sum(any(row) for row in slots)
    check("连续非零前缀无洞", all(any(row) for row in slots[:used]))
    check("尾部全零", not any(any(row) for row in slots[used:]))
    rows = slots[:used]
    last_wall, last_cpu = header[3], header[4]
    for i, r in enumerate(rows):
        end, cpu, _quota, _deadline, scope, bracket = r[0], r[1], r[2], r[3], r[4], r[5]
        check(f"行{i}时钟单调", end >= last_wall and cpu >= last_cpu)
        check(f"行{i}采样bracket合法", bracket < end and bracket // WINDOW == end // WINDOW)
        if scope == 0:
            check(f"行{i} scope0 无quota/deadline/actor", r[2] == r[3] == r[6] == r[7] == 0)
        last_wall, last_cpu = end, cpu
    check("结构尾部全零", not any(words[HEADER_WORDS + MAX_ROWS * ROW_WORDS:]))
    return header, rows


def ledger_replay(header: list[int], rows: list[tuple[int, ...]]) -> list[dict]:
    """独立重算，逐字遵循原 account_coordination_gap / settle 规则。

    与证据保留的 replay-python.py 同算法：actual=本行CPU-上行CPU；scope0 对
    早/晚两端窗口保守检查整个 actual，只向 ending 窗口记账一次；paid 行检查
    quota/deadline/跨窗。ending_ns=max(end-1,start) 保持半开区间。
    """
    window = None
    spent = [0] * 6
    kernel = lifetime = 0
    last_wall, last_cpu = header[3], header[4]
    closed = False
    out = []

    def enter(now: int) -> None:
        nonlocal window, spent, kernel
        if window != now // WINDOW:
            window, spent, kernel = now // WINDOW, [0] * 6, 0

    for i, r in enumerate(rows):
        end, cpu, quota, deadline, scope, _bracket, actor, generation = r
        actual = cpu - last_cpu
        start_wall, start_cpu = last_wall, last_cpu
        enter(last_wall)
        early_kernel = kernel
        ending = max(end - 1, last_wall)
        crossed = last_wall // WINDOW != ending // WINDOW
        early_over = late_over = False
        if scope == 0:
            early_over = (sum(spent) + actual > TOTAL_LIMIT or spent[3] + actual > CLASS_LIMIT
                          or kernel + actual > KERNEL_LIMIT)
            enter(ending)
            target_kernel = kernel
            late_over = (sum(spent) + actual > TOTAL_LIMIT or spent[3] + actual > CLASS_LIMIT
                         or kernel + actual > KERNEL_LIMIT)
            spent[3] += actual
            kernel += actual
            overrun = early_over or late_over
        else:
            target_kernel = 0 if crossed else kernel
            cls = (scope & 255) - 1
            role = (scope >> 8) & 255
            overrun = actual > quota or end > deadline
            enter(ending)
            spent[cls] += actual
            if cls == 3 and role == 0:
                kernel += actual
            closed |= crossed
        lifetime += actual
        closed |= overrun
        out.append({
            "index": i, "window": window, "actual_ns": actual,
            "early_kernel_before_ns": early_kernel, "target_kernel_before_ns": target_kernel,
            "kernel_after_ns": kernel, "class_coordination_after_ns": spent[3],
            "recovery_after_ns": spent[4], "total_after_ns": sum(spent),
            "overrun": int(overrun), "crossed_window": int(crossed),
            "ordinary_closed": int(closed), "early_overrun": int(early_over),
            "late_overrun": int(late_over), "lifetime_total_ns": lifetime,
            "start_wall_ns": start_wall, "end_wall_ns": end,
            "start_cpu_tick": start_cpu, "end_cpu_tick": cpu,
            "wall_elapsed_ns": end - start_wall, "quota_ns": quota,
            "deadline_ns": deadline, "scope": scope,
            "actor": actor, "actor_generation": generation,
        })
        last_wall, last_cpu = end, cpu
    check("lifetime 累计=首末 CPU tick 差", lifetime == last_cpu - header[4])
    return out


def read_tsv(data: bytes) -> list[dict]:
    lines = data.decode("utf-8").splitlines()
    cols = lines[0].split("\t")
    return [dict(zip(cols, (v if col == "kind" else int(v)
                            for col, v in zip(cols, line.split("\t")))))
            for line in lines[1:]]


def compare_tsv(name: str, replay: list[dict], saved: list[dict], cols: list[str],
                kind_of=None) -> None:
    by_index = {row["index"]: row for row in replay}
    check(f"{name} 行数一致", len(saved) == len({r['index'] for r in saved})
          and all(r["index"] in by_index for r in saved))
    for srow in saved:
        mine = by_index[srow["index"]]
        for col in cols:
            if col == "kind":
                check(f"{name} 行{srow['index']} kind", srow[col] == kind_of(mine))
            elif col == "wall_duration_ns":
                check(f"{name} 行{srow['index']} wall_duration",
                      srow[col] == mine["wall_elapsed_ns"])
            elif col == "deadline_wall_ns":
                check(f"{name} 行{srow['index']} deadline", srow[col] == mine["deadline_ns"])
            else:
                check(f"{name} 行{srow['index']} {col}", srow[col] == mine[col])


def kind_of(row: dict) -> str:
    scope = row["scope"]
    if scope == 0:
        return "scope0_gap"
    cls, role = scope & 255, (scope >> 8) & 255
    if cls == 5:
        return "paid_recovery"
    if cls == 4:
        return "paid_kernel_coordination" if role == 0 else "paid_role_coordination"
    raise ValueError(f"未知 scope {scope}")


def scope0_stats(replay: list[dict]) -> dict:
    gaps = [r for r in replay if r["scope"] == 0]
    idle_like = [r for r in gaps if r["wall_elapsed_ns"] >= 1_000_000
                 and r["actual_ns"] <= 100_000]
    wall_1_3ms = [r for r in gaps if 1_000_000 <= r["wall_elapsed_ns"] <= 3_000_000]
    return {
        "scope0_count": len(gaps),
        "scope0_cpu_total_ns": sum(r["actual_ns"] for r in gaps),
        "scope0_wall_total_ns": sum(r["wall_elapsed_ns"] for r in gaps),
        "max_scope0_cpu_ns": max(r["actual_ns"] for r in gaps),
        "max_scope0_wall_ns": max(r["wall_elapsed_ns"] for r in gaps),
        "idle_like_wall_ge_1ms_cpu_le_100us": {
            "count": len(idle_like),
            "wall_total_ns": sum(r["wall_elapsed_ns"] for r in idle_like),
            "cpu_total_ns": sum(r["actual_ns"] for r in idle_like),
        },
        "wall_1_to_3ms_bucket": {
            "count": len(wall_1_3ms),
            "cpu_total_ns": sum(r["actual_ns"] for r in wall_1_3ms),
            "row_indices": [r["index"] for r in wall_1_3ms],
        },
    }


def final_gap_summary(replay: list[dict]) -> dict:
    last = replay[-1]
    over = [r["index"] for r in replay if r["overrun"]]
    paid_bad = [r["index"] for r in replay if r["scope"] != 0 and r["overrun"]]
    return {
        "visible_rows": len(replay),
        "only_overrun_rows": over,
        "paid_turn_overrun_rows": paid_bad,
        "final_row": {k: last[k] for k in CORE_COLS + EXT_COLS + CI_EXTRA_COLS},
        "final_gap_wall_cpu_ratio": (last["wall_elapsed_ns"] / last["actual_ns"]
                                     if last["actual_ns"] else None),
        "lifetime_total_ns": last["lifetime_total_ns"],
    }


def wait_phase_table(raw: bytes) -> list[dict]:
    """V2 latest 记录的逐相位绝对 wall/CPU（先 wall 后 CPU，非同时采样）。"""
    words = struct.unpack("<53Q", raw)
    row = words[5:29]
    points = [("start", 1), ("phase0_timer_armed", 4)]
    if any(row[18:24]):
        points += [("phase3_wfi_returned", 18), ("phase4_timer_deasserted", 21)]
    points += [("phase1_irqs_masked", 7), ("phase2_timer_disabled", 10), ("end", 13)]
    table = []
    prev = None
    for label, off in points:
        item = {"label": label, "wall_ns": row[off], "cpu_tick": row[off + 1],
                "timer_irqs": row[off + 2]}
        if prev is not None:
            item["delta_wall_from_previous_ns"] = item["wall_ns"] - prev["wall_ns"]
            item["delta_cpu_from_previous_ns"] = item["cpu_tick"] - prev["cpu_tick"]
        table.append(item)
        prev = item
    return table


def replay_r3() -> dict:
    z = EvidenceZip(R3_ZIP)
    manifest = json.loads(z.read("manifest.json"))
    pinned = {f["path"]: f["sha256"] for f in manifest["files"]}
    for member in z.zip.namelist():
        if member in pinned:
            z.read(member, pinned[member])
    diagnosis = json.loads(z.read("diagnosis.json", pinned["diagnosis.json"]))
    trace = z.read_gunzip("raw/failure-cpu0-budget-trace.bin.gz",
                          pinned["raw/failure-cpu0-budget-trace.bin.gz"],
                          diagnosis["trace"]["source"]["sha256"])
    header, rows = parse_trace(trace)
    replay = ledger_replay(header, rows)
    saved_all = read_tsv(gzip.decompress(z.read("raw/replay-all.tsv.gz",
                                                pinned["raw/replay-all.tsv.gz"])))
    compare_tsv("r3 全量TSV", replay, saved_all, CORE_COLS)
    saved_win = read_tsv(z.read("raw/replay-window-330-331.tsv",
                                pinned["raw/replay-window-330-331.tsv"]))
    compare_tsv("r3 末两窗TSV", replay, saved_win, CORE_COLS + EXT_COLS)

    fg = diagnosis["final_gap"]
    last = replay[-1]
    for key in ("index", "window", "actual_ns", "early_kernel_before_ns",
                "target_kernel_before_ns", "kernel_after_ns", "overrun", "crossed_window",
                "early_overrun", "late_overrun", "lifetime_total_ns",
                "start_wall_ns", "end_wall_ns", "start_cpu_tick", "end_cpu_tick",
                "wall_elapsed_ns"):
        check(f"r3 diagnosis.final_gap.{key}", last[key] == fg[key])
    check("r3 单段自身超 kernel 2ms", last["actual_ns"] > KERNEL_LIMIT)
    check("r3 早窗保守上界", fg["early_kernel_upper_ns"]
          == fg["early_kernel_before_ns"] + fg["actual_ns"] == 2_370_368)
    check("r3 早窗超额", fg["early_kernel_excess_ns"] == 2_370_368 - KERNEL_LIMIT)
    check("r3 晚窗超额", fg["later_kernel_excess_ns"] == fg["actual_ns"] - KERNEL_LIMIT)
    check("r3 唯一 overrun 为末行", [r["index"] for r in replay if r["overrun"]] == [1913])
    check("r3 paid 无 overrun", not any(r["scope"] != 0 and r["overrun"] for r in replay))

    wait_raw = z.read("raw/failure-startup-wait-trace.bin",
                      pinned["raw/failure-startup-wait-trace.bin"])
    wait = decode_startup_wait(wait_raw, pinned["raw/failure-startup-wait-trace.bin"])
    check("r3 WaitProbe latest==max", wait["latest"] == wait["maximum"])
    check("r3 WaitProbe count/sequence", wait["count"] == 397 and wait["sequence"] == 794)
    check("r3 WaitProbe CPU=末段actual", wait["latest"]["cpu_ns"] == last["actual_ns"])
    check("r3 WaitProbe quiescent", wait["latest"]["quiescent_samples"] is True)
    table = wait_phase_table(wait_raw)
    for mine, pinned_row in zip(table, diagnosis["wait_probe"]["ordered_phase_samples"]):
        for key in ("label", "wall_ns", "cpu_tick", "timer_irqs"):
            check(f"r3 相位 {mine['label']} {key}", mine[key] == pinned_row[key])
        for key in ("delta_wall_from_previous_ns", "delta_cpu_from_previous_ns"):
            if key in pinned_row:
                check(f"r3 相位 {mine['label']} {key}", mine[key] == pinned_row[key])

    serial = z.read("raw/serial.bin", pinned["raw/serial.bin"])
    decoder = FrameDecoder()
    frames = decoder.feed(serial)
    check("r3 UART 传输完整", not (decoder.loss or decoder.corrupt or decoder.buffer)
          and len(frames) == 44)
    coord = [f.strip() for f in frames if b"COORD_OVERRUN" in f]
    check("r3 UART COORD_OVERRUN a/b/c",
          coord == [f"V020_SIGNED_RESIDENT_COORD_OVERRUN a={last['actual_ns']} "
                    f"b={last['end_wall_ns']} c=1".encode()])
    check("r3 无 BUSINESS_READY", not any(b"BUSINESS_READY" in f for f in frames))

    fence = z.read("raw/native-resident-fence-observation.bin",
                   pinned["raw/native-resident-fence-observation.bin"])
    fw = struct.unpack("<10Q", fence)
    check("r3 fence used/ended/crossed", (fw[5], fw[6], fw[7]) == (2_054_725, 33_118_877_232, 1))

    qemu = json.loads(z.read("raw/run.json", pinned["raw/run.json"]))["qemu"]
    return {
        "identity": {k: diagnosis[k] for k in ("source_commit", "source_tree",
                                               "kernel_sha256", "source_manifest_sha256")},
        "qemu_binary_sha256": qemu["sha256"],
        "execution_environment_paths": "/opt/codex/runtimes/codex-primary-runtime + /workspace/scratch（宿主OS未记录）",
        "stage": "pre-BUSINESS_READY",
        "terminal_marker": "SECURE_DEGRADED",
        "uart_transport": {"frames": 44, "lost": 0, "corrupt": 0},
        "replay": final_gap_summary(replay),
        "scope0_stats": scope0_stats(replay),
        "wait_probe_latest": wait["latest"],
        "wait_phase_table": table,
        "tsv_all_rows_equal": True,
        "tsv_last_windows_equal": True,
        "_replay_rows": replay,
        "_zip_verified": z.verified,
    }


def replay_ci7bb() -> dict:
    z = EvidenceZip(CI_ZIP)
    review_manifest = json.loads(z.read("review-manifest.json"))
    pinned = {f["path"]: f["sha256"] for f in review_manifest["files"]}
    replay_manifest = json.loads(z.read("coordination-replay-manifest.json",
                                        pinned["coordination-replay-manifest.json"]))
    for f in replay_manifest["files"]:
        pinned.setdefault(f["path"], f["sha256"])
    summary = json.loads(z.read("coordination-replay.json", pinned["coordination-replay.json"]))
    trace = z.read("raw/epoll/guest/failure-cpu0-budget-trace.bin",
                   summary["trace_sha256"])
    header, rows = parse_trace(trace)
    replay = ledger_replay(header, rows)
    saved_all = read_tsv(gzip.decompress(z.read("coordination-replay-all.tsv.gz",
                                                pinned["coordination-replay-all.tsv.gz"])))
    compare_tsv("CI7bb 全量TSV", replay, saved_all, CORE_COLS)
    saved_win = read_tsv(z.read("coordination-replay-last-window.tsv",
                                pinned["coordination-replay-last-window.tsv"]))
    compare_tsv("CI7bb 末窗TSV", replay, saved_win, CORE_COLS + EXT_COLS + CI_EXTRA_COLS)

    fg = summary["final_gap"]
    last = replay[-1]
    for key in ("index", "window", "actual_ns", "early_kernel_before_ns",
                "target_kernel_before_ns", "kernel_after_ns", "class_coordination_after_ns",
                "recovery_after_ns", "total_after_ns", "overrun", "crossed_window",
                "lifetime_total_ns", "start_wall_ns", "end_wall_ns", "wall_elapsed_ns"):
        check(f"CI7bb final_gap.{key}", last[key] == fg[key])
    check("CI7bb 末段增量本身不超2ms", last["actual_ns"] < KERNEL_LIMIT)
    check("CI7bb 累计超额1234ns", last["kernel_after_ns"] - KERNEL_LIMIT == 1_234)
    check("CI7bb 前累计1997617", last["early_kernel_before_ns"] == 1_997_617)
    check("CI7bb 唯一 overrun 为末行", [r["index"] for r in replay if r["overrun"]] == [2304])
    check("CI7bb paid 无 overrun/跨窗",
          not any(r["scope"] != 0 and (r["overrun"] or r["crossed_window"]) for r in replay))

    win = [r for r in replay if r["window"] == 434]
    s0 = [r for r in win if r["scope"] == 0]
    pk = [r for r in win if r["scope"] == 4]
    role = [r for r in win if r["scope"] == 4294969348]
    rec = [r for r in win if r["scope"] == 5]
    lw = summary["last_window"]
    check("CI7bb 末窗 scope0 100段/1577260", len(s0) == lw["scope0_gaps"]
          and sum(r["actual_ns"] for r in s0) == lw["scope0_cpu_ns"] == 1_577_260)
    check("CI7bb 末窗 paid kernel 3笔/423974", len(pk) == 3
          and sum(r["actual_ns"] for r in pk) == 423_974)
    check("CI7bb kernel 小计=2001234", sum(r["actual_ns"] for r in s0 + pk) == 2_001_234)
    check("CI7bb role Coord 153824 不计kernel", len(role) == 1
          and role[0]["actual_ns"] == 153_824)
    check("CI7bb Recovery 955701", sum(r["actual_ns"] for r in rec) == 955_701)
    check("CI7bb 全类合计3110759", sum(r["actual_ns"] for r in win) == 3_110_759)

    serial_txt = z.read("raw/epoll/guest/serial.txt", pinned["raw/epoll/guest/serial.txt"])
    check("CI7bb 串口已 BUSINESS_READY", b"V020_SIGNED_BUSINESS_READY" in serial_txt)
    check("CI7bb 串口无 COORD_OVERRUN", b"COORD_OVERRUN" not in serial_txt)
    check("CI7bb 终态 PANIC_STOP", b"PANIC_STOP" in serial_txt)
    kernel_elf = z.read("raw/epoll/kernel.elf", summary["kernel_sha256"])
    check("CI7bb ELF 重算哈希", sha256(kernel_elf) == summary["kernel_sha256"])
    job = json.loads(z.read("dynamic-epoll-summary-from-job-log.json",
                            pinned.get("dynamic-epoll-summary-from-job-log.json")))
    qemu = job.get("tools", {}).get("qemu", {})
    return {
        "identity": {k: summary[k] for k in ("head_commit", "actual_source_commit",
                                             "source_tree", "source_manifest_sha256",
                                             "kernel_sha256", "workflow_run_id", "job_id",
                                             "artifact_id")},
        "qemu_binary_sha256": qemu.get("sha256"),
        "execution_environment_paths": "/home/runner/work/_temp（GitHub Actions Linux runner）",
        "stage": "post-BUSINESS_READY",
        "terminal_marker": "PANIC_STOP（CPU0 fence 之后 CPU2 退场路径；具体guard UNKNOWN）",
        "uart_transport": {"lost": 1, "corrupt": 64, "note": "最终PANIC帧已验证"},
        "replay": final_gap_summary(replay),
        "scope0_stats": scope0_stats(replay),
        "wait_probe_latest": None,
        "wait_probe_note": "该 CI artifact 保留件中没有 failure-startup-wait-trace.bin",
        "tsv_all_rows_equal": True,
        "tsv_last_window_equal": True,
        "_replay_rows": replay,
        "_zip_verified": z.verified,
    }


def replay_19f6() -> dict:
    analysis = json.loads(COORD_JSON.read_text())
    z = EvidenceZip(COORD_ZIP)
    modes = {}
    for case in analysis["cases"]:
        mode = case["mode"]
        prefix = "coordination-window-evidence/"
        trace = z.read_gunzip(prefix + case["trace"]["retained_gzip"].split("/")[-1],
                              case["trace"]["gzip_sha256"], case["trace"]["sha256"])
        header, rows = parse_trace(trace)
        replay = ledger_replay(header, rows)
        lw = case["last_window"]
        saved = read_tsv(z.read(prefix + lw["table_file"].split("/")[-1], lw["table_sha256"]))
        compare_tsv(f"19f6 {mode} 末窗TSV", replay, saved, COORD_COLS, kind_of=kind_of)
        win = [r for r in replay if r["window"] == lw["index"]]
        check(f"19f6 {mode} 末窗行数", len(win) == lw["row_count"] == len(saved))
        groups = {}
        for kind in ("scope0_gap", "paid_kernel_coordination",
                     "paid_role_coordination", "paid_recovery"):
            grp = [r for r in win if kind_of(r) == kind]
            groups[kind] = {"count": len(grp),
                            "actual_cpu_ns": sum(r["actual_ns"] for r in grp),
                            "max_interval_cpu_ns": max((r["actual_ns"] for r in grp), default=0),
                            "row_indices": [r["index"] for r in grp]}
            exp = lw["groups"][kind]
            check(f"19f6 {mode} {kind} count/sum/max/rows",
                  groups[kind]["count"] == exp["count"]
                  and groups[kind]["actual_cpu_ns"] == exp["actual_cpu_ns"]
                  and groups[kind]["max_interval_cpu_ns"] == exp["max_interval_cpu_ns"]
                  and groups[kind]["row_indices"] == exp["row_indices"])
        last = replay[-1]
        check(f"19f6 {mode} 末段=UART a/b/c",
              last["actual_ns"] == case["uart_coordination"]["a_last_interval_actual_cpu_ns"]
              and last["end_wall_ns"] == case["uart_coordination"]["b_interval_end_wall_ns"]
              and last["crossed_window"] == case["uart_coordination"]["c_crossed_window"])
        check(f"19f6 {mode} kernel前累计/末段/后累计/超额",
              last["early_kernel_before_ns"] == lw["kernel_coordination_before_final_gap_ns"]
              and last["actual_ns"] == lw["final_gap_cpu_ns"]
              and last["kernel_after_ns"] == lw["kernel_coordination_after_final_gap_ns"]
              and last["kernel_after_ns"] - KERNEL_LIMIT == lw["kernel_coordination_excess_ns"])
        check(f"19f6 {mode} 唯一overrun行",
              [r["index"] for r in replay if r["overrun"]]
              == [case["replay"]["first_and_only_visible_overrun_row"]])
        check(f"19f6 {mode} paid无overrun/跨窗",
              not any(r["scope"] != 0 and (r["overrun"] or r["crossed_window"]) for r in replay))
        check(f"19f6 {mode} 类别/总上限未触及",
              last["class_coordination_after_ns"] == lw["class_coordination_total_ns"]
              and last["total_after_ns"] == lw["total_all_classes_ns"]
              and last["class_coordination_after_ns"] <= CLASS_LIMIT
              and last["total_after_ns"] <= TOTAL_LIMIT)
        win_gaps = [r for r in win if r["scope"] == 0]
        bucket_rows = [r for r in win_gaps
                       if 1_000_000 <= r["wall_elapsed_ns"] <= 3_000_000]
        bucket = {"count": len(bucket_rows),
                  "cpu_total_ns": sum(r["actual_ns"] for r in bucket_rows),
                  "row_indices": [r["index"] for r in bucket_rows]}
        exp_bucket = lw["descriptive_gap_wall_1_to_3ms"]
        check(f"19f6 {mode} 1–3ms墙钟描述桶",
              bucket["count"] == exp_bucket["count"]
              and bucket["cpu_total_ns"] == exp_bucket["actual_cpu_ns"]
              and bucket["row_indices"] == exp_bucket["row_indices"])

        wait_raw = z.read(prefix + case["wait_probe"]["retained_file"].split("/")[-1],
                          case["wait_probe"]["original_sha256"])
        wait = decode_startup_wait(wait_raw, case["wait_probe"]["original_sha256"])
        exp_latest = case["wait_probe"]["latest"]
        check(f"19f6 {mode} WaitProbe latest CPU/fault",
              wait["latest"]["cpu_ns"] == exp_latest["cpu_delta_ns"]
              and wait["latest"]["gap_fault"] == exp_latest["fault"])
        check(f"19f6 {mode} WaitProbe 非quiescent",
              wait["latest"]["quiescent_samples"] is False)
        words = struct.unpack("<53Q", wait_raw)
        check(f"19f6 {mode} WaitProbe raw_words", list(words[5:29]) == exp_latest["raw_words"])
        for idx in exp_latest["matched_budget_row_indices"]:
            r = replay[idx]
            check(f"19f6 {mode} WaitProbe 四点匹配行{idx}",
                  r["start_wall_ns"] == exp_latest["start_wall_ns"]
                  and r["start_cpu_tick"] == exp_latest["start_cpu_tick"]
                  and r["end_wall_ns"] == exp_latest["end_wall_ns"]
                  and r["end_cpu_tick"] == exp_latest["end_cpu_tick"]
                  and r["actual_ns"] == exp_latest["cpu_delta_ns"])
        modes[mode] = {
            "identity": {k: case["provenance"][k] for k in
                         ("job_id", "source_commit", "source_tree", "signed_kernel_sha256")},
            "artifact_id": case["provenance"]["artifact"]["id"],
            "replay": final_gap_summary(replay),
            "scope0_stats_last_window_only": {
                "scope0_count": groups["scope0_gap"]["count"],
                "scope0_cpu_total_ns": groups["scope0_gap"]["actual_cpu_ns"],
                "max_scope0_cpu_ns": groups["scope0_gap"]["max_interval_cpu_ns"],
            },
            "kernel_excess_ns": lw["kernel_coordination_excess_ns"],
            "wait_probe_latest": {k: wait["latest"][k] for k in
                                  ("cpu_ns", "wall_ns", "gap_fault", "quiescent_samples")},
            "tsv_last_window_equal": True,
            "_replay_rows": replay,
        }
    return {"baseline_commit": analysis["baseline_commit"],
            "baseline_tree": analysis["baseline_tree"],
            "workflow_run_id": analysis["workflow_run_id"],
            "modes": modes, "_zip_verified": z.verified}


def replay_rt_startup_wait() -> dict:
    data = json.loads(RT_WAIT_JSON.read_text())
    cases = {}
    for name, item in data["cases"].items():
        raw = bytes.fromhex(item["startup_wait_hex"])
        wait = decode_startup_wait(raw, item["startup_wait_sha256"])
        serial = base64.b64decode(item["serial_base64"], validate=True)
        check(f"rt-wait {name} serial SHA", sha256(serial) == item["serial_sha256"])
        decoder = FrameDecoder()
        frames = decoder.feed(serial)
        check(f"rt-wait {name} UART 完整", not (decoder.loss or decoder.corrupt or decoder.buffer))
        check(f"rt-wait {name} overrun UART 在帧内",
              item["overrun_uart"].encode() in [f.strip() for f in frames])
        latest = wait["latest"]
        parts = dict(kv.split("=") for kv in item["overrun_uart"].split()[1:])
        if "COORD_OVERRUN" in item["overrun_uart"]:
            check(f"rt-wait {name} UART a/b=latest CPU/end",
                  int(parts["a"]) == latest["cpu_ns"]
                  and int(parts["b"]) == latest["end_wall_ns"]
                  and latest["gap_fault"] == (parts["c"] == "1"))
        seg = {f"{s['from']}->{s['to']}": s for s in latest["segments"]}
        cases[name] = {
            "kernel_sha256": item["kernel_sha256"],
            "latest_wait_cpu_ns": latest["cpu_ns"],
            "latest_wait_wall_ns": latest["wall_ns"],
            "gap_fault": latest["gap_fault"],
            "quiescent": latest["quiescent_samples"],
            "timer_armed_to_wfi_return": seg.get("timer_armed->wfi_return"),
            "wfi_return_to_timer_deasserted": seg.get("wfi_return->timer_deasserted"),
            "overrun_uart": item["overrun_uart"],
        }
    return {"source_head": data["source_head"], "source_tree": data["source_tree"],
            "qemu_sha256": data["qemu_sha256"], "cases": cases}


def cross_host_pair(r3: dict, ci: dict) -> dict:
    same_tree = r3["identity"]["source_tree"] == ci["identity"]["source_tree"]
    same_manifest = (r3["identity"]["source_manifest_sha256"]
                     == ci["identity"]["source_manifest_sha256"])
    check("同 tree", same_tree)
    check("同 input manifest", same_manifest)
    check("不同 signed ELF", r3["identity"]["kernel_sha256"] != ci["identity"]["kernel_sha256"])
    return {
        "same_source_tree": same_tree,
        "same_input_manifest": same_manifest,
        "different_signed_elf": True,
        "different_qemu_binary": r3["qemu_binary_sha256"] != ci["qemu_binary_sha256"],
        "qemu_same_upstream_and_patches": True,
        "r3_local": {
            "stage": r3["stage"], "terminal": r3["terminal_marker"],
            "final_increment_ns": r3["replay"]["final_row"]["actual_ns"],
            "final_gap_wall_ns": r3["replay"]["final_row"]["wall_elapsed_ns"],
            "crossed_window": r3["replay"]["final_row"]["crossed_window"],
            "kernel_excess_early_ns": 370_368, "kernel_excess_late_ns": 54_725,
            "single_segment_alone_exceeds_limit": True,
        },
        "ci_linux": {
            "stage": ci["stage"], "terminal": ci["terminal_marker"],
            "final_increment_ns": ci["replay"]["final_row"]["actual_ns"],
            "final_gap_wall_ns": ci["replay"]["final_row"]["wall_elapsed_ns"],
            "crossed_window": ci["replay"]["final_row"]["crossed_window"],
            "kernel_cumulative_excess_ns": 1_234,
            "single_segment_alone_exceeds_limit": False,
        },
        "conclusion": "同 tree 两次执行失败签名不同：pre-Ready 单段跨窗 2.05ms vs "
                      "post-Ready 累计超 1,234ns；两者计费均按原规则正确，保留原失败，不可混用。",
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, default=None)
    parser.add_argument("--full-tsv", action="store_true")
    args = parser.parse_args()

    if args.output_dir is not None:
        out = args.output_dir.resolve()
        for protected in ("f02-dynamic-vm-native-", "f02-native-ci-diagnosis-", "f02-rt-"):
            if protected in str(out):
                raise SystemExit(f"拒绝写入既有只读证据目录: {out}")
        out.mkdir(parents=True, exist_ok=True)

    r3 = replay_r3()
    ci = replay_ci7bb()
    coord = replay_19f6()
    rt_wait = replay_rt_startup_wait()
    pair = cross_host_pair(r3, ci)

    # 跨捕获 WFI 本体 CPU 对照（不同 tree/QEMU 构建，存在混杂，不可归因宿主）。
    r3_wfi = next(s for s in r3["wait_probe_latest"]["segments"]
                  if s["from"] == "timer_armed" and s["to"] == "wfi_return")
    wfi_contrast = [{
        "capture": "r3 (7bb6a02, QEMU ae9a0e3d…)",
        "timer_armed_to_wfi_return_cpu_ns": r3_wfi["cpu_ns"],
        "timer_armed_to_wfi_return_wall_ns": r3_wfi["wall_ns"],
    }]
    for name, case in rt_wait["cases"].items():
        seg = case["timer_armed_to_wfi_return"]
        if seg:
            wfi_contrast.append({
                "capture": f"rt-startup-wait {name} (8b56105, QEMU d80cd6a3…)",
                "timer_armed_to_wfi_return_cpu_ns": seg["cpu_ns"],
                "timer_armed_to_wfi_return_wall_ns": seg["wall_ns"],
            })

    jitter = {
        "method": "仅用既有 trace 的 scope0 wall/CPU 分歧作描述性代理；无宿主负载遥测，"
                  "不能把 wall/CPU 分歧区分为宿主去调度与 guest WFI 空闲。",
        "r3_scope0": r3["scope0_stats"],
        "ci7bb_scope0": ci["scope0_stats"],
        "modes_19f6_last_window": {m: d["scope0_stats_last_window_only"]
                                   for m, d in coord["modes"].items()},
        "wfi_body_cpu_contrast": wfi_contrast,
        "wfi_contrast_confounders": "源码 tree 不同（7bb6a02 vs 8b56105）、QEMU 二进制构建不同"
                                    "（ae9a0e3d vs d80cd6a3，补丁源相同）、工作负载不同；"
                                    "差异不能归因宿主调度。",
        "new_guest_runs": 0,
        "host_load_caveat": "本轮不新跑 Guest：其他 lane 并行构建会污染时序；既有捕获均未记录"
                            "期间宿主负载，任何新捕获必须同时记录宿主负载并声明并行污染。",
    }

    boundary = {
        "phase4_to_phase1": {
            "delta_cpu_ns": 2_002_540, "delta_wall_ns": 3_152,
            "sampling": "每相位先取 wall 再取 CPU，两数非同时采样；两个差值不测量同一区间。",
            "cannot": ["定位具体指令", "断言 PMU 错误", "断言 runner 缺陷",
                       "把 2ms CPU/3μs wall 当作同一时刻的物理矛盾"],
            "source_range": "第一次 timer deassert 后的观测、IRQ unmask/mask、下一次时钟采样",
        },
        "probe_spec_for_L1": {
            "paired_sampling": "每个相位点在 IRQ 屏蔽下背靠背读 CNTPCT 与 PMU，成对写入同一"
                               "记录并带采样顺序标记；禁止分立的 wall/CPU 字段被当作同时刻。",
            "pc_attribution": "相位入口/出口记录 PC（标签地址或 ELR）；等待退出路径加有界"
                              "(wall,cpu,pc) 三元组环形采样。",
            "host_side": "可选 QEMU TCG 插件按 guest PC 统计执行指令数，经 QMP stop 与等待"
                         "窗口对齐；属宿主诊断工具，不改 guest 生产计费。",
            "host_load": "捕获期间记录宿主负载/并行构建状态。",
            "invariants": "不改预算类别、2ms/8ms/70ms 限额与判据；trace 仍为未 sealed 诊断前缀；"
                          "探针不得把诊断重放当作正式 verifier PASS。",
        },
    }

    summary = {
        "schema_version": 1,
        "kind": "F02_CROSS_HOST_WAIT_ATTRIBUTION_COMPARISON",
        "formal_verdict": False,
        "new_guest_executions": 0,
        "production_changes": False,
        "sealed": False,
        "limits_ns": {"window": WINDOW, "kernel_coordination": KERNEL_LIMIT,
                      "coordination_class": CLASS_LIMIT, "all_classes_total": TOTAL_LIMIT},
        "r3_local": {k: v for k, v in r3.items() if not k.startswith("_")},
        "ci7bb_linux": {k: v for k, v in ci.items() if not k.startswith("_")},
        "coord_19f6": {"baseline_commit": coord["baseline_commit"],
                       "baseline_tree": coord["baseline_tree"],
                       "workflow_run_id": coord["workflow_run_id"],
                       "modes": {m: {k: v for k, v in d.items() if not k.startswith("_")}
                                 for m, d in coord["modes"].items()}},
        "rt_startup_wait_8b56105": rt_wait,
        "cross_host_same_tree": pair,
        "host_jitter_proxies": jitter,
        "attribution_boundary": boundary,
        "checks_passed": len(CHECKS),
        "checks_failed": 0,
    }

    if args.output_dir is not None:
        (out / "summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=1) + "\n",
                                          encoding="utf-8")
        if args.full_tsv:
            def dump_tsv(path: Path, rows: list[dict], cols: list[str]) -> None:
                with path.open("w", encoding="utf-8") as fh:
                    fh.write("\t".join(cols) + "\n")
                    for r in rows:
                        fh.write("\t".join(str(r[c]) for c in cols) + "\n")
            dump_tsv(out / "r3-replay-all.tsv", r3["_replay_rows"], CORE_COLS + EXT_COLS)
            dump_tsv(out / "ci7bb-replay-all.tsv", ci["_replay_rows"],
                     CORE_COLS + EXT_COLS + CI_EXTRA_COLS)
            for mode, d in coord["modes"].items():
                lw_idx = d["replay"]["final_row"]["window"]
                rows = [r for r in d["_replay_rows"] if r["window"] == lw_idx]
                dump_tsv(out / f"19f6-{mode}-last-window.tsv", rows, CORE_COLS + EXT_COLS)

    print(f"对照重放完成：{len(CHECKS)} 项检查全部通过（0 失败）。")
    print(f"r3 本地：{r3['replay']['visible_rows']} 行，末段 actual="
          f"{r3['replay']['final_row']['actual_ns']} ns，wall="
          f"{r3['replay']['final_row']['wall_elapsed_ns']} ns，跨窗，单段自身超 2ms；"
          "早窗上界 2,370,368（超 370,368），晚窗 2,054,725（超 54,725）。")
    print(f"CI 同源 tree：{ci['replay']['visible_rows']} 行，末段 actual="
          f"{ci['replay']['final_row']['actual_ns']} ns，前累计 1,997,617，"
          "后累计 2,001,234（超 1,234），未跨窗；随后 CPU2 PANIC_STOP。")
    excess = [d["kernel_excess_ns"] for d in coord["modes"].values()]
    print(f"19f6 八份 post-Ready：末段超额 {min(excess)}–{max(excess)} ns；"
          "末窗 scope0 合计 1.40–1.65ms、最大单段 281–604μs 全部复核一致。")
    print("两签名计费均按原规则正确；不可混用。未新跑 Guest，未改生产源码/预算/判据。")
    if args.output_dir is not None:
        print(f"输出已写入 {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
