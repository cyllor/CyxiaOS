#!/usr/bin/env python3
"""L9 默认 RT 三场景停止后诊断解码（只读原始帧，不做正式判定）。

用法：在仓库根目录 PYTHONPATH=tools:. python3 -B analyze.py <OUT>
- 逐场景核对 serial/qmp/probe SHA-256，列出全部 UART 帧分类；
- 用官方 decode_startup_wait 解码 V2 等待探针；
- 按 signed_budget_trace.rs 的行布局解码未封存 CPU 预算前缀：
  row = [end.wall, end.cpu_tick, quota, deadline, scope, end.before, id, generation]
  scope = (class+1) | (slot<<8) | (domain<<16) | (returned<<32)，scope 0 为 gap；
  class: 0 Operations 1 Security 2 Decision 3 Coordination 4 Recovery 5 Optional；
- 每行 actual CPU = 本行 cpu_tick − 上一行 cpu_tick（首行减 header origin tick）；
- 若出现 COORD_OVERRUN/OVERRUN UART，按原计量规则定位触发段并给出窗口累计/保守上界；
- EL0 探针、scratch 首错、角色探针按原始字节读回。
所有输出 authoritative=False、formal_verdict=False；未封存 trace 只作诊断。
不修改任何阈值（2 ms 协调子额、8 ms Recovery 预付仅按原值对照）。
"""
from __future__ import annotations

import json
import struct
import sys
from hashlib import sha256
from pathlib import Path

from tools.verify_v0303_realtime_default import FrameDecoder, decode_startup_wait

WINDOW = 100_000_000
COORD_KERNEL_CAP_NS = 2_000_000  # 原 kernel Coordination 子额，只对照不修改
CLASS_NAMES = ["Operations", "Security", "Decision", "Coordination", "Recovery", "Optional"]
BOOT = {"SMP_BOOT_OK", "CYXIA_CONTROL_PLANE", "V020_SIGNED_CONTROL_READY",
        "V020_SIGNED_BUSINESS_READY", "V020_SIGNED_BUSINESS_PROGRESS"}
FAIL_MARKERS = ("SECURE_DEGRADED", "SECURE_FENCED", "PANIC_STOP",
                "V020_SIGNED_RESIDENT_OVERRUN", "V020_SIGNED_RESIDENT_COORD_OVERRUN",
                "V020_SIGNED_RESIDENT_DEADLINE", "V020_SIGNED_RESIDENT_FAULT",
                "V020_SIGNED_RESIDENT_EXIT", "V020_SIGNED_RESIDENT_ROLE_FAULT")


def sha(data):
    return sha256(data).hexdigest()


def classify(scope):
    if scope == 0:
        return {"kind": "gap", "class": None, "slot": 0, "returned": 0}
    cls = (scope & 0xFF) - 1
    return {"kind": "paid", "class": CLASS_NAMES[cls] if 0 <= cls < 6 else str(cls),
            "slot": (scope >> 8) & 0xFF, "domain": (scope >> 16) & 0xFFFF,
            "returned": scope >> 32}


def decode_budget(raw):
    """未封存前缀：20 词 header + 4096×8 词行。只取连续非零前缀。"""
    out = {"bytes": len(raw), "sha256": sha(raw), "sealed": False, "authoritative": False}
    if len(raw) < 160:
        out["error"] = "short trace"
        return out, []
    header = struct.unpack_from("<20Q", raw, 0)
    out["header_words"] = list(header[:9])
    out["sealed"] = header[0] == 0x4359583253425544
    if out["sealed"]:
        out["version"] = header[1]
        out["count"] = header[2]
    slots = list(struct.iter_unpack("<8Q", raw[160:160 + 4096 * 64]))
    rows = []
    for slot in slots:
        if not any(slot):
            break
        rows.append(slot)
    out["prefix_rows"] = len(rows)
    out["contiguous"] = all(any(s) for s in slots[:len(rows)]) and not any(any(s) for s in slots[len(rows):])
    origin_cpu = header[4]
    decoded = []
    prev_cpu = origin_cpu
    prev_wall = header[3]
    for i, r in enumerate(rows):
        actual = r[1] - prev_cpu
        info = classify(r[4])
        decoded.append({"index": i, "start_wall_ns": r[5], "end_wall_ns": r[0],
                        "cpu_tick_ns": r[1], "actual_cpu_ns": actual,
                        "quota_ns": r[2], "deadline_ns": r[3], "scope": r[4],
                        "actor_id": r[6], "generation": r[7], **info,
                        "crossed_window": r[5] // WINDOW != (r[0] - 1) // WINDOW,
                        "end_window": (r[0] - 1) // WINDOW,
                        "start_window": r[5] // WINDOW})
        prev_cpu, prev_wall = r[1], r[0]
    out["monotonic"] = all(a["end_wall_ns"] <= b["end_wall_ns"] and a["cpu_tick_ns"] <= b["cpu_tick_ns"]
                           for a, b in zip(decoded, decoded[1:]))
    out["bracket_ok"] = all(0 < r["start_wall_ns"] < r["end_wall_ns"] for r in decoded)
    return out, decoded


def kernel_coord_window(decoded, window, upto=None):
    """原规则：scope0 gap 与 paid kernel Coordination(class3 slot0) 消耗 2ms 子额。
    actual 整段计入结束窗口；跨窗段同时对起始窗口做保守上界检查。"""
    total = 0
    parts = []
    for r in decoded:
        if upto is not None and r["index"] > upto:
            break
        is_gap = r["kind"] == "gap"
        is_kcoord = r["kind"] == "paid" and r["class"] == "Coordination" and r["slot"] == 0
        if not (is_gap or is_kcoord):
            continue
        if r["end_window"] == window:
            total += r["actual_cpu_ns"]
            parts.append(r["index"])
        elif r["crossed_window"] and r["start_window"] == window:
            # 跨窗段：actual 只计结束窗口，但起始窗口也检查含该段的保守上界
            total += r["actual_cpu_ns"]
            parts.append(r["index"])
    return total, parts


def analyze_case(out, label):
    work = out / label
    cap = work / "capture"
    run = json.loads((cap / "run.json").read_text())
    build = json.loads((work / "build.json").read_text())
    result = {"case": label, "status": run["status"], "error": run.get("error"),
              "capture_error": run.get("capture_error"),
              "kernel_sha256": run["kernel_sha256"], "qemu_sha256": run["qemu_sha256"],
              "build_kernel_sha256": build["kernel_sha256"],
              "identity_match": run["kernel_sha256"] == build["kernel_sha256"],
              "guest_execution": run["guest_execution"],
              "formal_verdict": False, "authoritative": False,
              "transport": run.get("transport"), "qemu_exit": run.get("qemu_exit")}
    serial = (cap / "serial.bin").read_bytes()
    result["serial_sha256_ok"] = sha(serial) == run["serial_sha256"]
    qmp = (cap / "qmp.jsonl").read_bytes()
    result["qmp_sha256_ok"] = sha(qmp) == run.get("qmp_sha256")
    decoder = FrameDecoder()
    frames = decoder.feed(serial)
    result["uart"] = {"frames": decoder.frames, "lost": decoder.loss,
                      "corrupt": decoder.corrupt, "pending": len(decoder.buffer),
                      "frame_count_matches": decoder.frames == run.get("transport", {}).get("frames")}
    lines = [f.strip().decode("ascii", "replace") for f in frames]
    result["uart_lines_total"] = len(lines)
    result["fail_markers"] = [l for l in lines if any(m in l for m in FAIL_MARKERS)]
    result["boot_labels"] = [l for l in lines if l.split(" ")[0] in BOOT and "PROGRESS" not in l]
    progress = [l for l in lines if l.startswith("V020_SIGNED_BUSINESS_PROGRESS")]
    result["progress"] = {"count": len(progress), "first": progress[0] if progress else None,
                          "last": progress[-1] if progress else None, "all": progress}
    rt = [l for l in lines if l.startswith("RT_")]
    result["rt_labels"] = {"count": len(rt),
                           "complete": sum(1 for l in rt if l.startswith("RT_COMPLETE")),
                           "release": sum(1 for l in rt if l.startswith("RT_RELEASE")),
                           "stop": [l for l in rt if l.startswith("RT_STOP")],
                           "tail": [l for l in rt if l.startswith("RT_TAIL")],
                           "all": rt}
    result["business_ready"] = any(l.startswith("V020_SIGNED_BUSINESS_READY") for l in lines)
    result["secure_degraded"] = any("SECURE_DEGRADED" in l for l in lines)
    result["other_lines"] = [l for l in lines if l.split(" ")[0] not in BOOT
                             and not l.startswith("RT_") and not any(m in l for m in FAIL_MARKERS)]
    # EL0 栈读回
    probes = {}
    for slot in ("1", "2", "3"):
        p = cap / f"probe-{slot}.bin"
        if p.is_file():
            data = p.read_bytes()
            words = struct.unpack("<8Q", data) if len(data) == 64 else None
            probes[slot] = {"sha256": sha(data), "sha_ok": sha(data) == run.get("probe_sha256", {}).get(slot),
                            "words": list(words) if words else None,
                            "fields": dict(zip(("magic", "completed", "sum", "sleep_until_ns",
                                                "terms", "last_iteration", "reserved0", "reserved1"), words))
                            if words else None}
    result["el0_probes"] = probes
    obs = run.get("failure_observations") or {}
    result["failure_observation_errors"] = obs.get("errors")
    reports = obs.get("reports", {})
    # 启动等待 V2（官方解码器）
    wait_key = "V020_SIGNED_STARTUP_WAIT_TRACE"
    if wait_key in reports:
        raw = (cap / reports[wait_key]["file"]).read_bytes()
        try:
            result["startup_wait"] = decode_startup_wait(raw, reports[wait_key]["sha256"])
        except (ValueError, OSError) as e:
            result["startup_wait"] = {"error": str(e), "sha256": sha(raw)}
    # CPU 预算前缀
    trace_key = "V020_SIGNED_CPU_BUDGET_TRACE"
    decoded = []
    if trace_key in reports:
        raw = (cap / reports[trace_key]["file"]).read_bytes()
        budget, decoded = decode_budget(raw)
        budget["sha_ok"] = sha(raw) == reports[trace_key]["sha256"]
        result["cpu_budget_trace"] = budget
    # scratch 首错
    if "scratch-first-error" in reports:
        raw = (cap / reports["scratch-first-error"]["file"]).read_bytes()
        result["scratch_first_error"] = {"words": list(struct.unpack("<3Q", raw)),
                                         "sha256": sha(raw)}
    for role in (2, 8):
        key = f"V020_SIGNED_ROLE_PROBE_{role}"
        if key in reports:
            raw = (cap / reports[key]["file"]).read_bytes()
            result[f"role_probe_{role}"] = {"words": list(struct.unpack("<8Q", raw)), "sha256": sha(raw)}
    # 触发段定位与窗口累计（只对照原阈值）
    overrun = [l for l in lines if l.startswith("V020_SIGNED_RESIDENT_OVERRUN")]
    coord = [l for l in lines if l.startswith("V020_SIGNED_RESIDENT_COORD_OVERRUN")]
    if overrun and decoded:
        a, b, c = (int(x.split("=")[1]) for x in overrun[-1].split(" ")[1:4])
        hits = [r for r in decoded if r["kind"] == "paid" and r["class"] == "Recovery"
                and r["actual_cpu_ns"] == b and r["quota_ns"] == c]
        last = decoded[-1]
        result["recovery_overrun"] = {
            "uart": overrun[-1], "actor": a, "used_ns": b, "prepaid_ns": c,
            "overrun_ns": b - c,
            "matching_rows": [r["index"] for r in hits],
            "last_row_actual_ns": last["actual_cpu_ns"], "last_row_quota_ns": last["quota_ns"],
            "last_row_class": last.get("class"),
            "recovery_rows": [{"index": r["index"], "actual_ns": r["actual_cpu_ns"],
                               "quota_ns": r["quota_ns"], "end_wall_ns": r["end_wall_ns"]}
                              for r in decoded if r["kind"] == "paid" and r["class"] == "Recovery"]}
    if coord and decoded:
        a, b, c = (int(x.split("=")[1]) for x in coord[-1].split(" ")[1:4])
        hits = [r for r in decoded if r["end_wall_ns"] == b]
        entry = {"uart": coord[-1], "last_segment_actual_ns": a, "ended_wall_ns": b,
                 "crossed": c, "matching_rows": [r["index"] for r in hits]}
        if hits:
            r = hits[-1]
            entry["last_segment_matches"] = r["actual_cpu_ns"] == a
            w = r["end_window"]
            total, parts = kernel_coord_window(decoded, w, upto=r["index"])
            entry["ending_window"] = w
            entry["ending_window_kernel_coord_upper_ns"] = total
            entry["ending_window_over_cap_ns"] = total - COORD_KERNEL_CAP_NS
            entry["contributing_rows"] = parts
            if c == 1:
                pw = r["start_window"]
                ptotal, pparts = kernel_coord_window(decoded, pw, upto=r["index"])
                entry["prior_window"] = pw
                entry["prior_window_conservative_upper_ns"] = ptotal
                entry["prior_window_over_cap_ns"] = ptotal - COORD_KERNEL_CAP_NS
            # 全前缀各类别累计（诊断）
            cats = {}
            for r in decoded:
                key = "gap" if r["kind"] == "gap" else f"{r['class']}(slot{r['slot']})"
                e = cats.setdefault(key, {"count": 0, "cpu_ns": 0})
                e["count"] += 1
                e["cpu_ns"] += r["actual_cpu_ns"]
            entry["prefix_category_totals"] = cats
        result["coordination_overrun"] = entry
    if decoded:
        result["budget_last_rows"] = decoded[-6:]
    # 阶段时间边界（宿主文件 mtime，用于负载对照；精度有限）
    result["phase_mtimes"] = {
        "fixture": (work / "fixture").stat().st_mtime if (work / "fixture").exists() else None,
        "build_json": (work / "build.json").stat().st_mtime if (work / "build.json").exists() else None,
        "capture_dir": cap.stat().st_mtime if cap.exists() else None,
        "run_json": (cap / "run.json").stat().st_mtime if (cap / "run.json").exists() else None}
    return result


def main():
    out = Path(sys.argv[1]).resolve()
    result_json = json.loads((out / "result.json").read_text())
    plan = json.loads((out / "plan.json").read_text())
    source = json.loads((out / "source.json").read_text())
    report = {"kind": "L9_DIAGNOSTIC_DECODE", "authoritative": False, "formal_verdict": False,
              "hardware_qualification": False,
              "run_status": result_json.get("status"), "run_error": result_json.get("error"),
              "head": source["head"], "git_status": source["status"],
              "judge_sha256": result_json.get("judge_sha256"),
              "plan_cases": plan["cases"], "runs_per_case": plan["runs_per_case"],
              "cases": {}}
    for label in plan["cases"]:
        if (out / label / "capture" / "run.json").exists():
            report["cases"][label] = analyze_case(out, label)
        else:
            report["cases"][label] = {"case": label, "status": "NOT_CAPTURED"}
    dest = out / "l9-analysis.json"
    dest.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()