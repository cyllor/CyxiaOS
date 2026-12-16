#!/usr/bin/env python3
"""按阶段 mtime 边界汇总宿主负载采样（只读）。
用法：python3 -B load-summary.py <OUT> <host-load.jsonl>
阶段边界来自 l9-analysis.json 的 phase_mtimes（fixture 创建≈场景开始，
build.json≈构建结束/启动前，run.json≈场景结束）。精度受文件系统 mtime 限制。
"""
import json
import sys
from pathlib import Path


def stats(samples):
    if not samples:
        return None
    loads = [float(s["loadavg"].split()[0]) for s in samples]
    return {"samples": len(samples),
            "epoch_first": samples[0]["epoch"], "epoch_last": samples[-1]["epoch"],
            "load1_min": min(loads), "load1_max": max(loads),
            "load1_mean": round(sum(loads) / len(loads), 2),
            "qemu_procs_max": max(s["qemu_procs"] for s in samples),
            "cargo_procs_max": max(s["cargo_procs"] for s in samples),
            "rustc_procs_max": max(s["rustc_procs"] for s in samples),
            "other_build_present": any(s["cargo_procs"] > 1 or s["rustc_procs"] > 8 for s in samples)}


def main():
    out = Path(sys.argv[1])
    samples = [json.loads(line) for line in Path(sys.argv[2]).read_text().splitlines() if line.strip()]
    analysis = json.loads((out / "l9-analysis.json").read_text())
    summary = {"whole_run": stats(samples), "phases": {}}
    for label, case in analysis["cases"].items():
        mt = case.get("phase_mtimes") or {}
        if not mt.get("fixture") or not mt.get("run_json"):
            continue
        phases = {}
        bounds = [("build_and_boot", mt["fixture"], mt["run_json"])]
        if mt.get("build_json"):
            bounds = [("build", mt["fixture"], mt["build_json"]),
                      ("boot_capture", mt["build_json"], mt["run_json"])]
        for name, lo, hi in bounds:
            sel = [s for s in samples if lo <= s["epoch"] <= hi + 5]
            phases[name] = stats(sel)
        summary["phases"][label] = phases
    dest = out / "l9-host-load-summary.json"
    dest.write_text(json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps(summary, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()