#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""F02 G1-G8 static gap regressions for CyxiaOS V0.30.3.

This is a read-only, standard-library drift alarm. It scans the *current*
worktree (source, Cargo features, F02 design anchors, and the committed CI
readback ledger) for the old fixed-CPU / per-core-budget / model-only /
experimental-only patterns that the V0.30.3 F02 gap review recorded.

It is NOT closure evidence.  "STATIC_CLEAR" only means no listed legacy pattern
was found and the static closure markers/receipt are present; it never proves
that native QEMU, target hardware, or GitHub Actions evidence exists.  The
authoritative gap register is docs/implementation/f02-gap-register-20261219.md.

Usage:
  python3 -B tools/check_f02_gap_regressions.py
      Text report, exit code 0 even while gaps remain (report mode).
  python3 -B tools/check_f02_gap_regressions.py --json
      Machine-readable JSON report; report mode still exits 0.
  python3 -B tools/check_f02_gap_regressions.py --strict
      Exit code 1 while any gap is OPEN/UNVERIFIED or a design anchor is
      missing; exit code 0 only when every static rule is clear.
  python3 -B tools/check_f02_gap_regressions.py --root PATH
      Scan another checkout/fixture instead of this script's repository.
  python3 -B tools/check_f02_gap_regressions.py --verbose
      Also print the checks that are clear in the text report.

The scan never executes cargo, git, or network commands and never writes into
the scanned tree.  The repository root defaults to the parent of this script's
directory (``Path(__file__).resolve().parent.parent``), so the tool works from
any current working directory.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

try:  # Python 3.11+ standard library.
    import tomllib
except ModuleNotFoundError:  # pragma: no cover - the host Python is 3.15.
    tomllib = None

SCHEMA = "cyxiaos.f02-gap-regressions.v1"
DESIGN_PATH = "docs/design/v0.30.3/分册/F02_CPU调度与进程管理.md"
REGISTER_PATH = "docs/implementation/f02-gap-register-20261219.md"
CI_LEDGER = "docs/implementation/v0301-parallel-work.json"
G5_RECEIPT = "docs/implementation/evidence/f02-gap-closure-20261219/g5-native-ci.json"
G5_SCHEMA = "cyxiaos.f02.g5-native-ci.v1"
REQUIRED_NATIVE_CI = ("dynamic", "linux_process", "native_owner")
PRODUCTION_DIR = "kernel/src/arch/aarch64/production"

# (gap id, severity, title, design anchor phrase).  The anchor phrase is copied
# verbatim from the F02 design volume at the baseline; deleting the requirement
# from the design must not silently make a static gap disappear.
GAP_SPECS = [
    (
        "G1",
        "阻断",
        "默认签名生产仍是固定控制/业务核，统一 CPU 池未落地",
        "不存在控制核集合 C 或业务核集合 B",
    ),
    (
        "G2",
        "阻断",
        "CPU 预算与容量仍硬编码每核旧参考值，未成为 Profile 驱动的跨核聚合账",
        "窗口和比例来自 DeploymentProfile",
    ),
    (
        "G3",
        "高",
        "独立完成/恢复供给只在模型层，原生调用者缺失且与 RT 互斥",
        "普通额度耗尽时，必要完成与恢复仍有独立供给",
    ),
    (
        "G4",
        "高",
        "Linux 进程/线程/派生语义只在实验特性中局部存在，默认生产未接入",
        "clone/fork/vfork、exec/wait、信号返回、TLS、futex",
    ),
    (
        "G5",
        "高",
        "动态原生进程退出/资源退休在实际 CI 中仍失败，生命周期可靠性未闭合",
        "超时不能假装退出",
    ),
    (
        "G6",
        "高/阶段性",
        "RT_STRICT 仅自测门控且无受保护生产准入/原生调用路径",
        "签名与配置明确选择后才受理 RT_SOFT 或 RT_STRICT",
    ),
    (
        "G7",
        "中",
        "迁移、热插拔、DRAINING、稀疏/大规模拓扑未接入默认生产",
        "系统服务与业务均可迁移",
    ),
    (
        "G8",
        "中",
        "D02 策略侧未接入签名控制，D01 仅单组小闭环",
        "D02 token 收紧与已启动任务",
    ),
]
GAP_IDS = [spec[0] for spec in GAP_SPECS]
GAP_TITLES = {spec[0]: spec[2] for spec in GAP_SPECS}

ADVISORY = (
    "Static drift detection only: OPEN means a legacy pattern or missing closure "
    "evidence was found; STATIC_CLEAR means only that the listed patterns were "
    "not found. It is NOT proof that a gap is closed. Native QEMU / target "
    "hardware / GitHub Actions evidence in the gap register remains mandatory."
)

# ---------------------------------------------------------------------------
# Small text utilities
# ---------------------------------------------------------------------------


def read_text(root: Path, rel: str):
    """Return UTF-8 file text or None when the file is absent/unreadable."""
    path = root / rel
    try:
        if not path.is_file():
            return None
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return None


def iter_rust_files(root: Path, rel_dir: str):
    """Sorted relative POSIX paths of .rs files below rel_dir (may be empty)."""
    base = root / rel_dir
    if not base.is_dir():
        return []
    return sorted(
        p.relative_to(root).as_posix() for p in base.rglob("*.rs") if p.is_file()
    )


def strip_rust_comments(src: str) -> str:
    """Remove // and /* */ comments while preserving every newline.

    String and raw-string contents are preserved so feature attributes such as
    ``#[cfg(feature = "v0303-...")]`` are still visible to regexes.  Comment
    text (including doc comments that mention an API) must not count as a call
    site, so callers run their regexes on the returned text.
    """
    out = []
    i = 0
    n = len(src)
    state = "code"
    depth = 0
    raw_hashes = 0
    while i < n:
        ch = src[i]
        if state == "code":
            if ch == "/" and i + 1 < n and src[i + 1] == "/":
                out.append(" ")
                state = "line"
                i += 2
                continue
            if ch == "/" and i + 1 < n and src[i + 1] == "*":
                out.append(" ")
                state = "block"
                depth = 1
                i += 2
                continue
            if ch == '"':
                out.append(ch)
                state = "string"
                i += 1
                continue
            if ch == "r" and i + 1 < n and src[i + 1] in ('"', "#"):
                j = i + 1
                hashes = 0
                while j < n and src[j] == "#":
                    hashes += 1
                    j += 1
                if j < n and src[j] == '"':
                    out.append(src[i : j + 1])
                    raw_hashes = hashes
                    state = "raw"
                    i = j + 1
                    continue
            if ch == "'":
                char_match = re.match(r"'(?:\\.|[^'\\\n])'", src[i:])
                if char_match:
                    out.append(char_match.group(0))
                    i += len(char_match.group(0))
                    continue
                out.append(ch)
                i += 1
                continue
            out.append(ch)
            i += 1
        elif state == "line":
            if ch == "\n":
                out.append("\n")
                state = "code"
            i += 1
        elif state == "block":
            if ch == "/" and i + 1 < n and src[i + 1] == "*":
                depth += 1
                i += 2
            elif ch == "*" and i + 1 < n and src[i + 1] == "/":
                depth -= 1
                i += 2
                if depth == 0:
                    state = "code"
            else:
                if ch == "\n":
                    out.append("\n")
                i += 1
        elif state == "string":
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(src[i + 1])
                i += 2
                continue
            if ch == '"':
                state = "code"
            i += 1
        else:  # raw
            if ch == '"' and src[i + 1 : i + 1 + raw_hashes] == "#" * raw_hashes:
                out.append(src[i : i + 1 + raw_hashes])
                i += 1 + raw_hashes
                state = "code"
                continue
            out.append(ch)
            i += 1
    return "".join(out)


def line_at(code: str, offset: int) -> int:
    return code.count("\n", 0, offset) + 1


def evidence(raw: str, code: str, rel: str, offset: int) -> dict:
    """Evidence with a 1-based line number and the original source line."""
    line = line_at(code, offset)
    raw_lines = raw.splitlines()
    text = raw_lines[line - 1].strip() if 0 < line <= len(raw_lines) else ""
    return {"path": rel, "line": line, "text": text[:240]}


def find_evidence(raw: str, code: str, rel: str, pattern: str, flags: int = 0):
    hits = []
    for match in re.finditer(pattern, code, flags):
        hits.append(evidence(raw, code, rel, match.start()))
    return hits


def note(text: str) -> dict:
    return {"note": text}


def function_body(code: str, name: str):
    """Return (start_offset, body_text) for the first ``fn name`` body."""
    match = re.search(r"\bfn\s+" + re.escape(name) + r"\b", code)
    if not match:
        return None
    brace = code.find("{", match.end())
    if brace < 0:
        return None
    depth = 0
    for index in range(brace, len(code)):
        ch = code[index]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return match.start(), code[brace : index + 1]
    return None


def enum_block(code: str, name: str):
    """Return (start_offset, block_text) for the first ``enum name { ... }``."""
    match = re.search(r"\benum\s+" + re.escape(name) + r"\b[^{]*\{", code)
    if not match:
        return None
    brace = code.find("{", match.start())
    if brace < 0:
        return None
    depth = 0
    for index in range(brace, len(code)):
        ch = code[index]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return match.start(), code[brace : index + 1]
    return None


def find_text_line(raw, needle):
    """Return evidence for the first raw line containing needle, or None."""
    if raw is None:
        return None
    for number, line in enumerate(raw.splitlines(), 1):
        if needle in line:
            return {"path": "", "line": number, "text": line.strip()[:240]}
    return None


def _feature_closure(features: dict, seeds):
    seen = set()
    stack = list(seeds)
    while stack:
        item = stack.pop()
        if item in seen or item not in features:
            continue
        seen.add(item)
        for dependency in features[item]:
            # "dep:x" / "crate/feature" refer to dependency crates, not local
            # features of this Cargo.toml.
            if dependency.startswith("dep:") or "/" in dependency:
                continue
            stack.append(dependency)
    return seen


def load_features(root: Path, rel: str):
    """Return (features_dict, error_string).  Standard-library tomllib only."""
    raw = read_text(root, rel)
    if raw is None:
        return None, "missing file: " + rel
    if tomllib is None:
        return None, "Python 3.11+ (tomllib) is required to scan " + rel
    try:
        parsed = tomllib.loads(raw)
    except Exception as exc:  # tomllib.TOMLDecodeError and friends
        return None, "invalid TOML in %s: %s" % (rel, exc)
    features = parsed.get("features")
    if not isinstance(features, dict):
        return None, "no [features] table in " + rel
    clean = {}
    for key, values in features.items():
        if isinstance(values, list):
            clean[str(key)] = [str(value) for value in values]
        else:
            clean[str(key)] = []
    return clean, None


def _cargo_evidence(root: Path, rel: str, needle: str):
    raw = read_text(root, rel)
    found = find_text_line(raw, needle)
    if found is not None:
        found["path"] = rel
    return found


# ---------------------------------------------------------------------------
# Check factory
# ---------------------------------------------------------------------------


def check(check_id: str, gap: str, status: str, summary: str, evidence_list):
    assert status in ("open", "clear", "unverified")
    return {
        "id": check_id,
        "gap": gap,
        "status": status,
        "summary": summary,
        "evidence": evidence_list,
    }


def _missing(rel: str, what: str):
    return (
        "unverified",
        "未找到 %s，无法确认%s" % (rel, what),
        [note("文件缺失: " + rel)],
    )


# ---------------------------------------------------------------------------
# G1: fixed control/business CPUs and CPU0 rejection
# ---------------------------------------------------------------------------


def check_g1(a):
    out = []
    rel = "kernel/src/arch/aarch64/production/signed_business.rs"
    raw = a.raw(rel)
    if raw is None:
        out.append(check("g1.signed_business_cores_fixed", "G1", *_missing(rel, " BUSINESS_CORES 是否仍固定")))
    else:
        code = strip_rust_comments(raw)
        pattern = (
            r"(?m)^[ \t]*(?:pub(?:\([^)]*\))?\s+)?const\s+BUSINESS_CORES\s*:\s*usize"
            r"\s*=\s*(\d+)\s*;"
        )
        hits = find_evidence(raw, code, rel, pattern)
        if hits:
            values = sorted({m.group(1) for m in re.finditer(pattern, code)})
            out.append(
                check(
                    "g1.signed_business_cores_fixed",
                    "G1",
                    "open",
                    "签名路径保留固定的 BUSINESS_CORES=%s。该常量只能证明固定边界，业务核资格还取决于记录表和运行时准入" % "/".join(values),
                    hits,
                )
            )
        else:
            out.append(
                check(
                    "g1.signed_business_cores_fixed",
                    "G1",
                    "clear",
                    "signed_business.rs 未发现固定 BUSINESS_CORES 常量（仍需独立确认统一合格 CPU 池）",
                    [note("未匹配 const BUSINESS_CORES: usize = N;")],
                )
            )

    rel = "crates/kernel-core/src/control_plane/cpu0_v0199.rs"
    raw = a.raw(rel)
    if raw is None:
        out.append(check("g1.fixed_control_business_masks", "G1", *_missing(rel, "固定控制/业务掩码")))
    else:
        code = strip_rust_comments(raw)
        pattern = (
            r"(?m)^[ \t]*(?:pub(?:\([^)]*\))?\s+)?const\s+"
            r"(ONLINE|CONTROL_CPU|CONTROL_MASK|BUSINESS_MASK|ALL_BUSINESS_COUNT)"
            r"\s*:[^=\n]+?=\s*[^;\n]+;"
        )
        matches = list(re.finditer(pattern, code))
        hits = [evidence(raw, code, rel, m.start()) for m in matches]
        if hits:
            names = sorted({m.group(1) for m in matches})
            out.append(
                check(
                    "g1.fixed_control_business_masks",
                    "G1",
                    "open",
                    "cpu0_v0199.rs 仍定义固定控制/业务核拓扑（%s）" % ", ".join(names),
                    hits,
                )
            )
        else:
            out.append(
                check(
                    "g1.fixed_control_business_masks",
                    "G1",
                    "clear",
                    "cpu0_v0199.rs 未发现 ONLINE/CONTROL_*/BUSINESS_MASK 固定常量",
                    [note("未匹配固定控制/业务掩码常量")],
                )
            )

    rel = "crates/kernel-core/src/security/process.rs"
    raw = a.raw(rel)
    if raw is None:
        out.append(check("g1.cpu0_business_rejected", "G1", *_missing(rel, " authorize_business_core 的 CPU0 拒绝")))
    else:
        code = strip_rust_comments(raw)
        found = function_body(code, "authorize_business_core")
        if found is None:
            out.append(
                check(
                    "g1.cpu0_business_rejected",
                    "G1",
                    "clear",
                    "未发现 authorize_business_core 函数（入口已被移除/改名，仍需确认无其他 CPU0 拒绝门）",
                    [note("未匹配 fn authorize_business_core")],
                )
            )
        else:
            start, body = found
            match = re.search(r"\bcpu\s*==\s*0\b", body)
            if match:
                out.append(
                    check(
                        "g1.cpu0_business_rejected",
                        "G1",
                        "open",
                        "authorize_business_core 仍以 cpu == 0 直接拒绝 CPU0 普通业务（Unauthorized）",
                        [evidence(raw, code, rel, start + match.start())],
                    )
                )
            else:
                out.append(
                    check(
                        "g1.cpu0_business_rejected",
                        "G1",
                        "clear",
                        "authorize_business_core 函数体内未发现 cpu == 0 业务拒绝",
                        [note("authorize_business_core 不含 cpu == 0 拒绝判断")],
                    )
                )

    rel = "crates/kernel-core/src/control_plane/cpu0_v0199.rs"
    raw = a.raw(rel)
    if raw is None:
        out.append(check("g1.cpu0_guard_in_permits_business", "G1", *_missing(rel, " permits_business 的 CPU0 拒绝")))
    else:
        code = strip_rust_comments(raw)
        found = function_body(code, "permits_business")
        if found is None:
            out.append(
                check(
                    "g1.cpu0_guard_in_permits_business",
                    "G1",
                    "clear",
                    "未发现 permits_business 函数（共享准入谓词已被移除/改名，仍需确认）",
                    [note("未匹配 fn permits_business")],
                )
            )
        else:
            start, body = found
            match = re.search(r"\bcpu\s*==\s*0\b", body)
            if match:
                out.append(
                    check(
                        "g1.cpu0_guard_in_permits_business",
                        "G1",
                        "open",
                        "permits_business 仍把 cpu == 0 作为不可业务资格（固定 CPU0 控制边界）",
                        [evidence(raw, code, rel, start + match.start())],
                    )
                )
            else:
                out.append(
                    check(
                        "g1.cpu0_guard_in_permits_business",
                        "G1",
                        "clear",
                        "permits_business 函数体内未发现 cpu == 0 拒绝",
                        [note("permits_business 不含 cpu == 0 判断")],
                    )
                )

    fixed_roles = [
        (
            "kernel/src/arch/aarch64/production/network_worker.rs",
            r"(?m)^[ \t]*(?:pub(?:\([^)]*\))?\s+)?const\s+CPU\s*:\s*usize\s*=\s*(\d+)\s*;",
            "network_worker::CPU",
        ),
        (
            "kernel/src/arch/aarch64/production/signed_business/task_services.rs",
            r"(?m)^[ \t]*(?:pub(?:\([^)]*\))?\s+)?const\s+GROUP_CPU\s*:\s*usize\s*=\s*(\d+)\s*;",
            "task_services::GROUP_CPU",
        ),
        (
            "kernel/src/arch/aarch64/production/signed_business/file_owner/execution_bridge.rs",
            r"(?m)^[ \t]*(?:pub(?:\([^)]*\))?\s+)?const\s+RUNTIME_CPU\s*:\s*usize\s*=\s*[^;\n]+;",
            "execution_bridge::RUNTIME_CPU",
        ),
    ]
    hits = []
    missing_files = []
    labels = []
    for role_rel, pattern, label in fixed_roles:
        role_raw = a.raw(role_rel)
        if role_raw is None:
            missing_files.append(role_rel)
            continue
        role_code = strip_rust_comments(role_raw)
        role_hits = find_evidence(role_raw, role_code, role_rel, pattern)
        if role_hits:
            hits.extend(role_hits)
            labels.append(label)
    if hits:
        out.append(
            check(
                "g1.fixed_role_cpus",
                "G1",
                "open",
                "生产角色仍绑定固定 CPU 槽位（%s）" % ", ".join(labels),
                hits,
            )
        )
    elif missing_files:
        out.append(
            check(
                "g1.fixed_role_cpus",
                "G1",
                "unverified",
                "部分角色文件缺失，无法确认固定 CPU 槽位是否全部移除",
                [note("文件缺失: " + ", ".join(missing_files))],
            )
        )
    else:
        out.append(
            check(
                "g1.fixed_role_cpus",
                "G1",
                "clear",
                "network_worker/CPU、GROUP_CPU、RUNTIME_CPU 固定槽位常量均未发现",
                [note("未匹配固定 CPU 角色常量")],
            )
        )
    return out


# ---------------------------------------------------------------------------
# G2: per-core 100 ms / 90 ms hardcoding and D02 capacity constants
# ---------------------------------------------------------------------------


def check_g2(a):
    out = []
    rel = "crates/prototype/src/domains/tasks/scheduler.rs"
    raw = a.raw(rel)
    if raw is None:
        out.append(check("g2.scheduler_per_core_budget_formula", "G2", *_missing(rel, "调度器每核预算公式")))
    else:
        code = strip_rust_comments(raw)
        patterns = [
            r"(?m)^[ \t]*(?:pub\s+)?const\s+IRQ_MAINTENANCE_RESERVE_NS\s*:\s*u64\s*=\s*WINDOW_NS\s*/\s*10\s*;",
            r"(?m)^[ \t]*(?:pub\s+)?const\s+CPU_BUDGET_NS\s*:\s*u64\s*=\s*WINDOW_NS\s*-\s*IRQ_MAINTENANCE_RESERVE_NS\s*;",
            r"(?m)^[ \t]*(?:pub\s+)?const\s+CONTROL_BUDGET_NS\s*:\s*u64\s*=\s*WINDOW_NS\s*\*\s*7\s*/\s*10\s*;",
        ]
        hits = []
        for pattern in patterns:
            hits.extend(find_evidence(raw, code, rel, pattern))
        if hits:
            out.append(
                check(
                    "g2.scheduler_per_core_budget_formula",
                    "G2",
                    "open",
                    "scheduler.rs 仍从 WINDOW_NS 推导每业务核 10%% 预留 / 90%% 承诺 / 70%% 控制预算（共 %d 处）"
                    % len(hits),
                    hits,
                )
            )
        else:
            out.append(
                check(
                    "g2.scheduler_per_core_budget_formula",
                    "G2",
                    "clear",
                    "scheduler.rs 未发现 WINDOW_NS/10、WINDOW_NS-预留、WINDOW_NS*7/10 的每核预算公式",
                    [note("未匹配每核预算推导常量")],
                )
            )

    # Scan all prototype sources for a literal 100 ms WINDOW_NS definition or
    # the historical scheduler test assertion.
    hits = []
    scanned = 0
    for rel in iter_rust_files(a.root, "crates/prototype/src"):
        raw = a.raw(rel)
        if raw is None:
            continue
        scanned += 1
        code = strip_rust_comments(raw)
        hits.extend(
            find_evidence(
                raw,
                code,
                rel,
                r"(?m)^[ \t]*(?:pub\s+)?const\s+WINDOW_NS\s*:\s*u64\s*=\s*100_000_000\s*;",
            )
        )
        hits.extend(
            find_evidence(
                raw,
                code,
                rel,
                r"assert_eq!\(\s*WINDOW_NS\s*,\s*100_000_000\s*\)",
            )
        )
    if scanned == 0:
        out.append(
            check(
                "g2.scheduler_window_100ms_literal",
                "G2",
                "unverified",
                "crates/prototype/src 下没有可扫描的 .rs 文件",
                [note("目录缺失或为空: crates/prototype/src")],
            )
        )
    elif hits:
        out.append(
            check(
                "g2.scheduler_window_100ms_literal",
                "G2",
                "open",
                "原型调度窗口 WINDOW_NS 仍硬编码 100 ms（100_000_000 ns）；共 %d 处" % len(hits),
                hits,
            )
        )
    else:
        out.append(
            check(
                "g2.scheduler_window_100ms_literal",
                "G2",
                "clear",
                "crates/prototype/src 下未发现 WINDOW_NS = 100_000_000 的硬编码定义/断言",
                [note("扫描 %d 个 prototype .rs 文件" % scanned)],
            )
        )

    rel = "crates/prototype/src/domains/tasks.rs"
    raw = a.raw(rel)
    if raw is None:
        out.append(check("g2.prototype_capacity_constants", "G2", *_missing(rel, " MAX_GROUPS/MAX_THREADS 固定容量")))
    else:
        code = strip_rust_comments(raw)
        pattern = r"(?m)^[ \t]*(?:pub\s+)?const\s+(MAX_GROUPS|MAX_THREADS)\s*:\s*usize\s*=\s*(\d+)\s*;"
        matches = list(re.finditer(pattern, code))
        hits = [evidence(raw, code, rel, m.start()) for m in matches]
        if hits:
            values = ", ".join("%s=%s" % (m.group(1), m.group(2)) for m in matches)
            out.append(
                check(
                    "g2.prototype_capacity_constants",
                    "G2",
                    "open",
                    "任务域容量仍是旧参考常量（%s）" % values,
                    hits,
                )
            )
        else:
            out.append(
                check(
                    "g2.prototype_capacity_constants",
                    "G2",
                    "clear",
                    "tasks.rs 未发现 MAX_GROUPS/MAX_THREADS 的数字字面量常量",
                    [note("未匹配 MAX_GROUPS/MAX_THREADS = N")],
                )
            )

    rel = "crates/kernel-core/src/control_plane/d02_owner_v0199.rs"
    raw = a.raw(rel)
    if raw is None:
        out.append(check("g2.d02_literal_capacity_constants", "G2", *_missing(rel, " D02 容量/窗口硬编码")))
    else:
        code = strip_rust_comments(raw)
        pattern = (
            r"(?m)^[ \t]*(?:pub(?:\([^)]*\))?\s+)?const\s+"
            r"(MAX_THREADS|MAX_PENDING|WINDOW|GROUPS|MAX_GROUP_THREADS|MAX_RETAINED_RECEIPTS|"
            r"MAX_HISTORY_CALLERS|MAX_RETIRED_TASK_IDENTITIES)"
            r"\s*:[^=\n]+=\s*[^;\n]*\d[^;\n]*;"
        )
        matches = list(re.finditer(pattern, code))
        hits = [evidence(raw, code, rel, m.start()) for m in matches]
        if hits:
            names = sorted({m.group(1) for m in matches})
            out.append(
                check(
                    "g2.d02_literal_capacity_constants",
                    "G2",
                    "open",
                    "D02 owner 仍以数字字面量固定容量/窗口（%s）" % ", ".join(names),
                    hits,
                )
            )
        else:
            out.append(
                check(
                    "g2.d02_literal_capacity_constants",
                    "G2",
                    "clear",
                    "d02_owner_v0199.rs 未发现数字字面量容量/窗口常量",
                    [note("未匹配 MAX_THREADS/WINDOW/GROUPS 等数字常量")],
                )
            )

    # Positive closure marker: the scheduler hot path must consume a bounded
    # profile type.  Scan scheduler.rs and its scheduler/ module files.
    rels = ["crates/prototype/src/domains/tasks/scheduler.rs"]
    rels += [
        p
        for p in iter_rust_files(a.root, "crates/prototype/src/domains/tasks/scheduler")
        if p not in rels
    ]
    hits = []
    scanned = 0
    for rel in rels:
        raw = a.raw(rel)
        if raw is None:
            continue
        scanned += 1
        code = strip_rust_comments(raw)
        hits.extend(
            find_evidence(
                raw,
                code,
                rel,
                r"\b(?:SchedulingProfile|SchedulingBudgetProfile|BudgetProfile)\b",
            )
        )
    if scanned == 0:
        out.append(
            check(
                "g2.scheduler_profile_not_consumed",
                "G2",
                "unverified",
                "找不到 scheduler.rs 或 scheduler/ 模块文件",
                [note("文件缺失: crates/prototype/src/domains/tasks/scheduler.rs")],
            )
        )
    elif hits:
        out.append(
            check(
                "g2.scheduler_profile_not_consumed",
                "G2",
                "clear",
                "scheduler 模块出现 SchedulingProfile/BudgetProfile 类型消费（仍需确认热路径实际读取）",
                hits,
            )
        )
    else:
        out.append(
            check(
                "g2.scheduler_profile_not_consumed",
                "G2",
                "open",
                "scheduler 模块未出现 SchedulingProfile/BudgetProfile 类型，热路径未消费受保护预算 Profile",
                [note("扫描 %d 个 scheduler .rs 文件，0 命中" % scanned)],
            )
        )

    rel = "crates/kernel-core/src/control_plane/d02_owner_v0199.rs"
    raw = a.raw(rel)
    if raw is None:
        out.append(check("g2.d02_profile_not_consumed", "G2", *_missing(rel, " D02 profile 消费")))
    else:
        code = strip_rust_comments(raw)
        hits = find_evidence(
            raw,
            code,
            rel,
            r"\b(?:D02Limits|D02Profile|D02CapacityProfile)\b",
        )
        if hits:
            out.append(
                check(
                    "g2.d02_profile_not_consumed",
                    "G2",
                    "clear",
                    "d02_owner_v0199.rs 出现 D02Limits/D02Profile 类型消费（仍需确认实例由能力/成本准入）",
                    hits,
                )
            )
        else:
            out.append(
                check(
                    "g2.d02_profile_not_consumed",
                    "G2",
                    "open",
                    "d02_owner_v0199.rs 未出现 D02Limits/D02Profile；创建容量尚未由受保护 Profile 驱动",
                    [note("未匹配 D02Limits/D02Profile/D02CapacityProfile")],
                )
            )

    return out


# ---------------------------------------------------------------------------
# G3: completion supply callers and RT exclusion
# ---------------------------------------------------------------------------

COMPLETION_API = (
    "dispatch_with_completion_reserve",
    "confirm_dispatch_stopped",
    "begin_completion",
    "complete_completion",
)


def check_g3(a):
    out = []
    # Locate the model-layer API definitions (evidence only).
    definitions = []
    for rel in iter_rust_files(a.root, "crates/prototype/src"):
        raw = a.raw(rel)
        if raw is None:
            continue
        code = strip_rust_comments(raw)
        for name in COMPLETION_API:
            for match in re.finditer(r"\b(?:pub\s+)?(?:const\s+)?fn\s+" + name + r"\s*\(", code):
                definitions.append(evidence(raw, code, rel, match.start()))
        for match in re.finditer(r"\bstruct\s+CompletionSupply\b", code):
            definitions.append(evidence(raw, code, rel, match.start()))

    rels = iter_rust_files(a.root, PRODUCTION_DIR)
    if not rels:
        out.append(
            check(
                "g3.completion_api_no_kernel_production_caller",
                "G3",
                "unverified",
                "找不到原生生产目录 %s" % PRODUCTION_DIR,
                [note("目录缺失或为空: " + PRODUCTION_DIR)],
            )
        )
    else:
        call_patterns = [
            r"(?:\.|::)\s*(?:dispatch_with_completion_reserve|confirm_dispatch_stopped|begin_completion|complete_completion)\s*\(",
            r"\bCompletionSupply\s*::\s*\w+\s*\(",
        ]
        hits = []
        for rel in rels:
            raw = a.raw(rel)
            if raw is None:
                continue
            code = strip_rust_comments(raw)
            for pattern in call_patterns:
                hits.extend(find_evidence(raw, code, rel, pattern))
        if hits:
            out.append(
                check(
                    "g3.completion_api_no_kernel_production_caller",
                    "G3",
                    "clear",
                    "原生生产目录出现完成供给 API 调用点（%d 处）；仍需核对派发/停止/结算成对调用与原生证据"
                    % len(hits),
                    hits,
                )
            )
        else:
            evidence_list = list(definitions[:8])
            evidence_list.append(
                note(
                    "扫描 %s 下 %d 个 .rs 文件，0 处完成供给 API 调用；定义仅在 crates/prototype 模型层"
                    % (PRODUCTION_DIR, len(rels))
                )
            )
            out.append(
                check(
                    "g3.completion_api_no_kernel_production_caller",
                    "G3",
                    "open",
                    "完成供给 API 只存在于 crates/prototype 模型层/测试，kernel 原生生产路径无调用者",
                    evidence_list,
                )
            )

    rel = "crates/prototype/src/domains/tasks/scheduler.rs"
    raw = a.raw(rel)
    if raw is None:
        out.append(check("g3.completion_realtime_exclusive", "G3", *_missing(rel, " completion/RT 互斥")))
    else:
        code = strip_rust_comments(raw)
        pattern = (
            r"completion_ns\s*!=\s*0\s*&&\s*self\s*\.\s*cpu_has_admitted_realtime\s*\(\s*cpu\s*\)"
            r"\s*\{\s*return\s+Err\(\s*Error::Unsupported\s*\)\s*;?\s*\}"
        )
        hits = find_evidence(raw, code, rel, pattern, re.S)
        if hits:
            out.append(
                check(
                    "g3.completion_realtime_exclusive",
                    "G3",
                    "open",
                    "scheduler.rs 在存在已准入 RT 合同的 CPU 上对 completion 预留返回 Error::Unsupported（GENERAL-only）",
                    hits,
                )
            )
        else:
            out.append(
                check(
                    "g3.completion_realtime_exclusive",
                    "G3",
                    "clear",
                    "scheduler.rs 未发现 completion_ns/已准入 RT 互斥的 Unsupported 分支",
                    [note("未匹配 completion_ns != 0 && cpu_has_admitted_realtime 的 Unsupported 门")],
                )
            )
    return out


# ---------------------------------------------------------------------------
# G4: default build excludes Linux process trial; ENOSYS fallback
# ---------------------------------------------------------------------------


def _ordered(text, *tokens):
    """Check source order within one already comment-stripped function."""
    start = 0
    for token in tokens:
        pos = text.find(token, start)
        if pos < 0:
            return False
        start = pos + len(token)
    return True


def _body(code, name):
    match = function_body(code, name)
    return re.sub(r"\s+", "", match[1]) if match else ""


def _process_routes(a, required, vm_variants):
    """The VM owner must never acquire process authority just to satisfy a scan.

    Check both layers, including clone flag classification, syscall numbers,
    authenticated runtime dispatch and the signed Linux derivation paths.
    This recognizes typed routing only. It cannot establish syscall success.
    """
    if not {"Mmap", "Munmap", "Mprotect", "ReclaimPrivate"} <= set(vm_variants):
        return []
    service = PRODUCTION_DIR + "/signed_business/task_services"
    paths = ["crates/posix/src/process_identity.rs", service + "/native_runtime.rs",
             service + ".rs", service + "/native_runtime/linux_fork.rs",
             service + "/native_runtime/vfork.rs", "crates/kernel-core/src/security/inheritance_matrix.rs"]
    sources = [strip_rust_comments(a.raw(path) or "") for path in paths]
    posix, runtime, services, fork, vfork, inheritance = sources
    block = enum_block(posix, "ProcessCall")
    if not block or not set(required) <= set(re.findall(r"\b(\w+)\s*,", block[1])):
        return []
    decoder = _body(posix, "decode_process_call")
    if "220=>matchclassify_clone(first)?" not in decoder:
        return []
    codes = {"Clone": "CloneClass::Thread", "Fork": "CloneClass::Fork",
             "Vfork": "CloneClass::Vfork", "Execve": "221", "Kill": "129..=131",
             "RtSigaction": "134", "Wait4": "260", "Futex": "98", "Read": "63", "Write": "64"}
    if any(f"{codes[name]}=>ProcessCall::{name}," not in decoder for name in required):
        return []
    call = _body(runtime, "runtime_syscall")
    if not _ordered(call, "!self.runtime_authenticate(captured_root)", "context.esr!=0x5600_0000",
                    "self.runtime_sandbox().allows(nr)", "if!allowed{", "returnSome(",
                    "letoperation=decode_process_call(nr,regs[0]);", "matchoperation{"):
        return []
    routes = {"Clone": "self.runtime_clone(", "Execve": "self.runtime_exec(",
              "Wait4": "self.runtime_wait4(", "Futex": "self.runtime_futex(",
              "Kill": "self.runtime_send_signal(", "RtSigaction": "self.runtime_signal_state(",
              "Fork": "self.runtime_linux_fork(context,false)",
              "Vfork": "matchself.runtime_linux_fork(context,true)"}
    if any(f"Ok(Some(ProcessCall::{name}))=>{target}" not in call
           for name, target in routes.items()):
        return []
    if not _ordered(call, "ProcessCall::Read|ProcessCall::Write",
                    "self.runtime_pipe_io(&regs,call==ProcessCall::Write)", "Ok(None)=>"):
        return []
    derive = _body(fork, "runtime_linux_fork")
    grant = _body(inheritance, "authorize_static_derivation")
    if not (_ordered(derive, "authorize_static_derivation(", "view.jit_allows_exec()",
                     "shared||view.fixed_fork_ready()", ".prepare_linux_fork(",
                     "self.child_context.regs[0]=0", "self.runtime_admit(", "self.runtime_release_child(")
            and "DerivationRelation::Fork=>profile.allows_linux_fork()" in grant
            and "DerivationRelation::Vfork=>profile.allows_linux_vfork()" in grant
            and _ordered(call, "self.runtime_linux_fork(context,true)",
                         "self.runtime.contexts[index].retained=true;", "RunState::Blocked")
            and "self.runtime_return_vfork_pid()" in _body(vfork, "runtime_release_vfork_exit")
            and _ordered(_body(vfork, "runtime_commit_vfork_exec"), "child.mode=Mode::Exec",
                         "self.runtime_return_vfork_pid()")
            and "self.runtime_release_vfork_exit()" in re.sub(r"\s+", "", services)
            and "self.runtime_commit_vfork_exec(" in _body(runtime, "runtime_commit_exec")):
        return []
    if not _ordered(_body(services, "syscall"), "self.native_owner_call(",
                    "self.runtime_syscall(", "cfg(cyxia_linux_process)", "self.linux.syscall("):
        return []
    return [evidence(a.raw(path), code, path, function_body(code, name)[0])
            for path, code, name in zip(paths, sources, (
                "decode_process_call", "runtime_syscall", "syscall", "runtime_linux_fork",
                "runtime_commit_vfork_exec", "authorize_static_derivation"))]


def check_g4(a):
    out = []
    rel = "kernel/Cargo.toml"
    features, error = load_features(a.root, rel)
    if features is None:
        out.append(
            check(
                "g4.default_features_exclude_linux_process_trial",
                "G4",
                "unverified",
                "无法解析 kernel/Cargo.toml 特性表: %s" % error,
                [note(error)],
            )
        )
    else:
        default = features.get("default", [])
        closure = _feature_closure(features, default)
        default_ev = _cargo_evidence(a.root, rel, "default = [")
        trial_ev = _cargo_evidence(a.root, rel, "v0303-linux-process-trial =")
        evidence_list = [x for x in (default_ev, trial_ev) if x]
        evidence_list.append(note("default = %s" % json.dumps(default, ensure_ascii=False)))
        if "v0303-linux-process-trial" in closure:
            out.append(
                check(
                    "g4.default_features_exclude_linux_process_trial",
                    "G4",
                    "clear",
                    "kernel 默认特性闭包包含 v0303-linux-process-trial",
                    evidence_list,
                )
            )
        else:
            out.append(
                check(
                    "g4.default_features_exclude_linux_process_trial",
                    "G4",
                    "open",
                    "kernel 默认特性闭包的传递闭包不包含 v0303-linux-process-trial；Linux 进程支持仍为显式实验特性",
                    evidence_list,
                )
            )

    rel = "crates/kernel-core/src/security/syscall_binding.rs"
    raw = a.raw(rel)
    if raw is None:
        out.append(check("g4.syscall_binding_default_enosys", "G4", *_missing(rel, "默认 Linux ENOSYS 分支")))
    else:
        code = strip_rust_comments(raw)
        pattern = (
            r"#\[\s*cfg\(\s*not\(\s*feature\s*=\s*\"v0303-linux-process-trial\"\s*\)\s*\)\s*\]"
            r"\s*Personality\s*::\s*LinuxAarch64\s*=>\s*Ok\(\s*Dispatch\s*::\s*Return\(\s*-38\s*\)\s*\)\s*,?"
        )
        hits = find_evidence(raw, code, rel, pattern)
        if hits:
            out.append(
                check(
                    "g4.syscall_binding_default_enosys",
                    "G4",
                    "open",
                    "默认未启用 v0303-linux-process-trial 时，LinuxAarch64 人格系统调用在 syscall_binding.rs 返回 -38/ENOSYS",
                    hits,
                )
            )
        else:
            out.append(
                check(
                    "g4.syscall_binding_default_enosys",
                    "G4",
                    "clear",
                    "syscall_binding.rs 未发现 cfg(not(v0303-linux-process-trial)) 的 LinuxAarch64 ENOSYS 分支",
                    [note("未匹配默认 LinuxAarch64 => Dispatch::Return(-38)")],
                )
            )

    rel = "crates/posix/Cargo.toml"
    features, error = load_features(a.root, rel)
    if features is None:
        out.append(
            check(
                "g4.posix_linux_elf_opt_in",
                "G4",
                "unverified",
                "无法解析 crates/posix/Cargo.toml 特性表: %s" % error,
                [note(error)],
            )
        )
    else:
        default = features.get("default", [])
        closure = _feature_closure(features, default)
        evidence_list = [note("default = %s" % json.dumps(default, ensure_ascii=False))]
        default_ev = _cargo_evidence(a.root, rel, "default = [")
        feature_ev = _cargo_evidence(a.root, rel, "linux-elf =")
        evidence_list.extend([x for x in (default_ev, feature_ev) if x])
        if "linux-elf" in closure:
            out.append(
                check(
                    "g4.posix_linux_elf_opt_in",
                    "G4",
                    "clear",
                    "crates/posix 默认特性闭包包含 linux-elf",
                    evidence_list,
                )
            )
        else:
            out.append(
                check(
                    "g4.posix_linux_elf_opt_in",
                    "G4",
                    "open",
                    "crates/posix 默认特性闭包不包含 linux-elf；ELF/PT_INTERP/auxv 加载仍为 opt-in 候选",
                    evidence_list,
                )
            )

    rel = "crates/kernel-core/src/security/linux_vm.rs"
    raw = a.raw(rel)
    if raw is None:
        out.append(check("g4.linux_vm_process_semantics_incomplete", "G4", *_missing(rel, " Linux 进程语义解码集合")))
    else:
        code = strip_rust_comments(raw)
        block = enum_block(code, "Call")
        if block is None:
            out.append(
                check(
                    "g4.linux_vm_process_semantics_incomplete",
                    "G4",
                    "unverified",
                    "linux_vm.rs 中未找到 enum Call，无法确认进程语义覆盖",
                    [note("未匹配 enum Call { ... }")],
                )
            )
        else:
            start, body = block
            variants = sorted(
                {
                    m.group(1)
                    for m in re.finditer(
                        r"(?m)^[ \t]*([A-Z][A-Za-z0-9_]*)[ \t]*(?:[{(,])", body
                    )
                }
            )
            required = [
                "Clone",
                "Fork",
                "Vfork",
                "Execve",
                "Wait4",
                "Kill",
                "RtSigaction",
                "Futex",
                "Read",
                "Write",
            ]
            missing = [name for name in required if name not in variants]
            routes = _process_routes(a, required, variants)
            if routes:
                out.append(
                    check(
                        "g4.linux_vm_process_semantics_incomplete",
                        "G4",
                        "clear",
                        "VM 与受保护进程分层解码。静态双进程运行时分别核验 fork 和 vfork 权限，检查父线程在 exec 或退出时的恢复路径",
                        [evidence(raw, code, rel, start), *routes],
                    )
                )
            elif missing:
                out.append(
                    check(
                        "g4.linux_vm_process_semantics_incomplete",
                        "G4",
                        "open",
                        "linux_vm.rs 的 Call 仅覆盖 %s；缺少进程语义 %s"
                        % (", ".join(variants) or "(none)", ", ".join(missing)),
                        [
                            evidence(raw, code, rel, start),
                            note("required=%s found=%s" % (required, variants)),
                        ],
                    )
                )
            else:
                out.append(
                    check(
                        "g4.linux_vm_process_semantics_incomplete",
                        "G4",
                        "clear",
                        "linux_vm.rs 的 Call 已出现全部所需进程语义变体（仍需原生调用链证据）",
                        [evidence(raw, code, rel, start), note("variants=%s" % variants)],
                    )
                )
    return out


# ---------------------------------------------------------------------------
# G5: recorded CI failures and green closure receipt
# ---------------------------------------------------------------------------


def _walk_public_ci(node, out):
    if isinstance(node, dict):
        for key, value in node.items():
            if key == "public_ci" and isinstance(value, dict):
                out.append(value)
            _walk_public_ci(value, out)
    elif isinstance(node, list):
        for value in node:
            _walk_public_ci(value, out)


def validate_g5_receipt(root: Path):
    """Return (data_or_None, errors, raw_text)."""
    raw = read_text(root, G5_RECEIPT)
    if raw is None:
        return None, ["缺少关闭回执 %s" % G5_RECEIPT], None
    try:
        data = json.loads(raw)
    except Exception as exc:
        return None, ["关闭回执不是合法 JSON: %s" % exc], raw
    errors = []
    if not isinstance(data, dict):
        return None, ["关闭回执顶层必须是对象"], raw
    if data.get("schema") != G5_SCHEMA:
        errors.append("schema 不是 %s" % G5_SCHEMA)
    head = data.get("head")
    if not isinstance(head, str) or re.fullmatch(r"[0-9a-f]{40}", head) is None:
        errors.append("head 必须是 40 位小写十六进制提交号")
    runs = data.get("runs")
    if not isinstance(runs, list):
        errors.append("runs 必须是列表")
        runs = []
    by_workflow = {}
    run_ids = set()
    for entry in runs:
        if not isinstance(entry, dict) or not isinstance(entry.get("workflow"), str):
            errors.append("runs 每项必须是包含 workflow 的对象")
            continue
        workflow = entry["workflow"]
        if workflow in by_workflow:
            errors.append("重复 workflow=%s" % workflow)
        by_workflow[workflow] = entry
        if entry.get("head_sha", head) != head:
            errors.append("workflow=%s head_sha 与回执 head 不一致" % workflow)
        run_id = entry.get("run_id")
        if not isinstance(run_id, int) or isinstance(run_id, bool) or run_id <= 0:
            errors.append("workflow=%s run_id 必须是正整数" % workflow)
            continue
        if run_id in run_ids:
            errors.append("重复 run_id=%d" % run_id)
        run_ids.add(run_id)
        if "url" in entry and entry["url"] != "https://github.com/cyllor/CyxiaOS/actions/runs/%d" % run_id:
            errors.append("workflow=%s url 与项目或 run_id 不一致" % workflow)
    for workflow in REQUIRED_NATIVE_CI:
        entry = by_workflow.get(workflow)
        if entry is None:
            errors.append("runs 缺少 workflow=%s" % workflow)
            continue
        if entry.get("conclusion") != "success":
            errors.append("workflow=%s conclusion 不是 success" % workflow)
    return data, errors, raw


def check_g5(a):
    out = []
    raw = a.raw(CI_LEDGER)
    if raw is None:
        out.append(check("g5.recorded_ci_failures_unsuperseded", "G5", *_missing(CI_LEDGER, " 已记录的原生 CI 结论")))
        failures = []
        found_public_ci = False
    else:
        ledger_ok = True
        try:
            ledger = json.loads(raw)
            public_ci_records = []
            _walk_public_ci(ledger, public_ci_records)
            found_public_ci = bool(public_ci_records)
            failures = []
            for ci in public_ci_records:
                for workflow in REQUIRED_NATIVE_CI:
                    entry = ci.get(workflow)
                    if not isinstance(entry, dict):
                        continue
                    if entry.get("conclusion") != "success":
                        failures.append((workflow, entry))
        except Exception as exc:
            out.append(
                check(
                    "g5.recorded_ci_failures_unsuperseded",
                    "G5",
                    "unverified",
                    "无法解析 CI 账本 %s: %s" % (CI_LEDGER, exc),
                    [note("JSON 解析失败: %s" % exc)],
                )
            )
            failures = []
            found_public_ci = False
            ledger_ok = False

        if ledger_ok and not failures and found_public_ci:
            out.append(
                check(
                    "g5.recorded_ci_failures_unsuperseded",
                    "G5",
                    "clear",
                    "CI 账本的 public_ci 记录未发现 dynamic/linux_process/native_owner 的失败结论",
                    [note("public_ci 记录全部 success")],
                )
            )
        elif ledger_ok and not found_public_ci:
            out.append(
                check(
                    "g5.recorded_ci_failures_unsuperseded",
                    "G5",
                    "unverified",
                    "在 %s 中未找到 public_ci 记录" % CI_LEDGER,
                    [note("未找到键 public_ci")],
                )
            )

    if raw is not None and failures:
        receipt, receipt_errors, _ = validate_g5_receipt(a.root)
        evidence_list = []
        for workflow, entry in failures:
            run = entry.get("run")
            line_ev = None
            for number, line in enumerate(raw.splitlines(), 1):
                if '"run"' in line and str(run) in line:
                    line_ev = {
                        "path": CI_LEDGER,
                        "line": number,
                        "text": line.strip()[:240],
                    }
                    break
            if line_ev:
                evidence_list.append(line_ev)
            evidence_list.append(
                note(
                    "%s: run=%s conclusion=%s classification=%s"
                    % (
                        workflow,
                        run,
                        entry.get("conclusion"),
                        entry.get("classification", ""),
                    )
                )
            )
        failed_ids = {
            entry.get("run") for _, entry in failures if isinstance(entry.get("run"), int)
        }
        green_ids = set()
        if receipt and not receipt_errors:
            green_ids = {
                entry.get("run_id")
                for entry in receipt.get("runs", [])
                if isinstance(entry, dict) and entry.get("conclusion") == "success"
            }
        if receipt_errors:
            summary = "已记录 %d 条原生 CI 失败，且尚无结构有效的新绿关闭回执" % len(failures)
        elif failed_ids & green_ids:
            summary = "关闭回执复用了已记录的失败 run id，不能覆盖旧失败"
        else:
            summary = "已记录的失败结论已被新绿关闭回执的 run id 覆盖"
        if receipt_errors or failed_ids & green_ids:
            out.append(
                check(
                    "g5.recorded_ci_failures_unsuperseded",
                    "G5",
                    "open",
                    summary,
                    evidence_list
                    + [note("receipt_errors=" + "; ".join(receipt_errors or ["reused failed run id"]))],
                )
            )
        else:
            out.append(
                check(
                    "g5.recorded_ci_failures_unsuperseded",
                    "G5",
                    "clear",
                    summary,
                    evidence_list + [note("新绿 run ids: %s" % sorted(green_ids))],
                )
            )

    receipt, receipt_errors, _ = validate_g5_receipt(a.root)
    if receipt_errors:
        evidence_list = [note("期望回执: " + G5_RECEIPT)]
        evidence_list.extend(note(err) for err in receipt_errors)
        out.append(
            check(
                "g5.native_ci_closure_receipt_missing",
                "G5",
                "open",
                "缺少或无效的 G5 原生 CI 关闭回执（%s）" % receipt_errors[0],
                evidence_list,
            )
        )
    else:
        out.append(
            check(
                "g5.native_ci_closure_receipt_missing",
                "G5",
                "clear",
                "存在结构有效的 G5 关闭回执（head=%s）；工具不访问 GitHub，真实性须独立核对" % receipt["head"],
                [{"path": G5_RECEIPT, "line": 1, "text": "%s head=%s" % (G5_SCHEMA, receipt["head"])}],
            )
        )
    return out


# ---------------------------------------------------------------------------
# G6: RT_STRICT selftest gating and missing production path
# ---------------------------------------------------------------------------


def _realtime_routes(a, entry):
    # Keep the historical direct form for standalone snapshots. Splitting
    # trial and production modules must not make a deleted production route
    # look like a fix just because its old cfg pattern disappeared.
    if (re.search(r"\bmod\s+strict\s*;", entry)
            and re.search(r"\bstrict\s*::\s*run\s*\(", entry)):
        return True, True
    def source(name):
        return strip_rust_comments(a.raw(PRODUCTION_DIR + "/" + name + ".rs") or "")

    smp = strip_rust_comments(a.raw("kernel/src/arch/aarch64/smp.rs") or "")
    features, _ = load_features(a.root, "kernel/Cargo.toml")
    default = _feature_closure(features or {}, ["default"])
    if not {"v020-production", "v0303-realtime"} <= default:
        return False, False
    for name in ("realtime", "strict_realtime", "realtime_policy"):
        declaration = re.search(r'#\[cfg\(([^\]]*)\)\]\s*#\[path[^\]]*\]\s*pub\(crate\) mod '
                                + name + r'\s*;', smp)
        if not declaration or not re.search(
                r'all\(feature\s*=\s*"v020-production",\s*feature\s*=\s*"v0303-realtime"\)',
                declaration[1]):
            return False, False
    strict = source("strict_realtime")
    policy = source("realtime_policy")
    select = _body(policy, "select")
    eligible = ("use super::realtime_policy as policy;" in entry
                and "strict-selftest" not in strict + policy
                and _ordered(_body(strict, "install"), "ok_or(Fault::Unqualified)?", "Domain::open(")
                and _ordered(_body(strict, "open"), "live.ok_or(", "qualification.ok_or(",
                             "live.supply!=Supply::Direct", "production::admit(")
                and "drive_serial(" in _body(strict, "step")
                and _ordered(_body(strict, "drive_serial"), "schedule.dispatch(", "executor.enter(",
                             "ExecutionTime::measure(", "schedule.settle_checked("))
    selected = (eligible and _ordered(
        select, "Request::Serial(boot)=>returnstrict_realtime::install(boot).map(Admitted::Serial)",
        "Request::Catalog(root)=>root", "root.roster.config_digest()", ".contract_for(",
        "root.linux", "Err(Fault::Unsupported)", "Ok(Admitted::Soft(contract))")
        and _ordered(_body(source("signed_business"), "prepare"),
                     "crate::smp::realtime::policy::", "policy::select::", "Request::Catalog(root)",
                     "Admitted::General=>None", "Admitted::Soft(contract)=>Some(contract)",
                     "Admitted::Serial(_)=>returnErr(Error::Denied)"))
    return eligible, selected


def check_g6(a):
    out = []
    rel = "kernel/src/arch/aarch64/smp/realtime.rs"
    raw = a.raw(rel)
    if raw is None:
        out.append(check("g6.strict_selftest_cfg_gate", "G6", *_missing(rel, " RT_STRICT selftest 门控")))
        out.append(check("g6.soft_path_is_default", "G6", *_missing(rel, " 默认软实时分支")))
    else:
        code = strip_rust_comments(raw)
        gate_patterns = [
            r"#\[\s*cfg\(\s*feature\s*=\s*\"v0303-realtime-strict-selftest\"\s*\)\s*\]"
            r"\s*(?:#\[[^\]]*\]\s*)*mod\s+strict\b",
            r"#\[\s*cfg\(\s*feature\s*=\s*\"v0303-realtime-strict-selftest\"\s*\)\s*\]"
            r"\s*strict\s*::\s*run\s*\(",
        ]
        hits = []
        for pattern in gate_patterns:
            hits.extend(find_evidence(raw, code, rel, pattern))
        eligible, selected = _realtime_routes(a, code)
        if not eligible:
            hits.append(note("未确认默认生产构建中的严格准入、派发与结算链"))
        if hits:
            out.append(
                check(
                    "g6.strict_selftest_cfg_gate",
                    "G6",
                    "open",
                    "RT_STRICT 入口仍受自测限制，或默认生产准入与执行路径不完整",
                    hits,
                )
            )
        else:
            out.append(
                check(
                    "g6.strict_selftest_cfg_gate",
                    "G6",
                    "clear",
                    "realtime.rs 未发现 v0303-realtime-strict-selftest 对 strict 模块/入口的编译门控（仍需确认生产准入接线）",
                    [note("未匹配 strict-selftest 的 cfg(feature) 门")],
                )
            )

        not_pattern = (
            r"#\[\s*cfg\(\s*not\(\s*feature\s*=\s*\"v0303-realtime-strict-selftest\"\s*\)\s*\)\s*\]"
        )
        not_hits = find_evidence(raw, code, rel, not_pattern)
        if not selected:
            not_hits.append(note("未确认签名目录和直接供给的选择路径，或缺少拒绝分支"))
        if not_hits:
            out.append(
                check(
                    "g6.soft_path_is_default",
                    "G6",
                    "open",
                    "缺少受保护的调度模式选择，或自测开关仍隐式选择软实时",
                    not_hits,
                )
            )
        else:
            out.append(
                check(
                    "g6.soft_path_is_default",
                    "G6",
                    "clear",
                    "realtime.rs 未发现 cfg(not(v0303-realtime-strict-selftest)) 默认软实时分支",
                    [note("未匹配 strict-selftest 的 cfg(not) 门")],
                )
            )

    rels = iter_rust_files(a.root, PRODUCTION_DIR)
    if not rels:
        out.append(
            check(
                "g6.rt_strict_production_caller_absent",
                "G6",
                "unverified",
                "找不到原生生产目录 %s" % PRODUCTION_DIR,
                [note("目录缺失或为空: " + PRODUCTION_DIR)],
            )
        )
    else:
        pattern = (
            r"\bMode\s*::\s*Production\b|\bStrictProduction\b|\bStrictProductionApproval\b"
            r"|\bstrict\s*::\s*production\b|\bproduction\s*::\s*(?:verify|admit)\b"
        )
        hits = []
        for rel in rels:
            raw = a.raw(rel)
            if raw is None:
                continue
            code = strip_rust_comments(raw)
            hits.extend(find_evidence(raw, code, rel, pattern))
        if hits:
            out.append(
                check(
                    "g6.rt_strict_production_caller_absent",
                    "G6",
                    "clear",
                    "原生生产目录出现 RT_STRICT 生产准入符号（Mode::Production / strict production），仍需核对原生调度与实体证据",
                    hits,
                )
            )
        else:
            out.append(
                check(
                    "g6.rt_strict_production_caller_absent",
                    "G6",
                    "open",
                    "原生生产目录 %s 下未发现 RT_STRICT 生产准入/调用路径（%d 个 .rs，0 命中）"
                    % (PRODUCTION_DIR, len(rels)),
                    [note("未发现 Mode::Production / StrictProduction / strict::production 等生产接线")],
                )
            )
    return out


# ---------------------------------------------------------------------------
# G7: migration / hotplug / sparse topology
# ---------------------------------------------------------------------------


def check_g7(a):
    out = []
    rels = iter_rust_files(a.root, PRODUCTION_DIR)
    if not rels:
        out.append(
            check(
                "g7.no_production_relocation_calls",
                "G7",
                "unverified",
                "找不到原生生产目录 %s" % PRODUCTION_DIR,
                [note("目录缺失或为空: " + PRODUCTION_DIR)],
            )
        )
    else:
        pattern = r"\.\s*(relocate|recover_cpu|bind_affinity)\s*\("
        hits = []
        exchanges = []
        for rel in rels:
            raw = a.raw(rel)
            if raw is None:
                continue
            code = strip_rust_comments(raw)
            hits.extend(find_evidence(raw, code, rel, pattern))
            exchanges.extend(find_evidence(raw, code, rel, r"\.\s*exchange_runnable\s*\("))
        if hits:
            out.append(
                check(
                    "g7.no_production_relocation_calls",
                    "G7",
                    "clear",
                    "原生生产目录出现 relocate/recover_cpu/bind_affinity 调用点（%d 处）；仍需确认受保护交接协议与热插拔证据"
                    % len(hits),
                    hits,
                )
            )
        else:
            out.append(
                check(
                    "g7.no_production_relocation_calls",
                    "G7",
                    "open",
                    ("生产路径已调用 exchange_runnable，仍需验证单向迁移、CPU 恢复和热插拔"
                     if exchanges else "原生生产目录下未发现 .relocate(/.recover_cpu(/.bind_affinity( 调用（扫描 %d 个 .rs）"
                     % len(rels)),
                    exchanges or [note("未发现任务交换、单向迁移、CPU 恢复或亲和绑定调用")],
                )
            )

    rel = "crates/kernel-core/src/security/memory.rs"
    raw = a.raw(rel)
    if raw is None:
        out.append(check("g7.max_cpus_fixed_four", "G7", *_missing(rel, " MAX_CPUS=4 固定拓扑")))
    else:
        code = strip_rust_comments(raw)
        pattern = r"(?m)^[ \t]*(?:pub\s+)?const\s+MAX_CPUS\s*:\s*u8\s*=\s*4\s*;"
        hits = find_evidence(raw, code, rel, pattern)
        if hits:
            out.append(
                check(
                    "g7.max_cpus_fixed_four",
                    "G7",
                    "open",
                    "crates/kernel-core/src/security/memory.rs 仍固定 MAX_CPUS = 4（参考四核拓扑）",
                    hits,
                )
            )
        else:
            out.append(
                check(
                    "g7.max_cpus_fixed_four",
                    "G7",
                    "clear",
                    "memory.rs 未发现 MAX_CPUS: u8 = 4 的字面量固定",
                    [note("未匹配 const MAX_CPUS: u8 = 4;")],
                )
            )
    return out


# ---------------------------------------------------------------------------
# G8: D02 policy not dispatched; D01 single fixed group
# ---------------------------------------------------------------------------


def check_g8(a):
    out = []
    rel = "kernel/src/arch/aarch64/production/signed_control/native.rs"
    raw = a.raw(rel)
    if raw is None:
        out.append(check("g8.signed_control_single_domain", "G8", *_missing(rel, "签名控制域常量")))
    else:
        code = strip_rust_comments(raw)
        pattern = r"(?m)^[ \t]*(?:pub(?:\([^)]*\))?\s+)?const\s+DOMAIN\s*:\s*u16\s*=\s*1\s*;"
        hits = find_evidence(raw, code, rel, pattern)
        if hits:
            out.append(
                check(
                    "g8.signed_control_single_domain",
                    "G8",
                    "open",
                    "signed_control::native 仍声明 const DOMAIN: u16 = 1（签名控制只服务 D01）",
                    hits,
                )
            )
        else:
            out.append(
                check(
                    "g8.signed_control_single_domain",
                    "G8",
                    "clear",
                    "signed_control::native 未发现 const DOMAIN: u16 = 1 的单域常量",
                    [note("未匹配 const DOMAIN: u16 = 1;")],
                )
            )

    rel = "kernel/src/arch/aarch64/production/signed_control"
    rels = iter_rust_files(a.root, rel)
    if not rels:
        out.append(
            check(
                "g8.d02_apply_not_dispatched",
                "G8",
                "unverified",
                "找不到签名控制目录 %s" % rel,
                [note("目录缺失或为空: " + rel)],
            )
        )
    else:
        pattern = r"\bsigned_d02\s*::|\bDOMAIN2\b|\bDOMAIN_2\b|\bdomain\s*==\s*2\b"
        hits = []
        for rel_one in rels:
            raw_one = a.raw(rel_one)
            if raw_one is None:
                continue
            code_one = strip_rust_comments(raw_one)
            hits.extend(find_evidence(raw_one, code_one, rel_one, pattern))
        if hits:
            out.append(
                check(
                    "g8.d02_apply_not_dispatched",
                    "G8",
                    "clear",
                    "签名控制目录出现 signed_d02/DOMAIN2 分发点（%d 处）；仍需核对实际 D02 accept/verify_report 回执路径"
                    % len(hits),
                    hits,
                )
            )
        else:
            out.append(
                check(
                    "g8.d02_apply_not_dispatched",
                    "G8",
                    "open",
                    "signed_control 目录未发现 signed_d02/DOMAIN2 分发；APPLY 仅调用 signed_d01::apply",
                    [note("扫描 %d 个 signed_control .rs 文件，0 处 D02 分发" % len(rels))],
                )
            )

    rel = "kernel/src/arch/aarch64/production/signed_d01.rs"
    raw = a.raw(rel)
    if raw is None:
        out.append(check("g8.d01_single_group_target", "G8", *_missing(rel, " D01 多组目标")))
    else:
        code = strip_rust_comments(raw)
        found = function_body(code, "target")
        if found is None:
            out.append(
                check(
                    "g8.d01_single_group_target",
                    "G8",
                    "unverified",
                    "signed_d01.rs 中未找到 fn target，无法确认 D01 目标是否仍为单固定组",
                    [note("未匹配 fn target")],
                )
            )
        else:
            start, body = found
            match = re.search(r"\bBUSINESS_THREAD_ID_BASE\b|\bdomain\s*:\s*1\b", body)
            if match:
                out.append(
                    check(
                        "g8.d01_single_group_target",
                        "G8",
                        "open",
                        "signed_d01::target 仍固定单一 BUSINESS_THREAD_ID_BASE 业务组与 domain: 1",
                        [evidence(raw, code, rel, start + match.start())],
                    )
                )
            else:
                out.append(
                    check(
                        "g8.d01_single_group_target",
                        "G8",
                        "clear",
                        "signed_d01::target 未发现 BUSINESS_THREAD_ID_BASE / domain: 1 单组固定",
                        [note("target 函数体内未匹配单组固定目标")],
                    )
                )
    return out


# ---------------------------------------------------------------------------
# Runner
# ---------------------------------------------------------------------------

RULES = {
    "G1": check_g1,
    "G2": check_g2,
    "G3": check_g3,
    "G4": check_g4,
    "G5": check_g5,
    "G6": check_g6,
    "G7": check_g7,
    "G8": check_g8,
}


class Audit:
    def __init__(self, root: Path):
        self.root = root
        self._raw_cache = {}

    def raw(self, rel: str):
        if rel not in self._raw_cache:
            self._raw_cache[rel] = read_text(self.root, rel)
        return self._raw_cache[rel]


def run_audit(root: Path):
    audit = Audit(root)
    gaps = []
    checks_open = 0
    checks_clear = 0
    checks_unverified = 0
    for gap_id, severity, title, anchor in GAP_SPECS:
        checks = RULES[gap_id](audit)
        for item in checks:
            if item["status"] == "open":
                checks_open += 1
            elif item["status"] == "clear":
                checks_clear += 1
            else:
                checks_unverified += 1
        statuses = {item["status"] for item in checks}
        if "open" in statuses:
            status = "OPEN"
        elif "unverified" in statuses:
            status = "UNVERIFIED"
        else:
            status = "STATIC_CLEAR"
        gaps.append(
            {
                "id": gap_id,
                "severity": severity,
                "title": title,
                "status": status,
                "checks": checks,
            }
        )

    design_raw = read_text(root, DESIGN_PATH)
    anchors = []
    anchors_missing = 0
    for gap_id, _, _, phrase in GAP_SPECS:
        record = {"gap": gap_id, "path": DESIGN_PATH, "phrase": phrase, "found": False, "line": None}
        if design_raw is not None:
            index = design_raw.find(phrase)
            if index >= 0:
                record["found"] = True
                record["line"] = design_raw.count("\n", 0, index) + 1
        if not record["found"]:
            anchors_missing += 1
        anchors.append(record)

    open_gaps = [gap["id"] for gap in gaps if gap["status"] == "OPEN"]
    unverified_gaps = [gap["id"] for gap in gaps if gap["status"] == "UNVERIFIED"]
    static_clear_gaps = [gap["id"] for gap in gaps if gap["status"] == "STATIC_CLEAR"]

    result = {
        "schema": SCHEMA,
        "tool": "tools/check_f02_gap_regressions.py",
        "register": REGISTER_PATH,
        "root": str(root),
        "advisory": ADVISORY,
        "summary": {
            "gaps_total": len(gaps),
            "gaps_open": len(open_gaps),
            "gaps_unverified": len(unverified_gaps),
            "gaps_static_clear": len(static_clear_gaps),
            "open_gaps": open_gaps,
            "unverified_gaps": unverified_gaps,
            "static_clear_gaps": static_clear_gaps,
            "checks_total": checks_open + checks_clear + checks_unverified,
            "checks_open": checks_open,
            "checks_clear": checks_clear,
            "checks_unverified": checks_unverified,
            "design_anchors_total": len(anchors),
            "design_anchors_found": len(anchors) - anchors_missing,
            "design_anchors_missing": anchors_missing,
        },
        "gaps": gaps,
        "design_anchors": anchors,
    }
    return result


def strict_failed(result) -> bool:
    if result["summary"]["open_gaps"] or result["summary"]["unverified_gaps"]:
        return True
    if result["summary"]["design_anchors_missing"]:
        return True
    return False


def format_text(result, verbose: bool = False) -> str:
    summary = result["summary"]
    order = {gap_id: index for index, gap_id in enumerate(GAP_IDS)}
    lines = []
    lines.append("CyxiaOS F02 gap regression report (static, read-only)")
    lines.append("root: " + result["root"])
    lines.append("register: " + result["register"])
    lines.append("")
    lines.append("ADVISORY: " + result["advisory"])
    lines.append("")
    for gap in result["gaps"]:
        checks = gap["checks"]
        open_checks = [c for c in checks if c["status"] == "open"]
        unverified = [c for c in checks if c["status"] == "unverified"]
        lines.append(
            "%s [%s] [%s] %s (%d open / %d clear / %d unverified)"
            % (
                gap["id"],
                gap["status"],
                gap["severity"],
                gap["title"],
                len(open_checks),
                sum(1 for c in checks if c["status"] == "clear"),
                len(unverified),
            )
        )
        for item in checks:
            if not verbose and item["status"] == "clear":
                continue
            lines.append(
                "  - %s %s: %s" % (item["status"].upper(), item["id"], item["summary"])
            )
            for ev in item["evidence"]:
                if "path" in ev:
                    lines.append("      %s:%s: %s" % (ev["path"], ev["line"], ev["text"]))
                else:
                    lines.append("      " + ev.get("note", ""))
        lines.append("")

    anchors = result["design_anchors"]
    missing = [a for a in anchors if not a["found"]]
    lines.append(
        "Design anchors (F02): %d/%d found"
        % (summary["design_anchors_found"], summary["design_anchors_total"])
    )
    for anchor in missing:
        lines.append("  - MISSING %s: %r" % (anchor["gap"], anchor["phrase"]))
    lines.append("")
    lines.append(
        "SUMMARY: gaps OPEN=%d UNVERIFIED=%d STATIC_CLEAR=%d; checks OPEN=%d CLEAR=%d UNVERIFIED=%d; anchors missing=%d"
        % (
            summary["gaps_open"],
            summary["gaps_unverified"],
            summary["gaps_static_clear"],
            summary["checks_open"],
            summary["checks_clear"],
            summary["checks_unverified"],
            summary["design_anchors_missing"],
        )
    )
    lines.append(
        "NOTE: STATIC_CLEAR is not closure evidence; verify the gap register and native evidence."
    )
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(
        description=(
            "Static, read-only F02 G1-G8 gap drift check for CyxiaOS V0.30.3. "
            "Report mode exits 0 even when gaps remain; --strict exits 1 while gaps "
            "remain, inputs are unverified, or design anchors are missing."
        )
    )
    parser.add_argument("--json", action="store_true", help="emit machine-readable JSON")
    parser.add_argument(
        "--strict",
        action="store_true",
        help="exit 1 while any gap is OPEN/UNVERIFIED or a design anchor is missing",
    )
    parser.add_argument(
        "--root",
        default=None,
        help="checkout or fixture root (default: parent of this script's directory)",
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="text report: also print checks whose status is clear",
    )
    args = parser.parse_args(argv)

    if args.root is not None:
        root = Path(args.root).expanduser()
    else:
        root = Path(__file__).resolve().parent.parent
    try:
        root = root.resolve()
    except OSError:
        pass
    if not root.is_dir():
        print("error: scan root is not a directory: %s" % root, file=sys.stderr)
        return 2

    result = run_audit(root)
    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        print(format_text(result, verbose=args.verbose))

    failed = strict_failed(result)
    if args.strict and failed:
        return 1
    if not args.json and not args.strict:
        print("MODE: report-only (exit 0); use --strict to fail while gaps remain.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
