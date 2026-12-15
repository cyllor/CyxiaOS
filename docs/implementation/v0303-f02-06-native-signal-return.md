# F02-06: native AArch64 signal return and bounded syscall restart

Date: 2026-12-14 (Asia/Shanghai). Review input: CyxiaOS F02 CyxReview at
`4cbf7c5a946ab036a4cd0b1545e7dace2f9e500d` (finding F02-06). Implementation
starts from the F02-04 telemetry change `e5afe97011aebb825952f2d023cccb3b6c288396`.
This closes a concrete native implementation step. It does **not** close the
full LA-T04 / RF-T01 / RF-T07 / LA-T09 or Linux L2 acceptance packages.

## Problem and resulting behavior

The former native `rt_sigaction` path required an application SA_RESTORER and
explicitly rejected SA_RESTART. The existing trampoline module was an isolated
semantic candidate: no real ELF page or native root mapping made its fallback
address executable. Native delivery assigned x30 directly from action.restorer.

The native owner now installs a one-page AArch64 ET_DYN vDSO, publishes its ELF
header through AT_SYSINFO_EHDR, accepts an action without SA_RESTORER only after
checking the actual owner root's RX leaf, and returns through the mapped
`__kernel_rt_sigreturn@@LINUX_2.6.39`. An explicit application restorer remains
valid. Ordinary POSIX decoding still requires a restorer unless the caller uses
the explicit mapping-aware API; x86-64 behavior is unchanged.

SA_RESTART is admitted. The decision to restart is made when constructing the
actual user signal frame, after the original native wait has completed with
EINTR and no effect. A bounded protected register receipt preserves the original
six arguments, syscall number, post-SVC PC and SP. The saved frame rewinds the
AArch64 PC by four bytes only for an eligible syscall and a matching interrupted
context. The real rt_sigreturn restores that frame; the subsequent SVC is
processed by the normal authenticated dispatcher.

## Original owners and immutable mapping

- Fixed roots add one data page to their existing permanent Backing. The CPU0
  staging owner copies the constant ELF while unpublished RW/NX, calls the
  existing `sync_code`, and uses the existing `install_page` alias transition
  before exposing the user RX leaf. Root tables still have exactly five
  purpose-bound pages. The Backing size assertion accounts for helper data
  separately, and the linker arena inventory continues to own physical pages.
- Managed roots add one page to their existing RootDataCharge: 16 image pages,
  eight stack pages and one helper page, plus the same five root-table pages.
  The existing frame ledger, root pin, mapping reference, alias removal,
  bounded preparation and actual retirement loop cover that page. No allocator,
  page-table authority, root identity or settlement path is duplicated.
- The helper VA is the trusted root image base plus 65536, inside the original
  image L3 span. Placement reserves all 69632 bytes. The exact mapped symbol is
  at ELF offset 1024. `Space::fragment` permits reads and rejects writes through
  the same physical-page/PTE checks. Fixed and managed helper lookup checks an
  exact RX descriptor; the managed path additionally checks canonical frame
  generation, registry pin and zero writable alias through its normal walker.
- The ELF has one RX PT_LOAD, a read-only PT_DYNAMIC, SysV hash, one exported
  function, symbol version and section metadata. It has no relocations or
  time symbols. The ABI instructions are exactly `mov x8,#139; svc #0`.
  Dynamic applications retain their ordinary time-syscall fallback.
- Static initial stacks, bounded native argv stacks and the dynamic initial
  stack all carry the same root helper's ELF base in auxv. Exec resets the
  restart register receipt and signal actions while retaining the root's
  immutable helper. Fork/clone obtain the helper through the existing root
  construction or shared address space; helper data is never made writable
  during image/stack copying.

The raw offset-zero helper API in `vdso_trampoline` remains an explicitly
separate semantic model. Production ELF symbol lookup uses the emitted image's
CODE_OFFSET. Its private HandlerState candidate is not connected to native
execution. Real native frames remain in validated user memory, so nesting and
siglongjmp do not accumulate a private kernel frame chain.

## Restart and completion boundaries

| Native path | Behavior after a caught signal |
| --- | --- |
| Blocking pipe read/write, no bytes consumed or written, original lease released | Re-enter with the original arguments only when SA_RESTART is set |
| Untimed FUTEX_WAIT / FUTEX_WAIT_BITSET, including PRIVATE | Same original register restart after the original enrollment terminates |
| wait4, child not reaped, interrupted original enrollment | Same bounded restart; no second child/creation transaction |
| Successful or partial read/write, committed read awaiting copy-out, release still pending | Complete or retain the original operation; never turn it into a restart |
| Timed futex after a caught handler | EINTR; no relative-deadline replay or fabricated restart-block support |
| epoll/ppoll, sleep, unsupported adapters | No new restart admission; existing completion/error semantics apply |
| FILE/IPC UNKNOWN, accepted native RPC, retained VM effects | Stay with the original request and completion owner; no new key or replay receipt |

Cancellation still uses the original wait/pipe owner. A pending handler before
first enrollment is handled by that same cancellation transition. Delivery
cannot publish a handler frame while a wait or pipe operation remains owned.
The register receipt is created only after wait, pipe and IPC adapter custody
have finished; it is consumed only after the whole signal frame and mask state
are published. Busy frame copy leaves context and receipt intact for the next
existing charged continuation. Exit, exec and thread-slot reuse clear it at
their existing lifecycle boundaries.

A descriptor closed/reused before cancellation cannot redirect the retained
pipe lease. After a handler and successful sigreturn, a restarted syscall does
its normal fresh FD lookup, matching the existing desktop signal path. Partial
results, EFAULT after consumed input, and UNKNOWN never reach that replay
transition. Disposition changes to ignored allow an otherwise eligible
no-effect wait to resume without manufacturing a handler.

Resource bounds: one 72-byte register record, 80 bytes for Option per native
context on the tested 64-bit layout; current fixed profile has two contexts and
arena has three. Runtime METADATA_BYTES continues to use actual size_of<State>.
There is one extra 4096-byte physical helper per fixed Backing (four permanent
Backings in this configuration), and one paid helper data page per managed
root. This is storage accounting, not a throughput/latency or worst-case bound.

## Validation and evidence

Evidence is retained under `evidence/f02-06-20261214/`; raw text logs are gzip
wrapped without changing their original bytes. The manifest binds the reviewed
source files, commands, input catalogs, toolchain, evidence hashes and scope.

- Behavioral RED on the old actual dispatcher: the two new sigaction cases
  fail with -EINVAL (no SA_RESTORER) and -EOPNOTSUPP (SA_RESTART), while the eight
  prior sigreturn cases still pass.
- Actual source/real POSIX host tests cover pipe cancellation and old-lease
  release, partial read/write, FD reuse, timed/untimed futex, pending-before-wait,
  busy frame retry, nested alternate stacks, ignored disposition and exit
  cleanup. Negative controls remove the frame rewind, bypass original-custody
  checks, or clear the receipt before frame publication; each must fail.
- Existing actual wait/mask/sigreturn, process lifecycle, wait4 custody, fork
  drain, dynamic exit boundary, stack route and managed-root fence regressions
  are run with the new metadata and original owners. The old poll/epoll tests
  now also install SA_RESTART and still verify EINTR with exact mask restoration.
- Independent readelf and consumer-side dynamic symbol/version lookup inspect
  the exact compiled IMAGE constant, including RX-only load and frozen code.
  Actual fixed Space lookup tests reject NX, writable, wrong-physical-page and
  disconnected-root helpers. The dynamic stack test checks AT_SYSINFO_EHDR.
- The original native runtime-thread guest fixture selects no application
  restorer in either ordinary/alternate-stack round, admits SA_RESTART and
  keeps its original integer/FPSIMD, mask, exact-SP, clone, futex and exec checks.
  Its compiled action stores are independently bound and mutation checked.
- AArch64 target checks cover `v0303-group-parallel-trial`, the dynamic channel
  combination and `v0303-group-arena-trial`, with explicit PUBLIC signed input
  catalogs and CYXIA_CONTROL_PLANE=off. They are compile evidence only.

Native runtime-thread execution: **two real guest attempts, both FAIL before
Linux workload observation; vDSO application execution is NOT_REACHED**.
The clean source checkpoint is `7089bc6302ac7e68fc1521049cd94b3ddb82ce51`.
Unsigned and signed ELF builds pass; the exact same signed kernel/fixture was
used for one independent guest retry. Both captures preserve all failures:

| Attempt | Resident recovery CPU | Frozen budget | Linux report | UART |
| --- | --- | --- | --- | --- |
| Full source-bound native CI run | 9,573,582 ns | 8,000,000 ns | All zero | 27 frames; lost/corrupt/pending = 0 |
| One same-ELF guest retry | 17,073,175 ns | 8,000,000 ns | All zero | 29 frames; lost/corrupt/pending = 0 |

Both stop at `V020_SIGNED_RESIDENT_OVERRUN` and `SECURE_DEGRADED`. No budget,
admission or judge threshold was loosened; there was no third attempt. These
observations establish an unmet startup gate, not a signal-path verdict or a
new causal claim about the overrun. The source bundle, complete raw guest/QMP/
UART/PMU traces and disks, signed ELF/fixture, tool identities and per-member
hashes are in `native-source.bundle`, `native-captures.tar.gz` and
`native-capture-manifest.json`. The bundle retains the clean checkpoint with
review baseline `4cbf7c5a` as its prerequisite. The final amendment adds only
these evidence/documents; every captured crate/kernel/tool/test file is checked
byte-for-byte against the checkpoint. Native compile-only checks also bind
that checkpoint and pass for all three listed feature combinations.

Final host results are 30 Python methods (including 12 actual restart cases,
10 actual sigreturn cases and the negative controls) and 37 POSIX signal tests.
The initial extraction-harness integration failure is retained separately;
the final complete run passes. Host restart tests do not become guest restart,
cancellation timing, unwinder or production acceptance evidence.

## Remaining acceptance work

The original frozen libc/libgcc/libunwind combinations, application cancellation
and unwind across a vDSO frame, a guest interrupted-restart/partial-I/O matrix,
managed-root vDSO guest execution, and workload/performance measurements remain
separate acceptance work. No .eh_frame unwinder integration or time-vDSO fast
path is claimed. Restart-block semantics (including uncaught/stop-continuation
edges for timed operations) and other native syscall adapters remain outside
this admitted restart subset. Exact instruction bytes alone do not prove a
particular libc/unwinder combination.

Existing capability/profile gates are not promoted. There is no CPU layout,
PMU settlement, budget-window or D02 owner change in this item. Source-binding
JSON is refreshed by the integrating parent after this item is cherry-picked;
REFERENCE_SOURCES includes both new modules and the consumed trampoline helper.

## 与 F02-05 环境快照的组合验证

组合分支将新的 auxv 两个字保留在 `runtime_argument_geometry` 的事前容量校验中，由 `runtime_environment_stack` 在真实 envp 之后发布 `AT_SYSINFO_EHDR`。因此未恢复原先写字符串后才检查栈容量的顺序。环境 harness 同时逐字检查 vDSO 指针和其后的 AT_NULL，汇编夹具保留 F02-05 的重复键/空字符串环境检查。

首次组合执行 181 个 Python 方法，180 个通过；1 个环境 harness 编译失败（新增断言误用了 `owner`，该测试 seam 名为 `space`），另有 signal fixture class 因命令 PATH 未包含现有 clang/ld.lld 而无法初始化。修正测试字段并指定已有固定 Clang 后，这两模块的 5 个方法全部通过；两批共验证 **185 个不重复测试方法**。首次与纠正日志均保留。除此之外没有为组合结果改变生产代码或判定阈值。组合源码的 signed `v0303-group-parallel-trial` AArch64 release check 通过；未另跑组合 Guest，原两次启动失败继续有效。


## 集成后 CI 格式修正

远端 `7cb26fcc` 的 Chromium foundation job `151793557822` 在 `cargo fmt --all -- --check` 拒绝 `signal.rs` 的模块顺序和新增函数换行。本次仅按固定 Rust 1.95.0 的 rustfmt 规范化并刷新精确源码绑定；原行为与验收边界不变。完整 workspace 格式检查通过，9 个绑定检查通过。原生 owner host-contract 的 `interrupted_syscall` 夹具遗漏已在独立 F02-03 集成提交 `aab2b912` 修正。记录见 [ci-format-followup.json](evidence/f02-06-20261214/ci-format-followup.json)。
