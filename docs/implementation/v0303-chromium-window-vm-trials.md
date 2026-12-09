# V0.30.3 Chromium 移植第八批：目标窗口诊断与浏览器 VM 试验

日期：2026-12-09（登记）。设计基线：V0.30.3 浏览器源码移植修订 0.2。实现提交：`249c74e7efde54ec17d6259eb272f36e11affcf7`（r8）与 `04b7abe743b2bd1859a1c3554383594822320dd1`（compile-receipt 准入修复）。首次登记基线：`0152c8ac5182c526ae0bd000dc6faee253bedbbf`（tree `edb7958e9438326758965307f7913909dae95eed`）；WP-09 中间重绑基线：v0303 主线 tip `d987a566`（已合入 WP-01/02/04/06/07/10）上的 WP-09 合并提交 `4efa0d386da40e8aaf2853ba876a1c72e704b51c`（tree `083683d188a0e77c1c2f41cffbce7d29a28b0644`）。**最终集成重绑（末尾串行点，已执行）**：WP-03/05/08/09 全部合入主线（`03f735e9`）后，最终集成完成 WP-08/WP-10 消费端接口对齐（`bbe6c606`）与末尾综合摘要重绑（`52a53d87bc83c2cd75962e4dac69bfb178d3cf7b`，tree `e398c7e7183d1ea13e617ad663ab18988f2040bb`），并在该精确 tip 重跑 r8/r9 矩阵、重建 validation.json/raw-evidence；下文中间基线 `4efa0d38` 的结果已被本次最终重绑取代（历史见 git）。

两个实现提交的信息明示 "Documentation and generated evidence are excluded"。本篇与 [r9 退休记录](v0303-chromium-asid-retirement.md) 是 [缺口登记册](v0303-chromium-gap-register.md) SG-2 要求的补登记：在集成 tip 重跑宿主/QEMU 矩阵，并把 validation.json/raw-evidence 绑定到精确 commit/tree。本批接续[第七批窗口维护](v0303-chromium-window-maintenance.md)，交付四件候选机制与一套目标侧诊断证据：

1. 隔离无签名窗口夹具：8 个场景 × 1/4 CPU，共 16 次 QEMU 运行，`proof_class=RUNTIME_QEMU`；
2. 浏览器 VA 布局 trial v1（12 区、512 GiB 全覆盖、256 GiB V8 预留）；
3. 真实原生 VM owner 的四维有界准入预算；
4. Linux 匿名 VM 候选语义与内部试验接线（生产 AbiBinding 的 Linux 分支仍返回 `-ENOSYS`）。

完整 V8/Chromium 目标构建、Linux 包准入与浏览器运行仍为 `NOT_RUN`。本批不新增 syscall 号、物理分配权威或第二账本；默认构建闭包不变，全部新路径 opt-in feature-gated。正式门 G0 REVIEW_PENDING、G1 NOT_READY、G2/G3/G4-QEMU/G5-ARCH NOT_RUN 保持原值。

## 1. 目标侧窗口诊断夹具

[window_selftest.rs](../../kernel/src/arch/aarch64/window_selftest.rs) 与 [window_selftest.S](../../kernel/src/arch/aarch64/window_selftest.S) 在隔离无签名 resident profile 中运行真实的闭合维护例程。`v0303-window-selftest` 及七个场景 feature 互斥（编译期断言至多选一）；任何生产准入 cfg（startup catalog、business/file-owner package）、diagnostic、KASLR、panic-stop/resident-stop selftest 组合都触发 `compile_error!`。夹具经 [smp.rs](../../kernel/src/arch/aarch64/smp.rs) 的 `SMP_BOOT_OK` 之后启动，异常观察钩子只记录、不改变生产分派结果。

夹具拥有一张永久 Pin 的静态数据页与一页 32 词 schema v1 证据页；不持有 FrameMeta 权威，不释放任何表页或数据帧。注入函数（load/store/root-fault）的完整机器码由检查器逐词核对，故障点必须与注入指令精确重合。八个场景的终止事实互不相同：

| 场景 | 预期终止事实 |
| --- | --- |
| roundtrip | 真实开槽→回调→撤槽租约闭合，终端成功源，无普通分派 |
| l3-ro | 对只读窗口 L3 控制页 store → EL1 权限 abort（FSC 0x4F），经原始终端分派 |
| copy-closed / table-closed | 撤槽后经普通根访问窗口 VA → 翻译 abort（FSC 0x07） |
| maintenance-closed | 撤槽后访问维护别名 → 权限 abort（FSC 0x05） |
| bridge-fault / maintenance-fault | B/M 根下 BRK → 直接向量终止（kind 4，ESR 0xF2000733），不得到达普通分派 |
| callback-fault | 回调内故障时租约必须保留（stage 4、槽内描述符仍在），故障不自动修窗或撤窗 |

[verify_chromium_window_native.py](../../tools/verify_chromium_window_native.py) 是独立 QMP oracle：只读 `pmemsave`/`ringbuf-read`，不写 guest 内存或寄存器；核对证据页身份、根/背衬与链接符号一致、终端寄存器两次读取稳定、停止后证据不变、七张控制页在正常直映中精确 RO/NX、夹具页写入有界、准入闩锁闭合、软件 PAN 空根、UART 事件顺序与 DMA 停止记录。CPU 停止回执与窗口租约事实分别记账：停止不得冒充窗口 ACK，本夹具不证明表帧回收。

## 2. 浏览器 VA 布局 trial v1

[browser_layout.rs](../../crates/kernel-core/src/security/memory/browser_layout.rs) 给出固定 12 区完整划分：reserved-low 0–4 GiB、image-loader 4–32、jit-code 32–48、pointer-tables 48–56、reserved-alignment 56–64、V8 预留 64–320、anonymous 320–336、file 336–352、shared-ipc 352–368、thread-stacks 368–384、main-stack 384–448、reserved-high 448–512。每个空隙显式归 Reserved 所有；`validate` 要求逐区首尾相接、purpose 序列与 trial v1 完全一致。

V8 子布局：预留 256 GiB = 前 guard 64 + sandbox 128 + 后 guard 64；pointer cage 128–132 GiB（4 GiB）被 sandbox 包含，只作几何检查、不重复计为第二份 VA 预留。`check_mapping` 对 V8Reservation 只允许落在 sandbox 内，guard 与 Reserved 一律拒绝；`stack_with_guard` 要求栈类自己的区间容纳真实栈加一页 guard。[placement.rs](../../crates/kernel-core/src/control_plane/pie_image_v0199/placement.rs) 新增 `BrowserTrial256GiBV1` 几何（64–320 GiB 选址窗口、4 GiB 对齐），不改变其余几何的 `ANONYMOUS_WINDOW`，也不授权生产 grant。r8 之后的 WP-04 车道在同一模块追加了 13 区进程类布局候选（`ProcessLayout`）与有界 ASLR/guard 窗口检查（熵不足 fail-closed），trial v1 的 12 区划分与 V8 常量保持不变；这些仍是候选，不是已批准 BrowserProfile。

宿主侧 [chromium_va_layout.py](../../tools/chromium_va_layout.py) 的 `browser_trial_v1`/`evaluate_trial_layout` 与编译后的 Rust 模块逐区间比对（[test_chromium_browser_vm.py](../../tests/host/test_chromium_browser_vm.py)），输出 `BOUNDED_TRIAL_LAYOUT_VALID`、`native_ready=false`、`target_runtime=NOT_RUN`、ASLR 明示 `FIXED_LAYOUT_FOR_BOUNDED_TRIAL_ONLY`。trial 不是已批准 BrowserProfile；256 GiB 候选与现有 192 GiB 匿名选址窗口/8 页 grant 的容量冲突仍是设计级决策（登记册 §6），本批不扩大 aperture/grant，也不静默降级。

## 3. 四维 VM 准入预算

[vm_budget.rs](../../crates/kernel-core/src/security/memory/vm_budget.rs) 提供 `virtual_pages`/`committed_pages`/`page_table_pages`/`metadata_bytes` 四个独立有限维度。对象绑定已认证 `Identity`（id 不符 → Unauthorized，generation 不符 → Stale），`check`/`preflight` 只读、无计数器、无 free list、无退款操作；用量来自 owner 的 live 区间/sparse 职责、canonical TableBudget 快照与真实固定元数据尺寸。任何维度超限或加法溢出 → Capacity，且不得在全部维度通过前发布资源。WP-04 追加的 `Usage::virtual_only` 只计虚拟页、不承诺物理/表页/元数据（guard 永不可经此路径提交），四维语义不变。

[task_vm.rs](../../kernel/src/arch/aarch64/production/signed_business/task_vm.rs) 的真实接线：trial 几何（且仅当 `v0303-browser-vm-trial`）时 `virtual_pages` 取区域页数，否则取 grant 配额；`committed_pages` 仍为匿名+owned grant 之和（数据供给不变）；`page_table_pages` 为组预算 123；`metadata_bytes` 上限 32 KiB 并有 `size_of::<Vm>()` 编译期断言。browser trial 的映射范围另经 `BrowserLayout::trial_v1().check_mapping(V8Reservation, …)`；完成回执按 live 区间数而非逐页记账。FrameMeta 仍是唯一物理权威；预算通过不证明释放或 TLB ACK。

## 4. Linux 匿名 VM 候选与编译准入

[linux_vm.rs](../../crates/kernel-core/src/security/linux_vm.rs) 解码 AArch64 Linux SVC（ESR 0x5600_0000）的 mmap(222)/mprotect(226)/munmap(215)：仅接受 private|anonymous，支持 `MAP_FIXED_NOREPLACE`；file/shared、破坏性 `MAP_FIXED`、`PROT_EXEC`、非零 offset 一律拒绝（NoSys/NotSupported/Permission/Invalid），未知编号绝不回退 Native v3/NativeOs。`Permissions<N>` 是固定容量保护区间表，`changed` 合并相邻同保护段、容量耗尽返回 NoMemory。WP-06 车道随后补齐了拒绝负例与 Pending 原 request_id 保留的宿主证明（驱动 5→7 项），候选语义边界不变。

[task_vm/linux.rs](../../kernel/src/arch/aarch64/production/signed_business/task_vm/linux.rs) 把候选语义接入真实 VM owner：`v0303-linux-vm-trial`（→ browser-vm-trial → vm-table-trial）内部可达；先核对 exact native space 与 live epoch，重试必须携带原 `request_id`，Pending 保留原请求键与停止上下文，不得把 Pending 当 Linux errno、不得执行后续 syscall。errno 映射保守（Auth→Access、Stale→Stale、Capacity/Budget→NoMemory 等）。生产 AbiBinding 的 Linux 分支仍无加载/准入构造器，保持 `-ENOSYS`。

`04b7abe7` 修复 CI 的 Linux VM 编译准入：[工作流](../../.github/workflows/chromium-port-foundation.yml)的 `PY_CHECK_FIXTURE` 门必须读取完整 `file-owner-fixture/receipt.json`（schema_version=1、COMPILE_ONLY_NOT_BOOT_AUTHORIZED、with_task_services/with_file_owner=true、signature NOT_CREATED、boot/guest 全 false），不得用生产者 stdout 的较小 summary 替代。[test_chromium_compile_receipt.py](../../tests/host/test_chromium_compile_receipt.py) 用合成回执回归该门：缺字段、改字段、非对象、以 summary 顶替缺失 receipt 全部 fail-closed。

## 5. 验证、负控与证据边界

机器可读清单见 [validation.json](evidence/chromium-window-vm-r8/validation.json)，原始矩阵回执、QMP 转录、宿主日志与归档清单见 [raw-evidence.zip](evidence/chromium-window-vm-r8/raw-evidence.zip)（ELF 二进制不入档，身份由 summary/manifest 的 sha256 绑定）。全部结果在最终集成重绑基线 `52a53d87`（10 车道主线 `03f735e9` + 接口对齐 `bbe6c606` + 综合重绑）重跑取得：

| 验证 | 本轮结果 | 证据范围 |
| --- | --- | --- |
| QEMU 窗口矩阵 | 16/16 PASS（8 配置 × 1/4 CPU），inputs_unchanged | RUNTIME_QEMU；隔离无签名夹具；非浏览器、非 G5、不证明表帧回收 |
| 浏览器布局/Linux VM 宿主契约 | 7 项驱动通过（WP-06 补 2 项负例） | 编译执行真实 no_std 模块；非目标 PTE/硬件 guard |
| 原生 VM 方法宿主回归 | 4 项驱动通过 | 计数效应接缝；无 guest、无真实 PTE/TLB |
| 窗口/退休 oracle 与 QMP 单测 | 51 项通过（含 WP-08 JIT 消费端对齐后的 39 项退休 oracle） | 检查器自身负控；不等于目标运行 |
| 向量/ELF oracle 单测 | 42 项通过 | 宿主模拟 |
| WP-08 协议模块定向单测 | asid_retirement 17 项、transitions 14 项通过 | 记账规则；非硬件强制 |
| kernel-core 回归 | 1,166 通过／0 失败／1 既有忽略 | 含 browser_layout/vm_budget/linux_vm 及 WP-03/04/05/06/07/08 新增候选单测 |
| 页表/维护宿主套件 | 本机 NOT_RUN（13 项中 7 项、4 项中 4 项为 Linux 接缝环境失败） | harness 接缝要求 Linux/x86_64 固定地址 mmap；darwin 无法执行，由 CI ubuntu job 覆盖 |
| port/va_layout/compile-receipt/来源接线 | 129 项全部通过 | SG-1 已由末尾综合重绑解决（7/34 绑定源重绑并记录 drift_reason） |
| layout-check 两 profile | 均退出 2（BLOCKED_NATIVE_RUNTIME，期望值） | 综合重绑后恢复；容量仍 BLOCKED，不构成运行结论 |
| WP-01/02/07/10 车道套件 | 67 项全部通过 | 绑定漂移与 WP-02/WP-10 接口不一致均已对齐（bbe6c606/52a53d87） |
| WP-03 JIT 盘点套件 | 17 项通过（1 项 Linux 门控跳过） | 宿主源码盘点；非目标 JIT 运行 |
| aarch64 opt-in 编译（v0303-app-net） | guest 构建＋内核 check 退出 0 | COMPILE_ONLY_NOT_BOOT_AUTHORIZED；默认闭包不变 |
| 设计同步 | checks_passed=true，17+36 自测 | 门状态不变；macOS 需实路径 TMPDIR，两次尝试均留档 |
| cargo fmt / git diff --check | 通过 | 交付时复核 |

QEMU 身份边界：本机矩阵使用 Homebrew darwin-arm64 QEMU 10.2.2（sha256 `391e2408…`，完整值见 validation.json）；CI `native-window` job 从固定 v10.2.2 源码（`f8ed8165…`）重建，版本相同、二进制身份不同，两者分别绑定，不得互相顶替。同提交 CI 结果由交付收据在发布后单独绑定，避免自引用。

本批的 RUNTIME_QEMU 结论仅限隔离诊断夹具：目标硬件 RO fault/walk-cache/TLB 实测、生产业务入口可达、256 GiB 实际预留运行、完整进程类布局、ASLR 与浏览器运行均为 `NOT_RUN`/未实现。宿主测试执行真实 Rust 代码，但寄存器、硬件效应与链接符号选择保留明确接缝；不得从工作流文件存在推定通过（verification_plan `result_binding_required`）。

## 6. 复现、剩余范围与下一项

固定 Rust 1.95.0 与 QEMU 10.2.2 后，在仓库根目录（macOS 需实路径 TMPDIR）：

```sh
RUSTC="$(rustup which rustc)" python3 -B tools/chromium_window_native_ci.py \
  --output artifacts/chromium/window-native --qemu-sha256 "$(shasum -a 256 "$(which qemu-system-aarch64)" | cut -d' ' -f1)"
RUSTC="$(rustup which rustc)" python3 -B -m unittest -v \
  tests.host.test_chromium_browser_vm tests.host.test_chromium_linux_vm
RUSTC="$(rustup which rustc)" CYX_NATIVE_VM_EVIDENCE_DIR="$PWD/artifacts/chromium/native-vm-host" \
  python3 -B -m unittest -v tests.host.test_chromium_native_vm
```

CI 的真实编译顺序、固定 QEMU 源码构建与八场景/退休矩阵断言见 [工作流](../../.github/workflows/chromium-port-foundation.yml)。剩余范围：生产路径的窗口/预算接线准入、剩余控制角色与 bootstrap/RAM 表写保护（WP-05）、Linux VM 候选语义完备化（WP-06）、ASLR/guard 候选（WP-04）、完整进程类布局与 256 GiB 容量决策。下一项见 [r9 退休记录](v0303-chromium-asid-retirement.md) 与登记册 §5；本批不自动授予浏览器运行能力。