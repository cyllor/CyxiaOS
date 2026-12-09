# Chromium 移植 GAP REGISTER（只读分析产物）

日期：2026-12-09。分析基线：`work/v0303-unified-integration` HEAD `abdccc51`；chromium 增量 diff `6c3899fc...04b7abe7`（117 files, +22996/−464）。
规范权威：`docs/design/v0.30.3/05_浏览器移植/verification_plan.json`（proposal_revision 0.2）、`CyxiaOS-V0.30.3-Browser-Port-Plan.md`（§5.1.1/§5.3.1/§5.3.2/§6.1/§6.2/§7.1/§8.1）、`profile_candidate.json`、`manifest.json`、`audit_response.json`。

## 0. 治理约束（绑定所有建议）

- 设计 DRAFT：`status=Proposed`、`runtime_validation=NOT_RUN`；正式门 G0 REVIEW_PENDING、G1 NOT_READY、G2/G3/G4-QEMU/G5-ARCH NOT_RUN（`docs/implementation/v0303-browser-integration-lac-check.json`）。
- 机器事实（本次解析核验）：28 requirements（BR-01..BR-28，全部 REQUIRED_FIRST_RELEASE）；28 test_groups（BP-T01..BP-T28，全部 `execution_status=NOT_RUN`、`command_status=NOT_IMPLEMENTED`、`judge.implementation=null`）；124 cases（123 REQUIRED + 1 CONDITIONAL `BP-T17-06`，全部 NOT_RUN、`evidence_refs=[]`）；`profile_candidate.json` 38 bindings 全部 `value=null`/`binding_status=UNBOUND`。
- 因此：**没有任何验证组可达 IMPLEMENTED_CANDIDATE（组级）**；本登记的 PARTIAL 指"存在可审查的候选机制/源码准备增量"，不构成组结论。所有整改 = CANDIDATE 实现 + 证据，不得宣称门通过。
- 禁止 lane 目标：完整 Chromium 构建、Linux 包准入、运行浏览器（设计明示 UNBOUND/NOT_RUN）。允许目标：宿主检查器、配置绑定候选、源码准备完备性、沙箱/VM 强制代码、负控测试、证据工具。
- EL1 soft-float/无 NEON；有界/受检/fail-closed；不新增远程管理；默认构建闭包不变（新路径 opt-in feature-gated）；冻结设计包（`docs/design/v0.30.3/05_浏览器移植/*`，manifest/SHA256SUMS 绑定）只读。

## 1. 状态 legend

- IMPLEMENTED_CANDIDATE：组级候选实现 + 证据齐备（本次为 0）。
- PARTIAL：存在候选机制/源码增量，但必需 case 的判定器、配置绑定或运行证据缺失。
- DECLARED_PENDING：设计明示 UNBOUND/NOT_RUN，无对应实现；其中 B0 契约类产物现在可构建（见 §4）。
- SILENT_GAP：必需但既未实现也未登记（本次为 2 项横切缺口，见 §3）。

## 2. 主表：28 需求/验证组

| 需求/组 | 状态 | 已实现候选（证据位置） | 缺失产物（落点） | 现在可构建（无需 G1） |
| --- | --- | --- | --- | --- |
| BR-01/BP-T01 窗口/地址栏/导航/标签/缩放 | DECLARED_PENDING | 无（B2/B3；历史 legacy-desktop/smithay 仅旧参考，未被承认为 v0.30.3 底座） | `graphics.backend_and_surface`/`graphics.session_policy` 绑定候选；UI 工作流判定器（`ports/chromium/profile_binding_candidates.json`、WP-10 判定器骨架） | 仅绑定候选/判定器骨架；运行否 |
| BR-02/BP-T02 HTML/CSS/JS/图片/Canvas2D | DECLARED_PENDING | 40 份源码切片含 V8 文件（`ports/chromium/source_inventory.json`），无引擎构建 | 完整 DEPS checkout 与目标 SDK（`build-plan` missing_prerequisites）；Web 子集分母绑定 | 源码准备扩展可（WP-03）；构建/运行否 |
| BR-03/BP-T03 中文字体/基础输入 | DECLARED_PENDING | 无 | `input.font_locale_ime_clipboard` 绑定候选 + 字体/locale 契约（WP-02） | 契约候选可；运行否 |
| BR-04/BP-T04 IME 组合 | DECLARED_PENDING | 无 | 同上：组合协议冻结 + 乱序/超限负例判定器（WP-02/WP-10） | 契约/判定器骨架可 |
| BR-05/BP-T05 IME 提交 | DECLARED_PENDING | 无 | 提交幂等/代际契约 + 重复/旧代际负例（WP-02/WP-10） | 同上 |
| BR-06/BP-T06 IME 取消 | DECLARED_PENDING | 无 | 取消/迟到事件/窗口退出契约 + 负例（WP-02/WP-10） | 同上 |
| BR-07/BP-T07 IME 焦点转移 | DECLARED_PENDING | 无 | 可信焦点归属契约（含 `graphics.session_policy`）+ 旧焦点重放负例 | 同上 |
| BR-08/BP-T08 剪贴板 | DECLARED_PENDING | 无 | 剪贴板授权/owner 转移/跨会话契约 + 负例（WP-02/WP-10） | 同上 |
| BR-09/BP-T09 DNS/HTTP/非阻塞取消 | DECLARED_PENDING | 相邻前置：`v0303-app-net` EL1 TCP/DHCP slice1（非浏览器实现） | `network.protocol_dns_proxy_address_family`/`budget.network` 绑定；Network Service 集成（B3） | 绑定候选可；运行否 |
| BR-10/BP-T10 HTTPS/证书/熵/时间/信任 | DECLARED_PENDING | 无 | `network.pki_time_entropy` 绑定候选；证书/主机名/时钟/熵负例判定器（WP-02/WP-10） | 契约/判定器骨架可 |
| BR-11/BP-T11 登录态/Cookie | DECLARED_PENDING | 无 | `storage.profile_and_durability`/`budget.profile_cache_temp_download` 绑定；持久承诺契约 | 契约候选可 |
| BR-12/BP-T12 站点存储 | DECLARED_PENDING | 无 | 同上 + 分区/源隔离契约（逐 API 分母） | 契约候选可 |
| BR-13/BP-T13 书签 | DECLARED_PENDING | 无 | 同上（独立持久承诺，不得与 Cookie/历史互替） | 契约候选可 |
| BR-14/BP-T14 历史 | DECLARED_PENDING | 无 | 同上 + 隐私（不向 AI 控制面自动开放）契约 | 契约候选可 |
| BR-15/BP-T15 用户选择文件上传 | DECLARED_PENDING | 无 | `storage.file_selection_authority`/`security.web_principal_binding` 绑定；选择凭据/竞态/撤权契约（BA-05） | 契约候选可 |
| BR-16/BP-T16 下载/保存/重启读取 | DECLARED_PENDING | 无 | 同上 + rename/锁/短写/满盘契约（BA-05） | 契约候选可 |
| BR-17/BP-T17 正常 JIT 写入/发布/退休 | PARTIAL（仅源码准备级） | 切片含 `src/common/code-memory-access-inl.h`、`code-memory-access.h`、`src/wasm/wasm-code-manager.cc`；`jit_integration_state="INCOMPLETE"`；strict 预留补丁 `0001`（仅预留，非发布） | 完整 `v8.jit_write_inventory`（全部启用写 scope/patch/flush/退休接点，§5.3.2 表）；`v8.publication_contract` 绑定；原生发布协议接 `transitions.rs`/`asid_retirement.rs`；`features.wasm_scope` 决定（WP-03/WP-08） | 接点盘点+宿主检查器+协议候选类型可；目标 JIT 运行/实体缓存证据否 |
| BR-18/BP-T18 原生沙箱/受保护 ABI 入口 | PARTIAL | `crates/kernel-core/src/security/syscall_binding.rs` AbiBinding：0x40/0x50 撞号、伪造角色/ABI、保留编号负例（36+8 项）；Linux 分支仅内部 `-ENOSYS` 拒绝 | `security.abi_native_bridge` 入口矩阵绑定（transport/编码/失败语义）；`security.process_templates`；首条不可信指令前的沙箱安装强制；BP-T18-05 受控 renderer 越权反例（WP-07） | 模板/矩阵候选类型+宿主负例可；真实沙箱安装（需 Linux loader）否 |
| BR-19/BP-T19 zygote 继承/线程/进程生命周期 | DECLARED_PENDING | 无 fork/COW/继承实现；LAC LA-R01..R10 均 NOT_RUN，无版本匹配 fork/COW 前置证据（BA-07） | `security.inheritance_matrix` 机器可读白名单候选（§5.1.1 表：FD/OFD、Mojo、映射、capability、显示凭据、代际、预算）+ 缩权提交点契约 + 宿主负例（WP-07） | 矩阵/契约候选+宿主负例可；派生运行否 |
| BR-20/BP-T20 站点隔离/可信网页主体 | DECLARED_PENDING | 无 | `security.web_principal_binding` 映射候选（§6.2 表：frame/worker/origin/partition/导航/权限代际→原生对象）；site≠origin 约束（WP-02/WP-07） | 映射契约候选可；运行否 |
| BR-21/BP-T21 Mojo/共享页/FD/事件 | DECLARED_PENDING | 原生基础：FrameMeta 共享物理页单次计账（既有权威） | `ipc.transport_and_schema` 绑定候选（socket/SCM/memfd/seal/事件/稳定输入边界）；`budget.fd_ipc_and_shared_objects`；FD 复用/在途/撤权负例契约（WP-02/WP-07） | 契约候选+稳定输入检查器可；运行否 |
| BR-22/BP-T22 完整 VA 布局/按需提交/回收 | PARTIAL（最强） | `virtual_ranges.rs`（区间/稀疏）、`table_budget.rs`（128 页/组，owner 123/child 5）、`vm_budget.rs`（4 维准入）、`browser_layout.rs`（trial v1：12 区/512 GiB 覆盖/256 GiB V8 预留）、按需 L2/L3（`task_vm/tables.rs`）、固定表封存（`fixed_tables.rs`）、窗口维护 r7（`window_maintenance.*`）、`chromium_va_layout.py` layout-check；r8/r9 QEMU 窗口/退休夹具 | `platform.va_layout`/`v8.reservation_layout` 正式绑定（trial≠Profile）；ASLR 候选（现 first_fit 明示非 ASLR）；browser 规模 guard/对齐强制；完整进程类布局（loader/libc/栈/共享/IPC）；aperture>2 MiB/2 GiB trial 与 8 页 grant 的扩容路径（需新 HAL/VA 后端 Profile 决策）；物理/页表/元数据实测（WP-04/WP-05/WP-06） | ASLR/guard/布局候选+宿主/目标编译可；256 GiB 实际预留运行否（容量 BLOCKED） |
| BR-23/BP-T23 故障隔离/重建 | DECLARED_PENDING | 原生基础：`asid_retirement.rs` 非遗忘义务、dense retirement QEMU 负例（r9） | `security.revocation_and_retirement`/`budget.pending_results_and_retirement` 绑定；renderer/network/graphics 重建契约（新代际/旧义务对账）（WP-02/WP-08） | 契约候选可；浏览器故障运行否 |
| BR-24/BP-T24 配额拒绝/真实回收/完成恢复 | PARTIAL | `vm_budget.rs` 4 维有界拒绝；`table_budget.rs` 组预算；`asid_retirement.rs`（无 timeout/cancel/reset，缺证据保留义务）；r9 QEMU 负例 missing-ack/stale-request/stale-generation/retained-pin（15 runs/5 configs） | `budget.processes_and_threads`/`fd_ipc_and_shared_objects`/`surfaces_and_input`/`network`/`profile_cache_temp_download`/`completion_and_recovery` 绑定；线程/FD/surface 维度预算候选类型；BP-T24-01 的线程/FD 耗尽 case（WP-02/WP-08/WP-10） | 新预算维度候选+宿主负例可；浏览器压力运行否 |
| BR-25/BP-T25 控制面冷 OFF 合法新业务 | PARTIAL（仅编译级） | CI `CYXIA_CONTROL_PLANE=off` catalog/business/task-services 编译配置 + `chromium_native_compile_fixture.py`（COMPILE_ONLY_NOT_BOOT_AUTHORIZED） | BP-T25-05（B1 最小运行时受限子进程合法新受理）运行证据；冷 OFF 启动清单绑定；`budget.completion_and_recovery`（WP-10 绑定既有 OFF 运行夹具） | 有界 QEMU 受理夹具判定器可；浏览器冷 OFF 全流程否 |
| BR-26/BP-T26 单核/多核/CPU0/迁核 | PARTIAL（机制级） | r8 窗口夹具 1&4 CPU（16 runs/8 configs）、r9 退休 1/2/4 CPU，proof_class=RUNTIME_QEMU；AbiBinding 不按 CPU 编号授权；ASID 退休绑定 protected CPU generation | 可迁进程所有者（现 signed-task CPU2 固定）；`v8.publication_contract` 迁核 ACK；BP-T26-03 迁核累计预算不重置证据；`budget.processes_and_threads`（WP-08/WP-10） | 迁核不变量宿主检查器+QEMU 负例扩展可；真实迁核否 |
| BR-27/BP-T27 更新/撤销/回退/运行时代际 | DECLARED_PENDING | 原生基础：业务 epoch/帧代际机制（既有） | `update.runtime_and_data_policy` 绑定候选（不可变闭包/父子代际/数据迁移/撤销授权）；回归输入契约（WP-02） | 契约候选可；运行否 |
| BR-28/BP-T28 全首版端到端 | DECLARED_PENDING | 无 | `verification.workflows_and_denominator`/`thresholds_and_measurement` 绑定；独立完整证据包结构（B4；分母汇总不得替代 BR-01..27）（WP-02/WP-10） | 分母/阈值登记候选可；运行否 |

计数：IMPLEMENTED_CANDIDATE 0；PARTIAL 6（BR-17/18/22/24/25/26）；DECLARED_PENDING 22；组级 SILENT_GAP 0（横切 2 项见 §3）。

## 3. 横切 SILENT_GAP（实测，未在任何实施/证据记录中登记）

### SG-1 集成后源码摘要漂移 → chromium 工具链与 CI 在集成分支失效
- 实测：`python3 -B tools/chromium_port.py layout-check --sandbox-profile cyxiaos-arm64-small-va` 退出 **1**，stderr `chromium-port: Native reference changed: kernel/Cargo.toml`；`build-plan` 同样失败。期望行为是退出 2（BLOCKED_NATIVE_RUNTIME）。
- 根因：`ports/chromium/sandbox_profiles.json` `reference_backend.source_evidence` 绑定 `kernel/Cargo.toml` sha256 `fa72af39…`；统一集成合并（`42f3776b`/`faa732ee`，job-control/openssh lane）修改了该文件。34 份绑定来源中仅此 1 份漂移（逐项哈希核验）。
- 影响：`.github/workflows/chromium-port-foundation.yml` `source-and-host` job 步骤 "Keep the incompatible native VA backend blocked" 断言 `returncode == 2`，在集成分支必然失败；layout-check/build-plan 全部不可用。
- 修复落点：`ports/chromium/sandbox_profiles.json`（重绑摘要 + 漂移理由记录）；新增绑定新鲜度回归测试。→ WP-01。现在可构建：是。

### SG-2 r8/r9 增量无实施文档、无证据登记、README 过期
- 事实：`249c74e7`（r8：window_selftest、browser_layout、vm_budget、linux_vm、task_vm/linux、verify_chromium_window_native）、`1e76faa5`（r9：asid_retirement、dense retirement、verify_chromium_retirement_native）、`04b7abe7`（compile-receipt 修复）提交信息明示 "Documentation and generated evidence are excluded"。
- `docs/implementation/evidence/` 仅有 chromium-foundation-r1 … maintenance-window-r7；无 r8/r9 目录；`docs/implementation/v0303-chromium-*.md` 仅 7 篇。
- `ports/chromium/README.md` 未提及 r8/r9 模块，"下一个可执行增量" 仍把目标侧窗口/退休证据列为待做（实际已有 QEMU 夹具与 CI job）。
- 违反登记纪律：verification_plan `result_binding_required`（15 项）与仓库每批 validation.json/raw-evidence 惯例；r8/r9 的 RUNTIME_QEMU 结论目前只能从工作流文件推断，而设计明示 "不能从工作流文件存在推定通过"。
- 修复落点：新增 r8/r9 实施文档 + 在集成 tip 重跑矩阵生成 validation.json/raw-evidence.zip + README 刷新。→ WP-09。现在可构建：是。

## 4. 可行动的 DECLARED_PENDING（B0 契约产物，§7.1/BP-C03，无需 G1 即可构建候选）

设计 §7.1 要求 B0 冻结五份关键契约（BA-01..05）+ 配置/判定器绑定。它们当前 UNBOUND，但**候选产物现在可构建**（宿主可检、不触冻结设计包）：

1. VA 布局清单（BA-01/BR-22）：`browser_layout.rs` trial v1 已存在 → 升级为逐进程类完整布局候选 + ASLR/guard 规则（WP-04）。
2. JIT 接点盘点（BA-02/BR-17）：`v8.jit_write_inventory` 仅 3 文件、INCOMPLETE → 全接点清单 + 发布/退休协议候选（WP-03/WP-08）。
3. ABI→原生入口矩阵（BA-03/BR-18/21）：`security.abi_native_bridge` 候选矩阵类型 + 误分派负例（WP-07）。
4. 派生/继承矩阵（BA-04/BR-19/21）：`security.inheritance_matrix` 机器可读白名单 + 缩权提交点（WP-07）。
5. 网页主体映射（BA-05/BR-15/16/20/21/23）：`security.web_principal_binding` 候选映射 + 失效规则（WP-02/WP-07）。
6. 38 项配置绑定候选：可从既有产物绑定者（build.chromium_revision/v8_revision/toolchain_and_arguments ← upstream.lock.json；platform.va_layout/v8.reservation_layout ← trial/small-va；budget.virtual_ranges_and_mappings/physical_commit_and_metadata ← vm_budget/table_budget 常量；verification.workflows_and_denominator ← 124 case 分母）给出候选值+责任方+证据引用；其余保持 UNBOUND 并记录阻塞原因（WP-02）。
7. 28 组独立判定器：全部 `judge.implementation=null`。B1 的 21 个 producer case（BP-T17-01..03、T18-01..04、T19-01..04、T21-01/03、T22-01..05、T24-01、T25-05、T26-01）中，机制已存在者（T22/T24-01 VM 维/T26-01/T25-05/T18-01..04）可先建宿主/QEMU 判定器骨架；其余登记 BLOCKED+原因（WP-10）。

不可现在构建（明示禁止 lane 触碰）：完整 Chromium/V8 目标构建、Linux 包准入与 syscall 后端生产构造（AbiBinding Linux 分支保持 ENOSYS）、浏览器/content_shell 运行、256 GiB 实际预留运行、实体 ARCH_A53 缓存/发布证据、正式 G 门提升。

## 5. 十路并行工作包（不相交写面）

| WP | 目标（spec 锚点） | 写面（独占） | 验收（现在可执行） |
| --- | --- | --- | --- |
| WP-01 集成绑定修复 | SG-1；binding_policy | `ports/chromium/sandbox_profiles.json`、`ports/chromium/upstream.lock.json`、新 `tests/host/test_chromium_binding_freshness.py` | 两 profile layout-check 恢复 exit 2/native_ready=false；build-plan 输出 missing_prerequisites；新鲜度负例（人为漂移→拒绝） |
| WP-02 B0 配置绑定候选 | §7.1；profile_candidate 38 键；BA-05 映射 | 新 `ports/chromium/profile_binding_candidates.json`、`tools/chromium_profile_bindings.py`、`tests/host/test_chromium_profile_bindings.py` | 38 键逐项 candidate/STILL_UNBOUND+owner+required_before+证据引用；null≠0/无限检查器；不写冻结设计包 |
| WP-03 JIT 接点盘点+源码准备 | BA-02；§5.3.2；v8.jit_write_inventory/features.wasm_scope | `tools/chromium_port.py`、`ports/chromium/source_inventory.json`、新 `ports/chromium/jit_write_inventory.json`、`tests/host/test_chromium_port.py`、新 `tests/host/test_chromium_jit_inventory.py` | 固定 V8 87d7094b 全启用写/patch/flush/退休接点清单（符号+行号+平台分支）；扩展切片 fetch/prepare/postimage 核验；保持既有 test_chromium_port 全绿 |
| WP-04 VA/ASLR/guard 候选 | BA-01；§5.3.1；BP-T22-01/02/04 | `crates/kernel-core/src/security/memory/browser_layout.rs`、`virtual_ranges.rs`(+tests)、`vm_budget.rs`、`crates/kernel-core/src/control_plane/pie_image_v0199/placement.rs`(+geometry_tests)、`tools/chromium_va_layout.py`、`tests/host/test_chromium_va_layout.py`、`test_chromium_browser_vm.py` | 有界 ASLR 候选（熵不足 fail-closed）；guard/对齐/包含关系检查器；完整进程类布局候选；BLOCKED_NATIVE_RUNTIME 语义不变；不扩 aperture/grant |
| WP-05 页表/窗口强制完成 | §5.3.1/F03；r6/r7 遗留 | `kernel/src/arch/aarch64/table_window.rs`、`copy_window.rs`、`window_path.rs`、`window_maintenance*.rs/.S`、`window_selftest.rs/.S`、`production/signed_business/fixed_tables.rs`、`task_vm/tables.rs`、`tests/host/chromium_page_tables_harness.rs.in`、`chromium_window_maintenance_harness.rs.in`、`test_chromium_page_tables.py`、`test_chromium_window_maintenance.py`、`tools/check_chromium_window_maintenance.py` | role_loader 控制表/bootstrap/RAM 映射表写保护迁移（opt-in）；新增目标负例夹具；默认闭包不变 |
| WP-06 Linux VM 服务候选 | §5.3.1；BP-T22-03/05 前置；LAC 边界 | `crates/kernel-core/src/security/linux_vm.rs`、`kernel/src/arch/aarch64/production/signed_business/task_vm/linux.rs`、`tests/host/test_chromium_linux_vm.py`、`test_chromium_native_vm.py`、`tests/host/chromium_native_vm_harness.rs.in` | mmap/mprotect/munmap 候选语义完备（file/shared/破坏性 MAP_FIXED/PROT_EXEC 拒绝负例）；Pending 保留原 request_id；仍 v0303-linux-vm-trial 内部、AbiBinding Linux 保持 ENOSYS |
| WP-07 沙箱模板/继承/ABI 矩阵 | BA-03/04；§5.1.1/§6.1；BR-18/19 | 新 `crates/kernel-core/src/security/process_templates.rs`、`inheritance_matrix.rs`、`abi_bridge_matrix.rs`、`security/mod.rs`（本 WP 独占接线）、`syscall_binding.rs`(+tests)、新 `tests/host/test_chromium_process_templates.py` | 模板外 FD/映射/capability 拒绝、伪造角色/ABI/撞号负例、安装失败不放行的有界类型+宿主测试；不新增 syscall 号/wire/reserved 语义 |
| WP-08 发布/退休协议候选 | BA-02 原生侧；§5.3.2 状态机；BR-17/24/26 | `crates/kernel-core/src/security/memory/asid_retirement.rs`、`transitions.rs`、`kernel/src/arch/aarch64/production/frames/dense/retirement.rs/.S`、`tools/verify_chromium_retirement_native.py`、`chromium_retirement_native_ci.py`、`tools/test_verify_chromium_retirement_native.py` | WRITABLE_NX→…→RETIRED 候选协议类型映射到既有 transition/retirement 所有者；缺 ACK/并发改写/过早回收负例；QEMU 矩阵仅在既有有界诊断范围内扩展 |
| WP-09 证据登记+CI 汇总 | SG-2；result_binding_required | 新 `docs/implementation/v0303-chromium-window-vm-trials.md`（r8）、`v0303-chromium-asid-retirement.md`（r9）、`docs/implementation/evidence/chromium-*-r8/r9/*`、`ports/chromium/README.md`、`.github/workflows/chromium-port-foundation.yml`（各 lane CI 步骤唯一汇总点） | 在集成 tip 重跑宿主/QEMU 矩阵并绑定精确 commit/tree；README 与代码一致；设计同步检查通过 |
| WP-10 B1 判定器与负控矩阵 | §8.1；28 组 judge=null；B1 21 case | 新 `tools/verify_chromium_b1_cases.py`、`tests/host/test_chromium_b1_judges.py`、`ports/chromium/b1_case_bindings.json` | 机制已存在的 B1 case 有独立判定器+命令/输入/预算/停止条件绑定候选；缺机制 case 登记 BLOCKED+原因；绝不回写冻结 verification_plan.json 的 PASS |

共享串行点（跨 WP 需顺序合入，由 WP-09 汇总、WP-01 末尾重绑摘要）：`kernel/Cargo.toml`（新 feature 条目）、`crates/kernel-core/src/security/mod.rs`（WP-07 独占）、`kernel/src/arch/aarch64/production/signed_business/task_vm.rs`（WP-05/06 如需改动经 WP-05）、CI workflow（WP-09 独占）。
每 lane 通用验收：`cargo fmt --all -- --check`、`cargo test --locked --offline -p cyxia-kernel-core --features v0302-candidate`、相关 AArch64 opt-in 编译配置、`git diff --check`；新增运行证据一律标注 CANDIDATE/NOT_RUN 边界，不提升 G0/G1/B 阶段。

## 6. 依赖与顺序提示

- WP-01 最先（解除工具链阻塞）；WP-09 的 CI 汇总最后合入；其余可并行。
- WP-03 的接点盘点是 WP-08 协议候选的输入；WP-02 的绑定候选是 WP-10 case 绑定的输入（可先以草案接口并行）。
- WP-04/05/06 共同消费 FrameMeta 唯一权威与既有 trial feature；不得各自放大常量或新增第二物理账本。
- 256 GiB 候选与 192 GiB 选址窗口/8 页 grant 的容量冲突是设计级决策（§5.3.1 两条合法路径），任何 lane 不得以静默降级 sandbox/关沙箱/换 OS 身份"解决"。