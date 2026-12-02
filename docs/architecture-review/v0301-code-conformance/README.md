# CyxiaOS V0.30.1 全项目代码 ↔ 设计符合性核对

日期：2026-12-02 · 状态：进行中（并行复核）

## 1. 基线与范围

- 代码基线：分支 `work/v0301-refactor-r01`，commit `481ad300`（与 github 远端一致，工作区干净）。
- 设计基线：`docs/design/v0.30.1/`（1+15 分册；合订原件 SHA-256 `5ca7e3aef86af16f3edc89b4e2ca4230854dedde69636ab810a41cb5a54dffd3`）。
- 设计状态：**全套 DRAFT；G0 待复审；G1 NOT_READY；G4-QEMU / G5-ARCH NOT_RUN**。大量条款明确标注"候选/未决/不宣称/opt-in"。
- 本核对是**静态符合性核对**：逐条款对照代码实现，不运行 QEMU/真机，不做形式化证明。运行依赖项一律登记为验证义务，不得判 PASS。
- 与既有 `docs/architecture-review/`（R01–R04 设计文档审核，2026-10-15 已结）互不覆盖：本目录只新增，不修改历史台账/轮次/基线。

## 2. 判定分类（每条结论必须归入其一）

| 分类 | 含义 |
|---|---|
| CONFORMING | 设计已冻结要求，代码有实现且静态证据一致（给 file:line） |
| GAP | 设计已冻结要求，代码缺失/错误/弱化（定严重级，给最小触发条件） |
| OPEN_BY_DESIGN | 设计自身标注候选/未决/opt-in/不宣称/NOT_RUN，代码未实现或仅 opt-in 实现——**不是缺口**，登记状态即可 |
| EXTRA | 代码实现了设计未授权的新机制/ABI/容量（对照 SAD-00 §13.6 接口版本与拒绝规则、§13.14 变更治理），登记待治理裁定 |
| NOT_REVIEWED | 未能核对，写明原因；不得假装已覆盖 |

严重级沿用既有审核计划 §6.1：
- **Critical**：允许突破隔离、任意权限提升、数据破坏、同一任务多核同时执行。
- **High**：可导致启动失败、死锁、永久丢唤醒、失控资源消耗、恢复失效。
- **Medium**：重要接口不闭合、容量/时序矛盾、指标失真、跨平台约束泄漏。
- **Low**：有实际实施影响的局部歧义、版本/文档不一致、验收缺口。

## 3. 证据与纪律

- 每条发现必须含：条款定位（主§/安§/测试ID）、代码证据（file:line + 关键符号）、最小触发条件或成立理由、影响、建议方向。
- 纯"不喜欢这种实现"不算缺陷；关键规则缺失不得因"未来再定"降级为编辑建议。
- 代码大量按 feature/cfg 门控（`v020-production-*`、`cyxia_startup_catalog`、`cyxia_business_task_services`、`v0301-sharded-tickets` 等）。判定必须写明**在哪条构建路径下成立**；默认路径（default features）与 opt-in 路径分开结论。
- 设计明确"不宣称"的能力（安全启动、恶意 DMA 防护、完全侧信道消除等）不得反向要求代码实现。
- 跨分册条款按 `docs/design/v0.30.1/README_设计文档索引.md` 定位续段；跨域重叠发现由协调者按根因去重。
- **写入纪律**：每个复核通道只写自己的 `gaps/L<n>-*.md`；不改任何源代码、不改设计文档、不改既有审核台账、不提交 git。
- 不运行 cargo build/QEMU/重型测试；只读代码与既有证据文件。

## 4. 设计正文（已提取纯文本，含表格）

`/Users/robin/CyxiaOS-V0.30/.qwen/tmp/v0301-design-text/<分册名>.txt`
（由 docx 逐块提取，[TABLE]…[/TABLE] 为原表格；原件以 `docs/design/v0.30.1/` 为准。）

## 5. 通道分工（10 路并行）

| 通道 | 分册 | 主要代码范围（起点，可扩展） | 输出 |
|---|---|---|---|
| L01 | SAD-00 + F01 | kernel/src/arch/aarch64/{boot,boot/kaslr,exceptions,kernel_address,smp,mod}.rs、production.rs（角色/身份/GATES）、production/{role_loader,startup_catalog,resident,net_entropy}.rs、crates/{arch-aarch64,platform-virt,contracts}、kernel/src/composition/ | gaps/L01-sad00-f01.md |
| L02 | F02 + F09 + F10 | production/{signed_d01,meter,signed_budget_trace}.rs、production/signed_business/{task_vm,task_services,file_owner_budget}.rs、kernel 时钟模块、v0199_d01/d02/d07_fixture、crates/control-model | gaps/L02-f02-f09-f10.md |
| L03 | F03 + F12 | production/frames.rs、frames/{dense,pool}.rs、crates/arch-aarch64 mmu、crates/kernel-core security/memory 与 ledger/credit、production/signed_business/task_vm.rs（分片票据）、v0199_ram_inventory.rs | gaps/L03-f03-f12.md |
| L04 | F04 | production/copy_window.rs、arch/aarch64/copy_window.rs、production/{signed_syscalls,signed_resident,authorized,signed_exec_trap}.rs、crates/kernel-core ipc/security 相关、crates/contracts ABI | gaps/L04-f04.md |
| L05 | F05 + F06 | production/{file_durable,file_read,file_receipt,snapshot_catalog}.rs、file_read/、media_staging/、signed_resident/snapshots.rs、signed_business/file_owner/、crates/kernel-core file_*、crates/ai-fs | gaps/L05-f05-f06.md |
| L06 | F07 | production/{net,net_resident,network_worker,net_entropy}.rs、arch/aarch64/sec_n_broker/、crates/net-transport、v0199_sec_n_fixture.rs | gaps/L06-f07.md |
| L07 | F08 | crates/{driver-virtio,driver-pl011,driver-gicv2}、kernel/src/arch/aarch64/scratch_blk/、smp/irq_timing.rs、panic_stop/dma_fixture.rs、media_staging/volume.rs | gaps/L07-f08.md |
| L08 | F11 | crates/{ai-runtime,ai-fs,control-model}、production/{signed_control,observations}.rs 及子目录、v0199_advice_e2e.rs、production.rs 建议链 | gaps/L08-f11.md |
| L09 | F13 + F14 | crates/kernel-core security（能力/身份/Profile/审计）、production/{authorized,recovery,evidence}.rs、recovery/、observations/audit_record.rs、arch/aarch64/panic_stop.rs、media_staging/{role_restart,reopen,reopen_resident}.rs | gaps/L09-f13-f14.md |
| L10 | F15 | tools/verify_*.py、tools/test_*.py、tests/、.github/workflows/、docs/implementation/v0301-parallel-work.json、artifacts/ | gaps/L10-f15.md |

## 6. 输出格式（每通道）

```markdown
# L<n> <分册> 代码↔设计符合性缺口清单
基线：commit 481ad300 · 设计 DRAFT/G1 NOT_READY · 核对日期
## 覆盖
已核对条款清单（主§/安§/测试ID）；NOT_REVIEWED 项及原因
## 发现（按严重度排序，ID 形如 L04-001）
### [GAP|EXTRA|OPEN_BY_DESIGN] L<n>-xxx · <severity> · <标题>
- 条款：
- 代码证据：file:line（构建路径/feature 门控）
- 最小触发/成立理由：
- 影响：
- 建议方向：
## CONFORMING 关键机制（带证据，简列）
## 验证义务（运行依赖，未判 PASS）
```

## 7. 汇总

协调者在 10 路完成后按根因去重、合并为 `report.md`（逐域缺口总表 + 验证义务清单），不预填任何通过结论。