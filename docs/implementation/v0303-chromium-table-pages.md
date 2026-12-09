# V0.30.3 Chromium 第四批实施：动态表页与受保护写窗口

日期：2026-12-08。实现父提交：`295541208e361bb4e3ac1499c4e37c3670c15c5f`。本批继续执行 [浏览器移植方案](../design/v0.30.3/05_浏览器移植/CyxiaOS-V0.30.3-Browser-Port-Plan.md) 和 [F03 内存设计](../design/v0.30.3/01_功能设计/F03_内存管理与地址空间.md)，承接 [第三批区间及稀疏状态实现](v0303-chromium-native-vm.md)。

**当前匿名子树的两张静态表已替换为 canonical FrameMeta 管理的动态物理页；正常存续时使用 RO/NX 高直映，通过专用临时窗口写入，并在父链接断开、地址空间失效完成后回收。** 真实 VM 的 aperture 仍为 2 MiB，VM grant 仍最多 8 页。按需扩展的多级页表、Linux mmap 后端、完整 Chromium 构建及浏览器运行尚未完成。

## 1. 本批接入的生产路径

新增 [Tables owner](../../kernel/src/arch/aarch64/production/signed_business/task_vm/tables.rs)，替换 `task_vm.rs` 原来的静态 `VM_MIDDLE`、`VM_LEAF`。不可复制的 `Tables` 持有 root 身份、owner/generation、aperture base，以及用途固定的 middle/leaf 两个 FrameMeta 句柄；它不是第二个物理分配器，也不是通用多 root 的 TableRole 注册表。

| 路径 | 现在执行的行为 |
| --- | --- |
| 准备 | canonical `reserve_batch::<2>` 预检两张普通池表页，逐页 commit、清零，将 RW 直映改成精确 RO/NX |
| 父链接 | 先建立 middle→leaf，再发布 root→middle；两条父链接分别持有被引用表页的真实 `Mapping` 引用 |
| 读取 | 核对当前 owner、root、aperture、精确父链及 RO alias 后，从只读直映读取实际描述符 |
| 修改 leaf | canonical Ledger 校验句柄并持有 `Pin`，临时写窗口借出单个 `Entry`，返回并完成撤窗后才释放 `Pin` |
| 普通失败清理 | root 未发布的准备失败清理已取得的句柄；窗口拒绝、清零失败均有实际 Ledger 行为测试 |
| 退休 | 先检查全部 512 个 leaf 项为空且 middle 无多余链接；撤 root 链并完成 ASID 失效，随后撤 child 链、释放引用、清零回收 |

[真实 VM owner](../../kernel/src/arch/aarch64/production/signed_business/task_vm.rs) 的 prepare、map、fault、fragment、unmap、advance_unmap 和 retire 已改用该 owner。数据帧仍走原来的 FrameMeta 和 BBM/ACK 协议；数据 Pin 与表页编辑 Pin 是不同的职责。表页窗口关闭不代表用户映射已经完成 TLBI，用户映射失效也不代替窗口撤销。

两页预算为 `ANONYMOUS_TABLE_BUDGET = 2`，即当前子树占两张 4 KiB 表页。此预算不能解释为 F03 参考配置的完整每组 128 页预算已经实现：现有 parent/child 的静态 root、image、stack 表和 bootstrap 窗口表仍有各自的固定存储；分层额度、通用页表角色、按需多级扩展和完整 BrowserProfile 的预算绑定仍待完成。FrameMeta 的 40 B 布局、唯一分配权威、Native ABI v3 的 19 个调用及旧 wire/reserved 原义均未修改。

## 2. 临时页表写窗口

[table_window.rs](../../kernel/src/arch/aarch64/table_window.rs) 使用现有每 CPU TTBR1 窗口路径的 slot 1，旧用户复制仍使用 slot 0。二者在 DAIF 屏蔽时检查对方槽位；已开槽的冲突执行 fail-stop，不能清掉另一个操作的描述符后继续。

窗口核对实际 TTBR0 为 `empty_l1`、TTBR1 为本 CPU 的准确根且 ASID 为 0、`TCR.A1` 已设置，以及完整 DAIF mask。物理页必须位于普通池，满足 4 KiB 对齐；实际别名必须为精确 RO/NX Normal 描述符。普通池从 `KERNEL_POOL_END` 开始，处于已验证内核 image alias 范围之外。代码仍通过 `PageAliases` 核对支持的别名，不能只用一个软件布尔值表示保护已建立。

窗口临时映射为内核 RW、PXN、UXN、nG。回调只能读写一个有生命周期的 `Entry`，没有可返回的裸指针接口。成功或错误返回均经过清槽和 `DSB ISHST → TLBI VAE1 → DSB ISH → ISB`，之后恢复 DAIF，再返回调用者释放 FrameMeta Pin。panic/fatal 是 fail-stop；未将其描述为可回滚事务。

进入 EL0 之前，signed-business 调用实际 `closed()` 观察两个窗口槽和当前寄存器。新增 `enter_owned_until_retired` 明确由唯一 owner 在 EL1 停止期间维护映射、失效和生命周期责任，保留原 `enter_pinned_until_retired` 的不可变合约，不默默放宽旧接口。

**保护范围限于本批两张动态表页。** 复用的 bootstrap 窗口 L3、自身根和部分既有固定表仍保留旧的 RW 别名，不能据此声称全内核已经满足 F03 的所有页表无长期 RW 直映要求。这些控制表的写保护与更新路径需要后续单独迁移。

## 3. 断链与回收的顺序

当前 root/ASID 只由既有 CPU2 owner 执行；CPU0 可以在未发布的 staging 阶段完成准备和清理。退休按下列顺序执行：

1. 确认该动态子树没有 live leaf 和额外 middle 链接。
2. 将准确的 root→middle 项置零，保留两个表句柄及父引用。
3. 执行已有 `invalidate_user_asid(OWNER_ASID)`，完成 `DSB ISHST / ASIDE1IS / DSB ISH / ISB`。
4. 通过临时窗口清除 middle→leaf，然后释放 leaf 与 middle 的父 `Mapping` 引用。
5. canonical Ledger 确认剩余引用已结束后，将表页 RO alias 断开、广播失效、恢复 RW、再次失效并清零，最后回到 free。

Arm 对 [TLBI ASIDE1IS](https://support.arm.com/documentation/ddi0601/2024-06/AArch64-Instructions/TLBI-ASIDE1IS--TLB-Invalidate-by-ASID--EL1--Inner-Shareable) 的定义覆盖指定 ASID 的上级转换缓存和最终级非全局条目，并在 Inner Shareable 域传播；它支持此处与非全局用户叶配套的机制选择。官方架构定义和源码中的屏障序列不能替代本项目目标执行证据。

断开 root 后的异常不再作为普通重试返回。此时已有部分效果，owner 和 Ledger 必须继续持有未完成的职责直至 fail-stop，不能丢弃句柄后复用物理页。

### 实施中发现并修复的问题

`signed_business::close()` 先将 `EPOCH` 设为 `CLOSED`，再调用 `abort_prepared()`。最初 Tables 的 CPU0 检查只允许 epoch 0，使合法的未发布清理返回 `Unauthorized`。修复后，当 `PUBLISHED == 0` 时，CPU0 可以在 epoch 0 或 CLOSED 完成已持有职责；`prepare()` 仍只允许 epoch 0。相同真实源码 harness 已取得修前编译成功、运行失败的 RED，以及修后库存恢复、CLOSED 新分配仍被拒绝的 GREEN。

另一个复核修正位于 unmap：PTE 已断开、data Pin 已取得，但 `pending_unmap` 尚未发布时，新增的表身份读取如果失败必须 fatal，不能作为普通错误返回。已修正该分支并完成目标编译；宿主 harness 不执行完整原生 unmap/BBM/ACK 硬件链，未将该源码修正标记为 guest 回归通过。

两页物理预检失败不推进 Ledger 行、代际或游标。整个 `Vm::prepare` 则不承诺任何失败都保持代际逐字不变：若两张表已成功准备，而后续 owned 数据页分配失败，会正确断链回收表页，但已发生的帧代际推进仍然保留。

## 4. 验证结果与证据边界

命令、源码摘要、原始输出及独立复核记录见 [validation.json](evidence/chromium-table-pages-r4/validation.json) 和 [raw-evidence.zip](evidence/chromium-table-pages-r4/raw-evidence.zip)。发布后 CI 的精确 commit/tree 绑定保存在交付收据，避免让提交内容自引用自己的 commit id。

| 验证 | 结果 | 实际覆盖 |
| --- | --- | --- |
| 新 Tables / Ledger 行为 | 16 项通过 | 完整生产 Tables 模块、真实 canonical Ledger、代际与引用、两页预算、失败清理、身份、索引、退休 |
| 窗口纯逻辑 | 3 项通过 | 实际 descriptor 编码、上下文/别名判定及 `Entry` 方法；不运行原生汇编 |
| 两项顺序负控 | 编译成功，分别运行 101，指定断言捕获 | 删除退休 ASID 失效；将 Pin 释放移到开窗之前 |
| Entry 借用逃逸 | rustc 拒绝编译，匹配生命周期诊断 | 实际 `with_entry` 签名及 `Entry` 类型的借用边界 |
| CLOSED 清理修前/修后 | RED→GREEN | 相同 host harness 与真实 Tables、Ledger；CPU 状态和硬件效果是接缝 |
| 既有 VM 方法回归 | 38 项通过；另有两项变异负控通过 | 22 项生产方法、16 项重复 core 用例，Tables/物理/硬件为明确接缝 |
| 上述 Python 入口 | 7 项通过 | 新入口 4 项、旧入口 3 项；不再与内部 Rust 数量重复相加 |
| 完整 kernel-core | 1,038 通过，0 失败，1 既有忽略 | `v0302-candidate`，locked/offline；忽略项为显式 power fixture 导出 |
| 现有 MMU 测试 | 3 项通过 | 真实 descriptor 及用户页检查 |
| 来源、布局及原生接线 | 97 项通过 | 23 + 16 + 58 项既有回归 |
| AArch64 普通内核 | 编译链接通过 | 目标 ELF，无 guest 执行 |
| AArch64 签名目录 / OFF / task services | 编译链接通过，实际 cfg 覆盖核验 | 包含新 table owner 和窗口的真实生产调用者 |
| 两种 V8 profile | 均退出 2，`BLOCKED_NATIVE_RUNTIME` | 13 份参考来源绑定，`native_ready=false` |
| 独立交叉复核 | 两份源码复核完成，已发现问题已处理 | 未升级正式 CyxAudit、G0/G1/B1 或运行状态 |

19 项新 Rust 用例包括叶索引 0、511、512，以及 L2 slot 511 和下一 L1 slot 的两个独立 2 MiB aperture。它验证索引和父链，不表示同一 VM 已能跨 aperture 扩展。

新 harness 逐字编译整个 Tables 源文件，只追加读取句柄的测试观察器；Ledger、MMU 和平台常量来自本轮 Cargo 精确产物，记录 rlib 摘要。稀疏宿主 mmap 只承接页字节；最小 Backing/Layout、CPU 状态、直接 alias PTE、窗口和 TLBI 事件是接缝。真实窗口汇编、硬件 RO 强制、walk-cache 完成及并发隔离没有执行。旧 VM harness 的受控 FrameMeta/表页接缝不并入新测试的真实 Ledger 证明。

测试接线复核还发现：既有 Desktop 和 Validate-current 的全量 Python discovery 会发现新测试，却没有设置其必需的绝对 `RUSTC`。这两处已与 Chromium 专项 CI 一样显式使用 `rustup which rustc`，并保持固定工具链安装及依赖 fetch 在先。专项 CI 执行新测试；本分支未触发的其他工作流不记作已运行通过。

签名目录仍标记 `COMPILE_ONLY_NOT_BOOT_AUTHORIZED`，四份签名实际核验；它只用于编译生产分支。没有将该目录转为启动授权，也没有执行 QEMU、原生 guest、完整 V8/Chromium 目标构建或浏览器。

## 5. 复现

使用仓库固定 Rust 1.95.0，准备 `Cargo.lock` 依赖与 AArch64 target 后，从根目录执行：

```sh
RUSTC="$(rustup which rustc)" CYX_PAGE_TABLE_EVIDENCE_DIR="$PWD/artifacts/chromium/page-tables-host" \
  python3 -B -m unittest -v tests.host.test_chromium_page_tables
RUSTC="$(rustup which rustc)" CYX_NATIVE_VM_EVIDENCE_DIR="$PWD/artifacts/chromium/native-vm-host" \
  python3 -B -m unittest -v tests.host.test_chromium_native_vm
cargo test --locked --offline -p cyxia-kernel-core --features v0302-candidate
cargo test --locked --offline -p cyxia-arch-aarch64 --lib mmu
PYTHONPATH=tools:tests/host:. python3 -B -m unittest -v \
  tests.host.test_chromium_port tests.host.test_chromium_va_layout \
  tools.test_v19_native_security_source
cargo build --locked --offline -p cyxia-kernel \
  --target aarch64-unknown-none-softfloat --features v0302-candidate
python3 -B tools/chromium_port.py layout-check --sandbox-profile cyxiaos-arm64-small-va
```

最后一条仍应退出 2。新 host harness 为链接 libtest，仅在它自己的依赖构建中显式设置 `profile.dev.panic="unwind"`；生产配置保持原值。含签名目录的目标构建完整命令与 cfg 检查位于 [Chromium CI](../../.github/workflows/chromium-port-foundation.yml)。

## 6. 后续实施与回退

下一项是在此表页生命周期之上实现有明确数量上限的按需多级页表：预扣完整路径和组预算，处理跨 L3/L2 边界及部分准备失败，并在最后一个 leaf 退休后回收空表。还需迁移固定 root/窗口控制表的写保护，取得授权 guest 中实际 walk、RO 写拒绝、撤窗和 TLB 回收的执行证据。之后才能扩大 aperture、绑定完整浏览器布局与分层预算，并接通 Linux mmap/mprotect/munmap 等服务。

当前 256 GiB 候选仍超出现有 192 GiB 选址窗口、2 MiB aperture 和 8 页 grant，不能通过只改常量放行，也不能降为不完整 V8 预留或关闭沙箱。回退以本批生产接线、窗口、测试、CI 和来源摘要为一组退回父提交；没有持久介质迁移，不要只回退 hash 或留下新入口与旧表页 owner 混用。
