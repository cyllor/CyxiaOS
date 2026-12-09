# V0.30.3 Chromium 移植第七批：窗口 L3 只读与维护地址空间

日期：2026-12-08。设计基线：V0.30.3 浏览器源码移植修订 0.2。起点提交：`b6492e245f30a8c479ede04e57be341ce56cdcea`。

本批继续 B0/B1 的有界原生实现，接续[固定表封存与窗口祖先校验](v0303-chromium-fixed-tables.md)：为 copy/table 窗口的 L3 控制页撤销日常可写别名，通过每个已支持窗口 CPU 独有的桥接根和维护根完成单槽修改。普通回调只在正常地址空间中运行；开槽、比较失败和撤槽都必须完成维护地址空间的退出。完整 V8/Chromium 目标构建与浏览器运行仍为 `NOT_RUN`。

默认匿名区域保持 2 MiB，显式 `v0303-vm-table-trial` 保持 2 GiB，VM grant 仍最多 8 页。固定页表、动态页表与用户数据页的原生所有权、引用、Pin、预算及退休责任继续由原有所有者承担；本批没有新增 syscall、ASID 分配权或兼容层资源账本。

## 1. 迁移的实际写路径

r6 已封存签名业务的五张固定表，并使运行期根表修改经过 table window；但 copy/table 共用的 L3 控制页仍有 RW/NX 日常别名。两种窗口直接写该控制页来开槽及撤槽，因此尚未形成窗口控制页自身的只读边界。

本批将这些实际控制写入迁至闭合维护事务：[copy_window.rs](../../kernel/src/arch/aarch64/copy_window.rs) 和 [table_window.rs](../../kernel/src/arch/aarch64/table_window.rs) 不再通过正常 L3 指针发布或撤销窗口。`Path::entry()` 仅返回 `*const u64`，供已验证调用方观察槽状态。动态表或固定表的目标描述符，仍由既有有界 `Entry` 在 table window 内修改；目标表权限与控制窗口权限分别验证。

## 2. 三根布局、来源与静态预算

每个支持窗口的 CPU 保存三个 TTBR1 根：正常根 N、桥接根 B、维护根 M。三者共享同一组 RAM、设备与 KASLR 下级表，公共根项逐位相同；不会为维护事务复制另一套公共物理映射。

| 地址空间 | 根槽 258：`HIGH + 2 GiB` | 根槽 259：`HIGH + 3 GiB` | 用途 |
| --- | --- | --- | --- |
| N，正常根 | 原 copy/table 的 L2→L3 | 无效 | 普通 Rust、copy/table 回调与已有业务 |
| B，桥接根 | 无效 | 无效 | 完成旧窗口翻译的本地失效 |
| M，维护根 | 无效 | 专用 L2→L3→当前 CPU 的正常窗口 L3 | 只执行一次有界比较及可选 store |

N 的 root/L2/L3，加上新增 B root、M root/L2/L3，共七张不同的静态页。它们均在 MMU 开启前建立，所有已支持日常别名为精确 RO/NX。M 中只有一个 EL1 RW/NX、Normal、nG 叶，目标固定为当前 CPU 的正常窗口 L3；M 自身的表页没有可写自映射。

[window_path.rs](../../kernel/src/arch/aarch64/window_path.rs) 核对静态范围、完整页、对齐、七页互异及数组边界，逐项比较三根的公共部分，并确认普通 L2、维护 L2、维护 L3 均无额外分支。普通 L3 除 copy slot 0 和 table slot 1 外必须全零。该检查没有把任意静态物理地址变成维护目标。

新增空间为每个窗口组四张 4 KiB 页：

| 编译配置 | 窗口组数 | 新增静态页 | 新增字节 |
| --- | ---: | ---: | ---: |
| 启用既有 secondary copy windows 的业务 family | 8 | 32 | 131,072（128 KiB） |
| 仅 CPU0 窗口的配置 | 1 | 4 | 16,384（16 KiB） |

8 组来自现有 `BOOT_CPUS` 编译容量，包含 CPU0 及七个 secondary 槽，并不宣称实际启动或准入了八个 CPU。槽号只选择本 CPU 的硬件控制页，不生成角色、进程或页的访问权限，也不改变 V0.30.3 统一调度与控制面可选接入的基线。上述页永久保留；事务完成不会释放或重复计费原有固定页。

## 3. 有界维护事务与只读闭环

[window_maintenance.rs](../../kernel/src/arch/aarch64/window_maintenance.rs) 提供真实 Rust 编排，窄[寄存器后端](../../kernel/src/arch/aarch64/window_maintenance_arch.rs) 连接[维护汇编](../../kernel/src/arch/aarch64/window_maintenance.S)。入口只接受 slot 0 或 1；所发布的叶必须精确匹配 EL1 Normal/NX/nG 编码，table slot 必须可写。真实物理页授权仍由原 copy/table 调用者持有。

入口还要求已登记 CPU、确切 N 根、空 TTBR0、完整 DAIF mask，以及固定翻译配置。TTBR1 必须精确等于对齐物理根，因而 ASID 和 CnP 都为零。TCR 除既有 EPD0 位外必须等于 `0x00000002b5593519`；允许 EPD0 的两种状态是为了保留已有停止清理路径，并不放宽粒度、VA 大小或高地址步行配置。

一次交换接受 N、B、M、精确维护槽 VA、期望词和新词，返回观察到的旧词。其顺序是：

1. 完成先前普通内存访问，切到 B，执行 ISB、本地 `VMALLE1`、DSB NSH 和 ISB。
2. 切到 M 并执行 ISB；读取一个 64 位槽，仅在观察值等于期望值时写入新值。
3. 完成描述符写入，切回 B，再完成 ISB、本地 `VMALLE1`、DSB NSH 和 ISB。
4. 切回 N 并执行 ISB，随后才返回 Rust。

汇编是 23 条指令的闭合路径，没有栈访问、literal load、外部调用、重试或 B/M 内的提前返回。比较失败只跳过 store，仍经过同一恢复尾部。所有 TTBR 写之后均有 ISB；两个会变化的高地址分支在 B 中同时无效，公共执行映射保持不变。

成功的一次窗口租约由两次交换构成：先 0→valid 开槽，恢复 N 后执行回调，再 valid→0 撤槽。没有 valid→different-valid 直接替换。普通回调开始之前，维护别名已经失效；回调的普通返回值和 Err 值都必须等待撤槽完成。CPU、完整翻译上下文和两槽状态在各阶段精确核对；回调不能阻塞、迁核、进入 EL0、改写控制页或重新进入任一窗口。

协议依据与工程选择分开记录：[Arm 内存管理指南 §8.1–§8.2](https://documentation-service.arm.com/static/670e4dc89fbc7343d3e4cee1) 要求撤销有效翻译后完成相应失效和同步；[TTBR1_EL1 的 CnP 定义](https://support.arm.com/documentation/ddi0601/2022-12/AArch64-Registers/TTBR1-EL1--Translation-Table-Base-Register-1--EL1-) 允许 CnP=0 时各 PE 的对应表项不同。固定 [Linux BBM 宏](https://linux.googlesource.com/linux/kernel/git/torvalds/linux/+/1200d84f4c0a929a0780180d25063d93773be79c/arch/arm64/include/asm/assembler.h) 展示了防止旧、新 partial walk 并存的无效中间态做法。本批选择保留公共执行映射的 B，不把公开资料当作具体实现已经得到硬件证明。

## 4. 故障终止、撤窗与退休边界

两槽冲突、比较结果不符、CPU 或上下文改变、父链或别名不符，都不能通过清掉未知所有者的槽来恢复。开槽后的异常状态进入既有 fail-stop；没有可返回的错误分支绕过已发布窗口的撤销。panic 与同步 fault 不承诺回滚，也不生成成功关闭或回收证明。

[异常向量](../../crates/arch-aarch64/src/vectors.S) 在普通分派前识别 B、M 根范围并进入 emergency。ASID=0、TTBR0 空不能使维护上下文获得普通同步恢复资格。公共映射保留代码、可信 scratch、emergency 栈和终止协调所需地址；故障分支不会 ERET 回到维护事务继续普通工作。

本地 `VMALLE1` 只在当前 PE 执行，没有向其他 CPU 广播失效。它撤销此硬件窗口的旧翻译，不能替代被编辑用户根的 ASID 失效、跨 CPU 退休 ACK 或 FrameMeta 引用清退。调用者原有 Pin、Mapping 责任、预算、失败保管及物理回收顺序继续有效。copy 的软件状态机只有在维护交换正常闭合后才完成其本地撤窗阶段。

## 5. 验证、负控与性能记录

机器可读验证清单见 [validation.json](evidence/chromium-maintenance-window-r7/validation.json)，冻结 RED、实际宿主执行、目标编译、ELF 检查和原始日志见 [raw-evidence.zip](evidence/chromium-maintenance-window-r7/raw-evidence.zip)。发布提交、tree 与同提交 CI 结果由交付收据单独绑定，避免提交自引用。

| 验证 | 本轮结果 | 证据范围 |
| --- | --- | --- |
| r6 冻结源码的行为 RED | 2 项均编译退出 0、运行退出 101；新版本对应 GREEN | 冻结起点源码执行实际 Path；两项是同一 RO 不变量的两面，不计为两个独立漏洞 |
| 实际维护 Rust 编排与完整 Path | 13 项通过，宿主 CPU0–CPU3 | 运行完整生产编排与路径检查；架构寄存器及闭合交换为明确接缝 |
| 固定／动态页表、账本及入场回归 | 44 项通过 | 沿用真实 Tables、固定表、canonical Ledger 与有界硬件接缝 |
| 原 Vm 方法回归 | 44 项通过：28 个 Vm 方法、16 个重复核心区间用例 | 不将既有接缝测试计为真实 MMU 或 guest 执行 |
| 定向运行与编译负控 | 9 项运行负控均 compile 0/run 101；3 项编译负控命中借用诊断 | 必须区分运行断言失败、编译拒绝与无关错误 |
| AArch64 编译链接 | 原有 6 配置 + 1 个明确保留例程的 KASLR 产物通过；摘要及 cfg/features 已绑定 | 覆盖真实调用者及单组／八组布局；fixture 仍仅供编译 |
| 链接 ELF 的维护布局与 trampoline | 7 份布局通过；2 份完整 23 条机器指令通过；33 次 ELF 负控拒绝 | 核对实际符号、静态容量、机器指令及分支恢复尾部 |
| 链接 ELF 的 B/M 异常终止守卫 | CI 对 7 份实际 ELF 反汇编核验；本地 vector oracle 初批 12 项、KASLR 补充后 19 项；ELF 边界 23 项通过 | 核对普通分派前的真实守卫；不计为已触发硬件 fault |
| kernel-core、来源、接线与格式 | core 1,062 通过／1 既有忽略；MMU 3、来源接线 97 通过；fmt/diff 通过 | 不累加 Python 驱动数与其内部 Rust 测试数 |
| 设计同步、V8 profile 与同提交 CI | 设计同步及 17 自测通过；两种 profile 均退出 2；同提交 CI 另由交付收据绑定 | 保留 BrowserProfile 阻断与正式工程门状态 |

本批还收紧了编译证据的解释。公开测试签名的业务夹具不含 `cyxia_lifecycle_package_signature`，原有 `verify_lifecycle_packages` 与 `snapshot_authority` 明确返回 Unauthorized；链接优化因此可裁掉窗口调用。r6 业务产物也存在这一现象。初次把四种业务编译配置都要求为实际维护例程消费者的检查被正确拒绝，原日志保留；没有补造签名或把拒绝改成允许。普通 diagnostic 产物保留真实消费者，另外用 `--undefined=cyxia_window_maintenance_exchange` 明确保留一份 KASLR 例程，仅证明其真实机器码、链接位置与 8 槽布局。该额外产物不证明业务入口可达。

既有 `diagnostic + KASLR` 组合在 `boot.rs` 有编译拒绝；试探编译确实退出 101，该限制保持。KASLR 产物是 `ET_DYN`，新增 `inspect_linked_kernel` 仅用于固定布局静态审查，仍要求确切物理入口、加载范围、W^X 和无解释器；原 `inspect_elf`、boot profile 和默认向量检查入口继续只接受 `ET_EXEC`。这些检查不验证运行期重定位或授予启动权限。

35 个检查器单元用例由 12 个向量判定用例和 23 个 ELF 边界用例组成，不与宿主 Rust 测试数相加。7 份实际产物的布局负控各 3 次，普通 diagnostic 与显式保留的 KASLR 产物另各 6 次指令变异，共 33 次；同一种变异跨配置重复执行，不计作 33 种独立场景。本地未安装对应 LLVM 反汇编组件，完整异常向量的实际反汇编检查交给固定 Rust 工具链 CI，其实际结果由同提交交付收据记录。

宿主测试执行真实 Rust 代码；链接符号选择、寄存器、闭合架构交换及硬件效应保留明确接缝。ELF 检查器检查实际编译产物，不以源码中出现指令字符串替代机器码证据；但编译、反汇编和宿主模拟均不代表该目标指令已经在 guest 或实机执行。

维护宿主 fixture 使用 CPU0–CPU3 的显式地址选择，不执行生产 `for_cpu` 的链接符号及数组边界选择，也不以四个宿主槽代替八组编译容量证明。生产 copy/table 外层调用者由真实 AArch64 构建覆盖；维护宿主回执不宣称执行了 `copy_fragment`、`with_descriptors` 或 canonical Ledger 生命周期。八组／单组静态布局与指令顺序由目标 ELF 检查单独举证。

首个发布提交 `0d6aad00b51c5acaab8eec72f1c996d1e3a292c7` 的干净 CI 完成全部宿主测试、设计同步和七份原生编译；完整异常向量检查通过前四份产物后，在 KASLR 上以 `EL1 vector base writer set differs` 失败。原因是原向量检查器只枚举 `high_entry`、`secondary_high` 的两个 VBAR 写入点，未覆盖既有 KASLR 提交阶段安装临时故障向量和搬移后向量的两处写入。这是检查器配置覆盖缺口；初次 native job 仍据实记为失败。

后续修复要求 KASLR 特有符号完整成组，核对固定物理 RX 单页中的 368 字节 commit、完整 16 槽故障表及停机目标，高位 RX 中的 36 字节 resume，以及永久 slide 存储。检查器逐条匹配完整 handoff 汇编，追踪 x28 由 `Handoff.vbar` 的 +72 字节字段取得且未被改写，精确允许四处 VBAR 写入，仍拒绝额外写入者。它不验证运行期 Handoff 值或执行重定位。新增七项检查器测试覆盖未知写入点、坏故障入口、寄存器污染、缺同步、恢复绕过、残缺符号和错误范围，向量单测由 12 增为 19；与 23 项 ELF 边界测试合计 42 项。原失败 CI 的实际 ELF 与完整反汇编在新检查器下通过，旧检查器的同输入失败也予以保留。

此修复仅调整检查器、测试、CI 依赖追踪和实施证据。生产 Rust、汇编及其 30 份 VA 来源摘要没有改动；原始本地验证清单保持历史身份。补充详情见 [ci-vector-fix.json](evidence/chromium-maintenance-window-r7/ci-vector-fix.json) 与 [ci-vector-fix.zip](evidence/chromium-maintenance-window-r7/ci-vector-fix.zip)，修复后的最终提交 CI 另由交付收据绑定。

Chromium 和 v0.30.3 设计同步工作流的 push／PR 路径均包含本实施文档及 r7 证据目录，确保这些文件单独变更时也触发验证。交付时分别读取同一最终提交上的原生、宿主及设计同步结果；早期失败与中间提交的结果不替代最终检查。

性能尚未测量。当前正确性实现反复检查完整有界 Path；一次成功租约有两次闭合交换、八次 TTBR1 写和四次本地 `VMALLE1`。全本地失效也会影响本 CPU 已缓存的其他 ASID 翻译，因此会有重新填充成本。静态有界、编译成功或辅助模型通过均不能用于声明时延上界、吞吐收益或实时预算达标。后续优化必须保留来源、上下文、撤窗和退休判据，并在冻结配置下测量。

## 6. 复现、剩余范围与下一项

固定 Rust 1.95.0、Clang、Cargo.lock 与工具缓存后，可执行实际维护编排、页表与原 VM 宿主测试：

```sh
RUSTC="$(rustup which rustc)" \
  CYX_WINDOW_MAINTENANCE_EVIDENCE_DIR="$PWD/artifacts/chromium/maintenance-host" \
  python3 -B -m unittest -v tests.host.test_chromium_window_maintenance
RUSTC="$(rustup which rustc)" \
  CYX_PAGE_TABLE_EVIDENCE_DIR="$PWD/artifacts/chromium/page-tables-host" \
  python3 -B -m unittest -v tests.host.test_chromium_page_tables
RUSTC="$(rustup which rustc)" \
  CYX_NATIVE_VM_EVIDENCE_DIR="$PWD/artifacts/chromium/native-vm-host" \
  python3 -B -m unittest -v tests.host.test_chromium_native_vm
```

真实编译顺序、Echo 编译输入及 fixture 配置见 [CI 工作流](../../.github/workflows/chromium-port-foundation.yml)。原生 ELF 和相应编译回执生成后，使用 [维护与异常产物检查入口](../../tools/chromium_window_maintenance_ci.py) 绑定实际 ELF、cfg/features 与反汇编；该入口不启动 guest。

本轮未执行 QEMU/guest、真实 RO fault、硬件 walk-cache/TLB 验证、跨 CPU 退休故障试验、完整 V8/Chromium 目标构建或浏览器。正式 CyxAudit、工程门与 BrowserProfile 的目标准入状态保持原值。原生 `role_loader` 固定表、RAM 映射表、其他 bootstrap 表及全内核页表写保护仍未全部迁移。

下一项是对已冻结三根协议补充目标侧负向验证与停止／退休证据，然后继续完整 VA 布局、资源预算和 Linux/POSIX 后端。256 GiB 小 VA 候选仍超过现有 192 GiB 匿名选址窗口；此次控制页封存不扩大虚拟地址容量，也不自动授予浏览器运行能力。
