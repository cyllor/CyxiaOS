# V0.30.3 Chromium 移植第六批：固定表封存与窗口祖先校验

日期：2026-12-08。设计基线：V0.30.3 浏览器源码移植修订 0.2。起点提交：`68704c9e21a9e4c402197640db5721ba61c47c23`。

本批继续 B0/B1 的有界原生实现：签名业务地址空间的五张固定表在初次建表后撤销可写别名，运行期根表修改经过专用临时窗口；同时补齐窗口根表的启动只读配置和祖先路径检查。默认匿名区域仍为 2 MiB，显式 `v0303-vm-table-trial` 仍为 2 GiB，VM grant 仍最多 8 页。完整 V8/Chromium 目标构建与浏览器运行均为 `NOT_RUN`。

## 1. 已解决的实际写路径

上一批真实 `Tables::prepare` 会接受仍有 RW 内核别名的固定根表，实际 `prepare_range` 也会直接写根表。这两项旧行为均使用冻结的 r5 生产源码取得编译成功、断言失败的行为 RED。本批保留原始输入和日志，验证从这些具体路径迁移到受保护编辑。

每个 `signed_business::Backing` 的固定集合为 root、image_middle、stack_middle、image_leaf、stack_leaf，共 5 页。普通业务包、启用时的 task-services child 及 file owner 都保存已封存的 `Root`。原生 `role_loader` 的另一套固定表不属于本次迁移。

初次 staging 只允许 CPU0 在未发布阶段进行：先核对确切 Backing 白名单、任务身份、业务启动代次、CPU slot、ASID、五个成员偏移、规范账本来源、全部已支持别名及五页全零，再形成可写引用。完成编码后先预检所有五页，再撤销直映和可选 KASLR 镜像别名，完成失效，发布精确 RO/NX 描述符并再次完成失效，最后交出只读表集合的 token。重复 staging、部分编码后的重试或已封存 Backing 都会拒绝。

## 2. 静态来源与运行期权限

新增的 `StaticPage` 是来源凭据。它绑定唯一且不复用的 Ledger 注册、行索引与静态 class，要求完整 4 KiB 页位于明确注册的区间，并要求 FrameMeta 行恰为无 owner、零代际、零引用的永久行。普通空闲池、pool mirror、未登记空洞、错误 class 和 DMA 已占用页均不能得到这一凭据；取得凭据后发生 DMA claim，也会使重新校验失败。

该类型不产生普通 Handle、动态 Pin、物理分配或回收权限，FrameMeta 的 40 字节布局保持。固定表的具体用途由原生 `fixed_tables` 的 Backing 白名单及五个成员偏移补充证明。`Root` 进一步绑定 actor、业务 epoch、slot、ASID 和初始 image/stack 根链接；file owner 的角色代际与业务 epoch 分别保存。

运行期写根表时持有真实 canonical Ledger 的借用。窗口回调只得到有界 `Entry`，没有可变 Ledger，因此不能在写窗口内把表页改认领为 DMA。动态子表的 Mapping 责任先取得；未能发布根链接时确认该链接仍为零后撤销该责任。成功发布及拆链仍完成原用户 ASID 失效，随后才能释放动态帧及预算。

EL0 入场检查五张表的精确 RO/NX 别名、固定根链接和实际两槽关闭状态。正常 Ledger 争用产生可重试的未入场结果，并据实结算调度；已关闭业务代次不获得新入场。清理与新入场分开：CPU0 已有的未发布清理责任及已停止业务任务的退休责任，在 CLOSED 后仍可完成。

## 3. 清理、失败与并发边界

普通业务退休、child 断开和 file owner 退休都通过同一有界根表清理路径：最多扫描 512 项，对非零项逐个借窗清零，关闭写窗口，完成对应用户 ASID 失效后才继续 scheduler/receipt 退休。中途出现可返回错误时仍执行已修改根表的 ASID 失效；不把未完成的责任当作成功释放。

未 staging 的 child 不持有 Root，也不需要虚构静态页写权限。已 staging 的 child 在 CPU0 abort 时先断开；动态 VM 按原顺序退休，再清理 owner 根表。固定物理页继续永久保留，既有固定预算不因根表清零而退还。

静态 Ledger gate 覆盖 CPU0 staging/abort 和此历史业务切片的 CPU1–CPU3；每次实际写入仍要求匹配的 Root 绑定。正常争用等待发生在取得账本之前。动态 VM 继续消费原有 `with_business_ledger` 借用，避免递归取得同一 gate。这里的历史 CPU2 VM owner 不改变 V0.30.3 统一调度与可选控制面的设计基线，也未实现进程迁核。

## 4. 窗口祖先与尚未迁移的表

启动代码在 MMU 开启前完成建表，随后为 `high_l1` 及现有 copy-window 根/L2 祖先保留只读、不可执行的内核别名。共享 `window_path` 在 copy、table-edit 和关闭检查中核对：

- 本 CPU 的确切 TTBR1 根、空 TTBR0、内核 ASID 0、TCR.A1 和 DAIF 条件。
- root、L2、L3 为三张不同、对齐且位于静态 RAM 范围的完整页。
- root[258] 指向确切 L2，L2[0] 指向确切 L3。
- root/L2 所有已支持别名为精确 RO/NX；窗口 L3 为当前实现所需的精确 RW/NX。
- copy slot 0 与 table slot 1 均无冲突，所有正常返回及回调错误均先撤窗。

窗口 L3 仍负责开关临时槽，保留 RW/NX；本批没有增加新的永久可写自映射。其自身只读迁移需要独立维护地址空间和切换协议，不能只翻转权限位。RAM 映射表、其他 bootstrap 表、控制角色固定表及全内核所有表的写保护仍未完成。上述检查不代表硬件 RO fault、真实 walk-cache/TLB 完成或跨 CPU 退休 ACK 已取得目标证据。

## 5. 验证、负控与证据边界

机器可读结果与源码身份见 [validation.json](evidence/chromium-fixed-tables-r6/validation.json)，冻结 RED 输入、宿主执行、负控、实际编译与日志见 [raw-evidence.zip](evidence/chromium-fixed-tables-r6/raw-evidence.zip)。发布提交、tree 和同提交 CI 结果由交付收据单独绑定，避免提交自引用。

| 验证 | 本轮结果 | 证据范围 |
| --- | --- | --- |
| 固定/动态表、来源、别名、窗口与入场宿主行为 | 42 项通过 | 完整 fixed_tables/Tables/window_path、真实 Backing、PageAliases 方法与 canonical Ledger；含实际 retry/enter 函数的 Busy/CLOSED 拒绝与无副作用检查 |
| 原 Vm 方法回归 | 44 项通过 | 28 个既有 Vm 方法用例、16 个重复核心区间用例；不执行 Vm::prepare 或固定表 seal，后两者分别由编译及上行表测试覆盖 |
| 运行负控 | 6 项均编译成功、运行退出 101 并命中目标断言 | 漏 ASID 退休、提前 unpin、漏镜像 alias 写入、漏根祖先检查、丢失 eager commitment、遗留 fault row |
| 编译负控 | 3 项均退出 1，匹配目标借用诊断 | 普通 Entry 逃逸、静态 Entry 逃逸、持静态写窗口时可变借用 Ledger |
| Python 宿主驱动 | 11 项通过 | 上述两套测试的 8 + 3 个入口，不与内部 Rust 数量重复相加 |
| kernel-core | 1,062 通过、0 失败、1 项既有忽略 | 新增 7 项严格静态页凭据测试包含在总数中 |
| MMU / 来源与接线 | 3 / 97 项通过 | 原描述符测试；固定源码、VA 布局、原生安全接线 |
| AArch64 编译矩阵 | 6 种配置编译链接成功 | 实际 cfg/features、ELF 摘要及全程未变的生产输入均记录 |
| 设计同步与格式 | 通过 | 设计同步静态校验及 17 个自测、cargo fmt、diff check；无正式门提升 |
| 两种 V8 profile | 均退出 2 | 26 份参考源码精确绑定；`native_ready=false`、目标运行 `NOT_RUN` |

宿主表测试编译真实 Tables、完整 fixed_tables、规范 FrameMeta/预算和实际 Backing。真实 `PageAliases::read/write` 覆盖直映与镜像双别名；符号地址解析、寄存器、窗口指针和 TLBI 效果仍是明确接缝。生产窗口路径的纯校验与实际静态凭据也执行负向用例。Vm 方法测试保留其原有 Tables/FrameMeta/用户复制接缝，不计为原生硬件通过。

原生编译覆盖默认、CPU0 diagnostic 窗口检查、catalog/task-services、显式 2 GiB trial、trial + KASLR + file owner，以及不启用 prototype-memory/task-services 的裸业务包。每项核对实际 build-script cfg 和最终 executable features；KASLR 使用 PIC/small code model。新 file-owner fixture 复用仓库真实测试程序和公开测试签名，核对 ELF、manifest 及签名；仍为 `COMPILE_ONLY_NOT_BOOT_AUTHORIZED`，不创建 lifecycle 授权或启动磁盘。

首次发布提交 `2077083d7c9d6331d53c21048a54dd87d9652f23` 的干净 CI 暴露了本地缓存掩盖的诊断依赖：`sec_n_broker.rs` 通过 `include_bytes!` 嵌入 `cyxia-local-echo`，工作流却没有先构建该 ELF。该次源码与宿主测试、设计同步成功，native job 在 diagnostic 编译处失败，不能记为完整 CI 通过。修复为安装额外的 `aarch64-unknown-none` target，在诊断内核前使用固定 Clang 和既有 `build_guest(False)` 显式生成普通 Echo 编译输入，并将其源码、依赖及 helper 加入触发路径。guest 的编译参数只作用于子进程；随后内核仍使用 softfloat target。

补充验证在最初不存在的独立 `CARGO_TARGET_DIR` 中成功生成真实 Echo ELF，再以该新输入完成 diagnostic 内核编译；实际编译产物含 `v020-production-diagnostic`，且 `fresh=false`。内核这一步复用本地其他依赖缓存，不计为完整干净构建。修复未修改生产 Rust，也未执行 guest。首次失败日志、新输入身份和本地复验见 [ci-input-fix.json](evidence/chromium-fixed-tables-r6/ci-input-fix.json) 与 [ci-input-fix.zip](evidence/chromium-fixed-tables-r6/ci-input-fix.zip)；修复后最终提交的干净 CI 结果另由交付收据绑定。

KASLR 的新增编译还命中了实际跨编译单元链接错误：fault vectors 引用的 `boot_halt` 原为本地汇编符号。本批将定义导出并设为 hidden，保持 PIC/small 与原链接参数，随后该配置成功链接；编译 RED 与最终 GREEN 分别保留。

本轮未执行 QEMU/guest、完整 V8/Chromium 目标构建或浏览器。宿主行为、编译、开发交叉复核和正式 CyxAudit/目标验收分别记录；所有正式工程门与 BrowserProfile 准入状态保持。

## 6. 复现与下一项

固定 Rust 1.95.0、Clang、Cargo.lock 缓存及 AArch64 target 后运行：

```sh
cargo test --locked --offline -p cyxia-kernel-core --features v0302-candidate
RUSTC="$(rustup which rustc)" CYX_PAGE_TABLE_EVIDENCE_DIR="$PWD/artifacts/chromium/fixed-tables-host" \
  python3 -B -m unittest -v tests.host.test_chromium_page_tables
RUSTC="$(rustup which rustc)" CYX_NATIVE_VM_EVIDENCE_DIR="$PWD/artifacts/chromium/native-vm-host" \
  python3 -B -m unittest -v tests.host.test_chromium_native_vm
python3 -B tools/chromium_native_compile_fixture.py \
  --output artifacts/chromium/file-owner-compile-fixture \
  --clang /absolute/path/to/clang --rustc /absolute/path/to/rustc \
  --with-task-services --with-file-owner
```

完整编译矩阵和 cfg 判定见 [CI 工作流](../../.github/workflows/chromium-port-foundation.yml)。两个 V8 profile 的 `layout-check` 应继续退出 2，输出 `BLOCKED_NATIVE_RUNTIME`；256 GiB 候选仍超过 192 GiB 匿名选址窗口。

后续优先完成窗口 L3 的维护地址空间协议及目标负向验证，再推进完整 VA 布局、资源预算和 Linux/POSIX 后端。扩大窗口或配额必须配套真实所有者、失败回收与目标证据；不会因本轮固定表封存而自动获得浏览器运行能力。
