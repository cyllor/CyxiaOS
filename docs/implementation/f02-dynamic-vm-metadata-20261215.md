# F02/F03 集成补充：dynamic runtime 完整页面责任与元数据

## 结果和范围

基线为 `19f6e3cf796a0b695b6cd8a70cb3e7263f3f0b6a`。原 dynamic-epoll
签名 ELF 的 `V0303_KERNEL_METADATA_REPORT` 为 **564,765 / 524,288 B**，
生产 `check_charges` 因超限 **40,477 B** 返回 `Err(Exhausted)`。

本项在同一真实 AArch64 `v0303-dynamic-channel-trial` 完整组合下，经过
unsigned → PUBLIC fixture lifecycle 签名 → signed release 重构建，得到
**509,693 / 524,288 B**，减少 **55,072 B**，余量 **14,595 B**。
原运行时准入门保留，并将相同聚合上限加入这个组合的构建期检查。

最终签名 ELF SHA-256：
`7cb57e0646a1fe9aff704cf91e06c609b155100561d83f073a171fd74ed31397`。
原失败 ELF SHA-256：
`8332dce633035b733daef6158bb296821fe13dbdca759bdfb6e757f4823665db`。

这是内部元数据表示修复及实际构建验证。独立候选阶段没有运行 Guest，没有修改 CI 阈值、
Profile、线程、FD、pipe、VM 槽或配置额度，也没有更改 wire/media 格式。
不据此宣布应用生命周期、真实 FrameMeta/PTE/TLB 执行或浏览器工作流通过。
`formal_verdict=false`，原有原生运行失败继续保留。

集成到 `b65c460219cdc3845d19cc5f3068c8fdc91b52fc` 的三项调度修复之后，
已逐字核对候选 `cc115d757a0b16bfb6672316be37a4dab0fc4b35` 的全部 9 个
代码/测试文件，保留原 scheduler SHA-256 `39460561e0a17a2955eac65064de7fcbd8ba89d126aa9fa1df29bf18bce06bc5`。
工作区格式检查通过；159 个来源绑定及 107 个传递证据引用均与实际文件相符。
这些集成前置检查见 `evidence/f02-dynamic-vm-metadata-20261215/integration-preflight.json`。
后续原生执行必须使用发布后的组合提交、独立重建的 ELF 和自己的 capture 记录。

## 为什么旁表只需 8 项

新表示仅在 `v0303-browser-runtime-trial` 且没有 `v0303-browser-image-trial`
和 `v0303-native-fork-vm-trial` 时启用。其 `VmPool::ADDRESS_SPACES == 1`
由生产常量断言检查；`PendingFrames` 保留在该 root 的 `VmState` 内。
Thread context 通过 `runtime_current_space` / `runtime_space_for` 选择相同 owner，
再经 `key_for_space` 和 `with_space` 取得已校验的独占 VM 投影，旁表不按 CPU
或线程复制，也不是全局静态权威。

所有 2,304 个稀疏行仍各自内联一份完整身份，可以同时保管 2,304 个 pending-only
责任。不能把 pending 数量缩成“每个 context 一个”：信号可以在 deferred fault
之后改写 PC，使旧 pending 保留而新地址继续缺页。原 image-only 的 520 项
pending 旁表没有扩展到当前组合。

当前 cfg 中，唯一长期同时保管独立 reservation 与 mapping 的创建点是
`Vm::map` 的 MapOwned。`owned_mapped` 只准许一个 owned set，`page_count`
来自初始化时的 `reserve_batch::<MAX_PAGES>` 和 `owned[MAX_PAGES]`，上限为 8。
`pending_unmap`、`pending_protect` 和执行集合守卫阻止在旧责任尚未退休时建立新 set。
unmap 完成后按所有 `mapping.owned` 重新计算 `owned_mapped`，包含已经 invalid
但尚未退休的映射，不能因 `present=false` 就归还旁槽。

因此，仅将 MapOwned 的独立第二份 pending handle 移到该 root 的 8 项旁表。
每个 handle 完整保留 table、index、owner slot、owner generation、frame generation；
主记录仍保存全部 64 位物理地址。旁表索引不离开受保护的 root 页行，当前 cfg
没有跨 continuation/owner 保存 PageState 副本；保管和 ledger 操作仍使用完整 handle。
fork、arena、image 和纯 dynamic SDK 继续使用原表示。

## 转换和失败语义

`PageState::has_reserved` 和 `reserved_handle` 统一读取行内 pending 或独立第二责任。
缺失、越界的旁槽返回 `Stale`，不能回退到 mapping 的身份。

MapOwned 在原有 destination 扫描中累计需要的第二责任数，随后在
`prepare_range`、`retain` 和页表发布前调用 `check_owned`。独占 VM 借用覆盖预检到
`hold_owned` 的全过程，已发布映射之后不会出现新的可恢复容量失败。

普通缺页和 runtime image 使用 `publish_from_pending`，在独占 VM 借用内无分配地
把主记录转为 mapping，同时结束 pending 标记。它不会先借第 9 个旁槽再清除。
共享 source 仍先把帧交给 backing owner 再清 pending；没有新增
“pending handle 必须等于最终 mapping handle”的假设。protect/JIT 的已有映射更新
继续调用 `set_mapping`，不能覆盖行内 pending。

`drop_page` 仍依次完成 Mapping 引用、retirement Pin、普通映射帧 reclaim 和
独立 reserved reclaim。cleanup stage 3 必须在 reclaim 真正成功后才清旁槽。
Busy、外部 Share/Pin、缺失身份及重试不会提前清责任或重复 release；收据重放和
最终行退休沿用原 owner 路径。

## 实际大小

完整 ELF 的 immutable VM report 与 KernelMetadata report 直接提供以下计量，
并非用 feature-disabled owner 常量估算聚合值。

| 项目 | 原值 | 新值 |
| --- | ---: | ---: |
| `PageState` | 72 B | 48 B |
| `Option<PageEntry<PageState>>` | 80 B | 56 B |
| 全部 2,304 个 sparse 行 | 184,320 B | 129,024 B |
| 第二责任旁表 | 0 B | 224 B |
| `VmPool` 其他常驻部分 | 86,976 B | 87,200 B |
| `VmPool` 全部常驻字节 | 271,296 B | 216,224 B |
| Continuation | 1,728 B | 1,728 B |
| VM 完整计量 | 273,024 B | 217,952 B |
| KernelMetadata 聚合 | 564,765 B | 509,693 B |
| KernelMetadata 上限 | 524,288 B | 524,288 B |

最终 VM report 仍为 revision 5、MAX_PAGES 8、sparse 2,304、region 64、
receipt 128、completion receipt 32、table path 118、VM limit 458,752 B。
fork metadata 在此 cfg 为 0。`(80−56)×2304−224 = 55,072 B` 与真实聚合差值一致。

## 验证和证据身份

实际缺口 RED 是原签名 ELF 的 564,765 B 输入生产 `check_charges` 得到
`Err(Exhausted)`，以及仅加入同一 512 KiB 静态门后完整 AArch64 构建得到 E0080。
2304 pending、MapOwned、重试等责任语义在原代码也通过；80 B 大于 56 B
属于表示目标 RED，不将尺寸断言包装为另一个行为缺陷。

新增 `tests.host.test_dynamic_vm_metadata` 执行真实 VM 方法，显式沿用已有 ledger、
table、缓存及传输 host seam。四项正例覆盖：2304 次独立第一轮 fault；8 组双责任
满载时普通 pending 发布及 admission/commit 失败保管；stage 3 的 Share 阻挡、重放和
8 槽复用；两代次、table/index/owner 极值、超过 4 GiB 的 PA 及坏旁槽。
三个独立 mutant 均成功编译后按预期运行失败：丢弃原 reserved、提前 clear、发布时
临时借第 9 槽。实际代码的 Python 两项包装测试通过。

| 验证 | 结果与范围 |
| --- | --- |
| 新正例与 mutant | 4 个 Rust 正例通过；3 个 mutant compile=0/run=101 |
| browser runtime 现有矩阵 | 5 个 Python 方法通过，含 image、segmented、browser、SDK、nonbrowser |
| 其他既有 VM 矩阵 | 27 个 Python 方法通过，含 sparse、pool、arena、owner、fault cost、reclaim 与原负控 |
| AArch64 旧组合 | 匹配各自 fixture 的 fork-vm、group-arena、native-ipc `cargo check` 全通过 |
| dynamic-channel 完整构建 | 最终 unsigned 与 signed `cargo build --release` 全通过 |
| 完整签名 ELF 生产准入函数 | `check_charges` 通过，VM 容量字段保持原值 |
| 源与签名绑定 | 构建前后 9 个变更代码/测试输入 hash 一致；真实 driver 验证 feature/cfg、roster 与嵌入签名 |

最终格式化只涉及修改区域及两条说明注释；格式化前后 unsigned 和 signed ELF
分别字节相同。四项新行为与三个 mutant 在格式化后的最终源重新执行并绑定输入。
5/27 现有回归及三个旧组合检查保留其精确格式化前源副本和日志，不伪称它们绑定
不同文本 hash。初次新增 Handle 导入与 host facade 命名空间不匹配的编译失败亦保留，
不计为缺陷 RED。完整 browser image 签名 fixture 未取得，本项没有为其虚构原生构建。

证据位于 `evidence/f02-dynamic-vm-metadata-20261215/`：`validation.json` 绑定完整
原始日志包、源码、fixture 输入、命令及退出码；`validation-evidence.tar.gz` 保留
RED、最终 GREEN、mutant、回归、构建及中间失败。完整 ELF 保存在交接的独立证据
目录中，摘要见 validation；不把这些构建证据当作 Guest PASS。

## 重现入口

固定 Rust 1.95.0、`aarch64-unknown-none-softfloat`，保留 Cargo 默认 features。
环境为 `CYXIA_CONTROL_PLANE=off`、独立 `CYXIA_STARTUP_CATALOG_DIR` 与
`CARGO_TARGET_DIR`；完整路径、fixture manifest 和 wrapper 身份见 validation。

```sh
cargo build --locked --offline --release -p cyxia-kernel \
  --target aarch64-unknown-none-softfloat \
  --features v0303-dynamic-channel-trial --message-format=json-render-diagnostics

python3 -B tools/v0303_linux_process_fixture.py sign-lifecycle \
  --fixture FIXTURE --message COMPILED_LIFECYCLE_MESSAGE

# 同一命令重新构建 signed kernel；核对 roster、完整 cfg 与嵌入签名。
CYX_DYNAMIC_METADATA_ELF=SIGNED_KERNEL \
  python3 -B -m unittest tests.host.test_dynamic_vm_metadata -v
```

`CYX_NATIVE_VM_EVIDENCE_DIR` 保留 host 原始源码/输出/输入摘要；
`CYX_DYNAMIC_METADATA_EVIDENCE_DIR` 保留实际 signed ELF charge 测试原件。
普通 host discovery 会运行行为和 mutant；没有显式 ELF 输入时独立 charge 检查
明确 skip，而完整 dynamic 生产构建始终消费新增静态聚合门。

CI 的 `Native dynamic SDK` host-contracts 与 `Chromium port foundation` VM host
列表已显式加入该模块，后者的 push/PR paths 也包含该新测试。动态 driver 只在
`dynamic-epoll` 的实际 signed build、签名和 workload 输入检查之后，将同一
`kernel.elf` 交给 charge 单方法，并保留 `metadata-charge/` 原始记录；随后继续原
120 秒 Guest 与既有 capture 判定。没有重复构建，也不把 2304×56 的布局要求应用到
仍保留原表示的 `dynamic-sdk` case。
