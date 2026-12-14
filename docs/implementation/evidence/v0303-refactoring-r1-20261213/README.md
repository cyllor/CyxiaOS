# V0.30.3 重构 R1：首批宿主证据

日期：2026-12-13（Asia/Shanghai）。**本包保存首批宿主支持证据及目标编译记录，不是全部 R1 工作包、正式用例或原生运行的验收结论。** 原始日志、原始元数据及其中的失败、警告和路径均保留；汇总见 [host-evidence.json](host-evidence.json)。

## 源码绑定

最终 workspace 宿主运行及正式 x86 构建记录的本地提交为 `9cad3a52620e0f2009a37e86f6ff48d7c6b3ae55`。通过 GitHub connector 发布的提交为 `05db4694788436ab56d9318719d267328f036312`。已读取两个 Git commit 对象，二者具有相同父提交 `ed4bbb006c95f94fa69b3582e4372518fbc3383f` 和相同 tree `72f28c159c961f7cd32d9c60e03c933e953530cb`；原记录见 [source-equivalence.json](records/source-equivalence.json)。提交 ID 不同不表示这两个源码树不同。

较早的定向测试是在未提交工作树上运行的，其元数据中 `source_head` 可能仍是基线。这里保留该字段原值，不将其改成后来发布的提交。FD 的 2 个、wait 的 8 个和 WP06 独立复核的 3 个登记文件 SHA-256，均逐项与 `05db469…` 中对应字节比对一致；这 13 项只能绑定所列文件，不能补造早期完整工作树快照。

**本包固定保存上述历史源码的证据。** 宿主观察测试会重写模块路径，因此通过结果没有验证真实 AArch64 生产入口的嵌套模块装配。后续显式 `realtime/observation.rs` 路径修正、修正后的源码提交及其原生重跑应另行绑定，不能沿用本包结果宣称后续 head 已全部验证。正在执行的 native-QEMU 日志与结果不在本包中。

## 结果与计数口径

| 范围 | 真实记录 | 解释及主要证据 |
| --- | --- | --- |
| 最终 workspace 宿主回归 | **3491 passed / 0 failed / 1 ignored；266 个 Rust test summaries** | 从同一 [完整日志](records/workspace-host-compact.log.gz) 重新解析，与 [运行元数据](records/workspace-host-compact.json) 对账；包含全部 5 项 `group_observation`。这是一次 Cargo 调用的执行计数。 |
| FD 引用预检 | 基线 RED：1 项失败；GREEN：默认 552 项、`native-ipc-trial` 572 项通过 | [原结果](records/fd/result.json)；两种特性套件和 workspace 有重叠，不相加为独立用例总数。 |
| wait 终态发布 | 原有基线 6 个 Python 包装测试通过；新增断言 RED：2 个包装测试失败、涉及 3 个不同契约；GREEN：16 个包装测试通过 | [原结果](records/wait/result.json)；GREEN 中包含 4 个新增 futex 交错用例。包装测试还会运行多个配置和负向控制，不能把包装层与内部 Rust 层相加。 |
| RT observation | 持续溢出基线 RED：1 项失败；组合 GREEN：20 个 Python 包装测试通过 | [基线 RED](records/observation/red.json)、[GREEN 元数据](records/observation-host.json)。GREEN 日志中的 `historical RED` 是测试有意执行的历史负向控制。 |
| WP01 独立复核 | 2 个 Python 包装测试通过，内部包含 4 个适配器用例与 3 个队列用例 | [独立执行日志](records/wait/wp01-independent-review-tests.log.gz)。静态复核涉及实际生产者、CPU0 消费者、内存顺序、输出提交和内存计费；没有真实 AArch64 模块装配或弱内存执行证明。 |
| WP06 资源视图 | 主套件 145 项通过；定向重复 5 项通过 | [主套件](records/resource-view.json)、[定向运行](records/resource-view-focused.json)。5 项已包含在 145 项和最终 workspace 运行内。 |
| WP06 独立复核 | 5 项 group Rust 测试、14 项 RT verifier Python 测试、20 项 D01 verifier Python 测试通过 | [复核记录](records/wait/wp06-independent-review.json)、[完整日志](records/wait/wp06-independent-review.log.gz)。group 二进制由原执行者从冻结源码构建、复核者独立执行，不能表述为独立重建或原生 D01 执行。 |
| 正式 x86 目标构建 | **BUILT_NOT_RUN** | [构建记录](records/x86-official.json) 的 build 和 manifest validation 返回 0；[原始 build manifest](records/x86-official-artifacts/build-manifest.json.gz) 的状态明确是 `BUILT_NOT_RUN`。记录中的 runner `PASS` 仅表示构建与制品检查通过，没有启动或运行结论。 |
| 早期辅助检查 | formatting 返回 0；AArch64 指定配置编译返回 0 | [formatting](records/formatting.json)、[AArch64 编译](records/aarch64.json) 是提交前记录，不能代替后来签名 RT 配置的生产构建或原生运行。 |

最终 workspace 的唯一 ignored 项为 `export_native_power_cases`，原日志说明它需要向显式指定目录写入一次性冷启动输入。没有将这项忽略计为通过。

本包没有汇总“全部独立用例数”，也没有更新 RF-T、LAC、Browser 或其他正式验收分母。host、提取生产函数测试、verifier 回放、特性配置重跑及独立复核各保留自己的含义。

## 基线 RED 与受阻尝试

FD、wait、observation 的 RED 是验证新断言可以暴露基线问题的记录，不是最终宿主回归失败。原始失败输出仍分别保存在 [FD](records/fd/red-spawn-references.log.gz)、[wait](records/wait/red-terminal-publication.log.gz) 和 [observation](records/observation/red.log.gz) 中。

以下受阻尝试也保留真实元数据、现存原始日志和原始绝对路径，不从审计记录中删除。初次 workspace 运行在磁盘耗尽时中断，日志末尾可能未完整写出；本包保留当时文件中已有的全部字节，不补造丢失输出或退出记录：

| 尝试 | 日志所示原因 | 后续记录 |
| --- | --- | --- |
| 初次 workspace 宿主构建 | 20 GiB 工作区在生成 debug/incremental 制品时耗尽，含 `No space left on device` | [原日志](records/workspace-host.log.gz)、[原状态](records/workspace-host.json)；随后 `workspace-host-compact` 完整重跑通过。 |
| x86 直接 Cargo 构建 | 无法执行 OS user compiler | [原日志](records/x86_64.log.gz)；后续使用正式 x86 构建入口。 |
| x86 直接 Cargo 跟进 | 链接阶段 `R_X86_64_32S` relocation 超出范围 | [原日志](records/x86_64-compiler.log.gz)；后续正式入口生成并验证 manifest。 |
| x86 helper 首次调用 | helper 拒绝继承的 compiler/flag override，尚未开始构建 | [原日志](records/x86-runtime-build.log.gz)；正式构建记录保留了被检查的环境控制项。 |

这些记录标为历史环境或调用方式受阻，分别关联后续完成的运行；不把它们写成当前代码回归失败，也不将它们改写为成功。

## 证据边界

wait 的新增 futex harness 中，键接口保留的是 root 身份匹配与等待终态保管语义；它不等于真实 `FrameMeta` 代际、物理 backing 复用或原生多核执行已经获得新证据。WP06 复核检查了精确 group 身份、legacy 计数、策略 TTL、D01 权限和字段、观察不改变 credit/dispatch；它不引入第二账本，也不代表完整应用资源视图已经验收。

本包不包含 ELF、boot 二进制、`targets/` 或编译缓存。x86 原始 manifest 内仍保留制品哈希和构建输入。没有实体硬件、完整浏览器工作流、全部重构工作包或后续源码 head 的通过声明。

## 完整性验证与阅读

本包保存 39 份原始文件。日志和较大的 x86 manifest 使用 gzip level 9、`mtime=0` 压缩；解压字节与原文件完全一致。每份文件的原始路径、原始字节数、原始 SHA-256、包内路径、保存字节数和保存 SHA-256 都列在 [host-evidence.json](host-evidence.json)。原元数据中的日志哈希及 x86 manifest 哈希已另行对账；原测试 runner 也按字节保存在 [run.py](records/run.py)，作为历史执行方式参考。

在本目录运行以下命令可验证包内哈希、gzip 时间戳、原元数据关联和最终 workspace 计数；该验证只检查证据包完整性，不重新执行产品测试：

```sh
python verify_host_evidence.py
```

读取压缩记录时可以使用：

```sh
gzip -cd records/workspace-host-compact.log.gz
gzip -cd records/x86-official-artifacts/build-manifest.json.gz
```

[SHA256SUMS](SHA256SUMS) 覆盖原始记录的包内表示、汇总、说明和验证脚本，不包含其自身，以避免自引用校验。
