# 动态 SDK 原生证据目录

本目录保存独立 `v0303-dynamic-runtime-trial` 的失败诊断与证据边界。[本地捕获包](local-r1-r3-captures.tar.gz) 包含 R1、R1-repeat、R2、R3 的 82 份运行报告、受保护报告、UART/QMP、预算和终结捕获；[索引](local-failure-index.json) 逐项记录原始及存储摘要。状态见 [实现记录](../../v0303-dynamic-sdk-native.md)。

该诊断包未包含大体积内核、QEMU 二进制或 512 MiB 磁盘；实际内核及输入身份保留在各自 `run.json`。这些内核来自当时尚未提交的工作树，索引明确保留这一点，不能把本地失败重标为之后提交的验收结果。新的 CI 会保存完整来源和构建身份。

每次运行使用独立子目录，以实际来源提交和 run/attempt 或本地 revision 命名。已生成的旧目录、receipt、raw report、UART 和失败磁盘不得因后续判定器修订而覆盖。新的 decoder 回读结果另存，并绑定旧 raw 文件摘要。

| 目录或文件 | 应保留的实际内容 |
| --- | --- |
| `source-inputs.json`、source commit/tree | 本轮编译与判定器的已跟踪源文件摘要，不只记录未修改的基线 HEAD |
| `tools/` | Rust/Cargo/Clang 身份、QEMU 原始提交与两份补丁摘要、实际二进制、输入下载和认证回执 |
| `c-probe/` | 实际源码、链接命令、stdout/stderr、动态 ELF、SDK/runtime 闭包 receipt |
| `fixture/prepare.json` | 原始 source bindings、公开测试密钥范围、固定 ELF/manifest/FILE grant、seed 身份 |
| `fixture/catalog/` | 实际签名配置、Linux bootstrap、FILE owner/client、task grant、608 B manifest 与签名、bundle；后续 lifecycle 签名单独保留 |
| `fixture/lifecycle.json`、`lifecycle-message.bin` | 该 unsigned 构建真实 roster 及其公共测试签名来源 |
| `unsigned-build.jsonl`、`signed-build.jsonl` | 本轮两个 Cargo 完成记录、唯一 kernel build-script OUT_DIR 和 feature/cfg 身份 |
| `kernel.elf`、`summary.json` | 实际 signed kernel 与总判定；失败时同样保存摘要及实际是否已启动 Guest |
| `guest/report.bin`、`native-dynamic-sdk.bin` | 必需的受保护 outer Linux 与 768 B 动态 SDK 原始报告 |
| `guest/native-dynamic-file-custody.bin` | optional 128 B FILE 观察；跨回合快照，不是成功或退休凭证 |
| `guest/run.json`、`serial.bin`、`serial.txt`、`qmp.jsonl` | 原始执行结论、UART 完整性及 QMP 控制证据 |
| `guest/failure-*`、`terminal-*` | 已有启动预算、block、终结状态/栈观察，按实际捕获结果保留缺失/错误 |
| `failure-disks.json`、`*.raw.gz` | 停止运行后的失败磁盘副本，记录未压缩长度、摘要、压缩文件及其身份；不修改原 `.raw` |
| `recheck-capture.jsonl` | 对该次已保存 raw 与绑定输入的独立 oracle 回读；其本身不证明重新执行 Guest |

成功只接受实现记录中的完整原生判据。`HOST_STRUCTURE`、`CROSS_LINKED_NOT_RUN`、`SIGNED_PACKAGES_MATERIALIZED_NOT_RUN`、内核构建成功、optional FILE 诊断或浏览器旧矩阵的成功都不能替代本次动态 SDK 运行。

后续索引需同时区分输入制备、unsigned/signed 构建、QEMU 是否实际启动、Guest 是否到达动态入口、退出与资源退休、最终 oracle。记录有限 SDK 通过时仍保留 `production_acceptance=false`、`browser_execution=NOT_RUN` 和 `formal_gate_status_changed=false`。

## b05 / d16：120 秒截止时仍在 libc 内容校验

以下两轮均实际完成输入制备、unsigned / signed 构建并启动 Guest，原始结论均为 **FAIL**，错误为 `protected Linux process did not retire before the capture deadline`。沿用各自原定的 120 秒截止；归档与回读没有重跑 Guest，也没有变更原判据。

| 来源提交与实际运行 | 原始 artifact ID | READ / ADMIT / COMPLETE / client ACK 各自计数 | FILE 累计校验字节 | 小捕获与逐项摘要 |
| --- | --- | ---: | ---: | --- |
| `b05d626ba0ab33297e6bcd30ad9a40db84366de8` · [run 48917548541](https://github.com/cyllor/CyxiaOS/actions/runs/48917548541) | `16592515971` | 5,107 | 1,307,120 | [捕获包](ci-b05d626b-captures.tar.gz) · [索引](ci-b05d626b-index.json) |
| `d16ba3c0055aa9176bbaa26290429023993bc3f1` · [run 48918679272](https://github.com/cyllor/CyxiaOS/actions/runs/48918679272) | `16592992118` | 3,719 | 951,792 | [捕获包](ci-d16ba3c0-captures.tar.gz) · [索引](ci-d16ba3c0-index.json) |

两轮动态报告均为 `phase=1`、`verified_mask=file_read_mask=3`，表示主程序和解释器已校验，第三对象 libc 的完整校验尚未完成；`mapped_mask=0`、`first_pc=0`、Linux syscall / fault 计数为零，stdout 为空。这里的“阶段 1”指进行中的动态 phase；原始 `failure_stage=0`，不能改写成 loader 已执行后报错。**SDK 任务尚未进入 EL0，d16 的固定栈复制修复未被这轮 Guest 执行到。** 两轮也未达到退休：动态观察仍为 3 个 FD、2 个已验证 lease、1 个 pending；FILE 观察为 3 个 pin，包含正在校验的对象。

FILE 字段是可能跨回合的非权威快照，计数及累计字节仅说明所捕获的实际进度，不替代签名授权、成功执行或回收凭证。两轮最后 FILE error 为零、未捕获 terminal CPU 终结记录，不据此宣称全程没有预算峰值。b05 的基础来源修复及 d16 的 Foundation 成功均不提升这些动态 SDK 失败结果。

每个新捕获包包含与 `ci-89c04827-captures.tar.gz` 同范围的 26 份原始小文件：报告与诊断、UART / QMP、运行摘要、源清单、真实 lifecycle 消息及 QEMU 来源和补丁。所有归档成员逐字节匹配各自原始 ZIP；现有的 23 份本地提取文件也与 ZIP 一致。另核对了原摘要中的 run / source-manifest SHA，以及三份 raw 报告与原 `run.json` 的解码一致性。该核对仅是证据完整性检查。索引保留提交、tree、run / job、artifact、原始 ZIP / 内核 / 捕获包及逐文件 SHA-256。大体积磁盘、内核和 QEMU 二进制继续保留在原始 GitHub artifact，本目录未复制这些大文件；全部旧证据保持原样。


[本地 R5/R6 捕获包](local-r5-r6-captures.tar.gz) 与[索引](local-r5-r6-index.json)保留两次启动阶段 FAIL，以及对应的原始观察和构建回执。两次均未初始化动态入口；R6 来自 d16 基线加格式化前的预取候选，索引只记录实际已有的源码摘要，不伪造完整源码快照，也不重标为后续提交。原 ELF 及大输入未收入小捕获包。


## 687dea37：ld.so 已进入，120 秒内未完成 libc 映射

[run 48922484601](https://github.com/cyllor/CyxiaOS/actions/runs/48922484601) 的原结论为 **FAIL**。`first_pc == loader_entry == 0x200201b280`，dynamic phase 2，原始 loader 正在执行 libc `mmap`，stdout 仍为空且资源未退休。[捕获包](ci-687dea3-captures.tar.gz)与[索引](ci-687dea3-index.json)保留 26 个原始小文件，逐字节匹配 artifact `16593934092`；没有重新执行 Guest，也未改变原判据。mapped mask 7 只表明三个对象各有映射，不能把当时的 181 次 page map 解释为完整 libc 已装完。

[调度修复输入失败包](scheduling-input-failures-20261212.tar.gz)及[索引](scheduling-input-failures-20261212-index.json)另存 5b3e8d8 的 CPU2 D01 超额、本地基线/组合候选启动失败与相关 host 验证。687 的 loader 进展没有覆盖或撤销这些失败。


## d70641b：首次可记录派发之前的退役终结

[run 48925198345](https://github.com/cyllor/CyxiaOS/actions/runs/48925198345) 保留 **FAIL**：动态状态仍是 CPU0 prepare 初始 phase1，FILE 与 dispatch 观察均未初始化，外层 state4 伴随 exit125。精确 ELF 指向 retire 尾部 dynamic.stage!=9 的清理守卫；此前为何进入 retire 未有直接观察，不能标为已证 D01 超额。[原始小证据包](ci-d70641b-small-evidence.tar.gz)及[索引](ci-d70641b-index.json)列出35份原始相关文件、完整artifact与排除项。该归档和符号化没有重新执行Guest，也没有改变主判据。
