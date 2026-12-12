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
