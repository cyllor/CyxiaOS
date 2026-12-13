# v0.3.0.3 R1 最后一批重构证据（2026-12-13）

本包保存首批 R1 切片的后续宿主验证、WP08 冷协商重构、CDCF 源码绑定修正、原生 owner 运行失败以及最终 x86 官方构建记录。**交付源码的宿主 workspace 为 3499 通过、0 失败、1 忽略；x86 官方构建和产物校验通过，状态为 `BUILT_NOT_RUN`。原生 owner 三项 guest 均失败，因此本包不授予原生验收或全部重构通过结论。**

机器摘要见 [final-evidence.json](final-evidence.json)。原始文件按 `validation/` 下的相对路径放入 `records/`；压缩文件只在原路径末尾追加 `.gz`。摘要保留每次运行实际记录的源码身份、命令、退出码与日志哈希，不用后来的成功覆盖早期失败。

## 1. 源码身份与验证边界

| 阶段 | 本地测试提交 | 远端等价提交 | tree |
|---|---|---|---|
| 宿主完整套件、focused；第一次 owner 构建 | `8267d757ade5ab036e5ccc8b597d664a83da964b` | `c1a7c188f911011e68eb837dc19e997bdbe0e918` | `0c6ac27cc7cb6394b805e1d953eb7ee2c5999070` |
| CDCF 摘要同步后的 owner guest；x86 首次尝试 | `ee79d18ec85ab5f03b4e50828b6f89f0e2430d7f` | `fa72062b96cbd2916b5a9f53f03d233d56f48d1f` | `f3593b8d84e556e990bbcb57bfa455badff2520b` |
| 最终交付宿主、格式、CDCF、x86 第二次尝试 | `ffb030ca727fecacfc56f2757f8d65745ebffe07` | `42f6f601d5aa8cad64e58256440ad5c68398df36` | `02a431e63b071ddb121ec818c34a876828e984f5` |

`8267 → ee79` 只修改 `kernel/build/cdcf-policy.json` 的 `packages.cyxia-driver-virtio.inputs_sha256`。六次 owner 尝试各自保存了含 3474 个条目的源码输入哈希表；两阶段之间唯一不同条目也是该 policy 文件。原件见 [source-equivalence-final.json](records/source-equivalence-final.json) 和 [cdcf-reviewed-input-refresh.json](records/cdcf-reviewed-input-refresh.json)。

`ee79 → ffb` 将同一组 8 个 `cfg(test)` 用例内联到 `transport.rs`，删除外部测试文件并同步 driver 摘要。变更涉及 `transport.rs`、原 `transport/reset_tests.rs` 和 policy 三条路径。只读对照确认测试模块之前的生产源码字节未变，SHA-256 为 `6be01135053c77a6c41f396702437254c124e26659c00fe6dea0e6406bf39917`；两个 CDCF 校验器未修改。见 [source-equivalence-delivery.json](records/source-equivalence-delivery.json) 和摘要中的 `delivery_source_binding_review`。

**三个 guest 失败属于 `ee79`，没有在 `ffb` 上重跑原生 guest。** 生产前缀未变不能替代运行证据。交付远端等价身份按保留的 `source-equivalence-delivery.json` 记录；归档者只读取本地对象，没有获取当时本地缺失的远端提交对象。完整性脚本也不会联网、调用 Git 或重新证明远端发布状态。

## 2. 宿主结果与计数

| 原始记录 | 实际结果 | 身份及计数限制 |
|---|---|---|
| [workspace-host-delivery.json](records/workspace-host-delivery.json) / [日志](records/workspace-host-delivery.log.gz) | **3499 PASS / 0 FAIL / 1 ignored**，266 条 Rust summary | `ffb` 上一次完整 Cargo 调用；作为最新宿主结果 |
| [workspace-host-final.json](records/workspace-host-final.json) / [日志](records/workspace-host-final.log.gz) | 3499 / 0 / 1，266 条 summary | 较早的 `8267`；与交付套件重叠，不相加 |
| [final-focused-host.json](records/final-focused-host.json) / [日志](records/final-focused-host.log.gz) | **37 个 Python 入口全部 OK** | `8267`；含 wait、continuation、arena、observation、settlement、fence 与既有验收器测试 |
| [inline-cdcf-gate-final.json](records/inline-cdcf-gate-final.json) / [日志](records/inline-cdcf-gate-final.log.gz) | **13 个 Python 测试 OK** | `ffb` 上的 CDCF 源码绑定门禁 |
| [delivery-format.json](records/delivery-format.json) / [日志](records/delivery-format.log.gz) | `cargo fmt --all -- --check` PASS | `ffb`；原始成功日志为零字节，仍完整保存 |

37 个 Python 入口和其内部执行的 Rust 用例是不同计数层级。focused 日志包含历史缺陷和负向变体的预期 Rust 失败，合计 7 个内层失败；Python 包装器要求这些变体失败，并最终以 `Ran 37 tests ... OK` 结束。不能把这些文本当成本次现行实现的 7 个回归失败，也不能把内外层数量累计成正式 case 总数。

所有套件、feature 配置和独立重跑都可能重叠。3499 是一次 Cargo 调用内 266 条 summary 的通过数，不代表 3499 项互不重叠的架构需求。前一个冻结宿主包的 **3491 / 0 / 1** 保持原义；本包保存后续含 WP08 的 3499 结果，不修改旧包。

## 3. WP08 冷协商与预期 RED

`device/` 保存独立工作副本上的原始补丁、六个最终文件哈希、命令和完整日志。该阶段的记录 HEAD 为 `03813360`，实现尚未提交；六个文件哈希后来与 `8267`、`ee79` 的 captured source manifests 匹配。不能单凭当时的 HEAD 字段把工作树结果说成干净 `03813360` 的结果。

| 配置 | 结果 | 原件 |
|---|---|---|
| driver 默认配置 | 192 PASS / 0 FAIL | [default.json](records/device/default.json)、[日志](records/device/default.log.gz) |
| `linux-ring-compat,port-rust-rng` | 197 PASS / 0 FAIL | [features.json](records/device/features.json)、[日志](records/device/features.log.gz) |
| 新冷 reset 用例 | 8 PASS / 0 FAIL | [focused.json](records/device/focused.json)、[日志](records/device/focused.log.gz) |
| 原 clock-only loop 的有界负向变体 | stalled / deadline / rollback 各一次预期失败，退出码均 101 | [negative-control.json](records/device/negative-control.json) 及三份 `red-*.log.gz` |

8 项 focused 用例包含在完整配置中；192、197、8 不相加。focused 原始 metadata 只记录了 5 个相关文件哈希，未记录 `lib.rs`，因此它本身不证明完整六文件补丁身份；默认和 feature 两次完整套件记录了六个最终文件。负向变体结束后恢复了最终 helper，默认和 feature 套件再次通过。`legacy-loop-transport.rs.gz` 是负向控制的历史源件，不是交付源码。补丁 SHA-256 为 `30ca2e82a749d2ced51b3ca0f8d1fdb5d217025e0143381eccf2ecef727c4bd0`，见 [补丁](records/device/wp08-cold-reset.patch.gz) 与 [patch-identity.json](records/device/patch-identity.json)。

后续内联布局的 [inline-driver-host.json](records/inline-driver-host.json) 记录 197 通过，实际处于 `ee79` HEAD 上尚未提交、尚未完成格式化的工作树。它不是 `ffb` 的 feature 套件重跑；`ffb` 的新完整 workspace 结果另行保存。

## 4. 三项原生 owner 运行：构建成功后 guest 失败

两份计划各自规定三种 case、每种一次运行。第一批 [native-owner-plan.json](records/native-owner-plan.json) 在 `8267` 上全部因未同步的 driver 审批摘要被 CDCF 拒绝：unsigned build 的 Cargo 退出码为 101，官方 attempt 为 FAIL，`guest_execution=false`。这是真实的源码审批绑定失败，不是预期负向测试，也不是 guest 运行失败。

同步摘要后，第二批 [native-owner-bound-plan.json](records/native-owner-bound-plan.json) 在 `ee79` 上运行。三例 unsigned/signed release 构建均成功，均实际启动 QEMU；guest 最终均 FAIL。下表只抄录 UART 原始字段，不从采样重建正式预算裁决。

| case | `COORD_OVERRUN a` | `b` | `c` | 结果原件 |
|---|---:|---:|---:|---|
| `runtime-thread` | 975764 | 2515260944 | 0 | [summary](records/native-owner-bound-runtime-thread/summary.json.gz)、[UART](records/native-owner-bound-runtime-thread/guest/serial.txt)、[run](records/native-owner-bound-runtime-thread/guest/run.json.gz) |
| `runtime-continuation` | 2637224 | 828227984 | 1 | [summary](records/native-owner-bound-runtime-continuation/summary.json.gz)、[UART](records/native-owner-bound-runtime-continuation/guest/serial.txt)、[run](records/native-owner-bound-runtime-continuation/guest/run.json.gz) |
| `runtime-arena` | 215900 | 11507548592 | 0 | [summary](records/native-owner-bound-runtime-arena/summary.json.gz)、[UART](records/native-owner-bound-runtime-arena/guest/serial.txt)、[run](records/native-owner-bound-runtime-arena/guest/run.json.gz) |

三例都输出 `V020_STARTUP state=SECURE_DEGRADED reason=signed_roles_fenced`；官方 producer 将捕获阶段记为 `before_linux_retirement`。保留的业务报告和 native-runtime 报告为零，不能将这次启动解释成 wait、pipe continuation 或 arena 行为通过。这里没有新增三组同配置基线对照，也没有得出“不是重构引入的时序回归”的结论。

保留内容包括 source-inputs、prepare 小清单、unsigned/signed 日志和 Cargo JSONL、QEMU 源码与补丁证明、guest run、原始 UART、QMP 和全部已采集的小型诊断快照。CPU0 budget trace 的前三个封口字段为零；它们是**未封口诊断数据**，不能充当正式预算通过证明。其他 `authoritative=false` 或 `recorded=false` 观察保持原标志，完整性验证不会将其升级为事实来源或正式终态证明。

## 5. x86：首次收据拒绝与后续 `BUILT_NOT_RUN`

`ee79` 的 [首次官方尝试](records/x86-final-official.json) 中 Cargo 编译、链接成功，但官方收据的精确源码闭包检查失败：生产库没有编译 `cfg(test)` 下的外部 `transport/reset_tests.rs`，审批输入集合仍枚举了它。原始 [诊断](records/x86-final-official-diagnosis.json)、[dep-info](records/x86-final-official-driver.d) 和 [日志](records/x86-final-official.log.gz) 保留该失败；当时没有生成 manifest，也没有通过 `validate_build`。该问题属于测试布局与生产源码闭包不一致，不归类为缓存或环境故障。

`ffb` 内联相同 8 个测试并重绑摘要后，[第二次官方尝试](records/x86-final-official-r2.json.gz) 的 build 和 `validate_build` 均返回 0。保留 [build-manifest](records/x86-final-official-r2-artifacts/build-manifest.json.gz) 与 [完整构建日志](records/x86-final-official-r2-artifacts/build.log.gz)。manifest 状态为 **`BUILT_NOT_RUN`**，`full_os_verified=false`、`cosmic_session_verified=false`。这表示构建产物的官方收据验证通过，没有声称 x86 guest、完整 OS 或桌面会话运行通过。

## 6. 真实历史失败及修正过程

以下记录按发生时的源码和退出码保存，不能被误计为最终宿主回归，也不能删去或改成预期 RED：

- `ci-harness-red`：`03813360` 上的两项真实入口错误，分别为旧 `host_owner_module` 导入和已失效的源码提取定位。修正后的 `ci-harness-green` 为 5 个 Python 入口 OK，但 metadata 仍记录提交前 HEAD；后续 `8267` focused 重新包含并通过这些模块。
- `final-inline-format`：内联测试布局第一次格式检查失败；交付提交另有 `delivery-format` PASS。
- `inline-cdcf-gate`：文件已在工作树删除、Git 索引仍列出旧测试文件时，13 项中有一项 source inventory 前置错误；提交后的 `inline-cdcf-gate-final` 为 13 项 OK。
- GitHub host job `150941791287`：实际 checkout `03813360f5a5dcf4ddce32801b5f1b22c565b30e`，保留上述两项入口错误的完整日志。[原件](records/ci-job-150941791287.log.gz)
- GitHub reference-registers job `150942394572`：实际 checkout 是 PR merge commit `5fe39c9d8e8001c20fbe841b121d63e687b91032`，将 `03813360` 合入 `ed4bbb`；它因 `owner did not seal the expected software terminal origin` 失败。该历史问题没有在本包获得解决或最终 HEAD 的 CI 通过证明。[原件](records/ci-job-150942394572.log.gz)

较早 `final-format` 成功和 `cdcf-source-gate` 的 13 项成功也保留，但它们的实际 metadata 分别是提交前 `03813360`、policy 修改工作树上的 `8267`；最新交付结果使用各自的新记录，不覆写早期身份。

## 7. 完整性验证及保留范围

本包有 **221 份原始记录**，解压后合计 **7,306,734 字节**，保存的 records 合计 **1,791,519 字节**。gzip 使用 level 9、`mtime=0`；每份记录均同时列出原始字节数／SHA-256 和存储字节数／SHA-256。日志未删节，零字节日志也存在。`SHA256SUMS` 覆盖所有包内文件，自身除外。

从仓库根目录执行：

```sh
python3 -B docs/implementation/evidence/v0303-refactoring-r1-final-20261213/verify_final_evidence.py
```

脚本只校验包内文件、解压哈希、原始 metadata 与日志的对应关系、计数、源码身份记录、Cargo 完成消息、UART 失败字段及诊断快照哈希。它不会调用编译器、启动 QEMU、联网、访问 Git 或重跑产品测试；输出 `integrity=VERIFIED` 表示证据包自洽，**不是产品验收 PASS，也不是对远端 Git 身份、未归档 ELF 或磁盘内容的独立再认证**。

未复制 ELF、boot image、磁盘、编译 targets、对象文件、生成的 fixture 二进制／签名或私钥。原始 manifest 中的这些产物路径与哈希保持完整，但无法仅凭本包重新验证被排除的大型产物字节。已采集的 guest 诊断二进制快照保留，用于失败诊断。

前两个冻结包保持独立：[首批宿主证据](../v0303-refactoring-r1-20261213/README.md)、[默认 RT 原生失败与基线证据](../v0303-refactoring-r1-native-20261213/README.md)。本包不改写它们的计数、源码绑定或失败结论。
