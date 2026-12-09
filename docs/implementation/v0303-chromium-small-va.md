# V0.30.3 Chromium 第二批实施：小地址空间配置与 VA 检查

日期：2026-12-08。实现父提交：`bc05b2231be02ff231ae77059140e5bc1c498a30`。沿用 Chromium `158.0.8127.107`、V8 `87d7094b57ea42ac78cc43b88db46808eca9829f` 及已有 SOURCE_PORT 路线。

**已实现显式的 256 GiB 完整虚拟预留候选，并完成源码配置、公开头和访问方法的宿主验证。当前原生 VM 仍不能承载该布局，未构建或运行完整 V8/Chromium。** 默认关闭的新选项、范围计算和来源证据均不构成 BrowserProfile 批准。冻结设计包、原生 ABI 19 个调用、旧 wire/reserved、原生页/调度/授权所有者均未变更。

## 1. 本轮解决的问题

普通 Linux/AArch64 选择的完整 V8 预留为 `1024 + 64 + 64 + 224 = 1376 GiB`。这些是虚拟地址，不是立即分配的 RAM。所选 39-bit EL0 参考后端总空间只有 512 GiB，原配置在区间容量上已经不可能成立。

[第二份补丁](../../ports/chromium/patches/v8/0002-cyxiaos-small-va-sandbox.patch) 在第一份 strict 补丁之后应用，增加 `v8_cyxiaos_small_va_sandbox=false`。显式启用时复用固定上游 ARM64 ChromeOS 已有的尺寸和访问掩码组合，同时保持 Linux OS 身份。没有选择未经该上游组合覆盖的 64 GiB sandbox，也没有放行 partial reservation。

| 实际编译常量 | 普通 Linux/AArch64 | 显式 CyxiaOS 小 VA 候选 |
| --- | ---: | ---: |
| Sandbox | 1,024 GiB | 128 GiB |
| 前部 guard | 64 GiB | 64 GiB |
| 后部基本 guard | 64 GiB | 64 GiB |
| 后部附加 guard | 224 GiB | 0 |
| 完整连续预留 | 1,376 GiB | 256 GiB |
| Sandbox 对齐 | 4 GiB | 4 GiB |
| Pointer-compression cage | 4 GiB，包含于 sandbox | 4 GiB，包含于 sandbox |
| Sandboxed-pointer shift | 24 | 27 |
| Typed-array access masks | false | true |

小 VA 选项要求 strict 完整预留策略、Linux/arm64、V8 sandbox、pointer compression、shared cage 与 external code space。GN 拒绝不满足约束的组合；公开头另外拒绝错误 ISA/OS、混合 OS 身份及缺失 sandbox/compression/shared cage。公开头不要求 V8 内部 strict 宏，以免拒绝合法 embedder；strict 准入由 GN 检查，运行时执行仍由第一份补丁约束。

`DetermineAddressSpaceLimit` 为该显式配置采用分割前 40-bit、用户侧 39-bit 的上游同类假设。实际 allocator 仍须预留完整范围并安装 guard/zero segment；此数值不是对原生 VM 能力的证明。

## 2. 布局必须跨工具链一致

Sandbox 大小会改变公开头常量及指针编码。因此新增宏 `V8_CYXIAOS_SMALL_VA_SANDBOX` 进入 `external_v8_defines`，按 `v8_current_cpu == "arm64"` 选择，而不是沿用 strict 策略的 `current_cpu == target_cpu` 过滤。

| 消费者 | 小 VA 公开宏 | 内部 strict 运行策略 |
| --- | --- | --- |
| Linux/arm64 目标 V8 | 启用 | 启用 |
| arm64 目标的 embedder | 与目标头一致 | 不向公开头传播内部宏 |
| x64 宿主的 arm64 snapshot 配置 | 启用，保持生成数据布局一致 | 不施加目标运行策略 |
| 普通 x64 宿主 V8 工具 | 关闭 | 关闭 |

`v8_features.json` 记录每个工具链**实际生效**的小 VA 值。实现自检修正了“全局选项 true、普通宿主宏 false，但 JSON 仍 true”的不一致。生成公有头的 `-p/-n` 参数也受同一真实 GN 测试覆盖。

这证明的是提供给实际源片段的工具链输入能够产生正确配置。完整 Chromium 工具链选择、完整 GN 图、snapshot 生成和运行仍未执行，不能由片段测试推定通过。

## 3. 实际访问路径和来源固定

来源切片由 34 份扩展为 **40 份**，追加真实 `v8config.h`、sandboxed-pointer/bounded-size reader，以及 `kRequiresTypedArrayAccessMasks` 的三个生产消费者：

- `src/objects/elements.cc` 的 C++ typed-array store offset；
- `src/codegen/code-stub-assembler.cc` 的 typed-array access offset；
- `src/builtins/builtins-sharedarraybuffer-gen.cc` 的 Atomics store offset。

准备工具验证固定 commit、Git blob、SHA256、文件大小及 Chromium DEPS 的 V8 关系，然后顺序执行两份真实 `git apply --check` 和 `git apply`，核对三个最终 postimage。未执行上游 hooks。输入和产出摘要见 [来源清单](../../ports/chromium/source_inventory.json) 与 [锁文件](../../ports/chromium/upstream.lock.json)。

宿主测试编译完整公开头，并逐字提取上述三个方法、两个 reader 和地址上限方法；外围 assembler/platform 等依赖使用明确标记的受控接缝。它验证常量、偏移约束和方法控制流，不等于真实 JIT 机器码执行。分别去掉三个真实方法中的 AND 后，三份变异源码仍可编译，但运行均被相应边界判定器拒绝，避免只检查大小常量就报告通过。

## 4. 原生 VM 的真实边界

本轮核对生产的 `signed_business/task_vm.rs`、`task_services.rs`、placement、页大小定义和 AArch64 TCR 配置，区分出下列事实：

| 项目 | 当前实现或来源约束 |
| --- | --- |
| 参考 EL0 VA | 39-bit，总范围 512 GiB，4 KiB 页 |
| 匿名 aperture 的选址窗口 | `[64 GiB, 256 GiB)`，跨度 192 GiB |
| 单个 signed-task VM 实际安装范围 | 一个 2 MiB aperture、一个 leaf table |
| `vm_pages` 最大配额 | 8 页；限制当前 VM 预留，不是 192 GiB 容量 |
| 匿名页物理承诺/实占结构上界 | 最多 8 页，实际占用须另测 |
| 独立 owned page set | 另有最多 8 页，由同一 FrameMeta 权威计账 |
| 页表、元数据、image、stack | 不包含在上述两组页数中，不能据此形成完整进程预算 |
| Linux 包准入及 Linux mmap 后端 | 尚未接通；当前内部 Linux ABI 拒绝分支仍为 `-ENOSYS` |

现有 VM 的普通 reserve 只保留 VA/元数据，fault 再申请、清零和映射物理页；显式承诺模式另外预扣。因此“完全没有按需提交”不准确，但小范围机制也不能证明浏览器规模的稀疏映射可用。当前 signed-task 路径还有固定 CPU2 所有者、旧 bootstrap、按页状态数组和 L3 fault 边界，不能当成已完成的 v0.30.3 统一可迁 Linux 进程后端。

[sandbox_profiles.json](../../ports/chromium/sandbox_profiles.json) 固定本轮两种 V8 源码配置和当前参考能力。`layout-check` 检查完整范围、对齐、guard、cage 包含关系、排除窗口、半开区间、有限整数和溢出，并核对**六份必需原生来源**的摘要。新源码发生变化时必须重新核对，不能用 README 等无关来源替换所需定义文件。

当前两种配置都返回 `BLOCKED_NATIVE_RUNTIME` 与退出码 **2**。错误输入退出 1。即使试验数据扩大到可以容纳 256 GiB 的窗口，几何结果也不会清除完整浏览器布局、随机化要求、物理/页表/元数据预算、Linux VM、进程沙箱和 JIT 的未绑定条件。程序不执行预留，不接受输入中的 PASS 作为运行授权。

## 5. 验证结果与证据边界

所有下表结果均为本轮实际执行。命令、源码和工具身份、原始输出及复核收据见 [validation.json](evidence/chromium-small-va-r2/validation.json) 与 [raw-evidence.zip](evidence/chromium-small-va-r2/raw-evidence.zip)。CI 按最终提交重新执行，运行结果另由该提交的 Actions 记录绑定。

| 验证 | 实际结果 | 能证明的范围 |
| --- | --- | --- |
| 来源工具、VA 检查、原生接线回归 | 97 项通过：23 + 16 + 58 | 输入/失败行为、区间计算、既有源码接线 |
| 原 strict 初始化方法 | 1 个 unittest，2 模式各 9 场景通过 | 既有拒绝 partial 与 zero-segment 策略的宿主控制流 |
| 完整公开头与 6 段真实方法 | 1 个 unittest，4 种配置编译运行通过，6 种错误配置按指定原因拒绝 | Linux 默认、CyxiaOS 候选及两种上游参考配置 |
| 源码与 profile 绑定 | 两个 profile 的 8 个字段逐项检查值和类型 | JSON 与实际编译输出一致；CLI 自身不编译 |
| 真实固定 GN | 1 个 unittest，12 场景通过 | 真实配置片段、公开宏、embedder、snapshot、宿主及 generated-header 参数 |
| 判定器变异控制 | 三个 mask 移除均被拒绝；snapshot 按 `current_cpu` 错过滤被拒绝 | 测试能捕获对应缺陷，非完整安全证明 |
| 原生布局 CLI | 两种 profile 均按预期 exit 2，`native_ready=false` | 当前后端容量冲突保持显式阻断 |
| 独立定点复核 | 原发现修复后 11 项核对符合预期 | 本次实现复核，不替代正式 CyxAudit/G0/G1 |

RED 使用原第一份补丁基线：新小 VA 常量、配置声明和拒绝行为不满足要求。GREEN 使用真实串联补丁后的最终切片。第一次测试接缝遇到上游头的未用参数警告，改用 `-isystem` 标记外部头后重新取得有效 RED；未修改上游头以规避错误。另保留畸形来源项、缺失真实来源和错误 cage 对齐的 RED→GREEN 记录。

独立复核修正了物理页口径、必需来源覆盖、profile 与编译输出关联、畸形 JSON 错误处理及 cage 对齐。定点复测还将 profile 改成不存在的 64 GiB 源配置、把布尔值改为整数：真实源码仍可编译，但来源关联判定失败，不能沿用原 PASS。

固定 GN 为 `2603 (938087829fcb)`，来自锁中官方 CIPD revision，下载 ZIP 与实际二进制 SHA256 均核对。临时下载签名 URL 不进入公开证据。

## 6. 复现和后续实施

从仓库根目录运行，每次输出使用新目录：

```sh
python3 -B tools/chromium_port.py fetch-slice --source github-mirror --output artifacts/chromium/r2-fetch
python3 -B tools/chromium_port.py prepare --source-root artifacts/chromium/r2-fetch/source --output artifacts/chromium/r2-prepared
python3 -B tests/host/test_chromium_sandbox_layout.py --source-root artifacts/chromium/r2-prepared/source --report artifacts/chromium/r2-layout.json -v
python3 -B tests/host/test_chromium_gn_config.py --source-root artifacts/chromium/r2-prepared/source --gn /absolute/path/to/fixed/gn --report artifacts/chromium/r2-gn.json -v
python3 -B -m unittest tests.host.test_chromium_port tests.host.test_chromium_va_layout -v
python3 -B tools/chromium_port.py build-plan --sandbox-profile cyxiaos-arm64-small-va
python3 -B tools/chromium_port.py layout-check --sandbox-profile cyxiaos-arm64-small-va
```

最后一条当前应返回 2；这不是构建成功码。无 `--sandbox-profile` 时保持上游布局选择。构建计划只生成命令，始终列出缺少的完整 DEPS、目标 SDK、native VM 和隔离契约，不执行 `content_shell` 构建。

下一项原生工作是在既有内存所有者内实现有界区间预留与稀疏已提交页，分别预算 VA、物理承诺、页表和元数据，按需管理 L1/L2/L3 页表，继续消费唯一 FrameMeta 权威。需用显式版本化试验配置，保持旧 `CYXTASK1` 和 native ABI 原义；Linux loader/personality 另行受保护准入。跨页表边界、末页、碰撞、耗尽、解除映射和页表回收必须产生目标执行证据。

本轮没有把原窗口常量扩大后当成 VM 实现。完整 V8/Chromium 构建、原生预留/保护、snapshot、JIT 发布、多进程 content_shell、GUI/HTTPS/资料工作流均未完成；G0/G1、B1 和浏览器 124 个运行场景没有升级状态。

## 7. 回退

新 GN 选项默认关闭。移除第二份补丁及相应 profile/测试接线可回到第一批的原始布局与 strict 策略；没有持久介质或旧 ABI 格式迁移。回退仍需重跑来源准备与原 strict 方法回归，不能把默认关闭视作原生浏览器已获准运行。
