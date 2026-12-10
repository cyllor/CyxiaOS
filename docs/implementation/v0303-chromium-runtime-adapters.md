# Chromium 目标 SDK、运行时字节与原生适配接线

## 本轮范围和边界

实现从集成提交 `af39191ee6028e7fddd29835e881681ea7e6ca1f` 开始，消费 V0.30.3 `browser-lac-candidate-integration-r2` 主包及浏览器方案 §5.1–5.3、§6.1。固定 Chromium `03768130ff041b65ae5b9ec12e4f1902756ffb44`，V8 `87d7094b57ea42ac78cc43b88db46808eca9829f`。实现类别为 `SOURCE_PORT`。

本轮把三个直接输入连接起来：实际交叉编译 SDK、独立的真实运行库字节、固定上游 JIT/进程启动接点。SDK 证据、静态 ELF 依赖图、AArch64 编译对象、宿主机制测试、CyxiaOS 原生运行是独立结果。未取得的正常 V8 JIT、多进程 `content_shell` 和全部浏览器工作流证据保持 `NOT_RUN`。

`cyxia_native_runtime` 默认关闭，当前只能显式选择 Linux ABI/AArch64 目标，并要求宿主 OS 或 CPU 与目标不同。固定上游会在同 OS/CPU 时让 `mksnapshot` 复用目标工具链，因此本轮明确拒绝这种配置；所支持的跨宿主生成器不启用原生 provider。目标代码使用强链接的 `RuntimeOwner` / `JitOwner` 接口；本轮没有提供可执行的内核 provider，没有新增原生 syscall、wire、权限位或 reserved 含义。缺 provider 不能链接出声称可运行的原生浏览器。

## 构建 SDK 与运行时必须分开

锁定的 Chromium bullseye arm64 sysroot 含有精简链接 ELF。真实检查发现其 libc/loader 的装载结构不能作为可执行运行时使用。`chromium_sdk.py` 对固定 Clang 和 sysroot 下载包校验长度与 SHA-256，安全展开后记录整棵目录的文件、链接及摘要；再次使用前重验实际字节。这个 receipt 不授予运行资格，也不把 sysroot 的 `.so` 打包成 RuntimeBundle。

真实运行库另由固定 Debian arm64 软件包提供。`chromium_debian_runtime.py` 验证登记的 Debian 签名公钥、`InRelease`、包索引摘要、软件包记录及 `.deb` 字节后提取；不执行软件包脚本。实际 loader、libc 与其他被消费的库均有独立字节身份。原始 Linux 二进制支持、运行时安装授权和 Chromium 源码移植不混用结论。

`chromium_runtime_closure.py` 读取实际 ELF 的 `PT_INTERP`、`DT_NEEDED`、RUNPATH、版本依赖及 TLS/初始化信息，在隔离的 `/app` 与固定运行时根中解析闭包。缺文件、ISA 不符、错误版本、路径逃逸和不支持的动态装载语义拒绝通过。显式动态库和数据文件另列；未实测的 NSS、locale、ICU、字体及其他 `dlopen` 工作流不自动成为完整闭包。

静态版本名可用性不能替代实际重定位、IFUNC、完整符号解析、TLS 初始化、构造器、线程或 Linux syscall 行为。最终 `content_shell` 未构建前，探针闭包不表示它的完整依赖已闭合。

## 正常 JIT 接点

JIT 适配同时覆盖 V8 平台接口和 Chromium `gin::PageAllocator`，后者原本可以绕过 V8 的 POSIX 内存接口。V8 的可执行写入意图交给原生 owner；它不能在兼容层直接变成 RWX 映射。写 scope、嵌套、缓存发布、对象和整页退休保留同一受保护 session/运行时代际与原请求责任。缺确认、撤权、继承了旧 writer TLS 或未知结果均终止该执行路径，不分配新键重试。

`BeginWrite` 的未来原生实现必须证明真实执行集合/物理别名的停止和失效；`EndWrite` 必须完成写源封闭、W^X、HAL cache/PTE/TLB 操作和真实 CPU 代际 ACK；退休必须证明旧返回地址及所有引用终结。C++ 状态、宿主 mock 和单次 `mprotect` 不能提供这些证据。接口与完整接点见 [JIT 实施记录](v0303-v8-native-jit-wiring.md) 及 `ports/chromium/jit_adapter.json`。

## 多进程 content_shell 接点

共享 `RuntimeIdentity` 和 `OwnerSession` 从受保护装载事务取得。完整 bundle manifest 可以包含最终应用字节，因而其摘要不反向编入同一应用，避免自引用哈希。命令行角色只是待核对请求；它不安装 ABI、身份、权限或运行时代际。

Browser、zygote、renderer、network 和 graphics 的允许派生关系显式校验。请求复制有界参数、描述符及区域信息，实际 FD/OFD、Mojo、映射、显示凭据、代码与配额的继承由唯一 native owner 完成。zygote 的 PID 同步读管道与 PID oracle 单独保留；净化关闭的写端不能在子进程被重复关闭。已进入 fork 子上下文却未获得新的有效受保护注册时立即终止，不回到父代请求循环。

沙箱初始化委托同一受保护 owner，不伪造 Linux SUID/namespace/seccomp 状态。安装失败或未知结果不进入普通 Linux 启动路径；`--no-sandbox`、单进程和关闭 JIT 等参数不能成为放行手段。具体接点与派生拓扑见 [content_shell 实施记录](v0303-chromium-content-shell-native-adapter.md)。

## 组合工具和验收归属

`tools/chromium_runtime.py` 组合原有两个 V8 foundation 补丁与本轮两个 adapter。每份 manifest 绑定原始提交、Git blob、长度、SHA-256、foundation 之后的 preimage、最终 postimage 和新增文件。工具只在新临时目录应用补丁，全部字节核对后才发布准备结果；不会把少量文件的 source slice 当成完整 Chromium checkout。

`tools/chromium_port.py build-plan --target-sdk <sdk> --native-runtime --sandbox-profile cyxiaos-arm64-small-va` 消费已重验的真实 SDK，并给出原生目标 GN 参数及剩余依赖。缺完整 DEPS、真实 provider、可用运行时或浏览器级 VM 准入时，计划保持受阻，不以“目录存在”填补证据。

| 直接设计项 | 本轮产物 | 仍需的目标证据 |
| --- | --- | --- |
| BR-17 / BP-T17 | 正常 JIT 写入、发布与退休上游接线；状态与失败测试 | 正常 V8/启用 Wasm 在真实 owner 上的完整执行、跨核发布与退休 |
| BR-18 / BP-T18 | 共享受保护 session 契约、强链接和失败传播 | 真实 Linux ABI→native transport、首条不可信指令前的沙箱安装 |
| BR-19 / BP-T19 | 原生派生接点、参数/描述符净化请求及子上下文拒绝 | 受保护 fork/exec、TLS/futex/信号/等待的实际后端与生命周期 |
| BR-21 / BP-T21 | Mojo/描述符/映射继承输入的稳定快照 | socketpair/SCM_RIGHTS/memfd/seal/事件队列真实对象与关闭责任 |
| BR-22 / BP-T22 | 继续使用完整 small-VA sandbox 及现有来源绑定 | 浏览器级物理页、页表、元数据、ASLR 和容量运行证据 |

正式主包、历史证据和 28 组/124 个独立浏览器 case 的状态没有由本轮源码或宿主测试提升。实际 CI 的源码/树身份、构建日志、探针 ELF、依赖图和适配器测试随本轮 PR 的 Actions 产物交付。

## 本轮实测与复现

合并后的 SDK、source composition、content_shell adapter、JIT adapter、原有 source port 和 binding freshness 共 **105 项测试通过**。其中新增 SDK 检查为 30 项；内容进程行为 fixture 包含 11 组检查。负向路径包括未知创建结果不得重试、fork 子上下文身份不合法、JIT 发布/退休不完整、provider 缺失、配置 include 目录额外文件及同步伪造 receipt。

实际消费固定 SDK 和 C++ 头文件，编译 `runtime_bridge.cc` 与 `jit_bridge.cc` 为 ELF64 / AArch64 `ET_REL`，保留命令、stdout/stderr、文件摘要与真实 `GLOBAL UND` provider 符号。88 个固定原始上游文件组合为 96 个准备文件；固定 GN 成功解析其中 18 个构建文件。另用真实 `cyxia/config.gni` / `BUILD.gn` 和明确的工具链 fixture 执行 4 种 GN 图生成与配置传播检查，确认目标启用、宿主/snapshot 隔离、同架构 native 拒绝和默认关闭行为。此 fixture 不执行编译命令，不是完整 Chromium 构建图。

SDK、签名运行库、66 个 C++ 源文件的实际目标构建和探针闭包细节见 [目标 SDK 实施记录](v0303-chromium-target-runtime-sdk.md)。在该记录的获取、组装和 C++ 构建完成后运行：

```sh
python3 -B tools/chromium_runtime_ci.py \
  --sdk artifacts/chromium-sdk/sdk \
  --cxx-sources artifacts/chromium-sdk/cxx-sources \
  --output artifacts/chromium-sdk/adapters \
  --fetch-origin github-mirror
python3 -B tools/chromium_port.py build-plan \
  --target-sdk artifacts/chromium-sdk/sdk \
  --native-runtime --sandbox-profile cyxiaos-arm64-small-va
```

有缓存时，可显式传入 `--source-root <已验证原始 source 目录>` 和 `--gn <固定 GN 二进制>`。每次输出必须是新目录。`adapter-compile-receipt.json` 保持 `AARCH64_ADAPTER_OBJECTS_COMPILED_NOT_LINKED_OR_RUN`；完整上游 translation units、完整 GN graph、CyxiaOS 目标执行分别保持未完成。SDK workflow 绑定 PR 的真实 head 和 tree，重新取得输入、构建并保存每次尝试的日志与 receipt；CI 绿色不自动转成浏览器运行通过。
