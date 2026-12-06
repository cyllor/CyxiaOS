# CyxiaOS V0.30.3 Linux 应用兼容增量设计方案

文档修订：0.1（设计提案）  
日期：2026-12-06（Asia/Shanghai）  
设计基线：`cyllor/CyxiaOS`，提交 `82081bf009310850100be8c6bddaa1b64631dc67`  
状态：**Proposed；新增运行验证全部 NOT_RUN**  
适用对象：CyxiaOS 架构、内核、系统服务、安全、测试及应用移植工作组。

## 0. 决策摘要与文档效力

建议在 CyxiaOS 自研内核之上建设 **Linux 用户态应用兼容层**，本文暂称 LAC。同指令集的 Linux 应用直接在 CyxiaOS 用户态执行机器指令；可信任务属性选择 Linux ABI，兼容前端把调用语义转换为 CyxiaOS 的原生任务、内存、文件、网络及设备对象操作。配套固定版本的 Linux 动态链接器、libc 和应用依赖，形成可重现的运行时包。

首个有用户价值的正式目标是：**在原生 AArch64 CyxiaOS 上，运行一组未经修改、未经重新链接的 Linux glibc 命令行二进制，完成规定工作流并可靠回收资源。** 在此之前，先把已有静态 musl/桌面子集迁入统一调度和可选控制面基线；随后分别交付网络与桌面扩展。x86-64 复用公共语义和现有部分实现，但采用独立 ABI 配置和证据；AArch64 不因本方案自动获得运行 x86-64 指令的能力。

本方案延续已确认的“统一 CPU 调度、控制面可选接入”、双脑隔离、AI 仅建议、原生成员身份和全部机制同等 AI 接入地位。旧文档中 CPU0 串行所有者、AI 直接决定执行、固定专用控制核等内容不能作为新增实现的约束或授权来源。

**这是完整的增量方案，不是已经完成的兼容实现。** 用户提出设计需求不等于已经批准本文每个技术选择。本文不修改已交付 V0.30.3 的正式条款、原生 syscall 编号、旧 wire、介质格式、G0/G1 状态或 CI 通过记录；第 18 节列出需要纳入基线的具体修改。机器编码、锁序、配额和应用包摘要在相应冻结关卡完成前不得启用该配置。本文提出的名称、目录和配置字段均是逻辑设计，不代表已经存在的命令或冻结协议。

## 1. 目标、边界与兼容性定义

### 1.1 需求

| 编号 | 需求 | 可观察的完成条件 |
| --- | --- | --- |
| LA-R01 | 同 ISA 原始 Linux 二进制运行 | 应用 ELF 和依赖与冻结来源字节一致；规定工作流通过 |
| LA-R02 | 原生 ABI 与 Linux ABI 并存 | 调用号重叠不造成误分派；任一未支持调用不落入另一 ABI |
| LA-R03 | 应用需要的进程、线程、VM、文件、事件语义闭环 | 接口差分、并发反例、故障和实际应用共同满足判据 |
| LA-R04 | 权限隔离 | Linux UID、路径、PID、包内容和模型输出不能增加原生授权 |
| LA-R05 | 有界资源与完成保障 | 创建、等待、取消、退出、恢复均有额度及真实释放证据 |
| LA-R06 | 控制面完全可选 | 不装载模型和双脑时仍可启动新应用、执行、持久化及回收 |
| LA-R07 | 可追溯支持声明 | 每个应用绑定 ISA、Profile、二进制/运行时摘要、工作流及证据 |
| LA-R08 | 演进不破坏旧 ABI/介质 | 独立版本和回退入口，原生回归与旧格式回归继续成立 |
| LA-R09 | 图形和网络按真实能力扩展 | 网络、显示、输入、音频/GPU 分别验收，不由 syscall 数量推导 |
| LA-R10 | 可重现性能评估 | 记录配置、负载、原始数据和候选阈值，不预报未经测量的收益 |

### 1.2 三类应用来源必须分开

| 标记 | 定义 | 能够支持的声明 |
| --- | --- | --- |
| `UNMODIFIED_BINARY` | 从已冻结 Linux 包/构建取得的程序和依赖，运行前不修改 ELF、不重新链接 | 指定二进制在指定配置与工作流下兼容 |
| `LINUX_REBUILD` | 用 Linux 工具链重新构建，仍使用 Linux ABI | 指定 Linux 目标构建可运行 |
| `SOURCE_PORT` | 修改源码、引入 CyxiaOS 私有接口或原生后端 | 指定源码移植版本可运行 |

容器镜像解包、包文件解压、编译成功、显示窗口、`--version` 成功都不能独立构成应用工作流 PASS。应用未被重新编译，也不意味着其所有插件、功能和安全模式都已支持。

### 1.3 首期非目标

本提案首期不承诺完整 Linux 内核 ABI、所有发行版包、完整 systemd、Docker/Kubernetes 兼容运行时、Linux 内核模块、任意 ioctl、任意 GPU 驱动、Android APK、32 位兼容或跨 ISA 翻译。浏览器/Electron、办公套件、游戏、CUDA/ROCm 等保留为后续独立目标，不能通过禁用应用要求的沙箱来计为正式通过。

采用 Linux 用户态库不意味着运行 Linux 内核。正式成员仍原生运行 CyxiaOS；Linux 参考机只用于测试，不能代跑应用或充当生产节点代理。FreeBSD Linuxulator 提供了在其他内核上提供 Linux ABI 的先例，其官方说明也指出运行应用还需要配套用户态环境。[W01][W02]

## 2. 已有基础与真实缺口

本节是对固定提交的只读检查；“代码存在”不等于当前基线已通过运行验收。[P07–P14]

| 证据 | 已有基础 | 不能据此作出的声明 |
| --- | --- | --- |
| `crates/posix/src/linux_abi.rs::decode` | AArch64/x86-64 编号与部分布局解码，共享 `Call` | 完整 Linux syscall、任意发行版兼容 |
| `crates/arch-x86_64/src/context.rs::UserAbi` | `CyxiaNative / NativeOs / Linux64` 三类执行属性 | 历史 `NativeOs` 等于 F04 原生 ABI |
| `crates/posix/src/executable.rs::parse_for_profile` | 受控 ELF64、小端、目标 ISA、静态 ET_EXEC 装载基础 | PT_INTERP、通用 ET_DYN 动态程序已经可用 |
| `kernel/src/desktop/user/linux.rs` | 匿名映射、只读 bootfile、部分 memfd 映射及 Linux 子集 | 通用文件 mmap、MAP_FIXED、可执行库映射和完整 brk |
| `kernel/src/desktop/user/threads.rs` | 固定 clone 线程组合、TLS/futex/线程退出基础 | 通用 fork、exec、vfork、clone3 或多核无丢唤醒已完成 |
| `kernel/src/desktop/user.rs::Wait` 等 | 显式等待、唤醒及部分 OFD 身份检查 | 当前 CPU0 串行假设可以未经证明直接扩为多核 |
| `crates/posix` 相关模块 | OFD、pipe、Unix socket、epoll、timerfd、PTY 等子集 | 通用 IP socket 和全部事件/终端语义 |
| X11 与 POSIX 历史记录 | 指定 musl、X.Org、Openbox、GTK 等构建的运行证据 | V0.30.3 原始 glibc 二进制支持已经验收 |

两处必须修正的历史捷径：当前 Linux `brk` 路径直接返回 0，让特定 musl 分配器回退；不能把它用于通用 glibc。Linux `socket` 路径主要是 AF_UNIX；不能由此推导 TCP、UDP、DNS 已经具备。历史 desktop 调度还包含 CPU0 service owner 与 `AiDirect` 路径，迁移关卡必须去除其对模型和核编号的执行依赖。[P07–P11]

当前 V0.30.3 的 F02 不引入 fork/exec、仅允许受控静态 PIE；F03 不要求文件 mmap；F04 明确不新增 Linux ABI；F05 不因扩容自动支持链接、mmap 或 POSIX ACL。**本方案有意提出这些范围的扩展，不能把它描述为原规范中已经包含的能力。** F08 的 CDCF/LKC 仍是驱动源码适配，不能承担本用户态 ABI 的所有权。[P01–P06][P15]

## 3. 路线比较与推荐

| 路线 | 优点 | 代价/边界 | 本方案决定 |
| --- | --- | --- | --- |
| 维持源码移植和静态 musl 子集 | 可复用最多，早期收敛容易 | 不能满足原始 glibc 二进制目标 | 保留为迁移与回归起点 |
| 原生内核内的 Linux ABI 前端 + 原生对象后端 | 同 ISA 指令直接执行；保留统一资源与权限 | 需要精确实现用户 ABI 语义，内核入口攻击面增加 | **推荐主线，Proposed** |
| 以用户态 syscall 拦截器代理全部调用 | 可隔离部分复杂解析 | fork/信号/VM/线程仍需内核机制；每调用跨域成本与生命周期更复杂 | 仅用于适合隔离的协议服务，不作为全部调用主线 |
| 在 CyxiaOS 中运行完整 Linux 来宾 | 未来可获得较广 Linux 环境 | 需要另行实现/验收 VMM 与隔离；应用依附另一内核 | 后续独立部署方案，不计本兼容层成果 |
| 跨 ISA 动态翻译 | 可运行其他架构的程序 | 还要解决原子、信号、内存序、JIT 与性能 | 独立后续项目 |
| Linux 宿主代跑/远程桌面作为正式成员 | 可借宿主功能 | 违背已确认的原生成员与本机执行边界 | 不采用 |

## 4. 组件、所有权与调用路径

```mermaid
flowchart TB
    A["Linux 应用、动态链接器、libc"] --> G["受保护的 ABI 分派与输入校验"]
    N["CyxiaOS 原生应用"] --> G
    G --> L["Linux 语义适配"]
    G --> O["既有原生接口"]
    L --> R["原生任务、内存、文件、网络权威"]
    O --> R
    R --> H["HAL 与原生设备后端"]
    I["可选双脑建议"] -.-> V["独立确定性校验与授权"]
    V -.-> R
```

图中的 ABI 分派是受保护任务属性上的分支，不是新建一个全局串行代理。普通调用由相关对象所有者处理；同一对象不建立第二份权威状态。

| 组件 | 职责与所有权 | 执行与信任边界 |
| --- | --- | --- |
| 应用包/运行时管理 | 验证来源、依赖闭包、Profile 与激活代际 | 在已有本地安装/配置授权内工作；不自行授予 ADMIN |
| 执行装载门 | 绑定主体、ISA、ABI、运行时、可执行对象，准备/提交映像 | 可信入口；应用传入的名称或 ELF OSABI 不能独自决定权限 |
| Linux ABI 前端 | 译码、布局、errno、信号与重启语义 | 最小受保护代码，默认沿用内核 Rust 实现方向 |
| 续执行记录 | 保存阻塞调用阶段、稳定引用与完成义务 | 有界状态，不能保留 EL1 栈或锁跨调度 |
| 原生资源权威 | 调度、地址空间、页、VFS、网络、设备及总账 | 保持 F02/F03/F05/F07/F08/F12/F13/F14 唯一所有权 |
| 兼容用户态库 | 动态链接、符号解析、NSS/locale、应用 TLS 等 | 与应用在 EL0 执行，不因 libc 或解释器身份增加权限 |
| 图形、音频、会话服务 | 协议处理，经过授权访问原生后端 | 独立服务保护域，不把设备权限普遍授予客户端 |

用户态 C/C++、glibc、Python 扩展等是待验收的应用载荷；它们不等于在内核/驱动中引入 C/FFI，也不自动获得 F08 的 C/FFI 例外。内核需要的外部实现若改变可信边界，仍单独审核。

## 5. 兼容配置与运行时基线

### 5.1 候选配置

| 配置名（Proposed） | 范围 | 交付条件 |
| --- | --- | --- |
| `LA64-STATIC-v1` | AArch64 静态 Linux ELF，迁移已有子集 | 统一调度、无模型依赖、真实回归及边界测试 |
| `LA64-CLI-v1` | ELF64 ET_EXEC/ET_DYN、动态 glibc、进程/线程、文件/PTY/本地 IPC | 原始命令行应用的完整必需工作流 |
| `LA64-NET-v1` | 在 CLI 配置上增加应用 IP socket、DNS、应用 TLS 所需能力 | 独立 F07 扩展与网络故障验收 |
| `LA64-DESKTOP-v1` | 在 CLI/适用 NET 上增加窗口与会话协议 | 逐 GTK/Qt/X11/Wayland 工作流验收 |
| `LX64-CLI-v1` | x86-64 上同 ISA Linux 应用 | 复用公共语义；独立上下文、信号、布局和平台验收 |

这些是能力组合，不是 CPU/内存/文件等资源域的架构等级。配置的继承关系不能跳过依赖验证；每个已安装配置绑定一个完整能力摘要。首轮以 AArch64 为参考交付，x86-64 的已有代码是后续迁移输入。

首个动态运行时建议选 **Debian 13（trixie）arm64 的固定包快照**，以同一快照提供 loader、glibc 和应用依赖。研究时官方 arm64 `libc6` 页面列出 `2.41-12+deb13u5`；这只是可复现候选版本，本文没有下载其包或虚构摘要。正式冻结必须记录快照日期、包版本、来源签名验证结果和实际字节哈希；后续安全更新生成新运行时代际，不自动混入旧配置。[W03][W04]

### 5.2 必须冻结的逻辑对象

| 对象 | 最少字段 | 禁止的解释 |
| --- | --- | --- |
| `LinuxAppProfile` | ID/修订、ISA/端序/页大小、ABI/UAPI 源版本、特性/失败表、配置摘要、资源上限、允许对象与设备 | 不得与 F08 驱动 `LinuxCompatProfile` 混同 |
| `RuntimeBundle` | 不可变摘要、loader/libc/库/数据清单、依赖与许可证、签名验证记录、布局、回退关系 | 只有一个 libc 名称或发行版名称不构成冻结 |
| `ApplicationManifest` | 来源类型、原包/ELF/依赖摘要、入口、工作流、兼容配置、原生授权上界 | 包自称 root/可信不能授予权限 |
| `AbiBinding` | 真实主体、ISA、ABI 类型/版本、Profile 摘要、运行时摘要、映像代际 | 不允许通过 syscall 参数直接改写 |
| `CompatOperation` | 主体/线程/映像代际、内部操作键、对象引用、阶段、已完成量、取消/期限、完成资源 | Linux 用户参数不作为可信内部请求键 |
| `CompatibilityEvidence` | 源码/构建/应用/库/平台/负载/判定器摘要、原始证据、状态及原因 | 截图、旧 PASS、静态检查不得代替运行证据 |

首轮可用 REF-A53-QEMU-4 作为候选测试环境，但 4 vCPU、1 GiB RAM 不是本兼容层的最低需求或已证明容量。页大小建议先固定为 4 KiB 小端 AArch64；其他页大小、HWCAP、SVE/SME/MTE/PAC/BTI 等以实际保存恢复与安全支持为准。未实现的 CPU/内核特性不能通过 auxv 或版本字符串冒充支持。

配置关键字段未绑定时标 `UNBOUND`，准入失败；不能把空值当无限、零成本或已经批准。参考 Linux 内核/UAPI 版本在 L0 固定，不宣称支持该版本的全部特性。`uname` 的 ABI 呈现须与 Profile 一致，诊断同时保留真实 CyxiaOS 构建身份；不能仅提高版本字符串使应用绕过探测。

## 6. ABI 分派与失败语义

### 6.1 首要不变量

1. 在解释调用号前，由受保护的 `AbiBinding` 选择 ISA 与 syscall 表。
2. Linux 未实现调用不能再次尝试 F04 原生表或历史 `NativeOs` 表。
3. 线程和 fork 子进程继承绑定；exec 只在验证目标映像、权限和运行时之后原子更新允许变化的部分。
4. Linux `personality()` 若实现，只能影响已登记的 Linux 行为位，不能变更内核信任域或任意切换 ABI。
5. 原生 F04 的 19 个 syscall 和旧 wire 保持原义；Linux 调用号属于独立命名空间，不塞入原生 reserved 字段。

现有真实撞号可直接用于反例：AArch64 Linux `64/0x40` 是 `write`，F04 `0x40` 是 `read_snapshot`；Linux `80/0x50` 是 `fstat`，F04 `0x50` 是 `service_call`。必须用同一数字、不同受保护 ABI 绑定测试误分派和权限绕过。[P04][P07]

### 6.2 接口契约不能只列函数名

每个支持的调用/子操作都应登记：目标 ISA 编号、寄存器与宽度、结构布局/对齐/端序、输入复制和输出规则、对象所有者、授权、共享语义、阻塞/重启、线性化点、副作用、错误、配额、生命周期及验证用例。可忽略位与必须拒绝位分开，嵌套指针不得只校验外层结构。

| 情形 | 外部行为 |
| --- | --- |
| 整个 syscall 未实现 | 按该 ABI 返回 `ENOSYS`；不提供假成功 |
| 已实现 syscall 中的参数/flag/长度不合法 | 按该 syscall 和目标版本的具体约定处理 |
| Linux 允许忽略的位或提示 | 可以依法忽略；不可机械地套用原生“未知位全拒绝” |
| 权限拒绝 | 使用该操作规定的 `EPERM/EACCES` 等；不冒充功能不存在 |
| 对象/槽/内存/存储额度不足 | 按具体资源返回 `EAGAIN/ENOMEM/EMFILE/ENFILE/ENOSPC` 等适用结果 |
| 部分 I/O 已完成 | 返回合法的已完成字节数/终态；不重做已提交部分 |
| 新接口可探测回退 | 真实报告缺失并测试冻结运行库的回退路径 |

普通 Linux syscall 多以负 errno 返回失败，但存在特殊返回契约，例如内核 `brk` 返回实际 program break；不可把 libc 包装函数约定当内核 ABI。[W05]

两个必须保留的反例：glibc 有在 `clone3` 收到 `ENOSYS` 后回退到旧 `clone` 的实现历史，但具体冻结构建是否保留该路径必须实测；`mmap` 对 `MAP_SHARED` 和 `MAP_SHARED_VALIDATE` 的未知位规则也不同。统一返回 `EPERM`、统一拒绝未知位，都会破坏本可工作的程序。[W06][W07]

Linux errno 不通过对原生公开错误码的一对一转换产生。F04 对无权或非本人不存在对象合并返回 `E_AUTH`；这不足以直接生成 Linux 的缺失、权限、类型等具体结果。对应用已获准遍历的根视图和目录，原生 VFS 权威在完成权限、对象代际与路径检查后，向兼容前端提供**受保护的类型化查找结果**。此新增内部契约必须冻结授权范围、错误优先级和信息可见性，不能通过额外越权探测恢复差异。F04 原生对外的 `E_AUTH` 合并规则保持，视图外对象不泄露；无法保持目标 Linux 可观察语义的受限配置要登记差异和受影响工作流。[P04]

## 7. ELF、动态链接与可信装载

### 7.1 推荐职责划分

内核验证并装载主 ELF 与被批准的 `PT_INTERP`，建立地址空间和初始栈；原版用户态动态链接器完成共享库重定位、符号版本、TLS 和 `dlopen`。不把 glibc 动态链接器重新实现到 EL1 中。ET_DYN 是映像类型，不能简单等同于“任意动态程序”，仍须检查其实际 headers 和执行链。[W08][W09]

### 7.2 装载契约

- 校验 `e_machine`、ELF64、端序、文件边界、加法溢出、段重叠、页对齐、映射权限及入口落点。
- `PT_INTERP` 路径只能在该应用运行时根视图中解析，禁止回退到其他运行时或宿主路径；解析和执行授权绑定已验证的文件对象与不可变内容摘要，防止 TOCTOU。
- 创建 `argc/argv/envp/auxv`，保持初始 SP 16 字节对齐、数组终止和指针有效性，准确填充 PHDR/PHENT/PHNUM/ENTRY/BASE/PAGESZ、UID/GID、随机数据、HWCAP 和安全状态，以 `AT_NULL` 结束辅助向量。AArch64 动态 CLI 提供含必要信号返回入口的最小真实 vDSO，并让 `AT_SYSINFO_EHDR` 指向实际映像。时间查询的 vDSO 快路径可以后置，保留合法 syscall 回退；任何开发配置都不能填入伪造 vDSO 地址。[W09][W10][W21]
- AArch64 TLS 按目标 ABI 使用线程指针，保存/恢复 TPIDR_EL0、FP/SIMD 与必要控制状态；未支持扩展状态不对应用宣称。[W09]
- 文本 RX、数据 RW、栈 NX；动态链接器完成重定位后通过真实 `mprotect` 收紧 RELRO。首期不支持需要 W+X/text relocation 的应用；JIT 另设受控能力和写/执行转换，不全局关闭 W^X。
- 动态库与可执行映射必须属于获准闭包；解释器执行脚本仍受脚本来源、数据访问和子程序执行权限约束。Python 等解释器可在获准工作目录运行脚本；这不授予脚本额外系统权限。
- `LD_LIBRARY_PATH/LD_PRELOAD` 等不能逃逸已批准执行闭包；对要求被禁止路径/注入功能的工作流明确标不支持，不修改 ELF 后仍标原始二进制。

### 7.3 exec 事务

逻辑阶段为：验证请求与目标 → 暂存新映像和资源 → 准备其他线程的停止/提交协议 → 原子切换 → 回收旧映像。

提交前失败释放暂存资源，保留能继续执行的旧映像；到达不可回退点后的故障按进程失败处理，不假称回到旧程序。成功提交按 Linux 规则处理其他线程、信号处置、CLOEXEC 和执行属性；保留应继承的身份与资源域，累计消费不归零。跨 personality 的 exec 首期不开放；访问原生服务通过既有受保护机制或受控启动器完成。[W08]

### 7.4 原始 glibc 冷启动关卡

进入应用 main 之前就有运行库初始化依赖，不能只验证用户主动调用的 pthread 探针。对冻结的原始 loader/libc 记录并验证完整启动调用链，至少包含初始栈/auxv、TLS、`set_tid_address` 的真实 TID 返回及退出清零义务、robust-list 注册、以及 `rseq` 的真实注册或一致缺失路径；然后继续验证首个线程创建、join、取消和进程退出。

已核对的 Debian glibc `2.41-11` 同系列源码会把 `set_tid_address` 的返回写入主线程 TCB，并执行 robust-list 与 rseq 初始化；它不能证明本方案候选 `2.41-12+deb13u5` 已经通过。本关卡必须复核最终包的实际实现与运行行为。[W22]

缺失接口只有在该原始构建确实执行合法回退且目标工作流不依赖缺失语义时，才可以从其必需集排除。`rseq` 不能对主线程假成功、对其他线程再失败；上游曾明确加入这种不一致导致致命错误的处理。初期可以选择一致且真实的未支持路径，但要针对冻结构建实测。不得通过替换 libc、重编译或私有 syscall 补丁后仍标原始运行时通过。[W23]

## 8. 进程、线程、信号与等待

### 8.1 fork/clone/posix_spawn 的闭环

Linux 的库函数名与各 ISA 的原始 syscall 集合不同。AArch64 的 fork 类行为可由 `clone` 组合承载，不能给它随意补一个 x86-64 fork 调用号。首个动态 CLI 配置应覆盖实际冻结 glibc 的 pthread、fork 和 posix_spawn 路径。

| 机制 | 推荐契约 | 首期边界 |
| --- | --- | --- |
| 线程 clone | 准确处理共享 VM、FD/信号表、TLS、parent/child TID、clear_child_tid | 支持冻结运行库所需组合，不能把所有组合视为同一种线程 |
| fork 类 clone | 只复制调用线程；私有地址空间，继承 FD 引用与必要进程状态 | 先实现有界、正确的复制/快照；COW 优化独立证明 |
| vfork 类 clone | 支持运行库需要的 `CLONE_VM + CLONE_VFORK` 等组合，真实共享与调用方暂停，直到子进程 exec/exit | 是动态 CLI 的依赖项；未具备时阻断使用该路径的工作流，不能用普通 fork 冒充 |
| clone3 | 可先如实缺失，只有冻结运行库成功回退时才不阻断该应用 | 不把“允许 ENOSYS 回退”推广到所有 glibc 构建/调用者 |
| wait/退出 | PID/TID、线程组、退出状态、僵尸回收、父进程退出后的收养规则 | 原生监督者保管孤儿/待回收状态，不依赖 AI 服务 |
| 会话/进程组/信号 | shell 作业控制、终端前台组、跨进程信号按授权实现 | Linux 可见 PID 不构成对其他原生安全域的信号权限 |

fork 的 FD 复制保持同一个 OFD（open file description）的引用，因此共享偏移和相应文件状态；不能复制一份独立偏移而声称等价。多线程 fork 子进程只保留调用线程。[W11] vfork 类共享与等待需要真实实现，`CLONE_VFORK` 的结束点由子进程释放共享 VM 的行为决定。[W12]

创建前预留 task/thread 槽、页表、映射描述、FD 引用、等待/信号对象和退出完成额度。父子归同一层次资源域，不能通过 fork 复制一份额外 CPU/内存总额度。COW 物理页只记一次，潜在私有写入承诺另计；过度承诺策略若未证明，采用保守的写入额度预留。创建失败发生在子进程可见之前，并撤销未提交预留。

### 8.2 信号

进程级处置、线程级 mask、pending 集合、实时信号队列、altstack、定向投递和退出行为分别建模。信号在合法用户态返回边界注入；`rt_sigreturn` 验证寄存器、用户地址、状态位、扩展记录长度及恢复目标，禁止用户伪造异常级或内核地址。真实恢复上下文必须涵盖该 Profile 声明的 CPU 状态。

AArch64 还必须在应用未提供 `SA_RESTORER` 时正确设置 handler 的返回地址，指向只读可执行的 `__kernel_rt_sigreturn` trampoline。最小 vDSO 的符号/版本、指令序列、signal frame 与展开约定按冻结 ABI 实现；不能认为“时间调用可回退到 syscall”就不需要信号返回代码。Linux 上游实现明确将此序列与 GDB/libgcc/libunwind 的信号帧识别关联。普通信号、altstack、嵌套处理、C/C++ 展开及 pthread 取消必须纳入 L2/L3 闭环。[W21]

`SA_RESTART` 不是所有调用通用的自动重试开关。慢设备 read/write 的部分完成、wait 类、futex 与 poll/epoll 等需要逐接口处理；已经完成部分 I/O 时不能丢弃进度后重做。[W13]

### 8.3 阻塞调用使用有限续执行状态

```mermaid
stateDiagram-v2
    [*] --> Prepared
    Prepared --> Active: 权限及资源准入
    Prepared --> Rejected: 校验或准入失败
    Active --> Waiting: 等待外部条件
    Waiting --> Active: 条件满足并重验
    Active --> Completed: 达到真实终态
    Waiting --> Completed: 合法中断或已知终态
    Active --> RecoveryHeld: 完成状态不确定
    Waiting --> RecoveryHeld: 所有者故障
    RecoveryHeld --> Completed: 对账取得终态或证明取消
    Completed --> Retired: 引用及退休证明齐备
    Rejected --> [*]
    Retired --> [*]
```

此图是逻辑工作状态；具体锁、字节和状态码待冻结，不向 Linux 应用泄露原生 `UNKNOWN` 私有码。

可靠停止仅关闭其证明覆盖的执行或硬件访问风险；只有取得原操作终态证据或证明可靠取消，才能进入 Completed。物理资源可在停止、映射和引用证据齐备时分别回收；逻辑结果仍 UNKNOWN 时继续保管原键、持久关联与恢复责任。停止执行者不等于证明先前文件写、网络发送未发生。[P17][P19]

- syscall 入口产生内部唯一操作键；合法续执行和对原操作的安全恢复沿用该键。应用重新发起的新 syscall 是新操作，不根据相似参数擅自去重。
- 保存稳定的对象引用、OFD/任务/映像/服务代际、必要输入副本、已提交量、deadline、信号/取消状态以及完成资源。输出重新校验当前映射；输入 pin 不代表内容不可改写。
- 等待期间释放 EL1 栈和普通锁。每批工作、队列和记录有界；应用语义允许无期限等待时可以保持有限等待记录，不机械地使用原生 `0x50` 的 500 ms 等等待上限。
- 信号到达时，未产生副作用的操作可按该调用规则中断/重启；部分完成返回合法进度；副作用已提交但结果未明时保管原义务，不转换成可盲目重试的 EINTR。
- 进程死亡只结束其执行权，不自动取消已提交文件写/网络发送。受保护的完成保管者负责有界对账和引用回收；超时不等于停止。
- 同一线程通常只有一个当前阻塞 syscall，但信号处理器可在中断原等待后发起新调用；因此未完成义务与线程当前等待槽分别计量。嵌套深度、信号帧和保管记录都必须受限，不能假设“一线程一条记录”覆盖所有情况。

### 8.4 多核 futex

保留 Linux 原子比较并等待语义。[W14] 私有 futex 键至少包含地址空间身份/代际和地址；共享 futex 键基于共享 backing 对象、偏移与代际，而不是进程虚拟地址。比较、入队与 wake 必须由明确锁/原子次序线性化；迁核不改变键、预算或 waiter 所有者。

对 WAIT/WAKE、BITSET、REQUEUE、robust-list、clear_child_tid、超时与取消分别登记支持情况。优先级继承 futex 需要 F02 原生 PI 机制和有界阻塞证明；没有实现时不得假称 PI 成功。测试必须覆盖 wake 早于入队、地址复用、跨进程不同地址共享、线程异常退出、CPU 迁移及持有锁者被取消。

## 9. 地址空间、映射与文件系统

### 9.1 VM 扩展

| 能力 | 必须保证的行为 | 主要所有者 |
| --- | --- | --- |
| `brk`、匿名 mmap、munmap、mprotect | 实际 break、范围/溢出、清零、权限变化和失败语义 | F03 |
| 文件 MAP_PRIVATE | 初始文件内容、私有写入隔离、映射生命周期 | F03 + F05 |
| 文件 MAP_SHARED | 多映射可见性、脏页/截断/写回关系 | F03 + F05 |
| MAP_FIXED/相应 NOREPLACE | 地址区间替换或冲突语义、保护内核保留区、TLB 退休 | F03 |
| memfd/共享内存/封印 | 文件大小、映射引用、写权限与 seal 的真实语义 | F03 + F05 |
| COW/缺页/截断 | 正确页复制、异常、越文件边界故障及预算 | F03 + F05 |
| `madvise/mremap` 等 | 按冻结应用实际依赖实现、依法忽略提示或正确失败 | F03 |

动态链接至少依赖可信文件的可执行映射和权限收紧。第一轮可以采用简单的预取/按需实现，但不能用一次匿名复制替代应用要求的共享文件语义。mmap 建立后关闭原 FD 不撤销映射；文件对象/页和映射分别计引用。[W07]

文件内容、mapping、读写系统调用以及截断之间采用同一一致性规则。共享物理页由 F03 统一计账，F05 持文件对象、脏状态和回写责任，不新建兼容层私有页缓存真值。页释放前同时满足映射解除、引用清空、TLB 退休和适用 I/O/DMA 停止条件。

### 9.2 文件与路径

首期动态 CLI 需要补齐真实的目录 FD、`openat/fstatat`、普通路径解析、符号链接/必要硬链接、原子 rename、unlink 后开放句柄、文件锁、权限、时间戳、较大文件及目录同步。路径解析以应用根对象和已授权挂载视图为边界，`..`、符号链接、并发 rename、已打开目录和 `/proc/self/fd` 都不得逃逸。字符串前缀检查不是隔离实现。

建议运行时和应用包只读挂载，工作目录、用户数据、临时目录分别配额。应用“根目录视图”是 CyxiaOS 的受保护对象视图；在 Linux namespaces 语义未实现前，不称为兼容 mount namespace。POSIX ACL、xattr 和扩展锁类只有在具体契约完成后才能声明；缺失项明确进入应用依赖矩阵。

新增目录项、链接或大文件元数据若需要持久格式变化，必须另定义 VolumeProfile/格式版本、迁移与恢复路径。不能改旧 inode 或 redo 的 reserved 字节而复用旧格式标识。首期可采用专用新兼容卷；不可变 runtime bundle 与应用数据的激活、回退分别管理。[P03][P05]

### 9.3 持久性

普通 write 成功不承诺断电持久。fsync/fdatasync、msync、rename 与目录 fsync 分别绑定真实后端义务；不能仅因写入 RAM、更新缓存或发出 FLUSH 就返回持久成功。Linux 文件 fsync 与包含它的目录项同步是不同操作。[W15]

SQLite 验收要覆盖 rollback journal、WAL/共享锁、并发读写、满盘、写入/同步错误及崩溃恢复。关闭 mmap 的运行模式可以列为一个明确配置，但不能用它证明 mmap 支持；要求 mmap 的另一个工作流必须独立通过。

## 10. FD、事件、IPC、终端与网络

### 10.1 FD/OFD 与事件

FD 是进程局部表项；OFD 持偏移/文件状态，底层对象持实际资源。dup/fork/SCM_RIGHTS、CLOEXEC、非阻塞状态和引用寿命按各自层次处理。等待记录不能只记一个可复用的整数 FD；必须持稳定 OFD 引用与适用代际。

pipe、Unix socket、poll/ppoll、epoll LT/ET/ONESHOT、eventfd、timerfd、信号 FD、inotify 及 POSIX 时钟分别登记。epoll 注册身份涉及 FD 与 OFD 的组合，不能把 close/reopen 后同号 FD 当旧注册；ET/ONESHOT 与 rearm 的实际边界必须测试。[W16]

SCM_RIGHTS 仅在已授权对象种类与通信域内安装同一个 OFD 的引用，预留接收 FD 槽、引用与授权额度。保持共享偏移、文件状态和原访问模式，CLOEXEC 按接收 flags 单独处理。权限不足时拒绝受限转移；不得把 rw FD 静默降成 ro 后仍宣称等价。辅助数据截断、部分安装、多余 FD 关闭和 socket 关闭时的在途引用回收按冻结 Linux 语义验证。普通 F04 IPC 中的数字 handle 仍不产生 capability 转移。[W17][P04]

PTY/TTY 子集应覆盖 shell 必需的 termios、窗口大小、控制终端、前台进程组、Ctrl-C/停止/继续、流控及回收。只有非交互命令通过时，不能把交互 shell 记为通过。

### 10.2 应用网络必须单独扩展

现有 F07 面向已登记的原生 IPv4/TCP 与固定双向公钥认证业务；其安全子集不等于通用 Linux 应用网络。候选 `LA64-NET-v1` 必须增加以下契约，同时保持原生控制/业务端点原有身份与认证规则：[P06]

1. `AF_INET/SOCK_STREAM` 主动连接、监听/接受、地址/端口授权、发送/接收、错误、关闭、半关闭及取消。
2. 受控的 `AF_INET/SOCK_DGRAM` 与 DNS 所需能力，或明确匹配冻结运行库的解析接口；不能以 hosts 静态映射冒充全部 DNS。
3. 网络状态和实际字节由 F07 原生网络栈负责，兼容层不另起 Linux 网络栈；连接、重传、接收队列、端口、DNS 和关闭等待状态分别计账。
4. 普通应用 TLS 在其获准用户态库内执行，使用该运行时的 CA 数据、可信时钟及真实随机源；应用私钥不自动进入/访问原生 Signer。Web PKI 不是原生固定指纹认证的放宽替代，而是新的应用能力。
5. 原生内部服务端点仍按原认证规则访问；普通应用 socket 不能绕过其服务级认证。HTTP/其他协议只在获准应用网络范围使用。
6. IPv6、raw socket、packet socket、netlink 管理、多播和透明代理分项声明；首期不支持者真实失败。冻结应用如果在 AF_INET6 失败后需要回退，应单独验证，不能推定回退存在。

### 10.3 网络应用完成条件

curl 必须验证 DNS 成功/失败、可信与不可信证书、超时、取消、下载完整性、连接回收；Git 先验本地仓库，再验 HTTPS clone/push 的受控测试仓库；服务端候选先固定一个 nginx 配置并验证并发、重载和关闭。测试对端可以使用 Linux，但应用、TLS 和网络状态必须在 CyxiaOS 本机真实执行。

## 11. 图形、会话与设备兼容

首个桌面配置优先重验已有 X.Org/Openbox 和轻量客户端基础，再引入未经修改的指定 GTK/Qt Linux 客户端。应用通过 Unix socket、共享内存及授权 FD 与窗口/会话服务通信；窗口服务使用 CyxiaOS 原生显示、输入和其他设备后端。

| 层 | 初始路径 | 扩展条件 |
| --- | --- | --- |
| 显示/输入 | 已有原生或源码移植窗口服务，软件绘制 | 当前后端、像素格式、分辨率、输入和生命周期独立验收 |
| X11 客户端 | 冻结 libX11/XCB 与服务配置 | X11 同会话不自动提供强客户端隔离；跨信任域需不同服务实例/会话 |
| Wayland 客户端 | 后续完整声明 socket、SCM_RIGHTS、wl_shm 和协议版本 | 小型协议探针不等于完整合成器/桌面 |
| 会话依赖 | XDG、字体/locale、剪贴板、会话 D-Bus 与明确 portal | 系统 D-Bus/设备管理不因会话服务启动自动具备 |
| GPU/音频 | 不列首个 CLI/软件桌面承诺 | DRM/KMS、DMA-BUF、OpenGL/Vulkan、音频服务和隔离另行设计 |

CDCF/LKC 可以帮助原生设备后端演进，但用户态 `ioctl` 仍需对象类型、请求号、结构体、嵌套指针、权限与完成语义。不能通用透传 Linux ioctl 或加载 .ko 来补应用兼容。截图只是显示证据；输入、文件保存、重启重读、崩溃回收和会话隔离分别验收。

## 12. 安全、凭据与可探测能力

### 12.1 权限交集

实际允许的操作必须同时满足：真实 CyxiaOS 主体能力、目标对象与代际、Linux 访问模式/凭据规则、兼容 Profile 和当前资源准入。Linux 账户不是第二套系统管理权威。

推荐默认使用普通非 root 兼容账户；UID/GID 视图、文件拥有者、getuid/setuid/capget 等必须自洽。即使某个隔离配置允许可见 UID 0，也不授予原生管理权、设备直通或跨域访问；需要实际特权行为的程序列为不支持或另行配置，不伪造成功。setuid、文件 capability、capset、mount、ptrace 和用户命名空间不能增加原生能力。

默认启用具有真实继承和不可清除语义的 `no_new_privs`；fork/clone/exec 后保持。该标志主要限制 exec 获得新权限，本身不能替代其他授权检查或阻止所有经由 FD 的权限流动。[W18]

### 12.2 威胁与对策

| 威胁 | 必须维持的不变量 | 反例 |
| --- | --- | --- |
| ABI 混淆 | 可信绑定先于调用号解码 | 0x40/0x50 跨表攻击、篡改入口指令 |
| 恶意 ELF/库 | 边界、权限、执行闭包与对象内容一致 | 段溢出、解释器逃逸、库替换、可写执行别名 |
| 用户缓冲 TOCTOU | 权限决策字段用稳定副本；输出单独验证 | ioctl 嵌套指针并发改写、取消后重映射 |
| Linux root 提权 | UID/capset 不增加原生授权 | UID 0 访问本机管理端点、setuid 包 |
| 引用复用 | FD/PID/地址/服务代际与引用共同校验 | close/reopen、munmap/remap、重启服务 |
| 资源耗尽 | 分层额度，完成/恢复保留，创建先准入 | fork 风暴、futex/epoll/FD/信号队列耗尽 |
| 关闭/超时误释放 | 未知义务继续保管，停止有证据 | exit 与写回、DMA、SCM 在途并发 |
| 接口伪实现 | 无空 stub 成功、无虚假能力宣传 | 假 seccomp、伪 proc 文件、伪 fsync |

### 12.3 特性公开规则

- `/proc`、`/sys`、`/dev` 只投影真实对象与授权视图。目录或文件存在必须有对应语义；不能用固定零值骗过库探测。
- `seccomp` 若未实现，明确缺失；以后实现需绑定 Linux 原始调用号与架构字段，在语义转换前按精确过滤规则执行，并保持 fork/exec 继承。Linux 官方指出 seccomp 过滤本身不是完整沙箱，不能把“有 seccomp”当作隔离全部成立。[W19]
- namespaces/cgroups/rseq/io_uring/eBPF/userfaultfd/ptrace/perf 等分别登记。可选探测的 ENOSYS 回退、无效参数与权限拒绝要分开；用户程序直接依赖缺失功能时判为 BLOCKED/不兼容。
- 不支持 PI futex、特定 seal、动态 TLS、信号上下文或设备功能时，不声称“完整 pthread/Wayland/GPU 支持”。
- 要求内建沙箱的应用必须在其必需安全模式下通过，不能通过 `--no-sandbox` 变成正式支持。

## 13. 资源预算、统一调度与 AI 接入

### 13.1 资源总账

Linux 任务直接参加原生统一调度，不建立 Linux 调度器、私有资源赢家或第二份权限数据库。Linux nice/affinity/sched/rlimit 请求映射成原生约束；请求实时策略或超出授权范围时按该调用规则失败，不能返回成功后按普通策略悄悄执行。

运行时预算至少包含进程/线程、FD/OFD、VMA/页表、共享库唯一物理页、私有页、COW 写入承诺、等待/信号/futex/epoll、IPC 在途引用、文件脏页、连接缓冲、审计、完成及恢复。fork/exec/迁核不清零累计预算；共享页物理占用与各主体访问额度分开。

设计容量关系为：

`实际物理占用 = 内核与必要服务 + 运行时唯一共享页 + 私有页 + 页表/元数据 + 文件/网络/图形缓冲 + 完成恢复保留`。

另外登记未来分配承诺，不能把未分配的 COW 承诺当成已使用物理页，也不能把各进程 RSS 相加当物理总量。虚拟地址额度、物理页额度和持久卷额度不可互换。

### 13.2 参考预算不是已证明容量

L0 必须为每个 Profile 绑定有限上限：进程/线程数、每进程与域级 FD 总量、VMA、匿名/文件/共享内存、等待/信号槽、参数与 iovec 数、路径/符号链接深度、网络连接与缓冲、用户存储、每批执行量和恢复保留。各字段根据目标应用实测与原生供给证明冻结；本提案不把未知值填成无限或任意小常数。

创建时资源不足应在发布前拒绝；对已经受理的义务，不能因应用额度用尽、控制面关闭或模型失联而丢弃完成。长耗时循环分批处理，内核持锁与 IRQ-off 最坏时长服从平台证明。

### 13.3 AI 边界

AI 可异步建议调度权重、预取、缓存/能耗策略和兼容性诊断；同样的接入规则覆盖每个内核机制、资源子系统和系统服务。两个大脑相互隔离，均不能决定调用返回值、伪造支持、绕过授权或拥有执行权。确定性规则检查建议的权限、版本、资源与语义约束后，由原资源所有者执行。

控制面 OFF 镜像必须不含可选模型也能启动新 Linux 应用、fork/exec、完成 I/O、回收与恢复。OFF 不等于停止所有已有后台义务。AI 模式和兼容层装载开关是独立配置；Linux 兼容默认关闭的建议不改变已经确认的控制面默认/持久配置语义。

## 14. 应用包、激活、升级与回退

建议采用不可变运行时包 + 不可变应用包 + 独立可写数据视图。包安装先验证来源/摘要和依赖，生成受保护清单；激活只切换获准新启动的运行时代际，既有进程继续持有原 runtime 引用，不能热替换其 libc。

运行状态为：校验 → 暂存 → 注册 → 激活供新进程使用 → 排空旧代际 → 有证据地回收。撤销执行资格关闭新启动/新授权，是否终止已有进程按现有保护策略处理，不把包删除当作进程已经停止。

首轮 `.deb` 仅作为固定包内容与依赖的输入格式；可以使用可信构建工具准备不可变映像。包提取不能执行不受控 maintainer scripts、创建本机管理账户、启动 systemd 或变更宿主。原版 ELF/库的字节不修改；配置文件、字体、证书、locale 和必要缓存的产生方式全部记录。未来 apt/dpkg/rpm 的在线安装、触发器、升级和回滚必须另立完整工作流。

回退先把新启动指向已验收旧运行时，等待新代际的进程和 I/O 排空后回收。应用数据若发生不可逆格式升级，必须用已验证迁移/恢复或保留旧数据副本；回退可执行文件不能自动回退数据。兼容卷新格式也不能由旧恢复工具直接解释。

## 15. 分阶段实施与退出条件

L0–L6 是本兼容项目的交付阶段，不替代 F15 的正式 G0–G5 工程门；文档完成不提升任何运行门状态。

| 阶段 | 交付内容 | 退出条件 | 依赖 |
| --- | --- | --- | --- |
| L0 范围冻结 | 应用工作流、ISA/UAPI、运行时快照、支持/拒绝表、原生基线差距、有限预算、参考 Linux 和判定器 | 关键字段有实际值/来源；每项必须能力有所有者、测试和失败策略；遗留架构迁移条款获登记 | 本提案审核 |
| L1 遗留基础迁移 | Linux/原生/历史私有 ABI 隔离；静态 ELF；公共资源与控制面 OFF；多核等待/回收迁移 | 静态样本与 ABI 反例通过；单核及多核运行、迁移、预算拒绝和退出回收有原生证据 | L0；原生必要机制具备 |
| L2 进程与 VM 闭环 | clone/fork/vfork 类路径、exec/wait、信号返回/TLS/futex、文件映射、真实 brk、OFD/PTY | 正负语义与并发/故障测试通过；普通/altstack/嵌套信号和取消返回成立；源码/静态工具完成组合工作流 | L1；F02/F03/F05 增量 |
| L3 原始动态 CLI | 固定 loader/glibc/库、未修改 ELF、依赖闭包、冷启动与 CLI 工作流 | 先通过 §7.4 主线程初始化关卡；全部 L3 必需项通过；没有重新编译或私有 syscall 替代；原生回归不退化 | L2 |
| L4 网络与服务 | AF_INET TCP/所需 UDP、DNS、CA/时钟/熵、应用 TLS、事件网络服务 | curl/Git HTTPS 与一个冻结服务工作流通过，含负证书、取消和故障清理 | L3；F07 新能力 |
| L5 桌面 | 原生窗口后端、历史移植重验、原始 X11/GTK/Qt 客户端、会话服务 | 多应用绘制/输入/保存/重启读取/退出与隔离通过；按实际协议逐项声明 | L3；图形/输入/共享内存依赖；网络按需 |
| L6 扩展 | x86-64 独立配置、更多应用、Wayland/GPU/音频/沙箱特性 | 每项有独立 Profile、平台及应用证据 | 按能力依赖，不自动继承 AArch64 PASS |

并行安排：接口/测试夹具与文件/VM 可在 L0 后并行细化；图形后端可与 L2/L3 同时开发。网络和桌面的应用验收仍受其实际内核语义依赖约束。不给出缺少团队规模与现有代码健康度依据的工期承诺。

## 16. 候选应用工作流矩阵

以下是建议的验收样本，不是支持列表。精确版本、包摘要、特性开关与输入在 L0 冻结；所有状态当前为 **NOT_RUN**。同一程序的不同工作流可以有不同结果。

| 编号 | 应用/来源方式 | 工作流 | 必需能力 | 目标阶段 |
| --- | --- | --- | --- | --- |
| LA-A01 | 静态 musl 探针，LINUX_REBUILD | 文件/匿名内存、TLS、错误、退出 | 静态装载、Linux 分派 | L1 |
| LA-A02 | BusyBox 固定静态构建，LINUX_REBUILD | 非 shell applet；后续 shell 管线单列 | 基础文件；管线另依赖进程/pipe | L1 / L2 |
| LA-A03 | Bash + coreutils，UNMODIFIED_BINARY | 管道、重定向、子进程状态、Ctrl-C、前后台作业 | fork 类/exec/wait、信号、PTY/OFD | L3 |
| LA-A04 | grep/sed/tar/gzip，UNMODIFIED_BINARY | 大文件流、目录树、归档/解包、错误清理 | VFS、链接、权限、短 I/O | L3 |
| LA-A05 | nano，UNMODIFIED_BINARY | 打开/编辑/保存/退出，重启后重读 | PTY、locale、文件与同步 | L3 |
| LA-A06 | Python 3，UNMODIFIED_BINARY | import、动态扩展、线程、subprocess、文件脚本 | 动态库、TLS/futex、spawn 路径、VFS | L3 |
| LA-A07 | SQLite，UNMODIFIED_BINARY | 多进程事务、WAL/锁、满盘、故障恢复；mmap 模式独立 | 共享映射、文件锁、持久性 | L3 |
| LA-A08 | Git，UNMODIFIED_BINARY | 本地 init/add/commit/branch/checkout 与故障后检查 | 子进程、链接/rename/锁、文件一致性 | L3 |
| LA-A09 | curl，UNMODIFIED_BINARY | DNS、HTTPS 下载、校验、证书拒绝、取消 | NET、TLS 运行库、CA/时间/熵 | L4 |
| LA-A10 | Git HTTPS，UNMODIFIED_BINARY | 受控远端 clone/fetch/push，认证失败和断连恢复 | L3 Git + NET、TLS、凭据边界 | L4 |
| LA-A11 | nginx 固定配置，UNMODIFIED_BINARY | worker 生命周期、并发、重载、断连与关闭 | 网络、epoll、信号、实际所需调用 | L4 |
| LA-A12 | 历史 X.Org/Openbox 移植组合，按实际来源分别记账 | 客体启动、输入/绘制、关闭与资源回收 | 图形后端、IPC、旧私有接口迁移 | L5 |
| LA-A13 | 固定 X11 终端/GTK 文本应用，UNMODIFIED_BINARY | 窗口、键鼠、PTY/编辑、保存与重读 | X11、字体/locale、会话与文件 | L5 |
| LA-A14 | 固定 Qt 应用，UNMODIFIED_BINARY | GUI、事件、文件对话框、保存、退出 | Qt 插件、实际窗口/会话依赖 | L5 |

L3 的兼容声明以冻结的 LA-A03–A08 子工作流为分母；分组项必须展开到具体命令、应用版本和测试用例，不能把一个组名当一个已完整验证的软件集合。L4/L5 分别统计；未通过应用不能被移出分母来改善结果。

结果标签统一为：`PASS`、`PARTIAL`、`FAIL`、`BLOCKED`、`NOT_RUN`。`BLOCKED` 表示依赖或平台前提缺失；`PARTIAL` 明确列出未通过的工作流；任何状态都不能仅凭编译或截图推导。只有全部必需工作流与安全条件通过才可对该配置给出 PASS。

## 17. 验证计划与持续集成设计

### 17.1 分层验证

| 层次 | 运行内容 | 能证明什么 | 不能替代什么 |
| --- | --- | --- | --- |
| CI-0 文档/契约/包检查 | ABI 表、来源、Profile 字段、版本、依赖、测试映射一致性 | 配置完整性和引用一致性 | syscall 运行与应用兼容 |
| CI-1 宿主边界与状态验证 | ELF/结构解析、状态机、有限模型、恶意输入和属性测试 | 局部逻辑及有限状态性质 | 原生上下文、真实中断与硬件 |
| CI-2 Linux 参考行为 | 固定 Linux/UAPI/libc 上采集允许结果、错误、数据布局与应用依赖 | 差分基准及特征探测行为 | CyxiaOS 实际执行 |
| CI-3 CyxiaOS QEMU | 当前构建运行实际 ELF、独立判定器、原始串口/对象轨迹/文件结果 | 该虚拟平台的端到端行为 | 其他平台或实体最坏时序 |
| CI-4 故障与压力 | 注入取消、服务死亡、配额耗尽、掉电/重启、迁核 | 在冻结故障模型下的安全与恢复 | 未覆盖故障和无界负载 |
| CI-5 实体平台 | 相应 ISA/设备上的时序、TLB/cache/DMA、性能 | 绑定平台的真实支持证据 | 全硬件兼容 |

选用 LTP 的适用 syscall 用例与运行库测试，并加上本项目权限、资源、控制面和真实应用工作流。LTP 的项目目标涵盖 Linux 内核及相关特性的可靠性测试；选定子集通过不构成完整 Linux 兼容认证。[W20] 压力测试在隔离测试映像和测试数据上执行。

并发差分比较规范允许的结果集合、顺序约束和副作用，不要求 Linux 与 CyxiaOS 每次线程调度顺序相同。时钟、PID、随机数据等按字段规则归一，不能把影响语义的差异一并抹掉。编译器、判定器、测试选择与预期结果同样固定摘要。

### 17.2 必须执行的验收组

| 编号 | 对应需求 | 用例组 | 必需判据 |
| --- | --- | --- | --- |
| LA-T01 | R01/R02 | ELF/ABI/0x40/0x50/历史 NativeOs 交叉 | 无错误表分派；拒绝记录绑定真实 ABI |
| LA-T02 | R01/R04 | PT_INTERP/库闭包/恶意段/auxv/HWCAP | 只装载获准对象；不越界、不虚报特性 |
| LA-T03 | R03/R05 | fork/clone/vfork/exec/wait | 父子状态、共享关系、失败原子性与回收正确 |
| LA-T04 | R03/R04 | 信号/vDSO trampoline、sigreturn、TLS/FP、取消展开 | 普通/altstack/嵌套返回正确；上下文隔离、恶意帧无越权 |
| LA-T05 | R03/R05 | 多核 futex/robust/退出/地址复用 | 无丢唤醒/错误唤醒；引用与代际正确 |
| LA-T06 | R03/R05 | mmap/COW/MAP_FIXED/截断/TLB | 可见性、权限、异常和物理账本符合契约 |
| LA-T07 | R03/R08 | VFS/链接/rename/锁/持久性、缺失路径与遍历失败 | 无路径逃逸；授权视图内 errno 正确；同步成功后的恢复结果成立 |
| LA-T08 | R03/R05 | OFD/dup/SCM_RIGHTS/epoll/FD 复用 | 共享与辅助数据语义正确；无泄漏/越权 |
| LA-T09 | R03/R05 | 续执行、EINTR、部分写、UNKNOWN | 已提交副作用不被盲重放；完成责任不中断 |
| LA-T10 | R04/R05 | UID/capset/no_new_privs/seccomp 缺失、视图外对象与并发撤权 | 无原生提权/越权存在性探测；真实能力与拒绝行为一致 |
| LA-T11 | R05 | fork/FD/VMA/等待/信号耗尽 | 有界失败；必要完成恢复有供给；不跨域抢占额度 |
| LA-T12 | R06 | 控制面冷 OFF、关闭中、重接、模型故障 | 新业务与旧义务持续；没有同步模型依赖 |
| LA-T13 | R05/R06 | 单核、多核、CPU0 与迁核 | 身份/预算不因核变化；无 CPU0 私有串行假设 |
| LA-T14 | R09 | IP/DNS/TLS/证书/取消/重传 | 实际协议与拒绝正确；连接状态最终有证据回收 |
| LA-T15 | R09 | GUI/输入/会话/共享内存/保存 | 客体真实交互与数据结果；无跨会话权限泄漏 |
| LA-T16 | R07/R08 | 运行时更新、撤销、排空、回退 | 运行进程不混用库代际；旧格式和数据策略成立 |
| LA-T17 | R01/R07 | 固定原始二进制工作流 | ELF/依赖字节一致，必需步骤与负例全部通过 |
| LA-T18 | R08/R10 | 原生回归与资源/性能 | 原有正确性不退化；满足先冻结的预算与阈值 |
| LA-T19 | R01/R03/R07 | 原始 glibc 冷启动、set_tid_address/robust-list/rseq、首次线程 | main 前身份与 TLS 正确；真实可用或合法一致回退；首次 join/取消/退出闭环 |

安全类判据不是平均成功率：任何越权、无证据释放、错误 ABI 执行或虚假持久成功都判 FAIL。资源回收在真实 quiescence 和引用退休后检查；允许的固定缓存和未决义务单独列出，不能以“退出后不是零”或“任务已消失”粗略判断。

每次证据至少绑定：源码提交、构建配置、内核 ELF、应用 ELF/包、loader/库/配置、ABI/Profile/Schema、平台与设备、工作负载/故障注入、测试及判定器、原始轨迹和持久数据摘要。历史 PASS 只用作回归候选，不复制到新构建结果。

### 17.3 性能与复杂度

设计目标是同 ISA 应用指令直接执行，减少不必要的跨域往返；性能收益必须测量。监控 syscall CPU 时间、等待与恢复延迟、上下文切换、启动/exec 时间、RSS/PSS/唯一物理页、页表、峰值 COW 承诺、吞吐、P50/P95/P99 响应和原生受保护业务时延。

测量至少包括：相同应用的固定 Linux 参考结果、CyxiaOS 兼容与适当原生路径对比、控制面 OFF/SHADOW/ASSISTED、单核/多核、不同负载与预算压力。QEMU 不用于推导实体硬件最坏时延；软件截图不用于推导图形性能。

实现要求：syscall 表分派可用 O(1) 查表；路径解析受组件数和符号链接深度限制；VMA/FD/epoll/futex 查找采用有界结构并说明最坏成本；fork 的初始复制/元数据遍历成本随页数、映射与 FD 数增长，须受准入和分批协议约束；futex wake 的工作量受实际唤醒数与批次上限约束。不能把哈希平均 O(1) 或共享页 COW 当作无限规模最坏时延证明。

具体性能阈值在 L0 根据目标平台与原生业务预算冻结，后续实现不能在看到结果后放宽阈值并保留原 PASS 名称。阈值或平台未绑定时相应性能项为 BLOCKED/NOT_RUN，不能用“接近原生”作为验收指标。

### 17.4 对现有 CI 的接入建议

保留当前 V0.30.3 文档/skills 同步检查和既有原生回归。新增兼容契约、源码、运行时包或测试变更时，按依赖触发上述作业；短任务覆盖解析、边界和基础原生回归，长任务覆盖应用矩阵、故障与平台。

新工作流应分别发布“设计检查”“宿主/模型”“QEMU 原生运行”“实体运行”结果，失败/跳过不得被总任务的绿色状态隐藏。未取得配置/二进制或目标环境的作业明确输出 BLOCKED，不生成 PASS。本文只设计这些任务，**本次没有修改或执行 CI 工作流**。

## 18. 与 V0.30.3 分册的增量映射

| 所有者/文档 | 当前边界与新增内容 | 兼容保护 |
| --- | --- | --- |
| SAD-00/总览 | 增加可选 Linux 应用能力、能力声明和责任图 | 原生成员、统一调度、可选控制面保持 |
| F01 | ELF/ISA 上下文、特征报告、异常与平台要求 | 不由核编号授予权限；新增 ISA 独立验收 |
| F02 | 对“不引入 fork/exec”和静态装载边界作显式配置扩展；进程/线程/信号/exec 提交 | 原生任务 API 保留；统一调度及资源责任保持 |
| F03 | 文件映射、COW、MAP_FIXED、TLB 与共享页计量 | 页所有权、清零、W^X 和退休证明保持 |
| F04 | 为“仅原生 ABI”增加独立 Linux personality；布局、错误、续执行、受保护 FD 传递 | 19 个原生调用号与旧 wire 原义不变 |
| F05 | 链接、目录/数据同步、文件锁、映射后端及适用新卷格式 | 不挪旧 inode/redo reserved；单独格式版本与恢复 |
| F06 | 不可变 runtime/app 包和数据快照、升级/回退依赖 | 快照身份与可信恢复语义保持 |
| F07 | 普通应用 socket、DNS/Web TLS 依赖、额度与出口权限 | 原生固定认证端点不因应用网络自动放宽 |
| F08 | 原生显示/输入/设备服务与 ioctl 白名单 | CDCF 与用户态 ABI 分开；不加载 .ko |
| F09 | Linux clocks、timerfd、信号/等待时间行为 | 单调/实时时间与超时语义分别维护 |
| F10 | 兼容任务能耗与后台预算 | 无模型同步依赖、已有完成供给保持 |
| F11 | 应用兼容的异步遥测/建议及 OFF 工作流 | 双脑无授权/执行权，各域同等接入 |
| F12 | 新对象、OFD/等待/SCM/COW 账本、锁序、跨核生命周期 | 单一原生总账、有限 continuation、恢复保留 |
| F13 | 应用凭据、执行闭包、包信任、能力投影 | Linux root、capset、安装器不能取得原生 ADMIN |
| F14 | 应用/服务失败、未知完成保管、进程与运行时排空 | 超时不推定停止，恢复有证据 |
| F15/兼容矩阵/ADR | 新需求、测试选择、独立支持声明、Profile 冻结与证据 | 不由本设计提升 G0/G1 或复用历史 PASS |

原生配置继续可不装载 Linux 兼容组件。新增兼容功能一旦纳入实现，默认关闭，只有部署清单明确启用且所需能力/预算/证据齐备才可启动兼容应用。升级后的文档必须明确哪个条款仅适用于原生配置、哪个为兼容配置扩展，避免两处规范同时作相反声明。

## 19. 决策记录与冻结清单

### 19.1 决策记录

| ADR | 决定 | 状态 | 主要代价或后续条件 |
| --- | --- | --- | --- |
| LA-ADR-001 | 同 ISA 用户态 ABI 前端 + 固定运行时 + 原生资源后端 | Proposed | 语义实现与内核入口验证成本 |
| LA-ADR-002 | AArch64 先形成闭环；x86-64 独立配置复用公共机制 | Proposed | 不承诺跨 ISA 或全硬件支持 |
| LA-ADR-003 | 首个动态运行时采用固定 Debian 13 arm64 快照 | Proposed | 实际包与摘要、依赖、来源需冻结 |
| LA-ADR-004 | ABI 按受保护进程绑定，保持旧原生编号与 wire | Proposed | 历史 NativeOs 单独迁移/隔离 |
| LA-ADR-005 | 阻塞通过有限 continuation；没有第二调度器 | Proposed，符合已确认方向 | 每个调用的提交/中断/回收证明 |
| LA-ADR-006 | 运行时不可变，应用数据独立，默认 no_new_privs | Proposed | 动态执行闭包和应用权限需冻结 |
| LA-ADR-007 | 先 CLI，网络/桌面按独立能力交付 | Proposed | 不把部分展示扩张成全应用兼容 |
| LA-ADR-008 | 原始二进制、Linux 重构建、源码移植分别记账 | Proposed | 需要逐应用证据与明确分母 |

继承的用户确认：统一 CPU 调度、控制面可选接入为 Accepted；其余基线约束按原设计记录继承。[P01][P16–P21]本文没有重新授予任何权限或把候选变成 Approved/Accepted。

### 19.2 实现前必须冻结的事项

| 事项 | 当前建议 | 关闭条件 |
| --- | --- | --- |
| 目标应用与功能 | 第 16 节候选，先 L3 CLI 闭环 | 每行展开为版本、二进制、输入、完整工作流及必需/可选功能 |
| UAPI/运行库基准 | AArch64 小端 4 KiB、固定 Debian 13 arm64 | 上游来源修订、实际 libc/loader/库包与摘要 |
| syscall/结构体矩阵 | 按目标运行库与直接系统调用依赖建立 | 所有入口/子操作的正负语义、错误和 golden vectors |
| 进程/等待/VM 状态 | 本文的原子提交和续执行模型 | 锁序、所有权、内存序、重启和退休证明 |
| 权限/FD/路径 | 原生授权交集和不扩权转移 | 可信身份、角色、对象和 Linux 凭据映射冻结 |
| 文件/网络/设备 | 分册所有者扩展 | 介质/协议/错误/后端与故障证据 |
| 有限预算和性能阈值 | 真实平台测量与原生供给约束 | 数值、有效配置、最坏工作量/恢复供给与拒绝行为 |
| 应用供应与升级 | 不可变包、可审计依赖、代际切换 | 实际来源验证、包清单、许可证记录及回退试验 |
| 旧实现迁移 | 去除 CPU0 串行与 AI_DIRECT 依赖 | 多核/控制面 OFF 原生回归证据 |

以上是工程冻结事项，不是本次设计工作的缺失输入；方案可据此进入架构审核和实现准备。在完成相应关卡前不得把工作流列为已支持。

## 20. 交付、风险与完成声明

交付给实现方的内容应包括：本方案、各分册增量条款、ABI/接口矩阵、运行时和应用清单、权限矩阵、资源/生命周期模型、差分/真实应用判定器、迁移与回退计划。目录组织建议在后续合入时使用独立的 Linux 应用兼容增量目录，再由规范所有者合并到正文；不直接覆盖来源归档。

主要工程风险按依赖排序为：历史执行模型迁移；多核进程/信号/等待；动态执行与文件映射；文件持久语义和介质扩展；普通应用网络；桌面依赖与强沙箱。每项风险都有前置阶段和测试组，不采用“实现大量调用后再找应用试试”的验收方式。

完成声明格式建议：

> 在【源码/构建摘要】的 CyxiaOS、【平台】、【LinuxAppProfile/RuntimeBundle 摘要】上，【应用原始二进制摘要】完成【指定工作流】；结果【PASS/PARTIAL/FAIL/BLOCKED/NOT_RUN】，限制与证据见对应记录。

**本次完成的是架构设计、现状检查和独立设计复核。没有实现新增兼容代码，没有下载或运行目标发行版应用，没有执行模型、QEMU、实体测试或 CI；新增能力与候选应用的状态均为 Proposed / NOT_RUN。**

## 21. 来源与追溯

以下 P 编号是本次核对的固定提交内项目文件；W 编号是一手外部资料，查阅日期为 2026-12-06。外部资料用于接口语义与路线依据，不构成 CyxiaOS 的实现或验收证据。历史归档中与当前基线冲突的 AI/CPU 条款不继承。

### 21.1 项目来源（固定提交）

- **P01** — [00_架构总览与版本决策.md](https://github.com/cyllor/CyxiaOS/blob/82081bf009310850100be8c6bddaa1b64631dc67/docs/design/v0.30.3/00_%E6%9E%B6%E6%9E%84%E6%80%BB%E8%A7%88%E4%B8%8E%E7%89%88%E6%9C%AC%E5%86%B3%E7%AD%96.md)；`docs/design/v0.30.3/00_架构总览与版本决策.md`。
- **P02** — [F02_CPU调度与进程管理.md](https://github.com/cyllor/CyxiaOS/blob/82081bf009310850100be8c6bddaa1b64631dc67/docs/design/v0.30.3/01_%E5%8A%9F%E8%83%BD%E8%AE%BE%E8%AE%A1/F02_CPU%E8%B0%83%E5%BA%A6%E4%B8%8E%E8%BF%9B%E7%A8%8B%E7%AE%A1%E7%90%86.md)；`docs/design/v0.30.3/01_功能设计/F02_CPU调度与进程管理.md`。
- **P03** — [F03_内存管理与地址空间.md](https://github.com/cyllor/CyxiaOS/blob/82081bf009310850100be8c6bddaa1b64631dc67/docs/design/v0.30.3/01_%E5%8A%9F%E8%83%BD%E8%AE%BE%E8%AE%A1/F03_%E5%86%85%E5%AD%98%E7%AE%A1%E7%90%86%E4%B8%8E%E5%9C%B0%E5%9D%80%E7%A9%BA%E9%97%B4.md)；`docs/design/v0.30.3/01_功能设计/F03_内存管理与地址空间.md`。
- **P04** — [F04_系统调用与IPC.md](https://github.com/cyllor/CyxiaOS/blob/82081bf009310850100be8c6bddaa1b64631dc67/docs/design/v0.30.3/01_%E5%8A%9F%E8%83%BD%E8%AE%BE%E8%AE%A1/F04_%E7%B3%BB%E7%BB%9F%E8%B0%83%E7%94%A8%E4%B8%8EIPC.md)；`docs/design/v0.30.3/01_功能设计/F04_系统调用与IPC.md`。
- **P05** — [F05_文件系统与持久事务.md](https://github.com/cyllor/CyxiaOS/blob/82081bf009310850100be8c6bddaa1b64631dc67/docs/design/v0.30.3/01_%E5%8A%9F%E8%83%BD%E8%AE%BE%E8%AE%A1/F05_%E6%96%87%E4%BB%B6%E7%B3%BB%E7%BB%9F%E4%B8%8E%E6%8C%81%E4%B9%85%E4%BA%8B%E5%8A%A1.md)；`docs/design/v0.30.3/01_功能设计/F05_文件系统与持久事务.md`。
- **P06** — [F07_原生网络与认证隔离.md](https://github.com/cyllor/CyxiaOS/blob/82081bf009310850100be8c6bddaa1b64631dc67/docs/design/v0.30.3/01_%E5%8A%9F%E8%83%BD%E8%AE%BE%E8%AE%A1/F07_%E5%8E%9F%E7%94%9F%E7%BD%91%E7%BB%9C%E4%B8%8E%E8%AE%A4%E8%AF%81%E9%9A%94%E7%A6%BB.md)；`docs/design/v0.30.3/01_功能设计/F07_原生网络与认证隔离.md`。
- **P07** — [linux_abi.rs](https://github.com/cyllor/CyxiaOS/blob/82081bf009310850100be8c6bddaa1b64631dc67/crates/posix/src/linux_abi.rs)；`crates/posix/src/linux_abi.rs`。
- **P08** — [executable.rs](https://github.com/cyllor/CyxiaOS/blob/82081bf009310850100be8c6bddaa1b64631dc67/crates/posix/src/executable.rs)；`crates/posix/src/executable.rs`。
- **P09** — [linux.rs](https://github.com/cyllor/CyxiaOS/blob/82081bf009310850100be8c6bddaa1b64631dc67/kernel/src/desktop/user/linux.rs)；`kernel/src/desktop/user/linux.rs`。
- **P10** — [threads.rs](https://github.com/cyllor/CyxiaOS/blob/82081bf009310850100be8c6bddaa1b64631dc67/kernel/src/desktop/user/threads.rs)；`kernel/src/desktop/user/threads.rs`。
- **P11** — [user.rs](https://github.com/cyllor/CyxiaOS/blob/82081bf009310850100be8c6bddaa1b64631dc67/kernel/src/desktop/user.rs)；`kernel/src/desktop/user.rs`。
- **P12** — [context.rs](https://github.com/cyllor/CyxiaOS/blob/82081bf009310850100be8c6bddaa1b64631dc67/crates/arch-x86_64/src/context.rs)；`crates/arch-x86_64/src/context.rs`。
- **P13** — [x11-desktop-integration.md](https://github.com/cyllor/CyxiaOS/blob/82081bf009310850100be8c6bddaa1b64631dc67/docs/implementation/x11-desktop-integration.md)；`docs/implementation/x11-desktop-integration.md`。
- **P14** — [posix-compatibility.md](https://github.com/cyllor/CyxiaOS/blob/82081bf009310850100be8c6bddaa1b64631dc67/docs/implementation/posix-compatibility.md)；`docs/implementation/posix-compatibility.md`。
- **P15** — [F08_设备驱动中断与IO.md](https://github.com/cyllor/CyxiaOS/blob/82081bf009310850100be8c6bddaa1b64631dc67/docs/design/v0.30.3/01_%E5%8A%9F%E8%83%BD%E8%AE%BE%E8%AE%A1/F08_%E8%AE%BE%E5%A4%87%E9%A9%B1%E5%8A%A8%E4%B8%AD%E6%96%AD%E4%B8%8EIO.md)；`docs/design/v0.30.3/01_功能设计/F08_设备驱动中断与IO.md`。
- **P16** — [F11_AI控制平面与策略闭环.md](https://github.com/cyllor/CyxiaOS/blob/82081bf009310850100be8c6bddaa1b64631dc67/docs/design/v0.30.3/01_%E5%8A%9F%E8%83%BD%E8%AE%BE%E8%AE%A1/F11_AI%E6%8E%A7%E5%88%B6%E5%B9%B3%E9%9D%A2%E4%B8%8E%E7%AD%96%E7%95%A5%E9%97%AD%E7%8E%AF.md)；`docs/design/v0.30.3/01_功能设计/F11_AI控制平面与策略闭环.md`。
- **P17** — [F12_并发机制与分片资源账本.md](https://github.com/cyllor/CyxiaOS/blob/82081bf009310850100be8c6bddaa1b64631dc67/docs/design/v0.30.3/01_%E5%8A%9F%E8%83%BD%E8%AE%BE%E8%AE%A1/F12_%E5%B9%B6%E5%8F%91%E6%9C%BA%E5%88%B6%E4%B8%8E%E5%88%86%E7%89%87%E8%B5%84%E6%BA%90%E8%B4%A6%E6%9C%AC.md)；`docs/design/v0.30.3/01_功能设计/F12_并发机制与分片资源账本.md`。
- **P18** — [F13_统一安全底座与审计.md](https://github.com/cyllor/CyxiaOS/blob/82081bf009310850100be8c6bddaa1b64631dc67/docs/design/v0.30.3/01_%E5%8A%9F%E8%83%BD%E8%AE%BE%E8%AE%A1/F13_%E7%BB%9F%E4%B8%80%E5%AE%89%E5%85%A8%E5%BA%95%E5%BA%A7%E4%B8%8E%E5%AE%A1%E8%AE%A1.md)；`docs/design/v0.30.3/01_功能设计/F13_统一安全底座与审计.md`。
- **P19** — [F14_诊断故障恢复与安全执行.md](https://github.com/cyllor/CyxiaOS/blob/82081bf009310850100be8c6bddaa1b64631dc67/docs/design/v0.30.3/01_%E5%8A%9F%E8%83%BD%E8%AE%BE%E8%AE%A1/F14_%E8%AF%8A%E6%96%AD%E6%95%85%E9%9A%9C%E6%81%A2%E5%A4%8D%E4%B8%8E%E5%AE%89%E5%85%A8%E6%89%A7%E8%A1%8C.md)；`docs/design/v0.30.3/01_功能设计/F14_诊断故障恢复与安全执行.md`。
- **P20** — [F15_验证验收与工程交付.md](https://github.com/cyllor/CyxiaOS/blob/82081bf009310850100be8c6bddaa1b64631dc67/docs/design/v0.30.3/01_%E5%8A%9F%E8%83%BD%E8%AE%BE%E8%AE%A1/F15_%E9%AA%8C%E8%AF%81%E9%AA%8C%E6%94%B6%E4%B8%8E%E5%B7%A5%E7%A8%8B%E4%BA%A4%E4%BB%98.md)；`docs/design/v0.30.3/01_功能设计/F15_验证验收与工程交付.md`。
- **P21** — [SAD-00_总体架构设计.md](https://github.com/cyllor/CyxiaOS/blob/82081bf009310850100be8c6bddaa1b64631dc67/docs/design/v0.30.3/SAD-00_%E6%80%BB%E4%BD%93%E6%9E%B6%E6%9E%84%E8%AE%BE%E8%AE%A1.md)；`docs/design/v0.30.3/SAD-00_总体架构设计.md`。
- **P22** — [CyxiaOS-linux-compatibility-design.md](https://github.com/cyllor/CyxiaOS/blob/82081bf009310850100be8c6bddaa1b64631dc67/docs/design/archive/CyxiaOS-linux-compatibility-design.md)；`docs/design/archive/CyxiaOS-linux-compatibility-design.md`。

### 21.2 一手外部资料

- **W01** — [FreeBSD Handbook: Linux Binary Compatibility](https://docs.freebsd.org/en/books/handbook/linuxemu/)。
- **W02** — [FreeBSD Linux emulation architecture（历史实现，仅作分派参考）](https://docs.freebsd.org/en/articles/linux-emulation/)。
- **W03** — [Debian trixie release information](https://www.debian.org/releases/trixie/)。
- **W04** — [Debian trixie arm64 libc6](https://packages.debian.org/trixie/arm64/libc6)。
- **W05** — [Linux man-pages: brk(2)](https://man7.org/linux/man-pages/man2/brk.2.html)。
- **W06** — [glibc clone3 ENOSYS 回退变更（2023，最终须核对冻结构建）](https://sourceware.org/pipermail/glibc-cvs/2023q1/081815.html)。
- **W07** — [Linux man-pages: mmap(2)](https://man7.org/linux/man-pages/man2/mmap.2.html)。
- **W08** — [Linux man-pages: execve(2)](https://man7.org/linux/man-pages/man2/execve.2.html)。
- **W09** — [Arm AArch64 System V ABI](https://github.com/ARM-software/abi-aa/blob/main/sysvabi64/sysvabi64.rst)。
- **W10** — [Linux man-pages: getauxval(3)](https://man7.org/linux/man-pages/man3/getauxval.3.html)。
- **W11** — [Linux man-pages: fork(2)](https://man7.org/linux/man-pages/man2/fork.2.html)。
- **W12** — [Linux man-pages: clone(2)](https://man7.org/linux/man-pages/man2/clone.2.html)。
- **W13** — [Linux man-pages: signal(7)](https://man7.org/linux/man-pages/man7/signal.7.html)。
- **W14** — [Linux man-pages: futex(2)](https://man7.org/linux/man-pages/man2/futex.2.html)。
- **W15** — [Linux man-pages: fsync(2)](https://man7.org/linux/man-pages/man2/fsync.2.html)。
- **W16** — [Linux man-pages: epoll(7)](https://man7.org/linux/man-pages/man7/epoll.7.html)。
- **W17** — [Linux man-pages: unix(7)](https://man7.org/linux/man-pages/man7/unix.7.html)。
- **W18** — [Linux Kernel: No New Privileges Flag](https://docs.kernel.org/userspace-api/no_new_privs.html)。
- **W19** — [Linux Kernel: Seccomp BPF](https://docs.kernel.org/userspace-api/seccomp_filter.html)。
- **W20** — [Linux Test Project 官方文档](https://linux-test-project.readthedocs.io/en/latest/)。
- **W21** — [Linux AArch64 sigreturn trampoline 与展开约定](https://github.com/torvalds/linux/blob/master/arch/arm64/kernel/vdso/sigreturn.S)。
- **W22** — [Debian glibc 2.41-11 主线程初始化源码（同系列参考，非最终候选包验收）](https://sources.debian.org/src/glibc/2.41-11/sysdeps/nptl/dl-tls_init_tp.c/)。
- **W23** — [glibc 上游：主线程注册 rseq 后，新线程注册失败的处理](https://sourceware.org/pipermail/glibc-cvs/2021q4/075936.html)。


