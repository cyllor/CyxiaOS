# CyxiaOS V0.30.3 浏览器移植方案

日期：2026-12-07（Asia/Shanghai）  
状态：Proposed；浏览器选型及新增接口尚未冻结，运行验证 NOT_RUN。  
项目基线：cyllor/CyxiaOS，提交 01cc758cb0d9cb3c909de3f3a62a11c9d9b2a567 的 V0.30.3 主包及 LAC 0.3。  
目标解释：面向日常交互的桌面浏览器；若产品只是固定网页终端或系统 WebView，可采用本文列出的 WPE 备选。

## 1. 主方案

推荐选择 **Chromium 源码移植，复用 V0.30.3 的同 ISA Linux/POSIX 用户态能力，增加 CyxiaOS 原生沙箱与平台适配**。

首个目标为 AArch64，使用固定 Chromium 源码、匹配的运行时和依赖、固定窗口后端。先用多进程 content_shell 建立最小引擎验证，再交付完整 Chromium 界面；显示优先复验现有 X11 路线，通过 Ozone/X11 与软件呈现接入原生窗口服务。后续按产品需要增加原生 Ozone 后端、GPU 和媒体能力。

该路线属于 SOURCE_PORT。修改沙箱、启动器或平台源码后，不能声明原始 Linux 浏览器二进制原样兼容。纯 Linux ABI 运行原始二进制是另一条路线，必须满足该构建实际依赖的 Linux 沙箱及系统调用语义。[P1]

V0.30.3 LAC §1.3 明确把浏览器/Electron 列为后续独立目标；L5 的轻量桌面和 GTK/Qt/X11 工作流不自动覆盖浏览器。应为浏览器增设独立 Profile、需求和验收工作流，作为 L6 扩展消费所需 L2/L3/L4/L5 能力。正式 G0–G5 与浏览器里程碑分开记录。[P1]

## 2. 选型比较

| 候选 | 适合的产品 | 取舍 |
| --- | --- | --- |
| Chromium | 完整桌面浏览器、现代网页与后续 Blink/V8 复用 | 推荐。可利用现有多进程架构和 Ozone 平台边界；进程、共享内存、沙箱与持续安全更新仍需专门工程 |
| Firefox | 明确要求 Firefox/Gecko 产品行为 | 可行备选。同样需要内容进程、IPC、图形和平台沙箱，不能假定换引擎就消除底层缺口 |
| WebKitGTK | 基于 GTK 自建浏览器壳或 WebView | 可复用 GTK 界面路线；浏览器壳与底层安全适配仍需实现 |
| WPE WebKit | 固定网页终端、嵌入 WebView、自建外壳 | 当前官方集成方向是 WPEPlatform，可自定义显示/输入；完整地址栏、标签、下载及权限交互另做 |

这不是工作量或内存占用的实测排名。Chromium 官方将 Ozone 定义为 Aura 下方的图形和输入抽象；Firefox 也采用多种内容/辅助进程；WPE 面向嵌入平台并提供独立平台接口。[W1][W2][W3]

## 3. 首版功能范围

首个可验收浏览器版本包含：

- 窗口、地址栏、前进/后退、刷新、多标签和页面缩放。
- HTML/CSS/JavaScript、图片与 Canvas 2D；准确支持范围绑定固定构建和测试。
- 中文字体和中英文输入；中文输入法的组合、提交、焦点及取消单独验证。
- DNS、HTTP/HTTPS、真实证书校验、取消及错误显示。
- 登录态、Cookie、站点存储、书签及历史的受保护持久化。
- 经用户选择的文件上传、下载、保存及重启后读取。
- 沙箱、站点隔离、子进程崩溃隔离、预算拒绝与资源回收。
- 控制面 OFF 时完整启动与新增网页业务。

GPU 加速、WebGL/WebGPU、硬件视频、WebRTC、DRM、扩展商店、云同步、系统密码管理等逐项另立能力切片。软件绘制先形成可用路径，不预设 GPU 驱动已存在。首版若未实现某 Web 能力，应正确报告不支持，不能伪造成功。

## 4. 进程和权限结构

```mermaid
flowchart TB
    B["Browser / UI 与权限代理"] -->|"受保护启动"| R["隔离 Renderer：Blink / V8"]
    B -->|"启动与管理"| N["Network Service"]
    B -->|"启动与管理"| C["图形与合成进程"]
    R -->|"受限 Mojo 接口"| N
    R -->|"共享绘制结果"| C
    B -->|"用户资料与获准文件"| F["原生文件服务"]
    N -->|"Socket / DNS"| T["原生网络后端"]
    C -->|"Ozone / X11"| D["原生窗口与输入服务"]
```

这是候选职责图，最终进程拓扑按冻结 Chromium 构建核对；GPU/合成/utility 进程是否仍存在，不能仅凭“软件渲染”判断。所有进程参加 CyxiaOS 统一 CPU 调度，受同一原生页、对象、资源账本和能力权威管理。[P2][W4]

| 角色 | 获准职责 | 必须阻断 |
| --- | --- | --- |
| Browser/UI 与 broker | 导航、用户交互、进程管理、Profile、授权文件操作 | 系统管理权限泛化、把任意 renderer 路径请求当用户授权 |
| Renderer | 网页解析和执行、有限共享缓冲及受限 IPC | 任意文件访问、跨站资料、直接设备权和通用原始 socket |
| Network Service | 获准连接、HTTP/TLS/DNS 和站点网络状态 | 系统管理端点、无关资料目录；向 renderer 暴露管理级接口 |
| 图形/utility | 绘制、呈现或声明的解码任务 | 任意 MMIO/DMA、跨会话输入及超出白名单的设备操作 |

保留 Chromium 的站点隔离策略及跨站 iframe/导航规则。进程预算不足时采用有界拒绝、挂起或丢弃可恢复标签等明确策略，不能为了省进程把需要隔离的站点强行混在同一 renderer。进程隔离和站点隔离分别验收。[W5]

## 5. 六项核心移植工作

### 5.1 子进程、线程和运行时

固定 Chromium 源码、工具链、libc/loader、ICU、字体及实际第三方库；把完整执行闭包与版本摘要放入只读包。

首选保留上游进程拓扑，并在已验证 LAC fork/COW 基础上适配 zygote/子进程启动。原生启动权来自受保护的父子关系、包身份和权限模板，不来自命令行的 --type 字符串。zygote 只能派生获准模板，并在处理不可信网页前完成限制。

冻结 fork/clone/exec/wait、TLS、futex、信号及 altstack、线程退出、继承 FD、CLOEXEC 和崩溃通知。若当前基线不能满足所需 zygote 语义，记录具体阻塞；改用原生 spawn/exec 须独立设计并验证，不能当作命令行技巧绕开。

启动中的浏览器与后续子进程必须绑定同一不可变运行时代际，避免更新后新旧进程使用不匹配的 IPC/库版本。Chromium 官方 zygote 文档也讨论了运行中升级造成的版本一致性问题。[P1][W6]

### 5.2 Mojo、共享内存和事件循环

先保持 Mojo 上层接口，适配其平台传输和对象承接。实际调用清单从冻结构建提取；候选依赖包括 Unix socket/socketpair、SCM_RIGHTS、共享映射、memfd 与 seal、epoll/eventfd/计时等待及关闭通知。

核对消息长度、附件数量、稳定元数据、发送者身份、对象代际、FD 权限和接收配额。共享页物理容量只计一次，各主体引用和权限分别管理；FD 整数复用不能复活旧对象。pin 不代表元数据不会被并发改写。

关闭、进程退出和超时不自动撤销底层已受理工作。可信完成、页映射失效、引用排空与结果收据退休分别证明。[P1][P3]

### 5.3 V8、内存分配和 JIT

浏览器需要单独验证大范围虚拟地址预留、按需提交、guard page、地址空间随机化、mmap/mprotect 和内存压力。虚拟预留量与实际物理占用分别计账；精确地址空间要求取决于冻结版本的 V8/分配器配置。

JIT 设计保持 W^X，并覆盖可写别名、并发执行及跨核代码发布：

1. 仅为具备相应权限的对象分配可写、不可执行代码区。
2. 写入完成后冻结写入来源和别名。
3. 经原生代码发布门完成权限转换、必要缓存维护和跨核同步。
4. 得到可执行状态后允许调用；重新修改必须重新经过受控转换。
5. 线程、回调和引用结束后才能退休代码对象。

早期可用 JIT-less 配置排查运行时和显示问题。它属于受限诊断构建；所选版本的 JS/Wasm 行为和性能须另验，不能据旧版本文档推断当前完整能力。正常 JIT 版本的验收须覆盖 W^X、缓存一致性、压力和取消退出。[P1][P4][W7]

### 5.4 Ozone、软件图形与输入

分两步交付：

- 初期复验既有 X11 基础，以 Ozone/X11、固定字体、软件绘制/呈现建立真实交互。
- 后期实现独立 CyxiaOS Ozone 平台，承接窗口、表面、显示配置、输入、光标和剪贴板。

Ozone 只覆盖图形/输入边界，不解决进程、文件、网络或沙箱。不能把“加一个 OzonePlatform”当作完整 OS 移植。[W1]

首轮验证 resize、缩放、滚动、焦点、组合输入、剪贴板、跨进程 surface 生命周期、页签关闭和图形进程重启。软件路径仍需正确的缓冲呈现、时序和销毁协议。

X11 同会话不天然提供强客户端隔离。候选首版将浏览器显示置于独立或明确可信的会话；renderer 不取得通用 X server 连接凭据。跨应用显示/输入安全按原生会话契约验证。[P1]（§11）

GPU/DRM/KMS/DMA-BUF/OpenGL/Vulkan 和音频进入独立设备能力切片。CDCF 不等于现成 .ko 可加载，也不自动提供 GPU 后端。[P5]

### 5.5 网络与 Web PKI

复用 Chromium 的 HTTP/TLS/证书处理逻辑，平台层提供真实 socket、DNS 所需能力、熵、时间及受控 CA/信任配置。

F07 的原生固定认证通道不能替代互联网 Web PKI。需要冻结 TCP、实际 DNS 路径、连接非阻塞/取消、证书链与主机名检查、时钟错误、代理和应用当前支持的地址族。HTTP/3 和其他 UDP 依赖按实际目标另验。

保留网络服务的受限 renderer 接口。Chromium 官方将 NetworkContext/NetworkService 管理接口定位为受信任接口，不应直接交给 renderer；网络进程崩溃后的旧连接与工厂失效需正确处理。[P1]（§10.2）[W8]

### 5.6 Profile、下载和更新

运行时代码包只读；用户 Profile、缓存、临时目录和下载空间分别配额。Browser/broker 对用户所选对象发放有限权限，拒绝任意路径代理和权限扩张。

验收书签、历史、Cookie/站点存储、文件锁、rename、共享映射、短 I/O、满盘、取消、崩溃恢复及持久同步；Cookie、历史等不因诊断自动向 AI 控制面开放。密码管理仅在明确的原生密钥存储和授权方案形成后声明支持。

更新保留运行时代际及数据兼容规则；新子进程只能使用当前会话绑定的代码闭包。回退仍检查当前执行授权，历史 PASS 不重新授权已撤销版本。建立跟随上游安全修订的补丁与回归流程。[P1]（§14、§19.2）[P3]

## 6. 原生沙箱必须独立设计

选择源码移植路线时，在 Chromium 的平台沙箱和策略接点加入 CyxiaOS 后端。Linux namespaces、seccomp 等接口若未实现，应真实报告缺失；原生沙箱不应假冒这些接口成功。

以“renderer 已被网页完全控制”为威胁前提，验证至少六类限制：

1. 只能访问获准的对象视图和接口集合。
2. 不能直接打开任意文件、访问系统控制服务或调试其他进程。
3. 只能经受限接口请求网络、文件和设备相关服务。
4. 共享内存、FD 传递和 broker 请求不能洗掉原权限边界。
5. 创建线程/进程、迁核和重启不能获得额外预算或权限。
6. sandbox 安装失败、未知策略或版本不匹配时关闭相应启动能力。

策略安装须在任何不可信网页/脚本执行前完成，并由内核/原生服务强制执行。对应 Linux 后端的隔离和内核攻击面收缩目标逐条映射，实际反例通过后才给出本平台安全结论。系统调用过滤本身也不等于完整沙箱。[W9][W10]

正式浏览器运行不得依赖 --no-sandbox、--single-process 或假成功安全 stub。content_shell 的早期本地测试不是一般网页浏览支持；进入网络验收时仍保持真正的多进程和沙箱。[P1]（§12.3）

## 7. 阶段计划

B0–B5 仅为本方案工作包标签，不是正式 TestRegistry ID。

| 阶段 | 交付 | 出口 |
| --- | --- | --- |
| B0：冻结浏览器目标 | 源码/运行时、BrowserProfile、工作流、依赖清单、沙箱威胁模型、有限试验预算 | 当前切片接口与来源可核对；逐项记录阻塞，形成参考行为 |
| B1：运行时与隔离基础 | 动态装载、V8/Mojo 探针、子进程启动、共享页、事件循环、最小受限子进程 | fork/线程/信号/FD/共享内存正负例；权限在不可信执行前生效 |
| B2：多进程 content_shell | 本地固定 HTML/CSS/JS、软件显示、输入、跨进程绘制 | 真实窗口交互；renderer 崩溃不破坏其他进程；沙箱反例拒绝 |
| B3：完整 Chromium 工作流 | 地址栏、标签、受控 HTTPS、Profile、上传下载和重启 | 固定站点及文件流程、证书错误、取消和持久结果通过 |
| B4：首版验收 | 隔离、故障、压力、OFF、多核与更新回归，独立证据包 | 承诺功能与安全条件全部满足，并通过适用正式工程门 |
| B5：扩展 | 原生 Ozone、GPU、媒体、更多设备或 ISA | 每项独立 Profile 和实际平台证据 |

只冻结当前切片直接依赖及有限试验配置作为准入；新实现产生的故障、性能和回退证据属于退出条件。未达到正式门的原型保持隔离和明确范围，不虚报浏览器可用。LAC 的适用前置退出证据按其正式规则消费；未来无关能力不阻断当前有界原型。[P1]（§19.2）

## 8. 验收矩阵

| 场景 | 判据 |
| --- | --- |
| 两个需要隔离的站点及跨站 iframe | 进程选择和数据代理遵守上游站点隔离；跨站读取被阻断 |
| 被完全控制的 renderer | 无任意文件、系统控制、设备及跨进程访问 |
| 恶意 Mojo/共享缓冲/FD | 格式、权限、配额、并发改写和旧代际检查有效 |
| 标签、线程、内存或连接耗尽 | 有界拒绝；UI、必要完成和系统恢复有供给 |
| renderer/网络/图形进程分别崩溃 | 故障按声明范围隔离；新连接与对象重新建立；旧义务可对账 |
| DNS失败、错误证书、取消下载 | 明确错误，连接/文件责任和资源无无解释残留 |
| 保存后崩溃或断电 | 按持久承诺恢复；不以缓存命中冒充落盘 |
| 控制面冷 OFF | 可新启浏览器、新建标签、联网和保存，不等待模型 |
| 单核、多核、CPU0与迁核 | 授权和累计预算不变、无重复 owner 或丢失完成 |
| 更新/撤销/回退 | 包代际正确、旧进程一致、已撤销版本不被重新授权 |

采集冷启动、导航/首屏、输入与滚动延迟、进程/线程数、真实物理页、共享页、FD、连接和恢复时间。先冻结测试负载与阈值，随后测量；不在方案阶段承诺内存占用、帧率或比其他 OS 快多少。QEMU 结果不替代实体图形性能和缓存/DMA证据。

## 9. 改动范围与并行分工

候选改动范围以冻结 Chromium 版本的实际路径为准：

| 工作流 | 上游接点 | CyxiaOS 责任 |
| --- | --- | --- |
| 构建与运行时 | build/base、动态依赖、V8 | 工具链与包闭包、进程/线程/内存/事件语义 |
| 沙箱与子进程 | sandbox、策略、child launcher/zygote | 受保护启动、capability、对象视图、IPC与反例 |
| 图形输入 | Ozone、Viz/合成相关平台接点 | 窗口/输入/共享 surface、软件呈现及会话隔离 |
| 浏览器功能与验证 | chrome、network、Profile和测试 | HTTPS、上传下载、资料持久化、故障及回归 |

每项移植补丁说明目的、上游接点、原生契约、失败行为和升级冲突风险；保持补丁范围可审查。完整引擎、沙箱和窗口后端同时重写会扩大工作量，首轮优先复用已经复验的公共 ABI 与显示机制。

## 10. 第一轮明确交付

首轮目标可用一句操作流程描述：

**冷 OFF 启动 CyxiaOS → 启动浏览器 → 打开两个需要隔离的受控站点 → 中英文输入与页面滚动 → 下载并保存 → 终止一个 renderer 后其他标签继续 → 重启后核对书签、资料及文件。**

这个流程必须在所声明的多进程、沙箱、证书和持久语义下成立，并补齐对应负例。首个网页截图、单进程演示或关闭沙箱不构成完成。

交付材料包括源码补丁集、锁定的工具链与运行时、独立 BrowserProfile、接口/权限/能力矩阵、沙箱设计、可复现构建运行入口、工作流和故障输入、原始证据及支持范围。当前 BrowserProfile 名称是逻辑提案，不宣称已注册 ABI 或机器编码。

本次是移植方案与来源分析；未编译 Chromium、未运行 CyxiaOS 浏览器、未修改仓库或正式工程门。工期应在 B0 的代码和依赖盘点后，按实际团队与可复用能力估算。

## 参考资料

### CyxiaOS 固定基线

[P1]: https://github.com/cyllor/CyxiaOS/blob/01cc758cb0d9cb3c909de3f3a62a11c9d9b2a567/docs/design/v0.30.3/04_Linux应用兼容/CyxiaOS-V0.30.3-Linux-App-Compatibility-Proposal.md
[P2]: https://github.com/cyllor/CyxiaOS/blob/01cc758cb0d9cb3c909de3f3a62a11c9d9b2a567/docs/design/v0.30.3/00_架构总览与版本决策.md
[P3]: https://github.com/cyllor/CyxiaOS/blob/01cc758cb0d9cb3c909de3f3a62a11c9d9b2a567/docs/design/v0.30.3/01_功能设计/F12_并发机制与分片资源账本.md
[P4]: https://github.com/cyllor/CyxiaOS/blob/01cc758cb0d9cb3c909de3f3a62a11c9d9b2a567/docs/design/v0.30.3/01_功能设计/F01_原生启动与平台HAL.md
[P5]: https://github.com/cyllor/CyxiaOS/blob/01cc758cb0d9cb3c909de3f3a62a11c9d9b2a567/docs/design/v0.30.3/01_功能设计/F08_设备驱动中断与IO.md

### 上游一手文档

以下内容于 2026-12-07 检索，用于路线设计；实施时需再绑定选定源码修订，不能将 main 文档当作固定构建证据。

[W1]: https://chromium.googlesource.com/chromium/src/+/main/docs/ozone_overview.md
[W2]: https://firefox-source-docs.mozilla.org/dom/ipc/process_model.html
[W3]: https://wpewebkit.org/about/architecture.html
[W4]: https://www.chromium.org/developers/design-documents/multi-process-architecture/
[W5]: https://www.chromium.org/developers/design-documents/site-isolation/
[W6]: https://chromium.googlesource.com/chromium/src/+/main/docs/linux/zygote.md
[W7]: https://v8.dev/blog/jitless
[W8]: https://chromium.googlesource.com/chromium/src/+/main/services/network/README.md
[W9]: https://chromium.googlesource.com/chromium/src/+/main/sandbox/linux/README.md
[W10]: https://docs.kernel.org/userspace-api/seccomp_filter.html

