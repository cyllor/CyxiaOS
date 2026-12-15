# CyxiaOS

[文档总目录](docs/README.md) · [V0.30.3 完整设计（草案）](docs/design/v0.30.3/README_设计文档索引.md) · [G1 契约与验证准备](docs/design/v0.30.3-g1-preparation/README_G1准备索引.md) · [Linux 应用兼容专章](docs/design/v0.30.3/04_Linux应用兼容/README.md) · [浏览器移植专章](docs/design/v0.30.3/05_浏览器移植/README.md)

## V0.30.3 设计与验证准备

V0.30.3 延续已确认的统一 CPU 调度、控制面可选接入方向。Linux 应用兼容方案已纳入主设计包，与 SAD-00、功能分册、治理附件和合订本共同维护；集成修订保留准确来源及历史对象。新契约为 Proposed，G0 `REVIEW_PENDING`、G1 `NOT_READY`；正式 `MODEL_CHECK`、QEMU 与实体运行均未因此变为通过。软件 `VERSION` 仍按现有代码维护，文档版号不代表系统发布。

[主包合入与复现说明](docs/implementation/v0303-linux-compatibility-integration.md) · [首次同步记录](docs/implementation/v0303-design-skills-ci-sync.md) · [准备检查 CI](.github/workflows/v0303-preparation.yml)

在仓库根目录可执行以下准备检查，仅需 Python 3.10+ 标准库；输出是有限抽象模型与资料校验结果，不是原生验收。

```sh
python3 -B -c 'import shutil; shutil.copytree("docs/design/v0.30.3-g1-preparation", "artifacts/v0303-preparation/manual-package")'
python3 -B artifacts/v0303-preparation/manual-package/tools/run_all.py --output results/reproduced
python3 -B tools/verify_v0303_sync.py --run-summary artifacts/v0303-preparation/manual-package/results/reproduced/run_summary.json
```

每轮使用新的副本目录（示例为 `manual-package`）；输出目录相对副本根目录，必须为新的或空的目录。规范准备包保持 66 个文件的精确身份，运行输出和原交付证据分别保留。

## V0.30.3 Linux 应用兼容设计（修订 0.3）

主设计包内的专章提供兼容方案、分册责任映射和可校验阶段/测试计划。修订 0.3 纳入主包并更新来源定位，延续 0.2 的设计准入与运行退出分离规则；0.1 审计对象和 0.2 修订原件分别保留。提案保持 `Proposed`，所有新增兼容运行为 `NOT_RUN`；静态 CI 不代表 Linux 应用已支持，也不提升既有 G0/G1 或运行门。

[当前专章索引](docs/design/v0.30.3/04_Linux应用兼容/README.md) · [方案 0.3](docs/design/v0.30.3/04_Linux应用兼容/CyxiaOS-V0.30.3-Linux-App-Compatibility-Proposal.md) · [主包合入记录](docs/implementation/v0303-linux-compatibility-integration.md) · [集成前 0.2 快照](docs/design/v0.30.3-linux-app-compatibility/README.md)

## V0.30.3 浏览器移植设计（修订 0.2）

浏览器方案已按 CyxAudit 建议纳入主包：候选路线为 AArch64 Chromium 源码移植、同 ISA Linux/POSIX 能力与 CyxiaOS 原生沙箱，先多进程 content_shell 和软件呈现，再完整浏览器。五项关键适配契约与 28 项需求、28 个验证组、124 个候选子场景逐项关联；实际构建和 38 项配置绑定仍为 `UNBOUND`，新增运行 `NOT_RUN`。

主包修订为 `browser-port-integration-r1`，同步 Markdown/Word、相关分册、治理附件、合订本及清单；合入前快照和原审计保留，静态校验不提升正式工程门。[浏览器方案](docs/design/v0.30.3/05_浏览器移植/CyxiaOS-V0.30.3-Browser-Port-Plan.md) · [验证计划](docs/design/v0.30.3/05_浏览器移植/verification_plan.json) · [合入与复现](docs/implementation/v0303-browser-port-integration.md)

### Chromium 移植实现

已开始按该设计实施：固定 Chromium/V8 来源，提供真实 V8 沙箱预留补丁和源码准备工具，并把受保护 ABI 选择接入 AArch64 原生角色注册与分派路径。当前交付为 B0/B1 的有界实现增量；完整 Chromium 构建、Linux 包准入和浏览器原生运行尚未完成。后续已加入显式 256 GiB 完整虚拟预留候选、V8 访问掩码/公开配置传播及原生 VA 准入检查，并将区间预留、稀疏页状态、FrameMeta 按需多级表页、任务至组预算及临时页表写窗口接入真实 VM owner；默认 2 MiB 地址区域之外新增显式 2 GiB 内部试验配置，两者仍受 8 页 VM grant 限制，浏览器运行继续被阻止。第六批进一步封存业务固定五表、迁移运行期根表写入，并校验窗口祖先及 KASLR 双别名；第七批已将窗口 L3 及正常／桥接／维护共七张控制页的日常别名设为 RO/NX，开关槽位经过独立维护根的闭合交换；真实硬件权限与 TLB 验证仍待完成。源码、复现命令与验证边界见 [Chromium 移植入口](ports/chromium/README.md)、[首批实施记录](docs/implementation/v0303-chromium-port-foundation.md)、[小 VA 实施记录](docs/implementation/v0303-chromium-small-va.md)、[原生 VM 实施记录](docs/implementation/v0303-chromium-native-vm.md) 、[动态表页实施记录](docs/implementation/v0303-chromium-table-pages.md) 、[按需多级表实施记录](docs/implementation/v0303-chromium-demand-tables.md) 、[固定表封存实施记录](docs/implementation/v0303-chromium-fixed-tables.md) 和 [窗口维护实施记录](docs/implementation/v0303-chromium-window-maintenance.md)。

## V0.30.3 开发主线（统一集成）

V0.30.3 的 CI/CD 开发分支为 `ci/resume-content-shell-3d694279-j10`，从 GitHub 主线 `work/v0303-unified-integration` 同步代码。推送和指向开发分支的拉取请求按各工作流的路径和来源条件执行检查。Chromium 的 V8 与渲染验证复用已核验的 `content_shell`，全量编译须先取得仓库所有者同意，详见[编译审批规则](ports/chromium/README.md#chromium-开发分支与编译审批)。

V0.30.3 在 V0.30.2 线（`work/v0302-unified-cpu-refactor`）之上统一集成三条候选工作流。

- **应用网络 Slice 1**（`work/v0303-app-net-slice1-01`）：opt-in feature `v0303-app-net`，为 EL0 任务提供 AF_INET/SOCK_STREAM socket 与静态/DHCPv4 地址配置。该配置是候选（G1-pending），不是生产部署；默认构建闭包与原生 SEC-N 认证回声端点不变。[实施计划](docs/superpowers/plans/2026-12-07-v0303-app-net-slice1.md) · [F07 规格](docs/design/v0.30.3/01_功能设计/F07_原生网络与认证隔离.md)；实施台账 `docs/implementation/v0303-app-net-slice1.md` 随集成合入。
- **Chromium 移植基础**（`work/v0303-chromium-port-foundation`）：固定上游来源与源码准备、V8 沙箱预留补丁、受保护 ABI 分派，以及 VM 页表、窗口维护与 ASID 回收等自测增量；尚未生成完整目标二进制，也未在 CyxiaOS 运行浏览器。实施记录 `docs/implementation/v0303-chromium-port-foundation.md` 与 `ports/chromium/` 随集成合入；[浏览器移植设计](docs/design/v0.30.3/05_浏览器移植/README.md)。
- **POSIX 作业控制与 OpenSSH**（`work/posix-job-control-v0303-20261209`）：有界作业控制与终端语义、Bash fork/exec 前置、OpenSSH 服务端与交互 PTY 移植。记录 `docs/ports/posix-job-control.md`、`docs/ports/openssh.md` 等随集成合入。

V0.30.3 设计包仍为 DRAFT：G0 `REVIEW_PENDING`、G1 `NOT_READY`。上述集成均为候选实现与证据，不构成任何验收门通过；下方 V0.30.2 构建命令在主线继续有效。[设计文档索引](docs/design/v0.30.3/README_设计文档索引.md)

## V0.30.2 单机开发候选

V0.30.2 线支持单核与多核启动，是 V0.30.3 开发主线的集成基线；以下 `v0302-candidate` 构建命令继续有效。本机网络提供认证只读 Echo，集群节点、传输、计费及远端任务入口已从可构建配置中退役。旧介质按原格式做离线识别，新统一卷使用八个本机系统对象。 [V0.30.2 实现与验证](docs/implementation/v0302-refactor.md)

```sh
cargo build --locked --offline -p cyxia-kernel --target aarch64-unknown-none-softfloat --features v0302-candidate
python3 -B tools/os_x86.py build --feature v0302-candidate --output artifacts/v0302-x86-build
python3 -B tools/verify_v0302_x86.py --build artifacts/v0302-x86-build --output artifacts/v0302-x86-run
```

## V0.20 开发中（G4-QEMU 待验收）

`CyxiaOS-V0.20` 分支的版本号为 `0.20.0-dev`。控制面固定在 CPU0，普通业务只在 CPU1–3 运行。CPU0 失效时停止新的控制发布，业务核不接任控制核。

V0.20 在锁定的 Cortex-A53 QEMU 上验收，以 G4-QEMU 为最终门槛。实体板卡验收可单独发起。[V0.20 验收约束](docs/design/v0.20-native-local-system.md#7-验收与发布)

第十一波在 AArch64 `v020-production` 启动配置接入 FrameMeta 静态页登记、RecoveryProof v2 发布门、建议链桥接计量，以及真实 VirtIO-net TCP 转接和 EL0 Admission 收据校验。

第十三波扩展 AArch64 显式配置，接入测试身份的 TLS 正常关闭与信用回收、Supervisor 易失审计读取与确认，以及签名测试策略绑定的 v1 scratch BootEpoch。 [第十三波接线](docs/releases/v0.20.md#第十三波原生路径接线)

第十四波接入四页动态 FramePool 的 FrameMeta 计账，以及 v1 scratch 卷上四类空快照信封的格式化和重开校验。 [第十四波接线](docs/releases/v0.20.md#第十四波原生路径接线)

第十五波在显式 v1 统一暂存配置中分配八个系统对象，并在 redo 回放前核验 inode、位图、ACL 和空快照信封。 [第十五波接线](docs/releases/v0.20.md#第十五波原生路径接线)

第十六波接入 AArch64 Supervisor 的空快照目录 LIST，读取已签名统一暂存卷的目录见证，并验证拒绝和授权撤销。完整快照端点、G1 介质冻结、生产信任根、持久审计和 ARM/x86 完整原生验收仍待交付。 [第十六波接线](docs/releases/v0.20.md#第十六波原生路径接线)

第十七波接入 G01–G11 候选链，覆盖控制授权、恢复日志、发布与观测、独立学习和快照保护。AArch64 诊断运行了 D02 任务创建、D07 定时器和 D15 串口执行路径。 [第十七波接入](docs/releases/v0.20.md#第十七波候选特性接入)

第十八波接入签名暂存卷的 AArch64 只读文件服务。Supervisor 通过 `0x50` 列目录、打开、读取和关闭盘上的文件，并查询和确认易失结果。 [第十八波接入](docs/releases/v0.20.md#第十八波只读文件服务接线)

第十九波优化原型的历史快照查找，并在 AArch64 `v020-production-snapshot-read` 配置接入签名暂存卷中空快照区的 QUERY 与 HISTORY_OPEN。宿主对照原盘 SlotStore 和两次启动的密封证据。 [第十九波接入](docs/releases/v0.20.md#第十九波快照读取接入)

第二十波通过 AArch64 `v020-production-file-sessions` 为签名暂存卷启用四个独立的只读句柄，核对单句柄关闭、顺序 ACK、精确重放和根授权撤销。 [第二十波接入](docs/releases/v0.20.md#第二十波多句柄只读文件服务)

[**V0.20 原生单机架构设计**](docs/design/v0.20-native-local-system.md) · [**V0.20 变更与逐项验收状态**](docs/releases/v0.20.md) · [**V0.20 生产路径与介质暂存 CI**](.github/workflows/v020-production.yml) · [**V0.20 并行 CI**](.github/workflows/v20-native-hardening.yml)

---

## 以下是 V0.19 迁移历史（请勿视为 V0.20 当前完成状态）

## V0.19 开发中（未通过完整验收）

基于 `CyxiaOS-V0.18` 的原生单机改造目标：移除分布式特性，**控制面固定 CPU1 一个专用 CPU 核**（CPU0 是内核机制核），运营 AI 与安全 AI 两个隔离建议通道仅作辅助，最终由确定性控制器裁决。此分支目前属于**迁移中的开发基线**，不能宣称集群已彻底移除或 AI 直达发布路径已全部清除。既有不可变快照继承自 V0.18，独立内存安全增量仍需核对合入。请阅读 [V0.19 开发记录](docs/releases/v0.19.md) 和 [六项安全专项源码进度](docs/implementation/v19-security-six-tracks.md)。

---

## 以下为 V0.18 历史说明（与 V0.19 新约束冲突之处不再适用）

## V0.18 开发基线

当前分支为 **`CyxiaOS-V0.18`**，软件版本为 **`0.18.0-dev`**。本版整合 V0.17 的
x86-64 正式运行时、COSMIC 移植、启动容量探测及内核热路径优化。x86-64 是主开发目标，
AArch64 保留兼容验证。默认 x86 客体配置为 **1 GiB、4 vCPU**。

[版本说明](docs/releases/v0.18.md) 汇总主要改动和逐项验证状态。
[V0.17 平台设计](docs/design/archive/CyxiaOS-v0.17-platform-design.md) 记录平台选择，
[系统与桌面集成记录](docs/implementation/v17-os-cosmic-20261115.md)
和 [V0.17 开发记录](docs/implementation/v17-development.md) 保存历史验证。

`os_x86.py` 是持续运行的正式系统入口。以下命令使用本地已准备的 x86-64 COSMIC
移植目录，其中包含该配置所需的 ELF、资源和构建凭据。

```sh
CATALOG=/absolute/path/to/cosmic-app-library-catalog
python3 tools/os_x86.py build --output artifacts/v018-os-build \
  --profile release --graphics --ported --feature full-os \
  --feature cosmic-app-library-v1 --sysroot "$CATALOG"
python3 tools/storage.py artifacts/v018-os-data.raw
python3 tools/os_x86.py run --build artifacts/v018-os-build --disk artifacts/v018-os-data.raw
python3 tools/os_smoke.py --build artifacts/v018-os-build --output artifacts/v018-os-native --scenario native
```

Linux x86-64 可显式选择 `run --accel kvm`。macOS ARM 可用 TCG 功能回归，
并用 `run --display cocoa` 打开显示窗口。交互运行可复用已有数据盘路径。
`storage.py` 用于首次创建数据盘。ARM 构建通过 `tools/build.py --arch aarch64` 选择。

## 历史桌面、Shell 与独立配置说明

以下保留已有桌面和独立切片的入口及历史验证范围；这些配置不等于配置 1.3 全矩阵验收，历史状态以相应版本记录为准，当前平台状态以上述 V0.18 基线为准。

不基于 Linux 的实验性操作系统。目标是由本地 AI 决策资源分配，由内核执行安全约束和资源机制。

当前代码包含 **M1 单核 ARM 内核、基础 Shell、AI 文件系统，AI 内存/任务/设备管理切片，以及 EL0/POSIX 文件接口子集**。可在真实 QEMU ARM 客体中管理目录和文件，本地整数模型负责写入准入与缓存排序，并支持候选训练、验证、显式发布及回退。**文件在 RAM 中运行；连接专用 VirtIO 磁盘并执行 `storage checkpoint` 后可重启恢复，未保存修改和学习状态会丢失。尚无全系统统一 AI 调度。** HTML 文件保留为早期设计原型。

## 原生轻量桌面

正在移植 **COSMIC**，当前进度及明确缺口见 [COSMIC 移植记录](docs/implementation/cosmic-port.md)，后续阶段与验收见 [COSMIC 移植计划](docs/implementation/CyxiaOS-COSMIC-port-plan.md)。已验证全局文件描述、跨进程 FD 传递和真实共享页，[上游 wl_shm](docs/implementation/wayland-shm.md) 已通过独立客户端图像与键盘映射传输测试；[Mesa 软件 EGL/GLES](docs/implementation/mesa-softpipe-port.md) 已通过离屏与 Xorg 窗口像素验证。现有桌面启动器仍启动下述 Xorg/Openbox/LXPanel 组合，尚不能启动 COSMIC 会话。

2026-10-22 最新增量：[Smithay 锚定缩放与抓取清理](docs/implementation/smithay-resize-native.md) 已通过三次独立 ARM 启动：左上角及左边缘缩放在确认配置并提交匹配缓冲后同时更新位置和尺寸，普通重绘保留新原点；按钮仍按住时关闭窗口后，正确清理焦点并处理背景上的实际释放。通用几何模块实现并单测八个缩放方向，客体验收覆盖左上角和左边缘。36 个实际显示场景累计校验 442,368 个像素，全部资源归还；本地 AI 模型与限额未改变。[本轮证据汇总](artifacts/cosmic-port-20261022-r5/summary.json) 同时记录原桌面 21 组回归及上一轮移动/右下角缩放三次回归。动态客户端接入、通用窗口管理与完整 COSMIC 会话尚未实现。

已实现真实 X.Org、Openbox、PCManFM、LXPanel，以及原生 PTY 终端/shell 和图形保存入口。程序在自研 ARM 内核的独立 EL0 进程中运行，本地模型决定进程、内存和 CPU 资源准入/派发。桌面使用单核、512 MiB QEMU 配置；默认 256 MiB 基础内核继续保留。具体可用功能、联合验收和限制见 [第一版轻量桌面](docs/implementation/lightweight-desktop.md)。

双击 `Start-CyxiaOS-Desktop.command`，或在项目目录运行：

```sh
python3 tools/desktop.py
```

左下角菜单提供 **Files**、**Terminal**、**Save Files**。终端可用 `mkdir`、`write`、`cat`、`ls` 等内建命令操作客体文件，Ctrl+C 中断输入/等待，Alt+F4 关闭窗口。修改后选 **Save Files** 并等成功提示，再退出 VM；默认专用数据盘为 `artifacts/cyxia-data.raw`，已有数据盘不会被自动覆盖。

这是第一版有界轻量桌面。完整 LXDE 的 LXSession、动态应用菜单服务和 VTE/LXTerminal 尚未移植；通用 Linux 二进制、动态链接和完整 POSIX shell 仍未实现。独立 GTK 控件入口为 `--app gtk`，TWM 为 `--wm twm --app x11`。详细历史证据见 [X11 集成记录](docs/implementation/x11-desktop-integration.md)。

## 启动交互 Shell

双击 `Start-CyxiaOS.command`，或在项目目录运行：

```sh
python3 tools/shell.py
```

看到 `cyxia:/>` 后输入 `help`。试用 `mkdir /docs`、`write /docs/hello Hello`、`cat /docs/hello`、`ai status`。Ctrl+C 取消输入，Ctrl+] 退出虚拟机。当前源码容量为 64 个节点、每文件 4096 字节，支持 UTF-8 名称；带空格路径须由文件 API 使用，Shell 尚无引号解析。容量扩展与普通文件原子重命名已通过真实 musl 客体验收，见 `artifacts/thread-abi-r2/summary.json`。详见 [命令、AI 机制与学习边界](docs/implementation/shell-ai-fs.md)。

磁盘持久化：先运行 `python3 tools/storage.py artifacts/cyxia-data.raw` 创建空磁盘，再用 `python3 tools/shell.py --disk artifacts/cyxia-data.raw` 启动。客体中执行 `storage checkpoint`，等待 `STORAGE_DURABLE` 后再退出；下次使用同一磁盘即可恢复。该功能已通过真实写入、重启、CRC 故障回退和只读磁盘验证，详见 [存储实现](docs/implementation/persistent-storage.md)。这是显式检查点，尚无 `fsync` 或自动保存。

## AI 资源管理

新增 `mem status/alloc/free/peek/poke`、`proc spawn/list/pause/resume/kill/reap`、`dev list/read/write/batch/requests`、`ai resources/audit`。本地整数模型控制页准入、协作式任务运行顺序/工作额度和竞争设备请求排序。

```text
proc spawn compute 1000000 1 1
proc spawn memory 9000 2 3
ps
mem status
dev batch 4
ai resources
ai audit
```

当前是 **32 页真实 RAM 池、8 个协作式 EL1 内核任务、UART/Timer 普通请求通道**，此处的 `proc` 命令仍管理协作任务；另有下述可被中断抢占的隔离 EL0 进程入口，尚无全 RAM 虚拟内存服务。详见 [资源管理实现与测试说明](docs/implementation/ai-resource-management.md)。

## POSIX 兼容子集与用户态

```text
posix run demo
posix status
cat /posix-result
posix run preempt
```

真实 C 程序在 EL0 通过系统调用执行 `open/read/write/close/lseek/dup/dup2` 等接口，文件服务与 Shell 共用。AI 控制用户页准入及 1/4 ms 派发预算；内核提供权限检查、IRQ 抢占和故障回收。在原生 POSIX 子集之外，已增加独立的 Linux AArch64 syscall personality，运行本项目交叉构建的静态 musl ELF，支持匿名内存、Unix socket、eventfd、目录读取和部分信号语义。已有单核最多 8 个线程上下文的真实 musl pthread/clone/futex 子集验证。**尚不支持通用 fork/execve、完整 pthread、动态链接和完整 POSIX/Linux ABI；指定静态移植程序的成功不代表任意 Linux 二进制兼容。** production 构建需要已安装的 Clang，链接器复用 Rust LLD。[POSIX 第一阶段说明](docs/implementation/posix-compatibility.md)保留原生接口范围；当前桌面兼容层见 [X11 集成记录](docs/implementation/x11-desktop-integration.md)。

已有 [桌面 D2 多进程与 IPC 基础](docs/implementation/desktop-process-foundation.md)：`posix spawn idle|spin|fault`、`posix pair`、`posix list`、`posix kill PID`。本地 AI 选择活动进程与时间预算，8 个槽最多同时准入 7 个独立进程，并保留 8 页启动余量；支持有界双向通信、等待/唤醒和故障回收。X.Org、窗口管理器和测试客户端使用这条真实调度路径并发运行；七进程并发与第八次拒绝、槽复用和高槽内存回收已经验证；第一版桌面常驻四进程，加一个终端及其 shell 为六进程；保存对话框短时为七进程；更多应用会受实际准入额度限制。

进一步实现了 [匿名内存、FP/TLS 与用户态绘制](docs/implementation/desktop-memory-display.md)：默认每槽 8 MiB 匿名窗口，512 MiB 桌面配置为每槽 16 MiB，本地模型决定内存准入；静态 ELF 映像与 256 KiB 栈共享每槽 16 MiB 映像额度；保存完整浮点/向量与 TLS 寄存器，musl 可初始化静态 TLS。EL0 程序可向真实 GPU 提交矩形并等待异步 fence。可试 `posix spawn heap`、`posix spawn fpu`，或 `python3 tools/graphics.py --paint` 查看绘制验证。**1/4 ms 预算约束 EL0 派发，不是系统调用或交互响应的硬截止。** Linux personality 的 mmap/mprotect/munmap 只覆盖已验证子集；线程子集有独立真实 musl 客体验证，不代表完整 pthread。

## 轻量桌面与 Linux 应用规划

目标为 **LXDE 轻量桌面 + X.Org/X11 + Linux 应用兼容层 + GTK/Qt 运行库**，后续扩展 Wayland/Xwayland。兼容层保留自研内核与本地 AI 调度；当前已运行指定静态移植程序，发行版原二进制与广泛应用兼容仍待逐项验收。`python3 tools/graphics.py` 保留真实客体彩条和原始输入诊断，见 [实现与验证](docs/implementation/graphics-bringup.md)；原生 X11 集成使用独立桌面启动入口。

详见 [桌面移植设计](docs/design/archive/CyxiaOS-gui-design.md)和 [Linux 应用兼容设计](docs/design/archive/CyxiaOS-linux-compatibility-design.md)。原 LVGL 工作台路线已被替代；现有 POSIX/Linux ABI 子集及 X11 集成不能视为完整 Linux 应用环境。

桌面上游版本和真实剩余依赖见 [移植清单](docs/implementation/desktop-port-inventory.md)。源码身份、构建和运行验收分别记录；获取到上游源码不代表已经移植成功。

## 配置 1.3 历史记录

历史双机原生构建与故障复现使用原始 Git 源码版本。配置 1.3 的报告入口读取保存的证据，并使用调用者提供的对应源码核对来源。 [历史联合实现](docs/implementation/unified-native-control-cluster.md)

[全系统代码与规范缺口复核](docs/implementation/prototype-gap-review.md) 区分本轮已修缺陷、架构接入缺口和文档歧义；[要求追踪目录](docs/implementation/prototype-requirements.json) 覆盖 A/T/AI/V/组合故障及16个同等地位的一级子系统。`tools/check_prototype_evidence.py` 只检查证据完整性和文件身份，不认证运行真实性；`--release` 在强制项缺少 PASS 证据时拒绝通过。

旧 v2 介质的离线识别保留原磁盘布局。统一卷拒绝将旧 v2 当作可写介质，迁移需要新建卷与连续性证明。 [历史介质和源码边界](docs/implementation/v020-cluster-deletion-readiness.md)

## 构建与验证

```sh
python3 tools/prototype.py test --fetch --output artifacts/prototype-checks
python3 tools/prototype.py report --output artifacts/prototype-report.json
```

`test` 保留每项检查的输出、退出码及 `summary.json`，默认离线复查固定输入。首次准备输入时使用 `--fetch`。输出目录和报告文件须使用新路径。配置 1.3 的历史验收目录仍有 69 项 `NOT_RUN`，`report` 会返回状态码 2。 [固定 QEMU 说明](tools/qemu/README.md)

新 checkout 运行主机测试前，先执行 `python3 tools/prepare_host_tests.py --fetch` 准备固定上游测试输入；后续可省略 `--fetch` 离线复查。当前分支的验证修复与尚未关闭的原生预算问题见 [V0.1 验证跟进](docs/implementation/v01-validation-followup.md)。

在项目目录执行，Python 仅需标准库：

```sh
python3 tools/doctor.py --json
python3 tools/build.py --arch aarch64 --profile dev
python3 tools/run_qemu.py --elf target/aarch64-unknown-none-softfloat/debug/cyxia-kernel --case all
python3 tools/verify_m1.py --output artifacts/m1-final
python3 tools/coverage.py
```

kernel 目录和模块接口已按职责整理，见 [kernel 架构说明](kernel/README.md)。

新增 x86-64 PC 裸机平台入口：`python3 tools/build.py --arch x86_64 --output artifacts/x86-build`。
平台职责、运行命令与当前支持边界见 [x86-64 平台说明](docs/implementation/x86-64-platform.md)；
x86 平台自测不替代 A03/A10 验收。

环境：Rust/Cargo 1.95.0、目标 aarch64-unknown-none-softfloat、rustfmt/clippy/llvm-tools-preview；QEMU 10.2.2。当前使用已安装 stable 并强制版本校验，避免重复安装；如果本机 stable 升级，须使用精确 1.95.0 工具链或重新验收，不能绕过 doctor。

基础裸机配置：virt-10.2、Cortex-A53、TCG、1 CPU、256 MiB、GICv2，无磁盘和网络；桌面使用独立的 512 MiB 配置及 VirtIO 显示/输入/RNG/数据盘。完整测试包含开发/优化映像、日志停读压力和无 selftest 的启动。`--case pressure` 仅用于默认自检构建。

```sh
python3 tools/build.py --arch aarch64 --profile release --production
python3 tools/run_qemu.py --elf target/aarch64-unknown-none-softfloat/release/cyxia-kernel --case boot-entry
```

结果保存在指定 artifacts 目录，包括原始串口帧、解析文本、QEMU 参数、映像哈希和 JSON 结果；压力场景的日志不完整是预期结果，会明确记录缺帧。

## 设计与实施

- [历史设计与专项规格](docs/design/README.md#历史设计与专项规格)
- [V0.17 历史实施路线](docs/implementation/CyxiaOS-code-implementation-plan.md)
- [M1 接口与边界](docs/implementation/m1-interfaces.md)
- [M1 实测环境](docs/implementation/m1-environment.md)
- [M1 实现与验证结果](docs/implementation/m1-status.md)

源码按 contracts / kernel-core / arch / platform / drivers / kernel 分层。上述桌面路径使用单核 QEMU；独立原生配置另验证四个虚拟核心和双节点，未验证实体硬件。

## 全系统 AI 强化状态

在 CyxiaOS 串口 shell 执行 `ai system`，查看进程与线程、CPU、内存、文件缓存、存储、IPC 和显示的模型与执行计数。历史全系统 AI 记录包含对应版本的学习范围。 [落地清单与证据](docs/implementation/system-ai-status.md)

## 原生多核机制工作包（未替代生产桌面）

新增 `smp-selftest` 在四 vCPU 原生客体执行分离 EL0 上下文、私有定时器抢占、派发排空与测试提案的 1→2→1 核迁移。控制程序是测试 fixture，不是模型；不宣称生产隔离、物理独占、原生集群或完整 COSMIC 已完成。执行及证据范围见 [原生多核机制说明](docs/implementation/native-smp-mechanism.md)。

### 独立 EL0 模型控制服务（显式原生集成配置）

`ai-control-selftest` 在四核原生 CyxiaOS 客体中运行独立编译的 Rust 模型服务，
经受信任边界校验后执行模型提出的核心扩缩容，并检查故障隔离和新代际恢复。
输入为冻结合成遥测，不声明真实性能收益、完整16域模型、默认桌面隔离或联网集群完成。
构建、故障程序和取证方法见 `docs/implementation/native-ai-control-service.md`。
