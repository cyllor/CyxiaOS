# VMware Fusion 上的 CyxiaOS

## 在 Fusion 里运行 Chromium 158

选择 **COSMIC 离线开发盘**。出现星云壁纸后，单击底部蓝色 Chromium 图标，或按 F4（Mac 键盘可能需要 Fn + F4）。首次打开需要数秒。看到蓝色的 “Click the page” 测试页后，用 Ctrl + L 选中地址栏。已在 Fusion 中验证 F4 启动、完整浏览器窗口、测试页渲染和地址栏输入。

这个配置使用仓库的 ARM64 `cyxia-kernel`、既有 COSMIC 进程服务和完整 Chromium 158.0.8127.107 离线包。浏览器与桌面在同一个 Fusion 来宾里运行。以前装在 1 GiB 磁盘上的 `--session` 桌面只能识别离线包。恢复旧的挂起状态会继续运行旧内核。

**仅用于离线测试。** 默认配置没有网卡，沿用浏览器试验的沙箱参数。不要输入密码或个人数据。离线版只接受一个浏览器会话，沿用 900 秒和调度次数上限，退出或到达上限后需冷启动。浏览器配置不会持久化。

### 生成可启动磁盘

在 Apple Silicon Mac 上使用项目已核验的 `catalog-arm` 和 `CyxiaOS-L1` 目录。工具只接受新目录，直接构建虚拟硬盘，不会把旧版 ISO 升级为 COSMIC。磁盘包含个人机器生成的临时随机数据，留在本机使用。

```sh
export FIXTURE=/path/to/L1-desktop
python3 -B tools/fusion_cosmic.py --fixture "$FIXTURE" artifacts/CyxiaOS-COSMIC.vmwarevm
```

用现有 Fusion 虚拟机启动时，先关机并保留原盘。使用 1 个 ARM64 vCPU、6656 MiB 内存、UEFI、USB 3 和 1024 × 768 显示，使用生成的 VMDK 作为唯一 NVMe 启动盘，断开旧安装光盘。默认配置下也请断开网络。测试镜像未签名。

### en0 桥接和 Chromium 联网测试

**仅用于隔离的开发虚拟机。** Fusion 联网版启动 Chromium 158 时已移除 `--no-sandbox` 和 `--disable-gpu-sandbox`。实测 `chrome://sandbox` 仍显示第一层沙箱为 None，PID 命名空间、网络命名空间和 Seccomp-BPF 均为 No。启动警告消失不代表沙箱生效。不要登录、输入个人信息或打开不可信链接。证书校验保持启用。默认版本不授予浏览器联网权限。

- 仅加 `--bridge-en0` 会构建 `fusion-e1000e`，启用网卡、DHCP 和 ICMP 回应。工具从 Fusion 的 networking 文件读取 en0 对应的 vmnet，缺少映射或映射不唯一时停止。Fusion 桥接版按 DHCP 服务器授予的租期配置地址，最长 24 小时。短租约到期或收到有效 NAK 时，内核撤销地址、默认路由和 DNS，重新申请。参考板仍保留 300 秒租期上限。
- 同时指定 `--internet-medium` 会构建 `fusion-chromium-internet`。目录内须有匹配 `chrome_internet_medium.rs` 的 `browser.v5` 和 `binding.json`。构建时验证散列、文件页、入口和根绑定。该包另含 NSS、证书和中文字体子集。
- 在桌面按 F8 查看当前网络快照，再按一次关闭。等到 `dhcp=assigned` 后按 F4。省略 `--start-host` 时以空白页启动。指定时只接受域名，启动时访问其 HTTPS 首页。

```sh
python3 -B tools/fusion_cosmic.py --fixture "$FIXTURE" --bridge-en0 \
    --internet-medium "$INTERNET_MEDIUM" --start-host baidu.com \
    artifacts/CyxiaOS-COSMIC-Net.vmwarevm
```

联网测试版为桌面堆预留 160 MiB，为桌面可执行文件和初始栈预留 192 MiB，为共享图形缓冲区预留 128 MiB。渲染进程从同一个物理页池按需分配私有页。浏览器镜像位置保持不变。用普通窗口加载首页后，手动最大化并还原，检查页面能否滚动和输入。若浏览器退出，按 F8 查看最近的错误。`V5_RESIZE_ERR` 记录进程、请求字节数和错误号，`V5_PRIVATE_FULL` 记录进程、私有页数和驻留页数。

联网版将共享内存对象上限从 128 提到 256，允许最大化时旧映射和新缓冲区共存。关闭描述符后仍被映射的对象继续计入配额。按 F8 查看记录，`V5_MEMFD_GROW` 表示分配到索引 128，`V5_MEMFD_ERROR` 记录进程、描述符和错误号。

联网版每个进程最多可登记 8,192 个 JIT 代码对象。`V5_JIT_FULL` 表示登记表已满。`V5_JIT_WAIT` 表示已发布代码暂时禁止执行，取指线程等待写入完成。`V5_JIT_REVOKED` 表示请求的地址已经撤销，本次会话禁止重新发布。`V5_EXIT_BY` 的第三个值为浏览器退出码。

Fusion 联网测试版针对单核软件渲染请求关闭 Sparkplug、Maglev 和 TurboFan 等优化，并请求用解释器运行正则表达式。JavaScript 仍启用，复杂页面可能变慢。该配置用于减少 V8 回收和重用已发布代码的请求，不能证明常规 JIT 回收已通过验证。保持地址隔离和写入票据检查，禁止把这些参数推广到正式浏览器配置。

窗口放大和还原时，`V5_WL_REQUEST` 最后一项 9、10 分别表示请求最大化、还原，`V5_WL_SIZE` 后两项是合成器返回的宽和高。`MMAP_DENIED` 表示桌面进程的内存申请失败，`V5_WL_EOF` 表示浏览器读到 Wayland 连接结束。联网版每个进程最多登记 128 个 epoll 监听项。映射表接近上限时，只合并同一匿名数据区拆分后属性完全一致的相邻片段。`V5_VM_COMPACT` 后两项是合并前后的映射数。

联网版提供 96 个网络端点，活动和正在关闭的出站 TCP 连接合计上限为 92。其他版本维持 32 个端点和 28 个活动连接。F8 中 `V5_NET_FAIL` 第一项为 1 时记录套接字类型，为 2 时记录连接端口，第三项是错误号。端口 443 返回 105 时可在 Chromium 中看到 `ERR_NO_BUFFER_SPACE`。

联网试验版每个浏览器会话最多启动八个渲染进程。首次启动后，跨站导航、新标签和跨站子框架都可能占用新的进程。新进程使用单独的页表、私有内存和描述符表。引导器从 0x144000000 预留 960 MiB，供所有渲染进程按需使用。请配套更新 EFI 和内核。已用过的进程槽位不会在本次会话中再次分配。进程耗尽时请关闭浏览器，再单击底部图标或按 F4。F8 的 `V5_ROLE_COMMIT` 第二项显示进程号，`V5_FORK_ERROR` 第三项显示错误号。

渲染页池包含 245760 个 4 KiB 页。缺页、写时私有副本和派生进程复制都从这个池取页，内核按物理页记录唯一所有者。进程解除映射或退出时，内核撤销映射、清零并回收私有页，其他渲染进程可以立即使用。每个渲染进程通过 `sysinfo` 看到池中剩余的容量。启动时预留的总量、浏览器主进程、zygote、图形和网络进程的内存预算保持固定。渲染进程可以使用超过原来 160 MiB 的空间，也可能占满整个池。

F8 中 `V5_POOL_GROW` 表示渲染进程超过原来的 40960 页，三项依次为进程号、当前私有页数和池中空闲页数。`V5_POOL_FREE` 记录进程号、退出时回收的页数和回收后的空闲页数。回收内存不会重新授予本次会话已使用的进程号和 IPC 权限。

联网版一次只能运行一个浏览器会话。手动关闭或达到 900 秒或调度次数上限后，等待窗口消失，再单击底部蓝色 Chromium 图标或按 F4。每次重开都会清空临时配置，首次分配 64 KiB 新的开机随机数据。各进程用完自己的区间后单独补充，耗尽时返回 EAGAIN。F8 中 `V5_SESSION_END` 第一项为 110 表示达到运行上限。看到 `No fresh entropy` 时需冷启动。

滚轮需要使用含 [滚轮事件支持](../../ports/cosmic/native-comp-aarch64/README.md) 的 ARM64 `cosmic-comp.elf` 重新编译桌面镜像。旧合成器会丢弃含滚轮事件的整组输入。验收时将指针放到可滚动网页上，向下和向上滚动后检查内容和滚动条，再测试链接和地址栏。

### 运行边界

- `fusion-cosmic` 在现有 `v0303-desktop-chrome-hvf` 的基础上适配 Fusion 的 GICv3、xHCI、GOP 和虚拟计时器。内核保留物理地址 6–8 GiB 的连续 RAM，避开低地址段的固件保留区。来宾需要比内核使用的 2 GiB 更多的内存，以便固件提供该地址范围。
- EFI 从同一块盘的 FAT32 分区读取 `KERNEL.BIN` 和 `BROWSER.V5`，校验内核 CRC，取得开机时间，退出启动服务。构建时检查 COSMIC 目录与 V5 包，浏览器启动时由内核核对 V5 根、签名和文件页。启动脚本依次运行 D-Bus、网络状态服务与 COSMIC。
- 这台 Fusion 测试机没有提供 EFI RNG。构建时在 `BOOTRNG.BIN` 放入 32 份独立的宿主机随机数据，每次冷启动先递增并刷新计数，再读取一份。耗尽后重新生成开发盘。不要分发或复用磁盘克隆和旧快照中的随机数据。

## 原生内核和 EL0 开发桌面

在 VMware Fusion 资源库中打开 **CyxiaOS Session USB**。这台独立虚拟机已从 `artifacts/VMware/CyxiaOS-Session-USB-ARM64.iso` 安装到 1 GiB NVMe 虚拟盘并移除光盘。开机后等“系统信息”出现，观察中断计数和系统调用次数是否持续增加。旧的 **CyxiaOS Session** 挂起会话只监听一个鼠标端点。若看到 `missing_startup_authority`，请核对是否打开了下节的 **CyxiaOS Native**。

| 按键 | 功能 |
| --- | --- |
| F1 | 查看 EL1 内核、EL0 进程、USB 设备和运行计数 |
| F2 | 查看磁盘容量、EFI 分区和 Chromium V5 卷的识别结果 |
| F3 | 输入英文、数字、空格和常用标点，用退格删除。最多 359 字节，关机后清除 |
| Tab / Esc | 循环切换面板 / 关闭面板 |

Mac 键盘可能需要按住 Fn。鼠标移到图标上时背景高亮，单击打开面板，再次单击同一图标收起面板。右上角的 × 也能关闭面板。虚拟机通过 Fusion 电源菜单关闭，便笺无法保存。

系统信息的 USB 输入一行显示 `81+82` 时，内核已同时配置 VMware 鼠标的绝对坐标端点 `0x81` 和相对位移端点 `0x82`。两个端点都能上报按键。单击桌面空白处，观察“点击”是否增加。单击磁盘或便笺检查是否切换面板。若只有光标移动，确认启动了新内核，记录图标是否高亮、点击计数是否变化。

从项目根目录生成新的安装虚拟机，使用下文的 Chromium 资源目录。省略 `--chromium` 及其路径时会创建 32 MiB 目标盘。使用英文向导完成安装，看到 **Installation complete** 后选择 **Shut Down**，断开光盘，再从硬盘开机。仅使用安装工具创建的空白虚拟盘。

```sh
python3 -B tools/fusion_install.py --session --from-iso \
  --chromium "$FIXTURE/CyxiaOS-L1" artifacts/CyxiaOS-Session.vmwarevm
open -a "VMware Fusion" artifacts/CyxiaOS-Session.vmwarevm
```

### 启动路径与限制

- `--session` 与 `--native` 互斥。开发内核使用 `--no-default-features --features fusion-session`，复用 `legacy-desktop` 的用户态切换路径和软件 PAN。该模式仅运行编译时内置的单个客户端，不接收签名启动目录。常驻内核的启动授权策略保持不变。
- EFI 校验 ACPI 和显示配置，退出启动服务后进入 `cyxia-kernel` 的 `_start`。平台限定为单个 ARM64 vCPU、1 GiB 来宾内存、256 MiB 内核内存、GICv3、虚拟计时器 PPI 27 和 1024 × 768 BGRX。PCIe 配置依赖 Fusion 13 的 MCFG、总线 2 的 xHCI 和总线 3 的 NVMe，使用轮询，不支持热插拔。
- 内核为 `user/fusion/session.c` 建立独立页表，分别映射只读可执行代码、只读资源、可写栈和画布。客户端通过 `svc #0x71` 提交刷新区域并接收输入和计数。内核检查矩形边界并复制像素，设备寄存器和 DMA 缓冲区仅供内核使用。
- 启动时驱动读取 NVMe 命名空间、MBR、EFI 卷引导扇区和可选的 `CYXSTART` V5 卷头。安装向导负责写入和回读校验。运行时只识别分区，不提供文件读写、COSMIC 或 Chromium 进程服务。

在宿主机运行 `python3 -B tools/test_fusion_install.py` 可检查固件、媒体布局、ELF 边界、模拟 xHCI 完成事件和图标点击处理。验证启动来源时核对 Fusion 的 `vmware.log`，安装时应显示 `EFI VMware Virtual SATA CDROM`，移除光盘冷启动后应显示 `EFI VMware Virtual NVME Namespace`。

2026-12-26 在 Fusion 13.6.3 验证了从光盘安装、从 NVMe 冷启动、双端点枚举、悬停高亮和鼠标单击打开面板。旧版可移动光标但无法点开图标。回归测试包括在绝对坐标端点移动后，改由相对位移端点原地按下和释放，以及按住左键跨图标移动时不重复触发操作。

## 原生 ARM64 常驻内核

在 VMware Fusion 资源库中选择 **CyxiaOS Native**。这台虚拟机已从 `artifacts/VMware/CyxiaOS-Native-ARM64.iso` 安装到 1 GiB NVMe 虚拟盘，移除 ISO 后可直接开机。**CyxiaOS Local** 保留独立的 UEFI 桌面。虚拟机的安装向导均为英文。

原生模式使用内核默认特性和 `fusion-resident`，通过 `ExitBootServices` 交接到 `cyxia-kernel` 的 `_start`。启动时核对 ACPI、单 vCPU、GICv3、虚拟计时器 PPI 27 和 1024 × 768 BGRX 图形缓冲区。EFI 在 1 GiB 来宾内存中为内核保留从 `0x90000000` 开始的 256 MiB 连续空间。内核物理入口为 `0x90200000`。只在 Apple Silicon 的 Fusion 13.6.3 上验证过此配置。

看到 `HIGH_VA_OK` 和 `SMP_BOOT_OK a=1 b=1` 后，观察 **TIMER INTERRUPTS** 数字是否持续增长。它来自 EL1 中断处理程序，表明内核已接管异常向量并进入常驻循环。单核验证不覆盖多核。当前配置缺少部署启动授权，内核按原有策略进入 `SECURE_DEGRADED`，图形控制台只读。退出固件后尚未接入原生 USB 输入、NVMe 文件服务或 COSMIC 用户会话。若安装了 Chromium 卷，文件已在虚拟盘上，但浏览器不能在此模式运行。通过 Fusion 的虚拟机电源菜单停止此只读实例。

在项目根目录执行以下命令可重新构建。加入 `--chromium "$FIXTURE/CyxiaOS-L1"` 可附带下文的完整离线卷。省略时安装目标为 32 MiB 的空白盘。

```sh
python3 -B tools/fusion_install.py --native --from-iso artifacts/CyxiaOS-Native.vmwarevm
open -a "VMware Fusion" artifacts/CyxiaOS-Native.vmwarevm
```

## UEFI 中文图形桌面

适用环境为 Apple Silicon Mac 和 VMware Fusion。实测版本为 Fusion 13.6.3，虚拟硬件版本 21、1 个 ARM64 vCPU、1 GiB 内存、32 MiB NVMe 虚拟磁盘（含 Chromium 卷的安装版需要 1 GiB 磁盘）、USB 键盘和 UEFI 显示。虚拟机没有配置网卡。仅使用新建的专用虚拟盘，不要连接物理盘。本镜像未签名，未启用安全启动。

这个配置直接运行项目的 `cyxia-shell`、`cyxia-ai-fs` 及其依赖的本地 AI 逻辑。UEFI 启动服务负责键盘、屏幕和文件访问。它没有退出固件并接管硬件，也没有启动 `cyxia-kernel` 的常驻配置。多核调度、原生进程、Linux 兼容应用、COSMIC 桌面和网络均不在支持范围内。原来的 [QEMU virt 安装镜像](local-install.md) 依赖另一套板级设备，不能直接用于 Fusion。

## 使用已安装的虚拟机

打开 VMware Fusion 资源库中的 **CyxiaOS Desktop**（此次单独部署的鼠标修复版名为 **CyxiaOS Desktop USB**），从 NVMe 磁盘直接进入 1024 × 768 中文桌面。旧版命令行虚拟机和新版虚拟机使用独立磁盘，旧文件不会自动迁移。保留旧虚拟机的挂起状态即可。

首次点击虚拟机窗口获取焦点，移动鼠标，单击底部图标打开应用，单击窗口右上角“关闭”返回桌面。也可以按数字键，或用方向键选择图标后按回车。按 Esc 返回桌面。当固件不支持所需的图形模式时，系统会回到命令行。

| 按键 | 应用 | 操作 |
| --- | --- | --- |
| 1 | 文件 | 上下键选择，回车预览，退格返回列表 |
| 2 | 便笺 | 输入 ASCII 文本，按 F2 保存到 `/Notes.txt`。Mac 键盘可能需要 Fn + F2 |
| 3 | 终端 | 输入 `help` 列出命令，按回车执行 |
| 4 | 系统信息 | 查看显示、输入和存储状态 |
| 5 | 电源 | 左右键选择取消、重启或关机，回车确认 |

便笺和终端共用文件系统。重启前请先用 F2 保存便笺草稿。终端输入也限于 ASCII，例如逐行输入以下命令。

```text
write /hello Welcome to CyxiaOS
cat /hello
ai status
save
reboot
```

确认出现 `Checkpoint … saved.` 后再执行 `reboot`，在电源菜单按回车确认重启。重新进入终端，执行 `cat /hello` 可确认内容。使用 `storage status` 查看保存代数，使用 `poweroff` 打开关机确认。便笺的 F2 与终端的 `save`、`storage checkpoint` 都会保存整个内存文件系统。终端保存不包含未按 F2 的便笺草稿，AI 学习状态不会保存。

系统分区里的 `CYXDATA.BIN` 预留两个检查点槽。使用仓库中现有的 `snapshot::classify`、`Commit` 和 RAMFS 序列化格式，顺序写入内容、刷新、写入头部、再次刷新。若保存结果未知或最新检查点无法验证，将停止后续保存。先关闭虚拟机，复制整个虚拟机包保留原件再排查。测试覆盖了正常保存和重启恢复，未验证突然掉电下的固件刷新语义。

## 鼠标支持与验证

Fusion 13.6.3 的固件可以提供通用指针接口，却未将虚拟鼠标的移动转交给该接口。桌面通过 [UEFI USB I/O](https://github.com/tianocore/edk2/blob/master/MdePkg/Include/Protocol/UsbIo.h) 直接接收 VMware 虚拟鼠标（`0e0f:0003`）的绝对坐标和相对位移，支持移动和左键单击。无需将 Mac 的物理鼠标连接给虚拟机。

恢复旧虚拟机的挂起会话会继续运行旧代码。请打开修复版虚拟机。若通过源码重新创建，请使用新的目标目录。测试时，先移动鼠标，再单击便笺、保存、系统和关闭，确认光标跟随、保存提示和窗口切换。上述操作已在 Fusion 测试机验证。`python3 -B tools/test_fusion_install.py` 可在宿主机检查报告长度、坐标转换、按键去重和队列边界。

## 从源码创建新虚拟机

在 macOS 上构建，使用系统的 CoreText 和 CoreGraphics 生成界面资源。构建需要 Rust 1.95.0 和 `aarch64-unknown-uefi` 目标、已缓存的 Cargo 依赖、Clang、mtools、qemu-img。ISO 还需 Fusion 自带的 mkisofs 以及 Rust 工具链的 rust-lld。qemu-img 只用于打包和比对 VMDK，运行虚拟机不需要 QEMU。所有命令在项目根目录执行，目标目录必须尚不存在。

```sh
python3 -B tools/fusion_install.py artifacts/CyxiaOS-Desktop.vmwarevm
open -a "VMware Fusion" artifacts/CyxiaOS-Desktop.vmwarevm
```

## 英文图形安装向导

本次在 Fusion 中验证的虚拟机名为 **CyxiaOS Local**。首次启动时，虚拟机从 `artifacts/VMware/CyxiaOS-Setup-ARM64.iso` 安装到空白的 1 GiB NVMe 虚拟盘。安装完成后选择 **Shut Down**，移除 ISO，再次开机即可从 NVMe 进入中文桌面。若要重复安装，请使用新的空白虚拟盘。

从源码创建一台带有安装 ISO 和空白虚拟硬盘的 Fusion 虚拟机。

```sh
python3 -B tools/fusion_install.py --from-iso artifacts/CyxiaOS-Setup.vmwarevm
open -a "VMware Fusion" artifacts/CyxiaOS-Setup.vmwarevm
```

1. 从 SATA 光驱启动。看到 **Welcome to CyxiaOS** 后单击 **Continue**。安装器使用英文，安装后的 UEFI 桌面使用中文。
2. 在 **Installation disk** 核对容量和 **Blank disk** 标志。基础版要求单块全零的 32 MiB NVMe 虚拟盘，Chromium 版要求单块全零的 1 GiB NVMe 虚拟盘，均使用 512 字节扇区。发现已有数据、多个 NVMe 盘或读错误时不写盘。
3. 单击 **Continue**。在 **Ready to install?** 勾选 **Use the entire blank disk for CyxiaOS.** 后点击 **Install**。如要取消，按 **Back** 返回欢迎页，选择 **Shut Down**。也可以用 Tab 或方向键切换焦点，空格切换勾选，回车确认按钮，Esc 返回上一步。
4. 程序重新检查目标是否改变及整盘是否为空，写入并回读验证系统和可选浏览器卷，最后写入并验证分区表。写入开始后请勿关闭虚拟机。若显示 **Installation stopped**，保留原盘离线排查，另建空盘重试。
5. 看到 **Installation complete** 后选择 **Restart**。虚拟机会优先从硬盘启动。如果再次出现欢迎页，断开 Fusion 光驱的 ISO，再重启。使用新镜像时请新建虚拟机，恢复旧版挂起会话不会更新系统。

## Chromium 158 离线卷

带 Chromium 的镜像在光盘根目录提供 [INSTALL.CYX](../../tools/installer/fusion/install.cyx)。确认 **Install** 后，安装器先检查 Chromium 卷，再按脚本依次写入并回读校验系统和浏览器，最后写入分区表。脚本仅支持预定义的检查和安装指令，不能执行 shell 命令。若脚本缺失、指令未知、重复或不完整，安装器会在写盘前停止。

此安装配置把完整的 Chromium 158.0.8127.107 ARM64 测试包放在第二分区。入口为 `/app/out/CyxiaOSArm64/chrome`。包内共 4,914 个文件，含 89 个 ELF 和 4,825 个资源文件。它使用项目的 CYXSTART V5 格式。安装器可写入和校验此分区。**Fusion 的 UEFI 桌面没有 ELF 进程、COSMIC 和 Wayland 服务，不能直接启动 Chromium。**

完整包来自本机已有的 COSMIC 离线测试构建。构建安装镜像时核对项目固定的映像散列、测试签名、每页内容、文件摘要、浏览器入口与内核绑定。安装时通过分块 CRC 检测光盘读取和写盘错误。测试包的签名不授予生产运行权限。基础镜像不包含浏览器。

```sh
python3 -B tools/fusion_install.py --from-iso --chromium "$FIXTURE/CyxiaOS-L1" \
    artifacts/CyxiaOS-Chromium-Setup.vmwarevm
```

`FIXTURE` 为本机已有的离线测试目录，内含 `CyxiaOS-L1` 和 `catalog-arm`。安装后先让 Fusion 虚拟机正常关机，再用下面的命令读取安装盘。脚本在临时目录中提取第二分区，核对内容，用仓库中测试配置指定的 QEMU 运行 CyxiaOS ARM64 内核及 COSMIC。浏览器在该来宾内执行。脚本保留原始 VMDK，不向其中写回浏览器会话。

```sh
python3 -B tools/run_fusion_chromium.py \
    artifacts/CyxiaOS-Chromium-Setup.vmwarevm/CyxiaOS.vmdk \
    --fixture "$FIXTURE" --kernel "$TEST_KERNEL"
```

仅支持此次验证的测试内核，脚本会核对其 SHA-256。需要本机现有的测试目录、内核、qemu-img 和约 1 GiB 临时空间。加 `--check` 可无窗口运行离线页面与输入测试。

**仅供离线验证。** 该测试配置限制外部网络，浏览器使用了关闭沙箱的测试参数。不要登录账号、访问不受信任的内容或输入敏感信息。此次验证不覆盖公网浏览、生产隔离或跨重启的浏览器配置保存。
