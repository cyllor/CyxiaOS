# L1 持续集成运行说明

L1 对应 `ci/resume-content-shell-3d694279-j10`。以下作业只做测试。它们不修改发布、资格认定和生产准入状态。

## 归档和恢复

`tools/ci_pinned_inputs.json` 固定原始 ZIP 的摘要、长度、构建来源和生产任务结果。历史静态合成器所在的工作流整体失败，只有编译与保存步骤成功。恢复作业继续检查该次资产不匹配的记录、47 份文件和三个 ELF。诊断目录不得当作历史目录使用。

- 每次向 L1 推送都会检查三份副本。没有副本或有效期只剩 14 天时，维护工作流重新取得原始 ZIP，核验后申请保存 90 天。以 Actions 返回的实际到期时间为准。
- 消费者按摘要查找副本。外层只允许一个 `input.zip`，内部字节须与原件完全一致。不可用时依次尝试初始产物和可选的同仓库归档。初始产物仍可用时也要核对来源元数据。副本不改变构建提交、身份或资格。
- 若分支长期没有推送，续存任务不会运行。可以在已获授权的仓库 Release `cyxia-l1-ci-inputs-v1` 中保存原始的 `16812534391.zip`、`16867472785.zip`、`16867169259.zip`。不要重新压缩。工作流只有读权限，不会创建 Release。若首次启用时所有在线来源都已失效，需要先从离线副本恢复。
- 下面的命令可以离线核对原件和解压布局。输出目录必须是新的，`ARCHIVES` 指向三份 ZIP 所在目录。

```sh
python3 tools/ci_pinned_inputs.py shell --local "$ARCHIVES/16812534391.zip" --output proof-shell --dest verified-shell
python3 tools/ci_pinned_inputs.py static --local "$ARCHIVES/16867472785.zip" --output proof-static --dest verified-static
python3 tools/ci_pinned_inputs.py evidence --local "$ARCHIVES/16867169259.zip" --output proof-evidence --dest verified-evidence
```

历史诊断和在线 COSMIC 测试通过同一次运行中输出的产物 ID 取得带补丁的 QEMU。消费方独立核验源码、补丁与可执行文件身份。普通网络测试使用带 slirp 的 `network` 配置。桌面、SMP 和 AI 任务使用 `scanout` 配置。两者按源码、构建脚本及选项、工具链和系统软件包隔离缓存。缓存只作加速，配置、校验和、链接或设备检查失败时从指定源码构建。

## 实时与动态 SDK

默认使用 GitHub 托管 Ubuntu 24.04。若仓库已接入隔离的 Ubuntu 24.04 x86_64 运行机，可配置唯一标签 `cyxia-timing-ubuntu24` 和仓库变量 `CYXIA_TIMING_READY=true`。为每个作业分配独占的临时实例，预装工作流所需的 GitHub 托管机工具与依赖。专用机需提供 cgroup v2、至少 6 个可用的独立物理核心及等量配额，供四个 vCPU、主线程和采集程序使用。专用机只接收 L1 的 push，PR 继续使用托管机。

实时默认路径和动态 SDK 在四个 TCG 线程就绪后逐项绑定并读回 CPU 亲和性。GitHub 托管机为每个 vCPU 分配不同的逻辑 CPU，主线程仍由系统调度。专用机为主线程和每个 vCPU 分配不同的物理核心。实时测试保留主线程的 nice -10 和各 vCPU 的 nice 0。线程缺失、绑定错误或优先级校验失败会导致该次测试失败。动态 SDK 使用 QMP 返回的 vCPU 线程编号，并核对其属于本次启动的 QEMU。普通采集和扩展诊断使用同一调度策略，120 秒的普通采集期限不变。

`host-capacity.json` 记录运行环境。`observations.json` 只用于诊断，保留原判定、内核和 QEMU 摘要、可用的 vCPU 等待时间、限流次数变化、首个释放相对锚点的偏移、RT 丢失水位、预算差额和停止后的普通任务进度。在 budget-off 中，只有退出掩码、预算错误码、调度结算和普通任务计费一致才归为超支退出。按槽位和截止时刻关联客体定时器记录。宿主侧配对有歧义时不报告宿主间隔。没有足够样本时不推断停滞。扩展采集无法替代失败的标准采集。离线重读已解压的记录可执行

```sh
python3 tools/ci_native_observations.py --output timing.json "$RT/rt-default-evidence" "$RT/cpu-pool-evidence" "$RT/domain-budget-evidence" "$SDK"
```

两个迁移场景启用 `cyxia_mobile_roots`，启动介质操作与周期任务一样等待完整的 Recovery 窗口。在迁移和实时场景中，普通 Supervisor 的签名额度允许时，从现有 Coordination 额度预留 2 毫秒，给用户态的时间仍是 250 微秒，最多返回四次。审计调用沿用原先的独立预留。实际超限仍会停止执行。动态退出分别为关闭描述符、回收 VM、排空 FILE、结束保留的读租约以及每项映射与令牌释放安排独立的已计费调度。原始退出码、未完成请求、结算上限及最后的资源清零检查均保留。

## 完整 Chromium 桌面验收

`chromium-cosmic-desktop.yml` 在 PR 和 L1 上验证主机测试。真实客体需要隔离的 ARM64 macOS 运行机，标签 `cyxia-desktop`，Rust 1.95.0、`aarch64-unknown-none-softfloat`、预取的锁定 Cargo 依赖、Python 3.12 或更新版本，以及打包版 QEMU 所需的本机动态库。设置仓库变量 `CYXIA_DESKTOP_ROOT` 指向运行机上的只读输入目录，包含 `catalog-arm` 和 `CyxiaOS-L1` 两个子目录。后者提供 `browser.v5`、`binding.json`、`qemu/build/qemu-system-aarch64` 和 `qemu/pc-bios`。工具只使用这些数据和固定的模拟器，内核从当前检出重新编译。

```sh
python3 -B tools/ci_chromium_desktop.py --assets "$CYXIA_DESKTOP_ROOT/CyxiaOS-L1" \
  --catalog "$CYXIA_DESKTOP_ROOT/catalog-arm" --output artifacts/full-desktop
```

使用全新输出目录。受限 QEMU 用户网络只验证 virtio-net、DHCP 和 NetworkManager 兼容服务。该开发镜像关闭了 Chromium 沙箱，只允许离线测试页。测试启动真实的 `cosmic-session`，检查桌面壁纸、顶栏网络图标、程序坞和工作区。点击程序坞图标后必须能追踪到完整 Chrome 的 Wayland 窗口及焦点事件。完整 Chrome 保留线程合成。只允许已登记的渲染进程为合成线程建立一条独立的 ipcz 通道，校验节点身份、端点方向和共享内存后才能连接 GPU。组合桌面将共享对象元数据容量从 96 提至 128 个，物理页池仍为 8192 页。即使三帧正确，创建 memfd 时出现内存耗尽也会导致验收失败。采集器先将指针移入浏览器，等待 COSMIC 窗口配置得到确认、画面提交并稳定，再固定正文区域。单次点击和按键都要有按下与释放记录。正文初始、点击后和按 A 后分别检查蓝、橙、绿背景及文本。白屏、只有窗口提交、输入没有送到该窗口或缺少截图回执都会失败。

PR 和未配置桌面输入的普通 push 将报告客体 `NOT_RUN`。在没有满足条件的运行环境时手工请求桌面验收会失败。失败保留 `result.json`、串口、QMP 和 PPM 画面。更换测试输入时单独复核 `tools/ci_chromium_desktop.json`、审核过的内核介质绑定及页面内容。
