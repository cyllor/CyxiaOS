# Chromium 158 生产配置核验

工作树 `work/v0303-chromium-production-20261214` 从 `bd109d29d09c1616c2aa7331dfc8bf25d9239292` 开始。选取包含 Chromium 158 和 COSMIC Wayland 的集成版本，以复现同一组九项阻塞。冻结设计、默认任务授权和正式验收状态保持不变。

## 检查范围

普通任务仍只有 192 GiB 的选址窗口、2 MiB 的活动区域和 8 页的预留额度。直接选择小地址空间的 V8 编译选项仍返回九项拒绝。新建的 `v0303-browser-profile` 要求带独立授权的 V4 根进程。使用本次编译的 ELF 核对后，五项配置条件满足，另四项仍阻塞生产。检查器返回 `BLOCKED_NATIVE_RUNTIME` 和退出码 2。

| 任务 | 可复核的结果 | 适用边界 |
| --- | --- | --- |
| 1 对齐 | 完整预留为 [64, 320) GiB，前后各 64 GiB 保护区，128 GiB 沙箱中包含 4 GiB 压缩指针笼 | 只有一个对齐基址 |
| 2 活动区域 | VM 使用 [32, 384) GiB，由已链接的内核报告并由 VM 所有者检查 | 普通任务不扩容 |
| 3 虚拟页额度 | 92,274,688 个 4 KiB 虚拟页，完整 V8 预留占 67,108,864 页 | 实际提交另行核算 |
| 4 进程布局 | 核对 13 个区间的用途、边界、保留区及 512 KiB 的 brk 空间。检查引导映像、带保护页的主栈和动态文件窗口 | 单根 V8 宿主，未授予第二个线程栈或独立 libc 区间 |
| 5 地址随机化 | 引导映像、主栈和非固定的匿名、文件及共享分配各有明确范围。最多尝试 16 次，需两个可用位置，失败即拒绝 | V8 外层预留和签名库有固定地址。动态取样源到期后必须重新播种，当前长会话没有续期路径 |
| 6 内存、页表和元数据 | 链接时核对 VM 和总元数据上限，来宾在相同停止点采集虚拟、提交和页表计费 | 实际 Chromium 工作集未测，V4 拒绝完整运行包 |
| 7 Linux VM | 接通私有匿名页 discard、decommit 和 AArch64 MADV_DONTNEED，回收须等待目标 CPU 确认 | 共享描述符、remap 和 seal 的完整契约仍待验证 |
| 8 进程沙箱 | 校验文件描述符上限、父子角色、代际、地址空间、发布回执和重试。退出时若进程槽已被回收，扫描重试 | 三进程和 IPC 使用独立配置，动态单根仍禁止派生 |
| 9 JIT | 未触碰的私有 RW/NX 页可在首次写入前按授权逐页提交。校验写入票据、区间、撤权、缓存维护及页退休 | 真实 V8、Wasm 和实体 A53 验证未完成 |
| 10 回归与准入 | 宿主测试分十路并行，另做离线 Rust 测试、目标编译、安装包核对及 QEMU 冷启动 | 测试签名仅来自公开 RFC 8032 测试向量，控制面关闭 |

## 真实运行包

按固定摘要重读 `guest158` 的 5,334 个路径，共 873,203,774 字节。Rust 分页检查器复核 95 个 ELF，入口包含 77,233 个加载页。V4 导出器在安装前拒绝非 ELF 资源。独立 V5 测试介质的签名、目录与 213,224 个数据页也通过复核。该介质的载入路径和权限与 V4 分开。

| V4 必要条件 | Chromium 158 | V4 上限 |
| --- | ---: | ---: |
| 非 ELF 资源数 | 5,239 | 0 |
| 从入口经解释器和动态依赖可达的不同 ELF | 61 | 8 |
| 上述不同 ELF 的总字节数 | 532,155,528 | 268,435,456 |
| 入口自身 PT_LOAD 的地址跨度，单位为页 | 77,290 | 3,584 |

入口文件自身占 508,035,008 字节。地址跨度包括段之间的空隙，不能用作驻留页数。当前授权还要容纳动态库、匿名页和 JIT。扩大虚拟窗口无法满足这些文件及物理内存要求。

## 两组冷启动

[逐次记录与摘要](measurements.json)列出了内核、种子镜像、来宾记录、测试日志及源码清单的 SHA-256。两个内核使用相同的内核、依赖、用户态和夹具源码快照，分别构建并签署测试目录。QEMU 10.2.2 使用 TCG、4 个 Cortex-A53、1 GiB 内存，关闭网卡和控制面。每轮从干净的测试镜像启动。正式设备未运行。

| 内核配置 | 末版冷启动和原始记录复核 | 观察结果 |
| --- | ---: | --- |
| `v0303-browser-profile` | 3/3 | 动态单根加载 8 个测试 ELF，触碰连续 3,072 页，退出码为 0，文件描述符、租约、JIT 引用、VM 活页和预留均归零 |
| `v0303-native-ipc-trial` | 3/3 | 静态 browser、zygote、renderer 分别使用 3 个页表根。完成 2 次等待、2 次描述符传递、4 次 ppoll 和 1 次 renderer 越权拒绝，3 个进程全部回收 |

专用内核总元数据占 510,629 / 524,288 字节，余量为 13,659 字节。VM 本身占 275,624 / 458,752 字节。根进程授权 3,584 个私有页和 1 个自有页，页表上限 123 页。三次在同一阶段同步读取的计费均为 67,108,956 个虚拟页、3,143 个已提交页和 23 个页表页。另一采样点观察到 3,144 个私有页。两次采样都不能代表 Chromium 峰值。

来宾在写入前注册 JIT 页，验证两轮发布和退休、重新写入，以及丢弃、撤销提交、重新提交后读零。还走过 AArch64 系统调用 233 的 `MADV_DONTNEED` 路径。匿名和共享分配记录到非固定选址，动态库使用签名指定的地址，三次 `file_choices` 均为 0。没有测到非固定文件选址。单根与三进程两组测试不能合并为动态多进程浏览器的运行证据。

## 回归与异常记录

- 十路宿主回归共通过 317 项。Rust 离线回归按配置分别通过 1,013、1,006 和 7 项，合计 2,026 次，内核两组之间有重叠。另行核对 76 个固定来源文件、140 处 JIT 接点，编译了 AArch64 的 `native_owner.cc` 和 `jit_bridge.cc` 对象。没有重链接生产浏览器。
- 十项反例均被拒绝，覆盖过期源码、错误分区和计费、替换或不完整的来宾记录。冻结设计清单 195 项核对通过。
- 早期 `profile1`、`profile3` 和 `profile4` 分别超过 2 ms 预算 16,668、119,586 和 12,538 ns，来宾报告 `PANIC_STOP`。`profile1` 第二次通过，当时尚未加入同步计费采样。`profile2` 在构建中遇到源码变化，启动前终止。后续对连续映射复用区间查询，保留逐页检查。较重的 VM 操作和首次 JIT 注册延至新的已计费执行轮次，2 ms 上限保持不变。
- 独立对照中，基线进程组通过 3/3，IPC 通过 2/3。修改中间版本两组分别通过 2/3，出现过退出失败和 renderer 返回 `EAGAIN`。处理槽位回收与并发扫描之间的竞态后，独立进程组复测通过 4/4。现有记录无法把此前所有失败归结为同一原因。末版六次通过仍不足以证明长期稳定性。

## 扩展回归

对额外的 320 项宿主测试做了第二轮十路并行检查。315 项通过，4 项在提取控制面源码时出错，1 项依赖 Linux 的内核进程文件系统，在这台 Mac 上跳过。两个错误来源为 `test_native_publication_clock.py` 和 `test_native_submission_provenance.py`。它们在搜索旧版 `Plan` 和 `policy::Executor` 签名，起点提交的 `domain_control.rs` 已使用 `P: PlanView`。这四项没有运行到 Rust 断言。源文件、测试及提取函数与起点提交的逐字节对照保存在测量记录中。

扩展验证发现 Wayland 资源补丁还在绑定旧版 `native_owner.cc`。已更新补丁应用前后源文件的大小和摘要，保留原补丁。使用固定 GN 复测配置、Wayland 和窗口相关用例共 31 项通过，和上面的扩展测试有重合。

在外置临时目录核对现有 Chromium 158 构建树中的 98 个移植输入，发现仅 `cyxia/native_owner.cc` 与当前版本不同。在私有副本换入本次文件，验证了 Wayland 的 8 个补丁输入、应用和还原，编译了应用补丁的 `native_owner.cc` 与 `runtime_bridge.cc` 的 AArch64 对象。旧构建树保持原样，不能直接复用其旧回执。重新构建时须使用当前适配器准备源码，旧的 `--prepared-lock` 只适用于内核证据更新。

## 与 R1 主线合并

本页原始记录和两组三次冷启动对应提交 `79238881a5ce3ecb9d8fde6a0fbe2c5720d38119`。合并 `54f0013e` 后，R1 的 FILE、进程和映射实现改变了源文件摘要及总元数据占用。原始捕获只能在原提交上复查。

合并版本沿用 R1 的映射读写接口。通用动态 SDK 保存完整的 64 位地址。V4 映像和进程组使用经过范围与对齐检查的板级物理地址。V4 稀疏页记录使用 16 位区域编号和 32 位页偏移，预检与插入都拒绝溢出。3,584 条记录从每条 48 字节减至 44 字节，节省 14,336 字节。总元数据从首次合并构建的 533,949 字节降至 519,613 字节，保留原 524,288 字节上限和页数配额。真实浏览器的四项生产阻塞仍保留。

## 在 MacData 工作树复核

复查档案时使用上面的原提交。在 MacData 上可运行 `git cyx-worktree --detach chromium-proof-79238881 79238881`，进入命令打印的目录后执行以下命令。原始捕获、测试镜像和日志保存在外置证据目录，完整运行包保存在 Chromium 外置卷。补丁中只有源码和摘要。本次使用 Python 3.15。

```sh
export EV=/Volumes/MacData/CyxiaOS/v0.30.3/tmp/chromium-production-20261214
export PKG=/Volumes/CyxChromiumMac158/guest158
git cyx-run python3 -B docs/handoffs/2026-12-14-chromium-production/recheck.py "$EV" "$PKG"
```

[复核脚本](recheck.py)核对测试日志摘要、源码快照、种子、内核、六组原始回执及运行包，重新执行布局检查与构建计划。退出 0 表示复现了本次阻塞结论。运行下列单项命令可查看全部原因。

```sh
git cyx-run python3 -B tools/chromium_port.py layout-check \
  --browser-kernel "$EV/profile5/kernel.elf" \
  --browser-fixture "$EV/profile5/fixture" \
  --browser-capture "$EV/profile5/guest" \
  --browser-package "$PKG" \
  --closure-sha256 b76dc08a878c6633ada88613d7bd129a585732e29e67cf2daf9533eee1bc6c9a
git cyx-run python3 -B tools/native_owner_ipc_fixture.py verify-report \
  --capture "$EV/integratedipc/guest"
```

第一条命令预期退出 2，输入过时或校验错误时退出 1。将 `layout-check` 换成 `build-plan --native-runtime` 可查看构建前提，`ready_to_build` 和 `commands_executed` 均为 false。第二条命令只复核独立 IPC 来宾，预期退出 0。

如需重新冷启动，在外置卷使用新的捕获目录。将 `QEMU_SRC` 设为带项目补丁的 QEMU 10.2.2 源码和构建目录。保留测试镜像，使用本次构建的两个内核分别运行。

```sh
export CYXIA_PINNED_QEMU_FIRMWARE="$QEMU_SRC/pc-bios"
git cyx-run python3 -B tools/native_browser_runtime_fixture.py run \
  --segmented --browser-profile --browser-image --resident-pages 3072 \
  --qemu-source "$QEMU_SRC" --qemu "$QEMU_SRC/build/qemu-system-aarch64" \
  --fixture "$EV/profile5/fixture" --kernel "$EV/profile5/kernel.elf" \
  --output "$EV/profile5/guest4"
git cyx-run python3 -B tools/native_owner_ipc_fixture.py guest \
  --qemu "$QEMU_SRC/build/qemu-system-aarch64" \
  --fixture "$EV/integratedipc/fixture" --kernel "$EV/integratedipc/kernel.elf" \
  --output "$EV/integratedipc/guest4"
```

## 生产路径仍需的证据

1. 让受保护的加载器接纳包含资源和完整依赖的签名运行包，按实际映射计费，在目标端同步记录各角色的驻留、页表和元数据峰值。现有 V4 格式在安装前已拒绝这份包。
2. 以真实 loader 和 Chromium 验证共享描述符映射、重映射、密封、跨核失效与失败回收。为长会话补足随机源重播种。当前随机源经过 600 秒或 65,536 次调用即要求重播种。
3. 同一内核中启动动态 browser、zygote、renderer、图形和网络服务，验证继承、权限拒绝、等待与异常清理。当前独立 IPC 试验未执行真实浏览器。
4. 在目标端使用真实 V8 与 Wasm 完成写入、发布、跨核取指、撤销和退休，再验证页面首帧与可信输入。[上一轮的 X11 窗口](../2026-12-13-chromium158-x11/README.md)不能用来证明本配置已启动。
