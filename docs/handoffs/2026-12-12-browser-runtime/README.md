# CyxiaOS V0.30.3 浏览器运行时试验

2026-12-12，基线 `90981489e99b849447cd7c916066ccfb93aa9350`，目标为 AArch64 Chromium 158.0.8127.107。运行时修改保存在独立工作树。原始 Chromium 源码续编使用 `3d694279` 的另一条分支。

**当前仍不能开始 Chromium 手测。** 两套独立的签名来宾分别验证了动态加载与三进程 IPC。尚无一套来宾运行完整浏览器。正式布局复核返回 `BLOCKED_NATIVE_RUNTIME`，9 个阻塞项见 [逐次结果](measurements.json)。保留原有生产准入、签名、角色、计费、超时与失败隔离规则。

## 十项工作及其边界

| 项目 | 实现及验证 | 剩余条件 |
|---|---|---|
| 1 多 ELF 加载 | 独立签名域 `CYXDSDK2` 支持 3 至 6 个对象。按序号区分库、租约、FD、映射和报告位。真实 ld.so 解析两个无入口 DSO，连同 PIE 共四对象 | 须把完整依赖闭包绑定至 FILE，原 V1 仍为三对象 |
| 2 大文件与分页 | 按最多 128 个 8 MiB 分片编排逻辑文件。检查有序摘要、代际及跨片异步读取。宿主逐页准备参考包的全部 90 个 ELF | 单个来宾 G1 文件仍受 8 MiB 限制。缺少多文件签名与固定租约、按需缺页和回收 |
| 3 FILE 启动与调度 | 处理 CPU3 短额度，在同一份已计费额度内继续有限的 ACK 和时钟操作，普通块 I/O 早期轮询继续计费 | CPU0 仍发生冷启动超时，不能承诺稳定启动 |
| 4 吞吐与重试 | 校验时三页前读，授权请求和回复在同页时共用一次受检映射。未提交的 openat 遇忙保留上下文 | 仍需复测原 C 程序和挂载卷，统计冷启动与运行期分布 |
| 5 大地址空间 | 可选 V4 布局在 [32, 384) GiB 内为 V8 连续预留 [64, 320) GiB。两侧各 64 GiB 禁止提交。来宾实际读写一页并释放整个预留 | 2,048 个稀疏常驻页槽，另计最多 8 个 owned 页。真实工作集、页表、ASLR 和预算仍需验证 |
| 6 JIT | 真实 AArch64 单页写入、发布、执行返回 42，重新发布返回 7，整页退役后拒绝恢复可写。保留 W^X、缓存维护、停止与确认协议 | 来宾仅 CPU2，跨 CPU 与缺失确认只在宿主测试。尚无 V8 代码缓存负载和子页复用 |
| 7 三进程 | 签名 Browser 角色启动 Zygote，Zygote 派生 Renderer。三个真实 EL0 进程、三个独立根、两次等待和三次回收 | 使用独立静态 PIE，动态程序仍限制为单进程单线程 |
| 8 流式 IPC | AF_UNIX 非阻塞 socketpair、sendmsg、recvmsg、零超时 ppoll、双向传输和一次管道 SCM_RIGHTS。首次管道复制遇忙时保留原打开文件引用与缓冲区参数 | 缺少完整阻塞和事件循环语义、真实 Mojo 及共享内存 FD |
| 9 权限和共享 | 按会话主体及角色验证，白名单继承 FD，验证 CLOEXEC。Renderer 创建套接字被拒。三角色共享页生命周期已做宿主测试 | 仍需将共享对象、FD 传递、映射与撤销接到同一来宾，验证 Chromium 原生沙箱 |
| 10 配置与回归 | 更新 Chromium 候选配置的源码摘要，保留正式布局 192 GiB 和未通过状态。macOS 主机测试改用本机映射及进程检查接口 | 尚需目标 Linux CI、真实浏览器及完整进程树验收 |

## 来宾与主机证据

本机 macOS arm64，Rust 1.95.0，Apple clang 17，目标 `aarch64-unknown-none-softfloat`，项目固定 QEMU 10.2.2。控制面关闭，使用 RFC 8032 公开测试向量和独立的测试签名目录。所有成功结果都只适用于本机试验。来宾构建前后比对 2,986 个输入，最终清单 SHA-256 为 `0f26fdaf0a33d66e4c06ee24a69d0acdaef3ff21ce46d62ef818dd5e43b1cffb`。

- `browser6` 通过。四个 ELF 的校验、读入和映射掩码均为 15，映射 53 页，映射读取 747 次。FILE 发起、准入、完成、ACK 均为 1,568。进程验证 RLIMIT_NOFILE 为 64，依次打开 FD 3 至 63，再打开返回 EMFILE，最终关闭全部描述符。该配额仅适用于动态文件路径，原生角色的 FD 表仍为 16。标准输出为 `cyxia-libraries:42` 加换行，退出码、活动 FD、租约、VM 页、预留和待办均为零。全局内核元数据已占 515,189 / 524,288 字节。
- `ipc-run-4` 同一镜像 2/3 通过。两个通过样本分别完成 2 次 sendmsg、2 次 recvmsg、2 次 ppoll、1 次 FD 转交、1 字节实际管道读写及 1 次 Renderer 拒绝。PID 为 258、288、289。第三次 CPU0 在冷启动阶段超过期限 18.512 ms，三角色未进入。此前 `ipc-run-3` 6 次均未完成，部分失败没有保留原始 errno。新增用例复现首次复制将临时忙传给 EL0 的问题，修复后保留真实非阻塞 EAGAIN 并处理撤销与取消。失败路径在 x19 高 32 位保存断言操作数，低 32 位及退出码保留阶段。旧样本的第一处错误无法追溯。
- 原始 SDK 对照 `original` 在 120 秒截止前未退出，CPU3 实耗 542,459 ns，预留 540,747 ns。中间版本 `combined1` 与 `combined2/guest2` 成功样本末次调度时间分别约为 99.61 和 105.45 秒，均有 15,013 组完整 READ 回执，仍在历史 94.7 至 113.9 秒范围内。四对象来宾的工作量小得多，不能据其耗时推算 SDK 或 Chromium 性能。
- 最终 `combined4` 在本机 SSD 通过，末次调度时间 111.341 秒。三对象掩码均为 7，486 页映射，7,525 次校验读取加 7,488 次映射读取，15,013 次 ACK。输出 `cyxiaos-sdk:7` 加换行，退出 0。最终内核只做了这一次 SSD 测试。
- 原 SDK 的挂载卷样本跨三个快照共 0/4 通过。前两版有启动期超时与慢 I/O 记录。最终 `volume4` 与 `combined4` 内核和种子镜像逐字节一致，已完成 5,811 次 READ 与 ACK，CPU0 首次隔离记录为 69,766,548,016 ns，期限为 69,350,229,008 ns，超出 416,319,008 ns。之后 CPU2 终止原因为 `0x53420001`，串口出现 `PANIC_STOP`。CPU2 保存的 ELR 落在 `poll_later` 的 WFI 返回位置，不能据此认定发生错误的调用点。现有数据也不能证明卷本身是唯一原因。
- 全部 32 份来宾回执中保留了 22 份失败，包含未修复时的版本。最终版共有 6 次运行，4 次通过，按负载分开记录，不能作为统一成功率。
- Rust 内核核心 996 项、POSIX 382 项库测试及 14 项集成测试通过。主机回归共 595 项，587 项通过，8 项跳过，0 项失败。跳过项涉及源码切片、已配置的 AArch64 构建、GnuPG 及进程组平台条件。测试套件有重叠，不将它们相加作为独立覆盖量。

## 复核

`measurements.json` 记录全部来宾尝试的内核和输入清单摘要、回执摘要、通过情况及部分观察。名称以 `combined` 开头的为原始 SDK 本机 SSD 样本，`volume` 为对应编号内核的挂载卷样本，`browser` 是动态 V2，`ipc-run-` 是静态三进程。不同快照的运行次数不可合并为最终版成功率。使用 `exact_final_sources` 识别本轮交付版本。调度时间取来宾诊断的 `finished_ns`，包含启动期，不能视作应用独占 CPU 时间。

本地归档仅含测试签名目录、内核与诊断材料，未提交到仓库。将 `browser-runtime-evidence.zip` 解压至空目录后，在工程根目录执行下列命令。复核器校验每次运行与内核摘要，按当前源码验证最终版目录和成功样本的受保护二进制报告。历史快照和失败样本保留原裁决。复核不会启动 QEMU。

```sh
export EVIDENCE=/path/to/extracted-archive
(cd "$EVIDENCE" && shasum -a 256 -c SHA256SUMS)
python3 -B docs/handoffs/2026-12-12-browser-runtime/replay.py "$EVIDENCE"
```

宿主复测使用固定 Rust 工具链。最后一条正式布局检查在当前约束下应返回退出码 2。

```sh
export RUSTC="$(rustup which rustc)"
export CARGO="$(rustup which cargo)"
export PATH="$(dirname "$CARGO"):$PATH"
cargo test --offline --locked -p cyxia-kernel-core --lib --features v0303-browser-runtime-trial
cargo test --offline --locked -p cyxia-posix --features linux-elf,native-ipc-trial \
  --lib --test native_process --test native_stream --test native_ipc_abi
python3 -B -m unittest tests.host.test_browser_runtime_bundle tests.host.test_browser_runtime_vm \
  tests.host.test_native_dynamic_output tests.host.test_native_owner_ipc_fixture \
  tests.host.test_native_owner_pipe_continuation tests.host.test_file_owner_turns \
  tests.host.test_file_owner_copy tests.host.test_chromium_window_maintenance
python3 -B tools/chromium_port.py layout-check --sandbox-profile cyxiaos-arm64-small-va
```

### 参考包分页准备

真实参考包为 Debian Chromium 156.0.8078.149。首个本地副本的 `resources.pak` 与锁定摘要不符，保留原文件，改用已有的同摘要重建副本。使用独立传入的闭包 SHA-256 复核 90 个 ELF 与 11 个资源，共 342,268,871 字节、132 个不同分片。主文件 196,348,912 字节，分为 24 片。Rust 检查器调用分页加载器准备全部 73,861 个页面，其中主文件 48,565 页。这只证明宿主分页准备成功，不能用于授予运行权限。

```sh
export PACKAGE=/path/to/verified-reference-package
export PARTS=/path/to/new-directory
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/target}"
cargo build --offline --locked -p cyxia-posix --features linux-elf --example check_segmented_runtime
python3 -B tools/chromium_segmented_runtime.py stage --package "$PACKAGE" \
  --closure-sha256 83dfd4fbb14c1f3956c52480bc882c5b7c3442ce6c7393aea5a9a510c31d99cf \
  --directory "$PARTS" --checker "$CARGO_TARGET_DIR/debug/examples/check_segmented_runtime"
```

### 重建本机试验

两个独立入口为 `tools/native_browser_runtime_fixture.py` 与 `tools/native_owner_ipc_fixture.py`。使用各自的全新输出目录，调用 `prepare --clang /usr/bin/clang --rustc "$RUSTC" --output "$FIXTURE"`。动态 V2 还需传入 `--loader "$LD_SO"`，使用项目固定的 AArch64 加载器。分别选择 `v0303-browser-runtime-trial` 和 `v0303-native-ipc-trial`。

将 `CYXIA_CONTROL_PLANE` 设为 `off`，将 `CYXIA_STARTUP_CATALOG_DIR` 设为对应的 `$FIXTURE/catalog`。按 `tools/linux_process_native_ci.py` 的两次构建流程提取首次构建的生命周期消息，用 `tools/v0303_linux_process_fixture.py sign-lifecycle` 对测试目录签名，再次构建并核对两次构建记录及签名。归档内 `checks/bench_browser.py`、`checks/bench_dynamic.py` 和 `checks/ipc_build.py` 保留了本机执行参数，依赖本机工具路径和输入，不是可移植 CI。

动态 V2 调用 `run --qemu "$QEMU" --qemu-source "$QEMU_SOURCE" --kernel "$KERNEL" --fixture "$FIXTURE" --output "$CAPTURE"`。IPC 调用 `guest --qemu "$QEMU" --kernel "$KERNEL" --fixture "$FIXTURE" --output "$CAPTURE" --timeout 60`，再用 `verify-report --capture "$CAPTURE"` 复查。每轮使用新的输出目录和一次性磁盘。

## 下一步

1. 在同一签名 SDK 上区分 CPU0 冷启动和 FILE 运行期超时，先保住计费和清理，再用足够的相同输入样本验证吞吐与稳定性。
2. 把分片图绑定到来宾签名目录、FILE 固定租约和按需缺页。重新计算常驻页、物理页表和内核元数据上限。
3. 将独立动态进程与三角色执行环境接通，验证共享内存 FD、撤销、阻塞唤醒、Mojo 和原生沙箱。随后在 Chromium 158 目标包上验证 V8 与多进程手测准入。
