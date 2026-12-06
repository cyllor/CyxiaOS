# R3 CDCF 驱动注册、设备绑定与完成回收

本文记录首轮实现。随后补齐的驱动移植、复位后重连、中断风暴保护、持久化与性能实测见[第二轮实现和验证](v0302-r3-cdcf-gaps.md)。

设计依据是 `attachment-r3-cdcf` 提交 `b06c713e544daf81187bd61d62436b00780cc599` 下 `docs/design/v0.30.2-attachment-r3-cdcf` 的 F08 §8.11A 与 F15 §11.13。本轮落地范围为五类内建 VirtIO 驱动、桌面存储的 CDI v1，以及一项显式选择的 Linux 环形队列通知兼容能力。

## 十项实施结果

| 项 | 生产入口或验证入口 | 行为 |
| --- | --- | --- |
| 1. 注册与匹配 | `crates/contracts/src/virtio.rs`、`virtio/native_catalog.rs` | 网卡、块设备、熵源、显示、输入共用同一张注册表。按来源、运行域和硬件匹配条件筛选，再按精确性、优先级和稳定 ID 决定候选。 |
| 2. 双总线绑定 | `virtio_platform.rs`、`platform-pc/src/pci.rs` | ARM 在取得物理功能占用位后复读身份。x86 在 BAR 探测和启用阶段复核身份，启用前还复读 BAR、VirtIO 窗口和通知乘数。 |
| 3. CDI 块请求 | `driver-virtio/src/cdi.rs`、`kernel/src/desktop/storage.rs` | 生产检查点通过现有暂存授权提交 READ、WRITE 和 FLUSH。请求键包含队列实例、持有任务及代际、原授权和序号。同键重试核对写入内容、操作和原绝对截止时间。 |
| 4. DMA 边界 | `driver-virtio/src/dma.rs`、`queue.rs`、`net.rs`、`gpu.rs` | 编程队列前检查整段物理地址、设备地址掩码和页布局。每个描述符由固定槽、页内范围和设备读写方向生成。 |
| 5. 完成与恢复 | `BlockSessionV1`、`BatchedBlock` | 已完成读可按原键取回，ACK 一次释放槽位。尚未发布的请求可撤回。等待超时保留在途状态，失去完成依据后封住新提交，复位结果与原操作结果分别保留。 |
| 6. 离线构建与收据 | `tools/cdcf_dpt.py`、`kernel/build/cdcf-policy.json` | 开发构建清单固定两个包的源码表摘要、兼容来源与许可、固件准入条件。生成收据时，用 Cargo 的实际目标和 rustc dep-info 核对源码，再核对 ELF 只读段内的构建摘要与配置。 |
| 7. Linux API 适配 | `virtio/compat_catalog.rs`、`driver-virtio/src/linux_ring.rs` | 固定 Linux v6.6 的 `vring_need_event`。专用登记 `cyxia.virtio.rng.linux-event-idx` 要求现代 QEMU MMIO 熵设备、显式选择及实际协商 EVENT_IDX。普通启动使用原生登记。 |
| 8. 保护域准入 | `Registration::admit`、`MmioDevice::bind_for`、`enable_polling_for` | 在设备副作用前检查域。当前登记允许可信内核域，EL0 代理与设备直通均在准入处拒绝。 |
| 9. 控制面开关与原生 I/O | `dma_fixture.rs`、`tools/verify_cdcf_devices.py`、`tools/os_smoke.py` | AArch64 用串口、QEMU 设备模型、MMIO 与停止证据检查真实队列。x86 用同一块专用数据盘跨进程重启，检查持久文件。 |
| 10. 复核与交付 | `tools/test_cdcf_dpt.py`、`tools/test_verify_cdcf_devices.py`、`tests/host` | 双配置宿主测试、上游差分、独立设备记录、内核 ELF 与 SHA-256 清单一并保留。 |

## 发现与绑定

`NativeDevice` 统一 MMIO 和 PCI 的设备类型与最小配置区长度。启动服务需要一块磁盘、一个熵源、一张网卡或一个显示设备时，遇到多个同类候选就拒绝选择。键盘与指针各自占用一个输入源。

AArch64 在板级映射内逐个读取现代 VirtIO 头部，绑定前复读设备和厂商身份。每个物理功能只能取得一次占用位。早期 KASLR 熵源在硬件复位、队列关闭得到确认后交还占用位，失败则保留占用。x86 在启用 PCI 总线主控前复核设备、修订、子系统与 BAR。启动时可跳过匹配有歧义的服务，寄存器编程错误沿内核原有的故障路径处理。

## 提交与回收

单链和批量队列在发布描述符、处理完成之前核对传输实例。每次复位都作废旧实例。批量回执同时标识本次启动内的队列实例、槽号和槽代际。只有原队列能用真实完成回执归还相应槽位。单链响应在设备完成并交回所有权后清除本次可写范围，下一次短写不会带出旧请求数据。

桌面存储仍以一次在途请求推进两次持久化屏障。迁移到可保留完成的队列后，固定 DMA 区由 5 页增至 19 页，实增 57,344 字节。在本次 AArch64 宿主编译配置下，`BlockSessionV1` 为 1,640 字节。

`kernel/build/cdcf-policy.json` 是本地开发构建的信任根。驱动或契约包内容改变时，构建器报告包名、登记摘要和实测摘要，便于复核差异后更新。两包的许可证记录为 `NOASSERTION`，构建策略范围为 `internal-build-only`。对外分发另需许可审查。

## 复核入口

宿主回归覆盖同槽同代际跨队列、错设备提交、复位后迟到回执、PCI 身份或 BAR 改变，以及响应尾部复用。

```sh
cargo test --locked --offline -p cyxia-contracts -p cyxia-driver-virtio \
  -p cyxia-platform-pc -p cyxia-platform-virt -p cyxia-net-transport \
  --features cyxia-driver-virtio/linux-ring-compat,cyxia-net-transport/tls
python3 -B tests/host/test_cdcf_linux_ring.py
python3 -B tests/host/test_checkpoint_reuse.py
python3 -B -m unittest discover -s tools -p test_cdcf_dpt.py
python3 -B -m unittest discover -s tools -p test_verify_cdcf_devices.py
```

x86 图形内核通过 `tools/os_x86.py build --profile release --graphics` 构建，核心读写场景由 `tools/os_smoke.py --scenario core` 运行。双磁盘和双熵源场景应各出现一条 `PCI_BIND_REJECTED`，两个输入源仍应就绪。AArch64 的 `tools/verify_v020_panic_stop.py --with-dma` 检查四核停止证据和网卡、块设备、熵源的复位寄存器。`tools/verify_v020_el1_kaslr.py` 分别覆盖健康熵源、缺失熵源和全零熵源。

对 AArch64，显式选择 `v0302-cdcf-native-selftest` 或 `v0302-cdcf-ring-selftest` 构建专用诊断镜像，`CYXIA_CONTROL_PLANE=off` 可验证独立启动。使用 Cargo 的 `--message-format=json-render-diagnostics` 保存输出，在对应产物仍保留时生成收据。QEMU 判定器须使用经核对的二进制 SHA-256。`--without-event-idx` 用同一兼容镜像验证设备缺少协商位时的拒绝。

```sh
python3 -B tools/cdcf_dpt.py artifact --elf "$elf" --cargo-messages "$cargo_log" --output "$receipt"
python3 -B tools/cdcf_dpt.py verify --elf "$elf" --receipt "$receipt"
python3 -B tools/verify_cdcf_devices.py --elf "$elf" --output "$run" \
  --qemu-sha256 "$qemu_sha" --mode linux-event-idx
```

本轮的构建收据、串口、设备观测、宿主日志与复核摘要在 `artifacts/v0302-cdcf-ten-20261206/`。上游参考函数、原许可和固定修订保存在 `crates/driver-virtio/compat/linux-v6.6/`。 [Linux v6.6 原始头文件](https://github.com/torvalds/linux/blob/ffc253263a1375a65fa6c9f62a893e9767fbebfa/include/uapi/linux/virtio_ring.h)

F15 §11.13 的 CDCF-T01–T20 和 V302-DB01–08 仍属于 `NOT_RUN` 的正式候选，G1 为 `NOT_READY`。本轮提供相应实现范围内的开发证据。通用驱动移植、EL0 受保护接口、IOMMU 隔离组、热拔插/更新、非一致性 DMA、实体硬件和成对性能指标仍待分别实现或取证。
