# CyxiaOS 本地安装工具

安装介质在 AArch64 QEMU virt 上启动。安装程序运行在客体 UEFI 中，使用固件的块设备接口写入本地虚拟磁盘。移除安装介质后，系统盘内的 `EFI/BOOT/BOOTAA64.EFI` 自行加载内核。启动不依赖主机上的内核 ELF 或 QEMU `-kernel` 参数。

目前仅支持 `virt-10.2`、4 个 Cortex-A53、256 MiB 内存、GICv2、EL1 和 QEMU 提供的设备树。尚未适配实体主板、Apple Silicon 原生启动、x86、双系统或保留现有分区的安装。请只用可信的本地构建和专用空白 raw 文件。镜像未签名，CRC 和构建摘要用于发现损坏，无法证明发布者身份。

## 使用

在项目根目录执行。构建环境沿用 `python3 -B tools/doctor.py`，另需能生成 AArch64 COFF 的 Clang、Rust 工具链内的 rust-lld 及 mtools 的 mformat、mmd、mcopy。运行需要 QEMU 10.2.2 和 EDK II，启动命令默认查找 QEMU 安装目录的 `share/qemu/edk2-aarch64-code.fd`。其他布局可在 `install` 和 `boot` 后附加 `--firmware /path/to/edk2-aarch64-code.fd`。

1. 选择内核配置。使用 `--shell` 构建现有 `legacy-desktop` 交互参考配置，可在串口使用文件命令。省略该选项保留内核默认特性。默认内核缺少部署启动授权时进入 `SECURE_DEGRADED`，此时输入 `status` 可查看状态。安装不会生成或授予启动权限。
2. 在交互终端运行以下命令。镜像输出路径必须是新路径，安装目标不存在时会创建 32 MiB 空白文件。可使用已有的 32 至 1024 MiB、按 512 字节对齐、内容全零的普通文件。

```sh
mkdir -p artifacts
python3 -B tools/local_install.py build --shell artifacts/install.raw > artifacts/install.json
python3 -B tools/local_install.py install artifacts/install.raw artifacts/system.raw
```

3. 对照终端打印的目标绝对路径，确认 PCI 00:02.0 为预期目标。输入大写 `INSTALL 2` 并回车，直接回车可取消。等待 `INSTALL_OK` 和模拟器退出。写入期间不要中断。宿主程序固定将只读安装介质接到 PCI 00:01.0，只有槽位 2 的 VirtIO 块设备可作为安装目标。
4. 不挂载安装镜像，直接启动本地系统。按 Ctrl+] 退出。交互版看到 `cyxia:/>` 后可输入 `help`。

```sh
python3 -B tools/local_install.py boot artifacts/system.raw
```

### 保存 Shell 数据

正常启动时系统盘只读。交互配置默认使用内存文件系统。需要保存文件时，首次用 `storage.py` 创建独立的 2 MiB 数据盘，以后每次启动挂载同一文件。

```sh
python3 -B tools/storage.py artifacts/data.raw
python3 -B tools/local_install.py boot artifacts/system.raw --data artifacts/data.raw
```

在客体内执行 `write /proof local-boot` 和 `storage checkpoint`，等到 `STORAGE_DURABLE` 后退出。重新启动并执行 `cat /proof` 应读回 `local-boot`。数据盘使用原生 VirtIO MMIO 驱动，沿用[检查点语义](persistent-storage.md)，没有自动保存。

## 写盘与恢复

- `tools/local_install.py` 复用现有内核构建、CDCF 校验和 ELF 物理段检查。系统镜像采用 MBR 和从 1 MiB 处开始的 FAT16 EFI 系统分区。较大磁盘的剩余空间不分配。构建命令输出内核、系统镜像和安装介质的 SHA-256。
- `tools/installer/install.c` 核对启动设备路径、目标 PCI 设备、介质代际、容量、可写性和负载 CRC。确认前后各扫描整盘一次。客体按最多 64 KiB 同步写入，刷盘后逐字节比对，最后写入并验证 LBA 0。目标只容许全零，末尾连续零扇区可省写。固件接口遵循 [UEFI Block I/O](https://uefi.org/specs/UEFI/2.11/13_Protocols_Media_Access.html)。
- 取消或预检拒绝时没有发出写操作。如显示 `FAILED`、写入时中断或没有确认完成，磁盘状态未知。保留该文件供检查，另选新的空白文件重试。没有自动回滚或断电原子性保证。已安装盘和部分写入的非空盘都拒绝覆盖。
- `tools/installer/boot.c` 校验内核负载，预留固定物理范围，取得当前内存图并退出[UEFI 启动服务](https://uefi.org/specs/UEFI/2.10/07_Services_Boot_Services.html?highlight=exitbootservice)，按现有裸机入口契约转入 `0x40200000`。此路径依赖 virt 的设备树位置和硬件布局。

## 复验

```sh
python3 -B tools/test_local_install.py
python3 -B tools/verify_local_install.py artifacts/install.json --shell
```

验证默认配置时，构建和复验两条命令均省略 `--shell`，使用新的镜像与 JSON 路径。验证器只在临时目录创建目标盘，检查完整盘摘要、移除介质后冷启动、只读状态查询或 Shell 数据恢复、错误确认、重复安装和末扇区非空拒绝。QEMU blkdebug 在写入途中注入 I/O 错误，核对部分内容已落盘且分区表未发布。

本工具属于启动前的独立介质路径。对应 R7.12 的 F01 启动输入、F08 设备操作、F05 持久化次序、F13 授权边界和 F15 证据范围。没有改变运行期内核权限、持久化格式或正式验收结论。QEMU 测试只覆盖上述虚拟配置。
