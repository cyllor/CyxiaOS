# 宿主新二进制 exec 阻塞事件（2026-12-16，约 14:55 起）

**结论：宿主 AMFI/syspolicyd 自约 14:55 起拒绝或挂起所有新 ad-hoc 签名二进制的
代码签名校验。本 lane 的三场景 Guest 取证在该阻塞解除前无法执行；其他 lane 的
新构建脚本/测试二进制同样失败。此为宿主级事件，需 root/用户干预，超出 lane 权限。**

## 现象（本 lane 对照实验）

| 二进制 | 来源 | exec 结果 | AMFI 日志 |
| --- | --- | --- | --- |
| 新 QEMU 5c3c6bab…（36.4 MB） | ninja 重建，adhoc/linker-signed | `--version` 挂起 >45 s，0% CPU；sample 停在 `dyld4::Loader::mapSegments → fcntl` | 15:00:43 "is adhoc signed"，"unable to accelerate context"（non-fatal），无后续成功 |
| 旧 QEMU 副本 e5be7d6a…（32.4 MB，同 CDHash 新 inode） | cp 到缓存卷 | `--version` 挂起 >4 min；sample 停在 `_dyld_start` | 15:03:36 "is adhoc signed" → "code signature validation failed" |
| 最小 C 二进制 t（16 KB，clang 编译） | 新编译，adhoc | exec 挂起；清 xattr + `codesign -f -s -` 重签后仍挂起 | 15:06:04 "has no CMS blob?" → "Unrecoverable CT signature issue, bailing out"；15:10:38 重签后 "is adhoc signed" → "code signature validation failed" |
| MacData 卷最小二进制 l9-t | 新编译 | exec 挂起（12 s 超时） | 15:13:18 "Unrecoverable CT signature issue, bailing out" |
| 既有已验证二进制（rustc/cargo/python3/clang/objdump，均 adhoc 或 linker-signed） | 14:55 前已验证 | 正常运行 | 无新校验 |

## 跨 lane 影响（统一日志摘录，见 host-blocker-evidence/amfi-syspolicy-excerpt.txt）

14:55–15:16 共 34 条 "Unrecoverable CT signature issue"：

- 14:55:19 lane-3 `cyxia-kernel` build-script-build（缓存卷）
- 14:58:26 起约每 10 s 一次 `cyx-settlement-wake-*/wake`（MacData tmp，L1 测试二进制重试循环）
- 14:58:50 lane-6 build-script-build
- 15:07:51 lane-5 build-script-build
- 15:09:02 `cyx-zero-batch-*/batch`

即多个 lane 的新构建产物/测试宿主程序自 14:55 起全部无法 exec。

## 宿主安全子系统状态

- syspolicyd（pid 536）：uninterruptible 状态、0% CPU、无 TCP/UDP 连接；
  14:55:38 起反复 "Error checking with notarization daemon: 3"；
  14:55:50 "failed lookup: com.apple.bird.token"；15:08 起经 mDNSResponder
  做 getaddrinfo（use-failover）。
- XProtectBridgeService（pid 44649）14:55 由 syspolicyd 作为 XPC 服务启动；
  XprotectService 14:36 起运行（14:46 曾 34% CPU）。
- com.apple.CodeSigningHelper 14:53 启动；amfid（pid 26931）14:34 启动，
  无权限采样（需 root）。
- 网络本身正常：ping apple.com 53 ms、curl https://www.apple.com 200/0.27 s；
  但个别 TLS 连接慢（WebKit 15:10 connect_time 5705 ms）。
- softwareupdate 历史无近期安全更新（最近 2026-07-22 macOS 26.5.2）；
  XProtect.bundle 版本 5372（2026-11-07）。
- 系统扩展仅两个串口驱动（Prolific/CH34x），无第三方 EndpointSecurity 扩展；
  TeamViewer/ToDesk 远控在运行（未干预）。
- 无免密 sudo（`sudo -n` 失败），lane 无法重启 syspolicyd/amfid 或修改安全策略。

## 时间线对照（host-load.jsonl 采样）

- 14:44:10–14:44:15、14:46:39–14:46:44：其他 lane QEMU 短促运行（约 5 s，疑似
  版本/身份检查，成功）。
- 14:53:21–15:00:38：其他 lane QEMU 进程 2→5 个，持续约 7 min。
- 14:55:19：首条跨 lane AMFI "Unrecoverable CT signature issue"。
- 15:00:43 起：本 lane 新 QEMU/旧副本/最小二进制 exec 全部挂起或失败。
- 15:12 起：exec-probe.py 每 60 s 探针（最小二进制 15 s 超时 + 新 QEMU
  --version 25 s 超时），前两轮均超时；探针最多 40 轮，成功即写
  exec-unblocked.marker 并继续固定运行。

## 解除时间线（间歇性阻塞）

- 15:12–15:14：exec-probe 第 0/1 轮，最小二进制与 QEMU --version 均超时。
- 15:17:19：探针第 3 轮两者均 rc=0（QEMU 5c3c6bab… 当时输出尚缺 dirty 后缀）。
  阻塞呈间歇性：新 CDHash 校验有时通过、有时挂起。
- 15:20 左右：恢复 v10.2.2 标签并重链接后，新 CDHash 72b058fc… 的 --version
  再次挂起（30 s 超时）——每个新二进制都需重新校验。
- 15:24 左右：对重链接二进制 `xattr -c` + `codesign -f -s -`（与 L6 lane 实证
  的处置一致），最终 SHA a06346b9…；--version rc=0，校验耗时 15.8 s，
  版本字符串精确匹配。随即启动固定运行 run2。
- 已验证二进制的缓存校验持续有效（t 复跑 exit=0）。
- run2（15:25 起）：periodic-on 无符号构建 4m41s 完成；签名重建的 kernel
  LTO rustc 自启动即 0% CPU 停滞，600 s 判定器构建超时，run2 FAIL，
  guest_execution=false、cases={}——**未启动任何 Guest**（见 run2-build-fail/）。
  孤儿 rustc 采样（rustc-hang-sample.txt）显示其约 10 min 后恢复计算
  （codegen/memmove 活跃），疑似缓存卷（Disk Image 协议）I/O 停滞或
  安全扫描持锁；已清理该孤儿进程。
- 15:38–15:42：新最小二进制 t3 exec 超时（25 s/90 s），清 xattr+重签无效；
  阻塞复发。syspolicyd 仍反复 getaddrinfo 同一主机名，trustd 大量
  SecKeyVerifySignature。
- 15:43 起：window-launcher.py 每 30 s 以唯一新二进制探测 exec 窗口。
- 15:50:27：window-launcher 第 8/9 轮连续成功（exec 0.6/0.7 s），窗口确认；
  15:50:4x 启动固定运行 run3。run3 仍于 periodic-on 无符号构建 600 s 超时
  （AMFI 复闭 + 缓存卷 I/O），guest_execution=false（见 run3-build-fail/）。
- 16:05:25：readiness-probe 第 17 轮达标（exec 3.4 s、parallel_builds=0），
  启动 run4。run4 于 prepare 阶段 security-profile 辅助二进制运行 10 s 超时
  （AMFI 校验 >10 s，窗口复闭），guest_execution=false（见 run4-prepare-fail/）。
- 16:0x：复测新二进制 exec 仍 15 s 超时；parallel_builds=0 时 AMFI 依旧关闭，
  确认非负载驱动、需 root 干预 syspolicyd。

## 最终判定

四次固定运行尝试（run1 认证、run2/run3 构建、run4 prepare）均在启动任何 Guest
之前失败，`guest_boots_consumed=0`。AMFI 新二进制校验持久阻塞（窗口仅短暂闪烁），
缓存卷 ExFAT 95% 满致 I/O 退化，二者均需 root/用户干预，超出 lane 权限。
三场景记 NOT_RUN，不伪造结果。QEMU 工具已修复就绪（a06346b9…，双补丁认证通过），
环境恢复后可直接重跑。详见 [report.md](report.md) 与 [manifest.json](manifest.json)。

## 第二根因：缓存卷 I/O 退化（构建超时）

run2/run3 的 600 s 构建超时并非 AMFI，而是缓存卷读 I/O 停滞：

- 缓存卷 `/Volumes/CyxiaOS-v0303-Cache`（disk8s1，APFS）是一个 **sparsebundle
  disk image**，后端文件位于 `/Volumes/VirtualHost/CyxiaOS/build-cache/v0.30.3/
  CargoCache.sparsebundle`（20 GiB）。
- `/Volumes/VirtualHost`（disk4s4）为 **ExFAT over USB**（fskit），**95% 满**
  （511 GiB/541 GiB，仅余 30 GiB）。ExFAT 近满 + sparsebundle 多 band 文件 +
  并行 I/O 导致吞吐崩塌。
- 实测冷读：缓存卷 rlib 1.95 MB/s、QEMU 副本 4.5 MB/s；同物理盘上的 MacData
  （APFS，disk6s1）缓存读 431 MB/s。iostat disk4 仅 0.3–0.65 MB/s、24–41 tps。
- 停滞 rustc 采样（rustc-hang2-sample.txt）显示工作线程在
  `object::read::archive::ArchiveFile::parse` / `ar_archive_writer` 的 mmap
  页错误上等待（0% CPU），即从缓存卷读 rlib 的 I/O 阻塞，而非 AMFI。
- 当时有 8 个其他 lane 的 cargo/rustc 进程并行 hammering 同一 sparsebundle。
- 低 contention 时构建可完成：预构建 6m47s（14:36）、run2 无符号 4m41s（15:20）
  均在该卷成功；高 contention 时 LTO 读 rlib 超过 600 s 判定器构建期限。

处置：readiness-probe.py 每 45 s 检测三项——AMFI exec 窗口（新二进制 12 s 内
成功）、缓存卷冷读吞吐 > 15 MB/s、并行 cargo/rustc <= 3——同时达标写
run4-ready.marker，由主代理启动 run4。最多 30 轮。

## 处置与边界

- 本 lane 未重启任何系统守护进程、未改安全策略、未杀其他 lane 进程。
- QEMU 工具树已恢复到仓库固定双补丁认证状态（见 qemu-environment-repair.md）。
- 对 QEMU 二进制的 xattr 清除/重签只改扩展属性与嵌入签名，不改代码字节；
  最终 SHA 逐项登记。构建脚本若再遇 quarantine SIGTERM，按 L6 实证处置
  （xattr -c + 重签），不改判定器/阈值/重试计划。
- 历史失败记录（70e44793/8b56105b/b65）原身份保留；不伪造结果、不以构建成功
  冒充业务 PASS。
- 若阻塞复发且无法在运行内恢复：受影响场景如实记录失败阶段（构建/启动），
  不消耗额外 Guest 重试。

## 证据文件

- amfi-syspolicy-excerpt.txt：统一日志摘录（14:55–15:16，AMFI/syspolicyd/XProtect）。
- qemu-hang-sample.txt / qemu-old-hang-sample.txt：挂起进程 sample 调用栈。
- exec-probe.py / exec-probe.jsonl：探针脚本与逐轮结果。
- host-load-sampler.sh / host-load.jsonl：宿主负载采样（含 QEMU 进程计数时间线）。
- 完整原始日志：/Volumes/CyxiaOS-v0303-Cache/lane-9/amfi-log-full.txt（20,965 行，
  不提交，SHA-256 见 manifest）。