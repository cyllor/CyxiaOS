# QEMU 工具环境修复记录（L9，2026-12-16，Guest 启动前）

## 触发

首次固定运行（OUT=/Volumes/CyxiaOS-v0303-Cache/lane-9/rt-default-head-20261216）在
QEMU 身份认证阶段失败：`git apply --reverse --check cyxia-mttcg-cntpct.patch` 返回 1。
result.json：status=FAIL、guest_execution=false、cases={}。**没有启动任何 Guest**，
三场景未消耗；该目录的 plan/source/result 原样保留为环境预检失败记录（见
[precheck-fail](precheck-fail/)，不计为行为 RED）。

## 调查结论

1. 原二进制 `build/qemu-system-aarch64`（SHA-256
   `e5be7d6a2383d7ba75553e22579f1717675ed37f82be259ac8a42235bf0877b7`，
   32,425,712 B，mtime 2026-11-06 19:27）只含 per-vCPU PMU 补丁：
   `_helper_get_cp_reg64` 反汇编为 `ldrb w8,[x1,#0x15]; tbnz w8,#0x1`
   （仅测 ARM_CP_IO=1<<9），没有 CNTPCT 补丁要求的
   `(type & (ARM_CP_IO|ARM_CP_IO_READ_NO_BQL)) == ARM_CP_IO` 掩码比较。
   PMU 符号 `_cyxia_cpu_exec_start/stop/time_ns` 存在。
2. CNTPCT 补丁在仓库的引入提交为 `bb682915`（2026-11-27，"perf(v020): avoid BQL
   contention on MTTCG counter reads"），晚于该二进制构建日期（11-06）。
   PMU 补丁引入于 2026-10-26（0367ade3 等）。
3. QEMU 源树中 CNTPCT 三文件（target/arm/cpregs.h、helper.c、tcg/op_helper.c）
   mtime 为 2026-11-11 09:04，工作树 diff 只含 PMU 四文件——CNTPCT 未应用。
4. build 目录在 2026-11-11 04:00 被清理：meson-private/meson-info/各 lib*.a.p 为空，
   Makefile/.gdbinit/python/scripts 为指向已消失的
   /private/tmp/cyxia-v015-qemu-exact-20261106 的悬空符号链接；subprojects 中
   berkeley-softfloat-3、berkeley-testfloat-3、keycodemapdb 工作文件被删
   （keycodemapdb/.git 失效，git 回落到父 QEMU 仓库）。无法增量重建。

结论：该树/二进制是 CNTPCT 补丁引入前的旧工具，且构建目录残损；不满足当前生产
认证（QEMU_COMMIT `f8ed81651e61d9c2166df6121ce2af0f44f06b3e` + 双补丁固定摘要）。
这不是 PR#362 的行为问题，也不是 Guest 失败。

## 修复操作（全部在任一 Guest 启动之前）

1. 快照修复前状态到 /Volumes/CyxiaOS-v0303-Cache/lane-9/qemu-pre-repair/：
   原二进制（qemu-system-aarch64.e5be7d6a）、`git diff`（source-diff-before.patch）、
   status-before.txt、head.txt。
2. `git apply tools/qemu/cyxia-mttcg-cntpct.patch`：三文件干净应用。随后两个补丁
   `--reverse --check` 均通过；`git diff --name-only HEAD` 恰为双补丁的 7 个文件
   （accel/tcg/cpu-exec.c、cpu-common.c、include/hw/core/cpu.h、
   target/arm/cpregs-pmu.c、target/arm/cpregs.h、target/arm/helper.c、
   target/arm/tcg/op_helper.c）；`git diff --check` 干净。
3. 删除 build/ 内 4 个悬空符号链接与 3 个残损 subproject 目录；meson 按 wrap 固定
   revision 重新拉取（dtc 亦重新拉取）。
4. `../configure --target-list=aarch64-softmmu --disable-werror --disable-docs
   --enable-slirp`（exit=0；原 11-06 配置已随 meson-private 丢失，无法逐字复现，
   此为重建配置，日志 qemu-reconfigure.log）。
5. `ninja qemu-system-aarch64`：2057/2057 步，exit=0（日志 qemu-rebuild.log）。

## 修复后验证

- 首次重建二进制 SHA-256：`5c3c6bab68c8d1616c14d6100e5c1cdba754b48954c4396ad33f1f78c079c1ba`
  （36,412,368 B，2026-12-16 15:00）。
- CNTPCT 补丁已在二进制中：`_helper_get_cp_reg64` 反汇编为
  `ldr w8,[x1,#0x14]; and w8,w8,#0xfffe00; and w8,w8,#0xff8003ff; cmp w8,#0x200; b.ne`
  ——保留位 9（0x200）与位 23（0x800000）后与 ARM_CP_IO 比较，正是补丁条件。
- PMU 符号 `_cyxia_cpu_exec_*` 3 个存在。
- 源树 `git diff --name-only HEAD` 恰为双补丁 7 文件；双补丁反向校验通过。

### 版本字符串修复（v10.2.2 标签对象恢复）

首次重建的 `--version` 输出 "QEMU emulator version 10.2.2"，缺少认证要求的
`(v10.2.2-dirty)` 后缀。原因：QEMU 版本由 `scripts/qemu-version.sh` 调
`git describe --match 'v*' --dirty` 生成；该 QEMU 树的 v10.2.2 标签对象在
2026-11-11 清理中丢失（`git tag` 曾列出但 `git cat-file -t v10.2.2` 失败，
refs/packed-refs 均无有效对象），describe 报 "No names found"。
HEAD `f8ed8165…` 即仓库固定的 v10.2.2 发布提交（11-06 原构建曾输出
v10.2.2-dirty，证明标签原位于 HEAD）。恢复 annotated 标签：

```sh
git tag -a v10.2.2 f8ed81651e61d9c2166df6121ce2af0f44f06b3e \
  -m "QEMU 10.2.2 release tag (object restored 2026-12-16 after 2026-11-11 cleanup loss; commit is the pinned upstream release)"
```

随后 `git describe --match 'v*' --dirty` 输出 `v10.2.2-dirty`；删除
build/qemu-version.h 强制重新生成并 `ninja qemu-system-aarch64`（6 步重链接），
QEMU_FULL_VERSION 变为 `"10.2.2 (v10.2.2-dirty)"`。此为恢复工具真实身份，
未伪造版本：HEAD 确为固定发布提交，工作树确含双补丁（dirty）。

### 最终二进制与认证

- 重链接后二进制经 `xattr -c` + `codesign -f -s -`（宿主 quarantine 处置，
  见 host-blocker.md），最终 SHA-256：
  `a06346b96784fcb8989dd71f772d0a3d4b4cd5bbe162c923adb5de5d66058eb1`。
- `--version` 首行精确等于 `QEMU emulator version 10.2.2 (v10.2.2-dirty)`
  （rc=0，校验耗时 15.8 s）。
- `qemu_identity` dry-run 通过：upstream=f8ed8165…、双补丁摘要匹配、
  7 个变更文件摘要逐项记录（见 manifest）。
- 固定运行 run2 使用该二进制；三场景结果绑定此 SHA。

## 宿主 exec 阻塞（环境 blocker，修复后出现）

重建完成后（约 15:02 起），**任何新二进制的 exec 都挂起在 dyld 代码签名校验**：
`sample` 显示主线程停在 `dyld4::Loader::mapSegments → fcntl`（F_ADDFILESIGS 路径）。
对照实验：

- 新 QEMU `--version`：挂起 >45 s，0% CPU（sample 栈见 qemu-hang-sample.txt）。
- 修复前旧二进制的副本（同 CDHash、新 inode）`--version`：同样挂起 >4 min
  （qemu-old-hang-sample.txt，_dyld_start）。
- 新编译的 16 KB 最小 C 二进制（clang，ad-hoc 签名）：exec 挂起；清 xattr 并
  `codesign -f -s -` 重签后仍挂起。
- 既有已验证二进制（rustc/cargo/python3/clang/objdump）正常运行。

宿主负载采样（host-load.jsonl）显示其他 lane 的 QEMU 进程在 14:44–15:00 间仍有
短促运行；14:53–14:55 出现 XprotectService（34% CPU）、CodeSigningHelper、
XProtectBridgeService（14:55 启动）、mobileassetd/mds_stores 活动。syspolicyd
（pid 536）处于 uninterruptible 状态、无网络连接；amfid 无权限采样。阻塞疑似
宿主安全评估（XProtect/syspolicyd/AMFI）对新 CDHash 的校验停滞，非本 lane 可
修复（需 root 干预系统守护进程，超出 lane 权限）。

处置：启动 exec-probe.py 每 60 s 探针（最小二进制 + 新 QEMU --version，各带
超时），成功即继续固定运行；探针日志 exec-probe.jsonl。若持续阻塞，本 lane
交付环境修复与阻塞证据，三场景 Guest 取证记为未执行（NOT_RUN），不伪造结果。

## 边界与 caveat

- 新二进制与 11-06 旧二进制不同摘要；后续三场景结果绑定新 SHA
  5c3c6bab68c8d1616c14d6100e5c1cdba754b48954c4396ad33f1f78c079c1ba。
- 重建配置与原配置可能不同（原配置丢失）；认证绑定上游提交+双补丁源身份与
  版本字符串，工具剖面 PRODUCTION_PMU_CNTPCT。
- 共享工具树被恢复到仓库固定认证状态；其他 lane 的认证同样要求该状态。
- 修复前后未改动任何 CyxiaOS 生产源码、阈值、判据或重试计划。