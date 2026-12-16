# F02 L8 外置卷空间审计与进一步清理候选评估（2026-12-16）

- Lane：L8（环境审计，只读审计 + 本报告，不编辑生产源码）
- 工作树：`/Volumes/MacData/CyxiaOS/v0.30.3/worktrees/work-f02-l8-env-audit`
- 分支：`work/f02-l8-env-audit`，审计基线 HEAD `58448207`（= 系统盘主线 `work/v0303-unified-integration` 当前提交）
- 数据时点：2026-12-16 约 14:35–15:25（本地）。**并行会话随时改变状态，任何执行前必须 live 复查。**
- 红线遵守：本 lane **未执行任何删除**；未 push；未改系统盘；未触碰 10 棵活跃 `work-f02-l*`；未执行 V0.30 迁移；未改 `.cargo`/`cyx-local`。所有破坏性操作仅列候选待批准。

---

## 0. 结论速览

| 项 | 结论 |
|---|---|
| MacData 余量 | 64.6Gi（67% 已用），v0.30.3 占约 98.5G |
| 最大可再生块 | 旧工作树内实体 `target` 构建目录 ≈ **29.9G**（MacData） |
| 可删工作树候选 | **18 棵**「干净 + 已并入主线 + 无锁 + 无进程占用」，合计 ≈ **21.6G**（待批准） |
| tmp 可清 bulk | 13 个 patch 运行目录 ≈ **23.4G**，但**当前 patch 保全不完整**（5 个内容缺口），须先补全保全再批删 |
| history/private-tmp | 31G 归档中 ≈ **13G** 为可再生 `*-target` 构建目录；其余为日志/zip/patch/.git 快照等证据，默认保留 |
| sparsebundle 压缩 | `CargoCache.sparsebundle` 实占 18G ≈ 活数据 18.2Gi，`hdiutil compact` 预期收益 **≤ ~0.5G**（边际）；真正大头在 VirtualHost 其他目录 |
| VirtualHost 95% 真因 | `CyxiaOS/build-cache` **159G**（bundle 仅 18G + chromium-build-158 **136G** + chromium-downloads **4.2G**）、`CyxiaOS-V0.30` **186G**、`cyxia-build` **54G**（其中 target-L2…L10 ≈52.6G）、`CyxiaOS-V0.30.3-Code` 孤儿副本 **20G** |
| 10 并行 lane 空间 | 单 lane 全量构建 ≈2.5–4.5G，10 lane ≈25–45G；默认落 MacData（cyx-run 行为），64.6G 余量偏紧；批准候选清理后 ≈86G 宽裕。缓存卷有效余量仅 31.7G（受 VirtualHost 钳制），放不下 10 份独立 target |

---

## 1. 卷容量快照（df -k 精确值）

| 卷 | 总块(1K) | 已用 | 可用 | 使用率 | 备注 |
|---|---|---|---|---|---|
| `/`（系统盘） | 228Gi 级 | 12Gi | **48Gi** | 20% | APFS 密封快照口径；V0.30 迁移（独立任务）可再释放 ~22G |
| `/Volumes/MacData` | 204,800,000 | 136,896,284 | **67,772,828 (64.6Gi)** | 67% | 源码/worktree/tmp/归档主战场 |
| `/Volumes/VirtualHost` | 566,945,024 | 533,737,472 | **33,207,552 (31.7Gi)** | **95%** | 承载 CargoCache.sparsebundle 及大量旧构建 |
| `/Volumes/CyxiaOS-v0303-Cache` | 134,012,888(上限) | 19,124,760 (18.2Gi) | **33,206,468 (31.7Gi)** | 37% | 稀疏映像，见下方钳制机制 |

### 1.1 缓存卷关键机制（审计发现）

- 缓存卷是稀疏磁盘映像：backing = `/Volumes/VirtualHost/CyxiaOS/build-cache/v0.30.3/CargoCache.sparsebundle`（`hdiutil info` 证实，disk7→disk8）。
- APFS 容器内部未分配空间高达 **117.9GB**（`diskutil apfs list disk8`），卷无快照（`listSnapshots`/`tmutil` 均空）。
- 但 df 可用 **33,206,468K ≈ VirtualHost 可用 33,207,552K**（差仅 1,084K）：**稀疏映像的有效增长空间被宿主卷剩余空间钳制**。向缓存卷写入超过 ~31.7G 的新数据会因 VirtualHost ENOSPC 失败。
- 推论：缓解缓存卷/VirtualHost 的唯一有效路径是**释放 VirtualHost 上的实体占用**（清理可再生内容 + 压缩 bundle 回收 band），而不是在缓存卷内部腾挪。

---

## 2. MacData `CyxiaOS/v0.30.3` 占用分解（du -sh 实测）

| 目录 | 占用 | 性质 |
|---|---|---|
| `history/` | **31G** | 20261213 会话 salvage 归档（不可再生证据为主，含 ~13G 可再生构建目录，见 §4） |
| `worktrees/` | **43G** | 60 棵：10 棵活跃 `work-f02-l*`（各 227M 纯源码，尚无 target）+ 48 棵非活跃 ≈40.8G（其中实体 target ≈29.9G 可再生，源码 ≈13G 不可再生，见 §3） |
| `tmp/` | **24G** | 13 个含 patch 运行目录 ≈23.4G bulk + 小目录/日志（见 §5） |
| `repo/` | 467M | MacData 独立仓库 git 对象，**保留** |
| `artifacts/` | 38M | 设计/CI 证据（main/ 下 6 组），**保留** |
| `migration-20261213/` | 4.2M | 迁移记录，**保留** |

`history/` 细分：`private-tmp` 31G、`archives` 214M、`user-tmp` 39M、`snapshot-metadata` 2.4M、`browser-10-handoff` 60K。

MacData 其他占用（审计旁证）：`CyxiaFS` 61M、`BakUdisk` 2.6G、`CyxiaOS/build-cache` 1.2G（content-shell 旧缓存，2 目录）。MacData 总用 130.5G 中 v0.30.3 约 98.5G，其余 ~32G 为上述及卷系统目录。

---

## 3. 工作树逐棵审计（48 棵非活跃；10 棵活跃 `work-f02-l*` 一律不动）

核对方法（每棵）：`git rev-parse HEAD`、`git status --porcelain`（区分已跟踪改动/未跟踪）、`merge-base --is-ancestor HEAD 58448207`（系统盘主线）、`stash list`、repo `.git/worktrees/*/locked`、`ps` 构建进程、gitdir HEAD mtime。

**占用与活动证据**：审计期间无 cargo/rustc/ninja 进程；全部工作树无 locked；非活跃树 HEAD 最后修改均 ≤2026-12-15（最近：specialist-dispatch 12-15 21:32、ci-resume 12-15 19:52），活跃 10 棵为 12-16 14:30。

**stash 归属澄清**：所有树 `stash list` 显示同 3 条（V0.30.1/V0.30.2 时代），`rev-parse --git-path refs/stash` 均解析到 `repo/.git/refs/stash`（packed-refs 共享）——为**仓库级共享 stash，非各树私有**。移除工作树不影响它们；**这 3 条 stash 是未提交工作，必须保留，不得 prune。**

### 3.1 可删候选：18 棵（干净 tracked=0/untracked=0 + 已并入主线 + 无锁 + 无进程）

> 全部 HEAD 均为 `58448207` 祖先，移除工作树不丢任何提交。named-branch 树移除后**分支 ref 保留**（本 lane 不建议删分支）。`cyx-merge` 树的 target 是指向缓存卷的符号链接，移除树不影响缓存卷数据。**待批准，本 lane 不执行。**

| 工作树 | HEAD | 总占用 | 其中 target | 类型 |
|---|---|---|---|---|
| work-v0303-rt-first-20261215 | ca2fc673 | 4.42G | 4.19G | named |
| work-v0303-chromium-production-20261214 | c8f1182d | 3.94G | 3.74G | named |
| work-v0303-timeout-20261215 | 4ea55931 | 3.61G | 3.38G | named |
| work-v0303-opt-read-resolve-20261215 | baf7a7e3 | 2.64G | 2.41G | named |
| work-v0303-unified-prs-20261214 | 8abf5831 | 1.59G | 1.39G | named |
| work-v0303-chromium158-x11-20261213 | 9cc4c2a3 | 1.30G | 678M | named |
| work-v0303-cold-boot-pr-20261215 | 86f00291 | 1.00G | 790M | named |
| review-read-baf7a7e3-20261215 | baf7a7e3 | 994M | 762M | detached |
| work-v0303-chromium158-cosmic-wayland-20261213 | bd109d29 | 829M | artifacts/ 685M（gitignore） | named |
| work-v0303-consolidate-design-20261214 | e77c66a8 | 198M | — | named |
| CyxiaOS-v0303-superpowers-20261213 | 1ac24a3c | 173M | 34M | named |
| CyxiaOS-v0303-cyxopt-20261213 | 45e73747 | 151M | — | named |
| chromium-sandbox-control-20261214 | bd109d29 | 144M | — | detached |
| cyx-merge-v0303.EnFmjVHD-tree | 3120cdbc | 141M | symlink→缓存卷 | detached |
| work-v0303-refactoring-design-sync-r1-20261213 | a71ba200 | 143M | — | named |
| CyxiaOS-v0303-ci-efficiency-20261213 | a30b0dea | 141M | — | named |
| CyxiaOS-v0303-askmatt-20261213 | 01ff0993 | 140M | 空目录 | named |
| cyx-review-askmatt-20261213-fetch-guard | 65a1b365 | 140M | — | detached |

**合计 ≈21.6G（22,659,724K）**，其中实体构建产物 ≈17.3G + cosmic-wayland artifacts 685M。
建议执行方式（批准后）：逐棵 `git -C repo worktree remove <路径>`（干净树可直接 remove；拒删时再人工复核），不删分支、不 prune stash。

### 3.2 保留：干净但未并入主线（2 棵）

| 工作树 | HEAD | 占用 | 原因 |
|---|---|---|---|
| ci-resume-content-shell-3d694279-j10 | 8ad7b74b | 533M（target 306M） | 分支 `ci/resume-content-shell-3d694279-j10` **未并入**主线 |
| work-v0303-specialist-dispatch-20261215 | ff3ca410 | 232M | 分支 `work/v0303-specialist-dispatch-20261215` **未并入**主线 |

### 3.3 保留：含未提交源码改动（28 棵，均已并入主线但工作区脏）

抽样证实为**真实源码改动**（如 `crates/kernel-core/...`、`kernel/src/arch/aarch64/...` 的 M 条目，探针 instrumentation 未提交），非仅产物噪声。按红线一律保留整树。

| 工作树 | 已跟踪改动 | 未跟踪 | 总占用 | target |
|---|---|---|---|---|
| v0303-pr358-resolve-20261215 | 533 | 0 | 227M | — |
| timeout-replay-20261215 | 36 | 0 | 232M | — |
| timeout-verify-20261215 | 36 | 0 | 232M | — |
| timeout-digest-20261215 | 34 | 1 | 1.26G | 1.03G |
| timeout-phase-20261215 | 32 | 1 | 510M | 278M |
| timeout-probe-20261215 | 31 | 1 | 232M | — |
| rt-first-collector-b-20261215 | 27 | 0 | 232M | — |
| rt-first-probe-20261215 | 26 | 1 | 232M | — |
| work-v0303-cold-boot-20261215 | 26 | 2 | 3.47G | 3.28G |
| cold-pm-phase-20261215 | 25 | 3 | 198M | — |
| rt-first-aligned-20261215 | 25 | 0 | 471M | 239M |
| work-v0303-chromium158-launch-20261213 | 24 | 10 | 1.28G | 509M |
| timeout-stage-20261215 | 23 | 1 | 232M | — |
| rt-first-collector-20261215 | 22 | 0 | 232M | — |
| opt-read-resolve-probe-20261215 | 20 | 1 | 232M | — |
| opt-read-staged-20261215 | 20 | 1 | 232M | — |
| work-v0303-chromium-158-runtime-20261213 | 19 | 1 | 2.48G | 2.34G |
| work-v0303-diag-coordination-recovery-20261215 | 16 | 1 | 3.20G | 3.01G |
| control-300-phases | 14 | 1 | 232M | — |
| control-300-probe-c | 14 | 1 | 232M | — |
| control-300-probe-opt | 14 | 1 | 232M | — |
| work-v0303-control-300us-20261215 | 13 | 0 | 1.82G | 1.59G |
| chromium-sandbox-verify-20261214 | 9 | 0 | 144M | — |
| work-v0303-chromium-macos-arm64-host-20261213 | 7 | 4 | 142M | — |
| work-v0303-chromium-runtime-unified-20261214 | 7 | 0 | 203M | — |
| cyx-wayland-launch-observe-20261213 | 2 | 0 | 143M | — |
| ci-audit-zter9ZKB | 1 | 0 | 198M | — |
| control-300-probe-base | 1 | 1 | 232M | — |

**可选次级候选（target-only，待批准）**：上述脏树中 8 棵的实体 target 合计 ≈**12.3G** 为可再生构建缓存（chromium-158-runtime 2.34G、cold-boot 3.28G、diag 3.01G、control-300us 1.59G、timeout-digest 1.03G、chromium158-launch 509M、timeout-phase 278M、rt-first-aligned 239M）。仅删 target 不触碰源码改动，但须批准 + 确认无构建占用后执行；未并入的 ci-resume（306M target）不在其列。

---

## 4. `history/private-tmp` 31G 归档评估（候选，待批准，不擅自删）

17 个子目录（20261213 会话 salvage 归档）：

| 目录 | 占用 | 构成 |
|---|---|---|
| cyxdiag-9b65de7e.ZIB8J57I | 7.6G | solve/ 7.4G（stability 2.7G、baseline 1.0G、quad-host-target 594M、file-target 438M、workers 262M、quad 248M、qemu 205M、build-target 171M、verify-patch.* 140M×2 …）+ 5 个 zip ≈210M + 日志 |
| cyx-browser10-verification | 7.5G | root-target 2.6G、ipc-target 1.1G、vm-target 1.0G、file-target 199M、browser/dynamic-target 各 82M + 日志/patch/zip + **ipc-snapshot-1/2/3 含 .git** |
| cyx-diag-runtime-1212 | 6.7G | root-target 2.7G、ipc-target 685M、vm-target 670M、segment/browser/dynamic/cpu-target 各 82M、joint-target 77M + bench 脚本/日志 |
| cyx10-20261213 | 6.2G | ssd-target 1.1G、image 660M + cpu/env/processes/ledger 等实验目录 |
| cyx-merge-v0303.EnFmjVHD | 574M | ref-1.zip、arena1.zip 等 |
| cyx-review-308-313.bSHdeL5j | 453M | review-evidence.zip + **red/int/main 含 .git** |
| cyx-rt-default.obCyek | 434M | port.patch + **qemu-verified 含 .git** |
| cyx-sp-20261213-review | 306M | 评审材料 |
| cyx-rt-r12.KiVgEKgM | 296M | target-native 258M |
| cyx-review-askmatt-20261213 | 295M | dynamic-target 170M |
| cyx-rt-strict.z3mCXS | 266M | target 262M |
| cyx-pr-readonly.6MrOMlM3 | 104M | 评审材料 |
| 其余 5 个 | <14M | 日志/小件 |

**分类**：
- **可再生（≈13G）**：明确的 `*-target`/`build-target`/`image` 构建目录（browser10 ≈5.06G、diag-runtime ≈4.46G、cyx10 ≈1.76G、cyxdiag/solve 三个 target ≈1.2G、review-askmatt 170M、rt-strict 262M、rt-r12 258M）。注意：部分构建含**未提交 instrumentation**，严格再生需「归档 patch + 基线提交」，并非纯 cargo 重跑可得。
- **混合/未细分（≈4.5G）**：cyxdiag/solve 的 stability/baseline/workers/quad/qemu/verify-patch.* 等实验工作区（脚本+日志+运行目录混杂），未逐件判定，保守保留。
- **不可再生（其余 ≈13.5G）**：全部 `.log`、`.zip` 证据、`.patch`（browser-runtime-10.patch、port.patch）、7 处 `.git` 源码快照、bench 脚本。

**建议**：默认整体保留（MacData 余 64.6G，非紧迫）。若空间吃紧，批准后可**仅删 *-target 类目录（≈13G）**，日志/patch/zip/.git 快照全留；或整体压缩迁往备份介质（VirtualHost 自身 95%，不建议迁往该卷）。任何拆分删除都破坏归档完整性，须用户批准。

---

## 5. `tmp` 24G：patch 保全核对与 bulk 清理可行性

### 5.1 现状（父会话已清 91G→24G，本 lane 不重复）

13 个含 patch 运行目录（bulk ≈23.4G）：chromium158-launch 5.2G（6×841M `.v5` 实验映像）、timeout 3.0G（qemu-darwin 491M/qemu-qos 448M/signed/ordered-native/combined-native 各 296M…）、chromium-production 2.8G（linux 1.4G/sandbox 542M/jit 325M…）、diag 2.0G（rt-* 294M×4…）、opt-read-window 1.9G、chromium-158-runtime 1.9G（parts+guest-parts 各 846M）、rt-first 1.6G、chromium-build 1.4G、cold-boot 1.3G、control-300us 1.2G、cold-boot-pm 1.0G、rt-first-b 822M、cold-boot-pr 297M。
小件：`_preserved-patches-20261216` 9.5M（70 文件）、ci-audit 76M、macos-chromium-158 19M、node-compile-cache 10M、cyxaudit 9M、design 6.7M、l4-diagnosis 416K（**今日 14:34 活跃，L4 在用，勿动**）、dispatch 312K、若干小日志。

### 5.2 保全核对（逐字节 cmp/md5，本 lane 实测）

- tmp 现存 **107 个 .patch**；保全侧 **70 个文件**（13 目录）。
- **55 个**按原相对路径保全且字节一致（OK）。
- **14 个**深层 patch 被**扁平化**保全（去掉子目录路径），内容字节一致（FLAT-OK）：remote/×2、sandbox/×4、snapshot/×2、epoll-base/×1、resolve/+staged/×4、pub/×1。
- **delta.patch 同名碰撞**：chromium158-launch 有 **29 个** `*/delta.patch`（f1、p3–p15、p18–p28、p30–p33），扁平化后仅存 1 个。md5 核对：25 个与保全副本同内容（`9ebb2162…`），**p3/p4/p5/p6 的 4 个为不同内容（`ff193fd7…`），未被保全**。
- **cold-boot-pm/earlier/change.patch** 与保全的顶层 change.patch 内容不同，**未被保全**（同名碰撞）。
- dispatch/dispatch.patch（1）与 macos-chromium-158/*.patch（7）**完全未保全**，但所在目录整体保留（312K/19M），暂安全。

**结论：真实内容缺口 = 5 个 patch**（p3–p6 delta + earlier/change）；路径忠实缺口 = 52 个（其中 39 个内容已有扁平/同名副本覆盖，另 8 个位于整体保留的 dispatch/macos-chromium 小目录中）。**当前保全状态不足以支撑直接删 bulk。**

### 5.3 可行方案（候选，待批准）

1. **补全保全**：将 107 个活体 patch 按原相对路径镜像复制到 `tmp/_preserved-patches-20261216/`（保留现有 70 文件，去重），生成 sha256 + 源路径 manifest；`cmp` 核对 107/107 通过。重点补齐 p3–p6 delta.patch 与 earlier/change.patch。
2. 批准后删 13 目录的 bulk（实验映像/构建产物，≈23G），保留各目录顶层日志/小件或一并归档（日志总量小，建议随 patch 一起保全后再删 bulk）。
3. 永久保留：l4-diagnosis（活跃）、macos-chromium-158（19M，含 7 未保全 patch，或先保全再议）、dispatch（312K）、node-compile-cache（10M，可再生）。
- 风险提示：bulk 中部分为**唯一实验二进制**（如 corrupt-*.v5 故障注入映像、qemu-darwin/qemu-qos 定制构建），虽可由 patch+基线重建，但属实验证据链；删除即不可逆，须批准。

---

## 6. CargoCache.sparsebundle 压缩方案（仅报告，不执行）

- 对象：`/Volumes/VirtualHost/CyxiaOS/build-cache/v0.30.3/CargoCache.sparsebundle`
- 实测：**2386 个 band × 8MiB ≈ 18.6GiB 已分配**；卷内活数据 18.2Gi → **compact 预期收益 ≤ ~0.5G**（bundle 已接近活数据，无大量空洞）。
- 步骤（须无并行构建窗口）：
  1. 确认无 lane 构建：`ps -axo command | grep -E 'cargo|rustc|ninja'` 为空，且无会话正在写缓存卷；
  2. （可选，收益更大）先清理缓存卷内可再生历史目录（`target/` 下 cpu-*/cyx-browser10-*/signed-* 等 20261213 历史 target、`combined-20261213.wvKIJepy` 等，分解测量见 §6.1），释放 APFS 块；
  3. `hdiutil compact /Volumes/VirtualHost/CyxiaOS/build-cache/v0.30.3/CargoCache.sparsebundle`（对已挂载映像可执行，但要求期间无写入；并行 lane 构建会冲突甚至损坏，**严禁在并行活动期间执行**）；
  4. `df -k /Volumes/VirtualHost /Volumes/CyxiaOS-v0303-Cache` 验证回收。
- **真正的 VirtualHost 减压大头**（本 lane 实测，候选待批准/协调）：

| VirtualHost 目录 | 占用 | 性质与建议 |
|---|---|---|
| `CyxiaOS/build-cache` | **159G** | bundle 18G + `chromium-build-158` **136G**（chromium 构建工作区：out/qcow2/gn 探针/日志）+ `chromium-downloads` **4.2G**（chromium-158.0.8127.107.tar.xz、sdk-archives 等，**可重新下载**）。构建产物可再生；含少量证据日志/json（before-fonts-*.log、disk-migration.log 等），删前保全小件 |
| `CyxiaOS-V0.30` | **186G** | 旧 V0.30 仓库+target。**与已批准的 V0.30 迁移删除任务重叠，本 lane 不动，须与该任务协调** |
| `cyxia-build` | **54G** | V0.30 时代旧 lane 构建缓存：target-L5 7.8G、L7 6.5G、L6 6.4G、L4 6.2G、L2 5.3G、L9 5.2G、L8 4.9G、target 3.8G、L3 3.2G、L10 2.3G、target-int 1.0G（合计 ≈52.6G，可再生）+ venv-docx 766M；属 V0.30 遗留，协调处理 |
| `CyxiaOS-V0.30.3-Code` | **20G** | **孤儿工作树**：.git 文件指向 `/Users/robin/CyxiaOS-V0.30/.git/worktrees/…`（已不存在，`fatal: not a git repository`），git 状态无法验证。属 V0.30 迁移清理范围，协调处理 |
| `CyxiaOS/`（旧副本本体） | .git 1.1G + artifacts 8.3M + 源码 | 2026-12-09 旧快照，已被 MacData repo 取代；协调处理 |

- 结论：单靠 compact 收益边际；**清理 chromium-build-158/downloads（≈140G，可再生）+ 协调 V0.30 遗留（186G+54G+20G）才是 VirtualHost 从 95% 解脱的关键**，并同步解除缓存卷 31.7G 钳制。

### 6.1 补充测量

- chromium 分解（已确认）：chromium-build-158 **136G**、chromium-downloads **4.2G**。
- 缓存卷分解：askmatt 192M、chromium-content-shell 2.6G 已确认；combined/cs-lima/realtime-integration/sp-review/target 合计 ≈15.4G（卷总用 18.2G）。`combined-20261213.wvKIJepy`（cyx-merge 树 target 符号链接所指）文件数极大，du 运行 25+ 分钟未完成，已主动停止以免持续 IO 干扰并行 lane；逐目录精确值未能在审计窗口内取得，以合计 ≈15.4G 计。结构抽样：combined 含 debug/aarch64-unknown-none-softfloat/x86_64-unknown-none/x86-os 等 cargo target 结构；cs-lima 为 Lima VM（_config/_disks/cs-build，含 VM 磁盘）；sp-review-storage 为 cargo target（aarch64-apple-darwin/debug）；realtime-integration.EzT9O2 仅含 red.log（极小）；target/ 为 20261213 会话历史命名 target 集合（cpu-*/cyx-browser10-*/signed-*/debug 等）。除 cs-lima VM 磁盘需先确认无 VM 引用外，均为**可再生**历史构建缓存，是「清缓存卷内容 + compact」回收 VirtualHost 空间的次级来源（量级 ~15G，远小于 chromium 136G）。

---

## 7. 10 并行 lane 外置 target 空间需求与缓解

**现状机制**（`cyx-local` 源码核实）：`git cyx-run` 设 `CARGO_TARGET_DIR=$here/target`；新 lane 树**尚无 target 符号链接**，cargo 会在 MacData 工作树内创建实体 target（cyx-run 仅禁止 target 落系统盘）。即 **10 lane 默认各自在 MacData 上独立构建**。

**需求估算**（实测代理）：现有干净树完整 workspace target 为 2.4–4.4G（dev opt-level=1，20 个 workspace member，含测试二进制）；取 **单 lane 2.5–4.5G，10 lane ≈25–45G**。

**容量对照**：
- MacData 余 64.6G：10 lane 全量构建可容但偏紧（叠加 tmp/归档增长风险）；批准 §3.1 候选（+21.6G）后 ≈86G，宽裕。
- 缓存卷有效余量 31.7G（VirtualHost 钳制）：**放不下 10 份独立 target**；单一共享 target（~5G）可容，但 cargo 文件锁使构建串行排队。

**缓解建议（按优先级）**：
1. 批准并执行 §3.1 的 18 棵干净树移除（+21.6G MacData），为 lane 构建腾出主空间；
2. lane 构建沿用 cyx-run 默认（MacData 实体 target），**不要**把 10 份独立 target 指向缓存卷（会撞 VirtualHost ENOSPC）；
3. 若需共享缓存：将各 lane `target` 符号链接到缓存卷**同一**目录（共享编译缓存、串行构建），或引入 sccache；须先解除 VirtualHost 钳制（§6）；
4. 重构建（release/LTO、chromium）错峰调度，避免 10 lane 同时全量；
5. 监控阈值：MacData 可用 <20G 或 VirtualHost 可用 <10G 时暂停新构建并告警；
6. 外置卷不可用时**报告原因，禁止回退**系统盘/主目录/系统 tmp（AGENTS.md 红线）。

---

## 8. 执行边界与后续

- 本 lane 仅新增本报告并 commit；**未删除任何文件/工作树/分支/证据**，未 push，未改系统盘与 `.cargo`/`cyx-local`，未触碰活跃 `work-f02-l*`，未执行 V0.30 迁移。
- 待批准候选汇总（按收益排序）：
  1. VirtualHost chromium-build-158 136G + chromium-downloads 4.2G ≈140G（可再生/可重新下载，保全证据小件后）；
  2. V0.30 遗留 186G+54G+20G（**与已批准迁移任务协调，勿重复执行**）；
  3. 18 棵干净已并入工作树 ≈21.6G（MacData）；
  4. tmp 13 目录 bulk ≈23.4G（**先补全 107 patch 路径忠实保全 + 5 个内容缺口**）；
  5. private-tmp *-target 类 ≈13G（归档拆分，须批准）；
  6. 脏树 target-only ≈12.3G（次级，须批准+无构建窗口）；
  7. CargoCache.sparsebundle compact ≤~0.5G（边际，无并行窗口执行）。
- 所有执行前 live 复查（并行会话分钟级改变 git/占用状态）；删除不可逆，逐项批准。