# V0.30.3 开发主线集成决定与 10 路并行台账

日期：2026-12-09。本文记录工程治理决定与并行实施台账：V0.30.3 成为开发主线，经新建集成分支按 10 路并行、协调者串行合入的方式推进。**本决定不是验收声明**，不改变任何设计门状态；设计权威仍在 `docs/design/v0.30.3`。

## 1. 主线切换决定

决定（2026-12-09）：V0.30.3 成为开发主线，载体为**新建分支** `work/v0303-unified-integration`，自 v0.30.2 主线 `work/v0302-unified-cpu-refactor` 创建。基线为 `531181e1`（Merge PR #282，r244 spawn OFD 修复；`github/work/v0302-unified-cpu-refactor` 即停于此）加本地 docs 提交 `7b708213`（docs(app-net): adopt the integrated slice-1 plan with preflight rulings P1-P7）。本地分支 `work/v0303-unified-integration` 已创建并指向 `7b708213`，**无远端跟踪，未推送**。

现有四条 v0303 主题分支均不适合直接作为主线：各自缺少主线修复波次的全部或部分提交，且 job-control 内嵌过期 app-net 副本。

| 分支 | 落后主线 | 缺少的关键提交 |
|---|---|---|
| `work/v0303-app-net-slice1-01` | 16 | r203 rng 测试（`aea43c57`）、浏览器审计 docs（`5a0b6727`）、准备 CI 隔离副本（`6c3899fc`）、**r224–r244 全波次（11 提交）**、计划采纳 docs（`7b708213`） |
| `work/v0303-chromium-port-foundation` | 12 | **r224–r244 全波次（11 提交）**、计划采纳 docs（`7b708213`） |
| `work/posix-job-control-v0303-20261209` | 6 | 已含 r224–r230；缺 r234 网络 stage 夹具（`70d650fe`/`f5be6f10`）、**r244 spawn OFD 修复**（`5d825893`/`3660e4ae`/`531181e1`）、计划采纳 docs |
| `github/work/openssh-on-bash-v0303-20261208` | 6 | 同 job-control（且已被 job-control 严格超集取代，见 §2） |

r224–r244 波次（`6c3899fc..531181e1`，共 11 提交）：R224 IPC receipt dispatch（`d9a0d132`，PR #275）、R227 严格 IPC receipt 字段解析器（`ce501ba9`，PR #276）、R230 IPC 边界 dispatch 退休（`77ccf14c`，PR #277）、r234 隔离 VirtIO 网络 stage 夹具（`70d650fe`，PR #279）、r244 混合 spawn OFD 选择修复与原子预检回归（`5d825893`，PR #282）。

**job-control 内嵌过期 app-net 副本**：`work/posix-job-control-v0303-20261209` 携带 `crates/net-transport/`（tcp_set、dhcp、tests 等）与 `crates/posix/src/inet.rs` 等 app-net 模块的本地修改副本，**不含修复 `35ebaba1`**（fix(app-net): enforce TCP lifetimes and verify passive opens through EL0，27 文件 +993/−203；`git branch --contains` 证实该修复仅存在于 app-net 分支）。blob 证据：`crates/net-transport/src/tcp_set.rs` 在 job-control 为 `d00e236b`，app-net 修复后为 `8880216b`、修复前为 `b3531f25`，三者互异；主线本身尚无该文件（app-net 新增）。直接以 job-control 为主线将回退 TCP 生命周期修复。

## 2. 源分支与 tip

| 源分支 | tip | 提交主题 | 分叉基线 | 提交数 | 变更规模 | 远端 |
|---|---|---|---|---|---|---|
| `work/v0303-app-net-slice1-01` | `e0504e67` | docs(app-net): record independent review and 12 stock QEMU checks | `f5c88d21` | 14 | 42 文件 +5723/−10 | 已推送，跟踪一致 |
| `work/v0303-chromium-port-foundation` | `04b7abe7` | Fix Chromium Linux VM compile-only receipt admission | `6c3899fc` | 14 | 117 文件 +22996/−464 | 已推送，跟踪一致 |
| `work/posix-job-control-v0303-20261209` | `ab662524` | feat(posix): complete bounded job control and terminal semantics | `a3d6c639` | 3 | 164 文件 +35538/−845 | 已推送，跟踪一致 |

job-control 的 3 提交链（`a3d6c639..ab662524`）：

1. `99f4e4d7` feat(posix): implement bounded Bash fork and exec prerequisites
2. `81fcffcc` feat(openssh): port server and interactive PTY to CyxiaOS
3. `ab662524` feat(posix): complete bounded job control and terminal semantics

**openssh 退休**：`git merge-base --is-ancestor` 证实 `81fcffcc` 是 `ab662524` 的祖先，job-control 是 openssh 的严格超集。`work/openssh-on-bash-v0303-20261208`（tip `81fcffcc`，仅存于 github 远端）**不再单独合入**，其内容经 job-control 一次性进入主线。

## 3. 集成顺序

协调者按下述顺序串行合入 `work/v0303-unified-integration`：

1. **app-net**（`e0504e67`）：先确立网络模块权威版本。合入后 `crates/net-transport/`、`crates/posix/src/inet.rs`、`kernel-core` NetworkProfile、`user/net`、opt-in `v0303-app-net` 内核路径与 `tools/verify_app_net.py` 以 app-net 分支为准。
2. **chromium**（`04b7abe7`）：与 app-net 的文件重叠仅 `kernel/Cargo.toml` 与 `kernel/src/arch/aarch64/production.rs` 两处（已用文件集交集核对），按 app-net 先行的版本解冲突；同时补齐其落后的 r224–r244 主线语义。
3. **job-control**（`ab662524`）：网络模块**以 app-net 为权威**，丢弃/改写其过期副本（L3）；`crates/posix/src/spawn.rs` 与主线 r244 修复做语义调和（L4），不得回退混合 OFD 选择修复与原子预检回归。
4. **治理提交**：CI 重绑定（L5）、README 主线入口（L6）、VERSION/版本锚审计（L10）、分支治理清单（L8）。

## 4. 10 路并行分解

各 lane 在独立 worktree 工作，产出由协调者按 §3 顺序串行合入；**表中提交哈希为占位符，由协调者合入后回填**。

| Lane | 范围 | 交付物 | 提交 |
|---|---|---|---|
| L1 | app-net 合入准备 | 基于主线基线的 app-net 合并/冲突预案与净变更清单 | `<待回填>` |
| L2 | chromium 合入准备 | chromium 合并预案；kernel/Cargo.toml、production.rs 重叠解法 | `<待回填>` |
| L3 | job-control×app-net 调和 | 16 个重叠文件（net-transport、inet、kernel-core profile、Cargo.lock、kernel/Cargo.toml、kernel/build/aarch64.rs 等）以 app-net 为权威的调和方案 | `<待回填>` |
| L4 | spawn.rs 语义调和 | r244（`5d825893`，+54/−3）×job-control fork/exec 改动的语义合并与回归保持 | `<待回填>` |
| L5 | CI 重绑定 | `v0302-development.yml` 现绑定 push `work/v0302-*`、PR `work/v0302-unified-cpu-refactor`，均不覆盖新主线；重绑定至 `work/v0303-unified-integration` | `<待回填>` |
| L6 | README | 新主线与集成台账导航入口；保持门状态措辞不变 | `<待回填>` |
| L7 | 本台账 | `docs/implementation/v0303-mainline-integration.md`（本文） | `<待回填>` |
| L8 | 分支治理清单 | v0303 主题分支、openssh 退休、worktree 分支的处置 inventory | `<待回填>` |
| L9 | 验证 harness 与基线 | 整合后回归入口与主线基线快照（host CI + stock QEMU 检查清单） | `<待回填>` |
| L10 | VERSION/版本锚审计 | `VERSION` 现为 `0.20.0-dev`；审计版本锚一致性，确认不因主线切换提前改版本号 | `<待回填>` |

## 5. 风险登记

| 编号 | 风险 | 证据 | 缓解 | 责任 lane |
|---|---|---|---|---|
| R1 | 过期 app-net 副本回退 TCP 生命周期修复 | job-control tcp_set.rs blob `d00e236b` ≠ app-net 修复后 `8880216b`；`35ebaba1` 仅在 app-net 分支 | 网络模块以 app-net 为权威；job-control 副本逐文件调和并复跑 app-net 12 项 stock QEMU 检查 | L3 |
| R2 | spawn.rs r244×fork/exec 语义冲突 | r244 与 job-control 均修改 `crates/posix/src/spawn.rs`；job-control 另改 `kernel/src/desktop/user/spawn.rs`、exec_staging/exec_memory | 语义合并而非文本择一；保持混合 OFD 修复与原子预检回归 | L4 |
| R3 | chromium×app-net 重叠 | 文件集交集恰为 `kernel/Cargo.toml`、`kernel/src/arch/aarch64/production.rs` | app-net 先合入，chromium 按先行版本解冲突 | L2 |
| R4 | chromium 落后主线 IPC 解析器波次 11 提交 | `6c3899fc..531181e1` 共 11 提交（R224/R227/R230/r234/r244） | 合入时补齐主线语义，IPC receipt 解析按主线严格版本 | L2 |

## 6. 治理边界

- **设计权威不变**：`docs/design/v0.30.3` 保持 DRAFT；G0 `REVIEW_PENDING`、G1 `NOT_READY`、G2/G3/G4-QEMU/G5-ARCH `NOT_RUN`（见 `README_设计文档索引.md`、`00_架构总览与版本决策.md`）。本台账与集成不提升任何门状态。
- **主线切换是工程治理决定，不是验收声明**：分支合并完成不等于功能验收、契约冻结或生产启用。
- **github 分支保护迁移需用户明确批准**：默认分支/保护规则自 `work/v0302-unified-cpu-refactor` 迁往新主线属远端治理变更，未经批准不执行。
- **未经用户要求不推送**：`work/v0303-unified-integration` 目前仅本地存在；三条源分支虽已在 github，集成分支与各 lane 产出的推送一律等待用户指令。
- **版本锚**：`VERSION` 仍按现有代码维护（现值 `0.20.0-dev`），文档版号不代表系统发布（README 既有规则）。

## 7. NOT_RUN 登记

| 事项 | 状态 | 前置条件 |
|---|---|---|
| 整合后完整回归（host CI + stock QEMU 全量） | NOT_RUN | L1–L4 合入完成、L9 harness 与基线就绪 |
| github 分支保护迁移 | NOT_RUN | 用户明确批准 |
| 远端推送（集成分支及 lane 产出） | NOT_RUN | 用户明确要求 |

## 8. 证据与复现

本文事实均可由以下命令复核（仓库根目录）：

```sh
git log --oneline -2 work/v0302-unified-cpu-refactor        # 7b708213 + 531181e1
git rev-list --count <merge-base>..<branch>                 # 14/14/3 提交数
git diff --shortstat <merge-base> <branch>                  # 42/+5723、117/+22996、164/+35538
git rev-list --count <branch>..work/v0302-unified-cpu-refactor  # 16/12/6/6 落后数
git rev-list --count 6c3899fc..531181e1                     # r224–r244 波次 = 11
git merge-base --is-ancestor 81fcffcc work/posix-job-control-v0303-20261209
git branch --contains 35ebaba1                              # 仅 app-net
git rev-parse <ref>:crates/net-transport/src/tcp_set.rs     # blob 对比
```