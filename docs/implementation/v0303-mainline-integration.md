# V0.30.3 开发主线集成决定与 10 路并行台账

## 现行决定（2026-12-16，立即生效）

- 唯一 L1 开发与持续集成主线：`ci/resume-content-shell-3d694279-j10`。每轮从实时远端 HEAD/tree 开始，不以本文历史提交或候选分支替代。
- `work/v0303-unified-integration` 仅供历史追溯与有效增量迁移；不再等待 #376 合入或验证通过才切换。L2 仍为 `CyxiaOS-V0.30`。切换不表示合入、测试通过或发布。
- 所有 L1/L2 增量使用独立候选分支和标准 PR；核验准确 head/base/合并测试树、适用必要检查和服务端门禁，通过后才合入。L1 继续执行 `host`、`native-builds`、`reference-registers` 及适用非超时专项验证。禁止直推、强推、删除历史或绕过保护。
- 产品自身超时单独记录、分级和跟踪，不阻塞合入、不改记 PASS；独立功能错误、安全问题、崩溃及 CI/运行器/框架/工具故障按原门禁处理。混合结果按断言分开，缺少必要非超时证据仍待验收。
- 下文 2026-12-09 及后续历史记录保留原语义；历史分支字段、派工、报告和旧 PASS 不自动迁移。现行工作包授权仍以逐包前像、依赖、激活和主任务确认条件为准。本说明不修改派工台账，不激活工作包，不修改任务调度、启停、产品契约或验收状态。

---

日期：2026-12-09。本文记录工程治理决定与并行实施台账：V0.30.3 成为开发主线，经新建集成分支按 10 路并行、协调者串行合入的方式推进。**本决定不是验收声明**，不改变任何设计门状态；设计权威仍在 `docs/design/v0.30.3`。

## 1. 主线切换决定

决定（2026-12-09）：V0.30.3 成为开发主线，载体为**新建分支** `work/v0303-unified-integration`，自 v0.30.2 主线 `work/v0302-unified-cpu-refactor` 创建。基线为 `531181e1`（Merge PR #282，r244 spawn OFD 修复）加本地 docs 提交 `7b708213`（docs(app-net): adopt the integrated slice-1 plan with preflight rulings P1-P7）。执行期间远端主线前进至 `b45cf85c`（PR #284，仅 CI +6 行），已干净合入集成分支（见 §9）。**无远端跟踪，未推送**。

现有四条 v0303 主题分支均不适合直接作为主线：各自缺少主线修复波次的全部或部分提交，且 job-control 内嵌过期 app-net 副本。

| 分支 | 落后主线 | 缺少的关键提交 |
|---|---|---|
| `work/v0303-app-net-slice1-01` | 16 | r203 rng 测试（`aea43c57`）、浏览器审计 docs（`5a0b6727`）、准备 CI 隔离副本（`6c3899fc`）、**r224–r244 全波次（11 提交）**、计划采纳 docs（`7b708213`） |
| `work/v0303-chromium-port-foundation` | 12 | **r224–r244 全波次（11 提交）**、计划采纳 docs（`7b708213`） |
| `work/posix-job-control-v0303-20261209` | 6 | 已含 r224–r230；缺 r234 网络 stage 夹具（`70d650fe`/`f5be6f10`）、**r244 spawn OFD 修复**（`5d825893`/`3660e4ae`/`531181e1`）、计划采纳 docs |
| `github/work/openssh-on-bash-v0303-20261208` | 6 | 同 job-control（且已被 job-control 严格超集取代，见 §2） |

r224–r244 波次（`6c3899fc..531181e1`，共 11 提交）：R224 IPC receipt dispatch（`d9a0d132`，PR #275）、R227 严格 IPC receipt 字段解析器（`ce501ba9`，PR #276）、R230 IPC 边界 dispatch 退休（`77ccf14c`，PR #277）、r234 隔离 VirtIO 网络 stage 夹具（`70d650fe`，PR #279）、r244 混合 spawn OFD 选择修复与原子预检回归（`5d825893`，PR #282）。

**job-control 内嵌 app-net 副本（L3 逐行审计修正）**：`work/posix-job-control-v0303-20261209` 以复制（非 merge）方式携带 `crates/net-transport/`（tcp_set、dhcp、tests 等）与 `crates/posix/src/inet.rs` 等 app-net 模块。初判曾认为该副本陈旧、不含修复 `35ebaba1`；**L3 逐行审计修正：副本实为 fix 35ebaba1 之后的超集**（blob 差异 `d00e236b`≠`8880216b` 源于 job-control 的纯扩展，修复标记全部在位，`app_net_pending.rs` 亦在树中）。`git branch --contains 35ebaba1` 仅 app-net 分支属实——那是**提交祖先**层面（复制不带提交历史），不是内容缺失。真正缺 app-net 内容的是 **kernel 接线**（`v0303-app-net` 特性与 `app_net_inputs()` 调用），L3 审计确认调和后两者均保留。结论不变：直接以 job-control 为主线仍不可行（缺 kernel 接线、缺 user/net 与宿主工具、缺主线 r234/r244），但风险性质由"回退修复"修正为"接线与配套缺失"。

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
3. **job-control**（`ab662524`）：网络模块**以 app-net 为权威**，逐文件调和其副本（L3 审计证实副本为修复后超集，保留其纯扩展、确认修复标记与 kernel 接线在位）；`crates/posix/src/spawn.rs` 与主线 r244 修复做语义调和（L4），不得回退混合 OFD 选择修复与原子预检回归。
4. **治理提交**：CI 重绑定（L5）、README 主线入口（L6）、VERSION/版本锚审计（L10）、分支治理清单（L8）。

## 4. 10 路并行分解

各 lane 在独立 worktree 工作，产出由协调者按 §3 顺序串行合入。哈希已回填（lane 原始提交 → 集成分支上的对应提交）。

| Lane | 范围 | 交付物 | 提交（lane → 集成分支） |
|---|---|---|---|
| L1 | app-net 合入准备 | app-net 合并（零冲突）+ 全套验证 + QEMU 12/12 | `8930ab82` → 快进合入 |
| L2 | chromium 合入准备 | chromium 合并（零冲突）+ 17 feature 组合验证 | `1bce69a2` → 合并 `5c31348d` |
| L3 | job-control×app-net 调和 | 7 处冲突逐文件裁决；副本超集审计；kernel 接线保留 | `474bbc0e`+`faa732ee` → 合并 `42f3776b` |
| L4 | spawn.rs 语义调和 | r244×fork/exec 调和 + 判别性回归验证 | `1adc206d`；与 L3 独立调和结果 blob 一致（`16e283cb`），cherry-pick 免除 |
| L5 | CI 重绑定 | push/PR 过滤追加新主线（保留 v0302 触发器） | `3da25bee` → `7157e341` |
| L6 | README | v0303 主线章节（与 chromium 章节冲突已解，保留双方） | `0a8ac1ed` → `4d617f6e` |
| L7 | 本台账 | 决策/顺序/风险/治理边界 + 本次回填 | `0dc37890` → `3aa44f66` + 回填提交 |
| L8 | 分支治理清单 | 37 本地+345 远端分支分类；保护迁移 checklist | `3cc1cfb4` → `8e80be95` |
| L9 | 验证 harness 与基线 | 9 步验收脚本 + 基线（x86 步按裁定 R-L9 用 base profile） | `5cf395be`→amend `05d98e65` → `1aa214a1` |
| L10 | VERSION/版本锚审计 | do-not-touch 判定（v20 门禁钉扎），受控翻转实验 | `29296a5c` → `34603e04` |

## 5. 风险登记

| 编号 | 风险 | 证据 | 缓解 | 责任 lane |
|---|---|---|---|---|
| R1 | job-control 副本缺 kernel 接线与配套（初判"回退修复"已被 L3 逐行审计修正：副本为修复后超集） | 副本 tcp_set.rs blob `d00e236b` = app-net 修复后 `8880216b` + 纯扩展；修复标记与 `app_net_pending.rs` 在位；缺 `v0303-app-net` 特性/`app_net_inputs()`/user/net/宿主工具 | 网络模块以 app-net 为权威逐文件调和；kernel 接线审计确认保留；复跑 app-net 12 项 stock QEMU 检查（整合后 PASS） | L3 |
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
| 整合后完整回归（host CI + stock QEMU 全量） | **DONE（2026-12-09）**：9 步 9 PASS / 0 FAIL / 0 NOT_RUN，见 §9 | 已满足 |
| Linux-gated chromium 套件（page_tables/window_maintenance）完整执行 | NOT_RUN（macOS 环境性失败，输入与纯分支逐字节一致，非合并回归） | ubuntu-24.04 CI |
| github 分支保护迁移 | NOT_RUN | 用户明确批准 |
| 远端推送（集成分支及 lane 产出） | NOT_RUN | 用户明确要求 |

## 9. 整合结果（2026-12-09 回填）

集成分支 `work/v0303-unified-integration` 最终内容 = v0.30.2 主线最新（含执行期间远端新增的 `b45cf85c`，PR #284 r249/r54 审计 custody CI，已合入）+ 计划文档 + app-net 切片 + chromium 地基 + job-control/OpenSSH 调和 + 六个治理提交。

**全量验收**（`tools/verify_v0303_mainline.py`，exit 0）：

| 步 | 结果 |
|---|---|
| posix-host-tests | PASS（489 passed） |
| net-transport-host-tests（smoltcp,dhcpv4） | PASS（57 passed） |
| kernel-core-lib-tests | PASS（860 passed） |
| kernel-check-aarch64（默认） | PASS |
| kernel-check-x86_64（base profile，裁定 R-L9） | PASS |
| native-security-guards | PASS |
| app-net-optin-check | PASS（profile 64B） |
| app-net-qemu-functional | PASS（内含 12/12 断言；latency/pmu/irq_off 按设计 NOT_RUN，需 pinned QEMU） |
| spawn-ofd-r244-regression | PASS |

**冲突与裁决记录**：chromium 合入零冲突（预告的 kernel/Cargo.toml + production.rs 重叠因双方追加式接线落在不同 hunk 自动合并）；job-control 合入仅 `.gitattributes` 一处追加式冲突（保留双方）；L6 README cherry-pick 与 chromium 章节冲突（保留双方）；spawn.rs 由 L3/L4 独立调和收敛到同一 blob `16e283cb`（交叉验证）。

**裁定登记**：R-L9（x86 验收步用 base profile，构建设计守卫不放宽）；L4 cherry-pick 免除（内容经 L3 已在树中，blob 一致）。

**复核补正（2026-12-09 推送后）**：复核发现验收脚本 app-net opt-in 步缺 netconfig guest 预构建（新鲜环境会被 fail-closed 守卫拦截）；已在步内加入文档化预构建（`cargo build --locked --release -p cyxia-net-user --features guest --target aarch64-unknown-none`），删除预建产物模拟新鲜环境重跑全量验收 **9/9 PASS** 确证。车道报告与 SDD scratch 已归档 `artifacts/v0303-integration-lane-archive-20261209/`。CI opt-in 覆盖缺口已经用户批准补齐，见 §10。

## 10. 已批准的治理动作（2026-12-09 用户统一批准执行）

1. **分支保护已应用于 `work/v0303-unified-integration`**：必需状态检查 `host`/`native-builds`/`reference-registers`（strict，要求分支最新）；要求 PR 但审批数 0；禁 force-push 与删除；enforce_admins=false。**与 L8 建议基线的偏差（裁定）**：L8 草案为 1 审批+enforce_admins+会话解决必选——单人维护者无法自批 PR，该组合会锁死合并流程；用户批准的是"必需检查"框架，故采用 0 审批 PR 门槛。check 名称已从实时运行核实（app_id 15368 = GitHub Actions）。
2. **openssh 远端分支已删除**：`work/openssh-on-bash-v0303-20261208`（81fcffcc），删除前复核其为当前主线祖先 ✓；内容经 job-control 完整保留。
3. **CI 新增 `app-net-optin` job**（提交 039524d7）：feature 存在性守卫（v0302 旧分支干净跳过）；netconfig guest 预构建 + opt-in 内核 check + 钉扎 QEMU 10.2.2（恢复已验证工件或精确源码构建 f8ed8165）跑 12 项功能验收；证据上传。**非必需检查**（不阻塞合并）。
4. **CI 失败发现与修复**（提交 5258e509）：0543cbf8 的 host job 失败于 `git diff --check`——openssh 钉扎补丁 `ports/openssh/patches/0001-ttymodes-include-unistd.patch:13` 的单空格空 diff 上下文行（合法补丁格式）。按 bash/chromium 既有 `.gitattributes` 豁免模式补 `ports/openssh/patches/*.patch whitespace=-blank-at-eol`，补丁字节未动。**根因登记**：该潜在问题在 job-control 分支上从未暴露，因 v0302-development.yml 的 push 过滤（work/v0302-*）不匹配 work/posix-job-control-v0303-*——集成后才首次过该门禁。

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