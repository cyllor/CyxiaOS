# V0.30.3 版本锚点审计（VERSION 与全仓版本消费者）

- 日期：2026-12-09
- 基线：v0.30.2 主线 `7b708213`（work/v0302-unified-cpu-refactor）
- 范围：只读审计 + 本文件；`VERSION` 未改动（结论见 §6）
- 方法：全仓大小写敏感 `git grep`（`VERSION`、`0.20.0-dev`、`0.30.2`、`0.30.3`、`v0302`、`v0303`、`software_version`），逐一核对工作流触发器、build 脚本、host 测试、Cargo 锁文件与设计包校验器；并在本 worktree 做了受控翻转实验（§5）。

## 1. 现状

根 `VERSION` 内容为 `0.20.0-dev`（sha256 `2a7277272fe2f84d53410c9fdca304b047db0cd5c7ac4627848ceb4d42d5e80b`，含结尾换行）。它相对 V0.30.3 设计主线显得陈旧，但这是**有记录的治理决定**，不是无人维护：

- `README.md:7`：「软件 `VERSION` 仍按现有代码维护，文档版号不代表系统发布。」
- `docs/implementation/v0303-design-skills-ci-sync.md:16`：「本次工作没有把 `VERSION` 改成设计版号；同步时实际值仍为 `0.20.0-dev`。」
- `README.md:45`、`docs/releases/v0.20.md:3`：记录 V0.20 分支版本号为 `0.20.0-dev`（历史叙述）。

## 2. VERSION 文件的消费者清单（穷尽）

全仓只有 6 个 CI 工作流读取根 `VERSION`，全部是历史分支工作流：

| 消费者 | 钉扎断言 | 触发器 | 改为 0.30.3-dev 的后果 |
|---|---|---|---|
| `.github/workflows/v20-native-hardening.yml:39` | `test "$(cat VERSION)" = 0.20.0-dev` | push：`CyxiaOS-V0.20`、`work/v020-native-control-safety`、`fix/v020-v0199-contract-gaps`、`work/v020-gap-*`、`work/v020-integrated-eleven-gate-custody`；PR 同名分支；**workflow_dispatch（可指向任意分支）** | 在 V0.30.3 主线上手动 dispatch 时 exact-source 岗位**新增失败**（当前该断言在主线上是通过的）。V0.20 各分支自带自己的 VERSION 副本，不受影响 |
| `.github/workflows/v19-advisory-smoke.yml:33` | `= 0.19.0-dev` | push `CyxiaOS-V0.19` / dispatch | 主线上 dispatch 本来就失败（0.20.0-dev ≠ 0.19.0-dev），行为无变化 |
| `.github/workflows/v18-x86.yml:36` | `= 0.18.0-dev` | push/PR `CyxiaOS-V0.18` / dispatch | 同上，本已不一致 |
| `.github/workflows/v16-source.yml:43,129,140` | `= 0.16.0-dev`，且与 `data['software_version']` 交叉断言 | push `CyxiaOS-V0.16` / dispatch | 同上，本已不一致 |
| `.github/workflows/v15-source.yml:34,45` | `= 0.15.0-dev`（含归档内副本） | push `CyxiaOS-V0.15` / dispatch | 同上，本已不一致 |
| `.github/workflows/v14-release.yml:59` | 归档内 `VERSION == 0.14.0-dev` | push `CyxiaOS-V0.14` / dispatch | 同上，本已不一致 |

**确认不读取 VERSION 的表面**（逐一 grep 验证）：

- `kernel/build/*.rs`、`kernel/build.rs`、`user/local-echo/build.rs`：无 VERSION 引用。
- `tools/*.py`：所有 `VERSION` 标识符均为协议/校验器契约常量（如 `tools/x86_64.py:34 VERSION = 2`、`tools/os_x86.py:16 VERSION = 4`、`tools/v16_a03_*.py` 的契约 ID），没有任何工具读取根 VERSION 文件。
- `tools/build_sources.py:8-12`：构建源身份映射 `ROOT_BUILD_FILES = {Cargo.toml, Cargo.lock, rust-toolchain.toml, rust-toolchain, tools/cdcf_dpt.py, tools/cdcf_compiler_inputs.py, tools/elf64.py, tools/build_sources.py, tools/cdcf_benchmark_source.py}`，`CODE_ROOTS = {kernel, crates, user, ports, .cargo, vendor}`。**VERSION 不在其中** → 改 VERSION 不影响任何构建缓存键、源身份回执（实验证实，§5）。
- `tests/`：无 VERSION 文件读取，无 `0.20.0-dev` 钉扎。
- `crates/`、`kernel/src/`：`VERSION`/`*_VERSION` 常量全部是线协议/ABI 版本（§7），与产品版号无关。
- `Start-CyxiaOS.command`、`Start-CyxiaOS-Desktop.command`：无版本引用。
- **现行主线 CI**：`v0302-development.yml`（push `work/v0302-*`）与 `v0303-preparation.yml`（docs/plugins/tools 路径过滤）均不读取 VERSION。

**冻结证据中的 VERSION 痕迹**（只读历史，不构成活消费者）：

- `docs/implementation/v16-verification.json:14`、`v16-reintegration-verification.json:149`：`"VERSION": "b896b16f…"`，即 `sha256("0.16.0-dev\n")`（已计算核对）。仅被 `v16-source.yml` 在 `CyxiaOS-V0.16` 分支上消费。
- [归档](../archive/design/README.md)中的 `docs/design/v0.30.3-g1-preparation/source_snapshot/git/VERSION`：冻结快照副本（`0.20.0-dev`）。`tools/verify_v0303_sync.py:290` 明确把 `source_snapshot` 排除在检查之外，不与活文件比对。
- `docs/implementation/v15-source-baseline.json`、`v16-source-baseline.json`、`v18-immutable-snapshot-validation.json`、`docs/releases/v0.14.json`、`v0.18.json`：`software_version` 历史字段；活消费者仅 `tools/test_v15_snapshot.py:16`（对 v15 快照清单的钉扎，属历史分支证据链）。

## 3. 其他版本锚点分类

| 锚点 | 现值 | 分类 | 依据 |
|---|---|---|---|
| 根 `VERSION` | `0.20.0-dev` | **stale-but-pinned（勿动）** | §2：v20-native-hardening 钉扎 + 治理文档明确保留 |
| workspace `[workspace.package] version`（`Cargo.toml:12`） | `0.1.0` | maintained / pinned-by-lock+test | 18 个成员 `version.workspace = true`；`Cargo.lock` 记录全部 `cyxia-*@0.1.0`；主线 CI 用 `--locked`（如 `v0302-development.yml:122`），改版本必须同步重生成锁文件；多个 host 测试在克隆中硬编码 `version = "0.1.0"`（`tests/host/test_carried_publication_budget.py:29`、`test_submission_observation.py:28` 等） |
| 独立 crate 版本：`user/local-echo`、`user/prototype-governance`、`user/prototype-learning` | `0.1.0` | maintained | 与产品版号解耦；local-echo 同时受锁文件约束 |
| 特性开关版号锚：`v0301-sharded-tickets`、`v0301-candidate`、`v0302-candidate`、`v0302-resident-stop-selftest`、`v0302-cdcf-*`、`v020-production*`（`kernel/Cargo.toml:60-110` 等） | 按名钉扎 | maintained / pinned-by-CI+test | `v0302-development.yml` 构建矩阵与大量 host 测试按名引用；改名即断 CI。V0.30.3 新工作应**新增**特性名而非重命名 |
| `docs/releases/` 命名（v0.12/v0.14/v0.18/v0.19/v0.20 的 .md/.json） | 历史 | frozen | 历史发布记录；无 v0.30 条目，新建不属于本审计范围 |
| 设计主包 [归档](../archive/design/README.md)中的 `docs/design/v0.30.3/包清单.json` | `"version": "CyxiaOS-V0.30.3"`（2026-12-07，DRAFT，source_commit b06c713e…） | maintained / pinned-by-test | `tools/verify_v0303_sync.py`、`tools/verify_linux_app_compatibility.py:47-50` 的 `DESIGN_INTEGRATION_BINDING` 绑定该清单 |
| LAC 专章修订 | `INTEGRATION_REVISION = "linux-app-integration-r1"`、`CURRENT_REVISION = "0.3"`、`package_id = "CyxiaOS-V0.30.3-LAC"` | pinned-by-test | `tools/verify_linux_app_compatibility.py:26-28,275`；插件索引 `PLUGIN_BINDING` 必须一致 |
| 插件版本 `plugins/cyx/index.json` | `1.2.1`（6 插件） | maintained / pinned-by-test | `tools/verify_v0303_sync.py:314-321`：索引 ↔ 各 manifest 版本一致性 + SEMVER 校验 |
| V0.30.3 导航/基线文本（README、plugins/cyx/**/architecture-baseline.md 等） | `V0.30.3` | maintained / pinned-by-test | `verify_v0303_sync.py:168-180` 只选 V0.30.3 导航段 |
| 旧设计包 custody 路径 `docs/design/v0.30.2`、`v0.30.1` | 路径钉扎 | pinned-by-test | `tools/verify_v0302_design_custody.py:24,101,209` |
| `ports/cosmic/dependencies.json`、`ports/cosmic/native-settings/Cargo.lock` 中的 `0.20.0` | sctk（smithay client toolkit）第三方依赖 | pinned-dependency（与产品版号无关） | 纯巧合的同名版本号，勿与根 VERSION 混淆 |
| `vendor/ring` | 自带版本 | vendored | 第三方审计副本 |

## 4. 若把 VERSION 改为 0.30.3-dev，精确后果

1. **唯一新增破坏**：`v20-native-hardening.yml:39` 的 exact-source 断言。该工作流带 `workflow_dispatch`，可在 V0.30.3 主线分支上手动触发；当前 VERSION=0.20.0-dev 时该断言通过，改后失败。其 push/PR 触发仅限 V0.20 系分支，那些分支持有自己的 VERSION 副本，不受本主线改动影响。
2. v14–v19 历史工作流：在主线上 dispatch 本来就因版号不符而失败，改后行为不变；在各自历史分支上不受影响。
3. 构建/缓存/源身份回执：**零影响**（VERSION 不在 `code_source_map`，实验证实摘要不变）。
4. 现行主线 CI（v0302-development、v0303-preparation）与全部 host 测试：**零影响**。
5. 治理一致性：与 `README.md:7` 和 `v0303-design-skills-ci-sync.md:16` 的明文决定冲突——软件尚未实现 V0.30.3，把软件版号提到 `0.30.3-dev` 等于宣称代码已进入该版本，违背「文档版号不代表系统发布」的既定口径。

## 5. 验证记录（本 worktree，2026-12-09）

1. **基线**：`TMPDIR=<worktree>/.qwen/tmp/real python3 -B tools/verify_v0303_sync.py --self-test` → exit 0，`checks_passed: true`。
   - 注：默认 macOS TMPDIR 下该检查器因 `/var`→`/private/var` 符号链接在 `tools/verify_v0303_browser_integration.py:404` 的 `is_relative_to` 处失败；这是**先于本审计存在的 macOS 环境怪癖**，与 VERSION 无关（CI 在 ubuntu 上运行）。用无符号链接 TMPDIR 复跑即通过。
2. **受控翻转实验**：临时将 VERSION 写为 `0.30.3-dev` 后：
   - v20 门禁 `test "$(cat VERSION)" = 0.20.0-dev` → **FAIL**（钉扎消费者破坏，实证）。
   - `tools.build_sources.code_source_map()` 摘要：前后均为 `45430c6a8685d089569cf9d740acab1df99cbb17eca9f19c7c2a1ede45302968`，且 `'VERSION' in map == False` → 构建源身份不受影响。
   - `verify_v0303_sync.py` → exit 0（现行准备 CI 与 VERSION 无关）。
   - 随后恢复 VERSION，sha256 与备份逐字节一致（`2a727727…`）。最终提交中 VERSION 无改动。

## 6. 结论与建议（选项 b：do-not-touch）

**VERSION 保持 `0.20.0-dev` 不变。** 理由：

1. 存在钉扎消费者：`v20-native-hardening.yml:39`（workflow_dispatch 可指向主线），不满足「无消费者钉扎」的可证安全条件；
2. 项目治理文档明文记录了保留决定（README.md:7、v0303-design-skills-ci-sync.md:16），软件版号与设计版号刻意解耦；
3. 本 lane 范围仅 docs + VERSION，无法同步完成改版号所需的配套变更。

**勿动清单**：根 VERSION；workspace/crate `0.1.0` 版本（受 `--locked` 与测试夹具钉扎）；`v020-*`/`v0301-*`/`v0302-*` 特性名；`docs/releases/` 历史文件；`source_snapshot` 与 v15/v16/v18 冻结证据；LAC 修订号与插件 1.2.1 绑定（已是 V0.30.3 现行值，无需改）。

**将来若确需提版号**，协调变更集应为（超出本 lane，仅登记）：同提交更新或退役 `v20-native-hardening.yml` 的 VERSION 门禁、修订 README.md:45 与相关发布叙述、在 v0303 同步文档中记录新决定，并确认 V0.20 系历史分支不再需要该门禁。设计包侧（包清单、LAC、插件索引）已经是 V0.30.3，无需随动。

## 7. 附注：与产品版号无关的 VERSION 常量

`crates/` 与 `kernel/src/` 中的 `VERSION`、`ABI_VERSION`、`DECISION_VERSION`、`PLAN_VERSION`、`INDEX_VERSION` 等均为线协议/ABI/证据格式版本，受测试钉扎（如 `tools/verify_v020_g0_freeze.py:112` 钉扎 `pub const ABI_VERSION: u16 = 3;`；`tests/host/test_v0199_formal_run.py:109` 以 3→4 突变作反例）。它们属于机器契约冻结面，**不得**随产品版号变动。