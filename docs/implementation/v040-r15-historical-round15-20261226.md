# V0.4.0 第15轮 R-15：R7.9 输入缺失 → 可复核的 HISTORICAL_UNAVAILABLE owner 阻断

日期：2026-12-26。工作树 `/Volumes/MacData/CyxiaOS/v0.4.0`，分支
`work/v0.4.0-20261225`，HEAD `695dc371e8b98b13ff14e7531ee19feabd9ebafa`（未 commit）。
设计门未变：`manifest.json` 仍 `Proposed / DESIGN_REPAIR_CANDIDATE`、`runtime_status=NOT_RUN`、
`formal_verdict=false`、`independent_review=PENDING`。未新增 syscall/ABI/运行证据。

## 结论

- **没有找到 R7.9 解包**：当前工作树、该仓全部 git refs / 不可达对象 / stash、MacData 外置卷
  内容与 Spotlight 均无 R7.9 CSV 包或旧设计包。**未伪造** R7.9 目录、哈希或比对结果。
- 第14轮 R-15 的矛盾点（无输入输出 `NOT_CHECKED`，但 static evidence / manifest 静态写
  `ALL_HISTORICAL_CSV_ROWS_AND_FIELDS_PRESERVED`）已去掉：无 R7.9 输入时 verify 输出
  `historical_preservation=HISTORICAL_UNAVAILABLE` 与
  `historical_blocker=OWNER_BLOCKED_R7_9_EXTRACTED_DIRECTORY_NOT_PROVIDED`，
  `r710_static_evidence.json` 与 manifest summary 同步为同一状态；verify 还会断言三处一致。
- **R-15 仍是 OWNER_BLOCKED**（不是 CLOSED）：owner 需给出固定来源/哈希的 R7.9 解包目录。
  拿到以后同一工具走既有比较分支（先校旧 CSV 行数等于 manifest 的历史行数，再逐旧行/旧字段
  比较），只有该分支才置 `ALL_HISTORICAL_CSV_ROWS_AND_FIELDS_PRESERVED`。
  本轮没有提升任何 formal 状态。

## R7.9 搜索证据（2026-12-26，只读）

| 检查（cwd=`/Volumes/MacData/CyxiaOS/v0.4.0`，除注明外） | 结果 |
|---|---|
| `git log --all --name-only --pretty=format: \| grep -Eic 'r79\|r7\.9'` | 0 |
| `git rev-list --objects --all \| grep -Eic 'r79\|r7\.9'` | 0 |
| `git log --all --oneline -i --grep='r7\.9'` | 0 |
| `git fsck --unreachable --no-reflogs` | 809 对象（223 blob / 119 commit / 467 tree）；其 tree 路径无 r79/r7.9 名 |
| 全部 19,763 个 git blob 内容 grep `r79_effective_slices\|r79_selection\|r79_proof_graph` | 0 命中 |
| 41 个 stash 的树文件名 grep `design/v0\.4\|r79\|r7\.9` | 0 |
| `find /Volumes/MacData -maxdepth 5 \( -iname '*r79*' -o -iname '*r7.9*' -o -iname '*r7_9*' \)` | 0 |
| `/Volumes/MacData` 内 ≤40MB 的 `*.csv/json/md/txt` 内容 grep 上述三 token | 仅 7 个当前 v0.4.0 文件（`16_Integration.md`、`verification_matrix.csv`、`cross_module_cases.csv`、`interface_catalog.csv`、`implementation_map.csv`、`v040-binding-audit-20261226.md`、`v040-f04-resultack-binding-20261226.md`）；是现行 r710 文本，不是 R7.9 包 |
| `mdfind 'R7.9'` / `mdfind 'r79_effective_slices'` | 仅当前 v0.4/r7.10 文档（后者仅 `16_Integration.md`） |
| v0.30.3 repo `git worktree list` / worktrees / tmp / artifacts | 无 R7.9；`v0.4.0` 即本 worktree，仅 `docs/design/v0.4/r7.10` |
| `/Users/robin`（排除 Library/Trash，≤4 层）与 `/Volumes/{MacApp,T11Chrome,VirtualHost}`（≤3 层）名字搜索 | 0 |

无 R7.9 的 SHA-256 清单或原始来源可引用；未用任何合成 CSV 冒充历史输入。新测试里的
prefix-slice 目录只是比较分支的代码路径夹具，不是 R7.9 证据。

## 改动（均未 commit）

1. `docs/design/v0.4/r7.10/verify_r710.py:127-152`
   - 无位置参数：`hist='HISTORICAL_UNAVAILABLE'`；读取 manifest summary 与
     `r710_static_evidence.json` 的 `historical_preservation`，三者不等即断言失败（`:143-146`）。
   - 新输出字段 `historical_blocker`（无输入时固定为
     `OWNER_BLOCKED_R7_9_EXTRACTED_DIRECTORY_NOT_PROVIDED`）与 `historical_input`（无输入 `null`）。
   - 有位置参数：要求目录存在、拒绝把当前 R7.10 目录当历史输入（`:135`）、
     10 个 CSV 旧行数必须等于 manifest `r79_static_check.historical_rows_preserved`（`:136-139`），
     然后保持原来的逐旧行/旧字段比较（`:140-142`）→ `ALL_HISTORICAL_CSV_ROWS_AND_FIELDS_PRESERVED`。
   - 新 `--require-historical`：历史比较不可用时打印 `HISTORICAL_UNAVAILABLE: ...` 到 stderr 并
     **exit 2**（`:150-152`），可作 fail-closed 门。
2. `docs/design/v0.4/r7.10/r710_static_evidence.json:6-8`：用无输入实跑的输出重新生成
   （其余内容与旧文件只差这三行）；`historical_preservation` → `HISTORICAL_UNAVAILABLE`，
   新增 blocker/input。与 verify stdout 逐字节相同。
3. `docs/design/v0.4/r7.10/manifest.json:1327-1329` 同步 summary 三字段；
   `files` 中 `r710_static_evidence.json` 与 `verify_r710.py` 的 sha256/bytes 已按新文件更新
   （`dcd0ddb1…/219261`、`21e7caba…/11997`）。本路未改任何 CSV 行/语义、未改其它设计声明
   （同树其它并行路对 `cross_module_cases.csv` 的修改已由该路同步 manifest hash）。
4. `.github/workflows/v0303-preparation.yml`
   - `push`（:5）与 `pull_request`（:55）分支加入 `work/v0.4.0-20261225`，本分支可自动跑该
     workflow；path filter 增 `tools/verify_r710_implementation_binding.py`、
     `tests/host/test_r710_*.py`。
   - R7.10 步骤：断言 verify 输出 `HISTORICAL_UNAVAILABLE` + blocker；再跑
     `verify_r710.py --require-historical` 并断言 exit 2/stderr 含 `HISTORICAL_UNAVAILABLE`；
     打 `::warning title=R-15 HISTORICAL_UNAVAILABLE::...` 注解；新 unittest 并入该步骤。
5. 新 `tests/host/test_r710_historical_guard.py`（6 tests）：默认 UNAVAILABLE；三处声明一致
   （static evidence == verify stdout，manifest summary 各键一致，旧 ALL_ 字串不在两个 JSON）；
   manifest 34 文件 sha/bytes 全匹配；`--require-historical` exit 2；当前树不可当自身历史输入；
   用按历史行数切片的夹具跑比较分支 → ALL_，改一个旧字段 → 非 0。

## 实跑（cwd=`/Volumes/MacData/CyxiaOS/v0.4.0`）

| 命令 | exit | 结果 |
|---|---:|---|
| `python3 -B docs/design/v0.4/r7.10/verify_r710.py` | 0 | `status=STATIC_DESIGN_SELF_CHECK_PASS`；`runtime=NOT_RUN`；`formal_verdict=false`；`independent_review=PENDING`；`historical_preservation=HISTORICAL_UNAVAILABLE`；`historical_blocker=OWNER_BLOCKED_R7_9_EXTRACTED_DIRECTORY_NOT_PROVIDED`；`historical_input=null` |
| `python3 -B docs/design/v0.4/r7.10/verify_r710.py --require-historical` | 2 | stdout 同上 UNAVAILABLE；stderr `HISTORICAL_UNAVAILABLE: exact R7.9 extracted directory is required; refusing to claim historical preservation` |
| `python3 -B -m unittest tests.host.test_r710_historical_guard -v` | 0 | 6 tests OK（含 manifest 34/34 自检） |
| manifest files sha256/bytes 自检（逐 34 条重算） | 0 | 34/34 匹配 |
| `python3 -B -m unittest tests.host.test_r710_candidate_coverage tests.host.test_r710_historical_guard` | 0 | 24 tests OK |
| `python3 -B tools/verify_r710_candidate_coverage.py --json` | 0 | COVERAGE_ONLY_PASS |
| 本地 bash 模拟 workflow R7.10 步骤（`bash` 解析出的 run 块） | 1 | UNAVAILABLE 断言、strict exit 2 通过；**卡在 binding guard**：`dependency manifest R2-ICD-015/R2-ICD-018: sha256 does not match kernel/Cargo.toml` |
| `python3 -B tools/verify_r710_implementation_binding.py --json` | 1 | 同上：并发第15轮对 `kernel/Cargo.toml` 的改动使既有依赖 sha 过期（bound=2/unbound=87 计数仍在）；非本轮文件，未改 |

## 剩余 owner 阻断 / 可选修复

- **需 owner**：提供固定来源、固定 SHA-256 的 R7.9 解包目录（10 个 CSV）。在树外只读保存；
  运行 `python3 -B docs/design/v0.4/r7.10/verify_r710.py <固定R7.9目录>`，确认输出
  `historical_preservation=ALL_HISTORICAL_CSV_ROWS_AND_FIELDS_PRESERVED` 且旧行数=manifest 值。
  然后把调用固化进 CI（传入固定目录/或固定 artifact+sha），把 workflow 的 UNAVAILABLE 断言换成
  对该 PASS 的断言，重生成 static evidence 并更新 manifest summary + files sha/bytes。
- 在这一步发生之前，`HISTORICAL_UNAVAILABLE` 就是当前树可复现的诚实状态；不要把
  `STATIC_DESIGN_SELF_CHECK_PASS` 引用成历史保留 PASS，也不要把 `--require-historical` 的
  exit 2 当失败修补（它是有意的 fail-closed 守卫）。
- 尚未实际触发 GitHub Actions（本轮未 commit/push，只改了 workflow 文件）；本地模拟中 workflow
  仍会被并发的 `kernel/Cargo.toml` 依赖 sha 失配阻断，需要该路 owner 重建
  `docs/implementation/r710_binding_dependencies.json` 的 pin 后 workflow 才能整体绿。
