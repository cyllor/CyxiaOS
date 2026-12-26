# V0.4.0 / R7.10 候选模型独立审计 C（device_submit / resource_bundle / cap_validate_bridge / ipc_wait_bridge / close_timer / 候选覆盖守卫，2026-12-25）

- 工作树：`/Volumes/MacData/CyxiaOS/v0.4.0`
- 分支 / HEAD：`work/v0.4.0-20261225` / `695dc371e8b98b13ff14e7531ee19feabd9ebafa`
- 设计状态：Proposed / independent review pending，runtime `NOT_RUN`。本轮未改
  `docs/design/**`，未提升任何门，未新增 syscall/ABI，未运行 QEMU/AArch64/EL0。
- 审计时段：2026-12-25 23:24–23:34（Asia/Shanghai）。期间有并行 agent 更新本范围外
  的文件：`ipc_wait_bridge_v040.rs`/`ipc_wait_v040.rs`（par6-f04timeout，新增
  `timeout_blocking_recv`；本报告只在“审计起点快照”评价原 8-test 版本，不为其
  新改动背书）；候选覆盖 CSV 在 23:29 已并入 `R2-ICD-013` 的
  `F03.ReclaimRequest` 行（86 covered / 3 no_model → 87 / 2）。本报告末尾的命令
  是该现行树的实测读数。
- 方法：逐个通读模型、测试和调用点；对代际/旧句柄、CAS、失败原子性、取消/完成
  竞争、关闭与回调生命周期做对抗性走查；另核对候选覆盖清单、守卫实现和负向
  测试。仅改守卫/清单/测试/CI 配置，未改任何 Rust 模型文件。

## 范围与结论

| 范围 | 文件 / 测试 | 结论 |
|---|---|---:|
| F08 device submit | `security/device_submit_v040.rs`；`tests/device_submit_v040.rs`（16） | 未发现确认缺陷 |
| F12 Delegate/Bundle | `v0302/budget/resource_bundle_v040.rs`；`tests/resource_bundle_v040.rs`（16） | 未发现确认缺陷 |
| F13 validate bridge | `security/cap_validate_bridge_v040.rs`；`tests/cap_validate_bridge_v040.rs`（4） | 未发现确认缺陷 |
| F04 wait bridge | `security/ipc_wait_bridge_v040.rs`；`tests/v040_ipc_wait_bridge.rs`（起点 8，现行 10） | 原快照未发现缺陷；并发改动另记 |
| F09 timer close | `prototype::domains::platform::timer`；`domain_platform::close_timer`；`prototype --test domain_platform`（26） | 未发现“清除仍在投递 callback”的路径 |
| 候选覆盖守卫 | `tools/verify_r710_candidate_coverage.py`、`r710_candidate_coverage.csv`、`tests/host/test_r710_candidate_coverage.py`（14→15） | **C-01、C-02 已修** |

## 确认问题与已修

### C-01（已修，守卫漏检）：同名接口族词只出现在注释里也被当作候选符号

- 位置：修前 `docs/implementation/r710_candidate_coverage.csv:6`（R2-ICD-005）
  的 `candidate_symbols` 为 `AgentGraphModel::bind_agent;AgentBind`。
  `grep -n AgentBind crates/prototype/src/domains/tasks/agent_graph_v040.rs` 只有
  `:5` 的模块注释（“interface families: `AgentCreate`, `AgentBind` / …”）；该
  文件没有名为 `AgentBind` 的 struct/enum/fn，它是**接口族名**，不是候选符号。
  真正的绑定返回类型是 `BindingRef`（同文件 `:213`）。
- 为什么旧守卫报绿：旧 `symbol_in_text` 只把源文件全文切成
  `_identifier_tokens(text)` 再按 `::` 分段查成员；注释、字符串、表达式里的
  同名 token 都算。实测 `symbol_in_text("AgentBind", _identifier_tokens("// … AgentBind …")) == True`，
  所以 R2-ICD-005 被判为有可定位候选（CANDIDATE_UNBOUND），构成“同名不存在”
  误记。
- 修复：
  1. 该行第二段符号改为真实存在的 `BindingRef`（保留
     `AgentGraphModel::bind_agent`）。改动只在清单第 6 行。
  2. 守卫先剥掉 Rust 注释（含嵌套块注释）、普通/原始字符串与字符字面量；
     单段符号必须是 `fn/struct/enum/trait/type/const/static/mod/union` 或
     `macro_rules!` 的声明名；`Type::method` 要求 `Type` 是声明的
     struct/enum/trait/type/union，末段是声明的 `fn`。仅在注释/字面量/普通
     表达式里出现不再计数（`tools/verify_r710_candidate_coverage.py:103,176,399`）。
  3. `tests/host/test_r710_candidate_coverage.py:273` 新增
     `test_comment_or_string_mentions_do_not_count_as_candidate_symbols`：注释里的
     单段符号、字符串里的 `fn`、注释里的 `DemoModel::*` 均必须被拒。
- 回归证据：修守卫后、改清单前，`python3 -B tools/verify_r710_candidate_coverage.py`
  为 `COVERAGE_ONLY_FAIL`、exit 1，唯一错误是
  `coverage R2-ICD-005: candidate symbol 'AgentBind' not found`；改清单后
  `COVERAGE_ONLY_PASS`、exit 0；单测由 14 增至 15，全部通过。
- 说明：这是一条“候选覆盖指针”数据/守卫的漏检，不代表接口已实现；修后
  `implementation_binding=NOT_CLAIMED`、`runtime=NOT_RUN`、
  `formal_verdict=false` 不变。

### C-02（已修，守卫负向测试未接 CI 触发/执行）

- 修前 `.github/workflows/v0303-preparation.yml` 的 `on.push.paths` 与
  `on.pull_request.paths` 只有 `docs/design/v0.4/**`，没有新增的
  `tools/verify_r710_candidate_coverage.py`、
  `tests/host/test_r710_candidate_coverage.py`、
  `docs/implementation/r710_candidate_coverage.csv`；只改这三个文件的变更不会
  触发该 workflow。该 workflow 的 step 只执行守卫脚本，不执行 14 个静态单测
  （全仓库没有别处引用 `tests.host.test_r710_candidate_coverage`），所以负向
  测试只在手工运行时才被执行。
- 修复：给 push/pull_request 两个 paths 列表各追加上述三条路径；在
  “Verify the V0.4 R7.10 design index” step 的守卫之后追加
  `python3 -B -m unittest tests.host.test_r710_candidate_coverage`。
  `ruby -ryaml -e 'YAML.load_file(...)'` → `YAML_OK`，exit 0；本地该单测
  15 passed，exit 0。未在 GitHub Actions 上真实运行（见“未运行”）。
- 上述三条路径是本次新文件自身；CI 的 `docs/design/v0.4/**` 及其他既有 paths
  未改语义。

## 逐项核对（未发现确认问题）

### F12 Delegate / Bundle（`resource_bundle_v040.rs`）

- Delegate：幂等 receipt 只对**完全相同**的 `DelegateRequest` 返回原 outcome，
  任一字段不同即 Conflict；之后按 scope → parent 存在 → child 不存在 →
  `check_chain`（逐级未过期、parent generation 链接仍当前）→
  `expected_parent_generation` → child 期限 ≤ parent 期限 → 逐维
  `quota.fits_within(parent.available())` 检查（`:468,509`）。`available()` 是
  `limit - allocated`，成功后 `allocated += quota` 用 checked 加；新 child 的
  `limit=quota`、`allocated=0`。已有 child id 一律 Conflict，没有 reparent/
  重挂路径；parent 升代后旧 child 仍占父 `allocated`，`check_chain` 返回
  Stale，不会释放或二次分发。未找到可绕过的路径。
- Bundle：`prepare` 在写任何账前对**所有维**计算并检查
  `S + U + resources ≤ C_book` 与 `≤ C_W^lo`，未知 supply quality 直接拒绝
  （`:862`）；`bind_admission` 只把整份 P 移到 A，admission 复用在 bundle 间
  Conflict（`:934`）；`finalize` 先做单 revision CAS（`expected_revision` 与
  record.revision 比较），再做状态/准入/usage 的全部检查，超用整次请求不产生
  部分结算（`:990`）。CAS 输家不改 accounting；已完成 bundle 的 exact retry
  由 finalize receipt 幂等返回，任何不同 request 都在 receipt 比较处 Conflict；
  `Unknown` 把整份 U 移入 Q、不释放，`pending_ref=Some(finalize_key)`。上述
  路径均有 16 个测试中的正向状态断言和负向状态不变断言支持。
- 已声明边界（未当作本轮修复）：无 release/reclaim、无真实 F13/证据校验、
  无 Q 的后续结算，不是完整多维 F12 账本。

### F08 device submit（`device_submit_v040.rs`）

- `request_cancel` 只置 `cancel_requested` 并推进 state_version（`:1138`）；
  `cancel_drain` 只置 `queue.closed` 并返回 retained 计数（`:1115`）。两者都不
  释放 slot/credit、不写 stop proof；`publish_completion` 在 cancel 后仍可发布
  真实完成事实，`query_completion` 仍返回原事实，`cancel_requested` 保持可见。
  未发现把 cancel 当 stop 的路径。
- `CompletionOutcome::Unknown` 与 `Success` 分离；
  `CompletionReply::is_success()` 只对 Published(Success) 为 true（`:253`）；
  `progress.succeeded/failed/unknown` 分别计数（`:1086` 附近），Unknown 不会
  计入 succeeded。发布 Unknown 仍占用 retained 和 credits，不释放。未发现未知
  当成功。
- 完成序是队列密集 `seq`，旧 seq=Stale、跳号=Sequence，CAS 失败不消耗 seq；
  replay `submit` 不重复占 slot/credit。16 个测试通过。

### F13 capability validate bridge（`cap_validate_bridge_v040.rs`）

- `bridge_static_root` 只接受 `state==1`、depth=0 且 parent 全零的 static root，
  `owner_group==u32::MAX`，object_kind=12、rights=SNAPSHOT_READ，且三个
  snapshot-view label；handle 高 32 位必须等于 record_generation。其余形状
  Unsupported（`:124`）。
- gate 每次 `validate`/`admit` 都通过 `current_root` 重新读当前 observation 并
  和构造时 root_record 全字段比较；`revoke()` 后旧 permit 与重新 validate 都
  被 `cap_family_v1` 的当前 watermark 拒绝（`:209,226,241`）。4 个测试覆盖
  stale handle/记录代际、holder/target、rights、旧代/未支持形状、watermark 重读。
- 明确未建模（不当作通过）：source_role/label 的 authority 要求、行号半段
  handle、can_act 角色、当前行受保护读、持久化 revocation watermark 等。

### F04 ipc wait bridge（审计起点快照）

- 起点模块文档（23:09 版本）列的差异**不止 timeout**：native 每次绝对 deadline
  与 WaitModel 冻结首次 deadline（桥用 Conflict 拒变化）、native completion
  credit/单 receive slot/ACK retirement vs WaitModel 无 credit、native 只接受
  下一 recv_seq/单 slot vs WaitModel 可多 seq；另有 timeout 非粘性 vs
  TimedOut 粘性。因此“只在 timeout 未一致时才称 blocker”并不成立；round6
  汇总括号里只提了 timeout，是汇总精度问题，不是代码缺陷。原 8 个测试通过。
- 审计期间 par6-f04timeout 并发加入了 `timeout_blocking_recv`（调用
  `ipc_wait_v040::expire_wait` 后 retire 该 wait 和 mapping），并把 timeout
  从差异段移除；现行 bridge 测试 10 passed。该新改动不是本路修改，本路未对其
  做独立结论。
- 其余基于原代码的核对：mapping 按 (generation, recv_seq) 绑定、同 pair 同
  deadline 重试同一 WaitRef，变 deadline Conflict；mapping 只在 `model.enroll`
  成功且 slot 取得后写入，wait_ref 单调；complete 由 ReceiveTicket 的
  endpoint_generation+seq 驱动；retire/advance 清理 mapping 且 wait_ref 不复用。
  旧代映射在 advance 后被清掉，不会让旧代 enroll 绕过新代。

### F09 close_timer / callback 生命周期

- `Timers::close` 仅对 Idle/Armed/Terminal/Cancelled 返回 Closed 并移除 entry；
  Firing/Pending 返回 Draining，置 Pending+retiring（`:241`）。
  `delivery_permitted` 要求最新 generation、Firing/Pending 且 `!retiring`
  （`:380`），因此 close 后旧 callback 不唤醒（与
  `R7-F09-D2-T02-REARM-CLOSE` 的 “old callback no wake; drain tracked”一致）。
- Native `close_timer` 只在 `TimerClose::Closed` 时 `clear_timer_slot(i)`；若
  Firing/Pending 则不清。native `poll` 只有 `complete_fire`（同一 generation）
  成功后 state 为 None（即 close 的 Pending→retire）才清 owner 槽；`EVENTS`
  同时保存 generation。回调期间 close 看到的是 Firing→Draining，要等回调返回
  后才由 complete_fire 退休，未找到“close 清掉仍在投递 callback”的路径。
  26 个 `prototype --test domain_platform` 测试通过（含 Firing→Pending、Draining、
  槽不提前复用、旧 complete_fire Stale）。

### 候选覆盖边界与 BOUND/UNBOUND 未混淆

- 守卫只接受 `CANDIDATE_UNBOUND` 或 `NO_MODEL`；8 列表头固定，禁止
  implementation_symbol/binding_status/verification_status/source_sha256；
  `report` 固定 `coverage_only=true`、`implementation_binding=NOT_CLAIMED`、
  `runtime=NOT_RUN`、`formal_verdict=false`。
- 另跑实现 binding 守卫：89 ledger 行全 `UNBOUND`、implementation_symbol 全
  `UNBOUND`，`bound=0 / unbound=89`、exit 0；候选清单不是 binding。
- 负向测试是真实断言：缺/重/未知 interface_id、owner/interface 不符、假路径、
  绝对路径、假符号/空符号、假测试路径、NO_MODEL 带指针/空 notes、status 为
  BOUND/IMPLEMENTED、塞 implementation_symbol 列、CLI exit 0/1。它们都实际修改
  CSV 后重新调用 `check`，不是只构造对象。

## 未确认观察（未修，交由 owner/接线前确认）

- 新守卫是**词法级声明**检查：`Type::method` 只要求类型名和同名 `fn` 各自在
  剥注释/字面量后的源文件中声明，不验证该 `fn` 就在该类型的 impl 内；本轮
  89 行的现有符号都通过了更严格的 impl 关联抽查（仅 R2-ICD-005 的原
  `AgentBind` 不通过），但这不是类型绑定证明。
- `BundleFinalizeOutcome.pending_ref` 直接使用 caller 的 `finalize_key`，该 key
  只在单个 bundle 内用于 finalize 幂等，跨 bundle 不强制唯一；若真实 owner 把
  pending_ref 当全局句柄，接线前需冻结唯一性。本模型没有承诺，未改。
- `Timers::close` 先置 `rearm_closed` 再调 `backend.cancel`；若 backend.cancel
  返回 Err，entry 保留 Armed 但 rearm 已被关闭。native `TimerEvents::cancel`
  在当前调用序列下只会因 `timer_slot` 失败而 Err，正常路径不可达；host 假
  backend 可构造。未发现设计对该失败的原子性有明文承诺，未改。
- 原生 `kernel` 的 `close_timer` 包装层没有 host/native 直接回归测试，只有
  `Timers` 模型测试；本轮对包装层只做了代码走查（未运行 EL0/QEMU）。

## 验证命令与退出码

cwd 均为 `/Volumes/MacData/CyxiaOS/v0.4.0`。Rust 命令经 `git cyx-run` 执行。

| 命令 | 退出码 | 结果 |
|---|---:|---|
| `python3 -B tools/verify_r710_candidate_coverage.py` | 0 | `COVERAGE_ONLY_PASS`；interfaces=89 coverage=89 covered=87 no_model=2 tests_files=31 |
| `python3 -B -m unittest tests.host.test_r710_candidate_coverage` | 0 | 15 passed（C-01 新增 1 个含 3 个断言的测试） |
| `python3 -B tools/verify_r710_implementation_binding.py` | 0 | `STATIC_BINDING_GUARD_PASS`；bound=0 / unbound=89；runtime NOT_RUN / formal false |
| `git cyx-run cargo test -p cyxia-kernel-core --test device_submit_v040 --test resource_bundle_v040 --test cap_validate_bridge_v040 --test v040_ipc_wait_bridge --locked --offline` | 0 | 16 / 16 / 4 / 10 passed |
| `git cyx-run cargo test -p cyxia-prototype --test domain_platform --locked --offline` | 0 | 26 passed |
| `ruby -ryaml -e 'YAML.load_file(".github/workflows/v0303-preparation.yml")'` | 0 | YAML_OK |

未运行：QEMU / AArch64 native / 真实 EL0 / 全量 workspace / GitHub Actions 实际
触发。本轮无 R7-* 正式 case PASS，未提升模型、设计或运行门。
