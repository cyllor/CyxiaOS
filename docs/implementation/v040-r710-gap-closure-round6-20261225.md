# V0.4.0 / R7.10 缺口补齐 — 第六轮 8 路并行（2026-12-25）

工作树 `/Volumes/MacData/CyxiaOS/v0.4.0`，分支 `work/v0.4.0-20261225`，HEAD `695dc371`。
设计仍 Proposed / NOT_RUN。**本轮不再新增“只造模型”的项；补充了覆盖面、接线桥与独立审计。**

## 本轮 8 路

| 路 | 结果 | 关键文件 | 验证 |
|---|---|---|---:|
| F08 Submit | `device_submit_v040`：Submission 绑定 device/queue/capability gen + request digest；同键幂等/异摘要 Conflict；QueryCompletion 只发真实 completion；CancelDrain 只是意图，不证明 stop；CAS cancel-vs-complete；容量不部分生效 | `security/device_submit_v040.rs:431,706,830,910,1103,1115,1138` | 16 |
| F12 Delegate/Bundle | `resource_bundle_v040`：Delegate 逐维≤父+父链过期；BundlePrepare 多维原子预留；BundleFinalize CAS；PressureView 只读且 Unknown → None；BindAdmission | `budget/resource_bundle_v040.rs:306,509,862,934,990,1109` | 16 |
| 候选覆盖清单 | `r710_candidate_coverage.csv` 89 接口：86 有候选模型、3 NO_MODEL（F03.ReclaimRequest、F04.SubmitAsync、F04.BufferTransfer）；`verify_r710_candidate_coverage.py` + 14 负向测试，接 CI | `docs/implementation/r710_candidate_coverage.csv`；`tools/verify_r710_candidate_coverage.py` | guard 0 / 14 tests |
| F04 等待桥 | `ipc_wait_bridge_v040`：真实 ReceiveTicket seq → WaitModel、同 pair 重试同 WaitRef、exactly-one waiter、cancel/complete race、旧 gen Stale；明确不接默认（native Timeout 非粘性 vs WaitModel TimedOut 粘性不兼容，见 blocker 记录） | `security/ipc_wait_bridge_v040.rs`；`ipc_receive_v3.rs:84-88` | 8 |
| F09 close 接线 | `domain_platform::close_timer` 接 `Timers::close`：Armed→取消清槽，Firing/Pending→Draining 等 complete；close 后 arm Stale、槽不提前复用；poll 完成路径清槽；旧 complete generation Stale。**但 `domain_platform.rs` 不在默认编译图，此接线未生效（见 default-path audit）。** | `kernel/src/platform/virt/domain_platform.rs:492,582,636`；`domain_platform.rs` 测试 | domain_platform 26 |
| F13 CapabilityValidate 桥 | `cap_validate_bridge_v040`：仅活 depth-0 static-root、从受保护观察桥接；每 validate/admit 重读当前 root watermark；旧 handle/holder/rights → 拒；Unsupported 形状不授 ADMIT | `security/cap_validate_bridge_v040.rs:58,124,175` | 4 |
| 审计 A（F02/F03/F05/F06） | 发现并修 A-01：`ComputeResultModel::admit_node` 升代曾清零 winner/stop/delivery → 同 win 可二次提交、通知二次发。现在只要旧代有 terminal 等事实即 Conflict 不改状态；新增回归；其余 10 项未见确认问题 | `compute_result_v040.rs:63,876,927,958`；`v040-candidate-model-audit-a-20261225.md` | f02_compute_result 18 |
| 审计 B（其余候选） | 未发现模型实现缺陷；纠正 `round2` 文档“所有新增未接默认入口”的错误（F04 signed path 实际已接；F09 timer 的 `domain_platform` 接线不在编译图，未生效；见 `v040-default-path-effect-audit-20261225.md`）；记录 B-02 待 owner：recovery_obligation 旧代义务仍可读但不可 coordinate/settle 的张力 | `v040-candidate-model-audit-b-20261225.md` | 13 个 candidate test binaries 153 passed |

## 合并验证

| 命令（cwd=/Volumes/MacData/CyxiaOS/v0.4.0） | 退出码 | 结果 |
|---|---:|---|
| `git cyx-run cargo test -p cyxia-kernel-core --test device_submit_v040 --test resource_bundle_v040 --test cap_validate_bridge_v040 --test v040_ipc_wait_bridge --locked --offline` | 0 | 16/16/4/8 passed |
| `git cyx-run cargo test -p cyxia-prototype --test domain_platform --test f02_compute_result_v040 --locked --offline` | 0 | 26 + 18 passed |
| `python3 -B -m unittest tests.host.test_r710_candidate_coverage` | 0 | 14 passed |
| `python3 -B tools/verify_r710_candidate_coverage.py` | 0 | `COVERAGE_ONLY_PASS`：89 interfaces / 86 covered / 3 no_model |
| `git cyx-run cargo fmt --all -- --check` | 0 | 通过 |
| `cargo test --workspace --locked --offline` | 0 | 本轮合并后全量通过 |
| binding guard | 0 | bound=0/unbound=89，runtime NOT_RUN，formal false |

## 仍卡住的缺口

- **默认路径接线**：大量候选模型仍无生产 caller。真实 kernel 源码里只有 F04
  blocking IPC（仅设置 `CYXIA_STARTUP_CATALOG_DIR` 的 `cyxia_startup_catalog` signed
  path）已接；F09 timer 只有 `crates/prototype` host 模型，`domain_platform.rs` 不在
  编译图，不能计为接线。后续 F12 signed business profile 接 `new_with_parent_budget`
  （仅 catalog + business package，值不变，见 `v040-f12-default-wiring-20261225.md`）。
- F04 `ipc_wait_v040` 的 TimedOut 粘性 vs native `ipc_receive_v3` timeout 非终态
  语义冲突，是接默认路径的明确 blocker（见 bridge 报告）。
- F12 父域预算：后续 signed business profile 已接 `new_with_parent_budget`
  （仅 catalog+business package，值不变，见 `v040-f12-default-wiring-20261225.md`）；
  默认 Scheduler/REFERENCE 未改；`window_ledger`/`resource_bundle_v040` 未接。
- F03/F05/F06/F07/F08/F10/F11/F13/F14/F15 候选模型均未接真实 owner/门/持久化。
- 候选覆盖 NO_MODEL 3 个：F03.ReclaimRequest、F04.SubmitAsync、F04.BufferTransfer。
- B-02：`recovery_obligation_v040` 升代后旧义务 query 可见但无法 settle/coordinate，
  与冷重启恢复义务有张力，需 owner 裁定。
- 未运行 QEMU/真实 EL0/native 运行；89 interface implementation_symbol 仍 UNBOUND；
  无任何 R7-* 正式 PASS。
