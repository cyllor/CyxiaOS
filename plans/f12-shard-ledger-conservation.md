# F12 分片资源账本守恒：模型检查证明计划

Finding（用户外部审核项）：分片资源账本守恒未证明——物理容量与主体配额双维计账、跨片托管、补额和回收存在待验证的并发交错。**验收：模型检查证明零超配、零重复释放、零重复授予，UNKNOWN 不提前释放。**

设计依据：F12 §7.5.1（容量守恒式 Cᵣ = R + Froot + Σ(Fᵢ+Pᵢ+Aᵢ+Qᵢ) + X，各项非负互斥）、§7.5.1.1（双维额度 Q(g,q) = Uroot + Σ(Uᵢ+Pᵢ+Aᵢ+Qᵢ) + Xgq；局部 prepare 同门 F→P 且 Ui→Pi，不得先发布一维再补另一维；释放须权威证明同门归还）、§7.5.2（ALLOC_LOCAL/FREE_LOCAL/EXPORT/IMPORT/RECONCILE 线性化；UNKNOWN 不释放；同键重试查询；无证据不得双重释放；CANCEL 与 IMPORT 同根门互斥；无证失联/未知托管不清零）、§7.5.6（补额 min(高水位差,批次,根空闲,主体剩余)；源仅 EXPORT 真实未消费 F/U；不跨片夺取 in-flight；回收不侵占恢复池）、§7.2（UNKNOWN 是请求方知识状态不是账本状态；调用者超时不替所有者释放容量）。

审计落点：L03-002（OPEN_BY_DESIGN：机制已在 v0301_candidate 候选层，数值与设计一致，未接生产）。**本 finding 的缺口是守恒的模型检查证明，不是重建机制，也不是生产接入。**

## 被检系统（真实实现，公开 API 驱动，不重建影子真值）
- `v0301_candidate/pages.rs`：DelegationIndex（2bit 归属，reassign_free/reassign_from_ledger 严格排序+proved_free+无部分更新）、refill_amount（Page 8/32/32、Credit 1/4/4，available>low→0）。
- `v0301_candidate/page_transfer.rs`：FreePool<N>（free/owned/sequence/tail/reserve/reclaim；reclaim 失败保留 token；末代际永久退役）、Custody<R>（register/bind_group_quota/register_shard_quotas/export/import/cancel/reconcile_cancel/mark_unknown/ack/query/owner/generation；高水位 id 防重发；终态同键同摘要幂等 replay、异摘要 Conflict；Unknown 非 reconcile 拒绝；reconcile 需 verify）。
- `v0301_candidate/quota.rs`：LocalQuota（physical_free/group_free/prepare/prepare_with（同门双维 F→P+Ui→Pi，资源失败原子）/reserve_page/admit_page_with_credit（配对页+信用、request_id 去重）/activate/mark_unknown/rollback（仅 Reserved）/complete_after_proof（Active|Unknown+verify）/cancel_page/reclaim_page/mark_admission_unknown/reclaim_admission/export_pages/import_pages/cancel_pages/reconcile_cancel_pages（与 Custody 配对计账））。
- `frame_meta_v0199::Ledger`：物理唯一权威（exact_free/reserve_delegated_exact/reclaim/quarantine/check_delegated/select_delegated）。

## 治理边界
- 只增测试文件（tests/ 自动发现，feature `v0301-candidate` 门控），**不改任何生产/候选实现**；发现违例→报告最小复现序列，协调者裁定修复后另加回归测试。
- 模型检查=**有界构型上的穷举交错证明**（明示覆盖的构型/操作集/深度），不是全构型证明；种子化模糊=可复现采样。原生多核真实并发运行证明仍属 G4；生产接入仍 OPEN_BY_DESIGN（L03-002，G1 冻结后）。**不声明 G1 冻结或运行 PASS。**
- 世界夹具复用既有模式（tests/v0301_page_transfer.rs、v0301_atomic_admission.rs、page_transfer.rs root_version_tests）：FrameMeta 行缓冲跨运行复用（COUNT×40B=10MiB，勿每排列新建）。

## 三路并行分解（写域不相交）

| 路 | 新文件（仅此一文件） | 内容 |
|---|---|---|
| MC | tests/v0301_ledger_model_check.rs | 穷举交错模型检查引擎+物理/托管守恒：小世界（root+2 业务片、FreePool<4>、Custody<4>、少量真实 frame），操作字母表 {reserve, reclaim(verify ok/fail), export, import, cancel, mark_unknown, reconcile_cancel(verify ok/fail), ack, replay(同/异摘要), tail}；固定操作多重集的全排列 + 有界 DFS（状态指纹去重）；每步后断言不变量 I1–I6 |
| DQ | tests/v0301_ledger_quota_model_check.rs | 双维额度/准入穷举交错：LocalQuota Page+Credit 配对，操作 {prepare, activate, mark_unknown, rollback, complete_after_proof(ok/fail), reserve_page, cancel_page, reclaim_page(ok/fail), admit_page_with_credit, mark_admission_unknown, reclaim_admission(ok/fail), 重复 request_id}；每步断言双维守恒+零超配+UNKNOWN 计费保留 |
| RF | tests/v0301_ledger_refill_race.rs | 补额/回收性质+竞争+模糊：refill_amount 小输入穷举（单调性/上界/水位语义）；空闲回收只取未消费 F（in-flight 不可夺）；回收不侵占恢复池（恢复信用不入普通委托）；定向竞争（CANCEL vs IMPORT 互斥、UNKNOWN vs 超时、replay 幂等、双重释放/双重授予尝试）；种子化随机交错模糊（固定种子可复现，每步守恒断言） |

## 不变量（每步后核验，各路按域覆盖）
- **I1 物理守恒（零超配）**：每片 physical_free + Σ活 token 物理量 == 期望 physical_limit（初始±转移±退役，由操作日志推导）；pool.free + 活页 token 数 + 托管 X 批次数 == pool.owned；全 Ledger free+reserved+allocated+quarantined+permanent == COUNT。
- **I2 主体配额守恒（零超配）**：每 group_free(g,gen) + Σ该组活 token 配额 == 组上限；根剩余+已下发 == bind 上限；组跨片之和 ≤ 组上限。
- **I3 零重复释放**：同 token 二次 rollback/complete/reclaim 必失败且计数零变化；终态转移 replay 返回原回执且 pool.free 零变化；已 reclaim 页再 reclaim 失败；释放后旧 token Stale。
- **I4 零重复授予**：同 transfer_id 异内容 export → Conflict；import 二次不二次 append；同 request_id 二次 admit → Busy；槽代际单调不复用；X 托管批次不在任何 free 列表（book.owner + ledger.exact_free 逐项核对）。
- **I5 UNKNOWN 不提前释放**：mark_unknown 后无证明的 complete/reconcile/reclaim 必失败且计费保留（physical_free/group_free/pool.free 零变化）；Unknown 转移非 reconcile 路径拒绝；verify 失败保留全部占用；仅权威证明（verify Ok）同门归还。
- **I6 失败原子性**：任何 Err 返回后全部公开计数器与调用前一致（prepare_with 资源失败、export 校验失败、finish 校验失败无部分更新）。

## 收口（协调者）
三路自跑 `cargo test -p cyxia-kernel-core --features v0301-candidate --test <name>`；协调者复跑全量候选套件+默认套件+默认 aarch64 check，审查穷举覆盖声明与违例报告，更新计划实施结果，整理提交。若发现真实违例：先修复（另路）再回归，修复前不声明证明成立。

## 验证义务（不判 PASS）
- 原生多核真实并发（短锁/根门串行化在真实 IRQ/抢占下的交错）：G4。
- 生产接入差分与守恒（§7.5.5）：G1 冻结选型后。
- 模型检查覆盖=有界构型穷举+种子采样，报告必须明示构型参数与探索计数，不冒充全状态空间证明。

## 实施结果（2026-12-02，三路完成 + 协调者复核，零违例）

**交付（三路自跑 + 协调者亲自复跑）：**
- MC `tests/v0301_ledger_model_check.rs`（1478 行，9 测试，~30s）：root FreePool<8> + cpu1/cpu2 FreePool<4>、Custody<4>、8 真实帧、1 组；13 操作字母表；6 个固定多重集**全排列 3120 运行**；深度 6 去重 DFS **前沿耗尽=完全探索**（21425 worlds / 6006 唯一状态 / 15419 去重命中）；每步（Ok 与 Err）断言 I1/I3/I4/I5/I6 + 配额隔离（raw 物理/托管操作不扰动已注册 LocalQuota 计数）。
- DQ `tests/v0301_ledger_quota_model_check.rs`（2271 行，8 测试，~4s）：会计世界（Page/Credit LocalQuota）8 多重集 1320 运行/7320 步 + 深度 6 去重 DFS 319 唯一状态/12128 回放步；配对世界（Custody<4>+FreePool<8>+真实 Ledger+register_shard_quotas）8 多重集 1800 运行/10080 步，每运行末全 Ledger 五态和==COUNT；I1–I6 双维守恒、prepare 双维原子（无单维先发布）、UNKNOWN 双维保留、重复 request_id/陈旧 token、跨片组之和≤组上限、根剩余+已下发==bind 上限。
- RF `tests/v0301_ledger_refill_race.rs`（2245 行，9 测试，~3s）：refill_amount 双类 0..=40 穷举 **137,842 组合**（min 规则/水位/单调性/上界=补额决策层零超配）；reassign_free 畸形批次全 262144 项索引零变化 + in-flight 永不被夺；恢复槽位掩码隔离（回收不侵占恢复池）；定向竞争（CANCEL vs IMPORT 同根门互斥、UNKNOWN vs reconcile/调用者超时、双重释放/双重授予、失败原子性全快照）；固定种子 0x5EEDF12C00000001 内联 xorshift64* **2000 序列/90,072 步**（29,548 Ok/60,524 Err）每步 I1–I6。

**协调者复核**：MC 9/9（30.14s）、DQ 8/8（4.23s）、RF 9/9（3.10s）亲自复跑；候选全量套件 **46 ok/0 FAILED**、默认全量套件 46 ok、默认 aarch64 kernel check exit 0（9 既有警告）、rustfmt 三文件干净。

**两处不变量措辞修正（MC 路发现、协调者对照实现确认、文件头注明）：**
1. X 托管帧在 FrameMeta 仍物理 FREE（export 不动 FrameMeta 行；check_batch/finish 要求 exact_free==true）——正确的「不在任何 free 列表」性质 = X id 不出现在任何池 free 栈（tail() 逐项交叉核验），归属仍源。简报原括号措辞有误，检查器断言真实契约。
2. 守恒式分层：每片 free+活 token==owned（export 已从源 owned 移除 X）；全局 Σowned+ΣX+retired==总量；与设计 §7.5.1（X 独立项）一致。

**结论：验收四性质在有界构型上成立——零超配（I1/I2）、零重复释放（I3）、零重复授予（I4）、UNKNOWN 不提前释放（I5），另加失败原子性（I6）。未发现实现违例，实现零改动。** 本证明为有界构型穷举交错+种子采样，非全状态空间证明；原生多核真实并发运行证明仍属 G4；生产接入仍 OPEN_BY_DESIGN（L03-002，G1 冻结后）。**不声明 G1 冻结或运行 PASS。**