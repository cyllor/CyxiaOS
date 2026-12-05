# D05 队列准入回执的 R82 迁移候选

目标基线为 `2bdffcefd91e91c775c87b9fb04b454a352c02a1`。历史工作账本位于 `77a7c6903065be00f49b252e5000fd8daffc3400:docs/implementation/v0301-parallel-work.json`，文件 Git blob 为 `e2031b732b545b0cc3360d2f2686cf5789ffe554`。`R82-IPC-D05-TRANSITION-EFFECT-01` 的历史交付状态为 `NOT_RUN`，当前记录保留该状态。原始 R82 补丁清单和运行日志尚待找到。

历史 R76 来源为 `9e1245500213db25f50490c48c341f359fe14864`，合并提交为 `481ad30006c926a557f94e89245ddc01238ef89b`。历史 R82 基线 `b591cfaa1f520d93fc2e998d383e94c9ca45c481` 的 D05 owner blob 为 `a429b658993be5e8ac6ae9d6d2498b8e875ef58c`，IPC 测试 blob 为 `61de8b1863f10ff20fc4a66f2989d10a4e4a5bfa`。目标 owner blob 为 `ce5af396554d57999d45b3b3ff06fa4395fe1244`，队列 blob 为 `797f737fcd19adb76c33bbdd12c663ef8288978b`。历史前序还含独立的 receive 序号缺口和已退役 ACK 行为，应分别复审。[R76 原始 PR](https://github.com/cyllor/CyxiaOS/pull/162)

本候选在既有 owner 内记录批准当时真实生效的前序限额。扩大额度由真实新入队见证，缩小额度由已认证新请求的单一额度拒绝见证。两种情况均要求前序额度与现行额度对该请求的结果不同。前序租约一旦失效，后续发送只按当前规则处理，该次发送缺少归属原转换的前序证据。回执沿用现有的请求身份、代际、版本和时间绑定。

## 可重放的组件证据

| 文件 | 候选 Git blob |
| --- | --- |
| `crates/kernel-core/src/control_plane/d05_owner_v0199.rs` | `18bc7395bb2ea51f1c1c51f87d5be669a06c4226` |
| `crates/kernel-core/tests/d05_transition_effect.rs` | `6c672056fc7d27311085e4ebfeff13268d1d88a5` |

使用 Rust 1.95.0，宿主为 `aarch64-apple-darwin`。将候选测试文件应用到目标 owner，可重现 12 个转换缺少回执及 R76 默认额度扩展缺少回执。使用候选 owner 后，12 个有向额度转换、包括 33 次 FIFO 交付和信用释放的 R76 回归、拒绝和租约边界均通过。

```sh
cargo +1.95.0 test --locked --offline -p cyxia-kernel-core --test d05_transition_effect -- --nocapture
cargo +1.95.0 test --locked --offline -p cyxia-kernel-core --lib d05_owner_v0199::tests
cargo +1.95.0 test --locked --offline -p cyxia-kernel-core --lib ipc_receive_v3::tests
```

| 本次运行日志 | 结果 | SHA-256 |
| --- | --- | --- |
| `r82-red.log` | 2 组预期失败，3 组对照通过 | `705a6adcd18626bcfa65110196fecfb1cf53f119d06afaed9c74e7a83d95fd41` |
| `r82-green.log` | 5 组通过 | `ce8592d47f0c225b56d5cf23f4705c37381d7dd1d7c476bf0fbb189f288db0fe` |
| `r82-owner.log` | 2 组通过 | `d36b08ac4edc52948b11463e939f59617c54fd7a1beb93a6d360f1db651f2386` |
| `r82-queue.log` | 3 组通过 | `f9e2a33add1f423bdc59bed4cec2c9a7774bf9673f53a48364644e5ef47d0704` |

正式 R82 仍为 `NOT_RUN`。原生签名证据需将真实发送者授权、首次请求、队列深度、有效前序和现行额度、拒绝原因及其发生时刻与回执绑定。目标签名夹具现有采集覆盖消息交付与 ACK，新增拒绝见证及原始清单、交叉架构和独立判定仍待交付。
