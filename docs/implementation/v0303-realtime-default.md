# V0.30.3 正常签名任务的默认实时支持

默认 AArch64 生产构建和 `cyxia-kernel-core` 启用 `v0303-realtime`。已有业务目录无需迁移。未提供实时授权的任务保持 GENERAL，签名清单选中的原生根任务可以取得 RT_SOFT 授权。开启或关闭控制面都使用同一个任务调度器。

本次在 `3ec0b468` 上复用 `a4b18eff` 的正常任务接入代码，保留当前分支的启动、控制面和回归检查。独立试验仍通过 `v0303-realtime-trial` 与 `v0303-realtime-selftest` 运行。默认功能没有引入 V0.30.2 的其他候选授权接口，也没有为任务授予 RT_STRICT 资格。

## 代码入口

| 环节 | 实现与检查点 |
| --- | --- |
| 默认构建 | [内核功能](../../kernel/Cargo.toml#L19) 和 [内核核心库](../../crates/kernel-core/Cargo.toml#L7) 默认启用基础能力。[discover](../../kernel/build/business_realtime.rs#L13) 检查目录输入是否成对、是否允许使用 |
| 授权 | [qualify](../../crates/kernel-core/src/security/realtime.rs#L120) 验证签名和清单。[prepare](../../kernel/src/arch/aarch64/production/signed_business.rs#L850) 核对实际包，按原线程额度暂存 |
| 激活与派发 | [open](../../kernel/src/arch/aarch64/production/signed_business.rs#L1155) 调用 [activate_staged_realtime](../../crates/prototype/src/domains/tasks/scheduler/realtime.rs#L261) 统一起点。[dispatch](../../crates/prototype/src/domains/tasks/scheduler.rs#L703) 限制每次派发 |
| 执行与结算 | [worker](../../kernel/src/arch/aarch64/production/signed_business.rs#L1687) 持原派发凭据进入用户态。[settle_dispatch](../../kernel/src/arch/aarch64/production/signed_business/realtime.rs#L276) 校验回执和睡眠条件，调用[原调度器结算](../../crates/prototype/src/domains/tasks/scheduler.rs#L1148) |

## 配置一个周期任务

在原有 `CYXIA_STARTUP_CATALOG_DIR` 中添加一对文件。目录仍需包含已签名的普通业务映像、部署配置及原有启动授权。清单按根任务选择器升序排列，未列出的任务不继承其他任务的实时权利。

| 文件 | 大小 | 含义 |
| --- | ---: | --- |
| `business-realtime.bin` | 320 字节 | 32 字节头及三个 96 字节的固定条目槽 |
| `business-realtime.sig` | 64 字节 | 由启动目录固定公钥验证的独立 Ed25519 签名 |

[清单编码器](../../tools/v0303_realtime_catalog.py) 能生成待签名字节。下面的例子只给第 2 个原生根任务配置 500 毫秒周期、400 毫秒相对截止时间和 30 毫秒 CPU 上限。

```python
# 在仓库根目录用 PYTHONPATH=tools 运行
from hashlib import sha256
from os import environ
from pathlib import Path
from v0303_realtime_catalog import encode_manifest, signature_message

catalog = Path(environ["CYXIA_STARTUP_CATALOG_DIR"])
image = (catalog / "business-package.elf").read_bytes()
policy = (catalog / "offline-config.bin").read_bytes()
manifest = encode_manifest([{
    "selector": 2,
    "package_digest": sha256(image).digest(),
    "phase_ns": 0,
    "period_ns": 500_000_000,
    "deadline_ns": 400_000_000,
    "budget_ns": 30_000_000,
    "priority": 10,
}], generation=1)
message = signature_message(sha256(policy).digest(), manifest)
```

用部署签名流程签署 `message`，将 `manifest` 和签名配对放入目录后重新构建。签名输入为 `CYX/STARTUP-REALTIME-SOFT/v1` 的 ASCII 字节、配置摘要与整份清单的 SHA-256 摘要顺序拼接。工具中的 `write_fixture` 只支持已固定公开测试公钥的临时目录。测试密钥不能用于部署。

清单代际必须非零并包含在签名内。它标识当前配置，没有单独的持久化防回滚计数器。实际派发受已确认的启动代际约束。

原生目录只支持选择器 1 至 3，优先级为 1 至 255，值越大优先级越高。要求相位小于周期，且 `0 < Q ≤ D ≤ T`。当前原生执行路径还要求 Q 和 D 至少为 4 毫秒，Q 不得超过原线程预算。签名、配置、映像、代际、条目或预算不合法时拒绝准入。缺失配对文件或关闭能力却提供清单会导致构建失败。选中 Linux 根任务会拒绝启动该配置，Linux 等待调用和派生任务目前没有周期完成接口。

## 调度和执行约束

- 原有启动目录先验证操作系统配置和业务包，再独立验证实时合同。业务任务在原调度器暂存，全部根任务就绪并满足控制面启动条件后，以同一受保护时刻绑定相对相位。准备和启动等待不占用首个作业周期。
- [共享时间计算](../../crates/contracts/src/realtime.rs) 从绝对起点计算名义释放点。错过的空闲周期直接跳过。未完成作业的阻塞或唤醒保留已用 CPU 和截止时间。已有最低份额、线程上限和每核每 100 毫秒最多 90 毫秒的承诺上限继续生效。
- [任务调度器](../../crates/prototype/src/domains/tasks/scheduler/realtime.rs) 在同一张派发凭据上限制线程、物理 CPU 和作业额度。代办服务与调整派发也受这些限制。临近释放点或截止时间会缩短可用区间。调度器固定存储上限为 52,432 字节，启用实时目录时额外计入每 CPU 192 条的有界观测队列。观测丢失仍必须显式报告且不得删除；owner 于 2026-12-19 批准有界 trace-loss 语义，并按 OW07 follow-up 收敛为最终**交错有界 trace-loss** 口径：`RT_TRACE_LOST` 只记录证据，不重置已完成作业或当前链，完整 `RT_RELEASE→RT_SETTLE*→RT_COMPLETE→expected_release` 链跨 loss 逐条严格校验并累计 completed（此前完成的作业保留）。仅当 loss 后链实际出现 gap/mismatch 时才重同步：放弃当前在飞损坏作业，跳过残留 `RT_SETTLE`/`RT_COMPLETE` 直到下一 `RT_RELEASE`；重同步 release 须落周期网格、晚于此前最后 release 且 `c == b + DEADLINE_NS`，此前 completed 前缀保留；无 loss 时原 mismatch 仍抛原严格错误。`TRACE_LOSS_BOUND=4096` 是累计被抑制 push 数上限（`b` 为累计丢失计数，不是环容量 `RECORDS=192`；真实 artifact 达 540）；仅 periodic 用例（RT owner slot2）的 loss 在 `a==2`、`1 <= b <= 4096`、`c==0`（不饱和）、计数非递减时可容忍，越界/饱和/回退/budget loss 仍为 `TraceLossFailure`（分类 `TRACE_LOSS`）。PASS 要求 `completed_jobs >= 3` 且末尾 `current is None`，不要求全部 completed 都在最后一次 loss 之后；`RT_ANCHOR` 后 progress 仍须 ≥3。budget 用例、丢失超界/饱和、缺失/未闭合、STOP/TAIL、任何 fault 或报告 loss（`V020_SIGNED_REPORT_LOSS`）仍 FAIL；关键义务不得由丢失补足。第一版口径（最后一次 loss 后 ≥3、此前 completed 不计入、bound=192）及旧 native run `50485240118` 的 `TIMEOUT_INCONCLUSIVE` 作为历史保留，不篡改、不改判；详见[owner 决策记录](f02-owner-decisions-20261219.md) §7.4。
- [原生任务的停止余量](../../kernel/src/arch/aarch64/production/signed_business/native_turn.rs#L27) 在没有实时清单的普通原生目录中也默认生效。普通原生根任务和获准的周期任务在同一张派发凭据内预付 2 毫秒执行片和 2 毫秒停止余量，在可用执行时间过半时请求定时中断。实际收费包括入口、执行和退出开销。定时器触发不证明任务已经停下。任何测得的超支都完整保留，无法证明执行费用时保留原派发。
- 短窗口和其他任务的临近事件只会退回未进入执行的派发。作业本身剩余不足 4 毫秒时，原生执行器停止该作业。超过退出余量的剩余值由 `RT_TAIL` 和 `RT_STOP` 原因 7 记录，回放要求未用额度加实际扣账恰好等于 Q。原因 1 的预算耗尽检查仍要求余额不超过退出余量。普通任务继续按窗口补充。已切分服务额度的目录中，未选中的根任务保留原有服务额度。
- 真正进入原生任务并成功执行睡眠至下一名义释放点或更晚，才可在结算后确认本周期完成。普通 I/O 阻塞、未进入执行、失败退出和旧回执均不能确认完成。撤销、代际变化、时钟异常和截止失败会关闭后续派发，未结算凭据保持有效。

冷启动时，Publisher 陷入后的请求复制必须一次完成。[minimum_decision_grant](../../kernel/src/arch/aarch64/production/signed_resident.rs#L1580) 让这个阶段等到原有 Decision 额度完整可用再开始。为减少控制器读取快照时的开销，[页表检查](../../kernel/src/arch/aarch64/window_path.rs#L228) 对四个特殊索引单独验证，其余索引每四个一组读取，按位累积差异。变更保留原控制面配额和页表验证规则。主机回归逐一覆盖七页共 3,584 个位置，确认两个可变槽可正常使用，其他位置的单项异常均被拒绝。相关源码摘要同步到 Chromium 的来源绑定，浏览器配置值和准入条件不变。

## 复现

```sh
cargo test --locked --offline
cargo build --locked --offline --release --target aarch64-unknown-none-softfloat -p cyxia-kernel
RUSTC="$(rustup which rustc)" PYTHONPATH=tools:tests/host:. python3 -B -m unittest \
  tests.host.test_realtime_catalog_inputs tests.host.test_realtime_worker_settlement \
  tests.host.test_v0303_realtime_default tests.host.test_chromium_window_maintenance
python3 -B tools/verify_v0303_realtime_default.py run \
  --qemu "$QEMU_SOURCE/build/qemu-system-aarch64" --qemu-source "$QEMU_SOURCE" \
  --output "$OUT"
```

`QEMU_SOURCE` 指向仓库正常生产验证要求的 QEMU 10.2.2 源码树及其构建产物，包含每 vCPU 的 PMU 计量补丁和 MTTCG 的 CNTPCT 补丁。`OUT` 是仓库以外尚不存在的目录。验证器按预先登记的顺序构建三个独立签名镜像并冷启动，对照原始 UART、三个 EL0 栈读回值和普通任务进度。每个场景只启动一次，保留失败记录。可单独回放一个已采集场景。

```sh
python3 -B tools/verify_v0303_realtime_default.py replay \
  --input "$OUT/periodic-off/capture" --case periodic --control-plane off
```

QEMU 的 CPU 费用与响应时间只描述本次模拟运行，无法证明硬件最坏执行时间或硬实时资格。

## 2026-12-13 本地验证

验证使用 `8c79a07a` 加本工作区改动。宿主为 Darwin arm64，工具版本为 rustc 1.95.0、Python 3.15.2 和 QEMU 10.2.2。固定运行 `final-5` 在启动前登记三个场景，各冷启动一次。运行期间宿主同时执行了部分构建与测试。两个周期场景均使用固定的 500 毫秒周期、400 毫秒截止时间和 30 毫秒 CPU 上限。

| 检查 | 结果 |
| --- | --- |
| 默认 Rust 测试 | 3,275 项通过，0 项失败，1 项按仓库设置忽略。忽略项为需要显式输出目录的 `export_native_power_cases` |
| 兼容性 | `cyxia-kernel-core --features v0302-candidate` 通过 1,291 项，忽略同一导出项。单独启用 `v0303-realtime-trial` 的 realtime 测试通过 17 项 |
| 主机与构建 | 15 组 Python 主机测试共 143 项通过。AArch64 默认构建、关闭实时入口的构建、独立实时自测以及 x86_64 独立自测均完成 release 构建。格式检查、源码绑定检查通过。原生 Clippy 完成，仍有 17 条警告 |
| `periodic-on` | 完成 3 个周期作业，最长响应 108.904 毫秒，单作业最高 CPU 用时 1.995498 毫秒。两个普通任务的进度均从 3 增长至 9 |
| `periodic-off` | 完成 4 个周期作业，最长响应 62.097008 毫秒，单作业最高 CPU 用时 6.002964 毫秒。两个普通任务的进度分别从 9、10 增长至 18、19 |
| `budget-off` | 不主动让出的任务被停止，实际扣账 26,669,424 纳秒，退回未执行尾额 3,330,576 纳秒，合计恰为 30 毫秒。停止后该任务进度保持 21，普通任务分别从 296、294 增长至 568、556 |

[本轮判定与摘要](evidence/v0303-realtime-default-20261213/validation.json) 及[原始串口、EL0 栈读回和历史尝试](evidence/v0303-realtime-default-20261213/raw-evidence.zip) 可单独核查。将压缩包解到新目录，使用上方回放命令，其中 `OUT` 指向解压位置。每个场景均从原始帧重新计算结果。前几轮的配置不符、进度采样不足、控制器超额和串口损坏记录均保留。最新两轮的三个实时镜像分别逐字节相同，第二轮还验证了普通目录路径变更后的构建。

### 无清单兼容性

另用同一份业务包，关闭控制面，成对移除实时文件，保留其余已签名目录内容。首次基线对照因内核生命周期签名不同而拒绝启动。使用基线内核自己的生命周期签名复测后，在原版本和改动中间版本都观测到 3 次超额和隔离掩码 14。默认停止余量接入后，使用相同的最终镜像做两次独立冷启动。

| 宿主条件 | 三个普通任务的进度 | 派发次数 | 超额次数 | 隔离掩码 |
| --- | --- | ---: | ---: | ---: |
| 并行运行其他回归 | `3,2,3` → `6,5,6` → `9,8,9` | 26 | 0 | 0 |
| 单独运行模拟器 | `7,8,8` → `7,8,8` → `11,12,12` | 36 | 0 | 0 |

两次都没有实时授权事件，三个普通任务均完成计算并进入睡眠。[普通目录对照记录](evidence/v0303-realtime-default-20261213/ordinary.json) 和[原始观测](evidence/v0303-realtime-default-20261213/ordinary-catalog.zip) 与前述固定三场景分别保存。

## 回退

恢复原有签名目录，成对移除新增清单和签名并重新构建、签署镜像，所有任务按原普通策略运行。要在构建时同时关闭内核的实时目录入口，可对 `cyxia-kernel` 使用 `--no-default-features --features v0199-local-native,v020-production`。这两种方式都不要求改写已有业务映像或磁盘格式。
