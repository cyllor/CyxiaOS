# V0.30.3 四核签名业务调度

适用范围是 REF-A53-QEMU-4 的 AArch64 默认启动目录。CPU0 继续执行启动、控制、恢复和结算工作。驻留循环在角色已经退出用户态、没有未结算的派发且受保护服务无待处理请求时，才尝试一次有界业务派发。四核使用同一份 Scheduler、启动代际和物理核预算。

## 选择启动配置

| 业务配置 | CPU0 | 普通任务迁移 |
| --- | --- | --- |
| 普通签名 ABI3 根任务，无独立服务授权和 RT 清单 | GENERAL | 4 个根任务均可在 CPU0–CPU3 执行 |
| v1 清单，320 字节，选择器 1–3 | GENERAL | 固定实时配置的初始放置 |
| v2 清单，416 字节，选择器 0–3 | 选择器 0 通过签名、映像和预算校验后获得 RT_SOFT，未选中时保持 GENERAL | 实时配置保留初始放置 |

申请 CPU0 周期执行时，用 [清单编码器](../../tools/v0303_realtime_catalog.py) 显式指定版本 2。下例只生成清单和待签名字节。周期、相位、截止时间、预算和优先级取自本次集成验证负载。

```python
from hashlib import sha256
from os import environ
from pathlib import Path
from tools.v0303_realtime_catalog import encode_manifest, signature_message

catalog = Path(environ["CYXIA_STARTUP_CATALOG_DIR"])
image = (catalog / "business-package.elf").read_bytes()
config = (catalog / "offline-config.bin").read_bytes()
manifest = encode_manifest([{
    "selector": 0, "package_digest": sha256(image).digest(),
    "phase_ns": 1_000_000_000, "period_ns": 2_000_000_000,
    "deadline_ns": 1_800_000_000, "budget_ns": 30_000_000, "priority": 10,
}], generation=1, version=2)
to_sign = signature_message(sha256(config).digest(), manifest)
```

按部署目录的签名流程，用该目录对应的签名密钥签署 `to_sign`。将 `manifest` 和 64 字节签名分别作为 `business-realtime.bin`、`business-realtime.sig` 成对提供。重建并完成原有生命周期签名。v1 的签名域、选择器和默认编码行为不变。启动时所有周期任务使用同一个激活时间，按已认证的相位释放。周期任务通过受验证的 Sleep 完成作业，超期、超额和撤销仍会停止任务。

## 迁移边界

[构建选择](../../kernel/build/business_package.rs) 对无独立服务依赖的普通签名包自动启用四核调度。独立 VM 或任务服务授权、FILE 属主、驻留网络、配对完成预留及实时配置保持原亲和约束。实验性的 `unified-cpu-pool` Cargo 功能控制另外的属主及唤醒适配器，此处无需开启。

[交换路径](../../kernel/src/arch/aarch64/production/signed_business/pool.rs) 在对齐窗口开始时轮转选择对端。两端均须已停止、可运行、亲和允许、无未结算回执或跨窗欠账。执行许可和调度器同时保护两端。任一条件失败则保留原放置。任务的上下文、页表、ASID 和线程身份一起保留，物理计时器、中断、回执和已用额度留在执行核。CPU0 只在结算完成后释放许可。普通任务不能从交换获得额外预算。

`V020_SIGNED_BUSINESS_READY` 的历史掩码 14 表示三个远端工作核。CPU0 通过 `V0303_CPU0_RT_PROGRESS` 或 `V0303_CPU0_GENERAL_PROGRESS` 单独报告物理执行次数。预算轨迹 v6/v7 记录执行时的真实线程和业务类别。队列中的实时日志不阻塞同一作业的后续 Sleep。

## 验证

以下命令在仓库根目录运行。QEMU 使用仓库现有的生产 PMU 和 CNTPCT 补丁，输出目录应在源码树外且尚不存在。两种负载使用独立的公开测试密钥目录和一次性磁盘。

```sh
python3 -B tools/verify_v0303_cpu_pool.py run --case all \
  --qemu "$QEMU_SOURCE/build/qemu-system-aarch64" --qemu-source "$QEMU_SOURCE" \
  --output "$EVIDENCE"
python3 -B tools/verify_v0303_cpu_pool.py replay --input "$EVIDENCE/cpu0-rt"
python3 -B tools/verify_v0303_cpu_pool.py replay --input "$EVIDENCE/migration"
```

实时用例要求至少 3 个完整作业，并检查每次释放、实际计费、截止时间和用户态校验和。迁移用例要求两次停机采样之间所有任务继续执行、有新的迁移发生，并且每个任务的实际执行掩码均达到 15。QMP 必须报告 4 个独立执行线程。任一条件缺失均不能通过。

验证范围不包括 RT_STRICT、运行中实时作业迁移、驻留角色任意迁移、热插拔、非四核拓扑或实机资格。正式 G1 状态沿用独立验收结果。
