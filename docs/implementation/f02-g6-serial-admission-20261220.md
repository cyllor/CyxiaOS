# F02 G6 串行实时准入与停止结算

基线为 `1508a7a9`。本轮解决有效旧凭证跨代准入问题，增加 AArch64 适配器，[G6](f02-gap-register-20261219.md) 仍为 OPEN。

## 受保护的状态

旧逻辑在签名核验后把请求自身的 `profile.epochs` 用作当前代际。即便平台已换代，只要同一签发者给旧配置的凭证尚未到期，旧合同仍可能进入注册表。新增回归在修复前得到 `production admission unexpectedly succeeded`。

[准入端](../../crates/kernel-core/src/v0302/scheduling/realtime/strict/production.rs)现在接收平台所有者在拓扑门内独立读取的 `Target.epochs` 和计数频率，逐项与签名合同核对。验证通过后交给调度器的是本次读取值。签名编码保持不变。

[AArch64 适配器](../../kernel/src/arch/aarch64/production/strict_realtime.rs)要求直接供给，逐任务核对受保护根的所有者、授权和代码代际，再调用 `production::admit`。拒绝发生在 F12 的批量提交之前。派发前发现对象改变则撤销后续执行。停止缺证时保留原派发，允许迟到的精确确认归还原债务。[结算路径](../../crates/kernel-core/src/v0302/scheduling/realtime/strict.rs)完成计费后、封存结果前复读资格。资格变化时封闭调度域，阻止结果发布和重复付款。

## 本轮验证

| 环境 | 结果 | 证据边界 |
| --- | --- | --- |
| 宿主 Rust | 17 项实时、19 项串行、11 项生产准入通过 | 合成签发者和平台输入。包含过期、跨核、代际漂移、封存时撤销、迟到停止和重放 |
| AArch64 软实时隔离镜像 | 5 次冷启动均通过，每轮完成 2 个作业并停止 1 个 | 四核虚拟平台，控制面关闭 |
| AArch64 串行隔离镜像 | 5 次冷启动均通过，每轮完成 20 个作业并按预算停止注入作业 | 每次先经原生入口拒绝缺少平台资格的申请，再用相同注册表执行 `Mode::Trial`。五轮最大实测响应为 50.288 ms |

当前板级入口没有受信硬件签发者，生产适配器的正向派发与结算仅在宿主执行。默认软实时包不能据此取得严格供给。实体 WCET、计时源、IRQ、共享资源干扰和切换上界，生产签发及调度，严格并行图和设备工作流还需要分别验证。保留 `formal_verdict=false` 与 `hardware_qualified=false`。

## 复核

[验证索引](evidence/f02-rt-20261220/validation.json)绑定镜像、QEMU、补丁、每轮原始输入和结果摘要。[十轮记录](evidence/f02-rt-20261220/serial-v1.zip)保留原始 UART 字节，命令中的本地 QEMU 和内核路径替换为占位符，重算对应输入摘要。解压后十份目录均已通过独立回放。采集使用 Rust 1.95.0、QEMU 10.2.2 和仓库逐核 PMU 补丁。构建与采集参数见[实时工作流](../../.github/workflows/v0303-realtime-trial.yml)。

在同一源码工作树中执行以下验证，目录回放同时校验源码与判定器版本。

```sh
set -eu
T="$(mktemp -d "$PWD/../../tmp/f02-serial.XXXXXX")"
git cyx-run cargo test --locked --offline --target-dir "$T/target" -p cyxia-kernel-core \
  --features v0303-realtime-trial --test realtime --test realtime_strict \
  --test v0303_rt_strict_production_admission
unzip -q docs/implementation/evidence/f02-rt-20261220/serial-v1.zip -d "$T"
for i in 1 2 3 4 5
do
  git cyx-run python3 -B tools/verify_v0303_realtime.py --replay "$T/soft-$i"
  git cyx-run python3 -B tools/verify_v0303_realtime_strict.py --replay "$T/strict-$i"
done
```
