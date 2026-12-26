# V0.4 R7.12 系统缺口复核

对应开发基线 `c408776d`。本页说明开发配置和可重复的检查方法。正式判据见 [R7.12 集成要求](../design/v0.4/r7.12/16_Integration.md)。所有原始接口、切片、阶段和验收状态按设计保留。

## 运行与配置

| 项目 | 已接入的路径 | 验证范围与限制 |
|---|---|---|
| G01 | 原工作核可用原派发的完成预付结算。独立恢复预算试验支持合格核接管已停派发和已停止角色的登记与页表撤销 | 两种部署分别构建。角色撤销后须由原持有者核对同代收据。运行中的角色、陷阱、RPC 和常驻账本仍依赖 CPU0 |
| G02 | 签名部署验证、四根发布、同窗准入和续期。失效时封锁新工作，保留旧票据结算 | 需要独立平台保障数据。合成输入只用于验证拒绝、结转和扣款 |
| G03 | 零扫描按最早的在途读请求判断是否可暂停。Darwin 诊断使用两次独立线程观察，保留 QMP 原始值 | 不修改设备超时、客体期限、Linux 线程身份或优先级要求。单次迁核通过无法排除其他超期原因 |
| G04 | 通过普通 ABI3 运行自包含 CPU 分类程序。冷 OFF 下走文件、匿名映射、子任务等待和结果回读 | 固定权重和三组输入，独立整数参考要求完全一致。保留失败和未观测根，取消与全局资源余额未核定 |
| G07 | 普通匿名缺页满额时可释放本进程无映射、无额外引用的干净快照副本，随后重试。选配冷页在私有页禁访、目标核确认失效后写回，恢复后由缺页处理重新安装 | 每个 VM 仅一槽 RAM，预留恢复帧，无净增物理容量。未覆盖持久后备和跨进程压力回收 |

### 三个独立的签名配置

* `unified-cpu-pool` 配合 `CYXIA_COMPLETION_SUPPLY=1` 仅用于具备完成预付的普通根。重新核对原载体、代际、资格和预付后领取。条件不满足时保留待处理记录。
* `v0303-domain-budget-trial` 配合 `CYXIA_COMPLETION_SUPPLY=0` 用于可移动 GENERAL 根。独立恢复份额承担实际执行核的服务开销。禁止与上一配置合并。无人领取停止角色撤销时，原核可在下次有预算的轮次收回。已领取但未结清的记录继续隔离。
* `v040-signed-window` 依赖完成预付，默认关闭。显式启用须提供 `CYXIA_SIGNED_WINDOW_HEX` 和独立审定的 `CYXIA_SIGNED_WINDOW_EVIDENCE_SHA256`。见[证书布局](../../kernel/src/arch/aarch64/production/signed_business/window_certificate.rs)及[发布入口](../../kernel/src/arch/aarch64/production/signed_business/window_owner.rs)。保障须扣除维护、控制、恢复、干扰和时钟误差，不能用预算上限代替。缺少有效证明或使用公开夹具签名者时拒绝授权。

`v040-cold-anon` 是独立的签名 Linux VM 选配项，默认关闭。普通释放看 [drop_page](../../kernel/src/arch/aarch64/production/signed_business/task_vm.rs)，冷页读回看 [cold.rs](../../kernel/src/arch/aarch64/production/signed_business/task_vm/cold.rs)。已退出编译图的原型任务入口不能用来证明当前签名 VM 在运行。

[M1 复验说明](r712-m1.md)记录了四根各自使用的权限、程序与模型身份、输出和终局判据。测试参数的训练标签为合成数据。

## 证据与验收

* G05 复核浏览器来源和候选镜像，重新运行设计同步检查。历史门状态不随候选摘要更新。
* G06 通过[证据登记](r712-evidence.md)将源码、调用者、构建环境及本地宿主收据分别登记。固定 CPU 参考范围以外的能力保留原条件，不因同包测试通过而提升出口。
* G08 按[计量说明](r712-measurements.md)处理选中的混跑变体。只能核实最后一次结果的计数器不进入累计正确吞吐。不同启动的普通与实时样本不能合并成一次混跑。
* G09 见[工作包复核方法](r712-work-packages.md#复核方法)。8 条实际消费边可独立声明，必需依赖不受消费声明影响。

## 本地复验

在仓库根目录运行，使用新的输出目录。原生示例需要已核验的双补丁 QEMU 10.2.2、AArch64 工具链及本地测试夹具。后两项 Darwin 诊断还需给定匹配的内核和签名目录。Linux 正式试验继续使用原入口。

```sh
python3 -B tools/verify_v0303_consolidated.py --self-test
python3 -B tools/verify_v0303_sync.py --self-test
python3 -B tools/r712_evidence.py --run artifacts/r712-check
python3 -B tools/r712_evidence.py --replay artifacts/r712-check
python3 -B tools/verify_r712_m1.py --fixture artifacts/m1-fixture --output artifacts/m1-run
python3 -B tools/r712_measurements.py --m1 artifacts/m1-run/result.json
python3 -B tools/verify_v0303_cpu_pool.py probe-darwin --qemu-source target/r712-qemu \
  --kernel "$MIGRATION_KERNEL" --fixture "$MIGRATION_FIXTURE" --output artifacts/migration-check
python3 -B tools/verify_v0303_cpu_pool.py replay --darwin-diagnostic --input artifacts/migration-check
python3 -B tools/r712_periodic.py --qemu-source target/r712-qemu \
  --kernel "$PERIODIC_KERNEL" --fixture "$PERIODIC_FIXTURE" --output artifacts/periodic-check
python3 -B tools/r712_measurements.py --periodic artifacts/periodic-check
```
