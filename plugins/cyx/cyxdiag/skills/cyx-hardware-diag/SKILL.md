---
name: cyx-hardware-diag
description: "Use for CyxiaOS HAL, device drivers, DMA, MMIO, bus communication, interrupts, platform bring-up and hardware compatibility problems."
---

# 硬件故障定位

首先完整读取本目录 `references/architecture-baseline.md` 与 `references/diagnostic-contract.md`。遵守已确认架构约束、授权和证据要求；未解决的规范冲突明确报告；已确认新版本取代的旧快照按基线直接采用，无需重复询问。

## 工作步骤

1. 确认真实硬件/固件版本、设备手册、板级连接、总线拓扑、ISA、地址映射和启动顺序；区分软件、硬件、电源、时钟、固件及环境假设。
2. 依据已确认寄存器定义检查位域、端序、对齐、访问宽度、MMIO 顺序、DMA 缓存一致性/IOMMU、IRQ 路由、复位及设备状态转换；不猜测或盲写寄存器。
3. 用只读设备状态和有界追踪，比较正常设备/版本；如读取本身有副作用，先确认安全性。需要探针、重置或硬件操作时须授权、隔离且有回退计划。
4. 分别验证模拟器、测试板和目标设备，记录误差与无法覆盖的条件；不把模拟器成功称作硬件兼容认证。
5. 输出故障边界、平台差异、数据/中断路径证据、最小验证方法及安全修复建议。

## Linux 应用兼容增量

涉及 LAC 时，先核对 ISA、页大小、ELF 特征、vDSO/原子/屏障假设及设备 ioctl 能力；分开 ABI 不匹配、模拟器差异和原生硬件故障，AArch64 成功不证明 x86-64，QEMU 成功不证明实体结果。
