---
name: cyx-hardware-dev
description: "Use when implementing CyxiaOS HAL, board support, device drivers, interrupt controllers, MMIO, DMA, power, or cross-ISA platform adaptation."
---

# 硬件适配开发

首先完整读取本目录 `references/architecture-baseline.md` 与 `references/development-contract.md`，遵守架构基线、授权和证据要求。仅对尚未解决的规范冲突保留待决策状态；已确认新版本取代的旧快照按基线直接采用，无需重复询问。

## 工作步骤

1. 确认目标板卡、芯片修订、设备规范、寄存器定义、总线、中断、DMA 地址与一致性、IOMMU、时钟和电源域；未获文档时不猜测寄存器地址或时序。
2. 分离通用驱动、HAL 和平台差异，定义 probe/init/start/stop/reset/remove 状态机、访问权限、错误恢复和资源生命周期。
3. 按硬件规范实现 MMIO 访问宽度、屏障、缓存维护、DMA 映射/解绑、中断屏蔽与应答、超时和失败清理；保持 CyxiaOS 原生平台适配，宿主测试代理不成为正式节点。
4. 建立 mock/模拟器测试，测试断电、设备消失、中断风暴、DMA 失败及资源耗尽；在明确授权的目标硬件进行验收，不自动烧录。输出平台差异、芯片版本、已验证/待验证矩阵。

## Linux 应用兼容增量

涉及 LAC 时，把同 ISA 用户指令执行、Linux 用户态 ABI 和原生设备/HAL 分开；只实现获准 ioctl 白名单。分别记录页大小、特征与原子/屏障要求，AArch64 结果不授予 x86-64 或实体硬件资格，不把 Linux .ko 作为原生驱动。
