---
name: cyx-hal-architecture
description: "Design HAL, board/platform abstraction, device boundaries, portability and cross-ISA compatibility."
---

# 硬件抽象架构

先读取 `references/architecture-baseline.md` 与 `references/design-contract.md`。先按基线的版本规则采用最新已确认规范；仅对尚未解决的冲突记录证据与待决策状态。

## 专业设计步骤

1. 建立已确认硬件、ISA、端序、缓存一致性、页表、中断、DMA/IOMMU、时钟与设备能力矩阵；缺项记未知。
2. 拆分通用核心、ISA 专用、板级适配与驱动；定义稳定抽象和能力探测、错误/降级语义。
3. 明确 MMIO、屏障、DMA 映射与资源所有权、热插拔和设备复位边界；不可假定所有平台有相同特性。
4. 设计跨平台 ABI/布局约束与模拟/实机验证矩阵；未实测不宣称支持硬件。

## 交付与完成判据

输出需求映射、职责/接口、适用假设、方案对比、基线合规结论、验证方法和开放问题。每项重要决定有证据或标 Proposed；每项验收有明确判据或 TBD；未运行测试不得标通过。按任务选用本地模板：
- `references/templates/HLD.md`
- `references/templates/ICD.md`
- `references/templates/AVP.md`
