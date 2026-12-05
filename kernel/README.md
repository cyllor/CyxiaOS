# Kernel 目录与模块职责

`kernel` 是裸机集成层。通用所有权、预算和协议策略位于 `crates/kernel-core`、
`crates/contracts`、`crates/prototype`；CPU 指令与页表机制位于 `crates/arch-*`；
本目录负责把它们装配成当前可运行的平台和运行配置。

```text
kernel/
  build.rs                    选择目标架构的构建适配
  build/{aarch64,x86_64,os}.rs 用户映像、资源及链接参数
  linker/                    ARM、PC 平台验证与高半区正式 OS 链接布局
  layout-migration.json       旧路径到当前路径的显式迁移记录
  src/
    main.rs                   架构选择与小范围集成接口
    composition/             ARM 与 x86 正式 OS 的 feature 约束、模块注册
    arch/
      aarch64/                启动、异常、控制台、SMP 接线
      x86_64/                 PC 启动、陷阱、SMP、用户上下文/所有权派发接线
    platform/virt/            ARM PL031、GIC、VirtIO 与平台快照适配
    platform/pc/              PCI 设备发现、DMA、CMOS 墙钟适配
    runtime/
      os.rs                   正式 PC 启动与持续运行的系统服务循环
      control/                控制提案、预算账本、模型/治理服务
      tasks/                  任务生命周期、派发、放置
      services/               共享服务窗口与服务投影
      files/                  文件请求与持久化业务接线
        local_store.rs         历史本机日志代理与介质身份，供宿主回归引用
      network/                网络请求与传输接线
      learning/               采集、历史、预热、回放、模型代次
      recovery/               启动恢复与正式恢复验证
    desktop/                  共享 shell、存储、显示、熵、用户 ABI 与内存适配
      process_arch.rs         ARM/x86 用户上下文与退出接口
      address_space.rs        私有用户页表及权限接口
      user/parallel.rs        共享进程策略到 AP 的所有权转移与完整排空
    diagnostics/              验收负载、证据采集、故障与生命周期诊断
    selftest/                 页框共享自测、网络机制自测
```

## 入口与接口

`main.rs` 不再包含某个架构的实现正文。它选择独立的 `machine` 模块，注册共享自测，
并保留原生模块需要的少量集成接口（如 `log`、`HIGH`、`ExceptionFrame`）。

ARM 的 `boot.rs` 处理启动顺序，`exceptions.rs` 处理异常/保护探针，`console.rs` 处理
日志与 panic。PC 使用对应的 `boot.rs`、`console.rs` 和 `checks.rs`，底层 CPU 机制和
PC 设备实现仍由各自 crate 提供。符号名、陷阱布局、启动检查点和 feature 含义保持原契约。

当前保留 `crate::domain_control`、`crate::domain_tasks` 等逻辑模块接口，通过集中注册
把它们绑定到按职责划分的目录。每份状态只有一个模块实例，没有旧路径的转发源码或符号链接。
宿主源码测试仍跨越相同接口；迁移不会把测试 fake 或证据 fixture 放进生产共享核心。

`prototype-runtime` 是独立的 AArch64 单机诊断配置。它由 CPU0 运行模型并统计调度，
由业务 CPU 运行定额任务。签名驻留配置、原生网络和桌面通过各自的组合入口启动。
宿主测试继续使用本机任务和学习证据的校验模块。历史会话计时记录的校验器位于
`src/diagnostics/runtime_loop_evidence.rs`。

PC 的 `os-runtime` 复用共享桌面服务和 Linux64 子集。CPU0 准备
私有页表、转移用户上下文到 AP，整批退出和页表撤销后再处理文件/设备等共享服务。
该阶段仍有明确的串行服务边界；完整 COSMIC、网络和更大规模调度继续推进。

## 控制面接入开关

`CYXIA_CONTROL_PLANE` 在构建镜像时读取。省略该配置等同于 `on`，手动设为 `off` 可关闭接入。
构建只接受 `on` 和 `off`。修改后重新构建并从新镜像启动。

AArch64 签名常驻镜像在开启且签名目录提供相应授权时，执行控制器和发布者的就绪流程。
关闭后，业务继续按本地规则执行。签名启动、端点授权、预算和持久恢复仍由本机检查。
签名常驻串口的 `CYXIA_CONTROL_PLANE` 记录配置值、确定性控制面接入结果和 `BootEpoch`。
x86 `os-runtime` 在启动和 `ai system` 中报告配置及实际接入状态。当前 x86 运行时报告 `attachment=absent`。

```sh
# 对使用 CYXIA_STARTUP_CATALOG_DIR 的 AArch64 签名部署关闭接入
CYXIA_CONTROL_PLANE=off cargo build --release --locked --offline -p cyxia-kernel \
  --target aarch64-unknown-none-softfloat --features prototype-memory,v0302-candidate

# 构建并检查 x86 独立运行镜像
CYXIA_CONTROL_PLANE=off python3 -B tools/os_x86.py build \
  --profile release --feature v0302-candidate --output artifacts/v0302-x86-off
python3 -B tools/verify_v0302_x86.py --control-plane off \
  --build artifacts/v0302-x86-off --output artifacts/v0302-x86-off-smoke
```

## 新代码放置规则

- 新的 CPU 机制放入 `crates/arch-*`；内核启动/异常接线放入对应 `src/arch/`。
- MMIO、板级设备与硬件时钟适配放入 `src/platform/` 或独立设备 crate。
- 新的运行时流程放入其 `runtime` 业务目录，保留明确的公开接口，内部子模块紧邻实现。
- 诊断和验收负载放入 `diagnostics` 或 `selftest`，feature 条件集中登记到 composition。
- 新增可复用的纯策略优先放入现有共享 crate，避免从共享 crate 反向依赖 kernel。

## 检查与证据

```sh
python3 -B tools/check_kernel_layout.py
cargo build --locked --offline -p cyxia-kernel --target aarch64-unknown-none-softfloat --features selftest
cargo build --locked --offline -p cyxia-kernel --target aarch64-unknown-none-softfloat --features smp-selftest
cargo build --locked --offline -p cyxia-kernel --target aarch64-unknown-none-softfloat --no-default-features --features prototype-runtime
python3 -B tools/build.py --arch x86_64 --output artifacts/x86-layout-build
python3 tools/os_x86.py build --output artifacts/x86-os-build --graphics
```

目录检查拒绝根目录重新堆积源码、遗漏迁移文件、失效的字面量模块/include 路径。
`layout-migration.json` 记录路径迁移链。源码绑定沿链查找实际存在的最终源文件，支持尚未
暂存的重命名。路径逃逸、循环、重复的直接目标和新旧文件并存都会触发检查失败。签名测试与
Echo 的已登记生成输入在目录检查结果中列出生产者及存在状态，相应构建配置读取实际产物。
迁移表进入源码摘要。

历史证据中的源码路径和固定哈希保持原样；它们描述历史 checkout。目录调整后的源码、
映像和证据应重新绑定，不能把旧 VM 结果自动计为新源码的 PASS。

本次回归记录见 [R16 目录整理验证](../docs/implementation/v16-kernel-layout-20261114-r16.md)。
