#!/usr/bin/env python3
"""Reproduce the V0.30.3 browser design integration from an immutable baseline.

The canonical browser chapter is a reviewed input. This tool regenerates owner
addenda, the combined edition, Word counterparts and provenance/checksums. It
does not build Chromium, freeze interfaces or approve any engineering gate.
Run with the document runtime (python-docx) for --word.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
from pathlib import Path
import tempfile
import zipfile

import integrate_v0303_linux_design as layout

REPO = Path(__file__).resolve().parents[1]
MAIN = REPO / 'docs/design/v0.30.3'
CHAPTER_REL = '05_浏览器移植'
CHAPTER = MAIN / CHAPTER_REL
PROPOSAL = 'CyxiaOS-V0.30.3-Browser-Port-Plan.md'
REVISION = 'browser-port-integration-r1'
SOURCE_COMMIT = '01cc758cb0d9cb3c909de3f3a62a11c9d9b2a567'
ARCHIVE_REL = '03_来源与追溯/浏览器合入前/CyxiaOS-V0.30.3_设计文档包.zip'
ARCHIVE = MAIN / ARCHIVE_REL
ARCHIVE_SHA = '6382ad2e336c23b0555774d615669821d7312c0e9fe38f1e092b2f6db3ee09a2'
ARCHIVE_PREFIX = 'docs/design/v0.30.3/'
TRACK = '03_来源与追溯/浏览器移植合入记录.json'
SECTION = '浏览器移植纳入（BROWSER）'
FIDELITY = '02_架构审核/交付证据/浏览器纳入_MD_Word保真.json'
RENDER = '02_架构审核/交付证据/浏览器纳入_Word渲染核验.json'
HEADER = '# CyxiaOS V0.30.3 完整合订设计\n\n日期：2026-12-07。主包整合修订：browser-port-integration-r1。DRAFT；统一 CPU 调度、控制面可选接入继续成立。G0 REVIEW_PENDING；G1 NOT_READY；新增运行 NOT_RUN。本文完整收录总览、SAD-00、F01–F15、治理附件、Linux 应用兼容及浏览器移植专章；保留独立来源标记，可逐册复算。浏览器专章修订 0.2，技术选择与新增契约 Proposed；纳入文档不等于能力启用、B0 冻结或运行验收。\n\n'

# BR/BP are proposed design trace labels, separate from the inherited 199+8
# catalogue and formal TestRegistry. The authoritative details live in chapter 05.
OWNERS = {
    'SAD-00': ('SAD-00_总体架构设计.md', ['1', '4', '6', '7', '8.1'],
        ['BR-18', 'BR-20', 'BR-24', 'BR-25', 'BR-26', 'BR-28'],
        ['BP-T18', 'BP-T20', 'BP-T24', 'BP-T25', 'BP-T26', 'BP-T28'], [
        '浏览器作为独立可选应用配置纳入 V0.30.3。候选主线为 Chromium 源码移植，消费同 ISA Linux/POSIX 用户态能力，并适配 CyxiaOS 原生沙箱与平台边界。首目标 AArch64，先多进程 content_shell，再完整 Chromium；Ozone/X11 与软件呈现须复验，实际构建和 BrowserProfile 尚未冻结。SOURCE_PORT 与原始 Linux 二进制兼容分别登记。',
        'Browser/UI、renderer、network 与图形/utility 的实际拓扑以固定构建为准。所有进程使用同一原生调度、页/对象所有者、当前授权和资源总账；可选 AI 控制面仅建议，不承担网页热路径、最终授权或完成责任。冷 OFF 下合法新浏览器、新标签、网络与保存业务仍须可用。',
        'LAC 的轻量桌面验收不自动覆盖浏览器。浏览器单列 BR-01–BR-28 和 BP-T01–BP-T28，以 B0–B5 组织工作，不替代正式 G0–G5。VA、JIT、ABI 安全入口、zygote 继承和可信网页主体是新增细化契约，未经当前切片冻结和对应证据，不提升为已支持。']),
    'F01': ('01_功能设计/F01_原生启动与平台HAL.md', ['5.3.1', '5.3.2', '6.1', '7.1'],
        ['BR-17', 'BR-18', 'BR-22', 'BR-26'],
        ['BP-T17', 'BP-T18', 'BP-T22', 'BP-T26'], [
        '浏览器必须绑定实际 ISA、HAL 修订、用户 VA 位宽/区间、页大小、加载规则和平台特征。REF-A53-QEMU-4 的 39-bit EL0 总 VA 为 512 GiB，既有匿名候选窗跨度 192 GiB；这一参考布局不泛化到其他后端。是否容纳 V8 sandbox/cage/code range、guard、对齐以及其余映射，须按完整包含/不相交布局证明，不能只比较单个预留数字。',
        '浏览器 JIT 发布消费本册已有原生协议。REF-A53 路线保持 UCI 限制及 CTR_EL0 受限只读模拟；按 DC CVAU/CIVAC、IC IALLUIS、RW 别名撤销、必要 TLB 处理和目标 CPU ISB/ACK 完成发布。应用层写入 scope、单次 mprotect 或 FlushICache 调用不构成这些完成证据。',
        '正常 JIT 必须覆盖首次生成、后续 patch/优化/去优化/重定位、GC 退休，以及构建启用的 Wasm lazy/tier-up/并发 patch。新代际在发布确认前不可执行；缺 ACK 或退出后按真实停止与引用证据收尾。QEMU 流程证据与实体缓存/发布证据分开，迁核与 CPU 集合变化不得丢失发布约束。']),
    'F02': ('01_功能设计/F02_CPU调度与进程管理.md', ['5.1', '5.1.1', '6.1', '8.1'],
        ['BR-18', 'BR-19', 'BR-24', 'BR-25', 'BR-26', 'BR-27'],
        ['BP-T18', 'BP-T19', 'BP-T24', 'BP-T25', 'BP-T26', 'BP-T27'], [
        '在所需 LAC fork/COW 语义取得对应版本的验证证据后适配 zygote。父子关系、包/运行时代际、ABI 和派生模板由受保护状态确定；--type、PID 或用户可写标记不授予启动权。fork 后不 exec 的路径不能依靠 CLOEXEC 清理继承。',
        '子进程先保持未放行状态，按白名单核对 FD/OFD、Mojo 端点、共享映射、capability、显示凭据、代码闭包和预算；净化及模板安装完成后，以当前授权与代际作最终放行。实际线程/锁/TLS/信号与 child 初始化接点随固定源码冻结。安装、继承清理或撤权检查失败时，不执行不可信网页代码。',
        'fork、线程创建、迁核及重启不重置累计额度或产生第二资源 owner。共享物理页计账、子额度和未完请求责任分别保留；退出/超时不充当停止证明。统一 CPU 调度、CPU0 同等资格和冷 OFF 新业务由各自测试取得证据，必要完成/恢复持续有供给。']),
    'F03': ('01_功能设计/F03_内存管理与地址空间.md', ['5.2', '5.3.1', '5.3.2', '8.1'],
        ['BR-17', 'BR-19', 'BR-21', 'BR-22', 'BR-24'],
        ['BP-T17', 'BP-T19', 'BP-T21', 'BP-T22', 'BP-T24'], [
        'BrowserProfile 分别登记每类进程的 V8 sandbox/cage/code range、allocator、ELF/loader/库、线程栈/guard 和共享映射，固定区间、包含关系、对齐、随机化与增长上界。虚拟预留、物理提交、页表、元数据和未来 COW 承诺分别计账；大 VA 预留不意味着立即提交全部物理页，也不得隐含无限元数据。',
        '代码对象从 RW/NX 写入、冻结写入源、原生发布进入可执行状态；再次修改选择受保护的原地停执行/撤执行权路径，或独立不可执行替代对象加受控入口切换。全部物理别名和执行集合都在协议内，不允许后台通过 RW 别名改写正在执行的页。实际选择和接点在 B0 冻结。',
        '代码退休核验执行停止、映射/TLB 失效及栈、返回地址、回调和共享引用结束，物理页退休与结果/回执义务分离。VA/guard/对齐不满足时明确失败，不静默部分预留或关闭安全能力。布局选择变化需新的配置身份与相应证明。']),
    'F04': ('01_功能设计/F04_系统调用与IPC.md', ['5.2', '6.1', '6.2', '7.1'],
        ['BR-18', 'BR-19', 'BR-20', 'BR-21'],
        ['BP-T18', 'BP-T19', 'BP-T20', 'BP-T21'], [
        '浏览器 Linux ABI 请求必须先消费受保护 AbiBinding，再解释 syscall 号码。原生 19 个调用、wire 与 reserved 原义保持；0x40/0x50 冲突和历史 NativeOs 表交叉均为必需负例。Linux 缺失能力真实返回，不回退到原生分派；本文不分配新 syscall 或伪造已有可用通道。',
        '候选桥接由可信 launcher 安装子进程模板，后续受控操作经明确授权的服务通道承接。B0 绑定 transport、入口符号、服务/对象身份、编码版本、稳定输入、长度/附件上限、授权交集、线性化点、撤权、取消、错误、队列及恢复供给；这些当前均为待冻结契约。',
        'Mojo 与 FD/共享页传递保留来源、权限谱系、对象及会话代际、接收配额和可信完成。可变共享元数据在授权与使用期间须具稳定视图，pin 不能替代不可变性。新授权准入与已受理工作的完成分开；旧整数、旧端点和重试不能复活已失效对象或清除原请求责任。']),
    'F13': ('01_功能设计/F13_统一安全底座与审计.md', ['4', '5.1.1', '6.1', '6.2', '8.1'],
        ['BR-10', 'BR-15', 'BR-16', 'BR-18', 'BR-19', 'BR-20', 'BR-27'],
        ['BP-T10', 'BP-T15', 'BP-T16', 'BP-T18', 'BP-T19', 'BP-T20', 'BP-T27'], [
        '浏览器安全验证以 renderer 已被网页完全控制为前提。原生沙箱在首条不可信网页指令前生效；策略未知、版本不匹配或安装失败禁止放行。--no-sandbox、--single-process 和假成功安全 stub 不满足正式浏览器支持条件。',
        '上游可信 broker/security policy 负责 frame/worker、origin、Profile/StoragePartition、导航和当前用户决定；原生映射再与当前原生权限相交。PID、renderer 角色、site、自报 origin/路径或 FD 整数均不足以授权。site 与 origin 不混同，不扩大所选上游站点隔离策略的承诺。',
        '导航、用户撤权、worker 终止及 network service 重启须关闭旧主体/端点的新准入并按当前授权重建；已受理的持久与完成义务仍持原键处理。模板净化、FD 接收/发布和并发撤权共享受保护受理门。renderer 不持通用 X11 凭据，首版显示会话按独立或明确可信边界验证。',
        'Profile、Cookie、站点数据、历史和文件选择维持最小对象视图，不因诊断开放给 AI。Web PKI 不由原生固定认证通道替代。包更新/回退继续服从当前执行授权和不可变闭包；历史 PASS 不重新授权撤销版本。']),
    'F15': ('01_功能设计/F15_验证验收与工程交付.md', ['7', '7.1', '8', '8.1', '10', '11'],
        [f'BR-{i:02d}' for i in range(1, 29)],
        [f'BP-T{i:02d}' for i in range(1, 29)], [
        '浏览器单列 28 项 BR 需求和 28 个 BP-T 候选测试组，不计入原 199 项继承目录或 8 项架构候选，也不充当正式 TestRegistry 编码。中文输入法组合/提交/取消/焦点、Cookie/站点存储/书签/历史、上传/下载、正常 JIT 等逐项追踪；完整工作流不得吞并单项分母。',
        'B0 只冻结当前切片的直接设计/来源输入、有限预算、场景分母和判定器，并登记既有证据的来源、版本要求与后续消费点，不要求 B0 先取得 LAC 运行通过。新实现的运行、故障、性能和回退证据在 B1–B4 的实际生产阶段进入出口。producer/consumer/purpose/evidence_kind 显式区分，禁止要求未来实现的通过结果先成为该实现的准入条件。UNBOUND 仅阻断依赖它的动作，不能用未核对默认值补齐。',
        '需求→设计章节→候选测试→先决输入→原始证据逐项绑定配置修订。JIT-less 不关闭正常 JIT，QEMU 不关闭实体缓存门，文档 CI 不提升正式 G 门。所有新运行 NOT_RUN，命令未实现按实际状态记录；原审计只绑定旧方案，本轮设计响应是 STATIC_CLOSURE_CANDIDATE，独立复审/正式关闭 PENDING。',
        '首版完整流程在冷 OFF 下启动浏览器，访问需要隔离的受控站点，进行中英文交互、获准上传/下载/保存，验证各类 Profile 数据、子进程故障隔离与重启结果，并覆盖安全负例、预算耗尽、多核和更新。启动截图或一个成功页面不能替代该工作流及适用工程门。']),
}


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding='utf-8')


def dump(path: Path, value: object) -> None:
    write(path, json.dumps(value, ensure_ascii=False, indent=2) + '\n')


def baseline() -> dict[str, bytes]:
    assert sha(ARCHIVE.read_bytes()) == ARCHIVE_SHA, 'pre-browser archive changed'
    with zipfile.ZipFile(ARCHIVE) as archive:
        assert archive.comment.decode() == SOURCE_COMMIT
        files = {i.filename[len(ARCHIVE_PREFIX):]: archive.read(i)
                 for i in archive.infolist() if not i.is_dir()
                 and i.filename.startswith(ARCHIVE_PREFIX)}
    assert len(files) == 177
    return files


def owner_addendum(owner: str) -> str:
    path, sections, requirements, tests, paragraphs = OWNERS[owner]
    prefix = '../' if '/' in path else ''
    text = '\n\n## ' + SECTION + '\n\n'
    text += '本增补属于 V0.30.3 主包整合修订 browser-port-integration-r1。浏览器专章修订 0.2；技术选择与新增契约 Proposed，具体配置 UNBOUND，运行 NOT_RUN。\n\n'
    text += '\n\n'.join(paragraphs) + '\n\n'
    text += ('设计来源：[浏览器移植专章](' + prefix + CHAPTER_REL + '/' + PROPOSAL
             + ') §' + '、§'.join(sections) + '；需求 ' + '、'.join(requirements)
             + '；候选测试 ' + '、'.join(tests) + '。具体输入、判据和证据依赖见[验证计划]('
             + prefix + CHAPTER_REL + '/verification_plan.json)，变更追溯见[合入记录]('
             + prefix + TRACK + ')。\n')
    return text


OVERVIEW = '''

## 浏览器移植纳入（BROWSER）

2026-12-07，主包整合修订 browser-port-integration-r1 将浏览器移植作为 V0.30.3 的独立可选应用设计纳入。候选路线为 AArch64 Chromium 源码移植、同 ISA Linux/POSIX 能力、CyxiaOS 原生沙箱，先多进程 content_shell 与 Ozone/X11 软件呈现，再完整浏览器工作流。当前浏览器选型、接口及配置未冻结；Proposed / UNBOUND / NOT_RUN 分别记录设计、配置和运行状态。

本轮落实 CyxAudit BA-01–BA-07：完整 VA 布局、全部 JIT 写入与原生发布/退休、Linux ABI 到原生安全入口、zygote 继承净化与缩权提交、可信网页主体及端点生命周期、28 项需求逐项验证，以及 fork/COW 前置证据措辞。原始审计和合入前 177 文件快照保留；设计响应不代替真实实现证据或正式复审。

统一 CPU 调度、控制面可选接入、双脑仅建议及唯一原生授权/资源权威保持。浏览器 B0–B5 和 BR/BP 标签是独立工作包及追踪目录，不新增 syscall、wire 或正式 TestRegistry 编码；原 199+8 目录和 Linux 兼容专章保持各自身份，正式门不变。

入口：[浏览器专章索引](05_浏览器移植/README.md)、[浏览器方案](05_浏览器移植/CyxiaOS-V0.30.3-Browser-Port-Plan.md)、[验证计划](05_浏览器移植/verification_plan.json)、[当前配置候选](05_浏览器移植/profile_candidate.json)及[合入记录](03_来源与追溯/浏览器移植合入记录.json)。
'''

GOVERNANCE = {
    'ICD_跨册接口契约.md': '''

## 浏览器移植纳入（BROWSER）

以下为 Proposed 契约索引，具体入口、编码、布局、锁序、数量与阈值尚待当前切片冻结。不得把语义名当作已经登记的 ABI 或服务接口。

| 契约 | 唯一原生责任与消费方 | 必需冻结点 | 对应验证 |
| --- | --- | --- | --- |
| 完整 VA 布局 | F01/F03；V8、allocator、loader | 所有区域的包含/不相交、guard/对齐、VA/物理/元数据预算、失败 | BR-22 / BP-T22 |
| JIT 写入与发布/退休 | F03/F01；V8 全写入口 | 所有别名/执行集合、代码代际、写执行排他、缓存/TLB/ACK、引用退休 | BR-17 / BP-T17 |
| Linux ABI 到原生安全入口 | F04/F13；可信 launcher/broker | AbiBinding 先分派、transport/服务身份、稳定输入、授权交集、提交/撤权与失败 | BR-18 / BP-T18 |
| zygote 继承与放行 | F02/F03/F04/F13；父子进程 | FD/OFD/端点/映射/capability/显示凭据/包/预算白名单及最终放行门 | BR-19 / BP-T19 |
| 网页主体与端点生命周期 | F13/F04；上游可信 browser policy | frame/worker/origin/partition/导航/用户授权来源，旧端点失效及旧义务收尾 | BR-20 / BP-T20 |

原生所有者保留最终授权、页/对象和计账责任；上游可信浏览器策略先决定网页权限，再与当前原生权限相交。新准入和旧完成分离；端点、请求或超时不能消除已提交义务。原生 19 个调用及 reserved 原义保持，新增接口另行 Proposed 冻结，不以撞号、隐式 fallback 或假成功 stub 接通。
''',
    'TM_威胁与故障模型.md': '''

## 浏览器移植纳入（BROWSER）

威胁前提是 renderer 已受网页控制，且存在并发导航/撤权、部分启动失败、进程崩溃和资源耗尽；下表是待执行验证范围，不表示已发现实现漏洞或已抵御攻击。

| 边界 | 攻击或故障 | 必需控制与判据 |
| --- | --- | --- |
| VA 与 JIT | 预留不相容、guard 缺失、可写别名、执行中 patch、ACK 缺失 | 完整布局或明确拒绝；全部写接点接入原生发布/退休，不以 JIT-less 结果代替 |
| ABI 与原生入口 | 0x40/0x50 冲突、伪造 ABI/角色、直接调用、策略安装失败 | 先消费受保护绑定；合法受限入口可用，未知/未授权入口拒绝且不放行不可信执行 |
| 继承与撤权 | fork 无 exec、隐含 FD/映射/capability、接收发布与撤权竞争 | 模板白名单和受保护最终放行；CLOEXEC 不充当 fork 清理；保留真实完成责任 |
| 网页主体 | 自报 origin/路径、导航后重放、跨 Profile、旧 network factory | 可信 frame/worker/分区及当前用户授权映射；site 不冒充 origin；旧端点不能产生新授权 |
| 显示/资料/网络 | X11 会话侧读、任意文件代理、假证书或跨站资料 | 可信/独立显示会话、renderer 无通用凭据；获准对象视图；真实 Web PKI 与资料分区 |
| 预算与故障恢复 | fork/连接/共享页耗尽，迁核重置，退出后未知副作用 | 有界拒绝和唯一账本；必要完成/回执/恢复保留；真实停止与引用证明后退休 |

BP-T17–BP-T22 覆盖五项关键适配，BP-T01–BP-T16 与 BP-T23–BP-T28 覆盖实际交互、持久、故障、OFF、多核和更新。正常结果和负例都需绑定固定构建，当前均 NOT_RUN。
''',
    'AVP_架构验证计划.md': '''

## 浏览器移植纳入（BROWSER）

浏览器的 BR-01–BR-28 与 BP-T01–BP-T28 独立于原 199+8 目录和 LAC 10/19 目录。28 项首版需求逐项有生产阶段、配置输入、判定器要求和证据；IME 的组合/提交/取消/焦点及资料的 Cookie/站点存储/书签/历史分别验证，正常 JIT、剪贴板、上传和下载不可遗漏。

B0 绑定当前切片设计、源码/构建身份、有限配置、分母、负载和判据；B1–B4 生产其实现所需的真实运行/故障/性能证据。依赖表显式写出 producer、consumer、purpose、evidence_kind，区分既有 LAC/G 门退出证据与本轮尚未生产的结果，避免先要求实现结果才能进入实现的循环。未绑定字段保持 UNBOUND，不使用宿主值或无穷默认数补空。

每个测试组仍 NOT_RUN，候选命令未实现不写成可运行指令。JIT-less 诊断、QEMU 流程、实体缓存证明和文档静态检查各有适用范围；不互相提升、不自动推进 G0–G5。B4 完整工作流在已生产的适用单项前置证据和当前切片准入下执行，新增结果供相应正式门消费；首版启用再独立核对适用正式门，不取代单项覆盖。首版未启用的 Wasm 子场景须按配置记录明确不适用依据，不能删除条件项。
''',
    'ACM_合规与未决矩阵.md': '''

## 浏览器移植纳入（BROWSER）

浏览器设计修订 0.2 已纳入相关所有者分册和验证目录，技术状态仍 Proposed。当前 Chromium/V8 修订、工具链、HAL/VA 布局、JIT 实际接点、安全 transport/接口、继承白名单、网页策略映射和有限预算均需按 B0 当前切片绑定；任何未绑定项只阻断其直接依赖。

| 原审计项 | 文档响应 | 剩余实现/运行义务 |
| --- | --- | --- |
| BA-01 | 完整 VA 区域及条件冲突、BR-22/BP-T22 | 绑定实际配置并取得布局/VM/计账与失败证据 |
| BA-02 | 全写入口、发布/修改/退休、BR-17/BP-T17 | 实际源码接点及全部启用路径、QEMU 与适用实体证据 |
| BA-03 | 受保护 ABI/入口矩阵、BR-18/BP-T18 | 冻结 transport/编码/受理门并执行正负例 |
| BA-04 | 继承白名单与缩权提交、BR-19/BP-T19 | fork/COW 前置证据、真实继承视图及撤权并发 |
| BA-05 | 可信网页主体与端点失效、BR-20/BP-T20 | 固定上游策略映射和伪造/重放/重建负例 |
| BA-06 | 28 项需求到测试逐项追踪 | 绑定场景分母/判定器、执行并收集对应原始结果 |
| BA-07 | fork/COW 前置证据措辞消歧 | 在真实适配准入时核验匹配版本证据 |

这些响应登记为 STATIC_CLOSURE_CANDIDATE，独立复审/正式关闭 PENDING；BA-01–BA-05 的运行风险保持待验证。原审计只适用于其原始 0.1 方案字节，不自动覆盖本修订。当前运行 NOT_RUN，G0 REVIEW_PENDING、G1 NOT_READY、G2/G3/G4-QEMU/G5-ARCH NOT_RUN。
''',
}

GOV_LINKS = '\n完整契约见[浏览器方案](../05_浏览器移植/CyxiaOS-V0.30.3-Browser-Port-Plan.md)，验证与配置见[verification_plan.json](../05_浏览器移植/verification_plan.json)及[profile_candidate.json](../05_浏览器移植/profile_candidate.json)，响应与原件见[审计响应](../05_浏览器移植/audit_response.json)。\n'


def content() -> None:
    old = baseline()
    for owner, (relative, *_) in OWNERS.items():
        write(MAIN / relative, old[relative].decode() + owner_addendum(owner))
    relative = '00_架构总览与版本决策.md'
    write(MAIN / relative, old[relative].decode() + OVERVIEW)
    for name, addition in GOVERNANCE.items():
        relative = '02_架构审核/' + name
        write(MAIN / relative, old[relative].decode() + addition + GOV_LINKS)

    relative = 'README_设计文档索引.md'
    index = old[relative].decode()
    index = index.replace('日期：2026-12-06。', '日期：2026-12-07。', 1)
    index = index.replace('Linux应用兼容专章、架构审核/治理附件', 'Linux应用兼容与浏览器移植专章、架构审核/治理附件', 1)
    index = index.replace('主包整合修订为 linux-app-integration-r1；兼容专章修订0.3，技术选择Proposed，运行NOT_RUN。',
        '主包整合修订为 browser-port-integration-r1；Linux兼容专章修订0.3，浏览器专章修订0.2，技术选择Proposed，运行NOT_RUN。', 1)
    browser_index = '''## 浏览器移植设计

[专章索引](05_浏览器移植/README.md)、[完整方案](05_浏览器移植/CyxiaOS-V0.30.3-Browser-Port-Plan.md)和[Word 专章](05_浏览器移植/CyxiaOS-V0.30.3-Browser-Port-Plan.docx)落实 CyxAudit 建议。总体设计、F01/F02/F03/F04/F13/F15、总览和 ICD/TM/AVP/ACM 同步责任与验证关联；完整合订收录当前全部正文。

28 项 BR 需求与 28 个 BP-T 候选测试组见[验证计划](05_浏览器移植/verification_plan.json)，实际配置候选见[profile_candidate.json](05_浏览器移植/profile_candidate.json)。新增标签独立于原 199+8 和 LAC 10/19 目录；B0 尚未冻结，运行 NOT_RUN。原始方案、审计及证据保存在专章 history，设计响应见[审计响应](05_浏览器移植/audit_response.json)，本次精确身份见[浏览器合入记录](03_来源与追溯/浏览器移植合入记录.json)。

'''
    index = index.replace('## 审核与工程交接\n', browser_index + '## 审核与工程交接\n', 1)
    index = index.replace('主包本次 Word 内容与渲染证据见', '历史 Linux 兼容合入时的 Word 内容与渲染证据见', 1)
    index += '\n本次浏览器合入重新核验当前 Word 内容，见[内容保真](02_架构审核/交付证据/浏览器纳入_MD_Word保真.json)及[渲染核验](02_架构审核/交付证据/浏览器纳入_Word渲染核验.json)。新证据按对象摘要记录范围，不继承历史页面检查的通过结论。\n'
    write(MAIN / relative, index)
    assemble(old)


def assembly_paths(old: dict[str, bytes]) -> list[str]:
    previous = json.loads(old['03_来源与追溯/Linux兼容合入记录.json'])
    return [section['path'] for section in previous['consolidated']['sections']] + [CHAPTER_REL + '/' + PROPOSAL]


def assemble(old: dict[str, bytes]) -> None:
    combined = HEADER
    for relative in assembly_paths(old):
        combined += '<!-- BEGIN SOURCE: ' + relative + ' -->\n\n'
        combined += layout.rebase_links((MAIN / relative).read_text(), relative).rstrip() + '\n\n'
        combined += '<!-- END SOURCE: ' + relative + ' -->\n\n'
    write(MAIN / 'CyxiaOS-V0.30.3_完整合订设计.md', combined)


def word() -> None:
    old = baseline()
    with tempfile.TemporaryDirectory(prefix='cyxiaos-browser-word-') as work:
        layout.WORK = Path(work)
        for owner, (relative, *_) in OWNERS.items():
            fragment = layout.WORK / (owner + '.md')
            write(fragment, owner_addendum(owner))
            word_relative = relative[:-3] + '.docx'
            layout.append_word(old[word_relative], fragment, MAIN / word_relative)
        fragment = layout.WORK / 'overview.md'
        write(fragment, OVERVIEW)
        layout.append_word(old['00_架构总览与版本决策.docx'], fragment, MAIN / '00_架构总览与版本决策.docx')
        layout.convert(CHAPTER / PROPOSAL, CHAPTER / PROPOSAL.replace('.md', '.docx'))
    print(json.dumps({'word_updated': 9, 'runtime_tests_executed': False}))


def finalize() -> None:
    old = baseline()
    original = json.loads(old['包清单.json'])
    child = {
        'schema_version': 1, 'package_id': 'CyxiaOS-V0.30.3-BROWSER',
        'proposal_revision': '0.2', 'source_commit': SOURCE_COMMIT,
        'artifact_kind': 'browser_source_port_design_chapter',
        'status': 'Proposed', 'runtime_validation': 'NOT_RUN',
        'runtime_tests_executed': False,
        'excluded_self_referential_files': ['manifest.json', 'SHA256SUMS.txt'],
        'proposal': {'path': PROPOSAL, 'sha256': sha((CHAPTER / PROPOSAL).read_bytes())},
        'verification_plan': {'path': 'verification_plan.json', 'sha256': sha((CHAPTER / 'verification_plan.json').read_bytes())},
        'profile_candidate': {'path': 'profile_candidate.json', 'sha256': sha((CHAPTER / 'profile_candidate.json').read_bytes())},
        'counts': {'browser_requirements': 28, 'browser_test_groups': 28},
        'audit_response': {'path': 'audit_response.json', 'status': 'STATIC_CLOSURE_CANDIDATE', 'review_status': 'PENDING'},
        'integration': {'revision': REVISION, 'tracking_record': '../' + TRACK},
    }
    layout.manifest_package(CHAPTER, 'manifest.json', child)
    exclusions = ['包清单.json', 'SHA256SUMS.txt', TRACK]
    changes = []
    for path in sorted(MAIN.rglob('*')):
        if not path.is_file():
            continue
        relative = path.relative_to(MAIN).as_posix()
        if relative in exclusions:
            continue
        before = sha(old[relative]) if relative in old else None
        after = sha(path.read_bytes())
        if before != after:
            changes.append({'path': relative, 'before_sha256': before,
                            'after_sha256': after,
                            'change_kind': 'MODIFIED' if relative in old else 'ADDED'})
    track = {
        'schema_version': 1, 'integration_revision': REVISION,
        'source_commit': SOURCE_COMMIT, 'status': 'DRAFT',
        'canonical_browser_package': 'docs/design/v0.30.3/' + CHAPTER_REL,
        'baseline_archive_path': 'docs/design/v0.30.3/' + ARCHIVE_REL,
        'baseline_archive_sha256': ARCHIVE_SHA,
        'baseline_manifest_sha256': sha(old['包清单.json']),
        'baseline_files': [{'path': p, 'bytes': len(b), 'sha256': sha(b)} for p, b in sorted(old.items())],
        'self_referential_exclusions': exclusions,
        'excluded_files_binding': 'Current main manifest and SHA256SUMS bind this tracking record; SHA256SUMS binds the main manifest. Neither manifest nor checksum hashes itself.',
        'changes': changes,
        'owner_mapping': [{'owner': owner, 'path': v[0], 'section': SECTION,
                           'source_sections': v[1], 'requirements': v[2], 'test_groups': v[3],
                           'appended_text_sha256': sha((MAIN / v[0]).read_text()[len(old[v[0]].decode().rstrip()):].encode())}
                          for owner, v in OWNERS.items()],
        'scope_replacements': [],
        'historical_evidence_scope': {
            'original_revision_records': '原 27 处修订、77 份来源及 199+8 目录保持原字节和原快照身份。浏览器整合独立记录，不回写历史。',
            'original_word_reviews': '初版及 Linux 合入时的 Word 保真/目视记录只适用各自历史快照；本轮重新核验当前对象并单列页面范围。',
            'linux_integration_records': '04_Linux应用兼容 全部文件和旧 Linux 兼容合入记录保持原字节。旧校验器对本次合入前 177 文件快照完整执行，不能把旧 owner hash 套到已追加的现文。',
            'browser_audit': 'history 中原 0.1 方案、CyxAudit 和证据保持原字节。0.2 设计响应不继承原结论或运行 PASS。',
        },
        'consolidated': {'path': 'CyxiaOS-V0.30.3_完整合订设计.md', 'header': HEADER,
            'link_transform': 'rebase_local_inline_and_reference_links_to_package_root',
            'block_format': '<!-- BEGIN SOURCE: {path} -->\n\n{rebased_content.rstrip()}\n\n<!-- END SOURCE: {path} -->\n\n',
            'sections': [{'path': p, 'sha256': sha((MAIN / p).read_bytes())} for p in assembly_paths(old)]},
        'word_fidelity_report': FIDELITY, 'word_render_report': RENDER,
        'formal_gates': original['formal_gates'], 'runtime_tests_executed': False,
    }
    dump(MAIN / TRACK, track)
    current = copy.deepcopy(original)
    current['date'] = '2026-12-07'
    current['delivery_revision'] = REVISION
    current['word_documents'] = len(list(MAIN.rglob('*.docx')))
    current['browser_integration'] = {
        'source_commit': SOURCE_COMMIT, 'canonical_browser_package': CHAPTER_REL,
        'proposal_revision': '0.2', 'tracking_record': TRACK,
        'baseline_archive_sha256': ARCHIVE_SHA,
        'baseline_manifest_sha256': sha(old['包清单.json']),
        'proposal_sha256': child['proposal']['sha256'],
        'verification_plan_sha256': child['verification_plan']['sha256'],
        'profile_candidate_sha256': child['profile_candidate']['sha256'],
        'browser_requirements': 28, 'browser_test_groups': 28,
        'status': 'Proposed', 'runtime_validation': 'NOT_RUN',
    }
    layout.manifest_package(MAIN, '包清单.json', current)
    print(json.dumps({'integration_revision': REVISION, 'changes': len(changes),
                      'content_files': current['content_file_count'],
                      'word_documents': current['word_documents'],
                      'runtime_tests_executed': False}, ensure_ascii=False))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--content', action='store_true', help='regenerate owner/governance addenda and combined Markdown')
    parser.add_argument('--word', action='store_true', help='regenerate the nine changed/new Word documents')
    parser.add_argument('--finalize', action='store_true', help='bind current artifacts and QA reports in manifests')
    args = parser.parse_args()
    if (REPO / "docs/design/v0.30.3/manifest.json").exists():
        raise SystemExit("Historical generator requires a pre-consolidation checkout. "
                         "Use tools/verify_v0303_consolidated.py --refresh for the live design.")
    if not any((args.content, args.word, args.finalize)):
        parser.error('choose --content, --word and/or --finalize')
    if args.content:
        content()
    if args.word:
        word()
    if args.finalize:
        finalize()


if __name__ == '__main__':
    main()
