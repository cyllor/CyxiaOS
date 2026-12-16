#!/usr/bin/env python3
"""Reproduce V0.30.3 Linux design integration from preserved baseline inputs.

Document generation only; does not approve design gates or run Linux workloads.
Use the configured document runtime for --word.
"""
from pathlib import Path
import re, sys, json
from docx import Document
from docx.shared import Cm, Pt, RGBColor
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.opc.constants import RELATIONSHIP_TYPE as RT

FONT='Noto Sans CJK SC'
def setfont(style,size):
    style.font.name=FONT; style.font.size=Pt(size)
    rf=style.element.get_or_add_rPr().get_or_add_rFonts()
    for k in ['ascii','hAnsi','eastAsia','cs']:rf.set(qn('w:'+k),FONT)
    for k in ['asciiTheme','hAnsiTheme','eastAsiaTheme','cstheme']:rf.attrib.pop(qn('w:'+k),None)

def splitrow(line):
    line=line.strip().strip('|');cells=[];buf='';code=False;esc=False
    for c in line:
        if esc:buf+=c;esc=False;continue
        if c=='\\':esc=True;continue
        if c=='`':code=not code;buf+=c;continue
        if c=='|' and not code:cells.append(buf.strip());buf=''
        else:buf+=c
    cells.append(buf.strip());return cells

def plain(s):
    return re.sub(r'[*`]', '', re.sub(r'\[([^\]]+)\]\([^)]*\)',r'\1',s))

def text_run(p,s,bold=False,code=False,italic=False,size=None):
    r=p.add_run(s);r.bold=bold;r.italic=italic
    if size:r.font.size=Pt(size)
    if code:r.font.name='Noto Sans Mono CJK SC'
    return r

def hyperlink(p,label,url,size=None):
    h=OxmlElement('w:hyperlink');h.set(qn('r:id'),p.part.relate_to(url,RT.HYPERLINK,is_external=True))
    r=OxmlElement('w:r');rp=OxmlElement('w:rPr');c=OxmlElement('w:color');c.set(qn('w:val'),'244F72');rp.append(c)
    fs=OxmlElement('w:rFonts')
    for k in ['ascii','hAnsi','eastAsia']:fs.set(qn('w:'+k),FONT)
    rp.append(fs)
    if size:
        sz=OxmlElement('w:sz');sz.set(qn('w:val'),str(round(size*2)));rp.append(sz)
    r.append(rp);t=OxmlElement('w:t');t.text=label;r.append(t);h.append(r);p._p.append(h)

def inline(p,s,size=None):
    s=re.sub(r'<br\s*/?>', '\n', s, flags=re.I)
    pat=re.compile(r'(\[[^\]]+\]\([^\s)]+\)|\*\*[^*]+\*\*|`[^`]+`|https?://[^\s<>()（），；。、]+)')
    pos=0
    for m in pat.finditer(s):
        if m.start()>pos:text_run(p,s[pos:m.start()],size=size)
        x=m.group()
        if x.startswith('['):
            k=x.rfind('](');hyperlink(p,x[1:k],x[k+2:-1],size)
        elif x.startswith('**'):text_run(p,x[2:-2],bold=True,size=size)
        elif x.startswith('`'):text_run(p,x[1:-1],code=True,size=size)
        else:hyperlink(p,x,x,size)
        pos=m.end()
    if pos<len(s):text_run(p,s[pos:],size=size)

def setup(title):
    d=Document();sec=d.sections[0]
    sec.page_width=Cm(21);sec.page_height=Cm(29.7)
    sec.left_margin=sec.right_margin=Cm(1.7);sec.top_margin=sec.bottom_margin=Cm(1.7)
    sec.header_distance=Cm(.65);sec.footer_distance=Cm(.7)
    styles=d.styles
    for name,size in [('Normal',11),('Title',22),('Subtitle',11),('Heading 1',15),('Heading 2',12),('Heading 3',11),('Heading 4',11),('List Bullet',11),('List Number',11),('Header',8),('Footer',8)]:
        setfont(styles[name],size);styles[name].font.color.rgb=RGBColor(0,0,0)
    styles['Normal'].paragraph_format.line_spacing=1.15;styles['Normal'].paragraph_format.space_after=Pt(5)
    for name in ['Heading 1','Heading 2','Heading 3','Heading 4']:
        styles[name].paragraph_format.keep_with_next=True
        styles[name].paragraph_format.space_before=Pt(10 if name=='Heading 1' else 7)
        styles[name].paragraph_format.space_after=Pt(4)
    styles['Title'].paragraph_format.space_after=Pt(8)
    for border in styles['Title'].element.xpath('./w:pPr/w:pBdr/w:bottom'):border.set(qn('w:val'),'nil')
    h=sec.header.paragraphs[0];h.text=title;h.style='Header'
    f=sec.footer.paragraphs[0];f.style='Footer';f.alignment=WD_ALIGN_PARAGRAPH.RIGHT
    f.add_run('DRAFT    ');fld=OxmlElement('w:fldSimple');fld.set(qn('w:instr'),'PAGE');f._p.append(fld)
    d.core_properties.title=title;d.core_properties.subject='CyxiaOS V0.30.3 设计规范与架构审核'
    d.core_properties.author='CyxiaOS';d.core_properties.keywords='V0.30.3;CyxArch;DRAFT'
    return d

def addtable(d,rows):
    n=len(rows[0]); norm=[]
    for row in rows:
        if len(row)!=n:raise ValueError(f'table width {len(row)} != {n}: {row}')
        norm.append(row)
    t=d.add_table(rows=1,cols=n);t.autofit=False
    lengths=[]
    for j in range(n):
        vals=[len(plain(r[j])) for r in norm[1:]] or [len(norm[0][j])]
        lengths.append(max(6,min(120,sum(vals)/len(vals)))**.53)
    total=sum(lengths);widths=[17.6*x/total for x in lengths]
    # Reserve readable columns for identifiers and short labels.
    widths=[max(1.45,w) for w in widths];widths=[w*17.6/sum(widths) for w in widths]
    for col,w in zip(t.columns,widths):col.width=Cm(w)
    for i,row in enumerate(norm):
        cells=t.rows[0].cells if i==0 else t.add_row().cells
        rowpr=t.rows[i]._tr.get_or_add_trPr()
        rowpr.append(OxmlElement('w:cantSplit'))
        for j,(cell,txt) in enumerate(zip(cells,row)):
            cell.width=Cm(widths[j]);tcpr=cell._tc.get_or_add_tcPr()
            va=OxmlElement('w:vAlign');va.set(qn('w:val'),'top');tcpr.append(va)
            mar=OxmlElement('w:tcMar')
            for side,val in [('top','65'),('left','80'),('bottom','65'),('right','80')]:
                x=OxmlElement('w:'+side);x.set(qn('w:w'),val);x.set(qn('w:type'),'dxa');mar.append(x)
            tcpr.append(mar)
            if i==0:
                sh=OxmlElement('w:shd');sh.set(qn('w:fill'),'E9EDF1');tcpr.append(sh)
            p=cell.paragraphs[0];p.paragraph_format.line_spacing=1.08;p.paragraph_format.space_after=Pt(2)
            inline(p,txt,size=9.5)
            if i==0:
                for run in p.runs:run.bold=True
                p.paragraph_format.keep_with_next=True
        if i==0:
            rep=OxmlElement('w:tblHeader');t.rows[0]._tr.get_or_add_trPr().append(rep)
    borders=OxmlElement('w:tblBorders')
    for side in ['top','left','bottom','right','insideH','insideV']:
        x=OxmlElement('w:'+side);x.set(qn('w:val'),'single');x.set(qn('w:sz'),'4');x.set(qn('w:color'),'D9D9D9');borders.append(x)
    t._tbl.tblPr.append(borders)
    d.add_paragraph().paragraph_format.space_after=Pt(1)

def list_start(d,p,start):
    numbering=d.part.numbering_part.element
    style=d.styles['List Number'].element
    inherited=style.xpath('./w:pPr/w:numPr/w:numId')[0].get(qn('w:val'))
    existing=numbering.xpath('./w:num[@w:numId="'+inherited+'"]')[0]
    abstract=existing.find(qn('w:abstractNumId')).get(qn('w:val'))
    nid=max(int(x.get(qn('w:numId'))) for x in numbering.findall(qn('w:num')))+1
    num=OxmlElement('w:num');num.set(qn('w:numId'),str(nid))
    aid=OxmlElement('w:abstractNumId');aid.set(qn('w:val'),abstract);num.append(aid)
    override=OxmlElement('w:lvlOverride');override.set(qn('w:ilvl'),'0')
    initial=OxmlElement('w:startOverride');initial.set(qn('w:val'),str(start));override.append(initial);num.append(override);numbering.append(num)
    return nid

def convert(src,dst):
    s=Path(src).read_text();lines=s.splitlines();title=plain(lines[0].lstrip('# '))
    d=setup(title);i=0;first=True;list_id=None;next_number=None
    while i<len(lines):
        l=lines[i].strip()
        if not l:i+=1;continue
        if l.startswith('```'):
            lang=l[3:].strip();i+=1;code=[]
            while i<len(lines) and not lines[i].strip().startswith('```'):code.append(lines[i]);i+=1
            for c in code:
                p=d.add_paragraph();p.paragraph_format.space_after=Pt(1);p.paragraph_format.line_spacing=1.0
                text_run(p,c,code=True,size=8.5)
            i+=1;continue
        m=re.match(r'^(#{1,6})\s+(.*)',l)
        if m:
            level=len(m[1]);p=d.add_paragraph(style='Title' if first and level==1 else 'Heading '+str(min(4,max(1,level-1))))
            inline(p,m[2]);first=False;i+=1;continue
        if l.startswith('|') and i+1<len(lines) and re.match(r'^\s*\|?\s*:?-{3}',lines[i+1]):
            rows=[splitrow(l)];i+=2
            while i<len(lines) and lines[i].strip().startswith('|'):rows.append(splitrow(lines[i]));i+=1
            addtable(d,rows);continue
        if l in ['---','***']:i+=1;continue
        if l.startswith('> '):l=l[2:];p=d.add_paragraph();p.paragraph_format.left_indent=Cm(.3)
        elif re.match(r'^[-*]\s+',l):p=d.add_paragraph(style='List Bullet');l=re.sub(r'^[-*]\s+','',l)
        elif re.match(r'^\d+\.\s+',l):
            number=int(re.match(r'^(\d+)\.',l)[1]);p=d.add_paragraph(style='List Number')
            if list_id is None or number!=next_number:list_id=list_start(d,p,number)
            numpr=p._p.get_or_add_pPr().get_or_add_numPr();numpr.get_or_add_ilvl().val=0;numpr.get_or_add_numId().val=list_id
            next_number=number+1;l=re.sub(r'^\d+\.\s+','',l)
        else:p=d.add_paragraph()
        inline(p,l);i+=1
    dst=Path(dst);dst.parent.mkdir(parents=True,exist_ok=True);d.save(dst)
    return {'source':str(src),'output':str(dst),'paragraphs':len(d.paragraphs),'tables':len(d.tables)}

# Integration source and rendering policy. The original input is read only.
import argparse
import copy
import hashlib
import os
import posixpath
import shutil
import zipfile
from urllib.parse import urlsplit, urlunsplit

REPO = Path(__file__).resolve().parents[1]
MAIN = REPO / 'docs/design/v0.30.3'
LEGACY = REPO / 'docs/design/v0.30.3-linux-app-compatibility'
LAC_REL = '04_Linux应用兼容'
LAC = MAIN / LAC_REL
REVISION = 'linux-app-integration-r1'
BASE_COMMIT = '786c3243b25cfa4c96f4bc5f22876cb4da3dd76e'
ARCHIVE = REPO / 'docs/design/v0.30.3-g1-preparation/baseline/CyxiaOS-V0.30.3_设计文档包.zip'
ARCHIVE_SHA = '43ffa8915acfd3c9af356a15342166fff158c6c8d30f392f5bc7cf23a6c89324'
TRACK = '03_来源与追溯/Linux兼容合入记录.json'
PROPOSAL = 'CyxiaOS-V0.30.3-Linux-App-Compatibility-Proposal.md'
AUDIT = 'CyxiaOS-V0.30.3-Linux-App-Compatibility-CyxAudit.md'
SECTION = 'Linux 应用兼容纳入（LAC）'
WORK = REPO.parent / 'lac_merge_work/design'
ASSEMBLY_HEADER = '# CyxiaOS V0.30.3 完整合订设计\n\n日期：2026-12-06。主包整合修订：linux-app-integration-r1。DRAFT；统一 CPU 调度、控制面可选接入继续成立。G0 REVIEW_PENDING；G1 NOT_READY；新增运行 NOT_RUN。本文完整收录总览、SAD-00、F01–F15、治理附件及 Linux 应用兼容专章；保留独立来源标记，可逐册复算。Linux 兼容技术选择保持 Proposed，纳入文档不等于能力启用或运行验收。\n\n'

OWNERS = {
 'SAD-00': ('SAD-00_总体架构设计.md', ['0','3','4','13','18'], ['LA-R01','LA-R02','LA-R04','LA-R05','LA-R06','LA-R07','LA-R08','LA-R09','LA-R10'], ['LA-T01','LA-T10','LA-T11','LA-T12','LA-T13','LA-T17','LA-T18'], [
  '本版将同 ISA Linux 用户态应用兼容纳入可选配置设计。Linux ABI 前端、固定 loader/libc 和依赖运行时转换应用语义；原生调度器、页与文件所有者、授权及总账继续负责最终执行与真值。正式成员原生运行 CyxiaOS；不依赖 Linux 宿主代理、不加载 Linux 内核模块，也不承诺跨 ISA 指令执行。',
  '配置图从应用 ELF/运行时闭包进入受保护的进程 ABI 属性，再到兼容前端和现有原生后端。控制面只提供异步建议；OFF 下合法新应用、新业务、既有完成与恢复继续工作。没有第二调度器、兼容层私有权限或第二资源账本。',
  '首个动态工作流目标为 AArch64 固定 glibc CLI；原始二进制、Linux 重新构建与源码移植分别登记。网络、桌面与 x86-64 扩展按实际依赖和独立 Profile 验收。所有支持声明绑定程序、依赖、平台、完整工作流和真实证据。']),
 'F01': ('01_功能设计/F01_原生启动与平台HAL.md', ['5','6','7','8.2','18'], ['LA-R01','LA-R02','LA-R04','LA-R08'], ['LA-T01','LA-T02','LA-T04','LA-T13','LA-T18','LA-T19'], [
  '平台提供准确 ISA、端序、页大小、异常上下文和硬件特征报告，供受保护 ABI 选择、ELF 装载、auxv/HWCAP 与信号返回使用。报告只能描述已实现并验证的能力；ELF 标签、CPU 编号或用户可写字段不授予权限。',
  'AArch64 与 x86-64 各自绑定入口寄存器、结构布局、TLS/FP/信号上下文及平台 Profile。公共前端复用不等于跨 ISA 执行，也不继承另一平台 PASS。必要上下文和原生回归证据在对应实现阶段退出或启用前取得。']),
 'F02': ('01_功能设计/F02_CPU调度与进程管理.md', ['7.3','7.4','8','13','18'], ['LA-R01','LA-R03','LA-R04','LA-R05','LA-R06'], ['LA-T03','LA-T04','LA-T05','LA-T11','LA-T12','LA-T13','LA-T19'], [
  '本册原生配置仍使用 task_spawn/task_query/task_join/task_exit/cap_revoke，保留其静态任务及服务重启边界。可选 Linux personality 独立增加 fork/clone/exec/wait 与信号语义；原生配置排除 fork/exec 的条款不再作为拒绝设计该可选配置的理由，亦不表示该配置已经可用。',
  '进程 ABI、地址空间和运行时代际由受保护任务状态绑定；exec 在新执行闭包、权限、资源和映像准备完成后按规定提交。提交前失败保留旧像；越过不可回退点后故障按进程失败处理，不假称回到旧程序。父子任务、CLONE_FILES、exec 解除共享、线程退出和等待分别承担所有权与回收义务。',
  '阻塞调用以有界 continuation 进入统一调度；信号帧、sigreturn、TLS/FP 和 futex 交错按真实多核与地址代际验证。迁核不重置预算，CPU0 完成引导后按同一资格规则运行；冷 OFF 必须保留新应用和旧义务。']),
 'F03': ('01_功能设计/F03_内存管理与地址空间.md', ['7','9.1','12','13','18'], ['LA-R03','LA-R04','LA-R05','LA-R08'], ['LA-T02','LA-T06','LA-T10','LA-T11','LA-T13','LA-T18'], [
  '可选兼容配置增加应用实际需要的文件映射、COW、MAP_FIXED 和共享映射；页权威仍属于原生内存管理。父子映射与别名必须保留共同页身份、唯一物理计账、未来 COW 承诺及授权关系，不能以虚拟地址数量替代物理所有权。',
  '映射替换、截断、撤权与回收分别核验受理门、所有别名、TLB/DMA 停止及引用退休。关闭 FD、超时或进程退出不等于映射已撤销、I/O 已停止或物理页可复用。清零、W^X 和权限收缩保持原约束。']),
 'F04': ('01_功能设计/F04_系统调用与IPC.md', ['6','8.3','10.1','12','18'], ['LA-R02','LA-R03','LA-R04','LA-R05','LA-R08'], ['LA-T01','LA-T04','LA-T08','LA-T09','LA-T10','LA-T11','LA-T18'], [
  '原生 ABI 继续只维护原 19 个调用号及既有参数、wire 和 reserved 原义；可选 Linux ABI 由独立 personality 解释。必须先检查受保护进程 ABI，再解释调用号，特别覆盖原生 0x40、0x50 与 Linux 编号重叠；未支持的 Linux 调用不得落入原生入口。',
  '跨前端/后端契约固定布局、错误、提交点、输出可见性、取消和部分完成。续执行保存原请求键、已提交副作用和完成责任；close 已移除 FD 后不能自动重放旧 close。用户显式再次调用 close(fd) 是基于当前 FD 表的新请求，不提供对复用整数的特殊保护。',
  'FD/OFD、SCM_RIGHTS 和等待引用保留主体、对象、权限谱系及额度；接收与撤销共用当前授权门。SCM 引用环须有有界回收或明确拒绝，不能借辅助数据隐式提升原生权限。']),
 'F05': ('01_功能设计/F05_文件系统与持久事务.md', ['9.2','9.3','10.1','14','18'], ['LA-R03','LA-R04','LA-R05','LA-R08'], ['LA-T06','LA-T07','LA-T08','LA-T09','LA-T10','LA-T16','LA-T18'], [
  '链接、目录/数据同步、rename、文件锁和文件映射后端是可选兼容配置按工作流冻结的扩展，不由容量扩大自动获得。原生文件、日志、票据和持久化真值不迁入 Linux VFS；旧 superblock/inode/redo 的 reserved 字段及旧格式解释保持。',
  '每项扩展需固定路径授权与失败语义、OFD 共享和偏移、写入提交点、同步恢复判据以及所需独立 VolumeProfile。缺少旧介质语义时拒绝该能力或使用独立新格式，不能静默改写旧介质。UNKNOWN 写入继续按原持久键查询和保管，关闭 FD 不证明持久或可重做。']),
 'F06': ('01_功能设计/F06_不可变快照与可信恢复.md', ['7','14','19.2','18'], ['LA-R04','LA-R07','LA-R08'], ['LA-T10','LA-T16','LA-T17','LA-T18'], [
  '运行时与应用包形成不可变的版本和依赖闭包；程序代际、应用数据快照及格式迁移分别登记。快照身份、可信恢复根和防回滚水位保持原所有者，不把程序包切换等同数据回退。',
  '激活、撤销、排空和回退均检查当前授权、包依赖及在途引用。旧包曾通过测试不授权回退已撤销版本；不得恢复已撤销权限或降低持久防回滚水位。升级能力的实际失败/回退试验在启用该能力前取得。']),
 'F07': ('01_功能设计/F07_原生网络与认证隔离.md', ['10.2','10.3','12','18'], ['LA-R04','LA-R05','LA-R09'], ['LA-T09','LA-T10','LA-T11','LA-T14','LA-T18'], [
  '普通 Linux 应用 socket、IP、DNS 与 Web TLS 是独立应用网络扩展，按真实后端、证书、熵、时钟、连接额度和出口授权冻结。原生认证服务的固定端点、角色和信任边界保持；应用能访问网络不等于获得原生服务授权。',
  '应用网络工作流须覆盖连接/读写、拒绝、取消、重传、半关闭与异常退出；在途结果未知时保留责任和有限恢复供给。网络测试只成为实际依赖网络的切片前提，不前置到无网络静态/CLI 切片。']),
 'F08': ('01_功能设计/F08_设备驱动中断与IO.md', ['11','13','18'], ['LA-R04','LA-R05','LA-R09'], ['LA-T06','LA-T10','LA-T11','LA-T15','LA-T18'], [
  '显示、输入、终端及设备访问通过已声明的原生服务和 ioctl 白名单适配；用户态 Linux ABI 与 CDCF 驱动框架分层，兼容应用不装载 .ko、不直接取得 MMIO/DMA 或设备所有权。',
  '图形、共享内存、输入和会话隔离按具体工作流验收。用户态取消/close 与底层设备停止分开，沿用 CDCF 完成、退休和必要恢复供给证据；界面截图或协议握手不能替代交互、数据保存及隔离结果。']),
 'F09': ('01_功能设计/F09_时钟与定时器.md', ['8','10.1','10.3','18'], ['LA-R03','LA-R05','LA-R09'], ['LA-T04','LA-T05','LA-T08','LA-T09','LA-T14'], [
  'Linux clocks、timerfd、等待和信号时间行为按 ABI/Profile 明确映射到原生时钟；单调时间、实时时间、绝对/相对超时和时钟调整的含义分别保持。读取成功不代表可虚报不存在的 clock 或精度。',
  '超时与取消只结束相应等待或请求阶段，不推定底层操作停止、未知副作用消失或资源已经退休。定时器、等待队列和信号投递保持有界资源及当前主体代际；TLS 所需可信时间作为网络切片实际输入。']),
 'F10': ('01_功能设计/F10_能耗代理与后台预算.md', ['13','17.3','18'], ['LA-R05','LA-R06','LA-R10'], ['LA-T11','LA-T12','LA-T13','LA-T18'], [
  '兼容任务、运行时、解释/翻译前端和后台包工作按原生主体与作用域计入 CPU、内存、I/O 和能耗预算。运行库切换、迁核或可选控制面接入不清零累计计量、不获得额外资源权威。',
  '预算来源、完成/恢复保留及预登记性能阈值按当前切片固定；关闭可选模型仍保留必要本地规则和已受理义务。性能结论记录总系统成本、原始样本和负收益，不把兼容层局部调用耗时当成整机收益。']),
 'F11': ('01_功能设计/F11_AI控制平面与策略闭环.md', ['13.3','17.2','18'], ['LA-R04','LA-R05','LA-R06','LA-R10'], ['LA-T10','LA-T11','LA-T12','LA-T13','LA-T18'], [
  '兼容应用和运行时可向原有各机制/服务提交异步遥测与建议输入；所有域保持同等 AI 接入地位。运营 AI 与安全大脑相互隔离且只建议，不能决定 syscall 返回值、资源授权、包激活或支持声明。',
  'OFF 可以关闭或不装载可选模型/来源，仍须执行合法新应用启动、fork/exec、I/O、回收及既有完成和恢复。业务热路径不等待模型；ATTACHED/DETACHED 的身份、权限、预算和性能分别按实际运行记录，不凭配置字段推定已生效。']),
 'F12': ('01_功能设计/F12_并发机制与分片资源账本.md', ['8','9','10.1','13','18'], ['LA-R03','LA-R04','LA-R05','LA-R06'], ['LA-T03','LA-T05','LA-T06','LA-T08','LA-T09','LA-T10','LA-T11','LA-T13'], [
  '进程、线程、FD/OFD、VMA、COW 承诺、等待、信号、SCM 和在途引用纳入同一原生总账；共享对象按真实所有权唯一计账，不新增兼容层账本或以 CPU 编号定义分片权限。',
  '各对象的锁序、线性化点、引用获得/释放、代际和退休水位按当前接口切片冻结。UNKNOWN、退出、撤权和冷 OFF 不能丢弃已受理副作用或完成责任；续执行有有限上界并为必要完成/恢复独立保留供给。']),
 'F13': ('01_功能设计/F13_统一安全底座与审计.md', ['7','10.1','12','14','18'], ['LA-R02','LA-R04','LA-R05','LA-R07','LA-R08'], ['LA-T01','LA-T02','LA-T04','LA-T08','LA-T10','LA-T16','LA-T19'], [
  'Linux UID/GID、capset、no_new_privs、路径视图和 FD 传递仅在当前原生授权交集中投影，不产生 ADMIN 或扩大受保护能力。包签名、安装器和 Linux UID 0 均不能代替当前主体、作用域和对象授权。',
  '执行闭包、动态装载、SCM 接收、映射别名和权限撤销统一核对可信身份与当前代际；先通过授权视图，再执行适用的错误/存在性语义。恶意信号帧、依赖替换和撤销旧 runtime 回退均保留负例。未实现 seccomp/namespace 等特性须如实报告，不能以名称暗示隔离能力。']),
 'F14': ('01_功能设计/F14_诊断故障恢复与安全执行.md', ['8.3','14','17.2','17.3','18'], ['LA-R03','LA-R05','LA-R07','LA-R08','LA-R10'], ['LA-T09','LA-T11','LA-T12','LA-T16','LA-T18'], [
  '应用退出、服务失败、运行时切换和设备异常分别定位原请求、提交点及剩余引用。超时、进程消失或 close 不证明底层停止；未知完成继续由原权威按有界预算保管、查询和恢复。',
  '恢复和回退证据覆盖当前授权、运行时代际排空、应用数据策略及真实停止/退休条件。按实际 ATTACHED/DETACHED 和固定工作流预登记阈值，保留失败与负收益；诊断Finding和模型建议不构成授权或验收结论。']),
 'F15': ('01_功能设计/F15_验证验收与工程交付.md', ['15','16','17','19.2','20'], ['LA-R01','LA-R02','LA-R03','LA-R04','LA-R05','LA-R06','LA-R07','LA-R08','LA-R09','LA-R10'], ['LA-T%02d'%i for i in range(1,20)], [
  'LA-R01–LA-R10 与 LA-T01–LA-T19 作为兼容设计需求和候选测试组单列，保留原 199 项继承目录与 8 项 V303 架构候选的稳定身份；不同统计口径不混加为已支持功能或正式 TestRegistry。新增组全部 NOT_RUN，command 为空且 command_status 为 NOT_IMPLEMENTED。',
  'LAC-L0–LAC-L6 表示兼容工程阶段，与既有集成 L1/L2/L3 和 G0–G5 分开。实现准入冻结当前切片直接依赖、真实来源、有限原型配置和预登记阈值；依赖新实现产生的多核/冷 OFF、故障、性能和回退证明在对应阶段退出或能力启用前取得。',
  'F15 §12 的隔离原型不等于交付能力；应用/loader/libc/依赖字节、ISA/Profile、完整工作流、判定器和原始证据共同决定支持声明。静态资料 CI、有限模型、QEMU 和实体结果分开，旧 PASS 不自动继承；0.1 历史审计、0.2 定点整改复核与当前 0.3 集成复核分别绑定对象。']),
}

REPLACEMENTS = {
 'SAD-00_总体架构设计.md': [(
  '文档与设计静态复核已执行；正式G0签核仍REVIEW_PENDING，G1仍NOT_READY；G2/G3/G4-QEMU/G5-ARCH均NOT_RUN。本轮没有重新运行或关闭R2历史源码审核问题，不生成运行PASS，不更新代码、机器Schema、CI、任务调度或仓库发布。新增细化契约为Proposed，需按实际依赖完成G1后进入正式实现。',
  '原V0.30.3初版文档交付时，文档与设计静态复核已执行；正式G0签核仍REVIEW_PENDING，G1仍NOT_READY；G2/G3/G4-QEMU/G5-ARCH均NOT_RUN。该次交付没有重新运行或关闭R2历史源码审核问题，不生成运行PASS，也未更新代码、机器Schema、CI、任务调度或仓库发布。本次Linux兼容纳入另行同步文档、CI与技能；正式门和新增运行状态不因同步改变。新增细化契约为Proposed，需按实际依赖完成G1后进入正式实现。')],
 '00_架构总览与版本决策.md': [(
  '用户于 2026-12-06 在本轮明确确认：V0.30.3 延续 R2/R3 的“统一 CPU 调度、控制面可选接入”。该方向记为 ADR-303-001 Accepted。CyxArch 随附旧基线中的“固定 1 个专用控制核”在本版范围内为 Superseded；本轮未修改插件本身。双脑隔离、AI 仅建议、独立确定性授权、业务热路径不等待模型和全部机制同等 AI 接入地位继续保持。',
  '用户于 2026-12-06 明确确认：V0.30.3 延续 R2/R3 的“统一 CPU 调度、控制面可选接入”。该方向记为 ADR-303-001 Accepted。CyxArch 随附旧基线中的“固定 1 个专用控制核”在本版范围内为 Superseded；原初版文档交付未修改插件，本次主包纳入另行同步技能。双脑隔离、AI 仅建议、独立确定性授权、业务热路径不等待模型和全部机制同等 AI 接入地位继续保持。')],
 '01_功能设计/F02_CPU调度与进程管理.md': [(
  '只涉及原生 task_spawn/task_query/task_join/task_exit/cap_revoke、D02 准入、D01 预算和 D14 白名单服务重启。不引入 fork/exec、任意 kill 或宿主进程代理。',
  '原生配置涉及 task_spawn/task_query/task_join/task_exit/cap_revoke、D02 准入、D01 预算和 D14 白名单服务重启；该配置不引入 fork/exec、任意 kill 或宿主进程代理。可选 Linux personality 的进程语义按本册“Linux 应用兼容纳入（LAC）”独立扩展。')],
 '01_功能设计/F04_系统调用与IPC.md': [(
  '只维护现有 x8 号和 x0–x5/x0 约定：0x01–04、0x10–13、0x20–22、0x30–32、0x40–43、0x50；不添加 Linux ABI 或隐式新 syscall。',
  '原生配置维护现有 x8 号和 x0–x5/x0 约定：0x01–04、0x10–13、0x20–22、0x30–32、0x40–43、0x50；原生 ABI 不添加隐式新 syscall。可选 Linux ABI 使用本册“Linux 应用兼容纳入（LAC）”所列的独立 personality，不复用原生调用号解释。')],
}

def sha(data): return hashlib.sha256(data).hexdigest()
def write(path, text):
    path=Path(path);path.parent.mkdir(parents=True,exist_ok=True)
    path.write_text(text,encoding='utf-8')
def dump(path, data): write(path,json.dumps(data,ensure_ascii=False,indent=2)+'\n')
def baseline():
    assert sha(ARCHIVE.read_bytes())==ARCHIVE_SHA
    with zipfile.ZipFile(ARCHIVE) as z:
        return {i.filename.split('/',1)[1]:z.read(i) for i in z.infolist() if not i.is_dir()}

def owner_addendum(owner):
    path,sections,reqs,tests,paragraphs=OWNERS[owner]
    prefix='../' if '/' in path else ''
    target=prefix+LAC_REL+'/'+PROPOSAL
    s='\n\n## '+SECTION+'\n\n'
    s+='本增补属于 V0.30.3 主包整合修订 linux-app-integration-r1，技术选择仍为 Proposed，新增运行 NOT_RUN。与旧段落的关系按下列原生配置/兼容配置边界解释。\n\n'
    s+='\n\n'.join(paragraphs)+'\n\n'
    s+='设计来源：[Linux 应用兼容专章]('+target+') §'+ '、§'.join(sections)+'；需求 '+ '、'.join(reqs)+'；对应候选测试 '+ '、'.join(tests)+'。输入冻结、原型和退出条件分别按专章 §19.2 与本版 F15 执行，不能由文档纳入自动启用能力。\n'
    return s

def rebase_links(text, source):
    parent=posixpath.dirname(source)
    def target(value):
        u=urlsplit(value)
        if u.scheme or u.netloc or not u.path:return value
        path=posixpath.normpath(posixpath.join(parent,u.path))
        return urlunsplit(('', '', path, u.query,u.fragment))
    text=re.sub(r'(\[[^\]]*\]\()([^\s)]+)(\))',lambda m:m[1]+target(m[2])+m[3],text)
    return re.sub(r'(?m)^(\[[^\]]+\]:\s+)(\S+)',lambda m:m[1]+target(m[2]),text)

def assembly_paths():
    return ['00_架构总览与版本决策.md']+[x[0] for x in OWNERS.values()]+[
      '02_架构审核/'+x for x in ['ADR_架构决策记录.md','ICD_跨册接口契约.md','TM_威胁与故障模型.md','AVP_架构验证计划.md','ACM_合规与未决矩阵.md','版本兼容矩阵.md']]+[LAC_REL+'/'+PROPOSAL]

def assemble():
    out=ASSEMBLY_HEADER
    for relative in assembly_paths():
        out+='<!-- BEGIN SOURCE: '+relative+' -->\n\n'
        out+=rebase_links((MAIN/relative).read_text(),relative).rstrip()+'\n\n'
        out+='<!-- END SOURCE: '+relative+' -->\n\n'
    write(MAIN/'CyxiaOS-V0.30.3_完整合订设计.md',out)

def content():
    old=baseline();WORK.mkdir(parents=True,exist_ok=True)
    for f in ('包清单.json','SHA256SUMS.txt'):
        q=MAIN/'03_来源与追溯/Linux兼容合入前'/f;q.parent.mkdir(parents=True,exist_ok=True);q.write_bytes(old[f])
    for p in LEGACY.rglob('*'):
        if p.is_file():
            q=LAC/p.relative_to(LEGACY);q.parent.mkdir(parents=True,exist_ok=True);q.write_bytes(p.read_bytes())
    for src,dst in [(PROPOSAL,'proposal-r0.2.md'),('verification_plan.json','verification-plan-r0.2.json'),('manifest.json','manifest-r0.2.json'),('SHA256SUMS.txt','SHA256SUMS-r0.2.txt')]:
        (LAC/'history'/dst).write_bytes((LEGACY/src).read_bytes())
    proposal=(LEGACY/PROPOSAL).read_text()
    proposal=proposal.replace('# CyxiaOS V0.30.3 Linux 应用兼容增量设计方案','# CyxiaOS V0.30.3 Linux 应用兼容设计')
    proposal=proposal.replace('文档修订：0.2（设计提案；阶段准入与退出条件修订）','文档修订：0.3（纳入 V0.30.3 主设计包；技术方案与阶段语义继承 0.2）')
    proposal=proposal.replace('设计基线：`cyllor/CyxiaOS`，提交', '原方案分析来源（0.2 的核对基线，不代表当前输出或生产 HEAD）：`cyllor/CyxiaOS`，提交')
    proposal=proposal.replace('当前 V0.30.3 的 F02 不引入 fork/exec、仅允许受控静态 PIE；F03 不要求文件 mmap；F04 明确不新增 Linux ABI；', '整合前 V0.30.3 主包的原生配置条款中，F02 不引入 fork/exec、仅允许受控静态 PIE；F03 不要求文件 mmap；F04 不新增 Linux ABI；')
    proposal=proposal.replace('修订追溯：[修订说明与静态复核候选]', '集成修订：[主包纳入说明](INTEGRATION_NOTES.md)；[修订 0.2 原件](history/proposal-r0.2.md)。修订追溯：[历史修订说明与静态复核候选]')
    before='**这是完整的增量方案，不是已经完成的兼容实现。** 用户提出设计需求不等于已经批准本文每个技术选择。本文不修改已交付 V0.30.3 的正式条款、原生 syscall 编号、旧 wire、介质格式、G0/G1 状态或 CI 通过记录；第 18 节列出需要纳入基线的具体修改。'
    after='**本方案已按用户要求纳入 V0.30.3 主设计包，兼容实现尚未完成。** 纳入文档不等于已经批准本文每个技术选择。SAD-00、F01–F15 与治理附件按第 18 节登记可选兼容配置扩展及原生配置边界；原生 syscall 编号、旧 wire、介质格式、G0/G1 状态和历史 CI 结论不因本次纳入改变。'
    assert before in proposal;proposal=proposal.replace(before,after)
    before='本轮先将现有提案、审计和设计级验证映射放入独立的 `docs/design/v0.30.3-linux-app-compatibility/` 目录；其余机器契约、清单、模型和判定器仍按相应切片补齐。后续由规范所有者按已冻结范围合并增量条款，不直接覆盖来源归档。'
    after='本次将兼容设计、审计追溯和设计级验证映射纳入主包 `docs/design/v0.30.3/04_Linux应用兼容/`，并把分册责任和兼容配置边界写入主设计及完整合订正文。原独立目录保留为整合前快照；其余机器契约、清单、模型和判定器仍按相应切片补齐。规范所有者继续按直接依赖冻结实际契约，不直接覆盖来源归档。'
    assert before in proposal;proposal=proposal.replace(before,after)
    proposal=proposal.replace('**修订 0.2 完成的是设计计划整改、历史审计追溯与仓库文档静态检查接入。','**修订 0.3 完成的是主包文档整合、跨册责任登记及来源定位修订；设计计划整改继承修订 0.2。')
    proposal=proposal.replace('../../implementation/','../../../implementation/')
    write(LAC/PROPOSAL,proposal)
    plan=json.loads((LEGACY/'verification_plan.json').read_text());plan['proposal_revision']='0.3';dump(LAC/'verification_plan.json',plan)
    audit=(LEGACY/AUDIT).read_text()
    audit=audit.replace('并非对当前修订 0.2 的审计','并非对修订 0.2 或当前主包修订 0.3 的审计')
    audit=re.sub(r'(?m)^(\[B\d+\]: )\.\./v0\.30\.3/(.*)$',lambda m:m[1]+'https://github.com/cyllor/CyxiaOS/blob/82081bf009310850100be8c6bddaa1b64631dc67/docs/design/v0.30.3/'+m[2],audit)
    write(LAC/AUDIT,audit)
    notes=(LEGACY/'REVISION_NOTES.md').read_text().replace('../../implementation/','../../../implementation/')
    notes=notes.replace('# Linux 应用兼容提案 0.1 → 0.2 修订说明','# Linux 应用兼容提案 0.1 → 0.2 历史修订说明\n\n本说明保留 0.2 计划整改的对象和当时状态；当前主包纳入修订为 0.3，见 [INTEGRATION_NOTES.md](INTEGRATION_NOTES.md)。下文“当前提案”按原文上下文指历史 0.2，不表示原审计或定点复核自动覆盖 0.3。')
    notes=notes.replace('[当前提案]('+PROPOSAL+')','[历史提案 0.2](history/proposal-r0.2.md)')
    notes=notes.replace('[verification_plan.json](verification_plan.json)','[0.2 verification_plan.json](history/verification-plan-r0.2.json)').replace('[manifest.json](manifest.json)','[0.2 manifest.json](history/manifest-r0.2.json)')
    write(LAC/'REVISION_NOTES.md',notes)
    write(LAC/'INTEGRATION_NOTES.md','''# Linux 应用兼容 0.3 主包纳入说明

日期：2026-12-06。主包整合修订：linux-app-integration-r1。当前设计为 Proposed，新增运行验证 NOT_RUN。

用户要求将方案合入 V0.30.3 设计文档。本修订把原独立方案纳入主设计，更新页首及 §0/§2/§20 的文档效力、原生配置范围、来源路径及当前修订号；技术路线、接口语义、阶段依赖和验证条件继承 0.2。verification_plan.json 仅将 proposal_revision 改为 0.3，其他结构和值与归档的 0.2 计划相同。

当前专章是主包内的兼容设计入口；SAD-00、F01–F15 及治理附件分别登记可选配置的所有者、原生边界、输入和验证责任。F02 原“无 fork/exec”与 F04 原“仅原生 ABI”明确限定于原生配置，独立 Linux personality 保持 Proposed；不将原生调用编号或既有 wire 重解释为 Linux ABI。

历史 0.1 提案及其 CyxAudit 报告保持原始字节。历史 0.2 提案、验证计划、manifest 和散列清单另行归档；0.2 定点静态复核只对其绑定对象建议关闭 LAC-AUD-001，不是 0.3 审核、正式关闭登记或运行验收。0.3 的具体编辑与主包 before/after 身份记录在 [Linux兼容合入记录](../03_来源与追溯/Linux兼容合入记录.json)。

LAC-AUD-001 仍为 STATIC_CLOSURE_CANDIDATE / PENDING；V01–V05 仍为待验证场景。新的 LA-ADR、G0/G1、正式 MODEL_CHECK 和运行状态不因纳入文档改变。原 199 项继承设计条目加 8 项 V303 候选保持原身份；LAC 的 10 项需求、19 个测试组单列，不合并不同统计口径。

本轮 [静态合入差异复核](../02_架构审核/Linux兼容合入复核.md) 已完成，范围限 0.2→0.3 来源与范围整合、跨分册责任和边界，以及 F02 exec 提交前后失败语义、专章 §2 原生配置口径的澄清；该记录单独绑定当前文件摘要，不沿用 0.2 的审核身份，不构成正式关闭或兼容运行验收。

完整内容见 [主设计索引](../README_设计文档索引.md) 与 [当前专章](CyxiaOS-V0.30.3-Linux-App-Compatibility-Proposal.md)。原独立包位于 ../../v0.30.3-linux-app-compatibility，作为整合前快照保全。
''')
    write(LAC/'README.md','''# V0.30.3 Linux 应用兼容设计专章

本专章已纳入 V0.30.3 主设计包，文档修订 0.3，主包整合修订 linux-app-integration-r1。技术方案 Proposed；新增运行 NOT_RUN。统一 CPU 调度、控制面可选接入继续成立。

## 当前设计

- [完整专章](CyxiaOS-V0.30.3-Linux-App-Compatibility-Proposal.md) 与 [Word](CyxiaOS-V0.30.3-Linux-App-Compatibility-Proposal.docx)。
- [验证计划](verification_plan.json)：10 项需求、19 个 LA-T 组、7 阶段、31 条条件、5 个 Profile；当前命令均未实现，不能作为运行 PASS。
- [主包纳入说明](INTEGRATION_NOTES.md)、[包身份](manifest.json)与[散列清单](SHA256SUMS.txt)。
- [主设计索引](../README_设计文档索引.md)、[完整合订](../CyxiaOS-V0.30.3_完整合订设计.md)、[合入追溯](../03_来源与追溯/Linux兼容合入记录.json)。

## 审计与历史对象

- [0.1 审计展示副本](CyxiaOS-V0.30.3-Linux-App-Compatibility-CyxAudit.md)固定审计对象为[0.1 原提案](history/proposal-r0.1.md)，[原始报告](history/cyxaudit-r0.1.md)逐字节保留。
- [0.2 提案](history/proposal-r0.2.md)与[0.2 验证计划](history/verification-plan-r0.2.json)保持源身份；[0.1→0.2 历史修订说明](REVISION_NOTES.md)不自动成为0.3审核。
- [0.2 定点静态复核](../../../implementation/v0303-linux-compatibility-recheck.md)仅对准确历史对象建议关闭文本问题；正式关闭仍须相应登记。

## 实施与验证边界

当前切片的设计、来源、有限原型配置及预登记阈值在实现前冻结；依赖实现才能产生的多核/冷 OFF、故障、性能与回退证据在对应阶段退出或能力启用前取得。网络和桌面只作为实际依赖它们的切片前提。

主包资料检查命令为 `python3 -B tools/verify_v0303_sync.py --self-test` 与 `python3 -B tools/verify_linux_app_compatibility.py --self-test`，从仓库根目录执行。这些只核验资料身份、映射与状态，不能代替 ABI 实现、应用测试或正式工程门。

[G1 准备基线](../../v0.30.3-g1-preparation/README_G1准备索引.md)继续保留原始字节，其旧 ZIP、原 27 处修订和旧 Word 证据的适用对象由合入记录明确区分。
''')
    with (LAC/'history/README.md').open('a') as f:
        f.write('\n## 主包纳入前的 0.2 对象\n\nproposal-r0.2.md、verification-plan-r0.2.json、manifest-r0.2.json 和 SHA256SUMS-r0.2.txt 保存整合前准确字节。当前0.3的文档效力和来源路径更新另行记录；原审计不改绑。\n')
    for owner,(rel,*_) in OWNERS.items():
        s=old[rel].decode()
        for before,after in REPLACEMENTS.get(rel,[]):
            assert s.count(before)==1,(rel,before);s=s.replace(before,after)
        write(MAIN/rel,s.rstrip()+owner_addendum(owner))
    overview_add='\n\n## Linux 应用兼容纳入与当前设计身份\n\n主包整合修订 linux-app-integration-r1 纳入同 ISA Linux 用户态应用兼容方案 0.3，并同步 SAD-00、F01–F15 的可选配置边界。原生 ABI/介质、唯一授权与资源权威继续保持；兼容前端、固定运行时及原生后端不改变统一 CPU 调度或控制面可选接入。\n\n首个动态目标为 AArch64 固定 glibc CLI；原始二进制、重新构建与源码移植分开记账，网络、桌面和其他 ISA 按实际能力独立验收。技术选择与 LA-ADR 仍为 Proposed，新增运行 NOT_RUN。用户要求纳入设计不授予新 ABI 的生产启用或正式门放行。\n\n[当前兼容专章](04_Linux应用兼容/'+PROPOSAL+')提供完整路线、接口、生命周期、资源、安全、阶段与验证条件；[纳入记录](03_来源与追溯/Linux兼容合入记录.json)绑定原件、新文件与审核对象。原完整设计的 19 项发现、27 处修订及 327 页 Word 检查保留其原对象范围；本次采用新的保真与渲染记录。\n'
    overview=old['00_架构总览与版本决策.md'].decode()
    for before,after in REPLACEMENTS.get('00_架构总览与版本决策.md',[]):
        assert overview.count(before)==1;overview=overview.replace(before,after)
    write(MAIN/'00_架构总览与版本决策.md',overview.rstrip()+overview_add)
    governance={
      'ADR_架构决策记录.md': 'LA-ADR-001–LA-ADR-008 纳入本版候选决策目录，决定及代价完整见专章 §19.1：同 ISA ABI 前端/固定运行时/原生后端、AArch64首闭环、固定发行版快照、受保护ABI绑定、有界续执行、不可变执行闭包、CLI后分能力扩展，以及三类来源分别记账。全部保持 Proposed；只继承统一CPU调度和可选控制面这一已确认方向。主包整合不是新增技术选择 Accepted 的证据。',
      'ICD_跨册接口契约.md': '兼容前端与原生后端的接口由原所有者共同冻结：F01 负责平台上下文，F02 负责进程/线程/exec/信号，F03 负责页/COW/映射，F04 负责受保护ABI分派、错误、续执行和FD传递，F05/F06 负责文件/持久与不可变包数据，F07/F08/F09负责网络/设备/时间，F12负责唯一计账和引用生命周期，F13负责当前授权。F10/F11/F14/F15分别接续预算、异步建议、恢复及验收职责。每个具体入口固定布局、原请求键、提交点、可见副作用、取消/UNKNOWN、拒绝错误和退休条件；不新增隐式syscall或挪用旧reserved。',
      'TM_威胁与故障模型.md': '新增输入包括恶意ELF/动态依赖/信号帧、调用号重叠、fork与COW耗尽、FD复用和SCM引用环、路径或映射撤权竞争、网络/设备取消、运行时撤销后回退。对应威胁沿现有身份、能力、所有者和有限资源边界处理；Linux root、包签名和模型建议不能提升原生授权。V01–V05是待验证场景，不直接作为已发生漏洞；每个失败保留真实提交状态、未知结果与完成/恢复供给。',
      'AVP_架构验证计划.md': '兼容专章的 LA-R01–LA-R10 与 LA-T01–LA-T19 单列为设计需求及测试组，与原199项继承目录和8项V303架构候选分别统计。LAC-L0–LAC-L6不替代集成L1/L2/L3或G0–G5。实现前冻结当前切片的直接输入和有限原型配置；运行证据在对应阶段退出/能力启用前生产，性能阈值在验收运行前固定。所有新增组NOT_RUN且命令NOT_IMPLEMENTED；文档CI不能产出正式MODEL_CHECK、原生运行或应用PASS。',
      'ACM_合规与未决矩阵.md': '兼容配置继承原生成员、统一调度、双脑仅建议、可选控制面、唯一原生权威和有限资源义务。新增需求的当前结论是设计已纳入、技术决策Proposed、实现及运行NOT_RUN；实际发行版包摘要、ABI矩阵/结构布局、权限、锁序、容量、输入与判定器仍按切片冻结。运行时旧PASS不能授权已撤销包回退。LAC-AUD-001保持STATIC_CLOSURE_CANDIDATE/PENDING；历史定点复核不代替0.3复审或正式签核。',
      '版本兼容矩阵.md': '原生配置继续可不装载Linux组件；原19调用号、旧wire/介质及reserved原义保持。可选Linux personality由受保护进程ABI选择，原生0x40/0x50重叠必须隔离；fork/exec、文件映射/链接及普通应用网络按新配置显式扩展。需要新磁盘语义时使用独立VolumeProfile与迁移/恢复证据，不借兼容支持改旧格式。原始二进制、重构建、源码移植以及每个ISA/Profile/运行时/应用工作流单独声明。',
    }
    for name,body in governance.items():
        rel='02_架构审核/'+name
        extra='\n\n## '+SECTION+'\n\n'+body+'\n\n完整内容与版本化计划见[Linux兼容专章](../04_Linux应用兼容/'+PROPOSAL+')及[verification_plan.json](../04_Linux应用兼容/verification_plan.json)。本次变更身份见[合入记录](../03_来源与追溯/Linux兼容合入记录.json)。\n'
        if name=='AVP_架构验证计划.md':
            extra+='\n| 测试组 | 核验目标 | 当前状态 |\n| --- | --- | --- |\n'
            for t in plan['test_groups']:extra+='| '+t['id']+' | '+t['title']+'；'+t['required_assertion']+' | NOT_RUN / NOT_IMPLEMENTED |\n'
        write(MAIN/rel,old[rel].decode().rstrip()+extra)
    index=old['README_设计文档索引.md'].decode()
    index=index.replace('本包由完整SAD-00与F01–F15、架构审核/治理附件、来源与修订映射组成。','本包由完整SAD-00与F01–F15、Linux应用兼容专章、架构审核/治理附件、来源与修订映射组成。主包整合修订为 linux-app-integration-r1；兼容专章修订0.3，技术选择Proposed，运行NOT_RUN。')
    index=index.replace('## 审核与工程交接','## Linux 应用兼容设计\n\n[兼容专章索引](04_Linux应用兼容/README.md)、[完整方案](04_Linux应用兼容/'+PROPOSAL+')及[Word专章](04_Linux应用兼容/'+PROPOSAL.replace('.md','.docx')+')已纳入本包；SAD-00和F01–F15尾部均有本册责任、原生配置边界和验证关联。完整合订包含当前分册及专章正文。\n\n10项LAC需求、19个LA-T测试组单独列于[验证计划](04_Linux应用兼容/verification_plan.json)，不与原207项设计目录混为同一计数。当前实际修订、原件身份及证据适用范围见[合入记录](03_来源与追溯/Linux兼容合入记录.json)。\n\n## 审核与工程交接')
    index=index.replace('原始文件检查和最终Word逐页检查范围','原始文件检查和最终Word逐页检查范围')
    index+='\n主包本次 Word 内容与渲染证据见[Linux兼容纳入内容保真](02_架构审核/交付证据/Linux兼容纳入_MD_Word保真.json)及[渲染核验记录](02_架构审核/交付证据/Linux兼容纳入_Word渲染核验.json)。旧交付证据继续只绑定其原版对象，不宣称已复审新增字节。\n'
    write(MAIN/'README_设计文档索引.md',index)
    write(WORK/'overview_addendum.md',overview_add.strip()+'\n')
    for owner in OWNERS:write(WORK/(owner+'_addendum.md'),owner_addendum(owner).strip()+'\n')
    assemble()
    print(json.dumps({'content_prepared':True,'owners':len(OWNERS),'proposal_revision':'0.3'},ensure_ascii=False))

def append_word(src_bytes, extra_md, output, replacements=()):
    import io
    base=Document(io.BytesIO(src_bytes))
    for before,after in replacements:
        matches=[p for p in base.paragraphs if p.text==before]
        assert len(matches)==1,('word replacement',before,len(matches))
        p=matches[0]
        if p.runs:
            p.runs[0].text=after
            for r in p.runs[1:]:r.text=''
        else:p.add_run(after)
    fragment=WORK/'fragment.docx';convert(extra_md,fragment);addition=Document(fragment)
    base.add_page_break()
    for el in list(addition.element.body):
        if el.tag==qn('w:sectPr'):continue
        el=copy.deepcopy(el)
        for h in el.iter(qn('w:hyperlink')):
            rid=h.get(qn('r:id'))
            if rid:
                rel=addition.part.rels[rid]
                h.set(qn('r:id'),base.part.relate_to(rel.target_ref,rel.reltype,is_external=True))
        base.element.body.insert(len(base.element.body)-1,el)
    base.save(output)

def word():
    old=baseline();WORK.mkdir(parents=True,exist_ok=True)
    rendered=[]
    for owner,(relative,*_) in OWNERS.items():
        wordrel=relative[:-3]+'.docx'
        append_word(old[wordrel],WORK/(owner+'_addendum.md'),MAIN/wordrel,REPLACEMENTS.get(relative,()))
        rendered.append({'id':owner,'markdown':relative,'docx':wordrel})
    rel='00_架构总览与版本决策';append_word(old[rel+'.docx'],WORK/'overview_addendum.md',MAIN/(rel+'.docx'),REPLACEMENTS.get(rel+'.md',()))
    rendered.append({'id':'OVERVIEW','markdown':rel+'.md','docx':rel+'.docx'})
    convert(LAC/PROPOSAL,LAC/PROPOSAL.replace('.md','.docx'))
    rendered.append({'id':'LAC','markdown':LAC_REL+'/'+PROPOSAL,'docx':LAC_REL+'/'+PROPOSAL.replace('.md','.docx')})
    dump(WORK/'word_sources.json',rendered)
    print(json.dumps({'word_updated':len(rendered)},ensure_ascii=False))

def manifest_package(path,name,meta):
    exclude={name,'SHA256SUMS.txt'}
    files=[]
    for p in sorted(path.rglob('*')):
        if p.is_file() and p.relative_to(path).as_posix() not in exclude:
            files.append({'path':p.relative_to(path).as_posix(),'bytes':p.stat().st_size,'sha256':sha(p.read_bytes())})
    meta['files']=files
    if name=='包清单.json':meta['content_file_count']=len(files)
    dump(path/name,meta)
    checks=files+[{'path':name,'sha256':sha((path/name).read_bytes())}]
    write(path/'SHA256SUMS.txt',''.join(x['sha256']+'  '+x['path']+'\n' for x in sorted(checks,key=lambda x:x['path'])))

def finalize():
    old=baseline();original=json.loads(old['包清单.json'])
    lm=json.loads((LEGACY/'manifest.json').read_text())
    lm['proposal_revision']='0.3';lm['proposal']['revision']='0.3';lm['proposal']['sha256']=sha((LAC/PROPOSAL).read_bytes())
    lm['verification_plan']['sha256']=sha((LAC/'verification_plan.json').read_bytes())
    lm['artifact_kind']='linux_application_compatibility_design_chapter'
    lm['integration']={'revision':REVISION,'source_commit':BASE_COMMIT,'parent_package':'docs/design/v0.30.3','original_package_path':'docs/design/v0.30.3-linux-app-compatibility','original_manifest_sha256':sha((LEGACY/'manifest.json').read_bytes()),'tracking_record':'../'+TRACK,'history_proposal_0_2':'history/proposal-r0.2.md','history_verification_plan_0_2':'history/verification-plan-r0.2.json','current_review':'../02_架构审核/Linux兼容合入复核.md','review_status':'STATIC_INTEGRATION_REVIEW_COMPLETED'}
    lm['preserved_baselines']=[x for x in lm['preserved_baselines'] if x['repository_path'].endswith('g1-preparation')]
    manifest_package(LAC,'manifest.json',lm)
    exclusions=['包清单.json','SHA256SUMS.txt',TRACK]
    changes=[]
    for p in sorted(MAIN.rglob('*')):
        if not p.is_file():continue
        rel=p.relative_to(MAIN).as_posix()
        if rel in exclusions:continue
        before=sha(old[rel]) if rel in old else None;after=sha(p.read_bytes())
        if before!=after:
            changes.append({'path':rel,'before_sha256':before,'after_sha256':after,'change_kind':'MODIFIED' if rel in old else 'ADDED'})
    ownermap=[{'owner':owner,'path':v[0],'section':SECTION,'source_sections':v[1],'requirements':v[2],'test_groups':v[3],'appended_text_sha256':sha(owner_addendum(owner).encode())} for owner,v in OWNERS.items()]
    track={'schema_version':1,'integration_revision':REVISION,'source_commit':BASE_COMMIT,'status':'DRAFT','canonical_lac_package':'docs/design/v0.30.3/'+LAC_REL,'baseline_archive_sha256':ARCHIVE_SHA,'baseline_manifest_sha256':sha(old['包清单.json']),'baseline_files':[{'path':rel,'sha256':sha(b),'bytes':len(b)} for rel,b in sorted(old.items())],'changes':changes,'self_referential_exclusions':exclusions,'excluded_files_binding':'Current main manifest and SHA256SUMS bind this tracking record; the checksum binds the main manifest. The main manifest/checksum do not self-hash.','owner_mapping':ownermap,'scope_replacements':[{'path':rel,'before':b,'after':a} for rel,pairs in REPLACEMENTS.items() for b,a in pairs],'historical_evidence_scope':{'baseline_archive':'../v0.30.3-g1-preparation/baseline/CyxiaOS-V0.30.3_设计文档包.zip','original_revision_records':'原27处精确修订、原77份来源与文档映射继续绑定原ZIP字节；本次纳入单独记录，不回写原对象。','original_word_reviews':'旧327页目视及旧MD/Word保真报告只绑定原ZIP中的18个Word，不自动覆盖新增或修改的Word。','inherited_catalogs':'199项继承目录与8项架构候选保持原字节；LAC需求与测试组单列。','original_lac_0_2_review':'docs/implementation/v0303-linux-compatibility-recheck.md仅对dead27...的0.2提案提出关闭建议；0.3独立复核另行记录。'},'consolidated':{'path':'CyxiaOS-V0.30.3_完整合订设计.md','header':ASSEMBLY_HEADER,'link_transform':'rebase_local_inline_and_reference_links_to_package_root','block_format':'<!-- BEGIN SOURCE: {path} -->\n\n{rebased_content.rstrip()}\n\n<!-- END SOURCE: {path} -->\n\n','sections':[{'path':r,'sha256':sha((MAIN/r).read_bytes())} for r in assembly_paths()]},'word_fidelity_report':'02_架构审核/交付证据/Linux兼容纳入_MD_Word保真.json','word_render_report':'02_架构审核/交付证据/Linux兼容纳入_Word渲染核验.json','formal_gates':original['formal_gates'],'runtime_tests_executed':False}
    dump(MAIN/TRACK,track)
    current=copy.deepcopy(original)
    current['delivery_revision']=REVISION
    current['historical_delivery_summary']={k:current.pop(k) for k in ['rendered_pages_reviewed','findings','exact_body_replacements','compatibility_summary_sync']}
    current['historical_delivery_summary']['identity']='baseline archive '+ARCHIVE_SHA
    current['word_documents']=len(list(MAIN.rglob('*.docx')))
    current['integration']={'source_commit':BASE_COMMIT,'canonical_lac_package':LAC_REL,'proposal_revision':'0.3','tracking_record':TRACK,'original_manifest_sha256':sha(old['包清单.json']),'proposal_sha256':lm['proposal']['sha256'],'verification_plan_sha256':lm['verification_plan']['sha256'],'lac_requirements':10,'lac_test_groups':19,'audit_scope':'0.1 audit and 0.2 recheck retain their exact historical objects; 0.3 integration review is separate.'}
    manifest_package(MAIN,'包清单.json',current)
    print(json.dumps({'finalized':True,'proposal_sha256':lm['proposal']['sha256'],'plan_sha256':lm['verification_plan']['sha256'],'lac_manifest_sha256':sha((LAC/'manifest.json').read_bytes()),'main_manifest_sha256':sha((MAIN/'包清单.json').read_bytes()),'changed_or_added_content':len(changes)},ensure_ascii=False))

if __name__=='__main__':
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--content',action='store_true');ap.add_argument('--word',action='store_true');ap.add_argument('--finalize',action='store_true')
    args=ap.parse_args()
    if (REPO / "docs/design/v0.30.3/manifest.json").exists():
        raise SystemExit("Historical generator requires a pre-consolidation checkout. "
                         "Use tools/verify_v0303_consolidated.py --refresh for the live design.")
    if args.content:content()
    if args.word:word()
    if args.finalize:finalize()
    if not any((args.content,args.word,args.finalize)):ap.error('select --content, --word, or --finalize')
