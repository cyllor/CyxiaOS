"""Strict ELF64 load validation and versioned CyxiaOS boot profile."""
import json
from pathlib import Path
import struct
import sys
try:
    from . import elf64
except ImportError:
    import elf64

def inspect_elf(b):
    """Validate the existing ET_EXEC boot-input profile without broadening it."""
    return _inspect_kernel(b, (2,), linked_only=False)


def inspect_linked_kernel(b):
    """Inspect fixed-layout ET_EXEC or KASLR ET_DYN bytes without boot authority.

    The linked PIE still needs the exact bare-metal entry, reserved physical
    LOAD ranges and W^X checks. A userspace interpreter is never admissible.
    This entry point does not validate runtime relocations or authorize loading.
    """
    return _inspect_kernel(b, (2, 3), linked_only=True)


def inspect_fusion_kernel(b):
    """Strict ET_EXEC, separate from the virt loader contract."""
    return _inspect_kernel(b, (2,), linked_only=False, fusion=True)


def inspect_fusion_cosmic(b):
    """Separate 2 GiB ARM64 COSMIC guest above the Fusion low-memory holes."""
    return _inspect_kernel(b, (2,), linked_only=False, fusion=True, cosmic=True)


def _inspect_kernel(b, kinds, *, linked_only, fusion=False, cosmic=False):
    origin, limit = (0x90200000, 0x94000000) if fusion else (0x40200000, 0x54000000)
    if cosmic:
        origin, limit = 0x180200000, 0x194000000
    def need(ok,msg):
        if not ok: raise ValueError(msg)
    need(len(b)>=64,'truncated header')
    h=struct.unpack_from('<16sHHIQQQIHHHHHH',b)
    ident,kind,machine,version,entry=h[:5]
    need(ident[:7]==b'\x7fELF\x02\x01\x01' and kind in kinds and machine==183 and version==1,'not AArch64 executable')
    decoded=elf64.decode(b)
    if linked_only or fusion:
        need(all(segment['type'] != 3 for segment in decoded['segments']),
             'linked kernel must not request an interpreter')
    loads=[]
    for segment in decoded['segments']:
        if segment['type']!=1:continue
        fl,off,va,pa,fs,ms,al=(segment[key] for key in ('flags','offset','va','pa','size','mem','align'))
        if ms==0:continue
        need(origin<=pa<pa+ms<=limit,'load outside reserved kernel pool / DTB collision')
        need(not (fl&2 and fl&1),'writable executable segment')
        need(al in (0,1) or (al&(al-1)==0 and va%al==off%al),'invalid segment alignment')
        for s in loads:
            need(not (pa<s['pa']+s['mem'] and s['pa']<pa+ms),'physical overlap')
            need(not (va<s['va']+s['mem'] and s['va']<va+ms),'virtual overlap')
            # This AArch64 boot profile uses 4 KiB translation granules.
            # Byte-disjoint LOADs cannot give a shared page both W and X.
            if (fl | s['flags']) & 3 == 3:
                for start, other in ((pa, s['pa']), (va, s['va'])):
                    need(not (start // 4096 <= (other + s['mem'] - 1) // 4096
                              and other // 4096 <= (start + ms - 1) // 4096),
                         'page-level W^X conflict')
        loads.append(dict(pa=pa,va=va,mem=ms,size=fs,offset=off,flags=fl))
    # A64 instructions are four bytes. The reference bare-metal entry must
    # be entirely file-backed by an executable LOAD, not a partial instruction
    # followed by zero-filled memory. This is a profile rule, not an ELF64 ABI.
    entry_loads=[s for s in loads if s['flags']&1 and s['va']<=entry
                 and entry+4<=s['va']+s['size']]
    need(len(entry_loads)==1,'entry not executable')
    need(entry==origin,'incorrect bare-metal entry')
    s=entry_loads[0]
    need(s['pa']+entry-s['va']==origin,'incorrect physical boot entry')
    if not fusion and any(s["pa"]+s["mem"]>0x44000000 for s in loads):
        rec = elf64.symbol(b, "CYXIA_BOOT_PROFILE", loads)
        need(rec["size"] == 24 and any(
             0 <= rec["pa"] - s["pa"] <= s["size"]-24
             and struct.unpack_from("<QQQ", b, s["offset"] + rec["pa"] - s["pa"]) == (1, 2048, 16384)
             for s in loads), "large load requires the ARM desktop trial")
    result = dict(entry=entry,loads=loads)
    if linked_only:
        result['linked_elf_kind'] = kind
    return result

def symbol(b,name):
    loads=inspect_elf(b)['loads']
    return elf64.symbol(b,name,loads)


def boot_profile(b):
    """Read the retained boot ABI symbol; legacy images have the 256 MiB ABI."""
    loads = inspect_elf(b)['loads']
    try:
        entry = symbol(b, 'CYXIA_BOOT_PROFILE')
    except ValueError as error:
        if str(error) == 'missing symbol CYXIA_BOOT_PROFILE':
            return dict(version=0, ram_mib=256, heap_pages=2048)
        raise
    if entry['size'] != 24:
        raise ValueError('invalid boot profile size')
    for segment in loads:
        delta = entry['pa'] - segment['pa']
        if 0 <= delta and delta+24 <= segment['size']:
            version, ram_mib, heap_pages = struct.unpack_from('<QQQ', b, segment['offset']+delta)
            # (1536, 12288) is the TEST-ONLY T14 Wayland Chrome guest
            # (v0303-browser-wayland-chrome-selftest, full unstripped closure).
            if version != 1 or (ram_mib, heap_pages) not in ((256, 2048), (512, 4096), (1024, 2048), (1024, 12288), (1536, 12288), (2048, 16384)):
                raise ValueError('unsupported boot profile')
            return dict(version=version, ram_mib=ram_mib, heap_pages=heap_pages)
    raise ValueError('boot profile is not backed by loaded bytes')
if __name__=='__main__':
    print(json.dumps(inspect_elf(Path(sys.argv[1]).read_bytes()),indent=2))
