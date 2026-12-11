"""Validate signed native-owner model 2 TLS/RELA without changing ELF bytes."""
import struct
from elf64 import require


def validate(raw, elf, *, dynamic_table=None):
    loads = [row for row in elf['segments'] if row['type'] == 1]
    tls = [row for row in elf['segments'] if row['type'] == 7]
    require(len(tls) <= 1, 'duplicate static TLS template')
    template = None
    if tls:
        row = tls[0]
        align = row['align']
        require(row['flags'] == 4 and 0 < row['mem'] and row['size'] <= row['mem']
                and 0 < align <= 4096 and align & (align - 1) == 0
                and row['va'] % align == 0 and row['offset'] % align == 0
                and row['offset'] + row['size'] <= len(raw), 'invalid static TLS header')
        require(any(old['flags'] & 1 == 0 and old['va'] <= row['va']
                    and row['va'] + row['size'] <= old['va'] + old['size']
                    and row['offset'] == old['offset'] + row['va'] - old['va'] for old in loads),
                'TLS template does not bind actual non-executable LOAD bytes')
        data_offset = (16 + align - 1) & -align
        require(data_offset + row['mem'] <= 4096, 'static TLS exceeds reserved page')
        template = dict(file_offset=row['offset'], file_bytes=row['size'], memory_bytes=row['mem'],
                        data_offset=data_offset, alignment=align, reserved_bytes=4096)
    offset, count, size = elf['section_offset'], elf['section_count'], elf['section_size']
    entries = []
    tables = []
    if dynamic_table is not None:
        tables.append(dynamic_table)
    elif count == 0:
        require(offset == 0, 'extended section numbering is unsupported')
    else:
        require(count <= 64 and size == 64 and offset + count * size <= len(raw), 'invalid static section table')
        found = False
        for index in range(count):
            _, kind, flags, _, start, length, _, _, alignment, stride = struct.unpack_from('<IIQQQQIIQQ', raw, offset + index * size)
            if not flags & 2:
                continue
            require(kind not in (9, 19), 'implicit/packed relocations unsupported')
            require(kind not in (14, 15, 16) or length == 0, 'static constructors/destructors unsupported')
            if kind != 4:
                continue
            require(not found and flags == 2 and length % 24 == 0 and stride == 24 and alignment == 8
                    and start + length <= len(raw) and length // 24 <= 128, 'invalid static RELA table')
            found = True
            tables.append((start, length))
    for start, length in tables:
        require(start >= 0 and length >= 0 and length % 24 == 0 and length // 24 <= 128
                and start + length <= len(raw), 'invalid bounded relocation table')
        for at in range(start, start + length, 24):
            target, info, addend = struct.unpack_from('<QQq', raw, at)
            require(info == 1027 and target % 8 == 0 and all(old['offset'] != target for old in entries),
                    'static relocation type, symbol or duplicate target refused')
            require(any(row['flags'] & 2 and row['va'] <= target and target + 8 <= row['va'] + row['mem'] for row in loads),
                    'static relocation target is not private writable memory')
            require(any(row['va'] <= addend < row['va'] + row['mem'] for row in loads), 'static relocation addend is unmapped')
            require(not tls or not (target < tls[0]['va'] + tls[0]['mem'] and tls[0]['va'] < target + 8),
                    'relocated per-thread TLS initializers unsupported')
            entries.append(dict(offset=target, info=info, addend=addend))
    return dict(tls=template, relocations=entries,
                execution_model='STATIC_TLS_RELATIVE' if dynamic_table is None else 'DYNAMIC_RELATIVE')
