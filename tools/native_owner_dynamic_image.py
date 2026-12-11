"""Validate bounded in-image PT_DYNAMIC/DT_RELA input for signed model 3.

This does not supply PT_INTERP, DT_NEEDED, a symbol resolver or shared-library
TLS. The program headers are authoritative; section headers may be absent.
"""
import struct

from elf64 import require
from native_owner_static_image import validate as validate_tls_relocations


def validate(raw, elf):
    loads = [row for row in elf['segments'] if row['type'] == 1]

    def mapped(address, length):
        matches = [row for row in loads if row['va'] <= address
                   and address + length <= row['va'] + row['size']]
        require(len(matches) == 1, 'dynamic metadata is not one file-backed LOAD interval')
        row = matches[0]
        offset = row['offset'] + address - row['va']
        require(offset + length <= len(raw), 'dynamic metadata exceeds immutable input')
        return offset

    headers = [row for row in elf['segments'] if row['type'] == 2]
    require(len(headers) == 1, 'dynamic model requires one PT_DYNAMIC')
    row = headers[0]
    require(row['flags'] in (4, 6) and 0 < row['size'] == row['mem']
            and row['size'] % 16 == 0 and row['size'] // 16 <= 64
            and row['align'] == 8 and row['va'] % 8 == 0 and row['offset'] % 8 == 0
            and mapped(row['va'], row['size']) == row['offset'], 'invalid PT_DYNAMIC interval')
    tags = {}
    terminated = False
    for at in range(row['offset'], row['offset'] + row['size'], 16):
        tag, value = struct.unpack_from('<QQ', raw, at)
        if tag == 0:
            require(value == 0, 'non-canonical dynamic terminator')
            terminated = True
            continue
        require(not terminated and tag not in tags, 'dynamic tag after terminator or duplicate tag')
        if tag == 0x6FFFFFFB:
            require(value & ~(0x08000000 | 1) == 0, 'unsupported dynamic FLAGS_1 behavior')
        elif tag == 30:
            require(value & ~(8 | 16) == 0, 'unsupported dynamic FLAGS behavior')
        elif tag in (21, 24):
            require(value == 0, 'unsupported dynamic DEBUG/BIND_NOW value')
        else:
            require(tag in (4, 5, 6, 7, 8, 9, 10, 11, 0x6FFFFEF5, 0x6FFFFFF9),
                    'unimplemented dependency, symbol lookup, PLT, init/fini or dynamic tag')
        tags[tag] = value
    require(terminated, 'unterminated PT_DYNAMIC')
    if 6 in tags or 11 in tags:
        require(6 in tags and tags.get(11) == 24 and tags[6] % 8 == 0, 'invalid dynamic symbol metadata')
        at = mapped(tags[6], 24)
        require(raw[at:at + 24] == bytes(24), 'invalid dynamic null symbol')
    if 5 in tags or 10 in tags:
        require(5 in tags and tags.get(10, 0) > 0, 'invalid dynamic string metadata')
        at = mapped(tags[5], tags[10])
        require(raw[at] == 0 and raw[at + tags[10] - 1] == 0, 'unterminated dynamic string table')
    for tag, minimum in ((4, 8), (0x6FFFFEF5, 16)):
        if tag in tags:
            require(6 in tags and tags[tag] % 4 == 0, 'hash lacks mapped symbol metadata')
            mapped(tags[tag], minimum)
    if any(tag in tags for tag in (7, 8, 9)):
        require(all(tag in tags for tag in (7, 8, 9)) and tags[9] == 24
                and tags[7] % 8 == 0 and tags[8] % 24 == 0 and tags[8] // 24 <= 128,
                'invalid dynamic RELA tuple')
        table = (mapped(tags[7], tags[8]), tags[8])
    else:
        table = (0, 0)
    require(tags.get(0x6FFFFFF9, 0) <= table[1] // 24, 'RELACOUNT exceeds real relocation table')
    result = validate_tls_relocations(raw, elf, dynamic_table=table)
    result['dynamic_table'] = dict(file_offset=row['offset'], bytes=row['size'], tags=sorted(tags))
    return result
