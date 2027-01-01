#!/usr/bin/env python3
"""Embed the linked x86-64 game stubs (code and constants) in a private build header."""
from pathlib import Path
import struct
import sys

LIMITS = {'.text': (0x0828e800, 0x1800), '.rodata': (0x0af13d40, 0x100)}


def sections(blob):
    """Return {name: (address, bytes)} for every allocated ELF64 section."""
    offset, = struct.unpack_from('<Q', blob, 0x28)
    size, count, names = struct.unpack_from('<HHH', blob, 0x3a)
    headers = [struct.unpack_from('<IIQQQQ', blob, offset + i * size) for i in range(count)]
    table = headers[names][4]
    found = {}
    for name, _, flags, address, start, length in headers:
        if flags & 2 and length:
            label = blob[table + name:blob.index(b'\0', table + name)].decode()
            found[label] = (address, blob[start:start + length])
    return found


if __name__ == '__main__':
    if len(sys.argv) != 3:
        raise SystemExit('usage: embed_stubs.py INPUT.elf OUTPUT.h')
    found = sections(Path(sys.argv[1]).read_bytes())
    if set(found) != set(LIMITS):
        raise SystemExit(f'unexpected stub sections: {sorted(found)}')
    out = '#pragma once\n'
    for name, array in (('.text', 'mcd_host_stub_bytes'), ('.rodata', 'mcd_host_stub_constants')):
        address, blob = found[name]
        base, limit = LIMITS[name]
        if address != base or not blob or len(blob) > limit:
            raise SystemExit(f'{name} outside its reservation: {address:#x}+{len(blob):#x}')
        rows = [', '.join(f'0x{x:02x}' for x in blob[i:i + 16]) for i in range(0, len(blob), 16)]
        out += f'static const unsigned char {array}[] = {{\n    ' + ',\n    '.join(rows) + '\n};\n'
    Path(sys.argv[2]).write_text(out)
