#!/usr/bin/env python3
"""Fail if game stubs read game code: console text is execute-only, so any data
read there kills the game (SYSTEM_XO_VIOLATION). Needs the capstone package."""
from pathlib import Path
import sys

import capstone
from capstone import x86

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from embed_stubs import sections

TEXT = range(0x400000, 0x8290000)
CAVE = range(0x828e800, 0x8290000)


def text_references(code, base):
    """Yield memory operands inside game text, plus stub-cave addresses taken as
    immediates. Immediates elsewhere in text are native function pointers."""
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    offset = 0
    while offset < len(code):
        insn = next(decoder.disasm(code[offset:offset + 16], base + offset, 1), None)
        if not insn:
            offset += 1
            continue
        offset += insn.size
        for op in insn.operands:
            if op.type == x86.X86_OP_MEM:
                target = op.mem.disp
                if op.mem.base == x86.X86_REG_RIP:
                    target += insn.address + insn.size
                bad = target in TEXT
            elif op.type == x86.X86_OP_IMM:
                target = op.imm
                bad = target in CAVE and not insn.group(capstone.CS_GRP_JUMP) \
                    and not insn.group(capstone.CS_GRP_CALL)
            else:
                continue
            if bad:
                yield insn.address, f'{insn.mnemonic} {insn.op_str}', target


if __name__ == '__main__':
    address, code = sections(Path(sys.argv[1]).read_bytes())['.text']
    bad = list(text_references(code, address))
    for where, text, target in bad:
        print(f'{where:#x}: {text} -> {target:#x}', file=sys.stderr)
    if bad:
        raise SystemExit('stubs reference execute-only game text')
    print('stub constants stay out of execute-only text')
