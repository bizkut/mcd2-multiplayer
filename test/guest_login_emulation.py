#!/usr/bin/env python3
"""Run the patched game code that tells local players from remote guests on a host."""
from pathlib import Path
import sys

from unicorn import Uc, UC_ARCH_X86, UC_HOOK_CODE, UC_MODE_64
from unicorn.x86_const import (UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_R14, UC_X86_REG_R15, UC_X86_REG_RAX, UC_X86_REG_RBP,
                               UC_X86_REG_RBX, UC_X86_REG_RCX, UC_X86_REG_RDI, UC_X86_REG_RDX,
                               UC_X86_REG_RIP, UC_X86_REG_RSI, UC_X86_REG_RSP)

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from embed_stubs import sections

BASE, STUB = 0x400000, 0x828e800
CHECK, CALL, AFTER = 0x50e4164, 0x50e4167, 0x50e416c
ENTER, SKIP = 0x50e4174, 0x50e4251
LOCAL_PLAYER, EXCLUDED = 0x377da50, 0x4483400
STACK, PC = 0x7000000000, 0x1234500


def run(image, text, player, excluded):
    """Return (address reached, controllers passed to each native call)."""
    uc = Uc(UC_ARCH_X86, UC_MODE_64)
    uc.mem_map(BASE, 0x7f00000)
    uc.mem_map(STACK, 0x10000)
    uc.mem_write(CHECK, image[CHECK - BASE:SKIP - BASE])
    uc.mem_write(STUB, text)
    uc.mem_write(CALL + 1, (STUB + 0x7c0 - AFTER).to_bytes(4, 'little'))
    seen, reached = [], []

    def step(_, at, __, ___):
        if at in (ENTER, SKIP):
            reached.append(at)
            uc.emu_stop()
        elif at in (LOCAL_PLAYER, EXCLUDED):
            rsp = uc.reg_read(UC_X86_REG_RSP)
            assert rsp % 16 == 8, 'misaligned native call'
            seen.append((at, uc.reg_read(UC_X86_REG_RDI)))
            uc.reg_write(UC_X86_REG_RAX, player if at == LOCAL_PLAYER else excluded)
            uc.reg_write(UC_X86_REG_RSP, rsp + 8)
            uc.reg_write(UC_X86_REG_RIP, int.from_bytes(uc.mem_read(rsp, 8), 'little'))

    uc.hook_add(UC_HOOK_CODE, step)
    uc.reg_write(UC_X86_REG_RBX, PC)
    uc.reg_write(UC_X86_REG_RSP, STACK + 0x8000)
    uc.emu_start(CHECK, 0, count=200)
    assert uc.reg_read(UC_X86_REG_RBX) == PC and uc.reg_read(UC_X86_REG_RSP) == STACK + 0x8000
    return reached, seen


PAWN_ID, STATE_ID, WIDGET_ID, ID_END = 0x47034a0, 0x4703400, 0x47036a0, 0x47037a4
PLAYER_CLASS, PAWN_CLASS, CONTROLLER_OF, IS_LOCAL = 0x377d420, 0x36c7f50, 0x37ac2d0, 0x500000
SLOT_TEXT, TEXT, NET_ID_TEXT = 0x467880, 0x4627f0, 0x1a2b730
HEAP = 0x1000000000


def jump(at, to, opcode):
    return bytes([opcode]) + (to - at - 5).to_bytes(4, 'little', signed=True)


def hud_id(image, text, entry, controller, local, player, patched=True):
    """Return which text the game's HUD id function builds: slot, unknown or net id."""
    uc = Uc(UC_ARCH_X86, UC_MODE_64)
    uc.mem_map(BASE, 0xab14000)
    uc.mem_map(STACK, 0x10000)
    uc.mem_map(HEAP, 0x10000)
    uc.mem_write(STATE_ID, image[STATE_ID - BASE:ID_END - BASE])
    if patched:
        uc.mem_write(0x47034fd, b'\x74\xe2')
        uc.mem_write(0x470342d, b'\x74\x4b')
        uc.mem_write(STUB, text)
        uc.mem_write(0x4703772, jump(0x4703772, STUB + 0x820, 0xe9))
    out, pawn, state, pc, cls, supers, vt, lp, widget, pawn_cls, pawn_supers = (
        HEAP + 0x1000 * i for i in range(1, 12))

    def put(at, value):
        uc.mem_write(at, value.to_bytes(8, 'little'))

    put(pawn + 0x2c8, state)
    put(pawn + 0x2d8, pc if controller else 0)
    put(pc, vt)
    put(pc + 0x10, cls)
    put(vt + 0x7e8, IS_LOCAL)
    put(cls + 0x30, supers)
    put(supers, cls + 0x30)
    put(widget + 0xa0, pawn)
    put(pawn + 0x10, pawn_cls)
    put(pawn_cls + 0x30, pawn_supers)
    put(pawn_supers, pawn_cls + 0x30)
    built = []
    returns = {PLAYER_CLASS: cls, PAWN_CLASS: pawn_cls, CONTROLLER_OF: pc if controller else 0, IS_LOCAL: int(local),
               LOCAL_PLAYER: lp if player else 0}

    def step(_, at, __, ___):
        if at in (SLOT_TEXT, TEXT, NET_ID_TEXT):
            assert uc.reg_read(UC_X86_REG_RDI) == out
            if at == NET_ID_TEXT:
                assert uc.reg_read(UC_X86_REG_RSI) == state + 0x2b8
            built.append({SLOT_TEXT: 'slot', TEXT: 'unknown', NET_ID_TEXT: 'net id'}[at])
        elif at not in returns:
            return
        rsp = uc.reg_read(UC_X86_REG_RSP)
        uc.reg_write(UC_X86_REG_RAX, returns.get(at, out))
        uc.reg_write(UC_X86_REG_RSP, rsp + 8)
        uc.reg_write(UC_X86_REG_RIP, int.from_bytes(uc.mem_read(rsp, 8), 'little'))

    uc.hook_add(UC_HOOK_CODE, step)
    put(STACK + 0x8008, 0x600000)
    uc.reg_write(UC_X86_REG_RSP, STACK + 0x8008)
    uc.reg_write(UC_X86_REG_RDI, out)
    uc.reg_write(UC_X86_REG_RSI, {PAWN_ID: pawn, STATE_ID: state, WIDGET_ID: widget}[entry])
    uc.emu_start(entry, 0x600000, count=400)
    assert uc.reg_read(UC_X86_REG_RSP) == STACK + 0x8010 and uc.reg_read(UC_X86_REG_RAX) == out
    (text,) = built
    return text


ANNOUNCE, ANNOUNCE_CALL, OWNER = 0x470959b, 0x47095a7, 0x37adcf0
ANNOUNCE_RUN, ANNOUNCE_SKIP = 0x47095b5, 0x4709761


def announced(image, text, owner, player_controller, player, patched=True):
    """Return whether the game announces the pawn of this PlayerState as another player's."""
    uc = Uc(UC_ARCH_X86, UC_MODE_64)
    uc.mem_map(BASE, 0x7f00000)
    uc.mem_map(STACK, 0x10000)
    uc.mem_write(ANNOUNCE, image[ANNOUNCE - BASE:ANNOUNCE_RUN - BASE])
    if patched:
        uc.mem_write(STUB, text)
        uc.mem_write(ANNOUNCE_CALL, jump(ANNOUNCE_CALL, STUB + 0x7e0, 0xe8))
    expected = {OWNER: PC, CONTROLLER_OF: PC, LOCAL_PLAYER: player_controller}
    returns = {OWNER: owner, CONTROLLER_OF: player_controller, LOCAL_PLAYER: player}
    reached = []

    def step(_, at, __, ___):
        if at in (ANNOUNCE_RUN, ANNOUNCE_SKIP):
            reached.append(at)
            uc.emu_stop()
        elif at in returns:
            rsp = uc.reg_read(UC_X86_REG_RSP)
            assert rsp % 16 == 8 and uc.reg_read(UC_X86_REG_RDI) == expected[at]
            uc.reg_write(UC_X86_REG_RAX, returns[at])
            uc.reg_write(UC_X86_REG_RSP, rsp + 8)
            uc.reg_write(UC_X86_REG_RIP, int.from_bytes(uc.mem_read(rsp, 8), 'little'))

    uc.hook_add(UC_HOOK_CODE, step)
    uc.reg_write(UC_X86_REG_RSI, PC)
    uc.reg_write(UC_X86_REG_RSP, STACK + 0x8000)
    uc.emu_start(ANNOUNCE, 0, count=200)
    assert uc.reg_read(UC_X86_REG_RSP) == STACK + 0x8000
    return reached == [ANNOUNCE_RUN]


QUEST, QUEST_CALL, QUEST_FILL, QUEST_SKIP = 0x608e2c6, 0x608e2c9, 0x608e2d2, 0x608e33b
DEDICATED, IS_CLIENT, NET_MODE = 0x4000e0, 0x3e62840, 0x3aff490


def fills_quest_lists(image, text, net_mode, patched=True):
    """Return whether a new quest enters the lists that guests receive."""
    uc = Uc(UC_ARCH_X86, UC_MODE_64)
    uc.mem_map(BASE, 0x7f00000)
    uc.mem_map(STACK, 0x10000)
    for start, size in ((QUEST, QUEST_FILL - QUEST), (DEDICATED, 0x10), (IS_CLIENT, 0x20)):
        uc.mem_write(start, image[start - BASE:start - BASE + size])
    if patched:
        uc.mem_write(STUB, text)
        uc.mem_write(QUEST_CALL, jump(QUEST_CALL, STUB + 0x840, 0xe8))
    reached = []

    def step(_, at, __, ___):
        if at in (QUEST_FILL, QUEST_SKIP):
            reached.append(at)
            uc.emu_stop()
        elif at == NET_MODE:
            rsp = uc.reg_read(UC_X86_REG_RSP)
            assert rsp % 16 == 8 and uc.reg_read(UC_X86_REG_RDI) == PC
            uc.reg_write(UC_X86_REG_RAX, net_mode)
            uc.reg_write(UC_X86_REG_RSP, rsp + 8)
            uc.reg_write(UC_X86_REG_RIP, int.from_bytes(uc.mem_read(rsp, 8), 'little'))

    uc.hook_add(UC_HOOK_CODE, step)
    uc.reg_write(UC_X86_REG_RAX, PC)
    uc.reg_write(UC_X86_REG_RSP, STACK + 0x8000)
    uc.emu_start(QUEST, 0, count=200)
    assert uc.reg_read(UC_X86_REG_RSP) == STACK + 0x8000
    return reached == [QUEST_FILL]


# Call to IsRunningDedicatedServer, send to the player, skip: enchanted, purchased.
ITEM_MESSAGES = ((0x5d26998, 0x5d269ad, 0x5d269fb), (0x5d2d7d3, 0x5d2d7e8, 0x5d2d836))
OWNER_OF_STATE = 0x37ac2d0


def item_message_sent(image, text, site, state, controller, player, patched=True):
    """Return whether the item message goes to the player who owns this pawn."""
    call, send, skip = site
    uc = Uc(UC_ARCH_X86, UC_MODE_64)
    uc.mem_map(BASE, 0x7f00000)
    uc.mem_map(STACK, 0x10000)
    uc.mem_write(DEDICATED, image[DEDICATED - BASE:DEDICATED - BASE + 0x10])
    uc.mem_write(call, image[call - BASE:send - BASE])
    if patched:
        uc.mem_write(STUB, text)
        uc.mem_write(call, jump(call, STUB + 0xa20, 0xe8))
    pawn = STACK + 0x100
    uc.mem_write(pawn + 0x2d8, state.to_bytes(8, 'little'))
    expected = {OWNER_OF_STATE: state, LOCAL_PLAYER: controller}
    returns = {OWNER_OF_STATE: controller, LOCAL_PLAYER: player}
    reached = []

    def step(_, at, __, ___):
        if at in (send, skip):
            reached.append(at)
            uc.emu_stop()
        elif at in returns:
            rsp = uc.reg_read(UC_X86_REG_RSP)
            assert rsp % 16 == 8 and expected[at] and uc.reg_read(UC_X86_REG_RDI) == expected[at]
            uc.reg_write(UC_X86_REG_RAX, returns[at])
            uc.reg_write(UC_X86_REG_RSP, rsp + 8)
            uc.reg_write(UC_X86_REG_RIP, int.from_bytes(uc.mem_read(rsp, 8), 'little'))

    uc.hook_add(UC_HOOK_CODE, step)
    uc.reg_write(UC_X86_REG_R15, pawn)
    uc.reg_write(UC_X86_REG_RSP, STACK + 0x8000)
    uc.emu_start(call, 0, count=200)
    assert uc.reg_read(UC_X86_REG_RSP) == STACK + 0x8000
    return reached == [send]


# Call, go on, skip: level-up, threat.
ACTOR_MESSAGES = ((0x56244a4, 0x56244ad, 0x56244d1), (0x56a1854, 0x56a185d, 0x56a187d))
ACTOR_CHECK, PAWN_CLASS = 0x3e60b30, 0x36c7f50


def actor_message_sent(image, text, site, pawn, player, patched=True):
    """Return whether the message goes on to the player; pawn: is the actor one."""
    call, send, skip = site
    uc = Uc(UC_ARCH_X86, UC_MODE_64)
    uc.mem_map(BASE, 0x7f00000)
    uc.mem_map(STACK, 0x10000)
    uc.mem_write(call, image[call - BASE:send - BASE])
    uc.mem_write(ACTOR_CHECK, image[ACTOR_CHECK - BASE:ACTOR_CHECK - BASE + 0x16])
    if patched:
        uc.mem_write(STUB, text)
        uc.mem_write(call, jump(call, STUB + 0x80, 0xe8))
    u64 = lambda value: value.to_bytes(8, 'little')
    actor, own, wanted, chain, vtable, world = (STACK + n for n in (0x400, 0x800, 0x900, 0xa00, 0xb00, 0xc00))
    uc.mem_write(actor, u64(vtable))
    uc.mem_write(vtable + 0x188, u64(0x500000))
    uc.mem_write(actor + 0x10, u64(own))
    uc.mem_write(own + 0x30, u64(chain))
    uc.mem_write(own + 0x38, (3 if pawn else 1).to_bytes(4, 'little'))
    uc.mem_write(wanted + 0x38, (2).to_bytes(4, 'little'))
    uc.mem_write(chain + 16, u64(wanted + 0x30))
    uc.mem_write(actor + 0x2d8, u64(PC if pawn else 0xbad))
    returns = {PAWN_CLASS: wanted, OWNER_OF_STATE: PC, LOCAL_PLAYER: player, 0x500000: world}
    reached = []

    def step(_, at, __, ___):
        if at in (send, skip):
            reached.append(at)
            uc.emu_stop()
        elif at in returns:
            rsp = uc.reg_read(UC_X86_REG_RSP)
            assert rsp % 16 == 8 and uc.reg_read(UC_X86_REG_RDI) != 0xbad
            uc.reg_write(UC_X86_REG_RAX, returns[at])
            uc.reg_write(UC_X86_REG_RSP, rsp + 8)
            uc.reg_write(UC_X86_REG_RIP, int.from_bytes(uc.mem_read(rsp, 8), 'little'))

    uc.hook_add(UC_HOOK_CODE, step)
    uc.reg_write(UC_X86_REG_RDI, actor)
    uc.reg_write(UC_X86_REG_R15, 0x1515)
    uc.reg_write(UC_X86_REG_RSP, STACK + 0x8000)
    uc.emu_start(call, 0, count=200)
    assert uc.reg_read(UC_X86_REG_RSP) == STACK + 0x8000 and uc.reg_read(UC_X86_REG_R15) == 0x1515
    return reached == [send]


LEVEL, LEVEL_CALL, LEVEL_DONE, BATCH, BANNER = 0x6117d20, 0x6117d50, 0x6117d59, 0x5e57520, 0x5e57ac0


def level_receivers(image, text):
    """Who is told about our own level, in order, with the arguments each one gets."""
    uc = Uc(UC_ARCH_X86, UC_MODE_64)
    uc.mem_map(BASE, 0x7f00000)
    uc.mem_map(STACK, 0x10000)
    uc.mem_write(LEVEL, image[LEVEL - BASE:LEVEL_DONE - BASE])
    uc.mem_write(STUB, text)
    uc.mem_write(LEVEL_CALL, jump(LEVEL_CALL, STUB + 0x858, 0xe8))
    frame, tags, labels = STACK + 0x9000, STACK + 0x100, STACK + 0x200
    u64 = lambda value: value.to_bytes(8, 'little')
    uc.mem_write(frame - 0x80, u64(tags))
    uc.mem_write(tags, u64(0x507c4a))
    uc.mem_write(frame - 0x90, u64(labels))
    uc.mem_write(frame - 0x88, u64(0xabc0))
    uc.mem_write(labels + 0x320, u64(0x3200))
    uc.mem_write(labels + 0x370, u64(0x3700))
    calls = []
    registers = (UC_X86_REG_RDI, UC_X86_REG_RSI, UC_X86_REG_RDX, UC_X86_REG_RCX, UC_X86_REG_R8, UC_X86_REG_R9)

    def step(_, at, __, ___):
        if at not in (BATCH, BANNER):
            return
        rsp = uc.reg_read(UC_X86_REG_RSP)
        assert rsp % 16 == 8
        stack = int.from_bytes(uc.mem_read(rsp + 8, 8), 'little')
        calls.append((at, [uc.reg_read(r) for r in registers[:5 if at == BATCH else 6]] + ([stack] if at == BANNER else [])))
        for register in registers:
            uc.reg_write(register, 0xdead)  # callees may change all of them
        uc.reg_write(UC_X86_REG_RSP, rsp + 8)
        uc.reg_write(UC_X86_REG_RIP, int.from_bytes(uc.mem_read(rsp, 8), 'little'))

    uc.hook_add(UC_HOOK_CODE, step)
    for register, value in ((UC_X86_REG_RAX, 0x7000), (UC_X86_REG_R14, 0x8000), (UC_X86_REG_RBX, 0x9000),
                            (UC_X86_REG_RBP, frame), (UC_X86_REG_RSP, STACK + 0x8000)):
        uc.reg_write(register, value)
    uc.emu_start(LEVEL, LEVEL_DONE, count=200)
    assert uc.reg_read(UC_X86_REG_RSP) == STACK + 0x8000
    return calls


if __name__ == '__main__':
    if len(sys.argv) != 3:
        raise SystemExit('usage: guest_login_emulation.py HOST_STUBS.elf RAW_IMAGE')
    text = sections(Path(sys.argv[1]).read_bytes())['.text'][1]
    image = Path(sys.argv[2]).read_bytes()
    lookup, check = (LOCAL_PLAYER, PC), (EXCLUDED, PC)
    assert run(image, text, 0, 0) == ([SKIP], [lookup])
    assert run(image, text, 0x1800000000, 0) == ([ENTER], [lookup, check])
    assert run(image, text, 0x1800000000, 1) == ([SKIP], [lookup, check])
    for entry in (PAWN_ID, STATE_ID, WIDGET_ID):
        assert hud_id(image, text, entry, True, False, False, patched=False) == 'unknown'
        assert hud_id(image, text, entry, True, False, False) == 'net id'  # guest on a host
        assert hud_id(image, text, entry, True, True, True) == 'slot'  # local player
        assert hud_id(image, text, entry, False, False, False) == 'net id'  # remote on a client
    controller, local = 0x1800000000, 0x1900000000
    assert not announced(image, text, controller, controller, 0, patched=False)
    assert announced(image, text, controller, controller, 0)  # guest on a host
    assert announced(image, text, 0, 0, 0)  # remote on a client
    assert not announced(image, text, controller, controller, local)  # local player
    assert not announced(image, text, controller, 0, 0)  # AI controller
    solo, host, guest = 0, 2, 3
    assert not fills_quest_lists(image, text, host, patched=False)
    assert fills_quest_lists(image, text, host) and fills_quest_lists(image, text, solo)
    assert not fills_quest_lists(image, text, guest)
    batch, banner = level_receivers(image, text)
    assert batch[0] == BATCH and banner[0] == BANNER and batch[1] == banner[1][:5]
    assert batch[1][0] == 0x7000 and batch[1][1] == 0x8000 and batch[1][3:] == [0x507c4a, 0x3200]
    assert banner[1][5:] == [0x9000, 0x3700]
    for site in ITEM_MESSAGES:
        assert not item_message_sent(image, text, site, PC, controller, 0, patched=False)
        assert item_message_sent(image, text, site, PC, controller, 0)  # guest on a host
        assert not item_message_sent(image, text, site, PC, controller, local)  # local player
        assert not item_message_sent(image, text, site, PC, 0, 0)  # AI pawn
        assert not item_message_sent(image, text, site, 0, 0, 0)  # pawn without a player
    print('PASS: enchanted and purchased messages reach a guest, and not twice the local player')
    for site in ACTOR_MESSAGES:
        assert not actor_message_sent(image, text, site, True, 0, patched=False)
        assert actor_message_sent(image, text, site, True, 0)  # guest on a host
        assert not actor_message_sent(image, text, site, True, local)  # local player
        assert not actor_message_sent(image, text, site, False, 0)  # not a pawn
    print('PASS: level-up and threat messages reach a guest')
    print('PASS: our own level goes to the stats batch first, then to the level-up banner')
    print('PASS: a host fills the quest lists for guests, a guest does not')
    print('PASS: guests are announced as online players, local players and AI are not')
    print('PASS: remote players get their net id in the HUD, local players their slot')
    print('PASS: login listener skips remote guests and keeps the local player check')
