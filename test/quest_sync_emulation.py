#!/usr/bin/env python3
"""Run the compiled quest sync against simulated quests, tasks and guest lists."""
from pathlib import Path
import struct
import sys

from unicorn import Uc, UC_ARCH_X86, UC_HOOK_CODE, UC_MODE_64
from unicorn.x86_const import (UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_RAX, UC_X86_REG_RDI,
                               UC_X86_REG_RDX, UC_X86_REG_RIP, UC_X86_REG_RSI, UC_X86_REG_RSP)

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from embed_stubs import sections

RESIZE, COPY_PLAYERS, COPY_TAGS, FREE_TAGS, SAME_TAGS = 0x426840, 0x3b05640, 0x4f3c170, 0x49b910, 0x529c9f0
FIND_TASK, STOP, CURSOR, HEAP, STACK = 0x500000, 0x600000, 0xaf1380c, 0x1000000000, 0x7000000000
QUESTS, TASKS, PER_TICK = 3, 70, 32


def symbol(elf, name):
    offset, = struct.unpack_from('<Q', elf, 0x28)
    size, count = struct.unpack_from('<HH', elf, 0x3a)
    heads = [struct.unpack_from('<IIQQQQIIQQ', elf, offset + i * size) for i in range(count)]
    table = next(h for h in heads if h[1] == 2)
    text = heads[table[6]][4]
    for at in range(table[4], table[4] + table[5], 24):
        label, _, _, _, value, _ = struct.unpack_from('<IBBHQQ', elf, at)
        if elf[text + label:elf.index(b'\0', text + label)].decode() == name:
            return value
    raise SystemExit(f'missing symbol {name}')


class Game:
    def __init__(self, elf):
        self.entry = symbol(elf, 'mcd_host_quest_sync')
        uc = self.uc = Uc(UC_ARCH_X86, UC_MODE_64)
        uc.mem_map(0x400000, 0xab14000)
        uc.mem_map(STACK, 0x10000)
        uc.mem_map(HEAP, 0x200000)
        text, address = sections(elf)['.text'][1], sections(elf)['.text'][0]
        uc.mem_write(address, text)
        self.free, self.calls = HEAP, []
        new = self.new
        self.instance, context, self.world, self.mode, vtable, self.runner, runner_vt = (new(0xb00) for _ in range(7))
        for at, value in ((self.instance + 0x30, context), (context + 0x2c0, self.world), (self.world + 0x38, 1),
                          (self.world + 0x1a8, self.mode), (self.mode, vtable), (vtable + 0x868, 0x5fbf150),
                          (self.mode + 0x488, self.runner), (self.runner, runner_vt), (runner_vt + 0x7f8, FIND_TASK)):
            self.p64(at, value)
        self.quests = [new(0x80) for _ in range(QUESTS)]
        self.tasks = [new(0x80) for _ in range(TASKS)]
        array = new(8 * QUESTS)
        for i, quest in enumerate(self.quests):
            self.p64(array + 8 * i, quest)
        self.p64(self.runner + 0x4c8, array)
        self.p32(self.runner + 0x4d0, QUESTS)
        names = new(8 * TASKS)
        for i in range(TASKS):
            self.p64(names + 8 * i, 0x9000 + i)
        self.p64(self.runner + 0x918, names)
        self.p32(self.runner + 0x920, TASKS)
        self.lists = []
        for offset, count in ((0x4d8, QUESTS), (0x600, TASKS)):
            items = new(0x28 * count)
            self.p64(self.runner + offset + 0x108, items)
            self.p32(self.runner + offset + 0x110, count)
            # Task items are not in name order on the console.
            for i in range(count):
                uc.mem_write(items + 0x28 * i + 0xc, struct.pack('<H', i if offset == 0x4d8 else count - 1 - i))
            self.lists.append((self.runner + offset, items))
        uc.hook_add(UC_HOOK_CODE, self.step)

    def new(self, size):
        at, self.free = self.free, self.free + (size + 15 & ~15)
        return at

    def p32(self, at, value):
        self.uc.mem_write(at, struct.pack('<i', value))

    def p64(self, at, value):
        self.uc.mem_write(at, struct.pack('<Q', value))

    def i32(self, at):
        return struct.unpack('<i', self.uc.mem_read(at, 4))[0]

    def u64(self, at):
        return struct.unpack('<Q', self.uc.mem_read(at, 8))[0]

    def step(self, uc, at, _, __):
        if at == STOP:
            uc.emu_stop()
            return
        if at not in (RESIZE, COPY_PLAYERS, COPY_TAGS, FREE_TAGS, SAME_TAGS, FIND_TASK):
            return
        rsp = uc.reg_read(UC_X86_REG_RSP)
        assert rsp % 16 == 8, 'misaligned native call'
        a, b, c = (uc.reg_read(r) for r in (UC_X86_REG_RDI, UC_X86_REG_RSI, UC_X86_REG_RDX))
        self.calls.append(at)
        result = 0
        if at == RESIZE:
            data, count, room = uc.reg_read(UC_X86_REG_R8), uc.reg_read(UC_X86_REG_R9) & 0xffffffff, self.u64(rsp + 8)
            assert (a & 0xffffffff, b & 0xffffffff) in ((16, 8), (0x28, 8)) and room == data + 12
            self.p64(data, self.new((a & 0xffffffff) * count) if count else 0)
            self.p32(room, count)
        elif at in (COPY_PLAYERS, COPY_TAGS):
            uc.mem_write(a, bytes(uc.mem_read(b, c * (16 if at == COPY_PLAYERS else 0x28))) if c else b'')
        elif at == SAME_TAGS:
            result = int(not c or uc.mem_read(a, c * 0x28) == uc.mem_read(b, c * 0x28))
        elif at == FIND_TASK:
            assert a == self.runner
            result = self.tasks[self.u64(b) - 0x9000]
        uc.reg_write(UC_X86_REG_RAX, result)
        uc.reg_write(UC_X86_REG_RSP, rsp + 8)
        uc.reg_write(UC_X86_REG_RIP, self.u64(rsp))

    def tick(self, count=1):
        self.calls = []
        for _ in range(count):
            self.p64(STACK + 0x8008, STOP)
            self.uc.reg_write(UC_X86_REG_RSP, STACK + 0x8008)
            self.uc.reg_write(UC_X86_REG_RDI, self.instance)
            self.uc.emu_start(self.entry, STOP)
            assert self.uc.reg_read(UC_X86_REG_RSP) == STACK + 0x8010

    def item(self, kind, index):
        """Return (change number, state, array count) of one guest list item."""
        at = self.lists[kind][1] + 0x28 * index
        return self.i32(at + 4), bytes(self.uc.mem_read(at + 0xe, 3)), self.i32(at + 0x20)

    def version(self, kind):
        return self.i32(self.lists[kind][0] + 0x54)

    def set_array(self, owner, offset, data, size):
        at = self.new(len(data)) if data else 0
        if data:
            self.uc.mem_write(at, data)
        self.p64(owner + offset, at)
        self.p32(owner + offset + 8, len(data) // size)
        self.p32(owner + offset + 12, len(data) // size)


if __name__ == '__main__':
    if len(sys.argv) != 2:
        raise SystemExit('usage: quest_sync_emulation.py HOST_STUBS.elf')
    elf = Path(sys.argv[1]).read_bytes()

    game = Game(elf)
    game.tick(3)
    assert game.version(0) == game.version(1) == 0, 'blank lists must not be resent'

    game.uc.mem_write(game.quests[1] + 0x60, b'\3\1\0')
    players = struct.pack('<QB7xQB7x', 0x1111, 3, 0x2222, 2)
    game.set_array(game.quests[1], 0x68, players, 16)
    game.tick()
    assert game.item(0, 1) == (1, b'\3\1\0', 2) and game.version(0) == 1
    assert game.i32(game.lists[0][0] + 0xf8) == -1
    copied = game.u64(game.lists[0][1] + 0x28 + 0x18)
    assert copied != game.u64(game.quests[1] + 0x68) and game.uc.mem_read(copied, 32) == players
    assert game.item(0, 0)[0] == game.item(0, 2)[0] == 0, 'other quests stay unchanged'
    game.tick(4)
    assert game.version(0) == 1, 'an unchanged quest must not be resent'
    game.uc.mem_write(game.u64(game.quests[1] + 0x68) + 24, b'\4')
    game.tick()
    assert game.item(0, 1)[0] == 2, 'a change for one player is sent'
    game.set_array(game.quests[1], 0x68, b'', 16)
    game.tick()
    assert game.item(0, 1) == (3, b'\3\1\0', 0), 'an emptied player list is sent'

    task, index = game.tasks[5], TASKS - 1 - 5
    game.uc.mem_write(task + 0x38, b'\2\1\0')
    game.p32(task + 0x68, 7)
    game.set_array(task, 0x70, bytes(range(0x50)), 0x28)
    game.p32(CURSOR, 0)
    game.tick(2)
    assert game.item(1, index)[0] == 0, 'tasks are spread over ticks'
    game.tick()
    assert game.item(1, index) == (1, b'\2\1\0', 2) and game.version(1) == 1
    assert game.i32(game.lists[1][1] + 0x28 * index + 0x14) == 7
    assert game.calls.count(FREE_TAGS) == 1 and game.calls.count(FIND_TASK) == PER_TICK
    game.tick(6)
    assert game.version(1) == 1, 'an unchanged task must not be resent'

    game.p32(game.lists[0][0] + 0x54, -2)
    game.uc.mem_write(game.quests[0] + 0x60, b'\2')
    game.tick()
    assert game.version(0) == 0, 'the change number skips -1'

    for name in ('solo', 'guest', 'no quests'):
        quiet = Game(elf)
        quiet.p64({'solo': quiet.world + 0x38, 'guest': quiet.world + 0x1a8, 'no quests': quiet.mode + 0x488}[name], 0)
        quiet.uc.mem_write(quiet.quests[0] + 0x60, b'\2')
        quiet.tick()
        assert not quiet.calls and quiet.version(0) == 0, name
    loading = Game(elf)
    loading.p32(loading.runner + 0x4d0, QUESTS - 1)
    loading.uc.mem_write(loading.quests[0] + 0x60, b'\2')
    loading.tick()
    assert not loading.calls and loading.version(0) == 0, 'incomplete lists are left alone'
    loading.p64(loading.instance + 0x30, 0)
    loading.tick()
    print('PASS: changed quests and tasks reach the guest lists once; solo, guest and loading worlds are untouched')
