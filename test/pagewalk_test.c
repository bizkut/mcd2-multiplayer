/* Page tables in an array that stands for physical memory. */
#include "../src/pagewalk.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

static uint64_t memory[16][512];
static uint64_t no_read = ~UINT64_C(0);
static int phys(uint64_t at, uint64_t *out)
{
    assert(!(at & 7) && at < sizeof(memory) && at != no_read);
    memcpy(out, (char *)memory + at, 8);
    return 0;
}
static int broken(uint64_t at, uint64_t *out) { (void)at; (void)out; return -1; }
int main(void)
{
    const uint64_t at = UINT64_C(0x0000000000930d17), far = UINT64_C(0x00007ffffffff123), high = UINT64_C(1) << 63 | UINT64_C(1) << 58;
    uint64_t out;
    /* 4 KiB pages; flags above bit 51 do not belong to the address. */
    memory[1][0] = 0x2000 | 7; memory[2][0] = 0x3000 | 7; memory[3][4] = 0x4000 | 7; memory[4][0x130] = UINT64_C(0x12345000) | 5 | high;
    assert(!mcd_pagewalk(0x1000, at, phys, &out) && out == 0x12345d17);
    /* 2 MiB and 1 GiB pages */
    memory[3][4] = UINT64_C(0x40000000) | 0x80 | 7 | high;
    assert(!mcd_pagewalk(0x1000, at, phys, &out) && out == 0x40000000 + (at & 0x1fffff));
    memory[2][0] = UINT64_C(0x80000000) | 0x80 | 7;
    assert(!mcd_pagewalk(0x1000, at, phys, &out) && out == 0x80000000 + at);
    /* not mapped, not for programs, kernel addresses, a large flag where there is none, unreadable */
    memory[2][0] = 0x3000 | 6; assert(mcd_pagewalk(0x1000, at, phys, &out));
    memory[2][0] = 0x3000 | 3; assert(mcd_pagewalk(0x1000, at, phys, &out));
    memory[2][0] = 0; assert(mcd_pagewalk(0x1000, at, phys, &out) && mcd_pagewalk(0x1000, far, phys, &out));
    memory[1][0] = 0x2000 | 0x80 | 7; assert(mcd_pagewalk(0x1000, at, phys, &out));
    assert(mcd_pagewalk(0x1000, UINT64_C(0xffff800000000000), phys, &out) && mcd_pagewalk(0x1000, at, broken, &out));
    /* pieces never cross a page */
    assert(mcd_in_page(0x1000, 5120) == 4096 && mcd_in_page(0x1ffe, 8) == 2 && mcd_in_page(0x1ff8, 8) == 8 && mcd_in_page(0x1234, 1) == 1);
    puts("page table checks passed");
    return 0;
}
