#pragma once
/* From an address of another process to its place in physical memory (AMD64, four levels). */

#include <stddef.h>
#include <stdint.h>

/* Reads 8 bytes of physical memory; 0 when it worked. */
typedef int (*mcd_phys_read)(uint64_t physical, uint64_t *out);

/* `root` is the physical address of the top table. On success *physical is the place of `address`. Only the rest of its
 * 4 KiB page is promised to follow it. Refuses what is not mapped for user programs. */
static inline int mcd_pagewalk(uint64_t root, uint64_t address, mcd_phys_read read, uint64_t *physical)
{
    enum { PRESENT = 1, USER = 4, LARGE = 0x80 };
    const uint64_t frame = UINT64_C(0x000ffffffffff000);
    uint64_t entry = root;
    if (address >> 47) return -1;
    for (int shift = 39;; shift -= 9) {
        if (read((entry & frame) + ((address >> shift) & 511) * 8, &entry) || !(entry & PRESENT) || !(entry & USER)) return -1;
        if (shift == 12 || ((entry & LARGE) && shift <= 30)) {
            uint64_t inside = (UINT64_C(1) << shift) - 1;
            *physical = (entry & frame & ~inside) | (address & inside);
            return 0;
        }
        if (entry & LARGE) return -1;
    }
}

/* How many of `size` bytes from `address` on are in the same 4 KiB page. */
static inline size_t mcd_in_page(uint64_t address, size_t size)
{
    size_t rest = 4096 - (size_t)(address & 4095);
    return size < rest ? size : rest;
}
