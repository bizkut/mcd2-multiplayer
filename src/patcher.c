#include "mcd.h"
#include "host_patch.h"

#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#if defined(__PROSPERO__) || defined(MCD_PATCHER_TESTING)
#ifdef __PROSPERO__
#include <sys/param.h>
#include <sys/sysctl.h>
#include <sys/user.h>
#include <unistd.h>
#include <ps5/kernel.h>
#include <ps5/mdbg.h>
#include "pagewalk.h"
#include "transport.h"
#else
/* Unit providers model process memory; no console APIs or SDK headers are
 * needed to exercise the real plan and host-readiness checks on a desktop. */
extern int mdbg_copyout(pid_t, intptr_t, void *, size_t);
extern int mdbg_copyin(pid_t, const void *, intptr_t, size_t);
extern int mcd_patcher_test_processes(void *, size_t *);
extern bool mcd_patcher_test_game_alive(pid_t);
#endif

/* Console memory. Reading works with the SDK call everywhere. Writing with it does not stick on newer
 * firmware (13.60), although it reports success there. Then we write to the physical page. */

/* The SDK call returns 0 and leaves the rest of the buffer untouched when the
 * target has exited or a page is unreadable. Copies run in order, so a last
 * byte that keeps two different fill values was never written. */
static int mcd_mem_read(pid_t pid, intptr_t address, void *out, size_t size)
{
    static const unsigned char fill[2] = {0xa5, 0x5a};
    if (!size) return -1;
    unsigned char *last = (unsigned char *)out + size - 1;
    for (int i = 0; i < 2; ++i) {
        *last = fill[i];
        if (mdbg_copyout(pid, address, out, size)) return -1;
        if (*last != fill[i]) return 0;
    }
    return -1;
}
#ifdef __PROSPERO__
static uint64_t direct_map; /* where the kernel sees physical address 0 */
static enum { UNDECIDED, BY_SDK, BY_PAGE } way; /* found out with the first write, for all later ones */

static int phys_read(uint64_t physical, uint64_t *out)
{
    return kernel_copyout((intptr_t)(direct_map + physical), out, sizeof(*out));
}
/* One piece inside a page. The page must hold what the game sees there. The caller checks the result;
 * the game may use a value up at once. */
static int page_write(pid_t pid, const void *in, intptr_t address, size_t size)
{
    intptr_t process = kernel_get_proc(pid);
    uint64_t space, tables[2], physical;
    unsigned char seen[4096], held[4096];
    bool same = false;
    if (!process || !KERNEL_OFFSET_VMSPACE_VM_PMAP || size > sizeof(seen) ||
        kernel_copyout(process + KERNEL_OFFSET_PROC_P_VMSPACE, &space, sizeof(space)) ||
        /* struct pmap: the top table as the kernel sees it, then its physical address */
        kernel_copyout((intptr_t)space + KERNEL_OFFSET_VMSPACE_VM_PMAP + 0x20, tables, sizeof(tables)) ||
        tables[0] >> 48 != 0xffff || !tables[1] || (tables[1] & 4095) || tables[1] >= tables[0]) return -1;
    direct_map = tables[0] - tables[1];
    if (mcd_pagewalk(tables[1], (uint64_t)address, phys_read, &physical)) return -1;
    for (int i = 0; i < 3 && !same; ++i) /* a live value may change between the two reads */
        same = !mcd_mem_read(pid, address, seen, size) && !kernel_copyout((intptr_t)(direct_map + physical), held, size) &&
               !memcmp(seen, held, size);
    return same && !kernel_copyin(in, (intptr_t)(direct_map + physical), size) ? 0 : -1;
}
#endif
static int mcd_mem_write(pid_t pid, const void *in, intptr_t address, size_t size)
{
#ifdef __PROSPERO__
    const unsigned char *p = in;
    unsigned char seen[4096];
    while (size) {
        size_t n = mcd_in_page((uint64_t)address, size);
        if (way == UNDECIDED) {
            bool sdk = !mdbg_copyin(pid, p, address, n) && !mcd_mem_read(pid, address, seen, n) && !memcmp(seen, p, n);
            if (!sdk && (page_write(pid, p, address, n) || mcd_mem_read(pid, address, seen, n) || memcmp(seen, p, n))) {
                mcd_log("patcher", "this firmware lets us write neither with the SDK nor to the page");
                return -1;
            }
            way = sdk ? BY_SDK : BY_PAGE;
            mcd_log("patcher", "memory writes: %s", sdk ? "sdk" : "page");
        } else if (way == BY_SDK ? mdbg_copyin(pid, p, address, n) : page_write(pid, p, address, n)) return -1;
        p += n; address += (intptr_t)n; size -= n;
    }
    return 0;
#else
    return mdbg_copyin(pid, in, address, size);
#endif
}
#define mdbg_copyout mcd_mem_read
#define mdbg_copyin mcd_mem_write

/* PPSA16064 01.100.100, supplied 5.xx-offline ELF SHA256
 * ee4bf15772d62117cccc340120b8b029c00cbad0ede91385ce8089e217d5f878.
 * Runtime addresses, NOT RVAs. Never replace a build by a guessed offset. */
#define CORE_CODE ((uintptr_t)0x828de60)
#define CORE_CODE_SIZE 2464u
#define CORE_DATA ((uintptr_t)0xaf12400)
#define CORE_DATA_SIZE 5120u
#define NETWORK_BRANCH ((uintptr_t)0x930d17)
#define MAX_PATCHES 192u

typedef struct {
    uintptr_t address;
    size_t size;
    unsigned char *expected, *replacement;
    bool written, verified;
} patch;
static patch patches[MAX_PATCHES];
static size_t patch_count;
static pid_t game_pid = -1;
static pthread_t thread;
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t wake = PTHREAD_COND_INITIALIZER;
static bool running, stopping, applied, rollback_failed, resident, apply_transient;
static bool admission_cached, admission_fault;
static pid_t admission_pid = -1;
static uint32_t admission_issued;
static unsigned coverage_error;
static mcd_host_admission_table admission_last;
static char status_text[192] = "not started";
static unsigned char code[CORE_CODE_SIZE], data[CORE_DATA_SIZE];
static size_t code_size;
static uintptr_t udp_bind_targets[2];
/* AccountLink slot order: start, unlink, linked, linked+signed-in, gamertag,
 * cancel/signout, linkable, then the 514fc10 completion core entry. */
static uintptr_t account_link_targets[8];
static uintptr_t account_link_tick;
static const unsigned char prologue[13] = {
    0x55,0x48,0x89,0xe5,0x41,0x57,0x41,0x56,0x41,0x55,0x41,0x54,0x53
};

static void status_set(const char *message)
{
    snprintf(status_text, sizeof(status_text), "%s", message);
    mcd_log("patcher", "%s", message);
}

static void plan_free(void)
{
    for (size_t i = 0; i < patch_count; ++i) {
        free(patches[i].expected);
        free(patches[i].replacement);
    }
    memset(patches, 0, sizeof(patches));
    patch_count = 0;
    udp_bind_targets[0] = udp_bind_targets[1] = 0;
    admission_cached = admission_fault = false;
    admission_pid = -1;
    admission_issued = 0;
    coverage_error = 0;
    memset(&admission_last, 0, sizeof(admission_last));
}

static int plan_add(uintptr_t address, const void *expected,
                    const void *replacement, size_t size)
{
    if (!size || !expected || !replacement || patch_count == MAX_PATCHES ||
        address + size < address) return -1;
    for (size_t i = 0; i < patch_count; ++i)
        if (address < patches[i].address + patches[i].size &&
            patches[i].address < address + size) return -1;
    patch *p = &patches[patch_count];
    p->expected = malloc(size);
    p->replacement = malloc(size);
    if (!p->expected || !p->replacement) {
        free(p->expected);
        free(p->replacement);
        memset(p, 0, sizeof(*p));
        return -1;
    }
    memcpy(p->expected, expected, size);
    memcpy(p->replacement, replacement, size);
    p->address = address;
    p->size = size;
    ++patch_count;
    return 0;
}

static bool memory_equal(pid_t pid, uintptr_t address, const void *expected, size_t size)
{
    unsigned char block[256];
    const unsigned char *p = expected;
    while (size) {
        size_t n = size < sizeof(block) ? size : sizeof(block);
        if (mdbg_copyout(pid, address, block, n) || memcmp(block, p, n)) return false;
        address += n;
        p += n;
        size -= n;
    }
    return true;
}

static bool build_matches(pid_t pid)
{
    static const unsigned char engine[] = {
        0x55,0x48,0x89,0xe5,0x41,0x57,0x41,0x56,0x41,0x55,0x41,0x54,0x53,0x48,0x81,0xec
    };
    static const unsigned char network[] = {
        0x07,0x85,0xc0,0x74,0x09,0x31,0xc0,0x3a,0x43,0x44,0x75,0x29,0xeb,0x31,0x83,0xbd
    };
    return memory_equal(pid, 0x4ab1120, prologue, sizeof(prologue)) &&
           memory_equal(pid, 0x4c23310, prologue, sizeof(prologue)) &&
           memory_equal(pid, 0x3d748f0, engine, sizeof(engine)) &&
           memory_equal(pid, 0x930d00, network, sizeof(network));
}

enum { PROC_PID_OFFSET = 72, PROC_NAME_OFFSET = 447, PROC_NAME_CAP = 20 };
#ifdef __PROSPERO__
_Static_assert(offsetof(struct kinfo_proc, ki_structsize) == 0, "unreviewed process record prefix");
_Static_assert(offsetof(struct kinfo_proc, ki_pid) == PROC_PID_OFFSET, "unreviewed process pid offset");
_Static_assert(offsetof(struct kinfo_proc, ki_comm) == PROC_NAME_OFFSET, "unreviewed process name offset");
_Static_assert(sizeof(((struct kinfo_proc *)0)->ki_comm) == PROC_NAME_CAP, "unreviewed process name capacity");
#endif
_Static_assert(sizeof(pid_t) == 4, "process record pid must be 32-bit");

typedef struct {
    size_t records, candidates, matches, bad_offset;
    int32_t bad_size;
    bool malformed;
} process_scan;

static int query_processes(void *buffer, size_t *size)
{
#ifdef MCD_PATCHER_TESTING
    return mcd_patcher_test_processes(buffer, size);
#else
    int mib[] = {CTL_KERN, KERN_PROC, KERN_PROC_PROC, 0};
    return sysctl(mib, 4, buffer, size, NULL, 0);
#endif
}

static pid_t scan_processes(const unsigned char *records, size_t size, process_scan *scan)
{
    pid_t found = -1;
    memset(scan, 0, sizeof(*scan));
    size_t offset = 0;
    while (offset < size) {
        int32_t stride = 0;
        size_t remaining = size - offset;
        if (remaining >= sizeof(stride)) memcpy(&stride, records + offset, sizeof(stride));
        if (remaining < sizeof(stride) || stride < PROC_NAME_OFFSET + PROC_NAME_CAP ||
            (size_t)stride > remaining) {
            scan->malformed = true;
            scan->bad_offset = offset;
            scan->bad_size = stride;
            return -1;
        }
        ++scan->records;
        const unsigned char *name = records + offset + PROC_NAME_OFFSET;
        if (!memcmp(name, "eboot.bin", 10) || !memcmp(name, "eboot", 6)) {
            pid_t candidate;
            memcpy(&candidate, records + offset + PROC_PID_OFFSET, sizeof(candidate));
            ++scan->candidates;
            if (candidate > 0 && build_matches(candidate)) {
                ++scan->matches;
                found = candidate;
            }
        }
        /* ki_structsize is the wire stride, not sizeof the SDK's older struct.
         * Native 5.50 and 13.60 currently return 1096, while SDK sizeof is1088.
         * Do not hardcode either size: prefix-compatible extensions are legal. */
        offset += (size_t)stride;
    }
    return scan->matches == 1 ? found : -1;
}

static void waiting_status(const char *message)
{
    if (strcmp(status_text, message)) status_set(message);
}

static pid_t find_game(void)
{
    unsigned char *records;
    size_t allocated = 0, returned;
    char reason[sizeof(status_text)];
    int rc = query_processes(NULL, &allocated);
    if (rc || !allocated) {
        snprintf(reason, sizeof(reason), "game process query unavailable rc=%d errno=%d bytes=%zu; no writes",
                 rc, rc ? errno : 0, allocated);
        waiting_status(reason);
        return -1;
    }
    records = malloc(allocated);
    if (!records) {
        waiting_status("game process query allocation failed; no writes");
        return -1;
    }
    returned = allocated;
    rc = query_processes(records, &returned);
    if (rc || returned > allocated) {
        snprintf(reason, sizeof(reason), "game process fetch failed rc=%d errno=%d allocated=%zu returned=%zu; no writes",
                 rc, rc ? errno : 0, allocated, returned);
        free(records);
        waiting_status(reason);
        return -1;
    }
    process_scan scan;
    pid_t found = scan_processes(records, returned, &scan);
    free(records);
    if (found > 0) return found;
    if (scan.malformed)
        snprintf(reason, sizeof(reason), "game process record unsupported offset=%zu stride=%d bytes=%zu; no writes",
                 scan.bad_offset, scan.bad_size, returned);
    else if (scan.matches > 1)
        snprintf(reason, sizeof(reason), "game process selection ambiguous builds=%zu; no writes", scan.matches);
    else
        snprintf(reason, sizeof(reason), "game process selection pending records=%zu eboot=%zu matching_builds=%zu; no writes",
                 scan.records, scan.candidates, scan.matches);
    waiting_status(reason);
    return -1;
}

/* Tiny x86-64 emitter. Every code address stays inside the approved zero tail.
 * No instruction copied into a trampoline has a RIP-relative operand. */
static int emit(const void *bytes, size_t size)
{
    if (size > sizeof(code) - code_size) return -1;
    memcpy(code + code_size, bytes, size);
    code_size += size;
    return 0;
}
#define EMIT(...) do { const unsigned char b[] = {__VA_ARGS__}; if (emit(b, sizeof(b))) return -1; } while (0)
static int imm64(uint64_t value) { return emit(&value, sizeof(value)); }
static int imm32(uint32_t value) { return emit(&value, sizeof(value)); }
static int short_target(size_t displacement, size_t target)
{
    ptrdiff_t delta = (ptrdiff_t)target - (ptrdiff_t)displacement - 1;
    if (delta < INT8_MIN || delta > INT8_MAX) return -1;
    code[displacement] = (unsigned char)(int8_t)delta;
    return 0;
}
static int near_target(size_t displacement, size_t target)
{
    ptrdiff_t delta = (ptrdiff_t)target - (ptrdiff_t)displacement - 4;
    if (delta < INT32_MIN || delta > INT32_MAX) return -1;
    int32_t d = (int32_t)delta;
    memcpy(code + displacement, &d, 4);
    return 0;
}
static int condition(unsigned char opcode, size_t *displacement)
{
    EMIT(0x0f);
    if (emit(&opcode, 1)) return -1;
    *displacement = code_size;
    EMIT(0x00,0x00,0x00,0x00);
    return 0;
}

static int relative(unsigned char opcode, uintptr_t target)
{
    int64_t delta = (int64_t)target - (int64_t)(CORE_CODE + code_size + 5);
    if (delta < INT32_MIN || delta > INT32_MAX) return -1;
    int32_t d = (int32_t)delta;
    return emit(&opcode, 1) || emit(&d, 4) ? -1 : 0;
}
static int jump_hook(uintptr_t address, const void *expected, size_t size, uintptr_t target)
{
    unsigned char buf[16];
    int64_t delta = (int64_t)target - (int64_t)(address + 5);
    if (size < 5 || size > sizeof(buf) || delta < INT32_MIN || delta > INT32_MAX) return -1;
    memset(buf, 0x90, size);
    buf[0] = 0xe9;
    int32_t d = (int32_t)delta;
    memcpy(buf + 1, &d, 4);
    return plan_add(address, expected, buf, size);
}
static int plt_hook(uintptr_t thunk, uintptr_t slot, uintptr_t target)
{
    unsigned char original[6] = {0xff,0x25};
    int32_t d = (int32_t)(slot - thunk - 6);
    memcpy(original + 2, &d, 4);
    return jump_hook(thunk, original, sizeof(original), target);
}
static int indirect_jump(uintptr_t slot)
{
    EMIT(0xff,0x25);
    int32_t d = (int32_t)(slot - CORE_CODE - code_size - 4);
    return emit(&d, 4);
}

/* URL is rdx for HTTP, rsi for websocket. Accept only our exact authority and
 * slash, not a hostname prefix, another port, HTTPS, or a public XAL endpoint.
 * All argument registers and stack arguments survive the allowed tail call. */
static int url_guard(uintptr_t thunk, uintptr_t slot, uintptr_t prefix, bool websocket)
{
    uintptr_t entry = CORE_CODE + code_size;
    EMIT(0x51,0x50);                         /* push rcx; push rax */
    if (websocket) { EMIT(0x49,0x89,0xf2); } /* r10 = url */
    else { EMIT(0x49,0x89,0xd2); }
    EMIT(0x49,0xbb);
    if (imm64(prefix)) return -1;
    EMIT(0x31,0xc9);                       /* xor ecx,ecx */
    size_t loop = code_size;
    EMIT(0x41,0x8a,0x04,0x0b,0x84,0xc0,0x74,0x00);
    size_t allow_jump = code_size - 1;
    EMIT(0x41,0x38,0x04,0x0a,0x75,0x00);
    size_t reject_jump = code_size - 1;
    EMIT(0x48,0xff,0xc1,0xeb,0x00);
    if (short_target(code_size - 1, loop) || short_target(allow_jump, code_size)) return -1;
    EMIT(0x58,0x59);                       /* restore rax,rcx */
    if (indirect_jump(slot) || short_target(reject_jump, code_size)) return -1;
    EMIT(0x58,0x59,0xb8,0x02,0x00,0x00,0x80,0xc3); /* local error, no send */
    return plt_hook(thunk, slot, entry);
}

/* Both Unreal socket classes bind through virtual+0x20. Only datagrams are
 * isolated; stream sockets tail-call their original method with untouched args.
 * Ordinary gameplay UDP uses libkernel bind, NOT sceNetBind's P2P path. */
static int udp_bind_prepare(void)
{
    static const uintptr_t originals[] = {0xd0c190, 0xd10a00};
    static const uintptr_t slots[] = {0x9413d48, 0x9413e98};
    static const struct { uintptr_t address; unsigned char expected[6]; } helpers[] = {
        {0x8287240, {0xff,0x25,0x7a,0x62,0x65,0x02}}, /* close */
        {0x8287250, {0xff,0x25,0x72,0x62,0x65,0x02}}, /* bind */
        {0x82872d0, {0xff,0x25,0x32,0x62,0x65,0x02}}  /* getsockname */
    };
    for (size_t i = 0; i < sizeof(helpers) / sizeof(helpers[0]); ++i)
        if (plan_add(helpers[i].address, helpers[i].expected, helpers[i].expected, 6)) return -1;
    size_t shared_jumps[2];
    for (size_t i = 0; i < 2; ++i) {
        udp_bind_targets[i] = CORE_CODE + code_size;
        EMIT(0x48,0xb8);
        if (imm64(originals[i])) return -1;
        if (i) { EMIT(0x41,0xba,0x01,0x00,0x00,0x00); }
        else { EMIT(0x45,0x31,0xd2); }
        if (relative(0xe9, 0)) return -1;
        shared_jumps[i] = code_size - 4;
        if (plan_add(slots[i], &originals[i], &udp_bind_targets[i], 8)) return -1;
    }
    size_t shared = code_size;
    if (near_target(shared_jumps[0], shared) || near_target(shared_jumps[1], shared)) return -1;
    EMIT(0x83,0x7f,0x18,0x01,0x74,0x02,0xff,0xe0); /* UDP=1; otherwise jmp original */
    EMIT(0x80,0x7e,0x09,0x02); /* FInternetAddrBSD sockaddr family must be IPv4 */
    size_t wrong_family, p2p, regular;
    if (condition(0x85, &wrong_family)) return -1;
    EMIT(0x45,0x85,0xd2);
    if (condition(0x84, &regular)) return -1;
    EMIT(0x80,0xbf,0x90,0x00,0x00,0x00,0x00); /* Sony P2P is not this LAN transport */
    if (condition(0x85, &p2p) || near_target(regular, code_size)) return -1;
    EMIT(0x53,0x48,0x83,0xec,0x30,0x48,0x89,0xfb,
         0xf3,0x0f,0x6f,0x46,0x08,0xf3,0x0f,0x7f,0x04,0x24, /* copy sockaddr, never mutate caller */
         0xc7,0x44,0x24,0x04,0x7f,0x00,0x00,0x01,
         0x8b,0x7b,0x38,0x48,0x89,0xe6,0xba,0x10,0x00,0x00,0x00);
    if (relative(0xe8, 0x8287250)) return -1;
    EMIT(0x85,0xc0);
    size_t bind_failed, name_failed, bound_family, bound_ip, bound_port, success;
    if (condition(0x85, &bind_failed)) return -1;
    EMIT(0xc7,0x44,0x24,0x20,0x10,0x00,0x00,0x00,
         0x8b,0x7b,0x38,0x48,0x8d,0x74,0x24,0x10,0x48,0x8d,0x54,0x24,0x20);
    if (relative(0xe8, 0x82872d0)) return -1;
    EMIT(0x85,0xc0);
    if (condition(0x85, &name_failed)) return -1;
    EMIT(0x80,0x7c,0x24,0x11,0x02);
    if (condition(0x85, &bound_family)) return -1;
    EMIT(0x81,0x7c,0x24,0x14,0x7f,0x00,0x00,0x01);
    if (condition(0x85, &bound_ip)) return -1;
    EMIT(0x66,0x83,0x7c,0x24,0x12,0x00);
    if (condition(0x84, &bound_port)) return -1;
    EMIT(0xb8,0x01,0x00,0x00,0x00);
    if (relative(0xe9, 0)) return -1;
    success = code_size - 4;
    size_t close_socket = code_size;
    if (near_target(name_failed, close_socket) || near_target(bound_family, close_socket) ||
        near_target(bound_ip, close_socket) || near_target(bound_port, close_socket)) return -1;
    EMIT(0x8b,0x7b,0x38);
    if (relative(0xe8, 0x8287240)) return -1;
    EMIT(0xc7,0x43,0x38,0xff,0xff,0xff,0xff);
    if (near_target(bind_failed, code_size)) return -1;
    EMIT(0x31,0xc0);
    if (near_target(success, code_size)) return -1;
    EMIT(0x48,0x83,0xc4,0x30,0x5b,0xc3);
    if (near_target(wrong_family, code_size) || near_target(p2p, code_size)) return -1;
    EMIT(0x31,0xc0,0xc3);
    return 0;
}

static uint64_t account_base(void)
{
    uint64_t value = UINT64_C(14695981039346656037);
    for (const unsigned char *p = (const unsigned char *)mcd_self.id; *p; ++p)
        value = (value ^ *p) * UINT64_C(1099511628211);
    return value | UINT64_C(0x100000000);
}
static void put64(size_t at, uint64_t value) { memcpy(data + at, &value, 8); }
static void put32(size_t at, uint32_t value) { memcpy(data + at, &value, 4); }
static void wide(size_t at, const char *ascii)
{
    do { data[at] = (unsigned char)*ascii; at += 2; } while (*ascii++);
}

static int local_data_prepare(void)
{
    char base[64], slash[64], ws[64];
    int n = snprintf(base, sizeof(base), "http://127.0.0.1:%d", mcd_cfg.port);
    if (n < 0 || n > 54 || mcd_cfg.port < 1 || mcd_cfg.port > 65535 ||
        !mcd_safe_id(mcd_self.id) || strlen(mcd_self.token) != 64) return -1;
    snprintf(slash, sizeof(slash), "%s/", base);
    snprintf(ws, sizeof(ws), "ws://127.0.0.1:%d/", mcd_cfg.port);
    memcpy(data + 0x100, slash, strlen(slash) + 1);
    memcpy(data + 0x180, ws, strlen(ws) + 1);
    wide(0x200, base);
    wide(0x280, slash);
    wide(0x300, "LAN-local-authorization");
    put64(0x00, CORE_DATA + 0x200);
    put32(0x08, (uint32_t)strlen(base) + 1);
    put32(0x0c, (uint32_t)strlen(base) + 1);
    put64(0x10, CORE_DATA + 0x280);
    put32(0x18, (uint32_t)strlen(slash) + 1);
    put32(0x1c, (uint32_t)strlen(slash) + 1);
    /* sceNpGetOnlineId hook returns 16 fixed bytes; the local display name
     * (PS5 profile name when available, else the persistent LAN name) is
     * copied NUL-padded so shorter names stay terminated. */
    size_t display_len = strlen(mcd_self.name);
    if (!display_len || display_len > 63) return -1;
    memset(data + 0x380, 0, 16);
    memcpy(data + 0x380, mcd_self.name, display_len < 16 ? display_len : 16);
    wide(0x800, mcd_self.name);
    put32(0x4a0 + 0x48, (uint32_t)display_len + 1);
    /* Local account-link adapter state (LAN only; the buffer is zeroed by
     * core_prepare before this call, and offline mode never reaches here).
     * 0x400: wide owner id, exactly mcd_self.id (the durable local identity).
     * 0x4a0 session: +00 active, +08 bound impl, +10 bound LP, +18/+20 pending
     * GUID, +28 generation (dword), +30 Start-slot armed impl, +38 in-progress
     * guard, +40 bound user index (dword), +44 wide owner length incl. NUL. */
    wide(0x400, mcd_self.id);
    put32(0x4a0 + 0x44, (uint32_t)strlen(mcd_self.id) + 1);
    return 0;
}

/* 929877 runs on the game's broker main tick, after the worker classified the
 * physical network. The original setter ONLY exchanges the classifier cache:
 * it never refreshes PlatformServiceConnection's already-initialized map.
 * Forward the actual old/new types to that subsystem's existing weak delegate,
 * not to the unrelated engine-status multicast or a payload-thread UE call. */
static int network_publication_prepare(void)
{
    uintptr_t entry = CORE_CODE + code_size;
    EMIT(0x53,0x41,0x54,0x41,0x55,0x41,0x56,0x41,0x57); /* five saves: call aligned */
    EMIT(0x41,0x89,0xfc,0xb8);
    if (imm32((uint32_t)0xaafb780)) return -1;
    EMIT(0x0f,0xb6,0x18);
    if (relative(0xe8, 0x418c10)) return -1; /* original cache exchange, unchanged */
    EMIT(0x44,0x38,0xe3);
    size_t unchanged, no_entries, bad_count, bad_capacity, no_array;
    if (condition(0x84, &unchanged)) return -1;
    EMIT(0xb8);
    if (imm32((uint32_t)0xab32568)) return -1;
    EMIT(0x4c,0x8b,0x28,0x44,0x8b,0x70,0x08,0x45,0x85,0xf6);
    if (condition(0x8e, &no_entries)) return -1;
    EMIT(0x44,0x3b,0x70,0x0c);
    if (condition(0x87, &bad_count)) return -1;
    EMIT(0x81,0x78,0x0c,0x00,0x10,0x00,0x00); /* cap bounded, never scan arbitrary heap */
    if (condition(0x87, &bad_capacity)) return -1;
    EMIT(0x4d,0x85,0xed);
    if (condition(0x84, &no_array)) return -1;
    size_t loop = code_size, empty, no_delegate, wrong_type, wrong_callback, adjusted;
    EMIT(0x41,0x83,0x7d,0x08,0x00);
    if (condition(0x8e, &empty)) return -1;
    EMIT(0x4d,0x8b,0x7d,0x00,0x4d,0x85,0xff);
    if (condition(0x84, &no_delegate)) return -1;
    EMIT(0x49,0x81,0x3f,0x28,0xb7,0xf5,0x09);
    if (condition(0x85, &wrong_type)) return -1;
    EMIT(0x49,0x81,0x7f,0x20,0x80,0x2d,0x0d,0x05);
    if (condition(0x85, &wrong_callback)) return -1;
    EMIT(0x49,0x83,0x7f,0x28,0x00);
    if (condition(0x85, &adjusted)) return -1;
    EMIT(0x4c,0x89,0xff,0x89,0xde,0x44,0x89,0xe2);
    if (relative(0xe8, 0x50d3f90)) return -1; /* native ExecuteIfSafe owns pin/resolve/release */
    /* Invocation OR weak-scope release may mutate/reclaim the multicast.
     * Never inspect the selected delegate/array again, even on expired=false.
     * A future genuine classifier delta can retry; never invent an event. */
    EMIT(0xe9);
    size_t delivered = code_size;
    EMIT(0x00,0x00,0x00,0x00);
    size_t next = code_size;
    EMIT(0x49,0x83,0xc5,0x10,0x41,0xff,0xce);
    size_t more;
    if (condition(0x85, &more) || near_target(more, loop)) return -1;
    size_t end = code_size;
    if (near_target(unchanged, end) || near_target(no_entries, end) ||
        near_target(bad_count, end) || near_target(bad_capacity, end) ||
        near_target(no_array, end) || near_target(delivered, end) ||
        near_target(empty, next) || near_target(no_delegate, next) ||
        near_target(wrong_type, next) || near_target(wrong_callback, next) ||
        near_target(adjusted, next)) return -1;
    EMIT(0x41,0x5f,0x41,0x5e,0x41,0x5d,0x41,0x5c,0x5b,0xc3);
    static const unsigned char setter[] = {
        0x55,0x48,0x89,0xe5,0x40,0x86,0x3d,0x65,0x2b,0x6e,0x0a,0x5d,0xc3
    };
    static const unsigned char original_call[] = {0xe8,0x94,0xf3,0xae,0xff};
    unsigned char replacement[5] = {0xe8};
    int32_t delta = (int32_t)(entry - 0x92987c);
    memcpy(replacement + 1, &delta, sizeof(delta));
    uint64_t safe_execute = 0x50d3f90;
    return plan_add(0x929877, original_call, replacement, sizeof(replacement)) ||
           plan_add(0x418c10, setter, setter, sizeof(setter)) ||
           plan_add(0x50d2d80, prologue, prologue, sizeof(prologue)) ||
           plan_add(0x50d3f90, prologue, prologue, sizeof(prologue)) ||
           plan_add(0x9f5b790, &safe_execute, &safe_execute, sizeof(safe_execute)) ? -1 : 0;
}

/* Game-local account-link adapter for PPSA16064 01.100.100 (LAN only).
 *
 * The native flow Heroes -> Create New Hero -> Play Online reaches
 * AccountLinkFlowSubsystem impl (vtable 0x9f80de0, interface at impl+0x28,
 * interface vtable 0x9f810e8). Native Start (514fc10) calls the XBL login UI,
 * which legitimately fails locally, yielding EAccountLinkResult 6. Official
 * auth stays denied by the existing guards; this adapter owns only the
 * game-owned AccountLink interface semantics for the owner's stable local
 * identity mcd_self.id. It never manufactures XAL handles/tokens, never
 * writes native XBL profile/global identity state, and never touches the
 * persisted owner id, credentials or heroes.
 *
 * A session binding is recorded only after a normal Start on the game thread
 * verifies the genuine impl class, that the impl LP is the primary LocalPlayer
 * (GI LP array first element) and matches PlayerService P+0x50, and that the
 * LP's own MinecraftAPIPlayerSubsystem (subsystem map LP+0x138, class
 * [0xadc4a88]) reports accepted local API credentials: service S has client
 * vtable 0x9d9e7d0, S+0x1d8 == 1, S+0x278 == 0, and the credential ID FString
 * at S+0xd0 equals mcd_self.id (wide, exact length+content). PlayerService
 * (class [0xae17fc8], map LP+0x138) must point at the same service and LP and
 * select the online implementation vtable 0x9e74bb0. No XBL identity is
 * consulted. Queries re-verify every call, so sign-out/credential loss fails
 * closed. Cancel and unlink clear the session and bump the generation;
 * re-Start may relink.
 *
 * Start is gated at interface slot +0x18 (which arms one completion) and the
 * completion runs at 514fc10, reusing the native delegate construction in
 * 5150a80 verbatim. Following native 514fc10/5152390 ownership, the core
 * generates a GUID with 5f2ae0, clears impl+0x78..0xc3 exactly as native does
 * before copying the delegate, copies the completion delegate into
 * impl+0xb8 via 432aa0, records the session and marks one completion pending
 * ([session+0x38]=1), then returns without dispatching UI actions. The next
 * UGameEngine::Tick entry (0x32f7df0, prologue jump; outside any UI store
 * dispatch pass) sees the pending byte and calls the shared delivery body:
 * it sends exactly one {GUID, result 9} payload through delegate vtable+0x68
 * (which publishes SW_GMR_AccountLink_Completed through the normal native UI
 * action), runs the native phase-table cleanup at impl+0x60 and clears
 * active/pending. The fast path touches no registers; the delivery path
 * preserves the tick argument registers and xmm0. The pending/active guards
 * make reentrant Start a no-op; cancel/unlink clear pending and clean up,
 * deferring cleanup to the delivery body while its reentrancy byte
 * ([session+0x49]) is set. */
#define AL_SES (CORE_DATA + 0x4a0)
#define AL_WIDE (CORE_DATA + 0x400)
#define AL_NAME (CORE_DATA + 0x800)
#define AL_IMPL_VTABLE UINT64_C(0x9f80de0)
static int account_link_prepare(void)
{
    static const uintptr_t slots[7] = {
        0x9f810e8 + 0x18, 0x9f810e8 + 0x20, 0x9f810e8 + 0x28, 0x9f810e8 + 0x30,
        0x9f810e8 + 0x38, 0x9f810e8 + 0x40, 0x9f810e8 + 0x48
    };
    static const uint64_t originals[7] = {
        0x5150bb0, 0x5151010, 0x5151090, 0x51511a0, 0x5151320, 0x51513b0, 0x5151290
    };
    /* Pin every native callee ABI this glue relies on. */
    static const unsigned char pin_432aa0[] = {0x55,0x48,0x89,0xe5,0x41,0x57,0x41,0x56,0x41,0x54,0x53};
    static const unsigned char pin_5f2ae0[] = {0x55,0x48,0x89,0xe5,0x53};
    static const unsigned char pin_3a26c00[] = {
        0x48,0x85,0xf6,0x0f,0x84,0xb1,0x01,0x00,0x00,0x55,0x48,0x89,0xe5
    };
    if (plan_add(0x432aa0, pin_432aa0, pin_432aa0, sizeof(pin_432aa0)) ||
        plan_add(0x5f2ae0, pin_5f2ae0, pin_5f2ae0, sizeof(pin_5f2ae0)) ||
        plan_add(0x3a26c00, pin_3a26c00, pin_3a26c00, sizeof(pin_3a26c00)) ||
        plan_add(0x426840, prologue, prologue, sizeof(prologue))) return -1;
    /* 514fc10 itself is pinned by the jump patch below (expected prologue). */
    static const uint64_t phase_table[3] = {0x40b1c0, 0x5151d10, 0x5151da0};
    if (plan_add(0x9f81450, phase_table, phase_table, sizeof(phase_table))) return -1;

    /* Deferred completion body: delivers {GUID, result 9} through the copied
     * delegate, runs the native phase-table cleanup and clears active state.
     * Called from the engine tick hook once the Start call stack has unwound,
     * matching the native weak-lambda completion timing. Saved registers:
     * rbx,r12..r15. */
    size_t deliver_at = code_size;
    EMIT(0x53,0x41,0x54,0x41,0x55,0x41,0x56,0x41,0x57); /* push rbx,r12..r15: aligned */
    EMIT(0xbf);
    if (imm32((uint32_t)AL_SES)) return -1;              /* edi = AL_SES */
    EMIT(0x48,0x8b,0x5f,0x08);                           /* rbx = impl */
    EMIT(0xc6,0x47,0x49,0x01);                           /* delivering = 1 */
    EMIT(0x48,0xc7,0x47,0x38,0x00,0x00,0x00,0x00);       /* pending = 0 */
    EMIT(0x48,0x83,0xec,0x20);                           /* stack payload */
    EMIT(0x48,0x8b,0x43,0x60,
         0x48,0x89,0x04,0x24,
         0x48,0x8b,0x43,0x68,
         0x48,0x89,0x44,0x24,0x08,
         0xc7,0x44,0x24,0x10,0x09,0x00,0x00,0x00,
         0x83,0xbb,0xc0,0x00,0x00,0x00,0x00);           /* delegate count */
    size_t dl_skip;
    if (condition(0x84, &dl_skip)) return -1;
    EMIT(0x48,0x8b,0xbb,0xb8,0x00,0x00,0x00,
         0x48,0x85,0xff);
    size_t dl_skip2;
    if (condition(0x84, &dl_skip2)) return -1;
    EMIT(0x48,0x89,0xe6,
         0x48,0x8b,0x07,
         0xff,0x90,0x68,0x00,0x00,0x00);
    size_t dl_delivered = code_size;
    if (near_target(dl_skip, dl_delivered) || near_target(dl_skip2, dl_delivered)) return -1;
    EMIT(0x0f,0xb6,0x83,0xc8,0x00,0x00,0x00,
         0xb9);
    if (imm32((uint32_t)0x9f81450)) return -1;
    EMIT(0x48,0x8d,0x7b,0x60,
         0xff,0x14,0xc1,
         0xc6,0x83,0xc8,0x00,0x00,0x00,0x00,
         0xbf);
    if (imm32((uint32_t)AL_SES)) return -1;
    EMIT(0xc6,0x47,0x49,0x00,                           /* delivering = 0 */
         0x48,0x83,0xc4,0x20,
         0x41,0x5f,0x41,0x5e,0x41,0x5d,0x41,0x5c,0x5b,0xc3);

    /* Game-thread trigger: UGameEngine::Tick (0x32f7df0, prologue
     * 55 48 89 e5 41 57). A pending completion armed during the previous frame
     * is delivered here, at engine tick entry outside any UI store dispatch
     * pass, then the overwritten prologue is replayed. The fast path uses
     * absolute memory addressing and touches no registers; the slow path
     * preserves the tick argument registers and xmm0 across deliver_at. */
    size_t tick_at = code_size;
    account_link_tick = CORE_CODE + tick_at;
    EMIT(0x80,0x3c,0x25);                      /* cmp byte [disp32], 1 */
    if (imm32((uint32_t)(AL_SES + 0x38))) return -1;
    EMIT(0x01,0x75,0x00);                      /* jne rel8 skip */
    size_t tick_skip = code_size - 1;
    EMIT(0x57,0x56,0x52,0x51,0x41,0x50,0x41,0x51); /* push rdi,rsi,rdx,rcx,r8,r9 */
    EMIT(0x48,0x83,0xec,0x18);                 /* align call + xmm0 slot */
    EMIT(0x0f,0x11,0x04,0x24);                 /* movups [rsp],xmm0 */
    if (relative(0xe8, CORE_CODE + deliver_at)) return -1;
    EMIT(0x0f,0x10,0x04,0x24,                  /* movups xmm0,[rsp] */
         0x48,0x83,0xc4,0x18,
         0x41,0x59,0x41,0x58,0x59,0x5a,0x5e,0x5f); /* pop r9,r8,rcx,rdx,rsi,rdi */
    if (short_target(tick_skip, code_size)) return -1;
    EMIT(0x55,0x48,0x89,0xe5,0x41,0x57);       /* push rbp; mov rbp,rsp; push r15 */
    if (relative(0xe9, 0x32f7df6)) return -1;
    static const unsigned char tick_prologue[6] = {0x55,0x48,0x89,0xe5,0x41,0x57};
    if (jump_hook(0x32f7df0, tick_prologue, sizeof(tick_prologue),
                  CORE_CODE + tick_at)) return -1;

    /* Shared verify(iface): eax 1 = genuine impl, primary LP, accepted local
     * API credentials matching the owner wide id, and online profile
     * implementation; 0 = genuine class but any condition unmet (fail
     * closed); 2 = foreign instance (caller tails the original native
     * function). Caller-saved registers are scratch; rbx/r12/r13 preserved. */
    size_t verify_at = code_size;
    EMIT(0x53,0x41,0x54,0x41,0x55,             /* push rbx,r12,r13: call aligned */
         0x48,0x89,0xfb,                    /* rbx = iface */
         0x48,0x83,0xeb,0x28,               /* rbx = impl */
         0x48,0x81,0x3b);                   /* cmp qword [rbx], imm32 */
    if (imm32((uint32_t)AL_IMPL_VTABLE)) return -1;
    size_t v_foreign;
    if (condition(0x85, &v_foreign)) return -1;
    EMIT(0x48,0x8b,0x5b,0x50,                /* rbx = LP at impl+0x50 */
         0x48,0x85,0xdb);                    /* test rbx,rbx */
    size_t v_fail[32], v_fail_count = 0;
#define VFAIL(op) do { \
        if (v_fail_count >= sizeof(v_fail) / sizeof(v_fail[0]) || \
            condition((op), &v_fail[v_fail_count++])) return -1; \
    } while (0)
    VFAIL(0x84);
    EMIT(0x48,0x8b,0x04,0x25);               /* rax = [GEngine] */
    if (imm32((uint32_t)0xad7aec8)) return -1;
    EMIT(0x48,0x85,0xc0);
    VFAIL(0x84);
    EMIT(0x48,0x8b,0x80,0x48,0x12,0x00,0x00,  /* rax = GameInstance at +0x1248 */
         0x48,0x85,0xc0);
    VFAIL(0x84);
    EMIT(0x48,0x8b,0x48,0x38,                /* rcx = LP array data */
         0x48,0x85,0xc9);                    /* test rcx,rcx */
    VFAIL(0x84);
    EMIT(0x83,0x78,0x40,0x01);               /* cmp dword [rax+0x40],1 */
    VFAIL(0x8c);                             /* jl: no primary LP */
    EMIT(0x48,0x8b,0x01,                     /* rax = primary LP */
         0x48,0x39,0xd8);                    /* cmp rax,rbx */
    VFAIL(0x85);
    /* MinecraftAPIPlayerSubsystem via LP subsystem map LP+0x138. */
    EMIT(0x48,0x8d,0xbb,0x38,0x01,0x00,0x00, /* rdi = LP+0x138 */
         0x48,0x8b,0x34,0x25);               /* rsi = [0xadc4a88] UClass */
    if (imm32((uint32_t)0xadc4a88)) return -1;
    EMIT(0x48,0x85,0xf6);
    VFAIL(0x84);
    if (relative(0xe8, 0x3a26c00)) return -1; /* native subsystem lookup */
    EMIT(0x48,0x85,0xc0);
    VFAIL(0x84);
    EMIT(0x48,0x81,0x38);                    /* cmp qword [rax], API instance vt */
    if (imm32((uint32_t)0x9d9dc90)) return -1;
    VFAIL(0x85);
    EMIT(0x4c,0x8b,0x60,0x30,                /* r12 = service S at +0x30 */
         0x4d,0x85,0xe4);                    /* test r12,r12 */
    VFAIL(0x84);
    EMIT(0x49,0x81,0x3c,0x24);               /* cmp qword [r12], client service vt */
    if (imm32((uint32_t)0x9d9e7d0)) return -1;
    VFAIL(0x85);
    EMIT(0x41,0x80,0xbc,0x24,0xd8,0x01,0x00,0x00,0x01); /* [r12+0x1d8] == 1 */
    VFAIL(0x85);
    EMIT(0x41,0x80,0xbc,0x24,0x78,0x02,0x00,0x00,0x00); /* pending [r12+0x278] == 0 */
    VFAIL(0x85);
    /* Credential ID FString (data +0xd0, Num +0xd8) equals owner wide id. */
    EMIT(0x41,0x8b,0x8c,0x24,0xd8,0x00,0x00,0x00); /* ecx = credential Num */
    EMIT(0xb8);
    if (imm32((uint32_t)AL_SES)) return -1;
    EMIT(0x8b,0x40,0x44,                     /* eax = owner length incl NUL */
         0x39,0xc1);                         /* cmp ecx,eax */
    VFAIL(0x85);
    EMIT(0x85,0xc9);                         /* test ecx,ecx */
    VFAIL(0x84);
    EMIT(0x49,0x8b,0xb4,0x24,0xd0,0x00,0x00,0x00); /* rsi = credential ID data */
    EMIT(0x48,0x85,0xf6);
    VFAIL(0x84);
    EMIT(0xbf);
    if (imm32((uint32_t)AL_WIDE)) return -1;
    EMIT(0xfc,                               /* cld */
         0xf3,0x66,0xa7);                    /* repe cmpsw */
    VFAIL(0x85);
    /* PlayerService subsystem: same service, same LP, online implementation. */
    EMIT(0x48,0x8d,0xbb,0x38,0x01,0x00,0x00, /* rdi = LP+0x138 */
         0x48,0x8b,0x34,0x25);               /* rsi = [0xae17fc8] UClass */
    if (imm32((uint32_t)0xae17fc8)) return -1;
    EMIT(0x48,0x85,0xf6);
    VFAIL(0x84);
    if (relative(0xe8, 0x3a26c00)) return -1;
    EMIT(0x48,0x85,0xc0);
    VFAIL(0x84);
    EMIT(0x48,0x81,0x38);                    /* cmp qword [rax], PSS instance vt */
    if (imm32((uint32_t)0x9e75360)) return -1;
    VFAIL(0x85);
    EMIT(0x48,0x8b,0x40,0x30,                /* rax = PlayerService P */
         0x48,0x85,0xc0);
    VFAIL(0x84);
    EMIT(0x4c,0x39,0x60,0x28);               /* cmp [rax+0x28],r12 same service */
    VFAIL(0x85);
    EMIT(0x48,0x39,0x58,0x50);               /* cmp [rax+0x50],rbx same LP */
    VFAIL(0x85);
    EMIT(0x48,0x8b,0x40,0x48,                /* rax = selected implementation */
         0x48,0x85,0xc0);
    VFAIL(0x84);
    EMIT(0x48,0x81,0x38);                    /* cmp qword [rax], online impl vt */
    if (imm32((uint32_t)0x9e74bb0)) return -1;
    VFAIL(0x85);
    EMIT(0xb8,0x01,0x00,0x00,0x00);          /* eax = 1 */
    if (relative(0xe9, 0)) return -1;
    size_t v_to_epi = code_size - 4;
    size_t v_fail_at = code_size;
    EMIT(0x31,0xc0);                         /* eax = 0 */
    if (relative(0xe9, 0)) return -1;
    size_t v_fail_to_epi = code_size - 4;
    size_t v_foreign_at = code_size;
    EMIT(0xb8,0x02,0x00,0x00,0x00);          /* eax = 2 */
    size_t v_epi_at = code_size;
    EMIT(0x41,0x5d,0x41,0x5c,0x5b,0xc3);     /* pop r13,r12,rbx; ret */
    if (near_target(v_foreign, v_foreign_at) ||
        near_target(v_to_epi, v_epi_at) || near_target(v_fail_to_epi, v_epi_at)) return -1;
    for (size_t i = 0; i < v_fail_count; ++i)
        if (near_target(v_fail[i], v_fail_at)) return -1;
#undef VFAIL

    /* Shared bound(iface): eax = 1 iff the session is bound to this impl+LP.
     * No calls; clobbers rax,rcx only. */
    size_t bound_at = code_size;
    EMIT(0xb9);
    if (imm32((uint32_t)AL_SES)) return -1;
    EMIT(0x48,0x83,0x39,0x00);               /* cmp qword [rcx],0 (session active) */
    size_t bound_no1, bound_no2, bound_no3;
    if (condition(0x84, &bound_no1)) return -1;
    EMIT(0x48,0x89,0xf8,0x48,0x83,0xe8,0x28,  /* rax = impl */
         0x48,0x39,0x41,0x08);               /* cmp [rcx+8],rax (bound impl) */
    if (condition(0x85, &bound_no2)) return -1;
    EMIT(0x48,0x8b,0x47,0x28,                /* rax = LP at iface+0x28 */
         0x48,0x39,0x41,0x10);               /* cmp [rcx+0x10],rax (bound LP) */
    if (condition(0x85, &bound_no3)) return -1;
    EMIT(0xb8,0x01,0x00,0x00,0x00,0xc3);     /* eax = 1; ret */
    size_t bound_no_at = code_size;
    if (near_target(bound_no1, bound_no_at) || near_target(bound_no2, bound_no_at) ||
        near_target(bound_no3, bound_no_at)) return -1;
    EMIT(0x31,0xc0,0xc3);                    /* eax = 0; ret */
    (void)verify_at; (void)bound_at;

    size_t unlink_jumps[2], query_jumps[2];
    size_t unlink_jump_count = 0, query_jump_count = 0;
    for (size_t slot = 0; slot < 7; ++slot) {
        account_link_targets[slot] = CORE_CODE + code_size;
        uintptr_t original = (uintptr_t)originals[slot];
        if (slot == 4) { /* gamertag: rdi = out FString*, rsi = iface */
            EMIT(0x53,0x41,0x54,0x41,0x55,    /* push rbx,r12,r13 */
                 0x48,0x89,0xfb,              /* rbx = out */
                 0x49,0x89,0xf4,              /* r12 = iface */
                 0x4c,0x89,0xe7);             /* rdi = iface */
            if (relative(0xe8, CORE_CODE + verify_at)) return -1;
            EMIT(0x83,0xf8,0x02);             /* cmp eax,2 (foreign) */
            size_t gt_tail1;
            if (condition(0x84, &gt_tail1)) return -1;
            EMIT(0x85,0xc0);                  /* test eax,eax */
            size_t gt_empty;
            if (condition(0x84, &gt_empty)) return -1;
            EMIT(0x4c,0x89,0xe7);             /* rdi = iface */
            if (relative(0xe8, CORE_CODE + bound_at)) return -1;
            EMIT(0x85,0xc0);
            size_t gt_empty2;
            if (condition(0x84, &gt_empty2)) return -1;
            EMIT(0x48,0x83,0xec,0x20,         /* sub rsp,0x20 (still call-aligned) */
                 0x48,0xc7,0x44,0x24,0x10,0x00,0x00,0x00,0x00,
                 0x48,0xc7,0x44,0x24,0x18,0x00,0x00,0x00,0x00,
                 0xb9);
            if (imm32((uint32_t)AL_SES)) return -1;
            EMIT(0x44,0x8b,0x69,0x48,         /* r13d = wide display-name length */
                 0xbf,0x02,0x00,0x00,0x00,    /* edi = 2 (wide element) */
                 0xbe,0x02,0x00,0x00,0x00,    /* esi = 2 */
                 0x44,0x89,0xea,              /* edx = length */
                 0x31,0xc9,                   /* ecx = 0 */
                 0x4c,0x8d,0x44,0x24,0x10,    /* r8 = &out */
                 0x45,0x89,0xe9,              /* r9d = length */
                 0x48,0x8d,0x44,0x24,0x1c,    /* rax = &out.capacity */
                 0x48,0x89,0x04,0x24);        /* [rsp] = 7th argument */
            if (relative(0xe8, 0x426840)) return -1;
            EMIT(0x48,0x8b,0x44,0x24,0x10,    /* rax = allocated buffer */
                 0x48,0x85,0xc0);
            size_t gt_allocfail;
            if (condition(0x84, &gt_allocfail)) return -1;
            EMIT(0x48,0x89,0xc7,0xbe);        /* rdi = buffer; esi = wide display name */
            if (imm32((uint32_t)AL_NAME)) return -1;
            EMIT(0x44,0x89,0xe9,              /* ecx = length */
                 0xfc,                        /* cld */
                 0x85,0xc9);                  /* test ecx,ecx */
            {
                size_t gt_copy_done, gt_copy_jne;
                if (condition(0x84, &gt_copy_done)) return -1;
                size_t gt_copy_loop = code_size;
                EMIT(0x66,0xa5,                /* movsw */
                     0xff,0xc9);              /* dec ecx */
                if (condition(0x85, &gt_copy_jne) || near_target(gt_copy_jne, gt_copy_loop) ||
                    near_target(gt_copy_done, code_size)) return -1;
            }
            size_t gt_store = code_size;
            if (near_target(gt_allocfail, gt_store)) return -1;
            EMIT(0x48,0x8b,0x44,0x24,0x10,
                 0x48,0x89,0x03,              /* [rbx] = buffer */
                 0x44,0x89,0x6b,0x08,         /* [rbx+8] = length */
                 0x8b,0x44,0x24,0x1c,
                 0x89,0x43,0x0c,              /* [rbx+12] = capacity */
                 0x48,0x83,0xc4,0x20,
                 0x48,0x89,0xd8,              /* rax = out */
                 0x41,0x5d,0x41,0x5c,0x5b,0xc3);
            size_t gt_empty_at = code_size;
            if (near_target(gt_empty, gt_empty_at) ||
                near_target(gt_empty2, gt_empty_at)) return -1;
            EMIT(0x48,0xc7,0x03,0x00,0x00,0x00,0x00,
                 0xc7,0x43,0x08,0x00,0x00,0x00,0x00,
                 0xc7,0x43,0x0c,0x00,0x00,0x00,0x00,
                 0x48,0x89,0xd8,0x41,0x5d,0x41,0x5c,0x5b,0xc3);
            size_t gt_tail_at = code_size;
            if (near_target(gt_tail1, gt_tail_at)) return -1;
            EMIT(0x48,0x89,0xdf,              /* rdi = out */
                 0x4c,0x89,0xe6,              /* rsi = iface */
                 0x41,0x5d,0x41,0x5c,0x5b);   /* pop r13,r12,rbx */
            if (relative(0xe9, original)) return -1;
            continue;
        }
        if (slot == 1 || slot == 5) { /* unlink / cancel-signout: shared */
            /* Small stub supplies the slot's native fallback in r10; the
             * shared handler owns local clear semantics and tails that
             * original when this impl+LP is not the bound session. */
            if (unlink_jump_count >= 2) return -1;
            uint32_t fallback = (uint32_t)original;
            EMIT(0x41,0xba);                   /* r10d = native original */
            if (emit(&fallback, sizeof(fallback))) return -1;
            if (relative(0xe9, 0)) return -1;
            unlink_jumps[unlink_jump_count++] = code_size - 4;
            continue;
        }
        if (slot == 0) { /* Start: arm one local completion, then native builds the delegate */
            EMIT(0x53,0x48,0x89,0xfb);         /* push rbx; rbx = iface */
            if (relative(0xe8, CORE_CODE + verify_at)) return -1;
            EMIT(0x83,0xf8,0x01);              /* cmp eax,1 */
            size_t st_tail;
            if (condition(0x85, &st_tail)) return -1;
            EMIT(0xb9);
            if (imm32((uint32_t)AL_SES)) return -1; /* ecx = AL_SES */
            EMIT(0x48,0x8d,0x43,0xd8,          /* rax = impl */
                 0x48,0x89,0x41,0x30,          /* armed = impl */
                 0x48,0x89,0xdf);              /* rdi = iface */
            if (relative(0xe8, original)) return -1; /* call native Start body */
            EMIT(0x5b,0xc3);                   /* pop rbx; ret */
            size_t st_tail_at = code_size;
            if (near_target(st_tail, st_tail_at)) return -1;
            EMIT(0x48,0x89,0xdf,0x5b);         /* rdi = iface; pop rbx */
            if (relative(0xe9, original)) return -1;
            continue;
        }
        if (slot == 2 || slot == 3) { /* linked / linked+signed-in: shared */
            if (query_jump_count >= 2) return -1;
            uint32_t fallback = (uint32_t)original;
            EMIT(0x41,0xba);                   /* r10d = native original */
            if (emit(&fallback, sizeof(fallback))) return -1;
            if (relative(0xe9, 0)) return -1;
            query_jumps[query_jump_count++] = code_size - 4;
            continue;
        }
        /* slot 6 linkable: bool(iface) */
        EMIT(0x53,0x41,0x54,0x41,0x55,         /* push rbx,r12,r13 */
             0x48,0x89,0xfb);                 /* rbx = iface */
        if (relative(0xe8, CORE_CODE + verify_at)) return -1;
        EMIT(0x83,0xf8,0x02);                  /* cmp eax,2 (foreign) */
        size_t lk_tail;
        if (condition(0x84, &lk_tail)) return -1;
        EMIT(0x85,0xc0);                       /* test eax,eax (genuine fail) */
        size_t lk_zero;
        if (condition(0x84, &lk_zero)) return -1;
        EMIT(0x48,0x89,0xdf);
        if (relative(0xe8, CORE_CODE + bound_at)) return -1;
        EMIT(0x83,0xf0,0x01,                   /* eax = !bound */
             0x41,0x5d,0x41,0x5c,0x5b,0xc3);
        size_t lk_zero_at = code_size;
        if (near_target(lk_zero, lk_zero_at)) return -1;
        EMIT(0x31,0xc0,0x41,0x5d,0x41,0x5c,0x5b,0xc3);
        size_t lk_tail_at = code_size;
        if (near_target(lk_tail, lk_tail_at)) return -1;
        EMIT(0x48,0x89,0xdf,0x41,0x5d,0x41,0x5c,0x5b);
        if (relative(0xe9, original)) return -1;
    }
    if (unlink_jump_count != 2 || query_jump_count != 2) return -1;

    /* Shared unlink/cancel-signout handler. Local semantics only when this
     * impl+LP owns the session: clear binding, bump generation, disarm, and
     * mirror native active-context cleanup (phase table) unless a Start
     * completion is in flight (that core owns cleanup). Never sign out the
     * local identity. r10 holds the slot's native fallback. */
    size_t shared_unlink_at = code_size;
    if (near_target(unlink_jumps[0], shared_unlink_at) ||
        near_target(unlink_jumps[1], shared_unlink_at)) return -1;
    EMIT(0x41,0x52,0x53,0x41,0x54);        /* push r10,rbx,r12: call aligned */
    EMIT(0x48,0x89,0xfb);                  /* rbx = iface */
    if (relative(0xe8, CORE_CODE + bound_at)) return -1;
    EMIT(0x85,0xc0);
    size_t cl_tail;
    if (condition(0x84, &cl_tail)) return -1;
    EMIT(0xb9);
    if (imm32((uint32_t)AL_SES)) return -1;
    EMIT(0x48,0xc7,0x01,0x00,0x00,0x00,0x00,
         0x48,0xc7,0x41,0x08,0x00,0x00,0x00,0x00,
         0x48,0xc7,0x41,0x10,0x00,0x00,0x00,0x00,
         0x48,0xc7,0x41,0x18,0x00,0x00,0x00,0x00,
         0x48,0xc7,0x41,0x20,0x00,0x00,0x00,0x00,
         0xff,0x41,0x28,                  /* generation++ */
         0x48,0x89,0xd8,0x48,0x83,0xe8,0x28,
         0x48,0x39,0x41,0x30);            /* cmp [rcx+0x30],rax (armed) */
    size_t cl_keep_armed;
    if (condition(0x85, &cl_keep_armed)) return -1;
    EMIT(0x48,0xc7,0x41,0x30,0x00,0x00,0x00,0x00);
    size_t cl_cleanup = code_size;
    if (near_target(cl_keep_armed, cl_cleanup)) return -1;
    EMIT(0x80,0x79,0x49,0x00);             /* cmp byte [rcx+0x49],0 (delivering) */
    size_t cl_done;
    if (condition(0x85, &cl_done)) return -1;
    EMIT(0x48,0xc7,0x41,0x38,0x00,0x00,0x00,0x00); /* pending = 0 (cancel) */
    EMIT(0x0f,0xb6,0x83,0xa0,0x00,0x00,0x00, /* movzx eax,byte iface+0xa0 */
         0x84,0xc0);                        /* test al,al */
    size_t cl_done2;
    if (condition(0x84, &cl_done2)) return -1;
    EMIT(0xb9);
    if (imm32((uint32_t)0x9f81450)) return -1;
    EMIT(0x48,0x89,0xdf,0x48,0x83,0xc7,0x38, /* rdi = iface+0x38 = impl+0x60 */
         0xff,0x14,0xc1,                  /* call [rcx+rax*8] */
         0xc6,0x83,0xa0,0x00,0x00,0x00,0x00); /* iface+0xa0 = 0 */
    size_t cl_end = code_size;
    if (near_target(cl_done, cl_end) || near_target(cl_done2, cl_end)) return -1;
    EMIT(0x41,0x5c,0x5b,0x41,0x5a,0xc3);   /* pop r12,rbx,r10; ret */
    size_t cl_tail_at = code_size;
    if (near_target(cl_tail, cl_tail_at)) return -1;
    EMIT(0x48,0x89,0xdf,0x41,0x5c,0x5b,0x41,0x5a,0x41,0xff,0xe2);
        /* rdi = iface; pop r12,rbx,r10; jmp r10 (native original) */

    /* Shared linked / linked+signed-in handler: genuine and bound returns 1,
     * genuine but invalid/unbound returns 0, foreign instance tails native. */
    size_t shared_query_at = code_size;
    if (near_target(query_jumps[0], shared_query_at) ||
        near_target(query_jumps[1], shared_query_at)) return -1;
    EMIT(0x41,0x52,0x53,0x41,0x54);        /* push r10,rbx,r12: call aligned */
    EMIT(0x48,0x89,0xfb);                  /* rbx = iface */
    if (relative(0xe8, CORE_CODE + verify_at)) return -1;
    EMIT(0x83,0xf8,0x02);                  /* foreign */
    size_t q_tail;
    if (condition(0x84, &q_tail)) return -1;
    EMIT(0x85,0xc0);                       /* genuine fail */
    size_t q_zero;
    if (condition(0x84, &q_zero)) return -1;
    EMIT(0x48,0x89,0xdf);
    if (relative(0xe8, CORE_CODE + bound_at)) return -1;
    size_t q_ret = code_size;
    EMIT(0x41,0x5c,0x5b,0x41,0x5a,0xc3);   /* pop r12,rbx,r10; ret (eax = bound) */
    size_t q_zero_at = code_size;
    if (near_target(q_zero, q_zero_at)) return -1;
    EMIT(0x31,0xc0);                       /* eax = 0 */
    if (relative(0xe9, CORE_CODE + q_ret)) return -1;
    size_t q_tail_at = code_size;
    if (near_target(q_tail, q_tail_at)) return -1;
    EMIT(0x48,0x89,0xdf,0x41,0x5c,0x5b,0x41,0x5a,0x41,0xff,0xe2);
        /* rdi = iface; pop r12,rbx,r10; jmp r10 (native original) */

    /* Completion core at 514fc10(impl, delegatePair*). Armed by the Start
     * slot gate; otherwise its prologue trampoline runs the native body. */
    account_link_targets[7] = CORE_CODE + code_size;
    EMIT(0x53,0x41,0x54,0x41,0x55,0x41,0x56,0x41,0x57, /* push rbx,r12,r13,r14,r15 */
         0x48,0x89,0xfb,                    /* rbx = impl */
         0x49,0x89,0xf4);                   /* r12 = delegate pair */
    EMIT(0xb9);
    if (imm32((uint32_t)AL_SES)) return -1;
    EMIT(0x48,0x8b,0x41,0x30,                /* rax = armed impl */
         0x48,0xc7,0x41,0x30,0x00,0x00,0x00,0x00, /* armed consumed */
         0x48,0x83,0x79,0x38,0x00);           /* cmp in-progress,0 */
    size_t core_done;
    if (condition(0x85, &core_done)) return -1; /* in-progress: no duplicate completion */
    EMIT(0x80,0xbb,0xc8,0x00,0x00,0x00,0x00); /* cmp byte [rbx+0xc8] (active),0 */
    size_t core_done2;
    if (condition(0x85, &core_done2)) return -1; /* already active: no duplicate */
    EMIT(0x48,0x39,0xd8);                    /* cmp rax,rbx (armed == impl) */
    size_t core_tramp;
    if (condition(0x85, &core_tramp)) return -1;
    EMIT(0x48,0x8d,0x7b,0x28);               /* rdi = iface */
    if (relative(0xe8, CORE_CODE + verify_at)) return -1;
    EMIT(0x83,0xf8,0x01);                    /* cmp eax,1 */
    size_t core_tramp2;
    if (condition(0x85, &core_tramp2)) return -1;
    if (relative(0xe8, 0x5f2ae0)) return -1; /* fresh GUID in rax:rdx */
    EMIT(0x48,0x89,0x43,0x60,                /* impl GUID low */
         0x48,0x89,0x53,0x68,                /* impl GUID high */
         0x48,0x8d,0x7b,0x78,                /* rdi = impl+0x78 */
         0xb9,0x13,0x00,0x00,0x00,           /* 19 dwords: reset 0x78..0xc3 */
         0x31,0xc0,0xfc,0xf3,0xab,           /* eax=0; cld; rep stosd */
         0x48,0x89,0xdf,                     /* rdi = impl */
         0x48,0x81,0xc7,0xb8,0x00,0x00,0x00,  /* rdi = impl+0xb8 (delegate pair) */
         0x4c,0x89,0xe6);                    /* rsi = source pair */
    if (relative(0xe8, 0x432aa0)) return -1; /* native delegate copy */
    EMIT(0xb9);
    if (imm32((uint32_t)AL_SES)) return -1;
    EMIT(0x48,0xc7,0x01,0x01,0x00,0x00,0x00,  /* session active = 1 */
         0x48,0x89,0x59,0x08,                /* bound impl */
         0x48,0x8b,0x43,0x50,                /* rax = LP */
         0x48,0x89,0x41,0x10,                /* bound LP */
         0x8b,0x90,0x00,0x01,0x00,0x00,       /* edx = LP user index */
         0x89,0x51,0x40,                     /* bound user index */
         0x48,0x8b,0x43,0x60,
         0x48,0x89,0x41,0x18,                /* pending GUID low */
         0x48,0x8b,0x43,0x68,
         0x48,0x89,0x41,0x20,                /* pending GUID high */
         0xff,0x41,0x28,                     /* generation++ */
         0xc6,0x43,0x70,0x01,                /* phase = 1 (LoggingInToXbl) */
         0xc6,0x83,0xc8,0x00,0x00,0x00,0x01,  /* active = 1 */
         0xc6,0x41,0x38,0x01);               /* pending = 1; delivered on next interface call */
    size_t core_done_at = code_size;
    if (near_target(core_done, core_done_at) || near_target(core_done2, core_done_at)) return -1;
    EMIT(0x41,0x5f,0x41,0x5e,0x41,0x5d,0x41,0x5c,0x5b,0xc3); /* pop r15..rbx; ret */
    size_t core_tramp_at = code_size;
    if (near_target(core_tramp, core_tramp_at) || near_target(core_tramp2, core_tramp_at)) return -1;
    EMIT(0x48,0x89,0xdf,                     /* rdi = impl */
         0x4c,0x89,0xe6,                     /* rsi = delegate pair */
         0x41,0x5f,0x41,0x5e,0x41,0x5d,0x41,0x5c,0x5b);
    if (emit(prologue, sizeof(prologue)) || relative(0xe9, 0x514fc10 + sizeof(prologue))) return -1;

    for (size_t slot = 0; slot < 7; ++slot) {
        uint64_t hook = account_link_targets[slot];
        if (plan_add(slots[slot], &originals[slot], &hook, sizeof(hook))) return -1;
    }
    {
        uint64_t core = account_link_targets[7];
        unsigned char jump[16];
        int64_t delta = (int64_t)core - (int64_t)(0x514fc10 + 5);
        if (delta < INT32_MIN || delta > INT32_MAX) return -1;
        memset(jump, 0x90, sizeof(prologue));
        jump[0] = 0xe9;
        int32_t d = (int32_t)delta;
        memcpy(jump + 1, &d, 4);
        if (plan_add(0x514fc10, prologue, jump, sizeof(prologue))) return -1;
    }
    return 0;
}

static int core_finish(const unsigned char observed[2])
{
    /* Cave writes precede every published entry. Offline guards have no local
     * identity strings or mutable data; do not reserve/write CORE data there. */
    size_t hooks = patch_count;
    size_t caves = mcd_cfg.offline ? 1 : 2;
    if (!mcd_cfg.offline) {
        unsigned char zero_data[CORE_DATA_SIZE] = {0};
        if (plan_add(CORE_DATA, zero_data, data, sizeof(data))) return -1;
    }
    unsigned char zero_code[CORE_CODE_SIZE] = {0};
    if (plan_add(CORE_CODE, zero_code, code, sizeof(code))) return -1;
    patch saved[2];
    memcpy(saved, patches + hooks, caves * sizeof(*saved));
    memmove(patches + caves, patches, hooks * sizeof(*patches));
    memcpy(patches, saved, caves * sizeof(*saved));
    if (!mcd_cfg.offline && mcd_cfg.host_patches && mcd_host_patches_prepare(plan_add)) {
        mcd_log("patcher", "host plan unavailable; refusing all writes");
        return -1;
    }
    static const unsigned char offline[] = {0xeb,0x17}, lan[] = {0x75,0x17};
    mcd_log("patcher", "prepared mode=%s core=%zu/%u bytes host=%s entries=%zu",
            mcd_cfg.offline ? "offline" : "LAN", code_size, CORE_CODE_SIZE,
            !mcd_cfg.offline && mcd_cfg.host_patches ? "included" : "disabled", patch_count + 1);
    return plan_add(NETWORK_BRANCH, observed, mcd_cfg.offline ? offline : lan, 2);
}

static int core_prepare(void)
{
    static const unsigned char backport[] = {0xeb,0x17}, original[] = {0x75,0x17};
    unsigned char observed[2];
    if (mdbg_copyout(game_pid, NETWORK_BRANCH, observed, sizeof(observed)) ||
        (memcmp(observed, backport, sizeof(observed)) &&
         memcmp(observed, original, sizeof(observed)))) return -1;
    memset(code, 0, sizeof(code));
    memset(data, 0, sizeof(data));
    code_size = 0;
    if (!mcd_cfg.offline && local_data_prepare()) return -1;

    /* Prepare caves first. Entries are inserted after code emission below. */
    if (udp_bind_prepare()) return -1;
    uintptr_t denied = CORE_CODE + code_size;
    /* Full-width negative return is valid for int32 and ssize_t callers. */
    EMIT(0x48,0xc7,0xc0,0x03,0x00,0x55,0x80,0xc3);
    if (mcd_cfg.offline) {
        if (plt_hook(0x8287700, 0xa8dd720, denied) ||
            plt_hook(0x828cf10, 0xa8e0328, denied) ||
            plt_hook(0x82876a0, 0xa8dd6f0, denied) || /* HTTP async send, including old requests */
            plt_hook(0x828cf20, 0xa8e0330, denied) || /* Websocket text send */
            plt_hook(0x828cf30, 0xa8e0338, denied)) return -1; /* Websocket data send */
    } else if (url_guard(0x8287700, 0xa8dd720, CORE_DATA + 0x100, false) ||
               url_guard(0x828cf10, 0xa8e0328, CORE_DATA + 0x180, true)) return -1;

    /* Native NP libraries can send without using the game's HTTP2 PLT. Fail
     * closed at the actual native request/query boundaries as well. The normal
     * LAN task completions below never need these APIs or fake their responses.
     * DeleteRequest remains available to release an earlier real request. */
    if (plt_hook(0x8287b90, 0xa8dd968, denied) || /* auth create async */
        plt_hook(0x8287ba0, 0xa8dd970, denied) || /* authorization code V3 */
        plt_hook(0x8287bc0, 0xa8dd980, denied) || /* auth poll */
        plt_hook(0x8287bd0, 0xa8dd988, denied) || /* ID token V3 */
        plt_hook(0x828c0e0, 0xa8dfc10, denied) || /* premium query */
        plt_hook(0x828c100, 0xa8dfc20, denied) || /* reachability query */
        plt_hook(0x828c130, 0xa8dfc38, denied) || /* sceNpWebApi2SendRequest; int32 failure */
        plt_hook(0x828a800, 0xa8defa0, denied) || /* proven typed C++ request execution */
        plt_hook(0x8287370, 0xa8dd558, denied) || /* sceNetSendto: P2P/QoS, not normal gameplay */
        jump_hook(0x4b4e7c0, prologue, sizeof(prologue), denied)) return -1;
    /* 4b4e7c0 is the central PS5 web-API user-context lookup. Its callers use
     * negative int32 as failure, including the existing cached-context path.
     * The local credentials/game identity path does not need an NP web context.
     * The other 1041 unmapped NpCppWebApi imports are NOT blindly intercepted. */
    if (mcd_cfg.offline) return core_finish(observed);
    uint64_t account = account_base();

    uintptr_t entry = CORE_CODE + code_size;
    EMIT(0x53,0x41,0x54,0x48,0x83,0xec,0x08, /* preserve out/request, align */
         0x48,0x89,0xfb,0x49,0x89,0xf4,
         0xbe);
    if (imm32((uint32_t)(CORE_DATA + 0x10))) return -1;
    EMIT(0x49,0x8b,0x44,0x24,0x40,0x48,0x85,0xc0,0x74,0x00);
    size_t no_path = code_size - 1;
    EMIT(0x66,0x83,0x38,0x2f,0x75,0x00);
    size_t slash_path = code_size - 1;
    EMIT(0xbe);
    if (imm32((uint32_t)CORE_DATA) || short_target(no_path, code_size) ||
        short_target(slash_path, code_size)) return -1;
    EMIT(0x4c,0x89,0xe7);
    if (relative(0xe8, 0x4485430)) return -1;
    EMIT(0x48,0x89,0xdf,0x4c,0x89,0xe6,0x48,0x83,0xc4,0x08,0x41,0x5c,0x5b);
    if (emit(prologue, sizeof(prologue)) || relative(0xe9, 0x448559d) ||
        jump_hook(0x4485590, prologue, sizeof(prologue), entry)) return -1;

    /* Offline platform id: refresh the actual Sony net-id object returned by
     * the normal cache (state+18, local user+1c, account+20). Invalid users stay
     * invalid; do not invent a local console user or globally change OSS flags. */
    entry = CORE_CODE + code_size;
    EMIT(0x53,0x41,0x54,0x48,0x83,0xec,0x08,0x48,0x89,0xfb,0x41,0x89,0xf4);
    uintptr_t call_at = CORE_CODE + code_size;
    if (relative(0xe8, 0)) return -1;
    EMIT(0x41,0x83,0xfc,0xff,0x74,0x00);
    size_t invalid_user = code_size - 1;
    EMIT(0x48,0x8b,0x13,0x48,0x85,0xd2,0x74,0x00);
    size_t no_id = code_size - 1;
    EMIT(0xc7,0x42,0x18,0x02,0x00,0x00,0x00,0x48,0xb9);
    if (imm64(account)) return -1;
    EMIT(0x4c,0x31,0xe1,0x48,0x89,0x4a,0x20);
    if (short_target(invalid_user, code_size) || short_target(no_id, code_size)) return -1;
    EMIT(0x48,0x89,0xd8,0x48,0x83,0xc4,0x08,0x41,0x5c,0x5b,0xc3);
    uintptr_t trampoline = CORE_CODE + code_size;
    int32_t d = (int32_t)(trampoline - call_at - 5);
    memcpy(code + call_at - CORE_CODE + 1, &d, 4);
    if (emit(prologue, sizeof(prologue)) || relative(0xe9, 0x4b3d40d) ||
        jump_hook(0x4b3d400, prologue, sizeof(prologue), entry)) return -1;

    entry = CORE_CODE + code_size;
    EMIT(0x83,0xff,0xff,0x74,0x00);
    size_t invalid_account = code_size - 1;
    EMIT(0x48,0xb8);
    if (imm64(account)) return -1;
    EMIT(0x89,0xf9,0x48,0x31,0xc8,0x48,0x89,0x06,0x31,0xc0,0xc3);
    if (short_target(invalid_account, code_size)) return -1;
    EMIT(0xb8,0x02,0x00,0x55,0x80,0xc3);
    if (plt_hook(0x828a680, 0xa8deee0, entry)) return -1;
    entry = CORE_CODE + code_size;
    EMIT(0x48,0xb8);
    if (imm64(account)) return -1;
    EMIT(0x48,0x31,0xf8,0x48,0x89,0xc1,0x48,0xc1,0xe9,0x20,0x75,0x00);
    size_t foreign_account = code_size - 1;
    EMIT(0x83,0xf8,0xff,0x74,0x00);
    size_t invalid_inverse = code_size - 1;
    EMIT(0x89,0x06,0x31,0xc0,0xc3);
    if (short_target(foreign_account, code_size) || short_target(invalid_inverse, code_size)) return -1;
    EMIT(0xb8,0x03,0x00,0x55,0x80,0xc3);
    if (plt_hook(0x828a630, 0xa8deeb8, entry)) return -1;
    entry = CORE_CODE + code_size;
    EMIT(0xb8);
    if (imm32((uint32_t)(CORE_DATA + 0x380))) return -1;
    EMIT(0x48,0x8b,0x10,0x48,0x89,0x16,0x48,0x8b,0x50,0x08,0x48,0x89,0x56,0x08,
         0xc7,0x46,0x10,0x00,0x00,0x00,0x00,0x31,0xc0,0xc3);
    if (plt_hook(0x828a690, 0xa8deee8, entry)) return -1;
    entry = CORE_CODE + code_size;
    EMIT(0xc6,0x06,0x01,0x31,0xc0,0xc3);
    if (plt_hook(0x828b430, 0xa8df5b8, entry)) return -1;
    entry = CORE_CODE + code_size;
    EMIT(0x66,0xc7,0x06,0x55,0x53,0xc6,0x46,0x02,0x00,0x31,0xc0,0xc3);
    if (plt_hook(0x828be80, 0xa8dfae0, entry)) return -1;

    /* Complete the game's auth-code task locally, using its real FString and
     * success/completed fields. No Sony auth request is created or polled. */
    entry = CORE_CODE + code_size;
    EMIT(0x53,0x48,0x89,0xfb,0x48,0x8d,0x7f,0x38,0xbe);
    if (imm32((uint32_t)(CORE_DATA + 0x300)) || relative(0xe8, 0x4630b0)) return -1;
    EMIT(0xc7,0x43,0x48,0x01,0x00,0x00,0x00,
         0xc7,0x43,0x1c,0x01,0x00,0x00,0x00,
         0xc7,0x43,0x18,0x01,0x00,0x00,0x00,0x5b,0xc3);
    if (jump_hook(0x4b15240, prologue, sizeof(prologue), entry)) return -1;

    /* Own-LAN privilege completion, not an NP premium entitlement. Keep the
     * original completion allocation, dispatch and callback lifetime. No NP web
     * or premium request runs; all four local gameplay checks complete via the
     * same normal callback with a zero failure mask. */
    entry = CORE_CODE + code_size;
    EMIT(0x4c,0x89,0xa5,0x78,0xff,0xff,0xff, /* [rbp-88]=task */
         0x45,0x8b,0x74,0x24,0x18,0x31,0xdb,
         0xc7,0x45,0x80,0x00,0x00,0x00,0x00,
         0x41,0x83,0xfe,0x01,0x0f,0x94,0x45,0x80,
         0xc6,0x45,0x87,0x01);
    if (relative(0xe9, 0x4b9ff38)) return -1;
    static const unsigned char privilege[] = {0x44,0x8b,0x77,0x18,0x41,0x83,0xfe,0x01};
    if (jump_hook(0x4b9fd07, privilege, sizeof(privilege), entry)) return -1;

    /* Skip this one secret-header construction block, not Env_IsProd itself. */
    static const unsigned char secret_gate[] = {0x0f,0x84,0xea,0x00,0x00,0x00};
    static const unsigned char skip_secret[] = {0xe9,0xeb,0x00,0x00,0x00,0x90};
    if (plan_add(0x4aad421, secret_gate, skip_secret, sizeof(secret_gate)) ||
        plan_add(0x4bcbcda, secret_gate, skip_secret, sizeof(secret_gate))) return -1;

    if (network_publication_prepare()) return -1;
    if (account_link_prepare()) return -1;
    return core_finish(observed);
}

static uintptr_t network_thread(pid_t pid)
{
    uintptr_t broker = 0, link = 0, vtable = 0;
    if (mdbg_copyout(pid, 0xab9ef40, &broker, sizeof(broker)) || !broker ||
        mdbg_copyout(pid, broker + 0x130, &link, sizeof(link)) || !link ||
        mdbg_copyout(pid, link, &vtable, sizeof(vtable)) || vtable != 0x93d4e00) return 0;
    return link;
}

static int network_dirty(pid_t pid)
{
    uintptr_t link = network_thread(pid);
    unsigned char dirty = 1;
    if (!link) return -1;
    int result = mdbg_copyin(pid, &dirty, link + 0x45, 1);
    mcd_log("patcher", "network reevaluation 0x%lx %s", (unsigned long)(link + 0x45),
            result ? "failed" : "requested");
    return result;
}

static bool rollback(void)
{
    bool okay = true;
    /* Once an entry was reachable, a preempted game thread may still be inside
     * the glue after its hook is restored. Keep both reserved cave ranges and
     * their referenced data resident until the game exits; never guess a grace
     * period or zero an executable return address. */
    for (size_t i = 0; i < patch_count; ++i) {
        patch *p = &patches[i];
        uintptr_t target = 0;
        if (p->size >= 5 && (p->replacement[0] == 0xe9 || p->replacement[0] == 0xe8)) {
            int32_t displacement;
            memcpy(&displacement, p->replacement + 1, sizeof(displacement));
            target = p->address + 5 + displacement;
        } else if (p->size == 8) {
            uint64_t pointer;
            memcpy(&pointer, p->replacement, sizeof(pointer));
            target = (uintptr_t)pointer;
        }
        if (p->written && target >= CORE_CODE && target < 0x8290000) resident = true;
    }
    /* Never overwrite a third party's later edit. A partial failed write is
     * still ours and is restored (written is set BEFORE copyin). */
    for (size_t i = patch_count; i; --i) {
        patch *p = &patches[i - 1];
        if (!p->written) continue;
        bool cave = (p->address >= CORE_CODE && p->address < 0x8290000) ||
                    (p->address >= CORE_DATA && p->address < 0xaf14000);
        /* A published LAN hook may already have created host subsystems and
         * registered save/logout callbacks. Restoring any class/service/global
         * invariant underneath those objects is not a teardown. Retain ALL
         * verified LAN writes, including the network branch, until game exit.
         * A failed unverified write is repaired to its guarded original bytes;
         * the partially installed LAN state still requires a game restart. */
        if ((resident && p->verified) || (cave && !okay)) {
            mcd_log("patcher", "rollback retain 0x%lx size=%zu; live LAN state; game restart required",
                    (unsigned long)p->address, p->size);
            continue;
        }
        if (p->verified &&
            !memory_equal(game_pid, p->address, p->replacement, p->size)) {
            mcd_log("patcher", "rollback conflict 0x%lx; refusing overwrite", (unsigned long)p->address);
            okay = false;
            continue;
        }
        mcd_log("patcher", "rollback restore 0x%lx size=%zu", (unsigned long)p->address, p->size);
        if (mdbg_copyin(game_pid, p->expected, p->address, p->size) ||
            !memory_equal(game_pid, p->address, p->expected, p->size)) {
            mcd_log("patcher", "rollback readback failed 0x%lx", (unsigned long)p->address);
            okay = false;
        } else {
            p->written = false;
            p->verified = false;
            mcd_log("patcher", "rollback verified 0x%lx", (unsigned long)p->address);
        }
    }
    if (!resident && network_dirty(game_pid)) okay = false;
    applied = false;
    rollback_failed = !okay;
    return okay;
}

static bool read_pointer(uintptr_t address, uintptr_t *out)
{
    return !mdbg_copyout(game_pid, address, out, sizeof(*out)) && *out;
}

static bool world_driver(uintptr_t *world, uintptr_t *driver)
{
    uintptr_t engine, instance, context;
    return read_pointer(0xad7aec8, &engine) && read_pointer(engine + 0x1248, &instance) &&
           read_pointer(instance + 0x30, &context) && read_pointer(context + 0x2c0, world) &&
           !mdbg_copyout(game_pid, *world + 0x38, driver, sizeof(*driver));
}

static bool udp_isolation_installed(void)
{
    static const uintptr_t slots[] = {0x9413d48, 0x9413e98};
    for (size_t i = 0; i < 2; ++i)
        if (!udp_bind_targets[i] ||
            !memory_equal(game_pid, slots[i], &udp_bind_targets[i], sizeof(udp_bind_targets[i]))) return false;
    return true;
}

/* The Sony FSocket override's GetAddress (0xd10f70) calls sceNetGetsockname,
 * which reports port 0 for a libkernel-bound loopback socket on this build,
 * while FSocket GetPort (0xd0cf10) uses libkernel getsockname. The bind hook
 * already verified the real getsockname family/IP/nonzero port before the
 * bind succeeded; if all socket identity checks pass but LocalAddr's port is
 * 0, fall back to the listen URL's port (the requested port preserved by the
 * hook), never to an unchecked value. */
static int listen_url_port(void)
{
    uintptr_t engine, instance, context;
    uint16_t port = 0;
    if (!read_pointer(0xad7aec8, &engine) || !read_pointer(engine + 0x1248, &instance) ||
        !read_pointer(instance + 0x30, &context) ||
        mdbg_copyout(game_pid, context + 0xe2, &port, sizeof(port))) return 0;
    return port;
}

/* LocalAddr is filled from actual getsockname by 0x4581050, not the requested
 * LastURL port. Validate the selected socket as well, including its generation. */
static int driver_bound_port(uintptr_t driver)
{
    uintptr_t socket, vtable, address, same_socket;
    int type, fd, same_fd;
    unsigned char sa[16], p2p;
    static const unsigned char loopback[] = {127,0,0,1};
    if (!read_pointer(driver + 0x938, &socket) || !read_pointer(socket, &vtable) ||
        (vtable != 0x9413d28 && vtable != 0x9413e78) ||
        mdbg_copyout(game_pid, socket + 0x18, &type, sizeof(type)) || type != 1 ||
        mdbg_copyout(game_pid, socket + 0x38, &fd, sizeof(fd)) || fd < 0 ||
        (vtable == 0x9413e78 && (mdbg_copyout(game_pid, socket + 0x90, &p2p, 1) || p2p)) ||
        !read_pointer(driver + 0x7c0, &address) ||
        mdbg_copyout(game_pid, address + 8, sa, sizeof(sa)) ||
        sa[1] != 2 || memcmp(sa + 4, loopback, sizeof(loopback)) ||
        mdbg_copyout(game_pid, driver + 0x938, &same_socket, sizeof(same_socket)) || same_socket != socket ||
        mdbg_copyout(game_pid, socket + 0x38, &same_fd, sizeof(same_fd)) || same_fd != fd) return 0;
    int port = ((int)sa[2] << 8) | sa[3];
    return port ? port : listen_url_port();
}

typedef struct {
    uintptr_t data;
    int32_t count, capacity;
} game_array;

static bool read_array(uintptr_t address, game_array *array)
{
    return !mdbg_copyout(game_pid, address, array, sizeof(*array)) &&
           array->count >= 0 && array->capacity >= array->count &&
           (!array->count || array->data);
}

/* A pending client or beacon can own UDP before World->NetDriver is populated.
 * UEngine's complete context inventory, not just the current playable world,
 * participates in the pre-write rejection. Offsets are pinned by WorldContext
 * property metadata and GetWorldContextFromPendingNetDriver (0x3bb2130). */
static bool preexisting_network_safe(void)
{
    uintptr_t engine, same_engine;
    game_array contexts, same_contexts;
    if (!read_pointer(0xad7aec8, &engine) || !read_array(engine + 0x1148, &contexts) ||
        !contexts.count) return false;
    for (int32_t i = 0; i < contexts.count; ++i) {
        uintptr_t context, pending, world, driver;
        game_array active, same_active;
        if (!read_pointer(contexts.data + (uintptr_t)i * 8, &context) ||
            mdbg_copyout(game_pid, context + 0x190, &pending, sizeof(pending))) return false;
        if (pending || !read_array(context + 0x210, &active) || active.count) return false;
        if (!read_array(context + 0x210, &same_active) ||
            memcmp(&active, &same_active, sizeof(active)) ||
            mdbg_copyout(game_pid, context + 0x2c0, &world, sizeof(world))) return false;
        if (world &&
            (mdbg_copyout(game_pid, world + 0x38, &driver, sizeof(driver)) || driver)) return false;
    }
    return read_pointer(0xad7aec8, &same_engine) && same_engine == engine &&
           read_array(engine + 0x1148, &same_contexts) &&
           !memcmp(&contexts, &same_contexts, sizeof(contexts));
}

static int coverage_denied(unsigned reason, const char *message)
{
    if (coverage_error != reason) {
        coverage_error = reason;
        status_set(message);
    }
    return 0;
}


/* Called with lock held. A writer retry may repair a prior admission IO fault,
 * but it may never skip current native GameMode/async/NoPawn coverage. */
static int native_host_port_locked(bool repair_admission)
{
    uintptr_t world, driver, connection, mode, vtable, prelogin, async;
    uintptr_t same_world, same_driver;
    unsigned char global_no_pawn, driver_no_pawn;
    if (!applied || (admission_fault && !repair_admission) || mcd_cfg.offline ||
        !mcd_cfg.host_patches || !build_matches(game_pid) || !udp_isolation_installed() ||
        !world_driver(&world, &driver) || !driver ||
        mdbg_copyout(game_pid, driver + 0xf0, &connection, sizeof(connection)) || connection) return 0;
    if (!read_pointer(world + 0x1a8, &mode) || !read_pointer(mode, &vtable) ||
        mdbg_copyout(game_pid, vtable + 0x868, &prelogin, sizeof(prelogin)) ||
        mdbg_copyout(game_pid, vtable + 0x870, &async, sizeof(async)) ||
        mdbg_copyout(game_pid, 0xad521c8, &global_no_pawn, 1) ||
        mdbg_copyout(game_pid, driver + 0x8ef, &driver_no_pawn, 1))
        return coverage_denied(1, "LAN native admission coverage unreadable; forwarding denied");
    if (prelogin != 0x5fbf150 || async != 0x332c370)
        return coverage_denied(2, "LAN GameMode/PreLoginAsync unsupported; forwarding denied");
    if (global_no_pawn || driver_no_pawn)
        return coverage_denied(3, "LAN NoPawn admission bypass enabled; forwarding denied");
    int port = driver_bound_port(driver);
    if (!port || !world_driver(&same_world, &same_driver) || same_world != world || same_driver != driver) return 0;
    if (coverage_error) {
        coverage_error = 0;
        status_set("01.100.100 LAN native admission coverage restored; gameplay unverified");
    }
    return port;
}

static bool admission_host_ready(void)
{
    static const unsigned char marker[8] = {'M','C','D','2','H','O','S','T'};
    uintptr_t host_start = CORE_CODE + CORE_CODE_SIZE;
    bool cave = false, table = false;
    if (!applied || mcd_cfg.offline || !mcd_cfg.host_patches || game_pid <= 0) return false;
    for (size_t i = 0; i < patch_count; ++i) {
        patch *p = &patches[i];
        if (p->address == host_start && p->size >= 16 && p->written && p->verified)
            cave = memory_equal(game_pid, p->address, p->replacement, 16);
        if (p->address <= MCD_HOST_ADMISSION_ADDRESS &&
            p->address + p->size >= MCD_HOST_ADMISSION_ADDRESS + sizeof(mcd_host_admission_table) &&
            (p->verified || !memcmp(p->expected, p->replacement, p->size))) table = true;
    }
    return cave && table && memory_equal(game_pid, MCD_HOST_MARKER_ADDRESS, marker, sizeof(marker));
}

/* Closing a failed transaction is distinct from retrying a publish: never
 * commit an even word after any error. If the memory API itself is unavailable,
 * the bridge must stop forwarding on -1; do not claim remote closure was proven. */
static int admission_fail(uint32_t odd, const char *reason)
{
    admission_cached = false;
    admission_fault = true;
    bool closed = !mdbg_copyin(game_pid, &odd, MCD_HOST_ADMISSION_ADDRESS, sizeof(odd)) &&
                  memory_equal(game_pid, MCD_HOST_ADMISSION_ADDRESS, &odd, sizeof(odd));
    mcd_log("patcher", "host admission %s; %s", reason,
            closed ? "odd revision verified; bridge forwarding denied" :
                     "native closure unverified; bridge MUST stop forwarding");
    snprintf(status_text, sizeof(status_text), "%s",
             closed ? "LAN admission publish failed; native gate closed; bridge denied" :
                      "LAN admission IO unavailable; closure unverified; bridge denied; exit game");
    return -1;
}

/* Caller holds lock. No UE invocation, network IO, allocation or deferred work.
 * The issued revision advances even when a commit/readback fails: otherwise an
 * even revision briefly observed before failure could be reused (seqlock ABA). */
static int admission_publish_locked(const mcd_host_admission_member *members, size_t count)
{
    mcd_host_admission_table snapshot;
    const size_t body = offsetof(mcd_host_admission_table, count);
    uint32_t current;
    if (!admission_host_ready()) {
        admission_cached = false;
        /* With no patched game there is no table to distrust. Bridge retries
         * after a crash must not block hosting in the next game process. */
        admission_fault = applied;
        return -1;
    }
    if (admission_pid != game_pid) {
        admission_pid = game_pid;
        admission_issued = 0;
        admission_cached = false;
    }
    if (mdbg_copyout(game_pid, MCD_HOST_ADMISSION_ADDRESS, &current, sizeof(current)))
        return admission_fail(admission_issued + 1u, "revision read failed");
    uint32_t even = ((admission_issued ? admission_issued : current) + 2u) & ~UINT32_C(1);
    if (!even) even = 2;
    if (mcd_host_admission_encode(&snapshot, members, count, even)) {
        admission_issued = even;
        return admission_fail(even - 1u, "invalid snapshot rejected");
    }
    for (size_t i = 0; i < snapshot.count; ++i) {
        if (!strcmp(snapshot.members[i].primary_id, mcd_self.id) ||
            (snapshot.members[i].net_id[0] && !strcmp(snapshot.members[i].net_id, mcd_self.id))) {
            admission_issued = even;
            return admission_fail(even - 1u, "local-owner identity rejected from remote snapshot");
        }
    }
    if (admission_cached && current == admission_last.sequence &&
        !memcmp((unsigned char *)&snapshot + body, (unsigned char *)&admission_last + body,
                sizeof(snapshot) - body)) {
        if (admission_fault) status_set("01.100.100 LAN host admission recovered; gameplay unverified");
        admission_fault = false;
        return 0;
    }
    admission_issued = even;
    uint32_t odd = even - 1u;
    if (count && !native_host_port_locked(true))
        return admission_fail(odd, "live native admission coverage unavailable");
    if (mdbg_copyin(game_pid, &odd, MCD_HOST_ADMISSION_ADDRESS, sizeof(odd)) ||
        !memory_equal(game_pid, MCD_HOST_ADMISSION_ADDRESS, &odd, sizeof(odd)))
        return admission_fail(odd, "odd revision write/readback failed");
    if (mdbg_copyin(game_pid, (unsigned char *)&snapshot + body,
                    MCD_HOST_ADMISSION_ADDRESS + body, sizeof(snapshot) - body) ||
        !memory_equal(game_pid, MCD_HOST_ADMISSION_ADDRESS + body,
                      (unsigned char *)&snapshot + body, sizeof(snapshot) - body) ||
        !memory_equal(game_pid, MCD_HOST_ADMISSION_ADDRESS, &odd, sizeof(odd)))
        return admission_fail(odd, "snapshot write/readback failed");
    if (mdbg_copyin(game_pid, &even, MCD_HOST_ADMISSION_ADDRESS, sizeof(even)) ||
        !memory_equal(game_pid, MCD_HOST_ADMISSION_ADDRESS, &even, sizeof(even)))
        return admission_fail(odd, "commit write/readback failed");
    admission_last = snapshot;
    admission_cached = true;
    if (admission_fault) status_set("01.100.100 LAN host admission recovered; gameplay unverified");
    admission_fault = false;
    mcd_log("patcher", "host admission snapshot committed count=%zu revision=%u", count, even);
    return 0;
}

int mcd_host_admission_publish(const mcd_host_admission_member *members, size_t count)
{
    pthread_mutex_lock(&lock);
    int result = stopping && count ? -1 : admission_publish_locked(members, count);
    pthread_mutex_unlock(&lock);
    return result;
}

static int apply(void)
{
    apply_transient = false;
    if (!build_matches(game_pid)) {
        apply_transient = true;
        status_set("build mismatch; no writes");
        return -1;
    }
    uintptr_t world, driver;
    if (!world_driver(&world, &driver)) {
        apply_transient = true;
        status_set("game world not ready; no writes");
        return -1;
    }
    if (driver || !preexisting_network_safe()) {
        status_set("preexisting net driver/pending context; no writes; fresh menu or game restart required");
        return -1;
    }
    for (size_t i = 0; i < patch_count; ++i) {
        patch *p = &patches[i];
        if (!memory_equal(game_pid, p->address, p->expected, p->size)) {
            snprintf(status_text, sizeof(status_text), "patch/cave mismatch at 0x%lx; no writes", (unsigned long)p->address);
            mcd_log("patcher", "%s", status_text);
            return -1;
        }
    }
    mcd_log("patcher", "validated complete plan pid=%d entries=%zu; beginning writes", game_pid, patch_count);
    for (size_t i = 0; i < patch_count; ++i) {
        patch *p = &patches[i];
        if (!memcmp(p->expected, p->replacement, p->size)) {
            mcd_log("patcher", "already desired 0x%lx size=%zu; no write", (unsigned long)p->address, p->size);
            continue;
        }
        mcd_log("patcher", "write 0x%lx size=%zu", (unsigned long)p->address, p->size);
        p->written = true;
        if (mdbg_copyin(game_pid, p->replacement, p->address, p->size) ||
            !memory_equal(game_pid, p->address, p->replacement, p->size)) {
            bool restored = rollback();
            status_set(restored ? (resident ? "write failed; published LAN state retained; exit/restart game" :
                                              "write/readback failed; rolled back") :
                                  "write/readback failed; rollback incomplete");
            return -1;
        }
        p->verified = true;
        mcd_log("patcher", "readback verified 0x%lx", (unsigned long)p->address);
    }
    if (network_dirty(game_pid)) {
        bool restored = rollback();
        status_set(restored ? "network reevaluation failed; published LAN state retained; exit/restart game" :
                             "network reevaluation failed; rollback incomplete");
        return -1;
    }
    applied = true;
    status_set(mcd_cfg.offline ? "01.100.100 offline gate + bounded outbound/UDP guards; no identity/host emulation" :
               mcd_cfg.host_patches ? "01.100.100 LAN + host hooks installed; runtime sign-in unverified" :
                                     "01.100.100 LAN hooks installed; hosting patches disabled");
    mcd_notify(mcd_cfg.offline ? "The game is ready for offline play." : "The game is ready. Choose Play Online.");
    return 0;
}

static bool game_alive(pid_t pid)
{
#ifdef MCD_PATCHER_TESTING
    return mcd_patcher_test_game_alive(pid);
#else
    int mib[] = {CTL_KERN, KERN_PROC, KERN_PROC_PID, pid};
    size_t size = 0;
    if (sysctl(mib, 4, NULL, &size, NULL, 0)) return errno != ESRCH;
    return size != 0;
#endif
}

/* The game loads on for a while after its world exists. */
#define SETTLE_MS 20000
static bool settled(pid_t pid, int64_t now)
{
    static pid_t seen = -1;
    static int64_t since;
    if (pid != seen) { seen = pid; since = now; }
    return pid > 0 && now - since >= SETTLE_MS;
}

static void *patch_loop(void *unused)
{
    (void)unused;
    pthread_mutex_lock(&lock);
    while (!stopping) {
        if ((applied || resident) &&
            !memory_equal(game_pid, 0x4ab1120, prologue, sizeof(prologue)) &&
            !game_alive(game_pid)) {
            /* Only a proven process exit releases resident-glue ownership. */
            applied = resident = rollback_failed = false;
            game_pid = -1;
            plan_free();
            status_set("game exited; waiting for supported 01.100.100 game");
        }
        if (!applied && !rollback_failed && !patch_count) {
            game_pid = find_game();
            uintptr_t world, driver;
            struct timespec clock;
            clock_gettime(CLOCK_MONOTONIC, &clock);
            bool ready = settled(game_pid, clock.tv_sec * INT64_C(1000) + clock.tv_nsec / 1000000);
            if (game_pid > 0) {
                char reason[sizeof(status_text)];
                if (!network_thread(game_pid)) {
                    snprintf(reason, sizeof(reason), "matching game pid=%d; waiting for network instance; no writes", game_pid);
                    waiting_status(reason);
                } else if (!world_driver(&world, &driver)) {
                    snprintf(reason, sizeof(reason), "matching game pid=%d; waiting for initialized world; no writes", game_pid);
                    waiting_status(reason);
                } else if (!ready) {
                    snprintf(reason, sizeof(reason), "matching game pid=%d; letting it finish loading; no writes", game_pid);
                    waiting_status(reason);
                } else {
                    if (core_prepare()) {
                        plan_free();
                        status_set(mcd_cfg.offline ? "cannot prepare guarded offline plan; no writes" :
                                   mcd_cfg.host_patches ? "cannot prepare complete LAN/host plan; no writes" :
                                                         "cannot prepare LAN plan; no writes");
                        break;
                    }
                    if (apply() != 0) {
                        if (rollback_failed || stopping) break;
                        if (apply_transient) {
                            /* The world/process was still settling; keep the
                             * same PID and retry after the loop wait. */
                            mcd_log("patcher", "apply transient failure for pid=%d; retrying",
                                    game_pid);
                            plan_free();
                            applied = resident = rollback_failed = false;
                        } else {
                            /* No accepted patch remains (or resident glue must stay
                             * until exit). Keep the patcher alive so the next game
                             * process can be patched cleanly after restart. */
                            pid_t failed = game_pid;
                            mcd_notify("The game could not be made ready for online play. Close it and start it again.");
                            mcd_log("patcher", "apply failed for pid=%d; waiting for game exit before retrying",
                                    failed);
                            while (!stopping && failed > 0 && game_alive(failed)) {
                                struct timespec pause;
                                clock_gettime(CLOCK_REALTIME, &pause);
                                ++pause.tv_sec;
                                pthread_cond_timedwait(&wake, &lock, &pause);
                            }
                            if (stopping) break;
                            plan_free();
                            applied = resident = rollback_failed = false;
                            game_pid = -1;
                            continue;
                        }
                    }
                }
            }
        }
        struct timespec until;
        clock_gettime(CLOCK_REALTIME, &until);
        ++until.tv_sec;
        pthread_cond_timedwait(&wake, &lock, &until);
    }
    pthread_mutex_unlock(&lock);
    return NULL;
}

int mcd_patcher_start(void)
{
    pthread_mutex_lock(&lock);
    if (running) { pthread_mutex_unlock(&lock); return 0; }
    if (!mcd_cfg.patch) {
        status_set("disabled");
        pthread_mutex_unlock(&lock);
        return 0;
    }
    if (rollback_failed || resident) {
        status_set("resident glue/rollback state; restart game and payload before starting again");
        pthread_mutex_unlock(&lock);
        return -1;
    }
    stopping = false;
    status_set(mcd_cfg.offline ? "offline: waiting for supported 01.100.100 game/network state" :
                                "LAN: waiting for supported 01.100.100 game/network state");
    int err = pthread_create(&thread, NULL, patch_loop, NULL);
    if (!err) running = true;
    else status_set("cannot start patch thread");
    pthread_mutex_unlock(&lock);
    return err ? -1 : 0;
}

void mcd_patcher_status(char *out, size_t cap)
{
    pthread_mutex_lock(&lock);
    if (cap) snprintf(out, cap, "%s", status_text);
    pthread_mutex_unlock(&lock);
}

void mcd_patcher_stop(void)
{
    pthread_mutex_lock(&lock);
    bool join = running;
    stopping = true;
    pthread_cond_signal(&wake);
    pthread_mutex_unlock(&lock);
    if (join) pthread_join(thread, NULL);
    pthread_mutex_lock(&lock);
    if (applied || rollback_failed) {
        bool clear_failed = applied && !mcd_cfg.offline && mcd_cfg.host_patches &&
                            admission_publish_locked(NULL, 0);
        bool restored = rollback();
        status_set(clear_failed ? "stopped; admission clear unverified; ALL LAN state resident; exit game" :
                   restored ? (resident ? (mcd_cfg.offline ?
                                           "stopped; offline guards/branch resident; exit game; no hot unpatch" :
                                           "stopped; admissions empty; ALL LAN hooks/data retained; exit game; no hot unpatch") :
                                           "stopped; unpublished writes restored") :
                              "stopped; rollback incomplete; restart game");
    }
    if (!rollback_failed && !resident) plan_free();
    running = false;
    if (!rollback_failed && !resident) game_pid = -1;
    pthread_mutex_unlock(&lock);
}

int mcd_host_port(void)
{
    pthread_mutex_lock(&lock);
    int port = native_host_port_locked(false);
    pthread_mutex_unlock(&lock);
    return port;
}
#else
int mcd_patcher_start(void) { return 0; }
void mcd_patcher_stop(void) { }
int mcd_host_admission_publish(const mcd_host_admission_member *members, size_t count)
{
    (void)members;
    (void)count;
    return -1;
}
void mcd_patcher_status(char *out, size_t cap)
{
    if (cap) snprintf(out, cap, "%s", !mcd_cfg.patch ? "disabled" :
                     mcd_cfg.offline ? "offline unavailable: PS5 runtime required" :
                                       "LAN unavailable: PS5 runtime required");
}
int mcd_host_port(void) { return 0; }
#endif

#undef mdbg_copyout
#undef mdbg_copyin
