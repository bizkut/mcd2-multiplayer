#define MCD_PATCHER_TESTING 1
#include "../src/patcher.c"

#include <assert.h>

mcd_config mcd_cfg = {.port = 8092, .patch = true};
mcd_identity mcd_self = {
    .id = "01234567-89ab-4cde-8123-456789abcdef",
    .name = "Local fixture",
    .token = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
};
static FILE *image;
static const unsigned char *process_records;
static size_t process_bytes, process_query_bytes;
static int process_query_error, process_fetch_error;
static bool process_memory_filter, process_memory_reject;
static pid_t process_guard_pid;
static unsigned writes;
static uintptr_t corrupt_at, unreadable_at;
static bool installed, original_branch;
static bool admission_backend, host_marker_present, host_code_present;
static bool fail_odd_write, fail_body_write, fail_even_write, fail_body_read, fail_commit_read, fail_all_writes;
static bool encoder_failure, body_written, last_write_even;
static mcd_host_admission_table admission_memory;
static const unsigned char host_prefix[16] = {0x90,0x90,0x90,0xc3};
static unsigned char engine[0x1250], instance[0x38], context[0x2c8], world[0x1b0];
static unsigned char game_mode[0x28], mode_vtable[0x878], global_no_pawn;
static unsigned char driver_object[0x9a0], socket_object[0x98], local_address[0x88];
static unsigned char context_slots[16], active_slots[16], pending_object[0xc0], other_context[0x2c8];
static uintptr_t engine_pointer;
static bool silent_reads;
static struct region { unsigned char *data; size_t size; } regions[] = {
    {engine, sizeof(engine)}, {instance, sizeof(instance)}, {context, sizeof(context)},
    {world, sizeof(world)}, {driver_object, sizeof(driver_object)},
    {socket_object, sizeof(socket_object)}, {local_address, sizeof(local_address)},
    {context_slots, sizeof(context_slots)}, {active_slots, sizeof(active_slots)},
    {pending_object, sizeof(pending_object)}, {other_context, sizeof(other_context)},
    {game_mode, sizeof(game_mode)}, {mode_vtable, sizeof(mode_vtable)}
};

static void pointer_at(unsigned char *at, const void *value) {
    uintptr_t pointer = (uintptr_t)value;
    memcpy(at, &pointer, sizeof(pointer));
}
static void integer_at(unsigned char *at, int value) { memcpy(at, &value, sizeof(value)); }

int mdbg_copyout(pid_t pid, intptr_t at, void *out, size_t size) {
    if (silent_reads) return 0; /* SDK behaviour for an exited process. */
    if (process_memory_filter && (process_memory_reject || (process_guard_pid && pid != process_guard_pid))) return -1;
    uintptr_t address = (uintptr_t)at;
    if (address == unreadable_at) return -1;
    if (address == NETWORK_BRANCH && size == 2 && original_branch) {
        memcpy(out, "\x75\x17", 2);
        return 0;
    }
    if (address == 0xad521c8 && size == 1) {
        memcpy(out, &global_no_pawn, 1);
        return 0;
    }
    if (admission_backend && address == MCD_HOST_MARKER_ADDRESS && size == 8) {
        memcpy(out, host_marker_present ? "MCD2HOST" : "........", 8);
        return 0;
    }
    if (admission_backend && address == CORE_CODE + CORE_CODE_SIZE && size == sizeof(host_prefix)) {
        if (host_code_present) memcpy(out, host_prefix, size);
        else memset(out, 0, size);
        return 0;
    }
    if (admission_backend && address >= MCD_HOST_ADMISSION_ADDRESS &&
        address - MCD_HOST_ADMISSION_ADDRESS <= sizeof(admission_memory) &&
        size <= sizeof(admission_memory) - (address - MCD_HOST_ADMISSION_ADDRESS)) {
        if (address == MCD_HOST_ADMISSION_ADDRESS && size == 4 && last_write_even && fail_commit_read) {
            fail_commit_read = false;
            return -1;
        }
        if (address > MCD_HOST_ADMISSION_ADDRESS && body_written && fail_body_read) {
            fail_body_read = false;
            return -1;
        }
        memcpy(out, (unsigned char *)&admission_memory + address - MCD_HOST_ADMISSION_ADDRESS, size);
        return 0;
    }
    if (address == 0xad7aec8 && size == sizeof(engine_pointer)) {
        memcpy(out, &engine_pointer, size);
        return 0;
    }
    if (installed && size == sizeof(uintptr_t) &&
        (address == 0x9413d48 || address == 0x9413e98)) {
        memcpy(out, &udp_bind_targets[address == 0x9413e98], size);
        return 0;
    }
    for (size_t i = 0; i < sizeof(regions) / sizeof(regions[0]); ++i) {
        uintptr_t base = (uintptr_t)regions[i].data;
        if (address >= base && address - base <= regions[i].size &&
            size <= regions[i].size - (address - base)) {
            memcpy(out, regions[i].data + address - base, size);
            return 0;
        }
    }
    if (address < 0x400000 || fseek(image, (long)(address - 0x400000), SEEK_SET) ||
        fread(out, 1, size, image) != size) return -1;
    if (corrupt_at >= address && corrupt_at - address < size)
        ((unsigned char *)out)[corrupt_at - address] ^= 1;
    return 0;
}
int mdbg_copyin(pid_t pid, const void *bytes, intptr_t at, size_t size) {
    (void)pid;
    uintptr_t address = (uintptr_t)at;
    ++writes;
    if (!admission_backend || fail_all_writes || address < MCD_HOST_ADMISSION_ADDRESS ||
        address - MCD_HOST_ADMISSION_ADDRESS > sizeof(admission_memory) ||
        size > sizeof(admission_memory) - (address - MCD_HOST_ADMISSION_ADDRESS)) return -1;
    if (address == MCD_HOST_ADMISSION_ADDRESS && size == 4) {
        uint32_t sequence;
        memcpy(&sequence, bytes, 4);
        if ((sequence & 1) && fail_odd_write) { fail_odd_write = false; return -1; }
        if (!(sequence & 1) && fail_even_write) { fail_even_write = false; return -1; }
        last_write_even = !(sequence & 1);
        if (!last_write_even) body_written = false;
    } else if (address == MCD_HOST_ADMISSION_ADDRESS + 4) {
        if (fail_body_write) { fail_body_write = false; return -1; }
        body_written = true;
    }
    memcpy((unsigned char *)&admission_memory + address - MCD_HOST_ADMISSION_ADDRESS, bytes, size);
    return 0; /* Model memory only: never a real process write. */
}
int mcd_patcher_test_processes(void *buffer, size_t *size) {
    if (!buffer) {
        if (process_query_error) { errno = process_query_error; return -1; }
        *size = process_query_bytes;
        return 0;
    }
    if (process_fetch_error) { errno = process_fetch_error; return -1; }
    if (*size < process_bytes) { *size = process_bytes; errno = ENOMEM; return -1; }
    if (process_bytes) memcpy(buffer, process_records, process_bytes);
    *size = process_bytes;
    return 0;
}
bool mcd_patcher_test_game_alive(pid_t pid) { return pid == 42; }
int mcd_thread(pthread_t *thread, void *(*run)(void *), void *arg) { return pthread_create(thread, NULL, run, arg); }
void mcd_log(const char *level, const char *fmt, ...) { (void)level; (void)fmt; }
void mcd_notify(const char *text) { (void)text; }
bool mcd_safe_id(const char *value) { return value && *value; }
int mcd_host_patches_prepare(mcd_host_patch_add add) { (void)add; abort(); }

/* Pure encoder is a separate dependency, tested by host_patch_test. This stand-in
   lets these checks inject its error and exercise the actual hardware writer. */
int mcd_host_admission_encode(mcd_host_admission_table *out,
                              const mcd_host_admission_member *members,
                              size_t count, uint32_t sequence) {
    if (encoder_failure || count > MCD_HOST_ADMISSION_MAX || (count && !members) ||
        !sequence || (sequence & 1)) return -1;
    memset(out, 0, sizeof(*out));
    out->sequence = sequence;
    out->count = (uint32_t)count;
    if (count) memcpy(out->members, members, count * sizeof(*members));
    return 0;
}

static void fixture(void) {
    for (size_t i = 0; i < sizeof(regions) / sizeof(regions[0]); ++i)
        memset(regions[i].data, 0, regions[i].size);
    engine_pointer = (uintptr_t)engine;
    pointer_at(engine + 0x1148, context_slots);
    integer_at(engine + 0x1150, 1);
    integer_at(engine + 0x1154, 2);
    pointer_at(context_slots, context);
    pointer_at(context_slots + 8, other_context);
    pointer_at(context + 0x210, active_slots);
    integer_at(context + 0x218, 1);
    integer_at(context + 0x21c, 1);
    pointer_at(active_slots, driver_object);
    pointer_at(engine + 0x1248, instance);
    pointer_at(instance + 0x30, context);
    pointer_at(context + 0x2c0, world);
    pointer_at(world + 0x38, driver_object);
    pointer_at(world + 0x1a8, game_mode);
    pointer_at(game_mode, mode_vtable);
    pointer_at(mode_vtable + 0x868, (void *)(uintptr_t)0x5fbf150);
    pointer_at(mode_vtable + 0x870, (void *)(uintptr_t)0x332c370);
    pointer_at(driver_object + 0x938, socket_object);
    pointer_at(driver_object + 0x7c0, local_address);
    pointer_at(socket_object, (void *)(uintptr_t)0x9413e78);
    integer_at(socket_object + 0x18, 1);
    integer_at(socket_object + 0x38, 7);
    context[0xe2] = 0x61; context[0xe3] = 0x1e; /* Listen URL port 7777 at +0xe2 (uint16); differs from bound port. */
    local_address[9] = 2;
    local_address[10] = 0x1e;
    local_address[11] = 0x65; /* Actual port 7781. */
    local_address[12] = 127;
    local_address[15] = 1;
    unreadable_at = corrupt_at = 0;
    admission_backend = false;
    admission_fault = false;
    coverage_error = 0;
    global_no_pawn = 0;
    writes = 0;
    installed = true;
    applied = true;
    mcd_cfg.host_patches = true;
    mcd_cfg.offline = false;
}

static void readiness_checks(void) {
    fixture();
    assert(mcd_host_port() == 7781);
    memset(local_address + 12, 0, 4);
    assert(mcd_host_port() == 0); /* Wildcard is exposed, not secure-ready. */
    local_address[12] = 10; local_address[13] = 0; local_address[14] = 1; local_address[15] = 41;
    assert(mcd_host_port() == 0);
    fixture(); local_address[9] = 28;
    assert(mcd_host_port() == 0);
    fixture(); integer_at(socket_object + 0x18, 2);
    assert(mcd_host_port() == 0);
    fixture(); socket_object[0x90] = 1;
    assert(mcd_host_port() == 0);
    fixture(); integer_at(socket_object + 0x38, -1);
    assert(mcd_host_port() == 0);
    fixture(); unreadable_at = (uintptr_t)local_address + 8;
    assert(mcd_host_port() == 0);
    fixture(); installed = false;
    assert(mcd_host_port() == 0); /* A loopback address alone is not enforcement. */
    fixture(); pointer_at(driver_object + 0xf0, socket_object);
    assert(mcd_host_port() == 0); /* Client must not be advertised as host. */
    fixture(); local_address[10] = local_address[11] = 0;
    /* Sony FSocket GetAddress uses sceNetGetsockname and reports port 0 for a
     * libkernel-bound loopback socket; with loopback/fd/server verified the
     * LastURL port is the requested bound port. */
    assert(mcd_host_port() == 7777);
    fixture(); local_address[10] = local_address[11] = 0; context[0xe2] = context[0xe3] = 0;
    assert(mcd_host_port() == 0);
    fixture(); pointer_at(mode_vtable + 0x868, (void *)(uintptr_t)0x332c1b0);
    assert(mcd_host_port() == 0);
    fixture(); pointer_at(mode_vtable + 0x870, (void *)(uintptr_t)0x400000);
    assert(mcd_host_port() == 0);
    fixture(); global_no_pawn = 1;
    assert(mcd_host_port() == 0);
    fixture(); driver_object[0x8ef] = 1;
    assert(mcd_host_port() == 0);
    fixture(); pointer_at(world + 0x1a8, NULL);
    assert(mcd_host_port() == 0);
    fixture(); mcd_cfg.offline = true;
    assert(mcd_host_port() == 0);
}

static void reject_before_write_checks(void) {
    fixture(); applied = false; installed = false;
    assert(apply() == -1 && writes == 0); /* Even loopback may hold unauthenticated old peers. */
    assert(strstr(status_text, "preexisting net driver"));
    fixture(); applied = false; installed = false;
    memset(local_address + 12, 0, 4);
    assert(apply() == -1 && writes == 0);
    assert(strstr(status_text, "preexisting net driver"));
    fixture(); applied = false; installed = false;
    local_address[12] = 10; local_address[13] = 0; local_address[14] = 1; local_address[15] = 41;
    assert(apply() == -1 && writes == 0);
    assert(strstr(status_text, "preexisting net driver"));

    /* Pending/other-context sockets are exposed even with no current-world
       driver, so they must fail before any write as well. */
    fixture(); applied = false; installed = false;
    pointer_at(world + 0x38, NULL);
    integer_at(context + 0x218, 0);
    pointer_at(context + 0x190, pending_object);
    pointer_at(pending_object + 0x30, driver_object);
    local_address[12] = 10;
    assert(apply() == -1 && writes == 0);
    assert(strstr(status_text, "preexisting net driver"));
    fixture(); applied = false; installed = false;
    pointer_at(world + 0x38, NULL);
    local_address[12] = 10; /* Active driver outside World->NetDriver. */
    assert(apply() == -1 && writes == 0);
    fixture(); applied = false; installed = false;
    pointer_at(world + 0x38, NULL);
    integer_at(context + 0x218, 0);
    integer_at(engine + 0x1150, 2);
    pointer_at(other_context + 0x210, active_slots);
    integer_at(other_context + 0x218, 1);
    integer_at(other_context + 0x21c, 1);
    local_address[12] = 10;
    assert(apply() == -1 && writes == 0);

    const uintptr_t boundaries[] = {
        0x9413d48,0x9413e98,0x8287240,0x8287250,0x82872d0,
        0x828c130,0x828a800,0x4b4e7c0,0x8287370
    };
    for (size_t i = 0; i < sizeof(boundaries) / sizeof(boundaries[0]); ++i) {
        fixture(); applied = false; installed = false;
        pointer_at(world + 0x38, NULL);
        integer_at(context + 0x218, 0);
        corrupt_at = boundaries[i];
        assert(apply() == -1 && writes == 0);
        assert(strstr(status_text, "mismatch"));
    }
}

static void admission_fixture(void) {
    static bool added;
    fixture();
    if (!added) {
        unsigned char zero_prefix[sizeof(host_prefix)] = {0};
        mcd_host_admission_table zero_table = {0};
        assert(!plan_add(CORE_CODE + CORE_CODE_SIZE, zero_prefix, host_prefix, sizeof(host_prefix)));
        assert(!plan_add(MCD_HOST_ADMISSION_ADDRESS, &zero_table, &zero_table, sizeof(zero_table)));
        added = true;
    }
    for (size_t i = 0; i < patch_count; ++i) {
        patches[i].written = patches[i].verified = false;
        if (patches[i].address == CORE_CODE + CORE_CODE_SIZE || patches[i].address == 0x9413d48)
            patches[i].written = patches[i].verified = true;
    }
    memset(&admission_memory, 0, sizeof(admission_memory));
    memset(&admission_last, 0, sizeof(admission_last));
    admission_cached = admission_fault = false;
    admission_pid = -1;
    admission_issued = 0;
    admission_backend = host_marker_present = host_code_present = true;
    fail_odd_write = fail_body_write = fail_even_write = fail_body_read = fail_commit_read = fail_all_writes = false;
    encoder_failure = body_written = last_write_even = false;
    stopping = resident = running = false;
}

static void admission_checks(void) {
    mcd_host_admission_member member = {.port = 45001};
    strcpy(member.primary_id, "remote-owner");
    strcpy(member.party_user_id, "remote-party-user");
    strcpy(member.character_id, "remote-character");
    strcpy(member.net_id, "remote-owner");

    admission_fixture();
    host_marker_present = false;
    assert(mcd_host_admission_publish(&member, 1) == -1 && writes == 0);
    admission_fixture();
    host_code_present = false;
    assert(mcd_host_admission_publish(&member, 1) == -1 && writes == 0);
    admission_fixture();
    assert(!mcd_host_admission_publish(&member, 1));
    assert(admission_memory.sequence == 2 && admission_memory.count == 1);
    assert(!memcmp(&admission_memory.members[0], &member, sizeof(member)));
    unsigned unchanged = writes;
    assert(!mcd_host_admission_publish(&member, 1) && writes == unchanged);
    mcd_patcher_stop();
    assert(!admission_memory.count && !(admission_memory.sequence & 1));
    mcd_host_admission_member zero_members[MCD_HOST_ADMISSION_MAX] = {0};
    assert(!memcmp(admission_memory.members, zero_members, sizeof(zero_members)));
    assert(resident && !applied); /* Host objects/hooks remain; only admission permissions are cleared. */

    for (int field = 0; field < 2; ++field) {
        admission_fixture();
        mcd_host_admission_member local = member;
        strcpy(field ? local.net_id : local.primary_id, mcd_self.id);
        assert(mcd_host_admission_publish(&local, 1) == -1);
        assert((admission_memory.sequence & 1) && !admission_memory.count);
    }
    admission_fixture();
    encoder_failure = true;
    assert(mcd_host_admission_publish(&member, 1) == -1);
    assert(admission_memory.sequence & 1);

    for (int failure = 0; failure < 5; ++failure) {
        admission_fixture();
        if (failure == 0) fail_odd_write = true;
        if (failure == 1) fail_body_write = true;
        if (failure == 2) fail_even_write = true;
        if (failure == 3) fail_body_read = true;
        if (failure == 4) fail_commit_read = true;
        assert(mcd_host_admission_publish(&member, 1) == -1);
        assert((admission_memory.sequence & 1) && admission_fault);
        assert(mcd_host_port() == 0);
        assert(!mcd_host_admission_publish(&member, 1));
        assert(admission_memory.sequence == 4 && !admission_fault);
        /* A briefly published even2 is never reused after a failed readback. */
    }

    admission_fixture();
    assert(!mcd_host_admission_publish(&member, 1));
    fail_all_writes = true;
    mcd_host_admission_member changed = member;
    strcpy(changed.character_id, "other-remote-character");
    assert(mcd_host_admission_publish(&changed, 1) == -1);
    assert(admission_fault && mcd_host_port() == 0);
    assert(strstr(status_text, "unverified")); /* Never pretend a failed kernel write closed the table. */
    fail_all_writes = false;
    assert(!mcd_host_admission_publish(NULL, 0));
    assert(!admission_memory.count && !(admission_memory.sequence & 1));
    assert(!memcmp(admission_memory.members, zero_members, sizeof(zero_members)));

    admission_fixture();
    pointer_at(mode_vtable + 0x868, (void *)(uintptr_t)0x332c1b0);
    assert(mcd_host_admission_publish(&member, 1) == -1 && (admission_memory.sequence & 1));
    assert(!mcd_host_admission_publish(NULL, 0)); /* Clear works even when coverage/world is gone. */

    /* A publish retry between a crash and the next launch leaves no fault. */
    admission_fixture();
    int hosting_port = mcd_host_port();
    assert(hosting_port > 0);
    applied = false;
    assert(mcd_host_admission_publish(NULL, 0) == -1);
    applied = true;
    assert(mcd_host_port() == hosting_port);
    host_marker_present = false;
    assert(mcd_host_admission_publish(NULL, 0) == -1 && mcd_host_port() == 0);

    admission_fixture();
    stopping = true;
    assert(mcd_host_admission_publish(&member, 1) == -1 && writes == 0);
    assert(!mcd_host_admission_publish(NULL, 0));
    stopping = false;
}

static void process_row(unsigned char *row, int32_t stride, pid_t pid, const char *name) {
    memset(row, 0, (size_t)stride);
    memcpy(row, &stride, 4);
    memcpy(row + PROC_PID_OFFSET, &pid, sizeof(pid));
    size_t n = strlen(name);
    assert(n < PROC_NAME_CAP);
    memcpy(row + PROC_NAME_OFFSET, name, n + 1);
}

static void process_provider(const unsigned char *rows, size_t returned, size_t queried, pid_t eligible) {
    process_records = rows;
    process_bytes = returned;
    process_query_bytes = queried;
    process_query_error = process_fetch_error = 0;
    process_memory_filter = true;
    process_memory_reject = false;
    process_guard_pid = eligible;
    corrupt_at = unreadable_at = 0;
    writes = 0;
}

static void process_checks(void) {
    /* Sanitized native fixtures: preserve both firmware runs' reported size,
       row stride, first eight pid/name records and target offset. Only process
       pointers/statistics and the remaining names are replaced with zero/data. */
    static const struct {
        size_t count, queried;
        pid_t game, first_pid[8];
        const char *first_name[8];
    } native[] = {
        {90,104120,108,{139,137,111,110,109,108,105,104},
         {"payload.elf","payload.elf","SceCdlgApp","SceAIO","SceAIO","eboot.bin","ftpsrv.elf","elfldr.elf"}},
        {103,118368,177,{211,210,207,180,179,178,177,110},
         {"payload.elf","payload.elf","payload.elf","SceCdlgApp","SceAIO","SceAIO","eboot.bin","ps5u-inst-conn"}}
    };
    for (size_t run = 0; run < sizeof(native) / sizeof(native[0]); ++run) {
        size_t bytes = native[run].count * 1096;
        unsigned char *rows = calloc(1, bytes);
        assert(rows);
        for (size_t i = 0; i < native[run].count; ++i)
            process_row(rows + i * 1096, 1096, i < 8 ? native[run].first_pid[i] : 0,
                        i < 8 ? native[run].first_name[i] : "redacted");
        process_provider(rows, bytes, native[run].queried, native[run].game);
        assert(find_game() == native[run].game);
        assert(writes == 0);
        free(rows);
    }

    unsigned char rows[1096 + 1088 + 1200];
    process_row(rows, 1096, 7, "payload.elf");
    process_row(rows + 1096, 1088, 42, "eboot.bin");
    process_row(rows + 2184, 1200, 8, "other");
    process_provider(rows, sizeof(rows), sizeof(rows) + 4096, 42);
    assert(find_game() == 42 && writes == 0); /* Prefix-compatible sizes may differ. */

    /* The process set can grow between sysctl's size and fetch calls. A stale
       query must not produce a cached/stale pid; a later poll may recover. */
    process_provider(rows, sizeof(rows), 1096, 42);
    assert(find_game() == -1 && writes == 0);
    process_query_bytes = sizeof(rows);
    assert(find_game() == 42 && writes == 0);

    process_provider(rows, sizeof(rows), sizeof(rows), 42);
    process_query_error = EPERM;
    assert(find_game() == -1 && writes == 0);
    process_query_error = 0; process_fetch_error = EIO;
    assert(find_game() == -1 && writes == 0);
    process_fetch_error = 0; process_memory_reject = true;
    assert(find_game() == -1 && writes == 0);
    process_memory_reject = false; corrupt_at = 0x4ab1120;
    assert(find_game() == -1 && writes == 0);

    process_row(rows, 1096, 1, "not-the-game");
    process_provider(rows, 1096, 1096, 42);
    assert(find_game() == -1 && writes == 0);
    /* A matching prefix without a terminating NUL is not the executable name. */
    memset(rows + PROC_NAME_OFFSET, 'x', PROC_NAME_CAP);
    memcpy(rows + PROC_NAME_OFFSET, "eboot.bin", 9);
    assert(find_game() == -1 && writes == 0);

    process_row(rows, 1096, 42, "eboot.bin");
    const int32_t invalid[] = {0, -1, PROC_NAME_OFFSET + PROC_NAME_CAP - 1, 4096};
    for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); ++i) {
        memcpy(rows, &invalid[i], 4);
        process_provider(rows, 1096, 1096, 42);
        assert(find_game() == -1 && writes == 0);
    }
    process_row(rows, 1096, 42, "eboot.bin");
    process_provider(rows, 3, 1096, 42);
    assert(find_game() == -1 && writes == 0);
    process_provider(rows, 1095, 1096, 42);
    assert(find_game() == -1 && writes == 0);

    /* Validate through EOF even after finding a pinned target. */
    process_row(rows, 1096, 42, "eboot.bin");
    memset(rows + 1096, 0, 4);
    process_provider(rows, 1100, 1100, 42);
    assert(find_game() == -1 && writes == 0);
    process_row(rows + 1096, 1088, 43, "eboot");
    process_provider(rows, 2184, 2184, 0);
    assert(find_game() == -1 && writes == 0); /* Two matching builds: no arbitrary pick. */
    process_provider(NULL, 0, 0, 0);
    assert(find_game() == -1 && writes == 0);
    process_memory_filter = false;
    process_memory_reject = false;
    corrupt_at = unreadable_at = 0;
}

static bool denied_entry(uintptr_t at) {
    static const uintptr_t common[] = {
        0x8287b90,0x8287ba0,0x8287bc0,0x8287bd0,0x828c0e0,0x828c100,
        0x828c130,0x828a800,0x4b4e7c0,0x8287370
    };
    for (size_t i = 0; i < sizeof(common) / sizeof(common[0]); ++i)
        if (at == common[i]) return true;
    return mcd_cfg.offline &&
           (at == 0x8287700 || at == 0x828cf10 || at == 0x82876a0 || at == 0x828cf20 || at == 0x828cf30);
}

static void export_core(const char *prefix) {
    char path[1024];
    assert(snprintf(path, sizeof(path), "%s-code.bin", prefix) < (int)sizeof(path));
    FILE *out = fopen(path, "wb");
    assert(out && fwrite(code, 1, code_size, out) == code_size);
    fclose(out);
    assert(snprintf(path, sizeof(path), "%s-targets.json", prefix) < (int)sizeof(path));
    out = fopen(path, "w");
    assert(out);
    fprintf(out, "{\"base\":%llu,\"bsd\":%llu,\"sony\":%llu,\"denied\":[",
            (unsigned long long)CORE_CODE, (unsigned long long)udp_bind_targets[0],
            (unsigned long long)udp_bind_targets[1]);
    bool comma = false;
    for (size_t i = 0; i < patch_count; ++i) {
        patch *p = &patches[i];
        if (!denied_entry(p->address)) continue;
        assert(p->size >= 5 && p->replacement[0] == 0xe9);
        fprintf(out, "%s{\"at\":%llu,\"bytes\":\"", comma ? "," : "", (unsigned long long)p->address);
        for (size_t j = 0; j < p->size; ++j) fprintf(out, "%02x", p->replacement[j]);
        fputs("\"}", out);
        comma = true;
    }
    fputs("]", out);
    for (size_t i = 0; i < patch_count; ++i) {
        patch *p = &patches[i];
        if (p->address != 0x929877) continue;
        assert(p->size == 5 && p->replacement[0] == 0xe8);
        int32_t relative_offset;
        memcpy(&relative_offset, p->replacement + 1, sizeof(relative_offset));
        fprintf(out, ",\"network_publication\":%llu",
                (unsigned long long)(p->address + 5 + relative_offset));
    }
    fputs("}\n", out);
    fclose(out);
    /* AccountLink adapter entry points and the exact emitted data image, for
     * the Unicorn emulation of the real shellcode. */
    if (!mcd_cfg.offline && account_link_targets[0]) {
        assert(snprintf(path, sizeof(path), "%s-account.json", prefix) < (int)sizeof(path));
        out = fopen(path, "w");
        assert(out);
        fprintf(out, "{\"start\":%llu,\"unlink\":%llu,\"linked\":%llu,\"signedin\":%llu,"
                     "\"gamertag\":%llu,\"cancel\":%llu,\"linkable\":%llu,\"core\":%llu,"
                     "\"tick\":%llu,\"code_size\":%zu}\n",
                (unsigned long long)account_link_targets[0], (unsigned long long)account_link_targets[1],
                (unsigned long long)account_link_targets[2], (unsigned long long)account_link_targets[3],
                (unsigned long long)account_link_targets[4], (unsigned long long)account_link_targets[5],
                (unsigned long long)account_link_targets[6], (unsigned long long)account_link_targets[7],
                (unsigned long long)account_link_tick, code_size);
        fclose(out);
        assert(snprintf(path, sizeof(path), "%s-data.bin", prefix) < (int)sizeof(path));
        out = fopen(path, "wb");
        assert(out && fwrite(data, 1, sizeof(data), out) == sizeof(data));
        fclose(out);
    }
}

static void offline_checks(const char *prefix) {
    mcd_identity saved = mcd_self;
    memset(&mcd_self, 0, sizeof(mcd_self)); /* Offline must not need or synthesize an identity. */
    for (int variant = 0; variant < 2; ++variant) {
        plan_free();
        fixture();
        installed = applied = resident = false;
        pointer_at(world + 0x38, NULL);
        integer_at(context + 0x218, 0);
        mcd_cfg.offline = true;
        mcd_cfg.host_patches = true; /* Must still NOT invoke the host-plan provider. */
        original_branch = variant != 0;
        assert(!core_prepare());
        assert(!mcd_self.id[0] && !mcd_self.token[0] && !mcd_self.name[0]);
        const uintptr_t forbidden[] = {
            CORE_DATA, CORE_CODE + CORE_CODE_SIZE, MCD_HOST_ADMISSION_ADDRESS,
            0x929877,0x418c10,0x50d2d80,0x50d3f90,0x9f5b790,
            0x4485590,0x4b3d400,0x4b15240,0x4b9fd07,0x828a630,0x828a680,
            0x828a690,0x828b430,0x828be80
        };
        for (size_t i = 0; i < patch_count; ++i) {
            patch *p = &patches[i];
            for (size_t j = 0; j < sizeof(forbidden) / sizeof(forbidden[0]); ++j)
                assert(p->address != forbidden[j]); /* Offline may deny IO, not emulate identity/hosting. */
            assert(memory_equal(game_pid, p->address, p->expected, p->size));
        }
        patch *branch = &patches[patch_count - 1];
        assert(branch->address == NETWORK_BRANCH && !memcmp(branch->replacement, "\xeb\x17", 2));
        assert(!memcmp(branch->expected, variant ? "\x75\x17" : "\xeb\x17", 2));
        /* Any changed expected byte must reject the entire plan before a write,
           including every denied import/context helper in offline mode. */
        for (size_t i = 0; i < patch_count; ++i) {
            patches[i].expected[patches[i].size - 1] ^= 1;
            assert(apply() == -1 && writes == 0);
            patches[i].expected[patches[i].size - 1] ^= 1;
        }
        if (!variant && prefix) {
            char offline_prefix[1024];
            assert(snprintf(offline_prefix, sizeof(offline_prefix), "%s-offline", prefix) < (int)sizeof(offline_prefix));
            export_core(offline_prefix);
        }
        printf("offline checks passed: variant=%s entries=%zu core=%zu bytes; identity unchanged\n",
                variant ? "original7517" : "backportEB17", patch_count, code_size);
    }
    original_branch = false;
    mcd_self = saved;
}

int main(int argc, char **argv) {
    assert(argc == 2 || argc == 3);
    image = fopen(argv[1], "rb");
    assert(image);
    game_pid = 42;
    assert(build_matches(game_pid));
    /* A closed game must never look alive through stale buffer contents. */
    unsigned char stale[sizeof(prologue)];
    for (int value = 0; value < 256; ++value) {
        memset(stale, value, sizeof(stale));
        silent_reads = true;
        assert(mcd_mem_read(game_pid, 0x4ab1120, stale, sizeof(stale)));
        silent_reads = false;
    }
    silent_reads = true;
    assert(!build_matches(game_pid));
    silent_reads = false;
    for (size_t size = 1; size <= sizeof(stale); ++size)
        assert(!mcd_mem_read(game_pid, 0x4ab1120, stale, size) && !memcmp(stale, prologue, size));
    process_checks();
    assert(core_prepare() == 0);
    for (size_t i = 0; i < patch_count; ++i)
        assert(memory_equal(game_pid, patches[i].address, patches[i].expected, patches[i].size));
    /* AccountLink adapter: all seven interface slots patched from the exact
     * native pointers in the runtime image, the 514fc10 completion core is a
     * prologue jump, callees are pinned, and owner/session data is exact. */
    {
        static const uintptr_t slots[7] = {
            0x9f810e8 + 0x18, 0x9f810e8 + 0x20, 0x9f810e8 + 0x28, 0x9f810e8 + 0x30,
            0x9f810e8 + 0x38, 0x9f810e8 + 0x40, 0x9f810e8 + 0x48
        };
        static const uint64_t originals[7] = {
            0x5150bb0, 0x5151010, 0x5151090, 0x51511a0, 0x5151320, 0x51513b0, 0x5151290
        };
        for (size_t s = 0; s < 7; ++s) {
            bool found = false;
            for (size_t i = 0; i < patch_count; ++i) {
                patch *p = &patches[i];
                if (p->address != slots[s]) continue;
                uint64_t expected, hook;
                memcpy(&expected, p->expected, sizeof(expected));
                memcpy(&hook, p->replacement, sizeof(hook));
                assert(expected == originals[s] && hook == account_link_targets[s]);
                assert(hook >= CORE_CODE && hook < CORE_CODE + CORE_CODE_SIZE);
                found = true;
            }
            assert(found);
        }
        bool core_found = false;
        for (size_t i = 0; i < patch_count; ++i) {
            patch *p = &patches[i];
            if (p->address == 0x514fc10) {
                assert(p->size == sizeof(prologue) && p->replacement[0] == 0xe9);
                int32_t d;
                memcpy(&d, p->replacement + 1, sizeof(d));
                assert((uintptr_t)(p->address + 5 + d) == account_link_targets[7]);
                core_found = true;
            }
            if (p->address == 0x9f810e8 + 0x50) assert(false); /* beyond-interface slot never patched */
        }
        assert(core_found);
        /* Credential chain uses the native subsystem lookup, pinned before any
         * write; retired XBL identity helpers are no longer referenced. */
        static const unsigned char pin_3a26c00[] = {
            0x48,0x85,0xf6,0x0f,0x84,0xb1,0x01,0x00,0x00,0x55,0x48,0x89,0xe5
        };
        bool lookup_pinned = false;
        for (size_t i = 0; i < patch_count; ++i) {
            patch *p = &patches[i];
            assert(p->address != 0x4c1ff40 && p->address != 0x4c1a320);
            if (p->address != 0x3a26c00) continue;
            assert(p->size == sizeof(pin_3a26c00));
            assert(!memcmp(p->expected, pin_3a26c00, sizeof(pin_3a26c00)));
            assert(!memcmp(p->replacement, pin_3a26c00, sizeof(pin_3a26c00)));
            lookup_pinned = true;
        }
        assert(lookup_pinned);
        assert(code_size <= CORE_CODE_SIZE);
        /* Owner wide id and zeroed session bytes at the pinned data offsets. */
        for (size_t i = 0; mcd_self.id[i]; ++i) {
            assert(data[0x400 + i * 2] == (unsigned char)mcd_self.id[i] && !data[0x400 + i * 2 + 1]);
        }
        assert(!data[0x400 + strlen(mcd_self.id) * 2]);
        uint32_t owner_num;
        memcpy(&owner_num, data + 0x4a0 + 0x44, sizeof(owner_num));
        assert(owner_num == strlen(mcd_self.id) + 1);
        for (size_t i = 0; i < 0x44; ++i) assert(!data[0x4a0 + i]);
        /* Display name: wide at 0x800 with length at session+0x48, and the
         * NUL-padded 16-byte sceNpGetOnlineId value at 0x380. */
        size_t name_len = strlen(mcd_self.name);
        uint32_t name_num;
        memcpy(&name_num, data + 0x4a0 + 0x48, sizeof(name_num));
        assert(name_num == name_len + 1);
        for (size_t i = 0; i <= name_len; ++i) {
            assert(data[0x800 + i * 2] == (unsigned char)(i < name_len ? mcd_self.name[i] : 0));
            assert(!data[0x800 + i * 2 + 1]);
        }
        for (size_t i = 0; i < 16; ++i)
            assert(data[0x380 + i] == (unsigned char)(i < name_len ? mcd_self.name[i] : 0));
        printf("account-link plan: code=%zu/%u entries present; owner wide/session/display data exact\n",
               code_size, CORE_CODE_SIZE);
    }
    /* Insufficient approved cave space must fail before creating any hook. */
    size_t saved_code_size = code_size, saved_patch_count = patch_count;
    code_size = CORE_CODE_SIZE - 1;
    assert(network_publication_prepare() == -1 && code_size == CORE_CODE_SIZE - 1);
    assert(patch_count == saved_patch_count && writes == 0);
    code_size = saved_code_size;
    readiness_checks();
    reject_before_write_checks();
    const size_t core_entries = patch_count;
    const size_t lan_code_size = code_size;
    if (argc == 3) export_core(argv[2]);
    admission_checks();
    /* Counted anew for every process. */
    assert(!settled(7, 1000) && !settled(7, 20999) && settled(7, 21000) && !settled(8, 90000) && !settled(-1, 95000) &&
           !settled(8, 109999) && settled(8, 129999));
    printf("patcher checks passed: %zu core entries, %zu core bytes; signature/UDP/admission model only\n", core_entries, lan_code_size);
    offline_checks(argc == 3 ? argv[2] : NULL);
    plan_free();
    fclose(image);
    return 0;
}
