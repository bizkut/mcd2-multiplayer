#include "host_patch.h"

/* This bounded parser is compiled both into the payload tests and, without
 * libc or payload addresses, into the game's private executable cave. */
typedef struct { const uint16_t *p; int32_t n; } host_view;

static int host_view_of(const mcd_host_fstring *s, int32_t limit, host_view *out) {
    if (!s || s->length < 0 || s->length > limit || s->capacity < s->length) return 0;
    out->p = s->data;
    out->n = s->length ? s->length - 1 : 0;
    if (s->length && (!s->data || s->data[out->n])) return 0;
    for (int32_t i = 0; i < out->n; ++i) if (!s->data[i]) return 0;
    return 1;
}

static int host_equal(host_view value, const volatile char *id, int fold) {
    int32_t i = 0;
    for (; i < MCD_HOST_ADMISSION_ID_CAP; ++i) {
        unsigned char c = (unsigned char)id[i];
        if (!c) return i == value.n;
        if (i >= value.n) return 0;
        uint16_t d = value.p[i];
        if (fold) {
            if (c >= 'A' && c <= 'Z') c += 'a' - 'A';
            if (d >= 'A' && d <= 'Z') d += 'a' - 'A';
        }
        if (d != c) return 0;
    }
    return 0;
}

static int host_key(host_view value, const char *key) {
    int32_t i = 0;
    while (key[i]) {
        if (i >= value.n) return 0;
        uint16_t c = value.p[i];
        if (c >= 'A' && c <= 'Z') c += 'a' - 'A';
        unsigned char k = (unsigned char)key[i];
        if (k >= 'A' && k <= 'Z') k += 'a' - 'A';
        if (c != k) return 0;
        ++i;
    }
    return i == value.n;
}

static int host_match(const volatile mcd_host_admission_table *table,
                             const mcd_host_fstring *options,
                             const mcd_host_fstring *address,
                             const mcd_host_fstring *net_id) {
    host_view opts, addr, net, fields[3] = {{0}};
    if (!table || !host_view_of(options, 4096, &opts) ||
        !host_view_of(address, 22, &addr) ||
        !host_view_of(net_id, MCD_HOST_ADMISSION_ID_CAP, &net)) return 0;
    static const char loopback[] = "127.0.0.1:";
    if (addr.n < 11 || addr.n > 15) return 0;
    for (int32_t i = 0; i < 10; ++i) if (addr.p[i] != (unsigned char)loopback[i]) return 0;
    if (addr.p[10] == '0') return 0;
    unsigned port = 0;
    for (int32_t i = 10; i < addr.n; ++i) {
        if (addr.p[i] < '0' || addr.p[i] > '9') return 0;
        port = port * 10 + addr.p[i] - '0';
    }
    if (!port || port > 65535) return 0;
    unsigned seen = 0;
    for (int32_t i = 0; i < opts.n;) {
        if (opts.p[i++] != '?') return 0;
        int32_t start = i;
        while (i < opts.n && opts.p[i] != '?' && opts.p[i] != '=') ++i;
        host_view key = {opts.p + start, i - start};
        int field = host_key(key, "PrimaryUserId") ? 0 :
                    host_key(key, "PartyUserId") ? 1 :
                    host_key(key, "ActiveCharacter") ? 2 : -1;
        int has_value = i < opts.n && opts.p[i] == '=';
        if (has_value) ++i;
        start = i;
        while (i < opts.n && opts.p[i] != '?') ++i;
        if (field < 0) continue;
        if (!has_value || (seen & (1u << field))) return 0;
        seen |= 1u << field;
        fields[field].p = opts.p + start;
        fields[field].n = i - start;
    }
    if (seen != 7) return 0;
    uint32_t sequence = table->sequence, count = table->count;
    if (!sequence || (sequence & 1) || count > MCD_HOST_ADMISSION_MAX) return 0;
    for (uint32_t i = 0; i < count; ++i) {
        const volatile mcd_host_admission_member *m = &table->members[i];
        if (m->port == port &&
            host_equal(fields[0], m->primary_id, 0) &&
            host_equal(fields[1], m->party_user_id, 0) &&
            host_equal(fields[2], m->character_id, 1) &&
            host_equal(net, m->net_id, 0))
            return table->sequence == sequence ? (int)i + 1 : 0;
    }
    return 0;
}

int mcd_host_admission_check(const volatile mcd_host_admission_table *table,
                             const mcd_host_fstring *options,
                             const mcd_host_fstring *address,
                             const mcd_host_fstring *net_id) {
    return host_match(table, options, address, net_id) != 0;
}

int mcd_host_admission_live_check(const volatile mcd_host_admission_table *table,
                                  const mcd_host_fstring *options,
                                  const mcd_host_fstring *address,
                                  const mcd_host_fstring *net_id, int kind,
                                  const mcd_host_admission_player *players, size_t count) {
    if (!table || count > MCD_HOST_ADMISSION_MAX || (count && !players)) return 0;
    uint32_t sequence = table->sequence;
    int slot = host_match(table, options, address, net_id);
    if (!slot) return 0;
    const volatile mcd_host_admission_member *m = &table->members[slot - 1];
    int guest = (m->flags & MCD_HOST_ADMISSION_GUEST) != 0;
    if (kind != guest) return 0;
    for (size_t i = 0; i < count; ++i) {
        host_view character, existing_id;
        if (!host_view_of(&players[i].character_id, MCD_HOST_ADMISSION_ID_CAP, &character)) return 0;
        if (!host_equal(character, m->character_id, 1)) continue;
        if (guest || !host_view_of(&players[i].net_id, MCD_HOST_ADMISSION_ID_CAP, &existing_id) ||
            !host_equal(existing_id, m->net_id, 0)) return 0;
    }
    return sequence && !(sequence & 1) && table->sequence == sequence;
}

int mcd_host_hero_remove(void *map, const mcd_host_fstring *character_id,
                         mcd_host_hero_erase erase) {
    host_view id;
    if (!map || !erase || !host_view_of(character_id, MCD_HOST_ADMISSION_ID_CAP, &id) || !id.n)
        return 0;
    return erase(map, character_id);
}

int mcd_host_owner_key_allowed(unsigned kind, int network_id_valid) {
    return kind == 1 || (kind == 0 && network_id_valid);
}

#ifdef MCD_HOST_GAME_GLUE
/* This exact FUniqueNetIdString layout is proved by factory 0x44829b0 and
 * ToString 0x4484440. No unbounded native allocation/copy occurs here. */
static int host_native_id(const unsigned char *id, mcd_host_fstring *out) {
    out->data = 0;
    out->length = out->capacity = 0;
    if (!id || id[0x18] != 0) return 0;
    uintptr_t object = *(const uintptr_t *)(id + 8);
    if (!object) return 1;
    if (*(const uintptr_t *)object != 0x9c5cbe0) return 0;
    const mcd_host_fstring *value = (const mcd_host_fstring *)(object + 0x18);
    host_view bounded;
    if (!host_view_of(value, MCD_HOST_ADMISSION_ID_CAP, &bounded)) return 0;
    if (bounded.n) {
        uint64_t type = *(const uint64_t *)(object + 0x28);
        if (!((unsigned char (*)(uint64_t, uintptr_t))0x6516c0)(type, 0x8b8fe6a)) return 0;
    }
    *out = *value;
    return 1;
}

int mcd_host_admission_game(uintptr_t game_mode, const mcd_host_fstring *options,
                             const mcd_host_fstring *address, const unsigned char *id) {
    mcd_host_fstring value;
    if (!host_native_id(id, &value)) return 0;
    int kind = *(const volatile int32_t *)MCD_HOST_ADMISSION_KIND_ADDRESS;
    if (kind < 0 || kind > 1) return 0;
    const volatile mcd_host_admission_table *table =
        (const volatile mcd_host_admission_table *)MCD_HOST_ADMISSION_ADDRESS;
    uint32_t sequence = table->sequence;
    int slot = host_match(table, options, address, &value);
    if (!slot || kind != ((table->members[slot - 1].flags & MCD_HOST_ADMISSION_GUEST) != 0))
        return 0;
    uintptr_t world = ((uintptr_t (*)(uintptr_t))0x2e67be0)(game_mode);
    if (!world) return 0;
    uintptr_t array = *(const uintptr_t *)(world + 0x268);
    int32_t count = *(const int32_t *)(world + 0x270);
    if (count < 0 || count > MCD_HOST_ADMISSION_MAX || (count && !array)) return 0;
    mcd_host_admission_player players[MCD_HOST_ADMISSION_MAX];
    size_t used = 0;
    uintptr_t type = ((uintptr_t (*)(void))0x470af20)();
    for (int32_t i = 0; i < count; ++i) {
        uintptr_t pc = ((uintptr_t (*)(uintptr_t))0x8c9090)(array + (uintptr_t)i * 8);
        if (!pc || (*(const uint32_t *)(pc + 8) & 0x40000000)) continue;
        uintptr_t state = *(const uintptr_t *)(pc + 0x2b0);
        if (!state) continue;
        if (!((unsigned char (*)(uintptr_t, uintptr_t))0x7e3080)(pc + 0x2b0, type)) return 0;
        players[used].character_id = *(const mcd_host_fstring *)(state + 0x378);
        players[used].net_id = (mcd_host_fstring){0};
        host_view character;
        if (!host_view_of(&players[used].character_id, MCD_HOST_ADMISSION_ID_CAP, &character)) return 0;
        if (host_equal(character, table->members[slot - 1].character_id, 1) &&
            !host_native_id((const unsigned char *)(state + 0x2b8), &players[used].net_id))
            return 0;
        ++used;
    }
    return mcd_host_admission_live_check(table, options, address, &value, kind, players, used) &&
           table->sequence == sequence;
}

/* Match the native PreLoginAsync completion ABI without invoking an unknown
 * game-mode implementation. The callback belongs to the native control handler. */
extern const uint16_t mcd_host_admission_error[];
void mcd_host_async_denied(const unsigned char *completion) {
    mcd_host_fstring error = {0};
    ((void (*)(mcd_host_fstring *, const uint16_t *))0x4630b0)(&error, mcd_host_admission_error);
    if (*(const int32_t *)(completion + 8)) {
        uintptr_t object = *(const uintptr_t *)completion;
        if (object) {
            uintptr_t invoke = (*(const uintptr_t *const *)object)[0x68 / 8];
            ((void (*)(uintptr_t, const mcd_host_fstring *))invoke)(object, &error);
        }
    }
    if (error.data) ((void (*)(const void *))0x4b6b70)(error.data);
}

int mcd_host_logout_game(void *map, const mcd_host_fstring *character_id) {
    return mcd_host_hero_remove(map, character_id, (mcd_host_hero_erase)0x4e9a580);
}

int mcd_host_bulk_key_allowed(const unsigned char *key) {
    unsigned kind = key[0x20];
    int valid = 0;
    if (kind == 0) {
        if (key[0x18] == 0) {
            uintptr_t object = *(const uintptr_t *)(key + 8);
            if (object) {
                uintptr_t is_valid = (*(const uintptr_t *const *)object)[0x30 / 8];
                valid = ((unsigned char (*)(uintptr_t))is_valid)(object) != 0;
            }
        } else if (key[0x18] == 1) {
            valid = (*(const uint32_t *)(key + 8) & 0xffffff) != 0;
        }
    }
    return mcd_host_owner_key_allowed(kind, valid);
}

/* Retail code builds the quest and task lists for guests and applies them, but
 * its update (0x6095d00 for quests) runs only on a dedicated server. Copy changed
 * states on the game thread. The cursor spreads the ~900 tasks over ticks. */
#define PTR(a, o) (*(uintptr_t *)((a) + (o)))
#define INT(a, o) (*(int32_t *)((a) + (o)))
#define QUEST_TASKS_PER_TICK 32

static void quest_array_assign(uintptr_t to, uintptr_t from, int size, uintptr_t copy) {
    int n = INT(from, 8);
    INT(to, 8) = n;
    if (!n && !INT(to, 12)) return;
    ((void (*)(int, int, int, int, uintptr_t, int, uintptr_t))0x426840)(
        size, 8, n, INT(to, 12), to, n, to + 12);
    ((void (*)(uintptr_t, uintptr_t, int))copy)(PTR(to, 0), PTR(from, 0), n);
}

static int quest_state_copy(unsigned char *to, const unsigned char *from) {
    int changed = 0;
    for (int i = 0; i < 3; ++i) {
        changed |= to[i] ^ from[i];
        to[i] = from[i];
    }
    return changed;
}

static void quest_item_dirty(uintptr_t list, uintptr_t item) {
    ++INT(item, 4);
    if (++INT(list, 0x54) == -1) INT(list, 0x54) = 0;
    *(int64_t *)(list + 0xf8) = -1;
}

void mcd_host_quest_sync(uintptr_t instance) {
    uintptr_t at = instance;
    if (!at || !(at = PTR(at, 0x30)) || !(at = PTR(at, 0x2c0)) || !PTR(at, 0x38) ||
        !(at = PTR(at, 0x1a8)) || PTR(PTR(at, 0), 0x868) != 0x5fbf150) return;
    uintptr_t runner = PTR(at, 0x488);
    if (!runner || (INT(runner, 8) & 0x40000000)) return;

    uintptr_t list = runner + 0x4d8, item = PTR(list, 0x108);
    int count = INT(list, 0x110);
    if (count != INT(runner, 0x4d0)) return;
    for (int i = 0; i < count; ++i, item += 0x28) {
        uintptr_t quest = PTR(PTR(runner, 0x4c8), (uintptr_t)i * 8);
        if (!quest || *(uint16_t *)(item + 0xc) != i) continue;
        int n = INT(quest, 0x70), changed = n != INT(item, 0x20);
        for (int k = 0; !changed && k < n; ++k) {
            uintptr_t a = PTR(quest, 0x68) + (uintptr_t)k * 16, b = PTR(item, 0x18) + (uintptr_t)k * 16;
            changed = PTR(a, 0) != PTR(b, 0) || *(unsigned char *)(a + 8) != *(unsigned char *)(b + 8);
        }
        if (changed) quest_array_assign(item + 0x18, quest + 0x68, 16, 0x3b05640);
        if (quest_state_copy((unsigned char *)(item + 0xe), (unsigned char *)(quest + 0x60)) | changed)
            quest_item_dirty(list, item);
    }

    list = runner + 0x600;
    count = INT(list, 0x110);
    uint32_t *cursor = (uint32_t *)0xaf1380c;
    for (int i = 0; i < QUEST_TASKS_PER_TICK && i < count; ++i) {
        if (*cursor >= (uint32_t)count) *cursor = 0;
        item = PTR(list, 0x108) + (uintptr_t)(*cursor)++ * 0x28;
        int name = *(uint16_t *)(item + 0xc);
        if (name >= INT(runner, 0x920)) continue;
        uint64_t key = PTR(PTR(runner, 0x918), (uintptr_t)name * 8);
        uintptr_t task = ((uintptr_t (*)(uintptr_t, uint64_t *))PTR(PTR(runner, 0), 0x7f8))(runner, &key);
        if (!task) continue;
        int n = INT(task, 0x78), changed = INT(item, 0x14) ^ INT(task, 0x68);
        INT(item, 0x14) = INT(task, 0x68);
        if (n != INT(item, 0x20) ||
            !((unsigned char (*)(uintptr_t, uintptr_t, int))0x529c9f0)(PTR(item, 0x18), PTR(task, 0x70), n)) {
            ((void (*)(uintptr_t, int))0x49b910)(PTR(item, 0x18), INT(item, 0x20));
            quest_array_assign(item + 0x18, task + 0x70, 0x28, 0x4f3c170);
            changed = 1;
        }
        if (quest_state_copy((unsigned char *)(item + 0xe), (unsigned char *)(task + 0x38)) | changed)
            quest_item_dirty(list, item);
    }
}
#else
#include "host_stubs_data.h"
#include <limits.h>
#include <string.h>

#define STUB_BASE ((uintptr_t)0x0828e800)
#define SERVICE_PTR ((uintptr_t)0x0af13800)

static void le32(unsigned char out[4], uint32_t value) {
    for (size_t i = 0; i < 4; ++i) out[i] = (unsigned char)(value >> (i * 8));
}
static void le64(unsigned char out[8], uint64_t value) {
    for (size_t i = 0; i < 8; ++i) out[i] = (unsigned char)(value >> (i * 8));
}
static int pointer(mcd_host_patch_add add, uintptr_t at, uintptr_t from, uintptr_t to) {
    unsigned char old[8], replacement[8];
    le64(old, from); le64(replacement, to);
    return add(at, old, replacement, sizeof(old));
}
static int branch(mcd_host_patch_add add, uintptr_t from, uintptr_t to,
                  const unsigned char *expected, size_t size, unsigned char opcode) {
    int64_t delta = (int64_t)to - (int64_t)(from + 5);
    if (size < 5 || size > 7 || delta < INT32_MIN || delta > INT32_MAX) return -1;
    unsigned char bytes[7] = {0, 0, 0, 0, 0, 0x90, 0x90};
    bytes[0] = opcode;
    le32(bytes + 1, (uint32_t)(int32_t)delta);
    return add(from, expected, bytes, size);
}
static int service_load(mcd_host_patch_add add, uintptr_t at,
                        const unsigned char expected[7]) {
    int64_t delta = (int64_t)SERVICE_PTR - (int64_t)(at + 7);
    if (delta < INT32_MIN || delta > INT32_MAX) return -1;
    /* Both new server persistence sites load RBX, not the old image's R14. */
    unsigned char bytes[7] = {0x48, 0x8b, 0x1d, 0, 0, 0, 0};
    le32(bytes + 3, (uint32_t)(int32_t)delta);
    return add(at, expected, bytes, sizeof(bytes));
}

int mcd_host_patches_prepare(mcd_host_patch_add add) {
    if (!add || sizeof(mcd_host_stub_bytes) > 0x1800 ||
        sizeof(mcd_host_stub_constants) > MCD_HOST_CONSTANTS_SIZE) return -1;
    static const unsigned char empty_cave[0x1800] = {0};
    unsigned char code[0x1800] = {0}, data[32] = {0}, constants[MCD_HOST_CONSTANTS_SIZE] = {0};
    memcpy(code, mcd_host_stub_bytes, sizeof(mcd_host_stub_bytes));
    memcpy(constants, mcd_host_stub_constants, sizeof(mcd_host_stub_constants));
    memcpy(data + 24, "MCD2HOST", 8);
    /* Reserve/guard the entire HOST cave; these callbacks only collect a plan.
       No entry may be written until the caller validates the complete plan. */
    static const unsigned char unknown_kind[4] = {0xff,0xff,0xff,0xff};
    if (add(SERVICE_PTR, empty_cave, data, sizeof(data)) ||
        add(MCD_HOST_CONSTANTS_ADDRESS, empty_cave, constants, sizeof(constants)) ||
        add(STUB_BASE, empty_cave, code, sizeof(code)) ||
        add(MCD_HOST_ADMISSION_ADDRESS, empty_cave, empty_cave,
            sizeof(mcd_host_admission_table)) ||
        add(MCD_HOST_ADMISSION_KIND_ADDRESS, empty_cave, unknown_kind, sizeof(unknown_kind)))
        return -1;

    /* Enable only the three persistence subsystems, never dedicated-server mode. */
    if (pointer(add, 0x9d9e2b8, 0x4aaef00, 0x407ee0) ||
        pointer(add, 0x9e7fe88, 0x4aaef00, 0x407ee0) ||
        pointer(add, 0x9e88578, 0x4aaef00, 0x407ee0) ||
        pointer(add, 0x9e7fe90, 0x4e9de80, STUB_BASE) ||
        pointer(add, 0x9e86cd0, 0x4eb0720, STUB_BASE + 0x100)) return -1;

    static const struct {
        uintptr_t address;
        unsigned char old[2], replacement[2];
    } short_patches[] = {
        {0x4ebdfcc, {0x74,0x0b}, {0xeb,0x0b}}, /* OnLogin: common client base */
        {0x4ebe138, {0x74,0x2f}, {0x90,0x90}}, /* backend load; leave save flags on */
        {0x4ebe551, {0x74,0x02}, {0xeb,0x02}}, /* PreLogout: common client base */
        {0x4ebe74a, {0x74,0x03}, {0xeb,0x03}}, /* Logout: common client base */
        {0x4ebea01, {0x74,0x10}, {0xeb,0x10}}, /* save-all: common client base */
        {0x332afd9, {0x75,0x0f}, {0x90,0x90}}, /* pause only NM_Standalone */
        {0x5fbc626, {0x74,0x12}, {0x90,0x90}}, /* owner load error: no process exit */
        /* The HUD keys players by local slot, or by net id without a controller.
         * Only a host has controllers of remote guests, which became "Unknown":
         * use the PlayerState path and then its net id, as every client does. */
        {0x47034fd, {0x74,0x18}, {0x74,0xe2}}, /* pawn: no LocalPlayer -> PlayerState */
        {0x470342d, {0x74,0x32}, {0x74,0x4b}}, /* PlayerState: remote -> net id */
    };
    for (size_t i = 0; i < sizeof(short_patches)/sizeof(short_patches[0]); ++i)
        if (add(short_patches[i].address, short_patches[i].old,
                short_patches[i].replacement, 2)) return -1;

    /* Our own level reaches the HUD only through the level-up banner's handler,
     * at once. A joining guest's HUD table is emptied after that and the level is
     * lost ("LV.0"). Put it in the same batch as every other stat first; the
     * banner keeps its handler, or it shows its placeholder text. */
    static const unsigned char own_level[5] = {0xe8,0x6b,0xfd,0xd3,0xff};
    if (branch(add, 0x6117d50, STUB_BASE + 0x858, own_level, 5, 0xe8)) return -1;

    static const unsigned char load[7] = {0x49,0x8b,0x9f,0x18,1,0,0};
    static const unsigned char save[7] = {0x48,0x8b,0x99,0x18,1,0,0};
    if (service_load(add, 0x4ebcac0, load) ||
        service_load(add, 0x4ebd2cb, save)) return -1;
    /* New async server saving uses iface+0x120 for a different map. Never
       reinterpret the client's menu map: all server saves use the sync path. */
    static const unsigned char async_save[5] = {0xba,1,0,0,0};
    static const unsigned char sync_save[5] = {0xba,0,0,0,0};
    if (add(0x4ebe559, async_save, sync_save, sizeof(sync_save))) return -1;

    static const unsigned char key_call[5] = {0xe8,0xab,0x0a,0x00,0xff};
    static const unsigned char prologue[6] = {0x55,0x48,0x89,0xe5,0x41,0x57};
    if (branch(add, 0x4e60080, STUB_BASE + 0x780, key_call, 5, 0xe8) ||
        branch(add, 0x4ebdec0, STUB_BASE + 0x200, prologue, 6, 0xe9) ||
        branch(add, 0x4ebe5a0, STUB_BASE + 0x400, prologue, 6, 0xe9) ||
        branch(add, 0x4ebe3a0, STUB_BASE + 0x900, prologue, 6, 0xe9)) return -1;

    /* A remote guest has no LocalPlayer; the listener would read through null. */
    static const unsigned char excluded_call[5] = {0xe8,0x94,0xf2,0x39,0xff};
    /* Guests own a controller here, which retail clients never see for others. */
    static const unsigned char announce_call[5] = {0xe8,0x44,0x47,0x0a,0xff};
    static const unsigned char widget_owner[5] = {0x4c,0x89,0xff,0xe8,0xd6};
    if (branch(add, 0x50e4167, STUB_BASE + 0x7c0, excluded_call, 5, 0xe8) ||
        branch(add, 0x47095a7, STUB_BASE + 0x7e0, announce_call, 5, 0xe8) ||
        branch(add, 0x4703772, STUB_BASE + 0x820, widget_owner, 5, 0xe9)) return -1;
    static const unsigned char quest_lists[5] = {0xe8,0x12,0x1e,0x37,0xfa};
    static const unsigned char enchanted[5] = {0xe8,0x43,0x97,0x6d,0xfa};
    static const unsigned char purchased[5] = {0xe8,0x08,0x29,0x6d,0xfa};
    if (branch(add, 0x608e2c9, STUB_BASE + 0x840, quest_lists, 5, 0xe8) ||
        branch(add, 0x5d26998, STUB_BASE + 0xa20, enchanted, 5, 0xe8) ||
        branch(add, 0x5d2d7d3, STUB_BASE + 0xa20, purchased, 5, 0xe8)) return -1;
    static const unsigned char level_up[5] = {0xe8,0x87,0xc6,0x83,0xfe};
    static const unsigned char threat[5] = {0xe8,0xd7,0xf2,0x7b,0xfe};
    if (branch(add, 0x56244a4, STUB_BASE + 0x80, level_up, 5, 0xe8) ||
        branch(add, 0x56a1854, STUB_BASE + 0x80, threat, 5, 0xe8)) return -1;
    static const unsigned char damage_number[5] = {0xe8,0x55,0x3d,0x7b,0xfe};
    if (branch(add, 0x56acdd6, STUB_BASE + 0x340, damage_number, 5, 0xe8)) return -1;
    static const unsigned char checkpoint[5] = {0xe8,0x3b,0x11,0x00,0x00};
    if (branch(add, 0x5123940, STUB_BASE + 0x180, checkpoint, 5, 0xe8)) return -1;
    /* The picture of a typed actor (four callers), then the drop effect and the glow. */
    static const unsigned char picture[4][5] = {{0xe8,0x6e,0xb3,0xe5,0xfe}, {0xe8,0xe3,0xab,0xe5,0xfe},
                                                {0xe8,0xf1,0xa8,0xe5,0xfe}, {0xe8,0x35,0xa7,0xe5,0xfe}};
    static const uintptr_t picture_at[4] = {0x50057bd, 0x5005f48, 0x500623a, 0x50063f6};
    for (size_t i = 0; i < 4; i++)
        if (branch(add, picture_at[i], STUB_BASE + 0x390, picture[i], 5, 0xe8)) return -1;
    static const unsigned char drop[6] = {0xff,0x90,0x08,0x03,0x00,0x00};
    static const unsigned char glow[7] = {0x41,0xff,0x92,0x08,0x03,0x00,0x00};
    if (branch(add, 0x525df38, STUB_BASE + 0x6e0, drop, 6, 0xe8) ||
        branch(add, 0x525eac5, STUB_BASE + 0x6e0, glow, 7, 0xe8)) return -1;

    /* Preserve native PreLoginAsync and all its error/version checks. Its two
       native address-format calls alone must include the peer proxy port. */
    static const unsigned char address_old[5] = {0x31,0xd2,0x4c,0x89,0xf7};
    static const unsigned char address_new[5] = {0xb2,0x01,0x4c,0x89,0xf7};
    static const unsigned char prelogin_entry[6] = {0x55,0x48,0x89,0xe5,0x41,0x57};
    if (add(0x3af9073, address_old, address_new, sizeof(address_old)) ||
        add(0x3af9545, address_old, address_new, sizeof(address_old)) ||
        branch(add, 0x5fbf150, STUB_BASE + 0x680, prelogin_entry, 6, 0xe9)) return -1;
    static const unsigned char async_call[6] = {0xff,0x90,0x70,0x08,0,0};
    static const unsigned char remove_by_key[5] = {0xe8,0x63,0x6b,0xfd,0xff};
    if (branch(add, 0x3af909c, STUB_BASE + 0x490, async_call, 6, 0xe8) || /* JoinSplit */
        branch(add, 0x3af956a, STUB_BASE + 0x480, async_call, 6, 0xe8) || /* Login */
        branch(add, 0x4ebe768, STUB_BASE + 0x500, remove_by_key, 5, 0xe8) ||
        branch(add, 0x4e952d0, STUB_BASE + 0x280, prelogin_entry, 6, 0xe9) ||
        branch(add, 0x4eb30b0, STUB_BASE + 0x300, prelogin_entry, 6, 0xe9)) return -1;
    /* These debug-only admissions bypass PreLogin entirely. Always retain the
       native unsupported-message rejection path, even if its runtime CVar flips. */
    static const unsigned char no_pawn[6] = {0x0f,0x84,0x47,0x02,0,0};
    static const unsigned char no_pawn_split[6] = {0x0f,0x84,0x6b,0x01,0,0};
    if (branch(add, 0x3af83c9, 0x3af8616, no_pawn, 6, 0xe9) ||
        branch(add, 0x3af84ae, 0x3af861f, no_pawn_split, 6, 0xe9)) return -1;
    /* No GameMode must not mean accepted: native fallback completes with an
       empty error and otherwise bypasses both virtual-call-site guards. */
    static const unsigned char null_mode[7] = {0x83,0xbd,0x08,0xfd,0xff,0xff,0};
    if (branch(add, 0x3af95a2, STUB_BASE + 0x40, null_mode, 7, 0xe9) ||
        branch(add, 0x3af96e6, STUB_BASE + 0x60, null_mode, 7, 0xe9)) return -1;

    static const unsigned char zero4[4] = {0}, one4[4] = {1,0,0,0};
    static const unsigned char zero1[1] = {0}, one1[1] = {1};
    if (add(0xad79ab0, zero4, one4, 4) || add(0xad79ac8, zero1, one1, 1)) return -1;
    /* p.NetEnableMoveCombining. A guest puts two frames into one move to save data. A hosting
     * console steps the guest's animation once per move, so it moved at 30 Hz on the host's screen. */
    if (add(0xaa90494, one4, zero4, 4)) return -1;
    /* Map-specific streaming override remains absent without runtime evidence. */
    return pointer(add, 0x9946108, 0x32f7df0, STUB_BASE + 0x510);
}

static size_t host_id_length(const char id[MCD_HOST_ADMISSION_ID_CAP]) {
    size_t n = 0;
    for (; n < MCD_HOST_ADMISSION_ID_CAP; ++n) {
        unsigned char c = (unsigned char)id[n];
        if (!c) return n;
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.'))
            return MCD_HOST_ADMISSION_ID_CAP;
    }
    return n;
}

static int host_character_same(const char *a, const char *b) {
    for (size_t i = 0; i < MCD_HOST_ADMISSION_ID_CAP; ++i) {
        unsigned char x = (unsigned char)a[i], y = (unsigned char)b[i];
        if (x >= 'A' && x <= 'Z') x += 'a' - 'A';
        if (y >= 'A' && y <= 'Z') y += 'a' - 'A';
        if (x != y) return 0;
        if (!x) return 1;
    }
    return 0;
}

int mcd_host_admission_encode(mcd_host_admission_table *out,
                              const mcd_host_admission_member *members,
                              size_t count, uint32_t sequence) {
    if (!out || (count && !members) || count > MCD_HOST_ADMISSION_MAX ||
        !sequence || (sequence & 1)) return -1;
    for (size_t i = 0; i < count; ++i) {
        const mcd_host_admission_member *m = &members[i];
        size_t p = host_id_length(m->primary_id), u = host_id_length(m->party_user_id),
               c = host_id_length(m->character_id), n = host_id_length(m->net_id);
        if (!m->port || m->flags > MCD_HOST_ADMISSION_GUEST ||
            !p || p == MCD_HOST_ADMISSION_ID_CAP ||
            !u || u == MCD_HOST_ADMISSION_ID_CAP ||
            !c || c == MCD_HOST_ADMISSION_ID_CAP || n == MCD_HOST_ADMISSION_ID_CAP ||
            ((m->flags & MCD_HOST_ADMISSION_GUEST) ? n != 0 :
             (!n || strcmp(m->net_id, m->primary_id)))) return -1;
    }
    for (size_t i = 0; i < count; ++i) {
        const mcd_host_admission_member *m = &members[i];
        int root = !(m->flags & MCD_HOST_ADMISSION_GUEST);
        for (size_t j = 0; j < count; ++j) {
            const mcd_host_admission_member *other = &members[j];
            if (!(other->flags & MCD_HOST_ADMISSION_GUEST) &&
                other->port == m->port && !strcmp(other->primary_id, m->primary_id)) root = 1;
            if (j >= i) continue;
            if (!strcmp(other->party_user_id, m->party_user_id) ||
                host_character_same(other->character_id, m->character_id) ||
                (m->net_id[0] && !strcmp(other->net_id, m->net_id)) ||
                ((other->port == m->port) !=
                 (!strcmp(other->primary_id, m->primary_id)))) return -1;
        }
        if (!root) return -1;
    }
    memset(out, 0, sizeof(*out));
    out->sequence = sequence;
    out->count = (uint32_t)count;
    if (count) memcpy(out->members, members, count * sizeof(*members));
    return 0;
}
#endif
