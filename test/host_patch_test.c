#include "host_patch.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define IMAGE_BASE ((uintptr_t)0x400000)
#define IMAGE_END ((uintptr_t)0xaf14000)
#define HOST_CODE ((uintptr_t)0x828e800)
#define HOST_DATA ((uintptr_t)0xaf13800)
#define MAX_PATCHES 64
#define MAX_BYTES 0x1800

/* Own every callback buffer: the generator intentionally supplies stack data.
 * Validation is a separate, read-only phase; no write callback exists here. */
static struct patch {
    uintptr_t at;
    size_t size;
    unsigned char expected[MAX_BYTES], replacement[MAX_BYTES];
} plan[MAX_PATCHES];
static int calls, fail_at;
static size_t count;

static int collect(uintptr_t at, const void *expected, const void *replacement, size_t size) {
    ++calls;
    if (fail_at && calls == fail_at) return -1;
    assert(expected && replacement && size && size <= MAX_BYTES);
    assert(at >= IMAGE_BASE && at <= IMAGE_END - size);
    /* The CORE cave/data are owned by another planner. */
    assert(at + size <= 0x828de60 || at >= HOST_CODE);
    assert(at + size <= 0xaf12400 || at >= HOST_DATA);
    assert(count < MAX_PATCHES);
    for (size_t i = 0; i < count; ++i)
        assert(at + size <= plan[i].at || at >= plan[i].at + plan[i].size);
    plan[count].at = at;
    plan[count].size = size;
    memcpy(plan[count].expected, expected, size);
    memcpy(plan[count].replacement, replacement, size);
    ++count;
    return 0;
}

static int validate(FILE *image, int report) {
    unsigned char actual[MAX_BYTES];
    for (size_t i = 0; i < count; ++i) {
        assert(fseek(image, (long)(plan[i].at - IMAGE_BASE), SEEK_SET) == 0);
        if (fread(actual, 1, plan[i].size, image) != plan[i].size ||
            memcmp(actual, plan[i].expected, plan[i].size)) {
            if (report) fprintf(stderr, "signature mismatch at 0x%lx (%zu bytes)\n",
                                (unsigned long)plan[i].at, plan[i].size);
            return -1;
        }
    }
    return 0;
}

static uint64_t read_le64(const unsigned char *p) {
    uint64_t value = 0;
    for (size_t i = 0; i < 8; ++i) value |= (uint64_t)p[i] << (i * 8);
    return value;
}

static uint32_t read_le32(const unsigned char *p) {
    uint32_t value = 0;
    for (size_t i = 0; i < 4; ++i) value |= (uint32_t)p[i] << (i * 8);
    return value;
}
static const struct patch *find_patch(uintptr_t at) {
    for (size_t i = 0; i < count; ++i) if (plan[i].at == at) return &plan[i];
    assert(!"missing required patch");
    return NULL;
}
static uintptr_t relative_target(const struct patch *p) {
    assert(p->size >= 5 && (p->replacement[0] == 0xe8 || p->replacement[0] == 0xe9));
    return (uintptr_t)((int64_t)p->at + 5 + (int32_t)read_le32(p->replacement + 1));
}
static void admission_callsite_tests(const struct patch *code) {
    static const struct { uintptr_t site; uint32_t kind; } contexts[] = {
        {0x3af909c, 1}, /* Native JoinSplit builds delegate through 0x3afa100. */
        {0x3af956a, 0}, /* Native Login builds delegate through 0x3af9f80. */
    };
    for (size_t i = 0; i < sizeof(contexts) / sizeof(contexts[0]); ++i) {
        uintptr_t target = relative_target(find_patch(contexts[i].site));
        assert(target >= HOST_CODE && target + 6 <= HOST_CODE + code->size);
        const unsigned char *entry = code->replacement + target - HOST_CODE;
        assert(entry[0] == 0x41 && entry[1] == 0xbb); /* MOV R11D, message kind */
        assert(read_le32(entry + 2) == contexts[i].kind);
    }
    uintptr_t remove = relative_target(find_patch(0x4ebe768));
    assert(remove >= HOST_CODE && remove + 9 <= HOST_CODE + code->size);
    static const unsigned char id_from_frame[] = {0x48,0x8d,0x75,0x90};
    assert(memcmp(code->replacement + remove - HOST_CODE,
                  id_from_frame, sizeof(id_from_frame)) == 0); /* RSI = &FString[rbp-0x70] */
    static const struct { uintptr_t site, resume; } null_modes[] = {
        {0x3af95a2, 0x3af95e1}, {0x3af96e6, 0x3af9725}
    };
    for (size_t i = 0; i < sizeof(null_modes) / sizeof(null_modes[0]); ++i) {
        const struct patch *p = find_patch(null_modes[i].site);
        assert(p->size == 7 && p->expected[0] == 0x83 && p->expected[1] == 0xbd);
        uintptr_t target = relative_target(p);
        assert(target >= HOST_CODE && target + 17 <= HOST_CODE + code->size);
        const unsigned char *entry = code->replacement + target - HOST_CODE;
        static const unsigned char delegate_from_frame[] = {0x48,0x8d,0xbd,0,0xfd,0xff,0xff};
        assert(!memcmp(entry, delegate_from_frame, sizeof(delegate_from_frame)));
        assert(entry[7] == 0xe8 && entry[12] == 0xe9);
        uintptr_t resume = (uintptr_t)((int64_t)target + 17 + (int32_t)read_le32(entry + 13));
        assert(resume == null_modes[i].resume);
    }

    const unsigned char *gate = code->replacement + 0x4a0;
    static const unsigned char sync_guard[] = {0x48,0x81,0xb8,0x68,8,0,0,0x50,0xf1,0xfb,5};
    static const unsigned char async_guard[] = {0x48,0x81,0xb8,0x70,8,0,0,0x70,0xc3,0x32,3};
    int sync_at = -1, async_at = -1, call_at = -1;
    for (int i = 0; i < 80; ++i) {
        if (!memcmp(gate + i, sync_guard, sizeof(sync_guard))) sync_at = i;
        if (!memcmp(gate + i, async_guard, sizeof(async_guard))) async_at = i;
        static const unsigned char dispatch[] = {0xff,0x90,0x70,8,0,0};
        if (!memcmp(gate + i, dispatch, sizeof(dispatch))) call_at = i;
    }
    assert(sync_at >= 0 && async_at > sync_at && call_at > async_at);
    assert(gate[sync_at + sizeof(sync_guard)] == 0x75); /* JNE => native completion error */
    assert(gate[async_at + sizeof(async_guard)] == 0x75);
}

static mcd_host_fstring wide(const char *text, uint16_t *out, size_t capacity) {
    size_t length = strlen(text);
    assert(length < capacity);
    for (size_t i = 0; i <= length; ++i) out[i] = (unsigned char)text[i];
    mcd_host_fstring result = {out, (int32_t)(length + 1), (int32_t)capacity};
    return result;
}

/* Native-boundary fixture, not execution of the UE hash map. The game calls the
 * same bounded single-character operation with native erase 0x4e9a580. */
typedef struct {
    mcd_host_fstring id, net_id;
    int present, progress;
} fixture_hero;
typedef struct { fixture_hero heroes[2]; } fixture_map;

static int fixture_same(const mcd_host_fstring *a, const mcd_host_fstring *b) {
    if (a->length != b->length) return 0;
    for (int32_t i = 0; i < a->length; ++i) {
        uint16_t x = a->data[i], y = b->data[i];
        if (x >= 'A' && x <= 'Z') x += 'a' - 'A';
        if (y >= 'A' && y <= 'Z') y += 'a' - 'A';
        if (x != y) return 0;
    }
    return 1;
}
static fixture_hero *fixture_load(fixture_map *map, const mcd_host_fstring *id) {
    for (size_t i = 0; i < 2; ++i)
        if (map->heroes[i].present && fixture_same(&map->heroes[i].id, id)) return &map->heroes[i];
    return NULL;
}
static int fixture_erase(void *context, const mcd_host_fstring *id) {
    fixture_hero *hero = fixture_load(context, id);
    if (!hero) return 0;
    hero->present = 0;
    return 1;
}
static int fixture_save(fixture_map *map, const mcd_host_fstring *id, int progress) {
    fixture_hero *hero = fixture_load(map, id);
    if (!hero) return 0;
    hero->progress = progress;
    return 1;
}

static void guest_logout_tests(void) {
    uint16_t a[80], b[80], alias[80];
    mcd_host_fstring first = wide("guest-hero-a", a, 80);
    mcd_host_fstring second = wide("guest-hero-b", b, 80);
    mcd_host_fstring first_alias = wide("GUEST-HERO-A", alias, 80);
    fixture_map map = {{{first, {0}, 1, 10}, {second, {0}, 1, 20}}};
    assert(fixture_save(&map, &first, 11) == 1);
    assert(fixture_save(&map, &second, 21) == 1);
    assert(mcd_host_hero_remove(&map, &first_alias, fixture_erase) == 1);
    assert(fixture_load(&map, &first) == NULL);
    assert(fixture_load(&map, &second)->progress == 21);
    assert(fixture_save(&map, &second, 22) == 1);
    assert(fixture_load(&map, &second)->progress == 22);
    assert(fixture_save(&map, &first, 99) == 0);
    assert(mcd_host_hero_remove(&map, &second, fixture_erase) == 1);
    assert(fixture_load(&map, &second) == NULL);
}

typedef struct {
    fixture_map map;
    unsigned kinds[2];
    int local_slots[2], effects;
} fixture_owners;

static int fixture_owner_bulk(fixture_owners *state, unsigned kind, int valid,
                               const mcd_host_fstring *net_id, int local_slot) {
    if (!mcd_host_owner_key_allowed(kind, valid)) return 0;
    int removed = 0;
    for (size_t i = 0; i < 2; ++i) {
        fixture_hero *hero = &state->map.heroes[i];
        if (!hero->present || state->kinds[i] != kind) continue;
        if (kind == 1 ? state->local_slots[i] != local_slot : !fixture_same(&hero->net_id, net_id))
            continue;
        ++state->effects; /* Represents callbacks/removal effects after the production entry guard. */
        hero->present = 0;
        ++removed;
    }
    return removed;
}
static void owner_bulk_tests(void) {
    uint16_t ids[2][80], owner_buf[80];
    mcd_host_fstring first = wide("guest-a", ids[0], 80), second = wide("guest-b", ids[1], 80);
    const mcd_host_fstring invalid = {0};
    fixture_owners state = {{{{first, invalid, 1, 10}, {second, invalid, 1, 20}}}, {0,0}, {0,0}, 0};
    assert(fixture_owner_bulk(&state, 0, 0, &invalid, 0) == 0);
    assert(state.effects == 0);
    assert(fixture_load(&state.map, &first) && fixture_load(&state.map, &second));
    assert(fixture_save(&state.map, &second, 21) == 1);
    mcd_host_fstring owner = wide("root-a", owner_buf, 80);
    state.map.heroes[0].net_id = state.map.heroes[1].net_id = owner;
    assert(fixture_owner_bulk(&state, 0, 1, &owner, 0) == 2);
    assert(state.effects == 2);
    state.map.heroes[0].present = state.map.heroes[1].present = 1;
    state.kinds[0] = state.kinds[1] = 1;
    state.local_slots[0] = 2;
    state.local_slots[1] = 3;
    state.effects = 0;
    assert(fixture_owner_bulk(&state, 1, 0, &invalid, 2) == 1);
    assert(state.effects == 1 && !fixture_load(&state.map, &first));
    assert(fixture_load(&state.map, &second));
}

static void live_admission_tests(void) {
    mcd_host_admission_member members[4] = {
        {10001, 0, "owner-a", "member-a", "hero-a", "owner-a"},
        {10002, 0, "owner-b", "member-b", "hero-b", "owner-b"},
        {10001, MCD_HOST_ADMISSION_GUEST, "owner-a", "guest-a", "hero-c", ""},
        {10002, MCD_HOST_ADMISSION_GUEST, "owner-b", "guest-b", "hero-d", ""}
    };
    mcd_host_admission_table table;
    assert(mcd_host_admission_encode(&table, members, 4, 2) == 0);
    uint16_t chars[3][80], ids[3][80], opts[256], addr[32], candidate[80];
    mcd_host_admission_player live[3] = {
        {wide("hero-a", chars[0], 80), wide("owner-a", ids[0], 80)},
        {wide("hero-c", chars[1], 80), wide("", ids[1], 80)},
        {wide("HERO-D", chars[2], 80), wide("", ids[2], 80)}
    };
    mcd_host_fstring options = wide(
        "?PrimaryUserId=owner-b?PartyUserId=guest-b?ActiveCharacter=hero-d", opts, 256);
    mcd_host_fstring address = wide("127.0.0.1:10002", addr, 32);
    mcd_host_fstring id = wide("", candidate, 80);
    /* Two different invalid-ID guests are allowed, but not a repeated live hero. */
    assert(mcd_host_admission_live_check(&table, &options, &address, &id, 1, live, 2) == 1);
    live[0].net_id.length = 100000; /* An unrelated local net-id representation is irrelevant. */
    assert(mcd_host_admission_live_check(&table, &options, &address, &id, 1, live, 2) == 1);
    live[0].net_id = wide("owner-a", ids[0], 80);
    assert(mcd_host_admission_live_check(&table, &options, &address, &id, 1, live, 3) == 0);
    assert(mcd_host_admission_live_check(&table, &options, &address, &id, 0, live, 2) == 0);
    assert(mcd_host_admission_live_check(&table, &options, &address, &id, -1, live, 2) == 0);
    options = wide("?PrimaryUserId=owner-a?PartyUserId=member-a?ActiveCharacter=HERO-A", opts, 256);
    address = wide("127.0.0.1:10001", addr, 32);
    id = wide("owner-a", candidate, 80);
    /* A fresh root reconnect may use native replacement of that same valid id. */
    assert(mcd_host_admission_live_check(&table, &options, &address, &id, 0, live, 3) == 1);
    assert(mcd_host_admission_live_check(&table, &options, &address, &id, 1, live, 3) == 0);
    live[0].net_id = wide("owner-b", ids[0], 80);
    assert(mcd_host_admission_live_check(&table, &options, &address, &id, 0, live, 3) == 0);
    live[0].net_id = wide("", ids[0], 80);
    assert(mcd_host_admission_live_check(&table, &options, &address, &id, 0, live, 3) == 0);
    memcpy(members[3].character_id, "HeRo-A", 7);
    assert(mcd_host_admission_encode(&table, members, 4, 4) == -1);
}

static void admission_tests(void) {
    _Static_assert(sizeof(mcd_host_admission_member) == 324, "game member ABI");
    _Static_assert(sizeof(mcd_host_admission_table) == 1304, "game table ABI");
    _Static_assert(sizeof(mcd_host_fstring) == 16, "game FString ABI");
    mcd_host_admission_member members[3] = {
        {10001, 0, "owner-a", "member-a", "hero-a", "owner-a"},
        {10002, 0, "owner-b", "member-b", "hero-b", "owner-b"},
        {10001, MCD_HOST_ADMISSION_GUEST, "owner-a", "guest-a", "hero-c", ""}
    };
    mcd_host_admission_table table;
    uint16_t options_buf[256], address_buf[32], id_buf[80];
    const char *legit = "?PrimaryUserId=owner-a?PartyUserId=member-a?ActiveCharacter=hero-a";
    mcd_host_fstring options = wide(legit, options_buf, 256);
    mcd_host_fstring address = wide("127.0.0.1:10001", address_buf, 32);
    mcd_host_fstring id = wide("owner-a", id_buf, 80);
    assert(mcd_host_admission_encode(&table, members, 3, 2) == 0);
    assert(mcd_host_admission_check(&table, &options, &address, &id) == 1);
    const char *bad_options[] = {
        "?PrimaryUserId=owner-b?PartyUserId=member-a?ActiveCharacter=hero-a",
        "?PrimaryUserId=owner-a?PartyUserId=member-b?ActiveCharacter=hero-a",
        "?PrimaryUserId=owner-a?PartyUserId=member-a?ActiveCharacter=hero-b",
        "?PrimaryUserId=owner-a?PartyUserId=member-a?ActiveCharacter=hero-a?primaryuserid=owner-a",
        "?PrimaryUserId=owner-a?PartyUserId=member-a",
        "?PrimaryUserId=owner-a?PartyUserId=member-a?ActiveCharacter=",
        "?PrimaryUserId=owner-a?PartyUserId=member-a?ActiveCharacter=hero%2da",
        "?PrimaryUserId=owner-a?PartyUserId=member-a?ActiveCharacter?ActiveCharacter=hero-a"
    };
    for (size_t i = 0; i < sizeof(bad_options) / sizeof(bad_options[0]); ++i) {
        options = wide(bad_options[i], options_buf, 256);
        assert(mcd_host_admission_check(&table, &options, &address, &id) == 0);
    }
    options = wide(legit, options_buf, 256);
    const char *bad_addresses[] = {"127.0.0.1:10002", "127.0.0.1:10003", "127.0.0.1",
        "127.0.0.1:010001", "127.0.0.1:65536", "127.0.0.1:0", "127.0.0.2:10001",
        "192.168.1.2:10001", "", "127.0.0.1:10001x"};
    for (size_t i = 0; i < sizeof(bad_addresses) / sizeof(bad_addresses[0]); ++i) {
        address = wide(bad_addresses[i], address_buf, 32);
        assert(mcd_host_admission_check(&table, &options, &address, &id) == 0);
    }
    address = wide("127.0.0.1:10001", address_buf, 32);
    id = wide("owner-b", id_buf, 80);
    assert(mcd_host_admission_check(&table, &options, &address, &id) == 0);
    id = wide("", id_buf, 80);
    assert(mcd_host_admission_check(&table, &options, &address, &id) == 0);
    options = wide("?PrimaryUserId=owner-a?PartyUserId=guest-a?ActiveCharacter=hero-c", options_buf, 256);
    assert(mcd_host_admission_check(&table, &options, &address, &id) == 1);
    id = wide("owner-a", id_buf, 80);
    assert(mcd_host_admission_check(&table, &options, &address, &id) == 0);
    options = wide(legit, options_buf, 256);
    table.sequence = 3;
    assert(mcd_host_admission_check(&table, &options, &address, &id) == 0);
    table.sequence = 0;
    assert(mcd_host_admission_check(&table, &options, &address, &id) == 0);
    table.sequence = 2;
    table.count = 5;
    assert(mcd_host_admission_check(&table, &options, &address, &id) == 0);
    table.count = 3;
    options.capacity = options.length - 1;
    assert(mcd_host_admission_check(&table, &options, &address, &id) == 0);
    options = wide(legit, options_buf, 256);
    options_buf[5] = 0;
    assert(mcd_host_admission_check(&table, &options, &address, &id) == 0);
    options = wide(legit, options_buf, 256);
    options_buf[options.length - 1] = 'x';
    assert(mcd_host_admission_check(&table, &options, &address, &id) == 0);
    options.data = NULL;
    options.length = options.capacity = 4097;
    assert(mcd_host_admission_check(&table, &options, &address, &id) == 0);

    assert(mcd_host_admission_encode(&table, members, 3, 0) == -1);
    assert(mcd_host_admission_encode(&table, members, 3, 3) == -1);
    assert(mcd_host_admission_encode(&table, members, 5, 2) == -1);
    members[2].net_id[0] = 'x';
    assert(mcd_host_admission_encode(&table, members, 3, 2) == -1);
    members[2].net_id[0] = 0;
    assert(mcd_host_admission_encode(&table, members + 2, 1, 2) == -1);
    members[1].port = members[0].port;
    assert(mcd_host_admission_encode(&table, members, 3, 2) == -1);
    members[1].port = 10002;
    memcpy(members[1].character_id, members[0].character_id, sizeof(members[1].character_id));
    assert(mcd_host_admission_encode(&table, members, 3, 2) == -1);
    memset(members[1].primary_id, 'x', sizeof(members[1].primary_id));
    assert(mcd_host_admission_encode(&table, members, 3, 2) == -1);
    assert(mcd_host_admission_encode(&table, NULL, 0, 4) == 0);
    options = wide(legit, options_buf, 256);
    assert(mcd_host_admission_check(&table, &options, &address, &id) == 0);
}

int main(int argc, char **argv) {
    assert(argc <= 2);
    admission_tests();
    guest_logout_tests();
    owner_bulk_tests();
    live_admission_tests();
    assert(mcd_host_patches_prepare(NULL) == -1);
    assert(mcd_host_patches_prepare(collect) == 0);
    const size_t total = count;
    assert(total > 0);
    const struct patch *code = NULL, *data = NULL;
    for (size_t i = 0; i < count; ++i) {
        if (plan[i].at == HOST_CODE) code = &plan[i];
        if (plan[i].at == HOST_DATA) data = &plan[i];
    }
    assert(code && code->size == 0x1800 && data && data->size == 32);
    assert(memcmp(data->replacement + 24, "MCD2HOST", 8) == 0);
    admission_callsite_tests(code);
    /* Verify the actual relative patch encodings land on executable glue,
       rather than stale old-image addresses or the neighbouring CORE cave. */
    for (size_t i = 0; i < count; ++i) {
        uintptr_t target = 0;
        if (plan[i].size == 8) {
            target = (uintptr_t)read_le64(plan[i].replacement);
            if (target == 0x407ee0) continue;
        } else if ((plan[i].size >= 5 && plan[i].size <= 7) &&
                   (plan[i].replacement[0] == 0xe8 || plan[i].replacement[0] == 0xe9)) {
            uint32_t displacement = 0;
            for (size_t n = 0; n < 4; ++n)
                displacement |= (uint32_t)plan[i].replacement[n + 1] << (n * 8);
            target = (uintptr_t)((int64_t)plan[i].at + 5 + (int32_t)displacement);
        } else continue;
        if (plan[i].at == 0x3af83c9 || plan[i].at == 0x3af84ae) {
            assert(plan[i].replacement[0] == 0xe9);
            assert(plan[i].expected[0] == 0x0f && plan[i].expected[1] == 0x84);
            assert(target == (plan[i].at == 0x3af83c9 ? 0x3af8616 : 0x3af861f));
        } else {
            assert(target >= HOST_CODE && target < HOST_CODE + code->size);
            assert(code->replacement[target - HOST_CODE] != 0);
        }
    }
    if (argc == 2) {
        FILE *image = fopen(argv[1], "rb");
        assert(image);
        assert(validate(image, 1) == 0);
        /* Every expected byte participates in the image guard. Corrupt one
           entry at a time and require rejection before any apply phase. */
        for (size_t i = 0; i < count; ++i) {
            plan[i].expected[plan[i].size - 1] ^= 1;
            assert(validate(image, 0) == -1);
            plan[i].expected[plan[i].size - 1] ^= 1;
        }
        assert(fclose(image) == 0);
    }
    for (int stop = 1; stop <= (int)total; ++stop) {
        calls = 0;
        count = 0;
        fail_at = stop;
        assert(mcd_host_patches_prepare(collect) == -1);
        assert(calls == stop && count == (size_t)(stop - 1));
    }
    printf("PASS: %zu copied, non-overlapping host patches; all add failures propagated%s\n",
           total, argc == 2 ? "; new snapshot signatures and image rejection verified" : "");
    return 0;
}
