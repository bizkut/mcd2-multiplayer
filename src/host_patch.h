#pragma once
#include <stddef.h>
#include <stdint.h>

/* PPSA16064 01.100.100, runtime image base 0x400000 only.
 * add must COPY the expected/replacement buffers (including stack buffers),
 * validate the complete plan before writing, and treat failure as a failed
 * transaction. This function builds a plan only: it never reads/writes another
 * process or makes syscalls. Any nonzero callback result stops preparation.
 * HOST owns executable 0x828e800..0x8290000 and data 0xaf13800..0xaf13e40;
 * the neighbouring CORE reservations are never touched. */
typedef int (*mcd_host_patch_add)(uintptr_t address, const void *expected,
                                  const void *replacement, size_t size);
int mcd_host_patches_prepare(mcd_host_patch_add add);

#define MCD_HOST_ADMISSION_MAX 4
#define MCD_HOST_ADMISSION_ID_CAP 80
#define MCD_HOST_ADMISSION_GUEST 1u
#define MCD_HOST_ADMISSION_ADDRESS ((uintptr_t)0x0af13820)
#define MCD_HOST_MARKER_ADDRESS ((uintptr_t)0x0af13818)
#define MCD_HOST_ADMISSION_KIND_ADDRESS ((uintptr_t)0x0af13d38)
/* Stub constants. The console maps game text execute-only, so reading a
 * constant placed beside the code is a fatal SYSTEM_XO_VIOLATION. */
#define MCD_HOST_CONSTANTS_ADDRESS ((uintptr_t)0x0af13d40)
#define MCD_HOST_CONSTANTS_SIZE 0x100u

typedef struct {
    uint16_t port, flags;
    char primary_id[MCD_HOST_ADMISSION_ID_CAP];
    char party_user_id[MCD_HOST_ADMISSION_ID_CAP];
    char character_id[MCD_HOST_ADMISSION_ID_CAP];
    char net_id[MCD_HOST_ADMISSION_ID_CAP];
} mcd_host_admission_member;

typedef struct {
    uint32_t sequence, count;
    mcd_host_admission_member members[MCD_HOST_ADMISSION_MAX];
} mcd_host_admission_table;

typedef struct {
    const uint16_t *data;
    int32_t length, capacity;
} mcd_host_fstring;

typedef struct {
    mcd_host_fstring character_id, net_id;
} mcd_host_admission_player;
/* Player-key kind 0 is network owner, 1 is local-player index. */
int mcd_host_owner_key_allowed(unsigned kind, int network_id_valid);
typedef int (*mcd_host_hero_erase)(void *map, const mcd_host_fstring *character_id);
int mcd_host_hero_remove(void *map, const mcd_host_fstring *character_id,
                         mcd_host_hero_erase erase);

/* Pure encoder; sequence is a nonzero even revision owned by the publisher.
 * Network endpoints are always 127.0.0.1:port, never an arbitrary peer address.
 * Root net_id must equal primary_id. An explicitly approved couch guest alone
 * must have an empty net_id, matching the native invalid/absent-id representation.
 * All nonempty ids are bounded ASCII path identifiers. */
int mcd_host_admission_encode(mcd_host_admission_table *out,
                              const mcd_host_admission_member *members,
                              size_t count, uint32_t sequence);
/* Pure bounded parser, shared verbatim by host tests and the game-side glue.
 * net_id is the native non-debug string; invalid ids must be an empty FString.
 * Returns 1 only for an exact tuple at an unchanged, even table revision. */
int mcd_host_admission_check(const volatile mcd_host_admission_table *table,
                             const mcd_host_fstring *options,
                             const mcd_host_fstring *address,
                             const mcd_host_fstring *net_id);
/* kind 0 = native Login, 1 = native JoinSplit; all other contexts deny.
 * A guest is split-only and cannot reuse a live hero. A root is Login-only;
 * a live matching hero is replaceable only with the same valid root net id. */
int mcd_host_admission_live_check(const volatile mcd_host_admission_table *table,
                                  const mcd_host_fstring *options,
                                  const mcd_host_fstring *address,
                                  const mcd_host_fstring *net_id, int kind,
                                  const mcd_host_admission_player *players, size_t count);
/* Implemented by the payload patcher, not the plan generator. Synchronously
 * publishes the COMPLETE currently authenticated bridge snapshot. Odd revision
 * before fields, readback verification, then even revision; failure stays closed.
 * No UE calls. Uninstalled/unavailable host hooks return -1. Never log tuples. */
int mcd_host_admission_publish(const mcd_host_admission_member *members, size_t count);
