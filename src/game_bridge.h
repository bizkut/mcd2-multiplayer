#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "cJSON.h"

typedef struct {
    const char *party_user_id;
    const char *character_id;
    /* Native couch identity derivation is not proven: only NULL/empty is
     * currently admissible for a couch guest. Nonempty identities fail closed. */
    const char *net_id;
    bool couch_guest;
} mcd_game_hero;

/* Private control-plane API. Descriptors contain credentials: exchange ONLY over
 * authenticated HTTPS, never via game websocket, party snapshots, or logging.
 * The URL is the authenticated, configured peer URL, never packet/JSON identity.
 * Open/stop may wait up to the bounded handshake deadline: no party locks held.
 * All application UDP payloads are 1..1200 bytes; no plaintext network fallback.
 * Loopback IPC isolates network peers, not other privileged local processes. */
int mcd_game_host_open(uint16_t native_port, const char *session_id);
/* Returns zero and an owned object, or -1 and NULL. Repeats preserve a live
 * member's descriptor; revoke/established-channel loss requires fresh keys. */
/* Result of the two calls below when our own game could not take anybody. */
#define MCD_GAME_HOST_FAULT (-2)
int mcd_game_host_member(const char *user_id, const char *authenticated_peer_url,
                         const mcd_game_hero *heroes, size_t hero_count,
                         cJSON **descriptor);
/* Returns a 127.0.0.1 UDP proxy port ONLY after successful DTLS setup, else -1.
 * Descriptors: identity, psk (64 hex chars each), hostIp, port, sessionId, userId.
 * Caller must also recheck its party generation before publishing ServerReady. */
int mcd_game_client_open(const cJSON *descriptor, const char *authenticated_peer_url);
/* Fresh reconnect is an authenticated control operation, not a new UDP sender.
 * expected_identity guards against stale requests; repeating the immediately
 * previous rotation returns its descriptor without rotating twice. */
int mcd_game_host_reconnect(const char *user_id, const char *authenticated_peer_url,
                            const char *session_id, const char *expected_identity,
                            const mcd_game_hero *heroes, size_t hero_count,
                            cJSON **descriptor);
/* Health reports a locally established context, not proof that a silent remote
 * game is still alive. No authenticated receive for 120 seconds retires it. */
int mcd_game_client_health(const char *session_id, const char *identity,
                           uint64_t *generation);
/* Explicit local game lifecycle action only. generation is captured by health;
 * stale session/identity/generation cannot repin a replacement context. */
int mcd_game_client_repin(const char *session_id, const char *identity,
                          uint64_t generation);
/* -1 means admission publication is pending/failing. Forwarding stays closed
 * while workers retry with bounded backoff. Approval/key revocation is immediate. */
int mcd_game_revoke(const char *user_id);
void mcd_game_stop(void);
/* Stale asynchronous completion must not tear down a newer game session. */
void mcd_game_stop_session(const char *session_id);
