#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#include <pthread.h>
#include "cJSON.h"

#define MCD_NAME "mcd2-server"
#define MCD_VERSION "0.9.10"
#define MCD_PORT 8092
#define MCD_PROTOCOL 2 /* between consoles and with the server; raise it when old versions would misbehave */
#define MCD_ID_CAP 80
#define MCD_TOKEN_CAP 65
#define MCD_BODY_MAX (8u * 1024u * 1024u)
#define MCD_HEADER_MAX 16384u
#define MCD_PEERS_MAX 4
#define MCD_PAIRS_MAX 3
#define MCD_LINKS_MAX 24 /* pairs made from a party code or by matchmaking */
#define MCD_STRANGERS_MAX 12 /* of these, leaving room for friends */
#define MCD_PAIR_SLOTS (MCD_PAIRS_MAX + MCD_LINKS_MAX)
#define MCD_PEER_CHARACTERS_MAX 32

#ifdef __PROSPERO__
#define MCD_DATA_DEFAULT "/data/mcd2-server"
#else
#define MCD_DATA_DEFAULT "data"
#endif

typedef struct {
    char id[MCD_ID_CAP], url[128], key[MCD_TOKEN_CAP];
    uint32_t ipv4; /* Cached network-order address; admission only, never identity. */
    bool guest;    /* Unreachable console: it dials us; ipv4 follows its authenticated connections. */
    bool dial;     /* We keep connections to it, because it cannot reach us. */
    bool stranger; /* Introduced by our server for a public game, not by a party code. */
} mcd_pair;

typedef struct {
    char bind[64], data_dir[512], advertise[64];
    mcd_pair peers[MCD_PAIRS_MAX];
    size_t peer_count;
    int port;
    bool patch, host_patches, offline;
    bool update;        /* Replace ourselves with a newer release from GitHub while the game is closed. */
    bool dial;          /* We are unreachable: keep connections to our peers so they can call back. */
    char tracker[256];  /* Servers for party codes, first choice first, separated by commas; empty: only configured peers. */
    char port_map[64];  /* Router to ask for our public ports while the game is online, or "auto"; empty: never. */
} mcd_config;
extern mcd_config mcd_cfg;

typedef struct {
    char id[MCD_ID_CAP], name[64], token[MCD_TOKEN_CAP];
} mcd_identity;
extern mcd_identity mcd_self;

typedef struct {
    char name[64], value[1024];
} mcd_header;

typedef struct {
    char method[12], path[1024], query[2048], remote[64];
    /* Set by the HTTP worker only after the TLS Finished exchange. */
    char peer_id[MCD_ID_CAP];
    mcd_header headers[40];
    size_t header_count;
    unsigned char *body;
    size_t body_len;
    bool loopback;
    int fd;
} mcd_request;

typedef struct {
    int status;
    char content_type[80], headers[2048];
    unsigned char *body;
    size_t body_len;
    bool upgraded;
    /* Runs after HTTP response bytes have been sent, even when send failed.
       Callback owns opaque and must not retain the request pointer. */
    void (*after_send)(void *opaque);
    void *after_arg;
} mcd_response;

void mcd_log(const char *level, const char *fmt, ...) __attribute__((format(printf,2,3)));
/* A short message on the television screen (PS5) and in the log. */
void mcd_notify(const char *text);
/* NULL: built-in settings. On a PS5 these are enough to host and join by party code. */
int mcd_config_load(const char *path);
int mcd_config_validate_identity(void);
const mcd_pair *mcd_pair_by_id(const char *id);
const mcd_pair *mcd_pair_by_url(const char *url);
/* Live pair in this slot or NULL: configured ones first, then those from party codes. */
const mcd_pair *mcd_pair_at(size_t slot);
size_t mcd_pair_slot(const mcd_pair *pair);
/* Add a pair made from a party code. port 0: a guest, which dials us. The caller has
 * checked the id (keys.h). A live pair with that id is kept when nothing changed. NULL without room.
 * Pair pointers stay readable for a minute after retiring, or as long as held. */
const mcd_pair *mcd_pair_add(const char *id, uint32_t ipv4, int port, const char *key);
void mcd_pair_retire(const mcd_pair *pair);
bool mcd_pair_live(const mcd_pair *pair);
void mcd_pair_hold(const mcd_pair *pair, int change);
int mcd_identity_init(void);
int mcd_thread(pthread_t *thread, void *(*run)(void *), void *arg);
void mcd_identity_account_name(void);
int mcd_random_hex(char *dst, size_t bytes);
void mcd_uuid(char out[37]);
int64_t mcd_now(void);
void mcd_iso_time(char out[32]);
int mcd_mkdirs(const char *path, mode_t mode);
int mcd_atomic_write(const char *path, const void *buf, size_t size, mode_t mode);
int mcd_read_file(const char *path, unsigned char **out, size_t *size, size_t limit);
bool mcd_safe_id(const char *id);
const char *mcd_js(const cJSON *obj, const char *key);
cJSON *mcd_parse_body(const mcd_request *req);
cJSON *mcd_parse_json(const unsigned char *text, size_t size);
bool mcd_secret_equal(const char *a, const char *b);

const char *mcd_header_get(const mcd_request *req, const char *name);
bool mcd_query_get(const mcd_request *req, const char *name, char *out, size_t cap);
void mcd_json(mcd_response *res, int status, cJSON *owned_json);
void mcd_error(mcd_response *res, int status, const char *code, const char *text);
void mcd_empty(mcd_response *res, int status);
int mcd_http_listen(void);
void mcd_http_run(void);
void mcd_http_stop(void);
void mcd_route(const mcd_request *req, mcd_response *res);
/* HTTP client restricted to explicitly configured LAN peer URLs. Caller frees body.
   Never follow redirects. timeout covers connect/send/read; max response is MCD_BODY_MAX. */
int mcd_http_peer(const char *base_url, const char *method, const char *path,
                  const void *body, size_t size, mcd_response *res);

typedef struct {
    const char *party_type; /* static canonical name; safe after request lifetime */
    bool have_party_type, have_id, have_token;
    char connection_id[MCD_ID_CAP], reconnection_token[MCD_ID_CAP];
} mcd_ws_options;
/* Parse only the known websocket query fields, including native qualified enums. */
bool mcd_ws_parse_options(const mcd_request *req, mcd_ws_options *options);

/* Owns fd until websocket loop returns; req is valid only for this call. */
void mcd_ws_serve(const mcd_request *req, mcd_response *res);
/* Send wire envelope to local game socket. body is JSON object, not owned.
   Returns -1 when not connected; sequenced events are replayed on reconnect. */
int mcd_ws_event(const char *topic, const char *event, const cJSON *body);

bool mcd_login_route(const mcd_request *req, mcd_response *res);
int mcd_characters_init(void);
int mcd_characters_restore(void); /* before anybody connects */
bool mcd_characters_route(const mcd_request *req, mcd_response *res);
/* Return a new character metadata object for our current hero, or NULL. */
cJSON *mcd_character_selected(void);
/* Of the selected hero: completed core quests (0 to 15), level, and its difficulty setting
 * (0 Low, 1 Normal, 2 High). A hero without a save counts as new. */
#define MCD_AREA_CAP 49
void mcd_character_traits(int *story, int *level, int *difficulty, char area[MCD_AREA_CAP]);
/* Resolve a host's guest character against the owner, without storing guest data.
   Unknown ids must not become new characters. */
bool mcd_peer_character_route(const mcd_request *req, mcd_response *res);
/* Private owner-issued host grant. Never serialize it into party/game state. */
cJSON *mcd_character_grant_issue(const char *host_id, const char *character_id, const char *session_id);
void mcd_character_grant_retire(const char *host_id, const char *character_id,
                                const char *session_id, unsigned grace_seconds);
int mcd_peer_register(const char *owner_id, const char *character_id,
                       const char *session_id, const cJSON *descriptor);
int mcd_peer_register_grants(const char *owner_id, const char *session_id, const cJSON *descriptors);
/* Only an authenticated current-party refresh may replace an existing session grant. */
int mcd_peer_replace_grants(const char *owner_id, const char *session_id, const cJSON *descriptors);
void mcd_peer_forget(const char *user_id);
/* Release exactly one retired session mapping after its logout-save grace. */
void mcd_peer_release(const char *owner_id, const char *character_id, const char *session_id);

int mcd_party_init(void);
bool mcd_party_route(const mcd_request *req, mcd_response *res);
/* Canonical initial visibility belongs to the connecting socket. Existing
   parties, including reconnects and peer rooms, keep their current visibility. */
void mcd_party_connected(const char *initial_type);
/* The local game is signed in to this payload. */
bool mcd_party_online(void);
typedef struct {
    bool searching, playing, alone; /* alone: no other console is in the party, so it may join one */
    int players, free, story, level, difficulty;
    int64_t search;                 /* names this search; 0 when there is none */
    int64_t searched;               /* milliseconds since it began */
} mcd_match_entry;
/* Whether strangers may find this console now; fills all but story, level and difficulty. */
bool mcd_party_match(mcd_match_entry *out);
/* For the anonymous statistics of the tracker. False while another console leads. */
bool mcd_party_status(int *players, const char **doing, bool *open);
/* Join the party of this connected console, unless this search is over. */
bool mcd_party_match_join(const char *host, int64_t search);
/* The code of our own party while the game is signed in and others may join us. */
bool mcd_party_code(char *out, size_t cap);
/* This console belongs to our party, or we are joining it. */
bool mcd_party_uses(const char *id);
/* Hero metadata changed after HTTP ACK; does not imply socket presence/reconnect. */
void mcd_party_character_changed(void);
/* A host saved one of our heroes here. Call without the characters lock. */
void mcd_party_hero_returned(void);
/* Game push connection closed: begin bounded reconnect grace, not immediate hero deletion. */
void mcd_party_disconnected(void);
/* New cJSON object holding current party; caller owns it. */
cJSON *mcd_party_snapshot(void);
/* Reauthenticate current owner/session and refresh private host grants outside all locks. */
int mcd_party_refresh_character_grants(const char *owner_id, const char *session_id);
/* Host-readiness check: nonblocking, zero if no listen server. */
int mcd_host_port(void);

int mcd_patcher_start(void);
void mcd_patcher_status(char *out, size_t cap);
void mcd_patcher_stop(void);
