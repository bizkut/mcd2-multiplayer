#define _POSIX_C_SOURCE 200809L
#include "mcd.h"
#include "game_bridge.h"
#include "transport.h"
#include "tracker.h"
#include "tunnel.h"

#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <math.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>

#define PARTY_ROOT "/spicewood/parties/"
#define MATCH_ROOT "/spicewood/matchmaking/"
#define ATTACH_ROOT "/spicewood/dev/parties/"
#define DEV_PARTY_ROOT "/dev/spicewoodpartymanager/internal/parties/"
#define SESSION_ROOT "/spicewood/multiplayerapi/gamesessions/"
#define PEER_ROOT "/peer/party/"
#define REGION "WestEurope"
#define LISTEN_MAP "/Game/Spicewood/Maps/Overworld/Overworld?listen?x="
#define GAME_PORT 7777
#define START_MS 120000
#define TYPICAL_START_MS 2000 /* median of 20 starts on the consoles, until we have our own */
#define MATCH_MS 120000
#define MATCH_LAST_MS 12000
#ifndef OWN_GAME_MS
#define OWN_GAME_MS 105000     /* the game itself gives up a search after 130 s */
#endif
#define PROBE_MS 1000
#define TICK_MS 250
#ifndef GRACE_MS
#define GRACE_MS 30000
#endif
#define MEET_MS 60000         /* time to find each other after the host is gone */
#define MEET_RETRY_MS 5000    /* two consoles in one home stay below the tracker's limit */
#define TAKEOVER_STEP 10      /* above every version that the gone host may have sent */
#define LOGOUT_MS 120000
#define RETURN_MS 8000        /* longest wait for the departed host's final hero save */
#define CARRY_ON_MS 8000      /* in camp before the next mission starts by itself */
#define RETURN_SAVED_MS 2500  /* instead, when a save arrived just before we heard of it */
#define RETURN_SETTLE_MS 1000 /* quiet time after the last one */
#define BINDING_MAX MCD_PEER_CHARACTERS_MAX
#define BINDING_SHARE (BINDING_MAX / (MCD_PEERS_MAX - 1)) /* for one console */
#define ANSWER_MAX (64u * 1024) /* JSON of another console */
#define HERO_MAX (12u * 1024)   /* of this, for one hero: four of them must fit */
#define QUEUE_MAX 32            /* batches; then other consoles have to wait */
#define OUTBOX_MAX 8
#define ANSWER_MS 1000        /* for another console to take our answer, before the news goes on without it */
#define GRANTS_MS 12000       /* for all guests to hand over their heroes, a little more than one call may take */
#define HURRY_MS 10000        /* no player causes more than so many commands in this time */
#define HURRY_MAX 40

enum { LOCAL = 1, REMOTE = 2 };
enum { BRIDGE_NONE, BRIDGE_HOST, BRIDGE_CLIENT };
typedef struct {
    char topic[32], event[64];
    cJSON *body;
    unsigned to;              /* LOCAL, or REMOTE for the one console in user */
    char user[MCD_ID_CAP];
    bool handoff;
    uint64_t generation, epoch;
    char game_id[37];
} push;

typedef struct {
    char user[MCD_ID_CAP], character[MCD_ID_CAP], session[37];
    int64_t until; /* zero while active; a departed hero remains saveable briefly */
} binding;

typedef struct batch {
    struct batch *next;
    bool ready;               /* the HTTP answer that it must follow was sent */
    bool done;                /* delivered before that, see until; release() frees it */
    int64_t until;            /* another console gets the answer: do not wait longer */
    size_t count;
    push pushes[24];
    uint64_t arm_start;
    char arm_match[37];
} batch;

/* Pushes on their way to one console. Each has its own sender, so that a console that
 * answers slowly holds up neither our game nor the others. */
typedef struct outbox {
    struct outbox *next;
    char user[MCD_ID_CAP];
    bool sending;
    size_t count;
    push pushes[OUTBOX_MAX];
} outbox;

static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
/* Bridge operations may handshake/join threads. Never acquire this with mu held.
 * Serializing creation also prevents an older deferred open replacing a newer
 * session after its party generation has already been invalidated. */
static pthread_mutex_t bridge_mu = PTHREAD_MUTEX_INITIALIZER;
static char running_game[37];
static int running_role, running_native;
static pthread_cond_t wake = PTHREAD_COND_INITIALIZER, granted = PTHREAD_COND_INITIALIZER;
static struct {
    cJSON *party, *pending_character, *pending_guests;
    char coordinator[MCD_ID_CAP];  /* empty means this console is authoritative */
    char peer[MCD_ID_CAP];         /* as a guest: our host; as a host: who joined last */
    struct {                       /* other consoles we exchange pings with */
        char user[MCD_ID_CAP];
        int64_t until, ping_at;    /* until: removal when it stays silent */
        uint64_t grant_request;    /* newest request to it, from grant_serial */
        bool reachable;            /* from the Internet, by its own word */
        bool absent;               /* after a change of host: has not found us yet */
        bool lagging;              /* gets no party news before its next ping */
        int64_t hurry_at;          /* start of the time in which we count its commands */
        unsigned commands;
    } remotes[MCD_PEERS_MAX];
    char departed[MCD_ID_CAP];    /* most recent local leave, for HTTP retries */
    char removed[MCD_ID_CAP];     /* most recently kicked member */
    char matched[MCD_ID_CAP];     /* peer admitted by matchmaking, authorized to trigger start */
    char match[37], canceled[37], start_match[37];
    int64_t match_at, match_until, probe_at;
    char last_code[16];
    char prior_type[16];           /* the player's choice, while a found game is public */
    char barred[8][MCD_ID_CAP];    /* consoles that were kicked */
    size_t barred_next;
    uint64_t generation, epoch, grant_serial;
    binding bindings[BINDING_MAX];
    push *handoff;
    char handoff_target[MCD_ID_CAP];
    int64_t handoff_at, handoff_until;
    /* Who takes over when the host is gone, chosen by the host while it is there. Only
     * that console gets code_owner, the right to announce the party code. */
    char heir[MCD_ID_CAP], code_owner[65];
    int64_t meet_until, meet_at;   /* as a guest: looking for the new host */
    bool meeting;                  /* as the new host: nobody has found us yet */
    bool apart;                    /* as the new host: nobody ever did */
    bool carry_on;                 /* as the new host after a mission: start the next one for the group */
    int64_t carry_at;
    char handoff_from[MCD_ID_CAP]; /* who made us the host, for retries of a lost answer */
    int64_t start_until;
    int64_t start_at, start_total, start_count; /* measured time from request to ready */
    bool starting, baseline_up, saw_down;
    unsigned down_samples;
    bool moving;                  /* an outbound join/leave is awaiting its answer */
    bool connected, hero_dirty, initial_visibility_pending;
    int64_t local_until;
    /* Consoles that already have a place in this game. The bridge keeps a place for the
     * whole game, so a fourth one cannot get in even after one of them left. */
    char seated_game[37], seated[MCD_PEERS_MAX - 1][MCD_ID_CAP];
    int64_t saved_at;              /* when a host last saved a hero of ours */
    int64_t return_at, return_until; /* the host left our mission: when to send the game to camp */
    char game_id[37], stop_game[37], revoke[MCD_PEERS_MAX][MCD_ID_CAP], game_identity[MCD_TOKEN_CAP];
    char join_host[MCD_ID_CAP];
    struct { char host[MCD_ID_CAP], character[MCD_ID_CAP], session[37]; } issued[MCD_PEERS_MAX];
    int game_role, game_native, game_proxy;
    bool game_reconnect;
    batch *head, *tail;
    size_t queued;
    bool draining;
    outbox *outboxes;
} state;

static cJSON *get(const cJSON *o, const char *k) { return cJSON_GetObjectItemCaseSensitive(o, k); }
static cJSON *copy(const cJSON *o) { return cJSON_Duplicate(o, true); }
static bool eq(const char *a, const char *b) { return strcmp(a, b) == 0; }
static bool bounded(const char *s, size_t cap) { return *s && strlen(s) < cap; }
static bool ident(const char *s) { return bounded(s, MCD_ID_CAP) && mcd_safe_id(s); }
static cJSON *members(const cJSON *p) { return get(p, "partyMembers"); }
static const char *pid(void) { return mcd_js(state.party, "id"); }
static bool authoritative(void) { return !state.coordinator[0]; }
static cJSON *human(const cJSON *, const char *);
/* Another console of this party; start with NULL. */
static cJSON *next_remote(const cJSON *after)
{
    for (cJSON *m = after ? after->next : members(state.party) ? members(state.party)->child : NULL; m; m = m->next)
        if (!get(m, "hostId") && !eq(mcd_js(m, "userId"), mcd_self.id)) return m;
    return NULL;
}
static size_t remote_slot(const char *user)
{
    size_t spare = 0;
    for (size_t i = 0; i < MCD_PEERS_MAX; ++i) {
        if (eq(state.remotes[i].user, user)) return i;
        if (!state.remotes[i].user[0] || !human(state.party, state.remotes[i].user)) spare = i;
    }
    memset(&state.remotes[spare], 0, sizeof(state.remotes[spare]));
    snprintf(state.remotes[spare].user, MCD_ID_CAP, "%s", user);
    return spare;
}
/* Find, or with take also give, a place in the running game. */
static bool seat(const char *user, bool take)
{
    if (!eq(state.seated_game, state.game_id)) {
        memset(state.seated, 0, sizeof(state.seated));
        snprintf(state.seated_game, sizeof(state.seated_game), "%s", state.game_id);
    }
    for (size_t i = 0; i < MCD_PEERS_MAX - 1; ++i) {
        if (state.seated[i][0] && !eq(state.seated[i], user)) continue;
        if (take) snprintf(state.seated[i], MCD_ID_CAP, "%s", user);
        return true;
    }
    return false;
}
static bool stranger(const char *user)
{
    const mcd_pair *pair = mcd_pair_by_id(user);
    return pair && pair->stranger;
}
/* The best guest to take over; a good earlier choice is kept. It learns the right to
 * announce our code, so a stranger is taken only when no friend is there. */
static const char *choose_heir(void)
{
    const char *best = "";
    int score = -1;
    for (const cJSON *m = next_remote(NULL); m; m = next_remote(m)) {
        const char *user = mcd_js(m, "userId");
        int s = 16 * !stranger(user) + 8 * eq(user, mcd_js(state.party, "ownerId")) + 4 * eq(mcd_js(m, "status"), "CONNECTED") +
                2 * state.remotes[remote_slot(user)].reachable + eq(user, state.heir);
        if (s > score) { score = s; best = user; }
    }
    return best;
}
static void revoke(const char *user)
{
    size_t slot = 0;
    while (slot < MCD_PEERS_MAX - 1 && state.revoke[slot][0] && !eq(state.revoke[slot], user)) ++slot;
    snprintf(state.revoke[slot], MCD_ID_CAP, "%s", user);
}
static const mcd_pair *party_peer(void)
{
    const char *id = state.join_host[0] ? state.join_host : state.coordinator[0] ? state.coordinator :
                     next_remote(NULL) ? mcd_js(next_remote(NULL), "userId") : "";
    if (*id) return mcd_pair_by_id(id);
    return mcd_cfg.peer_count ? &mcd_cfg.peers[0] : NULL;
}
static bool paired(void) { return party_peer() != NULL; }
static int count_members(const cJSON *p) { return cJSON_GetArraySize(members(p)); }
static bool has_session(void) { return cJSON_IsObject(get(state.party, "gameSession")); }

static int64_t ms_now(clockid_t clock);

static void bridge_invalidate_locked(void)
{
    for (size_t i = 0; i < BINDING_MAX; ++i)
        if (state.game_id[0] && eq(state.bindings[i].session, state.game_id) &&
            state.bindings[i].user[0] && !state.bindings[i].until)
            state.bindings[i].until = ms_now(CLOCK_MONOTONIC) + LOGOUT_MS;
    for (size_t i = 0; i < MCD_PEERS_MAX; ++i) {
        if (state.issued[i].host[0])
            mcd_character_grant_retire(state.issued[i].host, state.issued[i].character, state.issued[i].session, 120);
        memset(&state.issued[i], 0, sizeof(state.issued[i]));
    }
    if (state.game_id[0] && !state.stop_game[0])
        snprintf(state.stop_game, sizeof(state.stop_game), "%s", state.game_id);
    state.game_id[0] = state.game_identity[0] = 0;
    state.game_role = BRIDGE_NONE;
    state.game_native = state.game_proxy = 0;
    state.game_reconnect = false;
}

static void bridge_drain(void)
{
    char stop[37], users[MCD_PEERS_MAX][MCD_ID_CAP];
    pthread_mutex_lock(&mu);
    snprintf(stop, sizeof(stop), "%s", state.stop_game);
    memcpy(users, state.revoke, sizeof(users));
    memset(state.revoke, 0, sizeof(state.revoke));
    state.stop_game[0] = 0;
    pthread_mutex_unlock(&mu);
    if (stop[0]) {
        mcd_game_stop_session(stop);
        if (eq(stop, running_game)) {
            running_game[0] = 0;
            running_role = running_native = 0;
        }
    }
    for (size_t i = 0; i < MCD_PEERS_MAX; ++i) if (users[i][0]) mcd_game_revoke(users[i]);
}

static void bridge_cleanup(void)
{
    char stop[37];
    pthread_mutex_lock(&mu);
    snprintf(stop, sizeof(stop), "%s", state.stop_game);
    pthread_mutex_unlock(&mu);
    /* Stop gates forwarding before its bounded worker joins (up to the DTLS
     * handshake deadline). Session scoping cannot kill a newer bridge. */
    if (stop[0]) mcd_game_stop_session(stop);
    if (pthread_mutex_trylock(&bridge_mu) == 0) {
        bridge_drain();
        pthread_mutex_unlock(&bridge_mu);
    }
    /* An in-flight operation drains invalidations before releasing bridge_mu. */
}


static int64_t ms_now(clockid_t clock)
{
    struct timespec t;
    clock_gettime(clock, &t);
    return (int64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

static int64_t version(const cJSON *party)
{
    const cJSON *v = get(party, "version");
    if (!cJSON_IsNumber(v) || v->valuedouble < 1 || v->valuedouble >= 9007199254740991.0)
        return 0;
    int64_t n = (int64_t)v->valuedouble;
    return v->valuedouble == (double)n ? n : 0;
}

static bool int_value(const cJSON *n, int lo, int hi)
{
    return cJSON_IsNumber(n) && n->valuedouble >= lo && n->valuedouble <= hi &&
           n->valuedouble == (double)n->valueint;
}

static void set(cJSON *o, const char *key, cJSON *item)
{
    if (!item) return;
    bool ok = get(o, key) ? cJSON_ReplaceItemInObjectCaseSensitive(o, key, item) : cJSON_AddItemToObject(o, key, item);
    if (!ok) cJSON_Delete(item);
}

static void advance(void)
{
    cJSON *v = get(state.party, "version");
    cJSON_SetNumberValue(v, v->valuedouble + 1);
}

static cJSON *find_member(const cJSON *party, const char *id, bool allow_user)
{
    if (!*id) return NULL;
    cJSON *m;
    cJSON_ArrayForEach(m, members(party)) {
        if (eq(mcd_js(m, "id"), id) || (allow_user && eq(mcd_js(m, "userId"), id))) return m;
    }
    return NULL;
}

static cJSON *human(const cJSON *party, const char *user)
{
    cJSON *m;
    cJSON_ArrayForEach(m, members(party))
        if (*user && !get(m, "hostId") && eq(user, mcd_js(m, "userId"))) return m;
    return NULL;
}

static unsigned recipients(void)
{
    return LOCAL | (authoritative() && next_remote(NULL) ? REMOTE : 0);
}

static bool party_type(const char *s)
{
    return eq(s, "PRIVATE") || eq(s, "PUBLIC") || eq(s, "FRIENDS");
}

/* JSON of another console is never kept or passed on: rebuild() makes a new object of
 * these fields. Others are left out; one of the wrong type makes the message invalid,
 * because our game drops a whole message for it. */
enum { ID, TEXT, NUMBER, BOOL, OBJECT, LIST };
typedef struct field {
    const char *name;
    int kind;
    double max;             /* bytes of a text, size of a whole number, entries of a list */
    const struct field *of; /* fields of an object, or what each entry of a list is */
    bool need;
} field;
#define WHOLE_MAX 9007199254740991.0

static const field id_item = {NULL, ID, 0, NULL, true};
static const field region_item = {NULL, TEXT, 63, NULL, true};
static const field loadout_fields[] = {{"type", TEXT, 128, NULL, true}, {"value", TEXT, 1024, NULL, true}, {0}};
static const field loadout_item = {NULL, OBJECT, 0, loadout_fields, true};
static const field hero_fields[] = {{"characterId", ID, 0, NULL, true}, {"loadout", LIST, 64, &loadout_item, true}, {0}};
static const field hero_item = {NULL, OBJECT, 0, hero_fields, true};
static const field name_fields[] = {{"platformName", TEXT, 63, NULL, true}, {"publisherName", TEXT, 63, NULL, true}, {0}};
static const field member_fields[] = {
    {"id", ID, 0, NULL, true}, {"userId", ID, 0, NULL, false}, {"profileId", ID, 0, NULL, false},
    {"position", NUMBER, MCD_PEERS_MAX, NULL, true}, {"platform", TEXT, 15, NULL, true}, {"platformId", ID, 0, NULL, true},
    {"status", TEXT, 15, NULL, true}, {"profileNames", OBJECT, 0, name_fields, true},
    {"characterData", OBJECT, 0, hero_fields, false},
    {"hostId", ID, 0, NULL, false}, {"platformUserId", NUMBER, INT32_MAX, NULL, false}, {0}};
static const field member_item = {NULL, OBJECT, 0, member_fields, true};
static const field port_fields[] = {{"name", TEXT, 15, NULL, true}, {"port", NUMBER, 65535, NULL, true}, {"protocol", TEXT, 15, NULL, true}, {0}};
static const field port_item = {NULL, OBJECT, 0, port_fields, true};
static const field session_fields[] = {
    {"ipV4Address", TEXT, 63, NULL, true}, {"region", TEXT, 31, NULL, true}, {"ports", LIST, 1, &port_item, true}, {0}};
static const field party_fields[] = {
    {"id", ID, 0, NULL, true}, {"ownerId", ID, 0, NULL, true}, {"type", TEXT, 15, NULL, true}, {"code", TEXT, 15, NULL, true},
    {"version", NUMBER, WHOLE_MAX, NULL, true}, {"crossPlayEnabled", BOOL, 0, NULL, true},
    {"partyMembers", LIST, MCD_PEERS_MAX, &member_item, true}, {"gameSession", OBJECT, 0, session_fields, false}, {0}};
static const field details_fields[] = {{"errorCode", TEXT, 63, NULL, false}, {0}};
static const field event_fields[] = {
    {"party", OBJECT, 0, party_fields, false}, {"updatePartyMemberIds", LIST, MCD_PEERS_MAX, &id_item, false},
    {"partyId", TEXT, MCD_ID_CAP - 1, NULL, false}, {"avgWaitTimeSeconds", NUMBER, INT32_MAX, NULL, false},
    {"details", OBJECT, 0, details_fields, false}, {0}};
static const field bridge_fields[] = {
    {"identity", TEXT, 64, NULL, true}, {"psk", TEXT, 64, NULL, true}, {"hostIp", TEXT, 63, NULL, true}, {"port", NUMBER, 65535, NULL, true},
    {"slot", NUMBER, 255, NULL, false}, {"sessionId", ID, 0, NULL, true}, {"userId", ID, 0, NULL, true}, {0}};
static const field guest_fields[] = {
    {"hostId", TEXT, MCD_ID_CAP - 1, NULL, false}, {"userId", TEXT, MCD_ID_CAP - 1, NULL, false}, {"name", TEXT, 63, NULL, false},
    {"platformUserId", NUMBER, INT32_MAX, NULL, false}, {"characterData", OBJECT, 0, hero_fields, false}, {0}};
static const field guest_item = {NULL, OBJECT, 0, guest_fields, true};
static const field data_fields[] = {
    {"characterId", ID, 0, NULL, false}, {"loadout", LIST, 64, &loadout_item, false}, {"connected", BOOL, 0, NULL, false},
    {"newPartyType", TEXT, 15, NULL, false}, {"preferredRegions", LIST, 3, &region_item, false},
    {"guestPartyMembers", LIST, MCD_PEERS_MAX - 1, &guest_item, false}, {0}};
static const field request_fields[] = {
    {"userId", ID, 0, NULL, true}, {"partyId", TEXT, MCD_ID_CAP - 1, NULL, false}, {"memberId", TEXT, MCD_ID_CAP - 1, NULL, false},
    {"action", TEXT, 31, NULL, false}, {"target", TEXT, MCD_ID_CAP - 1, NULL, false}, {"code", TEXT, 15, NULL, false},
    {"sessionId", TEXT, MCD_ID_CAP - 1, NULL, false}, {"identity", TEXT, 64, NULL, false},
    {"topic", TEXT, 31, NULL, false}, {"event", TEXT, 63, NULL, false}, {"matchmaking", BOOL, 0, NULL, false},
    {"handoff", BOOL, 0, NULL, false}, {"newParty", BOOL, 0, NULL, false}, {"reachable", BOOL, 0, NULL, false},
    {"partyMembers", LIST, MCD_PEERS_MAX, &member_item, false}, {"grantParty", OBJECT, 0, party_fields, false},
    {"body", OBJECT, 0, event_fields, false}, {"gameBridge", OBJECT, 0, bridge_fields, false}, {"data", OBJECT, 0, data_fields, false}, {0}};
static const field request_item = {NULL, OBJECT, 0, request_fields, true};
static const field grant_fields[] = {
    {"characterId", ID, 0, NULL, true}, {"sessionId", ID, 0, NULL, true}, {"grant", TEXT, 64, NULL, true},
    {"revision", NUMBER, WHOLE_MAX, NULL, true}, {"lastOperation", NUMBER, WHOLE_MAX, NULL, true},
    {"lastOperationRevision", NUMBER, WHOLE_MAX, NULL, true}, {"lifetimeSeconds", NUMBER, WHOLE_MAX, NULL, true}, {0}};
static const field grant_item = {NULL, OBJECT, 0, grant_fields, true};
static const field answer_fields[] = {
    {"party", OBJECT, 0, party_fields, false}, {"gameBridge", OBJECT, 0, bridge_fields, false},
    {"characterGrants", LIST, MCD_PEERS_MAX, &grant_item, false}, {"partyId", TEXT, MCD_ID_CAP - 1, NULL, false},
    {"userId", TEXT, MCD_ID_CAP - 1, NULL, false}, {"heir", TEXT, MCD_ID_CAP - 1, NULL, false}, {"codeOwner", TEXT, 64, NULL, false},
    {"connected", BOOL, 0, NULL, false}, {"searching", BOOL, 0, NULL, false},
    {"details", OBJECT, 0, details_fields, false}, {"errorMessage", TEXT, 255, NULL, false}, {0}};
static const field answer_item = {NULL, OBJECT, 0, answer_fields, true};

static cJSON *rebuild(const field *f, const cJSON *v)
{
    switch (f->kind) {
    case ID: return cJSON_IsString(v) && ident(v->valuestring) ? cJSON_CreateString(v->valuestring) : NULL;
    case TEXT: return cJSON_IsString(v) && strlen(v->valuestring) <= (size_t)f->max ? cJSON_CreateString(v->valuestring) : NULL;
    case NUMBER: return cJSON_IsNumber(v) && fabs(v->valuedouble) <= f->max && trunc(v->valuedouble) == v->valuedouble ?
                        cJSON_CreateNumber(v->valuedouble) : NULL;
    case BOOL: return cJSON_IsBool(v) ? cJSON_CreateBool(cJSON_IsTrue(v)) : NULL;
    }
    bool list = f->kind == LIST, ok = true;
    if (list ? !cJSON_IsArray(v) || cJSON_GetArraySize(v) > (int)f->max : !cJSON_IsObject(v)) return NULL;
    cJSON *out = list ? cJSON_CreateArray() : cJSON_CreateObject(), *item;
    const cJSON *x = v->child;
    for (const field *g = f->of; ok && out && (list ? x != NULL : g->name != NULL); x = list ? x->next : NULL, g += !list) {
        if (!list && !(x = get(v, g->name))) { ok = !g->need; continue; }
        item = rebuild(g, x);
        ok = item && (list ? cJSON_AddItemToArray(out, item) : cJSON_AddItemToObject(out, g->name, item));
        if (!ok) cJSON_Delete(item);
    }
    if (!ok) { cJSON_Delete(out); out = NULL; }
    return out;
}

static cJSON *character_data(const cJSON *metadata)
{
    const char *id = mcd_js(metadata, "id");
    if (!ident(id)) return NULL;
    const cJSON *list = get(metadata, "loadout");
    if (!list) list = get(get(metadata, "characterData"), "loadout");
    cJSON *out = cJSON_CreateObject();
    if (out) {
        cJSON *loadout = rebuild(&hero_fields[1], list);
        cJSON_AddStringToObject(out, "characterId", id);
        set(out, "loadout", loadout ? loadout : cJSON_CreateArray());
    }
    return out;
}

static cJSON *selected(void)
{
    cJSON *metadata = mcd_character_selected();
    cJSON *data = character_data(metadata);
    cJSON_Delete(metadata);
    return data;
}

static cJSON *owned_guest(const char *id)
{
    mcd_request *req = calloc(1, sizeof(*req));
    if (!req) return NULL;
    mcd_response res = {0};
    req->loopback = true;
    strcpy(req->method, "GET");
    snprintf(req->path, sizeof(req->path), "/spicewood/characters/id/%s", id);
    bool found = mcd_characters_route(req, &res);
    free(req);
    cJSON *metadata = found && res.status == 200 && res.body ?
        cJSON_ParseWithLength((const char *)res.body, res.body_len) : NULL;
    cJSON *out = eq(mcd_js(metadata, "playerType"), "GUEST") ? character_data(metadata) : NULL;
    cJSON_Delete(metadata);
    free(res.body);
    return out;
}

static cJSON *make_member(const char *user, const char *name, const cJSON *character)
{
    cJSON *m = cJSON_CreateObject();
    if (!m) return NULL;
    char id[37];
    mcd_uuid(id);
    if (!ident(id)) { cJSON_Delete(m); return NULL; }
    cJSON_AddStringToObject(m, "id", id);
    if (*user) {
        cJSON_AddStringToObject(m, "userId", user);
        cJSON_AddStringToObject(m, "profileId", user);
    }
    cJSON_AddNumberToObject(m, "position", 0);
    cJSON_AddStringToObject(m, "platform", "PLAYSTATION");
    cJSON_AddStringToObject(m, "platformId", *user ? user : id);
    cJSON_AddStringToObject(m, "status", "CONNECTED");
    cJSON *names = cJSON_AddObjectToObject(m, "profileNames");
    cJSON_AddStringToObject(names, "platformName", name);
    cJSON_AddStringToObject(names, "publisherName", name);
    if (character) set(m, "characterData", copy(character));
    return m;
}

/* Positions are 1-based: the client indexes its four UI slots with position - 1
 * and abandons the whole party refresh (code, names, heroes) on a bad slot. */
static void add_member(cJSON *p, cJSON *m)
{
    cJSON *position = get(m, "position");
    cJSON_SetNumberValue(position, count_members(p) + 1);
    cJSON_AddItemToArray(members(p), m);
}

static bool new_code(char code[9])
{
    static const char alphabet[] = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    static const char hex[] = "0123456789abcdef";
    char random[17];
    if (mcd_random_hex(random, 8) != 0) return false;
    for (size_t i = 0; i < 8; ++i) {
        const char *a = strchr(hex, random[2 * i]), *b = strchr(hex, random[2 * i + 1]);
        unsigned byte = (a ? (unsigned)(a - hex) * 16 : 0) + (b ? (unsigned)(b - hex) : 0);
        code[i] = alphabet[byte % (sizeof(alphabet) - 1)];
    }
    code[8] = 0;
    return true;
}

/* Somebody who should not come back knows the old one. */
static void change_code(void)
{
    char code[9];
    if (!new_code(code)) return;
    snprintf(state.last_code, sizeof(state.last_code), "%s", mcd_js(state.party, "code"));
    set(state.party, "code", cJSON_CreateString(code));
}

static bool new_solo(void)
{
    bridge_invalidate_locked();
    char id[37], code[9];
    cJSON *old = human(state.party, mcd_self.id);
    cJSON *p = cJSON_CreateObject();
    cJSON *fallback = old ? NULL : selected();
    cJSON *me = make_member(mcd_self.id, mcd_self.name, old ? get(old, "characterData") : fallback);
    cJSON_Delete(fallback);
    mcd_uuid(id);
    if (!p || !me || !ident(id) || !new_code(code)) {
        cJSON_Delete(p);
        cJSON_Delete(me);
        cJSON_Delete(state.party);
        state.party = NULL;
        state.coordinator[0] = state.removed[0] = state.matched[0] = 0;
        state.starting = false;
        state.start_until = state.match_until = state.local_until = 0;
        memset(state.remotes, 0, sizeof(state.remotes));
        state.match[0] = state.start_match[0] = state.handoff_target[0] = 0;
        cJSON_Delete(state.pending_character);
        cJSON_Delete(state.pending_guests);
        state.pending_character = state.pending_guests = NULL;
        ++state.generation;
        ++state.epoch;
        return false;
    }
    const char *hero = mcd_js(get(me, "characterData"), "characterId");
    mcd_log("party", "solo party hero=%s", *hero ? hero : "none");
    cJSON_AddStringToObject(p, "id", id);
    cJSON_AddStringToObject(p, "ownerId", mcd_self.id);
    cJSON_AddStringToObject(p, "type", "PRIVATE");
    cJSON_AddStringToObject(p, "code", code);
    cJSON_AddNumberToObject(p, "version", 1);
    cJSON_AddBoolToObject(p, "crossPlayEnabled", false);
    cJSON_AddArrayToObject(p, "partyMembers");
    add_member(p, me);
    cJSON_Delete(state.party);
    state.party = p;
    state.coordinator[0] = state.removed[0] = state.matched[0] = 0;
    state.handoff_target[0] = 0;
    state.return_at = state.meet_until = 0;
    state.heir[0] = state.code_owner[0] = 0;
    state.meeting = state.apart = state.carry_on = false;
    state.prior_type[0] = state.last_code[0] = 0;
    memset(state.barred, 0, sizeof(state.barred));
    cJSON_Delete(state.pending_character);
    cJSON_Delete(state.pending_guests);
    state.pending_character = state.pending_guests = NULL;
    state.starting = false;
    state.start_until = 0;
    state.local_until = 0;
    memset(state.remotes, 0, sizeof(state.remotes));
    state.start_match[0] = 0;
    ++state.generation;
    ++state.epoch;
    state.down_samples = 0;
    return true;
}

static cJSON *game_session(const char *address, int port)
{
    cJSON *o = cJSON_CreateObject();
    cJSON_AddStringToObject(o, "ipV4Address", address);
    cJSON_AddStringToObject(o, "region", REGION);
    cJSON *ports = cJSON_AddArrayToObject(o, "ports");
    cJSON *game = cJSON_CreateObject();
    if (cJSON_AddItemToArray(ports, game)) {
        cJSON_AddStringToObject(game, "name", "GamePort");
        cJSON_AddNumberToObject(game, "port", port);
        cJSON_AddStringToObject(game, "protocol", "UDP");
    } else cJSON_Delete(game);
    return o;
}

static int session_port(const cJSON *server)
{
    const cJSON *ports = get(server, "ports");
    if (!cJSON_IsArray(ports) || !eq(mcd_js(server, "region"), REGION)) return 0;
    cJSON *entry;
    cJSON_ArrayForEach(entry, ports) {
        const cJSON *port = get(entry, "port");
        if (eq(mcd_js(entry, "name"), "GamePort") && eq(mcd_js(entry, "protocol"), "UDP") &&
            int_value(port, 1, 65535)) return port->valueint;
    }
    return 0;
}

static bool local_address(const char *address)
{
    struct in_addr ip;
    return inet_pton(AF_INET, address, &ip) == 1 && eq(address, mcd_cfg.advertise);
}

static bool peer_address(const char *address)
{
    struct in_addr ip;
    const mcd_pair *peer = party_peer();
    if (!peer || inet_pton(AF_INET, address, &ip) != 1 || strncmp(peer->url, "https://", 8) != 0) return false;
    /* Behind a router a host only knows its LAN address. We never connect to this
     * value: gameplay always goes to the address configured for the peer. */
    if (peer->dial || peer->guest) return true;
    const char *host = peer->url + 8;
    size_t len = strcspn(host, ":");
    return strlen(address) == len && strncmp(address, host, len) == 0;
}

/* Another member has this id. Games compare them without regard to case. */
static bool id_taken(const cJSON *party, const cJSON *except, const char *user)
{
    const cJSON *m;
    cJSON_ArrayForEach(m, members(party))
        if (m != except && (!strcasecmp(mcd_js(m, "userId"), user) || !strcasecmp(mcd_js(m, "id"), user))) return true;
    return false;
}

/* The party consists of our own objects and of rebuilt ones, so all types are right. */
static bool party_valid(const cJSON *party, const char *sender, bool keep_self)
{
    const char *type = mcd_js(party, "type");
    if (!*mcd_js(party, "code") || !version(party) ||
        (!party_type(type) && !eq(type, "LOCKED")) || !cJSON_IsFalse(get(party, "crossPlayEnabled")) ||
        count_members(party) < 1 || count_members(party) > MCD_PEERS_MAX ||
        !human(party, mcd_js(party, "ownerId")) || (keep_self && !human(party, mcd_self.id))) return false;
    cJSON *m;
    int pos = 1, own = 0, other = 0;
    cJSON_ArrayForEach(m, members(party)) {
        const char *id = mcd_js(m, "id"), *user = mcd_js(m, "userId"), *host = mcd_js(m, "hostId");
        cJSON *names = get(m, "profileNames"), *character = get(m, "characterData");
        if (find_member(party, id, false) != m || !eq(mcd_js(m, "platform"), "PLAYSTATION") ||
            (!eq(mcd_js(m, "status"), "CONNECTED") && !eq(mcd_js(m, "status"), "DISCONNECTED")) ||
            !int_value(get(m, "position"), pos, pos) ||
            !*mcd_js(names, "platformName") || !*mcd_js(names, "publisherName")) return false;
        ++pos;
        if (character) {
            cJSON *other_member;
            cJSON_ArrayForEach(other_member, members(party))
                if (other_member != m && get(other_member, "characterData") &&
                    !strcasecmp(mcd_js(character, "characterId"),
                                mcd_js(get(other_member, "characterData"), "characterId"))) return false;
        }
        if (get(m, "hostId")) {
            const cJSON *parent = find_member(party, host, false);
            if (!parent || get(parent, "hostId") || !int_value(get(m, "platformUserId"), 0, INT32_MAX) ||
                (*user && (eq(user, mcd_self.id) || eq(user, sender) || id_taken(party, m, user)))) return false;
            cJSON *other_member;
            cJSON_ArrayForEach(other_member, members(party)) {
                if (other_member == m) continue;
                if (eq(mcd_js(other_member, "hostId"), host) &&
                    int_value(get(other_member, "platformUserId"), get(m, "platformUserId")->valueint,
                              get(m, "platformUserId")->valueint)) return false;
            }
        } else if (eq(user, mcd_self.id)) {
            if (++own > 1) return false;
        } else if (eq(user, sender)) {
            if (++other > 1) return false;
        } else if (human(party, user) != m) return false;
    }
    cJSON *session = get(party, "gameSession");
    return !session || (session_port(session) &&
        (peer_address(mcd_js(session, "ipV4Address")) || local_address(mcd_js(session, "ipV4Address"))));
}

static cJSON *wrap_party(const cJSON *p, const cJSON *ids)
{
    cJSON *body = cJSON_CreateObject();
    set(body, "party", copy(p));
    if (ids) set(body, "updatePartyMemberIds", copy(ids));
    return body;
}

static cJSON *one_string(const char *key, const char *val)
{
    cJSON *o = cJSON_CreateObject();
    cJSON_AddStringToObject(o, key, val);
    return o;
}

static batch *reserve(void)
{
    batch *b = calloc(1, sizeof(*b));
    if (!b) return NULL;
    if (state.tail) state.tail->next = b;
    else state.head = b;
    state.tail = b;
    ++state.queued;
    return b;
}

static void queue_one(batch *b, unsigned to, const char *user, const char *topic, const char *event, cJSON *body, bool handoff)
{
    if (!b || !body || b->count == sizeof(b->pushes) / sizeof(*b->pushes)) {
        cJSON_Delete(body);
        return;
    }
    push *p = &b->pushes[b->count++];
    snprintf(p->topic, sizeof(p->topic), "%s", topic);
    snprintf(p->event, sizeof(p->event), "%s", event);
    p->body = body;
    p->to = to;
    snprintf(p->user, sizeof(p->user), "%s", user);
    p->handoff = handoff;
    p->generation = state.generation;
    p->epoch = state.epoch;
    snprintf(p->game_id, sizeof(p->game_id), "%s", state.game_id);
}

/* REMOTE: every other console that is in the party now, except one. In a larger party
 * a console that does not answer is left out of party news; its own ping brings it up to
 * date. */
static void queue_except(batch *b, unsigned to, const char *except, const char *topic, const char *event, cJSON *body)
{
    if (to & LOCAL) queue_one(b, LOCAL, "", topic, event, copy(body), false);
    if (to & REMOTE)
        for (cJSON *m = next_remote(NULL); m; m = next_remote(m))
            if (!eq(mcd_js(m, "userId"), except) &&
                (!eq(topic, "Party") || !next_remote(next_remote(NULL)) || eq(mcd_js(m, "status"), "CONNECTED"))) queue_one(b, REMOTE, mcd_js(m, "userId"), topic, event, copy(body), false);
    cJSON_Delete(body);
}

static void queue(batch *b, unsigned to, const char *topic, const char *event, cJSON *body)
{
    queue_except(b, to, "", topic, event, body);
}

static void party_push(batch *b, unsigned to, const char *event, const cJSON *ids)
{
    if (to && state.party) queue(b, to, "Party", event, wrap_party(state.party, ids));
}

/* Tell a console that it is no longer in this party; call after removing it. */
static void push_kicked(batch *b, const char *user, const char *member_id)
{
    cJSON *ids = cJSON_CreateStringArray(&member_id, 1), *kicked = wrap_party(state.party, ids);
    cJSON_DeleteItemFromObjectCaseSensitive(get(kicked, "party"), "gameSession");
    if (state.last_code[0]) set(get(kicked, "party"), "code", cJSON_CreateString(state.last_code));
    queue_one(b, REMOTE, user, "Party", "SelfKicked", kicked, false);
    cJSON_Delete(ids);
}

static void creation_failed(batch *b)
{
    cJSON *body = one_string("error", "INTERNAL");
    cJSON *details = cJSON_AddObjectToObject(body, "details");
    cJSON_AddStringToObject(details, "errorCategory", "INTERNAL");
    cJSON_AddStringToObject(details, "errorCode", "FAILED_TO_CREATE_PARTY");
    cJSON_AddStringToObject(body, "errorMessage", "Secure party identity could not be created");
    queue(b, LOCAL, "Error", "Error", body);
}

static bool callback_url(char out[128])
{
    struct in_addr ip;
    if (inet_pton(AF_INET, mcd_cfg.advertise, &ip) != 1) return false;
    /* Guests by party code connect to the address the tracker gave them, not to this one. */
    if (!mcd_is_lan_ip(ip) || ((ntohl(ip.s_addr) >> 24) == 127 && !mcd_cfg.tracker[0] && !peer_address(mcd_cfg.advertise))) return false;
    if (mcd_cfg.port == 443) snprintf(out, 128, "https://%s", mcd_cfg.advertise);
    else snprintf(out, 128, "https://%s:%d", mcd_cfg.advertise, mcd_cfg.port);
    return true;
}

static cJSON *envelope(void)
{
    return one_string("userId", mcd_self.id);
}

static bool peer_valid(const mcd_request *req, const cJSON *payload)
{
    const char *user = mcd_js(payload, "userId");
    return mcd_pair_by_id(req->peer_id) && !eq(user, mcd_self.id) && eq(user, req->peer_id);
}

static bool peer_call(const char *recipient, const char *route, cJSON *owned_request, mcd_response *res)
{
    char *text = cJSON_PrintUnformatted(owned_request);
    cJSON_Delete(owned_request);
    if (!text) return false;
    const mcd_pair *peer = mcd_pair_by_id(recipient);
    int rc = peer ? mcd_http_peer(peer->url, "POST", route, text, strlen(text), res) : -1;
    free(text);
    return rc == 0;
}

static cJSON *response_json(const mcd_response *r)
{
    cJSON *raw = r->body_len <= ANSWER_MAX ? mcd_parse_json(r->body, r->body_len) : NULL;
    cJSON *answer = rebuild(&answer_item, raw);
    cJSON_Delete(raw);
    return answer;
}

/* The start of an answer for the log, without line breaks. */
static const char *printable(const mcd_response *r, char out[121])
{
    size_t n = 0;
    for (; n < 120 && n < r->body_len; ++n) out[n] = r->body[n] >= ' ' && r->body[n] < 127 ? (char)r->body[n] : '?';
    out[n] = 0;
    return out;
}

static const char *member_owner(const cJSON *, const cJSON *);
static bool same_local(const cJSON *, bool);
static bool adopt(const cJSON *, const char *, bool);

static int console_characters(const cJSON *party, const char *owner, char ids[MCD_PEERS_MAX][MCD_ID_CAP])
{
    const cJSON *root = human(party, owner);
    if (!root) return -1;
    int n = 0;
    cJSON *m;
    cJSON_ArrayForEach(m, members(party)) {
        if (m != root && !eq(mcd_js(m, "hostId"), mcd_js(root, "id"))) continue;
        if (n == MCD_PEERS_MAX || !get(m, "characterData")) return -1;
        snprintf(ids[n++], MCD_ID_CAP, "%s", mcd_js(get(m, "characterData"), "characterId"));
    }
    return n;
}

static bool console_selection_current(const cJSON *approved)
{
    char a[MCD_PEERS_MAX][MCD_ID_CAP], b[MCD_PEERS_MAX][MCD_ID_CAP];
    int n = console_characters(approved, mcd_self.id, a);
    int m = console_characters(state.party, mcd_self.id, b);
    if (n < 1 || n != m || !same_local(approved, false)) return false;
    for (int i = 0; i < n; ++i) {
        bool found = false;
        for (int j = 0; j < m; ++j) if (!strcasecmp(a[i], b[j])) found = true;
        if (!found) return false;
    }
    return true;
}

/* Without avgWaitTimeSeconds the game shows uninitialized memory as its wait
 * estimate. Send the average of our measured starts, in whole seconds. */
static cJSON *server_requested(void)
{
    int64_t ms = state.start_count ? state.start_total / state.start_count : TYPICAL_START_MS;
    cJSON *body = one_string("partyId", pid());
    cJSON_AddNumberToObject(body, "avgWaitTimeSeconds", (double)((ms + 999) / 1000));
    return body;
}

static bool grant_issued(const char *host, const char *session, const char *character)
{
    for (size_t i = 0; i < MCD_PEERS_MAX; ++i)
        if (eq(state.issued[i].host, host) && eq(state.issued[i].session, session) &&
            !strcasecmp(state.issued[i].character, character)) return true;
    return false;
}

static cJSON *issue_grants_locked(const char *host, const char *session, const cJSON *approved)
{
    if (!mcd_pair_by_id(host) || eq(host, mcd_self.id) || !ident(session) || strlen(session) >= 37 ||
        (!eq(state.coordinator, host) && !(state.moving && eq(state.join_host, host))) ||
        !eq(mcd_js(approved, "ownerId"), host) || !party_valid(approved, host, true) ||
        !console_selection_current(approved)) return NULL;
    char ids[MCD_PEERS_MAX][MCD_ID_CAP];
    int count = console_characters(approved, mcd_self.id, ids);
    bool existing[MCD_PEERS_MAX] = {false};
    for (int i = 0; i < count; ++i) existing[i] = grant_issued(host, session, ids[i]);
    if (!eq(state.game_id, session)) {
        bridge_invalidate_locked();
        snprintf(state.game_id, sizeof(state.game_id), "%s", session);
        state.game_role = BRIDGE_CLIENT;
    }
    uint64_t epoch = state.epoch;
    pthread_mutex_unlock(&mu);
    bridge_cleanup();
    cJSON *grants = cJSON_CreateArray();
    bool valid = grants != NULL;
    for (int i = 0; i < count && valid; ++i) {
        cJSON *g = mcd_character_grant_issue(host, ids[i], session);
        valid = g && cJSON_AddItemToArray(grants, g);
        if (!valid) cJSON_Delete(g);
    }
    pthread_mutex_lock(&mu);
    valid = valid && epoch == state.epoch && console_selection_current(approved) &&
            (eq(state.coordinator, host) || (state.moving && eq(state.join_host, host)));
    if (!valid) {
        /* We may have left meanwhile: that retired an older grant, and this request renewed it. */
        for (int i = 0; i < count; ++i)
            if (!grant_issued(host, session, ids[i])) mcd_character_grant_retire(host, ids[i], session, existing[i] ? 120 : 0);
        cJSON_Delete(grants);
        return NULL;
    }
    if (!eq(state.game_id, session)) {
        bridge_invalidate_locked();
        snprintf(state.game_id, sizeof(state.game_id), "%s", session);
        state.game_role = BRIDGE_CLIENT; /* pending private handshake, no proxy yet */
    }
    for (size_t j = 0; j < MCD_PEERS_MAX; ++j) {
        if (!state.issued[j].host[0]) continue;
        bool retained = false;
        for (int i = 0; i < count; ++i)
            if (eq(state.issued[j].host, host) && eq(state.issued[j].session, session) &&
                !strcasecmp(state.issued[j].character, ids[i])) retained = true;
        if (!retained)
            mcd_character_grant_retire(state.issued[j].host, state.issued[j].character, state.issued[j].session, 120);
        memset(&state.issued[j], 0, sizeof(state.issued[j]));
    }
    for (int i = 0; i < count; ++i) {
        snprintf(state.issued[i].host, MCD_ID_CAP, "%s", host);
        snprintf(state.issued[i].character, MCD_ID_CAP, "%s", ids[i]);
        snprintf(state.issued[i].session, 37, "%s", session);
    }
    return grants;
}

static bool grants_current_locked(const char *owner, const char *session)
{
    char ids[MCD_PEERS_MAX][MCD_ID_CAP];
    int count = console_characters(state.party, owner, ids);
    if (count < 1) return false;
    for (int i = 0; i < count; ++i) {
        bool found = false;
        for (size_t j = 0; j < BINDING_MAX; ++j)
            if (eq(state.bindings[j].user, owner) && eq(state.bindings[j].session, session) &&
                !strcasecmp(state.bindings[j].character, ids[i]) && !state.bindings[j].until) found = true;
        if (!found) return false;
    }
    return true;
}

static void release_binding(size_t i)
{
    mcd_peer_release(state.bindings[i].user, state.bindings[i].character, state.bindings[i].session);
    memset(&state.bindings[i], 0, sizeof(state.bindings[i]));
}

/* A console that comes and goes with new heroes cannot fill the table for the others: its
 * own oldest departed heroes make room. */
static void limit_bindings(const char *owner, const char *session, char ids[MCD_PEERS_MAX][MCD_ID_CAP], int count)
{
    for (;;) {
        int held = count;
        size_t oldest = BINDING_MAX;
        for (size_t j = 0; j < BINDING_MAX; ++j) {
            const binding *b = &state.bindings[j];
            bool wanted = !eq(b->user, owner);
            for (int i = 0; i < count; ++i) if (eq(b->session, session) && !strcasecmp(b->character, ids[i])) wanted = true;
            if (wanted) continue;
            ++held;
            if (b->until && (oldest == BINDING_MAX || b->until < state.bindings[oldest].until)) oldest = j;
        }
        if (held <= BINDING_SHARE || oldest == BINDING_MAX) return;
        release_binding(oldest);
    }
}

static bool import_grants_locked(const char *owner, const char *session, const cJSON *grants, bool replace)
{
    char ids[MCD_PEERS_MAX][MCD_ID_CAP];
    int count = console_characters(state.party, owner, ids);
    if (count < 1 || !cJSON_IsArray(grants) || cJSON_GetArraySize(grants) != count ||
        !eq(state.game_id, session) || state.game_role != BRIDGE_HOST) return false;
    for (int i = 0; i < count; ++i) {
        int matches = 0;
        cJSON *g;
        cJSON_ArrayForEach(g, grants)
            if (eq(mcd_js(g, "sessionId"), session) &&
                !strcasecmp(mcd_js(g, "characterId"), ids[i])) ++matches;
        if (matches != 1) return false;
    }
    limit_bindings(owner, session, ids, count);
    size_t free_slots = 0, needed = 0;
    for (size_t j = 0; j < BINDING_MAX; ++j) if (!state.bindings[j].user[0]) ++free_slots;
    for (int i = 0; i < count; ++i) {
        bool found = false;
        for (size_t j = 0; j < BINDING_MAX; ++j)
            if (eq(state.bindings[j].user, owner) && eq(state.bindings[j].session, session) &&
                !strcasecmp(state.bindings[j].character, ids[i])) found = true;
        if (!found) ++needed;
    }
    if (needed > free_slots ||
        /* Only known heroes can be reauthorized; a late joiner's are new here. */
        (replace && !needed ? mcd_peer_replace_grants(owner, session, grants) :
                   mcd_peer_register_grants(owner, session, grants)) != 0) return false;
    for (int i = 0; i < count; ++i) {
        size_t slot = BINDING_MAX;
        for (size_t j = 0; j < BINDING_MAX; ++j) {
            if (eq(state.bindings[j].user, owner) && eq(state.bindings[j].session, session) &&
                !strcasecmp(state.bindings[j].character, ids[i])) { slot = j; break; }
            if (slot == BINDING_MAX && !state.bindings[j].user[0]) slot = j;
        }
        snprintf(state.bindings[slot].user, MCD_ID_CAP, "%s", owner);
        snprintf(state.bindings[slot].character, MCD_ID_CAP, "%s", ids[i]);
        snprintf(state.bindings[slot].session, 37, "%s", session);
        state.bindings[slot].until = 0;
    }
    return true;
}

static bool fetch_grants_locked(const char *owner, bool replace)
{
    if (!has_session()) return false;
    if (!replace && grants_current_locked(owner, state.game_id)) return true;
    char game[37];
    snprintf(game, sizeof(game), "%s", state.game_id);
    uint64_t epoch = state.epoch, generation = state.generation;
    uint64_t request_serial = state.remotes[remote_slot(owner)].grant_request = ++state.grant_serial;
    cJSON *request = envelope();
    cJSON_AddStringToObject(request, "sessionId", game);
    cJSON_AddStringToObject(request, "partyId", pid());
    set(request, "grantParty", copy(state.party));
    pthread_mutex_unlock(&mu);
    mcd_response upstream = {0};
    bool ok = peer_call(owner, PEER_ROOT "grants", request, &upstream) && upstream.status == 200;
    cJSON *answer = ok ? response_json(&upstream) : NULL;
    free(upstream.body);
    pthread_mutex_lock(&mu);
    ok = ok && epoch == state.epoch && generation == state.generation && request_serial == state.remotes[remote_slot(owner)].grant_request &&
         import_grants_locked(owner, game, get(answer, "characterGrants"), replace);
    cJSON_Delete(answer);
    return ok;
}

/* host_fault: our own game could not take anybody, which is not the fault of this guest. */
static bool bridge_host_descriptor(const char *game, const char *user, const char *expected_identity, cJSON **descriptor, bool *host_fault)
{
    *descriptor = NULL;
    *host_fault = false;
    bridge_cleanup();
    pthread_mutex_lock(&bridge_mu);
    bridge_drain();
    pthread_mutex_lock(&mu);
    char root[MCD_ID_CAP], url[128];
    const mcd_pair *paired_console = mcd_pair_by_id(user);
    snprintf(root, sizeof(root), "%s", mcd_js(human(state.party, user), "id"));
    snprintf(url, sizeof(url), "%s", paired_console ? paired_console->url : "");
    char hero_members[MCD_PEERS_MAX][MCD_ID_CAP], hero_characters[MCD_PEERS_MAX][MCD_ID_CAP];
    char hero_net_ids[MCD_PEERS_MAX][MCD_ID_CAP];
    mcd_game_hero heroes[MCD_PEERS_MAX];
    size_t hero_count = 0;
    cJSON *hero_member;
    cJSON_ArrayForEach(hero_member, members(state.party)) {
        if (hero_member != human(state.party, user) && !eq(mcd_js(hero_member, "hostId"), root)) continue;
        if (hero_count == MCD_PEERS_MAX || !get(hero_member, "characterData")) { hero_count = 0; break; }
        snprintf(hero_members[hero_count], MCD_ID_CAP, "%s", mcd_js(hero_member, "id"));
        snprintf(hero_characters[hero_count], MCD_ID_CAP, "%s", mcd_js(get(hero_member, "characterData"), "characterId"));
        snprintf(hero_net_ids[hero_count], MCD_ID_CAP, "%s", mcd_js(hero_member, "userId"));
        heroes[hero_count] = (mcd_game_hero){hero_members[hero_count], hero_characters[hero_count],
                                           hero_net_ids[hero_count], get(hero_member, "hostId") != NULL};
        ++hero_count;
    }
    uint64_t epoch = state.epoch, generation = state.generation;
    int native = state.game_native;
    bool valid = authoritative() && has_session() && state.game_role == BRIDGE_HOST &&
                 eq(game, state.game_id) && root[0] && native > 0 &&
                 paired_console && hero_count > 0 && grants_current_locked(user, game);
    pthread_mutex_unlock(&mu);
    if (valid && (!eq(running_game, game) || running_role != BRIDGE_HOST || running_native != native)) {
        valid = mcd_game_host_open((uint16_t)native, game) == 0;
        if (valid) {
            snprintf(running_game, sizeof(running_game), "%s", game);
            running_role = BRIDGE_HOST;
            running_native = native;
        } else *host_fault = true;
    }
    if (valid) {
        int result = expected_identity ?
            mcd_game_host_reconnect(user, url, game, expected_identity, heroes, hero_count, descriptor) :
            mcd_game_host_member(user, url, heroes, hero_count, descriptor);
        valid = result == 0 && *descriptor;
        *host_fault = result == MCD_GAME_HOST_FAULT;
    }
    bridge_drain();
    pthread_mutex_lock(&mu);
    if (valid && eq(game, state.game_id)) seat(user, true);
    valid = valid && epoch == state.epoch && generation == state.generation &&
            authoritative() && eq(game, state.game_id) &&
            eq(root, mcd_js(human(state.party, user), "id"));
    pthread_mutex_unlock(&mu);
    if (!valid) {
        cJSON_Delete(*descriptor);
        *descriptor = NULL;
        /* Creation is serialized; no newer member can have been installed
         * between this failed generation check and revocation. */
        mcd_game_revoke(user);
    }
    pthread_mutex_unlock(&bridge_mu);
    return valid;
}

/* Called with mu; returns with mu. No private credential is retained by party
 * state. The client proxy becomes publishable only after authenticated DTLS. */
static bool bridge_client_locked(const cJSON *descriptor)
{
    const char *sid = mcd_js(descriptor, "sessionId");
    if (!ident(sid) || strlen(sid) >= sizeof(state.game_id) ||
        !eq(mcd_js(descriptor, "userId"), mcd_self.id)) {
        mcd_log("party", "client bridge descriptor invalid session=%d user=%d",
                ident(sid), eq(mcd_js(descriptor, "userId"), mcd_self.id));
        return false;
    }
    cJSON *private = copy(descriptor);
    if (!private) return false;
    char game[37], url[128];
    const mcd_pair *peer = party_peer();
    if (!peer) { mcd_log("party", "client bridge has no paired peer"); cJSON_Delete(private); return false; }
    snprintf(game, sizeof(game), "%s", sid);
    snprintf(url, sizeof(url), "%s", peer->url);
    uint64_t epoch = state.epoch, generation = state.generation;
    bool reconnect = state.game_reconnect;
    /* An identity this console has not used yet needs no rotation round trip;
     * one it already used may still own the host's previous DTLS channel. */
    bool unused = !reconnect && !eq(mcd_js(private, "identity"), state.game_identity);
    char recipient[MCD_ID_CAP];
    snprintf(recipient, sizeof(recipient), "%s", peer->id);
    pthread_mutex_unlock(&mu);
    bridge_cleanup();
    pthread_mutex_lock(&bridge_mu);
    bridge_drain();
    pthread_mutex_lock(&mu);
    bool current = epoch == state.epoch && generation == state.generation;
    if (!current) {
        /* The event and the ping of a new game can come together. The other one was faster
         * and its connection is in use, so leave it alone. */
        cJSON_Delete(private);
        pthread_mutex_unlock(&bridge_mu);
        return false;
    }
    pthread_mutex_unlock(&mu);
    uint64_t bridge_generation = 0;
    int healthy = current ? mcd_game_client_health(game, mcd_js(private, "identity"), &bridge_generation) : -1;
    if (current && reconnect && healthy > 0)
        current = mcd_game_client_repin(game, mcd_js(private, "identity"), bridge_generation) == 0;
    int port = current && unused ? mcd_game_client_open(private, url) : -1;
    if (current && port <= 0 && (reconnect || healthy < 0)) {
        cJSON *request = envelope();
        cJSON_AddStringToObject(request, "sessionId", game);
        cJSON_AddStringToObject(request, "identity", mcd_js(private, "identity"));
        mcd_response response = {0};
        bool rotated = peer_call(recipient, PEER_ROOT "bridge-reconnect", request, &response) && response.status == 200;
        char text[121];
        if (!rotated) mcd_log("party", "bridge-reconnect rejected status=%d body=%s", response.status, printable(&response, text));
        cJSON *reply = rotated ? response_json(&response) : NULL;
        const cJSON *next = get(reply, "gameBridge");
        rotated = rotated && eq(mcd_js(next, "sessionId"), game) &&
                  eq(mcd_js(next, "userId"), mcd_self.id);
        if (!rotated) mcd_log("party", "bridge-reconnect descriptor mismatch");
        if (rotated) {
            cJSON *fresh = copy(next);
            if (fresh) { cJSON_Delete(private); private = fresh; }
            else rotated = false;
        }
        current = rotated;
        cJSON_Delete(reply);
        free(response.body);
    }
    if (current && port <= 0) port = mcd_game_client_open(private, url);
    mcd_log("party", "client bridge open current=%d port=%d", current ? 1 : 0, port);
    bridge_drain();
    pthread_mutex_lock(&mu);
    current = current && epoch == state.epoch && generation == state.generation;
    if (port > 0 && current) {
        snprintf(state.game_id, sizeof(state.game_id), "%s", game);
        state.game_role = BRIDGE_CLIENT;
        state.game_native = 0;
        state.game_proxy = port;
        state.game_reconnect = false;
        snprintf(state.game_identity, sizeof(state.game_identity), "%s", mcd_js(private, "identity"));
        snprintf(running_game, sizeof(running_game), "%s", game);
        running_role = BRIDGE_CLIENT;
        running_native = 0;
    } else {
        if (current) state.game_proxy = 0;
        pthread_mutex_unlock(&mu);
        mcd_game_stop_session(game);
        running_game[0] = 0;
        running_role = running_native = 0;
        pthread_mutex_lock(&mu);
    }
    cJSON_Delete(private);
    pthread_mutex_unlock(&bridge_mu);
    return port > 0 && current;
}

static bool ensure_guest_ready_locked(bool reconnect)
{
    if (authoritative() || !has_session()) return true;
    if (reconnect) state.game_reconnect = true;
    char host[MCD_ID_CAP], party[MCD_ID_CAP];
    snprintf(host, sizeof(host), "%s", state.coordinator);
    snprintf(party, sizeof(party), "%s", pid());
    uint64_t epoch = state.epoch;
    cJSON *request = envelope();
    cJSON_AddStringToObject(request, "partyId", party);
    pthread_mutex_unlock(&mu);
    mcd_response upstream = {0};
    bool ok = peer_call(host, PEER_ROOT "ping", request, &upstream) && upstream.status == 200;
    cJSON *answer = ok ? response_json(&upstream) : NULL;
    free(upstream.body);
    pthread_mutex_lock(&mu);
    const cJSON *remote = get(answer, "party");
    ok = ok && epoch == state.epoch && eq(party, pid()) && eq(host, state.coordinator) &&
         eq(mcd_js(remote, "id"), party) && party_valid(remote, host, true) && same_local(remote, false) &&
         get(remote, "gameSession") && peer_address(mcd_js(get(remote, "gameSession"), "ipV4Address")) &&
         bridge_client_locked(get(answer, "gameBridge")) && adopt(remote, host, false);
    cJSON_Delete(answer);
    return ok;
}

/* Attach only to the private HTTPS response, never to its nested party object. */
static bool bridge_attach_locked(cJSON *reply, const char *user)
{
    if (!has_session()) return true;
    char game[37];
    snprintf(game, sizeof(game), "%s", state.game_id);
    uint64_t epoch = state.epoch;
    pthread_mutex_unlock(&mu);
    cJSON *descriptor = NULL;
    bool host_fault, valid = bridge_host_descriptor(game, user, NULL, &descriptor, &host_fault);
    pthread_mutex_lock(&mu);
    valid = valid && epoch == state.epoch && eq(game, state.game_id) && human(state.party, user);
    if (valid) set(reply, "gameBridge", descriptor);
    else cJSON_Delete(descriptor);
    return valid;
}

static bool local_event(const push *e)
{
    const cJSON *p = get(e->body, "party"), *session = get(p, "gameSession");
    if (!session || !strncmp(mcd_js(session, "ipV4Address"), LISTEN_MAP, strlen(LISTEN_MAP)))
        return mcd_ws_event(e->topic, e->event, e->body) == 0;
    pthread_mutex_lock(&mu);
    bool guest = state.game_role == BRIDGE_CLIENT;
    bool host = authoritative() && state.game_role == BRIDGE_HOST;
    bool current = e->epoch == state.epoch && eq(e->game_id, state.game_id) && !state.game_reconnect;
    int port = state.game_proxy;
    pthread_mutex_unlock(&mu);
    if (!current || (!host && !guest) || (guest && port <= 0)) return false;
    if (!guest) return mcd_ws_event(e->topic, e->event, e->body) == 0;
    cJSON *body = copy(e->body);
    set(get(body, "party"), "gameSession", game_session("127.0.0.1", port));
    int result = mcd_ws_event(e->topic, e->event, body);
    cJSON_Delete(body);
    return result == 0;
}

static void clear_handoff(void)
{
    if (state.handoff) {
        cJSON_Delete(state.handoff->body);
        free(state.handoff);
        state.handoff = NULL;
    }
    state.handoff_at = state.handoff_until = 0;
    state.handoff_target[0] = 0;
}

static void start_failed(batch *b);
static void clear_session(batch *b);
static void release(void *arg);
static void remove_member(const char *id, bool remote);

/* One guest that cannot take part must not end the game of the others. True when
 * it was removed, false when it was the only one. */
static bool drop_guest(batch *b, const char *user)
{
    cJSON *m = human(state.party, user);
    if (!m || !next_remote(NULL) || (next_remote(NULL) == m && !next_remote(m))) return false;
    char id[MCD_ID_CAP];
    snprintf(id, sizeof(id), "%s", mcd_js(m, "id"));
    mcd_log("party", "a guest could not take part; the others continue");
    remove_member(id, true);
    advance();
    party_push(b, recipients(), "PlayerLeave", NULL);
    push_kicked(b, user, id); /* last: it may not answer */
    return true;
}

/* Send to another console. False when it did not answer at all. */
static bool deliver(const push *e)
{
    const char *peer = e->user;
    cJSON *req = envelope();
    if (!req) return false;
    cJSON_AddStringToObject(req, "topic", e->topic);
    cJSON_AddStringToObject(req, "event", e->event);
    if (e->handoff) cJSON_AddBoolToObject(req, "handoff", true);
    set(req, "body", copy(e->body));
    bool starting_request = eq(e->topic, "GameServer") && eq(e->event, "ServerRequested");
    if (starting_request) {
        cJSON_AddStringToObject(req, "sessionId", e->game_id);
        pthread_mutex_lock(&mu);
        set(req, "grantParty", copy(state.party));
        pthread_mutex_unlock(&mu);
    }
    if (get(get(e->body, "party"), "gameSession")) {
        cJSON *descriptor = NULL;
        pthread_mutex_lock(&mu);
        bool current = e->epoch == state.epoch && eq(e->game_id, state.game_id);
        pthread_mutex_unlock(&mu);
        bool host_fault = false;
        if (!current || !bridge_host_descriptor(e->game_id, peer, NULL, &descriptor, &host_fault)) {
            cJSON_Delete(req);
            pthread_mutex_lock(&mu);
            batch *failed = NULL;
            if (eq(e->event, "ServerReady") && authoritative() && has_session() &&
                e->epoch == state.epoch && eq(e->game_id, state.game_id) &&
                eq(mcd_js(human(get(e->body, "party"), peer), "id"), mcd_js(human(state.party, peer), "id")) &&
                human(state.party, peer)) {
                failed = reserve();
                if (failed && (host_fault || !drop_guest(failed, peer))) { clear_session(failed); start_failed(failed); }
            }
            pthread_mutex_unlock(&mu);
            if (failed) release(failed);
            return true; /* no authenticated tunnel means no raw ServerReady fallback */
        }
        set(req, "gameBridge", descriptor);
    }
    mcd_response res = {0};
    bool reached = peer_call(peer, PEER_ROOT "event", req, &res), accepted = reached && res.status == 200;
    if (starting_request) {
        cJSON *answer = accepted ? response_json(&res) : NULL;
        pthread_mutex_lock(&mu);
        batch *failed = NULL;
        if (state.starting && state.generation == e->generation && eq(state.game_id, e->game_id) && human(state.party, peer) &&
            (!accepted || !import_grants_locked(peer, e->game_id, get(answer, "characterGrants"), false))) {
            failed = reserve();
            if (failed && !drop_guest(failed, peer)) start_failed(failed);
        }
        pthread_cond_broadcast(&granted);
        pthread_mutex_unlock(&mu);
        cJSON_Delete(answer);
        bridge_cleanup();
        if (failed) release(failed);
    }
    char text[121];
    if (!accepted) mcd_log("warn", "LAN party event %s/%s could not be delivered status=%d body=%s",
                            e->topic, e->event, res.status, printable(&res, text));
    free(res.body);
    if (!e->handoff) return reached;
    pthread_mutex_lock(&mu);
    const cJSON *p = get(e->body, "party");
    if (accepted) {
        /* The old coordinator stays authoritative until the recipient ACKs.
         * A retry after a lost ACK is accepted idempotently by the new owner. */
        if (e->epoch == state.epoch && eq(mcd_js(p, "id"), pid()) &&
            eq(mcd_js(p, "ownerId"), peer)) {
            snprintf(state.coordinator, sizeof(state.coordinator), "%s", peer);
            snprintf(state.peer, sizeof(state.peer), "%s", peer);
            clear_handoff();
        } else if (state.handoff && eq(mcd_js(get(state.handoff->body, "party"), "id"), mcd_js(p, "id")))
            clear_handoff();
    } else if (e->epoch == state.epoch) {
        if (!state.handoff) {
            state.handoff = malloc(sizeof(*state.handoff));
            if (state.handoff) {
                *state.handoff = *e;
                state.handoff->body = copy(e->body);
                state.handoff_until = ms_now(CLOCK_MONOTONIC) + GRACE_MS;
            }
        }
        state.handoff_at = ms_now(CLOCK_MONOTONIC) + PROBE_MS;
    }
    pthread_mutex_unlock(&mu);
    return reached;
}

static bool obsolete(const push *e)
{
    const cJSON *party = get(e->body, "party");
    bool ours = eq(mcd_js(party, "id"), pid());
    return e->epoch != state.epoch || (get(party, "gameSession") && !eq(e->game_id, state.game_id)) ||
        ((e->to & LOCAL) && party && !eq(e->event, "SelfKicked") && !ours) ||
        (eq(e->event, "ServerRequested") && e->generation != state.generation);
}

/* Party news may be left out: the next ping of that console brings it the whole party. */
static bool is_news(const push *e)
{
    return eq(e->topic, "Party") && !e->handoff && !eq(e->event, "SelfKicked");
}
static void lag(outbox *o)
{
    size_t kept = 0;
    if (human(state.party, o->user)) state.remotes[remote_slot(o->user)].lagging = true;
    for (size_t i = 0; i < o->count; ++i) {
        if (is_news(&o->pushes[i])) cJSON_Delete(o->pushes[i].body);
        else o->pushes[kept++] = o->pushes[i];
    }
    o->count = kept;
}

static outbox *find_outbox(const char *user)
{
    outbox *o = state.outboxes;
    while (o && !eq(o->user, user)) o = o->next;
    return o;
}

/* Put it into the outbox of its console; takes the body. */
static void post(const push *e)
{
    outbox *o = find_outbox(e->user);
    if (!o && (o = calloc(1, sizeof(*o)))) {
        snprintf(o->user, sizeof(o->user), "%s", e->user);
        outbox **last = &state.outboxes;
        while (*last) last = &(*last)->next;
        *last = o;
    }
    if (o && o->count == OUTBOX_MAX) lag(o);
    bool late = is_news(e) && human(state.party, e->user) && state.remotes[remote_slot(e->user)].lagging;
    if (!o || late || o->count == OUTBOX_MAX) cJSON_Delete(e->body);
    else o->pushes[o->count++] = *e;
}

static void *send_outbox(void *arg)
{
    outbox *o = arg;
    pthread_mutex_lock(&mu);
    while (o->count) {
        push e = o->pushes[0];
        memmove(o->pushes, o->pushes + 1, --o->count * sizeof(e));
        bool skip = obsolete(&e);
        pthread_mutex_unlock(&mu);
        bool reached = skip || deliver(&e);
        cJSON_Delete(e.body);
        pthread_mutex_lock(&mu);
        if (!reached) lag(o);
    }
    outbox **at = &state.outboxes;
    while (*at != o) at = &(*at)->next;
    *at = o->next;
    pthread_mutex_unlock(&mu);
    free(o);
    return NULL;
}

/* Called with mu; returns with mu. The unit test has no threads and sends here. */
static void start_senders(void)
{
    for (;;) {
        outbox *o = state.outboxes;
        while (o && o->sending) o = o->next;
        if (!o) return;
        o->sending = true;
        pthread_mutex_unlock(&mu);
#ifdef MCD_PARTY_TEST
        send_outbox(o);
#else
        pthread_t sender;
        if (mcd_thread(&sender, send_outbox, o)) send_outbox(o);
        else pthread_detach(sender);
#endif
        pthread_mutex_lock(&mu);
    }
}

/* Called with mu; returns with mu after the signal or a short time. */
static void wait_tick(pthread_cond_t *signal)
{
    struct timespec until;
    clock_gettime(CLOCK_REALTIME, &until);
    until.tv_nsec += TICK_MS * 1000000L;
    if (until.tv_nsec >= 1000000000L) { ++until.tv_sec; until.tv_nsec -= 1000000000L; }
    pthread_cond_timedwait(signal, &mu, &until);
}

/* Our game may not travel before every guest has handed over its heroes. All are asked at
 * the same time; who does not answer in time cannot take part. */
static void await_grants(uint64_t start)
{
    int64_t limit = ms_now(CLOCK_MONOTONIC) + GRANTS_MS;
    start_senders();
    while (state.starting && state.generation == start) {
        const cJSON *m = next_remote(NULL);
        while (m && grants_current_locked(mcd_js(m, "userId"), state.game_id)) m = next_remote(m);
        if (!m) return;
        if (ms_now(CLOCK_MONOTONIC) < limit) { wait_tick(&granted); continue; }
        char user[MCD_ID_CAP];
        snprintf(user, sizeof(user), "%s", mcd_js(m, "userId"));
        batch *failed = reserve();
        if (!failed) return;
        if (!drop_guest(failed, user)) start_failed(failed);
        failed->ready = true;
    }
}

/* Deliver the batches in their order, up to the first that still waits for its HTTP answer.
 * Our game gets its events here; those for other consoles go into their outboxes. mu is not
 * held during websocket callbacks or LAN I/O. */
static void drain(void)
{
    pthread_mutex_lock(&mu);
    if (state.draining) { pthread_mutex_unlock(&mu); return; }
    state.draining = true;
    while (state.head && (state.head->ready || (state.head->until && ms_now(CLOCK_MONOTONIC) >= state.head->until))) {
        batch *b = state.head;
        state.head = b->next;
        if (!state.head) state.tail = NULL;
        --state.queued;
        for (size_t i = 0; i < b->count; ++i) {
            const push *e = &b->pushes[i];
            bool start = b->arm_start != 0, travel = eq(e->event, "ServerReady");
            if (start && travel) await_grants(b->arm_start);
            bool skip = obsolete(e) || (start ? !state.starting || state.generation != b->arm_start : travel && !has_session());
            if (e->to == REMOTE && !skip) { post(e); continue; }
            pthread_mutex_unlock(&mu);
            if (!skip) local_event(e);
            cJSON_Delete(e->body);
            pthread_mutex_lock(&mu);
        }
        int64_t now = ms_now(CLOCK_MONOTONIC);
        if (b->arm_start && state.starting && state.generation == b->arm_start)
            state.start_until = now + START_MS;
        if (b->arm_match[0] && eq(state.match, b->arm_match)) {
            state.match_at = now;
            state.match_until = now + (mcd_cfg.tracker[0] ? OWN_GAME_MS : MATCH_MS);
            state.probe_at = now;
        }
        pthread_cond_signal(&wake);
        if (b->ready) free(b);
        else b->done = true;
    }
    state.draining = false;
    start_senders();
    pthread_mutex_unlock(&mu);
}

/* Batches are reserved in the order of the changes; HTTP callbacks release only their own. */
static void release(void *arg)
{
    batch *b = arg;
    bridge_cleanup();
    pthread_mutex_lock(&mu);
    if (b->done) free(b);
    else b->ready = true;
    pthread_mutex_unlock(&mu);
    drain();
}

static void ack(mcd_response *res, batch *b, cJSON *body)
{
    if (body) mcd_json(res, 200, body);
    else mcd_empty(res, 200);
    if (b) {
        res->after_send = release;
        res->after_arg = b;
    }
}

static bool fail(mcd_response *res, int status, const char *code, const char *why)
{
    cJSON *o = one_string("error", status == 403 ? "FORBIDDEN" : status >= 500 ? "INTERNAL" : "INVALID_REQUEST");
    cJSON *details = cJSON_AddObjectToObject(o, "details");
    cJSON_AddStringToObject(details, "errorCategory", status == 403 ? "FORBIDDEN" : status >= 500 ? "INTERNAL" : "INVALID_REQUEST");
    cJSON_AddStringToObject(details, "errorCode", code);
    cJSON_AddStringToObject(o, "errorMessage", why);
    mcd_json(res, status, o);
    return true;
}

static bool peer_answer(mcd_response *res, batch *b, cJSON *reply, const char *user)
{
    if (get(get(reply, "party"), "gameSession") &&
        (!fetch_grants_locked(user, true) || !bridge_attach_locked(reply, user))) {
        cJSON_Delete(reply);
        return fail(res, 503, "COULD_NOT_START_GAME_SERVER", "Authenticated gameplay bridge is not ready");
    }
    ack(res, b, reply);
    return true;
}

static batch *begin(mcd_response *res)
{
    batch *b = reserve();
    if (b) ack(res, b, NULL);
    else fail(res, 500, "INTERNAL", "Could not schedule party events");
    return b;
}

static void cancel_match(batch *b, const char *event)
{
    if (!state.match[0]) return;
    if (event) queue(b, LOCAL, "Matchmaking", event, one_string("requestId", state.match));
    strcpy(state.canceled, state.match);
    state.match[0] = 0;
    state.match_until = 0;
}

static cJSON *start_error(void)
{
    cJSON *o = one_string("error", "INTERNAL");
    cJSON *details = cJSON_AddObjectToObject(o, "details");
    cJSON_AddStringToObject(details, "errorCategory", "INTERNAL");
    cJSON_AddStringToObject(details, "errorCode", "COULD_NOT_START_GAME_SERVER");
    cJSON_AddStringToObject(o, "errorMessage", "The LAN listen server did not become ready");
    return o;
}

/* The found game is over: the party is no longer open to strangers. */
static void end_public(void)
{
    if (!state.prior_type[0] || !authoritative()) return;
    set(state.party, "type", cJSON_CreateString(state.prior_type));
    state.prior_type[0] = 0;
    change_code();
}

static void clear_session(batch *b)
{
    end_public();
    bridge_invalidate_locked();
    ++state.generation;
    state.starting = false;
    state.start_until = 0;
    state.start_match[0] = 0;
    state.down_samples = 0;
    state.matched[0] = 0;
    if (!has_session()) return;
    cJSON_DeleteItemFromObjectCaseSensitive(state.party, "gameSession");
    advance();
    party_push(b, recipients(), "MemberUpdated", NULL);
}

/* The game starts with "Anyone can join". With us nobody gets in without the code: only a game
 * that matchmaking made is PUBLIC, see match_found(). */
static const char *chosen_type(const char *type) { return eq(type, "PUBLIC") ? "PRIVATE" : type; }

/* The search is over; the party is now a public game. */
static void match_found(void)
{
    snprintf(state.start_match, sizeof(state.start_match), "%s", state.match);
    snprintf(state.canceled, sizeof(state.canceled), "%s", state.match);
    state.match[0] = 0;
    state.match_until = 0;
    if (!mcd_cfg.tracker[0]) return;
    const char *type = mcd_js(state.party, "type");
    if (!eq(type, "PUBLIC")) snprintf(state.prior_type, sizeof(state.prior_type), "%s", type);
    set(state.party, "type", cJSON_CreateString("PUBLIC"));
}

/* Its entry in the list of kicked consoles, or NULL. */
static char *barred(const char *user)
{
    for (size_t i = 0; i < sizeof(state.barred) / sizeof(*state.barred); ++i) if (eq(state.barred[i], user)) return state.barred[i];
    return NULL;
}

static bool start_party(batch *b, int baseline)
{
    if (!state.party || state.starting || has_session()) return false;
    bridge_invalidate_locked();
    mcd_uuid(state.game_id);
    if (!ident(state.game_id)) return false;
    state.game_role = BRIDGE_HOST;
    state.initial_visibility_pending = false;
    state.starting = true;
    state.start_until = 0;
    state.baseline_up = baseline > 0;
    state.saw_down = !state.baseline_up;
    state.down_samples = 0;
    b->arm_start = ++state.generation;
    state.start_at = ms_now(CLOCK_MONOTONIC);
    queue(b, recipients(), "GameServer", "ServerRequested", server_requested());
    cJSON *host = wrap_party(state.party, NULL);
    set(get(host, "party"), "gameSession", game_session(LISTEN_MAP, GAME_PORT));
    queue(b, LOCAL, "Party", "ServerReady", host);
    return true;
}

static void ready_party(batch *b, int port)
{
    mcd_log("party", "host server ready port=%d advertise=%s", port, mcd_cfg.advertise);
    int64_t took = ms_now(CLOCK_MONOTONIC) - state.start_at;
    state.start_total += took > 0 ? took : 1;
    ++state.start_count;
    state.starting = false;
    state.start_until = 0;
    state.start_match[0] = 0;
    state.matched[0] = 0;
    state.down_samples = 0;
    state.game_native = port;
    set(state.party, "gameSession", game_session(mcd_cfg.advertise, port));
    advance();
    if (recipients() & REMOTE) party_push(b, REMOTE, "ServerReady", NULL);
}

static void start_failed(batch *b)
{
    mcd_log("party", "start failed: listen server not ready within 120s");
    end_public();
    bridge_invalidate_locked();
    ++state.generation;
    state.starting = false;
    state.start_until = 0;
    state.start_match[0] = 0;
    state.matched[0] = 0;
    queue(b, recipients(), "Error", "Error", start_error());
}

static const char *member_owner(const cJSON *party, const cJSON *member)
{
    return get(member, "hostId") ? mcd_js(find_member(party, mcd_js(member, "hostId"), false), "userId") :
                                 mcd_js(member, "userId");
}

static void retire_character(const char *owner, const char *character)
{
    for (size_t i = 0; i < BINDING_MAX; ++i)
        if (!strcasecmp(state.bindings[i].user, owner) && !strcasecmp(state.bindings[i].character, character) &&
            !state.bindings[i].until)
            state.bindings[i].until = ms_now(CLOCK_MONOTONIC) + LOGOUT_MS;
}

/* Lobby metadata is not a save capability. Only the owner's session-scoped
 * private grant, imported atomically before native travel, registers a hero. */
static bool remote_character_valid(const char *owner, const cJSON *data)
{
    char *text = data ? cJSON_PrintUnformatted(data) : NULL;
    bool fits = !data || (text && strlen(text) <= HERO_MAX);
    free(text);
    return mcd_pair_by_id(owner) && fits;
}

static bool character_used(const cJSON *p, const cJSON *except, const cJSON *data)
{
    if (!data) return false;
    const char *id = mcd_js(data, "characterId");
    cJSON *m;
    cJSON_ArrayForEach(m, members(p))
        if (m != except && !strcasecmp(id, mcd_js(get(m, "characterData"), "characterId"))) return true;
    return false;
}

static bool update_character(cJSON *member, const cJSON *data, bool remote, bool *changed)
{
    cJSON *old = get(member, "characterData");
    cJSON *next = data ? rebuild(&hero_item, data) : NULL; /* the data of a command may have more fields */
    *changed = false;
    if (data && !next) return false;
    if ((!old && !next) || (old && next && cJSON_Compare(old, next, true))) { cJSON_Delete(next); return true; }
    const char *owner = member_owner(state.party, member);
    if (character_used(state.party, member, next) || (remote && !remote_character_valid(owner, next))) { cJSON_Delete(next); return false; }
    if (remote && old && (!next || strcasecmp(mcd_js(next, "characterId"), mcd_js(old, "characterId"))))
        retire_character(owner, mcd_js(old, "characterId"));
    if (next) set(member, "characterData", next);
    else {
        cJSON_DeleteItemFromObjectCaseSensitive(member, "characterData");
    }
    *changed = true;
    return true;
}

static void remove_member(const char *id, bool remote)
{
    cJSON *list = members(state.party);
    cJSON *m = find_member(state.party, id, false);
    if (!m) return;
    bool root = !get(m, "hostId");
    if (remote && root) {
        revoke(mcd_js(m, "userId"));
        if (eq(mcd_js(m, "userId"), state.heir)) { state.heir[0] = 0; mcd_tracker_renew(); }
    }
    char owner[MCD_ID_CAP];
    snprintf(owner, sizeof(owner), "%s", member_owner(state.party, m));
    if (remote) retire_character(owner, mcd_js(get(m, "characterData"), "characterId"));
    cJSON_Delete(cJSON_DetachItemViaPointer(list, m));
    cJSON *next;
    int pos = 1;
    for (m = list->child; m; m = next) {
        next = m->next;
        if (root && eq(mcd_js(m, "hostId"), id)) {
            if (remote) retire_character(owner, mcd_js(get(m, "characterData"), "characterId"));
            cJSON_Delete(cJSON_DetachItemViaPointer(list, m));
        } else {
            cJSON *n = get(m, "position");
            cJSON_SetNumberValue(n, pos++);
        }
    }
}

static cJSON *id_array(const char *id)
{
    return cJSON_CreateStringArray(&id, 1);
}

static void leave_self(batch *b, bool new_party)
{
    size_t first = b->count, others = 0, first_other = 0;
    bridge_invalidate_locked();
    snprintf(state.departed, sizeof(state.departed), "%s", pid());
    cancel_match(b, "MatchMakingPartyChangeCanceled");
    if (authoritative() && next_remote(NULL)) {
        char id[MCD_ID_CAP], heir[MCD_ID_CAP];
        cJSON *m;
        snprintf(heir, sizeof(heir), "%s", choose_heir());
        snprintf(id, sizeof(id), "%s", mcd_js(human(state.party, mcd_self.id), "id"));
        cJSON_ArrayForEach(m, members(state.party)) {
            const char *owner = member_owner(state.party, m);
            if (!eq(owner, mcd_self.id)) retire_character(owner, mcd_js(get(m, "characterData"), "characterId"));
        }
        remove_member(id, false);
        set(state.party, "ownerId", cJSON_CreateString(heir));
        cJSON_DeleteItemFromObjectCaseSensitive(state.party, "gameSession");
        advance();
        /* The others have no connection to the new host yet. With the tracker they find it
         * by the party code, otherwise each of them goes on alone. */
        first_other = b->count;
        for (m = next_remote(NULL); m;) {
            char user[MCD_ID_CAP];
            if (mcd_cfg.tracker[0]) {
                if (!eq(mcd_js(m, "userId"), heir))
                    queue_one(b, REMOTE, mcd_js(m, "userId"), "Party", "PlayerLeave", wrap_party(state.party, NULL), false);
                m = next_remote(m);
                continue;
            }
            snprintf(user, sizeof(user), "%s", mcd_js(m, "userId"));
            if (eq(user, heir)) { m = next_remote(m); continue; }
            snprintf(id, sizeof(id), "%s", mcd_js(m, "id"));
            remove_member(id, true);
            push_kicked(b, user, id);
            m = next_remote(NULL);
        }
        others = b->count - first_other;
        queue_one(b, REMOTE, heir, "Party", "PlayerLeave", wrap_party(state.party, NULL), true);
    }
    if (new_party) {
        if (new_solo()) party_push(b, LOCAL, "PartyCreated", NULL);
        else creation_failed(b);
    } else {
        cJSON_Delete(state.party);
        state.party = NULL;
        state.coordinator[0] = state.removed[0] = state.matched[0] = 0;
        state.starting = false;
        state.down_samples = 0;
        ++state.generation;
        ++state.epoch;
    }
    /* The new host and our own game do not wait for the others. */
    if (others) {
        push last[MCD_PEERS_MAX];
        memcpy(last, b->pushes + first_other, others * sizeof(*last));
        memmove(b->pushes + first_other, b->pushes + first_other + others, (b->count - first_other - others) * sizeof(*last));
        memcpy(b->pushes + b->count - others, last, others * sizeof(*last));
    }
    /* This deliberate terminal handoff is part of the new transition, not an
     * older in-flight update. Other old-party batches retain their old epoch. */
    for (size_t i = first; i < b->count; ++i)
        if (b->pushes[i].to == REMOTE) b->pushes[i].epoch = state.epoch;
}

static bool configure_match(const cJSON *body)
{
    const cJSON *r = get(body, "preferredRegions");
    if (!r) return true;
    if (!cJSON_IsArray(r) || cJSON_GetArraySize(r) > 3) return false;
    cJSON *item;
    cJSON_ArrayForEach(item, r) if (!cJSON_IsString(item) || !bounded(item->valuestring, 64)) return false;
    return true;
}

static bool must_own(const char *action)
{
    return eq(action, "kick") || eq(action, "owner") || eq(action, "type") || eq(action, "start");
}

/* Applies a game command on the party's authority, using the authenticated actor.
 * Caller holds mu. The LAN request contains only this allowlisted command, never a
 * game HTTP request. No character blobs or hero writes pass through party state. */
static bool apply(const char *actor, const char *action, const char *target, const cJSON *data,
                  bool new_party, const char *request_id, int port, mcd_response *res)
{
    bool remote = !eq(actor, mcd_self.id);
    cJSON *member = human(state.party, actor);
    if (eq(action, "leave") && remote && (!member || (*target && !eq(target, mcd_js(member, "id"))))) {
        ack(res, NULL, NULL);
        return true;
    }
    if (state.handoff_target[0] && !eq(action, "leave") && !eq(action, "sync") && !eq(action, "presence"))
        return fail(res, 409, "INVALID_STATE", "Coordinator handoff is awaiting acknowledgement");
    if (!member) return fail(res, 403, "NOT_MEMBER", "The caller is not in this party");
    if (must_own(action) && !eq(actor, mcd_js(state.party, "ownerId")))
        return fail(res, 403, "NOT_OWNER_OF_PARTY", "Only the party leader may do that");
    if (eq(action, "sync")) {
        return remote ? peer_answer(res, NULL, wrap_party(state.party, NULL), actor) :
                        (ack(res, NULL, wrap_party(state.party, NULL)), true);
    }
    if (eq(action, "cancel-start")) {
        if (!(eq(actor, state.matched) && state.starting) && !eq(actor, mcd_js(state.party, "ownerId")))
            return fail(res, 403, "NOT_OWNER_OF_PARTY", "Only a match participant may cancel this start");
        batch *b = begin(res);
        if (b) clear_session(b);
        return true;
    }
    if (eq(action, "presence")) {
        if (!cJSON_IsBool(get(data, "connected")))
            return fail(res, 400, "INVALID_STATE", "Missing connection status");
        bool up = cJSON_IsTrue(get(data, "connected"));
        const char *status = up ? "CONNECTED" : "DISCONNECTED";
        if (!eq(mcd_js(member, "status"), status)) {
            batch *b = begin(res);
            if (!b) return true;
            set(member, "status", cJSON_CreateString(status));
            if (remote) state.remotes[remote_slot(actor)].until = up ? 0 : ms_now(CLOCK_MONOTONIC) + GRACE_MS;
            advance();
            party_push(b, recipients(), "MemberUpdated", NULL);
        } else ack(res, NULL, NULL);
        return true;
    }
    if (eq(action, "character")) {
        if (data && (!get(data, "characterId") || !get(data, "loadout"))) return fail(res, 400, "CHARACTER_NOT_FOUND", "Invalid character data");
        const cJSON *old = get(member, "characterData");
        bool same_hero = data && old && eq(mcd_js(data, "characterId"), mcd_js(old, "characterId"));
        if ((has_session() || state.starting) && !same_hero)
            return fail(res, 409, "GAME_SESSION_ATTACHED", "Leave the match before changing hero");
        batch *b = begin(res);
        if (!b) return true;
        bool changed;
        if (!update_character(member, data, remote, &changed)) {
            fail(res, 409, "PARTY_CHARACTER_NOT_UNIQUE", "Character already belongs to this party or cannot be registered");
        } else if (changed) {
            advance();
            party_push(b, recipients(), "MemberUpdated", NULL);
        }
        return true;
    }
    if (eq(action, "leave")) {
        batch *b = begin(res);
        if (!b) return true;
        if (!remote) {
            leave_self(b, new_party);
            if (new_party && !state.party)
                fail(res, 500, "FAILED_TO_CREATE_PARTY", "Secure party identity could not be created");
        }
        else {
            char id[MCD_ID_CAP];
            snprintf(id, sizeof(id), "%s", mcd_js(member, "id"));
            if (eq(actor, mcd_js(state.party, "ownerId"))) set(state.party, "ownerId", cJSON_CreateString(mcd_self.id));
            remove_member(id, true);
            state.matched[0] = 0;
            cancel_match(b, "MatchMakingPartyChangeCanceled");
            advance();
            party_push(b, recipients(), "PlayerLeave", NULL);
        }
        return true;
    }
    if (eq(action, "type")) {
        const char *type = mcd_js(data, "newPartyType");
        if (!party_type(type)) return fail(res, 400, "INVALID_STATE", "Party type must be PUBLIC, PRIVATE or FRIENDS");
        state.initial_visibility_pending = false;
        if (!eq(type, mcd_js(state.party, "type"))) type = chosen_type(type);
        if (eq(type, mcd_js(state.party, "type"))) { ack(res, NULL, NULL); return true; }
        batch *b = begin(res);
        if (!b) return true;
        if (eq(mcd_js(state.party, "type"), "PUBLIC")) change_code();
        state.prior_type[0] = 0;
        set(state.party, "type", cJSON_CreateString(type));
        cancel_match(b, "MatchMakingPartyChangeCanceled");
        advance();
        party_push(b, recipients(), "TypeUpdated", NULL);
        return true;
    }
    if (eq(action, "start") || eq(action, "match-start")) {
        if (eq(action, "match-start") && (!remote || !eq(actor, state.matched)))
            return fail(res, 403, "NOT_HOST", "No matchmaking start is pending for this member");
        if (state.starting || has_session()) { ack(res, NULL, NULL); return true; }
        if (!configure_match(data)) return fail(res, 400, "INVALID_STATE", "Malformed preferredRegions");
        char url[128];
        if (!callback_url(url)) return fail(res, 409, "COULD_NOT_START_GAME_SERVER", "Set advertise to the host's LAN IPv4 address");
        cJSON *player;
        cJSON_ArrayForEach(player, members(state.party))
            if (!get(player, "characterData"))
                return fail(res, 409, "CHARACTER_NOT_FOUND", "Every player must select an owned hero before starting");
        for (const cJSON *m = next_remote(NULL); m; m = next_remote(m))
            if (state.remotes[remote_slot(mcd_js(m, "userId"))].absent) {
                mcd_notify("The other players are still connecting to you. Try again in a moment.");
                return fail(res, 409, "INVALID_STATE", "Other consoles have not found the new host yet");
            }
        batch *b = begin(res);
        if (!b) return true;
        cancel_match(b, "MatchMakingPartyChangeCanceled");
        if (!start_party(b, port))
            return fail(res, 500, "COULD_NOT_START_GAME_SERVER", "Secure session identity could not be created");
        return true;
    }
    if (eq(action, "guests")) {
        const cJSON *list = get(data, "guestPartyMembers");
        int count = cJSON_GetArraySize(list);
        if (!cJSON_IsArray(list) || count < 1 || count >= MCD_PEERS_MAX)
            return fail(res, 400, "INVALID_MEMBER_TYPE", "guestPartyMembers must be a nonempty array of controller guests");
        const char *host = mcd_js(member, "id");
        cJSON *fresh = cJSON_CreateArray(), *ids = cJSON_CreateArray(), *g;
        const char *error = NULL;
        cJSON_ArrayForEach(g, list) {
            const cJSON *slot = get(g, "platformUserId"), *data_item = get(g, "characterData");
            const char *user = mcd_js(g, "userId");
            if (!eq(mcd_js(g, "hostId"), host) || !int_value(slot, 0, INT32_MAX) ||
                !bounded(mcd_js(g, "name"), 64) || (*user && !ident(user))) { error = "INVALID_MEMBER_TYPE"; break; }
            cJSON *m;
            bool exists = false;
            cJSON_ArrayForEach(m, members(state.party)) {
                if (eq(mcd_js(m, "hostId"), host) && int_value(get(m, "platformUserId"), slot->valueint, slot->valueint)) {
                    const cJSON *old = get(m, "characterData");
                    if (!eq(user, mcd_js(m, "userId")) ||
                        ((old || data_item) && (!old || !data_item || !cJSON_Compare(old, data_item, true))))
                        error = "ALREADY_MEMBER";
                    else cJSON_AddItemToArray(ids, cJSON_CreateString(mcd_js(m, "id")));
                    exists = true;
                    break;
                }
            }
            if (error) break;
            if (exists) continue;
            if (*user && id_taken(state.party, NULL, user)) {
                error = "ALREADY_MEMBER"; break;
            }
            cJSON_ArrayForEach(m, fresh) {
                if (int_value(get(m, "platformUserId"), slot->valueint, slot->valueint) || (*user && eq(user, mcd_js(m, "userId")))) {
                    error = "ALREADY_MEMBER"; break;
                }
                if (data_item && !strcasecmp(mcd_js(data_item, "characterId"), mcd_js(get(m, "characterData"), "characterId"))) {
                    error = "PARTY_CHARACTER_NOT_UNIQUE"; break;
                }
            }
            if (error) break;
            if (character_used(state.party, NULL, data_item)) { error = "PARTY_CHARACTER_NOT_UNIQUE"; break; }
            if (has_session() || state.starting) { error = "GAME_SESSION_ATTACHED"; break; }
            if (count_members(state.party) + cJSON_GetArraySize(fresh) >= MCD_PEERS_MAX) { error = "PARTY_IS_FULL"; break; }
            m = make_member(user, mcd_js(g, "name"), data_item);
            if (!m) { error = "INTERNAL"; break; }
            cJSON_AddStringToObject(m, "hostId", host);
            cJSON_AddNumberToObject(m, "platformUserId", slot->valueint);
            if (remote && !remote_character_valid(actor, data_item)) {
                cJSON_Delete(m);
                error = "PARTY_CHARACTER_NOT_UNIQUE";
                break;
            }
            cJSON_AddItemToArray(fresh, m);
            cJSON_AddItemToArray(ids, cJSON_CreateString(mcd_js(m, "id")));
        }
        if (error) fail(res, eq(error, "INTERNAL") ? 500 : 403, error, "Could not add couch guests");
        else {
            batch *b = begin(res);
            if (b) {
                if (fresh->child) {
                    state.initial_visibility_pending = false;
                    while (fresh->child) add_member(state.party, cJSON_DetachItemFromArray(fresh, 0));
                    cancel_match(b, "MatchMakingPartyChangeCanceled");
                    advance();
                }
                /* PubSub request correlation is not used by the game handler; the
                   first returned member ID and hostId correlate the controller. */
                (void)request_id;
                party_push(b, recipients(), "GuestAdded", ids);
            }
        }
        cJSON_Delete(fresh);
        cJSON_Delete(ids);
        return true;
    }
    cJSON *victim = find_member(state.party, target, eq(action, "owner"));
    if (!victim) {
        if (eq(action, "kick") && eq(target, state.removed)) { ack(res, NULL, NULL); return true; }
        return fail(res, 404, "MEMBER_NOT_FOUND", "Party member was not found");
    }
    const char *user = mcd_js(victim, "userId");
    const char *host = mcd_js(victim, "hostId");
    char id[MCD_ID_CAP];
    snprintf(id, sizeof(id), "%s", mcd_js(victim, "id"));
    if (eq(action, "owner")) {
        if (*host || !*user) return fail(res, 403, "MEMBER_CANNOT_BE_OWNER", "A couch guest cannot be party leader");
        if (eq(user, actor)) { ack(res, NULL, NULL); return true; }
        if (next_remote(next_remote(NULL))) /* the other consoles are connected only to this one */
            return fail(res, 409, "INVALID_STATE", "The leader can change only in a party of two consoles");
        batch *b = begin(res);
        if (!b) return true;
        set(state.party, "ownerId", cJSON_CreateString(user));
        cancel_match(b, "MatchMakingPartyChangeCanceled");
        clear_session(b);
        advance();
        party_push(b, LOCAL, "OwnerUpdated", NULL);
        bool handoff = !eq(user, mcd_self.id);
        queue_one(b, REMOTE, handoff ? user : mcd_js(next_remote(NULL), "userId"), "Party", "OwnerUpdated",
                  wrap_party(state.party, NULL), handoff);
        if (handoff) snprintf(state.handoff_target, sizeof(state.handoff_target), "%s", user);
        return true;
    }
    if (eq(action, "guest-leave") && (!*host || !eq(host, mcd_js(member, "id"))))
        return fail(res, 403, "NOT_ALLOWED_TO_REMOVE_MEMBER", "Only the couch guest's console can remove it");
    if (eq(action, "kick") && !*host && eq(user, mcd_js(state.party, "ownerId")))
        return fail(res, 403, "CANNOT_KICK_OWNER", "The party leader cannot be kicked");
    if (!eq(action, "kick") && !eq(action, "guest-leave"))
        return fail(res, 400, "INVALID_STATE", "Unknown party command");
    char victim_console[MCD_ID_CAP];
    snprintf(victim_console, sizeof(victim_console), "%s", member_owner(state.party, victim));
    bool victim_remote = !eq(victim_console, mcd_self.id);
    bool human_kick = !*host;
    batch *b = begin(res);
    if (!b) return true;
    cJSON *ids = id_array(id);
    if (eq(action, "kick")) strcpy(state.removed, id);
    if (human_kick && !victim_remote) {
        /* The promoted remote leader kicked this physical host. Hand the
           authoritative snapshot to the surviving console and create local solo. */
        cJSON *before = wrap_party(state.party, ids);
        cJSON_DeleteItemFromObjectCaseSensitive(get(before, "party"), "gameSession");
        queue(b, LOCAL, "Party", "SelfKicked", before);
        size_t kicked_index = b->count - 1;
        leave_self(b, true);
        b->pushes[kicked_index].epoch = state.epoch;
    } else {
        remove_member(id, victim_remote);
        if (human_kick) {
            state.matched[0] = 0;
            change_code();
            if (!barred(victim_console))
                strcpy(state.barred[state.barred_next++ % (sizeof(state.barred) / sizeof(*state.barred))], victim_console);
        }
        cancel_match(b, "MatchMakingPartyChangeCanceled");
        advance();
        if (human_kick) {
            party_push(b, recipients(), "PlayerKicked", ids);
            push_kicked(b, victim_console, id);
        } else party_push(b, recipients(), "GuestLeave", ids);
    }
    cJSON_Delete(ids);
    return true;
}

/* Peer requests are authenticated by the HTTP dispatcher and additionally bound
 * here to the configured callback URL/capability and the party's coordinator. */
static void forget_remote(void)
{
    cJSON *m;
    cJSON_ArrayForEach(m, members(state.party)) {
        const char *owner = member_owner(state.party, m);
        if (!eq(owner, mcd_self.id)) retire_character(owner, mcd_js(get(m, "characterData"), "characterId"));
    }
}

static bool same_local(const cJSON *p, bool may_remove)
{
    const cJSON *old = human(state.party, mcd_self.id), *me = human(p, mcd_self.id);
    if (!me) return may_remove;
    if (!old || !eq(mcd_js(old, "id"), mcd_js(me, "id"))) return false;
    cJSON *m;
    cJSON_ArrayForEach(m, members(p)) {
        if (m != me && !eq(mcd_js(m, "hostId"), mcd_js(me, "id"))) continue;
        const cJSON *prior = find_member(state.party, mcd_js(m, "id"), false);
        if (!prior) {
            bool expected = false;
            cJSON *guest;
            cJSON_ArrayForEach(guest, state.pending_guests)
                if (eq(mcd_js(guest, "hostId"), mcd_js(m, "hostId")) &&
                    eq(mcd_js(guest, "userId"), mcd_js(m, "userId")) &&
                    cJSON_Compare(get(guest, "platformUserId"), get(m, "platformUserId"), true) &&
                    ((!get(guest, "characterData") && !get(m, "characterData")) ||
                     cJSON_Compare(get(guest, "characterData"), get(m, "characterData"), true)))
                    expected = true;
            if (!expected) return false;
            continue;
        }
        const char *keys[] = {"userId", "profileId", "platformId", "hostId", "platformUserId", "characterData", "profileNames"};
        for (size_t i = 0; i < sizeof(keys) / sizeof(*keys); ++i) {
            const cJSON *a = get(prior, keys[i]), *b = get(m, keys[i]);
            if (m == me && eq(keys[i], "characterData") && state.pending_character &&
                cJSON_Compare(state.pending_character, b, true)) continue;
            if ((a || b) && (!a || !b || !cJSON_Compare(a, b, true))) return false;
        }
    }
    return true;
}

static bool adopt(const cJSON *p, const char *sender, bool may_remove)
{
    if (!party_valid(p, sender, !may_remove) || !same_local(p, may_remove) ||
        (get(p, "gameSession") && !peer_address(mcd_js(get(p, "gameSession"), "ipV4Address")))) return false;
    cJSON *next = copy(p);
    if (!next) return false;
    cJSON *m;
    cJSON_ArrayForEach(m, members(state.party)) {
        const char *owner = member_owner(state.party, m);
        if (eq(owner, mcd_self.id)) continue;
        const char *character = mcd_js(get(m, "characterData"), "characterId");
        bool retained = false;
        cJSON *n;
        cJSON_ArrayForEach(n, members(next))
            if (eq(member_owner(next, n), owner) &&
                !strcasecmp(character, mcd_js(get(n, "characterData"), "characterId"))) retained = true;
        if (!retained) retire_character(owner, character);
    }
    for (size_t i = 0; i < MCD_PEERS_MAX; ++i) {
        if (!state.issued[i].host[0]) continue;
        bool selected_here = false;
        cJSON_ArrayForEach(m, members(next))
            if (eq(member_owner(next, m), mcd_self.id) &&
                !strcasecmp(mcd_js(get(m, "characterData"), "characterId"), state.issued[i].character))
                selected_here = true;
        if (!selected_here) {
            mcd_character_grant_retire(state.issued[i].host, state.issued[i].character, state.issued[i].session, 120);
            memset(&state.issued[i], 0, sizeof(state.issued[i]));
        }
    }
    if (!get(next, "gameSession") && (has_session() || state.game_proxy)) bridge_invalidate_locked();
    bool moved = !eq(mcd_js(next, "id"), pid());
    /* Party news from before a game must not make the link void that is just being opened. */
    bool game_changed = moved || state.starting || has_session() || get(next, "gameSession");
    if (moved) ++state.epoch;
    state.apart = false;
    cJSON_Delete(state.party);
    state.party = next;
    state.initial_visibility_pending = false;
    if (moved || get(next, "gameSession")) state.return_at = 0;
    if (state.pending_character &&
        cJSON_Compare(state.pending_character, get(human(next, mcd_self.id), "characterData"), true)) {
        cJSON_Delete(state.pending_character);
        state.pending_character = NULL;
    }
    if (state.pending_guests) {
        bool all = true;
        cJSON *guest;
        cJSON_ArrayForEach(guest, state.pending_guests) {
            bool found = false;
            cJSON_ArrayForEach(m, members(next))
                if (eq(mcd_js(guest, "hostId"), mcd_js(m, "hostId")) &&
                    cJSON_Compare(get(guest, "platformUserId"), get(m, "platformUserId"), true))
                    found = true;
            if (!found) all = false;
        }
        if (all) { cJSON_Delete(state.pending_guests); state.pending_guests = NULL; }
    }
    state.starting = false;
    state.start_until = 0;
    state.down_samples = 0;
    if (game_changed) ++state.generation;
    return true;
}

/* The old host is gone. The new one waits for the others, and they look for it. */
static void start_meeting(void)
{
    int64_t now = ms_now(CLOCK_MONOTONIC);
    if (authoritative()) {
        if (state.code_owner[0]) mcd_tracker_take(mcd_js(state.party, "code"), state.code_owner);
        state.heir[0] = state.code_owner[0] = 0;
        for (const cJSON *m = next_remote(NULL); m; m = next_remote(m)) {
            size_t slot = remote_slot(mcd_js(m, "userId"));
            state.remotes[slot].until = now + MEET_MS;
            state.remotes[slot].absent = state.meeting = true;
        }
    } else {
        state.remotes[remote_slot(state.coordinator)].until = state.meet_until = now + MEET_MS;
        state.meet_at = now + MEET_RETRY_MS / 2;
        state.code_owner[0] = 0;
    }
}

/* The host fell silent: go on with the console that it chose for this case. */
static bool take_over(batch *b, const char *gone)
{
    bool mine = eq(state.heir, mcd_self.id), others = false;
    for (const cJSON *m = next_remote(NULL); m; m = next_remote(m))
        if (!eq(mcd_js(m, "userId"), gone)) others = true;
    if (!mcd_cfg.tracker[0] || !others || eq(state.heir, gone) || !human(state.party, state.heir)) return false;
    bool played = has_session();
    mcd_log("party", mine ? "the host is gone; this console takes over" : "the host is gone; looking for the new one");
    char id[MCD_ID_CAP];
    snprintf(id, sizeof(id), "%s", mcd_js(human(state.party, gone), "id"));
    bridge_invalidate_locked();
    cJSON_DeleteItemFromObjectCaseSensitive(state.party, "gameSession");
    remove_member(id, true);
    set(state.party, "ownerId", cJSON_CreateString(state.heir));
    snprintf(state.coordinator, sizeof(state.coordinator), "%s", mine ? "" : state.heir);
    state.starting = false;
    ++state.generation; /* answers of the old host that are still on their way are void */
    if (mine) cJSON_SetNumberValue(get(state.party, "version"), version(state.party) + TAKEOVER_STEP);
    advance();
    start_meeting();
    party_push(b, LOCAL, "PlayerLeave", NULL);
    state.carry_on = mine && played;
    state.carry_at = ms_now(CLOCK_MONOTONIC) + CARRY_ON_MS;
    if (played) party_push(b, LOCAL, "PartyCreated", NULL); /* back to camp; no save can come any more */
    return true;
}

/* False while nobody is connected to us after the host was lost: the same party may
 * still go on without us, and the player may want to go back to it. */
static bool together(void)
{
    return !state.meeting && !state.meet_until && !state.apart;
}

static void upstream_error(mcd_response *res, const mcd_response *upstream)
{
    if (upstream->status >= 400 && upstream->status <= 599) {
        cJSON *answer = response_json(upstream);
        const char *code = mcd_js(get(answer, "details"), "errorCode");
        if (*code) mcd_error(res, upstream->status, code, mcd_js(answer, "errorMessage"));
        else mcd_empty(res, upstream->status);
        cJSON_Delete(answer);
    } else fail(res, 502, "INTERNAL", "The paired console did not answer the party request");
}

/* Party codes are shown as XXX-XXX; accept hyphens and ASCII case variants. */
static bool same_code(const char *a, const char *b)
{
    if (!a || !b) return false;
    for (;;) {
        while (*a == '-') ++a;
        while (*b == '-') ++b;
        if (!*a || !*b) return *a == *b;
        unsigned char x = (unsigned char)*a++, y = (unsigned char)*b++;
        if (x >= 'a' && x <= 'z') x -= 'a' - 'A';
        if (y >= 'a' && y <= 'z') y -= 'a' - 'A';
        if (x != y) return false;
    }
}

/* More commands than a player can cause: each one would be news for every game. */
static bool hurries(const char *user)
{
    size_t slot = remote_slot(user);
    int64_t now = ms_now(CLOCK_MONOTONIC);
    if (now - state.remotes[slot].hurry_at >= HURRY_MS) {
        state.remotes[slot].hurry_at = now;
        state.remotes[slot].commands = 0;
    }
    return ++state.remotes[slot].commands > HURRY_MAX;
}

/* Who makes room for a joining console: its own members from before a restart, and a couch
 * guest of another console that only claims to have its id. */
static bool gives_way(const cJSON *m, const char *actor)
{
    const char *host = mcd_js(m, "hostId"), *before = mcd_js(human(state.party, actor), "id");
    return (*before && (eq(mcd_js(m, "id"), before) || eq(host, before))) ||
        (*host && !strcasecmp(mcd_js(m, "userId"), actor) && !eq(member_owner(state.party, m), mcd_self.id));
}

static bool peer_join(const cJSON *payload, mcd_response *res)
{
    const char *actor = mcd_js(payload, "userId");
    const cJSON *incoming = get(payload, "partyMembers");
    bool matching = cJSON_IsTrue(get(payload, "matchmaking"));
    if (state.moving || state.handoff_target[0])
        return fail(res, 409, "INVALID_STATE", "This console is changing parties");
    if (!authoritative() || !state.party)
        return fail(res, 404, "PARTY_NOT_FOUND", "This console is not hosting that party");
    if (hurries(actor)) return fail(res, 503, "INVALID_STATE", "Too many requests");
    bool bycode = get(payload, "code") != NULL;
    if (!(bycode ? same_code(mcd_js(payload, "code"), mcd_js(state.party, "code")) :
                    eq(mcd_js(payload, "partyId"), pid()))) {
        mcd_log("party", "peer join rejected: code/id mismatch");
        return fail(res, 404, "INVITE_CODE_NOT_FOUND", "Party code or id not found");
    }
    if (eq(mcd_js(state.party, "type"), "LOCKED"))
        return fail(res, 403, "PARTY_LOCKED", "The party is locked");
    /* Who was kicked needs the new code. */
    char *bar = barred(actor);
    if (stranger(actor) ? !matching || bar : bar && !bycode)
        return fail(res, 403, "NOT_ALLOWED_TO_JOIN", "This console may only join public games");
    if (matching && !state.match[0] && !eq(mcd_js(state.party, "type"), "PUBLIC"))
        return fail(res, 409, "NOT_ALLOWED_TO_JOIN", "The LAN party is not matchmaking");
    if (state.starting) return fail(res, 409, "WRONG_STATUS_IN_PARTY", "The listen server is still starting");
    if (cJSON_GetArraySize(incoming) < 1)
        return fail(res, 400, "INVALID_MEMBER_TYPE", "Missing console party members");

    cJSON *candidate = copy(state.party);
    const cJSON *prior = human(state.party, actor);
    const cJSON *root = NULL;
    cJSON *m;
    cJSON_ArrayForEach(m, incoming) {
        if (!get(m, "hostId")) {
            if (root || !eq(mcd_js(m, "userId"), actor)) { cJSON_Delete(candidate); return fail(res, 400, "INVALID_MEMBER_TYPE", "Invalid console member"); }
            root = m;
        }
    }
    if (!root) { cJSON_Delete(candidate); return fail(res, 400, "ORPHANED_GUEST", "Console member is absent"); }
    if (prior && eq(mcd_js(prior, "id"), mcd_js(root, "id"))) {
        /* Retried joins return the same member ids and the current session. */
        cJSON *existing = cJSON_CreateArray();
        cJSON_ArrayForEach(m, members(state.party))
            if (m == prior || eq(mcd_js(m, "hostId"), mcd_js(prior, "id")))
                cJSON_AddItemToArray(existing, copy(m));
        bool equal = cJSON_GetArraySize(existing) == cJSON_GetArraySize(incoming);
        cJSON_ArrayForEach(m, incoming) {
            cJSON *old = find_member(state.party, mcd_js(m, "id"), false);
            if (!old || !eq(mcd_js(old, "userId"), mcd_js(m, "userId")) ||
                !eq(mcd_js(old, "hostId"), mcd_js(m, "hostId"))) equal = false;
        }
        cJSON_Delete(existing);
        cJSON_Delete(candidate);
        if (!equal) return fail(res, 409, "ALREADY_MEMBER", "Retry does not match the admitted console");
        return peer_answer(res, NULL, wrap_party(state.party, NULL), actor);
    }
    /* A restarted authenticated console has new controller/member IDs.
     * Replace its complete old root atomically, without occupying two seats. */
    cJSON *next_member;
    int position = 1;
    for (m = members(candidate)->child; m; m = next_member) {
        next_member = m->next;
        if (gives_way(m, actor)) cJSON_Delete(cJSON_DetachItemViaPointer(members(candidate), m));
        else cJSON_SetNumberValue(get(m, "position"), position++);
    }
    if (count_members(candidate) + cJSON_GetArraySize(incoming) > MCD_PEERS_MAX) {
        cJSON_Delete(candidate);
        return fail(res, 403, "PARTY_IS_FULL", "The party has at most four players");
    }
    if (has_session() && !seat(actor, false)) {
        cJSON_Delete(candidate);
        return fail(res, 403, "PARTY_IS_FULL", "Three other consoles already had a place in this mission");
    }
    cJSON_ArrayForEach(m, incoming) {
        if (m != root && !eq(mcd_js(m, "hostId"), mcd_js(root, "id"))) {
            cJSON_Delete(candidate);
            return fail(res, 400, "ORPHANED_GUEST", "Couch guest belongs to another console");
        }
        add_member(candidate, copy(m));
    }
    if (!party_valid(candidate, actor, true)) {
        cJSON_Delete(candidate);
        return fail(res, 400, "INVALID_MEMBER_TYPE", "Malformed party members");
    }
    cJSON_ArrayForEach(m, incoming) {
        cJSON *other;
        cJSON_ArrayForEach(other, incoming)
            if (other != m && get(m, "characterData") && get(other, "characterData") &&
                !strcasecmp(mcd_js(get(m, "characterData"), "characterId"), mcd_js(get(other, "characterData"), "characterId"))) {
                cJSON_Delete(candidate);
                return fail(res, 403, "PARTY_CHARACTER_NOT_UNIQUE", "A hero cannot occupy two party slots");
            }
    }
    cJSON_ArrayForEach(m, incoming)
        if (!remote_character_valid(actor, get(m, "characterData"))) {
            cJSON_Delete(candidate);
            return fail(res, 403, "NOT_CHARACTER_OWNER", "Invalid remote hero metadata");
        }
    if (bar) bar[0] = 0;
    cJSON_ArrayForEach(m, members(state.party))
        if (gives_way(m, actor)) retire_character(member_owner(state.party, m), mcd_js(get(m, "characterData"), "characterId"));
    cJSON_Delete(state.party);
    state.party = candidate;
    state.initial_visibility_pending = false;
    if (prior) revoke(actor);
    snprintf(state.peer, sizeof(state.peer), "%s", actor);
    state.remotes[remote_slot(actor)].until = 0;
    state.remotes[remote_slot(actor)].absent = state.remotes[remote_slot(actor)].lagging = state.meeting = state.apart = false;
    advance();
    if (matching && !has_session()) snprintf(state.matched, sizeof(state.matched), "%s", actor);
    bool found = matching && state.match[0];
    if (found) match_found();
    /* In a running mission this asks the caller for its heroes. Our own game and the others
     * do not wait for that: the news is made and reserved after it. */
    peer_answer(res, NULL, wrap_party(state.party, NULL), actor);
    batch *b = reserve();
    if (!b) return true;
    res->after_send = release;
    res->after_arg = b;
    if (res->status >= 400) {
        if (state.party && find_member(state.party, mcd_js(root, "id"), false)) {
            /* The caller was told it did not get in, so it must not stay listed here. */
            remove_member(mcd_js(root, "id"), true);
            state.matched[0] = 0;
            advance();
            party_push(b, recipients(), "PlayerLeave", NULL);
        }
    } else if (found) {
        queue(b, LOCAL, "Matchmaking", "MatchMakingPartyCreated", wrap_party(state.party, NULL));
        queue_except(b, recipients() & REMOTE, actor, "Party", "PlayerJoined", wrap_party(state.party, NULL));
    } else {
        cancel_match(b, "MatchMakingPartyChangeCanceled");
        queue_except(b, recipients(), actor, "Party", "PlayerJoined", wrap_party(state.party, NULL));
    }
    return true;
}

static cJSON *join_payload(const char *code, const char *id, bool matching)
{
    cJSON *o = envelope();
    if (!o) return NULL;
    if (code) cJSON_AddStringToObject(o, "code", code);
    else cJSON_AddStringToObject(o, "partyId", id);
    if (matching) cJSON_AddBoolToObject(o, "matchmaking", true);
    cJSON *list = cJSON_AddArrayToObject(o, "partyMembers");
    cJSON *me = human(state.party, mcd_self.id), *m;
    cJSON_ArrayForEach(m, members(state.party))
        if (m == me || eq(mcd_js(m, "hostId"), mcd_js(me, "id"))) cJSON_AddItemToArray(list, copy(m));
    return o;
}

/* The gate is reserved before LAN I/O. Reentrant peer events sit behind it until
 * the local game's HTTP ACK, even when the other console replies/pushes at once. */
static bool join_remote(const char *code, const char *id, bool matching, mcd_response *res)
{
    bool search = code && mcd_cfg.tracker[0];
    if (!paired() && !search) return fail(res, 404, "PARTY_NOT_FOUND", "No paired LAN console is configured");
    if (state.moving || state.handoff_target[0])
        return fail(res, 409, "INVALID_STATE", "Another console transition is pending");
    if (!state.party)
        return fail(res, 409, "NOT_MEMBER", "Connect the local game before joining a party");
    batch *gate = begin(res);
    if (!gate) return true;
    const mcd_pair *target = party_peer();
    cJSON *payload = join_payload(code, id, matching);
    char recipient[MCD_ID_CAP], found[MCD_ID_CAP];
    snprintf(recipient, sizeof(recipient), "%s", target ? target->id : "");
    if (!search) snprintf(state.join_host, sizeof(state.join_host), "%s", recipient);
    char request[37], attempted_member[MCD_ID_CAP];
    uint64_t epoch = state.epoch;
    char old_game[37];
    snprintf(old_game, sizeof(old_game), "%s", state.game_id);
    int old_role = state.game_role, old_native = state.game_native;
    snprintf(request, sizeof(request), "%s", state.match);
    snprintf(attempted_member, sizeof(attempted_member), "%s", mcd_js(human(state.party, mcd_self.id), "id"));
    state.moving = true;
    pthread_mutex_unlock(&mu);
    mcd_response upstream = {0};
    int missing = search ? mcd_tracker_join(code, found) : 0;
    if (search) {
        /* A configured console may still have the code when the tracker does not help. */
        if (!missing) { snprintf(recipient, sizeof(recipient), "%s", found); }
        else if (recipient[0]) missing = 0;
        pthread_mutex_lock(&mu);
        snprintf(state.join_host, sizeof(state.join_host), "%s", recipient);
        pthread_mutex_unlock(&mu);
    }
    bool ok = false;
    if (missing) cJSON_Delete(payload);
    else ok = payload && peer_call(recipient, PEER_ROOT "join", payload, &upstream);
    mcd_log("party", "join by %s -> peer status=%d", code ? "code" : "id", upstream.status);
    cJSON *answer = ok && upstream.status == 200 ? response_json(&upstream) : NULL;
    pthread_mutex_lock(&mu);
    const cJSON *party = get(answer, "party");
    const char *sender = mcd_js(party, "ownerId");
    bool canceled = state.epoch != epoch || (matching && (!state.match[0] || !eq(request, state.match)));
    bool adopted = false;
    if (!canceled && answer && eq(sender, recipient) && party_valid(party, sender, true) &&
        same_local(party, false) &&
        (!get(party, "gameSession") ||
         (peer_address(mcd_js(get(party, "gameSession"), "ipV4Address")) &&
          bridge_client_locked(get(answer, "gameBridge")))) &&
        adopt(party, sender, false)) {
        adopted = true;
        ++state.epoch; /* supersede every update received behind the join gate */
        snprintf(state.peer, sizeof(state.peer), "%s", sender);
        snprintf(state.coordinator, sizeof(state.coordinator), "%s", sender);
        state.remotes[remote_slot(sender)].until = 0;
        if (matching) {
            snprintf(state.start_match, sizeof(state.start_match), "%s", state.match);
            snprintf(state.canceled, sizeof(state.canceled), "%s", state.match);
            state.match[0] = 0;
            state.match_until = 0;
            queue(gate, LOCAL, "Matchmaking", "MatchMakingPartyCreated", wrap_party(state.party, NULL));
        } else party_push(gate, LOCAL, "SelfJoined", NULL);
        if (has_session()) {
            party_push(gate, LOCAL, "ServerReady", NULL);
            state.start_match[0] = 0; /* nothing is left to cancel */
        }
        ack(res, gate, NULL);
    } else if (!canceled && missing == 404) fail(res, 404, "INVITE_CODE_NOT_FOUND", "No open party has this code");
    else if (!canceled) upstream_error(res, &upstream);
    else if (!matching) fail(res, 409, "INVALID_STATE", "The local party changed while joining");
    /* The response object never owns the gate twice: errors retain its callback. */
    res->after_send = release;
    res->after_arg = gate;
    if (!adopted && ok && upstream.status == 200) {
        if (state.epoch == epoch && state.game_role == BRIDGE_CLIENT &&
            eq(state.game_id, mcd_js(get(answer, "gameBridge"), "sessionId"))) {
            bridge_invalidate_locked();
            snprintf(state.game_id, sizeof(state.game_id), "%s", old_game);
            state.game_role = old_role;
            state.game_native = old_native;
        }
        /* Every accepted but unadopted admission is compensated, including
         * malformed replies and concurrent local hero/party transitions. The
         * root id scopes rollback so it cannot remove a later admission. */
        cJSON *rollback = envelope();
        cJSON_AddStringToObject(rollback, "memberId", attempted_member);
        pthread_mutex_unlock(&mu);
        bridge_cleanup();
        mcd_response ignored = {0};
        peer_call(recipient, PEER_ROOT "rollback", rollback, &ignored);
        free(ignored.body);
        pthread_mutex_lock(&mu);
    }
    if (!adopted && state.epoch == epoch) {
        for (size_t i = 0; i < MCD_PEERS_MAX; ++i)
            if (eq(state.issued[i].host, recipient) && !eq(state.issued[i].session, old_game)) {
                mcd_character_grant_retire(state.issued[i].host, state.issued[i].character, state.issued[i].session, 0);
                memset(&state.issued[i], 0, sizeof(state.issued[i]));
            }
        if (!eq(state.game_id, old_game)) {
            bridge_invalidate_locked();
            snprintf(state.game_id, sizeof(state.game_id), "%s", old_game);
            state.game_role = old_role;
            state.game_native = old_native;
        }
    }
    state.moving = false;
    state.join_host[0] = 0;
    cJSON_Delete(answer);
    free(upstream.body);
    return true;
}

static bool forward_command(const char *action, const char *target, const cJSON *data, bool new_party,
                            mcd_response *res)
{
    if (state.moving) return fail(res, 409, "INVALID_STATE", "Another console transition is pending");
    batch *gate = begin(res);
    if (!gate) return true;
    cJSON *o = envelope();
    if (!o) {
        if (eq(action, "leave")) {
            forget_remote();
            leave_self(gate, new_party);
            ack(res, gate, NULL);
            return true;
        }
        return fail(res, 503, "REQUEST_NOT_SENT_NO_INTERNET", "The paired LAN console is not configured");
    }
    char original_party[MCD_ID_CAP], recipient[MCD_ID_CAP];
    snprintf(original_party, sizeof(original_party), "%s", pid());
    snprintf(recipient, sizeof(recipient), "%s", state.coordinator);
    uint64_t epoch = state.epoch;
    cJSON_AddStringToObject(o, "partyId", original_party);
    cJSON_AddStringToObject(o, "action", action);
    if (target) cJSON_AddStringToObject(o, "target", target);
    if (data) set(o, "data", copy(data));
    if (eq(action, "character")) {
        cJSON_Delete(state.pending_character);
        state.pending_character = copy(data);
    }
    if (eq(action, "guests")) {
        cJSON_Delete(state.pending_guests);
        state.pending_guests = copy(get(data, "guestPartyMembers"));
    }
    cJSON_AddBoolToObject(o, "newParty", new_party);
    state.moving = true;
    pthread_mutex_unlock(&mu);
    mcd_response upstream = {0};
    bool ok = peer_call(recipient, PEER_ROOT "command", o, &upstream);
    pthread_mutex_lock(&mu);
    state.moving = false;
    if (eq(action, "leave")) {
        /* Local teardown never depends on a coordinator that may already have
         * left or become unreachable. A reentrant kick/handoff may have already
         * completed it; do not manufacture a second solo party. */
        if (state.epoch == epoch && eq(original_party, pid())) {
            forget_remote();
            leave_self(gate, new_party);
        }
        ack(res, gate, NULL);
    } else if (ok && upstream.status == 200) {
        ack(res, gate, NULL);
    } else {
        upstream_error(res, &upstream);
        if (eq(action, "character")) {
            cJSON_Delete(state.pending_character);
            state.pending_character = NULL;
        }
        if (eq(action, "guests")) {
            cJSON_Delete(state.pending_guests);
            state.pending_guests = NULL;
        }
    }
    res->after_send = release;
    res->after_arg = gate;
    free(upstream.body);
    return true;
}

static bool peer_event(const cJSON *payload, mcd_response *res)
{
    const char *sender = mcd_js(payload, "userId"), *topic = mcd_js(payload, "topic"), *event = mcd_js(payload, "event");
    const cJSON *body = get(payload, "body"), *p = get(body, "party");
    bool handoff = cJSON_IsTrue(get(payload, "handoff"));
    if (handoff && authoritative() && eq(sender, state.handoff_from) &&
        eq(topic, "Party") && (eq(event, "OwnerUpdated") || eq(event, "PlayerLeave")) &&
        eq(mcd_js(p, "id"), pid()) && eq(mcd_js(p, "ownerId"), mcd_self.id) &&
        eq(mcd_js(state.party, "ownerId"), mcd_self.id)) {
        if (eq(event, "PlayerLeave") && !human(p, sender))
            return apply(sender, "leave", "", NULL, false, "", 0, res);
        ack(res, NULL, NULL); /* recipient committed, but its previous ACK was lost */
        return true;
    }
    if (!state.coordinator[0] || !eq(sender, state.coordinator))
        return fail(res, 403, "NOT_HOST", "Only the current party coordinator can publish state");
    if (eq(topic, "GameServer") && eq(event, "ServerRequested")) {
        if (!eq(mcd_js(body, "partyId"), pid()) || !eq(mcd_js(get(payload, "grantParty"), "id"), pid()))
            return fail(res, 409, "PARTY_NOT_FOUND", "Stale party event");
        cJSON *grants = issue_grants_locked(sender, mcd_js(payload, "sessionId"), get(payload, "grantParty"));
        if (!grants) return fail(res, 403, "NOT_CHARACTER_OWNER", "Selected heroes could not be granted to this host");
        batch *b = begin(res);
        if (!b) { cJSON_Delete(grants); return true; }
        cJSON *reply = cJSON_CreateObject();
        set(reply, "characterGrants", grants);
        ack(res, b, reply);
        cJSON *request = server_requested();
        const cJSON *wait = get(body, "avgWaitTimeSeconds"); /* the host measured its own starts */
        if (cJSON_IsNumber(wait) && wait->valuedouble >= 1 && wait->valuedouble <= START_MS / 1000)
            set(request, "avgWaitTimeSeconds", cJSON_CreateNumber(wait->valueint));
        queue(b, LOCAL, "GameServer", "ServerRequested", request);
        return true;
    } else if (eq(topic, "Error") && eq(event, "Error")) {
        if (!eq(mcd_js(get(body, "details"), "errorCode"), "COULD_NOT_START_GAME_SERVER"))
            return fail(res, 400, "INVALID_STATE", "Unsupported peer error");
        bridge_invalidate_locked();
        batch *b = begin(res);
        if (b) queue(b, LOCAL, topic, event, start_error());
        return true;
    } else if (eq(topic, "Party")) {
        const char *allowed[] = {"PlayerJoined", "PlayerConnected", "TypeUpdated", "OwnerUpdated", "MemberUpdated",
                                 "PlayerLeave", "PlayerKicked", "SelfKicked", "GuestAdded", "GuestLeave", "ServerReady"};
        bool found = false;
        for (size_t i = 0; i < sizeof(allowed) / sizeof(*allowed); ++i) if (eq(event, allowed[i])) found = true;
        bool kicked = eq(event, "SelfKicked");
        if (!found || !eq(mcd_js(p, "id"), pid()) || version(p) < version(state.party))
            return fail(res, 409, "INVALID_STATE", "Unsupported or stale party event");
        if (handoff && (!eq(mcd_js(p, "ownerId"), mcd_self.id) ||
                        (!eq(event, "OwnerUpdated") && !eq(event, "PlayerLeave"))))
            return fail(res, 403, "NOT_OWNER_OF_PARTY", "Invalid coordinator handoff");
        const char *successor = mcd_js(p, "ownerId");
        bool moved = !handoff && eq(event, "PlayerLeave") && !human(p, sender) && !get(p, "gameSession") &&
                     human(p, successor) && !eq(successor, mcd_self.id);
        if (!handoff && !human(p, sender) && !kicked && !moved)
            return fail(res, 403, "NOT_HOST", "Coordinator removed itself without a handoff");
        if ((eq(event, "ServerReady") && !get(p, "gameSession")) ||
            (get(p, "gameSession") && !peer_address(mcd_js(get(p, "gameSession"), "ipV4Address"))))
            return fail(res, 400, "INVALID_STATE", "Game session must identify the coordinator's LAN address");
        if (kicked) {
            const cJSON *ids = get(body, "updatePartyMemberIds");
            const char *mine = mcd_js(human(state.party, mcd_self.id), "id");
            bool contains = false;
            cJSON *id;
            cJSON_ArrayForEach(id, ids) if (eq(id->valuestring, mine)) contains = true;
            if (!contains) return fail(res, 403, "NOT_MEMBER", "Kick does not identify this console");
        }
        if (!party_valid(p, sender, !kicked) || !same_local(p, kicked))
            return fail(res, 403, "NOT_CHARACTER_OWNER", "Peer cannot replace local character ownership");
        if (!kicked && get(p, "gameSession") && !bridge_client_locked(get(payload, "gameBridge")))
            return fail(res, 503, "COULD_NOT_START_GAME_SERVER", "Authenticated gameplay bridge could not connect");
        /* The host left our mission. Our game stays there until the host's final save of our
         * hero arrived: going to camp earlier would load the hero without it. */
        bool stranded = has_session() && ((handoff && eq(event, "PlayerLeave")) || moved || (kicked && !human(p, sender)));
        char old_party[MCD_ID_CAP];
        bool had_session = has_session();
        snprintf(old_party, sizeof(old_party), "%s", pid());
        if (!adopt(p, sender, kicked)) return fail(res, 403, "NOT_CHARACTER_OWNER", "Peer cannot replace local character ownership");
        if (!had_session && has_session()) event = "ServerReady"; /* that news was lost, and our game travels only for it */
        if (eq(event, "ServerReady")) state.start_match[0] = 0;
        if (handoff) {
            state.coordinator[0] = 0;
            snprintf(state.handoff_from, sizeof(state.handoff_from), "%s", sender);
            if (eq(event, "PlayerLeave")) start_meeting();
            state.carry_on = stranded && next_remote(NULL);
            state.carry_at = state.return_at + CARRY_ON_MS;
        } else if (moved) {
            snprintf(state.coordinator, sizeof(state.coordinator), "%s", mcd_js(state.party, "ownerId"));
            start_meeting();
        }
        if (stranded) {
            /* The final save often overtakes this news. */
            int64_t now = ms_now(CLOCK_MONOTONIC);
            state.return_at = state.return_until = now + RETURN_MS;
            if (state.saved_at && now - state.saved_at < RETURN_SAVED_MS) state.return_at = now + RETURN_SAVED_MS;
        }
        batch *b = begin(res);
        if (!b) return true;
        if (kicked) {
            forget_remote();
            int64_t return_at = state.return_at;
            if (!new_solo()) creation_failed(b);
            else if (stranded) {
                state.return_at = return_at; /* the timer then shows the new party */
                snprintf(state.departed, sizeof(state.departed), "%s", old_party);
                return true;
            }
        }
        cJSON *local_body = wrap_party(p, get(body, "updatePartyMemberIds"));
        if (kicked) cJSON_DeleteItemFromObjectCaseSensitive(get(local_body, "party"), "gameSession");
        queue(b, LOCAL, topic, event, local_body);
        if (kicked && state.party) party_push(b, LOCAL, "PartyCreated", NULL);
        return true;
    }
    return fail(res, 400, "INVALID_STATE", "Unsupported peer event");
}

static bool peer_route(const mcd_request *req, mcd_response *res, const cJSON *body, int port)
{
    if (!eq(req->method, "POST")) return fail(res, 405, "INVALID_STATE", "Peer party endpoints require POST");
    if (!body) return fail(res, 400, "INVALID_STATE", "Malformed party request");
    if (!peer_valid(req, body)) return fail(res, 403, "NOT_MEMBER", "Party actor must match the authenticated paired console");
    if (state.queued >= QUEUE_MAX && !eq(req->path, PEER_ROOT "ping") && !eq(req->path, PEER_ROOT "grants"))
        return fail(res, 503, "INVALID_STATE", "Too much party news is waiting");
    if (eq(req->path, PEER_ROOT "join")) return peer_join(body, res);
    if (eq(req->path, PEER_ROOT "event")) {
        bool handled = peer_event(body, res);
        char text[121];
        if (res->status >= 400) mcd_log("party", "peer event rejected status=%d body=%s", res->status, printable(res, text));
        return handled;
    }
    if (eq(req->path, PEER_ROOT "bridge-reconnect")) {
        if (!authoritative() || !has_session() || !eq(mcd_js(body, "sessionId"), state.game_id) ||
            !human(state.party, req->peer_id) || !bounded(mcd_js(body, "identity"), MCD_TOKEN_CAP))
            return fail(res, 403, "NOT_HOST", "No current gameplay session permits that reconnect");
        if (!fetch_grants_locked(req->peer_id, false))
            return fail(res, 503, "NOT_CHARACTER_OWNER", "Current hero grants are not ready");
        char game[37], owner[MCD_ID_CAP], identity[MCD_TOKEN_CAP];
        snprintf(game, sizeof(game), "%s", state.game_id);
        snprintf(owner, sizeof(owner), "%s", req->peer_id);
        snprintf(identity, sizeof(identity), "%s", mcd_js(body, "identity"));
        uint64_t epoch = state.epoch;
        pthread_mutex_unlock(&mu);
        cJSON *descriptor = NULL;
        bool host_fault, ok = bridge_host_descriptor(game, owner, identity, &descriptor, &host_fault);
        pthread_mutex_lock(&mu);
        ok = ok && epoch == state.epoch && eq(game, state.game_id) && human(state.party, owner);
        if (!ok) {
            cJSON_Delete(descriptor);
            return fail(res, 503, "COULD_NOT_START_GAME_SERVER", "Authenticated gameplay reconnect failed");
        }
        cJSON *reply = cJSON_CreateObject();
        set(reply, "gameBridge", descriptor);
        ack(res, NULL, reply);
        return true;
    }
    if (eq(req->path, PEER_ROOT "grants")) {
        const cJSON *approved = get(body, "grantParty");
        if (!eq(mcd_js(body, "partyId"), mcd_js(approved, "id")))
            return fail(res, 403, "NOT_HOST", "Grant request does not identify the approved party");
        cJSON *grants = issue_grants_locked(req->peer_id, mcd_js(body, "sessionId"), approved);
        if (!grants) return fail(res, 403, "NOT_CHARACTER_OWNER", "Current selected heroes are not granted to this host");
        cJSON *reply = cJSON_CreateObject();
        set(reply, "characterGrants", grants);
        ack(res, NULL, reply);
        return true;
    }
    if (eq(req->path, PEER_ROOT "rollback")) {
        if (!authoritative()) return fail(res, 409, "INVALID_STATE", "This console cannot roll back that admission");
        return apply(mcd_js(body, "userId"), "leave", mcd_js(body, "memberId"), NULL, false, "", port, res);
    }
    if (eq(req->path, PEER_ROOT "match")) {
        if (!authoritative() || !state.party || state.starting || state.moving || barred(req->peer_id) ||
            (!state.match[0] && !eq(mcd_js(state.party, "type"), "PUBLIC")))
            return fail(res, 404, "PARTY_NOT_FOUND", "No LAN party is available for matchmaking");
        cJSON *o = one_string("partyId", pid());
        cJSON_AddStringToObject(o, "userId", mcd_self.id);
        cJSON_AddBoolToObject(o, "searching", state.match[0] != 0);
        ack(res, NULL, o);
        return true;
    }
    if (eq(req->path, PEER_ROOT "ping")) {
        if (!eq(mcd_js(body, "partyId"), pid()) || !human(state.party, mcd_js(body, "userId")))
            return fail(res, 404, "NOT_MEMBER", "The peer is not in this party");
        cJSON *o = one_string("partyId", pid());
        cJSON_AddBoolToObject(o, "connected", state.connected);
        if (authoritative()) {
            set(o, "party", copy(state.party));
            char owner[65];
            state.remotes[remote_slot(req->peer_id)].reachable = cJSON_IsTrue(get(body, "reachable"));
            state.remotes[remote_slot(req->peer_id)].absent = state.meeting = false;
            const char *heir = choose_heir();
            if (!eq(heir, state.heir)) {
                if (state.heir[0]) mcd_tracker_renew();
                snprintf(state.heir, sizeof(state.heir), "%s", heir);
            }
            cJSON_AddStringToObject(o, "heir", state.heir);
            if (eq(state.heir, req->peer_id) && next_remote(next_remote(NULL)) && !mcd_tracker_owner(owner)) cJSON_AddStringToObject(o, "codeOwner", owner);
            if (has_session() && (!fetch_grants_locked(req->peer_id, false) || !bridge_attach_locked(o, req->peer_id))) {
                cJSON_Delete(o);
                return fail(res, 503, "COULD_NOT_START_GAME_SERVER", "Authenticated gameplay bridge is not ready");
            }
            state.remotes[remote_slot(req->peer_id)].lagging = false;
        }
        ack(res, NULL, o);
        return true;
    }
    if (!eq(req->path, PEER_ROOT "command")) return fail(res, 404, "INVALID_STATE", "Unknown peer party endpoint");
    if (!authoritative() || !eq(mcd_js(body, "partyId"), pid()))
        return fail(res, 404, "PARTY_NOT_FOUND", "This console is not authoritative for that party");
    const char *action = mcd_js(body, "action");
    const char *allowed[] = {"sync", "presence", "character", "leave", "type", "start", "match-start", "cancel-start", "guests", "owner", "kick", "guest-leave"};
    bool found = false;
    for (size_t i = 0; i < sizeof(allowed) / sizeof(*allowed); ++i) if (eq(action, allowed[i])) found = true;
    if (!found) return fail(res, 400, "INVALID_STATE", "Unsupported peer command");
    if (hurries(req->peer_id)) return fail(res, 503, "INVALID_STATE", "Too many requests");
    return apply(mcd_js(body, "userId"), action, mcd_js(body, "target"), get(body, "data"),
                 cJSON_IsTrue(get(body, "newParty")), "", port, res);
}

static bool normalize_guests(cJSON *body)
{
    cJSON *g;
    cJSON_ArrayForEach(g, get(body, "guestPartyMembers")) {
        const cJSON *slot = get(g, "platformUserId");
        if (cJSON_IsString(slot)) {
            const char *s = slot->valuestring;
            char *end;
            errno = 0;
            long n = strtol(s, &end, 10);
            if (!*s || *end || errno || n < 0 || n > INT32_MAX) return false;
            set(g, "platformUserId", cJSON_CreateNumber((double)n));
        }
        if (get(g, "characterData")) return false; /* only the owner resolves metadata */
        const char *id = mcd_js(g, "characterId");
        if (*id) {
            cJSON *data = owned_guest(id);
            if (!data) return false;
            set(g, "characterData", data);
        }
    }
    return true;
}

bool mcd_party_route(const mcd_request *req, mcd_response *res)
{
    bool peer = !strncmp(req->path, PEER_ROOT, sizeof(PEER_ROOT) - 1);
    bool party = !strncmp(req->path, PARTY_ROOT, sizeof(PARTY_ROOT) - 1);
    bool match = !strncmp(req->path, MATCH_ROOT, sizeof(MATCH_ROOT) - 1);
    bool attach = !strncmp(req->path, ATTACH_ROOT, sizeof(ATTACH_ROOT) - 1) ||
                  !strncmp(req->path, DEV_PARTY_ROOT, sizeof(DEV_PARTY_ROOT) - 1);
    bool session = !strncmp(req->path, SESSION_ROOT, sizeof(SESSION_ROOT) - 1);
    bool regions = eq(req->path, "/spicewood/regions");
    if (!peer && !party && !match && !attach && !session && !regions) return false;
    if (!peer && !req->loopback) return fail(res, 403, "NOT_MEMBER", "Game party endpoints are loopback-only");
    cJSON *body = req->body_len ? mcd_parse_body(req) : NULL;
    if (peer) {
        cJSON *raw = body;
        body = rebuild(&request_item, raw);
        cJSON_Delete(raw);
    }
    int port = mcd_host_port(); /* nonblocking probe, never under the party mutex */
    if (!peer && party && eq(req->method, "POST") && strstr(req->path, "/guests") &&
        !normalize_guests(body)) {
        cJSON_Delete(body);
        return fail(res, 400, "CHARACTER_HAS_WRONG_PLAYER_TYPE", "Couch heroes must exist on this console");
    }
    pthread_mutex_lock(&mu);
    bool handled = true;
    if (peer) {
        peer_route(req, res, body, port);
        if (res->after_arg) ((batch *)res->after_arg)->until = ms_now(CLOCK_MONOTONIC) + ANSWER_MS;
    } else if (regions) {
        if (!eq(req->method, "GET")) fail(res, 405, "INVALID_STATE", "Regions requires GET");
        else {
            cJSON *o = cJSON_CreateObject();
            const char *region = REGION;
            set(o, "regions", cJSON_CreateStringArray(&region, 1));
            ack(res, NULL, o);
        }
    } else if (match) {
        const char *id = req->path + sizeof(MATCH_ROOT) - 1;
        if (eq(req->method, "POST") && !*id) {
            if (!state.party || !authoritative() || !eq(mcd_js(body, "partyId"), pid()) ||
                !eq(mcd_js(state.party, "ownerId"), mcd_self.id))
                fail(res, 403, "NOT_OWNER_OF_PARTY", "Matchmaking requires a local party");
            else if (state.match[0]) fail(res, 409, "HAS_MATCH_MAKE_REQUEST_ALREADY", "Matchmaking is already running");
            else if (state.starting || has_session()) fail(res, 409, "GAME_SESSION_ATTACHED", "A match is already active");
            else if (!configure_match(body)) fail(res, 400, "INVALID_STATE", "Malformed preferredRegions");
            else {
                batch *b = begin(res);
                if (b) {
                    mcd_uuid(state.match);
                    if (!ident(state.match)) {
                        fail(res, 500, "INTERNAL", "Secure matchmaking identity could not be created");
                    } else {
                    state.initial_visibility_pending = false;
                    snprintf(b->arm_match, sizeof(b->arm_match), "%s", state.match);
                    queue(b, LOCAL, "Matchmaking", "MatchMakingStarted", one_string("requestId", state.match));
                    ack(res, b, cJSON_CreateObject());
                    }
                }
            }
        } else if (eq(req->method, "DELETE") && ident(id)) {
            if (!eq(id, state.match) && !eq(id, state.canceled) && !eq(id, state.start_match))
                fail(res, 404, "INVALID_STATE", "Unknown matchmaking request");
            else if (eq(id, state.start_match) && !authoritative()) {
                forward_command("cancel-start", "", NULL, false, res);
                if (res->status == 200 && res->after_arg) {
                    clear_session(res->after_arg);
                    queue(res->after_arg, LOCAL, "Matchmaking", "MatchMakingCanceled", one_string("requestId", id));
                }
            } else {
                batch *b = begin(res);
                if (b) {
                    if (eq(id, state.start_match)) clear_session(b);
                    if (eq(id, state.match)) cancel_match(b, "MatchMakingCanceled");
                    else queue(b, LOCAL, "Matchmaking", "MatchMakingCanceled", one_string("requestId", id));
                }
            }
        } else fail(res, 405, "INVALID_STATE", "Unsupported matchmaking endpoint");
    } else if (party) {
        const char *part = req->path + sizeof(PARTY_ROOT) - 1;
        if (eq(req->method, "PUT") && eq(part, "join/code")) {
            const char *code = mcd_js(body, "code");
            if (!bounded(code, 16)) fail(res, 400, "INVALID_PARTY_CODE", "Missing party code");
            else if (state.party && eq(code, mcd_js(state.party, "code")) && together()) {
                if (has_session() && authoritative()) fail(res, 403, "ALREADY_MEMBER", "This console already hosts the current game");
                else if (!ensure_guest_ready_locked(true)) fail(res, 503, "COULD_NOT_START_GAME_SERVER", "Authenticated gameplay reconnect failed");
                else {
                    batch *b = begin(res);
                    if (b) { party_push(b, LOCAL, "SelfJoined", NULL); if (has_session()) party_push(b, LOCAL, "ServerReady", NULL); }
                }
            } else join_remote(code, NULL, false, res);
        } else {
            char id[MCD_ID_CAP];
            size_t n = strcspn(part, "/");
            if (!n || n >= sizeof(id) || part[n] != '/') fail(res, 404, "PARTY_NOT_FOUND", "Invalid party path");
            else {
                memcpy(id, part, n); id[n] = 0;
                const char *tail = part + n + 1;
                if (eq(req->method, "PUT") && eq(tail, "join")) {
                    if (state.party && eq(id, pid()) && together()) {
                        if (has_session() && authoritative()) fail(res, 403, "ALREADY_MEMBER", "This console already hosts the current game");
                        else if (!ensure_guest_ready_locked(true)) fail(res, 503, "COULD_NOT_START_GAME_SERVER", "Authenticated gameplay reconnect failed");
                        else {
                            batch *b = begin(res);
                            if (b) { party_push(b, LOCAL, "SelfJoined", NULL); if (has_session()) party_push(b, LOCAL, "ServerReady", NULL); }
                        }
                    } else join_remote(NULL, id, false, res);
                } else if (!state.party || !eq(id, pid())) {
                    if (eq(req->method, "DELETE") && eq(tail, "partymembers") && eq(id, state.departed)) ack(res, NULL, NULL);
                    else fail(res, 404, "PARTY_NOT_FOUND", "This is not the current party");
                } else {
                    const char *action = NULL;
                    char target[MCD_ID_CAP] = "";
                    bool new_party = false;
                    if (eq(req->method, "DELETE") && eq(tail, "partymembers")) {
                        char status[32];
                        if (!mcd_query_get(req, "postPartyStatus", status, sizeof(status)) ||
                            (!eq(status, "NEW_PARTY") && !eq(status, "NO_PARTY")))
                            fail(res, 400, "INVALID_STATE", "postPartyStatus is required");
                        else { action = "leave"; new_party = eq(status, "NEW_PARTY"); }
                    } else if (eq(req->method, "PUT") && eq(tail, "type")) action = "type";
                    else if (eq(req->method, "POST") && eq(tail, "gamesession")) action = "start";
                    else if (eq(req->method, "POST") && eq(tail, "guests")) action = "guests";
                    else if (!strncmp(tail, "partymembers/", 13)) {
                        const char *p = tail + 13;
                        size_t len = strcspn(p, "/");
                        if (len && len < sizeof(target)) {
                            memcpy(target, p, len); target[len] = 0;
                            if (eq(req->method, "DELETE") && eq(p + len, "/kick")) action = "kick";
                            else if (eq(req->method, "PUT") && eq(p + len, "/owner")) action = "owner";
                            else if (eq(req->method, "DELETE") && !p[len]) action = "guest-leave";
                        }
                    }
                    if (action) {
                        if (authoritative()) apply(mcd_self.id, action, target, body, new_party,
                                                   mcd_header_get(req, "x-minecraft-request-id"), port, res);
                        else forward_command(action, target, body, new_party, res);
                    } else if (!res->status) fail(res, 404, "INVALID_STATE", "Unsupported party endpoint");
                }
            }
        }
    } else if (attach) {
        const char *part = req->path + (!strncmp(req->path, ATTACH_ROOT, sizeof(ATTACH_ROOT) - 1) ?
            sizeof(ATTACH_ROOT) - 1 : sizeof(DEV_PARTY_ROOT) - 1);
        char expected[128];
        snprintf(expected, sizeof(expected), "%s/attach", pid());
        const cJSON *server = get(body, "gameServer");
        int offered = session_port(server);
        if (!eq(req->method, "POST") || !eq(part, expected)) fail(res, 404, "PARTY_NOT_FOUND", "Unknown attach endpoint");
        else if (!authoritative() || !state.starting) fail(res, 409, "INVALID_STATE", "No local server start is pending");
        else if (!offered || !local_address(mcd_js(server, "ipV4Address")))
            fail(res, 400, "INVALID_STATE", "Attach must advertise this console's LAN address");
        else if (!port || offered != port) fail(res, 409, "COULD_NOT_START_GAME_SERVER", "The listen server is not ready");
        else {
            batch *b = begin(res);
            if (b) ready_party(b, port);
        }
    } else {
        /* Allowed-player/connect/keepalive bodies are not yet proven. Never
         * claim admission or heartbeat success for an unknown server contract. */
        mcd_log("warn", "Unimplemented listen-host request: %s %s", req->method, req->path);
        fail(res, 501, "INVALID_STATE", "This multiplayer server endpoint is not implemented");
    }
    pthread_mutex_unlock(&mu);
    bridge_cleanup();
    cJSON_Delete(body);
    return handled;
}

static void finish_internal(mcd_response *res)
{
    bridge_cleanup();
    if (res->after_send) res->after_send(res->after_arg);
    free(res->body);
}

static void presence(bool connected, const char *initial_type)
{
    mcd_log("party", "presence connected=%d", connected ? 1 : 0);
    cJSON *hero = connected ? selected() : NULL;
    int port = mcd_host_port();
    pthread_mutex_lock(&mu);
    bool creating = connected && !state.party;
    state.connected = connected;
    if (connected && !authoritative() && has_session()) state.game_reconnect = true;
    state.local_until = connected ? 0 : ms_now(CLOCK_MONOTONIC) + GRACE_MS;
    if (!state.party && connected && !new_solo()) {
        batch *failed = reserve();
        if (failed) creation_failed(failed);
        pthread_mutex_unlock(&mu);
        if (failed) release(failed);
        cJSON_Delete(hero);
        return;
    }
    if (!state.party) { pthread_mutex_unlock(&mu); cJSON_Delete(hero); return; }
    if (creating) mcd_log("party", "solo party created");
    if (connected) {
        bool initial_solo = (creating || state.initial_visibility_pending) && authoritative() &&
                            count_members(state.party) == 1 && !has_session() && !state.starting && !state.match[0];
        if (initial_solo && initial_type && (party_type(initial_type) || eq(initial_type, "LOCKED")))
            set(state.party, "type", cJSON_CreateString(chosen_type(initial_type)));
        state.initial_visibility_pending = false;
    }
    mcd_response res = {0};
    cJSON *data = cJSON_CreateObject();
    cJSON_AddBoolToObject(data, "connected", connected);
    if (authoritative()) apply(mcd_self.id, "presence", "", data, false, "", port, &res);
    else forward_command("presence", "", data, false, &res);
    pthread_mutex_unlock(&mu);
    cJSON_Delete(data);
    finish_internal(&res);
    pthread_mutex_lock(&mu);
    if (connected && state.party) {
        memset(&res, 0, sizeof(res));
        if (!ensure_guest_ready_locked(state.game_reconnect) && has_session()) {
            pthread_mutex_unlock(&mu);
            cJSON_Delete(hero);
            return;
        }
        /* Storage may not yet have a primary; an absent selection is optional,
         * not an instruction to erase the currently selected online hero. */
        if (hero) {
            if (authoritative()) apply(mcd_self.id, "character", "", hero, false, "", port, &res);
            else forward_command("character", "", hero, false, &res);
        }
        pthread_mutex_unlock(&mu);
        finish_internal(&res);
        pthread_mutex_lock(&mu);
        batch *b = reserve();
        if (b) party_push(b, LOCAL, authoritative() && count_members(state.party) == 1 ? "PartyCreated" : "MemberUpdated", NULL);
        pthread_mutex_unlock(&mu);
        if (b) release(b);
    } else pthread_mutex_unlock(&mu);
    cJSON_Delete(hero);
    mcd_log("party", "presence done connected=%d", connected ? 1 : 0);
}

bool mcd_party_online(void)
{
    pthread_mutex_lock(&mu);
    bool online = state.connected;
    pthread_mutex_unlock(&mu);
    return online;
}
bool mcd_party_code(char *out, size_t cap)
{
    pthread_mutex_lock(&mu);
    bool open = state.connected && state.party && authoritative();
    if (open) open = (size_t)snprintf(out, cap, "%s", mcd_js(state.party, "code")) < cap;
    pthread_mutex_unlock(&mu);
    return open;
}
bool mcd_party_uses(const char *id)
{
    pthread_mutex_lock(&mu);
    bool used = eq(state.coordinator, id) || eq(state.join_host, id) || human(state.party, id);
    pthread_mutex_unlock(&mu);
    return used;
}
void mcd_party_connected(const char *initial_type) { presence(true, initial_type); }
void mcd_party_disconnected(void) { presence(false, NULL); }

void mcd_party_character_changed(void)
{
    cJSON *hero = selected();
    int port = mcd_host_port();
    pthread_mutex_lock(&mu);
    mcd_response res = {0};
    if (state.moving || state.handoff_target[0]) state.hero_dirty = true;
    else {
        state.hero_dirty = false;
        if (hero && human(state.party, mcd_self.id)) {
            if (authoritative()) apply(mcd_self.id, "character", "", hero, false, "", port, &res);
            else forward_command("character", "", hero, false, &res);
        }
    }
    pthread_mutex_unlock(&mu);
    cJSON_Delete(hero);
    finish_internal(&res);
}

void mcd_party_hero_returned(void)
{
    pthread_mutex_lock(&mu);
    state.saved_at = ms_now(CLOCK_MONOTONIC);
    if (state.return_at) {
        int64_t settled = ms_now(CLOCK_MONOTONIC) + RETURN_SETTLE_MS;
        state.return_at = settled < state.return_until ? settled : state.return_until;
    }
    pthread_mutex_unlock(&mu);
}

int mcd_party_refresh_character_grants(const char *owner, const char *session)
{
    if (!owner || !session) return -1;
    pthread_mutex_lock(&mu);
    bool current = authoritative() && state.game_role == BRIDGE_HOST && has_session() &&
                   eq(state.game_id, session) && mcd_pair_by_id(owner) && human(state.party, owner);
    bool ok = current && fetch_grants_locked(owner, true);
    pthread_mutex_unlock(&mu);
    bridge_cleanup();
    return ok ? 0 : -1;
}

cJSON *mcd_party_snapshot(void)
{
    pthread_mutex_lock(&mu);
    cJSON *out = copy(state.party);
    pthread_mutex_unlock(&mu);
    return out;
}

/* The host left a mission and we lead the group now: go on with the next one as soon as
 * everybody is back in camp and connected to us. Alone, the player decides. */
static void carry_on(batch *b, int port)
{
    char url[128];
    const cJSON *m;
    state.carry_on = false;
    cJSON_ArrayForEach(m, members(state.party)) if (!get(m, "characterData")) return;
    if (!callback_url(url)) return;
    mcd_log("party", "the group carries on; starting the next mission");
    mcd_notify("The host left. Your group carries on: the next mission starts now.");
    (void)start_party(b, port);
}

/* Nobody was found: start a public game, which later searchers can join. */
static bool own_game(batch *b, int port)
{
    char url[128];
    const cJSON *m;
    if (!mcd_cfg.tracker[0] || !authoritative() || state.moving || state.starting || has_session() || !callback_url(url)) return false;
    cJSON_ArrayForEach(m, members(state.party)) if (!get(m, "characterData")) return false;
    match_found();
    advance();
    queue(b, LOCAL, "Matchmaking", "MatchMakingPartyCreated", wrap_party(state.party, NULL));
    mcd_log("party", "nobody found; starting a public game");
    return start_party(b, port);
}

bool mcd_party_match(mcd_match_entry *out)
{
    pthread_mutex_lock(&mu);
    memset(out, 0, sizeof(*out));
    bool usable = state.connected && state.party && authoritative() && !state.moving && !state.handoff_target[0] &&
                  eq(mcd_js(state.party, "ownerId"), mcd_self.id);
    if (usable) {
        out->searching = state.match[0] && state.match_until;
        out->playing = has_session();
        out->alone = !next_remote(NULL);
        out->players = count_members(state.party);
        out->free = MCD_PEERS_MAX - out->players;
        out->search = out->searching ? state.match_at : 0;
        out->searched = out->searching ? ms_now(CLOCK_MONOTONIC) - state.match_at : 0;
        int places = 0;
        for (size_t i = 0; i < MCD_PEERS_MAX - 1; ++i)
            if (!out->playing || !eq(state.seated_game, state.game_id) || !state.seated[i][0]) ++places;
        if (out->free > places) out->free = places;
        usable = out->searching || (out->playing && out->free > 0 && eq(mcd_js(state.party, "type"), "PUBLIC"));
    }
    pthread_mutex_unlock(&mu);
    return usable;
}

bool mcd_party_status(int *players, const char **doing, bool *open)
{
    pthread_mutex_lock(&mu);
    bool usable = state.party && authoritative() && !state.moving;
    if (usable) {
        bool searching = state.match[0] && state.match_until;
        *players = count_members(state.party);
        *doing = has_session() ? "mission" : searching ? "searching" : "camp";
        *open = searching || eq(mcd_js(state.party, "type"), "PUBLIC");
    }
    pthread_mutex_unlock(&mu);
    return usable;
}

/* Non-network timer transitions are split out so deterministic tests can inject
 * elapsed monotonic time without replacing production clocks or readiness. */
static batch *tick_locked(int64_t now, int port)
{
    for (size_t i = 0; i < BINDING_MAX; ++i)
        if (state.bindings[i].until && now >= state.bindings[i].until)
            release_binding(i);
    batch *b = NULL;
    bool start_timeout = state.starting && state.start_until && now >= state.start_until;
    bool ready = state.starting && state.start_until && port > 0 && (!state.baseline_up || state.saw_down);
    bool ended = authoritative() && has_session() && !port && ++state.down_samples >= 3;
    if (port) state.down_samples = 0;
    if (state.starting && !port) state.saw_down = true;
    /* Joining somebody at this moment gets some more time, still before the game gives up. */
    bool match_timeout = state.match[0] && state.match_until &&
                         now >= state.match_until + (state.moving ? MATCH_LAST_MS : 0);
    bool local_expired = !state.connected && state.local_until && now >= state.local_until;
    size_t expired = MCD_PEERS_MAX;
    for (size_t i = 0; i < MCD_PEERS_MAX; ++i)
        if (state.remotes[i].until && now >= state.remotes[i].until) expired = i;
    bool peer_expired = expired < MCD_PEERS_MAX;
    bool returning = state.return_at && now >= state.return_at;
    if (state.meeting && state.party && !next_remote(NULL)) {
        /* Perhaps only we lost the old host; it may have its code back. */
        state.meeting = false;
        state.apart = true;
        mcd_tracker_take(mcd_js(state.party, "code"), "");
    }
    if (state.carry_on && (!state.party || !authoritative() || state.starting || has_session() || (!next_remote(NULL) && !state.meeting)))
        state.carry_on = false; /* the player was faster, or nobody is left */
    bool waiting = false;
    for (const cJSON *m = state.carry_on ? next_remote(NULL) : NULL; m; m = next_remote(m))
        waiting |= state.remotes[remote_slot(mcd_js(m, "userId"))].absent || !eq(mcd_js(m, "status"), "CONNECTED");
    bool carrying = state.carry_on && !waiting && next_remote(NULL) && !state.return_at && now >= state.carry_at &&
                    state.connected && !state.moving && !state.match[0];
    if (start_timeout || ready || ended || match_timeout || local_expired || peer_expired || returning || carrying) b = reserve();
    if (!b) return NULL;
    if (start_timeout) start_failed(b);
    else if (ready) ready_party(b, port);
    if (ended) clear_session(b);
    if (carrying) carry_on(b, port);
    if (match_timeout && !own_game(b, port)) cancel_match(b, "MatchMakingTimeout");
    if (returning) {
        state.return_at = 0;
        state.carry_at = now + CARRY_ON_MS;
        /* A client still in the departed host's world goes back to camp on this event. */
        if (state.party && !has_session() && !state.starting && !local_expired) {
            mcd_log("party", "host left the mission; returning to camp");
            party_push(b, LOCAL, "PartyCreated", NULL);
        }
    }
    if (local_expired) {
        state.local_until = 0;
        forget_remote();
        leave_self(b, false);
    } else if (peer_expired) {
        char gone[MCD_ID_CAP];
        snprintf(gone, sizeof(gone), "%s", state.remotes[expired].user);
        state.remotes[expired].until = 0;
        if (authoritative()) {
            cJSON *m = human(state.party, gone);
            if (m) {
                char id[MCD_ID_CAP];
                snprintf(id, sizeof(id), "%s", mcd_js(m, "id"));
                if (eq(mcd_js(state.party, "ownerId"), gone)) set(state.party, "ownerId", cJSON_CreateString(mcd_self.id));
                remove_member(id, true);
                cancel_match(b, "MatchMakingPartyChangeCanceled");
                advance();
                party_push(b, recipients(), "PlayerLeave", NULL);
            }
        } else if (eq(gone, state.coordinator) && !take_over(b, gone)) {
            forget_remote();
            if (new_solo()) party_push(b, LOCAL, "PartyCreated", NULL);
            else creation_failed(b);
        }
    }
    return b;
}

/* Ping the n-th other console: a host all its guests, a guest only its host. */
static void probe_peer(size_t n)
{
    pthread_mutex_lock(&mu);
    int64_t now = ms_now(CLOCK_MONOTONIC);
    const cJSON *target = NULL;
    if (authoritative()) {
        target = next_remote(NULL);
        for (size_t i = 0; i < n && target; ++i) target = next_remote(target);
    } else if (!n) target = human(state.party, state.coordinator);
    size_t slot = target ? remote_slot(mcd_js(target, "userId")) : 0;
    if (!target || state.moving || now < state.remotes[slot].ping_at) {
        pthread_mutex_unlock(&mu);
        return;
    }
    state.remotes[slot].ping_at = now + PROBE_MS;
    char id[MCD_ID_CAP], peer[MCD_ID_CAP];
    snprintf(id, sizeof(id), "%s", pid());
    snprintf(peer, sizeof(peer), "%s", mcd_js(target, "userId"));
    cJSON *o = envelope();
    cJSON_AddStringToObject(o, "partyId", id);
    cJSON_AddBoolToObject(o, "reachable", mcd_tracker_reachable());
    pthread_mutex_unlock(&mu);
    mcd_response res = {0};
    bool ok = peer_call(peer, PEER_ROOT "ping", o, &res) && res.status == 200;
    cJSON *answer = ok ? response_json(&res) : NULL;
    ok = ok && eq(mcd_js(answer, "partyId"), id) && cJSON_IsTrue(get(answer, "connected"));
    free(res.body);
    pthread_mutex_lock(&mu);
    batch *b = NULL;
    /* A host answers with the party. Two hosts, or two guests, of one party do not count
     * as connected, so that one of them gives up. */
    ok = ok && authoritative() == !get(answer, "party") && (authoritative() || eq(state.coordinator, peer));
    if (state.party && eq(id, pid())) {
        cJSON *member = human(state.party, peer);
        if (member) {
            const cJSON *remote_party = get(answer, "party");
            bool had_session = has_session();
            int old_proxy = state.game_proxy;
            char old_identity[MCD_TOKEN_CAP];
            snprintf(old_identity, sizeof(old_identity), "%s", state.game_identity);
            int64_t old_version = version(state.party);
            if (ok && !authoritative() && remote_party && version(remote_party) >= old_version &&
                eq(mcd_js(remote_party, "id"), pid()) && party_valid(remote_party, peer, true) &&
                same_local(remote_party, false)) {
                bool secured = !get(remote_party, "gameSession") ||
                    (peer_address(mcd_js(get(remote_party, "gameSession"), "ipV4Address")) &&
                     bridge_client_locked(get(answer, "gameBridge")));
                if (secured && eq(id, pid()) && adopt(remote_party, peer, false)) {
                    bool travel = has_session() && (!had_session || old_proxy != state.game_proxy ||
                                                   !eq(old_identity, state.game_identity));
                    if (travel || version(state.party) > old_version) {
                        b = reserve();
                        if (b) party_push(b, LOCAL, travel ? "ServerReady" : "MemberUpdated", NULL);
                    }
                }
                member = human(state.party, peer);
            }
            if (member && eq(id, pid())) {
                const char *status = ok ? "CONNECTED" : "DISCONNECTED";
                slot = remote_slot(peer);
                if (!ok && !state.remotes[slot].until) state.remotes[slot].until = ms_now(CLOCK_MONOTONIC) + GRACE_MS;
                if (ok) {
                    state.remotes[slot].until = 0;
                    if (!authoritative()) {
                        if (state.meet_until) state.hero_dirty = true; /* it may have changed meanwhile */
                        state.meet_until = 0;
                        snprintf(state.heir, sizeof(state.heir), "%s", mcd_js(answer, "heir"));
                        snprintf(state.code_owner, sizeof(state.code_owner), "%s", mcd_js(answer, "codeOwner"));
                    }
                }
                if (authoritative() && !eq(mcd_js(member, "status"), status)) {
                    b = reserve();
                    if (b) {
                        set(member, "status", cJSON_CreateString(status));
                        advance();
                        queue_except(b, recipients(), peer, "Party", "MemberUpdated", wrap_party(state.party, NULL));
                    }
                }
            }
        }
    }
    pthread_mutex_unlock(&mu);
    cJSON_Delete(answer);
    if (b) release(b);
}

/* introduced: our server already decided which of two searching consoles joins. */
static bool match_with(const char *recipient, bool introduced, int64_t search)
{
    pthread_mutex_lock(&mu);
    if (!state.match[0] || !state.match_until || state.moving || !authoritative() || next_remote(NULL) ||
        (search && search != state.match_at)) {
        pthread_mutex_unlock(&mu);
        return false;
    }
    char request[37];
    snprintf(request, sizeof(request), "%s", state.match);
    cJSON *o = envelope();
    pthread_mutex_unlock(&mu);
    mcd_response upstream = {0};
    bool ok = peer_call(recipient, PEER_ROOT "match", o, &upstream) && upstream.status == 200;
    cJSON *answer = ok ? response_json(&upstream) : NULL;
    free(upstream.body);
    pthread_mutex_lock(&mu);
    const char *user = mcd_js(answer, "userId"), *id = mcd_js(answer, "partyId");
    /* A deterministic host prevents simultaneous searches joining each other. */
    if (eq(request, state.match) && eq(user, recipient) && ident(id) && !next_remote(NULL) &&
        (introduced || !cJSON_IsTrue(get(answer, "searching")) || strcmp(mcd_self.id, user) > 0) &&
        ms_now(CLOCK_MONOTONIC) < state.match_until) {
        mcd_response joined = {0};
        snprintf(state.join_host, sizeof(state.join_host), "%s", recipient);
        join_remote(NULL, id, true, &joined);
        state.join_host[0] = 0;
        pthread_mutex_unlock(&mu);
        finish_internal(&joined);
        pthread_mutex_lock(&mu);
        if (!state.match[0] && state.coordinator[0] && state.start_match[0]) {
            mcd_response started = {0};
            forward_command("match-start", "", NULL, false, &started);
            batch *failed = NULL;
            if (started.status != 200) {
                failed = reserve();
                if (failed) start_failed(failed);
            }
            pthread_mutex_unlock(&mu);
            finish_internal(&started);
            if (failed) release(failed);
            pthread_mutex_lock(&mu);
        }
    }
    bool found = eq(state.coordinator, recipient);
    pthread_mutex_unlock(&mu);
    cJSON_Delete(answer);
    return found;
}

bool mcd_party_match_join(const char *host, int64_t search) { return match_with(host, true, search); }

/* Consoles in the same home that are paired by hand find each other without a server. */
static void match_probe(void)
{
    pthread_mutex_lock(&mu);
    int64_t now = ms_now(CLOCK_MONOTONIC);
    char recipient[MCD_ID_CAP] = "";
    if (mcd_cfg.peer_count && state.match[0] && now >= state.probe_at) {
        state.probe_at = now + PROBE_MS;
        snprintf(recipient, sizeof(recipient), "%s", mcd_cfg.peers[0].id);
    }
    pthread_mutex_unlock(&mu);
    if (recipient[0]) match_with(recipient, false, 0);
}

static void retry_handoff(void)
{
    pthread_mutex_lock(&mu);
    int64_t now = ms_now(CLOCK_MONOTONIC);
    batch *b = NULL;
    if (state.handoff && (state.handoff->epoch != state.epoch || now >= state.handoff_until)) {
        if (state.handoff->epoch == state.epoch &&
            eq(mcd_js(get(state.handoff->body, "party"), "id"), pid())) {
            b = reserve();
            if (b) {
                forget_remote();
                if (new_solo()) party_push(b, LOCAL, "PartyCreated", NULL);
                else creation_failed(b);
            }
        }
        clear_handoff();
    } else if (state.handoff && now >= state.handoff_at && !find_outbox(state.handoff->user)) {
        push retry = *state.handoff;
        retry.body = copy(state.handoff->body);
        state.handoff_at = now + PROBE_MS;
        post(&retry);
        start_senders();
    }
    bool refresh = state.hero_dirty && !state.moving && !state.handoff_target[0];
    pthread_mutex_unlock(&mu);
    if (b) release(b);
    if (refresh) mcd_party_character_changed();
}

#ifndef MCD_PARTY_TEST
/* Look for the new host by the party code until a ping has reached it. */
static void *meet_worker(void *unused)
{
    for (;; poll(NULL, 0, TICK_MS)) {
        pthread_mutex_lock(&mu);
        int64_t now = ms_now(CLOCK_MONOTONIC);
        const mcd_pair *pair = mcd_pair_by_id(state.coordinator);
        char code[16], host[MCD_ID_CAP];
        /* A tunnel that broke has to be made anew, unlike a connection to an address. */
        bool broken = state.coordinator[0] && pair && mcd_tunnel_is(pair->ipv4) && mcd_tunnel_ready(pair->ipv4) < 0;
        bool look = state.party && state.coordinator[0] && (now < state.meet_until || broken) && now >= state.meet_at &&
                    (!pair || pair->dial || mcd_pair_slot(pair) >= MCD_PAIRS_MAX);
        if (look) {
            state.meet_at = now + MEET_RETRY_MS;
            snprintf(code, sizeof(code), "%s", mcd_js(state.party, "code"));
            snprintf(host, sizeof(host), "%s", state.coordinator);
        }
        pthread_mutex_unlock(&mu);
        if (look) mcd_tracker_meet(code, host);
    }
    return unused;
}

/* One thread for each possible console, so that one that hangs does not make the
 * others look silent. */
static void *probe_worker(void *arg)
{
    for (;;) {
        probe_peer((size_t)(uintptr_t)arg);
        poll(NULL, 0, TICK_MS);
    }
    return NULL;
}

static void *party_worker(void *unused)
{
    (void)unused;
    for (;;) {
        int port = mcd_host_port();
        pthread_mutex_lock(&mu);
        batch *b = tick_locked(ms_now(CLOCK_MONOTONIC), port);
        pthread_mutex_unlock(&mu);
        bridge_cleanup();
        if (b) release(b);
        retry_handoff();
        match_probe();
        drain();
        pthread_mutex_lock(&mu);
        wait_tick(&wake);
        pthread_mutex_unlock(&mu);
    }
    return NULL;
}
#endif

int mcd_party_init(void)
{
    pthread_mutex_lock(&mu);
    if (state.party) { pthread_mutex_unlock(&mu); return 0; }
    new_solo();
    bool ok = state.party && human(state.party, mcd_self.id);
    if (ok) state.initial_visibility_pending = true;
    pthread_mutex_unlock(&mu);
    if (!ok) return -1;
#ifndef MCD_PARTY_TEST
    pthread_t worker;
    if (mcd_thread(&worker, party_worker, NULL) != 0) return -1;
    pthread_detach(worker);
    if (mcd_thread(&worker, meet_worker, NULL) != 0) return -1;
    pthread_detach(worker);
    for (uintptr_t i = 0; i < MCD_PEERS_MAX - 1; ++i) {
        if (mcd_thread(&worker, probe_worker, (void *)i) != 0) return -1;
        pthread_detach(worker);
    }
#endif
    return 0;
}
