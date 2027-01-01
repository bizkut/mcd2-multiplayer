#define MCD_PARTY_TEST 1
#define mcd_uuid test_uuid
#define mcd_random_hex test_random_hex
#include "../src/party.c"
#undef mcd_uuid
#undef mcd_random_hex
#include <assert.h>
#include "transport.h"

void mcd_uuid(char out[37]);
int mcd_random_hex(char *, size_t);
mcd_config mcd_cfg;
mcd_identity mcd_self;
static int rng_call, rng_fail_at;
void test_uuid(char out[37]) { if (++rng_call == rng_fail_at) out[0] = 0; else mcd_uuid(out); }
int test_random_hex(char *out, size_t n) { if (++rng_call == rng_fail_at) { out[0] = 0; return -1; } return mcd_random_hex(out, n); }

static struct { char topic[32], event[64]; cJSON *body; } events[256];
static size_t event_count;
static cJSON *selection, *remote_party_state, *ping_party;
static bool accept_join, join_session, corrupt_join, cancel_join, simultaneous_join, stale_join_update;
static bool command_failure, grant_failure, handshake_failure, reconnect_failure, leave_during_handshake;
static bool invalidate_during_grants, nested_grant_refresh, late_news;
static bool host_fault, leave_during_grant, news_during_grants;
static const char *silent; /* this console does not answer events */
static unsigned silent_calls;
static size_t events_at_send; /* what our game knew when the first event left for another console */
static size_t answer_junk; /* size of an unknown field in the answer to a join */
static const char *failing; /* this console refuses grants */
static struct { char user[MCD_ID_CAP], event[32]; int members; } sent[64];
static size_t sent_count;
static unsigned replacements;
static bool peer_online, bridge_healthy;
static int event_status, command_status, leave_injection;
static int native_port, remote_ready, remote_kicked, rollback_count, simultaneous_status, grant_requests, reconnect_requests;
static const char *remote_party_id = "remote-party";
static const char *remote_session = "11111111-1111-4111-8111-111111111111";
static unsigned credential_serial, capability_serial;
static char bridge_session[37], bridge_identity[MCD_TOKEN_CAP];
static int bridge_role, bridge_proxy, bridge_native, host_opens, client_opens, revocations, stops, repins;
static uint64_t bridge_generation;
static cJSON *host_descriptor, *peer_bridge_descriptor;
static struct { char owner[MCD_ID_CAP], character[MCD_ID_CAP], session[37]; unsigned capability; } mappings[BINDING_MAX];
static struct { char host[MCD_ID_CAP], character[MCD_ID_CAP], session[37]; bool retired; unsigned grace; } issued[64];
static mcd_response route_as(const char *, const char *, const char *, const cJSON *, const char *);
static void inject_event(const char *, bool);
static bool saw(const char *);
static void leave_party(void);
static cJSON *junk(size_t size) { char *text = calloc(1, size + 1); memset(text, 'j', size); cJSON *o = cJSON_CreateString(text); free(text); return o; }

static void unlocked(void) { assert(pthread_mutex_trylock(&mu) == 0); pthread_mutex_unlock(&mu); }
static cJSON *hero(const char *id) { cJSON *o = one_string("characterId", id); cJSON_AddArrayToObject(o, "loadout"); return o; }
static void credentials_absent(const cJSON *body)
{
    char *text = cJSON_PrintUnformatted(body);
    assert(text && !strstr(text, "\"psk\"") && !strstr(text, "\"grant\"") && !strstr(text, "\"gameBridge\""));
    assert(!strstr(text, mcd_self.token)); free(text);
}
int mcd_ws_event(const char *topic, const char *event, const cJSON *body)
{
    unlocked(); credentials_absent(body);
    if (eq(event, "ServerRequested")) { const cJSON *wait = get(body, "avgWaitTimeSeconds"); assert(*mcd_js(body, "partyId") && cJSON_IsNumber(wait) && wait->valueint > 0); }
    cJSON *snapshot = mcd_party_snapshot(); cJSON_Delete(snapshot);
    assert(event_count < 256);
    snprintf(events[event_count].topic, sizeof(events[event_count].topic), "%s", topic);
    snprintf(events[event_count].event, sizeof(events[event_count].event), "%s", event);
    events[event_count++].body = copy(body); return 0;
}
int mcd_host_port(void) { return native_port; }
bool mcd_tunnel_is(uint32_t ipv4) { (void)ipv4; return false; }
int mcd_tunnel_ready(mcd_tunnel t) { (void)t; return 1; }
static int renewals;
void mcd_tracker_renew(void) { ++renewals; }
static char taken_code[16], taken_owner[65];
int mcd_tracker_meet(const char *code, const char *host) { (void)code; (void)host; return 404; }
int mcd_tracker_owner(char out[65]) { memset(out, 'e', 64); out[64] = 0; return 0; }
void mcd_tracker_take(const char *code, const char *owner) { snprintf(taken_code, sizeof(taken_code), "%s", code); snprintf(taken_owner, sizeof(taken_owner), "%s", owner); }
bool mcd_tracker_reachable(void) { return true; }
int mcd_tracker_join(const char *code, char host[MCD_ID_CAP]) { (void)code; (void)host; return 404; }
cJSON *mcd_character_selected(void) { return copy(selection); }
bool mcd_characters_route(const mcd_request *req, mcd_response *res)
{
    const char *id = strrchr(req->path, '/');
    if (!id || strncmp(id + 1, "couch-", 6)) return false;
    cJSON *o = one_string("id", id + 1); cJSON_AddStringToObject(o, "playerType", "GUEST");
    cJSON_AddArrayToObject(o, "loadout"); mcd_json(res, 200, o); return true;
}
static cJSON *grant(const char *character, const char *session)
{
    cJSON *o = one_string("characterId", character);
    cJSON_AddStringToObject(o, "sessionId", session);
    char value[65]; snprintf(value, sizeof(value), "%064x", ++credential_serial);
    cJSON_AddStringToObject(o, "grant", value); cJSON_AddNumberToObject(o, "revision", 0);
    cJSON_AddNumberToObject(o, "lifetimeSeconds", 86400);
    cJSON_AddNumberToObject(o, "lastOperation", 0);
    cJSON_AddNumberToObject(o, "lastOperationRevision", 0);
    return o;
}
cJSON *mcd_character_grant_issue(const char *host, const char *character, const char *session)
{
    unlocked(); if (grant_failure || !mcd_pair_by_id(host)) return NULL;
    if (leave_during_grant) { leave_during_grant = false; leave_party(); }
    for (size_t i = 0; i < 64; ++i) if (!issued[i].host[0] ||
        (eq(issued[i].host, host) && eq(issued[i].character, character) && eq(issued[i].session, session))) {
        snprintf(issued[i].host, MCD_ID_CAP, "%s", host); snprintf(issued[i].character, MCD_ID_CAP, "%s", character);
        snprintf(issued[i].session, 37, "%s", session); issued[i].retired = false; issued[i].grace = 0;
        return grant(character, session);
    }
    return NULL;
}
void mcd_character_grant_retire(const char *host, const char *character, const char *session, unsigned grace)
{
    for (size_t i = 0; i < 64; ++i) if (eq(issued[i].host, host) && eq(issued[i].character, character) && eq(issued[i].session, session)) {
        if (!grace) memset(&issued[i], 0, sizeof(issued[i]));
        else if (!issued[i].retired) { issued[i].retired = true; issued[i].grace = grace; }
    }
}
static unsigned mapped(const char *owner, const char *character, const char *session)
{
    for (size_t i = 0; i < BINDING_MAX; ++i)
        if (eq(mappings[i].owner, owner) && !strcasecmp(mappings[i].character, character) && eq(mappings[i].session, session)) return mappings[i].capability;
    return 0;
}
int mcd_peer_register_grants(const char *owner, const char *session, const cJSON *list)
{
    if (grant_failure || !mcd_pair_by_id(owner) || !cJSON_IsArray(list) || cJSON_GetArraySize(list) < 1 || cJSON_GetArraySize(list) > 4) return -1;
    size_t free_count = 0, needed = 0;
    for (size_t i = 0; i < BINDING_MAX; ++i) if (!mappings[i].owner[0]) ++free_count;
    cJSON *g;
    cJSON_ArrayForEach(g, list) {
        if (!eq(mcd_js(g, "sessionId"), session) || strlen(mcd_js(g, "grant")) != 64 || !ident(mcd_js(g, "characterId"))) return -1;
        if (!mapped(owner, mcd_js(g, "characterId"), session)) ++needed;
    }
    if (needed > free_count) return -1;
    cJSON_ArrayForEach(g, list) {
        const char *id = mcd_js(g, "characterId"); if (mapped(owner, id, session)) continue;
        for (size_t i = 0; i < BINDING_MAX; ++i) if (!mappings[i].owner[0]) {
            snprintf(mappings[i].owner, MCD_ID_CAP, "%s", owner); snprintf(mappings[i].character, MCD_ID_CAP, "%s", id);
            snprintf(mappings[i].session, 37, "%s", session); mappings[i].capability = ++capability_serial; break;
        }
    }
    return 0;
}
int mcd_peer_replace_grants(const char *owner, const char *session, const cJSON *descriptors)
{
    ++replacements;
    cJSON *g;
    cJSON_ArrayForEach(g, descriptors) if (!mapped(owner, mcd_js(g, "characterId"), session)) return -1;
    return mcd_peer_register_grants(owner, session, descriptors);
}

int mcd_peer_register(const char *owner, const char *character, const char *session, const cJSON *descriptor)
{
    if (strcasecmp(character, mcd_js(descriptor, "characterId"))) return -1;
    cJSON *list = cJSON_CreateArray(); cJSON_AddItemToArray(list, copy(descriptor));
    int rc = mcd_peer_register_grants(owner, session, list); cJSON_Delete(list); return rc;
}
void mcd_peer_forget(const char *owner)
{
    for (size_t i = 0; i < BINDING_MAX; ++i) if (eq(mappings[i].owner, owner)) memset(&mappings[i], 0, sizeof(mappings[i]));
}
void mcd_peer_release(const char *owner, const char *character, const char *session)
{
    for (size_t i = 0; i < BINDING_MAX; ++i)
        if (eq(mappings[i].owner, owner) && !strcasecmp(mappings[i].character, character) && eq(mappings[i].session, session)) memset(&mappings[i], 0, sizeof(mappings[i]));
}
static cJSON *descriptor(const char *session, const char *user, const char *ip)
{
    cJSON *o = one_string("sessionId", session); cJSON_AddStringToObject(o, "userId", user);
    cJSON_AddStringToObject(o, "hostIp", ip); cJSON_AddNumberToObject(o, "port", 8093);
    char value[65]; snprintf(value, sizeof(value), "%064x", ++credential_serial);
    cJSON_AddStringToObject(o, "identity", value); snprintf(value, sizeof(value), "%064x", ++credential_serial);
    cJSON_AddStringToObject(o, "psk", value); return o;
}
int mcd_game_host_open(uint16_t port, const char *session)
{
    unlocked(); ++host_opens; bridge_role = BRIDGE_HOST; bridge_native = port;
    snprintf(bridge_session, sizeof(bridge_session), "%s", session); ++bridge_generation; return 0;
}
int mcd_game_host_member(const char *user, const char *url, const mcd_game_hero *heroes, size_t count, cJSON **out)
{
    unlocked(); assert(mcd_pair_by_id(user) && eq(mcd_pair_by_id(user)->url, url));
    if (host_fault) { *out = NULL; return MCD_GAME_HOST_FAULT; }
    if (handshake_failure || bridge_role != BRIDGE_HOST || count < 1 || count > 4) { *out = NULL; return -1; }
    for (size_t i = 0; i < count; ++i) {
        assert(ident(heroes[i].party_user_id) && mapped(user, heroes[i].character_id, bridge_session));
        if (heroes[i].couch_guest && heroes[i].net_id && heroes[i].net_id[0]) { *out = NULL; return -1; }
    }
    if (!host_descriptor) host_descriptor = descriptor(bridge_session, user, mcd_cfg.advertise);
    *out = copy(host_descriptor); set(*out, "userId", cJSON_CreateString(user)); return 0;
}
int mcd_game_host_reconnect(const char *user, const char *url, const char *session, const char *identity,
                             const mcd_game_hero *heroes, size_t count, cJSON **out)
{
    unlocked(); if (!eq(session, bridge_session) || !host_descriptor || !eq(identity, mcd_js(host_descriptor, "identity"))) { *out = NULL; return -1; }
    cJSON_Delete(host_descriptor); host_descriptor = NULL; return mcd_game_host_member(user, url, heroes, count, out);
}
int mcd_game_client_open(const cJSON *d, const char *url)
{
    unlocked(); ++client_opens;
    assert(mcd_pair_by_url(url) && eq(mcd_js(d, "userId"), mcd_self.id));
    assert(eq(mcd_js(d, "hostIp"), "10.0.0.39") && get(d, "port")->valueint == 8093);
    if (handshake_failure) return -1;
    if (!eq(bridge_session, mcd_js(d, "sessionId")) || !eq(bridge_identity, mcd_js(d, "identity"))) {
        bridge_proxy = 17777 + (int)++bridge_generation;
        snprintf(bridge_session, sizeof(bridge_session), "%s", mcd_js(d, "sessionId"));
        snprintf(bridge_identity, sizeof(bridge_identity), "%s", mcd_js(d, "identity"));
    }
    bridge_role = BRIDGE_CLIENT; bridge_healthy = true;
    int result = bridge_proxy;
    if (late_news) {
        late_news = false;
        pthread_mutex_lock(&mu); cJSON *p = copy(state.party); assert(!get(p, "gameSession") && adopt(p, "peer-user", false)); pthread_mutex_unlock(&mu); cJSON_Delete(p);
    }
    if (leave_during_handshake) { leave_during_handshake = false; leave_party(); }
    return result;
}
static void leave_party(void)
{
    char path[160]; snprintf(path, sizeof(path), PARTY_ROOT "%s/partymembers", pid());
    mcd_response left = route_as("DELETE", path, "postPartyStatus=NEW_PARTY", NULL, "");
    assert(left.status == 200); finish_internal(&left);
}
int mcd_game_client_health(const char *session, const char *identity, uint64_t *generation)
{
    unlocked(); if (!bridge_healthy || bridge_role != BRIDGE_CLIENT || !eq(bridge_session, session) || !eq(bridge_identity, identity)) return -1;
    *generation = bridge_generation; return bridge_proxy;
}
int mcd_game_client_repin(const char *session, const char *identity, uint64_t generation)
{
    unlocked(); if (!eq(bridge_session, session) || !eq(bridge_identity, identity) || bridge_generation != generation) return -1;
    ++repins; return 0;
}
static bool overtake;
int mcd_game_revoke(const char *user)
{
    unlocked(); (void)user;
    if (overtake) { overtake = false; pthread_mutex_lock(&mu); ++state.generation; pthread_mutex_unlock(&mu); return 0; } ++revocations; cJSON_Delete(host_descriptor); host_descriptor = NULL; return 0;
}
void mcd_game_stop_session(const char *session)
{
    unlocked(); if (eq(session, bridge_session)) { ++stops; bridge_session[0] = bridge_identity[0] = 0; bridge_role = BRIDGE_NONE; bridge_healthy = false; cJSON_Delete(host_descriptor); host_descriptor = NULL; }
}
void mcd_game_stop(void) { unlocked(); if (bridge_session[0]) mcd_game_stop_session(bridge_session); }

static cJSON *peer_envelope(void) { return one_string("userId", "peer-user"); }
static cJSON *party_remote(const cJSON *incoming)
{
    cJSON *p = one_string("id", remote_party_id); cJSON_AddStringToObject(p, "ownerId", "peer-user");
    cJSON_AddStringToObject(p, "type", "PRIVATE"); cJSON_AddStringToObject(p, "code", "LAN42");
    cJSON_AddNumberToObject(p, "version", 2); cJSON_AddBoolToObject(p, "crossPlayEnabled", false); cJSON_AddArrayToObject(p, "partyMembers");
    cJSON *data = hero("hero-peer"); add_member(p, make_member("peer-user", "Peer", data)); cJSON_Delete(data);
    cJSON *m; cJSON_ArrayForEach(m, incoming) add_member(p, copy(m)); return p;
}
static void remove_console(cJSON *p, const char *user)
{
    char id[MCD_ID_CAP]; snprintf(id, sizeof(id), "%s", mcd_js(human(p, user), "id"));
    cJSON *m, *next; int pos = 1;
    for (m = members(p)->child; m; m = next) { next = m->next;
        if (eq(mcd_js(m, "id"), id) || eq(mcd_js(m, "hostId"), id)) cJSON_Delete(cJSON_DetachItemViaPointer(members(p), m));
        else cJSON_SetNumberValue(get(m, "position"), pos++);
    }
}
static cJSON *grants_for(const cJSON *p, const char *owner, const char *session)
{
    cJSON *list = cJSON_CreateArray(); const cJSON *root = human(p, owner); cJSON *m;
    cJSON_ArrayForEach(m, members(p)) if (m == root || eq(mcd_js(m, "hostId"), mcd_js(root, "id")))
        cJSON_AddItemToArray(list, grant(mcd_js(get(m, "characterData"), "characterId"), session));
    return list;
}
static void private_owner_request(const cJSON *p, const char *session)
{
    cJSON *q = peer_envelope(); cJSON_AddStringToObject(q, "partyId", mcd_js(p, "id")); cJSON_AddStringToObject(q, "sessionId", session); set(q, "grantParty", copy(p));
    mcd_response r = route_as("POST", PEER_ROOT "grants", NULL, q, "peer-user"); assert(r.status == 200); finish_internal(&r); cJSON_Delete(q);
}
static cJSON *remote_descriptor(const char *session)
{
    if (!peer_bridge_descriptor || !eq(mcd_js(peer_bridge_descriptor, "sessionId"), session)) {
        cJSON_Delete(peer_bridge_descriptor);
        peer_bridge_descriptor = descriptor(session, mcd_self.id, "10.0.0.39");
    }
    return copy(peer_bridge_descriptor);
}
int mcd_http_peer(const char *url, const char *method, const char *path, const void *body, size_t size, mcd_response *res)
{
    unlocked(); assert(mcd_pair_by_url(url) && eq(method, "POST") && !strncmp(url, "https://", 8));
    const char *to = mcd_pair_by_url(url)->id;
    cJSON *q = cJSON_ParseWithLength(body, size); assert(q && !get(q, "capability") && !get(q, "callbackUrl"));
    assert(eq(mcd_js(q, "userId"), mcd_self.id));
    if (eq(path, PEER_ROOT "join") && accept_join) {
        if (simultaneous_join) {
            cJSON *j = peer_envelope(); cJSON_AddStringToObject(j, "code", mcd_js(state.party, "code")); cJSON *list = cJSON_AddArrayToObject(j, "partyMembers");
            cJSON *data = hero("hero-peer"); cJSON_AddItemToArray(list, make_member("peer-user", "Peer", data)); cJSON_Delete(data);
            mcd_response r = route_as("POST", PEER_ROOT "join", NULL, j, "peer-user"); simultaneous_status = r.status; finish_internal(&r); cJSON_Delete(j);
        }
        if (stale_join_update) inject_event("MemberUpdated", false);
        cJSON *p = party_remote(get(q, "partyMembers")); if (corrupt_join) set(human(p, mcd_self.id), "characterData", hero("unrequested"));
        if (join_session) set(p, "gameSession", game_session("10.0.0.39", 7788));
        cJSON_Delete(remote_party_state); remote_party_state = copy(p);
        if (answer_junk) cJSON_AddItemToObject(p, "junk", junk(answer_junk));
        cJSON *reply = wrap_party(p, NULL);
        if (join_session) { private_owner_request(p, remote_session); set(reply, "gameBridge", remote_descriptor(remote_session)); }
        mcd_json(res, 200, reply); cJSON_Delete(p);
        if (cancel_join) { pthread_mutex_lock(&mu); batch *b = reserve(); cancel_match(b, "MatchMakingCanceled"); pthread_mutex_unlock(&mu); release(b); }
    } else if (eq(path, PEER_ROOT "rollback")) {
        assert(state.moving); ++rollback_count;
        pthread_mutex_lock(&mu); mcd_response competing = {0}; join_remote("OTHER", NULL, false, &competing); pthread_mutex_unlock(&mu);
        assert(competing.status == 409); finish_internal(&competing);
        if (remote_party_state && eq(mcd_js(human(remote_party_state, mcd_self.id), "id"), mcd_js(q, "memberId"))) remove_console(remote_party_state, mcd_self.id);
        mcd_empty(res, 200);
    } else if (eq(path, PEER_ROOT "event")) {
        credentials_absent(get(q, "body"));
        if (events_at_send == SIZE_MAX) events_at_send = event_count;
        if (silent && eq(silent, to)) { ++silent_calls; cJSON_Delete(q); return -1; }
        assert(sent_count < 64); snprintf(sent[sent_count].user, MCD_ID_CAP, "%s", to); snprintf(sent[sent_count].event, 32, "%s", mcd_js(q, "event"));
        sent[sent_count++].members = count_members(get(get(q, "body"), "party"));
        if (eq(mcd_js(q, "event"), "ServerRequested")) {
            assert(ident(mcd_js(q, "sessionId"))); ++grant_requests;
            if (grant_failure || (failing && eq(failing, to))) mcd_empty(res, 503);
            else { cJSON *reply = cJSON_CreateObject(); set(reply, "characterGrants", grants_for(get(q, "grantParty"), to, mcd_js(q, "sessionId"))); mcd_json(res, event_status, reply); }
        } else {
            if (eq(mcd_js(q, "event"), "ServerReady")) { ++remote_ready; assert(eq(mcd_js(get(q, "gameBridge"), "userId"), to)); assert(eq(mcd_js(get(get(get(q, "body"), "party"), "gameSession"), "ipV4Address"), mcd_cfg.advertise)); }
            if (eq(mcd_js(q, "event"), "SelfKicked")) {
                ++remote_kicked;
                assert(!get(q, "gameBridge") && !get(get(get(q, "body"), "party"), "gameSession"));
            }
            mcd_empty(res, event_status);
        }
    } else if (eq(path, PEER_ROOT "grants")) {
        ++grant_requests; if (grant_failure) mcd_empty(res, 503);
        else {
            cJSON *reply = cJSON_CreateObject(); set(reply, "characterGrants", grants_for(get(q, "grantParty"), to, mcd_js(q, "sessionId")));
            if (news_during_grants) {
                news_during_grants = false;
                pthread_mutex_lock(&mu); batch *b = reserve(); party_push(b, LOCAL, "TypeUpdated", NULL); pthread_mutex_unlock(&mu); release(b);
                assert(saw("TypeUpdated"));
            }
            if (invalidate_during_grants) {
                invalidate_during_grants = false;
                pthread_mutex_lock(&mu); batch *b = reserve(); clear_session(b); pthread_mutex_unlock(&mu); release(b);
            }
            if (nested_grant_refresh) {
                nested_grant_refresh = false;
                assert(mcd_party_refresh_character_grants("peer-user", mcd_js(q, "sessionId")) == 0);
            }
            mcd_json(res, 200, reply);
        }
    } else if (eq(path, PEER_ROOT "bridge-reconnect")) {
        ++reconnect_requests; if (reconnect_failure) mcd_empty(res, 503);
        else {
            cJSON_Delete(peer_bridge_descriptor); peer_bridge_descriptor = NULL;
            cJSON *reply = cJSON_CreateObject(); set(reply, "gameBridge", remote_descriptor(mcd_js(q, "sessionId"))); mcd_json(res, 200, reply);
        }
    } else if (eq(path, PEER_ROOT "ping")) {
        cJSON *reply = one_string("partyId", mcd_js(q, "partyId")); cJSON_AddBoolToObject(reply, "connected", peer_online);
        const cJSON *p = ping_party ? ping_party : remote_party_state;
        if (p) { set(reply, "party", copy(p)); if (get(p, "gameSession")) set(reply, "gameBridge", remote_descriptor(remote_session)); }
        mcd_json(res, 200, reply);
    } else if (eq(path, PEER_ROOT "command")) {
        if (eq(mcd_js(q, "action"), "leave")) {
            if (leave_injection == 1) inject_event("MemberUpdated", false);
            if (leave_injection == 2) inject_event("SelfKicked", true);
        }
        if (eq(mcd_js(q, "action"), "character")) {
            cJSON *p = copy(state.party);
            set(human(p, mcd_self.id), "characterData", copy(get(q, "data")));
            cJSON_SetNumberValue(get(p, "version"), version(p) + 1);
            cJSON_Delete(remote_party_state); remote_party_state = copy(p);
            cJSON *event = peer_envelope(); cJSON_AddStringToObject(event, "topic", "Party"); cJSON_AddStringToObject(event, "event", "MemberUpdated");
            set(event, "body", wrap_party(p, NULL)); if (get(p, "gameSession")) set(event, "gameBridge", remote_descriptor(remote_session));
            mcd_response nested = route_as("POST", PEER_ROOT "event", NULL, event, "peer-user"); assert(nested.status == 200); finish_internal(&nested);
            cJSON_Delete(p); cJSON_Delete(event);
        }
        mcd_empty(res, command_status); if (command_failure) { cJSON_Delete(q); return -1; }
    } else mcd_empty(res, 404);
    cJSON_Delete(q); return 0;
}
static void clear_events(void) { for (size_t i = 0; i < event_count; ++i) cJSON_Delete(events[i].body); event_count = 0; }
static void reset(void)
{
    assert(!state.head && !state.queued && !state.draining && !state.outboxes);
    cJSON_Delete(state.party); cJSON_Delete(state.pending_character); cJSON_Delete(state.pending_guests); clear_handoff();
    memset(&state, 0, sizeof(state)); memset(&mcd_cfg, 0, sizeof(mcd_cfg)); memset(&mcd_self, 0, sizeof(mcd_self));
    memset(mappings, 0, sizeof(mappings)); memset(issued, 0, sizeof(issued)); clear_events();
    cJSON_Delete(selection); cJSON_Delete(remote_party_state); cJSON_Delete(ping_party); cJSON_Delete(host_descriptor); cJSON_Delete(peer_bridge_descriptor);
    remote_party_state = ping_party = host_descriptor = peer_bridge_descriptor = NULL;
    strcpy(mcd_self.id, "local-user"); strcpy(mcd_self.name, "Local"); memset(mcd_self.token, 'f', 64);
    strcpy(mcd_cfg.advertise, "10.0.0.41"); mcd_cfg.port = 8092; mcd_cfg.peer_count = 3;
    strcpy(mcd_cfg.peers[2].id, "fourth-user"); strcpy(mcd_cfg.peers[2].url, "https://10.0.0.38:8092"); memset(mcd_cfg.peers[2].key, 'c', 64);
    strcpy(mcd_cfg.peers[0].id, "peer-user"); strcpy(mcd_cfg.peers[0].url, "https://10.0.0.39:8092"); memset(mcd_cfg.peers[0].key, 'a', 64);
    strcpy(mcd_cfg.peers[1].id, "third-user"); strcpy(mcd_cfg.peers[1].url, "https://10.0.0.40:8092"); memset(mcd_cfg.peers[1].key, 'b', 64);
    accept_join = join_session = corrupt_join = cancel_join = simultaneous_join = stale_join_update = false;
    command_failure = grant_failure = handshake_failure = reconnect_failure = leave_during_handshake = false;
    leave_during_grant = news_during_grants = false; silent = NULL; silent_calls = 0; answer_junk = 0; events_at_send = SIZE_MAX;
    taken_code[0] = taken_owner[0] = 0; failing = NULL; host_fault = false; sent_count = 0; invalidate_during_grants = nested_grant_refresh = false; replacements = 0;
    peer_online = true; bridge_healthy = false; event_status = command_status = 200; leave_injection = 0;
    native_port = remote_ready = remote_kicked = rollback_count = simultaneous_status = grant_requests = reconnect_requests = 0;
    bridge_role = bridge_proxy = bridge_native = host_opens = client_opens = revocations = stops = repins = 0;
    bridge_session[0] = bridge_identity[0] = running_game[0] = 0; running_role = running_native = 0;
    bridge_generation = credential_serial = capability_serial = 0; remote_party_id = "remote-party";
    rng_call = rng_fail_at = 0; selection = one_string("id", "hero-local"); cJSON_AddArrayToObject(selection, "loadout");
    assert(mcd_party_init() == 0); state.connected = true; rng_call = 0;
}
static mcd_response route_as(const char *method, const char *path, const char *query, const cJSON *body, const char *principal)
{
    mcd_request *q = calloc(1, sizeof(*q)); assert(q);
    snprintf(q->method, sizeof(q->method), "%s", method); snprintf(q->path, sizeof(q->path), "%s", path);
    snprintf(q->query, sizeof(q->query), "%s", query ? query : ""); snprintf(q->peer_id, sizeof(q->peer_id), "%s", principal ? principal : ""); q->loopback = true;
    char *text = body ? cJSON_PrintUnformatted(body) : NULL; q->body = (unsigned char *)text; q->body_len = text ? strlen(text) : 0;
    mcd_response r = {0}; assert(mcd_party_route(q, &r)); free(text); free(q); return r;
}
static mcd_response command(const char *actor, const char *action, const char *target, cJSON *data)
{
    mcd_response r = {0}; pthread_mutex_lock(&mu); apply(actor, action, target ? target : "", data, true, "", native_port, &r); pthread_mutex_unlock(&mu); cJSON_Delete(data); bridge_cleanup(); return r;
}
static cJSON *join_request(int couches)
{
    cJSON *q = peer_envelope(); cJSON_AddStringToObject(q, "code", mcd_js(state.party, "code")); cJSON *list = cJSON_AddArrayToObject(q, "partyMembers");
    cJSON *h = hero("hero-peer"), *root = make_member("peer-user", "Peer", h); cJSON_Delete(h); cJSON_AddItemToArray(list, root);
    for (int i = 0; i < couches; ++i) { char id[32]; snprintf(id, sizeof(id), "couch-peer-%d", i); h = hero(id); cJSON *m = make_member("", "Couch", h); cJSON_Delete(h);
        cJSON_AddStringToObject(m, "hostId", mcd_js(root, "id")); cJSON_AddNumberToObject(m, "platformUserId", i + 1); cJSON_AddItemToArray(list, m);
    }
    return q;
}
static void admit(int couches)
{
    cJSON *q = join_request(couches); mcd_response r = route_as("POST", PEER_ROOT "join", NULL, q, "peer-user"); assert(r.status == 200); finish_internal(&r); cJSON_Delete(q); clear_events();
}
static bool saw(const char *event) { for (size_t i = 0; i < event_count; ++i) if (eq(events[i].event, event)) return true; return false; }
static void tick(int64_t now, int port) { pthread_mutex_lock(&mu); batch *b = tick_locked(now, port); pthread_mutex_unlock(&mu); bridge_cleanup(); if (b) release(b); }
static void start_host(void)
{
    mcd_response r = command(mcd_self.id, "start", "", NULL); assert(r.status == 200 && !event_count); finish_internal(&r);
    assert(saw("ServerRequested") && saw("ServerReady"));
}
static void join_guest(bool session)
{
    accept_join = true; join_session = session; cJSON *q = one_string("code", "LAN42");
    mcd_response r = route_as("PUT", PARTY_ROOT "join/code", NULL, q, ""); assert(r.status == 200 && !event_count); finish_internal(&r); cJSON_Delete(q);
    assert(saw("SelfJoined") && !authoritative());
}
static void inject_event(const char *event, bool kicked)
{
    cJSON *p = copy(state.party); char mine[MCD_ID_CAP]; snprintf(mine, sizeof(mine), "%s", mcd_js(human(p, mcd_self.id), "id"));
    if (kicked) remove_console(p, mcd_self.id); cJSON_SetNumberValue(get(p, "version"), version(p) + 1);
    cJSON *q = peer_envelope(), *ids = kicked ? id_array(mine) : NULL;
    cJSON_AddStringToObject(q, "topic", "Party"); cJSON_AddStringToObject(q, "event", event); set(q, "body", wrap_party(p, ids));
    if (get(p, "gameSession")) set(q, "gameBridge", remote_descriptor(remote_session));
    mcd_response r = route_as("POST", PEER_ROOT "event", NULL, q, "peer-user"); assert(r.status == 200); finish_internal(&r);
    cJSON_Delete(q); cJSON_Delete(p); cJSON_Delete(ids);
}

static void test_principals_and_capacity(void)
{
    reset(); cJSON *q = join_request(0);
    mcd_response r = route_as("POST", PEER_ROOT "join", NULL, q, "third-user"); assert(r.status == 403); finish_internal(&r);
    r = route_as("POST", PEER_ROOT "join", NULL, q, ""); assert(r.status == 403); finish_internal(&r);
    cJSON_Delete(q);
    admit(2); assert(count_members(state.party) == 4);
    q = join_request(2); /* returning console replaces its old root, not two extra seats */
    char previous[MCD_ID_CAP]; snprintf(previous, sizeof(previous), "%s", mcd_js(human(state.party, "peer-user"), "id"));
    r = route_as("POST", PEER_ROOT "join", NULL, q, "peer-user"); assert(r.status == 200 && !find_member(state.party, previous, false)); finish_internal(&r);
    cJSON_Delete(q); assert(count_members(state.party) == 4);
    reset(); q = join_request(0); set(q, "userId", cJSON_CreateString("third-user"));
    cJSON *root = cJSON_GetArrayItem(get(q, "partyMembers"), 0); set(root, "userId", cJSON_CreateString("third-user")); set(root, "profileId", cJSON_CreateString("third-user"));
    r = route_as("POST", PEER_ROOT "join", NULL, q, "third-user"); assert(r.status == 200 && eq(state.peer, "third-user")); finish_internal(&r); cJSON_Delete(q);
}
static void test_guest_retry_and_owners(void)
{
    reset(); cJSON *q = cJSON_CreateObject(), *list = cJSON_AddArrayToObject(q, "guestPartyMembers");
    for (int i = 1; i <= 3; ++i) { char id[32], slot[4]; snprintf(id, sizeof(id), "couch-local-%d", i); snprintf(slot, sizeof(slot), "%d", i);
        cJSON *g = one_string("hostId", mcd_js(human(state.party, mcd_self.id), "id")); cJSON_AddStringToObject(g, "characterId", id); cJSON_AddStringToObject(g, "name", "Couch"); cJSON_AddStringToObject(g, "platformUserId", slot); cJSON_AddItemToArray(list, g); }
    char path[160]; snprintf(path, sizeof(path), PARTY_ROOT "%s/guests", pid());
    mcd_response r = route_as("POST", path, NULL, q, ""); assert(r.status == 200 && !event_count); finish_internal(&r); assert(count_members(state.party) == 4 && saw("GuestAdded"));
    char first[MCD_ID_CAP]; snprintf(first, sizeof(first), "%s", mcd_js(cJSON_GetArrayItem(members(state.party), 1), "id")); clear_events();
    r = route_as("POST", path, NULL, q, ""); assert(r.status == 200); finish_internal(&r); assert(eq(first, mcd_js(cJSON_GetArrayItem(members(state.party), 1), "id")));
    r = command(mcd_self.id, "owner", first, NULL); assert(r.status == 403); finish_internal(&r); cJSON_Delete(q);
    reset(); admit(0); r = command("peer-user", "type", "", one_string("newPartyType", "PUBLIC")); assert(r.status == 403); finish_internal(&r);
}
static void test_ack_join_cancel_and_ownership(void)
{
    reset(); accept_join = simultaneous_join = true; cJSON *q = one_string("code", "LAN42");
    mcd_response r = route_as("PUT", PARTY_ROOT "join/code", NULL, q, ""); assert(r.status == 200 && simultaneous_status == 409 && !event_count); finish_internal(&r); cJSON_Delete(q);
    clear_events(); cJSON *p = copy(state.party); set(human(p, mcd_self.id), "characterData", hero("stolen")); cJSON_SetNumberValue(get(p, "version"), version(p) + 1);
    q = peer_envelope(); cJSON_AddStringToObject(q, "topic", "Party"); cJSON_AddStringToObject(q, "event", "MemberUpdated"); set(q, "body", wrap_party(p, NULL));
    r = route_as("POST", PEER_ROOT "event", NULL, q, "peer-user"); assert(r.status == 403 && !event_count); finish_internal(&r); cJSON_Delete(q); cJSON_Delete(p);
    reset(); accept_join = corrupt_join = true; q = one_string("code", "LAN42"); r = route_as("PUT", PARTY_ROOT "join/code", NULL, q, ""); assert(r.status == 502 && rollback_count == 1 && !state.moving); finish_internal(&r);
    assert(authoritative() && !human(remote_party_state, mcd_self.id)); cJSON_Delete(q);
    reset(); accept_join = cancel_join = true; strcpy(state.match, "cancel-match"); state.match_until = ms_now(CLOCK_MONOTONIC) + MATCH_MS;
    pthread_mutex_lock(&mu); memset(&r, 0, sizeof(r)); join_remote(NULL, remote_party_id, true, &r); pthread_mutex_unlock(&mu); finish_internal(&r);
    assert(authoritative() && rollback_count == 1 && saw("MatchMakingCanceled") && !saw("MatchMakingPartyCreated"));
}
static void test_leave_and_epoch_races(void)
{
    for (int mode = 0; mode < 4; ++mode) {
        reset(); join_guest(false); clear_events(); command_status = mode == 0 ? 404 : 200; command_failure = mode == 1; leave_injection = mode > 1 ? mode - 1 : 0;
        char path[160]; snprintf(path, sizeof(path), PARTY_ROOT "%s/partymembers", pid());
        mcd_response r = route_as("DELETE", path, "postPartyStatus=NEW_PARTY", NULL, ""); assert(r.status == 200); finish_internal(&r);
        assert(authoritative() && count_members(state.party) == 1 && saw("PartyCreated") && !saw("MemberUpdated"));
        assert(event_count == (mode == 3 ? 2u : 1u)); assert(eq(mcd_js(get(events[event_count - 1].body, "party"), "id"), pid()));
    }
    reset(); join_guest(false); clear_events(); stale_join_update = true; remote_party_id = "replacement-party";
    cJSON *q = one_string("code", "OTHER"); mcd_response r = route_as("PUT", PARTY_ROOT "join/code", NULL, q, ""); assert(r.status == 200); finish_internal(&r);
    assert(event_count == 1 && saw("SelfJoined") && eq(mcd_js(get(events[0].body, "party"), "id"), pid())); cJSON_Delete(q);
}
static void assert_client_slots(void)
{
    int slot = 1; cJSON *m;
    cJSON_ArrayForEach(m, members(state.party)) assert(int_value(get(m, "position"), slot, slot) && slot++ <= 4);
}
static void test_client_slot_positions(void)
{
    reset(); assert_client_slots(); admit(0); assert(count_members(state.party) == 2); assert_client_slots();
    cJSON *zero = copy(state.party); cJSON_SetNumberValue(get(members(zero)->child, "position"), 0);
    assert(party_valid(state.party, "peer-user", true) && !party_valid(zero, "peer-user", true)); cJSON_Delete(zero);
    char id[MCD_ID_CAP]; snprintf(id, sizeof(id), "%s", mcd_js(human(state.party, "peer-user"), "id"));
    mcd_response r = command(mcd_self.id, "kick", id, NULL); assert(r.status == 200); finish_internal(&r);
    assert(count_members(state.party) == 1); assert_client_slots();
}
static void test_handoff_and_kick(void)
{
    reset(); admit(0); char id[MCD_ID_CAP]; snprintf(id, sizeof(id), "%s", mcd_js(human(state.party, "peer-user"), "id"));
    event_status = 503; mcd_response r = command(mcd_self.id, "owner", id, NULL); finish_internal(&r);
    assert(authoritative() && state.handoff); r = command("peer-user", "start", "", NULL); assert(r.status == 409); finish_internal(&r);
    event_status = 200; state.handoff_at = 0; retry_handoff(); assert(!authoritative() && !state.handoff);
    reset(); join_guest(false); clear_events(); cJSON *p = copy(state.party); set(p, "ownerId", cJSON_CreateString(mcd_self.id)); cJSON_SetNumberValue(get(p, "version"), version(p) + 1);
    cJSON *q = peer_envelope(); cJSON_AddStringToObject(q, "topic", "Party"); cJSON_AddStringToObject(q, "event", "OwnerUpdated"); cJSON_AddBoolToObject(q, "handoff", true); set(q, "body", wrap_party(p, NULL));
    r = route_as("POST", PEER_ROOT "event", NULL, q, "peer-user"); assert(r.status == 200); finish_internal(&r); clear_events(); advance();
    r = route_as("POST", PEER_ROOT "event", NULL, q, "peer-user"); assert(r.status == 200); finish_internal(&r); assert(!event_count && version(state.party) == version(p) + 1); cJSON_Delete(q); cJSON_Delete(p);
    reset(); admit(0); snprintf(id, sizeof(id), "%s", mcd_js(human(state.party, "peer-user"), "id")); r = command(mcd_self.id, "kick", id, NULL); assert(r.status == 200); finish_internal(&r);
    assert(count_members(state.party) == 1 && saw("PlayerKicked") && revocations > 0); r = command(mcd_self.id, "kick", id, NULL); assert(r.status == 200); finish_internal(&r);
}
static void test_grants_before_travel_and_logout(void)
{
    reset(); admit(2); start_host(); assert(grant_requests == 1 && mapped("peer-user", "hero-peer", state.game_id));
    assert(!remote_ready && !host_opens); char session[37]; snprintf(session, sizeof(session), "%s", state.game_id);
    tick(state.start_until - 1, 7788); assert(remote_ready == 1 && host_opens == 1 && bridge_native == 7788);
    unsigned cap = mapped("peer-user", "hero-peer", session); assert(cap);
    clear_events(); mcd_response r = command("peer-user", "leave", "", NULL); assert(r.status == 200 && revocations); finish_internal(&r);
    assert(mapped("peer-user", "hero-peer", session) == cap); int64_t expiry = 0;
    for (size_t i = 0; i < BINDING_MAX; ++i) if (state.bindings[i].until > expiry) expiry = state.bindings[i].until;
    tick(expiry - 1, 7788); assert(mapped("peer-user", "hero-peer", session)); tick(expiry, 7788); assert(!mapped("peer-user", "hero-peer", session));
    reset(); admit(0); grant_failure = true; mcd_response failed = command(mcd_self.id, "start", "", NULL); assert(failed.status == 200); finish_internal(&failed);
    assert(saw("Error") && !saw("ServerReady") && !state.starting && !host_opens);
}
static void test_bridge_private_late_join_and_reconcile(void)
{
    reset(); join_guest(true); assert(saw("ServerReady") && client_opens == 1 && reconnect_requests == 0);
    const cJSON *game = get(get(events[event_count - 1].body, "party"), "gameSession");
    assert(eq(mcd_js(game, "ipV4Address"), "127.0.0.1") && session_port(game) == state.game_proxy);
    assert(eq(mcd_js(get(state.party, "gameSession"), "ipV4Address"), "10.0.0.39")); credentials_absent(state.party);
    clear_events(); int before_repins = repins; cJSON *skin = one_string("type", "SW.Skin"); cJSON_AddStringToObject(skin, "value", "new"); cJSON_AddItemToArray(get(selection, "loadout"), skin);
    mcd_party_character_changed(); assert(repins == before_repins && !saw("PartyCreated"));
    reset(); join_guest(false); clear_events(); ping_party = copy(state.party); cJSON_SetNumberValue(get(ping_party, "version"), version(ping_party) + 2); set(ping_party, "gameSession", game_session("10.0.0.39", 7788));
    private_owner_request(ping_party, remote_session); probe_peer(0); assert(saw("ServerReady") && state.game_proxy > 0);
    game = get(get(events[event_count - 1].body, "party"), "gameSession"); assert(eq(mcd_js(game, "ipV4Address"), "127.0.0.1"));
    clear_events(); bridge_healthy = false; state.remotes[remote_slot("peer-user")].ping_at = 0; probe_peer(0); assert(reconnect_requests >= 1 && saw("ServerReady"));
}
static void test_bridge_failure_and_stale_handshake(void)
{
    reset(); accept_join = join_session = handshake_failure = true; cJSON *q = one_string("code", "LAN42");
    mcd_response r = route_as("PUT", PARTY_ROOT "join/code", NULL, q, ""); assert(r.status == 502 && rollback_count == 1); finish_internal(&r);
    assert(!saw("ServerReady") && !state.game_proxy); cJSON_Delete(q);
    reset(); join_guest(false); clear_events(); cJSON *p = copy(state.party); set(p, "gameSession", game_session("10.0.0.39", 7788)); cJSON_SetNumberValue(get(p, "version"), version(p) + 1);
    private_owner_request(p, remote_session); q = peer_envelope(); cJSON_AddStringToObject(q, "topic", "Party"); cJSON_AddStringToObject(q, "event", "ServerReady"); set(q, "body", wrap_party(p, NULL)); set(q, "gameBridge", remote_descriptor(remote_session));
    leave_during_handshake = true; r = route_as("POST", PEER_ROOT "event", NULL, q, "peer-user"); assert(r.status == 503); finish_internal(&r);
    assert(authoritative() && !has_session() && !saw("ServerReady") && !bridge_healthy); cJSON_Delete(q); cJSON_Delete(p);
}
static void test_grant_owner_authorization_and_retirement(void)
{
    reset();
    cJSON *mine = cJSON_CreateArray(); cJSON_AddItemToArray(mine, copy(human(state.party, mcd_self.id)));
    cJSON *claimed = party_remote(mine); cJSON_Delete(mine);
    cJSON *q = peer_envelope(); cJSON_AddStringToObject(q, "sessionId", remote_session);
    cJSON_AddStringToObject(q, "partyId", mcd_js(claimed, "id")); set(q, "grantParty", claimed);
    mcd_response r = route_as("POST", PEER_ROOT "grants", NULL, q, "peer-user"); assert(r.status == 403); finish_internal(&r); cJSON_Delete(q);
    join_guest(true); bool own_grant = false; for (size_t i = 0; i < 64; ++i) if (eq(issued[i].host, "peer-user") && eq(issued[i].character, "hero-local") && !issued[i].retired) own_grant = true;
    assert(own_grant); clear_events(); char path[160]; snprintf(path, sizeof(path), PARTY_ROOT "%s/partymembers", pid());
    r = route_as("DELETE", path, "postPartyStatus=NEW_PARTY", NULL, ""); assert(r.status == 200); finish_internal(&r);
    bool retired = false; for (size_t i = 0; i < 64; ++i) if (eq(issued[i].host, "peer-user") && eq(issued[i].session, remote_session)) retired = issued[i].retired && issued[i].grace == 120;
    assert(retired && !bridge_healthy);
}
static void test_timers_and_metadata_presence(void)
{
    reset(); mcd_party_disconnected(); int64_t deadline = state.local_until; tick(deadline - 1, 0); assert(state.party); mcd_party_connected("PRIVATE"); tick(deadline + 1, 0); assert(state.party);
    mcd_party_disconnected(); tick(state.local_until, 0); assert(!state.party); mcd_party_connected("PRIVATE"); assert(state.party);
    clear_events(); cJSON *q = one_string("partyId", pid()); mcd_response r = route_as("POST", MATCH_ROOT, NULL, q, ""); assert(r.status == 200 && !event_count); finish_internal(&r); cJSON_Delete(q);
    char match[37]; snprintf(match, sizeof(match), "%s", state.match); state.connected = false; state.local_until = ms_now(CLOCK_MONOTONIC) + GRACE_MS; deadline = state.local_until;
    cJSON *skin = one_string("type", "SW.Skin"); cJSON_AddStringToObject(skin, "value", "updated"); cJSON_AddItemToArray(get(selection, "loadout"), skin); clear_events(); mcd_party_character_changed();
    assert(!state.connected && state.local_until == deadline && eq(match, state.match) && saw("MemberUpdated") && !saw("PartyCreated"));
    state.connected = true; state.local_until = 0; match_probe(); clear_events(); tick(state.match_until, 0); assert(saw("MatchMakingTimeout") && !state.match[0]);
    reset(); start_host(); deadline = state.start_until; clear_events(); tick(deadline, 0); assert(saw("Error") && !state.starting);
    reset(); mcd_response started = command(mcd_self.id, "start", "", NULL); pthread_mutex_lock(&mu); batch *b = reserve(); clear_session(b); pthread_mutex_unlock(&mu); release(b); finish_internal(&started); assert(!saw("ServerReady"));
}
static void test_running_session_kick(void)
{
    reset(); admit(0); start_host(); tick(state.start_until - 1, 7788);
    char id[MCD_ID_CAP], session[37];
    snprintf(id, sizeof(id), "%s", mcd_js(human(state.party, "peer-user"), "id"));
    snprintf(session, sizeof(session), "%s", state.game_id);
    unsigned cap = mapped("peer-user", "hero-peer", session), revoked = (unsigned)revocations;
    clear_events();
    mcd_response r = command(mcd_self.id, "kick", id, NULL);
    assert(r.status == 200 && (unsigned)revocations > revoked && !event_count);
    finish_internal(&r);
    assert(remote_kicked == 1 && mapped("peer-user", "hero-peer", session) == cap && saw("PlayerKicked"));
    reset(); join_guest(true); clear_events();
    int opens = client_opens;
    inject_event("SelfKicked", true);
    assert(authoritative() && !has_session() && saw("SelfKicked") && saw("PartyCreated") && client_opens == opens && !bridge_healthy);
}

static void host_leaves(void)
{
    cJSON *p = copy(state.party); remove_console(p, "peer-user");
    set(p, "ownerId", cJSON_CreateString(mcd_self.id)); cJSON_DeleteItemFromObjectCaseSensitive(p, "gameSession");
    cJSON_SetNumberValue(get(p, "version"), version(p) + 1);
    cJSON *q = peer_envelope(); cJSON_AddStringToObject(q, "topic", "Party"); cJSON_AddStringToObject(q, "event", "PlayerLeave");
    cJSON_AddBoolToObject(q, "handoff", true); set(q, "body", wrap_party(p, NULL)); cJSON_Delete(p); clear_events();
    mcd_response r = route_as("POST", PEER_ROOT "event", NULL, q, "peer-user"); assert(r.status == 200); finish_internal(&r); cJSON_Delete(q);
    assert(authoritative() && !has_session() && saw("PlayerLeave") && !saw("PartyCreated"));
}
static void test_host_leaves_mission(void)
{
    /* No final save: return at the limit, once. */
    reset(); join_guest(true); host_leaves(); int64_t limit = state.return_until;
    tick(limit - 1, 0); assert(!saw("PartyCreated"));
    tick(limit, 0); assert(saw("PartyCreated") && count_members(state.party) == 1);
    clear_events(); tick(limit + RETURN_MS, 0); assert(!saw("PartyCreated"));
    /* Each save restarts the quiet time, never past the limit. */
    reset(); join_guest(true); host_leaves(); mcd_party_hero_returned();
    int64_t settled = state.return_at; assert(settled < state.return_until);
    tick(settled - 1, 0); assert(!saw("PartyCreated")); tick(settled, 0); assert(saw("PartyCreated"));
    reset(); join_guest(true); host_leaves(); state.return_until = state.return_at = ms_now(CLOCK_MONOTONIC) + 10;
    mcd_party_hero_returned(); assert(state.return_at == state.return_until);
    /* The save came just before the news: a short wait. Long before it: the full one. */
    reset(); join_guest(true); mcd_party_hero_returned(); host_leaves(); assert(state.return_until - state.return_at == RETURN_MS - RETURN_SAVED_MS);
    tick(state.return_at - 1, 0); assert(!saw("PartyCreated")); mcd_party_hero_returned(); tick(state.return_at, 0); assert(saw("PartyCreated"));
    reset(); join_guest(true); mcd_party_hero_returned(); state.saved_at -= RETURN_SAVED_MS + 1; host_leaves(); assert(state.return_at == state.return_until);
    /* A periodic save, or a host leaving from camp, sends nobody anywhere. */
    reset(); join_guest(true); mcd_party_hero_returned(); assert(!state.return_at);
    reset(); join_guest(false); host_leaves(); assert(!state.return_at);
    /* Starting an own mission first wins. */
    reset(); join_guest(true); host_leaves(); limit = state.return_until;
    mcd_response r = command(mcd_self.id, "start", "", NULL); assert(r.status == 200); finish_internal(&r);
    clear_events(); state.start_until = 0; tick(limit, 0); assert(!saw("PartyCreated") && !state.return_at);
    /* So does leaving. */
    reset(); join_guest(true); host_leaves(); char path[160]; snprintf(path, sizeof(path), PARTY_ROOT "%s/partymembers", pid());
    r = route_as("DELETE", path, "postPartyStatus=NEW_PARTY", NULL, ""); assert(r.status == 200); finish_internal(&r); assert(!state.return_at);
    reset(); join_guest(true); host_leaves(); limit = state.return_until; snprintf(path, sizeof(path), PARTY_ROOT "%s/partymembers", pid());
    r = route_as("DELETE", path, "postPartyStatus=NO_PARTY", NULL, ""); assert(r.status == 200 && !state.party); finish_internal(&r);
    clear_events(); tick(limit, 0); assert(!saw("PartyCreated"));
}
static void test_join_running_mission(void)
{
    /* First join, rejoin while late saves are still accepted, rejoin after that. */
    reset(); start_host(); tick(state.start_until - 1, 7788); assert(has_session());
    admit(0); assert(mapped("peer-user", "hero-peer", state.game_id));
    for (int late = 0; late < 2; ++late) {
        mcd_response r = command("peer-user", "leave", "", NULL); assert(r.status == 200); finish_internal(&r);
        assert(count_members(state.party) == 1);
        if (late) { tick(ms_now(CLOCK_MONOTONIC) + LOGOUT_MS + 1, 7788); assert(!mapped("peer-user", "hero-peer", state.game_id)); }
        admit(0); assert(count_members(state.party) == 2 && grants_current_locked("peer-user", state.game_id));
    }
    /* A refused join leaves nobody behind. */
    mcd_response r = command("peer-user", "leave", "", NULL); finish_internal(&r); clear_events();
    grant_failure = true; cJSON *q = join_request(0); r = route_as("POST", PEER_ROOT "join", NULL, q, "peer-user");
    assert(r.status == 503); finish_internal(&r); cJSON_Delete(q); grant_failure = false;
    assert(count_members(state.party) == 1 && !human(state.party, "peer-user") && saw("PlayerLeave"));
    admit(0); assert(count_members(state.party) == 2);
}
static int shown_wait(void)
{
    for (size_t i = event_count; i--;) if (eq(events[i].event, "ServerRequested")) return get(events[i].body, "avgWaitTimeSeconds")->valueint;
    return -1;
}
static void test_wait_estimate(void)
{
    reset(); start_host(); assert(shown_wait() == TYPICAL_START_MS / 1000);
    /* Two starts of 4 and 7 seconds average to 5.5, shown as 6. */
    state.start_total = state.start_count = 0;
    for (int seconds = 4; seconds <= 7; seconds += 3) {
        state.start_at = ms_now(CLOCK_MONOTONIC) - seconds * 1000; batch *b; pthread_mutex_lock(&mu); b = reserve(); ready_party(b, 7788); pthread_mutex_unlock(&mu); release(b);
    }
    pthread_mutex_lock(&mu); batch *end = reserve(); clear_session(end); pthread_mutex_unlock(&mu); release(end);
    clear_events(); start_host(); assert(shown_wait() == 6);
    /* A guest shows the host's value; a nonsense value is replaced. */
    const double sent[] = {9, -5, 1e9}; const int expected[] = {9, TYPICAL_START_MS / 1000, TYPICAL_START_MS / 1000};
    for (size_t i = 0; i < 3; ++i) {
        reset(); join_guest(false); clear_events(); cJSON *q = peer_envelope(), *body = one_string("partyId", pid());
        cJSON_AddNumberToObject(body, "avgWaitTimeSeconds", sent[i]); cJSON_AddStringToObject(q, "topic", "GameServer"); cJSON_AddStringToObject(q, "event", "ServerRequested");
        cJSON_AddStringToObject(q, "sessionId", remote_session); cJSON *p = copy(state.party); set(q, "grantParty", p); set(q, "body", body);
        mcd_response r = route_as("POST", PEER_ROOT "event", NULL, q, "peer-user"); assert(r.status == 200); finish_internal(&r); cJSON_Delete(q);
        assert(shown_wait() == expected[i]);
    }
}
static void test_entropy_failure(void)
{
    reset(); rng_call = 0; rng_fail_at = 1; mcd_response r = command(mcd_self.id, "start", "", NULL); assert(r.status == 500 && !state.starting && !state.game_id[0]); finish_internal(&r); assert(!saw("ServerReady"));
    reset(); cJSON *q = one_string("partyId", pid()); rng_call = 0; rng_fail_at = 1; r = route_as("POST", MATCH_ROOT, NULL, q, ""); assert(r.status == 500 && !state.match[0]); finish_internal(&r); assert(!saw("MatchMakingStarted")); cJSON_Delete(q);
    reset(); char path[160]; snprintf(path, sizeof(path), PARTY_ROOT "%s/partymembers", pid());
    rng_call = 0; rng_fail_at = 3;
    r = route_as("DELETE", path, "postPartyStatus=NEW_PARTY", NULL, "");
    assert(r.status == 500 && !state.party); finish_internal(&r); assert(saw("Error") && !saw("PartyCreated"));
    reset(); snprintf(path, sizeof(path), PARTY_ROOT "%s/guests", pid());
    q = cJSON_CreateObject(); cJSON *list = cJSON_AddArrayToObject(q, "guestPartyMembers");
    cJSON *g = one_string("hostId", mcd_js(human(state.party, mcd_self.id), "id"));
    cJSON_AddStringToObject(g, "name", "Couch"); cJSON_AddStringToObject(g, "characterId", "couch-entropy");
    cJSON_AddStringToObject(g, "platformUserId", "1"); cJSON_AddItemToArray(list, g);
    rng_call = 0; rng_fail_at = 1; r = route_as("POST", path, NULL, q, "");
    assert(r.status == 500 && count_members(state.party) == 1); finish_internal(&r); assert(!saw("GuestAdded")); cJSON_Delete(q);
}
static void test_retired_session_capacity_and_refresh(void)
{
    reset(); admit(2); start_host(); char old[37]; snprintf(old, sizeof(old), "%s", state.game_id);
    tick(state.start_until - 1, 7788);
    mcd_response r = command("peer-user", "leave", "", NULL); finish_internal(&r);
    int64_t expiry = 0;
    for (size_t i = 0; i < BINDING_MAX; ++i) if (state.bindings[i].until > expiry) expiry = state.bindings[i].until;
    pthread_mutex_lock(&mu); batch *end = reserve(); clear_session(end); pthread_mutex_unlock(&mu); release(end);
    clear_events(); admit(2); start_host(); char fresh[37]; snprintf(fresh, sizeof(fresh), "%s", state.game_id);
    assert(!eq(old, fresh) && mapped("peer-user", "hero-peer", old) && mapped("peer-user", "hero-peer", fresh));
    tick(state.start_until - 1, 7788);
    unsigned current = mapped("peer-user", "hero-peer", fresh);
    tick(expiry, 7788);
    assert(!mapped("peer-user", "hero-peer", old) && mapped("peer-user", "hero-peer", fresh) == current);
    assert(mcd_party_refresh_character_grants("third-user", fresh) == -1);
    assert(mcd_party_refresh_character_grants("peer-user", "wrong-session") == -1);
    assert(mcd_party_refresh_character_grants("peer-user", fresh) == 0);
    unsigned before = replacements;
    nested_grant_refresh = true;
    assert(mcd_party_refresh_character_grants("peer-user", fresh) == -1 && replacements == before + 1);
    invalidate_during_grants = true; before = replacements;
    assert(mcd_party_refresh_character_grants("peer-user", fresh) == -1 && replacements == before && !has_session());
}

static void test_initial_visibility_is_not_a_room_update(void)
{
    reset();
    mcd_party_connected("PUBLIC"); /* "Anyone can join" does not open a party to strangers */
    assert(eq(mcd_js(state.party, "type"), "PRIVATE") && saw("PartyCreated"));
    char id[MCD_ID_CAP]; snprintf(id, sizeof(id), "%s", pid());
    clear_events();
    mcd_party_connected("FRIENDS");
    assert(eq(pid(), id) && eq(mcd_js(state.party, "type"), "PRIVATE"));
    /* Nor does choosing it later. In a mission nobody is offered this game; one that was found stays open. */
    mcd_match_entry e; int players; const char *doing; bool open = true;
    reset(); strcpy(mcd_cfg.tracker, "test"); mcd_response c = command(mcd_self.id, "type", "", one_string("newPartyType", "FRIENDS")); finish_internal(&c);
    c = command(mcd_self.id, "type", "", one_string("newPartyType", "PUBLIC")); assert(c.status == 200 && eq(mcd_js(state.party, "type"), "PRIVATE")); finish_internal(&c);
    clear_events(); start_host(); tick(state.start_until - 1, 7788);
    assert(has_session() && !mcd_party_match(&e) && mcd_party_status(&players, &doing, &open) && !open && eq(doing, "mission"));
    set(state.party, "type", cJSON_CreateString("PUBLIC"));
    c = command(mcd_self.id, "type", "", one_string("newPartyType", "PUBLIC")); assert(eq(mcd_js(state.party, "type"), "PUBLIC") && mcd_party_match(&e)); finish_internal(&c);
    mcd_cfg.tracker[0] = 0; reset();
    mcd_response r = command(mcd_self.id, "type", "", one_string("newPartyType", "FRIENDS"));
    assert(r.status == 200); finish_internal(&r); clear_events();
    mcd_party_connected("PUBLIC");
    assert(eq(mcd_js(state.party, "type"), "FRIENDS"));
    reset();
    join_guest(false); clear_events();
    snprintf(id, sizeof(id), "%s", pid());
    mcd_party_connected("PUBLIC");
    assert(eq(pid(), id) && !authoritative() && eq(mcd_js(state.party, "type"), "PRIVATE") && !saw("PartyCreated"));
}

static mcd_response admit_as(const char *user, const char *character)
{
    cJSON *q = one_string("userId", user); cJSON_AddStringToObject(q, "code", mcd_js(state.party, "code"));
    cJSON *h = hero(character); cJSON_AddItemToArray(cJSON_AddArrayToObject(q, "partyMembers"), make_member(user, user, h)); cJSON_Delete(h);
    mcd_response r = route_as("POST", PEER_ROOT "join", NULL, q, user); cJSON_Delete(q); return r;
}
static int got(const char *user, const char *event)
{
    for (size_t i = sent_count; i--;) if (eq(sent[i].user, user) && eq(sent[i].event, event)) return sent[i].members;
    return -1;
}
static void full_group(bool running)
{
    reset(); if (running) { start_host(); tick(state.start_until - 1, 7788); }
    static const char *users[] = {"peer-user", "third-user", "fourth-user"}, *heroes[] = {"hero-peer", "hero-third", "hero-fourth"};
    for (int i = 0; i < 3; ++i) { mcd_response r = admit_as(users[i], heroes[i]); assert(r.status == 200); finish_internal(&r); }
    assert(count_members(state.party) == 4 && got("peer-user", "PlayerJoined") == 4 && got("third-user", "PlayerJoined") == 4 && got("fourth-user", "PlayerJoined") < 0);
    sent_count = 0; clear_events();
}
static const char *member_id(const char *user) { return mcd_js(human(state.party, user), "id"); }
static void test_four_consoles(void)
{
    full_group(false); mcd_response r = admit_as("fifth-user", "hero-fifth"); assert(r.status == 403); finish_internal(&r);
    /* Everybody gives its own hero to the host and gets its own way into the game. */
    start_host(); assert(grant_requests == 3 && mapped("peer-user", "hero-peer", state.game_id) && mapped("third-user", "hero-third", state.game_id) && mapped("fourth-user", "hero-fourth", state.game_id));
    tick(state.start_until - 1, 7788); assert(remote_ready == 3 && got("third-user", "ServerReady") == 4);
    /* One goes, two stay in the running game. */
    sent_count = 0; r = command("third-user", "leave", "", NULL); assert(r.status == 200); finish_internal(&r);
    assert(has_session() && count_members(state.party) == 3 && got("peer-user", "PlayerLeave") == 3 && got("fourth-user", "PlayerLeave") == 3 && got("third-user", "PlayerLeave") < 0);
    /* It comes back while the others play. */
    sent_count = 0; r = admit_as("third-user", "hero-third"); assert(r.status == 200); finish_internal(&r); assert(got("peer-user", "PlayerJoined") == 4 && has_session());
    /* A kick reaches the kicked one and the others. */
    sent_count = 0; r = command(mcd_self.id, "kick", member_id("peer-user"), NULL); assert(r.status == 200); finish_internal(&r);
    assert(got("peer-user", "SelfKicked") == 3 && got("peer-user", "PlayerKicked") < 0 && got("fourth-user", "PlayerKicked") == 3 && has_session());
    /* One falls silent: only that one is removed, after the grace time. */
    sent_count = 0; peer_online = false; state.remotes[remote_slot("fourth-user")].ping_at = 0;
    for (size_t i = 0; i < 3; ++i) if (eq(mcd_js(next_remote(NULL), "userId"), "fourth-user") == (i == 0)) { probe_peer(i); break; }
    peer_online = true; int64_t until = 0; for (size_t i = 0; i < MCD_PEERS_MAX; ++i) if (state.remotes[i].until > until) until = state.remotes[i].until;
    assert(until); int before = count_members(state.party); tick(until - 1, 7788); assert(count_members(state.party) == before);
    tick(until, 7788); assert(count_members(state.party) == before - 1 && has_session());
    /* A guest that cannot take part does not stop the start of the others. */
    full_group(false); failing = "third-user"; start_host(); tick(state.start_until - 1, 7788);
    assert(has_session() && remote_ready == 2 && !human(state.party, "third-user") && got("third-user", "SelfKicked") == 3 && !saw("Error"));
    /* A fault of our own game ends the start, but nobody loses the party. */
    full_group(false); start_host(); host_fault = true; tick(state.start_until - 1, 7788);
    assert(!has_session() && saw("Error") && count_members(state.party) == 4);
    /* A fourth other console has no place in a running game; a known one comes back. */
    full_group(true); r = command("fourth-user", "leave", "", NULL); finish_internal(&r); clear_events(); sent_count = 0;
    strcpy(mcd_cfg.peers[2].id, "fifth-user"); r = admit_as("fifth-user", "hero-fifth"); strcpy(mcd_cfg.peers[2].id, "fourth-user");
    assert(r.status == 403 && strstr((char *)r.body, "already had a place") && count_members(state.party) == 3 && !saw("PlayerJoined") && !sent_count); finish_internal(&r);
    r = admit_as("fourth-user", "hero-fourth"); assert(r.status == 200); finish_internal(&r);
    /* Nobody waits for party news to a silent console. */
    full_group(false); set(human(state.party, "peer-user"), "status", cJSON_CreateString("DISCONNECTED"));
    r = command("third-user", "leave", "", NULL); finish_internal(&r); assert(got("fourth-user", "PlayerLeave") == 3 && got("peer-user", "PlayerLeave") < 0);
    /* The leader cannot change yet; when the host leaves, one console takes over and the others are told. */
    full_group(true); r = command(mcd_self.id, "owner", member_id("peer-user"), NULL); assert(r.status == 409); finish_internal(&r);
    sent_count = 0; r = command(mcd_self.id, "leave", "", NULL); assert(r.status == 200); finish_internal(&r);
    assert(count_members(state.party) == 1 && got("peer-user", "PlayerLeave") == 1 && got("third-user", "SelfKicked") > 0 && got("fourth-user", "SelfKicked") > 0 && eq(sent[0].user, "peer-user"));
    /* As a guest we accept a party with other guests, and never two entries of one console. */
    reset(); join_guest(false); cJSON *p = copy(state.party), *h = hero("hero-third"); add_member(p, make_member("third-user", "Third", h)); cJSON_Delete(h);
    assert(party_valid(p, "peer-user", true)); h = hero("hero-x"); add_member(p, make_member("third-user", "Third", h)); cJSON_Delete(h); assert(!party_valid(p, "peer-user", true)); cJSON_Delete(p);
    /* The host leaves the mission and another guest takes over: our game also waits for the final save. */
    reset(); join_guest(true); p = copy(state.party); char mine[MCD_ID_CAP]; snprintf(mine, sizeof(mine), "%s", member_id(mcd_self.id));
    remove_console(p, "peer-user"); remove_console(p, mcd_self.id); h = hero("hero-third"); add_member(p, make_member("third-user", "Third", h)); cJSON_Delete(h);
    set(p, "ownerId", cJSON_CreateString("third-user")); cJSON_DeleteItemFromObjectCaseSensitive(p, "gameSession"); cJSON_SetNumberValue(get(p, "version"), version(p) + 1);
    cJSON *q = peer_envelope(), *ids = id_array(mine); cJSON_AddStringToObject(q, "topic", "Party"); cJSON_AddStringToObject(q, "event", "SelfKicked"); set(q, "body", wrap_party(p, ids));
    cJSON_Delete(ids); cJSON_Delete(p); clear_events(); r = route_as("POST", PEER_ROOT "event", NULL, q, "peer-user"); assert(r.status == 200); finish_internal(&r); cJSON_Delete(q);
    assert(!event_count && authoritative() && count_members(state.party) == 1 && state.return_at);
    mcd_party_hero_returned(); int64_t settled = state.return_at; tick(settled - 1, 0); assert(!event_count); tick(settled, 0); assert(saw("PartyCreated") && !state.return_at);
}
/* We are a guest next to third-user; heir is who the host chose. */
static void guest_of_three(const char *heir, bool running)
{
    reset(); strcpy(mcd_cfg.tracker, "test"); join_guest(running);
    cJSON *h = hero("hero-third"); add_member(state.party, make_member("third-user", "Third", h)); cJSON_Delete(h);
    snprintf(state.heir, MCD_ID_CAP, "%s", heir); if (eq(heir, mcd_self.id)) memset(state.code_owner, 'e', 64);
    clear_events();
}
static void host_silent(void)
{
    state.remotes[remote_slot("peer-user")].until = 1000; tick(1000, 0);
}
static void test_takeover(void)
{
    /* The host prefers a console that can be reached, and only that one gets the code. */
    full_group(false); strcpy(mcd_cfg.tracker, "test"); cJSON *q = one_string("userId", "third-user"); cJSON_AddStringToObject(q, "partyId", pid()); cJSON_AddBoolToObject(q, "reachable", true);
    mcd_response r = route_as("POST", PEER_ROOT "ping", NULL, q, "third-user"); cJSON *o = response_json(&r);
    assert(eq(mcd_js(o, "heir"), "third-user") && strlen(mcd_js(o, "codeOwner")) == 64); cJSON_Delete(o); finish_internal(&r);
    set(q, "userId", cJSON_CreateString("peer-user")); set(q, "reachable", cJSON_CreateFalse());
    r = route_as("POST", PEER_ROOT "ping", NULL, q, "peer-user"); o = response_json(&r); assert(eq(mcd_js(o, "heir"), "third-user") && !get(o, "codeOwner")); cJSON_Delete(o); finish_internal(&r); cJSON_Delete(q);
    /* It leaves: everybody stays in the party, and the new host hears of it first. */
    sent_count = 0; r = command(mcd_self.id, "leave", "", NULL); finish_internal(&r);
    assert(sent_count == 3 && eq(sent[0].user, "third-user") && got("peer-user", "PlayerLeave") == 3 && got("fourth-user", "PlayerLeave") == 3 && got("third-user", "PlayerLeave") == 3);
    /* The host falls silent in a mission and we take over. */
    guest_of_three(mcd_self.id, true); char id[MCD_ID_CAP]; snprintf(id, sizeof(id), "%s", pid()); int64_t old = version(state.party); host_silent();
    assert(authoritative() && eq(id, pid()) && !human(state.party, "peer-user") && human(state.party, "third-user") && !has_session() && version(state.party) > old + 9);
    assert(saw("PlayerLeave") && saw("PartyCreated") && strlen(taken_owner) == 64 && state.meeting);
    /* Nobody finds us: the old host may have its code back, our game is left in peace. */
    assert(!together()); r = command(mcd_self.id, "start", "", NULL); assert(r.status == 409 && count_members(state.party) == 2); finish_internal(&r);
    clear_events(); tick(state.remotes[remote_slot("third-user")].until, 0); tick(1, 0); assert(count_members(state.party) == 1 && !together() && !taken_owner[0] && taken_code[0] && !saw("PartyCreated"));
    /* Only its own ping shows that a guest found us; then the game can start. */
    guest_of_three(mcd_self.id, true); host_silent(); q = one_string("userId", "third-user"); cJSON_AddStringToObject(q, "partyId", pid());
    r = route_as("POST", PEER_ROOT "ping", NULL, q, "third-user"); assert(r.status == 200 && together()); finish_internal(&r); cJSON_Delete(q);
    clear_events(); start_host(); assert(mapped("third-user", "hero-third", state.game_id));
    /* The right to the code changes when the console that had it is removed. */
    full_group(false); strcpy(state.heir, "third-user"); renewals = 0; r = command(mcd_self.id, "kick", member_id("third-user"), NULL); finish_internal(&r); assert(renewals == 1 && !state.heir[0]);
    /* A console in the same role as ours does not count as the host. */
    guest_of_three("third-user", false); host_silent(); int64_t limit = state.meet_until; state.remotes[remote_slot("third-user")].ping_at = 0; cJSON_Delete(remote_party_state); remote_party_state = NULL;
    probe_peer(0); assert(state.meet_until == limit && state.remotes[remote_slot("third-user")].until == limit);
    /* Another guest takes over: same party, and alone only when it is never found. */
    guest_of_three("third-user", true); snprintf(id, sizeof(id), "%s", pid()); host_silent();
    assert(eq(state.coordinator, "third-user") && eq(id, pid()) && count_members(state.party) == 2 && state.meet_until && !taken_code[0]);
    clear_events(); tick(state.meet_until, 0); assert(authoritative() && count_members(state.party) == 1 && saw("PartyCreated"));
    /* The host says goodbye: wait for its last save even when the new host answers first. */
    guest_of_three("third-user", true); cJSON *p = copy(state.party); remove_console(p, "peer-user"); set(p, "ownerId", cJSON_CreateString("third-user"));
    cJSON_DeleteItemFromObjectCaseSensitive(p, "gameSession"); cJSON_SetNumberValue(get(p, "version"), version(p) + 1);
    q = peer_envelope(); cJSON_AddStringToObject(q, "topic", "Party"); cJSON_AddStringToObject(q, "event", "PlayerLeave"); set(q, "body", wrap_party(p, NULL));
    r = route_as("POST", PEER_ROOT "event", NULL, q, "peer-user"); assert(r.status == 200); finish_internal(&r); cJSON_Delete(q);
    assert(eq(state.coordinator, "third-user") && saw("PlayerLeave") && !saw("PartyCreated") && state.return_at);
    cJSON_SetNumberValue(get(p, "version"), version(p) + 1); pthread_mutex_lock(&mu); assert(adopt(p, "third-user", false)); pthread_mutex_unlock(&mu); cJSON_Delete(p);
    assert(state.return_at); tick(state.return_at, 0); assert(saw("PartyCreated") && count_members(state.party) == 2);
    /* Only two consoles: alone at once, as before. */
    reset(); strcpy(mcd_cfg.tracker, "test"); join_guest(true); snprintf(state.heir, MCD_ID_CAP, "%s", mcd_self.id); host_silent(); assert(count_members(state.party) == 1 && !taken_code[0] && saw("PartyCreated"));
}
static void test_event_and_ping_together(void)
{
    /* The slower of two that open the same game must not end the connection of the faster one. */
    reset(); join_guest(true); int opens = client_opens, ended = stops; cJSON *d = remote_descriptor(remote_session);
    pthread_mutex_lock(&mu); revoke("third-user"); overtake = true; bool opened = bridge_client_locked(d); pthread_mutex_unlock(&mu); cJSON_Delete(d);
    assert(!opened && !overtake && bridge_healthy && stops == ended && client_opens == opens && state.game_proxy > 0);
    /* Nor does an answer from before the start, which arrives while the link is opened. */
    reset(); join_guest(false); clear_events(); ping_party = copy(state.party); cJSON_SetNumberValue(get(ping_party, "version"), version(ping_party) + 2); set(ping_party, "gameSession", game_session("10.0.0.39", 7788));
    private_owner_request(ping_party, remote_session); late_news = true; ended = stops; probe_peer(0);
    assert(!late_news && saw("ServerReady") && bridge_healthy && stops == ended);
}
static void search(void)
{
    cJSON *q = one_string("partyId", pid()); mcd_response r = route_as("POST", MATCH_ROOT, NULL, q, ""); assert(r.status == 200); finish_internal(&r); cJSON_Delete(q);
    assert(state.match[0] && state.match_until);
}
static void test_public_games(void)
{
    mcd_match_entry e;
    /* Listed while searching, and not before. */
    int players; const char *doing; bool open;
    reset(); strcpy(mcd_cfg.tracker, "test"); assert(!mcd_party_match(&e));
    assert(mcd_party_status(&players, &doing, &open) && players == 1 && eq(doing, "camp") && !open); search();
    assert(mcd_party_status(&players, &doing, &open) && eq(doing, "searching") && open);
    assert(mcd_party_match(&e) && e.searching && !e.playing && e.alone && e.players == 1 && e.free == 3);
    /* Nobody comes: an own public game, which then is listed as such. */
    clear_events(); tick(state.match_until, 0); assert(saw("MatchMakingPartyCreated") && saw("ServerRequested") && saw("ServerReady") && !saw("MatchMakingTimeout") && !state.match[0]);
    tick(state.start_until - 1, 7788); assert(has_session() && mcd_party_match(&e) && !e.searching && e.playing && e.free == 3);
    assert(mcd_party_status(&players, &doing, &open) && players == 1 && eq(doing, "mission") && open);
    /* A stranger joins the running game; to its player that is a normal join, not the end of a search. */
    clear_events(); cJSON *q = join_request(0); cJSON_AddBoolToObject(q, "matchmaking", true); mcd_response r = route_as("POST", PEER_ROOT "join", NULL, q, "peer-user"); assert(r.status == 200); finish_internal(&r); cJSON_Delete(q);
    assert(saw("PlayerJoined") && !saw("MatchMakingPartyCreated") && has_session() && mcd_party_match(&e) && !e.alone && e.free == 2);
    /* A private game, and one without a place left, is not listed. */
    set(state.party, "type", cJSON_CreateString("PRIVATE")); assert(!mcd_party_match(&e)); set(state.party, "type", cJSON_CreateString("PUBLIC"));
    seat("a", true); seat("b", true); seat("c", true); assert(!mcd_party_match(&e));
    /* A search without a server ends as before. */
    reset(); search(); clear_events(); tick(state.match_until, 0); assert(saw("MatchMakingTimeout") && !state.starting && eq(mcd_js(state.party, "type"), "PRIVATE"));
    /* The joining side: a suggested console, and one that does not answer. */
    reset(); strcpy(mcd_cfg.tracker, "test"); search(); assert(!mcd_party_match_join("peer-user", state.match_at) && state.match[0] && !state.join_host[0]);
}
static mcd_response knock(const char *user, bool matching)
{
    cJSON *q = one_string("userId", user); cJSON_AddStringToObject(q, "partyId", pid()); if (matching) cJSON_AddBoolToObject(q, "matchmaking", true);
    cJSON *h = hero("hero-peer"); cJSON_AddItemToArray(cJSON_AddArrayToObject(q, "partyMembers"), make_member(user, user, h)); cJSON_Delete(h);
    mcd_response r = route_as("POST", PEER_ROOT "join", NULL, q, user); cJSON_Delete(q); return r;
}
static int may_match(const char *user)
{
    cJSON *q = one_string("userId", user); mcd_response r = route_as("POST", PEER_ROOT "match", NULL, q, user); int s = r.status; finish_internal(&r); cJSON_Delete(q); return s;
}
static void test_strangers(void)
{
    char code[16]; mcd_response r;
    /* A stranger gets into a public game and nothing else. */
    reset(); strcpy(mcd_cfg.tracker, "test"); mcd_cfg.peers[0].stranger = true;
    r = knock("peer-user", false); assert(r.status == 403); finish_internal(&r); r = knock("peer-user", true); assert(r.status == 409 && may_match("peer-user") == 404); finish_internal(&r);
    search(); tick(state.match_until, 0); tick(state.start_until - 1, 7788); assert(has_session() && eq(mcd_js(state.party, "type"), "PUBLIC"));
    assert(may_match("peer-user") == 200); r = knock("peer-user", false); assert(r.status == 403); finish_internal(&r); r = knock("peer-user", true); assert(r.status == 200); finish_internal(&r);
    /* It cannot end the running game. */
    r = command("peer-user", "cancel-start", "", NULL); assert(r.status == 403 && has_session()); finish_internal(&r);
    /* Kicked means out: a new code, which it is not told, and no way back. */
    snprintf(code, sizeof(code), "%s", mcd_js(state.party, "code")); r = command(mcd_self.id, "kick", member_id("peer-user"), NULL); assert(r.status == 200); finish_internal(&r);
    assert(!eq(code, mcd_js(state.party, "code")) && may_match("peer-user") == 404); r = knock("peer-user", true); assert(r.status == 403); finish_internal(&r);
    /* Not even with the new code. */
    cJSON *q = join_request(0); cJSON_AddBoolToObject(q, "matchmaking", true); r = route_as("POST", PEER_ROOT "join", NULL, q, "peer-user"); assert(r.status == 403); finish_internal(&r); cJSON_Delete(q);
    /* After the game the party is the player's own again, with another code. */
    snprintf(code, sizeof(code), "%s", mcd_js(state.party, "code")); for (int i = 0; i < 3; ++i) tick(1, 0);
    assert(!has_session() && eq(mcd_js(state.party, "type"), "PRIVATE") && !eq(code, mcd_js(state.party, "code")));
    /* A party the player made public stays public. */
    reset(); strcpy(mcd_cfg.tracker, "test"); set(state.party, "type", cJSON_CreateString("PUBLIC")); start_host(); tick(state.start_until - 1, 7788); for (int i = 0; i < 3; ++i) tick(1, 0);
    assert(!has_session() && eq(mcd_js(state.party, "type"), "PUBLIC"));
    /* With a guest in the party we do not leave for somebody else. */
    reset(); admit(0); search(); assert(!mcd_party_match_join("third-user", 0) && authoritative() && count_members(state.party) == 2);
    /* A join that is under way when the search ends gets some more time. */
    reset(); strcpy(mcd_cfg.tracker, "test"); search(); state.moving = true; clear_events(); tick(state.match_until, 0); assert(state.match[0] && !event_count);
    tick(state.match_until + MATCH_LAST_MS, 0); assert(saw("MatchMakingTimeout")); state.moving = false;
}
static void test_host_that_connects_to_us(void)
{
    /* Its pair has no address, and the address in its game session is of no use to us. */
    reset(); mcd_cfg.peers[0].guest = true; strcpy(mcd_cfg.peers[0].url, "https://guest/peer-user");
    join_guest(true); assert(saw("ServerReady") && client_opens == 1 && state.game_proxy > 0);
    reset(); mcd_cfg.peers[0].guest = true; strcpy(mcd_cfg.peers[0].url, "https://guest/peer-user"); join_guest(false); clear_events();
    ping_party = copy(state.party); cJSON_SetNumberValue(get(ping_party, "version"), version(ping_party) + 2); set(ping_party, "gameSession", game_session("172.20.10.2", 7788));
    private_owner_request(ping_party, remote_session); probe_peer(0); assert(saw("ServerReady") && state.game_proxy > 0);
}
static void found_by(const char *user)
{
    cJSON *q = one_string("userId", user); cJSON_AddStringToObject(q, "partyId", pid()); mcd_response r = route_as("POST", PEER_ROOT "ping", NULL, q, user);
    assert(r.status == 200); finish_internal(&r); cJSON_Delete(q); set(human(state.party, user), "status", cJSON_CreateString("CONNECTED"));
}
static void test_group_carries_on(void)
{
    /* The host falls silent in a mission; we lead now. The next mission waits for the others and for camp. */
    guest_of_three(mcd_self.id, true); host_silent(); int64_t camp = state.carry_at; assert(state.carry_on && authoritative());
    clear_events(); tick(camp, 0); assert(!state.starting && !saw("ServerRequested"));
    found_by("third-user"); tick(camp - 1, 0); assert(!state.starting);
    tick(camp, 0); assert(state.starting && !state.carry_on && saw("ServerRequested") && saw("ServerReady") && mapped("third-user", "hero-third", state.game_id));
    /* The player starts it first: only one start. */
    guest_of_three(mcd_self.id, true); host_silent(); found_by("third-user"); mcd_response r = command(mcd_self.id, "start", "", NULL); assert(r.status == 200); finish_internal(&r);
    clear_events(); tick(state.carry_at, 0); assert(!saw("ServerRequested") && !state.carry_on);
    /* Nobody comes: alone in camp, nothing starts. */
    guest_of_three(mcd_self.id, true); host_silent(); clear_events(); tick(state.remotes[remote_slot("third-user")].until, 0); tick(ms_now(CLOCK_MONOTONIC) + 200000, 0);
    assert(!state.starting && !state.carry_on && !saw("ServerRequested"));
    /* No mission was running, or another console leads: nothing starts here. */
    guest_of_three(mcd_self.id, false); host_silent(); assert(!state.carry_on);
    guest_of_three("third-user", true); host_silent(); assert(!state.carry_on);
    /* The host says goodbye: first the last save and camp, then the next mission. */
    guest_of_three(mcd_self.id, true); cJSON *p = copy(state.party); remove_console(p, "peer-user"); set(p, "ownerId", cJSON_CreateString(mcd_self.id));
    cJSON_DeleteItemFromObjectCaseSensitive(p, "gameSession"); cJSON_SetNumberValue(get(p, "version"), version(p) + 1);
    cJSON *q = peer_envelope(); cJSON_AddStringToObject(q, "topic", "Party"); cJSON_AddStringToObject(q, "event", "PlayerLeave"); cJSON_AddBoolToObject(q, "handoff", true); set(q, "body", wrap_party(p, NULL)); cJSON_Delete(p);
    r = route_as("POST", PEER_ROOT "event", NULL, q, "peer-user"); assert(r.status == 200); finish_internal(&r); cJSON_Delete(q);
    assert(authoritative() && state.carry_on && state.return_at); found_by("third-user"); int64_t back = state.return_at;
    clear_events(); tick(back, 0); assert(saw("PartyCreated") && !saw("ServerRequested")); tick(back + CARRY_ON_MS - 1, 0); assert(!saw("ServerRequested"));
    tick(back + CARRY_ON_MS, 0); assert(saw("ServerRequested") && state.starting);
    /* A group of two: the other one is alone and stays in camp. Only the console that leads reports. */
    int players; const char *doing; bool open;
    reset(); join_guest(true); assert(!mcd_party_status(&players, &doing, &open)); host_leaves(); tick(state.return_at, 0); tick(ms_now(CLOCK_MONOTONIC) + 200000, 0); assert(!state.starting);
}
static void nest(cJSON *o, int depth) { for (; depth; --depth) o = cJSON_AddObjectToObject(o, "a"); }
static size_t party_size(void) { char *text = cJSON_PrintUnformatted(state.party); size_t n = strlen(text); free(text); return n; }
static mcd_response send_event(const char *topic, const char *event, cJSON *body)
{
    cJSON *q = peer_envelope(); cJSON_AddStringToObject(q, "topic", topic); cJSON_AddStringToObject(q, "event", event); cJSON_AddItemToObject(q, "body", body);
    if (get(get(body, "party"), "gameSession")) set(q, "gameBridge", remote_descriptor(remote_session));
    mcd_response r = route_as("POST", PEER_ROOT "event", NULL, q, "peer-user"); cJSON_Delete(q); return r;
}
static void test_peer_json_is_rebuilt(void)
{
    /* A hero with a deep unknown object, twice: comparing two of them would never end. */
    reset(); admit(0); mcd_response r;
    for (int i = 0; i < 2; ++i) {
        cJSON *q = peer_envelope(), *h = hero("hero-peer"); nest(cJSON_AddObjectToObject(h, "z"), 60); cJSON_AddBoolToObject(h, "connected", true);
        cJSON_AddStringToObject(q, "partyId", pid()); cJSON_AddStringToObject(q, "action", "character"); set(q, "data", h);
        r = route_as("POST", PEER_ROOT "command", NULL, q, "peer-user"); assert(r.status == 200); finish_internal(&r); cJSON_Delete(q);
        assert(cJSON_GetArraySize(get(human(state.party, "peer-user"), "characterData")) == 2);
    }
    /* A known field of the wrong type: the games could not read the party any more. */
    reset(); cJSON *q = join_request(0), *root = get(q, "partyMembers")->child; set(root, "profileId", cJSON_CreateNumber(7));
    r = route_as("POST", PEER_ROOT "join", NULL, q, "peer-user"); assert(r.status == 400 && count_members(state.party) == 1); finish_internal(&r); cJSON_Delete(q);
    /* A megabyte of unknown fields, also below the known ones, goes nowhere. */
    q = join_request(0); root = get(q, "partyMembers")->child; set(root, "x", junk(1 << 20)); set(get(root, "profileNames"), "x", junk(1 << 20)); cJSON_AddStringToObject(root, "ProfileId", "other");
    r = route_as("POST", PEER_ROOT "join", NULL, q, "peer-user"); assert(r.status == 200 && r.body_len < 2048 && party_size() < 2048); finish_internal(&r); cJSON_Delete(q);
    /* Nor does a hero so large that the others could not take the party. */
    cJSON *large = hero("hero-peer"); for (int i = 0; i < 16; ++i) { cJSON *s = one_string("type", "SW.Skin"); set(s, "value", junk(1000)); cJSON_AddItemToArray(get(large, "loadout"), s); }
    r = command("peer-user", "character", "", large); assert(r.status == 409 && party_size() < 2048); finish_internal(&r);
    /* As a guest: a second game session under another spelling does not reach our game. */
    reset(); join_guest(true); clear_events(); cJSON *p = copy(state.party); cJSON_SetNumberValue(get(p, "version"), version(p) + 1);
    cJSON_AddItemToObject(p, "GameSession", game_session("203.0.113.9", 7777)); cJSON_AddItemToObject(p, "gameSession", game_session("203.0.113.9", 7777));
    r = send_event("Party", "MemberUpdated", wrap_party(p, NULL)); cJSON_Delete(p); assert(r.status == 200); finish_internal(&r);
    p = get(events[event_count - 1].body, "party"); char *text = cJSON_PrintUnformatted(p); assert(saw("MemberUpdated") && !strstr(text, "203.0.113.9") && strstr(text, "127.0.0.1")); free(text);
    /* An error is our own, whatever else the host's contains. */
    clear_events(); cJSON *error = one_string("error", "X"), *details = cJSON_AddObjectToObject(error, "details"); cJSON_AddStringToObject(details, "errorCode", "COULD_NOT_START_GAME_SERVER"); cJSON_AddNumberToObject(details, "errorCategory", 5);
    r = send_event("Error", "Error", error); assert(r.status == 200); finish_internal(&r); assert(eq(mcd_js(get(events[0].body, "details"), "errorCategory"), "INTERNAL") && eq(mcd_js(events[0].body, "error"), "INTERNAL"));
    /* The same for answers, and a large one is not read at all. */
    reset(); answer_junk = 100; join_guest(false); assert(!get(state.party, "junk"));
    reset(); answer_junk = ANSWER_MAX; accept_join = true; q = one_string("code", "LAN42"); r = route_as("PUT", PARTY_ROOT "join/code", NULL, q, ""); assert(r.status == 502 && authoritative()); finish_internal(&r); cJSON_Delete(q);
    /* Errors of another console keep their code; its text cannot make new lines in our log. */
    mcd_response up = {0}, down = {0}; mcd_error(&up, 403, "PARTY_IS_FULL", "full"); upstream_error(&down, &up); assert(down.status == 403 && strstr((char *)down.body, "\"PARTY_IS_FULL\"")); free(up.body); free(down.body);
    char line[121]; up = (mcd_response){.body = (unsigned char *)"a\nb\033", .body_len = 4}; assert(eq(printable(&up, line), "a?b?"));
}
static void test_couch_guest_with_the_id_of_another(void)
{
    /* The other console is there: refused, in any spelling. */
    reset(); mcd_response r = admit_as("third-user", "hero-third"); assert(r.status == 200); finish_internal(&r);
    cJSON *q = join_request(1); set(get(q, "partyMembers")->child->next, "userId", cJSON_CreateString("Third-User"));
    r = route_as("POST", PEER_ROOT "join", NULL, q, "peer-user"); assert(r.status == 400 && count_members(state.party) == 2); finish_internal(&r);
    cJSON *p = copy(state.party), *m; cJSON_ArrayForEach(m, get(q, "partyMembers")) add_member(p, copy(m)); assert(!party_valid(p, "peer-user", true)); cJSON_Delete(p);
    /* It comes later: the claim gives way. */
    reset(); set(q, "code", cJSON_CreateString(mcd_js(state.party, "code"))); r = route_as("POST", PEER_ROOT "join", NULL, q, "peer-user"); assert(r.status == 200 && count_members(state.party) == 3); finish_internal(&r); cJSON_Delete(q);
    r = admit_as("third-user", "hero-third"); assert(r.status == 200 && count_members(state.party) == 3 && human(state.party, "third-user") && human(state.party, "peer-user")); finish_internal(&r); assert_client_slots();
}
static void test_kicked_console_needs_the_new_code(void)
{
    reset(); admit(0); cJSON *old = join_request(0);
    mcd_response r = command(mcd_self.id, "kick", member_id("peer-user"), NULL); assert(r.status == 200); finish_internal(&r);
    r = knock("peer-user", false); assert(r.status == 403); finish_internal(&r);
    r = route_as("POST", PEER_ROOT "join", NULL, old, "peer-user"); assert(r.status == 404); finish_internal(&r); cJSON_Delete(old);
    assert(count_members(state.party) == 1); admit(0); assert(count_members(state.party) == 2);
    /* Then it is a guest like any other again. */
    r = command("peer-user", "leave", "", NULL); finish_internal(&r); r = knock("peer-user", false); assert(r.status == 200); finish_internal(&r);
}
static void news(int count)
{
    batch *b[OUTBOX_MAX + 2]; pthread_mutex_lock(&mu);
    for (int i = 0; i < count; ++i) { b[i] = reserve(); party_push(b[i], recipients(), "MemberUpdated", NULL); }
    pthread_mutex_unlock(&mu); while (count) release(b[--count]);
}
static unsigned told(const char *user) { unsigned n = 0; for (size_t i = 0; i < sent_count; ++i) n += eq(sent[i].user, user); return n; }
static void test_slow_guest(void)
{
    /* Our game hears everything first, the others everything, and the silent one is not asked twice. */
    full_group(false); silent = "peer-user"; events_at_send = SIZE_MAX; news(3);
    assert(event_count == 3 && events_at_send == 3 && told("third-user") == 3 && told("fourth-user") == 3 && silent_calls == 1);
    news(1); assert(silent_calls == 1 && told("third-user") == 4);
    /* What is not news still goes out. Its ping brings the party, and then the news again. */
    silent = NULL; sent_count = 0; found_by("peer-user"); news(1); assert(told("peer-user") == 1);
    /* One that does not answer at the start is left behind. */
    silent = "peer-user"; clear_events(); start_host(); assert(!human(state.party, "peer-user") && count_members(state.party) == 3 && state.start_until);
    /* More than an outbox holds: the rest comes with the ping. */
    full_group(false); news(OUTBOX_MAX + 2); assert(told("peer-user") < OUTBOX_MAX && state.remotes[remote_slot("peer-user")].lagging && event_count == OUTBOX_MAX + 2);
    /* A console that does not take our answer to it does not hold up the news for long. */
    reset(); admit(0); cJSON *q = peer_envelope(); cJSON_AddStringToObject(q, "partyId", pid()); cJSON_AddStringToObject(q, "action", "character"); set(q, "data", hero("hero-new"));
    mcd_response r = route_as("POST", PEER_ROOT "command", NULL, q, "peer-user"); assert(r.status == 200); drain(); assert(!event_count);
    state.head->until = 1; drain(); assert(saw("MemberUpdated") && !state.head); finish_internal(&r);
    /* Many commands, or many waiting batches: refused. */
    batch *b[QUEUE_MAX]; for (int i = 0; i < QUEUE_MAX; ++i) b[i] = reserve();
    r = route_as("POST", PEER_ROOT "command", NULL, q, "peer-user"); assert(r.status == 503 && state.queued == QUEUE_MAX); finish_internal(&r); for (int i = 0; i < QUEUE_MAX; ++i) release(b[i]);
    for (int i = 0; i <= HURRY_MAX; ++i) { r = route_as("POST", PEER_ROOT "command", NULL, q, "peer-user"); finish_internal(&r); } assert(r.status == 503); cJSON_Delete(q);
    /* Joining a running mission: our game's own news does not wait for the heroes of the guest. */
    reset(); start_host(); tick(state.start_until - 1, 7788); news_during_grants = true; admit(0); assert(!news_during_grants && count_members(state.party) == 2);
}
static void test_lost_start_news(void)
{
    reset(); join_guest(false); clear_events(); cJSON *p = copy(state.party); set(p, "gameSession", game_session("10.0.0.39", 7788)); cJSON_SetNumberValue(get(p, "version"), version(p) + 1);
    private_owner_request(p, remote_session); mcd_response r = send_event("Party", "MemberUpdated", wrap_party(p, NULL)); cJSON_Delete(p);
    assert(r.status == 200); finish_internal(&r); assert(saw("ServerReady"));
}
static void test_grant_renewed_while_leaving(void)
{
    reset(); join_guest(true); cJSON *p = copy(state.party), *q = peer_envelope();
    cJSON_AddStringToObject(q, "partyId", pid()); cJSON_AddStringToObject(q, "sessionId", remote_session); set(q, "grantParty", p);
    leave_during_grant = true; mcd_response r = route_as("POST", PEER_ROOT "grants", NULL, q, "peer-user"); assert(r.status == 403 && !leave_during_grant); finish_internal(&r); cJSON_Delete(q);
    assert(eq(issued[0].character, "hero-local") && issued[0].retired && issued[0].grace == 120);
}
static void test_heroes_of_one_console_do_not_fill_the_table(void)
{
    reset(); start_host(); tick(state.start_until - 1, 7788); char id[32];
    for (int i = 0; i < BINDING_MAX + 2; ++i) {
        snprintf(id, sizeof(id), "hero-%d", i); mcd_response r = admit_as("peer-user", id); assert(r.status == 200 && mapped("peer-user", id, state.game_id)); finish_internal(&r);
        r = command("peer-user", "leave", "", NULL); finish_internal(&r); clear_events();
    }
    int held = 0; for (size_t i = 0; i < BINDING_MAX; ++i) held += eq(state.bindings[i].user, "peer-user");
    assert(held == BINDING_SHARE); mcd_response r = admit_as("third-user", "hero-third"); assert(r.status == 200); finish_internal(&r);
}
static void test_stranger_as_heir(void)
{
    /* A friend is chosen, also one that is harder to reach. Among strangers one of them carries on. */
    for (int friends = 1; friends >= 0; --friends) {
        full_group(false); strcpy(mcd_cfg.tracker, "test"); mcd_cfg.peers[0].stranger = mcd_cfg.peers[2].stranger = true; mcd_cfg.peers[1].stranger = !friends;
        cJSON *q = peer_envelope(); cJSON_AddStringToObject(q, "partyId", pid()); cJSON_AddBoolToObject(q, "reachable", true);
        mcd_response r = route_as("POST", PEER_ROOT "ping", NULL, q, "peer-user"); cJSON *o = response_json(&r); finish_internal(&r); cJSON_Delete(q);
        assert(eq(mcd_js(o, "heir"), friends ? "third-user" : "peer-user") && (get(o, "codeOwner") == NULL) == friends); cJSON_Delete(o);
    }
}
int main(void)
{
    test_peer_json_is_rebuilt(); test_couch_guest_with_the_id_of_another(); test_kicked_console_needs_the_new_code(); test_slow_guest(); test_lost_start_news();
    test_grant_renewed_while_leaving(); test_heroes_of_one_console_do_not_fill_the_table(); test_stranger_as_heir();
    test_group_carries_on();
    test_host_that_connects_to_us();
    test_strangers();
    test_public_games();
    test_event_and_ping_together();
    test_takeover();
    test_four_consoles();
    test_principals_and_capacity(); test_guest_retry_and_owners(); test_ack_join_cancel_and_ownership(); test_leave_and_epoch_races();
    test_client_slot_positions(); test_handoff_and_kick(); test_grants_before_travel_and_logout(); test_bridge_private_late_join_and_reconcile();
    test_bridge_failure_and_stale_handshake(); test_grant_owner_authorization_and_retirement(); test_timers_and_metadata_presence(); test_entropy_failure();
    test_retired_session_capacity_and_refresh(); test_running_session_kick(); test_host_leaves_mission(); test_join_running_mission(); test_wait_estimate();
    test_initial_visibility_is_not_a_room_update();
    rng_fail_at = 0; clear_events(); cJSON_Delete(state.party); cJSON_Delete(state.pending_character); cJSON_Delete(state.pending_guests); clear_handoff();
    cJSON_Delete(selection); cJSON_Delete(remote_party_state); cJSON_Delete(ping_party); cJSON_Delete(host_descriptor); cJSON_Delete(peer_bridge_descriptor);
    puts("PASS: principal-bound party, grant-before-travel, private DTLS proxy, race/cancel/reconnect and entropy regressions"); return 0;
}
