#include "characters_internal.h"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef MCD_CHARACTERS_TESTING
int mcd_characters_test_random_hex(char *out, size_t size);
int64_t mcd_peer_test_mono(void);
#define mcd_random_hex(out, size) mcd_characters_test_random_hex(out, size)
#define peer_mono() mcd_peer_test_mono()
#else
static int64_t peer_mono(void) {
    struct timespec now;
    return clock_gettime(CLOCK_MONOTONIC, &now) == 0 ? now.tv_sec : -1;
}
#endif

#define REV_MAX UINT64_C(9007199254740991)
#define ANSWER_MAX (64u * 1024)

struct peer_character {
    char owner[MCD_ID_CAP], key[MCD_ID_CAP], session[MCD_ID_CAP];
    char grant[MCD_TOKEN_CAP], blob_cap[MCD_TOKEN_CAP];
    uint64_t revision, operation, operation_revision, generation;
    int64_t deadline;
    bool busy, ambiguous;
};

static struct peer_character peers[MCD_PEER_CHARACTERS_MAX];
static pthread_cond_t available = PTHREAD_COND_INITIALIZER;
static uint64_t generation;

static void reap(void) {
    int64_t now = peer_mono();
    if (now < 0) return;
    for (size_t i = 0; i < MCD_PEER_CHARACTERS_MAX; ++i)
        if (peers[i].key[0] && !peers[i].busy && peers[i].deadline <= now)
            memset(&peers[i], 0, sizeof(peers[i]));
}

static struct peer_character *find_peer(const char *key, const char *session, const char *cap) {
    struct peer_character *found = NULL;
    for (size_t i = 0; i < MCD_PEER_CHARACTERS_MAX; ++i) {
        struct peer_character *peer = &peers[i];
        if (!peer->key[0] || strcmp(peer->key, key) ||
            (session && strcmp(peer->session, session)) ||
            (cap && !mcd_secret_equal(peer->blob_cap, cap))) continue;
        if (!found || peer->generation > found->generation) found = peer;
    }
    return found;
}

bool mcd_peer_claimed_locked(const char *key) { reap(); return find_peer(key, NULL, NULL) != NULL; }

static bool exact_number(const cJSON *value, double max) {
    return cJSON_IsNumber(value) && value->valuedouble >= 0 && value->valuedouble <= max &&
           value->valuedouble == trunc(value->valuedouble);
}

static bool read_status(const cJSON *obj, uint64_t *rev, uint64_t *op, uint64_t *op_rev) {
    const cJSON *r = cJSON_GetObjectItemCaseSensitive(obj, "revision");
    const cJSON *o = cJSON_GetObjectItemCaseSensitive(obj, "lastOperation");
    const cJSON *v = cJSON_GetObjectItemCaseSensitive(obj, "lastOperationRevision");
    if (!exact_number(r, (double)REV_MAX) || !exact_number(o, (double)REV_MAX) ||
        !exact_number(v, (double)REV_MAX) || v->valuedouble > r->valuedouble) return false;
    *rev = (uint64_t)r->valuedouble;
    *op = (uint64_t)o->valuedouble;
    *op_rev = (uint64_t)v->valuedouble;
    return true;
}

static bool parse_descriptor(const char *character_id, const char *session_id,
                             const cJSON *descriptor, struct peer_character *out) {
    char described[MCD_ID_CAP], described_session[MCD_ID_CAP];
    const char *token = mcd_js(descriptor, "grant");
    const cJSON *life = cJSON_GetObjectItemCaseSensitive(descriptor, "lifetimeSeconds");
    int64_t now = peer_mono();
    if (now < 0 || !mcd_character_key(character_id, out->key) || !mcd_character_key(session_id, out->session) ||
        !mcd_character_key(mcd_js(descriptor, "characterId"), described) || strcmp(out->key, described) ||
        !mcd_character_key(mcd_js(descriptor, "sessionId"), described_session) ||
        strcmp(out->session, described_session) ||
        strlen(token) != MCD_TOKEN_CAP - 1 || strspn(token, "0123456789abcdef") != MCD_TOKEN_CAP - 1 ||
        !read_status(descriptor, &out->revision, &out->operation, &out->operation_revision) ||
        !exact_number(life, 86400) || life->valuedouble < 1) return false;
    snprintf(out->grant, sizeof(out->grant), "%s", token);
    out->deadline = now + (int64_t)life->valuedouble;
    return true;
}

static int register_items(const char *owner_id, const char *session_id,
                          const char *character_id, const cJSON *descriptors, bool batch, bool replace) {
    const mcd_pair *owner = owner_id ? mcd_pair_by_id(owner_id) : NULL;
    int count = batch ? cJSON_GetArraySize(descriptors) : 1;
    if (!owner || !strcmp(owner->id, mcd_self.id) || count < 1 || count > MCD_PEERS_MAX ||
        (batch && !cJSON_IsArray(descriptors))) return -1;
    struct peer_character staged[MCD_PEERS_MAX];
    size_t targets[MCD_PEERS_MAX];
    bool reserved[MCD_PEER_CHARACTERS_MAX];
    unsigned new_count;
    int rc = -1;
    pthread_mutex_lock(&mcd_characters_lock);
again:
    memset(staged, 0, sizeof(staged));
    memset(reserved, 0, sizeof(reserved));
    new_count = 0;
    reap();
    for (int n = 0; n < count; ++n) {
        const cJSON *descriptor = batch ? cJSON_GetArrayItem(descriptors, n) : descriptors;
        const char *id = batch ? mcd_js(descriptor, "characterId") : character_id;
        struct peer_character *next = &staged[n];
        if (!parse_descriptor(id, session_id, descriptor, next) || mcd_character_claimed_locked(next->key)) goto done;
        for (int j = 0; j < n; ++j) if (!strcmp(staged[j].key, next->key)) goto done;
        snprintf(next->owner, sizeof(next->owner), "%s", owner->id);
        struct peer_character *mapping = find_peer(next->key, next->session, NULL);
        if (mapping) {
            if (mapping->busy) { pthread_cond_wait(&available, &mcd_characters_lock); goto again; }
            if (strcmp(mapping->owner, owner->id) || (!replace &&
                (!mcd_secret_equal(mapping->grant, next->grant) || next->revision < mapping->revision ||
                 next->operation < mapping->operation))) goto done;
            targets[n] = (size_t)(mapping - peers);
            snprintf(next->blob_cap, sizeof(next->blob_cap), "%s", mapping->blob_cap);
            next->generation = replace ? generation + ++new_count : mapping->generation;
            next->ambiguous = !replace && mapping->ambiguous && next->revision == mapping->revision &&
                              next->operation == mapping->operation;
        } else {
            if (replace) goto done; /* Reauthorization never changes the pinned owner/hero/session. */
            for (size_t i = 0; i < MCD_PEER_CHARACTERS_MAX; ++i)
                if (peers[i].key[0] && !strcmp(peers[i].key, next->key) && strcmp(peers[i].owner, owner->id)) goto done;
            size_t slot = 0;
            while (slot < MCD_PEER_CHARACTERS_MAX && (peers[slot].key[0] || reserved[slot])) ++slot;
            if (slot == MCD_PEER_CHARACTERS_MAX || mcd_random_hex(next->blob_cap, 32) < 0) goto done;
            targets[n] = slot;
            next->generation = generation + ++new_count;
        }
        reserved[targets[n]] = true;
    }
    for (int n = 0; n < count; ++n) peers[targets[n]] = staged[n];
    generation += new_count;
    rc = 0;
done:
    pthread_mutex_unlock(&mcd_characters_lock);
    return rc;
}

int mcd_peer_register(const char *owner_id, const char *character_id,
                      const char *session_id, const cJSON *descriptor) {
    return register_items(owner_id, session_id, character_id, descriptor, false, false);
}

int mcd_peer_register_grants(const char *owner_id, const char *session_id, const cJSON *descriptors) {
    return register_items(owner_id, session_id, NULL, descriptors, true, false);
}

int mcd_peer_replace_grants(const char *owner_id, const char *session_id, const cJSON *descriptors) {
    return register_items(owner_id, session_id, NULL, descriptors, true, true);
}

void mcd_peer_release(const char *owner_id, const char *character_id, const char *session_id) {
    char key[MCD_ID_CAP], session[MCD_ID_CAP];
    if (!owner_id || !mcd_character_key(character_id, key) || !mcd_character_key(session_id, session)) return;
    pthread_mutex_lock(&mcd_characters_lock);
    struct peer_character *mapping = find_peer(key, session, NULL);
    if (mapping && !strcmp(mapping->owner, owner_id)) memset(mapping, 0, sizeof(*mapping));
    pthread_cond_broadcast(&available);
    pthread_mutex_unlock(&mcd_characters_lock);
}

void mcd_peer_forget(const char *owner_id) {
    if (!owner_id) return;
    pthread_mutex_lock(&mcd_characters_lock);
    for (size_t i = 0; i < MCD_PEER_CHARACTERS_MAX; ++i)
        if (peers[i].key[0] && !strcmp(peers[i].owner, owner_id)) memset(&peers[i], 0, sizeof(peers[i]));
    pthread_cond_broadcast(&available);
    pthread_mutex_unlock(&mcd_characters_lock);
}

static bool acquire(const char *key, const char *cap, struct peer_character *snapshot) {
    pthread_mutex_lock(&mcd_characters_lock);
    for (;;) {
        reap();
        struct peer_character *mapping = find_peer(key, NULL, cap);
        int64_t now = peer_mono();
        if (!mapping || now < 0 || mapping->deadline <= now) {
            pthread_mutex_unlock(&mcd_characters_lock);
            return false;
        }
        if (!mapping->busy) {
            mapping->busy = true;
            *snapshot = *mapping;
            pthread_mutex_unlock(&mcd_characters_lock);
            return true;
        }
        pthread_cond_wait(&available, &mcd_characters_lock);
    }
}

static bool update(struct peer_character *snapshot) {
    pthread_mutex_lock(&mcd_characters_lock);
    struct peer_character *current = find_peer(snapshot->key, snapshot->session, snapshot->blob_cap);
    int64_t now = peer_mono();
    bool same = current && current->generation == snapshot->generation && now >= 0 && current->deadline > now;
    if (same) *current = *snapshot;
    pthread_mutex_unlock(&mcd_characters_lock);
    return same;
}

static void finish(const struct peer_character *snapshot) {
    pthread_mutex_lock(&mcd_characters_lock);
    struct peer_character *current = find_peer(snapshot->key, snapshot->session, snapshot->blob_cap);
    if (current && current->generation == snapshot->generation) current->busy = false;
    reap();
    pthread_cond_broadcast(&available);
    pthread_mutex_unlock(&mcd_characters_lock);
}

static void denied(mcd_response *res) { mcd_error(res, 403, "NOT_CHARACTER_OWNER", "Character access denied"); }
static void missing(mcd_response *res) { mcd_error(res, 404, "CHARACTER_NOT_FOUND", "Character not found"); }
static void conflict(mcd_response *res) { mcd_error(res, 409, "INVALID_STATE", "Character revision does not match"); }
static void invalid_upstream(mcd_response *res) { mcd_error(res, 502, "INTERNAL", "Invalid response from character owner"); }

/* Takes the body. Saves go another way; everything else is small. */
static cJSON *upstream_json(mcd_response *upstream) {
    cJSON *obj = upstream->body_len <= ANSWER_MAX ? mcd_parse_json(upstream->body, upstream->body_len) : NULL;
    free(upstream->body);
    upstream->body = NULL;
    return obj;
}

static void forward_error(mcd_response *res, mcd_response *upstream) {
    cJSON *obj = upstream_json(upstream);
    const char *code = mcd_js(cJSON_GetObjectItemCaseSensitive(obj, "details"), "errorCode");
    if (*code) mcd_error(res, upstream->status, code, "The owner of the character refused the request");
    else mcd_empty(res, upstream->status);
    cJSON_Delete(obj);
}

static bool add(cJSON *obj, const char *name, cJSON *item) {
    if (item && (name ? cJSON_AddItemToObject(obj, name, item) : cJSON_AddItemToArray(obj, item))) return true;
    cJSON_Delete(item);
    return false;
}

/* What the game gets to know about a guest's hero: the checked fields of the owner's
 * answer and our own URL. A field that is there twice, in any spelling, ends here. */
static cJSON *guest_metadata(const cJSON *obj, const char *capability) {
    const char *id = mcd_js(obj, "id");
    cJSON *out = cJSON_CreateObject(), *loadout = cJSON_CreateArray(), *entry;
    bool ok = out && loadout;
    cJSON_ArrayForEach(entry, cJSON_GetObjectItemCaseSensitive(obj, "loadout")) {
        cJSON *slot = cJSON_CreateObject();
        ok = ok && slot && cJSON_AddStringToObject(slot, "type", mcd_js(entry, "type")) &&
             cJSON_AddStringToObject(slot, "value", mcd_js(entry, "value"));
        if (ok) ok = add(loadout, NULL, slot);
        else cJSON_Delete(slot);
    }
    ok = ok && cJSON_AddStringToObject(out, "id", id) && cJSON_AddStringToObject(out, "type", mcd_js(obj, "type")) &&
         cJSON_AddStringToObject(out, "playerType", mcd_js(obj, "playerType"));
    if (ok) ok = add(out, "loadout", loadout);
    else cJSON_Delete(loadout);
    if (ok && add(out, "sasUrl", mcd_character_sas(id, capability))) return out;
    cJSON_Delete(out);
    return NULL;
}

static int send_peer(const struct peer_character *mapping, const char *method, const char *suffix,
                      const void *body, size_t size, mcd_response *res) {
    const mcd_pair *owner = mcd_pair_by_id(mapping->owner);
    if (!owner) return -1;
    char path[512];
    snprintf(path, sizeof(path), MCD_PEER_CHARACTER "%s%s?grant=%s&session=%s&revision=%llu&op=%llu",
        mapping->key, suffix, mapping->grant, mapping->session,
        (unsigned long long)mapping->revision, (unsigned long long)(mapping->operation + 1));
    return mcd_http_peer(owner->url, method, path, body, size, res);
}

static bool resync(struct peer_character *mapping, mcd_response *res) {
    mcd_response upstream = {0};
    if (send_peer(mapping, "GET", "/status", NULL, 0, &upstream) < 0) {
        free(upstream.body);
        mcd_error(res, 502, "INTERNAL", "Character owner is unreachable");
        return false;
    }
    if (upstream.status >= 400 && upstream.status <= 599) {
        forward_error(res, &upstream);
        return false;
    }
    cJSON *obj = upstream_json(&upstream);
    uint64_t rev, op, op_rev;
    bool valid = upstream.status == 200 && read_status(obj, &rev, &op, &op_rev);
    cJSON_Delete(obj);
    if (!valid) { invalid_upstream(res); return false; }
    /* Adopt only our own ambiguous operation, or proof it never committed.
       An unrelated owner write remains a conflict until an explicit metadata load. */
    if (!((op == mapping->operation + 1 && op_rev == rev) ||
          (op == mapping->operation && rev == mapping->revision))) {
        conflict(res);
        return false;
    }
    mapping->revision = rev;
    mapping->operation = op;
    mapping->operation_revision = op_rev;
    mapping->ambiguous = false;
    if (!update(mapping)) { denied(res); return false; }
    return true;
}

static void relay(struct peer_character *mapping, const mcd_request *req, bool blob, mcd_response *res) {
    bool get = !strcmp(req->method, "GET"), put = blob && !get;
    if (put && mapping->ambiguous && !resync(mapping, res)) return;
    if (put && mapping->operation == REV_MAX) { conflict(res); return; }
    mcd_response upstream = {0};
    if (send_peer(mapping, req->method, blob ? "/blob" : "", blob ? req->body : NULL,
                  blob ? req->body_len : 0, &upstream) < 0) {
        free(upstream.body);
        if (put) { mapping->ambiguous = true; update(mapping); }
        mcd_error(res, 502, "INTERNAL", "Character owner is unreachable");
        return;
    }
    if (upstream.status >= 400 && upstream.status <= 599) {
        if (put && upstream.status >= 500) { mapping->ambiguous = true; update(mapping); }
        if (blob && get && upstream.status == 404 && upstream.body_len) {
            free(upstream.body);
            mcd_error(res, 410, "CHARACTER_NOT_FOUND", "Character is not available from its owner");
        } else forward_error(res, &upstream);
        return;
    }
    if (blob && get && upstream.status == 200 &&
        mcd_character_save_valid(upstream.body, upstream.body_len)) {
        if (!update(mapping)) { free(upstream.body); denied(res); return; }
        mcd_empty(res, 200);
        res->body = upstream.body;
        res->body_len = upstream.body_len;
        snprintf(res->content_type, sizeof(res->content_type), "application/json");
        return;
    }
    cJSON *obj = upstream_json(&upstream);
    uint64_t rev = 0, op = 0, op_rev = 0;
    bool valid = read_status(obj, &rev, &op, &op_rev);
    if (put && upstream.status == 201 && valid && op == mapping->operation + 1 &&
        op_rev == rev && rev >= mapping->revision && rev - mapping->revision <= 1) {
        mapping->revision = rev;
        mapping->operation = op;
        mapping->operation_revision = op_rev;
        mapping->ambiguous = false;
        if (update(mapping)) mcd_empty(res, 201);
        else denied(res);
    } else if (!blob && upstream.status == 200 && valid && rev >= mapping->revision && op >= mapping->operation) {
        char key[MCD_ID_CAP];
        const char *id = mcd_js(obj, "id");
        if (!mcd_character_metadata_valid(obj) || !mcd_character_key(id, key) || strcmp(key, mapping->key)) {
            cJSON_Delete(obj); invalid_upstream(res); return;
        }
        mapping->revision = rev;
        mapping->operation = op;
        mapping->operation_revision = op_rev;
        mapping->ambiguous = false;
        cJSON *out = guest_metadata(obj, mapping->blob_cap);
        if (!out) mcd_error(res, 500, "INTERNAL", "Could not build character metadata");
        else if (update(mapping)) mcd_json(res, 200, out);
        else { cJSON_Delete(out); denied(res); }
    } else {
        if (put) { mapping->ambiguous = true; update(mapping); }
        invalid_upstream(res);
    }
    cJSON_Delete(obj);
}

bool mcd_peer_character_route(const mcd_request *req, mcd_response *res) {
    if (!strncmp(req->path, MCD_PEER_CHARACTER, sizeof(MCD_PEER_CHARACTER) - 1))
        return mcd_character_owner_route(req, res);
    if (!req->loopback) return false;
    bool get = !strcmp(req->method, "GET"), put = !strcmp(req->method, "PUT");
    bool blob = (get || put) && !strncmp(req->path, MCD_BLOB_PATH, sizeof(MCD_BLOB_PATH) - 1);
    bool metadata = get && !strncmp(req->path, MCD_GAME_CHARACTER, sizeof(MCD_GAME_CHARACTER) - 1);
    if (!blob && !metadata) return false;
    char key[MCD_ID_CAP], cap[MCD_TOKEN_CAP];
    if (!mcd_character_key(req->path + (blob ? sizeof(MCD_BLOB_PATH) : sizeof(MCD_GAME_CHARACTER)) - 1, key)) {
        mcd_error(res, 400, "INVALID_STATE", "Invalid character ID");
        return true;
    }
    if (blob && !mcd_query_get(req, "token", cap, sizeof(cap))) { denied(res); return true; }
    bool valid = !blob || !put || mcd_character_save_valid(req->body, req->body_len);
    struct peer_character snapshot;
    if (!acquire(key, blob ? cap : NULL, &snapshot)) {
        if (blob) denied(res); else missing(res);
        return true;
    }
    if (!valid) mcd_error(res, 400, "INVALID_STATE", "Invalid character save");
    else relay(&snapshot, req, blob, res);
    finish(&snapshot);
    /* Owner restart recovery is explicitly reauthorized by Party against its
       current locally approved owner/session, never by an old token or claim. */
    if (res->status == 403 && valid && mcd_party_refresh_character_grants(snapshot.owner, snapshot.session) == 0) {
        free(res->body);
        memset(res, 0, sizeof(*res));
        if (acquire(key, blob ? cap : NULL, &snapshot)) {
            relay(&snapshot, req, blob, res);
            finish(&snapshot);
        } else denied(res);
    }
    return true;
}
