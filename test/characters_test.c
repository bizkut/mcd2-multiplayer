#include "characters_internal.h"
#include "transport.h"

#include <assert.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

mcd_config mcd_cfg;
mcd_identity mcd_self;

static char host_dir[512], owner_dir[512];
static int notifications, peer_calls, peer_failure;
static unsigned directory_sync_failures;
static unsigned file_sync_fail_after;
static bool random_failure, uuid_failure;
static unsigned random_fail_after;
static int64_t clock_offset;
static int64_t peer_clock_offset;
static bool refresh_approved;
static char refresh_session[MCD_ID_CAP];
static const void *expected_peer_body;
static size_t expected_peer_size;
static unsigned owner_metadata_mode;
static mcd_response reply;

/* Build characters.c with MCD_CHARACTERS_TESTING. Only directory fsync is
 * faulted: real writes, renames, file fsyncs and subsequent retries still run. */
int mcd_characters_test_fsync(int fd) {
    struct stat st;
    assert(fstat(fd, &st) == 0);
    if (S_ISREG(st.st_mode) && file_sync_fail_after && --file_sync_fail_after == 0) {
        errno = EIO;
        return -1;
    }
    if (S_ISDIR(st.st_mode) && directory_sync_failures) {
        --directory_sync_failures;
        errno = EIO;
        return -1;
    }
    return fsync(fd);
}
int mcd_characters_test_backup_seconds = 1800;
static const char save_one[] =
    "{\"SerializeMeta\":{\"InternalVersion\":0,\"HardFormat\":\"CharacterSaveV1\","
    "\"SoftVersion\":2,\"FormatHash\":3777917472},\"CharacterSaveV1\":{"
    "\"Metadata\":{\"CharacterId\":\"source\",\"UnknownFutureField\":[1,true],\"mark\":1},"
    "\"Inventory\":{\"unknown\":{\"number\":0}}},\"UnknownTopLevel\":{\"value\":\"preserve me\"}}";
static const char save_two[] = "{\"SerializeMeta\":{\"InternalVersion\":0,\"HardFormat\":\"CharacterSaveV1\","
    "\"SoftVersion\":2,\"FormatHash\":3777917472},"
    "\"CharacterSaveV1\":{\"Metadata\":{\"CharacterId\":\"source\",\"UnknownFutureField\":[1,true],\"mark\":2},\"Inventory\":{\"unknown\":{\"number\":0}}}}";

void mcd_party_character_changed(void) { ++notifications; }
void mcd_party_hero_returned(void)
{
    assert(!pthread_mutex_trylock(&mcd_characters_lock));
    pthread_mutex_unlock(&mcd_characters_lock);
}

int mcd_characters_test_random_hex(char *out, size_t size) {
    if (random_failure || (random_fail_after && --random_fail_after == 0)) {
        random_failure = false; *out = '\0'; return -1;
    }
    return mcd_random_hex(out, size);
}

void mcd_characters_test_uuid(char out[37]) {
    if (uuid_failure) { uuid_failure = false; *out = '\0'; return; }
    mcd_uuid(out);
}

static int64_t monotonic_seconds(void) {
    struct timespec now;
    assert(clock_gettime(CLOCK_MONOTONIC, &now) == 0);
    return now.tv_sec;
}

int64_t mcd_characters_test_mono(void) { return monotonic_seconds() + clock_offset; }
int64_t mcd_peer_test_mono(void) { return monotonic_seconds() + peer_clock_offset; }

static void use_store(const char *path) {
    bool owner = !strcmp(path, owner_dir);
    snprintf(mcd_self.id, sizeof(mcd_self.id), "%s", owner ? "remote-user" : "local-user");
    memset(mcd_cfg.peers, 0, sizeof(mcd_cfg.peers));
    mcd_cfg.peer_count = 2;
    snprintf(mcd_cfg.peers[0].id, sizeof(mcd_cfg.peers[0].id), "%s", owner ? "local-user" : "remote-user");
    snprintf(mcd_cfg.peers[0].url, sizeof(mcd_cfg.peers[0].url), "%s",
             owner ? "https://192.168.1.1:18092" : "https://192.168.1.2:18092");
    memset(mcd_cfg.peers[0].key, 'a', MCD_TOKEN_CAP - 1);
    snprintf(mcd_cfg.peers[1].id, sizeof(mcd_cfg.peers[1].id), "third-console");
    snprintf(mcd_cfg.peers[1].url, sizeof(mcd_cfg.peers[1].url), "https://192.168.1.3:18092");
    memset(mcd_cfg.peers[1].key, 'b', MCD_TOKEN_CAP - 1);
    snprintf(mcd_cfg.data_dir, sizeof(mcd_cfg.data_dir), "%s", path);
    assert(mcd_characters_init() == 0);
}

static mcd_request request(const char *method, const char *url, const char *body);

/* Only the HTTP boundary is substituted: successful remote requests execute the
 * real owner route and real durable storage in a second isolated directory. */
int mcd_http_peer(const char *base, const char *method, const char *path,
                  const void *body, size_t size, mcd_response *res) {
    ++peer_calls;
    const mcd_pair *pair = mcd_pair_by_url(base);
    assert(pair && !strcmp(pair->id, "remote-user"));
    if (expected_peer_body) assert(body == expected_peer_body && size == expected_peer_size);
    if (peer_failure == -1) return -1;
    if (peer_failure > 0) {
        mcd_error(res, peer_failure, "INTERNAL", "Owner commit failed");
        return 0;
    }
    mcd_request req = request(method, path, body);
    req.body_len = size;
    req.loopback = false;
    snprintf(req.peer_id, sizeof(req.peer_id), "%s", mcd_self.id);
    use_store(owner_dir);
    assert(mcd_character_owner_route(&req, res));
    use_store(host_dir);
    if (owner_metadata_mode && res->status == 200 &&
        !strchr(req.path + sizeof(MCD_PEER_CHARACTER) - 1, '/')) {
        const mcd_request response = {.body = res->body, .body_len = res->body_len};
        cJSON *obj = mcd_parse_body(&response);
        cJSON *sas = cJSON_GetObjectItemCaseSensitive(obj, "sasUrl");
        assert(cJSON_IsObject(sas));
        cJSON_DeleteItemFromObjectCaseSensitive(sas, "metadata");
        if (owner_metadata_mode != 2) {
            cJSON *map = owner_metadata_mode == 3 ? cJSON_CreateArray() : cJSON_CreateObject();
            assert(map);
            if (owner_metadata_mode == 1) {
                assert(cJSON_AddStringToObject(map, "Host", "untrusted.invalid:80"));
                assert(cJSON_AddStringToObject(map, "Authorization", "Bearer attacker-controlled"));
                assert(cJSON_AddStringToObject(map, "Content-Length", "0"));
                assert(cJSON_AddStringToObject(map, "X-Injected", "safe\r\nAuthorization: attacker-controlled"));
            } else if (owner_metadata_mode == 4)
                assert(cJSON_AddNumberToObject(map, "wrong-type", 1));
            assert(cJSON_AddItemToObject(sas, "metadata", map));
        }
        if (owner_metadata_mode == 5) {
            cJSON *other = cJSON_Duplicate(sas, true);
            assert(cJSON_ReplaceItemInObjectCaseSensitive(other, "url", cJSON_CreateString("http://x/spicewood/parties/p/owner")));
            assert(cJSON_AddItemToObject(obj, "SasUrl", other) && cJSON_AddStringToObject(obj, "ID", "other"));
        }
        int status = res->status;
        free(res->body);
        memset(res, 0, sizeof(*res));
        mcd_json(res, status, obj);
    }
    if (peer_failure == -2 && !strcmp(method, "PUT")) {
        free(res->body);
        memset(res, 0, sizeof(*res));
        return -1; /* Durable owner commit, lost response. */
    }
    return 0;
}

static void dispose(void) {
    if (reply.after_send) reply.after_send(reply.after_arg);
    free(reply.body);
    memset(&reply, 0, sizeof(reply));
}

static mcd_request request(const char *method, const char *url, const char *body) {
    mcd_request req = {.loopback = true, .body = (unsigned char *)body,
                       .body_len = body ? strlen(body) : 0};
    snprintf(req.method, sizeof(req.method), "%s", method);
    const char *path = strstr(url, "://");
    path = path ? strchr(path + 3, '/') : url;
    assert(path);
    const char *query = strchr(path, '?');
    size_t len = query ? (size_t)(query - path) : strlen(path);
    assert(len < sizeof(req.path));
    memcpy(req.path, path, len);
    if (query) snprintf(req.query, sizeof(req.query), "%s", query + 1);
    /* Character URLs must never trust a game-controlled Host header. */
    req.header_count = 1;
    snprintf(req.headers[0].name, sizeof(req.headers[0].name), "Host");
    snprintf(req.headers[0].value, sizeof(req.headers[0].value), "192.168.1.99:9999");
    return req;
}

static void call(const char *method, const char *url, const char *body, int status) {
    dispose();
    mcd_request req = request(method, url, body);
    if (!mcd_characters_route(&req, &reply) && !mcd_peer_character_route(&req, &reply))
        mcd_error(&reply, 404, "CHARACTER_NOT_FOUND", "No route");
    if (reply.status != status) {
        fprintf(stderr, "%s %s: expected %d, got %d\n", method, url, status, reply.status);
        abort();
    }
}

static cJSON *json_reply(void) {
    const mcd_request req = {.body = reply.body, .body_len = reply.body_len};
    cJSON *json = mcd_parse_body(&req);
    assert(json);
    return json;
}

/* NEW 01.100.100 SAS consumer: four required strings, then a REQUIRED
 * metadata object whose every map value is a string. Empty {} is valid. */
static bool decode_sas(const cJSON *sas) {
    static const char *const strings[] = {"url", "path", "permissions", "expiry"};
    if (!cJSON_IsObject(sas)) return false;
    for (size_t i = 0; i < sizeof(strings) / sizeof(strings[0]); ++i)
        if (!cJSON_IsString(cJSON_GetObjectItemCaseSensitive(sas, strings[i]))) return false;
    const cJSON *map = cJSON_GetObjectItemCaseSensitive(sas, "metadata");
    if (!cJSON_IsObject(map)) return false;
    const cJSON *value;
    cJSON_ArrayForEach(value, map) if (!cJSON_IsString(value)) return false;
    return true;
}

static void get_url(char out[256]) {
    cJSON *json = json_reply();
    const cJSON *sas = cJSON_GetObjectItemCaseSensitive(json, "sasUrl");
    assert(decode_sas(sas));
    const char *url = mcd_js(sas, "url");
    assert(!strncmp(url, "http://127.0.0.1:18092/blob/", 28));
    assert(strlen(url) < 256);
    snprintf(out, 256, "%s", url);
    cJSON_Delete(json);
}

static void expect_blob(const char *url, const char *bytes) {
    call("GET", url, NULL, 200);
    assert(reply.body_len == strlen(bytes));
    assert(!memcmp(reply.body, bytes, reply.body_len));
}

static void private_file(const char *root, const char *name) {
    char path[1024];
    struct stat st;
    snprintf(path, sizeof(path), "%s/characters/%s", root, name);
    assert(lstat(path, &st) == 0 && S_ISREG(st.st_mode));
    assert((st.st_mode & 0777) == 0600);
}

static void replace_file(const char *root, const char *name, const char *text) {
    char path[1024];
    snprintf(path, sizeof(path), "%s/characters/%s", root, name);
    int fd = open(path, O_WRONLY | O_TRUNC | O_NOFOLLOW);
    assert(fd >= 0);
    assert(write(fd, text, strlen(text)) == (ssize_t)strlen(text));
    assert(close(fd) == 0);
}

static void expect_ids(const char *body, const char *expected) {
    call("POST", "/spicewood/characters/list/unknown", body, 200);
    cJSON *json = json_reply();
    char *ids = cJSON_PrintUnformatted(cJSON_GetObjectItemCaseSensitive(json, "characterIds"));
    assert(ids && !strcmp(ids, expected));
    cJSON_free(ids);
    cJSON_Delete(json);
}

static void test_local(void) {
    char url[256], repeated[256], clone_url[256], clone_id[MCD_ID_CAP];
    struct stat st;
    assert(stat(host_dir, &st) == 0 && (st.st_mode & 0777) == 0777);
    char directory[1024];
    snprintf(directory, sizeof(directory), "%s/characters", host_dir);
    assert(stat(directory, &st) == 0 && (st.st_mode & 0777) == 0700);
    call("POST", "/spicewood/characters/online", "{\"id\":\"../escape\",\"playerType\":\"PLAYER\"}", 400);
    call("GET", "/spicewood/characters/id/%2e%2e", NULL, 400);
    call("GET", "/spicewood/characters/id/unknown", NULL, 404);
    expect_ids("{\"characterIds\":[\"unknown\",\"Other\"]}", "[\"unknown\",\"Other\"]");

    call("POST", "/spicewood/characters/offline", "{\"id\":\"Hero_A\",\"playerType\":\"PLAYER\",\"data\":\"\"}", 200);
    get_url(url);
    call("GET", url, NULL, 404); /* Only an explicitly new hero has an absent blob. */
    call("POST", "/spicewood/characters/offline", "{\"id\":\"hErO_a\",\"playerType\":\"PLAYER\"}", 200);
    get_url(repeated);
    assert(!strcmp(url, repeated));
    call("PUT", url, save_one, 201);
    call("PUT", url, save_one, 201);
    private_file(host_dir, "hero_a.blob.2");
    private_file(host_dir, "index.json");
    use_store(host_dir);
    call("GET", "/spicewood/characters/id/HERO_A", NULL, 200);
    get_url(repeated);
    assert(!strcmp(url, repeated));
    expect_blob(url, save_one);
    call("PUT", url, "{}", 400);
    call("PUT", url, "{\"SerializeMeta\":{\"SoftVersion\":\"2\"}}", 400);
    call("PUT", url, "{\"CharacterSaveV1\":{\"Inventory\":[]}}", 400);
    call("PUT", url, "{\"future\":01}", 400);
    call("PUT", url, "{\"future\":true}garbage", 400);
    dispose();
    mcd_request oversized = request("PUT", url, save_one);
    oversized.body_len = MCD_BODY_MAX + 1;
    assert(mcd_characters_route(&oversized, &reply) && reply.status == 400);
    expect_blob(url, save_one);
    call("GET", "/blob/Hero_A?token=wrong", NULL, 403);

    dispose();
    mcd_request outsider = request("PUT", MCD_PEER_CHARACTER "hero_a/blob", save_two);
    outsider.loopback = false;
    snprintf(outsider.peer_id, sizeof(outsider.peer_id), "remote-user");
    assert(mcd_character_owner_route(&outsider, &reply));
    assert(reply.status == 403);
    expect_blob(url, save_one);

    uuid_failure = true;
    call("POST", "/spicewood/characters/clone", "{\"id\":\"HERO_A\"}", 500);
    assert(!uuid_failure);
    call("POST", "/spicewood/characters/clone", "{\"id\":\"HERO_A\"}", 200);
    get_url(clone_url);
    cJSON *json = json_reply();
    snprintf(clone_id, sizeof(clone_id), "%s", mcd_js(json, "id"));
    assert(strcmp(clone_id, "Hero_A") && !strcmp(mcd_js(json, "type"), "ONLINE"));
    cJSON_Delete(json);
    expect_blob(clone_url, save_one);
    char body[256];
    snprintf(body, sizeof(body), "{\"characterId\":\"%s\",\"userType\":\"MAIN\"}", clone_id);
    call("PUT", "/spicewood/profiles/characters/primary", body, 200);
    assert(reply.after_send && notifications == 0);
    dispose();
    assert(notifications == 1);
    cJSON *selected = mcd_character_selected();
    assert(selected && !strcmp(mcd_js(selected, "id"), clone_id));
    cJSON_Delete(selected);
    snprintf(body, sizeof(body), "{\"characterId\":\"%s\",\"loadout\":{\"type\":\"SW.Skin\",\"value\":\"New\",\"future\":true}}", clone_id);
    call("PUT", "/spicewood/characters/loadout", body, 200);
    assert(reply.after_send && notifications == 1);
    dispose();
    assert(notifications == 2);
    use_store(host_dir);
    selected = mcd_character_selected();
    cJSON *slot = cJSON_GetArrayItem(cJSON_GetObjectItemCaseSensitive(selected, "loadout"), 0);
    assert(!strcmp(mcd_js(slot, "value"), "New"));
    assert(cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(slot, "future")));
    cJSON_Delete(selected);

    /* A failed index publication cannot replace the last committed save. */
    char index[1024], parked[1024];
    snprintf(index, sizeof(index), "%s/characters/index.json", host_dir);
    snprintf(parked, sizeof(parked), "%s/characters/index.held", host_dir);
    assert(rename(index, parked) == 0 && mkdir(index, 0700) == 0);
    call("PUT", url, save_two, 500);
    expect_blob(url, save_one);
    assert(rmdir(index) == 0 && rename(parked, index) == 0);
    use_store(host_dir);
    expect_blob(url, save_one);

    /* Corrupt, missing, symlinked and empty published blobs are never new heroes. */
    replace_file(host_dir, "hero_a.blob.2", "{}");
    call("GET", url, NULL, 500);
    call("POST", "/spicewood/characters/clone", "{\"id\":\"Hero_A\"}", 500);
    use_store(host_dir);
    call("GET", url, NULL, 500);
    char blob[1024];
    snprintf(blob, sizeof(blob), "%s/characters/hero_a.blob.2", host_dir);
    assert(unlink(blob) == 0);
    call("GET", url, NULL, 500);
    assert(symlink("index.json", blob) == 0);
    call("GET", url, NULL, 500);
    assert(unlink(blob) == 0);
    int fd = open(blob, O_CREAT | O_EXCL | O_WRONLY, 0600);
    assert(fd >= 0 && close(fd) == 0);
    call("GET", url, NULL, 500);

    call("DELETE", "/spicewood/characters/id/hErO_A", NULL, 200);
    call("DELETE", "/spicewood/characters/id/HERO_A", NULL, 200);
    use_store(host_dir);
    call("GET", "/spicewood/characters/id/hero_a", NULL, 404);
    expect_ids("{\"characterIds\":[\"HERO_A\",\"unknown\"]}", "[\"unknown\"]");
    call("GET", url, NULL, 403);
    call("GET", "/spicewood/config/bom/schedule", NULL, 200);
    json = json_reply();
    assert(cJSON_GetArraySize(cJSON_GetObjectItemCaseSensitive(json, "bomSchedules")) == 0);
    cJSON_Delete(json);
    call("GET", "/spicewoodconfig/bom/schedule", NULL, 200);
}

static void test_retry_durability(void) {
    const char *online = "{\"id\":\"RetryOnline\",\"playerType\":\"PLAYER\"}";
    const char *offline = "{\"id\":\"RetryOffline\",\"playerType\":\"PLAYER\"}";
    const char *primary = "{\"characterId\":\"RetryOnline\",\"userType\":\"MAIN\"}";
    char url[256], repeated[256];
    directory_sync_failures = 1;
    call("POST", "/spicewood/characters/online", online, 500);
    assert(directory_sync_failures == 0);
    directory_sync_failures = 1;
    call("POST", "/spicewood/characters/online", online, 500);
    assert(directory_sync_failures == 0);
    call("POST", "/spicewood/characters/online", online, 200);
    get_url(url);
    call("POST", "/spicewood/characters/online", online, 200);
    get_url(repeated);
    assert(!strcmp(url, repeated));
    call("POST", "/spicewood/characters/online",
         "{\"id\":\"RetryOnline\",\"playerType\":\"GUEST\"}", 409);

    int previous_notifications = notifications;
    directory_sync_failures = 1;
    call("PUT", "/spicewood/profiles/characters/primary", primary, 500);
    assert(!reply.after_send && directory_sync_failures == 0);
    directory_sync_failures = 1;
    call("PUT", "/spicewood/profiles/characters/primary", primary, 500);
    assert(!reply.after_send && directory_sync_failures == 0);
    call("PUT", "/spicewood/profiles/characters/primary", primary, 200);
    assert(reply.after_send && notifications == previous_notifications);
    dispose();
    assert(notifications == previous_notifications + 1);
    call("PUT", "/spicewood/profiles/characters/primary", primary, 200);
    assert(reply.after_send && notifications == previous_notifications + 1);
    dispose();
    assert(notifications == previous_notifications + 2);
    call("PUT", url, save_one, 201);
    call("POST", "/spicewood/characters/online", online, 409);
    call("DELETE", "/spicewood/characters/id/RetryOnline", NULL, 200);
    call("POST", "/spicewood/characters/online", online, 409);

    directory_sync_failures = 1;
    call("POST", "/spicewood/characters/offline", offline, 500);
    assert(directory_sync_failures == 0);
    directory_sync_failures = 1;
    call("POST", "/spicewood/characters/offline", offline, 500);
    assert(directory_sync_failures == 0);
    call("POST", "/spicewood/characters/offline", offline, 200);
    get_url(url);
    call("POST", "/spicewood/characters/offline", offline, 200);
    get_url(repeated);
    assert(!strcmp(url, repeated));
    use_store(host_dir);
    call("GET", "/spicewood/characters/id/RetryOffline", NULL, 200);
    get_url(repeated);
    assert(!strcmp(url, repeated));

    directory_sync_failures = 1;
    assert(mcd_characters_init() == -1);
    assert(directory_sync_failures == 0); /* Parent entry durability is required too. */
    use_store(host_dir);
}

static void test_limit_error(void) {
    for (unsigned i = 0; i < 10; ++i) {
        char body[128];
        snprintf(body, sizeof(body), "{\"id\":\"Limit%u\",\"playerType\":\"GUEST\"}", i);
        call("POST", "/spicewood/characters/offline", body, 200);
    }
    call("POST", "/spicewood/characters/offline",
         "{\"id\":\"OverLimit\",\"playerType\":\"GUEST\"}", 409);
    cJSON *json = json_reply();
    cJSON *details = cJSON_GetObjectItemCaseSensitive(json, "details");
    assert(cJSON_IsObject(details));
    assert(!strcmp(mcd_js(details, "errorCategory"), "INVALID_REQUEST"));
    assert(!strcmp(mcd_js(details, "errorCode"), "CHARACTER_LIMIT_REACHED"));
    assert(*mcd_js(json, "error") && *mcd_js(json, "errorMessage"));
    cJSON_Delete(json);
}

static uint64_t grant_revision(const cJSON *grant) {
    return (uint64_t)cJSON_GetObjectItemCaseSensitive(grant, "revision")->valuedouble;
}

static void owner_call(const char *method, const char *character, const cJSON *grant,
                       const char *session, uint64_t rev, const char *principal,
                       const char *body, int status) {
    dispose();
    char url[512];
    snprintf(url, sizeof(url), MCD_PEER_CHARACTER "%s?grant=%s&session=%s&revision=%llu&op=1",
             character, mcd_js(grant, "grant"), session, (unsigned long long)rev);
    mcd_request req = request(method, url, body);
    req.loopback = false;
    snprintf(req.peer_id, sizeof(req.peer_id), "%s", principal);
    use_store(owner_dir);
    assert(mcd_character_owner_route(&req, &reply));
    use_store(host_dir);
    if (reply.status != status)
        fprintf(stderr, "Owner %s %s: expected %d, got %d\n", method, character, status, reply.status);
    assert(reply.status == status);
}

static cJSON *owner_grant(const char *session) {
    use_store(owner_dir);
    cJSON *grant = mcd_character_grant_issue("local-user", "Guest_Hero", session);
    use_store(host_dir);
    return grant;
}

int mcd_party_refresh_character_grants(const char *owner_id, const char *session_id) {
    /* Party tests cover its membership/role checks. This boundary models a
       fresh LOCAL approval; an old remote claim alone always fails closed. */
    if (!refresh_approved || strcmp(owner_id, "remote-user") || strcmp(session_id, refresh_session)) return -1;
    refresh_approved = false;
    cJSON *grant = owner_grant(session_id);
    if (!grant) return -1;
    cJSON *array = cJSON_CreateArray();
    assert(array && cJSON_AddItemToArray(array, grant));
    int result = mcd_peer_replace_grants(owner_id, session_id, array);
    cJSON_Delete(array);
    return result;
}

struct concurrent_save {
    mcd_request request;
    mcd_response response;
};
static pthread_mutex_t save_gate = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t save_start = PTHREAD_COND_INITIALIZER;
static unsigned ready_saves;
static bool start_saves;

static void *save_thread(void *opaque) {
    struct concurrent_save *save = opaque;
    pthread_mutex_lock(&save_gate);
    ++ready_saves;
    pthread_cond_broadcast(&save_start);
    while (!start_saves) pthread_cond_wait(&save_start, &save_gate);
    pthread_mutex_unlock(&save_gate);
    assert(mcd_peer_character_route(&save->request, &save->response));
    return NULL;
}

static void concurrent_saves(const char *url) {
    struct concurrent_save saves[2] = {
        {.request = request("PUT", url, save_one)}, {.request = request("PUT", url, save_two)}
    };
    pthread_t threads[2];
    ready_saves = 0;
    start_saves = false;
    assert(pthread_create(&threads[0], NULL, save_thread, &saves[0]) == 0);
    assert(pthread_create(&threads[1], NULL, save_thread, &saves[1]) == 0);
    pthread_mutex_lock(&save_gate);
    while (ready_saves != 2) pthread_cond_wait(&save_start, &save_gate);
    start_saves = true;
    pthread_cond_broadcast(&save_start);
    pthread_mutex_unlock(&save_gate);
    for (unsigned i = 0; i < 2; ++i) {
        assert(pthread_join(threads[i], NULL) == 0);
        assert(saves[i].response.status == 201);
        free(saves[i].response.body);
    }
}

static void test_peer(void) {
    const char *session = "fresh-session-one";
    /* Independent monotonic origins differ by days; no wall-clock agreement. */
    clock_offset = 172800;
    peer_clock_offset = 432000;
    char owner_url[256], guest_url[256], couch_owner_url[256], couch_url[256];
    use_store(owner_dir);
    call("POST", "/spicewood/characters/online", "{\"id\":\"Guest_Hero\",\"playerType\":\"PLAYER\"}", 200);
    get_url(owner_url);
    call("PUT", owner_url, save_one, 201);
    assert(!mcd_character_grant_issue("local-user", "Guest_Hero", session)); /* Not selected. */
    call("PUT", "/spicewood/profiles/characters/primary",
         "{\"characterId\":\"Guest_Hero\",\"userType\":\"MAIN\"}", 200);
    dispose();
    assert(!mcd_character_grant_issue("unpaired", "Guest_Hero", session));
    assert(!mcd_character_grant_issue("local-user", "unknown", session));
    call("POST", "/spicewood/characters/offline",
         "{\"id\":\"Couch_Hero\",\"playerType\":\"GUEST\"}", 200);
    get_url(couch_owner_url);
    call("PUT", couch_owner_url, save_one, 201);
    cJSON *couch_grant = mcd_character_grant_issue("local-user", "Couch_Hero", session);
    assert(couch_grant);
    random_failure = true;
    assert(!mcd_character_grant_issue("local-user", "Guest_Hero", session));
    assert(!random_failure);
    cJSON *grant = mcd_character_grant_issue("local-user", "Guest_Hero", session);
    assert(grant && strlen(mcd_js(grant, "grant")) == 64 && grant_revision(grant) == 1);
    call("PUT", owner_url, save_two, 201);
    call("PUT", owner_url, save_one, 201); /* Local world exit after grant issuance. */
    uint64_t initial_revision = grant_revision(grant) + 2;
    use_store(host_dir);
    cJSON *approved = cJSON_CreateArray();
    assert(approved && cJSON_AddItemToArray(approved, cJSON_Duplicate(grant, true)) &&
           cJSON_AddItemToArray(approved, cJSON_Duplicate(couch_grant, true)));
    assert(mcd_peer_register_grants("remote-user", session, approved) == 0);
    cJSON_Delete(approved);
    assert(mcd_peer_register("remote-user", "Guest_Hero", session, grant) == 0);
    assert(mcd_peer_register("remote-user", "guest_HERO", session, grant) == 0);
    assert(mcd_peer_register("third-console", "guest_hero", session, grant) == -1);
    assert(mcd_peer_register("unpaired", "guest_hero", session, grant) == -1);
    assert(mcd_peer_register("remote-user", "Hero_A", session, grant) == -1);
    assert(mcd_peer_register("remote-user", "../bad", session, grant) == -1);
    assert(mcd_peer_register("remote-user", "Guest_Hero", "wrong-session", grant) == -1);
    call("GET", MCD_GAME_CHARACTER "unknown", NULL, 404);
    assert(peer_calls == 0);
    mcd_request req = request("GET", MCD_GAME_CHARACTER "GUEST_HERO", NULL);
    mcd_response unused = {0};
    assert(!mcd_characters_route(&req, &unused));
    call("GET", MCD_GAME_CHARACTER "GUEST_HERO", NULL, 200);
    get_url(guest_url);
    assert(strcmp(guest_url, owner_url));
    cJSON *public_metadata = json_reply();
    assert(!cJSON_GetObjectItemCaseSensitive(public_metadata, "revision"));
    assert(!cJSON_GetObjectItemCaseSensitive(public_metadata, "grant"));
    cJSON_Delete(public_metadata);
    owner_metadata_mode = 1;
    call("GET", MCD_GAME_CHARACTER "guest_hero", NULL, 200);
    char mapped_url[256];
    get_url(mapped_url);
    assert(!strcmp(mapped_url, guest_url));
    cJSON *forwarded = json_reply();
    const cJSON *map = cJSON_GetObjectItemCaseSensitive(
        cJSON_GetObjectItemCaseSensitive(forwarded, "sasUrl"), "metadata");
    /* Native applies every SAS metadata entry as an upload header. The local
       proxy is a new endpoint, not the owner's upstream transport context. */
    assert(cJSON_IsObject(map) && !map->child);
    cJSON_Delete(forwarded);
    expect_blob(guest_url, save_one);
    call("PUT", guest_url, save_one, 201);
    expect_blob(guest_url, save_one);
    for (owner_metadata_mode = 2; owner_metadata_mode <= 4; ++owner_metadata_mode)
        call("GET", MCD_GAME_CHARACTER "guest_hero", NULL, 502);
    owner_metadata_mode = 0;
    expect_blob(guest_url, save_one);
    const char *overflow[] = {
        "{\"CharacterSaveV1\":{\"Ability\":{\"nested\":[{\"unknownNumber\":1e999}]}}}",
        "{\"CharacterSaveV1\":{\"Inventory\":{\"unknown\":{\"number\":-1e999}}}}"
    };
    for (size_t i = 0; i < sizeof(overflow) / sizeof(overflow[0]); ++i) {
        owner_call("PUT", "guest_hero/blob", grant, session, initial_revision, "local-user", overflow[i], 400);
        int prior_calls = peer_calls;
        call("PUT", guest_url, overflow[i], 400);
        assert(peer_calls == prior_calls);
        cJSON *unchanged = owner_grant(session);
        assert(unchanged && grant_revision(unchanged) == initial_revision);
        cJSON_Delete(unchanged);
        expect_blob(guest_url, save_one);
    }
    const char finite[] =
        "{\"SerializeMeta\":{\"InternalVersion\":0,\"HardFormat\":\"CharacterSaveV1\",\"SoftVersion\":2,\"FormatHash\":3777917472},"
        "\"CharacterSaveV1\":{\"Metadata\":{\"CharacterId\":\"source\",\"UnknownFutureField\":[1,true],\"mark\":2},\"Inventory\":{\"unknown\":{\"number\":-1.25e-100}}},\"futureNumber\":3.14}";
    call("PUT", guest_url, finite, 201);
    expect_blob(guest_url, finite);
    call("PUT", guest_url, save_one, 201);
    initial_revision += 2;
    call("GET", MCD_GAME_CHARACTER "couch_hero", NULL, 200);
    get_url(couch_url);
    expect_blob(couch_url, save_one);
    call("PUT", couch_url, save_two, 201);
    use_store(owner_dir);
    expect_blob(couch_owner_url, save_two);
    mcd_character_grant_retire("local-user", "Couch_Hero", session, 120);
    use_store(host_dir);
    call("GET", couch_url, NULL, 403);
    call("PUT", couch_url, save_two, 201);
    clock_offset += 60;
    use_store(owner_dir);
    mcd_character_grant_retire("local-user", "Couch_Hero", session, 120);
    use_store(host_dir);
    clock_offset += 61;
    call("PUT", couch_url, save_one, 403); /* Repeated retirement cannot extend monotonic grace. */
    use_store(owner_dir);
    mcd_character_grant_retire("local-user", "Couch_Hero", session, 0);
    use_store(host_dir);
    clock_offset -= 121;
    call("PUT", couch_url, save_one, 403);
    expect_blob(guest_url, save_one); /* Couch departure never revokes the root hero. */
    mcd_peer_release("remote-user", "Couch_Hero", session);
    cJSON_Delete(couch_grant);
    call("POST", "/spicewood/characters/online", "{\"id\":\"guest_hero\",\"playerType\":\"PLAYER\"}", 403);
    call("POST", "/spicewood/characters/clone", "{\"id\":\"guest_hero\"}", 404);
    call("DELETE", "/spicewood/characters/id/guest_hero", NULL, 403);
    call("GET", MCD_PEER_CHARACTER "guest_hero/blob", NULL, 403);
    call("GET", MCD_PEER_CHARACTER "guest_hero", NULL, 403);
    int before = peer_calls;
    call("GET", "/blob/guest_hero?token=wrong", NULL, 403);
    call("PUT", guest_url, "{}", 400);
    assert(peer_calls == before);

    owner_call("PUT", "guest_hero/blob", grant, session, 1, "third-console", save_two, 403);
    owner_call("PUT", "guest_hero/blob", grant, "other-session", 1, "local-user", save_two, 403);
    owner_call("PUT", "other-character/blob", grant, session, 1, "local-user", save_two, 403);
    owner_call("GET", "guest_hero", grant, session, 1, "third-console", NULL, 403);
    owner_call("PUT", "guest_hero/blob", grant, session, 2, "local-user", save_two, 409);
    owner_call("GET", "guest_hero", grant, session, 1, "local-user", NULL, 200);
    cJSON *private_metadata = json_reply();
    assert(!*mcd_js(cJSON_GetObjectItemCaseSensitive(private_metadata, "sasUrl"), "url"));
    cJSON_Delete(private_metadata);
    expect_blob(guest_url, save_one);

    peer_failure = 500;
    call("PUT", guest_url, save_two, 500);
    peer_failure = -1;
    call("PUT", guest_url, save_two, 502);
    peer_failure = 0;
    expect_blob(guest_url, save_one);
    peer_failure = -2;
    call("PUT", guest_url, save_two, 502); /* Owner committed; ACK lost. */
    peer_failure = 0;
    cJSON *current = owner_grant(session);
    assert(current && grant_revision(current) == initial_revision + 1);
    cJSON_Delete(current);
    call("PUT", guest_url, save_one, 201); /* A DIFFERENT next save must resync the lost ACK. */
    current = owner_grant(session);
    assert(current && grant_revision(current) == initial_revision + 2);
    cJSON_Delete(current);
    call("PUT", guest_url, save_two, 201);
    call("PUT", guest_url, save_two, 201);
    current = owner_grant(session);
    assert(current && grant_revision(current) == initial_revision + 3); /* Identical ACKed retry is also a no-op. */
    cJSON_Delete(current);
    owner_call("PUT", "guest_hero/blob", grant, session, 1, "local-user", save_one, 409);
    expect_blob(guest_url, save_two);
    char current_blob[64];
    snprintf(current_blob, sizeof(current_blob), "guest_hero.blob.%u", (unsigned)((initial_revision + 3) % 3));
    replace_file(owner_dir, current_blob, "{}");
    call("GET", guest_url, NULL, 500);
    replace_file(owner_dir, current_blob, "{\"unknown\":{\"values\":[1e999]}}");
    call("GET", guest_url, NULL, 500);
    replace_file(owner_dir, current_blob, "{\"unknown\":{\"values\":[-1e999]}}");
    call("GET", guest_url, NULL, 500);
    replace_file(owner_dir, current_blob, save_two);
    expect_blob(guest_url, save_two);
    char previous[1024];
    snprintf(previous, sizeof(previous), "%s/characters/guest_hero.session-start", owner_dir);
    unsigned char *bytes;
    size_t size;
    assert(mcd_read_file(previous, &bytes, &size, MCD_BODY_MAX) == 0);
    assert(size == strlen(save_one) && !memcmp(bytes, save_one, size));
    free(bytes);
    current = owner_grant(session);
    uint64_t previous_operation = (uint64_t)cJSON_GetObjectItemCaseSensitive(current, "lastOperation")->valuedouble;
    cJSON_Delete(current);
    concurrent_saves(guest_url);
    current = owner_grant(session);
    assert((uint64_t)cJSON_GetObjectItemCaseSensitive(current, "lastOperation")->valuedouble == previous_operation + 2);
    cJSON_Delete(current);
    call("PUT", guest_url, save_two, 201);

    /* Quote-heavy saves are forwarded unchanged, not escaped into a JSON body. */
    char escaped[4096];
    size_t at = (size_t)snprintf(escaped, sizeof(escaped), "%.*s,\"future\":\"", (int)strlen(save_two) - 1, save_two);
    for (unsigned i = 0; i < 1800; ++i) { escaped[at++] = '\\'; escaped[at++] = '"'; }
    memcpy(escaped + at, "\"}", 3);
    expected_peer_body = escaped;
    expected_peer_size = strlen(escaped);
    call("PUT", guest_url, escaped, 201);
    expected_peer_body = NULL;
    expect_blob(guest_url, escaped);
    call("PUT", guest_url, save_two, 201);

    /* Retired grants permit only that host's final PUT, never another load.
       Retirement is bounded and a repeated retirement cannot extend it. */
    use_store(owner_dir);
    mcd_character_grant_retire("local-user", "Guest_Hero", session, 120);
    use_store(host_dir);
    call("GET", guest_url, NULL, 403);
    call("PUT", guest_url, save_one, 201);
    current = owner_grant(session);
    assert(current); /* Rejoining the same session makes its grant live again. */
    cJSON *renewed = cJSON_CreateArray();
    cJSON_AddItemToArray(renewed, current);
    assert(mcd_peer_replace_grants("remote-user", session, renewed) == 0);
    cJSON_Delete(renewed);
    clock_offset += 121;
    expect_blob(guest_url, save_one);
    call("PUT", guest_url, save_two, 201);
    call("PUT", guest_url, save_one, 201);
    clock_offset -= 121;
    cJSON *fresh = owner_grant("fresh-session-two");
    assert(fresh);
    assert(mcd_peer_register("remote-user", "Guest_Hero", "fresh-session-two", fresh) == 0);
    call("GET", MCD_GAME_CHARACTER "guest_hero", NULL, 200);
    char fresh_url[256];
    get_url(fresh_url);
    assert(strcmp(fresh_url, guest_url));
    call("PUT", guest_url, save_two, 403); /* A newer session fences even the retired host. */
    clock_offset += 121;
    use_store(owner_dir);
    mcd_character_grant_retire("local-user", "Guest_Hero", session, 120);
    use_store(host_dir);
    call("PUT", guest_url, save_two, 403);
    use_store(owner_dir);
    mcd_character_grant_retire("local-user", "Guest_Hero", session, 0);
    use_store(host_dir);
    clock_offset -= 121;
    mcd_peer_release("remote-user", "Guest_Hero", session);
    expect_blob(fresh_url, save_one); /* Old-session cleanup cannot delete fresh mapping. */
    call("PUT", fresh_url, save_two, 201);
    use_store(owner_dir);
    mcd_characters_test_restart(); /* Grants lost; disk checkpoint and start copy remain. */
    expect_blob(owner_url, save_two);
    use_store(host_dir);
    call("PUT", fresh_url, save_one, 403);
    current = owner_grant("fresh-session-two"); /* Fresh local approval represented at Party boundary. */
    assert(current && strcmp(mcd_js(current, "grant"), mcd_js(fresh, "grant")));
    assert(mcd_peer_register("remote-user", "Guest_Hero", "fresh-session-two", current) == -1);
    cJSON_Delete(current);
    snprintf(refresh_session, sizeof(refresh_session), "fresh-session-two");
    refresh_approved = true;
    call("PUT", fresh_url, save_one, 201);
    assert(!refresh_approved);
    snprintf(previous, sizeof(previous), "%s/characters/guest_hero.session-start", owner_dir);
    assert(mcd_read_file(previous, &bytes, &size, MCD_BODY_MAX) == 0);
    assert(size == strlen(save_one) && !memcmp(bytes, save_one, size)); /* Not overwritten with pre-restart progress. */
    free(bytes);
    private_file(owner_dir, "guest_hero.session-start");
    use_store(owner_dir);
    mcd_character_grant_retire("local-user", "Guest_Hero", "fresh-session-two", 0);
    use_store(host_dir);
    call("GET", fresh_url, NULL, 403);
    call("PUT", fresh_url, save_one, 403);
    mcd_peer_release("remote-user", "Guest_Hero", "fresh-session-two");
    before = peer_calls;
    call("GET", MCD_GAME_CHARACTER "guest_hero", NULL, 404);
    call("GET", fresh_url, NULL, 403);
    assert(peer_calls == before);
    cJSON_Delete(fresh);
    cJSON_Delete(grant);

    use_store(owner_dir);
    cJSON *before_failure = mcd_character_grant_issue("local-user", "Guest_Hero", "rollback-old");
    assert(before_failure);
    uint64_t before_rev = grant_revision(before_failure);
    use_store(host_dir);
    owner_call("PUT", "guest_hero/blob", before_failure, "rollback-old", before_rev,
               "local-user", save_two, 201);
    use_store(owner_dir);
    file_sync_fail_after = 3; /* Pending index + backup succeed; ready-index publication fails. */
    assert(!mcd_character_grant_issue("local-user", "Guest_Hero", "rollback-failed"));
    assert(file_sync_fail_after == 0);
    expect_blob(owner_url, save_two);
    snprintf(previous, sizeof(previous), "%s/characters/index.json", owner_dir);
    assert(mcd_read_file(previous, &bytes, &size, MCD_BODY_MAX) == 0);
    const mcd_request index_body = {.body = bytes, .body_len = size};
    cJSON *disk_index = mcd_parse_body(&index_body);
    cJSON *disk_record = cJSON_GetObjectItemCaseSensitive(
        cJSON_GetObjectItemCaseSensitive(disk_index, "characters"), "guest_hero");
    assert(!strcmp(mcd_js(disk_record, "rollbackSession"), "rollback-failed"));
    assert(cJSON_IsFalse(cJSON_GetObjectItemCaseSensitive(disk_record, "rollbackReady")));
    cJSON_Delete(disk_index);
    free(bytes);
    use_store(host_dir);
    owner_call("PUT", "guest_hero/blob", before_failure, "rollback-old", before_rev + 1,
               "local-user", save_one, 403);
    cJSON_Delete(before_failure);
    use_store(owner_dir);
    cJSON *retried = mcd_character_grant_issue("local-user", "Guest_Hero", "rollback-failed");
    assert(retried);
    snprintf(previous, sizeof(previous), "%s/characters/guest_hero.session-start", owner_dir);
    assert(mcd_read_file(previous, &bytes, &size, MCD_BODY_MAX) == 0);
    assert(size == strlen(save_two) && !memcmp(bytes, save_two, size));
    free(bytes);
    mcd_character_grant_retire("local-user", "Guest_Hero", "rollback-failed", 0);
    cJSON_Delete(retried);
    use_store(host_dir);

    char directory[1024];
    snprintf(directory, sizeof(directory), "%s/characters", host_dir);
    DIR *dir = opendir(directory);
    assert(dir);
    struct dirent *entry;
    while ((entry = readdir(dir))) {
        assert(!strstr(entry->d_name, "guest_hero"));
        assert(!strstr(entry->d_name, "couch_hero"));
    }
    assert(closedir(dir) == 0);
    snprintf(directory, sizeof(directory), "%s/characters/index.json", host_dir);
    assert(mcd_read_file(directory, &bytes, &size, MCD_BODY_MAX) == 0);
    assert(!strstr((char *)bytes, "Guest_Hero") && !strstr((char *)bytes, "guest_hero"));
    assert(!strstr((char *)bytes, "Couch_Hero") && !strstr((char *)bytes, "couch_hero"));
    free(bytes);
}

static cJSON *admission_descriptor(const char *id, const char *session) {
    /* Admission/capacity metadata only. These fabricated tokens never authorize
       owner I/O: the owner route checks its independently issued grant table. */
    cJSON *out = cJSON_CreateObject();
    assert(out && cJSON_AddStringToObject(out, "characterId", id));
    assert(cJSON_AddStringToObject(out, "sessionId", session));
    assert(cJSON_AddStringToObject(out, "grant", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"));
    assert(cJSON_AddNumberToObject(out, "revision", 0));
    assert(cJSON_AddNumberToObject(out, "lifetimeSeconds", 1000));
    assert(cJSON_AddNumberToObject(out, "lastOperation", 0));
    assert(cJSON_AddNumberToObject(out, "lastOperationRevision", 0));
    return out;
}

/* What a host may send back for a hero of ours, the backups, and the way back. */
static const char *hero_save(const char *id, const char *level, const char *quests, const char *items, const char *more) {
    static char text[4096];
    snprintf(text, sizeof(text), "{\"SerializeMeta\":{\"HardFormat\":\"CharacterSaveV1\",\"SoftVersion\":2},\"CharacterSaveV1\":{"
             "\"MetaData\":{\"CharacterId\":\"%s\",\"ReleaseToggles\":[\"R1\"],\"Level\":%s},\"Ability\":{\"Attributes\":[{\"AttributeName\":\"Level\",\"CurrentValue\":%s}]},"
             "\"Inventory\":{\"Entries\":[%s]},\"quest\":{\"Quests\":[%s]}%s}}", id, level, level, items, quests, more);
    return text;
}
static char *swap(const char *text, const char *old, const char *new) {
    const char *at = strstr(text, old); assert(at);
    char *out = malloc(strlen(text) + strlen(new) + 1);
    sprintf(out, "%.*s%s%s", (int)(at - text), text, new, at + strlen(old)); return out;
}
static size_t size_of(const char *name) {
    char path[1024]; struct stat st;
    snprintf(path, sizeof(path), "%s/characters/%s", owner_dir, name);
    return stat(path, &st) ? 0 : (size_t)st.st_size;
}
static void join_session(const char *session, char guest_url[256]) {
    use_store(owner_dir);
    cJSON *grant = mcd_character_grant_issue("local-user", "Real_Hero", session); assert(grant);
    use_store(host_dir);
    assert(mcd_peer_register("remote-user", "Real_Hero", session, grant) == 0); cJSON_Delete(grant);
    call("GET", MCD_GAME_CHARACTER "real_hero", NULL, 200); get_url(guest_url);
}
static void leave_session(const char *session) {
    use_store(owner_dir); mcd_character_grant_retire("local-user", "Real_Hero", session, 0);
    use_store(host_dir); mcd_peer_release("remote-user", "Real_Hero", session);
}
static void test_harmful_saves(void) {
#define DONE "{\"QuestName\":\"CA00\",\"State\":\"Completed\"}"
#define OPEN "{\"QuestName\":\"CA00\",\"State\":\"Active\"}"
#define TWO "{\"ItemData\":{\"TypeTag\":\"Sword\"},\"StackCount\":1},{\"ItemData\":{\"TypeTag\":\"Bow\"},\"StackCount\":1}"
#define ONE "{\"ItemData\":{\"TypeTag\":\"Sword\"},\"StackCount\":1}"
    char owner_url[256], url[256], good[4096];
    use_store(owner_dir);
    call("POST", "/spicewood/characters/online", "{\"id\":\"Real_Hero\",\"playerType\":\"PLAYER\"}", 200); get_url(owner_url);
    snprintf(good, sizeof(good), "%s", hero_save("REAL_HERO", "20", DONE, TWO, ""));
    call("PUT", owner_url, good, 201);
    call("PUT", "/spicewood/profiles/characters/primary", "{\"characterId\":\"Real_Hero\",\"userType\":\"MAIN\"}", 200);
    mcd_characters_test_backup_seconds = 1800;
    join_session("harm-session-1", url); expect_blob(url, good);
    /* A host must not be able to keep us busy: this took minutes. */
    char *many = malloc(1000000); size_t at = (size_t)sprintf(many, "%.*s,\"z\":{\"0\":0", (int)strlen(good) - 1, good);
    for (int i = 1; i < 60000; ++i) at += (size_t)sprintf(many + at, ",\"%x\":0", i);
    strcpy(many + at, "}}");
    const struct { const char *what, *body; } *b, bad[] = {
        {"level", strdup(hero_save("REAL_HERO", "1", DONE, TWO, ""))},
        {"too high", strdup(hero_save("REAL_HERO", "101", DONE, TWO, ""))},
        {"level as text", strdup(hero_save("REAL_HERO", "\"20\"", DONE, TWO, ""))},
        {"other hero", strdup(hero_save("OTHER_HERO", "20", DONE, TWO, ""))},
        {"story", strdup(hero_save("REAL_HERO", "20", OPEN, TWO, ""))},
        {"no quests", strdup(hero_save("REAL_HERO", "20", "", TWO, ""))},
        {"no items", strdup(hero_save("REAL_HERO", "20", DONE, "", ""))},
        {"items of another kind", strdup(hero_save("REAL_HERO", "20", DONE, "7", ""))},
        {"item without its parts", strdup(hero_save("REAL_HERO", "20", DONE, "{\"ItemData\":[],\"StackCount\":1}", ""))},
        {"a second level", strdup(hero_save("REAL_HERO", "20,\"level\":1", DONE, TWO, ""))},
        {"a second inventory", strdup(hero_save("REAL_HERO", "20", DONE, TWO, ",\"INVENTORY\":{\"Entries\":[]}"))},
        {"another version", swap(good, "\"SoftVersion\":2", "\"SoftVersion\":3")},
        {"an unknown part of the game", swap(good, "[\"R1\"]", "[\"R1\",\"R9\"]")},
        {"an empty item", swap(good, TWO, "{}")},
        {"an empty part", swap(good, "{\"Quests\":[" DONE "]}", "{}")},
        {"a second state", swap(good, "\"Completed\"", "\"Completed\",\"state\":\"Active\"")},
        {"many names", many},
        {"a part is missing", "{\"SerializeMeta\":{\"HardFormat\":\"CharacterSaveV1\"},\"CharacterSaveV1\":{\"MetaData\":{\"CharacterId\":\"REAL_HERO\",\"Level\":20}}}"},
        {"no hero", "{\"SerializeMeta\":{\"HardFormat\":\"CharacterSaveV1\"}}"},
    };
    for (b = bad; b < bad + sizeof(bad) / sizeof(*bad); ++b) { call("PUT", url, b->body, 400); expect_blob(url, good); }
    for (size_t i = 0; i < 17; ++i) free((void *)(uintptr_t)bad[i].body);
    /* Progress, salvaging and new fields are fine, and a refusal does not end the session. */
    char next[4096]; snprintf(next, sizeof(next), "%s", hero_save("REAL_HERO", "21", DONE "," OPEN, ONE, ",\"Future\":{\"a\":1}"));
    call("PUT", url, next, 201); leave_session("harm-session-1"); use_store(owner_dir); expect_blob(owner_url, next);
    /* One backup, then none for half an hour, then one for each session, ten in all. */
    private_file(owner_dir, "real_hero.backup-0"); assert(size_of("real_hero.backup-0") == strlen(good));
    join_session("harm-session-2", url); leave_session("harm-session-2"); assert(!size_of("real_hero.backup-1"));
    mcd_characters_test_backup_seconds = 0;
    for (int i = 0; i < 10; ++i) { char s[32]; snprintf(s, sizeof(s), "later-session-%d", i); join_session(s, url); leave_session(s); }
    assert(size_of("real_hero.backup-9") == strlen(next) && size_of("real_hero.backup-0") == strlen(next) && !size_of("real_hero.backup-10"));
    /* restore.json as FTP leaves it */
    use_store(owner_dir); assert(!mcd_characters_restore());
    char from[1024], to[1024]; snprintf(to, sizeof(to), "%s/restore.json", owner_dir);
    const char *const files[] = {"not a save", save_one, good}; const int result[] = {-1, -1, 1};
    for (int i = 0; i < 3; ++i) {
        FILE *f = fopen(to, "w"); assert(f && fputs(files[i], f) >= 0 && !fclose(f) && !chmod(to, 0777));
        assert(mcd_characters_restore() == result[i] && access(to, F_OK) && !mcd_characters_restore());
        expect_blob(owner_url, i < 2 ? next : good);
    }
    snprintf(from, sizeof(from), "%s/restored.json", owner_dir); assert(!access(from, F_OK));
    call("DELETE", "/spicewood/characters/id/Real_Hero", NULL, 200); assert(!size_of("real_hero.backup-3"));
    use_store(host_dir);
}

/* Our game would take the last of two fields that differ only in case. */
static void test_metadata_has_no_second_url(void) {
    char url[256];
    use_store(owner_dir);
    call("POST", "/spicewood/characters/online", "{\"id\":\"Meta_Hero\",\"playerType\":\"PLAYER\",\"skin\":\"SW.Skin.Valorie\"}", 200);
    call("PUT", "/spicewood/profiles/characters/primary", "{\"characterId\":\"Meta_Hero\",\"userType\":\"MAIN\"}", 200);
    cJSON *grant = mcd_character_grant_issue("local-user", "Meta_Hero", "metadata-session"); assert(grant);
    use_store(host_dir);
    assert(mcd_peer_register("remote-user", "Meta_Hero", "metadata-session", grant) == 0); cJSON_Delete(grant);
    owner_metadata_mode = 5;
    call("GET", MCD_GAME_CHARACTER "meta_hero", NULL, 200);
    owner_metadata_mode = 0;
    get_url(url);
    cJSON *shown = json_reply();
    assert(cJSON_GetArraySize(shown) == 5 && !strcmp(mcd_js(shown, "id"), "Meta_Hero") &&
           !strcmp(mcd_js(cJSON_GetArrayItem(cJSON_GetObjectItemCaseSensitive(shown, "loadout"), 0), "value"), "SW.Skin.Valorie"));
    cJSON_Delete(shown);
    mcd_peer_release("remote-user", "Meta_Hero", "metadata-session");
}

static void test_peer_capacity(void) {
    const char *session = "admission-session";
    char character[MCD_ID_CAP];
    cJSON *atomic = cJSON_CreateArray();
    assert(atomic && cJSON_AddItemToArray(atomic, admission_descriptor("atomic-one", session)) &&
           cJSON_AddItemToArray(atomic, admission_descriptor("atomic-two", session)));
    random_fail_after = 2;
    assert(mcd_peer_register_grants("remote-user", session, atomic) == -1);
    assert(random_fail_after == 0);
    int initial_calls = peer_calls;
    call("GET", MCD_GAME_CHARACTER "atomic-one", NULL, 404);
    assert(peer_calls == initial_calls);
    assert(cJSON_ReplaceItemInObjectCaseSensitive(cJSON_GetArrayItem(atomic, 1), "grant",
                                                 cJSON_CreateString("invalid")));
    assert(mcd_peer_register_grants("remote-user", session, atomic) == -1);
    call("GET", MCD_GAME_CHARACTER "atomic-one", NULL, 404);
    assert(peer_calls == initial_calls);
    cJSON_Delete(atomic);
    for (unsigned i = 0; i < MCD_PEER_CHARACTERS_MAX - 1; ++i) {
        snprintf(character, sizeof(character), "retained-hero-%u", i);
        cJSON *descriptor = admission_descriptor(character, session);
        assert(mcd_peer_register("remote-user", character, session, descriptor) == 0);
        cJSON_Delete(descriptor);
    }
    cJSON *batch = cJSON_CreateArray();
    assert(batch && cJSON_AddItemToArray(batch, admission_descriptor("new-one", session)) &&
           cJSON_AddItemToArray(batch, admission_descriptor("new-two", session)));
    assert(mcd_peer_register_grants("remote-user", session, batch) == -1);
    int before = peer_calls;
    call("GET", MCD_GAME_CHARACTER "new-one", NULL, 404);
    assert(peer_calls == before); /* No partial admission at capacity. */
    mcd_peer_release("remote-user", "retained-hero-0", session);
    assert(mcd_peer_register_grants("remote-user", session, batch) == 0);
    cJSON_Delete(batch);
    cJSON *overflow = admission_descriptor("overflow-hero", session);
    assert(mcd_peer_register("remote-user", "overflow-hero", session, overflow) == -1);
    cJSON_Delete(overflow);
    peer_clock_offset += 1001;
    cJSON *after_expiry = admission_descriptor("after-expiry", session);
    assert(mcd_peer_register("third-console", "after-expiry", session, after_expiry) == 0);
    cJSON_Delete(after_expiry);
    int after_reap = peer_calls;
    call("GET", MCD_GAME_CHARACTER "new-one", NULL, 404);
    assert(peer_calls == after_reap);
    mcd_peer_forget("remote-user");
    mcd_peer_forget("third-console");
    clock_offset = 0;
    peer_clock_offset = 0;
}

/* The world body is dressed from the save, so a menu skin change must reach it. */
static void test_loadout_dresses_save(void) {
    static const char saved[] = "{\"CharacterSaveV1\":{\"Metadata\":{\"level\":1},"
        "\"Cosmetics\":{\"Cosmetics\":{\"SW.Pet\":{\"TypeTag\":\"SW.Pet.Fox\"},\"SW.Skin\":{\"TypeTag\":\"SW.Skin.Valorie\"}}},"
        "\"Inventory\":{\"Entries\":[{\"SW.Skin\":{\"TypeTag\":\"SW.Skin.Valorie\"}}]}}}";
    static const char worn[] = "{\"CharacterSaveV1\":{\"Metadata\":{\"level\":1},"
        "\"Cosmetics\":{\"Cosmetics\":{\"SW.Pet\":{\"TypeTag\":\"SW.Pet.Fox\"},\"SW.Skin\":{\"TypeTag\":\"SW.Skin.Brown\"}}},"
        "\"Inventory\":{\"Entries\":[{\"SW.Skin\":{\"TypeTag\":\"SW.Skin.Valorie\"}}]}}}";
    char url[256];
    call("POST", "/spicewood/characters/online",
         "{\"id\":\"dressed\",\"playerType\":\"PLAYER\",\"data\":\"\",\"skin\":\"SW.Skin.Valorie\"}", 200);
    get_url(url);
    call("PUT", url, saved, 201);
    expect_blob(url, saved);
    call("PUT", "/spicewood/characters/loadout",
         "{\"characterId\":\"dressed\",\"loadout\":{\"type\":\"SW.Skin\",\"value\":\"SW.Skin.Brown\"}}", 200);
    expect_blob(url, worn);
    call("PUT", "/spicewood/characters/loadout",
         "{\"characterId\":\"dressed\",\"loadout\":{\"type\":\"SW.Skin\",\"value\":\"x\\\",\\\"y\"}}", 200);
    expect_blob(url, saved); /* A value that is not a tag never enters the save. */
    /* The place for the statistics is a tag or nothing. */
    static const char *const places[][2] = {{"SW.Area.Plains.A1", "SW.Area.Plains.A1"}, {"SW.Area.", ""}, {"Home of Bob", ""},
        {"SW.Area.a\\\",\\\"b", ""}, {"SW.Area.xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx", ""}};
    call("PUT", "/spicewood/profiles/characters/primary", "{\"characterId\":\"dressed\",\"userType\":\"MAIN\"}", 200);
    for (size_t i = 0; i < sizeof(places) / sizeof(*places); ++i) {
        char save[300], area[MCD_AREA_CAP]; int story, level, difficulty;
        snprintf(save, sizeof(save), "{\"CharacterSaveV1\":{\"MetaData\":{\"Level\":7,\"CurrentLocation\":\"%s\"}}}", places[i][0]);
        call("PUT", strstr(url, "/blob/"), save, 201);
        mcd_character_traits(&story, &level, &difficulty, area);
        assert(level == 7 && !strcmp(area, places[i][1]));
    }
    call("DELETE", "/spicewood/characters/id/dressed", NULL, 200);
    dispose();
}

static void test_symlink_paths(const char *root) {
    char path[1024], target[1024];
    snprintf(path, sizeof(path), "%s/link", root);
    assert(symlink(host_dir, path) == 0);
    snprintf(mcd_cfg.data_dir, sizeof(mcd_cfg.data_dir), "%s", path);
    assert(mcd_characters_init() == -1);
    snprintf(path, sizeof(path), "%s/unsafe", root);
    assert(mkdir(path, 0777) == 0);
    snprintf(target, sizeof(target), "%s/unsafe/characters", root);
    char host_characters[1024];
    snprintf(host_characters, sizeof(host_characters), "%s/characters", host_dir);
    assert(symlink(host_characters, target) == 0);
    snprintf(mcd_cfg.data_dir, sizeof(mcd_cfg.data_dir), "%s", path);
    assert(mcd_characters_init() == -1);
    assert(unlink(target) == 0 && rmdir(path) == 0);
    snprintf(path, sizeof(path), "%s/link", root);
    assert(unlink(path) == 0);
    use_store(host_dir);
    snprintf(path, sizeof(path), "%s/characters/index.json", host_dir);
    snprintf(target, sizeof(target), "%s/characters/index.held", host_dir);
    assert(rename(path, target) == 0 && symlink("index.held", path) == 0);
    assert(mcd_characters_init() == -1);
    assert(unlink(path) == 0 && rename(target, path) == 0);
    use_store(host_dir);
}

int main(void) {
    assert(mcd_mkdirs("build", 0700) == 0);
    char root[] = "build/characters-test-XXXXXX";
    assert(mkdtemp(root));
    /* Resolve the root so symlink tests do not accidentally make relative links. */
    char *absolute = realpath(root, NULL);
    assert(absolute);
    assert(snprintf(host_dir, sizeof(host_dir), "%s/host", absolute) < (int)sizeof(host_dir));
    assert(snprintf(owner_dir, sizeof(owner_dir), "%s/owner", absolute) < (int)sizeof(owner_dir));
    mcd_cfg.port = 18092;
    use_store(host_dir);
    test_local();
    test_retry_durability();
    test_limit_error();
    test_peer();
    test_harmful_saves();
    test_metadata_has_no_second_url();
    test_peer_capacity();
    test_loadout_dresses_save();
    test_symlink_paths(absolute);
    dispose();
    free(absolute);
    puts("PASS: character storage, durable owner forwarding, isolation and failures");
    return 0;
}
