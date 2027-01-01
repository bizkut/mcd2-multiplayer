#include "mcd.h"
#include <assert.h>
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

mcd_config mcd_cfg;
mcd_identity mcd_self;
static cJSON *reply;

int64_t mcd_now(void) { return INT64_C(1800000000); }
bool mcd_safe_id(const char *s) {
    if (!s || !*s || strlen(s) >= MCD_ID_CAP) return false;
    for (; *s; ++s)
        if (!isalnum((unsigned char)*s) && *s != '-' && *s != '_') return false;
    return true;
}
cJSON *mcd_parse_body(const mcd_request *r) {
    return r->body ? cJSON_ParseWithLength((const char *)r->body, r->body_len) : NULL;
}
void mcd_json(mcd_response *r, int status, cJSON *owned) {
    r->status = status;
    reply = owned;
}
void mcd_error(mcd_response *r, int status, const char *code, const char *text) {
    (void)code; (void)text;
    r->status = status;
}

static void run(const char *path, const char *method, bool local,
                const char *body, int expected) {
    cJSON_Delete(reply);
    reply = NULL;
    mcd_request req = {.loopback = local};
    mcd_response res = {0};
    snprintf(req.path, sizeof(req.path), "%s", path);
    snprintf(req.method, sizeof(req.method), "%s", method);
    req.body = (unsigned char *)body;
    req.body_len = body ? strlen(body) : 0;
    assert(mcd_login_route(&req, &res));
    assert(res.status == expected);
}

static void assert_token(void) {
    const char *token = cJSON_GetObjectItemCaseSensitive(reply, "access_token")->valuestring;
    const char *payload = strchr(token, '.');
    assert(payload);
    const char *end = strchr(++payload, '.');
    assert(end && !strchr(end + 1, '.'));
    assert(!strcmp(end + 1, mcd_self.token));
    const char *alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    unsigned bits = 0, available = 0;
    char json[256];
    size_t n = 0;
    for (; payload < end; ++payload) {
        const char *symbol = strchr(alphabet, *payload);
        assert(symbol);
        bits = (bits << 6) | (unsigned)(symbol - alphabet);
        available += 6;
        if (available >= 8) {
            available -= 8;
            assert(n < sizeof(json) - 1);
            json[n++] = (char)(bits >> available);
        }
    }
    json[n] = '\0';
    assert(!strncmp(json, "{\"ns\":\"", 7));
    /* The game's compact ns reader requires a following comma. */
    const char *comma = strchr(json, ',');
    assert(comma && comma[-1] == '"');
    assert((size_t)(comma - json - 8) == strlen(mcd_self.id));
    assert(!memcmp(json + 7, mcd_self.id, strlen(mcd_self.id)));
    cJSON *claims = cJSON_Parse(json);
    assert(claims);
    const char *registered_id = cJSON_GetObjectItemCaseSensitive(claims, "ns")->valuestring;
    /* Native primary net-id setters 5dfe690/5dfffb0 use credentials' FIRST
     * FString via identity getter43e600; identity map4bba590 instead uses ns.
     * Model both consumers: display names must not split one owner into two
     * distinct SPICEWOOD identities or diverge from party/profile owner IDs. */
    const char *primary_id = cJSON_GetObjectItemCaseSensitive(reply, "userName")->valuestring;
    assert(!strcmp(primary_id, registered_id));
    assert(!strcmp(primary_id, cJSON_GetObjectItemCaseSensitive(reply, "user_hash")->valuestring));
    assert(!strcmp(registered_id, mcd_self.id));
    assert(cJSON_GetObjectItemCaseSensitive(claims, "exp")->valuedouble == (double)mcd_now() + 31536000);
    assert(cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(claims, "lan")));
    cJSON_Delete(claims);
}

typedef struct {
    const char *ticket, *playfab_id, *entity_token, *xbox_user, *xbox_sandbox;
} native_playfab_login;

/* Independent consumer model of NEW 4c25900->4c259f0->4c25cb0->4c25dc0,
   plus 4c26110. Missing XboxInfo is valid; present XboxInfo must decode fully.
   Extraction, not HTTP200 or mere JSON-field presence, is the success condition. */
static const char *native_string(const cJSON *object, const char *key) {
    const cJSON *value = cJSON_GetObjectItemCaseSensitive(object, key);
    return cJSON_IsString(value) ? value->valuestring : NULL;
}
static bool native_playfab_decode(const cJSON *root, native_playfab_login *out) {
    memset(out, 0, sizeof(*out));
    const cJSON *data = cJSON_GetObjectItemCaseSensitive(root, "data");
    const cJSON *info = cJSON_GetObjectItemCaseSensitive(data, "InfoResultPayload");
    const cJSON *account = cJSON_GetObjectItemCaseSensitive(info, "AccountInfo");
    if (!cJSON_IsObject(root) || !cJSON_IsObject(data) || !cJSON_IsObject(info) || !cJSON_IsObject(account)) return false;
    const cJSON *xbox = cJSON_GetObjectItemCaseSensitive(account, "XboxInfo");
    const char *xbox_user = NULL, *xbox_sandbox = NULL;
    if (xbox) {
        if (!cJSON_IsObject(xbox) || !(xbox_user = native_string(xbox, "XboxUserId")) ||
            !(xbox_sandbox = native_string(xbox, "XboxUserSandbox"))) return false;
    }
    const char *ticket = native_string(data, "SessionTicket");
    const char *id = native_string(data, "PlayFabId");
    const cJSON *entity = cJSON_GetObjectItemCaseSensitive(data, "EntityToken");
    const char *token = native_string(entity, "EntityToken");
    if (!ticket || !id || !cJSON_IsObject(entity) || !token) return false;
    *out = (native_playfab_login){ticket,id,token,xbox_user,xbox_sandbox};
    return true;
}

static cJSON *native_parent(cJSON *root, int level) {
    cJSON *data = cJSON_GetObjectItemCaseSensitive(root, "data");
    if (level == 0) return data;
    if (level == 1) return cJSON_GetObjectItemCaseSensitive(data, "InfoResultPayload");
    if (level == 2) return cJSON_GetObjectItemCaseSensitive(data, "EntityToken");
    return cJSON_GetObjectItemCaseSensitive(
        cJSON_GetObjectItemCaseSensitive(data, "InfoResultPayload"), "AccountInfo");
}
static void native_playfab_checks(void) {
    native_playfab_login decoded;
    assert(native_playfab_decode(reply, &decoded));
    assert(!strcmp(decoded.playfab_id, mcd_self.id));
    assert(!strcmp(decoded.ticket, mcd_self.token) && !strcmp(decoded.entity_token, mcd_self.token));
    assert(!decoded.xbox_user && !decoded.xbox_sandbox);

    static const struct { int level; const char *field; bool object; } required[] = {
        {0,"InfoResultPayload",true}, {1,"AccountInfo",true},
        {0,"SessionTicket",false}, {0,"PlayFabId",false},
        {0,"EntityToken",true}, {2,"EntityToken",false}
    };
    for (size_t i = 0; i < sizeof(required) / sizeof(required[0]); ++i) {
        for (int type = 0; type < 5; ++type) {
            cJSON *copy = cJSON_Duplicate(reply, true);
            assert(copy);
            cJSON *parent = native_parent(copy, required[i].level);
            cJSON_DeleteItemFromObjectCaseSensitive(parent, required[i].field);
            cJSON *bad = type == 1 ? cJSON_CreateNull() :
                         type == 2 ? cJSON_CreateArray() :
                         type == 3 ? cJSON_CreateNumber(7) :
                         type == 4 ? (required[i].object ? cJSON_CreateString("wrong") : cJSON_CreateObject()) : NULL;
            if (type) assert(bad && cJSON_AddItemToObject(parent, required[i].field, bad));
            assert(!native_playfab_decode(copy, &decoded));
            cJSON_Delete(copy);
        }
    }
    static const char *bad_xbox[] = {
        "null", "[]", "\"wrong\"", "{}", "{\"XboxUserId\":\"fixture\"}",
        "{\"XboxUserSandbox\":\"RETAIL\"}", "{\"XboxUserId\":7,\"XboxUserSandbox\":\"RETAIL\"}",
        "{\"XboxUserId\":\"fixture\",\"XboxUserSandbox\":null}"
    };
    for (size_t i = 0; i < sizeof(bad_xbox) / sizeof(bad_xbox[0]); ++i) {
        cJSON *copy = cJSON_Duplicate(reply, true);
        assert(copy);
        cJSON *xbox = cJSON_Parse(bad_xbox[i]);
        assert(xbox && cJSON_AddItemToObject(native_parent(copy, 3), "XboxInfo", xbox));
        assert(!native_playfab_decode(copy, &decoded));
        cJSON_Delete(copy);
    }
    cJSON *copy = cJSON_Duplicate(reply, true);
    cJSON *xbox = cJSON_Parse("{\"XboxUserId\":\"281474976710657\",\"XboxUserSandbox\":\"RETAIL\"}");
    assert(copy && xbox && cJSON_AddItemToObject(native_parent(copy, 3), "XboxInfo", xbox));
    assert(native_playfab_decode(copy, &decoded));
    assert(!strcmp(decoded.xbox_user, "281474976710657") && !strcmp(decoded.xbox_sandbox, "RETAIL"));
    cJSON_Delete(copy);
}

int main(void) {
    strcpy(mcd_self.name, "LAN \"owner\"");
    memset(mcd_self.token, 'a', 64);
    mcd_self.token[64] = '\0';
    const size_t lengths[] = {1, 2, 3, 36, MCD_ID_CAP - 1};
    const char *paths[] = {"/spicewood/dev/login/playfab", "/dev/spicewoodlogin/internal/login/playfab", "/login/playfab"};
    for (size_t i = 0; i < sizeof(lengths) / sizeof(lengths[0]); ++i) {
        memset(mcd_self.id, 'b', lengths[i]);
        mcd_self.id[lengths[i]] = '\0';
        for (size_t j = 0; j < sizeof(paths) / sizeof(paths[0]); ++j) {
            run(paths[j], "POST", true, "{}", 200);
            assert(cJSON_GetArraySize(reply) == 4);
            assert(!strcmp(cJSON_GetObjectItemCaseSensitive(reply, "user_hash")->valuestring, mcd_self.id));
            assert(cJSON_GetObjectItemCaseSensitive(reply, "expires_in")->valuedouble == 31536000);
            assert_token();
        }
    }
    run("/Client/LoginWithPSN", "POST", true, "{}", 200);
    native_playfab_checks();
    cJSON *data = cJSON_GetObjectItemCaseSensitive(reply, "data");
    assert(cJSON_IsObject(data));
    assert(!strcmp(cJSON_GetObjectItemCaseSensitive(data, "PlayFabId")->valuestring, mcd_self.id));
    cJSON *entity_token = cJSON_GetObjectItemCaseSensitive(data, "EntityToken");
    assert(!strcmp(cJSON_GetObjectItemCaseSensitive(entity_token, "EntityToken")->valuestring, mcd_self.token));
    cJSON *entity = cJSON_GetObjectItemCaseSensitive(entity_token, "Entity");
    assert(!strcmp(cJSON_GetObjectItemCaseSensitive(entity, "Id")->valuestring, mcd_self.id));
    run("/MultiplayerServer/ListQosServersForTitle", "POST", true, "{}", 200);
    data = cJSON_GetObjectItemCaseSensitive(reply, "data");
    assert(cJSON_IsArray(cJSON_GetObjectItemCaseSensitive(data, "QosServers")));
    assert(cJSON_GetArraySize(cJSON_GetObjectItemCaseSensitive(data, "QosServers")) == 0);
    run(paths[0], "POST", false, "{}", 403);
    run(paths[0], "GET", true, "{}", 405);
    run(paths[0], "POST", true, "[]", 400);
    run(paths[0], "POST", true, "not-json", 400);
    run(paths[0], "POST", true, NULL, 400);
    strcpy(mcd_self.id, "invalid/id");
    run(paths[0], "POST", true, "{}", 500);
    cJSON_Delete(reply);
    puts("login schema tests passed");
    return 0;
}
