#include "mcd.h"

#include <stdio.h>
#include <string.h>

/* This is a locally issued, syntactically JWT-shaped LAN credential, not a
 * credential for any public service. 4486cb0 decodes segment two; 4486ab0
 * extracts ns from compact JSON without verifying a signature. Keep ns first:
 * its deliberately small parser splits on commas and removes the last quote. */
static void base64url(char *dst, const unsigned char *src, size_t n)
{
    static const char alphabet[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    size_t i = 0, j = 0;
    while (i < n) {
        size_t left = n - i;
        unsigned x = (unsigned)src[i++] << 16;
        if (left > 1) x |= (unsigned)src[i++] << 8;
        if (left > 2) x |= src[i++];
        dst[j++] = alphabet[x >> 18];
        dst[j++] = alphabet[(x >> 12) & 63];
        if (left > 1) dst[j++] = alphabet[(x >> 6) & 63];
        if (left > 2) dst[j++] = alphabet[x & 63];
    }
    dst[j] = '\0';
}

static cJSON *local_login(void)
{
    char payload[256], encoded[344], token[480];
    /* Identity is generated locally and restricted to the safe-id alphabet. */
    if (!mcd_safe_id(mcd_self.id) || !mcd_self.token[0]) return NULL;
    int n = snprintf(payload, sizeof(payload),
                     "{\"ns\":\"%s\",\"exp\":%lld,\"lan\":true}",
                     mcd_self.id, (long long)mcd_now() + 31536000);
    if (n < 0 || (size_t)n >= sizeof(payload)) return NULL;
    base64url(encoded, (const unsigned char *)payload, (size_t)n);
    n = snprintf(token, sizeof(token),
                 "eyJhbGciOiJub25lIiwidHlwIjoiTEFOIn0.%s.%s", encoded, mcd_self.token);
    if (n < 0 || (size_t)n >= sizeof(token)) return NULL;
    cJSON *out = cJSON_CreateObject();
    if (!out) return NULL;
    /* Despite its wire name, userName becomes the primary SPICEWOOD net-id
     * (5dfe690/5dfffb0). The identity map uses ns, so both must be the stable
     * owner ID. Human-readable mcd_self.name remains display metadata only. */
    if (!cJSON_AddStringToObject(out, "userName", mcd_self.id) ||
        !cJSON_AddStringToObject(out, "access_token", token) ||
        !cJSON_AddNumberToObject(out, "expires_in", 31536000) ||
        !cJSON_AddStringToObject(out, "user_hash", mcd_self.id)) {
        cJSON_Delete(out);
        return NULL;
    }
    return out;
}

static cJSON *playfab_envelope(bool login)
{
    cJSON *out = cJSON_CreateObject(), *data = NULL;
    if (!out || !cJSON_AddNumberToObject(out, "code", 200) ||
        !cJSON_AddStringToObject(out, "status", "OK") ||
        !(data = cJSON_AddObjectToObject(out, "data"))) goto fail;
    if (!login) {
        if (!cJSON_AddArrayToObject(data, "QosServers")) goto fail;
        return out;
    }
    /* The native 4c259f0->4c25cb0 parser requires these objects even for PSN.
     * XboxInfo must be absent, not null/empty: a present value requires both
     * XboxUserId and XboxUserSandbox, neither of which this LAN login invents. */
    cJSON *entity_token, *entity, *info;
    if (!(info = cJSON_AddObjectToObject(data, "InfoResultPayload")) ||
        !cJSON_AddObjectToObject(info, "AccountInfo") ||
        !cJSON_AddStringToObject(data, "SessionTicket", mcd_self.token) ||
        !cJSON_AddStringToObject(data, "PlayFabId", mcd_self.id) ||
        !(entity_token = cJSON_AddObjectToObject(data, "EntityToken")) ||
        !cJSON_AddStringToObject(entity_token, "EntityToken", mcd_self.token) ||
        !cJSON_AddStringToObject(entity_token, "TokenExpiration", "2099-01-01T00:00:00Z") ||
        !(entity = cJSON_AddObjectToObject(entity_token, "Entity")) ||
        !cJSON_AddStringToObject(entity, "Id", mcd_self.id) ||
        !cJSON_AddStringToObject(entity, "Type", "title_player_account")) goto fail;
    return out;
fail:
    cJSON_Delete(out);
    return NULL;
}

bool mcd_login_route(const mcd_request *req, mcd_response *res)
{
    bool playfab = !strcmp(req->path, "/Client/LoginWithPSN");
    bool qos = !strcmp(req->path, "/MultiplayerServer/ListQosServersForTitle");
    bool service = !strcmp(req->path, "/spicewood/dev/login/playfab") ||
                   !strcmp(req->path, "/dev/spicewoodlogin/internal/login/playfab") ||
                   !strcmp(req->path, "/login/playfab");
    if (!playfab && !qos && !service) return false;
    if (!req->loopback) {
        mcd_error(res, 403, "FORBIDDEN", "Game login is loopback-only");
        return true;
    }
    if (strcmp(req->method, "POST")) {
        mcd_error(res, 405, "INVALID_REQUEST", "POST required");
        return true;
    }
    cJSON *body = mcd_parse_body(req);
    if (!cJSON_IsObject(body)) {
        cJSON_Delete(body);
        mcd_error(res, 400, "INVALID_REQUEST", "JSON object required");
        return true;
    }
    cJSON_Delete(body);
    cJSON *out = service ? local_login() : playfab_envelope(playfab);
    if (!out) mcd_error(res, 500, "INTERNAL", "Cannot create local credentials");
    else mcd_json(res, 200, out);
    return true;
}
