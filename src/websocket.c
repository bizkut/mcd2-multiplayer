#include "transport.h"
#include "mbedtls/base64.h"
#include "mbedtls/sha1.h"

#include <errno.h>
#include <limits.h>
#include <math.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>

#define QUEUE_MAX 64
#define QUEUE_BYTES (1024u * 1024u)
#ifndef MCD_WS_PING_MS
#define MCD_WS_PING_MS 30000
#endif
#ifndef MCD_WS_PONG_MS
#define MCD_WS_PONG_MS 10000
#endif
struct queued { char *text; size_t size; int sequence; };
/* Lock order is send_mu then state_mu. Never hold state_mu over I/O or callbacks. */
static pthread_mutex_t send_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t state_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t lifecycle_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t lifecycle_ready = PTHREAD_COND_INITIALIZER;
static pthread_t lifecycle_thread;
static bool lifecycle_started, lifecycle_stopped, lifecycle_pending, lifecycle_connected;
static unsigned long lifecycle_generation;
static const char *lifecycle_party_type = "PRIVATE";
static struct queued queue[QUEUE_MAX];
static size_t queue_count, queue_bytes;
static int sequence, current_fd = -1;
static unsigned long generation;
static char connection_id[37], reconnect_token[MCD_TOKEN_CAP];

/* One coalescing presence worker. No transport lock covers party callbacks or
   LAN I/O, and the socket reader starts immediately after the 101. */
static void *presence_worker(void *unused) {
    (void)unused;
    pthread_mutex_lock(&lifecycle_mu);
    while (!lifecycle_stopped) {
        while (!lifecycle_pending && !lifecycle_stopped)
            pthread_cond_wait(&lifecycle_ready, &lifecycle_mu);
        if (lifecycle_stopped) break;
        unsigned long own = lifecycle_generation;
        bool connected = lifecycle_connected;
        const char *party_type = lifecycle_party_type;
        lifecycle_pending = false;
        pthread_mutex_unlock(&lifecycle_mu);
        pthread_mutex_lock(&state_mu);
        bool current = own == generation && connected == (current_fd >= 0);
        pthread_mutex_unlock(&state_mu);
        if (current) {
            if (connected) mcd_party_connected(party_type);
            else mcd_party_disconnected();
        }
        pthread_mutex_lock(&lifecycle_mu);
    }
    pthread_mutex_unlock(&lifecycle_mu);
    return NULL;
}
static int presence_start(void) {
    pthread_mutex_lock(&lifecycle_mu);
    int result = lifecycle_stopped ? -1 : 0;
    if (!result && !lifecycle_started) {
        result = pthread_create(&lifecycle_thread, NULL, presence_worker, NULL);
        if (!result) lifecycle_started = true;
    }
    pthread_mutex_unlock(&lifecycle_mu);
    return result;
}
static void presence_changed(unsigned long own, bool connected, const char *party_type) {
    pthread_mutex_lock(&lifecycle_mu);
    if (!lifecycle_stopped && (!lifecycle_pending || own >= lifecycle_generation)) {
        lifecycle_generation = own; lifecycle_connected = connected; lifecycle_pending = true;
        lifecycle_party_type = party_type ? party_type : "PRIVATE";
        pthread_cond_signal(&lifecycle_ready);
    }
    pthread_mutex_unlock(&lifecycle_mu);
}
void mcd_ws_stop(void) {
    pthread_mutex_lock(&lifecycle_mu);
    lifecycle_stopped = true;
    bool join = lifecycle_started;
    pthread_cond_broadcast(&lifecycle_ready);
    pthread_mutex_unlock(&lifecycle_mu);
    if (join) pthread_join(lifecycle_thread, NULL);
}

static int frame(int fd, unsigned opcode, const void *body, size_t size) {
    unsigned char header[10] = { (unsigned char)(0x80 | opcode), 0 };
    size_t n = 2;
    if (size < 126) header[1] = (unsigned char)size;
    else if (size <= 65535) { header[1] = 126; header[2] = (unsigned char)(size >> 8); header[3] = (unsigned char)size; n = 4; }
    else {
        header[1] = 127; n = 10;
        for (size_t i = 0; i < 8; ++i) header[2 + i] = (unsigned char)((uint64_t)size >> (56 - i * 8));
    }
    int64_t deadline = mcd_deadline(5000);
    return mcd_send_all(fd, header, n, deadline) || mcd_send_all(fd, body, size, deadline) ? -1 : 0;
}
static void clear_queue(void) {
    for (size_t i = 0; i < queue_count; ++i) free(queue[i].text);
    queue_count = queue_bytes = 0;
}
int mcd_ws_event(const char *topic, const char *event, const cJSON *body) {
    char *inner = cJSON_PrintUnformatted(body);
    cJSON *message = cJSON_CreateObject(), *data = cJSON_CreateObject();
    if (!inner || !message || !data) { free(inner); cJSON_Delete(message); cJSON_Delete(data); return -1; }
    cJSON_AddStringToObject(message, "type", "message");
    cJSON_AddStringToObject(data, "topic", topic); cJSON_AddStringToObject(data, "event", event);
    cJSON_AddStringToObject(data, "body", inner); free(inner);
    cJSON_AddItemToObject(message, "data", data);
    pthread_mutex_lock(&send_mu); pthread_mutex_lock(&state_mu);
    if (sequence == INT_MAX || queue_count == QUEUE_MAX) {
        int fd = current_fd;
        pthread_mutex_unlock(&state_mu);
        /* Do not silently drop a reliable event. Force a fresh party snapshot. */
        if (fd >= 0) {
            const unsigned char code[2] = { 3, 240 }; /* 1008: fresh snapshot required */
            frame(fd, 8, code, sizeof(code)); shutdown(fd, SHUT_RDWR);
        }
        pthread_mutex_unlock(&send_mu); cJSON_Delete(message); return -1;
    }
    cJSON_AddNumberToObject(message, "sequenceId", sequence + 1);
    char *text = cJSON_PrintUnformatted(message); cJSON_Delete(message);
    size_t size = text ? strlen(text) : 0;
    if (!text || size > QUEUE_BYTES - queue_bytes) {
        int fd = current_fd;
        pthread_mutex_unlock(&state_mu);
        if (fd >= 0) {
            const unsigned char code[2] = { 3, 240 };
            frame(fd, 8, code, sizeof(code)); shutdown(fd, SHUT_RDWR);
        }
        pthread_mutex_unlock(&send_mu); free(text); return -1;
    }
    queue[queue_count++] = (struct queued){ text, size, ++sequence }; queue_bytes += size;
    int fd = current_fd;
    pthread_mutex_unlock(&state_mu);
    int result = fd < 0 ? -1 : frame(fd, 1, text, size);
    if (result && fd >= 0) shutdown(fd, SHUT_RDWR);
    pthread_mutex_unlock(&send_mu); return result;
}
static bool has_token(const char *header, const char *token, bool insensitive) {
    size_t n = strlen(token);
    for (const char *p = header; *p;) {
        while (*p == ' ' || *p == '\t' || *p == ',') ++p;
        const char *end = strchr(p, ','); if (!end) end = p + strlen(p);
        const char *trim = end; while (trim > p && (trim[-1] == ' ' || trim[-1] == '\t')) --trim;
        if ((size_t)(trim - p) == n && !(insensitive ? strncasecmp(p, token, n) : strncmp(p, token, n))) return true;
        p = *end ? end + 1 : end;
    }
    return false;
}
static int control(unsigned long own, int fd, unsigned opcode, const void *body, size_t size) {
    pthread_mutex_lock(&send_mu); pthread_mutex_lock(&state_mu);
    bool current = own == generation && current_fd == fd;
    pthread_mutex_unlock(&state_mu);
    int result = current ? frame(fd, opcode, body, size) : -1;
    pthread_mutex_unlock(&send_mu); return result;
}
static void close_code(unsigned long own, int fd, unsigned code) {
    unsigned char body[2] = { (unsigned char)(code >> 8), (unsigned char)code };
    control(own, fd, 8, body, sizeof(body));
}
static bool valid_close(const unsigned char *body, size_t size) {
    if (!size) return true;
    if (size < 2 || !mcd_utf8(body + 2, size - 2)) return false;
    unsigned code = (unsigned)body[0] * 256 + body[1];
    return (code >= 3000 && code <= 4999) ||
        (code >= 1000 && code <= 1014 && code != 1004 && code != 1005 && code != 1006);
}
static int message(unsigned long own, int fd, unsigned char *body, size_t size) {
    if (!mcd_utf8(body, size)) return 1007;
    cJSON *json = mcd_parse_json(body, size);
    if (!cJSON_IsObject(json)) { cJSON_Delete(json); return 1007; }
    const char *type = mcd_js(json, "type");
    if (!strcasecmp(type, "sequenceAck")) {
        cJSON *ack = cJSON_GetObjectItemCaseSensitive(json, "sequenceId");
        if (!cJSON_IsNumber(ack) || !__builtin_isfinite(ack->valuedouble) || ack->valuedouble < 0 ||
            ack->valuedouble > INT_MAX || floor(ack->valuedouble) != ack->valuedouble) { cJSON_Delete(json); return 1008; }
        pthread_mutex_lock(&send_mu); pthread_mutex_lock(&state_mu);
        if (own == generation && current_fd == fd && ack->valueint <= sequence) {
            size_t remove = 0;
            while (remove < queue_count && queue[remove].sequence <= ack->valueint) {
                queue_bytes -= queue[remove].size; free(queue[remove].text); ++remove;
            }
            if (remove) { memmove(queue, queue + remove, (queue_count - remove) * sizeof(queue[0])); queue_count -= remove; }
        }
        pthread_mutex_unlock(&state_mu); pthread_mutex_unlock(&send_mu);
    } else if (!strcasecmp(type, "ping")) {
        static const char pong[] = "{\"type\":\"pong\"}";
        if (control(own, fd, 1, pong, sizeof(pong) - 1)) { cJSON_Delete(json); return 1001; }
    }
    cJSON_Delete(json); return 0;
}
bool mcd_ws_parse_options(const mcd_request *req, mcd_ws_options *options) {
    memset(options, 0, sizeof(*options));
    options->party_type = "PRIVATE";
    char requested[96];
    options->have_party_type = mcd_query_get(req, "partyType", requested, sizeof(requested));
    options->have_id = mcd_query_get(req, "awps_connection_id", options->connection_id, sizeof(options->connection_id));
    options->have_token = mcd_query_get(req, "awps_reconnection_token", options->reconnection_token, sizeof(options->reconnection_token));
    size_t fields = req->query[0] ? 1 : 0;
    for (const char *p = req->query; *p; ++p) if (*p == '&') ++fields;
    if (fields != (size_t)options->have_party_type + options->have_id + options->have_token) return false;
    if (!options->have_party_type) return true;
    static const char prefix[] = "ESpicewoodPartyType::";
    const char *name = requested;
    if (!strncmp(name, prefix, sizeof(prefix) - 1)) name += sizeof(prefix) - 1;
    static const char *const names[] = {"PUBLIC", "FRIENDS", "PRIVATE", "LOCKED"};
    for (size_t i = 0; i < sizeof(names) / sizeof(*names); ++i)
        if (!strcmp(name, names[i])) { options->party_type = names[i]; return true; }
    return false;
}

void mcd_ws_stream(const mcd_request *req, mcd_response *res, mcd_stream *stream) {
    if (!req->loopback) { mcd_error(res, 403, "local_only", "Loopback required"); return; }
    const char *key = mcd_header_get(req, "Sec-WebSocket-Key");
    unsigned char decoded[32]; size_t decoded_len = 0;
    unsigned char canonical[32]; size_t canonical_len = 0;
    if (strcmp(req->method, "GET") || req->body_len || strcasecmp(mcd_header_get(req, "Upgrade"), "websocket") ||
        !has_token(mcd_header_get(req, "Connection"), "Upgrade", true) || strcmp(mcd_header_get(req, "Sec-WebSocket-Version"), "13") ||
        !has_token(mcd_header_get(req, "Sec-WebSocket-Protocol"), MCD_WS_PROTOCOL, false) || strlen(key) != 24 ||
        mbedtls_base64_decode(decoded, sizeof(decoded), &decoded_len, (const unsigned char *)key, strlen(key)) || decoded_len != 16 ||
        mbedtls_base64_encode(canonical, sizeof(canonical), &canonical_len, decoded, decoded_len) ||
        canonical_len != strlen(key) || memcmp(canonical, key, canonical_len)) {
        mcd_error(res, 400, "websocket", "Invalid websocket handshake"); return;
    }
    mcd_ws_options options;
    if (!mcd_ws_parse_options(req, &options)) {
        mcd_error(res, 400, "party_type", "Invalid websocket connection options"); return;
    }
    const char *old_id = options.connection_id, *old_token = options.reconnection_token;
    bool have_id = options.have_id, have_token = options.have_token;
    bool invalid_reconnect = have_id != have_token;
    char input[128]; snprintf(input, sizeof(input), "%s258EAFA5-E914-47DA-95CA-C5AB0DC85B11", key);
    unsigned char digest[20], accept[32]; size_t accept_len;
    if (mbedtls_sha1((const unsigned char *)input, strlen(input), digest) ||
        mbedtls_base64_encode(accept, sizeof(accept), &accept_len, digest, sizeof(digest))) {
        mcd_error(res, 500, "websocket", "Handshake unavailable"); return;
    }
    char handshake[512];
    int n = snprintf(handshake, sizeof(handshake), "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %.*s\r\nSec-WebSocket-Protocol: %s\r\n\r\n", (int)accept_len, accept, MCD_WS_PROTOCOL);
    mcd_log("ws", "loopback handshake accepted");
    if (presence_start()) { mcd_error(res, 503, "websocket", "Presence worker unavailable"); return; }
    pthread_mutex_lock(&send_mu); pthread_mutex_lock(&state_mu);
    if (invalid_reconnect || (have_id && (strcmp(old_id, connection_id) || !mcd_secret_equal(old_token, reconnect_token)))) {
        pthread_mutex_unlock(&state_mu); pthread_mutex_unlock(&send_mu);
        /* Stale credentials after a payload handoff must clear the game's
           reconnect state. An HTTP 403 would make it retry forever. */
        res->upgraded = true;
        if (!mcd_send_all(req->fd, handshake, (size_t)n, mcd_deadline(5000))) {
            const unsigned char code[2] = { 3, 240 };
            frame(req->fd, 8, code, sizeof(code));
        }
        return;
    }
    if (!have_id) {
        mcd_uuid(connection_id);
        if (!connection_id[0] || mcd_random_hex(reconnect_token, 32)) {
            pthread_mutex_unlock(&state_mu); pthread_mutex_unlock(&send_mu);
            mcd_error(res, 500, "websocket", "Identity unavailable"); return;
        }
        clear_queue(); sequence = 0;
    }
    int previous = current_fd; current_fd = req->fd; unsigned long own = ++generation;
    char id[37], token[MCD_TOKEN_CAP]; strcpy(id, connection_id); strcpy(token, reconnect_token);
    pthread_mutex_unlock(&state_mu);
    if (previous >= 0) shutdown(previous, SHUT_RDWR);
    res->upgraded = true;
    int failed = mcd_send_all(req->fd, handshake, (size_t)n, mcd_deadline(5000));
    char connected[256]; n = snprintf(connected, sizeof(connected), "{\"type\":\"system\",\"event\":\"connected\",\"connectionId\":\"%s\",\"reconnectionToken\":\"%s\"}", id, token);
    if (!failed) failed = frame(req->fd, 1, connected, (size_t)n);
    mcd_log("ws", "connected frame %s", failed ? "failed" : "sent");
    /* send_mu keeps ack removal/event appends from invalidating replay pointers. */
    if (!failed) {
        for (size_t i = 0; i < queue_count; ++i)
            if (frame(req->fd, 1, queue[i].text, queue[i].size)) { failed = -1; break; }
    }
    pthread_mutex_unlock(&send_mu);
    if (!failed) presence_changed(own, true, options.party_type);
    int64_t next_ping = mcd_deadline(MCD_WS_PING_MS), pong_until = 0;
    unsigned char ping_body[4] = {0}; uint32_t ping_id = 0;
    unsigned char *body = NULL; size_t size = 0, capacity = 0; bool fragmented = false;
    while (!failed) {
        unsigned char h[2], extra[8], mask[4];
        int64_t now = mcd_deadline(0);
        if (pong_until && now >= pong_until) { close_code(own, req->fd, 1001); break; }
        if (!pong_until && now >= next_ping) {
            ++ping_id;
            for (size_t i = 0; i < sizeof(ping_body); ++i) ping_body[i] = (unsigned char)(ping_id >> (i * 8));
            if (control(own, req->fd, 9, ping_body, sizeof(ping_body))) break;
            pong_until = mcd_deadline(MCD_WS_PONG_MS);
        }
        int64_t idle_deadline = pong_until ? pong_until : next_ping;
        ssize_t first = mcd_stream_recv(stream, h, 1, idle_deadline);
        if (first < 0 && errno == ETIMEDOUT) continue;
        if (first != 1) break;
        int64_t deadline = mcd_deadline(10000);
        if (mcd_stream_read(stream, h + 1, 1, deadline)) break;
        bool fin = (h[0] & 0x80) != 0; unsigned opcode = h[0] & 15;
        uint64_t length = h[1] & 127;
        if ((h[0] & 0x70) || !(h[1] & 0x80) || (opcode != 0 && opcode != 1 && opcode != 2 && opcode != 8 && opcode != 9 && opcode != 10)) { close_code(own, req->fd, 1002); break; }
        if (length == 126) {
            if (mcd_stream_read(stream, extra, 2, deadline)) break;
            length = (uint64_t)extra[0] * 256 + extra[1];
            if (length < 126) { close_code(own, req->fd, 1002); break; }
        } else if (length == 127) {
            if (mcd_stream_read(stream, extra, 8, deadline)) break;
            if (extra[0] & 128) { close_code(own, req->fd, 1002); break; }
            length = 0; for (size_t i = 0; i < 8; ++i) length = (length << 8) | extra[i];
            if (length <= 65535) { close_code(own, req->fd, 1002); break; }
        }
        if (opcode >= 8 && (!fin || length > 125)) { close_code(own, req->fd, 1002); break; }
        if (length > MCD_BODY_MAX || (opcode < 8 && length > MCD_BODY_MAX - size)) { close_code(own, req->fd, 1009); break; }
        if (mcd_stream_read(stream, mask, 4, deadline)) break;
        if (opcode >= 8) {
            unsigned char control_body[125];
            if (mcd_stream_read(stream, control_body, (size_t)length, deadline)) break;
            for (size_t i = 0; i < length; ++i) control_body[i] ^= mask[i % 4];
            if (opcode == 8) {
                if (!valid_close(control_body, (size_t)length)) close_code(own, req->fd, length >= 2 && !mcd_utf8(control_body + 2, (size_t)length - 2) ? 1007 : 1002);
                else control(own, req->fd, 8, control_body, (size_t)length);
                break;
            }
            if (opcode == 9 && control(own, req->fd, 10, control_body, (size_t)length)) break;
            if (opcode == 10 && pong_until && length == sizeof(ping_body) && !memcmp(control_body, ping_body, sizeof(ping_body))) {
                pong_until = 0; next_ping = mcd_deadline(MCD_WS_PING_MS);
            }
            continue;
        }
        if (opcode == 2) { close_code(own, req->fd, 1003); break; }
        if ((opcode == 0 && !fragmented) || (opcode != 0 && fragmented)) { close_code(own, req->fd, 1002); break; }
        size_t needed = size + (size_t)length;
        if (needed + 1 > capacity) {
            size_t grow = capacity ? capacity * 2 : 4096;
            if (grow < needed + 1) grow = needed + 1;
            if (grow > MCD_BODY_MAX + 1) grow = MCD_BODY_MAX + 1;
            unsigned char *new_body = realloc(body, grow);
            if (!new_body) { close_code(own, req->fd, 1011); break; }
            body = new_body; capacity = grow;
        }
        if (mcd_stream_read(stream, body + size, (size_t)length, deadline)) break;
        for (size_t i = 0; i < length; ++i) body[size + i] ^= mask[i % 4];
        size = needed; fragmented = !fin;
        if (fin) {
            int code = message(own, req->fd, body, size);
            if (code) { close_code(own, req->fd, (unsigned)code); break; }
            size = 0;
        }
    }
    free(body);
    pthread_mutex_lock(&send_mu); pthread_mutex_lock(&state_mu);
    bool current = own == generation && current_fd == req->fd;
    if (current) current_fd = -1;
    pthread_mutex_unlock(&state_mu); pthread_mutex_unlock(&send_mu);
    if (current) presence_changed(own, false, NULL);
}
void mcd_ws_serve(const mcd_request *req, mcd_response *res) {
    mcd_stream stream = { .fd = req->fd }; mcd_ws_stream(req, res, &stream);
}
