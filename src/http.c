#include "transport.h"
#include "secure.h"
#include "keys.h"
#include "tracker.h"
#include "match.h"
#include "tunnel.h"
#include "abuse.h"
#include "mbedtls/platform_util.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define WORKERS 24
#define IO_TIMEOUT 10000
#ifndef MCD_TLS_HANDSHAKE_MS
#define MCD_TLS_HANDSHAKE_MS 5000 /* three round trips on a bad mobile connection */
#endif
static int listener = -1;
static atomic_bool stopping;
static pthread_mutex_t peers_mu = PTHREAD_MUTEX_INITIALIZER;
/* Stored fd+1; zero is an unused slot, including before listener startup. */
static int peer_fds[WORKERS + 8 + 3 * MCD_PAIR_SLOTS];
static pthread_mutex_t workers_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t workers_idle = PTHREAD_COND_INITIALIZER;
static int workers[WORKERS];
static unsigned active, remote_active;
static bool remote_worker[WORKERS];
static uint32_t worker_ip[WORKERS];
static bool worker_known[WORKERS];
static _Atomic int64_t next_try[MCD_PAIR_SLOTS];
static atomic_uint refused[MCD_PAIR_SLOTS];
static _Atomic int64_t refused_at[MCD_PAIR_SLOTS];
/* Idle connections that unreachable peers opened to us. Each carries one request
 * of ours at a time and is parked again after the reply; the peer replaces one
 * that closes. Nobody else touches a parked fd. */
#define PARK_PATH "/peer/park"
#define CONTACT_PATH "/peer/pair"
#define CONTACT_BODY 256
#define PEER_BODY_MAX (64u * 1024)
#define PARK_LINKS 3
#define PARK_MAX (PARK_LINKS * MCD_PAIR_SLOTS) /* so a live pair always finds room */
#define PARK_WAIT_MS 4000
#define PARK_LIFE_MS 60000 /* renewed before routers forget an idle connection */
#define LINK_IDLE_MS 30000
/* After three failed handshakes in a row our key is probably no longer known there;
 * going on would get our address blocked. */
#define REFUSED_MAX 3
#define REFUSED_MS 30000
static struct { int fd; int64_t since; char peer[MCD_ID_CAP]; } parked[PARK_MAX];
static pthread_mutex_t parked_mu = PTHREAD_MUTEX_INITIALIZER;
static atomic_uint dialers;
/* Mobile networks start dropping new connections when we open several a second,
 * so a dialing console keeps one connection to each peer for its own requests. */
static struct { int fd; bool open; } idle_links[MCD_PAIR_SLOTS];

int64_t mcd_deadline(unsigned milliseconds) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000 + milliseconds;
}
int mcd_wait_fd(int fd, short events, int64_t deadline) {
    for (;;) {
        if (stopping) { errno = ECANCELED; return -1; }
        int64_t left = deadline - mcd_deadline(0);
        if (left <= 0) { errno = ETIMEDOUT; return -1; }
        struct pollfd p = { .fd = fd, .events = events };
        int n = poll(&p, 1, left > 200 ? 200 : (int)left);
        if (n < 0 && errno == EINTR) continue;
        if (n == 0 && left > 200) continue;
        if (n > 0 && (p.revents & events)) return 0;
        if (n == 0) errno = ETIMEDOUT;
        else if (n > 0) errno = ECONNRESET;
        return -1;
    }
}
int mcd_socket_init(int fd) {
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0 ||
        fcntl(fd, F_SETFD, FD_CLOEXEC) < 0) return -1;
#ifdef SO_NOSIGPIPE
    int yes = 1;
    if (setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &yes, sizeof(yes))) return -1;
#endif
    return 0;
}
int mcd_send_all(int fd, const void *buf, size_t size, int64_t deadline) {
    const unsigned char *p = buf;
    while (size) {
        if (mcd_tls_active(fd)) {
            ssize_t n = mcd_tls_write(fd, p, size, deadline);
            if (n <= 0) return -1;
            p += n; size -= (size_t)n;
            continue;
        }
#ifdef MSG_NOSIGNAL
        ssize_t n = send(fd, p, size, MSG_NOSIGNAL);
#else
        ssize_t n = send(fd, p, size, 0);
#endif
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            if (mcd_wait_fd(fd, POLLOUT, deadline)) return -1;
            continue;
        }
        if (n <= 0) return -1;
        p += n; size -= (size_t)n;
        if (mcd_deadline(0) >= deadline) { errno = ETIMEDOUT; return -1; }
    }
    return 0;
}
ssize_t mcd_stream_recv(mcd_stream *s, void *buf, size_t size, int64_t deadline) {
    if (s->pending_len) {
        size_t n = size < s->pending_len ? size : s->pending_len;
        memcpy(buf, s->pending, n); s->pending += n; s->pending_len -= n;
        return (ssize_t)n;
    }
    if (mcd_tls_active(s->fd)) return mcd_tls_read(s->fd, buf, size, deadline);
    for (;;) {
        if (mcd_wait_fd(s->fd, POLLIN, deadline)) return -1;
        ssize_t n = recv(s->fd, buf, size, 0);
        if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) continue;
        return n;
    }
}
int mcd_stream_read(mcd_stream *s, void *buf, size_t size, int64_t deadline) {
    unsigned char *p = buf;
    while (size) {
        ssize_t n = mcd_stream_recv(s, p, size, deadline);
        if (n <= 0) return -1;
        p += n; size -= (size_t)n;
    }
    return 0;
}
static int hex(unsigned char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}
static bool decode(const char *p, size_t n, char *out, size_t cap, bool plus) {
    size_t j = 0;
    for (size_t i = 0; i < n; ++i) {
        unsigned char c = (unsigned char)p[i];
        if (c == '%') {
            if (i + 2 >= n || hex(p[i + 1]) < 0 || hex(p[i + 2]) < 0) return false;
            c = (unsigned char)(hex(p[i + 1]) * 16 + hex(p[i + 2])); i += 2;
        } else if (plus && c == '+') c = ' ';
        if (!c || c < 0x20 || c == 0x7f || j + 1 >= cap) return false;
        out[j++] = (char)c;
    }
    out[j] = 0;
    return mcd_utf8((const unsigned char *)out, j);
}
static bool peer_path(const char *p) { return !strcmp(p, "/peer") || !strncmp(p, "/peer/", 6); }
static bool authorize(const mcd_request *req, mcd_response *res) {
    if (!strcmp(req->path, "/healthz") && !strcmp(req->method, "GET")) {
        if (!req->body_len) return true;
        mcd_error(res, 400, "request", "Health requests cannot contain a body"); return false;
    }
    bool status_request = !strcmp(req->path, "/status");
    if (mcd_cfg.offline && !status_request) {
        mcd_error(res, 403, "offline", "Native offline mode does not provide game or peer APIs"); return false;
    }
    if (peer_path(req->path)) {
        if (req->peer_id[0] && mcd_pair_by_id(req->peer_id)) return true;
        mcd_error(res, 403, "peer_identity", "A paired TLS console identity is required"); return false;
    }
    if (!req->loopback) { mcd_error(res, 403, "local_only", "Loopback required"); return false; }
    if (mcd_tls_active(req->fd)) {
        mcd_error(res, 403, "peer_only", "TLS transport is reserved for peer control"); return false;
    }
    char authority[64]; snprintf(authority, sizeof(authority), "127.0.0.1:%d", mcd_cfg.port);
    if (strcmp(mcd_header_get(req, "Host"), authority)) {
        mcd_error(res, 403, "host", "Local game authority required"); return false;
    }
    const char *origin = mcd_header_get(req, "Origin");
    if (*origin) {
        if (!strncmp(origin, "http://", 7)) origin += 7;
        else if (!strncmp(origin, "ws://", 5)) origin += 5;
        /* Native libwebsockets may omit the port in Origin. Browsers cannot
           select this header, and no nonlocal authority is permitted. */
        if (strcmp(origin, authority) && strcmp(origin, "127.0.0.1")) {
            mcd_error(res, 403, "origin", "Local game origin required"); return false;
        }
    }
    if (status_request && req->body_len) {
        mcd_error(res, 400, "request", "Status requests cannot contain a body"); return false;
    }
    return true;
}
/* Identify an unknown loopback request without exposing values: content type,
 * user agent, and the top-level JSON object key names only. */
static void log_unknown_shape(const mcd_request *req) {
    if (!req->loopback) return;
    const char *ct = mcd_header_get(req, "Content-Type");
    const char *ua = mcd_header_get(req, "User-Agent");
    char keys[192] = "";
    size_t used = 0;
    cJSON *body = mcd_parse_body(req);
    if (cJSON_IsObject(body)) {
        const cJSON *item;
        unsigned count = 0;
        cJSON_ArrayForEach(item, body) {
            if (count++ >= 8) break;
            const char *name = item->string ? item->string : "";
            size_t len = strlen(name);
            if (len > 24) len = 24;
            if (used + len + 2 >= sizeof(keys)) break;
            if (used) keys[used++] = ',';
            memcpy(keys + used, name, len);
            used += len;
            keys[used] = 0;
        }
    } else if (body) strcpy(keys, "<non-object>");
    else if (req->body_len) strcpy(keys, "<unparsed>");
    cJSON_Delete(body);
    mcd_log("http", "local unknown shape ct=%.48s ua=%.64s keys=[%s]",
            ct ? ct : "", ua ? ua : "", keys);
}
static void route_authorized(const mcd_request *req, mcd_response *res, mcd_stream *stream) {
    if (!strcmp(req->path, "/healthz") && !strcmp(req->method, "GET")) {
        mcd_json(res, 200, cJSON_CreateObject()); return;
    }
    if (peer_path(req->path)) {
        if (mcd_peer_character_route(req, res) || mcd_party_route(req, res)) return;
    } else {
        if (!strcmp(req->path, "/status")) {
            if (strcmp(req->method, "GET")) { mcd_error(res, 405, "method", "GET required"); return; }
            char current[256];
            mcd_patcher_status(current, sizeof(current));
            cJSON *obj = cJSON_CreateObject();
            if (!obj || !cJSON_AddStringToObject(obj, "patcher", current)) {
                cJSON_Delete(obj);
                mcd_error(res, 500, "status", "Status unavailable");
                return;
            }
            strcpy(res->headers, "Cache-Control: no-store\r\n");
            mcd_json(res, 200, obj);
            return;
        }
        if (!strcmp(req->path, MCD_WS_PATH "/negotiate") || !strcmp(req->path, "/websocket/server/negotiate")) {
            if (strcmp(req->method, "GET")) { mcd_error(res, 405, "method", "GET required"); return; }
            mcd_ws_options options;
            if (!mcd_ws_parse_options(req, &options) || options.have_id || options.have_token) {
                mcd_error(res, 400, "party_type", "Invalid initial party visibility"); return;
            }
            char url[160];
            snprintf(url, sizeof(url), "ws://127.0.0.1:%d%s%s%s", mcd_cfg.port, MCD_WS_PATH,
                     options.have_party_type ? "?partyType=" : "",
                     options.have_party_type ? options.party_type : "");
            cJSON *obj = cJSON_CreateObject(); cJSON_AddStringToObject(obj, "url", url); mcd_json(res, 200, obj); return;
        }
        if (!strcmp(req->path, MCD_WS_PATH)) { mcd_ws_stream(req, res, stream); return; }
        if (mcd_characters_route(req, res) || mcd_peer_character_route(req, res) ||
            mcd_party_route(req, res) || mcd_login_route(req, res)) return;
    }
    log_unknown_shape(req);
    mcd_error(res, 404, "not_found", "Unknown route");
}
void mcd_route_stream(const mcd_request *req, mcd_response *res, mcd_stream *stream) {
    if (authorize(req, res)) route_authorized(req, res, stream);
}
void mcd_route(const mcd_request *req, mcd_response *res) {
    mcd_stream stream = { .fd = req->fd }; mcd_route_stream(req, res, &stream);
}
static bool token_char(unsigned char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || strchr("!#$%&'*+-.^_`|~", c);
}
/* All framing is strict and one request per connection; no pipelining ambiguity. */
static int headers(mcd_stream *s, mcd_request *req, char *buf, int64_t deadline, bool response, int *status) {
    size_t used = 0, end_header = 0;
    for (;;) {
        if (used == MCD_HEADER_MAX) return 431;
        ssize_t count = mcd_stream_recv(s, buf + used, MCD_HEADER_MAX - used, deadline);
        if (count <= 0) return 400;
        size_t start = used > 3 ? used - 3 : 0;
        used += (size_t)count;
        for (size_t i = start; i + 4 <= used; ++i)
            if (!memcmp(buf + i, "\r\n\r\n", 4)) { end_header = i + 4; break; }
        if (end_header) break;
        if (memchr(buf, 0, used)) return 400;
    }
    if (memchr(buf, 0, end_header)) return 400;
    s->pending = (unsigned char *)buf + end_header;
    s->pending_len = used - end_header;
    buf[end_header - 2] = 0;
    char *line = strstr(buf, "\r\n"); if (!line) return 400; *line = 0;
    if (response) {
        char rest;
        if (strncmp(buf, "HTTP/1.1 ", 9) && strncmp(buf, "HTTP/1.0 ", 9)) return 400;
        if (sscanf(buf + 9, "%3d%c", status, &rest) < 1 || *status < 100 || *status > 599 ||
            (strlen(buf + 9) > 3 && buf[12] != ' ')) return 400;
    } else {
        char *space = strchr(buf, ' '); if (!space) return 400; *space++ = 0;
        size_t n = strlen(buf); if (!n || n >= sizeof(req->method)) return 400;
        for (size_t i = 0; i < n; ++i) if (!token_char(buf[i])) return 400;
        strcpy(req->method, buf);
        char *version = strchr(space, ' '); if (!version) return 400; *version++ = 0;
        if (strcmp(version, "HTTP/1.1") && strcmp(version, "HTTP/1.0")) return 400;
        if (*space != '/' || strchr(space, '#')) return 400;
        char *q = strchr(space, '?'); if (q) *q++ = 0;
        if (!decode(space, strlen(space), req->path, sizeof(req->path), false) || strchr(req->path, '\\') || strchr(req->path, '%')) return 400;
        /* The local URL builder prefixes its loopback base to absolute blob
         * URLs, producing "/http://127.0.0.1:PORT/blob/<id>". Normalize the
         * loopback scheme authority away before routing the local path. */
        if (req->loopback && (!strncmp(req->path, "/http://", 8) || !strncmp(req->path, "/https://", 9))) {
            const char *scheme = req->path + 1;
            const char *rest = strstr(scheme, "://");
            const char *slash = rest ? strchr(rest + 3, '/') : NULL;
            if (slash) {
                size_t keep = strlen(slash);
                if (keep >= sizeof(req->path)) return 414;
                memmove(req->path, slash, keep + 1);
            }
        }
        for (const char *p = req->path; *p;) {
            while (*p == '/') ++p;
            const char *end = strchr(p, '/'); if (!end) end = p + strlen(p);
            if ((end - p == 2 && !memcmp(p, "..", 2)) || (end - p == 1 && *p == '.')) return 400;
            p = end;
        }
        if (q) {
            if (strlen(q) >= sizeof(req->query)) return 414;
            char decoded[2048]; if (!decode(q, strlen(q), decoded, sizeof(decoded), true)) return 400;
            strcpy(req->query, q);
        }
    }
    for (char *p = line + 2; *p && *p != '\r';) {
        char *end = strstr(p, "\r\n"), *colon = strchr(p, ':');
        if (!end || !colon || colon >= end || colon == p || req->header_count == 40) return 400;
        size_t n = (size_t)(colon - p);
        if (n >= sizeof(req->headers[0].name)) return 431;
        for (size_t i = 0; i < n; ++i) if (!token_char(p[i])) return 400;
        *colon = 0; *end = 0;
        char *value = colon + 1; while (*value == ' ' || *value == '\t') ++value;
        char *tail = end; while (tail > value && (tail[-1] == ' ' || tail[-1] == '\t')) *--tail = 0;
        for (char *v = value; *v; ++v) if (((unsigned char)*v < 0x20 && *v != '\t') || (unsigned char)*v == 0x7f) return 400;
        if (strlen(value) >= sizeof(req->headers[0].value)) return 431;
        /* Duplicate headers are rejected, including identical Content-Length. */
        for (size_t i = 0; i < req->header_count; ++i) if (!strcasecmp(p, req->headers[i].name)) return 400;
        mcd_header *h = &req->headers[req->header_count++]; strcpy(h->name, p); strcpy(h->value, value);
        p = end + 2;
    }
    for (size_t i = 0; i < req->header_count; ++i)
        if (!strcasecmp(req->headers[i].name, "Transfer-Encoding")) return 400;
    const char *length = mcd_header_get(req, "Content-Length");
    if (*length) {
        size_t n = strlen(length);
        if (n > 10 || strspn(length, "0123456789") != n) return 400;
        unsigned long long count = strtoull(length, NULL, 10);
        if (count > MCD_BODY_MAX) return 413;
        req->body_len = (size_t)count;
    } else {
        for (size_t i = 0; i < req->header_count; ++i)
            if (!strcasecmp(req->headers[i].name, "Content-Length") || !strcasecmp(req->headers[i].name, "Transfer-Encoding")) return 400;
    }
    if (*mcd_header_get(req, "Expect")) return 417;
    return 0;
}
static bool respond(int fd, mcd_response *res, bool keep) {
    char head[2400];
    int n = snprintf(head, sizeof(head), "HTTP/1.1 %d Response\r\nConnection: %s\r\nContent-Length: %zu\r\nContent-Type: %s\r\n%s\r\n",
                     res->status ? res->status : 500, keep ? "keep-alive" : "close", res->body_len, *res->content_type ? res->content_type : "application/octet-stream", res->headers);
    int64_t deadline = mcd_deadline(IO_TIMEOUT);
    return n > 0 && (size_t)n < sizeof(head) && !mcd_send_all(fd, head, (size_t)n, deadline) &&
           !mcd_send_all(fd, res->body, res->body_len, deadline);
}
static bool keep_alive(const mcd_request *message) { return !strcmp(mcd_header_get(message, "Connection"), "keep-alive"); }
static int pair_key(const mcd_pair *peer, unsigned char key[32]) {
    if (!peer || !mcd_token_hex(peer->key)) return -1;
    for (size_t i = 0; i < 32; ++i)
        key[i] = (unsigned char)((hex(peer->key[2 * i]) << 4) | hex(peer->key[2 * i + 1]));
    return 0;
}
static int tls_lookup(void *unused, const char *claimed_id, unsigned char key[32]) {
    (void)unused;
    return pair_key(mcd_pair_by_id(claimed_id), key);
}
static int code_lookup(void *unused, const char *claimed_id, mcd_contact_kind kind, unsigned char key[32]) {
    (void)unused;
    return kind == MCD_BY_GAME ? mcd_match_secret(key) : kind == MCD_BY_CALL ? mcd_tracker_awaited(claimed_id, key) : mcd_tracker_secret(key);
}
static bool any_guest(void) {
    unsigned char secret[32];
    bool found = !mcd_tracker_secret(secret) || !mcd_match_secret(secret) || mcd_tracker_awaiting();
    mbedtls_platform_zeroize(secret, sizeof(secret));
    for (size_t i = 0; !found && i < MCD_PAIR_SLOTS; ++i) {
        const mcd_pair *pair = mcd_pair_at(i);
        found = pair && pair->guest;
    }
    return found;
}
static bool known_source(uint32_t ip) {
    for (size_t i = 0; i < MCD_PAIR_SLOTS; ++i) {
        const mcd_pair *pair = mcd_pair_at(i);
        /* One that we were only introduced to is not ours before it is in the party. */
        if (pair && __atomic_load_n(&pair->ipv4, __ATOMIC_RELAXED) == ip && (!pair->stranger || mcd_tunnel_is(ip) || mcd_party_uses(pair->id))) return true;
    }
    return false;
}
/* Only hero saves are large. JSON takes up to thirty times its size when it is parsed. */
static size_t body_max(const char *path) {
    return !peer_path(path) || (strstr(path, "/blob") && strncmp(path, "/peer/party/", 12)) ? MCD_BODY_MAX : PEER_BODY_MAX;
}
static int read_body(mcd_stream *stream, mcd_request *req, int64_t deadline) {
    if (req->body_len > body_max(req->path)) return 413;
    if (!(req->body = malloc(req->body_len + 1))) return 500;
    if (mcd_stream_read(stream, req->body, req->body_len, deadline)) return 400;
    req->body[req->body_len] = 0;
    return 0;
}
static void drop_link(int fd) {
    (void)mcd_tls_take(fd);
    mcd_tls_close(fd);
    close(fd);
}
static bool park(int fd, const mcd_pair *pair) {
    const char *peer = pair->id;
    int oldest = -1, slot = -1, links = 0;
    pthread_mutex_lock(&parked_mu);
    for (int i = 0; i < PARK_MAX; ++i) {
        if (!parked[i].peer[0]) { if (slot < 0) slot = i; continue; }
        if (strcmp(parked[i].peer, peer)) continue;
        ++links;
        if (oldest < 0 || parked[i].since < parked[oldest].since) oldest = i;
    }
    int replaced = -1;
    if (links >= PARK_LINKS) { slot = oldest; replaced = parked[slot].fd; }
    if (slot >= 0 && !stopping && mcd_pair_live(pair)) {
        parked[slot].fd = fd; parked[slot].since = mcd_deadline(0);
        snprintf(parked[slot].peer, sizeof(parked[slot].peer), "%s", peer);
    } else slot = -1;
    pthread_mutex_unlock(&parked_mu);
    if (slot >= 0 && replaced >= 0) drop_link(replaced);
    return slot >= 0;
}
/* The newest idle connection of this peer, or -1 when none turns up in time. */
static int unpark(const char *peer, int64_t deadline) {
    while (!stopping) {
        int slot = -1, fd = -1;
        pthread_mutex_lock(&parked_mu);
        for (int i = 0; i < PARK_MAX; ++i)
            if (!strcmp(parked[i].peer, peer) && (slot < 0 || parked[i].since > parked[slot].since)) slot = i;
        if (slot >= 0) { fd = parked[slot].fd; parked[slot].peer[0] = 0; }
        pthread_mutex_unlock(&parked_mu);
        if (fd >= 0) {
            /* The peer never speaks first, so readable means it has closed. */
            struct pollfd p = { .fd = fd, .events = POLLIN };
            if (!poll(&p, 1, 0) && !mcd_tls_take(fd)) return fd;
            drop_link(fd);
            continue;
        }
        if (mcd_deadline(0) >= deadline) break;
        poll(NULL, 0, 20);
    }
    errno = ETIMEDOUT;
    return -1;
}
static int64_t handshake_deadline(int64_t outer) {
    int64_t limit = mcd_deadline(MCD_TLS_HANDSHAKE_MS);
    return limit < outer ? limit : outer;
}
static bool initial_tls(int fd, int64_t deadline) {
    /* Local game HTTP remains plaintext; a local configured HTTPS peer is
       selected by its first TLS handshake record, never by a claimed header. */
    if (mcd_wait_fd(fd, POLLIN, deadline)) return false;
    unsigned char first;
    ssize_t n;
    do { n = recv(fd, &first, 1, MSG_PEEK); } while (n < 0 && errno == EINTR);
    return n == 1 && first == 0x16;
}
/* One small JSON request of a first contact. 0, or the HTTP status of the refusal. */
static int contact_read(mcd_stream *stream, mcd_request *req, char *head, int64_t deadline, cJSON **out) {
    char body[CONTACT_BODY];
    memset(req->headers, 0, sizeof(req->headers)); req->header_count = 0; req->body_len = 0; req->query[0] = 0;
    int status = headers(stream, req, head, deadline, false, NULL);
    if (!status && (strcmp(req->path, CONTACT_PATH) || strcmp(req->method, "POST"))) status = 403;
    if (!status && (req->body_len >= sizeof(body) || mcd_stream_read(stream, body, req->body_len, deadline))) status = 400;
    if (!status && stream->pending_len) status = 400; /* one at a time */
    *out = status ? NULL : mcd_parse_json((unsigned char *)body, req->body_len);
    return status;
}
/* A console that knows our party code or our listed game. First it shows the public key that its id is made of,
 * then that it has the private one. Only then is it a peer, with a key that both have computed. */
static void contact(int fd, mcd_request *req, mcd_response *res, uint32_t ip, int64_t deadline) {
    char *head = malloc(MCD_HEADER_MAX + 1);
    char key[MCD_TOKEN_CAP], mine[MCD_TOKEN_CAP], random[MCD_TOKEN_CAP], theirs[MCD_TOKEN_CAP] = "", want[MCD_TOKEN_CAP], id[37] = "";
    mcd_stream stream = { .fd = fd };
    cJSON *asked = NULL, *shown = NULL;
    const mcd_pair *old = mcd_pair_by_id(req->peer_id), *pair = NULL;
    bool game = mcd_tls_contact_kind(fd) == MCD_BY_GAME;
    size_t strangers = 0;
    for (size_t i = 0; game && !old && i < MCD_PAIR_SLOTS; ++i) {
        const mcd_pair *other = mcd_pair_at(i);
        strangers += other && other->stranger;
    }
    int status = head ? contact_read(&stream, req, head, deadline, &asked) : 500;
    const char *public = mcd_js(asked, "public");
    snprintf(theirs, sizeof(theirs), "%s", mcd_js(asked, "random"));
    if (!status && mcd_token_hex(public)) mcd_keys_id(public, id);
    if (status || !mcd_token_hex(theirs) || strcmp(id, req->peer_id)) {
        mcd_error(res, status ? status : 403, "contact", "This is not the console with that id");
        goto done;
    }
    if (old && mcd_pair_slot(old) < MCD_PAIRS_MAX) { mcd_error(res, 409, "contact", "This console is configured; it uses its own key"); goto done; }
    if (strangers >= MCD_STRANGERS_MAX) { mcd_error(res, 503, "contact", "Too many consoles are looking at this game"); goto done; }
    cJSON *o = cJSON_CreateObject();
    if (mcd_keys_public(mcd_self.token, mine) || mcd_random_hex(random, 32) || mcd_keys_pair(public, mcd_self.id, id, key) ||
        mcd_keys_proof(key, "guest", random, theirs, want)) { cJSON_Delete(o); mcd_error(res, 500, "contact", "No key"); goto done; }
    cJSON_AddStringToObject(o, "public", mine);
    cJSON_AddStringToObject(o, "random", random);
    mcd_json(res, 200, o);
    bool sent = respond(fd, res, true);
    free(res->body); memset(res, 0, sizeof(*res));
    if (!sent) goto closed;
    status = contact_read(&stream, req, head, deadline, &shown);
    if (status || !mcd_secret_equal(mcd_js(shown, "proof"), want)) {
        mcd_error(res, status ? status : 403, "contact", "This is not the console with that id");
        goto done;
    }
    if (mcd_keys_proof(key, "host", random, theirs, mine) || !(pair = mcd_pair_add(id, ip, 0, key))) {
        mcd_error(res, 409, "contact", "This console cannot be added");
        goto done;
    }
    /* Who once showed the party code stays a friend. */
    ((mcd_pair *)pair)->stranger = game && !(old && !old->stranger);
    if (old && old != pair) mcd_http_retire(old);
    if (mcd_tls_contact_kind(fd) == MCD_BY_CALL) mcd_tracker_arrived(id);
    o = cJSON_CreateObject();
    cJSON_AddStringToObject(o, "proof", mine);
    mcd_json(res, 200, o);
    mcd_log("http", "a console introduced itself");
done:
    respond(fd, res, false);
closed:
    mbedtls_platform_zeroize(key, sizeof(key)); mbedtls_platform_zeroize(want, sizeof(want));
    cJSON_Delete(asked); cJSON_Delete(shown);
    free(head);
}
static void *worker(void *arg) {
    int slot = (int)(intptr_t)arg, fd;
    pthread_mutex_lock(&workers_mu);
    fd = workers[slot];
    struct sockaddr_in addr = { .sin_family = AF_INET, .sin_addr.s_addr = worker_ip[slot] };
    pthread_mutex_unlock(&workers_mu);
    mcd_request *req = calloc(1, sizeof(*req));
    mcd_response *res = calloc(1, sizeof(*res));
    mcd_stream stream = { .fd = fd };
    char *head = NULL;
    if (!req || !res) { free(req); free(res); goto done; }
    req->fd = fd;
    inet_ntop(AF_INET, &addr.sin_addr, req->remote, sizeof(req->remote));
    req->loopback = (ntohl(addr.sin_addr.s_addr) >> 24) == 127;
    mcd_abuse_ip source;
    bool source_known = mcd_abuse_ip_from_sockaddr(&source, (struct sockaddr *)&addr, sizeof(addr));
    int64_t deadline = mcd_deadline(mcd_cfg.offline && !req->loopback ? 1000 : IO_TIMEOUT);
    if (!mcd_cfg.offline && (!req->loopback || initial_tls(fd, deadline))) {
        /* Remote TLS is filtered at accept; recheck races and local TLS here.
           Plain loopback game HTTP is never blocked by TLS failure history. */
        if (source_known && mcd_abuse_blocked(&source, mcd_deadline(0))) goto done;
        if (mcd_tls_open_server(fd, mcd_self.id, tls_lookup, code_lookup, NULL, handshake_deadline(deadline))) {
            int error = errno;
            /* A console of ours with a slow connection is no attacker. */
            bool slow = error == ETIMEDOUT && known_source(addr.sin_addr.s_addr);
            if (!stopping && source_known && !slow && mcd_abuse_qualified_error(error))
                mcd_abuse_failure(&source, mcd_deadline(0));
            errno = error;
            goto done;
        }
        if (mcd_tls_peer(fd, req->peer_id, sizeof(req->peer_id))) goto done;
        if (mcd_tls_by_code(fd)) {
            contact(fd, req, res, addr.sin_addr.s_addr, handshake_deadline(deadline));
            goto done;
        }
        mcd_pair *pair = (mcd_pair *)mcd_pair_by_id(req->peer_id);
        if (pair && pair->guest) __atomic_store_n(&pair->ipv4, addr.sin_addr.s_addr, __ATOMIC_RELAXED);
        deadline = mcd_deadline(IO_TIMEOUT);
    }
    head = malloc(MCD_HEADER_MAX + 1);
next:;
    int status = head ? headers(&stream, req, head, deadline, false, NULL) : 500;
    bool authorized = !status && authorize(req, res);
    if (authorized && req->body_len) {
        status = read_body(&stream, req, deadline);
    }
    if (authorized && !status && !strcmp(req->path, PARK_PATH)) {
        const mcd_pair *pair = mcd_pair_by_id(req->peer_id);
        if (!pair || !pair->guest || strcmp(req->method, "POST")) mcd_error(res, 403, "peer", "Only an unreachable peer may wait here");
        else {
            static const char ready[] = "HTTP/1.1 200 Response\r\nContent-Length: 0\r\n\r\n";
            if (!mcd_send_all(fd, ready, sizeof(ready) - 1, deadline) && park(fd, pair)) fd = -1;
            goto done;
        }
    }
    else if (status) mcd_error(res, status, "request", "Invalid HTTP request");
    else if (authorized) route_authorized(req, res, &stream);
    /* Request-line telemetry for the local game client only: method, path
     * (query excluded), declared body length and status. Never headers,
     * bodies, query values or credentials. */
    if (req->loopback && !stopping && req->method[0])
        mcd_log("http", "%s %s len=%zu -> %d", req->method, req->path, req->body_len, res->status ? res->status : 500);
    const mcd_pair *guest = req->peer_id[0] && !status && authorized && keep_alive(req) ? mcd_pair_by_id(req->peer_id) : NULL;
    /* Work after the reply may call the peer, whose answer may need to call us: it
     * must not find this connection waiting for a worker that waits for it. */
    bool keep = guest && guest->guest && !stream.pending_len && !res->after_send;
    if (!res->upgraded) keep = respond(fd, res, keep) && keep;
    if (res->after_send) res->after_send(res->after_arg);
    if (keep && !mcd_wait_fd(fd, POLLIN, mcd_deadline(LINK_IDLE_MS))) {
        char peer_id[MCD_ID_CAP], remote_ip[sizeof(req->remote)];
        strcpy(peer_id, req->peer_id); strcpy(remote_ip, req->remote);
        free(req->body); free(res->body);
        memset(req, 0, sizeof(*req)); memset(res, 0, sizeof(*res));
        req->fd = fd; strcpy(req->peer_id, peer_id); strcpy(req->remote, remote_ip);
        deadline = mcd_deadline(IO_TIMEOUT);
        goto next;
    }
    /* Both HTTP rejections and WebSocket protocol closes can leave unread
       peer bytes. Half-close only after the response/close frame is complete,
       then drain a bounded amount so an immediate TCP reset cannot discard
       that frame. Never trust an invalid frame's declared payload length. */
    shutdown(fd, SHUT_WR);
    unsigned char discard[2048];
    size_t drained = 0;
    int64_t drain_deadline = mcd_deadline(100);
    while (drained < 65536 && !mcd_wait_fd(fd, POLLIN, drain_deadline)) {
        ssize_t n = recv(fd, discard, sizeof(discard), 0);
        if (n <= 0) break;
        drained += (size_t)n;
    }
done:
    if (fd >= 0) mcd_tls_close(fd);
    free(res ? res->body : NULL); free(req ? req->body : NULL); free(head);
    free(req); free(res);
    pthread_mutex_lock(&workers_mu);
    workers[slot] = -1; if (fd >= 0) close(fd); --active;
    if (remote_worker[slot]) --remote_active;
    pthread_cond_broadcast(&workers_idle);
    pthread_mutex_unlock(&workers_mu);
    return NULL;
}
static int open_listener(void) {
    listener = socket(AF_INET, SOCK_STREAM, 0); if (listener < 0) return -1;
    int yes = 1; setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    struct sockaddr_in addr = { .sin_family = AF_INET, .sin_port = htons((uint16_t)mcd_cfg.port) };
    inet_pton(AF_INET, mcd_cfg.bind, &addr.sin_addr);
    if (mcd_socket_init(listener) || bind(listener, (struct sockaddr *)&addr, sizeof(addr)) || listen(listener, WORKERS)) {
        int saved = errno; close(listener); listener = -1; errno = saved; return -1;
    }
    return 0;
}
int mcd_http_listen(void) {
    for (int i = 0; i < WORKERS; ++i) workers[i] = -1;
    return open_listener();
}
/* The console ends our sockets when its network goes down or it enters rest mode. The
 * game still needs us then, also without any network. */
static void reopen_listener(int error) {
    mcd_log("warn", "listener lost errno=%d; opening it again", error);
    close(listener); listener = -1;
    while (!stopping && open_listener()) poll(NULL, 0, 500);
    if (!stopping) mcd_log("info", "listening again");
}
void mcd_http_signal_stop(void) { stopping = 1; }
void mcd_http_stop(void) {
    stopping = 1;
    if (listener >= 0) { close(listener); listener = -1; }
    pthread_mutex_lock(&peers_mu);
    for (size_t i = 0; i < sizeof(peer_fds) / sizeof(peer_fds[0]); ++i)
        if (peer_fds[i]) shutdown(peer_fds[i] - 1, SHUT_RDWR);
    pthread_mutex_unlock(&peers_mu);
    pthread_mutex_lock(&workers_mu);
    for (int i = 0; i < WORKERS; ++i) if (workers[i] >= 0) shutdown(workers[i], SHUT_RDWR);
    while (active) pthread_cond_wait(&workers_idle, &workers_mu);
    pthread_mutex_unlock(&workers_mu);
    while (dialers) poll(NULL, 0, 20);
    pthread_mutex_lock(&parked_mu);
    for (int i = 0; i < PARK_MAX; ++i) if (parked[i].peer[0]) { drop_link(parked[i].fd); parked[i].peer[0] = 0; }
    for (int i = 0; i < MCD_PAIR_SLOTS; ++i) if (idle_links[i].open) { drop_link(idle_links[i].fd); idle_links[i].open = false; }
    pthread_mutex_unlock(&parked_mu);
    mcd_ws_stop();
}
static void serve(int fd, struct sockaddr_in address) {
    bool remote = (ntohl(address.sin_addr.s_addr) >> 24) != 127;
    bool known = known_source(address.sin_addr.s_addr), guests = any_guest();
    /* A guest can come from anywhere: TLS and the failure cooldown decide. */
    if (remote && !mcd_cfg.offline && !known && !guests) { close(fd); return; }
    if (remote && !mcd_cfg.offline) {
        mcd_abuse_ip source;
        if (mcd_abuse_ip_from_sockaddr(&source, (struct sockaddr *)&address, sizeof(address)) &&
            mcd_abuse_blocked(&source, mcd_deadline(0))) { close(fd); return; }
    }
    if (!mcd_tunnel_is(address.sin_addr.s_addr) && mcd_socket_init(fd)) { close(fd); return; }
    pthread_mutex_lock(&workers_mu);
    int slot = 0; while (slot < WORKERS && workers[slot] >= 0) ++slot;
    unsigned source_active = 0, strangers = 0, consoles = 0;
    bool met = false; /* it introduced itself, and now joins and opens its waiting connections */
    for (size_t i = 0; remote && i < MCD_PAIR_SLOTS; ++i) {
        const mcd_pair *pair = mcd_pair_at(i);
        if (pair && pair->ipv4 == address.sin_addr.s_addr) { met = true; if (!pair->stranger) ++consoles; } /* several in one home */
    }
    if (!consoles) consoles = 1;
    if (remote) for (int i = 0; i < WORKERS; ++i) {
        if (workers[i] < 0 || !remote_worker[i]) continue;
        if (worker_ip[i] == address.sin_addr.s_addr) ++source_active;
        if (!worker_known[i]) ++strangers;
    }
    /* A dialing peer renews its waiting connections next to its own requests. */
    if (slot == WORKERS || (remote && (remote_active >= 12 || source_active >= (guests && met ? consoles * (2u + PARK_LINKS) : 2u) ||
                                     (!known && guests && strangers >= 6)))) { /* half stays free for our party */
        unsigned total = active;
        pthread_mutex_unlock(&workers_mu); close(fd);
        mcd_log("http", "connection refused remote=%d from_source=%u active=%u", remote, source_active, total);
        return;
    }
    workers[slot] = fd; remote_worker[slot] = remote; worker_known[slot] = known; worker_ip[slot] = address.sin_addr.s_addr; ++active;
    if (remote) ++remote_active;
    pthread_t thread;
    if (mcd_thread(&thread, worker, (void *)(intptr_t)slot)) {
        workers[slot] = -1; --active; if (remote) --remote_active; close(fd);
    }
    else pthread_detach(thread);
    pthread_mutex_unlock(&workers_mu);
}
void mcd_http_adopt(int fd, uint32_t ipv4) {
    struct sockaddr_in address = { .sin_family = AF_INET, .sin_addr.s_addr = ipv4 };
    if (stopping) close(fd); else serve(fd, address);
}
void mcd_http_run(void) {
    while (!stopping) {
        struct pollfd p = { .fd = listener, .events = POLLIN };
        int n = poll(&p, 1, 200);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 || (n > 0 && (p.revents & (POLLERR | POLLNVAL | POLLHUP)))) {
            reopen_listener(n < 0 ? errno : 0); continue;
        }
        if (!n) continue;
        struct sockaddr_in address; socklen_t address_len = sizeof(address);
        int fd = accept(listener, (struct sockaddr *)&address, &address_len);
        if (fd < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK || errno == ECONNABORTED) continue;
            reopen_listener(errno); continue;
        }
        serve(fd, address);
    }
}
/* Lets mcd_http_stop interrupt a connection that no worker owns. */
static int track(int fd) {
    int slot = -1;
    pthread_mutex_lock(&peers_mu);
    for (size_t i = 0; !stopping && slot < 0 && i < sizeof(peer_fds) / sizeof(peer_fds[0]); ++i)
        if (!peer_fds[i]) { slot = (int)i; peer_fds[i] = fd + 1; }
    pthread_mutex_unlock(&peers_mu);
    return slot;
}
static void release(int slot) {
    pthread_mutex_lock(&peers_mu);
    peer_fds[slot] = 0;
    pthread_mutex_unlock(&peers_mu);
}
static void untrack(int slot, int fd) {
    mcd_tls_close(fd);
    pthread_mutex_lock(&peers_mu);
    peer_fds[slot] = 0; close(fd);
    pthread_mutex_unlock(&peers_mu);
}
static int reuse_link(const mcd_pair *peer) {
    size_t i = mcd_pair_slot(peer);
    pthread_mutex_lock(&parked_mu);
    int fd = idle_links[i].open ? idle_links[i].fd : -1;
    idle_links[i].open = false;
    pthread_mutex_unlock(&parked_mu);
    if (fd < 0) return -1;
    struct pollfd p = { .fd = fd, .events = POLLIN };
    if (!poll(&p, 1, 0) && !mcd_tls_take(fd)) return fd;
    drop_link(fd); /* closed by the peer */
    return -1;
}
static bool keep_link(const mcd_pair *peer, int fd) {
    size_t i = mcd_pair_slot(peer);
    pthread_mutex_lock(&parked_mu);
    bool kept = !stopping && !idle_links[i].open && mcd_pair_live(peer);
    if (kept) { idle_links[i].fd = fd; idle_links[i].open = true; }
    pthread_mutex_unlock(&parked_mu);
    return kept;
}
int mcd_http_connect(const struct sockaddr_in *address, int64_t deadline, int *slot) {
    if (mcd_tunnel_is(address->sin_addr.s_addr)) {
        int end = mcd_tunnel_connect(address->sin_addr.s_addr);
        if (end < 0) return -1;
        if ((*slot = track(end)) < 0) { close(end); errno = EMFILE; return -1; }
        return end;
    }
    int fd = socket(AF_INET, SOCK_STREAM, 0); if (fd < 0) return -1;
    if ((*slot = track(fd)) < 0) { close(fd); errno = EMFILE; return -1; }
    if (mcd_socket_init(fd)) goto fail;
    if (connect(fd, (const struct sockaddr *)address, sizeof(*address))) {
        if (errno != EINPROGRESS || mcd_wait_fd(fd, POLLOUT, deadline)) goto fail;
        int error = 0; socklen_t len = sizeof(error);
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &len)) goto fail;
        if (error) { errno = error; goto fail; }
    }
    return fd;
fail:;
    int error = errno;
    untrack(*slot, fd);
    errno = error;
    return -1;
}
void mcd_http_disconnect(int fd, int slot) { untrack(slot, fd); }
/* A tracked TLS connection to a peer with an address. */
static int open_link(const mcd_pair *peer, int64_t deadline, int *slot, const char **stage) {
    struct sockaddr_in addr;
    *slot = -1; *stage = "connect";
    if (mcd_peer_url(peer->url, &addr)) return -1;
    size_t pair = mcd_pair_slot(peer);
    int64_t started = mcd_deadline(0);
    if (started < next_try[pair]) { *stage = "pause"; errno = EAGAIN; return -1; }
    int fd = mcd_http_connect(&addr, deadline, slot);
    if (fd < 0) return -1;
    unsigned char key[32];
    *stage = "tls";
    int failed = pair_key(peer, key) || mcd_tls_open_client(fd, mcd_self.id, peer->id, key, handshake_deadline(deadline));
    mbedtls_platform_zeroize(key, sizeof(key));
    if (!failed) { refused[pair] = 0; return fd; }
    int error = errno;
    /* Only a refusal needs the pause. After a timeout it would outlast the grace time of a party.
     * Several links run at once: one short outage that cuts them all is one failure, not three in a row. */
    if (error != ETIMEDOUT && started > refused_at[pair]) {
        refused_at[pair] = mcd_deadline(0);
        if (++refused[pair] >= REFUSED_MAX) next_try[pair] = mcd_deadline(REFUSED_MS);
    }
    untrack(*slot, fd);
    errno = error;
    return -1;
}
/* Sends one JSON object of a first contact and returns the answer. */
static cJSON *contact_ask(mcd_stream *stream, const char *name, const char *value, const char *random, int64_t deadline) {
    cJSON *o = cJSON_CreateObject(), *answer = NULL;
    cJSON_AddStringToObject(o, name, value);
    if (random) cJSON_AddStringToObject(o, "random", random);
    char *text = cJSON_PrintUnformatted(o), *head = malloc(MCD_HEADER_MAX + 1), ask[CONTACT_BODY + 128], body[CONTACT_BODY];
    mcd_request *reply = calloc(1, sizeof(*reply));
    int status = 0;
    cJSON_Delete(o);
    if (text && head && reply) {
        int n = snprintf(ask, sizeof(ask), "POST " CONTACT_PATH " HTTP/1.1\r\nHost: peer\r\nContent-Length: %zu\r\n\r\n%s", strlen(text), text);
        if (n > 0 && (size_t)n < sizeof(ask) && !mcd_send_all(stream->fd, ask, (size_t)n, deadline) &&
            !headers(stream, reply, head, deadline, true, &status) && status == 200 && reply->body_len < sizeof(body) &&
            !mcd_stream_read(stream, body, reply->body_len, deadline) && !stream->pending_len) answer = mcd_parse_json((unsigned char *)body, reply->body_len);
    }
    stream->pending_len = 0;
    free(text); free(head); free(reply);
    return answer;
}
int mcd_http_contact(const char *host_id, const struct sockaddr_in *address, mcd_contact_kind kind,
                     const unsigned char secret[32], char key[MCD_TOKEN_CAP]) {
    char mine[MCD_TOKEN_CAP], random[MCD_TOKEN_CAP], proof[MCD_TOKEN_CAP], want[MCD_TOKEN_CAP], id[37] = "";
    if (mcd_keys_public(mcd_self.token, mine) || mcd_random_hex(random, 32)) return -1;
    int slot, result = -1;
    int64_t deadline = mcd_deadline(5000);
    int fd = mcd_http_connect(address, deadline, &slot);
    if (fd < 0) return -1;
    mcd_stream stream = { .fd = fd };
    cJSON *host = NULL, *shown = NULL;
    if (!mcd_tls_open_code(fd, mcd_self.id, host_id, kind, secret, deadline) && (host = contact_ask(&stream, "public", mine, random, deadline))) {
        const char *public = mcd_js(host, "public"), *theirs = mcd_js(host, "random");
        if (mcd_token_hex(public)) mcd_keys_id(public, id);
        if (!strcmp(id, host_id) && mcd_token_hex(theirs) && !mcd_keys_pair(public, host_id, mcd_self.id, key) &&
            !mcd_keys_proof(key, "guest", theirs, random, proof) && !mcd_keys_proof(key, "host", theirs, random, want) &&
            (shown = contact_ask(&stream, "proof", proof, NULL, deadline)) &&
            mcd_secret_equal(mcd_js(shown, "proof"), want)) result = 0;
        else errno = EPROTO;
    }
    int error = errno;
    if (result) mbedtls_platform_zeroize(key, MCD_TOKEN_CAP);
    cJSON_Delete(host); cJSON_Delete(shown);
    untrack(slot, fd);
    errno = error;
    return result;
}
int mcd_http_peer(const char *base_url, const char *method, const char *path,
                  const void *body, size_t size, mcd_response *res) {
    memset(res, 0, sizeof(*res));
    if (stopping) { errno = ECANCELED; return -1; }
    const mcd_pair *peer = mcd_pair_by_url(base_url);
    if (!peer || size > MCD_BODY_MAX ||
        !peer_path(path) || strpbrk(path, "\r\n ") || (strcmp(method, "GET") && strcmp(method, "POST") && strcmp(method, "PUT") && strcmp(method, "DELETE"))) return -1;
    int result = -1, slot = -1; char *head = NULL;
    mcd_request *reply = calloc(1, sizeof(*reply));
    if (!reply) return -1;
    int64_t started = mcd_deadline(0), deadline = started + IO_TIMEOUT;
    const char *stage = "wait";
    bool reused = false, kept = false;
again:;
    int fd = peer->guest ? unpark(peer->id, mcd_deadline(PARK_WAIT_MS)) : peer->dial && !reused ? reuse_link(peer) : -1;
    if (fd >= 0) {
        reused = true;
        if ((slot = track(fd)) < 0) { drop_link(fd); fd = -1; }
    } else if (!peer->guest) { reused = false; fd = open_link(peer, deadline, &slot, &stage); }
    if (fd < 0) goto done;
    stage = "send";
    char request[1600];
    int n = snprintf(request, sizeof(request), "%s %s HTTP/1.1\r\nHost: %s\r\nContent-Length: %zu\r\nContent-Type: application/json\r\nConnection: %s\r\n\r\n", method, path, peer->url + 8, size,
                     peer->guest || peer->dial ? "keep-alive" : "close");
    if (n < 0 || (size_t)n >= sizeof(request) || mcd_send_all(fd, request, (size_t)n, deadline) || mcd_send_all(fd, body, size, deadline)) goto done;
    stage = "reply";
    if (!head) head = malloc(MCD_HEADER_MAX + 1);
    if (!head) goto done;
    mcd_stream stream = { .fd = fd };
    if (headers(&stream, reply, head, deadline, true, &res->status)) {
        /* The peer may close an idle connection just as we use it again. */
        unsigned char none;
        if (!reused || mcd_deadline(0) - started > 2000 || recv(fd, &none, 1, MSG_PEEK | MSG_DONTWAIT) > 0) goto done;
        untrack(slot, fd); fd = -1;
        memset(reply, 0, sizeof(*reply));
        if (peer->guest) reused = false;
        goto again;
    }
    /* Our peer always supplies an explicit length; redirects are never followed. */
    if (!*mcd_header_get(reply, "Content-Length") || (res->status >= 300 && res->status < 400)) goto done;
    if (reply->body_len > body_max(path)) { errno = EMSGSIZE; goto done; }
    res->body = malloc(reply->body_len + 1); if (!res->body) goto done;
    if (mcd_stream_read(&stream, res->body, reply->body_len, deadline)) goto done;
    res->body[reply->body_len] = 0; res->body_len = reply->body_len;
    snprintf(res->content_type, sizeof(res->content_type), "%s", mcd_header_get(reply, "Content-Type"));
    result = 0;
    if (keep_alive(reply) && !stream.pending_len) {
        release(slot);
        kept = peer->guest ? park(fd, peer) : keep_link(peer, fd);
        if (!kept) { drop_link(fd); kept = true; }
    }
done:
    if (result) {
        int error = errno;
        mcd_log("http", "peer call %.*s failed stage=%s errno=%d after=%ums", (int)strcspn(path, "?"), path, stage, error,
                (unsigned)(mcd_deadline(0) - started));
        free(res->body); memset(res, 0, sizeof(*res));
        errno = error;
    }
    if (fd >= 0 && !kept) untrack(slot, fd);
    free(head); free(reply);
    return result;
}

/* Answer one request that the peer sends over the connection we opened to it.
 * True when the connection can carry another one. */
static bool answer(int fd, const mcd_pair *peer) {
    bool keep = false;
    mcd_request *req = calloc(1, sizeof(*req));
    mcd_response *res = calloc(1, sizeof(*res));
    char *head = malloc(MCD_HEADER_MAX + 1);
    if (req && res && head) {
        mcd_stream stream = { .fd = fd };
        int64_t deadline = mcd_deadline(IO_TIMEOUT);
        struct in_addr ip = { .s_addr = peer->ipv4 };
        req->fd = fd;
        inet_ntop(AF_INET, &ip, req->remote, sizeof(req->remote));
        strcpy(req->peer_id, peer->id);
        int status = headers(&stream, req, head, deadline, false, NULL);
        bool authorized = !status && authorize(req, res);
        if (authorized && req->body_len) {
            status = read_body(&stream, req, deadline);
        }
        if (status) mcd_error(res, status, "request", "Invalid HTTP request");
        else if (authorized) route_authorized(req, res, &stream);
        keep = authorized && !status && keep_alive(req) && !stream.pending_len && !res->after_send;
        keep = respond(fd, res, keep) && keep;
        if (res->after_send) res->after_send(res->after_arg);
    }
    free(res ? res->body : NULL); free(req ? req->body : NULL); free(head);
    free(req); free(res);
    return keep;
}
static void nap(unsigned milliseconds) {
    for (int64_t until = mcd_deadline(milliseconds); !stopping && mcd_deadline(0) < until;) poll(NULL, 0, 50);
}
static void *dial(void *arg) {
    const mcd_pair *peer = arg;
    unsigned failures = 0;
    while (!stopping && mcd_pair_live(peer)) {
        /* Without a signed-in game nobody has a reason to call us. */
        if (!mcd_party_online()) { failures = 0; nap(500); continue; }
        int slot; const char *stage;
        int fd = open_link(peer, mcd_deadline(IO_TIMEOUT), &slot, &stage);
        bool ready = false, served = false;
        int64_t since = mcd_deadline(0);
        if (fd >= 0) {
            static const char wait[] = "POST " PARK_PATH " HTTP/1.1\r\nHost: peer\r\nContent-Length: 0\r\n\r\n";
            char head[512]; size_t used = 0;
            int64_t deadline = mcd_deadline(IO_TIMEOUT);
            bool sent = !mcd_send_all(fd, wait, sizeof(wait) - 1, deadline);
            mcd_stream stream = { .fd = fd };
            /* Byte by byte: the host's next request may follow the reply at once. */
            while (sent && used < sizeof(head) - 1 && mcd_stream_recv(&stream, head + used, 1, deadline) == 1) {
                head[++used] = 0;
                if (used >= 4 && !strcmp(head + used - 4, "\r\n\r\n")) { ready = !strncmp(head, "HTTP/1.1 200 ", 13); break; }
            }
            if (ready) {
                failures = 0;
                while (!mcd_wait_fd(fd, POLLIN, mcd_deadline(PARK_LIFE_MS)) && mcd_pair_live(peer)) {
                    served = true;
                    if (!answer(fd, peer)) break;
                }
            }
            untrack(slot, fd);
        }
        if (ready && !served && mcd_deadline(0) - since < 1000) nap(1000); /* it hangs up at once */
        if (!ready) {
            if (!failures) mcd_log("http", "cannot wait at peer stage=%s errno=%d", fd < 0 ? stage : "park", errno);
            if (failures < 5) ++failures;
            nap(failures * 1000);
        }
    }
    mcd_pair_hold(peer, -1);
    --dialers;
    return NULL;
}
int mcd_http_dial_pair(const mcd_pair *pair) {
    for (int link = 0; link < PARK_LINKS; ++link) {
        pthread_t thread;
        ++dialers; mcd_pair_hold(pair, 1);
        if (stopping || mcd_thread(&thread, dial, (void *)pair)) { mcd_pair_hold(pair, -1); --dialers; return -1; }
        pthread_detach(thread);
    }
    return 0;
}
int mcd_http_dial_start(void) {
    for (size_t i = 0; i < mcd_cfg.peer_count; ++i)
        if (mcd_cfg.peers[i].dial && mcd_http_dial_pair(&mcd_cfg.peers[i])) return -1;
    return 0;
}
void mcd_http_retire(const mcd_pair *pair) {
    size_t slot = mcd_pair_slot(pair);
    mcd_pair_retire(pair);
    pthread_mutex_lock(&parked_mu);
    int drop[PARK_MAX + 1], count = 0;
    if (idle_links[slot].open) drop[count++] = idle_links[slot].fd;
    idle_links[slot].open = false;
    for (int i = 0; i < PARK_MAX; ++i)
        if (!strcmp(parked[i].peer, pair->id)) { drop[count++] = parked[i].fd; parked[i].peer[0] = 0; }
    pthread_mutex_unlock(&parked_mu);
    while (count) drop_link(drop[--count]);
    next_try[slot] = 0; refused[slot] = 0; refused_at[slot] = 0;
}
/* Handoff is implemented by the process lock in main, not an unauthenticated route. */
int mcd_http_handoff(void) { mcd_http_signal_stop(); return 0; }
