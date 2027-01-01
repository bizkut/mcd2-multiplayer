#include "tracker.h"
#include "portmap.h"
#include "secure.h"
#include "transport.h"
#include "tunnel.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netdb.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include "mbedtls/base64.h"
#include "mbedtls/md.h"
#include "mbedtls/pkcs5.h"
#include "mbedtls/platform_util.h"
#include "mbedtls/sha1.h"

#define CODE_SIZE 8
#define TEXT(x) #x
#define VALUE(x) TEXT(x)
#define AGENT "User-Agent: mcd2-payload/" VALUE(MCD_PROTOCOL) "\r\n"
/* Makes trying all 2^40 codes offline expensive; once per code on each console. */
#define CODE_ROUNDS 100000u
#define REPLY_MAX 4096
#ifndef MCD_TRACKER_PING_MS
#define MCD_TRACKER_PING_MS 45000
#endif
#define CHECK_SOON_MS 60000   /* ask for another reachability check */
#define CHECK_LATER_MS 600000
#define LEAVE_CODE_MS 180000  /* longer than the tracker keeps the entry of a silent host */
#define TUNNEL_MS 14000       /* to find a way between two closed routers */
#define ASK_RELAY_MS 1200     /* a direct way is usually found before */
#define CALL_MS 10000         /* for the host to connect to us */
#define PAIR_IDLE_MS 150000   /* covers the last hero saves after a party */

static pthread_t thread;
static atomic_bool running, stop, ended;
static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
static struct { char code[CODE_SIZE + 1], id[33], owner[65]; unsigned char secret[32]; } own;
static struct { char code[CODE_SIZE + 1], owner[65]; int64_t free_at; } taken; /* from the host before us */
static atomic_bool reachable_now;
static struct { char host[MCD_ID_CAP]; unsigned char secret[32]; bool arrived; } awaited; /* see mcd_tracker_awaited */
static atomic_bool renew;  /* own.owner must not be used any more */
static atomic_bool shared; /* another console has own.owner */

static bool normalize(const char *code, char out[CODE_SIZE + 1])
{
    size_t n = 0;
    for (; *code; ++code) {
        char c = *code;
        if (c == '-' || c == ' ') continue;
        if (c >= 'a' && c <= 'z') c = (char)(c - 'a' + 'A');
        if (n == CODE_SIZE || !((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9'))) return false;
        out[n++] = c;
    }
    out[n] = 0;
    return n == CODE_SIZE;
}

static int derive(const char *code, char id[33], unsigned char secret[32])
{
    static const unsigned char salt[] = "mcd2-party-v1";
    unsigned char out[48];
    if (mbedtls_pkcs5_pbkdf2_hmac_ext(MBEDTLS_MD_SHA256, (const unsigned char *)code, strlen(code),
                                      salt, sizeof(salt) - 1, CODE_ROUNDS, sizeof(out), out)) return -1;
    for (int i = 0; i < 16; ++i) snprintf(id + 2 * i, 3, "%02x", out[i]);
    memcpy(secret, out + 16, 32);
    mbedtls_platform_zeroize(out, sizeof(out));
    return 0;
}

bool mcd_site_name(unsigned n, char out[sizeof(mcd_cfg.tracker)])
{
    const char *p = mcd_cfg.tracker;
    while (n-- && (p = strchr(p, ','))) ++p;
    if (!p || !*p || *p == ',') return false;
    size_t size = strcspn(p, ",");
    memcpy(out, p, size);
    out[size] = 0;
    return true;
}

/* A connection to this server, or -1. */
int mcd_site_open(const char *site, int64_t deadline, int *slot)
{
    char host[sizeof(mcd_cfg.tracker)];
    const char *port = "443";
    snprintf(host, sizeof(host), "%s", site);
#ifdef MCD_TRACKER_TEST
    char *colon = strchr(host, ':');
    if (colon) { *colon = 0; port = colon + 1; }
#endif
    struct addrinfo hint = { .ai_family = AF_INET, .ai_socktype = SOCK_STREAM }, *found = NULL;
    if (getaddrinfo(host, port, &hint, &found) || !found) { errno = ENOENT; return -1; }
    struct sockaddr_in address;
    memcpy(&address, found->ai_addr, sizeof(address));
    freeaddrinfo(found);
    int fd = mcd_http_connect(&address, deadline, slot);
#ifndef MCD_TRACKER_TEST
    if (fd >= 0 && mcd_tls_open_public(fd, host, deadline)) {
        int error = errno;
        mcd_http_disconnect(fd, *slot);
        errno = error;
        return -1;
    }
#endif
    return fd;
}

/* Reply head into buf (NUL-terminated), body bytes that came with it stay in the
 * stream. Returns the status or -1. */
static int reply_head(mcd_stream *s, char *buf, int64_t deadline)
{
    size_t used = 0;
    while (used < REPLY_MAX - 1) {
        /* Byte by byte: what follows the head belongs to the caller. */
        if (mcd_stream_recv(s, buf + used, 1, deadline) != 1) return -1;
        buf[++used] = 0;
        if (used >= 4 && !strcmp(buf + used - 4, "\r\n\r\n")) {
            int status = 0;
            return sscanf(buf, "HTTP/1.1 %3d", &status) == 1 ? status : -1;
        }
    }
    return -1;
}

static bool header(const char *head, const char *name, char *out, size_t cap)
{
    size_t n = strlen(name);
    for (const char *line = strstr(head, "\r\n"); line; line = strstr(line + 2, "\r\n")) {
        if (strncasecmp(line + 2, name, n) || line[2 + n] != ':') continue;
        const char *value = line + 3 + n;
        while (*value == ' ') ++value;
        size_t size = strcspn(value, "\r");
        if (size >= cap) return false;
        memcpy(out, value, size);
        out[size] = 0;
        return true;
    }
    return false;
}

static int lookup_at(const char *site, const char *id, char host[MCD_ID_CAP], struct sockaddr_in *address, bool *direct)
{
    int slot, status = 502, result;
    int64_t deadline = mcd_deadline(10000);
    int fd = mcd_site_open(site, deadline, &slot);
    if (fd < 0) { mcd_log("tracker", "%s not reachable errno=%d", site, errno); return 502; }
    char text[REPLY_MAX], length[16];
    int n = snprintf(text, sizeof(text), "GET /v1/party/%s HTTP/1.1\r\nHost: %s\r\n" AGENT
                     "Connection: close\r\n\r\n", id, site);
    mcd_stream s = { .fd = fd };
    cJSON *o = NULL;
    if (mcd_send_all(fd, text, (size_t)n, deadline) || (result = reply_head(&s, text, deadline)) < 0) goto done;
    if (result != 200) { status = result == 404 || result == 410 ? result : 502; goto done; }
    if (!header(text, "Content-Length", length, sizeof(length))) goto done;
    long size = strtol(length, NULL, 10);
    if (size < 2 || size >= (long)sizeof(text) || mcd_stream_read(&s, text, (size_t)size, deadline)) goto done;
    o = mcd_parse_json((const unsigned char *)text, (size_t)size);
    const cJSON *port = cJSON_GetObjectItemCaseSensitive(o, "port");
    const char *name = mcd_js(o, "host");
    char url[64];
    snprintf(url, sizeof(url), "https://%.15s:%d", mcd_js(o, "address"), cJSON_IsNumber(port) ? port->valueint : 0);
    if (!mcd_safe_id(name) || strlen(name) >= MCD_ID_CAP || !strcmp(name, mcd_self.id) || mcd_peer_url(url, address) ||
        mcd_tunnel_is(address->sin_addr.s_addr)) goto done;
    const cJSON *version = cJSON_GetObjectItemCaseSensitive(o, "version");
    if (cJSON_IsNumber(version) && version->valueint != MCD_PROTOCOL) { status = version->valueint < MCD_PROTOCOL ? 411 : 410; goto done; }
    strcpy(host, name);
    *direct = cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(o, "direct"));
    status = 0;
done:
    if (status == 502) mcd_log("tracker", "lookup failed errno=%d", errno);
    cJSON_Delete(o);
    mcd_http_disconnect(fd, slot);
    return status;
}

/* Ask the host of this party to connect to us. The HTTP status, or -1. */
static int call_at(const char *site, const char *id)
{
    int slot, status = -1;
    int64_t deadline = mcd_deadline(10000);
    int fd = mcd_site_open(site, deadline, &slot);
    if (fd < 0) return -1;
    char text[REPLY_MAX], body[MCD_ID_CAP + 40];
    int size = snprintf(body, sizeof(body), "{\"host\":\"%s\",\"port\":%d}", mcd_self.id, mcd_cfg.port);
    int n = snprintf(text, sizeof(text), "POST /v1/party/%s/call HTTP/1.1\r\nHost: %s\r\n" AGENT
                     "Content-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", id, site, size, body);
    mcd_stream s = { .fd = fd };
    if (!mcd_send_all(fd, text, (size_t)n, deadline)) status = reply_head(&s, text, deadline);
    mcd_http_disconnect(fd, slot);
    mcd_log("tracker", "asked the host to connect to us status=%d", status);
    return status;
}

/* The host may have had to use a later server of the list, so ask all of them. */
static int lookup(const char *id, char host[MCD_ID_CAP], struct sockaddr_in *address, bool *direct, char site[sizeof(mcd_cfg.tracker)])
{
    int answer = 502;
    for (unsigned i = 0; mcd_site_name(i, site); ++i) {
        int status = lookup_at(site, id, host, address, direct);
        if (!status) return 0;
        if (answer == 502 || status == 410 || status == 411) answer = status;
    }
    return answer;
}

int mcd_tracker_pair(const char *host, const struct sockaddr_in *address, const unsigned char secret[32],
                     mcd_contact_kind kind, const char **why)
{
    char key[MCD_TOKEN_CAP], proof[MCD_TOKEN_CAP];
    const mcd_pair *old = mcd_pair_by_id(host);
    bool configured = old && mcd_pair_slot(old) < MCD_PAIRS_MAX;
    /* A configured console keeps its key; if it is reached over the Internet, only
     * its address may be out of date. */
    if (configured && !old->dial) return 0;
    if (configured) {
        strcpy(key, old->key); memset(proof, '0', sizeof(proof) - 1); proof[sizeof(proof) - 1] = 0;
    } else if (mcd_http_contact(host, address, kind, secret, key, proof)) {
        mcd_log("tracker", "the host did not answer errno=%d", errno);
        *why = "The host's console cannot be reached. Its router has to open the ports.";
        /* It may still be connected to us, as a former guest of ours. */
        return old ? 0 : 502;
    }
    const mcd_pair *pair = mcd_pair_add(host, address->sin_addr.s_addr, ntohs(address->sin_port), key, proof);
    mbedtls_platform_zeroize(key, sizeof(key));
    if (!pair) { mcd_log("tracker", "this host is not the console that had this id before"); return 503; }
    if (pair != old) {
        if (old && !configured) mcd_http_retire(old);
        if (mcd_http_dial_pair(pair)) return 503;
    }
    mcd_log("tracker", "connected to the host");
    return 0;
}

/* Words for the other end of a tunnel; with talk from the host, without from the guest. */
static int say(int fd, const char *talk, const char *words)
{
    cJSON *o = cJSON_CreateObject(), *body = talk ? cJSON_AddObjectToObject(o, "tunnel") : o;
    cJSON_AddStringToObject(body, talk ? "id" : "host", talk ? talk : mcd_self.id);
    cJSON_AddStringToObject(body, "data", words);
    char *text = cJSON_PrintUnformatted(o);
    int result = text ? mcd_site_send(fd, text, mcd_deadline(5000)) : -1;
    free(text);
    cJSON_Delete(o);
    return result;
}

bool mcd_tracker_awaiting(void)
{
    pthread_mutex_lock(&mu);
    bool yes = awaited.host[0];
    pthread_mutex_unlock(&mu);
    return yes;
}

int mcd_tracker_awaited(const char *host, unsigned char out[32])
{
    pthread_mutex_lock(&mu);
    bool yes = awaited.host[0] && !strcmp(awaited.host, host);
    if (yes) memcpy(out, awaited.secret, 32);
    pthread_mutex_unlock(&mu);
    return yes ? 0 : -1;
}

void mcd_tracker_arrived(const char *host)
{
    pthread_mutex_lock(&mu);
    if (!strcmp(awaited.host, host)) awaited.arrived = true;
    pthread_mutex_unlock(&mu);
}

/* We can be reached and the host cannot, so it connects to us. */
static int call_host(const char *site, const char *id, const char *host, const unsigned char secret[32], const char **why)
{
    /* One at a time: the player may join by code while we look for a new host. */
    static pthread_mutex_t one = PTHREAD_MUTEX_INITIALIZER;
    pthread_mutex_lock(&one);
    const mcd_pair *old = mcd_pair_by_id(host);
    if (old && mcd_pair_slot(old) < MCD_PAIRS_MAX) { pthread_mutex_unlock(&one); return 0; } /* configured; it is connected to us already */
    pthread_mutex_lock(&mu);
    snprintf(awaited.host, sizeof(awaited.host), "%s", host);
    memcpy(awaited.secret, secret, 32);
    awaited.arrived = false;
    pthread_mutex_unlock(&mu);
    bool arrived = false;
    int64_t end = mcd_deadline(CALL_MS), again = 0;
    for (int status = 429; !stop && !arrived && mcd_deadline(0) < end;) {
        /* Somebody else has just called this host. */
        if (status == 429 && mcd_deadline(0) >= again) { status = call_at(site, id); again = mcd_deadline(2200); }
        if (status != 202 && status != 429) break;
        poll(NULL, 0, 50);
        pthread_mutex_lock(&mu);
        arrived = awaited.arrived;
        pthread_mutex_unlock(&mu);
    }
    pthread_mutex_lock(&mu);
    mbedtls_platform_zeroize(&awaited, sizeof(awaited));
    pthread_mutex_unlock(&mu);
    old = mcd_pair_by_id(host);
    pthread_mutex_unlock(&one);
    if (arrived) { mcd_log("tracker", "the host connected to us"); return 0; }
    *why = "The host's console did not connect to yours. Try again.";
    return old && old->guest ? 0 : 502; /* a former guest may still be connected */
}

/* Agree with the host through the server on a tunnel; 0 when there is no way. */
static mcd_tunnel tunnel_to(const char *site, const char *id)
{
    char text[REPLY_MAX], words[MCD_TUNNEL_WORDS];
    int slot, reason, state = 0;
    int64_t end = mcd_deadline(TUNNEL_MS);
    int fd = mcd_site_open(site, end, &slot);
    if (fd < 0) return 0;
    mcd_stream s = { .fd = fd };
    mcd_tunnel t = 0;
    snprintf(text, sizeof(text), "/v1/party/%s/tunnel", id);
    if (mcd_site_upgrade(&s, site, text, end) || !(t = mcd_tunnel_guest())) goto done;
    bool asked = false;
    while (!stop && !(state = mcd_tunnel_ready(t)) && mcd_deadline(0) < end) {
        if (!asked && !mcd_tunnel_say(t, words)) {
            if (say(fd, NULL, words)) break;
            asked = true;
        }
        struct pollfd p = { .fd = fd, .events = POLLIN };
        if (!s.pending_len && poll(&p, 1, 50) <= 0) continue;
        if (mcd_site_read(&s, text, sizeof(text), mcd_deadline(5000), &reason)) {
            mcd_log("tracker", "the tunnel talk ended reason=%d", reason);
            /* What we heard so far may be enough. */
            while (!stop && !(state = mcd_tunnel_ready(t)) && mcd_deadline(0) < end) poll(NULL, 0, 50);
            break;
        }
        cJSON *o = mcd_parse_json((const unsigned char *)text, strlen(text));
        mcd_tunnel_hear(t, mcd_js(o, "data"));
        cJSON_Delete(o);
    }
done:
    mcd_http_disconnect(fd, slot);
    if (state == 1) return t;
    mcd_tunnel_close(t);
    return 0;
}

static int join(const char *code, char host[MCD_ID_CAP], const char *wanted, const char **why)
{
    char plain[CODE_SIZE + 1], id[33];
    unsigned char secret[32];
    if (!normalize(code, plain)) return 404;
    if (derive(plain, id, secret)) return 503;
    struct sockaddr_in address;
    char site[sizeof(mcd_cfg.tracker)];
    bool direct = false;
    int status = lookup(id, host, &address, &direct, site);
    if (!status && wanted && strcmp(host, wanted)) status = 404;
    if (status == 502) *why = "The party server does not answer. Check the Internet connection and try again.";
    if (status == 410) *why = "This version of mcd2-server is too old. Please update it.";
    if (status == 411) { *why = "The host uses an older version of mcd2-server. It has to be updated."; status = 410; }
    bool found = !status, called = found && !direct && reachable_now;
    if (found && !direct && !reachable_now) {
        /* Nobody can connect to either of us. */
        mcd_tunnel t = tunnel_to(site, id);
        if (t) {
            struct sockaddr_in end = { .sin_family = AF_INET, .sin_port = address.sin_port, .sin_addr.s_addr = t };
            status = mcd_tracker_pair(host, &end, secret, MCD_BY_CODE, why);
            if (status) mcd_tunnel_close(t);
            else found = false;
        }
    }
    if (called) status = call_host(site, id, host, secret, why);
    /* The server may not have finished its check of the host, or the host is an old version. */
    if (found && (!called || status == 502)) {
        status = mcd_tracker_pair(host, &address, secret, MCD_BY_CODE, why);
        if (status == 502 && !direct && !called) *why = "Neither your console nor the host's accepts connections. One of you has to open the ports on the router.";
    }
    mbedtls_platform_zeroize(secret, sizeof(secret));
    return status;
}

int mcd_tracker_join(const char *code, char host[MCD_ID_CAP])
{
    const char *why = "Joining did not work. Try again in a minute.";
    int status = join(code, host, NULL, &why);
    if (status) mcd_notify(status == 404 ? "No open party has this code." : why);
    return status;
}

int mcd_tracker_meet(const char *code, const char *host)
{
    const char *why;
    char found[MCD_ID_CAP];
    return join(code, found, host, &why);
}

int mcd_tracker_owner(char out[65])
{
    pthread_mutex_lock(&mu);
    bool have = own.code[0] && !renew;
    if (have) { strcpy(out, own.owner); shared = true; }
    pthread_mutex_unlock(&mu);
    return have ? 0 : -1;
}

void mcd_tracker_renew(void) { renew = true; }

void mcd_tracker_take(const char *code, const char *new_owner)
{
    if (*new_owner && !mcd_token_hex(new_owner)) return;
    pthread_mutex_lock(&mu);
    if (normalize(code, taken.code)) snprintf(taken.owner, sizeof(taken.owner), "%s", new_owner);
    else taken.code[0] = 0;
    taken.free_at = mcd_deadline(LEAVE_CODE_MS);
    pthread_mutex_unlock(&mu);
}

bool mcd_tracker_reachable(void) { return reachable_now; }

int mcd_tracker_secret(unsigned char out[32])
{
    pthread_mutex_lock(&mu);
    bool have = own.code[0];
    if (have) memcpy(out, own.secret, 32);
    pthread_mutex_unlock(&mu);
    return have ? 0 : -1;
}

/* One small text frame, masked as clients must. */
int mcd_site_send(int fd, const char *text, int64_t deadline)
{
    unsigned char frame[8 + 640];
    char mask[9];
    size_t n = strlen(text), head = 2;
    if (n > 640 || mcd_random_hex(mask, 4)) return -1;
    frame[0] = 0x81;
    if (n < 126) frame[1] = (unsigned char)(0x80 | n);
    else { frame[1] = 0x80 | 126; frame[2] = (unsigned char)(n >> 8); frame[3] = (unsigned char)n; head = 4; }
    memcpy(frame + head, mask, 4);
    for (size_t i = 0; i < n; ++i) frame[head + 4 + i] = (unsigned char)(text[i] ^ mask[i & 3]);
    return mcd_send_all(fd, frame, head + 4 + n, deadline);
}

/* The server sends only small unfragmented messages. */
int mcd_site_read(mcd_stream *s, char *out, size_t cap, int64_t deadline, int *reason)
{
    *reason = 0;
    for (;;) {
        unsigned char head[4];
        if (mcd_stream_read(s, head, 2, deadline)) return -1;
        size_t n = head[1];
        if (n > 126 || !(head[0] & 0x80)) return -1;
        if (n == 126) {
            if (mcd_stream_read(s, head + 2, 2, deadline)) return -1;
            n = (size_t)head[2] << 8 | head[3];
        }
        if (n >= cap || mcd_stream_read(s, out, n, deadline)) return -1;
        out[n] = 0;
        if ((head[0] & 15) == 1) return 0;
        if ((head[0] & 15) != 8) continue; /* ping or pong: nothing to answer, we ping ourselves */
        *reason = n >= 2 ? (unsigned char)out[0] << 8 | (unsigned char)out[1] : 0;
        return -1;
    }
}

int mcd_site_upgrade(mcd_stream *s, const char *site, const char *path, int64_t deadline)
{
    char nonce[17], key[32], text[REPLY_MAX], expected[32], actual[64];
    unsigned char digest[20];
    size_t n;
    if (mcd_random_hex(nonce, 8) || mbedtls_base64_encode((unsigned char *)key, sizeof(key), &n, (unsigned char *)nonce, 16)) return -1;
    int size = snprintf(text, sizeof(text), "GET %s HTTP/1.1\r\nHost: %s\r\n" AGENT
                        "Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: %s\r\n\r\n",
                        path, site, key);
    if (mcd_send_all(s->fd, text, (size_t)size, deadline)) return -1;
    int status = reply_head(s, text, deadline);
    if (status != 101) {
        static bool told;
        mcd_log("tracker", "did not accept us status=%d", status);
        if (status == 410 && !told) mcd_notify("This version of mcd2-server is too old. Please update it.");
        told |= status == 410;
        return -1;
    }
    char joined[96];
    snprintf(joined, sizeof(joined), "%s258EAFA5-E914-47DA-95CA-C5AB0DC85B11", key);
    if (mbedtls_sha1((unsigned char *)joined, strlen(joined), digest) ||
        mbedtls_base64_encode((unsigned char *)expected, sizeof(expected), &n, digest, sizeof(digest)) ||
        !header(text, "Sec-WebSocket-Accept", actual, sizeof(actual)) || strcmp(actual, expected)) return -1;
    return 0;
}

static int announce(int fd, int64_t deadline)
{
    struct sockaddr_in local;
    socklen_t size = sizeof(local);
    char lan[INET_ADDRSTRLEN], text[400];
    if (getsockname(fd, (struct sockaddr *)&local, &size) || !inet_ntop(AF_INET, &local.sin_addr, lan, sizeof(lan))) return -1;
    snprintf(text, sizeof(text), "{\"host\":\"%s\",\"port\":%d,\"lan\":\"%s\",\"owner\":\"%s\"}", mcd_self.id, mcd_cfg.port, lan, own.owner); /* written only by this thread */
    return mcd_site_send(fd, text, deadline);
}

/* Retire pairs from party codes some time after their console left the party. */
static void sweep(void)
{
    static int64_t used[MCD_PAIR_SLOTS], next;
    static const mcd_pair *seen[MCD_PAIR_SLOTS];
    int64_t now = mcd_deadline(0);
    if (now < next) return;
    next = now + 1000;
    for (size_t i = MCD_PAIRS_MAX; i < MCD_PAIR_SLOTS; ++i) {
        const mcd_pair *pair = mcd_pair_at(i);
        if (!pair) { seen[i] = NULL; continue; }
        if (!seen[i] || mcd_party_uses(pair->id)) { seen[i] = pair; used[i] = now; }
        else if (now - used[i] > PAIR_IDLE_MS) { mcd_http_retire(pair); seen[i] = NULL; }
    }
}

/* Follow the party: a new code replaces the old one at once. True while hosting. */
static bool follow(void)
{
    char code[CODE_SIZE + 1] = "", id[33] = "", given[16], owner[65] = "";
    unsigned char secret[32] = {0};
    sweep();
    if (stop || !mcd_party_code(given, sizeof(given)) || !normalize(given, code)) code[0] = 0;
    pthread_mutex_lock(&mu);
    if (code[0] && !strcmp(code, taken.code)) {
        if (taken.owner[0]) strcpy(owner, taken.owner);
        else if (mcd_deadline(0) < taken.free_at) code[0] = 0;
    }
    bool fresh = renew, same = !strcmp(code, own.code) && !fresh;
    pthread_mutex_unlock(&mu);
    if (same) return code[0];
    if (fresh || !owner[0]) { if (mcd_random_hex(owner, 32)) code[0] = 0; }
    if (code[0] && derive(code, id, secret)) code[0] = 0;
    pthread_mutex_lock(&mu);
    strcpy(own.code, code); strcpy(own.id, id); strcpy(own.owner, owner); memcpy(own.secret, secret, 32);
    if (fresh) taken.code[0] = 0;
    shared = renew = false;
    pthread_mutex_unlock(&mu);
    mbedtls_platform_zeroize(secret, sizeof(secret));
    return code[0];
}

/* A friend with our code who can be reached, unlike us, asks us to connect. */
typedef struct { char friend[MCD_ID_CAP]; struct sockaddr_in address; unsigned char secret[32]; } call_back;
static atomic_bool calling;

static void *call_work(void *arg)
{
    call_back *c = arg;
    const char *why;
    int status = mcd_tracker_pair(c->friend, &c->address, c->secret, MCD_BY_CALL, &why);
    mcd_log("tracker", "connected to a friend who asked for it status=%d", status);
    mbedtls_platform_zeroize(c, sizeof(*c));
    free(c);
    calling = false;
    return NULL;
}

static void called_back(const cJSON *call)
{
    const char *friend = mcd_js(call, "host");
    const cJSON *port = cJSON_GetObjectItemCaseSensitive(call, "port");
    struct sockaddr_in address;
    char url[64];
    snprintf(url, sizeof(url), "https://%.15s:%d", mcd_js(call, "address"), cJSON_IsNumber(port) ? port->valueint : 0);
    if (!mcd_safe_id(friend) || strlen(friend) >= MCD_ID_CAP || !strcmp(friend, mcd_self.id) || mcd_peer_url(url, &address) ||
        mcd_tunnel_is(address.sin_addr.s_addr)) return;
    /* Anybody with the code can claim an id. Never touch a console paired by hand, nor
     * one that is connected from somewhere else. */
    for (size_t i = 0; i < mcd_cfg.peer_count; ++i) if (!strcmp(mcd_cfg.peers[i].id, friend)) return;
    const mcd_pair *old = mcd_pair_by_id(friend);
    if (old && old->ipv4 != address.sin_addr.s_addr && !mcd_tunnel_is(old->ipv4)) return;
    if (atomic_exchange(&calling, true)) return; /* busy; the friend asks again */
    call_back *c = calloc(1, sizeof(*c));
    pthread_t worker;
    if (c) { strcpy(c->friend, friend); c->address = address; memcpy(c->secret, own.secret, 32); }
    if (!c || pthread_create(&worker, NULL, call_work, c)) { free(c); calling = false; return; }
    pthread_detach(worker);
}

/* Tunnels that guests asked for. Used only by this thread. */
static struct { char talk[17]; mcd_tunnel t; int64_t since; bool asked; } talks[4];

static void tunnel_message(const cJSON *o)
{
    const cJSON *asked = cJSON_GetObjectItemCaseSensitive(o, "tunnel"), *relay = cJSON_GetObjectItemCaseSensitive(o, "relay");
    const char *talk = mcd_js(asked ? asked : relay, "id");
    size_t i = 0;
    if (!*talk || strlen(talk) >= sizeof(talks[0].talk)) return;
    if (relay) {
        while (i < 4 && strcmp(talks[i].talk, talk)) ++i;
        if (i == 4) return;
        if (*mcd_js(relay, "error")) mcd_log("tracker", "no relay: %.20s", mcd_js(relay, "error"));
        mcd_tunnel_relay(talks[i].t, mcd_js(relay, "username"), mcd_js(relay, "credential"));
        return;
    }
    while (i < 4 && talks[i].talk[0]) ++i;
    if (i == 4 || !(talks[i].t = mcd_tunnel_host(mcd_js(asked, "data")))) return;
    strcpy(talks[i].talk, talk);
    talks[i].since = mcd_deadline(0);
    talks[i].asked = false;
}

static int run_talks(int fd)
{
    char words[MCD_TUNNEL_WORDS], text[64];
    for (size_t i = 0; i < 4; ++i) {
        if (!talks[i].talk[0]) continue;
        int64_t age = mcd_deadline(0) - talks[i].since;
        while (!mcd_tunnel_say(talks[i].t, words)) if (say(fd, talks[i].talk, words)) return -1;
        if (!talks[i].asked && age > ASK_RELAY_MS && !mcd_tunnel_ready(talks[i].t)) {
            snprintf(text, sizeof(text), "{\"relay\":\"%s\"}", talks[i].talk);
            if (mcd_site_send(fd, text, mcd_deadline(5000))) return -1;
            talks[i].asked = true;
        }
        if (age > TUNNEL_MS || mcd_tunnel_ready(talks[i].t) < 0) talks[i].talk[0] = 0;
    }
    return 0;
}

static bool talking(void)
{
    for (size_t i = 0; i < 4; ++i) if (talks[i].talk[0]) return true;
    return false;
}

#ifndef STATUS_MS
#define STATUS_MS 15000
#endif
static bool no_status; /* an older tracker, which does not know this message */

/* How many play, and where, for the statistics page: no id, name or code. */
static int report(int fd, char last[160], int64_t *next, bool first)
{
    static char area[MCD_AREA_CAP];
    static int64_t refresh;
    int64_t now = mcd_deadline(0);
    int players, unused[3];
    const char *doing;
    bool open;
    char text[160];
    if (no_status || (!first && now < *next) || !mcd_party_status(&players, &doing, &open)) return 0;
    bool mission = !strcmp(doing, "mission");
    if (mission && now >= refresh) { mcd_character_traits(unused, unused + 1, unused + 2, area); refresh = now + 60000; }
    snprintf(text, sizeof(text), "{\"status\":{\"players\":%d,\"state\":\"%s\",\"public\":%s,\"area\":\"%s\"}}",
             players, doing, open ? "true" : "false", mission ? area : "");
    *next = now + STATUS_MS;
    if (!strcmp(text, last)) { *next = now + 1000; return 0; }
    strcpy(last, text);
    return mcd_site_send(fd, text, mcd_deadline(5000));
}

/* Stay announced until the code changes or the connection ends. True when it worked. */
static bool host_at(const char *site)
{
    char id[33], owner[65], text[REPLY_MAX];
    memset(talks, 0, sizeof(talks));
    strcpy(id, own.id); /* written only by this thread */
    strcpy(owner, own.owner);
    int slot;
    int64_t deadline = mcd_deadline(10000);
    int fd = mcd_site_open(site, deadline, &slot);
    if (fd < 0) return false;
    mcd_stream s = { .fd = fd };
    bool worked = false;
    snprintf(text, sizeof(text), "/v1/party/%s/host", id);
    if (mcd_site_upgrade(&s, site, text, deadline)) goto done;
    /* The check from outside is pointless before the router has answered. */
    while (!stop && !mcd_portmap_settled() && mcd_deadline(0) < deadline - 4000) poll(NULL, 0, 100);
    if (announce(fd, deadline)) goto done;
    int64_t ping = mcd_deadline(MCD_TRACKER_PING_MS), heard = mcd_deadline(0), check = 0, status = 0;
    char reported_status[160] = "";
    bool current;
    while ((current = follow() && !strcmp(id, own.id) && !strcmp(owner, own.owner))) {
        int64_t now = mcd_deadline(0);
        if (now - heard > 2 * MCD_TRACKER_PING_MS + 15000) { mcd_log("tracker", "connection lost"); break; }
        if (now >= ping) {
            if (mcd_site_send(fd, "ping", mcd_deadline(5000))) break;
            ping = now + MCD_TRACKER_PING_MS;
        }
        if (check && now >= check) {
            if (announce(fd, mcd_deadline(5000))) break;
            check = 0;
        }
        if (run_talks(fd)) break;
        if (worked && report(fd, reported_status, &status, !reported_status[0])) break;
        struct pollfd p = { .fd = fd, .events = POLLIN };
        if (!s.pending_len && poll(&p, 1, talking() ? 30 : 250) <= 0) continue;
        int reason;
        if (mcd_site_read(&s, text, sizeof(text), mcd_deadline(5000), &reason)) {
            mcd_log("tracker", "closed our entry reason=%d", reason);
            if (reason == 4400 && reported_status[0]) no_status = true;
            if (reason == 4000) renew = true; /* never throw out the console that took over */
            break;
        }
        heard = now;
        cJSON *o = mcd_parse_json((const unsigned char *)text, strlen(text));
        const cJSON *direct = cJSON_GetObjectItemCaseSensitive(o, "direct");
        if (cJSON_IsBool(direct)) {
            static int reported = -1;
            bool reachable = cJSON_IsTrue(direct);
            if (!worked || reported != reachable)
                mcd_log("tracker", reachable ? "party code ready; this console can be reached from the Internet"
                                             : "party code ready; not reachable from outside, so friends join by a connection the other way or a tunnel");
            reported = reachable;
            reachable_now = reachable;
            worked = true;
            check = now + (reachable ? CHECK_LATER_MS : CHECK_SOON_MS);
        }
        const cJSON *call = cJSON_GetObjectItemCaseSensitive(o, "call");
        if (cJSON_IsObject(call)) called_back(call);
        tunnel_message(o);
        cJSON_Delete(o);
    }
    /* Out of reach for the tracker we may also be for our guests, and one of them may
     * host now. Then it keeps the code; otherwise our old entry ends soon by itself. */
    if (current && shared) renew = true;
done:
    mcd_http_disconnect(fd, slot);
    return worked;
}

static bool host(void)
{
    char site[sizeof(mcd_cfg.tracker)];
    for (unsigned i = 0; !stop && mcd_site_name(i, site); ++i) if (host_at(site)) return true;
    return false;
}

static void *work(void *unused)
{
    (void)unused;
    unsigned failures = 0;
    int64_t retry = 0;
    char last[33] = "";
    while (!stop) {
        bool wanted = follow();
        if (!wanted || strcmp(last, own.id)) { failures = 0; retry = 0; strcpy(last, own.id); }
        if (wanted && mcd_deadline(0) >= retry) {
            if (host()) failures = 0;
            else if (failures < 4) ++failures;
            if (failures == 1 && !stop) mcd_log("tracker", "cannot announce the party code errno=%d; trying again", errno);
            retry = mcd_deadline(failures ? 2500u << failures : 1000u);
        }
        poll(NULL, 0, 200);
    }
    ended = true;
    return NULL;
}

int mcd_tracker_start(void)
{
    if (!mcd_cfg.tracker[0] || mcd_cfg.offline || running) return 0;
    stop = ended = false;
    if (pthread_create(&thread, NULL, work, NULL)) return -1;
    running = true;
    return 0;
}

void mcd_tracker_stop(void)
{
    if (!running) return;
    stop = true;
    /* A name lookup cannot be interrupted, and the next payload waits for us. */
    for (int64_t until = mcd_deadline(3000); (!ended || calling) && mcd_deadline(0) < until;) poll(NULL, 0, 20);
    if (ended) pthread_join(thread, NULL); else pthread_detach(thread);
    running = false;
}
