#include "tunnel.h"
#include "stun.h"
#include "transport.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include "ikcp.h"
#include "mbedtls/md.h"
#include "mbedtls/platform_util.h"

#define TUNNELS 4
#define STREAMS 16
#define CLOSED 32              /* stream numbers that must not come to life again */
#define RELAY_HOST "turn.cloudflare.com"
#define RELAY_PORT 3478
#define CHUNK 1100
#define PROBE_MS 200
#define PROBE_FOR_MS 12000     /* without any answer until then there is no way */
#define DIRECT_FIRST_MS 1500   /* the relay waits this long for a direct way */
#ifndef KEEP_MS
#define KEEP_MS 2000
#endif
#define STALE_MS 2500          /* without news on the current way others are tried */
#ifndef SILENT_MS
#define SILENT_MS 15000        /* then the guest makes a new one; a party waits 30 s */
#endif
#define UNUSED_MS 60000
#define LINGER_MS 15000
#define RETRY_MS 500
#define REFRESH_MS 200000      /* permissions end after 300 s, allocations after 600 s */
#define ALLOCATION_MS 580000

enum { PROBE = 'P', ANSWER = 'A', STREAM = 'K', RESET = 'R', TO_HOST = 'G', TO_CLIENT = 'H' };
#define MARK 0xb7              /* neither STUN nor DTLS nor ChannelData */
#define HEADER 10

typedef struct tunnel tunnel;
typedef struct {
    ikcpcb *kcp;
    tunnel *owner;
    int fd;
    bool ended, peer_ended;    /* no more data from us, from them */
    int64_t ended_at;
    unsigned char out[CHUNK + 1];
    size_t out_at, out_size;
} stream;
typedef struct { struct sockaddr_in to; bool relay; } way;
struct tunnel {
    bool used, guest;
    atomic_bool closing, gone;
    atomic_int state;
    mcd_tunnel name;
    pthread_t thread;
    pthread_mutex_t mu;        /* for everything that other threads touch */
    int net, game;
    unsigned char session[8];
    stream streams[STREAMS];
    uint32_t closed[CLOSED];
    size_t closed_at;
    /* addresses */
    struct sockaddr_in server, mine, theirs, seen, relayed, their_relay;
    way path, relay_source;
    int64_t path_heard;
    bool have_path, told_mine, told_relay;
    unsigned char stun_id[12];
    /* relay */
    char user[130], password[130], realm[130], nonce[260];
    int step;                  /* 0 off, 1 allocate, 2 permit, 3 ready, -1 failed */
    unsigned char turn_id[12];
    int64_t turn_at, refresh_at, allocated_until;
    int turn_tries;
    bool refreshing;
    /* game */
    struct sockaddr_in client;
    uint8_t slot;
    int64_t started, heard, used_at, probe_at, keep_at, stun_at;
};
static tunnel tunnels[TUNNELS];
static pthread_mutex_t all = PTHREAD_MUTEX_INITIALIZER;
static uint32_t counter;

static uint32_t clock_ms(void) { return (uint32_t)mcd_deadline(0); }
static void random_bytes(unsigned char *out, size_t n)
{
    char hex[65];
    if (n > 32 || mcd_random_hex(hex, n)) { memset(out, 0, n); return; }
    for (size_t i = 0; i < n; ++i) { unsigned v = 0; sscanf(hex + 2 * i, "%2x", &v); out[i] = (unsigned char)v; }
}
static bool same(const struct sockaddr_in *a, const struct sockaddr_in *b)
{
    return a->sin_addr.s_addr == b->sin_addr.s_addr && a->sin_port == b->sin_port;
}
static int set_up(int fd)
{
    int flags = fcntl(fd, F_GETFL);
    return flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) || fcntl(fd, F_SETFD, FD_CLOEXEC) ? -1 : 0;
}
static int udp(uint32_t ip)
{
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_addr.s_addr = ip };
    if (fd >= 0 && (set_up(fd) || bind(fd, (struct sockaddr *)&a, sizeof(a)))) { close(fd); fd = -1; }
    return fd;
}

bool mcd_tunnel_is(uint32_t ipv4) { return ntohl(ipv4) >> 24 == 240; }

/* The tunnel, locked, or NULL. */
static tunnel *find(mcd_tunnel name)
{
    tunnel *found = NULL;
    pthread_mutex_lock(&all);
    for (size_t i = 0; name && !found && i < TUNNELS; ++i)
        if (tunnels[i].used && tunnels[i].name == name && !tunnels[i].gone) found = &tunnels[i];
    if (found) pthread_mutex_lock(&found->mu);
    pthread_mutex_unlock(&all);
    return found;
}

/* --- STUN and TURN messages (RFC 8489, RFC 8656) --- */
#define COOKIE 0x2112a442u
enum { ALLOCATE = 0x003, REFRESH = 0x004, PERMIT = 0x008, SEND = 0x016, DATA = 0x017 };
typedef struct { unsigned char b[1600]; size_t n; } message;
static void put16(unsigned char *p, unsigned v) { p[0] = (unsigned char)(v >> 8); p[1] = (unsigned char)v; }
static void put32(unsigned char *p, uint32_t v) { put16(p, v >> 16); put16(p + 2, v & 0xffff); }
static unsigned get16(const unsigned char *p) { return (unsigned)p[0] << 8 | p[1]; }
static uint32_t get32(const unsigned char *p) { return (uint32_t)get16(p) << 16 | get16(p + 2); }
static void start(message *m, unsigned type, const unsigned char id[12])
{
    put16(m->b, type); put16(m->b + 2, 0); put32(m->b + 4, COOKIE);
    memcpy(m->b + 8, id, 12);
    m->n = 20;
}
static void attribute(message *m, unsigned type, const void *value, size_t size)
{
    size_t padded = (size + 3) & ~(size_t)3;
    if (m->n + 4 + padded > sizeof(m->b)) return;
    put16(m->b + m->n, type); put16(m->b + m->n + 2, (unsigned)size);
    memset(m->b + m->n + 4, 0, padded);
    memcpy(m->b + m->n + 4, value, size);
    m->n += 4 + padded;
    put16(m->b + 2, (unsigned)(m->n - 20));
}
static void address(message *m, unsigned type, const struct sockaddr_in *a)
{
    unsigned char v[8] = {0, 1};
    put16(v + 2, ntohs(a->sin_port) ^ (COOKIE >> 16));
    put32(v + 4, ntohl(a->sin_addr.s_addr) ^ COOKIE);
    attribute(m, type, v, sizeof(v));
}
static const unsigned char *look(const unsigned char *p, size_t n, unsigned type, size_t *size)
{
    for (size_t at = 20; at + 4 <= n;) {
        size_t length = get16(p + at + 2);
        if (length > n - at - 4) return NULL;
        if (get16(p + at) == type) { *size = length; return p + at + 4; }
        at += 4 + ((length + 3) & ~(size_t)3);
    }
    return NULL;
}
static bool look_address(const unsigned char *p, size_t n, unsigned type, struct sockaddr_in *out)
{
    size_t size;
    const unsigned char *v = look(p, n, type, &size);
    if (!v || size != 8 || v[1] != 1) return false;
    *out = (struct sockaddr_in){ .sin_family = AF_INET, .sin_port = htons((uint16_t)(get16(v + 2) ^ (COOKIE >> 16))),
                                 .sin_addr.s_addr = htonl(get32(v + 4) ^ COOKIE) };
    return true;
}
/* Long-term credentials: the key is MD5(user:realm:password). */
static void sign(message *m, const tunnel *t)
{
    unsigned char key[16], mac[20];
    char text[400];
    attribute(m, 0x0006, t->user, strlen(t->user));
    attribute(m, 0x0014, t->realm, strlen(t->realm));
    attribute(m, 0x0015, t->nonce, strlen(t->nonce));
    int n = snprintf(text, sizeof(text), "%s:%s:%s", t->user, t->realm, t->password);
    mbedtls_md(mbedtls_md_info_from_type(MBEDTLS_MD_MD5), (unsigned char *)text, (size_t)n, key);
    put16(m->b + 2, (unsigned)(m->n - 20 + 24)); /* the length counts this attribute, too */
    mbedtls_md_hmac(mbedtls_md_info_from_type(MBEDTLS_MD_SHA1), key, sizeof(key), m->b, m->n, mac);
    attribute(m, 0x0008, mac, sizeof(mac));
    mbedtls_platform_zeroize(text, sizeof(text));
    mbedtls_platform_zeroize(key, sizeof(key));
}
static void turn_request(tunnel *t, int64_t now)
{
    message m;
    t->turn_at = now + (t->turn_tries < 10 ? RETRY_MS : 4000);
    if (++t->turn_tries > 10 && (!t->allocated_until || now > t->allocated_until)) {
        mcd_log("tunnel", "the relay does not answer step=%d", t->step);
        t->step = -1;
        return;
    }
    if (t->step == 1 || (t->refreshing && t->step == 2)) start(&m, t->refreshing ? REFRESH : ALLOCATE, t->turn_id);
    else { start(&m, PERMIT, t->turn_id); address(&m, 0x0012, &t->theirs); }
    if (t->step == 1 && !t->refreshing) attribute(&m, 0x0019, "\x11\0\0\0", 4); /* UDP */
    if (t->nonce[0]) sign(&m, t);
    (void)sendto(t->net, m.b, m.n, 0, (struct sockaddr *)&t->server, sizeof(t->server));
}
static void turn_next(tunnel *t, int step)
{
    t->step = step;
    t->turn_tries = 0;
    t->turn_at = 0;
    random_bytes(t->turn_id, sizeof(t->turn_id)); /* late copies of the last answer do not count */
}
static void copy_text(const unsigned char *p, size_t n, unsigned type, char *out, size_t cap)
{
    size_t size;
    const unsigned char *v = look(p, n, type, &size);
    if (!v || size >= cap || memchr(v, 0, size)) return;
    memcpy(out, v, size);
    out[size] = 0;
}
static void datagram(tunnel *t, const unsigned char *p, size_t n, const way *from);
static void from_server(tunnel *t, const unsigned char *p, size_t n)
{
    size_t size;
    unsigned type = get16(p);
    if (type == DATA) {
        way from = { .relay = true };
        const unsigned char *data = look(p, n, 0x0013, &size);
        if (data && look_address(p, n, 0x0012, &from.to)) datagram(t, data, size, &from);
        return;
    }
    if (!t->mine.sin_port && !mcd_stun_response(p, n, t->stun_id, &t->mine)) return;
    if (t->step < 1 || t->step > 2 || memcmp(p + 8, t->turn_id, 12)) return;
    if ((type & 0x0110) == 0x0110) {
        const unsigned char *error = look(p, n, 0x0009, &size);
        int code = error && size >= 4 ? error[2] * 100 + error[3] : 0;
        bool first = !t->nonce[0];
        if ((code == 401 && first) || code == 438) {
            copy_text(p, n, 0x0014, t->realm, sizeof(t->realm));
            copy_text(p, n, 0x0015, t->nonce, sizeof(t->nonce));
            int tries = t->turn_tries;
            turn_next(t, t->step);
            t->turn_tries = code == 438 ? tries : 0;
            return;
        }
        mcd_log("tunnel", "the relay refused step=%d code=%d", t->step, code);
        if (t->allocated_until) { /* it goes on until the relay ends it */
            t->refreshing = false;
            t->step = 3;
            return;
        }
        t->step = -1;
        return;
    }
    if (t->step == 1 && !t->refreshing) {
        if (!look_address(p, n, 0x0016, &t->relayed)) { t->step = -1; return; }
        t->allocated_until = mcd_deadline(ALLOCATION_MS);
        turn_next(t, 2);
    } else if (t->refreshing && type == (REFRESH | 0x0100)) {
        t->refreshing = false; /* then the permission */
        t->allocated_until = mcd_deadline(ALLOCATION_MS);
        turn_next(t, 2);
    } else turn_next(t, 3);
}

/* --- datagrams between the two consoles --- */
static void send_way(tunnel *t, const way *w, int type, const void *data, size_t size)
{
    unsigned char packet[1500];
    if (size > sizeof(packet) - HEADER || !w->to.sin_port) return;
    packet[0] = MARK; packet[1] = (unsigned char)type;
    memcpy(packet + 2, t->session, 8);
    memcpy(packet + HEADER, data, size);
    if (!w->relay) {
        (void)sendto(t->net, packet, HEADER + size, 0, (struct sockaddr *)&w->to, sizeof(w->to));
        return;
    }
    if (t->step < 2) return;
    message m;
    unsigned char id[12];
    memcpy(id, t->turn_id, sizeof(id)); /* indications are not answered */
    start(&m, SEND, id);
    address(&m, 0x0012, &w->to);
    attribute(&m, 0x0013, packet, HEADER + size);
    (void)sendto(t->net, m.b, m.n, 0, (struct sockaddr *)&t->server, sizeof(t->server));
}
static void send_peer(tunnel *t, int type, const void *data, size_t size)
{
    if (t->have_path) send_way(t, &t->path, type, data, size);
}
static int kcp_output(const char *data, int size, ikcpcb *kcp, void *user)
{
    (void)kcp;
    stream *s = user;
    send_peer(s->owner, STREAM, data, (size_t)size);
    return 0;
}

/* --- streams --- */
static uint32_t conv_of(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static void end_stream(stream *s, bool tell)
{
    tunnel *t = s->owner;
    unsigned char conv[4] = {(unsigned char)s->kcp->conv, (unsigned char)(s->kcp->conv >> 8), (unsigned char)(s->kcp->conv >> 16),
                             (unsigned char)(s->kcp->conv >> 24)};
    if (tell) send_peer(t, RESET, conv, sizeof(conv));
    t->closed[t->closed_at++ % CLOSED] = s->kcp->conv;
    ikcp_release(s->kcp);
    if (s->fd >= 0) close(s->fd);
    memset(s, 0, sizeof(*s));
    s->fd = -1;
}
static stream *new_stream(tunnel *t, uint32_t conv, int fd)
{
    for (size_t i = 0; i < STREAMS; ++i) {
        stream *s = &t->streams[i];
        if (s->kcp) continue;
        memset(s, 0, sizeof(*s));
        s->owner = t; s->fd = fd;
        if (!(s->kcp = ikcp_create(conv, s))) return NULL;
        ikcp_setoutput(s->kcp, kcp_output);
        ikcp_nodelay(s->kcp, 1, 20, 2, 1);
        ikcp_wndsize(s->kcp, 128, 256);
        ikcp_setmtu(s->kcp, CHUNK + 1 + 24);
        ikcp_update(s->kcp, clock_ms());
        return s;
    }
    return NULL;
}
static int pair_of_fds(int out[2])
{
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, out)) return -1;
    if (!set_up(out[0]) && !set_up(out[1])) return 0;
    close(out[0]); close(out[1]);
    return -1;
}
static void stream_input(tunnel *t, const unsigned char *p, size_t n)
{
    if (n < 24) return;
    uint32_t conv = conv_of(p);
    for (size_t i = 0; i < STREAMS; ++i)
        if (t->streams[i].kcp && t->streams[i].kcp->conv == conv) {
            ikcp_input(t->streams[i].kcp, (const char *)p, (long)n);
            t->used_at = mcd_deadline(0);
            return;
        }
    bool old = false;
    for (size_t i = 0; i < CLOSED; ++i) old |= t->closed[i] == conv;
    /* The numbers of the guest are even, those of the host odd. A new one starts with its
     * first piece of data (command 81, number 0). */
    int fds[2];
    if (!old && conv && (conv & 1) == (t->guest ? 1u : 0u) && p[4] == 81 && !conv_of(p + 12)) {
        if (pair_of_fds(fds)) return;
        stream *s = new_stream(t, conv, fds[0]);
        if (!s) { close(fds[0]); close(fds[1]); return; }
        ikcp_input(s->kcp, (const char *)p, (long)n);
        t->used_at = mcd_deadline(0);
        mcd_http_adopt(fds[1], t->name);
        return;
    }
    if (old || p[4] == 81) send_peer(t, RESET, p, 4);
}
static void run_stream(tunnel *t, stream *s, bool readable, int64_t now)
{
    unsigned char chunk[CHUNK + 1];
    while (readable && !s->ended && ikcp_waitsnd(s->kcp) < 128) {
        ssize_t n = recv(s->fd, chunk + 1, CHUNK, 0);
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) break;
        if (n < 0 && errno == EINTR) continue;
        chunk[0] = n > 0 ? 'd' : 'e';
        ikcp_send(s->kcp, (char *)chunk, n > 0 ? (int)n + 1 : 1);
        if (n <= 0) { s->ended = true; s->ended_at = now; }
    }
    for (;;) {
        while (s->out_at < s->out_size) {
            ssize_t n = send(s->fd, s->out + s->out_at, s->out_size - s->out_at, 0);
            if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) goto later;
            if (n <= 0) { s->out_at = s->out_size; s->peer_ended = true; break; } /* nobody reads any more */
            s->out_at += (size_t)n;
        }
        int n = ikcp_recv(s->kcp, (char *)s->out, sizeof(s->out));
        if (n <= 0) break;
        s->out_at = 1; s->out_size = (size_t)n;
        if (s->out[0] == 'e') { s->out_size = 1; s->peer_ended = true; shutdown(s->fd, SHUT_WR); }
    }
later:
    ikcp_update(s->kcp, clock_ms());
    if (s->kcp->state) { end_stream(s, true); return; }
    if (s->ended && !ikcp_waitsnd(s->kcp) && (s->peer_ended || now - s->ended_at > LINGER_MS)) end_stream(s, !s->peer_ended);
    (void)t;
}

/* The guest reaches the relay as an ordinary address. */
static bool relayed(const tunnel *t, const way *w)
{
    return w->relay || (t->their_relay.sin_port && same(&w->to, &t->their_relay));
}

static void datagram(tunnel *t, const unsigned char *p, size_t n, const way *from)
{
    if (n < HEADER || p[0] != MARK || memcmp(p + 2, t->session, 8)) return;
    int64_t now = mcd_deadline(0);
    const unsigned char *data = p + HEADER;
    size_t size = n - HEADER;
    t->heard = now;
    if (from->relay) t->relay_source = *from; else if (!relayed(t, from)) t->seen = from->to;
    if (t->have_path && from->relay == t->path.relay && same(&from->to, &t->path.to)) t->path_heard = now;
    switch (p[1]) {
    case PROBE: send_way(t, from, ANSWER, "", 0); break;
    case ANSWER:
        /* This way works in both directions. Direct is better than the relay. */
        if (!t->have_path || now - t->path_heard > STALE_MS + KEEP_MS || (relayed(t, &t->path) && !relayed(t, from))) {
            if (!t->have_path || relayed(t, &t->path) != relayed(t, from))
                mcd_log("tunnel", relayed(t, from) ? "connected through the relay" : "connected directly through both routers");
            t->path = *from;
            t->have_path = true;
            t->path_heard = now;
        }
        break;
    case STREAM: stream_input(t, data, size); break;
    case RESET:
        for (size_t i = 0; size == 4 && i < STREAMS; ++i)
            if (t->streams[i].kcp && t->streams[i].kcp->conv == conv_of(data)) end_stream(&t->streams[i], false);
        break;
    case TO_HOST:
    case TO_CLIENT:
        if (size < 2 || data[0] > 2) break;
        t->used_at = now;
        struct sockaddr_in to = t->client;
        if (p[1] == TO_HOST)
            to = (struct sockaddr_in){ .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK),
                                       .sin_port = htons((uint16_t)(mcd_cfg.port + 1 + data[0])) };
        if (to.sin_port) (void)sendto(t->game, data + 1, size - 1, 0, (struct sockaddr *)&to, sizeof(to));
        break;
    default: break;
    }
}
static void game_input(tunnel *t)
{
    unsigned char buf[1401];
    for (int i = 0; i < 64; ++i) {
        struct sockaddr_in from;
        socklen_t length = sizeof(from);
        ssize_t n = recvfrom(t->game, buf + 1, sizeof(buf) - 1, 0, (struct sockaddr *)&from, &length);
        if (n < 0) return;
        if (!n || from.sin_addr.s_addr != htonl(INADDR_LOOPBACK)) continue;
        int slot = ntohs(from.sin_port) - mcd_cfg.port - 1;
        bool host = slot >= 0 && slot < 3; /* one of our own public game ports */
        if (!host) t->client = from;
        buf[0] = host ? (unsigned char)slot : t->slot;
        t->used_at = mcd_deadline(0);
        send_peer(t, host ? TO_CLIENT : TO_HOST, buf, (size_t)n + 1);
    }
}
static void probe(tunnel *t)
{
    way w = { .to = t->theirs };
#ifdef MCD_TRACKER_TEST
    if (!getenv("MCD_RELAY_ONLY"))
#endif
    send_way(t, &w, PROBE, "", 0);
    if (t->seen.sin_port && !same(&t->seen, &t->theirs)) { w.to = t->seen; send_way(t, &w, PROBE, "", 0); }
    /* The guest reaches the relay as an ordinary address; the host is its client. */
    if (t->their_relay.sin_port) { w.to = t->their_relay; send_way(t, &w, PROBE, "", 0); }
    if (t->relay_source.to.sin_port) send_way(t, &t->relay_source, PROBE, "", 0);
}

static void *work(void *arg)
{
    tunnel *t = arg;
    const char *name = RELAY_HOST;
    char port[8];
    snprintf(port, sizeof(port), "%d", RELAY_PORT);
#ifdef MCD_TRACKER_TEST
    char test[64];
    if (getenv("MCD_RELAY")) {
        snprintf(test, sizeof(test), "%s", getenv("MCD_RELAY"));
        char *colon = strchr(test, ':');
        if (colon) { *colon = 0; snprintf(port, sizeof(port), "%s", colon + 1); }
        name = test;
    }
#endif
    struct addrinfo hint = { .ai_family = AF_INET, .ai_socktype = SOCK_DGRAM }, *found = NULL;
    if (getaddrinfo(name, port, &hint, &found) || !found) { mcd_log("tunnel", "no address for the relay"); goto end; }
    pthread_mutex_lock(&t->mu);
    memcpy(&t->server, found->ai_addr, sizeof(t->server));
    pthread_mutex_unlock(&t->mu);
    freeaddrinfo(found);
    while (!t->closing) {
        struct pollfd fds[2 + STREAMS];
        int map[STREAMS], n = 2, wait = 50;
        fds[0] = (struct pollfd){ .fd = t->net, .events = POLLIN };
        fds[1] = (struct pollfd){ .fd = t->game, .events = POLLIN };
        pthread_mutex_lock(&t->mu);
        for (int i = 0; i < STREAMS; ++i) {
            stream *s = &t->streams[i];
            map[i] = -1;
            if (!s->kcp) continue;
            short events = (short)((!s->ended && ikcp_waitsnd(s->kcp) < 128 ? POLLIN : 0) | (s->out_at < s->out_size ? POLLOUT : 0));
            if (ikcp_waitsnd(s->kcp)) wait = 10;
            map[i] = n;
            fds[n++] = (struct pollfd){ .fd = events ? s->fd : -1, .events = events };
        }
        pthread_mutex_unlock(&t->mu);
        (void)poll(fds, (nfds_t)n, wait);
        pthread_mutex_lock(&t->mu);
        int64_t now = mcd_deadline(0);
        if (fds[0].revents & (POLLERR | POLLHUP | POLLNVAL)) {
            /* The console ends our sockets when its network goes down. The other end
             * learns the new port from our next probe. */
            int error = 0;
            socklen_t length = sizeof(error);
            (void)getsockopt(t->net, SOL_SOCKET, SO_ERROR, &error, &length);
            if (fds[0].revents & (POLLHUP | POLLNVAL)) {
                int fresh = udp(htonl(INADDR_ANY));
                if (fresh >= 0) { close(t->net); t->net = fresh; }
                if (t->step > 0) { t->allocated_until = t->refresh_at = 0; t->refreshing = false; turn_next(t, 1); }
            }
            pthread_mutex_unlock(&t->mu);
            poll(NULL, 0, 20);
            continue;
        }
        unsigned char buf[1600];
        for (int i = 0; i < 128; ++i) {
            way from = {0};
            socklen_t length = sizeof(from.to);
            ssize_t size = recvfrom(t->net, buf, sizeof(buf), 0, (struct sockaddr *)&from.to, &length);
            if (size < 0) break;
            if (size >= 20 && same(&from.to, &t->server) && mcd_stun_is_message(buf, (size_t)size)) from_server(t, buf, (size_t)size);
            else datagram(t, buf, (size_t)size, &from);
        }
        game_input(t);
        bool streams = false;
        for (int i = 0; i < STREAMS; ++i) {
            stream *s = &t->streams[i];
            if (!s->kcp) continue;
            streams = true;
            run_stream(t, s, map[i] < 0 || (fds[map[i]].revents & (POLLIN | POLLHUP | POLLERR)), now);
        }
        if (!t->mine.sin_port && now >= t->stun_at) {
            unsigned char request[MCD_STUN_REQUEST_SIZE];
            mcd_stun_request(request, t->stun_id);
            (void)sendto(t->net, request, sizeof(request), 0, (struct sockaddr *)&t->server, sizeof(t->server));
            t->stun_at = now + 300;
        }
        if (t->user[0] && !t->step && t->theirs.sin_port) turn_next(t, 1);
        if (t->step == 3 && now >= t->refresh_at) {
            if (t->refresh_at) { t->refreshing = true; turn_next(t, 2); }
            t->refresh_at = now + REFRESH_MS;
        }
        if ((t->step == 1 || t->step == 2) && now >= t->turn_at) turn_request(t, now);
        bool looking = !t->have_path || now - t->path_heard > STALE_MS + KEEP_MS ||
                       (relayed(t, &t->path) && now < t->started + PROBE_FOR_MS);
        if (now >= (looking ? t->probe_at : t->keep_at)) {
            if (t->theirs.sin_port) probe(t);
            t->probe_at = now + PROBE_MS;
            t->keep_at = now + KEEP_MS;
        }
        /* A direct way may need a moment longer than the relay. */
        if (t->have_path && !t->state && (!relayed(t, &t->path) || now - t->started > DIRECT_FIRST_MS)) t->state = 1;
        bool lost = t->have_path ? now - t->heard > SILENT_MS : now - t->started > PROBE_FOR_MS;
        if (streams) t->used_at = now;
        if (lost || (t->have_path && now - t->used_at > UNUSED_MS)) {
            mcd_log("tunnel", lost && !t->have_path ? "no way to the other console" : lost ? "the other console is silent" : "closed");
            t->closing = true;
        }
        pthread_mutex_unlock(&t->mu);
    }
end:
    t->gone = true;
    t->state = -1;
    pthread_mutex_lock(&t->mu);
    for (size_t i = 0; i < STREAMS; ++i) if (t->streams[i].kcp) end_stream(&t->streams[i], true);
    close(t->net); close(t->game);
    mbedtls_platform_zeroize(t->password, sizeof(t->password));
    pthread_mutex_unlock(&t->mu);
    return NULL;
}

static mcd_tunnel open_tunnel(bool guest, const unsigned char session[8], const struct sockaddr_in *theirs)
{
    mcd_tunnel name = 0;
    pthread_mutex_lock(&all);
    for (size_t i = 0; i < TUNNELS && !name; ++i) {
        tunnel *t = &tunnels[i];
        if (t->used && !t->gone) continue;
        if (t->used) { pthread_join(t->thread, NULL); pthread_mutex_destroy(&t->mu); }
        memset(t, 0, sizeof(*t));
        for (size_t j = 0; j < STREAMS; ++j) t->streams[j].fd = -1;
        t->net = udp(htonl(INADDR_ANY)); t->game = udp(htonl(INADDR_LOOPBACK));
        t->guest = guest;
        memcpy(t->session, session, 8);
        if (theirs) t->theirs = *theirs;
        random_bytes(t->stun_id, sizeof(t->stun_id));
        t->started = t->heard = t->used_at = mcd_deadline(0);
        counter = (counter + 1) & 0xffffff;
        if (!counter) counter = 1;
        t->name = htonl(240u << 24 | counter);
        if (t->net < 0 || t->game < 0 || pthread_mutex_init(&t->mu, NULL)) {
            if (t->net >= 0) close(t->net);
            if (t->game >= 0) close(t->game);
            break;
        }
        if (pthread_create(&t->thread, NULL, work, t)) { close(t->net); close(t->game); pthread_mutex_destroy(&t->mu); break; }
        t->used = true;
        name = t->name;
    }
    pthread_mutex_unlock(&all);
    return name;
}

/* "a.b.c.d:port" of a public or home address. */
static bool parse(const char *text, struct sockaddr_in *out)
{
    char url[64];
    if (strlen(text) > 21) return false;
    snprintf(url, sizeof(url), "https://%s", text);
    return !mcd_peer_url(url, out) && !mcd_tunnel_is(out->sin_addr.s_addr) && ntohl(out->sin_addr.s_addr) >> 24 != 127;
}
static void show(const struct sockaddr_in *a, char out[24])
{
    char ip[INET_ADDRSTRLEN] = "";
    inet_ntop(AF_INET, &a->sin_addr, ip, sizeof(ip));
    snprintf(out, 24, "%s:%u", ip, (unsigned)ntohs(a->sin_port));
}

mcd_tunnel mcd_tunnel_guest(void)
{
    unsigned char session[8];
    random_bytes(session, sizeof(session));
    return open_tunnel(true, session, NULL);
}

mcd_tunnel mcd_tunnel_host(const char *words)
{
    unsigned char session[8];
    struct sockaddr_in theirs;
    mcd_tunnel name = 0;
    cJSON *o = mcd_parse_json((const unsigned char *)words, strlen(words));
    const char *hex = mcd_js(o, "s");
    if (strlen(hex) == 16 && strspn(hex, "0123456789abcdef") == 16 && parse(mcd_js(o, "a"), &theirs)) {
        for (int i = 0; i < 8; ++i) { unsigned v = 0; sscanf(hex + 2 * i, "%2x", &v); session[i] = (unsigned char)v; }
        name = open_tunnel(false, session, &theirs);
    }
    cJSON_Delete(o);
    return name;
}

int mcd_tunnel_say(mcd_tunnel name, char out[MCD_TUNNEL_WORDS])
{
    tunnel *t = find(name);
    if (!t) return -1;
    char mine[24], relay[24];
    int n = 0;
    if (t->mine.sin_port && !t->told_mine) {
        show(&t->mine, mine);
        if (t->guest) {
            n = snprintf(out, MCD_TUNNEL_WORDS, "{\"s\":\"");
            for (int i = 0; i < 8; ++i) n += snprintf(out + n, 3, "%02x", t->session[i]);
            n += snprintf(out + n, (size_t)(MCD_TUNNEL_WORDS - n), "\",\"a\":\"%s\"}", mine);
        } else n = snprintf(out, MCD_TUNNEL_WORDS, "{\"a\":\"%s\"}", mine);
        t->told_mine = true;
    } else if (t->step == 3 && !t->told_relay) {
        show(&t->relayed, relay);
        n = snprintf(out, MCD_TUNNEL_WORDS, "{\"r\":\"%s\"}", relay);
        t->told_relay = true;
    }
    pthread_mutex_unlock(&t->mu);
    return n ? 0 : -1;
}

void mcd_tunnel_hear(mcd_tunnel name, const char *words)
{
    tunnel *t = find(name);
    if (!t) return;
    cJSON *o = mcd_parse_json((const unsigned char *)words, strlen(words));
    struct sockaddr_in a;
    if (!t->theirs.sin_port && parse(mcd_js(o, "a"), &a)) t->theirs = a;
    if (t->guest && parse(mcd_js(o, "r"), &a)) t->their_relay = a;
    cJSON_Delete(o);
    pthread_mutex_unlock(&t->mu);
}

void mcd_tunnel_relay(mcd_tunnel name, const char *user, const char *password)
{
    tunnel *t = find(name);
    if (!t) return;
    if (*user && *password && strlen(user) < sizeof(t->user) && strlen(password) < sizeof(t->password)) {
        strcpy(t->user, user);
        strcpy(t->password, password);
    }
    pthread_mutex_unlock(&t->mu);
}

int mcd_tunnel_ready(mcd_tunnel name)
{
    tunnel *t = find(name);
    if (!t) return -1;
    int state = t->state;
    pthread_mutex_unlock(&t->mu);
    return state;
}

void mcd_tunnel_close(mcd_tunnel name)
{
    tunnel *t = find(name);
    if (!t) return;
    t->closing = true;
    pthread_mutex_unlock(&t->mu);
}

void mcd_tunnel_stop(void)
{
    pthread_mutex_lock(&all);
    for (size_t i = 0; i < TUNNELS; ++i) if (tunnels[i].used) tunnels[i].closing = true;
    /* A name lookup cannot be interrupted, and the next payload waits for us. */
    int64_t until = mcd_deadline(3000);
    for (size_t i = 0; i < TUNNELS; ++i) {
        tunnel *t = &tunnels[i];
        if (!t->used) continue;
        while (!t->gone && mcd_deadline(0) < until) poll(NULL, 0, 10);
        if (t->gone) { pthread_join(t->thread, NULL); pthread_mutex_destroy(&t->mu); t->used = false; }
        else pthread_detach(t->thread);
    }
    pthread_mutex_unlock(&all);
}

int mcd_tunnel_connect(mcd_tunnel name)
{
    int fds[2];
    uint32_t conv = 0;
    random_bytes((unsigned char *)&conv, sizeof(conv));
    tunnel *t = find(name);
    if (!t) { errno = ENETUNREACH; return -1; }
    conv = (conv & ~1u) | (t->guest ? 0u : 1u);
    if (!conv) conv = 2;
    int result = -1;
    errno = EMFILE;
    if (t->state == 1 && !pair_of_fds(fds)) {
        if (new_stream(t, conv, fds[0])) result = fds[1];
        else { close(fds[0]); close(fds[1]); errno = EMFILE; }
    }
    pthread_mutex_unlock(&t->mu);
    return result;
}

int mcd_tunnel_source(mcd_tunnel name, struct sockaddr_in *out)
{
    tunnel *t = find(name);
    if (!t) { errno = ENETUNREACH; return -1; }
    socklen_t size = sizeof(*out);
    int result = getsockname(t->game, (struct sockaddr *)out, &size);
    pthread_mutex_unlock(&t->mu);
    return result;
}

int mcd_tunnel_game(mcd_tunnel name, unsigned n, struct sockaddr_in *out)
{
    tunnel *t = find(name);
    if (!t) { errno = ENETUNREACH; return -1; }
    socklen_t size = sizeof(*out);
    int result = getsockname(t->game, (struct sockaddr *)out, &size);
    t->slot = (uint8_t)n;
    pthread_mutex_unlock(&t->mu);
    return result;
}
