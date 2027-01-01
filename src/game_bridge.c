#define _POSIX_C_SOURCE 200809L
#include "game_bridge.h"
#include "mcd.h"
#include "secure.h"
#include "abuse.h"
#include "transport.h"
#include "host_patch.h"
#include "tunnel.h"
#include "pace.h"
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
#include "mbedtls/platform_util.h"

#define SLOTS 3
#ifndef MCD_GAME_HANDSHAKE_MS
#define MCD_GAME_HANDSHAKE_MS 1800
#endif
#ifndef MCD_GAME_COOKIE_MS
#define MCD_GAME_COOKIE_MS 1000 /* one round trip; mobile networks exceed 250 ms */
#endif
#define OPENER_MS 250         /* a host that cannot be reached opens its router this often */
#ifndef MCD_GAME_OPENER_WAIT_MS
#define MCD_GAME_OPENER_WAIT_MS 6000
#endif
#define AUTH_IDLE_MS 120000
#define COVERAGE_MS 100
#define DRAIN_MAX 64
#define PACKETS_SEC 512u
#define BYTES_SEC (512u * 1024u)

struct slot {
    pthread_t thread;
    bool started, initialized, failed, approved, ready, client;
    bool reverse; /* client: the host cannot be reached and sends to our public port first */
    struct sockaddr_in opener; /* host: that port of the guest, when we cannot be reached */
    uint64_t revision, sender_revision;
    char user[MCD_ID_CAP], reserved_user[MCD_ID_CAP];
    char identity[65], previous_identity[65], key_hex[65];
    unsigned char key[32];
    struct in_addr expected;
    in_port_t expected_port; /* host: of the tunnel that this guest uses, otherwise 0 */
    uint16_t public_port, proxy_port;
    uint8_t number; /* client: which of the three game ports of the host */
    size_t hero_count;
    mcd_host_admission_member heroes[MCD_HOST_ADMISSION_MAX];
};
static pthread_mutex_t admin = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t changed = PTHREAD_COND_INITIALIZER;
static struct {
    bool running, client, admission_ok, admission_dirty, coverage_ok, coverage_checking;
    unsigned retry_ms;
    int64_t retry_at, coverage_until;
    uint64_t epoch, sender_generation;
    uint16_t native_port;
    char session[MCD_ID_CAP];
    struct slot slots[SLOTS];
} bridge;
static void wipe(void *p, size_t n) { mbedtls_platform_zeroize(p, n); }
static bool text(const char *s, size_t cap) { return s && *s && strlen(s) < cap; }
static void publish_admission(void) {
    if (bridge.client) return;
    mcd_host_admission_member list[MCD_HOST_ADMISSION_MAX];
    size_t count = 0;
    for (unsigned i = 0; i < SLOTS; ++i) {
        struct slot *s = &bridge.slots[i];
        if (!bridge.running || !bridge.coverage_ok || !s->approved || !s->ready) continue;
        for (size_t j = 0; j < s->hero_count; ++j) {
            list[count] = s->heroes[j]; list[count++].port = s->proxy_port;
        }
    }
    bridge.admission_ok = mcd_host_admission_publish(list, count) == 0;
    bridge.admission_dirty = !bridge.admission_ok;
    if (bridge.admission_ok) bridge.retry_ms = 100;
    else {
        if (!bridge.retry_ms) bridge.retry_ms = 100;
        bridge.retry_at = mcd_deadline(bridge.retry_ms);
        if (bridge.retry_ms < 1000) bridge.retry_ms = bridge.retry_ms > 500 ? 1000 : bridge.retry_ms * 2;
    }
}
static void retry_admission(void) {
    if (bridge.admission_dirty && mcd_deadline(0) >= bridge.retry_at) publish_admission();
}
/* Kernel/game inspection never holds the forwarding mutex. While inspection is
 * in progress or its <=100ms lease expires, all native delivery is paused. */
static void check_coverage(uint64_t epoch, uint16_t native_port) {
    pthread_mutex_lock(&mu);
    if (!bridge.running || bridge.client || bridge.epoch != epoch ||
        bridge.coverage_checking || mcd_deadline(0) < bridge.coverage_until) {
        pthread_mutex_unlock(&mu); return;
    }
    bridge.coverage_checking = true;
    pthread_mutex_unlock(&mu);
    bool covered = mcd_host_port() == native_port;
    pthread_mutex_lock(&mu);
    if (bridge.running && bridge.epoch == epoch) {
        bool changed_coverage = covered != bridge.coverage_ok;
        bridge.coverage_ok = covered; bridge.coverage_checking = false;
        bridge.coverage_until = mcd_deadline(COVERAGE_MS);
        if (changed_coverage) publish_admission();
    }
    pthread_mutex_unlock(&mu);
}
static void clear_member(struct slot *s) {
    s->approved = s->ready = false; ++s->revision;
    wipe(s->key, sizeof(s->key)); wipe(s->key_hex, sizeof(s->key_hex));
    wipe(s->identity, sizeof(s->identity)); wipe(s->previous_identity, sizeof(s->previous_identity));
    memset(&s->opener, 0, sizeof(s->opener));
    s->user[0] = 0; s->hero_count = 0; wipe(s->heroes, sizeof(s->heroes));
    /* reserved_user and the worker-owned proxy socket survive revocation: no
     * different console can inherit this Unreal source endpoint this session. */
}
static bool current(struct slot *s, uint64_t epoch, uint64_t revision) {
    return bridge.running && bridge.epoch == epoch && s->approved && s->revision == revision;
}
static bool forwarding(struct slot *s, uint64_t epoch, uint64_t revision) {
    return current(s, epoch, revision) && s->ready && (bridge.client ||
        /* Another slot may be rechecking right now: the last answer stays good for
         * one more interval, or its guest packets would be dropped every time. */
        (bridge.admission_ok && bridge.coverage_ok && mcd_deadline(0) < bridge.coverage_until + COVERAGE_MS));
}
static int decode(const char *s, unsigned char out[32]) {
    if (!s || strlen(s) != 64) return -1;
    for (unsigned i = 0; i < 32; ++i) {
        unsigned v = 0;
        for (unsigned j = 0; j < 2; ++j) {
            char c = s[i * 2 + j];
            unsigned x = c >= '0' && c <= '9' ? (unsigned)(c - '0') :
                c >= 'a' && c <= 'f' ? (unsigned)(c - 'a' + 10) : 16;
            if (x > 15) { wipe(out, 32); return -1; }
            v = v * 16 + x;
        }
        out[i] = (unsigned char)v;
    }
    return 0;
}
static int udp(struct in_addr ip, uint16_t port) {
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return -1;
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_addr = ip, .sin_port = htons(port) };
    if (fcntl(fd, F_SETFL, O_NONBLOCK) || fcntl(fd, F_SETFD, FD_CLOEXEC) ||
        bind(fd, (struct sockaddr *)&a, sizeof(a))) { close(fd); return -1; }
    return fd;
}
static uint16_t local_port(int fd) {
    struct sockaddr_in a; socklen_t n = sizeof(a);
    return getsockname(fd, (struct sockaddr *)&a, &n) ? 0 : ntohs(a.sin_port);
}
static ssize_t packet(int fd, unsigned char *buf, size_t cap, struct sockaddr_in *from, bool peek) {
    struct iovec io = { .iov_base = buf, .iov_len = cap };
    struct msghdr msg = { .msg_name = from, .msg_namelen = sizeof(*from), .msg_iov = &io, .msg_iovlen = 1 };
    ssize_t n = recvmsg(fd, &msg, peek ? MSG_PEEK : 0);
    if (n >= 0 && (msg.msg_flags & MSG_TRUNC)) { errno = EMSGSIZE; return -2; }
    return n;
}
static bool same_endpoint(const struct sockaddr_in *a, const struct sockaddr_in *b) {
    return a->sin_family == b->sin_family && a->sin_addr.s_addr == b->sin_addr.s_addr && a->sin_port == b->sin_port;
}
static void socket_error(int fd) {
    int error; socklen_t n = sizeof(error); (void)getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &n);
}
static unsigned u24(const unsigned char *p) { return (unsigned)p[0] * 65536u + (unsigned)p[1] * 256u + p[2]; }
/* Screening only, not authentication. Cookies and Finished are exclusively the
 * standard Mbed TLS implementation. Never bind a candidate for arbitrary data. */
static bool client_hello(const unsigned char *p, size_t n) {
    if (n < 25 || p[0] != 22 || p[1] != 0xfe || (p[2] != 0xfd && p[2] != 0xff) ||
        p[3] || p[4] || p[13] != 1 || u24(p + 19)) return false;
    size_t record = (size_t)p[11] * 256u + p[12], fragment = u24(p + 22);
    return record >= 12 && record <= n - 13 && fragment > 0 && fragment <= record - 12 && fragment <= u24(p + 14);
}
struct attempt { char identity[65]; unsigned char key[32]; };
static int lookup(void *arg, const unsigned char *identity, size_t n, unsigned char out[32]) {
    const struct attempt *a = arg;
    if (n != strlen(a->identity) || memcmp(identity, a->identity, n)) return -1;
    memcpy(out, a->key, 32); return 0;
}
struct rate { int64_t start; unsigned packets, bytes; };
static bool allow(struct rate *r, size_t n) {
    int64_t now = mcd_deadline(0);
    if (now - r->start >= 1000) *r = (struct rate){ .start = now };
    if (r->packets >= PACKETS_SEC || n > BYTES_SEC - r->bytes) return false;
    ++r->packets; r->bytes += (unsigned)n; return true;
}
/* Drain bounded local queues while no channel is authorized. A repin waits for
 * the queue to be empty so an old queued sender cannot acquire the new pin. */
static bool drain(int fd, unsigned char *buf, size_t cap) {
    for (unsigned i = 0; i < DRAIN_MAX; ++i) {
        struct sockaddr_in from;
        ssize_t n = packet(fd, buf, cap, &from, false);
        if (n < 0 && n != -2 && (errno == EAGAIN || errno == EWOULDBLOCK)) return true;
    }
    return false;
}
/* Host: packets of the guest that wait for the right moment of the game's frame, see pace.h. */
#define HELD 32
#define PACE_LOG_US 60000000
struct held { int64_t at; size_t n; unsigned char data[MCD_DTLS_PAYLOAD_MAX]; };
struct waiting { struct held *list; unsigned first, count; mcd_pace pace; int64_t log_at, slowest_check; };
static int64_t now_us(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (int64_t)t.tv_sec * 1000000 + t.tv_nsec / 1000;
}
static void hand_over(struct slot *s, uint64_t epoch, uint64_t revision, int proxy, struct waiting *w, bool all) {
    while (w->count && (all || w->list[w->first].at - now_us() < 1000)) {
        struct held *h = &w->list[w->first];
        pthread_mutex_lock(&mu);
        if (forwarding(s, epoch, revision)) (void)send(proxy, h->data, h->n, 0);
        pthread_mutex_unlock(&mu);
        w->first = (w->first + 1) % HELD; --w->count;
    }
}
/* The console that cannot be reached always sends first: this opens its router for the
 * answer. The guest answers whoever knows the identity of this session; whether it really
 * is the host is then up to DTLS. */
static size_t opener_text(const char *identity, unsigned char out[80]) {
    int n = snprintf((char *)out, 80, "mcd2-open|%s", identity);
    return n > 0 ? (size_t)n : 0;
}
static bool await_opener(struct slot *s, uint64_t epoch, uint64_t revision, int net, const char *identity, struct sockaddr_in *from) {
    unsigned char want[80], buf[1400];
    size_t size = opener_text(identity, want);
    for (int64_t end = mcd_deadline(MCD_GAME_OPENER_WAIT_MS); mcd_deadline(0) < end;) {
        pthread_mutex_lock(&mu);
        bool valid = current(s, epoch, revision);
        pthread_mutex_unlock(&mu);
        if (!valid) return false;
        struct pollfd p = { .fd = net, .events = POLLIN };
        if (poll(&p, 1, 50) <= 0) continue;
        ssize_t n = packet(net, buf, sizeof(buf), from, false);
        if (n == (ssize_t)size && !memcmp(buf, want, size)) return true;
    }
    errno = ETIMEDOUT;
    return false;
}
static void *worker_main(void *arg) {
    struct slot *s = arg;
    pthread_mutex_lock(&mu);
    uint64_t epoch = bridge.epoch, revision = s->revision, sender_revision = s->sender_revision;
    bool client = s->client, reverse = s->reverse;
    uint16_t public_port = s->public_port, native_port = bridge.native_port;
    struct in_addr expected = s->expected;
    struct attempt attempt = {0};
    if (client) { strcpy(attempt.identity, s->identity); memcpy(attempt.key, s->key, 32); }
    pthread_mutex_unlock(&mu);
    int net = -1, proxy = -1;
    mcd_dtls *dtls = NULL;
    bool authenticated = false, pinned = false, repin = false;
    struct sockaddr_in local = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(0x7f000001u), .sin_port = htons(native_port) };
    struct rate incoming = {0}, outgoing = {0};
    unsigned char buf[1400];
    int64_t attempts_at = 0, last_authenticated = 0, opener_at = 0;
    unsigned attempts = 0;
    struct waiting waiting = {0};
    if (!client) {
        waiting.list = malloc(HELD * sizeof(*waiting.list));
        if (!waiting.list) goto finished;
        proxy = udp((struct in_addr){ .s_addr = htonl(0x7f000001u) }, 0);
        if (proxy < 0 || connect(proxy, (struct sockaddr *)&local, sizeof(local))) goto finished;
        pthread_mutex_lock(&mu); s->proxy_port = local_port(proxy); pthread_mutex_unlock(&mu);
    } else {
        net = udp((struct in_addr){ .s_addr = htonl(INADDR_ANY) }, reverse ? public_port : 0);
        struct sockaddr_in remote = { .sin_family = AF_INET, .sin_addr = expected, .sin_port = htons(public_port) };
        if (net >= 0 && reverse && !await_opener(s, epoch, revision, net, attempt.identity, &remote)) {
            mcd_log("bridge", "the host did not open a way port=%u errno=%d", (unsigned)public_port, errno);
            goto finished;
        }
        if (mcd_tunnel_is(remote.sin_addr.s_addr) && mcd_tunnel_game(remote.sin_addr.s_addr, s->number, &remote)) goto finished;
        if (net < 0 || connect(net, (struct sockaddr *)&remote, sizeof(remote))) {
            mcd_log("bridge", "client socket/connect failed port=%u errno=%d", (unsigned)public_port, errno);
            goto finished;
        }
        dtls = mcd_dtls_client(net, attempt.identity, attempt.key);
        if (!dtls) {
            mcd_log("bridge", "client DTLS init failed port=%u errno=%d", (unsigned)public_port, errno);
            goto finished;
        }
        if (mcd_dtls_handshake(dtls, mcd_deadline(MCD_GAME_HANDSHAKE_MS))) {
            mcd_log("bridge", "client DTLS handshake failed port=%u errno=%d", (unsigned)public_port, errno);
            goto finished;
        }
        mcd_log("bridge", "client DTLS authenticated port=%u", (unsigned)public_port);
        wipe(&attempt, sizeof(attempt));
        proxy = udp((struct in_addr){ .s_addr = htonl(0x7f000001u) }, 0);
        if (proxy < 0) goto finished;
        pthread_mutex_lock(&mu);
        bool valid = current(s, epoch, revision);
        if (valid) { s->ready = s->initialized = true; s->proxy_port = local_port(proxy); }
        pthread_cond_broadcast(&changed); pthread_mutex_unlock(&mu);
        if (!valid) goto finished;
        authenticated = true; last_authenticated = mcd_deadline(0);
    }
    for (;;) {
        if (!client) {
            /* This takes a while: leave it to a worker without a guest unless none does it in time. */
            pthread_mutex_lock(&mu);
            bool mine = !dtls || mcd_deadline(0) >= bridge.coverage_until + COVERAGE_MS / 2;
            pthread_mutex_unlock(&mu);
            if (mine) {
                int64_t from = now_us();
                check_coverage(epoch, native_port);
                if (now_us() - from > waiting.slowest_check) waiting.slowest_check = now_us() - from;
            }
        }
        pthread_mutex_lock(&mu);
        bool running = bridge.running && bridge.epoch == epoch;
        bool valid = current(s, epoch, revision);
        if (running) retry_admission();
        if (client && s->sender_revision != sender_revision) {
            sender_revision = s->sender_revision; repin = true; pinned = false;
        }
        pthread_mutex_unlock(&mu);
        if (!running || (client && !valid)) break;
        if (dtls && (!valid || mcd_deadline(0) - last_authenticated >= AUTH_IDLE_MS)) goto reset;
        if (net < 0) {
            int bind_errno = 0;
            net = udp((struct in_addr){ .s_addr = htonl(INADDR_ANY) }, public_port);
            if (net < 0) bind_errno = errno;
            else mcd_log("bridge", "public listener ready port=%u", (unsigned)public_port);
            pthread_mutex_lock(&mu);
            s->initialized = true; s->failed = net < 0; pthread_cond_broadcast(&changed);
            pthread_mutex_unlock(&mu);
            if (net < 0) {
                mcd_log("bridge", "public listener bind failed port=%u errno=%d", (unsigned)public_port, bind_errno);
                break;
            }
        }
        if (repin && drain(proxy, buf, sizeof(buf))) repin = false;
        struct pollfd fds[2] = { { .fd = net, .events = POLLIN }, { .fd = proxy, .events = POLLIN } };
        int wait = 10;
        if (waiting.count) {
            hand_over(s, epoch, revision, proxy, &waiting, false);
            int64_t left = waiting.count ? (waiting.list[waiting.first].at - now_us()) / 1000 : 10;
            wait = left < 0 ? 0 : left < 10 ? (int)left : 10;
        }
        int rc = poll(fds, 2, wait);
        if (rc < 0 && errno == EINTR) continue;
        if (rc < 0 || (fds[0].revents & POLLNVAL) || (fds[1].revents & POLLNVAL)) break;
        if (fds[0].revents & POLLERR) socket_error(net);
        if (fds[1].revents & POLLERR) socket_error(proxy);
        if ((fds[0].revents | fds[1].revents) & POLLERR) (void)poll(NULL, 0, 1);
        if (!dtls) {
            if (fds[1].revents & POLLIN) (void)drain(proxy, buf, sizeof(buf));
            if (mcd_deadline(0) >= opener_at) {
                opener_at = mcd_deadline(OPENER_MS);
                pthread_mutex_lock(&mu);
                struct sockaddr_in guest = s->opener;
                size_t size = s->approved && guest.sin_port ? opener_text(s->identity, buf) : 0;
                pthread_mutex_unlock(&mu);
                if (size) (void)sendto(net, buf, size, 0, (struct sockaddr *)&guest, sizeof(guest));
            }
            if (!(fds[0].revents & POLLIN)) continue;
            bool candidate = false;
            struct sockaddr_in remote = {0};
            for (unsigned i = 0; i < DRAIN_MAX; ++i) {
                ssize_t n = packet(net, buf, sizeof(buf), &remote, true);
                if (n < 0 && n != -2 && (errno == EAGAIN || errno == EWOULDBLOCK)) break;
                int64_t now = mcd_deadline(0);
                if (now - attempts_at >= 1000) { attempts_at = now; attempts = 0; }
                bool hello = n > 0 && client_hello(buf, (size_t)n);
                mcd_abuse_ip source;
                bool blocked = hello &&
                    mcd_abuse_ip_from_sockaddr(&source, (struct sockaddr *)&remote, sizeof(remote)) &&
                    mcd_abuse_blocked(&source, now);
                pthread_mutex_lock(&mu);
                bool approved = bridge.running && bridge.epoch == epoch && s->approved;
                if (approved && !blocked && n > 0 && remote.sin_addr.s_addr == s->expected.s_addr &&
                    (!s->expected_port || remote.sin_port == s->expected_port) &&
                    attempts < 4 && hello) {
                    revision = s->revision; strcpy(attempt.identity, s->identity); memcpy(attempt.key, s->key, 32);
                    candidate = true;
                }
                pthread_mutex_unlock(&mu);
                if (candidate) break;
                (void)packet(net, buf, sizeof(buf), &remote, false);
            }
            if (!candidate) { (void)poll(NULL, 0, 1); continue; }
            ++attempts;
            if (connect(net, (struct sockaddr *)&remote, sizeof(remote))) goto reset;
            unsigned char transport[6];
            memcpy(transport, &remote.sin_addr.s_addr, 4); memcpy(transport + 4, &remote.sin_port, 2);
            dtls = mcd_dtls_server(net, transport, sizeof(transport), lookup, &attempt);
            int64_t now = mcd_deadline(0);
            if (!dtls) goto reset;
            if (mcd_dtls_handshake_server(dtls, now + MCD_GAME_COOKIE_MS, now + MCD_GAME_HANDSHAKE_MS)) {
                int error = errno;
                mcd_log("bridge", "host DTLS handshake failed port=%u errno=%d", (unsigned)public_port, error);
                pthread_mutex_lock(&mu);
                bool still_current = current(s, epoch, revision);
                bool tunnelled = s->expected_port != 0;
                pthread_mutex_unlock(&mu);
                mcd_abuse_ip source;
                /* All tunnels share one local address. */
                if (!tunnelled && still_current && mcd_dtls_return_path_verified(dtls) &&
                    mcd_abuse_qualified_error(error) &&
                    mcd_abuse_ip_from_sockaddr(&source, (struct sockaddr *)&remote, sizeof(remote)))
                    mcd_abuse_failure(&source, mcd_deadline(0));
                errno = error;
                goto reset;
            }
            size_t identity_len;
            const unsigned char *identity = mcd_dtls_identity(dtls, &identity_len);
            if (!identity || identity_len != strlen(attempt.identity) || memcmp(identity, attempt.identity, identity_len)) goto reset;
            wipe(&attempt, sizeof(attempt));
            pthread_mutex_lock(&mu);
            valid = current(s, epoch, revision);
            if (valid) { s->ready = true; publish_admission(); }
            pthread_mutex_unlock(&mu);
            if (!valid) goto reset;
            authenticated = true; last_authenticated = mcd_deadline(0);
            continue;
        }
        if (fds[0].revents & POLLIN) {
            ssize_t n = mcd_dtls_read(dtls, buf, MCD_DTLS_PAYLOAD_MAX, mcd_deadline(5));
            if (n <= 0) {
                if (n < 0 && errno == ETIMEDOUT) continue;
                goto reset;
            }
            last_authenticated = mcd_deadline(0);
            pthread_mutex_lock(&mu);
            if (forwarding(s, epoch, revision) && allow(&incoming, (size_t)n) &&
                (!client || (pinned && s->sender_revision == sender_revision))) {
                if (client) (void)sendto(proxy, buf, (size_t)n, 0, (struct sockaddr *)&local, sizeof(local));
                else if (waiting.count < HELD) {
                    struct held *h = &waiting.list[(waiting.first + waiting.count++) % HELD];
                    h->at = mcd_pace_release(&waiting.pace, now_us()); h->n = (size_t)n; memcpy(h->data, buf, h->n);
                }
            }
            pthread_mutex_unlock(&mu);
            if (!client) {
                hand_over(s, epoch, revision, proxy, &waiting, waiting.count == HELD);
                if (now_us() >= waiting.log_at) {
                    if (waiting.pace.locked)
                        mcd_log("bridge", "even pace port=%u hold=%d us frame=%d us slowest check=%d us", (unsigned)public_port,
                                (int)waiting.pace.hold, (int)waiting.pace.period, (int)waiting.slowest_check);
                    waiting.log_at = now_us() + PACE_LOG_US; waiting.slowest_check = 0;
                }
            }
        }
        if ((fds[1].revents & POLLIN) && !repin) {
            struct sockaddr_in from = {0};
            ssize_t n = packet(proxy, buf, MCD_DTLS_PAYLOAD_MAX, &from, false);
            if (n > 0 && !client) mcd_pace_frame(&waiting.pace, now_us());
            if (n <= 0 || (client && (from.sin_family != AF_INET || from.sin_addr.s_addr != htonl(0x7f000001u) ||
                (pinned && !same_endpoint(&from, &local))))) continue;
            pthread_mutex_lock(&mu);
            bool ok = forwarding(s, epoch, revision) && allow(&outgoing, (size_t)n) &&
                (!client || s->sender_revision == sender_revision);
            if (ok && client && !pinned) { local = from; pinned = true; }
            ssize_t sent = ok ? mcd_dtls_write(dtls, buf, (size_t)n, mcd_deadline(5)) : n;
            pthread_mutex_unlock(&mu);
            if (sent != n && errno != ETIMEDOUT && errno != EMSGSIZE) goto reset;
        }
        continue;
reset:
        waiting.count = 0; waiting.pace = (mcd_pace){0};
        wipe(&attempt, sizeof(attempt)); mcd_dtls_free(dtls); dtls = NULL;
        if (net >= 0) close(net); net = -1;
        pthread_mutex_lock(&mu);
        if (authenticated && current(s, epoch, revision)) { clear_member(s); publish_admission(); }
        pthread_mutex_unlock(&mu);
        authenticated = false;
        if (client) break;
    }
finished:
    free(waiting.list);
    wipe(&attempt, sizeof(attempt)); mcd_dtls_free(dtls);
    if (net >= 0) close(net);
    pthread_mutex_lock(&mu);
    if (bridge.epoch == epoch) {
        if (current(s, epoch, revision)) clear_member(s);
        s->ready = false; s->failed = true; s->initialized = true; publish_admission();
    }
    pthread_cond_broadcast(&changed); pthread_mutex_unlock(&mu);
    /* Even a failed public listener must not release its reserved native
     * endpoint while this session exists. It is unhealthy (open returns -1),
     * but only stop/epoch replacement authorizes closing the proxy socket. */
    if (!client && proxy >= 0) for (;;) {
        pthread_mutex_lock(&mu);
        bool running = bridge.running && bridge.epoch == epoch;
        if (running) retry_admission();
        pthread_mutex_unlock(&mu);
        if (!running) break;
        (void)drain(proxy, buf, sizeof(buf));
        (void)poll(NULL, 0, 10);
    }
    if (proxy >= 0) close(proxy);
    wipe(buf, sizeof(buf));
    return NULL;
}
static void stop_locked(const char *session) {
    pthread_mutex_lock(&mu);
    if (session && strcmp(session, bridge.session)) { pthread_mutex_unlock(&mu); return; }
    bridge.running = false; ++bridge.epoch;
    for (unsigned i = 0; i < SLOTS; ++i) clear_member(&bridge.slots[i]);
    publish_admission(); pthread_cond_broadcast(&changed); pthread_mutex_unlock(&mu);
    for (unsigned i = 0; i < SLOTS; ++i)
        if (bridge.slots[i].started) pthread_join(bridge.slots[i].thread, NULL);
    pthread_mutex_lock(&mu);
    wipe(bridge.slots, sizeof(bridge.slots)); bridge.session[0] = 0;
    pthread_mutex_unlock(&mu);
}
void mcd_game_stop(void) { pthread_mutex_lock(&admin); stop_locked(NULL); pthread_mutex_unlock(&admin); }
void mcd_game_stop_session(const char *session) {
    if (!session) return;
    pthread_mutex_lock(&admin); stop_locked(session); pthread_mutex_unlock(&admin);
}
int mcd_game_revoke(const char *user) {
    if (!user) return -1;
    pthread_mutex_lock(&mu);
    for (unsigned i = 0; i < SLOTS; ++i)
        if (!strcmp(user, bridge.slots[i].user)) clear_member(&bridge.slots[i]);
    publish_admission();
    int result = bridge.client || bridge.admission_ok ? 0 : -1;
    pthread_cond_broadcast(&changed); pthread_mutex_unlock(&mu); return result;
}
int mcd_game_host_open(uint16_t native_port, const char *session) {
    struct in_addr advertise;
    if (!native_port || !text(session, MCD_ID_CAP) || mcd_cfg.port < 1 || mcd_cfg.port > 65532 ||
        inet_pton(AF_INET, mcd_cfg.advertise, &advertise) != 1 || !mcd_is_lan_ip(advertise) ||
        mcd_host_port() != native_port) return -1;
    pthread_mutex_lock(&admin); pthread_mutex_lock(&mu);
    bool existing = bridge.running && !bridge.client && bridge.native_port == native_port && !strcmp(session, bridge.session);
    if (existing) {
        int result = 0;
        for (unsigned i = 0; i < SLOTS; ++i) if (bridge.slots[i].failed || !bridge.slots[i].started) result = -1;
        pthread_mutex_unlock(&mu); pthread_mutex_unlock(&admin); return result;
    }
    pthread_mutex_unlock(&mu); stop_locked(NULL); pthread_mutex_lock(&mu);
    bridge.client = false; publish_admission();
    if (!bridge.admission_ok) { pthread_mutex_unlock(&mu); pthread_mutex_unlock(&admin); return -1; }
    bridge.running = true; bridge.native_port = native_port; strcpy(bridge.session, session);
    bridge.coverage_ok = true; bridge.coverage_checking = false; bridge.coverage_until = mcd_deadline(COVERAGE_MS);
    int rc = 0;
    for (unsigned i = 0; i < SLOTS; ++i) {
        struct slot *s = &bridge.slots[i]; s->public_port = (uint16_t)(mcd_cfg.port + i + 1);
        if (mcd_thread(&s->thread, worker_main, s)) { rc = -1; break; }
        s->started = true;
    }
    for (unsigned i = 0; !rc && i < SLOTS; ++i) {
        struct slot *s = &bridge.slots[i];
        while (!s->initialized) pthread_cond_wait(&changed, &mu);
        if (s->failed) rc = -1;
    }
    pthread_mutex_unlock(&mu); if (rc) stop_locked(NULL);
    pthread_mutex_unlock(&admin); return rc;
}
static cJSON *descriptor(struct slot *s) {
    cJSON *o = cJSON_CreateObject();
    if (!o || !cJSON_AddStringToObject(o, "identity", s->identity) || !cJSON_AddStringToObject(o, "psk", s->key_hex) ||
        !cJSON_AddStringToObject(o, "hostIp", mcd_cfg.advertise) || !cJSON_AddNumberToObject(o, "slot", (double)(s - bridge.slots)) || !cJSON_AddNumberToObject(o, "port", s->public_port) ||
        !cJSON_AddStringToObject(o, "sessionId", bridge.session) || !cJSON_AddStringToObject(o, "userId", s->user)) {
        cJSON_Delete(o); return NULL;
    }
    return o;
}
static bool member_input(const char *user, const char *url, const mcd_game_hero *heroes, size_t count) {
    const mcd_pair *pair = text(user, MCD_ID_CAP) ? mcd_pair_by_id(user) : NULL;
    if (!pair || !strcmp(user, mcd_self.id) || !url || mcd_pair_by_url(url) != pair ||
        !heroes || !count || count > MCD_HOST_ADMISSION_MAX) return false;
    for (size_t i = 0; i < count; ++i) {
        if (!text(heroes[i].party_user_id, MCD_HOST_ADMISSION_ID_CAP) || !text(heroes[i].character_id, MCD_HOST_ADMISSION_ID_CAP) ||
            (heroes[i].net_id && strlen(heroes[i].net_id) >= MCD_HOST_ADMISSION_ID_CAP) ||
            (heroes[i].couch_guest && heroes[i].net_id && *heroes[i].net_id)) return false;
        for (size_t j = 0; j < i; ++j)
            if (!strcmp(heroes[i].party_user_id, heroes[j].party_user_id) || !strcmp(heroes[i].character_id, heroes[j].character_id)) return false;
    }
    return true;
}
static bool peer_endpoint(const char *url, struct sockaddr_in *out) {
    const mcd_pair *pair = mcd_pair_by_url(url);
    /* Datagrams from a tunnel come from a local socket of it. */
    if (pair && mcd_tunnel_is(pair->ipv4)) return !mcd_tunnel_source(pair->ipv4, out);
    if (!pair || !pair->guest) return pair && !mcd_peer_url(url, out);
    /* The address its authenticated control connection came from. */
    *out = (struct sockaddr_in){ .sin_family = AF_INET, .sin_addr.s_addr = __atomic_load_n(&pair->ipv4, __ATOMIC_RELAXED) };
    return out->sin_addr.s_addr != 0;
}
static int host_member(const char *user, const char *url, const char *session, const char *previous,
                       const mcd_game_hero *heroes, size_t count, cJSON **out) {
    if (!out) return -1;
    *out = NULL;
    int fault = -1;
    struct sockaddr_in peer;
    if (!member_input(user, url, heroes, count) || !peer_endpoint(url, &peer) ||
        (previous && !text(previous, 65))) return -1;
    pthread_mutex_lock(&mu);
    if (!bridge.running || bridge.client || (session && strcmp(session, bridge.session))) goto done;
    struct slot *s = NULL;
    for (unsigned i = 0; i < SLOTS; ++i)
        if (bridge.slots[i].approved && !strcmp(user, bridge.slots[i].user)) s = &bridge.slots[i];
    bool rotate = false;
    if (previous) {
        if (!s) goto done;
        if (!strcmp(previous, s->identity)) rotate = true;
        else if (strcmp(previous, s->previous_identity)) goto done;
    }
    size_t total = count;
    for (unsigned i = 0; i < SLOTS; ++i)
        if (&bridge.slots[i] != s && bridge.slots[i].approved) total += bridge.slots[i].hero_count;
    if (total > MCD_HOST_ADMISSION_MAX) goto done;
    if (!s) {
        for (unsigned i = 0; i < SLOTS; ++i) {
            struct slot *candidate = &bridge.slots[i];
            if (!candidate->approved && !candidate->failed &&
                (!candidate->reserved_user[0] || !strcmp(user, candidate->reserved_user))) { s = candidate; break; }
        }
        if (!s) goto done;
    }
    if (rotate || !s->approved) {
        char old_identity[65] = {0};
        if (rotate) strcpy(old_identity, s->identity);
        clear_member(s);
        if (mcd_random_hex(s->identity, 32) || mcd_random_hex(s->key_hex, 32) || decode(s->key_hex, s->key)) {
            clear_member(s); publish_admission(); fault = MCD_GAME_HOST_FAULT; goto done;
        }
        strcpy(s->previous_identity, old_identity); wipe(old_identity, sizeof(old_identity));
        strcpy(s->user, user); strcpy(s->reserved_user, user); s->expected = peer.sin_addr; s->approved = true;
        const mcd_pair *pair = mcd_pair_by_url(url);
        bool tunnelled = pair && mcd_tunnel_is(pair->ipv4);
        s->expected_port = tunnelled ? peer.sin_port : 0;
        if (pair && pair->dial && !tunnelled) { s->opener = peer; s->opener.sin_port = htons((uint16_t)(ntohs(peer.sin_port) + 1)); }
    }
    wipe(s->heroes, sizeof(s->heroes)); s->hero_count = count;
    for (size_t i = 0; i < count; ++i) {
        strcpy(s->heroes[i].primary_id, user); strcpy(s->heroes[i].party_user_id, heroes[i].party_user_id);
        strcpy(s->heroes[i].character_id, heroes[i].character_id);
        s->heroes[i].flags = heroes[i].couch_guest ? MCD_HOST_ADMISSION_GUEST : 0;
        strcpy(s->heroes[i].net_id, heroes[i].couch_guest ? "" : user);
    }
    publish_admission();
    if (bridge.admission_ok) *out = descriptor(s);
    if (!*out) fault = MCD_GAME_HOST_FAULT;
    if (!*out && !bridge.admission_dirty) { clear_member(s); publish_admission(); }
done:
    pthread_mutex_unlock(&mu); return *out ? 0 : fault;
}
int mcd_game_host_member(const char *user, const char *url, const mcd_game_hero *heroes, size_t count, cJSON **out) {
    return host_member(user, url, NULL, NULL, heroes, count, out);
}
int mcd_game_host_reconnect(const char *user, const char *url, const char *session, const char *previous,
                            const mcd_game_hero *heroes, size_t count, cJSON **out) {
    if (!text(session, MCD_ID_CAP) || !text(previous, 65)) { if (out) *out = NULL; return -1; }
    return host_member(user, url, session, previous, heroes, count, out);
}
int mcd_game_client_health(const char *session, const char *identity, uint64_t *generation) {
    if (!session || !identity || !generation) return -1;
    pthread_mutex_lock(&mu);
    struct slot *s = &bridge.slots[0];
    int result = bridge.client && bridge.running && s->ready && s->approved &&
        !strcmp(session, bridge.session) && !strcmp(identity, s->identity) ? s->proxy_port : -1;
    if (result > 0) *generation = s->sender_revision;
    pthread_mutex_unlock(&mu); return result;
}
int mcd_game_client_repin(const char *session, const char *identity, uint64_t generation) {
    if (!session || !identity) return -1;
    pthread_mutex_lock(&mu);
    struct slot *s = &bridge.slots[0];
    bool valid = bridge.client && bridge.running && s->sender_revision == generation && s->approved && s->ready &&
        !strcmp(session, bridge.session) && !strcmp(identity, s->identity);
    if (valid) s->sender_revision = ++bridge.sender_generation;
    pthread_mutex_unlock(&mu); return valid ? 0 : -1;
}
int mcd_game_client_open(const cJSON *d, const char *url) {
    struct sockaddr_in peer; struct in_addr host;
    const char *session = mcd_js(d, "sessionId"), *user = mcd_js(d, "userId");
    const char *identity = mcd_js(d, "identity"), *key_hex = mcd_js(d, "psk");
    const cJSON *port = cJSON_GetObjectItemCaseSensitive(d, "port");
    unsigned char key[32] = {0}, check[32] = {0};
    const char *why = NULL;
    const mcd_pair *pair = mcd_pair_by_url(url);
    const cJSON *number = cJSON_GetObjectItemCaseSensitive(d, "slot");
    bool tunnelled = pair && mcd_tunnel_is(pair->ipv4), reverse = pair && pair->guest && !tunnelled;
    if (!pair) why = "pair_url";
    else if (tunnelled && (!cJSON_IsNumber(number) || number->valueint < 0 || number->valueint >= SLOTS)) why = "slot";
    else if (!reverse && !tunnelled && mcd_peer_url(url, &peer)) why = "peer_url";
    else if (!text(session, MCD_ID_CAP)) why = "session";
    else if (!text(user, MCD_ID_CAP)) why = "user";
    else if (strcmp(user, mcd_self.id)) why = "user_mismatch";
    else if (inet_pton(AF_INET, mcd_js(d, "hostIp"), &host) != 1) why = "host_ip";
    /* A host behind a router names its LAN address; its peer URL is what we reach. */
    else if (!pair->dial && !reverse && !tunnelled && host.s_addr != peer.sin_addr.s_addr) why = "host_mismatch";
    else if (!cJSON_IsNumber(port) || port->valuedouble != port->valueint) why = "port_type";
    else if (port->valueint < 1 || port->valueint > 65535 || (!reverse && !tunnelled &&
             (port->valueint <= ntohs(peer.sin_port) || port->valueint > ntohs(peer.sin_port) + SLOTS))) why = "port_range";
    else if (decode(identity, check)) why = "identity_decode";
    else if (decode(key_hex, key)) why = "key_decode";
    if (why) {
        mcd_log("bridge", "client open rejected: %s", why);
        wipe(key, sizeof(key)); wipe(check, sizeof(check)); return -1;
    }
    /* The other way round the host sends to the first port that our router opened. */
    uint16_t public_port = reverse ? (uint16_t)(mcd_cfg.port + 1) : (uint16_t)port->valueint;
    if (reverse || tunnelled) host.s_addr = __atomic_load_n(&pair->ipv4, __ATOMIC_RELAXED);
    else host = peer.sin_addr;
    wipe(check, sizeof(check)); pthread_mutex_lock(&admin); pthread_mutex_lock(&mu);
    struct slot *s = &bridge.slots[0];
    bool existing = bridge.running && bridge.client && !strcmp(session, bridge.session) && s->approved &&
        !strcmp(identity, s->identity) && !strcmp(key_hex, s->key_hex) && s->expected.s_addr == host.s_addr && s->public_port == public_port;
    if (!existing) {
        pthread_mutex_unlock(&mu); stop_locked(NULL); pthread_mutex_lock(&mu);
        bridge.running = bridge.client = true; strcpy(bridge.session, session);
        s->client = s->approved = true; ++s->revision;
        s->sender_revision = ++bridge.sender_generation;
        s->expected = host; s->public_port = public_port; s->reverse = reverse;
        s->number = tunnelled ? (uint8_t)number->valueint : 0;
        strcpy(s->identity, identity); strcpy(s->key_hex, key_hex); strcpy(s->user, user); memcpy(s->key, key, 32);
        if (mcd_thread(&s->thread, worker_main, s)) { clear_member(s); s->failed = s->initialized = true; }
        else s->started = true;
    }
    uint64_t epoch = bridge.epoch;
    wipe(key, sizeof(key)); pthread_mutex_unlock(&admin);
    while (bridge.epoch == epoch && bridge.running && !s->initialized && s->approved) pthread_cond_wait(&changed, &mu);
    int result = current(s, epoch, s->revision) && s->ready ? s->proxy_port : -1;
    pthread_mutex_unlock(&mu); return result;
}
