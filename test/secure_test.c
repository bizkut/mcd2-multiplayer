#include "secure.h"
#include "os_random.h"
#ifdef MCD_OS_RANDOM_TEST
#include "abuse.h"
#endif

#include <signal.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <stdlib.h>
#include "mbedtls/ssl.h"

/* Local endpoint/record-path functional tests, not a cryptographic assessment.
 * The fixed keys below exist ONLY inside this deterministic test executable. */
static const unsigned char key[32] = { 1, 8, 7, 6, 5, 4, 3, 2 };
static const unsigned char other_key[32] = { 2, 8, 7, 6, 5, 4, 3, 2 };
static const char identity[] = "current-session/member-1";

int64_t mcd_deadline(unsigned milliseconds) {
    struct timespec ts;
    assert(!clock_gettime(CLOCK_MONOTONIC, &ts));
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000 + milliseconds;
}
static bool cancel_wait;
int mcd_wait_fd(int fd, short events, int64_t deadline) {
    if (cancel_wait) { errno = ECANCELED; return -1; }
    for (;;) {
        int64_t left = deadline - mcd_deadline(0);
        if (left <= 0) { errno = ETIMEDOUT; return -1; }
        struct pollfd p = { .fd = fd, .events = events };
        int rc = poll(&p, 1, (int)left);
        if (rc < 0 && errno == EINTR) continue;
        if (rc > 0 && (p.revents & events)) return 0;
        errno = rc == 0 ? ETIMEDOUT : ECONNRESET;
        return -1;
    }
}
static void nonblocking(int fd) {
    assert(!fcntl(fd, F_SETFL, fcntl(fd, F_GETFL, 0) | O_NONBLOCK));
#ifdef SO_NOSIGPIPE
    int yes = 1;
    assert(!setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &yes, sizeof(yes)));
#endif
}
static int bound(int type, struct sockaddr_in *addr) {
    int fd = socket(AF_INET, type, 0);
    assert(fd >= 0);
    *addr = (struct sockaddr_in){ .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    assert(!bind(fd, (struct sockaddr *)addr, sizeof(*addr)));
    socklen_t size = sizeof(*addr);
    assert(!getsockname(fd, (struct sockaddr *)addr, &size));
    return fd;
}
static void tcp_pair(int fds[2]) {
    struct sockaddr_in addr;
    int listener = bound(SOCK_STREAM, &addr);
    assert(!listen(listener, 1));
    fds[0] = socket(AF_INET, SOCK_STREAM, 0);
    assert(fds[0] >= 0 && !connect(fds[0], (struct sockaddr *)&addr, sizeof(addr)));
    fds[1] = accept(listener, NULL, NULL);
    assert(fds[1] >= 0);
    close(listener);
    nonblocking(fds[0]); nonblocking(fds[1]);
}
static void udp_pair(int fds[2]) {
    struct sockaddr_in a, b;
    fds[0] = bound(SOCK_DGRAM, &a); fds[1] = bound(SOCK_DGRAM, &b);
    assert(!connect(fds[0], (struct sockaddr *)&b, sizeof(b)));
    assert(!connect(fds[1], (struct sockaddr *)&a, sizeof(a)));
    nonblocking(fds[0]); nonblocking(fds[1]);
}
struct tls_run { int fd, result, error; bool echo, multi_pair, code; const char *expected; unsigned lookups; };
static int tls_lookup(void *arg, const char *claimed, unsigned char out[32]) {
    struct tls_run *run = arg;
    ++run->lookups;
    char peer[80];
    assert(mcd_tls_peer(run->fd, peer, sizeof(peer)) < 0 && errno == ENOTCONN);
    if (!strcmp(claimed, "peer-a")) memcpy(out, key, 32);
    else if (run->multi_pair && !strcmp(claimed, "peer-c")) memcpy(out, other_key, 32);
    else return -1;
    return 0;
}
static int code_lookup(void *arg, const char *claimed, mcd_contact_kind kind, unsigned char out[32]) {
    assert(kind == MCD_BY_CODE);
    (void)arg; (void)claimed;
    memcpy(out, other_key, 32);
    return 0;
}
static void *tls_server(void *arg) {
    struct tls_run *run = arg;
    run->result = mcd_tls_open_server(run->fd, "peer-b", tls_lookup, run->code ? code_lookup : NULL, run, mcd_deadline(900));
    run->error = errno;
    char peer[80];
    if (!run->result) {
        assert(!mcd_tls_peer(run->fd, peer, sizeof(peer)));
        assert(!strcmp(peer, run->expected ? run->expected : "peer-a"));
    } else assert(mcd_tls_peer(run->fd, peer, sizeof(peer)) < 0);
    assert(mcd_tls_active(run->fd) && mcd_tls_by_code(run->fd) == (!run->result && run->code && !run->multi_pair));
    if (!run->result && run->echo) {
        char buf[32];
        ssize_t n = mcd_tls_read(run->fd, buf, sizeof(buf), mcd_deadline(500));
        assert(n == 5 && !memcmp(buf, "hello", 5));
        assert(mcd_tls_write(run->fd, buf, (size_t)n, mcd_deadline(500)) == n);
    }
    if (run->result) {
        char buf[1];
        assert(mcd_tls_read(run->fd, buf, sizeof(buf), mcd_deadline(50)) < 0);
        assert(mcd_tls_active(run->fd));
    }
    mcd_tls_close(run->fd);
    assert(!mcd_tls_active(run->fd));
    shutdown(run->fd, SHUT_RDWR);
    return NULL;
}
static void test_tls(bool wrong) {
    int fds[2]; tcp_pair(fds);
    struct tls_run run = { .fd = fds[1], .echo = !wrong };
    pthread_t thread;
    assert(!pthread_create(&thread, NULL, tls_server, &run));
    int rc = mcd_tls_open_client(fds[0], "peer-a", "peer-b", wrong ? other_key : key, mcd_deadline(900));
    if (!wrong) {
        assert(!rc);
        char peer[80];
        assert(!mcd_tls_peer(fds[0], peer, sizeof(peer)) && !strcmp(peer, "peer-b"));
        assert(mcd_tls_write(fds[0], "late!", 5, mcd_deadline(0) - 1) < 0 && errno == ETIMEDOUT);
        assert(mcd_tls_write(fds[0], "hello", 5, mcd_deadline(500)) == 5);
        char buf[32];
        assert(mcd_tls_read(fds[0], buf, sizeof(buf), mcd_deadline(500)) == 5);
        assert(!memcmp(buf, "hello", 5));
    } else {
        assert(rc < 0 && mcd_tls_active(fds[0]));
        assert(mcd_tls_write(fds[0], "x", 1, mcd_deadline(50)) < 0);
    }
    assert(!pthread_join(thread, NULL));
    assert(wrong ? run.result < 0 : run.result == 0);
    if (wrong) assert(run.error == EPROTO || run.error == EACCES);
    mcd_tls_close(fds[0]);
    assert(!mcd_tls_active(fds[0]));
    close(fds[0]); close(fds[1]);
}
/* First contact by party code: right secret, wrong secret, the pair key used as a
 * code secret, a server without an open code, and a configured pair next to it. */
static void test_tls_code(void) {
    for (int mode = 0; mode < 5; ++mode) {
        int fds[2]; tcp_pair(fds);
        struct tls_run run = { .fd = fds[1], .code = mode != 3, .multi_pair = mode == 4, .echo = mode == 0 || mode == 4,
                               .expected = mode == 4 ? "peer-a" : "stranger" };
        pthread_t thread;
        assert(!pthread_create(&thread, NULL, tls_server, &run));
        unsigned char wrong[32] = { 9 };
        int rc = mode == 4 ? mcd_tls_open_client(fds[0], "peer-a", "peer-b", key, mcd_deadline(900)) :
                 mcd_tls_open_code(fds[0], "stranger", "peer-b", MCD_BY_CODE, mode == 1 ? wrong : mode == 2 ? key : other_key, mcd_deadline(900));
        bool good = mode == 0 || mode == 4;
        assert(good ? !rc : rc < 0);
        assert(mcd_tls_by_code(fds[0]) == (mode == 0));
        if (good) {
            char buf[32];
            assert(mcd_tls_write(fds[0], "hello", 5, mcd_deadline(500)) == 5);
            assert(mcd_tls_read(fds[0], buf, sizeof(buf), mcd_deadline(500)) == 5);
        }
        mcd_tls_close(fds[0]);
        close(fds[0]);
        assert(!pthread_join(thread, NULL));
        assert(good ? !run.result : run.result < 0);
        close(fds[1]);
    }
}
/* Needs the Internet, so only on request: secure-test public NAME ADDRESS good|bad */
static void test_public(const char *name, const char *ip, bool good) {
    struct sockaddr_in to = { .sin_family = AF_INET, .sin_port = htons(443) };
    assert(inet_pton(AF_INET, ip, &to.sin_addr) == 1);
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    assert(fd >= 0 && !connect(fd, (struct sockaddr *)&to, sizeof(to)));
    nonblocking(fd);
    int rc = mcd_tls_open_public(fd, name, mcd_deadline(5000));
    if (rc) printf("refused errno=%d\n", errno);
    assert(good ? !rc : rc < 0);
    if (good) {
        char buf[2048];
        int n = snprintf(buf, sizeof(buf), "GET /health HTTP/1.1\r\nHost: %s\r\nUser-Agent: mcd2-payload/1\r\nConnection: close\r\n\r\n", name);
        assert(mcd_tls_write(fd, buf, (size_t)n, mcd_deadline(5000)) == n);
        ssize_t got = mcd_tls_read(fd, buf, 15, mcd_deadline(5000));
        assert(got == 15); printf("%.15s\n", buf);
    }
    mcd_tls_close(fd); close(fd);
}
static void test_tls_timeout_and_reuse(void) {
    int fds[2]; tcp_pair(fds);
    int64_t before = mcd_deadline(0);
    assert(mcd_tls_open_client(fds[0], "peer-a", "peer-b", key, mcd_deadline(60)) < 0);
    assert(errno == ETIMEDOUT && mcd_deadline(0) - before < 500);
    assert(mcd_tls_active(fds[0]));
    /* Even an accidentally reused descriptor may not inherit authentication. */
    int original = fds[0];
    close(original);
    int next[2]; tcp_pair(next);
    if (next[0] != original) { assert(dup2(next[0], original) == original); close(next[0]); }
    char buf[1];
    assert(mcd_tls_read(original, buf, 1, mcd_deadline(50)) < 0 && errno == EBADF);
    assert(mcd_tls_active(original));
    mcd_tls_close(original);
    close(original); close(next[1]); close(fds[1]);
}

struct relay {
    int client, server, stop[2];
    pthread_t thread;
    pthread_mutex_t mu;
    pthread_cond_t changed;
    unsigned char captured[2048];
    size_t captured_len;
    bool corrupt_next, corrupted, append_next, lossy, inject_alert, wrong_cookie;
    int64_t hold_until;
    unsigned cookies;
};
static void *relay_loop(void *arg) {
    struct relay *r = arg;
    struct pollfd p[3] = { {r->client, POLLIN, 0}, {r->server, POLLIN, 0}, {r->stop[0], POLLIN, 0} };
    int64_t end = mcd_deadline(4000);
    while (mcd_deadline(0) < end) {
        int rc = poll(p, 3, 100);
        if (rc < 0 && errno == EINTR) continue;
        assert(rc >= 0);
        if (p[2].revents) return NULL;
        for (int i = 0; i < 2; ++i) if (p[i].revents & POLLIN) {
            unsigned char packet[2048];
            ssize_t n = recv(p[i].fd, packet, sizeof(packet), 0);
            assert(n > 0);
            pthread_mutex_lock(&r->mu);
            /* DTLS 1.2 record header, then unencrypted handshake type 3. */
            if (i == 1 && n > 13 && packet[0] == 22 && packet[13] == 3) ++r->cookies;
            /* Standard epoch-0 ClientHello cookie follows version, random,
             * and the length-prefixed session ID. Alter only a returned cookie. */
            if (r->wrong_cookie && i == 0 && n > 60 && packet[0] == 22 && packet[13] == 1) {
                size_t offset = 60u + packet[59];
                if (offset < (size_t)n && packet[offset] && offset + packet[offset] < (size_t)n)
                    packet[offset + 1] ^= 1;
            }
            if (i == 0 && packet[0] == 23) {
                if (!r->captured_len) { memcpy(r->captured, packet, (size_t)n); r->captured_len = (size_t)n; }
                if (r->corrupt_next) { packet[n - 1] ^= 1; r->corrupt_next = false; r->corrupted = true; }
                if (r->append_next) {
                    assert((size_t)n < sizeof(packet)); packet[n++] = 23;
                    r->append_next = false; r->corrupted = true;
                }
            }
            if (r->lossy && i == 1 && n > 13 && packet[0] == 22 && packet[13] == 2 && !r->hold_until)
                r->hold_until = mcd_deadline(550);
            bool drop = r->hold_until && mcd_deadline(0) < r->hold_until;
            if (!drop) {
                assert(send(i == 0 ? r->server : r->client, packet, (size_t)n, 0) == n);
                if (r->inject_alert && i == 1 && n > 13 && packet[0] == 22 && packet[13] == 2) {
                    const unsigned char alert[] = {21, 254, 253, 0, 0, 0, 0, 0, 0, 3, 232, 0, 2, 2, 40};
                    assert(send(r->server, alert, sizeof(alert), 0) == (ssize_t)sizeof(alert));
                    r->inject_alert = false;
                }
            }
            pthread_cond_broadcast(&r->changed);
            pthread_mutex_unlock(&r->mu);
        }
    }
    assert(!"relay exceeded bounded test deadline");
    return NULL;
}
static void relay_start(struct relay *r, int endpoints[2]) {
    memset(r, 0, sizeof(*r));
    assert(!pthread_mutex_init(&r->mu, NULL));
    assert(!pthread_cond_init(&r->changed, NULL));
    int client[2], server[2]; udp_pair(client); udp_pair(server);
    endpoints[0] = client[0]; endpoints[1] = server[0];
    r->client = client[1]; r->server = server[1];
    assert(!pipe(r->stop));
    assert(!pthread_create(&r->thread, NULL, relay_loop, r));
}
static void relay_stop(struct relay *r, int endpoints[2]) {
    assert(write(r->stop[1], "x", 1) == 1);
    assert(!pthread_join(r->thread, NULL));
    close(r->client); close(r->server); close(r->stop[0]); close(r->stop[1]);
    close(endpoints[0]); close(endpoints[1]);
    pthread_mutex_destroy(&r->mu); pthread_cond_destroy(&r->changed);
}
static void wait_corrupted(struct relay *r) {
    struct timespec until;
    assert(!clock_gettime(CLOCK_REALTIME, &until)); until.tv_sec += 1;
    pthread_mutex_lock(&r->mu);
    while (!r->corrupted) assert(!pthread_cond_timedwait(&r->changed, &r->mu, &until));
    pthread_mutex_unlock(&r->mu);
}
static int read_junk = -1;
static bool empty_key_test;
static void send_junk(int fd, int kind) {
    unsigned char packet[20000] = {0};
    size_t n;
    if (kind == 0) n = 0;
    else if (kind == 1) {
        int size = 65536;
        assert(!setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &size, sizeof(size)));
        n = sizeof(packet);
    }
    else {
        const unsigned char record[] = {23, 254, 253, 0, 1, 0, 0, 0, 0, 0, 1, 0, 1, 0};
        memcpy(packet, record, sizeof(record)); n = sizeof(record);
        if (kind == 3) {
            packet[0] = 21; packet[4] = 0; packet[12] = 2;
            packet[13] = 2; packet[14] = 40; n = 15;
        }
        if (kind == 4) { /* Coalesced record followed by a truncated header. */
            packet[0] = 21; packet[4] = 0; packet[12] = 2;
            packet[13] = 1; packet[14] = 90; packet[15] = 23; n = 16;
        }
    }
    assert(send(fd, packet, n, 0) == (ssize_t)n);
}
static int lookup(void *arg, const unsigned char *id, size_t n, unsigned char out[32]) {
    unsigned *calls = arg;
    ++*calls;
    if (empty_key_test) return 0; /* Intentionally broken approval callback. */
    if (n != strlen(identity) || memcmp(id, identity, n)) return -1;
    memcpy(out, key, 32);
    return 0;
}
struct dtls_run { int fd, result, error; bool echo, packet_checks, large_first, no_proof; unsigned lookups; };
static void *dtls_server(void *arg) {
    struct dtls_run *run = arg;
    struct sockaddr_in remote;
    socklen_t len = sizeof(remote);
    assert(!getpeername(run->fd, (struct sockaddr *)&remote, &len));
    mcd_dtls *ctx = mcd_dtls_server(run->fd, &remote, len, lookup, &run->lookups);
    assert(ctx);
    assert(!mcd_dtls_return_path_verified(ctx));
    char buf[1200]; size_t id_len = 99;
    assert(!mcd_dtls_identity(ctx, &id_len) && !id_len);
    assert(mcd_dtls_read(ctx, buf, sizeof(buf), mcd_deadline(20)) < 0);
    run->result = mcd_dtls_handshake_server(ctx, mcd_deadline(200),
                                           mcd_deadline(run->large_first ? 1800 : 900));
    run->error = errno;
    assert(mcd_dtls_return_path_verified(ctx) == !run->no_proof);
    const unsigned char *id = mcd_dtls_identity(ctx, &id_len);
    if (!run->result) assert(id && id_len == strlen(identity) && !memcmp(id, identity, id_len));
    else assert(!id && !id_len);
    if (!run->result && run->large_first) {
        memset(buf, 'L', sizeof(buf));
#ifndef __linux__ /* does not refuse a datagram that is larger than the small send buffer */
        assert(mcd_dtls_write(ctx, buf, sizeof(buf), mcd_deadline(200)) < 0 && errno == EMSGSIZE);
#else
        (void)mcd_dtls_write(ctx, buf, sizeof(buf), mcd_deadline(200));
#endif
        assert(mcd_dtls_read(ctx, buf, sizeof(buf), mcd_deadline(400)) == 5);
        memset(buf, 'L', sizeof(buf));
        assert(mcd_dtls_write(ctx, buf, sizeof(buf), mcd_deadline(200)) == (ssize_t)sizeof(buf));
    }
    if (!run->result && run->echo) {
        ssize_t n = mcd_dtls_read(ctx, buf, sizeof(buf), mcd_deadline(600));
        assert(n == 5 && !memcmp(buf, "first", 5));
        assert(mcd_dtls_write(ctx, buf, (size_t)n, mcd_deadline(300)) == n);
        if (run->packet_checks) {
            n = mcd_dtls_read(ctx, buf, sizeof(buf), mcd_deadline(600));
            assert(n == 5 && !memcmp(buf, "fresh", 5));
            assert(mcd_dtls_write(ctx, buf, (size_t)n, mcd_deadline(300)) == n);
            assert(mcd_dtls_read(ctx, buf, sizeof(buf), mcd_deadline(80)) < 0 && errno == ETIMEDOUT);
            /* A read timeout is retryable, without discarding the established session. */
            n = mcd_dtls_read(ctx, buf, sizeof(buf), mcd_deadline(600));
            assert(n == 5 && !memcmp(buf, "final", 5));
            assert(mcd_dtls_write(ctx, buf, (size_t)n, mcd_deadline(300)) == n);
        }
    }
    mcd_dtls_free(ctx);
    return NULL;
}
static void test_dtls(int mode) {
    int fds[2]; struct relay r; relay_start(&r, fds);
    pthread_mutex_lock(&r.mu); r.wrong_cookie = mode == 3; pthread_mutex_unlock(&r.mu);
    struct dtls_run run = { .fd = fds[1], .echo = mode == 0, .packet_checks = mode == 0,
                            .no_proof = mode == 3 };
    pthread_t thread;
    assert(!pthread_create(&thread, NULL, dtls_server, &run));
    mcd_dtls *ctx = mcd_dtls_client(fds[0], mode == 2 ? "unknown-member" : identity,
                                   mode == 1 ? other_key : key);
    assert(ctx);
    assert(!mcd_dtls_return_path_verified(ctx));
    int rc = mcd_dtls_handshake(ctx, mcd_deadline(900));
    if (mode == 0) {
        assert(!rc);
        char buf[1200];
        assert(mcd_dtls_write(ctx, "first", 5, mcd_deadline(300)) == 5);
        assert(mcd_dtls_read(ctx, buf, sizeof(buf), mcd_deadline(600)) == 5);
        assert(!memcmp(buf, "first", 5));
        if (read_junk >= 0) send_junk(r.server, read_junk);
        pthread_mutex_lock(&r.mu);
        assert(r.captured_len && r.cookies);
        /* Replay an already accepted, unchanged record: no duplicate delivery. */
        assert(send(r.server, r.captured, r.captured_len, 0) == (ssize_t)r.captured_len);
        r.corrupt_next = true;
        pthread_mutex_unlock(&r.mu);
        /* A fresh record is modified in transit, then only the following intact
         * record may be delivered. No missing/corrupt plaintext is forwarded. */
        assert(mcd_dtls_write(ctx, "bad!!", 5, mcd_deadline(300)) == 5);
        wait_corrupted(&r);
        pthread_mutex_lock(&r.mu);
        r.corrupted = false; r.append_next = true;
        pthread_mutex_unlock(&r.mu);
        /* A valid authenticated record coalesced with a truncated next header
         * must be dropped WHOLE, never delivered as its valid plaintext prefix. */
        assert(mcd_dtls_write(ctx, "bad!!", 5, mcd_deadline(300)) == 5);
        wait_corrupted(&r);
        assert(mcd_dtls_write(ctx, "fresh", 5, mcd_deadline(300)) == 5);
        assert(mcd_dtls_read(ctx, buf, sizeof(buf), mcd_deadline(600)) == 5);
        assert(!memcmp(buf, "fresh", 5));
        assert(mcd_dtls_write(ctx, buf, sizeof(buf) + 1, mcd_deadline(50)) < 0 && errno == EMSGSIZE);
        assert(mcd_dtls_read(ctx, buf, sizeof(buf), mcd_deadline(120)) < 0 && errno == ETIMEDOUT);
        assert(mcd_dtls_write(ctx, "final", 5, mcd_deadline(300)) == 5);
        assert(mcd_dtls_read(ctx, buf, sizeof(buf), mcd_deadline(600)) == 5);
        assert(!memcmp(buf, "final", 5));
    } else {
        assert(rc < 0);
        assert(mcd_dtls_write(ctx, "x", 1, mcd_deadline(50)) < 0);
    }
    assert(!pthread_join(thread, NULL));
    assert(mode == 0 ? run.result == 0 : run.result < 0);
    if (mode == 3) assert(!run.lookups && run.error == ETIMEDOUT);
    else {
        assert(run.lookups > 0);
        if (mode != 0) assert(run.error == EPROTO || run.error == EACCES || run.error == ETIMEDOUT);
    }
    assert(!mcd_dtls_return_path_verified(ctx)); /* Clients never provide this proof. */
    mcd_dtls_free(ctx);
    relay_stop(&r, fds);
}
static void test_dtls_timeout(void) {
    int fds[2]; udp_pair(fds);
    mcd_dtls *ctx = mcd_dtls_client(fds[0], identity, key);
    assert(ctx);
    int64_t before = mcd_deadline(0);
    assert(mcd_dtls_handshake(ctx, mcd_deadline(260)) < 0 && errno == ETIMEDOUT);
    assert(mcd_deadline(0) - before < 600);
    /* At least one standard retransmission occurred before the total deadline. */
    unsigned char buf[2048]; unsigned count = 0;
    while (recv(fds[1], buf, sizeof(buf), 0) > 0) ++count;
    assert(count >= 2);
    mcd_dtls_free(ctx); close(fds[0]); close(fds[1]);
}
/* A direct Mbed TLS client exercises oversized AUTHENTICATED records that our
 * public sender intentionally refuses to generate. This verifies receiver-side
 * framing independently of the application's own outbound size check. */
struct raw_client { int fd; int64_t timer_start; uint32_t timer_final; };
static int raw_rng(void *arg, unsigned char *out, size_t n) {
    (void)arg;
    return mcd_os_random(out, n) ? MBEDTLS_ERR_SSL_INTERNAL_ERROR : 0;
}
static int raw_send(void *arg, const unsigned char *buf, size_t n) {
    struct raw_client *c = arg;
    ssize_t got = send(c->fd, buf, n, 0);
    return got < 0 ? MBEDTLS_ERR_SSL_WANT_WRITE : (int)got;
}
static int raw_recv(void *arg, unsigned char *buf, size_t n) {
    struct raw_client *c = arg;
    ssize_t got = recv(c->fd, buf, n, 0);
    return got < 0 ? MBEDTLS_ERR_SSL_WANT_READ : (int)got;
}
static void raw_set_timer(void *arg, uint32_t intermediate, uint32_t final) {
    (void)intermediate;
    struct raw_client *c = arg;
    c->timer_start = mcd_deadline(0); c->timer_final = final;
}
static int raw_get_timer(void *arg) {
    struct raw_client *c = arg;
    return !c->timer_final ? -1 : (mcd_deadline(0) - c->timer_start >= c->timer_final ? 2 : 0);
}
struct oversize_run { int fd; size_t cap; };
static void *oversize_server(void *arg) {
    struct oversize_run *run = arg;
    unsigned calls = 0;
    struct sockaddr_in remote; socklen_t len = sizeof(remote);
    assert(!getpeername(run->fd, (struct sockaddr *)&remote, &len));
    mcd_dtls *ctx = mcd_dtls_server(run->fd, &remote, len, lookup, &calls);
    assert(ctx);
    int rc = mcd_dtls_handshake(ctx, mcd_deadline(800));
    if (empty_key_test) { assert(rc < 0); mcd_dtls_free(ctx); return NULL; }
    assert(!rc);
    char buf[1200];
    assert(mcd_dtls_read(ctx, buf, run->cap, mcd_deadline(400)) < 0 && errno == EMSGSIZE);
    assert(mcd_dtls_read(ctx, buf, sizeof(buf), mcd_deadline(50)) < 0 && errno == EMSGSIZE);
    mcd_dtls_free(ctx);
    return NULL;
}
static void test_dtls_oversized(size_t send_size, size_t cap) {
    int fds[2]; udp_pair(fds);
    struct oversize_run run = { fds[1], cap };
    pthread_t thread; assert(!pthread_create(&thread, NULL, oversize_server, &run));
    struct raw_client client = { .fd = fds[0] };
    mbedtls_ssl_context ssl; mbedtls_ssl_config conf;
    mbedtls_ssl_init(&ssl); mbedtls_ssl_config_init(&conf);
    assert(!mbedtls_ssl_config_defaults(&conf, MBEDTLS_SSL_IS_CLIENT,
                                        MBEDTLS_SSL_TRANSPORT_DATAGRAM, MBEDTLS_SSL_PRESET_DEFAULT));
    static const int cipher[] = { MBEDTLS_TLS_PSK_WITH_AES_128_GCM_SHA256, 0 };
    mbedtls_ssl_conf_ciphersuites(&conf, cipher);
    mbedtls_ssl_conf_rng(&conf, raw_rng, NULL);
    static const unsigned char zero_key[32] = {0};
    assert(!mbedtls_ssl_conf_psk(&conf, empty_key_test ? zero_key : key, sizeof(key),
                                (const unsigned char *)identity, strlen(identity)));
    assert(!mbedtls_ssl_setup(&ssl, &conf));
    mbedtls_ssl_set_bio(&ssl, &client, raw_send, raw_recv, NULL);
    mbedtls_ssl_set_timer_cb(&ssl, &client, raw_set_timer, raw_get_timer);
    mbedtls_ssl_set_mtu(&ssl, 1400);
    int64_t deadline = mcd_deadline(800);
    for (;;) {
        assert(mcd_deadline(0) < deadline);
        int rc = mbedtls_ssl_handshake(&ssl);
        if (!rc) { assert(!empty_key_test); break; }
        if (empty_key_test && rc != MBEDTLS_ERR_SSL_WANT_READ && rc != MBEDTLS_ERR_SSL_WANT_WRITE) break;
        assert(rc == MBEDTLS_ERR_SSL_WANT_READ || rc == MBEDTLS_ERR_SSL_WANT_WRITE);
        int64_t until = deadline;
        if (client.timer_final && client.timer_start + client.timer_final < until)
            until = client.timer_start + client.timer_final;
        if (mcd_wait_fd(client.fd, rc == MBEDTLS_ERR_SSL_WANT_READ ? POLLIN : POLLOUT, until))
            assert(errno == ETIMEDOUT && until < deadline);
    }
    unsigned char packet[1201] = {0};
    assert(send_size <= sizeof(packet));
    if (!empty_key_test) assert(mbedtls_ssl_write(&ssl, packet, send_size) == (int)send_size);
    assert(!pthread_join(thread, NULL));
    mbedtls_ssl_free(&ssl); mbedtls_ssl_config_free(&conf);
    close(fds[0]); close(fds[1]);
}
static void test_prehello_junk(int kind) {
    int fds[2]; udp_pair(fds); send_junk(fds[0], kind);
    struct dtls_run run = { .fd = fds[1], .echo = true };
    pthread_t thread; assert(!pthread_create(&thread, NULL, dtls_server, &run));
    mcd_dtls *ctx = mcd_dtls_client(fds[0], identity, key); assert(ctx);
    assert(!mcd_dtls_handshake(ctx, mcd_deadline(900)));
    assert(mcd_dtls_write(ctx, "first", 5, mcd_deadline(200)) == 5);
    char buf[10]; assert(mcd_dtls_read(ctx, buf, sizeof(buf), mcd_deadline(400)) == 5);
    assert(!pthread_join(thread, NULL)); assert(!run.result);
    mcd_dtls_free(ctx); close(fds[0]); close(fds[1]);
}
static void test_progress_alert(bool large) {
    int fds[2]; struct relay r; relay_start(&r, fds);
    pthread_mutex_lock(&r.mu);
    r.lossy = large; r.inject_alert = !large;
    pthread_mutex_unlock(&r.mu);
    struct dtls_run run = { .fd = fds[1], .echo = !large, .large_first = large };
    pthread_t thread; assert(!pthread_create(&thread, NULL, dtls_server, &run));
    mcd_dtls *ctx = mcd_dtls_client(fds[0], identity, key); assert(ctx);
    assert(!mcd_dtls_handshake(ctx, mcd_deadline(1800)));
    assert(mcd_dtls_write(ctx, "first", 5, mcd_deadline(200)) == 5);
    char buf[1200]; ssize_t n = mcd_dtls_read(ctx, buf, sizeof(buf), mcd_deadline(500));
    assert(n == (large ? 1200 : 5));
    assert(!pthread_join(thread, NULL)); assert(!run.result);
    mcd_dtls_free(ctx); relay_stop(&r, fds);
}
static void test_expired_write(void) {
    int fds[2]; udp_pair(fds);
    struct dtls_run run = { .fd = fds[1], .echo = true };
    pthread_t thread; assert(!pthread_create(&thread, NULL, dtls_server, &run));
    mcd_dtls *ctx = mcd_dtls_client(fds[0], identity, key); assert(ctx);
    assert(!mcd_dtls_handshake(ctx, mcd_deadline(900)));
    assert(mcd_dtls_write(ctx, "late!", 5, mcd_deadline(0) - 1) < 0 && errno == ETIMEDOUT);
    assert(mcd_dtls_write(ctx, "first", 5, mcd_deadline(200)) == 5);
    char buf[10]; assert(mcd_dtls_read(ctx, buf, sizeof(buf), mcd_deadline(400)) == 5);
    assert(!pthread_join(thread, NULL)); mcd_dtls_free(ctx); close(fds[0]); close(fds[1]);
}
static void test_server_flood(void) {
    int fds[2]; udp_pair(fds);
    int size = 65536;
    assert(!setsockopt(fds[1], SOL_SOCKET, SO_RCVBUF, &size, sizeof(size)));
    unsigned char alert[] = {21, 254, 253, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 1, 90};
    for (unsigned i = 0; i < 4096; ++i) {
        alert[9] = (unsigned char)(i >> 8); alert[10] = (unsigned char)i;
        ssize_t n = send(fds[0], alert, sizeof(alert), 0);
        assert(n == sizeof(alert) || (n < 0 && (errno == EAGAIN || errno == ENOBUFS)));
    }
    unsigned calls = 0;
    struct sockaddr_in remote; socklen_t len = sizeof(remote);
    assert(!getpeername(fds[1], (struct sockaddr *)&remote, &len));
    mcd_dtls *ctx = mcd_dtls_server(fds[1], &remote, len, lookup, &calls); assert(ctx);
    int64_t before = mcd_deadline(0);
    assert(mcd_dtls_handshake(ctx, mcd_deadline(1)) < 0 && errno == ETIMEDOUT);
    assert(mcd_deadline(0) - before < 200 && calls == 0);
    mcd_dtls_free(ctx); close(fds[0]); close(fds[1]);
}
static void test_icmp(bool write_error) {
    int fds[2]; udp_pair(fds);
    struct dtls_run run = { .fd = fds[1], .echo = true };
    pthread_t thread; assert(!pthread_create(&thread, NULL, dtls_server, &run));
    mcd_dtls *ctx = mcd_dtls_client(fds[0], identity, key); assert(ctx);
    assert(!mcd_dtls_handshake(ctx, mcd_deadline(900)));
    assert(mcd_dtls_write(ctx, "first", 5, mcd_deadline(200)) == 5);
    char buf[10]; assert(mcd_dtls_read(ctx, buf, sizeof(buf), mcd_deadline(400)) == 5);
    assert(!pthread_join(thread, NULL));
    close(fds[1]);
    assert(send(fds[0], "probe", 5, 0) == 5);
    struct pollfd p = {fds[0], POLLIN, 0}; assert(poll(&p, 1, 100) > 0);
    if (write_error) assert(mcd_dtls_write(ctx, "fresh", 5, mcd_deadline(200)) == 5);
    else assert(mcd_dtls_read(ctx, buf, sizeof(buf), mcd_deadline(40)) < 0 && errno == ETIMEDOUT);
    mcd_dtls_free(ctx); close(fds[0]);
}
static void test_no_proof_junk(int kind) {
    int fds[2]; udp_pair(fds); send_junk(fds[0], kind);
    unsigned calls = 0;
    struct sockaddr_in remote; socklen_t len = sizeof(remote);
    assert(!getpeername(fds[1], (struct sockaddr *)&remote, &len));
    mcd_dtls *ctx = mcd_dtls_server(fds[1], &remote, len, lookup, &calls); assert(ctx);
    assert(!mcd_dtls_return_path_verified(NULL));
    assert(!mcd_dtls_return_path_verified(ctx));
    assert(mcd_dtls_handshake_server(ctx, mcd_deadline(15), mcd_deadline(100)) < 0);
    assert(!mcd_dtls_return_path_verified(ctx) && !calls);
    size_t n; assert(!mcd_dtls_identity(ctx, &n) && !n);
    mcd_dtls_free(ctx); close(fds[0]); close(fds[1]);
}
static void test_internal_errors(void) {
    int fds[2]; tcp_pair(fds);
    cancel_wait = true;
    assert(mcd_tls_open_client(fds[0], "peer-a", "peer-b", key, mcd_deadline(100)) < 0);
    assert(errno == ECANCELED && mcd_tls_active(fds[0]));
    cancel_wait = false;
    mcd_tls_close(fds[0]); close(fds[0]); close(fds[1]);
    udp_pair(fds);
    mcd_dtls *ctx = mcd_dtls_client(fds[0], identity, key); assert(ctx);
    close(fds[0]);
    assert(mcd_dtls_handshake(ctx, mcd_deadline(100)) < 0 && errno == EIO);
    assert(mcd_dtls_handshake(ctx, mcd_deadline(100)) < 0 && errno == EIO);
    mcd_dtls_free(ctx); close(fds[1]);
    tcp_pair(fds);
    assert(!fcntl(fds[0], F_SETFL, fcntl(fds[0], F_GETFL, 0) & ~O_NONBLOCK));
    assert(mcd_tls_open_client(fds[0], "peer-a", "peer-b", key, mcd_deadline(100)) < 0);
    assert(errno == EINVAL && mcd_tls_active(fds[0]));
    mcd_tls_close(fds[0]); close(fds[0]); close(fds[1]);
    /* Fixed registry exhaustion is a local resource failure, never peer abuse. */
    int slots[MCD_TLS_MAX][2];
    for (unsigned i = 0; i < MCD_TLS_MAX; ++i) {
        tcp_pair(slots[i]);
        assert(mcd_tls_open_client(slots[i][0], "peer-a", "peer-b", key, mcd_deadline(0) - 1) < 0);
        assert(errno == ETIMEDOUT);
    }
    tcp_pair(fds);
    assert(mcd_tls_open_client(fds[0], "peer-a", "peer-b", key, mcd_deadline(100)) < 0);
    assert(errno == ENOSPC && !mcd_tls_active(fds[0]));
    close(fds[0]); close(fds[1]);
    for (unsigned i = 0; i < MCD_TLS_MAX; ++i) {
        mcd_tls_close(slots[i][0]); close(slots[i][0]); close(slots[i][1]);
    }
}
static void test_cookie_phase_deadline(void) {
    int fds[2]; udp_pair(fds);
    mcd_dtls *client = mcd_dtls_client(fds[0], identity, key); assert(client);
    assert(mcd_dtls_handshake(client, mcd_deadline(5)) < 0 && errno == ETIMEDOUT);
    unsigned char hello[2048];
    ssize_t n = recv(fds[1], hello, sizeof(hello), 0); assert(n > 0);
    assert(send(fds[0], hello, (size_t)n, 0) == n);
    unsigned calls = 0;
    struct sockaddr_in remote; socklen_t len = sizeof(remote);
    assert(!getpeername(fds[1], (struct sockaddr *)&remote, &len));
    mcd_dtls *server = mcd_dtls_server(fds[1], &remote, len, lookup, &calls); assert(server);
    int64_t before = mcd_deadline(0);
    assert(mcd_dtls_handshake_server(server, mcd_deadline(25), mcd_deadline(1000)) < 0);
    assert(errno == ETIMEDOUT && mcd_deadline(0) - before < 200 && !calls);
    assert(!mcd_dtls_return_path_verified(server));
    mcd_dtls_free(server); mcd_dtls_free(client); close(fds[0]); close(fds[1]);
}
static void test_tls_wire(const char *wire) {
    int fds[2]; tcp_pair(fds);
    struct tls_run run = { .fd = fds[1] };
    pthread_t thread; assert(!pthread_create(&thread, NULL, tls_server, &run));
    struct raw_client client = { .fd = fds[0] };
    mbedtls_ssl_context ssl; mbedtls_ssl_config conf;
    mbedtls_ssl_init(&ssl); mbedtls_ssl_config_init(&conf);
    assert(!mbedtls_ssl_config_defaults(&conf, MBEDTLS_SSL_IS_CLIENT,
                                        MBEDTLS_SSL_TRANSPORT_STREAM, MBEDTLS_SSL_PRESET_DEFAULT));
    mbedtls_ssl_conf_rng(&conf, raw_rng, NULL);
    assert(!mbedtls_ssl_conf_psk(&conf, key, 32, (const unsigned char *)wire, strlen(wire)));
    assert(!mbedtls_ssl_setup(&ssl, &conf));
    mbedtls_ssl_set_bio(&ssl, &client, raw_send, raw_recv, NULL);
    int64_t deadline = mcd_deadline(900);
    int rc = MBEDTLS_ERR_SSL_WANT_READ;
    while (mcd_deadline(0) < deadline) {
        rc = mbedtls_ssl_handshake(&ssl);
        if (rc != MBEDTLS_ERR_SSL_WANT_READ && rc != MBEDTLS_ERR_SSL_WANT_WRITE) break;
        if (mcd_wait_fd(client.fd, rc == MBEDTLS_ERR_SSL_WANT_READ ? POLLIN : POLLOUT, deadline)) break;
    }
    assert(rc != 0);
    assert(!pthread_join(thread, NULL) && run.result < 0 && run.lookups == 0);
    assert(run.error == EACCES || run.error == EPROTO);
    mbedtls_ssl_free(&ssl); mbedtls_ssl_config_free(&conf);
    close(fds[0]); close(fds[1]);
}
static void test_tls_isolation(bool correct) {
    int fds[2]; tcp_pair(fds);
    struct tls_run run = { .fd = fds[1], .multi_pair = true, .expected = "peer-c" };
    pthread_t thread; assert(!pthread_create(&thread, NULL, tls_server, &run));
    int rc = mcd_tls_open_client(fds[0], "peer-c", "peer-b", correct ? other_key : key, mcd_deadline(900));
    assert(correct ? rc == 0 : rc < 0);
    char peer[80];
    if (correct) assert(!mcd_tls_peer(fds[0], peer, sizeof(peer)) && !strcmp(peer, "peer-b"));
    else assert(mcd_tls_peer(fds[0], peer, sizeof(peer)) < 0);
    assert(!pthread_join(thread, NULL)); assert(correct ? run.result == 0 : run.result < 0);
    mcd_tls_close(fds[0]); close(fds[0]); close(fds[1]);
}
#ifdef MCD_OS_RANDOM_TEST
static unsigned failed_rng_calls;
static _Thread_local bool kernel_rng_fault = true;
int mcd_random_test_kernel(void *out, size_t *size) {
    if (!kernel_rng_fault) { arc4random_buf(out, *size); return 0; }
    ++failed_rng_calls;
    /* Even an errno that normally qualifies must remain a local RNG fault. */
    errno = EACCES; return -1;
}
static void test_server_rng_not_abuse(void) {
    kernel_rng_fault = false; /* Client OS entropy remains healthy. */
    unsigned before = failed_rng_calls;
    for (unsigned attempt = 0; attempt < 8; ++attempt) {
        struct sockaddr_in local, observed;
        int listener = bound(SOCK_STREAM, &local);
        assert(!listen(listener, 1));
        int client = socket(AF_INET, SOCK_STREAM, 0);
        assert(client >= 0 && !connect(client, (struct sockaddr *)&local, sizeof(local)));
        socklen_t len = sizeof(observed);
        int accepted = accept(listener, (struct sockaddr *)&observed, &len);
        assert(accepted >= 0); close(listener);
        nonblocking(client); nonblocking(accepted);
        mcd_abuse_ip source;
        assert(mcd_abuse_ip_from_sockaddr(&source, (struct sockaddr *)&observed, len));
        assert(!mcd_abuse_blocked(&source, mcd_deadline(0)));
        struct tls_run run = { .fd = accepted };
        pthread_t thread;
        /* A fresh thread has only its server's RNG fault enabled. */
        assert(!pthread_create(&thread, NULL, tls_server, &run));
        assert(mcd_tls_open_client(client, "peer-a", "peer-b", key, mcd_deadline(900)) < 0);
        assert(!pthread_join(thread, NULL));
        assert(run.result < 0 && run.error == EIO);
        if (mcd_abuse_qualified_error(run.error))
            mcd_abuse_failure(&source, mcd_deadline(0));
        assert(!mcd_abuse_blocked(&source, mcd_deadline(0)));
        mcd_tls_close(client); close(client); close(accepted);
    }
    assert(failed_rng_calls >= before + 8);
    kernel_rng_fault = true;
}
static void test_rng_failure(void) {
    int fds[2]; tcp_pair(fds);
    assert(mcd_tls_open_client(fds[0], "peer-a", "peer-b", key, mcd_deadline(100)) < 0);
    assert(errno == EIO);
    assert(mcd_tls_write(fds[0], "x", 1, mcd_deadline(100)) < 0 && errno == EIO);
    assert(mcd_tls_active(fds[0]));
    char peer[80];
    assert(mcd_tls_peer(fds[0], peer, sizeof(peer)) < 0);
    mcd_tls_close(fds[0]); close(fds[0]); close(fds[1]);
    udp_pair(fds);
    mcd_dtls *client = mcd_dtls_client(fds[0], identity, key); assert(client);
    assert(mcd_dtls_handshake(client, mcd_deadline(100)) < 0);
    assert(errno == EIO);
    assert(mcd_dtls_handshake(client, mcd_deadline(100)) < 0 && errno == EIO);
    assert(!mcd_dtls_return_path_verified(client));
    assert(mcd_dtls_write(client, "x", 1, mcd_deadline(100)) < 0 && errno == EIO);
    size_t n; assert(!mcd_dtls_identity(client, &n) && !n);
    mcd_dtls_free(client);
    struct sockaddr_in remote; socklen_t len = sizeof(remote);
    assert(!getpeername(fds[1], (struct sockaddr *)&remote, &len));
    unsigned calls = 0;
    assert(!mcd_dtls_server(fds[1], &remote, len, lookup, &calls));
    assert(errno == EIO);
    assert(failed_rng_calls >= 3 && !calls);
    close(fds[0]); close(fds[1]);
}
#endif
int main(int argc, char **argv) {
    signal(SIGPIPE, SIG_IGN);
#ifdef MCD_OS_RANDOM_TEST
    if (argc == 1) {
        test_rng_failure(); puts("TLS/DTLS OS RNG failure propagation: PASS");
        test_server_rng_not_abuse(); puts("Accepted TCP server-only RNG faults do not trigger cooldown: PASS");
        return 0;
    }
#endif
    if (argc == 5 && !strcmp(argv[1], "public")) { test_public(argv[2], argv[3], !strcmp(argv[4], "good")); puts("public: PASS"); return 0; }
    if (argc == 2) {
        const char *name = argv[1];
        if (!strncmp(name, "pre-junk-", 9)) test_prehello_junk(atoi(name + 9));
        else if (!strncmp(name, "read-junk-", 10)) { read_junk = atoi(name + 10); test_dtls(0); }
        else if (!strcmp(name, "progress-alert")) test_progress_alert(false);
        else if (!strcmp(name, "large-first")) test_progress_alert(true);
        else if (!strcmp(name, "expired-write")) test_expired_write();
        else if (!strcmp(name, "flood")) test_server_flood();
        else if (!strcmp(name, "icmp-read")) test_icmp(false);
        else if (!strcmp(name, "icmp-write")) test_icmp(true);
        else if (!strcmp(name, "cookie-deadline")) test_cookie_phase_deadline();
        else if (!strncmp(name, "proof-junk-", 11)) test_no_proof_junk(atoi(name + 11));
        else if (!strcmp(name, "internal-errors")) test_internal_errors();
        else if (!strcmp(name, "oversized-record")) test_dtls_oversized(1201, 1200);
        else if (!strcmp(name, "undersized-buffer")) test_dtls_oversized(5, 4);
        else if (!strcmp(name, "tls-bad-key")) test_tls(true);
        else if (!strcmp(name, "proof-good")) test_dtls(0);
        else if (!strcmp(name, "proof-bad-key")) test_dtls(1);
        else if (!strcmp(name, "proof-unknown-id")) test_dtls(2);
        else if (!strcmp(name, "proof-wrong-cookie")) test_dtls(3);
        else if (!strcmp(name, "empty-key")) { empty_key_test = true; test_dtls_oversized(0, 1200); }
        else if (!strcmp(name, "tls-unbound")) test_tls_wire("mcd2-control-v1");
        else if (!strcmp(name, "tls-reflection")) test_tls_wire("mcd2-control-v1|peer-b|peer-b");
        else if (!strcmp(name, "tls-recipient")) test_tls_wire("mcd2-control-v1|peer-a|peer-c");
        else if (!strcmp(name, "tls-isolation-good")) test_tls_isolation(true);
        else if (!strcmp(name, "tls-isolation-bad")) test_tls_isolation(false);
        else assert(!"unknown focused case");
        printf("%s: PASS\n", name); return 0;
    }
    test_internal_errors();
    for (int kind = 0; kind < 5; ++kind) test_no_proof_junk(kind);
    test_dtls(3);
    test_tls(false); puts("TLS good PSK roundtrip: PASS");
    test_tls(true); puts("TLS wrong PSK/fail-closed registry: PASS");
    test_tls_code(); puts("TLS first contact by party code, wrong code, wrong kind of key: PASS");
    test_tls_timeout_and_reuse(); puts("TLS timeout/fd reuse: PASS");
    test_dtls(0); puts("DTLS cookie/roundtrip/corruption/replay/read timeout: PASS");
    test_dtls(1); puts("DTLS wrong PSK: PASS");
    test_dtls(2); puts("DTLS unknown identity: PASS");
    test_dtls_timeout(); puts("DTLS timeout/retransmission: PASS");
    test_dtls_oversized(1201, 1200); puts("DTLS oversized authenticated record rejection: PASS");
    test_dtls_oversized(5, 4); puts("DTLS undersized caller buffer rejection: PASS");
    for (int kind = 0; kind < 5; ++kind) test_prehello_junk(kind);
    puts("DTLS pre-ClientHello empty/truncated/stale/alert/coalesced junk: PASS");
    const int junk[] = {0, 1, 4};
    for (size_t i = 0; i < sizeof(junk) / sizeof(junk[0]); ++i) { read_junk = junk[i]; test_dtls(0); }
    read_junk = -1;
    puts("DTLS established junk/coalesced valid-prefix discard: PASS");
    test_progress_alert(false); puts("DTLS unauthenticated alert after valid ClientHello: PASS");
    test_progress_alert(true); puts("DTLS lossy handshake/large first server write/nonlatching MTU: PASS");
    test_expired_write(); puts("DTLS expired unstarted write remains usable: PASS");
    test_server_flood(); puts("DTLS empty-server flooded deadline: PASS");
    test_icmp(false); test_icmp(true); puts("DTLS transient ICMP receive/send errors: PASS");
    test_cookie_phase_deadline(); puts("DTLS cookie admission deadline: PASS");
    empty_key_test = true; test_dtls_oversized(0, 1200); empty_key_test = false;
    puts("DTLS unfilled all-zero approval key rejected: PASS");
    test_tls_wire("mcd2-control-v1");
    test_tls_wire("mcd2-control-v1|peer-b|peer-b");
    test_tls_wire("mcd2-control-v1|peer-a|peer-c");
    test_tls_wire("mcd2-control-v1|peer.a|peer-b");
    puts("TLS legacy/reflected/wrong-recipient/malformed identity rejected: PASS");
    test_tls_isolation(true); test_tls_isolation(false); puts("TLS A/B/C pair-key isolation: PASS");
    return 0;
}
