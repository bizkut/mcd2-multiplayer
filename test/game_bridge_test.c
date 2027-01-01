#define _DEFAULT_SOURCE 1
#include "game_bridge.h"
#include "secure.h"
#include "abuse.h"
#include "transport.h"
#include "host_patch.h"
#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include "mbedtls/ssl.h"
#ifdef __linux__
#include <sys/random.h>
#endif

#ifndef MCD_GAME_COOKIE_MS
#define MCD_GAME_COOKIE_MS 250
#endif
#ifndef MCD_ABUSE_COOLDOWN_MS
#define MCD_ABUSE_COOLDOWN_MS 30000
#endif

/* Real bridge/UDP/DTLS integration, not a cryptographic assessment. Each guest
 * execs a fresh process: no inherited bridge threads, contexts, or mutex state. */
mcd_config mcd_cfg;
mcd_identity mcd_self;
/* A tunnel, seen from the bridge: one local address to send to, another one that it sends from. */
static struct sockaddr_in tunnel_entry, tunnel_exit;
static unsigned tunnel_slot = 9;
bool mcd_tunnel_is(uint32_t ipv4) { return ntohl(ipv4) >> 24 == 240; }
int mcd_tunnel_game(uint32_t t, unsigned n, struct sockaddr_in *out) { (void)t; tunnel_slot = n; *out = tunnel_entry; return 0; }
int mcd_tunnel_source(uint32_t t, struct sockaddr_in *out) { (void)t; *out = tunnel_exit; return 0; }
static atomic_llong clock_advance;
static atomic_int covered_native_port;
int mcd_host_port(void) { return atomic_load(&covered_native_port); }
/* Only the PS5 kernel-memory publisher is substituted. The bridge, DTLS,
 * sockets, worker concurrency, membership gates and endpoint routing are real. */
static pthread_mutex_t admission_mu = PTHREAD_MUTEX_INITIALIZER;
static mcd_host_admission_member admitted[MCD_HOST_ADMISSION_MAX];
static size_t admitted_count;
static bool publication_failure;
int mcd_host_admission_publish(const mcd_host_admission_member *list, size_t count) {
    pthread_mutex_lock(&admission_mu);
    assert(count <= MCD_HOST_ADMISSION_MAX);
    int result = publication_failure ? -1 : 0;
    if (!result) {
        admitted_count = count;
        if (count) memcpy(admitted, list, count * sizeof(*list));
    }
    pthread_mutex_unlock(&admission_mu);
    return result;
}
static void check_admitted(uint16_t port, const char *user, const char *hero) {
    pthread_mutex_lock(&admission_mu);
    bool found = false;
    for (size_t i = 0; i < admitted_count; ++i) {
        if (admitted[i].port == port && !strcmp(admitted[i].primary_id, user) &&
            !strcmp(admitted[i].character_id, hero)) found = true;
    }
    pthread_mutex_unlock(&admission_mu);
    assert(found);
}
int64_t mcd_deadline(unsigned milliseconds) {
    struct timespec ts; assert(!clock_gettime(CLOCK_MONOTONIC, &ts));
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000 + milliseconds + atomic_load(&clock_advance);
}
int mcd_wait_fd(int fd, short events, int64_t deadline) {
    for (;;) {
        int64_t left = deadline - mcd_deadline(0);
        if (left <= 0) { errno = ETIMEDOUT; return -1; }
        struct pollfd p = { .fd = fd, .events = events };
        int rc = poll(&p, 1, (int)left);
        if (rc < 0 && errno == EINTR) continue;
        if (rc > 0 && (p.revents & events)) return 0;
        errno = rc == 0 ? ETIMEDOUT : ECONNRESET; return -1;
    }
}
static int bound(struct sockaddr_in *a, uint16_t port) {
    int fd = socket(AF_INET, SOCK_DGRAM, 0); assert(fd >= 0);
    assert(!fcntl(fd, F_SETFD, FD_CLOEXEC));
    *a = (struct sockaddr_in){ .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK), .sin_port = htons(port) };
    assert(!bind(fd, (struct sockaddr *)a, sizeof(*a)));
    socklen_t n = sizeof(*a); assert(!getsockname(fd, (struct sockaddr *)a, &n));
    return fd;
}
static void transfer(int fd, void *p, size_t n, bool send_it) {
    while (n) {
        ssize_t got = send_it ? write(fd, p, n) : read(fd, p, n);
        if (got < 0 && errno == EINTR) continue;
        assert(got > 0); p = (char *)p + got; n -= (size_t)got;
    }
}
static size_t initial_hello(const cJSON *d, unsigned char out[1400]) {
    struct sockaddr_in listener, sender;
    int receive_fd = bound(&listener, 0), send_fd = bound(&sender, 0);
    assert(!connect(send_fd, (struct sockaddr *)&listener, sizeof(listener)));
    assert(!fcntl(send_fd, F_SETFL, O_NONBLOCK));
    unsigned char key[32];
    const char *hex = mcd_js(d, "psk");
    for (unsigned i = 0; i < 32; ++i) {
        unsigned byte; assert(sscanf(hex + i * 2, "%2x", &byte) == 1); key[i] = (unsigned char)byte;
    }
    mcd_dtls *ctx = mcd_dtls_client(send_fd, mcd_js(d, "identity"), key); assert(ctx);
    assert(mcd_dtls_handshake(ctx, mcd_deadline(30)) < 0);
    ssize_t n = recv(receive_fd, out, 1400, 0); assert(n > 25);
    mcd_dtls_free(ctx); close(receive_fd); close(send_fd);
    return (size_t)n;
}
static int wrong_source_socket(void) {
    struct ifaddrs *interfaces; assert(!getifaddrs(&interfaces));
    int fd = -1;
    for (struct ifaddrs *i = interfaces; i; i = i->ifa_next) {
        if (!i->ifa_addr || i->ifa_addr->sa_family != AF_INET) continue;
        struct sockaddr_in source = *(struct sockaddr_in *)i->ifa_addr;
        if (ntohl(source.sin_addr.s_addr) >> 24 == 127 || !mcd_is_lan_ip(source.sin_addr)) continue;
        source.sin_port = 0;
        fd = socket(AF_INET, SOCK_DGRAM, 0); assert(fd >= 0);
        if (!bind(fd, (struct sockaddr *)&source, sizeof(source))) break;
        close(fd); fd = -1;
    }
    freeifaddrs(interfaces);
    assert(fd >= 0); return fd;
}
struct command { char op; unsigned n; unsigned char data[1600]; };
struct reply { int n; unsigned char data[1600]; };
static ssize_t receive(int fd, void *buf, size_t cap, struct sockaddr_in *from, int ms) {
    struct pollfd p = { .fd = fd, .events = POLLIN };
    int rc; do { rc = poll(&p, 1, ms); } while (rc < 0 && errno == EINTR);
    if (!rc) return -1;
    assert(rc > 0 && p.revents & POLLIN);
    socklen_t len = sizeof(*from);
    return recvfrom(fd, buf, cap, 0, (struct sockaddr *)from, &len);
}
struct raw { int fd; int64_t start; uint32_t final; };
static int raw_rng(void *arg, unsigned char *out, size_t n) {
    (void)arg;
#ifdef __linux__
    while (n) { ssize_t got = getrandom(out, n, 0); if (got < 0 && errno == EINTR) continue; assert(got > 0); out += got; n -= (size_t)got; }
#else
    arc4random_buf(out, n);
#endif
    return 0;
}
static int raw_send(void *arg, const unsigned char *p, size_t n) {
    ssize_t got = send(((struct raw *)arg)->fd, p, n, 0);
    return got < 0 ? MBEDTLS_ERR_SSL_WANT_WRITE : (int)got;
}
static int raw_recv(void *arg, unsigned char *p, size_t n) {
    ssize_t got = recv(((struct raw *)arg)->fd, p, n, 0);
    return got < 0 ? MBEDTLS_ERR_SSL_WANT_READ : (int)got;
}
static void raw_timer(void *arg, uint32_t intermediate, uint32_t final) {
    (void)intermediate; struct raw *r = arg; r->start = mcd_deadline(0); r->final = final;
}
static int raw_elapsed(void *arg) {
    struct raw *r = arg; return !r->final ? -1 : mcd_deadline(0) - r->start >= r->final ? 2 : 0;
}
static void raw_records(const cJSON *d, bool junk) {
    struct sockaddr_in local, host = { .sin_family = AF_INET, .sin_port = htons((uint16_t)cJSON_GetObjectItem(d, "port")->valueint) };
    assert(inet_pton(AF_INET, mcd_js(d, "hostIp"), &host.sin_addr) == 1);
    struct raw r = { .fd = bound(&local, 0) };
    assert(!connect(r.fd, (struct sockaddr *)&host, sizeof(host)));
    assert(!fcntl(r.fd, F_SETFL, O_NONBLOCK));
    mbedtls_ssl_context ssl; mbedtls_ssl_config conf;
    mbedtls_ssl_init(&ssl); mbedtls_ssl_config_init(&conf);
    assert(!mbedtls_ssl_config_defaults(&conf, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_TRANSPORT_DATAGRAM, MBEDTLS_SSL_PRESET_DEFAULT));
    const int suites[] = { MBEDTLS_TLS_PSK_WITH_AES_128_GCM_SHA256, 0 };
    mbedtls_ssl_conf_ciphersuites(&conf, suites); mbedtls_ssl_conf_rng(&conf, raw_rng, NULL);
    unsigned char key[32]; const char *hex = mcd_js(d, "psk");
    for (unsigned i = 0; i < 32; ++i) { unsigned x; assert(sscanf(hex + i * 2, "%2x", &x) == 1); key[i] = (unsigned char)x; }
    const char *identity = mcd_js(d, "identity");
    assert(!mbedtls_ssl_conf_psk(&conf, key, sizeof(key), (const unsigned char *)identity, strlen(identity)));
    assert(!mbedtls_ssl_setup(&ssl, &conf));
    mbedtls_ssl_set_bio(&ssl, &r, raw_send, raw_recv, NULL);
    mbedtls_ssl_set_timer_cb(&ssl, &r, raw_timer, raw_elapsed); mbedtls_ssl_set_mtu(&ssl, 1400);
    int64_t deadline = mcd_deadline(1500);
    for (;;) {
        int rc = mbedtls_ssl_handshake(&ssl); if (!rc) break;
        assert(rc == MBEDTLS_ERR_SSL_WANT_READ || rc == MBEDTLS_ERR_SSL_WANT_WRITE);
        assert(mcd_deadline(0) < deadline);
        struct pollfd p = { .fd = r.fd, .events = rc == MBEDTLS_ERR_SSL_WANT_READ ? POLLIN : POLLOUT }; poll(&p, 1, 5);
    }
    if (junk) {
        unsigned char garbage[4096]; memset(garbage, 0xa5, sizeof(garbage));
        assert(send(r.fd, "", 0, 0) == 0);
        assert(send(r.fd, garbage, sizeof(garbage), 0) == (ssize_t)sizeof(garbage));
        const unsigned char alert[] = {21,0xfe,0xfd,0,0,0,0,0,0,0,0,0,2,2,40};
        assert(send(r.fd, alert, sizeof(alert), 0) == (ssize_t)sizeof(alert));
        assert(send(r.fd, "not-a-record", 12, 0) == 12);
        assert(mbedtls_ssl_write(&ssl, (const unsigned char *)"after-junk", 10) == 10);
    } else {
        unsigned char oversized[1201]; memset(oversized, 'x', sizeof(oversized));
        assert(mbedtls_ssl_write(&ssl, oversized, sizeof(oversized)) == (int)sizeof(oversized));
    }
    mbedtls_ssl_free(&ssl); mbedtls_ssl_config_free(&conf); close(r.fd);
}
struct carrier { int in, out; uint16_t port; };
static void *carry(void *arg) {
    struct carrier *c = arg; struct sockaddr_in client = {0}, host = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK), .sin_port = htons(c->port) };
    unsigned char b[1500];
    for (;;) {
        struct pollfd p[2] = {{ .fd = c->in, .events = POLLIN }, { .fd = c->out, .events = POLLIN }};
        if (poll(p, 2, 1000) < 0) return NULL;
        socklen_t size = sizeof(client); ssize_t n;
        if (p[0].revents && (n = recvfrom(c->in, b, sizeof(b), 0, (struct sockaddr *)&client, &size)) > 0) (void)sendto(c->out, b, (size_t)n, 0, (struct sockaddr *)&host, sizeof(host));
        if (p[1].revents && (n = recv(c->out, b, sizeof(b), 0)) > 0) (void)sendto(c->in, b, (size_t)n, 0, (struct sockaddr *)&client, sizeof(client));
    }
}
struct open_run { const cJSON *d; const char *url; int result; };
static void *open_client(void *arg) {
    struct open_run *run = arg; run->result = mcd_game_client_open(run->d, run->url); return NULL;
}
static int guest(int fd, const char *mode) {
    unsigned n; transfer(fd, &n, sizeof(n), false); assert(n < 4096);
    char json[4096]; transfer(fd, json, n, false); json[n] = 0;
    cJSON *d = cJSON_Parse(json); assert(d);
    char url[64]; snprintf(url, sizeof(url), "https://127.0.0.1:%d", cJSON_GetObjectItem(d, "port")->valueint - cJSON_GetObjectItem(d, "testSlot")->valueint);
    strcpy(mcd_self.id, mcd_js(d, "userId"));
    mcd_cfg.peer_count = 1;
    strcpy(mcd_cfg.peers[0].id, "host");
    strcpy(mcd_cfg.peers[0].url, url);
    bool reverse = !strcmp(mode, "reverse"), led = !strcmp(mode, "tunnel-led");
    if (led || !strcmp(mode, "tunnel")) { /* led: our former guest hosts now, so its pair is the other way round */
        tunnel_entry = (struct sockaddr_in){ .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK), .sin_port = htons((uint16_t)cJSON_GetObjectItem(d, "testSlot")->valueint) };
        strcpy(url, led ? "https://guest/host" : "https://240.0.0.7:8092"); strcpy(mcd_cfg.peers[0].url, url);
        mcd_cfg.peers[0].guest = led; mcd_cfg.peers[0].dial = !led; mcd_cfg.peers[0].ipv4 = htonl(0xf0000007u); mcd_cfg.port = 8092;
        reverse = true; /* only for the checks of the address below */
        int port = mcd_game_client_open(d, url); assert(port > 0 && tunnel_slot == (unsigned)cJSON_GetObjectItem(d, "slot")->valueint);
    } else
    if (reverse) { /* the host is out of reach and sends to our port first */
        mcd_cfg.port = cJSON_GetObjectItem(d, "testSlot")->valueint;
        strcpy(url, "https://guest/host"); strcpy(mcd_cfg.peers[0].url, url);
        mcd_cfg.peers[0].guest = true; mcd_cfg.peers[0].ipv4 = htonl(INADDR_LOOPBACK);
    }
    if (!strcmp(mode, "raw") || !strcmp(mode, "junk")) {
        raw_records(d, !strcmp(mode, "junk"));
        int rc = 1; transfer(fd, &rc, sizeof(rc), true); cJSON_Delete(d); return 0;
    }
    if (!strcmp(mode, "cancel")) {
        struct open_run run = { .d = d, .url = url, .result = 99 };
        pthread_t thread; assert(!pthread_create(&thread, NULL, open_client, &run));
        int started = 0; transfer(fd, &started, sizeof(started), true);
        struct command cmd; transfer(fd, &cmd, sizeof(cmd), false); assert(cmd.op == 'K');
        mcd_game_stop(); assert(!pthread_join(thread, NULL));
        struct reply reply = { .n = run.result }; transfer(fd, &reply, sizeof(reply), true);
        cJSON_Delete(d); close(fd); return 0;
    }
    cJSON *invalid = cJSON_Duplicate(d, true); assert(invalid);
    cJSON_ReplaceItemInObject(invalid, "hostIp", cJSON_CreateString("127.0.0.2"));
    assert(reverse || mcd_game_client_open(invalid, url) < 0);
    cJSON_ReplaceItemInObject(invalid, "hostIp", cJSON_CreateString("127.0.0.1"));
    cJSON_ReplaceItemInObject(invalid, "userId", cJSON_CreateString("another-console"));
    assert(mcd_game_client_open(invalid, url) < 0);
    cJSON_Delete(invalid);
    int port = mcd_game_client_open(d, url); transfer(fd, &port, sizeof(port), true);
    if (port < 0) { mcd_game_stop(); cJSON_Delete(d); return 0; }
    assert(mcd_game_client_open(d, url) == port);
    struct sockaddr_in local, other, proxy = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK), .sin_port = htons((uint16_t)port) };
    int game = bound(&local, 0), rogue = bound(&other, 0);
    uint64_t previous_generation = 0;
    for (;;) {
        struct command c; transfer(fd, &c, sizeof(c), false);
        if (c.op == 'Q') break;
        struct reply r = { .n = 0 };
        if (c.op == 'S' || c.op == 'X') {
            r.n = (int)sendto(c.op == 'X' ? rogue : game, c.data, c.n, 0, (struct sockaddr *)&proxy, sizeof(proxy));
        } else if (c.op == 'R') {
            struct sockaddr_in from; r.n = (int)receive(game, r.data, sizeof(r.data), &from, (int)c.n);
        } else if (c.op == 'P') {
            assert(mcd_game_client_health(mcd_js(d, "sessionId"), mcd_js(d, "identity"), &previous_generation) == port);
            assert(mcd_game_client_repin("stale-session", mcd_js(d, "identity"), previous_generation) < 0);
            r.n = mcd_game_client_repin(mcd_js(d, "sessionId"), mcd_js(d, "identity"), previous_generation);
            if (!r.n) { int old = game; game = rogue; rogue = old; }
        } else if (c.op == 'T') {
            r.n = mcd_game_client_repin(mcd_js(d, "sessionId"), mcd_js(d, "identity"), previous_generation);
        } else assert(false);
        transfer(fd, &r, sizeof(r), true);
    }
    close(game); close(rogue); mcd_game_stop(); cJSON_Delete(d); close(fd); return 0;
}
struct child { pid_t pid; int fd, port; };
static struct child spawn_mode(const char *exe, cJSON *d, int slot, const char *mode) {
    int pair[2]; assert(!socketpair(AF_UNIX, SOCK_STREAM, 0, pair));
    cJSON *copy = cJSON_Duplicate(d, true); assert(copy); cJSON_AddNumberToObject(copy, "testSlot", slot);
    char *json = cJSON_PrintUnformatted(copy); assert(json); cJSON_Delete(copy);
    pid_t pid = fork(); assert(pid >= 0);
    if (!pid) { close(pair[0]); char fd[24]; snprintf(fd, sizeof(fd), "%d", pair[1]); execl(exe, exe, mode, fd, NULL); _exit(127); }
    close(pair[1]); assert(!fcntl(pair[0], F_SETFD, FD_CLOEXEC));
    unsigned n = (unsigned)strlen(json); transfer(pair[0], &n, sizeof(n), true); transfer(pair[0], json, n, true); free(json);
    struct child c = { .pid = pid, .fd = pair[0] }; transfer(c.fd, &c.port, sizeof(c.port), false); return c;
}
static struct child spawn(const char *exe, cJSON *d, int slot, bool raw) {
    return spawn_mode(exe, d, slot, raw ? "raw" : "guest");
}
static struct reply command(struct child c, char op, unsigned n, unsigned char marker) {
    struct command cmd = { .op = op, .n = n }; memset(cmd.data, marker, sizeof(cmd.data));
    transfer(c.fd, &cmd, sizeof(cmd), true); struct reply r; transfer(c.fd, &r, sizeof(r), false); return r;
}
static void reap(struct child c, bool live) {
    if (live) { struct command cmd = { .op = 'Q' }; transfer(c.fd, &cmd, sizeof(cmd), true); }
    close(c.fd); int status; assert(waitpid(c.pid, &status, 0) == c.pid); assert(WIFEXITED(status) && !WEXITSTATUS(status));
}
struct pump { struct child child; atomic_bool stop; };
static void *pump_packets(void *arg) {
    struct pump *p = arg;
    while (!atomic_load(&p->stop)) assert(command(p->child, 'S', 1200, 'p').n == 1200);
    return NULL;
}
static void discard_native(int game) {
    unsigned char buf[1600]; struct sockaddr_in from;
    for (unsigned i = 0; i < 2048 && receive(game, buf, sizeof(buf), &from, 5) >= 0; ++i) {}
}
static int reserve_base(void) {
    for (unsigned i = 0; i < 128; ++i) {
        struct sockaddr_in a; int fd = bound(&a, 0); int base = ntohs(a.sin_port); close(fd);
        if (base > 65532) continue;
        int held[3], j;
        for (j = 0; j < 3; ++j) {
            held[j] = socket(AF_INET, SOCK_DGRAM, 0); assert(held[j] >= 0);
            a.sin_port = htons((uint16_t)(base + j + 1));
            if (bind(held[j], (struct sockaddr *)&a, sizeof(a))) { close(held[j]); break; }
        }
        for (int k = 0; k < j; ++k) close(held[k]);
        if (j == 3) return base;
    }
    assert(false); return -1;
}
static size_t wrong_cookie_hello(const cJSON *descriptor, unsigned char hello[1400]) {
    size_t n = initial_hello(descriptor, hello);
    /* Corrupt only a standard ClientHello cookie, not its framing. Mbed TLS
       itself must issue/validate every cookie; this never fabricates proof. */
    assert(n > 61);
    size_t cookie = 60u + hello[59];
    assert(cookie < n && hello[cookie] == 0 && n < 1400);
    memmove(hello + cookie + 2, hello + cookie + 1, n - cookie - 1);
    hello[cookie] = 1; hello[cookie + 1] = 0xa5;
    unsigned record = (unsigned)hello[11] * 256u + hello[12] + 1;
    hello[11] = (unsigned char)(record >> 8); hello[12] = (unsigned char)record;
    const size_t lengths[] = {14, 22};
    for (unsigned i = 0; i < 2; ++i) {
        size_t at = lengths[i];
        unsigned length = ((unsigned)hello[at] << 16) | ((unsigned)hello[at + 1] << 8) | hello[at + 2];
        ++length;
        hello[at] = (unsigned char)(length >> 16);
        hello[at + 1] = (unsigned char)(length >> 8); hello[at + 2] = (unsigned char)length;
    }
    return n + 1;
}

static void abuse_scenario(const char *exe, int game, const struct sockaddr_in *remote,
                            const cJSON *a, const char *url_b, const mcd_game_hero *hero_b,
                            bool qualified_failures) {
    cJSON *b = NULL;
    assert(!mcd_game_host_member("guest-b", url_b, hero_b, 1, &b));
    struct child active = spawn(exe, b, 2, false); assert(active.port > 0);
    struct sockaddr_in ip = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    mcd_abuse_ip source;
    assert(mcd_abuse_ip_from_sockaddr(&source, (struct sockaddr *)&ip, sizeof(ip)));
    assert(!mcd_abuse_blocked(&source, mcd_deadline(0)));
    unsigned char buf[4096]; struct sockaddr_in from;
    if (qualified_failures) {
        cJSON *bad = cJSON_Duplicate(a, true); assert(bad);
        char key[65]; strcpy(key, mcd_js(a, "psk")); key[0] = key[0] == 'a' ? 'b' : 'a';
        cJSON_ReplaceItemInObject(bad, "psk", cJSON_CreateString(key));
        for (unsigned i = 0; i < 8; ++i) {
            struct child failed = spawn(exe, bad, 1, false);
            assert(failed.port < 0);
            reap(failed, false);
            (void)poll(NULL, 0, 50); /* Let the corresponding server deadline retire. */
        }
        cJSON_Delete(bad);
        assert(mcd_abuse_blocked(&source, mcd_deadline(0)));
        unsigned char hello[1400]; size_t n = initial_hello(a, hello);
        struct sockaddr_in local; int pending = bound(&local, 0);
        assert(sendto(pending, hello, n, 0, (const struct sockaddr *)remote, sizeof(*remote)) == (ssize_t)n);
        assert(receive(pending, buf, sizeof(buf), &from, 60) < 0); /* no new cookie/context */
        close(pending);
    } else {
        unsigned char hello[1400]; size_t n = wrong_cookie_hello(a, hello);
        for (unsigned i = 0; i < 8; ++i) {
            struct sockaddr_in local; int unproven = bound(&local, 0);
            assert(sendto(unproven, hello, n, 0, (const struct sockaddr *)remote, sizeof(*remote)) == (ssize_t)n);
            ssize_t got = receive(unproven, buf, sizeof(buf), &from, 300);
            assert(got > 25 && buf[0] == 22 && buf[13] == 3); /* standard HelloVerifyRequest */
            memset(buf, 0xa5, sizeof(buf));
            assert(sendto(unproven, "", 0, 0, (const struct sockaddr *)remote, sizeof(*remote)) == 0);
            assert(sendto(unproven, buf, sizeof(buf), 0, (const struct sockaddr *)remote, sizeof(*remote)) == (ssize_t)sizeof(buf));
            assert(sendto(unproven, "not-a-record", 12, 0, (const struct sockaddr *)remote, sizeof(*remote)) == 12);
            (void)poll(NULL, 0, MCD_GAME_COOKIE_MS + 30);
            close(unproven);
            assert(!mcd_abuse_blocked(&source, mcd_deadline(0)));
            /* Reset the existing coarse per-slot attempt window, not the
               source cooldown table or any authentication state. */
            if (i != 7) atomic_fetch_add(&clock_advance, 1001);
        }
    }
    /* An already authenticated channel on the SAME shared IP remains usable. */
    assert(command(active, 'S', 5, 'b').n == 5);
    assert(receive(game, buf, sizeof(buf), &from, 500) == 5 && buf[0] == 'b');
    assert(sendto(game, "live", 4, 0, (struct sockaddr *)&from, sizeof(from)) == 4);
    struct reply response = command(active, 'R', 500, 0);
    assert(response.n == 4 && !memcmp(response.data, "live", 4));
    if (qualified_failures) {
        (void)poll(NULL, 0, MCD_ABUSE_COOLDOWN_MS + 20);
        assert(!mcd_abuse_blocked(&source, mcd_deadline(0)));
    }
    struct child legitimate = spawn(exe, (cJSON *)a, 1, false); assert(legitimate.port > 0);
    assert(command(legitimate, 'S', 4, 'v').n == 4);
    assert(receive(game, buf, sizeof(buf), &from, 500) == 4 && buf[0] == 'v');
    reap(legitimate, true); reap(active, true);
    cJSON_Delete(b);
}

int main(int argc, char **argv) {
    if (argc == 3) return guest(atoi(argv[2]), argv[1]);
    alarm(20);
    strcpy(mcd_self.id, "host");
    strcpy(mcd_cfg.advertise, "127.0.0.1"); mcd_cfg.port = reserve_base();
    mcd_cfg.peer_count = 3;
    const char *users[] = { "guest-a", "guest-b", "raw-oversize" };
    for (unsigned i = 0; i < 3; ++i) {
        strcpy(mcd_cfg.peers[i].id, users[i]);
        snprintf(mcd_cfg.peers[i].url, sizeof(mcd_cfg.peers[i].url), "https://127.0.0.1:%u", 10000 + i);
    }
    const char *url_a = mcd_cfg.peers[0].url, *url_b = mcd_cfg.peers[1].url, *url_raw = mcd_cfg.peers[2].url;
    mcd_game_hero hero_a = { .party_user_id = "party-a", .character_id = "hero-a" };
    mcd_game_hero hero_b = { .party_user_id = "party-b", .character_id = "hero-b" };
    mcd_game_hero hero_raw = { .party_user_id = "party-raw", .character_id = "hero-raw" };
    struct sockaddr_in native; int game = bound(&native, 0);
    atomic_store(&covered_native_port, ntohs(native.sin_port));
    /* Partial host startup failure must release all already opened ports. */
    struct sockaddr_in blocked; int blocker = bound(&blocked, (uint16_t)(mcd_cfg.port + 2));
    assert(mcd_game_host_open(ntohs(native.sin_port), "startup-failure") < 0); close(blocker);
    assert(!mcd_game_host_open(ntohs(native.sin_port), "session-one"));
    cJSON *a = NULL, *b = NULL, *raw = NULL;
    assert(mcd_game_host_member("guest-a", url_b, &hero_a, 1, &a) < 0 && !a);
    mcd_game_hero unproven_guest = { .party_user_id = "couch-party",
        .character_id = "couch-hero", .net_id = "unproven-native-id", .couch_guest = true };
    assert(mcd_game_host_member("guest-a", url_a, &unproven_guest, 1, &a) < 0 && !a);
    if (argc == 2 && !strncmp(argv[1], "tunnel", 6)) {
        bool led = !strcmp(argv[1], "tunnel-led"); char url[64] = "https://guest/guest-a"; if (led) strcpy(url, "https://240.0.0.9:8092");
        strcpy(mcd_cfg.peers[0].url, url); mcd_cfg.peers[0].guest = !led; mcd_cfg.peers[0].dial = led; mcd_cfg.peers[0].ipv4 = htonl(0xf0000009u);
        struct carrier c = { .in = bound(&tunnel_entry, 0), .out = bound(&tunnel_exit, 0), .port = (uint16_t)(mcd_cfg.port + 1) };
        pthread_t thread; assert(!pthread_create(&thread, NULL, carry, &c) && !pthread_detach(thread));
        assert(!mcd_game_host_member("guest-a", url, &hero_a, 1, &a));
        struct child g = spawn_mode(argv[0], a, ntohs(tunnel_entry.sin_port), argv[1]); assert(g.port > 0);
        unsigned char buf[1600]; struct sockaddr_in from;
        assert(command(g, 'S', 1200, 't').n == 1200 && receive(game, buf, sizeof(buf), &from, 500) == 1200 && buf[0] == 't');
        check_admitted(ntohs(from.sin_port), "guest-a", "hero-a");
        assert(sendto(game, "back", 4, 0, (struct sockaddr *)&from, sizeof(from)) == 4);
        struct reply back = command(g, 'R', 500, 0); assert(back.n == 4 && !memcmp(back.data, "back", 4));
        reap(g, true); mcd_game_stop(); cJSON_Delete(a); close(game); puts("tunnelled game bridge passed"); return 0;
    }
    if (argc == 2 && !strcmp(argv[1], "reverse")) {
        int base = reserve_base(); char url[64]; snprintf(url, sizeof(url), "https://127.0.0.1:%d", base);
        strcpy(mcd_cfg.peers[0].url, url); mcd_cfg.peers[0].dial = true;
        assert(!mcd_game_host_member("guest-a", url, &hero_a, 1, &a));
        struct child c = spawn_mode(argv[0], a, base, "reverse"); assert(c.port > 0);
        unsigned char buf[1600]; struct sockaddr_in from;
        assert(command(c, 'S', 900, 'r').n == 900 && receive(game, buf, sizeof(buf), &from, 500) == 900 && buf[0] == 'r');
        check_admitted(ntohs(from.sin_port), "guest-a", "hero-a");
        assert(sendto(game, "back", 4, 0, (struct sockaddr *)&from, sizeof(from)) == 4);
        struct reply back = command(c, 'R', 500, 0); assert(back.n == 4 && !memcmp(back.data, "back", 4));
        reap(c, true); mcd_game_stop();
        /* Who does not know this session cannot make the guest answer. */
        cJSON *other = cJSON_Duplicate(a, true); cJSON_ReplaceItemInObject(other, "identity", cJSON_CreateString("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"));
        assert(!mcd_game_host_open(ntohs(native.sin_port), "session-one")); cJSON_Delete(a); a = NULL;
        assert(!mcd_game_host_member("guest-a", url, &hero_a, 1, &a));
        c = spawn_mode(argv[0], other, base, "reverse"); assert(c.port < 0); reap(c, false);
        mcd_game_stop(); cJSON_Delete(other); cJSON_Delete(a); close(game); puts("reverse game bridge passed"); return 0;
    }
    assert(!mcd_game_host_member("guest-a", url_a, &hero_a, 1, &a));
    /* Plain public UDP must never arrive at native gameplay. */
    struct sockaddr_in remote = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK), .sin_port = htons((uint16_t)cJSON_GetObjectItem(a, "port")->valueint) };
    if (argc != 2 || strcmp(argv[1], "wrong-source-flood")) {
        int plain = socket(AF_INET, SOCK_DGRAM, 0); assert(plain >= 0);
        if (argc == 2 && (!strcmp(argv[1], "stale-before-join") ||
            !strcmp(argv[1], "revoke-handshake") || !strcmp(argv[1], "stop-handshake"))) {
            unsigned char hello[1400]; size_t n = initial_hello(a, hello);
            assert(sendto(plain, hello, n, 0, (struct sockaddr *)&remote, sizeof(remote)) == (ssize_t)n);
        } else assert(sendto(plain, "plaintext", 9, 0, (struct sockaddr *)&remote, sizeof(remote)) == 9);
        close(plain);
    }
    unsigned char buf[1600]; struct sockaddr_in from, from_a, from_b;
    assert(receive(game, buf, sizeof(buf), &from, 80) < 0);
    if (argc == 2 && (!strcmp(argv[1], "abuse-spoof") || !strcmp(argv[1], "abuse-ban"))) {
        abuse_scenario(argv[0], game, &remote, a, url_b, &hero_b, !strcmp(argv[1], "abuse-ban"));
        mcd_game_stop(); cJSON_Delete(a); close(game);
        puts("DTLS source cooldown/proof/established-channel regression passed");
        return 0;
    }
    if (argc == 2 && (!strcmp(argv[1], "revoke-handshake") || !strcmp(argv[1], "stop-handshake"))) {
        int64_t before = mcd_deadline(0);
        if (!strcmp(argv[1], "revoke-handshake")) assert(!mcd_game_revoke("guest-a"));
        else {
            mcd_game_stop();
            assert(mcd_deadline(0) - before < 2100);
            assert(!mcd_game_host_open(ntohs(native.sin_port), "session-restarted"));
        }
        cJSON *replacement = NULL;
        assert(!mcd_game_host_member("guest-a", url_a, &hero_a, 1, &replacement));
        assert(strcmp(mcd_js(a, "identity"), mcd_js(replacement, "identity")));
        struct child legitimate = spawn(argv[0], replacement, 1, false);
        assert(legitimate.port > 0);
        assert(command(legitimate, 'S', 4, 'v').n == 4);
        assert(receive(game, buf, sizeof(buf), &from, 500) == 4 && buf[0] == 'v');
        reap(legitimate, true); mcd_game_stop(); cJSON_Delete(a); cJSON_Delete(replacement); close(game);
        puts("handshake invalidation regression passed"); return 0;
    }
    if (argc == 2 && (!strcmp(argv[1], "stale-before-join") || !strcmp(argv[1], "wrong-source-flood"))) {
        if (!strcmp(argv[1], "wrong-source-flood")) {
            int flood = wrong_source_socket();
            for (unsigned i = 0; i < 1000; ++i)
                assert(sendto(flood, "junk", 4, 0, (struct sockaddr *)&remote, sizeof(remote)) == 4);
            close(flood);
        }
        struct child legitimate = spawn(argv[0], a, 1, false);
        assert(legitimate.port > 0);
        assert(command(legitimate, 'S', 4, 'v').n == 4);
        assert(receive(game, buf, sizeof(buf), &from, 500) == 4 && buf[0] == 'v');
        reap(legitimate, true); mcd_game_stop(); cJSON_Delete(a); close(game);
        puts("pending join junk regression passed"); return 0;
    }
    cJSON *bad = cJSON_Duplicate(a, true); assert(bad);
    char wrong[65]; memset(wrong, '0', 64); wrong[64] = 0; cJSON_ReplaceItemInObject(bad, "psk", cJSON_CreateString(wrong));
    struct child wrong_guest = spawn(argv[0], bad, 1, false); assert(wrong_guest.port < 0); reap(wrong_guest, false); cJSON_Delete(bad);
    assert(receive(game, buf, sizeof(buf), &from, 30) < 0);
    struct child ca = spawn(argv[0], a, 1, false); assert(ca.port > 0);
    assert(!mcd_game_host_member("guest-b", url_b, &hero_b, 1, &b));
    struct child cb = spawn(argv[0], b, 2, false); assert(cb.port > 0);
    assert(command(ca, 'S', 5, 'a').n == 5);
    assert(receive(game, buf, sizeof(buf), &from_a, 500) == 5 && buf[0] == 'a');
    assert(command(cb, 'S', 7, 'b').n == 7);
    assert(receive(game, buf, sizeof(buf), &from_b, 500) == 7 && buf[0] == 'b');
    assert(from_a.sin_addr.s_addr == htonl(INADDR_LOOPBACK) && from_b.sin_addr.s_addr == htonl(INADDR_LOOPBACK));
    assert(from_a.sin_port != from_b.sin_port);
    check_admitted(ntohs(from_a.sin_port), "guest-a", "hero-a");
    check_admitted(ntohs(from_b.sin_port), "guest-b", "hero-b");
    assert(sendto(game, "reply-a", 7, 0, (struct sockaddr *)&from_a, sizeof(from_a)) == 7);
    assert(sendto(game, "reply-b", 7, 0, (struct sockaddr *)&from_b, sizeof(from_b)) == 7);
    struct reply ra = command(ca, 'R', 500, 0), rb = command(cb, 'R', 500, 0);
    assert(ra.n == 7 && !memcmp(ra.data, "reply-a", 7)); assert(rb.n == 7 && !memcmp(rb.data, "reply-b", 7));
    assert(command(ca, 'X', 5, 'x').n == 5); assert(receive(game, buf, sizeof(buf), &from, 60) < 0);
    assert(command(ca, 'S', 1600, 'x').n == 1600); assert(receive(game, buf, sizeof(buf), &from, 60) < 0);
    memset(buf, 'x', sizeof(buf)); assert(sendto(game, buf, sizeof(buf), 0, (struct sockaddr *)&from_a, sizeof(from_a)) == (ssize_t)sizeof(buf));
    assert(command(ca, 'R', 60, 0).n < 0);
    assert(!mcd_game_host_member("raw-oversize", url_raw, &hero_raw, 1, &raw));
    struct child cr = spawn(argv[0], raw, 3, true); assert(cr.port == 1); reap(cr, false);
    assert(receive(game, buf, sizeof(buf), &from, 60) < 0);
    cJSON *junk = NULL;
    assert(!mcd_game_host_member("raw-oversize", url_raw, &hero_raw, 1, &junk));
    struct child cj = spawn_mode(argv[0], junk, 3, "junk"); assert(cj.port == 1); reap(cj, false);
    assert(receive(game, buf, sizeof(buf), &from, 500) == 10 && !memcmp(buf, "after-junk", 10));
    cJSON *third = NULL;
    assert(!mcd_game_host_reconnect("raw-oversize", url_raw, "session-one", mcd_js(junk, "identity"), &hero_raw, 1, &third));
    struct pump pumps[3] = { { .child = ca }, { .child = cb }, {0} };
    pthread_t pump_threads[3];
    for (unsigned i = 0; i < 2; ++i) assert(!pthread_create(&pump_threads[i], NULL, pump_packets, &pumps[i]));
    struct child cc = spawn(argv[0], third, 3, false); assert(cc.port > 0);
    pumps[2].child = cc;
    assert(!pthread_create(&pump_threads[2], NULL, pump_packets, &pumps[2]));
    bool seen[3] = {false}; int64_t traffic_until = mcd_deadline(1200);
    while (!(seen[0] && seen[1] && seen[2]) && mcd_deadline(0) < traffic_until) {
        if (receive(game, buf, sizeof(buf), &from, 30) <= 0) continue;
        unsigned index = from.sin_port == from_a.sin_port ? 0 : from.sin_port == from_b.sin_port ? 1 : 2;
        seen[index] = true;
    }
    for (unsigned i = 0; i < 3; ++i) atomic_store(&pumps[i].stop, true);
    for (unsigned i = 0; i < 3; ++i) assert(!pthread_join(pump_threads[i], NULL));
    assert(seen[0] && seen[1] && seen[2]);
    discard_native(game);
    struct sockaddr_in from_c;
    bool third_packet = false; traffic_until = mcd_deadline(1200);
    while (!third_packet && mcd_deadline(0) < traffic_until) {
        assert(command(cc, 'S', 11, 'c').n == 11);
        third_packet = receive(game, buf, sizeof(buf), &from_c, 30) == 11 && buf[0] == 'c';
    }
    assert(third_packet);
    assert(from_c.sin_port != from_a.sin_port && from_c.sin_port != from_b.sin_port);
    check_admitted(ntohs(from_c.sin_port), "raw-oversize", "hero-raw");
    assert(sendto(game, "reply-c", 7, 0, (struct sockaddr *)&from_c, sizeof(from_c)) == 7);
    assert(command(cc, 'R', 500, 0).n == 7);
    /* Abrupt process loss cannot be detected by an idle UDP socket immediately.
     * Authenticated control explicitly rotates its generation and all keys. */
    assert(!kill(cc.pid, SIGKILL)); close(cc.fd);
    int killed; assert(waitpid(cc.pid, &killed, 0) == cc.pid && WIFSIGNALED(killed) && WTERMSIG(killed) == SIGKILL);
    cJSON *rotated = NULL, *retried = NULL;
    assert(mcd_game_host_reconnect("raw-oversize", url_raw, "stale-session", mcd_js(third, "identity"), &hero_raw, 1, &rotated) < 0);
    assert(!mcd_game_host_reconnect("raw-oversize", url_raw, "session-one", mcd_js(third, "identity"), &hero_raw, 1, &rotated));
    assert(strcmp(mcd_js(third, "identity"), mcd_js(rotated, "identity")) && strcmp(mcd_js(third, "psk"), mcd_js(rotated, "psk")));
    assert(!mcd_game_host_reconnect("raw-oversize", url_raw, "session-one", mcd_js(third, "identity"), &hero_raw, 1, &retried));
    assert(!strcmp(mcd_js(rotated, "identity"), mcd_js(retried, "identity")));
    cJSON_Delete(retried);
    cc = spawn(argv[0], rotated, 3, false); assert(cc.port > 0);
    assert(command(cc, 'S', 11, 'r').n == 11);
    assert(receive(game, buf, sizeof(buf), &from, 500) == 11 && buf[0] == 'r' && from.sin_port == from_c.sin_port);
    reap(cc, true); cJSON_Delete(junk); cJSON_Delete(third); cJSON_Delete(rotated);
    /* A different local sender remains blocked until the explicit generation
     * operation; a stale operation cannot clear its replacement sender pin. */
    assert(command(ca, 'P', 0, 0).n == 0);
    assert(command(ca, 'T', 0, 0).n < 0);
    bool repinned = false; int64_t repin_until = mcd_deadline(500);
    while (!repinned && mcd_deadline(0) < repin_until) {
        assert(command(ca, 'S', 9, 'n').n == 9);
        repinned = receive(game, buf, sizeof(buf), &from, 30) == 9 && buf[0] == 'n';
    }
    assert(repinned);
    assert(command(ca, 'X', 5, 'o').n == 5); assert(receive(game, buf, sizeof(buf), &from, 60) < 0);
    assert(!mcd_game_revoke("guest-a"));
    assert(command(ca, 'S', 5, 'r').n == 5); assert(receive(game, buf, sizeof(buf), &from, 80) < 0);
    assert(sendto(game, "revoked", 7, 0, (struct sockaddr *)&from_a, sizeof(from_a)) == 7);
    assert(command(ca, 'R', 80, 0).n < 0);
    pthread_mutex_lock(&admission_mu);
    for (size_t i = 0; i < admitted_count; ++i) assert(strcmp(admitted[i].primary_id, "guest-a"));
    pthread_mutex_unlock(&admission_mu);
    cJSON *fresh = NULL; assert(!mcd_game_host_member("guest-a", url_a, &hero_a, 1, &fresh));
    assert(strcmp(mcd_js(a, "identity"), mcd_js(fresh, "identity"))); assert(strcmp(mcd_js(a, "psk"), mcd_js(fresh, "psk")));
    mcd_game_stop_session("stale-session");
    assert(command(cb, 'S', 3, 'z').n == 3); assert(receive(game, buf, sizeof(buf), &from, 500) == 3 && buf[0] == 'z');
    /* Hardware admission failure must close ALL native delivery, even for an
     * already authenticated, unrelated console; successful publication restores
     * only the still-current mappings. */
    pthread_mutex_lock(&admission_mu); publication_failure = true; pthread_mutex_unlock(&admission_mu);
    cJSON *failed = NULL;
    assert(mcd_game_host_member("guest-a", url_a, &hero_a, 1, &failed) < 0 && !failed);
    assert(command(cb, 'S', 3, 'f').n == 3); assert(receive(game, buf, sizeof(buf), &from, 60) < 0);
    pthread_mutex_lock(&admission_mu); publication_failure = false; pthread_mutex_unlock(&admission_mu);
    int64_t recovery_deadline = mcd_deadline(1200);
    bool recovered = false;
    while (mcd_deadline(0) < recovery_deadline && !recovered) {
        assert(command(cb, 'S', 3, 'g').n == 3);
        recovered = receive(game, buf, sizeof(buf), &from, 40) == 3 && buf[0] == 'g';
    }
    assert(recovered);
    /* Map travel can replace the native GameMode. Unknown/unhooked coverage
     * pauses every peer and clears admission; recovery needs no member event. */
    atomic_store(&covered_native_port, 0);
    (void)poll(NULL, 0, 150);
    discard_native(game);
    assert(command(cb, 'S', 3, 'u').n == 3); assert(receive(game, buf, sizeof(buf), &from, 60) < 0);
    pthread_mutex_lock(&admission_mu); assert(!admitted_count); pthread_mutex_unlock(&admission_mu);
    atomic_store(&covered_native_port, ntohs(native.sin_port));
    recovered = false; recovery_deadline = mcd_deadline(500);
    while (!recovered && mcd_deadline(0) < recovery_deadline) {
        assert(command(cb, 'S', 3, 'w').n == 3);
        recovered = receive(game, buf, sizeof(buf), &from, 30) == 3 && buf[0] == 'w';
    }
    assert(recovered);
    /* Advance only the test's monotonic clock, not network/DTLS behavior, so the
     * real 120-second receive-idle rule is exercised without a slow test. */
    atomic_fetch_add(&clock_advance, 121000);
    cJSON *idle = NULL; int64_t idle_until = mcd_deadline(500);
    bool retired = false;
    while (!retired && mcd_deadline(0) < idle_until) {
        cJSON_Delete(idle); idle = NULL;
        assert(!mcd_game_host_member("guest-b", url_b, &hero_b, 1, &idle));
        retired = strcmp(mcd_js(idle, "identity"), mcd_js(b, "identity")) != 0;
        if (!retired) (void)poll(NULL, 0, 10);
    }
    assert(retired && strcmp(mcd_js(idle, "psk"), mcd_js(b, "psk"))); cJSON_Delete(idle);
    int64_t before = mcd_deadline(0); mcd_game_stop(); assert(mcd_deadline(0) - before < 2100);
    assert(command(cb, 'S', 3, 'z').n == 3); assert(receive(game, buf, sizeof(buf), &from, 60) < 0);
    reap(ca, true); reap(cb, true);
    /* Stop a genuinely in-flight guest open only after observing its ClientHello
     * on a real black-hole UDP endpoint. A stale open cannot resurrect a proxy. */
    struct sockaddr_in blackhole;
    int blackhole_fd = bound(&blackhole, 0);
    cJSON *cancel_descriptor = cJSON_Duplicate(b, true); assert(cancel_descriptor);
    cJSON_ReplaceItemInObject(cancel_descriptor, "port", cJSON_CreateNumber(ntohs(blackhole.sin_port)));
    struct child cancel = spawn_mode(argv[0], cancel_descriptor, 1, "cancel"); assert(cancel.port == 0);
    assert(receive(blackhole_fd, buf, sizeof(buf), &from, 500) > 25);
    before = mcd_deadline(0); assert(command(cancel, 'K', 0, 0).n < 0);
    assert(mcd_deadline(0) - before < 2100);
    reap(cancel, false); close(blackhole_fd); cJSON_Delete(cancel_descriptor);
    /* Session restart owns fresh credentials and all native/public fds close. */
    assert(!mcd_game_host_open(ntohs(native.sin_port), "session-two"));
    mcd_game_stop_session("session-two"); mcd_game_stop();
    cJSON_Delete(a); cJSON_Delete(b); cJSON_Delete(raw); cJSON_Delete(fresh); close(game);
    puts("game bridge checks passed"); return 0;
}
