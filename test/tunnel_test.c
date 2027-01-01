/* Both ends of a tunnel in one process, over a network that loses, repeats and delays. */
#include <signal.h>
#include <stdbool.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <sys/types.h>
static int loss; /* percent */
static ssize_t lossy_sendto(int fd, const void *p, size_t n, int flags, const struct sockaddr *to, socklen_t size)
{
    int dice = rand() % 100;
    if (dice < loss) return (ssize_t)n;
    if (dice > 97) (void)sendto(fd, p, n, flags, to, size);
    return sendto(fd, p, n, flags, to, size);
}
#define sendto lossy_sendto
#define MCD_TRACKER_TEST 1
#include "../src/tunnel.c"
#undef sendto
#include <assert.h>
#include <ifaddrs.h>

mcd_config mcd_cfg;
mcd_identity mcd_self;
static int adopted[64];
static atomic_int adopted_count;
static uint32_t adopted_from;
void mcd_http_adopt(int fd, uint32_t ipv4) { adopted_from = ipv4; adopted[adopted_count] = fd; ++adopted_count; }
int64_t mcd_deadline(unsigned ms) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (int64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000 + ms; }

static void *stun(void *arg)
{
    int fd = *(int *)arg;
    unsigned char in[1600];
    struct sockaddr_in who;
    for (;;) {
        socklen_t size = sizeof(who);
        ssize_t n = recvfrom(fd, in, sizeof(in), 0, (struct sockaddr *)&who, &size);
        if (n < 20) return NULL;
        message m; start(&m, 0x0101, in + 8); address(&m, 0x0020, &who);
        (void)sendto(fd, m.b, m.n, 0, (struct sockaddr *)&who, size);
    }
}
static void wait_until(atomic_int *value, int wanted)
{
    for (int i = 0; i < 1500 && *value != wanted; ++i) poll(NULL, 0, 10);
    assert(*value == wanted);
}
static void copy(int from, int to, size_t size)
{
    unsigned char *sent = malloc(size), *got = malloc(size);
    for (size_t i = 0; i < size; ++i) sent[i] = (unsigned char)rand();
    size_t out = 0, in = 0;
    for (int64_t end = mcd_deadline(20000); in < size && mcd_deadline(0) < end;) {
        struct pollfd p[2] = {{ .fd = out < size ? from : -1, .events = POLLOUT }, { .fd = to, .events = POLLIN }};
        poll(p, 2, 50);
        ssize_t n = out < size ? send(from, sent + out, size - out, 0) : 0;
        if (n > 0) out += (size_t)n;
        while (in < size && (n = recv(to, got + in, size - in, 0)) > 0) in += (size_t)n;
    }
    assert(in == size && !memcmp(sent, got, size));
    free(sent); free(got);
}
static bool closed(int fd)
{
    char c;
    for (int i = 0; i < 1000; ++i) { ssize_t n = recv(fd, &c, 1, 0); if (!n) return true; if (n > 0) return false; poll(NULL, 0, 10); }
    return false;
}

int main(void)
{
    signal(SIGPIPE, SIG_IGN); alarm(100); srand(7);
    struct ifaddrs *list, *i; struct sockaddr_in server = { .sin_family = AF_INET };
    assert(!getifaddrs(&list));
    for (i = list; i; i = i->ifa_next)
        if (i->ifa_addr && i->ifa_addr->sa_family == AF_INET && mcd_is_lan_ip(((struct sockaddr_in *)i->ifa_addr)->sin_addr) &&
            ntohl(((struct sockaddr_in *)i->ifa_addr)->sin_addr.s_addr) >> 24 != 127)
            server.sin_addr = ((struct sockaddr_in *)i->ifa_addr)->sin_addr;
    freeifaddrs(list);
    if (!server.sin_addr.s_addr) { puts("tunnel checks skipped: no network"); return 0; }
    int fd = socket(AF_INET, SOCK_DGRAM, 0); socklen_t size = sizeof(server);
    assert(!bind(fd, (struct sockaddr *)&server, sizeof(server)) && !getsockname(fd, (struct sockaddr *)&server, &size));
    char name[24]; show(&server, name); setenv("MCD_RELAY", name, 1);
    pthread_t thread; assert(!pthread_create(&thread, NULL, stun, &fd));
    /* Three game ports in a row, as the host has them. */
    int ports[3];
    for (mcd_cfg.port = 20000 + rand() % 20000;; ++mcd_cfg.port) {
        int ok = 0;
        for (; ok < 3; ++ok) {
            struct sockaddr_in a = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK), .sin_port = htons((uint16_t)(mcd_cfg.port + 1 + ok)) };
            ports[ok] = socket(AF_INET, SOCK_DGRAM, 0);
            if (bind(ports[ok], (struct sockaddr *)&a, sizeof(a))) { close(ports[ok]); break; }
        }
        if (ok == 3) break;
        while (ok--) close(ports[ok]);
    }
    assert(!mcd_tunnel_host("{}") && !mcd_tunnel_host("{\"s\":\"0011223344556677\",\"a\":\"240.0.0.1:5\"}") && !mcd_tunnel_host("nonsense"));
    loss = 15;
    char words[MCD_TUNNEL_WORDS];
    mcd_tunnel guest = mcd_tunnel_guest(), host; assert(mcd_tunnel_is(guest));
    for (int n = 0; mcd_tunnel_say(guest, words); ++n) { assert(n < 500); poll(NULL, 0, 10); }
    assert((host = mcd_tunnel_host(words)) && mcd_tunnel_connect(guest) < 0);
    for (int n = 0; mcd_tunnel_say(host, words); ++n) { assert(n < 500); poll(NULL, 0, 10); }
    mcd_tunnel_hear(guest, words);
    for (int n = 0; mcd_tunnel_ready(guest) != 1 || mcd_tunnel_ready(host) != 1; ++n) { assert(n < 1000); poll(NULL, 0, 10); }
    /* Streams in both directions at once, whole and in order in spite of the losses. */
    int a = mcd_tunnel_connect(guest), b = mcd_tunnel_connect(host); assert(a >= 0 && b >= 0);
    assert(send(a, "a", 1, 0) == 1); wait_until(&adopted_count, 1); assert(adopted_from == host);
    assert(send(b, "b", 1, 0) == 1); wait_until(&adopted_count, 2); assert(adopted_from == guest);
    char c; for (int n = 0; recv(adopted[0], &c, 1, 0) != 1; ++n) { assert(n < 500); poll(NULL, 0, 10); } assert(c == 'a');
    for (int n = 0; recv(adopted[1], &c, 1, 0) != 1; ++n) { assert(n < 500); poll(NULL, 0, 10); } assert(c == 'b');
    copy(a, adopted[0], 400000); copy(adopted[0], a, 100000); copy(b, adopted[1], 50000);
    /* The end of one direction leaves the other one open; then all is gone. */
    assert(!shutdown(a, SHUT_WR) && closed(adopted[0])); copy(adopted[0], a, 20000);
    close(adopted[0]); assert(closed(a)); close(a);
    close(b); assert(closed(adopted[1])); close(adopted[1]);
    for (int n = 0;; ++n) {
        int left = 0;
        for (size_t t = 0; t < TUNNELS; ++t) for (size_t s = 0; s < STREAMS; ++s) left += tunnels[t].streams[s].kcp != NULL;
        if (!left) break;
        assert(n < 300); poll(NULL, 0, 10);
    }
    /* More than it can hold is refused, not mixed up. */
    int many[STREAMS + 1], made = 0;
    for (; made <= STREAMS; ++made) if ((many[made] = mcd_tunnel_connect(guest)) < 0) break;
    assert(made == STREAMS); while (made--) close(many[made]);
    /* Game datagrams: to the port that the host named, and back to who sent them. */
    loss = 0;
    struct sockaddr_in to, from; unsigned char p[1400], q[1400];
    int game = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in any = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    assert(!bind(game, (struct sockaddr *)&any, sizeof(any)) && !mcd_tunnel_game(guest, 2, &to));
    memset(p, 'g', sizeof(p));
    struct pollfd wait = { .fd = ports[2], .events = POLLIN };
    assert(sendto(game, p, 1250, 0, (struct sockaddr *)&to, sizeof(to)) == 1250 && poll(&wait, 1, 1000) == 1);
    size = sizeof(from); assert(recvfrom(ports[2], q, sizeof(q), 0, (struct sockaddr *)&from, &size) == 1250 && !memcmp(p, q, 1250));
    assert(sendto(ports[2], "back", 4, 0, (struct sockaddr *)&from, size) == 4);
    wait.fd = game; assert(poll(&wait, 1, 1000) == 1 && recv(game, q, sizeof(q), 0) == 4 && !memcmp(q, "back", 4));
    /* A router that forgets us gives us another port: the other end follows. */
    tunnel *moved = find(guest); int fresh = udp(htonl(INADDR_ANY)); assert(fresh >= 0 && dup2(fresh, moved->net) >= 0 && !set_up(moved->net)); close(fresh); pthread_mutex_unlock(&moved->mu);
    bool back = false;
    for (int n = 0; n < 80 && !back; ++n) {
        (void)sendto(game, p, 30, 0, (struct sockaddr *)&to, sizeof(to)); wait.fd = ports[2];
        while (poll(&wait, 1, 100) == 1) {
            size = sizeof(from); recvfrom(ports[2], q, sizeof(q), 0, (struct sockaddr *)&from, &size);
            (void)sendto(ports[2], "again", 5, 0, (struct sockaddr *)&from, size);
        }
        wait.fd = game; while (poll(&wait, 1, 30) == 1) if (recv(game, q, sizeof(q), 0) == 5) back = true;
    }
    assert(back);
    /* Somebody who does not know the session is not heard. */
    struct sockaddr_in near = {0}; tunnel *t = find(guest); size = sizeof(near); getsockname(t->net, (struct sockaddr *)&near, &size); pthread_mutex_unlock(&t->mu);
    near.sin_addr.s_addr = htonl(INADDR_LOOPBACK); memset(p, 0, HEADER); p[0] = MARK; p[1] = TO_CLIENT; p[HEADER] = 0;
    (void)sendto(game, p, 40, 0, (struct sockaddr *)&near, sizeof(near)); assert(poll(&wait, 1, 200) == 0);
    mcd_tunnel_close(guest); for (int n = 0; mcd_tunnel_ready(guest) >= 0; ++n) { assert(n < 200); poll(NULL, 0, 10); }
    assert(mcd_tunnel_connect(guest) < 0);
    mcd_tunnel_stop(); assert(mcd_tunnel_ready(host) < 0);
    puts("tunnel checks passed"); return 0;
}
