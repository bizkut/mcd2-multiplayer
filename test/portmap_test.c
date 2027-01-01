/* The port mapping thread against a simulated router. */
#include "portmap.h"
#include "transport.h"

#include <arpa/inet.h>
#include <assert.h>
#include <poll.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <fcntl.h>
#include <stdlib.h>
#include <unistd.h>

uint16_t test_port, test_ssdp_port;
mcd_config mcd_cfg = {.port = 8092, .port_map = "127.0.0.1"};
static atomic_bool online, refuse, other_port, silent;
static atomic_int open_ports, requests, advance;

bool mcd_is_lan_ip(struct in_addr ip) { (void)ip; return true; }
int mcd_socket_init(int fd) { return fcntl(fd, F_SETFL, fcntl(fd, F_GETFL, 0) | O_NONBLOCK); }
bool mcd_party_online(void) { return online; }
void mcd_log(const char *level, const char *format, ...) { (void)level; (void)format; }
int mcd_thread(pthread_t *thread, void *(*run)(void *), void *arg) { return pthread_create(thread, NULL, run, arg); }
int64_t mcd_deadline(unsigned milliseconds)
{
    struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000 + milliseconds + advance;
}

static void *router(void *arg)
{
    int fd = *(int *)arg;
    bool mapped[4] = {false};
    for (;;) {
        unsigned char in[64], out[16] = {0}; struct sockaddr_in from; socklen_t size = sizeof(from);
        ssize_t n = recvfrom(fd, in, sizeof(in), 0, (struct sockaddr *)&from, &size);
        assert(n == 12 && !in[0]);
        ++requests;
        if (silent) continue;
        int index = (in[4] << 8 | in[5]) - 8092; bool life = in[8] | in[9] | in[10] | in[11];
        assert(index >= 0 && index < 4 && in[1] == (index ? 1 : 2));
        assert(!life || (in[11] == MCD_PORTMAP_LIFE && !memcmp(in + 4, in + 6, 2)));
        out[1] = 128 + in[1]; memcpy(out + 8, in + 4, 2); memcpy(out + 10, in + 6, 2); memcpy(out + 12, in + 8, 4);
        /* An answer to something else must not count. */
        unsigned char stale[16]; memcpy(stale, out, 16); stale[9] ^= 0x40;
        sendto(fd, stale, 16, 0, (struct sockaddr *)&from, size);
        if (life && refuse && index == 2) out[3] = 2;
        else if (life && other_port && index == 3) out[11] ^= 1;
        else mapped[index] = life;
        int count = 0; for (int i = 0; i < 4; ++i) count += mapped[i];
        open_ports = count;
        sendto(fd, out, 16, 0, (struct sockaddr *)&from, size);
    }
    return NULL;
}
/* A router that knows only UPnP. */
static atomic_bool foreign, permanent, upnp_refuse;
static atomic_int upnp_ports, leases, permanents;
static uint16_t page_port;
static void *upnp_search(void *arg)
{
    int fd = *(int *)arg;
    for (;;) {
        char in[1024], out[400]; struct sockaddr_in from; socklen_t size = sizeof(from);
        ssize_t n = recvfrom(fd, in, sizeof(in) - 1, 0, (struct sockaddr *)&from, &size);
        assert(n > 0); in[n] = 0; assert(!strncmp(in, "M-SEARCH * HTTP/1.1\r\n", 21) && strstr(in, "\r\n\r\n"));
        n = snprintf(out, sizeof(out), "HTTP/1.1 200 OK\r\nST: x\r\nLocation: http://%s:%u/a/root.xml\r\n\r\n", foreign ? "127.0.0.2" : "127.0.0.1", page_port);
        sendto(fd, out, (size_t)n, 0, (struct sockaddr *)&from, size);
    }
    return NULL;
}
static void *upnp_pages(void *arg)
{
    int listener = *(int *)arg;
    bool mapped[4] = {false};
    for (;;) {
        int fd = accept(listener, NULL, NULL); char in[4096], out[2048], body[1024] = ""; size_t used = 0; int status = 200;
        for (;;) {
            ssize_t n = recv(fd, in + used, sizeof(in) - 1 - used, 0); assert(n > 0); used += (size_t)n; in[used] = 0;
            char *end = strstr(in, "\r\n\r\n"), *size = strstr(in, "Content-Length: ");
            if (end && (!size || strlen(end + 4) >= strtoul(size + 16, NULL, 10))) break;
        }
        if (!strncmp(in, "GET /a/root.xml ", 16))
            strcpy(body, "<?xml version=\"1.0\"?><root><service><serviceType>urn:schemas-upnp-org:service:Layer3Forwarding:1</serviceType>"
                   "<controlURL>/wrong</controlURL></service><service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>"
                   "<controlURL>/ctl/IPConn</controlURL></service></root>");
        else {
            assert(!strncmp(in, "POST /ctl/IPConn ", 17));
            bool add = strstr(in, "SOAPAction: \"urn:schemas-upnp-org:service:WANIPConnection:1#AddPortMapping\"") != NULL;
            assert(add || strstr(in, "#DeletePortMapping\""));
            char *port = strstr(in, "<NewExternalPort>"); assert(port);
            int index = atoi(port + 17) - 8092; assert(index >= 0 && index < 4);
            assert(strstr(in, index ? "<NewProtocol>UDP<" : "<NewProtocol>TCP<"));
            if (add) {
                assert(strstr(in, "<NewInternalClient>127.0.0.1<"));
                bool lease = strstr(in, "<NewLeaseDuration>120<");
                assert(lease || strstr(in, "<NewLeaseDuration>0<"));
                if (permanent && lease) { status = 500; strcpy(body, "<s:Envelope><errorCode>725</errorCode></s:Envelope>"); }
                else if (upnp_refuse && index == 3) { status = 500; strcpy(body, "<s:Envelope><errorCode>718</errorCode></s:Envelope>"); }
                else { mapped[index] = true; if (lease) ++leases; else ++permanents; }
            } else mapped[index] = false;
            if (status == 200) strcpy(body, "<s:Envelope><s:Body/></s:Envelope>");
            int count = 0; for (int i = 0; i < 4; ++i) count += mapped[i];
            upnp_ports = count;
        }
        int n = snprintf(out, sizeof(out), "HTTP/1.1 %d X\r\nContent-Length: %zu\r\n\r\n%s", status, strlen(body), body);
        send(fd, out, (size_t)n, 0); poll(NULL, 0, 5); close(fd);
    }
    return NULL;
}
static void expect_upnp(int ports)
{
    for (int i = 0; i < 800 && upnp_ports != ports; ++i) poll(NULL, 0, 10);
    assert(upnp_ports == ports);
}
static void expect(int ports)
{
    for (int i = 0; i < 400 && open_ports != ports; ++i) poll(NULL, 0, 10);
    assert(open_ports == ports);
}

int main(void)
{
    int fd = socket(AF_INET, SOCK_DGRAM, 0); pthread_t thread;
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)}; socklen_t size = sizeof(a);
    assert(!bind(fd, (struct sockaddr *)&a, size) && !getsockname(fd, (struct sockaddr *)&a, &size));
    test_port = ntohs(a.sin_port);
    assert(!pthread_create(&thread, NULL, router, &fd));

    assert(!mcd_portmap_start()); poll(NULL, 0, 500); assert(!requests); /* nobody is playing */
    online = true; expect(4);
    int before = requests; poll(NULL, 0, 400); assert(requests == before);
    advance += MCD_PORTMAP_LIFE * 500 + 1; poll(NULL, 0, 600); assert(requests == before + 4 && open_ports == 4); /* renewed in time */
    online = false; expect(0);

    /* A refused or moved port leaves nothing half open. */
    refuse = true; before = requests; online = true;
    for (int i = 0; i < 400 && requests < before + 8; ++i) poll(NULL, 0, 10);
    poll(NULL, 0, 100); assert(requests == before + 8 && !open_ports);
    refuse = false; other_port = true; advance += 30001; poll(NULL, 0, 1000); assert(!open_ports);
    other_port = false; advance += 30001; expect(4);
    mcd_portmap_stop(); assert(!open_ports); /* stopping closes them */

    online = true; assert(!mcd_portmap_start()); expect(4);
    silent = true; int64_t start = mcd_deadline(0); mcd_portmap_stop(); assert(mcd_deadline(0) - start < 9000);
    /* No NAT-PMP answer: UPnP does it, with a lease if the router can. */
    struct sockaddr_in s = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)}, w = s;
    int ssdp = socket(AF_INET, SOCK_DGRAM, 0), web = socket(AF_INET, SOCK_STREAM, 0);
    assert(!bind(ssdp, (struct sockaddr *)&s, size) && !getsockname(ssdp, (struct sockaddr *)&s, &size));
    assert(!bind(web, (struct sockaddr *)&w, size) && !listen(web, 8) && !getsockname(web, (struct sockaddr *)&w, &size));
    test_ssdp_port = ntohs(s.sin_port); page_port = ntohs(w.sin_port);
    pthread_t searcher, pages;
    assert(!pthread_create(&searcher, NULL, upnp_search, &ssdp) && !pthread_create(&pages, NULL, upnp_pages, &web));
    assert(!mcd_portmap_start()); assert(!mcd_portmap_settled()); expect_upnp(4); assert(leases == 4 && !permanents);
    advance += MCD_PORTMAP_LIFE * 500 + 1; for (int i = 0; i < 300 && leases < 8; ++i) poll(NULL, 0, 10);
    assert(leases == 8 && mcd_portmap_settled());
    mcd_portmap_stop(); assert(!upnp_ports);
    permanent = true; assert(!mcd_portmap_start()); expect_upnp(4); assert(permanents == 4);
    mcd_portmap_stop(); assert(!upnp_ports); permanent = false; /* permanent ones are removed too */
    upnp_refuse = true; assert(!mcd_portmap_start()); for (int i = 0; i < 800 && !mcd_portmap_settled(); ++i) poll(NULL, 0, 10);
    assert(mcd_portmap_settled() && !upnp_ports); mcd_portmap_stop(); upnp_refuse = false;
    leases = 0; foreign = true; assert(!mcd_portmap_start()); for (int i = 0; i < 800 && !mcd_portmap_settled(); ++i) poll(NULL, 0, 10);
    assert(mcd_portmap_settled() && !leases); mcd_portmap_stop(); /* an answer may not send us to another address */
    mcd_cfg.port_map[0] = 0; silent = false; before = requests; assert(!mcd_portmap_start()); poll(NULL, 0, 400); assert(requests == before);
    puts("PASS: ports open while playing, renew, close, and never stay half open");
    return 0;
}
