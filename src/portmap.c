#include "portmap.h"
#include "transport.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <unistd.h>
#ifndef __linux__
#include <sys/sysctl.h>
#include <net/if.h>
#include <net/route.h>
#endif

#ifdef MCD_PORTMAP_PORT
extern uint16_t MCD_PORTMAP_PORT, test_ssdp_port; /* test */
#define SSDP_PORT test_ssdp_port
#else
#define MCD_PORTMAP_PORT 5351
#define SSDP_PORT 1900
#endif
#define PORTS 4
#define UDP 1u
#define TCP 2u
#define PAGE_MAX 65536

enum { NAT_PMP, UPNP };
static pthread_t thread;
static atomic_bool running, stop, settled;
/* UPnP service of the router, found again for every new attempt. */
static struct { char path[256], service[96]; uint16_t port; } upnp;

static void put(unsigned char *p, uint32_t v, unsigned bytes)
{
    while (bytes--) { p[bytes] = (unsigned char)v; v >>= 8; }
}

static bool find_router(struct in_addr *out)
{
    if (strcmp(mcd_cfg.port_map, "auto")) return inet_pton(AF_INET, mcd_cfg.port_map, out) == 1;
#ifndef __linux__
    int mib[6] = {CTL_NET, PF_ROUTE, 0, AF_INET, NET_RT_FLAGS, RTF_GATEWAY};
    size_t size = 0;
    if (sysctl(mib, 6, NULL, &size, NULL, 0) || !size) return false;
    size += 1024; /* the table may grow in between */
    char *table = malloc(size);
    bool found = false;
    if (table && !sysctl(mib, 6, table, &size, NULL, 0)) {
        for (char *p = table; !found && p + sizeof(struct rt_msghdr) <= table + size;) {
            struct rt_msghdr head;
            memcpy(&head, p, sizeof(head));
            if (head.rtm_msglen < sizeof(head) || p + head.rtm_msglen > table + size) break;
            /* Destination, then gateway; each starts with its length, padded to a long. */
            unsigned char *to = (unsigned char *)p + sizeof(head), *end = (unsigned char *)p + head.rtm_msglen;
            size_t skip = *to ? (*to + sizeof(long) - 1) & ~(sizeof(long) - 1) : sizeof(long);
            struct sockaddr_in route = {0}, gateway = {0};
            if (to + skip + sizeof(gateway) <= end) {
                memcpy(&route, to, *to < sizeof(route) ? *to : sizeof(route));
                memcpy(&gateway, to + skip, sizeof(gateway));
                if (!route.sin_addr.s_addr && gateway.sin_family == AF_INET && mcd_is_lan_ip(gateway.sin_addr)) {
                    *out = gateway.sin_addr;
                    found = true;
                }
            }
            p += head.rtm_msglen;
        }
    }
    free(table);
    return found;
#else
    return false;
#endif
}

/* NAT-PMP. 0 when the router did it. Lifetime 0 removes the mapping. */
static int request(int fd, unsigned protocol, uint16_t port, uint32_t lifetime)
{
    unsigned char out[12] = {0, (unsigned char)protocol}, in[64];
    put(out + 4, port, 2);
    put(out + 6, lifetime ? port : 0, 2);
    put(out + 8, lifetime, 4);
    for (int wait = 250; wait <= 1000; wait *= 2) {
        if (send(fd, out, sizeof(out), 0) != (ssize_t)sizeof(out)) return -1;
        int64_t deadline = mcd_deadline((unsigned)wait);
        for (;;) {
            int64_t left = deadline - mcd_deadline(0);
            struct pollfd p = { .fd = fd, .events = POLLIN };
            if (left <= 0 || poll(&p, 1, (int)left) != 1) break;
            ssize_t n = recv(fd, in, sizeof(in), 0);
            if (n < 0) return -1;
            /* The socket is connected, so this is the router; skip older answers. */
            if (n < 16 || in[0] || in[1] != 128 + protocol || memcmp(in + 8, out + 4, 2)) continue;
            if (in[2] || in[3]) { errno = EACCES; return -1; }
            if (lifetime && memcmp(in + 10, out + 4, 2)) { errno = EADDRINUSE; return -1; }
            return 0;
        }
    }
    errno = ETIMEDOUT;
    return -1;
}

/* One HTTP exchange with the router; body (and local address) of a 200 reply.
 * Returns the status, or -1. page holds PAGE_MAX bytes. */
static int exchange(struct in_addr router, uint16_t port, const char *text, char *page, struct in_addr *local)
{
    struct sockaddr_in to = { .sin_family = AF_INET, .sin_port = htons(port), .sin_addr = router };
    int fd = socket(AF_INET, SOCK_STREAM, 0), status = -1;
    size_t used = 0, sent = 0, size = strlen(text);
    int64_t deadline = mcd_deadline(3000);
    if (fd < 0) return -1;
    if (mcd_socket_init(fd) || (connect(fd, (struct sockaddr *)&to, sizeof(to)) && errno != EINPROGRESS)) goto done;
    for (;;) {
        int64_t left = deadline - mcd_deadline(0);
        struct pollfd p = { .fd = fd, .events = sent < size ? POLLOUT : POLLIN };
        if (left <= 0) { errno = ETIMEDOUT; goto done; }
        if (poll(&p, 1, (int)left) != 1) continue;
        if (sent < size) {
            ssize_t n = send(fd, text + sent, size - sent, 0);
            if (n < 0 && errno != EAGAIN && errno != EINTR) goto done;
            if (n > 0) sent += (size_t)n;
            continue;
        }
        ssize_t n = recv(fd, page + used, PAGE_MAX - 1 - used, 0);
        if (n < 0 && (errno == EAGAIN || errno == EINTR)) continue;
        if (n < 0) goto done;
        used += (size_t)n;
        page[used] = 0;
        /* Some routers keep the connection open; stop at the end of the document. */
        if (!n || used == PAGE_MAX - 1 || strcasestr(page, "</root>") || strcasestr(page, "Envelope>\r\n") ||
            (used > 11 && !strcasecmp(page + used - 11, ":Envelope>\n")) ||
            (used > 10 && !strcasecmp(page + used - 10, ":Envelope>"))) break;
    }
    if (sscanf(page, "HTTP/1.%*d %3d", &status) != 1) { status = -1; errno = EPROTO; }
    socklen_t length = sizeof(to);
    if (local && !getsockname(fd, (struct sockaddr *)&to, &length)) *local = to.sin_addr;
done:;
    int error = errno;
    close(fd);
    errno = error;
    return status;
}

/* "http://ROUTER:PORT/path": nobody else may send us somewhere. */
static bool router_url(const char *url, struct in_addr router, uint16_t *port, char *path, size_t cap)
{
    char ip[INET_ADDRSTRLEN], name[INET_ADDRSTRLEN];
    unsigned number = 80;
    if (strncasecmp(url, "http://", 7) || !inet_ntop(AF_INET, &router, ip, sizeof(ip))) return false;
    size_t n = strcspn(url += 7, ":/\r\n");
    if (n >= sizeof(name)) return false;
    memcpy(name, url, n); name[n] = 0;
    url += n;
    if (*url == ':') { if (sscanf(url + 1, "%5u", &number) != 1 || !number || number > 65535) return false; url += strcspn(url, "/\r\n"); }
    n = strcspn(url, " <\r\n");
    if (strcmp(name, ip) || *url != '/' || n >= cap) return false;
    memcpy(path, url, n); path[n] = 0;
    *port = (uint16_t)number;
    return true;
}

static bool find_upnp(struct in_addr router, char *page)
{
    static const char search[] = "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\n"
        "ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n";
    static const char *const names[] = { "urn:schemas-upnp-org:service:WANIPConnection:", "urn:schemas-upnp-org:service:WANPPPConnection:" };
    char path[256] = "", ip[INET_ADDRSTRLEN], text[512];
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return false;
    struct sockaddr_in to = { .sin_family = AF_INET, .sin_port = htons(SSDP_PORT), .sin_addr = router };
    for (int attempt = 0; attempt < 2 && !path[0]; ++attempt) {
        bool asked = sendto(fd, search, sizeof(search) - 1, 0, (struct sockaddr *)&to, sizeof(to)) > 0;
#ifndef MCD_PORTMAP_TEST
        struct sockaddr_in everybody = to;
        inet_pton(AF_INET, "239.255.255.250", &everybody.sin_addr);
        if (sendto(fd, search, sizeof(search) - 1, 0, (struct sockaddr *)&everybody, sizeof(everybody)) > 0) asked = true;
#endif
        if (!asked) break;
        for (int64_t deadline = mcd_deadline(1500); !path[0];) {
            int64_t left = deadline - mcd_deadline(0);
            struct pollfd p = { .fd = fd, .events = POLLIN };
            if (left <= 0 || poll(&p, 1, (int)left) != 1) break;
            struct sockaddr_in from; socklen_t size = sizeof(from);
            ssize_t n = recvfrom(fd, page, PAGE_MAX - 1, 0, (struct sockaddr *)&from, &size);
            if (n <= 0 || from.sin_addr.s_addr != router.s_addr) continue;
            page[n] = 0;
            char *location = strcasestr(page, "\r\nLOCATION:");
            if (!location) continue;
            location += 11;
            while (*location == ' ') ++location;
            if (!router_url(location, router, &upnp.port, path, sizeof(path))) path[0] = 0;
        }
    }
    close(fd);
    inet_ntop(AF_INET, &router, ip, sizeof(ip));
    if (!path[0]) { errno = ENOENT; return false; }
    snprintf(text, sizeof(text), "GET %s HTTP/1.1\r\nHost: %s:%u\r\nConnection: close\r\n\r\n", path, ip, upnp.port);
    if (exchange(router, upnp.port, text, page, NULL) != 200) return false;
    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); ++i) {
        char *service = strstr(page, names[i]), *end = service ? strstr(service, "</service>") : NULL;
        char *control = end ? strstr(service, "<controlURL>") : NULL;
        size_t n = service ? strcspn(service, "<") : 0;
        if (!control || control > end || n >= sizeof(upnp.service)) continue;
        memcpy(upnp.service, service, n); upnp.service[n] = 0;
        control += 12;
        if (router_url(control, router, &upnp.port, upnp.path, sizeof(upnp.path))) return true;
        n = strcspn(control, "< \r\n");
        if (!n || n + 2 > sizeof(upnp.path) || strstr(control, "://") == control + 4) continue;
        snprintf(upnp.path, sizeof(upnp.path), "%s%.*s", *control == '/' ? "" : "/", (int)n, control);
        return true;
    }
    errno = ENOENT;
    return false;
}

static int upnp_request(struct in_addr router, unsigned protocol, uint16_t port, uint32_t lifetime, char *page)
{
    static _Thread_local struct in_addr local;
    char ip[INET_ADDRSTRLEN], own[INET_ADDRSTRLEN], body[1200], text[2200];
    const char *action = lifetime ? "AddPortMapping" : "DeletePortMapping";
    inet_ntop(AF_INET, &router, ip, sizeof(ip));
    if (lifetime) { /* our address as the router sees it */
        struct sockaddr_in to = { .sin_family = AF_INET, .sin_port = htons(upnp.port), .sin_addr = router };
        socklen_t size = sizeof(to);
        int fd = socket(AF_INET, SOCK_DGRAM, 0);
        if (fd >= 0 && !connect(fd, (struct sockaddr *)&to, sizeof(to)) && !getsockname(fd, (struct sockaddr *)&to, &size)) local = to.sin_addr;
        if (fd >= 0) close(fd);
    }
    inet_ntop(AF_INET, &local, own, sizeof(own));
    for (int attempt = 0; attempt < 2; ++attempt) {
        char more[400] = "";
        if (lifetime) snprintf(more, sizeof(more), "<NewInternalPort>%u</NewInternalPort><NewInternalClient>%s</NewInternalClient>"
                               "<NewEnabled>1</NewEnabled><NewPortMappingDescription>mcd2</NewPortMappingDescription>"
                               "<NewLeaseDuration>%u</NewLeaseDuration>", port, own, attempt ? 0 : lifetime);
        int n = snprintf(body, sizeof(body), "<?xml version=\"1.0\"?><s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" "
                         "s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\"><s:Body><u:%s xmlns:u=\"%s\"><NewRemoteHost></NewRemoteHost>"
                         "<NewExternalPort>%u</NewExternalPort><NewProtocol>%s</NewProtocol>%s</u:%s></s:Body></s:Envelope>",
                         action, upnp.service, port, protocol == UDP ? "UDP" : "TCP", more, action);
        if (n < 0 || (size_t)n >= sizeof(body)) return -1;
        n = snprintf(text, sizeof(text), "POST %s HTTP/1.1\r\nHost: %s:%u\r\nContent-Type: text/xml; charset=\"utf-8\"\r\n"
                     "SOAPAction: \"%s#%s\"\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", upnp.path, ip, upnp.port, upnp.service, action, n, body);
        if (n < 0 || (size_t)n >= sizeof(text)) return -1;
        int status = exchange(router, upnp.port, text, page, NULL);
        if (status == 200) return 0;
        if (status < 0) return -1;
        errno = EACCES;
        if (!lifetime || !strstr(page, "<errorCode>725<")) return -1; /* 725: only permanent mappings */
    }
    return -1;
}

static int each(int method, int fd, struct in_addr router, uint32_t lifetime, char *page)
{
    int failed = 0;
    for (int i = 0; i < PORTS; ++i) {
        uint16_t port = (uint16_t)(mcd_cfg.port + i);
        unsigned protocol = i ? UDP : TCP;
        if (!(method == UPNP ? upnp_request(router, protocol, port, lifetime, page) : request(fd, protocol, port, lifetime))) continue;
        if (!failed) failed = errno ? errno : EIO;
        if (failed == ETIMEDOUT || failed == ECONNREFUSED) break; /* nobody there */
    }
    errno = failed;
    return failed ? -1 : 0;
}

static void *work(void *unused)
{
    (void)unused;
    struct in_addr router = {0};
    bool open = false, reported = false;
    int64_t renew = 0;
    int fd = -1, method = NAT_PMP;
    char *page = malloc(PAGE_MAX);
    while (page && (!stop || open)) {
        bool wanted = !stop && mcd_party_online();
        if (wanted ? mcd_deadline(0) < renew : !open) { poll(NULL, 0, 200); continue; }
        int result = -1;
        errno = EHOSTUNREACH;
        if (open) {
            result = each(method, fd, router, wanted ? MCD_PORTMAP_LIFE : 0, page);
            if (result && wanted) (void)each(method, fd, router, 0, page);
        } else if (find_router(&router)) {
            struct sockaddr_in to = { .sin_family = AF_INET, .sin_port = htons(MCD_PORTMAP_PORT), .sin_addr = router };
            if (fd >= 0) close(fd);
            fd = socket(AF_INET, SOCK_DGRAM, 0);
            method = NAT_PMP;
            if (fd >= 0 && !connect(fd, (struct sockaddr *)&to, sizeof(to))) result = each(method, fd, router, MCD_PORTMAP_LIFE, page);
            if (result && errno != ETIMEDOUT && errno != ECONNREFUSED) (void)each(method, fd, router, 0, page); /* all or nothing */
            if (result && !stop && find_upnp(router, page)) {
                method = UPNP;
                result = each(method, fd, router, MCD_PORTMAP_LIFE, page);
                if (result) { int error = errno; (void)each(method, fd, router, 0, page); errno = error; }
            }
        }
        int error = errno;
        if (wanted && result) {
            if (!reported) mcd_log("portmap", "router did not open the ports errno=%d", error);
            reported = settled = true;
            open = false;
            renew = mcd_deadline(30000);
        } else if (wanted) {
            if (!open) mcd_log("portmap", "router opened TCP %d and UDP %d-%d by %s", mcd_cfg.port, mcd_cfg.port + 1, mcd_cfg.port + 3,
                               method == UPNP ? "UPnP" : "NAT-PMP");
            open = settled = true; reported = false;
            renew = mcd_deadline(MCD_PORTMAP_LIFE * 500u);
        } else {
            mcd_log("portmap", result ? "router did not answer; the ports close by themselves" : "router closed the ports");
            open = settled = false;
            renew = 0;
        }
    }
    free(page);
    if (fd >= 0) close(fd);
    return NULL;
}

int mcd_portmap_start(void)
{
    if (!mcd_cfg.port_map[0] || mcd_cfg.offline || running) return 0;
    stop = settled = false;
    if (pthread_create(&thread, NULL, work, NULL)) return -1;
    running = true;
    return 0;
}

void mcd_portmap_stop(void)
{
    if (!running) return;
    stop = true;
    pthread_join(thread, NULL);
    running = false;
}

bool mcd_portmap_settled(void)
{
    return !running || settled;
}
