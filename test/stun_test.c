/* Offline by default. "live HOST" asks a real server from one socket. */
#include "stun.h"
#include "os_random.h"

#include <arpa/inet.h>
#include <assert.h>
#include <netdb.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

/* RFC 5769 section 2.2: 192.0.2.1:32853 with a valid fingerprint. */
static const unsigned char sample[] = {
    0x01,0x01,0x00,0x3c,0x21,0x12,0xa4,0x42,0xb7,0xe7,0xa7,0x01,0xbc,0x34,0xd6,0x86,0xfa,0x87,0xdf,0xae,
    0x80,0x22,0x00,0x0b,0x74,0x65,0x73,0x74,0x20,0x76,0x65,0x63,0x74,0x6f,0x72,0x20,
    0x00,0x20,0x00,0x08,0x00,0x01,0xa1,0x47,0xe1,0x12,0xa6,0x43,
    0x00,0x08,0x00,0x14,0x2b,0x91,0xf5,0x99,0xfd,0x9e,0x90,0xc3,0x8c,0x74,0x89,0xf9,0x2a,0xf9,0xba,0x53,
    0xf0,0x6b,0xe7,0xd7,0x80,0x28,0x00,0x04,0xc0,0x7d,0x4c,0x96};

static int parse(const unsigned char *data, size_t size, struct sockaddr_in *out)
{
    /* An exact allocation makes the address sanitizer catch any overread. */
    unsigned char *copy = malloc(size ? size : 1);
    assert(copy);
    memcpy(copy, data, size);
    int result = mcd_stun_response(copy, size, sample + 8, out);
    free(copy);
    return result;
}

static size_t reply(unsigned char *out, uint16_t type, unsigned family, const unsigned char value[6])
{
    memcpy(out, sample, 20);
    out[2] = 0; out[3] = 12;
    const unsigned char head[] = {(unsigned char)(type >> 8), (unsigned char)type, 0, 8, 0, (unsigned char)family};
    memcpy(out + 20, head, 6);
    memcpy(out + 26, value, 6);
    return 32;
}

static void offline(void)
{
    struct sockaddr_in a;
    unsigned char b[sizeof(sample)], request[20];
    assert(!parse(sample, sizeof(sample), &a) && ntohs(a.sin_port) == 32853 && ntohl(a.sin_addr.s_addr) == 0xc0000201);

    mcd_stun_request(request, sample + 8);
    assert(mcd_stun_is_message(request, 20) && parse(request, 20, &a)); /* a reflected request is no answer */
    const unsigned char dtls[20] = {22, 0xfe, 0xfd};
    assert(!mcd_stun_is_message(dtls, sizeof(dtls)));

    for (size_t n = 0; n < sizeof(sample); ++n) assert(parse(sample, n, &a));
    /* One changed bit is refused or, if it only hides the fingerprint, harmless: never a wrong address. */
    for (size_t i = 0; i < sizeof(sample); ++i)
        for (int bit = 0; bit < 8; ++bit) {
            memcpy(b, sample, sizeof(b)); b[i] ^= (unsigned char)(1 << bit);
            if (!parse(b, sizeof(b), &a))
                assert(ntohs(a.sin_port) == 32853 && ntohl(a.sin_addr.s_addr) == 0xc0000201);
        }

    const unsigned char plain[6] = {0x1f, 0x90, 198, 51, 100, 7};
    unsigned char m[32];
    assert(!parse(m, reply(m, 1, 1, plain), &a) && ntohs(a.sin_port) == 8080 && ntohl(a.sin_addr.s_addr) == 0xc6336407);
    assert(parse(m, reply(m, 1, 2, plain), &a)); /* IPv6 family */
    m[3] = 8; assert(parse(m, 28, &a));          /* attribute longer than the message */
    const unsigned char bad[][6] = {{0,0,198,51,100,7}, {1,1,0,0,0,0}, {1,1,127,0,0,1}, {1,1,224,0,0,1}, {1,1,255,255,255,255}};
    for (size_t i = 0; i < sizeof(bad) / sizeof(*bad); ++i) assert(parse(m, reply(m, 1, 1, bad[i]), &a));
    puts("PASS: STUN standard sample, truncation, corruption, foreign packets and unusable addresses");
}

static int live(const char *host)
{
    struct addrinfo hints = {.ai_family = AF_INET, .ai_socktype = SOCK_DGRAM}, *list;
    if (getaddrinfo(host, "3478", &hints, &list)) return 1;
    int fd = socket(AF_INET, SOCK_DGRAM, 0), answers = 0;
    struct sockaddr_in first = {0};
    for (struct addrinfo *at = list; at; at = at->ai_next) {
        unsigned char id[12], request[20], data[1500];
        struct sockaddr_in from, mapped;
        socklen_t size = sizeof(from);
        struct pollfd p = {fd, POLLIN, 0};
        if (mcd_os_random(id, sizeof(id))) return 1;
        mcd_stun_request(request, id);
        if (sendto(fd, request, sizeof(request), 0, at->ai_addr, at->ai_addrlen) != sizeof(request) || poll(&p, 1, 3000) != 1) continue;
        ssize_t n = recvfrom(fd, data, sizeof(data), 0, (struct sockaddr *)&from, &size);
        if (n < 0 || from.sin_addr.s_addr != ((struct sockaddr_in *)(void *)at->ai_addr)->sin_addr.s_addr ||
            mcd_stun_response(data, (size_t)n, id, &mapped)) continue;
        if (!answers++) first = mapped;
        /* Never print the public address: only whether the mapping is stable. */
        printf("answer %d: same address and port as the first: %s\n", answers,
               first.sin_port == mapped.sin_port && first.sin_addr.s_addr == mapped.sin_addr.s_addr ? "yes" : "no");
    }
    freeaddrinfo(list); close(fd);
    return answers ? 0 : 1;
}

int main(int argc, char **argv)
{
    if (argc == 3 && !strcmp(argv[1], "live")) return live(argv[2]);
    offline();
    return 0;
}
