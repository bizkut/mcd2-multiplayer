#include "abuse.h"
#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>

static mcd_abuse_ip ip(unsigned n) {
    mcd_abuse_ip value = {.family = 4, .address = {10, 0, 0, 0}};
    value.address[1] = (unsigned char)(n >> 16);
    value.address[2] = (unsigned char)(n >> 8);
    value.address[3] = (unsigned char)n;
    return value;
}
static void failures(const mcd_abuse_ip *key, int count, int64_t now) {
    for (int i = 0; i < count; ++i) mcd_abuse_failure(key, now);
}
static void threshold_and_time(void) {
    mcd_abuse_ip a = ip(1), b = ip(2);
    failures(&a, 7, 0);
    assert(!mcd_abuse_blocked(&a, 0));
    /* Read-only successful admissions do not erase accumulated failures. */
    assert(!mcd_abuse_blocked(&a, 100));
    mcd_abuse_failure(&a, 12000);
    assert(mcd_abuse_blocked(&a, 12000));
    assert(mcd_abuse_blocked(&a, 41999));
    failures(&a, 100, 41999);
    assert(!mcd_abuse_blocked(&a, 42000));
    failures(&a, 7, 42000);
    assert(!mcd_abuse_blocked(&a, 42000));
    mcd_abuse_failure(&a, 42001);
    assert(mcd_abuse_blocked(&a, 42001));

    failures(&b, 7, 100000);
    mcd_abuse_failure(&b, 130000); /* Window equality discards the old seven. */
    assert(!mcd_abuse_blocked(&b, 130000));
    failures(&b, 6, 130001);
    assert(!mcd_abuse_blocked(&b, 130001));
    mcd_abuse_failure(&b, 130002);
    assert(mcd_abuse_blocked(&b, 130002));
    assert(!mcd_abuse_blocked(&b, 160002));
}
static void addresses(void) {
    struct sockaddr_in v4 = {.sin_family = AF_INET, .sin_port = htons(1234)};
    struct sockaddr_in6 mapped = {.sin6_family = AF_INET6, .sin6_port = htons(9876),
                                  .sin6_scope_id = 9};
    struct sockaddr_in6 native = {.sin6_family = AF_INET6};
    assert(inet_pton(AF_INET, "192.0.2.8", &v4.sin_addr) == 1);
    assert(inet_pton(AF_INET6, "::ffff:192.0.2.8", &mapped.sin6_addr) == 1);
    assert(inet_pton(AF_INET6, "2001:db8::8", &native.sin6_addr) == 1);
    mcd_abuse_ip a, b, c, port;
    assert(mcd_abuse_ip_from_sockaddr(&a, (struct sockaddr *)&v4, sizeof(v4)));
    assert(mcd_abuse_ip_from_sockaddr(&b, (struct sockaddr *)&mapped, sizeof(mapped)));
    assert(a.family == 4 && !memcmp(&a, &b, sizeof(a)));
    v4.sin_port = htons(4321);
    assert(mcd_abuse_ip_from_sockaddr(&port, (struct sockaddr *)&v4, sizeof(v4)));
    assert(mcd_abuse_ip_from_sockaddr(&c, (struct sockaddr *)&native, sizeof(native)));
    failures(&a, 7, 200000);
    assert(!mcd_abuse_blocked(&b, 200000));
    mcd_abuse_failure(&b, 200000);
    assert(mcd_abuse_blocked(&port, 200000));
    assert(!mcd_abuse_blocked(&c, 200000));
    failures(&c, 8, 200000);
    assert(mcd_abuse_blocked(&c, 200000));

    struct sockaddr unsupported = {.sa_family = AF_UNIX};
    assert(!mcd_abuse_ip_from_sockaddr(NULL, (struct sockaddr *)&v4, sizeof(v4)));
    assert(!mcd_abuse_ip_from_sockaddr(&a, NULL, sizeof(v4)));
    assert(!mcd_abuse_ip_from_sockaddr(&a, (struct sockaddr *)&v4, 0));
    assert(!mcd_abuse_ip_from_sockaddr(&a, (struct sockaddr *)&v4, sizeof(v4) - 1));
    assert(!mcd_abuse_ip_from_sockaddr(&a, (struct sockaddr *)&mapped, sizeof(mapped) - 1));
    assert(!mcd_abuse_ip_from_sockaddr(&a, &unsupported, sizeof(unsupported)));
    unsigned char unaligned[sizeof(mapped) + 1];
    memcpy(unaligned + 1, &mapped, sizeof(mapped));
    assert(mcd_abuse_ip_from_sockaddr(&a, (struct sockaddr *)(unaligned + 1), sizeof(mapped)));
    assert(mcd_abuse_blocked(&a, 200000));
}
static void capacity(void) {
    /* Earlier histories have all expired. Fill every slot with an active ban. */
    for (unsigned i = 0; i < 256; ++i) {
        mcd_abuse_ip key = ip(1000 + i);
        failures(&key, 8, 300000);
        assert(mcd_abuse_blocked(&key, 300000));
    }
    for (unsigned i = 0; i < 1024; ++i) {
        mcd_abuse_ip key = ip(10000 + i);
        assert(!mcd_abuse_blocked(&key, 300001));
        failures(&key, 8, 300001);
        assert(!mcd_abuse_blocked(&key, 300001));
    }
    for (unsigned i = 0; i < 256; ++i) {
        mcd_abuse_ip key = ip(1000 + i);
        assert(mcd_abuse_blocked(&key, 329999));
        assert(!mcd_abuse_blocked(&key, 330000));
    }
    /* Expired bans/windows can be safely reused. */
    mcd_abuse_ip replacement = ip(50000);
    failures(&replacement, 8, 330000);
    assert(mcd_abuse_blocked(&replacement, 330000));
    /* Occupy remaining slots with seven-failure, live windows. */
    for (unsigned i = 0; i < 255; ++i) {
        mcd_abuse_ip key = ip(60000 + i);
        failures(&key, 7, 330000);
    }
    mcd_abuse_ip overflow = ip(70000);
    failures(&overflow, 8, 330001);
    assert(!mcd_abuse_blocked(&overflow, 330001));
    /* Unknown lookups must not consume space as old windows expire. */
    for (unsigned i = 0; i < 1024; ++i) {
        mcd_abuse_ip key = ip(80000 + i);
        assert(!mcd_abuse_blocked(&key, 360000));
    }
    failures(&overflow, 8, 360000);
    assert(mcd_abuse_blocked(&overflow, 360000));
}
static void errors(void) {
    assert(mcd_abuse_qualified_error(EPROTO));
    assert(mcd_abuse_qualified_error(EACCES));
    assert(mcd_abuse_qualified_error(ETIMEDOUT));
    const int excluded[] = {0, ENOMEM, ECANCELED, EIO, EMFILE, ENFILE,
        ENOBUFS, EAGAIN, EINTR, EINVAL, ECONNRESET, EPIPE, -EPROTO};
    for (unsigned i = 0; i < sizeof(excluded) / sizeof(excluded[0]); ++i)
        assert(!mcd_abuse_qualified_error(excluded[i]));
}
int main(void) {
    threshold_and_time();
    addresses();
    capacity();
    errors();
    puts("abuse threshold/time/canonicalization/capacity/error policy: PASS");
    return 0;
}
