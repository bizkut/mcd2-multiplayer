#include "abuse.h"

#include <errno.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stddef.h>
#include <string.h>

#ifndef MCD_ABUSE_WINDOW_MS
#define MCD_ABUSE_WINDOW_MS 30000
#endif
#ifndef MCD_ABUSE_COOLDOWN_MS
#define MCD_ABUSE_COOLDOWN_MS 30000
#endif

_Static_assert(MCD_ABUSE_WINDOW_MS > 0, "positive abuse window required");
_Static_assert(MCD_ABUSE_COOLDOWN_MS > 0, "positive abuse cooldown required");

typedef struct {
    mcd_abuse_ip ip;
    int64_t window_start;
    int64_t ban_start;
    unsigned failures; /* Zero marks an unused entry; eight marks a ban. */
} abuse_entry;

static abuse_entry entries[256];
static pthread_mutex_t mutex = PTHREAD_MUTEX_INITIALIZER;

static bool elapsed(int64_t now, int64_t start, uint64_t duration) {
    return now >= start && (uint64_t)now - (uint64_t)start >= duration;
}

static bool banned(const abuse_entry *entry, int64_t now) {
    return entry->failures == 8 &&
           !elapsed(now, entry->ban_start, MCD_ABUSE_COOLDOWN_MS);
}

static bool same_ip(const mcd_abuse_ip *a, const mcd_abuse_ip *b) {
    return a->family == b->family &&
           memcmp(a->address, b->address, a->family == 4 ? 4 : 16) == 0;
}

bool mcd_abuse_ip_from_sockaddr(mcd_abuse_ip *out,
                                const struct sockaddr *addr, socklen_t len) {
    sa_family_t family;
    if (!out || !addr || len < offsetof(struct sockaddr, sa_family) + sizeof(family))
        return false;
    /* memcpy also accepts potentially unaligned caller buffers safely. */
    memcpy(&family, (const unsigned char *)addr + offsetof(struct sockaddr, sa_family),
           sizeof(family));
    mcd_abuse_ip result = {0};
    if (family == AF_INET) {
        struct sockaddr_in source;
        if (len < sizeof(source)) return false;
        memcpy(&source, addr, sizeof(source));
        result.family = 4;
        memcpy(result.address, &source.sin_addr, 4);
    } else if (family == AF_INET6) {
        struct sockaddr_in6 source;
        static const unsigned char mapped[12] = {0,0,0,0,0,0,0,0,0,0,0xff,0xff};
        if (len < sizeof(source)) return false;
        memcpy(&source, addr, sizeof(source));
        if (memcmp(&source.sin6_addr, mapped, sizeof(mapped)) == 0) {
            result.family = 4;
            memcpy(result.address, (const unsigned char *)&source.sin6_addr + 12, 4);
        } else {
            result.family = 6;
            memcpy(result.address, &source.sin6_addr, 16);
        }
    } else {
        return false;
    }
    *out = result;
    return true;
}

bool mcd_abuse_blocked(const mcd_abuse_ip *ip, int64_t now_ms) {
    if (!ip || (ip->family != 4 && ip->family != 6)) return false;
    bool result = false;
    pthread_mutex_lock(&mutex);
    for (size_t i = 0; i < 256; ++i) {
        if (entries[i].failures && same_ip(&entries[i].ip, ip)) {
            result = banned(&entries[i], now_ms);
            break;
        }
    }
    pthread_mutex_unlock(&mutex);
    return result;
}

void mcd_abuse_failure(const mcd_abuse_ip *ip, int64_t now_ms) {
    if (!ip || (ip->family != 4 && ip->family != 6)) return;
    pthread_mutex_lock(&mutex);
    abuse_entry *match = NULL, *slot = NULL;
    for (size_t i = 0; i < 256; ++i) {
        abuse_entry *entry = &entries[i];
        if (entry->failures && same_ip(&entry->ip, ip)) {
            match = entry;
            break;
        }
        if (!slot && (!entry->failures ||
            (!banned(entry, now_ms) &&
             elapsed(now_ms, entry->window_start, MCD_ABUSE_WINDOW_MS))))
            slot = entry;
    }
    if (!match) {
        if (!slot) goto done;
        *slot = (abuse_entry){.ip = *ip, .window_start = now_ms, .failures = 1};
        goto done;
    }
    if (banned(match, now_ms)) goto done;
    if (match->failures == 8 ||
        elapsed(now_ms, match->window_start, MCD_ABUSE_WINDOW_MS)) {
        match->window_start = now_ms;
        match->failures = 1;
    } else if (++match->failures == 8) {
        match->ban_start = now_ms;
    }
done:
    pthread_mutex_unlock(&mutex);
}

bool mcd_abuse_qualified_error(int error) {
    return error == EPROTO || error == EACCES || error == ETIMEDOUT;
}
