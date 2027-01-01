#include "os_random.h"
#include <errno.h>
#include <stdlib.h>
#include <sys/types.h>
#if defined(__PROSPERO__) || defined(__FreeBSD__)
#include <sys/sysctl.h>
#elif defined(__linux__)
#include <sys/random.h>
#endif
#ifdef MCD_OS_RANDOM_TEST
/* Host-only kernel-call seam for deterministic return/error-contract tests. */
extern int mcd_random_test_kernel(void *out, size_t *size);
#endif

int mcd_os_random(void *out, size_t size) {
    if (!size) return 0;
    if (!out) { errno = EINVAL; return -1; }
    unsigned char *p = out;
    size_t left = size;
#if defined(__PROSPERO__) || defined(__FreeBSD__) || defined(MCD_OS_RANDOM_TEST)
    while (left) {
        size_t want = left < 128 ? left : 128, got = want;
#ifdef MCD_OS_RANDOM_TEST
        int rc = mcd_random_test_kernel(p, &got);
#else
        int mib[2] = { CTL_KERN, KERN_ARND };
        int rc = sysctl(mib, 2, p, &got, NULL, 0);
#endif
        if (rc) { if (errno == EINTR) continue; goto fail; }
        if (!got || got > want) { errno = EIO; goto fail; }
        p += got; left -= got;
    }
#elif defined(__linux__)
    while (left) {
        ssize_t got = getrandom(p, left, 0);
        if (got < 0 && errno == EINTR) continue;
        if (got <= 0) { if (!got) errno = EIO; goto fail; }
        p += got; left -= (size_t)got;
    }
#elif defined(__APPLE__)
    arc4random_buf(out, size);
    (void)p; (void)left;
#else
#error "A checked operating-system cryptographic RNG is required"
#endif
    return 0;
#if !defined(__APPLE__) || defined(MCD_OS_RANDOM_TEST) || defined(__PROSPERO__)
fail: {
    int error = errno;
    volatile unsigned char *clear = out;
    while (size--) *clear++ = 0;
    errno = error;
    return -1;
}
#endif
}
