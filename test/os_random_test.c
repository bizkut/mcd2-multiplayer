#include "os_random.h"
#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>

static int mode, calls;
int mcd_random_test_kernel(void *out, size_t *size) {
    ++calls;
    assert(*size && *size <= 128);
    if (mode == 1 && calls == 1) { errno = EINTR; return -1; }
    if (mode == 2) { *size = 0; return 0; }
    if (mode == 3) { ++*size; return 0; }
    if (mode == 4 && calls > 1) { errno = EACCES; return -1; }
    if (*size > 7) *size = 7;
    memset(out, 0x42, *size);
    return 0;
}
int main(void) {
    unsigned char out[257];
    assert(!mcd_os_random(NULL, 0) && !calls);
    assert(mcd_os_random(NULL, 1) < 0 && errno == EINVAL && !calls);
    for (mode = 0; mode <= 4; ++mode) {
        calls = 0; memset(out, 0xaa, sizeof(out));
        int rc = mcd_os_random(out, sizeof(out));
        if (mode < 2) {
            assert(!rc && calls >= 37);
            for (size_t i = 0; i < sizeof(out); ++i) assert(out[i] == 0x42);
        } else {
            assert(rc < 0 && errno == (mode == 4 ? EACCES : EIO));
            for (size_t i = 0; i < sizeof(out); ++i) assert(out[i] == 0);
        }
    }
    puts("OS RNG zero/short/EINTR/error/invalid-length contracts: PASS");
    return 0;
}
