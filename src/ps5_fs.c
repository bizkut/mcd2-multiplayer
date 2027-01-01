/* POSIX error convention adapter for SDK directory-relative syscall fallbacks.
 * The SDK's raw *at stubs return RAX without inspecting the FreeBSD carry bit.
 * A failed openat can therefore appear to be a valid small descriptor. Use the
 * documented syscall ABI directly and translate CF+errno to POSIX -1/errno.
 * This changes no kernel state or protection and does not emulate filesystem IO.
 */
#ifndef __PROSPERO__
#error "ps5_fs.c is only for the PS5 SDK target"
#endif
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdint.h>
#include <unistd.h>

static long posix_call4(long number, long a, long b, long c, long d) {
    long result;
    unsigned char failed;
    register long fourth __asm__("r10") = d;
    __asm__ volatile("syscall\n\tsetc %1"
                     : "=a"(result), "=qm"(failed)
                     : "0"(number), "D"(a), "S"(b), "d"(c), "r"(fourth)
                     : "rcx", "r11", "memory", "cc");
    if (failed) { errno = (int)result; return -1; }
    return result;
}

int __wrap_dup(int fd) {
    return (int)posix_call4(SYS_dup, fd, 0, 0, 0);
}
int __wrap_openat(int dir, const char *path, int flags, ...) {
    int mode = 0;
    if (flags & O_CREAT) {
        va_list args;
        va_start(args, flags); mode = va_arg(args, int); va_end(args);
    }
    return (int)posix_call4(SYS_openat, dir, (long)(intptr_t)path, flags, mode);
}
int __wrap_mkdirat(int dir, const char *path, mode_t mode) {
    return (int)posix_call4(SYS_mkdirat, dir, (long)(intptr_t)path, mode, 0);
}
int __wrap_unlinkat(int dir, const char *path, int flags) {
    return (int)posix_call4(SYS_unlinkat, dir, (long)(intptr_t)path, flags, 0);
}
int __wrap_renameat(int from_dir, const char *from, int to_dir, const char *to) {
    return (int)posix_call4(SYS_renameat, from_dir, (long)(intptr_t)from,
                           to_dir, (long)(intptr_t)to);
}
int __wrap_fstatat(int dir, const char *path, struct stat *out, int flags) {
    return (int)posix_call4(SYS_fstatat, dir, (long)(intptr_t)path,
                           (long)(intptr_t)out, flags);
}
