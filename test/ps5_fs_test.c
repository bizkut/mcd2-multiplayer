/* Run only as a PS5 payload. Exercises POSIX success and failure conventions
 * against private, uniquely created files without touching application saves. */
#include <sys/types.h>
#include <sys/stat.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int failures;
static void check(int ok, const char *name) {
    printf("%s: %s (errno=%d)\n", ok ? "PASS" : "FAIL", name, errno);
    if (!ok) ++failures;
}
int main(void) {
    int root = open("/data/mcd2-server", O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    if (root < 0) { perror("test root"); return 1; }
    char name[64];
    snprintf(name, sizeof(name), ".fs-test-%ld-%08x", (long)getpid(), arc4random());
    if (mkdirat(root, name, 0700)) { perror("test directory"); close(root); return 1; }
    int dir = openat(root, name, O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    if (dir < 0) { perror("test open"); unlinkat(root,name,AT_REMOVEDIR);close(root);return 1; }
    errno = 0;
    check(dup(-1) == -1 && errno == EBADF, "invalid dup returns -1/EBADF");
    int copy = dup(dir);
    check(copy >= 0 && fstat(copy,&(struct stat){0}) == 0,
          "valid dup produces a usable independent descriptor");
    if (copy >= 0) close(copy);
    errno = 0;
    check(openat(dir,"missing",O_RDONLY|O_NOFOLLOW) == -1 && errno == ENOENT,
          "missing open returns -1/ENOENT, never a live descriptor");
    errno = 0;
    check(mkdirat(root,name,0700) == -1 && errno == EEXIST, "existing directory returns EEXIST");
    struct stat st;
    errno = 0;
    check(fstatat(dir,"missing",&st,AT_SYMLINK_NOFOLLOW) == -1 && errno == ENOENT,
          "missing stat returns ENOENT");
    errno = 0;
    check(unlinkat(dir,"missing",0) == -1 && errno == ENOENT, "missing unlink returns ENOENT");
    errno = 0;
    check(renameat(dir,"missing",dir,"new") == -1 && errno == ENOENT,
          "missing rename returns ENOENT");
    int fd = openat(dir,"new",O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0600);
    check(fd >= 0, "exclusive file creation succeeds");
    if (fd >= 0) {
        check(write(fd,"data",4) == 4 && fsync(fd) == 0, "file write and sync succeed");
        close(fd);
        check(fstatat(dir,"new",&st,AT_SYMLINK_NOFOLLOW) == 0 && st.st_size == 4,
              "existing stat returns actual size");
        errno=0;
        check(openat(dir,"new",O_WRONLY|O_CREAT|O_EXCL,0600) == -1 && errno == EEXIST,
              "exclusive creation does not overwrite existing file");
        check(renameat(dir,"new",dir,"committed") == 0 && fsync(dir) == 0,
              "atomic rename and directory sync succeed");
        check(unlinkat(dir,"committed",0) == 0, "existing unlink succeeds");
    }
    close(dir);
    check(unlinkat(root,name,AT_REMOVEDIR) == 0 && fsync(root) == 0, "private test cleanup succeeds");
    close(root);
    printf("PS5 filesystem regression: %d failures\n",failures);
    return failures ? 1 : 0;
}
