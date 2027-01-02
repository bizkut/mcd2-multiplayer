#include "portmap.h"
#include "tracker.h"
#include "match.h"
#include "tunnel.h"
#include "update.h"
#include "transport.h"
#include "game_bridge.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int lock_fd = -1, data_fd = -1;
static void stop_signal(int signal_number) { (void)signal_number; mcd_http_signal_stop(); }
/* Keep this inode for the process lifetime and never unlink it. A successor
 * signals the lock holder, then must acquire the same lock before patching. */
static int open_lock(void) {
    lock_fd = openat(data_fd, "server.lock", O_RDWR | O_CREAT | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0600);
    if (lock_fd < 0) return -1;
    struct stat st;
    if (fstat(lock_fd, &st) || !S_ISREG(st.st_mode) || st.st_nlink != 1 || st.st_uid != geteuid() || (st.st_mode & 077)) {
        errno = EPERM; return -1;
    }
    return 0;
}
static int acquire_lock(void) {
    struct stat st;
    if (fstat(lock_fd, &st)) return -1;
    struct flock lock = { .l_type = F_WRLCK, .l_whence = SEEK_SET };
    int64_t deadline = mcd_deadline(15000);
    pid_t signaled = 0;
    while (fcntl(lock_fd, F_SETLK, &lock)) {
        if ((errno != EACCES && errno != EAGAIN) || mcd_deadline(0) >= deadline) return -1;
        struct flock holder = lock;
        if (fcntl(lock_fd, F_GETLK, &holder)) return -1;
        /* Kernel ownership, never a stale or attacker-supplied pid file. */
        if (holder.l_type != F_UNLCK && holder.l_pid > 1 && holder.l_pid != signaled) {
            if (kill(holder.l_pid, SIGTERM) && errno != ESRCH) return -1;
            signaled = holder.l_pid;
        }
        poll(NULL, 0, 25);
    }
    /* An unlinked/replaced lock must not create a second patcher. */
    struct stat named;
    if (fstatat(data_fd, "server.lock", &named, AT_SYMLINK_NOFOLLOW) ||
        named.st_dev != st.st_dev || named.st_ino != st.st_ino || named.st_nlink != 1) { errno = EPERM; return -1; }
    /* The version is for mcd_update_superseded(). */
    char text[48]; int n = snprintf(text, sizeof(text), "%ld\n" MCD_VERSION "\n", (long)getpid());
    if (ftruncate(lock_fd, 0) || pwrite(lock_fd, text, (size_t)n, 0) != n || fsync(lock_fd)) return -1;
    return 0;
}
#ifdef __PROSPERO__
/* FTP servers on the console create files that everybody may write, which we refuse to read. */
static void adopt_config(const char *path) {
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return;
    struct stat st;
    if (!fstat(fd, &st) && S_ISREG(st.st_mode) && st.st_nlink == 1 && st.st_uid == geteuid() && (st.st_mode & 077) && fchmod(fd, 0600))
        mcd_log("error", "cannot protect server.conf: errno %d (%s)", errno, strerror(errno));
    close(fd);
}
#endif
int main(int argc, char **argv) {
    const char *config = NULL;
    if (argc == 3 && !strcmp(argv[1], "--config")) config = argv[2];
    else if (argc > 1) { fprintf(stderr, "usage: %s [--config PATH]\n", MCD_NAME); return 2; }
    umask(0077);
    struct sigaction action = {0}; action.sa_handler = stop_signal; sigemptyset(&action.sa_mask);
    sigaction(SIGTERM, &action, NULL); sigaction(SIGINT, &action, NULL);
    signal(SIGPIPE, SIG_IGN);
    int result = 1;
    const char *problem = "mcd2-server could not start. Restart the console and try again.";
#ifdef __PROSPERO__
    if (!config) {
        config = "/data/mcd2-server/server.conf";
        adopt_config(config);
        if (mcd_config_load(config)) {
            if (errno != ENOENT) {
                mcd_log("error", "default configuration rejected");
                problem = "mcd2-server did not start: server.conf has an error. Without this file it uses its built-in settings.";
                goto done;
            }
            mcd_log("warn", "no server.conf; using the built-in settings");
            if (mcd_config_load(NULL)) goto done;
        }
    } else
#endif
    if (mcd_config_load(config)) { mcd_log("error", "configuration rejected"); goto done; }
    data_fd = mcd_data_open();
    if (data_fd < 0) { mcd_log("error", "data directory initialization failed: errno %d (%s)", errno, strerror(errno)); goto done; }
    if (open_lock()) { mcd_log("error", "private server lock failed: errno %d (%s)", errno, strerror(errno)); goto done; }
    if (mcd_update_superseded(lock_fd)) { result = 0; goto done; }
    if (acquire_lock()) { mcd_log("error", "private server lock failed: errno %d (%s)", errno, strerror(errno)); goto done; }
    if (!mcd_cfg.offline) {
        if (mcd_identity_init()) { mcd_log("error", "identity initialization failed: errno %d (%s)", errno, strerror(errno)); goto done; }
        mcd_identity_account_name();
        if (mcd_config_validate_identity()) goto done;
        if (mcd_characters_init()) { mcd_log("error", "character initialization failed: errno %d (%s)", errno, strerror(errno)); goto done; }
        int restored = mcd_characters_restore();
        if (restored) mcd_notify(restored > 0 ? "Your hero was restored from the backup." : "restore.json is not a backup of one of your heroes.");
        if (mcd_party_init()) { mcd_log("error", "party initialization failed: errno %d (%s)", errno, strerror(errno)); goto done; }
    }
    if (mcd_http_listen()) { mcd_log("error", "cannot bind configured listener"); goto done; }
    if (mcd_cfg.patch && mcd_patcher_start()) { mcd_log("error", "patcher refused target"); mcd_http_stop(); mcd_game_stop(); mcd_patcher_stop(); goto done; }
    if (!mcd_cfg.offline && (mcd_http_dial_start() || mcd_portmap_start() || mcd_tracker_start() || mcd_match_start())) mcd_log("error", "Internet play could not start");
    if (mcd_update_start()) mcd_log("error", "updates could not start");
    mcd_log("info", "%s %s listening on %s:%d", MCD_NAME, MCD_VERSION, mcd_cfg.bind, mcd_cfg.port);
    if (mcd_cfg.patch) mcd_notify("mcd2-server " MCD_VERSION " is running. Start the game now.");
    mcd_http_run();
    /* First stop networking and callbacks, then return patch ownership. */
    mcd_http_signal_stop(); mcd_update_stop(); mcd_tracker_stop(); mcd_match_stop(); mcd_portmap_stop(); mcd_http_stop(); mcd_tunnel_stop(); mcd_game_stop(); mcd_patcher_stop(); result = 0;
done:
    if (result) mcd_notify(problem);
    if (lock_fd >= 0) close(lock_fd);
    if (data_fd >= 0) close(data_fd);
    return result;
}
