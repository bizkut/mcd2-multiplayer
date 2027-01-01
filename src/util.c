#include "transport.h"
#include "os_random.h"
#include "mbedtls/constant_time.h"

#include <arpa/inet.h>
#include <errno.h>
#include <stdatomic.h>
#include <pthread.h>
#include <fcntl.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

void mcd_log(const char *level, const char *fmt, ...) {
    char iso[32];
    mcd_iso_time(iso);
    flockfile(stderr);
    fprintf(stderr, "%s %s: ", iso, level);
    va_list ap;
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
    funlockfile(stderr);
}


static void hex_byte(char *out, unsigned char byte) {
    static const char hex[] = "0123456789abcdef";
    out[0] = hex[byte >> 4];
    out[1] = hex[byte & 15];
}

int mcd_random_hex(char *dst, size_t bytes) {
    unsigned char chunk[32];
    *dst = '\0';
    for (size_t off = 0; off < bytes;) {
        size_t n = bytes - off < sizeof(chunk) ? bytes - off : sizeof(chunk);
        if (mcd_os_random(chunk, n) < 0) {
            *dst = '\0';
            return -1;
        }
        for (size_t i = 0; i < n; ++i) hex_byte(dst + 2 * (off + i), chunk[i]);
        off += n;
    }
    dst[2 * bytes] = '\0';
    return 0;
}

void mcd_uuid(char out[37]) {
    unsigned char b[16];
    *out = '\0';
    if (mcd_os_random(b, sizeof(b)) < 0) return;
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    for (size_t i = 0; i < sizeof(b); ++i) {
        if (i == 4 || i == 6 || i == 8 || i == 10) *out++ = '-';
        hex_byte(out, b[i]);
        out += 2;
    }
    *out = '\0';
}

int64_t mcd_now(void) {
    return (int64_t)time(NULL);
}

void mcd_iso_time(char out[32]) {
    time_t now = time(NULL);
    struct tm utc;
    if (!gmtime_r(&now, &utc) || !strftime(out, 32, "%Y-%m-%dT%H:%M:%SZ", &utc))
        out[0] = '\0';
}

bool mcd_safe_id(const char *id) {
    if (!id || !*id) return false;
    size_t i = 0;
    for (; id[i]; ++i) {
        unsigned char c = (unsigned char)id[i];
        if (i >= MCD_ID_CAP - 1 || !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                                    (c >= '0' && c <= '9') || c == '-' || c == '_')) return false;
    }
    return true;
}

bool mcd_is_lan_ip(struct in_addr addr) {
    uint32_t n = ntohl(addr.s_addr);
    return (n >> 24) == 127 || (n >> 24) == 10 || (n >> 20) == 0xac1 || (n >> 16) == 0xc0a8;
}

static int parse_url(const char *url, struct sockaddr_in *out) {
    if (!url || strncmp(url, "https://", 8)) return -1;
    const char *p = url + 8, *colon = strchr(p, ':');
    size_t n = colon ? (size_t)(colon - p) : strlen(p);
    if (!n || n >= INET_ADDRSTRLEN) return -1;
    char ip[INET_ADDRSTRLEN]; memcpy(ip, p, n); ip[n] = 0;
    long value = 443;
    if (colon) {
        const char *port = colon + 1;
        size_t length = strlen(port);
        if (!length || length > 5 || strspn(port, "0123456789") != length) return -1;
        value = strtol(port, NULL, 10);
    }
    struct sockaddr_in addr = { .sin_family = AF_INET, .sin_port = htons((uint16_t)value) };
    if (value < 1 || value > 65535 || inet_pton(AF_INET, ip, &addr.sin_addr) != 1) return -1;
    *out = addr;
    return 0;
}

int mcd_lan_url(const char *url, struct sockaddr_in *out) {
    struct sockaddr_in addr;
    if (parse_url(url, &addr) || !mcd_is_lan_ip(addr.sin_addr)) return -1;
    if (out) *out = addr;
    return 0;
}

int mcd_peer_url(const char *url, struct sockaddr_in *out) {
    struct sockaddr_in addr;
    if (parse_url(url, &addr)) return -1;
    uint32_t n = ntohl(addr.sin_addr.s_addr);
    if (!(n >> 24) || (n >> 16) == 0xa9fe || ((n >> 28) >= 0xe && n >> 24 != 240)) return -1; /* 240: see tunnel.h */
    *out = addr;
    return 0;
}

#ifdef __PROSPERO__
typedef struct { char unused[45], message[3075]; } notification;
int sceKernelSendNotificationRequest(int, notification *, size_t, int);
#endif
void mcd_notify(const char *text) {
    mcd_log("notify", "%s", text);
#ifdef __PROSPERO__
    notification *n = calloc(1, sizeof(*n));
    if (!n) return;
    /* Other payloads show messages too. */
    snprintf(n->message, sizeof(n->message), "Minecraft Dungeons II Online\n%s", text);
    sceKernelSendNotificationRequest(0, n, sizeof(*n), 0);
    free(n);
#endif
}

/* Pairs from party codes. A slot is written only while nobody can see it: readers
 * take live ones, and a retired one rests for a minute before it is used again. */
static struct { mcd_pair pair; atomic_int state; atomic_uint holders; int64_t retired; } links[MCD_LINKS_MAX];
static pthread_mutex_t links_mu = PTHREAD_MUTEX_INITIALIZER;
enum { LINK_FREE, LINK_LIVE, LINK_RETIRED };

static int64_t link_clock(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec;
}

const mcd_pair *mcd_pair_at(size_t slot) {
    if (slot < MCD_PAIRS_MAX) return slot < mcd_cfg.peer_count ? &mcd_cfg.peers[slot] : NULL;
    slot -= MCD_PAIRS_MAX;
    return slot < MCD_LINKS_MAX && links[slot].state == LINK_LIVE ? &links[slot].pair : NULL;
}

size_t mcd_pair_slot(const mcd_pair *pair) {
    for (size_t i = 0; i < MCD_LINKS_MAX; ++i) if (pair == &links[i].pair) return MCD_PAIRS_MAX + i;
    return (size_t)(pair - mcd_cfg.peers);
}

bool mcd_pair_live(const mcd_pair *pair) { return mcd_pair_at(mcd_pair_slot(pair)) == pair; }

void mcd_pair_hold(const mcd_pair *pair, int change) {
    size_t slot = mcd_pair_slot(pair);
    if (slot >= MCD_PAIRS_MAX) links[slot - MCD_PAIRS_MAX].holders += (unsigned)change;
}

static void retire_link(size_t i) {
    if (links[i].state != LINK_LIVE) return;
    links[i].retired = link_clock();
    links[i].state = LINK_RETIRED;
}

void mcd_pair_retire(const mcd_pair *pair) {
    size_t slot = mcd_pair_slot(pair);
    if (slot < MCD_PAIRS_MAX) return;
    pthread_mutex_lock(&links_mu);
    retire_link(slot - MCD_PAIRS_MAX);
    pthread_mutex_unlock(&links_mu);
}

const mcd_pair *mcd_pair_add(const char *id, uint32_t ipv4, int port, const char *key) {
    char ip[INET_ADDRSTRLEN];
    struct in_addr address = { .s_addr = ipv4 };
    if (!mcd_safe_id(id) || strlen(id) >= MCD_ID_CAP || !strcmp(id, mcd_self.id) || !mcd_token_hex(key) ||
        !inet_ntop(AF_INET, &address, ip, sizeof(ip))) return NULL;
    char url[sizeof(links[0].pair.url)];
    if (port) snprintf(url, sizeof(url), "https://%s:%d", ip, port);
    else snprintf(url, sizeof(url), "https://guest/%s", id);
    const mcd_pair *added = NULL;
    unsigned neighbours = 0;
    pthread_mutex_lock(&links_mu);
    for (size_t i = 0; i < MCD_LINKS_MAX; ++i) {
        mcd_pair *pair = &links[i].pair;
        if (links[i].state != LINK_LIVE) continue;
        if (strcmp(pair->id, id)) { if (pair->guest == !port && pair->ipv4 == ipv4) ++neighbours; continue; }
        if (!strcmp(pair->url, url) && !strcmp(pair->key, key)) {
            __atomic_store_n(&pair->ipv4, ipv4, __ATOMIC_RELAXED);
            added = pair;
        }
    }
    /* One address cannot use up all the slots; a party has four consoles. */
    if (neighbours >= MCD_PEERS_MAX) { pthread_mutex_unlock(&links_mu); return NULL; }
    for (size_t i = 0; i < MCD_LINKS_MAX && !added; ++i) {
        if (links[i].state == LINK_LIVE || links[i].holders ||
            (links[i].state == LINK_RETIRED && link_clock() - links[i].retired < 60)) continue;
        mcd_pair *pair = &links[i].pair;
        memset(pair, 0, sizeof(*pair));
        strcpy(pair->id, id); strcpy(pair->key, key); strcpy(pair->url, url);
        pair->ipv4 = ipv4; pair->guest = !port; pair->dial = port != 0;
        for (size_t j = 0; j < MCD_LINKS_MAX; ++j)
            if (links[j].state == LINK_LIVE && !strcmp(links[j].pair.id, id)) retire_link(j);
        links[i].state = LINK_LIVE;
        added = pair;
    }
    pthread_mutex_unlock(&links_mu);
    return added;
}

/* A pair from a party code is newer than a configured one for the same console. */
const mcd_pair *mcd_pair_by_id(const char *id) {
    if (!id) return NULL;
    for (size_t i = MCD_PAIR_SLOTS; i--;) {
        const mcd_pair *pair = mcd_pair_at(i);
        if (pair && !strcmp(pair->id, id)) return pair;
    }
    return NULL;
}

const mcd_pair *mcd_pair_by_url(const char *url) {
    if (!url) return NULL;
    for (size_t i = MCD_PAIR_SLOTS; i--;) {
        const mcd_pair *pair = mcd_pair_at(i);
        if (pair && !strcmp(pair->url, url)) return pair;
    }
    struct sockaddr_in requested;
    if (mcd_peer_url(url, &requested)) return NULL;
    for (size_t i = MCD_PAIR_SLOTS; i--;) {
        const mcd_pair *pair = mcd_pair_at(i);
        struct sockaddr_in configured;
        if (pair && !mcd_peer_url(pair->url, &configured) &&
            configured.sin_addr.s_addr == requested.sin_addr.s_addr &&
            configured.sin_port == requested.sin_port) return pair;
    }
    return NULL;
}

bool mcd_token_hex(const char *token) {
    return token && strlen(token) == MCD_TOKEN_CAP - 1 && strspn(token, "0123456789abcdef") == MCD_TOKEN_CAP - 1;
}

bool mcd_secret_equal(const char *a, const char *b) {
    if (!a || !b) return false;
    size_t len = strlen(a);
    return len == strlen(b) && mbedtls_ct_memcmp(a, b, len) == 0;
}

static bool safe_component(const char *s, size_t n) {
    return n && n <= NAME_MAX && !(n == 2 && s[0] == '.' && s[1] == '.');
}

/* Walk with directory descriptors so no component can be replaced by a symlink
 * between validation, opening a file, and publishing an atomic write. */
int mcd_open_dir(const char *path, mode_t create_mode) {
    if (!path || !*path) {
        errno = EINVAL;
        return -1;
    }
    int dir = open(path[0] == '/' ? "/" : ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dir < 0) return -1;
    for (const char *p = path; *p;) {
        while (*p == '/') ++p;
        if (!*p) break;
        const char *end = strchr(p, '/');
        size_t n = end ? (size_t)(end - p) : strlen(p);
        if (!safe_component(p, n)) {
            close(dir);
            errno = EINVAL;
            return -1;
        }
        if (n != 1 || p[0] != '.') {
            char entry[NAME_MAX + 1];
            memcpy(entry, p, n);
            entry[n] = '\0';
            int next = openat(dir, entry, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            if (next < 0 && errno == ENOENT && create_mode) {
                if (!mkdirat(dir, entry, create_mode) || errno == EEXIST)
                    next = openat(dir, entry, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            }
            /* Also sync existing edges on a creating walk: an earlier mkdir
               may have succeeded while its parent sync failed. A retry must
               not mistake that surviving entry for a durable publication. */
            if (next >= 0 && create_mode && fsync(dir)) {
                int saved = errno;
                close(next);
                close(dir);
                errno = saved;
                return -1;
            }
            int saved = errno;
            close(dir);
            if (next < 0) {
                errno = saved;
                return -1;
            }
            dir = next;
        }
        p += n;
    }
    return dir;
}

int mcd_mkdirs(const char *path, mode_t mode) {
    int fd = mcd_open_dir(path, mode);
    return fd < 0 ? -1 : close(fd);
}

static int open_parent(const char *path, const char **name) {
    const char *slash = strrchr(path, '/');
    *name = slash ? slash + 1 : path;
    size_t n = strlen(*name);
    if (!safe_component(*name, n) || (n == 1 && (*name)[0] == '.')) {
        errno = EINVAL;
        return -1;
    }
    if (!slash) return mcd_open_dir(".", 0);
    if (slash == path) return mcd_open_dir("/", 0);
    char parent[PATH_MAX];
    n = (size_t)(slash - path);
    if (n >= sizeof(parent)) {
        errno = ENAMETOOLONG;
        return -1;
    }
    memcpy(parent, path, n);
    parent[n] = '\0';
    return mcd_open_dir(parent, 0);
}

static int read_file(const char *path, unsigned char **out, size_t *size, size_t limit,
                     bool private_file) {
    *out = NULL;
    *size = 0;
    const char *name;
    int dir = open_parent(path, &name);
    if (dir < 0) return -1;
    int fd = openat(dir, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    int saved = errno;
    close(dir);
    if (fd < 0) {
        errno = saved;
        return -1;
    }

    unsigned char *buf = NULL;
    struct stat st;
    if (fstat(fd, &st) < 0) goto fail;
    if (!S_ISREG(st.st_mode) || st.st_nlink != 1 || st.st_uid != geteuid() ||
        (st.st_mode & (private_file ? 077 : 022))) {
        errno = EPERM;
        goto fail;
    }
    if (st.st_size < 0 || (uintmax_t)st.st_size > limit || (uintmax_t)st.st_size >= SIZE_MAX) {
        errno = EFBIG;
        goto fail;
    }
    size_t len = (size_t)st.st_size;
    buf = malloc(len + 1);
    if (!buf) goto fail;
    for (size_t off = 0; off < len;) {
        ssize_t n = read(fd, buf + off, len - off);
        if (n < 0 && errno == EINTR) continue;
        if (n == 0) errno = EIO;
        if (n <= 0) goto fail;
        off += (size_t)n;
    }
    ssize_t n;
    do { n = read(fd, buf + len, 1); } while (n < 0 && errno == EINTR);
    if (n != 0) {
        if (n > 0) errno = EFBIG;
        goto fail;
    }
    close(fd);
    buf[len] = 0;
    *out = buf;
    *size = len;
    return 0;
fail:
    saved = errno;
    free(buf);
    close(fd);
    errno = saved;
    return -1;
}

int mcd_read_file(const char *path, unsigned char **out, size_t *size, size_t limit) {
    return read_file(path, out, size, limit, false);
}

int mcd_read_private(const char *path, unsigned char **out, size_t *size, size_t limit) {
    return read_file(path, out, size, limit, true);
}

int mcd_atomic_write(const char *path, const void *buf, size_t size, mode_t mode) {
    const char *name;
    int dir = open_parent(path, &name);
    if (dir < 0) {
        int saved = errno;
        mcd_log("error", "atomic write parent open failed: errno %d (%s)", saved, strerror(saved));
        errno = saved;
        return -1;
    }
    const char *operation = "generate staging name";
    char stage[5 + 32 + 1] = ".mcd-";
    int stage_fd = -1, fd = -1, result = -1;
    if (mcd_random_hex(stage + 5, 16)) goto done;
    operation = "create staging directory";
    if (mkdirat(dir, stage, 0700)) goto done;
    operation = "open staging directory";
    stage_fd = openat(dir, stage, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (stage_fd < 0) goto remove_stage;
    struct stat st;
    operation = "validate staging directory";
    if (fstat(stage_fd, &st) < 0) goto remove_stage;
    if (st.st_uid != geteuid() || (st.st_mode & 077)) {
        errno = EPERM;
        goto remove_stage;
    }
    operation = "create private staging file";
    fd = openat(stage_fd, "new", O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) goto remove_stage;
    const unsigned char *p = buf;
    operation = "write staging file";
    while (size) {
        ssize_t written = write(fd, p, size);
        if (written < 0 && errno == EINTR) continue;
        if (written == 0) errno = EIO;
        if (written <= 0) goto remove_stage;
        p += written;
        size -= (size_t)written;
    }
    operation = "set private file mode";
    if (fchmod(fd, mode) < 0) goto remove_stage;
    operation = "sync staging file";
    if (fsync(fd) < 0) goto remove_stage;
    operation = "close staging file";
    int close_result = close(fd);
    fd = -1;
    if (close_result < 0) goto remove_stage;
    operation = "publish private file";
    if (renameat(stage_fd, "new", dir, name) < 0) goto remove_stage;
    operation = "sync containing directory";
    result = fsync(dir);
remove_stage: {
        int saved = errno;
        if (fd >= 0) close(fd);
        if (stage_fd >= 0) {
            if (result < 0) unlinkat(stage_fd, "new", 0);
            close(stage_fd);
        }
        unlinkat(dir, stage, AT_REMOVEDIR);
        errno = saved;
    }
done: {
        int saved = errno;
        close(dir);
        if (result < 0) mcd_log("error", "atomic write %s failed: errno %d (%s)", operation, saved, strerror(saved));
        errno = saved;
        return result;
    }
}

bool mcd_utf8(const unsigned char *text, size_t size) {
    size_t i = 0;
    while (i < size) {
        unsigned char c = text[i++];
        if (c < 0x80) continue;
        size_t tail;
        if (c >= 0xc2 && c <= 0xdf) tail = 1;
        else if (c >= 0xe0 && c <= 0xef) tail = 2;
        else if (c >= 0xf0 && c <= 0xf4) tail = 3;
        else return false;
        if (size - i < tail || (c == 0xe0 && text[i] < 0xa0) || (c == 0xed && text[i] >= 0xa0) ||
            (c == 0xf0 && text[i] < 0x90) || (c == 0xf4 && text[i] >= 0x90)) return false;
        while (tail--) if ((text[i++] & 0xc0) != 0x80) return false;
    }
    return true;
}

const char *mcd_header_get(const mcd_request *req, const char *name) {
    for (size_t i = 0; i < req->header_count; ++i)
        if (!strcasecmp(req->headers[i].name, name)) return req->headers[i].value;
    return "";
}

static int query_hex(unsigned char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}
static bool query_decode(const char *p, size_t n, char *out, size_t cap) {
    size_t j = 0;
    for (size_t i = 0; i < n; ++i) {
        unsigned char c = (unsigned char)p[i];
        if (c == '%') {
            if (i + 2 >= n || query_hex(p[i + 1]) < 0 || query_hex(p[i + 2]) < 0) return false;
            c = (unsigned char)(query_hex(p[i + 1]) * 16 + query_hex(p[i + 2])); i += 2;
        } else if (c == '+') c = ' ';
        if (!c || c < 0x20 || c == 0x7f || j + 1 >= cap) return false;
        out[j++] = (char)c;
    }
    out[j] = 0;
    return mcd_utf8((const unsigned char *)out, j);
}
bool mcd_query_get(const mcd_request *req, const char *name, char *out, size_t cap) {
    bool found = false;
    for (const char *p = req->query; *p;) {
        const char *end = strchr(p, '&'); if (!end) end = p + strlen(p);
        const char *eq = memchr(p, '=', (size_t)(end - p));
        char key[128];
        if (!query_decode(p, (size_t)((eq ? eq : end) - p), key, sizeof(key))) return false;
        if (!strcmp(key, name)) {
            if (found || !eq || !query_decode(eq + 1, (size_t)(end - eq - 1), out, cap)) return false;
            found = true;
        }
        p = *end ? end + 1 : end;
    }
    return found;
}
void mcd_empty(mcd_response *res, int status) { res->status = status; }
void mcd_json(mcd_response *res, int status, cJSON *json) {
    char *body = json ? cJSON_PrintUnformatted(json) : NULL;
    cJSON_Delete(json);
    res->status = body ? status : 500;
    strcpy(res->content_type, "application/json");
    res->body = (unsigned char *)body;
    res->body_len = body ? strlen(body) : 0;
}
void mcd_error(mcd_response *res, int status, const char *code, const char *text) {
    /* EErrorCode is distinct from EErrorCategory; arbitrary HTTP labels (and
       category names such as FORBIDDEN) must never be emitted as enum details. */
    static const char *const codes[] = {
        "ORPHANED_GUEST", "NOT_MEMBER", "INVALID_MEMBER_TYPE", "TOO_MANY_PLAYERS",
        "PARTY_NOT_FOUND", "INVITE_CODE_NOT_FOUND", "HAS_PARTY_ALREADY", "PARTY_IS_FULL",
        "PARTY_WILL_BE_FULL", "NOT_OWNER_OF_PARTY", "MEMBER_CANNOT_BE_OWNER",
        "MEMBER_NOT_ANONYMOUS", "CANNOT_KICK_OWNER", "GAME_SESSION_ATTACHED",
        "NOT_ALLOWED_TO_JOIN", "WRONG_STATUS_IN_PARTY", "NOT_ALLOWED_TO_REMOVE_MEMBER",
        "INTERNAL", "INVALID_STATE", "HOST_MEMBER_NOT_FOUND", "PROFILE_NOT_FOUND",
        "NOT_HOST", "ALREADY_MEMBER", "INVALID_PARTY_CODE", "BLOCKED",
        "HAS_MATCH_MAKE_REQUEST_ALREADY", "WRONG_NAMESPACE", "COULD_NOT_START_GAME_SERVER",
        "WRONG_CLIENT_VERSION", "CHARACTER_LIMIT_REACHED", "CHARACTER_NOT_FOUND",
        "RESOURCE_ALREADY_EXISTS", "WRONG_CLIENT_BUILD_NUMBER", "NOT_CHARACTER_OWNER",
        "CHARACTER_HAS_WRONG_PLAYER_TYPE", "NOT_ALLOWED_ON_PLATFORM", "CHARACTER_HAS_WRONG_TYPE",
        "PARTY_CHARACTER_NOT_UNIQUE", "MEMBER_NOT_FOUND", "CHARACTER_IS_NOT_PRIMARY",
        "WRONG_CLIENT_PROTOCOL_VERSION", "FAILED_TO_CREATE_PARTY",
        "MISSING_REQUIRED_MULTIPLAYER_PRIVILEGES", "PARTY_LOCKED", "CROSS_PLAY_PRIVILEGE_VIOLATED",
        "MATCHMAKING_REQUEST_PARTIES_CHANGED", "PARTY_MISSING_REQUIRED_MULTIPLAYER_PRIVILEGES",
        "PARTY_CROSS_PLAY_PRIVILEGE_VIOLATED", "REQUEST_NOT_SENT_NO_INTERNET"
    };
    cJSON *obj = cJSON_CreateObject();
    cJSON_AddStringToObject(obj, "error", code);
    cJSON_AddStringToObject(obj, "errorMessage", text);
    for (size_t i = 0; i < sizeof(codes) / sizeof(codes[0]); ++i) {
        if (strcmp(code, codes[i])) continue;
        cJSON *details = cJSON_AddObjectToObject(obj, "details");
        cJSON_AddStringToObject(details, "errorCategory",
                               status == 403 ? "FORBIDDEN" : status >= 500 ? "INTERNAL" : "INVALID_REQUEST");
        cJSON_AddStringToObject(details, "errorCode", code);
        break;
    }
    mcd_json(res, status, obj);
}

const char *mcd_js(const cJSON *obj, const char *key) {
    const char *value = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(obj, key));
    return value ? value : "";
}

cJSON *mcd_parse_body(const mcd_request *req) {
    return mcd_parse_json(req->body, req->body_len);
}
/* The default size differs between systems. This one has room for JSON of the greatest depth. */
int mcd_thread(pthread_t *thread, void *(*run)(void *), void *arg) {
    pthread_attr_t attr;
    int error = pthread_attr_init(&attr);
    if (error) return error;
    if (!(error = pthread_attr_setstacksize(&attr, 512 * 1024))) error = pthread_create(thread, &attr, run, arg);
    pthread_attr_destroy(&attr);
    return error;
}

cJSON *mcd_parse_json(const unsigned char *text, size_t size) {
    if (!text || !size || size > MCD_BODY_MAX || !mcd_utf8(text, size)) return NULL;
    bool str = false;
    for (size_t i = 0; i < size; ++i) {
        unsigned char c = text[i];
        if (c < 0x20 && (str || (c != '\r' && c != '\n' && c != '\t'))) return NULL;
        if (c == '"') str = !str;
        else if (str && c == '\\') {
            if (++i == size || text[i] < 0x20) return NULL;
            if (size - i >= 5 && !memcmp(text + i, "u0000", 5)) return NULL;
        }
    }
    const char *end;
    cJSON *json = cJSON_ParseWithLengthOpts((const char *)text, size, &end, false);
    if (!json) return NULL;
    for (const char *limit = (const char *)text + size; end < limit; ++end) {
        if (*end != ' ' && *end != '\r' && *end != '\n' && *end != '\t') {
            cJSON_Delete(json);
            return NULL;
        }
    }
    return json;
}
