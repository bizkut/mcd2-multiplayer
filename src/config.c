#include "transport.h"
#include "keys.h"

#include <arpa/inet.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <unistd.h>

mcd_config mcd_cfg;
mcd_identity mcd_self;

static bool valid_data_dir(const char *path) {
    const char *part = strrchr(path, '/');
    part = part ? part + 1 : path;
    return *part && strcmp(part, ".") && strcmp(part, "..");
}

static char *trim(char *s) {
    while (*s == ' ' || *s == '\t') ++s;
    size_t len = strlen(s);
    while (len && (s[len - 1] == ' ' || s[len - 1] == '\t' || s[len - 1] == '\r'))
        s[--len] = '\0';
    return s;
}

static bool add_peer(mcd_config *cfg, char *value) {
    if (cfg->peer_count == MCD_PAIRS_MAX) return false;
    char *url = strchr(value, ',');
    if (!url) return false;
    *url++ = 0;
    char *key = strchr(url, ',');
    if (!key) return false;
    *key++ = 0;
    if (strchr(key, ',') || !mcd_safe_id(value) || strlen(url) >= sizeof(cfg->peers[0].url)) return false;
    for (char *p = key; *p; ++p) if (*p >= 'A' && *p <= 'F') *p = (char)(*p - 'A' + 'a');
    struct sockaddr_in address = {0};
    bool guest = !strcmp(url, "guest");
    if (!mcd_token_hex(key) || strspn(key, "0") == 64 || (!guest && mcd_peer_url(url, &address)) ||
        ntohl(address.sin_addr.s_addr) >> 24 == 240) return false; /* 240: see tunnel.h */
    char canonical[sizeof(cfg->peers[0].url)], ip[INET_ADDRSTRLEN];
    if (!inet_ntop(AF_INET, &address.sin_addr, ip, sizeof(ip))) return false;
    /* A guest has no address; the name only keeps its URL unique. */
    if (guest) snprintf(canonical, sizeof(canonical), "https://guest/%s", value);
    else snprintf(canonical, sizeof(canonical), "https://%s:%u", ip, (unsigned)ntohs(address.sin_port));
    for (size_t i = 0; i < cfg->peer_count; ++i) {
        if (!strcmp(cfg->peers[i].id, value) || !strcmp(cfg->peers[i].url, canonical) ||
            mcd_secret_equal(cfg->peers[i].key, key)) return false;
    }
    mcd_pair *peer = &cfg->peers[cfg->peer_count++];
    strcpy(peer->id, value); strcpy(peer->url, canonical); strcpy(peer->key, key);
    peer->ipv4 = address.sin_addr.s_addr;
    peer->guest = guest;
    return true;
}

int mcd_config_validate_identity(void) {
    if (!mcd_safe_id(mcd_self.id) || mcd_pair_by_id(mcd_self.id)) {
        mcd_log("error", "paired console identity must differ from the local identity");
        errno = EINVAL;
        return -1;
    }
    return 0;
}

/* The live community server. A console uses it unless server.conf names another one, or none. */
#define LIVE_TRACKER "md2.ps5.pw"

int mcd_config_load(const char *path) {
    mcd_config cfg = { .bind = "127.0.0.1", .data_dir = MCD_DATA_DEFAULT, .port = MCD_PORT,
#ifdef __PROSPERO__
        .update = true,
#endif
    };
    static const char built_in[] =
#ifdef __PROSPERO__
        "bind=0.0.0.0\npatch=true\nhost_patches=true\nport_map=auto\n";
#else
        "";
#endif
    unsigned char *data = NULL;
    size_t len = 0;
    if (path ? mcd_read_private(path, &data, &len, 16384) < 0 : !(data = (unsigned char *)strdup(built_in))) return -1;
    if (data && memchr(data, '\0', len)) goto invalid;
    struct field { const char *name; void *dst; size_t cap; };
    struct field fields[] = {
        { "bind", cfg.bind, sizeof(cfg.bind) },
        { "data_dir", cfg.data_dir, sizeof(cfg.data_dir) },
        { "advertise", cfg.advertise, sizeof(cfg.advertise) },
        { "port", &cfg.port, 0 },
        { "patch", &cfg.patch, 0 },
        { "host_patches", &cfg.host_patches, 0 },
        { "mode", &cfg.offline, 0 },
        { "dial", &cfg.dial, 0 },
        { "update", &cfg.update, 0 },
        { "port_map", cfg.port_map, sizeof(cfg.port_map) },
        { "tracker", cfg.tracker, sizeof(cfg.tracker) },
    };
    unsigned seen = 0, line_no = 0;
    char *next_line = (char *)data;
    while (next_line && *next_line) {
        char *line = next_line;
        next_line = strchr(line, '\n');
        if (next_line) *next_line++ = '\0';
        ++line_no;
        char *key = trim(line);
        if (!*key || *key == '#') continue;
        char *eq = strchr(key, '=');
        if (!eq) goto invalid_line;
        *eq = '\0';
        key = trim(key);
        char *val = trim(eq + 1);
        if (!strcmp(key, "peer")) {
            if (!add_peer(&cfg, val)) goto invalid_line;
            continue;
        }
        size_t i = 0;
        while (i < sizeof(fields) / sizeof(fields[0]) && strcmp(key, fields[i].name)) ++i;
        if (i == sizeof(fields) / sizeof(fields[0]) || (seen & (1u << i))) goto invalid_line;
        seen |= 1u << i;
        if (fields[i].cap) {
            size_t n = strlen(val);
            if (n >= fields[i].cap) goto invalid_line;
            for (size_t j = 0; j < n; ++j) if ((unsigned char)val[j] < 0x20) goto invalid_line;
            memcpy(fields[i].dst, val, n + 1);
        } else if (fields[i].dst == &cfg.port) {
            size_t n = strlen(val);
            if (!n || n > 5 || strspn(val, "0123456789") != n) goto invalid_line;
            long p = strtol(val, NULL, 10);
            if (p < 1 || p > 65535) goto invalid_line;
            cfg.port = (int)p;
        } else if (fields[i].dst == &cfg.offline) {
            if (strcmp(val, "offline") && strcmp(val, "lan")) goto invalid_line;
            cfg.offline = !strcmp(val, "offline");
        } else {
            if (strcmp(val, "true") && strcmp(val, "false")) goto invalid_line;
            *(bool *)fields[i].dst = !strcmp(val, "true");
        }
    }
    struct in_addr bind_addr, advertise;
    if (inet_pton(AF_INET, cfg.bind, &bind_addr) != 1 ||
        (bind_addr.s_addr != INADDR_ANY && bind_addr.s_addr != htonl(INADDR_LOOPBACK)) || !valid_data_dir(cfg.data_dir)) goto invalid;
    if (!cfg.advertise[0]) strcpy(cfg.advertise, bind_addr.s_addr == INADDR_ANY ? "127.0.0.1" : cfg.bind);
    if (inet_pton(AF_INET, cfg.advertise, &advertise) != 1 || !mcd_is_lan_ip(advertise)) goto invalid;
    if (cfg.offline && cfg.host_patches) {
        mcd_log("error", "offline mode cannot enable host patches");
        goto invalid;
    }
    /* A dialing console needs no address of its own.
     * Tunnel: a local forwarder (ps5-tailscale) makes each console reachable on
     * the other's 127.0.0.1, so their control and gameplay ports must differ. */
    bool tunnel = cfg.peer_count && (ntohl(advertise.s_addr) >> 24) == 127;
    for (size_t i = 0; tunnel && i < cfg.peer_count; ++i) {
        struct sockaddr_in peer;
        if (mcd_peer_url(cfg.peers[i].url, &peer)) goto invalid;
        int apart = abs((int)ntohs(peer.sin_port) - cfg.port);
        if (peer.sin_addr.s_addr != advertise.s_addr || apart <= 3) tunnel = false;
    }
    if (cfg.peer_count && (bind_addr.s_addr != INADDR_ANY || (!tunnel && !cfg.dial && (ntohl(advertise.s_addr) >> 24) == 127))) {
        mcd_log("error", "peer mode requires bind=0.0.0.0 and a LAN advertise address, or 127.0.0.1 with every peer on 127.0.0.1 and separate ports");
        goto invalid;
    }
    /* An address outside the LAN is used only when this console says it dials out. */
    for (size_t i = 0; i < cfg.peer_count; ++i) {
        struct in_addr ip = { .s_addr = cfg.peers[i].ipv4 };
        if (cfg.peers[i].guest ? cfg.dial : !cfg.dial && !mcd_is_lan_ip(ip)) {
            mcd_log("error", "an Internet peer needs dial=true, which cannot be combined with guest peers");
            goto invalid;
        }
    }
    for (size_t i = 0; i < cfg.peer_count; ++i) cfg.peers[i].dial = cfg.dial;
#if defined(__PROSPERO__) || defined(MCD_LIVE_TRACKER_TEST)
    bool named = false;
    for (size_t i = 0; i < sizeof(fields) / sizeof(fields[0]); ++i) named |= fields[i].dst == cfg.tracker && (seen & (1u << i));
    if (!named && !cfg.offline && bind_addr.s_addr == INADDR_ANY) strcpy(cfg.tracker, LIVE_TRACKER);
#endif
    if (cfg.tracker[0] && (cfg.offline || bind_addr.s_addr != INADDR_ANY ||
                           strspn(cfg.tracker, "abcdefghijklmnopqrstuvwxyz0123456789.-:,") != strlen(cfg.tracker))) {
        mcd_log("error", "tracker must be a plain host name and needs bind=0.0.0.0 and mode=lan");
        goto invalid;
    }
    struct in_addr router;
    if (cfg.port_map[0] && ((strcmp(cfg.port_map, "auto") && (inet_pton(AF_INET, cfg.port_map, &router) != 1 || !mcd_is_lan_ip(router))) || cfg.dial)) {
        mcd_log("error", "port_map must be auto or the router's LAN address, on the console that hosts");
        goto invalid;
    }
    if (cfg.peer_count) {
        struct sockaddr_in address = { .sin_family = AF_INET, .sin_addr = advertise };
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        int valid = fd >= 0 ? bind(fd, (struct sockaddr *)&address, sizeof(address)) : -1;
        if (fd >= 0) close(fd);
        if (valid) {
            mcd_log("error", "advertise must name an address on a local LAN interface");
            goto invalid;
        }
    }
    free(data);
    mcd_cfg = cfg;
    return 0;
invalid_line:
    mcd_log("error", "invalid configuration at line %u", line_no);
invalid:
    free(data);
    errno = EINVAL;
    return -1;
}

int mcd_data_open(void) {
    int fd = mcd_open_dir(mcd_cfg.data_dir, 0700);
    if (fd < 0) return -1;
    struct stat st;
    if (fstat(fd, &st) == 0) {
        if (st.st_uid == geteuid()) {
            if (fchmod(fd, 0777) == 0 && fsync(fd) == 0) return fd;
        } else {
            errno = EPERM;
        }
    }
    int saved = errno;
    close(fd);
    errno = saved;
    return -1;
}

static void identity_path(char out[sizeof(mcd_cfg.data_dir) + sizeof("/identity.json")]) {
    sprintf(out, "%s/identity.json", mcd_cfg.data_dir);
}

int mcd_identity_read(void) {
    char path[sizeof(mcd_cfg.data_dir) + sizeof("/identity.json")];
    identity_path(path);
    unsigned char *raw = NULL;
    size_t raw_len = 0;
    if (mcd_read_private(path, &raw, &raw_len, 4096) < 0) return -1;
    cJSON *json = mcd_parse_json(raw, raw_len);
    free(raw);
    const char *id = mcd_js(json, "id"), *name = mcd_js(json, "name"), *token = mcd_js(json, "token");
    size_t name_len = strlen(name);
    bool valid = cJSON_IsObject(json) && mcd_safe_id(id) && mcd_token_hex(token) &&
                 name_len && name_len < sizeof(mcd_self.name);
    for (size_t i = 0; valid && i < name_len; ++i)
        if ((unsigned char)name[i] < 0x20 || name[i] == 0x7f) valid = false;
    if (valid) {
        strcpy(mcd_self.id, id);
        strcpy(mcd_self.name, name);
        strcpy(mcd_self.token, token);
    }
    cJSON_Delete(json);
    if (!valid) errno = EINVAL;
    return valid ? 0 : -1;
}

#ifdef __PROSPERO__
int sceUserServiceInitialize(const void *params);
int sceUserServiceGetForegroundUser(int *userId);
int sceUserServiceGetInitialUser(int *userId);
int sceUserServiceGetUserName(int userId, char *name, size_t size);
/* The console profile name (bounded, printable ASCII, at most 16 characters)
 * is the display name used for the local online id, party profile and
 * account-link gamertag. Any failure keeps the persisted LAN name. */
static bool ps5_account_name(char out[17]) {
    int user = -1;
    if (sceUserServiceInitialize(NULL) && sceUserServiceInitialize(NULL)) { /* tolerate re-init */ }
    if (sceUserServiceGetForegroundUser(&user) || user < 0) user = -1;
    if (user < 0 && sceUserServiceGetInitialUser(&user)) return false;
    if (user < 0) return false;
    char name[64] = {0};
    if (sceUserServiceGetUserName(user, name, sizeof(name))) return false;
    size_t len = strlen(name);
    if (len && name[len - 1] == ' ') name[--len] = '\0';
    if (!len || len > 16 || name[0] == ' ') return false;
    for (size_t i = 0; i < len; ++i)
        if ((unsigned char)name[i] < 0x20 || (unsigned char)name[i] > 0x7e) return false;
    memcpy(out, name, len + 1);
    return true;
}
#endif

void mcd_identity_account_name(void) {
#ifdef __PROSPERO__
    char name[17];
    if (!ps5_account_name(name)) {
        mcd_log("info", "PS5 profile name unavailable; keeping local display name");
        return;
    }
    if (strcmp(name, mcd_self.name)) {
        snprintf(mcd_self.name, sizeof(mcd_self.name), "%s", name);
        mcd_log("info", "using PS5 profile name as local display name");
    }
#endif
}

static int identity_write(const mcd_identity *identity) {
    cJSON *json = cJSON_CreateObject();
    bool made = json && cJSON_AddStringToObject(json, "id", identity->id) &&
                cJSON_AddStringToObject(json, "name", identity->name) && cJSON_AddStringToObject(json, "token", identity->token);
    char *text = made ? cJSON_PrintUnformatted(json) : NULL;
    cJSON_Delete(json);
    if (!text) return -1;
    char path[sizeof(mcd_cfg.data_dir) + sizeof("/identity.json")];
    identity_path(path);
    int status = mcd_atomic_write(path, text, strlen(text), 0600);
    int saved = errno;
    cJSON_free(text);
    if (status) mcd_log("error", "private identity atomic write failed: errno %d (%s)", saved, strerror(saved));
    errno = saved;
    return status;
}

int mcd_identity_init(void) {
    mcd_identity next = {0};
    char public[MCD_TOKEN_CAP];
    bool found = !mcd_identity_read();
    if (!found && errno != ENOENT) {
        int saved = errno;
        mcd_log("error", "private identity read failed: errno %d (%s)", saved, strerror(saved));
        errno = saved;
        return -1;
    }
    if (found) next = mcd_self;
    else if (mcd_random_hex(next.token, (MCD_TOKEN_CAP - 1) / 2) < 0) {
        mcd_log("error", "identity entropy generation failed: errno %d (%s)", errno, strerror(errno));
        return -1;
    }
    if (mcd_keys_public(next.token, public)) return -1;
    mcd_keys_id(public, next.id);
    if (found && !strcmp(next.id, mcd_self.id)) return 0;
    if (found && mcd_cfg.peer_count) {
        /* The consoles in server.conf know us by it. */
        mcd_log("info", "this id was chosen by hand: party codes need a new one");
        return 0;
    }
    if (!found) snprintf(next.name, sizeof(next.name), "LAN-%.8s", next.id);
    if (identity_write(&next)) return -1;
    mcd_self = next;
    mcd_log("info", "private identity persisted");
    return 0;
}
