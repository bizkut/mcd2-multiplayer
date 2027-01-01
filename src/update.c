#include "update.h"
#include "launch.h"
#include "tracker.h"
#include "update_key.h"

#include <arpa/inet.h>
#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include "mbedtls/base64.h"
#include "mbedtls/pk.h"
#include "mbedtls/sha256.h"

#define RELEASES "/bizkut/mcd2-multiplayer/releases"
#define HEAD_MAX 32768
#define URL_MAX 4096 /* GitHub sends us to long signed addresses */
#define NOTE_MAX 1024
#define FILE_MAX (16u * 1024u * 1024u)
#ifndef QUIET_MS
#define QUIET_MS 180000  /* after a game other consoles may still fetch or send hero saves */
#define AGAIN_MS 300000  /* no answer, perhaps the network is not up yet */
#define LATER_MS 21600000
#endif

static pthread_t thread;
static atomic_bool running, stop, ended;
static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
static const char *state = "idle";
static int64_t quiet_until; /* the game was open */
static bool asked;          /* look now */

static void set_state(const char *value)
{
    pthread_mutex_lock(&mu);
    state = value;
    pthread_mutex_unlock(&mu);
}

const char *mcd_update_state(void)
{
    pthread_mutex_lock(&mu);
    const char *value = state;
    pthread_mutex_unlock(&mu);
    return value;
}

void mcd_update_now(void)
{
    pthread_mutex_lock(&mu);
    quiet_until = 0;
    if (running && !strcmp(state, "idle")) { asked = true; state = "checking"; }
    pthread_mutex_unlock(&mu);
}

bool mcd_update_hold(void)
{
    pthread_mutex_lock(&mu);
    bool ok = strcmp(state, "installing");
    if (ok) quiet_until = mcd_deadline(QUIET_MS);
    pthread_mutex_unlock(&mu);
    return ok;
}

/* The key releases are signed with, and where they are. */
static int release_key(mbedtls_pk_context *key)
{
#ifdef MCD_UPDATE_TEST
    unsigned char der[256];
    size_t size;
    const char *text = getenv("MCD_TEST_UPDATE_KEY");
    return !text || mbedtls_base64_decode(der, sizeof(der), &size, (const unsigned char *)text, strlen(text)) ||
           mbedtls_pk_parse_public_key(key, der, size);
#else
    return mbedtls_pk_parse_public_key(key, update_key, sizeof(update_key));
#endif
}
static const char *site(void)
{
#ifdef MCD_UPDATE_TEST
    return getenv("MCD_TEST_UPDATE_SITE");
#else
    return "github.com";
#endif
}
static int loader_port(void)
{
#ifdef MCD_UPDATE_TEST
    return atoi(getenv("MCD_TEST_UPDATE_LOADER"));
#else
    return 9021;
#endif
}
static bool allowed(const char *host)
{
    static const char files[] = ".githubusercontent.com";
    size_t size = strlen(host), tail = sizeof(files) - 1;
    return !strcmp(host, site()) || (size > tail && !strcmp(host + size - tail, files));
}

/* A file from GitHub, through its redirections; NULL with the reason in the log. */
static unsigned char *fetch(const char *path, size_t max, size_t *size, int64_t deadline)
{
    char url[URL_MAX], host[256], length[16];
    unsigned char *body = NULL;
    char *head = malloc(HEAD_MAX);
    int status = 0;
    if (!head) return NULL;
    snprintf(url, sizeof(url), "https://%s%s", site(), path);
    for (int hop = 0; hop < 5 && !stop; ++hop) {
        status = 0;
        const char *rest = strncmp(url, "https://", 8) ? NULL : strchr(url + 8, '/');
        if (!rest || (size_t)(rest - url - 8) >= sizeof(host)) break;
        memcpy(host, url + 8, (size_t)(rest - url - 8));
        host[rest - url - 8] = 0;
        if (!allowed(host)) break;
        int slot, fd = mcd_site_open(host, deadline, &slot);
        if (fd < 0) break;
        mcd_stream s = { .fd = fd };
        int n = snprintf(head, HEAD_MAX, "GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: " MCD_NAME "/" MCD_VERSION "\r\n"
                         "Accept: */*\r\nConnection: close\r\n\r\n", rest, host);
        if (mcd_send_all(fd, head, (size_t)n, deadline)) status = -1;
        else status = mcd_site_head(&s, head, HEAD_MAX, deadline);
        if (status == 200 && mcd_site_header(head, "Content-Length", length, sizeof(length))) {
            char *end;
            unsigned long long bytes = strtoull(length, &end, 10);
            if (!*end && bytes && bytes <= max && (body = malloc((size_t)bytes + 1))) {
                if (mcd_stream_read(&s, body, (size_t)bytes, deadline)) { free(body); body = NULL; }
                else { body[bytes] = 0; *size = (size_t)bytes; }
            }
        }
        mcd_http_disconnect(fd, slot);
        if (status < 301 || status > 308 || !mcd_site_header(head, "Location", url, sizeof(url))) break;
    }
    free(head);
    if (!body && !stop) mcd_log("update", "%s: no file, last status %d", path, status);
    return body;
}

static bool newer(const char *a, const char *b)
{
    int x[3] = {0}, y[3] = {0};
    sscanf(a, "%d.%d.%d", &x[0], &x[1], &x[2]);
    sscanf(b, "%d.%d.%d", &y[0], &y[1], &y[2]);
    for (int i = 0; i < 3; ++i) if (x[i] != y[i]) return x[i] > y[i];
    return false;
}

/* "mcd2-server VERSION SIZE SHA256", then the signature of this line. */
static bool read_note(const char *note, char version[16], size_t *size, unsigned char hash[32])
{
    char hex[65];
    int used = 0;
    if (sscanf(note, MCD_NAME " %15[0-9.] %zu %64[0-9a-f]%n", version, size, hex, &used) != 3 || note[used] != '\n' || strlen(hex) != 64) return false;
    unsigned char digest[32], signature[MBEDTLS_PK_SIGNATURE_MAX_SIZE];
    size_t length;
    const char *text = note + used + 1;
    if (mbedtls_sha256((const unsigned char *)note, (size_t)used, digest, 0) ||
        mbedtls_base64_decode(signature, sizeof(signature), &length, (const unsigned char *)text, strcspn(text, "\n"))) return false;
    mbedtls_pk_context key;
    mbedtls_pk_init(&key);
    bool good = !release_key(&key) && !mbedtls_pk_verify(&key, MBEDTLS_MD_SHA256, digest, sizeof(digest), signature, length);
    mbedtls_pk_free(&key);
    for (int i = 0; i < 32; ++i) { unsigned byte; sscanf(hex + 2 * i, "%2x", &byte); hash[i] = (unsigned char)byte; }
    return good;
}

/* True when it may be replaced now; then nobody can start the game through us any more. */
static bool may_install(void)
{
    bool open = mcd_launch_game_open();
    pthread_mutex_lock(&mu);
    if (open) quiet_until = mcd_deadline(QUIET_MS);
    bool yes = !open && mcd_deadline(0) >= quiet_until;
    state = yes ? "installing" : "waiting";
    pthread_mutex_unlock(&mu);
    return yes;
}

static bool install(const unsigned char *file, size_t size)
{
    struct sockaddr_in address = { .sin_family = AF_INET, .sin_port = htons((uint16_t)loader_port()), .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    int slot, fd = mcd_http_connect(&address, mcd_deadline(3000), &slot);
    if (fd < 0) { mcd_log("update", "no payload loader errno=%d", errno); return false; }
    bool sent = !mcd_send_all(fd, file, size, mcd_deadline(15000));
    shutdown(fd, SHUT_WR);
    /* The new payload stops us. */
    for (int64_t end = mcd_deadline(20000); sent && !stop && mcd_deadline(0) < end;) poll(NULL, 0, 50);
    mcd_http_disconnect(fd, slot);
    return stop;
}

/* False: try again soon. */
static bool look(void)
{
    char version[16], path[128];
    size_t length, size;
    unsigned char hash[32], digest[32];
    unsigned char *note = fetch(RELEASES "/latest/download/mcd2-server.update", NOTE_MAX, &length, mcd_deadline(15000));
    if (!note) return false;
    bool good = read_note((const char *)note, version, &size, hash);
    free(note);
    if (!good) { mcd_log("update", "the release is not signed by us"); return true; }
    if (!newer(version, MCD_VERSION)) return true;
    set_state("downloading");
    mcd_log("update", "version %s is available", version);
    snprintf(path, sizeof(path), RELEASES "/download/v%s/mcd2-server.elf", version);
    unsigned char *file = size <= FILE_MAX ? fetch(path, size, &length, mcd_deadline(120000)) : NULL;
    if (!file) return false;
    if (length != size || mbedtls_sha256(file, length, digest, 0) || memcmp(digest, hash, sizeof(hash))) {
        mcd_log("update", "the downloaded file is not the signed one");
        free(file);
        return true;
    }
    while (!stop && !may_install()) poll(NULL, 0, 500);
    if (!stop) {
        char text[64];
        snprintf(text, sizeof(text), "Updating mcd2-server to %s.", version);
        mcd_notify(text);
        if (!install(file, length)) mcd_log("update", "version %s did not start", version);
    }
    free(file);
    return true;
}

static void *work(void *arg)
{
    (void)arg;
    while (!stop) {
        bool done = look();
        pthread_mutex_lock(&mu);
        state = "idle"; asked = false;
        pthread_mutex_unlock(&mu);
        for (int64_t next = mcd_deadline(done ? LATER_MS : AGAIN_MS); !stop && mcd_deadline(0) < next;) {
            poll(NULL, 0, 100);
            pthread_mutex_lock(&mu);
            bool now = asked;
            pthread_mutex_unlock(&mu);
            if (now) break;
        }
        if (!stop) set_state("checking");
    }
    ended = true;
    return NULL;
}

int mcd_update_start(void)
{
    if (!mcd_cfg.update || mcd_cfg.offline || running) return 0;
    stop = ended = false;
    set_state("checking");
    if (mcd_thread(&thread, work, NULL)) { set_state("idle"); return -1; }
    running = true;
    return 0;
}

void mcd_update_stop(void)
{
    if (!running) return;
    stop = true;
    /* A name lookup cannot be interrupted, and the next payload waits for us. */
    for (int64_t until = mcd_deadline(3000); !ended && mcd_deadline(0) < until;) poll(NULL, 0, 20);
    if (ended) pthread_join(thread, NULL); else pthread_detach(thread);
    running = false;
}
