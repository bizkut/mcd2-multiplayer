#include "match.h"
#include "portmap.h"
#include "secure.h"
#include "tracker.h"
#include "transport.h"
#include "tunnel.h"

#include <arpa/inet.h>
#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include "mbedtls/platform_util.h"

#define REPLY_MAX 4096
#define PING_MS 45000
#define FIND_MS 4000           /* the server allows one every 3 seconds */
#define TRAITS_MS 60000
#define CHECK_MS 60000         /* repeat the check of a port that was not reachable */
#define STEP_1_MS 15000        /* when the search accepts more; the server knows the same steps */
#define STEP_2_MS 40000
#define TRIED_MAX 32
#define PAIRED_MAX 6           /* consoles we contact in one search */
#define REPLY_TIME_MS 10000    /* for all suggestions of one reply */
#define AGAIN_MS 8000          /* the host may just be starting or joining somebody */

static pthread_t thread;
static atomic_bool running, stop, ended;
static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
static char listed_key[65]; /* empty while we are not listed */
/* Of the current search: what we know about the suggestions. */
/* Recognised by address: anybody can claim the id of another console. */
static struct { char host[MCD_ID_CAP]; struct sockaddr_in address; int delay; bool paired; int64_t again; } tried[TRIED_MAX];
static size_t tried_count, paired_count;
static int64_t search; /* which one, see mcd_match_entry */

static void decode(const char *text, unsigned char out[32])
{
    for (int i = 0; i < 32; ++i) {
        unsigned byte = 0;
        sscanf(text + 2 * i, "%2x", &byte);
        out[i] = (unsigned char)byte;
    }
}

int mcd_match_secret(unsigned char out[32])
{
    pthread_mutex_lock(&mu);
    bool have = listed_key[0];
    if (have) decode(listed_key, out);
    pthread_mutex_unlock(&mu);
    return have ? 0 : -1;
}

static void list_key(const char *key)
{
    pthread_mutex_lock(&mu);
    snprintf(listed_key, sizeof(listed_key), "%s", key);
    pthread_mutex_unlock(&mu);
}

/* Time of one TCP connection in milliseconds, or -1. */
static int measure(const struct sockaddr_in *address)
{
    int slot;
    int64_t begin = mcd_deadline(0);
    int fd = mcd_http_connect(address, mcd_deadline(1000), &slot);
    if (fd < 0) return -1;
    mcd_http_disconnect(fd, slot);
    return (int)(mcd_deadline(0) - begin);
}

/* A new search starts afresh; connections to hosts that we did not join end. */
static void follow_search(int64_t now_searching)
{
    if (search == now_searching) return;
    for (size_t i = 0; i < tried_count; ++i) {
        const mcd_pair *pair = tried[i].paired ? mcd_pair_by_id(tried[i].host) : NULL;
        if (pair && mcd_pair_slot(pair) >= MCD_PAIRS_MAX && !mcd_party_uses(pair->id)) mcd_http_retire(pair);
    }
    tried_count = paired_count = 0;
    search = now_searching;
}

static bool still_searching(void)
{
    mcd_match_entry e;
    return !stop && mcd_party_match(&e) && e.searching && e.alone && e.search == search;
}

/* Join the first suggestion that answers fast enough for this step. */
static void try_candidates(const cJSON *list, int step)
{
    static const int limit[] = {80, 150, 1000};
    const cJSON *c;
    int64_t end = mcd_deadline(REPLY_TIME_MS);
    cJSON_ArrayForEach(c, list) {
        if (mcd_deadline(0) >= end || !still_searching()) return;
        const char *host = mcd_js(c, "host"), *key = mcd_js(c, "key");
        const cJSON *port = cJSON_GetObjectItemCaseSensitive(c, "port");
        struct sockaddr_in address;
        char url[64];
        snprintf(url, sizeof(url), "https://%.15s:%d", mcd_js(c, "address"), cJSON_IsNumber(port) ? port->valueint : 0);
        if (!mcd_safe_id(host) || strlen(host) >= MCD_ID_CAP || !strcmp(host, mcd_self.id) ||
            !mcd_token_hex(key) || mcd_peer_url(url, &address) ||
            mcd_tunnel_is(address.sin_addr.s_addr)) continue;
        size_t i = 0;
        while (i < tried_count && (tried[i].address.sin_addr.s_addr != address.sin_addr.s_addr ||
                                   tried[i].address.sin_port != address.sin_port)) ++i;
        if (i == TRIED_MAX) continue;
        if (i == tried_count) {
            ++tried_count;
            strcpy(tried[i].host, host);
            tried[i].address = address;
            tried[i].delay = measure(&address);
            tried[i].paired = false;
            tried[i].again = tried[i].delay < 0 ? INT64_MAX : 0;
            mcd_log("match", "suggestion delay=%d ms", tried[i].delay);
        }
        if (mcd_deadline(0) < tried[i].again || tried[i].delay > limit[step] ||
            (!tried[i].paired && paired_count == PAIRED_MAX)) continue;
        unsigned char secret[32];
        const char *why = NULL;
        decode(key, secret);
        bool known = mcd_pair_by_id(host) != NULL;
        int status = mcd_tracker_pair(host, &address, secret, MCD_BY_GAME, &why);
        mbedtls_platform_zeroize(secret, sizeof(secret));
        if (!status && !known && !tried[i].paired) { tried[i].paired = true; ++paired_count; }
        if (!status && mcd_party_match_join(host, search)) { mcd_log("match", "joined a suggested game"); return; }
        tried[i].again = status ? INT64_MAX : mcd_deadline(AGAIN_MS);
        mcd_log("match", "a suggestion could not be joined status=%d", status);
    }
}

static int entry_text(char *out, size_t cap, const mcd_match_entry *e, const char *lan, const char *key, const char *owner)
{
    int n = snprintf(out, cap, "{\"host\":\"%s\",\"port\":%d,\"lan\":\"%s\",\"key\":\"%s\",\"owner\":\"%s\",\"state\":\"%s\","
                     "\"playing\":%s,\"players\":%d,\"free\":%d,\"story\":%d,\"level\":%d,\"difficulty\":%d}",
                     mcd_self.id, mcd_cfg.port, lan, key, owner, e->searching ? "searching" : "open", e->playing ? "true" : "false",
                     e->players, e->free, e->story, e->level, e->difficulty);
    return n > 0 && (size_t)n < cap ? 0 : -1;
}

/* Stay listed as long as the party wants it. True when it worked. */
static bool list_at(const char *site, const char *owner)
{
    char key[65], lan[INET_ADDRSTRLEN], sent[640] = "", text[REPLY_MAX];
    int slot, reason;
    int64_t deadline = mcd_deadline(10000);
    if (mcd_random_hex(key, 32)) return false;
    int fd = mcd_site_open(site, deadline, &slot);
    if (fd < 0) return false;
    mcd_stream s = { .fd = fd };
    struct sockaddr_in local;
    socklen_t size = sizeof(local);
    bool worked = false, listed = false;
    if (getsockname(fd, (struct sockaddr *)&local, &size) || !inet_ntop(AF_INET, &local.sin_addr, lan, sizeof(lan)) ||
        mcd_site_upgrade(&s, site, "/v1/match", deadline)) goto done;
    while (!stop && !mcd_portmap_settled() && mcd_deadline(0) < deadline - 4000) poll(NULL, 0, 100);
    list_key(key);
    mcd_match_entry e = {0};
    int64_t ping = mcd_deadline(PING_MS), heard = mcd_deadline(0), find = 0, traits = 0, check = 0, changed = 0;
    int story = 0, level = 1, difficulty = 1, step = 0;
    char area[MCD_AREA_CAP];
    while (!stop && mcd_party_match(&e)) {
        follow_search(e.search);
        int64_t now = mcd_deadline(0);
        if (now >= traits) { mcd_character_traits(&story, &level, &difficulty, area); traits = now + TRAITS_MS; }
        e.story = story; e.level = level; e.difficulty = difficulty;
        char entry[640];
        if (entry_text(entry, sizeof(entry), &e, lan, key, owner)) break;
        if ((strcmp(entry, sent) && now >= changed) || (check && now >= check)) {
            if (mcd_site_send(fd, entry, mcd_deadline(5000))) break;
            strcpy(sent, entry);
            worked = true;
            changed = now + 1000;
            check = 0;
        }
        if (now - heard > 2 * PING_MS + 15000) break;
        if (now >= ping) {
            if (mcd_site_send(fd, "ping", mcd_deadline(5000))) break;
            ping = now + PING_MS;
        }
        if (e.searching && e.alone && now >= find) {
            step = e.searched < STEP_1_MS ? 0 : e.searched < STEP_2_MS ? 1 : 2;
            snprintf(text, sizeof(text), "{\"find\":%d}", step);
            if (mcd_site_send(fd, text, mcd_deadline(5000))) break;
            find = now + FIND_MS;
        }
        struct pollfd p = { .fd = fd, .events = POLLIN };
        if (!s.pending_len && poll(&p, 1, 250) <= 0) continue;
        if (mcd_site_read(&s, text, sizeof(text), mcd_deadline(5000), &reason)) {
            mcd_log("match", "the server closed our entry reason=%d", reason);
            break;
        }
        heard = now;
        cJSON *o = mcd_parse_json((const unsigned char *)text, strlen(text));
        const cJSON *direct = cJSON_GetObjectItemCaseSensitive(o, "direct");
        if (cJSON_IsBool(direct)) {
            if (!listed) mcd_log("match", "listed as %s reachable=%d", e.searching ? "searching" : "public game", cJSON_IsTrue(direct));
            listed = true;
            if (!cJSON_IsTrue(direct)) check = now + CHECK_MS;
        }
        try_candidates(cJSON_GetObjectItemCaseSensitive(o, "candidates"), step);
        cJSON_Delete(o);
    }
done:
    list_key("");
    mcd_http_disconnect(fd, slot);
    return worked;
}

static void *work(void *unused)
{
    (void)unused;
    char owner[65], site[sizeof(mcd_cfg.tracker)];
    unsigned failures = 0;
    int64_t retry = 0;
    bool ready = !mcd_random_hex(owner, 32);
    while (!stop && ready) {
        mcd_match_entry e = {0};
        bool wanted = mcd_party_match(&e);
        if (!wanted) failures = 0, retry = 0;
        follow_search(wanted ? e.search : 0);
        if (wanted && mcd_deadline(0) >= retry) {
            bool worked = false;
            for (unsigned i = 0; !stop && !worked && mcd_site_name(i, site); ++i) worked = list_at(site, owner);
            if (worked) failures = 0;
            else {
                if (failures < 4) ++failures;
                if (failures == 1 && !stop) mcd_log("match", "the server does not answer errno=%d; trying again", errno);
            }
            retry = mcd_deadline(failures ? 1000u << failures : 1000u);
        }
        poll(NULL, 0, 250);
    }
    ended = true;
    return NULL;
}

int mcd_match_start(void)
{
    if (!mcd_cfg.tracker[0] || mcd_cfg.offline || running) return 0;
    stop = ended = false;
    if (pthread_create(&thread, NULL, work, NULL)) return -1;
    running = true;
    return 0;
}

void mcd_match_stop(void)
{
    if (!running) return;
    stop = true;
    /* A name lookup cannot be interrupted, and the next payload waits for us. */
    for (int64_t until = mcd_deadline(3000); !ended && mcd_deadline(0) < until;) poll(NULL, 0, 20);
    if (ended) pthread_join(thread, NULL); else pthread_detach(thread);
    running = false;
}
