#define _POSIX_C_SOURCE 200809L
#include "launch.h"
#include "transport.h"
#include "update.h"
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define PARAM_MAX (1024 * 1024)
#define CLOSE_MS 20000 /* the launcher app is gone long before */
#define START_MS 15000

static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static const char *state = "idle";

static char *read_text(const char *path, size_t max) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return NULL;
    struct stat st;
    char *text = NULL;
    if (!fstat(fd, &st) && S_ISREG(st.st_mode) && st.st_size > 0 && (uintmax_t)st.st_size <= max && (text = malloc((size_t)st.st_size + 1))) {
        size_t used = 0;
        ssize_t n;
        while (used < (size_t)st.st_size && (n = read(fd, text + used, (size_t)st.st_size - used)) > 0) used += (size_t)n;
        text[used] = 0;
    }
    close(fd);
    return text;
}
static bool read_version(const char *path, char version[16]) {
    char *text = read_text(path, PARAM_MAX);
    cJSON *param = text ? cJSON_Parse(text) : NULL;
    const char *value = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(param, "contentVersion"));
    bool ok = value && *value && strlen(value) < 16 && strspn(value, "0123456789.") == strlen(value);
    if (ok) strcpy(version, value);
    cJSON_Delete(param);
    free(text);
    return ok;
}
bool mcd_launch_game(const char *root, char version[16]) {
    static const char *const places[] = {"/user/app/" MCD_GAME_TITLE, "/mnt/ext0/user/app/" MCD_GAME_TITLE, "/mnt/ext1/user/app/" MCD_GAME_TITLE};
    char path[512];
    struct stat st;
    version[0] = 0;
    for (unsigned i = 0; i < sizeof(places) / sizeof(*places); ++i) {
        snprintf(path, sizeof(path), "%s%s", root, places[i]);
        if (stat(path, &st) || !S_ISDIR(st.st_mode)) continue;
        /* The console's own record knows about updates; the copy beside the app is the fallback. */
        char param[640];
        snprintf(param, sizeof(param), "%s/user/appmeta/" MCD_GAME_TITLE "/param.json", root);
        if (!read_version(param, version)) {
            snprintf(param, sizeof(param), "%s/sce_sys/param.json", path);
            read_version(param, version);
        }
        return true;
    }
    return false;
}
#ifdef __PROSPERO__
static void set_state(const char *value) {
    pthread_mutex_lock(&lock); state = value; pthread_mutex_unlock(&lock);
}
typedef struct { uint32_t size; int32_t user; uint32_t options; uint64_t crash_report, check; } launch_param;
typedef struct { int user[4]; } login_users;
int sceLncUtilInitialize(void);
uint32_t sceLncUtilGetAppIdOfRunningBigApp(void);
int sceLncUtilGetAppTitleId(uint32_t app, char *title);
int sceLncUtilLaunchApp(const char *title, const char *argv[], launch_param *param);
int sceSystemServiceLaunchApp(const char *title, const char *argv[], launch_param *param);
int sceUserServiceInitialize(void *param);
int sceUserServiceGetForegroundUser(int *user);
int sceUserServiceGetLoginUserIdList(login_users *users);

static bool running_app(char title[32]) {
    memset(title, 0, 32);
    uint32_t app = sceLncUtilGetAppIdOfRunningBigApp();
    if (!app || app == UINT32_MAX) return false;
    if (sceLncUtilGetAppTitleId(app, title)) title[0] = 0;
    return true;
}
bool mcd_launch_game_open(void) {
    char title[32];
    return running_app(title) && !strcmp(title, MCD_GAME_TITLE);
}
static bool game_runs(unsigned ms) {
    for (int64_t end = mcd_deadline(ms);;) {
        if (mcd_launch_game_open()) return true;
        if (mcd_deadline(0) >= end) return false;
        poll(NULL, 0, 200);
    }
}
static int login_user(void) {
    login_users users;
    memset(&users, 0xff, sizeof(users));
    if (sceUserServiceGetLoginUserIdList(&users)) return -1;
    for (unsigned i = 0; i < 4; ++i) if (users.user[i] >= 0) return users.user[i];
    return -1;
}
static void *start_game(void *arg) {
    (void)arg;
    char title[32], before[32];
    bool other = running_app(before);
    for (int64_t end = mcd_deadline(CLOSE_MS); running_app(title);) {
        /* Something else was opened in the meantime: that is what the player wants. */
        if (!strcmp(title, MCD_GAME_TITLE)) { set_state("started"); return NULL; }
        if (mcd_deadline(0) >= end || !other || strcmp(title, before)) {
            mcd_log("launch", "another app stays open: %s", title); set_state("idle"); return NULL;
        }
        poll(NULL, 0, 100);
    }
    poll(NULL, 0, 700); /* the home screen settles */
    (void)sceUserServiceInitialize(NULL);
    (void)sceLncUtilInitialize();
    int foreground = -1, login = login_user();
    if (sceUserServiceGetForegroundUser(&foreground)) foreground = -1;
    const struct { const char *name; int (*call)(const char *, const char *[], launch_param *); int user; } ways[] = {
        {"system service, foreground user", sceSystemServiceLaunchApp, foreground}, {"launcher, foreground user", sceLncUtilLaunchApp, foreground},
        {"launcher, login user", sceLncUtilLaunchApp, login}};
    for (unsigned i = 0; i < sizeof(ways) / sizeof(*ways); ++i) {
        if (ways[i].user < 0 || running_app(title)) continue;
        launch_param param = {.size = sizeof(param), .user = ways[i].user, .check = 2 /* no question about system updates */};
        int result = ways[i].call(MCD_GAME_TITLE, NULL, &param);
        mcd_log("launch", "%s: 0x%08x", ways[i].name, (unsigned)result);
        /* The console decides, not the result. */
        if (game_runs(result < 0 ? 2000 : START_MS)) { set_state("started"); return NULL; }
    }
    set_state("failed");
    mcd_notify("The game could not be started. Please start it yourself.");
    return NULL;
}
#else
bool mcd_launch_game_open(void) {
    const char *file = getenv("MCD_TEST_GAME_OPEN"); /* the tests open and close the game */
    return file && !access(file, F_OK);
}
#endif
static void status(mcd_response *res) {
    char patcher[256], version[16];
    bool installed = mcd_launch_game("", version);
    mcd_patcher_status(patcher, sizeof(patcher));
    pthread_mutex_lock(&lock); const char *launch = state; pthread_mutex_unlock(&lock);
    cJSON *obj = cJSON_CreateObject();
    cJSON *game = cJSON_AddObjectToObject(obj, "game");
    if (!cJSON_AddStringToObject(obj, "version", MCD_VERSION) || !cJSON_AddStringToObject(obj, "patcher", patcher) ||
        !cJSON_AddStringToObject(obj, "launch", launch) || !cJSON_AddStringToObject(obj, "update", mcd_update_state()) || !cJSON_AddBoolToObject(game, "installed", installed) ||
        !cJSON_AddStringToObject(game, "version", version) || !cJSON_AddStringToObject(game, "needed", MCD_GAME_VERSION)) {
        cJSON_Delete(obj); mcd_error(res, 500, "status", "Status unavailable"); return;
    }
    strcpy(res->headers, "Cache-Control: no-store\r\n");
    mcd_json(res, 200, obj);
}
static void start(mcd_response *res) {
    char version[16];
    if (!mcd_launch_game("", version)) { mcd_error(res, 409, "game_missing", "The game is not installed"); return; }
    if (*version && strcmp(version, MCD_GAME_VERSION)) { mcd_error(res, 409, "game_version", "The game has another version"); return; }
    if (!mcd_update_hold()) { mcd_error(res, 409, "updating", "mcd2-server is being updated"); return; }
#ifdef __PROSPERO__
    pthread_mutex_lock(&lock);
    bool busy = !strcmp(state, "waiting");
    if (!busy) state = "waiting";
    pthread_mutex_unlock(&lock);
    pthread_t thread;
    if (!busy) {
        if (mcd_thread(&thread, start_game, NULL)) { set_state("failed"); mcd_error(res, 500, "launch", "Cannot start the game"); return; }
        pthread_detach(thread);
    }
    cJSON *obj = cJSON_CreateObject(); cJSON_AddStringToObject(obj, "launch", "waiting"); mcd_json(res, 202, obj);
#else
    mcd_error(res, 501, "launch", "PS5 required");
#endif
}
bool mcd_launch_route(const mcd_request *req, mcd_response *res) {
    bool is_status = !strcmp(req->path, "/status"), is_update = !strcmp(req->path, "/launcher/update");
    if (!is_status && !is_update && strcmp(req->path, "/launcher/start")) return false;
    const char *method = is_status ? "GET" : "POST";
    if (strcmp(req->method, method)) mcd_error(res, 405, "method", is_status ? "GET required" : "POST required");
    else if (is_status) status(res);
    else if (is_update) {
        mcd_update_now();
        cJSON *obj = cJSON_CreateObject(); cJSON_AddStringToObject(obj, "update", mcd_update_state()); mcd_json(res, 202, obj);
    }
    else start(res);
    return true;
}
