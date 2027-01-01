#include "characters_internal.h"
#include "transport.h"

#include <errno.h>
#include <fcntl.h>
#include <float.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

/* File-local syscall fault injection; normal builds always use libc fsync. */
#ifdef MCD_CHARACTERS_TESTING
int mcd_characters_test_fsync(int fd);
int mcd_characters_test_random_hex(char *out, size_t size);
void mcd_characters_test_uuid(char out[37]);
int64_t mcd_characters_test_mono(void);
#define fsync(fd) mcd_characters_test_fsync(fd)
#define mcd_random_hex(out, size) mcd_characters_test_random_hex(out, size)
#define mcd_uuid(out) mcd_characters_test_uuid(out)
#define character_mono() mcd_characters_test_mono()
#endif

#define CHARACTERS "/spicewood/characters"
#define CHARACTER_ID CHARACTERS "/id/"
#define INDEX_FILE "index.json"
#define REV_MAX UINT64_C(9007199254740991) /* Largest exact cJSON integer. */
#define HERO_LIMIT 10
#define BACKUPS 10 /* per hero, from before sessions with others */
#ifdef MCD_CHARACTERS_TESTING
extern int mcd_characters_test_backup_seconds;
#define BACKUP_SECONDS mcd_characters_test_backup_seconds
#else
#define BACKUP_SECONDS 1800 /* so that many short sessions do not push out the good ones */
#endif
#define SAVE_SLOTS 3 /* Current, previous, and staging (without displacing either). */

pthread_mutex_t mcd_characters_lock = PTHREAD_MUTEX_INITIALIZER;
static int save_dir = -1;
static cJSON *index_json;
static bool index_unsynced;

struct character_grant {
    char host[MCD_ID_CAP], key[MCD_ID_CAP], session[MCD_ID_CAP];
    char token[MCD_TOKEN_CAP], incarnation[MCD_TOKEN_CAP];
    uint64_t first_revision, last_operation, last_operation_revision;
    int64_t deadline, retired_at;
    bool retired;
};
static struct character_grant grants[MCD_PEER_CHARACTERS_MAX];

#ifndef MCD_CHARACTERS_TESTING
static int64_t character_mono(void) {
    struct timespec now;
    return clock_gettime(CLOCK_MONOTONIC, &now) == 0 ? now.tv_sec : -1;
}
#else
void mcd_characters_test_restart(void) {
    pthread_mutex_lock(&mcd_characters_lock);
    memset(grants, 0, sizeof(grants));
    pthread_mutex_unlock(&mcd_characters_lock);
}
#endif

bool mcd_character_key(const char *id, char key[MCD_ID_CAP]) {
    if (!id || !*id) return false;
    for (size_t i = 0; i < MCD_ID_CAP; ++i) {
        unsigned char c = (unsigned char)id[i];
        if (!c) { key[i] = '\0'; return true; }
        if (c >= 'A' && c <= 'Z') c = (unsigned char)(c + 'a' - 'A');
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_'))
            return false;
        key[i] = (char)c;
    }
    return false;
}

static cJSON *field(const cJSON *obj, const char *name) {
    return cJSON_GetObjectItemCaseSensitive(obj, name);
}

static cJSON *records(const cJSON *index) { return field(index, "characters"); }
static cJSON *owned(const char *key) { return field(records(index_json), key); }
static bool deleted(const cJSON *record) { return cJSON_IsTrue(field(record, "deleted")); }
static bool active(const cJSON *record) { return record && !deleted(record); }

bool mcd_character_claimed_locked(const char *key) { return owned(key) != NULL; }

static bool add_owned(cJSON *obj, const char *name, cJSON *value) {
    bool ok = value && (name ? cJSON_AddItemToObject(obj, name, value)
                             : cJSON_AddItemToArray(obj, value));
    if (!ok) cJSON_Delete(value);
    return ok;
}

static bool set_owned(cJSON *obj, const char *name, cJSON *value) {
    if (!field(obj, name)) return add_owned(obj, name, value);
    if (value && cJSON_ReplaceItemInObjectCaseSensitive(obj, name, value)) return true;
    cJSON_Delete(value);
    return false;
}

static bool text_field(const cJSON *obj, const char *name) {
    return cJSON_IsString(field(obj, name));
}

static bool loadout_entry(const cJSON *obj) {
    return cJSON_IsObject(obj) && *mcd_js(obj, "type") && text_field(obj, "value");
}

static bool loadout_array(const cJSON *array) {
    if (!cJSON_IsArray(array)) return false;
    cJSON *entry;
    cJSON_ArrayForEach(entry, array) if (!loadout_entry(entry)) return false;
    return true;
}

static const char *player_type(const char *value) {
    static const char prefix[] = "EPlayerType::";
    if (!strncmp(value, prefix, sizeof(prefix) - 1)) value += sizeof(prefix) - 1;
    if (!strcmp(value, "PLAYER")) return "PLAYER";
    if (!strcmp(value, "GUEST")) return "GUEST";
    return NULL;
}

static bool character_type(const char *value) {
    return !strcmp(value, "ONLINE") || !strcmp(value, "OFFLINE");
}

static bool record_metadata_valid(const cJSON *record) {
    return cJSON_IsObject(record) && character_type(mcd_js(record, "type")) &&
           player_type(mcd_js(record, "playerType")) && loadout_array(field(record, "loadout"));
}

static bool string_map(const cJSON *obj) {
    if (!cJSON_IsObject(obj)) return false;
    const cJSON *value;
    cJSON_ArrayForEach(value, obj) if (!cJSON_IsString(value)) return false;
    return true;
}

bool mcd_character_metadata_valid(const cJSON *json) {
    cJSON *sas = field(json, "sasUrl");
    char key[MCD_ID_CAP];
    return record_metadata_valid(json) && mcd_character_key(mcd_js(json, "id"), key) &&
           cJSON_IsObject(sas) && text_field(sas, "url") && text_field(sas, "path") &&
           text_field(sas, "permissions") && text_field(sas, "expiry") &&
           string_map(field(sas, "metadata"));
}

static bool integer_between(const cJSON *v, double min, double max) {
    return cJSON_IsNumber(v) && v->valuedouble >= min && v->valuedouble <= max &&
           v->valuedouble == trunc(v->valuedouble);
}

static bool cap_valid(const char *token) {
    return strlen(token) == MCD_TOKEN_CAP - 1 && strspn(token, "0123456789abcdef") == MCD_TOKEN_CAP - 1;
}

static bool index_valid(const cJSON *index) {
    const cJSON *chars = records(index);
    if (!cJSON_IsObject(index) || !cJSON_IsObject(chars)) return false;
    cJSON *entry;
    cJSON_ArrayForEach(entry, chars) {
        char key[MCD_ID_CAP];
        if (!cJSON_IsObject(entry) || !mcd_character_key(mcd_js(entry, "id"), key) ||
            strcmp(entry->string, key) || field(chars, key) != entry) return false;
        if (deleted(entry)) continue;
        if (!record_metadata_valid(entry) || !cap_valid(mcd_js(entry, "capability")) ||
            !integer_between(field(entry, "revision"), 0, (double)REV_MAX)) return false;
        if (field(entry, "rollbackSession") || field(entry, "rollbackRevision")) {
            char session[MCD_ID_CAP];
            if (!mcd_character_key(mcd_js(entry, "rollbackSession"), session) ||
                !cJSON_IsBool(field(entry, "rollbackReady")) ||
                !integer_between(field(entry, "rollbackRevision"), 0, field(entry, "revision")->valuedouble))
                return false;
        }
    }
    const cJSON *primary = field(index, "primary");
    if (!primary) return true;
    char key[MCD_ID_CAP];
    return cJSON_IsObject(primary) && mcd_character_key(mcd_js(primary, "characterId"), key) &&
           active(field(chars, key)) && !strcmp(mcd_js(field(chars, key), "type"), "ONLINE") &&
           *mcd_js(primary, "id") && *mcd_js(primary, "profileId") &&
           *mcd_js(primary, "createdAt") && *mcd_js(primary, "updatedAt");
}

static unsigned char *read_fd(int fd, size_t *size) {
    struct stat st;
    if (fstat(fd, &st) < 0) return NULL;
    if (!S_ISREG(st.st_mode) || st.st_uid != geteuid() || st.st_nlink != 1 ||
        (st.st_mode & 077) || st.st_size <= 0 || (uintmax_t)st.st_size > MCD_BODY_MAX) {
        errno = EINVAL;
        return NULL;
    }
    size_t total = (size_t)st.st_size;
    unsigned char *bytes = malloc(total);
    if (!bytes) return NULL;
    for (size_t at = 0; at < total;) {
        ssize_t n = read(fd, bytes + at, total - at);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) { if (!n) errno = EIO; free(bytes); return NULL; }
        at += (size_t)n;
    }
    *size = total;
    return bytes;
}

static cJSON *parse_bytes(unsigned char *data, size_t size) {
    return mcd_parse_json(data, size);
}

int mcd_characters_init(void) {
    int root = mcd_open_dir(mcd_cfg.data_dir, 0777);
    if (root < 0) return -1;
    int dir = -1;
    if (fchmod(root, 0777) == 0 &&
        (mkdirat(root, "characters", 0700) == 0 || errno == EEXIST) && fsync(root) == 0)
        dir = openat(root, "characters", O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
    close(root);
    if (dir < 0) return -1;
    cJSON *index = NULL;
    struct stat st;
    if (fstat(dir, &st) < 0 || st.st_uid != geteuid() ||
        fchmod(dir, 0700) < 0 || fsync(dir) < 0) goto fail;
    int fd = openat(dir, INDEX_FILE, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
    if (fd >= 0) {
        size_t size;
        unsigned char *data = read_fd(fd, &size);
        close(fd);
        if (data) { index = parse_bytes(data, size); free(data); }
    } else if (errno == ENOENT) {
        index = cJSON_CreateObject();
        if (!cJSON_AddObjectToObject(index, "characters")) goto fail;
    }
    if (!index_valid(index)) goto fail;
    pthread_mutex_lock(&mcd_characters_lock);
    if (save_dir >= 0) close(save_dir);
    save_dir = dir;
    cJSON_Delete(index_json);
    index_json = index;
    index_unsynced = false;
    pthread_mutex_unlock(&mcd_characters_lock);
    return 0;
fail:
    cJSON_Delete(index);
    close(dir);
    return -1;
}

/* -1 before rename; +1 after rename but before directory durability. A caller
   publishing metadata must adopt a renamed index even if its fsync failed. */
static int write_file(const char *name, const void *buf, size_t size) {
    char suffix[33], staging[48];
    if (mcd_random_hex(suffix, 16) < 0) return -1;
    snprintf(staging, sizeof(staging), ".tmp-%s", suffix);
    int fd = openat(save_dir, staging, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
    if (fd < 0) return -1;
    bool ok = true;
    for (size_t at = 0; at < size;) {
        ssize_t n = write(fd, (const unsigned char *)buf + at, size - at);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) { ok = false; break; }
        at += (size_t)n;
    }
    if (ok) ok = fchmod(fd, 0600) == 0 && fsync(fd) == 0;
    if (close(fd) < 0) ok = false;
    if (!ok || renameat(save_dir, staging, save_dir, name) < 0) {
        unlinkat(save_dir, staging, 0);
        return -1;
    }
    return fsync(save_dir) == 0 ? 0 : 1;
}

static int write_index(const cJSON *index) {
    char *json = cJSON_PrintUnformatted(index);
    if (!json) return -1;
    size_t size = strlen(json);
    int result = size <= MCD_BODY_MAX ? write_file(INDEX_FILE, json, size) : -1;
    cJSON_free(json);
    if (result >= 0) index_unsynced = result != 0;
    return result;
}

/* A failed directory sync after rename leaves the new index visible in memory.
   Idempotent retries must finish that commit before acknowledging success. */
static bool sync_index(void) {
    if (!index_unsynced) return true;
    if (fsync(save_dir) < 0) return false;
    index_unsynced = false;
    return true;
}

/* Takes ownership and adopts next iff publication reached rename. */
static bool commit_index(cJSON *next) {
    int result = write_index(next);
    if (result < 0) cJSON_Delete(next);
    else { cJSON_Delete(index_json); index_json = next; }
    return result == 0;
}

static void blob_name(char out[MCD_ID_CAP + 12], const char *key, uint64_t revision) {
    snprintf(out, MCD_ID_CAP + 12, "%s.blob.%u", key, (unsigned)(revision % SAVE_SLOTS));
}

static uint64_t revision(const cJSON *entry) {
    return (uint64_t)field(entry, "revision")->valuedouble;
}

/* Called only for a published revision. ENOENT here is corruption, not new. */
static int open_blob(const char *key, uint64_t rev) {
    char name[MCD_ID_CAP + 12];
    blob_name(name, key, rev);
    return openat(save_dir, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
}

static bool purge_blobs(const char *key) {
    bool ok = true;
    for (unsigned i = 0; i < SAVE_SLOTS; ++i) {
        char name[MCD_ID_CAP + 12];
        blob_name(name, key, i);
        if (unlinkat(save_dir, name, 0) < 0 && errno != ENOENT) ok = false;
    }
    char start[MCD_ID_CAP + 24];
    snprintf(start, sizeof(start), "%s.session-start", key);
    if (unlinkat(save_dir, start, 0) < 0 && errno != ENOENT) ok = false;
    for (int i = 0; i < BACKUPS; ++i) {
        snprintf(start, sizeof(start), "%s.backup-%d", key, i);
        if (unlinkat(save_dir, start, 0) < 0 && errno != ENOENT) ok = false;
    }
    return ok;
}

static bool digit(unsigned char c) { return c >= '0' && c <= '9'; }

/* cJSON accepts some non-JSON strtod forms. Check number tokens, JSON
   whitespace and nesting first; mcd_parse_body handles encoding and grammar. */
static bool bounded_syntax(const unsigned char *bytes, size_t size) {
    unsigned depth = 0;
    bool quoted = false;
    for (size_t i = 0; i < size; ++i) {
        unsigned char c = bytes[i];
        if (quoted) {
            if (c == '\\') ++i;
            else if (c == '"') quoted = false;
        } else if (c == '"') quoted = true;
        else if (c == '[' || c == '{') { if (++depth > 128) return false; }
        else if (c == ']' || c == '}') { if (!depth) return false; --depth; }
        else if (c == '-' || digit(c)) {
            size_t end = i + (c == '-');
            if (end == size || !digit(bytes[end])) return false;
            if (bytes[end++] != '0') while (end < size && digit(bytes[end])) ++end;
            if (end < size && bytes[end] == '.') {
                ++end;
                if (end == size || !digit(bytes[end])) return false;
                while (end < size && digit(bytes[end])) ++end;
            }
            if (end < size && (bytes[end] == 'e' || bytes[end] == 'E')) {
                ++end;
                if (end < size && (bytes[end] == '+' || bytes[end] == '-')) ++end;
                if (end == size || !digit(bytes[end])) return false;
                while (end < size && digit(bytes[end])) ++end;
            }
            if (end < size && !strchr(" \t\r\n,]}", bytes[end])) return false;
            i = end - 1;
        } else if (c < 0x20 && c != '\t' && c != '\n' && c != '\r') return false;
    }
    return depth == 0 && !quoted;
}

static bool save_shape(const cJSON *json) {
    if (!cJSON_IsObject(json) || !json->child) return false; /* {} is a new hero in the game. */
    cJSON *item;
    cJSON_ArrayForEach(item, json) {
        if (!strcasecmp(item->string, "SerializeMeta")) {
            if (!cJSON_IsObject(item)) return false;
            cJSON *member;
            cJSON_ArrayForEach(member, item) {
                const char *name = member->string;
                if (!strcasecmp(name, "HardFormat") && !cJSON_IsString(member)) return false;
                if ((!strcasecmp(name, "InternalVersion") || !strcasecmp(name, "SoftVersion")) &&
                    !integer_between(member, INT32_MIN, INT32_MAX)) return false;
                if (!strcasecmp(name, "FormatHash") && !integer_between(member, 0, UINT32_MAX))
                    return false;
            }
        } else if (!strcasecmp(item->string, "CharacterSaveV1")) {
            static const char *const sections[] = {"Metadata", "Ability", "Achievements",
                "CollectionsStats", "Cosmetics", "Inventory", "LootProgression", "Quest",
                "WorldExploration"};
            if (!cJSON_IsObject(item)) return false;
            cJSON *member;
            cJSON_ArrayForEach(member, item) {
                if (cJSON_IsObject(member)) continue;
                for (size_t i = 0; i < sizeof(sections) / sizeof(sections[0]); ++i)
                    if (!strcasecmp(member->string, sections[i])) return false;
            }
        }
    }
    return true;
}

/* Syntax bounds nesting to 128. Check every parsed numeric node, including
   unknown future fields; strtod overflow otherwise survives in the raw blob. */
static bool finite_numbers(const cJSON *node) {
    for (; node; node = node->next) {
        if (cJSON_IsNumber(node) &&
            !(node->valuedouble >= -DBL_MAX && node->valuedouble <= DBL_MAX)) return false;
        if (node->child && !finite_numbers(node->child)) return false;
    }
    return true;
}

bool mcd_character_save_valid(const unsigned char *body, size_t size) {
    if (!body || !size || size > MCD_BODY_MAX || !bounded_syntax(body, size)) return false;
    cJSON *json = mcd_parse_json(body, size);
    bool valid = save_shape(json) && finite_numbers(json);
    cJSON_Delete(json);
    return valid;
}

static const char *const core_quests[] = {"CA00", "CA01", "CA01_B", "CA02", "CA02_C", "CA02_B", "CA03", "CA04",
                                          "CA07", "CA05", "CA06", "CA08", "CA08_B", "CA09", "CA10"};
static int completed_story(const cJSON *save) {
    bool done[sizeof(core_quests) / sizeof(*core_quests)] = {false};
    int count = 0;
    const cJSON *quest;
    cJSON_ArrayForEach(quest, field(field(save, "quest"), "Quests"))
        for (size_t i = 0; i < sizeof(done) / sizeof(*done); ++i)
            if (!done[i] && !strcmp(mcd_js(quest, "QuestName"), core_quests[i]) && !strcmp(mcd_js(quest, "State"), "Completed")) {
                done[i] = true; ++count;
            }
    return count;
}

/* The game reads names without regard to case. */
static const cJSON *named(const cJSON *obj, const char *name) { return cJSON_GetObjectItem(obj, name); }

/* So much work, and no more, for one save: the lists of cJSON have to be searched from the start. */
#define CHECK_STEPS 20000000u

/* A name that comes twice could hide the value that the game takes behind the one that we check. */
static bool unique_names(const cJSON *node, unsigned *steps) {
    for (const cJSON *item = node->child; item; item = item->next) {
        if (cJSON_IsObject(node))
            for (const cJSON *other = item->next; other; other = other->next)
                if (!*steps || !--*steps || !strcasecmp(item->string, other->string)) return false;
        if (item->child && !unique_names(item, steps)) return false;
    }
    return true;
}

static bool same_kind(const cJSON *a, const cJSON *b) {
    return cJSON_IsBool(a) ? cJSON_IsBool(b) : (a->type & 0xff) == (b->type & 0xff);
}
/* Everything that the old save has too is of the same kind in the new one. */
static bool same_kinds(const cJSON *old, const cJSON *new, unsigned *steps) {
    if (!same_kind(old, new)) return false;
    const cJSON *item, *next = new->child;
    if (cJSON_IsObject(old)) cJSON_ArrayForEach(item, old) {
        const cJSON *other = next; /* nearly always in the same order */
        if (!other || strcasecmp(other->string, item->string))
            for (other = new->child; other && strcasecmp(other->string, item->string); other = other->next)
                if (!*steps || !--*steps) return false;
        if (!other) continue;
        next = other->next;
        if (!same_kinds(item, other, steps)) return false;
    }
    if (cJSON_IsArray(old) && old->child) cJSON_ArrayForEach(item, new) {
        const cJSON *like = old->child;
        while (like && !same_kind(like, item)) { if (!*steps || !--*steps) return false; like = like->next; }
        if (!like || !same_kinds(like, item, steps)) return false;
    }
    return true;
}
static bool has_all(const cJSON *old, const cJSON *new) {
    const cJSON *item;
    cJSON_ArrayForEach(item, old) if (!named(new, item->string)) return false;
    return true;
}

static double attribute(const cJSON *save, const char *name) {
    const cJSON *a;
    double value = -1;
    cJSON_ArrayForEach(a, named(named(save, "Ability"), "Attributes")) {
        const cJSON *now = named(a, "CurrentValue");
        if (!strcasecmp(mcd_js(a, "AttributeName"), name) && cJSON_IsNumber(now)) value = value < 0 ? now->valuedouble : fmin(value, now->valuedouble);
    }
    return value;
}

/* A host sends back the hero that played with it. Why this save would damage the hero, or NULL. Rules
 * only for what never happens in an honest game: a refused save costs the progress of the session. */
static const char *harm(const char *key, const unsigned char *before, size_t before_size,
                        const unsigned char *after, size_t after_size) {
    const char *why = NULL;
    if (after_size > 1024 * 1024 && after_size / 4 > before_size) return "far too large";
    cJSON *o = mcd_parse_json(before, before_size), *n = mcd_parse_json(after, after_size);
    const cJSON *old = named(o, "CharacterSaveV1"), *new = named(n, "CharacterSaveV1"), *item, *toggle;
    unsigned steps = CHECK_STEPS;
    if (!old) goto done; /* nothing to compare with */
    if (!new || !unique_names(n, &steps) || !same_kinds(o, n, &steps)) { why = "another structure"; goto done; }
    /* The game does not load a hero of a version or with a part that it does not know. */
    const cJSON *format = named(n, "SerializeMeta");
    cJSON_ArrayForEach(item, named(o, "SerializeMeta")) {
        const cJSON *other = named(format, item->string);
        if (!other || strcmp(mcd_js(named(o, "SerializeMeta"), item->string), mcd_js(format, other->string)) ||
            (cJSON_IsNumber(item) && item->valuedouble != other->valuedouble)) { why = "another format"; goto done; }
    }
    if (!has_all(old, new)) { why = "a part is missing"; goto done; }
    cJSON_ArrayForEach(item, old) if (cJSON_IsObject(item) && !has_all(item, named(new, item->string))) { why = "a part is missing"; goto done; }
    const cJSON *was = named(old, "MetaData"), *is = named(new, "MetaData");
    cJSON_ArrayForEach(item, named(is, "ReleaseToggles")) {
        bool known = false;
        cJSON_ArrayForEach(toggle, named(was, "ReleaseToggles")) known |= cJSON_IsString(toggle) && cJSON_IsString(item) && !strcmp(toggle->valuestring, item->valuestring);
        if (!known) { why = "another format"; goto done; }
    }
    char id[MCD_ID_CAP];
    if (mcd_character_key(mcd_js(was, "CharacterId"), id) && !strcmp(id, key) &&
        (!mcd_character_key(mcd_js(is, "CharacterId"), id) || strcmp(id, key))) { why = "another hero"; goto done; }
    const cJSON *level = named(was, "Level"), *now = named(is, "Level");
    if ((cJSON_IsNumber(level) && (now->valuedouble < level->valuedouble || now->valuedouble > 100)) ||
        attribute(new, "Level") < attribute(old, "Level")) { why = "the level went down"; goto done; }
    if (completed_story(new) < completed_story(old)) { why = "the story went back"; goto done; }
    const cJSON *items = named(named(old, "Inventory"), "Entries");
    if (items && items->child) {
        const cJSON *left = named(named(new, "Inventory"), "Entries");
        if (!left->child) why = "the inventory is empty";
        cJSON_ArrayForEach(item, left) if (!has_all(items->child, item)) { why = "an item is not complete"; break; }
    }
done:
    cJSON_Delete(o); cJSON_Delete(n);
    return why;
}

static unsigned char *read_blob(int fd, size_t *size) {
    if (fd < 0) return NULL;
    unsigned char *bytes = read_fd(fd, size);
    close(fd);
    if (bytes && !mcd_character_save_valid(bytes, *size)) { free(bytes); return NULL; }
    return bytes;
}

static const unsigned char *find_text(const unsigned char *from, const unsigned char *end, const char *text) {
    size_t n = strlen(text);
    for (; (size_t)(end - from) >= n; ++from) if (!memcmp(from, text, n)) return from;
    return NULL;
}

static bool gameplay_tag(const char *value) {
    return *value && strlen(value) < 128 &&
           strspn(value, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.") == strlen(value);
}

/* A listen host dresses the in-world body from the save, while menus use the
 * loadout: only the absent dedicated-server cosmetics subsystem merges them.
 * Serve the selected tags inside the save; the stored revision is unchanged. */
static void wear_loadout(unsigned char **bytes, size_t *size, const cJSON *loadout) {
    static const char map[] = "\"Cosmetics\":{\"Cosmetics\":{";
    cJSON *slot;
    cJSON_ArrayForEach(slot, loadout) {
        const char *type = mcd_js(slot, "type"), *value = mcd_js(slot, "value");
        if (!gameplay_tag(type) || !gameplay_tag(value)) continue;
        const unsigned char *end = *bytes + *size, *at = find_text(*bytes, end, map);
        const unsigned char *stop = at ? find_text(at, end, "}}") : NULL;
        char key[160];
        snprintf(key, sizeof(key), "\"%s\":{\"TypeTag\":\"", type);
        at = stop ? find_text(at + sizeof(map) - 1, stop, key) : NULL;
        if (!at) continue;
        at += strlen(key);
        const unsigned char *close = find_text(at, stop, "\"");
        if (!close) continue;
        size_t head = (size_t)(at - *bytes), tail = (size_t)(end - close), n = strlen(value);
        unsigned char *next = malloc(head + n + tail);
        if (!next) return;
        memcpy(next, *bytes, head);
        memcpy(next + head, value, n);
        memcpy(next + head + n, close, tail);
        free(*bytes);
        *bytes = next;
        *size = head + n + tail;
    }
}

static void internal(mcd_response *res) { mcd_error(res, 500, "INTERNAL", "Character storage unavailable"); }
static void invalid(mcd_response *res) { mcd_error(res, 400, "INVALID_STATE", "Invalid character request"); }
static void missing(mcd_response *res) { mcd_error(res, 404, "CHARACTER_NOT_FOUND", "Character not found"); }
static void forbidden(mcd_response *res) { mcd_error(res, 403, "NOT_CHARACTER_OWNER", "Character access denied"); }

cJSON *mcd_character_sas(const char *id, const char *capability) {
    cJSON *sas = cJSON_CreateObject();
    char url[256];
    snprintf(url, sizeof(url), "http://127.0.0.1:%d" MCD_BLOB_PATH "%s?token=%s", mcd_cfg.port, id, capability);
    if (sas && cJSON_AddStringToObject(sas, "url", url) && cJSON_AddStringToObject(sas, "path", id) &&
        cJSON_AddStringToObject(sas, "permissions", "rw") &&
        cJSON_AddStringToObject(sas, "expiry", MCD_CHARACTER_EXPIRY) &&
        cJSON_AddObjectToObject(sas, "metadata")) return sas;
    cJSON_Delete(sas);
    return NULL;
}

static cJSON *metadata(const cJSON *entry) {
    const char *id = mcd_js(entry, "id");
    cJSON *obj = cJSON_CreateObject();
    if (obj && cJSON_AddStringToObject(obj, "id", id) &&
        cJSON_AddStringToObject(obj, "type", mcd_js(entry, "type")) &&
        cJSON_AddStringToObject(obj, "playerType", player_type(mcd_js(entry, "playerType"))) &&
        add_owned(obj, "loadout", cJSON_Duplicate(field(entry, "loadout"), true)) &&
        add_owned(obj, "sasUrl", mcd_character_sas(id, mcd_js(entry, "capability")))) return obj;
    cJSON_Delete(obj);
    return NULL;
}

static cJSON *new_record(const char *id, const char *type, const char *player, cJSON *loadout, uint64_t rev) {
    char cap[MCD_TOKEN_CAP];
    cJSON *entry = cJSON_CreateObject();
    if (entry && mcd_random_hex(cap, 32) == 0 && cJSON_AddStringToObject(entry, "id", id) &&
        cJSON_AddStringToObject(entry, "type", type) && cJSON_AddStringToObject(entry, "playerType", player) &&
        cJSON_AddStringToObject(entry, "capability", cap) && cJSON_AddNumberToObject(entry, "revision", (double)rev)) {
        if (add_owned(entry, "loadout", loadout)) return entry;
    } else cJSON_Delete(loadout);
    cJSON_Delete(entry);
    return NULL;
}

static bool at_limit(const char *type, const char *player) {
    unsigned count = 0;
    cJSON *entry;
    cJSON_ArrayForEach(entry, records(index_json)) {
        if (active(entry) && !strcmp(mcd_js(entry, "type"), type) &&
            !strcmp(player_type(mcd_js(entry, "playerType")), player) && ++count >= HERO_LIMIT) return true;
    }
    return false;
}

static void limit_reached(mcd_response *res) {
    mcd_error(res, 409, "CHARACTER_LIMIT_REACHED", "Character limit reached");
}

/* Takes ownership of entry. A clone's first revision is staged before publishing. */
static void publish_character(const char *key, cJSON *entry, const void *blob, size_t size, mcd_response *res) {
    if (!entry) { internal(res); return; }
    cJSON *out = metadata(entry);
    cJSON *next = out ? cJSON_Duplicate(index_json, true) : NULL;
    if (!next) { cJSON_Delete(entry); cJSON_Delete(out); internal(res); return; }
    if (!set_owned(records(next), key, entry)) { cJSON_Delete(next); cJSON_Delete(out); internal(res); return; }
    if (blob) {
        char name[MCD_ID_CAP + 12];
        blob_name(name, key, 1);
        if (write_file(name, blob, size) != 0) {
            cJSON_Delete(next); cJSON_Delete(out); internal(res); return;
        }
    }
    if (!commit_index(next)) { cJSON_Delete(out); internal(res); return; }
    mcd_json(res, 200, out);
}

static void create_character(const cJSON *body, bool offline, mcd_response *res) {
    char key[MCD_ID_CAP];
    const char *id = mcd_js(body, "id");
    const char *player = player_type(mcd_js(body, "playerType"));
    const cJSON *data = field(body, "data"), *skin = field(body, "skin");
    if (!mcd_character_key(id, key) || !player ||
        (data && (!cJSON_IsString(data) || *data->valuestring)) || (skin && !cJSON_IsString(skin))) {
        invalid(res); return;
    }
    const char *type = offline ? "OFFLINE" : "ONLINE";
    pthread_mutex_lock(&mcd_characters_lock);
    cJSON *entry = owned(key);
    if (mcd_peer_claimed_locked(key)) forbidden(res);
    else if (entry && (!offline || active(entry))) {
        if (!offline) {
            if (active(entry) && !strcmp(mcd_js(entry, "type"), type) &&
                !strcmp(player_type(mcd_js(entry, "playerType")), player) && revision(entry) == 0) {
                if (!sync_index()) internal(res);
                else mcd_json(res, 200, metadata(entry));
            } else mcd_error(res, 409, "RESOURCE_ALREADY_EXISTS", "Character ID already exists");
        } else if (strcmp(mcd_js(entry, "type"), type))
            mcd_error(res, 409, "CHARACTER_HAS_WRONG_TYPE", "Character is not offline");
        else if (strcmp(player_type(mcd_js(entry, "playerType")), player))
            mcd_error(res, 409, "CHARACTER_HAS_WRONG_PLAYER_TYPE", "Player type does not match");
        else if (!sync_index()) internal(res);
        else mcd_json(res, 200, metadata(entry));
    } else if (at_limit(type, player)) limit_reached(res);
    else {
        cJSON *loadout = cJSON_CreateArray();
        if (loadout && !offline && skin && *skin->valuestring) {
            cJSON *slot = cJSON_CreateObject();
            if (!slot || !cJSON_AddStringToObject(slot, "type", "SW.Skin") ||
                !cJSON_AddStringToObject(slot, "value", skin->valuestring)) {
                cJSON_Delete(slot);
                cJSON_Delete(loadout); loadout = NULL;
            } else if (!add_owned(loadout, NULL, slot)) { cJSON_Delete(loadout); loadout = NULL; }
        }
        const char *spelling = entry ? mcd_js(entry, "id") : id;
        publish_character(key, new_record(spelling, type, player, loadout, 0), NULL, 0, res);
    }
    pthread_mutex_unlock(&mcd_characters_lock);
}

static void clone_character(const cJSON *body, mcd_response *res) {
    char source[MCD_ID_CAP], cap[MCD_TOKEN_CAP];
    if (!mcd_character_key(mcd_js(body, "id"), source)) { invalid(res); return; }
    pthread_mutex_lock(&mcd_characters_lock);
    const cJSON *entry = owned(source);
    if (!active(entry)) { pthread_mutex_unlock(&mcd_characters_lock); missing(res); return; }
    uint64_t rev = revision(entry);
    const char *player = player_type(mcd_js(entry, "playerType"));
    int fd = rev ? open_blob(source, rev) : -1;
    if (rev && fd < 0) { pthread_mutex_unlock(&mcd_characters_lock); internal(res); return; }
    cJSON *loadout = cJSON_Duplicate(field(entry, "loadout"), true);
    snprintf(cap, sizeof(cap), "%s", mcd_js(entry, "capability"));
    pthread_mutex_unlock(&mcd_characters_lock);

    size_t size = 0;
    unsigned char *blob = rev ? read_blob(fd, &size) : NULL;
    if (rev && !blob) { cJSON_Delete(loadout); internal(res); return; }
    char id[37] = "", key[MCD_ID_CAP];
    mcd_uuid(id);
    if (!*id) { cJSON_Delete(loadout); free(blob); internal(res); return; }
    pthread_mutex_lock(&mcd_characters_lock);
    entry = owned(source);
    if (!active(entry) || !mcd_secret_equal(cap, mcd_js(entry, "capability"))) missing(res);
    else if (at_limit("ONLINE", player)) limit_reached(res);
    else if (!mcd_character_key(id, key) || owned(key) || mcd_peer_claimed_locked(key)) internal(res);
    else {
        publish_character(key, new_record(id, "ONLINE", player, loadout, rev ? 1 : 0), blob, size, res);
        loadout = NULL;
    }
    pthread_mutex_unlock(&mcd_characters_lock);
    cJSON_Delete(loadout);
    free(blob);
}

static cJSON *tombstone(const char *id) {
    cJSON *entry = cJSON_CreateObject();
    if (entry && cJSON_AddStringToObject(entry, "id", id) && cJSON_AddBoolToObject(entry, "deleted", true))
        return entry;
    cJSON_Delete(entry);
    return NULL;
}

static void delete_character(const char *id, const char *key, mcd_response *res) {
    pthread_mutex_lock(&mcd_characters_lock);
    const cJSON *entry = owned(key);
    if (mcd_peer_claimed_locked(key)) { forbidden(res); goto done; }
    if (!deleted(entry)) {
        cJSON *next = cJSON_Duplicate(index_json, true);
        if (!next || !set_owned(records(next), key, tombstone(entry ? mcd_js(entry, "id") : id))) {
            cJSON_Delete(next); internal(res); goto done;
        }
        if (!strcasecmp(mcd_js(field(next, "primary"), "characterId"), id))
            cJSON_DeleteItemFromObjectCaseSensitive(next, "primary");
        if (!commit_index(next)) { internal(res); goto done; }
    }
    if (!purge_blobs(key) || fsync(save_dir) < 0) internal(res);
    else mcd_empty(res, 200);
done:
    pthread_mutex_unlock(&mcd_characters_lock);
}

static void delete_all(mcd_response *res) {
    pthread_mutex_lock(&mcd_characters_lock);
    cJSON *entry;
    bool changed = false;
    cJSON_ArrayForEach(entry, records(index_json)) if (active(entry)) { changed = true; break; }
    if (changed) {
        cJSON *next = cJSON_CreateObject();
        cJSON *chars = cJSON_AddObjectToObject(next, "characters");
        if (!chars) { cJSON_Delete(next); internal(res); goto done; }
        cJSON_ArrayForEach(entry, records(index_json)) {
            if (!add_owned(chars, entry->string, tombstone(mcd_js(entry, "id")))) {
                cJSON_Delete(next); internal(res); goto done;
            }
        }
        if (!commit_index(next)) { internal(res); goto done; }
    }
    bool ok = true;
    cJSON_ArrayForEach(entry, records(index_json)) if (!purge_blobs(entry->string)) ok = false;
    if (!ok || fsync(save_dir) < 0) internal(res);
    else mcd_empty(res, 200);
done:
    pthread_mutex_unlock(&mcd_characters_lock);
}

static void party_changed(void *arg) { (void)arg; mcd_party_character_changed(); }

static void primary_character(const cJSON *body, mcd_response *res) {
    char key[MCD_ID_CAP];
    if (!mcd_character_key(mcd_js(body, "characterId"), key) || strcmp(mcd_js(body, "userType"), "MAIN")) {
        invalid(res); return;
    }
    pthread_mutex_lock(&mcd_characters_lock);
    const cJSON *entry = owned(key), *previous = field(index_json, "primary");
    if (!active(entry)) missing(res);
    else if (strcmp(mcd_js(entry, "type"), "ONLINE"))
        mcd_error(res, 409, "CHARACTER_HAS_WRONG_TYPE", "Primary character must be online");
    else if (!strcasecmp(mcd_js(previous, "characterId"), mcd_js(entry, "id"))) {
        if (!sync_index()) internal(res);
        else {
            mcd_json(res, 200, cJSON_Duplicate(previous, true));
            if (res->status == 200) res->after_send = party_changed;
        }
    } else {
        char timestamp[32];
        mcd_iso_time(timestamp);
        cJSON *out = cJSON_CreateObject();
        if (!out || !cJSON_AddStringToObject(out, "id", mcd_self.id) ||
            !cJSON_AddStringToObject(out, "characterId", mcd_js(entry, "id")) ||
            !cJSON_AddStringToObject(out, "profileId", mcd_self.id) ||
            !cJSON_AddStringToObject(out, "updatedAt", timestamp) ||
            !cJSON_AddStringToObject(out, "createdAt", previous ? mcd_js(previous, "createdAt") : timestamp)) {
            cJSON_Delete(out); internal(res); goto done;
        }
        cJSON *next = cJSON_Duplicate(index_json, true);
        if (!next || !set_owned(next, "primary", cJSON_Duplicate(out, true))) {
            cJSON_Delete(out); cJSON_Delete(next); internal(res); goto done;
        }
        if (!commit_index(next)) { cJSON_Delete(out); internal(res); goto done; }
        mcd_json(res, 200, out);
        if (res->status == 200) res->after_send = party_changed;
    }
done:
    pthread_mutex_unlock(&mcd_characters_lock);
}

cJSON *mcd_character_selected(void) {
    pthread_mutex_lock(&mcd_characters_lock);
    char key[MCD_ID_CAP];
    cJSON *out = NULL;
    if (mcd_character_key(mcd_js(field(index_json, "primary"), "characterId"), key)) {
        const cJSON *entry = owned(key);
        if (active(entry)) out = metadata(entry);
    }
    pthread_mutex_unlock(&mcd_characters_lock);
    return out;
}

void mcd_character_traits(int *story, int *level, int *difficulty, char area[MCD_AREA_CAP]) {
    char key[MCD_ID_CAP];
    int fd = -1;
    *story = 0; *level = 1; *difficulty = 1; area[0] = 0;
    pthread_mutex_lock(&mcd_characters_lock);
    if (mcd_character_key(mcd_js(field(index_json, "primary"), "characterId"), key)) {
        const cJSON *entry = owned(key);
        uint64_t rev = active(entry) ? revision(entry) : 0;
        if (rev) fd = open_blob(key, rev);
    }
    pthread_mutex_unlock(&mcd_characters_lock);
    size_t size = 0;
    unsigned char *bytes = read_blob(fd, &size);
    cJSON *o = bytes ? mcd_parse_json(bytes, size) : NULL;
    free(bytes);
    const cJSON *save = field(o, "CharacterSaveV1"), *meta = field(save, "MetaData");
    *story = completed_story(save);
    const cJSON *number = field(meta, "Level");
    if (cJSON_IsNumber(number)) *level = number->valueint < 1 ? 1 : number->valueint > 100 ? 100 : number->valueint;
    const char *place = mcd_js(meta, "CurrentLocation");
    size_t length = strlen(place);
    if (length > 8 && length < MCD_AREA_CAP && !strncmp(place, "SW.Area.", 8) &&
        strspn(place, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.") == length) strcpy(area, place);
    /* "None" until the player has chosen one. */
    const char *setting = mcd_js(meta, "CurrentDifficulty");
    if (strstr(setting, "Low")) *difficulty = 0;
    if (strstr(setting, "High")) *difficulty = 2;
    cJSON_Delete(o);
}

static void update_loadout(const cJSON *body, mcd_response *res) {
    char key[MCD_ID_CAP];
    const cJSON *slot = field(body, "loadout");
    if (!mcd_character_key(mcd_js(body, "characterId"), key) || !loadout_entry(slot)) { invalid(res); return; }
    pthread_mutex_lock(&mcd_characters_lock);
    const cJSON *entry = owned(key);
    if (!active(entry)) missing(res);
    else if (strcmp(mcd_js(entry, "type"), "ONLINE"))
        mcd_error(res, 409, "CHARACTER_HAS_WRONG_TYPE", "Loadout requires an online character");
    else {
        cJSON *next = cJSON_Duplicate(index_json, true);
        cJSON *array = field(field(records(next), key), "loadout");
        cJSON *old = NULL;
        cJSON_ArrayForEach(old, array) if (!strcmp(mcd_js(old, "type"), mcd_js(slot, "type"))) break;
        cJSON *replace = cJSON_Duplicate(slot, true);
        bool ok = false;
        if (array && replace) {
            ok = old ? cJSON_ReplaceItemViaPointer(array, old, replace) : cJSON_AddItemToArray(array, replace);
        }
        if (!ok) { cJSON_Delete(replace); cJSON_Delete(next); internal(res); }
        else if (!commit_index(next)) internal(res);
        else { mcd_empty(res, 200); res->after_send = party_changed; }
    }
    pthread_mutex_unlock(&mcd_characters_lock);
}

static void list_characters(mcd_response *res) {
    cJSON *out = cJSON_CreateObject();
    cJSON *array = cJSON_AddArrayToObject(out, "characters");
    if (!array) { cJSON_Delete(out); internal(res); return; }
    pthread_mutex_lock(&mcd_characters_lock);
    cJSON *entry;
    cJSON_ArrayForEach(entry, records(index_json)) {
        if (active(entry) && !add_owned(array, NULL, metadata(entry))) {
            cJSON_Delete(out); out = NULL; break;
        }
    }
    pthread_mutex_unlock(&mcd_characters_lock);
    if (out) mcd_json(res, 200, out);
    else internal(res);
}

static void list_unknown(const cJSON *body, mcd_response *res) {
    cJSON *ids = field(body, "characterIds"), *id;
    if (!cJSON_IsArray(ids)) { invalid(res); return; }
    cJSON *out = cJSON_CreateObject();
    cJSON *array = cJSON_AddArrayToObject(out, "characterIds");
    if (!array) { cJSON_Delete(out); internal(res); return; }
    pthread_mutex_lock(&mcd_characters_lock);
    cJSON_ArrayForEach(id, ids) {
        char key[MCD_ID_CAP];
        if (!cJSON_IsString(id) || !mcd_character_key(id->valuestring, key)) {
            invalid(res); goto fail;
        }
        if (!deleted(owned(key)) && !add_owned(array, NULL, cJSON_CreateString(id->valuestring))) {
            internal(res); goto fail;
        }
    }
    pthread_mutex_unlock(&mcd_characters_lock);
    mcd_json(res, 200, out);
    return;
fail:
    pthread_mutex_unlock(&mcd_characters_lock);
    cJSON_Delete(out);
}

static bool get_metadata(const char *key, bool allow_peer, mcd_response *res) {
    pthread_mutex_lock(&mcd_characters_lock);
    const cJSON *entry = owned(key);
    bool found = active(entry), claimed = entry != NULL;
    cJSON *out = found ? metadata(entry) : NULL;
    pthread_mutex_unlock(&mcd_characters_lock);
    if (!claimed && allow_peer) return false;
    if (!found) missing(res);
    else if (out) mcd_json(res, 200, out);
    else internal(res);
    return true;
}

static bool commit_blob(const char *key, cJSON *entry, const void *data, size_t size) {
    uint64_t rev = revision(entry);
    char name[MCD_ID_CAP + 12];
    blob_name(name, key, rev + 1);
    if (rev == REV_MAX || write_file(name, data, size) != 0) return false;
    cJSON *number = field(entry, "revision");
    cJSON_SetNumberValue(number, (double)(rev + 1));
    int result = write_index(index_json);
    if (result < 0) cJSON_SetNumberValue(number, (double)rev);
    return result == 0;
}

static bool serve_blob(const mcd_request *req, const char *key, mcd_response *res) {
    char capability[MCD_TOKEN_CAP] = "";
    pthread_mutex_lock(&mcd_characters_lock);
    cJSON *entry = owned(key);
    if (!entry) { pthread_mutex_unlock(&mcd_characters_lock); return false; }
    if (!active(entry) || !mcd_query_get(req, "token", capability, sizeof(capability)) ||
        !mcd_secret_equal(capability, mcd_js(entry, "capability"))) {
        pthread_mutex_unlock(&mcd_characters_lock);
        forbidden(res);
        return true;
    }
    uint64_t rev = revision(entry);
    if (!strcmp(req->method, "GET")) {
        int fd = rev ? open_blob(key, rev) : -1;
        cJSON *loadout = cJSON_Duplicate(field(entry, "loadout"), true);
        pthread_mutex_unlock(&mcd_characters_lock);
        if (!rev) mcd_empty(res, 404);
        else {
            size_t size;
            unsigned char *blob = read_blob(fd, &size);
            if (!blob) internal(res);
            else {
                wear_loadout(&blob, &size, loadout);
                mcd_empty(res, 200);
                snprintf(res->content_type, sizeof(res->content_type), "application/json");
                res->body = blob;
                res->body_len = size;
            }
        }
        cJSON_Delete(loadout);
        return true;
    }
    /* Validating does not require the storage lock. Recheck the incarnation so
       an upload in progress cannot resurrect or overwrite a recreated hero. */
    snprintf(capability, sizeof(capability), "%s", mcd_js(entry, "capability"));
    pthread_mutex_unlock(&mcd_characters_lock);
    if (!mcd_character_save_valid(req->body, req->body_len)) { invalid(res); return true; }
    pthread_mutex_lock(&mcd_characters_lock);
    entry = owned(key);
    if (!active(entry) || !mcd_secret_equal(capability, mcd_js(entry, "capability"))) forbidden(res);
    else if (!commit_blob(key, entry, req->body, req->body_len)) internal(res);
    else mcd_empty(res, 201);
    pthread_mutex_unlock(&mcd_characters_lock);
    return true;
}

static bool server_event_valid(const cJSON *body) {
    if (strcmp(mcd_js(body, "category"), "PROFILE") || strcmp(mcd_js(body, "type"), "CHARACTER_UPDATE") ||
        !*mcd_js(body, "createdAt")) return false;
    cJSON *updates = field(field(body, "event"), "userCharacterUpdates"), *user;
    if (!cJSON_IsArray(updates)) return false;
    cJSON_ArrayForEach(user, updates) {
        cJSON *fields = field(user, "characterUpdates"), *update;
        char key[MCD_ID_CAP];
        if (!*mcd_js(user, "userId") || !mcd_character_key(mcd_js(user, "characterId"), key) ||
            !cJSON_IsArray(fields)) return false;
        cJSON_ArrayForEach(update, fields) if (!loadout_entry(update)) return false;
    }
    return true;
}

static cJSON *operation_status(const struct character_grant *grant, const cJSON *entry) {
    cJSON *out = cJSON_CreateObject();
    if (out && cJSON_AddNumberToObject(out, "revision", (double)revision(entry)) &&
        cJSON_AddNumberToObject(out, "lastOperation", (double)grant->last_operation) &&
        cJSON_AddNumberToObject(out, "lastOperationRevision", (double)grant->last_operation_revision)) return out;
    cJSON_Delete(out);
    return NULL;
}

static cJSON *grant_descriptor(const struct character_grant *grant, const cJSON *entry) {
    int64_t lifetime = grant->deadline - character_mono();
    if (lifetime <= 0) return NULL;
    cJSON *out = operation_status(grant, entry);
    if (out && cJSON_AddStringToObject(out, "characterId", mcd_js(entry, "id")) &&
        cJSON_AddStringToObject(out, "sessionId", grant->session) &&
        cJSON_AddStringToObject(out, "grant", grant->token) &&
        cJSON_AddNumberToObject(out, "lifetimeSeconds", (double)lifetime)) return out;
    cJSON_Delete(out);
    return NULL;
}

static bool grant_character_selected(const cJSON *entry, const char *character_id) {
    return active(entry) && (strcmp(player_type(mcd_js(entry, "playerType")), "PLAYER") ||
        (!strcmp(mcd_js(entry, "type"), "ONLINE") &&
         !strcasecmp(mcd_js(field(index_json, "primary"), "characterId"), character_id)));
}

/* One of ten older saves that the player can go back to. Joining must not fail because of it. */
static void keep_backup(const char *key, const void *bytes, size_t size) {
    cJSON *next = cJSON_Duplicate(index_json, true), *entry = field(records(next), key);
    const cJSON *at = field(entry, "backupAt"), *slot = field(entry, "backupSlot");
    double now = (double)time(NULL);
    int n = integer_between(slot, 0, BACKUPS - 1) ? (slot->valueint + 1) % BACKUPS : 0;
    char name[MCD_ID_CAP + 24];
    snprintf(name, sizeof(name), "%s.backup-%d", key, n);
    if (!entry || (cJSON_IsNumber(at) && now >= at->valuedouble && now - at->valuedouble < BACKUP_SECONDS) ||
        write_file(name, bytes, size) != 0 || !set_owned(entry, "backupAt", cJSON_CreateNumber(now)) ||
        !set_owned(entry, "backupSlot", cJSON_CreateNumber(n))) { cJSON_Delete(next); return; }
    (void)commit_index(next);
}

/* The player copied a backup to restore.json: 1 when it is the hero's save now, 0 without such a file. */
int mcd_characters_restore(void) {
    int root = mcd_open_dir(mcd_cfg.data_dir, 0777);
    int fd = root < 0 ? -1 : openat(root, "restore.json", O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) { if (root >= 0) close(root); return 0; }
    struct stat st;
    size_t size = 0;
    int result = -1;
    /* Written by FTP, so everybody may write it. */
    unsigned char *bytes = !fstat(fd, &st) && S_ISREG(st.st_mode) && !fchmod(fd, 0600) ? read_blob(fd, &size) : (close(fd), NULL);
    cJSON *o = bytes ? mcd_parse_json(bytes, size) : NULL;
    char key[MCD_ID_CAP];
    if (mcd_character_key(mcd_js(field(field(o, "CharacterSaveV1"), "MetaData"), "CharacterId"), key)) {
        pthread_mutex_lock(&mcd_characters_lock);
        cJSON *entry = owned(key);
        if (active(entry) && commit_blob(key, entry, bytes, size)) result = 1;
        pthread_mutex_unlock(&mcd_characters_lock);
    }
    cJSON_Delete(o); free(bytes);
    /* Only once, also when it was no good. */
    if (renameat(root, "restore.json", root, result > 0 ? "restored.json" : "not-restored.json")) unlinkat(root, "restore.json", 0);
    close(root);
    return result;
}

/* Exactly one immutable session-start save per owned hero. A different, locally
   approved session replaces it; reauthorization in the SAME session preserves it.
   Old grants are fenced before replacing it, including on preparation failure. */
static bool prepare_session_start(const char *key, const char *session, const void *bytes,
                                  size_t size, uint64_t rev) {
    const cJSON *entry = owned(key);
    bool same_session = !strcmp(mcd_js(entry, "rollbackSession"), session);
    if (same_session && cJSON_IsTrue(field(entry, "rollbackReady"))) return sync_index();
    /* Publish an explicitly unavailable marker BEFORE replacing the old copy.
       An interrupted preparation can never label new bytes as the old baseline. */
    if (!same_session || !integer_between(field(entry, "rollbackRevision"), (double)rev, (double)rev)) {
        cJSON *pending = cJSON_Duplicate(index_json, true);
        cJSON *record = field(records(pending), key);
        if (!pending || !set_owned(record, "rollbackSession", cJSON_CreateString(session)) ||
            !set_owned(record, "rollbackRevision", cJSON_CreateNumber((double)rev)) ||
            !set_owned(record, "rollbackReady", cJSON_CreateBool(false))) {
            cJSON_Delete(pending);
            return false;
        }
        if (!commit_index(pending)) return false;
    } else if (!sync_index()) return false;
    char name[MCD_ID_CAP + 24];
    snprintf(name, sizeof(name), "%s.session-start", key);
    if (rev) {
        if (write_file(name, bytes, size) != 0) return false;
        keep_backup(key, bytes, size);
    } else if (unlinkat(save_dir, name, 0) < 0 && errno != ENOENT) return false;
    cJSON *ready = cJSON_Duplicate(index_json, true);
    if (!ready || !set_owned(field(records(ready), key), "rollbackReady", cJSON_CreateBool(true))) {
        cJSON_Delete(ready);
        return false;
    }
    return commit_index(ready);
}

/* Our hero rejoined a session it had left: the same grant is live again, so the
   host's operation numbers and the session-start save both carry on. */
static void renew_grant(struct character_grant *grant, int64_t now) {
    if (!grant->retired) return;
    grant->retired = false;
    grant->deadline = now + 86400;
}

cJSON *mcd_character_grant_issue(const char *host_id, const char *character_id, const char *session_id) {
    char key[MCD_ID_CAP], session[MCD_ID_CAP], incarnation[MCD_TOKEN_CAP];
    const mcd_pair *host = host_id ? mcd_pair_by_id(host_id) : NULL;
    int64_t now = character_mono();
    if (!host || !strcmp(host->id, mcd_self.id) || now < 0 ||
        !mcd_character_key(character_id, key) || !mcd_character_key(session_id, session)) return NULL;
    cJSON *out = NULL;
    pthread_mutex_lock(&mcd_characters_lock);
    cJSON *entry = owned(key);
    if (!grant_character_selected(entry, character_id)) goto done;
    for (size_t i = 0; i < MCD_PEER_CHARACTERS_MAX; ++i) {
        struct character_grant *grant = &grants[i];
        if (grant->token[0] && grant->deadline <= now) memset(grant, 0, sizeof(*grant));
        if (!strcmp(grant->key, key) && !strcmp(grant->host, host->id) &&
            !strcmp(grant->session, session) &&
            mcd_secret_equal(grant->incarnation, mcd_js(entry, "capability"))) {
            if (!sync_index()) goto done;
            renew_grant(grant, now);
            out = grant_descriptor(grant, entry);
            goto done;
        }
    }
    uint64_t rev = revision(entry);
    snprintf(incarnation, sizeof(incarnation), "%s", mcd_js(entry, "capability"));
    int fd = rev ? open_blob(key, rev) : -1;
    bool same_session = !strcmp(mcd_js(entry, "rollbackSession"), session) &&
                        cJSON_IsTrue(field(entry, "rollbackReady"));
    uint64_t start_rev = same_session && integer_between(field(entry, "rollbackRevision"), 0, (double)REV_MAX)
        ? (uint64_t)field(entry, "rollbackRevision")->valuedouble : 0;
    char name[MCD_ID_CAP + 24];
    snprintf(name, sizeof(name), "%s.session-start", key);
    int start_fd = same_session && start_rev ? openat(save_dir, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK) : -1;
    pthread_mutex_unlock(&mcd_characters_lock);
    size_t size = 0, start_size = 0;
    unsigned char *bytes = rev ? read_blob(fd, &size) : NULL;
    unsigned char *start = same_session && start_rev ? read_blob(start_fd, &start_size) : NULL;
    bool readable = (!rev || bytes) && (!same_session || !start_rev || start);
    free(start);
    pthread_mutex_lock(&mcd_characters_lock);
    entry = owned(key);
    if (!readable || !grant_character_selected(entry, character_id) ||
        !mcd_secret_equal(incarnation, mcd_js(entry, "capability")) || revision(entry) != rev) {
        free(bytes);
        goto done;
    }
    for (size_t i = 0; i < MCD_PEER_CHARACTERS_MAX; ++i) {
        struct character_grant *grant = &grants[i];
        if (!strcmp(grant->key, key) && !strcmp(grant->host, host->id) &&
            !strcmp(grant->session, session) &&
            mcd_secret_equal(grant->incarnation, incarnation) && grant->deadline > character_mono()) {
            if (sync_index()) {
                renew_grant(grant, now);
                out = grant_descriptor(grant, entry);
            }
            free(bytes);
            goto done;
        }
    }
    struct character_grant *slot = NULL;
    for (size_t i = 0; i < MCD_PEER_CHARACTERS_MAX; ++i) {
        struct character_grant *grant = &grants[i];
        if (!strcmp(grant->key, key)) memset(grant, 0, sizeof(*grant)); /* Fence every older writer. */
        if (!grant->token[0] && !slot) slot = grant;
    }
    if (!slot) { free(bytes); goto done; }
    char token[MCD_TOKEN_CAP];
    if (mcd_random_hex(token, 32) < 0 || !prepare_session_start(key, session, bytes, size, rev)) {
        free(bytes);
        goto done;
    }
    free(bytes);
    entry = owned(key);
    struct character_grant next = {.first_revision = rev, .last_operation_revision = rev,
                                    .deadline = now + 86400};
    snprintf(next.host, sizeof(next.host), "%s", host->id);
    snprintf(next.key, sizeof(next.key), "%s", key);
    snprintf(next.session, sizeof(next.session), "%s", session);
    snprintf(next.token, sizeof(next.token), "%s", token);
    snprintf(next.incarnation, sizeof(next.incarnation), "%s", incarnation);
    out = grant_descriptor(&next, entry);
    if (out) *slot = next;
done:
    pthread_mutex_unlock(&mcd_characters_lock);
    return out;
}

void mcd_character_grant_retire(const char *host_id, const char *character_id,
                                 const char *session_id, unsigned grace_seconds) {
    char key[MCD_ID_CAP], session[MCD_ID_CAP];
    int64_t now = character_mono();
    if (!host_id || now < 0 || !mcd_character_key(character_id, key) ||
        !mcd_character_key(session_id, session)) return;
    int64_t deadline = now + (grace_seconds > 120 ? 120 : grace_seconds);
    pthread_mutex_lock(&mcd_characters_lock);
    for (size_t i = 0; i < MCD_PEER_CHARACTERS_MAX; ++i) {
        struct character_grant *grant = &grants[i];
        if (strcmp(grant->host, host_id) || strcmp(grant->key, key) || strcmp(grant->session, session)) continue;
        if (!grace_seconds) memset(grant, 0, sizeof(*grant));
        else {
            if (!grant->retired) grant->retired_at = now;
            grant->retired = true;
            if (grant->deadline > deadline) grant->deadline = deadline;
        }
    }
    pthread_mutex_unlock(&mcd_characters_lock);
}

static bool query_integer(const mcd_request *req, const char *name, uint64_t *out) {
    char number[32], *end;
    if (!mcd_query_get(req, name, number, sizeof(number)) || !*number ||
        strspn(number, "0123456789") != strlen(number)) return false;
    errno = 0;
    unsigned long long value = strtoull(number, &end, 10);
    if (errno || *end || value > REV_MAX) return false;
    *out = (uint64_t)value;
    return true;
}

static struct character_grant *grant_request(const mcd_request *req, const char *key,
                                              const cJSON *entry, bool final_save,
                                              uint64_t *expected, uint64_t *operation) {
    char token[MCD_TOKEN_CAP], session[MCD_ID_CAP];
    int64_t now = character_mono();
    if (now < 0 || !req->peer_id[0] || !mcd_pair_by_id(req->peer_id) || !active(entry) ||
        !mcd_query_get(req, "grant", token, sizeof(token)) || !cap_valid(token) ||
        !mcd_query_get(req, "session", session, sizeof(session)) ||
        !query_integer(req, "revision", expected) ||
        (!strcmp(req->method, "PUT") && !query_integer(req, "op", operation))) return NULL;
    for (size_t i = 0; i < MCD_PEER_CHARACTERS_MAX; ++i) {
        struct character_grant *grant = &grants[i];
        if (grant->deadline > now && (!grant->retired || final_save) &&
            !strcmp(grant->host, req->peer_id) && !strcmp(grant->key, key) &&
            !strcmp(grant->session, session) && *expected >= grant->first_revision &&
            mcd_secret_equal(grant->token, token) &&
            mcd_secret_equal(grant->incarnation, mcd_js(entry, "capability"))) return grant;
    }
    return NULL;
}

static void revision_conflict(mcd_response *res) {
    mcd_error(res, 409, "INVALID_STATE", "Character revision does not match");
}

static void owner_put(const mcd_request *req, const char *key, mcd_response *res) {
    uint64_t expected = 0, operation = 0;
    pthread_mutex_lock(&mcd_characters_lock);
    cJSON *entry = owned(key);
    if (!grant_request(req, key, entry, true, &expected, &operation)) {
        pthread_mutex_unlock(&mcd_characters_lock);
        forbidden(res);
        return;
    }
    uint64_t before = revision(entry);
    int fd = before ? open_blob(key, before) : -1;
    pthread_mutex_unlock(&mcd_characters_lock);
    /* Neither eight-megabyte parse nor comparison blocks unrelated heroes. */
    bool valid = mcd_character_save_valid(req->body, req->body_len);
    size_t size = 0;
    unsigned char *bytes = valid && before ? read_blob(fd, &size) : NULL;
    if (!valid && fd >= 0) close(fd);
    bool readable = !before || bytes;
    bool same = valid && bytes && size == req->body_len && !memcmp(bytes, req->body, size);
    const char *why = bytes && !same ? harm(key, bytes, size, req->body, req->body_len) : NULL;
    free(bytes);
    static _Atomic int64_t told;
    if (why) {
        mcd_log("save", "refused a save from the host: %s", why);
        int64_t now = character_mono();
        if (!told || now - told > 600) {
            told = now;
            mcd_notify("The host sent a save that would damage your hero. It was refused. Better leave this game.");
        }
        valid = false;
    }
    pthread_mutex_lock(&mcd_characters_lock);
    entry = owned(key);
    struct character_grant *grant = grant_request(req, key, entry, true, &expected, &operation);
    if (!grant) forbidden(res);
    else if (!valid) invalid(res);
    else if (!readable) internal(res);
    /* We left and play on with the hero. The last save of the old host comes within seconds, or would undo that. */
    else if (grant->retired && before != grant->last_operation_revision && character_mono() - grant->retired_at > 20) forbidden(res);
    else if (revision(entry) != before) revision_conflict(res);
    else if (operation == grant->last_operation && operation &&
             grant->last_operation_revision == before && same) {
        if (!sync_index()) internal(res);
    } else if (grant->last_operation == REV_MAX || operation != grant->last_operation + 1 ||
               expected != before) revision_conflict(res);
    else if (same) {
        if (!sync_index()) internal(res);
        else {
            grant->last_operation = operation;
            grant->last_operation_revision = before;
        }
    } else {
        bool committed = commit_blob(key, entry, req->body, req->body_len);
        /* A renamed-but-unsynced index is an ambiguous committed operation.
           Its status is acknowledged only after a later directory sync. */
        if (revision(entry) != before) {
            grant->last_operation = operation;
            grant->last_operation_revision = revision(entry);
        }
        if (!committed) internal(res);
    }
    if (!res->status) mcd_json(res, 201, operation_status(grant, entry));
    bool saved = res->status == 201;
    pthread_mutex_unlock(&mcd_characters_lock);
    if (saved) mcd_party_hero_returned();
}

bool mcd_character_owner_route(const mcd_request *req, mcd_response *res) {
    if (strncmp(req->path, MCD_PEER_CHARACTER, sizeof(MCD_PEER_CHARACTER) - 1)) return false;
    const char *id = req->path + sizeof(MCD_PEER_CHARACTER) - 1;
    const char *suffix = strchr(id, '/');
    char spelling[MCD_ID_CAP], key[MCD_ID_CAP];
    bool get = !strcmp(req->method, "GET"), put = !strcmp(req->method, "PUT");
    bool status = suffix && !strcmp(suffix, "/status");
    if (suffix) {
        if ((!status && strcmp(suffix, "/blob")) || (!get && !put) ||
            (status && !get) || (size_t)(suffix - id) >= sizeof(spelling)) return false;
        memcpy(spelling, id, (size_t)(suffix - id));
        spelling[suffix - id] = '\0';
        id = spelling;
    } else if (!get) return false;
    if (!mcd_character_key(id, key)) { invalid(res); return true; }
    if (put) { owner_put(req, key, res); return true; }
    pthread_mutex_lock(&mcd_characters_lock);
    cJSON *entry = owned(key);
    uint64_t expected = 0, operation = 0;
    struct character_grant *grant = grant_request(req, key, entry, status, &expected, &operation);
    if (!grant) {
        pthread_mutex_unlock(&mcd_characters_lock);
        forbidden(res);
        return true;
    }
    uint64_t current = revision(entry);
    if (expected > current || (suffix && !status && expected != current)) revision_conflict(res);
    else if (!sync_index()) internal(res);
    else if (status) mcd_json(res, 200, operation_status(grant, entry));
    else if (!suffix) {
        cJSON *out = metadata(entry);
        cJSON *sas = field(out, "sasUrl");
        if (!out || !set_owned(sas, "url", cJSON_CreateString("")) ||
            !cJSON_AddNumberToObject(out, "revision", (double)current) ||
            !cJSON_AddNumberToObject(out, "lastOperation", (double)grant->last_operation) ||
            !cJSON_AddNumberToObject(out, "lastOperationRevision", (double)grant->last_operation_revision)) {
            cJSON_Delete(out); internal(res);
        } else mcd_json(res, 200, out);
    } else {
        int fd = current ? open_blob(key, current) : -1;
        cJSON *loadout = cJSON_Duplicate(field(entry, "loadout"), true);
        pthread_mutex_unlock(&mcd_characters_lock);
        if (!current) mcd_empty(res, 404);
        else {
            size_t size = 0;
            unsigned char *bytes = read_blob(fd, &size);
            if (!bytes) internal(res);
            else {
                wear_loadout(&bytes, &size, loadout);
                mcd_empty(res, 200);
                snprintf(res->content_type, sizeof(res->content_type), "application/json");
                res->body = bytes;
                res->body_len = size;
            }
        }
        cJSON_Delete(loadout);
        return true;
    }
    pthread_mutex_unlock(&mcd_characters_lock);
    return true;
}

bool mcd_characters_route(const mcd_request *req, mcd_response *res) {
    if (!req->loopback) return false;
    const char *path = req->path, *method = req->method;
    bool get = !strcmp(method, "GET"), put = !strcmp(method, "PUT"),
         post = !strcmp(method, "POST"), del = !strcmp(method, "DELETE");
    char key[MCD_ID_CAP];
    if (get && !strcmp(path, CHARACTERS)) { list_characters(res); return true; }
    if ((get || del) && !strncmp(path, CHARACTER_ID, sizeof(CHARACTER_ID) - 1)) {
        const char *id = path + sizeof(CHARACTER_ID) - 1;
        if (!mcd_character_key(id, key)) invalid(res);
        else if (del) delete_character(id, key, res);
        else get_metadata(key, false, res);
        return true;
    }
    if (get && !strncmp(path, MCD_GAME_CHARACTER, sizeof(MCD_GAME_CHARACTER) - 1)) {
        if (mcd_character_key(path + sizeof(MCD_GAME_CHARACTER) - 1, key)) return get_metadata(key, true, res);
        invalid(res); return true;
    }
    if ((get || put) && !strncmp(path, MCD_BLOB_PATH, sizeof(MCD_BLOB_PATH) - 1)) {
        if (mcd_character_key(path + sizeof(MCD_BLOB_PATH) - 1, key)) return serve_blob(req, key, res);
        invalid(res); return true;
    }
    if (del && !strcmp(path, CHARACTERS "/all/hard")) { delete_all(res); return true; }
    if (get && (!strcmp(path, "/spicewood/config/bom/schedule") || !strcmp(path, "/spicewoodconfig/bom/schedule"))) {
        cJSON *out = cJSON_CreateObject();
        if (cJSON_AddArrayToObject(out, "bomSchedules")) mcd_json(res, 200, out);
        else { cJSON_Delete(out); internal(res); }
        return true;
    }
    /* A bundled-only backend has no BOM ids to serve. */
    enum { ONLINE, OFFLINE, CLONE, UNKNOWN, PRIMARY, LOADOUT, EVENT } op;
    if (post && !strcmp(path, CHARACTERS "/online")) op = ONLINE;
    else if (post && !strcmp(path, CHARACTERS "/offline")) op = OFFLINE;
    else if (post && !strcmp(path, CHARACTERS "/clone")) op = CLONE;
    else if (post && !strcmp(path, CHARACTERS "/list/unknown")) op = UNKNOWN;
    else if (put && !strcmp(path, "/spicewood/profiles/characters/primary")) op = PRIMARY;
    else if (put && !strcmp(path, CHARACTERS "/loadout")) op = LOADOUT;
    else if (post && !strcmp(path, "/spicewood/server/event")) op = EVENT;
    else return false;
    cJSON *body = mcd_parse_body(req);
    if (!cJSON_IsObject(body)) invalid(res);
    else switch (op) {
        case ONLINE: case OFFLINE: create_character(body, op == OFFLINE, res); break;
        case CLONE: clone_character(body, res); break;
        case UNKNOWN: list_unknown(body, res); break;
        case PRIMARY: primary_character(body, res); break;
        case LOADOUT: update_loadout(body, res); break;
        case EVENT:
            /* Summary event only: owner-committed blobs, not telemetry, carry progress. */
            if (server_event_valid(body)) mcd_empty(res, 200);
            else invalid(res);
            break;
    }
    cJSON_Delete(body);
    return true;
}
