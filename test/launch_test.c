/* Is the game installed, and which version? */
#include "launch.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

mcd_config mcd_cfg;
mcd_identity mcd_self;
int64_t mcd_deadline(unsigned ms) { return ms; }
const char *mcd_update_state(void) { return "idle"; }
void mcd_update_now(void) {}
bool mcd_update_hold(void) { return true; }
void mcd_patcher_status(char *out, size_t cap) { snprintf(out, cap, "test"); }

static char root[] = "/tmp/mcd-launch-XXXXXX";
static void put(const char *dir, const char *file, const char *text) {
    char command[1024];
    snprintf(command, sizeof(command), "mkdir -p '%s%s'", root, dir); assert(!system(command));
    if (!file) return;
    snprintf(command, sizeof(command), "%s%s/%s", root, dir, file);
    FILE *f = fopen(command, "w"); assert(f && fputs(text, f) >= 0 && !fclose(f));
}
int main(void) {
    char version[16];
    assert(mkdtemp(root));
    /* The record of a deleted game alone is not a game. */
    put("/user/appmeta/PPSA16064", "param.json", "{\"contentVersion\":\"01.100.100\"}");
    assert(!mcd_launch_game(root, version) && !*version);
    put("/user/app/PPSA16064", NULL, NULL);
    assert(mcd_launch_game(root, version) && !strcmp(version, "01.100.100"));
    put("/user/appmeta/PPSA16064", "param.json", "{\"contentVersion\":\"01.000.000\",\"titleId\":\"PPSA16064\"}");
    assert(mcd_launch_game(root, version) && !strcmp(version, "01.000.000"));
    /* Unreadable: installed, version unknown, unless the copy beside the app knows it. */
    static const char *const broken[] = {"{", "{}", "{\"contentVersion\":5}", "{\"contentVersion\":\"01.100.100-and-more\"}", "{\"contentVersion\":\"abc\"}"};
    for (unsigned i = 0; i < sizeof(broken) / sizeof(*broken); ++i) {
        put("/user/appmeta/PPSA16064", "param.json", broken[i]);
        assert(mcd_launch_game(root, version) && !*version);
    }
    put("/user/app/PPSA16064/sce_sys", "param.json", "{\"contentVersion\":\"01.100.100\"}");
    assert(mcd_launch_game(root, version) && !strcmp(version, "01.100.100"));
    char command[1024];
    snprintf(command, sizeof(command), "rm -r '%s/user/app' && mkdir -p '%s/mnt/ext1/user/app/PPSA16064'", root, root); assert(!system(command));
    assert(mcd_launch_game(root, version));
    snprintf(command, sizeof(command), "rm -rf '%s'", root); assert(!system(command));
    puts("PASS: installed game and its version");
    return 0;
}
