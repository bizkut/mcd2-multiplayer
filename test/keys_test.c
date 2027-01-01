/* The agreement that gives each console its id, and each pair its key. */
#include "../src/keys.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

mcd_config mcd_cfg;
mcd_identity mcd_self;

int main(void) {
    char a[65], b[65], c[65], a_public[65], b_public[65], c_public[65], a_id[37], b_id[37], x[65], y[65];
    memset(a, 'a', 64); a[64] = 0; memset(b, 'b', 64); b[64] = 0; memset(c, 'c', 64); c[64] = 0;
    assert(!mcd_keys_public(a, a_public) && !mcd_keys_public(b, b_public) && !mcd_keys_public(c, c_public));
    assert(strcmp(a_public, b_public) && mcd_keys_public("short", x));
    mcd_keys_id(a_public, a_id); mcd_keys_id(b_public, b_id);
    assert(strlen(a_id) == 36 && strcmp(a_id, b_id) && mcd_safe_id(a_id));
    /* Both sides compute the same key. Another console, and the same two with exchanged roles, get another one. */
    strcpy(mcd_self.token, a); assert(!mcd_keys_pair(b_public, a_id, b_id, x));
    strcpy(mcd_self.token, b); assert(!mcd_keys_pair(a_public, a_id, b_id, y) && !strcmp(x, y));
    assert(!mcd_keys_pair(a_public, b_id, a_id, y) && strcmp(x, y));
    strcpy(mcd_self.token, c);
    assert(!mcd_keys_pair(a_public, a_id, b_id, y) && strcmp(x, y));
    assert(!mcd_keys_pair(b_public, a_id, b_id, y) && strcmp(x, y));
    /* Points of low order would give everybody the same key. */
    memset(c_public, '0', 64);
    assert(mcd_keys_pair(c_public, a_id, b_id, y));
    c_public[1] = '1';
    assert(mcd_keys_pair(c_public, a_id, b_id, y));
    assert(mcd_keys_pair("nonsense", a_id, b_id, y));
    /* A proof fits one role and one contact. */
    assert(!mcd_keys_proof(x, "guest", a, b, y) && !mcd_keys_proof(x, "host", a, b, c_public) && strcmp(y, c_public));
    assert(!mcd_keys_proof(x, "guest", b, a, c_public) && strcmp(y, c_public));
    puts("PASS: console ids and pair keys");
    return 0;
}
