#pragma once

#include "transport.h"

/* Who a console is. Its private X25519 key comes from the secret token of identity.json, and its id is the
 * fingerprint of the public key: nobody can take the id of another console, and two consoles that know only
 * each other's ids agree on a key that no third one learns. */
int mcd_keys_public(const char *token, char out[MCD_TOKEN_CAP]);
void mcd_keys_id(const char *public_key, char id[37]);
/* The key of this host and this guest; always the same one for both. One of them is us. */
int mcd_keys_pair(const char *other_public, const char *host_id, const char *guest_id, char key[MCD_TOKEN_CAP]);
/* Shows knowledge of a pair key. The two random values make it good for one contact only. */
int mcd_keys_proof(const char *key, const char *role, const char *host_random, const char *guest_random,
                   char out[MCD_TOKEN_CAP]);
