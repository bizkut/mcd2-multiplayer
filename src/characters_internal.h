#pragma once

#include <pthread.h>
#include "mcd.h"

#define MCD_GAME_CHARACTER "/spicewood/gameserver/characters/id/"
#define MCD_PEER_CHARACTER "/peer/characters/"
#define MCD_BLOB_PATH "/blob/"
#define MCD_CHARACTER_EXPIRY "2099-01-01T00:00:00Z"

/* Serializes local file commits and ownership changes. Never hold across peer I/O. */
extern pthread_mutex_t mcd_characters_lock;
bool mcd_character_key(const char *id, char key[MCD_ID_CAP]);
bool mcd_character_claimed_locked(const char *key);
bool mcd_peer_claimed_locked(const char *key);
bool mcd_character_metadata_valid(const cJSON *json);
bool mcd_character_save_valid(const unsigned char *body, size_t size);
cJSON *mcd_character_sas(const char *id, const char *capability);
bool mcd_character_owner_route(const mcd_request *req, mcd_response *res);

#ifdef MCD_CHARACTERS_TESTING
void mcd_characters_test_restart(void);
#endif
