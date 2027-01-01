/* Replaces this payload with a newer release from GitHub, while the game is closed. Only a
 * file signed with our release key is used; see update_key.h and tools/sign_release.sh. */
#ifndef MCD_UPDATE_H
#define MCD_UPDATE_H
#include "mcd.h"
int mcd_update_start(void);
void mcd_update_stop(void);
/* "idle", "checking", "downloading", "waiting" (for the game to be closed) or "installing" */
const char *mcd_update_state(void);
/* The launcher app asks: look again, and do not wait after the last game. */
void mcd_update_now(void);
/* The game is about to be started: nothing is replaced from now on. False when it is too late. */
bool mcd_update_hold(void);
#endif
