#pragma once

#include "mcd.h"

/* Matchmaking with strangers through our server (mcd_cfg.tracker). While the player
 * searches, or hosts a public game with room, this console is listed there. A searching
 * console gets suggestions, measures the delay itself and joins. */
int mcd_match_start(void);
void mcd_match_stop(void);
/* Secret that the server gives to consoles for which we are a suggestion; -1 when not listed. */
int mcd_match_secret(unsigned char out[32]);
