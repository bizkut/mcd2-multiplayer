/* Starts the game for the launcher app: only one large app runs at a time, so the app
 * asks for the start, closes itself, and we start the game when it is gone. */
#ifndef MCD_LAUNCH_H
#define MCD_LAUNCH_H
#include "mcd.h"
#define MCD_GAME_TITLE "PPSA16064"
#define MCD_GAME_VERSION "01.100.100"
/* Is the game installed? version is empty if it cannot be read. root: "" on the console. */
bool mcd_launch_game(const char *root, char version[16]);
/* Is the game open? */
bool mcd_launch_game_open(void);
/* GET /status, POST /launcher/update and POST /launcher/start */
bool mcd_launch_route(const mcd_request *req, mcd_response *res);
#endif
