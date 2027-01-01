#pragma once

#include "transport.h"

/* Our own tracker (mcd_cfg.tracker) tells a friend's console where the host of a
 * party code is. It never sees the code: both sides derive a lookup id from it.
 * The server side: https://github.com/bizkut/mcd2-directory */
int mcd_tracker_start(void);
void mcd_tracker_stop(void);
/* Secret of the party code that this console accepts now; -1 when there is none. */
int mcd_tracker_secret(unsigned char out[32]);
/* Find the host of this code, agree on a pair key with it and keep connections to
 * it. Blocks on the network; call without locks. 0 and the host's id, otherwise an
 * HTTP-like reason: 404 unknown code, 410 different versions, 502 server or host not
 * reachable, 503 busy. The player has then seen a message about it. */
int mcd_tracker_join(const char *code, char host[MCD_ID_CAP]);
/* The host of our party is gone and this console took over: the same, but quiet, and
 * 404 as long as the tracker still names another console. */
int mcd_tracker_meet(const char *code, const char *host);
/* The right to replace our entry for the current code; the host gives it to the one
 * guest that is to take over. -1 when nothing is announced. */
int mcd_tracker_owner(char out[65]);
/* The console that had this right is no longer with us: make a new one. */
void mcd_tracker_renew(void);
/* Announce this code with that right once it is ours. An empty owner: leave the code to
 * the host before us for some minutes, then announce it with a right of our own. */
void mcd_tracker_take(const char *code, const char *new_owner);
/* Whether the last check from outside reached this console. */
bool mcd_tracker_reachable(void);
/* Agree on a pair key with this host by a first contact and keep connections to it.
 * Result as above. */
int mcd_tracker_pair(const char *host, const struct sockaddr_in *address, const unsigned char secret[32],
                     mcd_contact_kind kind, const char **why);

/* While joining a host that cannot be reached, we ask it through the server to connect to
 * us. Its first contact then uses the secret of its own party code. */
bool mcd_tracker_awaiting(void);
int mcd_tracker_awaited(const char *host, unsigned char out[32]);
void mcd_tracker_arrived(const char *host);

/* Connections to the servers in mcd_cfg.tracker, for tracker.c and match.c; update.c uses them for GitHub. */
/* Name of the n-th configured server; false after the last one. */
bool mcd_site_name(unsigned n, char out[sizeof(mcd_cfg.tracker)]);
int mcd_site_open(const char *site, int64_t deadline, int *slot);
/* Reads the head of a reply; the HTTP status or -1. */
int mcd_site_head(mcd_stream *s, char *buf, size_t cap, int64_t deadline);
bool mcd_site_header(const char *head, const char *name, char *out, size_t cap);
int mcd_site_upgrade(mcd_stream *s, const char *site, const char *path, int64_t deadline);
int mcd_site_send(int fd, const char *text, int64_t deadline);
/* The next text message, or -1 with the reason the server gave for closing, or 0. */
int mcd_site_read(mcd_stream *s, char *out, size_t cap, int64_t deadline, int *reason);
