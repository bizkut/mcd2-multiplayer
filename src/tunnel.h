#pragma once

#include "mcd.h"
#include <netinet/in.h>

/* A way between two consoles that both cannot be reached: first directly through both
 * routers at the same moment, otherwise through a TURN relay. It carries streams for peer
 * control (KCP) and the game's datagrams. Both are already encrypted and authenticated
 * from console to console by TLS and DTLS; the tunnel itself protects nothing.
 *
 * To the rest of the payload the other end is an address in 240.0.0.0/8, which does not
 * exist on the Internet. mcd_http_connect() and the game bridge recognise it. */
typedef uint32_t mcd_tunnel; /* network order address, 0 for none */
bool mcd_tunnel_is(uint32_t ipv4);
/* Start one end. The guest makes up the session; the host takes it from the guest's words. */
mcd_tunnel mcd_tunnel_guest(void);
mcd_tunnel mcd_tunnel_host(const char *words);
/* What to tell the other end through our server; 0 when there is something new. */
#define MCD_TUNNEL_WORDS 200
int mcd_tunnel_say(mcd_tunnel t, char out[MCD_TUNNEL_WORDS]);
void mcd_tunnel_hear(mcd_tunnel t, const char *words);
/* Host only: short-lived credentials for the relay. */
void mcd_tunnel_relay(mcd_tunnel t, const char *user, const char *password);
/* 1 when it carries data, 0 while trying, -1 when it is gone. */
int mcd_tunnel_ready(mcd_tunnel t);
void mcd_tunnel_close(mcd_tunnel t);
void mcd_tunnel_stop(void);
/* A connected local socket whose other end is a new connection at the other console. */
int mcd_tunnel_connect(mcd_tunnel t);
/* Where the game bridge sends datagrams for the n-th (0 to 2) game port of the other console. */
int mcd_tunnel_game(mcd_tunnel t, unsigned n, struct sockaddr_in *out);
/* Where datagrams from the other console to our game ports come from. */
int mcd_tunnel_source(mcd_tunnel t, struct sockaddr_in *out);
