#pragma once

#include <netinet/in.h>
#include <stdbool.h>

/* Public ports on the home router through NAT-PMP (RFC 6886) or UPnP, only with
 * mcd_cfg.port_map set and only while the local game is signed in: TCP for peer
 * control and the three UDP gameplay ports, each under its own number. They end
 * by themselves within MCD_PORTMAP_LIFE seconds if this process disappears. */
#define MCD_PORTMAP_LIFE 120u

int mcd_portmap_start(void);
void mcd_portmap_stop(void);
/* False only while the router has not answered yet. */
bool mcd_portmap_settled(void);
