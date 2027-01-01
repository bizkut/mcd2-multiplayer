#pragma once

#include <netinet/in.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* STUN Binding (RFC 8489), IPv4/UDP only. Pure message code: the caller owns the
 * socket, because a mapping is only useful when it is learned on the same local
 * port that carries the gameplay DTLS. A response is NOT authenticated: it is a
 * hint for a peer to probe, never proof of an address or of reachability. */
#define MCD_STUN_REQUEST_SIZE 20u
#define MCD_STUN_ID_SIZE 12u

/* id must be fresh cryptographic random for every transaction. */
void mcd_stun_request(unsigned char out[MCD_STUN_REQUEST_SIZE], const unsigned char id[MCD_STUN_ID_SIZE]);
/* Tells STUN apart from DTLS records (first byte 20..63, RFC 7983). */
bool mcd_stun_is_message(const unsigned char *data, size_t size);
/* 0 and the mapped address for a well-formed success response to this id;
 * -1 otherwise. The caller must also check that it came from the queried server. */
int mcd_stun_response(const unsigned char *data, size_t size,
                      const unsigned char id[MCD_STUN_ID_SIZE], struct sockaddr_in *mapped);
