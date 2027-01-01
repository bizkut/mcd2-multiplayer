#ifndef MCD_ABUSE_H
#define MCD_ABUSE_H

#include <stdbool.h>
#include <stdint.h>
#include <sys/socket.h>

/* Eight qualifying failures in a 30-second window trigger a fixed 30-second
 * cooldown starting at the eighth failure. Failures during cooldown do not
 * extend it. The table holds at most 256 sources and never allocates memory.
 * Sources are IPs, not identities: unrelated users behind a shared NAT can
 * suffer collateral cooldown. Never use unauthenticated claimed user IDs.
 * Callers must prove the source return path before recording a failure (TCP
 * accept, or a verified DTLS cookie accepted at the ServerHello step). Proof
 * does not authenticate a user. Check new unauthenticated attempts before
 * expensive context work; never apply this policy to established channels.
 * Use monotonic mcd_deadline(0) for now_ms. Success deliberately has no reset
 * API and must not clear another user's shared-IP failure history.
 * The fixed table can leave new sources untracked when no safe slot exists;
 * callers must retain protocol/global caps, not treat this as authentication.
 */
typedef struct {
    uint8_t family; /* Canonical 4 or 6; IPv4-mapped IPv6 becomes 4. */
    unsigned char address[16]; /* No port or scope identifier. */
} mcd_abuse_ip;

bool mcd_abuse_ip_from_sockaddr(mcd_abuse_ip *out,
                                const struct sockaddr *addr, socklen_t len);
bool mcd_abuse_blocked(const mcd_abuse_ip *ip, int64_t now_ms);
void mcd_abuse_failure(const mcd_abuse_ip *ip, int64_t now_ms);
bool mcd_abuse_qualified_error(int error);

#endif
