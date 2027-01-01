#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

/* TLS/DTLS 1.2 exclusively PSK-AES128-GCM-SHA256, independently generated
 * nonzero 32-byte PSKs. This profile does NOT provide forward secrecy. Provision
 * control pair keys out of band or over a first contact by party code; exchange
 * fresh gameplay keys only over TLS.
 * No plaintext fallback. Absolute CLOCK_MONOTONIC deadlines match mcd_deadline;
 * mcd_wait_fd must be raw cancellation-aware polling, never TLS-aware I/O.
 * Nonblocking sockets remain caller-owned. Free TLS/DTLS BEFORE socket close.
 * Free is local cleanup, not a close_notify exchange. TLS read 0 alone does not
 * prove a clean application-message boundary; callers must validate framing. */

typedef int (*mcd_tls_psk_lookup)(void *arg, const char *claimed_remote_id,
                                unsigned char key_out[32]);
/* IDs: 1..79 ASCII alphanumeric/_/-. Wire PSK identity is exactly
 * mcd2-control-v1|caller|recipient. Server rejects reflection/wrong recipient.
 * Lookup is nonblocking and side-effect-free: its ID is UNAUTHENTICATED until
 * Finished. Return 0 only for a configured pair and fill ALL 32 key bytes.
 * Never consume invitations/replace sessions/mark connected inside lookup. */
int mcd_tls_open_client(int fd, const char *local_id, const char *remote_id,
                       const unsigned char psk[32], int64_t deadline_ms);
/* A first contact names one of these secrets: our party code, our listed game, or the
 * party code of a host that we asked to connect to us. */
typedef enum { MCD_BY_CODE, MCD_BY_GAME, MCD_BY_CALL } mcd_contact_kind;
typedef int (*mcd_tls_code_lookup)(void *arg, const char *claimed_remote_id, mcd_contact_kind kind,
                                   unsigned char key_out[32]);
/* by_code may be NULL: then only configured pairs can connect. */
int mcd_tls_open_server(int fd, const char *local_id, mcd_tls_psk_lookup lookup,
                       mcd_tls_code_lookup by_code, void *arg, int64_t deadline_ms);
/* First contact by party code: TLS 1.2 ECDHE-PSK-CHACHA20-POLY1305-SHA256, wire
 * identity mcd2-code-v1|caller|recipient. The secret comes from a short code, so
 * plain PSK is never used for it: a recorded ECDHE handshake cannot be tested
 * against guessed codes. Such a connection proves only knowledge of the code; the
 * caller id is a claim. Use it to agree on a random pair key and for nothing else.
 * Other kinds: the same with identity mcd2-game-v1|... and the random secret of a listed
 * game, which the server gives to the consoles it introduces; or mcd2-call-v1|... */
int mcd_tls_open_code(int fd, const char *local_id, const char *remote_id, mcd_contact_kind kind,
                      const unsigned char secret[32], int64_t deadline_ms);
bool mcd_tls_by_code(int fd);
mcd_contact_kind mcd_tls_contact_kind(int fd); /* only when mcd_tls_by_code() */
/* A public HTTPS site, certificate checked for this host name against pinned roots. */
int mcd_tls_open_public(int fd, const char *host, int64_t deadline_ms);
/* 0 on success, -1/errno otherwise; exposes remote ID only after Finished. */
int mcd_tls_peer(int fd, char *out, size_t cap);
ssize_t mcd_tls_read(int fd, void *buf, size_t n, int64_t deadline_ms);
ssize_t mcd_tls_write(int fd, const void *buf, size_t n, int64_t deadline_ms);
/* Make the calling thread the owner of an idle connection. The caller must ensure
 * that no other thread uses it any more. */
int mcd_tls_take(int fd);
void mcd_tls_close(int fd);
bool mcd_tls_active(int fd);
#define MCD_TLS_MAX 128
/* Bounded registry (MCD_TLS_MAX), with one private socket dup per TLS connection. Opening
 * worker exclusively reads/writes/closes its context. Failed contexts remain
 * active (dispatch marker, NOT authentication) until close. Open failure after
 * registration likewise needs TLS close then socket close; never raw fallthrough. */

typedef struct mcd_dtls mcd_dtls;
typedef int (*mcd_dtls_psk_lookup)(void *arg, const unsigned char *identity,
                                 size_t identity_len, unsigned char key_out[32]);
/* Same side-effect-free/nonblocking/full-key contract as TLS lookup; identity
 * is length-delimited, UNAUTHENTICATED until Finished. Return 0 only for a current
 * session/member/key generation. Recheck membership after handshake success and
 * during traffic; free on removal/key change. Library never rechecks membership. */
mcd_dtls *mcd_dtls_client(int connected_udp_fd, const char *identity,
                         const unsigned char psk[32]);
mcd_dtls *mcd_dtls_server(int connected_udp_fd, const void *peer_transport_id,
                         size_t peer_id_len, mcd_dtls_psk_lookup lookup, void *arg);
int mcd_dtls_handshake(mcd_dtls *ctx, int64_t deadline_ms);
/* Server-only split admission budget: switch to finished_deadline only after
 * Mbed TLS accepts a cookie-validated ClientHello and generates ServerHello. */
int mcd_dtls_handshake_server(mcd_dtls *ctx, int64_t cookie_deadline,
                              int64_t finished_deadline);
/* Server-only observed return-path proof from standard verified-cookie
 * ClientHello/ServerHello progression, NOT authenticated identity. False before
 * that progression (and for clients/NULL); retained after failure until free. */
bool mcd_dtls_return_path_verified(const mcd_dtls *ctx);
ssize_t mcd_dtls_read(mcd_dtls *ctx, void *buf, size_t n, int64_t deadline_ms);
ssize_t mcd_dtls_write(mcd_dtls *ctx, const void *buf, size_t n, int64_t deadline_ms);
/* Borrowed identity bytes, valid until free; NULL/length 0 before Finished or
 * after fatal failure. Server identity is the client's authenticated claim. */
const unsigned char *mcd_dtls_identity(const mcd_dtls *ctx, size_t *identity_len);
void mcd_dtls_free(mcd_dtls *ctx);

/* Single thread owns each DTLS context. Transport ID uniquely encodes observed
 * peer address AND port, not untrusted packet content. Standard cookies and
 * anti-replay mandatory. No application I/O before handshake completion.
 * Retransmit timers 200..1000ms can end a handshake (~2.4s) BEFORE the caller's
 * absolute deadline. Give I/O a positive time budget: zero-wait is not promised.
 * Empty/truncated/malformed UDP and temporary network errors are packet loss.
 * Entire datagrams containing unauthenticated epoch-0 alerts are dropped; a
 * legitimate plaintext error alert therefore ends by timeout instead.
 * MTU 1400 is initial LAN policy, not verified Internet PMTU. Payload 1..1200,
 * no fragmentation or silent truncation. EMSGSIZE does not poison a write: after
 * retransmits, the first server write may have a smaller library payload limit
 * until an authenticated client record releases its last handshake flight.
 * Expired unstarted writes/read timeouts are retryable ETIMEDOUT. UDP writes may
 * be lost even on success. Pending TLS stream-write timeout is fatal. Negative
 * or zero reads must NEVER be forwarded. No session persistence. */
#define MCD_DTLS_PAYLOAD_MAX 1200u
