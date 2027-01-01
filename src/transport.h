#pragma once

#include "mcd.h"
#include "secure.h"
#include <netinet/in.h>

#define MCD_WS_PATH "/websocket/client"
#define MCD_WS_PROTOCOL "json.reliable.webpubsub.azure.v1"

typedef struct {
    int fd;
    const unsigned char *pending;
    size_t pending_len;
} mcd_stream;

int64_t mcd_deadline(unsigned milliseconds);
int mcd_wait_fd(int fd, short events, int64_t deadline);
int mcd_socket_init(int fd);
int mcd_send_all(int fd, const void *buf, size_t size, int64_t deadline);
ssize_t mcd_stream_recv(mcd_stream *s, void *buf, size_t size, int64_t deadline);
int mcd_stream_read(mcd_stream *s, void *buf, size_t size, int64_t deadline);
int mcd_lan_url(const char *url, struct sockaddr_in *out);
/* As mcd_lan_url, but a configured peer may also have a public unicast address. */
int mcd_peer_url(const char *url, struct sockaddr_in *out);
bool mcd_is_lan_ip(struct in_addr addr);
int mcd_http_handoff(void);
/* Keep idle authenticated connections to peers while mcd_cfg.dial is set. */
int mcd_http_dial_start(void);
/* The same for one pair from a party code, until it is retired. */
int mcd_http_dial_pair(const mcd_pair *pair);
void mcd_http_retire(const mcd_pair *pair);
/* First contact by party code: agree with this host on a random pair key. */
int mcd_http_contact(const char *host_id, const struct sockaddr_in *address, mcd_contact_kind kind,
                     const unsigned char secret[32], char key[MCD_TOKEN_CAP], char proof[MCD_TOKEN_CAP]);
/* An outgoing socket that shutdown can interrupt. */
int mcd_http_connect(const struct sockaddr_in *address, int64_t deadline, int *slot);
void mcd_http_disconnect(int fd, int slot);
/* Serve a connection that came through a tunnel; takes the socket. */
void mcd_http_adopt(int fd, uint32_t ipv4);
void mcd_ws_stop(void);
void mcd_http_signal_stop(void);
void mcd_route_stream(const mcd_request *req, mcd_response *res, mcd_stream *stream);
void mcd_ws_stream(const mcd_request *req, mcd_response *res, mcd_stream *stream);

int mcd_open_dir(const char *path, mode_t create_mode);
int mcd_read_private(const char *path, unsigned char **out, size_t *size, size_t limit);
int mcd_data_open(void);
int mcd_identity_read(void);
bool mcd_token_hex(const char *token);
bool mcd_utf8(const unsigned char *text, size_t size);
