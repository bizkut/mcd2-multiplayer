#include "secure.h"
#include "transport.h"
#include "os_random.h"
#include "tls_roots.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>
#include "mbedtls/ssl.h"
#include "mbedtls/ssl_cookie.h"
#include "mbedtls/platform_util.h"

#define IDENTITY_MAX 128

struct channel {
    mbedtls_ssl_context ssl;
    mbedtls_ssl_config conf;
    mbedtls_ssl_cookie_ctx cookie;
    int fd;
    bool datagram, server, ready, failed, owns_fd, return_path_verified, by_code;
    mcd_contact_kind kind;
    int64_t timer_start, io_deadline, cookie_deadline;
    uint32_t timer_intermediate, timer_final;
    mcd_dtls_psk_lookup lookup;
    mcd_tls_psk_lookup tls_lookup;
    mcd_tls_code_lookup code_lookup;
    mbedtls_x509_crt roots;
    void *lookup_arg;
    unsigned hello_steps;
    int failure_error, lookup_error, rng_error;
    char local_id[80], peer_id[80];
    unsigned char identity[IDENTITY_MAX];
    size_t identity_len;
};
struct mcd_dtls { struct channel ch; };
struct tls_slot {
    struct channel *ch;
    int fd;
    pthread_t owner;
    dev_t device;
    ino_t inode;
};
static pthread_mutex_t registry_mu = PTHREAD_MUTEX_INITIALIZER;
static struct tls_slot registry[MCD_TLS_MAX];
static const int suites[] = { MBEDTLS_TLS_PSK_WITH_AES_128_GCM_SHA256, 0 };
static const int code_suites[] = { MBEDTLS_TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256, 0 };
static const int server_suites[] = { MBEDTLS_TLS_PSK_WITH_AES_128_GCM_SHA256,
                                     MBEDTLS_TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256, 0 };
static const int public_suites[] = { MBEDTLS_TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
                                     MBEDTLS_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, 0 };
static const char control_prefix[] = "mcd2-control-v1|", code_prefix[] = "mcd2-code-v1|";
/* By mcd_contact_kind, all of the same length. */
static const char *const contact_prefix[] = {code_prefix, "mcd2-game-v1|", "mcd2-call-v1|"};

static int rng(void *arg, unsigned char *out, size_t n) {
    struct channel *ch = arg;
    if (!mcd_os_random(out, n)) return 0;
    /* Library callers may wrap callback errors as handshake failures. Keep
     * independent local provenance; no kernel errno can become peer abuse. */
    ch->rng_error = EIO;
    return MBEDTLS_ERR_SSL_INTERNAL_ERROR;
}
/* Only explicit peer/protocol failures qualify as such. Unknown library,
 * configuration, RNG and I/O errors fail closed as internal failures. */
static int library_error(int rc) {
    switch (rc) {
    case MBEDTLS_ERR_SSL_TIMEOUT: return ETIMEDOUT;
    case MBEDTLS_ERR_SSL_ALLOC_FAILED: return ENOMEM;
    case MBEDTLS_ERR_SSL_UNKNOWN_IDENTITY: return EACCES;
    case MBEDTLS_ERR_SSL_INVALID_MAC:
    case MBEDTLS_ERR_SSL_INVALID_RECORD:
    case MBEDTLS_ERR_SSL_DECODE_ERROR:
    case MBEDTLS_ERR_SSL_UNEXPECTED_MESSAGE:
    case MBEDTLS_ERR_SSL_FATAL_ALERT_MESSAGE:
    case MBEDTLS_ERR_SSL_BAD_PROTOCOL_VERSION:
    case MBEDTLS_ERR_SSL_HANDSHAKE_FAILURE:
    case MBEDTLS_ERR_SSL_UNEXPECTED_RECORD:
    case MBEDTLS_ERR_SSL_ILLEGAL_PARAMETER:
    case MBEDTLS_ERR_SSL_UNSUPPORTED_EXTENSION:
    case MBEDTLS_ERR_SSL_NO_APPLICATION_PROTOCOL:
    case MBEDTLS_ERR_X509_CERT_VERIFY_FAILED:
        return EPROTO;
    default: return EIO;
    }
}
static int setup_error(int rc) {
    return rc == MBEDTLS_ERR_SSL_ALLOC_FAILED ? ENOMEM : EIO;
}
static bool nonzero_key(const unsigned char key[32]) {
    unsigned char any = 0;
    for (size_t i = 0; i < 32; ++i) any |= key[i];
    return any != 0;
}
static bool safe_id(const unsigned char *id, size_t n) {
    if (!n || n > 79) return false;
    for (size_t i = 0; i < n; ++i)
        if (!((id[i] >= 'a' && id[i] <= 'z') || (id[i] >= 'A' && id[i] <= 'Z') ||
              (id[i] >= '0' && id[i] <= '9') || id[i] == '_' || id[i] == '-')) return false;
    return true;
}
static bool datagram_loss(int error) {
    return error == EAGAIN || error == EWOULDBLOCK || error == ENOBUFS ||
           error == ECONNREFUSED || error == ECONNRESET || error == EHOSTUNREACH ||
           error == EHOSTDOWN || error == ENETUNREACH || error == ENETDOWN;
}
/* Inspect only standard, fixed 13-byte DTLS 1.2 record framing (CID disabled).
 * Never splice records: discard the entire datagram on malformed framing or an
 * unauthenticated epoch-0 alert. Header fields alone NEVER authenticate input.
 * Legitimate plaintext error alerts consequently end via the bounded timeout. */
static bool datagram_framing(const unsigned char *packet, size_t n) {
    for (size_t off = 0; off < n;) {
        if (n - off < 13) return false;
        size_t payload = (size_t)packet[off + 11] * 256 + packet[off + 12];
        if (payload > n - off - 13) return false;
        if (packet[off] == 21 && packet[off + 3] == 0 && packet[off + 4] == 0) return false;
        off += 13 + payload;
    }
    return n != 0;
}

static int bio_send(void *arg, const unsigned char *buf, size_t n) {
    struct channel *ch = arg;
    for (;;) {
        /* Datagram records already queued inside Mbed TLS may be lost, just as
         * on the network; consuming them avoids a pending-buffer retry contract. */
        if (mcd_deadline(0) >= ch->io_deadline)
            return ch->datagram ? (int)n : MBEDTLS_ERR_SSL_TIMEOUT;
#ifdef MSG_NOSIGNAL
        ssize_t got = send(ch->fd, buf, n, MSG_NOSIGNAL);
#else
        ssize_t got = send(ch->fd, buf, n, 0);
#endif
        if (got < 0 && errno == EINTR) continue;
        if (got < 0 && ch->datagram && datagram_loss(errno)) return (int)n;
        if (got < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
            return MBEDTLS_ERR_SSL_WANT_WRITE;
        if (got <= 0 || (ch->datagram && (size_t)got != n))
            return MBEDTLS_ERR_SSL_INTERNAL_ERROR;
        return (int)got;
    }
}
static int bio_recv(void *arg, unsigned char *buf, size_t n) {
    struct channel *ch = arg;
    for (;;) {
        /* TIMEOUT means retransmit to Mbed TLS during a DTLS handshake. An
         * empty server has no flight to retransmit: return control to our
         * outer absolute-deadline check instead, including under packet flood. */
        if (mcd_deadline(0) >= ch->io_deadline)
            return ch->datagram && !ch->ready ? MBEDTLS_ERR_SSL_WANT_READ : MBEDTLS_ERR_SSL_TIMEOUT;
        struct iovec iov = { .iov_base = buf, .iov_len = n };
        struct msghdr msg = { .msg_iov = &iov, .msg_iovlen = 1 };
        ssize_t got = recvmsg(ch->fd, &msg, 0);
        if (got < 0 && errno == EINTR) continue;
        if (got < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
            return MBEDTLS_ERR_SSL_WANT_READ;
        if (got < 0 && ch->datagram && datagram_loss(errno)) continue;
        if (got < 0) return MBEDTLS_ERR_SSL_INTERNAL_ERROR;
        if (ch->datagram && (!got || (msg.msg_flags & MSG_TRUNC) ||
                             !datagram_framing(buf, (size_t)got))) continue;
        return (int)got;
    }
}
static void set_timer(void *arg, uint32_t intermediate, uint32_t final) {
    struct channel *ch = arg;
    ch->timer_start = mcd_deadline(0);
    ch->timer_intermediate = intermediate;
    ch->timer_final = final;
}
static int get_timer(void *arg) {
    struct channel *ch = arg;
    if (!ch->timer_final) return -1;
    int64_t elapsed = mcd_deadline(0) - ch->timer_start;
    if (elapsed >= ch->timer_final) return 2;
    if (elapsed >= ch->timer_intermediate) return 1;
    return 0;
}
static int lookup_psk(void *arg, mbedtls_ssl_context *ssl,
                      const unsigned char *identity, size_t n) {
    struct channel *ch = arg;
    unsigned char key[32] = {0};
    int rc = -1;
    if (n && n <= IDENTITY_MAX && !ch->lookup(ch->lookup_arg, identity, n, key) && nonzero_key(key)) {
        rc = mbedtls_ssl_set_hs_psk(ssl, key, sizeof(key));
        if (rc) ch->lookup_error = setup_error(rc);
        if (!rc) { memcpy(ch->identity, identity, n); ch->identity_len = n; }
    }
    mbedtls_platform_zeroize(key, sizeof(key));
    return rc;
}
static int lookup_tls_psk(void *arg, mbedtls_ssl_context *ssl,
                           const unsigned char *identity, size_t n) {
    struct channel *ch = arg;
    bool code = false;
    mcd_contact_kind contact = MCD_BY_CODE;
    for (int i = MCD_BY_CODE; ch->code_lookup && n >= sizeof(code_prefix) && !code && i <= MCD_BY_CALL; ++i)
        if (!memcmp(identity, contact_prefix[i], sizeof(code_prefix) - 1)) { code = true; contact = (mcd_contact_kind)i; }
    const size_t prefix = code ? sizeof(code_prefix) - 1 : sizeof(control_prefix) - 1;
    if (n <= prefix || n > prefix + 79 + 1 + 79 ||
        memcmp(identity, code ? contact_prefix[contact] : control_prefix, prefix)) return -1;
    const unsigned char *caller = identity + prefix;
    const unsigned char *separator = memchr(caller, '|', n - prefix);
    if (!separator) return -1;
    size_t caller_len = (size_t)(separator - caller);
    const unsigned char *recipient = separator + 1;
    size_t recipient_len = n - (size_t)(recipient - identity);
    if (!safe_id(caller, caller_len) || !safe_id(recipient, recipient_len) ||
        recipient_len != strlen(ch->local_id) || memcmp(recipient, ch->local_id, recipient_len) ||
        (caller_len == recipient_len && !memcmp(caller, recipient, caller_len))) return -1;
    char remote[80];
    memcpy(remote, caller, caller_len); remote[caller_len] = '\0';
    unsigned char key[32] = {0};
    int rc = -1;
    if (!(code ? ch->code_lookup(ch->lookup_arg, remote, contact, key) : ch->tls_lookup(ch->lookup_arg, remote, key)) && nonzero_key(key)) {
        rc = mbedtls_ssl_set_hs_psk(ssl, key, sizeof(key));
        if (rc) ch->lookup_error = setup_error(rc);
        if (!rc) { memcpy(ch->peer_id, remote, caller_len + 1); ch->by_code = code; ch->kind = contact; }
    }
    mbedtls_platform_zeroize(key, sizeof(key));
    return rc;
}
static void destroy(struct channel *ch) {
    mbedtls_ssl_free(&ch->ssl);
    mbedtls_ssl_config_free(&ch->conf);
    mbedtls_ssl_cookie_free(&ch->cookie);
    mbedtls_x509_crt_free(&ch->roots);
    if (ch->owns_fd) close(ch->fd);
    mbedtls_platform_zeroize(ch, sizeof(*ch));
}
static int setup(struct channel *ch, int fd, bool server, bool datagram) {
    memset(ch, 0, sizeof(*ch));
    ch->fd = fd; ch->server = server; ch->datagram = datagram;
    mbedtls_ssl_init(&ch->ssl);
    mbedtls_ssl_config_init(&ch->conf);
    mbedtls_ssl_cookie_init(&ch->cookie);
    mbedtls_x509_crt_init(&ch->roots);
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0 || !(flags & O_NONBLOCK)) { errno = EINVAL; return -1; }
    int rc = mbedtls_ssl_config_defaults(&ch->conf,
            server ? MBEDTLS_SSL_IS_SERVER : MBEDTLS_SSL_IS_CLIENT,
            datagram ? MBEDTLS_SSL_TRANSPORT_DATAGRAM : MBEDTLS_SSL_TRANSPORT_STREAM,
            MBEDTLS_SSL_PRESET_DEFAULT);
    if (rc) { errno = setup_error(rc); return -1; }
    mbedtls_ssl_conf_rng(&ch->conf, rng, ch);
    mbedtls_ssl_conf_min_tls_version(&ch->conf, MBEDTLS_SSL_VERSION_TLS1_2);
    mbedtls_ssl_conf_max_tls_version(&ch->conf, MBEDTLS_SSL_VERSION_TLS1_2);
    mbedtls_ssl_conf_ciphersuites(&ch->conf, suites);
    if (datagram) {
        mbedtls_ssl_conf_dtls_anti_replay(&ch->conf, MBEDTLS_SSL_ANTI_REPLAY_ENABLED);
        mbedtls_ssl_conf_handshake_timeout(&ch->conf, 200, 1000);
        if (server) {
            int cookie_rc = mbedtls_ssl_cookie_setup(&ch->cookie, rng, ch);
            if (cookie_rc) { errno = ch->rng_error ? ch->rng_error : setup_error(cookie_rc); return -1; }
            mbedtls_ssl_conf_dtls_cookies(&ch->conf, mbedtls_ssl_cookie_write,
                                         mbedtls_ssl_cookie_check, &ch->cookie);
        }
    }
    return 0;
}
static int finish_setup(struct channel *ch) {
    int rc = mbedtls_ssl_setup(&ch->ssl, &ch->conf);
    if (rc) { errno = setup_error(rc); return -1; }
    mbedtls_ssl_set_bio(&ch->ssl, ch, bio_send, bio_recv, NULL);
    if (ch->datagram) {
        mbedtls_ssl_set_timer_cb(&ch->ssl, ch, set_timer, get_timer);
        mbedtls_ssl_set_mtu(&ch->ssl, 1400);
    }
    return 0;
}
/* A timer wakeup is not an I/O failure: retry Mbed TLS to drive its standard
 * DTLS retransmission state machine. The absolute caller deadline still wins. */
static int wait_io(struct channel *ch, int rc, int64_t deadline) {
    int64_t until = deadline;
    if (ch->datagram && ch->timer_final) {
        int64_t timer = ch->timer_start + ch->timer_final;
        if (timer <= mcd_deadline(0)) return 0;
        if (timer < until) until = timer;
    }
    if (!mcd_wait_fd(ch->fd, rc == MBEDTLS_ERR_SSL_WANT_WRITE ? POLLOUT : POLLIN, until))
        return 0;
    if (errno == ETIMEDOUT && until < deadline && mcd_deadline(0) < deadline) return 0;
    if (ch->datagram && datagram_loss(errno)) return 0;
    return -1;
}
static int failure(struct channel *ch, int error) {
    if (ch->rng_error) error = ch->rng_error;
    ch->failed = true;
    ch->failure_error = error;
    errno = error;
    return -1;
}
static int handshake(struct channel *ch, int64_t deadline) {
    if (ch->failed) { errno = ch->failure_error ? ch->failure_error : EIO; return -1; }
    if (ch->ready) return 0;
    for (;;) {
        int64_t limit = deadline;
        if (ch->datagram && ch->server && !ch->return_path_verified && ch->cookie_deadline < limit)
            limit = ch->cookie_deadline;
        ch->io_deadline = limit;
        if (mcd_deadline(0) >= limit) return failure(ch, ETIMEDOUT);
        int rc = mbedtls_ssl_handshake_step(&ch->ssl);
        if (ch->rng_error) return failure(ch, ch->rng_error);
        if (!rc) {
            /* In this pinned TLS 1.2 server profile successful steps enter
             * CLIENT_HELLO, parse it, then write ServerHello OR HelloVerifyRequest.
             * The HVR path's next step returns HELLO_VERIFY_REQUIRED, not success.
             * Only a fourth successful step proves ServerHello was generated
             * after standard cookie validation. Never inspect private state. */
            if (ch->hello_steps < 4) ++ch->hello_steps;
            if (ch->datagram && ch->server && ch->hello_steps >= 4)
                ch->return_path_verified = true;
            if (mbedtls_ssl_is_handshake_over(&ch->ssl)) { ch->ready = true; return 0; }
            continue;
        }
        if (ch->datagram && ch->server &&
            (rc == MBEDTLS_ERR_SSL_HELLO_VERIFY_REQUIRED ||
             (ch->hello_steps < 2 &&
              (rc == MBEDTLS_ERR_SSL_INVALID_RECORD || rc == MBEDTLS_ERR_SSL_UNEXPECTED_RECORD ||
               rc == MBEDTLS_ERR_SSL_UNEXPECTED_MESSAGE || rc == MBEDTLS_ERR_SSL_DECODE_ERROR))))
            return MBEDTLS_ERR_SSL_HELLO_VERIFY_REQUIRED;
        if (rc != MBEDTLS_ERR_SSL_WANT_READ && rc != MBEDTLS_ERR_SSL_WANT_WRITE)
            /* Hanging up before Finished is a failed attempt, not a local error. */
            return failure(ch, ch->lookup_error ? ch->lookup_error : rc == MBEDTLS_ERR_SSL_CONN_EOF ? EPROTO : library_error(rc));
        if (wait_io(ch, rc, limit)) return failure(ch, errno);
    }
}
static ssize_t channel_io(struct channel *ch, void *buf, size_t n,
                           int64_t deadline, bool write) {
    if (!ch->ready || ch->failed) {
        errno = ch->failed ? (ch->failure_error ? ch->failure_error : EIO) : ENOTCONN;
        return -1;
    }
    if (!n) return 0;
    ch->io_deadline = deadline;
    bool write_started = false;
    for (;;) {
        if (mcd_deadline(0) >= deadline) {
            /* An unstarted write is retryable; after a stream record is queued,
             * Mbed TLS requires retrying the same buffer, so poison on timeout. */
            if (write && write_started) return failure(ch, ETIMEDOUT);
            errno = ETIMEDOUT; return -1;
        }
        if (write) write_started = true;
        int rc = write ? mbedtls_ssl_write(&ch->ssl, buf, n) : mbedtls_ssl_read(&ch->ssl, buf, n);
        if (ch->rng_error) return failure(ch, ch->rng_error);
        if (rc > 0) return rc;
        if (!rc || rc == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY) {
            ch->failed = true;
            return 0;
        }
        if (!write && rc == MBEDTLS_ERR_SSL_TIMEOUT) { errno = ETIMEDOUT; return -1; }
        if (rc != MBEDTLS_ERR_SSL_WANT_READ && rc != MBEDTLS_ERR_SSL_WANT_WRITE)
            return failure(ch, ch->lookup_error ? ch->lookup_error : library_error(rc));
        if (wait_io(ch, rc, deadline)) {
            if (!write && errno == ETIMEDOUT) return -1;
            return failure(ch, errno);
        }
    }
}

static struct tls_slot *find_slot(int fd) {
    for (size_t i = 0; i < MCD_TLS_MAX; ++i)
        if (registry[i].ch && registry[i].fd == fd) return &registry[i];
    return NULL;
}
/* Keep the original socket pinned: even an accidentally reused public fd can
 * never send authenticated bytes to a replacement socket. Some kernels report
 * zero inode numbers for sockets, so compare local/remote endpoints as well. */
static bool same_socket(int fd, int pinned) {
    struct sockaddr_storage a = {0}, b = {0};
    socklen_t na = sizeof(a), nb = sizeof(b);
    if (getsockname(fd, (struct sockaddr *)&a, &na) ||
        getsockname(pinned, (struct sockaddr *)&b, &nb) ||
        na != nb || memcmp(&a, &b, na)) return false;
    memset(&a, 0, sizeof(a)); memset(&b, 0, sizeof(b));
    na = sizeof(a); nb = sizeof(b);
    return !getpeername(fd, (struct sockaddr *)&a, &na) &&
           !getpeername(pinned, (struct sockaddr *)&b, &nb) &&
           na == nb && !memcmp(&a, &b, na);
}
/* Only the owner can borrow/free the context, so no pointer survives a concurrent
 * close. The registry lock never spans network I/O; worker shutdown elsewhere
 * only calls shutdown(), not TLS close. */
static struct channel *owned_channel(int fd) {
    pthread_mutex_lock(&registry_mu);
    struct tls_slot *slot = find_slot(fd);
    struct channel *ch = NULL;
    if (!slot) errno = ENOTCONN;
    else if (!pthread_equal(slot->owner, pthread_self())) errno = EPERM;
    else {
        struct stat st;
        if (fstat(fd, &st) || st.st_dev != slot->device || st.st_ino != slot->inode ||
            !same_socket(fd, slot->ch->fd))
            errno = EBADF;
        else ch = slot->ch;
    }
    pthread_mutex_unlock(&registry_mu);
    return ch;
}
bool mcd_tls_active(int fd) {
    pthread_mutex_lock(&registry_mu);
    bool active = find_slot(fd) != NULL;
    pthread_mutex_unlock(&registry_mu);
    return active;
}
enum tls_kind { TLS_SERVER, TLS_PAIR, TLS_PUBLIC, TLS_CODE /* + mcd_contact_kind, last */ };
/* remote is the peer's id, or the host name of a public site. */
static int tls_open(int fd, int kind, const char *local_id, const char *remote,
                     const unsigned char psk[32], mcd_tls_psk_lookup lookup, mcd_tls_code_lookup by_code,
                     void *arg, int64_t deadline) {
    bool server = kind == TLS_SERVER;
    if (kind == TLS_PUBLIC ? !remote || !*remote :
        !local_id || !safe_id((const unsigned char *)local_id, strlen(local_id)) ||
        (server ? !lookup : (!remote || !safe_id((const unsigned char *)remote, strlen(remote)) ||
                             !strcmp(local_id, remote) || !psk || !nonzero_key(psk)))) {
        errno = EINVAL; return -1;
    }
    struct stat st;
    if (fstat(fd, &st)) return -1;
    int pinned = dup(fd);
    if (pinned < 0) return -1;
    if (fcntl(pinned, F_SETFD, FD_CLOEXEC)) { close(pinned); return -1; }
    struct channel *ch = calloc(1, sizeof(*ch));
    if (!ch) { close(pinned); return -1; }
    pthread_mutex_lock(&registry_mu);
    struct tls_slot *slot = NULL;
    bool duplicate = find_slot(fd) != NULL;
    if (!duplicate) for (size_t i = 0; i < MCD_TLS_MAX; ++i)
        if (!registry[i].ch) { slot = &registry[i]; break; }
    if (slot) *slot = (struct tls_slot){ ch, fd, pthread_self(), st.st_dev, st.st_ino };
    pthread_mutex_unlock(&registry_mu);
    if (!slot) { close(pinned); free(ch); errno = duplicate ? EALREADY : ENOSPC; return -1; }
    int rc = setup(ch, pinned, server, false);
    ch->owns_fd = true;
    if (rc) return failure(ch, errno);
    if (kind == TLS_PUBLIC) {
        for (size_t i = 0; !rc && i < sizeof(tls_roots) / sizeof(tls_roots[0]); ++i)
            rc = mbedtls_x509_crt_parse_der_nocopy(&ch->roots, tls_roots[i].der, tls_roots[i].size);
        if (rc) return failure(ch, EIO);
        mbedtls_ssl_conf_ciphersuites(&ch->conf, public_suites);
        mbedtls_ssl_conf_ca_chain(&ch->conf, &ch->roots, NULL);
        mbedtls_ssl_conf_authmode(&ch->conf, MBEDTLS_SSL_VERIFY_REQUIRED);
        if (finish_setup(ch)) return failure(ch, errno);
        rc = mbedtls_ssl_set_hostname(&ch->ssl, remote);
        if (rc) return failure(ch, setup_error(rc));
        return handshake(ch, deadline);
    }
    memcpy(ch->local_id, local_id, strlen(local_id) + 1);
    if (server) {
        ch->tls_lookup = lookup; ch->code_lookup = by_code; ch->lookup_arg = arg;
        mbedtls_ssl_conf_ciphersuites(&ch->conf, server_suites);
        mbedtls_ssl_conf_psk_cb(&ch->conf, lookup_tls_psk, ch);
    } else {
        bool code = kind >= TLS_CODE;
        char identity[sizeof(control_prefix) + 79 + 1 + 79];
        int n = snprintf(identity, sizeof(identity), "%s%s|%s", code ? contact_prefix[kind - TLS_CODE] : control_prefix, local_id, remote);
        memcpy(ch->peer_id, remote, strlen(remote) + 1);
        ch->by_code = code;
        if (code) mbedtls_ssl_conf_ciphersuites(&ch->conf, code_suites);
        rc = mbedtls_ssl_conf_psk(&ch->conf, psk, 32, (const unsigned char *)identity, (size_t)n);
        if (rc) return failure(ch, setup_error(rc));
    }
    if (finish_setup(ch)) return failure(ch, errno);
    if (handshake(ch, deadline)) return -1;
    /* Each kind of secret belongs to one ciphersuite. */
    if (mbedtls_ssl_get_ciphersuite_id_from_ssl(&ch->ssl) != (ch->by_code ? code_suites : suites)[0])
        return failure(ch, EPROTO);
    return 0;
}
int mcd_tls_open_client(int fd, const char *local_id, const char *remote_id,
                         const unsigned char psk[32], int64_t deadline) {
    return tls_open(fd, TLS_PAIR, local_id, remote_id, psk, NULL, NULL, NULL, deadline);
}
int mcd_tls_open_code(int fd, const char *local_id, const char *remote_id, mcd_contact_kind kind,
                      const unsigned char secret[32], int64_t deadline) {
    return tls_open(fd, TLS_CODE + (int)kind, local_id, remote_id, secret, NULL, NULL, NULL, deadline);
}
int mcd_tls_open_public(int fd, const char *host, int64_t deadline) {
    return tls_open(fd, TLS_PUBLIC, NULL, host, NULL, NULL, NULL, NULL, deadline);
}
bool mcd_tls_by_code(int fd) {
    struct channel *ch = owned_channel(fd);
    return ch && ch->ready && !ch->failed && ch->by_code;
}
mcd_contact_kind mcd_tls_contact_kind(int fd) {
    struct channel *ch = owned_channel(fd);
    return ch ? ch->kind : MCD_BY_CODE;
}
int mcd_tls_open_server(int fd, const char *local_id, mcd_tls_psk_lookup lookup,
                         mcd_tls_code_lookup by_code, void *arg, int64_t deadline) {
    return tls_open(fd, TLS_SERVER, local_id, NULL, NULL, lookup, by_code, arg, deadline);
}
int mcd_tls_peer(int fd, char *out, size_t cap) {
    struct channel *ch = owned_channel(fd);
    if (!ch) return -1;
    if (!ch->ready || ch->failed) { errno = ENOTCONN; return -1; }
    size_t n = strlen(ch->peer_id) + 1;
    if (!out || cap < n) { errno = EMSGSIZE; return -1; }
    memcpy(out, ch->peer_id, n);
    return 0;
}
ssize_t mcd_tls_read(int fd, void *buf, size_t n, int64_t deadline) {
    struct channel *ch = owned_channel(fd);
    return ch ? channel_io(ch, buf, n, deadline, false) : -1;
}
ssize_t mcd_tls_write(int fd, const void *buf, size_t n, int64_t deadline) {
    struct channel *ch = owned_channel(fd);
    return ch ? channel_io(ch, (void *)buf, n, deadline, true) : -1;
}
int mcd_tls_take(int fd) {
    pthread_mutex_lock(&registry_mu);
    struct tls_slot *slot = find_slot(fd);
    if (slot) slot->owner = pthread_self();
    pthread_mutex_unlock(&registry_mu);
    if (slot) return 0;
    errno = ENOTCONN;
    return -1;
}
void mcd_tls_close(int fd) {
    pthread_mutex_lock(&registry_mu);
    struct tls_slot *slot = find_slot(fd);
    struct channel *ch = NULL;
    if (slot && pthread_equal(slot->owner, pthread_self())) {
        ch = slot->ch;
        memset(slot, 0, sizeof(*slot));
    }
    pthread_mutex_unlock(&registry_mu);
    if (ch) { destroy(ch); free(ch); }
}

mcd_dtls *mcd_dtls_client(int fd, const char *identity, const unsigned char psk[32]) {
    if (!identity || !psk || !nonzero_key(psk) || !*identity || strlen(identity) > IDENTITY_MAX) {
        errno = EINVAL; return NULL;
    }
    mcd_dtls *ctx = calloc(1, sizeof(*ctx));
    if (!ctx) return NULL;
    if (setup(&ctx->ch, fd, false, true)) { mcd_dtls_free(ctx); return NULL; }
    int rc = mbedtls_ssl_conf_psk(&ctx->ch.conf, psk, 32,
                                 (const unsigned char *)identity, strlen(identity));
    if (rc) { mcd_dtls_free(ctx); errno = setup_error(rc); return NULL; }
    if (finish_setup(&ctx->ch)) { int error = errno; mcd_dtls_free(ctx); errno = error; return NULL; }
    ctx->ch.identity_len = strlen(identity);
    memcpy(ctx->ch.identity, identity, ctx->ch.identity_len);
    return ctx;
}
/* The standard DTLS server's HelloVerifyRequest requires a session reset.
 * Retain only its public address/port binding across that reset, never keys. */
struct dtls_server {
    mcd_dtls base;
    size_t peer_len;
    unsigned char peer_id[];
};
mcd_dtls *mcd_dtls_server(int fd, const void *peer_id, size_t peer_len,
                         mcd_dtls_psk_lookup lookup, void *arg) {
    if (!peer_id || !peer_len || peer_len > 128 || !lookup) { errno = EINVAL; return NULL; }
    struct dtls_server *server = calloc(1, sizeof(*server) + peer_len);
    if (!server) return NULL;
    server->peer_len = peer_len;
    memcpy(server->peer_id, peer_id, peer_len);
    struct channel *ch = &server->base.ch;
    if (setup(ch, fd, true, true)) { mcd_dtls_free(&server->base); return NULL; }
    ch->lookup = lookup; ch->lookup_arg = arg;
    mbedtls_ssl_conf_psk_cb(&ch->conf, lookup_psk, ch);
    if (finish_setup(ch)) {
        int error = errno; mcd_dtls_free(&server->base); errno = error; return NULL;
    }
    int rc = mbedtls_ssl_set_client_transport_id(&ch->ssl, peer_id, peer_len);
    if (rc) { mcd_dtls_free(&server->base); errno = setup_error(rc); return NULL; }
    return &server->base;
}
static int dtls_handshake(mcd_dtls *ctx, int64_t deadline) {
    if (!ctx) { errno = EINVAL; return -1; }
    for (;;) {
        int rc = handshake(&ctx->ch, deadline);
        if (rc != MBEDTLS_ERR_SSL_HELLO_VERIFY_REQUIRED) return rc;
        struct dtls_server *server = (struct dtls_server *)ctx;
        rc = mbedtls_ssl_session_reset(&ctx->ch.ssl);
        if (!rc) rc = mbedtls_ssl_set_client_transport_id(&ctx->ch.ssl, server->peer_id, server->peer_len);
        if (rc) return failure(&ctx->ch, setup_error(rc));
        mbedtls_ssl_set_mtu(&ctx->ch.ssl, 1400);
        ctx->ch.hello_steps = 0;
        ctx->ch.identity_len = 0;
    }
}
int mcd_dtls_handshake(mcd_dtls *ctx, int64_t deadline) {
    if (!ctx) { errno = EINVAL; return -1; }
    ctx->ch.cookie_deadline = deadline;
    return dtls_handshake(ctx, deadline);
}
int mcd_dtls_handshake_server(mcd_dtls *ctx, int64_t cookie_deadline, int64_t finished_deadline) {
    if (!ctx || !ctx->ch.server) { errno = EINVAL; return -1; }
    ctx->ch.cookie_deadline = cookie_deadline;
    return dtls_handshake(ctx, finished_deadline);
}
bool mcd_dtls_return_path_verified(const mcd_dtls *ctx) {
    return ctx && ctx->ch.server && ctx->ch.return_path_verified;
}
ssize_t mcd_dtls_read(mcd_dtls *ctx, void *buf, size_t n, int64_t deadline) {
    if (!ctx || !buf || !n) { errno = EINVAL; return -1; }
    size_t cap = n < MCD_DTLS_PAYLOAD_MAX ? n : MCD_DTLS_PAYLOAD_MAX;
    ssize_t got = channel_io(&ctx->ch, buf, cap, deadline, false);
    if (got <= 0) return got;
    if (mbedtls_ssl_get_bytes_avail(&ctx->ch.ssl))
        return failure(&ctx->ch, EMSGSIZE);
    return got;
}
ssize_t mcd_dtls_write(mcd_dtls *ctx, const void *buf, size_t n, int64_t deadline) {
    if (!ctx || !buf || !n || n > MCD_DTLS_PAYLOAD_MAX) { errno = EMSGSIZE; return -1; }
    if (!ctx->ch.ready || ctx->ch.failed) {
        errno = ctx->ch.failed ? (ctx->ch.failure_error ? ctx->ch.failure_error : EIO) : ENOTCONN;
        return -1;
    }
    int limit = mbedtls_ssl_get_max_out_record_payload(&ctx->ch.ssl);
    if (limit < 0) return failure(&ctx->ch, setup_error(limit));
    if (n > (size_t)limit) { errno = EMSGSIZE; return -1; }
    ssize_t got = channel_io(&ctx->ch, (void *)buf, n, deadline, true);
    if (got > 0 && (size_t)got != n) return failure(&ctx->ch, EMSGSIZE);
    return got;
}
const unsigned char *mcd_dtls_identity(const mcd_dtls *ctx, size_t *n) {
    if (n) *n = 0;
    if (!ctx || !ctx->ch.ready || ctx->ch.failed) return NULL;
    if (n) *n = ctx->ch.identity_len;
    return ctx->ch.identity;
}
void mcd_dtls_free(mcd_dtls *ctx) {
    if (!ctx) return;
    destroy(&ctx->ch);
    free(ctx);
}
