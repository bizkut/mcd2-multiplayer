#include "keys.h"
#include "os_random.h"

#include <mbedtls/ecp.h>
#include <mbedtls/md.h>
#include <mbedtls/platform_util.h>
#include <mbedtls/sha256.h>
#include <stdio.h>
#include <string.h>

static int random_bytes(void *unused, unsigned char *out, size_t n) { (void)unused; return mcd_os_random(out, n); }
static void to_hex(const unsigned char in[32], char out[MCD_TOKEN_CAP]) {
    for (int i = 0; i < 32; ++i) snprintf(out + 2 * i, 3, "%02x", in[i]);
}
static int from_hex(const char *in, unsigned char out[32]) {
    if (!mcd_token_hex(in)) return -1;
    for (int i = 0; i < 32; ++i) {
        unsigned value;
        if (sscanf(in + 2 * i, "%2x", &value) != 1) return -1;
        out[i] = (unsigned char)value;
    }
    return 0;
}
static int mac(const unsigned char key[32], const char *text, size_t n, unsigned char out[32]) {
    return mbedtls_md_hmac(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), key, 32, (const unsigned char *)text, n, out) ? -1 : 0;
}

/* Our private key times a point: the base point when theirs is NULL. */
static int multiply(const char *token, const unsigned char theirs[32], unsigned char out[32]) {
    static const char label[] = "mcd2-key-v1|";
    char text[sizeof(label) + MCD_TOKEN_CAP];
    unsigned char secret[32];
    size_t n = 0;
    int result = -1, size = snprintf(text, sizeof(text), "%s%s", label, token);
    mbedtls_ecp_group group;
    mbedtls_ecp_point in, product;
    mbedtls_mpi scalar;
    mbedtls_ecp_group_init(&group); mbedtls_ecp_point_init(&in); mbedtls_ecp_point_init(&product); mbedtls_mpi_init(&scalar);
    if (mbedtls_sha256((const unsigned char *)text, (size_t)size, secret, 0)) goto done;
    secret[0] &= 248; secret[31] = (secret[31] & 127) | 64;
    /* The multiplication refuses points of low order. */
    if (mbedtls_ecp_group_load(&group, MBEDTLS_ECP_DP_CURVE25519) || mbedtls_mpi_read_binary_le(&scalar, secret, 32) ||
        (theirs && mbedtls_ecp_point_read_binary(&group, &in, theirs, 32)) ||
        mbedtls_ecp_mul(&group, &product, &scalar, theirs ? &in : &group.G, random_bytes, NULL) ||
        mbedtls_ecp_point_write_binary(&group, &product, MBEDTLS_ECP_PF_UNCOMPRESSED, &n, out, 32) || n != 32) goto done;
    result = 0;
done:
    mbedtls_mpi_free(&scalar); mbedtls_ecp_point_free(&product); mbedtls_ecp_point_free(&in); mbedtls_ecp_group_free(&group);
    mbedtls_platform_zeroize(secret, sizeof(secret)); mbedtls_platform_zeroize(text, sizeof(text));
    return result;
}

int mcd_keys_public(const char *token, char out[MCD_TOKEN_CAP]) {
    unsigned char key[32];
    if (!mcd_token_hex(token) || multiply(token, NULL, key)) return -1;
    to_hex(key, out);
    return 0;
}

void mcd_keys_id(const char *public_key, char id[37]) {
    char text[16 + MCD_TOKEN_CAP];
    unsigned char h[32] = {0};
    int n = snprintf(text, sizeof(text), "mcd2-id-v1|%.64s", public_key);
    id[0] = 0;
    if (mbedtls_sha256((const unsigned char *)text, (size_t)n, h, 0)) return;
    h[6] = (h[6] & 15) | 0x40; h[8] = (h[8] & 63) | 0x80; /* the form of a UUID */
    snprintf(id, 37, "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x", h[0], h[1], h[2], h[3], h[4], h[5],
             h[6], h[7], h[8], h[9], h[10], h[11], h[12], h[13], h[14], h[15]);
}

int mcd_keys_pair(const char *other_public, const char *host_id, const char *guest_id, char key[MCD_TOKEN_CAP]) {
    unsigned char theirs[32], shared[32], out[32];
    char text[32 + 2 * MCD_ID_CAP];
    int n = snprintf(text, sizeof(text), "mcd2-pair-v2|%s|%s", host_id, guest_id);
    int result = from_hex(other_public, theirs) || multiply(mcd_self.token, theirs, shared) || mac(shared, text, (size_t)n, out) ? -1 : 0;
    if (!result) to_hex(out, key);
    mbedtls_platform_zeroize(shared, sizeof(shared)); mbedtls_platform_zeroize(out, sizeof(out));
    return result;
}

int mcd_keys_proof(const char *key, const char *role, const char *host_random, const char *guest_random,
                   char out[MCD_TOKEN_CAP]) {
    unsigned char raw[32], sum[32];
    char text[32 + 2 * MCD_TOKEN_CAP];
    int n = snprintf(text, sizeof(text), "mcd2-proof-v2|%.5s|%.64s|%.64s", role, host_random, guest_random);
    int result = from_hex(key, raw) || mac(raw, text, (size_t)n, sum) ? -1 : 0;
    if (!result) to_hex(sum, out);
    mbedtls_platform_zeroize(raw, sizeof(raw));
    return result;
}
