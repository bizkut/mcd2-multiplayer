#include "stun.h"

#include <string.h>
#include <sys/socket.h>

#define COOKIE 0x2112a442u
#define BINDING_REQUEST 0x0001u
#define BINDING_SUCCESS 0x0101u
#define MAPPED_ADDRESS 0x0001u
#define XOR_MAPPED_ADDRESS 0x0020u
#define FINGERPRINT 0x8028u

static uint16_t get16(const unsigned char *p) { return (uint16_t)(p[0] << 8 | p[1]); }
static uint32_t get32(const unsigned char *p) { return (uint32_t)get16(p) << 16 | get16(p + 2); }
static void put16(unsigned char *p, uint16_t v) { p[0] = (unsigned char)(v >> 8); p[1] = (unsigned char)v; }
static void put32(unsigned char *p, uint32_t v) { put16(p, (uint16_t)(v >> 16)); put16(p + 2, (uint16_t)v); }

void mcd_stun_request(unsigned char out[MCD_STUN_REQUEST_SIZE], const unsigned char id[MCD_STUN_ID_SIZE])
{
    put16(out, BINDING_REQUEST);
    put16(out + 2, 0);
    put32(out + 4, COOKIE);
    memcpy(out + 8, id, MCD_STUN_ID_SIZE);
}

bool mcd_stun_is_message(const unsigned char *data, size_t size)
{
    return size >= MCD_STUN_REQUEST_SIZE && !(data[0] & 0xc0) && get32(data + 4) == COOKIE &&
           !(get16(data + 2) & 3) && size == MCD_STUN_REQUEST_SIZE + (size_t)get16(data + 2);
}

static uint32_t crc32(const unsigned char *p, size_t n)
{
    uint32_t crc = 0xffffffffu;
    while (n--) {
        crc ^= *p++;
        for (int bit = 0; bit < 8; ++bit) crc = crc >> 1 ^ (crc & 1 ? 0xedb88320u : 0);
    }
    return ~crc;
}

int mcd_stun_response(const unsigned char *data, size_t size,
                      const unsigned char id[MCD_STUN_ID_SIZE], struct sockaddr_in *mapped)
{
    if (!mcd_stun_is_message(data, size) || get16(data) != BINDING_SUCCESS ||
        memcmp(data + 8, id, MCD_STUN_ID_SIZE)) return -1;
    uint32_t address = 0, plain_address = 0;
    uint16_t port = 0, plain_port = 0;
    for (size_t at = MCD_STUN_REQUEST_SIZE; at < size;) {
        if (size - at < 4) return -1;
        uint16_t type = get16(data + at);
        size_t length = get16(data + at + 2), padded = (length + 3) & ~(size_t)3;
        const unsigned char *value = data + at + 4;
        if (padded > size - at - 4) return -1;
        if (type == FINGERPRINT &&
            (length != 4 || at + 8 != size || get32(value) != (crc32(data, at) ^ 0x5354554eu))) return -1;
        /* Only the first of each counts. Anything but IPv4 is not ours to use. */
        if (length == 8 && value[1] == 1) {
            if (type == XOR_MAPPED_ADDRESS && !port) {
                port = get16(value + 2) ^ (uint16_t)(COOKIE >> 16);
                address = get32(value + 4) ^ COOKIE;
            } else if (type == MAPPED_ADDRESS && !plain_port) {
                plain_port = get16(value + 2);
                plain_address = get32(value + 4);
            }
        }
        at += 4 + padded;
    }
    if (!port) { port = plain_port; address = plain_address; }
    /* Nobody can send to these, and passing them on would misdirect peers. */
    if (!port || !address || address >> 24 == 127 || address >= 0xe0000000u) return -1;
    memset(mapped, 0, sizeof(*mapped));
    mapped->sin_family = AF_INET;
    mapped->sin_port = htons(port);
    mapped->sin_addr.s_addr = htonl(address);
    return 0;
}
