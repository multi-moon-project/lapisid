#include "sha256.h"

/* FIPS 180-4 section 4.2.2. */
static const uint32_t round_constants[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
    0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
    0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
    0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
    0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
    0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
    0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
    0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
    0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

/* FIPS 180-4 section 5.3.3. */
static const uint32_t initial_state[8] = {
    0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
    0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u
};

/* Section 3.2: ROTR^n for 0 < n < 32, which every caller passes. */
static uint32_t rotr(uint32_t x, unsigned n)
{
    return (x >> n) | (x << (32u - n));
}

/* Section 6.2.2 for the block in context->block. */
static void compress(lapisid_sha256_context *context)
{
    uint32_t w[64];
    uint32_t v[8];
    uint32_t t;
    for (t = 0; t < 16u; ++t)
        w[t] = (uint32_t)context->block[4u * t] << 24 |
               (uint32_t)context->block[4u * t + 1u] << 16 |
               (uint32_t)context->block[4u * t + 2u] << 8 |
               (uint32_t)context->block[4u * t + 3u];
    for (t = 16; t < 64u; ++t) {
        const uint32_t s0 = rotr(w[t - 15u], 7) ^ rotr(w[t - 15u], 18) ^
                            (w[t - 15u] >> 3);
        const uint32_t s1 = rotr(w[t - 2u], 17) ^ rotr(w[t - 2u], 19) ^
                            (w[t - 2u] >> 10);
        w[t] = s1 + w[t - 7u] + s0 + w[t - 16u];
    }
    for (t = 0; t < 8u; ++t)
        v[t] = context->state[t];
    for (t = 0; t < 64u; ++t) {
        const uint32_t e = v[4];
        const uint32_t a = v[0];
        const uint32_t t1 = v[7] + (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) +
                            ((e & v[5]) ^ (~e & v[6])) + round_constants[t] +
                            w[t];
        const uint32_t t2 = (rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) +
                            ((a & v[1]) ^ (a & v[2]) ^ (v[1] & v[2]));
        v[7] = v[6];
        v[6] = v[5];
        v[5] = e;
        v[4] = v[3] + t1;
        v[3] = v[2];
        v[2] = v[1];
        v[1] = a;
        v[0] = t1 + t2;
    }
    for (t = 0; t < 8u; ++t)
        context->state[t] += v[t];
}

void lapisid_sha256_init(lapisid_sha256_context *context)
{
    uint32_t i;
    for (i = 0; i < 8u; ++i)
        context->state[i] = initial_state[i];
    context->length = 0;
    context->used = 0;
    context->reserved = 0;
}

void lapisid_sha256_update(lapisid_sha256_context *context,
                           const uint8_t *data, size_t length)
{
    size_t i;
    for (i = 0; i < length; ++i) {
        context->block[context->used] = data[i];
        if (++context->used == LAPISID_SHA256_BLOCK_SIZE) {
            compress(context);
            context->used = 0;
        }
    }
    context->length += (uint64_t)length;
}

void lapisid_sha256_final(lapisid_sha256_context *context,
                          uint8_t digest[LAPISID_SHA256_DIGEST_SIZE])
{
    /* Section 5.1.1: the bit 1, zeros to 448 bits modulo 512, then the
     * message length in bits as a 64-bit big-endian integer. */
    const uint64_t bits = context->length << 3;
    uint32_t i;
    context->block[context->used++] = 0x80u;
    if (context->used > 56u) {
        while (context->used < LAPISID_SHA256_BLOCK_SIZE)
            context->block[context->used++] = 0;
        compress(context);
        context->used = 0;
    }
    while (context->used < 56u)
        context->block[context->used++] = 0;
    for (i = 0; i < 8u; ++i)
        context->block[56u + i] = (uint8_t)(bits >> (56u - 8u * i));
    compress(context);
    for (i = 0; i < LAPISID_SHA256_DIGEST_SIZE; ++i)
        digest[i] = (uint8_t)(context->state[i / 4u] >> (24u - 8u * (i % 4u)));
}
