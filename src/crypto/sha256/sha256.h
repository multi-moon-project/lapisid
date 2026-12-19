#ifndef LAPISID_CRYPTO_SHA256_SHA256_H
#define LAPISID_CRYPTO_SHA256_SHA256_H

#include <stddef.h>
#include <stdint.h>

/* SHA-256 as FIPS 180-4 defines it: padding section 5.1.1, initial hash
 * value section 5.3.3, constants section 4.2.2, functions section 4.1.2
 * and the hash computation section 6.2.2 (docs/18 section 27). Freestanding:
 * no library call, no table but the 64 constants and the initial hash
 * value, and no frame near the 4 KiB at which the MSVC target probes the
 * stack.
 *
 * Every function here is total over its preconditions, so none returns a
 * status: context and digest are not NULL, data is not NULL unless length
 * is 0, the input of one computation totals less than 2^61 bytes (FIPS
 * 180-4 section 1: a SHA-256 message has fewer than 2^64 bits), and init
 * runs before update and final, and again before the context is used after
 * final. Nothing here is secret yet: nothing is wiped and nothing compares
 * in constant time, so a later HMAC caller wipes its own contexts and uses
 * its own compare.
 *
 * The tests reach 2^29 bytes (SHA2_Additional #11), whose bit length
 * needs the upper half of the padding's 64-bit length field. No test
 * reaches a byte count of 2^32 or more: the one caller, the firmware
 * identity check, hashes at most about 28 + 3 x 65,5xx bytes (docs/18
 * section 27, review FR-S3 and FR-T8). */

#define LAPISID_SHA256_DIGEST_SIZE 32u
#define LAPISID_SHA256_BLOCK_SIZE 64u

/* state is H0..H7; length counts the bytes absorbed; block[0 .. used)
 * holds the bytes of the current block, used 0..63; reserved is 0. 112
 * bytes, no padding: state at 0, length at 32, block at 40, used at 104 and
 * reserved at 108. */
typedef struct {
    uint32_t state[8];
    uint64_t length;
    uint8_t block[LAPISID_SHA256_BLOCK_SIZE];
    uint32_t used;
    uint32_t reserved;
} lapisid_sha256_context;

/* Sets state to H(0) and length, used and reserved to 0. */
void lapisid_sha256_init(lapisid_sha256_context *context);
/* Absorbs data[0 .. length), byte by byte, compressing each full block. */
void lapisid_sha256_update(lapisid_sha256_context *context,
                           const uint8_t *data, size_t length);
/* Pads, writes the 32-byte digest, state[0] first and each word
 * big-endian, and leaves the context finished: init runs again before any
 * further use. */
void lapisid_sha256_final(lapisid_sha256_context *context,
                          uint8_t digest[LAPISID_SHA256_DIGEST_SIZE]);

#endif
