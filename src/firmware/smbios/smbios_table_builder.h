#ifndef LAPISID_SMBIOS_TABLE_BUILDER_H
#define LAPISID_SMBIOS_TABLE_BUILDER_H

#include <stddef.h>
#include <stdint.h>

/* System Information (Type 1), DSP0134 3.8.0 section 7.2 Table 10. */
#define LAPISID_SMBIOS_TYPE1_FORMATTED_LENGTH 27u      /* 1Bh, SMBIOS 2.4+ */
#define LAPISID_SMBIOS_MANUFACTURER_INDEX_OFFSET 4u
#define LAPISID_SMBIOS_PRODUCT_INDEX_OFFSET 5u
#define LAPISID_SMBIOS_VERSION_INDEX_OFFSET 6u
#define LAPISID_SMBIOS_SERIAL_INDEX_OFFSET 7u
#define LAPISID_SMBIOS_UUID_OFFSET 8u
#define LAPISID_SMBIOS_WAKE_UP_TYPE_OFFSET 24u         /* 18h */
#define LAPISID_SMBIOS_SKU_INDEX_OFFSET 25u            /* 19h */
#define LAPISID_SMBIOS_FAMILY_INDEX_OFFSET 26u         /* 1Ah */
/* Handles 0FF00h-0FFFFh are reserved (DSP0134 section 6.1.2, 2.1+). */
#define LAPISID_SMBIOS_HANDLE_MAX 0xFEFFu

typedef enum {
    LAPISID_SMBIOS_OK = 0,
    LAPISID_SMBIOS_INVALID = 1,
    LAPISID_SMBIOS_TOO_SMALL = 2,
    LAPISID_SMBIOS_OVERFLOW = 3
} lapisid_smbios_status;

/* Stores the byte that makes the 8-bit sum of data[0..size-1] zero.
 * NULL data, NULL checksum or size 0 returns LAPISID_SMBIOS_INVALID, so a
 * checksum is never invented. *checksum is 0 on any error. */
lapisid_smbios_status lapisid_checksum8(const uint8_t *data, size_t size,
                                        uint8_t *checksum);
/* uuid_text: NUL-terminated string. Only the canonical 36-character form
 * (8-4-4-4-12 hex digits) is accepted; shorter, longer or malformed input
 * returns LAPISID_SMBIOS_INVALID without reading past the terminator.
 * The all-00h ("not present") and all-FFh ("not present, settable") values
 * of DSP0134 section 7.2.1 are not identities and are rejected too.
 * Other UUID versions are accepted here; the stricter profile schema
 * (lowercase UUIDv4) is checked by tools/lapisid_profiles.py.
 * A NULL uuid_text or output also returns LAPISID_SMBIOS_INVALID.
 * output is written only on success. */
lapisid_smbios_status lapisid_smbios_uuid_bytes(const char *uuid_text,
                                                 uint8_t output[16]);
/*
 * Host-testable serialization only; does not redirect any firmware mapping.
 * - handle: 0 to LAPISID_SMBIOS_HANDLE_MAX.
 * - wake_up_type: offset 18h. It is not an identity field, so the caller
 *   passes the physical value through. Only 01h and 03h-08h are accepted
 *   (DSP0134 7.2.2 Table 12): 00h is Reserved, Type 1 must not report
 *   02h Unknown (6.2 Table 4), and higher values are undefined.
 * - manufacturer, product, version, serial: 1 to 64 bytes each. SKU Number
 *   and Family reference no string (0).
 * On any error *written is 0 (when written is not NULL) and output is not
 * modified.
 */
lapisid_smbios_status lapisid_smbios_type1_build(
    uint8_t *output, size_t capacity, size_t *written, uint16_t handle,
    uint8_t wake_up_type, const char *manufacturer, const char *product,
    const char *version, const char *serial, const char *uuid_text);

#endif
