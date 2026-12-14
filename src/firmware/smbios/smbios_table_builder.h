#ifndef LAPISID_SMBIOS_TABLE_BUILDER_H
#define LAPISID_SMBIOS_TABLE_BUILDER_H

#include <stddef.h>
#include <stdint.h>

#define LAPISID_SMBIOS_TYPE1_FORMATTED_LENGTH 27u
#define LAPISID_SMBIOS_UUID_OFFSET 8u
#define LAPISID_SMBIOS_SERIAL_INDEX_OFFSET 7u

typedef enum {
    LAPISID_SMBIOS_OK = 0,
    LAPISID_SMBIOS_INVALID = 1,
    LAPISID_SMBIOS_TOO_SMALL = 2,
    LAPISID_SMBIOS_OVERFLOW = 3
} lapisid_smbios_status;

uint8_t lapisid_checksum8(const uint8_t *data, size_t size);
/* uuid_text: NUL-terminated string. Only the canonical 36-character form
 * (8-4-4-4-12 hex digits) is accepted; shorter, longer or malformed input
 * returns LAPISID_SMBIOS_INVALID without reading past the terminator.
 * A NULL uuid_text or output also returns LAPISID_SMBIOS_INVALID. */
lapisid_smbios_status lapisid_smbios_uuid_bytes(const char *uuid_text,
                                                 uint8_t output[16]);
/* Host-testable serialization only; does not redirect any firmware mapping. */
lapisid_smbios_status lapisid_smbios_type1_build(
    uint8_t *output, size_t capacity, size_t *written, uint16_t handle,
    const char *manufacturer, const char *product,
    const char *version, const char *serial, const char *uuid_text);

#endif
