#include "smbios_table_builder.h"

/* Serialize reviewed logical identity fields while preserving non-identity
 * values and validating all bounds before writing. */
static size_t text_length(const char *text, size_t limit)
{
    size_t length = 0;
    if (text == (const char *)0)
        return 0;
    while (length < limit && text[length] != '\0')
        ++length;
    return length;
}

lapisid_smbios_status lapisid_checksum8(const uint8_t *data, size_t size,
                                        uint8_t *checksum)
{
    uint8_t sum = 0;
    size_t index;
    if (checksum != (uint8_t *)0)
        *checksum = 0;
    if (data == (const uint8_t *)0 || checksum == (uint8_t *)0 || size == 0)
        return LAPISID_SMBIOS_INVALID;
    for (index = 0; index < size; ++index)
        sum = (uint8_t)(sum + data[index]);
    *checksum = (uint8_t)(0u - sum);
    return LAPISID_SMBIOS_OK;
}

static int hex_digit(char character)
{
    if (character >= '0' && character <= '9')
        return character - '0';
    if (character >= 'a' && character <= 'f')
        return character - 'a' + 10;
    if (character >= 'A' && character <= 'F')
        return character - 'A' + 10;
    return -1;
}

lapisid_smbios_status lapisid_smbios_uuid_bytes(const char *uuid_text,
                                                 uint8_t output[16])
{
    size_t index;
    uint8_t canonical[16];
    uint8_t byte_index = 0;
    int high = -1;
    int all_00h = 1;
    int all_ffh = 1;
    if (uuid_text == (const char *)0 || output == (uint8_t *)0)
        return LAPISID_SMBIOS_INVALID;
    for (index = 0; index < 36; ++index) {
        int digit;
        if (uuid_text[index] == '\0')
            return LAPISID_SMBIOS_INVALID;
        if (index == 8 || index == 13 || index == 18 || index == 23) {
            if (uuid_text[index] != '-')
                return LAPISID_SMBIOS_INVALID;
            continue;
        }
        digit = hex_digit(uuid_text[index]);
        if (digit < 0)
            return LAPISID_SMBIOS_INVALID;
        if (high < 0) {
            high = digit;
        } else {
            /* 32 digit positions give exactly 16 bytes; the bound is defensive. */
            if (byte_index >= sizeof(canonical))
                return LAPISID_SMBIOS_INVALID;
            canonical[byte_index++] = (uint8_t)((high << 4) | digit);
            high = -1;
        }
    }
    if (byte_index != 16 || uuid_text[36] != '\0')
        return LAPISID_SMBIOS_INVALID;
    for (index = 0; index < 16; ++index) {
        if (canonical[index] != 0x00u)
            all_00h = 0;
        if (canonical[index] != 0xFFu)
            all_ffh = 0;
    }
    /* DSP0134 7.2.1: all 00h = not present, all FFh = not present but
     * settable. Neither is a logical identity, so neither is serialized. */
    if (all_00h || all_ffh)
        return LAPISID_SMBIOS_INVALID;
    /* SMBIOS applies little-endian per UUID field; tail bytes are unchanged. */
    for (index = 0; index < 4; ++index)
        output[index] = canonical[3 - index];
    for (index = 0; index < 2; ++index) {
        output[4 + index] = canonical[5 - index];
        output[6 + index] = canonical[7 - index];
    }
    for (index = 8; index < 16; ++index)
        output[index] = canonical[index];
    return LAPISID_SMBIOS_OK;
}

/* DSP0134 7.2.2 Table 12 defines 01h Other and 03h-08h. 00h is Reserved,
 * Type 1 must not report 02h Unknown (6.2 Table 4), and higher values are
 * undefined. */
static int wake_up_type_allowed(uint8_t value)
{
    return value == 0x01u || (value >= 0x03u && value <= 0x08u);
}

lapisid_smbios_status lapisid_smbios_type1_build(
    uint8_t *output, size_t capacity, size_t *written, uint16_t handle,
    uint8_t wake_up_type, const char *manufacturer, const char *product,
    const char *version, const char *serial, const char *uuid_text)
{
    static const size_t index_offsets[4] = {
        LAPISID_SMBIOS_MANUFACTURER_INDEX_OFFSET,
        LAPISID_SMBIOS_PRODUCT_INDEX_OFFSET,
        LAPISID_SMBIOS_VERSION_INDEX_OFFSET,
        LAPISID_SMBIOS_SERIAL_INDEX_OFFSET
    };
    const char *strings[4];
    size_t lengths[4];
    uint8_t uuid[16];
    size_t needed = LAPISID_SMBIOS_TYPE1_FORMATTED_LENGTH;
    size_t index;
    size_t cursor;

    /* Every check runs before the first write: on any error *written is 0
     * and the caller's buffer is left exactly as it was. */
    if (written != (size_t *)0)
        *written = 0;
    if (output == (uint8_t *)0 || written == (size_t *)0 ||
        manufacturer == (const char *)0 || product == (const char *)0 ||
        version == (const char *)0 || serial == (const char *)0 ||
        uuid_text == (const char *)0)
        return LAPISID_SMBIOS_INVALID;
    if ((unsigned int)handle > LAPISID_SMBIOS_HANDLE_MAX ||
        !wake_up_type_allowed(wake_up_type))
        return LAPISID_SMBIOS_INVALID;
    if (lapisid_smbios_uuid_bytes(uuid_text, uuid) != LAPISID_SMBIOS_OK)
        return LAPISID_SMBIOS_INVALID;
    strings[0] = manufacturer;
    strings[1] = product;
    strings[2] = version;
    strings[3] = serial;
    for (index = 0; index < 4; ++index) {
        lengths[index] = text_length(strings[index], 65);
        if (lengths[index] == 0 || lengths[index] > 64)
            return LAPISID_SMBIOS_INVALID;
        /* String plus its NUL. Cannot overflow with 64-byte strings, but the
         * size is still checked. */
        if (needed > SIZE_MAX - (lengths[index] + 1))
            return LAPISID_SMBIOS_OVERFLOW;
        needed += lengths[index] + 1;
    }
    if (needed == SIZE_MAX)
        return LAPISID_SMBIOS_OVERFLOW;
    ++needed; /* the extra NUL that ends the string set */
    if (capacity < needed)
        return LAPISID_SMBIOS_TOO_SMALL;

    output[0] = 1;
    output[1] = LAPISID_SMBIOS_TYPE1_FORMATTED_LENGTH;
    output[2] = (uint8_t)handle;
    output[3] = (uint8_t)(handle >> 8);
    for (index = 0; index < 4; ++index)
        output[index_offsets[index]] = (uint8_t)(index + 1);
    for (index = 0; index < 16; ++index)
        output[LAPISID_SMBIOS_UUID_OFFSET + index] = uuid[index];
    output[LAPISID_SMBIOS_WAKE_UP_TYPE_OFFSET] = wake_up_type;
    /* A string field that references no string holds 0 (DSP0134 6.1.3). */
    output[LAPISID_SMBIOS_SKU_INDEX_OFFSET] = 0;
    output[LAPISID_SMBIOS_FAMILY_INDEX_OFFSET] = 0;
    cursor = LAPISID_SMBIOS_TYPE1_FORMATTED_LENGTH;
    for (index = 0; index < 4; ++index) {
        size_t byte;
        for (byte = 0; byte < lengths[index]; ++byte)
            output[cursor + byte] = (uint8_t)strings[index][byte];
        cursor += lengths[index];
        output[cursor++] = 0;
    }
    output[cursor++] = 0;
    /* An individual structure has no checksum; its entry point is separate. */
    *written = cursor;
    return LAPISID_SMBIOS_OK;
}
