#include "smbios_table_builder.h"

static size_t text_length(const char *text, size_t limit)
{
    size_t length = 0;
    if (text == (const char *)0)
        return 0;
    while (length < limit && text[length] != '\0')
        ++length;
    return length;
}

uint8_t lapisid_checksum8(const uint8_t *data, size_t size)
{
    uint8_t sum = 0;
    size_t index;
    if (data == (const uint8_t *)0)
        return 0;
    for (index = 0; index < size; ++index)
        sum = (uint8_t)(sum + data[index]);
    return (uint8_t)(0u - sum);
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

lapisid_smbios_status lapisid_smbios_uuid_bytes(const char uuid_text[37],
                                                 uint8_t output[16])
{
    size_t index;
    uint8_t canonical[16];
    uint8_t byte_index = 0;
    int high = -1;
    if (uuid_text == (const char *)0 || output == (uint8_t *)0)
        return LAPISID_SMBIOS_INVALID;
    for (index = 0; index < 36; ++index) {
        int digit;
        if (uuid_text[index] == '\0')
            return LAPISID_SMBIOS_INVALID;
        if ((index == 8 || index == 13 || index == 18 || index == 23)) {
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
            if (high < 0 || byte_index >= sizeof(canonical))
                return LAPISID_SMBIOS_INVALID;
            canonical[byte_index++] = (uint8_t)((high << 4) | digit);
            high = -1;
        }
    }
    if (byte_index != 16 || uuid_text[36] != '\0')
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

lapisid_smbios_status lapisid_smbios_type1_build(
    uint8_t *output, size_t capacity, size_t *written, uint16_t handle,
    const char *manufacturer, const char *product,
    const char *version, const char *serial, const char *uuid_text)
{
    const char *strings[4];
    size_t lengths[4];
    size_t offsets[4] = {4, 5, 6, 7};
    size_t index;
    size_t cursor = LAPISID_SMBIOS_TYPE1_FORMATTED_LENGTH;
    if (output == (uint8_t *)0 || written == (size_t *)0 ||
        manufacturer == (const char *)0 || product == (const char *)0 ||
        version == (const char *)0 || serial == (const char *)0)
        return LAPISID_SMBIOS_INVALID;
    *written = 0;
    strings[0] = manufacturer;
    strings[1] = product;
    strings[2] = version;
    strings[3] = serial;
    for (index = 0; index < 4; ++index) {
        lengths[index] = text_length(strings[index], 65);
        if (lengths[index] == 0 || lengths[index] > 64 ||
            cursor > SIZE_MAX - lengths[index] - 2)
            return LAPISID_SMBIOS_INVALID;
        if (capacity < cursor + lengths[index] + 2)
            return LAPISID_SMBIOS_TOO_SMALL;
        output[offsets[index]] = (uint8_t)(index + 1);
        { /* Copy one null-terminated string into the string table. */
            size_t byte;
            for (byte = 0; byte < lengths[index]; ++byte)
                output[cursor + byte] = (uint8_t)strings[index][byte];
        }
        cursor += lengths[index];
        output[cursor++] = 0;
    }
    output[0] = 1;
    output[1] = LAPISID_SMBIOS_TYPE1_FORMATTED_LENGTH;
    output[2] = (uint8_t)handle;
    output[3] = (uint8_t)(handle >> 8);
    if (lapisid_smbios_uuid_bytes(uuid_text, output + LAPISID_SMBIOS_UUID_OFFSET) != LAPISID_SMBIOS_OK)
        return LAPISID_SMBIOS_INVALID;
    /* Fields which are not in scope are explicitly absent/reserved. */
    output[24] = 0;
    output[25] = 0;
    output[26] = 0;
    output[cursor++] = 0;
    /* An individual structure has no checksum; its entry point is separate. */
    *written = cursor;
    return LAPISID_SMBIOS_OK;
}
