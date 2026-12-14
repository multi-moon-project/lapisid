#include "../../vmm/core/lapisid_vmm.h"

/*
 * Request code classification only. Marshalling, EK objects, authorization and
 * protected NV policy are separate. Unmatched/short requests never pass through.
 */
lapisid_status lapisid_tpm_command_class(uint16_t tag, uint32_t command_size,
                                         uint32_t command_code)
{
    (void)tag;
    if (command_size < 10)
        return LAPISID_STATUS_INVALID_ARGUMENT;
    switch (command_code) {
    case 0x0000014E: /* TPM2_NV_Read */
    case 0x00000169: /* TPM2_NV_ReadPublic */
    case 0x00000173: /* TPM2_ReadPublic (EK/object public area) */
    case 0x0000017A: /* TPM2_GetCapability */
        return LAPISID_STATUS_AUDIT_REQUIRED;
    case 0x00000176: /* TPM2_StartAuthSession */
    case 0x0000017B: /* TPM2_GetRandom */
        return LAPISID_STATUS_AUDIT_REQUIRED;
    default:
        return LAPISID_STATUS_UNSUPPORTED;
    }
}
