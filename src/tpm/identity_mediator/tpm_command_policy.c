#include "tpm_command_policy.h"

lapisid_status lapisid_tpm_command_class(uint16_t tag, uint32_t command_size,
                                         uint32_t command_code)
{
    (void)tag;
    if (command_size < 10)
        return LAPISID_STATUS_INVALID_ARGUMENT;
    switch (command_code) {
    case 0x0000014E: /* TPM2_NV_Read */
    case 0x00000169: /* TPM2_NV_ReadPublic */
    case 0x00000173: /* TPM2_ReadPublic */
    case 0x0000017A: /* TPM2_GetCapability */
        return LAPISID_STATUS_AUDIT_REQUIRED;
    case 0x00000176: /* TPM2_StartAuthSession */
    case 0x0000017B: /* TPM2_GetRandom */
        return LAPISID_STATUS_AUDIT_REQUIRED;
    /* These require a virtual event log and protected virtual TPM state. */
    case 0x0000013D: /* TPM2_PCR_Reset */
    case 0x00000148: /* TPM2_Certify */
    case 0x00000158: /* TPM2_Quote */
    case 0x0000017E: /* TPM2_PCR_Read */
    case 0x00000182: /* TPM2_PCR_Extend */
        return LAPISID_STATUS_AUDIT_REQUIRED;
    default:
        return LAPISID_STATUS_UNSUPPORTED;
    }
}
