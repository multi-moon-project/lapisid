#ifndef LAPISID_TPM_COMMAND_POLICY_H
#define LAPISID_TPM_COMMAND_POLICY_H
#include "../../vmm/core/lapisid_vmm.h"

/* Classification only. Measured-boot and attestation operations require an
 * explicit architecture; no command is forwarded or rewritten by this gate. */
lapisid_status lapisid_tpm_command_class(uint16_t tag, uint32_t command_size,
                                         uint32_t command_code);
#endif
