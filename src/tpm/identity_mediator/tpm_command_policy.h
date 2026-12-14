#ifndef LAPISID_TPM_COMMAND_POLICY_H
#define LAPISID_TPM_COMMAND_POLICY_H
#include "../../vmm/core/lapisid_vmm.h"

/* Classification only: a match does not authorize passthrough or rewriting. */
lapisid_status lapisid_tpm_command_class(uint16_t tag, uint32_t command_size,
                                         uint32_t command_code);
#endif
