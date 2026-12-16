#include "request_gate.h"

lapisid_status lapisid_nvme_request_gate(int tested_controller_and_firmware,
                                         uint8_t opcode, uint8_t cns,
                                         uint16_t completion_id, uint16_t expected_id,
                                         size_t response_size)
{
    if (!tested_controller_and_firmware)
        return LAPISID_STATUS_AUDIT_REQUIRED;
    if (opcode != 0x06 || cns != 0x01)
        return LAPISID_STATUS_UNSUPPORTED;
    if (completion_id != expected_id || response_size != 4096)
        return LAPISID_STATUS_INVALID_ARGUMENT;
    /* DMA map and device binding must pass before changing an Identify result. */
    return LAPISID_STATUS_AUDIT_REQUIRED;
}
