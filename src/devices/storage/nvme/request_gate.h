#ifndef LAPISID_NVME_REQUEST_GATE_H
#define LAPISID_NVME_REQUEST_GATE_H
#include "../../../vmm/core/lapisid_vmm.h"

/* Does not parse DMA or submit I/O. Runtime field offsets await controller evidence. */
lapisid_status lapisid_nvme_request_gate(int tested_controller_and_firmware,
                                         uint8_t opcode, uint8_t cns,
                                         uint16_t completion_id, uint16_t expected_id,
                                         size_t response_size);
#endif
