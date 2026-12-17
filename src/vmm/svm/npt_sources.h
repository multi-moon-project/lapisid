#ifndef LAPISID_SVM_NPT_SOURCES_H
#define LAPISID_SVM_NPT_SOURCES_H

#include "memory_zones.h"
#include "npt_regions.h"

/*
 * The source ranges of the design-B nested address space, classified from
 * the UEFI memory map (docs/18 section 16.2, decision 1; this is step 3 of
 * section 16.7, and section 19 records its decisions): which system
 * physical bytes the guest may reach, with which permissions, before
 * lapisid_npt_regions_build cuts them where the MTRR type changes and gives
 * each piece its PAT index.
 *
 * Inputs, all snapshots taken once before the first VMRUN (rule R1):
 * - the gate's capability. The nested space covers [0, 2^A), A being
 *   lapisid_npt_space_address_bits. A must be at least 34: the space then
 *   reaches past 4 GBytes, where the classes below end, and the effective
 *   width E, at least A, puts the top 12 GBytes refused below (R13) above
 *   4 GBytes;
 * - the DRAM and MMIO zones every LP routes (memory_zones.h) and the MTRR
 *   map (mtrr_map.h), whose local APIC base is cut out, both built for this
 *   capability. The DRAM zone below 4 GBytes must end at or below FEC00000h:
 *   AMD platforms put the I/O APIC, the HPET, the TPM TIS, the FCH ACPI
 *   MMIO, the interrupt range and the boot flash in [FEC00000h, 4 GBytes),
 *   and only the MMIO zone keeps those bytes out of the RAM and firmware
 *   data classes;
 * - the ownership ledger, whose protected ranges are cut out;
 * - the UEFI memory map: the descriptors GetMemoryMap returned, copied by
 *   the platform layer into lapisid_memory_descriptor, stepping by the
 *   DescriptorSize GetMemoryMap returns (48 bytes from EDK2 on X64, not
 *   sizeof(EFI_MEMORY_DESCRIPTOR)), and sorted by address: EDK2 does not
 *   sort, and appends the MMIO descriptors after the others;
 * - the device cuts (R2, R11): byte ranges the platform layer derives,
 *   rounded outward to 4 KBytes here (R12). No ACPI table gives them whole:
 *   - the TPM2 table gives the CRB control area's address, and the CRB
 *     register layout its extent. The command and response buffers are
 *     where the control area's CMD_LADDR, CMD_HADDR, CMD_SIZE, RSP_ADDR and
 *     RSP_SIZE registers say (TCG PC Client PTP 1.05), read in the
 *     snapshot, and the TPM device's ACPI _CRS names memory as well.
 *     Firmware has put the buffers in a reserved region apart from the
 *     control area, with sizes unlike the registers', so every one of
 *     these is a cut;
 *   - an IVHD gives an IOMMU's base only. Its register space is 512 KBytes
 *     when the IOMMU has performance counters and 16 KBytes otherwise (AMD
 *     IOMMU specification 48882); a 512-KByte cut covers both.
 *
 * Classes, with the permissions of their source ranges. A descriptor that
 * crosses a zone boundary is classified on each side of it (R3).
 * - RAM (R4): LoaderCode, LoaderData, BootServicesCode, BootServicesData,
 *   RuntimeServicesCode, RuntimeServicesData, ConventionalMemory and
 *   ACPIReclaimMemory descriptors, all in the DRAM zone. READ|WRITE|EXECUTE
 *   with writable_executable_audited 1: the guest enforces W^X in its own
 *   page tables, and design B cannot take X away while Windows loads code.
 * - FIRMWARE_DATA (R5): ReservedMemoryType descriptors in the DRAM zone, and
 *   ACPIMemoryNVS descriptors, which lie only there. READ|WRITE.
 * - LEGACY (R6): every other byte below 1 MByte, described or not.
 *   READ|WRITE.
 * - LOW_MMIO (R7): every other byte of the MMIO zone below 4 GBytes, that
 *   is [TOP_MEM, 4 GBytes), described or not. READ only, not R7's
 *   READ|WRITE: owner decision E1 (docs/18 section 18) keeps the ECAM
 *   window (R9) and the FCH ACPI MMIO page (R10) READ only, and neither is
 *   cut out yet. The FCH page at FED80000h lies in this zone, as the bound
 *   on the DRAM zone makes sure. The ECAM window is expected here too, but
 *   where it lies is not checked until MmioCfgBaseAddr (C001_0058h) and the
 *   MCFG table become inputs; R9 must then refuse a window that meets the
 *   DRAM zone. Until R9 and R10 cut them out, no byte of the zone is
 *   writable, and a guest write there raises #VMEXIT(NPF), which stops the
 *   guest (R14).
 *
 * Cuts (R11), applied last and winning over every class: not present are
 * - every protected range of the ledger;
 * - the interrupt address range FEE00000h..FEEFFFFFh;
 * - the local APIC page at the MTRR map's base, wherever it points;
 * - the TPM TIS pages FED40000h..FED44FFFh;
 * - every device cut;
 * - every UnusableMemory descriptor.
 * Every byte no class takes is not present as well: undescribed bytes of
 * the DRAM zone from 1 MByte up, the MMIO zone from 4 GBytes up, and the
 * space from 2^A up. A guest access to any of them raises #VMEXIT(NPF).
 *
 * Refusals (R13) name the first descriptor, device cut, ledger range or
 * region at fault. Besides malformed or overlapping descriptors and
 * malformed device cuts, the inputs are refused for:
 * - a DRAM zone below 4 GBytes that ends above FEC00000h;
 * - the types UEFI 2.10 does not define, the OEM types (70000000h to
 *   7FFFFFFFh) and the OS types (80000000h and up); and
 *   MemoryMappedIOPortSpace (R10), PalCode, PersistentMemory and
 *   UnacceptedMemoryType;
 * - a described byte at or above 2^A, which the nested space cannot map;
 * - a described byte in [2^E - 12 GBytes, 2^E), E being the effective
 *   width. PPR 56214 section 2.1.6.3 (the lab's Model 21h), like PPR
 *   56569, reserves FFFD_0000_0000h..FFFF_FFFF_FFFFh, which is this band
 *   when E is 48. No AMD document moves the region with E: its move below
 *   2^E under SME comes from a second party, a Linux KVM selftest (docs/18
 *   section 19). With E below 48 the PPR's region lies at or above 2^A and
 *   is refused as beyond the space;
 * - a RAM or ACPIMemoryNVS byte in the MMIO zone;
 * - a MemoryMappedIO byte in the DRAM zone from 1 MByte up;
 * - a MemoryMappedIO or ReservedMemoryType byte in the MMIO zone from 4
 *   GBytes up: no present class takes it until R8 exists, and launch should
 *   not hide a device range the firmware describes. The HyperTransport hole
 *   is the exception: such bytes in it are not present, and R8 will never
 *   map them;
 * - a cut over a byte of RAM other than RuntimeServicesData: Windows takes
 *   LoaderCode, LoaderData, BootServicesCode, BootServicesData,
 *   ConventionalMemory and ACPIReclaimMemory as free memory, and runtime
 *   service calls execute RuntimeServicesCode, so the first touch would stop
 *   the guest. A cut may take RuntimeServicesData, which the OS leaves to
 *   the firmware: a touch there goes to the cut's handler (R14), and stops
 *   the guest when there is none;
 * - a ledger page outside the DRAM zone or outside every ReservedMemoryType
 *   descriptor, the type LapisID allocates its pages with (stricter than
 *   R13, which names only ledger pages in RAM descriptors);
 * - a device cut that meets a ledger range: LapisID's handlers will reach
 *   the device ranges for the guest, so none may lie in LapisID's memory.
 *
 * Not built yet (section 19):
 * - HIGH_MMIO above 4 GBytes (R8, which needs the owner's signed platform
 *   record), CONFIG (R9) and PORT_ALIAS (R10);
 * - R2's other memory input, the DXE GCD memory space map. The 64-bit PCI
 *   apertures are in the GCD map, not in GetMemoryMap's, so they pass this
 *   step, and the guest stops at its first access there (R14) instead of
 *   launch refusing them (R8). Untested memory is ReservedMemoryType in
 *   GetMemoryMap's map, so FIRMWARE_DATA here; when an allocation after the
 *   snapshot finds no free memory below its limit, or allocates at an
 *   address in it, the DXE core makes it ConventionalMemory, and code
 *   Windows loads there stops the guest at its first instruction fetch.
 *   Step 8 cannot tell LapisID's own ReservedMemoryType allocations from
 *   firmware's either: the platform layer passes only its own;
 * - the TPM2, _CRS and IVRS readers that supply the device cuts, and R13's
 *   device refusals: until the TPM handler and the IOMMU stage exist, launch
 *   must refuse a platform with a TPM2 table (owner decision E4) or with an
 *   IVRS that describes an IOMMU, whatever device cuts this step was given.
 *
 * Launch binds it: lapisid_vmcb_check_launch builds the zones from the
 * captures and runs lapisid_npt_sources_check on the space's regions with
 * the memory map and device cuts of its evidence before any LP is released
 * (vmcb.h steps 9 and 10, docs/18 section 20).
 *
 * The functions only evaluate their inputs: nothing here reads the memory
 * map or an ACPI table from firmware, sorts anything, or executes an MSR
 * access.
 */

/* EFI_MEMORY_TYPE (UEFI 2.10 section 7.2, EFI_BOOT_SERVICES.AllocatePages). */
#define LAPISID_EFI_RESERVED_MEMORY_TYPE 0u
#define LAPISID_EFI_LOADER_CODE 1u
#define LAPISID_EFI_LOADER_DATA 2u
#define LAPISID_EFI_BOOT_SERVICES_CODE 3u
#define LAPISID_EFI_BOOT_SERVICES_DATA 4u
#define LAPISID_EFI_RUNTIME_SERVICES_CODE 5u
#define LAPISID_EFI_RUNTIME_SERVICES_DATA 6u
#define LAPISID_EFI_CONVENTIONAL_MEMORY 7u
#define LAPISID_EFI_UNUSABLE_MEMORY 8u
#define LAPISID_EFI_ACPI_RECLAIM_MEMORY 9u
#define LAPISID_EFI_ACPI_MEMORY_NVS 10u
#define LAPISID_EFI_MEMORY_MAPPED_IO 11u
#define LAPISID_EFI_MEMORY_MAPPED_IO_PORT_SPACE 12u
#define LAPISID_EFI_PAL_CODE 13u
#define LAPISID_EFI_PERSISTENT_MEMORY 14u
#define LAPISID_EFI_UNACCEPTED_MEMORY_TYPE 15u

/* EFI_PAGE_SIZE: every descriptor counts 4-KByte pages. */
#define LAPISID_UEFI_PAGE_SIZE UINT64_C(0x1000)
#define LAPISID_NPT_SOURCES_MAX_DESCRIPTORS 4096u
#define LAPISID_NPT_SOURCES_MAX_DEVICE_CUTS 16u

/* The start of the platform MMIO block below 4 GBytes, which the DRAM zone
 * may not reach; the fixed cuts of R11; the size of the band refused below
 * 2^E (R13). */
#define LAPISID_PLATFORM_MMIO_BASE UINT64_C(0xfec00000)
#define LAPISID_INTERRUPT_RANGE_BASE UINT64_C(0xfee00000)
#define LAPISID_INTERRUPT_RANGE_SIZE UINT64_C(0x00100000)
#define LAPISID_TPM_TIS_BASE UINT64_C(0xfed40000)
#define LAPISID_TPM_TIS_SIZE UINT64_C(0x00005000)
#define LAPISID_TOP_RESERVED_SIZE UINT64_C(0x300000000)
/* [FD_0000_0000h, 100_0000_0000h): the HyperTransport range AMD reserves,
 * which some firmware describes in the memory map. */
#define LAPISID_HYPERTRANSPORT_HOLE_BASE UINT64_C(0xfd00000000)
#define LAPISID_HYPERTRANSPORT_HOLE_END UINT64_C(0x10000000000)

/* The permissions of each class (lapisid_memory_access bits). Only RAM has
 * writable_executable_audited 1. */
#define LAPISID_NPT_SOURCES_RAM 7u           /* READ|WRITE|EXECUTE */
#define LAPISID_NPT_SOURCES_FIRMWARE_DATA 3u /* READ|WRITE */
#define LAPISID_NPT_SOURCES_LEGACY 3u        /* READ|WRITE */
#define LAPISID_NPT_SOURCES_LOW_MMIO 1u      /* READ */

/* One UEFI memory map descriptor (EFI_MEMORY_DESCRIPTOR's Type,
 * PhysicalStart and NumberOfPages; VirtualStart and Attribute are not
 * used). 24 bytes, no padding. */
typedef struct {
    uint64_t physical_start; /* 4-KByte aligned */
    uint64_t page_count;     /* 4-KByte pages, nonzero */
    uint32_t type;           /* EFI_MEMORY_TYPE */
    uint32_t reserved;       /* zero */
} lapisid_memory_descriptor;

/* One device cut, in bytes, as the platform layer derives it (see the
 * inputs above). 16 bytes. */
typedef struct {
    uint64_t base;
    uint64_t size; /* nonzero; base + size at or below 2^52 */
} lapisid_npt_device_cut;

#define LAPISID_NPT_SOURCES_INDEX_NONE UINT32_MAX

typedef enum {
    LAPISID_NPT_SOURCES_OK = 0,
    /* A NULL pointer, a count out of range, or buffers that overlap. */
    LAPISID_NPT_SOURCES_INVALID_ARGUMENT = 1,
    /* The capability fails lapisid_svm_capability_check. */
    LAPISID_NPT_SOURCES_CAPABILITY_INVALID = 2,
    /* lapisid_npt_space_address_bits is below 34. */
    LAPISID_NPT_SOURCES_SPACE_TOO_NARROW = 3,
    /* The zones fail lapisid_memory_zones_check. */
    LAPISID_NPT_SOURCES_ZONES_INVALID = 4,
    /* The map fails lapisid_mtrr_map_check. */
    LAPISID_NPT_SOURCES_MAP_INVALID = 5,
    /* The ledger fails lapisid_page_ledger_audit. */
    LAPISID_NPT_SOURCES_LEDGER_INVALID = 6,
    /* The zones, the map or the ledger belong to another capability. */
    LAPISID_NPT_SOURCES_NOT_BOUND = 7,
    /* The DRAM zone below 4 GBytes ends above LAPISID_PLATFORM_MMIO_BASE. */
    LAPISID_NPT_SOURCES_PLATFORM_MMIO_IN_DRAM = 8,
    /* Not 4-KByte aligned, no page, a reserved field set, or ending above
     * 2^52. */
    LAPISID_NPT_SOURCES_DESCRIPTOR_MALFORMED = 9,
    /* Starts below the end of the previous descriptor: the descriptors
     * overlap or are not sorted. */
    LAPISID_NPT_SOURCES_DESCRIPTOR_OVERLAP = 10,
    /* Size 0, or ending above 2^52. */
    LAPISID_NPT_SOURCES_DEVICE_CUT_MALFORMED = 11,
    LAPISID_NPT_SOURCES_TYPE_REFUSED = 12,
    LAPISID_NPT_SOURCES_BEYOND_SPACE = 13,
    LAPISID_NPT_SOURCES_TOP_RESERVED = 14,
    LAPISID_NPT_SOURCES_RAM_OUTSIDE_DRAM = 15,
    LAPISID_NPT_SOURCES_MMIO_IN_DRAM = 16,
    LAPISID_NPT_SOURCES_MMIO_UNCLASSIFIED = 17,
    LAPISID_NPT_SOURCES_RAM_CUT = 18,
    LAPISID_NPT_SOURCES_LEDGER_NOT_RESERVED = 19,
    LAPISID_NPT_SOURCES_DEVICE_IN_LEDGER = 20,
    /* No byte is present. */
    LAPISID_NPT_SOURCES_NO_RANGE = 21,
    LAPISID_NPT_SOURCES_TOO_MANY_RANGES = 22,
    /* check only: 0 or more than LAPISID_NPT_MAX_REGIONS regions, or a
     * region whose base or size is not 4-KByte aligned, that is empty, ends
     * above 2^A or starts below the previous region's end. The PAT index and
     * the reserved bytes are not checked here. */
    LAPISID_NPT_SOURCES_REGIONS_INVALID = 23,
    /* check only: the regions do not map exactly the classified bytes. */
    LAPISID_NPT_SOURCES_REGIONS_MISMATCH = 24
} lapisid_npt_sources_reason;

typedef struct {
    lapisid_npt_sources_reason reason;
    /* The descriptor for reasons 9, 10 and 12 to 18; the device cut for 11
     * and 20; the ledger range for 19; for 23 the first bad region, or
     * LAPISID_NPT_SOURCES_INDEX_NONE for a bad count; for 24 the region
     * holding the first differing byte or, when no region holds it, the
     * number of regions below it, which may be the region count; else
     * LAPISID_NPT_SOURCES_INDEX_NONE. */
    uint32_t index;
} lapisid_npt_sources_report;

/*
 * Classifies the memory map into source ranges. Order of evaluation, the
 * first failure deciding status and report:
 * 1. A NULL capability, zones, map, ledger, descriptors, sources or
 *    source_count, or NULL device_cuts with a nonzero device_cut_count:
 *    INVALID_ARGUMENT.
 * 2. The capability passes lapisid_svm_capability_check (UNSUPPORTED,
 *    CAPABILITY_INVALID), and A is at least 34 (UNSUPPORTED,
 *    SPACE_TOO_NARROW).
 * 3. The zones pass lapisid_memory_zones_check and the map
 *    lapisid_mtrr_map_check (INVALID_ARGUMENT, ZONES_INVALID or
 *    MAP_INVALID); the ledger passes lapisid_page_ledger_audit (its status,
 *    LEDGER_INVALID).
 * 4. The zones and the map have the capability's physical width and LP
 *    count, and the ledger is an SVM ledger with the capability's effective
 *    width and LP count (AUDIT_REQUIRED, NOT_BOUND); the DRAM zone below 4
 *    GBytes ends at or below LAPISID_PLATFORM_MMIO_BASE (AUDIT_REQUIRED,
 *    PLATFORM_MMIO_IN_DRAM).
 * 5. descriptor_count is 1..LAPISID_NPT_SOURCES_MAX_DESCRIPTORS,
 *    device_cut_count is 0..LAPISID_NPT_SOURCES_MAX_DEVICE_CUTS, and the
 *    sources array (source_capacity entries) and *source_count overlap no
 *    input and not each other (INVALID_ARGUMENT).
 * 6. Every descriptor, in order: 4-KByte aligned, at least one page, the
 *    reserved field zero and ending at or below 2^52 (INVALID_ARGUMENT,
 *    DESCRIPTOR_MALFORMED), and starting at or above the previous
 *    descriptor's end (INVALID_ARGUMENT, DESCRIPTOR_OVERLAP). Then every
 *    device cut, in order: a nonzero size and ending at or below 2^52
 *    (INVALID_ARGUMENT, DEVICE_CUT_MALFORMED).
 * 7. Every descriptor, in order, all AUDIT_REQUIRED: a type the memory map
 *    may hold (TYPE_REFUSED); no byte at or above 2^A (BEYOND_SPACE) and
 *    none in the top reserved region (TOP_RESERVED); RAM and ACPIMemoryNVS
 *    only in the DRAM zone (RAM_OUTSIDE_DRAM), MemoryMappedIO in the DRAM
 *    zone only below 1 MByte (MMIO_IN_DRAM), MemoryMappedIO and
 *    ReservedMemoryType in the MMIO zone only below 4 GBytes or in the
 *    HyperTransport hole (MMIO_UNCLASSIFIED); and a RAM descriptor other
 *    than RuntimeServicesData holds no byte of a ledger range, the interrupt
 *    range, the local APIC page, the TIS pages or a device cut's pages
 *    (RAM_CUT).
 * 8. Every ledger range, in order: each byte in the DRAM zone and in a
 *    ReservedMemoryType descriptor (AUDIT_REQUIRED, LEDGER_NOT_RESERVED).
 *    Then every device cut, in order: none of its pages in a ledger range
 *    (AUDIT_REQUIRED, DEVICE_IN_LEDGER).
 * 9. At least one range is present (AUDIT_REQUIRED, NO_RANGE), and at most
 *    source_capacity and LAPISID_NPT_MAX_REGIONS ranges result
 *    (UNSUPPORTED, TOO_MANY_RANGES).
 * The sources: every present byte below 2^A, in ascending ranges with the
 *    permissions of their class, writable_executable_audited 1 for RAM and
 *    0 otherwise and zero reserved bytes, neighbouring ranges of equal
 *    permissions and audit flag joined. They pass the source rules of
 *    lapisid_npt_regions_build.
 * On OK sources[0..*source_count-1] hold them, and the entries after them
 * are unchanged; on failure neither the sources nor *source_count has
 * changed. report may be NULL. When it is not, it is written on every
 * return, unless it overlaps an input or an output: that returns
 * INVALID_ARGUMENT before any other check and writes nothing. The inputs
 * include the ledger's records and the device cuts.
 */
lapisid_status lapisid_npt_sources_build(
    const lapisid_svm_capability *capability,
    const lapisid_memory_zones *zones, const lapisid_mtrr_map *map,
    const lapisid_page_ledger *ledger,
    const lapisid_memory_descriptor *descriptors, uint32_t descriptor_count,
    const lapisid_npt_device_cut *device_cuts, uint32_t device_cut_count,
    lapisid_npt_source_range *sources, uint32_t source_capacity,
    uint32_t *source_count, lapisid_npt_sources_report *report);

/*
 * Re-checks before launch that a region list maps exactly what build
 * classifies from the same inputs: build's steps 1 to 4, with regions in
 * place of sources and source_count in step 1; then the two counts as in
 * step 5 (INVALID_ARGUMENT) and the regions (INVALID_ARGUMENT,
 * REGIONS_INVALID with the first bad region, or INDEX_NONE for the count):
 * 1..LAPISID_NPT_MAX_REGIONS regions, each 4-KByte aligned in base and size
 * with nonzero size, ending at or below 2^A and starting at or above the
 * previous region's end; then steps 6 to 8.
 * Last, every byte below 2^A is in a region exactly when build classifies
 * it present, and then the region's permissions and audit flag are those
 * of its class (AUDIT_REQUIRED, REGIONS_MISMATCH; the index is the region
 * holding the first differing byte or, when none holds it, the number of
 * regions below it). lapisid_npt_regions_build keeps permissions and audit
 * flags and only cuts the local APIC page, which build already cut, so its
 * output for build's sources passes. The PAT indexes, the cuts at MTRR
 * type changes and the reserved bytes are not compared:
 * lapisid_npt_regions_check and lapisid_npt_space_build check those.
 * Reads only, apart from report, which is written as in build.
 */
lapisid_status lapisid_npt_sources_check(
    const lapisid_svm_capability *capability,
    const lapisid_memory_zones *zones, const lapisid_mtrr_map *map,
    const lapisid_page_ledger *ledger,
    const lapisid_memory_descriptor *descriptors, uint32_t descriptor_count,
    const lapisid_npt_device_cut *device_cuts, uint32_t device_cut_count,
    const lapisid_npt_region *regions, uint32_t region_count,
    lapisid_npt_sources_report *report);

#endif
