#ifndef AEGIS_DISKFLT_H
#define AEGIS_DISKFLT_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Aegis Forensic Write Blocker — Windows KMDF UpperDisk Filter Driver
 * Policy & IRP Classification Header (shared between kernel driver and userspace CTest harness).
 */

#define AEGIS_IRP_MJ_READ                    0x03U
#define AEGIS_IRP_MJ_WRITE                   0x04U
#define AEGIS_IRP_MJ_DEVICE_CONTROL          0x0EU

/* Storage IOCTL codes intercepted by the UpperDisk filter */
#define AEGIS_IOCTL_STORAGE_MANAGE_DATA_SET_ATTRIBUTES 0x002D5104U /* TRIM / UNMAP */
#define AEGIS_IOCTL_SCSI_PASS_THROUGH                  0x0004D004U
#define AEGIS_IOCTL_SCSI_PASS_THROUGH_DIRECT           0x0004D014U
#define AEGIS_IOCTL_ATA_PASS_THROUGH                   0x0004D02CU
#define AEGIS_IOCTL_ATA_PASS_THROUGH_DIRECT            0x0004D030U
#define AEGIS_IOCTL_STORAGE_PROTOCOL_COMMAND           0x002D1400U /* NVMe/SCSI/ATA pass-through */
#define AEGIS_IOCTL_DISK_SET_DRIVE_LAYOUT              0x0007C010U
#define AEGIS_IOCTL_DISK_FORMAT_TRACKS                 0x0007C018U
#define AEGIS_IOCTL_DISK_SET_DRIVE_LAYOUT_EX           0x0007C054U
#define AEGIS_IOCTL_DISK_CREATE_DISK                   0x0007C058U
#define AEGIS_IOCTL_DISK_DELETE_DRIVE_LAYOUT           0x0007C100U

/* Custom Aegis KMDF Control IOCTLs (ABI 1.1) */
#define AEGIS_KMDF_ABI_VERSION                         0x00010001U
#define AEGIS_KMDF_POLICY_MAGIC                        0x41454753U /* "AEGS" */
#define AEGIS_IOCTL_FILTER_GET_STATUS                  0x00076280U
#define AEGIS_IOCTL_FILTER_SET_POLICY                  0x0007E284U

typedef struct AegisKmdfStatusPayload {
    uint32_t abi_version;
    uint8_t is_write_blocked;
    uint8_t is_boot_disk;
    uint16_t reserved;
    uint64_t blocked_write_count;
    uint64_t blocked_trim_count;
    uint64_t blocked_passthrough_count;
} AegisKmdfStatusPayload;

typedef struct AegisKmdfSetPolicyPayload {
    uint32_t magic;
    uint8_t enable_write_block;
    uint8_t reserved[3];
} AegisKmdfSetPolicyPayload;

typedef enum AegisFilterAction {
    AEGIS_FILTER_PASS_THROUGH = 0,
    AEGIS_FILTER_DENY_WRITE_PROTECTED = 1
} AegisFilterAction;

typedef struct AegisDiskPolicyContext {
    uint8_t is_write_blocked;
    uint8_t is_boot_disk;
    uint64_t blocked_write_count;
    uint64_t blocked_trim_count;
    uint64_t blocked_passthrough_count;
} AegisDiskPolicyContext;

typedef struct AegisIrpDescriptor {
    uint32_t major_function;
    uint32_t ioctl_code;
    uint8_t scsi_cdb_opcode;
    uint8_t ata_opcode;
    uint8_t nvme_opcode;
    uint8_t has_scsi_cdb;
    uint8_t has_ata_cmd;
    uint8_t has_nvme_cmd;
    uint8_t scsi_sub_opcode;
    uint8_t ata_sub_opcode;
    uint8_t nvme_is_admin;
    uint8_t write_direction_flag;
    uint8_t parse_error;
} AegisIrpDescriptor;

/**
 * Parses a raw IOCTL input buffer into an AegisIrpDescriptor using strict 32-bit vs 64-bit
 * struct ABI validation, bounds checking, data-direction guards, and SAT 0xA1/0x85 unwrapping.
 * Returns 0 on success (or non-pass-through IOCTL), non-zero (-1/-2) on malformed/NULL input
 * while setting out_irp->parse_error = 1.
 */
int aegis_kmdf_parse_ioctl_buffer(
    uint32_t ioctl_code,
    uint8_t is_32bit_process,
    const uint8_t* input_buf,
    size_t input_len,
    AegisIrpDescriptor* out_irp
);

/**
 * Evaluates an incoming IRP against the per-disk forensic write-block policy.
 * Always fails closed on mutating writes, TRIM/UNMAP, layout changes, parse errors,
 * write-direction flags, and mutating pass-through CDBs.
 */
AegisFilterAction aegis_kmdf_evaluate_irp(
    AegisDiskPolicyContext* ctx,
    const AegisIrpDescriptor* irp
);

/**
 * Parses a raw IOCTL input buffer via aegis_kmdf_parse_ioctl_buffer and evaluates it
 * against the forensic write-block policy via aegis_kmdf_evaluate_irp.
 */
AegisFilterAction aegis_kmdf_evaluate_ioctl_buffer(
    AegisDiskPolicyContext* ctx,
    uint32_t ioctl_code,
    uint8_t is_32bit_process,
    const uint8_t* input_buf,
    size_t input_len
);

/**
 * Handles Aegis KMDF control IOCTLs (AEGIS_IOCTL_FILTER_GET_STATUS / SET_POLICY).
 * Returns 0 on success, -1 on invalid args/magic, -2 on unsupported IOCTL,
 * -3 when refusing to write-block an OS boot/paging disk.
 */
int aegis_kmdf_handle_control_ioctl(
    AegisDiskPolicyContext* ctx,
    uint32_t ioctl_code,
    const uint8_t* input_buf,
    size_t input_len,
    uint8_t* output_buf,
    size_t output_cap,
    size_t* out_written
);

#ifdef __cplusplus
}
#endif

#endif /* AEGIS_DISKFLT_H */
