#ifndef AEGIS_DISKFLT_H
#define AEGIS_DISKFLT_H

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
#define AEGIS_IOCTL_STORAGE_PROTOCOL_COMMAND           0x002D1400U /* NVMe pass-through */
#define AEGIS_IOCTL_DISK_SET_DRIVE_LAYOUT_EX           0x0007C054U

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
} AegisIrpDescriptor;

/**
 * Evaluates an incoming IRP against the per-disk forensic write-block policy.
 * Always fails closed on mutating writes, TRIM/UNMAP, layout changes, and mutating pass-through CDBs.
 */
AegisFilterAction aegis_kmdf_evaluate_irp(
    AegisDiskPolicyContext* ctx,
    const AegisIrpDescriptor* irp
);

#ifdef __cplusplus
}
#endif

#endif /* AEGIS_DISKFLT_H */
