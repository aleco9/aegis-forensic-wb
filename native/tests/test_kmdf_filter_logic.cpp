#include "aegis_diskflt.h"

#include <cstdio>
#include <cstdlib>

#define AEGIS_CHECK(cond)                                                              \
    do {                                                                               \
        if (!(cond)) {                                                                 \
            std::fprintf(stderr, "CHECK FAILED at %s:%d: %s\n", __FILE__, __LINE__, #cond); \
            std::exit(1);                                                              \
        }                                                                              \
    } while (0)

int main() {
    AegisDiskPolicyContext ctx{};
    ctx.is_write_blocked = 1;
    ctx.is_boot_disk = 0;

    /* 1. IRP_MJ_READ passes through */
    AegisIrpDescriptor read_irp{AEGIS_IRP_MJ_READ, 0, 0, 0, 0, 0, 0, 0};
    AEGIS_CHECK(aegis_kmdf_evaluate_irp(&ctx, &read_irp) == AEGIS_FILTER_PASS_THROUGH);

    /* 2. IRP_MJ_WRITE is denied */
    AegisIrpDescriptor write_irp{AEGIS_IRP_MJ_WRITE, 0, 0, 0, 0, 0, 0, 0};
    AEGIS_CHECK(aegis_kmdf_evaluate_irp(&ctx, &write_irp) == AEGIS_FILTER_DENY_WRITE_PROTECTED);
    AEGIS_CHECK(ctx.blocked_write_count == 1);

    /* 3. TRIM/UNMAP IOCTL is denied */
    AegisIrpDescriptor trim_irp{AEGIS_IRP_MJ_DEVICE_CONTROL, AEGIS_IOCTL_STORAGE_MANAGE_DATA_SET_ATTRIBUTES, 0, 0, 0, 0, 0, 0};
    AEGIS_CHECK(aegis_kmdf_evaluate_irp(&ctx, &trim_irp) == AEGIS_FILTER_DENY_WRITE_PROTECTED);
    AEGIS_CHECK(ctx.blocked_trim_count == 1);

    /* 4. SCSI Pass-Through INQUIRY allowed, WRITE(10) denied */
    AegisIrpDescriptor scsi_inq{AEGIS_IRP_MJ_DEVICE_CONTROL, AEGIS_IOCTL_SCSI_PASS_THROUGH, 0x12, 0, 0, 1, 0, 0};
    AEGIS_CHECK(aegis_kmdf_evaluate_irp(&ctx, &scsi_inq) == AEGIS_FILTER_PASS_THROUGH);

    AegisIrpDescriptor scsi_wr{AEGIS_IRP_MJ_DEVICE_CONTROL, AEGIS_IOCTL_SCSI_PASS_THROUGH_DIRECT, 0x2A, 0, 0, 1, 0, 0};
    AEGIS_CHECK(aegis_kmdf_evaluate_irp(&ctx, &scsi_wr) == AEGIS_FILTER_DENY_WRITE_PROTECTED);
    AEGIS_CHECK(ctx.blocked_passthrough_count == 1);

    /* 5. ATA Pass-Through IDENTIFY allowed, SET MAX HPA (0xF9) denied */
    AegisIrpDescriptor ata_id{AEGIS_IRP_MJ_DEVICE_CONTROL, AEGIS_IOCTL_ATA_PASS_THROUGH, 0, 0xEC, 0, 0, 1, 0};
    AEGIS_CHECK(aegis_kmdf_evaluate_irp(&ctx, &ata_id) == AEGIS_FILTER_PASS_THROUGH);

    AegisIrpDescriptor ata_hpa{AEGIS_IRP_MJ_DEVICE_CONTROL, AEGIS_IOCTL_ATA_PASS_THROUGH_DIRECT, 0, 0xF9, 0, 0, 1, 0};
    AEGIS_CHECK(aegis_kmdf_evaluate_irp(&ctx, &ata_hpa) == AEGIS_FILTER_DENY_WRITE_PROTECTED);
    AEGIS_CHECK(ctx.blocked_passthrough_count == 2);

    /* 6. NVMe Protocol Command IDENTIFY allowed, FORMAT NVM (0x80) denied */
    AegisIrpDescriptor nvme_id{AEGIS_IRP_MJ_DEVICE_CONTROL, AEGIS_IOCTL_STORAGE_PROTOCOL_COMMAND, 0, 0, 0x06, 0, 0, 1};
    AEGIS_CHECK(aegis_kmdf_evaluate_irp(&ctx, &nvme_id) == AEGIS_FILTER_PASS_THROUGH);

    AegisIrpDescriptor nvme_fmt{AEGIS_IRP_MJ_DEVICE_CONTROL, AEGIS_IOCTL_STORAGE_PROTOCOL_COMMAND, 0, 0, 0x80, 0, 0, 1};
    AEGIS_CHECK(aegis_kmdf_evaluate_irp(&ctx, &nvme_fmt) == AEGIS_FILTER_DENY_WRITE_PROTECTED);
    AEGIS_CHECK(ctx.blocked_passthrough_count == 3);

    /* 7. Boot disk safety invariant: never blocks OS boot disk */
    AegisDiskPolicyContext boot_ctx{1, 1, 0, 0, 0};
    AEGIS_CHECK(aegis_kmdf_evaluate_irp(&boot_ctx, &write_irp) == AEGIS_FILTER_PASS_THROUGH);

    std::printf("test_kmdf_filter_logic: ALL PASSED\n");
    return 0;
}
