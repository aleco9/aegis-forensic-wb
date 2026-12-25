#include "aegis_diskflt.h"

#include <string.h>

/*
 * Pure C policy & pass-through parser engine shared by both the Windows WDK KMDF
 * UpperDisk Filter Driver and the cross-platform userspace verification test suite (CTest).
 */

static uint16_t read_u16_le(const uint8_t* p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t read_u32_le(const uint8_t* p) {
    return (uint32_t)p[0] |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static int is_scsi_opcode_read_only(uint8_t op) {
    switch (op) {
        case 0x00: /* TEST UNIT READY */
        case 0x03: /* REQUEST SENSE */
        case 0x08: /* READ (6) */
        case 0x12: /* INQUIRY */
        case 0x1A: /* MODE SENSE (6) */
        case 0x25: /* READ CAPACITY (10) */
        case 0x28: /* READ (10) */
        case 0x5A: /* MODE SENSE (10) */
        case 0x88: /* READ (16) */
        case 0x9E: /* READ CAPACITY (16) */
        case 0xA8: /* READ (12) */
            return 1;
        default:
            return 0;
    }
}

static int is_ata_opcode_read_only(uint8_t op, uint8_t sub_op) {
    switch (op) {
        case 0x20: /* READ SECTORS */
        case 0x24: /* READ SECTORS EXT */
        case 0x25: /* READ DMA EXT */
        case 0x27: /* READ NATIVE MAX EXT */
        case 0x60: /* READ FPDMA QUEUED */
        case 0xC8: /* READ DMA */
        case 0xEC: /* IDENTIFY DEVICE */
        case 0xF8: /* READ NATIVE MAX */
            return 1;
        case 0xB0: /* SMART */
            return (sub_op == 0x00U || sub_op == 0xD0U || sub_op == 0xD1U ||
                    sub_op == 0xD5U || sub_op == 0xDAU) ? 1 : 0;
        case 0xB1: /* DEVICE CONFIGURATION OVERLAY */
            return (sub_op == 0xC2U) ? 1 : 0;
        default:
            return 0;
    }
}

static int is_nvme_opcode_read_only(uint8_t op, uint8_t is_admin) {
    if (is_admin) {
        switch (op) {
            case 0x02: /* GET LOG PAGE */
            case 0x06: /* IDENTIFY */
            case 0x0A: /* GET FEATURES */
                return 1;
            default:
                return 0;
        }
    }
    /* NVM I/O Command Set: only READ (0x02) is read-only; 0x06 is NVM WRITE UNCORRECTABLE / non-Admin */
    return (op == 0x02U) ? 1 : 0;
}

static void unwrap_sat_cdb(const uint8_t* cdb, size_t cdb_len, AegisIrpDescriptor* out_irp) {
    if (out_irp->scsi_cdb_opcode == 0xA1U && cdb_len >= 12U) {
        out_irp->has_ata_cmd = 1;
        out_irp->ata_sub_opcode = cdb[3]; /* Features */
        out_irp->ata_opcode = cdb[9];     /* ATA Command */
    } else if (out_irp->scsi_cdb_opcode == 0x85U && cdb_len >= 16U) {
        out_irp->has_ata_cmd = 1;
        out_irp->ata_sub_opcode = cdb[4]; /* Features (7:0) */
        out_irp->ata_opcode = cdb[14];    /* ATA Command */
    }
}

int aegis_kmdf_parse_ioctl_buffer(
    uint32_t ioctl_code,
    uint8_t is_32bit_process,
    const uint8_t* input_buf,
    size_t input_len,
    AegisIrpDescriptor* out_irp
) {
    if (!out_irp) {
        return -1;
    }

    memset(out_irp, 0, sizeof(*out_irp));
    out_irp->major_function = AEGIS_IRP_MJ_DEVICE_CONTROL;
    out_irp->ioctl_code = ioctl_code;

    switch (ioctl_code) {
        case AEGIS_IOCTL_SCSI_PASS_THROUGH:
        case AEGIS_IOCTL_SCSI_PASS_THROUGH_DIRECT: {
            size_t cdb_offset = 0;
            uint16_t length = 0;
            uint8_t cdb_length = 0;
            uint8_t data_in = 0;
            uint32_t data_transfer_len = 0;

            if (!input_buf) {
                out_irp->parse_error = 1;
                return -1;
            }
            if (input_len < 2U) {
                out_irp->parse_error = 1;
                return -2;
            }

            length = read_u16_le(input_buf);
            if (is_32bit_process == 1U) {
                if (length != 44U || input_len < 44U) {
                    out_irp->parse_error = 1;
                    return -2;
                }
                cdb_offset = 28U;
            } else if (is_32bit_process == 0U) {
                if (length != 56U || input_len < 56U) {
                    out_irp->parse_error = 1;
                    return -2;
                }
                cdb_offset = 36U;
            } else {
                out_irp->parse_error = 1;
                return -2;
            }

            cdb_length = input_buf[6];
            data_in = input_buf[8];
            data_transfer_len = read_u32_le(input_buf + 12);

            if (cdb_length < 1U || cdb_length > 16U || (size_t)cdb_length > (input_len - cdb_offset)) {
                out_irp->parse_error = 1;
                return -2;
            }

            if (data_in >= 3U) {
                out_irp->parse_error = 1;
                out_irp->write_direction_flag = 1;
                return -2;
            }

            if (data_in == 0U || (data_in == 2U && data_transfer_len > 0U)) {
                out_irp->write_direction_flag = 1;
            }

            out_irp->has_scsi_cdb = 1;
            out_irp->scsi_cdb_opcode = input_buf[cdb_offset];
            out_irp->scsi_sub_opcode = (cdb_length > 1U) ? input_buf[cdb_offset + 1U] : 0U;
            unwrap_sat_cdb(input_buf + cdb_offset, (size_t)cdb_length, out_irp);
            return 0;
        }

        case AEGIS_IOCTL_ATA_PASS_THROUGH:
        case AEGIS_IOCTL_ATA_PASS_THROUGH_DIRECT: {
            size_t current_tf_offset = 0;
            uint16_t length = 0;
            uint16_t ata_flags = 0;
            uint32_t data_transfer_len = 0;

            if (!input_buf) {
                out_irp->parse_error = 1;
                return -1;
            }
            if (input_len < 4U) {
                out_irp->parse_error = 1;
                return -2;
            }

            length = read_u16_le(input_buf);
            ata_flags = read_u16_le(input_buf + 2);

            if (is_32bit_process == 1U) {
                if (length != 40U || input_len < 40U) {
                    out_irp->parse_error = 1;
                    return -2;
                }
                current_tf_offset = 32U;
            } else if (is_32bit_process == 0U) {
                if (length != 48U || input_len < 48U) {
                    out_irp->parse_error = 1;
                    return -2;
                }
                current_tf_offset = 40U;
            } else {
                out_irp->parse_error = 1;
                return -2;
            }

            data_transfer_len = read_u32_le(input_buf + 8U);
            if ((ata_flags & 0x0004U) != 0U ||
                (data_transfer_len > 0U && (ata_flags & 0x0002U) == 0U)) {
                out_irp->write_direction_flag = 1;
            }

            out_irp->has_ata_cmd = 1;
            out_irp->ata_sub_opcode = input_buf[current_tf_offset + 0U]; /* Features */
            out_irp->ata_opcode = input_buf[current_tf_offset + 6U];     /* Command */
            return 0;
        }

        case AEGIS_IOCTL_STORAGE_PROTOCOL_COMMAND: {
            uint32_t version = 0;
            uint32_t length = 0;
            uint32_t protocol_type = 0;
            uint32_t command_length = 0;
            uint32_t data_to_device_len = 0;
            uint32_t command_specific = 0;

            if (!input_buf) {
                out_irp->parse_error = 1;
                return -1;
            }
            if (input_len < 73U) {
                out_irp->parse_error = 1;
                return -2;
            }

            version = read_u32_le(input_buf + 0U);
            length = read_u32_le(input_buf + 4U);
            protocol_type = read_u32_le(input_buf + 8U);
            command_length = read_u32_le(input_buf + 24U);
            data_to_device_len = read_u32_le(input_buf + 32U);
            command_specific = read_u32_le(input_buf + 56U);

            if (version != 1U || length < 72U || command_length < 1U ||
                (size_t)command_length > (input_len - 72U)) {
                out_irp->parse_error = 1;
                return -2;
            }

            if (data_to_device_len > 0U) {
                out_irp->write_direction_flag = 1;
            }

            if (protocol_type == 3U) { /* NVMe */
                if (command_length < 4U || (command_specific != 1U && command_specific != 2U)) {
                    out_irp->parse_error = 1;
                    return -2;
                }
                out_irp->has_nvme_cmd = 1;
                out_irp->nvme_opcode = input_buf[72];
                out_irp->nvme_is_admin = (command_specific == 1U) ? 1U : 0U;
                return 0;
            } else if (protocol_type == 1U) { /* SCSI */
                out_irp->has_scsi_cdb = 1;
                out_irp->scsi_cdb_opcode = input_buf[72];
                out_irp->scsi_sub_opcode = (command_length > 1U) ? input_buf[73] : 0U;
                unwrap_sat_cdb(input_buf + 72U, (size_t)command_length, out_irp);
                return 0;
            } else if (protocol_type == 2U) { /* ATA */
                out_irp->has_ata_cmd = 1;
                out_irp->ata_opcode = input_buf[72];
                out_irp->ata_sub_opcode = (command_length > 1U) ? input_buf[73] : 0U;
                return 0;
            } else {
                out_irp->parse_error = 1;
                return -2;
            }
        }

        default:
            return 0;
    }
}

AegisFilterAction aegis_kmdf_evaluate_irp(
    AegisDiskPolicyContext* ctx,
    const AegisIrpDescriptor* irp
) {
    if (!ctx || !irp) {
        return AEGIS_FILTER_DENY_WRITE_PROTECTED;
    }

    /* Safety invariant: boot disk is never write-blocked by software filter */
    if (ctx->is_boot_disk || !ctx->is_write_blocked) {
        return AEGIS_FILTER_PASS_THROUGH;
    }

    if (irp->major_function == AEGIS_IRP_MJ_READ) {
        return AEGIS_FILTER_PASS_THROUGH;
    }

    if (irp->major_function == AEGIS_IRP_MJ_WRITE) {
        ctx->blocked_write_count++;
        return AEGIS_FILTER_DENY_WRITE_PROTECTED;
    }

    if (irp->major_function == AEGIS_IRP_MJ_DEVICE_CONTROL) {
        switch (irp->ioctl_code) {
            case AEGIS_IOCTL_STORAGE_MANAGE_DATA_SET_ATTRIBUTES:
                ctx->blocked_trim_count++;
                return AEGIS_FILTER_DENY_WRITE_PROTECTED;

            case AEGIS_IOCTL_DISK_SET_DRIVE_LAYOUT:
            case AEGIS_IOCTL_DISK_FORMAT_TRACKS:
            case AEGIS_IOCTL_DISK_SET_DRIVE_LAYOUT_EX:
            case AEGIS_IOCTL_DISK_CREATE_DISK:
            case AEGIS_IOCTL_DISK_DELETE_DRIVE_LAYOUT:
                ctx->blocked_write_count++;
                return AEGIS_FILTER_DENY_WRITE_PROTECTED;

            default:
                break;
        }

        if (irp->parse_error || irp->write_direction_flag) {
            ctx->blocked_passthrough_count++;
            return AEGIS_FILTER_DENY_WRITE_PROTECTED;
        }

        switch (irp->ioctl_code) {
            case AEGIS_IOCTL_SCSI_PASS_THROUGH:
            case AEGIS_IOCTL_SCSI_PASS_THROUGH_DIRECT:
                if (irp->has_scsi_cdb) {
                    if (irp->scsi_cdb_opcode == 0xA1U || irp->scsi_cdb_opcode == 0x85U) {
                        if (irp->has_ata_cmd &&
                            is_ata_opcode_read_only(irp->ata_opcode, irp->ata_sub_opcode)) {
                            return AEGIS_FILTER_PASS_THROUGH;
                        }
                        ctx->blocked_passthrough_count++;
                        return AEGIS_FILTER_DENY_WRITE_PROTECTED;
                    }
                    if (is_scsi_opcode_read_only(irp->scsi_cdb_opcode)) {
                        return AEGIS_FILTER_PASS_THROUGH;
                    }
                }
                ctx->blocked_passthrough_count++;
                return AEGIS_FILTER_DENY_WRITE_PROTECTED;

            case AEGIS_IOCTL_ATA_PASS_THROUGH:
            case AEGIS_IOCTL_ATA_PASS_THROUGH_DIRECT:
                if (irp->has_ata_cmd &&
                    is_ata_opcode_read_only(irp->ata_opcode, irp->ata_sub_opcode)) {
                    return AEGIS_FILTER_PASS_THROUGH;
                }
                ctx->blocked_passthrough_count++;
                return AEGIS_FILTER_DENY_WRITE_PROTECTED;

            case AEGIS_IOCTL_STORAGE_PROTOCOL_COMMAND:
                if (irp->has_nvme_cmd) {
                    if (is_nvme_opcode_read_only(irp->nvme_opcode, irp->nvme_is_admin)) {
                        return AEGIS_FILTER_PASS_THROUGH;
                    }
                } else if (irp->has_scsi_cdb) {
                    if (irp->scsi_cdb_opcode == 0xA1U || irp->scsi_cdb_opcode == 0x85U) {
                        if (irp->has_ata_cmd &&
                            is_ata_opcode_read_only(irp->ata_opcode, irp->ata_sub_opcode)) {
                            return AEGIS_FILTER_PASS_THROUGH;
                        }
                    } else if (is_scsi_opcode_read_only(irp->scsi_cdb_opcode)) {
                        return AEGIS_FILTER_PASS_THROUGH;
                    }
                } else if (irp->has_ata_cmd) {
                    if (is_ata_opcode_read_only(irp->ata_opcode, irp->ata_sub_opcode)) {
                        return AEGIS_FILTER_PASS_THROUGH;
                    }
                }
                ctx->blocked_passthrough_count++;
                return AEGIS_FILTER_DENY_WRITE_PROTECTED;

            default:
                return AEGIS_FILTER_PASS_THROUGH;
        }
    }

    return AEGIS_FILTER_PASS_THROUGH;
}

AegisFilterAction aegis_kmdf_evaluate_ioctl_buffer(
    AegisDiskPolicyContext* ctx,
    uint32_t ioctl_code,
    uint8_t is_32bit_process,
    const uint8_t* input_buf,
    size_t input_len
) {
    AegisIrpDescriptor irp;
    if (!ctx) {
        return AEGIS_FILTER_DENY_WRITE_PROTECTED;
    }
    aegis_kmdf_parse_ioctl_buffer(ioctl_code, is_32bit_process, input_buf, input_len, &irp);
    return aegis_kmdf_evaluate_irp(ctx, &irp);
}

int aegis_kmdf_handle_control_ioctl(
    AegisDiskPolicyContext* ctx,
    uint32_t ioctl_code,
    const uint8_t* input_buf,
    size_t input_len,
    uint8_t* output_buf,
    size_t output_cap,
    size_t* out_written
) {
    if (!ctx) {
        return -1;
    }
    if (out_written) {
        *out_written = 0;
    }

    if (ioctl_code == AEGIS_IOCTL_FILTER_GET_STATUS) {
        AegisKmdfStatusPayload status;
        if (!output_buf || output_cap < sizeof(AegisKmdfStatusPayload)) {
            return -1;
        }
        memset(&status, 0, sizeof(status));
        status.abi_version = AEGIS_KMDF_ABI_VERSION;
        status.is_write_blocked = ctx->is_write_blocked;
        status.is_boot_disk = ctx->is_boot_disk;
        status.blocked_write_count = ctx->blocked_write_count;
        status.blocked_trim_count = ctx->blocked_trim_count;
        status.blocked_passthrough_count = ctx->blocked_passthrough_count;
        memcpy(output_buf, &status, sizeof(status));
        if (out_written) {
            *out_written = sizeof(status);
        }
        return 0;
    }

    if (ioctl_code == AEGIS_IOCTL_FILTER_SET_POLICY) {
        AegisKmdfSetPolicyPayload req;
        if (!input_buf || input_len < sizeof(AegisKmdfSetPolicyPayload)) {
            return -1;
        }
        memcpy(&req, input_buf, sizeof(req));
        if (req.magic != AEGIS_KMDF_POLICY_MAGIC) {
            return -1;
        }
        if (ctx->is_boot_disk && req.enable_write_block != 0U) {
            return -3; /* Never allow write-blocking the OS boot/paging disk */
        }
        ctx->is_write_blocked = req.enable_write_block ? 1U : 0U;
        return 0;
    }

    return -2;
}

#ifdef _KERNEL_MODE
/*
 * Windows WDK KMDF Driver Entrypoints (compiled when building with WDK + KMDF 1.15+).
 * Attaches as UpperFilter to DiskDrive class GUID {4d36e967-e325-11ce-bfc1-08002be10318}.
 */
#include <ntddk.h>
#include <wdf.h>
#include <ntddscsi.h>
#include <ntddstor.h>

WDF_DECLARE_CONTEXT_TYPE_WITH_NAME(AegisDiskPolicyContext, AegisGetDeviceContext)

EVT_WDF_DRIVER_DEVICE_ADD AegisEvtDeviceAdd;
EVT_WDF_DEVICE_USAGE_NOTIFICATION AegisEvtDeviceUsageNotification;
EVT_WDF_IO_QUEUE_IO_WRITE AegisEvtIoWrite;
EVT_WDF_IO_QUEUE_IO_DEVICE_CONTROL AegisEvtIoDeviceControl;

VOID AegisEvtDeviceUsageNotification(
    _In_ WDFDEVICE Device,
    _In_ WDF_SPECIAL_FILE_TYPE NotificationType,
    _In_ BOOLEAN IsInNotificationPath
) {
    if (IsInNotificationPath &&
        (NotificationType == WdfSpecialFilePaging ||
         NotificationType == WdfSpecialFileHibernation ||
         NotificationType == WdfSpecialFileDump ||
         NotificationType == WdfSpecialFileBoot)) {
        AegisDiskPolicyContext* ctx = AegisGetDeviceContext(Device);
        ctx->is_boot_disk = 1;
        ctx->is_write_blocked = 0;
    }
}

NTSTATUS DriverEntry(_In_ PDRIVER_OBJECT DriverObject, _In_ PUNICODE_STRING RegistryPath) {
    WDF_DRIVER_CONFIG config;
    WDF_DRIVER_CONFIG_INIT(&config, AegisEvtDeviceAdd);
    return WdfDriverCreate(DriverObject, RegistryPath, WDF_NO_OBJECT_ATTRIBUTES, &config, WDF_NO_HANDLE);
}

NTSTATUS AegisEvtDeviceAdd(_In_ WDFDRIVER Driver, _Inout_ PWDFDEVICE_INIT DeviceInit) {
    UNREFERENCED_PARAMETER(Driver);
    WdfFdoInitSetFilter(DeviceInit);

    WDF_PNPPOWER_EVENT_CALLBACKS pnpCallbacks;
    WDF_PNPPOWER_EVENT_CALLBACKS_INIT(&pnpCallbacks);
    pnpCallbacks.EvtDeviceUsageNotification = AegisEvtDeviceUsageNotification;
    WdfDeviceInitSetPnpPowerEventCallbacks(DeviceInit, &pnpCallbacks);

    WDF_OBJECT_ATTRIBUTES attrs;
    WDF_OBJECT_ATTRIBUTES_INIT_CONTEXT_TYPE(&attrs, AegisDiskPolicyContext);

    WDFDEVICE device;
    NTSTATUS status = WdfDeviceCreate(&DeviceInit, &attrs, &device);
    if (!NT_SUCCESS(status)) return status;

    AegisDiskPolicyContext* ctx = AegisGetDeviceContext(device);
    PDEVICE_OBJECT wdmDev = WdfDeviceWdmGetPhysicalDevice(device);
    if (wdmDev && (wdmDev->Flags & DO_SYSTEM_BOOT_PARTITION)) {
        ctx->is_boot_disk = 1;
        ctx->is_write_blocked = 0;
    } else {
        ctx->is_write_blocked = 1; /* Fail-closed default for external media */
        ctx->is_boot_disk = 0;
    }

    WDF_IO_QUEUE_CONFIG queueConfig;
    WDF_IO_QUEUE_CONFIG_INIT_DEFAULT_QUEUE(&queueConfig, WdfIoQueueDispatchParallel);
    queueConfig.EvtIoWrite = AegisEvtIoWrite;
    queueConfig.EvtIoDeviceControl = AegisEvtIoDeviceControl;

    return WdfIoQueueCreate(device, &queueConfig, WDF_NO_OBJECT_ATTRIBUTES, WDF_NO_HANDLE);
}

VOID AegisEvtIoWrite(_In_ WDFQUEUE Queue, _In_ WDFREQUEST Request, _In_ size_t Length) {
    UNREFERENCED_PARAMETER(Length);
    WDFDEVICE device = WdfIoQueueGetDevice(Queue);
    AegisDiskPolicyContext* ctx = AegisGetDeviceContext(device);
    AegisIrpDescriptor irp;
    memset(&irp, 0, sizeof(irp));
    irp.major_function = AEGIS_IRP_MJ_WRITE;

    if (aegis_kmdf_evaluate_irp(ctx, &irp) == AEGIS_FILTER_DENY_WRITE_PROTECTED) {
        WdfRequestComplete(Request, STATUS_MEDIA_WRITE_PROTECTED);
        return;
    }

    WDF_REQUEST_SEND_OPTIONS opts;
    WDF_REQUEST_SEND_OPTIONS_INIT(&opts, WDF_REQUEST_SEND_OPTION_SEND_AND_FORGET);
    if (!WdfRequestSend(Request, WdfDeviceGetIoTarget(device), &opts)) {
        WdfRequestComplete(Request, WdfRequestGetStatus(Request));
    }
}

VOID AegisEvtIoDeviceControl(
    _In_ WDFQUEUE Queue,
    _In_ WDFREQUEST Request,
    _In_ size_t OutputBufferLength,
    _In_ size_t InputBufferLength,
    _In_ ULONG IoControlCode
) {
    UNREFERENCED_PARAMETER(OutputBufferLength);
    WDFDEVICE device = WdfIoQueueGetDevice(Queue);
    AegisDiskPolicyContext* ctx = AegisGetDeviceContext(device);
    uint8_t is_32bit = WdfRequestIsFrom32BitProcess(Request) ? 1U : 0U;
    PVOID inputBuf = NULL;
    size_t actualLen = 0;

    if (InputBufferLength > 0) {
        NTSTATUS status = WdfRequestRetrieveInputBuffer(Request, 0, &inputBuf, &actualLen);
        if (!NT_SUCCESS(status)) {
            inputBuf = NULL;
            actualLen = 0;
        }
    }

    if (IoControlCode == AEGIS_IOCTL_FILTER_GET_STATUS ||
        IoControlCode == AEGIS_IOCTL_FILTER_SET_POLICY) {
        PVOID outputBuf = NULL;
        size_t outputCap = 0;
        size_t written = 0;
        if (OutputBufferLength > 0) {
            NTSTATUS outStatus = WdfRequestRetrieveOutputBuffer(Request, 0, &outputBuf, &outputCap);
            if (!NT_SUCCESS(outStatus)) {
                outputBuf = NULL;
                outputCap = 0;
            }
        }
        int rc = aegis_kmdf_handle_control_ioctl(
            ctx,
            (uint32_t)IoControlCode,
            (const uint8_t*)inputBuf,
            actualLen,
            (uint8_t*)outputBuf,
            outputCap,
            &written
        );
        if (rc == 0) {
            WdfRequestCompleteWithInformation(Request, STATUS_SUCCESS, written);
        } else if (rc == -3) {
            WdfRequestComplete(Request, STATUS_ACCESS_DENIED);
        } else {
            WdfRequestComplete(Request, STATUS_INVALID_PARAMETER);
        }
        return;
    }

    if (aegis_kmdf_evaluate_ioctl_buffer(
            ctx,
            (uint32_t)IoControlCode,
            is_32bit,
            (const uint8_t*)inputBuf,
            actualLen) == AEGIS_FILTER_DENY_WRITE_PROTECTED) {
        WdfRequestComplete(Request, STATUS_MEDIA_WRITE_PROTECTED);
        return;
    }

    WDF_REQUEST_SEND_OPTIONS opts;
    WDF_REQUEST_SEND_OPTIONS_INIT(&opts, WDF_REQUEST_SEND_OPTION_SEND_AND_FORGET);
    if (!WdfRequestSend(Request, WdfDeviceGetIoTarget(device), &opts)) {
        WdfRequestComplete(Request, WdfRequestGetStatus(Request));
    }
}
#endif /* _KERNEL_MODE */
