#include "aegis_diskflt.h"

/*
 * Pure C policy engine shared by both the Windows WDK KMDF UpperDisk Filter Driver
 * and the cross-platform userspace verification test suite (CTest).
 */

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

static int is_ata_opcode_read_only(uint8_t op) {
    switch (op) {
        case 0x20: /* READ SECTORS */
        case 0x24: /* READ SECTORS EXT */
        case 0x25: /* READ DMA EXT */
        case 0x27: /* READ NATIVE MAX EXT */
        case 0x60: /* READ FPDMA QUEUED */
        case 0xB0: /* SMART READ */
        case 0xC8: /* READ DMA */
        case 0xEC: /* IDENTIFY DEVICE */
        case 0xF8: /* READ NATIVE MAX */
            return 1;
        default:
            return 0;
    }
}

static int is_nvme_opcode_read_only(uint8_t op) {
    switch (op) {
        case 0x02: /* READ / GET LOG PAGE */
        case 0x06: /* IDENTIFY */
        case 0x0A: /* GET FEATURES */
            return 1;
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

            case AEGIS_IOCTL_DISK_SET_DRIVE_LAYOUT_EX:
                ctx->blocked_write_count++;
                return AEGIS_FILTER_DENY_WRITE_PROTECTED;

            case AEGIS_IOCTL_SCSI_PASS_THROUGH:
            case AEGIS_IOCTL_SCSI_PASS_THROUGH_DIRECT:
                if (irp->has_scsi_cdb && is_scsi_opcode_read_only(irp->scsi_cdb_opcode)) {
                    return AEGIS_FILTER_PASS_THROUGH;
                }
                ctx->blocked_passthrough_count++;
                return AEGIS_FILTER_DENY_WRITE_PROTECTED;

            case AEGIS_IOCTL_ATA_PASS_THROUGH:
            case AEGIS_IOCTL_ATA_PASS_THROUGH_DIRECT:
                if (irp->has_ata_cmd && is_ata_opcode_read_only(irp->ata_opcode)) {
                    return AEGIS_FILTER_PASS_THROUGH;
                }
                ctx->blocked_passthrough_count++;
                return AEGIS_FILTER_DENY_WRITE_PROTECTED;

            case AEGIS_IOCTL_STORAGE_PROTOCOL_COMMAND:
                if (irp->has_nvme_cmd && is_nvme_opcode_read_only(irp->nvme_opcode)) {
                    return AEGIS_FILTER_PASS_THROUGH;
                }
                ctx->blocked_passthrough_count++;
                return AEGIS_FILTER_DENY_WRITE_PROTECTED;

            default:
                return AEGIS_FILTER_PASS_THROUGH;
        }
    }

    return AEGIS_FILTER_PASS_THROUGH;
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
EVT_WDF_IO_QUEUE_IO_WRITE AegisEvtIoWrite;
EVT_WDF_IO_QUEUE_IO_DEVICE_CONTROL AegisEvtIoDeviceControl;

NTSTATUS DriverEntry(_In_ PDRIVER_OBJECT DriverObject, _In_ PUNICODE_STRING RegistryPath) {
    WDF_DRIVER_CONFIG config;
    WDF_DRIVER_CONFIG_INIT(&config, AegisEvtDeviceAdd);
    return WdfDriverCreate(DriverObject, RegistryPath, WDF_NO_OBJECT_ATTRIBUTES, &config, WDF_NO_HANDLE);
}

NTSTATUS AegisEvtDeviceAdd(_In_ WDFDRIVER Driver, _Inout_ PWDFDEVICE_INIT DeviceInit) {
    UNREFERENCED_PARAMETER(Driver);
    WdfFdoInitSetFilter(DeviceInit);

    WDF_OBJECT_ATTRIBUTES attrs;
    WDF_OBJECT_ATTRIBUTES_INIT_CONTEXT_TYPE(&attrs, AegisDiskPolicyContext);

    WDFDEVICE device;
    NTSTATUS status = WdfDeviceCreate(&DeviceInit, &attrs, &device);
    if (!NT_SUCCESS(status)) return status;

    AegisDiskPolicyContext* ctx = AegisGetDeviceContext(device);
    ctx->is_write_blocked = 1; /* Fail-closed default for external media */
    ctx->is_boot_disk = 0;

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
    AegisIrpDescriptor irp = { AEGIS_IRP_MJ_WRITE, 0, 0, 0, 0, 0, 0, 0 };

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
    UNREFERENCED_PARAMETER(InputBufferLength);
    WDFDEVICE device = WdfIoQueueGetDevice(Queue);
    AegisDiskPolicyContext* ctx = AegisGetDeviceContext(device);
    AegisIrpDescriptor irp = { AEGIS_IRP_MJ_DEVICE_CONTROL, IoControlCode, 0, 0, 0, 0, 0, 0 };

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
#endif /* _KERNEL_MODE */
